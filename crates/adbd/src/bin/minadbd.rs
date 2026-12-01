//! `minadbd` — Android Recovery minimal adb daemon (100% pure Rust, zero C deps).
//!
//! Mirrors AOSP `bootable/recovery/minadbd`:
//! - **Sideload mode** (default / `--sideload`): advertises `sideload::` and serves
//!   `sideload-host:<file_size>:<block_size>` by exposing `/sideload/package.zip` through a
//!   pure-Rust Linux `/dev/fuse` filesystem (falling back to sequential file streaming when
//!   `/dev/fuse` cannot be mounted, e.g. unprivileged tests).
//! - **Rescue mode** (`--rescue`): advertises `rescue::` and serves `rescue-getprop:`,
//!   `rescue-install:`, `rescue-wipe:userdata:<size>` and `reboot:<target>`.
//! - Talks to `recovery` over `--socket_fd <N>` using the AOSP binary protocol from
//!   `minadbd/include/minadbd/types.h`: every message is 8 bytes — a 4-byte ASCII prefix
//!   (`COMD` for minadbd→recovery commands, `STAT` for recovery→minadbd statuses) followed by a
//!   little-endian `u32`.

use std::io::{self, Write};
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use adb_proto::{A_VERSION_MIN, A_VERSION_SKIP_CHECKSUM, Command, MAX_PAYLOAD, Packet};
use adb_transport::{PacketReader, PacketWriter, from_tcp_stream};
use adbd::fuse_sideload::{
    FuseSideloadServer, SideloadBlockProvider, detach_unmount,
    mount_dev_fuse_readonly_with_max_read, run_fuse_loop,
};
use adbd::usb_ffs::{Ep0EventReader, UsbFfsConfig, UsbFfsEventType, UsbFfsManager};
use bytes::Bytes;
use clap::Parser;
use tokio::net::TcpListener;
use tokio::sync::{OwnedMutexGuard, mpsc, oneshot};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "minadbd",
    version,
    about = "Minimal Recovery ADB daemon (sideload/rescue) with pure-Rust /dev/fuse support"
)]
struct MinadbdCli {
    /// Recovery IPC socket file descriptor (AOSP `--socket_fd`; `--pipe-fd` accepted as alias)
    #[arg(long = "socket_fd", visible_alias = "pipe-fd", alias = "socket-fd")]
    socket_fd: Option<RawFd>,

    /// Rescue mode: advertise `rescue::` and serve rescue services
    #[arg(long)]
    rescue: bool,

    /// Sideload mode (default; accepted for AOSP recovery CLI compatibility)
    #[arg(long)]
    sideload: bool,

    /// Accepted for AOSP recovery CLI compatibility (recovery reboots after the install)
    #[arg(long = "sideload_auto_reboot")]
    sideload_auto_reboot: bool,

    /// Target FUSE mount point for `/sideload/package.zip`
    #[arg(long, default_value = "/sideload")]
    mount_point: PathBuf,

    /// Fallback output file path when `/dev/fuse` mount is unavailable (unprivileged/test mode)
    #[arg(long)]
    fallback_output: Option<PathBuf>,

    /// Optional TCP bind address for recovery sideload over TCP (e.g. `127.0.0.1:5555`)
    #[arg(long)]
    tcp: Option<String>,

    /// USB FunctionFS gadget path (default: `/dev/usb-ffs/adb`)
    #[arg(long, default_value = "/dev/usb-ffs/adb")]
    usb_ffs: PathBuf,
}

// ---------------------------------------------------------------------------------------------
// AOSP minadbd <-> recovery binary protocol (minadbd/include/minadbd/types.h)
// ---------------------------------------------------------------------------------------------

const MINADBD_COMMAND_PREFIX: &[u8; 4] = b"COMD";
const MINADBD_STATUS_PREFIX: &[u8; 4] = b"STAT";
const MINADBD_MESSAGE_SIZE: usize = 8;

const SERVICES_EXIT_SUCCESS: &[u8] = b"DONEDONE";
const SERVICES_EXIT_FAILURE: &[u8] = b"FAILFAIL";

/// `MinadbdErrorCode::kMinadbdAdbVersionError` — host only knows legacy `sideload:`.
const EXIT_ADB_VERSION_ERROR: i32 = 4;

/// AOSP sideload parameter limits (prevents 32-bit truncation, 8-digit block-index overflow,
/// and oversized Recovery ramdisk caches).
const MIN_SIDELOAD_BLOCK_SIZE: u32 = 4096;
const MAX_SIDELOAD_BLOCK_SIZE: u32 = 4 * 1024 * 1024; // 4 MiB
const MAX_SIDELOAD_BLOCKS: u64 = 99_999_999; // fits 8-digit ASCII "%08u" block request
const MAX_FUSE_CACHE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB total cache budget

/// Periodic rescue-mode `kNoOp` heartbeat interval (AOSP recovery kills minadbd after 300 s idle).
const RESCUE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(60);

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum MinadbdCommand {
    Install = 0,
    UiPrint = 1,
    RebootAndroid = 2,
    RebootBootloader = 3,
    RebootFastboot = 4,
    RebootRecovery = 5,
    RebootRescue = 6,
    WipeCache = 7,
    WipeData = 8,
    NoOp = 9,
    Error = 10,
}

/// `MinadbdCommandStatus::kSuccess`.
const STATUS_SUCCESS: u32 = 0;

fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid readable buffer.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

fn read_exact_fd(fd: RawFd, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid writable buffer.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "recovery closed the minadbd socket",
            ));
        }
        buf = &mut std::mem::take(&mut buf)[n as usize..];
    }
    Ok(())
}

/// Write `COMD`+`cmd` (u32 LE) to recovery and block until the 8-byte `STAT`+status reply.
fn send_command(fd: RawFd, cmd: MinadbdCommand) -> io::Result<u32> {
    let mut msg = [0u8; MINADBD_MESSAGE_SIZE];
    msg[..4].copy_from_slice(MINADBD_COMMAND_PREFIX);
    msg[4..].copy_from_slice(&(cmd as u32).to_le_bytes());
    write_all_fd(fd, &msg)?;

    let mut reply = [0u8; MINADBD_MESSAGE_SIZE];
    read_exact_fd(fd, &mut reply)?;
    if &reply[..4] != MINADBD_STATUS_PREFIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed recovery status message {reply:02x?}"),
        ));
    }
    let status = u32::from_le_bytes(reply[4..].try_into().unwrap());
    debug!(?cmd, status, "recovery answered minadbd command");
    Ok(status)
}

/// Serialized IPC channel to `recovery` over `--socket_fd`, ensuring at most one `COMD`/`STAT`
/// exchange is ever in flight at a time (including `Install` and rescue `NoOp` heartbeats).
#[derive(Debug)]
struct RecoveryIpc {
    fd: RawFd,
    lock: Arc<tokio::sync::Mutex<()>>,
    last_cmd: std::sync::Mutex<Instant>,
}

/// In-flight recovery `COMD` holding the `socket_fd` mutex until its `STAT` reply arrives.
struct PendingRecoveryCommand {
    _guard: OwnedMutexGuard<()>,
    rx: oneshot::Receiver<io::Result<u32>>,
}

impl PendingRecoveryCommand {
    async fn wait(self) -> io::Result<u32> {
        self.rx
            .await
            .unwrap_or_else(|_| Err(io::Error::other("recovery command thread vanished")))
    }
}

impl RecoveryIpc {
    fn new(socket_fd: Option<RawFd>) -> Option<Arc<Self>> {
        let fd = socket_fd.filter(|fd| *fd >= 0)?;
        Some(Arc::new(Self {
            fd,
            lock: Arc::new(tokio::sync::Mutex::new(())),
            last_cmd: std::sync::Mutex::new(Instant::now()),
        }))
    }

    fn touch(&self) {
        if let Ok(mut t) = self.last_cmd.lock() {
            *t = Instant::now();
        }
    }

    /// Acquire exclusive access to `socket_fd` and spawn a dedicated OS thread for `COMD`/`STAT`.
    async fn start_command(&self, cmd: MinadbdCommand) -> PendingRecoveryCommand {
        let guard = self.lock.clone().lock_owned().await;
        self.touch();
        let fd = self.fd;
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(send_command(fd, cmd));
        });
        PendingRecoveryCommand { _guard: guard, rx }
    }

    async fn run_command(&self, cmd: MinadbdCommand) -> io::Result<u32> {
        let res = self.start_command(cmd).await.wait().await;
        self.touch();
        res
    }

    /// Send `MinadbdCommand::NoOp` if no command is currently active and we have been idle for
    /// at least `min_idle` (prevents `recovery` from killing `minadbd` after 300 s).
    async fn send_idle_noop_if_needed(&self, min_idle: Duration) -> io::Result<()> {
        let Ok(guard) = self.lock.clone().try_lock_owned() else {
            // Another command (e.g. Install / WipeData) is actively running on socket_fd.
            return Ok(());
        };
        let elapsed = self
            .last_cmd
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or(min_idle);
        if elapsed < min_idle {
            return Ok(());
        }
        self.touch();
        let fd = self.fd;
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(send_command(fd, MinadbdCommand::NoOp));
        });
        let res = rx
            .await
            .unwrap_or_else(|_| Err(io::Error::other("recovery noop thread vanished")));
        self.touch();
        drop(guard);
        res.map(|_| ())
    }
}

async fn run_command(ipc: Option<&Arc<RecoveryIpc>>, cmd: MinadbdCommand) -> Option<io::Result<u32>> {
    let ipc = ipc?;
    Some(ipc.run_command(cmd).await)
}

// ---------------------------------------------------------------------------------------------
// FUSE block provider bridge
// ---------------------------------------------------------------------------------------------

type BlockRequest = (u32, std::sync::mpsc::Sender<io::Result<Vec<u8>>>);

/// Bridge from synchronous FUSE `read_block` callbacks to async ADB `sideload-host` block fetches.
struct ChannelBlockProvider {
    file_size: u64,
    block_size: u32,
    req_tx: mpsc::Sender<BlockRequest>,
    aborted: Arc<AtomicBool>,
}

impl SideloadBlockProvider for ChannelBlockProvider {
    fn file_size(&self) -> u64 {
        self.file_size
    }

    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn read_block(&mut self, block_index: u32) -> io::Result<Vec<u8>> {
        if self.aborted.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let (rep_tx, rep_rx) = std::sync::mpsc::channel();
        self.req_tx
            .blocking_send((block_index, rep_tx))
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?;
        rep_rx
            .recv()
            .map_err(|_| io::Error::from_raw_os_error(libc::EIO))?
    }
}

// ---------------------------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Config {
    mount_point: PathBuf,
    fallback_output: Option<PathBuf>,
    ipc: Option<Arc<RecoveryIpc>>,
    rescue: bool,
}

/// What the main loop should do after a service finished.
enum Next {
    Continue,
    Exit(i32),
}

struct Session {
    packets: mpsc::Receiver<io::Result<Packet>>,
    reader_task: tokio::task::JoinHandle<()>,
    writer: PacketWriter,
    skip_checksum: bool,
    max_payload: usize,
    next_local_id: u32,
    cfg: Arc<Config>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Spawn the transport reader; checksums are verified when the host negotiated the legacy
/// (checksummed) protocol version.
fn spawn_reader(
    mut reader: PacketReader,
    verify: Arc<AtomicBool>,
) -> (
    mpsc::Receiver<io::Result<Packet>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        loop {
            let res = reader.read_packet().await.map_err(io_err).and_then(|p| {
                if verify.load(Ordering::Relaxed) && p.header.command != Command::Cnxn {
                    p.verify_checksum().map_err(io_err)?;
                }
                Ok(p)
            });
            let stop = res.is_err();
            if tx.send(res).await.is_err() || stop {
                return;
            }
        }
    });
    (rx, task)
}

impl Session {
    async fn recv(&mut self) -> io::Result<Packet> {
        match self.packets.recv().await {
            Some(r) => r,
            None => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "host transport closed",
            )),
        }
    }

    async fn send(&mut self, pkt: &Packet) -> io::Result<()> {
        self.writer.write_packet(pkt).await.map_err(io_err)?;
        self.writer.flush().await.map_err(io_err)
    }

    async fn okay(&mut self, local: u32, peer: u32) -> io::Result<()> {
        let p = Packet::okay(local, peer, None, self.skip_checksum);
        self.send(&p).await
    }

    async fn close(&mut self, local: u32, peer: u32) -> io::Result<()> {
        self.send(&Packet::clse(local, peer)).await
    }

    async fn write_data(&mut self, local: u32, peer: u32, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(self.max_payload.max(1)) {
            let p = Packet::wrte(
                local,
                peer,
                Bytes::copy_from_slice(chunk),
                self.skip_checksum,
            );
            self.send(&p).await?;
        }
        Ok(())
    }

    fn cnxn_reply(&self, host_version: u32, host_max_payload: u32) -> Packet {
        let version = if host_version >= A_VERSION_SKIP_CHECKSUM {
            A_VERSION_SKIP_CHECKSUM
        } else {
            A_VERSION_MIN
        };
        let max_payload = MAX_PAYLOAD.min(host_max_payload.max(adb_proto::MAX_PAYLOAD_V1));
        let banner: &[u8] = if self.cfg.rescue {
            b"rescue::\0"
        } else {
            b"sideload::\0"
        };
        Packet::cnxn(version, max_payload, banner.to_vec())
    }
}

async fn run_session(
    reader: PacketReader,
    writer: PacketWriter,
    cfg: Arc<Config>,
) -> io::Result<Next> {
    let verify = Arc::new(AtomicBool::new(false));
    let (packets, reader_task) = spawn_reader(reader, verify.clone());
    let mut s = Session {
        packets,
        reader_task,
        writer,
        skip_checksum: true,
        max_payload: adb_proto::MAX_PAYLOAD_V1 as usize,
        next_local_id: 1,
        cfg,
    };

    // 1. Wait for host CNXN; mirror its protocol version.
    let cnxn = loop {
        let p = match s.recv().await {
            Ok(p) => p,
            Err(e) if s.cfg.rescue => {
                info!("rescue host disconnected before CNXN: {e}");
                return Ok(Next::Continue);
            }
            Err(e) => return Err(e),
        };
        if p.header.command == Command::Cnxn {
            break p;
        }
        debug!(cmd = ?p.header.command, "ignoring pre-CNXN packet");
    };
    let negotiate = |s: &mut Session, p: &Packet| {
        let legacy = p.header.arg0 < A_VERSION_SKIP_CHECKSUM;
        s.skip_checksum = !legacy;
        verify.store(legacy, Ordering::Relaxed);
        let reply = s.cnxn_reply(p.header.arg0, p.header.arg1);
        s.max_payload = reply.header.arg1 as usize;
        reply
    };
    let reply = negotiate(&mut s, &cnxn);
    if let Err(e) = s.send(&reply).await {
        if s.cfg.rescue {
            warn!("rescue CNXN reply failed: {e}");
            return Ok(Next::Continue);
        }
        return Err(e);
    }
    info!(
        mode = if s.cfg.rescue { "rescue" } else { "sideload" },
        skip_checksum = s.skip_checksum,
        "minadbd host connected"
    );

    // 2. Service loop.
    loop {
        let p = match s.recv().await {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                info!("host disconnected");
                return Ok(Next::Continue);
            }
            Err(e) if s.cfg.rescue => {
                warn!("rescue host transport error: {e}; keeping rescue mode alive");
                return Ok(Next::Continue);
            }
            Err(e) => return Err(e),
        };
        match p.header.command {
            Command::Cnxn => {
                let reply = negotiate(&mut s, &p);
                if let Err(e) = s.send(&reply).await {
                    if s.cfg.rescue {
                        warn!("rescue re-CNXN reply failed: {e}");
                        return Ok(Next::Continue);
                    }
                    return Err(e);
                }
            }
            Command::Open => {
                match dispatch_service(&mut s, &p).await {
                    Ok(Next::Exit(code)) => return Ok(Next::Exit(code)),
                    Ok(Next::Continue) => {}
                    Err(e) if s.cfg.rescue => {
                        warn!("rescue service error (continuing): {e}");
                        return Ok(Next::Continue);
                    }
                    Err(e) => return Err(e),
                }
            }
            // OKAY/CLSE/WRTE for already-finished streams.
            _ => {}
        }
    }
}

async fn dispatch_service(s: &mut Session, open: &Packet) -> io::Result<Next> {
    let peer_id = open.header.arg0;
    let local_id = s.next_local_id;
    s.next_local_id = s.next_local_id.wrapping_add(1).max(1);
    let dest = open.open_destination();
    info!(service = %dest, "minadbd OPEN");

    // Common services (sideload + rescue).
    if let Some(target) = dest.strip_prefix("reboot:") {
        let cmd = match target {
            "" => MinadbdCommand::RebootAndroid,
            "bootloader" => MinadbdCommand::RebootBootloader,
            "recovery" => MinadbdCommand::RebootRecovery,
            "rescue" => MinadbdCommand::RebootRescue,
            "fastboot" => MinadbdCommand::RebootFastboot,
            _ => {
                s.close(0, peer_id).await?;
                return Ok(Next::Continue);
            }
        };
        s.okay(local_id, peer_id).await?;
        match run_command(s.cfg.ipc.as_ref(), cmd).await {
            Some(Ok(status)) => info!(?cmd, status, "reboot command sent to recovery"),
            Some(Err(e)) => warn!(?cmd, "reboot command failed: {e}"),
            None => warn!(?cmd, "no recovery socket; reboot request ignored"),
        }
        s.close(local_id, peer_id).await?;
        return Ok(Next::Continue);
    }

    if s.cfg.rescue {
        if let Some(prop) = dest.strip_prefix("rescue-getprop:") {
            s.okay(local_id, peer_id).await?;
            // AOSP `RescueGetpropHostService`: ping recovery with `kNoOp` so its 300 s rescue
            // timeout resets on active rescue queries.
            if let Some(Err(e)) = run_command(s.cfg.ipc.as_ref(), MinadbdCommand::NoOp).await {
                warn!("rescue-getprop NoOp heartbeat failed: {e}");
            }
            let value = rescue_getprop(prop).await;
            s.write_data(local_id, peer_id, value.as_bytes()).await?;
            s.close(local_id, peer_id).await?;
            return Ok(Next::Continue);
        }
        if let Some(args) = dest.strip_prefix("rescue-install:") {
            if let Err(e) = sideload_service(s, local_id, peer_id, args, true).await {
                warn!("rescue-install failed (continuing rescue session): {e}");
            }
            return Ok(Next::Continue);
        }
        if let Some(args) = dest.strip_prefix("rescue-wipe:") {
            if let Err(e) = rescue_wipe(s, local_id, peer_id, args).await {
                warn!("rescue-wipe failed (continuing rescue session): {e}");
            }
            return Ok(Next::Continue);
        }
        s.close(0, peer_id).await?;
        return Ok(Next::Continue);
    }

    if dest.starts_with("sideload:") {
        error!("host uses legacy `sideload:`; a newer adb (sideload-host) is required");
        let _ = s.close(0, peer_id).await;
        return Ok(Next::Exit(EXIT_ADB_VERSION_ERROR));
    }
    if let Some(args) = dest.strip_prefix("sideload-host:") {
        sideload_service(s, local_id, peer_id, args, false).await?;
        // AOSP recovery tears minadbd down after a sideload; end the session.
        return Ok(Next::Exit(0));
    }

    s.close(0, peer_id).await?;
    Ok(Next::Continue)
}

/// AOSP `RescueGetpropHostService` allow-list.
const RESCUE_GETPROP_ALLOWED: &[&str] = &[
    "ro.build.date.utc",
    "ro.build.fingerprint",
    "ro.build.flavor",
    "ro.build.id",
    "ro.build.product",
    "ro.build.tags",
    "ro.build.version.incremental",
    "ro.product.device",
    "ro.product.vendor.device",
];

async fn rescue_getprop(prop: &str) -> String {
    let mut result = String::new();
    if prop.is_empty() {
        for key in RESCUE_GETPROP_ALLOWED {
            if let Some(v) = adbd::android_os::get_android_property(key).await
                && !v.is_empty()
            {
                result.push_str(&format!("[{key}]: [{v}]\n"));
            }
        }
    } else if RESCUE_GETPROP_ALLOWED.contains(&prop) {
        result = adbd::android_os::get_android_property(prop)
            .await
            .unwrap_or_default();
        result.push('\n');
    }
    if result.is_empty() {
        result.push('\n');
    }
    result
}

/// `rescue-wipe:userdata:<message-size>` (AOSP `WipeDeviceService`).
async fn rescue_wipe(s: &mut Session, local_id: u32, peer_id: u32, args: &str) -> io::Result<()> {
    let mut parts = args.split(':');
    let target = parts.next().unwrap_or_default();
    let message_size = match parts.next() {
        Some(n) => n.parse::<usize>().ok(),
        None => Some(SERVICES_EXIT_SUCCESS.len()),
    };
    let Some(message_size) = message_size
        .filter(|n| *n >= SERVICES_EXIT_SUCCESS.len() && *n <= 4096)
        .filter(|_| target == "userdata" && parts.next().is_none())
    else {
        warn!(args, "invalid rescue-wipe arguments");
        return s.close(0, peer_id).await;
    };
    s.okay(local_id, peer_id).await?;
    let ok = matches!(
        run_command(s.cfg.ipc.as_ref(), MinadbdCommand::WipeData).await,
        Some(Ok(STATUS_SUCCESS))
    );
    let mut response = if ok {
        SERVICES_EXIT_SUCCESS.to_vec()
    } else {
        SERVICES_EXIT_FAILURE.to_vec()
    };
    response.resize(message_size, 0);
    s.write_data(local_id, peer_id, &response).await?;
    s.close(local_id, peer_id).await
}

fn parse_sideload_args(args: &str) -> io::Result<(u64, u32)> {
    let mut parts = args.split(':');
    let file_size: u64 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file_size"))?;
    let block_size: u32 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid block_size"))?;
    if parts.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected trailing sideload arguments",
        ));
    }
    if file_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file_size must be > 0",
        ));
    }
    if !(MIN_SIDELOAD_BLOCK_SIZE..=MAX_SIDELOAD_BLOCK_SIZE).contains(&block_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "block_size must be in 4096..=4194304",
        ));
    }
    if file_size.div_ceil(block_size as u64) > MAX_SIDELOAD_BLOCKS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sideload block count exceeds 8-digit protocol limit",
        ));
    }
    Ok((file_size, block_size))
}

/// Number of cached blocks staying strictly within [`MAX_FUSE_CACHE_BYTES`] (<= 8 MiB).
fn fuse_cache_blocks(block_size: u32) -> usize {
    (MAX_FUSE_CACHE_BYTES / (block_size as usize).max(1)).clamp(1, 32)
}

/// Compute exact expected length of `block_idx` without 32-bit `usize` truncation.
fn expected_block_len(file_size: u64, block_size: u32, block_idx: u32) -> Option<usize> {
    let start = (block_idx as u64).checked_mul(block_size as u64)?;
    if start >= file_size {
        return None;
    }
    Some((file_size - start).min(block_size as u64) as usize)
}

/// `sideload-host:` / `rescue-install:` — `<file_size>:<block_size>`.
async fn sideload_service(
    s: &mut Session,
    local_id: u32,
    peer_id: u32,
    args: &str,
    rescue: bool,
) -> io::Result<()> {
    let (file_size, block_size) = match parse_sideload_args(args) {
        Ok(v) => v,
        Err(e) => {
            warn!(args, "invalid sideload/rescue-install arguments: {e}");
            let _ = s.close(0, peer_id).await;
            return if rescue { Ok(()) } else { Err(e) };
        }
    };
    s.okay(local_id, peer_id).await?;
    info!(file_size, block_size, "minadbd sideload stream accepted");

    let mount_point = s.cfg.mount_point.clone();
    let res = match mount_dev_fuse_readonly_with_max_read(&mount_point, block_size) {
        Ok(fuse_fd) => {
            info!(
                ?mount_point,
                "mounted pure-Rust /dev/fuse sideload filesystem"
            );
            serve_fuse_sideload(s, local_id, peer_id, fuse_fd, file_size, block_size).await
        }
        Err(e) => {
            warn!(
                ?mount_point,
                "cannot mount /dev/fuse ({e}); using sequential file streaming fallback"
            );
            serve_fallback_sideload(s, local_id, peer_id, file_size, block_size).await
        }
    };

    let install_ok = match res {
        Ok(ok) => ok,
        Err(e) if rescue => {
            warn!("rescue-install transfer aborted: {e}");
            let _ = s.write_data(local_id, peer_id, SERVICES_EXIT_FAILURE).await;
            let _ = s.close(local_id, peer_id).await;
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    // AOSP: sideload mode always reports DONEDONE; rescue mode reports FAILFAIL on failure.
    let msg = if !rescue || install_ok {
        SERVICES_EXIT_SUCCESS
    } else {
        SERVICES_EXIT_FAILURE
    };
    let _ = s.write_data(local_id, peer_id, msg).await;
    let _ = s.close(local_id, peer_id).await;
    Ok(())
}

/// Unmount (detach) and wait a bounded time for the FUSE thread to finish.
async fn teardown_fuse(
    mount_point: &std::path::Path,
    fuse_thread: std::thread::JoinHandle<io::Result<()>>,
) {
    detach_unmount(mount_point);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !fuse_thread.is_finished() {
        if tokio::time::Instant::now() >= deadline {
            warn!("FUSE thread did not exit after unmount; abandoning it");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    match fuse_thread.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("FUSE loop ended with error: {e}"),
        Err(_) => warn!("FUSE thread panicked"),
    }
}

/// Serve block requests from the FUSE thread while recovery installs from
/// `/sideload/package.zip`. Returns whether the install succeeded.
async fn serve_fuse_sideload(
    s: &mut Session,
    local_id: u32,
    peer_id: u32,
    fuse_fd: std::os::fd::OwnedFd,
    file_size: u64,
    block_size: u32,
) -> io::Result<bool> {
    let mount_point = s.cfg.mount_point.clone();
    let (req_tx, mut req_rx) = mpsc::channel::<BlockRequest>(8);
    let aborted = Arc::new(AtomicBool::new(false));
    let provider = ChannelBlockProvider {
        file_size,
        block_size,
        req_tx,
        aborted: aborted.clone(),
    };
    let fuse_server = FuseSideloadServer::new(provider, fuse_cache_blocks(block_size));
    let mp = mount_point.clone();
    let fuse_thread = std::thread::spawn(move || run_fuse_loop(fuse_fd, fuse_server, &mp));

    // Ask recovery to install from the FUSE package (skipped without a recovery socket: then we
    // serve until the FUSE filesystem exits on its own, e.g. via `/sideload/exit`).
    // Holding `PendingRecoveryCommand` serializes `socket_fd` until `STAT` arrives.
    let mut pending_install = match s.cfg.ipc.as_ref() {
        Some(ipc) => Some(ipc.start_command(MinadbdCommand::Install).await),
        None => None,
    };
    let mut install_ok = pending_install.is_none();
    let mut failure: Option<io::Error> = None;

    // Recovery stats `/sideload/exit` (ending the FUSE loop) BEFORE it writes the install STAT
    // reply, so a finished FUSE loop must not win over the pending status (AOSP waits for it).
    let mut fuse_done = false;
    loop {
        tokio::select! {
            req = req_rx.recv(), if !fuse_done => match req {
                Some((block_idx, reply_tx)) => {
                    match fetch_single_block(s, local_id, peer_id, block_idx, file_size, block_size).await {
                        Ok(data) => { let _ = reply_tx.send(Ok(data)); }
                        Err(e) => {
                            let _ = reply_tx.send(Err(io::Error::from_raw_os_error(libc::EIO)));
                            failure = Some(e);
                            break;
                        }
                    }
                }
                None => {
                    // FUSE loop exited; keep waiting for recovery's install status if pending.
                    if pending_install.is_none() {
                        break;
                    }
                    fuse_done = true;
                }
            },
            st = async {
                match pending_install.as_mut() {
                    Some(p) => (&mut p.rx).await,
                    None => std::future::pending().await,
                }
            } => {
                // STAT received; release the RecoveryIpc mutex guard now.
                pending_install = None;
                if let Some(ipc) = s.cfg.ipc.as_ref() {
                    ipc.touch();
                }
                match st {
                    Ok(Ok(status)) => {
                        install_ok = status == STATUS_SUCCESS;
                        info!(status, "recovery finished installing sideloaded package");
                    }
                    Ok(Err(e)) => { warn!("recovery install IPC failed: {e}"); install_ok = false; }
                    Err(_) => install_ok = false,
                }
                break;
            },
            pkt = s.packets.recv() => match pkt {
                Some(Ok(p)) => match p.header.command {
                    Command::Clse if p.header.arg1 == local_id => {
                        failure = Some(io::Error::new(io::ErrorKind::ConnectionAborted, "host closed sideload stream"));
                        break;
                    }
                    Command::Open => { let _ = s.close(0, p.header.arg0).await; }
                    _ => {}
                },
                Some(Err(e)) => { failure = Some(e); break; }
                None => {
                    failure = Some(io::Error::new(io::ErrorKind::UnexpectedEof, "host transport closed"));
                    break;
                }
            },
        }
    }

    // Fail any in-flight or subsequent FUSE block reads immediately with EIO so recovery aborts
    // reading `/sideload/package.zip` and sends its `STAT` reply cleanly.
    aborted.store(true, Ordering::Release);
    req_rx.close();
    while let Ok((_blk, reply_tx)) = req_rx.try_recv() {
        let _ = reply_tx.send(Err(io::Error::from_raw_os_error(libc::EIO)));
    }
    drop(req_rx);

    // Keep the FUSE thread servicing `-EIO` and `/sideload/exit` until recovery sends `STAT`,
    // preventing an abandoned Install thread from desynchronizing subsequent `COMD`/`STAT` frames.
    if let Some(pending) = pending_install.take() {
        match pending.wait().await {
            Ok(status) => debug!(status, "recovery answered aborted install with STAT"),
            Err(e) => warn!("recovery install IPC failed during abort cleanup: {e}"),
        }
        if let Some(ipc) = s.cfg.ipc.as_ref() {
            ipc.touch();
        }
    }

    teardown_fuse(&mount_point, fuse_thread).await;

    if let Some(e) = failure {
        error!("sideload transport failure: {e}");
        return Err(e);
    }
    Ok(install_ok)
}

/// Unprivileged fallback: stream the whole package into a file, then ask recovery to install.
async fn serve_fallback_sideload(
    s: &mut Session,
    local_id: u32,
    peer_id: u32,
    file_size: u64,
    block_size: u32,
) -> io::Result<bool> {
    let out_path = s.cfg.fallback_output.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("minadbd_package_{}.zip", std::process::id()))
    });
    let mut out_file = std::fs::File::create(&out_path)?;
    let num_blocks = file_size.div_ceil(block_size as u64);
    for blk in 0..num_blocks {
        let data =
            fetch_single_block(s, local_id, peer_id, blk as u32, file_size, block_size).await?;
        out_file.write_all(&data)?;
    }
    out_file.flush()?;
    drop(out_file);
    info!(path = ?out_path, file_size, "minadbd fallback sideload received");

    let ok = match run_command(s.cfg.ipc.as_ref(), MinadbdCommand::Install).await {
        None => true,
        Some(Ok(status)) => status == STATUS_SUCCESS,
        Some(Err(e)) => {
            warn!("recovery install IPC failed: {e}");
            false
        }
    };
    Ok(ok)
}

async fn fetch_single_block(
    s: &mut Session,
    local_id: u32,
    peer_id: u32,
    block_idx: u32,
    file_size: u64,
    block_size: u32,
) -> io::Result<Vec<u8>> {
    let Some(expected) = expected_block_len(file_size, block_size, block_idx) else {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    };
    let req = format!("{block_idx:08}");
    s.write_data(local_id, peer_id, req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(expected);
    while buf.len() < expected {
        let pkt = s.recv().await?;
        match pkt.header.command {
            Command::Wrte if pkt.header.arg1 == local_id => {
                let take = pkt.payload.len().min(expected - buf.len());
                buf.extend_from_slice(&pkt.payload[..take]);
                s.okay(local_id, peer_id).await?;
            }
            Command::Clse if pkt.header.arg1 == local_id => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "host closed sideload stream mid-block",
                ));
            }
            Command::Open => {
                s.close(0, pkt.header.arg0).await?;
            }
            _ => {}
        }
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------------------------
// USB FunctionFS
// ---------------------------------------------------------------------------------------------

enum WaitEnable {
    Enabled,
    Unbound,
}

/// Wait for `FUNCTIONFS_ENABLE` from the dedicated-thread [`Ep0EventReader`].
/// `SETUP` requests (IN, OUT `wLength > 0`, and OUT `wLength == 0`) are acknowledged on the
/// `ep0` thread automatically before reaching here.
async fn wait_for_ffs_enable(ep0: &mut Ep0EventReader) -> io::Result<WaitEnable> {
    loop {
        let ev = ep0.next_event().await?;
        match ev.event_type {
            UsbFfsEventType::Enable => {
                info!("FunctionFS ENABLE received");
                return Ok(WaitEnable::Enabled);
            }
            UsbFfsEventType::Unbind => {
                info!("FunctionFS UNBIND received while waiting for ENABLE; re-initializing ep0");
                return Ok(WaitEnable::Unbound);
            }
            UsbFfsEventType::Setup => {
                debug!("FunctionFS SETUP acknowledged while waiting for ENABLE");
            }
            other => debug!(?other, "FunctionFS ep0 event while waiting for ENABLE"),
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = MinadbdCli::parse();
    if cli.sideload && cli.rescue {
        warn!("both --sideload and --rescue given; rescue mode wins");
    }
    if cli.sideload_auto_reboot {
        debug!("--sideload_auto_reboot accepted (handled by recovery)");
    }
    let ipc = RecoveryIpc::new(cli.socket_fd);
    let cfg = Arc::new(Config {
        mount_point: cli.mount_point.clone(),
        fallback_output: cli.fallback_output.clone(),
        ipc: ipc.clone(),
        rescue: cli.rescue,
    });

    // In rescue mode, periodically send `MinadbdCommand::NoOp` while idle so recovery does not
    // kill minadbd after its 300 s inactivity timeout.
    if cfg.rescue
        && let Some(keepalive_ipc) = ipc
    {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + RESCUE_KEEPALIVE_INTERVAL,
                RESCUE_KEEPALIVE_INTERVAL,
            );
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if let Err(e) = keepalive_ipc
                    .send_idle_noop_if_needed(Duration::from_secs(55))
                    .await
                {
                    debug!("rescue NoOp keepalive stopped: {e}");
                    break;
                }
            }
        });
    }

    let finish = |res: io::Result<Next>| match res {
        Ok(Next::Continue) | Ok(Next::Exit(0)) => {}
        Ok(Next::Exit(code)) => std::process::exit(code),
        Err(e) => {
            error!("minadbd session failed: {e}");
            std::process::exit(1);
        }
    };

    if let Some(ref tcp_addr) = cli.tcp {
        let listener = match TcpListener::bind(tcp_addr).await {
            Ok(l) => l,
            Err(e) => {
                error!("minadbd failed to bind TCP {tcp_addr}: {e}");
                std::process::exit(1);
            }
        };
        info!(
            addr = %listener.local_addr().unwrap(),
            "minadbd TCP recovery listener ready"
        );
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let (r, w) = from_tcp_stream(stream);
            let res = run_session(PacketReader::Tcp(r), PacketWriter::Tcp(w), cfg.clone()).await;
            // Rescue mode keeps serving new connections; sideload mode serves a single host.
            if cfg.rescue && !matches!(res, Ok(Next::Exit(_))) {
                if let Err(e) = res {
                    warn!("rescue TCP session ended with error: {e}; keeping listener up");
                }
                continue;
            }
            finish(res);
            break;
        }
        return;
    }

    let ffs = UsbFfsManager::new(UsbFfsConfig {
        base_path: cli.usb_ffs,
    });

    // Like adbd (AOSP minadbd shares adbd's USB code): wait for FunctionFS mount, survive host
    // resets / replugs / UNBINDs. Each ENABLE period gets a persistent link; sessions restart on
    // every CNXN. Sideload mode ends after its session finishes; rescue mode keeps serving.
    'ep0_lifecycle: loop {
        if !ffs.is_available() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        let mut ep0 = match ffs.init_ep0_reader().await {
            Ok(r) => r,
            Err(e) => {
                warn!("minadbd failed to initialize FunctionFS ep0: {e}; retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let mut already_enabled = false;
        loop {
            if !already_enabled {
                match wait_for_ffs_enable(&mut ep0).await {
                    Ok(WaitEnable::Enabled) => {}
                    Ok(WaitEnable::Unbound) => {
                        drop(ep0);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue 'ep0_lifecycle;
                    }
                    Err(e) => {
                        warn!("minadbd FunctionFS ep0 closed while waiting for ENABLE: {e}; re-opening");
                        drop(ep0);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue 'ep0_lifecycle;
                    }
                }
            }
            already_enabled = false;

            let (r, w) = match ffs.open_bulk_transport() {
                Ok(pair) => pair,
                Err(e) => {
                    warn!("minadbd failed to open ep1/ep2: {e}; waiting for next ENABLE");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (end, reinit_ep0) = {
                let (cancel_tx, cancel_rx) = oneshot::channel();
                let session_cfg = cfg.clone();
                let rescue = cfg.rescue;
                let link = adbd::usb_link::run_usb_link(
                    PacketReader::UsbFfs(r),
                    PacketWriter::UsbFfs(w),
                    cancel_rx,
                    move |r, w| run_session(r, w, session_cfg.clone()),
                    move |res: &io::Result<Next>| rescue && !matches!(res, Ok(Next::Exit(_))),
                );
                tokio::pin!(link);
                // Keep servicing cancel-safe `ep0.next_event()` while the link runs:
                // DISABLE stops the link, UNBIND stops the link AND re-opens/re-inits ep0,
                // SETUP is already acked on the dedicated ep0 thread.
                let (end, reinit_ep0) = loop {
                    tokio::select! {
                        end = &mut link => break (Some(end), false),
                        ev = ep0.next_event() => match ev {
                            Ok(ev) => match ev.event_type {
                                UsbFfsEventType::Disable => break (None, false),
                                UsbFfsEventType::Unbind => break (None, true),
                                UsbFfsEventType::Enable => {
                                    already_enabled = true;
                                    break (None, false);
                                }
                                UsbFfsEventType::Setup => {
                                    debug!("FunctionFS SETUP acknowledged during session");
                                }
                                other => debug!(?other, "FunctionFS ep0 event during session"),
                            },
                            Err(e) => {
                                warn!("FunctionFS ep0 failed during session: {e}; re-opening ep0");
                                break (None, true);
                            }
                        },
                    }
                };
                if end.is_none() {
                    let _ = cancel_tx.send(());
                    let _ = tokio::time::timeout(Duration::from_secs(3), &mut link).await;
                }
                // Exiting this block drops the pinned `link` (closing `ep1`/`ep2`) BEFORE we
                // drop/re-open `ep0` (prevents `-EBUSY` on `UNBIND`).
                (end, reinit_ep0)
            };
            if let Some(adbd::usb_link::LinkEnd::Session(res)) = end {
                drop(ep0);
                finish(res);
                return;
            }
            if reinit_ep0 {
                drop(ep0);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue 'ep0_lifecycle;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sideload_arg_validation_and_64bit_block_len() {
        // Valid 5 GiB OTA with 64 KiB blocks.
        let five_gib = 5u64 * 1024 * 1024 * 1024 + 123;
        let (fs, bs) = parse_sideload_args(&format!("{five_gib}:65536")).unwrap();
        assert_eq!((fs, bs), (five_gib, 65536));
        assert_eq!(expected_block_len(fs, bs, 0), Some(65536));
        // Offset where (file_size - start) > 4 GiB and low 32 bits < block_size (tests 32-bit safety).
        let tricky = (1u64 << 32) + 65536 + 7;
        assert_eq!(expected_block_len(tricky, 65536, 1), Some(65536));
        assert_eq!(expected_block_len(tricky, 65536, 65537), Some(7));
        assert_eq!(expected_block_len(tricky, 65536, 65538), None);

        // Reject file_size == 0, block_size < 4096, block_size > 4 MiB, > 99_999_999 blocks, trailing args.
        assert!(parse_sideload_args("0:65536").is_err());
        assert!(parse_sideload_args("1024:1").is_err());
        assert!(parse_sideload_args("1024:4095").is_err());
        assert!(parse_sideload_args("65536:8388608").is_err());
        assert!(parse_sideload_args("65536:65536:extra").is_err());
        let too_many_blocks = (MAX_SIDELOAD_BLOCKS + 1) * 4096;
        assert!(parse_sideload_args(&format!("{too_many_blocks}:4096")).is_err());

        // Cache byte budget <= 8 MiB for every legal block_size.
        for bs in [4096u32, 65536, 1024 * 1024, 4 * 1024 * 1024] {
            let blocks = fuse_cache_blocks(bs);
            assert!(blocks >= 1);
            assert!(blocks * (bs as usize) <= MAX_FUSE_CACHE_BYTES);
        }
    }

    #[tokio::test]
    async fn recovery_ipc_serializes_noop_and_commands() {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        let (mut rec, min) = std::os::unix::net::UnixStream::pair().unwrap();
        let ipc = RecoveryIpc::new(Some(min.as_raw_fd())).unwrap();

        let peer = std::thread::spawn(move || {
            let mut got = Vec::new();
            for _ in 0..2 {
                let mut msg = [0u8; 8];
                rec.read_exact(&mut msg).unwrap();
                assert_eq!(&msg[..4], b"COMD");
                got.push(u32::from_le_bytes(msg[4..8].try_into().unwrap()));
                let mut reply = [0u8; 8];
                reply[..4].copy_from_slice(b"STAT");
                reply[4..8].copy_from_slice(&0u32.to_le_bytes());
                rec.write_all(&reply).unwrap();
            }
            got
        });

        assert_eq!(ipc.run_command(MinadbdCommand::NoOp).await.unwrap(), 0);
        assert_eq!(ipc.run_command(MinadbdCommand::WipeData).await.unwrap(), 0);
        assert_eq!(peer.join().unwrap(), vec![9, 8]);
        drop(min);
    }
}

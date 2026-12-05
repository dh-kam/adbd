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
use std::time::Duration;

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
use tokio::sync::{mpsc, oneshot};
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

    /// Off-device test mode only: when `/dev/fuse` cannot be mounted, stream the package into
    /// this file instead of failing with `kMinadbdFuseStartError` (6). Also allows running
    /// without `--socket_fd`. Never used by recovery.
    #[arg(long, alias = "fallback_output")]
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

/// AOSP `MinadbdErrorCode` (minadbd/include/minadbd/types.h).
const EXIT_ARGUMENTS_PARSING_ERROR: i32 = 1;
const EXIT_SOCKET_IO_ERROR: i32 = 2;
const EXIT_MESSAGE_FORMAT_ERROR: i32 = 3;
/// `kMinadbdAdbVersionError` — host only knows legacy `sideload:`.
const EXIT_ADB_VERSION_ERROR: i32 = 4;
const EXIT_HOST_COMMAND_ARGUMENT_ERROR: i32 = 5;
const EXIT_FUSE_START_ERROR: i32 = 6;
/// `kMinadbdHostSocketIOError` — writing to (or reading from) the host stream failed.
const EXIT_HOST_SOCKET_IO_ERROR: i32 = 10;

/// AOSP sideload parameter limits (prevents 32-bit truncation, 8-digit block-index overflow,
/// and oversized Recovery ramdisk caches).
const MIN_SIDELOAD_BLOCK_SIZE: u32 = 4096;
const MAX_SIDELOAD_BLOCK_SIZE: u32 = 4 * 1024 * 1024; // 4 MiB
/// AOSP `fuse_sideload.cpp` refuses files with more than `1 << 18` blocks (bounds the per-block
/// SHA-256 table used to detect a host changing blocks after signature verification).
const MAX_SIDELOAD_BLOCKS: u64 = adbd::fuse_sideload::MAX_FILE_BLOCKS;
const MAX_FUSE_CACHE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB total cache budget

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

/// Why a `COMD`/`STAT` exchange with recovery failed, mapped to the AOSP exit code.
#[derive(Debug)]
enum IpcFailure {
    /// Write/read error or EOF on `socket_fd` (`kMinadbdSocketIOError`).
    SocketIo(io::Error),
    /// Reply without the `STAT` prefix (`kMinadbdMessageFormatError`).
    MessageFormat([u8; MINADBD_MESSAGE_SIZE]),
}

impl std::fmt::Display for IpcFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcFailure::SocketIo(e) => write!(f, "socket I/O error: {e}"),
            IpcFailure::MessageFormat(m) => write!(f, "failed to parse status in {m:02x?}"),
        }
    }
}

impl IpcFailure {
    fn exit_code(&self) -> i32 {
        match self {
            IpcFailure::SocketIo(_) => EXIT_SOCKET_IO_ERROR,
            IpcFailure::MessageFormat(_) => EXIT_MESSAGE_FORMAT_ERROR,
        }
    }
}

/// Write `COMD`+`cmd` (u32 LE) to recovery and block until the 8-byte `STAT`+status reply.
fn try_send_command(fd: RawFd, cmd: MinadbdCommand) -> Result<u32, IpcFailure> {
    let mut msg = [0u8; MINADBD_MESSAGE_SIZE];
    msg[..4].copy_from_slice(MINADBD_COMMAND_PREFIX);
    msg[4..].copy_from_slice(&(cmd as u32).to_le_bytes());
    write_all_fd(fd, &msg).map_err(IpcFailure::SocketIo)?;

    let mut reply = [0u8; MINADBD_MESSAGE_SIZE];
    read_exact_fd(fd, &mut reply).map_err(IpcFailure::SocketIo)?;
    if &reply[..4] != MINADBD_STATUS_PREFIX {
        return Err(IpcFailure::MessageFormat(reply));
    }
    let status = u32::from_le_bytes(reply[4..].try_into().unwrap());
    debug!(?cmd, status, "recovery answered minadbd command");
    Ok(status)
}

/// Like AOSP `WriteCommandToFd` + `WaitForCommandStatus`: a broken recovery socket or a malformed
/// status message is fatal and terminates minadbd with `kMinadbdSocketIOError` (2) /
/// `kMinadbdMessageFormatError` (3), so recovery notices instead of the two sides desyncing.
fn send_command(fd: RawFd, cmd: MinadbdCommand) -> io::Result<u32> {
    match try_send_command(fd, cmd) {
        Ok(status) => Ok(status),
        Err(f) => {
            error!(?cmd, "recovery IPC failed: {f}; exiting");
            std::process::exit(f.exit_code());
        }
    }
}

/// Serialized IPC channel to `recovery` over `--socket_fd`, ensuring at most one `COMD`/`STAT`
/// exchange is ever in flight at a time.
#[derive(Debug)]
struct RecoveryIpc {
    fd: RawFd,
    lock: Arc<tokio::sync::Mutex<()>>,
}

/// In-flight recovery `COMD`. The `socket_fd` mutex guard lives in the OS thread doing the
/// exchange, so it is held until the `STAT` reply arrives even if the waiting session is aborted
/// (e.g. replaced by a new USB `CNXN`) — a later command can never interleave with it.
struct PendingRecoveryCommand {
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
        }))
    }

    /// Acquire exclusive access to `socket_fd` and spawn a dedicated OS thread for `COMD`/`STAT`.
    async fn start_command(&self, cmd: MinadbdCommand) -> PendingRecoveryCommand {
        let guard = self.lock.clone().lock_owned().await;
        let fd = self.fd;
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            let res = send_command(fd, cmd);
            drop(guard);
            let _ = tx.send(res);
        });
        PendingRecoveryCommand { rx }
    }

    async fn run_command(&self, cmd: MinadbdCommand) -> io::Result<u32> {
        self.start_command(cmd).await.wait().await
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
    /// AOSP `get_connection_string()` payload sent in our `CNXN` reply.
    banner: Vec<u8>,
}

/// AOSP `INITIAL_DELAYED_ACK_BYTES` (adb.h): the receive window granted in the `OKAY` answering
/// an `OPEN` when delayed acks are in use.
const INITIAL_DELAYED_ACK_BYTES: u32 = 32 * 1024 * 1024;

/// AOSP `adb_device_banner` as set by minadbd `main()`.
fn device_banner(rescue: bool) -> &'static str {
    if rescue { "rescue" } else { "sideload" }
}

/// AOSP `get_connection_string()` for a device build: minadbd links libadbd unmodified, so the
/// `CNXN` banner carries the same `ro.product.*` properties and the device
/// `supported_features()` (which always includes `delayed_ack`) as adbd.
fn connection_string(rescue: bool, name: &str, model: &str, device: &str) -> String {
    format!(
        "{}::ro.product.name={name};ro.product.model={model};ro.product.device={device};features={}",
        device_banner(rescue),
        adb_proto::features::HOST_FEATURES.join(",")
    )
}

/// Read the banner properties (empty when unset, like `GetProperty(prop, "")`) and build the
/// connection string. Like AOSP `send_connect` (LOG(FATAL)), a banner over `MAX_PAYLOAD_V1`
/// is refused: CNXN payloads are limited before the peer's max payload is known.
async fn build_connection_banner(rescue: bool) -> Result<Vec<u8>, String> {
    let prop = |k: &'static str| async move {
        adbd::android_os::get_android_property(k)
            .await
            .unwrap_or_default()
    };
    let banner = connection_string(
        rescue,
        &prop("ro.product.name").await,
        &prop("ro.product.model").await,
        &prop("ro.product.device").await,
    );
    if banner.len() > adb_proto::MAX_PAYLOAD_V1 as usize {
        return Err(format!(
            "Connection banner is too long (length = {})",
            banner.len()
        ));
    }
    Ok(banner.into_bytes())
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
    /// AOSP `atransport::SupportsDelayedAck()`: the host's CNXN advertised `delayed_ack` (and
    /// we always do, like a device build of libadbd).
    delayed_ack: bool,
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

    /// `OKAY` acknowledging `acked` received bytes (AOSP `send_ready(..., bytes_flushed)`);
    /// the byte count is only carried when delayed acks are in use.
    async fn okay(&mut self, local: u32, peer: u32, acked: u32) -> io::Result<()> {
        let ack = self.delayed_ack.then_some(acked);
        let p = Packet::okay(local, peer, ack, self.skip_checksum);
        self.send(&p).await
    }

    /// `OKAY` answering an `OPEN` (AOSP `handle_packet` A_OPEN: `INITIAL_DELAYED_ACK_BYTES`
    /// window with delayed acks, otherwise a bare `OKAY`).
    async fn open_okay(&mut self, local: u32, peer: u32) -> io::Result<()> {
        self.okay(local, peer, INITIAL_DELAYED_ACK_BYTES).await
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
        Packet::cnxn(version, max_payload, self.cfg.banner.clone())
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
        delayed_ack: false,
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
        s.delayed_ack = adb_proto::features::DeviceBanner::parse(&p.payload)
            .features
            .contains(adb_proto::features::FEATURE_DELAYED_ACK);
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
        s.open_okay(local_id, peer_id).await?;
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
            s.open_okay(local_id, peer_id).await?;
            let value = rescue_getprop(prop).await;
            if let Err(e) = s.write_data(local_id, peer_id, value.as_bytes()).await {
                // AOSP `RescueGetpropHostService`: exit(kMinadbdHostSocketIOError).
                error!("rescue-getprop reply failed: {e}");
                return Ok(Next::Exit(EXIT_HOST_SOCKET_IO_ERROR));
            }
            // AOSP `RescueGetpropHostService`: after writing the reply, ping recovery with
            // `kNoOp` (the only heartbeat) so its 300 s rescue idle timeout resets.
            if let Some(Err(e)) = run_command(s.cfg.ipc.as_ref(), MinadbdCommand::NoOp).await {
                warn!("rescue-getprop NoOp heartbeat failed: {e}");
            }
            s.close(local_id, peer_id).await?;
            return Ok(Next::Continue);
        }
        if let Some(args) = dest.strip_prefix("rescue-install:") {
            // AOSP `RescueInstallHostService`: exit(result) on any failure (incl. host I/O).
            return sideload_service(s, local_id, peer_id, args, true).await;
        }
        if let Some(args) = dest.strip_prefix("rescue-wipe:") {
            return match rescue_wipe(s, local_id, peer_id, args).await {
                Ok(next) => Ok(next),
                Err(e) => {
                    warn!("rescue-wipe failed (continuing rescue session): {e}");
                    Ok(Next::Continue)
                }
            };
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
        // AOSP `SideloadHostService` always exits after serving one install.
        return match sideload_service(s, local_id, peer_id, args, false).await? {
            Next::Exit(code) => Ok(Next::Exit(code)),
            Next::Continue => Ok(Next::Exit(0)),
        };
    }

    s.close(0, peer_id).await?;
    Ok(Next::Continue)
}

const RESCUE_BATTERY_LEVEL_PROP: &str = "rescue.battery_level";

/// AOSP `RescueGetpropHostService` allow-list (a sorted `std::set`, so dump order matches).
const RESCUE_GETPROP_ALLOWED: &[&str] = &[
    RESCUE_BATTERY_LEVEL_PROP,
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

/// AOSP `GetBatteryInfo().capacity` as reported by the health HAL; recovery's default health
/// implementation reads the kernel power_supply class. Like AOSP, an unknown capacity is
/// reported as a fake 100.
fn battery_capacity() -> i32 {
    battery_capacity_from(std::path::Path::new("/sys/class/power_supply")).unwrap_or(100)
}

fn battery_capacity_from(dir: &std::path::Path) -> Option<i32> {
    let mut entries: Vec<_> = std::fs::read_dir(dir).ok()?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    entries.into_iter().find_map(|e| {
        let p = e.path();
        let ty = std::fs::read_to_string(p.join("type")).ok()?;
        if ty.trim() != "Battery" {
            return None;
        }
        std::fs::read_to_string(p.join("capacity"))
            .ok()?
            .trim()
            .parse::<i32>()
            .ok()
    })
}

async fn query_rescue_prop(key: &str) -> String {
    if key == RESCUE_BATTERY_LEVEL_PROP {
        return tokio::task::spawn_blocking(battery_capacity)
            .await
            .unwrap_or(100)
            .to_string();
    }
    adbd::android_os::get_android_property(key)
        .await
        .unwrap_or_default()
}

async fn rescue_getprop(prop: &str) -> String {
    let mut result = String::new();
    if prop.is_empty() {
        for key in RESCUE_GETPROP_ALLOWED {
            let v = query_rescue_prop(key).await;
            if !v.is_empty() {
                result.push_str(&format!("[{key}]: [{v}]\n"));
            }
        }
    } else if RESCUE_GETPROP_ALLOWED.contains(&prop) {
        result = query_rescue_prop(prop).await;
        result.push('\n');
    }
    if result.is_empty() {
        result.push('\n');
    }
    result
}

/// Upper bound on the `rescue-wipe` reply padding (AOSP has none; adb sends 8). Keeps a hostile
/// host from making minadbd allocate gigabytes.
const MAX_WIPE_MESSAGE_SIZE: usize = 64 * 1024;

/// Parse `userdata:<message-size>` like AOSP `WipeDeviceService` (both fields required).
fn parse_wipe_args(args: &str) -> Option<usize> {
    let (target, size) = args.split_once(':')?;
    if target != "userdata" || size.contains(':') {
        return None;
    }
    // android::base::ParseUint: decimal digits only (no sign).
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    size.parse::<usize>()
        .ok()
        .filter(|n| *n >= SERVICES_EXIT_SUCCESS.len() && *n <= MAX_WIPE_MESSAGE_SIZE)
}

/// `rescue-wipe:userdata:<message-size>` (AOSP `WipeDeviceService`).
async fn rescue_wipe(s: &mut Session, local_id: u32, peer_id: u32, args: &str) -> io::Result<Next> {
    let Some(message_size) = parse_wipe_args(args) else {
        // AOSP: exit(kMinadbdHostCommandArgumentError).
        error!(args, "Failed to parse wipe device command arguments");
        let _ = s.close(0, peer_id).await;
        return Ok(Next::Exit(EXIT_HOST_COMMAND_ARGUMENT_ERROR));
    };
    s.open_okay(local_id, peer_id).await?;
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
    if let Err(e) = s.write_data(local_id, peer_id, &response).await {
        // AOSP `WipeDeviceService`: exit(kMinadbdHostSocketIOError).
        error!("rescue-wipe reply failed: {e}");
        return Ok(Next::Exit(EXIT_HOST_SOCKET_IO_ERROR));
    }
    s.close(local_id, peer_id).await?;
    Ok(Next::Continue)
}

/// Parse `<file_size>:<block_size>`. Errors carry the AOSP exit code: malformed arguments are
/// `kMinadbdHostCommandArgumentError` (5, `RunAdbFuseSideload`), out-of-range block size / block
/// count are rejected by `run_fuse_sideload` → `kMinadbdFuseStartError` (6).
fn parse_sideload_args(args: &str) -> Result<(u64, u32), (i32, &'static str)> {
    let bad = |m| (EXIT_HOST_COMMAND_ARGUMENT_ERROR, m);
    let pieces: Vec<&str> = args.split(':').collect();
    if pieces.len() != 2 {
        return Err(bad("expected <file_size>:<block_size>"));
    }
    let file_size: u64 = pieces[0]
        .parse()
        .ok()
        .filter(|v| *v > 0 && *v <= i64::MAX as u64)
        .ok_or(bad("invalid file_size"))?;
    let block_size: u32 = pieces[1]
        .parse()
        .ok()
        .filter(|v| *v > 0 && *v <= i32::MAX as u32)
        .ok_or(bad("invalid block_size"))?;
    if !(MIN_SIDELOAD_BLOCK_SIZE..=MAX_SIDELOAD_BLOCK_SIZE).contains(&block_size) {
        return Err((EXIT_FUSE_START_ERROR, "block_size must be in 4096..=4194304"));
    }
    if file_size.div_ceil(block_size as u64) > MAX_SIDELOAD_BLOCKS {
        return Err((EXIT_FUSE_START_ERROR, "file has too many blocks (> 1 << 18)"));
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
///
/// Returns `Next::Exit(code)` where AOSP `exit()`s (bad arguments, FUSE start failure).
async fn sideload_service(
    s: &mut Session,
    local_id: u32,
    peer_id: u32,
    args: &str,
    rescue: bool,
) -> io::Result<Next> {
    let (file_size, block_size) = match parse_sideload_args(args) {
        Ok(v) => v,
        Err((code, why)) => {
            error!(args, "bad sideload-host arguments: {why}");
            let _ = s.close(0, peer_id).await;
            return Ok(Next::Exit(code));
        }
    };
    info!(file_size, block_size, "sideload-host file size / block size");

    let mount_point = s.cfg.mount_point.clone();
    let res = match mount_dev_fuse_readonly_with_max_read(&mount_point, block_size) {
        Ok(fuse_fd) => {
            s.open_okay(local_id, peer_id).await?;
            info!(
                ?mount_point,
                "mounted pure-Rust /dev/fuse sideload filesystem"
            );
            serve_fuse_sideload(s, local_id, peer_id, fuse_fd, file_size, block_size).await
        }
        Err(e) => match s.cfg.fallback_output.clone() {
            Some(out_path) => {
                s.open_okay(local_id, peer_id).await?;
                warn!(
                    ?mount_point,
                    "cannot mount /dev/fuse ({e}); test mode: streaming into {out_path:?}"
                );
                serve_fallback_sideload(s, local_id, peer_id, &out_path, file_size, block_size)
                    .await
            }
            None => {
                // AOSP `RunAdbFuseSideload`: "Failed to start fuse" -> kMinadbdFuseStartError.
                error!(?mount_point, "Failed to start fuse: {e}");
                let _ = s.close(0, peer_id).await;
                return Ok(Next::Exit(EXIT_FUSE_START_ERROR));
            }
        },
    };

    let install_ok = match res {
        Ok(ok) => ok,
        Err(e) => {
            // The host stream/transport failed mid-transfer. In AOSP the FUSE reads fail, the
            // install fails, and the final DONEDONE/FAILFAIL write to the (now closed) host
            // socket fails: `RunAdbFuseSideload` returns kMinadbdHostSocketIOError, which both
            // `SideloadHostService` and `RescueInstallHostService` pass to exit().
            error!("sideload transfer from host failed: {e}");
            let _ = s.close(local_id, peer_id).await;
            return Ok(Next::Exit(EXIT_HOST_SOCKET_IO_ERROR));
        }
    };

    // AOSP: sideload mode always reports DONEDONE; rescue mode reports FAILFAIL on failure.
    let msg = if !rescue || install_ok {
        SERVICES_EXIT_SUCCESS
    } else {
        SERVICES_EXIT_FAILURE
    };
    if let Err(e) = s.write_data(local_id, peer_id, msg).await {
        error!("failed to report the sideload result to the host: {e}");
        return Ok(Next::Exit(EXIT_HOST_SOCKET_IO_ERROR));
    }
    let _ = s.close(local_id, peer_id).await;
    Ok(Next::Continue)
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
    // If this future is dropped (session aborted by a new CNXN) the FUSE filesystem must not
    // outlive it: fail further block reads and lazily unmount so the FUSE thread exits.
    struct FuseAbortGuard {
        mount_point: PathBuf,
        aborted: Arc<AtomicBool>,
        armed: bool,
    }
    impl Drop for FuseAbortGuard {
        fn drop(&mut self) {
            if self.armed {
                self.aborted.store(true, Ordering::Release);
                detach_unmount(&self.mount_point);
            }
        }
    }
    let mut abort_guard = FuseAbortGuard {
        mount_point: mount_point.clone(),
        aborted: aborted.clone(),
        armed: true,
    };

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
    }

    teardown_fuse(&mount_point, fuse_thread).await;
    abort_guard.armed = false;

    if let Some(e) = failure {
        error!("sideload transport failure: {e}");
        return Err(e);
    }
    Ok(install_ok)
}

/// Off-device test mode (`--fallback_output` only): stream the whole package into the given
/// file, then ask recovery (if any) to install.
async fn serve_fallback_sideload(
    s: &mut Session,
    local_id: u32,
    peer_id: u32,
    out_path: &std::path::Path,
    file_size: u64,
    block_size: u32,
) -> io::Result<bool> {
    let mut out_file = std::fs::File::create(out_path)?;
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
                s.okay(local_id, peer_id, pkt.payload.len() as u32).await?;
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
    // AOSP minadbd `main`: `--socket_fd` is mandatory (exit 1 when missing/unparsable) and must
    // be an open descriptor (exit 2 otherwise). Only the off-device test mode
    // (`--fallback_output`) may run without a recovery socket.
    match cli.socket_fd {
        Some(fd) => {
            // SAFETY: F_GETFD only queries descriptor flags.
            if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD, 0) } == -1 {
                error!("Failed to get minadbd socket (fd {fd})");
                std::process::exit(EXIT_SOCKET_IO_ERROR);
            }
        }
        None if cli.fallback_output.is_some() => {
            warn!("no --socket_fd: off-device test mode, recovery commands are not sent");
        }
        None => {
            error!("minadbd requires --socket_fd");
            std::process::exit(EXIT_ARGUMENTS_PARSING_ERROR);
        }
    }
    let ipc = RecoveryIpc::new(cli.socket_fd);
    let banner = match build_connection_banner(cli.rescue).await {
        Ok(b) => b,
        Err(e) => {
            // AOSP `send_connect`: LOG(FATAL).
            error!("{e}");
            std::process::abort();
        }
    };
    let cfg = Arc::new(Config {
        banner,
        mount_point: cli.mount_point.clone(),
        fallback_output: cli.fallback_output.clone(),
        ipc: ipc.clone(),
        rescue: cli.rescue,
    });

    let finish = |res: io::Result<Next>| match res {
        Ok(Next::Continue) | Ok(Next::Exit(0)) => {}
        Ok(Next::Exit(code)) => std::process::exit(code),
        // Host transport I/O failure while serving the host (AOSP: the service's write to the
        // host socket fails -> exit(kMinadbdHostSocketIOError)).
        Err(e) => {
            error!("minadbd session failed: {e}");
            std::process::exit(EXIT_HOST_SOCKET_IO_ERROR);
        }
    };

    if let Some(ref tcp_addr) = cli.tcp {
        let listener = match TcpListener::bind(tcp_addr).await {
            Ok(l) => l,
            Err(e) => {
                error!("minadbd failed to bind TCP {tcp_addr}: {e}");
                std::process::exit(EXIT_HOST_SOCKET_IO_ERROR);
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
        assert_eq!(MAX_SIDELOAD_BLOCKS, 1 << 18, "AOSP fuse_sideload block limit");
        assert!(parse_sideload_args(&format!("{}:4096", MAX_SIDELOAD_BLOCKS * 4096)).is_ok());

        // AOSP exit codes: malformed -> kMinadbdHostCommandArgumentError (5); range violations
        // rejected by run_fuse_sideload -> kMinadbdFuseStartError (6).
        for bad in ["", "1", "x:4096", "1024:", "0:65536", "-1:4096", "65536:65536:extra", "1:0"] {
            assert_eq!(parse_sideload_args(bad).unwrap_err().0, 5, "{bad:?}");
        }
        for bad in ["1024:4095", "65536:8388608", &format!("{too_many_blocks}:4096")] {
            assert_eq!(parse_sideload_args(bad).unwrap_err().0, 6, "{bad:?}");
        }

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

    #[test]
    fn connection_string_matches_aosp_format() {
        let b = connection_string(false, "n", "m", "d");
        assert_eq!(
            b,
            format!(
                "sideload::ro.product.name=n;ro.product.model=m;ro.product.device=d;features={}",
                adb_proto::features::HOST_FEATURES.join(",")
            )
        );
        assert!(connection_string(true, "", "", "").starts_with("rescue::ro.product.name=;"));
        assert!(b.ends_with(",delayed_ack"), "device supported_features() ends with delayed_ack");
        assert!(b.len() <= adb_proto::MAX_PAYLOAD_V1 as usize);
        assert_eq!(EXIT_HOST_SOCKET_IO_ERROR, 10);
    }

    #[test]
    fn rescue_wipe_requires_both_fields() {
        assert_eq!(parse_wipe_args("userdata:8"), Some(8));
        assert_eq!(parse_wipe_args("userdata:16"), Some(16));
        for bad in ["userdata", "", "userdata:", "userdata:7", "cache:8", "userdata:8:x", "userdata:+8", "userdata:-8"] {
            assert_eq!(parse_wipe_args(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn rescue_getprop_allow_list_has_battery_level() {
        assert!(RESCUE_GETPROP_ALLOWED.contains(&"rescue.battery_level"));
        let mut sorted = RESCUE_GETPROP_ALLOWED.to_vec();
        sorted.sort();
        assert_eq!(sorted, RESCUE_GETPROP_ALLOWED, "std::set iteration order");

        let dir = std::env::temp_dir().join(format!("minadbd_ps_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ac")).unwrap();
        std::fs::write(dir.join("ac/type"), "Mains\n").unwrap();
        assert_eq!(battery_capacity_from(&dir), None);
        std::fs::create_dir_all(dir.join("battery")).unwrap();
        std::fs::write(dir.join("battery/type"), "Battery\n").unwrap();
        std::fs::write(dir.join("battery/capacity"), "42\n").unwrap();
        assert_eq!(battery_capacity_from(&dir), Some(42));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_ipc_failures_map_to_aosp_exit_codes() {
        use std::os::fd::AsRawFd;
        // Bad STAT prefix -> kMinadbdMessageFormatError (3).
        let (mut rec, min) = std::os::unix::net::UnixStream::pair().unwrap();
        rec.write_all(b"XXXX\0\0\0\0").unwrap();
        let err = try_send_command(min.as_raw_fd(), MinadbdCommand::NoOp).unwrap_err();
        assert_eq!(err.exit_code(), 3);
        // EOF -> kMinadbdSocketIOError (2).
        drop(rec);
        let err = try_send_command(min.as_raw_fd(), MinadbdCommand::NoOp).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}

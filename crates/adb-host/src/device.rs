use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use adb_proto::{
    A_VERSION, A_VERSION_SKIP_CHECKSUM, AUTH_RSAPUBLICKEY, AUTH_SIGNATURE, AUTH_TOKEN, AdbKeyPair,
    AdbTlsIdentity, Command, DeviceBanner, HOST_FEATURES, MAX_PAYLOAD, Packet, build_host_banner,
};
use adb_transport::{PacketReader, PacketWriter};
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::{debug, trace, warn};

use crate::error::{HostError, Result};
use crate::scheduler::TxScheduler;

/// Host-side per-stream receive window advertised in `delayed_ack` mode (256 KiB).
///
/// Sized above USB 2.0/3.0 and Gigabit BDP to sustain full line-rate bulk throughput
/// while bounding in-flight bytes inside stock `adbd`'s FIFO output queue (preventing
/// bufferbloat and keeping concurrent RPC tail latency low!).
pub const HOST_DELAYED_ACK_WINDOW: u32 = 256 * 1024;

/// Replenish `delayed_ack` credits once at least 25% of the window has been drained (64 KiB)
/// so the peer always retains >= 192 KiB of credit with zero pipeline stalls.
const DELAYED_ACK_REPLENISH_THRESHOLD: u32 = HOST_DELAYED_ACK_WINDOW / 4;

/// Read buffer size when pumping from local TCP sockets into ADB streams.
const TCP_PUMP_BUF_SIZE: usize = 256 * 1024;

/// Transport type tag for `adb devices` filtering (`-d` / `-e`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Usb,
    Local,
}

/// Device connection state matching `adb devices` & AOSP `adb_host.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Device,
    Unauthorized,
    Offline,
    NoPermissions,
    Recovery,
    Sideload,
    Rescue,
    Bootloader,
    Detached,
    /// AOSP `kCsConnecting`.
    Connecting,
    /// AOSP `kCsAuthorizing`: AUTH token received, signing with our keys.
    Authorizing,
    /// AOSP `kCsHost` (the peer's banner says `host`).
    Host,
}

impl DeviceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Unauthorized => "unauthorized",
            Self::Offline => "offline",
            Self::NoPermissions => "no permissions",
            Self::Recovery => "recovery",
            Self::Sideload => "sideload",
            Self::Rescue => "rescue",
            Self::Bootloader => "bootloader",
            Self::Detached => "detached",
            Self::Connecting => "connecting",
            Self::Authorizing => "authorizing",
            Self::Host => "host",
        }
    }

    /// AOSP `to_string(ConnectionState)`: like [`Self::as_str`] but `no permissions` carries the
    /// udev help text (`UsbNoPermissionsShortHelpText()`).
    pub fn display(self) -> String {
        match self {
            Self::NoPermissions => crate::error::usb_no_permissions_short_help_text(),
            other => other.as_str().to_string(),
        }
    }

    pub(crate) fn to_u8(self) -> u8 {
        self as u8
    }

    pub(crate) fn from_u8(v: u8) -> Self {
        const ALL: [DeviceState; 12] = [
            DeviceState::Device,
            DeviceState::Unauthorized,
            DeviceState::Offline,
            DeviceState::NoPermissions,
            DeviceState::Recovery,
            DeviceState::Sideload,
            DeviceState::Rescue,
            DeviceState::Bootloader,
            DeviceState::Detached,
            DeviceState::Connecting,
            DeviceState::Authorizing,
            DeviceState::Host,
        ];
        ALL.get(v as usize).copied().unwrap_or(DeviceState::Offline)
    }

    pub fn from_banner_connection_type(conn_type: &str) -> Self {
        match conn_type {
            "recovery" => Self::Recovery,
            "sideload" => Self::Sideload,
            "rescue" => Self::Rescue,
            "bootloader" => Self::Bootloader,
            "device" => Self::Device,
            // AOSP `parse_banner`: any other connection type is `kCsHost`.
            _ => Self::Host,
        }
    }

    pub fn is_online(self) -> bool {
        matches!(
            self,
            Self::Device
                | Self::Recovery
                | Self::Rescue
                | Self::Sideload
                | Self::Bootloader
                | Self::Host
        )
    }

    pub fn to_proto(self) -> adb_proto::proto::ConnectionState {
        use adb_proto::proto::ConnectionState;
        match self {
            Self::Device => ConnectionState::Device,
            Self::Unauthorized => ConnectionState::Unauthorized,
            Self::Offline => ConnectionState::Offline,
            Self::NoPermissions => ConnectionState::Nopermission,
            Self::Recovery => ConnectionState::Recovery,
            Self::Sideload => ConnectionState::Sideload,
            Self::Rescue => ConnectionState::Rescue,
            Self::Bootloader => ConnectionState::Bootloader,
            Self::Detached => ConnectionState::Detached,
            Self::Connecting => ConnectionState::Connecting,
            Self::Authorizing => ConnectionState::Authorizing,
            Self::Host => ConnectionState::Host,
        }
    }
}

/// Device-initiated `OPEN` request (used for `adb reverse`).
#[derive(Debug)]
pub struct IncomingOpen {
    pub remote_id: u32,
    pub destination: String,
    pub peer_delayed_ack_bytes: u32,
}

/// Configuration for a `DeviceSession` handshake.
#[derive(Clone)]
pub struct HandshakeConfig {
    pub enable_delayed_ack: bool,
    pub enable_tls: bool,
    pub require_tls: bool,
    pub pinned_server_fingerprint: Option<String>,
    pub max_payload: u32,
    pub keypair: Option<Arc<AdbKeyPair>>,
    pub user_host: String,
    pub handshake_timeout: Duration,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self {
            enable_delayed_ack: true,
            enable_tls: true,
            require_tls: false,
            pinned_server_fingerprint: None,
            max_payload: MAX_PAYLOAD,
            keypair: None,
            user_host: adb_proto::auth::default_user_host(),
            handshake_timeout: Duration::from_secs(15),
        }
    }
}

/// TLS 1.3 client config offering every candidate key; the device's AOSP CA hints
/// (`O=AdbKey-0, CN=<sha256>`) select the matching one (e.g. an `ADB_VENDOR_KEYS` key).
fn build_host_tls_config(
    keypairs: &[Arc<AdbKeyPair>],
    pinned_fingerprint: Option<String>,
) -> Result<Arc<rustls::ClientConfig>> {
    let mut identities = Vec::with_capacity(keypairs.len());
    for kp in keypairs {
        identities.push((kp.to_public_key("adb"), AdbTlsIdentity::from_keypair(kp)?));
    }
    // AOSP Android 11+ wireless debugging mandates TLS 1.3 exclusively.
    Ok(adb_proto::make_adb_client_tls_config_multi(
        &identities,
        pinned_fingerprint,
        true,
    )?)
}

async fn build_host_tls_config_async(
    keypairs: Vec<Arc<AdbKeyPair>>,
    pinned_fingerprint: Option<String>,
) -> Result<Arc<rustls::ClientConfig>> {
    tokio::task::spawn_blocking(move || build_host_tls_config(&keypairs, pinned_fingerprint))
        .await
        .map_err(|e| HostError::Other(format!("TLS config task failed: {e}")))?
}

fn load_candidate_keys(primary: &Option<Arc<AdbKeyPair>>) -> Result<Vec<Arc<AdbKeyPair>>> {
    let mut keys: Vec<Arc<AdbKeyPair>> = Vec::new();
    if let Some(k) = primary {
        keys.push(k.clone());
    }
    for k in AdbKeyPair::load_all_host_keys() {
        let pubkey = k.public_key();
        if !keys.iter().any(|existing| existing.public_key() == pubkey) {
            keys.push(Arc::new(k));
        }
    }
    if keys.is_empty() {
        keys.push(Arc::new(AdbKeyPair::load_or_create_default()?));
    }
    Ok(keys)
}

async fn load_candidate_keys_async(
    primary: Option<Arc<AdbKeyPair>>,
) -> Result<Vec<Arc<AdbKeyPair>>> {
    tokio::task::spawn_blocking(move || load_candidate_keys(&primary))
        .await
        .map_err(|e| HostError::Other(format!("key loading task failed: {e}")))?
}

/// Flow-control state for the send side of a single ADB stream.
struct SendWindow {
    delayed_ack: bool,
    /// In `delayed_ack` mode: available send bytes.
    /// In legacy mode: 1 if we may send a WRTE packet, 0 if awaiting OKAY.
    available: AtomicU32,
    closed: AtomicBool,
    notify: Notify,
}

impl SendWindow {
    fn new(delayed_ack: bool, initial_credit: Option<u32>) -> Self {
        let initial = if delayed_ack {
            initial_credit.unwrap_or(adb_proto::INITIAL_DELAYED_ACK_BYTES)
        } else {
            1
        };
        Self {
            delayed_ack,
            available: AtomicU32::new(initial),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    /// Credit more bytes (or 1 packet permit in legacy mode) upon receiving `OKAY`.
    /// Uses saturating CAS addition so a rogue peer cannot overflow `u32` and wrap credit to 0.
    fn add_credit(&self, ack_bytes: Option<u32>) {
        if self.delayed_ack {
            let add = ack_bytes.unwrap_or(0);
            if add > 0 {
                let mut cur = self.available.load(Ordering::Acquire);
                loop {
                    let next = cur.saturating_add(add);
                    match self.available.compare_exchange_weak(
                        cur,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
                self.notify.notify_waiters();
            }
        } else {
            self.available.store(1, Ordering::Release);
            self.notify.notify_waiters();
        }
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Reserve up to `want` bytes (or 1 packet permit in legacy mode).
    /// Registers & enables `Notified` BEFORE inspecting atomics to prevent lost wakeups.
    async fn acquire(&self, want: u32, max_payload: u32) -> Result<u32> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.closed.load(Ordering::Acquire) {
                return Err(HostError::StreamClosed("remote closed stream".into()));
            }
            let cur = self.available.load(Ordering::Acquire);
            if cur > 0 {
                if self.delayed_ack {
                    let take = want.min(cur).min(max_payload);
                    if self
                        .available
                        .compare_exchange_weak(
                            cur,
                            cur - take,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        )
                        .is_ok()
                    {
                        return Ok(take);
                    }
                    continue;
                } else if self
                    .available
                    .compare_exchange_weak(cur, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Ok(want.min(max_payload));
                } else {
                    continue;
                }
            }
            notified.await;
        }
    }
}

enum StreamEntry {
    PendingOpen {
        reply: oneshot::Sender<Result<(u32, Arc<SendWindow>)>>,
        data_tx: mpsc::UnboundedSender<Bytes>,
        in_flight_rx_bytes: Arc<AtomicU32>,
    },
    Active {
        remote_id: u32,
        data_tx: mpsc::UnboundedSender<Bytes>,
        send_window: Arc<SendWindow>,
        in_flight_rx_bytes: Arc<AtomicU32>,
    },
}

#[derive(Default)]
struct SessionTasks {
    tx: Option<tokio::task::JoinHandle<()>>,
    rx: Option<tokio::task::JoinHandle<()>>,
    stopped: bool,
}

impl SessionTasks {
    fn stop_and_abort(&mut self) {
        self.stopped = true;
        if let Some(h) = self.tx.take() {
            h.abort();
        }
        if let Some(h) = self.rx.take() {
            h.abort();
        }
    }

    fn install(&mut self, tx: tokio::task::JoinHandle<()>, rx: tokio::task::JoinHandle<()>) {
        if self.stopped {
            tx.abort();
            rx.abort();
        } else {
            self.tx = Some(tx);
            self.rx = Some(rx);
        }
    }
}

struct SessionShared {
    serial: String,
    transport_id: u64,
    kind: DeviceKind,
    usb_path: Option<String>,
    banner: DeviceBanner,
    max_payload: u32,
    skip_checksum: bool,
    delayed_ack: bool,
    alive: AtomicBool,
    next_local_id: AtomicU32,
    tx_sched: Arc<TxScheduler>,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    tasks: std::sync::Mutex<SessionTasks>,
}

/// Active multiplexed session to a single Android device (`adbd`).
#[derive(Clone)]
pub struct DeviceSession {
    shared: Arc<SessionShared>,
}

/// Handle to an in-flight ADB handshake where `AUTH_RSAPUBLICKEY` has been sent and the
/// device is still waiting for the user to approve the "Allow USB debugging?" dialog.
///
/// The underlying reader task is never cancelled mid-packet (cancel-safe for both TCP and USB);
/// dropping this struct aborts the task and immediately releases the socket / USB interface.
pub struct PendingAuthApproval {
    rx: tokio::sync::oneshot::Receiver<Result<(DeviceSession, mpsc::Receiver<IncomingOpen>)>>,
    task: tokio::task::JoinHandle<()>,
}

impl PendingAuthApproval {
    /// Await final approval (device sends `CNXN`) or rejection / timeout.
    pub async fn wait(
        mut self,
    ) -> Result<(DeviceSession, mpsc::Receiver<IncomingOpen>)> {
        let res = (&mut self.rx)
            .await
            .map_err(|_| HostError::Unauthorized)?;
        // Task finished naturally; avoid aborting on Drop.
        res
    }
}

impl Drop for PendingAuthApproval {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Outcome of [`DeviceSession::connect_or_pending`].
pub enum ConnectOutcome {
    Online(DeviceSession, mpsc::Receiver<IncomingOpen>),
    PendingApproval(PendingAuthApproval),
}

/// STLS can only be honoured on a plain TCP link: TLS runs over the reunited `TcpStream`.
/// (vsock / `localfilesystem:` transports are refused rather than silently left in plaintext.)
fn supports_tls_upgrade(r: &PacketReader, w: &PacketWriter) -> bool {
    matches!((r, w), (PacketReader::Tcp(_), PacketWriter::Tcp(_)))
}

/// Grace period after sending `AUTH_RSAPUBLICKEY` before surfacing `DeviceState::Unauthorized`
/// while keeping the transport open in the background for live user approval.
const UNAUTHORIZED_GRACE: Duration = Duration::from_secs(2);

impl DeviceSession {
    /// Perform ADB `CNXN`/`AUTH` handshake over `(reader, writer)` and spawn the full-duplex multiplexer.
    ///
    /// Returns `(DeviceSession, mpsc::Receiver<IncomingOpen>)` where the receiver delivers
    /// device-initiated `OPEN` requests (for `adb reverse`).
    pub async fn connect(
        serial: String,
        transport_id: u64,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        writer: PacketWriter,
        config: HandshakeConfig,
    ) -> Result<(Self, mpsc::Receiver<IncomingOpen>)> {
        match Self::connect_or_pending(
            serial,
            transport_id,
            kind,
            usb_path,
            reader,
            writer,
            config,
        )
        .await?
        {
            ConnectOutcome::Online(s, rx) => Ok((s, rx)),
            ConnectOutcome::PendingApproval(_) => Err(HostError::Unauthorized),
        }
    }

    /// Perform ADB `CNXN`/`AUTH` handshake, returning [`ConnectOutcome::PendingApproval`] quickly
    /// if the device is awaiting interactive user confirmation so `adb devices` immediately lists
    /// it as `unauthorized` and promotes it live to `device` as soon as the user taps Allow.
    pub async fn connect_or_pending(
        serial: String,
        transport_id: u64,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        writer: PacketWriter,
        config: HandshakeConfig,
    ) -> Result<ConnectOutcome> {
        Self::connect_or_pending_with_progress(
            serial,
            transport_id,
            kind,
            usb_path,
            reader,
            writer,
            config,
            None,
        )
        .await
    }

    /// Like [`Self::connect_or_pending`], publishing AOSP handshake progress into `progress`
    /// (`DeviceState::Authorizing` once the device sends `AUTH(TOKEN)`).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_or_pending_with_progress(
        serial: String,
        transport_id: u64,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        mut writer: PacketWriter,
        config: HandshakeConfig,
        progress: Option<Arc<std::sync::atomic::AtomicU8>>,
    ) -> Result<ConnectOutcome> {
        let features: Vec<&str> = if config.enable_delayed_ack {
            HOST_FEATURES.to_vec()
        } else {
            HOST_FEATURES
                .iter()
                .copied()
                .filter(|&f| f != adb_proto::FEATURE_DELAYED_ACK)
                .collect()
        };
        let host_banner = build_host_banner(&features);
        let cnxn_pkt = Packet::cnxn(A_VERSION, config.max_payload, host_banner.into_bytes());
        writer.write_packet(&cnxn_pkt).await?;
        writer.flush().await?;

        let mut key_candidates: Option<Vec<Arc<AdbKeyPair>>> = None;
        let mut next_key_idx: usize = 0;
        let mut upgraded_to_tls = false;
        let mut rw = Some((reader, writer));

        let pre_pubkey_res = tokio::time::timeout(config.handshake_timeout, async {
            loop {
                let pkt = {
                    let (r, _) = rw.as_mut().unwrap();
                    r.read_packet().await?
                };
                match pkt.header.command {
                    Command::Cnxn => return Ok::<Option<Packet>, HostError>(Some(pkt)),
                    Command::Stls if kind == DeviceKind::Local && !upgraded_to_tls => {
                        if !config.enable_tls {
                            return Err(HostError::Other(
                                "device requested STLS upgrade while enable_tls=false".into(),
                            ));
                        }
                        if !rw.as_ref().is_some_and(|(r, w)| supports_tls_upgrade(r, w)) {
                            // Never acknowledge an upgrade we cannot perform (the device would
                            // switch to TLS and the handshake would hang), and never report the
                            // link as TLS-protected.
                            return Err(HostError::Other(format!(
                                "device {serial} requested STLS, but TLS is only supported on TCP transports"
                            )));
                        }
                        debug!(%serial, "received pre-CNXN STLS from device; upgrading to mTLS");
                        let (r, mut w) = rw.take().unwrap();
                        let stls_reply = Packet::stls(adb_proto::A_STLS_VERSION);
                        w.write_packet(&stls_reply).await?;
                        w.flush().await?;

                        let keys = match &mut key_candidates {
                            Some(k) => k,
                            None => key_candidates
                                .insert(load_candidate_keys_async(config.keypair.clone()).await?),
                        };
                        let tls_cfg = build_host_tls_config_async(
                            keys.clone(),
                            config.pinned_server_fingerprint.clone(),
                        )
                        .await?;

                        let (new_r, new_w) = match (r, w) {
                            (PacketReader::Tcp(tcp_r), PacketWriter::Tcp(tcp_w)) => {
                                let stream = adb_transport::reunite_tcp(tcp_r, tcp_w).map_err(|e| {
                                    HostError::Other(format!(
                                        "failed to reunite TCP stream for STLS: {e}"
                                    ))
                                })?;
                                let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                                let domain =
                                    rustls::pki_types::ServerName::try_from("localhost".to_string())
                                        .map_err(|e| {
                                            HostError::Other(format!("invalid TLS domain: {e}"))
                                        })?
                                        .to_owned();
                                let (tls_r, tls_w) =
                                    adb_transport::upgrade_tcp_to_tls(stream, connector, domain)
                                        .await?;
                                (PacketReader::Tls(tls_r), PacketWriter::Tls(tls_w))
                            }
                            _ => unreachable!("checked by supports_tls_upgrade"),
                        };
                        upgraded_to_tls = true;
                        rw = Some((new_r, new_w));
                        debug!(%serial, "mTLS (STLS) upgrade complete; awaiting device CNXN");
                    }
                    Command::Auth if pkt.header.arg0 == AUTH_TOKEN => {
                        if let Some(p) = &progress {
                            p.store(DeviceState::Authorizing.to_u8(), Ordering::Release);
                        }
                        let keys = match &mut key_candidates {
                            Some(k) => k,
                            None => key_candidates
                                .insert(load_candidate_keys_async(config.keypair.clone()).await?),
                        };

                        let (_, w) = rw.as_mut().unwrap();
                        if next_key_idx < keys.len() {
                            let sig = keys[next_key_idx].sign_token(&pkt.payload)?;
                            next_key_idx += 1;
                            let resp = Packet::auth(AUTH_SIGNATURE, sig, false);
                            w.write_packet(&resp).await?;
                            w.flush().await?;
                            debug!(%serial, key_index = next_key_idx - 1, "sent AUTH_SIGNATURE");
                        } else {
                            let pubkey = keys[0].encode_android_pubkey(&config.user_host)?;
                            let resp = Packet::auth(AUTH_RSAPUBLICKEY, pubkey, false);
                            w.write_packet(&resp).await?;
                            w.flush().await?;
                            debug!(%serial, "sent AUTH_RSAPUBLICKEY (waiting for device approval)");
                            return Ok(None);
                        }
                    }
                    other => {
                        debug!(%serial, ?other, "ignoring unexpected packet during handshake");
                    }
                }
            }
        })
        .await
        .map_err(|_| HostError::Other(format!("handshake timed out for device {serial}")))??;

        let (reader, writer) = rw.unwrap();
        if let Some(device_cnxn) = pre_pubkey_res {
            let (sess, inc_rx) = Self::finish_handshake(
                serial,
                transport_id,
                kind,
                usb_path,
                reader,
                writer,
                config,
                upgraded_to_tls,
                device_cnxn,
            )
            .await?;
            return Ok(ConnectOutcome::Online(sess, inc_rx));
        }

        // `AUTH_RSAPUBLICKEY` has been sent: wait in a dedicated task (so `read_packet` is NEVER
        // cancelled mid-read) for user approval, returning `PendingApproval` after a brief grace.
        // Like AOSP (`send_auth_response` → `kCsUnauthorized`), there is no approval deadline:
        // the transport stays `unauthorized` until the device approves, closes the link, or the
        // user disconnects / kills the server.
        let grace = UNAUTHORIZED_GRACE.min(config.handshake_timeout);
        let pubkey = match key_candidates.as_ref().and_then(|k| k.first()) {
            Some(k) => k.encode_android_pubkey(&config.user_host)?,
            None => return Err(HostError::Unauthorized),
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut reader = reader;
            let mut writer = writer;
            let res = async {
                loop {
                    let pkt = reader.read_packet().await?;
                    match pkt.header.command {
                        Command::Cnxn => return Ok::<Packet, HostError>(pkt),
                        Command::Auth if pkt.header.arg0 == AUTH_TOKEN => {
                            // AOSP: no more private keys to try → offer the public key again
                            // and stay unauthorized.
                            writer
                                .write_packet(&Packet::auth(AUTH_RSAPUBLICKEY, pubkey.clone(), false))
                                .await?;
                            writer.flush().await?;
                            debug!(%serial, "re-sent AUTH_RSAPUBLICKEY (still awaiting approval)");
                        }
                        other => {
                            debug!(%serial, ?other, "ignoring packet while awaiting approval");
                        }
                    }
                }
            }
            .await;
            let outcome = match res {
                Ok(device_cnxn) => {
                    Self::finish_handshake(
                        serial,
                        transport_id,
                        kind,
                        usb_path,
                        reader,
                        writer,
                        config,
                        upgraded_to_tls,
                        device_cnxn,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            let _ = tx.send(outcome);
        });

        match tokio::time::timeout(grace, &mut rx).await {
            Ok(Ok(Ok((sess, inc_rx)))) => Ok(ConnectOutcome::Online(sess, inc_rx)),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(HostError::Unauthorized),
            Err(_grace_elapsed) => Ok(ConnectOutcome::PendingApproval(PendingAuthApproval {
                rx,
                task,
            })),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_handshake(
        serial: String,
        transport_id: u64,
        kind: DeviceKind,
        usb_path: Option<String>,
        mut reader: PacketReader,
        mut writer: PacketWriter,
        config: HandshakeConfig,
        mut upgraded_to_tls: bool,
        device_cnxn: Packet,
    ) -> Result<(Self, mpsc::Receiver<IncomingOpen>)> {

        let peer_version = device_cnxn.header.arg0;
        let peer_max_payload = device_cnxn.header.arg1.max(adb_proto::MAX_PAYLOAD_V1);
        let max_payload = config.max_payload.min(peer_max_payload);
        let skip_checksum = peer_version >= A_VERSION_SKIP_CHECKSUM;
        let banner = DeviceBanner::parse(&device_cnxn.payload);
        let delayed_ack = config.enable_delayed_ack && banner.supports_delayed_ack();

        // Optional post-CNXN STLS upgrade if device advertised `tls` feature and did not already upgrade.
        let tls_capable = supports_tls_upgrade(&reader, &writer);
        if !upgraded_to_tls
            && kind == DeviceKind::Local
            && config.enable_tls
            && banner.supports_tls()
            && !tls_capable
        {
            debug!(%serial, "device supports TLS, but this transport cannot be upgraded");
        }
        if !upgraded_to_tls
            && kind == DeviceKind::Local
            && config.enable_tls
            && banner.supports_tls()
            && tls_capable
        {
            let stls_pkt = Packet::stls(adb_proto::A_STLS_VERSION);
            if let Err(e) = writer.write_packet(&stls_pkt).await {
                if config.require_tls {
                    return Err(HostError::Other(format!("failed to send STLS request: {e}")));
                }
                debug!(%serial, "failed to send STLS request: {e}");
            } else if let Err(e) = writer.flush().await {
                if config.require_tls {
                    return Err(HostError::Other(format!("failed to flush STLS request: {e}")));
                }
                debug!(%serial, "failed to flush STLS request: {e}");
            } else {
                match tokio::time::timeout(Duration::from_secs(5), reader.read_packet()).await {
                    Ok(Ok(stls_resp)) if stls_resp.header.command == Command::Stls => {
                        debug!(%serial, "device accepted post-CNXN STLS upgrade; establishing mTLS");
                        let keys = load_candidate_keys_async(config.keypair.clone()).await?;
                        let tls_cfg = build_host_tls_config_async(
                            keys,
                            config.pinned_server_fingerprint.clone(),
                        )
                        .await?;
                        let (new_r, new_w) = match (reader, writer) {
                            (PacketReader::Tcp(tcp_r), PacketWriter::Tcp(tcp_w)) => {
                                let stream = adb_transport::reunite_tcp(tcp_r, tcp_w).map_err(|e| {
                                    HostError::Other(format!(
                                        "failed to reunite TCP stream for TLS upgrade: {e}"
                                    ))
                                })?;
                                let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                                let domain =
                                    rustls::pki_types::ServerName::try_from("localhost".to_string())
                                        .map_err(|e| {
                                            HostError::Other(format!("invalid TLS domain: {e}"))
                                        })?
                                        .to_owned();
                                let (tls_r, tls_w) =
                                    adb_transport::upgrade_tcp_to_tls(stream, connector, domain)
                                        .await?;
                                upgraded_to_tls = true;
                                debug!(%serial, "TLS connection established successfully");
                                (PacketReader::Tls(tls_r), PacketWriter::Tls(tls_w))
                            }
                            _ => unreachable!("checked by supports_tls_upgrade"),
                        };
                        reader = new_r;
                        writer = new_w;
                    }
                    Ok(Ok(other)) => {
                        if config.require_tls {
                            return Err(HostError::Other(format!(
                                "device replied with non-STLS command {:?} when TLS was required",
                                other.header.command
                            )));
                        }
                        warn!(%serial, ?other.header.command, "device replied with non-STLS packet; skipping TLS upgrade");
                    }
                    Ok(Err(e)) => {
                        if config.require_tls {
                            return Err(HostError::Other(format!("failed to read STLS response: {e}")));
                        }
                        warn!(%serial, "failed to read STLS response: {e}; skipping TLS upgrade");
                    }
                    Err(_) => {
                        if config.require_tls {
                            return Err(HostError::Other("STLS upgrade timed out when TLS was required".into()));
                        }
                        warn!(%serial, "STLS response timed out; skipping TLS upgrade");
                    }
                }
            }
        }

        // Enforce `require_tls` strictly — block any plaintext downgrade!
        if kind == DeviceKind::Local && config.require_tls && !upgraded_to_tls {
            return Err(HostError::Other(format!(
                "device {serial} did not complete TLS upgrade while require_tls=true (possible downgrade)"
            )));
        }

        debug!(
            %serial,
            peer_version = format_args!("0x{peer_version:08x}"),
            max_payload,
            skip_checksum,
            delayed_ack,
            "ADB handshake complete"
        );

        let tx_sched = TxScheduler::new();
        let (incoming_open_tx, incoming_open_rx) = mpsc::channel::<IncomingOpen>(64);

        let shared = Arc::new(SessionShared {
            serial,
            transport_id,
            kind,
            usb_path,
            banner,
            max_payload,
            skip_checksum,
            delayed_ack,
            alive: AtomicBool::new(true),
            next_local_id: AtomicU32::new(1),
            tx_sched,
            streams: Mutex::new(HashMap::new()),
            tasks: std::sync::Mutex::new(SessionTasks::default()),
        });

        // Dedicated TX task: drains priority control packets first, then fair-queued WRTE streams.
        let tx_shared = shared.clone();
        let tx_task = tokio::spawn(async move {
            let mut transport_err = false;
            while let Some(pkt) = tx_shared.tx_sched.next_packet().await {
                let is_low_latency = pkt.payload.len() <= 4096;
                if let Err(e) = writer.write_packet(&pkt).await {
                    debug!(serial = %tx_shared.serial, "TX transport error: {e}");
                    transport_err = true;
                    break;
                }
                // Flush immediately for low-latency packets (control/interactive) or when queue is drained.
                if (is_low_latency || tx_shared.tx_sched.is_empty())
                    && let Err(e) = writer.flush().await
                {
                    debug!(serial = %tx_shared.serial, "TX flush error: {e}");
                    transport_err = true;
                    break;
                }
            }
            if !transport_err {
                let _ = writer.shutdown().await;
            }
            tx_shared.alive.store(false, Ordering::Release);
            tx_shared.tx_sched.close();
            tx_shared
                .tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .stop_and_abort();
            close_all_streams(&tx_shared).await;
        });

        // Never accept packets larger than the payload size we advertised in our CNXN.
        reader.set_max_payload(config.max_payload as usize);
        // Dedicated RX task: demultiplexes incoming packets without ever blocking on slow streams.
        let rx_shared = shared.clone();
        let rx_task = tokio::spawn(async move {
            loop {
                let pkt = match reader.read_packet().await {
                    Ok(p) => p,
                    Err(e) => {
                        debug!(serial = %rx_shared.serial, "RX transport closed: {e}");
                        break;
                    }
                };
                if !rx_shared.skip_checksum
                    && let Err(e) = pkt.verify_checksum()
                {
                    warn!(serial = %rx_shared.serial, "dropping packet with bad checksum: {e}");
                    continue;
                }
                handle_rx_packet(&rx_shared, pkt, &incoming_open_tx).await;
            }
            rx_shared.alive.store(false, Ordering::Release);
            rx_shared.tx_sched.close();
            rx_shared
                .tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .stop_and_abort();
            close_all_streams(&rx_shared).await;
        });

        shared
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .install(tx_task, rx_task);

        Ok((Self { shared }, incoming_open_rx))
    }

    /// Actively terminate the session, aborting TX/RX tasks so sockets & USB interfaces release immediately.
    pub fn shutdown(&self) {
        self.shared.alive.store(false, Ordering::Release);
        self.shared.tx_sched.close();
        self.shared
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop_and_abort();
        let shared = self.shared.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                close_all_streams(&shared).await;
            });
        }
    }

    pub fn serial(&self) -> &str {
        &self.shared.serial
    }

    pub fn transport_id(&self) -> u64 {
        self.shared.transport_id
    }

    pub fn kind(&self) -> DeviceKind {
        self.shared.kind
    }

    pub fn usb_path(&self) -> Option<&str> {
        self.shared.usb_path.as_deref()
    }

    pub fn banner(&self) -> &DeviceBanner {
        &self.shared.banner
    }

    pub fn max_payload(&self) -> u32 {
        self.shared.max_payload
    }

    pub fn delayed_ack(&self) -> bool {
        self.shared.delayed_ack
    }

    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::Acquire)
    }

    pub async fn active_stream_count(&self) -> usize {
        self.shared.streams.lock().await.len()
    }

    fn alloc_local_id_locked(&self, streams: &HashMap<u32, StreamEntry>) -> u32 {
        loop {
            let id = self.shared.next_local_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 && !streams.contains_key(&id) {
                return id;
            }
        }
    }

    /// Open a new multiplexed stream to a device service (e.g. `tcp:8080`, `reverse:forward:...`, `shell:ls`).
    pub async fn open_stream(&self, destination: &str) -> Result<AdbStream> {
        self.open_stream_bytes(destination.as_bytes()).await
    }

    /// Open a device service whose name is raw bytes (AOSP forwards non-UTF-8 requests as-is).
    pub async fn open_stream_bytes(&self, destination_raw: &[u8]) -> Result<AdbStream> {
        let destination = String::from_utf8_lossy(destination_raw);
        if !self.is_alive() {
            return Err(HostError::StreamClosed("device disconnected".into()));
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let in_flight_rx = Arc::new(AtomicU32::new(0));

        let local_id = {
            let mut streams = self.shared.streams.lock().await;
            let local_id = self.alloc_local_id_locked(&streams);
            self.shared.tx_sched.register_stream(local_id);
            streams.insert(
                local_id,
                StreamEntry::PendingOpen {
                    reply: reply_tx,
                    data_tx,
                    in_flight_rx_bytes: in_flight_rx.clone(),
                },
            );
            local_id
        };

        let initial_ack = if self.shared.delayed_ack {
            HOST_DELAYED_ACK_WINDOW
        } else {
            0
        };
        let open_pkt =
            Packet::open_bytes(local_id, initial_ack, destination_raw, self.shared.skip_checksum);
        if !self.shared.tx_sched.send_control(open_pkt) {
            self.shared.streams.lock().await.remove(&local_id);
            self.shared.tx_sched.remove_stream(local_id);
            return Err(HostError::StreamClosed("device TX channel closed".into()));
        }

        let (remote_id, send_window) = match reply_rx.await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                self.shared.streams.lock().await.remove(&local_id);
                self.shared.tx_sched.remove_stream(local_id);
                return Err(HostError::StreamClosed(format!(
                    "device disconnected while opening {destination}"
                )));
            }
        };

        Ok(AdbStream::new(
            self.shared.clone(),
            local_id,
            remote_id,
            data_rx,
            send_window,
            in_flight_rx,
        ))
    }

    /// Accept a device-initiated `OPEN` (used by `adb reverse`).
    pub async fn accept_incoming_open(&self, req: &IncomingOpen) -> Result<AdbStream> {
        if !self.is_alive() {
            return Err(HostError::StreamClosed("device disconnected".into()));
        }

        let remote_id = req.remote_id;
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let initial_credit = if self.shared.delayed_ack {
            Some(req.peer_delayed_ack_bytes)
        } else {
            None
        };
        let send_window = Arc::new(SendWindow::new(self.shared.delayed_ack, initial_credit));
        let in_flight_rx = Arc::new(AtomicU32::new(0));

        let local_id = {
            let mut streams = self.shared.streams.lock().await;
            let local_id = self.alloc_local_id_locked(&streams);
            self.shared.tx_sched.register_stream(local_id);
            streams.insert(
                local_id,
                StreamEntry::Active {
                    remote_id,
                    data_tx,
                    send_window: send_window.clone(),
                    in_flight_rx_bytes: in_flight_rx.clone(),
                },
            );
            local_id
        };

        let ack_bytes = if self.shared.delayed_ack {
            Some(HOST_DELAYED_ACK_WINDOW)
        } else {
            None
        };
        let okay_pkt = Packet::okay(local_id, remote_id, ack_bytes, self.shared.skip_checksum);
        if !self.shared.tx_sched.send_control(okay_pkt) {
            self.shared.streams.lock().await.remove(&local_id);
            self.shared.tx_sched.remove_stream(local_id);
            return Err(HostError::StreamClosed("device TX channel closed".into()));
        }

        Ok(AdbStream::new(
            self.shared.clone(),
            local_id,
            remote_id,
            data_rx,
            send_window,
            in_flight_rx,
        ))
    }

    /// Reject a device-initiated `OPEN` by sending `CLSE(0, remote_id)`.
    pub async fn reject_incoming_open(&self, remote_id: u32) {
        self.shared.tx_sched.send_control(Packet::clse(0, remote_id));
    }

    /// Format a `devices -l` info suffix (AOSP `append_transport`: `model:` maps every
    /// non-alphanumeric byte to `_`, `product:`/`device:` only `\n`).
    pub fn format_long_info(&self) -> String {
        let mut parts = Vec::new();
        if let Some(usb) = &self.shared.usb_path {
            parts.push(format!("usb:{}", crate::manager::sanitize(usb, false)));
        }
        let b = &self.shared.banner;
        for (key, value, alnum) in [
            ("product:", b.product(), false),
            ("model:", b.model(), true),
            ("device:", b.device(), false),
        ] {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                parts.push(format!("{key}{}", crate::manager::sanitize(v, alnum)));
            }
        }
        parts.push(format!("transport_id:{}", self.shared.transport_id));
        parts.join(" ")
    }
}

async fn close_all_streams(shared: &SessionShared) {
    let mut streams = shared.streams.lock().await;
    for (_, entry) in streams.drain() {
        match entry {
            StreamEntry::PendingOpen { reply, .. } => {
                let _ = reply.send(Err(HostError::StreamClosed("device disconnected".into())));
            }
            StreamEntry::Active { send_window, .. } => {
                send_window.mark_closed();
            }
        }
    }
}

async fn handle_rx_packet(
    shared: &SessionShared,
    pkt: Packet,
    incoming_open_tx: &mpsc::Sender<IncomingOpen>,
) {
    let max_rx_in_flight = if shared.delayed_ack {
        HOST_DELAYED_ACK_WINDOW.saturating_add(shared.max_payload)
    } else {
        shared.max_payload.saturating_mul(4).max(256 * 1024)
    };

    match pkt.header.command {
        Command::Okay => {
            let remote_id = pkt.header.arg0;
            let local_id = pkt.header.arg1;
            let ack_bytes = match pkt.try_okay_ack_bytes() {
                Ok(v) => v,
                Err(e) => {
                    warn!(local_id, remote_id, "closing stream on malformed OKAY: {e}");
                    let mut streams = shared.streams.lock().await;
                    if let Some(entry) = streams.remove(&local_id) {
                        match entry {
                            StreamEntry::PendingOpen { reply, .. } => {
                                let _ = reply.send(Err(HostError::StreamClosed(format!(
                                    "malformed OKAY from device: {e}"
                                ))));
                            }
                            StreamEntry::Active { send_window, .. } => {
                                send_window.mark_closed();
                            }
                        }
                    }
                    drop(streams);
                    shared.tx_sched.remove_stream(local_id);
                    shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
                    return;
                }
            };

            let mut streams = shared.streams.lock().await;
            if let Some(entry) = streams.get(&local_id) {
                match entry {
                    StreamEntry::PendingOpen { .. } => {
                        if let Some(StreamEntry::PendingOpen {
                            reply,
                            data_tx,
                            in_flight_rx_bytes,
                        }) = streams.remove(&local_id)
                        {
                            let send_window =
                                Arc::new(SendWindow::new(shared.delayed_ack, ack_bytes));
                            // Transition PendingOpen -> Active atomically under the same lock
                            // preserving the shared `in_flight_rx_bytes` counter so immediate
                            // WRTE/CLSE packets right after OKAY are accurately accounted!
                            streams.insert(
                                local_id,
                                StreamEntry::Active {
                                    remote_id,
                                    data_tx,
                                    send_window: send_window.clone(),
                                    in_flight_rx_bytes,
                                },
                            );
                            if reply.send(Ok((remote_id, send_window))).is_err() {
                                // Caller dropped/cancelled `open_stream()` before OKAY arrived!
                                // Clean up immediately and notify peer so no zombie stream leaks.
                                streams.remove(&local_id);
                                drop(streams);
                                shared.tx_sched.remove_stream(local_id);
                                shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
                            }
                        }
                    }
                    StreamEntry::Active {
                        remote_id: expected_remote,
                        send_window,
                        ..
                    } => {
                        if *expected_remote == remote_id {
                            send_window.add_credit(ack_bytes);
                        }
                    }
                }
            } else {
                trace!(local_id, remote_id, "OKAY for unknown stream");
            }
        }
        Command::Wrte => {
            let remote_id = pkt.header.arg0;
            let local_id = pkt.header.arg1;
            let payload_len = pkt.payload.len();
            if payload_len > shared.max_payload as usize {
                warn!(local_id, payload_len, max = shared.max_payload, "closing stream on oversized WRTE");
                let mut streams = shared.streams.lock().await;
                if let Some(entry) = streams.remove(&local_id) {
                    match entry {
                        StreamEntry::PendingOpen { reply, .. } => {
                            let _ = reply.send(Err(HostError::StreamClosed(
                                "oversized WRTE from device".into(),
                            )));
                        }
                        StreamEntry::Active { send_window, .. } => {
                            send_window.mark_closed();
                        }
                    }
                }
                drop(streams);
                shared.tx_sched.remove_stream(local_id);
                shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
                return;
            }
            let charge = (payload_len as u32).max(1);
            let mut streams = shared.streams.lock().await;
            if let Some(StreamEntry::Active {
                remote_id: expected_remote,
                data_tx,
                in_flight_rx_bytes,
                ..
            }) = streams.get(&local_id)
            {
                if *expected_remote != remote_id {
                    trace!(local_id, remote_id, expected_remote, "WRTE remote_id mismatch");
                } else {
                    let new_in_flight = in_flight_rx_bytes
                        .fetch_add(charge, Ordering::AcqRel)
                        .saturating_add(charge);
                    if new_in_flight > max_rx_in_flight {
                        warn!(
                            local_id,
                            new_in_flight,
                            max_rx_in_flight,
                            "closing host stream due to RX flow-control window overflow"
                        );
                        if let Some(StreamEntry::Active { send_window, .. }) =
                            streams.remove(&local_id)
                        {
                            send_window.mark_closed();
                        }
                        drop(streams);
                        shared.tx_sched.remove_stream(local_id);
                        shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
                    } else if data_tx.send(pkt.payload).is_err() {
                        if let Some(StreamEntry::Active { send_window, .. }) =
                            streams.remove(&local_id)
                        {
                            send_window.mark_closed();
                        }
                        drop(streams);
                        shared.tx_sched.remove_stream(local_id);
                        shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
                    }
                }
            } else {
                drop(streams);
                trace!(local_id, remote_id, "WRTE for unknown stream; sending CLSE");
                shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
            }
        }
        Command::Clse => {
            let remote_id = pkt.header.arg0;
            let local_id = pkt.header.arg1;
            let mut streams = shared.streams.lock().await;
            let matches_peer = match streams.get(&local_id) {
                Some(StreamEntry::Active {
                    remote_id: expected,
                    ..
                }) => remote_id == 0 || *expected == remote_id,
                Some(StreamEntry::PendingOpen { .. }) => true,
                None => false,
            };
            if !matches_peer {
                return;
            }
            shared.tx_sched.remove_stream(local_id);
            if let Some(entry) = streams.remove(&local_id) {
                match entry {
                    StreamEntry::PendingOpen { reply, .. } => {
                        let _ = reply.send(Err(HostError::StreamClosed(format!(
                            "remote rejected OPEN (remote_id={remote_id})"
                        ))));
                    }
                    StreamEntry::Active { send_window, .. } => {
                        send_window.mark_closed();
                    }
                }
            }
        }
        Command::Open => {
            let remote_id = pkt.header.arg0;
            let peer_delayed_ack_bytes = pkt.header.arg1;
            let destination = pkt.open_destination();
            let req = IncomingOpen {
                remote_id,
                destination,
                peer_delayed_ack_bytes,
            };
            if incoming_open_tx.try_send(req).is_err() {
                warn!(remote_id, "dropping incoming OPEN (queue full or closed)");
                shared.tx_sched.send_control(Packet::clse(0, remote_id));
            }
        }
        other => {
            trace!(?other, "ignoring unhandled packet");
        }
    }
}

/// Guard that ensures `CLSE` is sent at most once AND the stream entry is ALWAYS cleaned up.
struct StreamCloseGuard {
    shared: Arc<SessionShared>,
    local_id: u32,
    remote_id: u32,
    clse_sent: AtomicBool,
    entry_removed: AtomicBool,
}

impl StreamCloseGuard {
    async fn close(&self) {
        let send_clse = !self.clse_sent.swap(true, Ordering::AcqRel);
        let remove_entry = !self.entry_removed.swap(true, Ordering::AcqRel);
        if send_clse {
            self.shared.tx_sched.remove_stream(self.local_id);
        }
        if remove_entry
            && let Some(StreamEntry::Active { send_window, .. }) =
                self.shared.streams.lock().await.remove(&self.local_id)
        {
            send_window.mark_closed();
        }
        if send_clse {
            self.shared
                .tx_sched
                .send_control(Packet::clse(self.local_id, self.remote_id));
        }
    }

    /// Signal local write EOF by enqueuing an ordered `CLSE` (strictly after any queued `WRTE`
    /// packets in `tx_sched`), then removing `local_id` from `shared.streams` so `data_tx` drops.
    /// Because ADB has no half-close (`adbd` does not echo `CLSE` back), dropping `data_tx` lets
    /// the read pump drain already-buffered inbound chunks from `data_rx`, shut down the local
    /// socket write half, and exit cleanly instead of hanging forever.
    async fn half_close_write(&self) {
        if self.clse_sent.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(StreamEntry::Active { send_window, .. }) =
            self.shared.streams.lock().await.get(&self.local_id)
        {
            send_window.mark_closed();
        }
        self.shared
            .tx_sched
            .push_stream_close(self.local_id, self.remote_id)
            .await;
        if !self.entry_removed.swap(true, Ordering::AcqRel)
            && let Some(StreamEntry::Active { send_window, .. }) =
                self.shared.streams.lock().await.remove(&self.local_id)
        {
            send_window.mark_closed();
        }
    }

    /// Ensure the stream table entry is cleaned up once the read half finishes.
    async fn cleanup_read_entry(&self) {
        if !self.entry_removed.swap(true, Ordering::AcqRel)
            && let Some(StreamEntry::Active { send_window, .. }) =
                self.shared.streams.lock().await.remove(&self.local_id)
        {
            send_window.mark_closed();
        }
    }
}

impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
        let send_clse = !self.clse_sent.swap(true, Ordering::AcqRel);
        let remove_entry = !self.entry_removed.swap(true, Ordering::AcqRel);
        if !send_clse && !remove_entry {
            return;
        }
        let shared = self.shared.clone();
        let local_id = self.local_id;
        let remote_id = self.remote_id;
        if send_clse {
            shared.tx_sched.remove_stream(local_id);
            shared.tx_sched.send_control(Packet::clse(local_id, remote_id));
        }
        if remove_entry && let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(StreamEntry::Active { send_window, .. }) =
                    shared.streams.lock().await.remove(&local_id)
                {
                    send_window.mark_closed();
                }
            });
        }
    }
}

/// Bidirectional multiplexed ADB stream.
pub struct AdbStream {
    read: AdbStreamRead,
    write: AdbStreamWrite,
}

/// Read half of a split `AdbStream`.
pub struct AdbStreamRead {
    shared: Arc<SessionShared>,
    local_id: u32,
    remote_id: u32,
    data_rx: mpsc::UnboundedReceiver<Bytes>,
    in_flight_rx_bytes: Arc<AtomicU32>,
    pending_ack_bytes: u32,
    _guard: Arc<StreamCloseGuard>,
}

/// Write half of a split `AdbStream`.
pub struct AdbStreamWrite {
    shared: Arc<SessionShared>,
    local_id: u32,
    remote_id: u32,
    send_window: Arc<SendWindow>,
    guard: Arc<StreamCloseGuard>,
}

impl AdbStream {
    fn new(
        shared: Arc<SessionShared>,
        local_id: u32,
        remote_id: u32,
        data_rx: mpsc::UnboundedReceiver<Bytes>,
        send_window: Arc<SendWindow>,
        in_flight_rx_bytes: Arc<AtomicU32>,
    ) -> Self {
        let guard = Arc::new(StreamCloseGuard {
            shared: shared.clone(),
            local_id,
            remote_id,
            clse_sent: AtomicBool::new(false),
            entry_removed: AtomicBool::new(false),
        });
        Self {
            read: AdbStreamRead {
                shared: shared.clone(),
                local_id,
                remote_id,
                data_rx,
                in_flight_rx_bytes,
                pending_ack_bytes: 0,
                _guard: guard.clone(),
            },
            write: AdbStreamWrite {
                shared,
                local_id,
                remote_id,
                send_window,
                guard,
            },
        }
    }

    pub fn split(self) -> (AdbStreamRead, AdbStreamWrite) {
        (self.read, self.write)
    }

    pub async fn send(&mut self, data: Bytes) -> Result<()> {
        self.write.send(data).await
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.read.recv().await
    }

    pub async fn close(self) {
        self.write.close().await;
    }
}

impl AdbStreamRead {
    pub async fn recv(&mut self) -> Option<Bytes> {
        recv_bytes(
            &self.shared,
            self.local_id,
            self.remote_id,
            &mut self.data_rx,
            &self.in_flight_rx_bytes,
            &mut self.pending_ack_bytes,
        )
        .await
    }
}

impl AdbStreamWrite {
    pub async fn send(&mut self, data: Bytes) -> Result<()> {
        send_bytes(
            &self.shared,
            &self.send_window,
            self.local_id,
            self.remote_id,
            data,
        )
        .await
    }

    pub async fn close(&self) {
        self.guard.close().await;
    }

    pub async fn half_close(&self) {
        self.guard.half_close_write().await;
    }
}

async fn send_bytes(
    shared: &SessionShared,
    send_window: &SendWindow,
    local_id: u32,
    remote_id: u32,
    mut data: Bytes,
) -> Result<()> {
    while !data.is_empty() {
        let chunk_cap = shared.tx_sched.recommended_chunk_size(shared.max_payload);
        let want = data.len().min(u32::MAX as usize) as u32;
        let allowed = send_window.acquire(want, chunk_cap).await? as usize;
        let chunk = data.split_to(allowed);
        let pkt = Packet::wrte(local_id, remote_id, chunk, shared.skip_checksum);
        if !shared.tx_sched.send_data(local_id, pkt).await {
            return Err(HostError::StreamClosed("device TX channel closed".into()));
        }
    }
    Ok(())
}

async fn recv_bytes(
    shared: &SessionShared,
    local_id: u32,
    remote_id: u32,
    data_rx: &mut mpsc::UnboundedReceiver<Bytes>,
    in_flight_rx_bytes: &AtomicU32,
    pending_ack_bytes: &mut u32,
) -> Option<Bytes> {
    let chunk = data_rx.recv().await?;
    let len = chunk.len() as u32;
    let charge = len.max(1);
    let _ = in_flight_rx_bytes.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        Some(cur.saturating_sub(charge))
    });

    if shared.delayed_ack {
        *pending_ack_bytes = pending_ack_bytes.saturating_add(len);
        if *pending_ack_bytes >= DELAYED_ACK_REPLENISH_THRESHOLD {
            let ack = *pending_ack_bytes;
            *pending_ack_bytes = 0;
            let pkt = Packet::okay(local_id, remote_id, Some(ack), shared.skip_checksum);
            shared.tx_sched.send_control(pkt);
        }
    } else {
        let pkt = Packet::okay(local_id, remote_id, None, shared.skip_checksum);
        shared.tx_sched.send_control(pkt);
    }

    Some(chunk)
}

/// High-throughput full-duplex bidirectional pump between any split `AsyncRead`+`AsyncWrite`
/// stream (TCP or Unix domain socket) and an `AdbStream`.
///
/// Uses large reusable `BytesMut` slabs (zero extra copies via `split().freeze()`), ordered
/// `push_stream_close` on local EOF, and bounded clean teardown with zero task/FD/stream leaks.
pub async fn pump_io_and_adb<R, W>(adb: AdbStream, mut io_r: R, mut io_w: W)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (mut adb_r, mut adb_w) = adb.split();

    let l2a = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(TCP_PUMP_BUF_SIZE * 2);
        loop {
            if buf.capacity() < TCP_PUMP_BUF_SIZE {
                buf.reserve(TCP_PUMP_BUF_SIZE * 2);
            }
            match io_r.read_buf(&mut buf).await {
                Ok(0) => break,
                Ok(_) => {
                    let chunk = buf.split().freeze();
                    if adb_w.send(chunk).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // Enqueue ordered CLSE after any pending WRTEs, then remove `shared.streams` entry
        // so `a2l` drains already-buffered inbound chunks and exits cleanly.
        adb_w.half_close().await;
    });

    let a2l = tokio::spawn(async move {
        let mut write_failed = false;
        while let Some(chunk) = adb_r.recv().await {
            if io_w.write_all(&chunk).await.is_err() {
                write_failed = true;
                break;
            }
        }
        if write_failed {
            adb_r._guard.close().await;
        } else {
            adb_r._guard.cleanup_read_entry().await;
        }
        let _ = io_w.shutdown().await;
    });

    let mut l2a = l2a;
    let mut a2l = a2l;
    tokio::select! {
        _ = &mut a2l => {
            l2a.abort();
            let _ = l2a.await;
        }
        _ = &mut l2a => {
            let _ = a2l.await;
        }
    }
}

/// High-throughput full-duplex bidirectional pump between a `TcpStream` and an `AdbStream`.
///
/// Uses `TCP_NODELAY`, large reusable `BytesMut` slabs (zero extra copies via `split().freeze()`),
/// and concurrent read/write halves.
pub async fn pump_tcp_and_adb(adb: AdbStream, tcp: TcpStream) {
    let _ = tcp.set_nodelay(true);
    let (tcp_r, tcp_w) = tcp.into_split();
    pump_io_and_adb(adb, tcp_r, tcp_w).await;
}

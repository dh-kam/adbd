use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use adb_proto::{
    A_STLS_VERSION, A_VERSION_MIN, A_VERSION_SKIP_CHECKSUM, AdbKeyPair, AdbPublicKey,
    AdbTlsIdentity, Command, MAX_PAYLOAD, MAX_PAYLOAD_V1, Packet, extract_rsa_pubkey_from_cert,
};
use adb_transport::{PacketReader, PacketWriter, from_tcp_stream, reunite_tcp, upgrade_tcp_to_tls_server};
use bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, watch};
use tracing::{debug, info, warn};

use crate::http_proxy::HttpProxyPolicy;
use crate::scheduler::DeviceTxScheduler;
use crate::service::{PendingHostOpens, ReverseMap, ServiceHandler, spawn_device_io_pump};
use crate::stream::{
    DEVICE_DELAYED_ACK_WINDOW, DaemonConnCtx, DeviceStream, StreamRegistryEntry, StreamSendWindow,
};

/// AOSP keeps issuing fresh tokens for as long as the host offers signatures (a host may hold
/// multiple `ADB_VENDOR_KEYS`), with no attempt limit. Only the most recent failed signatures are
/// remembered for the proof-of-possession check, so an unauthenticated peer cannot exhaust RAM.
const MAX_REMEMBERED_FAILED_SIGS: usize = 64;
/// AOSP `handle_packet`: `if (t->failed_auth_attempts++ > 256) sleep_for(1s)`.
const AUTH_FAILURES_BEFORE_THROTTLE: usize = 256;
/// Maximum accepted `AUTH_SIGNATURE` payload length (RSA-4096 signature is 512 bytes).
const MAX_AUTH_SIG_BYTES: usize = 1024;
/// Maximum concurrent open ADB streams per transport connection.
const MAX_CONCURRENT_STREAMS: usize = 512;
const AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// "Forever" for the framework connection wait (AOSP queues the prompt until it connects).
const AUTH_FRAMEWORK_WAIT: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

#[derive(Clone)]
pub struct DaemonConfig {
    pub enable_delayed_ack: bool,
    pub max_payload: u32,
    /// Connection state reported in the CNXN banner (AOSP `--device_banner`: `device`,
    /// `recovery`, ...).
    pub device_banner: String,
    pub product_name: String,
    pub product_model: String,
    pub product_device: String,
    pub http_proxy_bind: Option<String>,
    /// Whether the non-standard `http-proxy:` ADB service is enabled (opt-in).
    pub enable_http_proxy_service: bool,
    /// SSRF policy applied to `http-proxy:` and `--http-proxy` listener.
    pub http_proxy_policy: HttpProxyPolicy,
    pub debuggable: bool,
    pub is_root: bool,
    pub jdwp_control_socket: Option<String>,
    pub auth_required: bool,
    /// Authorized host RSA public keys held in memory (e.g. keys added by wireless pairing).
    pub authorized_keys: Vec<AdbPublicKey>,
    /// `adb_keys`-style files re-read on EVERY authentication (AOSP `adbd_auth.cpp`), so keys
    /// revoked in Settings stop working immediately and new "Always allow" keys work at once.
    pub authorized_key_files: Vec<std::path::PathBuf>,
    /// Enable Android 11+ wireless mTLS (`STLS`) upgrade on incoming TCP connections.
    pub tls_enabled: bool,
    /// Optional RSA keypair used for `adbd`'s TLS server X.509 certificate (auto-generated if None).
    pub daemon_keypair: Option<Arc<AdbKeyPair>>,
    /// Optional Android `adbd_auth` framework IPC socket path (e.g. `/dev/socket/adbd`).
    pub adbd_auth_socket: Option<std::path::PathBuf>,
    /// Optional Linux USB FunctionFS mount directory (e.g. `/dev/usb-ffs/adb`).
    pub usb_ffs_path: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("enable_delayed_ack", &self.enable_delayed_ack)
            .field("max_payload", &self.max_payload)
            .field("product_name", &self.product_name)
            .field("product_model", &self.product_model)
            .field("product_device", &self.product_device)
            .field("enable_http_proxy_service", &self.enable_http_proxy_service)
            .field("auth_required", &self.auth_required)
            .field("authorized_keys_count", &self.authorized_keys.len())
            .field("tls_enabled", &self.tls_enabled)
            .finish()
    }
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

/// Current authorized key set: in-memory keys plus a fresh read of every key file.
pub(crate) fn effective_authorized_keys(
    in_memory: &[AdbPublicKey],
    files: &[std::path::PathBuf],
) -> Vec<AdbPublicKey> {
    let mut keys = in_memory.to_vec();
    for path in files {
        match AdbPublicKey::load_authorized_keys_file(path) {
            Ok(loaded) => keys.extend(loaded),
            Err(e) => debug!(path = %path.display(), "adb_keys not loaded: {e}"),
        }
    }
    keys
}

/// Async helper that loads `effective_authorized_keys` off Tokio worker threads.
async fn effective_authorized_keys_async(
    authorized_keys: &Arc<RwLock<Vec<AdbPublicKey>>>,
    files: &[std::path::PathBuf],
) -> Vec<AdbPublicKey> {
    let mem = authorized_keys.read().await.clone();
    if files.is_empty() {
        return mem;
    }
    let files = files.to_vec();
    tokio::task::spawn_blocking(move || effective_authorized_keys(&mem, &files))
        .await
        .unwrap_or_default()
}

fn find_authorized_key<'a>(keys: &'a [AdbPublicKey], pk: &AdbPublicKey) -> Option<&'a AdbPublicKey> {
    keys.iter().find(|k| k.rsa_public_key() == pk.rsa_public_key())
}

fn key_is_authorized(keys: &[AdbPublicKey], pk: &AdbPublicKey) -> bool {
    find_authorized_key(keys, pk).is_some()
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let is_root = unsafe { geteuid() == 0 };
        Self {
            enable_delayed_ack: true,
            max_payload: MAX_PAYLOAD,
            device_banner: "device".into(),
            product_name: "radbd".into(),
            product_model: "RustAdbd".into(),
            product_device: "rust_device".into(),
            http_proxy_bind: None,
            enable_http_proxy_service: false,
            http_proxy_policy: HttpProxyPolicy::default(),
            debuggable: true,
            is_root,
            jdwp_control_socket: Some("jdwp-control".into()),
            auth_required: false,
            authorized_keys: Vec::new(),
            authorized_key_files: Vec::new(),
            tls_enabled: false,
            daemon_keypair: None,
            adbd_auth_socket: None,
            usb_ffs_path: None,
        }
    }
}

pub struct AdbDaemon {
    local_addr: SocketAddr,
    config: DaemonConfig,
    pub jdwp_registry: crate::jdwp::JdwpRegistry,
    pub app_registry: crate::track_app::AppProcessRegistry,
    authorized_keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    tls_acceptor: Option<TlsServerSetup>,
    /// Framework (`AdbDebuggingManager`) IPC server on the `adbd` SEQPACKET socket.
    auth_server: Option<crate::android_auth::AdbdAuthServer>,
}

/// TLS 1.3 server setup for `STLS` / wireless debugging. A fresh acceptor is built per
/// connection so the CertificateRequest advertises the CURRENT authorized keys as AOSP CA hints
/// (`adbd_tls_client_ca_list`). Unauthorized client certificates are rejected during the handshake
/// (BoringSSL `SetCertVerifyCallback` in AOSP `tls_connection.cpp`).
#[derive(Clone)]
struct TlsServerSetup {
    identity: Arc<AdbTlsIdentity>,
    auth_required: bool,
    keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    files: Vec<std::path::PathBuf>,
}

impl TlsServerSetup {
    fn new(
        config: &DaemonConfig,
        authorized_keys: &Arc<RwLock<Vec<AdbPublicKey>>>,
    ) -> Result<Self, std::io::Error> {
        let kp = match &config.daemon_keypair {
            Some(k) => k.as_ref().clone(),
            None => AdbKeyPair::generate()
                .map_err(|e| std::io::Error::other(format!("TLS keygen failed: {e}")))?,
        };
        let identity = AdbTlsIdentity::from_keypair(&kp)
            .map_err(|e| std::io::Error::other(format!("TLS cert failed: {e}")))?;
        Ok(Self {
            identity: Arc::new(identity),
            auth_required: config.auth_required,
            keys: authorized_keys.clone(),
            files: config.authorized_key_files.clone(),
        })
    }

    async fn acceptor(&self) -> Result<tokio_rustls::TlsAcceptor, std::io::Error> {
        // Snapshot the current authorized key set asynchronously BEFORE entering rustls's
        // synchronous cert-verification callback: eliminates disk I/O on worker threads and any
        // `try_read` spin deadlock on current-thread runtimes, while staying fresh per connection.
        let snapshot = effective_authorized_keys_async(&self.keys, &self.files).await;
        let authorizer: Option<adb_proto::ClientKeyAuthorizer> = self.auth_required.then(|| {
            let allowed = snapshot.clone();
            let f: adb_proto::ClientKeyAuthorizer =
                Arc::new(move |pk: &AdbPublicKey| key_is_authorized(&allowed, pk));
            f
        });
        let server_cfg = adb_proto::make_adb_server_tls_config_with_hints(
            &self.identity,
            true,
            true,
            authorizer,
            &snapshot,
        )
        .map_err(|e| std::io::Error::other(format!("TLS server config failed: {e}")))?;
        Ok(tokio_rustls::TlsAcceptor::from(server_cfg))
    }
}

impl AdbDaemon {
    pub async fn bind(
        addr: &str,
        config: DaemonConfig,
    ) -> Result<(Self, TcpListener), std::io::Error> {
        let (daemon, listener) = Self::bind_optional(Some(addr), config).await?;
        Ok((daemon, listener.expect("TCP listener requested")))
    }

    /// Create the daemon with an optional TCP listener (`None` = USB-only mode, matching AOSP when
    /// `service.adb.tcp.port` is unset: adbd must not listen on TCP at all).
    pub async fn bind_optional(
        addr: Option<&str>,
        config: DaemonConfig,
    ) -> Result<(Self, Option<TcpListener>), std::io::Error> {
        let listener = match addr {
            Some(a) => Some(match TcpListener::bind(a).await {
                Ok(l) => l,
                // `[::]` unavailable (IPv6 disabled): AOSP falls back to IPv4 INADDR_ANY.
                Err(e) if a.starts_with("[::]:") => {
                    let v4 = a.replacen("[::]", "0.0.0.0", 1);
                    warn!("binding {a} failed ({e}); falling back to {v4}");
                    TcpListener::bind(&v4).await?
                }
                Err(e) => return Err(e),
            }),
            None => None,
        };
        let local_addr = match &listener {
            Some(l) => l.local_addr()?,
            None => SocketAddr::from(([0, 0, 0, 0], 0)),
        };
        let app_registry = crate::track_app::AppProcessRegistry::new();
        let jdwp_registry = crate::jdwp::JdwpRegistry::with_app_registry(app_registry.clone());
        let authorized_keys = Arc::new(RwLock::new(config.authorized_keys.clone()));

        let tls_acceptor = if config.tls_enabled {
            Some(TlsServerSetup::new(&config, &authorized_keys)?)
        } else {
            None
        };

        // One framework IPC endpoint per daemon (AOSP `adbd_auth` listens once at startup).
        let auth_server = match config.adbd_auth_socket {
            Some(ref path) => {
                match crate::android_auth::AdbdAuthServer::start(path, authorized_keys.clone()) {
                    Ok(srv) => {
                        if config.tls_enabled && local_addr.port() != 0 {
                            let srv2 = srv.clone();
                            let port = local_addr.port();
                            let _ = srv2;
                            tokio::spawn(async move {
                                // AOSP publishes the TLS port as `service.adb.tls.port`.
                                let _ = crate::property::set_property(
                                    "service.adb.tls.port",
                                    &port.to_string(),
                                )
                                .await;
                            });
                        }
                        Some(srv)
                    }
                    Err(e) => {
                        warn!("failed to start adbd_auth framework socket {}: {e}", path.display());
                        None
                    }
                }
            }
            None => None,
        };

        Ok((
            Self {
                local_addr,
                config,
                jdwp_registry,
                app_registry,
                authorized_keys,
                tls_acceptor,
                auth_server,
            },
            listener,
        ))
    }

    /// Serve USB FunctionFS (and auxiliary services) with an optional TCP listener.
    pub async fn serve_optional(&self, listener: Option<TcpListener>) -> Result<(), std::io::Error> {
        match listener {
            Some(l) => self.serve(l).await,
            None => {
                self.spawn_background_services();
                std::future::pending::<()>().await;
                Ok(())
            }
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared handle to `adbd`'s live authorized RSA public key store (allows `PairingManager`
    /// to dynamically authorize newly paired hosts without restarting `adbd`).
    pub fn authorized_keys_handle(&self) -> Arc<RwLock<Vec<AdbPublicKey>>> {
        self.authorized_keys.clone()
    }

    /// AOSP `register_adb_tcp_service(port)`: advertise `_adb._tcp`. With the Android 17 TLS
    /// lifecycle (framework IPC present on API >= 37) the registration goes to the framework
    /// (`RS`) every time it connects (`on_framework_connected`); otherwise it is registered with
    /// the platform mdnsd (Android 11-16 path), falling back to adbd's own mDNS responder where
    /// mdnsd is unavailable (see [`crate::mdns::LocalServiceRegistration`]).
    pub fn spawn_adb_tcp_mdns(&self, port: u16) {
        let auth = self.auth_server.clone();
        let model = self.config.product_model.clone();
        let sdk = crate::android_os::get_android_property_sync("ro.build.version.sdk")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        tokio::spawn(async move {
            let instance = crate::mdns::read_device_guid_async().await;
            match auth.filter(|_| sdk >= 37) {
                Some(auth) => {
                    let mut was_connected = false;
                    loop {
                        let connected = auth.is_framework_connected();
                        if connected && !was_connected {
                            info!("Registering TCP with framework '{instance}'");
                            if let Err(e) = auth
                                .register_service(&instance, crate::mdns::ADB_SERVICE_TCP, port)
                                .await
                            {
                                warn!("unable to register TCP mDNS service with framework: {e}");
                            }
                        }
                        was_connected = connected;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                None => {
                    let reg = tokio::task::spawn_blocking(move || {
                        crate::mdns::register_local_service(
                            crate::mdns::ADB_SERVICE_TCP,
                            &instance,
                            port,
                            &model,
                        )
                    })
                    .await;
                    match reg {
                        Ok(Ok(reg)) => {
                            info!(backend = reg.backend(), port, "registered _adb._tcp");
                            // Keep the registration for the daemon's lifetime.
                            let _keep = reg;
                            std::future::pending::<()>().await;
                        }
                        Ok(Err(e)) => warn!("Could not register mDNS service _adb._tcp: {e}"),
                        Err(e) => warn!("mDNS task failed: {e}"),
                    }
                }
            }
        });
    }

    /// Serve USB/background services only (TCP/vsock listeners are started separately with
    /// [`Self::spawn_listen_spec`]); never returns.
    pub async fn serve_background_only(&self) {
        self.spawn_background_services();
        std::future::pending::<()>().await
    }

    /// Spawn HTTP proxy listener (opt-in), `@jdwp-control`, and the USB FunctionFS lifecycle.
    fn spawn_background_services(&self) {
        if let Some(ref bind) = self.config.http_proxy_bind {
            let b = bind.clone();
            let policy = self.config.http_proxy_policy;
            tokio::spawn(async move {
                if let Err(e) =
                    crate::http_proxy::run_http_proxy_listener_with_policy(&b, policy).await
                {
                    tracing::error!("http proxy listener error on {b}: {e}");
                }
            });
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(ref sock_name) = self.config.jdwp_control_socket {
            let reg = self.jdwp_registry.clone();
            let apps = self.app_registry.clone();
            let name = sock_name.as_bytes().to_vec();
            tokio::spawn(async move {
                // Android 11+ ART `libadbconnection` connects to `@jdwp-control` with
                // `SOCK_SEQPACKET` (and sends `ProcessEntry` metadata for `track-app`); non-Android
                // Linux keeps `SOCK_STREAM` for local host/mock tooling.
                let res = if crate::android_os::is_android() {
                    crate::jdwp::start_jdwp_control_seqpacket_server(reg, apps, &name).await
                } else {
                    let _ = apps;
                    crate::jdwp::start_jdwp_control_server(reg, &name).await
                };
                if let Err(e) = res {
                    tracing::warn!(
                        "failed to start jdwp control server @{}: {e}",
                        String::from_utf8_lossy(&name)
                    );
                }
            });
        }

        // USB FunctionFS lifecycle: waits for `ep0`, (re)writes descriptors, keeps polling `ep0`
        // WHILE a bulk session runs (DISABLE/UNBIND/SETUP are always serviced), and re-initializes
        // after unplug / USB composition switches.
        if let Some(ref ffs_path) = self.config.usb_ffs_path {
            let ffs_path = ffs_path.clone();
            let ffs_cfg = Arc::new(self.config.clone());
            let ffs_jdwp = self.jdwp_registry.clone();
            let ffs_app = self.app_registry.clone();
            let ffs_keys = self.authorized_keys.clone();
            let ffs_auth = self.auth_server.clone();
            tokio::spawn(async move {
                run_usb_ffs_lifecycle(ffs_path, ffs_cfg, ffs_jdwp, ffs_app, ffs_keys, ffs_auth).await;
            });
        }

        // Start wireless debugging watcher in BOTH USB-only (`serve_optional(None)`) and TCP modes.
        self.spawn_wireless_debugging_watcher();
    }

    pub async fn serve(&self, listener: TcpListener) -> Result<(), std::io::Error> {
        info!(
            addr = %self.local_addr,
            tls = self.config.tls_enabled,
            auth = self.config.auth_required,
            "adbd daemon listening"
        );
        self.spawn_background_services();
        self.accept_loop(listener, self.tls_acceptor.clone(), None).await;
        Ok(())
    }

    async fn accept_loop(
        &self,
        listener: TcpListener,
        tls_acceptor: Option<TlsServerSetup>,
        kick: Option<watch::Receiver<bool>>,
    ) {
        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    // Transient accept errors (ECONNABORTED, EMFILE, ENFILE, EPROTO) must never
                    // permanently shut down adbd.
                    warn!("adbd accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            debug!("accepted host connection from {peer_addr}");
            self.spawn_stream_session(stream, tls_acceptor.clone(), kick.clone());
        }
    }

    /// AOSP adbd also listens on `vsock:<port>` (VMs / Cuttlefish). Like Android 17 adbd
    /// (`adbd_restrict_vsock_local_cid`), connections from processes on this machine are rejected
    /// so arbitrary local apps cannot reach adbd over vsock; `allow_local` lifts that for tests.
    pub async fn serve_vsock(&self, port: u32, allow_local: bool) -> Result<(), std::io::Error> {
        let listener = adb_transport::vsock::VsockListener::bind(port)?;
        info!(port, "adbd listening on vsock");
        self.vsock_accept_loop(listener, allow_local).await
    }

    /// AOSP `init_transport_socket_server(addr)` / `server_socket_thread`: listen on one socket
    /// spec (`tcp:<port>`, `tcp:localhost:<port>`, `tcp:[::1]:<port>`… or `vsock:<port>`),
    /// retrying the bind every second until it succeeds (unrecoverable errors — no such address
    /// family, invalid spec — stop that listener). Runs in its own task.
    pub fn spawn_listen_spec(&self, spec: String, allow_local_vsock: bool) {
        let me = self.clone_for_tasks();
        tokio::spawn(async move {
            me.serve_listen_spec(&spec, allow_local_vsock).await;
        });
    }

    async fn serve_listen_spec(&self, spec: &str, allow_local_vsock: bool) {
        let target = match parse_listen_spec(spec) {
            Ok(t) => t,
            Err(e) => {
                warn!("adbd cannot listen on '{spec}': {e}");
                return;
            }
        };
        let unrecoverable = |e: &std::io::Error| {
            matches!(
                e.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EINVAL | libc::EPROTONOSUPPORT)
            )
        };
        match target {
            ListenSpec::Vsock(port) => {
                let listener = loop {
                    match adb_transport::vsock::VsockListener::bind(port) {
                        Ok(l) => break l,
                        Err(e) if unrecoverable(&e) => {
                            info!("vsock listener unavailable on '{spec}': {e}");
                            return;
                        }
                        Err(e) => {
                            debug!("server: cannot bind socket yet: {e}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                };
                info!(port, "adbd listening on vsock");
                let _ = self.vsock_accept_loop(listener, allow_local_vsock).await;
            }
            ListenSpec::Tcp { port, loopback } => {
                let listener = loop {
                    match bind_tcp_listen_spec(port, loopback).await {
                        Ok(l) => break l,
                        Err(e) if unrecoverable(&e) => {
                            warn!("unrecoverable error listening on '{spec}': {e}");
                            return;
                        }
                        Err(e) => {
                            debug!("server: cannot bind socket yet: {e}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                };
                info!(addr = ?listener.local_addr().ok(), "adbd listening on {spec}");
                self.accept_loop(listener, self.tls_acceptor.clone(), None).await;
            }
            ListenSpec::Local { name, namespace } => {
                let listener = loop {
                    match bind_local_listen_spec(&name, namespace) {
                        Ok(l) => break l,
                        Err(e) if unrecoverable(&e) => {
                            warn!("unrecoverable error listening on '{spec}': {e}");
                            return;
                        }
                        Err(e) => {
                            debug!("server: cannot bind socket yet: {e}");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                };
                info!("adbd listening on {spec}");
                self.unix_accept_loop(listener).await;
            }
            ListenSpec::AcceptFd(fd) => {
                let owned = match claim_accept_fd(fd) {
                    Ok(f) => f,
                    Err(e) => {
                        warn!("adbd cannot listen on '{spec}': {e}");
                        return;
                    }
                };
                info!("adbd listening on {spec}");
                match socket_family(&owned) {
                    Ok(libc::AF_INET | libc::AF_INET6) => {
                        let std_listener = std::net::TcpListener::from(owned);
                        let listener = std_listener
                            .set_nonblocking(true)
                            .and_then(|()| TcpListener::from_std(std_listener));
                        match listener {
                            Ok(l) => self.accept_loop(l, self.tls_acceptor.clone(), None).await,
                            Err(e) => warn!("adbd cannot listen on '{spec}': {e}"),
                        }
                    }
                    Ok(libc::AF_UNIX) => {
                        let std_listener = std::os::unix::net::UnixListener::from(owned);
                        let listener = std_listener
                            .set_nonblocking(true)
                            .and_then(|()| tokio::net::UnixListener::from_std(std_listener));
                        match listener {
                            Ok(l) => self.unix_accept_loop(l).await,
                            Err(e) => warn!("adbd cannot listen on '{spec}': {e}"),
                        }
                    }
                    Ok(adb_transport::vsock::AF_VSOCK) => {
                        // Upstream only applies the local-CID restriction to `vsock:` specs.
                        match adb_transport::vsock::VsockListener::from_listening_fd(owned) {
                            Ok(l) => {
                                let _ = self.vsock_accept_loop(l, true).await;
                            }
                            Err(e) => warn!("adbd cannot listen on '{spec}': {e}"),
                        }
                    }
                    Ok(family) => warn!("adbd cannot listen on '{spec}': address family {family}"),
                    Err(e) => warn!("adbd cannot listen on '{spec}': {e}"),
                }
            }
        }
    }

    async fn unix_accept_loop(&self, listener: tokio::net::UnixListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    use std::os::fd::AsRawFd;
                    let serial = format!("host-{}", stream.as_raw_fd());
                    let c = Arc::new(self.config.clone());
                    let reg = self.jdwp_registry.clone();
                    let areg = self.app_registry.clone();
                    let keys = self.authorized_keys.clone();
                    let srv = self.auth_server.clone();
                    tokio::spawn(async move {
                        let (r, w) = adb_transport::unix::from_unix_stream(stream);
                        if let Err(e) =
                            run_daemon_transport(serial, r, w, c, reg, areg, keys, None, srv).await
                        {
                            debug!("daemon local-socket connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    warn!("adbd local-socket accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    async fn vsock_accept_loop(
        &self,
        listener: adb_transport::vsock::VsockListener,
        allow_local: bool,
    ) -> Result<(), std::io::Error> {
        loop {
            match listener.accept().await {
                Ok((stream, who)) => {
                    if who.is_local() && !allow_local {
                        debug!(?who, "adbd restricts vsock connection from local");
                        continue;
                    }
                    debug!(cid = who.peer_cid, "accepted vsock host connection");
                    self.spawn_vsock_session(stream);
                }
                Err(e) => {
                    warn!("adbd vsock accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn spawn_vsock_session(&self, stream: adb_transport::VsockStream) {
        let c = Arc::new(self.config.clone());
        let reg = self.jdwp_registry.clone();
        let areg = self.app_registry.clone();
        let keys = self.authorized_keys.clone();
        let srv = self.auth_server.clone();
        let serial = format!("host-{}", stream.as_raw_fd());
        tokio::spawn(async move {
            let (vsock_r, vsock_w) = adb_transport::from_vsock_stream(stream);
            if let Err(e) = run_daemon_transport(
                serial,
                PacketReader::Vsock(vsock_r),
                PacketWriter::Vsock(vsock_w),
                c,
                reg,
                areg,
                keys,
                None,
                srv,
            )
            .await
            {
                debug!("daemon vsock connection ended: {e}");
            }
        });
    }

    /// `kick`: when it flips to `true` the session's socket is shut down (AOSP
    /// `kick_all_tcp_tls_transports`), which ends it through the normal disconnect path.
    fn spawn_stream_session(
        &self,
        stream: tokio::net::TcpStream,
        tls: Option<TlsServerSetup>,
        kick: Option<watch::Receiver<bool>>,
    ) {
        let c = Arc::new(self.config.clone());
        let reg = self.jdwp_registry.clone();
        let areg = self.app_registry.clone();
        let keys = self.authorized_keys.clone();
        let srv = self.auth_server.clone();
        // AOSP names device-side socket transports `host-<fd>`.
        let raw_fd = {
            use std::os::fd::AsRawFd;
            stream.as_raw_fd()
        };
        let serial = format!("host-{raw_fd}");
        tokio::spawn(async move {
            let (tcp_r, tcp_w) = from_tcp_stream(stream);
            let session = run_daemon_transport(
                serial,
                PacketReader::Tcp(tcp_r),
                PacketWriter::Tcp(tcp_w),
                c,
                reg,
                areg,
                keys,
                tls,
                srv,
            );
            let result = match kick {
                None => session.await,
                Some(mut kick) => {
                    tokio::pin!(session);
                    tokio::select! {
                        r = &mut session => r,
                        _ = async { kick.wait_for(|k| *k).await.is_ok() } => {
                            // The session future still owns the socket, so `raw_fd` is valid here.
                            // SAFETY: shutdown(2) on a descriptor we (indirectly) own.
                            unsafe { libc::shutdown(raw_fd, libc::SHUT_RDWR) };
                            session.await
                        }
                    }
                }
            };
            if let Err(e) = result {
                debug!("daemon connection ended: {e}");
            }
        });
    }

    /// AOSP `adbd_wifi_init` / `enable_wifi_debugging` / `disable_wifi_debugging` (Android 17).
    ///
    /// Wireless debugging is started/stopped either by the framework's `adbd_auth` lifecycle
    /// messages (`W1`/`W0`, Android 17 "use_tls_lifecycle") or, on older frameworks, by the
    /// `persist.adb.tls_server.enable` property. A TLS-only server is started on a random port;
    /// the port and the `_adb-tls-connect._tcp` mDNS service go through the same channel the
    /// request came from: `TP` + `RS`/`US` over `adbd_auth` for lifecycle requests, the
    /// `service.adb.tls.port` property + adbd's own mDNS advertiser otherwise. Stopping kicks every
    /// wireless TLS session. Pairing itself runs in `system_server`.
    fn spawn_wireless_debugging_watcher(&self) {
        // Only under Android init (framework IPC present), like AOSP `adbd_wifi_init`.
        let Some(auth) = self.auth_server.clone() else {
            return;
        };
        if !crate::android_os::is_android() {
            return;
        }
        let me = self.clone_for_tasks();
        tokio::spawn(async move {
            let mut lifecycle = auth.subscribe_wifi_lifecycle();
            let mut wifi = WifiDebugging::default();
            // Like AOSP's toggle observer, react to property *changes* (starting from "off").
            let mut prop_enabled = false;
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    req = lifecycle.recv() => match req {
                        Ok(true) => wifi.enable(&me, &auth, true).await,
                        Ok(false) => wifi.disable(&auth).await,
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    _ = tick.tick() => {
                        let enabled =
                            crate::android_os::get_android_property("persist.adb.tls_server.enable")
                                .await
                                .and_then(|v| crate::android_os::parse_bool_property(&v))
                                .unwrap_or(false);
                        if enabled != prop_enabled {
                            prop_enabled = enabled;
                            info!(enabled, "persist.adb.tls_server.enable changed");
                            if enabled {
                                wifi.enable(&me, &auth, false).await;
                            } else {
                                wifi.disable(&auth).await;
                            }
                        }
                    }
                }
            }
        });
    }

    fn clone_for_tasks(&self) -> AdbDaemon {
        AdbDaemon {
            local_addr: self.local_addr,
            config: self.config.clone(),
            jdwp_registry: self.jdwp_registry.clone(),
            app_registry: self.app_registry.clone(),
            authorized_keys: self.authorized_keys.clone(),
            tls_acceptor: self.tls_acceptor.clone(),
            auth_server: self.auth_server.clone(),
        }
    }

    /// Run a single ADB session over any `(PacketReader, PacketWriter)` (TCP, TLS, or USB FunctionFS).
    pub async fn serve_transport(
        &self,
        reader: PacketReader,
        writer: PacketWriter,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        run_daemon_transport(
            "host-0".to_string(),
            reader,
            writer,
            Arc::new(self.config.clone()),
            self.jdwp_registry.clone(),
            self.app_registry.clone(),
            self.authorized_keys.clone(),
            None,
            self.auth_server.clone(),
        )
        .await
    }
}

/// USB FunctionFS lifecycle, mirroring AOSP `usb_ffs_open_thread` + `UsbFfsConnection`:
///
/// 1. `open_functionfs`: open `ep0`, write descriptors + strings (`sys.usb.ffs.ready=1`), open
///    `ep1`/`ep2`; any failure closes everything and retries after 1s.
/// 2. While `sys.usb.adb.disabled` is true, pause (descriptors stay written).
/// 3. Monitor `ep0`: wait at most 1s for `FUNCTIONFS_BIND` (else "timed out while waiting for
///    FUNCTIONFS_BIND, trying again"), start the bulk worker on `ENABLE`, and on `DISABLE`,
///    `UNBIND`, an out-of-order event, EOF or error tear the connection down.
/// 4. Close `ep0`/`ep1`/`ep2` and start over at 1 right away.
///
/// Between ENABLE and the teardown a single [`usb_link`] owns the bulk endpoints; ADB sessions are
/// multiplexed on top of it, so a session that ends (auth failure, revocation, host restart)
/// never takes the USB transport down, and SUSPEND/RESUME leave it untouched.
async fn run_usb_ffs_lifecycle(
    ffs_path: std::path::PathBuf,
    cfg: Arc<DaemonConfig>,
    jdwp: crate::jdwp::JdwpRegistry,
    apps: crate::track_app::AppProcessRegistry,
    keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    auth_server: Option<crate::android_auth::AdbdAuthServer>,
) {
    use crate::usb_ffs::{FfsMonitorAction, FfsMonitorState, UsbFfsConfig, UsbFfsManager};
    const USB_DISABLED_PROP: &str = "sys.usb.adb.disabled";
    let mgr = Arc::new(UsbFfsManager::new(UsbFfsConfig {
        base_path: ffs_path,
    }));
    let deps = UsbSessionDeps {
        cfg,
        jdwp,
        apps,
        keys,
        auth_server,
    };
    let usb_disabled = || async {
        crate::android_os::get_android_property(USB_DISABLED_PROP)
            .await
            .and_then(|v| crate::android_os::parse_bool_property(&v))
            .unwrap_or(false)
    };
    loop {
        if !mgr.is_available() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }
        let mut ep0_reader = match mgr.init_ep0_reader().await {
            Ok(r) => r,
            Err(e) => {
                warn!("failed to initialize USB FunctionFS ep0: {e}; retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let mut bulk = match mgr.open_bulk_files() {
            Ok(files) => Some(files),
            Err(e) => {
                warn!("cannot open FunctionFS bulk endpoints: {e}; retrying");
                drop(ep0_reader);
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };

        // AOSP pauses here (PropertyMonitor) until the property is no longer true; setting it
        // while an interface is already bound does nothing.
        if usb_disabled().await {
            debug!("pausing USB due to {USB_DISABLED_PROP}");
            while usb_disabled().await {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            debug!("resuming USB");
        }

        let mut state = FfsMonitorState::default();
        let mut link: Option<UsbLinkHandle> = None;
        loop {
            let next = ep0_reader.next_event();
            let ev = match state.poll_timeout() {
                Some(t) => match tokio::time::timeout(t, next).await {
                    Ok(r) => r,
                    Err(_) => {
                        warn!("timed out while waiting for FUNCTIONFS_BIND, trying again");
                        break;
                    }
                },
                None => next.await,
            };
            let ev = match ev {
                Ok(ev) => ev,
                Err(e) => {
                    warn!("USB FunctionFS ep0 closed: {e}");
                    break;
                }
            };
            debug!(event = ?ev.event_type, "USB FunctionFS ep0 event");
            match state.on_event(ev.event_type) {
                FfsMonitorAction::Continue => {}
                FfsMonitorAction::Restart => break,
                FfsMonitorAction::StartWorker => {
                    let Some((ep1, ep2)) = bulk.take() else {
                        break;
                    };
                    match adb_transport::try_from_ffs_endpoints(ep1, ep2) {
                        Ok((r, w)) => link = Some(UsbLinkHandle::spawn(r, w, deps.clone())),
                        Err(e) => {
                            warn!("failed to start FunctionFS bulk I/O: {e}");
                            break;
                        }
                    }
                }
            }
        }
        if let Some(l) = link.take() {
            l.stop().await;
        }
        drop(bulk);
        drop(ep0_reader);
    }
}

#[derive(Clone)]
struct UsbSessionDeps {
    cfg: Arc<DaemonConfig>,
    jdwp: crate::jdwp::JdwpRegistry,
    apps: crate::track_app::AppProcessRegistry,
    keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    auth_server: Option<crate::android_auth::AdbdAuthServer>,
}

struct UsbLinkHandle {
    cancel: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl UsbLinkHandle {
    fn spawn(
        r: adb_transport::UsbFfsReader,
        w: adb_transport::UsbFfsWriter,
        deps: UsbSessionDeps,
    ) -> Self {
        let (cancel, cancel_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(usb_link(
            PacketReader::UsbFfs(r),
            PacketWriter::UsbFfs(w),
            deps,
            cancel_rx,
        ));
        Self { cancel, task }
    }

    async fn stop(mut self) {
        let _ = self.cancel.send(());
        if tokio::time::timeout(Duration::from_secs(3), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

/// Run the persistent USB link for one ENABLE period (see [`crate::usb_link`]).
async fn usb_link(
    reader: PacketReader,
    writer: PacketWriter,
    deps: UsbSessionDeps,
    cancel: tokio::sync::oneshot::Receiver<()>,
) {
    let end = crate::usb_link::run_usb_link(
        reader,
        writer,
        cancel,
        move |r, w| {
            let d = deps.clone();
            async move {
                // AOSP registers the FFS transport with no serial (`register_usb_transport(...,
                // nullptr, ...)`), so `reverse --list` shows "(reverse)" for it.
                if let Err(e) = run_daemon_transport(
                    String::new(),
                    r,
                    w,
                    d.cfg,
                    d.jdwp,
                    d.apps,
                    d.keys,
                    None,
                    d.auth_server,
                )
                .await
                {
                    debug!("USB session ended: {e}");
                }
            }
        },
        |_| true,
    )
    .await;
    debug!(?end, "USB link stopped");
}

/// Register a newly accepted incoming stream in `ctx.streams` and emit `OKAY`.
async fn accept_open_stream(
    ctx: &Arc<DaemonConnCtx>,
    local_id: u32,
    peer_id: u32,
    peer_ack: u32,
) -> DeviceStream {
    ctx.scheduler.register_stream(local_id);
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    let send_window = Arc::new(StreamSendWindow::new(ctx.delayed_ack, peer_ack));
    let in_flight = Arc::new(AtomicU32::new(0));
    ctx.streams.lock().await.insert(
        local_id,
        StreamRegistryEntry {
            peer_id,
            data_tx,
            send_window: send_window.clone(),
            in_flight_rx_bytes: in_flight.clone(),
        },
    );

    let ack = if ctx.delayed_ack {
        Some(DEVICE_DELAYED_ACK_WINDOW)
    } else {
        None
    };
    ctx.scheduler
        .push_control(Packet::okay(local_id, peer_id, ack, ctx.skip_checksum));

    DeviceStream::new(
        ctx.clone(),
        local_id,
        peer_id,
        data_rx,
        send_window,
        in_flight,
    )
}

enum RevocationEvent {
    Revoked(String),
    Lagged,
    Closed,
}

/// Receive the next framework key revocation (propagating lag so callers can re-verify authorization).
async fn recv_revocation(
    rx: &mut Option<tokio::sync::broadcast::Receiver<String>>,
) -> RevocationEvent {
    let Some(r) = rx.as_mut() else {
        return std::future::pending().await;
    };
    match r.recv().await {
        Ok(s) => RevocationEvent::Revoked(s),
        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => RevocationEvent::Lagged,
        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
            *rx = None;
            RevocationEvent::Closed
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon_transport(
    transport_serial: String,
    mut reader: PacketReader,
    mut writer: PacketWriter,
    config: Arc<DaemonConfig>,
    jdwp_registry: crate::jdwp::JdwpRegistry,
    app_registry: crate::track_app::AppProcessRegistry,
    authorized_keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    tls_acceptor: Option<TlsServerSetup>,
    auth_server: Option<crate::android_auth::AdbdAuthServer>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Key that authenticated this session (reported to the framework; checked on revocation).
    let mut session_key: Option<AdbPublicKey> = None;

    // Subscribe to framework key revocations BEFORE auth/CNXN so a `DD<pk>` arriving immediately
    // after approval/CNXN can never race past subscription.
    let mut revoke_rx = auth_server.as_ref().map(|srv| srv.subscribe_revocations());

    // 1. Wait for host CNXN (bounded by handshake timeout)
    let cnxn = tokio::time::timeout(AUTH_HANDSHAKE_TIMEOUT, reader.read_packet())
        .await
        .map_err(|_| "CNXN handshake timed out")??;
    if cnxn.header.command != Command::Cnxn {
        return Err("expected CNXN command from host".into());
    }

    let peer_version = cnxn.header.arg0;
    let skip_checksum = peer_version >= A_VERSION_SKIP_CHECKSUM;
    if !skip_checksum {
        cnxn.verify_checksum()?;
    }

    if crate::logging::is_logging_enabled(crate::logging::LogType::Connection).await {
        info!(
            "received CNXN: version={}, maxdata = {}, banner = '{}'",
            cnxn.header.arg0,
            cnxn.header.arg1,
            String::from_utf8_lossy(&cnxn.payload)
        );
    }
    let host_banner = adb_proto::DeviceBanner::parse(&cnxn.payload);
    let host_wants_dack = host_banner.supports_delayed_ack();
    let delayed_ack = config.enable_delayed_ack && host_wants_dack;
    // Never exceed the peer's advertised max payload (AOSP floors at 4 KiB only for legacy peers).
    let peer_max = if cnxn.header.arg1 == 0 { MAX_PAYLOAD_V1 } else { cnxn.header.arg1 };
    let max_payload = config.max_payload.min(peer_max).max(256);
    // Never accept packets larger than the payload size we advertise in our CNXN reply.
    reader.set_max_payload(config.max_payload.max(256) as usize);

    // 1a. Android 11+ wireless mTLS (`STLS`) upgrade when `tls_enabled == true`.
    let mut authenticated_via_mtls = false;
    if let Some(setup) = tls_acceptor {
        let acceptor = setup.acceptor().await?;
        // Send STLS(A_STLS_VERSION) and wait for host's STLS acknowledgment.
        let stls_req = Packet::stls(A_STLS_VERSION);
        writer.write_packet(&stls_req).await?;
        writer.flush().await?;

        let stls_resp = tokio::time::timeout(AUTH_HANDSHAKE_TIMEOUT, reader.read_packet())
            .await
            .map_err(|_| "STLS handshake timed out")??;
        if stls_resp.header.command != Command::Stls {
            return Err("expected STLS response from host".into());
        }
        if !skip_checksum {
            stls_resp.verify_checksum()?;
        }

        let raw_tcp = match (reader, writer) {
            (PacketReader::Tcp(r), PacketWriter::Tcp(w)) => {
                reunite_tcp(r, w).map_err(|e| format!("failed to reunite TCP for STLS: {e}"))?
            }
            _ => return Err("STLS requires TCP transport".into()),
        };

        let (tls_r, tls_w, peer_certs) =
            tokio::time::timeout(AUTH_HANDSHAKE_TIMEOUT, upgrade_tcp_to_tls_server(raw_tcp, acceptor))
                .await
                .map_err(|_| "TLS server upgrade timed out")??;

        if config.auth_required {
            let client_cert = peer_certs
                .first()
                .ok_or("mTLS client did not present a certificate")?;
            let client_pk = extract_rsa_pubkey_from_cert(client_cert.as_ref())?;
            let keys = effective_authorized_keys_async(
                &authorized_keys,
                &config.authorized_key_files,
            )
            .await;
            // Preserve the matched `AdbPublicKey` entry (including its `" user@host"` comment from
            // `adb_keys`) so `WE`/`WF` match AOSP `AdbKeyStore` and paired keys don't expire early.
            let Some(matched_pk) = find_authorized_key(&keys, &client_pk).cloned() else {
                warn!(
                    fp = ?client_pk.fingerprint_sha256(),
                    "mTLS client certificate public key is not in authorized_keys"
                );
                return Err("mTLS client certificate unauthorized".into());
            };
            session_key = Some(matched_pk);
        }
        authenticated_via_mtls = true;
        reader = PacketReader::Tls(tls_r);
        reader.set_max_payload(config.max_payload as usize);
        writer = PacketWriter::Tls(tls_w);
        debug!("adbd mTLS (STLS) upgrade complete");
    }

    // 1b. Perform strict RSA AUTH challenge if authentication is required and not already mTLS-authed.
    //
    // Proof-of-possession: every failed `AUTH_SIGNATURE` (token, signature) pair is retained. When
    // the host finally offers `AUTH_RSAPUBLICKEY` (AOSP hosts always try their private keys first),
    // the offered key MUST verify one of those earlier signatures — so nobody can get a session
    // approved for a public key whose private key they do not hold. This needs no extra round trip,
    // so it stays wire-compatible with official `adb` (which sends CNXN-awaiting pubkey only once).
    let mut approved_interactively = false;
    if config.auth_required && !authenticated_via_mtls {
        use rand::RngCore;
        let mut token = [0u8; adb_proto::AUTH_TOKEN_SIZE];
        rand::thread_rng().fill_bytes(&mut token);
        let auth_req = Packet::auth(adb_proto::AUTH_TOKEN, token.to_vec(), false);
        writer.write_packet(&auth_req).await?;
        writer.flush().await?;

        let mut failed_sigs: std::collections::VecDeque<([u8; adb_proto::AUTH_TOKEN_SIZE], Bytes)> =
            std::collections::VecDeque::new();
        let mut failed_auth_attempts = 0usize;
        // Once the user has been prompted, AOSP waits indefinitely (the transport just stays
        // "unauthorized"); before that, a silent peer is dropped after the handshake timeout.
        let mut prompted = false;
        loop {
            let auth_resp = if prompted {
                reader.read_packet().await?
            } else {
                tokio::time::timeout(AUTH_HANDSHAKE_TIMEOUT, reader.read_packet())
                    .await
                    .map_err(|_| "AUTH handshake timed out")??
            };
            if auth_resp.header.command != Command::Auth {
                return Err("expected AUTH packet from host during authentication".into());
            }
            if !skip_checksum {
                auth_resp.verify_checksum()?;
            }
            match auth_resp.header.arg0 {
                adb_proto::AUTH_SIGNATURE => {
                    if auth_resp.payload.len() > MAX_AUTH_SIG_BYTES {
                        return Err("AUTH_SIGNATURE payload exceeds maximum RSA signature size".into());
                    }
                    let keys = effective_authorized_keys_async(
                        &authorized_keys,
                        &config.authorized_key_files,
                    )
                    .await;
                    let sig_bytes = auth_resp.payload.clone();
                    let tok_copy = token;
                    let matched = tokio::task::spawn_blocking(move || {
                        keys.into_iter()
                            .find(|pk| pk.verify_token(&tok_copy, &sig_bytes))
                    })
                    .await
                    .map_err(|e| format!("AUTH verify task failed: {e}"))?;
                    if let Some(k) = matched {
                        session_key = Some(k);
                        break;
                    }
                    if failed_sigs.len() >= MAX_REMEMBERED_FAILED_SIGS {
                        failed_sigs.pop_front();
                    }
                    failed_sigs.push_back((token, auth_resp.payload.clone()));
                    let before = failed_auth_attempts;
                    failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                    if before > AUTH_FAILURES_BEFORE_THROTTLE {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    rand::thread_rng().fill_bytes(&mut token);
                    let challenge = Packet::auth(adb_proto::AUTH_TOKEN, token.to_vec(), false);
                    writer.write_packet(&challenge).await?;
                    writer.flush().await?;
                }
                adb_proto::AUTH_RSAPUBLICKEY => {
                    let pubkey_str = std::str::from_utf8(
                        auth_resp
                            .payload
                            .strip_suffix(&[0])
                            .unwrap_or(&auth_resp.payload),
                    )
                    .map_err(|_| "invalid UTF-8 in AUTH_RSAPUBLICKEY")?
                    .to_string();
                    // Strictly parse single-line AOSP wire format (rejects PEM, newlines, NULs,
                    // and control chars to prevent multi-key injection into `adb_keys`).
                    let offered = AdbPublicKey::parse_android_wire(&pubkey_str)
                        .map_err(|e| format!("invalid AUTH_RSAPUBLICKEY: {e}"))?;
                    let canonical_line = offered
                        .to_android_pubkey_line()
                        .map_err(|e| format!("failed to canonicalize AUTH_RSAPUBLICKEY: {e}"))?;
                    let offered_chk = offered.clone();
                    let sigs_chk = failed_sigs.clone();
                    let proven = tokio::task::spawn_blocking(move || {
                        sigs_chk
                            .iter()
                            .any(|(t, sig)| offered_chk.verify_token(t, sig))
                    })
                    .await
                    .unwrap_or(false);
                    if !proven {
                        warn!("rejecting AUTH_RSAPUBLICKEY without prior proof-of-possession signature");
                        return Err("public key offered without proof of possession".into());
                    }
                    let keys = effective_authorized_keys_async(
                        &authorized_keys,
                        &config.authorized_key_files,
                    )
                    .await;
                    if let Some(matched) = find_authorized_key(&keys, &offered).cloned() {
                        session_key = Some(matched);
                        break;
                    }
                    let Some(ref auth_srv) = auth_server else {
                        warn!("rejecting unauthorized AUTH_RSAPUBLICKEY (no interactive approval)");
                        return Err("unauthorized host public key".into());
                    };
                    // Wait for interactive user approval (AOSP: no timeout; the request is queued
                    // until the framework connects) while still polling `reader` so a peer
                    // disconnect immediately cancels the prompt.
                    prompted = true;
                    let prompt_res = tokio::select! {
                        res = async {
                            if !auth_srv.wait_for_framework(AUTH_FRAMEWORK_WAIT).await {
                                return Err(std::io::Error::other("framework unavailable"));
                            }
                            auth_srv.prompt_user_approval(&canonical_line).await
                        } => res,
                        pkt_res = reader.read_packet() => {
                            match pkt_res {
                                Ok(_) => return Err("unexpected packet while awaiting user approval".into()),
                                Err(e) => return Err(format!("peer disconnected during user approval: {e}").into()),
                            }
                        }
                    };
                    match prompt_res {
                        Ok(true) => {
                            // Valid for THIS connection only ("Always allow" is persisted to
                            // adb_keys by system_server and picked up by the next auth).
                            info!("host public key approved via adbd_auth framework IPC");
                            approved_interactively = true;
                            session_key = Some(offered);
                            break;
                        }
                        // AOSP has no "denied" callback: the transport simply stays
                        // unauthorized, still processing further AUTH packets from the host.
                        Ok(false) => {
                            warn!("host public key denied by user via adbd_auth IPC");
                        }
                        Err(e) => {
                            warn!("adbd_auth IPC error: {e}");
                        }
                    }
                }
                _ => return Err("unknown AUTH type".into()),
            }
        }
    }

    // 2. Respond with device CNXN banner matching negotiated version
    // AOSP `supported_features()` (device build), in AOSP order; adbd always appends
    // `delayed_ack` (ours unless disabled with `--no-delayed-ack`).
    let mut feat_list = DEVICE_FEATURES.to_vec();
    if config.enable_delayed_ack {
        feat_list.push("delayed_ack");
    }
    let features = feat_list.join(",");
    let banner = format!(
        "{}::ro.product.name={};ro.product.model={};ro.product.device={};features={features}\0",
        config.device_banner, config.product_name, config.product_model, config.product_device
    );
    let reply_version = if skip_checksum {
        A_VERSION_SKIP_CHECKSUM
    } else {
        A_VERSION_MIN
    };
    let reply = Packet::cnxn(reply_version, max_payload, banner.into_bytes());
    writer.write_packet(&reply).await?;
    // AOSP `handle_online`: an online transport stops the adbd watchdog until it goes offline.
    let _online_guard = crate::watchdog::ConnectionGuard::new();
    writer.flush().await?;

    // 3. Setup unified 3-Tier FIFO Priority Scheduler & Writer Task
    let scheduler = DeviceTxScheduler::new();
    let sched_tx = scheduler.clone();
    let (tx_done_tx, mut tx_done_rx) = tokio::sync::oneshot::channel::<()>();
    let mut tx_task = tokio::spawn(async move {
        let _done_guard = tx_done_tx;
        while let Some(pkt) = sched_tx.pop().await {
            let is_low_latency = pkt.payload.len() <= 4096;
            if writer.write_packet(&pkt).await.is_err() {
                break;
            }
            if (is_low_latency || sched_tx.is_empty()) && writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let next_id = Arc::new(AtomicU32::new(100));
    let reverse_map: ReverseMap = Arc::new(Mutex::new(HashMap::new()));
    let pending_opens: PendingHostOpens = Arc::new(Mutex::new(HashMap::new()));
    let reconnect_notify = Arc::new(tokio::sync::Notify::new());
    let ctx = Arc::new(DaemonConnCtx {
        delayed_ack,
        skip_checksum,
        max_payload,
        scheduler: scheduler.clone(),
        streams: Arc::new(Mutex::new(HashMap::new())),
        transport_serial,
    });

    let max_rx_in_flight = if delayed_ack {
        DEVICE_DELAYED_ACK_WINDOW.saturating_add(max_payload)
    } else {
        max_payload.saturating_mul(4).max(64 * 1024)
    };

    // Report the authenticated key to the framework ("connected devices" UI) and verify it wasn't
    // already revoked between approval and loop entry.
    let session_key_line = session_key.as_ref().and_then(|k| k.to_android_pubkey_line().ok());
    // A `DD` revocation that raced with authentication is still buffered in `revoke_rx` (it was
    // subscribed before AUTH) and is handled by the first iteration of the packet loop.
    if session_key.is_none() {
        revoke_rx = None;
    }
    if let (Some(srv), Some(line)) = (&auth_server, &session_key_line) {
        if authenticated_via_mtls {
            srv.notify_tls_connected(crate::android_auth::AdbTransportType::Wifi, line).await;
        } else if !approved_interactively {
            // AOSP sends `CK` only for pre-authorized `AUTH_SIGNATURE` keys (`AdbDebuggingManager`
            // already registered the connection when sending `OK` for an interactive `PK` prompt).
            srv.notify_connected(line).await;
        }
    }

    // 4. Inbound packet processing loop
    loop {
        let pkt = tokio::select! {
            r = reader.read_packet() => match r {
                Ok(p) => p,
                Err(_) => break,
            },
            rev = recv_revocation(&mut revoke_rx) => {
                match rev {
                    RevocationEvent::Revoked(revoked) => {
                        if let Ok(revoked_key) = AdbPublicKey::parse(revoked.trim_end_matches('\0')) {
                            // Remove revoked key from any in-memory list as well (prevents paired
                            // keys pinned in memory from surviving revocation).
                            authorized_keys
                                .write()
                                .await
                                .retain(|k| k.rsa_public_key() != revoked_key.rsa_public_key());
                            if let Some(k) = &session_key
                                && revoked_key.rsa_public_key() == k.rsa_public_key()
                            {
                                info!("session key revoked by framework; closing transport");
                                break;
                            }
                        }
                    }
                    RevocationEvent::Lagged => {
                        // Broadcast lagged (>256 revocations): re-check disk/memory authorization
                        // so no active session can silently bypass a bulk revocation burst.
                        if let Some(k) = &session_key
                            && !approved_interactively
                        {
                            let keys = effective_authorized_keys_async(
                                &authorized_keys,
                                &config.authorized_key_files,
                            )
                            .await;
                            if !key_is_authorized(&keys, k) {
                                info!("session key no longer authorized after revocation lag; closing transport");
                                break;
                            }
                        }
                    }
                    RevocationEvent::Closed => {}
                }
                continue;
            }
            _ = reconnect_notify.notified() => break,
            // Writer died (peer stopped reading / socket error): stop processing input immediately.
            _ = &mut tx_done_rx => break,
        };

        if !skip_checksum && let Err(e) = pkt.verify_checksum() {
            warn!("dropping inbound packet with invalid checksum: {e}");
            continue;
        }

        match pkt.header.command {
            Command::Open => {
                let peer_id = pkt.header.arg0;
                let peer_ack = pkt.header.arg1;
                if peer_id == 0 {
                    warn!("ignoring OPEN with invalid local-id 0");
                    continue;
                }
                if ctx.streams.lock().await.len() >= MAX_CONCURRENT_STREAMS {
                    warn!(peer_id, "rejecting OPEN: concurrent stream limit reached");
                    scheduler.push_control(Packet::clse(0, peer_id));
                    continue;
                }
                let dest = pkt.open_destination();
                if crate::logging::is_logging_enabled(crate::logging::LogType::Service).await {
                    let name = if ctx.transport_serial.is_empty() {
                        "UsbFfs"
                    } else {
                        &ctx.transport_serial
                    };
                    info!("transport {name} opening service {dest}");
                }
                if crate::android_os::is_android() {
                    // Android 17 adbd logs every service request (`daemon_service_to_fd`).
                    info!("adbd service requested '{dest}'");
                } else {
                    debug!(peer_id, service = %dest, "OPEN");
                }
                let local_id = loop {
                    let id = next_id.fetch_add(1, Ordering::Relaxed);
                    if id != 0 && !ctx.streams.lock().await.contains_key(&id) {
                        break id;
                    }
                };

                // AOSP `daemon_service_to_fd`: in trade-in mode only `shell:tradeinmode …` (and
                // `root:` on debuggable builds) are served; socket specs and the
                // `daemon_service_to_socket` services are resolved before that check.
                if crate::tradeinmode::is_in_tradeinmode()
                    && !crate::endpoints::is_socket_endpoint(&dest)
                    && !is_daemon_socket_service(&dest)
                    && !crate::tradeinmode::allow_tradeinmode_command(
                        pkt.payload.split(|&b| b == 0).next().unwrap_or(&[]),
                        config.debuggable,
                    )
                {
                    scheduler.push_control(Packet::clse(0, peer_id));
                    continue;
                }

                if let Some(shell_spec) = adb_proto::ShellServiceSpec::parse(&dest) {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let is_logcat_cmd = is_exact_logcat_shell_cmd(&shell_spec.command);
                    if is_logcat_cmd
                        && !std::path::Path::new("/system/bin/logcat").exists()
                        && !std::path::Path::new("/usr/bin/logcat").exists()
                    {
                        let is_v2 = shell_spec.is_v2;
                        tokio::spawn(async move {
                            crate::logcat::handle_logcat_service("", is_v2, dev_stream).await;
                        });
                    } else {
                        // Non-UTF-8 service name: pass the command's raw bytes through.
                        let raw_cmd = std::str::from_utf8(
                            pkt.payload.split(|&b| b == 0).next().unwrap_or(&[]),
                        )
                        .is_err()
                        .then(|| {
                            let raw = pkt.payload.split(|&b| b == 0).next().unwrap_or(&[]);
                            raw.iter()
                                .position(|&b| b == b':')
                                .map(|i| raw[i + 1..].to_vec())
                                .unwrap_or_default()
                        });
                        tokio::spawn(async move {
                            ServiceHandler::handle_shell_spec_raw(&shell_spec, raw_cmd, dev_stream)
                                .await;
                        });
                    }
                } else if crate::endpoints::is_socket_endpoint(&dest) {
                    // Never connect inline: a slow DNS / SYN to an unreachable host would freeze
                    // every other stream on this transport.
                    let ctx2 = ctx.clone();
                    let sched2 = scheduler.clone();
                    tokio::spawn(async move {
                        match tokio::time::timeout(
                            Duration::from_secs(10),
                            crate::endpoints::connect_endpoint(&dest),
                        )
                        .await
                        {
                            Ok(Ok(io_stream)) => {
                                let dev_stream =
                                    accept_open_stream(&ctx2, local_id, peer_id, peer_ack).await;
                                spawn_device_io_pump(io_stream, dev_stream).await;
                            }
                            Ok(Err(e)) => {
                                debug!(%dest, "endpoint connect failed: {e}");
                                sched2.push_control(Packet::clse(0, peer_id));
                            }
                            Err(_) => {
                                debug!(%dest, "endpoint connect timed out");
                                sched2.push_control(Packet::clse(0, peer_id));
                            }
                        }
                    });
                } else if dest.starts_with("sync:") {
                    let (sock_client, sock_engine) = match tokio::net::UnixStream::pair() {
                        Ok(p) => p,
                        Err(_) => {
                            scheduler.push_control(Packet::clse(0, peer_id));
                            continue;
                        }
                    };
                    crate::service::enlarge_socket_buffers(&sock_client, 1024 * 1024);
                    crate::service::enlarge_socket_buffers(&sock_engine, 1024 * 1024);
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    tokio::spawn(async move {
                        crate::sync::run_sync_service(sock_engine).await;
                    });
                    tokio::spawn(async move {
                        spawn_device_io_pump(sock_client, dev_stream).await;
                    });
                } else if dest.starts_with("reverse:") {
                    let ctx2 = ctx.clone();
                    let next_id2 = next_id.clone();
                    let rmap = reverse_map.clone();
                    let popens = pending_opens.clone();
                    tokio::spawn(async move {
                        let mut dev_stream =
                            accept_open_stream(&ctx2, local_id, peer_id, peer_ack).await;
                        let resp =
                            ServiceHandler::handle_reverse(&dest, &next_id2, &ctx2, &rmap, &popens)
                                .await;
                        let _ = dev_stream.send(Bytes::from(resp)).await;
                        dev_stream.close().await;
                    });
                } else if dest == "http-proxy:" || dest.starts_with("http-proxy:") {
                    if !config.enable_http_proxy_service {
                        warn!("rejecting http-proxy: OPEN (service disabled by default)");
                        scheduler.push_control(Packet::clse(0, peer_id));
                        continue;
                    }
                    let (sock_client, sock_engine) = match tokio::net::UnixStream::pair() {
                        Ok(p) => p,
                        Err(_) => {
                            scheduler.push_control(Packet::clse(0, peer_id));
                            continue;
                        }
                    };
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let policy = config.http_proxy_policy;
                    tokio::spawn(async move {
                        let _ =
                            crate::http_proxy::handle_proxy_client_with_policy(sock_engine, policy)
                                .await;
                    });
                    tokio::spawn(async move {
                        spawn_device_io_pump(sock_client, dev_stream).await;
                    });
                } else if dest == "root" || dest == "root:" {
                    let (dbg, root) = (config.debuggable, config.is_root);
                    spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                        ServiceHandler::handle_root(dbg, root).await
                    });
                } else if dest == "unroot" || dest == "unroot:" {
                    let root = config.is_root;
                    spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                        ServiceHandler::handle_unroot(root).await
                    });
                } else if dest == "reboot" || dest == "reboot:" || dest.starts_with("reboot:") {
                    let target = dest
                        .strip_prefix("reboot:")
                        .or_else(|| dest.strip_prefix("reboot"))
                        .unwrap_or("")
                        .to_string();
                    // AOSP `reboot_device`: only non-debuggable recovery builds set
                    // `sys.powerctl` directly; everything else runs `/system/bin/reboot <arg>`
                    // as a raw subprocess.
                    let recovery_powerctl =
                        config.device_banner == "recovery" && !config.debuggable;
                    let subprocess = if recovery_powerctl {
                        None
                    } else {
                        crate::service::aosp_subprocess_command(
                            "/system/bin/reboot",
                            &format!("/system/bin/reboot {target}"),
                        )
                    };
                    if let Some(cmd) = subprocess {
                        spawn_raw_subprocess(&ctx, local_id, peer_id, peer_ack, cmd);
                    } else {
                        let ctx2 = ctx.clone();
                        tokio::spawn(async move {
                            let dev_stream = accept_open_stream(&ctx2, local_id, peer_id, peer_ack).await;
                            let msg = ServiceHandler::handle_reboot(&target).await;
                            let (mut r, w) = dev_stream.split();
                            if !msg.is_empty() {
                                let _ = w.send(Bytes::from(msg)).await;
                            } else if crate::android_os::is_android() {
                                // AOSP: "Don't return early. Give the reboot command time to take
                                // effect to avoid messing up scripts which do
                                // `adb reboot && adb wait-for-device`" — keep the stream open.
                                while r.recv().await.is_some() {}
                            }
                            w.close().await;
                        });
                    }
                } else if dest == "remount" || dest == "remount:" || dest.starts_with("remount:") {
                    let flags = dest
                        .strip_prefix("remount:")
                        .or_else(|| dest.strip_prefix("remount"))
                        .unwrap_or("")
                        .to_string();
                    let root = config.is_root;
                    if let Some(cmd) = crate::service::aosp_subprocess_command(
                        "/system/bin/remount",
                        &format!("/system/bin/remount {flags}"),
                    ) {
                        spawn_raw_subprocess(&ctx, local_id, peer_id, peer_ack, cmd);
                    } else {
                        spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                            ServiceHandler::handle_remount(&flags, root).await
                        });
                    }
                } else if dest.starts_with("sideload-host:") || dest.starts_with("sideload:") {
                    // On real Android, OTA sideload is served strictly by recovery `minadbd`,
                    // never by normal-boot `adbd`.
                    if crate::android_os::is_android() {
                        warn!("rejecting {dest} in normal-boot adbd (use recovery minadbd)");
                        scheduler.push_control(Packet::clse(0, peer_id));
                    } else {
                        let dev_stream =
                            accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                        let service_dest = dest.to_string();
                        tokio::spawn(async move {
                            crate::sideload::handle_sideload_service(&service_dest, dev_stream)
                                .await;
                        });
                    }
                } else if dest.starts_with("abb_exec:") || dest.starts_with("abb:") {
                    let is_v2 = dest.starts_with("abb:");
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let service_dest = dest.to_string();
                    tokio::spawn(async move {
                        crate::abb::handle_abb_service(&service_dest, is_v2, dev_stream).await;
                    });
                } else if dest == "jdwp" {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let reg = jdwp_registry.clone();
                    tokio::spawn(async move {
                        crate::jdwp::handle_jdwp_list(reg, dev_stream).await;
                    });
                } else if dest == "track-jdwp" {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let reg = jdwp_registry.clone();
                    tokio::spawn(async move {
                        crate::jdwp::handle_track_jdwp(reg, dev_stream).await;
                    });
                } else if dest == "track-app" {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let areg = app_registry.clone();
                    tokio::spawn(async move {
                        crate::track_app::handle_track_app(areg, dev_stream).await;
                    });
                } else if let Some(pid_str) = dest.strip_prefix("jdwp:") {
                    if let Ok(pid) = pid_str.parse::<u32>() {
                        if let Some(proc) = jdwp_registry.get_process(pid).await {
                            let dev_stream =
                                accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                            let reg = jdwp_registry.clone();
                            tokio::spawn(async move {
                                crate::jdwp::handle_jdwp_attach(reg, proc, dev_stream).await;
                            });
                        } else {
                            scheduler.push_control(Packet::clse(0, peer_id));
                        }
                    } else {
                        scheduler.push_control(Packet::clse(0, peer_id));
                    }
                } else if dest == "logcat" || dest == "logcat:" || dest.starts_with("logcat:") {
                    let args = dest
                        .strip_prefix("logcat:")
                        .or_else(|| dest.strip_prefix("logcat"))
                        .unwrap_or("");
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let args_str = args.to_string();
                    tokio::spawn(async move {
                        crate::logcat::handle_logcat_service(&args_str, false, dev_stream).await;
                    });
                } else if let Some(args) = dest.strip_prefix("backup:")
                    && let Some(cmd) = crate::service::aosp_subprocess_command(
                        "/system/bin/bu",
                        &format!("/system/bin/bu backup {args}"),
                    )
                {
                    spawn_raw_subprocess(&ctx, local_id, peer_id, peer_ack, cmd);
                } else if dest.starts_with("restore:")
                    && let Some(cmd) = crate::service::aosp_subprocess_command(
                        "/system/bin/bu",
                        "/system/bin/bu restore",
                    )
                {
                    spawn_raw_subprocess(&ctx, local_id, peer_id, peer_ack, cmd);
                } else if let Some(cmd) = (dest.starts_with("disable-verity:")
                    || dest.starts_with("enable-verity:"))
                .then(|| {
                    let bin = if dest.starts_with("enable") {
                        "/system/bin/enable-verity"
                    } else {
                        "/system/bin/disable-verity"
                    };
                    crate::service::aosp_subprocess_command(bin, bin)
                })
                .flatten()
                {
                    spawn_raw_subprocess(&ctx, local_id, peer_id, peer_ack, cmd);
                } else if let Some(args) = dest.strip_prefix("backup:") {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    let args_str = args.to_string();
                    tokio::spawn(async move {
                        ServiceHandler::handle_backup_or_restore(false, &args_str, dev_stream)
                            .await;
                    });
                } else if dest == "restore" || dest == "restore:" || dest.starts_with("restore:") {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    tokio::spawn(async move {
                        ServiceHandler::handle_backup_or_restore(true, "", dev_stream).await;
                    });
                } else if dest == "disable-verity" || dest == "disable-verity:" {
                    let root = config.is_root;
                    spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                        ServiceHandler::handle_verity(false, root).await
                    });
                } else if dest == "enable-verity" || dest == "enable-verity:" {
                    let root = config.is_root;
                    spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                        ServiceHandler::handle_verity(true, root).await
                    });
                } else if let Some(port_str) = dest.strip_prefix("tcpip:") {
                    // AOSP: `sscanf(name, "%d", &port) != 1` refuses the service (trailing
                    // garbage such as `5555x` is accepted).
                    match scanf_int(port_str) {
                        Some(port) => {
                            spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                                ServiceHandler::handle_tcpip_switch(Some(port)).await
                            });
                        }
                        None => scheduler.push_control(Packet::clse(0, peer_id)),
                    }
                } else if dest == "usb" || dest == "usb:" {
                    spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                        ServiceHandler::handle_tcpip_switch(None).await
                    });
                } else if dest == "framebuffer" || dest == "framebuffer:" {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    tokio::spawn(async move {
                        ServiceHandler::handle_framebuffer(dev_stream).await;
                    });
                } else if dest == "reconnect" || dest == "reconnect:" {
                    // Never send inline inside the packet-reader loop: when delayed_ack is active
                    // and `peer_ack == 0`, `send()` must wait for an `OKAY` processed by this loop!
                    let ctx2 = ctx.clone();
                    let notify2 = reconnect_notify.clone();
                    tokio::spawn(async move {
                        let mut dev_stream =
                            accept_open_stream(&ctx2, local_id, peer_id, peer_ack).await;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            dev_stream.send(Bytes::from_static(b"done")),
                        )
                        .await;
                        dev_stream.close().await;
                        notify2.notify_one();
                    });
                } else if dest == "spin" {
                    let dbg = config.debuggable;
                    spawn_oneshot_reply(&ctx, local_id, peer_id, peer_ack, async move {
                        ServiceHandler::handle_spin(dbg)
                    });
                } else if let Some(sz_str) = dest.strip_prefix("sink:")
                    && let Ok(sz) = sz_str.parse::<u64>()
                {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    tokio::spawn(async move {
                        ServiceHandler::handle_sink(sz, dev_stream).await;
                    });
                } else if let Some(sz_str) = dest.strip_prefix("source:")
                    && let Ok(sz) = sz_str.parse::<u64>()
                {
                    let dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
                    tokio::spawn(async move {
                        ServiceHandler::handle_source(sz, dev_stream).await;
                    });
                } else {
                    scheduler.push_control(Packet::clse(0, peer_id));
                }
            }
            Command::Okay => {
                let peer_id = pkt.header.arg0;
                let local_id = pkt.header.arg1;
                let ack_res = pkt.try_okay_ack_bytes();

                if let Some(sender) = pending_opens.lock().await.remove(&local_id) {
                    let ack = match ack_res {
                        Ok(a) => a,
                        Err(e) => {
                            warn!(local_id, "rejecting reverse OPEN OKAY with invalid ack: {e}");
                            let _ = sender.send(Err(()));
                            scheduler.push_control(Packet::clse(local_id, peer_id));
                            continue;
                        }
                    };
                    // In delayed_ack mode, a missing 4B ack payload on reverse OPEN grants 0
                    // initial send credit rather than fabricating 2 MiB.
                    let initial_credit = if ctx.delayed_ack {
                        ack.unwrap_or(0)
                    } else {
                        ack.unwrap_or(DEVICE_DELAYED_ACK_WINDOW)
                    };
                    // Register synchronously, before the next inbound packet is processed.
                    ctx.scheduler.register_stream(local_id);
                    let (data_tx, data_rx) = mpsc::unbounded_channel();
                    let send_window = Arc::new(StreamSendWindow::new(
                        ctx.delayed_ack,
                        initial_credit,
                    ));
                    let in_flight = Arc::new(AtomicU32::new(0));
                    ctx.streams.lock().await.insert(
                        local_id,
                        StreamRegistryEntry {
                            peer_id,
                            data_tx,
                            send_window: send_window.clone(),
                            in_flight_rx_bytes: in_flight.clone(),
                        },
                    );
                    let opened = crate::service::OpenedHostStream {
                        peer_id,
                        data_rx,
                        send_window,
                        in_flight,
                    };
                    if sender.send(Ok(opened)).is_err() {
                        // The waiter gave up (timeout): undo and close.
                        if let Some(e) = ctx.streams.lock().await.remove(&local_id) {
                            e.send_window.mark_closed();
                        }
                        scheduler.remove_stream(local_id);
                        scheduler.push_control(Packet::clse(local_id, peer_id));
                    }
                } else if let Some(entry) = ctx.streams.lock().await.get(&local_id)
                    && entry.peer_id == peer_id
                {
                    match ack_res {
                        Ok(ack) if !ctx.delayed_ack || ack.is_some() => {
                            entry.send_window.add_credit(ack);
                        }
                        Ok(_) => {
                            warn!(local_id, "ignoring delayed_ack OKAY without 4-byte payload");
                        }
                        Err(e) => {
                            warn!(local_id, "ignoring malformed OKAY: {e}");
                        }
                    }
                }
            }
            Command::Wrte => {
                let local_id = pkt.header.arg1;
                let peer_id = pkt.header.arg0;
                if pkt.payload.len() > ctx.max_payload as usize {
                    warn!(local_id, len = pkt.payload.len(), "closing stream: WRTE exceeds negotiated max_payload");
                    if let Some(removed) = ctx.streams.lock().await.remove(&local_id) {
                        removed.send_window.mark_closed();
                    }
                    scheduler.remove_stream(local_id);
                    scheduler.push_control(Packet::clse(local_id, peer_id));
                    continue;
                }
                // Charge zero-length WRTEs 1 byte so they cannot bypass the flow-control window.
                let len = (pkt.payload.len() as u32).max(1);

                let mut streams = ctx.streams.lock().await;
                if let Some(entry) = streams.get(&local_id) {
                    if entry.peer_id != peer_id {
                        continue;
                    }
                    let new_in_flight = entry
                        .in_flight_rx_bytes
                        .fetch_add(len, Ordering::AcqRel)
                        .saturating_add(len);
                    if new_in_flight > max_rx_in_flight {
                        warn!(
                            local_id,
                            new_in_flight,
                            max_rx_in_flight,
                            "closing stream due to flow-control window violation"
                        );
                        if let Some(removed) = streams.remove(&local_id) {
                            removed.send_window.mark_closed();
                        }
                        drop(streams);
                        scheduler.remove_stream(local_id);
                        scheduler.push_control(Packet::clse(local_id, peer_id));
                        continue;
                    }
                    let actual_len = pkt.payload.len() as u32;
                    if entry.data_tx.send(pkt.payload).is_err() {
                        // The service stopped reading but may still be writing (e.g. a shell's
                        // final Exit frame): discard the input and keep the credit flowing instead
                        // of tearing the stream down. Never inflate delayed_ack credit on 0-byte WRTE.
                        entry.in_flight_rx_bytes.fetch_sub(
                            len.min(entry.in_flight_rx_bytes.load(Ordering::Acquire)),
                            Ordering::AcqRel,
                        );
                        drop(streams);
                        if !ctx.delayed_ack {
                            scheduler.push_control(Packet::okay(
                                local_id,
                                peer_id,
                                None,
                                ctx.skip_checksum,
                            ));
                        } else if actual_len > 0 {
                            scheduler.push_control(Packet::okay(
                                local_id,
                                peer_id,
                                Some(actual_len),
                                ctx.skip_checksum,
                            ));
                        }
                    }
                } else {
                    drop(streams);
                    scheduler.push_control(Packet::clse(local_id, peer_id));
                }
            }
            Command::Cnxn => {
                // AOSP `handle_new_connection`: a new CNXN on a live transport tears the session
                // down (all streams closed). Over USB the link restarts a fresh session; over
                // TCP the host reconnects.
                info!("host sent CNXN on an established session; resetting");
                break;
            }
            Command::Clse => {
                let peer_id = pkt.header.arg0;
                let local_id = pkt.header.arg1;
                if let Some(sender) = pending_opens.lock().await.remove(&local_id) {
                    let _ = sender.send(Err(()));
                }
                let mut streams = ctx.streams.lock().await;
                let matches = streams
                    .get(&local_id)
                    .map(|e| peer_id == 0 || e.peer_id == peer_id)
                    .unwrap_or(false);
                if matches {
                    if let Some(entry) = streams.remove(&local_id) {
                        entry.send_window.mark_closed();
                    }
                    drop(streams);
                    scheduler.remove_stream(local_id);
                }
            }
            _ => {}
        }
    }

    for (_, (_, handle)) in reverse_map.lock().await.drain() {
        handle.abort();
    }
    for (_, sender) in pending_opens.lock().await.drain() {
        let _ = sender.send(Err(()));
    }
    for (_, entry) in ctx.streams.lock().await.drain() {
        entry.send_window.mark_closed();
    }
    scheduler.close();
    if let (Some(srv), Some(line)) = (&auth_server, &session_key_line) {
        if authenticated_via_mtls {
            srv.notify_tls_disconnected(crate::android_auth::AdbTransportType::Wifi, line).await;
        } else {
            srv.notify_disconnected(line).await;
        }
    }
    // Let the writer flush already-queued replies (e.g. `reconnect` "done" + CLSE) before teardown.
    if tokio::time::timeout(Duration::from_secs(2), &mut tx_task)
        .await
        .is_err()
    {
        tx_task.abort();
    }
    Ok(())
}

/// Spawn a one-shot service (reply text + ordered CLSE) off the packet reader loop so a slow
/// handler or a reply larger than the flow-control window can never deadlock the transport.
fn spawn_oneshot_reply<F>(ctx: &Arc<DaemonConnCtx>, local_id: u32, peer_id: u32, peer_ack: u32, fut: F)
where
    F: std::future::Future<Output = String> + Send + 'static,
{
    let ctx = ctx.clone();
    tokio::spawn(async move {
        let mut dev_stream = accept_open_stream(&ctx, local_id, peer_id, peer_ack).await;
        let msg = fut.await;
        if !msg.is_empty() {
            let _ = dev_stream.send(Bytes::from(msg.clone())).await;
        }
        dev_stream.close().await;
        // Under Android init, `adb root/unroot/tcpip/usb` restart adbd so init respawns it with the
        // new privileges / transport (AOSP behaviour).
        if msg.starts_with("restarting") && crate::android_os::is_managed_by_android_init() {
            tokio::time::sleep(Duration::from_secs(1)).await;
            std::process::exit(0);
        }
    });
}

/// Run an AOSP `StartSubprocess(cmd, nullptr, kRaw, kNone)` service (raw PTY, `sh -c`).
fn spawn_raw_subprocess(
    ctx: &Arc<DaemonConnCtx>,
    local_id: u32,
    peer_id: u32,
    peer_ack: u32,
    cmd: String,
) {
    let ctx2 = ctx.clone();
    tokio::spawn(async move {
        let dev_stream = accept_open_stream(&ctx2, local_id, peer_id, peer_ack).await;
        ServiceHandler::run_pty_subprocess(cmd.as_ref(), None, true, false, dev_stream).await;
    });
}

/// One `service.adb.listen_addrs` / `tcp.port` listener (AOSP `socket_spec_listen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenSpec {
    /// `loopback`: `None` = any address (dual stack), `Some(false)` = `localhost` (IPv4
    /// preferred), `Some(true)` = `::1`.
    Tcp { port: u16, loopback: Option<bool> },
    Vsock(u32),
    /// `acceptfd:<fd>`: an already bound + listening socket inherited from a launcher.
    AcceptFd(libc::c_int),
    /// `local:`/`localreserved:` (`/dev/socket/<name>`), `localfilesystem:<path>` or
    /// `localabstract:<name>` (libcutils `socket_local_server`).
    Local { name: String, namespace: LocalNamespace },
}

/// libcutils `ANDROID_SOCKET_NAMESPACE_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalNamespace {
    Abstract,
    Reserved,
    Filesystem,
}

/// Parse a listen socket spec like AOSP `socket_spec_listen` (daemon side).
pub fn parse_listen_spec(spec: &str) -> Result<ListenSpec, String> {
    if let Some(rest) = spec.strip_prefix("tcp:") {
        if rest.is_empty() {
            return Err("string after tcp specification is empty".into());
        }
        if let Ok(p) = rest.parse::<i64>() {
            if !(0..=65535).contains(&p) {
                return Err(format!("bad port number '{p}'"));
            }
            return Ok(ListenSpec::Tcp { port: p as u16, loopback: None });
        }
        // `android::base::ParseNetAddress`: `host:port`, `[v6]:port`.
        let (host, port) = if let Some(r) = rest.strip_prefix('[') {
            let (h, after) = r.split_once(']').ok_or("bad address")?;
            (h, after.strip_prefix(':').ok_or("bad address")?)
        } else {
            rest.rsplit_once(':').ok_or("bad address")?
        };
        let port: u16 = port
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("bad port number '{port}'"))?;
        return match host {
            "" | "localhost" => Ok(ListenSpec::Tcp { port, loopback: Some(false) }),
            "::1" => Ok(ListenSpec::Tcp { port, loopback: Some(true) }),
            _ => Err("listening on specified hostname currently unsupported".into()),
        };
    }
    if let Some(rest) = spec.strip_prefix("vsock:") {
        if rest.contains(':') {
            return Err("given vsock server socket string was invalid".into());
        }
        let port: i64 = rest.parse().map_err(|_| "could not parse vsock port".to_string())?;
        if port < 0 || port > u32::MAX as i64 {
            return Err("vsock port was negative.".into());
        }
        // VMADDR_PORT_ANY for port 0.
        return Ok(ListenSpec::Vsock(if port == 0 { u32::MAX } else { port as u32 }));
    }
    if let Some(rest) = spec.strip_prefix("acceptfd:") {
        // `ParseUint` + `<= INT_MAX`.
        return rest
            .parse::<u32>()
            .ok()
            .filter(|&fd| !rest.starts_with('+') && fd <= i32::MAX as u32)
            .map(|fd| ListenSpec::AcceptFd(fd as libc::c_int))
            .ok_or_else(|| "invalid fd".to_string());
    }
    // Daemon-side `kLocalSocketTypes`: `local` is the reserved namespace on the device.
    for (prefix, namespace) in [
        ("local:", LocalNamespace::Reserved),
        ("localreserved:", LocalNamespace::Reserved),
        ("localabstract:", LocalNamespace::Abstract),
        ("localfilesystem:", LocalNamespace::Filesystem),
    ] {
        if let Some(name) = spec.strip_prefix(prefix) {
            return Ok(ListenSpec::Local { name: name.to_string(), namespace });
        }
    }
    Err(format!("unknown socket specification:{spec}"))
}

/// Descriptors already claimed through `acceptfd:` (they are marked close-on-exec once adopted,
/// so a repeated listen on the same spec must not fail the "inherited" check).
static CLAIMED_ACCEPT_FDS: std::sync::Mutex<Vec<libc::c_int>> = std::sync::Mutex::new(Vec::new());

/// AOSP `socket_spec_listen("acceptfd:<fd>")`: the descriptor must have been inherited (not
/// close-on-exec) and be a socket; a `F_DUPFD_CLOEXEC` copy is returned so the listen contract
/// can succeed more than once. Unlike upstream we additionally require a listening socket (an
/// unlistened one would make `accept()` fail forever) and mark the inherited descriptor
/// close-on-exec so it does not leak into `adb shell` children. Errors carry `EINVAL`/`EBADF`
/// and are never retried.
fn claim_accept_fd(fd: libc::c_int) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let err = |errno: i32, msg: String| {
        std::io::Error::new(std::io::Error::from_raw_os_error(errno).kind(), msg)
    };
    let mut claimed = CLAIMED_ACCEPT_FDS.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: fcntl/getsockopt on an arbitrary integer only fail with EBADF/ENOTSOCK.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        let e = std::io::Error::last_os_error();
        return Err(err(libc::EBADF, format!("could not get flags of inherited fd {fd}: '{e}'")));
    }
    if flags & libc::FD_CLOEXEC != 0 && !claimed.contains(&fd) {
        return Err(err(libc::EINVAL, format!("fd {fd} was not inherited from parent")));
    }
    let sockopt = |opt: libc::c_int| -> Option<libc::c_int> {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid out-pointers.
        let rc = unsafe {
            libc::getsockopt(fd, libc::SOL_SOCKET, opt, (&mut val as *mut libc::c_int).cast(), &mut len)
        };
        (rc == 0).then_some(val)
    };
    if sockopt(libc::SO_TYPE).is_none() {
        return Err(err(libc::EINVAL, format!("fd {fd} does not refer to a socket")));
    }
    if sockopt(libc::SO_ACCEPTCONN) != Some(1) {
        return Err(err(libc::EINVAL, format!("fd {fd} is not a listening socket")));
    }
    // SAFETY: fd validated above.
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new_fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(err(libc::EBADF, format!("could not dup inherited fd {fd}: '{e}'")));
    }
    if !claimed.contains(&fd) {
        // SAFETY: fd is open (F_GETFD succeeded).
        unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        claimed.push(fd);
    }
    // SAFETY: freshly duplicated descriptor we exclusively own.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(new_fd) })
}

/// libcutils `socket_local_server(name, namespace, SOCK_STREAM)`: unlink stale filesystem
/// sockets, `SO_REUSEADDR`, bind, `listen(fd, 4)`.
fn bind_local_listen_spec(
    name: &str,
    namespace: LocalNamespace,
) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let path: Vec<u8> = match namespace {
        LocalNamespace::Abstract => {
            let mut p = vec![0u8];
            p.extend_from_slice(name.as_bytes());
            p
        }
        LocalNamespace::Reserved => format!("/dev/socket/{name}").into_bytes(),
        LocalNamespace::Filesystem => name.as_bytes().to_vec(),
    };
    // SAFETY: sockaddr_un is plain data.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.is_empty() || path.len() >= addr.sun_path.len() || path[1..].contains(&0) {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &b) in addr.sun_path.iter_mut().zip(path.iter()) {
        *dst = b as libc::c_char;
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len()) as libc::socklen_t;
    // SAFETY: plain socket syscalls on a descriptor we own.
    unsafe {
        let raw = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(raw);
        if namespace != LocalNamespace::Abstract {
            let c = std::ffi::CString::new(path.clone())
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            libc::unlink(c.as_ptr());
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), addr_len) != 0
            || libc::listen(fd.as_raw_fd(), 4) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let std_listener = std::os::unix::net::UnixListener::from(fd);
        std_listener.set_nonblocking(true)?;
        tokio::net::UnixListener::from_std(std_listener)
    }
}

/// Address family of a socket descriptor (`getsockname`).
fn socket_family(fd: &std::os::fd::OwnedFd) -> std::io::Result<libc::c_int> {
    use std::os::fd::AsRawFd;
    // SAFETY: sockaddr_storage is plain data; getsockname writes at most `len` bytes.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(fd.as_raw_fd(), (&mut ss as *mut libc::sockaddr_storage).cast(), &mut len)
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ss.ss_family as libc::c_int)
}

/// AOSP `get_host_socket_spec_port`: the port of a `tcp:`/`vsock:` spec.
pub fn listen_spec_port(spec: &str) -> Option<u32> {
    match parse_listen_spec(spec).ok()? {
        ListenSpec::Tcp { port, .. } => Some(port as u32),
        ListenSpec::Vsock(p) => Some(p),
        ListenSpec::AcceptFd(_) | ListenSpec::Local { .. } => None,
    }
}

async fn bind_tcp_listen_spec(port: u16, loopback: Option<bool>) -> std::io::Result<TcpListener> {
    match loopback {
        // libcutils `socket_inaddr_any_server`: IPv6 dual stack, else IPv4.
        None => match TcpListener::bind(("::", port)).await {
            Ok(l) => Ok(l),
            Err(e) if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) => {
                TcpListener::bind(("0.0.0.0", port)).await
            }
            Err(e) => Err(e),
        },
        // `network_loopback_server(prefer_ipv4=true)`: 127.0.0.1, else ::1.
        Some(false) => match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => Ok(l),
            Err(e) if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) => {
                TcpListener::bind(("::1", port)).await
            }
            Err(e) => Err(e),
        },
        Some(true) => TcpListener::bind(("::1", port)).await,
    }
}

/// AOSP `adbd_main` listener selection: `service.adb.listen_addrs` (comma separated, used
/// verbatim), else `tcp:<port>` + `vsock:<port>` from `service.adb.tcp.port` /
/// `persist.adb.tcp.port` (`sscanf("%d") > 0`), else `tcp:5555` + `vsock:5555` without USB.
pub fn aosp_listen_addrs(
    listen_addrs: Option<&str>,
    tcp_port: Option<&str>,
    persist_tcp_port: Option<&str>,
    is_usb: bool,
) -> Vec<String> {
    if let Some(v) = listen_addrs.filter(|v| !v.is_empty()) {
        return v.split(',').map(str::to_string).collect();
    }
    let prop_port = tcp_port
        .filter(|v| !v.is_empty())
        .or(persist_tcp_port)
        .unwrap_or("");
    let port = scanf_int(prop_port).filter(|&p| p > 0);
    match port {
        Some(p) => vec![format!("tcp:{p}"), format!("vsock:{p}")],
        None if !is_usb => vec!["tcp:5555".into(), "vsock:5555".into()],
        None => Vec::new(),
    }
}

/// `sscanf(s, "%d", &v) == 1` (leading whitespace, optional sign, digits; trailing ignored).
pub(crate) fn scanf_int(s: &str) -> Option<i64> {
    let t = s.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let end = digits.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let v: i64 = digits[..end].parse().ok()?;
    Some(if neg { -v } else { v })
}

/// AOSP device `supported_features()` minus `delayed_ack` (appended separately).
pub const DEVICE_FEATURES: &[&str] = &[
    "shell_v2",
    "cmd",
    "stat_v2",
    "ls_v2",
    "fixed_push_mkdir",
    "apex",
    "abb",
    "fixed_push_symlink_timestamp",
    "abb_exec",
    "remount_shell",
    "track_app",
    "sendrecv_v2",
    "sendrecv_v2_brotli",
    "sendrecv_v2_lz4",
    "sendrecv_v2_zstd",
    "sendrecv_v2_dry_run_send",
    "openscreen_mdns",
    "devicetracker_proto_format",
    "devraw",
    "app_info",
    "server_status",
    "track_mdns",
];

/// Services AOSP resolves in `daemon_service_to_socket` (before the trade-in-mode filter).
fn is_daemon_socket_service(dest: &str) -> bool {
    matches!(dest, "jdwp" | "track-jdwp" | "track-app")
        || dest.strip_prefix("sink:").is_some_and(|n| n.parse::<u64>().is_ok())
        || dest.strip_prefix("source:").is_some_and(|n| n.parse::<u64>().is_ok())
}

fn is_exact_logcat_shell_cmd(cmd: &str) -> bool {
    let mut trimmed = cmd.trim();
    // Official `adb logcat` wraps the invocation as `export ANDROID_LOG_TAGS=""; exec logcat ...`.
    // Strip that exact safe `export ANDROID_LOG_TAGS=...;` preamble before checking metacharacters
    // so `export ANDROID_LOG_TAGS=""; exec logcat` matches while `...; exec logcat -d; id` does not.
    if let Some(rest) = trimmed.strip_prefix("export ANDROID_LOG_TAGS=")
        && let Some((val, after)) = rest.split_once(';')
    {
        let val = val.trim();
        let inner = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(val);
        if inner
            .chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\n' | '\r'))
        {
            return false;
        }
        trimmed = after.trim();
    }
    // Never hijack shell pipelines, command chains, or subshells (e.g. `logcat -d; id`).
    if trimmed
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '(' | ')' | '<' | '>' | '\n' | '\r'))
    {
        return false;
    }
    trimmed == "logcat"
        || trimmed.starts_with("logcat ")
        || trimmed == "exec logcat"
        || trimmed.starts_with("exec logcat ")
}

#[cfg(test)]
mod usb_link_tests {
    use super::*;

    fn deps() -> UsbSessionDeps {
        let app_registry = crate::track_app::AppProcessRegistry::new();
        UsbSessionDeps {
            cfg: Arc::new(DaemonConfig {
                jdwp_control_socket: None,
                ..Default::default()
            }),
            jdwp: crate::jdwp::JdwpRegistry::with_app_registry(app_registry.clone()),
            apps: app_registry,
            keys: Arc::new(RwLock::new(Vec::new())),
            auth_server: None,
        }
    }

    async fn recv(rx: &mut mpsc::Receiver<Packet>) -> Packet {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out")
            .expect("link closed")
    }

    /// The USB link survives session resets: packets before CNXN are ignored, every CNXN gets a
    /// fresh CNXN reply, streams of the previous session are torn down, and cancel stops it.
    #[tokio::test]
    async fn usb_link_resets_sessions_on_cnxn_and_survives_them() {
        let (host_tx, link_rx) = mpsc::channel(64);
        let (link_tx, mut host_rx) = mpsc::channel(64);
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(usb_link(
            PacketReader::Channel(link_rx),
            PacketWriter::Channel(link_tx),
            deps(),
            cancel_rx,
        ));
        let cnxn = || Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::".to_vec());

        // Stray packet before any CNXN: ignored, link stays up.
        host_tx.send(Packet::okay(1, 2, None, true)).await.unwrap();
        host_tx.send(cnxn()).await.unwrap();
        let r = recv(&mut host_rx).await;
        assert_eq!(r.header.command, Command::Cnxn);

        // Open a long-running shell in session #1.
        host_tx
            .send(Packet::open(7, 0, "shell:sleep 30", true))
            .await
            .unwrap();
        let ok = recv(&mut host_rx).await;
        assert_eq!(ok.header.command, Command::Okay);
        assert_eq!(ok.header.arg1, 7);

        // Host restarts (adb kill-server): new CNXN must get a new CNXN reply.
        host_tx.send(cnxn()).await.unwrap();
        let mut got_cnxn = false;
        for _ in 0..4 {
            let p = recv(&mut host_rx).await;
            if p.header.command == Command::Cnxn {
                got_cnxn = true;
                break;
            }
        }
        assert!(got_cnxn, "second CNXN must be answered by a fresh session");

        // Session #2 works.
        host_tx
            .send(Packet::open(9, 0, "shell:echo hi", true))
            .await
            .unwrap();
        let mut saw_hi = false;
        for _ in 0..8 {
            let p = recv(&mut host_rx).await;
            if p.header.command == Command::Wrte && p.payload.as_ref() == b"hi\n" {
                saw_hi = true;
                break;
            }
        }
        assert!(saw_hi);

        cancel_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("link must stop on cancel")
            .unwrap();
    }
}

/// Running wireless-debugging TLS server (AOSP `sTlsServer`).
struct WifiServer {
    port: u16,
    accept_task: tokio::task::JoinHandle<()>,
    kick: watch::Sender<bool>,
    /// The request came over `adbd_auth` (`W1`): port/mDNS go through the framework.
    via_framework: bool,
    instance: String,
    mdns: Option<crate::mdns::LocalServiceRegistration>,
}

#[derive(Default)]
struct WifiDebugging {
    server: Option<WifiServer>,
}

impl WifiDebugging {
    async fn publish_port(
        auth: &crate::android_auth::AdbdAuthServer,
        via_framework: bool,
        port: Option<i32>,
    ) {
        if via_framework {
            let p = port.unwrap_or(0).max(0) as u16;
            info!(port = p, "sending TLS port to framework via adbd_auth");
            auth.notify_tls_port(p).await;
        } else {
            // AOSP `disable_wifi_debugging` clears `service.adb.tls.port` to "" and startup
            // failure sets it to "-1" so `AdbDebuggingManager` reacts immediately.
            let val = match port {
                Some(p) => p.to_string(),
                None => String::new(),
            };
            if let Err(e) = crate::property::set_property("service.adb.tls.port", &val).await {
                warn!("failed to publish service.adb.tls.port={val:?}: {e}");
            }
        }
    }

    async fn enable(
        &mut self,
        daemon: &AdbDaemon,
        auth: &crate::android_auth::AdbdAuthServer,
        via_framework: bool,
    ) {
        if let Some(srv) = &self.server {
            // Already up: a no-op, but the framework may still expect the port (AOSP 1cf873a3).
            info!(port = srv.port, "enable_wifi_debugging noop, still sending port");
            Self::publish_port(auth, via_framework, Some(i32::from(srv.port))).await;
            return;
        }
        let mut cfg = daemon.config.clone();
        cfg.auth_required = true;
        let started = async {
            let cfg_clone = cfg.clone();
            let auth_keys = daemon.authorized_keys.clone();
            let acceptor = tokio::task::spawn_blocking(move || {
                TlsServerSetup::new(&cfg_clone, &auth_keys)
            })
            .await
            .map_err(std::io::Error::other)??;
            let listener = match TcpListener::bind("[::]:0").await {
                Ok(l) => l,
                Err(_) => TcpListener::bind("0.0.0.0:0").await?,
            };
            Ok::<_, std::io::Error>((acceptor, listener))
        }
        .await;
        let (acceptor, listener) = match started {
            Ok(v) => v,
            Err(e) => {
                warn!("failed to start wireless debugging server: {e}");
                if !via_framework {
                    Self::publish_port(auth, false, Some(-1)).await;
                }
                return;
            }
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let (kick, kick_rx) = watch::channel(false);
        let mut m2 = daemon.clone_for_tasks();
        // Wireless debugging ALWAYS requires mTLS client-key authentication & revocation tracking
        // even on `ro.adb.secure=0` (`userdebug`/`eng`) builds.
        m2.config.auth_required = true;
        let accept_task = tokio::spawn(async move {
            m2.accept_loop(listener, Some(acceptor), Some(kick_rx)).await;
        });
        // Start the mDNS connect service for discovery off the Tokio worker thread.
        let instance = crate::mdns::read_device_guid_async().await;
        let mut mdns = None;
        if via_framework {
            if let Err(e) = auth
                .register_service(&instance, crate::mdns::ADB_SERVICE_TLS, port)
                .await
            {
                warn!("unable to register TLS mDNS service with framework: {e}");
            }
        } else {
            let model = daemon.config.product_model.clone();
            let inst_clone = instance.clone();
            // AOSP fallback path of `register_adb_tls_service`: register with mdnsd.
            match tokio::task::spawn_blocking(move || {
                crate::mdns::register_local_service(
                    crate::mdns::ADB_SERVICE_TLS,
                    &inst_clone,
                    port,
                    &model,
                )
            })
            .await
            {
                Ok(Ok(reg)) => {
                    info!(backend = reg.backend(), port, "registered _adb-tls-connect._tcp");
                    mdns = Some(reg);
                }
                Ok(Err(e)) => warn!("Could not register mDNS service _adb-tls-connect._tcp: {e}"),
                Err(e) => warn!("mDNS advertising task failed: {e}"),
            }
        }
        info!(port, via_framework, "adb wifi started");
        Self::publish_port(auth, via_framework, Some(i32::from(port))).await;
        self.server = Some(WifiServer {
            port,
            accept_task,
            kick,
            via_framework,
            instance,
            mdns,
        });
    }

    async fn disable(&mut self, auth: &crate::android_auth::AdbdAuthServer) {
        let Some(srv) = self.server.take() else {
            return;
        };
        srv.accept_task.abort();
        if srv.via_framework {
            let _ = auth
                .unregister_service(&srv.instance, crate::mdns::ADB_SERVICE_TLS)
                .await;
        }
        if let Some(adv) = srv.mdns {
            adv.shutdown_async().await;
        }
        // AOSP `kick_all_tcp_tls_transports`.
        let _ = srv.kick.send(true);
        info!("adb wifi stopped");
        if srv.via_framework {
            Self::publish_port(auth, true, Some(0)).await;
        } else {
            Self::publish_port(auth, false, None).await;
        }
    }
}

#[cfg(test)]
mod listen_spec_tests {
    use super::*;

    #[test]
    fn aosp_listener_selection() {
        assert_eq!(
            aosp_listen_addrs(Some("tcp:localhost:5555,vsock:5556"), Some("7777"), None, true),
            vec!["tcp:localhost:5555", "vsock:5556"]
        );
        assert_eq!(
            aosp_listen_addrs(None, Some("7777"), Some("1"), true),
            vec!["tcp:7777", "vsock:7777"]
        );
        assert_eq!(
            aosp_listen_addrs(Some(""), None, Some("6666"), true),
            vec!["tcp:6666", "vsock:6666"]
        );
        assert_eq!(aosp_listen_addrs(None, Some("-1"), None, true), Vec::<String>::new());
        assert_eq!(aosp_listen_addrs(None, Some("-1"), None, false), vec!["tcp:5555", "vsock:5555"]);
        assert_eq!(aosp_listen_addrs(None, Some("123abc"), None, true), vec!["tcp:123", "vsock:123"]);
    }

    #[test]
    fn listen_spec_parsing() {
        assert_eq!(parse_listen_spec("tcp:5555"), Ok(ListenSpec::Tcp { port: 5555, loopback: None }));
        assert_eq!(
            parse_listen_spec("tcp:localhost:5037"),
            Ok(ListenSpec::Tcp { port: 5037, loopback: Some(false) })
        );
        assert_eq!(
            parse_listen_spec("tcp:[::1]:5037"),
            Ok(ListenSpec::Tcp { port: 5037, loopback: Some(true) })
        );
        assert!(parse_listen_spec("tcp:10.0.0.1:5555").is_err());
        assert!(parse_listen_spec("tcp:70000").is_err());
        assert_eq!(parse_listen_spec("vsock:5555"), Ok(ListenSpec::Vsock(5555)));
        assert!(parse_listen_spec("vsock:1:2").is_err());
        assert_eq!(parse_listen_spec("acceptfd:3"), Ok(ListenSpec::AcceptFd(3)));
        assert!(parse_listen_spec("acceptfd:-1").is_err());
        assert!(parse_listen_spec("acceptfd:x").is_err());
        assert!(parse_listen_spec("acceptfd:4294967295").is_err());
        assert_eq!(
            parse_listen_spec("localabstract:adbd"),
            Ok(ListenSpec::Local { name: "adbd".into(), namespace: LocalNamespace::Abstract })
        );
        assert_eq!(
            parse_listen_spec("local:adbd"),
            Ok(ListenSpec::Local { name: "adbd".into(), namespace: LocalNamespace::Reserved })
        );
        assert_eq!(
            parse_listen_spec("localfilesystem:/tmp/x"),
            Ok(ListenSpec::Local { name: "/tmp/x".into(), namespace: LocalNamespace::Filesystem })
        );
        assert!(parse_listen_spec("bogus:1").is_err());
        assert_eq!(listen_spec_port("acceptfd:3"), None);
        assert_eq!(listen_spec_port("vsock:42"), Some(42));
        assert_eq!(listen_spec_port("bogus"), None);
    }

    #[test]
    fn acceptfd_requires_inherited_listening_socket() {
        use std::os::fd::{AsRawFd, IntoRawFd};
        let clear_cloexec = |fd: libc::c_int| unsafe {
            libc::fcntl(fd, libc::F_SETFD, 0);
        };
        // std sockets are close-on-exec: "not inherited from parent".
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(claim_accept_fd(l.as_raw_fd()).is_err());
        clear_cloexec(l.as_raw_fd());
        let dup = claim_accept_fd(l.as_raw_fd()).unwrap();
        assert_eq!(socket_family(&dup).unwrap(), libc::AF_INET);
        let fd_flags = |fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC;
        assert_ne!(fd_flags(dup.as_raw_fd()), 0);
        // The inherited descriptor is now close-on-exec, but may be claimed again.
        assert_ne!(fd_flags(l.as_raw_fd()), 0);
        assert!(claim_accept_fd(l.as_raw_fd()).is_ok());
        // Not a listening socket.
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        clear_cloexec(u.as_raw_fd());
        assert!(claim_accept_fd(u.as_raw_fd()).is_err());
        // Not a socket.
        let f = std::fs::File::open("/dev/null").unwrap().into_raw_fd();
        clear_cloexec(f);
        assert!(claim_accept_fd(f).is_err());
        unsafe { libc::close(f) };
        // Closed descriptor.
        assert!(claim_accept_fd(i32::MAX).is_err());
    }

    #[tokio::test]
    async fn local_listen_spec_binds_filesystem_and_abstract() {
        let dir = std::env::temp_dir().join(format!("adbd-local-spec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sock");
        // A stale socket file is unlinked first.
        std::fs::write(&path, b"").unwrap();
        let l = bind_local_listen_spec(path.to_str().unwrap(), LocalNamespace::Filesystem).unwrap();
        let (c, a) = tokio::join!(tokio::net::UnixStream::connect(&path), l.accept());
        c.unwrap();
        a.unwrap();
        drop(l);
        let _ = std::fs::remove_dir_all(&dir);
        let name = format!("adbd-test-{}", std::process::id());
        let l = bind_local_listen_spec(&name, LocalNamespace::Abstract).unwrap();
        assert!(bind_local_listen_spec(&name, LocalNamespace::Abstract).is_err());
        drop(l);
    }

    #[test]
    fn device_features_match_aosp() {
        for f in ["apex", "remount_shell", "devicetracker_proto_format", "app_info", "server_status", "track_mdns"] {
            assert!(DEVICE_FEATURES.contains(&f), "{f}");
        }
        assert_eq!(DEVICE_FEATURES.len(), 22);
    }
}

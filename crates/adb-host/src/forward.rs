use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use adb_proto::ForwardSpec;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::device::{AdbStream, DeviceSession, IncomingOpen, pump_io_and_adb, pump_tcp_and_adb};
use crate::error::{HostError, Result};
use crate::socket_spec::ServerStream;

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// The device endpoint a forward listener currently connects to (AOSP `alistener::connect_to`
/// and `transport`, retargeted in place when an existing listener is re-forwarded).
type ForwardTarget = Arc<std::sync::Mutex<(DeviceSession, String)>>;

struct ActiveForward {
    transport_id: u64,
    serial: String,
    local_wire: String,
    remote_wire: String,
    unix_socket_path: Option<String>,
    target: ForwardTarget,
    task: JoinHandle<()>,
}

impl Drop for ActiveForward {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(ref path) = self.unix_socket_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A bound host-side listener (AOSP `socket_spec_listen`), shared by `adb forward` and the
/// server's smart socket.
pub(crate) enum Listener {
    Tcp(TcpListener, Option<TcpListener>),
    #[cfg(unix)]
    Unix(UnixListener),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Vsock(adb_transport::vsock::VsockListener),
}

impl Listener {
    pub(crate) async fn accept(&self) -> std::io::Result<ServerStream> {
        match self {
            Self::Tcp(v4, v6) => {
                let (s, _) = match v6 {
                    Some(v6) => tokio::select! {
                        r = v4.accept() => r?,
                        r = v6.accept() => r?,
                    },
                    None => v4.accept().await?,
                };
                let _ = s.set_nodelay(true);
                Ok(ServerStream::Tcp(s))
            }
            #[cfg(unix)]
            Self::Unix(l) => Ok(ServerStream::Unix(l.accept().await?.0)),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(l) => Ok(ServerStream::Vsock(l.accept().await?.0)),
        }
    }

    /// Description for logs (`127.0.0.1:5037`, a socket path, ...).
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Tcp(v4, v6) => {
                let a = v4.local_addr().map(|a| a.to_string()).unwrap_or_default();
                match v6.as_ref().and_then(|l| l.local_addr().ok()) {
                    Some(b) => format!("{a} + {b}"),
                    None => a,
                }
            }
            #[cfg(unix)]
            Self::Unix(l) => format!("{:?}", l.local_addr().ok()),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(_) => "vsock".into(),
        }
    }

    /// The bound TCP address of the primary listener.
    pub(crate) fn tcp_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Tcp(v4, _) => v4.local_addr().ok(),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }
}

/// A listener bound by [`bind_listener`].
pub(crate) struct BoundListener {
    pub listener: Listener,
    /// Resolved TCP port (AOSP `resolved_port`).
    pub resolved_port: Option<u16>,
    /// Filesystem socket path to unlink when the listener goes away.
    pub unix_path: Option<String>,
}

/// AOSP `socket_spec_listen`: bind `spec` (`adb -a` / `gListenAll` widens `tcp:<port>` to every
/// interface). Errors are `cannot bind listener: <reason>`.
pub(crate) async fn bind_listener(local_spec: &ForwardSpec, listen_all: bool) -> Result<BoundListener> {
    let cannot_bind =
        |e: &std::io::Error| HostError::Forward(format!("cannot bind listener: {}", strerror(e)));
    let bound = |listener, resolved_port, unix_path| BoundListener { listener, resolved_port, unix_path };
    Ok(match local_spec {
        ForwardSpec::Tcp(port) => {
            let (v4, v6, port) = if listen_all {
                bind_any(*port).await.map_err(|e| cannot_bind(&e))?
            } else {
                bind_loopback_dual_stack(*port).await.map_err(|e| cannot_bind(&e))?
            };
            bound(Listener::Tcp(v4, v6), Some(port), None)
        }
        ForwardSpec::TcpHost(port, host) => {
            let (v4, v6, port) = if host == "localhost" {
                bind_loopback_dual_stack(*port).await.map_err(|e| cannot_bind(&e))?
            } else if host == "::1" {
                let l = bind_v6_loopback_only(*port).map_err(|e| cannot_bind(&e))?;
                let port = l.local_addr()?.port();
                (l, None, port)
            } else {
                return Err(HostError::Forward(
                    "cannot bind listener: listening on specified hostname currently unsupported"
                        .into(),
                ));
            };
            bound(Listener::Tcp(v4, v6), Some(port), None)
        }
        #[cfg(unix)]
        ForwardSpec::LocalFilesystem(path) | ForwardSpec::Local(path) => {
            use std::os::unix::fs::FileTypeExt;
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if !meta.file_type().is_socket() {
                    return Err(HostError::Forward(format!(
                        "cannot bind listener: refusing to remove non-socket file '{path}'"
                    )));
                }
                let _ = std::fs::remove_file(path);
            }
            let l = UnixListener::bind(path).map_err(|e| cannot_bind(&e))?;
            bound(Listener::Unix(l), None, Some(path.clone()))
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        ForwardSpec::LocalAbstract(name) => {
            #[cfg(target_os = "linux")]
            use std::os::linux::net::SocketAddrExt;
            #[cfg(target_os = "android")]
            use std::os::android::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr, UnixListener as StdUnixListener};
            let addr = SocketAddr::from_abstract_name(name.as_bytes()).map_err(|e| cannot_bind(&e))?;
            let std_listener = StdUnixListener::bind_addr(&addr).map_err(|e| cannot_bind(&e))?;
            std_listener.set_nonblocking(true)?;
            bound(Listener::Unix(UnixListener::from_std(std_listener)?), None, None)
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        ForwardSpec::VsockPort(port) => {
            let l = adb_transport::vsock::VsockListener::bind(*port).map_err(|e| cannot_bind(&e))?;
            bound(Listener::Vsock(l), None, None)
        }
        #[cfg(unix)]
        ForwardSpec::AcceptFd(fd) => bound(accept_fd_listener(*fd)?, None, None),
        ForwardSpec::LocalReserved(_) => {
            return Err(HostError::Forward(format!(
                "cannot bind listener: attempted to listen on unavailable socket type: {}",
                local_spec.to_wire_string()
            )));
        }
        other => {
            return Err(HostError::Forward(format!(
                "cannot bind listener: unknown socket specification: {}",
                other.to_wire_string()
            )));
        }
    })
}

/// Manages host-side `adb forward` listeners (`host -> device`).
#[derive(Default)]
pub struct ForwardManager {
    /// Keyed by the listener's local name (AOSP `alistener::local_name`, e.g. `tcp:8080`).
    forwards: Mutex<HashMap<String, ActiveForward>>,
    /// AOSP `gListenAll` (`adb -a`): `tcp:<port>` listeners bind every interface.
    listen_all: std::sync::atomic::AtomicBool,
}

impl ForwardManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// AOSP `adb -a`: make `tcp:<port>` forward listeners bind all interfaces.
    pub fn set_listen_all(&self, all: bool) {
        self.listen_all
            .store(all, std::sync::atomic::Ordering::Release);
    }

    /// Compatibility wrapper around [`Self::install_forward`]: returns the listener's local name
    /// (`tcp:<resolved port>` for TCP).
    pub async fn add_forward(
        &self,
        session: DeviceSession,
        local_spec: &ForwardSpec,
        remote_spec: &ForwardSpec,
        no_rebind: bool,
    ) -> Result<String> {
        let resolved = self
            .install_forward(session, local_spec, &remote_spec.to_wire_string(), no_rebind)
            .await?;
        Ok(match resolved {
            Some(port) => format!("tcp:{port}"),
            None => local_spec.to_wire_string(),
        })
    }

    /// AOSP `install_listener`: create a forward rule, or retarget the existing listener with the
    /// same local name (no rebind, no resolved port).
    ///
    /// Returns the resolved TCP port when a new TCP listener was bound (AOSP sends it after the
    /// second `OKAY`).
    pub async fn install_forward(
        &self,
        session: DeviceSession,
        local_spec: &ForwardSpec,
        remote_wire: &str,
        no_rebind: bool,
    ) -> Result<Option<u16>> {
        let local_key = local_spec.to_wire_string();
        let transport_id = session.transport_id();
        let serial = session.serial().to_string();

        let mut map = self.forwards.lock().await;
        if let Some(existing) = map.get_mut(&local_key) {
            if no_rebind {
                return Err(HostError::Forward("cannot rebind existing socket".into()));
            }
            *existing.target.lock().unwrap_or_else(|e| e.into_inner()) =
                (session, remote_wire.to_string());
            existing.transport_id = transport_id;
            existing.serial = serial;
            existing.remote_wire = remote_wire.to_string();
            return Ok(None);
        }

        let listen_all = self.listen_all.load(std::sync::atomic::Ordering::Acquire);
        let BoundListener { listener, resolved_port: resolved, unix_path } =
            bind_listener(local_spec, listen_all).await?;
        let bound_wire = match resolved {
            Some(port) => format!("tcp:{port}"),
            None => local_key.clone(),
        };

        let target: ForwardTarget =
            Arc::new(std::sync::Mutex::new((session, remote_wire.to_string())));
        let task_target = target.clone();
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(io) => {
                        let (sess, dest) = task_target
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        tokio::spawn(async move {
                            match sess.open_stream(&dest).await {
                                Ok(adb_stream) => {
                                    let (r, w) = tokio::io::split(io);
                                    pump_io_and_adb(adb_stream, r, w).await;
                                }
                                Err(e) => debug!(%dest, "forward OPEN failed: {e}"),
                            }
                        });
                    }
                    Err(e) if is_fatal_accept_error(&e) => {
                        // A socket that can never accept again (not listening, closed): stop
                        // instead of spinning on the same error forever.
                        warn!("forward accept error, stopping listener: {e}");
                        break;
                    }
                    Err(e) => {
                        // Transient (EMFILE, ECONNABORTED, ...): back off, log at debug only.
                        debug!("forward accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });
        trace!(local = %bound_wire, remote = %remote_wire, "forward listener installed");
        map.insert(
            bound_wire.clone(),
            ActiveForward {
                transport_id,
                serial,
                local_wire: bound_wire,
                remote_wire: remote_wire.to_string(),
                unix_socket_path: unix_path,
                target,
                task,
            },
        );
        Ok(resolved)
    }

    async fn shutdown_forwards(removed: Vec<ActiveForward>) {
        for mut f in removed {
            f.task.abort();
            let _ = (&mut f.task).await;
            if let Some(path) = f.unix_socket_path.take() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    pub async fn remove_forward(
        &self,
        serial_filter: Option<&str>,
        local_wire: &str,
    ) -> Result<()> {
        let removed = {
            let mut map = self.forwards.lock().await;
            if let Some(filter) = serial_filter
                && let Some(entry) = map.get(local_wire)
                && entry.serial != filter
            {
                return Err(HostError::Forward(format!(
                    "listener '{local_wire}' not found"
                )));
            }
            let Some(removed) = map.remove(local_wire) else {
                return Err(HostError::Forward(format!(
                    "listener '{local_wire}' not found"
                )));
            };
            removed
        };
        Self::shutdown_forwards(vec![removed]).await;
        Ok(())
    }

    pub async fn remove_forward_for_transport(
        &self,
        transport_filter: Option<u64>,
        local_wire: &str,
    ) -> Result<()> {
        let removed = {
            let mut map = self.forwards.lock().await;
            if let Some(tid) = transport_filter
                && let Some(entry) = map.get(local_wire)
                && entry.transport_id != tid
            {
                return Err(HostError::Forward(format!(
                    "listener '{local_wire}' not found"
                )));
            }
            let Some(removed) = map.remove(local_wire) else {
                return Err(HostError::Forward(format!(
                    "listener '{local_wire}' not found"
                )));
            };
            removed
        };
        Self::shutdown_forwards(vec![removed]).await;
        Ok(())
    }

    pub async fn remove_all_for_transport(&self, transport_id: u64) {
        let removed: Vec<ActiveForward> = {
            let mut map = self.forwards.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, f)| f.transport_id == transport_id)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        Self::shutdown_forwards(removed).await;
    }

    pub async fn remove_all_for_serial(&self, serial: Option<&str>) {
        let removed: Vec<ActiveForward> = {
            let mut map = self.forwards.lock().await;
            match serial {
                Some(s) => {
                    let keys: Vec<String> = map
                        .iter()
                        .filter(|(_, f)| f.serial == s)
                        .map(|(k, _)| k.clone())
                        .collect();
                    keys.into_iter().filter_map(|k| map.remove(&k)).collect()
                }
                None => map.drain().map(|(_, v)| v).collect(),
            }
        };
        Self::shutdown_forwards(removed).await;
    }

    /// Format active forwards matching `adb forward --list` (`<serial> <local> <remote>\n`).
    pub async fn list_forwards(&self, serial_filter: Option<&str>) -> String {
        let map = self.forwards.lock().await;
        let mut lines: Vec<String> = map
            .values()
            .filter(|f| serial_filter.map(|s| f.serial == s).unwrap_or(true))
            .map(|f| format!("{} {} {}\n", f.serial, f.local_wire, f.remote_wire))
            .collect();
        lines.sort();
        lines.concat()
    }
}

#[derive(Default)]
struct ReverseInner {
    /// remote_wire -> local_wire
    rules: HashMap<String, String>,
    /// Authorized local_wire destinations (cached set for O(1) incoming OPEN validation)
    allowed_locals: HashSet<String>,
}

impl ReverseInner {
    fn rebuild_allowed(&mut self) {
        self.allowed_locals.clear();
        for v in self.rules.values() {
            self.allowed_locals.insert(v.clone());
        }
    }
}

/// Per-device registry of authorized `adb reverse` targets (`device -> host`).
///
/// Maps `remote_spec -> local_spec` so we only accept device-initiated `OPEN` packets
/// targeting a local endpoint explicitly registered via `reverse:forward:`.
#[derive(Default)]
pub struct ReverseRegistry {
    inner: RwLock<ReverseInner>,
}

impl ReverseRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(&self, remote_wire: String, local_wire: String) {
        let mut inner = self.inner.write().await;
        inner.rules.insert(remote_wire, local_wire);
        inner.rebuild_allowed();
    }

    pub async fn remove_remote(&self, remote_wire: &str) {
        let mut inner = self.inner.write().await;
        inner.rules.remove(remote_wire);
        inner.rebuild_allowed();
    }

    pub async fn remove_all(&self) {
        let mut inner = self.inner.write().await;
        inner.rules.clear();
        inner.allowed_locals.clear();
    }

    pub async fn is_allowed(&self, local_wire: &str) -> bool {
        self.inner.read().await.allowed_locals.contains(local_wire)
    }
}

/// Spawn the background task that handles device-initiated `OPEN` packets (`adb reverse`)
/// and immediately broadcasts device change notifications upon transport disconnect.
pub fn spawn_reverse_dispatcher(
    session: DeviceSession,
    registry: Arc<ReverseRegistry>,
    mut incoming_rx: mpsc::Receiver<IncomingOpen>,
    device_change_tx: tokio::sync::broadcast::Sender<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(req) = incoming_rx.recv().await {
            let sess = session.clone();
            let reg = registry.clone();
            tokio::spawn(async move {
                handle_incoming_reverse_open(sess, reg, req).await;
            });
        }
        // RX task terminated -> wake all `track-devices` and `wait-for-disconnect` waiters immediately!
        let _ = device_change_tx.send(());
    })
}

async fn handle_incoming_reverse_open(
    session: DeviceSession,
    registry: Arc<ReverseRegistry>,
    req: IncomingOpen,
) {
    let dest = req.destination.clone();
    if !registry.is_allowed(&dest).await {
        warn!(
            serial = %session.serial(),
            %dest,
            "rejecting unauthorized device-initiated OPEN"
        );
        session.reject_incoming_open(req.remote_id).await;
        return;
    }

    let Ok(spec) = ForwardSpec::parse(&dest) else {
        warn!(%dest, "rejecting invalid reverse destination spec");
        session.reject_incoming_open(req.remote_id).await;
        return;
    };

    match spec {
        ForwardSpec::Tcp(port) => {
            let tcp_res = match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(tcp) => Ok(tcp),
                Err(v4_err) => match TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).await
                {
                    Ok(tcp) => Ok(tcp),
                    Err(_) => Err(v4_err),
                },
            };
            match tcp_res {
                Ok(tcp) => match session.accept_incoming_open(&req).await {
                    Ok(adb_stream) => {
                        trace!(%dest, "reverse TCP stream connected");
                        pump_tcp_and_adb(adb_stream, tcp).await;
                    }
                    Err(e) => {
                        debug!(%dest, "failed to accept reverse OPEN: {e}");
                    }
                },
                Err(e) => {
                    debug!(%dest, "reverse connect to loopback:{port} failed: {e}");
                    session.reject_incoming_open(req.remote_id).await;
                }
            }
        }
        ForwardSpec::TcpHost(port, host) => match TcpStream::connect((host.as_str(), port)).await {
            Ok(tcp) => match session.accept_incoming_open(&req).await {
                Ok(adb_stream) => {
                    pump_tcp_and_adb(adb_stream, tcp).await;
                }
                Err(e) => {
                    debug!(%dest, "failed to accept reverse TcpHost OPEN: {e}");
                }
            },
            Err(e) => {
                debug!(%dest, "reverse connect to {host}:{port} failed: {e}");
                session.reject_incoming_open(req.remote_id).await;
            }
        },
        #[cfg(any(target_os = "linux", target_os = "android"))]
        ForwardSpec::LocalAbstract(name) => {
            #[cfg(target_os = "linux")]
            use std::os::linux::net::SocketAddrExt;
            #[cfg(target_os = "android")]
            use std::os::android::net::SocketAddrExt;
            use std::os::unix::net::{SocketAddr, UnixStream as StdUnixStream};
            let name_owned = name.clone();
            let conn = tokio::task::spawn_blocking(move || {
                let addr = SocketAddr::from_abstract_name(name_owned.as_bytes())?;
                let s = StdUnixStream::connect_addr(&addr)?;
                s.set_nonblocking(true)?;
                Ok::<StdUnixStream, std::io::Error>(s)
            })
            .await
            .map_err(std::io::Error::other)
            .and_then(|r| r)
            .and_then(UnixStream::from_std);
            match conn {
                Ok(unix_stream) => match session.accept_incoming_open(&req).await {
                    Ok(adb_stream) => {
                        pump_unix_and_adb(adb_stream, unix_stream).await;
                    }
                    Err(e) => {
                        debug!(%dest, "failed to accept reverse localabstract OPEN: {e}");
                    }
                },
                Err(e) => {
                    debug!(%dest, "reverse localabstract connect failed: {e}");
                    session.reject_incoming_open(req.remote_id).await;
                }
            }
        }
        #[cfg(unix)]
        ForwardSpec::LocalReserved(name) => {
            let path = format!("/dev/socket/{name}");
            match UnixStream::connect(&path).await {
                Ok(unix_stream) => match session.accept_incoming_open(&req).await {
                    Ok(adb_stream) => {
                        pump_unix_and_adb(adb_stream, unix_stream).await;
                    }
                    Err(e) => {
                        debug!(%dest, "failed to accept reverse localreserved OPEN: {e}");
                    }
                },
                Err(e) => {
                    debug!(%dest, "reverse localreserved connect failed: {e}");
                    session.reject_incoming_open(req.remote_id).await;
                }
            }
        }
        #[cfg(unix)]
        ForwardSpec::LocalFilesystem(path) | ForwardSpec::Local(path) => match UnixStream::connect(&path).await {
            Ok(unix_stream) => match session.accept_incoming_open(&req).await {
                Ok(adb_stream) => {
                    pump_unix_and_adb(adb_stream, unix_stream).await;
                }
                Err(e) => {
                    debug!(%dest, "failed to accept reverse unix OPEN: {e}");
                }
            },
            Err(e) => {
                debug!(%dest, "reverse unix connect failed: {e}");
                session.reject_incoming_open(req.remote_id).await;
            }
        },
        _ => {
            warn!(%dest, "unsupported reverse local target spec");
            session.reject_incoming_open(req.remote_id).await;
        }
    }
}

#[cfg(unix)]
async fn pump_unix_and_adb(adb: AdbStream, unix_stream: UnixStream) {
    let (u_r, u_w) = unix_stream.into_split();
    pump_io_and_adb(adb, u_r, u_w).await;
}

/// Bind dual-stack loopback (`127.0.0.1:<port>` + `[::1]:<port>` with `IPV6_V6ONLY`).
///
/// Propagates `EADDRINUSE` on `[::1]` so `localhost:<port>` clients can never accidentally reach
/// another process bound to `[::1]:<port>`. When `port == 0`, retries ephemeral port allocation
/// if `[::1]` collides; degrades to IPv4-only when the host kernel lacks IPv6 loopback.
pub(crate) async fn bind_loopback_dual_stack(
    port: u16,
) -> std::io::Result<(TcpListener, Option<TcpListener>, u16)> {
    let max_attempts = if port == 0 { 16 } else { 1 };
    let mut last_err = None;
    for _ in 0..max_attempts {
        let listener_v4 = TcpListener::bind(("127.0.0.1", port)).await?;
        let bound_port = listener_v4.local_addr()?.port();
        match bind_v6_loopback_only(bound_port) {
            Ok(v6) => return Ok((listener_v4, Some(v6), bound_port)),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                last_err = Some(e);
                continue;
            }
            Err(_) => return Ok((listener_v4, None, bound_port)),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "address already in use on [::1]",
        )
    }))
}

/// Bind an IPv6-only loopback TCP listener on `[::1]:port` (`IPV6_V6ONLY=1` so it never
/// conflicts with the IPv4 `127.0.0.1:port` listener).
#[cfg(unix)]
pub(crate) fn bind_v6_loopback_only(port: u16) -> std::io::Result<TcpListener> {
    use std::os::fd::{FromRawFd, OwnedFd};
    unsafe {
        let fd = libc::socket(
            libc::AF_INET6,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let one: libc::c_int = 1;
        if libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
        sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        sa.sin6_port = port.to_be();
        sa.sin6_addr.s6_addr = std::net::Ipv6Addr::LOCALHOST.octets();
        if libc::bind(
            fd,
            (&sa as *const libc::sockaddr_in6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if libc::listen(fd, 128) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let std_listener = std::net::TcpListener::from(owned);
        TcpListener::from_std(std_listener)
    }
}

#[cfg(not(unix))]
pub(crate) fn bind_v6_loopback_only(_port: u16) -> std::io::Result<TcpListener> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IPv6 dual-stack loopback helper requires unix",
    ))
}

/// AOSP `network_inaddr_any_server` (`adb -a`): every interface, IPv6 dual-stack when
/// available, else IPv4 `0.0.0.0`.
async fn bind_any(port: u16) -> std::io::Result<(TcpListener, Option<TcpListener>, u16)> {
    let l = match TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, port)).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?,
    };
    let bound = l.local_addr()?.port();
    Ok((l, None, bound))
}

/// AOSP `acceptfd:<fd>` (`socket_spec_listen`): an inherited, already-listening socket (TCP
/// or Unix). Like AOSP, the descriptor must have been *inherited* (no `FD_CLOEXEC` — every
/// descriptor this server opens itself is close-on-exec, so a client cannot name the server's
/// own smart-socket listener or a device connection), must be a socket, and only a
/// `F_DUPFD_CLOEXEC` duplicate is owned: the original is never closed, on success or error.
/// Additionally (stricter than AOSP) the socket must be a listening `SOCK_STREAM` socket so the
/// accept loop cannot spin on `EINVAL`.
#[cfg(unix)]
fn accept_fd_listener(fd: u32) -> Result<Listener> {
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    let err = |m: String| HostError::Forward(format!("cannot bind listener: {m}"));
    if fd > i32::MAX as u32 {
        return Err(err("invalid fd".into()));
    }
    let raw = fd as RawFd;
    let last = || strerror(&std::io::Error::last_os_error());
    // SAFETY: `fcntl`/`getsockopt`/`getsockname` only inspect the descriptor number; nothing
    // here takes ownership of `raw`.
    let dup = unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFD);
        if flags < 0 {
            return Err(err(format!("could not get flags of inherited fd {fd}: '{}'", last())));
        }
        if flags & libc::FD_CLOEXEC != 0 {
            return Err(err(format!("fd {fd} was not inherited from parent")));
        }
        let getopt = |opt: libc::c_int| -> Option<libc::c_int> {
            let mut v: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            (libc::getsockopt(raw, libc::SOL_SOCKET, opt, (&mut v as *mut libc::c_int).cast(), &mut len) == 0)
                .then_some(v)
        };
        match getopt(libc::SO_TYPE) {
            None => return Err(err(format!("fd {fd} does not refer to a socket"))),
            Some(t) if t != libc::SOCK_STREAM => {
                return Err(err(format!("fd {fd} is not a stream socket")))
            }
            Some(_) => {}
        }
        if getopt(libc::SO_ACCEPTCONN) != Some(1) {
            return Err(err(format!("fd {fd} is not a listening socket")));
        }
        let new_fd = libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0);
        if new_fd < 0 {
            return Err(err(format!("could not dup inherited fd {fd}: '{}'", last())));
        }
        OwnedFd::from_raw_fd(new_fd)
    };
    use std::os::fd::AsRawFd;
    // SAFETY: as above, `getsockname` only inspects the (owned) duplicate.
    let family = unsafe {
        let mut ss: libc::sockaddr_storage = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if libc::getsockname(dup.as_raw_fd(), (&mut ss as *mut libc::sockaddr_storage).cast(), &mut len) < 0 {
            return Err(err(last()));
        }
        ss.ss_family as libc::c_int
    };
    if family == libc::AF_UNIX {
        let l = std::os::unix::net::UnixListener::from(dup);
        l.set_nonblocking(true)?;
        Ok(Listener::Unix(UnixListener::from_std(l)?))
    } else if family == libc::AF_INET || family == libc::AF_INET6 {
        let l = std::net::TcpListener::from(dup);
        l.set_nonblocking(true)?;
        Ok(Listener::Tcp(TcpListener::from_std(l)?, None))
    } else {
        Err(err(format!("fd {fd} has unsupported address family {family}")))
    }
}

/// Accept errors that will repeat on every call (the descriptor cannot accept at all).
fn is_fatal_accept_error(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        return matches!(code, libc::EINVAL | libc::EBADF | libc::ENOTSOCK | libc::EOPNOTSUPP);
    }
    matches!(e.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported)
}

/// `strerror()`-style text (AOSP messages carry no Rust "(os error N)" suffix).
fn strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn fd_open(fd: i32) -> bool {
        // SAFETY: F_GETFD only inspects the descriptor.
        unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
    }

    fn clear_cloexec(fd: i32) {
        // SAFETY: plain flag manipulation on a descriptor we own.
        unsafe { assert_eq!(libc::fcntl(fd, libc::F_SETFD, 0), 0) };
    }

    #[tokio::test]
    async fn acceptfd_rejects_server_owned_cloexec_fd_without_closing_it() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = l.as_raw_fd();
        let e = accept_fd_listener(fd as u32).err().expect("cloexec fd must be rejected");
        assert!(e.to_string().contains("was not inherited"), "{e}");
        assert!(fd_open(fd));
        // The original listener still works.
        let addr = l.local_addr().unwrap();
        let _c = std::net::TcpStream::connect(addr).unwrap();
        l.accept().unwrap();
    }

    #[tokio::test]
    async fn acceptfd_rejects_non_listening_and_non_socket_fds_without_closing_them() {
        let s = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let conn = std::net::TcpStream::connect(s.local_addr().unwrap()).unwrap();
        clear_cloexec(conn.as_raw_fd());
        let e = accept_fd_listener(conn.as_raw_fd() as u32).err().unwrap();
        assert!(e.to_string().contains("not a listening socket"), "{e}");
        assert!(fd_open(conn.as_raw_fd()));

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        clear_cloexec(udp.as_raw_fd());
        let e = accept_fd_listener(udp.as_raw_fd() as u32).err().unwrap();
        assert!(e.to_string().contains("not a stream socket"), "{e}");
        assert!(fd_open(udp.as_raw_fd()));

        let f = std::fs::File::open("/dev/null").unwrap();
        clear_cloexec(f.as_raw_fd());
        let e = accept_fd_listener(f.as_raw_fd() as u32).err().unwrap();
        assert!(e.to_string().contains("does not refer to a socket"), "{e}");
        assert!(fd_open(f.as_raw_fd()));

        assert!(accept_fd_listener(u32::MAX).is_err());
    }

    #[tokio::test]
    async fn acceptfd_owns_only_a_duplicate() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        clear_cloexec(l.as_raw_fd());
        let addr = l.local_addr().unwrap();
        let dup = accept_fd_listener(l.as_raw_fd() as u32).expect("inherited listener accepted");
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _accepted = dup.accept().await.unwrap();
        drop(client);
        drop(dup);
        // Dropping the forward's listener closed only the duplicate.
        assert!(fd_open(l.as_raw_fd()));
        let _c = std::net::TcpStream::connect(addr).unwrap();
        l.accept().unwrap();
    }

    #[test]
    fn fatal_accept_errors_are_classified() {
        assert!(is_fatal_accept_error(&std::io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(!is_fatal_accept_error(&std::io::Error::from_raw_os_error(libc::EMFILE)));
    }
}

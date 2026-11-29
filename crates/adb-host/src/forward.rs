use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use adb_proto::ForwardSpec;
use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::device::{AdbStream, DeviceSession, IncomingOpen, pump_tcp_and_adb};
use crate::error::{HostError, Result};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

struct ActiveForward {
    serial: String,
    local_wire: String,
    remote_wire: String,
    unix_socket_path: Option<String>,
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

/// Manages host-side `adb forward` listeners (`host -> device`).
#[derive(Default)]
pub struct ForwardManager {
    /// Keyed by canonical local spec (e.g. `tcp:8080`, `localfilesystem:/tmp/a.sock`).
    forwards: Mutex<HashMap<String, ActiveForward>>,
}

impl ForwardManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create (or rebind) a host-to-device forward rule.
    ///
    /// Returns the actual bound local spec wire string (important when `local` is `tcp:0`,
    /// where the OS chooses an ephemeral port).
    pub async fn add_forward(
        &self,
        session: DeviceSession,
        local_spec: &ForwardSpec,
        remote_spec: &ForwardSpec,
        no_rebind: bool,
    ) -> Result<String> {
        let local_key = local_spec.to_wire_string();
        let remote_wire = remote_spec.to_wire_string();

        // Check existing binding and await aborted task completion before rebinding so the OS
        // releases the TCP port / Unix socket cleanly (eliminating EADDRINUSE & socket-delete races).
        let mut map = self.forwards.lock().await;
        if !matches!(local_spec, ForwardSpec::Tcp(0))
            && map.contains_key(&local_key)
        {
            if no_rebind {
                return Err(HostError::Forward("cannot rebind existing socket".into()));
            }
            if let Some(mut old) = map.remove(&local_key) {
                old.task.abort();
                let _ = (&mut old.task).await;
                if let Some(path) = old.unix_socket_path.take() {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }

        match local_spec {
            ForwardSpec::Tcp(port) => {
                let listener_v4 = TcpListener::bind(("127.0.0.1", *port))
                    .await
                    .map_err(|e| {
                        HostError::Forward(format!("cannot bind listener: {}", strerror(&e)))
                    })?;
                let bound_port = listener_v4.local_addr()?.port();
                // Dual-stack loopback: also bind `[::1]:bound_port` with IPV6_V6ONLY so clients
                // resolving `localhost` to `::1` work identically to upstream `adb forward`.
                let listener_v6 = bind_v6_loopback_only(bound_port).ok();
                let bound_wire = format!("tcp:{bound_port}");
                let serial = session.serial().to_string();
                let remote_for_task = remote_wire.clone();

                let task = tokio::spawn(async move {
                    loop {
                        let accept_res = match &listener_v6 {
                            Some(v6) => tokio::select! {
                                r = listener_v4.accept() => r,
                                r = v6.accept() => r,
                            },
                            None => listener_v4.accept().await,
                        };
                        match accept_res {
                            Ok((tcp, peer)) => {
                                trace!(%peer, remote = %remote_for_task, "accepted forward TCP connection");
                                let sess = session.clone();
                                let dest = remote_for_task.clone();
                                tokio::spawn(async move {
                                    match sess.open_stream(&dest).await {
                                        Ok(adb_stream) => {
                                            pump_tcp_and_adb(adb_stream, tcp).await;
                                        }
                                        Err(e) => {
                                            debug!(%dest, "forward OPEN failed: {e}");
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("forward TCP accept error: {e}");
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                });

                map.insert(
                    bound_wire.clone(),
                    ActiveForward {
                        serial,
                        local_wire: bound_wire.clone(),
                        remote_wire,
                        unix_socket_path: None,
                        task,
                    },
                );
                Ok(bound_wire)
            }
            #[cfg(unix)]
            ForwardSpec::LocalFilesystem(path) => {
                use std::os::unix::fs::FileTypeExt;
                if let Ok(meta) = std::fs::symlink_metadata(path) {
                    if !meta.file_type().is_socket() {
                        return Err(HostError::Forward(format!(
                            "refusing to remove non-socket file '{path}'"
                        )));
                    }
                    std::fs::remove_file(path).map_err(|e| {
                        HostError::Forward(format!("cannot remove stale socket '{path}': {e}"))
                    })?;
                }
                let listener = UnixListener::bind(path).map_err(|e| {
                    HostError::Forward(format!(
                        "cannot bind unix listener 'localfilesystem:{path}': {e}"
                    ))
                })?;
                let bound_wire = local_spec.to_wire_string();
                let serial = session.serial().to_string();
                let remote_for_task = remote_wire.clone();

                let task = tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((unix_stream, _)) => {
                                let sess = session.clone();
                                let dest = remote_for_task.clone();
                                tokio::spawn(async move {
                                    match sess.open_stream(&dest).await {
                                        Ok(adb_stream) => {
                                            pump_unix_and_adb(adb_stream, unix_stream).await;
                                        }
                                        Err(e) => {
                                            debug!(%dest, "forward unix OPEN failed: {e}");
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("forward unix accept error: {e}");
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                });

                map.insert(
                    bound_wire.clone(),
                    ActiveForward {
                        serial,
                        local_wire: bound_wire.clone(),
                        remote_wire,
                        unix_socket_path: Some(path.clone()),
                        task,
                    },
                );
                Ok(bound_wire)
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ForwardSpec::LocalAbstract(name) => {
                #[cfg(target_os = "linux")]
                use std::os::linux::net::SocketAddrExt;
                #[cfg(target_os = "android")]
                use std::os::android::net::SocketAddrExt;
                use std::os::unix::net::{SocketAddr, UnixListener as StdUnixListener};

                let addr = SocketAddr::from_abstract_name(name.as_bytes()).map_err(|e| {
                    HostError::Forward(format!("invalid abstract socket '{name}': {e}"))
                })?;
                let std_listener = StdUnixListener::bind_addr(&addr).map_err(|e| {
                    HostError::Forward(format!("cannot bind 'localabstract:{name}': {e}"))
                })?;
                std_listener.set_nonblocking(true)?;
                let listener = UnixListener::from_std(std_listener)?;
                let bound_wire = local_spec.to_wire_string();
                let serial = session.serial().to_string();
                let remote_for_task = remote_wire.clone();

                let task = tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((unix_stream, _)) => {
                                let sess = session.clone();
                                let dest = remote_for_task.clone();
                                tokio::spawn(async move {
                                    match sess.open_stream(&dest).await {
                                        Ok(adb_stream) => {
                                            pump_unix_and_adb(adb_stream, unix_stream).await;
                                        }
                                        Err(e) => {
                                            debug!(%dest, "forward localabstract OPEN failed: {e}");
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("forward localabstract accept error: {e}");
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                });

                map.insert(
                    bound_wire.clone(),
                    ActiveForward {
                        serial,
                        local_wire: bound_wire.clone(),
                        remote_wire,
                        unix_socket_path: None,
                        task,
                    },
                );
                Ok(bound_wire)
            }
            #[cfg(unix)]
            ForwardSpec::LocalReserved(name) => {
                if name.contains('/') || name.contains("..") {
                    return Err(HostError::Forward(format!(
                        "invalid localreserved socket name '{name}'"
                    )));
                }
                let path = format!("/dev/socket/{name}");
                use std::os::unix::fs::FileTypeExt;
                if let Ok(meta) = std::fs::symlink_metadata(&path) {
                    if !meta.file_type().is_socket() {
                        return Err(HostError::Forward(format!(
                            "refusing to remove non-socket file '{path}'"
                        )));
                    }
                    std::fs::remove_file(&path)?;
                }
                let listener = UnixListener::bind(&path).map_err(|e| {
                    HostError::Forward(format!("cannot bind 'localreserved:{name}': {e}"))
                })?;
                let bound_wire = local_spec.to_wire_string();
                let serial = session.serial().to_string();
                let remote_for_task = remote_wire.clone();

                let task = tokio::spawn(async move {
                    while let Ok((unix_stream, _)) = listener.accept().await {
                        let sess = session.clone();
                        let dest = remote_for_task.clone();
                        tokio::spawn(async move {
                            if let Ok(adb_stream) = sess.open_stream(&dest).await {
                                pump_unix_and_adb(adb_stream, unix_stream).await;
                            }
                        });
                    }
                });

                map.insert(
                    bound_wire.clone(),
                    ActiveForward {
                        serial,
                        local_wire: bound_wire.clone(),
                        remote_wire,
                        unix_socket_path: Some(path),
                        task,
                    },
                );
                Ok(bound_wire)
            }
            other => Err(HostError::Forward(format!(
                "unsupported local forward spec: {}",
                other.to_wire_string()
            ))),
        }
    }

    pub async fn remove_forward(
        &self,
        serial_filter: Option<&str>,
        local_wire: &str,
    ) -> Result<()> {
        let mut map = self.forwards.lock().await;
        if let Some(filter) = serial_filter
            && let Some(entry) = map.get(local_wire)
            && entry.serial != filter
        {
            return Err(HostError::Forward(format!(
                "listener '{local_wire}' not found"
            )));
        }
        let Some(mut removed) = map.remove(local_wire) else {
            return Err(HostError::Forward(format!(
                "listener '{local_wire}' not found"
            )));
        };
        removed.task.abort();
        let _ = (&mut removed.task).await;
        if let Some(path) = removed.unix_socket_path.take() {
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }

    pub async fn remove_all_for_serial(&self, serial: Option<&str>) {
        let mut map = self.forwards.lock().await;
        match serial {
            Some(s) => map.retain(|_, f| f.serial != s),
            None => map.clear(),
        }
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
        ForwardSpec::Tcp(port) => match TcpStream::connect(("127.0.0.1", port)).await {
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
                debug!(%dest, "reverse connect to 127.0.0.1:{port} failed: {e}");
                session.reject_incoming_open(req.remote_id).await;
            }
        },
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
        ForwardSpec::LocalFilesystem(path) => match UnixStream::connect(&path).await {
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
    const BUF_SIZE: usize = 256 * 1024;
    let (mut u_r, mut u_w) = unix_stream.into_split();
    let (mut adb_r, mut adb_w) = adb.split();

    let u2a = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(BUF_SIZE * 2);
        loop {
            if buf.capacity() < BUF_SIZE {
                buf.reserve(BUF_SIZE * 2);
            }
            match u_r.read_buf(&mut buf).await {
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
        adb_w.close().await;
    });

    let a2u = tokio::spawn(async move {
        while let Some(chunk) = adb_r.recv().await {
            if u_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = u_w.shutdown().await;
    });

    let mut u2a = u2a;
    let mut a2u = a2u;
    tokio::select! {
        _ = &mut a2u => {
            u2a.abort();
        }
        _ = &mut u2a => {
            let _ = a2u.await;
        }
    }
}

/// Bind an IPv6-only loopback TCP listener on `[::1]:port` (`IPV6_V6ONLY=1` so it never
/// conflicts with the IPv4 `127.0.0.1:port` listener).
#[cfg(unix)]
fn bind_v6_loopback_only(port: u16) -> std::io::Result<TcpListener> {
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
fn bind_v6_loopback_only(_port: u16) -> std::io::Result<TcpListener> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IPv6 dual-stack loopback helper requires unix",
    ))
}

/// `strerror()`-style text (AOSP messages carry no Rust "(os error N)" suffix).
fn strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

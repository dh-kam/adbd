//! Full upstream AOSP device-side socket & device endpoint connectors and listeners:
//! - `tcp:<port>` and `tcp:<port>:<host>` (IPv6 literals may be bracketed: `tcp:80:[::1]`)
//! - `localabstract:<name>` (Linux abstract namespace Unix socket `\0<name>`)
//! - `localreserved:<name>` (`/dev/socket/<name>`)
//! - `localfilesystem:<path>` (filesystem Unix domain socket)
//! - `vsock:<cid>:<port>` (Linux `AF_VSOCK` for Cuttlefish/AVF/emulators)
//! - `dev:<path>` and `dev-raw:<path>` (character device / serial / raw TTY under `/dev/`)
//!
//! `connect_endpoint` never blocks the calling task for more than [`CONNECT_TIMEOUT`]; blocking
//! `connect(2)` calls (abstract Unix, vsock) run on the blocking thread pool.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, unix::AsyncFd};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

/// Upper bound on how long `connect_endpoint` may block its caller.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Boxed async bidirectional stream connecting `adbd` to any local device endpoint.
pub trait AsyncEndpoint: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncEndpoint for T {}

fn timeout_err(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("{what} connect timed out"))
}

/// Parse a device-side `tcp:` destination (AOSP `parse_tcp_socket_spec`): `<port>` or
/// `<host>:<port>` (host may be `[v6]`). Like AOSP adbd ("adbd does not support arbitrary
/// hosts") only local hosts are allowed: empty, `localhost` or a loopback address.
fn parse_tcp_dest(rest: &str) -> io::Result<(String, u16)> {
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_string());
    let legacy_v6 = rest
        .split_once(":[")
        .filter(|(p, _)| p.parse::<u16>().is_ok());
    let (host, port_str) = if let Some((p, h)) = legacy_v6 {
        // Legacy radb order `<port>:[v6]`.
        (h.strip_suffix(']').ok_or_else(|| invalid("unterminated '['"))?, p)
    } else if let Some(inner) = rest.strip_prefix('[') {
        let (h, tail) = inner.split_once(']').ok_or_else(|| invalid("unterminated '['"))?;
        (h, tail.strip_prefix(':').ok_or_else(|| invalid("missing tcp port"))?)
    } else {
        match rest.rsplit_once(':') {
            // Legacy radb order `<port>:<host>`.
            Some((p, h)) if p.parse::<u16>().is_ok() && h.parse::<u16>().is_err() => (h, p),
            Some((h, p)) => (h, p),
            None => ("", rest),
        }
    };
    let port: u16 = port_str.parse().map_err(|_| invalid("invalid tcp port"))?;
    let local = host.is_empty()
        || host == "localhost"
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !local {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "adbd does not support arbitrary hosts",
        ));
    }
    let host = if host.is_empty() || host == "localhost" { "127.0.0.1" } else { host };
    Ok((host.to_string(), port))
}

/// Open an outbound connection to any AOSP forward/OPEN socket endpoint.
pub async fn connect_endpoint(dest: &str) -> io::Result<Box<dyn AsyncEndpoint>> {
    // AOSP `socket_spec.cpp` (device): `local:` is the reserved namespace (`/dev/socket/<name>`).
    let aliased;
    let dest = match dest.strip_prefix("local:") {
        Some(name) => {
            aliased = format!("localreserved:{name}");
            aliased.as_str()
        }
        None => dest,
    };
    if let Some(rest) = dest.strip_prefix("tcp:") {
        let (host, port) = parse_tcp_dest(rest)?;
        let connect = async {
            match TcpStream::connect((host.as_str(), port)).await {
                // AOSP `network_loopback_client`: IPv4 loopback first, then IPv6.
                Err(e) if host == "127.0.0.1" => TcpStream::connect(("::1", port)).await.map_err(|_| e),
                r => r,
            }
        };
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| timeout_err("tcp"))??;
        let _ = tcp.set_nodelay(true);
        return Ok(Box::new(tcp));
    }

    if let Some(name) = dest.strip_prefix("localabstract:") {
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty localabstract name",
            ));
        }
        let stream = connect_abstract_unix(name).await?;
        return Ok(Box::new(stream));
    }

    if let Some(name) = dest.strip_prefix("localreserved:") {
        if name.is_empty() || name.contains('/') || name.contains("..") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid localreserved name",
            ));
        }
        let path = format!("/dev/socket/{name}");
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&path))
            .await
            .map_err(|_| timeout_err("localreserved"))??;
        return Ok(Box::new(stream));
    }

    if let Some(path) = dest.strip_prefix("localfilesystem:") {
        if path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty localfilesystem path",
            ));
        }
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|_| timeout_err("localfilesystem"))??;
        return Ok(Box::new(stream));
    }

    if let Some(rest) = dest.strip_prefix("vsock:") {
        let Some((cid_s, port_s)) = rest.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid vsock spec (expected vsock:<cid>:<port>)",
            ));
        };
        let cid: u32 = cid_s
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid vsock cid"))?;
        let port: u32 = port_s
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid vsock port"))?;
        check_adb_vsock_cid_port(cid, port)?;
        let stream = connect_vsock(cid, port).await?;
        return Ok(Box::new(stream));
    }

    if let Some(path) = dest.strip_prefix("dev-raw:") {
        let owned = path.to_string();
        return tokio::task::spawn_blocking(move || open_dev_endpoint(&owned, true))
            .await
            .map_err(io::Error::other)?;
    }

    if let Some(path) = dest.strip_prefix("dev:") {
        let owned = path.to_string();
        return tokio::task::spawn_blocking(move || open_dev_endpoint(&owned, false))
            .await
            .map_err(io::Error::other)?;
    }

    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("unsupported endpoint: {dest}"),
    ))
}

/// Android 17 `check_adb_vsock_cid_port` (device side): outgoing vsock connections may target
/// any port on the VM host (CID 2) but only the adb port 5555 on any other CID.
fn check_adb_vsock_cid_port(cid: u32, port: u32) -> io::Result<()> {
    const VMADDR_CID_HOST: u32 = 2;
    const DEFAULT_ADB_LOCAL_TRANSPORT_PORT: u32 = 5555;
    if cid != VMADDR_CID_HOST && port != DEFAULT_ADB_LOCAL_TRANSPORT_PORT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Only port {DEFAULT_ADB_LOCAL_TRANSPORT_PORT} is supported for vsock connections \
                 to any CID other than {VMADDR_CID_HOST}. Got {cid}:{port}."
            ),
        ));
    }
    Ok(())
}

/// Returns true if `dest` is a socket/device endpoint handled by `connect_endpoint`.
pub fn is_socket_endpoint(dest: &str) -> bool {
    dest.starts_with("tcp:")
        || dest.starts_with("local:")
        || dest.starts_with("localabstract:")
        || dest.starts_with("localreserved:")
        || dest.starts_with("localfilesystem:")
        || dest.starts_with("vsock:")
        || dest.starts_with("dev:")
        || dest.starts_with("dev-raw:")
}

/// Identity of a filesystem socket node we created (used for TOCTOU-safe cleanup).
#[derive(Debug, Clone)]
pub struct SocketFileId {
    pub path: String,
    pub dev: u64,
    pub ino: u64,
}

/// Unified listener for `reverse:forward:` supporting `tcp:`, `localabstract:`, `localreserved:`, `localfilesystem:`.
pub enum ReverseListener {
    /// Loopback TCP listener on `127.0.0.1` plus (when available) `[::1]` on the same port.
    Tcp {
        v4: TcpListener,
        v6: Option<TcpListener>,
    },
    Unix {
        listener: UnixListener,
        /// Socket file to remove on drop (only if it is still the very same socket inode).
        cleanup: Option<SocketFileId>,
    },
}

impl Drop for ReverseListener {
    fn drop(&mut self) {
        if let Self::Unix {
            cleanup: Some(id), ..
        } = self
        {
            remove_socket_file_if_same(id);
        }
    }
}

/// Unlink `id.path` only if it still refers to the same socket inode we bound (never follows
/// symlinks, never deletes a file substituted by someone else).
fn remove_socket_file_if_same(id: &SocketFileId) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if let Ok(meta) = std::fs::symlink_metadata(&id.path)
        && meta.file_type().is_socket()
        && meta.dev() == id.dev
        && meta.ino() == id.ino
    {
        let _ = std::fs::remove_file(&id.path);
    }
}

impl ReverseListener {
    /// Bind a device-side reverse listener, returning `(listener, bound_spec, ephemeral_port_opt)`.
    pub async fn bind(spec: &str) -> io::Result<(Self, String, Option<u16>)> {
        // Device-side `local:` == `localreserved:` (AOSP `kLocalSocketTypes`).
        if let Some(name) = spec.strip_prefix("local:") {
            let (l, _, p) = Box::pin(Self::bind(&format!("localreserved:{name}"))).await?;
            return Ok((l, format!("local:{name}"), p));
        }
        if let Some(port_str) = spec.strip_prefix("tcp:") {
            let port: u16 = port_str
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
            let v4 = TcpListener::bind(("127.0.0.1", port)).await?;
            let bound_port = v4.local_addr()?.port();
            // Best effort: also listen on IPv6 loopback (apps resolving `localhost` to ::1).
            let v6 = match bind_v6_loopback_only(bound_port) {
                Ok(l) => Some(l),
                Err(e) => {
                    tracing::debug!("reverse tcp:{bound_port}: IPv6 loopback unavailable: {e}");
                    None
                }
            };
            // AOSP returns the resolved TCP port for every `tcp:` reverse (`resolved_tcp_port`).
            let ephemeral = Some(bound_port);
            return Ok((Self::Tcp { v4, v6 }, format!("tcp:{bound_port}"), ephemeral));
        }

        if let Some(name) = spec.strip_prefix("localabstract:") {
            if name.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty localabstract name",
                ));
            }
            let listener = bind_abstract_unix(name)?;
            return Ok((
                Self::Unix {
                    listener,
                    cleanup: None,
                },
                format!("localabstract:{name}"),
                None,
            ));
        }

        if let Some(name) = spec.strip_prefix("localreserved:") {
            if name.is_empty() || name.contains('/') || name.contains("..") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid localreserved name",
                ));
            }
            let path = format!("/dev/socket/{name}");
            let (listener, id) = bind_fs_unix(&path)?;
            return Ok((
                Self::Unix {
                    listener,
                    cleanup: Some(id),
                },
                format!("localreserved:{name}"),
                None,
            ));
        }

        if let Some(path) = spec.strip_prefix("localfilesystem:") {
            if path.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty localfilesystem path",
                ));
            }
            let (listener, id) = bind_fs_unix(path)?;
            return Ok((
                Self::Unix {
                    listener,
                    cleanup: Some(id),
                },
                format!("localfilesystem:{path}"),
                None,
            ));
        }

        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported reverse listener spec: {spec}"),
        ))
    }

    pub async fn accept(&self) -> io::Result<Box<dyn AsyncEndpoint>> {
        match self {
            Self::Tcp { v4, v6 } => {
                let (tcp, _) = match v6 {
                    Some(v6) => tokio::select! {
                        r = v4.accept() => r?,
                        r = v6.accept() => r?,
                    },
                    None => v4.accept().await?,
                };
                let _ = tcp.set_nodelay(true);
                Ok(Box::new(tcp))
            }
            Self::Unix { listener, .. } => {
                let (u, _) = listener.accept().await?;
                Ok(Box::new(u))
            }
        }
    }
}

/// Bind an IPv6-only listener on `[::1]:port` (IPV6_V6ONLY so it never conflicts with the
/// IPv4 listener).
fn bind_v6_loopback_only(port: u16) -> io::Result<TcpListener> {
    unsafe {
        let fd = libc::socket(
            libc::AF_INET6,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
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
            return Err(io::Error::last_os_error());
        }
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) < 0
        {
            return Err(io::Error::last_os_error());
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
            return Err(io::Error::last_os_error());
        }
        if libc::listen(fd, 128) < 0 {
            return Err(io::Error::last_os_error());
        }
        let std_listener = std::net::TcpListener::from(owned);
        TcpListener::from_std(std_listener)
    }
}

/// Bind a filesystem Unix socket without any `0777` exposure window under Android's `umask(0)`,
/// refusing to replace non-socket files and never following symlinks during `chmod`.
///
/// Strategy: create a private `0o700` sibling staging directory, bind the socket inside it,
/// `chmod` the staged socket to `0o660`, atomically `rename()` it onto `path`, and remove the
/// staging directory — eliminating both the world-writable bind window and any TOCTOU `chmod` race.
fn bind_fs_unix(path: &str) -> io::Result<(UnixListener, SocketFileId)> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

    let target = Path::new(path);
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    // Refuse to clobber any existing non-socket file or symlink.
    if let Ok(meta) = std::fs::symlink_metadata(target)
        && !meta.file_type().is_socket()
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("refusing to remove non-socket file '{path}'"),
        ));
    }

    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = parent.join(format!(".radbd_sock_stage_{}_{seq}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage_dir)?;
    // Explicitly enforce 0o700 even under umask(0).
    if let Err(e) = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)) {
        let _ = std::fs::remove_dir(&stage_dir);
        return Err(e);
    }

    let staged_sock = stage_dir.join("s");
    let res = (|| -> io::Result<(UnixListener, SocketFileId)> {
        let listener = UnixListener::bind(&staged_sock)?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o660))?;
        let meta = std::fs::symlink_metadata(&staged_sock)?;
        if !meta.file_type().is_socket() {
            return Err(io::Error::other("staged path is not a socket"));
        }
        // Re-check target right before atomic rename (still refuses replacing non-sockets).
        if let Ok(existing) = std::fs::symlink_metadata(target)
            && !existing.file_type().is_socket()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to replace non-socket file '{path}'"),
            ));
        }
        std::fs::rename(&staged_sock, target)?;
        Ok((
            listener,
            SocketFileId {
                path: path.to_string(),
                dev: meta.dev(),
                ino: meta.ino(),
            },
        ))
    })();

    let _ = std::fs::remove_file(&staged_sock);
    let _ = std::fs::remove_dir(&stage_dir);
    res
}

/// Build an abstract-namespace `sockaddr_un` for `name` (returns `(addr, len)`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn abstract_sockaddr(name: &[u8]) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if name.len() + 1 > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "abstract socket name too long",
        ));
    }
    for (dst, src) in addr.sun_path[1..].iter_mut().zip(name) {
        *dst = *src as libc::c_char;
    }
    let base = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    Ok((addr, (base + 1 + name.len()) as libc::socklen_t))
}

/// Blocking connect with an `SO_SNDTIMEO` bound (honoured by `AF_UNIX` connect) — must run on
/// the blocking pool.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn blocking_connect(
    domain: libc::c_int,
    addr: *const libc::sockaddr,
    len: libc::socklen_t,
) -> io::Result<OwnedFd> {
    unsafe {
        let fd = libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let tv = libc::timeval {
            tv_sec: CONNECT_TIMEOUT.as_secs() as _,
            tv_usec: 0,
        };
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        loop {
            if libc::connect(fd, addr, len) == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::EINPROGRESS)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Err(timeout_err("socket"));
            }
            return Err(err);
        }
        // Clear the send timeout again (stream becomes non-blocking anyway).
        let zero = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&zero as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        Ok(owned)
    }
}

/// Run a blocking connect on the blocking pool, bounded by [`CONNECT_TIMEOUT`].
async fn spawn_connect<F>(what: &'static str, f: F) -> io::Result<OwnedFd>
where
    F: FnOnce() -> io::Result<OwnedFd> + Send + 'static,
{
    match tokio::time::timeout(CONNECT_TIMEOUT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(res)) => res,
        Ok(Err(join)) => Err(io::Error::other(join)),
        Err(_) => Err(timeout_err(what)),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_abstract_unix(name: &str) -> io::Result<UnixStream> {
    let (addr, len) = abstract_sockaddr(name.as_bytes())?;
    let fd = spawn_connect("localabstract", move || {
        blocking_connect(
            libc::AF_UNIX,
            (&addr as *const libc::sockaddr_un).cast(),
            len,
        )
    })
    .await?;
    let std_stream = std::os::unix::net::UnixStream::from(fd);
    std_stream.set_nonblocking(true)?;
    UnixStream::from_std(std_stream)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn connect_abstract_unix(_name: &str) -> io::Result<UnixStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract unix sockets are only supported on Linux/Android",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_abstract_unix(name: &str) -> io::Result<UnixListener> {
    use std::os::unix::net::{SocketAddr, UnixListener as StdUnixListener};

    let addr = SocketAddr::from_abstract_name(name.as_bytes())?;
    let std_listener = StdUnixListener::bind_addr(&addr)?;
    std_listener.set_nonblocking(true)?;
    UnixListener::from_std(std_listener)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn bind_abstract_unix(_name: &str) -> io::Result<UnixListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract unix sockets are only supported on Linux/Android",
    ))
}

/// Async wrapper around a raw non-blocking Unix file descriptor (used for `AF_VSOCK` & `dev:`/`dev-raw:`).
pub struct AsyncRawFdStream {
    inner: AsyncFd<OwnedFd>,
}

impl AsyncRawFdStream {
    fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let inner = unsafe { AsyncFd::register(fd)? };
        Ok(Self { inner })
    }
}

impl AsyncRead for AsyncRawFdStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let dst = buf.initialize_unfilled();
            match guard.try_io(|inner| loop {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        dst.as_mut_ptr().cast::<libc::c_void>(),
                        dst.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                } else {
                    return Ok(n as usize);
                }
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for AsyncRawFdStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(g)) => g,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            match guard.try_io(|inner| loop {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        data.as_ptr().cast::<libc::c_void>(),
                        data.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                } else {
                    return Ok(n as usize);
                }
            }) {
                Ok(res) => return Poll::Ready(res),
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        unsafe {
            let _ = libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_WR);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_vsock(cid: u32, port: u32) -> io::Result<AsyncRawFdStream> {
    #[repr(C)]
    struct SockAddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    const AF_VSOCK: libc::c_int = 40;
    let fd = spawn_connect("vsock", move || {
        let addr = SockAddrVm {
            svm_family: AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        };
        blocking_connect(
            AF_VSOCK,
            (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    })
    .await?;
    AsyncRawFdStream::from_owned_fd(fd)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn connect_vsock(_cid: u32, _port: u32) -> io::Result<AsyncRawFdStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "AF_VSOCK is only supported on Linux/Android",
    ))
}

/// Open a `dev:`/`dev-raw:` endpoint. The canonical path must live under `/dev/` and refer to a
/// character device; it is opened with `O_NOFOLLOW | O_CLOEXEC | O_NOCTTY` and re-validated
/// with `fstat` (rejecting regular files, FIFOs, sockets, block devices, ...).
fn open_dev_endpoint(path: &str, raw_tty: bool) -> io::Result<Box<dyn AsyncEndpoint>> {
    use std::ffi::CString;
    if path.is_empty() || path.contains("..") {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid dev path"));
    }
    let canonical = std::fs::canonicalize(path)?;
    let canonical_str = canonical
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 dev path"))?;
    if !canonical_str.starts_with("/dev/") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "dev endpoint must be under /dev/",
        ));
    }
    // Reject dangerous hardware/memory/watchdog character devices that should never be opened
    // via ADB `dev:` forwarding.
    const BLOCKED_DEV_PREFIXES: &[&str] = &[
        "/dev/mem",
        "/dev/kmem",
        "/dev/port",
        "/dev/watchdog",
        "/dev/nvram",
        "/dev/kmsg",
    ];
    if BLOCKED_DEV_PREFIXES
        .iter()
        .any(|p| canonical_str == *p || canonical_str.starts_with(p))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to open restricted device '{canonical_str}'"),
        ));
    }
    let cpath =
        CString::new(canonical_str).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    unsafe {
        let fd = libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(owned.as_raw_fd(), &mut st) < 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dev endpoint is not a character device",
            ));
        }
        if raw_tty && libc::isatty(owned.as_raw_fd()) == 1 {
            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(owned.as_raw_fd(), &mut tio) == 0 {
                libc::cfmakeraw(&mut tio);
                let _ = libc::tcsetattr(owned.as_raw_fd(), libc::TCSANOW, &tio);
            }
        }
        Ok(Box::new(AsyncRawFdStream::from_owned_fd(owned)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vsock_connect_port_restriction_matches_android17() {
        assert!(check_adb_vsock_cid_port(2, 1234).is_ok());
        assert!(check_adb_vsock_cid_port(3, 5555).is_ok());
        let e = check_adb_vsock_cid_port(3, 1234).unwrap_err();
        assert!(e.to_string().contains("Got 3:1234"), "{e}");
    }

    #[test]
    fn tcp_dest_parsing_strips_brackets() {
        assert_eq!(parse_tcp_dest("80").unwrap(), ("127.0.0.1".into(), 80));
        assert_eq!(parse_tcp_dest("localhost:80").unwrap(), ("127.0.0.1".into(), 80));
        assert_eq!(parse_tcp_dest("[::1]:80").unwrap(), ("::1".into(), 80));
        assert_eq!(parse_tcp_dest("80:[::1]").unwrap(), ("::1".into(), 80));
        assert_eq!(parse_tcp_dest("80:127.0.0.1").unwrap(), ("127.0.0.1".into(), 80));
        // AOSP: "adbd does not support arbitrary hosts".
        let e = parse_tcp_dest("example.com:80").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(parse_tcp_dest("80:example.com").is_err());
        assert!(parse_tcp_dest("10.0.0.1:80").is_err());
        assert!(parse_tcp_dest("80:[::1").is_err());
        assert!(parse_tcp_dest("x:host").is_err());
    }

    #[tokio::test]
    async fn dev_endpoint_rejects_non_char_devices() {
        // Regular file outside /dev
        let f = std::env::temp_dir().join(format!("radbd_dev_ep_{}", std::process::id()));
        std::fs::write(&f, b"x").unwrap();
        assert!(connect_endpoint(&format!("dev:{}", f.display())).await.is_err());
        let _ = std::fs::remove_file(&f);
        // Directory under /dev
        assert!(connect_endpoint("dev:/dev/").await.is_err());
        // Pollable character device is accepted (/dev/ptmx supports epoll; /dev/null doesn't).
        if std::path::Path::new("/dev/ptmx").exists() {
            assert!(connect_endpoint("dev:/dev/ptmx").await.is_ok());
        }
        // Symlink in /dev pointing elsewhere is resolved and rejected (e.g. /dev/fd -> /proc/...)
        assert!(connect_endpoint("dev:/dev/fd/0/../../../etc/passwd").await.is_err());
    }

    #[tokio::test]
    async fn fs_unix_socket_cleanup_is_inode_checked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("radbd_ep_sock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("s.sock");
        let spec = format!("localfilesystem:{}", p.display());

        let (l, _, _) = ReverseListener::bind(&spec).await.unwrap();
        let mode = std::fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        // Replace the socket with a regular file: drop must NOT delete it.
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"victim").unwrap();
        drop(l);
        assert_eq!(std::fs::read(&p).unwrap(), b"victim");
        std::fs::remove_file(&p).unwrap();

        // Normal case: drop removes our own socket.
        let (l, _, _) = ReverseListener::bind(&spec).await.unwrap();
        assert!(p.exists());
        drop(l);
        assert!(std::fs::symlink_metadata(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reverse_tcp_listens_on_v4_and_v6_loopback() {
        let (l, spec, port) = ReverseListener::bind("tcp:0").await.unwrap();
        let port = port.unwrap();
        assert_eq!(spec, format!("tcp:{port}"));
        let has_v6 = matches!(&l, ReverseListener::Tcp { v6: Some(_), .. });
        let acc = tokio::spawn(async move {
            let _a = l.accept().await.unwrap();
            let _b = if has_v6 { Some(l.accept().await.unwrap()) } else { None };
        });
        let _c4 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        if has_v6 {
            let _c6 = TcpStream::connect(("::1", port)).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), acc).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn abstract_connect_to_missing_name_fails_fast() {
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            connect_endpoint(&format!("localabstract:radbd-missing-{}", std::process::id())),
        )
        .await
        .unwrap();
        assert!(r.is_err());
    }
}

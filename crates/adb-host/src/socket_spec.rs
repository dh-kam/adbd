//! Host-server socket specs (AOSP `socket_spec.cpp`): the stream type a client uses to talk to
//! the adb server and the server's smart-socket accepts, for every server socket kind
//! (`tcp:`, `local:`/`localfilesystem:`, `localabstract:`, `vsock:` and, listen-only,
//! `acceptfd:`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;

/// A connection to (client side) or from (server side) the adb server's smart socket.
pub enum ServerStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Vsock(adb_transport::vsock::VsockStream),
}

impl std::fmt::Debug for ServerStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(s) => f.debug_tuple("Tcp").field(s).finish(),
            #[cfg(unix)]
            Self::Unix(s) => f.debug_tuple("Unix").field(s).finish(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(_) => f.write_str("Vsock"),
        }
    }
}

impl From<TcpStream> for ServerStream {
    fn from(s: TcpStream) -> Self {
        Self::Tcp(s)
    }
}

#[cfg(unix)]
impl From<UnixStream> for ServerStream {
    fn from(s: UnixStream) -> Self {
        Self::Unix(s)
    }
}

/// Read half of a [`ServerStream`].
pub type ServerReadHalf = tokio::io::ReadHalf<ServerStream>;
/// Write half of a [`ServerStream`].
pub type ServerWriteHalf = tokio::io::WriteHalf<ServerStream>;

impl ServerStream {
    /// AOSP `disable_tcp_nagle` (no-op for non-TCP sockets).
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_nodelay(nodelay),
            #[allow(unreachable_patterns)]
            _ => Ok(()),
        }
    }

    /// Split into independently owned read and write halves.
    pub fn into_split(self) -> (ServerReadHalf, ServerWriteHalf) {
        tokio::io::split(self)
    }

    /// Hand the connection to another process: a blocking descriptor owning the socket.
    #[cfg(unix)]
    pub fn into_owned_fd(self) -> io::Result<std::os::fd::OwnedFd> {
        use std::os::fd::{AsFd, OwnedFd};
        let fd: OwnedFd = match self {
            Self::Tcp(s) => {
                let s = s.into_std()?;
                s.set_nonblocking(false)?;
                s.into()
            }
            Self::Unix(s) => {
                let s = s.into_std()?;
                s.set_nonblocking(false)?;
                s.into()
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => {
                // SAFETY: the descriptor is valid while `s` is alive; the duplicate is owned.
                let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(s.as_raw_fd()) }
                    .as_fd()
                    .try_clone_to_owned()?;
                // SAFETY: plain fcntl on an owned descriptor.
                unsafe {
                    let fl = libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&fd), libc::F_GETFL);
                    libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&fd), libc::F_SETFL, fl & !libc::O_NONBLOCK);
                }
                fd
            }
        };
        Ok(fd)
    }

    /// Adopt a connected stream socket inherited from another process (any address family).
    #[cfg(unix)]
    pub fn from_owned_fd(fd: std::os::fd::OwnedFd) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        // SAFETY: `getsockname` only inspects the descriptor.
        let family = unsafe {
            let mut ss: libc::sockaddr_storage = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if libc::getsockname(fd.as_raw_fd(), (&mut ss as *mut libc::sockaddr_storage).cast(), &mut len) < 0 {
                return Err(io::Error::last_os_error());
            }
            ss.ss_family as libc::c_int
        };
        if family == libc::AF_UNIX {
            let s = std::os::unix::net::UnixStream::from(fd);
            s.set_nonblocking(true)?;
            Ok(Self::Unix(UnixStream::from_std(s)?))
        } else {
            let s = std::net::TcpStream::from(fd);
            s.set_nonblocking(true)?;
            Ok(Self::Tcp(TcpStream::from_std(s)?))
        }
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// AOSP `kLocalSocketTypes` (host build): `(prefix, available)`.
const LOCAL_SOCKET_TYPES: [(&str, bool); 4] = [
    ("local", cfg!(unix)),
    ("localreserved", false),
    ("localabstract", cfg!(any(target_os = "linux", target_os = "android"))),
    ("localfilesystem", cfg!(unix)),
];

/// AOSP `is_socket_spec`.
pub fn is_socket_spec(spec: &str) -> bool {
    LOCAL_SOCKET_TYPES.iter().any(|(t, _)| spec.strip_prefix(t).is_some_and(|r| r.starts_with(':')))
        || ["tcp:", "acceptfd:", "vsock:"].iter().any(|p| spec.starts_with(p))
}

/// AOSP `is_local_socket_spec` for non-TCP specs: every `local*:` kind is local.
pub fn is_local_unix_spec(spec: &str) -> bool {
    LOCAL_SOCKET_TYPES.iter().any(|(t, _)| spec.strip_prefix(t).is_some_and(|r| r.starts_with(':')))
}

/// AOSP `socket_spec_connect` for the non-TCP kinds (`vsock:`, `acceptfd:`, `local*:`).
/// The error is AOSP's reason text (shown after `cannot connect to daemon at <spec>: `).
pub async fn connect_non_tcp(spec: &str) -> Result<ServerStream, String> {
    if let Some(rest) = spec.strip_prefix("vsock:") {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let frags: Vec<&str> = rest.split(':').collect();
            if frags.len() != 1 && frags.len() != 2 {
                return Err(format!("expected vsock:cid or vsock:cid:port in '{spec}'"));
            }
            let parse = |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u32>().ok()).flatten();
            let Some(cid) = parse(frags[0]) else {
                return Err(format!("could not parse vsock cid in '{spec}'"));
            };
            let port = match frags.get(1) {
                Some(p) => match parse(p) {
                    Some(p) => p,
                    None => return Err(format!("could not parse vsock port in '{spec}'")),
                },
                None => 0,
            };
            if port == 0 {
                return Err("vsock port was not provided.".into());
            }
            return adb_transport::vsock::connect(cid, port)
                .await
                .map(ServerStream::Vsock)
                .map_err(|_| format!("could not connect to vsock address '{spec}'"));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = rest;
            return Err("vsock is only supported on Linux".into());
        }
    }
    if spec.starts_with("acceptfd:") {
        return Err("cannot connect to acceptfd".into());
    }
    for (kind, available) in LOCAL_SOCKET_TYPES {
        let Some(name) = spec.strip_prefix(kind).and_then(|r| r.strip_prefix(':')) else {
            continue;
        };
        if !available {
            return Err(format!("socket type {kind} is unavailable on this platform"));
        }
        return connect_local(kind, name)
            .map_err(|e| format!("could not connect to {kind} address '{spec}' ({})", crate::client::io_reason(&e)));
    }
    Err(format!("unknown socket specification: {spec}"))
}

#[cfg(unix)]
fn connect_local(kind: &str, name: &str) -> io::Result<ServerStream> {
    let std_stream = if kind == "localabstract" {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            #[cfg(target_os = "android")]
            use std::os::android::net::SocketAddrExt;
            #[cfg(target_os = "linux")]
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
            std::os::unix::net::UnixStream::connect_addr(&addr)?
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    } else {
        std::os::unix::net::UnixStream::connect(name)?
    };
    std_stream.set_nonblocking(true)?;
    Ok(ServerStream::Unix(UnixStream::from_std(std_stream)?))
}

#[cfg(not(unix))]
fn connect_local(_kind: &str, _name: &str) -> io::Result<ServerStream> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn non_tcp_connect_errors_match_aosp() {
        assert_eq!(connect_non_tcp("acceptfd:3").await.unwrap_err(), "cannot connect to acceptfd");
        assert_eq!(
            connect_non_tcp("localreserved:x").await.unwrap_err(),
            "socket type localreserved is unavailable on this platform"
        );
        assert_eq!(connect_non_tcp("foo:bar").await.unwrap_err(), "unknown socket specification: foo:bar");
        #[cfg(target_os = "linux")]
        {
            assert_eq!(connect_non_tcp("vsock:2").await.unwrap_err(), "vsock port was not provided.");
            assert_eq!(
                connect_non_tcp("vsock:x:1").await.unwrap_err(),
                "could not parse vsock cid in 'vsock:x:1'"
            );
            assert_eq!(
                connect_non_tcp("localabstract:radb-test-nonexistent-socket").await.unwrap_err(),
                "could not connect to localabstract address 'localabstract:radb-test-nonexistent-socket' (Connection refused)"
            );
        }
        assert_eq!(
            connect_non_tcp("localfilesystem:/nonexistent/radb.sock").await.unwrap_err(),
            "could not connect to localfilesystem address 'localfilesystem:/nonexistent/radb.sock' (No such file or directory)"
        );
        assert!(is_socket_spec("local:x") && is_socket_spec("acceptfd:3") && !is_socket_spec("foo:x"));
    }
}

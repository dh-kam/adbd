//! `AF_VSOCK` transport (AOSP adbd listens on `vsock:<port>` next to `tcp:<port>`; hosts connect to
//! `vsock:<cid>:<port>`). Accepted/connected vsock sockets are wrapped in `tokio::net::TcpStream`
//! so the regular TCP packet reader/writer (read/write/shutdown on a stream socket) is reused.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;

pub const AF_VSOCK: libc::c_int = 40;
/// `VMADDR_CID_ANY`.
pub const VMADDR_CID_ANY: u32 = u32::MAX;
/// `VMADDR_CID_LOCAL` (loopback within the same machine).
pub const VMADDR_CID_LOCAL: u32 = 1;
/// `VMADDR_CID_HOST`.
pub const VMADDR_CID_HOST: u32 = 2;

/// Accepted vsock connection addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsockPeer {
    /// CID of the connecting peer.
    pub peer_cid: u32,
    /// CID of our side of the accepted socket (`getsockname`).
    pub local_cid: u32,
}

impl VsockPeer {
    /// AOSP `is_local_vsock_connection` (Android 17 `transport_socket_server.cpp`): the connection
    /// comes from a process on this machine rather than from a VM / its host.
    pub fn is_local(&self) -> bool {
        self.local_cid == VMADDR_CID_LOCAL
            || self.peer_cid == VMADDR_CID_LOCAL
            || self.local_cid == self.peer_cid
    }
}

#[repr(C)]
struct SockAddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

fn addr(cid: u32, port: u32) -> SockAddrVm {
    SockAddrVm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: cid,
        svm_flags: 0,
        svm_zero: [0; 3],
    }
}

fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
}

fn into_tokio_stream(fd: OwnedFd) -> io::Result<TcpStream> {
    // SAFETY: `fd` is a connected stream socket we own; std/tokio only use generic socket calls.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) };
    std_stream.set_nonblocking(true)?;
    TcpStream::from_std(std_stream)
}

/// A listening `AF_VSOCK` socket.
pub struct VsockListener {
    fd: AsyncFd<OwnedFd>,
}

impl VsockListener {
    /// Bind `VMADDR_CID_ANY:<port>` and listen.
    pub fn bind(port: u32) -> io::Result<Self> {
        // SAFETY: plain socket(2)/bind(2)/listen(2) on a fresh descriptor we own.
        unsafe {
            let raw = cvt(libc::socket(
                AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            ))?;
            let fd = OwnedFd::from_raw_fd(raw);
            let a = addr(VMADDR_CID_ANY, port);
            cvt(libc::bind(
                fd.as_raw_fd(),
                (&a as *const SockAddrVm).cast(),
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            ))?;
            cvt(libc::listen(fd.as_raw_fd(), 128))?;
            // SAFETY: the OwnedFd is moved into (and lives as long as) the registration.
            Ok(Self { fd: AsyncFd::register(fd)? })
        }
    }

    /// Accept one connection; returns the stream and the peer/local CIDs.
    pub async fn accept(&self) -> io::Result<(TcpStream, VsockPeer)> {
        loop {
            let mut guard = self.fd.readable().await?;
            let mut peer = addr(0, 0);
            let mut len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
            // SAFETY: valid out-pointers for accept4(2).
            let rc = unsafe {
                libc::accept4(
                    self.fd.get_ref().as_raw_fd(),
                    (&mut peer as *mut SockAddrVm).cast(),
                    &mut len,
                    libc::SOCK_CLOEXEC,
                )
            };
            if rc >= 0 {
                // SAFETY: freshly accepted descriptor.
                let fd = unsafe { OwnedFd::from_raw_fd(rc) };
                let mut local = addr(0, 0);
                let mut llen = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
                // SAFETY: valid out-pointers for getsockname(2) on the accepted descriptor.
                cvt(unsafe {
                    libc::getsockname(
                        fd.as_raw_fd(),
                        (&mut local as *mut SockAddrVm).cast(),
                        &mut llen,
                    )
                })?;
                if i32::from(peer.svm_family) != AF_VSOCK || i32::from(local.svm_family) != AF_VSOCK {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid vsock address"));
                }
                let who = VsockPeer { peer_cid: peer.svm_cid, local_cid: local.svm_cid };
                return Ok((into_tokio_stream(fd)?, who));
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(e);
        }
    }
}

/// Connect to `<cid>:<port>` (blocking connect on the blocking pool).
pub async fn connect(cid: u32, port: u32) -> io::Result<TcpStream> {
    let fd = tokio::task::spawn_blocking(move || -> io::Result<OwnedFd> {
        // SAFETY: socket(2)/connect(2) on a fresh descriptor we own.
        unsafe {
            let raw = cvt(libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0))?;
            let fd = OwnedFd::from_raw_fd(raw);
            let a = addr(cid, port);
            cvt(libc::connect(
                fd.as_raw_fd(),
                (&a as *const SockAddrVm).cast(),
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            ))?;
            Ok(fd)
        }
    })
    .await
    .map_err(io::Error::other)??;
    into_tokio_stream(fd)
}

/// Parse a host-side `vsock:<cid>:<port>` serial.
pub fn parse_vsock_serial(s: &str) -> Option<(u32, u32)> {
    let rest = s.strip_prefix("vsock:")?;
    let (cid, port) = rest.split_once(':')?;
    Some((cid.parse().ok()?, port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_connection_detection_matches_aosp() {
        let p = |peer_cid, local_cid| VsockPeer { peer_cid, local_cid };
        assert!(p(VMADDR_CID_LOCAL, 3).is_local());
        assert!(p(3, VMADDR_CID_LOCAL).is_local());
        assert!(p(3, 3).is_local());
        assert!(!p(VMADDR_CID_HOST, 3).is_local());
        assert!(!p(5, 3).is_local());
    }
}

//! `AF_VSOCK` transport (AOSP adbd listens on `vsock:<port>` next to `tcp:<port>`; hosts connect to
//! `vsock:<cid>:<port>`). Uses a dedicated `AsyncFd<OwnedFd>` (`VsockStream`) rather than
//! type-punning `AF_VSOCK` into `TcpStream`, and performs truly async non-blocking `connect()`.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::io::unix::AsyncFd;

use crate::error::Result;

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
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Native async `AF_VSOCK` connected stream socket (`AsyncFd<OwnedFd>`).
pub struct VsockStream {
    inner: Arc<AsyncFd<OwnedFd>>,
}

impl VsockStream {
    fn from_nonblocking_fd(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: `fd` is owned by the returned `AsyncFd` for its entire lifetime.
        let afd = unsafe { AsyncFd::register(fd)? };
        Ok(Self {
            inner: Arc::new(afd),
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.get_ref().as_raw_fd()
    }

    pub fn into_split(self) -> (VsockReadHalf, VsockWriteHalf) {
        (
            VsockReadHalf {
                inner: self.inner.clone(),
            },
            VsockWriteHalf { inner: self.inner },
        )
    }
}

pub struct VsockReadHalf {
    inner: Arc<AsyncFd<OwnedFd>>,
}

pub struct VsockWriteHalf {
    inner: Arc<AsyncFd<OwnedFd>>,
}

fn poll_read_fd(
    afd: &AsyncFd<OwnedFd>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    loop {
        let mut guard = match afd.poll_read_ready(cx) {
            Poll::Ready(Ok(g)) => g,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        let unfilled = buf.initialize_unfilled();
        let rc = unsafe {
            libc::read(
                afd.get_ref().as_raw_fd(),
                unfilled.as_mut_ptr().cast(),
                unfilled.len(),
            )
        };
        if rc >= 0 {
            buf.advance(rc as usize);
            return Poll::Ready(Ok(()));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            guard.clear_ready();
            continue;
        }
        return Poll::Ready(Err(err));
    }
}

fn poll_write_fd(
    afd: &AsyncFd<OwnedFd>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    loop {
        let mut guard = match afd.poll_write_ready(cx) {
            Poll::Ready(Ok(g)) => g,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        let rc = unsafe {
            libc::send(
                afd.get_ref().as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if rc >= 0 {
            return Poll::Ready(Ok(rc as usize));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            guard.clear_ready();
            continue;
        }
        return Poll::Ready(Err(err));
    }
}

fn shutdown_write_fd(afd: &AsyncFd<OwnedFd>) -> io::Result<()> {
    let rc = unsafe { libc::shutdown(afd.get_ref().as_raw_fd(), libc::SHUT_WR) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotConnected {
            return Err(err);
        }
    }
    Ok(())
}

impl AsyncRead for VsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_read_fd(&self.inner, cx, buf)
    }
}

impl AsyncWrite for VsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        poll_write_fd(&self.inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(shutdown_write_fd(&self.inner))
    }
}

impl AsyncRead for VsockReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        poll_read_fd(&self.inner, cx, buf)
    }
}

impl AsyncWrite for VsockWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        poll_write_fd(&self.inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(shutdown_write_fd(&self.inner))
    }
}

/// Cancel-safe ADB packet reader over `VsockStream`.
pub struct VsockReader {
    reader: VsockReadHalf,
    max_payload: usize,
    raw_hdr: [u8; HEADER_SIZE],
    hdr_filled: usize,
    pending_header: Option<PacketHeader>,
    payload_buf: BytesMut,
}

impl VsockReader {
    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        let header = match self.pending_header {
            Some(h) => h,
            None => {
                while self.hdr_filled < HEADER_SIZE {
                    let n = self.reader.read(&mut self.raw_hdr[self.hdr_filled..]).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF while reading ADB vsock packet header",
                        )
                        .into());
                    }
                    self.hdr_filled += n;
                }
                self.hdr_filled = 0;
                let header = PacketHeader::decode(&self.raw_hdr)?;
                let len = header.data_length as usize;
                if len > self.max_payload {
                    return Err(adb_proto::ProtoError::PayloadTooLarge {
                        len,
                        max: self.max_payload,
                    }
                    .into());
                }
                if len == 0 {
                    return Ok(Packet {
                        header,
                        payload: bytes::Bytes::new(),
                    });
                }
                const INITIAL_CAP: usize = 64 * 1024;
                self.payload_buf = BytesMut::with_capacity(len.min(INITIAL_CAP));
                self.pending_header = Some(header);
                header
            }
        };

        let len = header.data_length as usize;
        const INITIAL_CAP: usize = 64 * 1024;
        while self.payload_buf.len() < len {
            let remaining = len - self.payload_buf.len();
            if self.payload_buf.capacity() == self.payload_buf.len() {
                let grow = self.payload_buf.capacity().max(INITIAL_CAP).min(remaining);
                self.payload_buf.reserve(grow);
            }
            let n = (&mut self.reader)
                .take(remaining as u64)
                .read_buf(&mut self.payload_buf)
                .await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading ADB vsock packet payload",
                )
                .into());
            }
        }
        self.pending_header = None;
        let payload = std::mem::take(&mut self.payload_buf).freeze();
        Ok(Packet { header, payload })
    }
}

/// ADB packet writer over `VsockStream`.
pub struct VsockWriter {
    writer: VsockWriteHalf,
}

impl VsockWriter {
    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        let raw_hdr = packet.header.encode();
        self.writer.write_all(&raw_hdr).await?;
        if !packet.payload.is_empty() {
            self.writer.write_all(&packet.payload).await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.writer.flush().await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.writer.shutdown().await?;
        Ok(())
    }
}

/// Reunite a `(VsockReader, VsockWriter)` pair split from the same [`VsockStream`] (e.g. for a
/// TLS upgrade). Fails if they belong to different sockets or a packet is partially read.
pub fn reunite_vsock(reader: VsockReader, writer: VsockWriter) -> io::Result<VsockStream> {
    if !Arc::ptr_eq(&reader.reader.inner, &writer.writer.inner) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "vsock halves are not from the same socket"));
    }
    if reader.hdr_filled != 0 || reader.pending_header.is_some() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vsock reader has a partial packet"));
    }
    drop(writer);
    Ok(VsockStream { inner: reader.reader.inner })
}

/// Split a `VsockStream` into full-duplex `(VsockReader, VsockWriter)`.
pub fn from_vsock_stream(stream: VsockStream) -> (VsockReader, VsockWriter) {
    let (r, w) = stream.into_split();
    (
        VsockReader {
            reader: r,
            max_payload: adb_proto::MAX_PAYLOAD as usize,
            raw_hdr: [0u8; HEADER_SIZE],
            hdr_filled: 0,
            pending_header: None,
            payload_buf: BytesMut::new(),
        },
        VsockWriter { writer: w },
    )
}

/// A listening `AF_VSOCK` socket.
pub struct VsockListener {
    fd: AsyncFd<OwnedFd>,
}

impl VsockListener {
    /// Bind `VMADDR_CID_ANY:<port>` and listen.
    pub fn bind(port: u32) -> io::Result<Self> {
        unsafe {
            let raw = cvt(libc::socket(
                AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            ))?;
            let fd = OwnedFd::from_raw_fd(raw);
            let enable: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&enable as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let a = addr(VMADDR_CID_ANY, port);
            cvt(libc::bind(
                fd.as_raw_fd(),
                (&a as *const SockAddrVm).cast(),
                std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
            ))?;
            cvt(libc::listen(fd.as_raw_fd(), 128))?;
            Ok(Self {
                fd: AsyncFd::register_with_interest(fd, Interest::READABLE)?,
            })
        }
    }

    /// Adopt an already bound and listening `AF_VSOCK` socket (e.g. AOSP `acceptfd:<fd>` socket
    /// activation). The descriptor is switched to non-blocking mode.
    pub fn from_listening_fd(fd: OwnedFd) -> io::Result<Self> {
        unsafe {
            let flags = cvt(libc::fcntl(fd.as_raw_fd(), libc::F_GETFL))?;
            cvt(libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK))?;
            Ok(Self {
                fd: AsyncFd::register_with_interest(fd, Interest::READABLE)?,
            })
        }
    }

    /// Accept one connection; returns the native `VsockStream` and verified peer/local CIDs.
    pub async fn accept(&self) -> io::Result<(VsockStream, VsockPeer)> {
        let expected_len = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
        loop {
            let mut guard = self.fd.readable().await?;
            let mut peer = addr(0, 0);
            let mut len = expected_len;
            let rc = unsafe {
                libc::accept4(
                    self.fd.get_ref().as_raw_fd(),
                    (&mut peer as *mut SockAddrVm).cast(),
                    &mut len,
                    libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                )
            };
            if rc >= 0 {
                let fd = unsafe { OwnedFd::from_raw_fd(rc) };
                if len < expected_len || i32::from(peer.svm_family) != AF_VSOCK {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated or non-vsock peer address",
                    ));
                }
                let mut local = addr(0, 0);
                let mut llen = expected_len;
                cvt(unsafe {
                    libc::getsockname(
                        fd.as_raw_fd(),
                        (&mut local as *mut SockAddrVm).cast(),
                        &mut llen,
                    )
                })?;
                if llen < expected_len || i32::from(local.svm_family) != AF_VSOCK {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated or non-vsock local address",
                    ));
                }
                let who = VsockPeer {
                    peer_cid: peer.svm_cid,
                    local_cid: local.svm_cid,
                };
                return Ok((VsockStream::from_nonblocking_fd(fd)?, who));
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(e);
        }
    }
}

/// Truly async, cancellable non-blocking `AF_VSOCK` connect to `<cid>:<port>`.
pub async fn connect(cid: u32, port: u32) -> io::Result<VsockStream> {
    if cid == VMADDR_CID_ANY || port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid vsock target {cid}:{port}"),
        ));
    }
    let fd = unsafe {
        let raw = cvt(libc::socket(
            AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        ))?;
        OwnedFd::from_raw_fd(raw)
    };
    let a = addr(cid, port);
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&a as *const SockAddrVm).cast(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return VsockStream::from_nonblocking_fd(fd);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::EINPROGRESS) {
        return Err(err);
    }
    // Wait asynchronously until the non-blocking connect completes (cancellable on drop/timeout).
    // Tokio `AsyncFd` starts speculatively ready on first poll, so verify `getpeername()` after
    // checking `SO_ERROR` and clear readiness if the handshake is still `ENOTCONN`.
    // SAFETY: `fd` is owned by `afd` until `into_inner()`.
    let afd = unsafe { AsyncFd::register_with_interest(fd, Interest::WRITABLE)? };
    loop {
        let mut guard = afd.writable().await?;
        let mut so_err: libc::c_int = 0;
        let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        cvt(unsafe {
            libc::getsockopt(
                afd.get_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut so_len,
            )
        })?;
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err));
        }
        let mut peer = addr(0, 0);
        let mut plen = std::mem::size_of::<SockAddrVm>() as libc::socklen_t;
        let prc = unsafe {
            libc::getpeername(
                afd.get_ref().as_raw_fd(),
                (&mut peer as *mut SockAddrVm).cast(),
                &mut plen,
            )
        };
        if prc == 0 {
            break;
        }
        let perr = io::Error::last_os_error();
        if perr.raw_os_error() == Some(libc::ENOTCONN) {
            guard.clear_ready();
            continue;
        }
        return Err(perr);
    }
    let owned = afd.into_inner();
    VsockStream::from_nonblocking_fd(owned)
}

/// Parse a host-side `vsock:<cid>:<port>` serial (strict ASCII digits; rejects `VMADDR_CID_ANY` and port `0`).
pub fn parse_vsock_serial(s: &str) -> Option<(u32, u32)> {
    let rest = s.strip_prefix("vsock:")?;
    let (cid_s, port_s) = rest.split_once(':')?;
    if cid_s.is_empty()
        || port_s.is_empty()
        || !cid_s.bytes().all(|b| b.is_ascii_digit())
        || !port_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let cid: u32 = cid_s.parse().ok()?;
    let port: u32 = port_s.parse().ok()?;
    if cid == VMADDR_CID_ANY || port == 0 {
        return None;
    }
    Some((cid, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connected nonblocking stream socket pair wrapped like vsock sockets (`AsyncFd`).
    fn stream_pair() -> (VsockStream, VsockStream) {
        let mut fds = [0; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        let (a, b) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        (
            VsockStream::from_nonblocking_fd(a).unwrap(),
            VsockStream::from_nonblocking_fd(b).unwrap(),
        )
    }

    /// After a packet exchange the halves reunite into the same socket (used for STLS).
    #[tokio::test]
    async fn reunite_after_packet_exchange() {
        let (a, b) = stream_pair();
        let (mut ar, mut aw) = from_vsock_stream(a);
        let (mut br, mut bw) = from_vsock_stream(b);
        aw.write_packet(&Packet::stls(adb_proto::A_STLS_VERSION)).await.unwrap();
        assert_eq!(br.read_packet().await.unwrap().header.command, adb_proto::Command::Stls);
        bw.write_packet(&Packet::stls(adb_proto::A_STLS_VERSION)).await.unwrap();
        assert_eq!(ar.read_packet().await.unwrap().header.command, adb_proto::Command::Stls);

        let mut a = reunite_vsock(ar, aw).unwrap();
        let mut b = reunite_vsock(br, bw).unwrap();
        a.write_all(b"raw").await.unwrap();
        let mut buf = [0u8; 3];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"raw");
    }

    #[tokio::test]
    async fn reunite_rejects_halves_of_different_sockets() {
        let (a, b) = stream_pair();
        let (ar, _aw) = from_vsock_stream(a);
        let (_br, bw) = from_vsock_stream(b);
        assert!(reunite_vsock(ar, bw).is_err());
    }

    #[test]
    fn local_connection_detection_matches_aosp() {
        let p = |peer_cid, local_cid| VsockPeer { peer_cid, local_cid };
        assert!(p(VMADDR_CID_LOCAL, 3).is_local());
        assert!(p(3, VMADDR_CID_LOCAL).is_local());
        assert!(p(3, 3).is_local());
        assert!(!p(VMADDR_CID_HOST, 3).is_local());
        assert!(!p(5, 3).is_local());
    }

    #[test]
    fn parse_vsock_serial_rejects_signs_zero_and_cid_any() {
        assert_eq!(parse_vsock_serial("vsock:3:5555"), Some((3, 5555)));
        assert_eq!(parse_vsock_serial("vsock:+3:5555"), None);
        assert_eq!(parse_vsock_serial("vsock:3:+5555"), None);
        assert_eq!(parse_vsock_serial("vsock:3:0"), None);
        assert_eq!(parse_vsock_serial(&format!("vsock:{}:5555", u32::MAX)), None);
    }
}

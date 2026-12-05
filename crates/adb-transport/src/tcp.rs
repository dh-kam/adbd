use std::io::IoSlice;

use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

use crate::error::Result;

/// Open an ADB TCP transport (e.g. `127.0.0.1:5555` or wireless debugging) with `TCP_NODELAY`.
pub async fn connect_tcp(addr: &str) -> Result<(TcpReader, TcpWriter)> {
    let stream = TcpStream::connect(addr).await?;
    Ok(from_tcp_stream(stream))
}

/// Wrap an existing `TcpStream` into split full-duplex `(TcpReader, TcpWriter)`.
pub fn from_tcp_stream(stream: TcpStream) -> (TcpReader, TcpWriter) {
    let _ = stream.set_nodelay(true);
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        set_tcp_keepalive(fd, keepalive_interval());
    }
    let (read_half, write_half) = stream.into_split();
    (
        TcpReader {
            reader: read_half,
            max_payload: adb_proto::MAX_PAYLOAD as usize,
            raw_hdr: [0u8; HEADER_SIZE],
            hdr_filled: 0,
            pending_header: None,
            payload_buf: BytesMut::new(),
        },
        TcpWriter { writer: write_half },
    )
}

/// AOSP `socket_spec_connect`: `$ADB_TCP_KEEPALIVE_INTERVAL` (seconds, `ParseInt(.., 0)`; `0`
/// disables keepalive, unparsable or negative values keep the default of 1 s).
pub fn keepalive_interval() -> i32 {
    std::env::var("ADB_TCP_KEEPALIVE_INTERVAL")
        .ok()
        .and_then(|v| parse_aosp_int(&v))
        .filter(|v| (0..=i64::from(i32::MAX)).contains(v))
        .map_or(1, |v| v as i32)
}

/// `android::base::ParseInt` (`strtoll(s, &end, 0)`): leading whitespace, optional sign, and
/// `0x` hex / leading-`0` octal prefixes; the whole string must be consumed.
fn parse_aosp_int(s: &str) -> Option<i64> {
    let t = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let (radix, digits) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (16, h)
    } else if t.len() > 1 && t.starts_with('0') {
        (8, &t[1..])
    } else {
        (10, t)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let v = i64::from_str_radix(digits, radix).ok()?;
    Some(if neg { -v } else { v })
}

/// AOSP `set_tcp_keepalive` (`sysdeps_unix.cpp`): `interval_sec <= 0` turns `SO_KEEPALIVE` off;
/// otherwise idle time and probe interval are `interval_sec` with 10 probes, so a dead Wi-Fi
/// transport drops in ~11 intervals instead of Linux's 2-hour default.
#[cfg(unix)]
fn set_tcp_keepalive(fd: std::os::fd::RawFd, interval_sec: i32) {
    let set = |level: libc::c_int, opt: libc::c_int, v: libc::c_int| unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&v as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    let enable = libc::c_int::from(interval_sec > 0);
    if set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, enable) != 0 || enable == 0 {
        return;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let idle_opt = libc::TCP_KEEPIDLE;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let idle_opt = libc::TCP_KEEPALIVE;
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios"))]
    {
        if set(libc::IPPROTO_TCP, idle_opt, interval_sec) != 0
            || set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval_sec) != 0
        {
            return;
        }
        set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 10);
    }
}

/// Reunite split `(TcpReader, TcpWriter)` back into a `TcpStream`.
pub fn reunite_tcp(
    reader: TcpReader,
    writer: TcpWriter,
) -> std::result::Result<TcpStream, tokio::net::tcp::ReuniteError> {
    reader.reader.reunite(writer.writer)
}

pub struct TcpReader {
    reader: OwnedReadHalf,
    max_payload: usize,
    raw_hdr: [u8; HEADER_SIZE],
    hdr_filled: usize,
    pending_header: Option<PacketHeader>,
    payload_buf: BytesMut,
}

impl TcpReader {
    pub fn into_inner(self) -> OwnedReadHalf {
        self.reader
    }

    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
    }

    /// Cancel-safe packet read: partial header/payload progress is persisted in `self`, so
    /// dropping this future under `tokio::select!` or `timeout()` never loses bytes or
    /// desynchronizes ADB framing.
    pub async fn read_packet(&mut self) -> Result<Packet> {
        let header = match self.pending_header {
            Some(h) => h,
            None => {
                while self.hdr_filled < HEADER_SIZE {
                    let n = self.reader.read(&mut self.raw_hdr[self.hdr_filled..]).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "EOF while reading ADB TCP packet header",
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
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading ADB TCP packet payload",
                )
                .into());
            }
        }
        self.pending_header = None;
        let payload = std::mem::take(&mut self.payload_buf).freeze();
        Ok(Packet { header, payload })
    }
}

pub struct TcpWriter {
    writer: OwnedWriteHalf,
}

impl TcpWriter {
    pub fn into_inner(self) -> OwnedWriteHalf {
        self.writer
    }

    /// Write header + payload using vectored I/O (`writev`) to minimize syscalls and copies.
    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        let raw_hdr = packet.header.encode();
        if packet.payload.is_empty() {
            self.writer.write_all(&raw_hdr).await?;
            return Ok(());
        }

        // Write header + payload via vectored write_all loop.
        let mut hdr_off = 0usize;
        let mut pay_off = 0usize;
        let payload = &packet.payload;

        while hdr_off < HEADER_SIZE || pay_off < payload.len() {
            let n = if hdr_off < HEADER_SIZE {
                let bufs = [
                    IoSlice::new(&raw_hdr[hdr_off..]),
                    IoSlice::new(&payload[pay_off..]),
                ];
                self.writer.write_vectored(&bufs).await?
            } else {
                self.writer.write(&payload[pay_off..]).await?
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write ADB packet to TCP stream",
                )
                .into());
            }
            if hdr_off < HEADER_SIZE {
                let hdr_rem = HEADER_SIZE - hdr_off;
                if n >= hdr_rem {
                    hdr_off = HEADER_SIZE;
                    pay_off += n - hdr_rem;
                } else {
                    hdr_off += n;
                }
            } else {
                pay_off += n;
            }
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

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    #[test]
    fn parse_int_follows_android_base() {
        assert_eq!(parse_aosp_int("5"), Some(5));
        assert_eq!(parse_aosp_int("  7"), Some(7));
        assert_eq!(parse_aosp_int("0x10"), Some(16));
        assert_eq!(parse_aosp_int("010"), Some(8));
        assert_eq!(parse_aosp_int("0"), Some(0));
        assert_eq!(parse_aosp_int("-3"), Some(-3));
        assert_eq!(parse_aosp_int("5s"), None);
        assert_eq!(parse_aosp_int(""), None);
        assert_eq!(parse_aosp_int("08"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keepalive_interval_is_applied() {
        use std::os::fd::AsRawFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let get = |fd, level, opt| {
            let mut v: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            unsafe { libc::getsockopt(fd, level, opt, (&mut v as *mut libc::c_int).cast(), &mut len) };
            v
        };
        let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        set_tcp_keepalive(s.as_raw_fd(), 7);
        let fd = s.as_raw_fd();
        assert_eq!(get(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(get(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 7);
        assert_eq!(get(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 7);
        assert_eq!(get(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 10);
        set_tcp_keepalive(fd, 0);
        assert_eq!(get(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    }
}

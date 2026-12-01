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
        let enable: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                (&enable as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            // Match AOSP TCP keepalive tuning (1s idle, 1s interval, 10 probes) so dead Wi-Fi
            // transports drop in ~11s instead of Linux's 2-hour default.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let idle: libc::c_int = 1;
                let intvl: libc::c_int = 1;
                let cnt: libc::c_int = 10;
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPIDLE,
                    (&idle as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPINTVL,
                    (&intvl as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPCNT,
                    (&cnt as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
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

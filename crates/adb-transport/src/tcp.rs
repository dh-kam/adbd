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
        let enable: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                (&enable as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    let (read_half, write_half) = stream.into_split();
    (
        TcpReader {
            reader: read_half,
            max_payload: adb_proto::MAX_PAYLOAD_LIMIT,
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
}

impl TcpReader {
    pub fn into_inner(self) -> OwnedReadHalf {
        self.reader
    }

    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        let mut raw_hdr = [0u8; HEADER_SIZE];
        self.reader.read_exact(&mut raw_hdr).await?;
        let header = PacketHeader::decode(&raw_hdr)?;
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
        // Read incrementally starting at 64 KiB and doubling only as bytes actually arrive:
        // a malicious 24B header claiming 1-4 MiB only allocates 64 KiB up front, while legit
        // 1 MiB packets grow in O(log N) reallocations (64K -> 128K -> 256K -> 512K -> 1M).
        const INITIAL_CAP: usize = 64 * 1024;
        let mut buf = BytesMut::with_capacity(len.min(INITIAL_CAP));
        while buf.len() < len {
            let remaining = len - buf.len();
            if buf.capacity() == buf.len() {
                let grow = buf.capacity().max(INITIAL_CAP).min(remaining);
                buf.reserve(grow);
            }
            let n = (&mut self.reader)
                .take(remaining as u64)
                .read_buf(&mut buf)
                .await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading ADB TCP packet payload",
                )
                .into());
            }
        }
        Ok(Packet {
            header,
            payload: buf.freeze(),
        })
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
}

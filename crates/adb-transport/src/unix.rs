//! ADB packets over a Unix-domain stream socket (AOSP `adb connect localfilesystem:<path>`).
//!
//! Like AOSP's `FdConnection`, the connection is a plain byte stream, so after `STLS` it can be
//! reunited ([`reunite_unix`]) and upgraded to TLS.

use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf, ReuniteError};

use crate::error::Result;
use crate::{PacketReader, PacketWriter};

/// Connect to `path` and return a packet reader/writer pair.
pub async fn connect_unix(path: &str) -> std::io::Result<(PacketReader, PacketWriter)> {
    Ok(from_unix_stream(UnixStream::connect(path).await?))
}

/// Split a connected Unix stream into a packet reader/writer pair.
pub fn from_unix_stream(stream: UnixStream) -> (PacketReader, PacketWriter) {
    let (r, w) = stream.into_split();
    (
        PacketReader::Unix(UnixReader {
            reader: r,
            max_payload: adb_proto::MAX_PAYLOAD as usize,
            raw_hdr: [0u8; HEADER_SIZE],
            hdr_filled: 0,
            pending_header: None,
            payload_buf: BytesMut::new(),
        }),
        PacketWriter::Unix(UnixWriter { writer: w, buf: Vec::new() }),
    )
}

/// Reunite a split `(UnixReader, UnixWriter)` into the `UnixStream` (e.g. for a TLS upgrade).
pub fn reunite_unix(
    reader: UnixReader,
    writer: UnixWriter,
) -> std::result::Result<UnixStream, ReuniteError> {
    reader.reader.reunite(writer.writer)
}

/// Cancel-safe ADB packet reader over a Unix stream.
pub struct UnixReader {
    reader: OwnedReadHalf,
    max_payload: usize,
    raw_hdr: [u8; HEADER_SIZE],
    hdr_filled: usize,
    pending_header: Option<PacketHeader>,
    payload_buf: BytesMut,
}

impl UnixReader {
    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
    }

    /// Partial header/payload progress is kept in `self`, so dropping the future is safe.
    pub async fn read_packet(&mut self) -> Result<Packet> {
        let header = match self.pending_header {
            Some(h) => h,
            None => {
                while self.hdr_filled < HEADER_SIZE {
                    let n = self.reader.read(&mut self.raw_hdr[self.hdr_filled..]).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "EOF while reading ADB packet header",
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
                    return Ok(Packet { header, payload: bytes::Bytes::new() });
                }
                self.payload_buf = BytesMut::with_capacity(len);
                self.pending_header = Some(header);
                header
            }
        };
        let len = header.data_length as usize;
        while self.payload_buf.len() < len {
            let remaining = len - self.payload_buf.len();
            let n = (&mut self.reader)
                .take(remaining as u64)
                .read_buf(&mut self.payload_buf)
                .await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading ADB packet payload",
                )
                .into());
            }
        }
        self.pending_header = None;
        let payload = std::mem::take(&mut self.payload_buf).freeze();
        Ok(Packet { header, payload })
    }
}

/// ADB packet writer over a Unix stream (header and payload in one write).
pub struct UnixWriter {
    writer: OwnedWriteHalf,
    buf: Vec<u8>,
}

impl UnixWriter {
    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        self.buf.clear();
        self.buf.extend_from_slice(&packet.header.encode());
        self.buf.extend_from_slice(&packet.payload);
        self.writer.write_all(&self.buf).await?;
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

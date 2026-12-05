use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::BytesMut;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::error::{Result, TransportError};

/// Read half of a client or server TLS stream over any byte stream (TCP, vsock, Unix socket:
/// AOSP runs TLS over any `FdConnection`).
type TlsReadInner = Box<dyn AsyncRead + Send + Unpin>;

/// Write half matching [`TlsReadInner`].
type TlsWriteInner = Box<dyn AsyncWrite + Send + Unpin>;

pub struct TlsReader {
    inner: TlsReadInner,
    max_payload: usize,
    raw_hdr: [u8; HEADER_SIZE],
    hdr_filled: usize,
    pending_header: Option<PacketHeader>,
    payload_buf: BytesMut,
}

pub struct TlsWriter {
    inner: TlsWriteInner,
    coalesce_buf: Vec<u8>,
}

impl TlsReader {
    pub fn from_client<S>(reader: ReadHalf<tokio_rustls::client::TlsStream<S>>) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            inner: Box::new(reader),
            max_payload: adb_proto::MAX_PAYLOAD as usize,
            raw_hdr: [0u8; HEADER_SIZE],
            hdr_filled: 0,
            pending_header: None,
            payload_buf: BytesMut::new(),
        }
    }

    pub fn from_server<S>(reader: ReadHalf<tokio_rustls::server::TlsStream<S>>) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            inner: Box::new(reader),
            max_payload: adb_proto::MAX_PAYLOAD as usize,
            raw_hdr: [0u8; HEADER_SIZE],
            hdr_filled: 0,
            pending_header: None,
            payload_buf: BytesMut::new(),
        }
    }

    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
    }

    async fn read_slice(&mut self, buf: &mut [u8]) -> Result<usize> {
        Ok(self.inner.read(buf).await?)
    }

    /// Cancel-safe packet read: partial header/payload progress is persisted in `self`.
    pub async fn read_packet(&mut self) -> Result<Packet> {
        let header = match self.pending_header {
            Some(h) => h,
            None => {
                while self.hdr_filled < HEADER_SIZE {
                    let mut tmp = [0u8; HEADER_SIZE];
                    let rem = HEADER_SIZE - self.hdr_filled;
                    let n = self.read_slice(&mut tmp[..rem]).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "EOF while reading ADB TLS packet header",
                        )
                        .into());
                    }
                    self.raw_hdr[self.hdr_filled..self.hdr_filled + n].copy_from_slice(&tmp[..n]);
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
            let n = (&mut self.inner)
                .take(remaining as u64)
                .read_buf(&mut self.payload_buf)
                .await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading ADB TLS packet payload",
                )
                .into());
            }
        }
        self.pending_header = None;
        let payload = std::mem::take(&mut self.payload_buf).freeze();
        Ok(Packet { header, payload })
    }
}

impl TlsWriter {
    /// RFC 8446 max TLS plaintext record size (16 KiB).
    const MAX_TLS_RECORD: usize = 16 * 1024;

    pub fn from_client<S>(writer: WriteHalf<tokio_rustls::client::TlsStream<S>>) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            inner: Box::new(writer),
            coalesce_buf: Vec::with_capacity(Self::MAX_TLS_RECORD),
        }
    }

    pub fn from_server<S>(writer: WriteHalf<tokio_rustls::server::TlsStream<S>>) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            inner: Box::new(writer),
            coalesce_buf: Vec::with_capacity(Self::MAX_TLS_RECORD),
        }
    }

    async fn write_all_buf(&mut self, buf: &[u8]) -> Result<()> {
        self.inner.write_all(buf).await?;
        Ok(())
    }

    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        let raw_hdr = packet.header.encode();
        if packet.payload.is_empty() {
            return self.write_all_buf(&raw_hdr).await;
        }
        // Coalesce 24-byte header + payload within RFC 8446's 16,384-byte TLS record boundary
        // so payloads of `16,361..=16,384` bytes never spill an extra 24-byte record.
        let max_inline_payload = Self::MAX_TLS_RECORD - HEADER_SIZE;
        if packet.payload.len() <= max_inline_payload {
            self.coalesce_buf.clear();
            self.coalesce_buf.extend_from_slice(&raw_hdr);
            self.coalesce_buf.extend_from_slice(&packet.payload);
            let buf = std::mem::take(&mut self.coalesce_buf);
            let res = self.write_all_buf(&buf).await;
            self.coalesce_buf = buf;
            res
        } else {
            self.coalesce_buf.clear();
            self.coalesce_buf.extend_from_slice(&raw_hdr);
            self.coalesce_buf.extend_from_slice(&packet.payload[..max_inline_payload]);
            let buf = std::mem::take(&mut self.coalesce_buf);
            let first_res = self.write_all_buf(&buf).await;
            self.coalesce_buf = buf;
            first_res?;
            self.write_all_buf(&packet.payload[max_inline_payload..]).await
        }
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.inner.flush().await?;
        Ok(())
    }

    /// Gracefully send a TLS `close_notify` alert and shut down the write half.
    pub async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }
}

/// Upgrade a client `TcpStream` into split full-duplex `(TlsReader, TlsWriter)`.
pub async fn upgrade_tcp_to_tls(
    stream: TcpStream,
    connector: tokio_rustls::TlsConnector,
    domain: rustls::pki_types::ServerName<'static>,
) -> Result<(TlsReader, TlsWriter)> {
    upgrade_to_tls(stream, connector, domain).await
}

/// Upgrade any client byte stream (TCP, vsock, Unix socket; see [`crate::into_byte_stream`])
/// into split full-duplex `(TlsReader, TlsWriter)`, like AOSP `FdConnection::DoTlsHandshake`.
pub async fn upgrade_to_tls<S>(
    stream: S,
    connector: tokio_rustls::TlsConnector,
    domain: rustls::pki_types::ServerName<'static>,
) -> Result<(TlsReader, TlsWriter)>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let tls_stream = connector
        .connect(domain, stream)
        .await
        .map_err(TransportError::Io)?;
    let (r, w) = tokio::io::split(tls_stream);
    Ok((TlsReader::from_client(r), TlsWriter::from_client(w)))
}

/// Upgrade a server `TcpStream` into split full-duplex `(TlsReader, TlsWriter)` and return
/// any DER-encoded peer client certificates presented during mTLS.
pub async fn upgrade_tcp_to_tls_server(
    stream: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
) -> Result<(TlsReader, TlsWriter, Vec<CertificateDer<'static>>)> {
    upgrade_to_tls_server(stream, acceptor).await
}

/// Server side of [`upgrade_to_tls`] over any byte stream.
pub async fn upgrade_to_tls_server<S>(
    stream: S,
    acceptor: tokio_rustls::TlsAcceptor,
) -> Result<(TlsReader, TlsWriter, Vec<CertificateDer<'static>>)>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let tls_stream = acceptor
        .accept(stream)
        .await
        .map_err(TransportError::Io)?;
    let peer_certs = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.clone().into_owned()).collect())
        .unwrap_or_default();
    let (r, w) = tokio::io::split(tls_stream);
    Ok((
        TlsReader::from_server(r),
        TlsWriter::from_server(w),
        peer_certs,
    ))
}

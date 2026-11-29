use adb_proto::{HEADER_SIZE, Packet, PacketHeader};
use bytes::BytesMut;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

use crate::error::{Result, TransportError};

enum TlsReadInner {
    Client(ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>),
    Server(ReadHalf<tokio_rustls::server::TlsStream<TcpStream>>),
}

enum TlsWriteInner {
    Client(WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>),
    Server(WriteHalf<tokio_rustls::server::TlsStream<TcpStream>>),
}

pub struct TlsReader {
    inner: TlsReadInner,
    max_payload: usize,
}

pub struct TlsWriter {
    inner: TlsWriteInner,
    coalesce_buf: Vec<u8>,
}

impl TlsReader {
    pub fn from_client(reader: ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>) -> Self {
        Self {
            inner: TlsReadInner::Client(reader),
            max_payload: adb_proto::MAX_PAYLOAD_LIMIT,
        }
    }

    pub fn from_server(reader: ReadHalf<tokio_rustls::server::TlsStream<TcpStream>>) -> Self {
        Self {
            inner: TlsReadInner::Server(reader),
            max_payload: adb_proto::MAX_PAYLOAD_LIMIT,
        }
    }

    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.min(adb_proto::MAX_PAYLOAD_LIMIT);
    }

    async fn read_exact_buf(&mut self, buf: &mut [u8]) -> Result<()> {
        match &mut self.inner {
            TlsReadInner::Client(r) => {
                r.read_exact(buf).await?;
            }
            TlsReadInner::Server(r) => {
                r.read_exact(buf).await?;
            }
        }
        Ok(())
    }

    pub async fn read_packet(&mut self) -> Result<Packet> {
        let mut raw_hdr = [0u8; HEADER_SIZE];
        self.read_exact_buf(&mut raw_hdr).await?;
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
        const INITIAL_CAP: usize = 64 * 1024;
        let mut buf = BytesMut::with_capacity(len.min(INITIAL_CAP));
        while buf.len() < len {
            let remaining = len - buf.len();
            if buf.capacity() == buf.len() {
                let grow = buf.capacity().max(INITIAL_CAP).min(remaining);
                buf.reserve(grow);
            }
            let n = match &mut self.inner {
                TlsReadInner::Client(r) => (&mut *r).take(remaining as u64).read_buf(&mut buf).await?,
                TlsReadInner::Server(r) => (&mut *r).take(remaining as u64).read_buf(&mut buf).await?,
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading ADB TLS packet payload",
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

impl TlsWriter {
    pub fn from_client(writer: WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>) -> Self {
        Self {
            inner: TlsWriteInner::Client(writer),
            coalesce_buf: Vec::with_capacity(16 * 1024 + HEADER_SIZE),
        }
    }

    pub fn from_server(writer: WriteHalf<tokio_rustls::server::TlsStream<TcpStream>>) -> Self {
        Self {
            inner: TlsWriteInner::Server(writer),
            coalesce_buf: Vec::with_capacity(16 * 1024 + HEADER_SIZE),
        }
    }

    async fn write_all_buf(&mut self, buf: &[u8]) -> Result<()> {
        match &mut self.inner {
            TlsWriteInner::Client(w) => {
                w.write_all(buf).await?;
            }
            TlsWriteInner::Server(w) => {
                w.write_all(buf).await?;
            }
        }
        Ok(())
    }

    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        let raw_hdr = packet.header.encode();
        if packet.payload.is_empty() {
            return self.write_all_buf(&raw_hdr).await;
        }
        // Coalesce 24-byte header + small/medium payload (<= 16 KiB) into a single TLS record
        // to halve AEAD framing overhead and avoid dedicated 24-byte header records.
        const COALESCE_LIMIT: usize = 16 * 1024;
        if packet.payload.len() <= COALESCE_LIMIT {
            self.coalesce_buf.clear();
            self.coalesce_buf.extend_from_slice(&raw_hdr);
            self.coalesce_buf.extend_from_slice(&packet.payload);
            let buf = std::mem::take(&mut self.coalesce_buf);
            let res = self.write_all_buf(&buf).await;
            self.coalesce_buf = buf;
            res
        } else {
            // Coalesce header + first 16 KiB - HEADER_SIZE into one full TLS record, then write rest.
            let first_len = COALESCE_LIMIT - HEADER_SIZE;
            self.coalesce_buf.clear();
            self.coalesce_buf.extend_from_slice(&raw_hdr);
            self.coalesce_buf.extend_from_slice(&packet.payload[..first_len]);
            let buf = std::mem::take(&mut self.coalesce_buf);
            let first_res = self.write_all_buf(&buf).await;
            self.coalesce_buf = buf;
            first_res?;
            self.write_all_buf(&packet.payload[first_len..]).await
        }
    }

    pub async fn flush(&mut self) -> Result<()> {
        match &mut self.inner {
            TlsWriteInner::Client(w) => w.flush().await?,
            TlsWriteInner::Server(w) => w.flush().await?,
        }
        Ok(())
    }
}

/// Upgrade a client `TcpStream` into split full-duplex `(TlsReader, TlsWriter)`.
pub async fn upgrade_tcp_to_tls(
    stream: TcpStream,
    connector: tokio_rustls::TlsConnector,
    domain: rustls::pki_types::ServerName<'static>,
) -> Result<(TlsReader, TlsWriter)> {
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

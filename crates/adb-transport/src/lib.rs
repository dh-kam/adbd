pub mod error;
pub mod tcp;
pub mod tls;
#[cfg(unix)]
pub mod unix;
#[cfg(not(target_os = "android"))]
pub mod usb;
#[cfg(unix)]
pub mod usb_ffs;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod vsock;

use adb_proto::Packet;
pub use error::{Result, TransportError};
pub use tcp::{TcpReader, TcpWriter, connect_tcp, from_tcp_stream, reunite_tcp};
pub use tls::{
    TlsReader, TlsWriter, upgrade_tcp_to_tls, upgrade_tcp_to_tls_server, upgrade_to_tls,
    upgrade_to_tls_server,
};
#[cfg(unix)]
pub use unix::{UnixReader, UnixWriter};
#[cfg(not(target_os = "android"))]
pub use usb::{
    ADB_USB_CLASS, ADB_USB_PROTOCOL, ADB_USB_SUBCLASS, UsbAdbDeviceInfo, UsbReader, UsbWriter,
    discover_adb_usb_devices, open_usb_device,
};
#[cfg(unix)]
pub use usb_ffs::{UsbFfsReader, UsbFfsWriter, from_ffs_endpoints, try_from_ffs_endpoints};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use vsock::{VsockReader, VsockStream, VsockWriter, from_vsock_stream};

/// Zero-overhead static-dispatch packet reader across USB, USB-FFS, TCP, TLS, and VSOCK transports.
pub enum PacketReader {
    #[cfg(not(target_os = "android"))]
    Usb(UsbReader),
    #[cfg(unix)]
    UsbFfs(UsbFfsReader),
    Tcp(TcpReader),
    Tls(TlsReader),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Vsock(VsockReader),
    /// Unix-domain stream socket (`localfilesystem:`).
    #[cfg(unix)]
    Unix(UnixReader),
    /// In-process packet channel (e.g. a session multiplexed over a persistent USB link).
    Channel(tokio::sync::mpsc::Receiver<Packet>),
}

impl PacketReader {
    /// Reject inbound packets larger than `max_payload` across ALL wire transports (USB,
    /// FunctionFS, TCP, TLS, VSOCK) so peers cannot exceed negotiated `max_payload`.
    pub fn set_max_payload(&mut self, max_payload: usize) {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::Usb(r) => r.set_max_payload(max_payload),
            #[cfg(unix)]
            Self::UsbFfs(r) => r.set_max_payload(max_payload),
            Self::Tcp(r) => r.set_max_payload(max_payload),
            Self::Tls(r) => r.set_max_payload(max_payload),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(r) => r.set_max_payload(max_payload),
            #[cfg(unix)]
            Self::Unix(r) => r.set_max_payload(max_payload),
            Self::Channel(_) => {}
        }
    }

    #[inline]
    pub async fn read_packet(&mut self) -> Result<Packet> {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::Usb(r) => r.read_packet().await,
            #[cfg(unix)]
            Self::UsbFfs(r) => r.read_packet().await,
            Self::Tcp(r) => r.read_packet().await,
            Self::Tls(r) => r.read_packet().await,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(r) => r.read_packet().await,
            #[cfg(unix)]
            Self::Unix(r) => r.read_packet().await,
            Self::Channel(rx) => rx.recv().await.ok_or(TransportError::Closed),
        }
    }
}

/// Zero-overhead static-dispatch packet writer across USB, USB-FFS, TCP, TLS, and VSOCK transports.
pub enum PacketWriter {
    #[cfg(not(target_os = "android"))]
    Usb(UsbWriter),
    #[cfg(unix)]
    UsbFfs(UsbFfsWriter),
    Tcp(TcpWriter),
    Tls(TlsWriter),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Vsock(VsockWriter),
    #[cfg(unix)]
    Unix(UnixWriter),
    /// In-process packet channel (see [`PacketReader::Channel`]).
    Channel(tokio::sync::mpsc::Sender<Packet>),
}

impl PacketWriter {
    #[inline]
    pub async fn write_packet(&mut self, packet: &Packet) -> Result<()> {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::Usb(w) => w.write_packet(packet).await,
            #[cfg(unix)]
            Self::UsbFfs(w) => w.write_packet(packet).await,
            Self::Tcp(w) => w.write_packet(packet).await,
            Self::Tls(w) => w.write_packet(packet).await,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(w) => w.write_packet(packet).await,
            #[cfg(unix)]
            Self::Unix(w) => w.write_packet(packet).await,
            Self::Channel(tx) => tx
                .send(packet.clone())
                .await
                .map_err(|_| TransportError::Closed),
        }
    }

    #[inline]
    pub async fn flush(&mut self) -> Result<()> {
        match self {
            #[cfg(not(target_os = "android"))]
            Self::Usb(w) => w.flush().await,
            #[cfg(unix)]
            Self::UsbFfs(w) => w.flush().await,
            Self::Tcp(w) => w.flush().await,
            Self::Tls(w) => w.flush().await,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(w) => w.flush().await,
            #[cfg(unix)]
            Self::Unix(w) => w.flush().await,
            Self::Channel(_) => Ok(()),
        }
    }

    /// Gracefully shut down the write half (emitting TLS `close_notify` on TLS transports).
    #[inline]
    pub async fn shutdown(&mut self) -> Result<()> {
        match self {
            Self::Tcp(w) => w.shutdown().await,
            Self::Tls(w) => w.shutdown().await,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Self::Vsock(w) => w.shutdown().await,
            #[cfg(unix)]
            Self::Unix(w) => w.shutdown().await,
            _ => Ok(()),
        }
    }
}

/// A full-duplex byte stream a packet transport runs over (see [`into_byte_stream`]).
pub trait ByteStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> ByteStream for T {}

/// Whether `(reader, writer)` is a plain socket byte stream that [`into_byte_stream`] can turn
/// back into a stream, e.g. to run TLS over it after `STLS`. AOSP does this for every socket
/// transport (`FdConnection::DoTlsHandshake`: TCP, vsock and `localfilesystem:` connections);
/// USB and in-process channels cannot be upgraded.
pub fn is_byte_stream(reader: &PacketReader, writer: &PacketWriter) -> bool {
    match (reader, writer) {
        (PacketReader::Tcp(_), PacketWriter::Tcp(_)) => true,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (PacketReader::Vsock(_), PacketWriter::Vsock(_)) => true,
        #[cfg(unix)]
        (PacketReader::Unix(_), PacketWriter::Unix(_)) => true,
        _ => false,
    }
}

/// Reunite a socket transport's `(reader, writer)` into its underlying byte stream (see
/// [`is_byte_stream`]). Must be called on a packet boundary.
pub fn into_byte_stream(reader: PacketReader, writer: PacketWriter) -> Result<Box<dyn ByteStream>> {
    let unsupported = || {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "transport is not a socket byte stream",
        ))
    };
    let io_err = |e: &dyn std::fmt::Display| {
        TransportError::Io(std::io::Error::other(format!("failed to reunite transport stream: {e}")))
    };
    match (reader, writer) {
        (PacketReader::Tcp(r), PacketWriter::Tcp(w)) => {
            Ok(Box::new(reunite_tcp(r, w).map_err(|e| io_err(&e))?))
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (PacketReader::Vsock(r), PacketWriter::Vsock(w)) => {
            Ok(Box::new(vsock::reunite_vsock(r, w).map_err(|e| io_err(&e))?))
        }
        #[cfg(unix)]
        (PacketReader::Unix(r), PacketWriter::Unix(w)) => {
            Ok(Box::new(unix::reunite_unix(r, w).map_err(|e| io_err(&e))?))
        }
        _ => Err(unsupported()),
    }
}

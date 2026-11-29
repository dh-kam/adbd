pub mod error;
pub mod tcp;
pub mod tls;
#[cfg(not(target_os = "android"))]
pub mod usb;
#[cfg(unix)]
pub mod usb_ffs;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod vsock;

use adb_proto::Packet;
pub use error::{Result, TransportError};
pub use tcp::{TcpReader, TcpWriter, connect_tcp, from_tcp_stream, reunite_tcp};
pub use tls::{TlsReader, TlsWriter, upgrade_tcp_to_tls, upgrade_tcp_to_tls_server};
#[cfg(not(target_os = "android"))]
pub use usb::{
    ADB_USB_CLASS, ADB_USB_PROTOCOL, ADB_USB_SUBCLASS, UsbAdbDeviceInfo, UsbReader, UsbWriter,
    discover_adb_usb_devices, open_usb_device,
};
#[cfg(unix)]
pub use usb_ffs::{UsbFfsReader, UsbFfsWriter, from_ffs_endpoints};

/// Zero-overhead static-dispatch packet reader across USB, USB-FFS, TCP, and TLS transports.
pub enum PacketReader {
    #[cfg(not(target_os = "android"))]
    Usb(UsbReader),
    #[cfg(unix)]
    UsbFfs(UsbFfsReader),
    Tcp(TcpReader),
    Tls(TlsReader),
    /// In-process packet channel (e.g. a session multiplexed over a persistent USB link).
    Channel(tokio::sync::mpsc::Receiver<Packet>),
}

impl PacketReader {
    /// Reject inbound packets larger than `max_payload` (AOSP closes the transport when
    /// `data_length` exceeds the payload size it advertised). Only byte-stream transports parse
    /// lengths themselves; USB/channel readers already bound by transfer size.
    pub fn set_max_payload(&mut self, max_payload: usize) {
        match self {
            Self::Tcp(r) => r.set_max_payload(max_payload),
            Self::Tls(r) => r.set_max_payload(max_payload),
            _ => {}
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
            Self::Channel(rx) => rx.recv().await.ok_or(TransportError::Closed),
        }
    }
}

/// Zero-overhead static-dispatch packet writer across USB, USB-FFS, TCP, and TLS transports.
pub enum PacketWriter {
    #[cfg(not(target_os = "android"))]
    Usb(UsbWriter),
    #[cfg(unix)]
    UsbFfs(UsbFfsWriter),
    Tcp(TcpWriter),
    Tls(TlsWriter),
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
            Self::Channel(_) => Ok(()),
        }
    }
}

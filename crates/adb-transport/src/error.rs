use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("protocol error: {0}")]
    Proto(#[from] adb_proto::ProtoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("USB error: {0}")]
    Usb(String),

    #[error("transport closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, TransportError>;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum HostError {
    #[error("protocol error: {0}")]
    Proto(#[from] adb_proto::ProtoError),

    #[error("transport error: {0}")]
    Transport(#[from] adb_transport::TransportError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    DeviceNotFound(String),

    /// AOSP `acquire_one_transport` ambiguity text (`more than one device` / `emulator` /
    /// `device/emulator`).
    #[error("{0}")]
    AmbiguousDevice(&'static str),

    #[error("device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is not set\nTry 'adb kill-server' if that seems wrong.\nOtherwise check for a confirmation dialog on your device.")]
    Unauthorized,

    #[error("device offline")]
    Offline,

    #[error("insufficient permissions for device")]
    NoPermissions,

    #[error("stream rejected or closed by remote: {0}")]
    StreamClosed(String),

    #[error("{0}")]
    Forward(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, HostError>;

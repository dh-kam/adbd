use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid ADB command: 0x{0:08x}")]
    InvalidCommand(u32),

    #[error("invalid packet magic: expected 0x{expected:08x}, got 0x{actual:08x}")]
    InvalidMagic { expected: u32, actual: u32 },

    #[error("payload too large: {len} bytes (max {max})")]
    PayloadTooLarge { len: usize, max: usize },

    #[error("checksum mismatch: expected 0x{expected:08x}, got 0x{actual:08x}")]
    ChecksumMismatch { expected: u32, actual: u32 },

    #[error("invalid protocol string: {0}")]
    InvalidProtocolString(String),

    #[error("remote ADB error: {0}")]
    RemoteFail(String),

    #[error("auth error: {0}")]
    Auth(String),

    #[error("invalid forward spec: {0}")]
    InvalidForwardSpec(String),
}

pub type Result<T> = std::result::Result<T, ProtoError>;

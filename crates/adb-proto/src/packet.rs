use bytes::{BufMut, Bytes, BytesMut};

use crate::error::{ProtoError, Result};

/// Minimum supported ADB protocol version (checksum required).
pub const A_VERSION_MIN: u32 = 0x0100_0000;
/// Protocol version that skips per-byte payload checksums (faster!).
pub const A_VERSION_SKIP_CHECKSUM: u32 = 0x0100_0001;
/// Default protocol version advertised by this host.
pub const A_VERSION: u32 = A_VERSION_SKIP_CHECKSUM;

/// Modern ADB max payload size (1 MiB).
pub const MAX_PAYLOAD: u32 = 1024 * 1024;
/// Legacy ADB v1 max payload size (4 KiB).
pub const MAX_PAYLOAD_V1: u32 = 4096;
/// Absolute upper bound we will ever allocate from an untrusted header.
pub const MAX_PAYLOAD_LIMIT: usize = 4 * 1024 * 1024;

/// Default delayed_ack window size per stream (32 MiB, matching AOSP).
pub const INITIAL_DELAYED_ACK_BYTES: u32 = 32 * 1024 * 1024;

/// STLS protocol version (1.0).
pub const A_STLS_VERSION: u32 = 0x0100_0000;

/// AUTH arg0 types.
pub const AUTH_TOKEN: u32 = 1;
pub const AUTH_SIGNATURE: u32 = 2;
pub const AUTH_RSAPUBLICKEY: u32 = 3;

/// Fixed 24-byte ADB transport packet header size.
pub const HEADER_SIZE: usize = 24;

/// ADB transport-layer commands (little-endian 4-byte ASCII tags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Command {
    Sync = 0x434e_5953, // "SYNC"
    Cnxn = 0x4e58_4e43, // "CNXN"
    Auth = 0x4854_5541, // "AUTH"
    Open = 0x4e45_504f, // "OPEN"
    Okay = 0x5941_4b4f, // "OKAY"
    Clse = 0x4553_4c43, // "CLSE"
    Wrte = 0x4554_5257, // "WRTE"
    Stls = 0x534c_5453, // "STLS"
    /// A well-framed packet (correct magic and length) whose command value is unknown. AOSP
    /// `check_header` only validates magic and length, and `handle_packet` ignores such packets,
    /// so they are surfaced instead of tearing the transport down. Never encoded by us.
    Unknown = 0,
}

impl Command {
    pub fn from_u32(v: u32) -> Result<Self> {
        match v {
            0x434e_5953 => Ok(Self::Sync),
            0x4e58_4e43 => Ok(Self::Cnxn),
            0x4854_5541 => Ok(Self::Auth),
            0x4e45_504f => Ok(Self::Open),
            0x5941_4b4f => Ok(Self::Okay),
            0x4553_4c43 => Ok(Self::Clse),
            0x4554_5257 => Ok(Self::Wrte),
            0x534c_5453 => Ok(Self::Stls),
            other => Err(ProtoError::InvalidCommand(other)),
        }
    }

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn magic(self) -> u32 {
        (self as u32) ^ 0xffff_ffff
    }
}

/// 24-byte ADB transport header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub command: Command,
    pub arg0: u32,
    pub arg1: u32,
    pub data_length: u32,
    pub data_check: u32,
    pub magic: u32,
}

impl PacketHeader {
    pub fn new(command: Command, arg0: u32, arg1: u32, data_length: u32, data_check: u32) -> Self {
        Self {
            command,
            arg0,
            arg1,
            data_length,
            data_check,
            magic: command.magic(),
        }
    }

    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.command.as_u32().to_le_bytes());
        buf[4..8].copy_from_slice(&self.arg0.to_le_bytes());
        buf[8..12].copy_from_slice(&self.arg1.to_le_bytes());
        buf[12..16].copy_from_slice(&self.data_length.to_le_bytes());
        buf[16..20].copy_from_slice(&self.data_check.to_le_bytes());
        buf[20..24].copy_from_slice(&self.magic.to_le_bytes());
        buf
    }

    pub fn encode_into(&self, dst: &mut BytesMut) {
        dst.put_u32_le(self.command.as_u32());
        dst.put_u32_le(self.arg0);
        dst.put_u32_le(self.arg1);
        dst.put_u32_le(self.data_length);
        dst.put_u32_le(self.data_check);
        dst.put_u32_le(self.magic);
    }

    pub fn decode(raw: &[u8; HEADER_SIZE]) -> Result<Self> {
        let cmd_u32 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let arg0 = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let arg1 = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let data_length = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let data_check = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let magic = u32::from_le_bytes(raw[20..24].try_into().unwrap());

        let expected_magic = cmd_u32 ^ 0xffff_ffff;
        let command = Command::from_u32(cmd_u32).unwrap_or(Command::Unknown);
        if magic != expected_magic {
            return Err(ProtoError::InvalidMagic {
                expected: expected_magic,
                actual: magic,
            });
        }
        if (data_length as usize) > MAX_PAYLOAD_LIMIT {
            return Err(ProtoError::PayloadTooLarge {
                len: data_length as usize,
                max: MAX_PAYLOAD_LIMIT,
            });
        }

        Ok(Self {
            command,
            arg0,
            arg1,
            data_length,
            data_check,
            magic,
        })
    }
}

/// Complete ADB transport packet (header + zero-copy `Bytes` payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: PacketHeader,
    pub payload: Bytes,
}

impl Packet {
    /// Construct a packet. Computes checksum only when `skip_checksum` is false.
    pub fn new(
        command: Command,
        arg0: u32,
        arg1: u32,
        payload: impl Into<Bytes>,
        skip_checksum: bool,
    ) -> Self {
        let payload = payload.into();
        let data_length = u32::try_from(payload.len())
            .expect("ADB packet payload length exceeds u32::MAX");
        let data_check = if skip_checksum {
            0
        } else {
            compute_checksum(&payload)
        };
        let header = PacketHeader::new(command, arg0, arg1, data_length, data_check);
        Self { header, payload }
    }

    pub fn cnxn(version: u32, max_payload: u32, banner: impl Into<Bytes>) -> Self {
        // Always include checksum on CNXN for compatibility with older adbd before version negotiation.
        Self::new(Command::Cnxn, version, max_payload, banner, false)
    }

    pub fn auth(auth_type: u32, data: impl Into<Bytes>, skip_checksum: bool) -> Self {
        Self::new(Command::Auth, auth_type, 0, data, skip_checksum)
    }

    pub fn open(
        local_id: u32,
        delayed_ack_bytes: u32,
        destination: &str,
        skip_checksum: bool,
    ) -> Self {
        Self::open_bytes(local_id, delayed_ack_bytes, destination.as_bytes(), skip_checksum)
    }

    /// `OPEN` with a raw (not necessarily UTF-8) service name — AOSP treats it as bytes.
    pub fn open_bytes(
        local_id: u32,
        delayed_ack_bytes: u32,
        destination: &[u8],
        skip_checksum: bool,
    ) -> Self {
        // ADB OPEN destination MUST be NUL-terminated. For `abb:` / `abb_exec:`, `\0` is also
        // the argument delimiter (`ABB_ARG_DELIMETER`), so a trailing `\0` in `destination`
        // denotes an empty final argument and still requires a framing NUL terminator.
        let is_abb = destination.starts_with(b"abb:") || destination.starts_with(b"abb_exec:");
        let mut buf = BytesMut::with_capacity(destination.len() + 1);
        buf.put_slice(destination);
        if is_abb || destination.last() != Some(&0) {
            buf.put_u8(0);
        }
        Self::new(
            Command::Open,
            local_id,
            delayed_ack_bytes,
            buf.freeze(),
            skip_checksum,
        )
    }

    pub fn okay(local_id: u32, remote_id: u32, ack_bytes: Option<u32>, skip_checksum: bool) -> Self {
        let payload = match ack_bytes {
            Some(bytes) => Bytes::copy_from_slice(&bytes.to_le_bytes()),
            None => Bytes::new(),
        };
        Self::new(Command::Okay, local_id, remote_id, payload, skip_checksum)
    }

    pub fn wrte(
        local_id: u32,
        remote_id: u32,
        payload: impl Into<Bytes>,
        skip_checksum: bool,
    ) -> Self {
        Self::new(Command::Wrte, local_id, remote_id, payload, skip_checksum)
    }

    pub fn clse(local_id: u32, remote_id: u32) -> Self {
        Self::new(Command::Clse, local_id, remote_id, Bytes::new(), true)
    }

    pub fn stls(version: u32) -> Self {
        Self::new(Command::Stls, version, 0, Bytes::new(), true)
    }

    /// Strictly validate and decode the `delayed_ack` byte count from an `OKAY` payload.
    ///
    /// Returns `Ok(None)` for empty payloads (legacy/non-delayed-ack), `Ok(Some(n))` for a valid
    /// 4-byte LE positive credit `1..=i32::MAX`, or `Err` for malformed lengths (`!= 0 && != 4`)
    /// or non-positive / `> i32::MAX` credits (matching AOSP transport rejection).
    pub fn try_okay_ack_bytes(&self) -> Result<Option<u32>> {
        if self.header.command != Command::Okay || self.payload.is_empty() {
            return Ok(None);
        }
        if self.payload.len() != 4 {
            return Err(ProtoError::InvalidProtocolString(format!(
                "invalid OKAY payload length: {} (expected 0 or 4)",
                self.payload.len()
            )));
        }
        let ack = u32::from_le_bytes(self.payload[0..4].try_into().unwrap());
        if ack == 0 || ack > i32::MAX as u32 {
            return Err(ProtoError::InvalidProtocolString(format!(
                "invalid delayed_ack byte count in OKAY: {ack}"
            )));
        }
        Ok(Some(ack))
    }

    /// Decode `delayed_ack` byte count from an `OKAY` payload (4-byte LE u32 in `1..=i32::MAX`).
    pub fn okay_ack_bytes(&self) -> Option<u32> {
        self.try_okay_ack_bytes().ok().flatten()
    }

    /// Extract raw destination bytes from an `OPEN` packet without lossy UTF-8 conversion.
    ///
    /// For `abb:` and `abb_exec:`, AOSP uses NUL (`\0`) as `ABB_ARG_DELIMETER` between arguments,
    /// so internal NUL bytes (and any trailing empty argument NULs) are preserved — only the
    /// single framing NUL terminator is stripped.
    /// For every other service, parsing stops at the first NUL byte.
    pub fn open_destination_bytes(&self) -> &[u8] {
        if self.payload.starts_with(b"abb:") || self.payload.starts_with(b"abb_exec:") {
            self.payload.strip_suffix(&[0]).unwrap_or(&self.payload)
        } else {
            self.payload
                .split(|&b| b == 0)
                .next()
                .unwrap_or(&self.payload)
        }
    }

    /// Extract destination string from an `OPEN` packet.
    pub fn open_destination(&self) -> String {
        String::from_utf8_lossy(self.open_destination_bytes()).into_owned()
    }

    pub fn verify_checksum(&self) -> Result<()> {
        let actual = compute_checksum(&self.payload);
        if actual != self.header.data_check {
            return Err(ProtoError::ChecksumMismatch {
                expected: self.header.data_check,
                actual,
            });
        }
        Ok(())
    }
}

/// Standard ADB payload checksum: wrapping sum of all bytes.
#[inline]
pub fn compute_checksum(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |acc, &b| acc.wrapping_add(b as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let pkt = Packet::open(7, INITIAL_DELAYED_ACK_BYTES, "tcp:8080", false);
        let raw = pkt.header.encode();
        let decoded = PacketHeader::decode(&raw).unwrap();
        assert_eq!(decoded, pkt.header);
        assert_eq!(pkt.open_destination(), "tcp:8080");
        assert!(pkt.payload.ends_with(b"\0"));
        pkt.verify_checksum().unwrap();
    }

    #[test]
    fn okay_delayed_ack_roundtrip() {
        let pkt = Packet::okay(1, 2, Some(65536), true);
        assert_eq!(pkt.okay_ack_bytes(), Some(65536));
        assert_eq!(pkt.header.data_check, 0);
    }

    #[test]
    fn bad_magic_rejected() {
        let mut raw = Packet::clse(1, 2).header.encode();
        raw[20] ^= 0xff;
        assert!(matches!(
            PacketHeader::decode(&raw),
            Err(ProtoError::InvalidMagic { .. })
        ));
    }

    #[test]
    fn unknown_command_with_valid_magic_is_surfaced_not_rejected() {
        let mut raw = Packet::clse(1, 2).header.encode();
        raw[0..4].copy_from_slice(&0x4141_4141u32.to_le_bytes());
        raw[20..24].copy_from_slice(&(0x4141_4141u32 ^ 0xffff_ffff).to_le_bytes());
        assert_eq!(PacketHeader::decode(&raw).unwrap().command, Command::Unknown);
        raw[20] ^= 0xff;
        assert!(matches!(PacketHeader::decode(&raw), Err(ProtoError::InvalidMagic { .. })));
    }

    #[test]
    fn abb_trailing_empty_arg_preserved_across_open_roundtrip() {
        // H-06: `abb:package\0list\0` has an explicit trailing empty argument; open_bytes must
        // append a framing NUL and open_destination_bytes must strip at most one trailing NUL.
        let dest = b"abb:package\0list\0";
        let pkt = Packet::open_bytes(1, 0, dest, true);
        assert_eq!(pkt.open_destination_bytes(), dest);

        let dest2 = b"abb_exec:cmd\0";
        let pkt2 = Packet::open_bytes(2, 0, dest2, true);
        assert_eq!(pkt2.open_destination_bytes(), dest2);
    }

    #[test]
    fn try_okay_ack_bytes_validates_bounds_and_lengths() {
        assert_eq!(Packet::okay(1, 2, None, true).try_okay_ack_bytes().unwrap(), None);
        assert_eq!(
            Packet::okay(1, 2, Some(4096), true).try_okay_ack_bytes().unwrap(),
            Some(4096)
        );

        let zero = Packet::new(
            Command::Okay,
            1,
            2,
            Bytes::copy_from_slice(&0u32.to_le_bytes()),
            true,
        );
        assert!(zero.try_okay_ack_bytes().is_err());

        let too_big = Packet::new(
            Command::Okay,
            1,
            2,
            Bytes::copy_from_slice(&((i32::MAX as u32) + 1).to_le_bytes()),
            true,
        );
        assert!(too_big.try_okay_ack_bytes().is_err());

        let bad_len = Packet::new(Command::Okay, 1, 2, Bytes::from_static(&[1, 2]), true);
        assert!(bad_len.try_okay_ack_bytes().is_err());
    }
}

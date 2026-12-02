//! Shell v2 protocol framing (5-byte header + payload).
//!
//! Every shell_v2 packet has a 5-byte header:
//! ```text
//! +-------------------+-----------------------------------+
//! | Packet ID (1 byte)| Payload Length (4 bytes, LE)       |
//! +-------------------+-----------------------------------+
//! ```

use crate::error::{ProtoError, Result};

/// Size of a shell_v2 packet header in bytes.
pub const SHELL_HEADER_SIZE: usize = 5;

/// Maximum shell_v2 packet payload size (256 KiB, matching AOSP `ShellProtocol::kBufferSize`).
pub const SHELL_MAX_PAYLOAD: u32 = 256 * 1024;

/// Packet IDs for the ADB shell_v2 protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ShellPacketId {
    /// Host → device: stdin data.
    Stdin = 0x00,
    /// Device → host: stdout data.
    Stdout = 0x01,
    /// Device → host: stderr data.
    Stderr = 0x02,
    /// Device → host: 1-byte payload containing the exit code.
    Exit = 0x03,
    /// Host → device: close stdin.
    CloseStdin = 0x04,
    /// Host → device: terminal window size change.
    WindowSizeChange = 0x05,
    /// Invalid / sentinel value.
    Invalid = 0xFF,
}

impl TryFrom<u8> for ShellPacketId {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(Self::Stdin),
            0x01 => Ok(Self::Stdout),
            0x02 => Ok(Self::Stderr),
            0x03 => Ok(Self::Exit),
            0x04 => Ok(Self::CloseStdin),
            0x05 => Ok(Self::WindowSizeChange),
            0xFF => Ok(Self::Invalid),
            other => Err(ProtoError::InvalidProtocolString(format!(
                "unknown shell_v2 packet id: 0x{other:02x}"
            ))),
        }
    }
}

/// Encode a shell_v2 header (5 bytes): `[id, len_le32[0..4]]`.
pub fn encode_shell_header(id: ShellPacketId, length: u32) -> [u8; SHELL_HEADER_SIZE] {
    let len_bytes = length.to_le_bytes();
    [id as u8, len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]
}

/// Decode a shell_v2 header from exactly 5 bytes, enforcing `SHELL_MAX_PAYLOAD`,
/// rejecting `ShellPacketId::Invalid`, and validating `Exit` (len == 1) / `CloseStdin` (len == 0).
pub fn decode_shell_header(raw: &[u8; SHELL_HEADER_SIZE]) -> Result<(ShellPacketId, u32)> {
    let id = ShellPacketId::try_from(raw[0])?;
    if id == ShellPacketId::Invalid {
        return Err(ProtoError::InvalidProtocolString(
            "invalid shell_v2 sentinel packet id (0xFF)".into(),
        ));
    }
    let length = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
    if length > SHELL_MAX_PAYLOAD {
        return Err(ProtoError::PayloadTooLarge {
            len: length as usize,
            max: SHELL_MAX_PAYLOAD as usize,
        });
    }
    match id {
        ShellPacketId::Exit if length != 1 => {
            return Err(ProtoError::InvalidProtocolString(format!(
                "invalid shell_v2 Exit packet length: {length} (expected 1)"
            )));
        }
        ShellPacketId::CloseStdin if length != 0 => {
            return Err(ProtoError::InvalidProtocolString(format!(
                "invalid shell_v2 CloseStdin packet length: {length} (expected 0)"
            )));
        }
        _ => {}
    }
    Ok((id, length))
}

/// Parsed AOSP shell service request (`shell,v2,TERM=...,pty:<cmd>`, `shell,v2,raw:<cmd>`, `shell:<cmd>`, `exec:<cmd>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellServiceSpec {
    pub is_v2: bool,
    pub use_pty: bool,
    pub is_exec: bool,
    pub term: Option<String>,
    pub command: String,
}

impl ShellServiceSpec {
    /// Parse an ADB `OPEN` destination if it targets `shell*` or `exec*` (device side).
    ///
    /// `term` is `None` for `exec:` (TERM is left alone), else the `TERM` value the child gets
    /// (`Some("")` meaning "leave TERM unset").
    pub fn parse(dest: &str) -> Option<Self> {
        let (head, cmd) = dest.split_once(':')?;

        if head == "exec" {
            return Some(Self {
                is_v2: false,
                use_pty: false,
                is_exec: true,
                term: None,
                command: cmd.to_string(),
            });
        }

        // AOSP `daemon_service_to_fd`: `ConsumePrefix("shell")`, then `ShellService` splits the
        // remaining arguments (before the first ':') on ','. Defaults: PTY when the command is
        // empty, raw otherwise; no protocol; `TERM=dumb` unless a `TERM=` argument overrides it
        // (an empty `TERM=` leaves `TERM` unset in the child).
        if let Some(opts_str) = head.strip_prefix("shell") {
            let mut is_v2 = false;
            let mut explicit_pty: Option<bool> = None;
            let mut term = String::from("dumb");

            for opt in opts_str.split(',') {
                if opt == "v2" {
                    is_v2 = true;
                } else if opt == "pty" {
                    explicit_pty = Some(true);
                } else if opt == "raw" {
                    explicit_pty = Some(false);
                } else if let Some(t) = opt.strip_prefix("TERM=") {
                    term = t.to_string();
                } else {
                    // AOSP: unknown arguments are ignored ("not an error to allow for future
                    // expansion").
                }
            }

            let use_pty = explicit_pty.unwrap_or(cmd.is_empty());
            return Some(Self {
                is_v2,
                use_pty,
                is_exec: false,
                term: Some(term),
                command: cmd.to_string(),
            });
        }

        None
    }

    /// Encode into an AOSP service string (e.g. `shell,v2,TERM=xterm-256color,pty:ls`).
    pub fn to_service_string(&self) -> String {
        if self.is_exec {
            return format!("exec:{}", self.command);
        }
        let mut parts = vec!["shell".to_string()];
        if self.is_v2 {
            parts.push("v2".to_string());
        }
        if let Some(ref t) = self.term {
            let clean: String = t.chars().filter(|&c| c != ',' && c != ':' && c != '\0').collect();
            if !clean.is_empty() {
                parts.push(format!("TERM={clean}"));
            }
        }
        if self.is_v2 || self.use_pty != self.command.is_empty() {
            parts.push(if self.use_pty { "pty" } else { "raw" }.to_string());
        }
        format!("{}:{}", parts.join(","), self.command)
    }
}

/// Format a `ShellPacketId::WindowSizeChange` payload (`ROWSxCOLS,XPIXELxYPIXEL\0`).
pub fn format_window_size(rows: u16, cols: u16, xpixel: u16, ypixel: u16) -> String {
    format!("{rows}x{cols},{xpixel}x{ypixel}\0")
}

/// Parse a `ShellPacketId::WindowSizeChange` payload (`ROWSxCOLS,XPIXELxYPIXEL`).
pub fn parse_window_size(payload: &[u8]) -> Option<(u16, u16, u16, u16)> {
    let raw = payload.split(|&b| b == 0).next().unwrap_or(payload);
    let text = std::str::from_utf8(raw).ok()?;
    let trimmed = text.trim();
    let (rc, xy) = trimmed.split_once(',')?;
    let (r_s, c_s) = rc.split_once('x')?;
    let (x_s, y_s) = xy.split_once('x')?;
    Some((
        r_s.parse().ok()?,
        c_s.parse().ok()?,
        x_s.parse().ok()?,
        y_s.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_matches_aosp_shell_service_defaults() {
        let p = |s: &str| ShellServiceSpec::parse(s).unwrap();
        let v1 = p("shell:ls");
        assert!(!v1.is_v2 && !v1.use_pty && !v1.is_exec);
        assert_eq!(v1.term.as_deref(), Some("dumb"));
        let i = p("shell:");
        assert!(i.use_pty);
        assert_eq!(i.term.as_deref(), Some("dumb"));
        let v2 = p("shell,v2,TERM=xterm-256color,pty:top");
        assert!(v2.is_v2 && v2.use_pty);
        assert_eq!(v2.term.as_deref(), Some("xterm-256color"));
        assert_eq!(p("shell,v2,TERM=,raw:id").term.as_deref(), Some(""));
        let e = p("exec:cat");
        assert!(e.is_exec && !e.use_pty);
        assert_eq!(e.term, None);
        assert!(p("shell,v2,,unknown:x").is_v2);
        assert!(ShellServiceSpec::parse("shell").is_none());
    }

    #[test]
    fn encode_decode_roundtrip() {
        for (id, length) in [
            (ShellPacketId::Stdin, 0u32),
            (ShellPacketId::Stdout, 1),
            (ShellPacketId::Stderr, 255),
            (ShellPacketId::Exit, 1),
            (ShellPacketId::CloseStdin, 0),
            (ShellPacketId::WindowSizeChange, 8),
        ] {
            let encoded = encode_shell_header(id, length);
            let (decoded_id, decoded_len) = decode_shell_header(&encoded).unwrap();
            assert_eq!(decoded_id, id);
            assert_eq!(decoded_len, length);
        }
        // Invalid sentinel, oversized payload, and bad Exit/CloseStdin lengths must be rejected.
        assert!(decode_shell_header(&encode_shell_header(ShellPacketId::Invalid, 0)).is_err());
        assert!(
            decode_shell_header(&encode_shell_header(
                ShellPacketId::Stdout,
                SHELL_MAX_PAYLOAD + 1
            ))
            .is_err()
        );
        assert!(decode_shell_header(&encode_shell_header(ShellPacketId::Exit, 0)).is_err());
        assert!(decode_shell_header(&encode_shell_header(ShellPacketId::CloseStdin, 1)).is_err());
    }

    #[test]
    fn encode_format() {
        let hdr = encode_shell_header(ShellPacketId::Stdout, 0x01020304);
        assert_eq!(hdr[0], 0x01); // Stdout id
        // Length is little-endian
        assert_eq!(hdr[1], 0x04);
        assert_eq!(hdr[2], 0x03);
        assert_eq!(hdr[3], 0x02);
        assert_eq!(hdr[4], 0x01);
    }

    #[test]
    fn decode_invalid_id() {
        let raw = [0x06, 0x00, 0x00, 0x00, 0x00];
        assert!(decode_shell_header(&raw).is_err());
    }

    #[test]
    fn try_from_all_valid() {
        assert_eq!(ShellPacketId::try_from(0x00).unwrap(), ShellPacketId::Stdin);
        assert_eq!(ShellPacketId::try_from(0x01).unwrap(), ShellPacketId::Stdout);
        assert_eq!(ShellPacketId::try_from(0x02).unwrap(), ShellPacketId::Stderr);
        assert_eq!(ShellPacketId::try_from(0x03).unwrap(), ShellPacketId::Exit);
        assert_eq!(ShellPacketId::try_from(0x04).unwrap(), ShellPacketId::CloseStdin);
        assert_eq!(ShellPacketId::try_from(0x05).unwrap(), ShellPacketId::WindowSizeChange);
        assert_eq!(ShellPacketId::try_from(0xFF).unwrap(), ShellPacketId::Invalid);
    }
}

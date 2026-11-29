use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtoError, Result};

/// ADB host server protocol version (41 = 0x0029, matching official adb 1.0.41).
pub const ADB_SERVER_VERSION: u32 = 41;

/// Default ADB host server port.
pub const DEFAULT_ADB_PORT: u16 = 5037;

/// Read a 4-hex-digit length-prefixed ADB smartsocket raw byte payload.
pub async fn read_protocol_bytes<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    if !len_buf.iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProtoError::InvalidProtocolString(format!(
            "bad hex len: {:?}",
            String::from_utf8_lossy(&len_buf)
        )));
    }
    let len_str = std::str::from_utf8(&len_buf).unwrap();
    let len = usize::from_str_radix(len_str, 16)
        .map_err(|_| ProtoError::InvalidProtocolString(format!("bad hex len: {len_str}")))?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Read a 4-hex-digit length-prefixed ADB smartsocket string (e.g. `000chost:version`).
pub async fn read_protocol_string<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let payload = read_protocol_bytes(reader).await?;
    String::from_utf8(payload)
        .map_err(|e| ProtoError::InvalidProtocolString(format!("non-utf8 payload: {e}")))
}

/// Write a 4-hex-digit length-prefixed ADB smartsocket raw byte payload.
pub async fn write_protocol_bytes<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> Result<()> {
    if data.len() > 0xffff {
        return Err(ProtoError::PayloadTooLarge {
            len: data.len(),
            max: 0xffff,
        });
    }
    let header = format!("{:04x}", data.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

/// Write a 4-hex-digit length-prefixed ADB smartsocket string.
pub async fn write_protocol_string<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &str,
) -> Result<()> {
    write_protocol_bytes(writer, msg.as_bytes()).await
}

/// Write `OKAY` status.
pub async fn write_okay<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<()> {
    writer.write_all(b"OKAY").await?;
    writer.flush().await?;
    Ok(())
}

/// Write `FAIL` followed by 4-hex-digit length-prefixed error message.
pub async fn write_fail<W: AsyncWrite + Unpin>(writer: &mut W, msg: &str) -> Result<()> {
    writer.write_all(b"FAIL").await?;
    write_protocol_string(writer, msg).await
}

/// Read `OKAY` or `FAIL<len><msg>` from an ADB server or reverse stream.
pub async fn read_status<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut status = [0u8; 4];
    reader.read_exact(&mut status).await?;
    match &status {
        b"OKAY" => Ok(()),
        b"FAIL" => {
            let err = read_protocol_string(reader).await?;
            Err(ProtoError::RemoteFail(err))
        }
        other => Err(ProtoError::InvalidProtocolString(format!(
            "unexpected status: {:?}",
            String::from_utf8_lossy(other)
        ))),
    }
}

/// Endpoint specification used by `adb forward` and `adb reverse`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ForwardSpec {
    Tcp(u16),
    TcpHost(u16, String),
    LocalAbstract(String),
    LocalReserved(String),
    LocalFilesystem(String),
    Vsock(u32, u32),
    Dev(String),
    DevRaw(String),
    Jdwp(u32),
    AcceptFd(u32),
    /// Opt-in non-AOSP device service (`http-proxy:` / `http-proxy:<options>`); the device
    /// refuses it unless adbd runs with `--enable-http-proxy`.
    HttpProxy(String),
}

impl ForwardSpec {
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(rest) = s.strip_prefix("tcp:") {
            if let Some((port_str, host)) = rest.split_once(':') {
                if host.is_empty()
                    || host.contains(';')
                    || host.contains('\0')
                    || host.chars().any(char::is_whitespace)
                {
                    return Err(ProtoError::InvalidForwardSpec(s.to_string()));
                }
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| ProtoError::InvalidForwardSpec(s.to_string()))?;
                Ok(Self::TcpHost(port, host.to_string()))
            } else {
                let port: u16 = rest
                    .parse()
                    .map_err(|_| ProtoError::InvalidForwardSpec(s.to_string()))?;
                Ok(Self::Tcp(port))
            }
        } else if let Some(name) = s.strip_prefix("localabstract:") {
            if name.is_empty() || name.contains('\0') {
                return Err(ProtoError::InvalidForwardSpec(s.to_string()));
            }
            Ok(Self::LocalAbstract(name.to_string()))
        } else if let Some(name) = s.strip_prefix("localreserved:") {
            if name.is_empty() || name.contains('\0') {
                return Err(ProtoError::InvalidForwardSpec(s.to_string()));
            }
            Ok(Self::LocalReserved(name.to_string()))
        } else if let Some(path) = s.strip_prefix("localfilesystem:") {
            if path.is_empty() || path.contains('\0') {
                return Err(ProtoError::InvalidForwardSpec(s.to_string()));
            }
            Ok(Self::LocalFilesystem(path.to_string()))
        } else if let Some(rest) = s.strip_prefix("vsock:") {
            let (cid_s, port_s) = rest
                .split_once(':')
                .ok_or_else(|| ProtoError::InvalidForwardSpec(s.to_string()))?;
            let cid: u32 = cid_s
                .parse()
                .map_err(|_| ProtoError::InvalidForwardSpec(s.to_string()))?;
            let port: u32 = port_s
                .parse()
                .map_err(|_| ProtoError::InvalidForwardSpec(s.to_string()))?;
            Ok(Self::Vsock(cid, port))
        } else if let Some(path) = s.strip_prefix("dev-raw:") {
            if path.is_empty() || path.contains('\0') {
                return Err(ProtoError::InvalidForwardSpec(s.to_string()));
            }
            Ok(Self::DevRaw(path.to_string()))
        } else if let Some(path) = s.strip_prefix("dev:") {
            if path.is_empty() || path.contains('\0') {
                return Err(ProtoError::InvalidForwardSpec(s.to_string()));
            }
            Ok(Self::Dev(path.to_string()))
        } else if let Some(pid_str) = s.strip_prefix("jdwp:") {
            let pid: u32 = pid_str
                .parse()
                .map_err(|_| ProtoError::InvalidForwardSpec(s.to_string()))?;
            Ok(Self::Jdwp(pid))
        } else if let Some(opts) = s.strip_prefix("http-proxy:") {
            if opts.contains('\0') || opts.contains(';') {
                return Err(ProtoError::InvalidForwardSpec(s.to_string()));
            }
            Ok(Self::HttpProxy(opts.to_string()))
        } else if let Some(fd_str) = s.strip_prefix("acceptfd:") {
            let fd: u32 = fd_str
                .parse()
                .map_err(|_| ProtoError::InvalidForwardSpec(s.to_string()))?;
            Ok(Self::AcceptFd(fd))
        } else {
            Err(ProtoError::InvalidForwardSpec(s.to_string()))
        }
    }

    pub fn to_wire_string(&self) -> String {
        match self {
            Self::Tcp(p) => format!("tcp:{p}"),
            Self::TcpHost(p, h) => format!("tcp:{p}:{h}"),
            Self::LocalAbstract(n) => format!("localabstract:{n}"),
            Self::LocalReserved(n) => format!("localreserved:{n}"),
            Self::LocalFilesystem(p) => format!("localfilesystem:{p}"),
            Self::Vsock(cid, port) => format!("vsock:{cid}:{port}"),
            Self::Dev(p) => format!("dev:{p}"),
            Self::DevRaw(p) => format!("dev-raw:{p}"),
            Self::Jdwp(pid) => format!("jdwp:{pid}"),
            Self::AcceptFd(fd) => format!("acceptfd:{fd}"),
            Self::HttpProxy(o) => format!("http-proxy:{o}"),
        }
    }
}

/// Target selector parsed from a host command prefix (`host:`, `host-serial:`, `host-usb:`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportTarget {
    Any,
    Usb,
    Local,
    Serial(String),
    TransportId(u64),
}

/// Split a host-prefixed service command like `host-serial:ABC123:forward:tcp:8080;tcp:80`
/// into `(TransportTarget, subcommand)`. Returns `None` if it is not a `host*:` service.
pub fn parse_host_prefix(service: &str) -> Option<(TransportTarget, &str)> {
    if let Some(rest) = service.strip_prefix("host:") {
        return Some((TransportTarget::Any, rest));
    }
    if let Some(rest) = service.strip_prefix("host-usb:") {
        return Some((TransportTarget::Usb, rest));
    }
    if let Some(rest) = service.strip_prefix("host-local:") {
        return Some((TransportTarget::Local, rest));
    }
    if let Some(rest) = service.strip_prefix("host-serial:") {
        // Serial may contain ':' (e.g. 127.0.0.1:5555). Match known subcommands or split from right/known prefixes.
        if let Some((serial, cmd)) = split_serial_and_subcommand(rest) {
            return Some((TransportTarget::Serial(serial.to_string()), cmd));
        }
    }
    if let Some(rest) = service.strip_prefix("host-transport-id:")
        && let Some((id_str, cmd)) = rest.split_once(':')
        && let Ok(id) = id_str.parse::<u64>()
    {
        return Some((TransportTarget::TransportId(id), cmd));
    }
    None
}

fn split_serial_and_subcommand(rest: &str) -> Option<(&str, &str)> {
    // 1. Bracketed IPv6 serial with optional port: `[::1]:5555:<cmd>` or `[::1]:<cmd>`
    if rest.starts_with('[')
        && let Some(close_bracket) = rest.find(']')
    {
        let after = &rest[close_bracket + 1..];
        if let Some(after_colon) = after.strip_prefix(':') {
            if let Some((maybe_port, cmd)) = after_colon.split_once(':')
                && !maybe_port.is_empty()
                && maybe_port.parse::<u16>().is_ok()
            {
                let serial_len = close_bracket + 1 + 1 + maybe_port.len();
                return Some((&rest[..serial_len], cmd));
            }
            return Some((&rest[..close_bracket + 1], after_colon));
        }
    }

    // 2. USB devpath serial: `usb:<devpath>:<cmd>`
    if let Some(after_usb) = rest.strip_prefix("usb:")
        && let Some((devpath, cmd)) = after_usb.split_once(':')
        && !devpath.is_empty()
    {
        let serial_len = 4 + devpath.len();
        return Some((&rest[..serial_len], cmd));
    }

    // 3. IPv4 / hostname with numeric TCP port: `127.0.0.1:5555:<cmd>`
    if let Some((first, remainder)) = rest.split_once(':') {
        if let Some((second, cmd)) = remainder.split_once(':')
            && !first.is_empty()
            && !second.is_empty()
            && second.parse::<u16>().is_ok()
        {
            let serial_len = first.len() + 1 + second.len();
            return Some((&rest[..serial_len], cmd));
        }

        // 4. Otherwise pick the earliest known subcommand boundary (if any), falling back to first `:`.
        const SUBCMDS: &[&str] = &[
            ":forward:",
            ":killforward:",
            ":killforward-all",
            ":list-forward",
            ":get-state",
            ":get-serialno",
            ":get-devpath",
            ":features",
            ":wait-for-",
            ":reconnect",
            ":attach",
            ":detach",
            ":shell:",
            ":shell,",
            ":exec:",
            ":sync:",
            ":reverse:",
            ":remount",
            ":root",
            ":unroot",
            ":reboot",
            ":sideload:",
            ":sideload-host:",
            ":abb:",
            ":abb_exec:",
            ":jdwp:",
            ":track-jdwp",
            ":track-app",
            ":logcat",
            ":tport:",
            ":transport",
            ":usb",
            ":tcpip:",
            ":disable-verity",
            ":enable-verity",
            ":backup:",
            ":restore:",
            ":framebuffer:",
            ":sink:",
            ":source:",
        ];
        if let Some(min_idx) = SUBCMDS.iter().filter_map(|pat| rest.find(pat)).min()
            && min_idx > 0
        {
            return Some((&rest[..min_idx], &rest[min_idx + 1..]));
        }
        if !first.is_empty() {
            return Some((first, remainder));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_prefix_handles_ip_port_serial() {
        let (target, cmd) =
            parse_host_prefix("host-serial:127.0.0.1:5555:forward:tcp:8080;tcp:9090").unwrap();
        assert_eq!(target, TransportTarget::Serial("127.0.0.1:5555".into()));
        assert_eq!(cmd, "forward:tcp:8080;tcp:9090");
    }

    #[test]
    fn parse_forward_specs() {
        assert_eq!(ForwardSpec::parse("tcp:8080").unwrap(), ForwardSpec::Tcp(8080));
        assert_eq!(
            ForwardSpec::parse("localabstract:my_sock").unwrap(),
            ForwardSpec::LocalAbstract("my_sock".into())
        );
        assert!(ForwardSpec::parse("tcp:notaport").is_err());
    }
}

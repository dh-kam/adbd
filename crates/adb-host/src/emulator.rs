//! Android Emulator local transport scanner (odd ports 5555..5585 -> `emulator-<port-1>`)
//! and Emulator Console client (`radb emu <command>`).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::error::{HostError, Result};
use crate::manager::DeviceManager;

/// Default minimum and maximum local emulator ADB ports (AOSP: 16 emulators,
/// `DEFAULT_ADB_LOCAL_TRANSPORT_PORT + 16 * 2 - 1`; overridable via `ADB_LOCAL_TRANSPORT_MAX_PORT`).
pub const DEFAULT_EMULATOR_MIN_PORT: u16 = 5555;
pub const DEFAULT_EMULATOR_MAX_PORT: u16 = 5585;

/// AOSP `LOCAL_PORT_RETRY_COUNT` / `LOCAL_PORT_RETRY_INTERVAL`.
const RETRY_COUNT: u32 = 60;
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// Compute the configured maximum emulator scan port from `$ADB_LOCAL_TRANSPORT_MAX_PORT`.
pub fn max_emulator_port() -> u16 {
    std::env::var("ADB_LOCAL_TRANSPORT_MAX_PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p >= DEFAULT_EMULATOR_MIN_PORT)
        .unwrap_or(DEFAULT_EMULATOR_MAX_PORT)
}

/// Map an emulator ADB port (odd port >= 5555) to its AOSP serial (`emulator-<port-1>`).
pub fn emulator_serial_for_adb_port(adb_port: u16) -> String {
    let console_port = adb_port.saturating_sub(1);
    format!("emulator-{console_port}")
}

/// Parse an emulator serial (`emulator-5554`) to its console TCP port (`5554`).
pub fn emulator_console_port(serial: &str) -> Option<u16> {
    serial.strip_prefix("emulator-")?.parse::<u16>().ok()
}

async fn probe_port(manager: &Arc<DeviceManager>, port: u16) -> bool {
    let serial = emulator_serial_for_adb_port(port);
    if manager.is_tracked_or_detached(&serial).await {
        return true;
    }
    let addr = format!("127.0.0.1:{port}");
    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(&addr)).await
    else {
        return false;
    };
    let _ = stream.set_nodelay(true);
    let (r, w) = adb_transport::from_tcp_stream(stream);
    // No outer timeout: the handshake (incl. the unauthorized grace period) bounds itself, and
    // cancelling it would orphan an approval that is still in progress.
    match manager
        .attach_transport(
            serial.clone(),
            crate::device::DeviceKind::Local,
            None,
            adb_transport::PacketReader::Tcp(r),
            adb_transport::PacketWriter::Tcp(w),
        )
        .await
    {
        Ok(_) => true,
        Err(e) => {
            debug!(%serial, %addr, "emulator attach failed: {e}");
            false
        }
    }
}

/// AOSP `client_socket_thread`: poll every local emulator port ONCE at server start, then only
/// retry emulators that were seen and went away (60 tries, 1 s apart). New emulators register
/// themselves via `host:emulator:<port>`.
pub fn spawn_emulator_scanner(manager: Arc<DeviceManager>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let max_port = max_emulator_port();
        let ports: Vec<u16> = (DEFAULT_EMULATOR_MIN_PORT..=max_port).step_by(2).collect();
        let probes: Vec<_> = ports
            .iter()
            .map(|&p| {
                let m = manager.clone();
                tokio::spawn(async move { (p, probe_port(&m, p).await) })
            })
            .collect();
        let mut seen: std::collections::HashMap<u16, u32> = std::collections::HashMap::new();
        for h in probes {
            if let Ok((p, true)) = h.await {
                seen.insert(p, 0);
            }
        }
        loop {
            tokio::time::sleep(RETRY_INTERVAL).await;
            let mut give_up = Vec::new();
            for (&port, tries) in seen.iter_mut() {
                let serial = emulator_serial_for_adb_port(port);
                if manager.is_tracked_or_detached(&serial).await {
                    *tries = 0;
                    continue;
                }
                if probe_port(&manager, port).await {
                    *tries = 0;
                } else {
                    *tries += 1;
                    if *tries >= RETRY_COUNT {
                        give_up.push(port);
                    }
                }
            }
            for p in give_up {
                seen.remove(&p);
            }
        }
    })
}

/// Execute a command on an Android Emulator's console port (`radb emu <cmd>`).
///
/// Connects to `127.0.0.1:<console_port>`, authenticates using `~/.emulator_console_auth_token`
/// if present, sends `<cmd>\n`, and collects output until `OK` / `KO:`.
pub async fn run_emulator_console_command(serial: &str, cmd: &str) -> Result<String> {
    let console_port = emulator_console_port(serial).ok_or_else(|| {
        HostError::Other(format!(
            "device '{serial}' is not an emulator (expected serial 'emulator-<port>')"
        ))
    })?;

    let stream = TcpStream::connect(("127.0.0.1", console_port))
        .await
        .map_err(|e| {
            HostError::Other(format!(
                "failed to connect to emulator console 127.0.0.1:{console_port}: {e}"
            ))
        })?;
    let _ = stream.set_nodelay(true);
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    // Drain initial console banner until `OK\r\n`
    read_until_console_ok(&mut reader, Duration::from_secs(10)).await?;

    // Authenticate with ~/.emulator_console_auth_token if present
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let token_path = std::path::PathBuf::from(home).join(".emulator_console_auth_token");
        if let Ok(token) = tokio::fs::read_to_string(&token_path).await {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                w.write_all(format!("auth {trimmed}\r\n").as_bytes())
                    .await?;
                w.flush().await?;
                read_until_console_ok(&mut reader, Duration::from_secs(10)).await?;
            }
        }
    }

    w.write_all(format!("{cmd}\r\n").as_bytes()).await?;
    w.flush().await?;

    let output = read_until_console_ok(&mut reader, Duration::from_secs(60)).await?;
    let _ = w.write_all(b"quit\r\n").await;
    Ok(output)
}

async fn read_until_console_ok<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    timeout: Duration,
) -> Result<String> {
    let mut out = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| HostError::Other("emulator console timed out".into()))??;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == "OK" {
            out.push_str(&line);
            break;
        }
        if trimmed.starts_with("KO:") {
            return Err(HostError::Other(trimmed.to_string()));
        }
        out.push_str(&line);
    }
    Ok(out)
}

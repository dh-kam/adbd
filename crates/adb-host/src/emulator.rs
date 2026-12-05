//! Android Emulator local transport scanner (odd ports 5555..5585 -> `emulator-<port-1>`)
//! and Emulator Console client (`radb emu <command>`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};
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
/// Periodic rescan interval to discover late-started AVDs that did not notify `host:emulator:`.
const DISCOVERY_RESCAN_TICKS: u32 = 5;
/// Maximum concurrent TCP probe sockets so high `ADB_LOCAL_TRANSPORT_MAX_PORT` never hits `EMFILE`.
const MAX_CONCURRENT_PROBES: usize = 32;

/// Shared registry of known / `host:emulator:<port>`-announced local emulator ADB ports.
#[derive(Default)]
pub struct EmulatorRegistry {
    ports: std::sync::Mutex<HashMap<u16, u32>>,
    notify: Notify,
}

impl EmulatorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or refresh) an emulator ADB port for immediate connection and reconnect retries.
    pub fn register_port(&self, adb_port: u16) {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(adb_port, 0);
        self.notify.notify_one();
    }

    pub fn tracked_ports(&self) -> Vec<u16> {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    fn record_online(&self, adb_port: u16) {
        let mut map = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tries) = map.get_mut(&adb_port) {
            *tries = 0;
        }
    }

    fn record_failure(&self, adb_port: u16) {
        let mut map = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tries) = map.get_mut(&adb_port) {
            *tries = tries.saturating_add(1);
            if *tries >= RETRY_COUNT {
                map.remove(&adb_port);
            }
        }
    }

    async fn notified(&self) {
        self.notify.notified().await;
    }
}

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

/// AOSP `connect_emulator_arbitrary_ports`: reach an emulator's adb port on `$ADBHOST` when set,
/// falling back to loopback if that fails. `per_attempt` bounds each connect attempt.
pub(crate) async fn connect_emulator_adb_port(
    adb_port: u16,
    per_attempt: Option<Duration>,
) -> std::io::Result<TcpStream> {
    async fn attempt(addr: (&str, u16), limit: Option<Duration>) -> std::io::Result<TcpStream> {
        match limit {
            Some(d) => tokio::time::timeout(d, TcpStream::connect(addr))
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())),
            None => TcpStream::connect(addr).await,
        }
    }
    if let Some(host) = std::env::var_os("ADBHOST") {
        let host = host.to_string_lossy();
        match attempt((host.trim_start_matches('[').trim_end_matches(']'), adb_port), per_attempt).await {
            Ok(s) => return Ok(s),
            Err(e) => debug!(%host, adb_port, "ADBHOST emulator connect failed: {e}"),
        }
    }
    attempt(("127.0.0.1", adb_port), per_attempt).await
}

pub(crate) async fn probe_port(manager: &Arc<DeviceManager>, port: u16) -> bool {
    let serial = emulator_serial_for_adb_port(port);
    if manager.is_tracked_or_detached(&serial).await {
        return true;
    }
    let Ok(stream) = connect_emulator_adb_port(port, Some(Duration::from_millis(200))).await else {
        return false;
    };
    let addr = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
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

async fn scan_ports_bounded(
    manager: &Arc<DeviceManager>,
    ports: Vec<u16>,
    sem: &Arc<Semaphore>,
) -> Vec<(u16, bool)> {
    let mut handles = Vec::with_capacity(ports.len());
    for p in ports {
        let m = manager.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return (p, false);
            };
            (p, probe_port(&m, p).await)
        }));
    }
    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}

/// Local emulator scanner + retry manager:
/// - Scans `5555..=ADB_LOCAL_TRANSPORT_MAX_PORT` (odd ports) with bounded concurrency at boot
///   and periodically thereafter so late-started AVDs are discovered automatically.
/// - Shares `DeviceManager::emulator_registry()` with `host:emulator:<port>` so dynamically
///   announced emulators retry up to 60 times (1 s apart) and reconnect cleanly after `adb root`.
pub fn spawn_emulator_scanner(manager: Arc<DeviceManager>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let max_port = max_emulator_port();
        let all_ports: Vec<u16> = (DEFAULT_EMULATOR_MIN_PORT..=max_port).step_by(2).collect();
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let registry = manager.emulator_registry().clone();

        for (p, ok) in scan_ports_bounded(&manager, all_ports.clone(), &sem).await {
            if ok {
                registry.register_port(p);
            }
        }

        let mut ticks: u32 = 0;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(RETRY_INTERVAL) => {
                    ticks = ticks.wrapping_add(1);
                }
                _ = registry.notified() => {}
            }

            manager.prune_dead().await;

            // 1. Retry any registered / previously-seen / `host:emulator:`-announced ports.
            let tracked = registry.tracked_ports();
            let mut to_retry = Vec::new();
            for port in tracked {
                let serial = emulator_serial_for_adb_port(port);
                if manager.is_tracked_or_detached(&serial).await {
                    registry.record_online(port);
                } else {
                    to_retry.push(port);
                }
            }
            if !to_retry.is_empty() {
                for (port, ok) in scan_ports_bounded(&manager, to_retry, &sem).await {
                    if ok {
                        registry.record_online(port);
                    } else {
                        registry.record_failure(port);
                    }
                }
            }

            // 2. Periodically scan the local port range to catch late-started AVDs.
            if ticks > 0 && ticks.is_multiple_of(DISCOVERY_RESCAN_TICKS) {
                let mut candidates = Vec::new();
                for &p in &all_ports {
                    let serial = emulator_serial_for_adb_port(p);
                    if !manager.is_tracked_or_detached(&serial).await {
                        candidates.push(p);
                    }
                }
                if !candidates.is_empty() {
                    for (port, ok) in scan_ports_bounded(&manager, candidates, &sem).await {
                        if ok {
                            registry.register_port(port);
                        }
                    }
                }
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

    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(("127.0.0.1", console_port)),
    )
    .await
    .map_err(|_| {
        HostError::Other(format!(
            "timed out connecting to emulator console 127.0.0.1:{console_port}"
        ))
    })?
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
    let deadline = tokio::time::Instant::now() + timeout;
    let mut out = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = tokio::time::timeout_at(deadline, reader.read_line(&mut line))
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

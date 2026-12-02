//! AOSP adbd watchdog (`daemon/watchdog.cpp`): when `persist.adb.watchdog` (default:
//! `persist.sys.test_harness`) is true and no transport is online, reboot to the bootloader after
//! `persist.adb.watchdog.timeout_secs` (default 600) seconds.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

const WATCHDOG_PROP: &str = "persist.adb.watchdog";
const TEST_HARNESS_PROP: &str = "persist.sys.test_harness";
const TIMEOUT_PROP: &str = "persist.adb.watchdog.timeout_secs";
const DEFAULT_TIMEOUT_SECS: u64 = 600;

static ACTIVE_CONNECTIONS: AtomicI64 = AtomicI64::new(0);
static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Online-transport guard (AOSP `handle_online` / `handle_offline`).
pub struct ConnectionGuard(());

impl ConnectionGuard {
    pub fn new() -> Self {
        ACTIVE_CONNECTIONS.fetch_add(1, Ordering::SeqCst);
        ConnectionGuard(())
    }
}

impl Default for ConnectionGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn active_connections() -> i64 {
    ACTIVE_CONNECTIONS.load(Ordering::SeqCst)
}

/// `android::base::ParseUint` for the timeout (falls back to the default).
pub fn parse_timeout(v: Option<&str>) -> u64 {
    v.and_then(|s| {
        let s = s.trim_start();
        if s.starts_with('-') {
            return None;
        }
        match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => s.parse().ok(),
        }
    })
    .filter(|&t| t <= u32::MAX as u64)
    .unwrap_or(DEFAULT_TIMEOUT_SECS)
}

fn watchdog_enabled() -> bool {
    use crate::android_os::{get_android_property_sync, parse_bool_property};
    let harness = get_android_property_sync(TEST_HARNESS_PROP)
        .and_then(|v| parse_bool_property(&v))
        .unwrap_or(false);
    get_android_property_sync(WATCHDOG_PROP)
        .and_then(|v| parse_bool_property(&v))
        .unwrap_or(harness)
}

/// Pure arming decision: returns the new deadline.
pub fn next_deadline(
    enabled: bool,
    running: bool,
    current: Option<Instant>,
    now: Instant,
    timeout: u64,
) -> Option<Instant> {
    if !enabled || !running {
        return None;
    }
    // AOSP `alarm(0)` == no alarm.
    if timeout == 0 {
        return None;
    }
    current.or(Some(now + Duration::from_secs(timeout)))
}

/// Start the watchdog task (Android init only, after privileges were dropped).
pub fn initialize() {
    tokio::spawn(async {
        let mut deadline: Option<Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            let (enabled, timeout) = tokio::task::spawn_blocking(|| {
                (
                    watchdog_enabled(),
                    parse_timeout(
                        crate::android_os::get_android_property_sync(TIMEOUT_PROP).as_deref(),
                    ),
                )
            })
            .await
            .unwrap_or((false, DEFAULT_TIMEOUT_SECS));
            if ENABLED.swap(enabled, Ordering::SeqCst) != enabled {
                tracing::info!("{WATCHDOG_PROP} enabled={enabled}");
            }
            let running = active_connections() <= 0;
            let now = Instant::now();
            let next = next_deadline(enabled, running, deadline, now, timeout);
            match (deadline, next) {
                (None, Some(_)) => {
                    tracing::info!("adb watchdog armed, triggering in {timeout} seconds")
                }
                (Some(d), None) => tracing::info!(
                    "adb watchdog disarmed with {} seconds left",
                    d.saturating_duration_since(now).as_secs().max(1)
                ),
                _ => {}
            }
            deadline = next;
            if let Some(d) = deadline
                && now >= d
            {
                tracing::warn!("adbd watchdog expired; rebooting...");
                use std::os::unix::process::CommandExt;
                let err = std::process::Command::new("/system/bin/reboot")
                    .arg("bootloader")
                    .exec();
                tracing::error!("failed to exec /system/bin/reboot: {err}");
                deadline = None;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_parsing() {
        assert_eq!(parse_timeout(None), 600);
        assert_eq!(parse_timeout(Some("")), 600);
        assert_eq!(parse_timeout(Some("30")), 30);
        assert_eq!(parse_timeout(Some("-5")), 600);
        assert_eq!(parse_timeout(Some("abc")), 600);
    }

    #[test]
    fn arm_disarm_logic() {
        let now = Instant::now();
        assert_eq!(next_deadline(false, true, None, now, 10), None);
        assert_eq!(next_deadline(true, false, Some(now), now, 10), None);
        let d = next_deadline(true, true, None, now, 10).unwrap();
        assert_eq!(d, now + Duration::from_secs(10));
        // Already armed: keep the original deadline.
        assert_eq!(next_deadline(true, true, Some(now), now, 99), Some(now));
    }
}

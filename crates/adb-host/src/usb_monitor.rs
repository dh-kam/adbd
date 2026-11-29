use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use adb_transport::discover_adb_usb_devices;
use futures_lite::StreamExt;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::manager::DeviceManager;

const UNAUTHORIZED_RETRY_BACKOFF: Duration = Duration::from_secs(15);

/// Spawn a background USB monitor using `nusb::watch_devices()` + initial scan & periodic resync.
pub fn spawn_usb_monitor(manager: Arc<DeviceManager>) -> JoinHandle<()> {
    spawn_usb_monitor_filtered(manager, None)
}

/// Spawn a background USB monitor optionally restricted to a single serial or `usb:<devpath>`
/// (`adb --one-device <SERIAL|USB>`).
pub fn spawn_usb_monitor_filtered(
    manager: Arc<DeviceManager>,
    one_device: Option<String>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let last_attempt: Arc<Mutex<HashMap<String, Instant>>> =
            Arc::new(Mutex::new(HashMap::new()));

        scan_once(&manager, &last_attempt, true, one_device.as_deref()).await;

        let watcher = nusb::watch_devices();
        match watcher {
            Ok(mut events) => {
                debug!("USB hotplug watcher active");
                let mut resync = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        ev = events.next() => {
                            match ev {
                                Some(_event) => {
                                    tokio::time::sleep(Duration::from_millis(150)).await;
                                    scan_once(&manager, &last_attempt, true, one_device.as_deref()).await;
                                }
                                None => {
                                    warn!("USB hotplug stream ended; falling back to polling");
                                    break;
                                }
                            }
                        }
                        _ = resync.tick() => {
                            scan_once(&manager, &last_attempt, false, one_device.as_deref()).await;
                        }
                    }
                }
            }
            Err(e) => {
                debug!("USB hotplug watcher unavailable ({e}); using 2s polling");
            }
        }

        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            scan_once(&manager, &last_attempt, false, one_device.as_deref()).await;
        }
    })
}

fn matches_one_device(info: &adb_transport::UsbAdbDeviceInfo, filter: &str) -> bool {
    let path = info.usb_path();
    let stripped = filter.strip_prefix("usb:").unwrap_or(filter);
    info.serial == filter || path == stripped
}

async fn scan_once(
    manager: &Arc<DeviceManager>,
    last_attempt: &Arc<Mutex<HashMap<String, Instant>>>,
    force_retry: bool,
    one_device: Option<&str>,
) {
    manager.prune_dead().await;

    let mut discovered = match tokio::task::spawn_blocking(discover_adb_usb_devices).await {
        Ok(Ok(list)) => list,
        Ok(Err(e)) => {
            trace!("USB discovery error: {e}");
            return;
        }
        Err(e) => {
            warn!("USB discovery task join error: {e}");
            return;
        }
    };
    if let Some(filter) = one_device {
        discovered.retain(|info| matches_one_device(info, filter));
    }

    let mut seen_paths = HashSet::with_capacity(discovered.len());
    for info in &discovered {
        seen_paths.insert(info.usb_path());
    }
    manager.prune_missing_usb_paths(&seen_paths).await;
    last_attempt
        .lock()
        .await
        .retain(|usb_path, _| seen_paths.contains(usb_path));

    let now = Instant::now();
    for info in discovered {
        let usb_path = info.usb_path();
        if manager.is_usb_path_tracked_or_detached(&usb_path).await {
            continue;
        }

        {
            let mut attempts = last_attempt.lock().await;
            // Hotplug `force_retry` still honours a short 2s in-flight guard so rapid udev bursts
            // never spawn duplicate concurrent `open()` + handshake attempts on the same device.
            let backoff = if force_retry {
                Duration::from_secs(2)
            } else {
                UNAUTHORIZED_RETRY_BACKOFF
            };
            if let Some(prev) = attempts.get(&usb_path)
                && now.duration_since(*prev) < backoff
            {
                continue;
            }
            attempts.insert(usb_path, now);
        }

        debug!(
            serial = %info.serial,
            vid = format_args!("0x{:04x}", info.vendor_id),
            pid = format_args!("0x{:04x}", info.product_id),
            "found ADB USB device"
        );
        let mgr = manager.clone();
        tokio::spawn(async move {
            if let Err(e) = mgr.connect_usb_device(&info).await {
                debug!(serial = %info.serial, "failed to attach USB device: {e}");
            }
        });
    }
}

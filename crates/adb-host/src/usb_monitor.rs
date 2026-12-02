use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use adb_transport::discover_adb_usb_devices;
use futures_lite::StreamExt;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::manager::DeviceManager;

const UNAUTHORIZED_RETRY_BACKOFF: Duration = Duration::from_secs(15);

/// RAII guard that removes `usb_path` from `in_flight` when the USB attach task completes or aborts.
struct InFlightGuard {
    in_flight: Arc<StdMutex<HashSet<String>>>,
    usb_path: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.usb_path);
    }
}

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
    spawn_usb_monitor_notify(manager, one_device, None)
}

/// Like [`spawn_usb_monitor_filtered`], firing `initialized` once the initial bus scan finished
/// and every USB device it found has completed its handshake (AOSP
/// `adb_notify_device_scan_complete` + `update_transport_status`).
pub fn spawn_usb_monitor_notify(
    manager: Arc<DeviceManager>,
    one_device: Option<String>,
    initialized: Option<tokio::sync::oneshot::Sender<()>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let last_attempt: Arc<Mutex<HashMap<String, Instant>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let in_flight: Arc<StdMutex<HashSet<String>>> = Arc::new(StdMutex::new(HashSet::new()));

        scan_once(
            &manager,
            &last_attempt,
            &in_flight,
            true,
            one_device.as_deref(),
        )
        .await;
        if let Some(tx) = initialized {
            let in_flight = in_flight.clone();
            let mgr = manager.clone();
            tokio::spawn(async move {
                loop {
                    let busy = !in_flight.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                    if !busy && !mgr.has_usb_handshake_in_progress().await {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let _ = tx.send(());
            });
        }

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
                                    // Debounce and coalesce burst udev events into one bus scan.
                                    tokio::time::sleep(Duration::from_millis(150)).await;
                                    let mut ended = false;
                                    for _ in 0..64 {
                                        match futures_lite::future::poll_once(events.next()).await {
                                            Some(Some(_)) => continue,
                                            Some(None) => {
                                                ended = true;
                                                break;
                                            }
                                            None => break,
                                        }
                                    }
                                    scan_once(
                                        &manager,
                                        &last_attempt,
                                        &in_flight,
                                        true,
                                        one_device.as_deref(),
                                    )
                                    .await;
                                    if ended {
                                        warn!("USB hotplug stream ended; falling back to polling");
                                        break;
                                    }
                                }
                                None => {
                                    warn!("USB hotplug stream ended; falling back to polling");
                                    break;
                                }
                            }
                        }
                        _ = resync.tick() => {
                            scan_once(
                                &manager,
                                &last_attempt,
                                &in_flight,
                                false,
                                one_device.as_deref(),
                            )
                            .await;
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
            scan_once(
                &manager,
                &last_attempt,
                &in_flight,
                false,
                one_device.as_deref(),
            )
            .await;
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
    in_flight: &Arc<StdMutex<HashSet<String>>>,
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
            let mut active = in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if active.contains(&usb_path) {
                continue;
            }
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
            attempts.insert(usb_path.clone(), now);
            active.insert(usb_path.clone());
        }

        debug!(
            serial = %info.serial,
            vid = format_args!("0x{:04x}", info.vendor_id),
            pid = format_args!("0x{:04x}", info.product_id),
            "found ADB USB device"
        );
        let mgr = manager.clone();
        let guard = InFlightGuard {
            in_flight: in_flight.clone(),
            usb_path,
        };
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(e) = mgr.connect_usb_device(&info).await {
                debug!(serial = %info.serial, "failed to attach USB device: {e}");
            }
        });
    }
}

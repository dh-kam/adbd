use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use adb_proto::{AdbKeyPair, TransportTarget};
use adb_transport::{PacketReader, PacketWriter, UsbAdbDeviceInfo, connect_tcp, open_usb_device};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::device::{ConnectOutcome, DeviceKind, DeviceSession, DeviceState, HandshakeConfig};
use crate::error::{HostError, Result};
use crate::forward::{ForwardManager, ReverseRegistry, spawn_reverse_dispatcher};
use crate::mdns::MdnsDiscovery;

/// Live or pending device tracked by `DeviceManager`.
pub struct ManagedDevice {
    pub serial: String,
    pub transport_id: u64,
    pub kind: DeviceKind,
    pub state: DeviceState,
    pub usb_path: Option<String>,
    pub session: Option<DeviceSession>,
    pub reverse_registry: Arc<ReverseRegistry>,
    _reverse_task: Option<JoinHandle<()>>,
    /// Background task keeping an `Unauthorized` connection open until the user taps "Allow".
    _pending_auth_task: Option<JoinHandle<()>>,
}

impl Drop for ManagedDevice {
    fn drop(&mut self) {
        if let Some(h) = self._reverse_task.take() {
            h.abort();
        }
        if let Some(h) = self._pending_auth_task.take() {
            h.abort();
        }
        if let Some(ref s) = self.session {
            s.shutdown();
        }
    }
}

/// Snapshot metadata returned by `list_devices`.
#[derive(Debug, Clone)]
pub struct DeviceSummary {
    pub serial: String,
    pub state: DeviceState,
    pub long_info: String,
}

/// Central device & forwarding coordinator for the ADB host server.
///
/// Devices are keyed by unique `transport_id` rather than `serial`, matching AOSP's
/// `transport_list`: multiple devices sharing an identical serial (e.g. broken OEM hardware or
/// a device attached over both USB and Wi-Fi) coexist cleanly and can be targeted via `-t`, `-d`,
/// `-e`, or `-s usb:<devpath>`.
pub struct DeviceManager {
    next_transport_id: AtomicU64,
    devices: Arc<Mutex<HashMap<u64, Arc<ManagedDevice>>>>,
    forwards: Arc<ForwardManager>,
    handshake_config: HandshakeConfig,
    device_change_tx: tokio::sync::broadcast::Sender<()>,
    mdns: Arc<MdnsDiscovery>,
    /// `adb connect`-ed TCP endpoints that are reconnected automatically after they drop
    /// (AOSP `ReconnectHandler`: e.g. adbd restarting for `adb root`), until `adb disconnect`.
    reconnect_targets: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl DeviceManager {
    pub fn new(handshake_config: HandshakeConfig) -> Self {
        let (device_change_tx, _) = tokio::sync::broadcast::channel(128);
        Self {
            next_transport_id: AtomicU64::new(1),
            devices: Arc::new(Mutex::new(HashMap::new())),
            forwards: Arc::new(ForwardManager::new()),
            handshake_config,
            device_change_tx,
            mdns: Arc::new(MdnsDiscovery::new_inactive()),
            reconnect_targets: Default::default(),
        }
    }

    pub fn with_mdns(handshake_config: HandshakeConfig) -> Self {
        let (device_change_tx, _) = tokio::sync::broadcast::channel(128);
        Self {
            next_transport_id: AtomicU64::new(1),
            devices: Arc::new(Mutex::new(HashMap::new())),
            forwards: Arc::new(ForwardManager::new()),
            handshake_config,
            device_change_tx,
            mdns: Arc::new(MdnsDiscovery::start()),
            reconnect_targets: Default::default(),
        }
    }

    /// AOSP `ReconnectHandler`: re-establish dropped `adb connect` transports (1 s cadence,
    /// up to 60 attempts per outage) until the user disconnects them.
    pub fn spawn_tcp_reconnector(self: &Arc<Self>) -> JoinHandle<()> {
        let mgr = self.clone();
        tokio::spawn(async move {
            let mut failures: HashMap<String, u32> = HashMap::new();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let targets: Vec<String> = mgr
                    .reconnect_targets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .cloned()
                    .collect();
                for t in targets {
                    // Live, awaiting approval, or detached: nothing to do.
                    mgr.prune_dead().await;
                    if mgr.is_tracked_or_detached(&t).await {
                        failures.remove(&t);
                        continue;
                    }
                    match mgr.connect_tcp_device_checked(&t).await {
                        Ok(_) => {
                            failures.remove(&t);
                        }
                        Err(e) => {
                            let n = failures.entry(t.clone()).or_insert(0);
                            *n += 1;
                            debug!(target = %t, attempt = *n, "reconnect failed: {e}");
                            if *n >= 60 {
                                failures.remove(&t);
                                mgr.reconnect_targets
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&t);
                            }
                        }
                    }
                }
            }
        })
    }

    /// Enable AOSP `ADB_MDNS_AUTO_CONNECT` (default: `adb-tls-connect`) so discovered wireless
    /// debugging endpoints connect automatically.
    pub fn spawn_mdns_auto_connect(self: &Arc<Self>) -> Option<JoinHandle<()>> {
        if !self.mdns.is_available() {
            return None;
        }
        // AOSP `adb_DNSServiceShouldAutoConnect`: comma-separated service names; "1" = all,
        // "0" = none; default: only `adb-tls-connect`.
        let allowed_raw = std::env::var("ADB_MDNS_AUTO_CONNECT")
            .unwrap_or_else(|_| "adb-tls-connect".to_string());
        if allowed_raw == "0" || allowed_raw.is_empty() {
            return None;
        }
        let allowed: Vec<String> = allowed_raw.split(',').map(|s| s.trim().to_string()).collect();
        let all = allowed_raw == "1";
        let allow_tls = all || allowed.iter().any(|s| s == "adb-tls-connect");
        let allow_legacy = all || allowed.iter().any(|s| s == "adb");
        let mgr = self.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3));
            // Back off only after FAILED attempts: a device that connected and then dropped must
            // be picked up again as soon as it is (re)discovered, since mDNS transports are not
            // on the TCP reconnect list (Android 17).
            let backoff: Arc<std::sync::Mutex<HashMap<String, std::time::Instant>>> =
                Default::default();
            loop {
                interval.tick().await;
                let svcs = mgr.mdns().list_services();
                let known = crate::pairing::known_hosts();
                for svc in svcs {
                    // Never auto-connect emulators (they are discovered via the console scan).
                    if svc.instance_name.starts_with("adb-EMULATOR") {
                        continue;
                    }
                    let should_connect = match svc.service_type.as_str() {
                        // Secure connect only to devices we paired with (AOSP known hosts).
                        "_adb-tls-connect._tcp" => {
                            allow_tls && crate::mdns::is_known_host(&known, &svc.instance_name)
                        }
                        "_adb._tcp" => allow_legacy,
                        _ => false,
                    };
                    if !should_connect {
                        continue;
                    }
                    let addr_str = svc.addr.to_string();
                    if mgr.is_tracked_or_detached(&addr_str).await {
                        continue;
                    }
                    {
                        let mut b = backoff.lock().unwrap_or_else(|e| e.into_inner());
                        if b.get(&addr_str)
                            .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60))
                        {
                            continue;
                        }
                        b.insert(addr_str.clone(), std::time::Instant::now());
                    }
                    let m = mgr.clone();
                    let backoff = backoff.clone();
                    tokio::spawn(async move {
                        if m.connect_tcp_device(&addr_str).await.is_ok() {
                            backoff.lock().unwrap_or_else(|e| e.into_inner()).remove(&addr_str);
                            // Android 17 (8f522bf9 / transport_emulator.cpp): transports found via
                            // mDNS are not reconnected; mDNS rediscovery reconnects them instead.
                            m.reconnect_targets
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&addr_str);
                        }
                    });
                }
            }
        }))
    }

    pub fn mdns(&self) -> &Arc<MdnsDiscovery> {
        &self.mdns
    }

    pub fn handshake_config(&self) -> &HandshakeConfig {
        &self.handshake_config
    }

    pub fn subscribe_device_changes(&self) -> tokio::sync::broadcast::Receiver<()> {
        self.device_change_tx.subscribe()
    }

    pub fn notify_device_change(&self) {
        let _ = self.device_change_tx.send(());
    }

    pub fn with_default_config(keypair: Option<Arc<AdbKeyPair>>) -> Self {
        let cfg = HandshakeConfig {
            keypair,
            ..Default::default()
        };
        Self::new(cfg)
    }

    pub fn forwards(&self) -> &Arc<ForwardManager> {
        &self.forwards
    }

    fn alloc_transport_id(&self) -> u64 {
        self.next_transport_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Remove any prior entry representing the exact same physical endpoint (`usb_path` for USB,
    /// `serial` for Local TCP/emulator) without clobbering distinct physical devices that happen
    /// to share an OEM serial.
    fn remove_same_endpoint(
        map: &mut HashMap<u64, Arc<ManagedDevice>>,
        kind: DeviceKind,
        serial: &str,
        usb_path: Option<&str>,
    ) -> Vec<String> {
        let to_remove: Vec<u64> = map
            .iter()
            .filter(|(_, d)| match kind {
                DeviceKind::Usb => match usb_path {
                    Some(p) => d.kind == DeviceKind::Usb && d.usb_path.as_deref() == Some(p),
                    None => d.kind == DeviceKind::Usb && d.serial == serial,
                },
                DeviceKind::Local => d.kind == DeviceKind::Local && d.serial == serial,
            })
            .map(|(id, _)| *id)
            .collect();
        let mut serials = Vec::new();
        for id in to_remove {
            if let Some(d) = map.remove(&id) {
                serials.push(d.serial.clone());
            }
        }
        serials
    }

    /// Attach an already-opened `(PacketReader, PacketWriter)` pair (USB or TCP).
    pub async fn attach_transport(
        &self,
        serial: String,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        writer: PacketWriter,
    ) -> Result<Arc<ManagedDevice>> {
        let transport_id = self.alloc_transport_id();
        let res = DeviceSession::connect_or_pending(
            serial.clone(),
            transport_id,
            kind,
            usb_path.clone(),
            reader,
            writer,
            self.handshake_config.clone(),
        )
        .await;

        let reverse_registry = Arc::new(ReverseRegistry::new());
        let managed = match res {
            Ok(ConnectOutcome::Online(session, incoming_rx)) => {
                info!(
                    %serial,
                    transport_id,
                    delayed_ack = session.delayed_ack(),
                    max_payload = session.max_payload(),
                    "device online"
                );
                let rev_task = spawn_reverse_dispatcher(
                    session.clone(),
                    reverse_registry.clone(),
                    incoming_rx,
                    self.device_change_tx.clone(),
                );
                let state = DeviceState::from_banner_connection_type(
                    &session.banner().connection_type,
                );
                Arc::new(ManagedDevice {
                    serial: serial.clone(),
                    transport_id,
                    kind,
                    state,
                    usb_path: usb_path.clone(),
                    session: Some(session),
                    reverse_registry,
                    _reverse_task: Some(rev_task),
                    _pending_auth_task: None,
                })
            }
            Ok(ConnectOutcome::PendingApproval(pending)) => {
                warn!(%serial, transport_id, "device unauthorized (awaiting user approval)");
                let devices = self.devices.clone();
                let change_tx = self.device_change_tx.clone();
                let p_serial = serial.clone();
                let p_usb = usb_path.clone();
                let p_rev = reverse_registry.clone();
                let promo_task = tokio::spawn(async move {
                    match pending.wait().await {
                        Ok((session, incoming_rx)) => {
                            let mut map = devices.lock().await;
                            let still_pending = map
                                .get(&transport_id)
                                .map(|d| d.state == DeviceState::Unauthorized)
                                .unwrap_or(false);
                            if !still_pending {
                                session.shutdown();
                                return;
                            }
                            let rev_task = spawn_reverse_dispatcher(
                                session.clone(),
                                p_rev.clone(),
                                incoming_rx,
                                change_tx.clone(),
                            );
                            let state = DeviceState::from_banner_connection_type(
                                &session.banner().connection_type,
                            );
                            info!(serial = %p_serial, transport_id, "unauthorized device approved and now online");
                            map.insert(
                                transport_id,
                                Arc::new(ManagedDevice {
                                    serial: p_serial,
                                    transport_id,
                                    kind,
                                    state,
                                    usb_path: p_usb,
                                    session: Some(session),
                                    reverse_registry: p_rev,
                                    _reverse_task: Some(rev_task),
                                    _pending_auth_task: None,
                                }),
                            );
                            drop(map);
                            let _ = change_tx.send(());
                        }
                        Err(e) => {
                            debug!(serial = %p_serial, transport_id, "pending auth ended: {e}");
                            let mut map = devices.lock().await;
                            if map
                                .get(&transport_id)
                                .map(|d| d.state == DeviceState::Unauthorized)
                                .unwrap_or(false)
                            {
                                map.remove(&transport_id);
                                drop(map);
                                let _ = change_tx.send(());
                            }
                        }
                    }
                });
                Arc::new(ManagedDevice {
                    serial: serial.clone(),
                    transport_id,
                    kind,
                    state: DeviceState::Unauthorized,
                    usb_path: usb_path.clone(),
                    session: None,
                    reverse_registry,
                    _reverse_task: None,
                    _pending_auth_task: Some(promo_task),
                })
            }
            Err(HostError::Unauthorized) => {
                warn!(%serial, "device unauthorized");
                Arc::new(ManagedDevice {
                    serial: serial.clone(),
                    transport_id,
                    kind,
                    state: DeviceState::Unauthorized,
                    usb_path: usb_path.clone(),
                    session: None,
                    reverse_registry,
                    _reverse_task: None,
                    _pending_auth_task: None,
                })
            }
            Err(e) => return Err(e),
        };

        let mut map = self.devices.lock().await;
        let replaced = Self::remove_same_endpoint(&mut map, kind, &serial, usb_path.as_deref());
        drop(map);
        // AOSP removes a transport's forwards when it goes away: the replaced session is dead,
        // so its listeners must not keep the ports (before the new device is published).
        for s in &replaced {
            self.forwards.remove_all_for_serial(Some(s)).await;
        }
        self.devices.lock().await.insert(transport_id, managed.clone());
        self.notify_device_change();
        Ok(managed)
    }

    /// Canonicalize a TCP target address (handles IPv4, bare IPv6, bracketed IPv6, optional port).
    pub fn canonicalize_tcp_addr(addr: &str) -> String {
        let trimmed = addr.trim();
        if trimmed.starts_with('[') {
            if trimmed.contains("]:") {
                trimmed.to_string()
            } else {
                format!("{trimmed}:5555")
            }
        } else if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{trimmed}]:5555")
        } else if trimmed.contains(':') {
            trimmed.to_string()
        } else {
            format!("{trimmed}:5555")
        }
    }

    /// Connect to a TCP/IP `adbd` (e.g. `127.0.0.1:5555`).
    /// Returns `(device, already_connected)` without clobbering an already-live session.
    pub async fn connect_tcp_device_checked(
        &self,
        addr: &str,
    ) -> Result<(Arc<ManagedDevice>, bool)> {
        // AOSP host: `adb connect vsock:<cid>:<port>`.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some((cid, port)) = adb_transport::vsock::parse_vsock_serial(addr) {
            let serial = format!("vsock:{cid}:{port}");
            if let Some(existing) = self.devices.lock().await.values().find(|d| {
                d.serial == serial && d.session.as_ref().is_some_and(|s| s.is_alive())
            }) {
                return Ok((existing.clone(), true));
            }
            let stream = adb_transport::vsock::connect(cid, port).await?;
            let (r, w) = adb_transport::from_tcp_stream(stream);
            let dev = self
                .attach_transport(
                    serial.clone(),
                    DeviceKind::Local,
                    None,
                    PacketReader::Tcp(r),
                    PacketWriter::Tcp(w),
                )
                .await?;
            self.reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(serial);
            return Ok((dev, false));
        }
        let canonical = Self::canonicalize_tcp_addr(addr);
        {
            let map = self.devices.lock().await;
            if let Some(existing) = map.values().find(|d| {
                d.kind == DeviceKind::Local
                    && d.serial == canonical
                    && d.session.as_ref().map(|s| s.is_alive()).unwrap_or(false)
            }) {
                return Ok((existing.clone(), true));
            }
        }
        let (r, w) = connect_tcp(&canonical).await?;
        let dev = self
            .attach_transport(
                canonical.clone(),
                DeviceKind::Local,
                None,
                PacketReader::Tcp(r),
                PacketWriter::Tcp(w),
            )
            .await?;
        if !canonical.starts_with("emulator-") {
            self.reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(canonical);
        }
        Ok((dev, false))
    }

    /// Connect to a TCP/IP `adbd` (e.g. `127.0.0.1:5555`).
    pub async fn connect_tcp_device(&self, addr: &str) -> Result<Arc<ManagedDevice>> {
        let (dev, _) = self.connect_tcp_device_checked(addr).await?;
        Ok(dev)
    }

    /// Open and attach a discovered USB ADB device.
    pub async fn connect_usb_device(&self, info: &UsbAdbDeviceInfo) -> Result<Arc<ManagedDevice>> {
        let usb_path = info.usb_path();
        {
            let map = self.devices.lock().await;
            if let Some(existing) = map.values().find(|d| {
                d.kind == DeviceKind::Usb
                    && d.usb_path.as_deref() == Some(usb_path.as_str())
                    && d.session.as_ref().map(|s| s.is_alive()).unwrap_or(false)
            }) {
                return Ok(existing.clone());
            }
        }
        let (r, w) = match open_usb_device(info).await {
            Ok(pair) => pair,
            Err(e) => {
                let msg = e.to_string().to_ascii_lowercase();
                if msg.contains("permission") || msg.contains("access") || msg.contains("eacces") {
                    self.register_usb_no_permissions(info).await;
                }
                return Err(e.into());
            }
        };
        self.attach_transport(
            info.serial.clone(),
            DeviceKind::Usb,
            Some(usb_path),
            PacketReader::Usb(r),
            PacketWriter::Usb(w),
        )
        .await
    }

    async fn register_usb_no_permissions(&self, info: &UsbAdbDeviceInfo) {
        let usb_path = info.usb_path();
        let mut map = self.devices.lock().await;
        if map.values().any(|d| {
            d.kind == DeviceKind::Usb
                && d.usb_path.as_deref() == Some(usb_path.as_str())
                && d.state == DeviceState::NoPermissions
        }) {
            return;
        }
        let transport_id = self.alloc_transport_id();
        let managed = Arc::new(ManagedDevice {
            serial: info.serial.clone(),
            transport_id,
            kind: DeviceKind::Usb,
            state: DeviceState::NoPermissions,
            usb_path: Some(usb_path.clone()),
            session: None,
            reverse_registry: Arc::new(ReverseRegistry::new()),
            _reverse_task: None,
            _pending_auth_task: None,
        });
        let replaced =
            Self::remove_same_endpoint(&mut map, DeviceKind::Usb, &info.serial, Some(&usb_path));
        map.insert(transport_id, managed);
        drop(map);
        for s in &replaced {
            self.forwards.remove_all_for_serial(Some(s)).await;
        }
        self.notify_device_change();
    }

    /// Remove any tracked USB devices whose physical `usb_path` is no longer present on the bus.
    pub async fn prune_missing_usb_paths(&self, present_paths: &HashSet<String>) {
        let mut map = self.devices.lock().await;
        let gone: Vec<(u64, String)> = map
            .iter()
            .filter(|(_, d)| {
                d.kind == DeviceKind::Usb
                    && d.usb_path
                        .as_deref()
                        .map(|p| !present_paths.contains(p))
                        .unwrap_or(true)
            })
            .map(|(id, d)| (*id, d.serial.clone()))
            .collect();
        for (id, _) in &gone {
            map.remove(id);
        }
        drop(map);
        for (_, s) in &gone {
            self.forwards.remove_all_for_serial(Some(s)).await;
        }
        if !gone.is_empty() {
            self.notify_device_change();
        }
    }

    /// Remove any tracked USB devices whose serial is no longer present on the bus.
    pub async fn prune_missing_usb(&self, present_serials: &HashSet<String>) {
        let mut map = self.devices.lock().await;
        let gone: Vec<(u64, String)> = map
            .iter()
            .filter(|(_, d)| d.kind == DeviceKind::Usb && !present_serials.contains(&d.serial))
            .map(|(id, d)| (*id, d.serial.clone()))
            .collect();
        for (id, _) in &gone {
            map.remove(id);
        }
        drop(map);
        for (_, s) in &gone {
            self.forwards.remove_all_for_serial(Some(s)).await;
        }
        if !gone.is_empty() {
            self.notify_device_change();
        }
    }

    /// Disconnect a specific serial (or all TCP/IP non-emulator devices if `serial` is `None`).
    pub async fn disconnect(&self, serial: Option<&str>) -> bool {
        let mut map = self.devices.lock().await;
        let removed_entries: Vec<(u64, String)> = match serial {
            Some(s) => {
                let canon = Self::canonicalize_tcp_addr(s);
                let exact_ids: Vec<(u64, String)> = map
                    .iter()
                    .filter(|(_, d)| d.serial == s)
                    .map(|(id, d)| (*id, d.serial.clone()))
                    .collect();
                if !exact_ids.is_empty() {
                    exact_ids
                } else {
                    map.iter()
                        .filter(|(_, d)| d.serial == canon)
                        .map(|(id, d)| (*id, d.serial.clone()))
                        .collect()
                }
            }
            None => {
                // Upstream `adb disconnect` (no args) only drops `adb connect`-ed TCP transports,
                // never locally-scanned emulators.
                map.iter()
                    .filter(|(_, d)| d.kind == DeviceKind::Local && !d.serial.starts_with("emulator-"))
                    .map(|(id, d)| (*id, d.serial.clone()))
                    .collect()
            }
        };
        for (id, _) in &removed_entries {
            map.remove(id);
        }
        drop(map);
        {
            let mut rt = self.reconnect_targets.lock().unwrap_or_else(|e| e.into_inner());
            match serial {
                None => rt.clear(),
                Some(_) => {
                    for (_, s) in &removed_entries {
                        rt.remove(s);
                    }
                }
            }
        }
        for (_, s) in &removed_entries {
            self.forwards.remove_all_for_serial(Some(s)).await;
        }
        if !removed_entries.is_empty() {
            self.notify_device_change();
            true
        } else {
            false
        }
    }

    /// True if `serial` is tracked as live, awaiting interactive approval, or explicitly detached.
    pub async fn is_tracked_or_detached(&self, serial: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.serial == serial
                && (d.state == DeviceState::Detached
                    || (d.state == DeviceState::Unauthorized && d._pending_auth_task.is_some())
                    || d.session.as_ref().map(|s| s.is_alive()).unwrap_or(false))
        })
    }

    /// True if the physical USB device at `usb_path` is already live, awaiting approval, or detached.
    pub async fn is_usb_path_tracked_or_detached(&self, usb_path: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.kind == DeviceKind::Usb
                && d.usb_path.as_deref() == Some(usb_path)
                && (d.state == DeviceState::Detached
                    || (d.state == DeviceState::Unauthorized && d._pending_auth_task.is_some())
                    || d.session.as_ref().map(|s| s.is_alive()).unwrap_or(false))
        })
    }

    /// Prune any devices whose transport has closed.
    pub async fn prune_dead(&self) {
        let mut map = self.devices.lock().await;
        let dead: Vec<(u64, String)> = map
            .iter()
            .filter(|(_, d)| {
                d.session
                    .as_ref()
                    .map(|s| !s.is_alive())
                    .unwrap_or(false)
            })
            .map(|(id, d)| (*id, d.serial.clone()))
            .collect();
        for (id, s) in &dead {
            debug!(serial = %s, transport_id = *id, "pruning disconnected device");
            map.remove(id);
        }
        drop(map);
        for (_, s) in &dead {
            self.forwards.remove_all_for_serial(Some(s)).await;
        }
        if !dead.is_empty() {
            self.notify_device_change();
        }
    }

    pub async fn has_live_serial(&self, serial: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.serial == serial && d.session.as_ref().map(|s| s.is_alive()).unwrap_or(false)
        })
    }

    /// Connect to a local Android Emulator ADB port and map it to `emulator-<port-1>`.
    pub async fn connect_emulator_port(&self, adb_port: u16) -> Result<Arc<ManagedDevice>> {
        let serial = crate::emulator::emulator_serial_for_adb_port(adb_port);
        let addr = format!("127.0.0.1:{adb_port}");
        let (r, w) = connect_tcp(&addr).await?;
        self.attach_transport(
            serial,
            DeviceKind::Local,
            None,
            PacketReader::Tcp(r),
            PacketWriter::Tcp(w),
        )
        .await
    }

    /// Snapshot all tracked devices as an AOSP `adb.proto.Devices` message.
    pub async fn list_devices_proto(&self) -> adb_proto::proto::Devices {
        self.prune_dead().await;
        let map = self.devices.lock().await;
        let mut entries: Vec<adb_proto::proto::Device> = map
            .values()
            .map(|d| {
                let (product, model, device) = match &d.session {
                    Some(sess) => (
                        sess.banner().product().unwrap_or_default().to_string(),
                        sess.banner().model().unwrap_or_default().to_string(),
                        sess.banner().device().unwrap_or_default().to_string(),
                    ),
                    None => (String::new(), String::new(), String::new()),
                };
                let conn_type = match d.kind {
                    DeviceKind::Usb => adb_proto::proto::ConnectionType::Usb as i32,
                    DeviceKind::Local => adb_proto::proto::ConnectionType::Socket as i32,
                };
                adb_proto::proto::Device {
                    serial: d.serial.clone(),
                    state: d.state.to_proto() as i32,
                    bus_address: d.usb_path.clone().unwrap_or_default(),
                    product,
                    model,
                    device,
                    connection_type: conn_type,
                    negotiated_speed: 0,
                    max_speed: 0,
                    transport_id: d.transport_id as i64,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.serial.cmp(&b.serial).then(a.transport_id.cmp(&b.transport_id)));
        adb_proto::proto::Devices { device: entries }
    }

    /// Resolve a device in ANY state (including `recovery`, `sideload`, `offline`, `unauthorized`)
    /// for `host:wait-for-*` and `host:get-state`.
    pub async fn resolve_device_any_state(
        &self,
        target: &TransportTarget,
    ) -> Result<Arc<ManagedDevice>> {
        self.prune_dead().await;
        let map = self.devices.lock().await;
        let mut matched = match_target(&map, target);
        // AOSP skips devices without USB permissions when selecting a transport.
        let had_noperm = matched.iter().any(|d| d.state == DeviceState::NoPermissions);
        matched.retain(|d| d.state != DeviceState::NoPermissions);
        match matched.len() {
            0 if had_noperm => Err(HostError::NoPermissions),
            0 => Err(not_found_error(target)),
            1 => Ok(matched.into_iter().next().unwrap()),
            _ => Err(HostError::AmbiguousDevice(match target {
                TransportTarget::Local => "more than one emulator",
                TransportTarget::Any => "more than one device/emulator",
                _ => "more than one device",
            })),
        }
    }

    /// Reconnect a target device (disconnect and re-establish TCP if local; kick USB for re-probe).
    pub async fn reconnect(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        let serial = dev.serial.clone();
        let tid = dev.transport_id;
        let kind = dev.kind;
        self.devices.lock().await.remove(&tid);
        self.forwards.remove_all_for_serial(Some(&serial)).await;
        self.notify_device_change();
        if kind == DeviceKind::Local {
            if let Some(console_port) = crate::emulator::emulator_console_port(&serial) {
                let _ = self.connect_emulator_port(console_port + 1).await;
            } else {
                let _ = self.connect_tcp_device(&serial).await;
            }
        }
        Ok(format!("reconnecting {serial}"))
    }

    /// Kick/reconnect all offline or unauthorized devices.
    pub async fn reconnect_offline(&self) -> String {
        let targets: Vec<(u64, String, DeviceKind)> = {
            let map = self.devices.lock().await;
            map.values()
                .filter(|d| {
                    matches!(
                        d.state,
                        DeviceState::Offline | DeviceState::Unauthorized | DeviceState::Detached
                    )
                })
                .map(|d| (d.transport_id, d.serial.clone(), d.kind))
                .collect()
        };
        if targets.is_empty() {
            return String::new();
        }
        let mut msgs = Vec::new();
        for (tid, serial, kind) in targets {
            self.devices.lock().await.remove(&tid);
            self.forwards.remove_all_for_serial(Some(&serial)).await;
            self.notify_device_change();
            if kind == DeviceKind::Local {
                let _ = self.connect_tcp_device(&serial).await;
            }
            msgs.push(format!("reconnecting {serial}"));
        }
        msgs.join("\n")
    }

    /// Detach a device (mark state = `Detached` and drop its active session).
    pub async fn detach_device(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        let serial = dev.serial.clone();
        let tid = dev.transport_id;
        let detached = Arc::new(ManagedDevice {
            serial: serial.clone(),
            transport_id: tid,
            kind: dev.kind,
            state: DeviceState::Detached,
            usb_path: dev.usb_path.clone(),
            session: None,
            reverse_registry: Arc::new(ReverseRegistry::new()),
            _reverse_task: None,
            _pending_auth_task: None,
        });
        self.forwards.remove_all_for_serial(Some(&serial)).await;
        self.devices.lock().await.insert(tid, detached);
        self.notify_device_change();
        Ok(format!("{serial} detached"))
    }

    /// Re-attach a previously detached device.
    pub async fn attach_device(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        let serial = dev.serial.clone();
        let tid = dev.transport_id;
        let kind = dev.kind;
        if kind == DeviceKind::Local {
            if let Some(console_port) = crate::emulator::emulator_console_port(&serial) {
                self.connect_emulator_port(console_port + 1).await?;
            } else {
                self.connect_tcp_device(&serial).await?;
            }
        } else {
            self.devices.lock().await.remove(&tid);
            self.notify_device_change();
        }
        Ok(format!("{serial} attached"))
    }

    pub async fn list_devices(&self) -> Vec<DeviceSummary> {
        self.prune_dead().await;
        let map = self.devices.lock().await;
        let mut items: Vec<(u64, DeviceSummary)> = map
            .values()
            .map(|d| {
                let long_info = match &d.session {
                    Some(sess) => sess.format_long_info(),
                    None => {
                        let mut parts = Vec::new();
                        if let Some(usb) = &d.usb_path {
                            parts.push(format!("usb:{usb}"));
                        }
                        parts.push(format!("transport_id:{}", d.transport_id));
                        parts.join(" ")
                    }
                };
                (
                    d.transport_id,
                    DeviceSummary {
                        serial: d.serial.clone(),
                        state: d.state,
                        long_info,
                    },
                )
            })
            .collect();
        items.sort_by(|(id_a, a), (id_b, b)| a.serial.cmp(&b.serial).then(id_a.cmp(id_b)));
        items.into_iter().map(|(_, s)| s).collect()
    }

    /// Resolve a `TransportTarget` to a single online `ManagedDevice`.
    pub async fn resolve_device(&self, target: &TransportTarget) -> Result<Arc<ManagedDevice>> {
        let dev = self.resolve_device_any_state(target).await?;
        match dev.state {
            DeviceState::Unauthorized => Err(HostError::Unauthorized),
            DeviceState::NoPermissions => Err(HostError::NoPermissions),
            DeviceState::Offline | DeviceState::Detached => Err(HostError::Offline),
            _ if dev.session.is_none() => Err(HostError::Offline),
            _ => Ok(dev),
        }
    }
}

/// Collect devices matching `target` (supports `-s <serial>`, `-s usb:<devpath>`, `-t`, `-d`, `-e`).
fn match_target(
    map: &HashMap<u64, Arc<ManagedDevice>>,
    target: &TransportTarget,
) -> Vec<Arc<ManagedDevice>> {
    match target {
        TransportTarget::Serial(serial) => {
            let exact: Vec<Arc<ManagedDevice>> = map
                .values()
                .filter(|d| d.serial == *serial)
                .cloned()
                .collect();
            if !exact.is_empty() {
                return exact;
            }
            // `adb -s usb:1-2` matches the device's USB devpath.
            if let Some(path) = serial.strip_prefix("usb:") {
                return map
                    .values()
                    .filter(|d| d.usb_path.as_deref() == Some(path))
                    .cloned()
                    .collect();
            }
            // `adb -s 192.168.1.5` matches the default-port TCP transport.
            let canon = DeviceManager::canonicalize_tcp_addr(serial);
            map.values()
                .filter(|d| d.serial == canon)
                .cloned()
                .collect()
        }
        TransportTarget::TransportId(id) => map.get(id).cloned().into_iter().collect(),
        TransportTarget::Usb => map
            .values()
            .filter(|d| d.kind == DeviceKind::Usb)
            .cloned()
            .collect(),
        TransportTarget::Local => map
            .values()
            .filter(|d| d.kind == DeviceKind::Local)
            .cloned()
            .collect(),
        TransportTarget::Any => map.values().cloned().collect(),
    }
}

/// AOSP-exact `FAIL` strings for unmatched targets (parsed by DDMLib / Android Studio / scrcpy).
fn not_found_error(target: &TransportTarget) -> HostError {
    let msg = match target {
        TransportTarget::Serial(s) => format!("device '{s}' not found"),
        TransportTarget::TransportId(id) => format!("no device with transport id '{id}'"),
        TransportTarget::Usb => "no devices found".to_string(),
        TransportTarget::Local => "no emulators found".to_string(),
        TransportTarget::Any => "no devices/emulators found".to_string(),
    };
    HostError::DeviceNotFound(msg)
}

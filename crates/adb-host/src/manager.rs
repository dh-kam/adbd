use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use adb_proto::{AdbKeyPair, TransportTarget};
use adb_transport::{PacketReader, PacketWriter, UsbAdbDeviceInfo, connect_tcp, open_usb_device};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::device::{ConnectOutcome, DeviceKind, DeviceSession, DeviceState, HandshakeConfig};
use crate::emulator::EmulatorRegistry;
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
    /// Watch-based cancellation signal for a background `PendingAuthApproval` promotion task
    /// (never self-aborts when replaced during promotion).
    pending_auth_cancel: Option<tokio::sync::watch::Sender<bool>>,
    /// True while the background `PendingAuthApproval` promotion task is still running.
    pending_auth_active: Option<Arc<AtomicBool>>,
}

impl ManagedDevice {
    pub(crate) fn is_pending_auth_active(&self) -> bool {
        self.pending_auth_active
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

impl Drop for ManagedDevice {
    fn drop(&mut self) {
        if let Some(h) = self._reverse_task.take() {
            h.abort();
        }
        if let Some(cancel) = self.pending_auth_cancel.take() {
            let _ = cancel.send(true);
        }
        if let Some(ref s) = self.session {
            s.shutdown();
        }
    }
}

struct ActiveResetGuard(Arc<AtomicBool>);

impl Drop for ActiveResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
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
    emulator_registry: Arc<EmulatorRegistry>,
    usb_enabled: AtomicBool,
    /// `adb connect`-ed TCP endpoints that are reconnected automatically after they drop
    /// (AOSP `ReconnectHandler`: e.g. adbd restarting for `adb root`), until `adb disconnect`.
    reconnect_targets: Arc<std::sync::Mutex<HashSet<String>>>,
    /// Per-endpoint connect locks preventing duplicate concurrent connects/handshakes to the
    /// same physical endpoint (TCP/VSOCK serial or USB path).
    connect_locks: std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl DeviceManager {
    pub fn new(handshake_config: HandshakeConfig) -> Self {
        Self::new_with_mdns(handshake_config, MdnsDiscovery::new_inactive())
    }

    pub fn with_mdns(handshake_config: HandshakeConfig) -> Self {
        Self::new_with_mdns(handshake_config, MdnsDiscovery::start())
    }

    fn new_with_mdns(handshake_config: HandshakeConfig, mdns: MdnsDiscovery) -> Self {
        let (device_change_tx, _) = tokio::sync::broadcast::channel(128);
        let usb_enabled = std::env::var("ADB_USB").as_deref() != Ok("0");
        Self {
            next_transport_id: AtomicU64::new(1),
            devices: Arc::new(Mutex::new(HashMap::new())),
            forwards: Arc::new(ForwardManager::new()),
            handshake_config,
            device_change_tx,
            mdns: Arc::new(mdns),
            emulator_registry: Arc::new(EmulatorRegistry::new()),
            usb_enabled: AtomicBool::new(usb_enabled),
            reconnect_targets: Arc::new(std::sync::Mutex::new(HashSet::new())),
            connect_locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn set_usb_enabled(&self, enabled: bool) {
        self.usb_enabled.store(enabled, Ordering::Release);
    }

    pub fn is_usb_enabled(&self) -> bool {
        self.usb_enabled.load(Ordering::Acquire)
    }

    pub fn emulator_registry(&self) -> &Arc<EmulatorRegistry> {
        &self.emulator_registry
    }

    fn endpoint_connect_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .connect_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Periodically prune uncontended entries so long-running servers don't accumulate keys.
        if locks.len() > 256 {
            locks.retain(|_, v| Arc::strong_count(v) > 1);
        }
        locks
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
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
                    mgr.prune_dead().await;
                    if mgr.is_tracked_or_detached(&t).await {
                        failures.remove(&t);
                        continue;
                    }
                    match mgr.connect_tcp_device_checked(&t).await {
                        Ok(_) => {
                            failures.remove(&t);
                        }
                        Err(HostError::Unauthorized) => {
                            // Device revoked authorization or is awaiting interactive approval:
                            // stop auto-reconnecting so we never spam approval dialogs for hours.
                            failures.remove(&t);
                            mgr.reconnect_targets
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&t);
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
        // AOSP `adb_DNSServiceShouldAutoConnect`: comma-separated service names; "1" or "all" = all,
        // "0" = none; default: only `adb-tls-connect`.
        let allowed_raw = std::env::var("ADB_MDNS_AUTO_CONNECT")
            .unwrap_or_else(|_| "adb-tls-connect".to_string());
        if allowed_raw == "0" || allowed_raw.is_empty() {
            return None;
        }
        let allowed: Vec<String> = allowed_raw.split(',').map(|s| s.trim().to_string()).collect();
        let all = allowed_raw == "1"
            || allowed_raw.eq_ignore_ascii_case("all")
            || allowed.iter().any(|s| s.eq_ignore_ascii_case("all"));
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
                let known = tokio::task::spawn_blocking(crate::pairing::known_hosts)
                    .await
                    .unwrap_or_default();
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
                        if m.connect_tcp_device_inner(&addr_str, false).await.is_ok() {
                            backoff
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
    /// to share an OEM serial. Returns the displaced `transport_id`s for forward cleanup.
    fn remove_same_endpoint(
        map: &mut HashMap<u64, Arc<ManagedDevice>>,
        kind: DeviceKind,
        serial: &str,
        usb_path: Option<&str>,
    ) -> Vec<u64> {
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
        for id in &to_remove {
            map.remove(id);
        }
        to_remove
    }

    /// Attach an already-opened `(PacketReader, PacketWriter)` pair (USB, TCP, or VSOCK).
    pub async fn attach_transport(
        &self,
        serial: String,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        writer: PacketWriter,
    ) -> Result<Arc<ManagedDevice>> {
        self.attach_transport_inner(serial, kind, usb_path, reader, writer, false)
            .await
    }

    async fn attach_transport_inner(
        &self,
        serial: String,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        writer: PacketWriter,
        reconnect_on_online: bool,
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
        match res {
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
                let managed = Arc::new(ManagedDevice {
                    serial: serial.clone(),
                    transport_id,
                    kind,
                    state,
                    usb_path: usb_path.clone(),
                    session: Some(session),
                    reverse_registry,
                    _reverse_task: Some(rev_task),
                    pending_auth_cancel: None,
                    pending_auth_active: None,
                });

                let replaced = {
                    let mut map = self.devices.lock().await;
                    let displaced =
                        Self::remove_same_endpoint(&mut map, kind, &serial, usb_path.as_deref());
                    map.insert(transport_id, managed.clone());
                    displaced
                };
                for old_tid in replaced {
                    self.forwards.remove_all_for_transport(old_tid).await;
                }
                self.notify_device_change();
                Ok(managed)
            }
            Ok(ConnectOutcome::PendingApproval(pending)) => {
                warn!(%serial, transport_id, "device unauthorized (awaiting user approval)");
                let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
                let active = Arc::new(AtomicBool::new(true));
                let managed = Arc::new(ManagedDevice {
                    serial: serial.clone(),
                    transport_id,
                    kind,
                    state: DeviceState::Unauthorized,
                    usb_path: usb_path.clone(),
                    session: None,
                    reverse_registry: reverse_registry.clone(),
                    _reverse_task: None,
                    pending_auth_cancel: Some(cancel_tx),
                    pending_auth_active: Some(active.clone()),
                });

                // Insert the `Unauthorized` entry atomically BEFORE spawning `promo_task` so
                // early approvals/disconnects can never race map insertion and leave zombies.
                let replaced = {
                    let mut map = self.devices.lock().await;
                    let displaced =
                        Self::remove_same_endpoint(&mut map, kind, &serial, usb_path.as_deref());
                    map.insert(transport_id, managed.clone());
                    displaced
                };
                for old_tid in replaced {
                    self.forwards.remove_all_for_transport(old_tid).await;
                }
                self.notify_device_change();

                let devices = self.devices.clone();
                let change_tx = self.device_change_tx.clone();
                let reconnect_targets = self.reconnect_targets.clone();
                let p_serial = serial.clone();
                let p_usb = usb_path.clone();
                let p_rev = reverse_registry;
                tokio::spawn(async move {
                    let _active_guard = ActiveResetGuard(active);
                    let wait_res = tokio::select! {
                        _ = cancel_rx.wait_for(|&c| c) => {
                            // Entry was disconnected or replaced; dropping `pending` aborts its reader.
                            return;
                        }
                        res = pending.wait() => res,
                    };
                    match wait_res {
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
                            info!(
                                serial = %p_serial,
                                transport_id,
                                "unauthorized device approved and now online"
                            );
                            map.insert(
                                transport_id,
                                Arc::new(ManagedDevice {
                                    serial: p_serial.clone(),
                                    transport_id,
                                    kind,
                                    state,
                                    usb_path: p_usb,
                                    session: Some(session),
                                    reverse_registry: p_rev,
                                    _reverse_task: Some(rev_task),
                                    pending_auth_cancel: None,
                                    pending_auth_active: None,
                                }),
                            );
                            drop(map);
                            if reconnect_on_online && !p_serial.starts_with("emulator-") {
                                reconnect_targets
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(p_serial);
                            }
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

                Ok(managed)
            }
            Err(HostError::Unauthorized) => {
                warn!(%serial, "device unauthorized");
                let managed = Arc::new(ManagedDevice {
                    serial: serial.clone(),
                    transport_id,
                    kind,
                    state: DeviceState::Unauthorized,
                    usb_path: usb_path.clone(),
                    session: None,
                    reverse_registry,
                    _reverse_task: None,
                    pending_auth_cancel: None,
                    pending_auth_active: None,
                });
                let replaced = {
                    let mut map = self.devices.lock().await;
                    let displaced =
                        Self::remove_same_endpoint(&mut map, kind, &serial, usb_path.as_deref());
                    map.insert(transport_id, managed.clone());
                    displaced
                };
                for old_tid in replaced {
                    self.forwards.remove_all_for_transport(old_tid).await;
                }
                self.notify_device_change();
                Ok(managed)
            }
            Err(e) => Err(e),
        }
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

    /// Connect to a TCP/IP (or VSOCK) `adbd` (e.g. `127.0.0.1:5555`, `vsock:3:5555`).
    /// Returns `(device, already_connected)` without clobbering an already-live session.
    ///
    /// On unauthorized devices, keeps the pending `Unauthorized` entry alive in `self.devices`
    /// (so `adb devices` shows `unauthorized` and tapping Allow promotes it live) while returning
    /// `Err(HostError::Unauthorized)` so `adb connect` reports `"failed to authenticate to ..."`
    /// instead of `"connected to ..."` and does not register the unapproved target for auto-reconnect.
    pub async fn connect_tcp_device_checked(
        &self,
        addr: &str,
    ) -> Result<(Arc<ManagedDevice>, bool)> {
        self.connect_tcp_device_inner(addr, true).await
    }

    async fn connect_tcp_device_inner(
        &self,
        addr: &str,
        add_reconnect: bool,
    ) -> Result<(Arc<ManagedDevice>, bool)> {
        // AOSP host: `adb connect vsock:<cid>:<port>`.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some((cid, port)) = adb_transport::vsock::parse_vsock_serial(addr) {
            let serial = format!("vsock:{cid}:{port}");
            let ep_lock = self.endpoint_connect_lock(&serial);
            let _guard = ep_lock.lock().await;

            if let Some(existing) = self.find_existing_local(&serial).await? {
                return Ok((existing, true));
            }
            let stream = adb_transport::vsock::connect(cid, port).await?;
            let (r, w) = adb_transport::from_vsock_stream(stream);
            let dev = self
                .attach_transport_inner(
                    serial.clone(),
                    DeviceKind::Local,
                    None,
                    PacketReader::Vsock(r),
                    PacketWriter::Vsock(w),
                    add_reconnect,
                )
                .await?;
            if dev.state == DeviceState::Unauthorized {
                return Err(HostError::Unauthorized);
            }
            if add_reconnect {
                self.reconnect_targets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(serial);
            }
            return Ok((dev, false));
        }

        let canonical = Self::canonicalize_tcp_addr(addr);
        let ep_lock = self.endpoint_connect_lock(&canonical);
        let _guard = ep_lock.lock().await;

        if let Some(existing) = self.find_existing_local(&canonical).await? {
            return Ok((existing, true));
        }
        let (r, w) = connect_tcp(&canonical).await?;
        let reconnect_on_online = add_reconnect && !canonical.starts_with("emulator-");
        let dev = self
            .attach_transport_inner(
                canonical.clone(),
                DeviceKind::Local,
                None,
                PacketReader::Tcp(r),
                PacketWriter::Tcp(w),
                reconnect_on_online,
            )
            .await?;
        if dev.state == DeviceState::Unauthorized {
            return Err(HostError::Unauthorized);
        }
        if reconnect_on_online {
            self.reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(canonical);
        }
        Ok((dev, false))
    }

    /// Check whether `serial` is already live (`Ok(Some(dev))`) or awaiting user approval
    /// (`Err(HostError::Unauthorized)` — reusing the pending prompt without redialing).
    async fn find_existing_local(&self, serial: &str) -> Result<Option<Arc<ManagedDevice>>> {
        let map = self.devices.lock().await;
        for d in map.values() {
            if d.kind == DeviceKind::Local && d.serial == serial {
                if d.session.as_ref().is_some_and(|s| s.is_alive()) {
                    return Ok(Some(d.clone()));
                }
                if d.state == DeviceState::Unauthorized && d.is_pending_auth_active() {
                    return Err(HostError::Unauthorized);
                }
            }
        }
        Ok(None)
    }

    /// Connect to a TCP/IP `adbd` (e.g. `127.0.0.1:5555`).
    pub async fn connect_tcp_device(&self, addr: &str) -> Result<Arc<ManagedDevice>> {
        let (dev, _) = self.connect_tcp_device_checked(addr).await?;
        Ok(dev)
    }

    /// Open and attach a discovered USB ADB device.
    pub async fn connect_usb_device(&self, info: &UsbAdbDeviceInfo) -> Result<Arc<ManagedDevice>> {
        let usb_path = info.usb_path();
        let ep_lock = self.endpoint_connect_lock(&format!("usb:{usb_path}"));
        let _guard = ep_lock.lock().await;
        {
            let map = self.devices.lock().await;
            if let Some(existing) = map.values().find(|d| {
                d.kind == DeviceKind::Usb
                    && d.usb_path.as_deref() == Some(usb_path.as_str())
                    && (d.session.as_ref().is_some_and(|s| s.is_alive())
                        || (d.state == DeviceState::Unauthorized && d.is_pending_auth_active()))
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
        let replaced = {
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
                pending_auth_cancel: None,
                pending_auth_active: None,
            });
            let displaced = Self::remove_same_endpoint(
                &mut map,
                DeviceKind::Usb,
                &info.serial,
                Some(&usb_path),
            );
            map.insert(transport_id, managed);
            displaced
        };
        for old_tid in replaced {
            self.forwards.remove_all_for_transport(old_tid).await;
        }
        self.notify_device_change();
    }

    /// Remove any tracked USB devices whose physical `usb_path` is no longer present on the bus.
    pub async fn prune_missing_usb_paths(&self, present_paths: &HashSet<String>) {
        let gone: Vec<u64> = {
            let mut map = self.devices.lock().await;
            let gone: Vec<u64> = map
                .iter()
                .filter(|(_, d)| {
                    d.kind == DeviceKind::Usb
                        && d.usb_path
                            .as_deref()
                            .map(|p| !present_paths.contains(p))
                            .unwrap_or(true)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in &gone {
                map.remove(id);
            }
            gone
        };
        for tid in &gone {
            self.forwards.remove_all_for_transport(*tid).await;
        }
        if !gone.is_empty() {
            self.notify_device_change();
        }
    }

    /// Remove any tracked USB devices whose serial is no longer present on the bus.
    pub async fn prune_missing_usb(&self, present_serials: &HashSet<String>) {
        let gone: Vec<u64> = {
            let mut map = self.devices.lock().await;
            let gone: Vec<u64> = map
                .iter()
                .filter(|(_, d)| d.kind == DeviceKind::Usb && !present_serials.contains(&d.serial))
                .map(|(id, _)| *id)
                .collect();
            for id in &gone {
                map.remove(id);
            }
            gone
        };
        for tid in &gone {
            self.forwards.remove_all_for_transport(*tid).await;
        }
        if !gone.is_empty() {
            self.notify_device_change();
        }
    }

    /// Disconnect a specific TCP/VSOCK serial (or all non-emulator TCP/VSOCK devices if `None`).
    ///
    /// Never disconnects USB devices or local emulators, and always clears matching entries
    /// from `reconnect_targets` even when the device is currently offline.
    pub async fn disconnect(&self, serial: Option<&str>) -> bool {
        let is_disconnectable = |d: &ManagedDevice| {
            d.kind == DeviceKind::Local && !d.serial.starts_with("emulator-")
        };
        let removed_entries: Vec<(u64, String)> = {
            let mut map = self.devices.lock().await;
            let list: Vec<(u64, String)> = match serial {
                Some(s) => {
                    let canon = Self::canonicalize_tcp_addr(s);
                    let exact_ids: Vec<(u64, String)> = map
                        .iter()
                        .filter(|(_, d)| is_disconnectable(d) && d.serial == s)
                        .map(|(id, d)| (*id, d.serial.clone()))
                        .collect();
                    if !exact_ids.is_empty() {
                        exact_ids
                    } else {
                        map.iter()
                            .filter(|(_, d)| is_disconnectable(d) && d.serial == canon)
                            .map(|(id, d)| (*id, d.serial.clone()))
                            .collect()
                    }
                }
                None => map
                    .iter()
                    .filter(|(_, d)| is_disconnectable(d))
                    .map(|(id, d)| (*id, d.serial.clone()))
                    .collect(),
            };
            for (id, _) in &list {
                map.remove(id);
            }
            list
        };
        let mut removed_from_reconnect = false;
        {
            let mut rt = self
                .reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match serial {
                None => {
                    removed_from_reconnect = !rt.is_empty();
                    rt.clear();
                }
                Some(s) => {
                    let canon = Self::canonicalize_tcp_addr(s);
                    removed_from_reconnect |= rt.remove(s);
                    removed_from_reconnect |= rt.remove(&canon);
                    for (_, rem_s) in &removed_entries {
                        removed_from_reconnect |= rt.remove(rem_s);
                    }
                }
            }
        }
        for (tid, _) in &removed_entries {
            self.forwards.remove_all_for_transport(*tid).await;
        }
        if !removed_entries.is_empty() {
            self.notify_device_change();
            true
        } else {
            removed_from_reconnect
        }
    }

    /// True if `serial` is tracked as live, actively awaiting interactive approval, or detached.
    pub async fn is_tracked_or_detached(&self, serial: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.serial == serial
                && (d.state == DeviceState::Detached
                    || (d.state == DeviceState::Unauthorized && d.is_pending_auth_active())
                    || d.session.as_ref().is_some_and(|s| s.is_alive()))
        })
    }

    /// True if the physical USB device at `usb_path` is already live, awaiting approval, or detached.
    pub async fn is_usb_path_tracked_or_detached(&self, usb_path: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.kind == DeviceKind::Usb
                && d.usb_path.as_deref() == Some(usb_path)
                && (d.state == DeviceState::Detached
                    || (d.state == DeviceState::Unauthorized && d.is_pending_auth_active())
                    || d.session.as_ref().is_some_and(|s| s.is_alive()))
        })
    }

    /// Prune any devices whose transport has closed or whose pending auth task finished.
    pub async fn prune_dead(&self) {
        let dead: Vec<u64> = {
            let mut map = self.devices.lock().await;
            let dead: Vec<(u64, String)> = map
                .iter()
                .filter(|(_, d)| {
                    d.session.as_ref().is_some_and(|s| !s.is_alive())
                        || (d.state == DeviceState::Unauthorized
                            && d.pending_auth_active
                                .as_ref()
                                .is_some_and(|a| !a.load(Ordering::Acquire)))
                })
                .map(|(id, d)| (*id, d.serial.clone()))
                .collect();
            for (id, s) in &dead {
                debug!(serial = %s, transport_id = *id, "pruning disconnected device");
                map.remove(id);
            }
            dead.into_iter().map(|(id, _)| id).collect()
        };
        for tid in &dead {
            self.forwards.remove_all_for_transport(*tid).await;
        }
        if !dead.is_empty() {
            self.notify_device_change();
        }
    }

    pub async fn has_live_serial(&self, serial: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.serial == serial && d.session.as_ref().is_some_and(|s| s.is_alive())
        })
    }

    /// Connect to a local Android Emulator ADB port and map it to `emulator-<port-1>`.
    pub async fn connect_emulator_port(&self, adb_port: u16) -> Result<Arc<ManagedDevice>> {
        self.emulator_registry.register_port(adb_port);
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
    /// for `host:get-state`, `host:get-serialno`, etc.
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
            _ => Err(ambiguous_error(target)),
        }
    }

    /// Resolve a device matching `target` and state constraints for `host:wait-for-*`.
    ///
    /// - When `is_disconnect` is `true`, matches devices regardless of state so callers wait until
    ///   none match (`DeviceNotFound`).
    /// - When `is_disconnect` is `false`, filters candidates to `desired_state` (or online states
    ///   when `desired_state` is `None`, matching AOSP `kCsAny`) so e.g. `wait-for-recovery` is
    ///   not blocked as ambiguous by another device in `device` state.
    pub async fn resolve_device_for_wait(
        &self,
        target: &TransportTarget,
        desired_state: Option<DeviceState>,
        is_disconnect: bool,
    ) -> Result<Arc<ManagedDevice>> {
        self.prune_dead().await;
        let map = self.devices.lock().await;
        let mut matched = match_target(&map, target);
        matched.retain(|d| d.state != DeviceState::NoPermissions);
        if !is_disconnect {
            match desired_state {
                Some(st) => matched.retain(|d| d.state == st),
                None => matched.retain(|d| d.state.is_online()),
            }
        }
        match matched.len() {
            0 => Err(not_found_error(target)),
            1 => Ok(matched.into_iter().next().unwrap()),
            _ => Err(ambiguous_error(target)),
        }
    }

    /// Reconnect a target device (disconnect and re-establish TCP if local; kick USB for re-probe).
    pub async fn reconnect(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        let serial = dev.serial.clone();
        let tid = dev.transport_id;
        let kind = dev.kind;
        self.devices.lock().await.remove(&tid);
        self.forwards.remove_all_for_transport(tid).await;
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
            self.forwards.remove_all_for_transport(tid).await;
            self.notify_device_change();
            if kind == DeviceKind::Local {
                if let Some(console_port) = crate::emulator::emulator_console_port(&serial) {
                    let _ = self.connect_emulator_port(console_port + 1).await;
                } else {
                    let _ = self.connect_tcp_device(&serial).await;
                }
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
            pending_auth_cancel: None,
            pending_auth_active: None,
        });
        self.forwards.remove_all_for_transport(tid).await;
        self.devices.lock().await.insert(tid, detached);
        self.notify_device_change();
        Ok(format!("{serial} detached"))
    }

    /// Re-attach a previously detached device (no-op if already attached & online).
    pub async fn attach_device(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        let serial = dev.serial.clone();
        if dev.state != DeviceState::Detached && dev.session.as_ref().is_some_and(|s| s.is_alive())
        {
            return Ok(format!("{serial} attached"));
        }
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

fn ambiguous_error(target: &TransportTarget) -> HostError {
    HostError::AmbiguousDevice(match target {
        TransportTarget::Local => "more than one emulator",
        TransportTarget::Any => "more than one device/emulator",
        _ => "more than one device",
    })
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

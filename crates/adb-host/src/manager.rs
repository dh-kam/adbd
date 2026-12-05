use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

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
    /// Live handshake state for an entry registered before its `CNXN` completed (AOSP lists a
    /// transport as `offline` → `authorizing` while the handshake runs).
    progress: Option<Arc<AtomicU8>>,
}

impl ManagedDevice {
    /// An entry without a session (offline / unauthorized / no permissions / detached).
    pub(crate) fn bare(
        serial: String,
        transport_id: u64,
        kind: DeviceKind,
        state: DeviceState,
        usb_path: Option<String>,
    ) -> Self {
        Self {
            serial,
            transport_id,
            kind,
            state,
            usb_path,
            session: None,
            reverse_registry: Arc::new(ReverseRegistry::new()),
            _reverse_task: None,
            pending_auth_cancel: None,
            pending_auth_active: None,
            progress: None,
        }
    }

    /// The AOSP connection state right now (handshake progress for a connecting entry).
    pub fn current_state(&self) -> DeviceState {
        match &self.progress {
            Some(p) => DeviceState::from_u8(p.load(Ordering::Acquire)),
            None => self.state,
        }
    }

    /// True while the handshake of this entry is still running.
    pub fn is_handshaking(&self) -> bool {
        self.progress.is_some()
    }

    /// Live, handshaking, awaiting interactive approval, or detached: i.e. not to be redialed.
    fn is_live_or_pending(&self) -> bool {
        self.state == DeviceState::Detached
            || self.is_handshaking()
            || (self.state == DeviceState::Unauthorized && self.is_pending_auth_active())
            || self.session.as_ref().is_some_and(|s| s.is_alive())
    }

    pub(crate) fn is_pending_auth_active(&self) -> bool {
        self.pending_auth_active
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

impl std::fmt::Debug for ManagedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedDevice")
            .field("serial", &self.serial)
            .field("transport_id", &self.transport_id)
            .field("kind", &self.kind)
            .field("state", &self.current_state())
            .field("usb_path", &self.usb_path)
            .finish()
    }
}

impl ManagedDevice {
    /// AOSP `atransport::Kick`: close the device link (session, reverse dispatcher, pending
    /// approval) now, regardless of how many `Arc`s to this entry are still held elsewhere.
    pub(crate) fn kick(&self) {
        if let Some(h) = &self._reverse_task {
            h.abort();
        }
        if let Some(cancel) = &self.pending_auth_cancel {
            let _ = cancel.send(true);
        }
        if let Some(s) = &self.session {
            s.shutdown();
        }
    }
}

impl Drop for ManagedDevice {
    fn drop(&mut self) {
        self.kick();
    }
}

/// The transport list. Every removal or replacement of an entry kicks the displaced entry, so a
/// `disconnect` / `reconnect` / `detach` / prune closes the device link even while a client
/// stream or another task still holds an `Arc<ManagedDevice>`. Mutation is only possible through
/// these methods (`Deref` is read-only).
#[derive(Default)]
struct DeviceMap(HashMap<u64, Arc<ManagedDevice>>);

impl std::ops::Deref for DeviceMap {
    type Target = HashMap<u64, Arc<ManagedDevice>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DeviceMap {
    fn insert(&mut self, tid: u64, dev: Arc<ManagedDevice>) {
        if let Some(old) = self.0.insert(tid, dev.clone())
            && !Arc::ptr_eq(&old, &dev)
        {
            old.kick();
        }
    }

    fn remove(&mut self, tid: &u64) -> Option<Arc<ManagedDevice>> {
        let old = self.0.remove(tid);
        if let Some(d) = &old {
            d.kick();
        }
        old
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
    devices: Arc<Mutex<DeviceMap>>,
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
    /// Set once [`Self::spawn_tcp_reconnector`] runs: dropped `adb connect` transports are then
    /// kept `offline` for reconnection instead of being pruned.
    reconnector_running: AtomicBool,
    /// `(negotiated, max)` USB speeds in Mbps by USB path (AOSP proto `devices`).
    usb_speeds: std::sync::Mutex<HashMap<String, (u64, u64)>>,
    /// AOSP `AttachedDevices` (`client/detach.cpp`): serials explicitly `adb attach`ed, which
    /// `$ADB_LIBUSB_START_DETACHED=1` no longer starts detached.
    attached_serials: std::sync::Mutex<HashSet<String>>,
    /// `$ADB_LIBUSB_START_DETACHED` is exactly `1`.
    start_detached: bool,
}

/// AOSP `AttachedDevices::ShouldStartDetached` for a detach-capable (USB) connection.
pub fn should_start_detached(env: Option<&str>, explicitly_attached: bool) -> bool {
    env == Some("1") && !explicitly_attached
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
            devices: Arc::new(Mutex::new(DeviceMap::default())),
            forwards: Arc::new(ForwardManager::new()),
            handshake_config,
            device_change_tx,
            mdns: Arc::new(mdns),
            emulator_registry: Arc::new(EmulatorRegistry::new()),
            usb_enabled: AtomicBool::new(usb_enabled),
            reconnect_targets: Arc::new(std::sync::Mutex::new(HashSet::new())),
            connect_locks: std::sync::Mutex::new(HashMap::new()),
            reconnector_running: AtomicBool::new(false),
            usb_speeds: std::sync::Mutex::new(HashMap::new()),
            attached_serials: std::sync::Mutex::new(HashSet::new()),
            start_detached: std::env::var("ADB_LIBUSB_START_DETACHED").as_deref() == Ok("1"),
        }
    }

    /// AOSP `attached_devices.ShouldStartDetached(connection)` for a new USB device.
    pub fn usb_should_start_detached(&self, serial: &str) -> bool {
        let attached = self.attached_serials.lock().unwrap_or_else(|e| e.into_inner()).contains(serial);
        should_start_detached(self.start_detached.then_some("1"), attached)
    }

    /// AOSP `AttachedDevices::RegisterAttach` / `RegisterDetach`.
    fn register_attached(&self, serial: &str, attached: bool) {
        let mut set = self.attached_serials.lock().unwrap_or_else(|e| e.into_inner());
        if attached {
            set.insert(serial.to_string());
        } else {
            set.remove(serial);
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

    /// AOSP `ReconnectHandler`: a dropped `adb connect` transport stays listed `offline` under
    /// the same transport id and is redialed 250 ms after the drop, then every 3 s for up to 20
    /// more attempts, until it reconnects, the user disconnects it, or it gives up (then it is
    /// removed).
    pub fn spawn_tcp_reconnector(self: &Arc<Self>) -> JoinHandle<()> {
        const FIRST_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
        const RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(3);
        const MAX_ATTEMPTS: u32 = 20;
        self.reconnector_running.store(true, Ordering::Release);
        let mgr = self.clone();
        tokio::spawn(async move {
            // transport id -> (next attempt, attempts left)
            let mut queue: HashMap<u64, (tokio::time::Instant, u32)> = HashMap::new();
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
            loop {
                tick.tick().await;
                mgr.prune_dead().await;
                let offline: Vec<(u64, String)> = {
                    let map = mgr.devices.lock().await;
                    map.values()
                        .filter(|d| mgr.is_reconnecting(d))
                        .map(|d| (d.transport_id, d.serial.clone()))
                        .collect()
                };
                queue.retain(|tid, _| offline.iter().any(|(t, _)| t == tid));
                let now = tokio::time::Instant::now();
                for (tid, serial) in offline {
                    let (when, left) = *queue
                        .entry(tid)
                        .or_insert((now + FIRST_DELAY, MAX_ATTEMPTS));
                    if when > now {
                        continue;
                    }
                    match mgr.redial_offline(tid, &serial).await {
                        Ok(()) => {
                            queue.remove(&tid);
                        }
                        Err(HostError::Unauthorized) => {
                            // The device now wants interactive approval: keep the `unauthorized`
                            // entry but stop redialing so we never spam approval dialogs.
                            queue.remove(&tid);
                            mgr.reconnect_targets
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&serial);
                        }
                        Err(e) => {
                            debug!(%serial, transport_id = tid, attempts_left = left, "reconnect failed: {e}");
                            if left == 0 {
                                queue.remove(&tid);
                                mgr.reconnect_targets
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&serial);
                                let removed = {
                                    let mut map = mgr.devices.lock().await;
                                    let gone = map.get(&tid).is_some_and(|d| {
                                        d.session.is_none() && d.state == DeviceState::Offline
                                    });
                                    if gone {
                                        map.remove(&tid);
                                    }
                                    gone
                                };
                                if removed {
                                    mgr.notify_device_change();
                                }
                            } else {
                                queue.insert(tid, (tokio::time::Instant::now() + RETRY_DELAY, left - 1));
                            }
                        }
                    }
                }
            }
        })
    }

    /// One `ReconnectHandler` attempt for the offline transport `tid` (same id on success).
    async fn redial_offline(&self, tid: u64, serial: &str) -> Result<()> {
        let ep_lock = self.endpoint_connect_lock(serial);
        let _guard = ep_lock.lock().await;
        let still_offline = {
            let map = self.devices.lock().await;
            map.get(&tid).is_some_and(|d| self.is_reconnecting(d))
        };
        if !still_offline {
            return Ok(());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (r, w) = if let Some((cid, port)) = adb_transport::vsock::parse_vsock_serial(serial) {
            let stream = adb_transport::vsock::connect(cid, port).await?;
            let (r, w) = adb_transport::from_vsock_stream(stream);
            (PacketReader::Vsock(r), PacketWriter::Vsock(w))
        } else {
            let (r, w) = connect_tcp(serial).await?;
            (PacketReader::Tcp(r), PacketWriter::Tcp(w))
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (r, w) = {
            let (r, w) = connect_tcp(serial).await?;
            (PacketReader::Tcp(r), PacketWriter::Tcp(w))
        };
        let dev = self
            .attach_transport_inner(
                serial.to_string(),
                DeviceKind::Local,
                None,
                r,
                w,
                true,
                Some(tid),
            )
            .await?;
        if dev.state == DeviceState::Unauthorized {
            return Err(HostError::Unauthorized);
        }
        Ok(())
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
                    // AOSP names mDNS transports `<instance>.<service>`.
                    let name = format!("{}.{}", svc.instance_name, svc.service_type);
                    if mgr.is_tracked_or_detached(&name).await {
                        continue;
                    }
                    {
                        let mut b = backoff.lock().unwrap_or_else(|e| e.into_inner());
                        if b.get(&name)
                            .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(60))
                        {
                            continue;
                        }
                        b.insert(name.clone(), std::time::Instant::now());
                    }
                    let m = mgr.clone();
                    let backoff = backoff.clone();
                    tokio::spawn(async move {
                        if m.connect_mdns_service(&svc).await.is_ok() {
                            backoff
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&name);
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
        map: &mut DeviceMap,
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
        self.attach_transport_inner(serial, kind, usb_path, reader, writer, false, None)
            .await
    }

    /// Insert `entry` (keyed by its transport id), displacing any other entry for the same
    /// physical endpoint and dropping the displaced transports' forwards.
    ///
    /// With `reuse_existing`, the entry replaces the transport that is still listed under the
    /// same id (a redial or USB re-attach) and is *not* installed if that transport was removed
    /// meanwhile (e.g. `adb disconnect` while the redial's TCP connect was in flight): returns
    /// false then, so a disconnected transport is never resurrected.
    async fn install_entry(&self, entry: Arc<ManagedDevice>, reuse_existing: bool) -> bool {
        let tid = entry.transport_id;
        let displaced = {
            let mut map = self.devices.lock().await;
            if reuse_existing && !map.contains_key(&tid) {
                return false;
            }
            let mut displaced = Self::remove_same_endpoint(
                &mut map,
                entry.kind,
                &entry.serial,
                entry.usb_path.as_deref(),
            );
            displaced.retain(|&id| id != tid);
            map.insert(tid, entry);
            displaced
        };
        for old_tid in displaced {
            self.forwards.remove_all_for_transport(old_tid).await;
        }
        self.notify_device_change();
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn attach_transport_inner(
        &self,
        serial: String,
        kind: DeviceKind,
        usb_path: Option<String>,
        reader: PacketReader,
        writer: PacketWriter,
        reconnect_on_online: bool,
        reuse_tid: Option<u64>,
    ) -> Result<Arc<ManagedDevice>> {
        let transport_id = reuse_tid.unwrap_or_else(|| self.alloc_transport_id());

        // AOSP registers the transport before the handshake: it is listed `offline`, then
        // `authorizing` once the device sends AUTH(TOKEN), and selecting it fails meanwhile.
        let progress = Arc::new(AtomicU8::new(DeviceState::Offline.to_u8()));
        let mut placeholder = ManagedDevice::bare(
            serial.clone(),
            transport_id,
            kind,
            DeviceState::Offline,
            usb_path.clone(),
        );
        placeholder.progress = Some(progress.clone());
        let placeholder = Arc::new(placeholder);
        if !self.install_entry(placeholder.clone(), reuse_tid.is_some()).await {
            return Err(HostError::Offline);
        }

        let res = DeviceSession::connect_or_pending_with_progress(
            serial.clone(),
            transport_id,
            kind,
            usb_path.clone(),
            reader,
            writer,
            self.handshake_config.clone(),
            Some(progress),
        )
        .await;

        // Replace our placeholder only if nobody (disconnect / detach / a newer attach of the same
        // endpoint) took it over meanwhile.
        let still_ours = |map: &DeviceMap| {
            map.get(&transport_id)
                .is_some_and(|d| Arc::ptr_eq(d, &placeholder))
        };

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
                let mut managed = ManagedDevice::bare(
                    serial.clone(),
                    transport_id,
                    kind,
                    state,
                    usb_path.clone(),
                );
                managed.session = Some(session);
                managed.reverse_registry = reverse_registry;
                managed._reverse_task = Some(rev_task);
                let managed = Arc::new(managed);
                {
                    let mut map = self.devices.lock().await;
                    if !still_ours(&map) {
                        return Err(HostError::Offline);
                    }
                    map.insert(transport_id, managed.clone());
                }
                self.notify_device_change();
                Ok(managed)
            }
            Ok(ConnectOutcome::PendingApproval(pending)) => {
                warn!(%serial, transport_id, "device unauthorized (awaiting user approval)");
                let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
                let active = Arc::new(AtomicBool::new(true));
                let mut managed = ManagedDevice::bare(
                    serial.clone(),
                    transport_id,
                    kind,
                    DeviceState::Unauthorized,
                    usb_path.clone(),
                );
                managed.reverse_registry = reverse_registry.clone();
                managed.pending_auth_cancel = Some(cancel_tx);
                managed.pending_auth_active = Some(active.clone());
                let managed = Arc::new(managed);

                // Insert the `Unauthorized` entry atomically BEFORE spawning `promo_task` so
                // early approvals/disconnects can never race map insertion and leave zombies.
                {
                    let mut map = self.devices.lock().await;
                    if !still_ours(&map) {
                        return Err(HostError::Offline);
                    }
                    map.insert(transport_id, managed.clone());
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
                            let mut online =
                                ManagedDevice::bare(p_serial.clone(), transport_id, kind, state, p_usb);
                            online.session = Some(session);
                            online.reverse_registry = p_rev;
                            online._reverse_task = Some(rev_task);
                            map.insert(transport_id, Arc::new(online));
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
                let mut managed = ManagedDevice::bare(
                    serial.clone(),
                    transport_id,
                    kind,
                    DeviceState::Unauthorized,
                    usb_path.clone(),
                );
                managed.reverse_registry = reverse_registry;
                let managed = Arc::new(managed);
                {
                    let mut map = self.devices.lock().await;
                    if !still_ours(&map) {
                        return Err(HostError::Unauthorized);
                    }
                    map.insert(transport_id, managed.clone());
                }
                self.notify_device_change();
                Ok(managed)
            }
            Err(e) => {
                {
                    let mut map = self.devices.lock().await;
                    if still_ours(&map) {
                        if reuse_tid.is_some() {
                            // A reconnect attempt failed: keep listing the transport `offline`
                            // under the same id while `ReconnectHandler` keeps retrying.
                            map.insert(
                                transport_id,
                                Arc::new(ManagedDevice::bare(
                                    serial.clone(),
                                    transport_id,
                                    kind,
                                    DeviceState::Offline,
                                    usb_path.clone(),
                                )),
                            );
                        } else {
                            map.remove(&transport_id);
                        }
                    }
                }
                self.notify_device_change();
                Err(e)
            }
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
                    None,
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
                None,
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

    /// AOSP `connect_service` (`host:connect:<address>`): the human-readable response line.
    pub async fn connect_request(&self, address: &str) -> String {
        if let Some(spec) = address.strip_prefix("emu:") {
            return self.connect_emulator_spec(spec).await;
        }
        if address.is_empty() {
            return "empty address".to_string();
        }
        #[cfg(unix)]
        if let Some(path) = address.strip_prefix("localfilesystem:") {
            return match self.connect_local_filesystem(address, path).await {
                Ok(true) => format!("already connected to {address}"),
                Ok(false) => format!("connected to {address}"),
                Err(HostError::Unauthorized) => format!("failed to authenticate to {address}"),
                Err(e) => format!("failed to connect to '{address}': {}", strip_os_error(&e)),
            };
        }
        // `adb connect <instance>.<service>`: a discovered mDNS service (AOSP `socket_spec_connect`).
        if !address.starts_with("vsock:")
            && let Some(svc) = self.mdns.connect_service_info(address)
        {
            let name = format!("{}.{}", svc.instance_name, svc.service_type);
            return match self.connect_mdns_service(&svc).await {
                Ok((_, true)) => format!("already connected to {name}"),
                Ok((_, false)) => format!("connected to {name}"),
                Err(HostError::Unauthorized) => format!("failed to authenticate to {name}"),
                Err(e) => format!("failed to connect to '{name}': {}", strip_os_error(&e)),
            };
        }
        match self.connect_tcp_device_checked(address).await {
            Ok((dev, true)) => format!("already connected to {}", dev.serial),
            Ok((dev, false)) => format!("connected to {}", dev.serial),
            Err(e) => {
                // AOSP texts: "failed to connect to '<host:port>': <strerror>" /
                // "failed to authenticate to <host:port>".
                let canonical = Self::canonicalize_tcp_addr(address);
                match &e {
                    HostError::Unauthorized => format!("failed to authenticate to {canonical}"),
                    other => format!("failed to connect to '{canonical}': {}", strip_os_error(other)),
                }
            }
        }
    }

    /// AOSP `connect_emulator(port_spec)` (`adb connect emu:<console>,<adb>`).
    async fn connect_emulator_spec(&self, spec: &str) -> String {
        let pieces: Vec<&str> = spec.split(',').collect();
        if pieces.len() != 2 {
            return format!("unable to parse '{spec}' as <console port>,<adb port>");
        }
        let parse = |s: &str| s.trim().parse::<u16>().ok().filter(|&p| p > 0);
        let (Some(console), Some(adb)) = (parse(pieces[0]), parse(pieces[1])) else {
            return format!("Invalid port numbers: {spec}");
        };
        let serial = format!("emulator-{console}");
        if self.is_tracked_or_detached(&serial).await
            || self.is_tracked_or_detached(&crate::emulator::emulator_serial_for_adb_port(adb)).await
        {
            return format!("Emulator already registered on port {adb}");
        }
        let res = async {
            let stream = crate::emulator::connect_emulator_adb_port(adb, None).await?;
            let (r, w) = adb_transport::from_tcp_stream(stream);
            self.attach_transport(serial, DeviceKind::Local, None, PacketReader::Tcp(r), PacketWriter::Tcp(w))
                .await
        }
        .await;
        match res {
            Ok(_) => format!("Connected to emulator on ports {console},{adb}"),
            Err(e) => format!(
                "Could not connect to emulator on ports {console},{adb}: {}",
                strip_os_error(&e)
            ),
        }
    }

    /// `adb connect localfilesystem:<path>` (named by the full address, never auto-reconnected).
    #[cfg(unix)]
    async fn connect_local_filesystem(&self, name: &str, path: &str) -> Result<bool> {
        let ep_lock = self.endpoint_connect_lock(name);
        let _guard = ep_lock.lock().await;
        if self.find_existing_local(name).await?.is_some() {
            return Ok(true);
        }
        let (r, w) = adb_transport::unix::connect_unix(path).await?;
        let dev = self
            .attach_transport_inner(name.to_string(), DeviceKind::Local, None, r, w, false, None)
            .await?;
        if dev.state == DeviceState::Unauthorized {
            return Err(HostError::Unauthorized);
        }
        Ok(false)
    }

    /// Connect a discovered mDNS service; the transport is named `<instance>.<service>` like
    /// AOSP and is not auto-reconnected (AOSP `ReconnectResult::Abort` for mDNS names).
    pub async fn connect_mdns_service(
        &self,
        svc: &crate::mdns::DiscoveredMdnsService,
    ) -> Result<(Arc<ManagedDevice>, bool)> {
        let name = format!("{}.{}", svc.instance_name, svc.service_type);
        let ep_lock = self.endpoint_connect_lock(&name);
        let _guard = ep_lock.lock().await;
        if let Some(existing) = self.find_existing_local(&name).await? {
            return Ok((existing, true));
        }
        let addr = match svc.v4 {
            Some(v4) => std::net::SocketAddr::new(v4.into(), svc.port),
            None => svc.addr,
        };
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let (r, w) = adb_transport::from_tcp_stream(stream);
        let dev = self
            .attach_transport_inner(
                name,
                DeviceKind::Local,
                None,
                PacketReader::Tcp(r),
                PacketWriter::Tcp(w),
                false,
                None,
            )
            .await?;
        if dev.state == DeviceState::Unauthorized {
            return Err(HostError::Unauthorized);
        }
        Ok((dev, false))
    }

    /// AOSP `host:disconnect:<address>` reply: `Ok(okay_text)` or `Err(fail_text)`.
    pub async fn disconnect_request(&self, address: &str) -> std::result::Result<String, String> {
        if address.is_empty() {
            self.disconnect(None).await;
            return Ok("disconnected everything".to_string());
        }
        // An exact transport name (e.g. an mDNS `<instance>.<service>` name).
        if self.kick_by_name(address).await {
            return Ok(format!("disconnected {address}"));
        }
        let serial = if address.starts_with("vsock:") || address.starts_with("localfilesystem:") {
            address.to_string()
        } else {
            match parse_net_address(address, None) {
                Some((host, port)) if host.contains(':') => format!("[{host}]:{port}"),
                Some((host, port)) => format!("{host}:{port}"),
                None => {
                    return Err(format!(
                        "couldn't parse '{address}': failed to parse address '{address}'"
                    ));
                }
            }
        };
        if self.kick_by_name(&serial).await {
            Ok(format!("disconnected {address}"))
        } else {
            Err(format!("no such device '{serial}'"))
        }
    }

    /// AOSP `kick_transport` of the transport named exactly `name` (it is not reconnected).
    async fn kick_by_name(&self, name: &str) -> bool {
        let exists = {
            let map = self.devices.lock().await;
            map.values().any(|d| d.serial == name)
        };
        if !exists {
            return false;
        }
        self.reconnect_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        let removed: Vec<u64> = {
            let mut map = self.devices.lock().await;
            let ids: Vec<u64> = map
                .iter()
                .filter(|(_, d)| d.serial == name)
                .map(|(id, _)| *id)
                .collect();
            for id in &ids {
                map.remove(id);
            }
            ids
        };
        for tid in removed {
            self.forwards.remove_all_for_transport(tid).await;
        }
        self.notify_device_change();
        true
    }

    /// Check whether `serial` is already live or kept `offline` for reconnection (`Ok(Some(dev))`,
    /// AOSP `EALREADY`), or awaiting user approval (`Err(HostError::Unauthorized)` — reusing the
    /// pending prompt without redialing).
    async fn find_existing_local(&self, serial: &str) -> Result<Option<Arc<ManagedDevice>>> {
        let map = self.devices.lock().await;
        for d in map.values() {
            if d.kind == DeviceKind::Local && d.serial == serial {
                if d.session.as_ref().is_some_and(|s| s.is_alive()) || self.is_reconnecting(d) {
                    return Ok(Some(d.clone()));
                }
                if d.state == DeviceState::Unauthorized && d.is_pending_auth_active() {
                    return Err(HostError::Unauthorized);
                }
            }
        }
        Ok(None)
    }

    /// An `adb connect` transport that dropped and is kept `offline` while it is redialed.
    fn is_reconnecting(&self, d: &ManagedDevice) -> bool {
        d.kind == DeviceKind::Local
            && d.session.is_none()
            && !d.is_handshaking()
            && d.state == DeviceState::Offline
            && self
                .reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&d.serial)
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
        if self.usb_should_start_detached(&info.serial) {
            // AOSP `fdevent_register_transport`: force-detach without claiming the interface.
            debug!(serial = %info.serial, "ADB_LIBUSB_START_DETACHED: starting detached");
            return Ok(self.register_usb_detached(info).await);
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
        // AOSP (libusb backend) reports the negotiated link speed and the BOS-advertised
        // maximum speed in proto `devices`.
        let negotiated = match info.device_info.speed() {
            Some(nusb::Speed::Low) => 1,
            Some(nusb::Speed::Full) => 12,
            Some(nusb::Speed::High) => 480,
            Some(nusb::Speed::Super) => 5000,
            Some(nusb::Speed::SuperPlus) => 10000,
            _ => 0,
        };
        self.usb_speeds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(usb_path.clone(), (negotiated, r.max_speed_mbps()));
        self.attach_transport(
            info.serial.clone(),
            DeviceKind::Usb,
            Some(usb_path),
            PacketReader::Usb(r),
            PacketWriter::Usb(w),
        )
        .await
    }

    /// Track a USB device that starts detached (`$ADB_LIBUSB_START_DETACHED`).
    async fn register_usb_detached(&self, info: &UsbAdbDeviceInfo) -> Arc<ManagedDevice> {
        let usb_path = info.usb_path();
        let (managed, replaced) = {
            let mut map = self.devices.lock().await;
            if let Some(d) = map.values().find(|d| {
                d.kind == DeviceKind::Usb
                    && d.usb_path.as_deref() == Some(usb_path.as_str())
                    && d.state == DeviceState::Detached
            }) {
                return d.clone();
            }
            let transport_id = self.alloc_transport_id();
            let managed = Arc::new(ManagedDevice::bare(
                info.serial.clone(),
                transport_id,
                DeviceKind::Usb,
                DeviceState::Detached,
                Some(usb_path.clone()),
            ));
            let displaced =
                Self::remove_same_endpoint(&mut map, DeviceKind::Usb, &info.serial, Some(&usb_path));
            map.insert(transport_id, managed.clone());
            (managed, displaced)
        };
        for old_tid in replaced {
            self.forwards.remove_all_for_transport(old_tid).await;
        }
        self.notify_device_change();
        managed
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
            let managed = Arc::new(ManagedDevice::bare(
                info.serial.clone(),
                transport_id,
                DeviceKind::Usb,
                DeviceState::NoPermissions,
                Some(usb_path.clone()),
            ));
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

    /// True if `serial` is tracked as live, handshaking, actively awaiting interactive approval,
    /// or detached.
    pub async fn is_tracked_or_detached(&self, serial: &str) -> bool {
        let map = self.devices.lock().await;
        map.values()
            .any(|d| d.serial == serial && d.is_live_or_pending())
    }

    /// True if the physical USB device at `usb_path` is already live, handshaking, awaiting
    /// approval, or detached.
    pub async fn is_usb_path_tracked_or_detached(&self, usb_path: &str) -> bool {
        let map = self.devices.lock().await;
        map.values().any(|d| {
            d.kind == DeviceKind::Usb
                && d.usb_path.as_deref() == Some(usb_path)
                && d.is_live_or_pending()
        })
    }

    /// Prune any devices whose transport has closed or whose pending auth task finished.
    ///
    /// AOSP `transport_destroy`: a dropped `adb connect` transport is not removed while the
    /// reconnector runs — it stays listed `offline` under the same transport id (its forwards are
    /// removed, like `handle_offline`'s disconnect hooks) until it reconnects or gives up.
    pub async fn prune_dead(&self) {
        let reconnecting = self.reconnector_running.load(Ordering::Acquire);
        let targets: HashSet<String> = if reconnecting {
            self.reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        } else {
            HashSet::new()
        };
        let dead: Vec<u64> = {
            let mut map = self.devices.lock().await;
            let dead: Vec<(u64, String, DeviceKind)> = map
                .iter()
                .filter(|(_, d)| {
                    d.session.as_ref().is_some_and(|s| !s.is_alive())
                        || (d.state == DeviceState::Unauthorized
                            && d.pending_auth_active
                                .as_ref()
                                .is_some_and(|a| !a.load(Ordering::Acquire)))
                })
                .map(|(id, d)| (*id, d.serial.clone(), d.kind))
                .collect();
            for (id, s, kind) in &dead {
                if *kind == DeviceKind::Local && targets.contains(s) {
                    debug!(serial = %s, transport_id = *id, "transport offline; will reconnect");
                    map.insert(
                        *id,
                        Arc::new(ManagedDevice::bare(
                            s.clone(),
                            *id,
                            *kind,
                            DeviceState::Offline,
                            None,
                        )),
                    );
                } else {
                    debug!(serial = %s, transport_id = *id, "pruning disconnected device");
                    map.remove(id);
                }
            }
            dead.into_iter().map(|(id, _, _)| id).collect()
        };
        for tid in &dead {
            self.forwards.remove_all_for_transport(*tid).await;
        }
        if !dead.is_empty() {
            self.notify_device_change();
        }
    }

    /// True while a USB transport is still `offline`/`authorizing` in its handshake.
    pub async fn has_usb_handshake_in_progress(&self) -> bool {
        let map = self.devices.lock().await;
        map.values()
            .any(|d| d.kind == DeviceKind::Usb && d.is_handshaking())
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
        let speeds = self.usb_speeds.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let entries = self
            .sorted_snapshot()
            .await
            .iter()
            .map(|d| {
                let (product, model, device) = d.banner_qualifiers();
                let conn_type = match d.kind {
                    DeviceKind::Usb => adb_proto::proto::ConnectionType::Usb as i32,
                    DeviceKind::Local => adb_proto::proto::ConnectionType::Socket as i32,
                };
                let (negotiated_speed, max_speed) = match (d.kind, &d.usb_path) {
                    (DeviceKind::Usb, Some(p)) => speeds.get(p).copied().unwrap_or((0, 0)),
                    _ => (0, 0),
                };
                adb_proto::proto::Device {
                    serial: d.serial.clone(),
                    state: d.current_state().to_proto() as i32,
                    bus_address: sanitize(&d.devpath(), false),
                    product: sanitize(&product, false),
                    model: sanitize(&model, true),
                    device: sanitize(&device, false),
                    connection_type: conn_type,
                    negotiated_speed: negotiated_speed as i64,
                    max_speed: max_speed as i64,
                    transport_id: d.transport_id as i64,
                }
            })
            .collect();
        adb_proto::proto::Devices { device: entries }
    }

    /// All entries in AOSP `list_transports` order: USB before local, then by serial.
    async fn sorted_snapshot(&self) -> Vec<Arc<ManagedDevice>> {
        self.prune_dead().await;
        let map = self.devices.lock().await;
        let mut v: Vec<Arc<ManagedDevice>> = map.values().cloned().collect();
        v.sort_by(|a, b| {
            let rank = |d: &ManagedDevice| match d.kind {
                DeviceKind::Usb => 0,
                DeviceKind::Local => 1,
            };
            rank(a)
                .cmp(&rank(b))
                .then_with(|| a.serial.cmp(&b.serial))
                .then_with(|| a.transport_id.cmp(&b.transport_id))
        });
        v
    }

    /// Look up a transport by id (the transport a smart socket selected), in any state.
    pub async fn get_by_transport_id(&self, tid: u64) -> Option<Arc<ManagedDevice>> {
        self.prune_dead().await;
        self.devices.lock().await.get(&tid).cloned()
    }

    /// AOSP `acquire_one_transport(..., accept_any_state = true)`.
    pub async fn resolve_device_any_state(
        &self,
        target: &TransportTarget,
    ) -> Result<Arc<ManagedDevice>> {
        self.acquire(target, true).await.map_err(|(e, _)| e)
    }

    /// AOSP `acquire_one_transport`: on failure returns `(error, is_ambiguous)`.
    pub async fn acquire(
        &self,
        target: &TransportTarget,
        accept_any_state: bool,
    ) -> std::result::Result<Arc<ManagedDevice>, (HostError, bool)> {
        self.prune_dead().await;
        let map = self.devices.lock().await;
        let mut list: Vec<&Arc<ManagedDevice>> = map.values().collect();
        list.sort_by_key(|d| d.transport_id);
        acquire_one(&list, target, accept_any_state)
    }

    /// Reconnect a target device (AOSP `kick_transport(t, reset=true)`): returns
    /// `reconnecting <serial> [<state>]\n`.
    pub async fn reconnect(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        Ok(self.reconnect_transport(&dev).await)
    }

    /// AOSP `kick_transport(t, reset=true)` for `host:reconnect`.
    pub async fn reconnect_transport(&self, dev: &Arc<ManagedDevice>) -> String {
        let serial = dev.serial.clone();
        let msg = format!("reconnecting {serial} [{}]\n", dev.current_state().display());
        let tid = dev.transport_id;
        let kind = dev.kind;
        let tracked_for_reconnect = kind == DeviceKind::Local
            && self.reconnector_running.load(Ordering::Acquire)
            && self
                .reconnect_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&serial);
        if tracked_for_reconnect {
            // Like AOSP: the transport goes offline (same id) and `ReconnectHandler` redials it.
            if let Some(s) = &dev.session {
                s.shutdown();
            }
            self.prune_dead().await;
            return msg;
        }
        self.devices.lock().await.remove(&tid);
        self.forwards.remove_all_for_transport(tid).await;
        self.notify_device_change();
        if kind == DeviceKind::Local {
            if let Some(console_port) = crate::emulator::emulator_console_port(&serial) {
                let _ = self.connect_emulator_port(console_port + 1).await;
            } else if let Err(e) = self.redial_by_name(&serial).await {
                debug!(%serial, "reconnect failed: {e}");
            }
        }
        msg
    }

    /// Re-establish a kicked socket transport through the same kind of connect spec it was
    /// created with: its name is that spec (`localfilesystem:<path>`, an mDNS
    /// `<instance>.<service>` name, `vsock:<cid>:<port>`, or `host:port`).
    async fn redial_by_name(&self, name: &str) -> Result<()> {
        #[cfg(unix)]
        if let Some(path) = name.strip_prefix("localfilesystem:") {
            return self.connect_local_filesystem(name, path).await.map(|_| ());
        }
        if !name.starts_with("vsock:")
            && let Some(svc) = self.mdns.connect_service_info(name)
        {
            return self.connect_mdns_service(&svc).await.map(|_| ());
        }
        self.connect_tcp_device(name).await.map(|_| ())
    }

    /// AOSP `host:reconnect-offline`: kick every transport that is not online.
    pub async fn reconnect_offline(&self) -> String {
        let targets: Vec<Arc<ManagedDevice>> = self
            .sorted_snapshot()
            .await
            .into_iter()
            .filter(|d| !d.current_state().is_online())
            .collect();
        let mut response = String::new();
        for dev in targets {
            response.push_str(&self.reconnect_transport(&dev).await);
        }
        if response.ends_with('\n') {
            response.pop();
        }
        response
    }

    /// AOSP `atransport::Detach`: only USB transports support it.
    pub async fn detach_device(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        self.detach_transport(&dev).await
    }

    pub async fn detach_transport(&self, dev: &Arc<ManagedDevice>) -> Result<String> {
        let serial = dev.serial.clone();
        if dev.kind != DeviceKind::Usb {
            return Err(HostError::Other("attach/detach not supported!".into()));
        }
        if dev.current_state() == DeviceState::Detached {
            return Err(HostError::Other(format!("transport {serial} is already detached")));
        }
        let tid = dev.transport_id;
        let detached = Arc::new(ManagedDevice::bare(
            serial.clone(),
            tid,
            dev.kind,
            DeviceState::Detached,
            dev.usb_path.clone(),
        ));
        self.forwards.remove_all_for_transport(tid).await;
        self.devices.lock().await.insert(tid, detached);
        self.register_attached(&serial, false);
        self.notify_device_change();
        Ok(format!("{serial} detached"))
    }

    /// AOSP `atransport::Attach`: re-claim a detached USB transport under the same id.
    pub async fn attach_device(&self, target: &TransportTarget) -> Result<String> {
        let dev = self.resolve_device_any_state(target).await?;
        self.attach_transport_by_entry(&dev).await
    }

    pub async fn attach_transport_by_entry(&self, dev: &Arc<ManagedDevice>) -> Result<String> {
        let serial = dev.serial.clone();
        if dev.kind != DeviceKind::Usb {
            return Err(HostError::Other("attach/detach not supported".into()));
        }
        if dev.current_state() != DeviceState::Detached {
            return Err(HostError::Other(format!("transport {serial} is not detached")));
        }
        let tid = dev.transport_id;
        let Some(usb_path) = dev.usb_path.clone() else {
            return Err(HostError::Other(format!("transport {serial} has no USB path")));
        };
        let found = tokio::task::spawn_blocking(adb_transport::discover_adb_usb_devices)
            .await
            .map_err(|e| HostError::Other(e.to_string()))??
            .into_iter()
            .find(|i| i.usb_path() == usb_path)
            .ok_or_else(|| HostError::Other(format!("device '{serial}' not found")))?;
        let (r, w) = open_usb_device(&found).await?;
        self.attach_transport_inner(
            found.serial.clone(),
            DeviceKind::Usb,
            Some(usb_path),
            PacketReader::Usb(r),
            PacketWriter::Usb(w),
            false,
            Some(tid),
        )
        .await?;
        self.register_attached(&serial, true);
        Ok(format!("{serial} attached"))
    }

    pub async fn list_devices(&self) -> Vec<DeviceSummary> {
        self.sorted_snapshot()
            .await
            .iter()
            .map(|d| DeviceSummary {
                serial: d.serial.clone(),
                state: d.current_state(),
                long_info: d.long_info(),
            })
            .collect()
    }

    /// Resolve a `TransportTarget` to a single online `ManagedDevice` (AOSP
    /// `acquire_one_transport(..., accept_any_state = false)`).
    pub async fn resolve_device(&self, target: &TransportTarget) -> Result<Arc<ManagedDevice>> {
        self.acquire(target, false).await.map_err(|(e, _)| e)
    }
}

impl ManagedDevice {
    /// AOSP `atransport::devpath` (`usb:<bus>-<port>` for USB, empty otherwise).
    pub fn devpath(&self) -> String {
        self.usb_path
            .as_ref()
            .map(|p| format!("usb:{p}"))
            .unwrap_or_default()
    }

    /// `(product, model, device)` from the device banner (empty while offline).
    pub fn banner_qualifiers(&self) -> (String, String, String) {
        match &self.session {
            Some(sess) => (
                sess.banner().product().unwrap_or_default().to_string(),
                sess.banner().model().unwrap_or_default().to_string(),
                sess.banner().device().unwrap_or_default().to_string(),
            ),
            None => (String::new(), String::new(), String::new()),
        }
    }

    /// AOSP `append_transport` long-listing suffix (after `<serial> <state>`).
    pub fn long_info(&self) -> String {
        let (product, model, device) = self.banner_qualifiers();
        let mut out = Vec::new();
        let devpath = self.devpath();
        for (key, value, alnum) in [
            ("", devpath.as_str(), false),
            ("product:", product.as_str(), false),
            ("model:", model.as_str(), true),
            ("device:", device.as_str(), false),
        ] {
            if !value.is_empty() {
                out.push(format!("{key}{}", sanitize(value, alnum)));
            }
        }
        out.push(format!("transport_id:{}", self.transport_id));
        out.join(" ")
    }

    /// AOSP `atransport::MatchesTarget`.
    pub fn matches_target(&self, target: &str) -> bool {
        if !self.serial.is_empty() {
            if target == self.serial {
                return true;
            }
            if self.kind == DeviceKind::Local {
                // Local transports match `[tcp:|udp:]<hostname>[:port]` (port defaults to ours).
                let t = target
                    .strip_prefix("tcp:")
                    .or_else(|| target.strip_prefix("udp:"))
                    .unwrap_or(target);
                if let Some((serial_host, serial_port)) = parse_net_address(&self.serial, None)
                    && let Some((target_host, target_port)) = parse_net_address(t, Some(serial_port))
                    && serial_host == target_host
                    && serial_port == target_port
                {
                    return true;
                }
            }
        }
        let (product, model, device) = self.banner_qualifiers();
        let devpath = self.devpath();
        (!devpath.is_empty() && target == devpath)
            || qual_match(target, "product:", &product, false)
            || qual_match(target, "model:", &model, true)
            || qual_match(target, "device:", &device, false)
    }
}

/// `io::Error` text without Rust's ` (os error N)` suffix (AOSP prints bare `strerror`).
fn strip_os_error(e: &HostError) -> String {
    let t = match e {
        HostError::Transport(adb_transport::TransportError::Io(io)) | HostError::Io(io) => io.to_string(),
        other => other.to_string(),
    };
    t.split(" (os error").next().unwrap_or(&t).to_string()
}

/// AOSP `sanitize()` (transport.cpp): `alphanumeric` maps every non-alnum byte to `_`, otherwise
/// only `\n` is replaced.
pub(crate) fn sanitize(s: &str, alphanumeric: bool) -> String {
    s.chars()
        .map(|c| {
            if (alphanumeric && !c.is_ascii_alphanumeric()) || (!alphanumeric && c == '\n') {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// AOSP `qual_match`.
fn qual_match(to_test: &str, prefix: &str, qual: &str, sanitize_qual: bool) -> bool {
    if to_test.is_empty() {
        return qual.is_empty();
    }
    if qual.is_empty() {
        return false;
    }
    match to_test.strip_prefix(prefix) {
        Some(rest) => rest == sanitize(qual, sanitize_qual),
        None => false,
    }
}

/// `android::base::ParseNetAddress` (port defaults to `default_port`, else 5555).
pub(crate) fn parse_net_address(address: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    adb_proto::smartsocket::parse_net_address_with_default(address, default_port.unwrap_or(5555))
}

/// AOSP `acquire_one_transport` over `list` (in transport-list order).
fn acquire_one(
    list: &[&Arc<ManagedDevice>],
    target: &TransportTarget,
    accept_any_state: bool,
) -> std::result::Result<Arc<ManagedDevice>, (HostError, bool)> {
    let mut error = not_found_error(target);
    let mut result: Option<Arc<ManagedDevice>> = None;
    for t in list {
        if t.current_state() == DeviceState::NoPermissions {
            error = HostError::NoPermissions;
            continue;
        }
        let ambiguous = |msg: String| (HostError::AmbiguousDevice(msg), true);
        match target {
            TransportTarget::TransportId(id) => {
                if t.transport_id == *id {
                    result = Some((*t).clone());
                    break;
                }
            }
            TransportTarget::Serial(name) => {
                if t.matches_target(name) {
                    if result.is_some() {
                        return Err(ambiguous(format!("more than one device with serial {name}")));
                    }
                    result = Some((*t).clone());
                }
            }
            TransportTarget::Usb => {
                if t.kind == DeviceKind::Usb {
                    if result.is_some() {
                        return Err(ambiguous("more than one USB device".into()));
                    }
                    result = Some((*t).clone());
                }
            }
            TransportTarget::Local => {
                if t.kind == DeviceKind::Local {
                    if result.is_some() {
                        return Err(ambiguous("more than one emulator".into()));
                    }
                    result = Some((*t).clone());
                }
            }
            TransportTarget::Any => {
                if result.is_some() {
                    return Err(ambiguous("more than one device/emulator".into()));
                }
                result = Some((*t).clone());
            }
        }
    }
    let Some(dev) = result else {
        return Err((error, false));
    };
    if !accept_any_state {
        let e = match dev.current_state() {
            DeviceState::Connecting => Some(HostError::Connecting),
            DeviceState::Authorizing => Some(HostError::Authorizing),
            DeviceState::Unauthorized => Some(HostError::Unauthorized),
            DeviceState::Offline => Some(HostError::Offline),
            _ => None,
        };
        if let Some(e) = e {
            return Err((e, false));
        }
    }
    Ok(dev)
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

#[cfg(test)]
mod tests {
    #[test]
    fn start_detached_follows_aosp() {
        assert!(super::should_start_detached(Some("1"), false));
        assert!(!super::should_start_detached(Some("1"), true));
        assert!(!super::should_start_detached(Some("true"), false));
        assert!(!super::should_start_detached(None, false));
        let m = super::DeviceManager::new(Default::default());
        let env_on = std::env::var("ADB_LIBUSB_START_DETACHED").as_deref() == Ok("1");
        assert_eq!(m.usb_should_start_detached("x"), env_on);
        m.register_attached("x", true);
        assert!(!m.usb_should_start_detached("x"));
        m.register_attached("x", false);
        assert_eq!(m.usb_should_start_detached("x"), env_on);
    }

    use super::*;

    /// A `disconnect` that lands while a redial's TCP connect is in flight must win: the redial
    /// may not re-insert the transport afterwards.
    #[tokio::test]
    async fn redial_after_disconnect_does_not_resurrect_transport() {
        let mgr = DeviceManager::new(HandshakeConfig::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let serial = listener.local_addr().unwrap().to_string();
        mgr.reconnect_targets.lock().unwrap().insert(serial.clone());
        mgr.devices.lock().await.insert(
            7,
            dev(&serial, 7, DeviceKind::Local, DeviceState::Offline, None),
        );
        // The redial connected; meanwhile the user disconnects.
        let (r, w) = connect_tcp(&serial).await.unwrap();
        assert!(mgr.disconnect(Some(&serial)).await);
        let res = mgr
            .attach_transport_inner(
                serial.clone(),
                DeviceKind::Local,
                None,
                PacketReader::Tcp(r),
                PacketWriter::Tcp(w),
                true,
                Some(7),
            )
            .await;
        assert!(res.is_err());
        assert!(mgr.devices.lock().await.is_empty(), "disconnected transport resurrected");
        assert!(!mgr.reconnect_targets.lock().unwrap().contains(&serial));
    }

    /// Removing or replacing an entry kicks it even while other `Arc`s to it are alive.
    #[test]
    fn device_map_kicks_displaced_entries() {
        let mut map = DeviceMap::default();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let mut d = ManagedDevice::bare("x".into(), 1, DeviceKind::Local, DeviceState::Unauthorized, None);
        d.pending_auth_cancel = Some(tx);
        let d = Arc::new(d);
        map.insert(1, d.clone());
        map.insert(1, d.clone());
        assert!(!*rx.borrow(), "re-inserting the same entry must not kick it");
        let _held = map.remove(&1).unwrap();
        assert!(*rx.borrow(), "removed entry was not kicked");
    }

    fn dev(serial: &str, tid: u64, kind: DeviceKind, state: DeviceState, usb: Option<&str>) -> Arc<ManagedDevice> {
        Arc::new(ManagedDevice::bare(serial.into(), tid, kind, state, usb.map(String::from)))
    }

    #[test]
    fn matches_target_like_aosp() {
        let tcp = dev("192.168.1.5:5556", 1, DeviceKind::Local, DeviceState::Device, None);
        assert!(tcp.matches_target("192.168.1.5:5556"));
        assert!(tcp.matches_target("192.168.1.5"), "a port-less target matches any port");
        assert!(tcp.matches_target("tcp:192.168.1.5:5556"));
        assert!(tcp.matches_target("udp:192.168.1.5"));
        assert!(!tcp.matches_target("192.168.1.5:5555"));
        let v6 = dev("[::1]:5555", 2, DeviceKind::Local, DeviceState::Device, None);
        assert!(v6.matches_target("[::1]"));
        let usb = dev("ABC", 3, DeviceKind::Usb, DeviceState::Device, Some("1-1.2"));
        assert!(usb.matches_target("usb:1-1.2"));
        assert!(!usb.matches_target("1-1.2"));
        assert!(!usb.matches_target("model:"));
    }

    #[test]
    fn qualifiers_and_sanitize() {
        assert!(qual_match("model:Pixel_7", "model:", "Pixel 7", true));
        assert!(qual_match("product:a b", "product:", "a b", false));
        assert!(!qual_match("device:x", "device:", "", false));
        assert_eq!(sanitize("a b\nc.d", true), "a_b_c_d");
        assert_eq!(sanitize("a b\nc.d", false), "a b_c.d");
    }

    #[test]
    fn acquire_errors_like_aosp() {
        let a = dev("X", 1, DeviceKind::Usb, DeviceState::Device, Some("1-1"));
        let b = dev("X", 2, DeviceKind::Usb, DeviceState::Device, Some("1-2"));
        let c = dev("10.0.0.1:5555", 3, DeviceKind::Local, DeviceState::Offline, None);
        let list = [&a, &b, &c];
        let err = |t: TransportTarget, any: bool| acquire_one(&list, &t, any).unwrap_err();
        assert_eq!(err(TransportTarget::Serial("X".into()), true).0.to_string(), "more than one device with serial X");
        assert!(err(TransportTarget::Serial("X".into()), true).1);
        assert_eq!(err(TransportTarget::Usb, true).0.to_string(), "more than one USB device");
        assert_eq!(err(TransportTarget::Local, false).0.to_string(), "device offline");
        assert_eq!(err(TransportTarget::TransportId(9), true).0.to_string(), "no device with transport id '9'");
        assert!(acquire_one(&list, &TransportTarget::Local, true).is_ok());
        let p = dev("Y", 4, DeviceKind::Usb, DeviceState::NoPermissions, Some("2-1"));
        let only = [&p];
        let e = acquire_one(&only, &TransportTarget::Usb, true).unwrap_err().0.to_string();
        assert!(e.starts_with("insufficient permissions for device"), "{e}");
        let mut h = ManagedDevice::bare("Z".into(), 5, DeviceKind::Local, DeviceState::Offline, None);
        h.progress = Some(Arc::new(AtomicU8::new(DeviceState::Authorizing.to_u8())));
        let h = Arc::new(h);
        let hl = [&h];
        assert_eq!(acquire_one(&hl, &TransportTarget::Any, false).unwrap_err().0.to_string(), "device still authorizing");
    }

    #[test]
    fn long_info_like_aosp() {
        let u = dev("S", 7, DeviceKind::Usb, DeviceState::Offline, Some("1-1"));
        assert_eq!(u.long_info(), "usb:1-1 transport_id:7");
    }
}

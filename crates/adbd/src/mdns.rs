use mdns_sd::{ServiceDaemon, ServiceInfo};
use tracing::{info, warn};

pub const MDNS_ADB_TLS_CONNECT: &str = "_adb-tls-connect._tcp.local.";
pub const MDNS_ADB_TLS_PAIRING: &str = "_adb-tls-pairing._tcp.local.";
pub const MDNS_ADB_LEGACY: &str = "_adb._tcp.local.";

/// AOSP `kADBDNSServices` names (no `.local.` domain), as sent to the framework in `RS`/`US`.
pub const ADB_SERVICE_TCP: &str = "_adb._tcp";
pub const ADB_SERVICE_TLS: &str = "_adb-tls-connect._tcp";
pub const ADB_SERVICE_PAIR: &str = "_adb-tls-pairing._tcp";

/// AOSP `ADB_SECURE_SERVICE_VERSION` (TXT `v=`).
pub const ADB_SECURE_SERVICE_VERSION: &str = "1";

/// AOSP `buildTxtRecord`: `v`, `name` (= `ro.product.model`) and, since Android 17, `api`
/// (= `ro.build.version.sdk_full`; older releases only have `ro.build.version.sdk`).
pub fn adb_txt_record(model: &str) -> Vec<(&'static str, String)> {
    let get = crate::android_os::get_android_property_sync;
    // `model` is the daemon's configured model (`--model`, else `ro.product.model`).
    let name = Some(model.to_string())
        .filter(|m| !m.is_empty())
        .or_else(|| get("ro.product.model"))
        .unwrap_or_default();
    let api = get("ro.build.version.sdk_full")
        .filter(|v| !v.is_empty())
        .or_else(|| get("ro.build.version.sdk"))
        .unwrap_or_default();
    vec![
        ("v", ADB_SECURE_SERVICE_VERSION.to_string()),
        ("name", name),
        ("api", api),
    ]
    .into_iter()
    // RFC 6763: each `key=value` string is at most 255 bytes.
    .filter(|(k, v)| k.len() + v.len() < 255)
    .collect()
}

/// Async-friendly version of [`adb_txt_record`] running property reads off Tokio worker threads.
pub async fn adb_txt_record_async(model: String) -> Vec<(&'static str, String)> {
    tokio::task::spawn_blocking(move || adb_txt_record(&model))
        .await
        .unwrap_or_else(|_| vec![("v", ADB_SECURE_SERVICE_VERSION.to_string())])
}

fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn sanitize_serial(raw: &str) -> String {
    raw.trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// AOSP `GenerateDeviceGuid`: `adb-<ro.serialno or 16 random alnum>-<6 random alnum>`.
pub fn generate_device_guid(serial: Option<&str>) -> String {
    let serial = serial
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| random_alnum(16));
    format!("adb-{serial}-{}", random_alnum(6))
}

/// AOSP `ReadDeviceGuid`: the wireless-debugging GUID names the device on mDNS and in pairing;
/// it is generated once and persisted in `persist.adb.wifi.guid`.
///
/// When called from inside a Tokio runtime, persisting `persist.adb.wifi.guid` is offloaded to
/// a blocking pool thread so callers on Tokio worker threads never block up to 2–5 s on
/// `property_service`. Prefer [`read_device_guid_async`] in async code.
pub fn read_device_guid() -> String {
    let get = crate::android_os::get_android_property_sync;
    if let Some(g) = get("persist.adb.wifi.guid").filter(|g| !g.is_empty()) {
        return g;
    }
    let serial = get("ro.serialno")
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| sanitize_serial(&s));
    let guid = generate_device_guid(serial.as_deref());
    if crate::android_os::is_android() {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let persist = guid.clone();
            handle.spawn_blocking(move || {
                if let Err(e) = crate::property::set_property_sync("persist.adb.wifi.guid", &persist)
                {
                    warn!("failed to persist persist.adb.wifi.guid: {e}");
                }
            });
        } else if let Err(e) = crate::property::set_property_sync("persist.adb.wifi.guid", &guid) {
            warn!("failed to persist persist.adb.wifi.guid: {e}");
        }
    }
    guid
}

/// Async version of [`read_device_guid`] using non-blocking property I/O (`spawn_blocking` /
/// `property::set_property`) so Tokio worker threads are never blocked.
pub async fn read_device_guid_async() -> String {
    if let Some(g) = crate::android_os::get_android_property("persist.adb.wifi.guid")
        .await
        .filter(|g| !g.is_empty())
    {
        return g;
    }
    let serial = match crate::android_os::get_android_property("ro.serialno").await {
        Some(s) if !s.trim().is_empty() => Some(sanitize_serial(&s)),
        _ => tokio::fs::read_to_string("/etc/hostname")
            .await
            .ok()
            .map(|s| sanitize_serial(&s)),
    };
    let guid = generate_device_guid(serial.as_deref());
    if crate::android_os::is_android()
        && let Err(e) = crate::property::set_property("persist.adb.wifi.guid", &guid).await
    {
        warn!("failed to persist persist.adb.wifi.guid: {e}");
    }
    guid
}

fn shutdown_daemon(daemon: ServiceDaemon, fullnames: Vec<String>) {
    for fullname in fullnames {
        if let Err(e) = daemon.unregister(&fullname) {
            warn!(%fullname, "failed to unregister mDNS service: {e}");
        }
    }
    if let Ok(rx) = daemon.shutdown() {
        let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
    }
}

/// Advertises `adbd` wireless connect and/or pairing services via mDNS (DNS-SD).
///
/// Safe to construct via [`MdnsAdvertiser::new_async`] and safe to drop or shut down via
/// [`MdnsAdvertiser::shutdown_async`] without blocking Tokio worker threads.
pub struct MdnsAdvertiser {
    daemon: Option<ServiceDaemon>,
    registered_fullnames: Vec<String>,
}

impl MdnsAdvertiser {
    pub fn new() -> Result<Self, String> {
        let daemon =
            ServiceDaemon::new().map_err(|e| format!("failed to start mDNS daemon: {e}"))?;
        Ok(Self {
            daemon: Some(daemon),
            registered_fullnames: Vec::new(),
        })
    }

    /// Construct [`MdnsAdvertiser`] on a Tokio blocking thread so UDP socket setup and background
    /// mDNS thread startup never block Tokio async workers.
    pub async fn new_async() -> Result<Self, String> {
        tokio::task::spawn_blocking(Self::new)
            .await
            .map_err(|e| format!("mDNS startup task failed: {e}"))?
    }

    pub fn advertise(
        &mut self,
        service_type: &str,
        instance_name: &str,
        port: u16,
        properties: &[(&str, &str)],
    ) -> Result<(), String> {
        let Some(ref daemon) = self.daemon else {
            return Err("mDNS daemon already shut down".into());
        };
        let host_name = format!("{instance_name}.local.");
        let info = ServiceInfo::new(
            service_type,
            instance_name,
            &host_name,
            "",
            port,
            properties,
        )
        .map_err(|e| format!("failed to create mDNS ServiceInfo: {e}"))?
        .enable_addr_auto();

        let fullname = info.get_fullname().to_string();
        daemon
            .register(info)
            .map_err(|e| format!("failed to register mDNS service {fullname}: {e}"))?;
        info!(%fullname, port, "advertising ADB mDNS service");
        self.registered_fullnames.push(fullname);
        Ok(())
    }

    /// Gracefully unregister services and shut down the mDNS daemon off Tokio worker threads.
    pub async fn shutdown_async(mut self) {
        let Some(daemon) = self.daemon.take() else {
            return;
        };
        let fullnames = std::mem::take(&mut self.registered_fullnames);
        let _ = tokio::task::spawn_blocking(move || shutdown_daemon(daemon, fullnames)).await;
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        let Some(daemon) = self.daemon.take() else {
            return;
        };
        let fullnames = std::mem::take(&mut self.registered_fullnames);
        // Never block a Tokio async worker thread on `mdns-sd` shutdown.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || shutdown_daemon(daemon, fullnames));
        } else {
            shutdown_daemon(daemon, fullnames);
        }
    }
}

/// A service adbd advertises itself (the framework does not own the registration).
///
/// Backend choice, mirroring upstream `daemon/mdns.cpp`:
/// - On Android, adbd registers through the platform `mdnsd` (libmdnssd `DNSServiceRegister`
///   over `/dev/socket/mdnsd`, see [`crate::mdnsd`]) after `EnsureMdnsdStarted`. That is the only
///   path upstream has, and it keeps a single mDNS responder per device.
/// - When mdnsd cannot be reached at all (no `/dev/socket/mdnsd`: off-device runs, containers or
///   builds without mdnsd), we fall back to our own multicast responder (`mdns-sd`). Upstream would
///   just log the error; the fallback keeps wireless discovery working where there is no mdnsd.
///   A registration *rejected* by mdnsd is reported as an error, without fallback (upstream).
pub enum LocalServiceRegistration {
    Mdnsd(crate::mdnsd::MdnsdRegistration),
    Responder(MdnsAdvertiser),
}

impl LocalServiceRegistration {
    /// Which backend holds the registration (for logs / tests).
    pub fn backend(&self) -> &'static str {
        match self {
            LocalServiceRegistration::Mdnsd(_) => "mdnsd",
            LocalServiceRegistration::Responder(_) => "mdns-sd",
        }
    }

    /// Unregister (`DNSServiceRefDeallocate` / responder goodbye) without blocking Tokio workers.
    pub async fn shutdown_async(self) {
        match self {
            LocalServiceRegistration::Mdnsd(reg) => drop(reg),
            LocalServiceRegistration::Responder(adv) => adv.shutdown_async().await,
        }
    }
}

/// AOSP `register_mdns_service(index, port, service_name)` for the non-framework path: advertise
/// `service` (a `kADBDNSServices` name such as `_adb._tcp`) as `instance` on `port` with the
/// `buildTxtRecord` attributes. Blocking (mdnsd startup wait, connect retries, responder setup):
/// call it from a blocking thread.
pub fn register_local_service(
    service: &str,
    instance: &str,
    port: u16,
    model: &str,
) -> Result<LocalServiceRegistration, String> {
    let txt = adb_txt_record(model);
    if crate::android_os::is_android() {
        crate::mdnsd::ensure_mdnsd_started();
        let record = crate::mdnsd::encode_txt_record(&txt);
        match crate::mdnsd::MdnsdRegistration::register(instance, service, port, &record) {
            Ok(reg) => {
                info!(service, instance, port, "adbd mDNS service registered with mdnsd");
                return Ok(LocalServiceRegistration::Mdnsd(reg));
            }
            Err(crate::mdnsd::MdnsdError::Connect(e)) => {
                warn!("mdnsd unavailable ({e}); using the built-in mDNS responder for {service}");
            }
            Err(e) => {
                return Err(format!(
                    "Could not register mDNS service {service}, error ({}): {e}",
                    e.code()
                ));
            }
        }
    }
    let mut adv = MdnsAdvertiser::new()?;
    let props: Vec<(&str, &str)> = txt.iter().map(|(k, v)| (*k, v.as_str())).collect();
    adv.advertise(&format!("{service}.local."), instance, port, &props)?;
    Ok(LocalServiceRegistration::Responder(adv))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_guid_format_matches_aosp() {
        let g = generate_device_guid(Some("R58M12345"));
        let suffix = g.strip_prefix("adb-R58M12345-").unwrap();
        assert_eq!(suffix.len(), 6);
        assert!(suffix.chars().all(|c| c.is_ascii_alphanumeric()));
        let g = generate_device_guid(None);
        assert_eq!(g.len(), "adb-".len() + 16 + 1 + 6);
    }

    #[test]
    fn txt_record_has_aosp_keys() {
        let txt = adb_txt_record("Pixel");
        let keys: Vec<&str> = txt.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, ["v", "name", "api"]);
        assert_eq!(txt[0].1, "1");
    }

    #[tokio::test]
    async fn read_device_guid_async_returns_valid_format() {
        let guid = read_device_guid_async().await;
        assert!(guid.starts_with("adb-"), "unexpected guid: {guid}");
        let parts: Vec<&str> = guid.rsplitn(2, '-').collect();
        assert_eq!(parts[0].len(), 6);
        assert!(parts[0].chars().all(|c| c.is_ascii_alphanumeric()));
    }
}

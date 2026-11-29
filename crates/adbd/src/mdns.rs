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
    vec![("v", ADB_SECURE_SERVICE_VERSION.to_string()), ("name", name), ("api", api)]
    .into_iter()
    // RFC 6763: each `key=value` string is at most 255 bytes.
    .filter(|(k, v)| k.len() + v.len() < 255)
    .collect()
}

fn random_alnum(len: usize) -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..len).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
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
pub fn read_device_guid() -> String {
    let get = crate::android_os::get_android_property_sync;
    if let Some(g) = get("persist.adb.wifi.guid").filter(|g| !g.is_empty()) {
        return g;
    }
    let serial = get("ro.serialno")
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| {
            s.trim()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
                .collect::<String>()
        });
    let guid = generate_device_guid(serial.as_deref());
    if crate::android_os::is_android()
        && let Err(e) = crate::property::set_property_sync("persist.adb.wifi.guid", &guid)
    {
        warn!("failed to persist persist.adb.wifi.guid: {e}");
    }
    guid
}

/// Advertises `adbd` wireless connect and/or pairing services via mDNS (DNS-SD).
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    registered_fullnames: Vec<String>,
}

impl MdnsAdvertiser {
    pub fn new() -> Result<Self, String> {
        let daemon = ServiceDaemon::new().map_err(|e| format!("failed to start mDNS daemon: {e}"))?;
        Ok(Self {
            daemon,
            registered_fullnames: Vec::new(),
        })
    }

    pub fn advertise(
        &mut self,
        service_type: &str,
        instance_name: &str,
        port: u16,
        properties: &[(&str, &str)],
    ) -> Result<(), String> {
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
        self.daemon
            .register(info)
            .map_err(|e| format!("failed to register mDNS service {fullname}: {e}"))?;
        info!(%fullname, port, "advertising ADB mDNS service");
        self.registered_fullnames.push(fullname);
        Ok(())
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        for fullname in self.registered_fullnames.drain(..) {
            if let Err(e) = self.daemon.unregister(&fullname) {
                warn!(%fullname, "failed to unregister mDNS service: {e}");
            }
        }
        let _ = self.daemon.shutdown();
    }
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
}

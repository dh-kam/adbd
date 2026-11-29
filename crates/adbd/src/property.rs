use std::collections::HashMap;
use std::sync::OnceLock;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const PROPERTY_SOCKET_PATH: &str = "/dev/socket/property_service";
/// Bionic `sys/_system_properties.h`: `#define PROP_MSG_SETPROP2 0x00020001`.
const PROP_MSG_SETPROP2: u32 = 0x0002_0001;
/// Bionic enforces a 2s send/recv timeout on the property_service socket.
const PROPERTY_SERVICE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

const MAX_SIMULATED_PROPERTIES: usize = 256;

static SIMULATED_PROPERTIES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn get_simulated_map() -> &'static Mutex<HashMap<String, String>> {
    SIMULATED_PROPERTIES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Reset the simulated property store (useful for clean test environments).
pub async fn clear_simulated_properties() {
    get_simulated_map().lock().await.clear();
}

fn record_simulated(map: &mut HashMap<String, String>, name: &str, value: &str) {
    if map.len() >= MAX_SIMULATED_PROPERTIES {
        map.clear();
    }
    map.insert(name.to_string(), value.to_string());
}

/// Blocking `PROP_MSG_SETPROP2` request to `init`'s property_service (safe before any runtime).
pub fn set_property_sync(name: &str, value: &str) -> Result<(), std::io::Error> {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(PROPERTY_SOCKET_PATH)?;
    s.set_read_timeout(Some(PROPERTY_SERVICE_TIMEOUT))?;
    s.set_write_timeout(Some(PROPERTY_SERVICE_TIMEOUT))?;
    // uint32 cmd | uint32 name_len | name | uint32 val_len | val  (all LE)
    let mut payload = Vec::with_capacity(12 + name.len() + value.len());
    payload.extend_from_slice(&PROP_MSG_SETPROP2.to_le_bytes());
    payload.extend_from_slice(&(name.len() as u32).to_le_bytes());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
    payload.extend_from_slice(value.as_bytes());
    s.write_all(&payload)?;
    let mut resp = [0u8; 4];
    s.read_exact(&mut resp)?;
    let status = u32::from_le_bytes(resp);
    if status != 0 {
        return Err(std::io::Error::other(format!(
            "property_service rejected property {name}: status=0x{status:x}"
        )));
    }
    Ok(())
}

/// Set an Android system property via `/dev/socket/property_service` (Bionic
/// `PROP_MSG_SETPROP2` protocol). Off-device (no Android runtime and no property_service socket)
/// the value is recorded in a bounded simulated store for tests. On Android, failures are
/// PROPAGATED — nothing is ever simulated there.
pub async fn set_property(name: &str, value: &str) -> Result<(), std::io::Error> {
    info!(name, value, "setting system property");

    let on_android = crate::android_os::is_android();
    if !on_android && !std::path::Path::new(PROPERTY_SOCKET_PATH).exists() {
        debug!("property_service socket not found off-device; using simulated store");
        record_simulated(&mut *get_simulated_map().lock().await, name, value);
        return Ok(());
    }

    let (n, v) = (name.to_string(), value.to_string());
    match tokio::task::spawn_blocking(move || set_property_sync(&n, &v)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            warn!(%e, name, "property_service request failed");
            return Err(e);
        }
        Err(e) => return Err(std::io::Error::other(e)),
    }
    if !on_android {
        record_simulated(&mut *get_simulated_map().lock().await, name, value);
    }
    Ok(())
}

/// Retrieve the last set property value from the simulated store (off-device tests only).
pub async fn get_simulated_property(name: &str) -> Option<String> {
    if crate::android_os::is_android() {
        return None;
    }
    get_simulated_map().lock().await.get(name).cloned()
}

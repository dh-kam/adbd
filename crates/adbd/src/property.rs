use std::collections::HashMap;
use std::io;
use std::sync::OnceLock;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const PROPERTY_SOCKET_PATH: &str = "/dev/socket/property_service";
/// Bionic `sys/_system_properties.h`: `#define PROP_MSG_SETPROP2 0x00020001`.
const PROP_MSG_SETPROP2: u32 = 0x0002_0001;
/// Bionic `PROP_VALUE_MAX` (92 bytes including trailing NUL -> max 91 payload bytes for non-`ro.*`).
const PROP_VALUE_MAX: usize = 92;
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

/// Pre-validate property name and value before hitting `property_service` (matches Bionic /
/// `init` `property_service.cpp`: non-empty name, no NUL bytes, and `< PROP_VALUE_MAX` (92)
/// bytes including NUL terminator for non-`ro.*` properties).
fn validate_property(name: &str, value: &str) -> io::Result<()> {
    if name.is_empty() || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "property name must be non-empty and contain no NUL bytes",
        ));
    }
    if value.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "property value must not contain NUL bytes",
        ));
    }
    if !name.starts_with("ro.") && value.len() >= PROP_VALUE_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "non-ro.* property value too long ({} bytes; max {} bytes + NUL)",
                value.len(),
                PROP_VALUE_MAX - 1
            ),
        ));
    }
    Ok(())
}

fn connect_unix_retry(path: &str) -> io::Result<std::os::unix::net::UnixStream> {
    loop {
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Blocking `PROP_MSG_SETPROP2` request to `init`'s property_service (safe before any runtime).
pub fn set_property_sync(name: &str, value: &str) -> io::Result<()> {
    use std::io::{Read, Write};
    validate_property(name, value)?;
    let mut s = connect_unix_retry(PROPERTY_SOCKET_PATH)?;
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
        return Err(io::Error::other(format!(
            "property_service rejected property {name}: status=0x{status:x}"
        )));
    }
    Ok(())
}

/// Set an Android system property via `/dev/socket/property_service` (Bionic
/// `PROP_MSG_SETPROP2` protocol). Off-device (no Android runtime and no property_service socket)
/// the value is recorded in a bounded simulated store for tests. On Android, failures are
/// PROPAGATED — nothing is ever simulated there.
pub async fn set_property(name: &str, value: &str) -> io::Result<()> {
    validate_property(name, value)?;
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
        Err(e) => return Err(io::Error::other(e)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_prevalidation_matches_bionic_limits() {
        assert!(validate_property("", "1").is_err());
        assert!(validate_property("foo\0bar", "1").is_err());
        assert!(validate_property("service.adb.root", "1\0").is_err());
        assert!(validate_property("service.adb.tcp.port", &"x".repeat(91)).is_ok());
        assert!(validate_property("service.adb.tcp.port", &"x".repeat(92)).is_err());
        // `ro.*` properties allow values >= 92 bytes (Android API 26+ long properties).
        assert!(validate_property("ro.build.fingerprint", &"x".repeat(160)).is_ok());
    }
}

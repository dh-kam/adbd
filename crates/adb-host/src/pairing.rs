use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use adb_proto::pairing::{
    PAIRING_EXPORTED_KEY_LABEL, PAIRING_EXPORTED_KEY_SIZE, PeerInfo, PeerInfoType, Spake2Role,
    exchange_pairing_over_tls,
};
use adb_proto::proto::{AdbKnownHosts, HostInfo};
use adb_proto::{AdbKeyPair, AdbTlsIdentity, make_adb_client_tls_config};
use prost::Message;
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::error::{HostError, Result};

const PAIRING_TIMEOUT: Duration = Duration::from_secs(15);

static KNOWN_HOSTS_LOCK: Mutex<()> = Mutex::new(());
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Perform AOSP Android 11+ wireless pairing (TLS 1.3 + SPAKE2-Ed25519 + AES-128-GCM `PeerInfo`)
/// against a remote pairing endpoint `<host:port>` using the given pairing code.
///
/// Returns the remote device's `PeerInfo` (containing the paired `ADB_DEVICE_GUID`).
pub async fn pair_device(
    target_addr: &str,
    pairing_code: &str,
    keypair: Option<Arc<AdbKeyPair>>,
    user_host: &str,
) -> Result<PeerInfo> {
    let user_host_owned = user_host.to_string();
    let (tls_cfg, our_info) = tokio::task::spawn_blocking(move || -> Result<_> {
        let kp = match keypair {
            Some(k) => k,
            None => Arc::new(AdbKeyPair::load_or_create_default()?),
        };
        let identity = AdbTlsIdentity::from_keypair(&kp)?;
        let tls_cfg = make_adb_client_tls_config(&identity, None, true)?;
        let pubkey_line = kp.to_public_key(&user_host_owned).to_android_pubkey_line()?;
        Ok((tls_cfg, PeerInfo::rsa_pubkey(pubkey_line)))
    })
    .await
    .map_err(|e| HostError::Other(format!("pairing setup task failed: {e}")))??;

    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let domain = rustls::pki_types::ServerName::try_from("localhost".to_string())
        .map_err(|e| HostError::Other(format!("invalid TLS server name: {e}")))?
        .to_owned();

    let peer_info = tokio::time::timeout(PAIRING_TIMEOUT, async {
        let tcp = TcpStream::connect(target_addr).await?;
        let _ = tcp.set_nodelay(true);

        let mut tls_stream = connector.connect(domain, tcp).await?;

        let mut exported = [0u8; PAIRING_EXPORTED_KEY_SIZE];
        tls_stream
            .get_ref()
            .1
            .export_keying_material(&mut exported, PAIRING_EXPORTED_KEY_LABEL, None)
            .map_err(|e| HostError::Other(format!("TLS export_keying_material failed: {e}")))?;

        let mut combined = Vec::with_capacity(pairing_code.len() + exported.len());
        combined.extend_from_slice(pairing_code.as_bytes());
        combined.extend_from_slice(&exported);

        debug!(%target_addr, "executing SPAKE2 + PeerInfo wireless pairing exchange");
        let peer_info = exchange_pairing_over_tls(
            &mut tls_stream,
            Spake2Role::Client,
            &combined,
            &our_info,
        )
        .await?;

        Ok::<PeerInfo, HostError>(peer_info)
    })
    .await
    .map_err(|_| HostError::Other(format!("wireless pairing with {target_addr} timed out")))??;

    if peer_info.info_type != PeerInfoType::AdbDeviceGuid {
        return Err(HostError::Other(format!(
            "unexpected pairing PeerInfo type {:?} (expected AdbDeviceGuid)",
            peer_info.info_type
        )));
    }

    info!(
        %target_addr,
        guid = %peer_info.data,
        "wireless pairing succeeded"
    );
    let guid = peer_info.data.trim_end_matches('\0').to_string();
    if !guid.is_empty() {
        let guid_for_io = guid.clone();
        match tokio::task::spawn_blocking(move || add_known_host(&guid_for_io)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("failed to record paired device {guid}: {e}"),
            Err(e) => tracing::warn!("failed to join known-hosts write task for {guid}: {e}"),
        }
    }
    Ok(peer_info)
}

/// `~/.android/adb_known_hosts.pb` (AOSP `adb.proto.AdbKnownHosts`).
pub fn known_hosts_path() -> Option<std::path::PathBuf> {
    adb_proto::auth::default_adbkey_path()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("adb_known_hosts.pb")))
}

/// Decode `AdbKnownHosts` using `prost::Message` (properly skips unknown protobuf fields/wire types).
fn parse_known_hosts(buf: &[u8]) -> std::result::Result<Vec<String>, prost::DecodeError> {
    let msg = AdbKnownHosts::decode(buf)?;
    Ok(msg.host_infos.into_iter().map(|h| h.guid).collect())
}

fn encode_known_hosts(guids: &[String]) -> Vec<u8> {
    let msg = AdbKnownHosts {
        host_infos: guids
            .iter()
            .cloned()
            .map(|guid| HostInfo { guid })
            .collect(),
    };
    msg.encode_to_vec()
}

/// Raw `adb_known_hosts.pb` contents (empty if missing), for `host:list-mdns-known-hosts`.
pub fn known_hosts_file_bytes() -> Vec<u8> {
    known_hosts_path()
        .and_then(|p| std::fs::read(p).ok())
        .unwrap_or_default()
}

/// Paired device GUIDs (AOSP `adb_wifi_is_known_host`).
pub fn known_hosts() -> Vec<String> {
    known_hosts_path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| parse_known_hosts(&b).ok())
        .unwrap_or_default()
}

/// Remember a paired device GUID so mDNS auto-connect may reconnect to it.
pub fn add_known_host(guid: &str) -> std::io::Result<()> {
    let Some(path) = known_hosts_path() else {
        return Ok(());
    };
    add_known_host_at(&path, guid)
}

/// Atomically add `guid` to an `AdbKnownHosts` protobuf file at `path`.
pub(crate) fn add_known_host_at(path: &Path, guid: &str) -> std::io::Result<()> {
    let _guard = KNOWN_HOSTS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut guids = match std::fs::read(path) {
        Ok(bytes) => parse_known_hosts(&bytes).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("corrupt adb_known_hosts.pb (refusing to overwrite): {e}"),
            )
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    if guids.iter().any(|g| g == guid) {
        return Ok(());
    }
    guids.push(guid.to_string());
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)?;
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("adb_known_hosts.pb"),
        std::process::id(),
        seq
    );
    let tmp = path.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&encode_known_hosts(&guids))?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hosts_roundtrip_and_unknown_wire_fields_preserved_parsing() {
        let g = vec!["adb-ABC-1a2b3c".to_string(), "adb-XYZ-000000".to_string()];
        let mut encoded = encode_known_hosts(&g);
        assert_eq!(parse_known_hosts(&encoded).unwrap(), g);

        // Prepend an unknown varint field (field 99, wire type 0, value 1) before the valid entries.
        // The old hand-rolled parser stopped on wire type 0 and dropped every subsequent host!
        let mut with_unknown = vec![0x98, 0x06, 0x01];
        with_unknown.append(&mut encoded);
        assert_eq!(parse_known_hosts(&with_unknown).unwrap(), g);
    }

    #[test]
    fn add_known_host_at_is_concurrent_safe_and_preserves_existing() {
        let dir = std::env::temp_dir().join(format!(
            "radb_known_hosts_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("adb_known_hosts.pb");

        let mut threads = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            threads.push(std::thread::spawn(move || {
                add_known_host_at(&p, &format!("adb-DEV-{i}")).unwrap();
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        let got = parse_known_hosts(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(got.len(), 8);
        for i in 0..8 {
            assert!(got.contains(&format!("adb-DEV-{i}")));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

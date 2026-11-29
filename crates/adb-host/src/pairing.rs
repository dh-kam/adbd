use std::sync::Arc;
use std::time::Duration;

use adb_proto::pairing::{
    PAIRING_EXPORTED_KEY_LABEL, PAIRING_EXPORTED_KEY_SIZE, PeerInfo, Spake2Role,
    exchange_pairing_over_tls,
};
use adb_proto::{AdbKeyPair, AdbTlsIdentity, make_adb_client_tls_config};
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::error::{HostError, Result};

const PAIRING_TIMEOUT: Duration = Duration::from_secs(15);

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
    let kp = match keypair {
        Some(k) => k,
        None => Arc::new(AdbKeyPair::load_or_create_default()?),
    };
    let identity = AdbTlsIdentity::from_keypair(&kp)?;
    let tls_cfg = make_adb_client_tls_config(&identity, None, true)?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let domain = rustls::pki_types::ServerName::try_from("localhost".to_string())
        .map_err(|e| HostError::Other(format!("invalid TLS server name: {e}")))?
        .to_owned();

    let pubkey_line = kp.to_public_key(user_host).to_android_pubkey_line()?;
    let our_info = PeerInfo::rsa_pubkey(pubkey_line);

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

    info!(
        %target_addr,
        guid = %peer_info.data,
        "wireless pairing succeeded"
    );
    let guid = String::from_utf8_lossy(peer_info.data.as_ref())
        .trim_end_matches('\0')
        .to_string();
    if !guid.is_empty()
        && let Err(e) = add_known_host(&guid)
    {
        tracing::warn!("failed to record paired device {guid}: {e}");
    }
    Ok(peer_info)
}

/// `~/.android/adb_known_hosts.pb` (AOSP `adb.proto.AdbKnownHosts`).
pub fn known_hosts_path() -> Option<std::path::PathBuf> {
    adb_proto::auth::default_adbkey_path()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("adb_known_hosts.pb")))
}

/// Parse `AdbKnownHosts { repeated HostInfo host_infos = 1; } HostInfo { string guid = 1; }`.
fn parse_known_hosts(buf: &[u8]) -> Vec<String> {
    fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let c = *b.get(*i)?;
            *i += 1;
            v |= u64::from(c & 0x7f) << shift;
            if c & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    fn fields(b: &[u8]) -> Vec<(u64, &[u8])> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let Some(key) = varint(b, &mut i) else { break };
            if key & 7 != 2 {
                break;
            }
            let Some(len) = varint(b, &mut i) else { break };
            let Some(end) = i.checked_add(len as usize).filter(|&e| e <= b.len()) else {
                break;
            };
            out.push((key >> 3, &b[i..end]));
            i = end;
        }
        out
    }
    fields(buf)
        .into_iter()
        .filter(|(f, _)| *f == 1)
        .flat_map(|(_, info)| fields(info))
        .filter(|(f, _)| *f == 1)
        .map(|(_, g)| String::from_utf8_lossy(g).into_owned())
        .collect()
}

fn encode_known_hosts(guids: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for g in guids {
        let mut info = vec![0x0a];
        info.extend(prost_len(g.len()));
        info.extend_from_slice(g.as_bytes());
        out.push(0x0a);
        out.extend(prost_len(info.len()));
        out.extend(info);
    }
    out
}

fn prost_len(mut n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            v.push(b);
            return v;
        }
        v.push(b | 0x80);
    }
}

/// Raw `adb_known_hosts.pb` contents (empty if missing), for `host:list-mdns-known-hosts`.
pub fn known_hosts_file_bytes() -> Vec<u8> {
    known_hosts_path().and_then(|p| std::fs::read(p).ok()).unwrap_or_default()
}

/// Paired device GUIDs (AOSP `adb_wifi_is_known_host`).
pub fn known_hosts() -> Vec<String> {
    known_hosts_path()
        .and_then(|p| std::fs::read(p).ok())
        .map(|b| parse_known_hosts(&b))
        .unwrap_or_default()
}

/// Remember a paired device GUID so mDNS auto-connect may reconnect to it.
pub fn add_known_host(guid: &str) -> std::io::Result<()> {
    let Some(path) = known_hosts_path() else {
        return Ok(());
    };
    let mut guids = known_hosts();
    if guids.iter().any(|g| g == guid) {
        return Ok(());
    }
    guids.push(guid.to_string());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("pb.tmp");
    std::fs::write(&tmp, encode_known_hosts(&guids))?;
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    #[test]
    fn known_hosts_roundtrip() {
        let g = vec!["adb-ABC-1a2b3c".to_string(), "adb-XYZ-000000".to_string()];
        assert_eq!(super::parse_known_hosts(&super::encode_known_hosts(&g)), g);
    }
}

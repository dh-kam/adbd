use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use adb_proto::pairing::{
    PAIRING_EXPORTED_KEY_LABEL, PAIRING_EXPORTED_KEY_SIZE, PairingPacketType, PeerInfo,
    PeerInfoType, Spake2Role, negotiate_pairing_cipher, read_pairing_packet,
    send_encrypted_peer_info,
};
use adb_proto::{AdbKeyPair, AdbPublicKey, AdbTlsIdentity, make_adb_server_tls_config};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tracing::{debug, error, info, warn};

pub const MAX_PAIRING_FAILED_ATTEMPTS: u32 = 5;
/// Maximum number of pairing connections handled concurrently. Extra connections are
/// closed immediately (never queued), so junk connections cannot stall legitimate pairing
/// for long. The wrong-PIN lockout is enforced independently and atomically (see below).
pub const MAX_CONCURRENT_PAIRING_CONNECTIONS: usize = 8;
const PAIRING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
struct PairingPinState {
    active_pin: Option<String>,
    failed_attempts: u32,
}

/// Manages Android 11+ wireless pairing state (TLS 1.3 + SPAKE2 + AES-128-GCM `PeerInfo`)
/// with atomic wrong-PIN lockout enforcement and live integration with `adbd`'s
/// `authorized_keys`.
///
/// Lockout semantics: only a *wrong PIN* (the client's encrypted `PeerInfo` fails AES-GCM
/// authentication under the SPAKE2-derived key) counts as a failed attempt. TLS errors,
/// EOFs, timeouts and other junk connections never count. The decryption + counter update
/// happen atomically under the PIN-state lock, so concurrent connections can never test more
/// than `MAX_PAIRING_FAILED_ATTEMPTS` guesses before the PIN is invalidated.
#[derive(Clone)]
pub struct PairingManager {
    pin_state: Arc<Mutex<PairingPinState>>,
    /// Bounds the number of concurrent pairing connections (`try_acquire`; never waits).
    attempt_gate: Arc<Semaphore>,
    pub trusted_peers: Arc<Mutex<Vec<String>>>,
    pub authorized_keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    pub device_guid: String,
    identity: Arc<Mutex<Option<AdbTlsIdentity>>>,
    /// Optional `adb_keys` file to which newly paired keys are durably appended.
    keys_file: Option<PathBuf>,
}

impl Default for PairingManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingManager {
    pub fn new() -> Self {
        Self::with_authorized_keys(Arc::new(RwLock::new(Vec::new())), "adb-radbd-device")
    }

    pub fn with_authorized_keys(
        authorized_keys: Arc<RwLock<Vec<AdbPublicKey>>>,
        device_guid: impl Into<String>,
    ) -> Self {
        Self {
            pin_state: Arc::new(Mutex::new(PairingPinState::default())),
            attempt_gate: Arc::new(Semaphore::new(MAX_CONCURRENT_PAIRING_CONNECTIONS)),
            trusted_peers: Arc::new(Mutex::new(Vec::new())),
            authorized_keys,
            device_guid: device_guid.into(),
            identity: Arc::new(Mutex::new(None)),
            keys_file: None,
        }
    }

    /// Persist newly paired public keys by appending them (atomically, mode 0600) to `path`.
    pub fn with_keys_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.keys_file = Some(path.into());
        self
    }

    /// Pre-configure the server TLS identity (derived from `AdbKeyPair`).
    pub async fn set_identity(&self, identity: AdbTlsIdentity) {
        *self.identity.lock().await = Some(identity);
    }

    async fn get_or_create_identity(&self) -> std::io::Result<AdbTlsIdentity> {
        let mut guard = self.identity.lock().await;
        if let Some(ref id) = *guard {
            return Ok(id.clone());
        }
        let kp = AdbKeyPair::generate().map_err(|e| std::io::Error::other(e.to_string()))?;
        let id = AdbTlsIdentity::from_keypair(&kp)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        *guard = Some(id.clone());
        Ok(id)
    }

    /// Set or update the 6-digit numeric pairing PIN and reset failure counter.
    pub async fn set_pin(&self, pin: impl Into<String>) {
        let mut st = self.pin_state.lock().await;
        st.active_pin = Some(pin.into());
        st.failed_attempts = 0;
    }

    /// Check whether a peer identifier (exact key comment, SHA-256 fingerprint, or AOSP
    /// `<base64> <comment>` public key line) is trusted. Exact matches only; an empty marker
    /// never matches.
    pub async fn is_trusted(&self, peer_marker: &str) -> bool {
        let marker = peer_marker.trim();
        if marker.is_empty() {
            return false;
        }
        if self.trusted_peers.lock().await.iter().any(|p| !p.is_empty() && p == marker) {
            return true;
        }
        self.authorized_keys.read().await.iter().any(|k| {
            (!k.comment().is_empty() && k.comment() == marker)
                || k.fingerprint_sha256().is_ok_and(|fp| fp == marker)
                || k.to_android_pubkey_line().is_ok_and(|line| {
                    line == marker || line.split_whitespace().next() == Some(marker)
                })
        })
    }

    pub async fn add_trusted_key(&self, key: AdbPublicKey) {
        {
            let mut peers = self.trusted_peers.lock().await;
            if !key.comment().is_empty() && !peers.iter().any(|p| p == key.comment()) {
                peers.push(key.comment().to_string());
            }
            if let Ok(fp) = key.fingerprint_sha256()
                && !peers.contains(&fp)
            {
                peers.push(fp);
            }
        }
        let mut keys = self.authorized_keys.write().await;
        if !keys
            .iter()
            .any(|existing| existing.rsa_public_key() == key.rsa_public_key())
        {
            keys.push(key);
        }
    }

    /// Append `key` to the configured keys file (if any): read existing content, append the
    /// key line, write a 0600 temp file in the same directory, fsync, and atomically rename.
    async fn persist_key(&self, key: &AdbPublicKey) -> std::io::Result<()> {
        let Some(path) = self.keys_file.clone() else {
            return Ok(());
        };
        let line = key
            .to_android_pubkey_line()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        tokio::task::spawn_blocking(move || append_key_line_atomic(&path, &line))
            .await
            .map_err(std::io::Error::other)?
    }
}

/// Atomically append an AOSP public key line to `path` (no-op if the key is already present).
fn append_key_line_atomic(path: &Path, line: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let key_b64 = line.split_whitespace().next().unwrap_or_default();
    if !key_b64.is_empty()
        && content
            .lines()
            .any(|l| l.split_whitespace().next() == Some(key_b64))
    {
        return Ok(());
    }
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(line);
    content.push('\n');

    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad keys path"))?
        .to_string_lossy()
        .into_owned();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));

    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Why a pairing attempt ended unsuccessfully.
enum PairingFailure {
    /// Wrong PIN (already counted against the lockout under the PIN-state lock).
    WrongPin,
    /// Anything else (TLS error, EOF, protocol error, PIN rotated/locked meanwhile).
    Other(String),
}

/// Runs the upstream-compatible Android 11+ Wireless Pairing Service (TLS 1.3 + SPAKE2 + AES-128-GCM).
pub async fn run_pairing_service(
    listener: TcpListener,
    manager: PairingManager,
) -> Result<(), std::io::Error> {
    let identity = manager.get_or_create_identity().await?;
    // AOSP pairing clients are not required to present a client certificate.
    let tls_cfg = make_adb_server_tls_config(&identity, false, true)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);

    info!(
        addr = %listener.local_addr()?,
        "adb wireless pairing service (TLS 1.3 + SPAKE2) listening"
    );

    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(res) => res,
            Err(e) => {
                error!("pairing accept error: {e}");
                if matches!(e.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE)) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                continue;
            }
        };

        // Bound concurrency without queueing: extra connections are closed immediately and
        // never count as failed attempts.
        let Ok(permit) = manager.attempt_gate.clone().try_acquire_owned() else {
            debug!(peer = %peer_addr, "pairing rejected: too many concurrent pairing connections");
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);

        let mgr = manager.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;

            let active_pin = {
                let st = mgr.pin_state.lock().await;
                if st.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS {
                    warn!(peer = %peer_addr, "pairing rejected: locked out");
                    return;
                }
                match st.active_pin.clone() {
                    Some(p) => p,
                    None => {
                        debug!(peer = %peer_addr, "pairing rejected: no active PIN");
                        return;
                    }
                }
            };

            let outcome = tokio::time::timeout(PAIRING_HANDSHAKE_TIMEOUT, async {
                let mut tls_stream = acceptor
                    .accept(stream)
                    .await
                    .map_err(|e| PairingFailure::Other(format!("TLS handshake failed: {e}")))?;

                let mut exported = [0u8; PAIRING_EXPORTED_KEY_SIZE];
                tls_stream
                    .get_ref()
                    .1
                    .export_keying_material(&mut exported, PAIRING_EXPORTED_KEY_LABEL, None)
                    .map_err(|e| {
                        PairingFailure::Other(format!("TLS export_keying_material failed: {e}"))
                    })?;

                let mut combined = Vec::with_capacity(active_pin.len() + exported.len());
                combined.extend_from_slice(active_pin.as_bytes());
                combined.extend_from_slice(&exported);

                let mut cipher =
                    negotiate_pairing_cipher(&mut tls_stream, Spake2Role::Server, &combined)
                        .await
                        .map_err(|e| {
                            PairingFailure::Other(format!("SPAKE2 negotiation failed: {e}"))
                        })?;

                // Read the client's encrypted PeerInfo frame (I/O errors / EOF don't count).
                let peer_enc = read_pairing_packet(&mut tls_stream, PairingPacketType::PeerInfo)
                    .await
                    .map_err(|e| PairingFailure::Other(format!("PeerInfo read failed: {e}")))?;

                // Atomically: verify the PIN is still the active one and not locked out, try to
                // decrypt (= test the PIN guess), and account for a wrong PIN. Holding the lock
                // across decryption guarantees at most MAX_PAIRING_FAILED_ATTEMPTS guesses even
                // with many concurrent connections. On success the single-use PIN is consumed.
                let peer_plain = {
                    let mut st = mgr.pin_state.lock().await;
                    if st.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS
                        || st.active_pin.as_deref() != Some(active_pin.as_str())
                    {
                        return Err(PairingFailure::Other(
                            "PIN changed, consumed or locked out during handshake".into(),
                        ));
                    }
                    match cipher.decrypt(&peer_enc) {
                        Ok(plain) => {
                            st.failed_attempts = 0;
                            st.active_pin = None;
                            plain
                        }
                        Err(e) => {
                            st.failed_attempts += 1;
                            warn!(
                                peer = %peer_addr,
                                failures = st.failed_attempts,
                                "wireless pairing failed: wrong PIN (PeerInfo decryption failed: {e})"
                            );
                            if st.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS {
                                st.active_pin = None;
                                warn!("pairing PIN invalidated after reaching maximum failure limit");
                            }
                            return Err(PairingFailure::WrongPin);
                        }
                    }
                };

                let peer_info = PeerInfo::decode(&peer_plain)
                    .map_err(|e| PairingFailure::Other(format!("invalid PeerInfo: {e}")))?;
                if peer_info.info_type != PeerInfoType::AdbRsaPubKey {
                    return Err(PairingFailure::Other(format!(
                        "expected ADB_RSA_PUB_KEY PeerInfo, got {:?}",
                        peer_info.info_type
                    )));
                }

                let pubkey = AdbPublicKey::parse(&peer_info.data).map_err(|e| {
                    PairingFailure::Other(format!("invalid peer RSA public key in PeerInfo: {e}"))
                })?;

                // Commit key BEFORE replying with the server DeviceGuid so the client's key is
                // trusted by the time the client reports success.
                let comment = pubkey.comment().to_string();
                if let Err(e) = mgr.persist_key(&pubkey).await {
                    warn!(peer = %peer_addr, "failed to persist paired key: {e}");
                }
                mgr.add_trusted_key(pubkey).await;

                let our_info = PeerInfo::device_guid(&mgr.device_guid);
                send_encrypted_peer_info(&mut tls_stream, &mut cipher, &our_info)
                    .await
                    .map_err(|e| {
                        PairingFailure::Other(format!("failed to send server PeerInfo: {e}"))
                    })?;

                Ok::<String, PairingFailure>(comment)
            })
            .await;

            match outcome {
                Ok(Ok(comment)) => {
                    info!(peer = %peer_addr, %comment, "wireless SPAKE2 pairing succeeded");
                }
                Ok(Err(PairingFailure::WrongPin)) => {}
                Ok(Err(PairingFailure::Other(reason))) => {
                    debug!(peer = %peer_addr, %reason, "pairing connection aborted (not counted)");
                }
                Err(_) => {
                    debug!(peer = %peer_addr, "pairing timed out (not counted)");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn is_trusted_requires_exact_match() {
        let mgr = PairingManager::new();
        let kp = AdbKeyPair::generate().unwrap();
        mgr.add_trusted_key(kp.to_public_key("alice@host")).await;
        assert!(mgr.is_trusted("alice@host").await);
        assert!(!mgr.is_trusted("alice").await);
        assert!(!mgr.is_trusted("host").await);
        assert!(!mgr.is_trusted("").await);
        assert!(!mgr.is_trusted("   ").await);
        let fp = kp.to_public_key("x").fingerprint_sha256().unwrap();
        assert!(mgr.is_trusted(&fp).await);
        assert!(!mgr.is_trusted(&fp[..10]).await);
    }

    #[test]
    fn keys_file_append_is_atomic_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("radbd_pair_keys_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("adb_keys");
        std::fs::write(&path, "EXISTING existing@host").unwrap();

        let k1 = AdbKeyPair::generate().unwrap().to_public_key("k1@host");
        let line = k1.to_android_pubkey_line().unwrap();
        append_key_line_atomic(&path, &line).unwrap();
        append_key_line_atomic(&path, &line).unwrap(); // dedup
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, format!("EXISTING existing@host\n{line}\n"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let parsed = AdbPublicKey::parse_authorized_keys_file(&content);
        assert!(parsed.iter().any(|k| k.comment() == "k1@host"));
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

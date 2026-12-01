use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use adb_proto::pairing::{
    PAIRING_EXPORTED_KEY_LABEL, PAIRING_EXPORTED_KEY_SIZE, PairingPacketType, PeerInfo,
    PeerInfoType, Spake2Role, negotiate_pairing_cipher, read_pairing_packet,
    send_encrypted_peer_info,
};
use adb_proto::{AdbKeyPair, AdbPublicKey, AdbTlsIdentity, make_adb_server_tls_config};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

pub const MAX_PAIRING_FAILED_ATTEMPTS: u32 = 5;
/// Maximum number of pairing connections handled concurrently. Extra connections are
/// closed immediately (never queued), so junk connections cannot stall legitimate pairing
/// for long. The wrong-PIN lockout is enforced independently and atomically (see below).
pub const MAX_CONCURRENT_PAIRING_CONNECTIONS: usize = 16;
const PAIRING_TLS_TIMEOUT: Duration = Duration::from_secs(5);
const PAIRING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time-to-live for an active pairing PIN before it automatically expires (M-08).
pub const PAIRING_PIN_TTL: Duration = Duration::from_secs(300);

/// Serializes read-modify-write atomic updates to `adb_keys` so concurrent pairing
/// completions cannot lose each other's appended key (M-08).
static KEYS_FILE_LOCK: StdMutex<()> = StdMutex::new(());
static KEYS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct PairingPinState {
    active_pin: Option<Zeroizing<String>>,
    pin_set_at: Option<Instant>,
    failed_attempts: u32,
}

impl PairingPinState {
    fn is_expired(&self) -> bool {
        self.pin_set_at
            .is_some_and(|set_at| set_at.elapsed() >= PAIRING_PIN_TTL)
    }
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

    /// Set or update the 6-digit numeric pairing PIN, starting its TTL window and resetting
    /// the failure counter.
    pub async fn set_pin(&self, pin: impl Into<String>) {
        let mut st = self.pin_state.lock().await;
        st.active_pin = Some(Zeroizing::new(pin.into()));
        st.pin_set_at = Some(Instant::now());
        st.failed_attempts = 0;
    }

    /// Cryptographic trust check: returns `true` iff `key`'s RSA public modulus/exponent is
    /// authorized (never matches attacker-controlled comments).
    pub async fn is_key_trusted(&self, key: &AdbPublicKey) -> bool {
        if self
            .authorized_keys
            .read()
            .await
            .iter()
            .any(|existing| existing.rsa_public_key() == key.rsa_public_key())
        {
            return true;
        }
        if let Some(ref path) = self.keys_file {
            let path = path.clone();
            if let Ok(Ok(disk_keys)) =
                tokio::task::spawn_blocking(move || AdbPublicKey::load_authorized_keys_file(&path))
                    .await
            {
                return disk_keys
                    .iter()
                    .any(|existing| existing.rsa_public_key() == key.rsa_public_key());
            }
        }
        false
    }

    /// Diagnostic / test helper: check whether a peer marker (exact key comment, SHA-256
    /// fingerprint, or AOSP `<base64> <comment>` public key line) has been paired/trusted.
    /// Do NOT use for authorization decisions (use `is_key_trusted` / RSA signature check).
    pub async fn is_trusted(&self, peer_marker: &str) -> bool {
        let marker = peer_marker.trim();
        if marker.is_empty() || marker.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return false;
        }
        if self
            .trusted_peers
            .lock()
            .await
            .iter()
            .any(|p| !p.is_empty() && p == marker)
        {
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

    /// Record diagnostic peer metadata without pinning the key in `authorized_keys` (used
    /// when the key is durably persisted to `keys_file` so disk revocation works cleanly).
    async fn record_trusted_peer(&self, key: &AdbPublicKey) {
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

    pub async fn add_trusted_key(&self, key: AdbPublicKey) {
        self.record_trusted_peer(&key).await;
        let mut keys = self.authorized_keys.write().await;
        if !keys
            .iter()
            .any(|existing| existing.rsa_public_key() == key.rsa_public_key())
        {
            keys.push(key);
        }
    }

    /// Append `key` to the configured keys file (if any): read existing content, append the
    /// key line, write a temp file in the same directory preserving Android `0o640` or using
    /// `0o600`, fsync, and atomically rename.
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

    let _lock = KEYS_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Preserve Android's `0o640` (`system:shell` `/data/misc/adb/adb_keys`) when the existing
    // file is strictly non-world-accessible and non-group-writable; otherwise tighten to `0o600`.
    let target_mode = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to follow symlink for adb_keys",
                ));
            }
            let m = meta.permissions().mode() & 0o777;
            if (m & 0o027) == 0 && (m & 0o040) != 0 {
                0o640
            } else {
                0o600
            }
        }
        Err(_) => 0o600,
    };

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

    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad keys path"))?
        .to_string_lossy()
        .into_owned();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = KEYS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{file_name}.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));

    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(target_mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(target_mode))?;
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
                let mut st = mgr.pin_state.lock().await;
                if st.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS {
                    warn!(peer = %peer_addr, "pairing rejected: locked out");
                    return;
                }
                if st.is_expired() {
                    st.active_pin = None;
                    st.pin_set_at = None;
                    warn!(peer = %peer_addr, "pairing rejected: PIN expired");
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
                let mut tls_stream =
                    tokio::time::timeout(PAIRING_TLS_TIMEOUT, acceptor.accept(stream))
                        .await
                        .map_err(|_| PairingFailure::Other("TLS handshake timed out".into()))?
                        .map_err(|e| PairingFailure::Other(format!("TLS handshake failed: {e}")))?;

                let mut exported = Zeroizing::new([0u8; PAIRING_EXPORTED_KEY_SIZE]);
                tls_stream
                    .get_ref()
                    .1
                    .export_keying_material(&mut exported[..], PAIRING_EXPORTED_KEY_LABEL, None)
                    .map_err(|e| {
                        PairingFailure::Other(format!("TLS export_keying_material failed: {e}"))
                    })?;

                let mut combined = Zeroizing::new(Vec::with_capacity(active_pin.len() + exported.len()));
                combined.extend_from_slice(active_pin.as_bytes());
                combined.extend_from_slice(&exported[..]);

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

                // Atomically: verify the PIN is still the active one, unexpired, and not locked
                // out, try to decrypt (= test the PIN guess), and account for a wrong PIN.
                // Holding the lock across decryption guarantees at most
                // MAX_PAIRING_FAILED_ATTEMPTS guesses even with many concurrent connections.
                // On success the single-use PIN is consumed.
                let peer_plain = {
                    let mut st = mgr.pin_state.lock().await;
                    if st.is_expired() {
                        st.active_pin = None;
                        st.pin_set_at = None;
                        return Err(PairingFailure::Other("PIN expired during handshake".into()));
                    }
                    if st.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS
                        || st.active_pin.as_deref().map(String::as_str)
                            != Some(active_pin.as_str())
                    {
                        return Err(PairingFailure::Other(
                            "PIN changed, consumed or locked out during handshake".into(),
                        ));
                    }
                    match cipher.decrypt(&peer_enc) {
                        Ok(plain) => {
                            st.failed_attempts = 0;
                            st.active_pin = None;
                            st.pin_set_at = None;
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
                                st.pin_set_at = None;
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

                let pubkey = AdbPublicKey::parse_android_wire(&peer_info.data).map_err(|e| {
                    PairingFailure::Other(format!("invalid peer RSA public key in PeerInfo: {e}"))
                })?;

                // Commit key BEFORE replying with the server DeviceGuid so the client's key is
                // trusted by the time the client reports success. When a durable `keys_file` is
                // configured and persistence succeeds, do NOT pin the key in `in_memory`
                // `authorized_keys`: `adbd` dynamically reloads `keys_file`, so removing the
                // key from disk immediately revokes it (C-08).
                let comment = pubkey.comment().to_string();
                let persisted = if mgr.keys_file.is_some() {
                    match mgr.persist_key(&pubkey).await {
                        Ok(()) => true,
                        Err(e) => {
                            warn!(peer = %peer_addr, "failed to persist paired key: {e}");
                            false
                        }
                    }
                } else {
                    false
                };
                if persisted {
                    mgr.record_trusted_peer(&pubkey).await;
                } else {
                    mgr.add_trusted_key(pubkey).await;
                }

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

    #[test]
    fn keys_file_preserves_android_0640_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("radbd_pair_0640_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("adb_keys");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        let k1 = AdbKeyPair::generate().unwrap().to_public_key("k1@host");
        let line = k1.to_android_pubkey_line().unwrap();
        append_key_line_atomic(&path, &line).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640, "existing Android 0640 mode must be preserved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn is_key_trusted_ignores_comment_spoofing_and_checks_disk() {
        let dir = std::env::temp_dir().join(format!("radbd_pair_trust_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("adb_keys");

        let kp1 = AdbKeyPair::generate().unwrap();
        let kp2 = AdbKeyPair::generate().unwrap();
        let k1 = kp1.to_public_key("alice@host");
        let k2_same_comment = kp2.to_public_key("alice@host");

        let mgr = PairingManager::new().with_keys_file(&path);
        mgr.persist_key(&k1).await.unwrap();
        assert!(mgr.is_key_trusted(&k1).await);
        assert!(
            !mgr.is_key_trusted(&k2_same_comment).await,
            "different RSA key with same comment must NOT be trusted"
        );
        // Deleting the file immediately revokes k1 (C-08).
        std::fs::remove_file(&path).unwrap();
        assert!(!mgr.is_key_trusted(&k1).await);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

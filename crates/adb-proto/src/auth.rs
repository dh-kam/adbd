use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, LineEnding};
use rsa::signature::hazmat::PrehashVerifier;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{ProtoError, Result};

const RSA_KEY_BITS: usize = 2048;
const MAX_RSA_KEY_BITS: usize = 4096;
const MAX_PEM_FILE_BYTES: u64 = 64 * 1024;
const MAX_PEM_BLOCK_LINES: usize = 64;
const MAX_PEM_BLOCK_BYTES: usize = 16 * 1024;
const MODULUS_BYTES: usize = RSA_KEY_BITS / 8; // 256
const ANDROID_PUBKEY_BYTES: usize = 4 + 4 + MODULUS_BYTES + MODULUS_BYTES + 4; // 524
/// Upstream AOSP `TOKEN_SIZE` (20-byte random SHA-1-sized auth challenge).
pub const AUTH_TOKEN_SIZE: usize = 20;

/// Parsed RSA public key compatible with AOSP `adb_keys` / `adbkey.pub` and PEM public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbPublicKey {
    public_key: RsaPublicKey,
    comment: String,
}

impl AdbPublicKey {
    pub fn new(public_key: RsaPublicKey, comment: impl Into<String>) -> Self {
        Self {
            public_key,
            comment: comment.into(),
        }
    }

    pub fn rsa_public_key(&self) -> &RsaPublicKey {
        &self.public_key
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// Parse a public key in any supported format:
    /// 1. AOSP `RSAPublicKey` Base64 format (`<base64> [user@host][\0]`)
    /// 2. PEM SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`)
    /// 3. PEM PKCS#1 RSA public key (`-----BEGIN RSA PUBLIC KEY-----`)
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim_end_matches('\0').trim();
        if trimmed.is_empty() {
            return Err(ProtoError::Auth("empty public key".into()));
        }

        if trimmed.starts_with("-----BEGIN") {
            let pk = RsaPublicKey::from_public_key_pem(trimmed)
                .or_else(|_| RsaPublicKey::from_pkcs1_pem(trimmed))
                .map_err(|e| ProtoError::Auth(format!("failed to parse PEM public key: {e}")))?;
            if pk.n().bits() < RSA_KEY_BITS {
                return Err(ProtoError::Auth(format!(
                    "RSA public key too weak: {} bits (minimum {RSA_KEY_BITS})",
                    pk.n().bits()
                )));
            }
            return Ok(Self {
                public_key: pk,
                comment: String::new(),
            });
        }

        Self::from_android_pubkey_str(trimmed)
    }

    /// Parse AOSP Base64 `RSAPublicKey` line (as found in `adbkey.pub` or `AUTH_RSAPUBLICKEY`).
    /// Strictly rejects embedded newlines, NULs, and ASCII control characters to prevent
    /// multi-key injection into `adb_keys`.
    pub fn from_android_pubkey_str(line: &str) -> Result<Self> {
        let trimmed = line.trim_end_matches('\0').trim();
        if trimmed.chars().any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control()) {
            return Err(ProtoError::Auth(
                "invalid control character or newline in android pubkey line".into(),
            ));
        }
        let mut parts = trimmed.splitn(2, [' ', '\t']);
        let b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProtoError::Auth("missing base64 public key data".into()))?;
        let comment = parts.next().map(|s| s.trim().to_string()).unwrap_or_default();

        let raw = BASE64
            .decode(b64)
            .map_err(|e| ProtoError::Auth(format!("invalid base64 in android pubkey: {e}")))?;
        let pk = decode_android_pubkey_raw(&raw)?;
        Ok(Self {
            public_key: pk,
            comment,
        })
    }

    /// Strictly parse a single-line AOSP wire `AUTH_RSAPUBLICKEY` payload (rejects PEM and
    /// any newlines/control characters).
    pub fn parse_android_wire(input: &str) -> Result<Self> {
        Self::from_android_pubkey_str(input)
    }

    /// Parse all valid public keys from an `adb_keys` file (supports both single-line AOSP
    /// base64 keys and multi-line PEM public key blocks; ignores blanks & `#` comments).
    /// Truncated/unclosed PEM blocks never swallow subsequent valid keys.
    pub fn parse_authorized_keys_file(content: &str) -> Vec<Self> {
        let mut out = Vec::new();
        let mut in_pem = false;
        let mut pem_buf = String::new();
        let mut pem_lines = 0usize;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if in_pem {
                if line.starts_with("-----BEGIN") {
                    // Previous PEM block was never closed; restart with this header.
                    pem_buf.clear();
                    pem_lines = 1;
                    pem_buf.push_str(line);
                    pem_buf.push('\n');
                    continue;
                }
                if line.starts_with("-----END") {
                    pem_buf.push_str(line);
                    pem_buf.push('\n');
                    in_pem = false;
                    if let Ok(pk) = Self::parse(&pem_buf) {
                        out.push(pk);
                    }
                    pem_buf.clear();
                    pem_lines = 0;
                    continue;
                }
                // Check if this line looks like PEM base64 body; if not (e.g. a subsequent
                // single-line AOSP pubkey or `#` comment after a truncated header), abort the
                // unclosed PEM block and fall through to parse this line normally.
                let valid_pem_body = !line.is_empty()
                    && line.len() <= 80
                    && line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=');
                if valid_pem_body
                    && pem_lines < MAX_PEM_BLOCK_LINES
                    && pem_buf.len() + line.len() < MAX_PEM_BLOCK_BYTES
                {
                    pem_buf.push_str(line);
                    pem_buf.push('\n');
                    pem_lines += 1;
                    continue;
                }
                // Unclosed / oversized PEM block: discard and process current line normally.
                in_pem = false;
                pem_buf.clear();
                pem_lines = 0;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("-----BEGIN") {
                in_pem = true;
                pem_buf.clear();
                pem_lines = 1;
                pem_buf.push_str(line);
                pem_buf.push('\n');
                continue;
            }
            if let Ok(pk) = Self::parse(line) {
                out.push(pk);
            }
        }
        out
    }

    /// Load authorized public keys from a file path (e.g. `/data/misc/adb/adb_keys`).
    pub fn load_authorized_keys_file(path: &Path) -> Result<Vec<Self>> {
        let content = std::fs::read_to_string(path)?;
        Ok(Self::parse_authorized_keys_file(&content))
    }

    /// Verify a signature against a 20-byte `AUTH_TOKEN` (RSASSA-PKCS1-v1_5 prehashed SHA-1).
    pub fn verify_token(&self, token: &[u8], signature: &[u8]) -> bool {
        if token.len() != AUTH_TOKEN_SIZE {
            return false;
        }
        let Ok(sig) = Signature::try_from(signature) else {
            return false;
        };
        let verifying_key = VerifyingKey::<Sha1>::new(self.public_key.clone());
        verifying_key.verify_prehash(token, &sig).is_ok()
    }

    /// Encode into AOSP `<base64> <comment>` string (without trailing NUL).
    pub fn to_android_pubkey_line(&self) -> Result<String> {
        let raw = encode_android_pubkey_vec(&self.public_key)?;
        let b64 = BASE64.encode(raw);
        let clean_comment = sanitize_key_comment(&self.comment);
        if clean_comment.is_empty() {
            Ok(b64)
        } else {
            Ok(format!("{b64} {clean_comment}"))
        }
    }

    /// SHA-256 hex fingerprint of the AOSP raw public key encoding.
    pub fn fingerprint_sha256(&self) -> Result<String> {
        let raw = encode_android_pubkey_vec(&self.public_key)?;
        let digest = Sha256::digest(raw);
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }
}

/// ADB RSA-2048 keypair compatible with `~/.android/adbkey` and AOSP `adbd`.
#[derive(Clone)]
pub struct AdbKeyPair {
    private_key: RsaPrivateKey,
}

impl AdbKeyPair {
    /// Generate a new 2048-bit RSA keypair.
    pub fn generate() -> Result<Self> {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, RSA_KEY_BITS)
            .map_err(|e| ProtoError::Auth(format!("failed to generate RSA key: {e}")))?;
        Ok(Self { private_key })
    }

    /// Load a PEM-encoded RSA private key (supports both PKCS#1 and PKCS#8, matching AOSP).
    /// Enforces RSA modulus bounds (`2048..=4096` bits) to reject weak keys and CPU-DoS keys.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let private_key = RsaPrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
            .map_err(|e| ProtoError::Auth(format!("failed to parse ADB private key PEM: {e}")))?;
        let bits = private_key.n().bits();
        if !(RSA_KEY_BITS..=MAX_RSA_KEY_BITS).contains(&bits) {
            return Err(ProtoError::Auth(format!(
                "unsupported RSA private key size: {bits} bits (expected {RSA_KEY_BITS}..={MAX_RSA_KEY_BITS})"
            )));
        }
        Ok(Self { private_key })
    }

    /// Load from file path (e.g. `~/.android/adbkey`), bounding file size to 64 KiB and
    /// zeroizing the PEM buffer on drop.
    pub fn from_file(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_PEM_FILE_BYTES {
            return Err(ProtoError::Auth(format!(
                "private key file too large: {} bytes (max {MAX_PEM_FILE_BYTES})",
                meta.len()
            )));
        }
        let pem = Zeroizing::new(std::fs::read_to_string(path)?);
        Self::from_pem(&pem)
    }

    /// Save private key atomically with `0o600` permissions (no world-readable window) and
    /// atomically write companion `<path>.pub` public key file (never following symlinks).
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        ensure_private_parent_dir(path)?;
        let pem = self
            .private_key
            .to_pkcs1_pem(LineEnding::LF)
            .map_err(|e| ProtoError::Auth(format!("failed to encode PEM: {e}")))?;

        write_file_secure(path, pem.as_bytes(), 0o600, false)?;

        // Also generate companion `.pub` file matching official `adb keygen` (atomic, O_NOFOLLOW).
        let pub_path = PathBuf::from(format!("{}.pub", path.display()));
        if let Ok(pub_line) = self.to_public_key(&default_user_host()).to_android_pubkey_line() {
            let line = format!("{pub_line}\n");
            let _ = write_file_secure(&pub_path, line.as_bytes(), 0o644, false);
        }
        Ok(())
    }

    /// Load `~/.android/adbkey`, generating (strict `0o600`) ONLY when it does not exist — like
    /// AOSP `load_userkey` (`stat()` == ENOENT). Uses atomic non-clobbering creation (`link`) so
    /// concurrent first-run invocations never overwrite each other's newly generated identity.
    pub fn load_or_create_default() -> Result<Self> {
        let path = default_adbkey_path()?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Self::from_file(&path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::generate()?;
                ensure_private_parent_dir(&path)?;
                let pem = key
                    .private_key
                    .to_pkcs1_pem(LineEnding::LF)
                    .map_err(|e| ProtoError::Auth(format!("failed to encode PEM: {e}")))?;
                match write_file_secure(&path, pem.as_bytes(), 0o600, true) {
                    Ok(()) => {
                        let pub_path = PathBuf::from(format!("{}.pub", path.display()));
                        if let Ok(pub_line) =
                            key.to_public_key(&default_user_host()).to_android_pubkey_line()
                        {
                            let line = format!("{pub_line}\n");
                            let _ = write_file_secure(&pub_path, line.as_bytes(), 0o644, false);
                        }
                        Ok(key)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        // Another process won the race to create `~/.android/adbkey`; use theirs.
                        Self::from_file(&path)
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Err(e) => Err(ProtoError::Auth(format!("cannot stat {}: {e}", path.display()))),
        }
    }

    /// Load default `~/.android/adbkey` plus any extra keys configured via `ADB_VENDOR_KEYS`.
    /// Matches AOSP directory filtering (`.adb_key` files only) and deduplicates identical keys.
    pub fn load_all_host_keys() -> Vec<Self> {
        let mut keys: Vec<Self> = Vec::new();
        let mut seen: Vec<(BigUint, BigUint)> = Vec::new();
        let mut push_unique = |k: Self| {
            let pubk = k.public_key();
            let id = (pubk.n().clone(), pubk.e().clone());
            if !seen.contains(&id) {
                seen.push(id);
                keys.push(k);
            }
        };
        if let Ok(default_key) = Self::load_or_create_default() {
            push_unique(default_key);
        }
        if let Ok(vendor) = std::env::var("ADB_VENDOR_KEYS") {
            let sep = if cfg!(windows) { ';' } else { ':' };
            for raw_entry in vendor.split(sep).filter(|s| !s.is_empty()) {
                let p = Path::new(raw_entry);
                if p.is_file() {
                    if let Ok(k) = Self::from_file(p) {
                        push_unique(k);
                    }
                } else if p.is_dir()
                    && let Ok(rd) = std::fs::read_dir(p)
                {
                    let mut paths: Vec<PathBuf> = rd
                        .filter_map(|e| e.ok().map(|x| x.path()))
                        .filter(|x| x.is_file())
                        .collect();
                    paths.sort();
                    for f in paths {
                        // AOSP: `EndsWith(name, ".adb_key")`.
                        if !f
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.ends_with(".adb_key"))
                        {
                            continue;
                        }
                        if let Ok(k) = Self::from_file(&f) {
                            push_unique(k);
                        }
                    }
                }
            }
        }
        keys
    }

    /// Encode private key as PEM string (PKCS#1).
    pub fn to_pem(&self) -> Result<String> {
        self.private_key
            .to_pkcs1_pem(LineEnding::LF)
            .map(|s| s.to_string())
            .map_err(|e| ProtoError::Auth(format!("failed to encode PEM: {e}")))
    }

    pub fn private_key(&self) -> &RsaPrivateKey {
        &self.private_key
    }

    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey::from(&self.private_key)
    }

    pub fn to_public_key(&self, comment: &str) -> AdbPublicKey {
        AdbPublicKey::new(self.public_key(), comment)
    }

    /// Sign the 20-byte `AUTH_TOKEN` from `adbd`.
    ///
    /// AOSP `adbd` treats the 20-byte token directly as a pre-computed SHA-1 digest
    /// (RSASSA-PKCS1-v1_5 with SHA-1 DigestInfo prefix, without double-hashing).
    /// Enforces exact 20-byte token length and uses RSA blinding to prevent signing-oracle
    /// and timing side-channel attacks.
    pub fn sign_token(&self, token: &[u8]) -> Result<Vec<u8>> {
        if token.len() != AUTH_TOKEN_SIZE {
            return Err(ProtoError::Auth(format!(
                "invalid AUTH token length: expected {AUTH_TOKEN_SIZE}, got {}",
                token.len()
            )));
        }
        let mut rng = rand::thread_rng();
        let sig = self
            .private_key
            .sign_with_rng(&mut rng, Pkcs1v15Sign::new::<Sha1>(), token)
            .map_err(|e| ProtoError::Auth(format!("failed to sign AUTH token: {e}")))?;
        Ok(sig)
    }

    /// Verify a signature against a 20-byte `AUTH_TOKEN`.
    pub fn verify_token(&self, token: &[u8], signature: &[u8]) -> bool {
        self.to_public_key("").verify_token(token, signature)
    }

    /// Encode public key in AOSP `RSAPublicKey` binary format, Base64-encoded with optional `" user@host\0"`.
    pub fn encode_android_pubkey(&self, user_host: &str) -> Result<Vec<u8>> {
        let raw = encode_android_pubkey_vec(&self.public_key())?;
        let b64 = BASE64.encode(raw);
        let clean = sanitize_key_comment(user_host);
        let mut out = if clean.is_empty() {
            format!("{b64}\0").into_bytes()
        } else {
            format!("{b64} {clean}\0").into_bytes()
        };
        if out.last() != Some(&0) {
            out.push(0);
        }
        Ok(out)
    }
}

fn sanitize_key_comment(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\0' && c != '\r' && c != '\n')
        .collect::<String>()
        .trim()
        .to_string()
}

fn ensure_private_parent_dir(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_file_secure(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    create_only: bool,
) -> std::io::Result<()> {
    use rand::RngCore;
    use std::io::Write;

    let mut rand_suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand_suffix);
    let suffix_hex: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("adbkey");
    let tmp_name = format!(".{file_name}.tmp.{}.{suffix_hex}", std::process::id());
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(mode)) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    if create_only {
        // Atomic non-clobbering install: fails with AlreadyExists if target already exists.
        match std::fs::hard_link(&tmp_path, path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp_path);
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(e)
            }
        }
    } else {
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }
}

fn compute_n0inv_and_rr(n: &BigUint, modulus_bytes: usize) -> Result<(u32, Vec<u8>)> {
    let n_bytes = n.to_bytes_le();
    if n_bytes.len() > modulus_bytes {
        return Err(ProtoError::Auth(format!(
            "unsupported RSA modulus size: {} bytes (expected <= {modulus_bytes})",
            n_bytes.len()
        )));
    }
    let mut n_padded = vec![0u8; modulus_bytes];
    n_padded[..n_bytes.len()].copy_from_slice(&n_bytes);

    let n0 = u32::from_le_bytes(n_padded[0..4].try_into().unwrap());
    if n0 & 1 == 0 {
        return Err(ProtoError::Auth("RSA modulus is even".into()));
    }
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    let n0inv = 0u32.wrapping_sub(inv);

    let r = BigUint::from(1u32) << (modulus_bytes * 8);
    let rr = (&r * &r) % n;
    let rr_bytes = rr.to_bytes_le();
    let mut rr_padded = vec![0u8; modulus_bytes];
    let copy_len = rr_bytes.len().min(modulus_bytes);
    rr_padded[..copy_len].copy_from_slice(&rr_bytes[..copy_len]);
    Ok((n0inv, rr_padded))
}

/// Decode AOSP's 524-byte (2048-bit) or 1036-byte (4096-bit) `RSAPublicKey` struct into `RsaPublicKey`.
/// Strictly validates minimum 2048-bit key size, exact modulus bit-width, and public exponent;
/// ignores precomputed Montgomery fields (`n0inv`, `rr`) to match AOSP `android_pubkey_decode`.
pub fn decode_android_pubkey_raw(raw: &[u8]) -> Result<RsaPublicKey> {
    if raw.len() < 12 {
        return Err(ProtoError::Auth(format!(
            "android pubkey too short: {} bytes",
            raw.len()
        )));
    }
    let modulus_words = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    // Standard AOSP supports 2048-bit (64 words) and 4096-bit (128 words). Reject weak keys.
    if modulus_words != 64 && modulus_words != 128 {
        return Err(ProtoError::Auth(format!(
            "unsupported android pubkey modulus words: {modulus_words} (expected 64 or 128)"
        )));
    }
    let mod_bytes = modulus_words * 4;
    let expected_len = 4 + 4 + mod_bytes + mod_bytes + 4;
    if raw.len() != expected_len {
        return Err(ProtoError::Auth(format!(
            "android pubkey size mismatch: expected {expected_len}, got {}",
            raw.len()
        )));
    }

    let wire_n0inv = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let n_slice = &raw[8..8 + mod_bytes];
    let wire_rr = &raw[8 + mod_bytes..8 + 2 * mod_bytes];
    let exp_offset = 8 + 2 * mod_bytes;
    let exp_u32 = u32::from_le_bytes(raw[exp_offset..exp_offset + 4].try_into().unwrap());
    if exp_u32 < 3 || exp_u32 % 2 == 0 {
        return Err(ProtoError::Auth(format!(
            "invalid RSA public exponent: {exp_u32}"
        )));
    }

    let n = BigUint::from_bytes_le(n_slice);
    let expected_bits = modulus_words * 32;
    if n.bits() != expected_bits {
        return Err(ProtoError::Auth(format!(
            "RSA modulus bit length mismatch: expected {expected_bits}, got {}",
            n.bits()
        )));
    }
    // AOSP `android_pubkey_decode` ignores the precomputed Montgomery fields (n0inv / rr): keys
    // written by third-party tools with sloppy values must still be accepted.
    let _ = (wire_n0inv, wire_rr);

    let e = BigUint::from(exp_u32);
    RsaPublicKey::new(n, e)
        .map_err(|err| ProtoError::Auth(format!("invalid RSA public key parameters: {err}")))
}

/// Encode a 2048-bit or 4096-bit `RsaPublicKey` into AOSP's binary `RSAPublicKey` struct.
pub fn encode_android_pubkey_vec(pubkey: &RsaPublicKey) -> Result<Vec<u8>> {
    let n = pubkey.n();
    let e = pubkey.e();
    let bits = n.bits();
    if bits != 2048 && bits != 4096 {
        return Err(ProtoError::Auth(format!(
            "unsupported RSA modulus bit size: {bits} (expected 2048 or 4096)"
        )));
    }
    let mod_bytes = bits / 8;
    let mod_words = mod_bytes / 4;

    let n_bytes = n.to_bytes_le();
    let mut n_padded = vec![0u8; mod_bytes];
    n_padded[..n_bytes.len()].copy_from_slice(&n_bytes);

    let (n0inv, rr_padded) = compute_n0inv_and_rr(n, mod_bytes)?;

    let e_bytes = e.to_bytes_le();
    if e_bytes.len() > 4 {
        return Err(ProtoError::Auth("RSA exponent exceeds u32".into()));
    }
    let mut e_arr = [0u8; 4];
    e_arr[..e_bytes.len()].copy_from_slice(&e_bytes);
    let exponent = u32::from_le_bytes(e_arr);

    let total_len = 4 + 4 + mod_bytes + mod_bytes + 4;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(mod_words as u32).to_le_bytes());
    out.extend_from_slice(&n0inv.to_le_bytes());
    out.extend_from_slice(&n_padded);
    out.extend_from_slice(&rr_padded);
    out.extend_from_slice(&exponent.to_le_bytes());
    Ok(out)
}

/// Encode a 2048-bit `RsaPublicKey` into AOSP's 524-byte `RSAPublicKey` struct.
pub fn encode_android_pubkey_raw(pubkey: &RsaPublicKey) -> Result<[u8; ANDROID_PUBKEY_BYTES]> {
    if pubkey.n().bits() != RSA_KEY_BITS {
        return Err(ProtoError::Auth(format!(
            "unsupported RSA modulus bit size: {} (expected {RSA_KEY_BITS})",
            pubkey.n().bits()
        )));
    }
    let vec = encode_android_pubkey_vec(pubkey)?;
    vec.try_into()
        .map_err(|_| ProtoError::Auth("unexpected encoded android pubkey length".into()))
}

/// AOSP `adb_get_android_dir_path()`: always `$HOME/.android` (`%USERPROFILE%` on Windows);
/// `ANDROID_USER_HOME` / `ANDROID_SDK_HOME` are deliberately ignored, like adb.
pub fn android_dir_path() -> Result<PathBuf> {
    let home = if cfg!(windows) {
        std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
    } else {
        std::env::var_os("HOME")
    }
    .filter(|h| !h.is_empty())
    .map(PathBuf::from)
    .ok_or_else(|| ProtoError::Auth("HOME environment variable not set".into()))?;
    Ok(home.join(".android"))
}

pub fn default_adbkey_path() -> Result<PathBuf> {
    Ok(android_dir_path()?.join("adbkey"))
}

pub fn default_user_host() -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "radb".to_string());
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_string());
    format!("{user}@{host}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePublicKey;

    #[test]
    fn sign_and_verify_token_roundtrip() {
        let key = AdbKeyPair::generate().unwrap();
        let token = [0x42u8; 20];
        let sig = key.sign_token(&token).unwrap();
        assert_eq!(sig.len(), 256);
        assert!(key.verify_token(&token, &sig));
        assert!(!key.verify_token(&[0x43u8; 20], &sig));
    }

    #[test]
    fn android_pubkey_encode_decode_and_verify() {
        let key = AdbKeyPair::generate().unwrap();
        let encoded = key.encode_android_pubkey("user@host").unwrap();
        assert!(encoded.ends_with(b" user@host\0"));

        let parsed = AdbPublicKey::parse(&String::from_utf8(encoded).unwrap()).unwrap();
        assert_eq!(parsed.comment(), "user@host");

        let token = [0x99u8; 20];
        let sig = key.sign_token(&token).unwrap();
        assert!(parsed.verify_token(&token, &sig));
        assert!(!parsed.verify_token(&[0x00u8; 20], &sig));

        // Also test PEM public key parsing
        let spki_pem = key.public_key().to_public_key_pem(LineEnding::LF).unwrap();
        let parsed_pem = AdbPublicKey::parse(&spki_pem).unwrap();
        assert!(parsed_pem.verify_token(&token, &sig));
        assert_eq!(
            parsed.fingerprint_sha256().unwrap(),
            parsed_pem.fingerprint_sha256().unwrap()
        );
    }

    #[test]
    fn authorized_keys_file_parsing() {
        let k1 = AdbKeyPair::generate().unwrap();
        let k2 = AdbKeyPair::generate().unwrap();
        let line1 = k1.to_public_key("alice@box").to_android_pubkey_line().unwrap();
        let line2 = k2.to_public_key("bob@box").to_android_pubkey_line().unwrap();
        let file = format!("# comment\n\n{line1}\nnot-a-valid-key\n{line2}\n");
        let parsed = AdbPublicKey::parse_authorized_keys_file(&file);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].comment(), "alice@box");
        assert_eq!(parsed[1].comment(), "bob@box");
    }

    #[cfg(unix)]
    #[test]
    fn private_key_saved_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("radb_key_perm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key_path = dir.join("adbkey");
        let key = AdbKeyPair::generate().unwrap();
        key.save_to_file(&key_path).unwrap();

        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(dir.join("adbkey.pub").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_android_wire_rejects_newline_and_control_injection() {
        let kp = AdbKeyPair::generate().unwrap();
        let valid = kp.to_public_key("ok@host").to_android_pubkey_line().unwrap();
        assert!(AdbPublicKey::parse_android_wire(&valid).is_ok());

        // C-07: newline/CR/embedded-NUL/control bytes in comment MUST be rejected.
        let injected_nl = format!("{valid}\nEVILKEY attacker@evil\0");
        assert!(AdbPublicKey::parse_android_wire(&injected_nl).is_err());
        assert!(AdbPublicKey::parse(&injected_nl).is_err());

        let injected_cr = format!("{valid}\rEVIL");
        assert!(AdbPublicKey::parse_android_wire(&injected_cr).is_err());

        let embedded_nul = format!("{valid}\0extra");
        assert!(AdbPublicKey::parse_android_wire(&embedded_nul).is_err());
    }

    #[test]
    fn authorized_keys_recovers_after_unclosed_pem_block() {
        let k1 = AdbKeyPair::generate().unwrap();
        let line1 = k1.to_public_key("after@pem").to_android_pubkey_line().unwrap();
        let content = format!(
            "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n{line1}\n"
        );
        let parsed = AdbPublicKey::parse_authorized_keys_file(&content);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].comment(), "after@pem");
    }
}

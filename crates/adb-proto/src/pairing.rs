//! Upstream AOSP Android 11+ Wireless ADB Pairing protocol:
//! - TLS 1.3 channel + `SSL_export_keying_material("adb-label", 64)` binding
//! - BoringSSL-compatible SPAKE2 over Ed25519 (`crypto/curve25519/spake25519.cc`)
//! - HKDF-SHA256 -> AES-128-GCM (`"adb pairing_auth aes-128-gcm key"`)
//! - 6-byte `PairingPacketHeader` + 8192-byte `PeerInfo` exchange

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Key, Nonce};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ProtoError, Result};

/// PairingPacketHeader version matching AOSP `kCurrentKeyHeaderVersion = 1`.
pub const PAIRING_HEADER_VERSION: u8 = 1;
/// Wire header size: `version(1) + type(1) + payload_len_be(4)`.
pub const PAIRING_HEADER_SIZE: usize = 6;
/// Fixed `PeerInfo` plaintext size in AOSP (`kMaxPeerInfoSize = 8192`).
pub const PEER_INFO_SIZE: usize = 8192;
/// Maximum accepted wire payload size during pairing (16 KiB).
pub const PAIRING_MAX_PAYLOAD_SIZE: usize = 16 * 1024;
/// TLS keying material export label (`"adb-label\0"` — AOSP passes `sizeof("adb-label")` = 10 bytes!)
/// and length (64 bytes).
pub const PAIRING_EXPORTED_KEY_LABEL: &[u8] = b"adb-label\0";
pub const PAIRING_EXPORTED_KEY_SIZE: usize = 64;

/// AOSP SPAKE2 identity names (including trailing NUL, matching `sizeof(kClientName)` in C++).
const SPAKE2_CLIENT_NAME: &[u8] = b"adb pair client\0";
const SPAKE2_SERVER_NAME: &[u8] = b"adb pair server\0";

/// HKDF info string matching AOSP `pairing_auth/aes_128_gcm.cpp`.
const AES_GCM_HKDF_INFO: &[u8] = b"adb pairing_auth aes-128-gcm key";

/// BoringSSL `spake25519.cc` generator point M (compressed Ed25519).
const SPAKE2_M_BYTES: [u8; 32] = [
    0x5a, 0xda, 0x7e, 0x4b, 0xf6, 0xdd, 0xd9, 0xad, 0xb6, 0x62, 0x6d, 0x32, 0x13, 0x1c, 0x6b, 0x5c,
    0x51, 0xa1, 0xe3, 0x47, 0xa3, 0x47, 0x8f, 0x53, 0xcf, 0xcf, 0x44, 0x1b, 0x88, 0xee, 0xd1, 0x2e,
];

/// BoringSSL `spake25519.cc` generator point N (compressed Ed25519).
const SPAKE2_N_BYTES: [u8; 32] = [
    0x10, 0xe3, 0xdf, 0x0a, 0xe3, 0x7d, 0x8e, 0x7a, 0x99, 0xb5, 0xfe, 0x74, 0xb4, 0x46, 0x72, 0x10,
    0x3d, 0xbd, 0xdc, 0xbd, 0x06, 0xaf, 0x68, 0x0d, 0x71, 0x32, 0x9a, 0x11, 0x69, 0x3b, 0xc7, 0x78,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PairingPacketType {
    Spake2Msg = 0,
    PeerInfo = 1,
}

impl TryFrom<u8> for PairingPacketType {
    type Error = ProtoError;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Spake2Msg),
            1 => Ok(Self::PeerInfo),
            other => Err(ProtoError::Auth(format!(
                "unknown pairing packet type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerInfoType {
    AdbRsaPubKey = 0,
    AdbDeviceGuid = 1,
}

impl TryFrom<u8> for PeerInfoType {
    type Error = ProtoError;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::AdbRsaPubKey),
            1 => Ok(Self::AdbDeviceGuid),
            other => Err(ProtoError::Auth(format!("unknown PeerInfo type: {other}"))),
        }
    }
}

/// Fixed 8192-byte AOSP `PeerInfo` payload exchanged over AES-128-GCM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub info_type: PeerInfoType,
    pub data: String,
}

impl PeerInfo {
    pub fn rsa_pubkey(pubkey_str: impl Into<String>) -> Self {
        Self {
            info_type: PeerInfoType::AdbRsaPubKey,
            data: pubkey_str.into(),
        }
    }

    pub fn device_guid(guid: impl Into<String>) -> Self {
        Self {
            info_type: PeerInfoType::AdbDeviceGuid,
            data: guid.into(),
        }
    }

    pub fn encode(&self) -> Result<[u8; PEER_INFO_SIZE]> {
        let bytes = self.data.as_bytes();
        // Reserve byte 0 for `info_type` and the final byte for mandatory NUL termination.
        if bytes.len() >= PEER_INFO_SIZE - 1 {
            return Err(ProtoError::Auth(format!(
                "PeerInfo data too large: {} bytes (max {})",
                bytes.len(),
                PEER_INFO_SIZE - 2
            )));
        }
        let mut buf = [0u8; PEER_INFO_SIZE];
        buf[0] = self.info_type as u8;
        buf[1..1 + bytes.len()].copy_from_slice(bytes);
        Ok(buf)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() != PEER_INFO_SIZE {
            return Err(ProtoError::Auth(format!(
                "invalid PeerInfo size: expected {PEER_INFO_SIZE}, got {}",
                raw.len()
            )));
        }
        let info_type = PeerInfoType::try_from(raw[0])?;
        let payload = &raw[1..];
        let end = payload
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| ProtoError::Auth("PeerInfo payload is not NUL-terminated".into()))?;
        let data = std::str::from_utf8(&payload[..end])
            .map_err(|e| ProtoError::Auth(format!("PeerInfo payload is not valid UTF-8: {e}")))?
            .to_owned();
        Ok(Self { info_type, data })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spake2Role {
    Client,
    Server,
}

/// BoringSSL-compatible SPAKE2 over Ed25519 (`crypto/curve25519/spake25519.cc`).
pub struct Spake2Context {
    role: Spake2Role,
    my_name: &'static [u8],
    their_name: &'static [u8],
    private_scalar: Scalar,
    password_hash: [u8; 64],
    password_scalar_div8: Scalar,
    my_msg: [u8; 32],
}

impl Spake2Context {
    /// Start a SPAKE2 handshake for the given role and combined password bytes
    /// (`pairing_code || exported_tls_keying_material`).
    pub fn start(role: Spake2Role, password: &[u8]) -> Result<Self> {
        let (my_name, their_name, blind_bytes) = match role {
            Spake2Role::Client => (SPAKE2_CLIENT_NAME, SPAKE2_SERVER_NAME, &SPAKE2_M_BYTES),
            Spake2Role::Server => (SPAKE2_SERVER_NAME, SPAKE2_CLIENT_NAME, &SPAKE2_N_BYTES),
        };

        let mut priv_wide = Zeroizing::new([0u8; 64]);
        rand::thread_rng().fill_bytes(&mut *priv_wide);
        let private_scalar = Scalar::from_bytes_mod_order_wide(&priv_wide);

        // BoringSSL multiplies private_key by cofactor 8: P = (8 * s) * B
        let p_point = (ED25519_BASEPOINT_POINT.mul_by_cofactor()) * private_scalar;

        // password_hash = SHA512(password)
        let mut digest = Sha512::digest(password);
        let mut password_hash = [0u8; 64];
        password_hash.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
        let w = Scalar::from_bytes_mod_order_wide(&password_hash);

        // BoringSSL's `disable_password_scalar_hack == false` adds multiples of subgroup order `l`
        // so the scalar is divisible by 8 while remaining congruent to `w (mod l)`.
        // Equivalently: `(w * 8^-1 mod l) * (8 * Point)`.
        let inv8 = Scalar::from(8u8).invert();
        let password_scalar_div8 = w * inv8;

        let blind_point = CompressedEdwardsY(*blind_bytes)
            .decompress()
            .ok_or_else(|| ProtoError::Auth("invalid SPAKE2 generator point".into()))?;
        let mask = blind_point.mul_by_cofactor() * password_scalar_div8;

        let p_star = p_point + mask;
        let my_msg = p_star.compress().to_bytes();

        Ok(Self {
            role,
            my_name,
            their_name,
            private_scalar,
            password_hash,
            password_scalar_div8,
            my_msg,
        })
    }

    pub fn outbound_msg(&self) -> &[u8; 32] {
        &self.my_msg
    }

    /// Process peer's 32-byte SPAKE2 message and derive the 64-byte shared key material.
    pub fn finish(self, their_msg: &[u8]) -> Result<[u8; 64]> {
        if their_msg.len() != 32 {
            return Err(ProtoError::Auth(format!(
                "invalid SPAKE2 peer message size: {}",
                their_msg.len()
            )));
        }
        let their_arr: [u8; 32] = their_msg.try_into().unwrap();
        let q_star: EdwardsPoint = CompressedEdwardsY(their_arr)
            .decompress()
            .ok_or_else(|| ProtoError::Auth("SPAKE2 peer point is not on Ed25519 curve".into()))?;

        let peer_blind_bytes = match self.role {
            Spake2Role::Client => &SPAKE2_N_BYTES,
            Spake2Role::Server => &SPAKE2_M_BYTES,
        };
        let peer_blind = CompressedEdwardsY(*peer_blind_bytes)
            .decompress()
            .ok_or_else(|| ProtoError::Auth("invalid SPAKE2 peer generator point".into()))?;
        let peers_mask = peer_blind.mul_by_cofactor() * self.password_scalar_div8;

        let q_ext = q_star - peers_mask;
        // dh_shared = (8 * private_scalar) * q_ext
        let dh_point = q_ext.mul_by_cofactor() * self.private_scalar;
        if dh_point.is_identity() {
            return Err(ProtoError::Auth(
                "SPAKE2 peer point yielded identity shared secret".into(),
            ));
        }
        let dh_shared = Zeroizing::new(dh_point.compress().to_bytes());

        let mut sha = Sha512::new();
        match self.role {
            Spake2Role::Client => {
                update_len_prefixed(&mut sha, self.my_name);
                update_len_prefixed(&mut sha, self.their_name);
                update_len_prefixed(&mut sha, &self.my_msg);
                update_len_prefixed(&mut sha, their_msg);
            }
            Spake2Role::Server => {
                update_len_prefixed(&mut sha, self.their_name);
                update_len_prefixed(&mut sha, self.my_name);
                update_len_prefixed(&mut sha, their_msg);
                update_len_prefixed(&mut sha, &self.my_msg);
            }
        }
        update_len_prefixed(&mut sha, &*dh_shared);
        update_len_prefixed(&mut sha, &self.password_hash);

        let mut key_digest = sha.finalize();
        let mut key = [0u8; 64];
        key.copy_from_slice(&key_digest);
        key_digest.as_mut_slice().zeroize();
        Ok(key)
    }
}

impl Drop for Spake2Context {
    fn drop(&mut self) {
        self.password_hash.zeroize();
        self.private_scalar.zeroize();
        self.password_scalar_div8.zeroize();
    }
}

fn update_len_prefixed(sha: &mut Sha512, data: &[u8]) {
    sha.update((data.len() as u64).to_le_bytes());
    sha.update(data);
}

/// AOSP `pairing_auth` AES-128-GCM cipher with monotonic little-endian sequence nonces.
pub struct PairingCipher {
    cipher: Aes128Gcm,
    enc_seq: u64,
    dec_seq: u64,
    poisoned: bool,
}

impl PairingCipher {
    pub fn from_spake2_key(key_material: &[u8]) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(None, key_material);
        let mut okm = Zeroizing::new([0u8; 16]);
        hk.expand(AES_GCM_HKDF_INFO, &mut *okm)
            .map_err(|e| ProtoError::Auth(format!("HKDF expansion failed: {e}")))?;
        let key = Key::<Aes128Gcm>::from_slice(&*okm);
        let cipher = Aes128Gcm::new(key);
        Ok(Self {
            cipher,
            enc_seq: 0,
            dec_seq: 0,
            poisoned: false,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(ProtoError::Auth("pairing cipher poisoned after auth error".into()));
        }
        let next_seq = self
            .enc_seq
            .checked_add(1)
            .ok_or_else(|| ProtoError::Auth("pairing GCM encryption nonce exhausted".into()))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.enc_seq.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| ProtoError::Auth("pairing AES-128-GCM encryption failed".into()))?;
        self.enc_seq = next_seq;
        Ok(ct)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(ProtoError::Auth("pairing cipher poisoned after auth error".into()));
        }
        let next_seq = self
            .dec_seq
            .checked_add(1)
            .ok_or_else(|| ProtoError::Auth("pairing GCM decryption nonce exhausted".into()))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.dec_seq.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);
        let pt = match self.cipher.decrypt(nonce, ciphertext) {
            Ok(pt) => pt,
            Err(_) => {
                // Poison the cipher on any authentication error so callers cannot probe the same
                // nonce with repeated ciphertexts.
                self.poisoned = true;
                return Err(ProtoError::Auth(
                    "pairing AES-128-GCM authentication failed (wrong PIN?)".into(),
                ));
            }
        };
        self.dec_seq = next_seq;
        Ok(pt)
    }
}

pub async fn write_pairing_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt_type: PairingPacketType,
    payload: &[u8],
) -> Result<()> {
    if payload.is_empty() || payload.len() > PAIRING_MAX_PAYLOAD_SIZE {
        return Err(ProtoError::Auth(format!(
            "invalid outbound pairing packet payload length: {}",
            payload.len()
        )));
    }
    let mut hdr = [0u8; PAIRING_HEADER_SIZE];
    hdr[0] = PAIRING_HEADER_VERSION;
    hdr[1] = pkt_type as u8;
    hdr[2..6].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_pairing_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_type: PairingPacketType,
) -> Result<Vec<u8>> {
    let mut hdr = [0u8; PAIRING_HEADER_SIZE];
    reader.read_exact(&mut hdr).await?;
    if hdr[0] != PAIRING_HEADER_VERSION {
        return Err(ProtoError::Auth(format!(
            "unsupported pairing header version: {}",
            hdr[0]
        )));
    }
    let actual_type = PairingPacketType::try_from(hdr[1])?;
    if actual_type != expected_type {
        return Err(ProtoError::Auth(format!(
            "unexpected pairing packet type: expected {expected_type:?}, got {actual_type:?}"
        )));
    }
    let len = u32::from_be_bytes(hdr[2..6].try_into().unwrap()) as usize;
    if len == 0 || len > PAIRING_MAX_PAYLOAD_SIZE {
        return Err(ProtoError::Auth(format!(
            "invalid pairing packet payload length: {len}"
        )));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Step 1 of AOSP pairing over TLS 1.3: exchange SPAKE2 messages and derive the AES-128-GCM cipher.
///
/// `combined_secret` MUST be `pairing_code_bytes || tls_exported_keying_material(64)`.
pub async fn negotiate_pairing_cipher<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    role: Spake2Role,
    combined_secret: &[u8],
) -> Result<PairingCipher> {
    let spake = Spake2Context::start(role, combined_secret)?;

    write_pairing_packet(stream, PairingPacketType::Spake2Msg, spake.outbound_msg()).await?;
    let peer_spake_msg = read_pairing_packet(stream, PairingPacketType::Spake2Msg).await?;

    let shared_key = Zeroizing::new(spake.finish(&peer_spake_msg)?);
    PairingCipher::from_spake2_key(&*shared_key)
}

/// Step 2 (write): encrypt and send our 8192-byte `PeerInfo`.
pub async fn send_encrypted_peer_info<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &mut PairingCipher,
    our_info: &PeerInfo,
) -> Result<()> {
    let our_plain = our_info.encode()?;
    let our_enc = cipher.encrypt(&our_plain)?;
    write_pairing_packet(writer, PairingPacketType::PeerInfo, &our_enc).await
}

/// Step 2 (read): receive, decrypt, and decode the peer's 8192-byte `PeerInfo`.
pub async fn recv_encrypted_peer_info<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &mut PairingCipher,
) -> Result<PeerInfo> {
    let peer_enc = read_pairing_packet(reader, PairingPacketType::PeerInfo).await?;
    let peer_plain = cipher.decrypt(&peer_enc)?;
    PeerInfo::decode(&peer_plain)
}

/// Execute the full AOSP SPAKE2 + encrypted `PeerInfo` exchange over an established TLS 1.3 stream.
///
/// `combined_secret` MUST be `pairing_code_bytes || tls_exported_keying_material(64)`.
pub async fn exchange_pairing_over_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    role: Spake2Role,
    combined_secret: &[u8],
    our_info: &PeerInfo,
) -> Result<PeerInfo> {
    let mut cipher = negotiate_pairing_cipher(stream, role, combined_secret).await?;

    // 2. Exchange AES-128-GCM encrypted 8192-byte PeerInfo packets
    send_encrypted_peer_info(stream, &mut cipher, our_info).await?;
    let peer_info = recv_encrypted_peer_info(stream, &mut cipher).await?;

    // Reject reflected PeerInfo packets: both sides derive the same AES-128-GCM key and seq=0,
    // so validating the opposite role's expected `PeerInfoType` defeats reflection attacks.
    let expected_type = match role {
        Spake2Role::Client => PeerInfoType::AdbDeviceGuid,
        Spake2Role::Server => PeerInfoType::AdbRsaPubKey,
    };
    if peer_info.info_type != expected_type {
        return Err(ProtoError::Auth(format!(
            "unexpected PeerInfo type for {role:?}: expected {expected_type:?}, got {:?}",
            peer_info.info_type
        )));
    }
    Ok(peer_info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spake2_and_aes_gcm_roundtrip_matching_password() {
        let secret = b"654321-exported-tls-key-material";
        let alice = Spake2Context::start(Spake2Role::Client, secret).unwrap();
        let bob = Spake2Context::start(Spake2Role::Server, secret).unwrap();

        let alice_msg = *alice.outbound_msg();
        let bob_msg = *bob.outbound_msg();

        let alice_key = alice.finish(&bob_msg).unwrap();
        let bob_key = bob.finish(&alice_msg).unwrap();
        assert_eq!(alice_key, bob_key);

        let mut c_alice = PairingCipher::from_spake2_key(&alice_key).unwrap();
        let mut c_bob = PairingCipher::from_spake2_key(&bob_key).unwrap();

        let info = PeerInfo::rsa_pubkey("AAAA_test_key user@host");
        let encoded = info.encode().unwrap();
        let encrypted = c_alice.encrypt(&encoded).unwrap();
        let decrypted = c_bob.decrypt(&encrypted).unwrap();
        let decoded = PeerInfo::decode(&decrypted).unwrap();
        assert_eq!(decoded, info);
    }

    #[test]
    fn spake2_mismatched_password_fails_gcm_auth() {
        let alice = Spake2Context::start(Spake2Role::Client, b"123456").unwrap();
        let bob = Spake2Context::start(Spake2Role::Server, b"999999").unwrap();

        let alice_msg = *alice.outbound_msg();
        let bob_msg = *bob.outbound_msg();

        let alice_key = alice.finish(&bob_msg).unwrap();
        let bob_key = bob.finish(&alice_msg).unwrap();
        assert_ne!(alice_key, bob_key);

        let mut c_alice = PairingCipher::from_spake2_key(&alice_key).unwrap();
        let mut c_bob = PairingCipher::from_spake2_key(&bob_key).unwrap();
        let ct = c_alice.encrypt(b"secret").unwrap();
        assert!(c_bob.decrypt(&ct).is_err());
    }
}

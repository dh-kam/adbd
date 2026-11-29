use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyIdMethod,
    KeyUsagePurpose, PKCS_RSA_SHA256, PublicKeyData, SignatureAlgorithm, SigningKey,
};
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::pkcs8::EncodePrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CipherSuite, DigitallySignedStruct, DistinguishedName as RustlsDn, NamedGroup, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::auth::{AdbKeyPair, AdbPublicKey};
use crate::error::{ProtoError, Result};

/// NIST SP 800-38D / RFC 8446 §5.5 safe AES-GCM record confidentiality limit (`2^23` records),
/// matching `ring` and `aws-lc-rs`.
const AES_GCM_CONFIDENTIALITY_LIMIT: u64 = 1 << 23;

/// OID `1.2.840.113549.1.1.1` (`rsaEncryption`).
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

/// Wrapper around `rustls-rustcrypto`'s X25519 key exchange that enforces RFC 7748 §6.1 /
/// RFC 8446 §7.4.2 contributory shared-secret validation (rejecting all-zero low-order shares).
#[derive(Debug)]
struct HardenedX25519Group(&'static dyn SupportedKxGroup);

struct HardenedX25519Active(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for HardenedX25519Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> std::result::Result<SharedSecret, rustls::Error> {
        let secret = self.0.complete(peer_pub_key)?;
        let bytes = secret.secret_bytes();
        // Constant-time all-zero check (RFC 7748 §6.1 contributory check).
        let or_fold = bytes.iter().fold(0u8, |acc, &b| acc | b);
        if bytes.is_empty() || or_fold == 0 {
            return Err(rustls::Error::from(rustls::PeerMisbehaved::InvalidKeyShare));
        }
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

impl SupportedKxGroup for HardenedX25519Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(HardenedX25519Active(self.0.start()?)))
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }
}

fn is_aes_gcm_suite(suite: CipherSuite) -> bool {
    matches!(
        suite,
        CipherSuite::TLS13_AES_128_GCM_SHA256
            | CipherSuite::TLS13_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    )
}

/// Hardened 100% pure-Rust `rustls::crypto::CryptoProvider` wrapping `rustls-rustcrypto`:
/// - Enforces RFC 8446 §5.5 / NIST SP 800-38D AES-GCM `confidentiality_limit = 1 << 23`
///   (overriding `rustls-rustcrypto`'s unsafe `u64::MAX`).
/// - Enforces RFC 7748 §6.1 X25519 contributory (non-zero) shared-secret validation.
pub fn hardened_rustcrypto_provider() -> CryptoProvider {
    static PROVIDER: OnceLock<CryptoProvider> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let base = rustls_rustcrypto::provider();

            let cipher_suites = base
                .cipher_suites
                .into_iter()
                .map(|cs| match cs {
                    SupportedCipherSuite::Tls13(s) if is_aes_gcm_suite(s.common.suite) => {
                        let patched = Tls13CipherSuite {
                            common: rustls::crypto::CipherSuiteCommon {
                                suite: s.common.suite,
                                hash_provider: s.common.hash_provider,
                                confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
                            },
                            hkdf_provider: s.hkdf_provider,
                            aead_alg: s.aead_alg,
                            quic: s.quic,
                        };
                        let leaked: &'static Tls13CipherSuite = Box::leak(Box::new(patched));
                        SupportedCipherSuite::Tls13(leaked)
                    }
                    SupportedCipherSuite::Tls12(s) if is_aes_gcm_suite(s.common.suite) => {
                        let patched = Tls12CipherSuite {
                            common: rustls::crypto::CipherSuiteCommon {
                                suite: s.common.suite,
                                hash_provider: s.common.hash_provider,
                                confidentiality_limit: AES_GCM_CONFIDENTIALITY_LIMIT,
                            },
                            kx: s.kx,
                            sign: s.sign,
                            aead_alg: s.aead_alg,
                            prf_provider: s.prf_provider,
                        };
                        let leaked: &'static Tls12CipherSuite = Box::leak(Box::new(patched));
                        SupportedCipherSuite::Tls12(leaked)
                    }
                    other => other,
                })
                .collect();

            let kx_groups = base
                .kx_groups
                .into_iter()
                .map(|g| {
                    if g.name() == NamedGroup::X25519 {
                        let leaked: &'static HardenedX25519Group =
                            Box::leak(Box::new(HardenedX25519Group(g)));
                        leaked as &'static dyn SupportedKxGroup
                    } else {
                        g
                    }
                })
                .collect();

            CryptoProvider {
                cipher_suites,
                kx_groups,
                signature_verification_algorithms: base.signature_verification_algorithms,
                secure_random: base.secure_random,
                key_provider: base.key_provider,
            }
        })
        .clone()
}

/// Convert Unix epoch days (Howard Hinnant's civil-from-days algorithm) into `(year, month, day)`.
fn civil_from_unix_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u8, d as u8)
}

/// Self-signed X.509 v3 certificate + PKCS#8 private key derived from an `AdbKeyPair`,
/// matching AOSP `adb/crypto/x509_generator.cpp`.
#[derive(Clone)]
pub struct AdbTlsIdentity {
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub sha256_fingerprint: String,
}

/// Pure-Rust `rcgen::SigningKey` backed by blinded `rsa::pkcs1v15::SigningKey<Sha256>` (zero C deps).
struct PureRustRsaSigningKey {
    signer: rsa::pkcs1v15::SigningKey<Sha256>,
    pubkey_pkcs1_der: Vec<u8>,
}

impl PureRustRsaSigningKey {
    fn from_keypair(keypair: &AdbKeyPair) -> Result<Self> {
        let pkcs1_der = keypair
            .public_key()
            .to_pkcs1_der()
            .map_err(|e| ProtoError::Auth(format!("failed to encode RSA PKCS#1 public key: {e}")))?;
        Ok(Self {
            signer: rsa::pkcs1v15::SigningKey::<Sha256>::new(keypair.private_key().clone()),
            pubkey_pkcs1_der: pkcs1_der.as_bytes().to_vec(),
        })
    }
}

impl PublicKeyData for PureRustRsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        &self.pubkey_pkcs1_der
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

impl SigningKey for PureRustRsaSigningKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        let mut rng = rand::thread_rng();
        Ok(self.signer.sign_with_rng(&mut rng, msg).to_bytes().to_vec())
    }
}

impl AdbTlsIdentity {
    /// Generate a self-signed X.509 certificate backed by the given `AdbKeyPair` (100% pure Rust).
    pub fn from_keypair(keypair: &AdbKeyPair) -> Result<Self> {
        let pkcs8_der = keypair
            .private_key()
            .to_pkcs8_der()
            .map_err(|e| ProtoError::Auth(format!("failed to encode PKCS#8 DER: {e}")))?;

        let rcgen_key = PureRustRsaSigningKey::from_keypair(keypair)?;

        let mut params = CertificateParams::new(vec!["localhost".to_string()])
            .map_err(|e| ProtoError::Auth(format!("failed to build X.509 params: {e}")))?;
        let mut serial_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut serial_bytes);
        // Guarantee a strictly positive minimal-DER ASN.1 INTEGER (`0x01..=0x7f` in MSB so
        // strict parsers like BoringSSL never see a leading zero or negative sign bit).
        serial_bytes[0] = (serial_bytes[0] & 0x7f) | 0x01;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));

        // RFC 5280 §4.2.1.2 Method 1 SubjectKeyIdentifier = SHA-1(subjectPublicKey BIT STRING).
        // Required explicitly because `rcgen` without `"crypto"` otherwise emits an empty 0-byte SKI.
        let ski = Sha1::digest(rcgen_key.der_bytes()).to_vec();
        params.key_identifier_method = KeyIdMethod::PreSpecified(ski);

        // Set valid X.509 validity window `[now - 1 day, now + 10 years]` (matching AOSP 10y cert
        // while staying safely within 32-bit `time_t` bounds where applicable).
        let now_days = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() / 86_400) as i64)
            .unwrap_or(20_000);
        let (nb_y, nb_m, nb_d) = civil_from_unix_days(now_days - 1);
        let (na_y, na_m, na_d) = civil_from_unix_days(now_days + 3650);
        params.not_before = rcgen::date_time_ymd(nb_y, nb_m, nb_d);
        params.not_after = rcgen::date_time_ymd(na_y, na_m, na_d);

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CountryName, "US");
        dn.push(DnType::OrganizationName, "Android");
        dn.push(DnType::CommonName, "AdbKey-0");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let cert = params
            .self_signed(&rcgen_key)
            .map_err(|e| ProtoError::Auth(format!("failed to self-sign X.509 cert: {e}")))?;

        let cert_der = cert.der().clone();
        let cert_pem = cert.pem();
        let sha256_fingerprint = cert_sha256_fingerprint(cert_der.as_ref());

        Ok(Self {
            cert_der,
            key_der: pkcs8_der.as_bytes().to_vec(),
            cert_pem,
            sha256_fingerprint,
        })
    }

    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

/// Compute lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_sha256_fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Constant-time comparison of two hex SHA-256 fingerprints (case-insensitive).
fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    let a_low: Vec<u8> = a.bytes().map(|c| c.to_ascii_lowercase()).collect();
    let b_low: Vec<u8> = b.bytes().map(|c| c.to_ascii_lowercase()).collect();
    a_low.len() == b_low.len() && bool::from(a_low.ct_eq(&b_low))
}

/// Extract an `AdbPublicKey` (RSA >= 2048-bit) from a DER-encoded X.509 certificate.
/// Strictly verifies trailing DER bytes, SPKI `rsaEncryption` OID, BIT STRING alignment, and key size.
pub fn extract_rsa_pubkey_from_cert(cert_der: &[u8]) -> Result<AdbPublicKey> {
    let (rem, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| ProtoError::Auth(format!("failed to parse X.509 certificate: {e}")))?;
    if !rem.is_empty() {
        return Err(ProtoError::Auth(format!(
            "X.509 certificate has {} unexpected trailing bytes",
            rem.len()
        )));
    }
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_RSA_ENCRYPTION {
        return Err(ProtoError::Auth(format!(
            "certificate public key is not RSA (OID {})",
            spki.algorithm.algorithm.to_id_string()
        )));
    }
    if spki.subject_public_key.unused_bits != 0 {
        return Err(ProtoError::Auth(
            "certificate RSA public key BIT STRING has non-zero unused bits".into(),
        ));
    }
    let rsa_pub = rsa::RsaPublicKey::from_pkcs1_der(spki.subject_public_key.data.as_ref())
        .map_err(|e| ProtoError::Auth(format!("certificate does not contain valid RSA key: {e}")))?;
    if rsa_pub.n().bits() < 2048 {
        return Err(ProtoError::Auth(format!(
            "certificate RSA key too weak: {} bits (minimum 2048)",
            rsa_pub.n().bits()
        )));
    }
    Ok(AdbPublicKey::new(rsa_pub, "tls-client"))
}

/// Server certificate verifier for ADB self-signed certificates:
/// - Always validates X.509 encoding and cryptographically verifies TLS handshake signatures.
/// - Optionally enforces a pinned SHA-256 certificate fingerprint in constant time.
#[derive(Debug)]
struct AdbServerCertVerifier {
    provider: CryptoProvider,
    pinned_fingerprint: Option<String>,
}

impl ServerCertVerifier for AdbServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        // Validate certificate is well-formed X.509 DER.
        if x509_parser::parse_x509_certificate(end_entity.as_ref()).is_err() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        if let Some(ref expected) = self.pinned_fingerprint {
            let actual = cert_sha256_fingerprint(end_entity.as_ref());
            if !constant_time_hex_eq(&actual, expected) {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Synchronous callback deciding whether a client certificate's RSA key is authorized.
pub type ClientKeyAuthorizer = Arc<dyn Fn(&AdbPublicKey) -> bool + Send + Sync>;

/// Client certificate verifier for ADB mTLS servers:
/// - Validates well-formed X.509 RSA >= 2048-bit certificate.
/// - When an authorizer is provided, rejects unauthorized client certificates during the
///   TLS handshake with a fatal alert (matching AOSP `SetCertVerifyCallback`).
/// - Cryptographically verifies client handshake signatures so the client proves possession
///   of the private key matching its X.509 certificate.
struct AdbClientCertVerifier {
    provider: CryptoProvider,
    mandatory: bool,
    authorizer: Option<ClientKeyAuthorizer>,
    /// AOSP `adbd_tls_client_ca_list`: one `O=AdbKey-0, CN=<sha256>` name per authorized key so
    /// the host picks the matching key.
    hints: Vec<RustlsDn>,
}

impl std::fmt::Debug for AdbClientCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdbClientCertVerifier")
            .field("mandatory", &self.mandatory)
            .field("has_authorizer", &self.authorizer.is_some())
            .finish()
    }
}

impl ClientCertVerifier for AdbClientCertVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        &self.hints
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let client_pk = extract_rsa_pubkey_from_cert(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if let Some(ref authorizer) = self.authorizer
            && !authorizer(&client_pk)
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// AOSP `adb_ca_list.cpp` key identifier: uppercase hex SHA-256 of the binary `RSAPublicKey`.
pub fn adb_key_sha256_hex(key: &AdbPublicKey) -> Result<String> {
    let raw = crate::auth::encode_android_pubkey_vec(key.rsa_public_key())?;
    Ok(Sha256::digest(&raw).iter().map(|b| format!("{b:02X}")).collect())
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    if n < 0x80 {
        v.push(n as u8);
    } else if n < 0x100 {
        v.extend_from_slice(&[0x81, n as u8]);
    } else {
        v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(body);
    v
}

/// AOSP `CreateCAIssuerFromEncodedKey`: `O=AdbKey-0, CN=<adb_key_sha256_hex>` (DER Name).
pub fn adb_ca_issuer_name(key: &AdbPublicKey) -> Result<RustlsDn> {
    let rdn = |oid_last: u8, value: &str| {
        let mut atv = der_tlv(0x06, &[0x55, 0x04, oid_last]);
        atv.extend(der_tlv(0x13, value.as_bytes())); // PrintableString
        der_tlv(0x31, &der_tlv(0x30, &atv))
    };
    let mut seq = rdn(0x0a, "AdbKey-0");
    seq.extend(rdn(0x03, &adb_key_sha256_hex(key)?));
    Ok(RustlsDn::from(der_tlv(0x30, &seq)))
}

/// AOSP `ParseEncodedKeyFromCAIssuer`: the CN of an `O=AdbKey-0` issuer name.
pub fn parse_adb_ca_issuer(dn_der: &[u8]) -> Option<String> {
    use x509_parser::prelude::FromDer;
    let (_, name) = x509_parser::x509::X509Name::from_der(dn_der).ok()?;
    let org = name.iter_organization().next()?.as_str().ok()?;
    if org != "AdbKey-0" {
        return None;
    }
    Some(name.iter_common_name().next()?.as_str().ok()?.to_string())
}

/// Client certificate resolver presenting the identity whose key matches one of the server's
/// AOSP CA hints (`ADB_VENDOR_KEYS` support), else the first identity.
#[derive(Debug)]
struct AdbClientCertResolver {
    certs: Vec<(String, Arc<rustls::sign::CertifiedKey>)>,
}

impl rustls::client::ResolvesClientCert for AdbClientCertResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        for hint in root_hint_subjects {
            if let Some(cn) = parse_adb_ca_issuer(hint)
                && let Some((_, ck)) = self.certs.iter().find(|(h, _)| h.eq_ignore_ascii_case(&cn))
            {
                return Some(ck.clone());
            }
        }
        self.certs.first().map(|(_, ck)| ck.clone())
    }

    fn has_certs(&self) -> bool {
        !self.certs.is_empty()
    }
}

/// Build an ADB mTLS client config offering several identities, chosen by the server's hints.
pub fn make_adb_client_tls_config_multi(
    identities: &[(AdbPublicKey, AdbTlsIdentity)],
    pinned_fingerprint: Option<String>,
    tls13_only: bool,
) -> Result<Arc<rustls::ClientConfig>> {
    let provider = hardened_rustcrypto_provider();
    let mut certs = Vec::new();
    for (pk, id) in identities {
        let key = provider
            .key_provider
            .load_private_key(id.private_key_der())
            .map_err(|e| ProtoError::Auth(format!("TLS client key error: {e}")))?;
        let ck = rustls::sign::CertifiedKey::new(vec![id.cert_der.clone()], key);
        certs.push((adb_key_sha256_hex(pk)?, Arc::new(ck)));
    }
    let verifier = Arc::new(AdbServerCertVerifier {
        provider: provider.clone(),
        pinned_fingerprint,
    });
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| ProtoError::Auth(format!("TLS client versions error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(AdbClientCertResolver { certs }));
    Ok(Arc::new(config))
}

/// Build an ADB mTLS `rustls::ClientConfig` (TLS 1.3 recommended / AOSP standard) using `identity`
/// for client authentication and real cryptographic signature verification for the server.
pub fn make_adb_client_tls_config(
    identity: &AdbTlsIdentity,
    pinned_fingerprint: Option<String>,
    tls13_only: bool,
) -> Result<Arc<rustls::ClientConfig>> {
    let provider = hardened_rustcrypto_provider();
    let verifier = Arc::new(AdbServerCertVerifier {
        provider: provider.clone(),
        pinned_fingerprint,
    });
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| ProtoError::Auth(format!("TLS client versions error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![identity.cert_der.clone()], identity.private_key_der())
        .map_err(|e| ProtoError::Auth(format!("TLS client auth cert error: {e}")))?;

    Ok(Arc::new(config))
}

/// Build an ADB mTLS `rustls::ServerConfig` using `identity` and requiring/verifying client certs.
pub fn make_adb_server_tls_config(
    identity: &AdbTlsIdentity,
    require_client_cert: bool,
    tls13_only: bool,
) -> Result<Arc<rustls::ServerConfig>> {
    make_adb_server_tls_config_with_keys(identity, require_client_cert, tls13_only, None)
}

/// Build an ADB mTLS `rustls::ServerConfig` that also checks client certificates with
/// `authorizer` during the TLS handshake (emitting a TLS alert on unknown keys, matching AOSP).
pub fn make_adb_server_tls_config_with_keys(
    identity: &AdbTlsIdentity,
    require_client_cert: bool,
    tls13_only: bool,
    authorizer: Option<ClientKeyAuthorizer>,
) -> Result<Arc<rustls::ServerConfig>> {
    make_adb_server_tls_config_with_hints(identity, require_client_cert, tls13_only, authorizer, &[])
}

/// Like [`make_adb_server_tls_config_with_keys`], additionally advertising one AOSP CA issuer name
/// per key in `hint_keys` in the CertificateRequest.
pub fn make_adb_server_tls_config_with_hints(
    identity: &AdbTlsIdentity,
    require_client_cert: bool,
    tls13_only: bool,
    authorizer: Option<ClientKeyAuthorizer>,
    hint_keys: &[AdbPublicKey],
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = hardened_rustcrypto_provider();
    let hints = hint_keys
        .iter()
        .filter_map(|k| adb_ca_issuer_name(k).ok())
        .collect();
    let verifier = Arc::new(AdbClientCertVerifier {
        provider: provider.clone(),
        mandatory: require_client_cert,
        authorizer,
        hints,
    });
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .map_err(|e| ProtoError::Auth(format!("TLS server versions error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![identity.cert_der.clone()], identity.private_key_der())
        .map_err(|e| ProtoError::Auth(format!("TLS server cert error: {e}")))?;

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_self_signed_cert_and_extract_rsa_pubkey() {
        let kp = AdbKeyPair::generate().unwrap();
        let identity = AdbTlsIdentity::from_keypair(&kp).unwrap();
        assert!(!identity.cert_der.as_ref().is_empty());
        assert_eq!(identity.sha256_fingerprint.len(), 64);

        // Verify RFC 5280 non-empty 20-byte SKI extension & bounded validity dates
        let (_, parsed_x509) =
            x509_parser::parse_x509_certificate(identity.cert_der.as_ref()).unwrap();
        let ski_ext = parsed_x509
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(s) => Some(s),
                _ => None,
            })
            .expect("missing SKI extension");
        assert_eq!(ski_ext.0.len(), 20, "SKI must be 20-byte SHA-1 hash");
        assert!(parsed_x509.validity().not_after.timestamp() < 2_500_000_000);

        let extracted = extract_rsa_pubkey_from_cert(identity.cert_der.as_ref()).unwrap();
        assert_eq!(
            extracted.fingerprint_sha256().unwrap(),
            kp.to_public_key("").fingerprint_sha256().unwrap()
        );

        let token = [0x77u8; 20];
        let sig = kp.sign_token(&token).unwrap();
        assert!(extracted.verify_token(&token, &sig));
    }

    #[test]
    fn hardened_provider_enforces_aes_gcm_limit_and_x25519_contributory() {
        let provider = hardened_rustcrypto_provider();
        for cs in &provider.cipher_suites {
            let common = match cs {
                SupportedCipherSuite::Tls13(s) => &s.common,
                SupportedCipherSuite::Tls12(s) => &s.common,
            };
            if is_aes_gcm_suite(common.suite) {
                assert_eq!(common.confidentiality_limit, AES_GCM_CONFIDENTIALITY_LIMIT);
            }
        }
        let x25519 = provider
            .kx_groups
            .iter()
            .find(|g| g.name() == NamedGroup::X25519)
            .expect("X25519 group present");
        let active = x25519.start().unwrap();
        // Low-order all-zero point MUST be rejected per RFC 7748 §6.1
        assert!(active.complete(&[0u8; 32]).is_err());
    }

    #[test]
    fn ca_issuer_hint_roundtrip() {
        let kp = AdbKeyPair::generate().unwrap();
        let pk = kp.to_public_key("t@h");
        let dn = adb_ca_issuer_name(&pk).unwrap();
        let cn = parse_adb_ca_issuer(dn.as_ref()).unwrap();
        assert_eq!(cn, adb_key_sha256_hex(&pk).unwrap());
        assert_eq!(cn.len(), 64);
    }
}

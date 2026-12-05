//! Pure-Rust client for Android's `mdnsd` (mDNSResponder) DNS-SD IPC protocol.
//!
//! Upstream adbd (`daemon/mdns.cpp`) advertises `_adb._tcp` and `_adb-tls-connect._tcp` through
//! libmdnssd's `DNSServiceRegister` whenever the framework does not own the registration (every
//! release before the Android 17 `use_tls_lifecycle` flow). libmdnssd is the client stub of
//! `external/mdnsresponder` (`mDNSShared/dnssd_clientstub.c` + `dnssd_ipc.{h,c}`), built on
//! Android with `MDNS_UDS_SERVERPATH="/dev/socket/mdnsd"`. This module re-implements exactly the
//! part adbd uses:
//!
//! * `ConnectToServer`: a fresh `AF_UNIX`/`SOCK_STREAM` connection per registration, retried
//!   up to `DNSSD_CLIENT_MAXTRIES` (4) times with a one-second sleep (non-Apple builds).
//! * `create_hdr` + `ConvertHeaderBytes`: a packed 28-byte `ipc_msg_hdr` — `version` (1),
//!   `datalen`, `ipc_flags`, `op`, an 8-byte opaque `client_context` (all zero for a primary
//!   ref) and `reg_index` — every `u32` in network byte order.
//! * `DNSServiceRegister` payload: `flags`, `interfaceIndex` (u32 BE), then the NUL-terminated
//!   `name`, `regtype`, `domain`, `host`, the port (already network order), `txtLen` (u16 BE) and
//!   the TXT bytes. A primary (non-shared) ref needs no separate error-return socket, so no
//!   ctrl-path placeholder is prepended and no fd is passed with `SCM_RIGHTS`.
//! * `deliver_request`: after writing the request, the daemon answers on the same socket with a
//!   4-byte big-endian `DNSServiceErrorType`.
//! * `DNSServiceRefDeallocate`: closing the socket makes mdnsd drop (deregister) the service, so
//!   [`MdnsdRegistration`] keeps the connection open for its whole lifetime.
//!
//! adbd passes a callback (so `IPC_FLAGS_NOREPLY` is not set) but never calls
//! `DNSServiceProcessResult`; asynchronous `reg_service_reply_op` messages are left unread, as
//! upstream does.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use tracing::{info, warn};

/// `MDNS_UDS_SERVERPATH` of the Android libmdnssd build (`external/mdnsresponder/Android.bp`).
pub const MDNSD_SOCKET_PATH: &str = "/dev/socket/mdnsd";

/// `dnssd_ipc.h` `VERSION`.
pub const IPC_VERSION: u32 = 1;
/// `request_op_t::reg_service_request`.
pub const REG_SERVICE_REQUEST: u32 = 5;
/// `sizeof(ipc_msg_hdr)` (packed).
pub const IPC_HDR_LEN: usize = 28;
/// `DNSSD_CLIENT_MAXTRIES`.
const DNSSD_CLIENT_MAXTRIES: u32 = 4;
/// `DNSSD_CLIENT_TIMEOUT` (seconds). The POSIX stub does not enforce it (`wait_for_daemon` is a
/// no-op there); we use it as a safety read timeout for the error code only.
const DNSSD_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// `kDNSServiceErr_ServiceNotRunning`.
pub const K_DNS_SERVICE_ERR_SERVICE_NOT_RUNNING: i32 = -65563;
/// `kDNSServiceErr_BadParam`.
pub const K_DNS_SERVICE_ERR_BAD_PARAM: i32 = -65540;

/// Why a registration failed.
#[derive(Debug)]
pub enum MdnsdError {
    /// Could not connect to the daemon socket (`kDNSServiceErr_ServiceNotRunning`): mdnsd is
    /// not available, so callers may fall back to another advertiser.
    Connect(io::Error),
    /// The connection broke while sending the request / reading the error code.
    Io(io::Error),
    /// The daemon rejected the request with this `DNSServiceErrorType`.
    Daemon(i32),
    /// The request cannot be encoded (`kDNSServiceErr_BadParam`): NUL in a string, TXT > 64 KiB.
    BadParam(&'static str),
}

impl MdnsdError {
    /// The `DNSServiceErrorType` libmdnssd would have returned.
    pub fn code(&self) -> i32 {
        match self {
            MdnsdError::Connect(_) | MdnsdError::Io(_) => K_DNS_SERVICE_ERR_SERVICE_NOT_RUNNING,
            MdnsdError::Daemon(c) => *c,
            MdnsdError::BadParam(_) => K_DNS_SERVICE_ERR_BAD_PARAM,
        }
    }
}

impl std::fmt::Display for MdnsdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MdnsdError::Connect(e) => write!(f, "cannot connect to mdnsd: {e}"),
            MdnsdError::Io(e) => write!(f, "mdnsd connection failed: {e}"),
            MdnsdError::Daemon(c) => write!(f, "mdnsd returned error {c}"),
            MdnsdError::BadParam(what) => write!(f, "bad parameter: {what}"),
        }
    }
}

impl std::error::Error for MdnsdError {}

/// AOSP `buildTxtRecord` encoding (RFC 6763): attributes go through a `std::map`, so they are
/// emitted sorted by key; each entry is `len, key '=' value`, entries longer than 255 bytes are
/// skipped.
pub fn encode_txt_record<K: AsRef<str>, V: AsRef<str>>(attrs: &[(K, V)]) -> Vec<u8> {
    let mut sorted: Vec<(&str, &str)> = attrs
        .iter()
        .map(|(k, v)| (k.as_ref(), v.as_ref()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    sorted.dedup_by(|a, b| a.0 == b.0);
    let mut out = Vec::new();
    for (k, v) in sorted {
        let len = k.len() + v.len() + 1;
        if len > 255 {
            info!("DNS TXT Record property {k}='{v}' is too large.");
            continue;
        }
        out.push(len as u8);
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
    }
    out
}

fn put_string(buf: &mut Vec<u8>, s: &str) -> Result<(), MdnsdError> {
    if s.as_bytes().contains(&0) {
        return Err(MdnsdError::BadParam("string contains NUL"));
    }
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    Ok(())
}

/// Encode a `DNSServiceRegister` request exactly as libmdnssd puts it on the wire for a primary
/// (non-shared) `DNSServiceRef` with a callback. `port` is in host order; it is sent big-endian
/// (`htobe16` in adbd).
#[allow(clippy::too_many_arguments)]
pub fn encode_register_request(
    flags: u32,
    interface_index: u32,
    name: &str,
    regtype: &str,
    domain: &str,
    host: &str,
    port: u16,
    txt: &[u8],
) -> Result<Vec<u8>, MdnsdError> {
    let txt_len =
        u16::try_from(txt.len()).map_err(|_| MdnsdError::BadParam("TXT record too long"))?;
    let mut data = Vec::with_capacity(64 + txt.len());
    data.extend_from_slice(&flags.to_be_bytes());
    data.extend_from_slice(&interface_index.to_be_bytes());
    put_string(&mut data, name)?;
    put_string(&mut data, regtype)?;
    put_string(&mut data, domain)?;
    put_string(&mut data, host)?;
    data.extend_from_slice(&port.to_be_bytes());
    data.extend_from_slice(&txt_len.to_be_bytes());
    data.extend_from_slice(txt);

    let mut msg = Vec::with_capacity(IPC_HDR_LEN + data.len());
    msg.extend_from_slice(&IPC_VERSION.to_be_bytes());
    msg.extend_from_slice(&(data.len() as u32).to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes()); // ipc_flags: callback given, so not NOREPLY
    msg.extend_from_slice(&REG_SERVICE_REQUEST.to_be_bytes());
    msg.extend_from_slice(&[0u8; 8]); // client_context: primary ref uid {0, 0}
    msg.extend_from_slice(&0u32.to_be_bytes()); // reg_index
    msg.extend_from_slice(&data);
    Ok(msg)
}

/// A live `DNSServiceRegister` registration. Dropping it closes the connection, which is how
/// `DNSServiceRefDeallocate` deregisters the service in mdnsd.
#[derive(Debug)]
pub struct MdnsdRegistration {
    stream: UnixStream,
    name: String,
    regtype: String,
}

impl MdnsdRegistration {
    /// `DNSServiceRegister(&ref, 0, 0, name, regtype, NULL, NULL, htobe16(port), txt...)` against
    /// the Android mdnsd socket.
    pub fn register(name: &str, regtype: &str, port: u16, txt: &[u8]) -> Result<Self, MdnsdError> {
        Self::register_at(Path::new(MDNSD_SOCKET_PATH), name, regtype, port, txt)
    }

    /// [`Self::register`] against an explicit daemon socket path (tests use a fake daemon).
    pub fn register_at(
        path: &Path,
        name: &str,
        regtype: &str,
        port: u16,
        txt: &[u8],
    ) -> Result<Self, MdnsdError> {
        Self::register_with_retry(path, name, regtype, port, txt, Duration::from_secs(1))
    }

    fn register_with_retry(
        path: &Path,
        name: &str,
        regtype: &str,
        port: u16,
        txt: &[u8],
        retry_delay: Duration,
    ) -> Result<Self, MdnsdError> {
        // DNSServiceRegister validates and encodes before nothing else can fail on the wire.
        let msg = encode_register_request(0, 0, name, regtype, "", "", port, txt)?;
        let mut stream = connect_to_server(path, retry_delay)?;
        stream.write_all(&msg).map_err(MdnsdError::Io)?;
        stream
            .set_read_timeout(Some(DNSSD_CLIENT_TIMEOUT))
            .map_err(MdnsdError::Io)?;
        let mut err = [0u8; 4];
        stream.read_exact(&mut err).map_err(MdnsdError::Io)?;
        let _ = stream.set_read_timeout(None);
        match i32::from_be_bytes(err) {
            0 => Ok(Self {
                stream,
                name: name.to_string(),
                regtype: regtype.to_string(),
            }),
            code => Err(MdnsdError::Daemon(code)),
        }
    }

    /// The registered instance name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The registered service type (e.g. `_adb-tls-connect._tcp`).
    pub fn regtype(&self) -> &str {
        &self.regtype
    }

    /// The daemon connection (kept open for the registration's lifetime).
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }
}

/// `ConnectToServer`: try `DNSSD_CLIENT_MAXTRIES` times, sleeping between attempts, because
/// the daemon may still be starting.
fn connect_to_server(path: &Path, retry_delay: Duration) -> Result<UnixStream, MdnsdError> {
    let mut tries = 0;
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e) => {
                tries += 1;
                if tries < DNSSD_CLIENT_MAXTRIES {
                    std::thread::sleep(retry_delay);
                } else {
                    return Err(MdnsdError::Connect(e));
                }
            }
        }
    }
}

/// AOSP `MdnsWorkerThread::EnsureMdnsdStarted`: if `init.svc.mdnsd` is not `running`, ask init
/// to `ctl.start mdnsd` and wait up to 5 s for it.
pub fn ensure_mdnsd_started() {
    let get = crate::android_os::get_android_property_sync;
    if get("init.svc.mdnsd").as_deref() == Some("running") {
        return;
    }
    if let Err(e) = crate::property::set_property_sync("ctl.start", "mdnsd") {
        warn!("failed to request ctl.start mdnsd: {e}");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if get("init.svc.mdnsd").as_deref() == Some("running") {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    tracing::error!("Could not start mdnsd.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    fn temp_socket(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "adbd-mdnsd-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mdnsd");
        (dir, sock)
    }

    /// Fake mdnsd: accepts one connection, reads one full request, answers `reply`, then reports
    /// the request bytes and (once the client closes) EOF on the channel.
    fn fake_daemon(
        listener: UnixListener,
        reply: i32,
    ) -> (
        mpsc::Receiver<Vec<u8>>,
        mpsc::Receiver<()>,
        std::thread::JoinHandle<()>,
    ) {
        let (req_tx, req_rx) = mpsc::channel();
        let (eof_tx, eof_rx) = mpsc::channel();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hdr = [0u8; IPC_HDR_LEN];
            s.read_exact(&mut hdr).unwrap();
            let datalen = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let mut data = vec![0u8; datalen];
            s.read_exact(&mut data).unwrap();
            let mut all = hdr.to_vec();
            all.extend_from_slice(&data);
            req_tx.send(all).unwrap();
            s.write_all(&reply.to_be_bytes()).unwrap();
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest);
            eof_tx.send(()).unwrap();
        });
        (req_rx, eof_rx, h)
    }

    fn expected_request(name: &str, regtype: &str, port: u16, txt: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&[0, 0, 0, 0]); // flags
        data.extend_from_slice(&[0, 0, 0, 0]); // interfaceIndex
        data.extend_from_slice(name.as_bytes());
        data.push(0);
        data.extend_from_slice(regtype.as_bytes());
        data.push(0);
        data.push(0); // domain ""
        data.push(0); // host ""
        data.extend_from_slice(&[(port >> 8) as u8, port as u8]);
        data.extend_from_slice(&[(txt.len() >> 8) as u8, txt.len() as u8]);
        data.extend_from_slice(txt);
        let mut msg = vec![0, 0, 0, 1]; // version
        msg.extend_from_slice(&(data.len() as u32).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]); // ipc_flags
        msg.extend_from_slice(&[0, 0, 0, 5]); // reg_service_request
        msg.extend_from_slice(&[0; 8]); // client_context
        msg.extend_from_slice(&[0, 0, 0, 0]); // reg_index
        msg.extend_from_slice(&data);
        msg
    }

    #[test]
    fn txt_record_is_sorted_like_std_map() {
        let txt = encode_txt_record(&[("v", "1"), ("name", "Pixel 9"), ("api", "36")]);
        assert_eq!(txt, b"\x06api=36\x0cname=Pixel 9\x03v=1".to_vec());
        let long = "x".repeat(260);
        let txt = encode_txt_record(&[("v", "1"), ("name", long.as_str())]);
        assert_eq!(txt, b"\x03v=1".to_vec());
        // Exactly 255 bytes (k + '=' + v) still fits.
        let v = "y".repeat(253);
        let txt = encode_txt_record(&[("a", v.as_str())]);
        assert_eq!(txt[0], 255);
        assert_eq!(txt.len(), 256);
    }

    #[test]
    fn register_request_bytes_match_libmdnssd() {
        let txt = encode_txt_record(&[("v", "1"), ("name", "M"), ("api", "34")]);
        let msg = encode_register_request(
            0,
            0,
            "adb-SER-abc123",
            "_adb-tls-connect._tcp",
            "",
            "",
            0x9abc,
            &txt,
        )
        .unwrap();
        assert_eq!(
            msg,
            expected_request("adb-SER-abc123", "_adb-tls-connect._tcp", 0x9abc, &txt)
        );
        assert_eq!(
            &msg[..IPC_HDR_LEN],
            {
                let datalen = (msg.len() - IPC_HDR_LEN) as u32;
                let mut h = vec![0, 0, 0, 1];
                h.extend_from_slice(&datalen.to_be_bytes());
                h.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
                h.extend_from_slice(&[0; 12]);
                h
            }
            .as_slice()
        );
        assert!(matches!(
            encode_register_request(0, 0, "a\0b", "_adb._tcp", "", "", 1, &[]),
            Err(MdnsdError::BadParam(_))
        ));
        assert!(matches!(
            encode_register_request(0, 0, "a", "_adb._tcp", "", "", 1, &vec![0u8; 70000]),
            Err(MdnsdError::BadParam(_))
        ));
    }

    #[test]
    fn register_success_keeps_connection_until_drop() {
        let (dir, sock) = temp_socket("ok");
        let listener = UnixListener::bind(&sock).unwrap();
        let (req_rx, eof_rx, h) = fake_daemon(listener, 0);
        let txt = encode_txt_record(&[("v", "1")]);
        let reg = MdnsdRegistration::register_at(&sock, "adb-X-123456", "_adb._tcp", 5555, &txt)
            .expect("registration succeeds");
        assert_eq!(reg.name(), "adb-X-123456");
        assert_eq!(reg.regtype(), "_adb._tcp");
        let req = req_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            req,
            expected_request("adb-X-123456", "_adb._tcp", 5555, &txt)
        );
        // Still registered: the daemon has not seen EOF.
        assert!(eof_rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(reg);
        eof_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("dropping the registration closes the mdnsd connection");
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn register_daemon_error_is_reported() {
        let (dir, sock) = temp_socket("err");
        let listener = UnixListener::bind(&sock).unwrap();
        let (_req_rx, eof_rx, h) = fake_daemon(listener, -65548); // NameConflict
        let err = MdnsdRegistration::register_at(&sock, "n", "_adb._tcp", 1, &[]).unwrap_err();
        assert!(matches!(err, MdnsdError::Daemon(-65548)), "{err:?}");
        assert_eq!(err.code(), -65548);
        // The failed ref is deallocated: connection closed.
        eof_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn register_daemon_hangup_is_io_error() {
        let (dir, sock) = temp_socket("hup");
        let listener = UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hdr = [0u8; IPC_HDR_LEN];
            s.read_exact(&mut hdr).unwrap();
        });
        let err = MdnsdRegistration::register_at(&sock, "n", "_adb._tcp", 1, &[]).unwrap_err();
        assert!(matches!(err, MdnsdError::Io(_)), "{err:?}");
        assert_eq!(err.code(), K_DNS_SERVICE_ERR_SERVICE_NOT_RUNNING);
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_daemon_is_connect_error_after_retries() {
        let (dir, sock) = temp_socket("none");
        let t0 = Instant::now();
        let err = MdnsdRegistration::register_with_retry(
            &sock,
            "n",
            "_adb._tcp",
            1,
            &[],
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert!(matches!(err, MdnsdError::Connect(_)), "{err:?}");
        assert_eq!(err.code(), K_DNS_SERVICE_ERR_SERVICE_NOT_RUNNING);
        // DNSSD_CLIENT_MAXTRIES attempts -> three sleeps.
        assert!(t0.elapsed() >= Duration::from_millis(30));
        let _ = std::fs::remove_dir_all(dir);
    }
}

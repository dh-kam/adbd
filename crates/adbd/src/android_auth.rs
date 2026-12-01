//! Android `adbd_auth` framework IPC (`/dev/socket/adbd`) & system `adb_keys` loader.
//!
//! Mirrors AOSP `frameworks/native/libs/adbd_auth/adbd_auth.cpp` and
//! `frameworks/base/services/core/java/com/android/server/adb/AdbDebuggingManager.java`:
//!
//! * `init` creates `/dev/socket/adbd` as a **`SOCK_SEQPACKET` server socket owned by adbd**
//!   (the fd is handed over through the `ANDROID_SOCKET_adbd` environment variable).
//!   `system_server` (`AdbDebuggingManager`) connects to it as the client. The most recent
//!   framework connection replaces any previous one.
//! * The channel is message oriented: one `send()` = one message, no length prefix.
//!
//! Outbound (adbd → framework):
//! - `PK<pubkey>` — prompt the user ("Allow USB debugging?")
//! - `CK<pubkey>` — key authenticated / host connected
//! - `DC<pubkey>` — host disconnected
//! - `WE<pubkey>` — TLS (wireless) host connected
//! - `WF<pubkey>` — TLS (wireless) host disconnected
//! - `TP<u16 LE>` — TLS server port
//!
//! Inbound (framework → adbd):
//! - `OK` — approve the currently dispatched prompt
//! - `NO` — deny the currently dispatched prompt
//! - `DD<pubkey>` — revoke key (remove from authorized set, kick active sessions using it)
//! - `KL` — `adb_keys` changed (files are re-read on every authentication anyway)
//!
//! Like AOSP `libadbd_auth` (`DispatchPendingPrompt` / `dispatched_prompt_`) only ONE `PK` is
//! outstanding at a time: the bare `OK`/`NO` reply always refers to the dialog the user is looking
//! at, never to some other queued key. An approval is valid only for the requesting connection
//! ("Always allow" is persisted by `system_server` into `/data/misc/adb/adb_keys`).
//! - `ST` — status/ignored

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use adb_proto::AdbPublicKey;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::{RwLock, broadcast, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub const ADBD_AUTH_SOCKET_PATH: &str = "/dev/socket/adbd";

/// Environment variable through which Android `init` passes the pre-created control socket.
pub const ANDROID_SOCKET_ADBD_ENV: &str = "ANDROID_SOCKET_adbd";

/// `adb_keys` file paths checked by upstream `adbd` (`adbd_auth.cpp` `key_paths`).
pub const ANDROID_ADB_KEY_PATHS: &[&str] = &["/adb_keys", "/data/misc/adb/adb_keys"];

/// Load all valid RSA public keys from standard Android `adb_keys` paths (ignoring missing files).
pub fn load_android_authorized_keys() -> Vec<AdbPublicKey> {
    let mut keys = Vec::new();
    for path in ANDROID_ADB_KEY_PATHS {
        if let Ok(loaded) = AdbPublicKey::load_authorized_keys_file(Path::new(path)) {
            info!(
                path,
                count = loaded.len(),
                "loaded Android authorized adb_keys"
            );
            keys.extend(loaded);
        }
    }
    keys
}

/// Maximum size of a single framework message (AOSP uses a 4 KiB buffer; be generous).
const MAX_MESSAGE_SIZE: usize = 64 * 1024;
/// Capacity of the `DD<pubkey>` revocation broadcast channel (defeats lag on bulk revocations).
const REVOCATIONS_CHANNEL_CAPACITY: usize = 256;
/// Maximum number of queued interactive prompts (defeats pre-auth memory DoS).
const MAX_PENDING_PROMPTS: usize = 32;

#[cfg(any(target_os = "linux", target_os = "android"))]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const SEND_FLAGS: libc::c_int = 0;

// ---------------------------------------------------------------------------------------------
// Raw SOCK_SEQPACKET helpers
// ---------------------------------------------------------------------------------------------

fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

fn set_nonblock_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: plain fcntl calls on a caller-owned descriptor.
    unsafe {
        let fl = cvt(libc::fcntl(fd, libc::F_GETFL))?;
        cvt(libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK))?;
        let fdfl = cvt(libc::fcntl(fd, libc::F_GETFD))?;
        cvt(libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC))?;
    }
    Ok(())
}

fn new_seqpacket_socket() -> io::Result<OwnedFd> {
    // SAFETY: socket(2) returns a fresh descriptor that we immediately take ownership of.
    let fd = cvt(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0) })?;
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_nonblock_cloexec(owned.as_raw_fd())?;
    Ok(owned)
}

fn sockaddr_un_for(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: sockaddr_un is plain-old-data; all-zero is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid unix socket path: {}", path.display()),
        ));
    }
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = libc::c_char::from_ne_bytes([*src]);
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

fn register_fd(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: the `AsyncFd` takes ownership of `fd`, so the descriptor stays open and valid for
    // the entire lifetime of the registration (I/O-safety requirement of `AsyncFd::register`).
    unsafe { AsyncFd::register(fd) }.map_err(|e| e.into_parts().1)
}

fn bind_seqpacket_listener(path: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(path);
    }
    let fd = new_seqpacket_socket()?;
    // On Linux `unix_bind_bsd` uses `SOCK_INODE(sock)->i_mode & ~umask`, so `fchmod(fd, 0o660)`
    // BEFORE `bind()` prevents any world-writable `0o777` window even under `umask(0)`, without
    // mutating process-global umask on a multi-threaded runtime.
    let fchmod_ok = unsafe { libc::fchmod(fd.as_raw_fd(), 0o660) } == 0;
    let (addr, len) = sockaddr_un_for(path)?;
    // SAFETY: `addr` is a properly initialised sockaddr_un of length `len`.
    cvt(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            len,
        )
    })?;
    if !fchmod_ok
        && let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
        && (meta.mode() & 0o007) != 0
        && let Ok(cpath) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
            path.as_os_str(),
        ))
    {
        let _ = unsafe { libc::chmod(cpath.as_ptr(), 0o660) };
    }
    cvt(unsafe { libc::listen(fd.as_raw_fd(), 4) })?;
    Ok(fd)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn verify_framework_peer_cred(fd: RawFd, is_system_socket: bool) -> io::Result<()> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid out-pointers for SO_PEERCRED.
    cvt(unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    })?;
    if (len as usize) < std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "short SO_PEERCRED from adbd_auth peer",
        ));
    }
    let my_uid = unsafe { libc::geteuid() };
    let allowed = if crate::android_os::is_android() && is_system_socket {
        // On Android `/dev/socket/adbd`, only root (0) or system_server (AID_SYSTEM = 1000)
        // is authorized to control ADB authentication.
        cred.uid == crate::android_os::AID_ROOT || cred.uid == crate::android_os::AID_SYSTEM
    } else {
        // Off-device / test sockets also permit our own effective UID.
        cred.uid == crate::android_os::AID_ROOT
            || cred.uid == crate::android_os::AID_SYSTEM
            || cred.uid == my_uid
    };
    if !allowed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "unauthorized adbd_auth peer uid={} pid={}",
                cred.uid, cred.pid
            ),
        ));
    }
    Ok(())
}

static INIT_SOCKET_TAKEN: AtomicBool = AtomicBool::new(false);

/// Take ownership of the `init`-provided control socket (`ANDROID_SOCKET_adbd`), once per process.
fn take_init_socket() -> io::Result<Option<OwnedFd>> {
    let Ok(val) = std::env::var(ANDROID_SOCKET_ADBD_ENV) else {
        return Ok(None);
    };
    let Ok(fd) = val.trim().parse::<RawFd>() else {
        warn!("ignoring malformed {ANDROID_SOCKET_ADBD_ENV}={val:?}");
        return Ok(None);
    };
    if fd < 0 || INIT_SOCKET_TAKEN.swap(true, Ordering::SeqCst) {
        return Ok(None);
    }
    // SAFETY: validity probe only.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        warn!("{ANDROID_SOCKET_ADBD_ENV}={fd} is not an open descriptor");
        return Ok(None);
    }
    // SAFETY: init hands this descriptor to us exclusively; we take ownership exactly once.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_nonblock_cloexec(fd)?;
    // AOSP adbd_auth calls listen(fd, 4) on the init socket.
    cvt(unsafe { libc::listen(fd, 4) })?;
    info!(fd, "using init-provided adbd_auth control socket");
    Ok(Some(owned))
}

async fn seq_send(fd: &AsyncFd<OwnedFd>, msg: &[u8]) -> io::Result<()> {
    fd.async_io(Interest::WRITABLE, |fd| {
        loop {
            // SAFETY: `msg` is a valid buffer of `msg.len()` bytes.
            let n = unsafe {
                libc::send(
                    fd.as_raw_fd(),
                    msg.as_ptr().cast::<libc::c_void>(),
                    msg.len(),
                    SEND_FLAGS,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n as usize != msg.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short SOCK_SEQPACKET send",
                ));
            }
            return Ok(());
        }
    })
    .await
}

async fn seq_recv(fd: &AsyncFd<OwnedFd>) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
    let n = fd
        .async_io(Interest::READABLE, |fd| {
            loop {
                // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
                let n = unsafe {
                    libc::recv(
                        fd.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }
        })
        .await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "adbd_auth peer closed the connection",
        ));
    }
    buf.truncate(n);
    Ok(buf)
}

async fn seq_accept(listener: &AsyncFd<OwnedFd>) -> io::Result<OwnedFd> {
    let fd = listener
        .async_io(Interest::READABLE, |l| {
            loop {
                // SAFETY: accept(2) with null address output pointers.
                let fd = unsafe {
                    libc::accept(l.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut())
                };
                if fd < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(fd);
            }
        })
        .await?;
    // SAFETY: freshly accepted descriptor, owned by us from here on.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_nonblock_cloexec(owned.as_raw_fd())?;
    Ok(owned)
}


fn message(tag: &[u8; 2], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + body.len());
    v.extend_from_slice(tag);
    v.extend_from_slice(body);
    v
}

/// `AdbTransportType` (`adbd_auth.h`, in sync with the framework's `AdbTransportType.aidl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AdbTransportType {
    Usb = 0,
    Wifi = 1,
    Vsock = 2,
}

fn tls_device_message(tag: &[u8; 2], transport: AdbTransportType, pubkey: &str) -> Vec<u8> {
    let key = pubkey.trim_end_matches('\0').as_bytes();
    let mut body = Vec::with_capacity(1 + key.len());
    body.push(transport as u8);
    body.extend_from_slice(key);
    message(tag, &body)
}

/// A `u8`-length-prefixed string (`ADBD_AUTH_REGISTER_BAD_NAME` when longer than 255 bytes).
fn u8_string(s: &str) -> io::Result<Vec<u8>> {
    let len = u8::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mDNS name too long (>255)"))?;
    let mut v = Vec::with_capacity(1 + s.len());
    v.push(len);
    v.extend_from_slice(s.as_bytes());
    Ok(v)
}

// ---------------------------------------------------------------------------------------------
// AdbdAuthServer
// ---------------------------------------------------------------------------------------------

struct PendingPrompt {
    id: u64,
    pubkey: String,
    reply: oneshot::Sender<bool>,
}

#[derive(Default)]
struct State {
    conn: Option<Arc<AsyncFd<OwnedFd>>>,
    generation: u64,
    /// Prompts waiting for their turn (not yet sent to the framework).
    pending: VecDeque<PendingPrompt>,
    /// The single prompt whose `PK` is currently shown by the framework.
    dispatched: Option<PendingPrompt>,
    next_prompt_id: u64,
    accept_task: Option<JoinHandle<()>>,
    reader_task: Option<JoinHandle<()>>,
}

struct Inner {
    authorized_keys: Arc<RwLock<Vec<AdbPublicKey>>>,
    state: std::sync::Mutex<State>,
    /// Serialises framework sends (dispatch + notifications).
    send_lock: tokio::sync::Mutex<()>,
    revocations: broadcast::Sender<String>,
    /// Android 17 `adbd_auth` v2+ wifi lifecycle (`W1` start / `W0` stop) requests.
    wifi_lifecycle: broadcast::Sender<bool>,
    connected_tx: watch::Sender<bool>,
    /// Socket file we created ourselves (removed on drop); `None` for init-provided sockets.
    owned_path: Option<PathBuf>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(h) = st.accept_task.take() {
                h.abort();
            }
            if let Some(h) = st.reader_task.take() {
                h.abort();
            }
        }
        if let Some(p) = &self.owned_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Inner {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn install_connection(self: &Arc<Self>, fd: OwnedFd) -> io::Result<()> {
        let conn = Arc::new(register_fd(fd)?);
        {
            let mut st = self.lock();
            st.generation += 1;
            let generation = st.generation;
            if st.conn.is_some() {
                info!("new adbd_auth framework connection replaces the previous one");
            } else {
                info!("adbd_auth framework (system_server) connected");
            }
            st.conn = Some(conn.clone());
            // Only the prompt already dispatched to the previous framework instance can never be
            // answered; keep live queued prompts in `st.pending` and dispatch the next one now.
            st.dispatched = None;
            st.pending.retain(|p| !p.reply.is_closed());
            if let Some(h) = st.reader_task.take() {
                h.abort();
            }
            st.reader_task = Some(tokio::spawn(reader_loop(
                Arc::downgrade(self),
                conn,
                generation,
            )));
        }
        self.connected_tx.send_replace(true);
        self.dispatch_next().await;
        Ok(())
    }

    /// Send the next live queued prompt if none is outstanding (AOSP `DispatchPendingPrompt`).
    async fn dispatch_next(&self) {
        let _send = self.send_lock.lock().await;
        let (conn, msg, generation) = {
            let mut st = self.lock();
            if st.dispatched.is_some() {
                return;
            }
            let Some(conn) = st.conn.clone() else { return };
            let generation = st.generation;
            let next = loop {
                match st.pending.pop_front() {
                    None => return,
                    // Requester timed out / disconnected while queued: never show it.
                    Some(p) if p.reply.is_closed() => continue,
                    Some(p) => break p,
                }
            };
            let msg = message(b"PK", next.pubkey.as_bytes());
            st.dispatched = Some(next);
            (conn, msg, generation)
        };
        if let Err(e) = seq_send(&conn, &msg).await {
            warn!("adbd_auth PK send failed: {e}");
            // Fail only the prompt whose send failed and return immediately so remaining queued
            // prompts stay intact for framework reconnect instead of draining/failing them all.
            let mut st = self.lock();
            if st.generation == generation {
                st.dispatched = None;
            }
        }
    }

    fn connection_lost(&self, generation: u64) {
        let mut st = self.lock();
        if st.generation != generation {
            return;
        }
        st.conn = None;
        // Clear only the dispatched prompt shown on the lost framework; keep live queued prompts
        // in `st.pending` so they are dispatched once `system_server` reconnects.
        st.dispatched = None;
        st.pending.retain(|p| !p.reply.is_closed());
        st.reader_task = None;
        drop(st);
        self.connected_tx.send_replace(false);
        info!("adbd_auth framework connection lost");
    }

    async fn handle_message(&self, msg: &[u8]) {
        if msg.len() < 2 {
            warn!(len = msg.len(), "ignoring runt adbd_auth framework message");
            return;
        }
        let (tag, body) = msg.split_at(2);
        match tag {
            b"OK" | b"NO" => {
                let approved = tag == b"OK";
                let Some(p) = self.lock().dispatched.take() else {
                    warn!(
                        "adbd_auth framework sent {} without a dispatched prompt",
                        String::from_utf8_lossy(tag)
                    );
                    return;
                };
                debug!(id = p.id, approved, "adbd_auth prompt answered");
                // The requester may have gone away meanwhile: then the answer is simply dropped.
                let _ = p.reply.send(approved);
                self.dispatch_next().await;
            }
            b"DD" => {
                let pk = String::from_utf8_lossy(body)
                    .trim_end_matches('\0')
                    .trim()
                    .to_string();
                let removed = match AdbPublicKey::parse(&pk) {
                    Ok(key) => {
                        let mut keys = self.authorized_keys.write().await;
                        let before = keys.len();
                        keys.retain(|k| k.rsa_public_key() != key.rsa_public_key());
                        before - keys.len()
                    }
                    Err(e) => {
                        warn!("adbd_auth DD with unparseable key ({e})");
                        0
                    }
                };
                info!(removed, "adbd_auth framework revoked key (DD)");
                let _ = self.revocations.send(pk);
            }
            b"KL" => {
                // `adb_keys` files are re-read on every authentication; nothing is cached here.
                info!("adbd_auth KL: adb_keys changed");
            }
            b"ST" => debug!("adbd_auth framework status message (ignored)"),
            // Android 17 (adbd_auth v2): the framework asks adbd to start / stop ADB Wifi.
            b"W1" | b"W0" => {
                let start = tag == b"W1";
                info!(start, "adbd_auth framework wifi lifecycle request");
                let _ = self.wifi_lifecycle.send(start);
            }
            _ => warn!(
                tag = %String::from_utf8_lossy(tag),
                len = msg.len(),
                "ignoring unknown adbd_auth framework message"
            ),
        }
    }
}

async fn accept_loop(weak: Weak<Inner>, listener: AsyncFd<OwnedFd>, is_system_socket: bool) {
    loop {
        match seq_accept(&listener).await {
            Ok(fd) => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if let Err(e) = verify_framework_peer_cred(fd.as_raw_fd(), is_system_socket) {
                    warn!("rejecting unauthorized adbd_auth peer: {e}");
                    continue;
                }
                let Some(inner) = weak.upgrade() else { return };
                if let Err(e) = inner.install_connection(fd).await {
                    warn!("failed to register adbd_auth framework connection: {e}");
                }
            }
            Err(e) => {
                if weak.strong_count() == 0 {
                    return;
                }
                warn!("adbd_auth accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn reader_loop(weak: Weak<Inner>, conn: Arc<AsyncFd<OwnedFd>>, generation: u64) {
    loop {
        match seq_recv(&conn).await {
            Ok(msg) => {
                let Some(inner) = weak.upgrade() else { return };
                inner.handle_message(&msg).await;
            }
            Err(e) => {
                debug!("adbd_auth framework read ended: {e}");
                break;
            }
        }
    }
    if let Some(inner) = weak.upgrade() {
        inner.connection_lost(generation);
    }
}

/// Removes a still-queued prompt when its requester gives up (timeout, disconnect, cancel).
/// A prompt that is already on screen stays dispatched until the user answers it; that answer is
/// then discarded because nobody is waiting for it.
struct PendingGuard<'a> {
    inner: &'a Inner,
    id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.inner.lock().pending.retain(|p| p.id != self.id);
    }
}

/// adbd-side server of the AOSP `adbd_auth` framework socket.
#[derive(Clone)]
pub struct AdbdAuthServer {
    inner: Arc<Inner>,
}

impl AdbdAuthServer {
    /// Use the init-provided fd from `ANDROID_SOCKET_adbd` if set, else bind+listen a
    /// `SOCK_SEQPACKET` socket at `path` (removing a stale socket file first ONLY if it is a
    /// socket). Spawns a background accept/read loop (latest framework connection replaces any
    /// previous one). Must be called from within a Tokio runtime.
    pub fn start(path: &Path, authorized_keys: Arc<RwLock<Vec<AdbPublicKey>>>) -> io::Result<Self> {
        let (listener_fd, owned_path) = match take_init_socket()? {
            Some(fd) => (fd, None),
            None => (bind_seqpacket_listener(path)?, Some(path.to_path_buf())),
        };
        let is_system_socket = owned_path.is_none() || path == Path::new(ADBD_AUTH_SOCKET_PATH);
        let listener = match register_fd(listener_fd) {
            Ok(l) => l,
            Err(e) => {
                if let Some(p) = &owned_path {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
        };
        let (revocations, _) = broadcast::channel(REVOCATIONS_CHANNEL_CAPACITY);
        let (wifi_lifecycle, _) = broadcast::channel(16);
        let (connected_tx, _) = watch::channel(false);
        let inner = Arc::new(Inner {
            authorized_keys,
            state: std::sync::Mutex::new(State::default()),
            send_lock: tokio::sync::Mutex::new(()),
            revocations,
            wifi_lifecycle,
            connected_tx,
            owned_path,
        });
        let handle = tokio::spawn(accept_loop(
            Arc::downgrade(&inner),
            listener,
            is_system_socket,
        ));
        inner.lock().accept_task = Some(handle);
        info!(path = %path.display(), "adbd_auth framework socket listening (SOCK_SEQPACKET)");
        Ok(Self { inner })
    }

    pub fn is_framework_connected(&self) -> bool {
        self.inner.lock().conn.is_some()
    }

    /// Wait up to `timeout` for a framework connection; returns whether one is connected.
    pub async fn wait_for_framework(&self, timeout: Duration) -> bool {
        let mut rx = self.inner.connected_tx.subscribe();
        matches!(
            tokio::time::timeout(timeout, rx.wait_for(|c| *c)).await,
            Ok(Ok(_))
        )
    }

    /// Queue a `PK<pubkey>` prompt and wait (NO timeout inside; callers race it) for the user's
    /// answer. Only one prompt is shown at a time. Returns `Ok(false)` on `NO`, `Err` if no
    /// framework is connected or the connection is lost. The approval is NOT added to any shared
    /// key set: it authorizes only the requesting connection.
    pub async fn prompt_user_approval(&self, pubkey: &str) -> io::Result<bool> {
        let pubkey = pubkey.trim_end_matches('\0');
        let (id, rx) = {
            let mut st = self.inner.lock();
            if st.conn.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "adbd_auth framework not connected",
                ));
            }
            st.pending.retain(|p| !p.reply.is_closed());
            if st.pending.len() >= MAX_PENDING_PROMPTS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "adbd_auth pending prompt queue full",
                ));
            }
            st.next_prompt_id += 1;
            let id = st.next_prompt_id;
            let (tx, rx) = oneshot::channel();
            st.pending.push_back(PendingPrompt {
                id,
                pubkey: pubkey.to_string(),
                reply: tx,
            });
            (id, rx)
        };
        let _guard = PendingGuard {
            inner: &self.inner,
            id,
        };
        self.inner.dispatch_next().await;
        rx.await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "adbd_auth framework connection lost before reply",
            )
        })
    }

    async fn send_best_effort(&self, msg: Vec<u8>) {
        let _send = self.inner.send_lock.lock().await;
        let conn = self.inner.lock().conn.clone();
        let Some(conn) = conn else {
            debug!("adbd_auth framework not connected; dropping notification");
            return;
        };
        if let Err(e) = seq_send(&conn, &msg).await {
            debug!("adbd_auth notification send failed: {e}");
        }
    }

    /// `CK<pubkey>`: key authenticated / host connected.
    pub async fn notify_connected(&self, pubkey: &str) {
        self.send_best_effort(message(b"CK", pubkey.trim_end_matches('\0').as_bytes()))
            .await;
    }

    /// `DC<pubkey>`: host disconnected.
    pub async fn notify_disconnected(&self, pubkey: &str) {
        self.send_best_effort(message(b"DC", pubkey.trim_end_matches('\0').as_bytes()))
            .await;
    }

    /// `WE<type:u8><pubkey>`: TLS host connected (`adbd_auth_tls_device_connected`).
    pub async fn notify_tls_connected(&self, transport: AdbTransportType, pubkey: &str) {
        self.send_best_effort(tls_device_message(b"WE", transport, pubkey)).await;
    }

    /// `WF<type:u8><pubkey>`: TLS host disconnected (`adbd_auth_tls_device_disconnected`).
    pub async fn notify_tls_disconnected(&self, transport: AdbTransportType, pubkey: &str) {
        self.send_best_effort(tls_device_message(b"WF", transport, pubkey)).await;
    }

    /// `RS<u8 len><instance><u8 len><service type><u16 LE port>`: ask the framework (NsdManager)
    /// to advertise an mDNS service (Android 17 `adbd_auth_register_service`).
    pub async fn register_service(&self, instance: &str, service_type: &str, port: u16) -> io::Result<()> {
        let mut body = u8_string(instance)?;
        body.extend(u8_string(service_type)?);
        body.extend_from_slice(&port.to_le_bytes());
        self.send_best_effort(message(b"RS", &body)).await;
        Ok(())
    }

    /// `US<u8 len><instance><u8 len><service type>` (Android 17 `adbd_auth_unregister_service`).
    pub async fn unregister_service(&self, instance: &str, service_type: &str) -> io::Result<()> {
        let mut body = u8_string(instance)?;
        body.extend(u8_string(service_type)?);
        self.send_best_effort(message(b"US", &body)).await;
        Ok(())
    }

    /// Framework wifi lifecycle requests: `true` = `W1` (start ADB Wifi), `false` = `W0` (stop).
    pub fn subscribe_wifi_lifecycle(&self) -> broadcast::Receiver<bool> {
        self.inner.wifi_lifecycle.subscribe()
    }

    /// `TP<u16 LE>`: TLS server port.
    pub async fn notify_tls_port(&self, port: u16) {
        self.send_best_effort(message(b"TP", &port.to_le_bytes()))
            .await;
    }

    /// Broadcast of pubkey strings revoked via `DD<pubkey>` (after removal from `authorized_keys`).
    pub fn subscribe_revocations(&self) -> broadcast::Receiver<String> {
        self.inner.revocations.subscribe()
    }
}

// ---------------------------------------------------------------------------------------------
// SeqpacketClient (system_server stand-in for tests / tooling)
// ---------------------------------------------------------------------------------------------

/// Test/tooling helper: a `SOCK_SEQPACKET` client connection (acts like `system_server`).
pub struct SeqpacketClient {
    fd: AsyncFd<OwnedFd>,
}

impl SeqpacketClient {
    pub async fn connect(path: &Path) -> io::Result<Self> {
        let fd = new_seqpacket_socket()?;
        let (addr, len) = sockaddr_un_for(path)?;
        // SAFETY: `addr` is a valid sockaddr_un of length `len`.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                len,
            )
        };
        let in_progress = if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINPROGRESS) {
                true
            } else {
                return Err(err);
            }
        } else {
            false
        };
        let fd = register_fd(fd)?;
        if in_progress {
            let _ = fd.writable().await?;
            let mut so_err: libc::c_int = 0;
            let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: valid out-pointers for SO_ERROR.
            cvt(unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut so_len,
                )
            })?;
            if so_err != 0 {
                return Err(io::Error::from_raw_os_error(so_err));
            }
        }
        Ok(Self { fd })
    }

    pub async fn send(&self, msg: &[u8]) -> io::Result<()> {
        seq_send(&self.fd, msg).await
    }

    /// Receive one message; `Err(UnexpectedEof)` when the peer closed.
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        seq_recv(&self.fd).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sock(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "radb_auth_unit_{tag}_{}_{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ))
    }

    async fn connect_retry(path: &Path, server: &AdbdAuthServer) -> SeqpacketClient {
        let client = SeqpacketClient::connect(path).await.unwrap();
        assert!(server.wait_for_framework(Duration::from_secs(5)).await);
        client
    }

    #[tokio::test]
    async fn one_prompt_at_a_time_and_no_key_persistence() {
        let path = temp_sock("fifo");
        let keys = Arc::new(RwLock::new(Vec::new()));
        let server = AdbdAuthServer::start(&path, keys.clone()).unwrap();
        assert!(!server.is_framework_connected());
        assert!(server.prompt_user_approval("x").await.is_err());

        let client = connect_retry(&path, &server).await;
        assert!(server.is_framework_connected());

        let s1 = server.clone();
        let a = tokio::spawn(async move { s1.prompt_user_approval("keyA").await });
        assert_eq!(client.recv().await.unwrap(), b"PKkeyA");
        let s2 = server.clone();
        let b = tokio::spawn(async move { s2.prompt_user_approval("keyB").await });
        // B must NOT be sent while A is on screen.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), client.recv())
                .await
                .is_err(),
            "second PK sent while the first prompt is outstanding"
        );
        client.send(b"NO").await.unwrap();
        assert!(!a.await.unwrap().unwrap());
        assert_eq!(client.recv().await.unwrap(), b"PKkeyB");
        client.send(b"OK").await.unwrap();
        assert!(b.await.unwrap().unwrap());
        assert!(keys.read().await.is_empty(), "approval must not be persisted globally");

        // Notifications use the right tags.
        server.notify_connected("pk1").await;
        assert_eq!(client.recv().await.unwrap(), b"CKpk1");
        server.notify_tls_port(0x1234).await;
        assert_eq!(client.recv().await.unwrap(), b"TP\x34\x12");

        // Losing the framework fails outstanding prompts.
        let s3 = server.clone();
        let c = tokio::spawn(async move { s3.prompt_user_approval("keyC").await });
        assert_eq!(client.recv().await.unwrap(), b"PKkeyC");
        drop(client);
        assert!(c.await.unwrap().is_err());
        drop(server);
        assert!(!path.exists(), "socket file removed on drop");
    }

    /// Attack: a stale prompt (requester gone) must never consume the answer meant for the
    /// user's own dialog, and must never authorize anything.
    #[tokio::test]
    async fn abandoned_prompts_never_steal_approval() {
        let path = temp_sock("stale");
        let keys = Arc::new(RwLock::new(Vec::new()));
        let server = AdbdAuthServer::start(&path, keys.clone()).unwrap();
        let client = connect_retry(&path, &server).await;

        // Attacker prompt is shown, then the attacker disconnects (requester future dropped).
        let s1 = server.clone();
        let attacker = tokio::spawn(async move { s1.prompt_user_approval("attacker").await });
        assert_eq!(client.recv().await.unwrap(), b"PKattacker");
        // A second, queued attacker prompt is abandoned before being shown.
        let s2 = server.clone();
        let queued = tokio::spawn(async move { s2.prompt_user_approval("queued").await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        attacker.abort();
        queued.abort();
        let _ = attacker.await;
        let _ = queued.await;

        // The victim prompts; the user first dismisses the stale dialog (it shows the attacker's
        // key), then the victim's own dialog appears and is approved.
        let s3 = server.clone();
        let victim = tokio::spawn(async move { s3.prompt_user_approval("victim").await });
        client.send(b"OK").await.unwrap(); // answers the stale attacker dialog: discarded
        assert_eq!(client.recv().await.unwrap(), b"PKvictim", "queued abandoned prompt skipped");
        client.send(b"OK").await.unwrap();
        assert!(victim.await.unwrap().unwrap());
        assert!(keys.read().await.is_empty());
    }

    #[tokio::test]
    async fn dd_revocation_removes_key_and_broadcasts() {
        let path = temp_sock("dd");
        let kp = adb_proto::AdbKeyPair::generate().unwrap();
        let pub_key = kp.to_public_key("victim@host");
        let line = pub_key.to_android_pubkey_line().unwrap();
        let keys = Arc::new(RwLock::new(vec![pub_key]));
        let server = AdbdAuthServer::start(&path, keys.clone()).unwrap();
        let mut revoked = server.subscribe_revocations();
        let client = connect_retry(&path, &server).await;

        client.send(format!("DD{line}").as_bytes()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), revoked.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, line.trim());
        assert!(keys.read().await.is_empty(), "revoked key must be removed");

        // A newer framework connection replaces the old one.
        let client2 = SeqpacketClient::connect(&path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        server.notify_disconnected("pkX").await;
        assert_eq!(client2.recv().await.unwrap(), b"DCpkX");
        drop(client);
    }

    /// Android 17 `adbd_auth` v3 wire formats (`adbd_auth.cpp` `SendPacket` / framework
    /// `AdbDebuggingManager` + `AdbdMessage` parsers).
    #[tokio::test]
    async fn android17_wire_formats() {
        let path = temp_sock("v3");
        let server = AdbdAuthServer::start(&path, Arc::new(RwLock::new(Vec::new()))).unwrap();
        let mut lifecycle = server.subscribe_wifi_lifecycle();
        let client = connect_retry(&path, &server).await;

        server.notify_tls_connected(AdbTransportType::Wifi, "QAAAkey\0").await;
        assert_eq!(client.recv().await.unwrap(), b"WE\x01QAAAkey");
        server.notify_tls_disconnected(AdbTransportType::Wifi, "QAAAkey").await;
        assert_eq!(client.recv().await.unwrap(), b"WF\x01QAAAkey");

        server.register_service("adb-X-abc", "_adb-tls-connect._tcp", 0x1234).await.unwrap();
        let mut want = b"RS\x09adb-X-abc\x15_adb-tls-connect._tcp".to_vec();
        want.extend_from_slice(&[0x34, 0x12]);
        assert_eq!(client.recv().await.unwrap(), want);
        server.unregister_service("adb-X-abc", "_adb-tls-connect._tcp").await.unwrap();
        assert_eq!(client.recv().await.unwrap(), b"US\x09adb-X-abc\x15_adb-tls-connect._tcp");
        assert!(server.register_service(&"x".repeat(256), "_adb._tcp", 1).await.is_err());

        client.send(b"W1").await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), lifecycle.recv()).await.unwrap().unwrap());
        client.send(b"W0").await.unwrap();
        assert!(!tokio::time::timeout(Duration::from_secs(5), lifecycle.recv()).await.unwrap().unwrap());
    }

    /// Regression for M-12: live queued prompts survive framework disconnect/reconnect and are
    /// automatically dispatched inside `install_connection`.
    #[tokio::test]
    async fn pending_prompts_survive_framework_reconnect_and_dispatch() {
        let path = temp_sock("reconnect_pending");
        let server = AdbdAuthServer::start(&path, Arc::new(RwLock::new(Vec::new()))).unwrap();
        let client1 = connect_retry(&path, &server).await;

        let s1 = server.clone();
        let first = tokio::spawn(async move { s1.prompt_user_approval("key1").await });
        assert_eq!(client1.recv().await.unwrap(), b"PKkey1");

        // Second prompt sits in `st.pending` while `key1` is dispatched.
        let s2 = server.clone();
        let second = tokio::spawn(async move { s2.prompt_user_approval("key2").await });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Framework crashes/disconnects: `key1` fails, `key2` stays live in `st.pending`.
        drop(client1);
        assert!(first.await.unwrap().is_err());

        // New framework reconnects: `install_connection` dispatches `PKkey2` immediately!
        let client2 = connect_retry(&path, &server).await;
        let msg = tokio::time::timeout(Duration::from_secs(2), client2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg, b"PKkey2");
        client2.send(b"OK").await.unwrap();
        assert!(second.await.unwrap().unwrap());
    }

    /// Regression for H-08 (bounded pending queue), C-08 (256-slot revocation channel),
    /// and L-08 (restricted non-init socket permissions).
    #[tokio::test]
    async fn bounded_pending_queue_revocation_burst_and_socket_mode() {
        use std::os::unix::fs::MetadataExt;

        let path = temp_sock("bounds");
        let server = AdbdAuthServer::start(&path, Arc::new(RwLock::new(Vec::new()))).unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            meta.mode() & 0o007,
            0,
            "non-init auth socket must not grant world permissions (mode={:o})",
            meta.mode() & 0o777
        );

        let mut rev = server.subscribe_revocations();
        let client = connect_retry(&path, &server).await;

        // 1. C-08: 64 bulk DD revocations must not lag a subscriber (capacity 256).
        for i in 0..64u32 {
            client
                .send(format!("DDkey_{i}").as_bytes())
                .await
                .unwrap();
        }
        for i in 0..64u32 {
            let got = tokio::time::timeout(Duration::from_secs(5), rev.recv())
                .await
                .unwrap()
                .expect("revocations broadcast must not lag on 64-key burst");
            assert_eq!(got, format!("key_{i}"));
        }

        // 2. H-08: fill `dispatched` (1) + `pending` (MAX_PENDING_PROMPTS = 32), then verify the
        // next prompt is rejected immediately instead of growing memory unboundedly.
        let s_disp = server.clone();
        let h_disp = tokio::spawn(async move { s_disp.prompt_user_approval("disp").await });
        assert_eq!(client.recv().await.unwrap(), b"PKdisp");

        let mut queued = Vec::new();
        for i in 0..MAX_PENDING_PROMPTS {
            let s = server.clone();
            queued.push(tokio::spawn(async move {
                s.prompt_user_approval(&format!("q{i}")).await
            }));
        }
        // Wait briefly until all MAX_PENDING_PROMPTS tasks have enqueued.
        for _ in 0..40 {
            if server.inner.lock().pending.len() == MAX_PENDING_PROMPTS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(server.inner.lock().pending.len(), MAX_PENDING_PROMPTS);

        let overflow = server.prompt_user_approval("overflow").await;
        assert!(overflow.is_err(), "queue above MAX_PENDING_PROMPTS must be rejected");

        for h in queued {
            h.abort();
        }
        h_disp.abort();
    }
}

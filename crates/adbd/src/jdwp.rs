//! Device-side JDWP registry, `@jdwp-control` abstract socket server, EOF auto-unregister,
//! real Android ART `SCM_RIGHTS` fd-passing (`jdwp:<pid>`), and AOSP 4-hex `track-jdwp`.
//!
//! ## PID trust policy (`@jdwp-control`)
//! The kernel-provided `SO_PEERCRED` credentials of the connecting process are authoritative:
//! - On Android (`target_os = "android"`), the registered PID is ALWAYS `cred.pid`; a differing
//!   client-claimed PID is ignored with a warning (this also handles PIDs > 0xFFFF that do not
//!   fit ART's 4-hex-digit announcement).
//! - On non-Android hosts (development / test harnesses), a differing claimed PID is accepted
//!   only when the peer runs under our own effective UID (same-user harness that simulates
//!   several "apps" from one process); otherwise `cred.pid` is used.
//!
//! The registry is capped at [`MAX_JDWP_PROCESSES`] entries.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use adb_proto::proto::ProcessEntry;
use bytes::Bytes;
use prost::Message;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, broadcast};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

#[cfg(target_os = "android")]
use std::os::android::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;

use crate::stream::DeviceStream;
use crate::track_app::AppProcessRegistry;

/// Maximum number of simultaneously registered JDWP processes.
pub const MAX_JDWP_PROCESSES: usize = 1024;
/// Timeout for a connecting VM to announce its PID on `@jdwp-control`.
const REGISTRATION_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout for passing a debugger fd to the VM over its control socket.
const FD_PASS_TIMEOUT: Duration = Duration::from_secs(5);
/// Wire size of Android 11–15 ART `libadbconnection_client` `struct ProcessInfo`.
const ART_PROCESS_INFO_SIZE: usize = 32;

static NEXT_REG_TOKEN: AtomicU64 = AtomicU64::new(1);

/// How `adbd` delivers a `jdwp:<pid>` connection to the registered process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JdwpAttachMode {
    /// Real Android ART `adbconnection` protocol: passes a fresh `socketpair` fd via `SCM_RIGHTS`.
    ScmRights,
    /// Direct socket bridge (used by simple test harnesses / legacy mocks).
    Direct,
}

/// Underlying Unix socket holding a registered VM's `@jdwp-control` connection.
pub enum JdwpControlSocket {
    /// Legacy Android <=10 / host test `SOCK_STREAM` socket.
    Stream(UnixStream),
    /// Android 11+ ART `libadbconnection` `SOCK_SEQPACKET` socket.
    Seqpacket(AsyncFd<OwnedFd>),
}

impl JdwpControlSocket {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Stream(s) => s.as_raw_fd(),
            Self::Seqpacket(fd) => fd.as_raw_fd(),
        }
    }

    async fn send_fd_async(&self, pass_fd: RawFd) -> io::Result<()> {
        match self {
            Self::Stream(s) => send_fd_via_scm_rights_async(s, pass_fd).await,
            Self::Seqpacket(afd) => loop {
                let mut guard = afd.writable().await?;
                match guard.try_io(|inner| send_fd_via_scm_rights(inner.as_raw_fd(), pass_fd)) {
                    Ok(res) => return res,
                    Err(_would_block) => continue,
                }
            },
        }
    }
}

pub struct JdwpProcess {
    pub pid: u32,
    pub mode: JdwpAttachMode,
    pub stream: Mutex<JdwpControlSocket>,
}

/// One connected VM (AOSP `JdwpProcess` in `daemon/jdwp_service.cpp`). Like AOSP, every VM
/// stays registered for as long as its control socket is open, whatever its flags: `track-jdwp`
/// and `jdwp:<pid>` only see `debuggable` ones, `track-app` debuggable or profileable ones.
struct RegisteredJdwp {
    proc: Arc<JdwpProcess>,
    watcher: Option<JoinHandle<()>>,
    token: u64,
    /// Latest `ProcessInfo` from the VM (initial registration, then every update).
    entry: ProcessEntry,
}

impl RegisteredJdwp {
    fn in_jdwp_list(&self) -> bool {
        self.entry.debuggable
    }
}

/// AOSP `app_process_list`: only debuggable or profileable processes are reported.
fn in_app_list(entry: &ProcessEntry) -> bool {
    entry.debuggable || entry.profileable
}

#[derive(Clone)]
pub struct JdwpRegistry {
    processes: Arc<Mutex<HashMap<u32, RegisteredJdwp>>>,
    change_tx: broadcast::Sender<()>,
    app_registry: Option<AppProcessRegistry>,
    /// cgroup v2 mount point used for the `FreezerState` check (overridable in tests).
    cgroup_root: Arc<std::path::Path>,
}

impl Default for JdwpRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl JdwpRegistry {
    pub fn new() -> Self {
        let (change_tx, _) = broadcast::channel(64);
        Self {
            processes: Arc::new(Mutex::new(HashMap::new())),
            change_tx,
            app_registry: None,
            cgroup_root: Arc::from(std::path::Path::new(CGROUP_V2_ROOT)),
        }
    }

    /// Create a JDWP registry synchronized with `track-app`'s [`AppProcessRegistry`].
    pub fn with_app_registry(app_registry: AppProcessRegistry) -> Self {
        let (change_tx, _) = broadcast::channel(64);
        Self {
            processes: Arc::new(Mutex::new(HashMap::new())),
            change_tx,
            app_registry: Some(app_registry),
            cgroup_root: Arc::from(std::path::Path::new(CGROUP_V2_ROOT)),
        }
    }

    pub async fn register(&self, pid: u32, stream: UnixStream) {
        self.register_with_mode(pid, stream, JdwpAttachMode::Direct)
            .await;
    }

    pub async fn register_with_mode(&self, pid: u32, stream: UnixStream, mode: JdwpAttachMode) {
        self.register_socket(pid, JdwpControlSocket::Stream(stream), mode, None)
            .await;
    }

    /// Register a VM connected over either `SOCK_STREAM` or Android 11+ `SOCK_SEQPACKET`,
    /// optionally syncing its [`ProcessEntry`] into `track-app`. For `SCM_RIGHTS` VMs a
    /// watcher removes the process on peer EOF; on `SOCK_SEQPACKET` it also applies every
    /// `ProcessInfo` update the VM sends (AOSP `jdwp_process_event` FDE_READ).
    pub async fn register_socket(
        &self,
        pid: u32,
        socket: JdwpControlSocket,
        mode: JdwpAttachMode,
        app_entry: Option<ProcessEntry>,
    ) {
        let seqpacket = matches!(socket, JdwpControlSocket::Seqpacket(_));
        // Duplicate the control fd for an independent, event-driven watcher (does not
        // contend on the per-process stream mutex used for fd passing / bridging).
        let watch_fd = if mode == JdwpAttachMode::ScmRights {
            match dup_cloexec(socket.as_raw_fd()) {
                Ok(fd) => Some(fd),
                Err(e) => {
                    warn!(pid, "failed to dup JDWP control fd for EOF watcher: {e}");
                    None
                }
            }
        } else {
            None
        };

        let token = NEXT_REG_TOKEN.fetch_add(1, Ordering::Relaxed);
        let entry = match app_entry {
            Some(e) => e,
            None => build_process_entry(pid, true, false, None, None).await,
        };

        let proc = Arc::new(JdwpProcess {
            pid,
            mode,
            stream: Mutex::new(socket),
        });
        let debuggable = entry.debuggable;
        {
            let mut map = self.processes.lock().await;
            if map.len() >= MAX_JDWP_PROCESSES && !map.contains_key(&pid) {
                warn!(
                    pid,
                    "JDWP registry full ({MAX_JDWP_PROCESSES}); rejecting registration"
                );
                return;
            }
            let old = map.insert(
                pid,
                RegisteredJdwp {
                    proc: proc.clone(),
                    watcher: None,
                    token,
                    entry: entry.clone(),
                },
            );
            let old_in_jdwp = old.as_ref().is_some_and(RegisteredJdwp::in_jdwp_list);
            let old_in_apps = old.as_ref().is_some_and(|o| in_app_list(&o.entry));
            if let Some(h) = old.and_then(|o| o.watcher) {
                h.abort();
            }
            if let Some(apps) = &self.app_registry {
                if in_app_list(&entry) {
                    apps.upsert(entry).await;
                } else if old_in_apps {
                    apps.remove(i64::from(pid)).await;
                }
            }
            if debuggable || old_in_jdwp {
                let _ = self.change_tx.send(());
            }
        }
        info!(pid, ?mode, debuggable, "registered JDWP process");

        // For SCM_RIGHTS control sockets (real ART VMs), watch for peer EOF/HUP so crashing or
        // exiting apps automatically disappear from `track-jdwp` and `track-app`.
        if let Some(fd) = watch_fd {
            let reg = self.clone();
            let proc_bg = proc.clone();
            let handle = tokio::spawn(async move {
                let res = if seqpacket {
                    reg.watch_process_updates(pid, &proc_bg, fd).await
                } else {
                    wait_for_peer_close(fd).await
                };
                if let Err(e) = res {
                    debug!(pid, "JDWP control socket watcher error: {e}");
                }
                debug!(pid, "JDWP process has disconnected; auto-unregistering");
                reg.unregister_if_same(pid, &proc_bg).await;
            });
            let mut map = self.processes.lock().await;
            if let Some(cur) = map.get_mut(&pid)
                && cur.token == token
            {
                cur.watcher = Some(handle);
            } else {
                handle.abort();
            }
        }
    }

    /// AOSP `jdwp_process_event` (FDE_READ): every message the VM sends after registering is a
    /// full `ProcessInfo` update (`adbconnection_client_send_update`). Returns when the peer
    /// closes or sends something unparseable (AOSP then drops the process: `CloseProcess`).
    async fn watch_process_updates(
        &self,
        pid: u32,
        proc: &Arc<JdwpProcess>,
        fd: OwnedFd,
    ) -> io::Result<()> {
        // SAFETY: `fd` is an owned, open descriptor moved into the AsyncFd.
        let afd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE)? };
        loop {
            let Some(msg) = recv_seqpacket_update(&afd).await? else {
                return Ok(());
            };
            let Some(update) = parse_process_update(&msg) else {
                warn!(
                    pid,
                    len = msg.len(),
                    "unparseable ProcessInfo update; dropping JDWP process"
                );
                // AOSP ~JdwpProcess: adb_shutdown(socket).
                // SAFETY: shutdown(2) on a descriptor we own.
                unsafe { libc::shutdown(afd.as_raw_fd(), libc::SHUT_RDWR) };
                return Ok(());
            };
            debug!(pid, "received JDWP process info update");
            self.apply_process_update(pid, proc, update).await;
        }
    }

    /// Replace the stored `ProcessInfo` of `proc` (still registered as `pid`) and notify the
    /// `track-jdwp` / `track-app` listeners whose list changed.
    async fn apply_process_update(&self, pid: u32, proc: &Arc<JdwpProcess>, update: ProcessEntry) {
        let (debuggable, profileable) = (update.debuggable, update.profileable);
        let new_entry = build_process_entry(pid, debuggable, profileable, None, Some(update)).await;
        let mut map = self.processes.lock().await;
        let Some(cur) = map.get_mut(&pid).filter(|c| Arc::ptr_eq(&c.proc, proc)) else {
            return;
        };
        let mut new_entry = new_entry;
        // The VM's uid is fixed; keep the kernel-verified one when an update omits it.
        if new_entry.uid.is_none() {
            new_entry.uid = cur.entry.uid;
            if new_entry.user_id.is_none() {
                new_entry.user_id = cur.entry.user_id;
            }
        }
        if cur.entry == new_entry {
            return;
        }
        let was_in_jdwp = cur.in_jdwp_list();
        let was_in_apps = in_app_list(&cur.entry);
        cur.entry = new_entry.clone();
        let now_in_jdwp = cur.in_jdwp_list();
        if let Some(apps) = &self.app_registry {
            if in_app_list(&new_entry) {
                apps.upsert(new_entry).await;
            } else if was_in_apps {
                apps.remove(i64::from(pid)).await;
            }
        }
        if was_in_jdwp != now_in_jdwp {
            let _ = self.change_tx.send(());
        }
    }

    pub async fn unregister(&self, pid: u32) {
        let removed = {
            let mut map = self.processes.lock().await;
            map.remove(&pid)
        };
        if let Some(mut old) = removed {
            if let Some(h) = old.watcher.take() {
                h.abort();
            }
            self.after_removal(pid, &old).await;
        }
    }

    /// Remove `pid` only if the registry still maps it to this exact process entry (prevents a
    /// stale watcher from deleting a newly registered process that reused the PID).
    pub async fn unregister_if_same(&self, pid: u32, proc: &Arc<JdwpProcess>) {
        let removed = {
            let mut map = self.processes.lock().await;
            match map.get(&pid) {
                Some(cur) if Arc::ptr_eq(&cur.proc, proc) => map.remove(&pid),
                _ => None,
            }
        };
        if let Some(old) = removed {
            self.after_removal(pid, &old).await;
        }
    }

    /// AOSP `CloseProcess` after a failed fd hand-off: drop this exact process entry (if it is
    /// still registered), stop its watcher so the control socket closes, and notify listeners.
    pub async fn close_process(&self, proc: &Arc<JdwpProcess>) {
        let pid = proc.pid;
        let removed = {
            let mut map = self.processes.lock().await;
            match map.get(&pid) {
                Some(cur) if Arc::ptr_eq(&cur.proc, proc) => map.remove(&pid),
                _ => None,
            }
        };
        if let Some(mut old) = removed {
            if let Some(h) = old.watcher.take() {
                h.abort();
            }
            self.after_removal(pid, &old).await;
        }
    }

    /// AOSP `CloseProcess`: notify only the lists the process was part of.
    async fn after_removal(&self, pid: u32, old: &RegisteredJdwp) {
        if in_app_list(&old.entry)
            && let Some(ref apps) = self.app_registry
        {
            apps.remove(i64::from(pid)).await;
        }
        info!(pid, "unregistered JDWP process");
        if old.in_jdwp_list() {
            let _ = self.change_tx.send(());
        }
    }

    /// PIDs of the debuggable VMs (AOSP `jdwp_process_list`).
    pub async fn get_pids(&self) -> Vec<u32> {
        let map = self.processes.lock().await;
        let mut pids: Vec<u32> = map
            .iter()
            .filter(|(_, r)| r.in_jdwp_list())
            .map(|(pid, _)| *pid)
            .collect();
        pids.sort_unstable();
        pids
    }

    /// Look up the target of a `jdwp:<pid>` connection (AOSP `create_jdwp_connection_fd`):
    /// only debuggable VMs qualify, and a VM in the cgroup freezer is refused (it would never
    /// pick up the debugger socket). `None` means the service open must fail (no `OKAY`).
    pub async fn get_process(&self, pid: u32) -> Option<Arc<JdwpProcess>> {
        let found = self
            .processes
            .lock()
            .await
            .get(&pid)
            .filter(|r| r.in_jdwp_list())
            .map(|r| (r.proc.clone(), r.entry.clone()));
        let Some((proc, entry)) = found else {
            warn!("search for pid {pid} failed !!");
            return None;
        };
        let uid = entry.uid.and_then(|u| u32::try_from(u).ok());
        let root = self.cgroup_root.clone();
        let frozen = tokio::task::spawn_blocking(move || is_process_in_freezer(&root, uid, pid))
        .await
        .unwrap_or(false);
        if frozen {
            warn!(
                "Process {pid} ({}) is frozen. Denying JDWP connection",
                entry.process_name.as_deref().unwrap_or("")
            );
            return None;
        }
        Some(proc)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.change_tx.subscribe()
    }
}

/// libprocessgroup's cgroup v2 mount point (`cgroups.json` `Cgroups2.Path`).
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// Candidate paths of libprocessgroup's `FreezerState` attribute (`task_profiles.json`:
/// controller `freezer`, file `cgroup.freeze`) for an app process. The v2 freezer controller
/// is rooted either at the cgroup2 root or at its `apps` sub-hierarchy (configurable in
/// `cgroups.json`); app processes live in `uid_<uid>/pid_<pid>` below it.
fn freezer_state_paths(cgroup_root: &std::path::Path, uid: u32, pid: u32) -> [std::path::PathBuf; 2] {
    let rel = format!("uid_{uid}/pid_{pid}/cgroup.freeze");
    [cgroup_root.join("apps").join(&rel), cgroup_root.join(rel)]
}

/// Real uid of `pid` from `/proc/<pid>/status` (used when the VM did not report its uid).
fn proc_real_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// AOSP `is_process_in_freezer`: the process's `cgroup.freeze` reads exactly `"1\n"`.
/// Unresolvable or unreadable paths count as not frozen.
fn is_process_in_freezer(cgroup_root: &std::path::Path, uid: Option<u32>, pid: u32) -> bool {
    let Some(uid) = uid.or_else(|| proc_real_uid(pid)) else {
        debug!(pid, "Failed to build frozen path (unknown uid)");
        return false;
    };
    for path in freezer_state_paths(cgroup_root, uid, pid) {
        if let Ok(content) = std::fs::read_to_string(&path) {
            return content == "1\n";
        }
    }
    debug!(pid, uid, "Failed to read cgroup.freeze");
    false
}

/// Decode a `ProcessInfo` update: Android 16+ `libadbconnection` sends `adb.proto.ProcessEntry`
/// protobufs (AOSP `ProcessInfo::parseProtobufString`); Android 11–15 ART the raw 32-byte struct.
fn parse_process_update(msg: &[u8]) -> Option<ProcessEntry> {
    if let Some((_, entry)) = parse_art_process_info(msg) {
        return Some(entry);
    }
    ProcessEntry::decode(msg).ok()
}

/// Receive the next `SOCK_SEQPACKET` message (up to AOSP `MAX_APP_MESSAGE_LENGTH` bytes).
/// Returns `None` on peer close; a zero-byte datagram from a live peer is skipped.
async fn recv_seqpacket_update(afd: &AsyncFd<OwnedFd>) -> io::Result<Option<Vec<u8>>> {
    const MAX_APP_MESSAGE_LENGTH: usize = 4096;
    let mut buf = vec![0u8; MAX_APP_MESSAGE_LENGTH];
    loop {
        let mut guard = afd.readable().await?;
        let res = guard.try_io(|inner| {
            // SAFETY: `buf` is a valid writable buffer of `buf.len()` bytes.
            let n = unsafe {
                libc::recv(
                    inner.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        });
        match res {
            Ok(Ok(0)) => {
                if poll_is_peer_closed(afd.as_raw_fd())? {
                    return Ok(None);
                }
            }
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(Some(buf));
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(e)) if e.raw_os_error() == Some(libc::ECONNRESET) => return Ok(None),
            Ok(Err(e)) => return Err(e),
            Err(_would_block) => {}
        }
    }
}

fn dup_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

/// Non-blocking `poll(POLLHUP | POLLRDHUP)` check so zero-byte `SOCK_SEQPACKET` datagrams
/// never trigger a false EOF (unlike `recv(MSG_PEEK) == 0`).
fn poll_is_peer_closed(fd: RawFd) -> io::Result<bool> {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element pollfd struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(false);
        }
        return Ok(
            (pfd.revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL)) != 0,
        );
    }
}

/// Event-driven wait until the peer of a non-blocking Unix (`SOCK_STREAM` or `SOCK_SEQPACKET`)
/// socket closes, using `poll(POLLHUP | POLLRDHUP)`.
async fn wait_for_peer_close_afd(afd: &AsyncFd<OwnedFd>) -> io::Result<()> {
    let raw_fd = afd.get_ref().as_raw_fd();
    loop {
        if poll_is_peer_closed(raw_fd)? {
            return Ok(());
        }
        let mut guard = afd.readable().await?;
        if guard.ready().is_read_closed() || poll_is_peer_closed(raw_fd)? {
            return Ok(());
        }
        // Unread data (or a zero-byte SOCK_SEQPACKET datagram) is pending; wait for the next
        // edge (hangup/shutdown).
        guard.clear_ready();
    }
}

/// Event-driven wait until the peer of a (dup'ed, non-blocking) Unix socket closes.
async fn wait_for_peer_close(fd: OwnedFd) -> io::Result<()> {
    let afd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE)? };
    wait_for_peer_close_afd(&afd).await
}

/// 8-byte aligned control-message buffer (a `cmsghdr` must never be read through a pointer
/// with alignment 1). Sized generously so unexpected extra FDs can be inspected and closed.
#[repr(C, align(8))]
struct CmsgBuf([u8; 128]);

fn cmsg_space_for_fd() -> usize {
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    debug_assert!(space <= std::mem::size_of::<CmsgBuf>());
    space
}

/// Send an open file descriptor across a Unix domain socket using `sendmsg` + `SCM_RIGHTS`,
/// matching Android ART `adbconnection`'s `jdwp-control` wire protocol (1 dummy byte + fd).
///
/// On a non-blocking socket this may return `WouldBlock`; use [`send_fd_via_scm_rights_async`]
/// to await writability.
pub fn send_fd_via_scm_rights(control_fd: RawFd, pass_fd: RawFd) -> io::Result<()> {
    let cmsg_space = cmsg_space_for_fd();
    let mut cmsg_buf = CmsgBuf([0u8; 128]);
    unsafe {
        let mut dummy: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&mut dummy as *mut u8).cast::<libc::c_void>(),
            iov_len: 1,
        };

        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&pass_fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );

        loop {
            let sent = libc::sendmsg(control_fd, &msg, libc::MSG_NOSIGNAL);
            if sent >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Async `SCM_RIGHTS` send on a tokio `UnixStream`: awaits writability on `EAGAIN`.
pub async fn send_fd_via_scm_rights_async(control: &UnixStream, pass_fd: RawFd) -> io::Result<()> {
    loop {
        control.writable().await?;
        match control.try_io(Interest::WRITABLE, || {
            send_fd_via_scm_rights(control.as_raw_fd(), pass_fd)
        }) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Receive a file descriptor sent via `SCM_RIGHTS` (used by `/system/bin/abb` client and tests).
///
/// Retries `recvmsg` on `EINTR`, rejects `MSG_CTRUNC`, validates `cmsg_len`, closes any unexpected
/// extra FDs, and rejects negative descriptors.
pub fn recv_fd_via_scm_rights(control_fd: RawFd) -> io::Result<RawFd> {
    let mut cmsg_buf = CmsgBuf([0u8; 128]);
    unsafe {
        let mut dummy: u8 = 0;
        let mut iov = libc::iovec {
            iov_base: (&mut dummy as *mut u8).cast::<libc::c_void>(),
            iov_len: 1,
        };

        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();

        let n = loop {
            msg.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;
            msg.msg_flags = 0;
            let rc = libc::recvmsg(control_fd, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break rc;
        };

        // Extract every `SCM_RIGHTS` descriptor safely within `cmsg_buf` so we can both
        // clean up on error/truncation and close any unexpected extra FDs.
        let mut received_fds: Vec<RawFd> = Vec::new();
        let buf_start = cmsg_buf.0.as_ptr() as usize;
        let buf_end = buf_start + cmsg_buf.0.len();
        let hdr_len = libc::CMSG_LEN(0) as usize;
        let min_fd_cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;

        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let cmsg_len = (*cmsg).cmsg_len as usize;
                let data_ptr = libc::CMSG_DATA(cmsg) as usize;
                if cmsg_len >= min_fd_cmsg_len
                    && cmsg_len >= hdr_len
                    && data_ptr >= buf_start
                    && data_ptr <= buf_end
                {
                    let data_len = (cmsg_len - hdr_len).min(buf_end - data_ptr);
                    let count = data_len / std::mem::size_of::<RawFd>();
                    for i in 0..count {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            (data_ptr as *const u8).add(i * std::mem::size_of::<RawFd>()),
                            (&mut fd as *mut RawFd).cast::<u8>(),
                            std::mem::size_of::<RawFd>(),
                        );
                        received_fds.push(fd);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }

        let close_all = |fds: &[RawFd]| {
            for &fd in fds {
                if fd >= 0 {
                    libc::close(fd);
                }
            }
        };

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            close_all(&received_fds);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SCM_RIGHTS control message truncated (MSG_CTRUNC)",
            ));
        }

        if n == 0 {
            close_all(&received_fds);
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control socket closed",
            ));
        }

        if received_fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing SCM_RIGHTS control message",
            ));
        }

        // Close any unexpected extra FDs beyond the first.
        if received_fds.len() > 1 {
            close_all(&received_fds[1..]);
        }

        let received_fd = received_fds[0];
        if received_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid negative fd in SCM_RIGHTS",
            ));
        }
        Ok(received_fd)
    }
}

/// Kernel-verified peer credentials (`SO_PEERCRED`) of a Unix stream socket.
fn peer_cred(fd: RawFd) -> io::Result<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred)
}

/// Apply the module-level PID trust policy. Returns `None` to reject the registration.
fn authoritative_pid(claimed: u32, cred: Option<&libc::ucred>) -> Option<u32> {
    let Some(cred) = cred else {
        if crate::android_os::is_android() {
            warn!(claimed, "JDWP registration rejected: SO_PEERCRED unavailable");
            return None;
        }
        return Some(claimed);
    };
    if cred.pid <= 0 {
        warn!(
            claimed,
            "JDWP registration rejected: invalid peer credentials"
        );
        return None;
    }
    let cred_pid = cred.pid as u32;
    if cred_pid == claimed {
        return Some(claimed);
    }
    let same_user = cred.uid == unsafe { libc::geteuid() };
    if !crate::android_os::is_android() && same_user {
        debug!(
            claimed,
            cred_pid, "JDWP: accepting claimed PID from same-uid peer (non-Android host policy)"
        );
        return Some(claimed);
    }
    warn!(
        claimed,
        cred_pid, "JDWP: client-claimed PID differs from SO_PEERCRED; using kernel PID"
    );
    Some(cred_pid)
}

/// Parse Android 11–15 ART `libadbconnection_client` 32-byte raw C `struct ProcessInfo`:
/// - `[0..8]`   `u64` LE `pid`
/// - `[8]`      `bool` `debuggable` (`0` or `1`)
/// - `[9]`      `bool` `profileable` (`0` or `1`)
/// - `[10..12]` padding
/// - `[12..16]` `i32` LE `arch_len` (`0..=16`)
/// - `[16..32]` ASCII `arch_name[16]`
fn parse_art_process_info(msg: &[u8]) -> Option<(u32, ProcessEntry)> {
    if msg.len() != ART_PROCESS_INFO_SIZE {
        return None;
    }
    let pid = u64::from_le_bytes(msg[0..8].try_into().ok()?);
    if pid == 0 || pid > u64::from(u32::MAX) {
        return None;
    }
    let debuggable_raw = msg[8];
    let profileable_raw = msg[9];
    if debuggable_raw > 1 || profileable_raw > 1 {
        return None;
    }
    let arch_len = i32::from_le_bytes(msg[12..16].try_into().ok()?);
    if !(0..=16).contains(&arch_len) {
        return None;
    }
    let arch_slice = &msg[16..16 + arch_len as usize];
    let arch_trimmed = match arch_slice.iter().position(|&b| b == 0) {
        Some(z) => {
            if !arch_slice[z..].iter().all(|&b| b == 0) {
                return None;
            }
            &arch_slice[..z]
        }
        None => arch_slice,
    };
    if !arch_trimmed.iter().all(|&b| b.is_ascii_graphic()) {
        return None;
    }
    let architecture = std::str::from_utf8(arch_trimmed).ok()?.to_string();
    let entry = ProcessEntry {
        pid: pid as i64,
        debuggable: debuggable_raw != 0,
        profileable: profileable_raw != 0,
        architecture,
        user_id: None,
        process_name: None,
        package_names: Vec::new(),
        waiting_for_debugger: Some(false),
        uid: None,
    };
    Some((pid as u32, entry))
}

/// Read the VM's PID announcement: ART sends exactly 4 hex chars (no newline); extended
/// clients may send 8 hex chars; legacy/test mocks send `"<decimal>\n"`.
async fn read_registration(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(16);
    while buf.len() < 4 && !buf.contains(&b'\n') {
        let mut tmp = [0u8; 4];
        let want = 4 - buf.len();
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF during JDWP registration",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    if buf.contains(&b'\n') {
        return Ok(buf);
    }

    // Peek (without blocking or consuming) at any continuation that was sent together with
    // the first 4 bytes: a decimal tail ending in '\n', or 4 more hex chars.
    let mut peek = [0u8; 12];
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            peek.as_mut_ptr().cast::<libc::c_void>(),
            peek.len(),
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    let avail = if n > 0 { &peek[..n as usize] } else { &[][..] };
    let take = if let Some(k) = avail.iter().position(|&b| b == b'\n') {
        k + 1
    } else if buf.iter().all(u8::is_ascii_hexdigit)
        && avail.len() >= 4
        && avail[..4].iter().all(u8::is_ascii_hexdigit)
    {
        4
    } else {
        0
    };
    if take > 0 {
        let mut extra = vec![0u8; take];
        stream.read_exact(&mut extra).await?;
        buf.extend_from_slice(&extra);
    }
    Ok(buf)
}

/// Parse a registration announcement into `(claimed_pid, mode)`.
fn parse_registration(buf: &[u8]) -> Option<(u32, JdwpAttachMode)> {
    if buf.ends_with(b"\n") {
        let s = std::str::from_utf8(buf).ok()?.trim();
        if let Ok(p) = s.parse::<u32>() {
            return Some((p, JdwpAttachMode::Direct));
        }
        return u32::from_str_radix(s, 16)
            .ok()
            .map(|p| (p, JdwpAttachMode::ScmRights));
    }
    if (buf.len() == 4 || buf.len() == 8) && buf.iter().all(u8::is_ascii_hexdigit) {
        let s = std::str::from_utf8(buf).ok()?;
        return u32::from_str_radix(s, 16)
            .ok()
            .map(|p| (p, JdwpAttachMode::ScmRights));
    }
    if buf.len() == 4 {
        // Legacy binary little-endian PID.
        return Some((
            u32::from_le_bytes(buf.try_into().ok()?),
            JdwpAttachMode::ScmRights,
        ));
    }
    None
}

/// Linux abstract Unix Domain Socket server for ART VM process registration (`\0jdwp-control`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn start_jdwp_control_server(
    registry: JdwpRegistry,
    abstract_name: &[u8],
) -> Result<tokio::task::JoinHandle<()>, io::Error> {
    use std::os::unix::net::SocketAddr;

    let addr = SocketAddr::from_abstract_name(abstract_name)?;
    let std_listener = std::os::unix::net::UnixListener::bind_addr(&addr)?;
    std_listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;

    info!(
        "JDWP control server listening on abstract socket @{}",
        String::from_utf8_lossy(abstract_name)
    );

    let task = tokio::spawn(async move {
        loop {
            let mut stream = match listener.accept().await {
                Ok((s, _)) => s,
                Err(e) => {
                    warn!("jdwp-control accept error: {e}");
                    if matches!(e.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE)) {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    continue;
                }
            };
            let reg = registry.clone();
            tokio::spawn(async move {
                let cred = match peer_cred(stream.as_raw_fd()) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        debug!("SO_PEERCRED failed on jdwp-control peer: {e}");
                        None
                    }
                };
                let buf = match tokio::time::timeout(
                    REGISTRATION_READ_TIMEOUT,
                    read_registration(&mut stream),
                )
                .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        debug!("jdwp-control registration read failed: {e}");
                        return;
                    }
                    Err(_) => {
                        debug!("jdwp-control registration timed out");
                        return;
                    }
                };
                let Some((claimed, mode)) = parse_registration(&buf) else {
                    debug!("jdwp-control: unparseable registration {:?}", buf);
                    return;
                };
                let Some(pid) = authoritative_pid(claimed, cred.as_ref()) else {
                    return;
                };
                reg.register_with_mode(pid, stream, mode).await;
            });
        }
    });

    Ok(task)
}

/// Helper for tests or external processes to register as a direct-bridged JDWP mock process.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn mock_connect_jdwp_app(
    abstract_name: &[u8],
    pid: u32,
) -> Result<UnixStream, io::Error> {
    use std::os::unix::net::SocketAddr;

    let addr = SocketAddr::from_abstract_name(abstract_name)?;
    let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
    std_stream.set_nonblocking(true)?;
    let mut tokio_stream = UnixStream::from_std(std_stream)?;
    tokio_stream.write_all(format!("{pid}\n").as_bytes()).await?;
    tokio_stream.flush().await?;
    Ok(tokio_stream)
}

/// Helper simulating a real Android ART VM registering on `@jdwp-control` (4-hex PID + `SCM_RIGHTS`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn connect_art_jdwp_scm_rights(
    abstract_name: &[u8],
    pid: u32,
) -> Result<UnixStream, io::Error> {
    use std::os::unix::net::SocketAddr;

    let addr = SocketAddr::from_abstract_name(abstract_name)?;
    let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
    std_stream.set_nonblocking(true)?;
    let mut tokio_stream = UnixStream::from_std(std_stream)?;
    let hex_pid = format!("{pid:04x}");
    tokio_stream.write_all(hex_pid.as_bytes()).await?;
    tokio_stream.flush().await?;
    Ok(tokio_stream)
}

/// Handler for `track-jdwp` service (streams AOSP 4-hex-digit length-prefixed newline PID lists).
pub async fn handle_track_jdwp(registry: JdwpRegistry, stream: DeviceStream) {
    let (mut stream_r, stream_w) = stream.split();
    let mut rx = registry.subscribe();
    let mut last_body: Option<String> = None;

    loop {
        let pids = registry.get_pids().await;
        // 4-hex-digit length prefix caps a frame at 0xffff bytes; drop whole lines rather
        // than emitting a mismatched length or slicing mid-PID.
        let mut body = String::new();
        for pid in pids {
            let line = format!("{pid}\n");
            if body.len() + line.len() > 0xffff {
                break;
            }
            body.push_str(&line);
        }

        if last_body.as_ref() != Some(&body) {
            let framed = format!("{:04x}{body}", body.len());
            if stream_w.send(Bytes::from(framed)).await.is_err() {
                break;
            }
            last_body = Some(body);
        }

        tokio::select! {
            res = rx.recv() => {
                match res {
                    Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = stream_r.recv() => {
                // Inbound data is ignored; only peer CLSE ends the tracker.
                if msg.is_none() {
                    break;
                }
            }
        }
    }
    stream_w.close().await;
}

/// Handler for the one-shot `jdwp` service (AOSP `create_jdwp_service_socket`): the current
/// list of JDWP pids as plain `"<pid>\n"` lines (no length prefix), then the stream is closed.
pub async fn handle_jdwp_list(registry: JdwpRegistry, stream: DeviceStream) {
    let (_, stream_w) = stream.split();
    let body: String = registry
        .get_pids()
        .await
        .into_iter()
        .map(|pid| format!("{pid}\n"))
        .collect();
    if !body.is_empty() {
        let _ = stream_w.send(Bytes::from(body)).await;
    }
    stream_w.close().await;
}

/// Handler for `jdwp:<pid>` service:
/// - In `ScmRights` mode (real Android ART), creates a Unix `socketpair`, passes one fd to the
///   ART process over `@jdwp-control` via `sendmsg(SCM_RIGHTS)`, and bridges the other end!
/// - In `Direct` mode, bridges directly to the registered mock socket.
///
/// Ordering matches AOSP: the open is refused without `OKAY` when [`JdwpRegistry::get_process`]
/// finds no attachable VM (unknown, not debuggable, or frozen); otherwise the service is
/// accepted (`OKAY`) before the fd reaches the VM (AOSP stages it until `@jdwp-control` is
/// writable), and a failed hand-off closes the stream.
pub async fn handle_jdwp_attach(
    registry: JdwpRegistry,
    proc: Arc<JdwpProcess>,
    stream: DeviceStream,
) {
    let (host_side, mut app_side) = match UnixStream::pair() {
        Ok(p) => p,
        Err(_) => {
            stream.close().await;
            return;
        }
    };

    match proc.mode {
        JdwpAttachMode::ScmRights => {
            let pass_res = {
                let ctrl = proc.stream.lock().await;
                match tokio::time::timeout(
                    FD_PASS_TIMEOUT,
                    ctrl.send_fd_async(app_side.as_raw_fd()),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out passing fd",
                    )),
                }
            };
            drop(app_side);
            if let Err(e) = pass_res {
                // AOSP jdwp_process_event: a failed SendFileDescriptors closes the process.
                debug!(pid = proc.pid, "SCM_RIGHTS fd pass failed: {e}");
                registry.close_process(&proc).await;
                stream.close().await;
                return;
            }
            crate::service::spawn_device_io_pump(host_side, stream).await;
        }
        JdwpAttachMode::Direct => {
            tokio::spawn(async move {
                let mut ctrl = proc.stream.lock().await;
                if let JdwpControlSocket::Stream(ref mut app_stream) = *ctrl {
                    let _ = tokio::io::copy_bidirectional(&mut app_side, app_stream).await;
                }
            });
            crate::service::spawn_device_io_pump(host_side, stream).await;
        }
    }
}

fn default_android_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "arm" => "arm",
        "x86_64" => "x86_64",
        "x86" => "x86",
        "riscv64" => "riscv64",
        other => other,
    }
}

fn read_proc_cmdline(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = raw.split(|&b| b == 0).next()?;
    if first.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(first).into_owned())
    }
}

async fn read_proc_cmdline_async(pid: u32) -> Option<String> {
    tokio::task::spawn_blocking(move || read_proc_cmdline(pid))
        .await
        .ok()
        .flatten()
}

async fn build_process_entry(
    pid: u32,
    debuggable: bool,
    profileable: bool,
    cred: Option<&libc::ucred>,
    base: Option<ProcessEntry>,
) -> ProcessEntry {
    let mut entry = base.unwrap_or(ProcessEntry {
        pid: i64::from(pid),
        debuggable,
        profileable,
        architecture: default_android_arch().to_string(),
        user_id: None,
        process_name: None,
        package_names: Vec::new(),
        waiting_for_debugger: Some(false),
        uid: None,
    });
    entry.pid = i64::from(pid);
    if entry.architecture.is_empty() {
        entry.architecture = default_android_arch().to_string();
    }
    if entry.uid.is_none()
        && let Some(c) = cred
    {
        entry.uid = Some(i64::from(c.uid));
    }
    if entry.user_id.is_none()
        && let Some(uid) = entry.uid
    {
        entry.user_id = Some(uid / 100_000);
    }
    if entry.process_name.is_none() {
        entry.process_name = read_proc_cmdline_async(pid).await;
    }
    entry
}

/// Build an abstract Linux `sockaddr_un` (`\0<abstract_name>`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn make_abstract_sockaddr(abstract_name: &[u8]) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_name = sa.sun_path.len().saturating_sub(1);
    if abstract_name.is_empty() || abstract_name.len() > max_name {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid abstract socket name length",
        ));
    }
    sa.sun_path[0] = 0;
    // SAFETY: `abstract_name.len() <= sa.sun_path.len() - 1` checked above.
    unsafe {
        std::ptr::copy_nonoverlapping(
            abstract_name.as_ptr(),
            sa.sun_path.as_mut_ptr().add(1).cast::<u8>(),
            abstract_name.len(),
        );
    }
    let path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    let addr_len = (path_offset + 1 + abstract_name.len()) as libc::socklen_t;
    Ok((sa, addr_len))
}

/// Read one message from a non-blocking `SOCK_SEQPACKET` fd.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn read_seqpacket_msg(afd: &AsyncFd<OwnedFd>) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    loop {
        let mut guard = afd.readable().await?;
        match guard.try_io(|inner| {
            let n = unsafe {
                libc::recv(
                    inner.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF on seqpacket jdwp-control",
                ));
            }
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Ok(Err(e)) => return Err(e),
            Err(_would_block) => continue,
        }
    }
}

/// Android 11+ ART `libadbconnection` `SOCK_SEQPACKET` control server (`@jdwp-control`).
///
/// Accepts `SOCK_SEQPACKET` registrations carrying Android 11–15 ART's 32-byte raw C
/// `struct ProcessInfo`, legacy PID announcements, or `adb.proto.ProcessEntry` protobufs,
/// feeds both [`AppProcessRegistry`] (`track-app`) and [`JdwpRegistry`] (`track-jdwp` /
/// `jdwp:<pid>` via `SCM_RIGHTS`), and auto-unregisters on EOF.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn start_jdwp_control_seqpacket_server(
    registry: JdwpRegistry,
    app_registry: AppProcessRegistry,
    abstract_name: &[u8],
) -> io::Result<tokio::task::JoinHandle<()>> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let (sa, addr_len) = make_abstract_sockaddr(abstract_name)?;
    if unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&sa as *const libc::sockaddr_un).cast(),
            addr_len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(owned.as_raw_fd(), 64) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = unsafe { AsyncFd::register_with_interest(owned, Interest::READABLE)? };
    // `track-app` must see every registered VM: make sure the registry feeds this registry.
    let registry = if registry.app_registry.is_some() {
        registry
    } else {
        JdwpRegistry {
            app_registry: Some(app_registry),
            ..registry
        }
    };

    info!(
        "JDWP SOCK_SEQPACKET control server listening on @{}",
        String::from_utf8_lossy(abstract_name)
    );

    let task = tokio::spawn(async move {
        loop {
            let peer_fd = loop {
                let mut guard = match listener.readable().await {
                    Ok(g) => g,
                    Err(e) => {
                        warn!("jdwp-control seqpacket readable error: {e}");
                        return;
                    }
                };
                match guard.try_io(|inner| {
                    let cfd = unsafe {
                        libc::accept4(
                            inner.as_raw_fd(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        )
                    };
                    if cfd < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(unsafe { OwnedFd::from_raw_fd(cfd) })
                    }
                }) {
                    Ok(Ok(cfd)) => break cfd,
                    Ok(Err(e)) => {
                        warn!("jdwp-control seqpacket accept error: {e}");
                        if matches!(e.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE)) {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                    Err(_would_block) => continue,
                }
            };

            let reg = registry.clone();
            tokio::spawn(async move {
                let cred = peer_cred(peer_fd.as_raw_fd()).ok();
                let Ok(afd) = (unsafe { AsyncFd::register(peer_fd) }) else {
                    return;
                };
                let msg = match tokio::time::timeout(
                    REGISTRATION_READ_TIMEOUT,
                    read_seqpacket_msg(&afd),
                )
                .await
                {
                    Ok(Ok(m)) => m,
                    Ok(Err(e)) => {
                        debug!("jdwp-control seqpacket read failed: {e}");
                        return;
                    }
                    Err(_) => {
                        debug!("jdwp-control seqpacket registration timed out");
                        return;
                    }
                };

                // Parse real Android 11–15 ART 32-byte C `struct ProcessInfo` FIRST, before
                // legacy PID or `adb.proto.ProcessEntry` protobuf fallbacks, so release
                // profileable-only apps are never misclassified as JDWP-debuggable.
                let (claimed, parsed_entry) = if let Some((p, entry)) = parse_art_process_info(&msg)
                {
                    (p, Some(entry))
                } else if let Some((p, _)) = parse_registration(&msg) {
                    (p, None)
                } else if let Ok(entry) = ProcessEntry::decode(msg.as_slice())
                    && entry.pid > 0
                    && entry.pid <= i64::from(u32::MAX)
                {
                    (entry.pid as u32, Some(entry))
                } else {
                    debug!(
                        len = msg.len(),
                        "jdwp-control seqpacket: rejecting unparseable registration"
                    );
                    return;
                };

                let Some(pid) = authoritative_pid(claimed, cred.as_ref()) else {
                    return;
                };
                let debuggable = parsed_entry.as_ref().map(|e| e.debuggable).unwrap_or(true);
                let profileable = parsed_entry.as_ref().map(|e| e.profileable).unwrap_or(false);
                let entry =
                    build_process_entry(pid, debuggable, profileable, cred.as_ref(), parsed_entry)
                        .await;

                // AOSP keeps every VM connected to @jdwp-control (debuggable, profileable or
                // neither) and filters per list; `JdwpRegistry` does the same.
                reg.register_socket(
                    pid,
                    JdwpControlSocket::Seqpacket(afd),
                    JdwpAttachMode::ScmRights,
                    Some(entry),
                )
                .await;
            });
        }
    });

    Ok(task)
}

/// Helper simulating an Android 11+ ART VM connecting to `@jdwp-control` via `SOCK_SEQPACKET`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn connect_art_jdwp_seqpacket(abstract_name: &[u8], payload: &[u8]) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let (sa, addr_len) = make_abstract_sockaddr(abstract_name)?;
    if unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&sa as *const libc::sockaddr_un).cast(),
            addr_len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let sent = unsafe {
        libc::send(
            owned.as_raw_fd(),
            payload.as_ptr().cast::<libc::c_void>(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_art_process_info(
        pid: u64,
        debuggable: u8,
        profileable: u8,
        arch: &[u8],
        arch_len_override: Option<i32>,
    ) -> [u8; 32] {
        let mut raw = [0u8; 32];
        raw[0..8].copy_from_slice(&pid.to_le_bytes());
        raw[8] = debuggable;
        raw[9] = profileable;
        let alen = arch_len_override.unwrap_or(arch.len() as i32);
        raw[12..16].copy_from_slice(&alen.to_le_bytes());
        let copy_len = arch.len().min(16);
        raw[16..16 + copy_len].copy_from_slice(&arch[..copy_len]);
        raw
    }

    #[test]
    fn registration_parsing() {
        assert_eq!(
            parse_registration(b"1a2b"),
            Some((0x1a2b, JdwpAttachMode::ScmRights))
        );
        assert_eq!(
            parse_registration(b"0001e240"),
            Some((0x1e240, JdwpAttachMode::ScmRights))
        );
        assert_eq!(
            parse_registration(b"5566\n"),
            Some((5566, JdwpAttachMode::Direct))
        );
        assert_eq!(
            parse_registration(b"42\n"),
            Some((42, JdwpAttachMode::Direct))
        );
        assert_eq!(
            parse_registration(b"123456\n"),
            Some((123456, JdwpAttachMode::Direct))
        );
        assert_eq!(parse_registration(b"zz\n"), None);
        assert_eq!(parse_registration(b"12345"), None);
    }

    #[test]
    fn art_32_byte_process_info_parsing() {
        // Real Android 11–15 ART profileable-only 32-bit arm app (must NOT be debuggable!).
        // Also tests PID whose low byte is 0x08 (protobuf field-1 tag collision in C-11).
        let raw = encode_art_process_info(0x1008, 0, 1, b"arm", None);
        let (pid, entry) = parse_art_process_info(&raw).expect("valid 32-byte ProcessInfo");
        assert_eq!(pid, 0x1008);
        assert!(!entry.debuggable);
        assert!(entry.profileable);
        assert_eq!(entry.architecture, "arm");

        // Debuggable + profileable arm64 app.
        let raw2 = encode_art_process_info(9001, 1, 1, b"arm64", None);
        let (pid2, entry2) = parse_art_process_info(&raw2).unwrap();
        assert_eq!(pid2, 9001);
        assert!(entry2.debuggable);
        assert!(entry2.profileable);
        assert_eq!(entry2.architecture, "arm64");

        // Reject invalid flags, negative/oversized arch_len, PID 0, PID > u32::MAX, non-ASCII.
        assert!(parse_art_process_info(&encode_art_process_info(0, 1, 0, b"arm64", None)).is_none());
        assert!(
            parse_art_process_info(&encode_art_process_info(
                u64::from(u32::MAX) + 1,
                1,
                0,
                b"arm64",
                None
            ))
            .is_none()
        );
        assert!(parse_art_process_info(&encode_art_process_info(123, 2, 0, b"arm64", None)).is_none());
        assert!(parse_art_process_info(&encode_art_process_info(123, 0, 2, b"arm64", None)).is_none());
        assert!(
            parse_art_process_info(&encode_art_process_info(123, 1, 0, b"arm64", Some(-1)))
                .is_none()
        );
        assert!(
            parse_art_process_info(&encode_art_process_info(123, 1, 0, b"arm64", Some(17)))
                .is_none()
        );
        assert!(
            parse_art_process_info(&encode_art_process_info(123, 1, 0, b"\xff\xfe", None)).is_none()
        );
        assert!(parse_art_process_info(&[0u8; 31]).is_none());
    }

    #[test]
    fn pid_policy_prefers_cred_for_foreign_uid() {
        let me = unsafe { libc::geteuid() };
        let same = libc::ucred {
            pid: 4242,
            uid: me,
            gid: 0,
        };
        let other = libc::ucred {
            pid: 4242,
            uid: me.wrapping_add(1),
            gid: 0,
        };
        assert_eq!(authoritative_pid(4242, Some(&same)), Some(4242));
        assert_eq!(authoritative_pid(77, Some(&other)), Some(4242));
        if crate::android_os::is_android() {
            assert_eq!(authoritative_pid(77, Some(&same)), Some(4242));
        } else {
            assert_eq!(authoritative_pid(77, Some(&same)), Some(77));
        }
        let bad = libc::ucred {
            pid: 0,
            uid: me,
            gid: 0,
        };
        assert_eq!(authoritative_pid(1, Some(&bad)), None);
    }

    #[test]
    fn cmsg_buffer_is_aligned_and_large_enough() {
        assert!(std::mem::align_of::<CmsgBuf>() >= std::mem::align_of::<libc::cmsghdr>());
        assert!(cmsg_space_for_fd() <= std::mem::size_of::<CmsgBuf>());
    }

    #[tokio::test]
    async fn scm_rights_roundtrip_extra_fds_and_short_registration() {
        let (a, b) = UnixStream::pair().unwrap();
        let (x, _y) = UnixStream::pair().unwrap();
        send_fd_via_scm_rights_async(&a, x.as_raw_fd())
            .await
            .unwrap();
        let fd = recv_fd_via_scm_rights(b.as_raw_fd()).unwrap();
        assert!(fd >= 0);
        unsafe { libc::close(fd) };

        // Sending 2 FDs in one SCM_RIGHTS message must return the first and close the second.
        let (x1, _y1) = UnixStream::pair().unwrap();
        let (x2, _y2) = UnixStream::pair().unwrap();
        let two_fds = [x1.as_raw_fd(), x2.as_raw_fd()];
        let mut cmsg_buf = CmsgBuf([0u8; 128]);
        unsafe {
            let mut dummy: u8 = 0;
            let mut iov = libc::iovec {
                iov_base: (&mut dummy as *mut u8).cast::<libc::c_void>(),
                iov_len: 1,
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = libc::CMSG_SPACE((2 * std::mem::size_of::<RawFd>()) as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN((2 * std::mem::size_of::<RawFd>()) as u32) as _;
            std::ptr::copy_nonoverlapping(
                two_fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                2 * std::mem::size_of::<RawFd>(),
            );
            assert!(libc::sendmsg(a.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) >= 0);
        }
        let got = recv_fd_via_scm_rights(b.as_raw_fd()).unwrap();
        assert!(got >= 0);
        unsafe { libc::close(got) };

        // Plain data with no SCM_RIGHTS must fail with InvalidData.
        let (mut p1, p2) = UnixStream::pair().unwrap();
        p1.write_all(b"x").await.unwrap();
        let err = recv_fd_via_scm_rights(p2.as_raw_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Short decimal registration ("42\n" < 4 bytes) must not hang.
        let (mut c, mut s) = UnixStream::pair().unwrap();
        c.write_all(b"42\n").await.unwrap();
        let buf = tokio::time::timeout(Duration::from_secs(2), read_registration(&mut s))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, b"42\n");
        // 8-hex extended PID
        c.write_all(b"0001e240").await.unwrap();
        let buf = read_registration(&mut s).await.unwrap();
        assert_eq!(buf, b"0001e240");
    }

    #[tokio::test]
    async fn stale_watcher_does_not_remove_new_registration() {
        let reg = JdwpRegistry::new();
        let (a1, b1) = UnixStream::pair().unwrap();
        reg.register_with_mode(100, a1, JdwpAttachMode::ScmRights)
            .await;
        let first = reg.get_process(100).await.unwrap();
        let (a2, _b2) = UnixStream::pair().unwrap();
        reg.register_with_mode(100, a2, JdwpAttachMode::ScmRights)
            .await;
        // Kill the first process' peer: its watcher fires (or was aborted) and must not remove #2.
        drop(b1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let cur = reg.get_process(100).await.unwrap();
        assert!(!Arc::ptr_eq(&cur, &first));
        assert_eq!(reg.get_pids().await, vec![100]);
    }

    #[tokio::test]
    async fn watcher_unregisters_on_eof_even_with_pending_data() {
        let reg = JdwpRegistry::new();
        let (a, mut b) = UnixStream::pair().unwrap();
        reg.register_with_mode(200, a, JdwpAttachMode::ScmRights)
            .await;
        b.write_all(b"junk").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(reg.get_pids().await, vec![200]);
        drop(b);
        let mut gone = false;
        for _ in 0..40 {
            if reg.get_pids().await.is_empty() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(gone);
    }

    #[tokio::test]
    async fn seqpacket_registration_updates_track_app_and_passes_fd() {
        let sock_name = format!("radbd_seqpkt_test_{}", std::process::id());
        let apps = AppProcessRegistry::new();
        let reg = JdwpRegistry::with_app_registry(apps.clone());
        let srv = start_jdwp_control_seqpacket_server(reg.clone(), apps.clone(), sock_name.as_bytes())
            .await
            .unwrap();

        let entry = ProcessEntry {
            pid: 7777,
            debuggable: true,
            profileable: true,
            architecture: "arm64".into(),
            user_id: Some(0),
            process_name: Some("com.example.seqpkt".into()),
            package_names: vec!["com.example.seqpkt".into()],
            waiting_for_debugger: Some(false),
            uid: Some(10123),
        };
        let client_fd =
            connect_art_jdwp_seqpacket(sock_name.as_bytes(), &entry.encode_to_vec()).unwrap();

        let mut registered = false;
        for _ in 0..40 {
            if reg.get_pids().await.contains(&7777) {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(registered);
        let snap = apps.snapshot().await;
        assert_eq!(snap.process.len(), 1);
        assert_eq!(snap.process[0].pid, 7777);
        assert_eq!(
            snap.process[0].process_name.as_deref(),
            Some("com.example.seqpkt")
        );

        // Verify SCM_RIGHTS fd passing works over the SOCK_SEQPACKET control socket.
        let proc = reg.get_process(7777).await.unwrap();
        let (x, _y) = UnixStream::pair().unwrap();
        proc.stream
            .lock()
            .await
            .send_fd_async(x.as_raw_fd())
            .await
            .unwrap();
        let got_fd = recv_fd_via_scm_rights(client_fd.as_raw_fd()).unwrap();
        assert!(got_fd >= 0);
        unsafe { libc::close(got_fd) };

        // Dropping client_fd must auto-unregister from BOTH JdwpRegistry and AppProcessRegistry.
        drop(client_fd);
        let mut gone = false;
        for _ in 0..40 {
            if reg.get_pids().await.is_empty() && apps.snapshot().await.process.is_empty() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gone);
        srv.abort();
    }

    /// Regression for C-11 & M-13:
    /// - ART 32-byte `struct ProcessInfo` with `debuggable=false, profileable=true` must appear
    ///   in `track-app` with the exact arch and MUST NEVER appear in `JdwpRegistry`.
    /// - Sending a 0-byte `SOCK_SEQPACKET` datagram must NOT trigger false EOF.
    /// - Overwriting a PID must not allow the old profileable watcher to remove the new entry.
    #[tokio::test]
    async fn seqpacket_art_32byte_profileable_and_zero_byte_datagram() {
        let sock_name = format!(
            "radbd_seqpkt_art32_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        );
        let apps = AppProcessRegistry::new();
        let reg = JdwpRegistry::with_app_registry(apps.clone());
        let srv = start_jdwp_control_seqpacket_server(reg.clone(), apps.clone(), sock_name.as_bytes())
            .await
            .unwrap();

        let payload = encode_art_process_info(8888, 0, 1, b"arm", None);
        let client_fd = connect_art_jdwp_seqpacket(sock_name.as_bytes(), &payload).unwrap();

        let mut seen = false;
        for _ in 0..40 {
            let snap = apps.snapshot().await;
            if snap.process.iter().any(|p| p.pid == 8888) {
                let p = snap.process.iter().find(|p| p.pid == 8888).unwrap();
                assert!(!p.debuggable, "profileable-only app must not be debuggable");
                assert!(p.profileable);
                assert_eq!(p.architecture, "arm");
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(seen, "profileable app missing from track-app");
        assert!(
            reg.get_pids().await.is_empty(),
            "profileable-only app MUST NEVER be exposed in JdwpRegistry"
        );

        // Send a 0-byte SOCK_SEQPACKET datagram: watcher uses poll(POLLHUP|POLLRDHUP), so the
        // process must remain registered!
        let rc = unsafe {
            libc::send(
                client_fd.as_raw_fd(),
                [0u8; 0].as_ptr().cast::<libc::c_void>(),
                0,
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(rc, 0);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            apps.snapshot().await.process.iter().any(|p| p.pid == 8888),
            "0-byte SOCK_SEQPACKET datagram must not cause false EOF"
        );

        // Overwrite PID 8888 with a new debuggable registration and drop the old profileable peer:
        // the old watcher must not remove the new entry from track-app.
        let payload_dbg = encode_art_process_info(8888, 1, 0, b"arm64", None);
        let client_fd2 = connect_art_jdwp_seqpacket(sock_name.as_bytes(), &payload_dbg).unwrap();
        let mut upgraded = false;
        for _ in 0..40 {
            if reg.get_pids().await.contains(&8888) {
                upgraded = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(upgraded);
        drop(client_fd);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let snap = apps.snapshot().await;
        assert_eq!(snap.process.len(), 1);
        assert!(snap.process[0].debuggable);
        assert_eq!(snap.process[0].architecture, "arm64");

        // Now dropping the active client unregisters cleanly.
        drop(client_fd2);
        let mut gone = false;
        for _ in 0..40 {
            if reg.get_pids().await.is_empty() && apps.snapshot().await.process.is_empty() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gone);
        srv.abort();
    }

    fn send_seqpacket(fd: &OwnedFd, payload: &[u8]) {
        let rc = unsafe {
            libc::send(
                fd.as_raw_fd(),
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(rc, payload.len() as isize);
    }

    async fn wait_until<F, Fut>(mut f: F) -> bool
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        for _ in 0..100 {
            if f().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    fn drain(rx: &mut broadcast::Receiver<()>) -> usize {
        let mut n = 0;
        while rx.try_recv().is_ok() {
            n += 1;
        }
        n
    }

    /// AOSP `jdwp_process_event`: every `ProcessInfo` the VM sends after registering replaces
    /// the stored one; listeners are only notified when their list changes.
    #[tokio::test]
    async fn seqpacket_process_info_updates_are_applied() {
        let sock_name = format!("radbd_seqpkt_upd_{}_{}", std::process::id(), rand::random::<u32>());
        let apps = AppProcessRegistry::new();
        let reg = JdwpRegistry::with_app_registry(apps.clone());
        let srv = start_jdwp_control_seqpacket_server(reg.clone(), apps.clone(), sock_name.as_bytes())
            .await
            .unwrap();

        let mut entry = ProcessEntry {
            pid: 6100,
            debuggable: true,
            profileable: false,
            architecture: "arm64".into(),
            user_id: Some(0),
            process_name: Some("<pre-initialized>".into()),
            package_names: Vec::new(),
            waiting_for_debugger: Some(false),
            uid: Some(10123),
        };
        let client = connect_art_jdwp_seqpacket(sock_name.as_bytes(), &entry.encode_to_vec()).unwrap();
        assert!(wait_until(|| async { reg.get_pids().await == vec![6100] }).await);
        let mut jdwp_rx = reg.subscribe();
        let mut app_rx = apps.subscribe();

        // 1. Name / packages / waiting-for-debugger / user change: track-app only.
        entry.process_name = Some("com.example.app".into());
        entry.package_names = vec!["com.example.app".into()];
        entry.waiting_for_debugger = Some(true);
        entry.user_id = Some(10);
        send_seqpacket(&client, &entry.encode_to_vec());
        assert!(
            wait_until(|| async {
                apps.snapshot().await.process.first().and_then(|p| p.process_name.clone())
                    == Some("com.example.app".into())
            })
            .await
        );
        let got = apps.snapshot().await.process[0].clone();
        assert_eq!(got, entry);
        assert_eq!(drain(&mut app_rx), 1);
        assert_eq!(drain(&mut jdwp_rx), 0, "pid list unchanged");

        // 2. Identical update: nobody is notified.
        send_seqpacket(&client, &entry.encode_to_vec());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(drain(&mut app_rx), 0);
        assert_eq!(drain(&mut jdwp_rx), 0);

        // 3. No longer debuggable but profileable: leaves track-jdwp / jdwp:<pid>, stays in
        //    track-app.
        entry.debuggable = false;
        entry.profileable = true;
        send_seqpacket(&client, &entry.encode_to_vec());
        assert!(wait_until(|| async { reg.get_pids().await.is_empty() }).await);
        assert!(reg.get_process(6100).await.is_none());
        assert_eq!(drain(&mut jdwp_rx), 1);
        assert!(apps.snapshot().await.process[0].profileable);

        // 4. Neither: also leaves track-app but stays connected; becoming debuggable again
        //    brings it back.
        entry.profileable = false;
        send_seqpacket(&client, &entry.encode_to_vec());
        assert!(wait_until(|| async { apps.snapshot().await.process.is_empty() }).await);
        entry.debuggable = true;
        send_seqpacket(&client, &entry.encode_to_vec());
        assert!(wait_until(|| async { reg.get_pids().await == vec![6100] }).await);
        assert_eq!(apps.snapshot().await.process.len(), 1);

        // 5. An unparseable update drops the process (AOSP `CloseProcess`).
        send_seqpacket(&client, &[0xff, 0xff, 0xff]);
        assert!(
            wait_until(|| async {
                reg.get_pids().await.is_empty() && apps.snapshot().await.process.is_empty()
            })
            .await
        );
        drop(client);
        srv.abort();
    }

    #[test]
    fn freezer_state_path_resolution() {
        let root = std::env::temp_dir().join(format!(
            "radbd_freezer_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let apps_dir = root.join("apps/uid_10123/pid_4242");
        std::fs::create_dir_all(&apps_dir).unwrap();
        assert!(!is_process_in_freezer(&root, Some(10123), 4141), "missing file: not frozen");
        std::fs::write(apps_dir.join("cgroup.freeze"), "0\n").unwrap();
        assert!(!is_process_in_freezer(&root, Some(10123), 4242));
        std::fs::write(apps_dir.join("cgroup.freeze"), "1\n").unwrap();
        assert!(is_process_in_freezer(&root, Some(10123), 4242));
        assert!(!is_process_in_freezer(&root, Some(10124), 4242), "uid is part of the path");
        // Freezer controller at the cgroup2 root (no `apps` sub-hierarchy).
        let flat = root.join("uid_10200/pid_77");
        std::fs::create_dir_all(&flat).unwrap();
        std::fs::write(flat.join("cgroup.freeze"), "1\n").unwrap();
        assert!(is_process_in_freezer(&root, Some(10200), 77));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// AOSP `send_socket_to_process`: a frozen VM is refused before any socket is handed out.
    #[tokio::test]
    async fn jdwp_connection_to_frozen_process_is_refused() {
        let root: std::path::PathBuf = std::env::temp_dir().join(format!(
            "radbd_freezer_reg_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let dir = root.join("apps/uid_10555/pid_5150");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.freeze"), "1\n").unwrap();

        let apps = AppProcessRegistry::new();
        let mut reg = JdwpRegistry::with_app_registry(apps.clone());
        reg.cgroup_root = Arc::from(root.as_path());
        let (a, _b) = UnixStream::pair().unwrap();
        let entry = ProcessEntry {
            pid: 5150,
            debuggable: true,
            architecture: "arm64".into(),
            process_name: Some("com.example.frozen".into()),
            uid: Some(10555),
            ..Default::default()
        };
        reg.register_socket(5150, JdwpControlSocket::Stream(a), JdwpAttachMode::ScmRights, Some(entry))
            .await;
        // Still listed (AOSP lists frozen processes), but `jdwp:5150` is refused.
        assert_eq!(reg.get_pids().await, vec![5150]);
        assert!(reg.get_process(5150).await.is_none());
        std::fs::write(dir.join("cgroup.freeze"), "0\n").unwrap();
        assert!(reg.get_process(5150).await.is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
}

//! Security event log (`LOG_ID_SECURITY`) writer, matching liblog
//! `__android_log_security_bswrite()`: AOSP adbd records `SEC_TAG_ADB_SHELL_INTERACTIVE`,
//! `SEC_TAG_ADB_SHELL_CMD`, `SEC_TAG_ADB_SEND_FILE` and `SEC_TAG_ADB_RECV_FILE` events.
//!
//! Gate (liblog `write_to_log`): the writer must be uid/gid system/root/log or carry the
//! `log`/`security_log_writer` supplementary group (`check_log_uid_permissions`), and
//! `persist.logd.security` must be `true` (case-insensitive, `__android_log_security`).
//!
//! Wire format (liblog `LogdWrite` to `/dev/socket/logdw`, blocking socket for security):
//! `u8 log_id(6) | u16 tid | u32 tv_sec | u32 tv_nsec` followed by
//! `i32 tag | u8 EVENT_TYPE_STRING(2) | u32 len | bytes`, payload capped at
//! `LOGGER_ENTRY_MAX_PAYLOAD` (4068).

use std::os::unix::net::UnixDatagram;
use std::sync::OnceLock;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};

pub const SEC_TAG_ADB_SHELL_INTERACTIVE: i32 = 210001;
pub const SEC_TAG_ADB_SHELL_CMD: i32 = 210002;
pub const SEC_TAG_ADB_RECV_FILE: i32 = 210003;
pub const SEC_TAG_ADB_SEND_FILE: i32 = 210004;

const LOG_ID_SECURITY: u8 = 6;
const EVENT_TYPE_STRING: u8 = 2;
const LOGGER_ENTRY_MAX_PAYLOAD: usize = 4068;
const LOGDW_PATH: &str = "/dev/socket/logdw";

const AID_ROOT: u32 = 0;
const AID_SYSTEM: u32 = 1000;
const AID_LOG: u32 = 1007;
const AID_SECURITY_LOG_WRITER: u32 = 1091;

/// Events queued for the dedicated writer thread (bounded: never grows without limit).
const SECLOG_QUEUE: usize = 256;

/// The blocking `logdw` socket is owned by one dedicated OS thread, so `bswrite` (called from
/// async sync/shell code) never blocks a Tokio worker on a slow or wedged logd.
static WRITER: OnceLock<Option<SyncSender<Vec<u8>>>> = OnceLock::new();

fn writer() -> Option<&'static SyncSender<Vec<u8>>> {
    WRITER
        .get_or_init(|| {
            let (tx, rx) = sync_channel::<Vec<u8>>(SECLOG_QUEUE);
            std::thread::Builder::new()
                .name("adbd-seclog".into())
                .spawn(move || {
                    let mut sock: Option<UnixDatagram> = None;
                    while let Ok(pkt) = rx.recv() {
                        send_packet(&mut sock, &pkt);
                    }
                })
                .ok()
                .map(|_| tx)
        })
        .as_ref()
}

fn send_packet(sock: &mut Option<UnixDatagram>, pkt: &[u8]) {
    for _attempt in 0..2 {
        if sock.is_none() {
            *sock = UnixDatagram::unbound()
                .and_then(|s| {
                    s.connect(LOGDW_PATH)?;
                    s.set_write_timeout(Some(std::time::Duration::from_secs(1)))?;
                    Ok(s)
                })
                .ok();
        }
        let Some(s) = sock.as_ref() else { return };
        match s.send(pkt) {
            Ok(_) => return,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return,
            Err(_) => *sock = None, // reconnect once (liblog `Reconnect()`)
        }
    }
}

/// liblog `refresh_cache` boolean: only a case-insensitive `true` enables security logging.
pub fn security_prop_enabled(v: Option<&str>) -> bool {
    v.is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// liblog `check_log_uid_permissions()`.
pub fn uid_may_write_security_log(uid: u32, euid: u32, gid: u32, egid: u32, groups: &[u32]) -> bool {
    let privileged = |id: u32| matches!(id, AID_SYSTEM | AID_ROOT | AID_LOG);
    privileged(uid)
        || privileged(euid)
        || privileged(gid)
        || privileged(egid)
        || groups.iter().any(|&g| g == AID_LOG || g == AID_SECURITY_LOG_WRITER)
}

fn caller_may_write() -> bool {
    // SAFETY: plain id getters; getgroups with a correctly sized buffer.
    unsafe {
        let mut groups = vec![0 as libc::gid_t; 256];
        let n = libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr());
        groups.truncate(n.max(0) as usize);
        uid_may_write_security_log(libc::getuid(), libc::geteuid(), libc::getgid(), libc::getegid(), &groups)
    }
}

/// Encode one security-buffer datagram (header + string event).
pub fn encode_security_event(tag: i32, s: &[u8], tid: u16, sec: u32, nsec: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(9 + s.len());
    payload.extend_from_slice(&tag.to_le_bytes());
    payload.push(EVENT_TYPE_STRING);
    payload.extend_from_slice(&(s.len() as u32).to_le_bytes());
    payload.extend_from_slice(s);
    payload.truncate(LOGGER_ENTRY_MAX_PAYLOAD);
    let mut out = Vec::with_capacity(11 + payload.len());
    out.push(LOG_ID_SECURITY);
    out.extend_from_slice(&tid.to_le_bytes());
    out.extend_from_slice(&sec.to_le_bytes());
    out.extend_from_slice(&nsec.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// `__android_log_security_bswrite(tag, str)`; silently does nothing when gated off or when
/// `logd` is unreachable (like liblog, failures are not reported to the caller).
pub fn bswrite(tag: i32, s: &[u8]) {
    if !crate::android_os::is_android() {
        return;
    }
    // C string semantics (`strlen`).
    let s = s.split(|&b| b == 0).next().unwrap_or(&[]);
    if !caller_may_write() {
        return;
    }
    let prop = crate::android_os::get_android_property_sync("persist.logd.security");
    if !security_prop_enabled(prop.as_deref()) {
        return;
    }
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid out-pointer; gettid has no preconditions.
    let tid = unsafe {
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        libc::syscall(libc::SYS_gettid) as u16
    };
    let pkt = encode_security_event(tag, s, tid, ts.tv_sec as u32, ts.tv_nsec as u32);
    // Non-blocking hand-off; like liblog, failures are not reported to the caller.
    if let Some(tx) = writer()
        && let Err(TrySendError::Full(_)) = tx.try_send(pkt)
    {
        tracing::warn!("security log queue full; dropping event");
    }
}

/// `Subprocess::ForkAndExec` logging: interactive shell vs. command.
pub fn log_shell_command(cmd: &[u8]) {
    if cmd.is_empty() {
        bswrite(SEC_TAG_ADB_SHELL_INTERACTIVE, b"");
    } else {
        bswrite(SEC_TAG_ADB_SHELL_CMD, cmd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_matches_liblog() {
        assert!(security_prop_enabled(Some("true")));
        assert!(security_prop_enabled(Some("TRUE")));
        assert!(!security_prop_enabled(Some("1")));
        assert!(!security_prop_enabled(Some("")));
        assert!(!security_prop_enabled(None));
        assert!(uid_may_write_security_log(2000, 2000, 2000, 2000, &[1004, 1007]));
        assert!(uid_may_write_security_log(2000, 2000, 2000, 2000, &[1091]));
        assert!(uid_may_write_security_log(0, 0, 0, 0, &[]));
        assert!(!uid_may_write_security_log(2000, 2000, 2000, 2000, &[1004, 3003]));
    }

    #[test]
    fn wire_format() {
        let p = encode_security_event(SEC_TAG_ADB_SHELL_CMD, b"ls", 0x1234, 7, 9);
        assert_eq!(p[0], 6);
        assert_eq!(&p[1..3], &0x1234u16.to_le_bytes());
        assert_eq!(&p[3..7], &7u32.to_le_bytes());
        assert_eq!(&p[7..11], &9u32.to_le_bytes());
        assert_eq!(&p[11..15], &210002i32.to_le_bytes());
        assert_eq!(p[15], 2);
        assert_eq!(&p[16..20], &2u32.to_le_bytes());
        assert_eq!(&p[20..], b"ls");
        let big = encode_security_event(1, &vec![b'x'; 10000], 0, 0, 0);
        assert_eq!(big.len(), 11 + 4068);
    }
}

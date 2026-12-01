//! Minimal pure-Rust Android `logd` writer (`/dev/socket/logdw`), so `adbd` running under init
//! logs to logcat like AOSP (tag `adbd`) instead of a `/dev/null` stderr.
//!
//! Wire format (liblog `logd_writer.cpp`): one datagram per entry:
//! `u8 log_id | u16 tid | u32 tv_sec | u32 tv_nsec` (11-byte header) followed by
//! `u8 priority | tag\0 | message\0`.

use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const LOGDW_PATH: &str = "/dev/socket/logdw";
const LOG_ID_MAIN: u8 = 0;
/// logd drops payloads above LOGGER_ENTRY_MAX_PAYLOAD (4068); keep messages well below.
const MAX_MESSAGE: usize = 4000;

fn open_logdw(path: &Path) -> io::Result<UnixDatagram> {
    let sock = UnixDatagram::unbound()?;
    sock.connect(path)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn is_reconnectable_send_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::EBADF
                | libc::ECONNREFUSED
                | libc::ENOTCONN
                | libc::EPIPE
                | libc::ESHUTDOWN
                | libc::ECONNRESET
                | libc::ENOENT
        )
    )
}

/// Map `tracing::Level` directly to Android `log_priority` (VERBOSE=2..ERROR=6).
fn android_priority(level: &tracing::Level) -> u8 {
    match *level {
        tracing::Level::ERROR => 6,
        tracing::Level::WARN => 5,
        tracing::Level::INFO => 4,
        tracing::Level::DEBUG => 3,
        tracing::Level::TRACE => 2,
    }
}

/// Trim trailing `\n`, replace embedded `\0` bytes so `logd` never truncates the message early,
/// and truncate safely on a UTF-8 char boundary (`<= max_bytes`).
fn sanitize_and_truncate_message(raw: &[u8], max_bytes: usize) -> Vec<u8> {
    let mut trimmed = raw;
    while trimmed.last() == Some(&b'\n') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() {
        return Vec::new();
    }
    let lossy = String::from_utf8_lossy(trimmed);
    let sanitized: String = if lossy.as_bytes().contains(&0) {
        lossy.replace('\0', " ")
    } else {
        lossy.into_owned()
    };
    let slice = if sanitized.len() <= max_bytes {
        sanitized.as_str()
    } else {
        let mut end = max_bytes;
        while end > 0 && !sanitized.is_char_boundary(end) {
            end -= 1;
        }
        &sanitized[..end]
    };
    slice.as_bytes().to_vec()
}

#[derive(Clone)]
pub struct LogdWriter {
    sock: Arc<Mutex<Option<UnixDatagram>>>,
    path: Arc<PathBuf>,
    tag: &'static str,
}

impl LogdWriter {
    /// Connect immediately to `/dev/socket/logdw`, with automatic lazy reconnect if `logd`
    /// restarts later.
    pub fn connect(tag: &'static str) -> io::Result<Self> {
        Self::connect_path(tag, PathBuf::from(LOGDW_PATH))
    }

    /// Create a lazy `LogdWriter` for `/dev/socket/logdw` that succeeds even during early boot
    /// before `logd` has bound its socket, connecting automatically once `logdw` appears.
    pub fn connect_lazy(tag: &'static str) -> Self {
        Self::connect_lazy_path(tag, PathBuf::from(LOGDW_PATH))
    }

    fn connect_path(tag: &'static str, path: PathBuf) -> io::Result<Self> {
        let sock = open_logdw(&path)?;
        Ok(Self {
            sock: Arc::new(Mutex::new(Some(sock))),
            path: Arc::new(path),
            tag,
        })
    }

    fn connect_lazy_path(tag: &'static str, path: PathBuf) -> Self {
        let sock = open_logdw(&path).ok();
        Self {
            sock: Arc::new(Mutex::new(sock)),
            path: Arc::new(path),
            tag,
        }
    }

    fn encode_packet(&self, prio: u8, raw_msg: &[u8]) -> Option<Vec<u8>> {
        let msg = sanitize_and_truncate_message(raw_msg, MAX_MESSAGE);
        if msg.is_empty() {
            return None;
        }
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: valid out-pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u16;
        let mut pkt = Vec::with_capacity(11 + 2 + self.tag.len() + msg.len() + 1);
        pkt.push(LOG_ID_MAIN);
        pkt.extend_from_slice(&tid.to_le_bytes());
        pkt.extend_from_slice(&(ts.tv_sec as u32).to_le_bytes());
        pkt.extend_from_slice(&(ts.tv_nsec as u32).to_le_bytes());
        pkt.push(prio);
        pkt.extend_from_slice(self.tag.as_bytes());
        pkt.push(0);
        pkt.extend_from_slice(&msg);
        pkt.push(0);
        Some(pkt)
    }

    fn send(&self, prio: u8, raw_msg: &[u8]) {
        let Some(pkt) = self.encode_packet(prio, raw_msg) else {
            return;
        };
        let Ok(mut guard) = self.sock.lock() else {
            return;
        };
        if guard.is_none() {
            match open_logdw(&self.path) {
                Ok(s) => *guard = Some(s),
                Err(_) => return,
            }
        }
        if let Some(ref s) = *guard {
            match s.send(&pkt) {
                Ok(_) => {}
                Err(e) if is_reconnectable_send_error(&e) => {
                    // `logd` restarted or closed its socket: drop stale fd and lazily reconnect.
                    *guard = None;
                    if let Ok(new_s) = open_logdw(&self.path) {
                        let _ = new_s.send(&pkt);
                        *guard = Some(new_s);
                    }
                }
                Err(_) => {}
            }
        }
    }
}

/// `io::Write` for one formatted tracing event; flushed as a single logd entry.
pub struct LogdLine {
    w: LogdWriter,
    buf: Vec<u8>,
    prio: u8,
}

impl io::Write for LogdLine {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LogdLine {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        self.w.send(self.prio, &self.buf);
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogdWriter {
    type Writer = LogdLine;

    fn make_writer(&'a self) -> Self::Writer {
        LogdLine {
            w: self.clone(),
            buf: Vec::with_capacity(256),
            prio: android_priority(&tracing::Level::INFO),
        }
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        LogdLine {
            w: self.clone(),
            buf: Vec::with_capacity(256),
            prio: android_priority(meta.level()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tracing_subscriber::fmt::MakeWriter;

    fn temp_sock(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "radbd_logdw_{name}_{}_{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ))
    }

    #[test]
    fn sanitize_nul_and_utf8_boundary_truncation() {
        let raw = b"hello\0world\0tail\n\n";
        let clean = sanitize_and_truncate_message(raw, MAX_MESSAGE);
        assert_eq!(clean, b"hello world tail");

        // 3999 ASCII bytes + 4-byte emoji (total 4003) must truncate cleanly to 3999 valid UTF-8.
        let mut over = "a".repeat(MAX_MESSAGE - 1);
        over.push('😀');
        let trunc = sanitize_and_truncate_message(over.as_bytes(), MAX_MESSAGE);
        assert_eq!(trunc.len(), MAX_MESSAGE - 1);
        assert!(std::str::from_utf8(&trunc).is_ok());
    }

    #[test]
    fn level_mapping_ignores_message_substrings_and_lazy_reconnects() {
        let sock_path = temp_sock("reconnect");
        let _ = std::fs::remove_file(&sock_path);

        // 1. Late boot: writer created before logd binds `/dev/socket/logdw`.
        let writer = LogdWriter::connect_lazy_path("adbd", sock_path.clone());
        writer.send(4, b"dropped before boot");

        // 2. First logd instance binds socket -> lazy connect succeeds automatically!
        let srv1 = UnixDatagram::bind(&sock_path).unwrap();
        srv1.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();

        // Emit an INFO message containing "ERROR" — priority MUST stay INFO (4), not ERROR (6).
        let mut line = writer.make_writer();
        line.write_all(b"service=ERROR_spoof\0hidden\n").unwrap();
        drop(line);

        let mut buf = [0u8; 256];
        let n = srv1.recv(&mut buf).unwrap();
        assert!(n > 12);
        assert_eq!(buf[0], LOG_ID_MAIN);
        assert_eq!(buf[11], 4, "priority must stay INFO (4) despite 'ERROR' in body");
        assert_eq!(&buf[12..n], b"adbd\0service=ERROR_spoof hidden\0");

        // 3. Simulate logd crash + restart on same path: writer must reconnect lazily!
        drop(srv1);
        let _ = std::fs::remove_file(&sock_path);
        let srv2 = UnixDatagram::bind(&sock_path).unwrap();
        srv2.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();

        writer.send(android_priority(&tracing::Level::WARN), b"after restart");
        let n2 = srv2.recv(&mut buf).unwrap();
        assert_eq!(buf[11], 5, "WARN priority must be 5");
        assert_eq!(&buf[12..n2], b"adbd\0after restart\0");

        drop(srv2);
        let _ = std::fs::remove_file(&sock_path);
    }
}

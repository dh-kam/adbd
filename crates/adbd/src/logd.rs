//! Minimal pure-Rust Android `logd` writer (`/dev/socket/logdw`), so `adbd` running under init
//! logs to logcat like AOSP (tag `adbd`) instead of a `/dev/null` stderr.
//!
//! Wire format (liblog `logd_writer.cpp`): one datagram per entry:
//! `u8 log_id | u16 tid | u32 tv_sec | u32 tv_nsec` (11-byte header) followed by
//! `u8 priority | tag\0 | message\0`.

use std::io;
use std::os::unix::net::UnixDatagram;
use std::sync::{Arc, Mutex};

const LOGDW_PATH: &str = "/dev/socket/logdw";
const LOG_ID_MAIN: u8 = 0;
/// logd drops payloads above LOGGER_ENTRY_MAX_PAYLOAD (4068); keep messages well below.
const MAX_MESSAGE: usize = 4000;

#[derive(Clone)]
pub struct LogdWriter {
    sock: Arc<Mutex<UnixDatagram>>,
    tag: &'static str,
}

impl LogdWriter {
    pub fn connect(tag: &'static str) -> io::Result<Self> {
        let sock = UnixDatagram::unbound()?;
        sock.connect(LOGDW_PATH)?;
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock: Arc::new(Mutex::new(sock)),
            tag,
        })
    }

    fn send(&self, prio: u8, msg: &[u8]) {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: valid out-pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u16;
        let msg = &msg[..msg.len().min(MAX_MESSAGE)];
        let mut pkt = Vec::with_capacity(11 + 2 + self.tag.len() + msg.len() + 1);
        pkt.push(LOG_ID_MAIN);
        pkt.extend_from_slice(&tid.to_le_bytes());
        pkt.extend_from_slice(&(ts.tv_sec as u32).to_le_bytes());
        pkt.extend_from_slice(&(ts.tv_nsec as u32).to_le_bytes());
        pkt.push(prio);
        pkt.extend_from_slice(self.tag.as_bytes());
        pkt.push(0);
        pkt.extend_from_slice(msg);
        pkt.push(0);
        if let Ok(s) = self.sock.lock() {
            let _ = s.send(&pkt);
        }
    }
}

/// `io::Write` for one formatted tracing event; flushed as a single logd entry.
pub struct LogdLine {
    w: LogdWriter,
    buf: Vec<u8>,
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
        while self.buf.last().is_some_and(|c| *c == b'\n') {
            self.buf.pop();
        }
        if self.buf.is_empty() {
            return;
        }
        // Android priorities: VERBOSE=2 DEBUG=3 INFO=4 WARN=5 ERROR=6
        let s = String::from_utf8_lossy(&self.buf);
        let prio = if s.contains("ERROR") {
            6
        } else if s.contains(" WARN") || s.starts_with("WARN") {
            5
        } else if s.contains("DEBUG") {
            3
        } else if s.contains("TRACE") {
            2
        } else {
            4
        };
        self.w.send(prio, &self.buf);
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogdWriter {
    type Writer = LogdLine;
    fn make_writer(&'a self) -> Self::Writer {
        LogdLine {
            w: self.clone(),
            buf: Vec::with_capacity(256),
        }
    }
}

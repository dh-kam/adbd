//! Host-side interactive TTY shell (`shell_v2` PTY/raw + `termios` + `SIGWINCH` + `CloseStdin`),
//! `host:features`-guided v1 fallback, signal-safe TTY restoration, and raw `exec-in` / `exec-out`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use adb_proto::{
    FEATURE_SHELL_V2, MAX_PAYLOAD_LIMIT, SHELL_HEADER_SIZE, ShellPacketId, ShellServiceSpec,
    TransportTarget, decode_shell_header, encode_shell_header, format_window_size,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::client::HostClient;
use crate::error::{HostError, Result};

/// Options matching upstream `adb shell [-t] [-T] [-n] [-e <char>] [-x] [command...]`.
#[derive(Debug, Clone)]
pub struct ShellOptions {
    /// `-t`: force PTY allocation even when command is given or stdin is not a TTY.
    pub force_pty: bool,
    /// `-T`: disable PTY allocation even when stdin is a TTY.
    pub disable_pty: bool,
    /// `-n`: don't read from stdin (`/dev/null`).
    pub no_stdin: bool,
    /// `-e <char>`: escape character for interactive PTY sessions (default `Some(b'~')`, `None` for `"none"`).
    pub escape_char: Option<u8>,
    /// `-x`: disable remote exit code / shell_v2 protocol (use legacy v1 `shell:`).
    pub disable_exit_code: bool,
}

impl Default for ShellOptions {
    fn default() -> Self {
        Self {
            force_pty: false,
            disable_pty: false,
            no_stdin: false,
            escape_char: Some(b'~'),
            disable_exit_code: false,
        }
    }
}

/// RAII guard switching host stdin into raw TTY mode and restoring original `termios` on drop.
#[cfg(unix)]
struct RawTerminalGuard {
    fd: libc::c_int,
    saved: libc::termios,
}

#[cfg(unix)]
impl RawTerminalGuard {
    fn enter(fd: libc::c_int) -> Option<Self> {
        unsafe {
            if libc::isatty(fd) != 1 {
                return None;
            }
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut saved) != 0 {
                return None;
            }
            let mut raw = saved;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self { fd, saved })
        }
    }
}

#[cfg(unix)]
impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
        }
    }
}

/// Drop guard that aborts an owned Tokio task if the enclosing future is cancelled early.
struct TaskAbortGuard(Option<tokio::task::JoinHandle<()>>);

impl TaskAbortGuard {
    fn take(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.0.take()
    }
}

impl Drop for TaskAbortGuard {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.abort();
        }
    }
}

#[cfg(unix)]
fn query_terminal_winsize(fd: libc::c_int) -> Option<(u16, u16, u16, u16)> {
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
            Some((ws.ws_row, ws.ws_col, ws.ws_xpixel, ws.ws_ypixel))
        } else {
            None
        }
    }
}

#[cfg(unix)]
fn is_stdin_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

#[cfg(not(unix))]
fn is_stdin_tty() -> bool {
    false
}

/// Interruptible Unix stdin reader backed by `poll([STDIN_FILENO, cancel_pipe_rd])`.
///
/// Unlike `tokio::io::stdin()` (which parks a Tokio blocking thread in `read(0)` forever and
/// blocks `#[tokio::main]` runtime shutdown when stdin is an open TTY or pipe), closing the
/// guard's cancel pipe wakes `poll()` immediately without mutating `O_NONBLOCK` on fd 0.
/// Backpressure on `tx` also polls `cancel_rd` so `Drop::join()` can never deadlock even if
/// the receiver task has not yet been polled after cancellation.
#[cfg(unix)]
struct StdinReaderGuard {
    cancelled: Arc<AtomicBool>,
    cancel_wr: Option<std::os::fd::OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl StdinReaderGuard {
    fn spawn() -> std::io::Result<(Self, tokio::sync::mpsc::Receiver<Vec<u8>>)> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let cancel_rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let cancel_wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_bg = cancelled.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);

        let thread = std::thread::Builder::new()
            .name("radb-stdin".into())
            .spawn(move || {
                let mut buf = vec![0u8; 8192];
                'outer: loop {
                    if cancelled_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let mut pfds = [
                        libc::pollfd {
                            fd: libc::STDIN_FILENO,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: cancel_rd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                    if rc < 0 {
                        if std::io::Error::last_os_error().kind()
                            == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break;
                    }
                    if (pfds[1].revents
                        & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                        != 0
                    {
                        break;
                    }
                    if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        let n = unsafe {
                            libc::read(
                                libc::STDIN_FILENO,
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                            )
                        };
                        if n <= 0 {
                            if n < 0
                                && std::io::Error::last_os_error().kind()
                                    == std::io::ErrorKind::Interrupted
                            {
                                continue;
                            }
                            break;
                        }
                        let mut pending = buf[..n as usize].to_vec();
                        loop {
                            match tx.try_send(pending) {
                                Ok(()) => break,
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                    break 'outer;
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => {
                                    pending = v;
                                    if cancelled_bg.load(Ordering::Acquire) {
                                        break 'outer;
                                    }
                                    let mut cpfd = [libc::pollfd {
                                        fd: cancel_rd.as_raw_fd(),
                                        events: libc::POLLIN,
                                        revents: 0,
                                    }];
                                    let _ = unsafe { libc::poll(cpfd.as_mut_ptr(), 1, 10) };
                                    if (cpfd[0].revents
                                        & (libc::POLLIN
                                            | libc::POLLHUP
                                            | libc::POLLERR
                                            | libc::POLLNVAL))
                                        != 0
                                    {
                                        break 'outer;
                                    }
                                }
                            }
                        }
                    } else if (pfds[0].revents & libc::POLLNVAL) != 0 {
                        break;
                    }
                }
            })?;

        Ok((
            Self {
                cancelled,
                cancel_wr: Some(cancel_wr),
                thread: Some(thread),
            },
            rx,
        ))
    }
}

#[cfg(unix)]
impl Drop for StdinReaderGuard {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        drop(self.cancel_wr.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

static EXIT_ON_WRITE_ERROR: AtomicBool = AtomicBool::new(false);

/// AOSP `--exit-on-write-error` (`DEFAULT_STANDARD_STREAMS_CALLBACK.ReturnErrors(true)`).
pub fn set_exit_on_write_error(on: bool) {
    EXIT_ON_WRITE_ERROR.store(on, Ordering::Relaxed);
}

pub fn exit_on_write_error() -> bool {
    EXIT_ON_WRITE_ERROR.load(Ordering::Relaxed)
}

fn is_transport_selection_error(msg: &str) -> bool {
    msg.contains("not found")
        || msg.contains("no devices")
        || msg.contains("no emulators")
        || msg.contains("unauthorized")
        || msg.contains("offline")
        || msg.contains("more than one")
        || msg.contains("insufficient permissions")
        || msg.contains("no device with transport id")
}

/// Run an upstream-compatible interactive or piped `adb shell` session.
///
/// Queries `host:features` for `shell_v2` (matching AOSP) so transport selection errors never
/// issue spurious second connections or accidentally downgrade a modern device to v1.
pub async fn run_shell_session(
    client: &HostClient,
    target: &TransportTarget,
    cmd: &str,
    opts: &ShellOptions,
) -> Result<i32> {
    let stdin_is_tty = !opts.no_stdin && is_stdin_tty();
    // Upstream AOSP: interactive PTY only when no command AND stdin is a TTY; `-t` forces PTY
    // (if stdin is a TTY), `-tt` forces PTY unconditionally; `-T` disables PTY.
    let use_pty = if opts.disable_pty {
        false
    } else if opts.force_pty {
        true
    } else {
        cmd.is_empty() && stdin_is_tty
    };

    let want_v2 = !opts.disable_exit_code;
    let term = std::env::var("TERM").ok().filter(|s| !s.is_empty());

    let (stream, is_v2) = if want_v2 {
        match client.device_features(target).await {
            Ok(feats) => {
                if feats.iter().any(|f| f == FEATURE_SHELL_V2) {
                    let spec = ShellServiceSpec {
                        is_v2: true,
                        use_pty,
                        is_exec: false,
                        term,
                        command: cmd.to_string(),
                    };
                    let s = client
                        .open_device_service(target, &spec.to_service_string())
                        .await?;
                    (s, true)
                } else {
                    let s = client
                        .open_device_service(target, &format!("shell:{cmd}"))
                        .await?;
                    (s, false)
                }
            }
            Err(HostError::Proto(adb_proto::ProtoError::RemoteFail(ref msg)))
                if msg.contains("unknown host service")
                    || msg.contains("unsupported host service") =>
            {
                // Older ADB host server lacking `host:features`: attempt v2 once and only fall
                // back to v1 if `shell,v2` OPEN itself was rejected (never on selection errors).
                let spec = ShellServiceSpec {
                    is_v2: true,
                    use_pty,
                    is_exec: false,
                    term,
                    command: cmd.to_string(),
                };
                match client
                    .open_device_service(target, &spec.to_service_string())
                    .await
                {
                    Ok(s) => (s, true),
                    Err(HostError::Proto(adb_proto::ProtoError::RemoteFail(ref m)))
                        if !is_transport_selection_error(m) =>
                    {
                        let s = client
                            .open_device_service(target, &format!("shell:{cmd}"))
                            .await?;
                        (s, false)
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    } else {
        let s = client
            .open_device_service(target, &format!("shell:{cmd}"))
            .await?;
        (s, false)
    };

    #[cfg(unix)]
    let _raw_guard = if use_pty && stdin_is_tty {
        RawTerminalGuard::enter(libc::STDIN_FILENO)
    } else {
        None
    };

    #[cfg(unix)]
    let mut sigterm = if _raw_guard.is_some() {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok()
    } else {
        None
    };
    #[cfg(unix)]
    let mut sighup = if _raw_guard.is_some() {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok()
    } else {
        None
    };

    let (mut sock_r, sock_w) = stream.into_split();
    let sock_w = Arc::new(Mutex::new(sock_w));

    // Send initial terminal window size immediately for v2 PTY sessions
    #[cfg(unix)]
    if is_v2
        && use_pty
        && stdin_is_tty
        && let Some((rows, cols, xp, yp)) = query_terminal_winsize(libc::STDIN_FILENO)
    {
        let payload = format_window_size(rows, cols, xp, yp);
        let hdr = encode_shell_header(ShellPacketId::WindowSizeChange, payload.len() as u32);
        let mut w = sock_w.lock().await;
        let _ = w.write_all(&hdr).await;
        let _ = w.write_all(payload.as_bytes()).await;
        let _ = w.flush().await;
    }

    // SIGWINCH resize pump for interactive v2 PTY sessions
    #[cfg(unix)]
    let mut winch_task_guard = TaskAbortGuard(if is_v2 && use_pty && stdin_is_tty {
        let w_winch = sock_w.clone();
        Some(tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            else {
                return;
            };
            while sig.recv().await.is_some() {
                if let Some((rows, cols, xp, yp)) = query_terminal_winsize(libc::STDIN_FILENO) {
                    let payload = format_window_size(rows, cols, xp, yp);
                    let hdr =
                        encode_shell_header(ShellPacketId::WindowSizeChange, payload.len() as u32);
                    let mut w = w_winch.lock().await;
                    if w.write_all(&hdr).await.is_err()
                        || w.write_all(payload.as_bytes()).await.is_err()
                        || w.flush().await.is_err()
                    {
                        break;
                    }
                }
            }
        }))
    } else {
        None
    });

    // Stdin pump -> device (with `CloseStdin` on EOF and `~.` escape handling in PTY mode)
    let escape_char = if !opts.no_stdin && use_pty && stdin_is_tty {
        opts.escape_char
    } else {
        None
    };
    let (escape_tx, mut escape_rx) = if escape_char.is_some() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };

    // IMPORTANT: `stdin_guard` MUST be declared BEFORE `stdin_task_guard` so Rust's reverse-order
    // Drop runs `stdin_task_guard` (aborting `stdin_task`) before `StdinReaderGuard::drop` joins.
    #[cfg(unix)]
    let mut stdin_guard: Option<StdinReaderGuard> = None;

    let mut stdin_task_guard = TaskAbortGuard(if !opts.no_stdin {
        let w_in = sock_w.clone();
        #[cfg(unix)]
        let mut stdin_rx = match StdinReaderGuard::spawn() {
            Ok((guard, rx)) => {
                stdin_guard = Some(guard);
                Some(rx)
            }
            Err(_) => None,
        };
        Some(tokio::spawn(async move {
            let mut at_line_start = true;
            let mut pending_escape = false;
            #[cfg(not(unix))]
            let mut fallback_stdin = tokio::io::stdin();
            #[cfg(not(unix))]
            let mut fallback_buf = vec![0u8; 8192];

            loop {
                #[cfg(unix)]
                let maybe_chunk = match stdin_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => None,
                };
                #[cfg(not(unix))]
                let maybe_chunk = match fallback_stdin.read(&mut fallback_buf).await {
                    Ok(0) | Err(_) => None,
                    Ok(n) => Some(fallback_buf[..n].to_vec()),
                };

                match maybe_chunk {
                    None => {
                        // Flush any trailing literal escape character (e.g. `~` right before EOF).
                        if pending_escape
                            && let Some(esc) = escape_char
                        {
                            let mut w = w_in.lock().await;
                            if is_v2 {
                                let hdr = encode_shell_header(ShellPacketId::Stdin, 1);
                                let _ = w.write_all(&hdr).await;
                                let _ = w.write_all(&[esc]).await;
                            } else {
                                let _ = w.write_all(&[esc]).await;
                            }
                            let _ = w.flush().await;
                        }
                        // In shell_v2 send `CloseStdin` so remote shell receives EOF on stdin
                        // while stdout/stderr continue draining cleanly.
                        // In legacy shell v1, ADB has no half-close packet (`CLSE` tears down both
                        // directions), so do NOT call TCP `shutdown()` here.
                        if is_v2 {
                            let mut w = w_in.lock().await;
                            let hdr = encode_shell_header(ShellPacketId::CloseStdin, 0);
                            let _ = w.write_all(&hdr).await;
                            let _ = w.flush().await;
                        }
                        break;
                    }
                    Some(chunk) => {
                        let mut out_bytes = Vec::with_capacity(chunk.len() + 1);
                        if let Some(esc) = escape_char {
                            for &b in &chunk {
                                if pending_escape {
                                    pending_escape = false;
                                    if b == b'.' {
                                        if let Some(tx) = escape_tx {
                                            let _ = tx.send(());
                                        }
                                        return;
                                    } else if b == esc {
                                        out_bytes.push(esc);
                                    } else {
                                        out_bytes.push(esc);
                                        out_bytes.push(b);
                                    }
                                    at_line_start = b == b'\r' || b == b'\n';
                                } else if at_line_start && b == esc {
                                    pending_escape = true;
                                } else {
                                    out_bytes.push(b);
                                    at_line_start = b == b'\r' || b == b'\n';
                                }
                            }
                        } else {
                            out_bytes.extend_from_slice(&chunk);
                        }

                        if !out_bytes.is_empty() {
                            let mut w = w_in.lock().await;
                            if is_v2 {
                                let hdr = encode_shell_header(
                                    ShellPacketId::Stdin,
                                    out_bytes.len() as u32,
                                );
                                if w.write_all(&hdr).await.is_err()
                                    || w.write_all(&out_bytes).await.is_err()
                                    || w.flush().await.is_err()
                                {
                                    break;
                                }
                            } else if w.write_all(&out_bytes).await.is_err()
                                || w.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }))
    } else {
        if is_v2 {
            let hdr = encode_shell_header(ShellPacketId::CloseStdin, 0);
            let mut w = sock_w.lock().await;
            let _ = w.write_all(&hdr).await;
            let _ = w.flush().await;
        }
        None
    });

    // Output pump (device -> stdout/stderr)
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let mut exit_code = 0i32;
    let mut got_exit = false;
    let mut escaped = false;
    let mut signal_exit: Option<i32> = None;
    let mut io_err: Option<HostError> = None;

    if is_v2 {
        let mut hdr_buf = [0u8; SHELL_HEADER_SIZE];
        loop {
            enum LoopEvent {
                Read(std::io::Result<usize>),
                Escape(std::result::Result<(), tokio::sync::oneshot::error::RecvError>),
                #[cfg(unix)]
                Signal(i32),
            }

            #[cfg(unix)]
            let event = tokio::select! {
                res = sock_r.read_exact(&mut hdr_buf) => LoopEvent::Read(res),
                esc = async {
                    match escape_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Escape(esc),
                _ = async {
                    match sigterm.as_mut() {
                        Some(s) => s.recv().await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Signal(128 + libc::SIGTERM),
                _ = async {
                    match sighup.as_mut() {
                        Some(s) => s.recv().await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Signal(128 + libc::SIGHUP),
            };
            #[cfg(not(unix))]
            let event = tokio::select! {
                res = sock_r.read_exact(&mut hdr_buf) => LoopEvent::Read(res),
                esc = async {
                    match escape_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Escape(esc),
            };

            let read_res = match event {
                LoopEvent::Read(r) => r,
                LoopEvent::Escape(esc) => {
                    escape_rx = None;
                    if esc.is_ok() {
                        escaped = true;
                        break;
                    }
                    continue;
                }
                #[cfg(unix)]
                LoopEvent::Signal(code) => {
                    signal_exit = Some(code);
                    break;
                }
            };
            match read_res {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    io_err = Some(e.into());
                    break;
                }
            }

            let (packet_id, len) = match decode_shell_header(&hdr_buf) {
                Ok(v) => v,
                Err(e) => {
                    io_err = Some(e.into());
                    break;
                }
            };
            if (len as usize) > MAX_PAYLOAD_LIMIT {
                io_err = Some(HostError::Other(format!(
                    "shell_v2 packet length {len} exceeds maximum limit {MAX_PAYLOAD_LIMIT}"
                )));
                break;
            }
            let mut payload = vec![0u8; len as usize];
            if len > 0
                && let Err(e) = sock_r.read_exact(&mut payload).await
            {
                io_err = Some(e.into());
                break;
            }
            match packet_id {
                // AOSP `DefaultStandardStreamsCallback`: local write errors are ignored (the
                // remote command runs to completion) unless `--exit-on-write-error`, which ends
                // the session with 128 + SIGPIPE.
                ShellPacketId::Stdout => {
                    let ok = stdout.write_all(&payload).await.is_ok() && stdout.flush().await.is_ok();
                    if !ok && exit_on_write_error() {
                        exit_code = 128 + 13;
                        got_exit = true;
                        break;
                    }
                }
                ShellPacketId::Stderr => {
                    let ok = stderr.write_all(&payload).await.is_ok() && stderr.flush().await.is_ok();
                    if !ok && exit_on_write_error() {
                        exit_code = 128 + 13;
                        got_exit = true;
                        break;
                    }
                }
                ShellPacketId::Exit if !payload.is_empty() => {
                    exit_code = payload[0] as i32;
                    got_exit = true;
                }
                _ => {}
            }
        }
    } else {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            enum LoopEvent {
                Read(std::io::Result<usize>),
                Escape(std::result::Result<(), tokio::sync::oneshot::error::RecvError>),
                #[cfg(unix)]
                Signal(i32),
            }

            #[cfg(unix)]
            let event = tokio::select! {
                res = sock_r.read(&mut buf) => LoopEvent::Read(res),
                esc = async {
                    match escape_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Escape(esc),
                _ = async {
                    match sigterm.as_mut() {
                        Some(s) => s.recv().await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Signal(128 + libc::SIGTERM),
                _ = async {
                    match sighup.as_mut() {
                        Some(s) => s.recv().await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Signal(128 + libc::SIGHUP),
            };
            #[cfg(not(unix))]
            let event = tokio::select! {
                res = sock_r.read(&mut buf) => LoopEvent::Read(res),
                esc = async {
                    match escape_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                } => LoopEvent::Escape(esc),
            };

            let read_res = match event {
                LoopEvent::Read(r) => r,
                LoopEvent::Escape(esc) => {
                    escape_rx = None;
                    if esc.is_ok() {
                        break;
                    }
                    continue;
                }
                #[cfg(unix)]
                LoopEvent::Signal(code) => {
                    signal_exit = Some(code);
                    break;
                }
            };
            match read_res {
                Ok(0) => break,
                Ok(n) => {
                    let ok = stdout.write_all(&buf[..n]).await.is_ok() && stdout.flush().await.is_ok();
                    if !ok && exit_on_write_error() {
                        break;
                    }
                }
                Err(e) => {
                    io_err = Some(e.into());
                    break;
                }
            }
        }
    }

    // Tear down stdin task first (dropping `stdin_rx`) before joining `StdinReaderGuard`
    // so the Unix `poll()` thread exits immediately with zero hanging threads.
    if let Some(t) = stdin_task_guard.take() {
        t.abort();
        let _ = t.await;
    }
    #[cfg(unix)]
    drop(stdin_guard);
    #[cfg(unix)]
    if let Some(t) = winch_task_guard.take() {
        t.abort();
    }
    if let Some(code) = signal_exit {
        return Ok(code);
    }
    if let Some(e) = io_err {
        return Err(e);
    }
    // shell_v2 stream ended (device disconnect / adbd crash) without an `Exit` packet:
    // never report false success to scripts.
    if is_v2 && !got_exit && !escaped {
        return Ok(255);
    }
    Ok(exit_code)
}

/// AOSP `send_shell_command`: run a non-interactive `cmd` with the shell protocol when the
/// device supports it (stdout/stderr forwarded, remote exit status returned; `0` over shell v1).
/// While the device is unreachable print `- waiting for device -` and wait for it.
pub async fn send_shell_command(
    client: &HostClient,
    target: &TransportTarget,
    cmd: &str,
    disable_shell_protocol: bool,
) -> Result<i32> {
    let term = std::env::var("TERM").ok();
    let (stream, use_v2) = loop {
        let mut attempt = true;
        let mut use_v2 = false;
        if !disable_shell_protocol {
            match client.device_features(target).await {
                Ok(f) => use_v2 = f.iter().any(|x| x == FEATURE_SHELL_V2),
                Err(_) => attempt = false,
            }
        }
        if attempt {
            let mut args: Vec<String> = Vec::new();
            if use_v2 {
                args.push("v2".into());
                if let Some(t) = &term {
                    args.push(format!("TERM={t}"));
                }
            }
            let service = if args.is_empty() {
                format!("shell:{cmd}")
            } else {
                format!("shell,{}:{cmd}", args.join(","))
            };
            if let Ok(s) = client.open_device_service(target, &service).await {
                break (s, use_v2);
            }
        }
        eprintln!("- waiting for device -");
        client.wait_for(target, transport_token(target), "device").await?;
    };
    read_and_dump(stream, use_v2).await
}

/// `any` / `usb` / `local` for a `wait-for-<transport>-<state>` request.
fn transport_token(target: &TransportTarget) -> &'static str {
    match target {
        TransportTarget::Usb => "usb",
        TransportTarget::Local => "local",
        _ => "any",
    }
}

/// AOSP `read_and_dump` with the default streams callback.
pub async fn read_and_dump(mut s: crate::socket_spec::ServerStream, use_shell_protocol: bool) -> Result<i32> {
    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    if !use_shell_protocol {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let ok = stdout.write_all(&buf[..n]).await.is_ok() && stdout.flush().await.is_ok();
            if !ok && exit_on_write_error() {
                break;
            }
        }
        return Ok(0);
    }
    // OpenSSH returns 255 on unexpected disconnection.
    let mut code = 255;
    let mut hdr = [0u8; SHELL_HEADER_SIZE];
    loop {
        if s.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let Ok((id, len)) = decode_shell_header(&hdr) else { break };
        if len as usize > MAX_PAYLOAD_LIMIT {
            break;
        }
        let mut payload = vec![0u8; len as usize];
        if s.read_exact(&mut payload).await.is_err() {
            break;
        }
        let ok = match id {
            ShellPacketId::Stdout => {
                stdout.write_all(&payload).await.is_ok() && stdout.flush().await.is_ok()
            }
            ShellPacketId::Stderr => {
                stderr.write_all(&payload).await.is_ok() && stderr.flush().await.is_ok()
            }
            ShellPacketId::Exit if !payload.is_empty() => {
                code = payload[0] as i32;
                true
            }
            _ => true,
        };
        if !ok && exit_on_write_error() {
            return Ok(128 + 13);
        }
    }
    Ok(code)
}

/// Run `adb exec-in <cmd>` (pipes local stdin raw into `exec:<cmd>` and relays stdout).
pub async fn run_exec_in(client: &HostClient, target: &TransportTarget, cmd: &str) -> Result<()> {
    let stream = client
        .open_device_service(target, &format!("exec:{cmd}"))
        .await?;
    let (mut sock_r, mut sock_w) = stream.into_split();

    #[cfg(unix)]
    let (stdin_guard, mut stdin_rx) = StdinReaderGuard::spawn()?;

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    // Declare task guard AFTER `stdin_guard` so cancellation aborts `in_task` before joining stdin.
    let mut in_task_guard = TaskAbortGuard(Some(tokio::spawn(async move {
        #[cfg(unix)]
        {
            while let Some(chunk) = stdin_rx.recv().await {
                if sock_w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let mut stdin = tokio::io::stdin();
            let _ = tokio::io::copy(&mut stdin, &mut sock_w).await;
        }
        let _ = sock_w.flush().await;
        // ADB `exec:` has no half-close (`A_CLSE` kills both directions on `adbd`), so do NOT
        // call `sock_w.shutdown().await` or drop `sock_w` until remote stdout closes.
        let _ = done_rx.await;
        drop(sock_w);
    })));

    let mut stdout = tokio::io::stdout();
    let res = tokio::io::copy(&mut sock_r, &mut stdout).await;
    let _ = stdout.flush().await;
    let _ = done_tx.send(());
    if let Some(t) = in_task_guard.take() {
        t.abort();
        let _ = t.await;
    }
    #[cfg(unix)]
    drop(stdin_guard);
    res?;
    Ok(())
}

/// Run `adb exec-out <cmd>` (reads raw binary output from `exec:<cmd>` directly to stdout).
pub async fn run_exec_out(client: &HostClient, target: &TransportTarget, cmd: &str) -> Result<()> {
    let mut stream = client
        .open_device_service(target, &format!("exec:{cmd}"))
        .await?;
    let mut stdout = tokio::io::stdout();
    tokio::io::copy(&mut stream, &mut stdout).await?;
    stdout.flush().await?;
    Ok(())
}

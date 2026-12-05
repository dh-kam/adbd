//! Pure-Rust Unix PTY allocation and async child management for interactive `adbd` shells.
//!
//! Uses `/dev/ptmx`, `grantpt`, `unlockpt`, `TIOCGPTN` / `ptsname`, `setsid`, `TIOCSCTTY`,
//! and `TIOCSWINSZ` via `libc` — zero external C crates, works on Linux (glibc & musl) and Android Bionic.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Linux/Android `asm-generic/ioctls.h` PTY ioctls (not exported by `libc` for every target,
/// e.g. Android): `_IOW('T', 0x31, int)` and `_IOR('T', 0x30, unsigned int)`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "mips", target_arch = "mips64", target_arch = "sparc64")))]
const TIOCSPTLCK: libc::c_ulong = 0x4004_5431;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "mips", target_arch = "mips64", target_arch = "sparc64")))]
const TIOCGPTN: libc::c_ulong = 0x8004_5430;

use tokio::io::unix::AsyncFd;

/// An allocated Unix PTY pair with non-blocking async master fd.
pub struct PtyMaster {
    master: AsyncFd<OwnedFd>,
    slave_path: CString,
}

impl PtyMaster {
    /// Allocate a PTY master/slave pair, returning `(PtyMaster, slave_owned_fd)`.
    pub fn open() -> io::Result<(Self, OwnedFd)> {
        unsafe {
            let master_fd = libc::open(
                c"/dev/ptmx".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            );
            if master_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let master_owned = OwnedFd::from_raw_fd(master_fd);

            // Unlock PTY slave (Linux `TIOCSPTLCK` works on glibc, musl, AND Android Bionic!).
            let unlock: libc::c_int = 0;
            if libc::ioctl(master_fd, TIOCSPTLCK as _, &unlock) < 0 {
                // Fallback to POSIX grantpt/unlockpt if TIOCSPTLCK is unavailable
                if libc::grantpt(master_fd) != 0 || libc::unlockpt(master_fd) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            // Obtain slave device path via Linux `TIOCGPTN` (`/dev/pts/<N>`); never the
            // non-reentrant `ptsname()` (a static buffer shared across threads).
            let mut pty_num: libc::c_uint = 0;
            if libc::ioctl(master_fd, TIOCGPTN as _, &mut pty_num) != 0 {
                return Err(io::Error::last_os_error());
            }
            let slave_path = format!("/dev/pts/{pty_num}");

            let c_slave = CString::new(slave_path)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let slave_fd = libc::open(
                c_slave.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            );
            if slave_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let slave_owned = OwnedFd::from_raw_fd(slave_fd);

            // Set non-blocking mode on master fd for `tokio::io::unix::AsyncFd`.
            let flags = libc::fcntl(master_fd, libc::F_GETFL);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }

            let async_master = AsyncFd::register(master_owned)?;
            Ok((
                Self {
                    master: async_master,
                    slave_path: c_slave,
                },
                slave_owned,
            ))
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.master.as_raw_fd()
    }

    /// Bytes written to the master that the child has not read yet (`FIONREAD` on a fresh
    /// slave descriptor; `None` if that cannot be determined).
    pub fn unread_input(&self) -> Option<usize> {
        // SAFETY: plain open/ioctl/close on a path we own; the fd never escapes this function.
        unsafe {
            let fd = libc::open(
                self.slave_path.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            );
            if fd < 0 {
                return None;
            }
            let mut n: libc::c_int = 0;
            let rc = libc::ioctl(fd, libc::FIONREAD as _, &mut n);
            libc::close(fd);
            (rc == 0).then_some(n.max(0) as usize)
        }
    }

    /// Update the PTY window size (`TIOCSWINSZ`) and notify the foreground process group (`SIGWINCH`).
    pub fn set_winsize(&self, rows: u16, cols: u16, xpixel: u16, ypixel: u16) -> io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: xpixel,
            ws_ypixel: ypixel,
        };
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Whether the PTY line discipline is currently in canonical (`ICANON`) mode.
    pub fn is_canonical(&self) -> bool {
        let mut tio = std::mem::MaybeUninit::<libc::termios>::uninit();
        let rc = unsafe { libc::tcgetattr(self.master.as_raw_fd(), tio.as_mut_ptr()) };
        if rc == 0 {
            let tio = unsafe { tio.assume_init() };
            (tio.c_lflag & libc::ICANON) != 0
        } else {
            true
        }
    }

    /// The terminal's `VEOF` control character (default `^D`).
    pub fn veof_char(&self) -> u8 {
        let mut tio = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: tcgetattr fully initialises `tio` on success.
        let rc = unsafe { libc::tcgetattr(self.master.as_raw_fd(), tio.as_mut_ptr()) };
        if rc == 0 {
            let tio = unsafe { tio.assume_init() };
            let c = tio.c_cc[libc::VEOF];
            if c != 0 {
                return c;
            }
        }
        0x04
    }

    /// Async non-blocking read from the PTY master (retrying `EINTR`).
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.readable().await?;
            match guard.try_io(|inner| loop {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    // On Linux, reading PTY master after slave closes returns EIO (treat as EOF).
                    if err.raw_os_error() == Some(libc::EIO) {
                        return Ok(0);
                    }
                    return Err(err);
                } else {
                    return Ok(n as usize);
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    /// Async non-blocking write_all to the PTY master (retrying `EINTR`).
    pub async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let mut guard = self.master.writable().await?;
            match guard.try_io(|inner| loop {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        data.as_ptr().cast::<libc::c_void>(),
                        data.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                } else {
                    return Ok(n as usize);
                }
            }) {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "PTY master write returned 0",
                    ));
                }
                Ok(Ok(n)) => data = &data[n..],
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }
}

/// Populate standard AOSP Android shell environment defaults when launched from a bare `init`
/// environment (matching upstream `adbd/daemon/shell_service.cpp`).
/// Devices before Android 10 (SDK < 29) use the pre-Q shell environment (observed on Android 9
/// stock adbd: `SHELL=/system/bin/sh`, no login-shell argv0).
fn legacy_shell_env() -> bool {
    crate::android_os::is_android()
        && crate::android_os::get_android_property_sync("ro.build.version.sdk")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|sdk| sdk < 29)
}

pub fn apply_default_shell_env(command: &mut tokio::process::Command) {
    if crate::android_os::is_android() || std::path::Path::new("/system/bin/sh").exists() {
        if std::env::var_os("PATH").is_none() {
            command.env(
                "PATH",
                "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin",
            );
        }
        if std::env::var_os("ANDROID_ROOT").is_none() {
            command.env("ANDROID_ROOT", "/system");
        }
        if std::env::var_os("ANDROID_DATA").is_none() {
            command.env("ANDROID_DATA", "/data");
        }
        // AOSP `Subprocess::ForkAndExec`: getpwuid(getuid()) → HOME / LOGNAME / SHELL / USER,
        // plus HOSTNAME and TMPDIR.
        let uid = unsafe { libc::getuid() };
        let name = match uid {
            0 => "root".to_string(),
            1000 => "system".to_string(),
            2000 => "shell".to_string(),
            u => format!("u0_a{}", u.saturating_sub(10000)),
        };
        command.env("HOME", "/");
        command.env("LOGNAME", &name);
        command.env("USER", &name);
        // bionic getpwuid() pw_shell: "/bin/sh" since Android 10, "/system/bin/sh" before.
        command.env("SHELL", if legacy_shell_env() { "/system/bin/sh" } else { "/bin/sh" });
        command.env("TMPDIR", "/data/local/tmp");
        // AOSP `GetHostName`: gethostname() unless it is "localhost", else ro.product.device.
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: valid out-pointer.
        let node = if unsafe { libc::uname(&mut uts) } == 0 {
            unsafe { std::ffi::CStr::from_ptr(uts.nodename.as_ptr()) }
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };
        let host = if !node.is_empty() && node != "localhost" {
            node
        } else {
            crate::android_os::get_android_property_sync("ro.product.device")
                .unwrap_or_else(|| "android".to_string())
        };
        command.env("HOSTNAME", host);
    }
}

/// Spawn a shell command attached to a newly allocated PTY.
///
/// The child runs in its own session (`setsid`) with the PTY slave as controlling terminal
/// (`TIOCSCTTY`), so Ctrl-C, job control, `vi`, `top`, and `TIOCSWINSZ` work identically to AOSP `adbd`.
///
/// `raw` switches the PTY to raw mode (`cfmakeraw`) like AOSP does for raw no-protocol
/// subprocesses (`exec:`, v1 `shell:<cmd>`, `remount:`, `backup:` …) so binary data passes
/// unmodified while the child still gets `SIGHUP` when the master closes.
pub fn spawn_pty_shell(
    cmd: &std::ffi::OsStr,
    term: Option<&str>,
    raw: bool,
) -> io::Result<(PtyMaster, tokio::process::Child)> {
    let (pty, slave_fd) = PtyMaster::open()?;
    let slave_raw = slave_fd.as_raw_fd();
    if raw {
        let mut tio = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: valid fd, tcgetattr initialises `tio` on success.
        unsafe {
            if libc::tcgetattr(slave_raw, tio.as_mut_ptr()) != 0 {
                return Err(io::Error::other(format!(
                    "tcgetattr failed: {}",
                    strerror(&io::Error::last_os_error())
                )));
            }
            let mut tio = tio.assume_init();
            libc::cfmakeraw(&mut tio);
            if libc::tcsetattr(slave_raw, libc::TCSADRAIN, &tio) != 0 {
                return Err(io::Error::other(format!(
                    "tcsetattr failed: {}",
                    strerror(&io::Error::last_os_error())
                )));
            }
        }
    }
    crate::seclog::log_shell_command(cmd.as_encoded_bytes());

    let shell_bin = if std::path::Path::new("/system/bin/sh").exists() {
        "/system/bin/sh"
    } else {
        "/bin/sh"
    };

    let mut command = tokio::process::Command::new(shell_bin);
    if cmd.is_empty() {
        // AOSP (Android 10+): "Spawn a login shell if we don't have a command" (argv0
        // `-/system/bin/sh`); older adbd exec'ed the plain shell.
        if !legacy_shell_env() {
            use std::os::unix::process::CommandExt;
            command.as_std_mut().arg0(format!("-{shell_bin}"));
        }
    } else {
        command.arg("-c").arg(cmd);
    }
    apply_default_shell_env(&mut command);
    // TERM only when the host sent one (AOSP `terminal_type_`).
    if let Some(t) = term.filter(|t| !t.is_empty()) {
        command.env("TERM", t);
    }

    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            child_raise_oom_score_adj();
            if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::dup2(slave_raw, 0) < 0
                || libc::dup2(slave_raw, 1) < 0
                || libc::dup2(slave_raw, 2) < 0
            {
                return Err(io::Error::last_os_error());
            }
            // If `slave_raw` was already 0, 1, or 2, `dup2(fd, fd)` is a no-op and preserves
            // `FD_CLOEXEC`; explicitly clear it on stdin/stdout/stderr before exec!
            if slave_raw <= 2 {
                let _ = libc::fcntl(slave_raw, libc::F_SETFD, 0);
            } else {
                libc::close(slave_raw);
            }
            Ok(())
        });
    }

    let child = command.spawn()?;
    // Parent closes its copy of slave_fd so reading master sees EOF/EIO as soon as child exits!
    drop(slave_fd);

    Ok((pty, child))
}

/// AOSP child setup: "Increase oom_score_adj from -1000, so that the child is visible to the
/// OOM-killer" (failure ignored). Async-signal-safe: only for `pre_exec`.
pub fn child_raise_oom_score_adj() {
    // SAFETY: open/write/close are async-signal-safe.
    unsafe {
        let fd = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd >= 0 {
            let v = b"-950";
            loop {
                let n = libc::write(fd, v.as_ptr().cast(), v.len());
                if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            libc::close(fd);
        }
    }
}

/// `strerror(errno)` text of an I/O error (without Rust's " (os error N)" suffix).
pub fn strerror(e: &io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// Terminate an entire process group immediately (`SIGHUP` then `SIGKILL`).
pub fn kill_process_group(pid: u32) {
    signal_process_group(pid, libc::SIGHUP);
    signal_process_group(pid, libc::SIGKILL);
}

/// Send `sig` to the process group led by `pid` (no-op for pid <= 1).
pub fn signal_process_group(pid: u32, sig: libc::c_int) {
    let pgid = pid as libc::pid_t;
    if pgid > 1 {
        unsafe {
            let _ = libc::killpg(pgid, sig);
        }
    }
}

/// Grace period between `SIGHUP` and `SIGKILL` when the peer closes a shell stream.
pub const TERMINATE_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Upper bound on how long a `CLSE` teardown waits for the child to read input that was already
/// written to its PTY (e.g. `adb exec-in 'cat > f'`, whose data and `CLSE` arrive back to back).
pub const PEER_CLOSE_INPUT_DRAIN: std::time::Duration = std::time::Duration::from_secs(1);

/// Before hanging up a PTY child on `CLSE`, let it consume the input the host sent ahead of the
/// `CLSE`, so that data is not discarded by the hangup. Returns `true` if the child exited in the
/// meantime (it then needs no signal). Children with no unread input are not delayed.
pub async fn drain_pty_input(pty: &PtyMaster, child: &mut tokio::process::Child) -> bool {
    // Let the line discipline take in bytes the input pump has just written.
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let deadline = tokio::time::Instant::now() + PEER_CLOSE_INPUT_DRAIN;
    let mut had_input = false;
    while matches!(pty.unread_input(), Some(n) if n > 0) {
        had_input = true;
        tokio::select! {
            r = child.wait() => return r.is_ok(),
            _ = tokio::time::sleep_until(deadline) => return false,
            _ = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
        }
    }
    if had_input {
        // The child read the last bytes; give it a moment to act on them (write the file).
        tokio::select! {
            r = child.wait() => return r.is_ok(),
            _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
        }
    }
    false
}

/// AOSP-like teardown on stream `CLSE`: `SIGHUP` the process group, give it a short grace
/// period to exit cleanly (shells save history, editors restore the terminal), then `SIGKILL`.
pub async fn terminate_child_tree(child: &mut tokio::process::Child, pid: Option<u32>) {
    if let Some(pid) = pid {
        signal_process_group(pid, libc::SIGHUP);
    }
    let exited = matches!(
        tokio::time::timeout(TERMINATE_GRACE, child.wait()).await,
        Ok(Ok(_))
    );
    if !exited {
        // Send SIGKILL to the process group ONLY while `child` has not been reaped yet (avoiding
        // any PID-reuse hazard against an unrelated newly spawned process).
        if let Some(pid) = pid {
            signal_process_group(pid, libc::SIGKILL);
        }
        let _ = child.kill().await;
    }
}

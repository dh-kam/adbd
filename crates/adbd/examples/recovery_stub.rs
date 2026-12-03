//! Minimal stand-in for AOSP `recovery` used by `tools/usb-e2e`: creates the recovery<->minadbd
//! socketpair, runs `minadbd --socket_fd <N> ...`, and answers its `COMD` messages with `STAT`
//! replies the way recovery's `ProcessCommand` / `ApplyFromAdb` do.
//!
//! For `kInstall` it waits for `$RECOVERY_STUB_GO` (default `/tmp/recovery-go`) to exist so the
//! harness can inspect the FUSE package first, then compares `<mount>/package.zip` against the
//! expected file, stats `<mount>/exit` (ending the FUSE loop, like recovery) and replies
//! `STAT 0` on a match or `STAT 1` otherwise. Every other command is acknowledged with `STAT 0`.
//!
//! Usage: recovery_stub <expected-package> <mount-point> -- minadbd [args...]

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sep = args.iter().position(|a| a == "--");
    let (expected, mount, cmd) = match (sep, args.as_slice()) {
        (Some(2), [expected, mount, _, cmd @ ..]) if !cmd.is_empty() => {
            (PathBuf::from(expected), PathBuf::from(mount), cmd.to_vec())
        }
        _ => {
            eprintln!("usage: recovery_stub <expected-package> <mount-point> -- minadbd [args...]");
            std::process::exit(2);
        }
    };
    let go = std::env::var_os("RECOVERY_STUB_GO")
        .map_or_else(|| "/tmp/recovery-go".into(), PathBuf::from);

    let (mut ours, theirs) = UnixStream::pair().expect("socketpair");
    // UnixStream::pair sets CLOEXEC; hand minadbd a non-CLOEXEC duplicate.
    // SAFETY: dup of a valid descriptor; ownership of the result is taken immediately.
    let child_fd = unsafe { OwnedFd::from_raw_fd(libc::dup(theirs.as_raw_fd())) };
    drop(theirs);
    let n = child_fd.as_raw_fd();
    let mut child = Command::new(&cmd[0]);
    child.args(&cmd[1..]).arg("--socket_fd").arg(n.to_string());
    // SAFETY: only async-signal-safe fcntl between fork and exec.
    unsafe {
        child.pre_exec(move || {
            libc::fcntl(n, libc::F_SETFD, 0);
            Ok(())
        });
    }
    let mut child = child.spawn().expect("spawn minadbd");
    drop(child_fd);

    let mut msg = [0u8; 8];
    while ours.read_exact(&mut msg).is_ok() {
        if &msg[..4] != b"COMD" {
            eprintln!("recovery_stub: bad message {msg:02x?}");
            break;
        }
        let cmd = u32::from_le_bytes(msg[4..].try_into().unwrap());
        let status = if cmd == 0 {
            install(&expected, &mount, &go)
        } else {
            0
        };
        eprintln!("recovery_stub: COMD {cmd} -> STAT {status}");
        let mut reply = *b"STAT\0\0\0\0";
        reply[4..].copy_from_slice(&status.to_le_bytes());
        if ours.write_all(&reply).is_err() {
            break;
        }
    }
    let st = child.wait().expect("wait minadbd");
    eprintln!("recovery_stub: minadbd exited: {st}");
    std::process::exit(st.code().unwrap_or(1));
}

fn install(expected: &Path, mount: &Path, go: &Path) -> u32 {
    for _ in 0..600 {
        if go.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let same = match (
        std::fs::read(expected),
        std::fs::read(mount.join("package.zip")),
    ) {
        (Ok(a), Ok(b)) => a == b,
        (a, b) => {
            eprintln!("recovery_stub: read failed: {:?} / {:?}", a.err(), b.err());
            false
        }
    };
    eprintln!(
        "recovery_stub: package {}",
        if same { "matches" } else { "MISMATCH" }
    );
    // Like recovery: stat the exit file so the FUSE loop terminates.
    let _ = std::fs::metadata(mount.join("exit"));
    if same { 0 } else { 1 }
}

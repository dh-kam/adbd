use adb_proto::{ShellPacketId, encode_shell_header};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tracing::debug;

use crate::stream::DeviceStream;

static LAST_ABB_STREAMED_BYTES: Mutex<usize> = Mutex::const_new(0);
static LAST_UNSIGNED_INCREMENTAL_BYTES: Mutex<usize> = Mutex::const_new(0);

/// Path of the AOSP binder-bridge helper spawned (once) by `adbd`.
const ABB_DAEMON_PATH: &str = "/system/bin/abb";
/// AOSP `AbbProcess::kRetries`.
const ABB_RETRIES: usize = 2;
/// Bound on a single protocol exchange with `abb` (it answers immediately in practice).
const ABB_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Client side of AOSP `AbbProcess` (`daemon/abb_service.cpp`): a long-lived `abb` child whose
/// stdin/stdout is one end of a Unix socketpair. Each request is a protocol string
/// (`%04x` length + `abb:`/`abb_exec:` service name with NUL-separated args); `abb` replies with
/// one dummy byte carrying the service socket via `SCM_RIGHTS`.
pub(crate) struct AbbProcess {
    sock: Option<std::os::unix::net::UnixStream>,
    child: Option<std::process::Child>,
    spawn_path: Option<std::path::PathBuf>,
}

impl AbbProcess {
    fn new(spawn_path: std::path::PathBuf) -> Self {
        Self {
            sock: None,
            child: None,
            spawn_path: Some(spawn_path),
        }
    }

    #[cfg(test)]
    fn from_socket(sock: std::os::unix::net::UnixStream) -> Self {
        Self {
            sock: Some(sock),
            child: None,
            spawn_path: None,
        }
    }

    fn reset(&mut self) {
        self.sock = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn start(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        use std::os::fd::OwnedFd;
        use std::process::Stdio;
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        let theirs_out = theirs.try_clone()?;
        let child = std::process::Command::new(path)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::from(OwnedFd::from(theirs_out)))
            .stderr(Stdio::null())
            .spawn()?;
        ours.set_read_timeout(Some(ABB_IO_TIMEOUT))?;
        ours.set_write_timeout(Some(ABB_IO_TIMEOUT))?;
        self.sock = Some(ours);
        self.child = Some(child);
        Ok(())
    }

    fn reap_if_exited(&mut self) {
        if let Some(child) = self.child.as_mut()
            && let Ok(Some(_)) = child.try_wait()
        {
            self.child = None;
            self.sock = None;
        }
    }

    /// Outcome of sending one command to `/system/bin/abb`: distinguishes pre-dispatch failures
    /// (safe to fall back to `/system/bin/cmd`) from post-dispatch failures (command already sent
    /// to `abb`, so retrying/falling back could double-execute non-idempotent binder commands).
    pub(crate) fn send_command_checked(
        &mut self,
        command: &str,
    ) -> Result<std::os::fd::OwnedFd, (std::io::Error, bool)> {
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if command.len() > 0xffff {
            return Err((
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "abb command exceeds 65535 bytes",
                ),
                false,
            ));
        }
        let mut msg = format!("{:04x}", command.len()).into_bytes();
        msg.extend_from_slice(command.as_bytes());

        self.reap_if_exited();

        let mut last_err: Option<std::io::Error> = None;
        for attempt in 0..ABB_RETRIES {
            let freshly_started = if self.sock.is_none() {
                let Some(path) = self.spawn_path.clone() else {
                    break;
                };
                if let Err(e) = self.start(&path) {
                    last_err = Some(e);
                    break;
                }
                true
            } else {
                false
            };
            let Some(sock) = self.sock.as_mut() else {
                break;
            };
            if let Err(e) = sock.write_all(&msg) {
                last_err = Some(e);
                self.reset();
                // Only retry when an older persistent `abb` socket was already dead before dispatch.
                if !freshly_started && attempt + 1 < ABB_RETRIES {
                    continue;
                }
                break;
            }
            match crate::jdwp::recv_fd_via_scm_rights(sock.as_raw_fd()) {
                // SAFETY: the kernel installed a fresh descriptor that we now own exclusively.
                Ok(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
                Err(e) => {
                    // Only retry if the old persistent `abb` had died before reading our write
                    // (UnexpectedEof / BrokenPipe / ConnectionReset on a reused socket); never
                    // retry after timeout or on a freshly spawned process (avoids double-exec!).
                    let safe_pre_exec_retry = !freshly_started
                        && attempt + 1 < ABB_RETRIES
                        && matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                        );
                    self.reset();
                    if safe_pre_exec_retry {
                        last_err = Some(e);
                        continue;
                    }
                    return Err((e, true));
                }
            }
        }
        Err((
            last_err.unwrap_or_else(|| std::io::Error::other("abb is unavailable")),
            false,
        ))
    }

    #[cfg(test)]
    pub(crate) fn send_command(&mut self, command: &str) -> std::io::Result<std::os::fd::OwnedFd> {
        self.send_command_checked(command).map_err(|(e, _)| e)
    }
}

impl Drop for AbbProcess {
    fn drop(&mut self) {
        self.reset();
    }
}

/// Async mutex serializing `/system/bin/abb` IPC requests without pinning Tokio's blocking pool.
static ABB_PROCESS: Mutex<Option<AbbProcess>> = Mutex::const_new(None);

/// Async: route `command` through the process-wide shared `abb` helper.
async fn abb_send_command(
    command: String,
) -> Result<std::os::fd::OwnedFd, (std::io::Error, bool)> {
    let mut guard = ABB_PROCESS.lock().await;
    let mut proc = guard
        .take()
        .unwrap_or_else(|| AbbProcess::new(std::path::PathBuf::from(ABB_DAEMON_PATH)));
    let (proc, res) = match tokio::task::spawn_blocking(move || {
        let r = proc.send_command_checked(&command);
        (proc, r)
    })
    .await
    {
        Ok(v) => v,
        Err(e) => {
            return Err((std::io::Error::other(format!("abb task join error: {e}")), false));
        }
    };
    *guard = Some(proc);
    res
}

/// Bridge the service socket returned by `abb` to the ADB stream (bytes pass through unchanged).
async fn pump_abb_service_fd(fd: std::os::fd::OwnedFd, stream: DeviceStream) {
    let std_sock = std::os::unix::net::UnixStream::from(fd);
    if std_sock.set_nonblocking(true).is_err() {
        stream.close().await;
        return;
    }
    match tokio::net::UnixStream::from_std(std_sock) {
        Ok(sock) => crate::service::spawn_device_io_pump(sock, stream).await,
        Err(_) => stream.close().await,
    }
}

/// Return the total number of bytes streamed during the last simulated `package install-write` session.
pub async fn get_last_abb_streamed_bytes() -> usize {
    *LAST_ABB_STREAMED_BYTES.lock().await
}

/// Bytes of unsigned files (no V4 signature) received on stdin by the last simulated
/// `package install-incremental` (Android 17).
pub async fn get_last_unsigned_incremental_bytes() -> usize {
    *LAST_UNSIGNED_INCREMENTAL_BYTES.lock().await
}

/// Reset the ABB streamed bytes counter (for testing).
pub async fn clear_last_abb_streamed_bytes() {
    *LAST_ABB_STREAMED_BYTES.lock().await = 0;
}

/// Handle Android Binder Bridge (`abb:` / `abb_exec:`) service requests.
///
/// Per AOSP specification:
/// - `abb:<arg0>\0<arg1>...` uses the **shell_v2** protocol (5-byte packet framing: stdin/stdout/stderr/exit).
/// - `abb_exec:<arg0>\0<arg1>...` uses a **raw** unframed stream (no shell_v2 framing).
pub async fn handle_abb_service(service_req: &str, is_v2: bool, stream: DeviceStream) {
    let payload = if let Some(rest) = service_req.strip_prefix("abb_exec:") {
        rest
    } else if let Some(rest) = service_req.strip_prefix("abb:") {
        rest
    } else {
        service_req
    };

    // Args are separated by NUL (`\0`) bytes — never join into a shell command string!
    // Only a single trailing NUL terminator is stripped; legitimate empty arguments are preserved.
    let trimmed_payload = payload.strip_suffix('\0').unwrap_or(payload);
    let args: Vec<&str> = if trimmed_payload.is_empty() {
        Vec::new()
    } else {
        trimmed_payload.split('\0').collect()
    };
    debug!(?args, is_v2, "handling abb binder bridge request");

    // 1. Real Android 10+: talk to the persistent `/system/bin/abb` binder-bridge process exactly
    //    like AOSP `daemon/abb_service.cpp` (protocol string in, service socket fd out via
    //    `SCM_RIGHTS`). `abb` itself produces shell_v2 framing for `abb:` and raw bytes for
    //    `abb_exec:`, so the received socket is pumped to the host unchanged.
    if std::path::Path::new(ABB_DAEMON_PATH).exists()
        && (service_req.starts_with("abb:") || service_req.starts_with("abb_exec:"))
    {
        match abb_send_command(service_req.to_string()).await {
            Ok(fd) => {
                pump_abb_service_fd(fd, stream).await;
                return;
            }
            Err((e, true)) => {
                // Do NOT fall back to `/system/bin/cmd` once `abb` may have already started
                // executing a non-idempotent binder command.
                debug!("abb request failed after dispatch ({e}); not retrying via /system/bin/cmd");
                let (_, stream_w) = stream.split();
                let err_msg = format!("abb failed: {e}\n");
                if is_v2 {
                    let mut pkt = Vec::with_capacity(err_msg.len() + 11);
                    pkt.extend_from_slice(&encode_shell_header(
                        ShellPacketId::Stderr,
                        err_msg.len() as u32,
                    ));
                    pkt.extend_from_slice(err_msg.as_bytes());
                    pkt.extend_from_slice(&encode_shell_header(ShellPacketId::Exit, 1));
                    pkt.push(1);
                    let _ = stream_w.send(Bytes::from(pkt)).await;
                } else {
                    let _ = stream_w.send(Bytes::from(err_msg)).await;
                }
                stream_w.close().await;
                return;
            }
            Err((e, false)) => {
                debug!("abb daemon unavailable before dispatch ({e}); falling back to /system/bin/cmd");
            }
        }
    }

    // 2. Fallback (Android 7-9 without `abb`, or `abb` failure): `/system/bin/cmd <service>
    //    <args...>` via execve (ZERO shell parsing) — the same binder `shellCommand` entry point.
    let native_bin = if std::path::Path::new("/system/bin/cmd").exists() {
        Some("/system/bin/cmd")
    } else {
        None
    };

    if let Some(bin) = native_bin {
        run_native_abb_binary(bin, &args, is_v2, stream).await;
        return;
    }

    // Never fabricate synthetic `Success` output outside explicit off-device test mode.
    if !crate::android_os::mock_services() {
        let (_, stream_w) = stream.split();
        let err_msg = b"abb: /system/bin/cmd unavailable\n";
        if is_v2 {
            let mut pkt = Vec::with_capacity(err_msg.len() + 5);
            pkt.extend_from_slice(&encode_shell_header(
                ShellPacketId::Stderr,
                err_msg.len() as u32,
            ));
            pkt.extend_from_slice(err_msg);
            let _ = stream_w.send(Bytes::from(pkt)).await;
            let exit_hdr = encode_shell_header(ShellPacketId::Exit, 1);
            let exit_pkt = [exit_hdr[0], exit_hdr[1], exit_hdr[2], exit_hdr[3], exit_hdr[4], 127];
            let _ = stream_w.send(Bytes::copy_from_slice(&exit_pkt)).await;
        } else {
            let _ = stream_w.send(Bytes::from_static(err_msg)).await;
        }
        stream_w.close().await;
        return;
    }

    // 2. Off-device fallback simulation for package management tests.
    {
    let (mut stream_r, stream_w) = stream.split();
    let exit_code: u8 = 0;

    let out_text = if !args.is_empty() && args[0] == "package" {
        let sub = if args.len() > 1 { args[1] } else { "" };
        match sub {
            "install-create" => "Success: created install session [12345678]\n".to_string(),
            "install-write" => {
                let expected_size = parse_dash_s_size(&args[2..]);
                let mut bytes_count = 0usize;
                let mut decoder = crate::service::ShellV2Input::default();
                'read_loop: while let Some(chunk) = stream_r.recv().await {
                    if is_v2 {
                        let mut input: &[u8] = &chunk;
                        while let Some(ev) = decoder.next(&mut input) {
                            match ev {
                                crate::service::ShellV2In::Stdin(data) => bytes_count += data.len(),
                                crate::service::ShellV2In::CloseStdin => break 'read_loop,
                                crate::service::ShellV2In::WindowSize(_) => {}
                            }
                        }
                    } else {
                        bytes_count += chunk.len();
                        if let Some(exp) = expected_size
                            && bytes_count >= exp
                        {
                            break 'read_loop;
                        }
                    }
                }
                *LAST_ABB_STREAMED_BYTES.lock().await = bytes_count;
                format!("Success: streamed {bytes_count} bytes\n")
            }
            "install-commit" => "Success\n".to_string(),
            "install-abandon" | "install-add-session" => "Success\n".to_string(),
            "install" => {
                let expected_size = parse_dash_s_size(&args[2..]);
                let mut bytes_count = 0usize;
                while let Some(chunk) = stream_r.recv().await {
                    bytes_count += chunk.len();
                    if let Some(exp) = expected_size
                        && bytes_count >= exp
                    {
                        break;
                    }
                }
                *LAST_ABB_STREAMED_BYTES.lock().await = bytes_count;
                "Success\n".to_string()
            }
            "install-incremental" => {
                // In-memory incfs verification harness for non-Android host tests:
                // speaks AOSP INCR binary block protocol over `abb_exec` stream, pulls every
                // 4 KiB data block from the host `IncrementalServer`, decompresses LZ4 blocks,
                // verifies SHA-256 against the `.idsig` v4 root hash, and sends SERVING_COMPLETE!
                handle_incfs_verification_harness(&args[2..], &mut stream_r, &stream_w).await
            }
            "uninstall" => "Success\n".to_string(),
            "list" => "package:com.android.shell\npackage:com.android.systemui\n".to_string(),
            _ => format!("Success: abb package command executed: {:?}\n", &args[1..]),
        }
    } else {
        format!("Success: abb command executed: {:?}\n", args)
    };

    if is_v2 {
        let stdout_bytes = out_text.as_bytes();
        let mut pkt = Vec::with_capacity(stdout_bytes.len() + 5);
        pkt.extend_from_slice(&encode_shell_header(
            ShellPacketId::Stdout,
            stdout_bytes.len() as u32,
        ));
        pkt.extend_from_slice(stdout_bytes);
        let _ = stream_w.send(Bytes::from(pkt)).await;

        let exit_hdr = encode_shell_header(ShellPacketId::Exit, 1);
        let exit_pkt = [
            exit_hdr[0],
            exit_hdr[1],
            exit_hdr[2],
            exit_hdr[3],
            exit_hdr[4],
            exit_code,
        ];
        let _ = stream_w.send(Bytes::copy_from_slice(&exit_pkt)).await;
    } else {
        let _ = stream_w.send(Bytes::from(out_text)).await;
    }

    stream_w.close().await;
    }
}

/// Host input chunks (one per `WRTE`).
trait ChunkSource: Send {
    fn next_chunk(&mut self) -> impl std::future::Future<Output = Option<Bytes>> + Send;
}

impl ChunkSource for crate::stream::DeviceStreamRead {
    fn next_chunk(&mut self) -> impl std::future::Future<Output = Option<Bytes>> + Send {
        self.recv()
    }
}

/// Forward host input to the child's stdin until the host closes the stream (returns `true`),
/// or stdin ends first (`kIdCloseStdin`, or the child closed its end: `false`).
///
/// For `abb:` (shell_v2) the payload is streamed as it arrives like AOSP `ShellProtocol::Read`
/// and the subprocess stdin forwarding: bytes reach the child before the whole packet has been
/// received, and unknown packet ids are skipped. `abb_exec:` input is raw.
async fn forward_stdin<W>(
    src: &mut impl ChunkSource,
    w: Option<W>,
    is_v2: bool,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use crate::service::{ShellV2In, ShellV2Input};
    let Some(mut w) = w else { return false };
    let mut decoder = ShellV2Input::default();
    while let Some(chunk) = src.next_chunk().await {
        if !is_v2 {
            if w.write_all(&chunk).await.is_err() {
                return false;
            }
            continue;
        }
        let mut input: &[u8] = &chunk;
        while let Some(ev) = decoder.next(&mut input) {
            match ev {
                ShellV2In::Stdin(data) => {
                    if w.write_all(data).await.is_err() || w.flush().await.is_err() {
                        // Child closed stdin (EPIPE): do NOT abort the child; the caller
                        // keeps draining until the real peer CLSE.
                        return false;
                    }
                }
                // Returning drops the writer, which closes the pipe fd (on Unix
                // `AsyncWriteExt::shutdown` is a no-op on pipes).
                ShellV2In::CloseStdin => return false,
                ShellV2In::WindowSize(_) => {}
            }
        }
    }
    true
}

async fn run_native_abb_binary(bin: &str, args: &[&str], is_v2: bool, stream: DeviceStream) {
    let (mut stream_r, stream_w) = stream.split();
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    let child_res = cmd.spawn();

    let mut child = match child_res {
        Ok(c) => c,
        Err(e) => {
            let err_msg = format!("failed to exec {bin}: {e}\n");
            if is_v2 {
                let mut payload = Vec::with_capacity(err_msg.len() + 11);
                payload.extend_from_slice(&encode_shell_header(
                    ShellPacketId::Stderr,
                    err_msg.len() as u32,
                ));
                payload.extend_from_slice(err_msg.as_bytes());
                payload.extend_from_slice(&encode_shell_header(ShellPacketId::Exit, 1));
                payload.push(1u8);
                let _ = stream_w.send(Bytes::from(payload)).await;
            } else {
                let _ = stream_w.send(Bytes::from(err_msg)).await;
            }
            stream_w.close().await;
            return;
        }
    };

    let child_pid = child.id();
    let mut stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (peer_closed_tx, mut peer_closed_rx) = tokio::sync::oneshot::channel::<()>();

    let in_task = tokio::spawn(async move {
        let peer_clse = forward_stdin(&mut stream_r, stdin.take(), is_v2).await;
        if !peer_clse {
            while stream_r.recv().await.is_some() {}
        }
        let _ = peer_closed_tx.send(());
    });

    let out_w = stream_w.clone_writer();
    let mut out_task = tokio::spawn(async move {
        if let Some(mut r) = stdout {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let data = if is_v2 {
                            let mut p = Vec::with_capacity(n + 5);
                            p.extend_from_slice(&encode_shell_header(
                                ShellPacketId::Stdout,
                                n as u32,
                            ));
                            p.extend_from_slice(&buf[..n]);
                            Bytes::from(p)
                        } else {
                            Bytes::copy_from_slice(&buf[..n])
                        };
                        if out_w.send(data).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let err_w = stream_w.clone_writer();
    let mut err_task = tokio::spawn(async move {
        if let Some(mut r) = stderr {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let data = if is_v2 {
                            let mut p = Vec::with_capacity(n + 5);
                            p.extend_from_slice(&encode_shell_header(
                                ShellPacketId::Stderr,
                                n as u32,
                            ));
                            p.extend_from_slice(&buf[..n]);
                            Bytes::from(p)
                        } else {
                            Bytes::copy_from_slice(&buf[..n])
                        };
                        if err_w.send(data).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let mut out_done = false;
    let mut err_done = false;
    let mut aborted_by_peer = false;
    while !out_done || !err_done {
        tokio::select! {
            _ = &mut out_task, if !out_done => out_done = true,
            _ = &mut err_task, if !err_done => err_done = true,
            _ = &mut peer_closed_rx => {
                aborted_by_peer = true;
                break;
            }
        }
    }

    if aborted_by_peer {
        crate::pty::terminate_child_tree(&mut child, child_pid).await;
        out_task.abort();
        err_task.abort();
    }

    let status = if aborted_by_peer {
        1u8
    } else {
        tokio::select! {
            w = child.wait() => w.map(|s| crate::service::exit_status_code(&s)).unwrap_or(1) as u8,
            _ = &mut peer_closed_rx => {
                aborted_by_peer = true;
                crate::pty::terminate_child_tree(&mut child, child_pid).await;
                1u8
            }
        }
    };
    if !aborted_by_peer && is_v2 {
        let mut payload = Vec::with_capacity(6);
        payload.extend_from_slice(&encode_shell_header(ShellPacketId::Exit, 1));
        payload.push(status);
        let _ = stream_w.send(Bytes::from(payload)).await;
    }

    stream_w.close().await;
    in_task.abort();
}

/// In-memory `incfs` Incremental Install v4 verification harness (for Linux/test environments
/// where `/system/bin/abb` + kernel `incfs` are unavailable).
///
/// Behaves like the real Package Manager data loader
/// (`PackageManagerShellCommandDataLoader.cpp`): parses `<name>:<size>:<file_id>:<base64_v4_sig>`
/// descriptors, reads unsigned files from stdin, expects the host's `OKAY` handshake, sends
/// `PREFETCH` + `BLOCK_MISSING` for every file, collects blocks until the host's `file_id = -1`
/// "done" marker, answers it with `EXIT` (`SERVING_COMPLETE`), then verifies the reconstructed
/// APK SHA-256 Merkle root against the `.idsig` root hash and returns `Success\n`.
async fn handle_incfs_verification_harness(
    raw_args: &[&str],
    stream_r: &mut crate::stream::DeviceStreamRead,
    stream_w: &crate::stream::DeviceStreamWrite,
) -> String {
    use base64::Engine;

    const INCFS_BLOCK: usize = 4096;
    const INCR_MAGIC: u32 = 0x494E_4352;
    // Data loader request types (`EXIT` is the server's `SERVING_COMPLETE`).
    const REQ_SERVING_COMPLETE: u16 = 0;
    const REQ_BLOCK_MISSING: u16 = 1;
    const REQ_PREFETCH: u16 = 2;
    const COMP_LZ4: u8 = 1;

    // Parse file specs like the Package Manager: `<name>:<size>:<file_id>:<base64_sig>[:<ver>]`
    // for streamed (V4-signed) files, `<name>:<size>:<file_id>` for unsigned ones whose bytes
    // arrive on stdin before streaming starts (Android 17).
    let mut specs: Vec<(i16, usize, Vec<u8>)> = Vec::new();
    let mut unsigned_bytes: usize = 0;
    for arg in raw_args {
        if arg.starts_with('-') {
            continue;
        }
        let parts: Vec<&str> = arg.splitn(5, ':').collect();
        let (Some(Ok(size)), Some(Ok(fid))) = (
            parts.get(1).map(|p| p.parse::<usize>()),
            parts.get(2).map(|p| p.parse::<i16>()),
        ) else {
            continue;
        };
        match parts.get(3) {
            None => unsigned_bytes = unsigned_bytes.saturating_add(size),
            Some(sig) => {
                if let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(sig) {
                    specs.push((fid, size, sig_bytes));
                }
            }
        }
    }
    if specs.is_empty() && unsigned_bytes == 0 {
        return "Failure [BAD_SPEC]\n".to_string();
    }

    // Bound per-file size from the untrusted spec (no unbounded `Vec::with_capacity` OOM).
    const MAX_HARNESS_FILE: usize = 64 * 1024 * 1024;
    if unsigned_bytes > MAX_HARNESS_FILE || specs.iter().any(|(_, sz, _)| *sz > MAX_HARNESS_FILE) {
        return "Failure [FILE_TOO_LARGE]\n".to_string();
    }
    // Unsigned files: consumed from stdin first (PM `onPrepareImage`).
    let mut rx_buf: Vec<u8> = Vec::new();
    while rx_buf.len() < unsigned_bytes {
        match stream_r.recv().await {
            Some(c) => rx_buf.extend_from_slice(&c),
            None => return "Failure [UNEXPECTED_EOF_UNSIGNED]\n".to_string(),
        }
    }
    rx_buf.drain(..unsigned_bytes);
    *LAST_UNSIGNED_INCREMENTAL_BYTES.lock().await = unsigned_bytes;

    if specs.is_empty() {
        // Nothing to stream (no V4-signed files).
        *LAST_ABB_STREAMED_BYTES.lock().await = 0;
        return "Success\n".to_string();
    }

    // Like the real data loader (`initStreaming`): the host must answer with exactly `OKAY`.
    while rx_buf.len() < 4 {
        match stream_r.recv().await {
            Some(c) => rx_buf.extend_from_slice(&c),
            None => return "Failure [INCREMENTAL_HANDSHAKE_EOF]\n".to_string(),
        }
    }
    if &rx_buf[..4] != b"OKAY" {
        return format!(
            "Failure [INCREMENTAL_HANDSHAKE: received '{}', expecting 'OKAY']\n",
            String::from_utf8_lossy(&rx_buf[..4])
        );
    }
    rx_buf.drain(..4);

    let request = |kind: u16, file_id: i16, block_idx: i32| {
        let mut req = [0u8; 12];
        req[0..4].copy_from_slice(&INCR_MAGIC.to_be_bytes());
        req[4..6].copy_from_slice(&kind.to_be_bytes());
        req[6..8].copy_from_slice(&file_id.to_be_bytes());
        req[8..12].copy_from_slice(&block_idx.to_be_bytes());
        Bytes::copy_from_slice(&req)
    };

    // First page miss on every file (`onPendingReadsWithUid`): PREFETCH once per file, then
    // BLOCK_MISSING for the page.
    for (fid, _, _) in &specs {
        if stream_w.send(request(REQ_PREFETCH, *fid, 0)).await.is_err()
            || stream_w.send(request(REQ_BLOCK_MISSING, *fid, 0)).await.is_err()
        {
            return "Failure [STREAM_CLOSED]\n".to_string();
        }
    }

    let num_blocks: Vec<usize> = specs.iter().map(|(_, sz, _)| sz.div_ceil(INCFS_BLOCK)).collect();
    let mut blocks: Vec<Vec<Option<Vec<u8>>>> =
        num_blocks.iter().map(|&n| vec![None; n]).collect();

    // `receiver()`: read length-prefixed chunks until the `file_id == -1` "done" marker.
    'receive: loop {
        while rx_buf.len() < 4 {
            match stream_r.recv().await {
                Some(c) => rx_buf.extend_from_slice(&c),
                None => return "Failure [UNEXPECTED_EOF]\n".to_string(),
            }
        }
        let size = i32::from_be_bytes(rx_buf[0..4].try_into().unwrap());
        if size <= 0 || size > 256 * 1024 {
            return "Failure [BAD_BLOCK_FRAME]\n".to_string();
        }
        let payload_len = size as usize;
        while rx_buf.len() < 4 + payload_len {
            match stream_r.recv().await {
                Some(c) => rx_buf.extend_from_slice(&c),
                None => return "Failure [UNEXPECTED_EOF_BODY]\n".to_string(),
            }
        }
        let frame = rx_buf[4..4 + payload_len].to_vec();
        rx_buf.drain(..4 + payload_len);

        let mut pos = 0usize;
        while pos < frame.len() {
            if pos + 10 > frame.len() {
                return "Failure [TRUNCATED_BLOCK]\n".to_string();
            }
            let frame_file_id = i16::from_be_bytes(frame[pos..pos + 2].try_into().unwrap());
            let block_type = frame[pos + 2] as i8;
            let comp_type = frame[pos + 3] as i8;
            let block_idx = i32::from_be_bytes(frame[pos + 4..pos + 8].try_into().unwrap());
            let block_size = i16::from_be_bytes(frame[pos + 8..pos + 10].try_into().unwrap());
            pos += 10;
            if frame_file_id == -1
                && block_type == 0
                && comp_type == 0
                && block_idx == 0
                && block_size == 0
            {
                // Stop command received: send EXIT to the server and stop receiving.
                let _ = stream_w.send(request(REQ_SERVING_COMPLETE, -1, -1)).await;
                break 'receive;
            }
            if frame_file_id < 0 || block_size <= 0 || block_type < 0 || comp_type < 0 || block_idx < 0
            {
                return "Failure [INVALID_BLOCK_HEADER]\n".to_string();
            }
            let Some(end) = pos.checked_add(block_size as usize).filter(|&e| e <= frame.len()) else {
                return "Failure [TRUNCATED_BLOCK]\n".to_string();
            };
            let block_data = &frame[pos..end];
            pos = end;

            let Some(fi) = specs.iter().position(|(fid, _, _)| *fid == frame_file_id) else {
                // "Unknown data destination for file ID %d. Ignore."
                continue;
            };
            if block_type != 0 {
                // Kernel IncFS (`incfs_process_new_hash_block`) rejects compressed Merkle tree blocks.
                if comp_type != 0 {
                    return "Failure [COMPRESSED_TREE_BLOCK_EINVAL]\n".to_string();
                }
                continue;
            }
            let bi = block_idx as usize;
            if bi >= num_blocks[fi] {
                return "Failure [BLOCK_OUT_OF_RANGE]\n".to_string();
            }
            let raw_block = if comp_type as u8 == COMP_LZ4 {
                match adb_proto::compress::decompress_lz4_raw_block(block_data, INCFS_BLOCK) {
                    Ok(v) => v,
                    Err(e) => return format!("Failure [LZ4_DECODE: {e}]\n"),
                }
            } else {
                block_data.to_vec()
            };
            blocks[fi][bi].get_or_insert(raw_block);
        }
    }
    if blocks.iter().flatten().any(|b| b.is_none()) {
        return "Failure [INCOMPLETE_STREAM]\n".to_string();
    }

    let mut total_verified_bytes = 0usize;
    for (fi, (_, file_size, sig_bytes)) in specs.iter().enumerate() {
        let mut reconstructed = Vec::with_capacity(*file_size);
        for b in blocks[fi].iter().flatten() {
            reconstructed.extend_from_slice(b);
        }
        reconstructed.truncate(*file_size);
        total_verified_bytes += reconstructed.len();

        // Verify SHA-256 Merkle root matches the `.idsig` v4 root_hash!
        if let Some(exp_root) = extract_v4_root_hash(sig_bytes) {
            let actual_root = compute_v4_merkle_root(&reconstructed);
            if actual_root != exp_root {
                return "Failure [INCFS_MERKLE_ROOT_MISMATCH]\n".to_string();
            }
        }
    }

    *LAST_ABB_STREAMED_BYTES.lock().await = total_verified_bytes;

    "Success\n".to_string()
}

fn parse_dash_s_size(args: &[&str]) -> Option<usize> {
    args.windows(2)
        .find(|w| w[0] == "-S")
        .and_then(|w| w[1].parse::<usize>().ok())
}

fn extract_v4_root_hash(sig_bytes: &[u8]) -> Option<Vec<u8>> {
    if sig_bytes.len() < 8 {
        return None;
    }
    let h_len = u32::from_le_bytes(sig_bytes[4..8].try_into().ok()?) as usize;
    let h = sig_bytes.get(8..8 + h_len)?;
    if h.len() < 9 {
        return None;
    }
    let salt_len = u32::from_le_bytes(h[5..9].try_into().ok()?) as usize;
    let root_off = 9 + salt_len;
    let root_len = u32::from_le_bytes(h.get(root_off..root_off + 4)?.try_into().ok()?) as usize;
    Some(h.get(root_off + 4..root_off + 4 + root_len)?.to_vec())
}

fn compute_v4_merkle_root(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    const BLK: usize = 4096;
    let num_blocks = data.len().div_ceil(BLK).max(1);
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(num_blocks);
    for i in 0..num_blocks {
        let start = i * BLK;
        let end = (start + BLK).min(data.len());
        let mut block = [0u8; BLK];
        if start < data.len() {
            block[..end - start].copy_from_slice(&data[start..end]);
        }
        level.push(Sha256::digest(block).into());
    }
    while level.len() > 1 {
        let mut buf = Vec::with_capacity(level.len() * 32);
        for h in &level {
            buf.extend_from_slice(h);
        }
        let padded = buf.len().div_ceil(BLK) * BLK;
        buf.resize(padded, 0);
        let mut next = Vec::with_capacity(padded / BLK);
        for chunk in buf.as_chunks::<BLK>().0 {
            next.push(Sha256::digest(chunk).into());
        }
        level = next;
    }
    level[0].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    /// Emulates `/system/bin/abb`: read one protocol string, reply with a service socket via
    /// `SCM_RIGHTS` whose peer already holds the "command output".
    fn fake_abb_reply(mut server: UnixStream, expect: &[u8], output: &'static [u8]) {
        let mut len_hex = [0u8; 4];
        server.read_exact(&mut len_hex).unwrap();
        let len = usize::from_str_radix(std::str::from_utf8(&len_hex).unwrap(), 16).unwrap();
        let mut cmd = vec![0u8; len];
        server.read_exact(&mut cmd).unwrap();
        assert_eq!(cmd, expect);
        let (mut svc_ours, svc_theirs) = UnixStream::pair().unwrap();
        svc_ours.write_all(output).unwrap();
        drop(svc_ours);
        crate::jdwp::send_fd_via_scm_rights(server.as_raw_fd(), svc_theirs.as_raw_fd()).unwrap();
    }

    #[test]
    fn abb_protocol_roundtrip_receives_service_socket() {
        let (client, server) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            fake_abb_reply(server, b"abb_exec:package\0list\0packages", b"package:com.example\n");
        });
        let mut abb = AbbProcess::from_socket(client);
        let fd = abb.send_command("abb_exec:package\0list\0packages").unwrap();
        peer.join().unwrap();
        let mut out = String::new();
        UnixStream::from(fd).read_to_string(&mut out).unwrap();
        assert_eq!(out, "package:com.example\n");
    }

    #[test]
    fn abb_dead_peer_is_reported_not_hung() {
        let (client, server) = UnixStream::pair().unwrap();
        drop(server);
        let mut abb = AbbProcess::from_socket(client);
        assert!(abb.send_command("abb:package\0list").is_err());
        // After a failure without a spawn path the client stays disconnected.
        assert!(abb.send_command("abb:package\0list").is_err());
    }

    #[test]
    fn abb_rejects_oversized_command() {
        let (client, _server) = UnixStream::pair().unwrap();
        let mut abb = AbbProcess::from_socket(client);
        let huge = format!("abb:{}", "x".repeat(70_000));
        assert_eq!(
            abb.send_command(&huge).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    impl ChunkSource for tokio::sync::mpsc::UnboundedReceiver<Bytes> {
        fn next_chunk(&mut self) -> impl std::future::Future<Output = Option<Bytes>> + Send {
            self.recv()
        }
    }

    /// `abb:` stdin is streamed: payload bytes of a partially received shell_v2 packet reach
    /// the child immediately, packets split across WRTEs (even inside the header) work, unknown
    /// ids are skipped, and `kIdCloseStdin` closes the child's stdin.
    #[tokio::test]
    async fn abb_v2_stdin_is_streamed_incrementally() {
        use adb_proto::{ShellPacketId, encode_shell_header};
        use tokio::io::AsyncReadExt;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let (child_in, mut child_out) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(async move {
            forward_stdin(&mut rx, Some(child_in), true).await
        });
        let read_exact = async |out: &mut tokio::io::DuplexStream, n: usize| {
            let mut buf = vec![0u8; n];
            tokio::time::timeout(std::time::Duration::from_secs(5), out.read_exact(&mut buf))
                .await
                .expect("stdin bytes were not forwarded before the packet completed")
                .unwrap();
            buf
        };

        // A 1 MiB stdin packet: only the header and the first 3 bytes have arrived.
        let mut first = encode_shell_header(ShellPacketId::Stdin, 1 << 20).to_vec();
        first.extend_from_slice(b"abc");
        tx.send(Bytes::from(first)).unwrap();
        assert_eq!(read_exact(&mut child_out, 3).await, b"abc");
        tx.send(Bytes::from(vec![b'x'; (1 << 20) - 3])).unwrap();
        assert_eq!(read_exact(&mut child_out, (1 << 20) - 3).await, vec![b'x'; (1 << 20) - 3]);

        // Header split across WRTEs, then an unknown packet id (skipped), then more stdin.
        let hdr = encode_shell_header(ShellPacketId::Stdin, 4);
        tx.send(Bytes::copy_from_slice(&hdr[..2])).unwrap();
        let mut rest = hdr[2..].to_vec();
        rest.extend_from_slice(b"wxyz");
        rest.extend_from_slice(&[42, 2, 0, 0, 0, b'?', b'?']);
        rest.extend_from_slice(&encode_shell_header(ShellPacketId::Stdin, 2));
        rest.extend_from_slice(b"ok");
        tx.send(Bytes::from(rest)).unwrap();
        assert_eq!(read_exact(&mut child_out, 6).await, b"wxyzok");

        // kIdCloseStdin: stdin is closed (EOF for the child) and the host stream stays open.
        tx.send(Bytes::copy_from_slice(&encode_shell_header(ShellPacketId::CloseStdin, 0))).unwrap();
        assert!(!task.await.unwrap());
        let mut tail = Vec::new();
        child_out.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
    }

    /// `abb_exec:` input is raw; the host closing the stream is reported as a peer close.
    #[tokio::test]
    async fn abb_exec_stdin_is_raw() {
        use tokio::io::AsyncReadExt;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let (child_in, mut child_out) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            forward_stdin(&mut rx, Some(child_in), false).await
        });
        tx.send(Bytes::from_static(b"\x01\x05\x00raw")).unwrap();
        drop(tx);
        assert!(task.await.unwrap());
        let mut got = Vec::new();
        child_out.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"\x01\x05\x00raw");
    }
}

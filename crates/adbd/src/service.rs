use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use adb_proto::{
    Packet, ShellPacketId, ShellServiceSpec, encode_shell_header,
    parse_window_size,
};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::stream::{
    DEVICE_DELAYED_ACK_WINDOW, DaemonConnCtx, DeviceStream, StreamSendWindow,
};

pub type ReverseMap = Arc<Mutex<HashMap<String, (String, tokio::task::JoinHandle<()>)>>>;
/// A device-initiated (reverse) stream that the host accepted with OKAY. The reader loop
/// registers the stream BEFORE handing this over, so host data that immediately follows the
/// OKAY can never hit an unknown stream id.
pub struct OpenedHostStream {
    pub peer_id: u32,
    pub data_rx: mpsc::UnboundedReceiver<Bytes>,
    pub send_window: Arc<StreamSendWindow>,
    pub in_flight: Arc<AtomicU32>,
}

pub type PendingHostOpens = Arc<Mutex<HashMap<u32, oneshot::Sender<Result<OpenedHostStream, ()>>>>>;

pub struct ServiceHandler;

impl ServiceHandler {
    pub async fn handle_root(debuggable: bool, is_root: bool) -> String {
        if is_root {
            "adbd is already running as root\n".to_string()
        } else if !debuggable {
            "adbd cannot run as root in production builds\n".to_string()
        } else {
            match crate::property::set_property("service.adb.root", "1").await {
                Ok(()) => "restarting adbd as root\n".to_string(),
                Err(e) => format!("adbd: failed to set service.adb.root: {e}\n"),
            }
        }
    }

    pub async fn handle_unroot(is_root: bool) -> String {
        if !is_root {
            "adbd not running as root\n".to_string()
        } else {
            match crate::property::set_property("service.adb.root", "0").await {
                Ok(()) => "restarting adbd as non root\n".to_string(),
                Err(e) => format!("adbd: failed to set service.adb.root: {e}\n"),
            }
        }
    }

    /// `reboot:<target>` via `sys.powerctl` (AOSP accepts `bootloader`, `recovery`, `sideload`,
    /// `sideload-auto-reboot`, `fastboot`, `edl`, and empty for normal reboot).
    pub async fn handle_reboot(target: &str) -> String {
        let target = target.trim();
        // `sideload` / `sideload-auto-reboot` are passed through: init's `HandlePowerctlMessage`
        // writes the recovery BCB (`--sideload[_auto_reboot]`) and reboots into recovery.
        let val = match target {
            "" => "reboot,adb".to_string(),
            t if t
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ',')) =>
            {
                format!("reboot,{t}")
            }
            other => return format!("reboot: invalid target '{other}'\n"),
        };
        // Offload blocking `sync(2)` off the Tokio worker thread (AOSP calls it before rebooting).
        let _ = tokio::task::spawn_blocking(|| unsafe { libc::sync() }).await;
        match crate::property::set_property("sys.powerctl", &val).await {
            Ok(()) => String::new(),
            Err(e) => format!("reboot ({val}) failed: {e}\n"),
        }
    }

    pub async fn handle_remount(_flags: &str, is_root: bool) -> String {
        if !is_root {
            return "Not running as root. Try \"adb root\" first.\n".to_string();
        }

        if std::path::Path::new("/system/bin/remount").exists() {
            let mut cmd = tokio::process::Command::new("/system/bin/remount");
            if !_flags.is_empty() {
                for flag in _flags.split_whitespace() {
                    cmd.arg(flag);
                }
            }
            match cmd.output().await {
                Ok(out) => {
                    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !stderr.is_empty() {
                        combined.push_str(&stderr);
                    }
                    return combined;
                }
                Err(e) => return format!("remount failed: {e}\n"),
            }
        }

        if crate::android_os::mock_services() {
            return "remount of /system succeeded\nremount succeeded\n".to_string();
        }
        // Legacy devices (no `/system/bin/remount`): remount the read-only system partitions
        // read-write ourselves (pre-Q adbd `remount_service.cpp`).
        let mounts = tokio::fs::read_to_string("/proc/mounts").await.unwrap_or_default();
        let entries: Vec<(String, String, String, String)> = mounts
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                Some((
                    it.next()?.to_string(),
                    it.next()?.to_string(),
                    it.next()?.to_string(),
                    it.next()?.to_string(),
                ))
            })
            .collect();
        let find = |mp: &str| entries.iter().rev().find(|e| e.1 == mp).cloned();
        let mut targets = Vec::new();
        match find("/system") {
            Some(e) => targets.push(e),
            // system-as-root
            None => targets.extend(find("/")),
        }
        for mp in ["/vendor", "/product", "/system_ext", "/odm", "/oem"] {
            targets.extend(find(mp));
        }
        let mut out = String::new();
        let mut ok = true;
        for (src, mp, fstype, opts) in targets {
            if !opts.split(',').any(|o| o == "ro") {
                continue;
            }
            let res = tokio::task::spawn_blocking({
                let (src, mp, fstype, opts) = (src.clone(), mp.clone(), fstype.clone(), opts.clone());
                move || -> std::io::Result<()> {
                    // Best-effort clear block-device read-only flag (`BLKROSET = _IO(0x12, 93)` = 0x125d)
                    // before remounting rw (matches AOSP pre-Q `remount_service.cpp`).
                    if src.starts_with("/dev/")
                        && let Ok(c_dev) = std::ffi::CString::new(src.as_str())
                    {
                        let fd = unsafe { libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                        if fd >= 0 {
                            let ro: libc::c_int = 0;
                            const BLKROSET: libc::c_ulong = 0x125d;
                            unsafe {
                                let _ = libc::ioctl(fd, BLKROSET as _, &ro);
                                libc::close(fd);
                            }
                        }
                    }
                    // Preserve existing mount flags (except MS_RDONLY) so `nosuid`/`nodev`/`noexec`
                    // /`noatime`/`relatime` are never silently dropped on remount.
                    let mut flags: libc::c_ulong = libc::MS_REMOUNT;
                    for opt in opts.split(',') {
                        match opt {
                            "nosuid" => flags |= libc::MS_NOSUID,
                            "nodev" => flags |= libc::MS_NODEV,
                            "noexec" => flags |= libc::MS_NOEXEC,
                            "noatime" => flags |= libc::MS_NOATIME,
                            "nodiratime" => flags |= libc::MS_NODIRATIME,
                            "relatime" => flags |= libc::MS_RELATIME,
                            "sync" => flags |= libc::MS_SYNCHRONOUS,
                            _ => {}
                        }
                    }
                    let c = |s: &str| std::ffi::CString::new(s).map_err(std::io::Error::other);
                    let (src, tgt, fst) = (c(&src)?, c(&mp)?, c(&fstype)?);
                    let rc = unsafe {
                        libc::mount(src.as_ptr(), tgt.as_ptr(), fst.as_ptr(), flags, std::ptr::null())
                    };
                    if rc != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                }
            })
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)));
            match res {
                Ok(()) => out.push_str(&format!("remount of {mp} succeeded\n")),
                Err(e) => {
                    ok = false;
                    out.push_str(&format!("remount of {mp} failed: {e}\n"));
                }
            }
        }
        out.push_str(if ok { "remount succeeded\n" } else { "remount failed\n" });
        out
    }

    /// Execute `/system/bin/disable-verity` or `/system/bin/enable-verity` on Android.
    pub async fn handle_verity(enable: bool, is_root: bool) -> String {
        if !is_root {
            return "adbd must be running as root to change verity\n".to_string();
        }
        let bin = if enable {
            "/system/bin/enable-verity"
        } else {
            "/system/bin/disable-verity"
        };
        if std::path::Path::new(bin).exists() {
            match tokio::process::Command::new(bin).output().await {
                Ok(out) => {
                    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !stderr.is_empty() {
                        combined.push_str(&stderr);
                    }
                    return combined;
                }
                Err(e) => return format!("failed to execute {bin}: {e}\n"),
            }
        }
        if !crate::android_os::mock_services() {
            return format!("{bin} not found: verity cannot be changed on this device\n");
        }
        if enable {
            "verity enabled\nNow reboot your device for settings to take effect\n".to_string()
        } else {
            "verity disabled\nNow reboot your device for settings to take effect\n".to_string()
        }
    }

    /// Handle `tcpip:<port>` and `usb:` transport switching via `service.adb.tcp.port`
    /// (AOSP `restart_tcp_service` / `restart_usb_service`). `port` is the `sscanf("%d")` value;
    /// the caller refuses the service when it does not parse.
    pub async fn handle_tcpip_switch(port: Option<i64>) -> String {
        match port {
            Some(port) if port <= 0 => format!("invalid port {port}\n"),
            Some(port) => {
                match crate::property::set_property("service.adb.tcp.port", &port.to_string())
                    .await
                {
                    Ok(()) => format!("restarting in TCP mode port: {port}\n"),
                    Err(e) => format!("adbd: failed to switch to TCP mode: {e}\n"),
                }
            }
            None => match crate::property::set_property("service.adb.tcp.port", "0").await {
                Ok(()) => "restarting in USB mode\n".to_string(),
                Err(e) => format!("adbd: failed to switch to USB mode: {e}\n"),
            },
        }
    }

    /// Handle `backup:<args>` and `restore:` wire passthrough to `/system/bin/bu`
    /// (with AOSP-compatible header fallback on non-Android hosts).
    pub async fn handle_backup_or_restore(is_restore: bool, args_str: &str, stream: DeviceStream) {
        let (mut stream_r, stream_w) = stream.split();
        if std::path::Path::new("/system/bin/bu").exists() {
            let mut cmd = tokio::process::Command::new("/system/bin/bu");
            if is_restore {
                cmd.arg("restore");
            } else {
                cmd.arg("backup");
                for arg in args_str.split_whitespace() {
                    cmd.arg(arg);
                }
            }
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true);
            #[cfg(unix)]
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::setsid();
                    Ok(())
                });
            }
            if let Ok(mut child) = cmd.spawn() {
                let mut stdin = child.stdin.take();
                let mut stdout = child.stdout.take();
                let (peer_closed_tx, mut peer_closed_rx) = oneshot::channel::<()>();
                let in_task = tokio::spawn(async move {
                    let mut w = stdin.take();
                    while let Some(c) = stream_r.recv().await {
                        if let Some(ref mut wr) = w
                            && wr.write_all(&c).await.is_err()
                        {
                            // `bu` stopped reading; keep draining until the peer closes.
                            w = None;
                        }
                    }
                    drop(w);
                    let _ = peer_closed_tx.send(());
                });
                let out_w = stream_w.clone_writer();
                let mut out_task = tokio::spawn(async move {
                    if let Some(mut r) = stdout.take() {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if out_w.send(Bytes::copy_from_slice(&buf[..n])).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
                let child_pid = child.id();
                tokio::select! {
                    _ = &mut out_task => {
                        // Restore: `bu` exits after consuming the archive; reap it.
                        let _ = child.wait().await;
                    }
                    _ = &mut peer_closed_rx => {
                        // Host aborted (CLSE): never leave `bu` running in the background.
                        crate::pty::terminate_child_tree(&mut child, child_pid).await;
                        out_task.abort();
                    }
                }
                in_task.abort();
                stream_w.close().await;
                return;
            }
        }

        // Off-device test passthrough (never emit synthetic data on a real device).
        if crate::android_os::mock_services() {
            if is_restore {
                // Host `adb restore` appends a 1024-byte zero tar EOD marker without closing
                // the stream (ADB has no half-close); stop as soon as we see it or EOF.
                let mut trailing_zeros = 0usize;
                'drain: while let Some(chunk) = stream_r.recv().await {
                    for &b in &chunk {
                        if b == 0 {
                            trailing_zeros += 1;
                            if trailing_zeros >= 1024 {
                                break 'drain;
                            }
                        } else {
                            trailing_zeros = 0;
                        }
                    }
                }
            } else {
                // Standard Android Backup v5 uncompressed header
                let header = format!("ANDROID BACKUP\n5\n0\nnone\n# args: {args_str}\n");
                let _ = stream_w.send(Bytes::from(header)).await;
            }
        }
        stream_w.close().await;
    }

    /// Handle `framebuffer:` (AOSP v2 56-byte `fbinfo` header + pixels streamed from `screencap`).
    pub async fn handle_framebuffer(stream: DeviceStream) {
        let (mut stream_r, stream_w) = stream.split();

        // AOSP `framebuffer_service`: exec `screencap`, read `w, h, format, colorSpace`, map the
        // format to an `fbinfo` v2 header (unknown format: close without output), then relay
        // exactly `size` pixel bytes. Pre-Q `screencap` writes no colorSpace word.
        if std::path::Path::new("/system/bin/screencap").exists()
            && let Ok(mut child) = tokio::process::Command::new("/system/bin/screencap")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
        {
            let legacy = crate::android_os::get_android_property_sync("ro.build.version.sdk")
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|sdk| sdk < 29);
            let hdr_len = if legacy { 12 } else { 16 };
            let mut peer_closed = false;
            if let Some(mut out) = child.stdout.take() {
                let mut hdr = [0u8; 16];
                let read_hdr = async {
                    out.read_exact(&mut hdr[..hdr_len]).await.is_ok()
                };
                let got = tokio::select! {
                    ok = read_hdr => ok,
                    _ = wait_peer_close(&mut stream_r) => { peer_closed = true; false }
                };
                let word = |i: usize| u32::from_le_bytes(hdr[i * 4..i * 4 + 4].try_into().unwrap());
                if got
                    && let Some(fb_hdr) =
                        encode_fbinfo(word(0), word(1), word(2), if legacy { 0 } else { word(3) })
                {
                    let size = u32::from_le_bytes(fb_hdr[12..16].try_into().unwrap()) as u64;
                    if stream_w.send(Bytes::copy_from_slice(&fb_hdr)).await.is_ok() {
                        let mut left = size;
                        let mut buf = vec![0u8; 64 * 1024];
                        while left > 0 {
                            let want = (buf.len() as u64).min(left) as usize;
                            tokio::select! {
                                r = out.read_exact(&mut buf[..want]) => {
                                    if r.is_err() { break; }
                                    if stream_w.send(Bytes::copy_from_slice(&buf[..want])).await.is_err() {
                                        peer_closed = true;
                                        break;
                                    }
                                    left -= want as u64;
                                }
                                _ = wait_peer_close(&mut stream_r) => { peer_closed = true; break; }
                            }
                        }
                    }
                }
            }
            if peer_closed {
                let _ = child.start_kill();
            }
            stream_w.close().await;
            let _ = child.wait().await;
            return;
        }

        // Deterministic 16x16 RGBA8888 test framebuffer (off-device test mode only).
        if crate::android_os::mock_services() {
            let width: u32 = 16;
            let height: u32 = 16;
            let size: u32 = width * height * 4;
            let hdr = encode_fb_v2_header(width, height, size);
            let _ = stream_w.send(Bytes::copy_from_slice(&hdr)).await;
            let pixels = vec![0xFFu8; size as usize];
            let _ = stream_w.send(Bytes::from(pixels)).await;
        }
        stream_w.close().await;
    }

    /// Handle `sink:<bytes>` (drain exact byte count for AOSP transport benchmarking).
    pub async fn handle_sink(count: u64, stream: DeviceStream) {
        let (mut stream_r, stream_w) = stream.split();
        let mut received = 0u64;
        while received < count {
            match stream_r.recv().await {
                Some(c) => received = received.saturating_add(c.len() as u64),
                None => break,
            }
        }
        stream_w.close().await;
    }

    /// Handle `source:<bytes>` (emit exact count of zero bytes for AOSP transport benchmarking).
    pub async fn handle_source(count: u64, stream: DeviceStream) {
        let (_, stream_w) = stream.split();
        let zero_chunk = Bytes::from(vec![0u8; 64 * 1024]);
        let mut remaining = count;
        while remaining > 0 {
            let n = (remaining as usize).min(zero_chunk.len());
            if stream_w.send(zero_chunk.slice(..n)).await.is_err() {
                break;
            }
            remaining -= n as u64;
        }
        stream_w.close().await;
    }

    pub async fn handle_shell(cmd: &str, is_v2: bool, stream: DeviceStream) {
        let spec = ShellServiceSpec {
            is_v2,
            use_pty: false,
            is_exec: false,
            term: None,
            command: cmd.to_string(),
        };
        Self::handle_shell_spec(&spec, stream).await;
    }

    pub async fn handle_shell_spec(spec: &ShellServiceSpec, stream: DeviceStream) {
        Self::handle_shell_spec_raw(spec, None, stream).await;
    }

    /// Like [`Self::handle_shell_spec`]; `raw_command` carries the command's original bytes when
    /// the service name was not valid UTF-8 (AOSP hands the bytes to the shell unchanged).
    pub async fn handle_shell_spec_raw(
        spec: &ShellServiceSpec,
        raw_command: Option<Vec<u8>>,
        stream: DeviceStream,
    ) {
        use std::os::unix::ffi::OsStrExt;
        let cmd_os: std::ffi::OsString = match raw_command {
            Some(b) => std::ffi::OsStr::from_bytes(&b).to_os_string(),
            None => spec.command.clone().into(),
        };
        // AOSP: `TERM` is set only when non-empty (`exec:` → `None`, leave it alone).
        let term = spec.term.as_deref().filter(|t| !t.is_empty());
        // AOSP `StartSubprocess`: without the shell protocol every subprocess runs on a PTY
        // (raw for non-interactive commands) so the child gets SIGHUP when the stream closes.
        if !spec.is_v2 || spec.use_pty {
            Self::run_pty_subprocess(&cmd_os, term, !spec.use_pty, spec.is_v2, stream).await;
            return;
        }
        Self::handle_pipe_shell(&cmd_os, spec.is_v2, spec.is_exec, term, stream).await;
    }

    /// AOSP `StartSubprocess(cmd, terminal_type, kRaw|kPty, protocol)` on a PTY (`raw` =
    /// `make_pty_raw`). Spawn failures are reported like AOSP `ReportError`.
    pub async fn run_pty_subprocess(
        cmd: &std::ffi::OsStr,
        term: Option<&str>,
        raw: bool,
        is_v2: bool,
        stream: DeviceStream,
    ) {
        match crate::pty::spawn_pty_shell(cmd, term, raw) {
            Ok((pty, child)) => Self::pump_pty_shell(pty, child, is_v2, stream).await,
            Err(e) => report_subprocess_error(&spawn_error_message(&e), is_v2, stream).await,
        }
    }

    async fn pump_pty_shell(
        pty: crate::pty::PtyMaster,
        mut child: tokio::process::Child,
        is_v2: bool,
        stream: DeviceStream,
    ) {
        let child_pid = child.id();
        let pty = Arc::new(pty);
        let (mut stream_r, stream_w) = stream.split();
        let (peer_closed_tx, mut peer_closed_rx) = oneshot::channel::<()>();

        let pty_in = pty.clone();
        let in_task = tokio::spawn(async move {
            let mut decoder = ShellV2Input::default();
            // Only a real host CLSE (recv() == None) aborts the child; a failed PTY write
            // (child already gone: EIO) just stops input so the exit code is still reported.
            let mut peer_closed = true;
            'input: while let Some(chunk) = stream_r.recv().await {
                if is_v2 {
                    let mut input: &[u8] = &chunk;
                    while let Some(ev) = decoder.next(&mut input) {
                        match ev {
                            ShellV2In::Stdin(data) => {
                                if pty_in.write_all(data).await.is_err() {
                                    peer_closed = false;
                                    break 'input;
                                }
                            }
                            ShellV2In::WindowSize(payload) => {
                                if let Some((rows, cols, xp, yp)) = parse_window_size(&payload) {
                                    let _ = pty_in.set_winsize(rows, cols, xp, yp);
                                }
                            }
                            ShellV2In::CloseStdin => {
                                // AOSP: "PTYs can't close just input, so rather than close the
                                // FD and risk losing subprocess output, leave it open."
                            }
                        }
                    }
                } else if pty_in.write_all(&chunk).await.is_err() {
                    peer_closed = false;
                    break;
                }
            }
            if peer_closed {
                let _ = peer_closed_tx.send(());
            } else {
                // Keep the sender alive until the stream really closes.
                while stream_r.recv().await.is_some() {}
                let _ = peer_closed_tx.send(());
            }
        });

        let pty_out = pty.clone();
        let out_w = stream_w.clone_writer();
        let mut out_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match pty_out.read(&mut buf).await {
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
        });

        let mut aborted_by_peer = false;
        tokio::select! {
            _ = &mut out_task => {}
            _ = &mut peer_closed_rx => {
                aborted_by_peer = true;
            }
        }

        if aborted_by_peer {
            if !crate::pty::drain_pty_input(&pty, &mut child).await {
                crate::pty::terminate_child_tree(&mut child, child_pid).await;
            }
            out_task.abort();
        } else if !is_v2 {
            // AOSP (no protocol): the PTY master *is* the local socket; EIO on it closes the
            // stream right away, and the subprocess thread reaps the child independently.
            stream_w.close().await;
            in_task.abort();
            tokio::spawn(async move {
                if let Ok(st) = child.wait().await {
                    log_shell_exit(child_pid, &st).await;
                }
            });
            return;
        }

        // Race `child.wait()` against `peer_closed_rx` so a backgrounded child that closed the
        // slave PTY but stayed alive can still be terminated when the host sends CLSE.
        let status = if aborted_by_peer {
            1u8
        } else {
            tokio::select! {
                w = child.wait() => match w {
                    Ok(st) => {
                        log_shell_exit(child_pid, &st).await;
                        exit_status_code(&st) as u8
                    }
                    Err(_) => 1,
                },
                _ = &mut peer_closed_rx => {
                    aborted_by_peer = true;
                    if !crate::pty::drain_pty_input(&pty, &mut child).await {
                        crate::pty::terminate_child_tree(&mut child, child_pid).await;
                    }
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

    async fn handle_pipe_shell(
        cmd: &std::ffi::OsStr,
        is_v2: bool,
        is_exec: bool,
        term: Option<&str>,
        stream: DeviceStream,
    ) {
        let (mut stream_r, stream_w) = stream.split();

        let shell_bin = if std::path::Path::new("/system/bin/sh").exists() {
            "/system/bin/sh"
        } else {
            "/bin/sh"
        };
        let mut command = tokio::process::Command::new(shell_bin);
        if !cmd.is_empty() {
            command.arg("-c").arg(cmd);
        }
        crate::pty::apply_default_shell_env(&mut command);
        if let Some(t) = term {
            command.env("TERM", t);
        }
        // AOSP `shell_service.cpp`:
        // - v1 `shell:` merges stderr into stdout (`dup2(1, 2)`).
        // - `exec:` sends stderr to `/dev/null` (so binary `adb exec-out` streams stay uncorrupted!).
        // - v2 `shell,v2:` pipes stderr separately into `ShellPacketId::Stderr` frames.
        let merge_stderr = !is_v2 && !is_exec;
        let stderr_cfg = if is_v2 {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        };
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(stderr_cfg)
            .kill_on_drop(true);
        crate::seclog::log_shell_command(cmd.as_encoded_bytes());
        #[cfg(unix)]
        unsafe {
            command.pre_exec(move || {
                let _ = libc::setsid();
                crate::pty::child_raise_oom_score_adj();
                if merge_stderr && libc::dup2(1, 2) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn();

        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("failed to start subprocess: {}", spawn_error_message(&e));
                report_error_on(&stream_w, &spawn_error_message(&e), is_v2).await;
                stream_w.close().await;
                return;
            }
        };
        let child_pid = child.id();

        let mut stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (peer_closed_tx, mut peer_closed_rx) = oneshot::channel::<()>();

        // 1. Inbound stdin pump (Host WRTE -> Child stdin)
        let in_task = tokio::spawn(async move {
            let mut peer_clse = true;
            let mut w = stdin.take();
            if w.is_some() {
                let mut decoder = ShellV2Input::default();
                'recv_loop: while let Some(chunk) = stream_r.recv().await {
                    if is_v2 {
                        let mut input: &[u8] = &chunk;
                        while let Some(ev) = decoder.next(&mut input) {
                            match ev {
                                ShellV2In::Stdin(data) => {
                                    if let Some(ref mut writer) = w
                                        && (writer.write_all(data).await.is_err()
                                            || writer.flush().await.is_err())
                                    {
                                        w = None;
                                        peer_clse = false;
                                        break 'recv_loop;
                                    }
                                }
                                ShellV2In::CloseStdin => {
                                    // Drop `ChildStdin` to actually close the Unix pipe
                                    // write fd (`shutdown()` is a no-op on pipes).
                                    drop(w.take());
                                    peer_clse = false;
                                    break 'recv_loop;
                                }
                                ShellV2In::WindowSize(_) => {}
                            }
                        }
                    } else if let Some(ref mut writer) = w
                        && writer.write_all(&chunk).await.is_err()
                    {
                        w = None;
                        peer_clse = false;
                        break;
                    }
                }
                drop(w.take());
            }
            if peer_clse {
                // Keep monitoring until `stream_r` hits None if we didn't already.
                let _ = peer_closed_tx.send(());
            } else {
                // Drain remaining stream_r until peer actually sends CLSE so we know if peer aborts.
                while stream_r.recv().await.is_some() {}
                let _ = peer_closed_tx.send(());
            }
        });

        // 2. Outbound stdout pump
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

        // 3. Outbound stderr pump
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

        // Wait for stdout+stderr to finish normally, OR if peer sent CLSE, terminate child cleanly
        // so long-running processes like `sleep 1000` never leak as orphan processes.
        let mut out_done = false;
        let mut err_done = false;
        let mut aborted_by_peer = false;

        while !out_done || !err_done {
            tokio::select! {
                _ = &mut out_task, if !out_done => {
                    out_done = true;
                }
                _ = &mut err_task, if !err_done => {
                    err_done = true;
                }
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

        // Race `child.wait()` against `peer_closed_rx` so children that closed stdout/stderr
        // but kept running don't hang forever if the host closes the stream.
        let status = if aborted_by_peer {
            1u8
        } else {
            tokio::select! {
                w = child.wait() => match w {
                    Ok(st) => {
                        log_shell_exit(child_pid, &st).await;
                        exit_status_code(&st) as u8
                    }
                    Err(_) => 1,
                },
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
        // Only now stop consuming host input: a late `CloseStdin`/stdin WRTE arriving after the
        // child exited must not find the stream without a reader (which would tear it down and
        // drop the Exit frame).
        in_task.abort();
    }

    pub async fn handle_reverse(
        dest: &str,
        next_id: &Arc<AtomicU32>,
        ctx: &Arc<DaemonConnCtx>,
        reverse_map: &ReverseMap,
        pending_opens: &PendingHostOpens,
    ) -> Vec<u8> {
        const MAX_REVERSE_LISTENERS: usize = 64;
        // Serialize reverse bind/replace operations so concurrent `reverse:forward:` calls for
        // the same listener address cannot race across `bind()`.
        static REVERSE_OP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        if let Some(rest) = dest.strip_prefix("reverse:forward:") {
            let _op_guard = REVERSE_OP_LOCK.lock().await;
            let (norebind, pair) = if let Some(p) = rest.strip_prefix("norebind:") {
                (true, p)
            } else {
                (false, rest)
            };
            let Some((remote_raw, local_raw)) = pair.split_once(';') else {
                return smartsocket_fail("bad spec");
            };

            {
                let map = reverse_map.lock().await;
                if remote_raw != "tcp:0" && norebind && map.contains_key(remote_raw) {
                    return smartsocket_fail("cannot rebind existing socket");
                }
                if !map.contains_key(remote_raw) && map.len() >= MAX_REVERSE_LISTENERS {
                    return smartsocket_fail("too many active reverse listeners");
                }
            }

            // Rebinding: abort the old listener AND wait for it to fully drop (releasing the port /
            // unlinking its socket) BEFORE binding again — otherwise EADDRINUSE or, for
            // `localfilesystem:`, the old listener's Drop could unlink the NEW socket file.
            if remote_raw != "tcp:0" {
                let old = reverse_map.lock().await.remove(remote_raw);
                if let Some((_, old_task)) = old {
                    old_task.abort();
                    let _ = old_task.await;
                }
            }

            let (listener, bound_remote, ephemeral_port) =
                match crate::endpoints::ReverseListener::bind(remote_raw).await {
                    Ok(v) => v,
                    Err(e) => {
                        let t = e.to_string();
                        let t = t.split(" (os error").next().unwrap_or(&t).to_string();
                        return smartsocket_fail(&format!("cannot bind listener: {t}"));
                    }
                };
            let local_target = local_raw.to_string();

            let next_id = next_id.clone();
            let ctx = ctx.clone();
            let pending_opens = pending_opens.clone();
            let target_str = local_target.clone();

            let task = tokio::spawn(async move {
                loop {
                    let io_stream = match listener.accept().await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!("reverse accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    // Allocate a non-zero `local_id` avoiding collisions with active streams or
                    // in-flight `pending_opens`.
                    let (local_id, rep_rx) = {
                        let streams_guard = ctx.streams.lock().await;
                        let mut popens = pending_opens.lock().await;
                        let id = loop {
                            let cand = next_id.fetch_add(1, Ordering::Relaxed);
                            if cand != 0
                                && !streams_guard.contains_key(&cand)
                                && !popens.contains_key(&cand)
                            {
                                break cand;
                            }
                        };
                        let (rep_tx, rep_rx) = oneshot::channel();
                        popens.insert(id, rep_tx);
                        (id, rep_rx)
                    };

                    let init_ack = if ctx.delayed_ack {
                        DEVICE_DELAYED_ACK_WINDOW
                    } else {
                        0
                    };
                    ctx.scheduler.push_control(Packet::open(
                        local_id,
                        init_ack,
                        &target_str,
                        ctx.skip_checksum,
                    ));

                    // Each accepted connection waits for the host's OKAY in its own task (no
                    // head-of-line blocking of other reverse clients) with race-free cleanup.
                    let ctx2 = ctx.clone();
                    let popens = pending_opens.clone();
                    tokio::spawn(async move {
                        let mut rep_rx = rep_rx;
                        let reply = tokio::time::timeout(Duration::from_secs(10), &mut rep_rx).await;
                        let opened = match reply {
                            Ok(Ok(Ok(o))) => Some(o),
                            Ok(Ok(Err(()))) | Ok(Err(_)) => None,
                            Err(_) => {
                                // Timed out: check whether the reader loop already popped our
                                // `pending_opens` entry and registered `ctx.streams` just now.
                                let still_pending = popens.lock().await.remove(&local_id).is_some();
                                if still_pending {
                                    ctx2.scheduler.push_control(Packet::clse(local_id, 0));
                                } else if let Ok(Ok(o)) = rep_rx.try_recv() {
                                    // Reader already registered `local_id` with `o.peer_id`: clean up!
                                    if let Some(e) = ctx2.streams.lock().await.remove(&local_id) {
                                        e.send_window.mark_closed();
                                    }
                                    ctx2.scheduler.remove_stream(local_id);
                                    ctx2.scheduler.push_control(Packet::clse(local_id, o.peer_id));
                                } else {
                                    if let Some(e) = ctx2.streams.lock().await.remove(&local_id) {
                                        e.send_window.mark_closed();
                                    }
                                    ctx2.scheduler.remove_stream(local_id);
                                }
                                None
                            }
                        };
                        let Some(OpenedHostStream {
                            peer_id,
                            data_rx,
                            send_window,
                            in_flight,
                        }) = opened
                        else {
                            return;
                        };
                        let stream = DeviceStream::new(
                            ctx2.clone(),
                            local_id,
                            peer_id,
                            data_rx,
                            send_window,
                            in_flight,
                        );
                        spawn_device_io_pump(io_stream, stream).await;
                    });
                }
            });

            let replaced = reverse_map
                .lock()
                .await
                .insert(bound_remote, (local_target, task));
            if let Some((_, old_task)) = replaced {
                old_task.abort();
                let _ = old_task.await;
            }

            let mut out = b"OKAY".to_vec();
            if remote_raw == "tcp:0"
                && let Some(bound_port) = ephemeral_port
            {
                let pstr = bound_port.to_string();
                out.extend_from_slice(format!("{:04x}{pstr}", pstr.len()).as_bytes());
            }
            out
        } else if dest == "reverse:list-forward" {
            // AOSP device side: only the protocol string (the host adds its own OKAY).
            let map = reverse_map.lock().await;
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            // AOSP `format_listeners`: entries on a transport without a serial print "(reverse)".
            let serial = if ctx.transport_serial.is_empty() {
                "(reverse)"
            } else {
                ctx.transport_serial.as_str()
            };
            let mut body: String = entries
                .into_iter()
                .map(|(rem, (loc, _))| format!("{serial} {rem} {loc}\n"))
                .collect();
            truncate_utf8(&mut body, 0xffff);
            format!("{:04x}{body}", body.len()).into_bytes()
        } else if let Some(rem) = dest.strip_prefix("reverse:killforward:") {
            let removed = reverse_map.lock().await.remove(rem);
            match removed {
                Some((_, h)) => {
                    h.abort();
                    let _ = h.await;
                    b"OKAY".to_vec()
                }
                None => smartsocket_fail(&format!("listener '{rem}' not found")),
            }
        } else if dest == "reverse:killforward-all" {
            let drained: Vec<_> = reverse_map.lock().await.drain().collect();
            for (_, (_, h)) in drained {
                h.abort();
                let _ = h.await;
            }
            b"OKAY".to_vec()
        } else {
            smartsocket_fail("unsupported reverse command")
        }
    }
}

/// On a device (`/system/bin/sh` + the service binary present) AOSP runs `remount:`,
/// `backup:`, `restore:` and `*-verity:` as `sh -c <cmd>` on a raw PTY: returns that command.
/// Off-device (or on legacy devices without the binary) the in-process fallbacks are used.
pub fn aosp_subprocess_command(binary: &str, cmd: &str) -> Option<String> {
    (crate::android_os::is_android()
        && std::path::Path::new("/system/bin/sh").exists()
        && std::path::Path::new(binary).exists())
    .then(|| cmd.to_string())
}

/// AOSP `spin_service`: on debuggable builds make the event loop spin forever (testing aid).
impl ServiceHandler {
    pub fn handle_spin(debuggable: bool) -> String {
        if !debuggable {
            return "refusing to spin on non-debuggable build\n".to_string();
        }
        tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        "spinning\n".to_string()
    }
}

/// AOSP `ForkAndExec` error text for a failed exec of the shell.
pub(crate) fn spawn_error_message(e: &std::io::Error) -> String {
    let msg = crate::pty::strerror(e);
    if e.raw_os_error().is_some() {
        format!("exec '/system/bin/sh' failed: {msg}")
    } else {
        msg
    }
}

/// AOSP `ReportError(protocol, message)`: `error: <message>\n`, plus (shell protocol) as a
/// stderr packet followed by exit code 126.
pub(crate) fn encode_subprocess_error(message: &str, is_v2: bool) -> Vec<u8> {
    let buf = format!("error: {message}\n");
    if !is_v2 {
        return buf.into_bytes();
    }
    let mut out = Vec::with_capacity(buf.len() + 11);
    out.extend_from_slice(&encode_shell_header(ShellPacketId::Stderr, buf.len() as u32));
    out.extend_from_slice(buf.as_bytes());
    out.extend_from_slice(&encode_shell_header(ShellPacketId::Exit, 1));
    out.push(126);
    out
}

async fn report_error_on(w: &crate::stream::DeviceStreamWrite, message: &str, is_v2: bool) {
    let _ = w.send(Bytes::from(encode_subprocess_error(message, is_v2))).await;
}

async fn report_subprocess_error(message: &str, is_v2: bool, stream: DeviceStream) {
    tracing::error!("failed to start subprocess: {message}");
    let (_r, w) = stream.split();
    report_error_on(&w, message, is_v2).await;
    w.close().await;
}

fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

/// Encode an AOSP smartsocket `FAIL<4-hex-len><msg>` reply with an exact, clamped length.
fn smartsocket_fail(msg: &str) -> Vec<u8> {
    let mut m = msg.to_string();
    truncate_utf8(&mut m, 0xffff);
    format!("FAIL{:04x}{m}", m.len()).into_bytes()
}

/// Upper bound of one relay read (one `WRTE` payload) in [`spawn_device_io_pump`].
const PUMP_MAX_READ: usize = 1024 * 1024;

/// Best-effort `SO_SNDBUF`/`SO_RCVBUF` enlargement of an in-process service socketpair so a
/// service (e.g. sync RECV) can run ahead while the previous `WRTE` awaits its `OKAY`.
pub fn enlarge_socket_buffers(fd: &impl std::os::fd::AsRawFd, bytes: usize) {
    let v = bytes as libc::c_int;
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        // SAFETY: setsockopt(2) with a valid int option on a socket we own.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&v as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub async fn spawn_device_io_pump<S>(io: S, stream: DeviceStream)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut io_r, mut io_w) = tokio::io::split(io);
    let (mut stream_r, stream_w) = stream.split();

    // Inbound from Host -> IO Writer
    let mut write_task = tokio::spawn(async move {
        while let Some(chunk) = stream_r.recv().await {
            if io_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = io_w.shutdown().await;
    });

    // Outbound from IO Reader -> Host (flow-controlled via DeviceStream!)
    let read_w = stream_w.clone_writer();
    let mut read_task = tokio::spawn(async move {
        // Start with a modest 32 KiB slab (avoiding 1 MiB upfront per idle forwarded socket) and
        // grow dynamically up to `max_payload` whenever back-to-back reads fill the buffer.
        const INITIAL_PUMP_BUF: usize = 32 * 1024;
        let max_cap = read_w.max_payload().clamp(4096, PUMP_MAX_READ);
        let mut buf = vec![0u8; INITIAL_PUMP_BUF.min(max_cap)];
        loop {
            let mut n = match io_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut eof = false;
            while n < buf.len() {
                match futures_lite::future::poll_once(io_r.read(&mut buf[n..])).await {
                    Some(Ok(0)) | Some(Err(_)) => {
                        eof = true;
                        break;
                    }
                    Some(Ok(m)) => n += m,
                    None => break,
                }
            }
            if read_w.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() || eof {
                break;
            }
            if n == buf.len() && buf.len() < max_cap {
                let next_len = (buf.len() * 2).min(max_cap);
                buf.resize(next_len, 0);
            }
        }
    });

    tokio::select! {
        _ = &mut read_task => {
            // Allow in-flight host->device bytes to flush briefly on one-sided half-close before
            // tearing down `write_task`.
            if tokio::time::timeout(Duration::from_millis(200), &mut write_task).await.is_err() {
                write_task.abort();
            }
        }
        _ = &mut write_task => {
            if tokio::time::timeout(Duration::from_millis(500), &mut read_task).await.is_err() {
                read_task.abort();
            }
        }
    }

    stream_w.close().await;
}

/// Wait until the peer closes the stream (ignoring any data it sends).
async fn wait_peer_close(r: &mut crate::stream::DeviceStreamRead) {
    while r.recv().await.is_some() {}
}

/// AOSP `framebuffer_service` `fbinfo` (version 2, 14 little-endian u32) for a `screencap`
/// header; `None` for formats AOSP rejects (`goto done`). `colorSpace` is passed through.
fn encode_fbinfo(w: u32, h: u32, format: u32, color_space: u32) -> Option<[u8; 56]> {
    // (bpp, bytes/pixel, r_off, r_len, g_off, g_len, b_off, b_len, a_off, a_len)
    let (bpp, bypp, r_off, r_len, g_off, g_len, b_off, b_len, a_off, a_len) = match format {
        1 => (32, 4, 0, 8, 8, 8, 16, 8, 24, 8),  // RGBA_8888
        2 => (32, 4, 0, 8, 8, 8, 16, 8, 24, 0),  // RGBX_8888
        3 => (24, 3, 0, 8, 8, 8, 16, 8, 24, 0),  // RGB_888
        4 => (16, 2, 11, 5, 5, 6, 0, 5, 0, 0),   // RGB_565
        5 => (32, 4, 16, 8, 8, 8, 0, 8, 24, 8),  // BGRA_8888
        _ => return None,
    };
    // C `unsigned int` arithmetic (wrapping), exactly like AOSP.
    let size = w.wrapping_mul(h).wrapping_mul(bypp);
    let fields: [u32; 14] = [
        2, bpp, color_space, size, w, h, r_off, r_len, b_off, b_len, g_off, g_len, a_off, a_len,
    ];
    let mut out = [0u8; 56];
    for (i, v) in fields.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }
    Some(out)
}

fn encode_fb_v2_header(width: u32, height: u32, _size: u32) -> [u8; 56] {
    encode_fbinfo(width, height, 1, 0).expect("RGBA_8888 is supported")
}

/// AOSP `Subprocess::WaitForExit` `ADB_LOG(Shell)` lines (`debug.adbd.logging=shell`).
async fn log_shell_exit(pid: Option<u32>, status: &std::process::ExitStatus) {
    use std::os::unix::process::ExitStatusExt;
    if !crate::logging::is_logging_enabled(crate::logging::LogType::Shell).await {
        return;
    }
    let pid = pid.map_or(-1, |p| p as i64);
    if let Some(sig) = status.signal() {
        tracing::info!("subprocess {pid} killed by signal {sig}");
    } else if let Some(code) = status.code() {
        tracing::info!("subprocess {pid} exited with status {code}");
    }
}

/// AOSP-compatible exit status: real exit code, or `128 + signal` for signal-terminated children.
pub(crate) fn exit_status_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(c) = status.code() {
        return c;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

/// One decoded host→device shell_v2 event.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ShellV2In<'a> {
    /// A piece of a `kIdStdin` packet's payload (streamed, possibly partial).
    Stdin(&'a [u8]),
    /// A complete `kIdWindowSizeChange` payload (first [`WINSIZE_MAX`] bytes only).
    WindowSize(Vec<u8>),
    /// `kIdCloseStdin` header received.
    CloseStdin,
}

/// Bytes of a window-size payload kept for parsing ("%dx%d,%dx%d" fits easily).
const WINSIZE_MAX: usize = 64;

/// Incremental host→device shell_v2 decoder mirroring AOSP `ShellProtocol::Read`: the 5-byte
/// header is parsed, then the payload is consumed as it arrives (stdin bytes are forwarded
/// chunk by chunk) instead of buffering whole packets, so a huge declared length can never make
/// adbd allocate it. Like AOSP, any 32-bit length is accepted and packets with ids the daemon
/// does not handle are skipped.
#[derive(Default)]
pub(crate) struct ShellV2Input {
    hdr: [u8; adb_proto::SHELL_HEADER_SIZE],
    hdr_len: usize,
    /// Packet id and payload bytes still to consume (`None` while reading a header).
    cur: Option<(u8, u32)>,
    winsize: Vec<u8>,
}

impl ShellV2Input {
    /// Consume bytes from `input` and return the next event, or `None` once `input` is used up.
    pub(crate) fn next<'a>(&mut self, input: &mut &'a [u8]) -> Option<ShellV2In<'a>> {
        const STDIN: u8 = ShellPacketId::Stdin as u8;
        const CLOSE_STDIN: u8 = ShellPacketId::CloseStdin as u8;
        const WINSIZE: u8 = ShellPacketId::WindowSizeChange as u8;
        loop {
            let Some((id, left)) = self.cur else {
                let need = adb_proto::SHELL_HEADER_SIZE - self.hdr_len;
                let n = need.min(input.len());
                if n == 0 {
                    return None;
                }
                self.hdr[self.hdr_len..self.hdr_len + n].copy_from_slice(&input[..n]);
                self.hdr_len += n;
                *input = &input[n..];
                if self.hdr_len < adb_proto::SHELL_HEADER_SIZE {
                    return None;
                }
                self.hdr_len = 0;
                let id = self.hdr[0];
                let len = u32::from_le_bytes(self.hdr[1..5].try_into().unwrap());
                self.winsize.clear();
                self.cur = (len > 0).then_some((id, len));
                match id {
                    CLOSE_STDIN => return Some(ShellV2In::CloseStdin),
                    WINSIZE if len == 0 => return Some(ShellV2In::WindowSize(Vec::new())),
                    _ => continue,
                }
            };
            let n = (left as usize).min(input.len());
            if n == 0 {
                return None;
            }
            let data = &input[..n];
            *input = &input[n..];
            let left = left - n as u32;
            self.cur = (left > 0).then_some((id, left));
            match id {
                STDIN => return Some(ShellV2In::Stdin(data)),
                WINSIZE => {
                    let room = WINSIZE_MAX.saturating_sub(self.winsize.len());
                    self.winsize.extend_from_slice(&data[..data.len().min(room)]);
                    if left == 0 {
                        return Some(ShellV2In::WindowSize(std::mem::take(&mut self.winsize)));
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// L4: shell_v2 stdin is streamed incrementally; a 4 GiB declared length never allocates
    /// and payload split at arbitrary points is delivered in order.
    #[test]
    fn shell_v2_input_streams_payload_without_buffering() {
        use super::{ShellV2In, ShellV2Input};
        let mut wire = Vec::new();
        wire.extend_from_slice(&adb_proto::encode_shell_header(adb_proto::ShellPacketId::Stdin, 5));
        wire.extend_from_slice(b"hello");
        wire.extend_from_slice(&adb_proto::encode_shell_header(
            adb_proto::ShellPacketId::WindowSizeChange,
            11,
        ));
        wire.extend_from_slice(b"24x80,0x0\0\0");
        wire.push(0x42); // unknown id: skipped like AOSP
        wire.extend_from_slice(&3u32.to_le_bytes());
        wire.extend_from_slice(b"zzz");
        wire.extend_from_slice(&adb_proto::encode_shell_header(adb_proto::ShellPacketId::CloseStdin, 0));
        // Feed one byte at a time.
        let mut dec = ShellV2Input::default();
        let mut stdin = Vec::new();
        let mut events = Vec::new();
        for b in &wire {
            let mut input: &[u8] = std::slice::from_ref(b);
            while let Some(ev) = dec.next(&mut input) {
                match ev {
                    ShellV2In::Stdin(d) => stdin.extend_from_slice(d),
                    other => events.push(format!("{other:?}")),
                }
            }
        }
        assert_eq!(stdin, b"hello");
        assert_eq!(events.len(), 2);
        assert!(events[0].starts_with("WindowSize"));
        assert_eq!(events[1], "CloseStdin");

        // Huge declared length: data is forwarded as it arrives, nothing is accumulated.
        let mut dec = ShellV2Input::default();
        let mut hdr = vec![0u8];
        hdr.extend_from_slice(&u32::MAX.to_le_bytes());
        let mut input: &[u8] = &hdr;
        assert_eq!(dec.next(&mut input), None);
        let chunk = vec![7u8; 1 << 16];
        for _ in 0..16 {
            let mut input: &[u8] = &chunk;
            assert_eq!(dec.next(&mut input), Some(ShellV2In::Stdin(&chunk[..])));
            assert_eq!(dec.next(&mut input), None);
        }
        assert_eq!(dec.winsize.capacity(), 0);
    }

    use super::*;

    fn words(h: &[u8; 56]) -> Vec<u32> {
        h.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    #[test]
    fn fbinfo_matches_aosp_table() {
        // version, bpp, colorSpace, size, w, h, r_off, r_len, b_off, b_len, g_off, g_len, a_off, a_len
        assert_eq!(
            words(&encode_fbinfo(2, 3, 1, 2).unwrap()),
            [2, 32, 2, 24, 2, 3, 0, 8, 16, 8, 8, 8, 24, 8]
        );
        assert_eq!(
            words(&encode_fbinfo(2, 3, 2, 0).unwrap()),
            [2, 32, 0, 24, 2, 3, 0, 8, 16, 8, 8, 8, 24, 0]
        );
        assert_eq!(
            words(&encode_fbinfo(2, 3, 3, 1).unwrap()),
            [2, 24, 1, 18, 2, 3, 0, 8, 16, 8, 8, 8, 24, 0]
        );
        assert_eq!(
            words(&encode_fbinfo(2, 3, 4, 0).unwrap()),
            [2, 16, 0, 12, 2, 3, 11, 5, 0, 5, 5, 6, 0, 0]
        );
        assert_eq!(
            words(&encode_fbinfo(2, 3, 5, 7).unwrap()),
            [2, 32, 7, 24, 2, 3, 16, 8, 0, 8, 8, 8, 24, 8]
        );
        assert!(encode_fbinfo(2, 3, 6, 0).is_none());
        assert!(encode_fbinfo(2, 3, 0, 0).is_none());
    }

    #[test]
    fn subprocess_errors_match_aosp_report_error() {
        assert_eq!(encode_subprocess_error("boom", false), b"error: boom\n");
        let v2 = encode_subprocess_error("boom", true);
        assert_eq!(v2[0], ShellPacketId::Stderr as u8);
        assert_eq!(&v2[1..5], &12u32.to_le_bytes());
        assert_eq!(&v2[5..17], b"error: boom\n");
        assert_eq!(&v2[17..], &[3, 1, 0, 0, 0, 126]);
        let e = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(spawn_error_message(&e), "exec '/system/bin/sh' failed: No such file or directory");
    }

    #[test]
    fn spin_refused_on_user_builds() {
        assert_eq!(
            ServiceHandler::handle_spin(false),
            "refusing to spin on non-debuggable build\n"
        );
    }
}

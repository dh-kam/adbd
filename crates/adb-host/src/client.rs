use std::process::Stdio;
use std::time::Duration;

use adb_proto::{
    TransportTarget, read_protocol_string, read_status, write_protocol_string,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::socket_spec::ServerStream;

use crate::error::{HostError, Result};

/// Format a `host` and `port` as a valid socket address string, bracketing IPv6 literals.
pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// `strerror`-like reason of an I/O error (without Rust's ` (os error N)` suffix).
pub fn io_reason(e: &std::io::Error) -> String {
    let t = e.to_string();
    t.split(" (os error").next().unwrap_or(&t).to_string()
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost") || h == "::1"
}

/// Client talking the ADB smartsocket protocol over TCP (default `127.0.0.1:5037`).
#[derive(Debug, Clone)]
pub struct HostClient {
    host: String,
    port: u16,
    all_interfaces: bool,
    one_device: Option<String>,
    /// AOSP `__adb_server_socket_spec` used in user-facing messages (`tcp:5037`).
    socket_spec: Option<String>,
}

/// Result of the once-per-process AOSP `adb_check_server_version`.
static SERVER_VERSION_CHECK: tokio::sync::OnceCell<std::result::Result<(), String>> =
    tokio::sync::OnceCell::const_new();

/// Per-process cache of the AOSP `adb_get_feature_set` result (keyed by host prefix).
static FEATURE_CACHE: std::sync::Mutex<Option<(String, Vec<String>)>> = std::sync::Mutex::new(None);

impl HostClient {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let raw = host.into();
        let normalized = raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        Self {
            host: normalized,
            port,
            all_interfaces: false,
            one_device: None,
            socket_spec: None,
        }
    }

    /// Set the socket spec shown in AOSP messages (`* daemon not running; starting now at <spec>`).
    pub fn with_socket_spec(mut self, spec: impl Into<String>) -> Self {
        self.socket_spec = Some(spec.into());
        self
    }

    /// The server socket spec (`tcp:5037` / `tcp:host:port`).
    pub fn socket_spec(&self) -> String {
        self.socket_spec
            .clone()
            .unwrap_or_else(|| format!("tcp:{}", format_host_port(&self.host, self.port)))
    }

    /// Attach server-launch flags (`-a`, `--one-device`) propagated when auto-starting `radb server`.
    pub fn with_server_options(
        mut self,
        all_interfaces: bool,
        one_device: Option<String>,
    ) -> Self {
        self.all_interfaces = all_interfaces;
        self.one_device = one_device;
        self
    }

    pub fn addr(&self) -> String {
        format_host_port(&self.host, self.port)
    }

    /// The server socket spec when it is not `tcp:` (`localabstract:adb`, `vsock:2:5037`, ...).
    fn non_tcp_spec(&self) -> Option<&str> {
        self.socket_spec.as_deref().filter(|s| !s.starts_with("tcp:"))
    }

    /// AOSP `socket_spec_connect(__adb_server_socket_spec)`; the error is the reason text.
    pub async fn connect_server(&self) -> std::result::Result<ServerStream, String> {
        if let Some(spec) = self.non_tcp_spec() {
            return crate::socket_spec::connect_non_tcp(spec).await;
        }
        match TcpStream::connect(self.addr()).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                Ok(ServerStream::Tcp(s))
            }
            Err(e) => Err(io_reason(&e)),
        }
    }

    /// Connect to the host server. With `auto_start`, first run AOSP `adb_check_server_version`
    /// once per process: start a server if none is running (`* daemon not running; starting now
    /// at tcp:5037` / `* daemon started successfully`), and kill + restart a server whose
    /// `host:version` does not match this client.
    pub async fn connect(&self, auto_start: bool) -> Result<ServerStream> {
        if auto_start {
            let res = SERVER_VERSION_CHECK
                .get_or_init(|| async { self.check_server_version().await })
                .await;
            if let Err(e) = res {
                return Err(HostError::Other(e.clone()));
            }
        }
        match self.connect_server().await {
            Ok(s) => Ok(s),
            Err(reason) => Err(HostError::Other(format!(
                "cannot connect to daemon at {}: {reason}",
                self.socket_spec()
            ))),
        }
    }

    async fn check_server_version(&self) -> std::result::Result<(), String> {
        let local = match self.non_tcp_spec() {
            Some(spec) => crate::socket_spec::is_local_unix_spec(spec),
            None => is_loopback_host(&self.host),
        };
        let mut s = match self.connect_server().await {
            Ok(s) => s,
            Err(reason) if !local => {
                eprintln!("* cannot start server on remote host");
                return Err(format!("cannot connect to daemon at {}: {reason}", self.socket_spec()));
            }
            Err(_) => {
                eprintln!("* daemon not running; starting now at {}", self.socket_spec());
                return self.start_server_reporting().await;
            }
        };
        let version = async {
            write_protocol_string(&mut s, "host:version").await?;
            match read_status(&mut s).await {
                Ok(()) => {
                    let v = read_protocol_string(&mut s).await?;
                    u32::from_str_radix(v.trim(), 16)
                        .map_err(|_| HostError::Other(format!("cannot parse version string: {v}")))
                }
                Err(adb_proto::ProtoError::RemoteFail(m)) if m == "unknown host service" => Ok(0),
                Err(e) => Err(e.into()),
            }
        }
        .await
        .map_err(|e: HostError| e.to_string())?;
        drop(s);
        if version != adb_proto::ADB_SERVER_VERSION {
            eprintln!(
                "adb server version ({version}) doesn't match this client ({}); killing...",
                adb_proto::ADB_SERVER_VERSION
            );
            let _ = self.kill_server_quiet().await;
            return self.start_server_reporting().await;
        }
        Ok(())
    }

    async fn start_server_reporting(&self) -> std::result::Result<(), String> {
        match self.launch_server().await {
            Ok(()) => {
                eprintln!("* daemon started successfully");
                Ok(())
            }
            Err(e) => {
                tracing::debug!("launch_server failed: {e}");
                eprintln!("* failed to start daemon");
                Err("cannot connect to daemon".to_string())
            }
        }
    }

    /// AOSP `launch_server`: run `<self> fork-server server --reply-fd <fd>` in a new session and
    /// wait for its `OK\n` acknowledgement (sent once the smart socket is listening).
    pub async fn launch_server(&self) -> Result<()> {
        let exe = std::env::current_exe()?;
        let mut cmd = std::process::Command::new(exe);
        if let Some(spec) = self.non_tcp_spec() {
            // AOSP `launch_server`: `adb -L <socket spec> [-a] fork-server server ...`.
            cmd.arg("-L").arg(spec);
            if self.all_interfaces {
                cmd.arg("-a");
            }
        } else {
            if self.all_interfaces {
                cmd.arg("-a");
            } else {
                cmd.arg("-H").arg(&self.host);
            }
            cmd.arg("-P").arg(self.port.to_string());
        }
        if let Some(ref dev) = self.one_device {
            cmd.arg("--one-device").arg(dev);
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            use std::os::unix::process::CommandExt;
            let mut fds = [0 as libc::c_int; 2];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let wr_fd = wr.as_raw_fd();
            cmd.arg("fork-server").arg("server").arg("--reply-fd").arg(wr_fd.to_string());
            unsafe {
                cmd.pre_exec(move || {
                    let _ = libc::setsid();
                    // Let the reply fd survive exec.
                    let flags = libc::fcntl(wr_fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(wr_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                    Ok(())
                });
            }
            let mut child = cmd.spawn()?;
            drop(wr);
            let reply = tokio::task::spawn_blocking(move || {
                use std::io::Read;
                let mut f = std::fs::File::from(rd);
                let mut buf = Vec::new();
                let mut b = [0u8; 16];
                while buf.len() < 3 {
                    match f.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                buf
            });
            let reply = tokio::time::timeout(Duration::from_secs(30), reply)
                .await
                .map_err(|_| HostError::Other("timed out waiting for server".into()))?
                .map_err(|e| HostError::Other(e.to_string()))?;
            // Reap the fork-server child if it died; a live one is reparented on our exit.
            let _ = child.try_wait();
            if reply.starts_with(b"OK\n") {
                Ok(())
            } else {
                Err(HostError::Other(format!(
                    "server failed to start (reply {:?})",
                    String::from_utf8_lossy(&reply)
                )))
            }
        }
        #[cfg(not(unix))]
        {
            cmd.arg("nodaemon").arg("server");
            cmd.spawn()?;
            for _ in 0..100 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if self.connect_server().await.is_ok() {
                    return Ok(());
                }
            }
            Err(HostError::Other("server did not start".into()))
        }
    }

    /// AOSP `adb_get_feature_set`: the device's feature list (`<prefix>features`, device order)
    /// restricted to those this host also supports (`CanUseFeature`, via `host:host-features`).
    /// Cached per process.
    pub async fn device_features(&self, target: &TransportTarget) -> Result<Vec<String>> {
        let key = host_prefix(target);
        if let Some((k, v)) = FEATURE_CACHE.lock().unwrap().as_ref()
            && *k == key
        {
            return Ok(v.clone());
        }
        let device = self.host_query(&format!("{key}features")).await?;
        let host: std::collections::HashSet<String> = match self.host_query("host:host-features").await {
            Ok(h) => h.split(',').filter(|f| !f.is_empty()).map(str::to_string).collect(),
            // Very old servers lack host-features: trust their (already intersected) answer.
            Err(_) => device.split(',').filter(|f| !f.is_empty()).map(str::to_string).collect(),
        };
        let feats: Vec<String> = device
            .split(',')
            .filter(|f| !f.is_empty() && host.contains(*f))
            .map(str::to_string)
            .collect();
        *FEATURE_CACHE.lock().unwrap() = Some((key, feats.clone()));
        Ok(feats)
    }

    /// `CanUseFeature(adb_get_feature_set(), feature)`.
    pub async fn can_use_feature(&self, target: &TransportTarget, feature: &str) -> Result<bool> {
        Ok(self.device_features(target).await?.iter().any(|f| f == feature))
    }

    /// Execute a host query that returns `OKAY<4-hex-len><payload>`.
    pub async fn host_query(&self, request: &str) -> Result<String> {
        let mut s = self.connect(true).await?;
        write_protocol_string(&mut s, request).await?;
        read_status(&mut s).await?;
        // Some replies report failure after the initial OKAY (`host:pair:` = OKAY + FAIL<msg>);
        // `FAIL` can never be a valid hex length, so it is unambiguous here.
        let mut len = [0u8; 4];
        s.read_exact(&mut len).await?;
        if &len == b"FAIL" {
            let msg = read_protocol_string(&mut s).await?;
            return Err(HostError::Proto(adb_proto::ProtoError::RemoteFail(msg)));
        }
        let n = std::str::from_utf8(&len)
            .ok()
            .and_then(|h| usize::from_str_radix(h, 16).ok())
            .ok_or_else(|| HostError::Other("protocol fault (couldn't read status length)".into()))?;
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Open a streaming host service (e.g. `host:track-mdns-services`): returns the socket after
    /// the server's `OKAY`.
    pub async fn open_host_service(&self, request: &str) -> Result<ServerStream> {
        let mut s = self.connect(true).await?;
        write_protocol_string(&mut s, request).await?;
        read_status(&mut s).await?;
        Ok(s)
    }

    /// AOSP `adb_kill_server`: without a running server print `cannot connect to daemon at
    /// <spec>: <reason>` and succeed; a `FAIL` reply prints `error: <msg>` and fails.
    pub async fn kill_server(&self) -> Result<()> {
        let mut s = match self.connect_server().await {
            Ok(s) => s,
            Err(reason) => {
                eprintln!("cannot connect to daemon at {}: {reason}", self.socket_spec());
                return Ok(());
            }
        };
        if let Err(e) = write_protocol_string(&mut s, "host:kill").await {
            return Err(HostError::Other(format!("write failure during connection: {e}")));
        }
        let mut status = [0u8; 4];
        if s.read_exact(&mut status).await.is_err() {
            return Err(HostError::Other("failed to read response from server".into()));
        }
        if &status == b"FAIL" {
            let msg = read_protocol_string(&mut s).await.map_err(HostError::from)?;
            return Err(HostError::Other(msg));
        }
        self.wait_server_gone(s).await;
        Ok(())
    }

    async fn kill_server_quiet(&self) -> Result<()> {
        let Ok(mut s) = self.connect_server().await else {
            return Ok(());
        };
        write_protocol_string(&mut s, "host:kill").await?;
        let _ = read_status(&mut s).await;
        self.wait_server_gone(s).await;
        Ok(())
    }

    /// Wait for the server to actually close its socket (AOSP `ReadOrderlyShutdown`) so
    /// `kill-server && start-server` never races a dying server still bound to the port.
    async fn wait_server_gone(&self, mut s: ServerStream) {
        let mut drain = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(n) = s.read(&mut drain).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await;
        for _ in 0..50 {
            if self.connect_server().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Execute a forward/killforward command (expects double `OKAY` + optional ephemeral port).
    pub async fn forward_command(&self, request: &str, expect_port: bool) -> Result<Option<String>> {
        self.forward_command_inner(request, expect_port, true).await
    }

    /// Execute a forward/killforward command without auto-starting a background server.
    pub async fn forward_command_no_autostart(
        &self,
        request: &str,
        expect_port: bool,
    ) -> Result<Option<String>> {
        self.forward_command_inner(request, expect_port, false).await
    }

    async fn forward_command_inner(
        &self,
        request: &str,
        expect_port: bool,
        auto_start: bool,
    ) -> Result<Option<String>> {
        let mut s = self.connect(auto_start).await?;
        write_protocol_string(&mut s, request).await?;
        read_status(&mut s).await?;
        read_status(&mut s).await?;
        if expect_port {
            Ok(Some(read_protocol_string(&mut s).await?))
        } else {
            Ok(None)
        }
    }

    /// AOSP `adb forward --remove-all`: switch to the selected transport first (`host:tport:*`,
    /// so several devices without `-s/-d/-e/-t` fail with "more than one device/emulator"), then
    /// send `host:killforward-all` on that connection.
    pub async fn forward_remove_all(&self, target: &TransportTarget) -> Result<()> {
        let mut s = self.connect(true).await?;
        let (sel, read_id) = match target {
            TransportTarget::Any => ("host:tport:any".to_string(), true),
            TransportTarget::Usb => ("host:tport:usb".to_string(), true),
            TransportTarget::Local => ("host:tport:local".to_string(), true),
            TransportTarget::Serial(ser) => (format!("host:tport:serial:{ser}"), true),
            TransportTarget::TransportId(id) => (format!("host:transport-id:{id}"), false),
        };
        write_protocol_string(&mut s, &sel).await?;
        read_status(&mut s).await?;
        if read_id {
            let mut id = [0u8; 8];
            s.read_exact(&mut id).await?;
        }
        // AOSP sends `host:killforward-all` on the switched socket; naming the transport
        // explicitly gives the same result on servers that scope host requests by prefix.
        write_protocol_string(&mut s, &format!("{}killforward-all", host_prefix(target))).await?;
        read_status(&mut s).await?;
        read_status(&mut s).await?;
        Ok(())
    }

    /// Select a transport on a 5037 socket and send a device service command.
    pub async fn open_device_service(
        &self,
        target: &TransportTarget,
        service: &str,
    ) -> Result<ServerStream> {
        let mut s = self.connect(true).await?;
        let tport_cmd = match target {
            TransportTarget::Any => "host:transport-any".to_string(),
            TransportTarget::Usb => "host:transport-usb".to_string(),
            TransportTarget::Local => "host:transport-local".to_string(),
            TransportTarget::Serial(ser) => format!("host:transport:{ser}"),
            TransportTarget::TransportId(id) => format!("host:transport-id:{id}"),
        };
        write_protocol_string(&mut s, &tport_cmd).await?;
        read_status(&mut s).await?;
        write_protocol_string(&mut s, service).await?;
        read_status(&mut s).await?;
        Ok(s)
    }

    /// `reverse:list-forward` (AOSP `adb_query`): the device answers with only a protocol
    /// string (the server already sent the OKAY for opening the service).
    pub async fn reverse_list(&self, target: &TransportTarget) -> Result<String> {
        let mut s = self.open_device_service(target, "reverse:list-forward").await?;
        Ok(read_protocol_string(&mut s).await?)
    }

    /// Execute a `reverse:*` command on a target device.
    pub async fn reverse_command(
        &self,
        target: &TransportTarget,
        service: &str,
        expect_payload: bool,
    ) -> Result<Option<String>> {
        let mut s = self.open_device_service(target, service).await?;
        read_status(&mut s).await?;
        if expect_payload {
            Ok(Some(read_protocol_string(&mut s).await?))
        } else {
            Ok(None)
        }
    }

    /// Run a non-interactive `shell:<cmd>` and stream output to stdout.
    pub async fn run_shell(&self, target: &TransportTarget, cmd: &str) -> Result<()> {
        let mut s = self
            .open_device_service(target, &format!("shell:{cmd}"))
            .await?;
        let mut stdout = tokio::io::stdout();
        let mut buf = [0u8; 16384];
        loop {
            let n = s.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stdout.write_all(&buf[..n]).await?;
            stdout.flush().await?;
        }
        Ok(())
    }

    /// Run a remote command using the AOSP shell_v2 protocol (`shell,v2,raw:<cmd>`).
    /// Demultiplexes stdout and stderr, and returns the exit status code.
    pub async fn run_shell_v2(&self, target: &TransportTarget, cmd: &str) -> Result<i32> {
        let mut s = self
            .open_device_service(target, &format!("shell,v2,raw:{cmd}"))
            .await?;
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let mut exit_code = 255i32;

        let mut hdr_buf = [0u8; adb_proto::SHELL_HEADER_SIZE];
        loop {
            match s.read_exact(&mut hdr_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }

            let (packet_id, len) = adb_proto::decode_shell_header(&hdr_buf)?;
            if (len as usize) > adb_proto::MAX_PAYLOAD_LIMIT {
                return Err(HostError::Other(format!(
                    "shell_v2 packet length {len} exceeds maximum limit {}",
                    adb_proto::MAX_PAYLOAD_LIMIT
                )));
            }
            let mut payload = vec![0u8; len as usize];
            if len > 0 {
                s.read_exact(&mut payload).await?;
            }

            match packet_id {
                adb_proto::ShellPacketId::Stdout => {
                    stdout.write_all(&payload).await?;
                    stdout.flush().await?;
                }
                adb_proto::ShellPacketId::Stderr => {
                    stderr.write_all(&payload).await?;
                    stderr.flush().await?;
                }
                adb_proto::ShellPacketId::Exit if !payload.is_empty() => {
                    exit_code = payload[0] as i32;
                }
                _ => {}
            }
        }

        Ok(exit_code)
    }

    /// Subscribe to real-time device connection and state changes (`host:track-devices`).
    /// Returns a TCP stream that yields length-prefixed device snapshots.
    pub async fn track_devices(&self, long: bool) -> Result<ServerStream> {
        let mut s = self.connect(true).await?;
        let cmd = if long {
            "host:track-devices-l"
        } else {
            "host:track-devices"
        };
        write_protocol_string(&mut s, cmd).await?;
        read_status(&mut s).await?;
        Ok(s)
    }

    /// Reboot the remote device into normal, bootloader, recovery, or sideload mode.
    pub async fn reboot(&self, target: &TransportTarget, reboot_target: &str) -> Result<()> {
        let dest = if reboot_target.is_empty() {
            "reboot:".to_string()
        } else {
            format!("reboot:{reboot_target}")
        };
        let mut s = self.open_device_service(target, &dest).await?;
        let mut buf = [0u8; 128];
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Like [`Self::open_device_service`] but via `host:tport:*`, returning the transport id.
    pub async fn open_device_service_tport(
        &self,
        target: &TransportTarget,
        service: &str,
    ) -> Result<(ServerStream, u64)> {
        let mut s = self.connect(true).await?;
        let tport_cmd = match target {
            TransportTarget::Any => "host:tport:any".to_string(),
            TransportTarget::Usb => "host:tport:usb".to_string(),
            TransportTarget::Local => "host:tport:local".to_string(),
            TransportTarget::Serial(ser) => format!("host:tport:serial:{ser}"),
            TransportTarget::TransportId(id) => format!("host:tport:id:{id}"),
        };
        write_protocol_string(&mut s, &tport_cmd).await?;
        read_status(&mut s).await?;
        let mut id = [0u8; 8];
        s.read_exact(&mut id).await?;
        write_protocol_string(&mut s, service).await?;
        read_status(&mut s).await?;
        Ok((s, u64::from_le_bytes(id)))
    }

    /// AOSP `adb transport-id`: the transport id the server picks for `target`
    /// (`host:tport:*` switch; `-t ID` is validated with `host:transport-id:ID`).
    pub async fn transport_id(&self, target: &TransportTarget) -> Result<u64> {
        let mut s = self.connect(true).await?;
        if let TransportTarget::TransportId(id) = target {
            write_protocol_string(&mut s, &format!("host:transport-id:{id}")).await?;
            read_status(&mut s).await?;
            return Ok(*id);
        }
        let sel = match target {
            TransportTarget::Usb => "host:tport:usb".to_string(),
            TransportTarget::Local => "host:tport:local".to_string(),
            TransportTarget::Serial(ser) => format!("host:tport:serial:{ser}"),
            _ => "host:tport:any".to_string(),
        };
        write_protocol_string(&mut s, &sel).await?;
        read_status(&mut s).await?;
        let mut id = [0u8; 8];
        s.read_exact(&mut id).await?;
        Ok(u64::from_le_bytes(id))
    }

    /// AOSP `adb bugreport --stream`: `bugreportz -s` to stdout (needs bugreportz >= 1.2);
    /// returns the exit status.
    pub async fn bugreport_stream(&self, target: &TransportTarget) -> Result<i32> {
        let v2 = self.can_use_feature(target, adb_proto::FEATURE_SHELL_V2).await?;
        let mut out = Vec::new();
        let (status, version) = if v2 {
            let (st, err) = self.shell_v2_run(target, "bugreportz -v", |b| out.extend_from_slice(b)).await?;
            (st, String::from_utf8_lossy(&err).trim().to_string())
        } else {
            (1, String::new())
        };
        if status != 0 || version.is_empty() {
            eprintln!(
                "Failed to get bugreportz version: 'bugreportz -v' returned '{}' (code {status}).\n\
                 If the device does not run Android 7.0 or above, try this instead:\n\
                 \tadb bugreport > bugreport.txt",
                String::from_utf8_lossy(&out).trim()
            );
            return Ok(if status != 0 { status } else { 255 });
        }
        let mut it = version.split('.').map(|p| p.trim().parse::<i32>().unwrap_or(0));
        let (major, minor) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
        if major == 1 && minor < 2 {
            eprintln!("Failed to stream bugreport: bugreportz does not support stream.");
            let msg = self.bugreport(target, None).await?;
            println!("{msg}");
            return Ok(0);
        }
        crate::shell::send_shell_command(self, target, "bugreportz -s", false).await
    }

    /// AOSP `adb_root`: run `root:`/`unroot:`, print nothing here, and when adbd answers
    /// "restarting ..." wait for that transport to go away (`wait-for-disconnect`), so that
    /// `adb root && adb shell ...` never races against the old adbd.
    /// AOSP `adb_root` (Android 17): remember the current state (`device`, `recovery`, ...),
    /// and when adbd restarts wait for the transport to go away and then for the device to come
    /// back in that same state (12 s), unless a transport id was requested.
    async fn root_like(&self, target: &TransportTarget, service: &str) -> Result<String> {
        let state = self
            .host_query(&format!("{}get-state", host_prefix(target)))
            .await
            .map_err(|e| HostError::Other(format!("get-state error: {e}")))?
            .trim()
            .to_string();
        let (mut s, tid) = self.open_device_service_tport(target, service).await?;
        let mut out = String::new();
        match s.read_to_string(&mut out).await {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionAborted
                ) => {}
            Err(e) => return Err(e.into()),
        }
        if out.is_empty() || out.contains("restarting") {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                self.wait_for(&TransportTarget::TransportId(tid), "any", "disconnect"),
            )
            .await;
            if !matches!(target, TransportTarget::TransportId(_)) {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(12),
                    self.wait_for(target, "any", &state),
                )
                .await;
            }
        }
        Ok(out)
    }

    /// Restart `adbd` as root.
    pub async fn root(&self, target: &TransportTarget) -> Result<String> {
        self.root_like(target, "root:").await
    }

    /// Restart `adbd` as non-root.
    pub async fn unroot(&self, target: &TransportTarget) -> Result<String> {
        self.root_like(target, "unroot:").await
    }

    /// Open real-time JDWP debuggable PID tracker (`track-jdwp`).
    pub async fn track_jdwp(&self, target: &TransportTarget) -> Result<ServerStream> {
        self.open_device_service(target, "track-jdwp").await
    }

    /// Open raw newline-delimited JDWP debuggable PID stream (`jdwp`).
    pub async fn jdwp(&self, target: &TransportTarget) -> Result<ServerStream> {
        self.open_device_service(target, "jdwp").await
    }

    /// Connect to a specific JDWP process for Java debugging (`jdwp:<pid>`).
    pub async fn open_jdwp(&self, target: &TransportTarget, pid: u32) -> Result<ServerStream> {
        self.open_device_service(target, &format!("jdwp:{pid}")).await
    }

    /// Build the AOSP `adb logcat` remote shell command (`export ANDROID_LOG_TAGS=...; exec logcat ...`).
    pub fn logcat_shell_command(args: &str) -> String {
        let tags = std::env::var("ANDROID_LOG_TAGS").unwrap_or_default();
        let mut cmd = format!(
            "export ANDROID_LOG_TAGS={}; exec logcat",
            escape_shell_arg(&tags)
        );
        if !args.is_empty() {
            cmd.push(' ');
            cmd.push_str(args);
        }
        cmd
    }

    /// Stream device system logs exactly like AOSP `adb logcat`:
    /// `shell:export ANDROID_LOG_TAGS="<$ANDROID_LOG_TAGS>"; exec logcat <escaped args>`.
    pub async fn logcat(&self, target: &TransportTarget, args: &str) -> Result<ServerStream> {
        let cmd = Self::logcat_shell_command(args);
        self.open_device_service(target, &format!("shell:{cmd}"))
            .await
    }

    /// Remount partitions read-write (`remount:<flags>`).
    pub async fn remount(&self, target: &TransportTarget, flags: &str) -> Result<String> {
        let dest = if flags.is_empty() {
            "remount:".to_string()
        } else {
            format!("remount:{flags}")
        };
        let mut s = self.open_device_service(target, &dest).await?;
        let mut out = String::new();
        s.read_to_string(&mut out).await?;
        Ok(out)
    }

    /// Perform recovery sideload of an OTA package using `sideload-host`.
    pub async fn sideload(&self, target: &TransportTarget, data: &[u8], block_size: usize) -> Result<()> {
        let block_size = if block_size == 0 { 65536 } else { block_size };
        let file_size = data.len();
        let service = format!("sideload-host:{file_size}:{block_size}");
        let mut s = self.open_device_service(target, &service).await?;

        let mut req_buf = [0u8; 8];
        loop {
            // Read 8 bytes from daemon: either 8-digit block number or "DONEDONE"
            match s.read_exact(&mut req_buf).await {
                Ok(_) => {
                    if &req_buf == b"DONEDONE" {
                        break;
                    }
                    let req_str = std::str::from_utf8(&req_buf)
                        .map_err(|e| HostError::Other(format!("invalid sideload block request: {e}")))?;
                    let block_idx: usize = req_str.parse()
                        .map_err(|e| HostError::Other(format!("invalid block index '{req_str}': {e}")))?;
                    let start = block_idx
                        .checked_mul(block_size)
                        .ok_or_else(|| HostError::Other("sideload block offset overflow".into()))?;
                    let end = start.saturating_add(block_size).min(file_size);
                    if start >= file_size {
                        return Err(HostError::Other(format!(
                            "block index {block_idx} out of range (file_size={file_size})"
                        )));
                    }
                    s.write_all(&data[start..end]).await?;
                    s.flush().await?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(HostError::Other(
                        "sideload connection closed before DONEDONE (transfer incomplete)".into(),
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Pair with a wireless Android 11+ ADB device using TLS 1.3 + SPAKE2 + AES-128-GCM.
    pub async fn pair(&self, target_addr: &str, pin: &str) -> Result<String> {
        self.pair_with_key(target_addr, pin, None, &adb_proto::auth::default_user_host())
            .await
    }

    /// Pair directly with an explicit RSA keypair (useful for tests & custom keys).
    pub async fn pair_with_key(
        &self,
        target_addr: &str,
        pin: &str,
        keypair: Option<std::sync::Arc<adb_proto::AdbKeyPair>>,
        user_host: &str,
    ) -> Result<String> {
        let peer_info =
            crate::pairing::pair_device(target_addr, pin, keypair, user_host).await?;
        Ok(format!(
            "Successfully paired to {target_addr} [guid={}]",
            peer_info.data
        ))
    }

    /// Perform O(1)-RAM file-backed recovery sideload (`sideload-host:<size>:<block_size>`).
    pub async fn sideload_file(
        &self,
        target: &TransportTarget,
        path: &std::path::Path,
        block_size: usize,
    ) -> Result<()> {
        self.serve_block_transfer(target, "sideload-host", path, block_size)
            .await
    }

    /// Perform AOSP Rescue Mode package install (`rescue-install:<size>:<block_size>`).
    pub async fn rescue_install(
        &self,
        target: &TransportTarget,
        path: &std::path::Path,
        block_size: usize,
    ) -> Result<()> {
        self.serve_block_transfer(target, "rescue-install", path, block_size)
            .await
    }

    async fn serve_block_transfer(
        &self,
        target: &TransportTarget,
        service_prefix: &str,
        path: &std::path::Path,
        block_size: usize,
    ) -> Result<()> {
        use tokio::io::AsyncSeekExt;
        let block_size = if block_size == 0 { 65536 } else { block_size };
        let meta = tokio::fs::metadata(path).await?;
        let file_size = meta.len();
        let service = format!("{service_prefix}:{file_size}:{block_size}");
        let mut s = self.open_device_service(target, &service).await?;
        let mut file = tokio::fs::File::open(path).await?;
        let mut block_buf = vec![0u8; block_size];
        let mut req_buf = [0u8; 8];

        loop {
            match s.read_exact(&mut req_buf).await {
                Ok(_) => {
                    if &req_buf == b"DONEDONE" {
                        break;
                    }
                    if &req_buf == b"FAILFAIL" {
                        return Err(HostError::Other(format!(
                            "{service_prefix} failed on device (FAILFAIL)"
                        )));
                    }
                    let req_str = std::str::from_utf8(&req_buf)
                        .map_err(|e| HostError::Other(format!("invalid block request: {e}")))?;
                    let block_idx: u64 = req_str
                        .parse()
                        .map_err(|e| HostError::Other(format!("invalid block index '{req_str}': {e}")))?;
                    let start = block_idx
                        .checked_mul(block_size as u64)
                        .ok_or_else(|| HostError::Other("block offset overflow".into()))?;
                    if start >= file_size {
                        return Err(HostError::Other(format!(
                            "block index {block_idx} out of range (file_size={file_size})"
                        )));
                    }
                    let to_read = ((file_size - start) as usize).min(block_size);
                    file.seek(std::io::SeekFrom::Start(start)).await?;
                    file.read_exact(&mut block_buf[..to_read]).await?;
                    s.write_all(&block_buf[..to_read]).await?;
                    s.flush().await?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(HostError::Other(format!(
                        "{service_prefix} connection closed before DONEDONE (transfer incomplete)"
                    )));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// AOSP `adb_sideload_install` (CLI): serve `sideload-host` / `rescue-install` blocks while
    /// printing `serving: '<file>'  (~N%)` to stdout and the final `Total xfer: X.XXx`; falls back
    /// to the pre-KitKat `sideload:<size>` method when `sideload-host` cannot be opened. Returns
    /// the process exit status (`FAILFAIL` = 1). Diagnostics go to stderr like upstream.
    pub async fn sideload_install(
        &self,
        target: &TransportTarget,
        path: &std::path::Path,
        rescue: bool,
    ) -> Result<i32> {
        use std::io::Write;
        use tokio::io::AsyncSeekExt;
        const BLOCK: u64 = 64 * 1024;
        let filename = path.display().to_string();
        let size = match tokio::fs::metadata(path).await {
            Ok(m) => m.len(),
            Err(e) => {
                eprintln!("adb: failed to stat file {filename}: {}", io_reason(&e));
                return Ok(255);
            }
        };
        let mut file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => {
                eprintln!("adb: failed to open file {filename}: {}", io_reason(&e));
                return Ok(255);
            }
        };
        let service = format!(
            "{}:{size}:{BLOCK}",
            if rescue { "rescue-install" } else { "sideload-host" }
        );
        let mut s = match self.open_device_service(target, &service).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("adb: sideload connection failed: {}", error_text(&e));
                if rescue || size > i32::MAX as u64 {
                    return Ok(255);
                }
                eprintln!("adb: trying pre-KitKat sideload method...");
                return self.sideload_legacy(target, &filename, file, size).await;
            }
        };
        let mut buf = vec![0u8; BLOCK as usize];
        let mut xfer: u64 = 0;
        let mut last_percent: i64 = -1;
        let mut out = std::io::stdout();
        loop {
            let mut cmd = [0u8; 8];
            if let Err(e) = s.read_exact(&mut cmd).await {
                eprintln!("adb: failed to read command: {}", io_reason(&e));
                return Ok(255);
            }
            if &cmd == b"DONEDONE" || &cmd == b"FAILFAIL" {
                let _ = write!(
                    out,
                    "\rTotal xfer: {:.2}x{}\n",
                    xfer as f64 / size.max(1) as f64,
                    " ".repeat(filename.len() + 10)
                );
                let _ = out.flush();
                return Ok(if &cmd == b"FAILFAIL" { 1 } else { 0 });
            }
            let block: i64 = String::from_utf8_lossy(&cmd).trim_end_matches('\0').parse().unwrap_or(0);
            let offset = (block.max(0) as u64).saturating_mul(BLOCK);
            if offset >= size {
                eprintln!(
                    "adb: failed to read block {block} at offset {offset}, past end {size}"
                );
                return Ok(255);
            }
            let to_write = (size - offset).min(BLOCK) as usize;
            if let Err(e) = file.seek(std::io::SeekFrom::Start(offset)).await {
                eprintln!("adb: failed to seek to package block: {}", io_reason(&e));
                return Ok(255);
            }
            if let Err(e) = file.read_exact(&mut buf[..to_write]).await {
                eprintln!("adb: failed to read package block: {}", io_reason(&e));
                return Ok(255);
            }
            if s.write_all(&buf[..to_write]).await.is_err() {
                eprintln!("adb: failed to write data '' *");
                return Ok(255);
            }
            xfer += to_write as u64;
            // ~2.13x the package size is transferred for a normal OTA (100/47).
            let percent = (xfer as i64 * 47) / size.max(1) as i64;
            if percent != last_percent {
                let _ = write!(out, "\rserving: '{filename}'  (~{percent}%)    ");
                let _ = out.flush();
                last_percent = percent;
            }
        }
    }

    /// AOSP `adb_sideload_legacy` (`sideload:<size>`, Android <= 4.3).
    async fn sideload_legacy(
        &self,
        target: &TransportTarget,
        filename: &str,
        mut file: tokio::fs::File,
        size: u64,
    ) -> Result<i32> {
        use std::io::Write;
        let mut s = match self
            .open_device_service(target, &format!("sideload:{size}"))
            .await
        {
            Ok(s) => s,
            Err(e) => {
                eprintln!("adb: pre-KitKat sideload connection failed: {}", error_text(&e));
                return Ok(255);
            }
        };
        const CHUNK: u64 = 64 * 1024;
        let mut buf = vec![0u8; CHUNK as usize];
        let mut left = size;
        let mut out = std::io::stdout();
        while left > 0 {
            let xfer = left.min(CHUNK) as usize;
            if let Err(e) = file.read_exact(&mut buf[..xfer]).await {
                eprintln!("adb: failed to read data from {filename}: {}", io_reason(&e));
                return Ok(255);
            }
            if s.write_all(&buf[..xfer]).await.is_err() {
                eprintln!("adb: failed to write data: ");
                return Ok(255);
            }
            left -= xfer as u64;
            let _ = write!(
                out,
                "sending: '{filename}' {:4}%    \r",
                100 - (100 * left / size.max(1))
            );
            let _ = out.flush();
        }
        let _ = writeln!(out);
        if let Err(e) = read_status(&mut s).await {
            eprintln!("adb: error response: {}", error_text(&e.into()));
            return Ok(255);
        }
        Ok(0)
    }

    /// Query a property (or all allow-listed properties if `None`) in Rescue Mode (`rescue-getprop:`).
    pub async fn rescue_getprop(
        &self,
        target: &TransportTarget,
        prop: Option<&str>,
    ) -> Result<String> {
        let svc = match prop {
            Some(p) if !p.is_empty() => format!("rescue-getprop:{p}"),
            _ => "rescue-getprop:".to_string(),
        };
        let mut s = self.open_device_service(target, &svc).await?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Wipe userdata in Rescue Mode (`rescue-wipe:userdata:8`).
    pub async fn rescue_wipe(&self, target: &TransportTarget) -> Result<()> {
        let mut s = self
            .open_device_service(target, "rescue-wipe:userdata:8")
            .await?;
        let mut status = [0u8; 8];
        s.read_exact(&mut status).await?;
        if &status == b"DONEDONE" {
            Ok(())
        } else {
            Err(HostError::Other(format!(
                "rescue wipe failed: {}",
                String::from_utf8_lossy(&status).trim_end_matches('\0')
            )))
        }
    }

    /// Execute `backup:<args>` and write the device backup archive stream to `output_file`.
    pub async fn backup(
        &self,
        target: &TransportTarget,
        args: &str,
        output_file: &std::path::Path,
    ) -> Result<u64> {
        let mut s = self
            .open_device_service(target, &format!("backup:{args}"))
            .await?;
        let mut out = tokio::fs::File::create(output_file).await?;
        let n = tokio::io::copy(&mut s, &mut out).await?;
        out.flush().await?;
        drop(out);
        if n == 0 {
            let _ = tokio::fs::remove_file(output_file).await;
            return Err(HostError::Other(
                "backup produced no data (cancelled on device?)".into(),
            ));
        }
        Ok(n)
    }

    /// Execute `restore:` and stream a local backup archive file to the device.
    pub async fn restore(
        &self,
        target: &TransportTarget,
        input_file: &std::path::Path,
    ) -> Result<u64> {
        let mut s = self.open_device_service(target, "restore:").await?;
        let mut inp = tokio::fs::File::open(input_file).await?;
        let n = tokio::io::copy(&mut inp, &mut s).await?;
        // AOSP: provide an in-band 2x512B tar EOD marker instead of half-closing (ADB has no
        // half-close; CLSE would tear down `bu restore` before it finishes), then wait for device.
        s.write_all(&[0u8; 1024]).await?;
        s.flush().await?;
        let mut drain = [0u8; 256];
        while let Ok(k) = s.read(&mut drain).await {
            if k == 0 {
                break;
            }
        }
        Ok(n)
    }

    /// Switch `adbd` to TCP/IP mode on `port` (`tcpip:<port>`).
    pub async fn tcpip(&self, target: &TransportTarget, port: u16) -> Result<String> {
        let mut s = self
            .open_device_service(target, &format!("tcpip:{port}"))
            .await?;
        let mut out = String::new();
        s.read_to_string(&mut out).await?;
        Ok(out)
    }

    /// Switch `adbd` back to USB mode (`usb:`).
    pub async fn usb_mode(&self, target: &TransportTarget) -> Result<String> {
        let mut s = self.open_device_service(target, "usb:").await?;
        let mut out = String::new();
        s.read_to_string(&mut out).await?;
        Ok(out)
    }

    /// Toggle dm-verity (`disable-verity:` / `enable-verity:`).
    pub async fn set_verity(&self, target: &TransportTarget, enable: bool) -> Result<String> {
        let svc = if enable {
            "enable-verity:"
        } else {
            "disable-verity:"
        };
        let mut s = self.open_device_service(target, svc).await?;
        let mut out = String::new();
        s.read_to_string(&mut out).await?;
        Ok(out)
    }

    /// Open `track-app` protobuf process stream.
    pub async fn track_app(&self, target: &TransportTarget) -> Result<ServerStream> {
        self.open_device_service(target, "track-app").await
    }

    /// Wait for a target transport & state (`host:wait-for-<transport>-<state>`).
    pub async fn wait_for(
        &self,
        target: &TransportTarget,
        transport: &str,
        state: &str,
    ) -> Result<()> {
        self.wait_for_service(&format!("{}wait-for-{transport}-{state}", host_prefix(target)))
            .await
    }

    /// Send a complete `host…:wait-for-…` request and wait for the second `OKAY`.
    pub async fn wait_for_service(&self, request: &str) -> Result<()> {
        let mut s = self.connect(true).await?;
        write_protocol_string(&mut s, request).await?;
        read_status(&mut s).await?;
        read_status(&mut s).await?;
        Ok(())
    }

    /// Run `shell,v2,raw:<cmd>`, calling `on_stdout` for every stdout chunk; returns
    /// `(exit code, stderr)`.
    async fn shell_v2_run(
        &self,
        target: &TransportTarget,
        cmd: &str,
        on_stdout: impl FnMut(&[u8]),
    ) -> Result<(i32, Vec<u8>)> {
        self.shell_v2_service(target, &format!("shell,v2,raw:{cmd}"), on_stdout, |_| {})
            .await
    }

    /// Run `adb abb <args...>` (Android Binder Bridge, `abb:` service with NUL-separated args and
    /// shell_v2 framing); output is streamed; returns the remote exit code.
    pub async fn abb(&self, target: &TransportTarget, args: &[String]) -> Result<i32> {
        use std::io::Write;
        let service = format!("abb:{}", args.join("\0"));
        let (code, _) = self
            .shell_v2_service(
                target,
                &service,
                |b| {
                    let mut o = std::io::stdout();
                    let _ = o.write_all(b);
                    let _ = o.flush();
                },
                |b| {
                    let _ = std::io::stderr().write_all(b);
                },
            )
            .await?;
        Ok(code)
    }

    /// Open a shell_v2-framed `service`, feeding stdout/stderr chunks to the callbacks; returns
    /// `(exit code, captured stderr)`.
    async fn shell_v2_service(
        &self,
        target: &TransportTarget,
        service: &str,
        mut on_stdout: impl FnMut(&[u8]),
        mut on_stderr: impl FnMut(&[u8]),
    ) -> Result<(i32, Vec<u8>)> {
        let mut s = self.open_device_service(target, service).await?;
        let mut hdr = [0u8; adb_proto::SHELL_HEADER_SIZE];
        let mut stderr = Vec::new();
        let mut code = 255;
        loop {
            match s.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            let (id, len) = adb_proto::decode_shell_header(&hdr)?;
            if (len as usize) > adb_proto::MAX_PAYLOAD_LIMIT {
                return Err(HostError::Other(format!("shell frame too large: {len}")));
            }
            let mut payload = vec![0u8; len as usize];
            s.read_exact(&mut payload).await?;
            match id {
                adb_proto::ShellPacketId::Stdout => on_stdout(&payload),
                adb_proto::ShellPacketId::Stderr => {
                    on_stderr(&payload);
                    if stderr.len() < 64 * 1024 {
                        stderr.extend_from_slice(&payload)
                    }
                }
                adb_proto::ShellPacketId::Exit if !payload.is_empty() => code = payload[0] as i32,
                _ => {}
            }
        }
        Ok((code, stderr))
    }

    /// AOSP `Bugreport::DoIt`: `bugreportz -v` → `bugreportz -p` (progress + `OK:<path>`), then
    /// pull the zip; version 1.0 runs `bugreportz` without progress; devices without bugreportz
    /// (Android < 7) fall back to the plain-text `bugreport` when no destination was given.
    pub async fn bugreport(
        &self,
        target: &TransportTarget,
        output_path: Option<&std::path::Path>,
    ) -> Result<String> {
        let supports_v2 = match self
            .host_query(&format!("{}features", host_prefix(target)))
            .await
        {
            Ok(feats) => feats.split(',').any(|f| f == adb_proto::FEATURE_SHELL_V2),
            Err(HostError::Proto(adb_proto::ProtoError::RemoteFail(ref msg)))
                if msg.contains("unknown host service")
                    || msg.contains("unsupported host service") =>
            {
                false
            }
            Err(e) => return Err(e),
        };
        let (status, version) = if supports_v2 {
            let (st, ver_err) = self.shell_v2_run(target, "bugreportz -v", |_| {}).await?;
            (st, String::from_utf8_lossy(&ver_err).trim().to_string())
        } else {
            // Android < 7 lacks `shell_v2` (and `bugreportz`), so fall through to plain-text fallback.
            (1, String::new())
        };
        if status != 0 || version.is_empty() {
            if output_path.is_none() {
                eprintln!(
                    "Failed to get bugreportz version, which is only available on devices \
                     running Android 7.0 or later.\nTrying a plain-text bug report instead."
                );
                let mut s = self.open_device_service(target, "shell:bugreport").await?;
                let mut stdout = tokio::io::stdout();
                tokio::io::copy(&mut s, &mut stdout).await?;
                return Ok(String::new());
            }
            return Err(HostError::Other(format!(
                "Failed to get bugreportz version: 'bugreportz -v' returned '' (code {status}).\n\
                 Android 7.0 or later is required to generate a zipped bug report."
            )));
        }
        let (dest_dir, mut dest_file) = match output_path {
            Some(p) if p.is_dir() => (Some(p.to_path_buf()), None),
            Some(p) => {
                let mut f = p.to_string_lossy().into_owned();
                if !f.to_ascii_lowercase().ends_with(".zip") {
                    f.push_str(".zip");
                }
                (None, Some(std::path::PathBuf::from(f)))
            }
            None => (Some(std::path::PathBuf::from(".")), None),
        };
        let progress = version != "1.0";
        let cmd = if progress { "bugreportz -p" } else { "bugreportz" };
        if !progress {
            eprintln!(
                "Bugreport is in progress and it could take minutes to complete.\n\
                 Please be patient and do not cancel or disconnect your device until it completes."
            );
        }
        let mut line_buf = Vec::new();
        let mut remote_zip: Option<String> = None;
        let mut failure: Option<String> = None;
        let mut handle_line = |raw_line: &[u8]| {
            let line = String::from_utf8_lossy(raw_line).trim().to_string();
            if let Some(p) = line.strip_prefix("OK:") {
                remote_zip = Some(p.to_string());
            } else if let Some(m) = line.strip_prefix("FAIL:") {
                failure = Some(m.to_string());
            } else if let Some(rest) = line.strip_prefix("PROGRESS:")
                && let Some((cur, max)) = rest.split_once('/')
                && let (Ok(c), Ok(m)) = (cur.parse::<u64>(), max.parse::<u64>())
                && m > 0
            {
                eprint!("\r[{:3}%] generating bugreport", (c * 100 / m).min(100));
            }
        };
        let (code, _) = self
            .shell_v2_run(target, cmd, |chunk| {
                line_buf.extend_from_slice(chunk);
                while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = line_buf.drain(..=pos).collect();
                    handle_line(&line);
                }
            })
            .await?;
        // Flush any trailing `OK:<path>` / `FAIL:<msg>` line that lacked a trailing newline.
        if !line_buf.is_empty() {
            let tail = std::mem::take(&mut line_buf);
            handle_line(&tail);
        }
        if progress {
            eprintln!();
        }
        if let Some(m) = failure {
            return Err(HostError::Other(format!("device failed to take a zipped bugreport: {m}")));
        }
        let Some(remote) = remote_zip else {
            return Err(HostError::Other(format!(
                "bugreportz did not return a file path (exit code {code})"
            )));
        };
        let local = match (dest_dir, dest_file.take()) {
            (_, Some(f)) => f,
            (Some(d), None) => d.join(remote.rsplit('/').next().unwrap_or("bugreport.zip")),
            (None, None) => std::path::PathBuf::from("bugreport.zip"),
        };
        let mut sync = crate::sync::SyncClient::connect(self, target).await?;
        sync.pull(&remote, &local, adb_proto::SyncCompression::None).await?;
        sync.finish().await?;
        Ok(format!("Bug report copied to {}", local.display()))
    }
}

/// AOSP `escape_arg`: wrap in single quotes, escaping embedded `'` as `'\''`.
pub fn escape_shell_arg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// The bare message of an error (a server `FAIL` reason verbatim).
pub fn error_text(e: &HostError) -> String {
    match e {
        HostError::Proto(adb_proto::ProtoError::RemoteFail(m)) => m.clone(),
        HostError::Io(io) => io_reason(io),
        HostError::Other(m) => m.clone(),
        other => other.to_string(),
    }
}

pub fn host_prefix(target: &TransportTarget) -> String {
    match target {
        TransportTarget::Any => "host:".to_string(),
        TransportTarget::Usb => "host-usb:".to_string(),
        TransportTarget::Local => "host-local:".to_string(),
        TransportTarget::Serial(s) => format!("host-serial:{s}:"),
        TransportTarget::TransportId(id) => format!("host-transport-id:{id}:"),
    }
}

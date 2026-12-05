use std::net::SocketAddr;
use std::sync::Arc;

use adb_proto::{
    ADB_SERVER_VERSION, ForwardSpec, TransportTarget, parse_host_prefix,
    write_fail, write_okay, write_protocol_string,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, trace, warn};

use crate::device::{pump_io_and_adb, pump_tcp_and_adb};
use crate::forward::Listener;
use crate::socket_spec::ServerStream;
use crate::error::Result;
use crate::manager::{DeviceManager, ManagedDevice};

/// The server's bound smart-socket listener (AOSP `install_listener(socket_spec, "*smartsocket*")`).
pub struct SmartListener {
    listener: Listener,
    /// `local:`/`localfilesystem:` socket file, unlinked when the server stops.
    unix_path: Option<String>,
}

impl From<TcpListener> for SmartListener {
    fn from(l: TcpListener) -> Self {
        Self { listener: Listener::Tcp(l, None), unix_path: None }
    }
}

impl Drop for SmartListener {
    fn drop(&mut self) {
        if let Some(ref path) = self.unix_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl SmartListener {
    /// AOSP `socket_spec_listen` for the server socket: `tcp:`, `local:`, `localfilesystem:`,
    /// `localabstract:`, `vsock:<port>`, `acceptfd:<fd>` (`listen_all` = `adb -a`).
    pub async fn bind(spec: &str, listen_all: bool) -> Result<Self> {
        let parsed = ForwardSpec::parse(spec).map_err(|_| {
            crate::error::HostError::Forward(format!(
                "cannot bind listener: unknown socket specification:{spec}"
            ))
        })?;
        let b = crate::forward::bind_listener(&parsed, listen_all).await?;
        Ok(Self { listener: b.listener, unix_path: b.unix_path })
    }

    /// The bound TCP address (`None` for non-TCP sockets).
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.listener.tcp_addr()
    }
}

/// Handle to a running ADB host server (smart-socket protocol, TCP 5037 by default).
pub struct AdbServer {
    addr: Option<SocketAddr>,
    manager: Arc<DeviceManager>,
    shutdown: Arc<watch::Sender<bool>>,
}

impl AdbServer {
    /// Bind the smartsocket TCP listener(s) ahead of slow setup (dual-stack loopback `127.0.0.1`
    /// + `[::1]` with `IPV6_V6ONLY` when binding `127.0.0.1` or `localhost`).
    pub async fn bind_tcp_listeners(
        bind_host: &str,
        port: u16,
    ) -> Result<(TcpListener, Option<TcpListener>)> {
        let host = bind_host.trim().trim_start_matches('[').trim_end_matches(']');
        if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
            let (v4, v6, _) = crate::forward::bind_loopback_dual_stack(port).await?;
            return Ok((v4, v6));
        }
        let bind_addr = crate::client::format_host_port(host, port);
        let listener = TcpListener::bind(&bind_addr).await?;
        Ok((listener, None))
    }

    pub async fn bind(
        bind_addr: &str,
        manager: Arc<DeviceManager>,
    ) -> Result<(Self, SmartListener)> {
        if let Some(port) = parse_ipv4_loopback_bind_port(bind_addr) {
            let (v4, v6, _) = crate::forward::bind_loopback_dual_stack(port).await?;
            return Self::from_listeners(v4, v6, manager);
        }
        let listener = TcpListener::bind(bind_addr).await?;
        Self::from_listener(listener, manager)
    }

    /// Wrap an already-bound listener (lets the server accept clients before slow setup such as
    /// generating `~/.android/adbkey` has finished).
    pub fn from_listener(
        listener: TcpListener,
        manager: Arc<DeviceManager>,
    ) -> Result<(Self, SmartListener)> {
        Self::from_listeners(listener, None, manager)
    }

    /// Wrap a primary listener plus an optional secondary dual-stack loopback listener (`[::1]`).
    pub fn from_listeners(
        listener: TcpListener,
        extra_listener: Option<TcpListener>,
        manager: Arc<DeviceManager>,
    ) -> Result<(Self, SmartListener)> {
        let smart = SmartListener { listener: Listener::Tcp(listener, extra_listener), unix_path: None };
        Self::from_smart_listener(smart, manager)
    }

    /// Wrap any bound smart-socket listener (see [`SmartListener::bind`]).
    pub fn from_smart_listener(
        listener: SmartListener,
        manager: Arc<DeviceManager>,
    ) -> Result<(Self, SmartListener)> {
        info!(addr = %listener.listener.describe(), "radb server listening");
        let server = Self {
            addr: listener.tcp_addr(),
            manager,
            shutdown: Arc::new(watch::channel(false).0),
        };
        Ok((server, listener))
    }

    /// The bound TCP address (`0.0.0.0:0` when serving a non-TCP socket spec; see
    /// [`Self::tcp_addr`]).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    /// The bound TCP address (`None` when serving a non-TCP socket spec).
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.addr
    }

    pub fn manager(&self) -> &Arc<DeviceManager> {
        &self.manager
    }

    /// Handle that triggers server shutdown via `send(true)` (lost-wakeup-free `watch` channel).
    pub fn shutdown_handle(&self) -> Arc<watch::Sender<bool>> {
        self.shutdown.clone()
    }

    /// Run the accept loop until `host:kill` or external shutdown notification.
    pub async fn serve(self, listener: SmartListener) -> Result<()> {
        let manager = self.manager;
        let shutdown = self.shutdown;
        let mut shutdown_rx = shutdown.subscribe();

        loop {
            if *shutdown_rx.borrow() {
                info!("radb server shutting down");
                break;
            }
            let accept_res = tokio::select! {
                _ = shutdown_rx.changed() => {
                    info!("radb server shutting down");
                    break;
                }
                res = listener.listener.accept() => res,
            };
            match accept_res {
                Ok(stream) => {
                    trace!(?stream, "accepted smart-socket client");
                    let mgr = manager.clone();
                    let sd = shutdown.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_client(stream, mgr, sd).await {
                            debug!("client connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    warn!("smart-socket accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
        Ok(())
    }
}

/// Pump a smart-socket client connection to a device stream.
async fn pump_client_and_adb(adb: crate::device::AdbStream, stream: ServerStream) {
    match stream {
        ServerStream::Tcp(tcp) => pump_tcp_and_adb(adb, tcp).await,
        #[allow(unreachable_patterns)]
        other => {
            let (r, w) = other.into_split();
            pump_io_and_adb(adb, r, w).await;
        }
    }
}

fn parse_ipv4_loopback_bind_port(bind_addr: &str) -> Option<u16> {
    let (host, port_str) = bind_addr.rsplit_once(':')?;
    if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
        port_str.parse::<u16>().ok()
    } else {
        None
    }
}

/// AOSP `MAX_PAYLOAD`: smart-socket requests longer than this (or empty) close the connection.
const MAX_SMART_SOCKET_REQUEST: usize = adb_proto::MAX_PAYLOAD as usize;

/// Read one smart-socket request (`<4-hex-len><payload>`). `Ok(None)` means AOSP
/// `smart_socket_enqueue` would tear the connection down silently (EOF, bad hex, length 0 or
/// above `MAX_PAYLOAD`).
async fn read_smart_socket_request(stream: &mut ServerStream) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let Some(len) = std::str::from_utf8(&len_buf)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|s| usize::from_str_radix(s, 16).ok())
    else {
        return Ok(None);
    };
    if len == 0 || len > MAX_SMART_SOCKET_REQUEST {
        debug!(len, "smart socket: bad request size; closing");
        return Ok(None);
    }
    let mut payload = vec![0u8; len];
    match stream.read_exact(&mut payload).await {
        Ok(_) => Ok(Some(payload)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.into()),
    }
}

async fn handle_client(
    mut stream: ServerStream,
    manager: Arc<DeviceManager>,
    shutdown: Arc<watch::Sender<bool>>,
) -> Result<()> {
    // AOSP `s->transport`: the transport selected by `host:transport*` / `host:tport:*`.
    let mut selected: Option<u64> = None;

    loop {
        // AOSP treats the request as bytes: route on a lossy view, forward the raw bytes.
        let Some(request_raw) = read_smart_socket_request(&mut stream).await? else {
            return Ok(());
        };
        let request = String::from_utf8_lossy(&request_raw).into_owned();

        debug!(%request, "handling 5037 request");

        // 1. Host-level commands (`host:...`, `host-serial:...`, `host-usb:...`, etc.)
        if let Some((target, subcmd)) = parse_host_prefix(&request) {
            match handle_host_command(
                &mut stream,
                &manager,
                &shutdown,
                target,
                subcmd,
                &mut selected,
            )
            .await?
            {
                HostAction::Continue => continue,
                HostAction::Close => return Ok(()),
            }
        }

        // 2. Device-level service commands (requires prior `host:transport*` selection)
        let Some(tid) = selected else {
            write_fail(&mut stream, "device offline (no transport)").await?;
            return Ok(());
        };
        let Some(dev) = manager.get_by_transport_id(tid).await else {
            write_fail(&mut stream, "device offline (no transport)").await?;
            return Ok(());
        };
        let session = match dev.session.as_ref() {
            Some(s) if dev.current_state().is_online() && s.is_alive() => s.clone(),
            _ => {
                write_fail(&mut stream, "device offline (transport offline)").await?;
                return Ok(());
            }
        };

        // Intercept `reverse:*` to keep `ReverseRegistry` synchronized with `adbd`!
        if request.starts_with("reverse:") {
            handle_reverse_service(&mut stream, &dev, &request).await?;
            return Ok(());
        }

        // Don't keep the transport entry alive for the lifetime of the stream: a kicked /
        // disconnected / detached transport must be released even while e.g. `track-jdwp` pumps.
        drop(dev);

        // Generic device service (e.g. `shell:...`, `tcp:...`, `localabstract:...`)
        match session.open_stream_bytes(&request_raw).await {
            Ok(adb_stream) => {
                write_okay(&mut stream).await?;
                pump_client_and_adb(adb_stream, stream).await;
                return Ok(());
            }
            Err(e) => {
                // AOSP `local_socket_close_notify`: the device refused the OPEN.
                debug!(%request, "device service OPEN failed: {e}");
                write_fail(&mut stream, "closed").await?;
                return Ok(());
            }
        }
    }
}

enum HostAction {
    Continue,
    Close,
}

/// AOSP host requests use `s->transport` when the socket already selected one, else
/// `acquire_one_transport(type, serial, transport_id, ...)`.
async fn pick_transport(
    manager: &Arc<DeviceManager>,
    target: &TransportTarget,
    selected: Option<u64>,
    accept_any_state: bool,
) -> std::result::Result<Arc<ManagedDevice>, String> {
    if let Some(tid) = selected {
        return manager
            .get_by_transport_id(tid)
            .await
            .ok_or_else(|| "device offline (no transport)".to_string());
    }
    manager
        .acquire(target, accept_any_state)
        .await
        .map_err(|(e, _)| e.to_string())
}

/// Write `OKAY` + a length-prefixed payload (AOSP `SendOkay(fd, s)`).
async fn send_okay_str(stream: &mut ServerStream, s: &str) -> Result<()> {
    write_okay(stream).await?;
    write_protocol_string(stream, s).await?;
    Ok(())
}

fn format_device_list(list: &[crate::manager::DeviceSummary], long: bool) -> String {
    list.iter()
        .map(|d| {
            let serial = if d.serial.is_empty() { "(no serial number)" } else { d.serial.as_str() };
            if long {
                format!("{:<22} {} {}\n", serial, d.state.display(), d.long_info)
            } else {
                format!("{}\t{}\n", serial, d.state.display())
            }
        })
        .collect()
}

/// Wait until the client hangs up (any readable byte is ignored, EOF/error resolves).
async fn client_gone(stream: &mut ServerStream) {
    let mut probe = [0u8; 1];
    loop {
        match stream.read(&mut probe).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

async fn handle_host_command(
    stream: &mut ServerStream,
    manager: &Arc<DeviceManager>,
    shutdown: &Arc<watch::Sender<bool>>,
    target: TransportTarget,
    subcmd: &str,
    selected: &mut Option<u64>,
) -> Result<HostAction> {
    if subcmd == "kill" {
        // AOSP `ADB_REJECT_KILL_SERVER=1`.
        if std::env::var("ADB_REJECT_KILL_SERVER").as_deref() == Ok("1") {
            warn!("adb server ignoring kill-server");
            write_fail(stream, "kill-server rejected by remote server").await?;
            return Ok(HostAction::Close);
        }
        info!("adb server killed by remote request");
        write_okay(stream).await?;
        shutdown.send_replace(true);
        return Ok(HostAction::Close);
    }

    // Transport selection keeps the TCP connection open for subsequent requests.
    if subcmd.starts_with("transport") || subcmd.starts_with("tport:") {
        let (sel, send_transport_id) = match parse_transport_select(subcmd, &target) {
            Ok(v) => v,
            Err(msg) => {
                write_fail(stream, msg).await?;
                return Ok(HostAction::Close);
            }
        };
        return match manager.acquire(&sel, false).await {
            Ok(dev) => {
                let tid = dev.transport_id;
                *selected = Some(tid);
                write_okay(stream).await?;
                if send_transport_id {
                    // Modern `host:tport:*` returns an 8-byte LE transport_id after `OKAY`.
                    stream.write_all(&tid.to_le_bytes()).await?;
                    stream.flush().await?;
                }
                Ok(HostAction::Continue)
            }
            Err((e, _)) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        };
    }

    match subcmd {
        "version" => {
            send_okay_str(stream, &format!("{ADB_SERVER_VERSION:04x}")).await?;
            Ok(HostAction::Close)
        }
        "devices" | "devices-l" => {
            let list = manager.list_devices().await;
            send_okay_str(stream, &format_device_list(&list, subcmd == "devices-l")).await?;
            Ok(HostAction::Close)
        }
        "track-devices" | "track-devices-l" => {
            let is_long = subcmd == "track-devices-l";
            write_okay(stream).await?;

            let mut rx = manager.subscribe_device_changes();
            let mut last: Option<String> = None;
            loop {
                let body = format_device_list(&manager.list_devices().await, is_long);
                // AOSP `device_tracker_send` only sends when the list changed.
                if last.as_deref() != Some(body.as_str()) {
                    if write_protocol_string(stream, &body).await.is_err() {
                        break;
                    }
                    last = Some(body);
                }
                tokio::select! {
                    change_res = rx.recv() => {
                        if let Err(tokio::sync::broadcast::error::RecvError::Closed) = change_res {
                            break;
                        }
                    }
                    // Handshake progress (`offline` -> `authorizing`) is not broadcast; poll it.
                    _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                    _ = wait_shutdown(shutdown) => break,
                    _ = client_gone(stream) => break,
                }
            }
            Ok(HostAction::Close)
        }
        "track-devices-proto-binary" | "track-devices-proto-text" => {
            use prost::Message;
            let is_binary = subcmd == "track-devices-proto-binary";
            write_okay(stream).await?;

            let mut rx = manager.subscribe_device_changes();
            let mut last: Option<Vec<u8>> = None;
            loop {
                let devices_proto = manager.list_devices_proto().await;
                let bytes = if is_binary {
                    devices_proto.encode_to_vec()
                } else {
                    devices_proto.to_text_format().into_bytes()
                };
                if last.as_deref() != Some(bytes.as_slice()) {
                    if let Err(e) = adb_proto::write_protocol_bytes(stream, &bytes).await {
                        warn!("failed writing {subcmd} frame ({} bytes): {e}", bytes.len());
                        break;
                    }
                    last = Some(bytes);
                }
                tokio::select! {
                    change_res = rx.recv() => {
                        if let Err(tokio::sync::broadcast::error::RecvError::Closed) = change_res {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                    _ = wait_shutdown(shutdown) => break,
                    _ = client_gone(stream) => break,
                }
            }
            Ok(HostAction::Close)
        }
        "server-status" => {
            use prost::Message;
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            // Android 17: USB_DISABLED when `ADB_USB=0` or `--no-usb`, MDNS_DISABLED when discovery is off.
            let usb_backend = if !manager.is_usb_enabled() {
                adb_proto::proto::UsbBackend::UsbDisabled
            } else {
                adb_proto::proto::UsbBackend::Native
            };
            let mdns_backend = if manager.mdns().is_available() {
                adb_proto::proto::MdnsBackend::Libadbmdns
            } else {
                adb_proto::proto::MdnsBackend::MdnsDisabled
            };
            let status = adb_proto::proto::AdbServerStatus {
                usb_backend: usb_backend as i32,
                usb_backend_forced: std::env::var_os("ADB_LIBUSB").is_some(),
                mdns_backend: mdns_backend as i32,
                mdns_backend_forced: std::env::var_os("ADB_MDNS_OPENSCREEN").is_some(),
                version: platform_tools_version(),
                build: env!("CARGO_PKG_VERSION").to_string(),
                executable_absolute_path: exe,
                log_absolute_path: server_log_path(),
                os: os_version(),
                trace_level: Some(std::env::var("ADB_TRACE").unwrap_or_default()),
                burst_mode: Some(std::env::var("ADB_BURST_MODE").as_deref() == Ok("1")),
                mdns_enabled: Some(manager.mdns().is_available()),
                keystore_path: adb_proto::auth::default_adbkey_path()
                    .ok()
                    .map(|p| p.display().to_string()),
                known_hosts_path: crate::pairing::known_hosts_path()
                    .map(|p| p.display().to_string()),
            };
            let bytes = status.encode_to_vec();
            if bytes.len() > 0xffff {
                write_fail(stream, "server-status payload exceeds 64 KiB frame limit").await?;
                return Ok(HostAction::Close);
            }
            write_okay(stream).await?;
            adb_proto::write_protocol_bytes(stream, &bytes).await?;
            Ok(HostAction::Close)
        }
        "reconnect-offline" => {
            let msg = manager.reconnect_offline().await;
            send_okay_str(stream, &msg).await?;
            Ok(HostAction::Close)
        }
        // AOSP: the transport's raw feature list (`FeatureSetToString(t->features())`); the
        // client intersects it with `host-features` itself.
        "features" => {
            match pick_transport(manager, &target, *selected, false).await {
                Ok(dev) => {
                    let feats = dev
                        .session
                        .as_ref()
                        .map(|s| s.banner().feature_list.join(","))
                        .unwrap_or_default();
                    send_okay_str(stream, &feats).await?;
                }
                Err(e) => write_fail(stream, &e).await?,
            }
            Ok(HostAction::Close)
        }
        "host-features" => {
            let burst = manager.handshake_config().enable_delayed_ack;
            send_okay_str(stream, &adb_proto::host_features_reply(burst)).await?;
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("disconnect:") => {
            let address = &subcmd["disconnect:".len()..];
            let reply = manager.disconnect_request(address).await;
            match reply {
                Ok(msg) => send_okay_str(stream, &msg).await?,
                Err(msg) => write_fail(stream, &msg).await?,
            }
            Ok(HostAction::Close)
        }
        "get-serialno" | "get-devpath" | "get-state" => {
            match pick_transport(manager, &target, *selected, false).await {
                Ok(dev) => {
                    let value = match subcmd {
                        "get-serialno" if dev.serial.is_empty() => "unknown".to_string(),
                        "get-serialno" => dev.serial.clone(),
                        "get-devpath" => {
                            let p = dev.devpath();
                            if p.is_empty() { "unknown".to_string() } else { p }
                        }
                        _ => dev.current_state().display(),
                    };
                    send_okay_str(stream, &value).await?;
                }
                Err(e) => write_fail(stream, &e).await?,
            }
            Ok(HostAction::Close)
        }
        // AOSP: no reply at all.
        _ if subcmd.starts_with("emulator:") => {
            match subcmd["emulator:".len()..].parse::<u16>() {
                Ok(port) => {
                    // Register in the shared emulator registry so retries & post-`adb root`
                    // reconnects keep working even if the initial probe races emulator startup.
                    manager.emulator_registry().register_port(port);
                    let mgr = manager.clone();
                    tokio::spawn(async move {
                        let _ = crate::emulator::probe_port(&mgr, port).await;
                    });
                }
                Err(_) => warn!("received invalid port for emulator: {subcmd}"),
            }
            Ok(HostAction::Close)
        }
        "reconnect" => {
            // AOSP: OKAY + "reconnecting <serial> [<state>]\n", or OKAY + the selection error.
            let response = match pick_transport(manager, &target, *selected, true).await {
                Ok(dev) => manager.reconnect_transport(&dev).await,
                Err(e) => e,
            };
            send_okay_str(stream, &response).await?;
            Ok(HostAction::Close)
        }
        "attach" | "detach" => {
            let dev = match pick_transport(manager, &target, *selected, true).await {
                Ok(d) => d,
                Err(e) => {
                    write_fail(stream, &e).await?;
                    return Ok(HostAction::Close);
                }
            };
            let res = if subcmd == "attach" {
                manager.attach_transport_by_entry(&dev).await
            } else {
                *selected = None;
                manager.detach_transport(&dev).await
            };
            match res {
                Ok(msg) => send_okay_str(stream, &msg).await?,
                Err(e) => write_fail(stream, &e.to_string()).await?,
            }
            Ok(HostAction::Close)
        }
        // AOSP `list-forward` covers ALL devices (no transport selection).
        "list-forward" => {
            let body = manager.forwards().list_forwards(None).await;
            send_okay_str(stream, &body).await?;
            Ok(HostAction::Close)
        }
        // AOSP `killforward-all` removes every listener and never selects a transport (whatever
        // the prefix): OKAY (connect) + OKAY (status).
        "killforward-all" => {
            manager.forwards().remove_all_for_serial(None).await;
            write_okay(stream).await?;
            write_okay(stream).await?;
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("forward:") || subcmd.starts_with("killforward:") => {
            handle_host_forward(stream, manager, &target, *selected, subcmd).await?;
            Ok(HostAction::Close)
        }
        "mdns:check" => {
            send_okay_str(stream, &manager.mdns().check_string()).await?;
            Ok(HostAction::Close)
        }
        "mdns:services" => {
            send_okay_str(stream, &manager.mdns().format_services()).await?;
            Ok(HostAction::Close)
        }
        // ---- AOSP `host_service_to_socket` services: OKAY first, then the service output ----
        _ if subcmd.starts_with("wait-for-") => {
            write_okay(stream).await?;
            wait_for_service(stream, manager, shutdown, &target, &subcmd["wait-for-".len()..])
                .await?;
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("connect:") => {
            write_okay(stream).await?;
            let response = manager.connect_request(&subcmd["connect:".len()..]).await;
            write_protocol_string(stream, &response).await?;
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("pair:") => {
            let rest = &subcmd["pair:".len()..];
            let Some((password, host)) = rest.split_once(':') else {
                write_fail(stream, &format!("unknown host service '{subcmd}'")).await?;
                return Ok(HostAction::Close);
            };
            write_okay(stream).await?;
            let response = pair_service(manager, host, password).await;
            if response.starts_with("Successful") {
                write_protocol_string(stream, &response).await?;
            } else {
                write_fail(stream, &response).await?;
            }
            Ok(HostAction::Close)
        }
        // Android 17 `host:list-mdns-known-hosts`: the raw `adb_known_hosts.pb` as one
        // length-prefixed frame.
        "list-mdns-known-hosts" => {
            let bytes = tokio::task::spawn_blocking(crate::pairing::known_hosts_file_bytes)
                .await
                .unwrap_or_default();
            if bytes.len() > 0xffff {
                write_fail(stream, "known hosts payload exceeds 64 KiB frame limit").await?;
                return Ok(HostAction::Close);
            }
            write_okay(stream).await?;
            adb_proto::write_protocol_bytes(stream, &bytes).await?;
            Ok(HostAction::Close)
        }
        // Android 17 `host:track-mdns-services`: an `MdnsServices` frame now and on every change.
        "track-mdns-services" => {
            use prost::Message;
            write_okay(stream).await?;
            let mut rx = manager.mdns().subscribe_changes();
            loop {
                let known = tokio::task::spawn_blocking(crate::pairing::known_hosts)
                    .await
                    .unwrap_or_default();
                let bytes = manager.mdns().services_proto(&known).encode_to_vec();
                if let Err(e) = adb_proto::write_protocol_bytes(stream, &bytes).await {
                    warn!("failed writing track-mdns-services frame ({} bytes): {e}", bytes.len());
                    break;
                }
                tokio::select! {
                    r = rx.recv() => match r {
                        Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    _ = wait_shutdown(shutdown) => break,
                    _ = client_gone(stream) => break,
                }
            }
            Ok(HostAction::Close)
        }
        other => {
            write_fail(stream, &format!("unknown host service '{other}'")).await?;
            Ok(HostAction::Close)
        }
    }
}

/// AOSP `PLATFORM_TOOLS_VERSION` equivalent (also printed by `adb --version`).
fn platform_tools_version() -> String {
    format!("{}-radb", env!("CARGO_PKG_VERSION"))
}

/// AOSP `GetOSVersion()`: `<sysname> <release> (<machine>)`.
fn os_version() -> String {
    #[cfg(unix)]
    {
        // SAFETY: `uname` fills a zeroed `utsname`; the fields are NUL-terminated.
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } == 0 {
            let f = |c: &[libc::c_char]| {
                unsafe { std::ffi::CStr::from_ptr(c.as_ptr()) }
                    .to_string_lossy()
                    .into_owned()
            };
            return format!("{} {} ({})", f(&uts.sysname), f(&uts.release), f(&uts.machine));
        }
    }
    format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH)
}

/// AOSP `GetLogFilePath()`: `$ANDROID_ADB_LOG_PATH`, else `$TMPDIR/adb.<uid>.log` (`/tmp`).
pub fn server_log_path() -> String {
    if let Some(p) = std::env::var_os("ANDROID_ADB_LOG_PATH") {
        return p.to_string_lossy().into_owned();
    }
    #[cfg(unix)]
    {
        let tmp = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        format!("{tmp}/adb.{uid}.log")
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("adb.log").display().to_string()
    }
}

/// AOSP `pair_service` / `adb_wifi_pair_device` replies.
async fn pair_service(manager: &Arc<DeviceManager>, host: &str, password: &str) -> String {
    // An mDNS pairing service instance name resolves to its discovered endpoint.
    let addr = match manager.mdns().pairing_service_info(host) {
        Some(svc) => match svc.v4 {
            Some(v4) => format!("{v4}:{}", svc.port),
            None => svc.addr.to_string(),
        },
        None => match crate::manager::parse_net_address(host, None) {
            Some((h, p)) if host.contains(':') => {
                if h.contains(':') {
                    format!("[{h}]:{p}")
                } else {
                    format!("{h}:{p}")
                }
            }
            Some(_) => return format!("Invalid port while parsing address [{host}]"),
            None => {
                return format!(
                    "Failed to parse address for pairing: failed to parse address '{host}'"
                );
            }
        },
    };
    let cfg = manager.handshake_config();
    match crate::pairing::pair_device(&addr, password, cfg.keypair.clone(), &cfg.user_host).await {
        Ok(peer_info) => format!(
            "Successfully paired to {host} [guid={}]",
            peer_info.data.trim_end_matches('\0')
        ),
        Err(e) => {
            debug!(%host, "pairing failed: {e}");
            "Failed: Wrong password or connection was dropped.".to_string()
        }
    }
}

/// AOSP `wait_service` (services.cpp): `OKAY` was already sent; replies `OKAY` once the
/// condition holds, or `FAIL <error>`.
async fn wait_for_service(
    stream: &mut ServerStream,
    manager: &Arc<DeviceManager>,
    shutdown: &Arc<watch::Sender<bool>>,
    target: &TransportTarget,
    spec: &str,
) -> Result<()> {
    let components: Vec<&str> = spec.split('-').collect();
    if components.len() < 2 {
        write_fail(stream, &format!("short wait-for-: {spec}")).await?;
        return Ok(());
    }
    let transport = match components[0] {
        "local" => TransportTarget::Local,
        "usb" => TransportTarget::Usb,
        "any" => TransportTarget::Any,
        _ => {
            write_fail(stream, &format!("bad wait-for- transport: {spec}")).await?;
            return Ok(());
        }
    };
    use crate::device::DeviceState as S;
    // `None` = `any`; `Some(Offline)` = `disconnect`.
    let mut states: Vec<Option<S>> = Vec::new();
    for c in &components[1..] {
        states.push(match *c {
            "device" => Some(S::Device),
            "recovery" => Some(S::Recovery),
            "rescue" => Some(S::Rescue),
            "sideload" => Some(S::Sideload),
            "bootloader" => Some(S::Bootloader),
            "any" => None,
            "disconnect" => Some(S::Offline),
            _ => {
                write_fail(stream, &format!("bad wait-for- state: {spec}")).await?;
                return Ok(());
            }
        });
    }
    // The serial / transport id come from the request prefix; the type from the spec.
    let effective = match target {
        TransportTarget::Serial(_) | TransportTarget::TransportId(_) => target.clone(),
        _ => transport,
    };

    let mut rx = manager.subscribe_device_changes();
    loop {
        let (found, error) = match manager.acquire(&effective, false).await {
            Ok(d) => (Some(d), String::new()),
            Err((e, true)) => {
                write_fail(stream, &e.to_string()).await?;
                return Ok(());
            }
            Err((e, false)) => (None, e.to_string()),
        };
        let done = states.iter().any(|st| match st {
            Some(S::Offline) => found.is_none(),
            None => found.is_some(),
            Some(want) => found.as_ref().is_some_and(|d| d.current_state() == *want),
        });
        if done {
            write_okay(stream).await?;
            return Ok(());
        }
        tokio::select! {
            r = rx.recv() => {
                if let Err(tokio::sync::broadcast::error::RecvError::Closed) = r {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
            _ = wait_shutdown(shutdown) => return Ok(()),
            _ = client_gone(stream) => {
                let _ = write_fail(stream, &error).await;
                return Ok(());
            }
        }
    }
}

/// Parse AOSP transport selection (`transport*` / `tport:*`); returns `(target, send_id)`.
fn parse_transport_select(
    subcmd: &str,
    prefix: &TransportTarget,
) -> std::result::Result<(TransportTarget, bool), &'static str> {
    // The prefix's serial / transport id stay in effect unless the command names its own.
    let typed = |t: TransportTarget| match prefix {
        TransportTarget::Serial(_) | TransportTarget::TransportId(_) => prefix.clone(),
        _ => t,
    };
    if let Some(rest) = subcmd.strip_prefix("tport:") {
        let t = if let Some(serial) = rest.strip_prefix("serial:") {
            TransportTarget::Serial(serial.to_string())
        } else if let Some(id) = rest.strip_prefix("id:").and_then(|s| s.parse::<u64>().ok()) {
            // radb extension (AOSP leaves selection by id unimplemented).
            TransportTarget::TransportId(id)
        } else {
            typed(match rest {
                "usb" => TransportTarget::Usb,
                "local" => TransportTarget::Local,
                _ => TransportTarget::Any,
            })
        };
        return Ok((t, true));
    }
    let t = if let Some(id) = subcmd.strip_prefix("transport-id:") {
        // AOSP `ParseUint`: decimal digits only.
        match id.parse::<u64>() {
            Ok(n) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) => {
                TransportTarget::TransportId(n)
            }
            _ => return Err("invalid transport id"),
        }
    } else if let Some(serial) = subcmd.strip_prefix("transport:") {
        TransportTarget::Serial(serial.to_string())
    } else {
        typed(match subcmd {
            "transport-usb" => TransportTarget::Usb,
            "transport-local" => TransportTarget::Local,
            _ => TransportTarget::Any,
        })
    };
    Ok((t, false))
}

async fn handle_host_forward(
    stream: &mut ServerStream,
    manager: &Arc<DeviceManager>,
    target: &TransportTarget,
    selected: Option<u64>,
    service: &str,
) -> Result<()> {
    // AOSP `handle_forward_request`: acquire the transport first.
    let dev = match pick_transport(manager, target, selected, false).await {
        Ok(d) => d,
        Err(e) => {
            write_fail(stream, &e).await?;
            return Ok(());
        }
    };

    if let Some(local) = service.strip_prefix("killforward:") {
        if local.is_empty() || local.contains(';') {
            write_fail(stream, &format!("bad killforward: {local}")).await?;
            return Ok(());
        }
        // AOSP `remove_listener(local, transport)` matches on the local name only: the selected
        // transport merely has to exist, it need not own the listener.
        match manager
            .forwards()
            .remove_forward_for_transport(None, local)
            .await
        {
            Ok(()) => {
                write_okay(stream).await?;
                write_okay(stream).await?;
            }
            Err(e) => write_fail(stream, &e.to_string()).await?,
        }
        return Ok(());
    }

    let spec_str = &service["forward:".len()..];
    let (no_rebind, pair) = match spec_str.strip_prefix("norebind:") {
        Some(rest) => (true, rest),
        None => (false, spec_str),
    };
    let pieces: Vec<&str> = pair.split(';').collect();
    if pieces.len() != 2 || pieces[0].is_empty() || pieces[1].is_empty() || pieces[1].starts_with('*')
    {
        write_fail(stream, &format!("bad forward: {pair}")).await?;
        return Ok(());
    }
    let (local_raw, remote_raw) = (pieces[0], pieces[1]);
    let Some(session) = dev.session.clone() else {
        write_fail(stream, "device offline").await?;
        return Ok(());
    };

    let local_spec = match ForwardSpec::parse(local_raw) {
        Ok(s) => s,
        Err(e) => {
            write_fail(stream, &format!("cannot bind listener: {e}")).await?;
            return Ok(());
        }
    };
    match manager
        .forwards()
        .install_forward(session, &local_spec, remote_raw, no_rebind)
        .await
    {
        Ok(resolved_port) => {
            write_okay(stream).await?;
            write_okay(stream).await?;
            // AOSP: the resolved port follows only when a new TCP listener was bound.
            if let Some(port) = resolved_port {
                write_protocol_string(stream, &port.to_string()).await?;
            }
        }
        Err(e) => {
            write_fail(stream, &e.to_string()).await?;
        }
    }
    Ok(())
}

/// Forward a `reverse:*` command to `adbd`, update `ReverseRegistry` on success,
/// and relay `adbd`'s exact wire response back to the 5037 client.
async fn handle_reverse_service(
    stream: &mut ServerStream,
    dev: &Arc<ManagedDevice>,
    request: &str,
) -> Result<()> {
    let Some(session) = dev.session.as_ref() else {
        write_fail(stream, "device offline").await?;
        return Ok(());
    };

    let mut adb_stream = match session.open_stream(request).await {
        Ok(s) => s,
        Err(e) => {
            write_fail(stream, &e.to_string()).await?;
            return Ok(());
        }
    };

    // Acknowledge transport service OPEN to the 5037 client.
    write_okay(stream).await?;

    // Collect `adbd`'s full response (bounded to 64 KiB so a rogue device cannot OOM host).
    let mut response_bytes = Vec::new();
    while let Some(chunk) = adb_stream.recv().await {
        if response_bytes.len().saturating_add(chunk.len()) > 64 * 1024 {
            write_fail(stream, "reverse response too large").await?;
            return Ok(());
        }
        response_bytes.extend_from_slice(&chunk);
    }

    // Update our host-side ReverseRegistry if adbd replied OKAY!
    if response_bytes.starts_with(b"OKAY") {
        if let Some(rest) = request.strip_prefix("reverse:forward:") {
            let pair = rest.strip_prefix("norebind:").unwrap_or(rest);
            if let Some((remote_raw, local_raw)) = pair.split_once(';') {
                // If remote was `tcp:0`, adbd appends `<4-hex-len><bound-port>` after `OKAY`.
                let actual_remote = if remote_raw == "tcp:0" && response_bytes.len() > 8 {
                    let len_str = std::str::from_utf8(&response_bytes[4..8]).unwrap_or("0");
                    let len = usize::from_str_radix(len_str, 16).unwrap_or(0);
                    if response_bytes.len() >= 8 + len {
                        let port = String::from_utf8_lossy(&response_bytes[8..8 + len]);
                        format!("tcp:{port}")
                    } else {
                        remote_raw.to_string()
                    }
                } else {
                    remote_raw.to_string()
                };
                dev.reverse_registry
                    .register(actual_remote, local_raw.to_string())
                    .await;
            }
        } else if let Some(remote_raw) = request.strip_prefix("reverse:killforward:") {
            dev.reverse_registry.remove_remote(remote_raw).await;
        } else if request == "reverse:killforward-all" {
            dev.reverse_registry.remove_all().await;
        }
    }

    stream.write_all(&response_bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Resolve once the server shutdown flag has been raised (lost-wakeup-free).
async fn wait_shutdown(shutdown: &Arc<watch::Sender<bool>>) {
    let mut rx = shutdown.subscribe();
    let _ = rx.wait_for(|v| *v).await;
}

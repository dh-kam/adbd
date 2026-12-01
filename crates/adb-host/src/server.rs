use std::net::SocketAddr;
use std::sync::Arc;

use adb_proto::{
    ADB_SERVER_VERSION, ForwardSpec, TransportTarget, parse_host_prefix,
    write_fail, write_okay, write_protocol_string,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, info, trace, warn};

use crate::device::pump_tcp_and_adb;
use crate::error::Result;
use crate::manager::{DeviceManager, ManagedDevice};

/// Handle to a running ADB host server (TCP 5037 smartsocket protocol).
pub struct AdbServer {
    addr: SocketAddr,
    manager: Arc<DeviceManager>,
    shutdown: Arc<watch::Sender<bool>>,
    extra_listener: Option<TcpListener>,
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
    ) -> Result<(Self, TcpListener)> {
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
    ) -> Result<(Self, TcpListener)> {
        Self::from_listeners(listener, None, manager)
    }

    /// Wrap a primary listener plus an optional secondary dual-stack loopback listener (`[::1]`).
    pub fn from_listeners(
        listener: TcpListener,
        extra_listener: Option<TcpListener>,
        manager: Arc<DeviceManager>,
    ) -> Result<(Self, TcpListener)> {
        let addr = listener.local_addr()?;
        if let Some(ref extra) = extra_listener
            && let Ok(extra_addr) = extra.local_addr()
        {
            info!(%addr, %extra_addr, "radb server listening (dual-stack)");
        } else {
            info!(%addr, "radb server listening");
        }
        let server = Self {
            addr,
            manager,
            shutdown: Arc::new(watch::channel(false).0),
            extra_listener,
        };
        Ok((server, listener))
    }

    pub fn local_addr(&self) -> SocketAddr {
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
    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        let manager = self.manager;
        let shutdown = self.shutdown;
        let extra_listener = self.extra_listener;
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
                res = listener.accept() => res,
                res = async {
                    match extra_listener.as_ref() {
                        Some(l) => l.accept().await,
                        None => std::future::pending().await,
                    }
                } => res,
            };
            match accept_res {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    trace!(%peer, "accepted 5037 client");
                    let mgr = manager.clone();
                    let sd = shutdown.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_client(stream, mgr, sd).await {
                            debug!(%peer, "client connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    warn!("5037 accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
        Ok(())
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

async fn handle_client(
    mut stream: TcpStream,
    manager: Arc<DeviceManager>,
    shutdown: Arc<watch::Sender<bool>>,
) -> Result<()> {
    let mut selected_device: Option<Arc<ManagedDevice>> = None;

    loop {
        // AOSP treats the request as bytes: route on a lossy view, forward the raw bytes.
        let request_raw = match adb_proto::read_protocol_bytes(&mut stream).await {
            Ok(req) => req,
            Err(adb_proto::ProtoError::Io(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                return Ok(());
            }
            Err(e) => return Err(e.into()),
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
                &mut selected_device,
            )
            .await?
            {
                HostAction::Continue => continue,
                HostAction::Close => return Ok(()),
            }
        }

        // 2. Device-level service commands (requires prior `host:transport*` selection)
        let Some(dev) = selected_device.as_ref() else {
            write_fail(&mut stream, "no device selected").await?;
            return Ok(());
        };
        let Some(session) = dev.session.as_ref() else {
            write_fail(&mut stream, "device offline or unauthorized").await?;
            return Ok(());
        };

        // Intercept `reverse:*` to keep `ReverseRegistry` synchronized with `adbd`!
        if request.starts_with("reverse:") {
            handle_reverse_service(&mut stream, dev, &request).await?;
            return Ok(());
        }

        // Generic device service (e.g. `shell:...`, `tcp:...`, `localabstract:...`)
        match session.open_stream_bytes(&request_raw).await {
            Ok(adb_stream) => {
                write_okay(&mut stream).await?;
                pump_tcp_and_adb(adb_stream, stream).await;
                return Ok(());
            }
            Err(e) => {
                write_fail(&mut stream, &e.to_string()).await?;
                return Ok(());
            }
        }
    }
}

enum HostAction {
    Continue,
    Close,
}

async fn handle_host_command(
    stream: &mut TcpStream,
    manager: &Arc<DeviceManager>,
    shutdown: &Arc<watch::Sender<bool>>,
    target: TransportTarget,
    subcmd: &str,
    selected_device: &mut Option<Arc<ManagedDevice>>,
) -> Result<HostAction> {
    // Transport selection commands keep the TCP connection open for subsequent device commands.
    if let Some((sel, send_transport_id)) = parse_transport_select(subcmd) {
        match manager.resolve_device(&sel).await {
            Ok(dev) => {
                let tid = dev.transport_id;
                *selected_device = Some(dev);
                write_okay(stream).await?;
                if send_transport_id {
                    // Modern `host:tport:*` returns an 8-byte LE transport_id after `OKAY`.
                    stream.write_all(&tid.to_le_bytes()).await?;
                    stream.flush().await?;
                }
                return Ok(HostAction::Continue);
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                return Ok(HostAction::Close);
            }
        }
    }

    match subcmd {
        "version" => {
            write_okay(stream).await?;
            write_protocol_string(stream, &format!("{ADB_SERVER_VERSION:04x}")).await?;
            Ok(HostAction::Close)
        }
        "kill" => {
            write_okay(stream).await?;
            shutdown.send_replace(true);
            Ok(HostAction::Close)
        }
        "devices" => {
            let list = manager.list_devices().await;
            let body: String = list
                .into_iter()
                .map(|d| format!("{}\t{}\n", d.serial, d.state.as_str()))
                .collect();
            write_okay(stream).await?;
            write_protocol_string(stream, &body).await?;
            Ok(HostAction::Close)
        }
        "devices-l" => {
            let list = manager.list_devices().await;
            let body: String = list
                .into_iter()
                .map(|d| format!("{:<22} {} {}\n", d.serial, d.state.as_str(), d.long_info))
                .collect();
            write_okay(stream).await?;
            write_protocol_string(stream, &body).await?;
            Ok(HostAction::Close)
        }
        "track-devices" | "track-devices-l" => {
            let is_long = subcmd == "track-devices-l";
            write_okay(stream).await?;

            let mut rx = manager.subscribe_device_changes();

            loop {
                let list = manager.list_devices().await;
                let body: String = if is_long {
                    list.into_iter()
                        .map(|d| format!("{:<22} {} {}\n", d.serial, d.state.as_str(), d.long_info))
                        .collect()
                } else {
                    list.into_iter()
                        .map(|d| format!("{}\t{}\n", d.serial, d.state.as_str()))
                        .collect()
                };

                if write_protocol_string(stream, &body).await.is_err() {
                    break;
                }

                let mut probe_buf = [0u8; 1];
                tokio::select! {
                    change_res = rx.recv() => {
                        match change_res {
                            Ok(()) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = wait_shutdown(shutdown) => {
                        break;
                    }
                    read_res = stream.read(&mut probe_buf) => {
                        match read_res {
                            Ok(0) | Err(_) => break,
                            _ => {}
                        }
                    }
                }
            }

            Ok(HostAction::Close)
        }
        "track-devices-proto-binary" | "track-devices-proto-text" => {
            use prost::Message;
            let is_binary = subcmd == "track-devices-proto-binary";
            write_okay(stream).await?;

            let mut rx = manager.subscribe_device_changes();
            loop {
                let devices_proto = manager.list_devices_proto().await;
                let bytes = if is_binary {
                    devices_proto.encode_to_vec()
                } else {
                    devices_proto.to_text_format().into_bytes()
                };
                if let Err(e) = adb_proto::write_protocol_bytes(stream, &bytes).await {
                    warn!("failed writing {subcmd} frame ({} bytes): {e}", bytes.len());
                    break;
                }

                let mut probe_buf = [0u8; 1];
                tokio::select! {
                    change_res = rx.recv() => {
                        match change_res {
                            Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = wait_shutdown(shutdown) => break,
                    read_res = stream.read(&mut probe_buf) => {
                        match read_res {
                            Ok(0) | Err(_) => break,
                            _ => {}
                        }
                    }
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
                usb_backend_forced: false,
                mdns_backend: mdns_backend as i32,
                mdns_backend_forced: false,
                version: format!("1.0.{ADB_SERVER_VERSION}"),
                build: env!("CARGO_PKG_VERSION").to_string(),
                executable_absolute_path: exe,
                log_absolute_path: String::new(),
                os: std::env::consts::OS.to_string(),
                trace_level: std::env::var("ADB_TRACE").ok(),
                burst_mode: Some(manager.handshake_config().enable_delayed_ack),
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
        "features" => match manager.resolve_device(&target).await {
            Ok(dev) => {
                let enable_da = manager.handshake_config().enable_delayed_ack;
                let host_feats: Vec<&str> = adb_proto::HOST_FEATURES
                    .iter()
                    .copied()
                    .filter(|&f| enable_da || f != adb_proto::FEATURE_DELAYED_ACK)
                    .collect();
                let feats: Vec<&str> = dev
                    .session
                    .as_ref()
                    .map(|s| adb_proto::intersect_features(&host_feats, &s.banner().features))
                    .unwrap_or_default();
                write_okay(stream).await?;
                write_protocol_string(stream, &feats.join(",")).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        "host-features" => {
            let enable_da = manager.handshake_config().enable_delayed_ack;
            let feats: Vec<&str> = adb_proto::HOST_FEATURES
                .iter()
                .copied()
                .filter(|&f| enable_da || f != adb_proto::FEATURE_DELAYED_ACK)
                .collect();
            write_okay(stream).await?;
            write_protocol_string(stream, &feats.join(",")).await?;
            Ok(HostAction::Close)
        }
        "get-state" => match manager.resolve_device_any_state(&target).await {
            Ok(dev) => {
                write_okay(stream).await?;
                write_protocol_string(stream, dev.state.as_str()).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        "get-serialno" => match manager.resolve_device_any_state(&target).await {
            Ok(dev) => {
                write_okay(stream).await?;
                write_protocol_string(stream, &dev.serial).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        s if s.starts_with("wait-for-") => {
            let rest = &s["wait-for-".len()..];
            let (wait_transport, wait_state) = match rest.split_once('-') {
                Some((t, st)) if matches!(t, "any" | "usb" | "local") => (t, st),
                _ => ("any", rest),
            };
            let effective_target = if matches!(target, TransportTarget::Any) {
                match wait_transport {
                    "usb" => TransportTarget::Usb,
                    "local" => TransportTarget::Local,
                    _ => TransportTarget::Any,
                }
            } else {
                target.clone()
            };
            let is_disconnect = wait_state == "disconnect";
            let desired_state = match wait_state {
                "device" => Some(crate::device::DeviceState::Device),
                "recovery" => Some(crate::device::DeviceState::Recovery),
                "rescue" => Some(crate::device::DeviceState::Rescue),
                "sideload" => Some(crate::device::DeviceState::Sideload),
                "bootloader" => Some(crate::device::DeviceState::Bootloader),
                "any" | "disconnect" => None,
                other => {
                    write_fail(stream, &format!("unknown wait-for state: {other}")).await?;
                    return Ok(HostAction::Close);
                }
            };
            write_okay(stream).await?;

            let mut rx = manager.subscribe_device_changes();
            let mut probe_buf = [0u8; 1];
            loop {
                let resolved = manager
                    .resolve_device_for_wait(&effective_target, desired_state, is_disconnect)
                    .await;
                let condition_met = match resolved {
                    Err(crate::error::HostError::DeviceNotFound(_)) => is_disconnect,
                    Err(e @ crate::error::HostError::AmbiguousDevice(_)) => {
                        if is_disconnect {
                            false
                        } else {
                            write_fail(stream, &e.to_string()).await?;
                            return Ok(HostAction::Close);
                        }
                    }
                    Err(_) => false,
                    Ok(_) => !is_disconnect,
                };

                if condition_met {
                    write_okay(stream).await?;
                    break;
                }

                tokio::select! {
                    change_res = rx.recv() => {
                        match change_res {
                            Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = wait_shutdown(shutdown) => break,
                    read_res = stream.read(&mut probe_buf) => {
                        match read_res {
                            Ok(0) | Err(_) => break,
                            _ => {}
                        }
                    }
                }
            }
            Ok(HostAction::Close)
        }
        "reconnect" => match manager.reconnect(&target).await {
            Ok(msg) => {
                write_okay(stream).await?;
                write_protocol_string(stream, &msg).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        "reconnect-offline" => {
            let msg = manager.reconnect_offline().await;
            write_okay(stream).await?;
            write_protocol_string(stream, &msg).await?;
            Ok(HostAction::Close)
        }
        "detach" => match manager.detach_device(&target).await {
            Ok(msg) => {
                write_okay(stream).await?;
                write_protocol_string(stream, &msg).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        "attach" => match manager.attach_device(&target).await {
            Ok(msg) => {
                write_okay(stream).await?;
                write_protocol_string(stream, &msg).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        _ if subcmd.starts_with("emulator:") => {
            let port_str = &subcmd["emulator:".len()..];
            match port_str.parse::<u16>() {
                Ok(port) => {
                    // Register in the shared emulator registry so retries & post-`adb root`
                    // reconnects keep working even if the initial probe races emulator startup.
                    manager.emulator_registry().register_port(port);
                    let mgr = manager.clone();
                    tokio::spawn(async move {
                        let _ = crate::emulator::probe_port(&mgr, port).await;
                    });
                    write_okay(stream).await?;
                }
                Err(_) => {
                    write_fail(stream, "invalid emulator port").await?;
                }
            }
            Ok(HostAction::Close)
        }
        "get-devpath" => match manager.resolve_device_any_state(&target).await {
            Ok(dev) => {
                let path = dev
                    .usb_path
                    .as_ref()
                    .map(|p| format!("usb:{p}"))
                    .unwrap_or_else(|| "unknown".to_string());
                write_okay(stream).await?;
                write_protocol_string(stream, &path).await?;
                Ok(HostAction::Close)
            }
            Err(e) => {
                write_fail(stream, &e.to_string()).await?;
                Ok(HostAction::Close)
            }
        },
        // AOSP `list-forward` covers ALL devices (no transport selection).
        "list-forward" => {
            let body = manager.forwards().list_forwards(None).await;
            write_okay(stream).await?;
            write_protocol_string(stream, &body).await?;
            Ok(HostAction::Close)
        }
        // Unlike list-forward, AOSP `killforward-all` is scoped to the selected transport
        // (`adb forward --remove-all` with two devices fails with "more than one device"),
        // while still allowing 0-device orphan cleanup when `target == Any`.
        "killforward-all" => {
            let tid_filter = match forward_transport_filter(manager, &target).await {
                Ok(f) => f,
                Err(e) => {
                    write_fail(stream, &e.to_string()).await?;
                    return Ok(HostAction::Close);
                }
            };
            match tid_filter {
                Some(tid) => manager.forwards().remove_all_for_transport(tid).await,
                None => manager.forwards().remove_all_for_serial(None).await,
            }
            // Official adb protocol sends OKAY (request accepted) + OKAY (operation succeeded).
            write_okay(stream).await?;
            write_okay(stream).await?;
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("forward:") => {
            handle_host_forward(stream, manager, &target, &subcmd["forward:".len()..]).await?;
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("killforward:") => {
            let local_spec = &subcmd["killforward:".len()..];
            let tid_filter = match forward_transport_filter(manager, &target).await {
                Ok(f) => f,
                Err(e) => {
                    write_fail(stream, &e.to_string()).await?;
                    return Ok(HostAction::Close);
                }
            };
            write_okay(stream).await?;
            match manager
                .forwards()
                .remove_forward_for_transport(tid_filter, local_spec)
                .await
            {
                Ok(()) => write_okay(stream).await?,
                Err(e) => write_fail(stream, &e.to_string()).await?,
            }
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("connect:") => {
            let addr = &subcmd["connect:".len()..];
            match manager.connect_tcp_device_checked(addr).await {
                Ok((dev, true)) => {
                    write_okay(stream).await?;
                    write_protocol_string(stream, &format!("already connected to {}", dev.serial))
                        .await?;
                }
                Ok((dev, false)) => {
                    write_okay(stream).await?;
                    write_protocol_string(stream, &format!("connected to {}", dev.serial)).await?;
                }
                Err(e) => {
                    // AOSP texts: "failed to connect to '<host:port>': <strerror>" /
                    // "failed to authenticate to <host:port>".
                    let canonical = DeviceManager::canonicalize_tcp_addr(addr);
                    let msg = match &e {
                        crate::error::HostError::Unauthorized => {
                            format!("failed to authenticate to {canonical}")
                        }
                        crate::error::HostError::Transport(adb_transport::TransportError::Io(io))
                        | crate::error::HostError::Io(io) => {
                            let t = io.to_string();
                            let t = t.split(" (os error").next().unwrap_or(&t).to_string();
                            format!("failed to connect to '{canonical}': {t}")
                        }
                        other => format!("failed to connect to '{canonical}': {other}"),
                    };
                    write_okay(stream).await?;
                    write_protocol_string(stream, &msg).await?;
                }
            }
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("disconnect:") => {
            let addr = &subcmd["disconnect:".len()..];
            let target_serial = if addr.is_empty() { None } else { Some(addr) };
            let removed = manager.disconnect(target_serial).await;
            write_okay(stream).await?;
            let msg = match (target_serial, removed) {
                (None, _) => "disconnected everything".to_string(),
                (Some(s), true) => format!("disconnected {s}"),
                (Some(s), false) => format!("error: no such device '{s}'"),
            };
            write_protocol_string(stream, &msg).await?;
            Ok(HostAction::Close)
        }
        "disconnect" => {
            manager.disconnect(None).await;
            write_okay(stream).await?;
            write_protocol_string(stream, "disconnected everything").await?;
            Ok(HostAction::Close)
        }
        "mdns:check" => {
            write_okay(stream).await?;
            write_protocol_string(stream, &manager.mdns().check_string()).await?;
            Ok(HostAction::Close)
        }
        "mdns:services" => {
            write_okay(stream).await?;
            write_protocol_string(stream, &manager.mdns().format_services()).await?;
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
                let mut probe_buf = [0u8; 1];
                tokio::select! {
                    r = rx.recv() => match r {
                        Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    _ = wait_shutdown(shutdown) => break,
                    r = stream.read(&mut probe_buf) => if matches!(r, Ok(0) | Err(_)) { break },
                }
            }
            Ok(HostAction::Close)
        }
        _ if subcmd.starts_with("pair:") => {
            let rest = &subcmd["pair:".len()..];
            let Some((password, addr)) = rest.split_once(':') else {
                write_fail(stream, "invalid pair format (expected pair:<password>:<addr>)").await?;
                return Ok(HostAction::Close);
            };
            let cfg = manager.handshake_config();
            match crate::pairing::pair_device(addr, password, cfg.keypair.clone(), &cfg.user_host)
                .await
            {
                Ok(peer_info) => {
                    write_okay(stream).await?;
                    write_protocol_string(
                        stream,
                        &format!("Successfully paired to {addr} [guid={}]", peer_info.data),
                    )
                    .await?;
                }
                Err(e) => {
                    write_okay(stream).await?;
                    write_protocol_string(stream, &format!("Failed: {e}")).await?;
                }
            }
            Ok(HostAction::Close)
        }
        other => {
            write_fail(stream, &format!("unsupported host service: {other}")).await?;
            Ok(HostAction::Close)
        }
    }
}

/// Parse `host:transport*` (returns `(target, false)`) or `host:tport:*` (returns `(target, true)`).
fn parse_transport_select(subcmd: &str) -> Option<(TransportTarget, bool)> {
    match subcmd {
        "transport-any" => Some((TransportTarget::Any, false)),
        "transport-usb" => Some((TransportTarget::Usb, false)),
        "transport-local" => Some((TransportTarget::Local, false)),
        "tport:any" => Some((TransportTarget::Any, true)),
        "tport:usb" => Some((TransportTarget::Usb, true)),
        "tport:local" => Some((TransportTarget::Local, true)),
        _ => {
            if let Some(serial) = subcmd.strip_prefix("transport:") {
                Some((TransportTarget::Serial(serial.to_string()), false))
            } else if let Some(serial) = subcmd.strip_prefix("tport:serial:") {
                Some((TransportTarget::Serial(serial.to_string()), true))
            } else if let Some(id_str) = subcmd.strip_prefix("transport-id:") {
                id_str
                    .parse::<u64>()
                    .ok()
                    .map(|id| (TransportTarget::TransportId(id), false))
            } else if let Some(id_str) = subcmd.strip_prefix("tport:id:") {
                id_str
                    .parse::<u64>()
                    .ok()
                    .map(|id| (TransportTarget::TransportId(id), true))
            } else {
                None
            }
        }
    }
}

async fn handle_host_forward(
    stream: &mut TcpStream,
    manager: &Arc<DeviceManager>,
    target: &TransportTarget,
    spec_str: &str,
) -> Result<()> {
    let dev = match manager.resolve_device(target).await {
        Ok(d) => d,
        Err(e) => {
            write_fail(stream, &e.to_string()).await?;
            return Ok(());
        }
    };
    let Some(session) = dev.session.clone() else {
        write_fail(stream, "device offline").await?;
        return Ok(());
    };

    let (no_rebind, pair) = match spec_str.strip_prefix("norebind:") {
        Some(rest) => (true, rest),
        None => (false, spec_str),
    };
    let Some((local_raw, remote_raw)) = pair.split_once(';') else {
        write_fail(stream, &format!("bad forward spec: {spec_str}")).await?;
        return Ok(());
    };

    let local_spec = match ForwardSpec::parse(local_raw) {
        Ok(s) => s,
        Err(e) => {
            write_fail(stream, &e.to_string()).await?;
            return Ok(());
        }
    };
    let remote_spec = match ForwardSpec::parse(remote_raw) {
        Ok(s) => s,
        Err(e) => {
            write_fail(stream, &e.to_string()).await?;
            return Ok(());
        }
    };

    // AOSP `handle_forward_request`: the resolved port follows the status for EVERY `tcp:` local.
    let is_tcp = matches!(local_spec, ForwardSpec::Tcp(_));

    // Official ADB server protocol: first OKAY accepts the request, second OKAY/FAIL reports bind result.
    write_okay(stream).await?;
    match manager
        .forwards()
        .add_forward(session, &local_spec, &remote_spec, no_rebind)
        .await
    {
        Ok(bound_wire) => {
            write_okay(stream).await?;
            if is_tcp
                && let Some(port_str) = bound_wire.strip_prefix("tcp:")
            {
                write_protocol_string(stream, port_str).await?;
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
    stream: &mut TcpStream,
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

/// Resolve `TransportTarget` to an owning `transport_id` filter for forward kill commands.
///
/// Matches AOSP `adb 34`: multi-device ambiguity is an error, while `TransportTarget::Any` with
/// zero connected devices returns `Ok(None)` so orphaned forwards can still be cleaned up.
async fn forward_transport_filter(
    manager: &Arc<DeviceManager>,
    target: &TransportTarget,
) -> std::result::Result<Option<u64>, crate::error::HostError> {
    match manager.resolve_device_any_state(target).await {
        Ok(d) => Ok(Some(d.transport_id)),
        Err(crate::error::HostError::DeviceNotFound(_))
            if matches!(target, TransportTarget::Any) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

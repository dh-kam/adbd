use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use adb_host::{AdbServer, DeviceManager, HandshakeConfig, HostClient};
use adb_proto::{
    A_VERSION_SKIP_CHECKSUM, AUTH_SIGNATURE, AUTH_TOKEN, AdbKeyPair, Command,
    INITIAL_DELAYED_ACK_BYTES, MAX_PAYLOAD, Packet, TransportTarget,
};
use adb_transport::from_tcp_stream;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, mpsc};

/// Realistic mock `adbd` server supporting RSA AUTH, `delayed_ack` OR legacy stop-and-wait,
/// `tcp:<port>`, `reverse:forward:*`, and `shell:*`.
struct MockAdbd {
    addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
    conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Drop for MockAdbd {
    fn drop(&mut self) {
        self.task.abort();
        if let Ok(mut conns) = self.conns.lock() {
            for h in conns.drain(..) {
                h.abort();
            }
        }
    }
}

struct MockAdbdConfig {
    enable_delayed_ack: bool,
    max_payload: u32,
    expected_key: Option<Arc<AdbKeyPair>>,
    simulated_link_delay: Duration,
}

impl Default for MockAdbdConfig {
    fn default() -> Self {
        Self {
            enable_delayed_ack: true,
            max_payload: MAX_PAYLOAD,
            expected_key: None,
            simulated_link_delay: Duration::ZERO,
        }
    }
}

struct MockStreamState {
    peer_id: u32,
    delayed_ack: bool,
    send_credit: AtomicU32,
    send_notify: Notify,
    data_tx: mpsc::UnboundedSender<Bytes>,
}

type PendingReverseOpens =
    Arc<Mutex<HashMap<u32, tokio::sync::oneshot::Sender<std::result::Result<(u32, u32), ()>>>>>;
type ReverseListeners = Arc<Mutex<HashMap<String, (String, tokio::task::JoinHandle<()>)>>>;

impl MockAdbd {
    async fn start(cfg: MockAdbdConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(cfg);
        let conns = Arc::new(std::sync::Mutex::new(Vec::new()));
        let conns_accept = conns.clone();

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let c = cfg.clone();
                let h = tokio::spawn(async move {
                    let _ = run_mock_adbd_conn(stream, c).await;
                });
                if let Ok(mut list) = conns_accept.lock() {
                    list.push(h);
                }
            }
        });

        Self { addr, task, conns }
    }
}

async fn run_mock_adbd_conn(stream: TcpStream, cfg: Arc<MockAdbdConfig>) -> Result<(), ()> {
    let (mut reader, mut writer) = from_tcp_stream(stream);

    // 1. Wait for host CNXN
    let cnxn = reader.read_packet().await.map_err(|_| ())?;
    if cnxn.header.command != Command::Cnxn {
        return Err(());
    }
    let host_banner = String::from_utf8_lossy(&cnxn.payload);
    let host_wants_dack = host_banner.contains("delayed_ack");
    let delayed_ack = cfg.enable_delayed_ack && host_wants_dack;
    let max_payload = cfg.max_payload.min(cnxn.header.arg1);

    // 2. Optional RSA AUTH challenge
    if let Some(key) = &cfg.expected_key {
        let token = [0xABu8; 20];
        let auth_req = Packet::auth(AUTH_TOKEN, Bytes::copy_from_slice(&token), false);
        writer.write_packet(&auth_req).await.map_err(|_| ())?;
        writer.flush().await.map_err(|_| ())?;

        let sig_pkt = reader.read_packet().await.map_err(|_| ())?;
        if sig_pkt.header.command != Command::Auth || sig_pkt.header.arg0 != AUTH_SIGNATURE {
            return Err(());
        }
        if !key.verify_token(&token, &sig_pkt.payload) {
            return Err(());
        }
    }

    // 3. Reply with device CNXN
    let features = if cfg.enable_delayed_ack {
        "shell_v2,cmd,delayed_ack"
    } else {
        "shell_v2,cmd"
    };
    let banner = format!(
        "device::ro.product.name=mock;ro.product.model=MockPhone;ro.product.device=mock;features={features}\0"
    );
    let reply = Packet::cnxn(A_VERSION_SKIP_CHECKSUM, max_payload, banner.into_bytes());
    writer.write_packet(&reply).await.map_err(|_| ())?;
    writer.flush().await.map_err(|_| ())?;

    let (tx_q, mut tx_rx) = mpsc::channel::<Packet>(4096);
    let link_delay = cfg.simulated_link_delay;
    tokio::spawn(async move {
        while let Some(pkt) = tx_rx.recv().await {
            if !link_delay.is_zero() && pkt.header.command == Command::Okay {
                tokio::time::sleep(link_delay).await;
            }
            if writer.write_packet(&pkt).await.is_err() {
                break;
            }
            if tx_rx.is_empty() && writer.flush().await.is_err() {
                break;
            }
        }
    });

    let next_id = Arc::new(AtomicU32::new(100));
    let streams: Arc<Mutex<HashMap<u32, Arc<MockStreamState>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let pending_reverse_opens: PendingReverseOpens = Arc::new(Mutex::new(HashMap::new()));
    // remote_wire -> (local_wire, listener_abort_handle)
    let reverse_listeners: ReverseListeners = Arc::new(Mutex::new(HashMap::new()));

    loop {
        let pkt = match reader.read_packet().await {
            Ok(p) => p,
            Err(_) => break,
        };
        match pkt.header.command {
            Command::Open => {
                let peer_id = pkt.header.arg0;
                let peer_ack = pkt.header.arg1;
                let dest = pkt.open_destination();
                let local_id = next_id.fetch_add(1, Ordering::Relaxed);

                if let Some(cmd) = dest.strip_prefix("shell,v2,raw:") {
                    let ack = if delayed_ack {
                        Some(INITIAL_DELAYED_ACK_BYTES)
                    } else {
                        None
                    };
                    let _ = tx_q.send(Packet::okay(local_id, peer_id, ack, true)).await;
                    let out = if let Some(rest) = cmd.strip_prefix("echo ") {
                        format!("{rest}\n")
                    } else {
                        format!("mock-shell:{cmd}\n")
                    };
                    let mut payload = Vec::new();
                    let stdout_hdr = adb_proto::encode_shell_header(
                        adb_proto::ShellPacketId::Stdout,
                        out.len() as u32,
                    );
                    payload.extend_from_slice(&stdout_hdr);
                    payload.extend_from_slice(out.as_bytes());

                    let exit_hdr =
                        adb_proto::encode_shell_header(adb_proto::ShellPacketId::Exit, 1);
                    payload.extend_from_slice(&exit_hdr);
                    payload.push(0u8); // exit code 0

                    let _ = tx_q
                        .send(Packet::wrte(local_id, peer_id, Bytes::from(payload), true))
                        .await;
                    let _ = tx_q.send(Packet::clse(local_id, peer_id)).await;
                } else if let Some(cmd) = dest.strip_prefix("shell:") {
                    let ack = if delayed_ack {
                        Some(INITIAL_DELAYED_ACK_BYTES)
                    } else {
                        None
                    };
                    let _ = tx_q.send(Packet::okay(local_id, peer_id, ack, true)).await;
                    let out = if let Some(rest) = cmd.strip_prefix("echo ") {
                        format!("{rest}\n")
                    } else {
                        format!("mock-shell:{cmd}\n")
                    };
                    let _ = tx_q
                        .send(Packet::wrte(local_id, peer_id, Bytes::from(out), true))
                        .await;
                    let _ = tx_q.send(Packet::clse(local_id, peer_id)).await;
                } else if let Some(port_str) = dest.strip_prefix("tcp:") {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if let Ok(tcp) = TcpStream::connect(("127.0.0.1", port)).await {
                            let _ = tcp.set_nodelay(true);
                            let (data_tx, data_rx) = mpsc::unbounded_channel::<Bytes>();
                            let state = Arc::new(MockStreamState {
                                peer_id,
                                delayed_ack,
                                send_credit: AtomicU32::new(if delayed_ack { peer_ack } else { 1 }),
                                send_notify: Notify::new(),
                                data_tx,
                            });
                            streams.lock().await.insert(local_id, state.clone());
                            let ack = if delayed_ack {
                                Some(INITIAL_DELAYED_ACK_BYTES)
                            } else {
                                None
                            };
                            let _ = tx_q.send(Packet::okay(local_id, peer_id, ack, true)).await;

                            spawn_mock_tcp_pump(
                                tcp,
                                local_id,
                                peer_id,
                                delayed_ack,
                                max_payload,
                                state,
                                data_rx,
                                tx_q.clone(),
                                streams.clone(),
                            );
                        } else {
                            let _ = tx_q.send(Packet::clse(0, peer_id)).await;
                        }
                    } else {
                        let _ = tx_q.send(Packet::clse(0, peer_id)).await;
                    }
                } else if dest.starts_with("reverse:") {
                    let ack = if delayed_ack {
                        Some(INITIAL_DELAYED_ACK_BYTES)
                    } else {
                        None
                    };
                    let _ = tx_q.send(Packet::okay(local_id, peer_id, ack, true)).await;

                    let response = handle_mock_reverse(
                        &dest,
                        delayed_ack,
                        max_payload,
                        &next_id,
                        &tx_q,
                        &streams,
                        &pending_reverse_opens,
                        &reverse_listeners,
                    )
                    .await;
                    let _ = tx_q
                        .send(Packet::wrte(local_id, peer_id, Bytes::from(response), true))
                        .await;
                    let _ = tx_q.send(Packet::clse(local_id, peer_id)).await;
                } else {
                    let _ = tx_q.send(Packet::clse(0, peer_id)).await;
                }
            }
            Command::Okay => {
                let peer_id = pkt.header.arg0;
                let local_id = pkt.header.arg1;
                let ack = pkt.okay_ack_bytes();
                if let Some(reply) = pending_reverse_opens.lock().await.remove(&local_id) {
                    let _ = reply.send(Ok((peer_id, ack.unwrap_or(0))));
                } else if let Some(st) = streams.lock().await.get(&local_id).cloned() {
                    if st.delayed_ack {
                        if let Some(n) = ack {
                            st.send_credit.fetch_add(n, Ordering::Release);
                            st.send_notify.notify_waiters();
                        }
                    } else {
                        st.send_credit.store(1, Ordering::Release);
                        st.send_notify.notify_waiters();
                    }
                }
            }
            Command::Wrte => {
                let local_id = pkt.header.arg1;
                if let Some(st) = streams.lock().await.get(&local_id).cloned() {
                    let len = pkt.payload.len() as u32;
                    let _ = st.data_tx.send(pkt.payload);
                    if st.delayed_ack {
                        let _ = tx_q
                            .send(Packet::okay(local_id, st.peer_id, Some(len), true))
                            .await;
                    } else {
                        let _ = tx_q
                            .send(Packet::okay(local_id, st.peer_id, None, true))
                            .await;
                    }
                }
            }
            Command::Clse => {
                let local_id = pkt.header.arg1;
                if let Some(reply) = pending_reverse_opens.lock().await.remove(&local_id) {
                    let _ = reply.send(Err(()));
                }
                streams.lock().await.remove(&local_id);
            }
            _ => {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_mock_reverse(
    dest: &str,
    delayed_ack: bool,
    max_payload: u32,
    next_id: &Arc<AtomicU32>,
    tx_q: &mpsc::Sender<Packet>,
    streams: &Arc<Mutex<HashMap<u32, Arc<MockStreamState>>>>,
    pending_opens: &PendingReverseOpens,
    listeners: &ReverseListeners,
) -> Vec<u8> {
    if let Some(rest) = dest.strip_prefix("reverse:forward:") {
        let pair = rest.strip_prefix("norebind:").unwrap_or(rest);
        let Some((remote_raw, local_raw)) = pair.split_once(';') else {
            return b"FAIL0008bad spec".to_vec();
        };
        let Some(port_str) = remote_raw.strip_prefix("tcp:") else {
            return b"FAIL0008bad port".to_vec();
        };
        let Ok(port) = port_str.parse::<u16>() else {
            return b"FAIL0008bad port".to_vec();
        };

        let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await else {
            return b"FAIL000bbind failed".to_vec();
        };
        let bound_port = listener.local_addr().unwrap().port();
        let bound_remote = format!("tcp:{bound_port}");
        let local_target = local_raw.to_string();

        let next_id = next_id.clone();
        let tx_q = tx_q.clone();
        let streams = streams.clone();
        let pending_opens = pending_opens.clone();
        let target_for_task = local_target.clone();

        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = tcp.set_nodelay(true);
                let local_id = next_id.fetch_add(1, Ordering::Relaxed);
                let (rep_tx, rep_rx) = tokio::sync::oneshot::channel();
                pending_opens.lock().await.insert(local_id, rep_tx);
                let init_ack = if delayed_ack {
                    INITIAL_DELAYED_ACK_BYTES
                } else {
                    0
                };
                let _ = tx_q
                    .send(Packet::open(local_id, init_ack, &target_for_task, true))
                    .await;
                if let Ok(Ok((peer_id, peer_credit))) = rep_rx.await {
                    let (data_tx, data_rx) = mpsc::unbounded_channel();
                    let state = Arc::new(MockStreamState {
                        peer_id,
                        delayed_ack,
                        send_credit: AtomicU32::new(if delayed_ack { peer_credit } else { 1 }),
                        send_notify: Notify::new(),
                        data_tx,
                    });
                    streams.lock().await.insert(local_id, state.clone());
                    spawn_mock_tcp_pump(
                        tcp,
                        local_id,
                        peer_id,
                        delayed_ack,
                        max_payload,
                        state,
                        data_rx,
                        tx_q.clone(),
                        streams.clone(),
                    );
                }
            }
        });

        listeners
            .lock()
            .await
            .insert(bound_remote, (local_target, handle));

        let mut out = b"OKAY".to_vec();
        if port == 0 {
            let pstr = bound_port.to_string();
            out.extend_from_slice(format!("{:04x}{pstr}", pstr.len()).as_bytes());
        }
        out
    } else if dest == "reverse:list-forward" {
        let map = listeners.lock().await;
        let body: String = map
            .iter()
            .map(|(rem, (loc, _))| format!("(reverse) {rem} {loc}\n"))
            .collect();
        format!("OKAY{:04x}{body}", body.len()).into_bytes()
    } else if let Some(rem) = dest.strip_prefix("reverse:killforward:") {
        if let Some((_, h)) = listeners.lock().await.remove(rem) {
            h.abort();
        }
        b"OKAY".to_vec()
    } else if dest == "reverse:killforward-all" {
        for (_, (_, h)) in listeners.lock().await.drain() {
            h.abort();
        }
        b"OKAY".to_vec()
    } else {
        b"FAIL000bunsupported".to_vec()
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_mock_tcp_pump(
    tcp: TcpStream,
    local_id: u32,
    peer_id: u32,
    delayed_ack: bool,
    max_payload: u32,
    state: Arc<MockStreamState>,
    mut data_rx: mpsc::UnboundedReceiver<Bytes>,
    tx_q: mpsc::Sender<Packet>,
    streams: Arc<Mutex<HashMap<u32, Arc<MockStreamState>>>>,
) {
    let (mut tcp_r, mut tcp_w) = tcp.into_split();

    tokio::spawn(async move {
        while let Some(chunk) = data_rx.recv().await {
            if tcp_w.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = tcp_w.shutdown().await;
    });

    tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(256 * 1024);
        loop {
            if buf.capacity() < 128 * 1024 {
                buf.reserve(256 * 1024);
            }
            match tcp_r.read_buf(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let mut data = buf.split().freeze();
                    while !data.is_empty() {
                        let allowed = loop {
                            let cur = state.send_credit.load(Ordering::Acquire);
                            if cur > 0 {
                                if delayed_ack {
                                    let take = (data.len() as u32).min(cur).min(max_payload);
                                    if state
                                        .send_credit
                                        .compare_exchange_weak(
                                            cur,
                                            cur - take,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        )
                                        .is_ok()
                                    {
                                        break take as usize;
                                    }
                                } else if state
                                    .send_credit
                                    .compare_exchange_weak(
                                        cur,
                                        0,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    break (data.len() as u32).min(max_payload) as usize;
                                }
                            } else {
                                state.send_notify.notified().await;
                            }
                        };
                        let chunk = data.split_to(allowed);
                        if tx_q
                            .send(Packet::wrte(local_id, peer_id, chunk, true))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
        streams.lock().await.remove(&local_id);
        let _ = tx_q.send(Packet::clse(local_id, peer_id)).await;
    });
}

struct EchoServerGuard {
    task: tokio::task::JoinHandle<()>,
    conns: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl Drop for EchoServerGuard {
    fn drop(&mut self) {
        self.task.abort();
        if let Ok(mut conns) = self.conns.lock() {
            for h in conns.drain(..) {
                h.abort();
            }
        }
    }
}

/// Spawn a fast TCP echo server on an ephemeral localhost port.
async fn spawn_echo_server() -> (u16, EchoServerGuard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let conns = Arc::new(std::sync::Mutex::new(Vec::new()));
    let conns_accept = conns.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            let h = tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            if let Ok(mut list) = conns_accept.lock() {
                list.push(h);
            }
        }
    });
    (port, EchoServerGuard { task, conns })
}

struct TestServerGuard(tokio::task::JoinHandle<()>);
impl Drop for TestServerGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn start_test_host_server(
    cfg: HandshakeConfig,
) -> (u16, Arc<DeviceManager>, TestServerGuard) {
    let manager = Arc::new(DeviceManager::new(cfg));
    let (server, listener) = AdbServer::bind("127.0.0.1:0", manager.clone())
        .await
        .unwrap();
    let port = server.local_addr().port();
    let task = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    (port, manager, TestServerGuard(task))
}

static BENCHMARK_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn rsa_auth_handshake_and_devices_listing() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let key = Arc::new(AdbKeyPair::generate().unwrap());
    let adbd = MockAdbd::start(MockAdbdConfig {
        expected_key: Some(key.clone()),
        ..Default::default()
    })
    .await;

    let cfg = HandshakeConfig {
        keypair: Some(key),
        ..Default::default()
    };
    let (server_port, _mgr, _srv) = start_test_host_server(cfg).await;
    let client = HostClient::new("127.0.0.1", server_port);

    let conn_msg = client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();
    assert!(conn_msg.contains("connected to"), "got: {conn_msg}");

    let devs = client.host_query("host:devices").await.unwrap();
    assert!(devs.contains(&format!("{}\tdevice", adbd.addr)), "got: {devs}");

    let devs_l = client.host_query("host:devices-l").await.unwrap();
    assert!(devs_l.contains("model:MockPhone"), "got: {devs_l}");
}

#[tokio::test]
async fn forward_end_to_end_concurrent_streams_and_rules() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (echo_port, _echo) = spawn_echo_server().await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();

    // Create forward with ephemeral local port tcp:0
    let bound_port: u16 = client
        .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();
    assert!(bound_port > 0);

    // Check list-forward
    let list = client.host_query("host:list-forward").await.unwrap();
    assert!(
        list.contains(&format!("tcp:{bound_port} tcp:{echo_port}")),
        "list={list}"
    );

    // Check norebind rejects duplicate local port
    let dup = client
        .forward_command(
            &format!("host:forward:norebind:tcp:{bound_port};tcp:{echo_port}"),
            false,
        )
        .await;
    assert!(dup.is_err(), "expected norebind to fail");

    // Pump 4 concurrent connections x 2 MiB each through forward!
    let mut handles = Vec::new();
    for i in 0..4u8 {
        handles.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
            let _ = tcp.set_nodelay(true);
            let payload: Vec<u8> = (0..(2 * 1024 * 1024))
                .map(|j| (j as u8).wrapping_add(i))
                .collect();
            let expected = payload.clone();

            let (mut r, mut w) = tcp.into_split();
            let writer = tokio::spawn(async move {
                w.write_all(&payload).await.unwrap();
                w
            });
            let mut received = vec![0u8; expected.len()];
            r.read_exact(&mut received).await.unwrap();
            let mut w = writer.await.unwrap();
            let _ = w.shutdown().await;
            assert_eq!(received, expected);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // Remove forward
    client
        .forward_command(&format!("host:killforward:tcp:{bound_port}"), false)
        .await
        .unwrap();
    let list_after = client.host_query("host:list-forward").await.unwrap();
    assert!(list_after.is_empty(), "expected empty list, got {list_after}");
}

#[tokio::test]
async fn reverse_end_to_end_and_unauthorized_open_rejected() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (host_echo_port, _echo) = spawn_echo_server().await;
    let (server_port, mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();

    // Register reverse: device tcp:0 -> host tcp:<host_echo_port>
    let device_port: u16 = client
        .reverse_command(
            &TransportTarget::Any,
            &format!("reverse:forward:tcp:0;tcp:{host_echo_port}"),
            true,
        )
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();
    assert!(device_port > 0);

    // Verify host ReverseRegistry authorized the target
    let dev = mgr.resolve_device(&TransportTarget::Any).await.unwrap();
    assert!(
        dev.reverse_registry
            .is_allowed(&format!("tcp:{host_echo_port}"))
            .await
    );
    assert!(!dev.reverse_registry.is_allowed("tcp:9999").await);

    // Connect to the "device" reverse listener -> adbd OPENs host -> radb connects to host_echo_port!
    let tcp = TcpStream::connect(("127.0.0.1", device_port)).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let payload = vec![0x5Au8; 4 * 1024 * 1024]; // 4 MiB roundtrip
    let expected = payload.clone();
    let (mut r, mut w) = tcp.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&payload).await.unwrap();
        w
    });
    let mut got = vec![0u8; expected.len()];
    r.read_exact(&mut got).await.unwrap();
    let mut w = writer.await.unwrap();
    let _ = w.shutdown().await;
    assert_eq!(got, expected);

    // Kill reverse rule
    client
        .reverse_command(
            &TransportTarget::Any,
            &format!("reverse:killforward:tcp:{device_port}"),
            false,
        )
        .await
        .unwrap();
    assert!(
        !dev.reverse_registry
            .is_allowed(&format!("tcp:{host_echo_port}"))
            .await
    );
}

#[tokio::test]
async fn official_adb_cli_drop_in_compatibility() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    // Only run if `/usr/bin/adb` exists on the machine.
    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (echo_port, _echo) = spawn_echo_server().await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let port_str = server_port.to_string();

    // 1. Official `adb -P <port> connect`
    let out = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "connect", &adbd.addr.to_string()])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "adb connect failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Official `adb -P <port> devices`
    let out = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "devices"])
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "adb devices stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains(&adbd.addr.to_string()), "stdout={stdout}");

    // 3. Official `adb -P <port> forward tcp:0 tcp:<echo_port>`
    let out = tokio::process::Command::new("/usr/bin/adb")
        .args([
            "-P",
            &port_str,
            "forward",
            "tcp:0",
            &format!("tcp:{echo_port}"),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "adb forward failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let fwd_port: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();

    // Verify actual data passes through the port forwarded by official `adb` CLI!
    let mut tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    tcp.write_all(b"hello-from-official-adb").await.unwrap();
    let mut reply = [0u8; 23];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-from-official-adb");

    // 4. Official `adb -P <port> reverse tcp:0 tcp:<echo_port>`
    let out = tokio::process::Command::new("/usr/bin/adb")
        .args([
            "-P",
            &port_str,
            "reverse",
            "tcp:0",
            &format!("tcp:{echo_port}"),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "adb reverse failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rev_port: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
    let mut rtcp = TcpStream::connect(("127.0.0.1", rev_port)).await.unwrap();
    rtcp.write_all(b"reverse-via-official-adb").await.unwrap();
    let mut rreply = [0u8; 24];
    rtcp.read_exact(&mut rreply).await.unwrap();
    assert_eq!(&rreply, b"reverse-via-official-adb");
}

#[tokio::test]
async fn benchmark_delayed_ack_vs_legacy_stop_and_wait() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    const TOTAL_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

    async fn measure(enable_delayed_ack: bool, max_payload: u32, link_delay: Duration) -> f64 {
        let adbd = MockAdbd::start(MockAdbdConfig {
            enable_delayed_ack,
            max_payload,
            expected_key: None,
            simulated_link_delay: link_delay,
        })
        .await;
        let (echo_port, _echo) = spawn_echo_server().await;
        let cfg = HandshakeConfig {
            enable_delayed_ack,
            max_payload,
            ..Default::default()
        };
        let (server_port, _mgr, _srv) = start_test_host_server(cfg).await;
        let client = HostClient::new("127.0.0.1", server_port);

        client
            .host_query(&format!("host:connect:{}", adbd.addr))
            .await
            .unwrap();
        let fwd_port: u16 = client
            .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
            .await
            .unwrap()
            .unwrap()
            .parse()
            .unwrap();

        let tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let payload = vec![0x33u8; TOTAL_BYTES];
        let (mut r, mut w) = tcp.into_split();

        let start = Instant::now();
        let writer = tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
            w
        });
        let mut read_total = 0usize;
        let mut buf = vec![0u8; 256 * 1024];
        while read_total < TOTAL_BYTES {
            let n = r.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF at {read_total}/{TOTAL_BYTES}");
            read_total += n;
        }
        let secs = start.elapsed().as_secs_f64();
        let mut w = writer.await.unwrap();
        let _ = w.shutdown().await;
        let _ = client.kill_server().await;
        assert_eq!(read_total, TOTAL_BYTES);
        (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / secs
    }

    // With 1ms simulated USB/device RTT and 64 KiB packets:
    let legacy_mbps = measure(false, 64 * 1024, Duration::from_millis(1)).await;
    let dack_mbps = measure(true, MAX_PAYLOAD, Duration::from_millis(1)).await;

    eprintln!(
        "\n[BENCH 8 MiB echo @ 1ms RTT] legacy stop-and-wait (64KiB): {:.1} MiB/s | delayed_ack (1MiB): {:.1} MiB/s ({:.1}x faster)",
        legacy_mbps,
        dack_mbps,
        dack_mbps / legacy_mbps
    );
    assert!(
        dack_mbps > legacy_mbps * 2.0,
        "expected delayed_ack ({dack_mbps:.1} MiB/s) to significantly outperform legacy ({legacy_mbps:.1} MiB/s)"
    );
}

#[tokio::test]
async fn benchmark_three_kpis_throughput_latency_and_concurrency() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (echo_port, _echo) = spawn_echo_server().await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();
    let fwd_port: u16 = client
        .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();

    // --- KPI 1: Bulk Throughput (32 MiB) ---
    const BULK_BYTES: usize = 32 * 1024 * 1024;
    let bulk_mbps = {
        let tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let payload = vec![0x77u8; BULK_BYTES];
        let (mut r, mut w) = tcp.into_split();

        let start = Instant::now();
        let writer = tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
            w
        });
        let mut got = 0usize;
        let mut buf = vec![0u8; 256 * 1024];
        while got < BULK_BYTES {
            let n = r.read(&mut buf).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        let secs = start.elapsed().as_secs_f64();
        let mut w = writer.await.unwrap();
        let _ = w.shutdown().await;
        (BULK_BYTES as f64 / (1024.0 * 1024.0)) / secs
    };

    // --- KPI 2: Request/Response Latency (500 x 64-byte ping-pong) ---
    let mut idle_latencies_us = Vec::with_capacity(500);
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let req = [0x41u8; 64];
        let mut resp = [0u8; 64];
        // Warmup
        for _ in 0..10 {
            tcp.write_all(&req).await.unwrap();
            tcp.read_exact(&mut resp).await.unwrap();
        }
        for _ in 0..500 {
            let t0 = Instant::now();
            tcp.write_all(&req).await.unwrap();
            tcp.read_exact(&mut resp).await.unwrap();
            idle_latencies_us.push(t0.elapsed().as_micros() as u64);
        }
    }
    idle_latencies_us.sort_unstable();
    let idle_p50 = idle_latencies_us[idle_latencies_us.len() / 2];
    let idle_p99 = idle_latencies_us[(idle_latencies_us.len() * 99) / 100];

    // --- KPI 3a: Multi-connection Aggregate Throughput (8 concurrent streams x 4 MiB) ---
    let conc_mbps = {
        const STREAMS: usize = 8;
        const PER_STREAM: usize = 4 * 1024 * 1024;
        let start = Instant::now();
        let mut handles = Vec::with_capacity(STREAMS);
        for _ in 0..STREAMS {
            handles.push(tokio::spawn(async move {
                let tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
                let _ = tcp.set_nodelay(true);
                let payload = vec![0x99u8; PER_STREAM];
                let (mut r, mut w) = tcp.into_split();
                let writer = tokio::spawn(async move {
                    w.write_all(&payload).await.unwrap();
                    w
                });
                let mut got = 0usize;
                let mut buf = vec![0u8; 256 * 1024];
                while got < PER_STREAM {
                    let n = r.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    got += n;
                }
                let mut w = writer.await.unwrap();
                let _ = w.shutdown().await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let secs = start.elapsed().as_secs_f64();
        ((STREAMS * PER_STREAM) as f64 / (1024.0 * 1024.0)) / secs
    };

    // --- KPI 3b: RPC Latency UNDER Heavy Bulk Load (2 saturating bulk streams + 1 RPC stream) ---
    let stop_bulk = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut bulk_handles = Vec::new();
    for _ in 0..2 {
        let stop = stop_bulk.clone();
        let handle = tokio::spawn(async move {
            let tcp = match TcpStream::connect(("127.0.0.1", fwd_port)).await {
                Ok(s) => s,
                Err(_) => return,
            };
            let _ = tcp.set_nodelay(true);
            let (mut r, mut w) = tcp.into_split();
            let stop_w = stop.clone();
            let wt = tokio::spawn(async move {
                let chunk = vec![0x55u8; 128 * 1024];
                while !stop_w.load(Ordering::Relaxed) {
                    if w.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            });
            let mut buf = vec![0u8; 128 * 1024];
            while !stop.load(Ordering::Relaxed) {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            wt.abort();
        });
        bulk_handles.push(handle);
    }
    // Give bulk streams 20ms to saturate the link
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut loaded_latencies_us = Vec::with_capacity(200);
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let req = [0x42u8; 64];
        let mut resp = [0u8; 64];
        for _ in 0..200 {
            let t0 = Instant::now();
            tcp.write_all(&req).await.unwrap();
            tcp.read_exact(&mut resp).await.unwrap();
            loaded_latencies_us.push(t0.elapsed().as_micros() as u64);
        }
    }
    stop_bulk.store(true, Ordering::Relaxed);
    for h in bulk_handles {
        h.abort();
    }

    loaded_latencies_us.sort_unstable();
    let loaded_p50 = loaded_latencies_us[loaded_latencies_us.len() / 2];
    let loaded_p99 = loaded_latencies_us[(loaded_latencies_us.len() * 99) / 100];

    eprintln!(
        "\n=== [3-KPI BENCHMARK SUMMARY (radb release/loopback)] ===\n\
         1. Bulk Throughput (32 MiB single stream)      : {:.1} MiB/s\n\
         2. RPC Latency (64B idle, 500 ops)             : p50 = {} µs | p99 = {} µs\n\
         3a. Multi-conn Throughput (8 x 4 MiB)          : {:.1} MiB/s\n\
         3b. RPC Latency UNDER 2x Bulk Load (200 ops)   : p50 = {} µs | p99 = {} µs",
        bulk_mbps, idle_p50, idle_p99, conc_mbps, loaded_p50, loaded_p99
    );

    assert!(bulk_mbps > 50.0, "expected high bulk throughput, got {bulk_mbps:.1} MiB/s");
    assert!(
        loaded_p99 < 500_000,
        "expected bounded loaded p99 (<500ms for FIFO mock adbd return path), got {loaded_p99} µs"
    );
}

#[tokio::test]
async fn shell_v2_execution_and_exit_code() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();

    let exit_code = client
        .run_shell_v2(&TransportTarget::Any, "echo hello-v2")
        .await
        .unwrap();
    assert_eq!(exit_code, 0);
}

#[tokio::test]
async fn test_adversarial_smartsocket_fuzzing() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    // 1. Invalid length prefix (non-hex characters)
    {
        let mut s = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
        s.write_all(b"ZZZZ").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "server should close connection on invalid hex length");
    }

    // 2. Truncated payload (claims 5 bytes, closes immediately)
    {
        let mut s = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
        s.write_all(b"0005").await.unwrap();
        drop(s);
    }

    // 3. Unknown host command
    {
        let mut s = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
        adb_proto::write_protocol_string(&mut s, "host:malicious_unknown_cmd")
            .await
            .unwrap();
        let status = adb_proto::read_status(&mut s).await;
        assert!(status.is_err(), "unknown command must return FAIL");
    }

    // 4. Device service request without selecting a transport
    {
        let mut s = TcpStream::connect(("127.0.0.1", server_port)).await.unwrap();
        adb_proto::write_protocol_string(&mut s, "shell:ls")
            .await
            .unwrap();
        let status = adb_proto::read_status(&mut s).await;
        assert!(status.is_err(), "must fail without device transport");
    }

    // 5. Verify server is completely healthy and responding
    let ver = client.host_query("host:version").await.unwrap();
    assert_eq!(ver, "0029");
}

#[tokio::test]
async fn test_adversarial_forward_bad_specs() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();

    // 1. Invalid local port string
    let res = client
        .forward_command("host:forward:tcp:invalid;tcp:8080", false)
        .await;
    assert!(res.is_err(), "invalid local spec must fail");

    // 2. Empty local filesystem path
    let res2 = client
        .forward_command("host:forward:localfilesystem:;tcp:8080", false)
        .await;
    assert!(res2.is_err(), "empty localfilesystem path must fail");

    // 3. Verify server state remains healthy
    let devs = client.host_query("host:devices").await.unwrap();
    assert!(devs.contains(&adbd.addr.to_string()));
}

#[tokio::test]
async fn test_track_devices_long_polling_event_stream() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);

    // 1. Open track-devices stream before any devices are connected
    let mut tracker = client.track_devices(false).await.unwrap();

    // 2. Initial snapshot must be empty
    let initial = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    assert!(initial.is_empty(), "initial snapshot must be empty: {initial:?}");

    // 3. Start a mock adbd and connect it
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let connect_resp = client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();
    assert!(connect_resp.contains("connected to"));

    // 4. Like AOSP, the transport is listed `offline` while its handshake runs, then `device`.
    let first = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    assert!(
        first.contains(&adbd.addr.to_string()),
        "first update should contain {}: {first:?}",
        adbd.addr
    );
    let mut update1 = first;
    while !update1.contains("\tdevice") {
        assert!(update1.contains("\toffline"), "unexpected state: {update1:?}");
        update1 = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    }
    assert!(update1.contains(&adbd.addr.to_string()));

    // 5. Disconnect the device
    let disconnect_resp = client
        .host_query(&format!("host:disconnect:{}", adbd.addr))
        .await
        .unwrap();
    assert!(disconnect_resp.contains("disconnected"));

    // 6. Tracker must receive empty snapshot
    let update2 = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    assert!(
        update2.is_empty(),
        "update2 should be empty after disconnect: {update2:?}"
    );
}


/// AOSP `kick_transport` closes every socket of the transport: a `disconnect` must tear down the
/// device link even while a client stream on it (e.g. Android Studio's `track-jdwp`) is open.
#[tokio::test]
async fn disconnect_closes_device_link_with_open_client_stream() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let adbd = MockAdbd::start(MockAdbdConfig::default()).await;
    let (echo_port, _echo) = spawn_echo_server().await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);
    client
        .host_query(&format!("host:connect:{}", adbd.addr))
        .await
        .unwrap();
    let target = TransportTarget::Serial(adbd.addr.to_string());
    let mut s = client
        .open_device_service(&target, &format!("tcp:{echo_port}"))
        .await
        .unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    let resp = client
        .host_query(&format!("host:disconnect:{}", adbd.addr))
        .await
        .unwrap();
    assert!(resp.contains("disconnected"), "{resp}");

    let mut rest = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest)).await;
    assert!(r.is_ok(), "client stream still open after disconnect");
}

/// AOSP keeps an `unauthorized` transport (public key offered) until the device approves or the
/// link closes — no approval deadline — and a fresh `AUTH(TOKEN)` while waiting just re-offers
/// the public key instead of dropping the transport.
#[tokio::test]
async fn unauthorized_transport_waits_for_approval_and_reoffers_public_key() {
    use adb_host::device::{ConnectOutcome, DeviceKind, DeviceSession};
    use adb_proto::AUTH_RSAPUBLICKEY;
    use adb_transport::{PacketReader, PacketWriter};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (approve_tx, approve_rx) = tokio::sync::oneshot::channel::<()>();
    let fake = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (mut r, mut w) = from_tcp_stream(s);
        assert_eq!(r.read_packet().await.unwrap().header.command, Command::Cnxn);
        let token = Packet::auth(AUTH_TOKEN, Bytes::copy_from_slice(&[0x5A; 20]), false);
        // Reject every signature until the host offers its public key.
        loop {
            w.write_packet(&token).await.unwrap();
            w.flush().await.unwrap();
            let p = r.read_packet().await.unwrap();
            assert_eq!(p.header.command, Command::Auth);
            if p.header.arg0 == AUTH_RSAPUBLICKEY {
                break;
            }
        }
        // While the user dialog is up, a new token must be answered with the public key again.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        w.write_packet(&token).await.unwrap();
        w.flush().await.unwrap();
        let p = r.read_packet().await.unwrap();
        assert_eq!((p.header.command, p.header.arg0), (Command::Auth, AUTH_RSAPUBLICKEY));
        approve_rx.await.unwrap();
        let banner = "device::ro.product.name=mock;features=shell_v2\0";
        w.write_packet(&Packet::cnxn(A_VERSION_SKIP_CHECKSUM, MAX_PAYLOAD, banner.as_bytes().to_vec()))
            .await
            .unwrap();
        w.flush().await.unwrap();
        // Keep the link open until the host side is done.
        let _ = r.read_packet().await;
    });

    let (r, w) = from_tcp_stream(TcpStream::connect(addr).await.unwrap());
    let cfg = HandshakeConfig {
        keypair: Some(Arc::new(AdbKeyPair::generate().unwrap())),
        enable_tls: false,
        handshake_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let outcome = DeviceSession::connect_or_pending(
        addr.to_string(),
        1,
        DeviceKind::Local,
        None,
        PacketReader::Tcp(r),
        PacketWriter::Tcp(w),
        cfg,
    )
    .await
    .unwrap();
    let ConnectOutcome::PendingApproval(pending) = outcome else {
        panic!("expected a pending approval");
    };
    // Still waiting well past the handshake timeout; approve afterwards.
    tokio::time::sleep(Duration::from_secs(4)).await;
    approve_tx.send(()).unwrap();
    let (sess, _rx) = tokio::time::timeout(Duration::from_secs(5), pending.wait())
        .await
        .expect("approval must complete")
        .expect("device approved");
    assert!(sess.is_alive());
    sess.shutdown();
    fake.abort();
}

/// AOSP `remove_listener` ignores the transport: `adb -s B forward --remove` removes a listener
/// created for device A.
#[tokio::test]
async fn killforward_ignores_selected_transport_like_aosp() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let a = MockAdbd::start(MockAdbdConfig::default()).await;
    let b = MockAdbd::start(MockAdbdConfig::default()).await;
    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);
    for d in [&a, &b] {
        let r = client.host_query(&format!("host:connect:{}", d.addr)).await.unwrap();
        assert!(r.contains("connected to"), "{r}");
    }
    let port: u16 = client
        .forward_command(&format!("host-serial:{}:forward:tcp:0;tcp:1234", a.addr), true)
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();
    client
        .forward_command(&format!("host-serial:{}:killforward:tcp:{port}", b.addr), false)
        .await
        .unwrap();
    let list = client.host_query("host:list-forward").await.unwrap();
    assert!(list.is_empty(), "{list}");
}

/// `host:reconnect` of a `localfilesystem:` transport must redial the same unix socket (it used
/// to be treated as `host:port` and the transport just vanished).
#[cfg(unix)]
#[tokio::test]
async fn reconnect_localfilesystem_transport_redials_same_spec() {
    let _bench_lock = BENCHMARK_MUTEX.lock().await;
    let dir = std::env::temp_dir().join(format!("radb-lfs-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("adbd.sock");
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let accepts = Arc::new(AtomicU32::new(0));
    let acc = accepts.clone();
    let fake = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            acc.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = adb_transport::unix::from_unix_stream(s);
                if r.read_packet().await.is_err() {
                    return;
                }
                let banner = "device::ro.product.name=mock;features=shell_v2\0";
                let pkt = Packet::cnxn(A_VERSION_SKIP_CHECKSUM, MAX_PAYLOAD, banner.as_bytes().to_vec());
                if w.write_packet(&pkt).await.is_err() || w.flush().await.is_err() {
                    return;
                }
                while r.read_packet().await.is_ok() {}
            });
        }
    });

    let (server_port, _mgr, _srv) = start_test_host_server(HandshakeConfig::default()).await;
    let client = HostClient::new("127.0.0.1", server_port);
    let name = format!("localfilesystem:{}", path.display());
    let r = client.host_query(&format!("host:connect:{name}")).await.unwrap();
    assert_eq!(r, format!("connected to {name}"));

    let mut s = client.connect(false).await.unwrap();
    adb_proto::write_protocol_string(&mut s, &format!("host-serial:{name}:reconnect"))
        .await
        .unwrap();
    let mut status = [0u8; 4];
    s.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"OKAY");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let devs = client.host_query("host:devices").await.unwrap();
        if accepts.load(Ordering::SeqCst) >= 2 && devs.contains(&format!("{name}\tdevice")) {
            break;
        }
        assert!(Instant::now() < deadline, "not redialed: accepts={accepts:?} devices={devs:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    fake.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// STLS on a `localfilesystem:` (unix socket) transport: like AOSP, whose
/// `FdConnection::DoTlsHandshake` runs TLS over any socket fd, the host answers STLS and
/// completes the mutual TLS handshake over the unix socket, then the CNXN arrives over TLS.
#[cfg(unix)]
#[tokio::test]
async fn stls_on_unix_socket_transport_upgrades_to_tls() {
    use adb_host::device::{ConnectOutcome, DeviceKind, DeviceSession};
    let (host_side, dev_side) = tokio::net::UnixStream::pair().unwrap();
    let fake = tokio::spawn(async move {
        let (mut r, mut w) = adb_transport::unix::from_unix_stream(dev_side);
        assert_eq!(r.read_packet().await.unwrap().header.command, Command::Cnxn);
        w.write_packet(&Packet::stls(adb_proto::A_STLS_VERSION)).await.unwrap();
        w.flush().await.unwrap();
        // AOSP host: `send_tls_request` then the TLS handshake.
        assert_eq!(r.read_packet().await.unwrap().header.command, Command::Stls);
        let stream = adb_transport::into_byte_stream(r, w).unwrap();
        let identity = adb_proto::AdbTlsIdentity::from_keypair(&AdbKeyPair::generate().unwrap()).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(
            adb_proto::make_adb_server_tls_config(&identity, true, true).unwrap(),
        );
        let (mut r, mut w, peer_certs) =
            adb_transport::upgrade_to_tls_server(stream, acceptor).await.unwrap();
        assert_eq!(peer_certs.len(), 1, "the host must present its adb key certificate");
        let banner = "device::ro.product.name=mock;features=shell_v2\0";
        w.write_packet(&Packet::cnxn(A_VERSION_SKIP_CHECKSUM, MAX_PAYLOAD, banner.as_bytes().to_vec()))
            .await
            .unwrap();
        w.flush().await.unwrap();
        // Keep the link open until the host side is done.
        let _ = r.read_packet().await;
    });
    let (r, w) = adb_transport::unix::from_unix_stream(host_side);
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        DeviceSession::connect_or_pending(
            "localfilesystem:/x".into(),
            1,
            DeviceKind::Local,
            None,
            r,
            w,
            HandshakeConfig {
                keypair: Some(Arc::new(AdbKeyPair::generate().unwrap())),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("handshake must not hang")
    .expect("STLS over a unix socket must succeed");
    let ConnectOutcome::Online(sess, _rx) = outcome else {
        panic!("expected the device online");
    };
    assert!(sess.is_alive());
    assert_eq!(sess.banner().properties.get("ro.product.name").map(String::as_str), Some("mock"));
    sess.shutdown();
    tokio::time::timeout(Duration::from_secs(5), fake).await.unwrap().unwrap();
}

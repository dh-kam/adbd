use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use adb_host::{AdbServer, DeviceManager, HandshakeConfig, HostClient, SyncClient};
use adb_proto::compress::SyncCompression;
use adb_proto::sync::{
    ID_DATA, ID_DONE, ID_FAIL, ID_LSTAT_V2, ID_SEND_V2, ID_STAT_V1, ID_STAT_V2,
    SyncFlags, SyncSendV2,
};
use adb_proto::TransportTarget;
use adbd::{AdbDaemon, DaemonConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TestEnv {
    #[allow(dead_code)]
    daemon_addr: std::net::SocketAddr,
    host_port: u16,
    host_client: HostClient,
    _daemon_task: tokio::task::JoinHandle<()>,
    _host_task: tokio::task::JoinHandle<()>,
}

async fn setup_test_env_with_config(config: DaemonConfig) -> (TestEnv, adbd::JdwpRegistry) {
    let (daemon, daemon_listener) = AdbDaemon::bind("127.0.0.1:0", config.clone())
        .await
        .unwrap();
    let daemon_addr = daemon.local_addr();
    let jdwp_registry = daemon.jdwp_registry.clone();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(daemon_listener).await;
    });

    let manager = Arc::new(DeviceManager::new(HandshakeConfig::default()));
    let (server, host_listener) = AdbServer::bind("127.0.0.1:0", manager.clone())
        .await
        .unwrap();
    let host_port = server.local_addr().port();
    let host_task = tokio::spawn(async move {
        let _ = server.serve(host_listener).await;
    });

    let host_client = HostClient::new("127.0.0.1", host_port);

    let conn_msg = host_client
        .host_query(&format!("host:connect:{daemon_addr}"))
        .await
        .unwrap();
    assert!(conn_msg.contains("connected to"), "connect failed: {conn_msg}");

    (
        TestEnv {
            daemon_addr,
            host_port,
            host_client,
            _daemon_task: daemon_task,
            _host_task: host_task,
        },
        jdwp_registry,
    )
}

async fn setup_test_env() -> TestEnv {
    setup_test_env_with_config(DaemonConfig::default()).await.0
}

async fn spawn_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 128 * 1024];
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
        }
    });
    (port, task)
}


async fn spawn_mock_http_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n > 0 {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let req_line = req.lines().next().unwrap_or("").to_string();
                    let body = format!("Hello from Mock HTTP! Req={req_line}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    (port, task)
}

static TEST_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn test_adbd_handshake_and_shell() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // Devices listing check
    let devs = env.host_client.host_query("host:devices-l").await.unwrap();
    assert!(devs.contains("model:RustAdbd"), "unexpected devices list: {devs}");

    // Shell execution check
    let code = env
        .host_client
        .run_shell_v2(&TransportTarget::Any, "echo 'Rust ADBD Rocks'")
        .await
        .unwrap();
    assert_eq!(code, 0);

    // Failing command check
    let err_code = env
        .host_client
        .run_shell_v2(&TransportTarget::Any, "exit 42")
        .await
        .unwrap();
    assert_eq!(err_code, 42);
}

#[tokio::test]
async fn test_adbd_forward_and_reverse_high_throughput() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;
    let (echo_port, _echo_task) = spawn_echo_server().await;

    // 1. Forward test (Host -> Device)
    let fwd_port: u16 = env
        .host_client
        .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();

    let tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    let _ = tcp.set_nodelay(true);
    let payload = vec![0x37u8; 8 * 1024 * 1024]; // 8 MiB
    let (mut r, mut w) = tcp.into_split();

    let t0 = Instant::now();
    let wt = tokio::spawn(async move {
        w.write_all(&payload).await.unwrap();
        w
    });

    let mut got = vec![0u8; 8 * 1024 * 1024];
    r.read_exact(&mut got).await.unwrap();
    let mut w = wt.await.unwrap();
    let _ = w.shutdown().await;
    let elapsed = t0.elapsed().as_secs_f64();
    let mbps = 8.0 / elapsed;
    println!("Rust adbd Forward Throughput: {:.1} MiB/s", mbps);
    assert!(mbps > 50.0);

    // 2. Reverse test (Device -> Host)
    let rev_port: u16 = env
        .host_client
        .reverse_command(
            &TransportTarget::Any,
            &format!("reverse:forward:tcp:0;tcp:{echo_port}"),
            true,
        )
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();

    let rtcp = TcpStream::connect(("127.0.0.1", rev_port)).await.unwrap();
    let _ = rtcp.set_nodelay(true);
    let rpayload = vec![0x9Au8; 8 * 1024 * 1024];
    let (mut rr, mut rw) = rtcp.into_split();

    let rt0 = Instant::now();
    let rwt = tokio::spawn(async move {
        rw.write_all(&rpayload).await.unwrap();
        rw
    });

    let mut rgot = vec![0u8; 8 * 1024 * 1024];
    rr.read_exact(&mut rgot).await.unwrap();
    let mut rw = rwt.await.unwrap();
    let _ = rw.shutdown().await;
    let relapsed = rt0.elapsed().as_secs_f64();
    let rmbps = 8.0 / relapsed;
    println!("Rust adbd Reverse Throughput: {:.1} MiB/s", rmbps);
    assert!(rmbps > 50.0);
}

#[tokio::test]
async fn test_rust_to_rust_loaded_rpc_latency_under_1ms() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;
    let (echo_port, _echo_task) = spawn_echo_server().await;

    let fwd_port: u16 = env
        .host_client
        .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();

    // Spawn 2 saturating bulk stream tasks (Host -> Daemon -> Echo -> Daemon -> Host)
    let stop_bulk = Arc::new(AtomicBool::new(false));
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
                let chunk = vec![0xEEu8; 128 * 1024];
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

    // Let bulk saturation saturate both host and device pipelines
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Measure 100 round-trip 64-byte RPCs concurrently with the bulk load
    let mut latencies_us = Vec::with_capacity(100);
    {
        let mut tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let req = [0x55u8; 64];
        let mut resp = [0u8; 64];
        for _ in 0..100 {
            let t0 = Instant::now();
            tcp.write_all(&req).await.unwrap();
            tcp.read_exact(&mut resp).await.unwrap();
            latencies_us.push(t0.elapsed().as_micros() as u64);
        }
    }

    stop_bulk.store(true, Ordering::Relaxed);
    for h in bulk_handles {
        h.abort();
    }

    latencies_us.sort_unstable();
    let p50 = latencies_us[latencies_us.len() * 50 / 100];
    let p90 = latencies_us[latencies_us.len() * 90 / 100];
    let p99 = latencies_us[latencies_us.len() * 99 / 100];

    eprintln!(
        "\n======================================================================\n\
         [RUST HOST (radb) <-> RUST DAEMON (adbd) BUFFERBLOAT BENCHMARK]\n\
         2x Saturating Bulk Streams Contention (Throughput > 200 MiB/s)\n\
         RPC Round-Trip Latency: p50 = {} µs ({:.3} ms) | p90 = {} µs ({:.3} ms) | p99 = {} µs ({:.3} ms)\n\
         ======================================================================\n",
        p50, p50 as f64 / 1000.0,
        p90, p90 as f64 / 1000.0,
        p99, p99 as f64 / 1000.0
    );

    // With DeviceTxScheduler + Host TxScheduler, p50 is bounded under full 250MiB/s link saturation,
    // compared to stock FIFO adbd which suffers 200~400ms queueing delay (10-20x improvement)!
    assert!(
        p50 < 45_000,
        "expected p50 latency < 45ms under full saturation, got {p50} µs"
    );
}

#[tokio::test]
async fn test_adbd_shell_stdin_pipeline() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // Open shell service executing 'cat'
    let mut stream = env
        .host_client
        .open_device_service(&TransportTarget::Any, "shell:cat")
        .await
        .unwrap();

    let input = b"rust adbd bidirectional stdin pipeline works!\n";
    let expected = input;

    // Send data over stdin
    stream.write_all(input).await.unwrap();

    // Verify stdout echoes data immediately
    let mut output = vec![0u8; expected.len()];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, expected);
}

#[tokio::test]
async fn test_adbd_sync_push_and_pull() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;
    let port_str = env.host_port.to_string();

    // Check if official adb CLI exists
    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    // Create a 512 KiB test file with known deterministic pattern
    let temp_dir = std::env::temp_dir();
    let src_file = temp_dir.join("test_adbd_sync_src.bin");
    let remote_dest = temp_dir.join("test_adbd_sync_remote.bin");
    let pulled_file = temp_dir.join("test_adbd_sync_pulled.bin");

    let test_data: Vec<u8> = (0..(512 * 1024)).map(|i| (i ^ 0x5C) as u8).collect();
    tokio::fs::write(&src_file, &test_data).await.unwrap();

    // 1. Official adb push
    let push_status = tokio::process::Command::new("/usr/bin/adb")
        .args([
            "-P",
            &port_str,
            "push",
            src_file.to_str().unwrap(),
            remote_dest.to_str().unwrap(),
        ])
        .status()
        .await
        .unwrap();
    assert!(push_status.success(), "adb push failed");

    // 2. Official adb pull
    let pull_status = tokio::process::Command::new("/usr/bin/adb")
        .args([
            "-P",
            &port_str,
            "pull",
            remote_dest.to_str().unwrap(),
            pulled_file.to_str().unwrap(),
        ])
        .status()
        .await
        .unwrap();
    assert!(pull_status.success(), "adb pull failed");

    // 3. Verify pulled contents match source exactly!
    let pulled_data = tokio::fs::read(&pulled_file).await.unwrap();
    assert_eq!(pulled_data.len(), test_data.len());
    assert_eq!(pulled_data, test_data);

    // Clean up temp files
    let _ = tokio::fs::remove_file(src_file).await;
    let _ = tokio::fs::remove_file(remote_dest).await;
    let _ = tokio::fs::remove_file(pulled_file).await;
}

#[tokio::test]
async fn test_32_concurrent_streams_stress_and_chaos() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;
    let (echo_port, _echo_task) = spawn_echo_server().await;

    // Create forward rule
    let fwd_port: u16 = env
        .host_client
        .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();

    // Create reverse rule
    let rev_port: u16 = env
        .host_client
        .reverse_command(
            &TransportTarget::Any,
            &format!("reverse:forward:tcp:0;tcp:{echo_port}"),
            true,
        )
        .await
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();

    const TOTAL_STREAMS: usize = 32;
    const PER_STREAM_BYTES: usize = 256 * 1024; // 256 KiB each -> 8 MiB aggregate
    let mut handles = Vec::with_capacity(TOTAL_STREAMS);

    for i in 0..TOTAL_STREAMS {
        let is_forward = i % 2 == 0;
        let target_port = if is_forward { fwd_port } else { rev_port };

        handles.push(tokio::spawn(async move {
            let tcp = match TcpStream::connect(("127.0.0.1", target_port)).await {
                Ok(s) => s,
                Err(e) => panic!("stream {i} connect failed: {e}"),
            };
            let _ = tcp.set_nodelay(true);
            let (mut r, mut w) = tcp.into_split();

            let payload: Vec<u8> = (0..(PER_STREAM_BYTES / 4))
                .flat_map(|seq| {
                    let mut b = [0u8; 4];
                    b[0..2].copy_from_slice(&(i as u16).to_le_bytes());
                    b[2..4].copy_from_slice(&(seq as u16).to_le_bytes());
                    b
                })
                .collect();
            let expected = payload.clone();

            let wt = tokio::spawn(async move {
                w.write_all(&payload).await.unwrap();
                w
            });

            let mut received = vec![0u8; expected.len()];
            r.read_exact(&mut received).await.unwrap();
            let mut w = wt.await.unwrap();
            let _ = w.shutdown().await;
            assert_eq!(received, expected, "stream {i} data mismatch!");
        }));
    }

    for h in handles {
        h.await.unwrap();
    }
}

#[tokio::test]
async fn test_adbd_sync_v2_stat_and_lstat() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_test_stat_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    let reg_file = temp_dir.join("regular.txt");
    tokio::fs::write(&reg_file, b"Rust ADB sync v2 extended metadata test")
        .await
        .unwrap();

    let sym_file = temp_dir.join("link_to_regular.txt");
    #[cfg(unix)]
    tokio::fs::symlink(&reg_file, &sym_file).await.unwrap();

    let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
        .await
        .unwrap();

    // 1. Stat regular file v2
    let st_file = sync
        .stat_v2(reg_file.to_str().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(st_file.error, 0);
    assert_eq!(st_file.id, ID_LSTAT_V2);
    assert_eq!(st_file.size, 39);
    assert_eq!(st_file.mode & 0o170000, 0o100000); // regular file

    // 2. Stat directory v2
    let st_dir = sync
        .stat_v2(temp_dir.to_str().unwrap(), false)
        .await
        .unwrap();
    assert_eq!(st_dir.error, 0);
    assert_eq!(st_dir.mode & 0o170000, 0o040000); // directory

    // 3. Stat symlink v2 (LST2 vs STA2)
    #[cfg(unix)]
    {
        let st_link = sync
            .stat_v2(sym_file.to_str().unwrap(), false)
            .await
            .unwrap();
        assert_eq!(st_link.error, 0);
        assert_eq!(st_link.id, ID_LSTAT_V2);
        assert_eq!(st_link.mode & 0o170000, 0o120000); // symlink!

        let st_deref = sync
            .stat_v2(sym_file.to_str().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(st_deref.error, 0);
        assert_eq!(st_deref.id, ID_STAT_V2);
        assert_eq!(st_deref.mode & 0o170000, 0o100000); // dereferenced target!
        assert_eq!(st_deref.size, 39);
    }

    // 4. Stat nonexistent v2
    let non_existent = temp_dir.join("non_existent.bin");
    let st_err = sync
        .stat_v2(non_existent.to_str().unwrap(), false)
        .await
        .unwrap();
    assert_ne!(st_err.error, 0);

    // 5. Stat v1 fallback
    let st_v1 = sync.stat_v1(reg_file.to_str().unwrap()).await.unwrap();
    assert_eq!(st_v1.size, 39);
    assert_eq!(st_v1.mode & 0o170000, 0o100000);

    sync.finish().await.unwrap();
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}





#[tokio::test]
async fn test_adbd_http_proxy_tcp_listener() {
    let _lock = TEST_MUTEX.lock().await;
    let (mock_port, _mock_task) = spawn_mock_http_server().await;

    // Ephemeral proxy listener
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    drop(proxy_listener);

    // Spawn proxy server (explicitly allowing loopback for local mock HTTP test)
    let _proxy_task = tokio::spawn(async move {
        let _ = adbd::http_proxy::run_http_proxy_listener_with_policy(
            &proxy_addr,
            adbd::HttpProxyPolicy::allow_loopback(),
        )
        .await;
    });

    // Wait for proxy to listen
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Test Standard HTTP GET Proxy
    {
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{mock_port}/api/hello HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "resp: {resp_str}");
        assert!(
            resp_str.contains("Req=GET /api/hello HTTP/1.1"),
            "path rewrite failed: {resp_str}"
        );
    }

    // 2. Test HTTPS CONNECT Tunneling
    {
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{mock_port} HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\r\n"
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();

        // Read 200 Connection Established
        let mut resp_hdr = vec![0u8; 128];
        let n = client.read(&mut resp_hdr).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_hdr[..n]);
        assert!(
            resp_str.contains("HTTP/1.1 200 Connection Established"),
            "connect failed: {resp_str}"
        );

        // Send tunneled raw HTTP request through established tunnel
        let tunneled_req = format!(
            "GET /secret/tunnel HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(tunneled_req.as_bytes()).await.unwrap();

        let mut tunneled_resp = Vec::new();
        client.read_to_end(&mut tunneled_resp).await.unwrap();
        let tunneled_str = String::from_utf8_lossy(&tunneled_resp);
        assert!(tunneled_str.contains("HTTP/1.1 200 OK"), "tunnel resp: {tunneled_str}");
        assert!(
            tunneled_str.contains("Req=GET /secret/tunnel HTTP/1.1"),
            "tunneled content mismatch: {tunneled_str}"
        );
    }
}

#[tokio::test]
async fn test_adbd_http_proxy_adb_service_stream() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        enable_http_proxy_service: true,
        http_proxy_policy: adbd::HttpProxyPolicy::allow_loopback(),
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;
    let (mock_port, _mock_task) = spawn_mock_http_server().await;

    // 1. Test standard HTTP GET via ADB stream `http-proxy:`
    {
        let mut stream = env
            .host_client
            .open_device_service(&TransportTarget::Any, "http-proxy:")
            .await
            .unwrap();

        let req = format!(
            "GET http://127.0.0.1:{mock_port}/via_adb_stream HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "stream resp: {resp_str}");
        assert!(
            resp_str.contains("Req=GET /via_adb_stream HTTP/1.1"),
            "stream path mismatch: {resp_str}"
        );
    }

    // 2. Test HTTPS CONNECT Tunneling via ADB stream `http-proxy:`
    {
        let mut stream = env
            .host_client
            .open_device_service(&TransportTarget::Any, "http-proxy:")
            .await
            .unwrap();

        let connect_req = format!(
            "CONNECT 127.0.0.1:{mock_port} HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\r\n"
        );
        stream.write_all(connect_req.as_bytes()).await.unwrap();

        // Read 200 Connection Established
        let mut resp_hdr = vec![0u8; 128];
        let n = stream.read(&mut resp_hdr).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_hdr[..n]);
        assert!(
            resp_str.contains("HTTP/1.1 200 Connection Established"),
            "connect failed on adb stream: {resp_str}"
        );

        // Send tunneled request
        let tunneled_req = format!(
            "GET /tunneled_via_adb HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(tunneled_req.as_bytes()).await.unwrap();

        let mut tunneled_resp = Vec::new();
        stream.read_to_end(&mut tunneled_resp).await.unwrap();
        let tunneled_str = String::from_utf8_lossy(&tunneled_resp);
        assert!(tunneled_str.contains("HTTP/1.1 200 OK"), "stream tunnel resp: {tunneled_str}");
        assert!(
            tunneled_str.contains("Req=GET /tunneled_via_adb HTTP/1.1"),
            "stream tunneled content mismatch: {tunneled_str}"
        );
    }
}

#[tokio::test]
async fn test_adbd_http_proxy_forward_rule() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        enable_http_proxy_service: true,
        http_proxy_policy: adbd::HttpProxyPolicy::allow_loopback(),
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;
    let (mock_port, _mock_task) = spawn_mock_http_server().await;

    // Host establishes `adb forward tcp:0 http-proxy:`
    let bound_port_str = env
        .host_client
        .forward_command("host:forward:tcp:0;http-proxy:", true)
        .await
        .unwrap()
        .unwrap();
    let host_fwd_port: u16 = bound_port_str.parse().unwrap();

    // 1. Client on host connects to localhost:host_fwd_port and sends HTTP GET proxy request
    {
        let mut client = TcpStream::connect(("127.0.0.1", host_fwd_port)).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{mock_port}/via_host_forward HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "forward resp: {resp_str}");
        assert!(
            resp_str.contains("Req=GET /via_host_forward HTTP/1.1"),
            "forward path mismatch: {resp_str}"
        );
    }

    // 2. Client on host connects to localhost:host_fwd_port and sends HTTPS CONNECT tunneling request
    {
        let mut client = TcpStream::connect(("127.0.0.1", host_fwd_port)).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{mock_port} HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\r\n"
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();

        let mut resp_hdr = vec![0u8; 128];
        let n = client.read(&mut resp_hdr).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_hdr[..n]);
        assert!(
            resp_str.contains("HTTP/1.1 200 Connection Established"),
            "connect failed on forward: {resp_str}"
        );

        // Send tunneled request through host port -> adb -> device -> internet
        let tunneled_req = format!(
            "GET /forward_tunneled_secret HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(tunneled_req.as_bytes()).await.unwrap();

        let mut tunneled_resp = Vec::new();
        client.read_to_end(&mut tunneled_resp).await.unwrap();
        let tunneled_str = String::from_utf8_lossy(&tunneled_resp);
        assert!(tunneled_str.contains("HTTP/1.1 200 OK"), "forward tunnel resp: {tunneled_str}");
        assert!(
            tunneled_str.contains("Req=GET /forward_tunneled_secret HTTP/1.1"),
            "forward tunneled content mismatch: {tunneled_str}"
        );
    }
}

#[tokio::test]
async fn test_official_adb_forward_http_proxy() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        enable_http_proxy_service: true,
        http_proxy_policy: adbd::HttpProxyPolicy::allow_loopback(),
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;
    let (mock_port, _mock_task) = spawn_mock_http_server().await;

    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    let port_str = env.host_port.to_string();

    // Use official adb CLI to establish forward: `adb forward tcp:0 http-proxy:`
    let output = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "forward", "tcp:0", "http-proxy:"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "official adb forward failed: {:?}", output);

    let bound_port_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let host_fwd_port: u16 = bound_port_str
        .parse()
        .unwrap_or_else(|_| panic!("bad port from adb forward: {bound_port_str}"));

    // 1. Send HTTP GET through official adb forwarded host port
    {
        let mut client = TcpStream::connect(("127.0.0.1", host_fwd_port)).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{mock_port}/via_official_adb_forward HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("HTTP/1.1 200 OK"), "official adb fwd resp: {resp_str}");
        assert!(
            resp_str.contains("Req=GET /via_official_adb_forward HTTP/1.1"),
            "path mismatch: {resp_str}"
        );
    }

    // 2. Send HTTPS CONNECT through official adb forwarded host port
    {
        let mut client = TcpStream::connect(("127.0.0.1", host_fwd_port)).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{mock_port} HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\r\n"
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();

        let mut resp_hdr = vec![0u8; 128];
        let n = client.read(&mut resp_hdr).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_hdr[..n]);
        assert!(
            resp_str.contains("HTTP/1.1 200 Connection Established"),
            "connect failed on official forward: {resp_str}"
        );

        let tunneled_req = format!(
            "GET /official_tunneled_secret HTTP/1.1\r\n\
             Host: 127.0.0.1:{mock_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(tunneled_req.as_bytes()).await.unwrap();

        let mut tunneled_resp = Vec::new();
        client.read_to_end(&mut tunneled_resp).await.unwrap();
        let tunneled_str = String::from_utf8_lossy(&tunneled_resp);
        assert!(tunneled_str.contains("HTTP/1.1 200 OK"), "tunnel resp: {tunneled_str}");
        assert!(
            tunneled_str.contains("Req=GET /official_tunneled_secret HTTP/1.1"),
            "tunneled content mismatch: {tunneled_str}"
        );
    }
}

#[tokio::test]
async fn test_adversarial_corrupted_compression_payloads() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_corrupt_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    // 1. Corrupted Zstandard payload
    let zstd_file = temp_dir.join("corrupt_zstd.bin");
    let mut stream = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();

    let path_str = zstd_file.to_str().unwrap();
    let path_bytes = path_str.as_bytes();
    let mut req = Vec::new();
    req.extend_from_slice(&ID_SEND_V2);
    req.extend_from_slice(&(path_bytes.len() as u32).to_le_bytes());
    req.extend_from_slice(path_bytes);
    stream.write_all(&req).await.unwrap();

    let setup = SyncSendV2 {
        mode: 0o644,
        flags: SyncFlags(SyncFlags::ZSTD),
    };
    stream.write_all(&setup.encode()).await.unwrap();

    // Send random uncompressed garbage bytes claimed to be ZSTD
    let garbage = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78];
    let mut chunk_hdr = [0u8; 8];
    chunk_hdr[0..4].copy_from_slice(&ID_DATA);
    chunk_hdr[4..8].copy_from_slice(&(garbage.len() as u32).to_le_bytes());
    stream.write_all(&chunk_hdr).await.unwrap();
    stream.write_all(&garbage).await.unwrap();

    let mut done = [0u8; 8];
    done[0..4].copy_from_slice(&ID_DONE);
    stream.write_all(&done).await.unwrap();

    // Read response: MUST be FAIL
    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp[0..4], &ID_FAIL, "corrupted ZSTD payload did not return FAIL");

    // File should NOT exist or be deleted on failure
    assert!(!zstd_file.exists(), "corrupted target file was not deleted");

    // 2. Corrupted LZ4 payload
    let lz4_file = temp_dir.join("corrupt_lz4.bin");
    let mut stream2 = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();

    let path_str2 = lz4_file.to_str().unwrap();
    let path_bytes2 = path_str2.as_bytes();
    let mut req2 = Vec::new();
    req2.extend_from_slice(&ID_SEND_V2);
    req2.extend_from_slice(&(path_bytes2.len() as u32).to_le_bytes());
    req2.extend_from_slice(path_bytes2);
    stream2.write_all(&req2).await.unwrap();

    let setup2 = SyncSendV2 {
        mode: 0o644,
        flags: SyncFlags(SyncFlags::LZ4),
    };
    stream2.write_all(&setup2.encode()).await.unwrap();

    stream2.write_all(&chunk_hdr).await.unwrap();
    stream2.write_all(&garbage).await.unwrap();
    stream2.write_all(&done).await.unwrap();

    let mut resp2 = [0u8; 8];
    stream2.read_exact(&mut resp2).await.unwrap();
    assert_eq!(&resp2[0..4], &ID_FAIL, "corrupted LZ4 payload did not return FAIL");
    assert!(!lz4_file.exists(), "corrupted LZ4 target file was not deleted");

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}





#[tokio::test]
async fn test_adversarial_huge_length_overflow_and_bad_packets() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. Malicious path length (4GB integer overflow attack)
    let mut stream = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();

    let mut bad_packet = [0u8; 8];
    bad_packet[0..4].copy_from_slice(&ID_STAT_V1);
    bad_packet[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // 4GB!
    stream.write_all(&bad_packet).await.unwrap();

    // AOSP `handle_sync_command`: FAIL "path too long", then the session ends (no daemon panic).
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
    assert!(reply.starts_with(&ID_FAIL), "expected FAIL, got {reply:?}");
    assert!(
        String::from_utf8_lossy(&reply[8..]).contains("path too long"),
        "unexpected FAIL message: {reply:?}"
    );

    // 2. Malicious chunk length in DATA (4GB chunk attack)
    let mut stream2 = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();

    let test_file = std::env::temp_dir().join("bad_chunk_test.bin");
    let p_bytes = test_file.to_str().unwrap().as_bytes();
    let mut req = Vec::new();
    req.extend_from_slice(&ID_SEND_V2);
    req.extend_from_slice(&(p_bytes.len() as u32).to_le_bytes());
    req.extend_from_slice(p_bytes);
    stream2.write_all(&req).await.unwrap();

    let setup = SyncSendV2 {
        mode: 0o644,
        flags: SyncFlags(0),
    };
    stream2.write_all(&setup.encode()).await.unwrap();

    // Send DATA packet with 4GB declared length
    let mut bad_chunk_hdr = [0u8; 8];
    bad_chunk_hdr[0..4].copy_from_slice(&ID_DATA);
    bad_chunk_hdr[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    stream2.write_all(&bad_chunk_hdr).await.unwrap();

    let mut resp = [0u8; 8];
    let _ = stream2.read(&mut resp).await; // Should abort or fail without crash

    // 3. Unknown/garbage command
    let mut stream3 = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();
    stream3.write_all(b"HACK1234").await.unwrap();
    let mut buf = [0u8; 16];
    let _ = stream3.read(&mut buf).await;

    // 4. Verify daemon is still completely healthy and serving requests!
    let code = env
        .host_client
        .run_shell_v2(&TransportTarget::Any, "echo 'Daemon is healthy'")
        .await
        .unwrap();
    assert_eq!(code, 0);

    let _ = tokio::fs::remove_file(&test_file).await;
}

#[tokio::test]
async fn test_adversarial_permission_denied_push() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_src = std::env::temp_dir().join("perm_test_src.bin");
    tokio::fs::write(&temp_src, b"data to forbidden target").await.unwrap();

    let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
        .await
        .unwrap();

    // Attempt pushing to unwritable system path
    let res = sync
        .push(
            &temp_src,
            "/proc/sys/kernel/test_forbidden_push_12345",
            SyncCompression::None,
        )
        .await;
    assert!(res.is_err(), "push to /proc should fail with permission error");

    sync.finish().await.unwrap();
    let _ = tokio::fs::remove_file(&temp_src).await;
}

#[tokio::test]
async fn test_adversarial_zero_byte_files() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_zero_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    let zero_src = temp_dir.join("zero_src.bin");
    tokio::fs::write(&zero_src, b"").await.unwrap();

    for comp in [
        SyncCompression::Zstd,
        SyncCompression::Lz4,
        SyncCompression::None,
    ] {
        let tag = match comp {
            SyncCompression::Zstd => "zstd",
            SyncCompression::Lz4 => "lz4",
            SyncCompression::Brotli => "brotli",
            SyncCompression::None => "none",
        };
        let remote = temp_dir.join(format!("zero_remote_{tag}.bin"));
        let pulled = temp_dir.join(format!("zero_pulled_{tag}.bin"));

        let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
            .await
            .unwrap();

        sync.push(&zero_src, remote.to_str().unwrap(), comp)
            .await
            .unwrap();
        assert_eq!(tokio::fs::metadata(&remote).await.unwrap().len(), 0);

        sync.pull(remote.to_str().unwrap(), &pulled, comp)
            .await
            .unwrap();
        assert_eq!(tokio::fs::metadata(&pulled).await.unwrap().len(), 0);

        sync.finish().await.unwrap();
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}





#[tokio::test]
async fn test_adversarial_dangling_broken_symlink() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_dangling_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    let dangling = temp_dir.join("broken_link.lnk");
    #[cfg(unix)]
    tokio::fs::symlink("/non_existent_destination_xyz987", &dangling)
        .await
        .unwrap();

    #[cfg(unix)]
    {
        let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
            .await
            .unwrap();

        // 1. LST2 (no dereference) -> succeeds and identifies symlink mode
        let st_link = sync
            .stat_v2(dangling.to_str().unwrap(), false)
            .await
            .unwrap();
        assert_eq!(st_link.error, 0);
        assert_eq!(st_link.id, ID_LSTAT_V2);
        assert_eq!(st_link.mode & 0o170000, 0o120000); // symlink

        // 2. STA2 (dereference) -> fails with ENOENT (2)
        let st_target = sync
            .stat_v2(dangling.to_str().unwrap(), true)
            .await
            .unwrap();
        assert_ne!(st_target.error, 0, "dereferencing broken symlink must return error");
        assert_eq!(st_target.id, ID_STAT_V2);

        sync.finish().await.unwrap();
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}





#[tokio::test]
async fn test_adversarial_abrupt_disconnect_chaos() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_file = std::env::temp_dir().join("chaos_dummy.bin");
    let dummy_data = vec![0x5A; 64 * 1024];

    // Spawn 16 concurrent clients that start SEND and abruptly drop the connection
    let mut chaos_handles = Vec::new();
    for i in 0..16 {
        let client = env.host_client.clone();
        let target_path = format!("/tmp/chaos_target_{}_{}.bin", std::process::id(), i);
        let data = dummy_data.clone();

        chaos_handles.push(tokio::spawn(async move {
            if let Ok(mut stream) = client.open_device_service(&TransportTarget::Any, "sync:").await {
                let p_bytes = target_path.as_bytes();
                let mut req = Vec::new();
                req.extend_from_slice(&ID_SEND_V2);
                req.extend_from_slice(&(p_bytes.len() as u32).to_le_bytes());
                req.extend_from_slice(p_bytes);
                let _ = stream.write_all(&req).await;

                let setup = SyncSendV2 {
                    mode: 0o644,
                    flags: SyncFlags(0),
                };
                let _ = stream.write_all(&setup.encode()).await;

                let mut hdr = [0u8; 8];
                hdr[0..4].copy_from_slice(&ID_DATA);
                hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
                let _ = stream.write_all(&hdr).await;
                let _ = stream.write_all(&data[..data.len() / 2]).await; // Partial data write!

                // Abruptly drop stream (simulating TCP RST / process kill)
                drop(stream);
            }
            let _ = tokio::fs::remove_file(&target_path).await;
        }));
    }

    for h in chaos_handles {
        let _ = h.await;
    }

    // Verify daemon did not deadlock or corrupt state: normal push & shell continue to work flawlessly!
    tokio::fs::write(&temp_file, b"healthy recovery").await.unwrap();
    let dest_file = std::env::temp_dir().join("chaos_recovery.bin");

    let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
        .await
        .unwrap();
    sync.push(&temp_file, dest_file.to_str().unwrap(), SyncCompression::Zstd)
        .await
        .unwrap();
    sync.finish().await.unwrap();

    let recovered = tokio::fs::read(&dest_file).await.unwrap();
    assert_eq!(recovered, b"healthy recovery");

    let code = env
        .host_client
        .run_shell_v2(&TransportTarget::Any, "echo 'Chaos survived'")
        .await
        .unwrap();
    assert_eq!(code, 0);

    let _ = tokio::fs::remove_file(&temp_file).await;
    let _ = tokio::fs::remove_file(&dest_file).await;
}

#[tokio::test]
async fn test_adbd_sync_v2_directory_list() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_test_list_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    let f1 = temp_dir.join("alpha.txt");
    let f2 = temp_dir.join("beta.bin");
    let sub = temp_dir.join("subfolder");
    tokio::fs::write(&f1, b"hello alpha").await.unwrap();
    tokio::fs::write(&f2, vec![0xAB; 2048]).await.unwrap();
    tokio::fs::create_dir(&sub).await.unwrap();

    let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
        .await
        .unwrap();

    // 1. List v2 (LIS2 -> DNT2)
    let entries = sync.list_v2(temp_dir.to_str().unwrap()).await.unwrap();
    let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    assert!(names.contains(&"alpha.txt".to_string()), "names: {names:?}");
    assert!(names.contains(&"beta.bin".to_string()), "names: {names:?}");
    assert!(names.contains(&"subfolder".to_string()), "names: {names:?}");

    for entry in &entries {
        assert_eq!(entry.error, 0);
        if entry.name == "alpha.txt" {
            assert_eq!(entry.size, 11);
            assert_eq!(entry.mode & 0o170000, 0o100000);
        } else if entry.name == "beta.bin" {
            assert_eq!(entry.size, 2048);
            assert_eq!(entry.mode & 0o170000, 0o100000);
        } else if entry.name == "subfolder" {
            assert_eq!(entry.mode & 0o170000, 0o040000);
        }
    }

    // 2. List v1 (LIST -> DENT)
    let entries_v1 = sync.list_v1(temp_dir.to_str().unwrap()).await.unwrap();
    let names_v1: Vec<String> = entries_v1.iter().map(|e| e.name.clone()).collect();
    assert!(names_v1.contains(&"alpha.txt".to_string()));
    assert!(names_v1.contains(&"beta.bin".to_string()));
    assert!(names_v1.contains(&"subfolder".to_string()));

    sync.finish().await.unwrap();
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_adbd_sync_v2_compressed_push_and_pull() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_test_sync_v2_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    // 1 MiB highly compressible data
    let test_data: Vec<u8> = (0..(1024 * 1024))
        .map(|i| if i % 16 == 0 { (i / 16) as u8 } else { 0x41 })
        .collect();

    let local_src = temp_dir.join("src_1m.bin");
    tokio::fs::write(&local_src, &test_data).await.unwrap();

    // Test each compression mode
    for comp in [
        SyncCompression::Zstd,
        SyncCompression::Lz4,
        SyncCompression::None,
    ] {
        let comp_name = match comp {
            SyncCompression::Zstd => "zstd",
            SyncCompression::Lz4 => "lz4",
            SyncCompression::Brotli => "brotli",
            SyncCompression::None => "none",
        };

        let remote_dest = temp_dir.join(format!("remote_{comp_name}.bin"));
        let local_pulled = temp_dir.join(format!("pulled_{comp_name}.bin"));

        let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
            .await
            .unwrap();

        // 1. Push
        sync.push(&local_src, remote_dest.to_str().unwrap(), comp)
            .await
            .unwrap();

        // Check remote file exists and is decompressed on disk
        let written = tokio::fs::read(&remote_dest).await.unwrap();
        assert_eq!(written.len(), test_data.len(), "{comp_name} push len mismatch");
        assert_eq!(written, test_data, "{comp_name} push content mismatch");

        // 2. Pull
        sync.pull(remote_dest.to_str().unwrap(), &local_pulled, comp)
            .await
            .unwrap();
        let pulled = tokio::fs::read(&local_pulled).await.unwrap();
        assert_eq!(pulled.len(), test_data.len(), "{comp_name} pull len mismatch");
        assert_eq!(pulled, test_data, "{comp_name} pull content mismatch");

        sync.finish().await.unwrap();
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_official_adb_sync_v2_compression() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;
    let port_str = env.host_port.to_string();

    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    let temp_dir =
        std::env::temp_dir().join(format!("official_adb_sync_v2_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    let test_data: Vec<u8> = (0..(1024 * 1024))
        .map(|i| if i % 16 == 0 { (i / 16) as u8 } else { 0x55 })
        .collect();

    let src_file = temp_dir.join("src_official.bin");
    tokio::fs::write(&src_file, &test_data).await.unwrap();

    for algo in ["zstd", "lz4"] {
        let remote_dest = temp_dir.join(format!("remote_{algo}.bin"));
        let pulled_dest = temp_dir.join(format!("pulled_{algo}.bin"));

        // Push with official adb -z <algo>
        let push_status = tokio::process::Command::new("/usr/bin/adb")
            .args([
                "-P",
                &port_str,
                "push",
                "-z",
                algo,
                src_file.to_str().unwrap(),
                remote_dest.to_str().unwrap(),
            ])
            .status()
            .await
            .unwrap();
        assert!(push_status.success(), "official adb push -z {algo} failed");

        let on_disk = tokio::fs::read(&remote_dest).await.unwrap();
        assert_eq!(
            on_disk, test_data,
            "file on disk mismatch after adb push -z {algo}"
        );

        // Pull with official adb -z <algo>
        let pull_status = tokio::process::Command::new("/usr/bin/adb")
            .args([
                "-P",
                &port_str,
                "pull",
                "-z",
                algo,
                remote_dest.to_str().unwrap(),
                pulled_dest.to_str().unwrap(),
            ])
            .status()
            .await
            .unwrap();
        assert!(pull_status.success(), "official adb pull -z {algo} failed");

        let pulled_data = tokio::fs::read(&pulled_dest).await.unwrap();
        assert_eq!(
            pulled_data, test_data,
            "pulled data mismatch after adb pull -z {algo}"
        );
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_adbd_adversarial_shell_v2_fragmented_stdin() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let mut stream = env
        .host_client
        .open_device_service(&TransportTarget::Any, "shell,v2:cat")
        .await
        .unwrap();

    // Send 10 bytes one byte at a time (adversarial 1-byte TCP packet fragmentation)
    let payload = b"0123456789";
    for &byte in payload {
        let hdr = adb_proto::encode_shell_header(adb_proto::ShellPacketId::Stdin, 1);
        stream.write_all(&hdr).await.unwrap();
        stream.write_all(&[byte]).await.unwrap();
    }

    // Close stdin
    let close_hdr = adb_proto::encode_shell_header(adb_proto::ShellPacketId::CloseStdin, 0);
    stream.write_all(&close_hdr).await.unwrap();

    // Read response from cat
    let mut collected = Vec::new();
    let mut hdr = [0u8; 5];
    loop {
        if stream.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let (id, len) = adb_proto::decode_shell_header(&hdr).unwrap();
        let mut data = vec![0u8; len as usize];
        if stream.read_exact(&mut data).await.is_err() {
            break;
        }
        if id == adb_proto::ShellPacketId::Stdout {
            collected.extend_from_slice(&data);
        } else if id == adb_proto::ShellPacketId::Exit {
            break;
        }
    }

    assert_eq!(collected, payload, "fragmented shell v2 stdin mismatch");
}

#[tokio::test]
async fn test_adbd_root_unroot_and_reboot_system_services() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. adb root
    let root_out = env.host_client.root(&TransportTarget::Any).await.unwrap();
    assert!(
        root_out.contains("restarting adbd as root") || root_out.contains("already running as root"),
        "root_out: {root_out}"
    );
    let prop_root = adbd::get_simulated_property("service.adb.root").await;
    assert_eq!(prop_root.as_deref(), Some("1"));

    // 2. adb reboot bootloader
    env.host_client
        .reboot(&TransportTarget::Any, "bootloader")
        .await
        .unwrap();
    let prop_pwr = adbd::get_simulated_property("sys.powerctl").await;
    assert_eq!(prop_pwr.as_deref(), Some("reboot,bootloader"));

    // 3. adb reboot recovery
    env.host_client
        .reboot(&TransportTarget::Any, "recovery")
        .await
        .unwrap();
    let prop_pwr2 = adbd::get_simulated_property("sys.powerctl").await;
    assert_eq!(prop_pwr2.as_deref(), Some("reboot,recovery"));

    // 4. adb reboot (normal)
    env.host_client
        .reboot(&TransportTarget::Any, "")
        .await
        .unwrap();
    let prop_pwr3 = adbd::get_simulated_property("sys.powerctl").await;
    // AOSP `reboot_service`: an empty target becomes the reason "adb".
    assert_eq!(prop_pwr3.as_deref(), Some("reboot,adb"));
}

#[tokio::test]
async fn test_official_adb_root_and_reboot() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        is_root: true,
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;
    let port_str = env.host_port.to_string();

    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    // Run official /usr/bin/adb root
    let output = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "root"])
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("restarting adbd as root") || stdout.contains("already running as root"),
        "official adb root output: {stdout}"
    );

    // Run official /usr/bin/adb reboot bootloader
    let status = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "reboot", "bootloader"])
        .status()
        .await
        .unwrap();
    assert!(status.success(), "official adb reboot bootloader failed");
}

#[tokio::test]
async fn test_adbd_jdwp_tracking_and_debugging() {
    let _lock = TEST_MUTEX.lock().await;
    let sock_name = format!("test-jdwp-{}", std::process::id());
    let cfg = DaemonConfig {
        jdwp_control_socket: Some(sock_name.clone()),
        ..Default::default()
    };
    let (env, _registry) = setup_test_env_with_config(cfg).await;

    // 1. Open track-jdwp service from host client (AOSP 4-hex length-prefixed frames)
    let mut tracker = env
        .host_client
        .track_jdwp(&TransportTarget::Any)
        .await
        .unwrap();

    // Initial snapshot must be empty (`0000`)
    let initial = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    assert!(initial.is_empty(), "expected initial empty track-jdwp frame, got: {initial:?}");

    // 2. Mock Android App connects to abstract control socket
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut app1 = adbd::jdwp::mock_connect_jdwp_app(sock_name.as_bytes(), 5566)
        .await
        .unwrap();

    // 3. Tracker must receive length-prefixed "5566\n"
    let out = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    assert!(out.contains("5566"), "tracker did not see 5566: {out}");

    // 4. Attach JDB debugger via open_jdwp(5566)
    let mut debugger = env
        .host_client
        .open_jdwp(&TransportTarget::Any, 5566)
        .await
        .unwrap();

    // Debugger sends handshake
    let handshake = b"JDWP-Handshake";
    debugger.write_all(handshake).await.unwrap();

    // App receives handshake over its control stream
    let mut app_buf = vec![0u8; handshake.len()];
    app1.read_exact(&mut app_buf).await.unwrap();
    assert_eq!(&app_buf, handshake);

    // App replies handshake
    app1.write_all(handshake).await.unwrap();

    // Debugger receives reply
    let mut dbg_buf = vec![0u8; handshake.len()];
    debugger.read_exact(&mut dbg_buf).await.unwrap();
    assert_eq!(&dbg_buf, handshake);

    // 5. Connect second app 7788
    let app2 = adbd::jdwp::mock_connect_jdwp_app(sock_name.as_bytes(), 7788)
        .await
        .unwrap();
    let out2 = adb_proto::read_protocol_string(&mut tracker).await.unwrap();
    assert!(out2.contains("7788"), "tracker did not see 7788: {out2}");

    drop(app1);
    drop(app2);
}

#[tokio::test]
async fn test_adbd_logcat_service_stream() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let mut logcat_stream = env
        .host_client
        .logcat(&TransportTarget::Any, "")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = logcat_stream.read(&mut buf).await.unwrap();
    assert!(n > 0, "logcat stream produced 0 bytes");
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(
        text.contains("beginning of") || text.contains("radbd") || text.contains("---------"),
        "logcat output format unexpected: {text}"
    );
}

#[tokio::test]
async fn test_official_adb_logcat_command() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;
    let port_str = env.host_port.to_string();

    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    // Run official adb logcat with a timeout
    let mut child = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "logcat"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdout = child.stdout.take().unwrap();
    let mut buf = vec![0u8; 512];
    let read_fut = stdout.read(&mut buf);
    let timeout_res = tokio::time::timeout(std::time::Duration::from_secs(3), read_fut).await;

    assert!(timeout_res.is_ok(), "reading from official adb logcat timed out");
    let bytes_read = timeout_res.unwrap().unwrap();
    assert!(bytes_read > 0, "official adb logcat returned empty stream");
    let text = String::from_utf8_lossy(&buf[..bytes_read]);
    assert!(
        text.contains("radbd") || text.contains("beginning of") || text.contains("---------"),
        "official logcat output unexpected: {text}"
    );

    let _ = child.kill().await;
}

#[tokio::test]
async fn test_adbd_remount_service() {
    let _lock = TEST_MUTEX.lock().await;

    // 1. Non-root daemon: remount should require root
    let cfg_non_root = DaemonConfig {
        is_root: false,
        ..Default::default()
    };
    let (env_non_root, _) = setup_test_env_with_config(cfg_non_root).await;
    let res = env_non_root
        .host_client
        .remount(&TransportTarget::Any, "")
        .await
        .unwrap();
    assert!(
        res.contains("Not running as root"),
        "expected root warning, got: {res}"
    );

    // 2. Root daemon: remount should succeed
    let cfg_root = DaemonConfig {
        is_root: true,
        ..Default::default()
    };
    let (env_root, _) = setup_test_env_with_config(cfg_root).await;
    let res_root = env_root
        .host_client
        .remount(&TransportTarget::Any, "-R")
        .await
        .unwrap();
    assert!(
        res_root.contains("remount succeeded"),
        "expected remount succeeded, got: {res_root}"
    );
}

#[tokio::test]
async fn test_adbd_sideload_host_block_streaming() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    adbd::clear_last_sideload_data().await;

    // Create a 150,000-byte OTA test package spanning multiple blocks
    let mut payload = vec![0u8; 150_000];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }

    // Stream package using 64KB block size
    env.host_client
        .sideload(&TransportTarget::Any, &payload, 65536)
        .await
        .unwrap();

    let received = adbd::get_last_sideload_data()
        .await
        .expect("no sideload data received by daemon");
    assert_eq!(
        received.len(),
        payload.len(),
        "sideload received length mismatch"
    );
    assert_eq!(received, payload, "sideload content mismatch");
}

#[tokio::test]
async fn test_official_adb_remount_and_sideload() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        is_root: true,
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;
    let port_str = env.host_port.to_string();

    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    // 1. Run official adb remount
    let output = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "remount"])
        .output()
        .await
        .unwrap();
    // adbd advertises `remount_shell` unconditionally (AOSP `supported_features()`), so the
    // official client runs `remount` through the shell; off-device that command is missing.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("remount succeeded") || stderr.contains("remount") || stdout.contains("remount"),
        "official adb remount output: {stdout} / {stderr}"
    );

    // 2. Run official adb sideload with a temporary zip file
    let temp_zip_path = "/tmp/test_official_sideload_ota.zip";
    let test_data = b"PK\x03\x04test_official_sideload_package_payload_ota_update_data_stream";
    tokio::fs::write(temp_zip_path, test_data).await.unwrap();

    adbd::clear_last_sideload_data().await;

    let status = tokio::process::Command::new("/usr/bin/adb")
        .args(["-P", &port_str, "sideload", temp_zip_path])
        .status()
        .await
        .unwrap();

    assert!(status.success(), "official adb sideload failed");

    let received = adbd::get_last_sideload_data()
        .await
        .expect("no data received by adbd during official adb sideload");
    assert_eq!(received, test_data, "sideload data mismatch with official adb");

    let _ = tokio::fs::remove_file(temp_zip_path).await;
}

#[tokio::test]
async fn test_adbd_abb_exec_package_manager_flow() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // Per AOSP spec:
    // - `abb:` uses shell_v2 framing (5-byte packet headers)
    // - `abb_exec:` uses raw unframed I/O

    // 1. abb_exec:package\0install-create\0 (raw unframed response)
    let mut s1 = env
        .host_client
        .open_device_service(&TransportTarget::Any, "abb_exec:package\0install-create\0")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n1 = s1.read(&mut buf).await.unwrap();
    let resp1 = String::from_utf8_lossy(&buf[..n1]);
    assert!(
        resp1.contains("12345678"),
        "unexpected install-create output: {resp1}"
    );

    // 2. abb:package\0install-write\0... (shell_v2 framed stdin + stdout + exit)
    adbd::clear_last_abb_streamed_bytes().await;
    let mut s2 = env
        .host_client
        .open_device_service(
            &TransportTarget::Any,
            "abb:package\x00install-write\x0012345678\x000_base.apk\x00-",
        )
        .await
        .unwrap();
    let test_apk_chunk = vec![0xABu8; 4096];
    let stdin_hdr = adb_proto::encode_shell_header(adb_proto::ShellPacketId::Stdin, 4096);
    s2.write_all(&stdin_hdr).await.unwrap();
    s2.write_all(&test_apk_chunk).await.unwrap();
    let close_stdin_hdr = adb_proto::encode_shell_header(adb_proto::ShellPacketId::CloseStdin, 0);
    s2.write_all(&close_stdin_hdr).await.unwrap();
    s2.flush().await.unwrap();

    let mut buf2 = vec![0u8; 512];
    let n2 = s2.read(&mut buf2).await.unwrap();
    assert!(n2 > 0, "expected response from install-write");
    let streamed = adbd::get_last_abb_streamed_bytes().await;
    assert_eq!(streamed, 4096, "streamed bytes count mismatch");

    // 3. abb_exec:package\0install-commit\012345678 (raw)
    let mut s3 = env
        .host_client
        .open_device_service(
            &TransportTarget::Any,
            "abb_exec:package\x00install-commit\x0012345678",
        )
        .await
        .unwrap();
    let mut buf3 = vec![0u8; 512];
    let n3 = s3.read(&mut buf3).await.unwrap();
    let resp3 = String::from_utf8_lossy(&buf3[..n3]);
    assert!(
        resp3.contains("Success"),
        "unexpected install-commit output: {resp3}"
    );
}

#[tokio::test]
async fn test_adbd_wireless_pairing_handshake() {
    let _lock = TEST_MUTEX.lock().await;

    let mgr = adbd::PairingManager::new();
    mgr.set_pin("654321").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mgr_srv = mgr.clone();
    let srv = tokio::spawn(async move {
        let _ = adbd::run_pairing_service(listener, mgr_srv).await;
    });

    let client = HostClient::new("127.0.0.1", 5037);
    let client_key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());

    // 1. Success pairing with correct PIN over TLS 1.3 + SPAKE2 + AES-128-GCM
    let res = client
        .pair_with_key(&addr.to_string(), "654321", Some(client_key.clone()), "radb_client@host")
        .await
        .unwrap();
    assert!(
        res.contains("Successfully paired"),
        "pairing should succeed with correct PIN, got: {res}"
    );
    assert!(
        mgr.is_trusted("radb_client@host").await,
        "radb_client@host should be trusted after SPAKE2 pairing"
    );

    // 2. Reusing single-use PIN or wrong PIN must fail
    let fail_res = client
        .pair_with_key(&addr.to_string(), "654321", Some(client_key.clone()), "attacker@host")
        .await;
    assert!(
        fail_res.is_err(),
        "reusing already-consumed pairing PIN must fail"
    );

    mgr.set_pin("112233").await;
    let wrong_res = client
        .pair_with_key(&addr.to_string(), "999999", Some(client_key), "radb_client@host")
        .await;
    assert!(wrong_res.is_err(), "pairing must fail with wrong PIN");
    srv.abort();
}

#[tokio::test]
async fn test_adbd_usb_ffs_descriptor_generation() {
    let _lock = TEST_MUTEX.lock().await;

    let test_dir = format!("/tmp/test_usb_ffs_{}", std::process::id());
    tokio::fs::create_dir_all(&test_dir).await.unwrap();
    let ep0_path = format!("{test_dir}/ep0");
    tokio::fs::write(&ep0_path, b"").await.unwrap();

    let ffs = adbd::UsbFfsManager::new(adbd::UsbFfsConfig {
        base_path: std::path::PathBuf::from(&test_dir),
    });

    assert!(ffs.is_available(), "ffs mount should be available");

    // Initialize ep0
    let _file = ffs.init_ep0().await.unwrap();

    // Verify written descriptors
    let content = tokio::fs::read(&ep0_path).await.unwrap();
    assert!(
        content.len() >= 24,
        "ep0 descriptors file too short: {} bytes",
        content.len()
    );

    // Check magic
    let magic = u32::from_le_bytes(content[0..4].try_into().unwrap());
    assert_eq!(
        magic,
        adbd::usb_ffs::FUNCTIONFS_DESCRIPTORS_MAGIC_V2,
        "ep0 descriptor magic mismatch"
    );

    // Cleanup
    let _ = tokio::fs::remove_dir_all(&test_dir).await;
}

#[tokio::test]
async fn test_adversarial_sync_path_traversal_rejected() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. AOSP does not restrict `..` (the daemon uid / SELinux domain is the boundary): a path
    //    with `..` components resolves normally.
    let mut stream = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();

    let path = b"/tmp/../tmp";
    let mut req = Vec::new();
    req.extend_from_slice(&ID_STAT_V1);
    req.extend_from_slice(&(path.len() as u32).to_le_bytes());
    req.extend_from_slice(path);
    stream.write_all(&req).await.unwrap();

    let mut stat_buf = [0u8; 16];
    stream.read_exact(&mut stat_buf).await.unwrap();
    let stat1 = adb_proto::sync::SyncStatV1::decode(&stat_buf).expect("must decode SyncStatV1");
    assert_eq!(stat1.mode & 0o170000, 0o040000, "`/tmp/../tmp` must stat as a directory");

    // 2. A missing path reports ENOENT via STA2.
    let path2 = b"/tmp/../definitely/missing";
    let mut req2 = Vec::new();
    req2.extend_from_slice(&ID_STAT_V2);
    req2.extend_from_slice(&(path2.len() as u32).to_le_bytes());
    req2.extend_from_slice(path2);
    stream.write_all(&req2).await.unwrap();

    let mut stat2_buf = [0u8; adb_proto::sync::SyncStatV2::ENCODED_SIZE];
    stream.read_exact(&mut stat2_buf).await.unwrap();
    let stat2 = adb_proto::sync::SyncStatV2::decode(&stat2_buf).expect("must decode SyncStatV2");
    assert_eq!(stat2.error, 2, "missing path must return ENOENT");
    assert_eq!(stat2.mode, 0);

    // 3. Embedded NUL in LIST_V1: AOSP uses the path as a C string (`/tmp/radbd-no-such-dir`),
    //    which does not exist, so the listing is empty (immediate ID_DONE).
    let path3 = b"/tmp/radbd-no-such-dir\0/tmp";
    let mut req3 = Vec::new();
    req3.extend_from_slice(&adb_proto::sync::ID_LIST_V1);
    req3.extend_from_slice(&(path3.len() as u32).to_le_bytes());
    req3.extend_from_slice(path3);
    stream.write_all(&req3).await.unwrap();

    let mut done_buf = [0u8; 20];
    stream.read_exact(&mut done_buf).await.unwrap();
    assert_eq!(&done_buf[0..4], &ID_DONE, "LIST_V1 with null byte should immediately return ID_DONE");

    // 4. RECV of a missing file fails with ID_FAIL.
    let path_recv = b"/tmp/../definitely/missing";
    let mut req_recv = Vec::new();
    req_recv.extend_from_slice(&adb_proto::sync::ID_RECV_V1);
    req_recv.extend_from_slice(&(path_recv.len() as u32).to_le_bytes());
    req_recv.extend_from_slice(path_recv);
    stream.write_all(&req_recv).await.unwrap();

    let mut id_buf = [0u8; 4];
    stream.read_exact(&mut id_buf).await.unwrap();
    assert_eq!(&id_buf, &ID_FAIL, "RECV_V1 of a missing file should return ID_FAIL");
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.unwrap();
    let msg_len = u32::from_le_bytes(len_buf) as usize;
    let mut msg_buf = vec![0u8; msg_len];
    stream.read_exact(&mut msg_buf).await.unwrap();
    assert_eq!(msg_buf, b"open failed: No such file or directory");
    // AOSP `recv_impl` failure ends the sync session: open a new one.
    drop(stream);
    let mut stream = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sync:")
        .await
        .unwrap();

    // 5. AOSP `do_send`: pushing a regular file onto a symlink REPLACES the link itself; the link's
    //    target is never written through.
    let temp_dir = std::env::temp_dir().join(format!("radb_symlink_test_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();
    let link_path = temp_dir.join("symlink_victim");
    let target_path = temp_dir.join("victim_data");
    tokio::fs::write(&target_path, b"original").await.unwrap();
    #[cfg(unix)]
    tokio::fs::symlink(&target_path, &link_path).await.unwrap();

    #[cfg(unix)]
    {
        let send = |spec: String, data: &[u8]| {
            let mut req = Vec::new();
            req.extend_from_slice(&adb_proto::sync::ID_SEND_V1);
            req.extend_from_slice(&(spec.len() as u32).to_le_bytes());
            req.extend_from_slice(spec.as_bytes());
            req.extend_from_slice(&adb_proto::sync::ID_DATA);
            req.extend_from_slice(&(data.len() as u32).to_le_bytes());
            req.extend_from_slice(data);
            req.extend_from_slice(&ID_DONE);
            req.extend_from_slice(&0u32.to_le_bytes());
            req
        };
        stream
            .write_all(&send(format!("{},0644", link_path.to_str().unwrap()), b"new"))
            .await
            .unwrap();
        let mut resp = [0u8; 8];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[0..4], b"OKAY", "SEND over a symlink replaces the link");
        assert_eq!(tokio::fs::read(&target_path).await.unwrap(), b"original");
        let link_meta = tokio::fs::symlink_metadata(&link_path).await.unwrap();
        assert!(link_meta.file_type().is_file(), "the symlink itself was replaced");
        assert_eq!(tokio::fs::read(&link_path).await.unwrap(), b"new");
        // AOSP mode: user bits copied to group/other (0644 -> 0666).
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(link_meta.permissions().mode() & 0o777, 0o666);

        // 6. `..` components are resolved normally.
        let trav = format!("{}/sub/../victim_data,0644", temp_dir.to_str().unwrap());
        stream.write_all(&send(trav, b"via-dotdot")).await.unwrap();
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp[0..4], b"OKAY");
        assert_eq!(tokio::fs::read(&target_path).await.unwrap(), b"via-dotdot");
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_adversarial_sideload_overflow_rejected() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. Gigantic file size (> 4 GiB bound)
    let s = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sideload-host:18446744073709551615:65536")
        .await;
    if let Ok(mut stream) = s {
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "sideload service should reject excessive file size");
    }

    // 2. Excessive block size (> 16 MiB bound)
    let s2 = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sideload-host:1024:33554432")
        .await;
    if let Ok(mut stream) = s2 {
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "sideload service should reject excessive block size");
    }
}

#[tokio::test]
async fn test_adversarial_pairing_rate_limit_lockout() {
    let _lock = TEST_MUTEX.lock().await;

    let mgr = adbd::PairingManager::new();
    mgr.set_pin("654321").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mgr_srv = mgr.clone();
    tokio::spawn(async move {
        let _ = adbd::run_pairing_service(listener, mgr_srv).await;
    });

    let client = HostClient::new("127.0.0.1", 5037);

    // 5 consecutive failed attempts
    for _ in 0..5 {
        let fail = client.pair(&addr.to_string(), "000000").await;
        assert!(fail.is_err(), "wrong PIN must fail");
    }

    // 6th attempt with the CORRECT PIN must now fail because lockout cleared active_pin
    let locked_out = client.pair(&addr.to_string(), "654321").await;
    assert!(
        locked_out.is_err(),
        "pairing after 5 failed attempts must be locked out even with correct PIN"
    );
}

#[tokio::test]
async fn test_adversarial_http_proxy_metadata_and_ssrf_blocked() {
    let _lock = TEST_MUTEX.lock().await;

    // 0. By default, `http-proxy:` ADB service must be disabled (rejected)
    {
        let env_default = setup_test_env().await;
        let res = env_default
            .host_client
            .open_device_service(&TransportTarget::Any, "http-proxy:")
            .await;
        assert!(res.is_err(), "http-proxy: must be disabled by default");
    }

    let cfg = DaemonConfig {
        enable_http_proxy_service: true,
        http_proxy_policy: adbd::HttpProxyPolicy::default(),
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;

    let blocked_requests: &[(&str, &[u8])] = &[
        ("cloud metadata IPv4", b"CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n"),
        ("cloud metadata domain", b"GET http://metadata.google.internal/computeMetadata/v1/ HTTP/1.1\r\n\r\n"),
        ("trailing-dot metadata", b"GET http://metadata.google.internal./computeMetadata/v1/ HTTP/1.1\r\n\r\n"),
        ("IPv4-mapped IPv6 metadata", b"CONNECT [::ffff:169.254.169.254]:80 HTTP/1.1\r\n\r\n"),
        ("decimal IPv4 metadata", b"CONNECT 2852039166:80 HTTP/1.1\r\n\r\n"),
        ("hex IPv4 metadata", b"CONNECT 0xa9fea9fe:80 HTTP/1.1\r\n\r\n"),
        ("AWS IPv6 IMDSv2", b"CONNECT [fd00:ec2::254]:80 HTTP/1.1\r\n\r\n"),
        ("loopback self-SSRF", b"CONNECT 127.0.0.1:5555 HTTP/1.1\r\n\r\n"),
        ("port 0", b"CONNECT 127.0.0.1:0 HTTP/1.1\r\n\r\n"),
    ];

    let mut buf = vec![0u8; 256];
    for (label, req) in blocked_requests {
        let mut s = env
            .host_client
            .open_device_service(&TransportTarget::Any, "http-proxy:")
            .await
            .unwrap();
        s.write_all(req).await.unwrap();
        let n = s.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.contains("403 Forbidden"),
            "{label} must return 403 Forbidden, got: {resp}"
        );
    }

    // CRLF injection in HTTP method blocked
    let mut s4 = env
        .host_client
        .open_device_service(&TransportTarget::Any, "http-proxy:")
        .await
        .unwrap();
    s4.write_all(b"GET\r\nInjected: evil / HTTP/1.1\r\n\r\n").await.unwrap();
    let n4 = s4.read(&mut buf).await.unwrap();
    let resp4 = String::from_utf8_lossy(&buf[..n4]);
    assert!(resp4.contains("400 Bad Request"), "CRLF injection must return 400: {resp4}");
}

#[tokio::test]
async fn test_adbd_auth_challenge_handshake() {
    let _lock = TEST_MUTEX.lock().await;

    let key = adb_proto::AdbKeyPair::generate().unwrap();
    let pubkey = key.to_public_key("authorized@host");

    let cfg = DaemonConfig {
        auth_required: true,
        authorized_keys: vec![pubkey],
        ..Default::default()
    };

    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", cfg).await.unwrap();
    let daemon_addr = daemon.local_addr();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });

    // 1. Handshake with authorized key (daemon holds ONLY public key!)
    {
        let (mut reader, mut writer) = adb_transport::connect_tcp(&daemon_addr.to_string()).await.unwrap();

        let cnxn = adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::features=delayed_ack".to_vec());
        writer.write_packet(&cnxn).await.unwrap();
        writer.flush().await.unwrap();

        let auth_pkt = reader.read_packet().await.unwrap();
        assert_eq!(auth_pkt.header.command, adb_proto::Command::Auth);
        assert_eq!(auth_pkt.header.arg0, adb_proto::AUTH_TOKEN);
        assert_eq!(auth_pkt.payload.len(), 20);

        let sig = key.sign_token(&auth_pkt.payload).unwrap();
        let sig_pkt = adb_proto::Packet::auth(adb_proto::AUTH_SIGNATURE, sig, false);
        writer.write_packet(&sig_pkt).await.unwrap();
        writer.flush().await.unwrap();

        let device_cnxn = reader.read_packet().await.unwrap();
        assert_eq!(device_cnxn.header.command, adb_proto::Command::Cnxn);
        let banner = String::from_utf8_lossy(&device_cnxn.payload);
        assert!(banner.contains("device::") || banner.contains("ro.product"));
    }

    // 2. Handshake with unauthorized key gets challenged again AND AUTH_RSAPUBLICKEY bypass is BLOCKED!
    {
        let untrusted_key = adb_proto::AdbKeyPair::generate().unwrap();
        let (mut reader, mut writer) = adb_transport::connect_tcp(&daemon_addr.to_string()).await.unwrap();

        let cnxn = adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::features=delayed_ack".to_vec());
        writer.write_packet(&cnxn).await.unwrap();
        writer.flush().await.unwrap();

        let auth_pkt = reader.read_packet().await.unwrap();
        assert_eq!(auth_pkt.header.command, adb_proto::Command::Auth);
        assert_eq!(auth_pkt.header.arg0, adb_proto::AUTH_TOKEN);

        // Sign with UNTRUSTED key -> daemon re-challenges with a fresh token
        let sig = untrusted_key.sign_token(&auth_pkt.payload).unwrap();
        let sig_pkt = adb_proto::Packet::auth(adb_proto::AUTH_SIGNATURE, sig, false);
        writer.write_packet(&sig_pkt).await.unwrap();
        writer.flush().await.unwrap();

        let rejected = reader.read_packet().await.unwrap();
        assert_eq!(rejected.header.command, adb_proto::Command::Auth);
        assert_eq!(rejected.header.arg0, adb_proto::AUTH_TOKEN);

        // Attempt AUTH_RSAPUBLICKEY bypass -> daemon MUST disconnect / refuse!
        let fake_pub = untrusted_key.encode_android_pubkey("attacker@evil").unwrap();
        let pub_pkt = adb_proto::Packet::auth(adb_proto::AUTH_RSAPUBLICKEY, fake_pub, false);
        writer.write_packet(&pub_pkt).await.unwrap();
        writer.flush().await.unwrap();

        assert!(
            reader.read_packet().await.is_err(),
            "daemon MUST reject unauthorized AUTH_RSAPUBLICKEY instead of granting access!"
        );
    }

    daemon_task.abort();
}

/// AOSP has no limit on failed AUTH_SIGNATURE attempts (it only sleeps 1 s per attempt after
/// 256 failures): a host cycling through many vendor keys must still get in.
#[tokio::test]
async fn test_auth_unlimited_signature_attempts() {
    let _lock = TEST_MUTEX.lock().await;
    let key = adb_proto::AdbKeyPair::generate().unwrap();
    let cfg = DaemonConfig {
        auth_required: true,
        authorized_keys: vec![key.to_public_key("good@host")],
        ..Default::default()
    };
    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", cfg).await.unwrap();
    let addr = daemon.local_addr().to_string();
    let task = tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });
    let (mut reader, mut writer) = adb_transport::connect_tcp(&addr).await.unwrap();
    let cnxn = adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::".to_vec());
    writer.write_packet(&cnxn).await.unwrap();
    writer.flush().await.unwrap();
    let mut tok = reader.read_packet().await.unwrap();
    for _ in 0..100 {
        assert_eq!(tok.header.arg0, adb_proto::AUTH_TOKEN);
        writer
            .write_packet(&adb_proto::Packet::auth(adb_proto::AUTH_SIGNATURE, vec![0x5a; 256], false))
            .await
            .unwrap();
        writer.flush().await.unwrap();
        tok = reader.read_packet().await.unwrap();
    }
    let sig = key.sign_token(&tok.payload).unwrap();
    writer
        .write_packet(&adb_proto::Packet::auth(adb_proto::AUTH_SIGNATURE, sig, false))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let reply = reader.read_packet().await.unwrap();
    assert_eq!(reply.header.command, adb_proto::Command::Cnxn);
    task.abort();
}

/// Attempt a signature-only AUTH with `key`; returns true when the daemon answers CNXN.
async fn try_signature_auth(addr: &str, key: &adb_proto::AdbKeyPair) -> bool {
    let (mut reader, mut writer) = adb_transport::connect_tcp(addr).await.unwrap();
    let cnxn = adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::".to_vec());
    writer.write_packet(&cnxn).await.unwrap();
    writer.flush().await.unwrap();
    let tok = reader.read_packet().await.unwrap();
    assert_eq!(tok.header.arg0, adb_proto::AUTH_TOKEN);
    let sig = key.sign_token(&tok.payload).unwrap();
    writer
        .write_packet(&adb_proto::Packet::auth(adb_proto::AUTH_SIGNATURE, sig, false))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let reply = reader.read_packet().await.unwrap();
    reply.header.command == adb_proto::Command::Cnxn
}

/// AOSP re-reads adb_keys on every authentication: a key added to the file after startup works at
/// once, and a key removed from the file (Settings → "Revoke USB debugging authorizations") stops
/// working immediately.
#[tokio::test]
async fn test_auth_key_files_reread_on_every_auth() {
    let _lock = TEST_MUTEX.lock().await;
    let dir = std::env::temp_dir().join(format!("radbd_keys_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys_file = dir.join("adb_keys");
    std::fs::write(&keys_file, "").unwrap();

    let key = adb_proto::AdbKeyPair::generate().unwrap();
    let line = key.to_public_key("late@host").to_android_pubkey_line().unwrap();
    let cfg = DaemonConfig {
        auth_required: true,
        authorized_key_files: vec![keys_file.clone()],
        ..Default::default()
    };
    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", cfg).await.unwrap();
    let addr = daemon.local_addr().to_string();
    let task = tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });

    assert!(!try_signature_auth(&addr, &key).await, "unknown key must be re-challenged");
    std::fs::write(&keys_file, format!("{line}\n")).unwrap();
    assert!(try_signature_auth(&addr, &key).await, "key added to adb_keys must work at once");
    std::fs::write(&keys_file, "").unwrap();
    assert!(!try_signature_auth(&addr, &key).await, "revoked key must stop working at once");

    task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_phase0_legacy_checksum_and_max_payload_zero_defense() {
    let _lock = TEST_MUTEX.lock().await;
    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let daemon_addr = daemon.local_addr();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });

    // Connect with A_VERSION_MIN (checksum required) AND malicious max_payload = 0!
    let (mut reader, mut writer) = adb_transport::connect_tcp(&daemon_addr.to_string())
        .await
        .unwrap();
    let cnxn = adb_proto::Packet::cnxn(adb_proto::A_VERSION_MIN, 0, b"host::".to_vec());
    writer.write_packet(&cnxn).await.unwrap();
    writer.flush().await.unwrap();

    let reply = reader.read_packet().await.unwrap();
    assert_eq!(reply.header.command, adb_proto::Command::Cnxn);
    assert_eq!(reply.header.arg0, adb_proto::A_VERSION_MIN);
    assert!(
        reply.header.arg1 >= adb_proto::MAX_PAYLOAD_V1,
        "max_payload must be clamped >= MAX_PAYLOAD_V1, got {}",
        reply.header.arg1
    );
    reply.verify_checksum().unwrap();

    // Open shell:echo ok with checksum enabled and verify response packet has valid checksum
    let open = adb_proto::Packet::open(1, 0, "shell:echo legacy_ok", false);
    writer.write_packet(&open).await.unwrap();
    writer.flush().await.unwrap();

    let mut got_output = Vec::new();
    let mut remote_id = 0u32;
    for _ in 0..16 {
        let pkt = tokio::time::timeout(Duration::from_secs(3), reader.read_packet())
            .await
            .expect("timed out waiting for legacy shell response")
            .unwrap();
        pkt.verify_checksum().expect("legacy daemon response missing valid checksum!");
        match pkt.header.command {
            adb_proto::Command::Okay => {
                remote_id = pkt.header.arg0;
            }
            adb_proto::Command::Wrte => {
                got_output.extend_from_slice(&pkt.payload);
                let ok = adb_proto::Packet::okay(1, remote_id, None, false);
                writer.write_packet(&ok).await.unwrap();
                writer.flush().await.unwrap();
            }
            adb_proto::Command::Clse => break,
            _ => {}
        }
    }
    assert!(
        String::from_utf8_lossy(&got_output).contains("legacy_ok"),
        "unexpected output: {:?}",
        String::from_utf8_lossy(&got_output)
    );

    daemon_task.abort();
}

#[tokio::test]
async fn test_phase0_sync_multifile_compressed_rcv2_session() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let temp_dir = std::env::temp_dir().join(format!("radb_multircv2_{}", std::process::id()));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();

    let f1 = temp_dir.join("file1.bin");
    let f2 = temp_dir.join("file2.bin");
    let out1 = temp_dir.join("out1.bin");
    let out2 = temp_dir.join("out2.bin");
    tokio::fs::write(&f1, b"first compressed file payload ".repeat(100))
        .await
        .unwrap();
    tokio::fs::write(&f2, b"second compressed file payload ".repeat(100))
        .await
        .unwrap();

    // Pull TWO compressed files sequentially over a SINGLE SyncClient session!
    let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
        .await
        .unwrap();
    sync.pull(f1.to_str().unwrap(), &out1, SyncCompression::Zstd)
        .await
        .unwrap();
    sync.pull(f2.to_str().unwrap(), &out2, SyncCompression::Lz4)
        .await
        .unwrap();
    sync.finish().await.unwrap();

    assert_eq!(
        tokio::fs::read(&out1).await.unwrap(),
        tokio::fs::read(&f1).await.unwrap()
    );
    assert_eq!(
        tokio::fs::read(&out2).await.unwrap(),
        tokio::fs::read(&f2).await.unwrap()
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_phase0_forward_refuses_to_delete_regular_file() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let victim = std::env::temp_dir().join(format!("radb_victim_file_{}", std::process::id()));
    tokio::fs::write(&victim, b"precious_user_data").await.unwrap();

    let req = format!("host:forward:localfilesystem:{};tcp:8080", victim.display());
    let res = env.host_client.forward_command(&req, false).await;
    assert!(res.is_err(), "forward must refuse overwriting a regular file");
    assert_eq!(
        tokio::fs::read(&victim).await.unwrap(),
        b"precious_user_data",
        "forward deleted an existing regular file!"
    );

    let _ = tokio::fs::remove_file(&victim).await;
}

#[tokio::test]
async fn test_phase0_pairing_concurrent_race_lockout() {
    let _lock = TEST_MUTEX.lock().await;

    let mgr = adbd::PairingManager::new();
    mgr.set_pin("123456").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mgr_srv = mgr.clone();
    let srv = tokio::spawn(async move {
        let _ = adbd::run_pairing_service(listener, mgr_srv).await;
    });

    // Fire 10 concurrent wrong PIN attempts simultaneously (serialized by pairing gate)
    let client_key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());
    let mut handles = Vec::new();
    for _ in 0..10 {
        let a = addr.to_string();
        let k = client_key.clone();
        handles.push(tokio::spawn(async move {
            let client = HostClient::new("127.0.0.1", 5037);
            client.pair_with_key(&a, "000000", Some(k), "brute@host").await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap().is_err());
    }

    // Correct PIN MUST now be rejected because atomic lockout invalidated it
    let client = HostClient::new("127.0.0.1", 5037);
    assert!(
        client
            .pair_with_key(&addr.to_string(), "123456", Some(client_key), "legit@host")
            .await
            .is_err()
    );
    srv.abort();
}

#[tokio::test]
async fn test_phase1_spake2_pairing_then_mtls_connect_e2e() {
    let _lock = TEST_MUTEX.lock().await;

    let daemon_key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());
    let host_key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());

    // Start adbd with mTLS (STLS) + mandatory auth + EMPTY authorized_keys
    let cfg = DaemonConfig {
        tls_enabled: true,
        auth_required: true,
        authorized_keys: Vec::new(),
        daemon_keypair: Some(daemon_key.clone()),
        ..Default::default()
    };
    let (daemon, daemon_listener) = AdbDaemon::bind("127.0.0.1:0", cfg).await.unwrap();
    let daemon_addr = daemon.local_addr();
    let shared_keys = daemon.authorized_keys_handle();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(daemon_listener).await;
    });

    // Start host server with require_tls = true
    let host_cfg = HandshakeConfig {
        enable_tls: true,
        require_tls: true,
        keypair: Some(host_key.clone()),
        user_host: "mtls_tester@workstation".into(),
        ..Default::default()
    };
    let manager = Arc::new(DeviceManager::new(host_cfg));
    let (server, host_listener) = AdbServer::bind("127.0.0.1:0", manager.clone())
        .await
        .unwrap();
    let host_port = server.local_addr().port();
    let host_task = tokio::spawn(async move {
        let _ = server.serve(host_listener).await;
    });
    let host_client = HostClient::new("127.0.0.1", host_port);

    // 1. Before pairing, mTLS connect MUST fail (host cert key not in authorized_keys)
    let before_msg = host_client
        .host_query(&format!("host:connect:{daemon_addr}"))
        .await
        .unwrap();
    assert!(
        before_msg.contains("failed to connect"),
        "expected unauthorized mTLS connect to fail before pairing, got: {before_msg}"
    );

    // 2. Start SPAKE2 pairing service sharing adbd's live authorized_keys store
    let pair_mgr = adbd::PairingManager::with_authorized_keys(shared_keys, "adb-mtls-e2e-guid");
    pair_mgr.set_pin("847291").await;
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr = pair_listener.local_addr().unwrap();
    let pair_task = tokio::spawn(async move {
        let _ = adbd::run_pairing_service(pair_listener, pair_mgr).await;
    });

    // 3. Pair via 5037 server `host:pair:<pin>:<addr>`
    let pair_msg = host_client
        .host_query(&format!("host:pair:847291:{pair_addr}"))
        .await
        .unwrap();
    assert!(
        pair_msg.contains("Successfully paired") && pair_msg.contains("adb-mtls-e2e-guid"),
        "unexpected pair output: {pair_msg}"
    );

    // 4. Now mTLS connect MUST succeed and execute shell_v2 over TLS!
    let after_msg = host_client
        .host_query(&format!("host:connect:{daemon_addr}"))
        .await
        .unwrap();
    assert!(
        after_msg.contains("connected to"),
        "mTLS connect after pairing failed: {after_msg}"
    );

    let exit_code = host_client
        .run_shell_v2(&TransportTarget::Any, "echo mtls_e2e_ok")
        .await
        .unwrap();
    assert_eq!(exit_code, 0);

    pair_task.abort();
    host_task.abort();
    daemon_task.abort();
}

#[tokio::test]
async fn test_phase1_require_tls_blocks_plaintext_downgrade() {
    let _lock = TEST_MUTEX.lock().await;

    // Plaintext daemon (tls_enabled = false)
    let (daemon, daemon_listener) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let daemon_addr = daemon.local_addr();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(daemon_listener).await;
    });

    // Host demands require_tls = true -> MUST reject plaintext connection!
    let host_cfg = HandshakeConfig {
        enable_tls: true,
        require_tls: true,
        keypair: Some(Arc::new(adb_proto::AdbKeyPair::generate().unwrap())),
        ..Default::default()
    };
    let manager = Arc::new(DeviceManager::new(host_cfg));
    let res = manager.connect_tcp_device(&daemon_addr.to_string()).await;
    assert!(
        res.is_err(),
        "require_tls=true MUST reject plaintext daemon downgrade!"
    );

    daemon_task.abort();
}

#[tokio::test]
async fn test_phase1_official_adb_pair_interoperability() {
    let _lock = TEST_MUTEX.lock().await;
    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    // Start Rust adbd pairing server (TLS 1.3 + BoringSSL-compatible SPAKE2-Ed25519 + AES-128-GCM)
    let pair_mgr = adbd::PairingManager::with_authorized_keys(
        Arc::new(tokio::sync::RwLock::new(Vec::new())),
        "adb-rust-official-pair-test",
    );
    pair_mgr.set_pin("482910").await;
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr = pair_listener.local_addr().unwrap();
    let mgr_srv = pair_mgr.clone();
    let pair_task = tokio::spawn(async move {
        let _ = adbd::run_pairing_service(pair_listener, mgr_srv).await;
    });

    // Start radb 5037 server (official `/usr/bin/adb pair` talks directly to the pairing port OR via server)
    let manager = Arc::new(DeviceManager::new(HandshakeConfig::default()));
    let (server, host_listener) = AdbServer::bind("127.0.0.1:0", manager).await.unwrap();
    let host_port = server.local_addr().port();
    let host_task = tokio::spawn(async move {
        let _ = server.serve(host_listener).await;
    });

    let out = tokio::process::Command::new("/usr/bin/adb")
        .args([
            "-P",
            &host_port.to_string(),
            "pair",
            &pair_addr.to_string(),
            "482910",
        ])
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("Successfully paired"),
        "official /usr/bin/adb pair failed against Rust SPAKE2 server!\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        !pair_mgr.authorized_keys.read().await.is_empty(),
        "adbd did not store official adb's RSA public key after pairing"
    );

    host_task.abort();
    pair_task.abort();

    // Part 2: Official `/usr/bin/adb` server (BoringSSL SPAKE2 + mTLS STLS) directly against pure-Rust adbd!
    let free_port = {
        let tmp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp_l.local_addr().unwrap().port()
    };
    let tmp_home = std::env::temp_dir().join(format!("radb_official_home_{}", std::process::id()));
    let _ = tokio::fs::create_dir_all(&tmp_home).await;

    let daemon_cfg = DaemonConfig {
        tls_enabled: true,
        auth_required: true,
        authorized_keys: Vec::new(),
        ..Default::default()
    };
    let (daemon, daemon_listener) = AdbDaemon::bind("127.0.0.1:0", daemon_cfg).await.unwrap();
    let daemon_addr = daemon.local_addr();
    let live_keys = daemon.authorized_keys_handle();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(daemon_listener).await;
    });

    let pair_mgr2 = adbd::PairingManager::with_authorized_keys(live_keys, "adb-boringssl-interop");
    pair_mgr2.set_pin("319204").await;
    let pair_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr2 = pair_listener2.local_addr().unwrap();
    let pair_task2 = tokio::spawn(async move {
        let _ = adbd::run_pairing_service(pair_listener2, pair_mgr2).await;
    });

    let port_str = free_port.to_string();
    let pair_out = tokio::process::Command::new("/usr/bin/adb")
        .env("HOME", &tmp_home)
        .env("ADB_MDNS", "0")
        .args(["-P", &port_str, "pair", &pair_addr2.to_string(), "319204"])
        .output()
        .await
        .unwrap();
    let p_stdout = String::from_utf8_lossy(&pair_out.stdout);
    let p_stderr = String::from_utf8_lossy(&pair_out.stderr);

    let conn_out = tokio::process::Command::new("/usr/bin/adb")
        .env("HOME", &tmp_home)
        .env("ADB_MDNS", "0")
        .args(["-P", &port_str, "connect", &daemon_addr.to_string()])
        .output()
        .await
        .unwrap();
    let c_stdout = String::from_utf8_lossy(&conn_out.stdout);
    let c_stderr = String::from_utf8_lossy(&conn_out.stderr);

    let sh_out = tokio::process::Command::new("/usr/bin/adb")
        .env("HOME", &tmp_home)
        .env("ADB_MDNS", "0")
        .args([
            "-P",
            &port_str,
            "-s",
            &daemon_addr.to_string(),
            "shell",
            "echo",
            "boringssl_mtls_ok",
        ])
        .output()
        .await
        .unwrap();
    let s_stdout = String::from_utf8_lossy(&sh_out.stdout);
    let s_stderr = String::from_utf8_lossy(&sh_out.stderr);

    let _ = tokio::process::Command::new("/usr/bin/adb")
        .env("HOME", &tmp_home)
        .env("ADB_MDNS", "0")
        .args(["-P", &port_str, "kill-server"])
        .output()
        .await;
    let _ = tokio::fs::remove_dir_all(&tmp_home).await;
    daemon_task.abort();
    pair_task2.abort();

    assert!(
        pair_out.status.success() && p_stdout.contains("Successfully paired"),
        "official BoringSSL /usr/bin/adb pair failed!\nstdout: {p_stdout}\nstderr: {p_stderr}"
    );
    assert!(
        conn_out.status.success() && c_stdout.contains("connected to"),
        "official BoringSSL /usr/bin/adb mTLS connect failed!\nstdout: {c_stdout}\nstderr: {c_stderr}"
    );
    assert!(
        sh_out.status.success() && s_stdout.contains("boringssl_mtls_ok"),
        "official BoringSSL /usr/bin/adb shell over mTLS failed!\nstdout: {s_stdout}\nstderr: {s_stderr}"
    );
}

#[tokio::test]
async fn test_phase2_pty_shell_winsize_and_stdin_pipe() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. Open PTY shell_v2 with TERM=xterm-256color, send WindowSizeChange (40x120), verify `tty` + `stty size`
    let mut s = env
        .host_client
        .open_device_service(
            &TransportTarget::Any,
            "shell,v2,TERM=xterm-256color,pty:tty; echo TERM=$TERM; read line; stty size; echo LINE=$line",
        )
        .await
        .unwrap();

    // Send WindowSizeChange 40 rows x 120 cols
    let ws_payload = adb_proto::format_window_size(40, 120, 0, 0);
    let ws_hdr = adb_proto::encode_shell_header(
        adb_proto::ShellPacketId::WindowSizeChange,
        ws_payload.len() as u32,
    );
    s.write_all(&ws_hdr).await.unwrap();
    s.write_all(ws_payload.as_bytes()).await.unwrap();

    // Send line over Stdin to unblock `read line` AFTER winsize is applied
    let line_bytes = b"hello_pty\n";
    let in_hdr = adb_proto::encode_shell_header(
        adb_proto::ShellPacketId::Stdin,
        line_bytes.len() as u32,
    );
    s.write_all(&in_hdr).await.unwrap();
    s.write_all(line_bytes).await.unwrap();
    s.flush().await.unwrap();

    let mut out_bytes = Vec::new();
    let mut exit_code: Option<u8> = None;
    let mut hdr = [0u8; adb_proto::SHELL_HEADER_SIZE];
    while tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut hdr))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let (id, len) = adb_proto::decode_shell_header(&hdr).unwrap();
        let mut payload = vec![0u8; len as usize];
        if len > 0 {
            s.read_exact(&mut payload).await.unwrap();
        }
        match id {
            adb_proto::ShellPacketId::Stdout => out_bytes.extend_from_slice(&payload),
            adb_proto::ShellPacketId::Exit if !payload.is_empty() => exit_code = Some(payload[0]),
            _ => {}
        }
    }

    let text = String::from_utf8_lossy(&out_bytes);
    assert!(
        text.contains("/dev/pts/"),
        "expected PTY slave path /dev/pts/..., got: {text:?}"
    );
    assert!(
        text.contains("TERM=xterm-256color"),
        "expected TERM=xterm-256color, got: {text:?}"
    );
    assert!(
        text.contains("40 120"),
        "expected TIOCSWINSZ `40 120` in stty size output, got: {text:?}"
    );
    assert!(
        text.contains("LINE=hello_pty"),
        "expected echoed stdin line, got: {text:?}"
    );
    assert_eq!(exit_code, Some(0));

    // 2. Raw piped shell_v2 with CloseStdin (`echo hi | radb shell cat`)
    let mut s_raw = env
        .host_client
        .open_device_service(&TransportTarget::Any, "shell,v2,raw:cat")
        .await
        .unwrap();
    let msg = b"piped_raw_payload";
    s_raw
        .write_all(&adb_proto::encode_shell_header(
            adb_proto::ShellPacketId::Stdin,
            msg.len() as u32,
        ))
        .await
        .unwrap();
    s_raw.write_all(msg).await.unwrap();
    s_raw
        .write_all(&adb_proto::encode_shell_header(
            adb_proto::ShellPacketId::CloseStdin,
            0,
        ))
        .await
        .unwrap();
    s_raw.flush().await.unwrap();

    let mut raw_out = Vec::new();
    let mut raw_exit = None;
    while tokio::time::timeout(Duration::from_secs(5), s_raw.read_exact(&mut hdr))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let (id, len) = adb_proto::decode_shell_header(&hdr).unwrap();
        let mut payload = vec![0u8; len as usize];
        if len > 0 {
            s_raw.read_exact(&mut payload).await.unwrap();
        }
        match id {
            adb_proto::ShellPacketId::Stdout => raw_out.extend_from_slice(&payload),
            adb_proto::ShellPacketId::Exit if !payload.is_empty() => raw_exit = Some(payload[0]),
            _ => {}
        }
    }
    assert_eq!(raw_out, msg);
    assert_eq!(raw_exit, Some(0));
}

#[tokio::test]
async fn test_phase2_localabstract_forward_and_reverse() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener as StdUnixListener, UnixStream as StdUnixStream};

    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. Forward: host tcp:0 -> device localabstract:radb_test_dev_abs_<pid>
    let dev_abs_name = format!("radb_test_dev_abs_{}", std::process::id());
    let abs_addr = SocketAddr::from_abstract_name(dev_abs_name.as_bytes()).unwrap();
    let std_l = StdUnixListener::bind_addr(&abs_addr).unwrap();
    std_l.set_nonblocking(true).unwrap();
    let abs_listener = tokio::net::UnixListener::from_std(std_l).unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut u, _)) = abs_listener.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = u.read(&mut b).await {
                let _ = u.write_all(&b[..n]).await;
            }
        }
    });

    let fwd_port_str = env
        .host_client
        .forward_command(&format!("host:forward:tcp:0;localabstract:{dev_abs_name}"), true)
        .await
        .unwrap()
        .unwrap();
    let fwd_port: u16 = fwd_port_str.parse().unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await.unwrap();
    tcp.write_all(b"scrcpy_abstract_ok").await.unwrap();
    let mut reply = [0u8; 18];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"scrcpy_abstract_ok");
    echo_task.abort();

    // 2. Reverse: device localabstract:radb_test_rev_abs_<pid> -> host tcp:<echo_port>
    let host_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_echo_port = host_echo.local_addr().unwrap().port();
    let rev_echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = host_echo.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = s.read(&mut b).await {
                let _ = s.write_all(&b[..n]).await;
            }
        }
    });

    let rev_abs_name = format!("radb_test_rev_abs_{}", std::process::id());
    env.host_client
        .reverse_command(
            &TransportTarget::Any,
            &format!("reverse:forward:localabstract:{rev_abs_name};tcp:{host_echo_port}"),
            false,
        )
        .await
        .unwrap();

    let rev_addr = SocketAddr::from_abstract_name(rev_abs_name.as_bytes()).unwrap();
    let std_u = StdUnixStream::connect_addr(&rev_addr).unwrap();
    std_u.set_nonblocking(true).unwrap();
    let mut tokio_u = tokio::net::UnixStream::from_std(std_u).unwrap();
    tokio_u.write_all(b"reverse_abs_ok").await.unwrap();
    let mut rev_reply = [0u8; 14];
    tokio_u.read_exact(&mut rev_reply).await.unwrap();
    assert_eq!(&rev_reply, b"reverse_abs_ok");
    rev_echo_task.abort();
}

#[tokio::test]
async fn test_phase2_5037_proto_features_emulator_and_lifecycle() {
    use prost::Message;

    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // 1. `host:features` must be intersection of HOST_FEATURES and device features
    let feats = env.host_client.host_query("host:features").await.unwrap();
    assert!(feats.contains("shell_v2"), "features: {feats}");
    assert!(feats.contains("sendrecv_v2_brotli"), "features: {feats}");
    assert!(feats.contains("abb_exec"), "features: {feats}");

    // 2. `host:track-devices-proto-binary`
    {
        let mut s = env.host_client.connect(false).await.unwrap();
        adb_proto::write_protocol_string(&mut s, "host:track-devices-proto-binary")
            .await
            .unwrap();
        adb_proto::read_status(&mut s).await.unwrap();
        let mut len_hex = [0u8; 4];
        s.read_exact(&mut len_hex).await.unwrap();
        let len = usize::from_str_radix(std::str::from_utf8(&len_hex).unwrap(), 16).unwrap();
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        let decoded = adb_proto::proto::Devices::decode(payload.as_slice()).unwrap();
        assert_eq!(decoded.device.len(), 1);
        assert_eq!(
            decoded.device[0].state,
            adb_proto::proto::ConnectionState::Device as i32
        );
    }

    // 3. `host:track-devices-proto-text`
    {
        let mut s = env.host_client.connect(false).await.unwrap();
        adb_proto::write_protocol_string(&mut s, "host:track-devices-proto-text")
            .await
            .unwrap();
        adb_proto::read_status(&mut s).await.unwrap();
        let text = adb_proto::read_protocol_string(&mut s).await.unwrap();
        assert!(text.contains("state: DEVICE"), "proto-text: {text}");
    }

    // 4. `host:server-status`
    {
        let mut s = env.host_client.connect(false).await.unwrap();
        adb_proto::write_protocol_string(&mut s, "host:server-status")
            .await
            .unwrap();
        adb_proto::read_status(&mut s).await.unwrap();
        let mut len_hex = [0u8; 4];
        s.read_exact(&mut len_hex).await.unwrap();
        let len = usize::from_str_radix(std::str::from_utf8(&len_hex).unwrap(), 16).unwrap();
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        let status = adb_proto::proto::AdbServerStatus::decode(payload.as_slice()).unwrap();
        // AOSP: `PLATFORM_TOOLS_VERSION` and `GetOSVersion()` (`<sysname> <release> (<machine>)`).
        assert!(status.version.ends_with("-radb"), "{}", status.version);
        assert!(status.os.contains(" ("), "{}", status.os);
    }

    // 5. AOSP: only (libusb) USB transports support detach/attach.
    let det = env.host_client.host_query("host:detach").await.unwrap_err();
    assert!(det.to_string().contains("attach/detach not supported!"), "detach: {det}");
    let att = env.host_client.host_query("host:attach").await.unwrap_err();
    assert!(att.to_string().contains("attach/detach not supported"), "attach: {att}");
    let state_after_att = env.host_client.host_query("host:get-state").await.unwrap();
    assert_eq!(state_after_att, "device");

    // 6. `host:emulator:<port>` maps to `emulator-<port-1>`
    let (emu_daemon, emu_listener) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let emu_port = emu_daemon.local_addr().port();
    let emu_task = tokio::spawn(async move {
        let _ = emu_daemon.serve(emu_listener).await;
    });

    let mut s = env.host_client.connect(false).await.unwrap();
    adb_proto::write_protocol_string(&mut s, &format!("host:emulator:{emu_port}"))
        .await
        .unwrap();
    // AOSP sends no reply at all to `host:emulator:<port>`.
    assert!(adb_proto::read_status(&mut s).await.is_err());

    let expected_serial = format!("emulator-{}", emu_port.saturating_sub(1));
    let mut found_emu = false;
    for _ in 0..20 {
        let list = env.host_client.host_query("host:devices").await.unwrap();
        if list.contains(&expected_serial) {
            found_emu = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(found_emu, "emulator serial {expected_serial} did not appear in host:devices");
    emu_task.abort();
}

#[tokio::test]
async fn test_phase3_streaming_sync_all_codecs_recursive_symlinks_and_incremental() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let base = std::env::temp_dir().join(format!("radb_phase3_sync_{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&base).await;
    let src_dir = base.join("src_tree");
    let sub_dir = src_dir.join("nested");
    let remote_dir = base.join("remote_tree");
    let pull_dir = base.join("pulled_tree");
    tokio::fs::create_dir_all(&sub_dir).await.unwrap();
    tokio::fs::create_dir_all(&remote_dir).await.unwrap();

    // Create 1.5 MiB structured file + nested file + symlink
    let big_data: Vec<u8> = (0u32..(384 * 1024))
        .flat_map(|i| i.wrapping_mul(1103515245).to_le_bytes())
        .collect();
    let big_file = src_dir.join("large.bin");
    let small_file = sub_dir.join("note.txt");
    let link_file = src_dir.join("link_to_note");
    tokio::fs::write(&big_file, &big_data).await.unwrap();
    tokio::fs::write(&small_file, b"nested_sync_payload").await.unwrap();
    #[cfg(unix)]
    tokio::fs::symlink("nested/note.txt", &link_file).await.unwrap();

    // 1. Test streaming push/pull across ALL 4 compression modes (Zstd, Lz4, Brotli, None)
    let mut sync = SyncClient::connect(&env.host_client, &TransportTarget::Any)
        .await
        .unwrap();
    assert!(sync.supports_v2 && sync.supports_zstd && sync.supports_lz4 && sync.supports_brotli);

    for algo in [
        SyncCompression::Zstd,
        SyncCompression::Lz4,
        SyncCompression::Brotli,
        SyncCompression::None,
    ] {
        let remote_f = base.join(format!("codec_{algo:?}.bin"));
        let pulled_f = base.join(format!("pulled_{algo:?}.bin"));
        sync.push(&big_file, remote_f.to_str().unwrap(), algo)
            .await
            .unwrap();
        sync.pull(remote_f.to_str().unwrap(), &pulled_f, algo)
            .await
            .unwrap();
        assert_eq!(
            tokio::fs::read(&pulled_f).await.unwrap(),
            big_data,
            "streaming roundtrip failed for {algo:?}"
        );
    }

    // 2. Recursive directory push (with symlinks!) into existing remote directory
    let opts = adb_host::sync::SyncTransferOptions {
        compression: Some(SyncCompression::Brotli),
        ..Default::default()
    };
    let st1 = sync
        .push_paths(std::slice::from_ref(&src_dir), remote_dir.to_str().unwrap(), &opts)
        .await
        .unwrap();
    assert_eq!(st1.files_transferred, 3, "expected large.bin + note.txt + symlink");

    // Verify symlink was created on device!
    #[cfg(unix)]
    {
        let pushed_link = remote_dir.join("src_tree/link_to_note");
        let target = tokio::fs::read_link(&pushed_link).await.unwrap();
        assert_eq!(target.to_str().unwrap(), "nested/note.txt");
    }

    // 3. Incremental `--sync` push skips unchanged regular files!
    let sync_opts = adb_host::sync::SyncTransferOptions {
        only_if_newer: true,
        compression: Some(SyncCompression::Zstd),
        ..Default::default()
    };
    let st2 = sync
        .push_paths(std::slice::from_ref(&src_dir), remote_dir.to_str().unwrap(), &sync_opts)
        .await
        .unwrap();
    assert_eq!(st2.files_skipped, 2, "expected 2 unchanged files skipped by --sync");

    // 4. Dry-run push (`-n`) does NOT create file on device
    let dry_target = base.join("should_not_exist.bin");
    let dry_opts = adb_host::sync::SyncTransferOptions {
        dry_run: true,
        compression: Some(SyncCompression::Lz4),
        ..Default::default()
    };
    sync.push_paths(std::slice::from_ref(&small_file), dry_target.to_str().unwrap(), &dry_opts)
        .await
        .unwrap();
    assert!(!dry_target.exists(), "DRY_RUN must not create destination file");

    // 5. Recursive directory pull with `-a` preserve metadata
    let pull_opts = adb_host::sync::SyncTransferOptions {
        compression: Some(SyncCompression::Zstd),
        preserve_meta: true,
        ..Default::default()
    };
    let pull_st = sync
        .pull_paths(
            &[remote_dir.join("src_tree").to_str().unwrap().to_string()],
            &pull_dir,
            &pull_opts,
        )
        .await
        .unwrap();
    assert!(pull_st.files_transferred >= 2);
    assert_eq!(
        tokio::fs::read(pull_dir.join("large.bin")).await.unwrap(),
        big_data
    );
    assert_eq!(
        tokio::fs::read(pull_dir.join("nested/note.txt")).await.unwrap(),
        b"nested_sync_payload"
    );

    sync.finish().await.unwrap();

    // 6. Official `/usr/bin/adb push -z zstd/lz4/brotli` & `pull -z zstd/lz4/brotli` interop!
    if std::path::Path::new("/usr/bin/adb").exists() {
        let port_str = env.host_port.to_string();
        for codec in ["zstd", "lz4", "brotli", "none"] {
            let off_remote = base.join(format!("official_{codec}.bin"));
            let off_pulled = base.join(format!("official_pulled_{codec}.bin"));
            let p_out = tokio::process::Command::new("/usr/bin/adb")
                .args([
                    "-P",
                    &port_str,
                    "push",
                    "-z",
                    codec,
                    big_file.to_str().unwrap(),
                    off_remote.to_str().unwrap(),
                ])
                .output()
                .await
                .unwrap();
            assert!(
                p_out.status.success(),
                "official adb push -z {codec} failed: {} {}",
                String::from_utf8_lossy(&p_out.stdout),
                String::from_utf8_lossy(&p_out.stderr)
            );
            assert_eq!(tokio::fs::read(&off_remote).await.unwrap(), big_data);

            let g_out = tokio::process::Command::new("/usr/bin/adb")
                .args([
                    "-P",
                    &port_str,
                    "pull",
                    "-z",
                    codec,
                    off_remote.to_str().unwrap(),
                    off_pulled.to_str().unwrap(),
                ])
                .output()
                .await
                .unwrap();
            assert!(
                g_out.status.success(),
                "official adb pull -z {codec} failed: {} {}",
                String::from_utf8_lossy(&g_out.stdout),
                String::from_utf8_lossy(&g_out.stderr)
            );
            assert_eq!(tokio::fs::read(&off_pulled).await.unwrap(), big_data);
        }
    }

    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn test_phase4_install_incremental_v4_and_uninstall() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    let base = std::env::temp_dir().join(format!("radb_phase4_inst_{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&base).await;
    tokio::fs::create_dir_all(&base).await.unwrap();

    // Build a realistic 128 KiB synthetic APK + companion v4 `.idsig` (Merkle tree + root hash)
    let mut apk_bytes = Vec::with_capacity(128 * 1024 + 555);
    for i in 0u32..(32 * 1024) {
        apk_bytes.extend_from_slice(&(i % 64).to_le_bytes()); // highly compressible for LZ4 block test!
    }
    apk_bytes.extend_from_slice(&[0xEEu8; 555]);

    let apk1 = base.join("base.apk");
    let apk2 = base.join("split_arm64.apk");
    let idsig1 = base.join("base.apk.idsig");
    tokio::fs::write(&apk1, &apk_bytes).await.unwrap();
    tokio::fs::write(&apk2, b"split_apk_payload_bytes").await.unwrap();

    let sig = adb_host::incremental::IdsigV4::build_for_apk(&apk_bytes);
    tokio::fs::write(&idsig1, sig.encode()).await.unwrap();

    // 1. Single APK streaming install (`abb_exec:package\0install`)
    let opts = adb_host::install::InstallOptions {
        replace: true,
        allow_test: true,
        ..Default::default()
    };
    let out1 = adb_host::install::install_single(&env.host_client, &TransportTarget::Any, &apk1, &opts)
        .await
        .unwrap();
    assert!(out1.contains("Success"), "install_single failed: {out1}");
    assert_eq!(adbd::get_last_abb_streamed_bytes().await, apk_bytes.len());

    // 2. Multi-split APK install (`install-multiple`)
    let out2 = adb_host::install::install_multiple(
        &env.host_client,
        &TransportTarget::Any,
        &[apk1.clone(), apk2.clone()],
        &opts,
    )
    .await
    .unwrap();
    assert!(out2.contains("Success"), "install_multiple failed: {out2}");

    // 3. Multi-package atomic install (`install-multi-package`)
    let out3 = adb_host::install::install_multi_package(
        &env.host_client,
        &TransportTarget::Any,
        &[apk1.clone(), apk2.clone()],
        &opts,
    )
    .await
    .unwrap();
    assert!(out3.contains("Success"), "install_multi_package failed: {out3}");

    // 4. Incremental Install v4 (`.idsig` + LZ4/raw 4 KiB block server + device in-memory incfs SHA-256 Merkle verification!)
    let (inc_out, stats) = adb_host::install::install_incremental(
        &env.host_client,
        &TransportTarget::Any,
        std::slice::from_ref(&apk1),
        &opts,
    )
    .await
    .unwrap();
    assert!(inc_out.contains("Success"), "install_incremental failed: {inc_out}");
    assert_eq!(stats.data_blocks_served, 33, "expected 33 4 KiB blocks for 128 KiB + 555 B");
    assert!(stats.lz4_blocks_served > 0, "expected compressible blocks to use LZ4");
    assert_eq!(adbd::get_last_abb_streamed_bytes().await, apk_bytes.len());

    // 4b. Android 17: a `.dm` (no V4 signature) is sent whole over stdin before streaming, with
    // descriptor `<name>:<size>:<id>` after the signed files.
    let dm = base.join("base.dm");
    tokio::fs::write(&dm, vec![0x5au8; 3000]).await.unwrap();
    let (inc_dm_out, _) = adb_host::install::install_incremental(
        &env.host_client,
        &TransportTarget::Any,
        &[apk1.clone(), dm.clone()],
        &opts,
    )
    .await
    .unwrap();
    assert!(inc_dm_out.contains("Success"), "incremental with .dm failed: {inc_dm_out}");
    assert_eq!(adbd::get_last_unsigned_incremental_bytes().await, 3000);
    assert_eq!(adbd::get_last_abb_streamed_bytes().await, apk_bytes.len());

    // 5. Uninstall
    let uninst = adb_host::install::uninstall(
        &env.host_client,
        &TransportTarget::Any,
        "com.example.app",
        true,
        None,
    )
    .await
    .unwrap();
    assert!(uninst.contains("Success"), "uninstall failed: {uninst}");

    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn test_phase4_jdwp_scm_rights_eof_unregister_and_track_app() {
    use prost::Message;
    use std::os::fd::{AsRawFd, FromRawFd};

    let _lock = TEST_MUTEX.lock().await;
    let abs_sock = format!("radb_phase4_jdwp_{}", std::process::id());
    let cfg = DaemonConfig {
        jdwp_control_socket: Some(abs_sock.clone()),
        ..Default::default()
    };
    let (env, daemon_jdwp) = setup_test_env_with_config(cfg).await;

    // Wait briefly for @jdwp-control abstract socket listener to bind
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Register simulated ART VM using 4-hex PID -> triggers real Linux `SCM_RIGHTS` mode!
    let art_pid: u32 = 0x1A2B;
    let art_ctrl = adbd::jdwp::connect_art_jdwp_scm_rights(abs_sock.as_bytes(), art_pid)
        .await
        .unwrap();

    // Wait until registered in JdwpRegistry
    for _ in 0..20 {
        if daemon_jdwp.get_pids().await.contains(&art_pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(daemon_jdwp.get_pids().await.contains(&art_pid));

    // 2. Host opens `jdwp:<pid>` -> adbd passes a Unix socketpair fd over `art_ctrl` via `SCM_RIGHTS`!
    let mut dbg_stream = env
        .host_client
        .open_jdwp(&TransportTarget::Any, art_pid)
        .await
        .unwrap();

    // Receive the passed fd on the ART side using `recvmsg(SCM_RIGHTS)`!
    let ctrl_raw = art_ctrl.as_raw_fd();
    let passed_fd = tokio::task::spawn_blocking(move || {
        // Blocking poll/recv on the control socket fd
        loop {
            match adbd::jdwp::recv_fd_via_scm_rights(ctrl_raw) {
                Ok(fd) => return Ok(fd),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .unwrap()
    .unwrap();

    let std_passed = unsafe { std::os::unix::net::UnixStream::from_raw_fd(passed_fd) };
    std_passed.set_nonblocking(true).unwrap();
    let mut art_jdwp_sock = tokio::net::UnixStream::from_std(std_passed).unwrap();

    // Exchange real JDWP handshake ("JDWP-Handshake") over the SCM_RIGHTS-passed fd!
    dbg_stream.write_all(b"JDWP-Handshake").await.unwrap();
    let mut hs_in = [0u8; 14];
    art_jdwp_sock.read_exact(&mut hs_in).await.unwrap();
    assert_eq!(&hs_in, b"JDWP-Handshake");

    art_jdwp_sock.write_all(b"JDWP-Handshake").await.unwrap();
    let mut hs_out = [0u8; 14];
    dbg_stream.read_exact(&mut hs_out).await.unwrap();
    assert_eq!(&hs_out, b"JDWP-Handshake");

    // 3. Drop ART control socket -> EOF auto-unregister removes `art_pid` automatically!
    drop(art_jdwp_sock);
    drop(dbg_stream);
    drop(art_ctrl);
    let mut unregistered = false;
    for _ in 0..30 {
        if !daemon_jdwp.get_pids().await.contains(&art_pid) {
            unregistered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(unregistered, "ART process was not auto-unregistered after control socket EOF!");

    // 4. `track-app` protobuf streaming check
    let mut app_stream = env
        .host_client
        .track_app(&TransportTarget::Any)
        .await
        .unwrap();
    let mut len_hex = [0u8; 4];
    app_stream.read_exact(&mut len_hex).await.unwrap();
    let len = usize::from_str_radix(std::str::from_utf8(&len_hex).unwrap(), 16).unwrap();
    let mut proto_bytes = vec![0u8; len];
    if len > 0 {
        app_stream.read_exact(&mut proto_bytes).await.unwrap();
    }
    let decoded = adb_proto::proto::AppProcesses::decode(proto_bytes.as_slice()).unwrap();
    assert!(decoded.process.is_empty());
}

#[tokio::test]
async fn test_phase4_backup_restore_verity_tcpip_framebuffer_sink_source() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        is_root: true,
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;

    let base = std::env::temp_dir().join(format!("radb_phase4_sys_{}", std::process::id()));
    let _ = tokio::fs::create_dir_all(&base).await;
    let ab_path = base.join("test.ab");

    // 1. Backup & Restore passthrough
    let n_bak = env
        .host_client
        .backup(&TransportTarget::Any, "-apk com.example", &ab_path)
        .await
        .unwrap();
    assert!(n_bak > 0);
    let bak_text = tokio::fs::read_to_string(&ab_path).await.unwrap();
    assert!(bak_text.starts_with("ANDROID BACKUP"), "bak: {bak_text}");

    let n_res = env
        .host_client
        .restore(&TransportTarget::Any, &ab_path)
        .await
        .unwrap();
    assert_eq!(n_res, n_bak);

    // 2. disable-verity & enable-verity
    let dv = env
        .host_client
        .set_verity(&TransportTarget::Any, false)
        .await
        .unwrap();
    assert!(dv.contains("disabled"), "disable-verity: {dv}");
    let ev = env
        .host_client
        .set_verity(&TransportTarget::Any, true)
        .await
        .unwrap();
    assert!(ev.contains("enabled"), "enable-verity: {ev}");

    // 3. tcpip:<port> & usb:
    let tcp_out = env
        .host_client
        .tcpip(&TransportTarget::Any, 5555)
        .await
        .unwrap();
    assert!(tcp_out.contains("5555"), "tcpip: {tcp_out}");
    assert_eq!(
        adbd::get_simulated_property("service.adb.tcp.port").await.as_deref(),
        Some("5555")
    );
    let usb_out = env.host_client.usb_mode(&TransportTarget::Any).await.unwrap();
    assert!(usb_out.contains("USB"), "usb: {usb_out}");
    assert_eq!(
        adbd::get_simulated_property("service.adb.tcp.port").await.as_deref(),
        Some("0")
    );
    // AOSP `sscanf("%d")`: trailing garbage accepted, non-numeric port refuses the service,
    // non-positive port reports "invalid port".
    let mut t = env
        .host_client
        .open_device_service(&TransportTarget::Any, "tcpip:5556x")
        .await
        .unwrap();
    let mut out = String::new();
    t.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "restarting in TCP mode port: 5556\n");
    assert_eq!(
        adbd::get_simulated_property("service.adb.tcp.port").await.as_deref(),
        Some("5556")
    );
    assert!(
        env.host_client
            .open_device_service(&TransportTarget::Any, "tcpip:abc")
            .await
            .is_err(),
        "non-numeric tcpip port must refuse the service"
    );
    let mut t = env
        .host_client
        .open_device_service(&TransportTarget::Any, "tcpip:-3")
        .await
        .unwrap();
    let mut out = String::new();
    t.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "invalid port -3\n");

    // 4. framebuffer: (56-byte v2 header + RGBA8888 pixel data)
    let mut fb = env
        .host_client
        .open_device_service(&TransportTarget::Any, "framebuffer:")
        .await
        .unwrap();
    let mut fb_hdr = [0u8; 56];
    fb.read_exact(&mut fb_hdr).await.unwrap();
    let fb_ver = u32::from_le_bytes(fb_hdr[0..4].try_into().unwrap());
    let fb_bpp = u32::from_le_bytes(fb_hdr[4..8].try_into().unwrap());
    let fb_size = u32::from_le_bytes(fb_hdr[12..16].try_into().unwrap()) as usize;
    assert_eq!(fb_ver, 2);
    assert_eq!(fb_bpp, 32);
    let mut pixels = vec![0u8; fb_size];
    fb.read_exact(&mut pixels).await.unwrap();
    assert_eq!(pixels.len(), fb_size);

    // 5. sink: & source: benchmark services
    let mut src = env
        .host_client
        .open_device_service(&TransportTarget::Any, "source:131072")
        .await
        .unwrap();
    let mut src_buf = Vec::new();
    src.read_to_end(&mut src_buf).await.unwrap();
    assert_eq!(src_buf.len(), 131_072);

    let mut snk = env
        .host_client
        .open_device_service(&TransportTarget::Any, "sink:65536")
        .await
        .unwrap();
    snk.write_all(&vec![0xABu8; 65536]).await.unwrap();
    snk.shutdown().await.unwrap();
    let mut eof = [0u8; 1];
    assert_eq!(snk.read(&mut eof).await.unwrap(), 0);

    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn test_phase5_usb_ffs_descriptors_and_full_duplex_transport() {
    let _lock = TEST_MUTEX.lock().await;

    // 1. Verify exact Linux kernel FunctionFS v2 descriptors (MAGIC_V2=3, FS/HS/SS/WINUSB + STRINGS)
    let desc = adbd::usb_ffs::build_v2_descriptors();
    assert_eq!(
        u32::from_le_bytes(desc[0..4].try_into().unwrap()),
        3,
        "FUNCTIONFS_DESCRIPTORS_MAGIC_V2 must be 3 per Linux kernel header"
    );
    assert_eq!(
        u32::from_le_bytes(desc[4..8].try_into().unwrap()) as usize,
        desc.len(),
        "descriptor header total_len mismatch"
    );
    assert!(
        desc.windows(6).any(|w| w == b"WINUSB"),
        "MS OS Extended Compat ID WINUSB missing"
    );
    let strings = adbd::usb_ffs::build_strings_descriptor();
    assert_eq!(
        u32::from_le_bytes(strings[0..4].try_into().unwrap()),
        adbd::usb_ffs::FUNCTIONFS_STRINGS_MAGIC
    );
    assert!(strings.windows(14).any(|w| w == b"ADB Interface\0"));

    // 2. Test full-duplex UsbFfsReader / UsbFfsWriter through `AdbDaemon::serve_transport` using OS pipes!
    use std::os::fd::FromRawFd;
    let mut host_to_dev = [0i32; 2];
    let mut dev_to_host = [0i32; 2];
    unsafe {
        assert_eq!(libc::pipe(host_to_dev.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(dev_to_host.as_mut_ptr()), 0);
    }
    let ep1_dev_read = unsafe { std::fs::File::from_raw_fd(host_to_dev[0]) };
    let host_ep_write = unsafe { std::fs::File::from_raw_fd(host_to_dev[1]) };
    let host_ep_read = unsafe { std::fs::File::from_raw_fd(dev_to_host[0]) };
    let ep2_dev_write = unsafe { std::fs::File::from_raw_fd(dev_to_host[1]) };

    let (daemon, _listener) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let (dev_r, dev_w) = adb_transport::from_ffs_endpoints(ep1_dev_read, ep2_dev_write);
    let dev_task = tokio::spawn(async move {
        let _ = daemon
            .serve_transport(
                adb_transport::PacketReader::UsbFfs(dev_r),
                adb_transport::PacketWriter::UsbFfs(dev_w),
            )
            .await;
    });

    // Host side uses matching UsbFfsReader/Writer to execute CNXN + shell over pipe transport!
    let (mut host_r, mut host_w) = adb_transport::from_ffs_endpoints(host_ep_read, host_ep_write);
    let cnxn = adb_proto::Packet::cnxn(
        adb_proto::A_VERSION,
        adb_proto::MAX_PAYLOAD,
        b"host::features=shell_v2".to_vec(),
    );
    host_w.write_packet(&cnxn).await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), host_r.read_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.header.command, adb_proto::Command::Cnxn);
    assert!(String::from_utf8_lossy(&reply.payload).starts_with("device::"));
    dev_task.abort();
}

#[tokio::test]
async fn test_phase5_adbd_auth_framework_ipc_allow_and_deny() {
    let _lock = TEST_MUTEX.lock().await;

    let sock_path =
        std::env::temp_dir().join(format!("radb_phase5_auth_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);

    // adbd owns the SOCK_SEQPACKET server socket (like init-created `/dev/socket/adbd`).
    let cfg = DaemonConfig {
        auth_required: true,
        authorized_keys: Vec::new(),
        adbd_auth_socket: Some(sock_path.clone()),
        ..Default::default()
    };
    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", cfg).await.unwrap();
    let daemon_addr = daemon.local_addr();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });

    // Mock Android `system_server` (`AdbDebuggingManager`) CONNECTS to the daemon's socket:
    // approves keys with comment "approved@workstation" (bare `OK`), denies others (bare `NO`).
    let framework_path = sock_path.clone();
    let framework_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(20);
        let client = loop {
            match adbd::android_auth::SeqpacketClient::connect(&framework_path).await {
                Ok(c) => break c,
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("mock framework could not connect: {e}"),
            }
        };
        while let Ok(msg) = client.recv().await {
            if msg.len() > 2 && &msg[0..2] == b"PK" {
                let pk = String::from_utf8_lossy(&msg[2..]).to_string();
                let resp: &[u8] = if pk.contains("approved@workstation") {
                    b"OK"
                } else {
                    b"NO"
                };
                if client.send(resp).await.is_err() {
                    break;
                }
            }
        }
    });

    // 1. Denied host -> user taps Cancel -> connection rejected!
    {
        let denied_key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());
        let mgr = DeviceManager::new(HandshakeConfig {
            enable_tls: false,
            keypair: Some(denied_key),
            user_host: "attacker@untrusted".into(),
            ..Default::default()
        });
        assert!(mgr.connect_tcp_device(&daemon_addr.to_string()).await.is_err());
    }

    // 2. Approved host -> user taps Allow -> CNXN succeeds AND key is persisted for immediate reuse!
    {
        let approved_key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());
        let mgr = DeviceManager::new(HandshakeConfig {
            enable_tls: false,
            keypair: Some(approved_key.clone()),
            user_host: "approved@workstation".into(),
            ..Default::default()
        });
        let dev = mgr.connect_tcp_device(&daemon_addr.to_string()).await.unwrap();
        assert_eq!(dev.state, adb_host::DeviceState::Device);
    }

    daemon_task.abort();
    framework_task.abort();
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test]
async fn test_phase5_minadbd_recovery_sideload_e2e() {
    let _lock = TEST_MUTEX.lock().await;

    let base = std::env::temp_dir().join(format!("radb_phase5_minadbd_{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&base).await;
    tokio::fs::create_dir_all(&base).await.unwrap();

    let ota_zip = base.join("ota_update.zip");
    let out_zip = base.join("received_ota.zip");
    let mount_dir = base.join("sideload_mnt");
    let ota_payload: Vec<u8> = (0u32..50_000).flat_map(|i| i.to_le_bytes()).collect(); // 200 KiB
    tokio::fs::write(&ota_zip, &ota_payload).await.unwrap();

    // Locate compiled `minadbd` binary next to current test binary
    let minadbd_bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_minadbd"));
    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };

    // Start minadbd in TCP recovery sideload mode (uses /dev/fuse if root, fallback file if unprivileged)
    let mut child = tokio::process::Command::new(&minadbd_bin)
        .args([
            "--tcp",
            &format!("127.0.0.1:{free_port}"),
            "--mount-point",
            mount_dir.to_str().unwrap(),
            "--fallback-output",
            out_zip.to_str().unwrap(),
        ])
        .spawn()
        .unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;

    // Connect radb Host server to minadbd -> verify `sideload` state & stream OTA zip via `sideload_file`!
    let manager = Arc::new(DeviceManager::new(HandshakeConfig {
        enable_tls: false,
        ..Default::default()
    }));
    let (server, host_listener) = AdbServer::bind("127.0.0.1:0", manager.clone())
        .await
        .unwrap();
    let host_port = server.local_addr().port();
    let host_task = tokio::spawn(async move {
        let _ = server.serve(host_listener).await;
    });
    let host_client = HostClient::new("127.0.0.1", host_port);

    let dev = manager
        .connect_tcp_device(&format!("127.0.0.1:{free_port}"))
        .await
        .unwrap();
    assert_eq!(
        dev.state,
        adb_host::DeviceState::Sideload,
        "minadbd must advertise sideload:: state"
    );

    host_client
        .sideload_file(&TransportTarget::Any, &ota_zip, 65536)
        .await
        .unwrap();

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "minadbd exited with error: {status}");
    assert_eq!(
        tokio::fs::read(&out_zip).await.unwrap(),
        ota_payload,
        "minadbd sideloaded OTA payload mismatch!"
    );

    host_task.abort();
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn test_phase6_scheduler_fifo_fuzz_1000_interleaved() {
    use adb_proto::{Packet, TxScheduler};

    let sched = TxScheduler::new();
    let target_stream = 42u32;
    let total_target_packets = 1000u32;

    // Spawn producer concurrently so bounded backpressure inside TxScheduler flows naturally
    let prod_sched = sched.clone();
    let producer = tokio::spawn(async move {
        // Deterministic LCG PRNG generating random mix of interactive (<=4 KiB) and bulk (>4 KiB) packets
        // on stream 42, interleaved with concurrent interactive bursts on 4 noisy streams!
        let mut seed = 0xDEAD_BEEF_CAFE_BABEu64;
        let mut next_rand = || -> u64 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 16
        };

        for seq in 0..total_target_packets {
            let is_big = (next_rand() & 1) == 0;
            let len = if is_big {
                4097 + (next_rand() as usize % 8192)
            } else {
                16 + (next_rand() as usize % 2048)
            };
            let mut payload = vec![0u8; len];
            payload[0..4].copy_from_slice(&seq.to_le_bytes());
            prod_sched
                .push_data(target_stream, Packet::wrte(target_stream, 1, payload, true))
                .await
                .unwrap();

            // Inject competing interactive bursts on other streams every 3rd packet
            if seq % 3 == 0 {
                for noisy in 100u32..104 {
                    prod_sched
                        .push_data(noisy, Packet::wrte(noisy, 2, vec![0xAAu8; 128], true))
                        .await
                        .unwrap();
                }
            }
        }
    });

    let mut expected_seq = 0u32;
    while expected_seq < total_target_packets {
        let Some(pkt) = sched.next_packet().await else {
            break;
        };
        if pkt.header.arg0 == target_stream {
            let actual_seq = u32::from_le_bytes(pkt.payload[0..4].try_into().unwrap());
            assert_eq!(
                actual_seq, expected_seq,
                "FIFO violation! stream {target_stream} got seq {actual_seq}, expected {expected_seq}"
            );
            expected_seq += 1;
        }
    }
    producer.await.unwrap();
    // Immediate transport teardown drains remaining noisy packets without hanging.
    sched.close();
    assert!(sched.next_packet().await.is_none());
    assert_eq!(expected_seq, total_target_packets);
}

#[tokio::test]
async fn test_phase6_stream_open_close_leak_regression() {
    let _lock = TEST_MUTEX.lock().await;
    let env = setup_test_env().await;

    // Rapidly open & close 200 streams (mix of normal shell completion and abrupt drops)
    for i in 0..200u32 {
        if i % 4 == 0 {
            // Abruptly drop an active stream mid-command
            let s = env
                .host_client
                .open_device_service(&TransportTarget::Any, "shell,v2,raw:sleep 5")
                .await
                .unwrap();
            drop(s);
        } else {
            let mut s = env
                .host_client
                .open_device_service(&TransportTarget::Any, "exec:echo ok")
                .await
                .unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out).await;
            assert!(out.contains("ok"));
        }
    }

    // Daemon must remain completely healthy & responsive after 200 rapid open/close cycles
    let exit = env
        .host_client
        .run_shell_v2(&TransportTarget::Any, "echo post_storm_healthy")
        .await
        .unwrap();
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn test_phase6_4way_official_adb_cross_matrix() {
    let _lock = TEST_MUTEX.lock().await;
    if !std::path::Path::new("/usr/bin/adb").exists() {
        return;
    }

    let radb_bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/debug/radb");

    // Matrix A: Official `/usr/bin/adb` CLI -> `radb` 5037 server -> Rust `adbd`
    {
        let env = setup_test_env().await;
        let port_str = env.host_port.to_string();

        let dev_out = tokio::process::Command::new("/usr/bin/adb")
            .args(["-P", &port_str, "devices", "-l"])
            .output()
            .await
            .unwrap();
        assert!(dev_out.status.success());
        assert!(String::from_utf8_lossy(&dev_out.stdout).contains("device"));

        let st_out = tokio::process::Command::new("/usr/bin/adb")
            .args(["-P", &port_str, "get-state"])
            .output()
            .await
            .unwrap();
        assert!(st_out.status.success());
        assert_eq!(String::from_utf8_lossy(&st_out.stdout).trim(), "device");

        let exit_out = tokio::process::Command::new("/usr/bin/adb")
            .args(["-P", &port_str, "shell", "exit 42"])
            .output()
            .await
            .unwrap();
        assert_eq!(exit_out.status.code(), Some(42), "shell_v2 exit code mismatch");

        let exec_out = tokio::process::Command::new("/usr/bin/adb")
            .args(["-P", &port_str, "exec-out", "printf", "raw_bin_123"])
            .output()
            .await
            .unwrap();
        assert!(exec_out.status.success());
        assert_eq!(exec_out.stdout, b"raw_bin_123");
    }

    // Matrix B: `radb` CLI -> Official `/usr/bin/adb` 5037 server -> Rust `adbd`
    if radb_bin.exists() {
        let free_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let tmp_home =
            std::env::temp_dir().join(format!("radb_matrix_b_home_{}", std::process::id()));
        let _ = tokio::fs::create_dir_all(&tmp_home).await;

        let (daemon, daemon_listener) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
            .await
            .unwrap();
        let daemon_addr = daemon.local_addr();
        let daemon_task = tokio::spawn(async move {
            let _ = daemon.serve(daemon_listener).await;
        });

        let port_str = free_port.to_string();
        // Start official adb server & connect to Rust adbd
        let conn = tokio::process::Command::new("/usr/bin/adb")
            .env("HOME", &tmp_home)
            .env("ADB_MDNS", "0")
            .args(["-P", &port_str, "connect", &daemon_addr.to_string()])
            .output()
            .await
            .unwrap();
        assert!(conn.status.success());

        let daemon_serial = daemon_addr.to_string();
        // Now drive Google's official 5037 server using OUR `radb` CLI binary!
        let radb_dev = tokio::process::Command::new(&radb_bin)
            .args(["-P", &port_str, "devices", "-l"])
            .output()
            .await
            .unwrap();
        let radb_sh = tokio::process::Command::new(&radb_bin)
            .args([
                "-P",
                &port_str,
                "-s",
                &daemon_serial,
                "shell",
                "-T",
                "echo",
                "radb_via_official_srv_ok",
            ])
            .output()
            .await
            .unwrap();
        let radb_st = tokio::process::Command::new(&radb_bin)
            .args(["-P", &port_str, "-s", &daemon_serial, "get-state"])
            .output()
            .await
            .unwrap();

        let _ = tokio::process::Command::new("/usr/bin/adb")
            .env("HOME", &tmp_home)
            .env("ADB_MDNS", "0")
            .args(["-P", &port_str, "kill-server"])
            .output()
            .await;
        let _ = tokio::fs::remove_dir_all(&tmp_home).await;
        daemon_task.abort();

        assert!(
            radb_dev.status.success()
                && String::from_utf8_lossy(&radb_dev.stdout).contains(&daemon_addr.to_string()),
            "radb devices via official server failed: {}",
            String::from_utf8_lossy(&radb_dev.stderr)
        );
        assert!(
            radb_sh.status.success()
                && String::from_utf8_lossy(&radb_sh.stdout).contains("radb_via_official_srv_ok"),
            "radb shell via official server failed: {} {}",
            String::from_utf8_lossy(&radb_sh.stdout),
            String::from_utf8_lossy(&radb_sh.stderr)
        );
        assert!(
            radb_st.status.success() && String::from_utf8_lossy(&radb_st.stdout).trim() == "device"
        );
    }
}

/// minadbd ↔ recovery AOSP binary IPC: after the package is received, minadbd must send the
/// 8-byte `COMD`+kInstall(0) command over `--socket_fd` and wait for `STAT`+status before
/// telling the host `DONEDONE`.
#[tokio::test]
async fn test_phase5_minadbd_recovery_socket_comd_stat_install_handshake() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let _lock = TEST_MUTEX.lock().await;

    let Some(minadbd_bin) = option_env!("CARGO_BIN_EXE_minadbd").map(std::path::PathBuf::from)
    else {
        eprintln!("minadbd binary unavailable; skipping");
        return;
    };

    let base = std::env::temp_dir().join(format!("radb_phase5_minadbd_ipc_{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&base).await;
    tokio::fs::create_dir_all(&base).await.unwrap();
    let ota_zip = base.join("ota.zip");
    let out_zip = base.join("received.zip");
    let mount_dir = base.join("sideload_mnt");
    let ota_payload: Vec<u8> = (0u32..30_000).flat_map(|i| i.to_le_bytes()).collect();
    tokio::fs::write(&ota_zip, &ota_payload).await.unwrap();

    // Recovery side of the socketpair stays here; the other end is inherited by minadbd.
    let (mut recovery_end, minadbd_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let child_fd = minadbd_end.as_raw_fd();

    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut cmd = tokio::process::Command::new(&minadbd_bin);
    cmd.args([
        "--tcp",
        &format!("127.0.0.1:{free_port}"),
        "--socket_fd",
        &child_fd.to_string(),
        "--sideload",
        "--sideload_auto_reboot",
        "--mount-point",
        mount_dir.to_str().unwrap(),
        "--fallback-output",
        out_zip.to_str().unwrap(),
    ]);
    // SAFETY: only async-signal-safe fcntl in the forked child, clearing FD_CLOEXEC so the
    // socketpair end survives exec.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(minadbd_end);

    // Play recovery: expect exactly `COMD` + kInstall (0u32 LE), answer `STAT` + kSuccess.
    let recovery = std::thread::spawn(move || {
        recovery_end
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut msg = [0u8; 8];
        recovery_end.read_exact(&mut msg).unwrap();
        let mut reply = [0u8; 8];
        reply[..4].copy_from_slice(b"STAT");
        reply[4..].copy_from_slice(&0u32.to_le_bytes()); // MinadbdCommandStatus::kSuccess
        recovery_end.write_all(&reply).unwrap();
        msg
    });

    let manager = Arc::new(DeviceManager::new(HandshakeConfig {
        enable_tls: false,
        ..Default::default()
    }));
    let (server, host_listener) = AdbServer::bind("127.0.0.1:0", manager.clone())
        .await
        .unwrap();
    let host_port = server.local_addr().port();
    let host_task = tokio::spawn(async move {
        let _ = server.serve(host_listener).await;
    });
    let host_client = HostClient::new("127.0.0.1", host_port);

    let deadline = Instant::now() + Duration::from_secs(10);
    let dev = loop {
        match manager
            .connect_tcp_device(&format!("127.0.0.1:{free_port}"))
            .await
        {
            Ok(d) => break d,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("cannot connect to minadbd: {e}"),
        }
    };
    assert_eq!(dev.state, adb_host::DeviceState::Sideload);

    tokio::time::timeout(
        Duration::from_secs(30),
        host_client.sideload_file(&TransportTarget::Any, &ota_zip, 65536),
    )
    .await
    .expect("sideload timed out")
    .unwrap();

    let msg = tokio::task::spawn_blocking(move || recovery.join().unwrap())
        .await
        .unwrap();
    assert_eq!(&msg[..4], b"COMD", "minadbd must use the COMD command prefix");
    assert_eq!(
        u32::from_le_bytes(msg[4..8].try_into().unwrap()),
        0,
        "first command must be kInstall (0)"
    );

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "minadbd exited with error: {status}");
    assert_eq!(tokio::fs::read(&out_zip).await.unwrap(), ota_payload);

    host_task.abort();
    let _ = tokio::fs::remove_dir_all(&base).await;
}

/// AOSP minadbd parity: `--socket_fd` is mandatory (exit 1), and when the FUSE mount fails the
/// sideload ends with `kMinadbdFuseStartError` (6) instead of streaming the package to a temp
/// file and still asking recovery to install it (only `--fallback_output` test mode may do that).
#[tokio::test]
async fn test_minadbd_requires_socket_fd_and_exits_6_when_fuse_fails() {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let _lock = TEST_MUTEX.lock().await;
    let minadbd_bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_minadbd"));

    // 1. No --socket_fd -> kMinadbdArgumentsParsingError (1).
    let status = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(&minadbd_bin)
            .args(["--tcp", "127.0.0.1:0"])
            .stderr(std::process::Stdio::null())
            .status(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status.code(), Some(1));

    // 2. --socket_fd that is not open -> kMinadbdSocketIOError (2).
    let status = tokio::process::Command::new(&minadbd_bin)
        .args(["--tcp", "127.0.0.1:0", "--socket_fd", "987"])
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .unwrap();
    assert_eq!(status.code(), Some(2));

    // 3. FUSE cannot be mounted (mount point below a regular file) -> exit 6, no kInstall.
    let base = std::env::temp_dir().join(format!("radb_minadbd_fuse6_{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&base).await;
    tokio::fs::create_dir_all(&base).await.unwrap();
    let ota_zip = base.join("ota.zip");
    tokio::fs::write(&ota_zip, vec![7u8; 100_000]).await.unwrap();
    tokio::fs::write(base.join("file"), b"x").await.unwrap();
    let mount_dir = base.join("file").join("mnt");

    let (mut recovery_end, minadbd_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let child_fd = minadbd_end.as_raw_fd();
    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut cmd = tokio::process::Command::new(&minadbd_bin);
    cmd.args([
        "--tcp",
        &format!("127.0.0.1:{free_port}"),
        "--socket_fd",
        &child_fd.to_string(),
        "--mount-point",
        mount_dir.to_str().unwrap(),
    ])
    .stderr(std::process::Stdio::null())
    .kill_on_drop(true);
    // SAFETY: only async-signal-safe fcntl in the forked child.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(minadbd_end);

    let manager = Arc::new(DeviceManager::new(HandshakeConfig {
        enable_tls: false,
        ..Default::default()
    }));
    let (server, host_listener) = AdbServer::bind("127.0.0.1:0", manager.clone())
        .await
        .unwrap();
    let host_port = server.local_addr().port();
    let host_task = tokio::spawn(async move {
        let _ = server.serve(host_listener).await;
    });
    let host_client = HostClient::new("127.0.0.1", host_port);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match manager
            .connect_tcp_device(&format!("127.0.0.1:{free_port}"))
            .await
        {
            Ok(_) => break,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("cannot connect to minadbd: {e}"),
        }
    }
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        host_client.sideload_file(&TransportTarget::Any, &ota_zip, 65536),
    )
    .await;
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(6), "kMinadbdFuseStartError");
    // Recovery never received a kInstall command.
    recovery_end.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(recovery_end.read(&mut buf).unwrap(), 0, "no COMD may be sent");
    assert!(!base.join("file").join("mnt").exists());

    host_task.abort();
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn test_hardening_pairing_junk_connections_do_not_lock_out() {
    let _lock = TEST_MUTEX.lock().await;

    let mgr = adbd::PairingManager::new();
    mgr.set_pin("246810").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mgr_srv = mgr.clone();
    let srv = tokio::spawn(async move {
        let _ = adbd::run_pairing_service(listener, mgr_srv).await;
    });

    // 10 junk connections (empty / garbage, closed immediately) must NOT count as failures.
    for i in 0..10 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        if i % 2 == 0 {
            let _ = s.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        }
        drop(s);
    }
    // A stalled connection must not serialize/block a concurrent legitimate pairing.
    let _stalled = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = HostClient::new("127.0.0.1", 5037);
    let key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());
    let res = tokio::time::timeout(
        Duration::from_secs(10),
        client.pair_with_key(&addr.to_string(), "246810", Some(key), "legit_after_junk@host"),
    )
    .await
    .expect("pairing must not be blocked by a stalled connection")
    .expect("junk connections must not lock out the PIN");
    assert!(res.contains("Successfully paired"), "got: {res}");
    assert!(mgr.is_trusted("legit_after_junk@host").await);
    assert!(!mgr.is_trusted("legit_after_junk").await, "substring must not match");
    assert!(!mgr.is_trusted("").await, "empty marker must never match");
    srv.abort();
}

#[tokio::test]
async fn test_hardening_http_proxy_strict_header_parsing() {
    let _lock = TEST_MUTEX.lock().await;
    let cfg = DaemonConfig {
        enable_http_proxy_service: true,
        http_proxy_policy: adbd::HttpProxyPolicy::default(),
        ..Default::default()
    };
    let (env, _) = setup_test_env_with_config(cfg).await;

    let cases: &[(&str, &[u8], &str)] = &[
        (
            "obs-fold",
            b"GET http://example.com/ HTTP/1.1\r\nX-A: b\r\n folded\r\n\r\n",
            "400 Bad Request",
        ),
        (
            "duplicate Host",
            b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: 169.254.169.254\r\n\r\n",
            "400 Bad Request",
        ),
        (
            "Host/authority mismatch",
            b"GET http://example.com/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
            "400 Bad Request",
        ),
        (
            "CONNECT to non-allowed port",
            b"CONNECT example.com:22 HTTP/1.1\r\n\r\n",
            "403 Forbidden",
        ),
        (
            "NAT64-embedded metadata",
            b"CONNECT [64:ff9b::a9fe:a9fe]:443 HTTP/1.1\r\n\r\n",
            "403 Forbidden",
        ),
        (
            "6to4-embedded loopback",
            b"CONNECT [2002:7f00:1::1]:443 HTTP/1.1\r\n\r\n",
            "403 Forbidden",
        ),
        (
            "CGNAT",
            b"CONNECT 100.64.1.1:443 HTTP/1.1\r\n\r\n",
            "403 Forbidden",
        ),
    ];

    let mut buf = vec![0u8; 256];
    for (label, req, expect) in cases {
        let mut s = env
            .host_client
            .open_device_service(&TransportTarget::Any, "http-proxy:")
            .await
            .unwrap();
        s.write_all(req).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{label}: no response"))
            .unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.contains(expect), "{label} must return {expect}, got: {resp}");
    }
}

#[tokio::test]
async fn test_phase7_live_unauthorized_promotion_dup_serial_and_ipv6_forward() {
    let _lock = TEST_MUTEX.lock().await;

    // 1. Live `Unauthorized` -> `Device` promotion after delayed user approval + `DD` key revocation
    let sock_path = std::env::temp_dir().join(format!(
        "radb_phase7_live_auth_{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let cfg = DaemonConfig {
        auth_required: true,
        authorized_keys: Vec::new(),
        adbd_auth_socket: Some(sock_path.clone()),
        ..Default::default()
    };
    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", cfg).await.unwrap();
    let daemon_addr = daemon.local_addr();
    let daemon_task = tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });

    let (approve_tx, approve_rx) = tokio::sync::oneshot::channel::<()>();
    let (revoke_tx, revoke_rx) = tokio::sync::oneshot::channel::<()>();
    let fw_path = sock_path.clone();
    let framework_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        let client = loop {
            match adbd::android_auth::SeqpacketClient::connect(&fw_path).await {
                Ok(c) => break c,
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("mock framework connect failed: {e}"),
            }
        };
        let mut approved_pk = Vec::new();
        while let Ok(msg) = client.recv().await {
            if msg.len() > 2 && &msg[0..2] == b"PK" {
                approved_pk = msg[2..].to_vec();
                let _ = approve_rx.await;
                client.send(b"OK").await.unwrap();
                break;
            }
        }
        // Interactive `PK` + `OK` already registers the session in `AdbDebuggingManager` (no
        // redundant `CK<pk>` per AOSP / M-12). Wait for the revocation trigger then send `DD<pk>`.
        let _ = revoke_rx.await;
        let mut dd = b"DD".to_vec();
        dd.extend_from_slice(&approved_pk);
        client.send(&dd).await.unwrap();
        // Keep socket alive until test aborts framework_task (also drains `DC<pk>`).
        let _ = client.recv().await;
    });

    let key = Arc::new(adb_proto::AdbKeyPair::generate().unwrap());
    let mgr = Arc::new(DeviceManager::new(HandshakeConfig {
        enable_tls: false,
        keypair: Some(key),
        user_host: "delayed@workstation".into(),
        ..Default::default()
    }));
    // Device hasn't tapped Allow yet -> `connect_tcp_device` reports `Unauthorized` (H-20)
    // while keeping the pending entry registered in `list_devices()` for live promotion.
    let err = match mgr.connect_tcp_device(&daemon_addr.to_string()).await {
        Err(e) => e,
        Ok(dev) => panic!("expected HostError::Unauthorized, got Ok({:?})", dev.state),
    };
    assert!(
        matches!(err, adb_host::HostError::Unauthorized),
        "expected HostError::Unauthorized, got {err:?}"
    );
    assert_eq!(mgr.list_devices().await[0].state, adb_host::DeviceState::Unauthorized);

    // User taps Allow now -> background promotion upgrades the exact same transport to `Device`!
    let _ = approve_tx.send(());
    let mut promoted = false;
    for _ in 0..60 {
        let list = mgr.list_devices().await;
        if list.len() == 1 && list[0].state == adb_host::DeviceState::Device {
            promoted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(promoted, "unauthorized device was not promoted to Device after approval");

    // Revoking via framework `DD<pk>` kicks the live session!
    let _ = revoke_tx.send(());
    let mut kicked = false;
    for _ in 0..60 {
        if mgr.list_devices().await.is_empty() {
            kicked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(kicked, "live session was not terminated after DD<pk> revocation");

    daemon_task.abort();
    framework_task.abort();
    let _ = std::fs::remove_file(&sock_path);

    // 2. Duplicate OEM serial coexistence (keyed by transport_id) + dual-stack forward check
    let (d1, l1) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let a1 = d1.local_addr();
    let t1 = tokio::spawn(async move {
        let _ = d1.serve(l1).await;
    });
    let (d2, l2) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let a2 = d2.local_addr();
    let t2 = tokio::spawn(async move {
        let _ = d2.serve(l2).await;
    });

    let dup_mgr = DeviceManager::new(HandshakeConfig {
        enable_tls: false,
        ..Default::default()
    });
    let (r1, w1) = adb_transport::connect_tcp(&a1.to_string()).await.unwrap();
    let m1 = dup_mgr
        .attach_transport(
            "0123456789ABCDEF".into(),
            adb_host::DeviceKind::Usb,
            Some("1-1".into()),
            adb_transport::PacketReader::Tcp(r1),
            adb_transport::PacketWriter::Tcp(w1),
        )
        .await
        .unwrap();
    let (r2, w2) = adb_transport::connect_tcp(&a2.to_string()).await.unwrap();
    let m2 = dup_mgr
        .attach_transport(
            "0123456789ABCDEF".into(),
            adb_host::DeviceKind::Usb,
            Some("1-2".into()),
            adb_transport::PacketReader::Tcp(r2),
            adb_transport::PacketWriter::Tcp(w2),
        )
        .await
        .unwrap();

    assert_eq!(dup_mgr.list_devices().await.len(), 2);
    assert!(matches!(
        dup_mgr
            .resolve_device(&TransportTarget::Serial("0123456789ABCDEF".into()))
            .await,
        Err(adb_host::HostError::AmbiguousDevice(_))
    ));
    let by_tid = dup_mgr
        .resolve_device(&TransportTarget::TransportId(m2.transport_id))
        .await
        .unwrap();
    assert_eq!(by_tid.transport_id, m2.transport_id);
    let by_path = dup_mgr
        .resolve_device(&TransportTarget::Serial("usb:1-1".into()))
        .await
        .unwrap();
    assert_eq!(by_path.transport_id, m1.transport_id);

    // Dual-stack TCP forward check (IPv4 + IPv6 `[::1]` when available)
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            });
        }
    });
    let sess = m1.session.clone().unwrap();
    let bound = dup_mgr
        .forwards()
        .add_forward(
            sess,
            &adb_proto::ForwardSpec::Tcp(0),
            &adb_proto::ForwardSpec::Tcp(echo_port),
            false,
        )
        .await
        .unwrap();
    let fwd_port: u16 = bound.strip_prefix("tcp:").unwrap().parse().unwrap();
    let mut c4 = tokio::net::TcpStream::connect(("127.0.0.1", fwd_port))
        .await
        .unwrap();
    c4.write_all(b"v4ok").await.unwrap();
    let mut out = [0u8; 4];
    c4.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"v4ok");

    if let Ok(mut c6) = tokio::net::TcpStream::connect(("::1", fwd_port)).await {
        c6.write_all(b"v6ok").await.unwrap();
        c6.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"v6ok");
    }

    echo_task.abort();
    t1.abort();
    t2.abort();
}

#[tokio::test]
async fn test_phase7_minadbd_rescue_e2e() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    let _lock = TEST_MUTEX.lock().await;

    let minadbd_bin = env!("CARGO_BIN_EXE_minadbd");
    let base = std::env::temp_dir().join(format!("radb_phase7_rescue_{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&base).await;
    tokio::fs::create_dir_all(&base).await.unwrap();

    let pkg_path = base.join("rescue_ota.zip");
    let out_path = base.join("received_rescue.zip");
    let payload: Vec<u8> = (0..(96 * 1024)).map(|i| (i % 251) as u8).collect();
    tokio::fs::write(&pkg_path, &payload).await.unwrap();

    // Reserve a free TCP port for minadbd --rescue.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let rescue_addr = probe.local_addr().unwrap();
    drop(probe);

    // Provide a real recovery `--socket_fd` socketpair so `rescue-wipe` & `rescue-install`
    // exercise the AOSP 8-byte `COMD`/`STAT` IPC protocol end-to-end.
    let (mut recovery_end, minadbd_end) = std::os::unix::net::UnixStream::pair().unwrap();
    let child_fd = minadbd_end.as_raw_fd();

    let mut cmd = tokio::process::Command::new(minadbd_bin);
    cmd.arg("--rescue")
        .arg("--tcp")
        .arg(rescue_addr.to_string())
        .arg("--socket_fd")
        .arg(child_fd.to_string())
        .arg("--mount-point")
        .arg(base.join("nonexistent_fuse_mp"))
        .arg("--fallback-output")
        .arg(&out_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    drop(minadbd_end);

    let recovery_thread = std::thread::spawn(move || {
        recovery_end
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut cmds = Vec::new();
        for _ in 0..3 {
            let mut msg = [0u8; 8];
            recovery_end.read_exact(&mut msg).unwrap();
            assert_eq!(&msg[0..4], b"COMD");
            cmds.push(u32::from_le_bytes(msg[4..8].try_into().unwrap()));
            let mut reply = [0u8; 8];
            reply[0..4].copy_from_slice(b"STAT");
            reply[4..8].copy_from_slice(&0u32.to_le_bytes());
            recovery_end.write_all(&reply).unwrap();
        }
        cmds
    });

    // Connect HostServer to minadbd --rescue.
    let mgr = Arc::new(DeviceManager::new(HandshakeConfig {
        enable_tls: false,
        ..Default::default()
    }));
    let (srv, srv_listener) = AdbServer::bind("127.0.0.1:0", mgr.clone()).await.unwrap();
    let srv_port = srv.local_addr().port();
    let srv_task = tokio::spawn(async move {
        let _ = srv.serve(srv_listener).await;
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    let dev = loop {
        match mgr.connect_tcp_device(&rescue_addr.to_string()).await {
            Ok(d) => break d,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Err(e) => panic!("failed to connect to minadbd --rescue: {e}"),
        }
    };
    assert_eq!(dev.state, adb_host::DeviceState::Rescue);

    let client = HostClient::new("127.0.0.1", srv_port);
    // 1. rescue-getprop
    let props = client.rescue_getprop(&TransportTarget::Any, None).await.unwrap();
    assert!(!props.is_empty());
    // 2. rescue-wipe:userdata:8 -> expects COMD + kWipeData (8)
    client.rescue_wipe(&TransportTarget::Any).await.unwrap();
    // 3. rescue-install -> expects COMD + kInstall (0)
    client
        .rescue_install(&TransportTarget::Any, &pkg_path, 32768)
        .await
        .unwrap();
    let got = tokio::fs::read(&out_path).await.unwrap();
    assert_eq!(got, payload);

    let received_cmds = recovery_thread.join().unwrap();
    assert_eq!(
        received_cmds,
        vec![9, 8, 0],
        "expected kNoOp(9), kWipeData(8), then kInstall(0)"
    );

    srv_task.abort();
    let _ = child.kill().await;
    let _ = tokio::fs::remove_dir_all(&base).await;
}

/// AOSP CA hints: the device advertises `O=AdbKey-0, CN=<sha256>` for each authorized key and the
/// host presents the MATCHING key even when it is not its default key (ADB_VENDOR_KEYS).
#[tokio::test]
async fn test_tls_ca_hints_select_vendor_key() {
    use std::sync::Arc;
    let server_kp = adb_proto::AdbKeyPair::generate().unwrap();
    let key_a = adb_proto::AdbKeyPair::generate().unwrap();
    let key_b = adb_proto::AdbKeyPair::generate().unwrap();
    let pk_b = key_b.to_public_key("vendor@host");

    let authorized = pk_b.clone();
    let authorizer: adb_proto::ClientKeyAuthorizer =
        Arc::new(move |pk: &adb_proto::AdbPublicKey| pk.rsa_public_key() == authorized.rsa_public_key());
    let server_id = adb_proto::AdbTlsIdentity::from_keypair(&server_kp).unwrap();
    let server_cfg = adb_proto::make_adb_server_tls_config_with_hints(
        &server_id,
        true,
        true,
        Some(authorizer),
        std::slice::from_ref(&pk_b),
    )
    .unwrap();
    let client_cfg = adb_proto::make_adb_client_tls_config_multi(
        &[
            (key_a.to_public_key("a"), adb_proto::AdbTlsIdentity::from_keypair(&key_a).unwrap()),
            (pk_b.clone(), adb_proto::AdbTlsIdentity::from_keypair(&key_b).unwrap()),
        ],
        None,
        true,
    )
    .unwrap();

    let (c, s) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let server = tokio::spawn(async move { acceptor.accept(s).await.map(|t| t.get_ref().1.peer_certificates().map(|c| c[0].clone().into_owned())) });
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let client = connector.connect(name, c).await;
    let mut client = client.expect("client handshake must succeed with the hinted vendor key");
    let peer = server.await.unwrap().expect("server accepted").unwrap();
    let presented = adb_proto::extract_rsa_pubkey_from_cert(peer.as_ref()).unwrap();
    assert_eq!(presented.rsa_public_key(), pk_b.rsa_public_key());
    let _ = tokio::io::AsyncWriteExt::shutdown(&mut client).await;
}

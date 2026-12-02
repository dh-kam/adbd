//! Regression tests pinning behaviours that were verified against the official adb 34 / AOSP adbd
//! (adversarial review v3 items H19, H22 and D20).

use std::sync::Arc;
use std::time::Duration;

use adb_host::{AdbServer, DeviceManager, HandshakeConfig, HostClient};
use adbd::{AdbDaemon, DaemonConfig};

async fn spawn_daemon() -> std::net::SocketAddr {
    let (daemon, listener) = AdbDaemon::bind("127.0.0.1:0", DaemonConfig::default())
        .await
        .unwrap();
    let addr = daemon.local_addr();
    tokio::spawn(async move {
        let _ = daemon.serve(listener).await;
    });
    addr
}

async fn spawn_host() -> (Arc<DeviceManager>, HostClient) {
    let manager = Arc::new(DeviceManager::new(HandshakeConfig::default()));
    let (server, listener) = AdbServer::bind("127.0.0.1:0", manager.clone()).await.unwrap();
    let port = server.local_addr().port();
    tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    (manager, HostClient::new("127.0.0.1", port))
}

/// H19 — official adb 34 / AOSP `handle_forward_request`: `list-forward` covers every device and
/// `killforward-all` removes ALL listeners whatever the prefix, never selecting a transport
/// (OKAY + OKAY even with several devices; `adb forward --remove-all`'s client-side ambiguity
/// check is the CLI's business).
#[tokio::test]
async fn list_forward_and_killforward_all_are_global() {
    let (manager, client) = spawn_host().await;
    let d1 = spawn_daemon().await;
    let d2 = spawn_daemon().await;
    manager.connect_tcp_device(&d1.to_string()).await.unwrap();
    manager.connect_tcp_device(&d2.to_string()).await.unwrap();

    let add_both = || async {
        for serial in [d1.to_string(), d2.to_string()] {
            client
                .forward_command(&format!("host-serial:{serial}:forward:tcp:0;tcp:1"), true)
                .await
                .unwrap();
        }
    };
    add_both().await;
    let list = client.host_query("host:list-forward").await.unwrap();
    assert!(list.contains(&d1.to_string()) && list.contains(&d2.to_string()), "{list}");

    client.forward_command("host:killforward-all", false).await.unwrap();
    assert_eq!(client.host_query("host:list-forward").await.unwrap(), "");

    add_both().await;
    client
        .forward_command(&format!("host-serial:{d1}:killforward-all"), false)
        .await
        .unwrap();
    assert_eq!(client.host_query("host:list-forward").await.unwrap(), "");
}

/// Minimal fake device: answers CNXN with `banner` (after `delay`), then idles.
async fn spawn_fake_device(banner: &'static [u8], delay: Duration) -> std::net::SocketAddr {
    let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = fake.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = adb_transport::from_tcp_stream(s);
                let _cnxn = r.read_packet().await.unwrap();
                tokio::time::sleep(delay).await;
                let reply =
                    adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, banner.to_vec());
                w.write_packet(&reply).await.unwrap();
                w.flush().await.unwrap();
                while r.read_packet().await.is_ok() {}
            });
        }
    });
    fake_addr
}

/// H22 (revised) — official adb 34 / AOSP: `host:features` is the device's RAW feature list
/// (`FeatureSetToString(t->features())`, banner order); `host:host-features` is
/// `supported_features()` + `push_sync` (and includes `app_info`).
#[tokio::test]
async fn host_features_is_the_raw_device_feature_list() {
    let fake_addr = spawn_fake_device(
        b"device::ro.product.name=fake;features=shell_v2,not_a_real_feature,cmd\0",
        Duration::ZERO,
    )
    .await;
    let (manager, client) = spawn_host().await;
    manager.connect_tcp_device(&fake_addr.to_string()).await.unwrap();
    let feats = client
        .host_query(&format!("host-serial:{fake_addr}:features"))
        .await
        .unwrap();
    assert_eq!(feats, "shell_v2,not_a_real_feature,cmd");

    let host = client.host_query("host:host-features").await.unwrap();
    let set: Vec<&str> = host.split(',').collect();
    assert!(set.contains(&"app_info") && set.ends_with(&["push_sync"]), "{host}");
}

/// AOSP registers a transport before its handshake: it is listed `offline` (and selecting it
/// fails with `device offline`) until CNXN arrives.
#[tokio::test]
async fn handshaking_transport_is_listed_offline() {
    let fake_addr = spawn_fake_device(b"device::features=shell_v2\0", Duration::from_millis(1500)).await;
    let (manager, client) = spawn_host().await;
    let m = manager.clone();
    let connect = tokio::spawn(async move { m.connect_tcp_device(&fake_addr.to_string()).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let devs = client.host_query("host:devices").await.unwrap();
    assert_eq!(devs, format!("{fake_addr}\toffline\n"));
    let err = client
        .host_query(&format!("host-serial:{fake_addr}:features"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("device offline"), "{err}");
    let state = client
        .host_query(&format!("host-serial:{fake_addr}:get-state"))
        .await
        .unwrap_err();
    assert!(state.to_string().contains("device offline"), "{state}");
    let tid_before = manager.list_devices_proto().await.device[0].transport_id;
    connect.await.unwrap().unwrap();
    assert_eq!(client.host_query("host:devices").await.unwrap(), format!("{fake_addr}\tdevice\n"));
    assert_eq!(manager.list_devices_proto().await.device[0].transport_id, tid_before);
}

/// AOSP `ReconnectHandler`: a dropped `adb connect` transport stays listed `offline` under the
/// SAME transport id (its forwards are dropped by `handle_offline`) and comes back with that id.
#[tokio::test]
async fn dropped_connect_transport_stays_offline_with_same_id() {
    let (manager, client) = spawn_host().await;
    let _reconnector = manager.spawn_tcp_reconnector();
    // A fake device whose live connections can be dropped on demand (and that accepts again).
    let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = fake.local_addr().unwrap();
    let (kill_tx, kill_rx) = tokio::sync::watch::channel(0u32);
    let serving = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let serving2 = serving.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = fake.accept().await {
            if !serving2.load(std::sync::atomic::Ordering::SeqCst) {
                continue; // refuse: drop the socket at once
            }
            let mut kill_rx = kill_rx.clone();
            kill_rx.borrow_and_update();
            tokio::spawn(async move {
                let (mut r, mut w) = adb_transport::from_tcp_stream(s);
                let _ = r.read_packet().await;
                let banner = b"device::features=shell_v2\0".to_vec();
                let reply = adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, banner);
                let _ = w.write_packet(&reply).await;
                let _ = w.flush().await;
                tokio::select! {
                    _ = async { while r.read_packet().await.is_ok() {} } => {}
                    _ = kill_rx.changed() => {}
                }
            });
        }
    });
    let reply = client.host_query(&format!("host:connect:{addr}")).await.unwrap();
    assert_eq!(reply, format!("connected to {addr}"));
    let tid = manager.list_devices_proto().await.device[0].transport_id;
    client
        .forward_command(&format!("host-serial:{addr}:forward:tcp:0;tcp:1"), true)
        .await
        .unwrap();

    // Drop the connection and refuse reconnects for now.
    serving.store(false, std::sync::atomic::Ordering::SeqCst);
    kill_tx.send_modify(|g| *g += 1);
    let mut offline = false;
    for _ in 0..100 {
        let devs = client.host_query("host:devices").await.unwrap();
        if devs == format!("{addr}\toffline\n") {
            offline = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(offline, "dropped transport must stay listed offline");
    assert_eq!(manager.list_devices_proto().await.device[0].transport_id, tid);
    assert_eq!(client.host_query("host:list-forward").await.unwrap(), "");
    assert_eq!(
        client.host_query(&format!("host:connect:{addr}")).await.unwrap(),
        format!("already connected to {addr}")
    );

    // Accept again: the reconnector (3 s cadence) revives the same transport id.
    serving.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut back = false;
    for _ in 0..100 {
        if client.host_query("host:devices").await.unwrap() == format!("{addr}\tdevice\n") {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(back, "transport did not come back");
    assert_eq!(manager.list_devices_proto().await.device[0].transport_id, tid);

    assert_eq!(
        client.host_query(&format!("host:disconnect:{addr}")).await.unwrap(),
        format!("disconnected {addr}")
    );
    assert_eq!(client.host_query("host:devices").await.unwrap(), "");
}

/// Send one raw smart-socket request; return everything the server answers until it closes.
async fn raw_exchange(port: u16, request: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(request).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    out
}

fn req(s: &str) -> Vec<u8> {
    format!("{:04x}{s}", s.len()).into_bytes()
}

fn fail(msg: &str) -> Vec<u8> {
    format!("FAIL{:04x}{msg}", msg.len()).into_bytes()
}

fn okay_str(msg: &str) -> Vec<u8> {
    format!("OKAY{:04x}{msg}", msg.len()).into_bytes()
}

/// AOSP smart-socket replies (sockets.cpp / adb.cpp / services.cpp), byte for byte.
#[tokio::test]
async fn smart_socket_replies_match_aosp() {
    let (manager, client) = spawn_host().await;
    let port: u16 = client.addr().rsplit(':').next().unwrap().parse().unwrap();

    assert_eq!(raw_exchange(port, &req("host:bogus")).await, fail("unknown host service 'bogus'"));
    assert_eq!(raw_exchange(port, &req("shell:ls")).await, fail("device offline (no transport)"));
    assert_eq!(raw_exchange(port, b"0000").await, b"");
    assert_eq!(raw_exchange(port, &req("host:emulator:5999")).await, b"");
    assert_eq!(raw_exchange(port, &req("host:transport-id:x")).await, fail("invalid transport id"));
    assert_eq!(
        raw_exchange(port, &req("host:reconnect")).await,
        okay_str("no devices/emulators found")
    );
    assert_eq!(
        raw_exchange(port, &req("host:disconnect:127.0.0.1:1")).await,
        fail("no such device '127.0.0.1:1'")
    );
    let mut short = b"OKAY".to_vec();
    short.extend(fail("short wait-for-: device"));
    assert_eq!(raw_exchange(port, &req("host:wait-for-device")).await, short);
    let mut bad = b"OKAY".to_vec();
    bad.extend(fail("bad wait-for- transport: foo-device"));
    assert_eq!(raw_exchange(port, &req("host:wait-for-foo-device")).await, bad);
    let mut bad_state = b"OKAY".to_vec();
    bad_state.extend(fail("bad wait-for- state: any-nope"));
    assert_eq!(raw_exchange(port, &req("host:wait-for-any-nope")).await, bad_state);
    // `any` state + `disconnect` with nothing attached: satisfied at once.
    assert_eq!(raw_exchange(port, &req("host:wait-for-any-disconnect")).await, b"OKAYOKAY");

    // With a device: the selected transport serves later host requests on the same socket,
    // and a device-refused OPEN reports `closed`.
    let d = spawn_daemon().await;
    manager.connect_tcp_device(&d.to_string()).await.unwrap();
    let mut both = req("host:transport-any");
    both.extend(req("host:get-serialno"));
    assert_eq!(raw_exchange(port, &both).await, [b"OKAY".to_vec(), okay_str(&d.to_string())].concat());
    let mut open = req("host:transport-any");
    open.extend(req("no-such-service:"));
    assert_eq!(raw_exchange(port, &open).await, [b"OKAY".to_vec(), fail("closed")].concat());
    assert_eq!(
        raw_exchange(port, &req("host:reconnect")).await,
        okay_str(&format!("reconnecting {d} [device]\n"))
    );
    // A port-less serial matches the transport's own host whatever its port.
    let _ = client.host_query("host:wait-for-any-device").await;
    assert_eq!(
        client.host_query("host-serial:127.0.0.1:get-serialno").await.unwrap(),
        d.to_string()
    );
}

/// AOSP `install_listener`: re-forwarding an existing local name retargets it without rebinding
/// and without echoing the port; `tcp:<host>:<port>` is AOSP order.
#[tokio::test]
async fn reforward_existing_listener_sends_no_port() {
    let (manager, client) = spawn_host().await;
    let port: u16 = client.addr().rsplit(':').next().unwrap().parse().unwrap();
    let d = spawn_daemon().await;
    manager.connect_tcp_device(&d.to_string()).await.unwrap();
    let p = client
        .forward_command("host:forward:tcp:0;tcp:1", true)
        .await
        .unwrap()
        .unwrap();
    let again = raw_exchange(port, &req(&format!("host:forward:tcp:{p};tcp:2"))).await;
    assert_eq!(again, b"OKAYOKAY");
    let list = client.host_query("host:list-forward").await.unwrap();
    assert_eq!(list, format!("{d} tcp:{p} tcp:2\n"));
    let norebind = raw_exchange(port, &req(&format!("host:forward:norebind:tcp:{p};tcp:3"))).await;
    // AOSP `handle_forward_request` failures are a bare FAIL (no leading OKAY).
    assert_eq!(norebind, fail("cannot rebind existing socket"));
    client.forward_command("host:killforward-all", false).await.unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let r = raw_exchange(port, &req(&format!("host:forward:tcp:localhost:{free};tcp:1"))).await;
    assert!(r.starts_with(b"OKAYOKAY"), "{}", String::from_utf8_lossy(&r));
}

/// D20 — the shipped `adbd` binary never fabricates service output off-device unless
/// `--mock-android-services` is given (no fake framebuffer / logcat heartbeat).
#[tokio::test]
async fn adbd_binary_does_not_fabricate_service_output() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_adbd"))
        .args(["-a", "127.0.0.1", "-p", &port.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let addr = format!("127.0.0.1:{port}");
    let mut connected = None;
    for _ in 0..50 {
        if let Ok(rw) = adb_transport::connect_tcp(&addr).await {
            connected = Some(rw);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (mut r, mut w) = connected.expect("adbd binary did not start");
    w.write_packet(&adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, b"host::".to_vec()))
        .await
        .unwrap();
    w.flush().await.unwrap();
    assert_eq!(r.read_packet().await.unwrap().header.command, adb_proto::Command::Cnxn);

    // framebuffer: without screencap there must be no synthetic 16x16 frame.
    w.write_packet(&adb_proto::Packet::open(1, 0, "framebuffer:", true)).await.unwrap();
    w.flush().await.unwrap();
    let mut data = Vec::new();
    loop {
        let p = tokio::time::timeout(Duration::from_secs(10), r.read_packet())
            .await
            .expect("framebuffer stream must finish")
            .unwrap();
        match p.header.command {
            adb_proto::Command::Wrte => {
                data.extend_from_slice(&p.payload);
                w.write_packet(&adb_proto::Packet::okay(1, p.header.arg0, None, true)).await.unwrap();
                w.flush().await.unwrap();
            }
            adb_proto::Command::Clse => break,
            _ => {}
        }
    }
    let screencap = std::path::Path::new("/system/bin/screencap").exists();
    if !screencap {
        assert!(data.is_empty(), "fabricated framebuffer data: {} bytes", data.len());
    }
    let _ = child.kill().await;
}

/// H20 — when a transport with the same serial re-attaches (e.g. emulator rescan), the dead
/// session's forwards are removed instead of keeping the port bound to a dead device.
#[tokio::test]
async fn reattached_transport_drops_stale_forwards() {
    let (manager, client) = spawn_host().await;
    let d = spawn_daemon().await;
    let serial = "emulator-test".to_string();
    let attach = |m: Arc<DeviceManager>| {
        let serial = serial.clone();
        async move {
            let (r, w) = adb_transport::connect_tcp(&d.to_string()).await.unwrap();
            m.attach_transport(
                serial,
                adb_host::device::DeviceKind::Local,
                None,
                adb_transport::PacketReader::Tcp(r),
                adb_transport::PacketWriter::Tcp(w),
            )
            .await
            .unwrap();
        }
    };
    attach(manager.clone()).await;
    let port = client
        .forward_command(&format!("host-serial:{serial}:forward:tcp:0;tcp:1"), true)
        .await
        .unwrap()
        .unwrap();
    assert!(client.host_query("host:list-forward").await.unwrap().contains(&port));
    attach(manager.clone()).await;
    let list = client.host_query("host:list-forward").await.unwrap();
    assert!(!list.contains(&port), "stale forward kept after re-attach: {list}");
    // The port is free again.
    std::net::TcpListener::bind(("127.0.0.1", port.parse::<u16>().unwrap())).unwrap();
}

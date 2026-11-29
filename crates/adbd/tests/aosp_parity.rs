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

/// H19 — official adb 34: `adb forward --list` covers every device, but
/// `adb forward --remove-all` is transport-scoped and fails when the target is ambiguous.
#[tokio::test]
async fn list_forward_is_global_but_killforward_all_needs_one_transport() {
    let (manager, client) = spawn_host().await;
    let d1 = spawn_daemon().await;
    let d2 = spawn_daemon().await;
    manager.connect_tcp_device(&d1.to_string()).await.unwrap();
    manager.connect_tcp_device(&d2.to_string()).await.unwrap();

    for (serial, port) in [(d1.to_string(), 0u16), (d2.to_string(), 0u16)] {
        client
            .forward_command(&format!("host-serial:{serial}:forward:tcp:{port};tcp:1"), true)
            .await
            .unwrap();
    }
    let list = client.host_query("host:list-forward").await.unwrap();
    assert!(list.contains(&d1.to_string()) && list.contains(&d2.to_string()), "{list}");

    let err = client
        .forward_command("host:killforward-all", false)
        .await
        .expect_err("ambiguous killforward-all must fail like official adb");
    assert!(err.to_string().contains("more than one device"), "{err}");

    client
        .forward_command(&format!("host-serial:{d1}:killforward-all"), false)
        .await
        .unwrap();
    let list = client.host_query("host:list-forward").await.unwrap();
    assert!(!list.contains(&d1.to_string()) && list.contains(&d2.to_string()), "{list}");
}

/// H22 — official adb 34 `host:features` is the intersection of host and device features
/// (a non-standard device feature such as `remount` is not reported).
#[tokio::test]
async fn host_features_is_the_host_device_intersection() {
    // Minimal fake device: answers CNXN with an extra unknown feature.
    let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = fake.accept().await.unwrap();
        let (mut r, mut w) = adb_transport::from_tcp_stream(s);
        let _cnxn = r.read_packet().await.unwrap();
        let banner = b"device::ro.product.name=fake;features=shell_v2,not_a_real_feature\0".to_vec();
        let reply = adb_proto::Packet::cnxn(adb_proto::A_VERSION, adb_proto::MAX_PAYLOAD, banner);
        w.write_packet(&reply).await.unwrap();
        w.flush().await.unwrap();
        while r.read_packet().await.is_ok() {}
    });
    let (manager, client) = spawn_host().await;
    manager.connect_tcp_device(&fake_addr.to_string()).await.unwrap();
    let feats = client
        .host_query(&format!("host-serial:{fake_addr}:features"))
        .await
        .unwrap();
    let set: Vec<&str> = feats.split(',').collect();
    assert!(set.contains(&"shell_v2"), "{feats}");
    assert!(!set.contains(&"not_a_real_feature"), "{feats}");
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

//! Wire-level minadbd checks over its TCP test transport: the CNXN banner (AOSP
//! `get_connection_string()`), delayed-ack `OKAY`s, and the `kMinadbdHostSocketIOError` exit code.

use std::time::Duration;

use adb_proto::{A_VERSION_SKIP_CHECKSUM, Command, MAX_PAYLOAD, MAX_PAYLOAD_V1, Packet};
use adb_transport::{TcpReader, TcpWriter, from_tcp_stream};
use tokio::net::{TcpListener, TcpStream};

const INITIAL_DELAYED_ACK_BYTES: u32 = 32 * 1024 * 1024;

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

fn spawn_minadbd(port: u16, extra: &[&str], out: &std::path::Path) -> tokio::process::Child {
    // `MINADBD_BIN` overrides the binary (e.g. when several checkouts share one target dir).
    let bin = std::env::var_os("MINADBD_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_minadbd").into());
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(["--tcp", &format!("127.0.0.1:{port}")])
        .args(extra)
        .args([
            "--mount-point",
            out.with_extension("mnt").to_str().unwrap(),
            "--fallback-output",
            out.to_str().unwrap(),
        ])
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    cmd.spawn().unwrap()
}

async fn connect(port: u16) -> (TcpReader, TcpWriter) {
    for _ in 0..200 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
            return from_tcp_stream(s);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("minadbd did not listen on {port}");
}

async fn recv(r: &mut TcpReader) -> Packet {
    tokio::time::timeout(Duration::from_secs(10), r.read_packet())
        .await
        .expect("timed out waiting for minadbd")
        .expect("read packet")
}

async fn handshake(r: &mut TcpReader, w: &mut TcpWriter, host_features: &str) -> Packet {
    let banner = format!("host::features={host_features}");
    w.write_packet(&Packet::cnxn(A_VERSION_SKIP_CHECKSUM, MAX_PAYLOAD, banner.into_bytes()))
        .await
        .unwrap();
    let reply = recv(r).await;
    assert_eq!(reply.header.command, Command::Cnxn);
    reply
}

#[tokio::test]
async fn minadbd_cnxn_banner_and_delayed_ack_okay() {
    let base = std::env::temp_dir().join(format!("radb_minadbd_banner_{}", std::process::id()));
    let port = free_port().await;
    let mut child = spawn_minadbd(port, &["--rescue"], &base);

    // 1. AOSP get_connection_string(): "<banner>::ro.product.*=...;features=<device features>",
    //    without a NUL terminator and within MAX_PAYLOAD_V1.
    let (mut r, mut w) = connect(port).await;
    let reply = handshake(&mut r, &mut w, "shell_v2,cmd,delayed_ack").await;
    let banner = std::str::from_utf8(&reply.payload).unwrap();
    assert!(reply.payload.len() <= MAX_PAYLOAD_V1 as usize);
    assert!(!banner.contains('\0'), "{banner:?}");
    let rest = banner.strip_prefix("rescue::").expect(banner);
    let fields: Vec<&str> = rest.split(';').collect();
    assert_eq!(fields.len(), 4, "{banner:?}");
    assert!(fields[0].starts_with("ro.product.name="));
    assert!(fields[1].starts_with("ro.product.model="));
    assert!(fields[2].starts_with("ro.product.device="));
    let features = fields[3].strip_prefix("features=").unwrap();
    assert_eq!(features, adb_proto::features::HOST_FEATURES.join(","));
    assert!(features.split(',').any(|f| f == "delayed_ack"));
    let parsed = adb_proto::features::DeviceBanner::parse(&reply.payload);
    assert_eq!(parsed.connection_type, "rescue");

    // 2. Delayed acks negotiated: the OKAY answering OPEN grants INITIAL_DELAYED_ACK_BYTES.
    w.write_packet(&Packet::open(5, INITIAL_DELAYED_ACK_BYTES, "rescue-getprop:ro.build.id", true))
        .await
        .unwrap();
    let okay = recv(&mut r).await;
    assert_eq!(okay.header.command, Command::Okay);
    assert_eq!(okay.header.arg1, 5);
    assert_eq!(okay.okay_ack_bytes(), Some(INITIAL_DELAYED_ACK_BYTES));
    drop((r, w));

    // 3. Host without delayed_ack: bare OKAY.
    let (mut r, mut w) = connect(port).await;
    let reply = handshake(&mut r, &mut w, "shell_v2,cmd").await;
    assert!(reply.payload.starts_with(b"rescue::ro.product.name="));
    w.write_packet(&Packet::open(7, 0, "rescue-getprop:ro.build.id", true))
        .await
        .unwrap();
    let okay = recv(&mut r).await;
    assert_eq!(okay.header.command, Command::Okay);
    assert!(okay.payload.is_empty());
    drop((r, w));

    let _ = child.kill().await;
}

/// Sideload mode: the host vanishing mid-transfer is a host socket I/O failure, which AOSP
/// minadbd reports with exit(kMinadbdHostSocketIOError) = 10.
#[tokio::test]
async fn minadbd_exits_10_when_host_drops_mid_sideload() {
    let base = std::env::temp_dir().join(format!("radb_minadbd_hostio_{}", std::process::id()));
    let _ = std::fs::remove_file(&base);
    let port = free_port().await;
    let mut child = spawn_minadbd(port, &[], &base);

    let (mut r, mut w) = connect(port).await;
    let reply = handshake(&mut r, &mut w, "shell_v2,cmd").await;
    assert!(reply.payload.starts_with(b"sideload::ro.product.name="));
    w.write_packet(&Packet::open(3, 0, "sideload-host:200000:65536", true))
        .await
        .unwrap();
    let okay = recv(&mut r).await;
    assert_eq!(okay.header.command, Command::Okay);
    let req = recv(&mut r).await;
    assert_eq!(req.header.command, Command::Wrte);
    assert_eq!(&req.payload[..], b"00000000");
    // Drop the connection instead of sending the block.
    drop((r, w));

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("minadbd must exit")
        .unwrap();
    assert_eq!(status.code(), Some(10), "kMinadbdHostSocketIOError");
    let _ = std::fs::remove_file(&base);
}

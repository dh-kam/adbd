use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use adb_proto::TransportTarget;
use clap::{Args, Subcommand};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::client::HostClient;
use crate::error::{HostError, Result};

#[derive(Args, Debug, Clone)]
pub struct BenchCli {
    #[command(subcommand)]
    pub command: Option<BenchCommands>,

    /// Use built-in fast mock adbd + echo harness (works without a physical device attached)
    #[arg(long, action = clap::ArgAction::Set, default_value_t = true, num_args = 0..=1, default_missing_value = "true")]
    pub mock: bool,

    /// Remote echo server port on device (if not using --mock)
    #[arg(long)]
    pub device_port: Option<u16>,

    /// Total bytes to transfer for bulk throughput test (default: 16 MiB)
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    pub bulk_bytes: usize,

    /// Number of round-trip operations for latency test
    #[arg(long, default_value_t = 300)]
    pub latency_count: usize,

    /// Number of concurrent streams for multi-connection test
    #[arg(long, default_value_t = 4)]
    pub conns: usize,
}

#[derive(Subcommand, Debug, Clone)]
pub enum BenchCommands {
    /// Measure single-stream bulk throughput
    Throughput,
    /// Measure round-trip request/response latency (p50, p90, p99)
    Latency,
    /// Measure aggregate throughput across concurrent connections
    Concurrent,
    /// Measure RPC latency under saturating bulk stream load (bufferbloat)
    Bufferbloat,
    /// Run full benchmark suite and print Markdown report
    All,
}

pub struct BenchSuite {
    #[allow(dead_code)]
    client: HostClient,
    #[allow(dead_code)]
    target: TransportTarget,
    fwd_port: u16,
    is_mock: bool,
    _cleanup: Option<Box<dyn std::any::Any + Send>>,
}

impl BenchSuite {
    pub async fn setup(cli: &BenchCli, client: HostClient, target: TransportTarget) -> Result<Self> {
        if cli.mock {
            // Spawn local echo server
            let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
            let echo_port = echo_listener.local_addr()?.port();
            let echo_task = tokio::spawn(async move {
                while let Ok((mut s, _)) = echo_listener.accept().await {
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

            // `--mock` always spins up a self-contained in-process loopback ADB server + mock
            // adbd so it never collides with real devices or emulators attached to host port 5037.
            let _ = client;
            let (effective_client, mock_handles) = spawn_in_process_mock_adb_stack(echo_port).await?;
            let bound_port_str = effective_client
                .forward_command(&format!("host:forward:tcp:0;tcp:{echo_port}"), true)
                .await?
                .ok_or_else(|| HostError::Forward("failed to bind in-proc forward".into()))?;
            let fwd_port = bound_port_str.parse::<u16>().map_err(|e| {
                HostError::Forward(format!("invalid bound port: {e}"))
            })?;

            struct CleanGuard {
                fwd_port: u16,
                client: HostClient,
                echo_task: tokio::task::JoinHandle<()>,
                mock_handles: Vec<tokio::task::JoinHandle<()>>,
            }
            impl Drop for CleanGuard {
                fn drop(&mut self) {
                    let port = self.fwd_port;
                    let client = self.client.clone();
                    let external_server = self.mock_handles.is_empty();
                    self.echo_task.abort();
                    for h in &self.mock_handles {
                        h.abort();
                    }
                    if external_server {
                        tokio::spawn(async move {
                            let _ = client
                                .forward_command_no_autostart(
                                    &format!("host:killforward:tcp:{port}"),
                                    false,
                                )
                                .await;
                        });
                    }
                }
            }

            Ok(Self {
                client: effective_client.clone(),
                target,
                fwd_port,
                is_mock: true,
                _cleanup: Some(Box::new(CleanGuard {
                    fwd_port,
                    client: effective_client,
                    echo_task,
                    mock_handles,
                })),
            })
        } else {
            let port = cli.device_port.ok_or_else(|| {
                HostError::Forward("please specify --device-port when running against real device".into())
            })?;
            let bound_port_str = client
                .forward_command(
                    &format!("{}forward:tcp:0;tcp:{port}", crate::client::host_prefix(&target)),
                    true,
                )
                .await?
                .ok_or_else(|| HostError::Forward("failed to bind forward port".into()))?;
            let fwd_port = bound_port_str.parse::<u16>().map_err(|e| {
                HostError::Forward(format!("invalid bound port: {e}"))
            })?;

            Ok(Self {
                client,
                target,
                fwd_port,
                is_mock: false,
                _cleanup: None,
            })
        }
    }

    pub async fn run_throughput(&self, total_bytes: usize) -> Result<f64> {
        let tcp = TcpStream::connect(("127.0.0.1", self.fwd_port)).await?;
        let _ = tcp.set_nodelay(true);
        let payload = vec![0xABu8; total_bytes];
        let (mut r, mut w) = tcp.into_split();

        let start = Instant::now();
        let writer = tokio::spawn(async move {
            w.write_all(&payload).await?;
            Ok::<_, std::io::Error>(w)
        });

        let mut read_total = 0usize;
        let mut buf = vec![0u8; 128 * 1024];
        while read_total < total_bytes {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                return Err(HostError::Other("unexpected EOF in throughput test".into()));
            }
            read_total += n;
        }

        let secs = start.elapsed().as_secs_f64();
        let mut w = writer.await.map_err(|e| HostError::Forward(e.to_string()))??;
        let _ = w.shutdown().await;

        let mib = total_bytes as f64 / (1024.0 * 1024.0);
        Ok(mib / secs)
    }

    pub async fn run_latency(&self, count: usize) -> Result<(u64, u64, u64)> {
        if count == 0 {
            return Err(HostError::Other("latency count must be >= 1".into()));
        }
        let mut tcp = TcpStream::connect(("127.0.0.1", self.fwd_port)).await?;
        let _ = tcp.set_nodelay(true);
        let req = [0x5Au8; 64];
        let mut resp = [0u8; 64];

        // Warmup 10 ops
        for _ in 0..10 {
            tcp.write_all(&req).await?;
            tcp.read_exact(&mut resp).await?;
        }

        let mut latencies_us = Vec::with_capacity(count);
        for _ in 0..count {
            let t0 = Instant::now();
            tcp.write_all(&req).await?;
            tcp.read_exact(&mut resp).await?;
            latencies_us.push(t0.elapsed().as_micros() as u64);
        }

        latencies_us.sort_unstable();
        let p50 = latencies_us[latencies_us.len() * 50 / 100];
        let p90 = latencies_us[latencies_us.len() * 90 / 100];
        let p99 = latencies_us[latencies_us.len() * 99 / 100];
        Ok((p50, p90, p99))
    }

    pub async fn run_concurrent(&self, streams: usize, per_stream_bytes: usize) -> Result<f64> {
        if streams == 0 {
            return Err(HostError::Other("concurrent stream count must be >= 1".into()));
        }
        let start = Instant::now();
        let mut handles = Vec::with_capacity(streams);

        for _ in 0..streams {
            let fwd_port = self.fwd_port;
            handles.push(tokio::spawn(async move {
                let tcp = TcpStream::connect(("127.0.0.1", fwd_port)).await?;
                let _ = tcp.set_nodelay(true);
                let payload = vec![0xEFu8; per_stream_bytes];
                let (mut r, mut w) = tcp.into_split();

                let writer = tokio::spawn(async move {
                    w.write_all(&payload).await?;
                    Ok::<_, std::io::Error>(w)
                });

                let mut got = 0usize;
                let mut buf = vec![0u8; 128 * 1024];
                while got < per_stream_bytes {
                    let n = r.read(&mut buf).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF"));
                    }
                    got += n;
                }
                let mut w = writer.await.map_err(std::io::Error::other)??;
                let _ = w.shutdown().await;
                Ok::<_, std::io::Error>(())
            }));
        }

        for h in handles {
            h.await.map_err(|e| HostError::Forward(e.to_string()))??;
        }

        let secs = start.elapsed().as_secs_f64();
        let total_mib = (streams * per_stream_bytes) as f64 / (1024.0 * 1024.0);
        Ok(total_mib / secs)
    }

    pub async fn run_bufferbloat(&self, bulk_conns: usize, rpc_count: usize) -> Result<(u64, u64)> {
        if rpc_count == 0 {
            return Err(HostError::Other("rpc_count must be >= 1".into()));
        }
        let stop_bulk = Arc::new(AtomicBool::new(false));
        let mut bulk_handles = Vec::with_capacity(bulk_conns);

        for _ in 0..bulk_conns {
            let stop = stop_bulk.clone();
            let fwd_port = self.fwd_port;
            let handle = tokio::spawn(async move {
                let tcp = match TcpStream::connect(("127.0.0.1", fwd_port)).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let _ = tcp.set_nodelay(true);
                let (mut r, mut w) = tcp.into_split();
                let stop_w = stop.clone();
                let wt = tokio::spawn(async move {
                    let chunk = vec![0x77u8; 128 * 1024];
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

        // Allow bulk saturation to stabilize
        tokio::time::sleep(Duration::from_millis(25)).await;

        let mut latencies_us = Vec::with_capacity(rpc_count);
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", self.fwd_port)).await?;
            let _ = tcp.set_nodelay(true);
            let req = [0x42u8; 64];
            let mut resp = [0u8; 64];
            for _ in 0..rpc_count {
                let t0 = Instant::now();
                tcp.write_all(&req).await?;
                tcp.read_exact(&mut resp).await?;
                latencies_us.push(t0.elapsed().as_micros() as u64);
            }
        }

        stop_bulk.store(true, Ordering::Relaxed);
        for h in bulk_handles {
            h.abort();
        }

        latencies_us.sort_unstable();
        let p50 = latencies_us[latencies_us.len() * 50 / 100];
        let p99 = latencies_us[latencies_us.len() * 99 / 100];
        Ok((p50, p99))
    }
    pub async fn teardown(mut self) {
        let port = self.fwd_port;
        let client = self.client.clone();
        let is_mock = self.is_mock;
        self._cleanup.take();
        if !is_mock {
            let _ = client
                .forward_command_no_autostart(
                    &format!(
                        "{}killforward:tcp:{port}",
                        crate::client::host_prefix(&self.target)
                    ),
                    false,
                )
                .await;
        }
    }
}

pub async fn execute_bench(
    cli: BenchCli,
    client: HostClient,
    target: TransportTarget,
) -> Result<()> {
    if cli.conns == 0 {
        return Err(HostError::Other("--conns must be >= 1".into()));
    }
    let mode = cli.command.clone().unwrap_or(BenchCommands::All);
    let suite = BenchSuite::setup(&cli, client, target).await?;

    println!("============================================================");
    println!("  radb Performance Benchmark Harness");
    println!("  Target forward port: 127.0.0.1:{}", suite.fwd_port);
    println!("============================================================");

    match mode {
        BenchCommands::Throughput => {
            print!("Measuring single-stream bulk throughput ({} MiB)... ", cli.bulk_bytes / (1024 * 1024));
            let mbps = suite.run_throughput(cli.bulk_bytes).await?;
            println!("{mbps:.1} MiB/s");
        }
        BenchCommands::Latency => {
            print!("Measuring round-trip RPC latency ({} samples)... ", cli.latency_count);
            let (p50, p90, p99) = suite.run_latency(cli.latency_count).await?;
            println!("p50 = {p50} µs | p90 = {p90} µs | p99 = {p99} µs");
        }
        BenchCommands::Concurrent => {
            print!("Measuring multi-connection throughput ({} streams)... ", cli.conns);
            let mbps = suite.run_concurrent(cli.conns, cli.bulk_bytes / cli.conns).await?;
            println!("{mbps:.1} MiB/s");
        }
        BenchCommands::Bufferbloat => {
            print!("Measuring RPC latency under 2x bulk stream saturation... ");
            let (p50, p99) = suite.run_bufferbloat(2, cli.latency_count.min(200)).await?;
            println!("p50 = {p50} µs ({:.2} ms) | p99 = {p99} µs ({:.2} ms)", p50 as f64 / 1000.0, p99 as f64 / 1000.0);
        }
        BenchCommands::All => {
            println!("\n[1/4] Measuring Bulk Throughput ({} MiB single-stream)...", cli.bulk_bytes / (1024 * 1024));
            let bulk_mbps = suite.run_throughput(cli.bulk_bytes).await?;
            println!("      -> Throughput: {bulk_mbps:.1} MiB/s");

            println!("\n[2/4] Measuring RPC Latency ({} iterations)...", cli.latency_count);
            let (idle_p50, idle_p90, idle_p99) = suite.run_latency(cli.latency_count).await?;
            println!("      -> Idle Latency: p50 = {idle_p50} µs | p90 = {idle_p90} µs | p99 = {idle_p99} µs");

            println!("\n[3/4] Measuring Multi-Connection Throughput ({} streams x {} MiB)...", cli.conns, (cli.bulk_bytes / cli.conns) / (1024 * 1024));
            let conc_mbps = suite.run_concurrent(cli.conns, cli.bulk_bytes / cli.conns).await?;
            println!("      -> Aggregate Throughput: {conc_mbps:.1} MiB/s");

            println!("\n[4/4] Measuring Bufferbloat (RPC Latency under 2x Bulk Contention)...");
            let (loaded_p50, loaded_p99) = suite.run_bufferbloat(2, cli.latency_count.min(200)).await?;
            println!("      -> Loaded Latency: p50 = {loaded_p50} µs ({:.2} ms) | p99 = {loaded_p99} µs ({:.2} ms)", loaded_p50 as f64 / 1000.0, loaded_p99 as f64 / 1000.0);

            println!("\n============================================================");
            println!("  Benchmark Summary Report");
            println!("============================================================");
            println!("| Metric | Result |");
            println!("| :--- | :--- |");
            println!("| Bulk Throughput (single stream) | **{bulk_mbps:.1} MiB/s** |");
            println!("| RPC Latency (idle, 64B) | **p50 = {idle_p50} µs / p99 = {idle_p99} µs** |");
            println!("| Multi-stream Throughput ({conns}x) | **{conc_mbps:.1} MiB/s** |", conns = cli.conns);
            println!("| Loaded RPC Latency (2x bulk load) | **p50 = {:.1} ms / p99 = {:.1} ms** |", loaded_p50 as f64 / 1000.0, loaded_p99 as f64 / 1000.0);
            println!("============================================================\n");
        }
    }

    suite.teardown().await;
    Ok(())
}

/// Spin up a self-contained in-process mock `adbd` + `AdbServer` + `DeviceManager`
/// so `radb bench --mock` works out-of-the-box without external processes.
async fn spawn_in_process_mock_adb_stack(
    _echo_port: u16,
) -> Result<(HostClient, Vec<tokio::task::JoinHandle<()>>)> {
    use adb_proto::{A_VERSION_SKIP_CHECKSUM, Command, MAX_PAYLOAD, Packet};
    use adb_transport::from_tcp_stream;
    use std::collections::HashMap;
    use tokio::sync::{Mutex, mpsc};

    let dev_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dev_addr = dev_listener.local_addr()?;

    let dev_task = tokio::spawn(async move {
        let Ok((stream, _)) = dev_listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let (mut r, mut w) = from_tcp_stream(stream);
        let Ok(cnxn) = r.read_packet().await else {
            return;
        };
        let delayed_ack = String::from_utf8_lossy(&cnxn.payload).contains("delayed_ack");
        let banner = if delayed_ack {
            b"device::ro.product.model=MockBench;features=delayed_ack\0".to_vec()
        } else {
            b"device::ro.product.model=MockBench\0".to_vec()
        };
        let _ = w
            .write_packet(&Packet::cnxn(A_VERSION_SKIP_CHECKSUM, MAX_PAYLOAD, banner))
            .await;
        let _ = w.flush().await;

        let (tx_pkt, mut rx_pkt) = mpsc::unbounded_channel::<Packet>();
        let writer_task = tokio::spawn(async move {
            while let Some(p) = rx_pkt.recv().await {
                if w.write_packet(&p).await.is_err() || w.flush().await.is_err() {
                    break;
                }
            }
        });

        let mut next_id = 10u32;
        let streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<bytes::Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        while let Ok(pkt) = r.read_packet().await {
            match pkt.header.command {
                Command::Open => {
                    let peer_id = pkt.header.arg0;
                    let dest = pkt.open_destination();
                    if let Some(p_str) = dest.strip_prefix("tcp:")
                        && let Ok(port) = p_str.parse::<u16>()
                        && let Ok(tcp) = TcpStream::connect(("127.0.0.1", port)).await
                    {
                        let _ = tcp.set_nodelay(true);
                        let local_id = next_id;
                        next_id += 1;
                        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<bytes::Bytes>();
                        streams.lock().await.insert(local_id, in_tx);
                        let ack = if delayed_ack { Some(2 * 1024 * 1024) } else { None };
                        let _ = tx_pkt.send(Packet::okay(local_id, peer_id, ack, true));

                        let (mut tr, mut tw) = tcp.into_split();
                        let tx_out = tx_pkt.clone();
                        tokio::spawn(async move {
                            while let Some(c) = in_rx.recv().await {
                                let len = c.len() as u32;
                                if tw.write_all(&c).await.is_err() {
                                    break;
                                }
                                let ack = if delayed_ack { Some(len) } else { None };
                                let _ = tx_out.send(Packet::okay(local_id, peer_id, ack, true));
                            }
                        });
                        let tx_in = tx_pkt.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 128 * 1024];
                            while let Ok(n) = tr.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                let _ = tx_in.send(Packet::wrte(
                                    local_id,
                                    peer_id,
                                    bytes::Bytes::copy_from_slice(&buf[..n]),
                                    true,
                                ));
                            }
                            let _ = tx_in.send(Packet::clse(local_id, peer_id));
                        });
                    } else {
                        let _ = tx_pkt.send(Packet::clse(0, peer_id));
                    }
                }
                Command::Wrte => {
                    let local_id = pkt.header.arg1;
                    if let Some(tx) = streams.lock().await.get(&local_id) {
                        let _ = tx.send(pkt.payload);
                    }
                }
                Command::Clse => {
                    streams.lock().await.remove(&pkt.header.arg1);
                }
                _ => {}
            }
        }
        writer_task.abort();
    });

    let mgr = Arc::new(crate::manager::DeviceManager::new(
        crate::device::HandshakeConfig {
            enable_tls: false,
            ..Default::default()
        },
    ));
    let (srv, srv_listener) = crate::server::AdbServer::bind("127.0.0.1:0", mgr.clone()).await?;
    let srv_port = srv.local_addr().map(|a| a.port()).unwrap_or_default();
    let srv_task = tokio::spawn(async move {
        let _ = srv.serve(srv_listener).await;
    });

    mgr.connect_tcp_device(&dev_addr.to_string()).await?;
    Ok((HostClient::new("127.0.0.1", srv_port), vec![dev_task, srv_task]))
}

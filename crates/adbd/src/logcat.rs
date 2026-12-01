use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::stream::DeviceStream;

/// Native logcat streaming service (`logcat:` or `logcat:<args>` or via Shell v2).
pub async fn handle_logcat_service(args: &str, is_v2: bool, stream: DeviceStream) {
    let (mut stream_r, stream_w) = stream.split();

    let make_packet = |id: adb_proto::ShellPacketId, chunk: Bytes| -> Bytes {
        if is_v2 {
            let mut v = Vec::with_capacity(adb_proto::SHELL_HEADER_SIZE + chunk.len());
            v.extend_from_slice(&adb_proto::encode_shell_header(id, chunk.len() as u32));
            v.extend_from_slice(&chunk);
            Bytes::from(v)
        } else {
            chunk
        }
    };

    let logcat_bin = if std::path::Path::new("/system/bin/logcat").exists() {
        "/system/bin/logcat"
    } else if std::path::Path::new("/usr/bin/logcat").exists() {
        "/usr/bin/logcat"
    } else {
        "logcat"
    };

    let arg_list: Vec<&str> = if args.is_empty() {
        vec!["-v", "threadtime"]
    } else {
        args.split_whitespace().collect()
    };

    let mut child = match Command::new(logcat_bin)
        .args(&arg_list)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            if !crate::android_os::mock_services() {
                if is_v2 {
                    let msg = b"logcat: failed to execute /system/bin/logcat\n";
                    let _ = stream_w
                        .send(make_packet(
                            adb_proto::ShellPacketId::Stderr,
                            Bytes::from_static(msg),
                        ))
                        .await;
                    let mut ex = Vec::with_capacity(6);
                    ex.extend_from_slice(&adb_proto::encode_shell_header(
                        adb_proto::ShellPacketId::Exit,
                        1,
                    ));
                    ex.push(127u8);
                    let _ = stream_w.send(Bytes::from(ex)).await;
                }
                stream_w.close().await;
                return;
            }
            // Off-device test fallback when the Android `logcat` binary is absent.
            {
            let simulated_header = format!(
                "--------- beginning of main\n01-01 12:00:00.000  1000  1000 I radbd: logcat service active (args: {args})\n"
            );
            let _ = stream_w
                .send(make_packet(
                    adb_proto::ShellPacketId::Stdout,
                    Bytes::from(simulated_header),
                ))
                .await;

            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(200));
            let mut seq = 1u64;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let line = format!(
                            "01-01 12:00:{:02}.{:03}  1000  1000 D radbd: heartbeat sequence={seq}\n",
                            (seq / 5) % 60,
                            (seq * 200) % 1000
                        );
                        seq += 1;
                        if stream_w
                            .send(make_packet(adb_proto::ShellPacketId::Stdout, Bytes::from(line)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    msg = stream_r.recv() => {
                        // Inbound WRTE (stdin / window updates) is ignored; only CLSE ends.
                        if msg.is_none() {
                            break;
                        }
                    }
                }
            }
            if is_v2 {
                let mut v = Vec::with_capacity(6);
                v.extend_from_slice(&adb_proto::encode_shell_header(
                    adb_proto::ShellPacketId::Exit,
                    1,
                ));
                v.push(0u8);
                let _ = stream_w.send(Bytes::from(v)).await;
            }
            stream_w.close().await;
            return;
            }
        }
    };

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut out_buf = vec![0u8; 16 * 1024];
    let mut err_buf = vec![0u8; 8 * 1024];
    let mut peer_closed = false;
    while stdout.is_some() || stderr.is_some() {
        tokio::select! {
            res = async {
                if let Some(ref mut out) = stdout {
                    out.read(&mut out_buf).await
                } else {
                    std::future::pending().await
                }
            } => {
                match res {
                    Ok(0) | Err(_) => stdout = None,
                    Ok(n) => {
                        let chunk = Bytes::copy_from_slice(&out_buf[..n]);
                        if stream_w
                            .send(make_packet(adb_proto::ShellPacketId::Stdout, chunk))
                            .await
                            .is_err()
                        {
                            peer_closed = true;
                            break;
                        }
                    }
                }
            }
            res = async {
                if let Some(ref mut err) = stderr {
                    err.read(&mut err_buf).await
                } else {
                    std::future::pending().await
                }
            } => {
                match res {
                    Ok(0) | Err(_) => stderr = None,
                    Ok(n) => {
                        let chunk = Bytes::copy_from_slice(&err_buf[..n]);
                        if stream_w
                            .send(make_packet(adb_proto::ShellPacketId::Stderr, chunk))
                            .await
                            .is_err()
                        {
                            peer_closed = true;
                            break;
                        }
                    }
                }
            }
            msg = stream_r.recv() => {
                // Inbound WRTE (stdin / window updates) is ignored; only CLSE ends.
                if msg.is_none() {
                    peer_closed = true;
                    break;
                }
            }
        }
    }

    drop(stdout);
    drop(stderr);
    if peer_closed {
        let _ = child.start_kill();
    }
    let code = match child.wait().await {
        Ok(status) => crate::service::exit_status_code(&status),
        Err(_) => 1,
    };
    if is_v2 && !peer_closed {
        let mut v = Vec::with_capacity(6);
        v.extend_from_slice(&adb_proto::encode_shell_header(
            adb_proto::ShellPacketId::Exit,
            1,
        ));
        v.push(code.clamp(0, 255) as u8);
        let _ = stream_w.send(Bytes::from(v)).await;
    }
    stream_w.close().await;
}

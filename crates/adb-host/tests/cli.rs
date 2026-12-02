//! CLI parity tests driving the `radb` binary like a user would (AOSP `adb` output, exit codes).
//!
//! Tests that need a device start local `adbd --mock-android-services` instances from the same
//! target directory and are skipped when that binary has not been built.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

fn radb() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_radb"))
}

fn adbd_bin() -> Option<PathBuf> {
    let p = radb().parent()?.join("adbd");
    p.exists().then_some(p)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A `radb` command isolated from the machine: no inherited server/serial selection, and no
/// emulator-port scan or mDNS discovery in any server it starts (a local container listening
/// on 127.0.0.1:5555 must not show up as an extra device).
fn radb_cmd() -> Command {
    let mut c = Command::new(radb());
    c.env_remove("ANDROID_SERIAL")
        .env_remove("ADB_SERVER_SOCKET")
        .env_remove("ANDROID_ADB_SERVER_PORT")
        .env_remove("ANDROID_ADB_SERVER_ADDRESS")
        .env_remove("ADB_COMPRESSION")
        .env_remove("ANDROID_PRODUCT_OUT")
        .env("ADB_EMU", "0")
        .env("ADB_MDNS", "0");
    c
}

fn run(port: u16, args: &[&str]) -> Output {
    radb_cmd()
        .arg("-P")
        .arg(port.to_string())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

struct Server(u16);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = run(self.0, &["kill-server"]);
    }
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_adbd(bin: &Path) -> (Daemon, u16) {
    let port = free_port();
    let child = Command::new(bin)
        .args(["-a", "127.0.0.1", "-p", &port.to_string(), "--insecure-no-auth", "--mock-android-services"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (Daemon(child), port)
}

#[test]
fn no_arguments_prints_help_and_fails() {
    let o = radb_cmd().output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stdout).contains("Usage"), "{}", text(&o.stdout));
}

#[test]
fn server_address_errors_match_aosp() {
    let o = radb_cmd().args(["-L", "tcp:1", "-P", "2", "devices"]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(text(&o.stderr), "adb: -L is incompatible with -H or -P\n");

    let o = radb_cmd()
        .args(["devices"])
        .env("ANDROID_ADB_SERVER_PORT", "x")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        text(&o.stderr),
        "adb: $ANDROID_ADB_SERVER_PORT must be a positive number less than 65535: got \"x\"\n"
    );

    let o = radb_cmd().args(["--one-device", "x", "devices"]).output().unwrap();
    assert_eq!(text(&o.stderr), "adb: --one-device is only allowed when starting a server.\n");

    let o = radb_cmd().args(["fork-server", "server"]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        text(&o.stderr),
        "reply fd for adb server to client communication not specified.\n"
    );
}

#[test]
fn kill_server_without_server_reports_and_succeeds() {
    let port = free_port();
    let o = run(port, &["kill-server"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        text(&o.stderr),
        format!("cannot connect to daemon at tcp:{port}: Connection refused\n")
    );
}

#[test]
fn local_usage_errors_match_aosp() {
    let port = free_port();
    for (args, msg) in [
        (&["exec-out"][..], "adb: usage: adb exec-out command\n"),
        (&["exec-in"][..], "adb: usage: adb exec-in command\n"),
        (&["ls"][..], "adb: ls requires an argument\n"),
        (&["tcpip", "x"][..], "adb: tcpip: invalid port: x\n"),
        (&["raw"][..], "adb: usage: adb raw SERVICE\n"),
        (&["sideload"][..], "adb: sideload requires an argument\n"),
        (&["push", "a"][..], "adb: push requires <source> and <destination> arguments\n"),
        (&["push", "-z", "1", "a", "b"][..], "adb: unexpected compression type 1\n"),
        (&["pull", "-n", "a"][..], "adb: unrecognized option '-n'\n"),
        (&["sync", "foo"][..], "adb: don't know how to sync foo partition\n"),
        (&["sync"][..], "adb: product directory not specified; set $ANDROID_PRODUCT_OUT\n"),
        (&["bugreport", "a", "b"][..], "adb: usage: adb bugreport [[PATH] | [--stream]]\n"),
        (&["rescue", "wipe", "x"][..], "adb: invalid rescue wipe arguments\n"),
    ] {
        let o = run(port, args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert_eq!(text(&o.stderr), msg, "{args:?}");
    }
    let o = run(port, &["backup"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        text(&o.stdout),
        "WARNING: adb backup is deprecated and may be removed in a future release\n"
    );
    assert_eq!(text(&o.stderr), "adb: backup either needs a list of packages or -all/-shared\n");
    let o = run(port, &["pair", "1.2.3.4:5"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(text(&o.stderr), "adb: No pairing code provided\n");
}

/// Everything that needs a server and (mock) devices.
#[test]
fn device_commands_match_aosp() {
    let Some(adbd) = adbd_bin() else {
        eprintln!("skipping: adbd binary not built");
        return;
    };
    let port = free_port();
    let _server = Server(port);
    let o = run(port, &["start-server"]);
    assert_eq!(
        text(&o.stderr),
        format!("* daemon not running; starting now at tcp:{port}\n* daemon started successfully\n")
    );
    // No device yet: logcat waits for one.
    let mut logcat = radb_cmd()
        .args(["-P", &port.to_string(), "lolcat"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let _ = logcat.kill();
    let lo = logcat.wait_with_output().unwrap();
    assert_eq!(text(&lo.stderr), "- waiting for device -\n");

    let (_d1, p1) = start_adbd(&adbd);
    let (_d2, p2) = start_adbd(&adbd);
    let s1 = format!("127.0.0.1:{p1}");
    let s2 = format!("127.0.0.1:{p2}");
    assert!(text(&run(port, &["connect", &s1]).stdout).contains("connected"));
    assert!(text(&run(port, &["connect", &s2]).stdout).contains("connected"));

    // forward --remove-all is ambiguous with two devices.
    let o = run(port, &["forward", "--remove-all"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(text(&o.stderr), "adb: error: more than one device/emulator\n");
    assert_eq!(run(port, &["-s", &s1, "forward", "--remove-all"]).status.code(), Some(0));

    // reverse: the device answers list-forward with only a protocol string.
    let o = run(port, &["-s", &s1, "reverse", "--list"]);
    assert_eq!((o.status.code(), text(&o.stdout)), (Some(0), "\n".to_string()), "{}", text(&o.stderr));
    let o = run(port, &["-s", &s1, "reverse", "tcp:0", "tcp:7002"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let bound = text(&o.stdout).trim().to_string();
    assert!(bound.parse::<u16>().is_ok(), "{bound}");
    let o = run(port, &["-s", &s1, "reverse", "--list"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).ends_with(&format!(" tcp:{bound} tcp:7002\n\n")), "{}", text(&o.stdout));
    assert_eq!(run(port, &["-s", &s1, "reverse", "--remove-all"]).status.code(), Some(0));

    // transport-id
    let o = run(port, &["-s", &s1, "transport-id"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).trim().parse::<u64>().is_ok());

    // features: one per line, a subset of the host features; host-features: raw line.
    let feats = text(&run(port, &["-s", &s1, "features"]).stdout);
    let host = text(&run(port, &["host-features"]).stdout);
    assert_eq!(host.lines().count(), 1);
    let host: Vec<&str> = host.trim().split(',').collect();
    assert!(feats.lines().count() > 1);
    assert!(feats.lines().all(|f| host.contains(&f)), "{feats}");

    // wait-for-STATE then a command, in one process.
    let o = run(port, &["-s", &s1, "wait-for-device", "shell", "echo", "hi"]);
    assert_eq!(text(&o.stdout), "hi\n");

    // shell option handling.
    let o = run(port, &["-s", &s1, "shell", "-e", "ab", "true"]);
    assert_eq!(text(&o.stderr), "adb: -e requires a single-character argument or 'none'\n");
    let o = run(port, &["-s", &s1, "shell", "-x", "-T", "true"]);
    assert_eq!((o.status.code(), text(&o.stderr).as_str()), (Some(1), "error: -x only supports allocating a pty\n"));
    let o = run(port, &["-s", &s1, "shell", "exit 7"]);
    assert_eq!(o.status.code(), Some(7));

    // exec-out escapes every argument after the first.
    let o = run(port, &["-s", &s1, "exec-out", "echo", "a  b", "$HOME"]);
    assert_eq!(text(&o.stdout), "a  b $HOME\n");

    // push / pull / ls.
    let dir = std::env::temp_dir().join(format!("radb_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("d/sub")).unwrap();
    std::fs::write(dir.join("f.txt"), b"hello\n").unwrap();
    std::fs::write(dir.join("d/a"), b"a\n").unwrap();
    std::fs::write(dir.join("d/sub/b"), b"bb\n").unwrap();
    let remote = format!("/tmp/radb_cli_remote_{}", std::process::id());
    run(port, &["-s", &s1, "shell", &format!("mkdir -p {remote}")]);
    let f = dir.join("f.txt");
    let o = run(port, &["-s", &s1, "push", f.to_str().unwrap(), &format!("{remote}/")]);
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).is_empty());
    let line = text(&o.stderr);
    assert!(line.starts_with(&format!("{}: 1 file pushed, 0 skipped. ", f.display())), "{line}");
    assert!(line.ends_with(" bytes in ") || line.contains("(6 bytes in "), "{line}");
    let o = run(port, &["-s", &s1, "push", "-q", "-p", f.to_str().unwrap(), &format!("{remote}/")]);
    assert_eq!((o.status.code(), text(&o.stderr).as_str()), (Some(0), ""));
    let d = dir.join("d");
    let o = run(port, &["-s", &s1, "push", d.to_str().unwrap(), &format!("{remote}/")]);
    assert!(text(&o.stderr).starts_with(&format!("{}/: 2 files pushed, 0 skipped. ", d.display())));
    let o = run(port, &["-s", &s1, "push", "--sync", d.to_str().unwrap(), &format!("{remote}/")]);
    assert_eq!(text(&o.stderr), format!("{}/: 0 files pushed, 2 skipped.\n", d.display()));
    let o = run(port, &["-s", &s1, "push", f.to_str().unwrap(), f.to_str().unwrap(), &format!("{remote}/")]);
    let lines: Vec<String> = text(&o.stderr).lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[2].starts_with("2 files pushed, 0 skipped."));
    let out = dir.join("pulled");
    let o = run(port, &["-s", &s1, "pull", &format!("{remote}/d"), out.to_str().unwrap()]);
    assert!(text(&o.stderr).starts_with(&format!("{remote}/d/: 2 files pulled, 0 skipped. ")));
    assert_eq!(std::fs::read(out.join("sub/b")).unwrap(), b"bb\n");
    let o = run(port, &["-s", &s1, "ls", &remote]);
    let ls = text(&o.stdout);
    let f_line = ls.lines().find(|l| l.ends_with(" f.txt")).unwrap();
    let parts: Vec<&str> = f_line.split(' ').collect();
    assert_eq!(parts.len(), 4);
    assert!(parts[..3].iter().all(|p| p.len() == 8 && u64::from_str_radix(p, 16).is_ok()));
    assert_eq!(parts[1], "00000006");

    // sync: per-partition summary with $ANDROID_PRODUCT_OUT stripped.
    let po = dir.join("po");
    std::fs::create_dir_all(po.join("system/bin")).unwrap();
    std::fs::write(po.join("system/bin/x"), b"x").unwrap();
    let o = radb_cmd()
        .args(["-P", &port.to_string(), "-s", &s1, "sync", "-n", "system"])
        .env("ANDROID_PRODUCT_OUT", &po)
        .output()
        .unwrap();
    assert!(text(&o.stderr).starts_with("/system/: 1 file pushed, 0 skipped. "), "{}", text(&o.stderr));

    // uninstall -k is refused.
    let o = run(port, &["-s", &s1, "uninstall", "-k", "com.x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stdout).starts_with("The -k option uninstalls the application"));

    // install-multi-package session messages.
    let apk = dir.join("app.apk");
    std::fs::write(&apk, vec![7u8; 9000]).unwrap();
    let o = run(port, &["-s", &s1, "install-multi-package", apk.to_str().unwrap(), apk.to_str().unwrap()]);
    let out = text(&o.stdout);
    assert!(out.contains("Created parent session ID "), "{out}{}", text(&o.stderr));
    assert_eq!(out.matches("Created child session ID ").count(), 2, "{out}");

    // Default incremental install when an .idsig is present (falls back silently otherwise).
    let bytes: Vec<u8> = (0..64 * 1024u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&apk, &bytes).unwrap();
    let plain = run(port, &["-s", &s1, "install", apk.to_str().unwrap()]);
    assert_eq!(text(&plain.stdout).lines().next(), Some("Performing Streamed Install"));
    let sig = adb_host::incremental::IdsigV4::build_for_apk(&bytes);
    std::fs::write(format!("{}.idsig", apk.display()), sig.encode()).unwrap();
    let o = run(port, &["-s", &s1, "install", apk.to_str().unwrap()]);
    let out = text(&o.stdout);
    assert_eq!(o.status.code(), Some(0), "{out}{}", text(&o.stderr));
    assert!(out.starts_with("Performing Incremental Install\n"), "{out}");
    assert!(out.contains("Success"), "{out}");
    assert!(out.lines().any(|l| l.starts_with("Install command complete in ") && l.ends_with(" ms")), "{out}");
    let o = run(port, &["-s", &s1, "install", "--no-incr", apk.to_str().unwrap()]);
    assert_eq!(text(&o.stdout).lines().next(), Some("Performing Streamed Install"));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Minimal fake adb server: answers `host:version` and replies to everything else with `reply`.
fn fake_server(reply: &'static [u8]) -> u16 {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let mut len = [0u8; 4];
            if s.read_exact(&mut len).is_err() {
                continue;
            }
            let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
            let mut req = vec![0u8; n];
            let _ = s.read_exact(&mut req);
            if req == b"host:version" {
                let _ = s.write_all(b"OKAY00040029");
            } else {
                let _ = s.write_all(reply);
            }
        }
    });
    port
}

#[test]
fn pair_failure_after_okay_exits_nonzero() {
    let port = fake_server(b"OKAYFAIL000epairing failed");
    let o = run(port, &["pair", "127.0.0.1:1", "123456"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(text(&o.stderr), "error: pairing failed\n");
    let port = fake_server(b"OKAY0021Successfully paired to x [guid=g]");
    let o = run(port, &["pair", "127.0.0.1:1", "123456"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(text(&o.stdout), "Successfully paired to x [guid=g]\n");
}

#[test]
fn reverse_list_reads_one_status_like_aosp_server() {
    use std::io::{Read, Write};
    // Official adb server: OKAY (transport), OKAY (service opened), then the device's string.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            loop {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).is_err() {
                    break;
                }
                let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
                let mut req = vec![0u8; n];
                let _ = s.read_exact(&mut req);
                let reply: &[u8] = match &req[..] {
                    b"host:version" => b"OKAY00040029",
                    b"reverse:list-forward" => b"OKAY0019host-9 tcp:1234 tcp:5678\n",
                    r if r.starts_with(b"host:transport") => b"OKAY",
                    _ => b"FAIL0003bad",
                };
                let _ = s.write_all(reply);
                if !req.starts_with(b"host:transport") {
                    break;
                }
            }
        }
    });
    let o = run(port, &["reverse", "--list"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "host-9 tcp:1234 tcp:5678\n\n");
}

#[test]
fn forward_reverse_arity_errors_match_aosp() {
    let port = fake_server(b"FAIL0004nope");
    for (args, msg) in [
        (&["forward"][..], "forward requires an argument"),
        (&["reverse"][..], "reverse requires an argument"),
        (&["forward", "--list", "x"][..], "--list doesn't take any arguments"),
        (&["reverse", "--list", "x"][..], "--list doesn't take any arguments"),
        (&["forward", "--remove-all", "x"][..], "--remove-all doesn't take any arguments"),
        (&["reverse", "--remove-all", "x"][..], "--remove-all doesn't take any arguments"),
        (&["forward", "--remove"][..], "--remove requires an argument"),
        (&["reverse", "--remove", "a", "b"][..], "--remove requires an argument"),
        (&["forward", "--no-rebind", "a"][..], "--no-rebind takes two arguments"),
        (&["forward", "a"][..], "forward takes two arguments"),
        (&["reverse", "a", "b", "c"][..], "forward takes two arguments"),
        (&["forward", "tcp:x", "tcp:1"][..], "error: Invalid source port: 'x'"),
        (&["forward", "tcp:1", "tcp:0"][..], "error: Invalid destination port: '0'"),
    ] {
        let o = run(port, args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert_eq!(text(&o.stderr), format!("adb: {msg}\n"), "{args:?}");
    }
}

#[test]
fn mismatched_server_version_is_reported() {
    use std::io::{Read, Write};
    // A server answering an older version gets killed (host:kill) and restarted; here the
    // restart cannot bind because the fake keeps the port, so startup fails like AOSP.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let mut len = [0u8; 4];
            if s.read_exact(&mut len).is_err() {
                continue;
            }
            let n = usize::from_str_radix(std::str::from_utf8(&len).unwrap(), 16).unwrap();
            let mut req = vec![0u8; n];
            let _ = s.read_exact(&mut req);
            if req == b"host:version" {
                let _ = s.write_all(b"OKAY00040020");
            } else {
                let _ = s.write_all(b"OKAY");
            }
        }
    });
    let o = run(port, &["devices"]);
    let err = text(&o.stderr);
    assert!(
        err.starts_with("adb server version (32) doesn't match this client (41); killing...\n"),
        "{err}"
    );
    assert_eq!(o.status.code(), Some(1));
}

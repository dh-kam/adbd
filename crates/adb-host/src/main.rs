use std::path::PathBuf;
use std::sync::Arc;

use adb_host::bench::{execute_bench, BenchCli};
use adb_host::client::{error_text, escape_shell_arg, host_prefix};
use adb_host::{
    AdbServer, DeviceManager, HandshakeConfig, HostClient, SyncClient,
};
use adb_host::server::SmartListener;
use adb_proto::compress::SyncCompression;
use adb_proto::{AdbKeyPair, TransportTarget, ADB_SERVER_VERSION, DEFAULT_ADB_PORT};
use clap::{Parser, Subcommand};
use tracing::warn;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "radb",
    disable_version_flag = true,
    about = "High-performance Rust ADB-compatible host (USB nusb + delayed_ack + 5037 server)",
    after_help = "global options (before the command, parsed like AOSP adb):\n \
      -a                       listen on all network interfaces, not just localhost\n \
      -d                       use USB device (error if multiple devices connected)\n \
      -e                       use TCP/IP device (error if multiple TCP/IP devices available)\n \
      -s SERIAL                use device with given serial (overrides $ANDROID_SERIAL)\n \
      -t ID                    use device with given transport id\n \
      -H                       name of adb server host [default=localhost]\n \
      -P                       port of adb server [default=5037]\n \
      -L SOCKET                listen on given socket for adb server [default=tcp:localhost:5037]\n \
      --one-device SERIAL|USB  only allowed with 'start-server' or 'server nodaemon', server will only connect to one USB device, specified by a serial number or USB device address.\n \
      --exit-on-write-error    exit if stdout is closed\n\n\
      server commands: start-server | kill-server | server nodaemon | nodaemon server | \
      fork-server server --reply-fd FD\n\
      wait-for[-TRANSPORT]-STATE...: TRANSPORT = usb|local|any, STATE = device|recovery|rescue|sideload|bootloader|disconnect|any"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// AOSP `error_exit`: `adb: <message>` on stderr, exit status 1.
fn usage_error(msg: &str) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    eprintln!("adb: {msg}");
    std::process::exit(1)
}

/// Copy `<hex4 length><payload>` frames from a host service to stdout: raw bytes for
/// `--proto-binary` (AOSP `adb_connect_command`), `render(payload)` per frame otherwise
/// (AOSP `ProtoBinaryToText`).
async fn stream_proto_frames(
    s: &mut adb_host::socket_spec::ServerStream,
    binary: bool,
    render: impl Fn(&[u8]) -> String,
) {
    use std::io::Write;
    use tokio::io::AsyncReadExt;
    let mut out = std::io::stdout();
    loop {
        let mut len_hex = [0u8; 4];
        if s.read_exact(&mut len_hex).await.is_err() {
            break;
        }
        let Some(len) = std::str::from_utf8(&len_hex)
            .ok()
            .and_then(|h| usize::from_str_radix(h, 16).ok())
        else {
            break;
        };
        let mut payload = vec![0u8; len];
        if s.read_exact(&mut payload).await.is_err() {
            break;
        }
        let ok = if binary {
            out.write_all(&len_hex).and_then(|_| out.write_all(&payload))
        } else {
            out.write_all(render(&payload).as_bytes())
        };
        if ok.and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show version info
    Version,

    /// Ensure that there is a server running
    StartServer,

    /// Kill the server if it is running
    KillServer,

    /// List connected devices
    Devices {
        /// Long output with device qualifiers
        #[arg(short = 'l', long)]
        long: bool,
    },

    /// Connect to a device via TCP/IP
    Connect { addr: String },

    /// Disconnect from a TCP/IP device (or all if omitted)
    Disconnect { addr: Option<String> },

    /// Forward socket connections (host -> device)
    #[command(disable_help_flag = true)]
    Forward {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Reverse socket connections (device -> host)
    #[command(disable_help_flag = true)]
    Reverse {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// shell [-e ESCAPE] [-n] [-Tt] [-x] [COMMAND...]: run remote shell command
    #[command(disable_help_flag = true)]
    Shell {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// exec-in COMMAND...: run a command using stdin without PTY mangling (`exec:`)
    #[command(name = "exec-in", disable_help_flag = true)]
    ExecIn {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// exec-out COMMAND...: run a command and read raw binary stdout (`exec:`)
    #[command(name = "exec-out", disable_help_flag = true)]
    ExecOut {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// emu COMMAND: run an Android Emulator console command
    #[command(disable_help_flag = true)]
    Emu {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// push [--sync] [-z ALGORITHM] [-Z] [-n] [-q] LOCAL... REMOTE: copy local files/directories to device
    #[command(disable_help_flag = true)]
    Push {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// pull [-a] [-z ALGORITHM] [-Z] [-q] REMOTE... LOCAL: copy files/dirs from device
    #[command(disable_help_flag = true)]
    Pull {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// sync [-l] [-n] [-z ALGORITHM] [-Z] [-q] [all|data|odm|oem|product|system|system_ext|vendor]
    #[command(disable_help_flag = true)]
    Sync {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Display file status/metadata (64-bit Protocol v2)
    Stat {
        /// Remote path on device
        remote: String,
        /// Dereference symlinks (STA2 instead of LST2)
        #[arg(short = 'L', long = "dereference")]
        dereference: bool,
        /// Force Protocol v1 (32-bit STAT)
        #[arg(long)]
        v1: bool,
    },

    /// List directory contents (`%08x %08x %08x name`: mode, size, mtime)
    Ls {
        /// Remote directory path on device
        remote: Option<String>,
        /// Long listing format (radb extension)
        #[arg(short = 'l', long)]
        long: bool,
        /// Force Protocol v1 (LIST/DENT) (radb extension)
        #[arg(long)]
        v1: bool,
    },

    /// Pair with a device for secure wireless debugging (TLS 1.3 + SPAKE2)
    Pair {
        /// Pairing endpoint host:port
        addr: String,
        /// 6-digit pairing code (prompted interactively if omitted)
        code: Option<String>,
    },

    /// mDNS commands: `check`, `services`, `list-known-hosts` / `track-services`
    /// (`--proto-text` | `--proto-binary`)
    Mdns {
        /// Action: `check`, `services`, `list-known-hosts` or `track-services`
        action: String,
        /// Output format for `list-known-hosts` / `track-services`
        #[arg(allow_hyphen_values = true)]
        format: Option<String>,
    },

    /// Continuously stream connected device list (`host:track-devices[-l|-proto-binary]`)
    #[command(name = "track-devices")]
    TrackDevices {
        #[arg(short = 'l', long)]
        long: bool,
        #[arg(long = "proto-text")]
        proto_text: bool,
        #[arg(long = "proto-binary")]
        proto_binary: bool,
    },

    /// Continuously stream JDWP-debuggable PIDs (`track-jdwp`)
    #[command(name = "track-jdwp")]
    TrackJdwp,

    /// List features supported by both host and device
    Features,

    /// List features supported by the host
    #[command(name = "host-features")]
    HostFeatures,

    /// Push a single package to the device and install it (supports --incremental v4).
    /// Any option not handled by adb itself is passed to the Package Manager unchanged.
    #[command(disable_help_flag = true)]
    Install {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Push multiple APKs to the device for a single package and install them
    #[command(name = "install-multiple", disable_help_flag = true)]
    InstallMultiple {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Push one or more packages to the device and install them atomically
    #[command(name = "install-multi-package", disable_help_flag = true)]
    InstallMultiPackage {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// uninstall [-k] [--user ID] PACKAGE: remove an app (arguments go to `cmd package uninstall`)
    #[command(disable_help_flag = true)]
    Uninstall {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// backup [-f FILE] [-apk|-noapk] [-shared|-noshared] [-all] [-system|-nosystem] [PACKAGE...]
    #[command(disable_help_flag = true)]
    Backup {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// restore FILE [ARG...]: restore device contents from FILE
    #[command(disable_help_flag = true)]
    Restore {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// View device log (`lolcat` is an alias)
    #[command(alias = "lolcat", disable_help_flag = true)]
    Logcat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// `logcat -v long`
    #[command(disable_help_flag = true)]
    Longcat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Reboot the device (optional target: bootloader, recovery, sideload, sideload-auto-reboot, ...)
    Reboot {
        target: Option<String>,
    },

    /// Reboot the device into the bootloader (same as `reboot bootloader`)
    #[command(name = "reboot-bootloader")]
    RebootBootloader,

    /// Reboot the device into fastbootd (`reboot:fastboot`)
    #[command(name = "reboot-fastboot")]
    RebootFastboot,

    /// Run a command through the Android Binder Bridge (`abb:`; Android 10+)
    #[command(disable_help_flag = true)]
    Abb {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Restart adbd with root permissions
    Root,

    /// Restart adbd without root permissions
    Unroot,

    /// remount [-R]: remount partitions read-write
    #[command(disable_help_flag = true)]
    Remount {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Disable dm-verity checking on userdebug builds
    #[command(name = "disable-verity", disable_help_flag = true)]
    DisableVerity {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Re-enable dm-verity checking on userdebug builds
    #[command(name = "enable-verity", disable_help_flag = true)]
    EnableVerity {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// sideload OTAPACKAGE: sideload the given full OTA package
    #[command(disable_help_flag = true)]
    Sideload {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// tcpip PORT: restart adbd listening on TCP on PORT
    #[command(disable_help_flag = true)]
    Tcpip {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Restart adbd listening on USB
    Usb,

    /// Kick connection from host/device side to force reconnect (`device` or `offline`)
    Reconnect {
        mode: Option<String>,
    },

    /// Attach a detached device
    Attach,

    /// Detach a device
    Detach,

    /// Print offline | bootloader | device | recovery | sideload
    #[command(name = "get-state")]
    GetState,

    /// Print device serial number
    #[command(name = "get-serialno")]
    GetSerialno,

    /// Print device USB path
    #[command(name = "get-devpath")]
    GetDevpath,

    /// Print the transport id of the selected device
    #[command(name = "transport-id")]
    TransportId,

    /// List PIDs of processes hosting a JDWP transport
    Jdwp,

    /// track-app [--proto-binary|--proto-text]: stream debuggable/profileable processes
    #[command(name = "track-app", disable_help_flag = true)]
    TrackApp {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// bugreport [PATH | --stream]: write bugreport to PATH (default bugreport.zip) or stdout
    #[command(disable_help_flag = true)]
    Bugreport {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Generate adb public/private keypair at FILE (and FILE.pub)
    Keygen {
        file: PathBuf,
    },

    /// Print the adb public key corresponding to private key FILE
    Pubkey {
        file: PathBuf,
    },

    /// Print ADB server status (`host:server-status`)
    #[command(name = "server-status")]
    ServerStatus,

    /// rescue getprop [PROP] | rescue install FILE | rescue wipe userdata
    #[command(disable_help_flag = true)]
    Rescue {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// raw SERVICE: open a bidirectional pipe to SERVICE on the device (or host)
    #[command(disable_help_flag = true)]
    Raw {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Internal: incremental install block server (`inc-server CONNECTION_FD OUTPUT_FD [FILE...]`)
    #[command(name = "inc-server", hide = true, disable_help_flag = true)]
    IncServer {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Run performance benchmarks (throughput, latency, concurrency, bufferbloat)
    Bench(BenchCli),
}

/// Global options, parsed exactly like the AOSP `adb_commandline` prologue loop.
#[derive(Debug, Default, Clone, PartialEq)]
struct Globals {
    is_server: bool,
    no_daemon: bool,
    is_daemon: bool,
    reply_fd: Option<i32>,
    one_device: Option<String>,
    serial: Option<String>,
    transport_id: Option<u64>,
    /// `Some(Usb)` for `-d`, `Some(Local)` for `-e`.
    transport: Option<TransportTarget>,
    listen_all: bool,
    host: Option<String>,
    port: Option<String>,
    socket: Option<String>,
    exit_on_write_error: bool,
    // radb server extensions.
    no_delayed_ack: bool,
    no_usb: bool,
    no_emulator_scan: bool,
}

/// Parse global options; returns them and the remaining (command) arguments.
fn parse_globals(args: &[String]) -> Result<(Globals, Vec<String>), String> {
    let mut g = Globals::default();
    let mut i = 0usize;
    let need = |i: usize, what: &str| -> Result<String, String> {
        args.get(i + 1).cloned().ok_or_else(|| format!("{what} requires an argument"))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "server" => g.is_server = true,
            "nodaemon" | "--nodaemon" => g.no_daemon = true,
            "fork-server" => g.is_daemon = true,
            "--reply-fd" => {
                let v = need(i, "--reply-fd")?;
                i += 1;
                let fd: i64 = v.trim().parse().unwrap_or(0);
                if fd <= 2 || fd > i32::MAX as i64 {
                    return Err(format!("invalid reply fd \"{v}\""));
                }
                g.reply_fd = Some(fd as i32);
            }
            "--one-device" => {
                g.one_device = Some(need(i, "--one-device")?);
                i += 1;
            }
            "-d" => g.transport = Some(TransportTarget::Usb),
            "-e" => g.transport = Some(TransportTarget::Local),
            "-a" => g.listen_all = true,
            "-L" => {
                g.socket = Some(need(i, "-L")?);
                i += 1;
            }
            "--exit-on-write-error" => g.exit_on_write_error = true,
            "--no-delayed-ack" if g.is_server => g.no_delayed_ack = true,
            "--no-usb" if g.is_server => g.no_usb = true,
            "--no-emulator-scan" if g.is_server => g.no_emulator_scan = true,
            _ if a.starts_with("-s") => {
                let rest = &a[2..];
                if rest.starts_with(|c: char| c.is_ascii_digit()) {
                    g.serial = Some(rest.to_string());
                } else {
                    if !rest.is_empty() || i + 1 >= args.len() {
                        return Err("-s requires an argument".into());
                    }
                    g.serial = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            _ if a.starts_with("-t") => {
                let rest = &a[2..];
                let id = if rest.starts_with(|c: char| c.is_ascii_digit()) {
                    rest.to_string()
                } else {
                    if !rest.is_empty() || i + 1 >= args.len() {
                        return Err("-t requires an argument".into());
                    }
                    i += 1;
                    args[i].clone()
                };
                g.transport_id = Some(id.parse().map_err(|_| "invalid transport id".to_string())?);
            }
            _ if a.starts_with("-H") => {
                if a.len() == 2 {
                    g.host = Some(need(i, "-H")?);
                    i += 1;
                } else {
                    g.host = Some(a[2..].to_string());
                }
            }
            _ if a.starts_with("-P") => {
                if a.len() == 2 {
                    g.port = Some(need(i, "-P")?);
                    i += 1;
                } else {
                    g.port = Some(a[2..].to_string());
                }
            }
            _ => break,
        }
        i += 1;
    }
    Ok((g, args[i..].to_vec()))
}

/// Server location resolved with AOSP precedence (`-L` | `-H/-P` > `$ADB_SERVER_SOCKET` >
/// `$ANDROID_ADB_SERVER_ADDRESS` / `$ANDROID_ADB_SERVER_PORT` > `tcp:5037`).
#[derive(Debug, Clone, PartialEq)]
struct ServerAddr {
    /// The socket spec as AOSP prints it (`tcp:5037`, `tcp:host:5037`).
    spec: String,
    /// Host to connect/bind (`None` = localhost).
    host: Option<String>,
    port: u16,
    /// `tcp:` spec (else `local*:`/`vsock:`/`acceptfd:`, served through `spec` as is).
    tcp: bool,
}

fn resolve_server_addr(
    g: &Globals,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<ServerAddr, String> {
    if (g.host.is_some() || g.port.is_some()) && g.socket.is_some() {
        return Err("-L is incompatible with -H or -P".into());
    }
    let mut spec = g.socket.clone();
    if g.host.is_none() && g.port.is_none() && spec.is_none() {
        spec = env("ADB_SERVER_SOCKET");
    }
    let spec = match spec {
        Some(s) => s,
        None => {
            let host = g.host.clone().or_else(|| env("ANDROID_ADB_SERVER_ADDRESS"));
            let mut port = DEFAULT_ADB_PORT;
            if let Some(p) = g.port.clone().or_else(|| env("ANDROID_ADB_SERVER_PORT"))
                && !p.is_empty()
            {
                port = match p.parse::<u32>() {
                    Ok(v) if (1..=65535).contains(&v) => v as u16,
                    _ => {
                        return Err(format!(
                            "$ANDROID_ADB_SERVER_PORT must be a positive number less than 65535: got \"{p}\""
                        ));
                    }
                };
            }
            match host {
                Some(h) => format!("tcp:{h}:{port}"),
                None => format!("tcp:{port}"),
            }
        }
    };
    parse_server_socket_spec(&spec)
}

/// Parse a server socket spec (AOSP `socket_spec_connect` / `socket_spec_listen` kinds).
fn parse_server_socket_spec(spec: &str) -> Result<ServerAddr, String> {
    let fail = |reason: String| Err(format!("cannot connect to daemon at {spec}: {reason}"));
    let Some(rest) = spec.strip_prefix("tcp:") else {
        if adb_host::socket_spec::is_socket_spec(spec) {
            // Validated when connecting / listening, with AOSP's per-kind errors.
            return Ok(ServerAddr { spec: spec.to_string(), host: None, port: 0, tcp: false });
        }
        return fail(format!("unknown socket specification: {spec}"));
    };
    if rest.is_empty() {
        return fail("string after tcp specification is empty".into());
    }
    if let Ok(p) = rest.parse::<i64>() {
        if !(0..=65535).contains(&p) {
            return fail(format!("bad port number '{p}'"));
        }
        return Ok(ServerAddr { spec: spec.to_string(), host: None, port: p as u16, tcp: true });
    }
    let (h, p) = if let Some(r) = rest.strip_prefix('[') {
        let Some((h, after)) = r.split_once(']') else {
            return fail(format!("bad address '{rest}'"));
        };
        (h.to_string(), after.strip_prefix(':').unwrap_or(""))
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), p),
            _ => (rest.to_string(), ""),
        }
    };
    let port = if p.is_empty() {
        5555
    } else {
        match p.parse::<u16>() {
            Ok(v) if v > 0 => v,
            _ => return fail(format!("failed to parse port '{p}' in '{rest}'")),
        }
    };
    Ok(ServerAddr { spec: spec.to_string(), host: Some(h), port, tcp: true })
}

fn resolve_target(g: &Globals) -> TransportTarget {
    // AOSP `switch_socket_transport` precedence: transport id > serial > -d/-e > any.
    if let Some(id) = g.transport_id {
        return TransportTarget::TransportId(id);
    }
    if let Some(s) = &g.serial {
        return TransportTarget::Serial(s.clone());
    }
    if let Some(t) = &g.transport {
        return t.clone();
    }
    // If none of -d, -e, or -s were specified, try $ANDROID_SERIAL.
    match std::env::var("ANDROID_SERIAL") {
        Ok(s) if !s.is_empty() => TransportTarget::Serial(s),
        _ => TransportTarget::Any,
    }
}

/// AOSP `wait_for_device` request: insert the transport implied by `-d`/`-e` when the first
/// component after `wait-for-` is not `usb`/`local`/`any`.
fn wait_for_request(service: &str, target: &TransportTarget) -> Result<String, String> {
    let mut comps: Vec<&str> = service.split('-').collect();
    if comps.len() < 3 {
        return Err(format!("couldn't parse 'wait-for' command: {service}"));
    }
    if !matches!(comps[2], "usb" | "local" | "any") {
        let t = match target {
            TransportTarget::Usb => "usb",
            TransportTarget::Local => "local",
            _ => "any",
        };
        comps.insert(2, t);
    }
    Ok(format!("{}{}", host_prefix(target), comps.join("-")))
}

fn print_aosp_version() {
    // Exact upstream format parsed by DDMLib / Android Studio / AGP / Flutter / scrcpy.
    println!("Android Debug Bridge version 1.0.{ADB_SERVER_VERSION}");
    println!("Version {}-radb", env!("CARGO_PKG_VERSION"));
    if let Ok(exe) = std::env::current_exe() {
        println!("Installed as {}", exe.display());
    }
    // `Running on <sysname> <release> (<machine>)` like AOSP (uname).
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } == 0 {
        let f = |c: &[libc::c_char]| unsafe { std::ffi::CStr::from_ptr(c.as_ptr()) }.to_string_lossy().into_owned();
        println!("Running on {} {} ({})", f(&uts.sysname), f(&uts.release), f(&uts.machine));
    } else {
        println!("Running on {} ({})", std::env::consts::OS, std::env::consts::ARCH);
    }
}

/// AOSP `setup_trace_mask` tags (`adb_trace.cpp`) and the radb modules each one enables.
const ADB_TRACE_TAGS: &[(&str, &[&str])] = &[
    ("adb", &["radb", "adb_host::client", "adb_host::server", "adb_host::manager"]),
    ("sockets", &["adb_host::server", "adb_host::forward", "adb_host::socket_spec"]),
    ("packets", &["adb_proto::packet", "adb_transport"]),
    ("rwx", &["adb_transport", "adb_host::device"]),
    ("usb", &["adb_host::usb_monitor", "adb_transport::usb", "nusb"]),
    ("sync", &["adb_host::sync", "adb_proto::sync"]),
    ("sysdeps", &["adb_host::socket_spec", "adb_transport::tcp", "adb_transport::unix"]),
    ("transport", &["adb_host::device", "adb_host::manager", "adb_host::emulator", "adb_transport"]),
    ("jdwp", &["radb", "adb_host::client"]),
    ("services", &["adb_host::server", "adb_host::client"]),
    ("auth", &["adb_proto::auth", "adb_host::device", "adb_host::pairing", "adb_proto::pairing"]),
    ("fdevent", &["adb_host::scheduler", "adb_proto::scheduler"]),
    ("shell", &["adb_host::shell", "adb_proto::shell"]),
    ("incremental", &["adb_host::incremental", "adb_host::install"]),
    ("mdns", &["adb_host::mdns"]),
    ("mdns-stack", &["mdns_sd"]),
];

/// AOSP `$ADB_TRACE` (`1`/`all`, or tags separated by spaces/commas such as `adb,usb transport`)
/// as `EnvFilter` directives on top of `base`: each tag turns on full tracing for its modules.
/// Returns the directives (`None` when no known tag is set) and the unknown tags.
fn adb_trace_directives(setting: &str, base: &str) -> (Option<String>, Vec<String>) {
    let mut modules: Vec<&str> = Vec::new();
    let mut unknown = Vec::new();
    for elem in setting.split([',', ' ']).filter(|e| !e.is_empty()) {
        if elem == "1" || elem == "all" {
            let all = "info,radb=trace,adb_host=trace,adb_proto=trace,adb_transport=trace,mdns_sd=debug";
            return (Some(all.to_string()), unknown);
        }
        match ADB_TRACE_TAGS.iter().find(|(t, _)| *t == elem) {
            Some((_, mods)) => {
                for m in *mods {
                    if !modules.contains(m) {
                        modules.push(m);
                    }
                }
            }
            None => unknown.push(elem.to_string()),
        }
    }
    if modules.is_empty() {
        return (None, unknown);
    }
    let mut d = base.to_string();
    for m in modules {
        d.push_str(&format!(",{m}=trace"));
    }
    (Some(d), unknown)
}

/// Tracing filter: `$RUST_LOG` wins, else AOSP `$ADB_TRACE` tags, else `info` for the server and
/// `warn` for the client. Unknown trace tags are returned for reporting once logging is up.
fn trace_filter(is_server: bool) -> (EnvFilter, Vec<String>) {
    if let Ok(f) = EnvFilter::try_from_default_env() {
        return (f, Vec::new());
    }
    let base = if is_server { "info" } else { "warn" };
    let setting = std::env::var("ADB_TRACE").unwrap_or_default();
    let (directives, unknown) = adb_trace_directives(&setting, base);
    (EnvFilter::new(directives.as_deref().unwrap_or(base)), unknown)
}

fn print_help() {
    use clap::CommandFactory;
    let _ = Cli::command().print_help();
    println!();
}

#[tokio::main]
async fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let (g, rest) = match parse_globals(&argv[1..]) {
        Ok(x) => x,
        Err(m) => usage_error(&m),
    };
    let (filter, unknown_trace_tags) = trace_filter(g.is_server || g.is_daemon || g.no_daemon);
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    for tag in unknown_trace_tags {
        // AOSP `setup_trace_mask`: LOG(ERROR) << "Unknown trace flag: " << elem.
        tracing::error!("Unknown trace flag: {tag}");
    }

    let addr = resolve_server_addr(&g, &|k| std::env::var(k).ok()).unwrap_or_else(|m| usage_error(&m));
    let server_start =
        g.is_daemon || g.is_server || rest.first().is_some_and(|c| c == "start-server");
    if g.one_device.is_some() && !server_start {
        usage_error("--one-device is only allowed when starting a server.");
    }
    let target = resolve_target(&g);
    let connect_host = match addr.host.as_deref() {
        Some(h) if h != "0.0.0.0" && h != "::" && h != "localhost" => h.to_string(),
        _ => "127.0.0.1".to_string(),
    };
    let bind_host = match addr.host.as_deref() {
        None | Some("localhost") if g.listen_all => "0.0.0.0".to_string(),
        None | Some("localhost") => "127.0.0.1".to_string(),
        Some(h) => h.trim_start_matches('[').trim_end_matches(']').to_string(),
    };
    let client = HostClient::new(connect_host, if addr.tcp { addr.port } else { 0 })
        .with_server_options(g.listen_all, g.one_device.clone())
        .with_socket_spec(addr.spec.clone());
    adb_host::shell::set_exit_on_write_error(g.exit_on_write_error);

    if g.is_server {
        let r = if g.no_daemon || g.is_daemon {
            if g.is_daemon && g.reply_fd.is_none() {
                eprintln!("reply fd for adb server to client communication not specified.");
                std::process::exit(1);
            }
            let bind = if addr.tcp {
                ServerBind::Tcp(bind_host, addr.port)
            } else {
                ServerBind::Spec(addr.spec.clone(), g.listen_all)
            };
            run_server(
                bind,
                g.no_delayed_ack,
                g.no_usb,
                g.no_emulator_scan,
                g.reply_fd,
                g.one_device.clone(),
            )
            .await
        } else {
            client.launch_server().await
        };
        if let Err(e) = r {
            eprintln!("adb: error: {}", error_text(&e));
            eprintln!("* could not start server *");
            std::process::exit(1);
        }
        return;
    }

    let code = dispatch(&g, &client, &target, rest).await;
    std::process::exit(code);
}

/// AOSP `adb_commandline` argument-count handling for commands whose clap definition would
/// otherwise reject or word the error differently: the exact AOSP usage errors (exit 1), and
/// extra arguments silently ignored where AOSP ignores them.
fn aosp_arity(rest: &mut Vec<String>) {
    let argc = rest.len();
    let arg = |i: usize| rest.get(i).map(String::as_str);
    match rest[0].as_str() {
        "devices" if !(argc < 2 || (argc == 2 && arg(1) == Some("-l"))) => {
            usage_error("adb devices [-l]")
        }
        "connect" if argc != 2 => usage_error("usage: adb connect HOST[:PORT]"),
        "disconnect" if argc > 2 => usage_error("usage: adb disconnect [HOST[:PORT]]"),
        "pair" if !(2..=3).contains(&argc) => {
            usage_error("usage: adb pair HOST[:PORT] [PAIRING CODE]")
        }
        "ls" if argc != 2 => usage_error("ls requires an argument"),
        "keygen" if argc != 2 => usage_error("keygen requires an argument"),
        "pubkey" if argc != 2 => usage_error("pubkey requires an argument"),
        "mdns" if argc < 2 => usage_error("mdns requires an argument"),
        "track-devices"
            if argc >= 2 && !matches!(arg(1), Some("-l" | "--proto-text" | "--proto-binary")) =>
        {
            usage_error("usage: adb track-devices [-l][--proto-text][--proto-binary]")
        }
        // AOSP ignores anything after these commands.
        "start-server" | "kill-server" | "jdwp" | "track-jdwp" | "get-state" | "get-serialno"
        | "get-devpath" | "features" | "host-features" | "root" | "unroot"
        | "transport-id" | "server-status" | "attach" | "detach" => rest.truncate(1),
        "track-devices" | "devices" => rest.truncate(2),
        _ => {}
    }
}

/// Everything after the global options (AOSP `adb_commandline` after the prologue).
async fn dispatch(g: &Globals, client: &HostClient, target: &TransportTarget, mut rest: Vec<String>) -> i32 {
    // `wait-for-*` prefix, optionally followed by another command (`adb wait-for-device shell`).
    loop {
        let Some(first) = rest.first() else {
            print_help();
            return 1;
        };
        if !first.starts_with("wait-for-") {
            break;
        }
        let req = match wait_for_request(first, target) {
            Ok(r) => r,
            Err(m) => {
                eprintln!("adb: {m}");
                return 1;
            }
        };
        if let Err(e) = client.wait_for_service(&req).await {
            eprintln!("error: {}", error_text(&e));
            return 1;
        }
        if rest.len() == 1 {
            return 0;
        }
        rest.remove(0);
    }
    match rest[0].as_str() {
        "help" | "--help" | "/?" => {
            print_help();
            return 0;
        }
        "version" | "--version" => {
            print_aosp_version();
            return 0;
        }
        c if c.starts_with('-') => usage_error(&format!("unknown command {c}")),
        _ => {}
    }
    aosp_arity(&mut rest);
    let cli = match Cli::try_parse_from(std::iter::once("radb".to_string()).chain(rest)) {
        Ok(c) => c,
        Err(e) => {
            use clap::error::{ContextKind, ContextValue, ErrorKind};
            match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = e.print();
                    return 0;
                }
                ErrorKind::InvalidSubcommand => {
                    let cmd = match e.get(ContextKind::InvalidSubcommand) {
                        Some(ContextValue::String(c)) => c.clone(),
                        _ => String::new(),
                    };
                    usage_error(&format!("unknown command {cmd}"));
                }
                // AOSP exits 1 on usage errors (clap would use 2).
                _ => {
                    let _ = e.print();
                    return 1;
                }
            }
        }
    };
    match run(cli.command, g, client.clone(), target.clone()).await {
        Ok(code) => code,
        Err(e) => {
            if adb_host::sync::progress_line_dangling() {
                eprint!("\r");
            }
            eprintln!("{}", user_error_line(&e));
            1
        }
    }
}

static SERVICE_STYLE_ERRORS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// AOSP client error text: the server's FAIL message verbatim (no internal wrapper), as
/// `adb: <msg>` for transport-selection failures of device-service commands and
/// `adb: error: <msg>` otherwise.
fn user_error_line(e: &adb_host::HostError) -> String {
    use adb_host::HostError;
    let msg = match e {
        HostError::Proto(adb_proto::ProtoError::RemoteFail(m)) => m.clone(),
        HostError::Proto(p) => p.to_string(),
        HostError::Transport(adb_transport::TransportError::Io(io)) | HostError::Io(io) => {
            let t = io.to_string();
            t.split(" (os error").next().unwrap_or(&t).to_string()
        }
        other => other.to_string(),
    };
    let selection = (SERVICE_STYLE_ERRORS.load(std::sync::atomic::Ordering::Relaxed)
        && (msg.starts_with("device '")
        || msg.starts_with("more than one ")
        || msg.starts_with("no devices")
        || msg.starts_with("no emulators")
        || msg.starts_with("no device with transport id")
        || msg.starts_with("device unauthorized")
        || msg.starts_with("device offline")
        || msg.starts_with("insufficient permissions")))
        || msg.starts_with("failed to install");
    if selection {
        format!("adb: {msg}")
    } else {
        format!("adb: error: {msg}")
    }
}

/// Parsed `getopt` options (`(letter, argument)`).
type GetoptOpts = Vec<(char, Option<String>)>;

/// Minimal POSIX `getopt` (`+` = stop at the first non-option, like AOSP's `"+e:ntTx"`).
/// `permute` = GNU behaviour (options may follow operands), used by `adb sync`.
/// Returns `(options, operands)`; errors carry getopt's message.
fn getopt(
    prog: &str,
    args: &[String],
    spec: &str,
    permute: bool,
) -> Result<(GetoptOpts, Vec<String>), String> {
    let mut opts = Vec::new();
    let mut operands = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            operands.extend(args[i + 1..].iter().cloned());
            break;
        }
        if !a.starts_with('-') || a == "-" {
            if permute {
                operands.push(a.clone());
                i += 1;
                continue;
            }
            operands.extend(args[i..].iter().cloned());
            break;
        }
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let c = chars[j];
            // ':' (argument marker) and '+' (mode prefix) are never option letters.
            let Some(pos) = spec.find(c).filter(|_| c != ':' && c != '+') else {
                return Err(format!("{prog}: invalid option -- '{c}'"));
            };
            if spec[pos + c.len_utf8()..].starts_with(':') {
                let rest: String = chars[j + 1..].iter().collect();
                let val = if !rest.is_empty() {
                    rest
                } else if i + 1 < args.len() {
                    i += 1;
                    args[i].clone()
                } else {
                    return Err(format!("{prog}: option requires an argument -- '{c}'"));
                };
                opts.push((c, Some(val)));
                break;
            }
            opts.push((c, None));
            j += 1;
        }
        i += 1;
    }
    Ok((opts, operands))
}

/// Parsed AOSP `parse_push_pull_args`.
#[derive(Debug, Default, PartialEq)]
struct PushPullArgs {
    srcs: Vec<String>,
    dst: Option<String>,
    copy_attrs: bool,
    sync: bool,
    quiet: bool,
    dry_run: bool,
    /// `None` = any (negotiate), `Some(c)` = this codec.
    compression: Option<SyncCompression>,
}

fn compression_from_env(default: Option<SyncCompression>) -> Option<SyncCompression> {
    match std::env::var("ADB_COMPRESSION") {
        Ok(v) => SyncCompression::parse_request(&v, true)
            .unwrap_or_else(|| usage_error(&format!("unexpected compression type {v}"))),
        Err(_) => default,
    }
}

fn parse_push_pull_args(
    args: &[String],
    default_compression: Option<SyncCompression>,
    allow_sync: bool,
    allow_dry_run: bool,
) -> Result<PushPullArgs, String> {
    let mut r = PushPullArgs { compression: compression_from_env(default_compression), ..Default::default() };
    let mut ignore_flags = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if ignore_flags || !a.starts_with('-') {
            r.srcs.push(a.to_string());
        } else {
            match a {
                "-p" => {} // Silently ignored for backwards compatibility.
                "-a" => r.copy_attrs = true,
                "-z" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("-z requires an argument".into());
                    };
                    r.compression = SyncCompression::parse_request(v, false)
                        .ok_or_else(|| format!("unexpected compression type {v}"))?;
                    i += 1;
                }
                "-Z" => r.compression = Some(SyncCompression::None),
                "-n" if allow_dry_run => r.dry_run = true,
                "--sync" => r.sync = allow_sync,
                "-q" => r.quiet = true,
                "--" => ignore_flags = true,
                // radb extensions kept for compatibility with earlier releases.
                "--zstd" => r.compression = Some(SyncCompression::Zstd),
                "--lz4" => r.compression = Some(SyncCompression::Lz4),
                "--brotli" => r.compression = Some(SyncCompression::Brotli),
                _ => return Err(format!("unrecognized option '{a}'")),
            }
        }
        i += 1;
    }
    if r.srcs.len() > 1 {
        r.dst = r.srcs.pop();
    }
    Ok(r)
}

/// AOSP `adb_connect_command`: open `service`, copy its output to stdout, exit 0
/// (`error: <msg>` and 1 if it cannot be opened).
async fn connect_command(client: &HostClient, target: &TransportTarget, service: &str) -> i32 {
    let s = if service.starts_with("host") {
        client.open_host_service(service).await
    } else {
        client.open_device_service(target, service).await
    };
    match s {
        Ok(s) => {
            let _ = adb_host::shell::read_and_dump(s, false).await;
            0
        }
        Err(e) => {
            eprintln!("error: {}", error_text(&e));
            1
        }
    }
}

/// AOSP `adb_query_command`: print the answer, or `error: <msg>` and exit status 1.
async fn query_command(client: &HostClient, request: &str) -> i32 {
    match client.host_query(request).await {
        Ok(out) => {
            println!("{out}");
            0
        }
        Err(e) => {
            eprintln!("error: {}", error_text(&e));
            1
        }
    }
}

/// AOSP `forward_targets_are_valid` (`adb_utils.cpp`).
fn forward_targets_are_valid(source: &str, dest: &str) -> Result<(), String> {
    let port = |s: &str| s.trim_start().parse::<i64>().ok().filter(|p| i32::try_from(*p).is_ok());
    if let Some(p) = source.strip_prefix("tcp:")
        && !port(p).is_some_and(|v| v >= 0)
    {
        return Err(format!("Invalid source port: '{p}'"));
    }
    if let Some(p) = dest.strip_prefix("tcp:")
        && !port(p).is_some_and(|v| v > 0)
    {
        return Err(format!("Invalid destination port: '{p}'"));
    }
    Ok(())
}

/// AOSP `adb forward ...` / `adb reverse ...` argument handling (`commandline.cpp`).
async fn forward_or_reverse(
    client: &HostClient,
    target: &TransportTarget,
    reverse: bool,
    args: &[String],
) -> adb_host::Result<i32> {
    let name = if reverse { "reverse" } else { "forward" };
    let Some(first) = args.first() else {
        usage_error(&format!("{name} requires an argument"));
    };
    let argc = args.len();
    let featured = async |dest: &str| -> Result<(), String> {
        if dest.starts_with("dev-raw:")
            && !features_or_die(client, target).await.iter().any(|f| f == adb_proto::FEATURE_DEVRAW)
        {
            return Err("dev-raw is not supported by the device".into());
        }
        Ok(())
    };
    let cmd = match first.as_str() {
        "--list" => {
            if argc != 1 {
                usage_error("--list doesn't take any arguments");
            }
            // AOSP `adb_query_command`: printf("%s\n", result).
            let out = if reverse {
                client.reverse_list(target).await?
            } else {
                // AOSP `list-forward` is a host request for ALL devices (no transport filter).
                client.host_query("host:list-forward").await?
            };
            println!("{out}");
            return Ok(0);
        }
        "--remove-all" => {
            if argc != 1 {
                usage_error("--remove-all doesn't take any arguments");
            }
            if reverse {
                client.reverse_command(target, "reverse:killforward-all", false).await?;
            } else {
                // Transport switch first: several devices without a selector fail like AOSP.
                client.forward_remove_all(target).await?;
            }
            return Ok(0);
        }
        "--remove" => {
            if argc != 2 {
                usage_error("--remove requires an argument");
            }
            format!("killforward:{}", args[1])
        }
        "--no-rebind" => {
            if argc != 3 {
                usage_error("--no-rebind takes two arguments");
            }
            if let Err(e) = async {
                forward_targets_are_valid(&args[1], &args[2])?;
                featured(&args[2]).await
            }
            .await
            {
                usage_error(&format!("error: {e}"));
            }
            format!("forward:norebind:{};{}", args[1], args[2])
        }
        _ => {
            if argc != 2 {
                usage_error("forward takes two arguments");
            }
            if let Err(e) = async {
                forward_targets_are_valid(&args[0], &args[1])?;
                featured(&args[1]).await
            }
            .await
            {
                usage_error(&format!("error: {e}"));
            }
            format!("forward:{};{}", args[0], args[1])
        }
    };
    let bound = if reverse {
        let source = cmd.strip_prefix("forward:").map(|r| r.strip_prefix("norebind:").unwrap_or(r));
        let expect_port = source.is_some_and(|r| r.starts_with("tcp:0;"));
        client.reverse_command(target, &format!("reverse:{cmd}"), expect_port).await?
    } else {
        let source = cmd.strip_prefix("forward:").map(|r| r.strip_prefix("norebind:").unwrap_or(r));
        // AOSP prints the resolved local port for every `tcp:` forward.
        let expect_port = source.is_some_and(|r| r.starts_with("tcp:"));
        client.forward_command(&format!("{}{cmd}", host_prefix(target)), expect_port).await?
    };
    if let Some(port) = bound.filter(|p| !p.is_empty()) {
        println!("{port}");
    }
    Ok(0)
}

/// AOSP `adb_get_feature_set_or_die`.
async fn features_or_die(client: &HostClient, target: &TransportTarget) -> Vec<String> {
    match client.device_features(target).await {
        Ok(f) => f,
        Err(e) => usage_error(&error_text(&e)),
    }
}

/// AOSP `adb_shell` (`shell [-e ESCAPE] [-n] [-Tt] [-x] [COMMAND...]`).
async fn adb_shell(
    client: &HostClient,
    target: &TransportTarget,
    args: &[String],
    mut no_stdin: bool,
) -> adb_host::Result<i32> {
    #[derive(PartialEq, PartialOrd, Clone, Copy)]
    enum Pty {
        No,
        Auto,
        Yes,
        Definitely,
    }
    let features = features_or_die(client, target).await;
    let device_v2 = features.iter().any(|f| f == adb_proto::FEATURE_SHELL_V2);
    let mut use_shell_protocol = device_v2;
    let mut tty = if use_shell_protocol { Pty::Auto } else { Pty::Definitely };
    let mut escape_char = Some(b'~');
    let (opts, operands) = match getopt("adb shell", args, "e:ntTx", false) {
        Ok(x) => x,
        Err(m) => {
            eprintln!("{m}");
            return Ok(1);
        }
    };
    for (c, v) in opts {
        match c {
            'e' => {
                let v = v.unwrap_or_default();
                if !(v.len() == 1 || v == "none") {
                    usage_error("-e requires a single-character argument or 'none'");
                }
                escape_char = if v == "none" { None } else { Some(v.as_bytes()[0]) };
            }
            'n' => no_stdin = true,
            'x' => {
                // Historical behaviour: -x resets the pty mode and escape character too.
                use_shell_protocol = false;
                tty = Pty::Definitely;
                escape_char = Some(b'~');
            }
            't' => tty = if tty >= Pty::Yes { Pty::Definitely } else { Pty::Yes },
            'T' => tty = Pty::No,
            _ => {}
        }
    }
    let is_interactive = operands.is_empty();
    let stdin_tty = !no_stdin && unsafe { libc::isatty(0) } == 1;
    let mut pty = true;
    match tty {
        Pty::No => pty = false,
        Pty::Auto => {
            if !stdin_tty || !is_interactive {
                pty = false;
            }
        }
        Pty::Yes => {
            if !stdin_tty {
                eprintln!(
                    "Remote PTY will not be allocated because stdin is not a terminal.\n\
                     Use multiple -t options to force remote PTY allocation."
                );
                pty = false;
            }
        }
        Pty::Definitely => {}
    }
    if !use_shell_protocol && !pty {
        eprintln!(
            "error: {} only supports allocating a pty",
            if !device_v2 { "device" } else { "-x" }
        );
        return Ok(1);
    }
    // We don't escape here, just like ssh(1). http://b/20564385.
    let command = operands.join(" ");
    let opts = adb_host::shell::ShellOptions {
        force_pty: pty,
        disable_pty: !pty,
        no_stdin,
        escape_char,
        disable_exit_code: !use_shell_protocol,
    };
    adb_host::shell::run_shell_session(client, target, &command, &opts).await
}

/// AOSP `process_remount_or_verity_service`.
async fn remount_or_verity(
    client: &HostClient,
    target: &TransportTarget,
    name: &str,
    args: &[String],
) -> adb_host::Result<i32> {
    let features = features_or_die(client, target).await;
    if features.iter().any(|f| f == adb_proto::FEATURE_REMOUNT_SHELL) {
        let mut argv = vec![name.to_string()];
        argv.extend(args.iter().cloned());
        adb_shell(client, target, &argv, true).await
    } else if let Some(a) = args.first() {
        Ok(connect_command(client, target, &format!("{name}:{a}")).await)
    } else {
        Ok(connect_command(client, target, &format!("{name}:")).await)
    }
}

/// AOSP `adb_send_emulator_command` (console on the emulator's port, `quit` appended).
async fn send_emulator_command(client: &HostClient, serial: Option<&str>, args: &[String]) -> i32 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port: u16 = match serial {
        Some(s) => match s.strip_prefix("emulator-").and_then(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        }) {
            Some(p) => p,
            None => return 1,
        },
        None => {
            let devices = match client.host_query("host:devices").await {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: no emulator connected: {}", error_text(&e));
                    return 1;
                }
            };
            let mut port = None;
            let mut count = 0;
            for line in devices.split('\n') {
                if let Some(p) = line.strip_prefix("emulator-") {
                    let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(v) = digits.parse::<u16>() {
                        port = Some(v);
                        count += 1;
                        if count > 1 {
                            eprintln!("error: more than one emulator detected; use -s");
                            return 1;
                        }
                    }
                }
            }
            match port {
                Some(p) => p,
                None => {
                    eprintln!("error: no emulator detected");
                    return 1;
                }
            }
        }
    };
    let mut s = match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "error: could not connect to TCP port {port}: {}",
                adb_host::client::io_reason(&e)
            );
            return 1;
        }
    };
    let mut commands = String::new();
    if let Some(home) = std::env::var_os("HOME")
        && let Ok(tok) = std::fs::read_to_string(PathBuf::from(home).join(".emulator_console_auth_token"))
        && !tok.trim().is_empty()
    {
        commands.push_str(&format!("auth {}\n", tok.trim()));
    }
    for (i, a) in args.iter().enumerate() {
        commands.push_str(a);
        commands.push(if i == args.len() - 1 { '\n' } else { ' ' });
    }
    commands.push_str("quit\n");
    if let Err(e) = s.write_all(commands.as_bytes()).await {
        eprintln!("error: cannot write to emulator: {}", adb_host::client::io_reason(&e));
        return 1;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    print!("{}", String::from_utf8_lossy(&emulator_console_output(&out)));
    0
}

/// Skip the console banner and the auth reply: everything after the first two `OK\r\n`.
fn emulator_console_output(out: &[u8]) -> Vec<u8> {
    let delim = b"OK\r\n";
    let mut found = 0;
    for _ in 0..2 {
        match out[found..].windows(delim.len()).position(|w| w == delim) {
            Some(p) => found += p + delim.len(),
            None => break,
        }
    }
    out[found..].to_vec()
}

/// AOSP `adb_connect_command_bidirectional` (`adb raw SERVICE`).
async fn raw_bidirectional(client: &HostClient, target: &TransportTarget, service: &str) -> i32 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = if service.starts_with("host") {
        client.open_host_service(service).await
    } else {
        client.open_device_service(target, service).await
    };
    let s = match s {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {}", error_text(&e));
            return 1;
        }
    };
    let (mut rd, mut wr) = s.into_split();
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = [0u8; 4096];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = wr.shutdown().await;
                    return;
                }
                Ok(n) => {
                    if wr.write_all(&buf[..n]).await.is_err() {
                        eprintln!("write failed");
                        std::process::exit(1);
                    }
                }
            }
        }
    });
    let mut stdout = tokio::io::stdout();
    let mut buf = [0u8; 4096];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) => return 0,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).await.is_err() || stdout.flush().await.is_err() {
                    eprintln!("write failed");
                    return 1;
                }
            }
            Err(e) => {
                eprintln!("read failed: {}", adb_host::client::io_reason(&e));
                return 1;
            }
        }
    }
}

/// AOSP `backup`.
async fn backup(client: &HostClient, target: &TransportTarget, args: &[String]) -> i32 {
    use tokio::io::AsyncWriteExt;
    println!("WARNING: adb backup is deprecated and may be removed in a future release");
    let mut filename = "backup.ab".to_string();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-f" {
            let Some(f) = args.get(i + 1) else {
                usage_error("backup -f passed with no filename");
            };
            filename = f.clone();
            i += 2;
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    if rest.is_empty() {
        usage_error("backup either needs a list of packages or -all/-shared");
    }
    let _ = std::fs::remove_file(&filename);
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o640).open(&filename)
    };
    let file = match file {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "adb: backup unable to create file '{filename}': {}",
                adb_host::client::io_reason(&e)
            );
            return 1;
        }
    };
    let mut cmd = "backup:".to_string();
    for a in &rest {
        cmd.push(' ');
        cmd.push_str(&escape_shell_arg(a));
    }
    let mut s = match client.open_device_service(target, &cmd).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("adb: unable to connect for backup: {}", error_text(&e));
            return 1;
        }
    };
    println!("Now unlock your device and confirm the backup operation...");
    let mut out = tokio::fs::File::from_std(file);
    let _ = tokio::io::copy(&mut s, &mut out).await;
    let _ = out.flush().await;
    0
}

/// AOSP `restore`.
async fn restore(client: &HostClient, target: &TransportTarget, args: &[String]) -> i32 {
    use tokio::io::AsyncWriteExt;
    println!("WARNING: adb restore is deprecated and may be removed in a future release");
    let Some(filename) = args.first() else {
        usage_error("usage: adb restore FILENAME [ARG]...");
    };
    let mut tar = match tokio::fs::File::open(filename).await {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "adb: unable to open file {filename}: {}",
                adb_host::client::io_reason(&e)
            );
            return 255;
        }
    };
    let mut cmd = "restore:".to_string();
    for a in &args[1..] {
        cmd.push(' ');
        cmd.push_str(&escape_shell_arg(a));
    }
    let mut s = match client.open_device_service(target, &cmd).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("adb: unable to connect for restore: {}", error_text(&e));
            return 255;
        }
    };
    println!("Now unlock your device and confirm the restore operation.");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = tokio::io::copy(&mut tar, &mut s).await;
    // In-band EOD marker in case the archive file is malformed.
    let _ = s.write_all(&[0u8; 1024]).await;
    let _ = s.flush().await;
    // Wait until the other side finishes, printing what it says.
    let mut stdout = tokio::io::stdout();
    let _ = tokio::io::copy(&mut s, &mut stdout).await;
    let _ = stdout.flush().await;
    0
}

async fn run(
    command: Commands,
    _g: &Globals,
    client: HostClient,
    target: TransportTarget,
) -> adb_host::Result<i32> {
    // AOSP: device-service commands report transport-selection failures as `adb: <msg>`,
    // host-query commands (forward, get-state, ...) as `adb: error: <msg>`.
    SERVICE_STYLE_ERRORS.store(
        matches!(
            command,
            Commands::Shell { .. }
                | Commands::Abb { .. }
                | Commands::Root
                | Commands::Unroot
        ),
        std::sync::atomic::Ordering::Relaxed,
    );
    let to_code = |r: Result<i32, adb_host::install::CliExit>| match r {
        Ok(c) => c,
        Err(adb_host::install::CliExit(m)) => usage_error(&m),
    };
    match command {
        Commands::Version => {
            print_aosp_version();
            Ok(0)
        }
        Commands::StartServer => {
            // AOSP `adb_connect("host:start-server")`: only the version check / auto-start.
            match client.connect(true).await {
                Ok(_) => Ok(0),
                Err(e) => {
                    eprintln!("error: {}", error_text(&e));
                    Ok(255)
                }
            }
        }
        Commands::TrackDevices {
            long,
            proto_text,
            proto_binary,
        } => {
            use tokio::io::AsyncWriteExt;
            let svc = if proto_binary {
                "host:track-devices-proto-binary"
            } else if proto_text {
                "host:track-devices-proto-text"
            } else if long {
                "host:track-devices-l"
            } else {
                "host:track-devices"
            };
            let mut s = client.connect(true).await?;
            adb_proto::write_protocol_string(&mut s, svc).await?;
            adb_proto::read_status(&mut s).await?;
            let mut stdout = tokio::io::stdout();
            loop {
                let payload = match adb_proto::read_protocol_bytes(&mut s).await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if proto_binary {
                    stdout
                        .write_all(format!("{:04x}", payload.len()).as_bytes())
                        .await?;
                }
                stdout.write_all(&payload).await?;
                stdout.flush().await?;
            }
            Ok(0)
        }
        Commands::TrackJdwp => {
            let mut s = client.track_jdwp(&target).await?;
            while let Ok(list) = adb_proto::read_protocol_string(&mut s).await {
                print!("{list}");
                use std::io::Write;
                let _ = std::io::stdout().flush();
            }
            Ok(0)
        }
        Commands::Jdwp => Ok(connect_command(&client, &target, "jdwp").await),
        Commands::Features => {
            // Only the features common to both the adb host and the device (CanUseFeature).
            for f in features_or_die(&client, &target).await {
                println!("{f}");
            }
            Ok(0)
        }
        Commands::HostFeatures => {
            let out = client.host_query("host:host-features").await?;
            println!("{out}");
            Ok(0)
        }
        Commands::KillServer => match client.kill_server().await {
            Ok(()) => Ok(0),
            Err(e) => {
                eprintln!("error: {}", error_text(&e));
                Ok(1)
            }
        },
        Commands::Devices { long } => {
            let cmd = if long { "host:devices-l" } else { "host:devices" };
            let out = client.host_query(cmd).await?;
            println!("List of devices attached");
            // AOSP prints the list followed by a newline (i.e. a trailing blank line).
            println!("{out}");
            Ok(0)
        }
        Commands::Connect { addr } => {
            Ok(query_command(&client, &format!("host:connect:{addr}")).await)
        }
        Commands::Disconnect { addr } => {
            let req = format!("host:disconnect:{}", addr.unwrap_or_default());
            Ok(query_command(&client, &req).await)
        }
        Commands::Forward { args } => forward_or_reverse(&client, &target, false, &args).await,
        Commands::Reverse { args } => forward_or_reverse(&client, &target, true, &args).await,
        Commands::Shell { args } => adb_shell(&client, &target, &args, false).await,
        Commands::ExecIn { args } | Commands::ExecOut { args } if args.is_empty() => {
            let name = std::env::args()
                .find(|a| a == "exec-in" || a == "exec-out")
                .unwrap_or_else(|| "exec-out".into());
            usage_error(&format!("usage: adb {name} command"))
        }
        ref c @ (Commands::ExecIn { ref args } | Commands::ExecOut { ref args }) => {
            // AOSP: the first word is passed as-is, every further argument is escaped.
            let mut cmd = args[0].clone();
            for a in &args[1..] {
                cmd.push(' ');
                cmd.push_str(&escape_shell_arg(a));
            }
            let res = if matches!(c, Commands::ExecIn { .. }) {
                adb_host::shell::run_exec_in(&client, &target, &cmd).await
            } else {
                adb_host::shell::run_exec_out(&client, &target, &cmd).await
            };
            match res {
                Ok(()) => Ok(0),
                Err(adb_host::HostError::Io(io)) if io.kind() == std::io::ErrorKind::BrokenPipe => {
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("error: {}", error_text(&e));
                    Ok(255)
                }
            }
        }
        Commands::Emu { args } => {
            let serial = match &target {
                TransportTarget::Serial(s) => Some(s.as_str()),
                _ => None,
            };
            Ok(send_emulator_command(&client, serial, &args).await)
        }
        Commands::Pair { addr, code } => {
            let code = match code {
                Some(c) => c,
                None => {
                    use std::io::Write;
                    print!("Enter pairing code: ");
                    let _ = std::io::stdout().flush();
                    let mut line = String::new();
                    let n = std::io::stdin().read_line(&mut line).unwrap_or(0);
                    let line = line.trim_end_matches(['\n', '\r']).to_string();
                    if n == 0 || line.is_empty() {
                        usage_error("No pairing code provided");
                    }
                    line
                }
            };
            // AOSP `adb_query_command`: a FAIL (sent after OKAY for pairing) exits 1.
            Ok(query_command(&client, &format!("host:pair:{code}:{addr}")).await)
        }
        Commands::Mdns { action, format } => match (action.as_str(), format.as_deref()) {
            // AOSP `adb_query_command`: prints the answer followed by a newline.
            ("check", None) => {
                let out = client.host_query("host:mdns:check").await?;
                println!("{out}");
                Ok(0)
            }
            ("services", None) => {
                println!("List of discovered mdns services");
                let out = client.host_query("host:mdns:services").await?;
                print!("{out}");
                Ok(0)
            }
            ("check" | "services", Some(_)) => {
                usage_error(&format!("mdns {action} doesn't take any arguments"))
            }
            // Android 17 `ProtoBinaryToText<AdbKnownHosts | MdnsServices>`.
            ("list-known-hosts" | "track-services", Some(fmt)) => {
                let (service, header) = if action == "list-known-hosts" {
                    ("host:list-mdns-known-hosts", "\nKnown mDNS hosts:\n")
                } else {
                    ("host:track-mdns-services", "\nServices:\n")
                };
                let binary = match fmt {
                    "--proto-binary" => true,
                    "--proto-text" => false,
                    _ => usage_error(&format!("unknown mdns command [{action}] flag '{fmt}'")),
                };
                let mut s = client.open_host_service(service).await?;
                stream_proto_frames(&mut s, binary, |payload| {
                    use prost::Message;
                    let text = if action == "list-known-hosts" {
                        adb_proto::proto::AdbKnownHosts::decode(payload)
                            .unwrap_or_default()
                            .to_text_format()
                    } else {
                        adb_proto::proto::MdnsServices::decode(payload)
                            .unwrap_or_default()
                            .to_text_format()
                    };
                    format!("{header}{text}")
                })
                .await;
                Ok(0)
            }
            ("list-known-hosts" | "track-services", None) => {
                usage_error(&format!("mdns {action} takes two arguments"))
            }
            (other, _) => usage_error(&format!("unknown mdns command [{other}]")),
        },
        Commands::Install { args } => {
            if args.is_empty() {
                usage_error("install requires an argument");
            }
            let mut argv = vec!["install".to_string()];
            argv.extend(args);
            Ok(to_code(adb_host::install::install_app(&client, &target, &argv).await))
        }
        Commands::InstallMultiple { args } => {
            if args.is_empty() {
                usage_error("install-multiple requires an argument");
            }
            let mut argv = vec!["install-multiple".to_string()];
            argv.extend(args);
            Ok(to_code(adb_host::install::install_multiple_app(&client, &target, &argv).await))
        }
        Commands::InstallMultiPackage { args } => {
            if args.is_empty() {
                usage_error("install-multi-package requires an argument");
            }
            let mut argv = vec!["install-multi-package".to_string()];
            argv.extend(args);
            Ok(to_code(
                adb_host::install::install_multi_package_app(&client, &target, &argv).await,
            ))
        }
        Commands::Uninstall { args } => {
            if args.is_empty() {
                usage_error("uninstall requires an argument");
            }
            let mut argv = vec!["uninstall".to_string()];
            argv.extend(args);
            adb_host::install::uninstall_app(&client, &target, &argv).await
        }
        Commands::IncServer { args } => {
            let mut argv = vec!["inc-server".to_string()];
            argv.extend(args);
            Ok(to_code(adb_host::install::inc_server_main(&argv).await))
        }
        Commands::Backup { args } => Ok(backup(&client, &target, &args).await),
        Commands::Restore { args } => Ok(restore(&client, &target, &args).await),
        ref c @ (Commands::Logcat { ref args } | Commands::Longcat { ref args }) => {
            // AOSP `logcat`: every argument is shell-escaped (`escape_arg`) and the command runs
            // via `send_shell_command` (shell protocol when available, `- waiting for device -`).
            let mut escaped: Vec<String> = Vec::new();
            if matches!(c, Commands::Longcat { .. }) {
                escaped.push("-v".into());
                escaped.push("long".into());
            }
            escaped.extend(args.iter().map(|a| escape_shell_arg(a)));
            let cmd = HostClient::logcat_shell_command(&escaped.join(" "));
            adb_host::shell::send_shell_command(&client, &target, &cmd, false).await
        }
        Commands::Reboot { target: reboot_target } => {
            let svc = match reboot_target {
                Some(t) => format!("reboot:{t}"),
                None => "reboot:".to_string(),
            };
            Ok(connect_command(&client, &target, &svc).await)
        }
        Commands::RebootBootloader => Ok(connect_command(&client, &target, "reboot:bootloader").await),
        Commands::RebootFastboot => Ok(connect_command(&client, &target, "reboot:fastboot").await),
        Commands::Usb => Ok(connect_command(&client, &target, "usb:").await),
        Commands::Tcpip { args } => {
            if args.len() != 1 {
                usage_error("tcpip requires an argument");
            }
            let port = match args[0].parse::<u32>() {
                Ok(p) if (1..=65535).contains(&p) => p,
                _ => usage_error(&format!("tcpip: invalid port: {}", args[0])),
            };
            Ok(connect_command(&client, &target, &format!("tcpip:{port}")).await)
        }
        Commands::Abb { args } => {
            if !client.can_use_feature(&target, adb_proto::FEATURE_ABB).await? {
                usage_error("abb is not supported by the device");
            }
            client.abb(&target, &args).await
        }
        // AOSP `adb_root` returns success whatever adbd answered ("already running as root",
        // "cannot run as root in production builds", ...).
        Commands::Root => {
            let out = client.root(&target).await?;
            print!("{out}");
            Ok(0)
        }
        Commands::Unroot => {
            let out = client.unroot(&target).await?;
            print!("{out}");
            Ok(0)
        }
        Commands::Remount { args } => remount_or_verity(&client, &target, "remount", &args).await,
        Commands::DisableVerity { args } => {
            remount_or_verity(&client, &target, "disable-verity", &args).await
        }
        Commands::EnableVerity { args } => {
            remount_or_verity(&client, &target, "enable-verity", &args).await
        }
        Commands::Sideload { args } => {
            if args.len() != 1 {
                usage_error("sideload requires an argument");
            }
            let code = client
                .sideload_install(&target, std::path::Path::new(&args[0]), false)
                .await?;
            Ok(if code != 0 { 1 } else { 0 })
        }
        Commands::Rescue { args } => {
            if args.is_empty() {
                usage_error("rescue requires at least one argument");
            }
            match args[0].as_str() {
                "getprop" => match args.len() {
                    1 => Ok(connect_command(&client, &target, "rescue-getprop:").await),
                    2 => Ok(connect_command(&client, &target, &format!("rescue-getprop:{}", args[1])).await),
                    _ => usage_error("invalid rescue getprop arguments"),
                },
                "install" => {
                    if args.len() != 2 {
                        usage_error("rescue install requires two arguments");
                    }
                    let code = client
                        .sideload_install(&target, std::path::Path::new(&args[1]), true)
                        .await?;
                    Ok(if code != 0 { 1 } else { 0 })
                }
                "wipe" => {
                    if args.len() != 2 || args[1] != "userdata" {
                        usage_error("invalid rescue wipe arguments");
                    }
                    Ok(wipe_devices(&client, &target).await)
                }
                _ => usage_error("invalid rescue argument"),
            }
        }
        Commands::Reconnect { mode } => match mode.as_deref() {
            Some("device") => {
                // AOSP: fire and forget.
                let _ = client.open_device_service(&target, "reconnect").await;
                Ok(0)
            }
            Some("offline") => {
                let out = client.host_query("host:reconnect-offline").await?;
                println!("{out}");
                Ok(0)
            }
            Some(_) => usage_error("usage: adb reconnect [device|offline]"),
            None => {
                let prefix = host_prefix(&target);
                let out = client.host_query(&format!("{prefix}reconnect")).await?;
                println!("{out}");
                Ok(0)
            }
        },
        Commands::Attach | Commands::Detach => {
            let what = if matches!(command, Commands::Attach) { "attach" } else { "detach" };
            let prefix = host_prefix(&target);
            match client.host_query(&format!("{prefix}{what}")).await {
                Ok(out) => {
                    println!("{out}");
                    Ok(0)
                }
                Err(e) => usage_error(&format!("failed to {what}: {}", error_text(&e))),
            }
        }
        Commands::GetState | Commands::GetSerialno | Commands::GetDevpath => {
            let what = match command {
                Commands::GetState => "get-state",
                Commands::GetSerialno => "get-serialno",
                _ => "get-devpath",
            };
            let prefix = host_prefix(&target);
            let out = client.host_query(&format!("{prefix}{what}")).await?;
            println!("{out}");
            Ok(0)
        }
        Commands::TransportId => {
            // AOSP: `adb_connect(&transport_id, "host:features", ..., force_switch=true)`.
            match client.transport_id(&target).await {
                Ok(id) => {
                    println!("{id}");
                    Ok(0)
                }
                Err(e) => usage_error(&error_text(&e)),
            }
        }
        Commands::TrackApp { args } => {
            if !features_or_die(&client, &target)
                .await
                .iter()
                .any(|f| f == adb_proto::FEATURE_TRACK_APP)
            {
                usage_error("track-app is not supported by the device");
            }
            let binary = match args.len() {
                0 => false,
                1 if args[0] == "--proto-binary" => true,
                1 if args[0] == "--proto-text" => false,
                1 => usage_error("unknown command track-app"),
                _ => usage_error("usage: adb track-app [--proto-binary][--proto-text]"),
            };
            if binary {
                return Ok(connect_command(&client, &target, "track-app").await);
            }
            let mut s = match client.track_app(&target).await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: {}", error_text(&e));
                    return Ok(1);
                }
            };
            // Android 17 `ProtoBinaryToText<AppProcesses>("\nProcesses:\n")`.
            stream_proto_frames(&mut s, false, |payload| {
                use prost::Message;
                let procs = adb_proto::proto::AppProcesses::decode(payload).unwrap_or_default();
                format!("\nProcesses:\n{}", procs.to_text_format())
            })
            .await;
            Ok(0)
        }
        Commands::Raw { args } => {
            if args.len() != 1 {
                usage_error("usage: adb raw SERVICE");
            }
            Ok(raw_bidirectional(&client, &target, &args[0]).await)
        }
        Commands::Bugreport { args } => {
            if args.len() > 1 {
                usage_error("usage: adb bugreport [[PATH] | [--stream]]");
            }
            if args.first().map(String::as_str) == Some("--stream") {
                return client.bugreport_stream(&target).await;
            }
            let path = args.first().map(PathBuf::from);
            let out = client.bugreport(&target, path.as_deref()).await?;
            println!("{out}");
            Ok(0)
        }
        Commands::Keygen { file } => {
            let kp = AdbKeyPair::generate()?;
            kp.save_to_file(&file)?;
            println!("Generated ADB keypair: {} and {}.pub", file.display(), file.display());
            Ok(0)
        }
        Commands::Pubkey { file } => {
            let kp = AdbKeyPair::from_file(&file)?;
            let pub_bytes = kp.encode_android_pubkey(&adb_proto::auth::default_user_host())?;
            let text = String::from_utf8_lossy(pub_bytes.strip_suffix(b"\0").unwrap_or(&pub_bytes));
            println!("{text}");
            Ok(0)
        }
        Commands::ServerStatus => {
            use prost::Message;
            use tokio::io::AsyncReadExt;
            let mut s = client.connect(true).await?;
            adb_proto::write_protocol_string(&mut s, "host:server-status").await?;
            adb_proto::read_status(&mut s).await?;
            let mut len_hex = [0u8; 4];
            s.read_exact(&mut len_hex).await?;
            let len = usize::from_str_radix(std::str::from_utf8(&len_hex).unwrap_or("0"), 16)
                .unwrap_or(0);
            let mut payload = vec![0u8; len];
            s.read_exact(&mut payload).await?;
            let st = adb_proto::proto::AdbServerStatus::decode(payload.as_slice())
                .map_err(|e| adb_host::HostError::Other(e.to_string()))?;
            // AOSP `AdbServerStateStreamsCallback`: the status as protobuf text format.
            print!("{}", st.to_text_format());
            Ok(0)
        }
        Commands::Bench(bench_cli) => execute_bench(bench_cli, client, target).await.map(|()| 0),
        Commands::Push { args } => {
            let a = parse_push_pull_args(&args, None, true, true).unwrap_or_else(|m| usage_error(&m));
            let Some(dst) = a.dst.clone().filter(|_| !a.srcs.is_empty()) else {
                usage_error("push requires <source> and <destination> arguments");
            };
            let sources: Vec<PathBuf> = a.srcs.iter().map(PathBuf::from).collect();
            let opts = adb_host::sync::SyncTransferOptions {
                compression: a.compression,
                no_compression: false,
                only_if_newer: a.sync,
                dry_run: a.dry_run,
                preserve_meta: false,
                list_only: false,
            };
            let mut sync = SyncClient::connect(&client, &target).await?;
            sync.enable_reporting(a.quiet);
            let st = sync.push_paths(&sources, &dst, &opts).await?;
            sync.finish().await?;
            Ok(if st.failed { 1 } else { 0 })
        }
        Commands::Pull { args } => {
            let a = parse_push_pull_args(&args, Some(SyncCompression::None), false, false)
                .unwrap_or_else(|m| usage_error(&m));
            if a.srcs.is_empty() {
                usage_error("pull requires an argument");
            }
            let local_dst = PathBuf::from(a.dst.clone().unwrap_or_else(|| ".".into()));
            let opts = adb_host::sync::SyncTransferOptions {
                compression: a.compression,
                no_compression: false,
                only_if_newer: false,
                dry_run: false,
                preserve_meta: a.copy_attrs,
                list_only: false,
            };
            let mut sync = SyncClient::connect(&client, &target).await?;
            sync.enable_reporting(a.quiet);
            let st = sync.pull_paths(&a.srcs, &local_dst, &opts).await?;
            sync.finish().await?;
            Ok(if st.failed { 1 } else { 0 })
        }
        Commands::Sync { args } => {
            let usage = "usage: adb sync [-l] [-n] [-z ALGORITHM] [-Z] [-q] [PARTITION]";
            let mut compression = compression_from_env(None);
            let (opts, operands) = getopt("adb sync", &args, "lnz:Zq", true).unwrap_or_else(|m| {
                eprintln!("{m}");
                usage_error(usage)
            });
            let (mut list_only, mut dry_run, mut quiet) = (false, false, false);
            for (c, v) in opts {
                match c {
                    'l' => list_only = true,
                    'n' => dry_run = true,
                    'z' => {
                        let v = v.unwrap_or_default();
                        compression = SyncCompression::parse_request(&v, false)
                            .unwrap_or_else(|| usage_error(&format!("unexpected compression type {v}")));
                    }
                    'Z' => compression = Some(SyncCompression::None),
                    'q' => quiet = true,
                    _ => usage_error(usage),
                }
            }
            let src = match operands.len() {
                0 => "all".to_string(),
                1 => operands[0].clone(),
                _ => usage_error(usage),
            };
            let product_out = std::env::var("ANDROID_PRODUCT_OUT").ok();
            let mut found = false;
            for partition in ["data", "odm", "oem", "product", "system", "system_ext", "vendor"] {
                if src == "all" || src == partition || src == format!("/{partition}") {
                    let Some(po) = product_out.as_deref() else {
                        usage_error("product directory not specified; set $ANDROID_PRODUCT_OUT");
                    };
                    let src_dir = PathBuf::from(format!("{po}/{partition}"));
                    if !src_dir.is_dir() {
                        continue;
                    }
                    found = true;
                    let opts = adb_host::sync::SyncTransferOptions {
                        compression,
                        no_compression: false,
                        only_if_newer: true,
                        dry_run,
                        preserve_meta: false,
                        list_only,
                    };
                    // AOSP `do_sync_sync`: one sync connection (and summary) per partition.
                    let mut sync = SyncClient::connect(&client, &target).await?;
                    sync.enable_reporting(quiet);
                    let st =
                        sync.push_dir_contents(&src_dir, &format!("/{partition}"), &opts).await?;
                    sync.finish().await?;
                    if st.failed {
                        return Ok(1);
                    }
                }
            }
            if !found {
                usage_error(&format!("don't know how to sync {src} partition"));
            }
            Ok(0)
        }
        Commands::Stat {
            remote,
            dereference,
            v1,
        } => {
            let mut sync = SyncClient::connect(&client, &target).await?;
            if v1 || !sync.supports_stat_v2 {
                let st = sync.stat_v1(&remote).await?;
                sync.finish().await?;
                println!("Protocol: v1 (STAT)");
                println!("File: {remote}");
                println!("Mode: {:06o} ({})", st.mode, format_mode(st.mode));
                println!("Size: {} bytes", st.size);
                println!("Mtime: {}", st.mtime);
            } else {
                let st = sync.stat_v2(&remote, dereference).await?;
                sync.finish().await?;
                if st.error != 0 {
                    return Err(adb_host::HostError::Other(format!(
                        "stat failed with error code: {}",
                        st.error
                    )));
                }
                let id_str = std::str::from_utf8(&st.id).unwrap_or("????");
                println!("Protocol: v2 ({id_str})");
                println!("File: {remote}");
                println!("Mode: {:06o} ({})", st.mode, format_mode(st.mode));
                println!("Size: {} bytes", st.size);
                println!("Dev: {}  Inode: {}  Links: {}", st.dev, st.ino, st.nlink);
                println!("Uid: {}  Gid: {}", st.uid, st.gid);
                println!(
                    "Access: {}  Modify: {}  Change: {}",
                    st.atime, st.mtime, st.ctime
                );
            }
            Ok(0)
        }
        Commands::Ls { remote, long, v1 } => {
            let Some(remote) = remote else {
                usage_error("ls requires an argument");
            };
            let mut sync = SyncClient::connect(&client, &target).await?;
            // (mode, size, mtime, name, uid, gid)
            let entries: Vec<(u32, u64, u64, Vec<u8>, u32, u32)> = if v1 || !sync.supports_ls_v2 {
                sync.list_v1(&remote)
                    .await?
                    .into_iter()
                    .map(|e| (e.mode, e.size as u64, e.mtime as u64, e.raw_name, 0, 0))
                    .collect()
            } else {
                sync.list_v2(&remote)
                    .await?
                    .into_iter()
                    .map(|e| (e.mode, e.size, e.mtime as u64, e.raw_name, e.uid, e.gid))
                    .collect()
            };
            sync.finish().await?;
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            for (mode, size, mtime, name, uid, gid) in entries {
                // Names are printed as the raw bytes the device sent (like AOSP's `%s`).
                let prefix = if long {
                    format!("{} {uid:>8} {gid:>8} {size:>10} {mtime:>10} ", format_mode(mode))
                } else {
                    // AOSP `do_sync_ls`: `%08x %08x %08x %s` (mode, size, mtime) for LIST and LIS2.
                    ls_line(mode, size, mtime, "")
                };
                let _ = out.write_all(prefix.as_bytes());
                let _ = out.write_all(&name);
                let _ = out.write_all(b"\n");
            }
            Ok(0)
        }
    }
}

/// AOSP `do_sync_ls` line.
fn ls_line(mode: u32, size: u64, mtime: u64, name: &str) -> String {
    format!("{mode:08x} {size:08x} {mtime:08x} {name}")
}

/// AOSP `adb_wipe_devices` (`rescue wipe userdata`): silent on success.
async fn wipe_devices(client: &HostClient, target: &TransportTarget) -> i32 {
    use tokio::io::AsyncReadExt;
    let mut s = match client.open_device_service(target, "rescue-wipe:userdata:8").await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("adb: wipe device connection failed: {}", error_text(&e));
            return 1;
        }
    };
    let mut msg = [0u8; 8];
    if let Err(e) = s.read_exact(&mut msg).await {
        eprintln!("adb: failed to read wipe result: {}", adb_host::client::io_reason(&e));
        return 1;
    }
    if &msg == b"DONEDONE" {
        return 0;
    }
    if &msg != b"FAILFAIL" {
        eprintln!(
            "adb: got unexpected message from rescue wipe {}",
            String::from_utf8_lossy(&msg)
        );
    }
    1
}

/// Where the server's smart socket listens.
enum ServerBind {
    /// `-H`/`-P`/`tcp:` (bind host, port).
    Tcp(String, u16),
    /// Any other AOSP listen spec (`localabstract:`, `vsock:<port>`, `acceptfd:<fd>`, ...) and
    /// whether `-a` was given.
    Spec(String, bool),
}

async fn run_server(
    bind: ServerBind,
    no_delayed_ack: bool,
    no_usb: bool,
    no_emulator_scan: bool,
    reply_fd: Option<i32>,
    one_device: Option<String>,
) -> adb_host::Result<()> {
    #[cfg(unix)]
    if reply_fd.is_some() {
        setup_daemon_logging();
    }
    enum Either {
        Tcp(tokio::net::TcpListener, Option<tokio::net::TcpListener>),
        Spec(SmartListener),
    }
    // Bind the smart socket(s) FIRST (clients waiting for `start-server` can connect at once; the
    // kernel queues them) — generating a fresh RSA-2048 adbkey can take a while.
    let (early_listener, listen_all) = match &bind {
        ServerBind::Tcp(bind_host, port) => {
            let (v4, v6) = AdbServer::bind_tcp_listeners(bind_host, *port).await?;
            let all = matches!(bind_host.as_str(), "0.0.0.0" | "::" | "[::]");
            (Either::Tcp(v4, v6), all)
        }
        ServerBind::Spec(spec, all) => (Either::Spec(SmartListener::bind(spec, *all).await?), *all),
    };
    let keypair = match tokio::task::spawn_blocking(AdbKeyPair::load_or_create_default)
        .await
        .map_err(|e| adb_host::HostError::Other(e.to_string()))?
    {
        Ok(k) => Some(Arc::new(k)),
        Err(e) => {
            warn!("could not load/create adbkey ({e}); auth will retry on demand");
            None
        }
    };
    // AOSP host advertises `delayed_ack` only in burst mode (`ADB_BURST_MODE=1`).
    let burst_mode = std::env::var("ADB_BURST_MODE")
        .map(|v| matches!(v.as_str(), "1" | "y" | "yes" | "on" | "true"))
        .unwrap_or(false);
    let cfg = HandshakeConfig {
        enable_delayed_ack: burst_mode && !no_delayed_ack,
        keypair,
        ..Default::default()
    };

    // AOSP `--one-device` isolates the server to that single USB device (no mDNS/emulator scan).
    let manager = Arc::new(if one_device.is_none() {
        DeviceManager::with_mdns(cfg)
    } else {
        DeviceManager::new(cfg)
    });
    let usb_disabled = no_usb || std::env::var("ADB_USB").ok().as_deref() == Some("0");
    manager.set_usb_enabled(!usb_disabled);
    // AOSP `gListenAll` (`adb -a`): forward listeners bind every interface too.
    manager
        .forwards()
        .set_listen_all(listen_all);

    let _reconnect_task = manager.spawn_tcp_reconnector();
    let _mdns_task = if one_device.is_none() {
        manager.spawn_mdns_auto_connect()
    } else {
        None
    };
    let (usb_ready_tx, usb_ready_rx) = tokio::sync::oneshot::channel();
    let _usb_task = if !usb_disabled {
        Some(adb_host::usb_monitor::spawn_usb_monitor_notify(
            manager.clone(),
            one_device.clone(),
            Some(usb_ready_tx),
        ))
    } else {
        // AOSP: no USB means the device scan is complete immediately.
        let _ = usb_ready_tx.send(());
        None
    };
    // AOSP `ADB_EMU=0` disables the local emulator scan.
    let emu_disabled = std::env::var("ADB_EMU").as_deref() == Ok("0");
    let _emu_task = if !no_emulator_scan && !emu_disabled && one_device.is_none() {
        Some(adb_host::emulator::spawn_emulator_scanner(manager.clone()))
    } else {
        None
    };

    let (server, listener) = match early_listener {
        Either::Tcp(v4, v6) => AdbServer::from_listeners(v4, v6, manager)?,
        Either::Spec(l) => AdbServer::from_smart_listener(l, manager)?,
    };
    // AOSP `adb_wait_for_device_initialization`: neither ack `--reply-fd` nor accept clients
    // until the initial USB scan finished and its transports are online (at most 3 s).
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), usb_ready_rx).await;
    #[cfg(unix)]
    if let Some(fd) = reply_fd {
        unsafe {
            libc::write(fd, b"OK\n".as_ptr().cast(), 3);
            libc::close(fd);
        }
    }
    #[cfg(not(unix))]
    let _ = reply_fd;
    server.serve(listener).await
}

/// AOSP `setup_daemon_logging()` (fork-server mode): append stdout/stderr to
/// `$ANDROID_ADB_LOG_PATH` or `$TMPDIR/adb.<uid>.log`.
#[cfg(unix)]
fn setup_daemon_logging() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let path = adb_host::server::server_log_path();
    // Hardening beyond AOSP: never follow a symlink planted at the (predictable, /tmp-based)
    // log path, and refuse a file that belongs to someone else.
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    else {
        eprintln!("cannot open {path}");
        return;
    };
    {
        use std::os::unix::fs::MetadataExt;
        let ours = file
            .metadata()
            .is_ok_and(|m| m.is_file() && m.uid() == unsafe { libc::geteuid() });
        if !ours {
            eprintln!("cannot open {path}: not a regular file owned by the current user");
            return;
        }
    }
    unsafe {
        libc::dup2(file.as_raw_fd(), libc::STDOUT_FILENO);
        libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO);
    }
    eprintln!("--- adb starting (pid {}) ---", std::process::id());
}

fn format_mode(mode: u32) -> String {
    let file_type = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let perm = |shift: usize| -> [char; 3] {
        let val = (mode >> shift) & 7;
        [
            if (val & 4) != 0 { 'r' } else { '-' },
            if (val & 2) != 0 { 'w' } else { '-' },
            if (val & 1) != 0 { 'x' } else { '-' },
        ]
    };
    let u = perm(6);
    let g = perm(3);
    let o = perm(0);
    format!(
        "{file_type}{}{}{}{}{}{}{}{}{}",
        u[0], u[1], u[2], g[0], g[1], g[2], o[0], o[1], o[2]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn verify_radb_cli_has_no_flag_collisions() {
        Cli::command().debug_assert();
    }

    #[test]
    fn globals_are_parsed_like_aosp() {
        let (g, rest) = parse_globals(&v(&["-s123", "-P5093", "-H", "h", "shell", "-s", "x"])).unwrap();
        assert_eq!(g.serial.as_deref(), Some("123"));
        assert_eq!(g.port.as_deref(), Some("5093"));
        assert_eq!(g.host.as_deref(), Some("h"));
        assert_eq!(rest, v(&["shell", "-s", "x"]));
        let (g, rest) = parse_globals(&v(&["-t", "7", "-d", "devices"])).unwrap();
        assert_eq!(g.transport_id, Some(7));
        assert_eq!(g.transport, Some(TransportTarget::Usb));
        assert_eq!(rest, v(&["devices"]));
        assert_eq!(parse_globals(&v(&["-tx"])).unwrap_err(), "-t requires an argument");
        assert_eq!(parse_globals(&v(&["-t", "1x"])).unwrap_err(), "invalid transport id");
        assert_eq!(parse_globals(&v(&["-s"])).unwrap_err(), "-s requires an argument");
        // `server nodaemon` and `nodaemon server` are equivalent; fork-server takes --reply-fd.
        let (a, _) = parse_globals(&v(&["server", "nodaemon"])).unwrap();
        let (b, _) = parse_globals(&v(&["nodaemon", "server"])).unwrap();
        assert_eq!(a, b);
        assert!(a.is_server && a.no_daemon);
        let (f, _) = parse_globals(&v(&["fork-server", "server", "--reply-fd", "5"])).unwrap();
        assert!(f.is_daemon && f.is_server && f.reply_fd == Some(5));
        assert_eq!(
            parse_globals(&v(&["fork-server", "server", "--reply-fd", "1"])).unwrap_err(),
            "invalid reply fd \"1\""
        );
    }

    #[test]
    fn server_address_resolution_matches_aosp() {
        let none = |_: &str| None;
        let g = Globals::default();
        let a = resolve_server_addr(&g, &none).unwrap();
        assert_eq!((a.spec.as_str(), a.host.clone(), a.port), ("tcp:5037", None, 5037));
        let env = |k: &str| match k {
            "ANDROID_ADB_SERVER_ADDRESS" => Some("10.0.0.2".to_string()),
            "ANDROID_ADB_SERVER_PORT" => Some("6000".to_string()),
            _ => None,
        };
        let a = resolve_server_addr(&g, &env).unwrap();
        assert_eq!((a.spec.as_str(), a.host.as_deref(), a.port), ("tcp:10.0.0.2:6000", Some("10.0.0.2"), 6000));
        let bad = |k: &str| (k == "ANDROID_ADB_SERVER_PORT").then(|| "70000".to_string());
        assert_eq!(
            resolve_server_addr(&g, &bad).unwrap_err(),
            "$ANDROID_ADB_SERVER_PORT must be a positive number less than 65535: got \"70000\""
        );
        // -H/-P override ADB_SERVER_SOCKET; -L conflicts with them.
        let sock = |k: &str| (k == "ADB_SERVER_SOCKET").then(|| "tcp:7000".to_string());
        let gp = Globals { port: Some("5093".into()), ..Default::default() };
        assert_eq!(resolve_server_addr(&gp, &sock).unwrap().port, 5093);
        assert_eq!(resolve_server_addr(&g, &sock).unwrap().port, 7000);
        let gl = Globals { port: Some("1".into()), socket: Some("tcp:1".into()), ..Default::default() };
        assert_eq!(resolve_server_addr(&gl, &none).unwrap_err(), "-L is incompatible with -H or -P");
        let gl = Globals { socket: Some("tcp:[::1]:5099".into()), ..Default::default() };
        let a = resolve_server_addr(&gl, &none).unwrap();
        assert_eq!((a.host.as_deref(), a.port), (Some("::1"), 5099));
        for spec in ["localabstract:adb", "localfilesystem:/tmp/a", "vsock:3:5037", "acceptfd:3"] {
            let gl = Globals { socket: Some(spec.into()), ..Default::default() };
            let a = resolve_server_addr(&gl, &none).unwrap();
            assert_eq!((a.spec.as_str(), a.tcp), (spec, false));
        }
        let gl = Globals { socket: Some("foo:bar".into()), ..Default::default() };
        assert!(resolve_server_addr(&gl, &none).unwrap_err().ends_with("unknown socket specification: foo:bar"));
    }

    #[test]
    fn adb_trace_tags_map_to_module_filters() {
        assert_eq!(adb_trace_directives("", "warn"), (None, vec![]));
        let (d, u) = adb_trace_directives("usb,sync bogus", "warn");
        assert_eq!(
            d.as_deref(),
            Some("warn,adb_host::usb_monitor=trace,adb_transport::usb=trace,nusb=trace,adb_host::sync=trace,adb_proto::sync=trace")
        );
        assert_eq!(u, vec!["bogus".to_string()]);
        assert_eq!(adb_trace_directives("bogus", "info"), (None, vec!["bogus".to_string()]));
        for all in ["1", "all", "adb,all"] {
            assert!(adb_trace_directives(all, "warn").0.unwrap().contains("adb_host=trace"));
        }
        for (tag, _) in ADB_TRACE_TAGS {
            let d = adb_trace_directives(tag, "info").0.unwrap();
            assert!(EnvFilter::try_new(&d).is_ok(), "{d}");
        }
        assert_eq!(ADB_TRACE_TAGS.len(), 16);
    }

    #[test]
    fn wait_for_requests_follow_aosp() {
        let any = TransportTarget::Any;
        assert_eq!(wait_for_request("wait-for-device", &any).unwrap(), "host:wait-for-any-device");
        // Like AOSP, a transport token in third position is never followed by an implied state.
        assert_eq!(wait_for_request("wait-for-any", &any).unwrap(), "host:wait-for-any");
        assert_eq!(wait_for_request("wait-for-device-any", &any).unwrap(), "host:wait-for-any-device-any");
        assert_eq!(
            wait_for_request("wait-for-usb-device-recovery", &any).unwrap(),
            "host:wait-for-usb-device-recovery"
        );
        assert_eq!(
            wait_for_request("wait-for-recovery-sideload", &TransportTarget::Usb).unwrap(),
            "host-usb:wait-for-usb-recovery-sideload"
        );
        assert_eq!(
            wait_for_request("wait-for-device", &TransportTarget::Local).unwrap(),
            "host-local:wait-for-local-device"
        );
        assert_eq!(
            wait_for_request("wait-for-device", &TransportTarget::Serial("x".into())).unwrap(),
            "host-serial:x:wait-for-any-device"
        );
        assert!(wait_for_request("wait-for", &any).is_err());
    }

    #[test]
    fn push_pull_args_match_aosp() {
        let a = parse_push_pull_args(&v(&["-q", "-p", "-a", "--sync", "a", "b", "/sdcard/"]), None, true, true)
            .unwrap();
        assert!(a.quiet && a.copy_attrs && a.sync);
        assert_eq!(a.srcs, v(&["a", "b"]));
        assert_eq!(a.dst.as_deref(), Some("/sdcard/"));
        assert_eq!(a.compression, None);
        let a = parse_push_pull_args(&v(&["-z", "lz4", "x", "y"]), None, true, true).unwrap();
        assert_eq!(a.compression, Some(SyncCompression::Lz4));
        assert_eq!(
            parse_push_pull_args(&v(&["-z", "1", "x", "y"]), None, true, true).unwrap_err(),
            "unexpected compression type 1"
        );
        assert_eq!(
            parse_push_pull_args(&v(&["-n", "x"]), Some(SyncCompression::None), false, false).unwrap_err(),
            "unrecognized option '-n'"
        );
        let a = parse_push_pull_args(&v(&["--", "-weird"]), None, false, false).unwrap();
        assert_eq!(a.srcs, v(&["-weird"]));
        assert_eq!(a.dst, None);
    }

    #[test]
    fn getopt_handles_clusters_and_operands() {
        let (o, rest) = getopt("adb shell", &v(&["-tt", "-enone", "ls", "-l"]), "e:ntTx", false).unwrap();
        assert_eq!(o, vec![('t', None), ('t', None), ('e', Some("none".into()))]);
        assert_eq!(rest, v(&["ls", "-l"]));
        let (o, rest) = getopt("adb sync", &v(&["system", "-l", "-z", "lz4"]), "lnz:Zq", true).unwrap();
        assert_eq!(o, vec![('l', None), ('z', Some("lz4".into()))]);
        assert_eq!(rest, v(&["system"]));
        assert_eq!(
            getopt("adb shell", &v(&["-y"]), "e:ntTx", false).unwrap_err(),
            "adb shell: invalid option -- 'y'"
        );
        assert_eq!(
            getopt("adb shell", &v(&["-:"]), "e:ntTx", false).unwrap_err(),
            "adb shell: invalid option -- ':'"
        );
        assert_eq!(
            getopt("adb sync", &v(&["-:"]), "lnz:Zq", true).unwrap_err(),
            "adb sync: invalid option -- ':'"
        );
    }

    #[test]
    fn ls_and_emulator_output_formats() {
        assert_eq!(ls_line(0o40755, 4096, 0x6b02fb25, "."), "000041ed 00001000 6b02fb25 .");
        assert_eq!(ls_line(0o100644, 0x1_0000_0000, 1, "big"), "000081a4 100000000 00000001 big");
        let out = b"Android Console: Authentication required\r\nOK\r\nAndroid Console: type 'help'\r\nOK\r\nKO: unknown command\r\n";
        assert_eq!(emulator_console_output(out), b"KO: unknown command\r\n".to_vec());
    }
}

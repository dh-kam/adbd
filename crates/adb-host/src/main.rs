use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use adb_host::bench::{execute_bench, BenchCli};
use adb_host::client::host_prefix;
use adb_host::{
    AdbServer, DeviceManager, HandshakeConfig, HostClient, SyncClient,
};
use adb_proto::compress::SyncCompression;
use adb_proto::{AdbKeyPair, TransportTarget, ADB_SERVER_VERSION, DEFAULT_ADB_PORT};
use clap::{Parser, Subcommand};
use tracing::warn;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "radb",
    disable_version_flag = true,
    about = "High-performance Rust ADB-compatible host (USB nusb + delayed_ack + 5037 server)"
)]
struct Cli {
    /// Use device with given transport id
    #[arg(short = 't', value_name = "ID")]
    transport_id: Option<u64>,

    /// Target specific device by serial number
    #[arg(short = 's', long = "serial")]
    serial: Option<String>,

    /// Target the only connected USB device
    #[arg(short = 'd')]
    usb: bool,

    /// Target the only running TCP/local device or emulator
    #[arg(short = 'e')]
    local: bool,

    /// Listen on all network interfaces (`0.0.0.0`), not just localhost
    #[arg(short = 'a')]
    all_interfaces: bool,

    /// Host of adb server (default: 127.0.0.1)
    #[arg(short = 'H')]
    host: Option<String>,

    /// Port of adb server (default: 5037 or $ANDROID_ADB_SERVER_PORT)
    #[arg(short = 'P')]
    port: Option<u16>,

    /// Name of adb server socket (e.g. `tcp:localhost:5037` or `$ADB_SERVER_SOCKET`)
    #[arg(short = 'L')]
    server_socket: Option<String>,

    /// Only allow the server to connect to a single USB device (`<SERIAL|USB>`)
    #[arg(long = "one-device", value_name = "SERIAL|USB")]
    one_device: Option<String>,

    /// Exit if stdout is closed (AOSP `--exit-on-write-error`)
    #[arg(long = "exit-on-write-error")]
    exit_on_write_error: bool,

    #[command(subcommand)]
    command: Commands,
}

/// AOSP `error_exit`: `adb: <message>` on stderr, exit status 1.
fn usage_error(msg: &str) -> ! {
    eprintln!("adb: {msg}");
    std::process::exit(1)
}

/// Copy `<hex4 length><payload>` frames from a host service to stdout: raw bytes for
/// `--proto-binary` (AOSP `adb_connect_command`), `render(payload)` per frame otherwise
/// (AOSP `ProtoBinaryToText`).
async fn stream_proto_frames(
    s: &mut tokio::net::TcpStream,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum InstallArgMode {
    Single,
    Multiple,
    MultiPackage,
}

/// Package Manager pass-through flags accepted by upstream `adb install*` (Android Studio / AGP).
/// Handles flags in ANY position (including trailing flags like `adb install app.apk -r -t`),
/// value-taking PM flags, `--no-streaming`, `--incremental`, and `install-multi-package`
/// colon-separated split package arguments.
fn parse_install_args(
    args: &[String],
    mode: InstallArgMode,
) -> adb_host::Result<(adb_host::install::InstallOptions, Vec<PathBuf>)> {
    let is_pkg_file = |a: &str| {
        let l = a.to_ascii_lowercase();
        l.ends_with(".apk")
            || l.ends_with(".apex")
            || l.ends_with(".dm")
            || l.ends_with(".sdm")
            || l.ends_with(".fsv_sig")
    };
    let is_value_flag = |f: &str| {
        matches!(
            f,
            "-i" | "-p"
                | "--abi"
                | "--user"
                | "--originating-uri"
                | "--referrer"
                | "--pkg"
                | "--install-location"
                | "--install-reason"
                | "--update-ownership"
                | "--dexopt-compiler-filter"
                | "--staged-ready-timeout"
                | "--rollback-impact-level"
                | "--installer-package-name"
                | "--install-scenario"
        )
    };

    let mut opts = adb_host::install::InstallOptions::default();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut i = 0usize;
    let mut after_double_dash = false;

    while i < args.len() {
        let a = &args[i];
        if !after_double_dash && a == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && a.starts_with('-') {
            match a.as_str() {
                "--streaming" | "--fastdeploy" | "--no-fastdeploy" | "--force-agent"
                | "--date-check-agent" | "--version-check-agent" | "--wait" => {}
                "--no-streaming" => opts.no_streaming = true,
                "--incremental" => opts.incremental = true,
                "--no-incremental" => opts.incremental = false,
                other => {
                    opts.extra_args.push(other.to_string());
                    if is_value_flag(other) && i + 1 < args.len() {
                        i += 1;
                        opts.extra_args.push(args[i].clone());
                    }
                }
            }
            i += 1;
            continue;
        }
        // Positional file argument.
        let valid = match mode {
            InstallArgMode::MultiPackage => a
                .split(':')
                .filter(|s| !s.is_empty())
                .all(is_pkg_file),
            InstallArgMode::Single | InstallArgMode::Multiple => is_pkg_file(a),
        };
        if !valid {
            return Err(adb_host::HostError::Other(format!(
                "filename doesn't end .apk or .apex: {a}"
            )));
        }
        files.push(PathBuf::from(a));
        i += 1;
    }

    if files.is_empty() {
        return Err(adb_host::HostError::Other(
            "need APK file on command line".into(),
        ));
    }
    if mode == InstallArgMode::Single && files.len() > 1 {
        return Err(adb_host::HostError::Other(
            "install takes a single APK file (use install-multiple for split APKs)".into(),
        ));
    }
    Ok((opts, files))
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show version info
    Version,

    /// Ensure that there is a server running
    StartServer,

    /// Kill the server if it is running
    KillServer,

    /// Run the ADB host server
    Server {
        /// Run in foreground (required when invoked directly)
        #[arg(long)]
        nodaemon: bool,

        /// Disable delayed_ack (for benchmarking legacy stop-and-wait mode)
        #[arg(long)]
        no_delayed_ack: bool,

        /// Disable USB device monitoring
        #[arg(long)]
        no_usb: bool,

        /// Disable automatic local emulator port scanning (5555..5683)
        #[arg(long)]
        no_emulator_scan: bool,
    },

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
    Forward {
        /// List all forward socket connections
        #[arg(long)]
        list: bool,

        /// Fail if local socket is already forwarded
        #[arg(long = "no-rebind")]
        no_rebind: bool,

        /// Remove a specific forward socket connection
        #[arg(long)]
        remove: Option<String>,

        /// Remove all forward socket connections
        #[arg(long = "remove-all")]
        remove_all: bool,

        /// Local spec (e.g. tcp:8080)
        local: Option<String>,

        /// Remote spec (e.g. tcp:8080)
        remote: Option<String>,
    },

    /// Reverse socket connections (device -> host)
    Reverse {
        /// List all reverse socket connections from device
        #[arg(long)]
        list: bool,

        /// Fail if remote socket is already reversed
        #[arg(long = "no-rebind")]
        no_rebind: bool,

        /// Remove a specific reverse socket connection
        #[arg(long)]
        remove: Option<String>,

        /// Remove all reverse socket connections
        #[arg(long = "remove-all")]
        remove_all: bool,

        /// Remote spec on device (e.g. tcp:8080)
        remote: Option<String>,

        /// Local spec on host (e.g. tcp:8080)
        local: Option<String>,
    },

    /// Run remote shell command on device (interactive PTY or piped raw)
    Shell {
        /// Allocate a PTY (`-t` if stdin is a terminal; `-tt` always)
        #[arg(short = 't', action = clap::ArgAction::Count)]
        force_pty: u8,
        /// Disable PTY allocation
        #[arg(short = 'T')]
        disable_pty: bool,
        /// Don't read from stdin
        #[arg(short = 'n')]
        no_stdin: bool,
        /// Escape character (or 'none', default '~')
        #[arg(short = 'e')]
        escape: Option<String>,
        /// Disable remote exit codes / shell_v2 protocol
        #[arg(short = 'x')]
        disable_exit_code: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Run a command using stdin/stdout without PTY mangling (`exec:`)
    #[command(name = "exec-in")]
    ExecIn {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Run a command and read raw binary stdout without PTY mangling (`exec:`)
    #[command(name = "exec-out")]
    ExecOut {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Run an Android Emulator console command
    Emu {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Copy local files/directories to device (supports recursive, --sync, dry-run, zstd/lz4/brotli)
    Push {
        /// Only push files that are newer on the host than the device
        #[arg(long)]
        sync: bool,
        /// Dry run: push files to device without storing to the filesystem
        #[arg(short = 'n', long = "dry-run")]
        dry_run: bool,
        /// Compression algorithm (any, none, brotli, lz4, zstd)
        #[arg(short = 'z', long)]
        compress: Option<String>,
        /// Force Zstandard compression
        #[arg(long)]
        zstd: bool,
        /// Force LZ4 compression
        #[arg(long)]
        lz4: bool,
        /// Force Brotli compression
        #[arg(long)]
        brotli: bool,
        /// Disable compression
        #[arg(short = 'Z', long = "no-compression")]
        no_compression: bool,
        /// Local source path(s) followed by remote destination path
        #[arg(required = true, num_args = 2..)]
        paths: Vec<String>,
    },

    /// Copy remote files/directories from device (supports recursive, -a archive, zstd/lz4/brotli)
    Pull {
        /// Preserve file timestamp and mode
        #[arg(short = 'a')]
        preserve_meta: bool,
        /// Compression algorithm (any, none, brotli, lz4, zstd)
        #[arg(short = 'z', long)]
        compress: Option<String>,
        /// Force Zstandard compression
        #[arg(long)]
        zstd: bool,
        /// Force LZ4 compression
        #[arg(long)]
        lz4: bool,
        /// Force Brotli compression
        #[arg(long)]
        brotli: bool,
        /// Disable compression
        #[arg(short = 'Z', long = "no-compression")]
        no_compression: bool,
        /// Remote source path(s) followed by optional local destination path (defaults to '.')
        #[arg(required = true, num_args = 1..)]
        paths: Vec<String>,
    },

    /// Sync local $ANDROID_PRODUCT_OUT build partitions to device
    Sync {
        /// Dry run: push files without writing on device
        #[arg(short = 'n', long = "dry-run")]
        dry_run: bool,
        /// List files that would be copied, but don't copy them
        #[arg(short = 'l')]
        list_only: bool,
        /// Compression algorithm (any, none, brotli, lz4, zstd)
        #[arg(short = 'z', long)]
        compress: Option<String>,
        /// Disable compression
        #[arg(short = 'Z', long = "no-compression")]
        no_compression: bool,
        /// Partition to sync (all, data, odm, oem, product, system, system_ext, vendor)
        #[arg(default_value = "all")]
        partition: String,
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

    /// List directory contents (Protocol v2 LIS2/DNT2)
    Ls {
        /// Remote directory path on device
        #[arg(default_value = "/")]
        remote: String,
        /// Long listing format
        #[arg(short = 'l', long)]
        long: bool,
        /// Force Protocol v1 (LIST/DENT)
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

    /// Run the ADB host server in the foreground (`adb nodaemon server`)
    Nodaemon {
        /// Must be `server`
        what: String,
    },

    /// Internal: fork-server launched by clients (`adb fork-server server --reply-fd <fd>`)
    #[command(name = "fork-server")]
    ForkServer {
        /// Must be `server`
        what: String,
        /// File descriptor to write `OK\n` to once the server is listening
        #[arg(long = "reply-fd")]
        reply_fd: Option<i32>,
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
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },

    /// Push multiple APKs to the device for a single package and install them
    #[command(name = "install-multiple", disable_help_flag = true)]
    InstallMultiple {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },

    /// Push one or more packages to the device and install them atomically
    #[command(name = "install-multi-package", disable_help_flag = true)]
    InstallMultiPackage {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },

    /// Remove an app package from the device
    Uninstall {
        /// Keep the data and cache directories
        #[arg(short = 'k')]
        keep_data: bool,
        /// Uninstall from specific user ID
        #[arg(long)]
        user: Option<String>,
        /// Application package name
        package: String,
    },

    /// Write an archive of the device's data to FILE (default: backup.ab)
    Backup {
        /// Output archive file path
        #[arg(short = 'f', default_value = "backup.ab")]
        file: PathBuf,
        /// Extra arguments passed to device `bu backup` (e.g. -apk, -shared, -all, package names)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Restore device contents from a backup archive file
    Restore {
        /// Backup archive file path
        file: PathBuf,
    },

    /// View device logcat stream
    Logcat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Reboot the device (optional target: bootloader, recovery, sideload, sideload-auto-reboot, edl)
    Reboot {
        target: Option<String>,
    },

    /// Reboot the device into the bootloader (same as `reboot bootloader`)
    #[command(name = "reboot-bootloader")]
    RebootBootloader,

    /// Run a command through the Android Binder Bridge (`abb:`; Android 10+)
    Abb {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// `logcat -v long` (AOSP `longcat`)
    Longcat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Restart adbd with root permissions
    Root,

    /// Restart adbd without root permissions
    Unroot,

    /// Remount partitions read-write
    Remount {
        /// Reboot automatically if required for remount
        #[arg(short = 'R')]
        reboot: bool,
    },

    /// Disable dm-verity checking on userdebug builds
    #[command(name = "disable-verity")]
    DisableVerity,

    /// Re-enable dm-verity checking on userdebug builds
    #[command(name = "enable-verity")]
    EnableVerity,

    /// Sideload the given full OTA package
    Sideload {
        package: PathBuf,
    },

    /// Restart adbd listening on TCP on the specified port
    Tcpip {
        port: u16,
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

    /// Block until device reaches target state (e.g. wait-for-device, wait-for-recovery, wait-for-disconnect)
    #[command(
        name = "wait-for-device",
        visible_aliases = [
            "wait-for-recovery",
            "wait-for-rescue",
            "wait-for-sideload",
            "wait-for-bootloader",
            "wait-for-disconnect",
            "wait-for-usb-device",
            "wait-for-usb-recovery",
            "wait-for-usb-disconnect",
            "wait-for-local-device",
            "wait-for-local-recovery",
            "wait-for-local-disconnect",
            "wait-for-any-device",
            "wait-for-any-recovery",
            "wait-for-any-rescue",
            "wait-for-any-sideload",
            "wait-for-any-bootloader",
            "wait-for-any-disconnect",
            "wait-for-any-any",
            "wait-for-usb-any",
            "wait-for-local-any",
            "wait-for-usb-rescue",
            "wait-for-usb-sideload",
            "wait-for-usb-bootloader",
            "wait-for-local-rescue",
            "wait-for-local-sideload",
            "wait-for-local-bootloader",
        ]
    )]
    WaitFor {
        /// Optional command to run once the device reaches the state
        /// (e.g. `adb wait-for-device shell getprop sys.boot_completed`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        then: Vec<String>,
    },

    /// Print offline | bootloader | device | recovery | sideload
    #[command(name = "get-state")]
    GetState,

    /// Print device serial number
    #[command(name = "get-serialno")]
    GetSerialno,

    /// Print device USB path
    #[command(name = "get-devpath")]
    GetDevpath,

    /// List PIDs of processes hosting a JDWP transport
    Jdwp,

    /// Stream Android 11+ debuggable/profileable processes (`track-app` protobuf)
    #[command(name = "track-app")]
    TrackApp,

    /// Write bugreport to given PATH (default: bugreport.zip)
    Bugreport {
        path: Option<PathBuf>,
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

    /// Recovery Rescue Mode commands (`getprop`, `install`, `wipe`)
    Rescue {
        #[command(subcommand)]
        cmd: RescueCommands,
    },

    /// Run performance benchmarks (throughput, latency, concurrency, bufferbloat)
    Bench(BenchCli),
}

#[derive(Subcommand, Debug)]
enum RescueCommands {
    /// Read a property (or all allow-listed properties) in rescue mode
    Getprop {
        prop: Option<String>,
    },
    /// Install an OTA package in rescue mode
    Install {
        file: PathBuf,
    },
    /// Wipe userdata in rescue mode (`adb rescue wipe userdata`)
    Wipe {
        #[arg(default_value = "userdata")]
        target: String,
    },
}

fn parse_server_socket_spec(spec: &str) -> Option<(Option<String>, u16)> {
    let rest = spec.strip_prefix("tcp:")?;
    match rest.rsplit_once(':') {
        Some((h, p)) => {
            let h = h.trim_start_matches('[').trim_end_matches(']');
            Some(((!h.is_empty()).then(|| h.to_string()), p.parse().ok()?))
        }
        None => Some((None, rest.parse().ok()?)),
    }
}

/// Resolve server host/port with AOSP precedence: `-L` > `-H/-P` > `$ADB_SERVER_SOCKET` >
/// `$ANDROID_ADB_SERVER_PORT` > default `127.0.0.1:5037`.
fn resolve_host_port(cli: &Cli) -> (String, u16) {
    let mut host = "127.0.0.1".to_string();
    let mut port = DEFAULT_ADB_PORT;

    if let Ok(env_p) = std::env::var("ANDROID_ADB_SERVER_PORT")
        && let Ok(p) = env_p.parse::<u16>()
    {
        port = p;
    }
    if let Ok(spec) = std::env::var("ADB_SERVER_SOCKET")
        && !spec.is_empty()
    {
        match parse_server_socket_spec(&spec) {
            Some((h, p)) => {
                if let Some(h) = h {
                    host = h;
                }
                port = p;
            }
            None => {
                eprintln!("adb: unsupported ADB_SERVER_SOCKET '{spec}' (only tcp: is supported)");
                std::process::exit(1);
            }
        }
    }
    if let Some(ref h) = cli.host {
        host = h
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
    }
    if let Some(p) = cli.port {
        port = p;
    }
    if let Some(ref spec) = cli.server_socket {
        match parse_server_socket_spec(spec) {
            Some((h, p)) => {
                if let Some(h) = h {
                    host = h;
                }
                port = p;
            }
            None => {
                eprintln!("adb: unsupported -L socket spec '{spec}' (only tcp: is supported)");
                std::process::exit(1);
            }
        }
    }
    if cli.all_interfaces && cli.host.is_none() {
        host = "0.0.0.0".to_string();
    }
    (host, port)
}

fn resolve_target(cli: &Cli) -> TransportTarget {
    let selectors = cli.serial.is_some() as u8
        + cli.usb as u8
        + cli.local as u8
        + cli.transport_id.is_some() as u8;
    if selectors > 1 {
        eprintln!("adb: error: -s, -d, -e, and -t are mutually exclusive");
        std::process::exit(1);
    }
    if let Some(id) = cli.transport_id {
        return TransportTarget::TransportId(id);
    }
    if let Some(s) = &cli.serial {
        TransportTarget::Serial(s.clone())
    } else if cli.usb {
        TransportTarget::Usb
    } else if cli.local {
        TransportTarget::Local
    } else if let Ok(env_serial) = std::env::var("ANDROID_SERIAL")
        && !env_serial.is_empty()
    {
        TransportTarget::Serial(env_serial)
    } else {
        TransportTarget::Any
    }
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

/// Map AOSP `$ADB_TRACE` (e.g. `all`, `adb,usb,transport`) to a tracing filter.
fn trace_filter(is_server: bool) -> EnvFilter {
    if let Ok(f) = EnvFilter::try_from_default_env() {
        return f;
    }
    match std::env::var("ADB_TRACE") {
        Ok(t) if t.contains("all") || t.contains('1') => EnvFilter::new("debug"),
        Ok(t) if !t.is_empty() => EnvFilter::new("info"),
        _ if is_server => EnvFilter::new("info"),
        _ => EnvFilter::new("warn"),
    }
}

#[tokio::main]
async fn main() {
    let argv: Vec<String> = std::env::args().collect();
    // `--version` is a GLOBAL option only: `adb shell toybox --version` must reach the device.
    if global_args(&argv).iter().any(|a| a == "--version") {
        print_aosp_version();
        return;
    }
    let is_server = argv
        .iter()
        .any(|a| a == "server" || a == "fork-server" || a == "nodaemon");
    tracing_subscriber::fmt()
        .with_env_filter(trace_filter(is_server))
        .with_writer(std::io::stderr)
        .init();

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::{ContextKind, ContextValue, ErrorKind};
            match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = e.print();
                    std::process::exit(0);
                }
                ErrorKind::InvalidSubcommand => {
                    let cmd = match e.get(ContextKind::InvalidSubcommand) {
                        Some(ContextValue::String(c)) => c.clone(),
                        _ => String::new(),
                    };
                    eprintln!("adb: unknown command {cmd}");
                    std::process::exit(1);
                }
                // AOSP exits 1 on usage errors (clap would use 2).
                _ => {
                    let _ = e.print();
                    std::process::exit(1);
                }
            }
        }
    };
    let (host, port) = resolve_host_port(&cli);
    let target = resolve_target(&cli);
    let client_host = if host == "0.0.0.0" || host == "::" {
        "127.0.0.1".to_string()
    } else {
        host.clone()
    };
    let client = HostClient::new(client_host, port)
        .with_server_options(cli.all_interfaces, cli.one_device.clone());

    if let Err(e) = run(cli, host, port, target, client).await {
        // The reader of our stdout went away (`adb exec-out ... | head`): official adb exits 0
        // silently.
        let broken_pipe = matches!(&e,
            adb_host::HostError::Io(io) if io.kind() == std::io::ErrorKind::BrokenPipe);
        if broken_pipe {
            std::process::exit(0);
        }
        eprintln!("{}", user_error_line(&e));
        std::process::exit(1);
    }
}

/// Arguments before the subcommand (skipping the values of global options).
fn global_args(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = argv.iter().skip(1);
    while let Some(a) = it.next() {
        if !a.starts_with('-') {
            break;
        }
        out.push(a.clone());
        if matches!(
            a.as_str(),
            "-s" | "--serial" | "-t" | "-H" | "-P" | "-L" | "--one-device"
        ) {
            it.next();
        }
    }
    out
}

/// Find the index of the subcommand token in `argv` (skipping global options and their values).
fn subcommand_arg_index(argv: &[String]) -> usize {
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if !a.starts_with('-') {
            return i;
        }
        if matches!(
            a.as_str(),
            "-s" | "--serial" | "-t" | "-H" | "-P" | "-L" | "--one-device"
        ) {
            i += 2;
        } else {
            i += 1;
        }
    }
    argv.len()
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

async fn run(
    cli: Cli,
    bind_host: String,
    port: u16,
    target: TransportTarget,
    client: HostClient,
) -> adb_host::Result<()> {
    let command = match cli.command {
        // AOSP `longcat` = `logcat -v long`.
        Commands::Longcat { args } => {
            let mut a = vec!["-v".to_string(), "long".to_string()];
            a.extend(args);
            Commands::Logcat { args: a }
        }
        other => other,
    };
    // AOSP: device-service commands report transport-selection failures as `adb: <msg>`,
    // host-query commands (forward, get-state, ...) as `adb: error: <msg>`.
    SERVICE_STYLE_ERRORS.store(
        matches!(
            command,
            Commands::Shell { .. }
                | Commands::ExecIn { .. }
                | Commands::ExecOut { .. }
                | Commands::Logcat { .. }
                | Commands::Abb { .. }
                | Commands::Root
                | Commands::Unroot
                | Commands::Reboot { .. }
                | Commands::RebootBootloader
                | Commands::Remount { .. }
        ),
        std::sync::atomic::Ordering::Relaxed,
    );
    if cli.exit_on_write_error {
        // Writing to a closed stdout then terminates instead of being ignored.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match command {
        Commands::Version => {
            print_aosp_version();
            Ok(())
        }
        Commands::StartServer => {
            if client.connect(false).await.is_err() {
                eprintln!("* daemon not running; starting now at tcp:{port}");
                client.host_query("host:version").await?;
                eprintln!("* daemon started successfully");
            }
            Ok(())
        }
        Commands::Nodaemon { what } | Commands::ForkServer { what, .. } if what != "server" => {
            Err(adb_host::HostError::Other(format!(
                "unknown command '{what}' (expected 'server')"
            )))
        }
        ref c @ (Commands::Nodaemon { .. } | Commands::ForkServer { .. }) => {
            let reply_fd = match c {
                Commands::ForkServer { reply_fd, .. } => *reply_fd,
                _ => None,
            };
            run_server(
                bind_host,
                port,
                false,
                false,
                false,
                reply_fd,
                cli.one_device,
            )
            .await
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
            Ok(())
        }
        Commands::TrackJdwp => {
            let mut s = client.track_jdwp(&target).await?;
            while let Ok(list) = adb_proto::read_protocol_string(&mut s).await {
                print!("{list}");
                use std::io::Write;
                let _ = std::io::stdout().flush();
            }
            Ok(())
        }
        Commands::Jdwp => {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = client.jdwp(&target).await?;
            let mut stdout = tokio::io::stdout();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stdout.write_all(&buf[..n]).await?;
                stdout.flush().await?;
            }
            Ok(())
        }
        Commands::Features => {
            let out = client
                .host_query(&format!("{}features", host_prefix(&target)))
                .await?;
            println!("{}", out.replace(',', "\n"));
            Ok(())
        }
        Commands::HostFeatures => {
            let out = client.host_query("host:host-features").await?;
            println!("{}", out.replace(',', "\n"));
            Ok(())
        }
        Commands::KillServer => {
            client.kill_server().await?;
            Ok(())
        }
        Commands::Server {
            nodaemon: _,
            no_delayed_ack,
            no_usb,
            no_emulator_scan,
        } => {
            run_server(
                bind_host,
                port,
                no_delayed_ack,
                no_usb,
                no_emulator_scan,
                None,
                cli.one_device,
            )
            .await
        }
        Commands::Devices { long } => {
            let cmd = if long { "host:devices-l" } else { "host:devices" };
            let out = client.host_query(cmd).await?;
            println!("List of devices attached");
            // AOSP prints the list followed by a newline (i.e. a trailing blank line).
            println!("{out}");
            Ok(())
        }
        Commands::Connect { addr } => {
            // AOSP `adb_query_command`: prints the server's answer and exits 0.
            let out = client.host_query(&format!("host:connect:{addr}")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::Disconnect { addr } => {
            let req = match addr {
                Some(a) => format!("host:disconnect:{a}"),
                None => "host:disconnect:".to_string(),
            };
            let out = client.host_query(&req).await?;
            println!("{out}");
            if out.starts_with("error:") {
                std::process::exit(1);
            }
            Ok(())
        }
        Commands::Forward {
            list,
            no_rebind,
            remove,
            remove_all,
            local,
            remote,
        } => {
            let prefix = host_prefix(&target);
            if list {
                // AOSP `list-forward` is a host request for ALL devices (no transport filter).
                let out = client.host_query("host:list-forward").await?;
                print!("{out}");
            } else if remove_all {
                client
                    .forward_command(&format!("{prefix}killforward-all"), false)
                    .await?;
            } else if let Some(loc) = remove {
                client
                    .forward_command(&format!("{prefix}killforward:{loc}"), false)
                    .await?;
            } else if let (Some(loc), Some(rem)) = (local, remote) {
                let rebind_prefix = if no_rebind { "norebind:" } else { "" };
                let req = format!("{prefix}forward:{rebind_prefix}{loc};{rem}");
                // AOSP prints the resolved local port for every `tcp:` forward.
                let expect_port = loc.starts_with("tcp:");
                if let Some(bound_port) = client.forward_command(&req, expect_port).await? {
                    println!("{bound_port}");
                }
            } else {
                return Err(adb_host::HostError::Forward(
                    "usage: radb forward [--list | --remove <local> | --remove-all | [--no-rebind] <local> <remote>]".into(),
                ));
            }
            Ok(())
        }
        Commands::Reverse {
            list,
            no_rebind,
            remove,
            remove_all,
            remote,
            local,
        } => {
            if list {
                if let Some(out) = client
                    .reverse_command(&target, "reverse:list-forward", true)
                    .await?
                {
                    print!("{out}");
                }
            } else if remove_all {
                client
                    .reverse_command(&target, "reverse:killforward-all", false)
                    .await?;
            } else if let Some(rem) = remove {
                client
                    .reverse_command(&target, &format!("reverse:killforward:{rem}"), false)
                    .await?;
            } else if let (Some(rem), Some(loc)) = (remote, local) {
                let rebind_prefix = if no_rebind { "norebind:" } else { "" };
                let req = format!("reverse:forward:{rebind_prefix}{rem};{loc}");
                let expect_port = rem == "tcp:0";
                if let Some(bound_port) =
                    client.reverse_command(&target, &req, expect_port).await?
                {
                    println!("{bound_port}");
                }
            } else {
                return Err(adb_host::HostError::Forward(
                    "usage: radb reverse [--list | --remove <remote> | --remove-all | [--no-rebind] <remote> <local>]".into(),
                ));
            }
            Ok(())
        }
        Commands::Shell {
            force_pty,
            disable_pty,
            no_stdin,
            escape,
            disable_exit_code,
            args,
        } => {
            let cmd = args.join(" ");
            let escape_char = match escape.as_deref() {
                Some("none") => None,
                Some(s) if !s.is_empty() => Some(s.as_bytes()[0]),
                _ => Some(b'~'),
            };
            // AOSP: `-t` = kPtyYes (only if stdin is a terminal), `-tt` = kPtyDefinitely.
            let stdin_tty = unsafe { libc::isatty(0) } == 1;
            let (force_pty, disable_pty) = match force_pty {
                0 => (false, disable_pty),
                1 if !stdin_tty && !disable_pty => {
                    eprintln!(
                        "Remote PTY will not be allocated because stdin is not a terminal.\n\
                         Use multiple -t options to force remote PTY allocation."
                    );
                    (false, true)
                }
                _ => (!disable_pty, disable_pty),
            };
            let opts = adb_host::shell::ShellOptions {
                force_pty,
                disable_pty,
                no_stdin,
                escape_char,
                disable_exit_code,
            };
            let code = adb_host::shell::run_shell_session(&client, &target, &cmd, &opts).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Commands::ExecIn { args } => {
            let cmd = args.join(" ");
            adb_host::shell::run_exec_in(&client, &target, &cmd).await
        }
        Commands::ExecOut { args } => {
            let cmd = args.join(" ");
            adb_host::shell::run_exec_out(&client, &target, &cmd).await
        }
        Commands::Emu { args } => {
            let cmd = args.join(" ");
            // AOSP `adb emu` defaults to local/emulator transports (`-e`) when no target was given.
            let emu_target = if matches!(target, TransportTarget::Any) {
                TransportTarget::Local
            } else {
                target.clone()
            };
            let serial = match &emu_target {
                TransportTarget::Serial(s) => s.clone(),
                _ => {
                    let prefix = host_prefix(&emu_target);
                    client.host_query(&format!("{prefix}get-serialno")).await?
                }
            };
            let out = adb_host::emulator::run_emulator_console_command(&serial, &cmd).await?;
            print!("{out}");
            Ok(())
        }
        Commands::Pair { addr, code } => {
            let code = match code {
                Some(c) => c,
                None => {
                    use std::io::Write;
                    print!("Enter pairing code: ");
                    let _ = std::io::stdout().flush();
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    line.trim().to_string()
                }
            };
            // AOSP `adb_query_command`: prints the server's answer and exits 0.
            let out = client.host_query(&format!("host:pair:{code}:{addr}")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::Mdns { action, format } => match (action.as_str(), format.as_deref()) {
            // AOSP `adb_query_command`: prints the answer followed by a newline.
            ("check", None) => {
                let out = client.host_query("host:mdns:check").await?;
                println!("{out}");
                Ok(())
            }
            ("services", None) => {
                println!("List of discovered mdns services");
                let out = client.host_query("host:mdns:services").await?;
                print!("{out}");
                Ok(())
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
                Ok(())
            }
            ("list-known-hosts" | "track-services", None) => {
                usage_error(&format!("mdns {action} takes two arguments"))
            }
            (other, _) => usage_error(&format!("unknown mdns command [{other}]")),
        },
        Commands::Install { args } => {
            let (opts, files) = parse_install_args(&args, InstallArgMode::Single)?;
            let Some(apk) = files.first() else {
                return Err(adb_host::HostError::Other("need APK file on command line".into()));
            };
            let out = adb_host::install::install_single(&client, &target, apk, &opts)
                .await
                .map_err(|e| {
                    adb_host::HostError::Other(format!("failed to install {}: {e}", apk.display()))
                })?;
            print!("{out}");
            Ok(())
        }
        Commands::InstallMultiple { args } => {
            let (opts, apks) = parse_install_args(&args, InstallArgMode::Multiple)?;
            let out = adb_host::install::install_multiple(&client, &target, &apks, &opts).await?;
            print!("{out}");
            Ok(())
        }
        Commands::InstallMultiPackage { args } => {
            let (opts, packages) = parse_install_args(&args, InstallArgMode::MultiPackage)?;
            let out =
                adb_host::install::install_multi_package(&client, &target, &packages, &opts)
                    .await?;
            print!("{out}");
            Ok(())
        }
        Commands::Uninstall {
            keep_data,
            user,
            package,
        } => {
            let out = adb_host::install::uninstall(
                &client,
                &target,
                &package,
                keep_data,
                user.as_deref(),
            )
            .await?;
            print!("{out}");
            Ok(())
        }
        Commands::Backup { mut file, args } => {
            // `-f <file>` may appear after other backup flags (upstream accepts any order).
            let mut bu_args = Vec::new();
            let mut it = args.into_iter();
            while let Some(a) = it.next() {
                if a == "-f" {
                    if let Some(f) = it.next() {
                        file = PathBuf::from(f);
                    }
                } else {
                    bu_args.push(adb_host::client::escape_shell_arg(&a));
                }
            }
            let arg_str = bu_args.join(" ");
            let bytes = client.backup(&target, &arg_str, &file).await?;
            println!("Backup saved to {} ({bytes} bytes)", file.display());
            Ok(())
        }
        Commands::Restore { file } => {
            let bytes = client.restore(&target, &file).await?;
            println!("Restored {} ({bytes} bytes)", file.display());
            Ok(())
        }
        Commands::Logcat { args } => {
            // AOSP `logcat`: every argument is shell-escaped (`escape_arg`) and run via shell_v2
            // (with clean v1 fallback on Android <= 6) so stderr and exit codes are preserved.
            let escaped: Vec<String> = args
                .iter()
                .map(|a| adb_host::client::escape_shell_arg(a))
                .collect();
            let cmd = HostClient::logcat_shell_command(&escaped.join(" "));
            let opts = adb_host::shell::ShellOptions {
                force_pty: false,
                disable_pty: true,
                no_stdin: true,
                escape_char: None,
                disable_exit_code: false,
            };
            let code = adb_host::shell::run_shell_session(&client, &target, &cmd, &opts).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Commands::Reboot {
            target: reboot_target,
        } => {
            client
                .reboot(&target, reboot_target.as_deref().unwrap_or(""))
                .await
        }
        Commands::RebootBootloader => client.reboot(&target, "bootloader").await,
        Commands::Longcat { .. } => unreachable!("rewritten to logcat above"),
        Commands::Abb { args } => {
            let code = client.abb(&target, &args).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        // AOSP `adb_root` returns success whatever adbd answered ("already running as root",
        // "cannot run as root in production builds", ...).
        Commands::Root => {
            let out = client.root(&target).await?;
            print!("{out}");
            Ok(())
        }
        Commands::Unroot => {
            let out = client.unroot(&target).await?;
            print!("{out}");
            Ok(())
        }
        Commands::Remount { reboot } => {
            let flags = if reboot { "-R" } else { "" };
            let out = client.remount(&target, flags).await?;
            print!("{out}");
            exit_on_device_error(&out);
            Ok(())
        }
        Commands::DisableVerity => {
            let out = client.set_verity(&target, false).await?;
            print!("{out}");
            exit_on_device_error(&out);
            Ok(())
        }
        Commands::EnableVerity => {
            let out = client.set_verity(&target, true).await?;
            print!("{out}");
            exit_on_device_error(&out);
            Ok(())
        }
        Commands::Sideload { package } => {
            client.sideload_file(&target, &package, 65536).await?;
            println!("Total xfer: 1.00x");
            Ok(())
        }
        Commands::Tcpip { port: tcp_port } => {
            let out = client.tcpip(&target, tcp_port).await?;
            print!("{out}");
            exit_on_device_error(&out);
            Ok(())
        }
        Commands::Usb => {
            let out = client.usb_mode(&target).await?;
            print!("{out}");
            exit_on_device_error(&out);
            Ok(())
        }
        Commands::Reconnect { mode } => match mode.as_deref() {
            Some("device") => {
                use tokio::io::AsyncReadExt;
                let mut s = client.open_device_service(&target, "reconnect").await?;
                let mut out = String::new();
                let _ = s.read_to_string(&mut out).await;
                if !out.is_empty() {
                    println!("{out}");
                }
                Ok(())
            }
            Some("offline") => {
                let out = client.host_query("host:reconnect-offline").await?;
                if !out.is_empty() {
                    println!("{out}");
                }
                Ok(())
            }
            _ => {
                let prefix = host_prefix(&target);
                let out = client.host_query(&format!("{prefix}reconnect")).await?;
                if !out.is_empty() {
                    println!("{out}");
                }
                Ok(())
            }
        },
        Commands::Attach => {
            let prefix = host_prefix(&target);
            let out = client.host_query(&format!("{prefix}attach")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::Detach => {
            let prefix = host_prefix(&target);
            let out = client.host_query(&format!("{prefix}detach")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::WaitFor { then } => {
            let argv: Vec<String> = std::env::args().collect();
            let pos = subcommand_arg_index(&argv);
            let invoked = argv
                .get(pos)
                .filter(|a| a.starts_with("wait-for-"))
                .cloned()
                .unwrap_or_else(|| "wait-for-device".to_string());
            let rest = invoked.strip_prefix("wait-for-").unwrap_or("device");
            let (tr, st) = if let Some(s) = rest.strip_prefix("usb-") {
                ("usb", s)
            } else if let Some(s) = rest.strip_prefix("local-") {
                ("local", s)
            } else if let Some(s) = rest.strip_prefix("any-") {
                ("any", s)
            } else {
                ("any", rest)
            };
            client.wait_for(&target, tr, st).await?;
            if then.is_empty() {
                return Ok(());
            }
            // Chain the trailing command with the same global options (`adb wait-for-device shell ...`).
            let exe = std::env::current_exe()?;
            let status = tokio::process::Command::new(exe)
                .args(&argv[1..pos])
                .args(&then)
                .status()
                .await?;
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(sig) = status.signal() {
                    std::process::exit(128 + sig);
                }
            }
            std::process::exit(status.code().unwrap_or(1));
        }
        Commands::GetState => {
            let prefix = host_prefix(&target);
            let out = client.host_query(&format!("{prefix}get-state")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::GetSerialno => {
            let prefix = host_prefix(&target);
            let out = client.host_query(&format!("{prefix}get-serialno")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::GetDevpath => {
            let prefix = host_prefix(&target);
            let out = client.host_query(&format!("{prefix}get-devpath")).await?;
            println!("{out}");
            Ok(())
        }
        Commands::TrackApp => {
            use prost::Message;
            use tokio::io::AsyncReadExt;
            let mut s = client.track_app(&target).await?;
            loop {
                let mut len_hex = [0u8; 4];
                if s.read_exact(&mut len_hex).await.is_err() {
                    break;
                }
                let len =
                    usize::from_str_radix(std::str::from_utf8(&len_hex).unwrap_or("0"), 16)
                        .unwrap_or(0);
                let mut payload = vec![0u8; len];
                if len > 0 && s.read_exact(&mut payload).await.is_err() {
                    break;
                }
                // Android 17 `ProtoBinaryToText<AppProcesses>("\nProcesses:\n")`.
                let procs =
                    adb_proto::proto::AppProcesses::decode(payload.as_slice()).unwrap_or_default();
                print!("\nProcesses:\n{}", procs.to_text_format());
                let _ = std::io::Write::flush(&mut std::io::stdout());
            }
            Ok(())
        }
        Commands::Bugreport { path } => {
            let out = client.bugreport(&target, path.as_deref()).await?;
            println!("{out}");
            Ok(())
        }
        Commands::Keygen { file } => {
            let kp = AdbKeyPair::generate()?;
            kp.save_to_file(&file)?;
            println!("Generated ADB keypair: {} and {}.pub", file.display(), file.display());
            Ok(())
        }
        Commands::Pubkey { file } => {
            let kp = AdbKeyPair::from_file(&file)?;
            let pub_bytes = kp.encode_android_pubkey(&adb_proto::auth::default_user_host())?;
            let text = String::from_utf8_lossy(pub_bytes.strip_suffix(b"\0").unwrap_or(&pub_bytes));
            println!("{text}");
            Ok(())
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
            Ok(())
        }
        Commands::Rescue { cmd } => match cmd {
            RescueCommands::Getprop { prop } => {
                let out = client.rescue_getprop(&target, prop.as_deref()).await?;
                print!("{out}");
                Ok(())
            }
            RescueCommands::Install { file } => {
                client.rescue_install(&target, &file, 65536).await?;
                println!("Total xfer: 1.00x");
                Ok(())
            }
            RescueCommands::Wipe { target: partition } => {
                if partition != "userdata" {
                    return Err(adb_host::HostError::Other(format!(
                        "unsupported rescue wipe target '{partition}' (expected 'userdata')"
                    )));
                }
                client.rescue_wipe(&target).await?;
                println!("Wiped userdata successfully");
                Ok(())
            }
        },
        Commands::Bench(bench_cli) => execute_bench(bench_cli, client, target).await,
        Commands::Push {
            sync: only_if_newer,
            dry_run,
            compress,
            zstd,
            lz4,
            brotli,
            no_compression,
            paths,
        } => {
            let remote_dst = paths.last().unwrap().clone();
            let sources: Vec<PathBuf> = paths[..paths.len() - 1]
                .iter()
                .map(PathBuf::from)
                .collect();
            let compression = resolve_cli_compression(compress.as_deref(), zstd, lz4, brotli);
            let opts = adb_host::sync::SyncTransferOptions {
                compression,
                no_compression,
                only_if_newer,
                dry_run,
                preserve_meta: false,
                list_only: false,
            };

            // AOSP: one summary line per source, plus a total line when there are several.
            let total_start = Instant::now();
            let mut sync = SyncClient::connect(&client, &target).await?;
            let dst = if sources.len() > 1 && !remote_dst.ends_with('/') {
                format!("{remote_dst}/")
            } else {
                remote_dst.clone()
            };
            let mut total = adb_host::sync::TransferStats::default();
            for src in &sources {
                let start = Instant::now();
                let stats = sync.push_paths(std::slice::from_ref(src), &dst, &opts).await?;
                // AOSP names directory sources with a trailing '/'.
                let mut label = src.display().to_string();
                if src.is_dir() && !label.ends_with('/') {
                    label.push('/');
                }
                println!("{}", transfer_summary(Some(&label), "pushed", &stats, start));
                total.files_transferred += stats.files_transferred;
                total.files_skipped += stats.files_skipped;
                total.total_bytes += stats.total_bytes;
            }
            sync.finish().await?;
            if sources.len() > 1 {
                println!("{}", transfer_summary(None, "pushed", &total, total_start));
            }
            Ok(())
        }
        Commands::Pull {
            preserve_meta,
            compress,
            zstd,
            lz4,
            brotli,
            no_compression,
            paths,
        } => {
            let (remote_sources, local_dst) = if paths.len() == 1 {
                (paths.clone(), PathBuf::from("."))
            } else {
                let dst = PathBuf::from(paths.last().unwrap());
                (paths[..paths.len() - 1].to_vec(), dst)
            };
            let compression = resolve_cli_compression(compress.as_deref(), zstd, lz4, brotli);
            let opts = adb_host::sync::SyncTransferOptions {
                compression,
                no_compression,
                only_if_newer: false,
                dry_run: false,
                preserve_meta,
                list_only: false,
            };

            let total_start = Instant::now();
            let mut sync = SyncClient::connect(&client, &target).await?;
            let mut total = adb_host::sync::TransferStats::default();
            for src in &remote_sources {
                let start = Instant::now();
                let stats = if remote_sources.len() > 1 {
                    // Several sources always land inside the destination directory.
                    tokio::fs::create_dir_all(&local_dst).await?;
                    sync.pull_paths(std::slice::from_ref(src), &local_dst, &opts).await?
                } else {
                    sync.pull_paths(std::slice::from_ref(src), &local_dst, &opts).await?
                };
                let mut label = src.clone();
                if !label.ends_with('/') && stats.source_is_dir {
                    label.push('/');
                }
                println!("{}", transfer_summary(Some(&label), "pulled", &stats, start));
                total.files_transferred += stats.files_transferred;
                total.files_skipped += stats.files_skipped;
                total.total_bytes += stats.total_bytes;
            }
            sync.finish().await?;
            if remote_sources.len() > 1 {
                println!("{}", transfer_summary(None, "pulled", &total, total_start));
            }
            Ok(())
        }
        Commands::Sync {
            dry_run,
            list_only,
            compress,
            no_compression,
            partition,
        } => {
            let product_out = std::env::var("ANDROID_PRODUCT_OUT").map_err(|_| {
                adb_host::HostError::Other(
                    "ANDROID_PRODUCT_OUT environment variable is not set".into(),
                )
            })?;
            // Android 17 also accepts `adb sync /system` etc. (`src == "/" + partition`).
            const VALID_PARTITIONS: &[&str] = &[
                "system",
                "vendor",
                "oem",
                "data",
                "odm",
                "product",
                "system_ext",
            ];
            let partition = partition.strip_prefix('/').unwrap_or(&partition);
            let sync_all = partition == "all";
            if !sync_all && !VALID_PARTITIONS.contains(&partition) {
                return Err(adb_host::HostError::Other(format!(
                    "unknown partition '{partition}' (expected one of: all, {})",
                    VALID_PARTITIONS.join(", ")
                )));
            }
            let partitions: Vec<&str> = if sync_all {
                VALID_PARTITIONS.to_vec()
            } else {
                vec![partition]
            };
            let existing_parts: Vec<(&str, PathBuf)> = partitions
                .into_iter()
                .map(|p| (p, PathBuf::from(&product_out).join(p)))
                .filter(|(_, dir)| dir.is_dir())
                .collect();
            if existing_parts.is_empty() {
                if !sync_all {
                    let missing = PathBuf::from(&product_out).join(partition);
                    return Err(adb_host::HostError::Other(format!(
                        "partition directory '{}' does not exist",
                        missing.display()
                    )));
                }
                return Err(adb_host::HostError::Other(format!(
                    "no syncable partition directories found under '{product_out}'"
                )));
            }
            let compression = resolve_cli_compression(compress.as_deref(), false, false, false);
            let opts = adb_host::sync::SyncTransferOptions {
                compression,
                no_compression,
                only_if_newer: true,
                dry_run,
                preserve_meta: false,
                list_only,
            };
            let start = Instant::now();
            let mut sync = SyncClient::connect(&client, &target).await?;
            let mut total = adb_host::sync::TransferStats::default();
            for (part, local_part) in existing_parts {
                let remote_part = format!("/{part}");
                let st = sync.push_dir_contents(&local_part, &remote_part, &opts).await?;
                total.files_transferred += st.files_transferred;
                total.files_skipped += st.files_skipped;
                total.total_bytes += st.total_bytes;
            }
            sync.finish().await?;
            let secs = start.elapsed().as_secs_f64();
            let mb_s = if secs > 0.0 {
                (total.total_bytes as f64 / 1_048_576.0) / secs
            } else {
                0.0
            };
            println!(
                "{product_out}: {} file{} pushed, {} skipped. {:.1} MB/s ({} bytes in {:.3}s)",
                total.files_transferred,
                if total.files_transferred == 1 { "" } else { "s" },
                total.files_skipped,
                mb_s,
                total.total_bytes,
                secs
            );
            Ok(())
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
            Ok(())
        }
        Commands::Ls { remote, long, v1 } => {
            let mut sync = SyncClient::connect(&client, &target).await?;
            if v1 || !sync.supports_ls_v2 {
                let entries = sync.list_v1(&remote).await?;
                sync.finish().await?;
                for entry in entries {
                    if long {
                        println!(
                            "{} {:>10} {:>10} {}",
                            format_mode(entry.mode),
                            entry.size,
                            entry.mtime,
                            entry.name
                        );
                    } else {
                        // Upstream `adb ls` format: `<mode:08x> <size:08x> <mtime:08x> <name>`.
                        println!(
                            "{:08x} {:08x} {:08x} {}",
                            entry.mode, entry.size, entry.mtime, entry.name
                        );
                    }
                }
            } else {
                let entries = sync.list_v2(&remote).await?;
                sync.finish().await?;
                for entry in entries {
                    if entry.error != 0 {
                        eprintln!("{}: error {}", entry.name, entry.error);
                        continue;
                    }
                    if long {
                        println!(
                            "{} {:>8} {:>8} {:>10} {:>10} {}",
                            format_mode(entry.mode),
                            entry.uid,
                            entry.gid,
                            entry.size,
                            entry.mtime,
                            entry.name
                        );
                    } else {
                        // Upstream `adb ls` format: `<mode:08x> <size:08x> <mtime:08x> <name>`.
                        println!(
                            "{:08x} {:08x} {:08x} {}",
                            entry.mode, entry.size, entry.mtime as u64, entry.name
                        );
                    }
                }
            }
            Ok(())
        }
    }
}

/// Upstream `adb remount/tcpip/usb/*-verity` exit non-zero when the device reports a failure line.
fn exit_on_device_error(out: &str) {
    let failed = out.lines().any(|line| {
        let t = line.trim().to_ascii_lowercase();
        t.starts_with("adbd cannot")
            || t.starts_with("cannot ")
            || t.starts_with("could not ")
            || t.starts_with("failed")
            || t.starts_with("remount failed")
            || t.starts_with("not running as root")
            || t.starts_with("must be running as root")
            || t.starts_with("error:")
            || t.starts_with("error ")
            || t.starts_with("invalid port")
            || t.starts_with("verity cannot")
            || t.starts_with("disable-verity failed")
            || t.starts_with("enable-verity failed")
    });
    if failed {
        std::process::exit(1);
    }
}

async fn run_server(
    bind_host: String,
    port: u16,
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
    // Bind the smart socket(s) FIRST (clients waiting for `start-server` can connect at once; the
    // kernel queues them) — generating a fresh RSA-2048 adbkey can take a while.
    let (early_listener, extra_listener) = AdbServer::bind_tcp_listeners(&bind_host, port).await?;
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
        .set_listen_all(matches!(bind_host.as_str(), "0.0.0.0" | "::" | "[::]"));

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

    let (server, listener) = AdbServer::from_listeners(early_listener, extra_listener, manager)?;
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
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(&path)
    else {
        eprintln!("cannot open {path}");
        return;
    };
    unsafe {
        libc::dup2(file.as_raw_fd(), libc::STDOUT_FILENO);
        libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO);
    }
    eprintln!("--- adb starting (pid {}) ---", std::process::id());
}

fn resolve_cli_compression(
    compress: Option<&str>,
    zstd: bool,
    lz4: bool,
    brotli: bool,
) -> Option<SyncCompression> {
    if zstd {
        Some(SyncCompression::Zstd)
    } else if lz4 {
        Some(SyncCompression::Lz4)
    } else if brotli {
        Some(SyncCompression::Brotli)
    } else if let Some(c) = compress
        .map(str::to_string)
        .or_else(|| std::env::var("ADB_COMPRESSION").ok())
        .as_deref()
    {
        if c.eq_ignore_ascii_case("any") {
            None
        } else {
            match SyncCompression::parse_name(c) {
                Some(v) => Some(v),
                None => {
                    eprintln!("adb: error: unknown compression algorithm '{c}' (expected any, none, brotli, lz4, zstd)");
                    std::process::exit(1);
                }
            }
        }
    } else {
        // AOSP default: no compression unless `-z <algo>` / `ADB_COMPRESSION` asks for it.
        Some(SyncCompression::None)
    }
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

/// AOSP `TransferTracker` summary: `[<src>: ]N file[s] <verb>, M skipped. X MB/s (B bytes in Ts)`.
fn transfer_summary(
    prefix: Option<&str>,
    verb: &str,
    stats: &adb_host::sync::TransferStats,
    start: Instant,
) -> String {
    let secs = start.elapsed().as_secs_f64();
    let mb_s = if secs > 0.0 {
        (stats.total_bytes as f64 / 1_048_576.0) / secs
    } else {
        0.0
    };
    let n = stats.files_transferred;
    let body = format!(
        "{n} file{} {verb}, {} skipped. {mb_s:.1} MB/s ({} bytes in {secs:.3}s)",
        if n == 1 { "" } else { "s" },
        stats.files_skipped,
        stats.total_bytes,
    );
    match prefix {
        Some(p) => format!("{p}: {body}"),
        None => body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn verify_radb_cli_has_no_flag_collisions() {
        Cli::command().debug_assert();
    }
}

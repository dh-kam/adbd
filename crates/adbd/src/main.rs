use std::path::PathBuf;

use adb_proto::AdbPublicKey;
use clap::Parser;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use adbd::http_proxy::HttpProxyPolicy;
use adbd::{AdbDaemon, DaemonConfig};

#[derive(Parser, Debug)]
#[command(
    name = "adbd",
    disable_version_flag = true,
    about = "High-performance Rust ADB device daemon (delayed_ack + priority scheduler + shell/forward/reverse)"
)]
struct Cli {
    /// Bind address (default: 127.0.0.1 for security; non-loopback requires authentication)
    #[arg(short = 'a', long, default_value = "127.0.0.1")]
    addr: String,

    /// Listening port (default: 5555; under Android init the port comes from
    /// `service.adb.tcp.port` / `persist.adb.tcp.port`, and TCP is disabled when unset)
    #[arg(short = 'p', long)]
    port: Option<u16>,

    /// Disable delayed_ack sliding window flow control
    #[arg(long)]
    no_delayed_ack: bool,

    /// Device product model name (default: `ro.product.model` under Android init)
    #[arg(long)]
    model: Option<String>,

    /// Path to authorized RSA public keys file (adb_keys / adbkey.pub). Enables mandatory AUTH.
    #[arg(long = "auth-keys")]
    auth_keys: Option<PathBuf>,

    /// Require RSA authentication even if no keys file is specified
    #[arg(long)]
    require_auth: bool,

    /// Explicitly allow running WITHOUT authentication on a non-loopback address (dangerous)
    #[arg(long = "insecure-no-auth")]
    insecure_no_auth: bool,

    /// Enable Android 11+ wireless mTLS (`STLS`) upgrade (implies mandatory authentication)
    #[arg(long)]
    tls: bool,

    /// Start Android 11+ wireless pairing service (TLS 1.3 + SPAKE2) on this port
    /// (implies mandatory authentication)
    #[arg(long = "pair-port")]
    pair_port: Option<u16>,

    /// 6-digit PIN for wireless pairing (prefer `--pair-pin-file` or `$ADBD_PAIR_PIN`; argv is
    /// visible to other local users via /proc/<pid>/cmdline)
    #[arg(long = "pair-pin")]
    pair_pin: Option<String>,

    /// File containing the pairing PIN
    #[arg(long = "pair-pin-file")]
    pair_pin_file: Option<PathBuf>,

    /// Persist newly paired host keys into this adb_keys file
    #[arg(long = "pair-keys-file")]
    pair_keys_file: Option<PathBuf>,

    /// Advertise wireless connect/pairing services over mDNS
    #[arg(long)]
    mdns: bool,

    /// Enable the built-in non-standard `http-proxy:` ADB service (opt-in)
    #[arg(long = "enable-http-proxy")]
    enable_http_proxy: bool,

    /// Enable standalone HTTP/HTTPS CONNECT proxy TCP listener (e.g. 127.0.0.1:8080 or 8080)
    #[arg(long = "http-proxy")]
    http_proxy: Option<String>,

    /// Allow `adb root` (defaults to `ro.debuggable` under Android init, true otherwise)
    #[arg(long, action = clap::ArgAction::Set)]
    debuggable: Option<bool>,

    /// Linux USB FunctionFS gadget mount path (e.g. `/dev/usb-ffs/adb`)
    #[arg(long = "usb-ffs")]
    usb_ffs: Option<PathBuf>,

    /// Android `adbd_auth` framework IPC socket path (e.g. `/dev/socket/adbd`)
    #[arg(long = "adbd-auth-socket")]
    adbd_auth_socket: Option<PathBuf>,

    /// Run Android OS runtime init (auto-detected when launched by Android `init`)
    #[arg(long = "android-init")]
    android_init: bool,

    /// AOSP `adbd.rc` flag: SELinux context to use when adbd keeps root (e.g. `u:r:su:s0`)
    #[arg(long = "root_seclabel", value_name = "LABEL")]
    root_seclabel: Option<String>,

    /// Debug: print system properties as read by adbd (pure-Rust property area reader) and exit
    #[arg(long = "getprop", hide = true, num_args = 1..)]
    getprop: Option<Vec<String>>,

    /// Also listen on AF_VSOCK at the TCP port (automatic under Android init, like AOSP)
    #[arg(long)]
    vsock: bool,

    /// Testing only: accept vsock connections from this machine (Android 17 adbd rejects them)
    #[arg(long = "allow-local-vsock", hide = true)]
    allow_local_vsock: bool,

    /// Produce synthetic responses for Android services when run off-device (testing only)
    #[arg(long = "mock-android-services")]
    mock_android_services: bool,

    /// AOSP `--device_banner` (e.g. `recovery`): connection state reported in the CNXN banner
    #[arg(long = "device_banner", alias = "banner", value_name = "STATE")]
    device_banner: Option<String>,

    /// AOSP `adbd.rc` flag (Android 15+): SELinux context used in trade-in mode
    #[arg(long = "tim_seclabel", value_name = "LABEL")]
    tim_seclabel: Option<String>,

    /// AOSP: log "post-fs-data triggered" and exit
    #[arg(long = "logpostfsdata")]
    logpostfsdata: bool,

    /// Print the AOSP daemon version line and exit
    #[arg(long = "version")]
    version: bool,

    /// Non-option arguments are ignored (AOSP `getopt_long` permutes and ignores them)
    #[arg(hide = true, trailing_var_arg = false)]
    _operands: Vec<std::ffi::OsString>,
}

/// AOSP `adbd --version` output (`ADB_VERSION_MAJOR.ADB_VERSION_MINOR.ADB_SERVER_VERSION`).
pub const AOSP_DAEMON_VERSION_LINE: &str = "Android Debug Bridge Daemon version 1.0.41";

/// Returns `true` only for literal loopback IP addresses (`127.0.0.0/8`, `::1`).
/// Hostnames such as `"localhost"` are NOT trusted pre-bind because `/etc/hosts` or DNS
/// could resolve them to a non-loopback address (L-10).
fn is_loopback(addr: &str) -> bool {
    addr.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Extract the host portion of a `host:port` or `[ipv6]:port` bind address.
fn extract_bind_host(addr_port: &str) -> Option<&str> {
    if let Some(rest) = addr_port.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        if after.starts_with(':') {
            Some(&rest[..end])
        } else {
            None
        }
    } else {
        addr_port.rsplit_once(':').map(|(h, _)| h)
    }
}

fn fatal(msg: impl std::fmt::Display) -> ! {
    eprintln!("adbd: fatal: {msg}");
    std::process::exit(1);
}

/// Everything that must happen while the process is still single-threaded.
struct PreparedRuntime {
    /// AOSP listener socket specs (Android init without `--port`).
    aosp_listen_addrs: Option<Vec<String>>,
    android_init: bool,
    vsock_port: Option<u32>,
    config: DaemonConfig,
    bind_addr: String,
    bind_target: Option<String>,
    pair_pin: Option<Zeroizing<String>>,
    pair_keys_file: Option<PathBuf>,
}

fn prepare(cli: &Cli) -> PreparedRuntime {
    // Unconditionally mark any inherited ANDROID_SOCKET_adbd FD close-on-exec before
    // spawning any child processes or threads (H-16).
    adbd::android_os::cloexec_android_init_sockets();

    // Runtime detection: works for the zero-NDK static build launched by Android init too.
    let on_android = adbd::android_os::is_android();
    let android_init = cli.android_init || adbd::android_os::is_managed_by_android_init();
    let prop = |name: &str| -> Option<String> {
        if on_android || android_init {
            adbd::android_os::get_android_property_sync(name)
        } else {
            None
        }
    };
    let bool_prop = |name: &str, default: bool| -> bool {
        prop(name)
            .and_then(|v| adbd::android_os::parse_bool_property(&v))
            .unwrap_or(default)
    };

    // AOSP adbd runs with umask 0 (init hands services 077): pushed files / shells match stock.
    if android_init {
        // SAFETY: umask(2) has no preconditions.
        unsafe { libc::umask(0) };
    }

    // AOSP: "Our external storage path may be different than apps, since we aren't able to bind
    // mount after dropping root."
    if let Some(v) = std::env::var_os("ADB_EXTERNAL_STORAGE") {
        // SAFETY: single-threaded (no runtime / worker threads exist yet).
        unsafe { std::env::set_var("EXTERNAL_STORAGE", v) };
    }

    // --- privileges (Bionic setuid/setgid/setcon are per-thread: do it BEFORE any thread exists)
    let ro_debuggable = bool_prop("ro.debuggable", false);
    // On a device the build decides (also for a manually started daemon); off-device: allowed.
    let debuggable =
        cli.debuggable.unwrap_or(if android_init || on_android { ro_debuggable } else { true });
    let mut is_root = unsafe { libc::geteuid() == 0 };
    let mut tim_auth_bypass = false;
    if android_init {
        if adbd::android_os::should_drop_privileges_sync() {
            if let Err(e) = adbd::android_os::drop_privileges_to_shell(ro_debuggable) {
                fatal(format!("failed to drop privileges to AID_SHELL: {e}"));
            }
            is_root = false;
            // AOSP trade-in mode (Android 15+), entered after the privilege drop.
            let in_recovery = cli.device_banner.as_deref() == Some("recovery");
            let tim_flag = cli.tim_seclabel.is_some() && !in_recovery;
            if adbd::tradeinmode::should_enter_tradeinmode(tim_flag) {
                adbd::tradeinmode::enter_tradeinmode(cli.tim_seclabel.as_deref().unwrap_or(""));
                tim_auth_bypass = true;
            } else if adbd::tradeinmode::is_in_tradein_evaluation_mode() {
                tim_auth_bypass = true;
            }
        } else {
            // AOSP enters the minijail (supplementary groups only) on the root path too.
            if let Err(e) = adbd::android_os::set_root_supplementary_groups() {
                fatal(format!("failed to set adbd supplementary groups: {e}"));
            }
            if let Some(ref label) = cli.root_seclabel
                && let Err(e) = adbd::android_os::apply_root_seclabel_or_reset(
                    label,
                    adbd::android_os::set_root_seclabel,
                    adbd::property::set_property_sync,
                )
            {
                fatal(format!("failed to switch to root_seclabel {label}: {e}"));
            }
        }
    }

    // --- authorized keys: files are re-read on every authentication (AOSP), so only validate
    // the explicitly requested file here.
    let mut authorized_key_files: Vec<PathBuf> = Vec::new();
    if let Some(ref path) = cli.auth_keys {
        if let Err(e) = AdbPublicKey::load_authorized_keys_file(path) {
            fatal(format!("cannot read {}: {e}", path.display()));
        }
        authorized_key_files.push(path.clone());
    }
    if android_init {
        authorized_key_files.extend(
            adbd::android_auth::ANDROID_ADB_KEY_PATHS
                .iter()
                .map(PathBuf::from),
        );
    }
    // Always include `--pair-keys-file` (or Android's `/data/misc/adb/adb_keys` when pairing
    // is enabled) in `authorized_key_files` so newly paired keys are dynamically reloaded
    // and can be revoked immediately by removing them from disk (C-08 / M-08).
    let pair_keys_file = cli.pair_keys_file.clone().or_else(|| {
        (cli.pair_port.is_some() && (android_init || on_android))
            .then(|| PathBuf::from("/data/misc/adb/adb_keys"))
    });
    if let Some(ref path) = pair_keys_file
        && !authorized_key_files.contains(path)
    {
        authorized_key_files.push(path.clone());
    }

    // --- authentication policy (fail closed)
    let auth_required = !tim_auth_bypass
        && (cli.require_auth
        || cli.auth_keys.is_some()
        || cli.tls
        || cli.pair_port.is_some()
        || (android_init
            && adbd::android_os::android_auth_required_sync(
                cli.device_banner.as_deref() == Some("recovery"),
            ))
        // A manually started daemon on a device is reachable by every local app: never run it
        // unauthenticated unless explicitly asked to.
        || (on_android && !android_init && !cli.insecure_no_auth));

    // --- TCP listener (AOSP `adbd_main`): `service.adb.listen_addrs`, else
    // `service.adb.tcp.port` / `persist.adb.tcp.port`, else 5555 when USB FunctionFS is absent.
    let ffs_present = std::path::Path::new("/dev/usb-ffs/adb/ep0").exists();
    // Under Android init (no explicit `--port`) the listeners are exactly AOSP's socket specs.
    let aosp_listen_addrs: Option<Vec<String>> = (android_init && cli.port.is_none()).then(|| {
        adbd::server::aosp_listen_addrs(
            prop("service.adb.listen_addrs").as_deref(),
            prop("service.adb.tcp.port").as_deref(),
            prop("persist.adb.tcp.port").as_deref(),
            ffs_present,
        )
    });
    let port = match cli.port {
        Some(p) => Some(p),
        None if android_init => None,
        None => Some(5555),
    };
    let bind_addr = if android_init && cli.addr == "127.0.0.1" {
        // AOSP `tcp:<port>` listens on all interfaces (dual-stack).
        "::".to_string()
    } else {
        cli.addr.clone()
    };
    if !android_init
        && port.is_some()
        && !is_loopback(&bind_addr)
        && !auth_required
        && !cli.insecure_no_auth
    {
        fatal(format!(
            "refusing to listen on non-loopback {bind_addr} without authentication \
             (use --auth-keys/--require-auth, or --insecure-no-auth to override)"
        ));
    }
    let bind_target = port.map(|p| {
        if bind_addr.contains(':') && !bind_addr.starts_with('[') {
            format!("[{bind_addr}]:{p}")
        } else {
            format!("{bind_addr}:{p}")
        }
    });

    let http_proxy_bind = cli.http_proxy.as_ref().map(|p| {
        if p.contains(':') {
            p.clone()
        } else {
            format!("127.0.0.1:{p}")
        }
    });
    if let Some(ref proxy_addr) = http_proxy_bind
        && !cli.insecure_no_auth
    {
        let host = extract_bind_host(proxy_addr).unwrap_or("");
        if !is_loopback(host) {
            fatal(format!(
                "refusing to bind unauthenticated --http-proxy on non-loopback {proxy_addr} \
                 (bind to 127.0.0.1:<port> / [::1]:<port>, or pass --insecure-no-auth to override)"
            ));
        }
    }

    let adbd_auth_socket = cli.adbd_auth_socket.clone().or_else(|| {
        android_init.then(|| PathBuf::from(adbd::android_auth::ADBD_AUTH_SOCKET_PATH))
    });
    let usb_ffs_path = cli
        .usb_ffs
        .clone()
        .or_else(|| android_init.then(|| PathBuf::from("/dev/usb-ffs/adb")));

    let defaults = DaemonConfig::default();
    let config = DaemonConfig {
        enable_delayed_ack: !cli.no_delayed_ack,
        device_banner: cli.device_banner.clone().unwrap_or_else(|| "device".into()),
        product_name: prop("ro.product.name").unwrap_or(defaults.product_name.clone()),
        product_model: cli
            .model
            .clone()
            .or_else(|| prop("ro.product.model"))
            .unwrap_or_else(|| "RustAdbDevice".to_string()),
        product_device: prop("ro.product.device").unwrap_or(defaults.product_device.clone()),
        http_proxy_bind,
        enable_http_proxy_service: cli.enable_http_proxy,
        http_proxy_policy: HttpProxyPolicy::default(),
        debuggable,
        is_root,
        auth_required,
        authorized_key_files,
        tls_enabled: cli.tls,
        adbd_auth_socket,
        usb_ffs_path,
        ..defaults
    };

    // Read & immediately scrub `ADBD_PAIR_PIN` while single-threaded so it never leaks
    // into `adb shell` / `abb` child environments (M-08).
    let env_pair_pin = std::env::var("ADBD_PAIR_PIN").ok().map(Zeroizing::new);
    // SAFETY: `prepare()` runs strictly before the Tokio runtime or any worker thread starts.
    unsafe { std::env::remove_var("ADBD_PAIR_PIN") };
    let pair_pin = cli
        .pair_pin
        .clone()
        .map(Zeroizing::new)
        .or(env_pair_pin)
        .or_else(|| {
            cli.pair_pin_file
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| Zeroizing::new(s.trim().to_string()))
        });

    // AOSP: every `tcp:<port>` listener has a `vsock:<port>` sibling.
    let vsock_port = port.filter(|_| android_init || cli.vsock).map(u32::from);
    PreparedRuntime {
        aosp_listen_addrs,
        android_init,
        vsock_port,
        config,
        bind_addr,
        bind_target,
        pair_pin,
        pair_keys_file,
    }
}

/// Logging setup. Filter precedence: `RUST_LOG`; else the AOSP trace setting
/// (`persist.adb.trace_mask` on Android, `$ADB_TRACE` elsewhere — `adb_trace.cpp`); else liblog's
/// `log.tag.adbd` (V/D → debug) on Android; else info.
///
/// Under Android init stderr is /dev/null, so we log to logcat (tag `adbd`) like AOSP, lazily
/// reconnecting if `logd` starts late or restarts (M-14). With a trace setting and a non-tty
/// stdout, AOSP `start_device_log` redirects stdout/stderr to `/data/adb/adb-<time>-<pid>`, which
/// receives everything while logcat only gets INFO and above.
fn init_logging() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let on_android = adbd::android_os::is_android();
    let trace_setting = if on_android {
        adbd::android_os::get_android_property_sync("persist.adb.trace_mask").unwrap_or_default()
    } else {
        std::env::var("ADB_TRACE").unwrap_or_default()
    };
    let trace = adbd::logging::parse_trace_mask(&trace_setting);
    let filter = || {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            if let Some(d) = adbd::logging::trace_mask_directives(trace.mask) {
                return EnvFilter::new(d);
            }
            let verbose = on_android
                && adbd::android_os::get_android_property_sync("log.tag.adbd")
                    .is_some_and(|v| matches!(v.as_str(), "V" | "D" | "VERBOSE" | "DEBUG"));
            EnvFilter::new(if verbose { "debug" } else { "info" })
        })
    };

    // "Don't open log file if no tracing, since this will block the crypto unmount of /data".
    // SAFETY: isatty has no preconditions.
    let device_log = !trace_setting.is_empty()
        && unsafe { libc::isatty(libc::STDOUT_FILENO) } == 0
        && start_device_log();

    let logd = (on_android && std::env::var_os("ADBD_LOG_STDERR").is_none())
        .then(|| adbd::logd::LogdWriter::connect_lazy("adbd"));
    let registry = tracing_subscriber::registry();
    match (logd, device_log) {
        (Some(w), true) => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .without_time()
                    .with_writer(w)
                    .with_filter(EnvFilter::new("info")),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(std::io::stderr)
                    .with_filter(filter()),
            )
            .init(),
        (Some(w), false) => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .without_time()
                    .with_writer(w)
                    .with_filter(filter()),
            )
            .init(),
        (None, _) => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(!device_log)
                    .with_writer(std::io::stderr)
                    .with_filter(filter()),
            )
            .init(),
    }
    for tag in &trace.unknown {
        tracing::error!("Unknown trace flag: {tag}");
    }
}

/// AOSP `start_device_log`: redirect stdout/stderr to `/data/adb/adb-<time>-<pid>` (0640).
fn start_device_log() -> bool {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(f) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(adbd::logging::device_log_file_name())
    else {
        return false;
    };
    // SAFETY: dup2 onto the standard descriptors while still single-threaded.
    unsafe {
        libc::dup2(f.as_raw_fd(), libc::STDOUT_FILENO);
        libc::dup2(f.as_raw_fd(), libc::STDERR_FILENO);
    }
    eprintln!("--- adb starting (pid {}) ---", std::process::id());
    true
}

fn main() {
    init_logging();

    // AOSP `getopt_long`: an unknown option prints a diagnostic and exits with status 1.
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 1 } else { 0 };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    if cli.version {
        println!("{AOSP_DAEMON_VERSION_LINE}");
        return;
    }
    if cli.logpostfsdata {
        tracing::error!("post-fs-data triggered");
        return;
    }
    adbd::android_os::set_mock_services(cli.mock_android_services);
    if let Some(ref names) = cli.getprop {
        println!("is_android={}", adbd::android_os::is_android());
        for n in names {
            println!("[{n}]: [{}]", adbd::android_os::get_android_property_sync(n).unwrap_or_default());
        }
        return;
    }
    // Single-threaded: privilege drop / setcon / property reads happen here.
    let prepared = prepare(&cli);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fatal(format!("failed to build tokio runtime: {e}")));
    if let Err(e) = runtime.block_on(async_main(cli, prepared)) {
        fatal(e);
    }
}

async fn async_main(
    cli: Cli,
    prepared: PreparedRuntime,
) -> Result<(), Box<dyn std::error::Error>> {
    let PreparedRuntime {
        aosp_listen_addrs,
        android_init,
        vsock_port,
        config,
        bind_addr,
        bind_target,
        pair_pin,
        pair_keys_file,
    } = prepared;
    let model = config.product_model.clone();
    let tls = config.tls_enabled;
    let auth_required = config.auth_required;
    let cli_allow_local_vsock = cli.allow_local_vsock;

    let (daemon, listener) = AdbDaemon::bind_optional(bind_target.as_deref(), config).await?;
    if android_init {
        // AOSP `watchdog::Initialize()` (after the privilege drop).
        adbd::watchdog::initialize();
    }
    if let Some(ref addrs) = aosp_listen_addrs
        && !addrs.is_empty()
    {
        // AOSP `setup_adb`: advertise `_adb._tcp` on the first spec with a port (else 5555),
        // then start one listener per spec (bind retried every second).
        let mdns_port = addrs
            .iter()
            .find_map(|a| adbd::server::listen_spec_port(a))
            .unwrap_or(5555);
        daemon.spawn_adb_tcp_mdns(mdns_port as u16);
        for addr in addrs {
            tracing::info!("adbd listening on {addr}");
            daemon.spawn_listen_spec(addr.clone(), cli.allow_local_vsock);
        }
    }
    let loopback_only = listener.is_some() && daemon.local_addr().ip().is_loopback();
    if !android_init
        && listener.is_some()
        && !loopback_only
        && !auth_required
        && !cli.insecure_no_auth
    {
        return Err(format!(
            "refusing to listen on non-loopback {} without authentication",
            daemon.local_addr()
        )
        .into());
    }
    // `read_device_guid_async` / `adb_txt_record_async` offload property I/O off Tokio workers (M-15).
    let instance = adbd::mdns::read_device_guid_async().await;
    let txt = adbd::mdns::adb_txt_record_async(model.clone()).await;
    let txt_props: Vec<(&str, &str)> = txt.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let mut mdns_adv = if cli.mdns && !loopback_only && listener.is_some() {
        let port = daemon.local_addr().port();
        let instance_clone = instance.clone();
        let txt_owned: Vec<(String, String)> = txt
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        tokio::task::spawn_blocking(move || match adbd::mdns::MdnsAdvertiser::new() {
            Ok(mut adv) => {
                let svc_type = if tls {
                    adbd::mdns::MDNS_ADB_TLS_CONNECT
                } else {
                    adbd::mdns::MDNS_ADB_LEGACY
                };
                let props: Vec<(&str, &str)> = txt_owned
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                if let Err(e) = adv.advertise(svc_type, &instance_clone, port, &props) {
                    tracing::warn!("mDNS advertise failed: {e}");
                }
                Some(adv)
            }
            Err(e) => {
                tracing::warn!("mDNS advertising unavailable: {e}");
                None
            }
        })
        .await
        .unwrap_or(None)
    } else {
        if cli.mdns {
            tracing::info!("mDNS disabled: adbd is bound to loopback or USB-only");
        }
        None
    };

    if let Some(pair_port) = cli.pair_port {
        let pair_addr = if bind_addr.contains(':') && !bind_addr.starts_with('[') {
            format!("[{bind_addr}]:{pair_port}")
        } else {
            format!("{bind_addr}:{pair_port}")
        };
        let pair_listener = tokio::net::TcpListener::bind(&pair_addr).await?;
        let actual_pair_port = pair_listener.local_addr()?.port();
        let mut mgr = adbd::PairingManager::with_authorized_keys(
            daemon.authorized_keys_handle(),
            // AOSP: the PeerInfo guid IS the mDNS instance name of the tls-connect service, which
            // is how a paired host recognises the device for auto-connect.
            instance.clone(),
        );
        if let Some(pin) = pair_pin {
            mgr.set_pin(pin.as_str()).await;
        }
        if let Some(path) = pair_keys_file {
            mgr = mgr.with_keys_file(path);
        }
        if let Some(ref mut adv) = mdns_adv {
            let _ = adv.advertise(
                adbd::mdns::MDNS_ADB_TLS_PAIRING,
                &instance,
                actual_pair_port,
                &txt_props,
            );
        }
        println!("* adbd pairing service on {pair_addr}");
        tokio::spawn(async move {
            if let Err(e) = adbd::run_pairing_service(pair_listener, mgr).await {
                tracing::error!("pairing service error: {e}");
            }
        });
    }

    match listener.as_ref() {
        Some(_) => println!("* adbd running on {}", daemon.local_addr()),
        None => println!("* adbd running (USB only; TCP disabled)"),
    }

    // Graceful shutdown on SIGINT/SIGTERM: drops mDNS records & listeners (unlinking sockets).
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let term = async move {
        sigterm.recv().await;
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();

    let vsock = async {
        match vsock_port {
            Some(p) => {
                if let Err(e) = daemon.serve_vsock(p, cli_allow_local_vsock).await {
                    // No vsock transport in this kernel: TCP/USB keep working (AOSP logs too).
                    tracing::info!("vsock listener unavailable: {e}");
                }
                std::future::pending::<()>().await
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        r = daemon.serve_optional(listener) => r?,
        _ = vsock => {}
        _ = tokio::signal::ctrl_c() => tracing::info!("adbd: SIGINT received, shutting down"),
        _ = term => tracing::info!("adbd: SIGTERM received, shutting down"),
    }
    if let Some(adv) = mdns_adv.take() {
        let _ = tokio::task::spawn_blocking(move || drop(adv)).await;
    }
    Ok(())
}

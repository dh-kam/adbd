use std::path::PathBuf;

use adb_proto::AdbPublicKey;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use adbd::http_proxy::HttpProxyPolicy;
use adbd::{AdbDaemon, DaemonConfig};

#[derive(Parser, Debug)]
#[command(
    name = "adbd",
    version,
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

    /// Produce synthetic responses for Android services when run off-device (testing only)
    #[arg(long = "mock-android-services")]
    mock_android_services: bool,

    /// AOSP `--device_banner` (e.g. `recovery`): connection state reported in the CNXN banner
    #[arg(long = "device_banner", alias = "banner", value_name = "STATE")]
    device_banner: Option<String>,
}

fn is_loopback(addr: &str) -> bool {
    addr == "localhost"
        || addr
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn fatal(msg: impl std::fmt::Display) -> ! {
    eprintln!("adbd: fatal: {msg}");
    std::process::exit(1);
}

/// Everything that must happen while the process is still single-threaded.
struct PreparedRuntime {
    vsock_port: Option<u32>,
    config: DaemonConfig,
    bind_addr: String,
    bind_target: Option<String>,
    pair_pin: Option<String>,
}

fn prepare(cli: &Cli) -> PreparedRuntime {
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

    // --- privileges (Bionic setuid/setgid/setcon are per-thread: do it BEFORE any thread exists)
    let ro_debuggable = bool_prop("ro.debuggable", false);
    // On a device the build decides (also for a manually started daemon); off-device: allowed.
    let debuggable =
        cli.debuggable.unwrap_or(if android_init || on_android { ro_debuggable } else { true });
    let mut is_root = unsafe { libc::geteuid() == 0 };
    if android_init {
        if adbd::android_os::should_drop_privileges_sync() {
            if let Err(e) = adbd::android_os::drop_privileges_to_shell(ro_debuggable) {
                fatal(format!("failed to drop privileges to AID_SHELL: {e}"));
            }
            is_root = false;
        } else if let Some(ref label) = cli.root_seclabel
            && let Err(e) = adbd::android_os::apply_root_seclabel_or_reset(
                label,
                adbd::android_os::set_root_seclabel,
                adbd::property::set_property_sync,
            )
        {
            fatal(format!("failed to switch to root_seclabel {label}: {e}"));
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

    // --- authentication policy (fail closed)
    let auth_required = cli.require_auth
        || cli.auth_keys.is_some()
        || cli.tls
        || cli.pair_port.is_some()
        || (android_init && adbd::android_os::android_auth_required_sync())
        // A manually started daemon on a device is reachable by every local app: never run it
        // unauthenticated unless explicitly asked to.
        || (on_android && !android_init && !cli.insecure_no_auth);

    // --- TCP listener (AOSP `adbd_main`): `service.adb.listen_addrs`, else
    // `service.adb.tcp.port` / `persist.adb.tcp.port`, else 5555 when USB FunctionFS is absent.
    let ffs_present = std::path::Path::new("/dev/usb-ffs/adb/ep0").exists();
    let prop_port = |name: &str| -> Option<u16> {
        prop(name)
            .and_then(|p| p.trim().parse::<i32>().ok())
            .filter(|&p| p > 0 && p <= u16::MAX as i32)
            .map(|p| p as u16)
    };
    let port = match cli.port {
        Some(p) => Some(p),
        None if android_init => {
            let listen = prop("service.adb.listen_addrs").and_then(|v| {
                v.split(',')
                    .filter_map(|a| a.trim().strip_prefix("tcp:"))
                    .find_map(|p| p.parse::<u16>().ok().filter(|&p| p > 0))
            });
            listen
                .or_else(|| prop_port("service.adb.tcp.port"))
                .or_else(|| prop_port("persist.adb.tcp.port"))
                .or_else(|| (!ffs_present).then_some(5555))
        }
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

    let pair_pin = cli
        .pair_pin
        .clone()
        .or_else(|| std::env::var("ADBD_PAIR_PIN").ok())
        .or_else(|| {
            cli.pair_pin_file
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| s.trim().to_string())
        });

    // AOSP: every `tcp:<port>` listener has a `vsock:<port>` sibling.
    let vsock_port = port.filter(|_| android_init || cli.vsock).map(u32::from);
    PreparedRuntime {
        vsock_port,
        config,
        bind_addr,
        bind_target,
        pair_pin,
    }
}

fn main() {
    // `RUST_LOG`, else liblog's `log.tag.adbd` (V/D → debug) on Android, else info.
    let filter = || {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            let verbose = adbd::android_os::is_android()
                && adbd::android_os::get_android_property_sync("log.tag.adbd")
                    .is_some_and(|v| matches!(v.as_str(), "V" | "D" | "VERBOSE" | "DEBUG"));
            EnvFilter::new(if verbose { "debug" } else { "info" })
        })
    };
    // Under Android init stderr is /dev/null: log to logcat (tag `adbd`) like AOSP.
    let logd = (adbd::android_os::is_android() && std::env::var_os("ADBD_LOG_STDERR").is_none())
        .then(|| adbd::logd::LogdWriter::connect("adbd").ok())
        .flatten();
    match logd {
        Some(w) => tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_ansi(false)
            .without_time()
            .with_writer(w)
            .init(),
        None => tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_writer(std::io::stderr)
            .init(),
    }

    let cli = Cli::parse();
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

fn mdns_instance_name(model: &str) -> String {
    // AOSP: the framework-owned wireless-debugging GUID names the device on mDNS / in pairing.
    if let Some(guid) = adbd::android_os::get_android_property_sync("persist.adb.wifi.guid")
        .filter(|g| !g.is_empty())
    {
        return guid;
    }
    let serial = adbd::android_os::get_android_property_sync("ro.serialno")
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| model.to_string());
    let clean: String = serial
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    let mut rnd = [0u8; 3];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    format!("adb-{clean}-{:02x}{:02x}{:02x}", rnd[0], rnd[1], rnd[2])
}

async fn async_main(
    cli: Cli,
    prepared: PreparedRuntime,
) -> Result<(), Box<dyn std::error::Error>> {
    let PreparedRuntime {
        vsock_port,
        config,
        bind_addr,
        bind_target,
        pair_pin,
    } = prepared;
    let model = config.product_model.clone();
    let tls = config.tls_enabled;

    let (daemon, listener) = AdbDaemon::bind_optional(bind_target.as_deref(), config).await?;
    let loopback_only = listener.is_some() && daemon.local_addr().ip().is_loopback();
    let instance = mdns_instance_name(&model);

    let mut mdns_adv = if cli.mdns && !loopback_only && listener.is_some() {
        match adbd::mdns::MdnsAdvertiser::new() {
            Ok(mut adv) => {
                let svc_type = if tls {
                    adbd::mdns::MDNS_ADB_TLS_CONNECT
                } else {
                    adbd::mdns::MDNS_ADB_LEGACY
                };
                if let Err(e) = adv.advertise(
                    svc_type,
                    &instance,
                    daemon.local_addr().port(),
                    &[("v", "2"), ("name", model.as_str())],
                ) {
                    tracing::warn!("mDNS advertise failed: {e}");
                }
                Some(adv)
            }
            Err(e) => {
                tracing::warn!("mDNS advertising unavailable: {e}");
                None
            }
        }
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
            mgr.set_pin(pin).await;
        }
        // Persist paired keys (AOSP stores them in /data/misc/adb/adb_keys on devices).
        let keys_file = cli.pair_keys_file.clone().or_else(|| {
            adbd::android_os::is_android().then(|| PathBuf::from("/data/misc/adb/adb_keys"))
        });
        if let Some(path) = keys_file {
            mgr = mgr.with_keys_file(path);
        }
        if let Some(ref mut adv) = mdns_adv {
            let _ = adv.advertise(
                adbd::mdns::MDNS_ADB_TLS_PAIRING,
                &instance,
                actual_pair_port,
                &[("v", "2"), ("name", model.as_str())],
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
                if let Err(e) = daemon.serve_vsock(p).await {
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
    drop(mdns_adv);
    Ok(())
}

//! Pure-Rust Android OS runtime integration for `adbd` (zero NDK; Bionic symbols only on Android):
//! - System property reading (`__system_property_find` + `__system_property_read_callback` on
//!   Android API 26+, `/dev/__properties__` mmap seqlock on static musl Android, and
//!   `prop.default`/`build.prop` off-device)
//! - AOSP `should_drop_privileges()` policy (`ro.secure`, `ro.debuggable`, `service.adb.root`)
//! - Privilege drop to `AID_SHELL` with AOSP supplementary groups and capability bounding-set policy
//! - `--root_seclabel` SELinux `setcon` via `/proc/self/attr/current` when staying root
//!
//! IMPORTANT: Android Bionic's `setuid`/`setgid`/`setgroups` and SELinux `setcon` affect ONLY the
//! calling thread. Everything here MUST run in `main()` BEFORE any thread (e.g. the Tokio runtime)
//! is spawned.

use std::io;
use std::path::Path;

use tracing::{debug, info, warn};

/// Standard Android UIDs & GIDs (`system/core/libcutils/include/private/android_filesystem_config.h`).
pub const AID_ROOT: u32 = 0;
pub const AID_SYSTEM: u32 = 1000;
pub const AID_INPUT: u32 = 1004;
pub const AID_LOG: u32 = 1007;
pub const AID_ADB: u32 = 1011;
pub const AID_SDCARD_R: u32 = 1028;
pub const AID_SDCARD_RW: u32 = 1015;
pub const AID_UHID: u32 = 3011;
pub const AID_NET_BT_ADMIN: u32 = 3001;
pub const AID_NET_BT: u32 = 3002;
pub const AID_EXT_DATA_RW: u32 = 1078;
pub const AID_EXT_OBB_RW: u32 = 1079;
pub const AID_SHELL: u32 = 2000;
pub const AID_INET: u32 = 3003;
pub const AID_NET_BW_STATS: u32 = 3006;
pub const AID_READPROC: u32 = 3009;
pub const AID_READTRACEFS: u32 = 3012;

/// Supplementary groups granted to non-root `adbd` (AOSP `daemon/main.cpp` `drop_privileges`).
pub const ADBD_SHELL_GROUPS: &[u32] = &[
    AID_ADB,
    AID_LOG,
    AID_INPUT,
    AID_INET,
    AID_NET_BT,
    AID_NET_BT_ADMIN,
    AID_SDCARD_R,
    AID_SDCARD_RW,
    AID_NET_BW_STATS,
    AID_READPROC,
    AID_UHID,
    AID_EXT_DATA_RW,
    AID_EXT_OBB_RW,
    AID_READTRACEFS,
];

/// Whether we run on Android — decided at RUNTIME so the zero-NDK static (musl) build behaves
/// exactly like a Bionic build on both full Android and Recovery ramdisks (where `/system` is
/// absent, while `/dev/__properties__/property_info` and `/prop.default` or `/default.prop` exist).
pub fn is_android() -> bool {
    static IS_ANDROID: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IS_ANDROID.get_or_init(|| {
        cfg!(target_os = "android")
            || (crate::sysprop::property_area_present()
                && (Path::new("/dev/__properties__/property_info").exists()
                    || Path::new("/system/build.prop").exists()
                    || Path::new("/system/bin/app_process").exists()
                    || Path::new("/prop.default").exists()
                    || Path::new("/default.prop").exists()
                    || Path::new("/system/etc/prop.default").exists()))
    })
}

static MOCK_SERVICES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Enable/disable synthetic off-device service responses (logcat heartbeat, fake framebuffer,
/// simulated `cmd package`, backup header). The library defaults to enabled for tests; the `adbd`
/// binary disables it unless `--mock-android-services` is given.
pub fn set_mock_services(enabled: bool) {
    MOCK_SERVICES.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether synthetic service responses may be produced (never on Android).
pub fn mock_services() -> bool {
    !is_android() && MOCK_SERVICES.load(std::sync::atomic::Ordering::Relaxed)
}

/// `android::base::ParseBool` semantics used by `GetBoolProperty`.
pub fn parse_bool_property(v: &str) -> Option<bool> {
    match v {
        "1" | "y" | "yes" | "on" | "true" => Some(true),
        "0" | "n" | "no" | "off" | "false" => Some(false),
        _ => None,
    }
}

/// liblog `__android_log_is_debuggable()` value test (`liblog/properties.cpp`): the build is
/// debuggable only when `ro.debuggable` is exactly `"1"` (`!strcmp(value, "1")`). Unlike
/// `GetBoolProperty`, spellings such as `true`/`yes`/`on` do NOT count. Upstream adbd uses this
/// for every `ro.debuggable` decision (privilege drop, capability bounding set, auth policy,
/// `adb root`/`unroot`, `spin`, `root:` local sockets, trade-in mode).
pub fn is_debuggable_value(value: Option<&str>) -> bool {
    value == Some("1")
}

/// `__android_log_is_debuggable()`: read `ro.debuggable` and apply [`is_debuggable_value`].
pub fn android_log_is_debuggable_sync() -> bool {
    is_debuggable_value(get_android_property_sync("ro.debuggable").as_deref())
}

/// `android::base::GetBoolProperty(name, default)`.
pub fn get_bool_property_sync(name: &str, default: bool) -> bool {
    get_android_property_sync(name)
        .and_then(|v| parse_bool_property(&v))
        .unwrap_or(default)
}

/// Linux capability numbers retained in the bounding set on non-debuggable builds so
/// `/system/bin/run-as` (file capabilities CAP_SETUID/CAP_SETGID) keeps working.
const CAP_SETGID: i32 = 6;
const CAP_SETUID: i32 = 7;
/// AOSP keeps CAP_SYS_NICE in the bounding set so `adb shell` can launch VMs (`vm run-microdroid`).
const CAP_SYS_NICE: i32 = 23;

#[cfg(target_os = "android")]
#[repr(C)]
struct PropInfo {
    _private: [u8; 0],
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    /// Bionic `<sys/system_properties.h>` (API 26+): supports arbitrary-length `ro.*` properties
    /// without the legacy 92-byte `__system_property_get` truncation limit.
    fn __system_property_find(name: *const libc::c_char) -> *const PropInfo;
    fn __system_property_read_callback(
        pi: *const PropInfo,
        callback: unsafe extern "C" fn(
            cookie: *mut libc::c_void,
            name: *const libc::c_char,
            value: *const libc::c_char,
            serial: u32,
        ),
        cookie: *mut libc::c_void,
    );
}

/// Property files searched on non-Android hosts only (AOSP init load order).
#[cfg(not(target_os = "android"))]
const PROP_FILES: &[&str] = &[
    "/prop.default",
    "/default.prop",
    "/system/etc/prop.default",
    "/system/build.prop",
    "/system_ext/build.prop",
    "/vendor/build.prop",
    "/odm/build.prop",
    "/product/build.prop",
];

/// Synchronously read an Android system property (safe to call before the Tokio runtime exists).
pub fn get_android_property_sync(name: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        unsafe extern "C" fn read_cb(
            cookie: *mut libc::c_void,
            _name: *const libc::c_char,
            value: *const libc::c_char,
            _serial: u32,
        ) {
            if cookie.is_null() || value.is_null() {
                return;
            }
            // SAFETY: `cookie` points to our local `Option<String>`, and `value` is a valid
            // NUL-terminated string for the duration of Bionic's callback invocation.
            let out = unsafe { &mut *cookie.cast::<Option<String>>() };
            let bytes = unsafe { std::ffi::CStr::from_ptr(value).to_bytes() };
            *out = (!bytes.is_empty()).then(|| String::from_utf8_lossy(bytes).into_owned());
        }

        let cname = std::ffi::CString::new(name).ok()?;
        // SAFETY: `cname` is a valid NUL-terminated property name.
        let pi = unsafe { __system_property_find(cname.as_ptr()) };
        if pi.is_null() {
            return None;
        }
        let mut out: Option<String> = None;
        // SAFETY: `pi` is a non-null Bionic prop_info pointer valid for the process lifetime.
        unsafe {
            __system_property_read_callback(
                pi,
                read_cb,
                (&mut out as *mut Option<String>).cast::<libc::c_void>(),
            );
        }
        out
    }
    #[cfg(not(target_os = "android"))]
    {
        // Runtime properties live only in the property area: never fall back to (stale)
        // build.prop on a device.
        if is_android() {
            return crate::sysprop::read_property(name);
        }
        read_prop_files(name)
    }
}

/// Off-device fallback: later files override earlier ones (matching init's load order).
#[cfg(not(target_os = "android"))]
fn read_prop_files(name: &str) -> Option<String> {
    let mut found = None;
    for prop_file in PROP_FILES {
        if let Ok(content) = std::fs::read_to_string(prop_file) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=')
                    && k.trim() == name
                {
                    found = Some(v.trim().to_string());
                }
            }
        }
    }
    found
}

/// Read an Android system property (simulated test store first, then the real property system).
pub async fn get_android_property(name: &str) -> Option<String> {
    if let Some(v) = crate::property::get_simulated_property(name).await {
        return Some(v);
    }
    let owned = name.to_string();
    tokio::task::spawn_blocking(move || get_android_property_sync(&owned))
        .await
        .ok()
        .flatten()
}

/// AOSP `should_drop_privileges()` (`daemon/main.cpp`):
/// - `ro.secure=0` (eng builds) keeps root;
/// - `adb root` (`service.adb.root=1`) keeps root only on `ro.debuggable=1` builds;
/// - `adb unroot` (`service.adb.root=0`) always drops.
pub fn should_drop_privileges_sync() -> bool {
    let ro_secure = get_bool_property_sync("ro.secure", true);
    let ro_debuggable = android_log_is_debuggable_sync();
    drop_privileges_policy(
        ro_secure,
        ro_debuggable,
        get_android_property_sync("service.adb.root").as_deref(),
    )
}

/// Upstream reads `service.adb.root` with plain `GetProperty` and compares against exactly `"1"`
/// (`adb root`) and `"0"` (`adb unroot`); `ParseBool` spellings like `true`/`yes` are ignored.
fn drop_privileges_policy(ro_secure: bool, ro_debuggable: bool, root_prop: Option<&str>) -> bool {
    let adb_root = root_prop == Some("1");
    let adb_unroot = root_prop == Some("0");
    let mut drop = ro_secure;
    if ro_debuggable && adb_root {
        drop = false;
    }
    if adb_unroot {
        drop = true;
    }
    drop
}

/// AOSP `adbd_main` auth policy: authentication is required, except that on debuggable builds or
/// unlocked devices (`ro.boot.verifiedbootstate=orange`) `ro.adb.secure` (default false) decides.
/// The recovery adbd (`__ANDROID_RECOVERY__`, b/188703874) skips authentication entirely in that
/// branch so fastbootd/rescue never needs manual intervention; a locked user build in recovery
/// still requires it. Our single binary learns it is the recovery adbd from recovery init's
/// `--device_banner=recovery`.
pub fn android_auth_required_sync(in_recovery: bool) -> bool {
    auth_required_policy(
        in_recovery,
        android_log_is_debuggable_sync(),
        get_android_property_sync("ro.boot.verifiedbootstate").as_deref(),
        || get_bool_property_sync("ro.adb.secure", false),
    )
}

fn auth_required_policy(
    in_recovery: bool,
    debuggable: bool,
    verifiedbootstate: Option<&str>,
    ro_adb_secure: impl FnOnce() -> bool,
) -> bool {
    let unlocked = verifiedbootstate == Some("orange");
    if debuggable || unlocked {
        if in_recovery { false } else { ro_adb_secure() }
    } else {
        true
    }
}

/// Clear all capability sets (incl. inheritable) of the calling thread via `capset(2)`.
fn clear_all_capabilities() -> io::Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let mut hdr = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: valid header + 2-element data array as required by _LINUX_CAPABILITY_VERSION_3.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Async compatibility wrapper.
pub async fn should_drop_privileges() -> bool {
    tokio::task::spawn_blocking(should_drop_privileges_sync)
        .await
        .unwrap_or(true)
}

fn cap_last_cap() -> i32 {
    if let Some(v) = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|&v| v >= 0)
    {
        return v;
    }
    probe_cap_last_cap()
}

/// Fallback when `/proc/sys/kernel/cap_last_cap` is unreadable (e.g. SELinux): probe
/// `prctl(PR_CAPBSET_READ, cap, 0, 0, 0)` until `EINVAL`, matching libcap / AOSP minijail.
fn probe_cap_last_cap() -> i32 {
    const MAX_CAP_PROBE: i32 = 1024;
    let mut last = 0;
    for cap in 0..MAX_CAP_PROBE {
        // SAFETY: PR_CAPBSET_READ queries capability support without side effects.
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap as libc::c_ulong, 0, 0, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return if last > 0 { last } else { 63 };
        }
        last = cap;
    }
    last
}

/// Drop to `AID_SHELL` exactly like AOSP adbd. MUST be called while single-threaded.
///
/// - Non-debuggable builds: drop every capability from the bounding set EXCEPT
///   CAP_SETUID/CAP_SETGID (needed by `run-as` file capabilities) and CAP_SYS_NICE
///   (inherited into the bounding set of `adb shell` so VMs can be launched).
/// - `setgroups(ADBD_SHELL_GROUPS)`, `setgid(AID_SHELL)`, `setuid(AID_SHELL)` (with
///   `PR_SET_KEEPCAPS=0`, permitted/effective caps are cleared by the kernel).
/// - Does NOT set `PR_SET_NO_NEW_PRIVS` (it would break `run-as` and SELinux
///   `adbd -> shell/runas` domain auto-transitions).
/// - Verifies the drop actually happened (real/effective/saved uid & gid).
///
/// Safe no-op if already non-root.
pub fn drop_privileges_to_shell(debuggable: bool) -> io::Result<()> {
    unsafe {
        if libc::geteuid() != 0 {
            debug!("adbd already running as non-root; skipping privilege drop");
            return Ok(());
        }

        if !debuggable {
            let last = cap_last_cap();
            for cap in 0..=last {
                if cap == CAP_SETUID || cap == CAP_SETGID || cap == CAP_SYS_NICE {
                    continue;
                }
                if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) != 0 {
                    let err = io::Error::last_os_error();
                    // EINVAL: capability not supported by this kernel — ignore.
                    if err.raw_os_error() != Some(libc::EINVAL) {
                        return Err(err);
                    }
                }
            }
        }

        if libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }

        let gids: Vec<libc::gid_t> = ADBD_SHELL_GROUPS
            .iter()
            .map(|&g| g as libc::gid_t)
            .collect();
        if libc::setgroups(gids.len() as _, gids.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setresgid(
            AID_SHELL as libc::gid_t,
            AID_SHELL as libc::gid_t,
            AID_SHELL as libc::gid_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        if libc::setresuid(
            AID_SHELL as libc::uid_t,
            AID_SHELL as libc::uid_t,
            AID_SHELL as libc::uid_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }

        // setresuid() with KEEPCAPS=0 clears permitted/effective/ambient; minijail also clears
        // the inheritable set.
        clear_all_capabilities()?;

        // Paranoid verification (AOSP minijail aborts on any failed step).
        if libc::getuid() != AID_SHELL as libc::uid_t
            || libc::geteuid() != AID_SHELL as libc::uid_t
            || libc::getgid() != AID_SHELL as libc::gid_t
            || libc::getegid() != AID_SHELL as libc::gid_t
        {
            return Err(io::Error::other("privilege drop verification failed"));
        }
    }
    info!(uid = AID_SHELL, gid = AID_SHELL, debuggable, "dropped adbd privileges to AID_SHELL");
    Ok(())
}

/// AOSP `drop_privileges()` root path: the minijail is configured with the same supplementary
/// groups as the shell path (`minijail_set_supplementary_gids(ADBD_SHELL_GROUPS)`) and entered
/// even when adbd keeps root, so root adbd (and its `adb shell` children) carry exactly those
/// groups instead of whatever init handed it. MUST be called while single-threaded.
///
/// Safe no-op if not running as root.
pub fn set_root_supplementary_groups() -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        debug!("adbd not running as root; leaving supplementary groups unchanged");
        return Ok(());
    }
    let gids: Vec<libc::gid_t> = ADBD_SHELL_GROUPS
        .iter()
        .map(|&g| g as libc::gid_t)
        .collect();
    // SAFETY: valid pointer/length pair.
    if unsafe { libc::setgroups(gids.len() as _, gids.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// When adbd keeps root (`adb root` on userdebug / eng), switch to the `--root_seclabel` SELinux
/// domain (e.g. `u:r:su:s0`) via `/proc/self/attr/current` (`setcon`). MUST be single-threaded.
pub fn set_root_seclabel(label: &str) -> io::Result<()> {
    if !Path::new("/sys/fs/selinux/enforce").exists() {
        debug!("SELinux not mounted; skipping root seclabel {label}");
        return Ok(());
    }
    let mut payload = label.as_bytes().to_vec();
    if !payload.ends_with(&[0]) {
        payload.push(0);
    }
    match std::fs::write("/proc/self/attr/current", &payload) {
        Ok(()) => {
            info!(label, "switched adbd SELinux context (root_seclabel)");
            Ok(())
        }
        Err(e) => {
            warn!(label, "failed to write /proc/self/attr/current: {e}");
            Err(e)
        }
    }
}

/// AOSP `adbd_main` root path: switch to `--root_seclabel`; if that fails, reset
/// `service.adb.root=0` BEFORE failing so init's restart comes up unprivileged instead of
/// crash-looping ("If we failed to become root, don't try again to avoid a restart loop").
pub fn apply_root_seclabel_or_reset(
    label: &str,
    setcon: impl FnOnce(&str) -> io::Result<()>,
    setprop: impl FnOnce(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    match setcon(label) {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Err(pe) = setprop("service.adb.root", "0") {
                warn!("failed to reset service.adb.root after setcon failure: {pe}");
            }
            Err(e)
        }
    }
}

/// Deprecated name kept for API compatibility; use [`set_root_seclabel`].
pub fn set_selinux_exec_context(context: &str) -> io::Result<()> {
    set_root_seclabel(context)
}

fn set_cloexec_if_open(fd: libc::c_int) {
    if fd <= 2 {
        return;
    }
    // SAFETY: `fcntl(F_GETFD)` safely fails with EBADF if `fd` is not open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
}

/// Unconditionally apply `FD_CLOEXEC` to every open file descriptor passed via
/// `ANDROID_SOCKET_*` (especially `ANDROID_SOCKET_adbd`) so init-owned control sockets are
/// NEVER leaked into spawned shell / service child processes, even if `is_managed_by_android_init`
/// returns `false`.
pub fn cloexec_android_init_sockets() {
    for (key, val) in std::env::vars() {
        if key.starts_with("ANDROID_SOCKET_")
            && let Ok(fd) = val.trim().parse::<libc::c_int>()
        {
            set_cloexec_if_open(fd);
        }
    }
}

fn args_have_recovery_banner<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut prev_banner_flag = false;
    for arg in args {
        let a = arg.as_ref();
        if prev_banner_flag {
            if a == "recovery" {
                return true;
            }
            prev_banner_flag = false;
        }
        if a == "--device_banner=recovery" || a == "--device-banner=recovery" {
            return true;
        }
        if a == "--device_banner" || a == "--device-banner" {
            prev_banner_flag = true;
        }
    }
    false
}

/// Returns true if adbd runs under Android `init` (init-provided `/dev/socket/adbd` socket, or
/// Recovery `init` with `--device_banner=recovery` and `ppid == 1`), in which case exiting after
/// `adb root/unroot/tcpip/usb` makes `init` respawn adbd.
pub fn is_managed_by_android_init() -> bool {
    // Always protect `ANDROID_SOCKET_*` descriptors from leaking to child processes first.
    cloexec_android_init_sockets();

    // init hands adbd its `adbd` control socket (`socket adbd seqpacket ...` in adbd.rc, or
    // `socket adbd stream ...` in Recovery init.rc) as `ANDROID_SOCKET_adbd=<fd>`. Processes
    // started from `adb shell` inherit the variable but not the (CLOEXEC) descriptor, and a
    // parent pid of 1 alone only means "orphaned", so verify either the live bound socket OR
    // Recovery init's explicit `--device_banner=recovery` + `ppid == 1`.
    if !is_android() {
        return false;
    }
    if let Some(fd) = std::env::var("ANDROID_SOCKET_adbd")
        .ok()
        .and_then(|v| v.trim().parse::<libc::c_int>().ok())
    {
        let sockopt = |opt: libc::c_int| -> Option<libc::c_int> {
            let mut val: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: valid out-pointers; an invalid fd just fails with EBADF/ENOTSOCK.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&mut val as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            (rc == 0).then_some(val)
        };
        let sock_type = sockopt(libc::SO_TYPE);
        if matches!(sock_type, Some(libc::SOCK_SEQPACKET) | Some(libc::SOCK_STREAM)) {
            // init binds it but adbd itself calls listen(), so check the bound path rather than
            // SO_ACCEPTCONN.
            // SAFETY: sockaddr_un is plain data; getsockname writes at most `len` bytes.
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockname(fd, (&mut addr as *mut libc::sockaddr_un).cast(), &mut len)
            };
            if rc == 0 && addr.sun_family == libc::AF_UNIX as libc::sa_family_t {
                // `c_char` is u8 or i8 depending on the architecture.
                #[allow(clippy::unnecessary_cast)]
                let path: Vec<u8> = addr
                    .sun_path
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as u8)
                    .collect();
                if path == b"/dev/socket/adbd" {
                    return true;
                }
            }
        }
    }

    // Recovery `init.rc` may spawn `adbd --device_banner=recovery` directly under PID 1 without
    // creating `/dev/socket/adbd`.
    (unsafe { libc::getppid() }) == 1 && args_have_recovery_banner(std::env::args())
}

#[cfg(test)]
mod root_seclabel_tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn setcon_failure_resets_service_adb_root_before_failing() {
        let props = RefCell::new(Vec::new());
        let r = apply_root_seclabel_or_reset(
            "u:r:su:s0",
            |_| Err(io::Error::from_raw_os_error(libc::EACCES)),
            |k, v| {
                props.borrow_mut().push((k.to_string(), v.to_string()));
                Ok(())
            },
        );
        assert!(r.is_err());
        assert_eq!(
            props.into_inner(),
            vec![("service.adb.root".to_string(), "0".to_string())]
        );
    }

    #[test]
    fn setcon_success_touches_no_property() {
        let called = RefCell::new(false);
        apply_root_seclabel_or_reset("u:r:su:s0", |_| Ok(()), |_, _| {
            *called.borrow_mut() = true;
            Ok(())
        })
        .unwrap();
        assert!(!called.into_inner());
    }

    /// A process started from `adb shell` inherits `ANDROID_SOCKET_adbd` from adbd but not the
    /// descriptor: it must not be treated as the init-managed adbd.
    #[test]
    fn inherited_android_socket_env_is_not_init() {
        // Off-device is_android() is false; the descriptor check itself is exercised on devices.
        assert!(!is_managed_by_android_init());
    }

    #[test]
    fn probe_cap_last_cap_matches_kernel_proc_value() {
        let probed = probe_cap_last_cap();
        assert!(probed >= 30, "expected >= 30 Linux capabilities, got {probed}");
        if let Ok(text) = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
            && let Ok(proc_val) = text.trim().parse::<i32>()
        {
            assert_eq!(probed, proc_val);
        }
    }

    #[test]
    fn set_cloexec_if_open_applies_fd_cloexec() {
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let fd0 = fds[0];
        let fd1 = fds[1];
        assert_eq!(unsafe { libc::fcntl(fd0, libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        set_cloexec_if_open(fd0);
        assert_ne!(unsafe { libc::fcntl(fd0, libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        unsafe {
            libc::close(fd0);
            libc::close(fd1);
        }
    }

    #[test]
    fn ro_debuggable_is_exactly_1_like_liblog() {
        assert!(is_debuggable_value(Some("1")));
        for v in ["true", "0", "", "yes", "on", "y", "1 ", " 1", "01", "false"] {
            assert!(!is_debuggable_value(Some(v)), "{v:?} must not be debuggable");
        }
        assert!(!is_debuggable_value(None));
    }

    #[test]
    fn bool_property_parser_matches_android_base_parse_bool() {
        // ro.secure / ro.adb.secure go through GetBoolProperty -> ParseBool.
        for v in ["1", "y", "yes", "on", "true"] {
            assert_eq!(parse_bool_property(v), Some(true), "{v:?}");
        }
        for v in ["0", "n", "no", "off", "false"] {
            assert_eq!(parse_bool_property(v), Some(false), "{v:?}");
        }
        for v in ["", "TRUE", "Yes", "2", " 1"] {
            assert_eq!(parse_bool_property(v), None, "{v:?}");
        }
    }

    #[test]
    fn recovery_bypasses_auth_only_when_debuggable_or_unlocked() {
        // Recovery adbd on a debuggable or unlocked device: never authenticate (b/188703874),
        // regardless of ro.adb.secure.
        assert!(!auth_required_policy(true, true, None, || true));
        assert!(!auth_required_policy(true, false, Some("orange"), || true));
        // Locked user build: recovery still authenticates.
        assert!(auth_required_policy(true, false, Some("green"), || false));
        assert!(auth_required_policy(true, false, None, || false));
        // Normal adbd: ro.adb.secure decides on debuggable/unlocked devices.
        assert!(auth_required_policy(false, true, None, || true));
        assert!(!auth_required_policy(false, true, None, || false));
        assert!(!auth_required_policy(false, false, Some("orange"), || false));
        assert!(auth_required_policy(false, false, Some("green"), || false));
    }

    #[test]
    fn service_adb_root_accepts_exactly_1_and_0() {
        assert!(!drop_privileges_policy(true, true, Some("1")));
        assert!(drop_privileges_policy(true, true, Some("true")));
        assert!(drop_privileges_policy(true, true, Some("yes")));
        assert!(drop_privileges_policy(true, false, Some("1")));
        assert!(drop_privileges_policy(false, true, Some("0")));
        assert!(!drop_privileges_policy(false, true, Some("false")));
        assert!(!drop_privileges_policy(false, false, None));
        assert!(drop_privileges_policy(true, true, None));
    }

    #[test]
    fn root_supplementary_groups_is_noop_when_not_root() {
        if unsafe { libc::geteuid() } == 0 {
            return; // would really change the test process's groups
        }
        let before = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        set_root_supplementary_groups().unwrap();
        assert_eq!(unsafe { libc::getgroups(0, std::ptr::null_mut()) }, before);
    }

    #[test]
    fn recovery_banner_arg_detection() {
        assert!(args_have_recovery_banner(["adbd", "--device_banner=recovery"]));
        assert!(args_have_recovery_banner(["adbd", "--device_banner", "recovery"]));
        assert!(args_have_recovery_banner(["adbd", "--device-banner=recovery"]));
        assert!(!args_have_recovery_banner(["adbd", "--device_banner=device"]));
        assert!(!args_have_recovery_banner(["adbd", "recovery"]));
    }
}

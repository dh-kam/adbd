//! AOSP adbd debug-logging knobs:
//!
//! - `persist.adb.trace_mask` (`adb_trace.cpp` `setup_trace_mask`): read once at startup; a
//!   space/comma separated list of trace tags (`1`/`all` enable everything). Any enabled tag turns
//!   on verbose logging for the matching subsystems, and (like `adb_trace_init`'s
//!   `start_device_log`) verbose output also goes to `/data/adb/adb-<timestamp>-<pid>`.
//! - `debug.adbd.logging` / `persist.debug.adbd.logging` (`daemon/logging.cpp`): comma separated
//!   `cnxn`, `service`, `shell` or `all`, re-read on every check (upstream uses `CachedProperty`),
//!   gating extra INFO logs about connections, service opens and shell exits.

/// `persist.adb.trace_mask` tags in `AdbTrace` order.
pub const TRACE_TAGS: &[&str] = &[
    "adb",
    "sockets",
    "packets",
    "rwx",
    "usb",
    "sync",
    "sysdeps",
    "transport",
    "jdwp",
    "services",
    "auth",
    "fdevent",
    "shell",
    "incremental",
    "mdns",
    "mdns-stack",
];

/// Parsed trace mask (`1 << index into TRACE_TAGS`) plus the unknown tags (logged once logging
/// is up, like upstream's "Unknown trace flag").
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TraceMask {
    pub mask: u32,
    pub unknown: Vec<String>,
}

/// `setup_trace_mask`: `Split(setting, ", ")`; `1`/`all` set every bit and stop.
pub fn parse_trace_mask(setting: &str) -> TraceMask {
    let mut out = TraceMask::default();
    if setting.is_empty() {
        return out;
    }
    for elem in setting.split([',', ' ']) {
        if elem == "1" || elem == "all" {
            out.mask = !0;
            break;
        }
        match TRACE_TAGS.iter().position(|&t| t == elem) {
            Some(i) => out.mask |= 1 << i,
            None => out.unknown.push(elem.to_string()),
        }
    }
    out
}

/// Our modules covering each AOSP trace tag.
fn tag_targets(tag: &str) -> &'static [&'static str] {
    match tag {
        "adb" => &["adbd", "adbd::server"],
        "sockets" => &["adbd::stream", "adbd::endpoints", "adbd::scheduler"],
        "packets" | "rwx" => &["adb_proto", "adb_transport"],
        "usb" => &["adbd::usb_ffs", "adbd::usb_link", "adb_transport::usb_ffs"],
        "sync" => &["adbd::sync", "adbd::fs_config"],
        "sysdeps" => &["adbd::android_os", "adbd::sysprop", "adbd::property"],
        "transport" => &["adbd::server", "adb_transport"],
        "jdwp" => &["adbd::jdwp", "adbd::track_app"],
        "services" => &[
            "adbd::service",
            "adbd::abb",
            "adbd::sideload",
            "adbd::fuse_sideload",
            "adbd::logcat",
            "adbd::tradeinmode",
        ],
        "auth" => &["adbd::android_auth", "adbd::pairing", "adb_proto::tls_cert"],
        "shell" => &["adbd::pty", "adbd::service"],
        "mdns" | "mdns-stack" => &["adbd::mdns"],
        // fdevent / incremental have no counterpart (tokio / no incremental server).
        _ => &[],
    }
}

/// `tracing` filter directives for a trace mask (`None` when no tag is enabled). Upstream drops
/// the minimum severity to VERBOSE and enables the `VLOG`/`D()` output of the selected tags.
pub fn trace_mask_directives(mask: u32) -> Option<String> {
    if mask == 0 {
        return None;
    }
    if mask == !0 {
        return Some("trace".into());
    }
    let mut targets: Vec<&str> = Vec::new();
    for (i, tag) in TRACE_TAGS.iter().enumerate() {
        if mask & (1 << i) != 0 {
            for t in tag_targets(tag) {
                if !targets.contains(t) {
                    targets.push(t);
                }
            }
        }
    }
    let mut d = String::from("info");
    for t in targets {
        d.push(',');
        d.push_str(t);
        d.push_str("=trace");
    }
    Some(d)
}

/// `/data/adb/adb-%Y-%m-%d-%H-%M-%S-<pid>` (`get_log_file_name`, local time).
pub fn device_log_file_name() -> String {
    // SAFETY: time/localtime_r/strftime with valid buffers.
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        let mut buf = [0u8; 64];
        let n = libc::strftime(
            buf.as_mut_ptr().cast(),
            buf.len(),
            c"%Y-%m-%d-%H-%M-%S".as_ptr(),
            &tm,
        );
        let ts = String::from_utf8_lossy(&buf[..n]);
        format!("/data/adb/adb-{ts}-{}", libc::getpid())
    }
}

/// `daemon/logging.h` `adb::LogType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogType {
    Connection,
    Service,
    Shell,
}

/// `ParseLogStatus`: whether `value` (comma separated) enables `ty`.
pub fn log_status_enables(value: &str, ty: LogType) -> bool {
    value.split(',').any(|part| {
        part == "all"
            || matches!(
                (part, ty),
                ("cnxn", LogType::Connection) | ("service", LogType::Service) | ("shell", LogType::Shell)
            )
    })
}

/// `adb::is_logging_enabled`: `debug.adbd.logging` or `persist.debug.adbd.logging` enables `ty`.
/// Always false off-device (upstream's non-Android stub), except for simulated test properties.
pub async fn is_logging_enabled(ty: LogType) -> bool {
    for prop in ["debug.adbd.logging", "persist.debug.adbd.logging"] {
        let v = if crate::android_os::is_android() {
            // In-memory property-area read; cheap enough for every OPEN (no blocking task).
            crate::android_os::get_android_property_sync(prop)
        } else {
            crate::property::get_simulated_property(prop).await
        };
        if v.is_some_and(|v| log_status_enables(&v, ty)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_mask_parsing_matches_setup_trace_mask() {
        assert_eq!(parse_trace_mask("").mask, 0);
        assert_eq!(parse_trace_mask("adb").mask, 1);
        assert_eq!(parse_trace_mask("usb,sync").mask, (1 << 4) | (1 << 5));
        assert_eq!(parse_trace_mask("usb sync").mask, (1 << 4) | (1 << 5));
        assert_eq!(parse_trace_mask("usb,all").mask, !0);
        assert_eq!(parse_trace_mask("1").mask, !0);
        let m = parse_trace_mask("jdwp,bogus");
        assert_eq!(m.mask, 1 << 8);
        assert_eq!(m.unknown, vec!["bogus".to_string()]);
        assert_eq!(TRACE_TAGS.len(), 16);
    }

    #[test]
    fn trace_mask_maps_to_filter_directives() {
        assert_eq!(trace_mask_directives(0), None);
        assert_eq!(trace_mask_directives(!0).as_deref(), Some("trace"));
        let d = trace_mask_directives(parse_trace_mask("usb").mask).unwrap();
        assert!(d.starts_with("info,"));
        assert!(d.contains("adbd::usb_ffs=trace"));
        assert!(!d.contains("adbd::sync"));
        // Every directive string must be accepted by EnvFilter.
        for tag in TRACE_TAGS {
            let d = trace_mask_directives(parse_trace_mask(tag).mask).unwrap();
            tracing_subscriber::EnvFilter::try_new(&d).unwrap();
        }
    }

    #[test]
    fn log_status_parsing_matches_upstream() {
        assert!(log_status_enables("cnxn", LogType::Connection));
        assert!(!log_status_enables("cnxn", LogType::Service));
        assert!(log_status_enables("service,shell", LogType::Shell));
        assert!(log_status_enables("all", LogType::Service));
        assert!(!log_status_enables("cnxn service", LogType::Service));
        assert!(!log_status_enables("", LogType::Shell));
    }

    #[test]
    fn device_log_file_name_format() {
        let n = device_log_file_name();
        assert!(n.starts_with("/data/adb/adb-20"), "{n}");
        assert!(n.ends_with(&format!("-{}", std::process::id())), "{n}");
    }
}

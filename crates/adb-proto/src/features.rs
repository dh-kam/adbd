use std::collections::{BTreeMap, HashSet};

pub const FEATURE_DELAYED_ACK: &str = "delayed_ack";
pub const FEATURE_SHELL_V2: &str = "shell_v2";
pub const FEATURE_CMD: &str = "cmd";
pub const FEATURE_TLS: &str = "tls";
pub const FEATURE_SENDRECV_V2: &str = "sendrecv_v2";
pub const FEATURE_SENDRECV_V2_BROTLI: &str = "sendrecv_v2_brotli";
pub const FEATURE_SENDRECV_V2_LZ4: &str = "sendrecv_v2_lz4";
pub const FEATURE_SENDRECV_V2_ZSTD: &str = "sendrecv_v2_zstd";
pub const FEATURE_SENDRECV_V2_DRY_RUN_SEND: &str = "sendrecv_v2_dry_run_send";
pub const FEATURE_STAT_V2: &str = "stat_v2";
pub const FEATURE_LS_V2: &str = "ls_v2";
pub const FEATURE_ABB: &str = "abb";
pub const FEATURE_ABB_EXEC: &str = "abb_exec";
pub const FEATURE_REMOUNT_SHELL: &str = "remount_shell";
pub const FEATURE_TRACK_APP: &str = "track_app";
pub const FEATURE_FIXED_PUSH_MKDIR: &str = "fixed_push_mkdir";
pub const FEATURE_FIXED_PUSH_SYMLINK_TIMESTAMP: &str = "fixed_push_symlink_timestamp";
pub const FEATURE_APEX: &str = "apex";
pub const FEATURE_DEVRAW: &str = "devraw";
pub const FEATURE_OPENSCREEN_MDNS: &str = "openscreen_mdns";
pub const FEATURE_SERVER_STATUS: &str = "server_status";
pub const FEATURE_PUSH_SYNC: &str = "push_sync";
pub const FEATURE_APP_INFO: &str = "app_info";
pub const FEATURE_DEVICE_TRACKER_PROTO_FORMAT: &str = "devicetracker_proto_format";
pub const FEATURE_LIBUSB: &str = "libusb";
/// Android 17: the host server can track and stream mDNS services (`host:track-mdns-services`).
pub const FEATURE_TRACK_MDNS: &str = "track_mdns";

/// Features advertised by the `radb` host server in `CNXN` and `host:host-features`, in AOSP
/// `supported_features()` order (transport.cpp). `delayed_ack` is last and only advertised in
/// burst mode (`ADB_BURST_MODE=1`); callers filter it out otherwise.
pub const HOST_FEATURES: &[&str] = &[
    FEATURE_SHELL_V2,
    FEATURE_CMD,
    FEATURE_STAT_V2,
    FEATURE_LS_V2,
    FEATURE_FIXED_PUSH_MKDIR,
    FEATURE_APEX,
    FEATURE_ABB,
    FEATURE_FIXED_PUSH_SYMLINK_TIMESTAMP,
    FEATURE_ABB_EXEC,
    FEATURE_REMOUNT_SHELL,
    FEATURE_TRACK_APP,
    FEATURE_SENDRECV_V2,
    FEATURE_SENDRECV_V2_BROTLI,
    FEATURE_SENDRECV_V2_LZ4,
    FEATURE_SENDRECV_V2_ZSTD,
    FEATURE_SENDRECV_V2_DRY_RUN_SEND,
    FEATURE_OPENSCREEN_MDNS,
    FEATURE_DEVICE_TRACKER_PROTO_FORMAT,
    FEATURE_DEVRAW,
    FEATURE_APP_INFO,
    FEATURE_SERVER_STATUS,
    FEATURE_TRACK_MDNS,
    FEATURE_DELAYED_ACK,
];

/// AOSP `host:host-features`: `supported_features()` (+ `delayed_ack` in burst mode), then
/// `libusb` when the libusb backend is active (never for radb), then `push_sync`.
pub fn host_features_reply(burst_mode: bool) -> String {
    let mut v: Vec<&str> = HOST_FEATURES
        .iter()
        .copied()
        .filter(|&f| burst_mode || f != FEATURE_DELAYED_ACK)
        .collect();
    v.push(FEATURE_PUSH_SYNC);
    v.join(",")
}

/// Compute the intersection `host_features ∩ device_features` (matching upstream `host:features`).
pub fn intersect_features<'a>(
    host_features: &[&'a str],
    device_features: &HashSet<String>,
) -> Vec<&'a str> {
    host_features
        .iter()
        .copied()
        .filter(|&f| device_features.contains(f))
        .collect()
}

/// Build the `host::features=...` CNXN banner string (NUL-terminated).
pub fn build_host_banner(features: &[&str]) -> String {
    if features.is_empty() {
        "host::\0".to_string()
    } else {
        format!("host::features={}\0", features.join(","))
    }
}

/// Parsed information from a device's `CNXN` banner, e.g.:
/// `device::ro.product.name=sdk;ro.product.model=Pixel;ro.product.device=generic;features=shell_v2,cmd,delayed_ack`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceBanner {
    pub connection_type: String,
    pub properties: BTreeMap<String, String>,
    pub features: HashSet<String>,
    /// The device's feature list in banner order (AOSP `FeatureSet`, reported verbatim by
    /// `host:features`).
    pub feature_list: Vec<String>,
}

/// Maximum CNXN banner bytes parsed to prevent heap amplification on 1 MiB banners.
const MAX_BANNER_PARSE_BYTES: usize = 64 * 1024;
/// Maximum property entries and feature entries parsed from a single CNXN banner.
const MAX_BANNER_ENTRIES: usize = 128;

impl DeviceBanner {
    pub fn parse(raw: &[u8]) -> Self {
        let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
        let bounded = &trimmed[..trimmed.len().min(MAX_BANNER_PARSE_BYTES)];
        let text = String::from_utf8_lossy(bounded);

        // Upstream AOSP format is `<type>:<serial>:<prop1=val1;...;features=...>`.
        // Also support legacy single-colon `<type>:<prop1=val1;...>` banners where the second
        // segment contains `=`.
        let mut parts = text.splitn(3, ':');
        let conn_type = parts.next().unwrap_or("").to_string();
        let second = parts.next();
        let third = parts.next();
        let rest = match (second, third) {
            (_, Some(r)) => r,
            (Some(s), None) if s.contains('=') => s,
            _ => "",
        };

        let mut properties = BTreeMap::new();
        let mut features = HashSet::new();
        let mut feature_list = Vec::new();

        for part in rest.split(';').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = part.split_once('=') {
                if k == "features" {
                    for f in v.split(',').filter(|s| !s.is_empty()) {
                        if features.len() >= MAX_BANNER_ENTRIES {
                            break;
                        }
                        if features.insert(f.to_string()) {
                            feature_list.push(f.to_string());
                        }
                    }
                } else if properties.len() < MAX_BANNER_ENTRIES {
                    properties.insert(k.to_string(), v.to_string());
                }
            }
        }

        Self {
            connection_type: conn_type,
            properties,
            features,
            feature_list,
        }
    }

    pub fn supports_sendrecv_v2_brotli(&self) -> bool {
        self.features.contains(FEATURE_SENDRECV_V2_BROTLI)
    }

    pub fn supports_delayed_ack(&self) -> bool {
        self.features.contains(FEATURE_DELAYED_ACK)
    }

    pub fn supports_tls(&self) -> bool {
        self.features.contains(FEATURE_TLS)
    }

    pub fn supports_stat_v2(&self) -> bool {
        self.features.contains(FEATURE_STAT_V2)
    }

    pub fn supports_ls_v2(&self) -> bool {
        self.features.contains(FEATURE_LS_V2)
    }

    pub fn supports_sendrecv_v2(&self) -> bool {
        self.features.contains(FEATURE_SENDRECV_V2)
    }

    pub fn supports_sendrecv_v2_zstd(&self) -> bool {
        self.features.contains(FEATURE_SENDRECV_V2_ZSTD)
    }

    pub fn supports_sendrecv_v2_lz4(&self) -> bool {
        self.features.contains(FEATURE_SENDRECV_V2_LZ4)
    }

    pub fn product(&self) -> Option<&str> {
        self.properties.get("ro.product.name").map(|s| s.as_str())
    }

    pub fn model(&self) -> Option<&str> {
        self.properties.get("ro.product.model").map(|s| s.as_str())
    }

    pub fn device(&self) -> Option<&str> {
        self.properties.get("ro.product.device").map(|s| s.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_device_banner() {
        let raw = b"device::ro.product.name=raven;ro.product.model=Pixel_6_Pro;ro.product.device=raven;features=shell_v2,cmd,delayed_ack\0";
        let banner = DeviceBanner::parse(raw);
        assert_eq!(banner.connection_type, "device");
        assert_eq!(banner.product(), Some("raven"));
        assert_eq!(banner.model(), Some("Pixel_6_Pro"));
        assert_eq!(banner.device(), Some("raven"));
        assert!(banner.supports_delayed_ack());
        assert!(banner.features.contains("shell_v2"));
        assert_eq!(banner.feature_list, ["shell_v2", "cmd", "delayed_ack"]);
    }

    #[test]
    fn host_features_match_aosp_supported_features() {
        let r = host_features_reply(false);
        assert!(r.contains("app_info"), "{r}");
        assert!(!r.contains("delayed_ack"), "{r}");
        assert!(r.ends_with(",track_mdns,push_sync"), "{r}");
        assert!(r.starts_with("shell_v2,cmd,stat_v2,ls_v2,fixed_push_mkdir,apex,abb,"), "{r}");
        assert!(host_features_reply(true).ends_with(",track_mdns,delayed_ack,push_sync"));
    }
}

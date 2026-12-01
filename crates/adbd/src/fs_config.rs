//! Minimal libcutils `fs_config` for `adb push` onto system partitions (after `adb remount`):
//! decides uid / gid / mode / file capabilities exactly like the build system would.
//!
//! Lookup order (libcutils `fs_config.cpp`):
//! 1. Lexically normalize `.`, `..`, and repeated `/` components BEFORE checking system
//!    partitions, then resolve Android 10–15 SAR logical partition symlink prefixes
//!    (`system/vendor/` -> `vendor/`, `system/product/` -> `product/`,
//!    `system/system_ext/` -> `system_ext/`, `vendor/odm/` -> `odm/`).
//! 2. Cached per-partition override files (`/<partition>/etc/fs_config_files` and
//!    `/<partition>/etc/fs_config_dirs`, binary `fs_path_config_from_file` records).
//! 3. Built-in AOSP `android_files[]` / `android_dirs[]` subset.
//! 4. Defaults: `0644 root:root` for files, `0755 root:root` for directories.

use std::io;
use std::sync::OnceLock;

const AID_ROOT: u32 = 0;
const AID_SHELL: u32 = 2000;

const CAP_SETUID: u32 = 7;
const CAP_SETGID: u32 = 6;

/// Partitions whose files/directories get build-time ownership/permissions when pushed.
const SYSTEM_PARTITIONS: &[&str] = &["system", "vendor", "product", "system_ext", "odm", "oem"];

/// Subset of libcutils `android_files[]` relevant to pushed executables.
const BUILTIN_FILES: &[(u32, u32, u32, u64, &str)] = &[
    (
        0o750,
        AID_ROOT,
        AID_SHELL,
        (1 << CAP_SETUID) | (1 << CAP_SETGID),
        "system/bin/run-as",
    ),
    (0o755, AID_ROOT, AID_SHELL, 0, "system/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system/xbin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system/apex/*/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system_ext/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system_ext/apex/*/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/xbin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/apex/*/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "odm/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "product/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "product/apex/*/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "oem/bin/*"),
];

/// Subset of libcutils `android_dirs[]` relevant to system-partition directories.
const BUILTIN_DIRS: &[(u32, u32, u32, u64, &str)] = &[
    (0o755, AID_ROOT, AID_SHELL, 0, "system/bin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system/xbin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system/xbin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system_ext/bin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "system_ext/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/bin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/xbin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "vendor/xbin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "odm"),
    (0o755, AID_ROOT, AID_SHELL, 0, "odm/bin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "odm/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "product/bin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "product/bin/*"),
    (0o755, AID_ROOT, AID_SHELL, 0, "oem/bin"),
    (0o755, AID_ROOT, AID_SHELL, 0, "oem/bin/*"),
];

struct ConfigRecord {
    mode: u32,
    uid: u32,
    gid: u32,
    caps: u64,
    prefix: String,
}

static FILE_CONFIG_CACHE: [OnceLock<Vec<ConfigRecord>>; 6] = [
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
];

static DIR_CONFIG_CACHE: [OnceLock<Vec<ConfigRecord>>; 6] = [
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
];

/// Does `path` (no leading `/`) match libcutils prefix `pat` (`*` = any run of characters)?
///
/// Uses an iterative two-pointer glob matcher (`O(|pat| * |path|)` worst-case, zero recursion),
/// eliminating exponential backtracking on multi-`*` patterns.
fn fs_config_match(pat: &str, path: &str) -> bool {
    let p = pat.as_bytes();
    let s = path.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            while pi < p.len() && p[pi] == b'*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_si = si;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(after_star) = star_pi {
            star_si += 1;
            si = star_si;
            pi = after_star;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Lexically normalize `.`, `..`, and repeated `/`, then resolve Android 10–15 SAR logical
/// partition symlink prefixes (`system/vendor/` -> `vendor/`, `system/product/` -> `product/`,
/// `system/system_ext/` -> `system_ext/`, `vendor/odm/` -> `odm/`).
///
/// Returns `Some((partition_idx, normalized_rel_path))` when the final path resides on one of
/// [`SYSTEM_PARTITIONS`], or `None` otherwise.
fn normalize_system_path(path: &str, is_dir: bool) -> Option<(usize, String)> {
    if !is_dir && path.ends_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    let mut rel = parts.join("/");
    // Repeatedly strip SAR logical partition symlink prefixes (handles e.g.
    // `/system/vendor/odm/...` -> `vendor/odm/...` -> `odm/...`).
    loop {
        let rewritten = if matches!(
            rel.as_str(),
            "system/vendor" | "system/product" | "system/system_ext"
        ) || rel.starts_with("system/vendor/")
            || rel.starts_with("system/product/")
            || rel.starts_with("system/system_ext/")
        {
            rel.strip_prefix("system/").map(str::to_string)
        } else if rel == "vendor/odm" || rel.starts_with("vendor/odm/") {
            rel.strip_prefix("vendor/").map(str::to_string)
        } else {
            None
        };
        match rewritten {
            Some(next) => rel = next,
            None => break,
        }
    }
    let first = rel.split('/').next().unwrap_or("");
    let idx = SYSTEM_PARTITIONS.iter().position(|&p| p == first)?;
    Some((idx, rel))
}

/// Parse binary `fs_path_config_from_file { u16 len; u16 mode; u16 uid; u16 gid; u64 caps; char prefix[]; }`.
fn parse_config_records(data: &[u8]) -> Vec<ConfigRecord> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let u16_at = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]) as u32;
        let len = u16_at(off) as usize;
        if len < 16 || off + len > data.len() {
            break;
        }
        let mode = u16_at(off + 2);
        let uid = u16_at(off + 4);
        let gid = u16_at(off + 6);
        let caps = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
        let raw = &data[off + 16..off + len];
        let prefix = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        if let Ok(p) = std::str::from_utf8(prefix) {
            out.push(ConfigRecord {
                mode,
                uid,
                gid,
                caps,
                prefix: p.to_string(),
            });
        }
        off += len;
    }
    out
}

fn load_partition_config(partition: &str, filename: &str) -> Vec<ConfigRecord> {
    let path = format!("/{partition}/etc/{filename}");
    match std::fs::read(&path) {
        Ok(data) => parse_config_records(&data),
        Err(_) => Vec::new(),
    }
}

fn lookup_cached_records(records: &[ConfigRecord], rel: &str) -> Option<(u32, u32, u32, u64)> {
    records
        .iter()
        .find(|r| fs_config_match(&r.prefix, rel))
        .map(|r| (r.mode, r.uid, r.gid, r.caps))
}

#[cfg(test)]
fn lookup_config_file(data: &[u8], path: &str) -> Option<(u32, u32, u32, u64)> {
    let records = parse_config_records(data);
    lookup_cached_records(&records, path)
}

/// Build-time metadata for a pushed file, or `None` when the normalized path is not on a system
/// partition.
pub fn fs_config_for(path: &str, requested_mode: u32) -> Option<crate::sync::PushMeta> {
    let (part_idx, rel) = normalize_system_path(path, false)?;
    let part = SYSTEM_PARTITIONS[part_idx];
    let records =
        FILE_CONFIG_CACHE[part_idx].get_or_init(|| load_partition_config(part, "fs_config_files"));
    let (mode, uid, gid, caps) = lookup_cached_records(records, &rel)
        .or_else(|| {
            BUILTIN_FILES
                .iter()
                .find(|(_, _, _, _, p)| fs_config_match(p, &rel))
                .map(|&(m, u, g, c, _)| (m, u, g, c))
        })
        .unwrap_or((0o644, AID_ROOT, AID_ROOT, 0));
    Some(crate::sync::PushMeta {
        uid: Some(uid),
        gid: Some(gid),
        mode: (requested_mode & !0o7777) | (mode & 0o7777),
        capabilities: caps,
    })
}

/// Build-time metadata for a directory created on a system partition (queries cached per-partition
/// `/<partition>/etc/fs_config_dirs` and built-in `android_dirs[]`), or `None` outside system
/// partitions.
pub fn fs_config_dir_for(path: &str) -> Option<crate::sync::PushMeta> {
    let (part_idx, rel) = normalize_system_path(path, true)?;
    let part = SYSTEM_PARTITIONS[part_idx];
    let records =
        DIR_CONFIG_CACHE[part_idx].get_or_init(|| load_partition_config(part, "fs_config_dirs"));
    let (mode, uid, gid, caps) = lookup_cached_records(records, &rel)
        .or_else(|| {
            BUILTIN_DIRS
                .iter()
                .find(|(_, _, _, _, p)| fs_config_match(p, &rel))
                .map(|&(m, u, g, c, _)| (m, u, g, c))
        })
        .unwrap_or((0o755, AID_ROOT, AID_ROOT, 0));
    Some(crate::sync::PushMeta {
        uid: Some(uid),
        gid: Some(gid),
        mode: mode & 0o7777,
        capabilities: caps,
    })
}

/// Set `security.capability` (VFS_CAP_REVISION_2, effective) on an open file.
pub fn set_file_capabilities(fd: std::os::fd::RawFd, caps: u64) -> io::Result<()> {
    const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
    const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
    let mut v = Vec::with_capacity(20);
    v.extend_from_slice(&(VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE).to_le_bytes());
    v.extend_from_slice(&(caps as u32).to_le_bytes()); // permitted[0]
    v.extend_from_slice(&0u32.to_le_bytes()); // inheritable[0]
    v.extend_from_slice(&((caps >> 32) as u32).to_le_bytes()); // permitted[1]
    v.extend_from_slice(&0u32.to_le_bytes()); // inheritable[1]
    let name = c"security.capability";
    // SAFETY: valid fd, NUL-terminated name, buffer of v.len() bytes.
    let rc = unsafe { libc::fsetxattr(fd, name.as_ptr(), v.as_ptr().cast(), v.len(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_and_defaults() {
        assert!(fs_config_match("system/bin/*", "system/bin/sh"));
        assert!(fs_config_match("system/apex/*/bin/*", "system/apex/x/bin/y"));
        assert!(!fs_config_match("system/bin/run-as", "system/bin/run-as2"));
        assert!(fs_config_for("/data/local/tmp/x", 0o100600).is_none());
        let sh = fs_config_for("/system/bin/foo", 0o100600).unwrap();
        assert_eq!(
            (sh.uid, sh.gid, sh.mode & 0o7777),
            (Some(0), Some(2000), 0o755)
        );
        let lib = fs_config_for("/vendor/lib64/libx.so", 0o100600).unwrap();
        assert_eq!(
            (lib.uid, lib.gid, lib.mode & 0o7777),
            (Some(0), Some(0), 0o644)
        );
        let runas = fs_config_for("/system/bin/run-as", 0o100755).unwrap();
        assert_eq!(runas.capabilities, (1 << CAP_SETUID) | (1 << CAP_SETGID));
    }

    #[test]
    fn config_file_records() {
        let mut rec = Vec::new();
        let prefix = b"vendor/bin/special\0\0";
        rec.extend_from_slice(&((16 + prefix.len()) as u16).to_le_bytes());
        rec.extend_from_slice(&0o700u16.to_le_bytes());
        rec.extend_from_slice(&1000u16.to_le_bytes());
        rec.extend_from_slice(&1001u16.to_le_bytes());
        rec.extend_from_slice(&5u64.to_le_bytes());
        rec.extend_from_slice(prefix);
        assert_eq!(
            lookup_config_file(&rec, "vendor/bin/special"),
            Some((0o700, 1000, 1001, 5))
        );
        assert_eq!(lookup_config_file(&rec, "vendor/bin/other"), None);
    }

    /// Regression for H-11: `..`/`.` lexical normalization + SAR symlink partition aliasing +
    /// `fs_config_dir_for` + polynomial/linear iterative glob matching.
    #[test]
    fn dotdot_sar_normalization_dirs_and_linear_glob() {
        // Traversal out of `/system` must NOT match a system partition.
        assert!(fs_config_for("/system/../data/local/tmp/x", 0o100600).is_none());
        assert!(fs_config_for("/system/bin/../../data/local/tmp/x", 0o100600).is_none());
        assert!(fs_config_dir_for("/system/../data/local/tmp/d").is_none());

        // Redundant `.` and `//` collapse cleanly.
        let sh = fs_config_for("/system/./bin//tool", 0o100600).unwrap();
        assert_eq!((sh.uid, sh.gid, sh.mode & 0o7777), (Some(0), Some(2000), 0o755));

        // Android 10–15 SAR logical partition symlink prefixes normalize before lookup.
        for sar_path in [
            "/system/vendor/bin/hw/svc",
            "/system/product/bin/app",
            "/system/system_ext/bin/helper",
            "/vendor/odm/bin/odm_tool",
            "/system/vendor/odm/bin/nested_odm",
        ] {
            let meta = fs_config_for(sar_path, 0o100600).expect(sar_path);
            assert_eq!(
                (meta.uid, meta.gid, meta.mode & 0o7777),
                (Some(0), Some(2000), 0o755),
                "SAR path {sar_path} must match partition bin rule"
            );
        }

        // `fs_config_dir_for` resolves directories (including trailing `/` and SAR prefixes).
        assert!(fs_config_dir_for("/data/local/tmp/dir").is_none());
        let d_bin = fs_config_dir_for("/system/vendor/bin/").unwrap();
        assert_eq!((d_bin.uid, d_bin.gid, d_bin.mode), (Some(0), Some(2000), 0o755));
        let d_app = fs_config_dir_for("/system/app/MyApp").unwrap();
        assert_eq!((d_app.uid, d_app.gid, d_app.mode), (Some(0), Some(0), 0o755));

        // Exponential backtracking input must finish instantaneously.
        let pat = "a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let input = format!("{}c", "a".repeat(64));
        assert!(!fs_config_match(pat, &input));
        assert!(fs_config_match("a*b*c", "axbxxbxc"));
        assert!(fs_config_match("a**b", "ab"));
        assert!(fs_config_match("*", ""));
    }
}

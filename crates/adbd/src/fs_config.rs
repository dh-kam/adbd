//! Minimal libcutils `fs_config` for `adb push` onto system partitions (after `adb remount`):
//! decides uid / gid / mode / file capabilities exactly like the build system would.
//!
//! Lookup order (libcutils `fs_config.cpp`): the per-partition override files
//! (`/<partition>/etc/fs_config_files`, binary `fs_path_config_from_file` records), then the
//! built-in table, then the default `0644 root:root`. A trailing `*` in a prefix matches any
//! suffix; otherwise the match is exact.

use std::io;

const AID_ROOT: u32 = 0;
const AID_SHELL: u32 = 2000;

const CAP_SETUID: u32 = 7;
const CAP_SETGID: u32 = 6;

/// Partitions whose files get build-time ownership/permissions when pushed.
const SYSTEM_PARTITIONS: &[&str] = &["system", "vendor", "product", "system_ext", "odm", "oem"];

const CONFIG_FILES: &[&str] = &[
    "/system/etc/fs_config_files",
    "/vendor/etc/fs_config_files",
    "/oem/etc/fs_config_files",
    "/odm/etc/fs_config_files",
    "/product/etc/fs_config_files",
    "/system_ext/etc/fs_config_files",
];

/// Subset of libcutils `android_files[]` relevant to pushed executables.
const BUILTIN_FILES: &[(u32, u32, u32, u64, &str)] = &[
    (0o750, AID_ROOT, AID_SHELL, (1 << CAP_SETUID) | (1 << CAP_SETGID), "system/bin/run-as"),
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

/// Does `path` (no leading `/`) match libcutils prefix `pat` (`*` = any run of characters)?
fn fs_config_match(pat: &str, path: &str) -> bool {
    fn rec(p: &[u8], s: &[u8]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(b'*') => (0..=s.len()).any(|i| rec(&p[1..], &s[i..])),
            Some(&c) => s.first() == Some(&c) && rec(&p[1..], &s[1..]),
        }
    }
    rec(pat.as_bytes(), path.as_bytes())
}

/// `fs_path_config_from_file { u16 len; u16 mode; u16 uid; u16 gid; u64 caps; char prefix[]; }`.
fn lookup_config_file(data: &[u8], path: &str) -> Option<(u32, u32, u32, u64)> {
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
        let caps = u64::from_le_bytes(data[off + 8..off + 16].try_into().ok()?);
        let raw = &data[off + 16..off + len];
        let prefix = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        if let Ok(p) = std::str::from_utf8(prefix)
            && fs_config_match(p, path)
        {
            return Some((mode, uid, gid, caps));
        }
        off += len;
    }
    None
}

/// Build-time metadata for a pushed file, or `None` when the path is not on a system partition.
pub fn fs_config_for(path: &str, requested_mode: u32) -> Option<crate::sync::PushMeta> {
    let rel = path.trim_start_matches('/');
    let first = rel.split('/').next().unwrap_or("");
    if !SYSTEM_PARTITIONS.contains(&first) || rel.ends_with('/') {
        return None;
    }
    let found = CONFIG_FILES
        .iter()
        .filter_map(|f| std::fs::read(f).ok())
        .find_map(|d| lookup_config_file(&d, rel))
        .or_else(|| {
            BUILTIN_FILES
                .iter()
                .find(|(_, _, _, _, p)| fs_config_match(p, rel))
                .map(|&(m, u, g, c, _)| (m, u, g, c))
        })
        .unwrap_or((0o644, AID_ROOT, AID_ROOT, 0));
    let (mode, uid, gid, caps) = found;
    Some(crate::sync::PushMeta {
        uid: Some(uid),
        gid: Some(gid),
        mode: (requested_mode & !0o7777) | (mode & 0o7777),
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
        assert_eq!((sh.uid, sh.gid, sh.mode & 0o7777), (Some(0), Some(2000), 0o755));
        let lib = fs_config_for("/vendor/lib64/libx.so", 0o100600).unwrap();
        assert_eq!((lib.uid, lib.gid, lib.mode & 0o7777), (Some(0), Some(0), 0o644));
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
        assert_eq!(lookup_config_file(&rec, "vendor/bin/special"), Some((0o700, 1000, 1001, 5)));
        assert_eq!(lookup_config_file(&rec, "vendor/bin/other"), None);
    }
}

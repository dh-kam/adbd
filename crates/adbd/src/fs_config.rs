//! Pure-Rust port of libcutils `get_fs_config()` (`fs_config.cpp`, android-17.0.0_r1) as used by
//! adbd's `libadbd_fs` (`adbd_fs_config`) when pushing files and creating directories.
//!
//! Semantics (exactly like libcutils):
//! - one leading `/` is stripped, the path is otherwise used verbatim (no normalisation);
//! - the device's override files are consulted first, in this order and first match wins:
//!   `/system`, `/vendor`, `/oem`, `/odm`, `/product`, `/system_ext` `etc/fs_config_{files,dirs}`
//!   (binary `fs_path_config_from_file` records), then the built-in `android_files[]` /
//!   `android_dirs[]` tables;
//! - matching is `fnmatch(FNM_NOESCAPE)` (no `FNM_PATHNAME`: `*` also matches `/`); for
//!   directories the input gets a trailing `/` and the pattern a trailing `/*`; logical partition
//!   aliases (`system/vendor/…` ↔ `vendor/…`, `vendor/odm/…` ↔ `odm/…`) are also tried;
//! - no match: `None` (adbd then keeps uid/gid `-1`, the requested mode and no capabilities).
//!
//! `adbd_fs_config` only applies the result when adbd runs as root.

use std::io;

const AID_ROOT: u32 = 0;
const AID_SYSTEM: u32 = 1000;
const AID_DHCP: u32 = 1014;
const AID_MEDIA_RW: u32 = 1023;
const AID_SDCARD_R: u32 = 1028;
const AID_LOGD: u32 = 1036;
const AID_SHARED_RELRO: u32 = 1037;
const AID_SHELL: u32 = 2000;
const AID_CACHE: u32 = 2001;
const AID_MISC: u32 = 9998;
const AID_APP: u32 = 10000;

const CAP_SETGID: u64 = 6;
const CAP_SETUID: u64 = 7;
const CAP_BLOCK_SUSPEND: u64 = 36;

/// `fs_config` lookup result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsConfig {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub capabilities: u64,
}

type Entry = (u32, u32, u32, u64, &'static str);

/// libcutils `android_dirs[]` ("first match").
const ANDROID_DIRS: &[Entry] = &[
    (0o0770, AID_SYSTEM, AID_CACHE, 0, "cache"),
    (0o0555, AID_ROOT, AID_ROOT, 0, "config"),
    (0o0771, AID_SYSTEM, AID_SYSTEM, 0, "data/app"),
    (0o0771, AID_SYSTEM, AID_SYSTEM, 0, "data/app-private"),
    (0o0771, AID_SYSTEM, AID_SYSTEM, 0, "data/app-ephemeral"),
    (0o0771, AID_ROOT, AID_ROOT, 0, "data/dalvik-cache"),
    (0o0771, AID_SYSTEM, AID_SYSTEM, 0, "data/data"),
    (0o0771, AID_SHELL, AID_SHELL, 0, "data/local/tmp"),
    (0o0771, AID_SHELL, AID_SHELL, 0, "data/local"),
    (0o0770, AID_DHCP, AID_DHCP, 0, "data/misc/dhcp"),
    (0o0771, AID_SHARED_RELRO, AID_SHARED_RELRO, 0, "data/misc/shared_relro"),
    (0o1771, AID_SYSTEM, AID_MISC, 0, "data/misc"),
    (0o0775, AID_MEDIA_RW, AID_MEDIA_RW, 0, "data/media/Music"),
    (0o0775, AID_MEDIA_RW, AID_MEDIA_RW, 0, "data/media"),
    (0o0775, AID_ROOT, AID_ROOT, 0, "data/preloads"),
    (0o0771, AID_SYSTEM, AID_SYSTEM, 0, "data"),
    (0o0755, AID_ROOT, AID_SYSTEM, 0, "mnt"),
    (0o0751, AID_ROOT, AID_SHELL, 0, "product/bin"),
    (0o0777, AID_ROOT, AID_ROOT, 0, "sdcard"),
    (0o0751, AID_ROOT, AID_SDCARD_R, 0, "storage"),
    (0o0751, AID_ROOT, AID_SHELL, 0, "system/bin"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "system/etc/ppp"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system/vendor"),
    (0o0750, AID_ROOT, AID_SHELL, 0, "system/xbin"),
    (0o0751, AID_ROOT, AID_SHELL, 0, "system_ext/bin"),
    (0o0751, AID_ROOT, AID_SHELL, 0, "vendor/bin"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "vendor"),
];

/// libcutils `android_files[]` ("first match"; LP64 build).
const ANDROID_FILES: &[Entry] = &[
    (0o0644, AID_SYSTEM, AID_SYSTEM, 0, "data/app/*"),
    (0o0644, AID_SYSTEM, AID_SYSTEM, 0, "data/app-ephemeral/*"),
    (0o0644, AID_SYSTEM, AID_SYSTEM, 0, "data/app-private/*"),
    (0o0644, AID_APP, AID_APP, 0, "data/data/*"),
    (0o0644, AID_MEDIA_RW, AID_MEDIA_RW, 0, "data/media/*"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "default.prop"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "system/etc/prop.default"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "odm/build.prop"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "odm/default.prop"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "odm/etc/build.prop"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "odm/etc/fs_config_dirs"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "odm/etc/fs_config_files"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "oem/etc/fs_config_dirs"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "oem/etc/fs_config_files"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "product/build.prop"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "product/etc/build.prop"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "product/etc/fs_config_dirs"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "product/etc/fs_config_files"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "system_ext/build.prop"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "system_ext/etc/build.prop"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "system_ext/etc/fs_config_dirs"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "system_ext/etc/fs_config_files"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system/bin/crash_dump32"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system/bin/crash_dump64"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system/bin/debuggerd"),
    (0o0550, AID_LOGD, AID_LOGD, 0, "system/bin/logd"),
    (0o0700, AID_ROOT, AID_ROOT, 0, "system/bin/secilc"),
    (0o0750, AID_ROOT, AID_ROOT, 0, "system/bin/uncrypt"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "system/build.prop"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "system/etc/fs_config_dirs"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "system/etc/fs_config_files"),
    (0o0440, AID_ROOT, AID_SHELL, 0, "system/etc/init.goldfish.rc"),
    (0o0550, AID_ROOT, AID_SHELL, 0, "system/etc/init.goldfish.sh"),
    (0o0550, AID_ROOT, AID_SHELL, 0, "system/etc/init.ril"),
    (0o0555, AID_ROOT, AID_ROOT, 0, "system/etc/ppp/*"),
    (0o0555, AID_ROOT, AID_ROOT, 0, "system/etc/rc.*"),
    (0o0750, AID_ROOT, AID_ROOT, 0, "vendor/bin/install-recovery.sh"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "vendor/build.prop"),
    (0o0600, AID_ROOT, AID_ROOT, 0, "vendor/default.prop"),
    (0o0440, AID_ROOT, AID_ROOT, 0, "vendor/etc/recovery.img"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "vendor/etc/fs_config_dirs"),
    (0o0444, AID_ROOT, AID_ROOT, 0, "vendor/etc/fs_config_files"),
    (0o6755, AID_ROOT, AID_ROOT, 0, "system/xbin/procmem"),
    (0o4750, AID_ROOT, AID_SHELL, 0, "system/xbin/su"),
    (0o0700, AID_SYSTEM, AID_SHELL, 1 << CAP_BLOCK_SUSPEND, "system/bin/inputflinger"),
    (0o0750, AID_ROOT, AID_SHELL, (1 << CAP_SETUID) | (1 << CAP_SETGID), "system/bin/run-as"),
    (
        0o0750,
        AID_ROOT,
        AID_SHELL,
        (1 << CAP_SETUID) | (1 << CAP_SETGID),
        "system/bin/simpleperf_app_runner",
    ),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/e2fsck"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/linker64"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/resize2fs"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/snapuserd"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/snapuserd_ramdisk"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/tune2fs"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage_ramdisk/system/bin/fsck.f2fs"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "bin/*"),
    (0o0755, AID_ROOT, AID_ROOT, 0, "first_stage.sh"),
    (0o0640, AID_ROOT, AID_SHELL, 0, "fstab.*"),
    (0o0750, AID_ROOT, AID_SHELL, 0, "init*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "*.rc"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "odm/bin/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "odm/framework/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "odm/app/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "odm/priv-app/*"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "product/bin/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "product/framework/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "product/app/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "product/priv-app/*"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system/bin/*"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system/xbin/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "system/framework/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "system/app/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "system/priv-app/*"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "system_ext/bin/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "system_ext/framework/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "system_ext/app/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "system_ext/priv-app/*"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "vendor/bin/*"),
    (0o0755, AID_ROOT, AID_SHELL, 0, "vendor/xbin/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "vendor/framework/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "vendor/app/*"),
    (0o0644, AID_ROOT, AID_ROOT, 0, "vendor/priv-app/*"),
];

/// libcutils `conf[][2]`: `(files, dirs)` override paths, in lookup order.
const CONF_FILES: &[(&str, &str)] = &[
    ("/system/etc/fs_config_files", "/system/etc/fs_config_dirs"),
    ("/vendor/etc/fs_config_files", "/vendor/etc/fs_config_dirs"),
    ("/oem/etc/fs_config_files", "/oem/etc/fs_config_dirs"),
    ("/odm/etc/fs_config_files", "/odm/etc/fs_config_dirs"),
    ("/product/etc/fs_config_files", "/product/etc/fs_config_dirs"),
    ("/system_ext/etc/fs_config_files", "/system_ext/etc/fs_config_dirs"),
];

/// glibc/bionic `fnmatch(pattern, s, FNM_NOESCAPE)`: `*`, `?` and `[...]` (with `!`/`^`
/// negation and ranges); `*` and `?` also match `/` (no `FNM_PATHNAME`), and there is no
/// leading-period special case (no `FNM_PERIOD`).
pub fn fnmatch_noescape(pat: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pi < pat.len() {
            match pat[pi] {
                b'*' => {
                    while pi < pat.len() && pat[pi] == b'*' {
                        pi += 1;
                    }
                    star = Some((pi, si));
                    continue;
                }
                b'?' if si < s.len() => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                b'[' if si < s.len() => {
                    if let Some((matched, next)) = match_bracket(pat, pi, s[si]) {
                        if matched {
                            pi = next;
                            si += 1;
                            continue;
                        }
                    } else if s[si] == b'[' {
                        // Unterminated bracket: literal '['.
                        pi += 1;
                        si += 1;
                        continue;
                    }
                }
                c if c != b'?' && c != b'[' && si < s.len() && c == s[si] => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                _ => {}
            }
        } else if si == s.len() {
            return true;
        }
        // Mismatch: backtrack to the last `*`.
        match star {
            Some((sp, ss)) if ss < s.len() => {
                star = Some((sp, ss + 1));
                pi = sp;
                si = ss + 1;
            }
            _ => return false,
        }
    }
}

/// Match `c` against the bracket expression starting at `pat[start] == '['`.
/// Returns `(matched, index after ']')`, or `None` when the bracket is unterminated.
fn match_bracket(pat: &[u8], start: usize, c: u8) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let negate = i < pat.len() && (pat[i] == b'!' || pat[i] == b'^');
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        let lo = pat[i];
        if lo == b']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            let hi = pat[i + 2];
            if lo <= c && c <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if lo == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn is_partition(path: &[u8]) -> bool {
    [&b"odm/"[..], b"oem/", b"product/", b"system_ext/", b"vendor/"]
        .iter()
        .any(|p| path.starts_with(p))
}

/// libcutils `fs_config_cmp`.
pub fn fs_config_cmp(dir: bool, prefix: &[u8], path: &[u8]) -> bool {
    let mut pattern = prefix.to_vec();
    let mut input = path.to_vec();
    if dir {
        if !input.ends_with(b"/") {
            input.push(b'/');
        }
        if !pattern.ends_with(b"/*") {
            if pattern.ends_with(b"/") {
                pattern.push(b'*');
            } else {
                pattern.extend_from_slice(b"/*");
            }
        }
    }
    if fnmatch_noescape(&pattern, &input) {
        return true;
    }
    for logical in [&b"system/product/"[..], b"system/system_ext/", b"system/vendor/", b"vendor/odm/"] {
        if input.starts_with(logical) {
            let slash = input.iter().position(|&b| b == b'/').unwrap_or(0);
            let in_partition = &input[slash + 1..];
            if !is_partition(in_partition) {
                continue;
            }
            if fnmatch_noescape(&pattern, in_partition) {
                return true;
            }
        }
    }
    false
}

/// Scan one binary `fs_config_{files,dirs}` file (`u16 len, u16 mode, u16 uid, u16 gid,
/// u64 capabilities, char prefix[len - 16]` NUL-terminated records).
fn lookup_config_data(data: &[u8], dir: bool, path: &[u8]) -> Option<FsConfig> {
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let u16_at = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]) as u32;
        let len = u16_at(off) as usize;
        if len <= 16 {
            break; // "len too short"
        }
        let Some(prefix_raw) = data.get(off + 16..off + len) else {
            break; // "prefix is truncated"
        };
        let Some(nul) = prefix_raw.iter().position(|&b| b == 0) else {
            break; // "missing terminating NUL"
        };
        if fs_config_cmp(dir, &prefix_raw[..nul], path) {
            return Some(FsConfig {
                mode: u16_at(off + 2),
                uid: u16_at(off + 4),
                gid: u16_at(off + 6),
                capabilities: u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()),
            });
        }
        off += len;
    }
    None
}

/// libcutils `get_fs_config(path, dir, nullptr, &conf)`.
pub fn get_fs_config(path: &[u8], dir: bool) -> Option<FsConfig> {
    get_fs_config_with(path, dir, |p| std::fs::read(p).ok())
}

fn get_fs_config_with(
    path: &[u8],
    dir: bool,
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<FsConfig> {
    let path = path.strip_prefix(b"/").unwrap_or(path);
    for &(files, dirs) in CONF_FILES {
        if let Some(data) = read(if dir { dirs } else { files })
            && let Some(c) = lookup_config_data(&data, dir, path)
        {
            return Some(c);
        }
    }
    let table = if dir { ANDROID_DIRS } else { ANDROID_FILES };
    table
        .iter()
        .find(|e| fs_config_cmp(dir, e.4.as_bytes(), path))
        .map(|&(mode, uid, gid, capabilities, _)| FsConfig { uid, gid, mode, capabilities })
}

/// `adbd_fs_config` (libadbd_fs): only root can apply fs_config.
pub fn adbd_fs_config(path: &[u8], dir: bool) -> Option<FsConfig> {
    // SAFETY: getuid has no preconditions.
    if unsafe { libc::getuid() } != 0 {
        return None;
    }
    get_fs_config(path, dir)
}

/// adbd `should_use_fs_config`: before Android V (API 35) `/data/` paths keep host permissions.
pub fn should_use_fs_config(path: &[u8]) -> bool {
    if crate::android_os::is_android() {
        let api = crate::android_os::get_android_property_sync("ro.build.version.sdk")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if api < 35 {
            return !path.starts_with(b"/data/");
        }
    }
    true
}

fn vfs_cap_data(caps: u64) -> Vec<u8> {
    const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
    const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
    let mut v = Vec::with_capacity(20);
    v.extend_from_slice(&(VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE).to_le_bytes());
    v.extend_from_slice(&(caps as u32).to_le_bytes()); // permitted[0]
    v.extend_from_slice(&0u32.to_le_bytes()); // inheritable[0]
    v.extend_from_slice(&((caps >> 32) as u32).to_le_bytes()); // permitted[1]
    v.extend_from_slice(&0u32.to_le_bytes()); // inheritable[1]
    v
}

/// Set `security.capability` (VFS_CAP_REVISION_2, effective) on an open file.
pub fn set_file_capabilities(fd: std::os::fd::RawFd, caps: u64) -> io::Result<()> {
    let v = vfs_cap_data(caps);
    // SAFETY: valid fd, NUL-terminated name, buffer of v.len() bytes.
    let rc = unsafe {
        libc::fsetxattr(fd, c"security.capability".as_ptr(), v.as_ptr().cast(), v.len(), 0)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// adbd `update_capabilities(path, caps)`: 0 removes a stale `security.capability` (result
/// ignored), otherwise sets it; returns whether it succeeded. Never follows a symlink in the last
/// component (`lsetxattr`/`lremovexattr`), so a raced symlink cannot redirect the change.
pub fn update_capabilities(path: &std::path::Path, caps: u64) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: valid C strings / buffer.
    unsafe {
        if caps == 0 {
            libc::lremovexattr(c.as_ptr(), c"security.capability".as_ptr());
            return true;
        }
        let v = vfs_cap_data(caps);
        libc::lsetxattr(c.as_ptr(), c"security.capability".as_ptr(), v.as_ptr().cast(), v.len(), 0)
            != -1
    }
}

/// [`update_capabilities`] on an already-open descriptor.
pub fn update_capabilities_fd(fd: std::os::fd::RawFd, caps: u64) -> bool {
    if caps == 0 {
        // SAFETY: valid fd and NUL-terminated name.
        unsafe { libc::fremovexattr(fd, c"security.capability".as_ptr()) };
        return true;
    }
    set_file_capabilities(fd, caps).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(path: &str, dir: bool) -> Option<(u32, u32, u32, u64)> {
        get_fs_config_with(path.as_bytes(), dir, |_| None)
            .map(|c| (c.mode, c.uid, c.gid, c.capabilities))
    }

    #[test]
    fn fnmatch_semantics() {
        assert!(fnmatch_noescape(b"system/bin/*", b"system/bin/sh"));
        assert!(fnmatch_noescape(b"system/bin/*", b"system/bin/a/b"));
        assert!(fnmatch_noescape(b"system/etc/rc.*", b"system/etc/rc.local"));
        assert!(fnmatch_noescape(b"a?c", b"abc"));
        assert!(fnmatch_noescape(b"a[b-d]c", b"acc"));
        assert!(!fnmatch_noescape(b"a[!b-d]c", b"acc"));
        assert!(fnmatch_noescape(b"*.rc", b"init.rc"));
        assert!(!fnmatch_noescape(b"system/bin/run-as", b"system/bin/run-as2"));
        let pat = b"a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        assert!(!fnmatch_noescape(pat, format!("{}c", "a".repeat(64)).as_bytes()));
        assert!(fnmatch_noescape(b"*", b""));
    }

    #[test]
    fn builtin_tables_match_libcutils() {
        assert_eq!(cfg("/system/bin/foo", false), Some((0o755, 0, 2000, 0)));
        assert_eq!(cfg("/system/bin/run-as", false), Some((0o750, 0, 2000, 0xc0)));
        assert_eq!(cfg("/system/xbin/su", false), Some((0o4750, 0, 2000, 0)));
        assert_eq!(cfg("/vendor/lib64/libx.so", false), None);
        assert_eq!(cfg("/data/local/tmp/x", false), None);
        assert_eq!(cfg("/data/app/x.apk", false), Some((0o644, 1000, 1000, 0)));
        // Directories: pattern + "/*" against input + "/".
        assert_eq!(cfg("/data/local/tmp", true), Some((0o771, 2000, 2000, 0)));
        assert_eq!(cfg("/data/local/tmp/sub", true), Some((0o771, 2000, 2000, 0)));
        assert_eq!(cfg("/data/misc/x", true), Some((0o1771, 1000, 9998, 0)));
        assert_eq!(cfg("/system/bin", true), Some((0o751, 0, 2000, 0)));
        assert_eq!(cfg("/foo", true), None);
        // Logical partition aliases.
        assert_eq!(cfg("/system/vendor/bin/hw/svc", false), Some((0o755, 0, 2000, 0)));
        assert_eq!(cfg("/vendor/odm/bin/x", false), Some((0o755, 0, 2000, 0)));
        // No normalisation, like libcutils.
        assert_eq!(cfg("/system/./bin/x", false), None);
    }

    #[test]
    fn override_files_take_precedence() {
        let mut rec = Vec::new();
        let prefix = b"system/bin/special\0\0";
        rec.extend_from_slice(&((16 + prefix.len()) as u16).to_le_bytes());
        rec.extend_from_slice(&0o700u16.to_le_bytes());
        rec.extend_from_slice(&1000u16.to_le_bytes());
        rec.extend_from_slice(&1001u16.to_le_bytes());
        rec.extend_from_slice(&5u64.to_le_bytes());
        rec.extend_from_slice(prefix);
        let read = |p: &str| (p == "/vendor/etc/fs_config_files").then(|| rec.clone());
        assert_eq!(
            get_fs_config_with(b"/system/bin/special", false, read),
            Some(FsConfig { mode: 0o700, uid: 1000, gid: 1001, capabilities: 5 })
        );
        let read = |p: &str| (p == "/vendor/etc/fs_config_files").then(|| rec.clone());
        assert_eq!(
            get_fs_config_with(b"/system/bin/other", false, read).map(|c| c.mode),
            Some(0o755)
        );
    }
}

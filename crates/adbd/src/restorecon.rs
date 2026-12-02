//! Pure-Rust `selinux_android_restorecon(path, 0)` (libselinux android-17.0.0_r1), used by the
//! sync service like AOSP `file_sync_service.cpp` (pushed files and `secure_mkdirs` dirs).
//!
//! - file_contexts: for each partition the first readable of
//!   `/system/etc/selinux/plat_file_contexts` (`/plat_file_contexts`),
//!   `/system_ext/etc/selinux/system_ext_file_contexts` (`/system_ext_file_contexts`),
//!   `/product/etc/selinux/product_file_contexts` (`/product_file_contexts`),
//!   `/vendor/etc/selinux/vendor_file_contexts` (`/vendor_file_contexts`),
//!   `/odm/etc/selinux/odm_file_contexts` (`/odm_file_contexts`), concatenated in that order.
//! - `label_file.c` matching: lines `regex [file-type] context`; specs without regex meta
//!   characters are moved to the end (`sort_specs`), the lookup scans from the last spec backwards
//!   (the last match wins), honours the optional file type and the stem optimisation, and the
//!   regex is anchored as `^<regex>$` (PCRE2 `DOTALL`); `<<none>>` means "do not label".
//! - restorecon: canonical path = realpath(dirname) + basename, `lstat`, look up, compare with
//!   `security.selinux` and `lsetxattr` when different. App data directories (`/data/data/…`,
//!   `/data/user*/…`, …) are labelled from `seapp_contexts` + `packages.list` by libselinux; that
//!   is not reproduced here and such paths are left untouched.
//! - Only when SELinux is enabled (`/sys/fs/selinux` mounted); failures are logged and ignored
//!   (adbd ignores `selinux_android_restorecon`'s result: "Not all filesystems support setting
//!   SELinux labels").

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const FILE_CONTEXT_PATHS: &[&[&str]] = &[
    &["/system/etc/selinux/plat_file_contexts", "/plat_file_contexts"],
    &["/system_ext/etc/selinux/system_ext_file_contexts", "/system_ext_file_contexts"],
    &["/product/etc/selinux/product_file_contexts", "/product_file_contexts"],
    &["/vendor/etc/selinux/vendor_file_contexts", "/vendor_file_contexts"],
    &["/odm/etc/selinux/odm_file_contexts", "/odm_file_contexts"],
];

const XATTR_SELINUX: &std::ffi::CStr = c"security.selinux";

struct Spec {
    regex_str: String,
    regex: OnceLock<Option<regex::bytes::Regex>>,
    /// `S_IFMT` bits, 0 = any file type.
    mode: u32,
    context: String,
    stem_id: Option<usize>,
    has_meta: bool,
}

/// A loaded file_contexts handle (`selabel_open(SELABEL_CTX_FILE)`).
pub struct FileContexts {
    specs: Vec<Spec>,
    stems: Vec<Vec<u8>>,
}

fn is_meta(c: u8) -> bool {
    matches!(c, b'.' | b'^' | b'$' | b'?' | b'*' | b'+' | b'|' | b'[' | b'(' | b'{')
}

/// `spec_hasMetaChars` (a `\` skips the next character).
fn has_meta_chars(re: &[u8]) -> bool {
    let mut i = 0;
    while i < re.len() {
        match re[i] {
            b'\\' => i += 1,
            c if is_meta(c) => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// `get_stem_from_spec`.
fn stem_len_of_spec(re: &[u8]) -> usize {
    let Some(rel) = re.get(1..).and_then(|r| r.iter().position(|&b| b == b'/')) else {
        return 0;
    };
    let end = rel + 1;
    if re[..end].iter().any(|&c| is_meta(c)) {
        return 0;
    }
    end
}

/// `get_stem_from_file_name`.
fn stem_len_of_file(key: &[u8]) -> usize {
    key.get(1..)
        .and_then(|r| r.iter().position(|&b| b == b'/'))
        .map(|p| p + 1)
        .unwrap_or(0)
}

/// `string_to_mode`.
#[allow(clippy::unnecessary_cast)] // mode_t is u16 on some targets
fn string_to_mode(t: &str) -> Option<u32> {
    Some(match t {
        "-b" => libc::S_IFBLK,
        "-c" => libc::S_IFCHR,
        "-d" => libc::S_IFDIR,
        "-p" => libc::S_IFIFO,
        "-l" => libc::S_IFLNK,
        "-s" => libc::S_IFSOCK,
        "--" => libc::S_IFREG,
        _ => return None,
    } as u32)
}

impl FileContexts {
    /// Parse file_contexts texts (in load order) and sort them like libselinux.
    pub fn parse<'a>(texts: impl IntoIterator<Item = &'a str>) -> Self {
        let mut fc = FileContexts { specs: Vec::new(), stems: Vec::new() };
        for text in texts {
            for line in text.lines() {
                let line = line.trim_start();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let items: Vec<&str> = line.split_whitespace().collect();
                let (re, ty, ctx) = match items.as_slice() {
                    [re, ctx] => (*re, None, *ctx),
                    [re, ty, ctx, ..] => (*re, Some(*ty), *ctx),
                    _ => continue, // "missing fields": skipped
                };
                let mode = match ty {
                    None => 0,
                    Some(t) => match string_to_mode(t) {
                        Some(m) => m,
                        None => continue, // "invalid file type"
                    },
                };
                let stem_len = stem_len_of_spec(re.as_bytes());
                let stem_id = (stem_len > 0).then(|| {
                    let stem = &re.as_bytes()[..stem_len];
                    match fc.stems.iter().position(|s| s == stem) {
                        Some(i) => i,
                        None => {
                            fc.stems.push(stem.to_vec());
                            fc.stems.len() - 1
                        }
                    }
                });
                fc.specs.push(Spec {
                    regex_str: re.to_string(),
                    regex: OnceLock::new(),
                    mode,
                    context: ctx.to_string(),
                    stem_id,
                    has_meta: has_meta_chars(re.as_bytes()),
                });
            }
        }
        // `sort_specs`: regex specs first (original order), then exact paths (original order).
        let (mut meta, exact): (Vec<Spec>, Vec<Spec>) =
            fc.specs.into_iter().partition(|s| s.has_meta);
        meta.extend(exact);
        fc.specs = meta;
        fc
    }

    /// `selabel_lookup(handle, key, mode)`: the context, or `None` (no match / `<<none>>`).
    pub fn lookup(&self, key: &[u8], mode: u32) -> Option<&str> {
        // Remove duplicate slashes and a trailing slash.
        let mut clean = Vec::with_capacity(key.len());
        for &b in key {
            if b == b'/' && clean.last() == Some(&b'/') {
                continue;
            }
            clean.push(b);
        }
        if clean.is_empty() {
            return None;
        }
        if clean.len() > 1 && clean.last() == Some(&b'/') {
            clean.pop();
        }
        let key = &clean[..];
        let file_stem_len = stem_len_of_file(key);
        let file_stem = (file_stem_len > 0)
            .then(|| self.stems.iter().position(|s| s[..] == key[..file_stem_len]))
            .flatten();
        let mode = mode & s_ifmt();
        for spec in self.specs.iter().rev() {
            let stem_ok = spec.stem_id.is_none() || spec.stem_id == file_stem;
            if !stem_ok || (mode != 0 && spec.mode != 0 && mode != spec.mode) {
                continue;
            }
            let re = spec.regex.get_or_init(|| {
                regex::bytes::RegexBuilder::new(&format!("^{}$", spec.regex_str))
                    .unicode(false)
                    .dot_matches_new_line(true)
                    .build()
                    .ok()
            });
            let Some(re) = re else {
                return None; // invalid regex: libselinux fails the lookup
            };
            if re.is_match(key) {
                if spec.context == "<<none>>" {
                    return None;
                }
                return Some(&spec.context);
            }
        }
        None
    }

    fn load() -> Option<Self> {
        let mut texts = Vec::new();
        for alts in FILE_CONTEXT_PATHS {
            for p in alts.iter() {
                if let Ok(t) = std::fs::read(p) {
                    texts.push(String::from_utf8_lossy(&t).into_owned());
                    break;
                }
            }
        }
        if texts.is_empty() {
            return None;
        }
        Some(Self::parse(texts.iter().map(String::as_str)))
    }
}

#[allow(clippy::unnecessary_cast)] // mode_t is u16 on some targets
fn s_ifmt() -> u32 {
    libc::S_IFMT as u32
}

/// `S_IFREG` as `u32`.
#[allow(clippy::unnecessary_cast)]
pub fn s_ifreg() -> u32 {
    libc::S_IFREG as u32
}

static HANDLE: OnceLock<Option<FileContexts>> = OnceLock::new();

fn handle() -> Option<&'static FileContexts> {
    HANDLE.get_or_init(FileContexts::load).as_ref()
}

/// `is_selinux_enabled()`: selinuxfs mounted.
pub fn selinux_enabled() -> bool {
    Path::new("/sys/fs/selinux/enforce").exists()
}

/// libselinux `is_app_data_path` (labelled from seapp_contexts, not file_contexts).
pub fn is_app_data_path(p: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] =
        &[b"/data/data/", b"/data/user/", b"/data/user_de/", b"/data/storage_area/"];
    const UUID: &str = "????????-????-????-????-????????????";
    if PREFIXES.iter().any(|pre| p.starts_with(pre)) {
        return true;
    }
    let pats = [
        format!("/mnt/expand/{UUID}/user"),
        format!("/mnt/expand/{UUID}/user_de"),
        "/data/misc_ce/*/sdksandbox".to_string(),
        "/data/misc_de/*/sdksandbox".to_string(),
        format!("/mnt/expand/{UUID}/misc_ce/*/sdksandbox"),
        format!("/mnt/expand/{UUID}/misc_de/*/sdksandbox"),
    ];
    pats.iter().any(|pat| fnmatch_pathname_leading_dir(pat.as_bytes(), p))
}

/// `fnmatch(pat, s, FNM_PATHNAME | FNM_LEADING_DIR)` for patterns made of `?`/`*`/literals.
fn fnmatch_pathname_leading_dir(pat: &[u8], s: &[u8]) -> bool {
    let pc: Vec<&[u8]> = pat.split(|&b| b == b'/').collect();
    let sc: Vec<&[u8]> = s.split(|&b| b == b'/').collect();
    if sc.len() < pc.len() {
        return false;
    }
    pc.iter()
        .zip(sc.iter())
        .all(|(p, c)| crate::fs_config::fnmatch_noescape(p, c))
}

/// Canonical path like `selinux_android_restorecon_common`.
fn canonical_path(path: &Path) -> io::Result<PathBuf> {
    let base = path.file_name();
    match base {
        None => std::fs::canonicalize(path),
        Some(b) if b == "." || b == ".." => std::fs::canonicalize(path),
        Some(b) => {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            Ok(std::fs::canonicalize(parent)?.join(b))
        }
    }
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn read_label(get: impl Fn(*mut libc::c_void, usize) -> isize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 256];
    loop {
        let n = get(buf.as_mut_ptr().cast(), buf.len());
        if n >= 0 {
            buf.truncate(n as usize);
            while buf.last() == Some(&0) {
                buf.pop();
            }
            return Some(buf);
        }
        if io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) && buf.len() < 65536 {
            buf.resize(buf.len() * 4, 0);
            continue;
        }
        return None;
    }
}

/// The label file_contexts assigns to `path` (canonicalised) for file type `mode`.
pub fn label_for(path: &Path, mode: u32) -> Option<String> {
    let fc = handle()?;
    let canon = canonical_path(path).ok()?;
    let key = canon.as_os_str().as_bytes();
    if is_app_data_path(key) {
        return None;
    }
    fc.lookup(key, mode).map(str::to_string)
}

/// Label an open descriptor as if it were `path` (used for files written to a temporary name
/// and renamed into place, so the label matches the final path).
pub fn restorecon_fd_as(fd: std::os::fd::RawFd, path: &Path, mode: u32) {
    if !selinux_enabled() {
        return;
    }
    let Some(ctx) = label_for(path, mode) else { return };
    // SAFETY: valid fd and buffers.
    let old = read_label(|b, n| unsafe { libc::fgetxattr(fd, XATTR_SELINUX.as_ptr(), b, n) });
    if old.as_deref() == Some(ctx.as_bytes()) {
        return;
    }
    let mut v = ctx.into_bytes();
    v.push(0);
    // SAFETY: valid fd and buffer.
    if unsafe { libc::fsetxattr(fd, XATTR_SELINUX.as_ptr(), v.as_ptr().cast(), v.len(), 0) } != 0 {
        tracing::warn!(
            "SELinux: Could not set context for {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
    }
}

/// `selinux_android_restorecon(path, 0)`; errors are logged (adbd ignores the result).
pub fn restorecon(path: &Path) {
    if !selinux_enabled() || handle().is_none() {
        return;
    }
    if let Err(e) = restorecon_inner(path) {
        tracing::warn!("SELinux: Could not set context for {}: {e}", path.display());
    }
}

fn restorecon_inner(path: &Path) -> io::Result<()> {
    let canon = canonical_path(path)?;
    let meta = std::fs::symlink_metadata(&canon)?;
    use std::os::unix::fs::MetadataExt;
    let Some(ctx) = label_for(&canon, meta.mode()) else {
        return Ok(()); // no match: not an error
    };
    let c = cstr(&canon)?;
    // SAFETY: valid C string and buffers.
    let old = read_label(|b, n| unsafe { libc::lgetxattr(c.as_ptr(), XATTR_SELINUX.as_ptr(), b, n) });
    if old.as_deref() == Some(ctx.as_bytes()) {
        return Ok(());
    }
    let mut v = ctx.into_bytes();
    v.push(0);
    // SAFETY: valid C strings and buffer.
    let rc = unsafe {
        libc::lsetxattr(c.as_ptr(), XATTR_SELINUX.as_ptr(), v.as_ptr().cast(), v.len(), 0)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAT: &str = r#"
# comment
/                   u:object_r:rootfs:s0
/data(/.*)?         u:object_r:system_data_file:s0
/data/local/tmp(/.*)?  u:object_r:shell_data_file:s0
/data/local/tmp     -d  u:object_r:shell_data_root_file:s0
/system(/.*)?       u:object_r:system_file:s0
/system/bin/sh      --  u:object_r:shell_exec:s0
/system/lib(64)?(/.*)?\.so   u:object_r:system_lib_file:s0
/dev/null           -c  u:object_r:null_device:s0
/mnt/skip(/.*)?     <<none>>
"#;
    const VENDOR: &str = r#"
/system/bin/sh   u:object_r:vendor_override_exec:s0
/data/local/tmp/special(/.*)?  u:object_r:vendor_tmp:s0
"#;

    #[test]
    fn lookup_follows_libselinux_ordering() {
        let fc = FileContexts::parse([PLAT, VENDOR]);
        let reg = s_ifreg();
        let dir = 0o040000u32;
        assert_eq!(fc.lookup(b"/data/local/tmp/x", reg), Some("u:object_r:shell_data_file:s0"));
        // Exact specs sort last and win; the later exact spec (vendor) beats the earlier one.
        assert_eq!(fc.lookup(b"/system/bin/sh", reg), Some("u:object_r:vendor_override_exec:s0"));
        // File-type field: the `-d` exact spec only applies to directories.
        assert_eq!(fc.lookup(b"/data/local/tmp", dir), Some("u:object_r:shell_data_root_file:s0"));
        assert_eq!(fc.lookup(b"/data/local/tmp", reg), Some("u:object_r:shell_data_file:s0"));
        // Later regex specs win over earlier ones.
        assert_eq!(fc.lookup(b"/data/local/tmp/special/f", reg), Some("u:object_r:vendor_tmp:s0"));
        // Anchoring: no partial match.
        assert_eq!(fc.lookup(b"/datax", reg), None);
        assert_eq!(fc.lookup(b"/system/lib64/libc.so", reg), Some("u:object_r:system_lib_file:s0"));
        assert_eq!(fc.lookup(b"//data//x/", reg), Some("u:object_r:system_data_file:s0"));
        assert_eq!(fc.lookup(b"/mnt/skip/a", reg), None);
        assert_eq!(fc.lookup(b"/", dir), Some("u:object_r:rootfs:s0"));
    }

    #[test]
    fn app_data_paths() {
        assert!(is_app_data_path(b"/data/data/com.x/f"));
        assert!(is_app_data_path(b"/data/user/0/com.x"));
        assert!(is_app_data_path(b"/data/misc_ce/0/sdksandbox/x"));
        assert!(is_app_data_path(
            b"/mnt/expand/01234567-89ab-cdef-0123-456789abcdef/user/0/x"
        ));
        assert!(!is_app_data_path(b"/data/local/tmp/x"));
        assert!(!is_app_data_path(b"/data/misc_ce/0/other"));
    }
}

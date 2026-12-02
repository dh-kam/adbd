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
//!   `security.selinux` and `lsetxattr` when different.
//! - App data directories (`/data/data/<pkg>/…`, `/data/user*/<n>/<pkg>/…`, …): libselinux
//!   (`pkgdir_selabel_lookup`) computes the label from `seapp_contexts` + `packages.list`, and the
//!   result depends only on the package and user — every path below a package directory gets the
//!   same type and MLS categories as the package directory installd created. Instead of porting
//!   the seapp_contexts engine we copy the package directory's current label. Limitation: if
//!   installd left the package directory mislabelled we propagate that label, and the package
//!   directory itself (or paths not below a package directory) is left untouched.
//! - Specs whose regex uses PCRE2-only syntax the Rust engine cannot express are skipped (logged
//!   once); literal `{` that PCRE accepts is translated.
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
            let re = spec.regex.get_or_init(|| compile_spec_regex(&spec.regex_str));
            let Some(re) = re else {
                // PCRE2-only syntax the Rust engine cannot express: skip this spec (logged
                // once when it was first compiled) instead of failing every lookup.
                continue;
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

/// PCRE2 treats a `{` that does not start a valid quantifier (`{n}`, `{n,}`, `{n,m}`, and since
/// PCRE2 10.43 `{,m}`) as a literal; the Rust engine rejects it. Escape such braces (and the
/// matching literal `}`), which is an exact translation.
fn translate_pcre_braces(re: &str) -> String {
    let b = re.as_bytes();
    let mut out = String::with_capacity(re.len() + 4);
    let mut i = 0;
    let mut in_class = false;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' {
            let end = (i + 2).min(b.len());
            out.push_str(&re[i..end]);
            i = end;
            continue;
        }
        if in_class {
            if c == b']' {
                in_class = false;
            }
        } else if c == b'[' {
            in_class = true;
            out.push('[');
            i += 1;
            // A leading `^` and/or `]` are part of the class.
            if b.get(i) == Some(&b'^') {
                out.push('^');
                i += 1;
            }
            if b.get(i) == Some(&b']') {
                out.push(']');
                i += 1;
            }
            continue;
        } else if c == b'{' {
            let close = b[i..].iter().position(|&x| x == b'}').map(|p| i + p);
            let valid = close.is_some_and(|e| {
                let body = &re[i + 1..e];
                let (lo, hi) = match body.split_once(',') {
                    Some((lo, hi)) => (lo.trim(), Some(hi.trim())),
                    None => (body, None),
                };
                let num = |s: &str| !s.is_empty() && s.bytes().all(|d| d.is_ascii_digit());
                match hi {
                    None => num(lo),
                    Some(hi) => (num(lo) && (hi.is_empty() || num(hi))) || (lo.is_empty() && num(hi)),
                }
            });
            if valid {
                let e = close.unwrap();
                let body = &re[i + 1..e];
                // `{,m}` -> `{0,m}` (PCRE2 10.43 semantics).
                if body.starts_with(',') {
                    out.push_str("{0");
                    out.push_str(body);
                    out.push('}');
                } else {
                    out.push_str(&re[i..=e]);
                }
                i = e + 1;
                continue;
            }
            out.push_str("\\{");
            i += 1;
            continue;
        } else if c == b'}' {
            out.push_str("\\}");
            i += 1;
            continue;
        }
        out.push(c as char);
        i += 1;
    }
    out
}

/// Compile a file_contexts regex anchored as `^...$` (PCRE2 `DOTALL`). Specs using PCRE-only
/// constructs (look-around, back-references, possessive quantifiers, ...) yield `None` and are
/// logged once; callers skip them.
fn compile_spec_regex(re: &str) -> Option<regex::bytes::Regex> {
    let build = |r: &str| {
        regex::bytes::RegexBuilder::new(&format!("^{r}$"))
            .unicode(false)
            .dot_matches_new_line(true)
            .build()
    };
    match build(re) {
        Ok(r) => Some(r),
        Err(first) => match build(&translate_pcre_braces(re)) {
            Ok(r) => Some(r),
            Err(_) => {
                tracing::warn!(
                    "SELinux: skipping file_contexts spec {re:?} (unsupported regex: {first})"
                );
                None
            }
        },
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

/// Length of the package directory prefix (`/data/data/<pkg>`, `/data/user/<n>/<pkg>`, …) of an
/// app data path, following libselinux `extract_pkgname_and_userid`.
fn package_root_len(p: &[u8]) -> Option<usize> {
    const UUID: &[u8] = b"????????-????-????-????-????????????";
    // `U` = numeric user id, `X` = expand volume UUID, `P` = package name.
    const LAYOUTS: &[&[&[u8]]] = &[
        &[b"data", b"data", b"P"],
        &[b"data", b"user", b"U", b"P"],
        &[b"data", b"user_de", b"U", b"P"],
        &[b"data", b"storage_area", b"U", b"P"],
        &[b"mnt", b"expand", b"X", b"user", b"U", b"P"],
        &[b"mnt", b"expand", b"X", b"user_de", b"U", b"P"],
        &[b"data", b"misc_ce", b"U", b"sdksandbox", b"P"],
        &[b"data", b"misc_de", b"U", b"sdksandbox", b"P"],
        &[b"mnt", b"expand", b"X", b"misc_ce", b"U", b"sdksandbox", b"P"],
        &[b"mnt", b"expand", b"X", b"misc_de", b"U", b"sdksandbox", b"P"],
    ];
    let rest = p.strip_prefix(b"/")?;
    let comps: Vec<&[u8]> = rest.split(|&b| b == b'/').collect();
    'layout: for layout in LAYOUTS {
        if comps.len() < layout.len() {
            continue;
        }
        let mut len = 0usize;
        for (want, got) in layout.iter().zip(comps.iter()) {
            let ok = match *want {
                b"U" => !got.is_empty() && got.iter().all(u8::is_ascii_digit),
                b"X" => crate::fs_config::fnmatch_noescape(UUID, got),
                b"P" => !got.is_empty() && *got != b"." && *got != b"..",
                lit => lit == *got,
            };
            if !ok {
                continue 'layout;
            }
            len += 1 + got.len();
        }
        return Some(len);
    }
    None
}

/// App data label (see module docs): the package directory's label for paths strictly below it.
fn app_data_label(canon: &[u8]) -> Option<String> {
    label_below_root(canon, package_root_len(canon)?, XATTR_SELINUX)
}

fn label_below_root(canon: &[u8], root_len: usize, xattr: &std::ffi::CStr) -> Option<String> {
    if canon.len() <= root_len + 1 {
        return None; // the package directory itself: owned by installd
    }
    let root = CString::new(&canon[..root_len]).ok()?;
    // SAFETY: valid C string and buffers.
    let label = read_label(|b, n| unsafe { libc::lgetxattr(root.as_ptr(), xattr.as_ptr(), b, n) })?;
    if label.is_empty() {
        return None;
    }
    String::from_utf8(label).ok()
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
    // restorecon_sb: no file_contexts match -> nothing to do, even for app data.
    let ctx = fc.lookup(key, mode)?;
    if is_app_data_path(key) {
        return app_data_label(key);
    }
    Some(ctx.to_string())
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

    #[test]
    fn app_data_package_roots() {
        let root = |p: &[u8]| package_root_len(p).map(|n| String::from_utf8_lossy(&p[..n]).into_owned());
        assert_eq!(root(b"/data/data/com.x/files/a").as_deref(), Some("/data/data/com.x"));
        assert_eq!(root(b"/data/data/com.x").as_deref(), Some("/data/data/com.x"));
        assert_eq!(root(b"/data/user/10/com.x/f").as_deref(), Some("/data/user/10/com.x"));
        assert_eq!(root(b"/data/user_de/0/com.x/f").as_deref(), Some("/data/user_de/0/com.x"));
        assert_eq!(
            root(b"/data/misc_ce/0/sdksandbox/com.x/s").as_deref(),
            Some("/data/misc_ce/0/sdksandbox/com.x")
        );
        assert_eq!(
            root(b"/mnt/expand/01234567-89ab-cdef-0123-456789abcdef/user/0/com.x/f").as_deref(),
            Some("/mnt/expand/01234567-89ab-cdef-0123-456789abcdef/user/0/com.x")
        );
        assert_eq!(root(b"/data/user/abc/com.x/f"), None);
        assert_eq!(root(b"/data/data/"), None);
        assert_eq!(root(b"/data/local/tmp/x"), None);
    }

    /// M3: files below a package directory get the package directory's label (type + MLS
    /// categories), the package directory itself is untouched.
    #[test]
    fn app_data_label_copies_package_dir_label() {
        let base = std::env::temp_dir().join(format!("rc_app_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("pkg/files")).unwrap();
        let pkg_path = base.join("pkg");
        let pkg = cstr(&pkg_path).unwrap();
        // `security.selinux` needs SELinux/CAP_SYS_ADMIN; use a user xattr for the test.
        let xattr = c"user.rc_test";
        let label = b"u:object_r:app_data_file:s0:c10,c256,c512,c768\0";
        // SAFETY: valid C strings and buffer.
        let rc = unsafe {
            libc::lsetxattr(pkg.as_ptr(), xattr.as_ptr(), label.as_ptr().cast(), label.len(), 0)
        };
        if rc != 0 {
            eprintln!("user xattrs unsupported here ({}); skipping", io::Error::last_os_error());
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let root_len = pkg_path.as_os_str().len();
        let file = base.join("pkg/files/new.txt");
        assert_eq!(
            label_below_root(file.as_os_str().as_bytes(), root_len, xattr).as_deref(),
            Some("u:object_r:app_data_file:s0:c10,c256,c512,c768")
        );
        assert_eq!(label_below_root(pkg_path.as_os_str().as_bytes(), root_len, xattr), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// L5: a spec the Rust engine cannot compile is skipped instead of failing every lookup;
    /// a PCRE literal `{` is translated.
    #[test]
    fn unsupported_regex_spec_is_skipped() {
        let fc = FileContexts::parse([r#"
/data(/.*)?              u:object_r:system_data_file:s0
/data/(?!local).*        u:object_r:lookahead:s0
/data/a\1b               u:object_r:backref:s0
/data/x{y(/.*)?          u:object_r:brace:s0
/data/q{,2}              u:object_r:bounded:s0
"#]);
        let reg = s_ifreg();
        assert_eq!(fc.lookup(b"/data/foo", reg), Some("u:object_r:system_data_file:s0"));
        assert_eq!(fc.lookup(b"/data/x{y/z", reg), Some("u:object_r:brace:s0"));
        assert_eq!(fc.lookup(b"/data/qq", reg), Some("u:object_r:bounded:s0"));
        assert_eq!(translate_pcre_braces(r"a{2}b{c}[{]"), r"a{2}b\{c\}[{]");
    }
}

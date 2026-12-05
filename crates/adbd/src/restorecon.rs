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
//! - App data paths (`is_app_data_path`: `/data/data/…`, `/data/user{,_de}/…`,
//!   `/data/storage_area/…`, `/mnt/expand/<uuid>/user{,_de}/…`, `…/misc_{ce,de}/<n>/sdksandbox`):
//!   when file_contexts matched, `pkgdir_selabel_lookup` replaces the type and MLS range of that
//!   context using seapp_contexts and the package's `packages.list` entry (see [`crate::seapp`]).
//!   Paths that do not name a package (e.g. `/data/user/0`) keep the file_contexts label; an
//!   unknown package or a failed lookup leaves the file unchanged.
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

/// `restorecon_sb`'s label computation for a canonical path: `Ok(None)` when file_contexts has
/// no match (nothing to do, even for app data), the file_contexts context otherwise, replaced by
/// `pkgdir_selabel_lookup`'s seapp_contexts label for app data paths. `Err` means the app data
/// lookup failed and restorecon must not relabel.
pub fn compute_label(
    fc: &FileContexts,
    key: &[u8],
    mode: u32,
    app: &dyn Fn() -> AppData,
) -> Result<Option<String>, String> {
    let Some(ctx) = fc.lookup(key, mode) else { return Ok(None) };
    if is_app_data_path(key) {
        let app = app();
        let env = crate::seapp::AppDataEnv {
            seapp: &app.seapp,
            packages: &app.packages,
            username_of: &app.username_of,
            check_context: &app.check_context,
        };
        if let Some(label) = crate::seapp::pkgdir_selabel_lookup(key, ctx, &env)? {
            return Ok(Some(label));
        }
    }
    Ok(Some(ctx.to_string()))
}

/// What app data labelling uses: seapp_contexts, a packages.list snapshot, `getpwuid` and
/// `security_check_context`.
#[derive(Clone)]
pub struct AppData {
    pub seapp: std::sync::Arc<crate::seapp::SeappContexts>,
    pub packages: std::sync::Arc<crate::seapp::PackageList>,
    pub username_of: fn(u32) -> Option<String>,
    pub check_context: fn(&str) -> bool,
}

/// seapp_contexts are loaded once per process like libselinux (`seapp_once`). libselinux also
/// parses packages.list only once, so packages installed after adbd's first app data lookup
/// could never be labelled; we re-read it whenever its modification time changes.
fn app_data() -> AppData {
    use std::sync::{Arc, Mutex};
    static SEAPP: OnceLock<Arc<crate::seapp::SeappContexts>> = OnceLock::new();
    type Cached = Option<(Option<std::time::SystemTime>, Arc<crate::seapp::PackageList>)>;
    static PACKAGES: Mutex<Cached> = Mutex::new(None);
    let seapp = SEAPP.get_or_init(|| Arc::new(crate::seapp::SeappContexts::load())).clone();
    let mtime = std::fs::metadata(crate::seapp::PACKAGES_LIST).and_then(|m| m.modified()).ok();
    let mut cache = PACKAGES.lock().unwrap_or_else(|e| e.into_inner());
    let packages = match &*cache {
        Some((t, list)) if *t == mtime => list.clone(),
        _ => {
            let text = std::fs::read(crate::seapp::PACKAGES_LIST).unwrap_or_else(|e| {
                tracing::error!("SELinux: Could NOT parse package list: {e}");
                Vec::new()
            });
            let list = Arc::new(crate::seapp::PackageList::parse(&String::from_utf8_lossy(&text)));
            *cache = Some((mtime, list.clone()));
            list
        }
    };
    AppData { seapp, packages, username_of: getpwuid_name, check_context: security_check_context }
}

/// `getpwuid(uid)->pw_name` (bionic resolves AIDs, OEM ranges and the partition passwd files).
fn getpwuid_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 1024];
    // SAFETY: zeroed passwd is a valid out-parameter.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: valid buffers; `out` is set to `&pw` or null.
    let rc = unsafe { libc::getpwuid_r(uid as libc::uid_t, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() || pw.pw_name.is_null() {
        return None;
    }
    // SAFETY: pw_name points into `buf` and is NUL-terminated.
    let name = unsafe { std::ffi::CStr::from_ptr(pw.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

/// `security_check_context`: the kernel validates a context written to selinuxfs.
fn security_check_context(ctx: &str) -> bool {
    use std::io::Write;
    let Ok(mut f) = std::fs::OpenOptions::new().read(true).write(true).open("/sys/fs/selinux/context")
    else {
        return false;
    };
    let mut v = ctx.as_bytes().to_vec();
    v.push(0);
    f.write(&v).is_ok()
}

/// The label `selinux_android_restorecon` assigns to `path` (canonicalised) for file type
/// `mode`; `None` when nothing should be set (no match or a failed app data lookup, logged).
pub fn label_for(path: &Path, mode: u32) -> Option<String> {
    let fc = handle()?;
    let canon = canonical_path(path).ok()?;
    match compute_label(fc, canon.as_os_str().as_bytes(), mode, &app_data) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("SELinux: {e}");
            tracing::warn!("SELinux: Could not set context for {}", canon.display());
            None
        }
    }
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
        return Ok(()); // no match (or a failed app data lookup, already logged)
    };
    let c = cstr(&canon)?;
    // SAFETY: valid C string and buffers.
    let old = read_label(|b, n| unsafe { libc::lgetxattr(c.as_ptr(), XATTR_SELINUX.as_ptr(), b, n) })
        .ok_or_else(io::Error::last_os_error)?; // `lgetfilecon` failure: restorecon_sb fails
    if old == ctx.as_bytes() {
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

    /// `restorecon_sb` + `pkgdir_selabel_lookup` with fixture file_contexts / seapp_contexts /
    /// packages.list (rules quoted from android-17.0.0_r1 sepolicy).
    #[test]
    fn app_data_labels_from_seapp_contexts() {
        use std::sync::Arc;
        // plat_file_contexts: `/data/data(/.*)?  u:object_r:app_data_file:s0`,
        // `/data/user(_de)?(/.*)?  u:object_r:system_data_file:s0` (as in sepolicy).
        let fc = FileContexts::parse([r#"
/data(/.*)?                 u:object_r:system_data_file:s0
/data/data(/.*)?            u:object_r:app_data_file:s0
/data/user(_de)?(/.*)?      u:object_r:system_data_file:s0
/data/user/[0-9]+(/.*)?     u:object_r:app_data_file:s0
/data/user_de/[0-9]+(/.*)?  u:object_r:app_data_file:s0
"#]);
        let seapp = crate::seapp::SeappContexts::parse([(
            "user=system seinfo=platform domain=system_app type=system_app_data_file\n\
             user=_app seinfo=platform domain=platform_app_36 type=app_data_file levelFrom=user\n\
             user=_app isPrivApp=true domain=priv_app_36 type=privapp_data_file levelFrom=user\n\
             user=_app minTargetSdkVersion=34 domain=untrusted_app_34 type=app_data_file levelFrom=all\n\
             user=_app domain=untrusted_app_25 type=app_data_file levelFrom=user\n",
            "system",
        )])
        .unwrap();
        let packages = crate::seapp::PackageList::parse(
            "com.example 10123 1 /data/user/0/com.example default:targetSdkVersion=35 3003\n\
             com.android.settings 1000 0 /data/user/0/com.android.settings platform:privapp:targetSdkVersion=36 none\n\
             com.android.priv 10050 0 /data/user/0/com.android.priv default:privapp:targetSdkVersion=36 none\n\
             com.bad 10051 0 /data/user/0/com.bad default:targetSdkVersion=36 none\n",
        );
        let app = AppData {
            seapp: Arc::new(seapp),
            packages: Arc::new(packages),
            username_of: |id| (id == 1000).then(|| "system".to_string()),
            check_context: |_| true,
        };
        let reg = s_ifreg();
        let label = |p: &str| compute_label(&fc, p.as_bytes(), reg, &|| app.clone());
        // Untrusted app (targetSdk 35 >= 34): levelFrom=all -> c123,c256,c512,c768.
        assert_eq!(
            label("/data/data/com.example/files/a.txt").unwrap().as_deref(),
            Some("u:object_r:app_data_file:s0:c123,c256,c512,c768")
        );
        // The package directory itself is relabelled too.
        assert_eq!(
            label("/data/user/0/com.example").unwrap().as_deref(),
            Some("u:object_r:app_data_file:s0:c123,c256,c512,c768")
        );
        // Secondary user 10: uid 1010123 -> userid c522.
        assert_eq!(
            label("/data/user_de/10/com.example/x").unwrap().as_deref(),
            Some("u:object_r:app_data_file:s0:c123,c256,c522,c768")
        );
        // uid 1000 (getpwuid -> "system"): no levelFrom, the file_contexts range s0 stays.
        assert_eq!(
            label("/data/user_de/0/com.android.settings/shared_prefs/p.xml").unwrap().as_deref(),
            Some("u:object_r:system_app_data_file:s0")
        );
        assert_eq!(
            label("/data/user/0/com.android.priv/f").unwrap().as_deref(),
            Some("u:object_r:privapp_data_file:s0:c512,c768")
        );
        // Not a package path: the file_contexts label.
        assert_eq!(label("/data/user/0").unwrap().as_deref(), Some("u:object_r:app_data_file:s0"));
        assert_eq!(label("/data/local/tmp/x").unwrap().as_deref(), Some("u:object_r:system_data_file:s0"));
        // Unknown package: restorecon fails (no relabel).
        assert!(label("/data/data/com.unknown/f").is_err());
        // No file_contexts match at all: nothing to do even for app data.
        let empty = FileContexts::parse(["/system(/.*)? u:object_r:system_file:s0\n"]);
        assert_eq!(compute_label(&empty, b"/data/data/com.example/f", reg, &|| app.clone()).unwrap(), None);
        // security_check_context rejecting the computed context fails the lookup.
        let bad = AppData { check_context: |_| false, ..app.clone() };
        assert!(compute_label(&fc, b"/data/data/com.bad/f", reg, &|| bad.clone()).is_err());
        // ... but an unchanged context is not checked.
        assert_eq!(
            compute_label(&fc, b"/data/user/0", reg, &|| bad.clone()).unwrap().as_deref(),
            Some("u:object_r:app_data_file:s0")
        );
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

//! Pure-Rust port of the app-data part of libselinux android (android-17.0.0_r1):
//! `android_seapp.c` (seapp_contexts parsing, sorting and `SEAPP_TYPE` lookup, `parse_seinfo`,
//! `set_range_from_level`), `android.c` (`extract_pkgname_and_userid`), `android_device.c`
//! (`pkgdir_selabel_lookup`), `context.c` (`context_new` / `context_*_set` / `context_str`) and
//! libpackagelistparser (`/data/system/packages.list`).
//!
//! `selinux_android_restorecon(path, 0)` (what adbd's sync service calls) labels a path below an
//! app data directory from seapp_contexts instead of file_contexts: the file_contexts context is
//! the starting point, its type is replaced with the `type=` of the first matching seapp_contexts
//! entry and its MLS range with the `levelFrom=` categories (or `level=`).

use std::collections::HashMap;

/// `AID_USER_OFFSET`.
pub const AID_USER_OFFSET: u32 = 100_000;
const AID_APP_START: u32 = 10_000;
const AID_SDK_SANDBOX_PROCESS_START: u32 = 20_000;
const AID_PCC_COMPONENT_PROCESS_START: u32 = 30_000;
const AID_PCC_COMPONENT_PROCESS_END: u32 = 39_999;
const AID_ISOLATED_START: u32 = 90_000;
/// `CAT_MAPPING_MAX_ID`.
const CAT_MAPPING_MAX_ID: u32 = 1 << 16;
/// `SEINFO_BUFSIZ`.
const SEINFO_BUFSIZ: usize = 256;

/// The seapp_contexts locations (`seapp_context_paths`): for each partition the first readable
/// file is used.
pub const SEAPP_CONTEXT_PATHS: &[(&[&str], &str)] = &[
    (
        &[
            "/system/etc/selinux/plat_seapp_contexts",
            "/plat_seapp_contexts",
        ],
        "system",
    ),
    (
        &[
            "/system_ext/etc/selinux/system_ext_seapp_contexts",
            "/system_ext_seapp_contexts",
        ],
        "system_ext",
    ),
    (
        &[
            "/product/etc/selinux/product_seapp_contexts",
            "/product_seapp_contexts",
        ],
        "product",
    ),
    (
        &[
            "/vendor/etc/selinux/vendor_seapp_contexts",
            "/vendor_seapp_contexts",
        ],
        "vendor",
    ),
    (
        &["/odm/etc/selinux/odm_seapp_contexts", "/odm_seapp_contexts"],
        "odm",
    ),
];

/// `PACKAGES_LIST_FILE`.
pub const PACKAGES_LIST: &str = "/data/system/packages.list";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LevelFrom {
    #[default]
    None,
    App,
    User,
    All,
}

#[derive(Clone, Debug, Default)]
struct PrefixStr {
    s: Option<String>,
    is_prefix: bool,
}

impl PrefixStr {
    fn len(&self) -> usize {
        self.s.as_ref().map_or(0, String::len)
    }

    /// `strcasecmp` / `strncasecmp(value, str, len - 1)` for a `*` suffix.
    fn matches(&self, value: &str) -> bool {
        let Some(s) = &self.s else { return true };
        if self.is_prefix {
            let pre = &s.as_bytes()[..s.len() - 1];
            value.len() >= pre.len() && value.as_bytes()[..pre.len()].eq_ignore_ascii_case(pre)
        } else {
            value.eq_ignore_ascii_case(s)
        }
    }
}

/// `struct seapp_context`.
#[derive(Clone, Debug, Default)]
struct SeappContext {
    is_system_server: bool,
    is_ephemeral_app_set: bool,
    is_ephemeral_app: bool,
    user: PrefixStr,
    seinfo: Option<String>,
    name: PrefixStr,
    is_priv_app_set: bool,
    is_priv_app: bool,
    min_target_sdk_version: i32,
    from_run_as: bool,
    is_isolated_compute_app: bool,
    is_sdk_sandbox_audit: bool,
    is_sdk_sandbox_next: bool,
    domain: Option<String>,
    ty: Option<String>,
    level: Option<String>,
    level_from: LevelFrom,
    partition: String,
}

/// `is_platform`: system, system_ext and product are platform; vendor and odm are not.
fn is_platform(partition: &str) -> bool {
    matches!(partition, "system" | "system_ext" | "product")
}

/// `seapp_context_cmp`.
fn seapp_context_cmp(s1: &SeappContext, s2: &SeappContext) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let first = |b: bool| if b { Less } else { Greater };
    if s1.is_system_server != s2.is_system_server {
        return first(s1.is_system_server);
    }
    if s1.is_ephemeral_app_set != s2.is_ephemeral_app_set {
        return first(s1.is_ephemeral_app_set);
    }
    if s1.user.s.is_some() != s2.user.s.is_some() {
        return first(s1.user.s.is_some());
    }
    if s1.user.s.is_some() {
        if s1.user.is_prefix != s2.user.is_prefix {
            return first(s2.user.is_prefix);
        }
        if s1.user.is_prefix && s1.user.len() != s2.user.len() {
            return first(s1.user.len() > s2.user.len());
        }
    }
    if s1.seinfo.is_some() != s2.seinfo.is_some() {
        return first(s1.seinfo.is_some());
    }
    if s1.name.s.is_some() != s2.name.s.is_some() {
        return first(s1.name.s.is_some());
    }
    if s1.name.s.is_some() {
        if s1.name.is_prefix != s2.name.is_prefix {
            return first(s2.name.is_prefix);
        }
        if s1.name.is_prefix && s1.name.len() != s2.name.len() {
            return first(s1.name.len() > s2.name.len());
        }
    }
    if s1.is_priv_app_set != s2.is_priv_app_set {
        return first(s1.is_priv_app_set);
    }
    if s1.min_target_sdk_version != s2.min_target_sdk_version {
        return first(s1.min_target_sdk_version > s2.min_target_sdk_version);
    }
    if s1.from_run_as != s2.from_run_as {
        return first(s1.from_run_as);
    }
    let (p1, p2) = (is_platform(&s1.partition), is_platform(&s2.partition));
    if p1 != p2 {
        return first(p1);
    }
    Equal
}

/// C `isspace` in the "C" locale.
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// `strtol(s, &end, 10)` for a value that must be consumed entirely (`*endptr == '\0'`).
fn strtol_full(s: &str) -> Option<i64> {
    let (v, used) = strtoul_prefix(s.as_bytes(), true)?;
    (used == s.len()).then_some(v as i64)
}

/// `strtoul`/`strtol(s, &end, 10)`: returns the value (two's complement for a `-` sign) and the
/// number of bytes consumed; `None` on overflow (`ERANGE`). With no digits nothing is consumed.
fn strtoul_prefix(s: &[u8], signed: bool) -> Option<(u64, usize)> {
    let mut i = 0;
    while i < s.len() && is_c_space(s[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u64 = 0;
    let limit: u64 = if signed {
        if neg {
            i64::MAX as u64 + 1
        } else {
            i64::MAX as u64
        }
    } else {
        // `unsigned long` is 32 bits on 32-bit Android.
        if std::mem::size_of::<libc::c_ulong>() == 4 {
            u32::MAX as u64
        } else {
            u64::MAX
        }
    };
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.checked_mul(10)?.checked_add(u64::from(s[i] - b'0'))?;
        if v > limit {
            return None;
        }
        i += 1;
    }
    if i == start {
        return Some((0, 0));
    }
    if neg {
        v = v.wrapping_neg();
        if !signed && std::mem::size_of::<libc::c_ulong>() == 4 {
            v &= u32::MAX as u64;
        }
    }
    Some((v, i))
}

fn parse_bool(v: &str) -> Option<bool> {
    if v.eq_ignore_ascii_case("true") {
        Some(true)
    } else if v.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// The loaded and sorted seapp_contexts entries.
#[derive(Clone, Debug, Default)]
pub struct SeappContexts {
    specs: Vec<SeappContext>,
}

impl SeappContexts {
    /// `seapp_context_reload_internal`: parse `(text, partition)` files in load order. Any
    /// invalid line or duplicated entry fails the whole load (libselinux then has no entries).
    pub fn parse<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Result<Self, String> {
        let mut specs = Vec::new();
        for (text, partition) in files {
            for (idx, raw) in text.split_inclusive('\n').enumerate() {
                let line = raw.strip_suffix('\n').unwrap_or(raw);
                let p = line.trim_start_matches(|c: char| c.is_ascii() && is_c_space(c as u8));
                if p.is_empty() || p.starts_with('#') {
                    continue;
                }
                let err = || {
                    format!(
                        "{partition} seapp_contexts: Invalid entry on line {}",
                        idx + 1
                    )
                };
                let mut cur = SeappContext {
                    partition: partition.to_string(),
                    ..Default::default()
                };
                for token in p.split([' ', '\t']).filter(|t| !t.is_empty()) {
                    let (name, value) = token.split_once('=').ok_or_else(err)?;
                    let set_str = |slot: &mut Option<String>| {
                        if slot.is_some() {
                            return Err(err());
                        }
                        *slot = Some(value.to_string());
                        Ok(())
                    };
                    let set_prefix = |slot: &mut PrefixStr| {
                        if slot.s.is_some() {
                            return Err(err());
                        }
                        slot.is_prefix = value.ends_with('*');
                        slot.s = Some(value.to_string());
                        Ok(())
                    };
                    let boolean = || parse_bool(value).ok_or_else(err);
                    match name.to_ascii_lowercase().as_str() {
                        "issystemserver" => cur.is_system_server = boolean()?,
                        "isephemeralapp" => {
                            cur.is_ephemeral_app_set = true;
                            cur.is_ephemeral_app = boolean()?;
                        }
                        "user" => set_prefix(&mut cur.user)?,
                        "seinfo" => {
                            set_str(&mut cur.seinfo)?;
                            if value.contains(':') {
                                return Err(err());
                            }
                        }
                        "name" => set_prefix(&mut cur.name)?,
                        "domain" => set_str(&mut cur.domain)?,
                        "type" => set_str(&mut cur.ty)?,
                        "levelfrom" => {
                            if cur.level_from != LevelFrom::None {
                                return Err(err());
                            }
                            cur.level_from = match value.to_ascii_lowercase().as_str() {
                                "none" => LevelFrom::None,
                                "app" => LevelFrom::App,
                                "user" => LevelFrom::User,
                                "all" => LevelFrom::All,
                                _ => return Err(err()),
                            };
                        }
                        "level" => set_str(&mut cur.level)?,
                        "isprivapp" => {
                            cur.is_priv_app_set = true;
                            cur.is_priv_app = boolean()?;
                        }
                        "mintargetsdkversion" => {
                            cur.min_target_sdk_version = match strtol_full(value) {
                                Some(v) if (0..=i64::from(i32::MAX)).contains(&v) => v as i32,
                                _ => return Err(err()),
                            };
                        }
                        "fromrunas" => cur.from_run_as = boolean()?,
                        "isisolatedcomputeapp" => cur.is_isolated_compute_app = boolean()?,
                        "issdksandboxaudit" => cur.is_sdk_sandbox_audit = boolean()?,
                        "issdksandboxnext" => cur.is_sdk_sandbox_next = boolean()?,
                        _ => return Err(err()),
                    }
                }
                if !cur.is_priv_app
                    && cur.name.s.is_some()
                    && cur.seinfo.as_deref().is_none_or(|s| s == "default")
                {
                    return Err(format!(
                        "{partition} seapp_contexts: No specific seinfo value specified with \
                         name=\"{}\": insecure configuration!",
                        cur.name.s.as_deref().unwrap_or_default()
                    ));
                }
                specs.push(cur);
            }
        }
        // libselinux uses qsort (not stable). Entries comparing equal are either rejected as
        // duplicates below or differ in a selector that must match exactly (user/seinfo/name
        // string, isPrivApp/isEphemeralApp value, or one of the boolean flags), so at most one
        // of them can match a given app and their relative order cannot change a lookup.
        specs.sort_by(seapp_context_cmp);
        for (i, s1) in specs.iter().enumerate() {
            for s2 in &specs[i + 1..] {
                if seapp_context_cmp(s1, s2) != std::cmp::Ordering::Equal {
                    break;
                }
                let dup = s1
                    .user
                    .s
                    .as_ref()
                    .is_none_or(|u| Some(u) == s2.user.s.as_ref())
                    && s1
                        .seinfo
                        .as_ref()
                        .is_none_or(|u| Some(u) == s2.seinfo.as_ref())
                    && s1
                        .name
                        .s
                        .as_ref()
                        .is_none_or(|u| Some(u) == s2.name.s.as_ref())
                    && (!s1.is_priv_app_set || s1.is_priv_app == s2.is_priv_app)
                    && (!s1.is_ephemeral_app_set || s1.is_ephemeral_app == s2.is_ephemeral_app)
                    && s1.is_isolated_compute_app == s2.is_isolated_compute_app
                    && s1.is_sdk_sandbox_audit == s2.is_sdk_sandbox_audit
                    && s1.is_sdk_sandbox_next == s2.is_sdk_sandbox_next;
                if dup {
                    return Err(format!(
                        "seapp_contexts: Duplicated entry user={:?} seinfo={:?} name={:?} \
                         partition={}",
                        s1.user.s, s1.seinfo, s1.name.s, s1.partition
                    ));
                }
            }
        }
        Ok(SeappContexts { specs })
    }

    /// Load the device's seapp_contexts (`selinux_android_seapp_context_reload`). A missing
    /// partition file is skipped; a parse error yields no entries (as in libselinux).
    pub fn load() -> Self {
        let mut texts = Vec::new();
        for (alts, partition) in SEAPP_CONTEXT_PATHS {
            for p in alts.iter() {
                if let Ok(t) = std::fs::read(p) {
                    texts.push((String::from_utf8_lossy(&t).into_owned(), *partition));
                    break;
                }
            }
        }
        match Self::parse(texts.iter().map(|(t, p)| (t.as_str(), *p))) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("SELinux: {e}");
                SeappContexts::default()
            }
        }
    }

    /// `seapp_context_lookup_internal(SEAPP_TYPE, uid, isSystemServer=false, seinfo, pkgname,
    /// ctx)`: on a match sets the type and range of `ctx`; no match leaves `ctx` unchanged.
    /// `username_of(appid)` is `getpwuid(appid)->pw_name` for appids below `AID_APP_START`.
    pub fn lookup_type(
        &self,
        uid: u32,
        seinfo: Option<&str>,
        pkgname: &str,
        username_of: &dyn Fn(u32) -> Option<String>,
        ctx: &mut Context,
    ) -> Result<(), String> {
        let info = match seinfo {
            Some(s) => {
                let info = parse_seinfo(s).map_err(|e| format!("Invalid seinfo: {s}: {e}"))?;
                if info.target_sdk_version < 0 {
                    return Err(format!(
                        "Invalid targetSdkVersion passed for app with uid {uid}, seinfo {s}, \
                         name {pkgname}"
                    ));
                }
                info
            }
            None => ParsedSeinfo::default(),
        };
        let userid = uid / AID_USER_OFFSET;
        let mut appid = uid % AID_USER_OFFSET;
        let username: String = if appid < AID_APP_START {
            username_of(appid).ok_or_else(|| format!("getpwuid({appid}) failed"))?
        } else if appid < AID_SDK_SANDBOX_PROCESS_START {
            appid -= AID_APP_START;
            "_app".into()
        } else if appid < AID_PCC_COMPONENT_PROCESS_START {
            appid -= AID_SDK_SANDBOX_PROCESS_START;
            "_sdksandbox".into()
        } else if appid <= AID_PCC_COMPONENT_PROCESS_END {
            "_pcc_component".into()
        } else {
            appid = appid.wrapping_sub(AID_ISOLATED_START);
            "_isolated".into()
        };
        if appid >= CAT_MAPPING_MAX_ID || userid >= CAT_MAPPING_MAX_ID {
            return Err(format!("uid {uid} cannot be mapped to categories"));
        }
        for cur in &self.specs {
            if cur.is_system_server {
                continue;
            }
            if cur.is_ephemeral_app_set && cur.is_ephemeral_app != info.is_ephemeral_app {
                continue;
            }
            if !cur.user.matches(&username) {
                continue;
            }
            if let Some(s) = &cur.seinfo
                && (seinfo.is_none() || !info.base.eq_ignore_ascii_case(s))
            {
                continue;
            }
            if !cur.name.matches(pkgname) {
                continue;
            }
            if cur.is_priv_app_set && cur.is_priv_app != info.is_priv_app {
                continue;
            }
            if cur.min_target_sdk_version > info.target_sdk_version {
                continue;
            }
            if cur.from_run_as != info.from_run_as
                || cur.is_isolated_compute_app != info.is_isolated_compute_app
                || cur.is_sdk_sandbox_audit != info.is_sdk_sandbox_audit
                || cur.is_sdk_sandbox_next != info.is_sdk_sandbox_next
            {
                continue;
            }
            let Some(ty) = &cur.ty else { continue };
            ctx.set_type(ty)?;
            if cur.level_from != LevelFrom::None {
                ctx.set_range(&level_from_range(cur.level_from, userid, appid))?;
            } else if let Some(level) = &cur.level {
                ctx.set_range(level)?;
            }
            break;
        }
        Ok(())
    }
}

/// `set_range_from_level` (levelFrom != none).
fn level_from_range(level_from: LevelFrom, userid: u32, appid: u32) -> String {
    match level_from {
        LevelFrom::None => "s0".into(),
        LevelFrom::App => format!("s0:c{},c{}", appid & 0xff, 256 + ((appid >> 8) & 0xff)),
        LevelFrom::User => format!(
            "s0:c{},c{}",
            512 + (userid & 0xff),
            768 + ((userid >> 8) & 0xff)
        ),
        LevelFrom::All => format!(
            "s0:c{},c{},c{},c{}",
            appid & 0xff,
            256 + ((appid >> 8) & 0xff),
            512 + (userid & 0xff),
            768 + ((userid >> 8) & 0xff)
        ),
    }
}

/// `struct parsed_seinfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedSeinfo {
    pub base: String,
    pub is_priv_app: bool,
    pub is_ephemeral_app: bool,
    pub is_isolated_compute_app: bool,
    pub is_sdk_sandbox_audit: bool,
    pub is_sdk_sandbox_next: bool,
    pub from_run_as: bool,
    pub target_sdk_version: i32,
    pub partition: Option<String>,
}

/// `parse_seinfo` (`base[:privapp][:targetSdkVersion=N][:partition=P][:complete]...`).
pub fn parse_seinfo(seinfo: &str) -> Result<ParsedSeinfo, String> {
    if seinfo.len() >= SEINFO_BUFSIZ {
        return Err(format!(
            "seinfo is too large to be parsed: {}",
            seinfo.len()
        ));
    }
    let mut info = ParsedSeinfo::default();
    let mut tokens = seinfo.split(':').filter(|t| !t.is_empty());
    if let Some(base) = tokens.next() {
        info.base = base.to_string();
    }
    // The second `=`-separated token (strtok skips empty ones).
    let value_of = |t: &str| {
        t.split('=')
            .filter(|s| !s.is_empty())
            .nth(1)
            .map(str::to_string)
    };
    for token in tokens {
        match token {
            "privapp" => info.is_priv_app = true,
            "ephemeralapp" => info.is_ephemeral_app = true,
            "isolatedComputeApp" => info.is_isolated_compute_app = true,
            "isSdkSandboxAudit" => info.is_sdk_sandbox_audit = true,
            "isSdkSandboxNext" => info.is_sdk_sandbox_next = true,
            "fromRunAs" => info.from_run_as = true,
            "complete" => break,
            t if t.starts_with("targetSdkVersion") => {
                let v = value_of(t).ok_or_else(|| format!("Invalid targetSdkVersion: {t}"))?;
                // `strtol(v, NULL, 10)` stored in an int32_t.
                let n = strtoul_prefix(v.as_bytes(), true).map_or(
                    if v.trim_start().starts_with('-') {
                        i64::MIN
                    } else {
                        i64::MAX
                    },
                    |(n, _)| n as i64,
                );
                info.target_sdk_version = n as i32;
            }
            t if t.starts_with("partition") => {
                let v = value_of(t).ok_or_else(|| format!("Invalid partition: {t}"))?;
                info.partition = Some(v);
            }
            t => tracing::warn!("SELinux: Ignoring unknown seinfo field: {t} in {seinfo}"),
        }
    }
    Ok(info)
}

/// libselinux `context_t`: `user:role:type[:range]` (the range may contain `:`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    comps: [Option<String>; 4],
}

impl Context {
    /// `context_new`.
    pub fn new(s: &str) -> Option<Self> {
        let mut count = 0;
        for b in s.bytes() {
            match b {
                b':' => count += 1,
                b'\n' | b'\t' | b'\r' => return None,
                b' ' if count < 3 => return None,
                _ => {}
            }
        }
        if !(2..=5).contains(&count) {
            return None;
        }
        let mut comps: [Option<String>; 4] = Default::default();
        let mut rest = s;
        for (i, slot) in comps.iter_mut().enumerate() {
            if rest.is_empty() {
                break;
            }
            if i < 3 {
                let (tok, tail) = rest.split_once(':').unwrap_or((rest, ""));
                *slot = Some(tok.to_string());
                rest = tail;
            } else {
                *slot = Some(rest.to_string());
            }
        }
        Some(Context { comps })
    }

    fn set_comp(&mut self, idx: usize, v: &str) -> Result<(), String> {
        if v.bytes()
            .any(|b| matches!(b, b'\t' | b'\n' | b'\r') || (idx != 3 && matches!(b, b':' | b' ')))
        {
            return Err(format!("invalid context component {v:?}"));
        }
        self.comps[idx] = Some(v.to_string());
        Ok(())
    }

    /// `context_type_set`.
    pub fn set_type(&mut self, t: &str) -> Result<(), String> {
        self.set_comp(2, t)
    }

    /// `context_range_set`.
    pub fn set_range(&mut self, r: &str) -> Result<(), String> {
        self.set_comp(3, r)
    }
}

impl std::fmt::Display for Context {
    /// `context_str`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.comps[0].as_deref().unwrap_or(""))?;
        for c in self.comps[1..].iter().flatten() {
            write!(f, ":{c}")?;
        }
        Ok(())
    }
}

/// The `packages.list` fields libselinux uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgInfo {
    pub name: String,
    /// The appid (packages.list holds no user id).
    pub uid: u32,
    pub debuggable: bool,
    pub data_dir: String,
    pub seinfo: String,
}

/// `packagelist_parse` into libselinux's package table (`package_info_lookup`).
#[derive(Clone, Debug, Default)]
pub struct PackageList {
    pkgs: HashMap<String, PkgInfo>,
}

impl PackageList {
    /// Parse `packages.list` (`name uid debuggable data_dir seinfo gids [profileable [version]]`).
    /// Parsing stops at the first malformed line; earlier entries are kept, as libselinux's
    /// callback has already stored them. A later duplicate name wins (it is prepended to the
    /// hash chain).
    pub fn parse(text: &str) -> Self {
        let mut pkgs = HashMap::new();
        for line in text.split_inclusive('\n') {
            match parse_package_line(line) {
                Some(info) => {
                    pkgs.insert(info.name.clone(), info);
                }
                None => {
                    tracing::error!("SELinux: Could NOT parse package list");
                    break;
                }
            }
        }
        PackageList { pkgs }
    }

    pub fn lookup(&self, name: &str) -> Option<&PkgInfo> {
        self.pkgs.get(name)
    }
}

/// libpackagelistparser `parse_line` (`sscanf("%ms %u %d %ms %ms %ms ...")` + `parse_gids`).
fn parse_package_line(line: &str) -> Option<PkgInfo> {
    let mut f = line
        .split(|c: char| c.is_ascii() && is_c_space(c as u8))
        .filter(|t| !t.is_empty());
    let name = f.next()?;
    let int = |t: &str, signed: bool| {
        let (v, used) = strtoul_prefix(t.as_bytes(), signed)?;
        (used == t.len() && used > 0).then_some(v)
    };
    let uid = int(f.next()?, false)? as u32;
    let debuggable = int(f.next()?, true)? as i32 != 0;
    let data_dir = f.next()?;
    let seinfo = f.next()?;
    let gids = f.next()?;
    if gids != "none" {
        let mut rest = gids.as_bytes();
        loop {
            let (gid, used) = strtoul_prefix(rest, false)?;
            if gid > u64::from(u32::MAX) {
                return None;
            }
            match rest.get(used) {
                None => break,
                Some(b',') => rest = &rest[used + 1..],
                Some(_) => return None,
            }
        }
    }
    Some(PkgInfo {
        name: name.to_string(),
        uid,
        debuggable,
        data_dir: data_dir.to_string(),
        seinfo: seinfo.to_string(),
    })
}

/// `extract_userid`: `strtoul`, at most 1000. Returns the user id and the rest of the path.
fn extract_userid(p: &[u8]) -> Option<(u32, &[u8])> {
    let (v, used) = strtoul_prefix(p, false)?;
    if used == 0 {
        return None;
    }
    let userid = v as u32; // stored in an `unsigned int`
    if userid > 1000 {
        return None;
    }
    Some((userid, &p[used..]))
}

/// `extract_pkgname_and_userid`: `Some((pkgname, userid))` for a path below an app data root,
/// `None` for an "invalid path" (-1).
pub fn extract_pkgname_and_userid(path: &[u8]) -> Option<(String, u32)> {
    const UUID: &[u8] = b"????????-????-????-????-????????????";
    let comps: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    // `fnmatch("/mnt/expand/<uuid>/<dir>", path, FNM_PATHNAME | FNM_LEADING_DIR)`.
    let expand = |dir: &[u8]| {
        comps.len() >= 5
            && comps[0].is_empty()
            && comps[1] == b"mnt"
            && comps[2] == b"expand"
            && crate::fs_config::fnmatch_noescape(UUID, comps[3])
            && comps[4] == dir
    };
    // Length of "/mnt/expand/<uuid>/".
    let expand_prefix = 1 + 4 + 7 + UUID.len() + 1;
    let mut userid = 0;
    let rest: &[u8] = if let Some(r) = path.strip_prefix(b"/data/data/") {
        r
    } else if let Some(r) = path
        .strip_prefix(b"/data/user/")
        .or_else(|| path.strip_prefix(b"/data/user_de/"))
        .or_else(|| path.strip_prefix(b"/data/storage_area/"))
    {
        let (u, r) = extract_userid(r)?;
        userid = u;
        r.strip_prefix(b"/")?
    } else if expand(b"user") || expand(b"user_de") {
        // `pathname += sizeof(EXPAND_USER_PATH)` skips the `/` after `user`/`user_de` too.
        let skip = expand_prefix + comps[4].len() + 1;
        let (u, r) = extract_userid(path.get(skip..)?)?;
        userid = u;
        r.strip_prefix(b"/")?
    } else if let Some(r) = path
        .strip_prefix(b"/data/misc_ce/")
        .or_else(|| path.strip_prefix(b"/data/misc_de/"))
    {
        let (u, r) = extract_userid(r)?;
        userid = u;
        r.strip_prefix(b"/sdksandbox/")?
    } else if expand(b"misc_ce") || expand(b"misc_de") {
        // The pattern is `.../misc_ce/*/sdksandbox`.
        if comps.len() < 7 || comps[6] != b"sdksandbox" || comps[5].contains(&b'/') {
            return None;
        }
        let (u, r) = extract_userid(path.get(expand_prefix + 8..)?)?;
        userid = u;
        r.strip_prefix(b"/sdksandbox/")?
    } else {
        return None;
    };
    if rest.is_empty() {
        return None;
    }
    let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    Some((String::from_utf8_lossy(&rest[..end]).into_owned(), userid))
}

/// What `pkgdir_selabel_lookup` needs from the system.
pub struct AppDataEnv<'a> {
    pub seapp: &'a SeappContexts,
    pub packages: &'a PackageList,
    /// `getpwuid(appid)->pw_name`.
    pub username_of: &'a dyn Fn(u32) -> Option<String>,
    /// `security_check_context`.
    pub check_context: &'a dyn Fn(&str) -> bool,
}

/// `pkgdir_selabel_lookup(pathname, seinfo=NULL, uid=-1, &secontext)` as used by
/// `selinux_android_restorecon`: `Ok(None)` keeps the file_contexts label (not an app package
/// path), `Ok(Some(ctx))` is the app data label, `Err` means restorecon fails for this path.
pub fn pkgdir_selabel_lookup(
    path: &[u8],
    orig: &str,
    env: &AppDataEnv<'_>,
) -> Result<Option<String>, String> {
    let Some((pkgname, userid)) = extract_pkgname_and_userid(path) else {
        return Ok(None);
    };
    let info = env.packages.lookup(&pkgname).ok_or_else(|| {
        format!(
            "Could not look up information for package {pkgname}, cannot restorecon {}.",
            String::from_utf8_lossy(path)
        )
    })?;
    // `info->uid += userid_from_path * AID_USER_OFFSET`. libselinux adds to its cached entry,
    // so repeated lookups for a secondary user accumulate the offset; we compute it afresh.
    let uid = info.uid.wrapping_add(userid.wrapping_mul(AID_USER_OFFSET));
    let mut ctx = Context::new(orig).ok_or_else(|| format!("invalid context {orig:?}"))?;
    env.seapp.lookup_type(
        uid,
        Some(&info.seinfo),
        &info.name,
        env.username_of,
        &mut ctx,
    )?;
    let s = ctx.to_string();
    if s == orig {
        return Ok(Some(s));
    }
    if !(env.check_context)(&s) {
        return Err(format!("invalid context {s} for {pkgname}"));
    }
    Ok(Some(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Excerpt of sepolicy `private/seapp_contexts` (android-17.0.0_r1) without neverallows.
    pub(crate) const PLAT_SEAPP: &str = r#"
# comment
isSystemServer=true domain=system_server_startup
user=system seinfo=platform domain=system_app type=system_app_data_file
user=shell seinfo=platform domain=shell name=com.android.shell type=shell_data_file
user=_isolated domain=isolated_app levelFrom=user
user=_sdksandbox domain=sdk_sandbox_34 type=sdk_sandbox_data_file levelFrom=all
user=_app seinfo=media domain=mediaprovider type=app_data_file levelFrom=user
user=_app minTargetSdkVersion=37 seinfo=platform domain=platform_app type=app_data_file levelFrom=user
user=_app seinfo=platform domain=platform_app_36 type=app_data_file levelFrom=user
user=_app isEphemeralApp=true domain=ephemeral_app type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=37 isPrivApp=true domain=priv_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true domain=priv_app_36 type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.google.android.gms domain=gmscore_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.google.android.gms.* domain=gmscore_app type=privapp_data_file levelFrom=user
user=_app minTargetSdkVersion=37 domain=untrusted_app type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=34 domain=untrusted_app_34 type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=28 domain=untrusted_app_27 type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=26 domain=untrusted_app_27 type=app_data_file levelFrom=user
user=_app domain=untrusted_app_25 type=app_data_file levelFrom=user
user=_app minTargetSdkVersion=28 fromRunAs=true domain=runas_app levelFrom=all
user=_app fromRunAs=true domain=runas_app levelFrom=user
user=_pcc_component domain=pcc_component type=pcc_data_file levelFrom=all
"#;

    fn names(uid: u32) -> Option<String> {
        match uid {
            1000 => Some("system".into()),
            2000 => Some("shell".into()),
            _ => None,
        }
    }

    fn type_of(seapp: &SeappContexts, uid: u32, seinfo: &str, pkg: &str) -> String {
        let mut ctx = Context::new("u:object_r:app_data_file:s0").unwrap();
        seapp
            .lookup_type(uid, Some(seinfo), pkg, &names, &mut ctx)
            .unwrap();
        ctx.to_string()
    }

    #[test]
    fn seapp_type_lookup_matches_libselinux() {
        let s = SeappContexts::parse([(PLAT_SEAPP, "system")]).unwrap();
        // Untrusted app, targetSdk 34: `minTargetSdkVersion=34 ... levelFrom=all`.
        // appid 10123 -> 123 -> c123,c256; userid 0 -> c512,c768.
        assert_eq!(
            type_of(&s, 10123, "default:targetSdkVersion=34", "com.example"),
            "u:object_r:app_data_file:s0:c123,c256,c512,c768"
        );
        // targetSdk 26: the `minTargetSdkVersion=26 ... levelFrom=user` entry.
        assert_eq!(
            type_of(&s, 10123, "default:targetSdkVersion=26", "com.example"),
            "u:object_r:app_data_file:s0:c512,c768"
        );
        // Secondary user 10, appid 10300 (300 = 0x12c -> c44,c257).
        assert_eq!(
            type_of(&s, 1_010_300, "default:targetSdkVersion=36", "com.example"),
            "u:object_r:app_data_file:s0:c44,c257,c522,c768"
        );
        // Privileged app: `isPrivApp=true domain=priv_app_36 type=privapp_data_file levelFrom=user`.
        assert_eq!(
            type_of(
                &s,
                10050,
                "default:privapp:targetSdkVersion=36",
                "com.android.x"
            ),
            "u:object_r:privapp_data_file:s0:c512,c768"
        );
        // A name prefix (`com.google.android.gms.*`) beats no name; fixed name sorts before.
        assert_eq!(
            type_of(
                &s,
                10050,
                "default:privapp:targetSdkVersion=37",
                "com.google.android.gms.ui"
            ),
            "u:object_r:privapp_data_file:s0:c512,c768"
        );
        // uid 1000 -> getpwuid "system": `user=system seinfo=platform ... system_app_data_file`
        // with no levelFrom/level, so the file_contexts range is kept.
        assert_eq!(
            type_of(
                &s,
                1000,
                "platform:privapp:targetSdkVersion=36",
                "com.android.settings"
            ),
            "u:object_r:system_app_data_file:s0"
        );
        // Shell: fixed user + seinfo + name.
        assert_eq!(
            type_of(
                &s,
                2000,
                "platform:privapp:targetSdkVersion=36",
                "com.android.shell"
            ),
            "u:object_r:shell_data_file:s0"
        );
        // `fromRunAs` entries have no type= and are skipped for SEAPP_TYPE; a matching entry
        // without type= is skipped too (runas_app) so nothing matches -> unchanged.
        assert_eq!(
            type_of(
                &s,
                10123,
                "default:fromRunAs:targetSdkVersion=36",
                "com.example"
            ),
            "u:object_r:app_data_file:s0"
        );
        // android_unittest.cpp LoadAndLookupSeAppContextPccComponent: appid 30000 is not
        // offset -> c48,c373 (30000 = 0x7530).
        assert_eq!(
            type_of(&s, 30000, "platform", "com.android.test1"),
            "u:object_r:pcc_data_file:s0:c48,c373,c512,c768"
        );
        // Ephemeral flag selects the isEphemeralApp=true entry (sorted first).
        assert_eq!(
            type_of(
                &s,
                10123,
                "default:ephemeralapp:targetSdkVersion=36",
                "com.example"
            ),
            "u:object_r:app_data_file:s0:c123,c256,c512,c768"
        );
        // Unknown username for a system uid is an error.
        let mut ctx = Context::new("u:object_r:app_data_file:s0").unwrap();
        assert!(
            s.lookup_type(1001, Some("platform"), "x", &names, &mut ctx)
                .is_err()
        );
    }

    #[test]
    fn seapp_sorting_and_partition_precedence() {
        // Same selectors except partition: platform (system_ext) beats vendor regardless of
        // load order; android_unittest LoadAndLookupSeAppContext expects c512,c768 for
        // `levelFrom=user`.
        let vendor =
            "user=_app seinfo=platform domain=v_app type=vendor_app_data_file levelFrom=all\n";
        let sysext =
            "user=_app seinfo=platform domain=platform_app type=app_data_file levelFrom=user\n";
        // A duplicate of each other (same selectors, both platform) is rejected ...
        assert!(SeappContexts::parse([(sysext, "system"), (sysext, "system_ext")]).is_err());
        // ... but platform vs vendor compares unequal, so both load.
        let s = SeappContexts::parse([(vendor, "vendor"), (sysext, "system_ext")]).unwrap();
        assert_eq!(
            type_of(&s, 10001, "platform", "com.android.test1"),
            "u:object_r:app_data_file:s0:c512,c768"
        );
        // A longer user prefix wins over a shorter one; a fixed string over a prefix.
        let s = SeappContexts::parse([(
            "user=_* domain=a type=short levelFrom=none\nuser=_ap* domain=b type=long\nuser=_app domain=c type=exact\n",
            "system",
        )])
        .unwrap();
        assert_eq!(type_of(&s, 10001, "default", "p"), "u:object_r:exact:s0");
        assert_eq!(type_of(&s, 20001, "default", "p"), "u:object_r:short:s0");
        // `level=` applies when levelFrom is none.
        let s =
            SeappContexts::parse([("user=_app domain=a type=t level=s0:c1\n", "system")]).unwrap();
        assert_eq!(type_of(&s, 10001, "default", "p"), "u:object_r:t:s0:c1");
    }

    #[test]
    fn seapp_parse_errors() {
        for bad in [
            "neverallow user=_app domain=x\n",
            "user=_app bogus=1\n",
            "user=_app user=_app\n",
            "user=_app seinfo=a:b\n",
            "isPrivApp=maybe\n",
            "minTargetSdkVersion=-1\n",
            "minTargetSdkVersion=3x\n",
            "levelFrom=app levelFrom=all\n",
            // name= without a specific seinfo and not a priv app: insecure.
            "user=_app name=com.x domain=d type=t\n",
            "user=_app seinfo=default name=com.x domain=d type=t\n",
        ] {
            assert!(SeappContexts::parse([(bad, "system")]).is_err(), "{bad}");
        }
        // Case-insensitive keys and boolean values; an empty minTargetSdkVersion is 0.
        assert!(
            SeappContexts::parse([(
                "USER=_app ISPRIVAPP=TRUE minTargetSdkVersion= type=t\n",
                "system"
            )])
            .is_ok()
        );
    }

    #[test]
    fn seinfo_parsing() {
        // android_unittest.cpp ParseValidSeInfo / ParseInvalidSeInfo.
        let i = parse_seinfo("default:privapp:targetSdkVersion=10000:partition=system:complete")
            .unwrap();
        assert_eq!(i.base, "default");
        assert_eq!(i.target_sdk_version, 10000);
        assert!(i.is_priv_app);
        assert_eq!(i.partition.as_deref(), Some("system"));
        let i = parse_seinfo("platform:ephemeralapp:partition=system:complete").unwrap();
        assert_eq!(
            (i.base.as_str(), i.target_sdk_version, i.is_ephemeral_app),
            ("platform", 0, true)
        );
        let i = parse_seinfo("bluetooth").unwrap();
        assert_eq!((i.base.as_str(), i.partition), ("bluetooth", None));
        assert!(parse_seinfo("default:targetSdkVersion:complete").is_err());
        assert!(parse_seinfo("default:partition:complete").is_err());
        assert!(parse_seinfo(&"a".repeat(255)).is_ok());
        assert!(parse_seinfo(&"a".repeat(256)).is_err());
        // Fields after `complete` are ignored.
        assert!(
            !parse_seinfo("default:complete:privapp")
                .unwrap()
                .is_priv_app
        );
    }

    #[test]
    fn pkgname_and_userid_extraction() {
        // android_unittest.cpp ExtractPkgnameAndUserid.
        let x = |p: &str| extract_pkgname_and_userid(p.as_bytes());
        assert_eq!(x("/data/"), None);
        assert_eq!(
            x("/data/user/0/com.android.myapp"),
            Some(("com.android.myapp".into(), 0))
        );
        assert_eq!(
            x("/data/user/0/com.android.myapp/som/subdir"),
            Some(("com.android.myapp".into(), 0))
        );
        assert_eq!(
            x("/data/data/com.android.myapp2"),
            Some(("com.android.myapp2".into(), 0))
        );
        assert_eq!(
            x("/data/misc_de/10/sdksandbox/com.android.myapp3"),
            Some(("com.android.myapp3".into(), 10))
        );
        assert_eq!(x("/data/user_de/10/p/f"), Some(("p".into(), 10)));
        assert_eq!(x("/data/storage_area/5/p"), Some(("p".into(), 5)));
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        assert_eq!(
            x(&format!("/mnt/expand/{uuid}/user/11/p/q")),
            Some(("p".into(), 11))
        );
        assert_eq!(
            x(&format!("/mnt/expand/{uuid}/user_de/0/p")),
            Some(("p".into(), 0))
        );
        assert_eq!(
            x(&format!("/mnt/expand/{uuid}/misc_ce/3/sdksandbox/p")),
            Some(("p".into(), 3))
        );
        // Not below a package directory: the user directory itself, a bad user id, > 1000.
        assert_eq!(x("/data/user/0"), None);
        assert_eq!(x("/data/user/0/"), None);
        assert_eq!(x("/data/user/x/p"), None);
        assert_eq!(x("/data/user/1001/p"), None);
        assert_eq!(x("/data/data/"), None);
        assert_eq!(x("/data/misc_ce/0/other/p"), None);
        assert_eq!(x("/data/local/tmp/p"), None);
    }

    #[test]
    fn packages_list_parsing() {
        let l = PackageList::parse(
            "com.a 10001 0 /data/user/0/com.a default:targetSdkVersion=34 3003\n\
             com.b 10002 1 /data/user/0/com.b platform:privapp:targetSdkVersion=36 none 0 36\n\
             com.a 10003 0 /data/user/0/com.a default:targetSdkVersion=30 3003,1077\n\
             broken 10004\n\
             com.c 10005 0 /data/user/0/com.c default none\n",
        );
        assert_eq!(l.lookup("com.a").unwrap().uid, 10003); // later duplicate wins
        let b = l.lookup("com.b").unwrap();
        assert_eq!(
            (b.uid, b.debuggable, b.seinfo.as_str()),
            (10002, true, "platform:privapp:targetSdkVersion=36")
        );
        assert!(l.lookup("com.c").is_none()); // parsing stopped at the malformed line
    }

    #[test]
    fn context_parsing() {
        let c = Context::new("u:object_r:t:s0:c1,c2").unwrap();
        assert_eq!(c.to_string(), "u:object_r:t:s0:c1,c2");
        assert_eq!(Context::new("u:r:t").unwrap().to_string(), "u:r:t");
        assert!(Context::new("u:r").is_none());
        assert!(Context::new("u r:t:s0").is_none());
        let mut c = Context::new("u:r:t:s0").unwrap();
        assert!(c.set_type("a:b").is_err());
        c.set_range("s0-s0:c0.c1023").unwrap();
        assert_eq!(c.to_string(), "u:r:t:s0-s0:c0.c1023");
    }
}

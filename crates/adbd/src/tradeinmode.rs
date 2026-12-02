//! AOSP trade-in mode (`daemon/tradeinmode.cpp`, Android 15+).
//!
//! `persist.adb.tradeinmode`: -1 disabled, 0 unset, 1 foyer (enter TIM), 2 evaluation mode.
//! The aconfig flag `com.android.tradeinmode.flags.enable_trade_in_mode` cannot be read without
//! the aconfig storage library, so it is treated as enabled when init passed `--tim_seclabel`
//! (the stock `adbd.rc` only does so on builds that ship the feature) and adbd is not in recovery.

use std::sync::atomic::{AtomicBool, Ordering};

pub const TRADE_IN_MODE_PROP: &str = "persist.adb.tradeinmode";
pub const TIM_DISABLED: i64 = -1;
pub const TIM_FOYER: i64 = 1;
pub const TIM_EVALUATION_MODE: i64 = 2;

static IN_TRADE_IN_MODE: AtomicBool = AtomicBool::new(false);

fn tim_state() -> i64 {
    crate::android_os::get_android_property_sync(TRADE_IN_MODE_PROP)
        .and_then(|v| parse_int_property(&v))
        .unwrap_or(0)
}

/// `android::base::GetIntProperty` parsing (base-10 / `0x` / leading `-`, whole string).
fn parse_int_property(v: &str) -> Option<i64> {
    let v = v.trim_start();
    let (neg, digits) = match v.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, v.strip_prefix('+').unwrap_or(v)),
    };
    let n = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    Some(if neg { -n } else { n })
}

/// AOSP `should_enter_tradeinmode()` (flag gate: see module docs).
pub fn should_enter_tradeinmode(flag_enabled: bool) -> bool {
    flag_enabled && tim_state() == TIM_FOYER
}

/// AOSP `enter_tradeinmode()`: switch to the TIM SELinux domain; on failure mark TIM as
/// disabled (avoiding a restart loop) and `_exit(1)`. MUST be called single-threaded.
pub fn enter_tradeinmode(seclabel: &str) {
    if let Err(e) = crate::android_os::set_root_seclabel(seclabel) {
        tracing::error!("Could not set SELinux context: {e}");
        let _ = crate::property::set_property_sync(TRADE_IN_MODE_PROP, &TIM_DISABLED.to_string());
        // SAFETY: _exit(2) is always safe.
        unsafe { libc::_exit(1) };
    }
    IN_TRADE_IN_MODE.store(true, Ordering::SeqCst);
}

pub fn is_in_tradeinmode() -> bool {
    IN_TRADE_IN_MODE.load(Ordering::SeqCst)
}

#[doc(hidden)]
pub fn set_in_tradeinmode_for_test(v: bool) {
    IN_TRADE_IN_MODE.store(v, Ordering::SeqCst);
}

pub fn is_in_tradein_evaluation_mode() -> bool {
    tim_state() == TIM_EVALUATION_MODE
}

/// AOSP `allow_tradeinmode_command()`: `root:` on debuggable builds, and
/// `shell[^:]*:tradeinmode(\s*|\s[A-Za-z0-9_\-\s]*)` (full match).
pub fn allow_tradeinmode_command(name: &[u8], debuggable: bool) -> bool {
    if debuggable && name.starts_with(b"root:") {
        return true;
    }
    let Some(rest) = name.strip_prefix(b"shell") else {
        return false;
    };
    let Some(colon) = rest.iter().position(|&b| b == b':') else {
        return false;
    };
    let Some(args) = rest[colon + 1..].strip_prefix(b"tradeinmode") else {
        return false;
    };
    // ECMAScript `\s` (ASCII subset: no non-ASCII bytes can match the class below anyway).
    let is_space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    match args.first() {
        None => true,
        Some(&b) if is_space(b) => args
            .iter()
            .all(|&c| is_space(c) || c.is_ascii_alphanumeric() || c == b'_' || c == b'-'),
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tradeinmode_command_filter_matches_aosp_regex() {
        for ok in [
            &b"shell:tradeinmode"[..],
            b"shell,v2,raw:tradeinmode",
            b"shell:tradeinmode   ",
            b"shell:tradeinmode getstatus",
            b"shell,v2:tradeinmode evaluate --challenge abc_1-2",
        ] {
            assert!(allow_tradeinmode_command(ok, false), "{}", String::from_utf8_lossy(ok));
        }
        for bad in [
            &b"shell:tradeinmodex"[..],
            b"shell:tradeinmode;reboot",
            b"shell:tradeinmode $(id)",
            b"shell:ls",
            b"exec:tradeinmode",
            b"shell:tradeinmode a:b",
            b"root:",
            b"sync:",
        ] {
            assert!(!allow_tradeinmode_command(bad, false), "{}", String::from_utf8_lossy(bad));
        }
        assert!(allow_tradeinmode_command(b"root:", true));
    }

    #[test]
    fn int_property_parsing() {
        assert_eq!(parse_int_property("1"), Some(1));
        assert_eq!(parse_int_property("-1"), Some(-1));
        assert_eq!(parse_int_property("0x2"), Some(2));
        assert_eq!(parse_int_property("x"), None);
    }
}

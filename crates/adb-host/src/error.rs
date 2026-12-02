use thiserror::Error;

#[derive(Debug, Error)]
pub enum HostError {
    #[error("protocol error: {0}")]
    Proto(#[from] adb_proto::ProtoError),

    #[error("transport error: {0}")]
    Transport(#[from] adb_transport::TransportError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    DeviceNotFound(String),

    /// AOSP `acquire_one_transport` ambiguity text (`more than one device` / `emulator` /
    /// `device/emulator`).
    #[error("{0}")]
    AmbiguousDevice(String),

    #[error("{}", format_unauthorized_error())]
    Unauthorized,

    #[error("device offline")]
    Offline,

    /// AOSP `kCsConnecting` selection error.
    #[error("device still connecting")]
    Connecting,

    /// AOSP `kCsAuthorizing` selection error.
    #[error("device still authorizing")]
    Authorizing,

    /// AOSP `UsbNoPermissionsLongHelpText()`.
    #[error("{}", usb_no_permissions_long_help_text())]
    NoPermissions,

    #[error("stream rejected or closed by remote: {0}")]
    StreamClosed(String),

    #[error("{0}")]
    Forward(String),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, HostError>;

/// AOSP `acquire_one_transport` unauthorized text (`transport.cpp`).
fn format_unauthorized_error() -> String {
    let keys = std::env::var("ADB_VENDOR_KEYS").ok();
    format!(
        "device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is {}\nTry 'adb kill-server' if that seems wrong.\nOtherwise check for a confirmation dialog on your device.",
        keys.as_deref().unwrap_or("not set")
    )
}

const USB_PERMISSIONS_HELP_URL: &str = "http://developer.android.com/tools/device.html";

/// AOSP `GetUdevProblem()` (diagnose_usb.cpp): empty when there is no `plugdev` group.
#[cfg(target_os = "linux")]
fn udev_problem() -> String {
    let name = c"plugdev";
    // SAFETY: getgrnam/getgroups/getpwuid are called with valid pointers and sized buffers;
    // the returned static structs are only read immediately.
    unsafe {
        let gr = libc::getgrnam(name.as_ptr());
        if gr.is_null() {
            return String::new();
        }
        let gid = (*gr).gr_gid;
        let n = libc::getgroups(0, std::ptr::null_mut());
        let mut groups = vec![0 as libc::gid_t; n.max(0) as usize];
        let n = libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr());
        groups.truncate(n.max(0) as usize);
        if groups.contains(&gid) {
            "missing udev rules? user is in the plugdev group".to_string()
        } else {
            let pw = libc::getpwuid(libc::getuid());
            let user = if pw.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned()
            };
            format!("user {user} is not in the plugdev group")
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn udev_problem() -> String {
    String::new()
}

/// AOSP `UsbNoPermissionsShortHelpText()` (the `devices` state column for `kCsNoPerm`).
pub fn usb_no_permissions_short_help_text() -> String {
    let mut text = "no permissions".to_string();
    let problem = udev_problem();
    if !problem.is_empty() {
        text = format!("{text} ({problem})");
    }
    format!("{text}; see [{USB_PERMISSIONS_HELP_URL}]")
}

/// AOSP `UsbNoPermissionsLongHelpText()` (selection error for a `kCsNoPerm` transport).
pub fn usb_no_permissions_long_help_text() -> String {
    let mut header = "insufficient permissions for device".to_string();
    let problem = udev_problem();
    if !problem.is_empty() {
        header = format!("{header}: {problem}");
    }
    format!("{header}\nSee [{USB_PERMISSIONS_HELP_URL}] for more information")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aosp_error_texts() {
        assert_eq!(HostError::Connecting.to_string(), "device still connecting");
        assert_eq!(HostError::Authorizing.to_string(), "device still authorizing");
        let u = HostError::Unauthorized.to_string();
        assert!(u.starts_with("device unauthorized.\nThis adb server's $ADB_VENDOR_KEYS is "), "{u}");
        assert!(!u.contains("set to '"), "{u}");
        let short = usb_no_permissions_short_help_text();
        assert!(short.starts_with("no permissions"), "{short}");
        assert!(short.ends_with("; see [http://developer.android.com/tools/device.html]"), "{short}");
        let long = HostError::NoPermissions.to_string();
        assert!(long.starts_with("insufficient permissions for device"), "{long}");
        assert!(long.ends_with("\nSee [http://developer.android.com/tools/device.html] for more information"));
    }
}

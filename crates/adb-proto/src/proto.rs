//! Upstream AOSP ADB protobuf schemas (`adb_host.proto` and `app_processes.proto`).
//!
//! Wire field numbers and enum values match AOSP `packages/modules/adb/proto/` byte-for-byte
//! so Android Studio, `adb track-devices`, `adb server-status`, and `track-app` interoperate seamlessly.

use prost::Message;

/// Mirrors AOSP `adb.proto.ConnectionState` (`adb_host.proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ConnectionState {
    Any = 0,
    Connecting = 1,
    Authorizing = 2,
    Unauthorized = 3,
    Nopermission = 4,
    Detached = 5,
    Offline = 6,
    Bootloader = 7,
    Device = 8,
    Host = 9,
    Recovery = 10,
    Sideload = 11,
    Rescue = 12,
}

impl ConnectionState {
    pub fn text_name(self) -> &'static str {
        match self {
            Self::Any => "ANY",
            Self::Connecting => "CONNECTING",
            Self::Authorizing => "AUTHORIZING",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::Nopermission => "NOPERMISSION",
            Self::Detached => "DETACHED",
            Self::Offline => "OFFLINE",
            Self::Bootloader => "BOOTLOADER",
            Self::Device => "DEVICE",
            Self::Host => "HOST",
            Self::Recovery => "RECOVERY",
            Self::Sideload => "SIDELOAD",
            Self::Rescue => "RESCUE",
        }
    }
}

/// Mirrors AOSP `adb.proto.ConnectionType` (`adb_host.proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ConnectionType {
    Unknown = 0,
    Usb = 1,
    Socket = 2,
}

impl ConnectionType {
    pub fn text_name(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::Usb => "USB",
            Self::Socket => "SOCKET",
        }
    }
}

/// Mirrors AOSP `adb.proto.Device` (`adb_host.proto`).
#[derive(Clone, PartialEq, Message)]
pub struct Device {
    #[prost(string, tag = "1")]
    pub serial: String,
    #[prost(enumeration = "ConnectionState", tag = "2")]
    pub state: i32,
    #[prost(string, tag = "3")]
    pub bus_address: String,
    #[prost(string, tag = "4")]
    pub product: String,
    #[prost(string, tag = "5")]
    pub model: String,
    #[prost(string, tag = "6")]
    pub device: String,
    #[prost(enumeration = "ConnectionType", tag = "7")]
    pub connection_type: i32,
    #[prost(int64, tag = "8")]
    pub negotiated_speed: i64,
    #[prost(int64, tag = "9")]
    pub max_speed: i64,
    #[prost(int64, tag = "10")]
    pub transport_id: i64,
}

/// Mirrors AOSP `adb.proto.Devices` (`adb_host.proto`).
#[derive(Clone, PartialEq, Message)]
pub struct Devices {
    #[prost(message, repeated, tag = "1")]
    pub device: Vec<Device>,
}

fn escape_proto_text_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for b in s.as_bytes() {
        match *b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(*b as char),
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\{other:03o}");
            }
        }
    }
    out.push('"');
    out
}

impl Devices {
    /// Encode to standard protobuf text format for `host:track-devices-proto-text`.
    pub fn to_text_format(&self) -> String {
        let mut out = String::new();
        for d in &self.device {
            out.push_str("device {\n");
            if !d.serial.is_empty() {
                out.push_str(&format!(
                    "  serial: {}\n",
                    escape_proto_text_string(&d.serial)
                ));
            }
            if let Ok(st) = ConnectionState::try_from(d.state) {
                out.push_str(&format!("  state: {}\n", st.text_name()));
            }
            if !d.bus_address.is_empty() {
                out.push_str(&format!(
                    "  bus_address: {}\n",
                    escape_proto_text_string(&d.bus_address)
                ));
            }
            if !d.product.is_empty() {
                out.push_str(&format!(
                    "  product: {}\n",
                    escape_proto_text_string(&d.product)
                ));
            }
            if !d.model.is_empty() {
                out.push_str(&format!(
                    "  model: {}\n",
                    escape_proto_text_string(&d.model)
                ));
            }
            if !d.device.is_empty() {
                out.push_str(&format!(
                    "  device: {}\n",
                    escape_proto_text_string(&d.device)
                ));
            }
            if let Ok(ct) = ConnectionType::try_from(d.connection_type)
                && ct != ConnectionType::Unknown
            {
                out.push_str(&format!("  connection_type: {}\n", ct.text_name()));
            }
            if d.negotiated_speed != 0 {
                out.push_str(&format!("  negotiated_speed: {}\n", d.negotiated_speed));
            }
            if d.max_speed != 0 {
                out.push_str(&format!("  max_speed: {}\n", d.max_speed));
            }
            if d.transport_id != 0 {
                out.push_str(&format!("  transport_id: {}\n", d.transport_id));
            }
            out.push_str("}\n");
        }
        out
    }
}

/// Mirrors AOSP `adb.proto.AdbServerStatus.UsbBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum UsbBackend {
    UnknownUsb = 0,
    Native = 1,
    Libusb = 2,
    UsbDisabled = 3,
}

/// Mirrors AOSP `adb.proto.AdbServerStatus.MdnsBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum MdnsBackend {
    UnknownMdns = 0,
    Bonjour = 1,
    Openscreen = 2,
    Libadbmdns = 3,
    MdnsDisabled = 4,
}

/// Mirrors AOSP `adb.proto.AdbServerStatus` (`adb_host.proto`).
#[derive(Clone, PartialEq, Message)]
pub struct AdbServerStatus {
    #[prost(enumeration = "UsbBackend", tag = "1")]
    pub usb_backend: i32,
    #[prost(bool, tag = "2")]
    pub usb_backend_forced: bool,
    #[prost(enumeration = "MdnsBackend", tag = "3")]
    pub mdns_backend: i32,
    #[prost(bool, tag = "4")]
    pub mdns_backend_forced: bool,
    #[prost(string, tag = "5")]
    pub version: String,
    #[prost(string, tag = "6")]
    pub build: String,
    #[prost(string, tag = "7")]
    pub executable_absolute_path: String,
    #[prost(string, tag = "8")]
    pub log_absolute_path: String,
    #[prost(string, tag = "9")]
    pub os: String,
    #[prost(string, optional, tag = "10")]
    pub trace_level: Option<String>,
    #[prost(bool, optional, tag = "11")]
    pub burst_mode: Option<bool>,
    #[prost(bool, optional, tag = "12")]
    pub mdns_enabled: Option<bool>,
    #[prost(string, optional, tag = "13")]
    pub keystore_path: Option<String>,
    #[prost(string, optional, tag = "14")]
    pub known_hosts_path: Option<String>,
}

/// Mirrors AOSP `adb.proto.ProcessEntry` (`app_processes.proto`).
#[derive(Clone, PartialEq, Message)]
pub struct ProcessEntry {
    #[prost(int64, tag = "1")]
    pub pid: i64,
    #[prost(bool, tag = "2")]
    pub debuggable: bool,
    #[prost(bool, tag = "3")]
    pub profileable: bool,
    #[prost(string, tag = "4")]
    pub architecture: String,
    #[prost(int64, optional, tag = "5")]
    pub user_id: Option<i64>,
    #[prost(string, optional, tag = "6")]
    pub process_name: Option<String>,
    #[prost(string, repeated, tag = "7")]
    pub package_names: Vec<String>,
    #[prost(bool, optional, tag = "8")]
    pub waiting_for_debugger: Option<bool>,
    #[prost(int64, optional, tag = "9")]
    pub uid: Option<i64>,
}

/// Mirrors AOSP `adb.proto.AppProcesses` (`app_processes.proto`).
#[derive(Clone, PartialEq, Message)]
pub struct AppProcesses {
    #[prost(message, repeated, tag = "1")]
    pub process: Vec<ProcessEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_proto_binary_and_text_roundtrip() {
        let devices = Devices {
            device: vec![Device {
                serial: "127.0.0.1:5555".into(),
                state: ConnectionState::Device as i32,
                bus_address: String::new(),
                product: "radbd".into(),
                model: "RustAdbd".into(),
                device: "rust_device".into(),
                connection_type: ConnectionType::Socket as i32,
                negotiated_speed: 0,
                max_speed: 0,
                transport_id: 1,
            }],
        };
        let encoded = devices.encode_to_vec();
        let decoded = Devices::decode(encoded.as_slice()).unwrap();
        assert_eq!(devices, decoded);
        let text = devices.to_text_format();
        assert!(text.contains("serial: \"127.0.0.1:5555\""));
        assert!(text.contains("state: DEVICE"));
        assert!(text.contains("transport_id: 1"));
    }

    #[test]
    fn app_processes_proto_roundtrip() {
        let procs = AppProcesses {
            process: vec![ProcessEntry {
                pid: 4242,
                debuggable: true,
                profileable: true,
                architecture: "arm64".into(),
                user_id: Some(0),
                process_name: Some("com.example.app".into()),
                package_names: vec!["com.example.app".into()],
                waiting_for_debugger: Some(false),
                uid: Some(10123),
            }],
        };
        let encoded = procs.encode_to_vec();
        let decoded = AppProcesses::decode(encoded.as_slice()).unwrap();
        assert_eq!(procs, decoded);
    }
}

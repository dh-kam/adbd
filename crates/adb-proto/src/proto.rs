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
            b'\'' => out.push_str("\\'"),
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
            match ConnectionState::try_from(d.state) {
                Ok(ConnectionState::Any) => {}
                Ok(st) => out.push_str(&format!("  state: {}\n", st.text_name())),
                Err(_) if d.state != 0 => out.push_str(&format!("  state: {}\n", d.state)),
                Err(_) => {}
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
            match ConnectionType::try_from(d.connection_type) {
                Ok(ConnectionType::Unknown) => {}
                Ok(ct) => out.push_str(&format!("  connection_type: {}\n", ct.text_name())),
                Err(_) if d.connection_type != 0 => {
                    out.push_str(&format!("  connection_type: {}\n", d.connection_type));
                }
                Err(_) => {}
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

// ---------------------------------------------------------------------------------------------
// Android 17 additions: `host:track-mdns-services` (`MdnsServices`) and
// `host:list-mdns-known-hosts` (`adb_known_hosts.proto`).
// ---------------------------------------------------------------------------------------------

/// Mirrors AOSP `adb.proto.MdnsService` (`adb_host.proto`, Android 17).
#[derive(Clone, PartialEq, Message)]
pub struct MdnsService {
    #[prost(string, tag = "1")]
    pub instance: String,
    #[prost(string, tag = "2")]
    pub service: String,
    #[prost(string, tag = "3")]
    pub domain: String,
    #[prost(string, optional, tag = "4")]
    pub ipv4: Option<String>,
    #[prost(string, repeated, tag = "5")]
    pub ipv6: Vec<String>,
    #[prost(uint32, tag = "6")]
    pub port: u32,
    #[prost(string, optional, tag = "7")]
    pub product_model: Option<String>,
    #[prost(string, optional, tag = "8")]
    pub build_version_sdk_full: Option<String>,
    #[prost(string, optional, tag = "9")]
    pub given_name: Option<String>,
    #[prost(string, optional, tag = "10")]
    pub serial: Option<String>,
    #[prost(string, optional, tag = "11")]
    pub mdns_service_version: Option<String>,
    #[prost(string, optional, tag = "12")]
    pub hostname: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceAdbTcp {
    #[prost(message, optional, tag = "1")]
    pub service: Option<MdnsService>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceAdbTls {
    #[prost(message, optional, tag = "1")]
    pub service: Option<MdnsService>,
    #[prost(bool, tag = "2")]
    pub known_device: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceAdbPairing {
    #[prost(message, optional, tag = "1")]
    pub service: Option<MdnsService>,
}

/// Mirrors AOSP `adb.proto.MdnsServices` (`adb_host.proto`, Android 17).
#[derive(Clone, PartialEq, Message)]
pub struct MdnsServices {
    #[prost(message, repeated, tag = "1")]
    pub tcp: Vec<ServiceAdbTcp>,
    #[prost(message, repeated, tag = "2")]
    pub tls: Vec<ServiceAdbTls>,
    #[prost(message, repeated, tag = "3")]
    pub pair: Vec<ServiceAdbPairing>,
}

/// Mirrors AOSP `adb.proto.HostInfo` (`adb_known_hosts.proto`).
#[derive(Clone, PartialEq, Message)]
pub struct HostInfo {
    #[prost(string, tag = "1")]
    pub guid: String,
}

/// Mirrors AOSP `adb.proto.AdbKnownHosts` (`~/.android/adb_known_hosts.pb`).
#[derive(Clone, PartialEq, Message)]
pub struct AdbKnownHosts {
    #[prost(message, repeated, tag = "1")]
    pub host_infos: Vec<HostInfo>,
}

/// Minimal protobuf text-format writer matching C++ `TextFormat::PrintToString` for the messages
/// above: fields in tag order, proto3 implicit fields only when non-default, two-space nesting.
#[derive(Default)]
struct TextWriter {
    out: String,
    depth: usize,
}

impl TextWriter {
    fn line(&mut self, s: &str) {
        for _ in 0..self.depth {
            self.out.push_str("  ");
        }
        self.out.push_str(s);
        self.out.push('\n');
    }
    fn str_field(&mut self, name: &str, v: &str) {
        self.line(&format!("{name}: {}", escape_proto_text_string(v)));
    }
    fn implicit_str(&mut self, name: &str, v: &str) {
        if !v.is_empty() {
            self.str_field(name, v);
        }
    }
    fn opt_str(&mut self, name: &str, v: &Option<String>) {
        if let Some(v) = v {
            self.str_field(name, v);
        }
    }
    fn scalar<T: std::fmt::Display + Default + PartialEq>(&mut self, name: &str, v: T) {
        if v != T::default() {
            self.line(&format!("{name}: {v}"));
        }
    }
    fn opt_scalar<T: std::fmt::Display>(&mut self, name: &str, v: &Option<T>) {
        if let Some(v) = v {
            self.line(&format!("{name}: {v}"));
        }
    }
    fn message(&mut self, name: &str, f: impl FnOnce(&mut Self)) {
        self.line(&format!("{name} {{"));
        self.depth += 1;
        f(self);
        self.depth -= 1;
        self.line("}");
    }
}

impl MdnsService {
    fn write_text(&self, w: &mut TextWriter) {
        w.implicit_str("instance", &self.instance);
        w.implicit_str("service", &self.service);
        w.implicit_str("domain", &self.domain);
        w.opt_str("ipv4", &self.ipv4);
        for a in &self.ipv6 {
            w.str_field("ipv6", a);
        }
        w.scalar("port", self.port);
        w.opt_str("product_model", &self.product_model);
        w.opt_str("build_version_sdk_full", &self.build_version_sdk_full);
        w.opt_str("given_name", &self.given_name);
        w.opt_str("serial", &self.serial);
        w.opt_str("mdns_service_version", &self.mdns_service_version);
        w.opt_str("hostname", &self.hostname);
    }
}

impl MdnsServices {
    /// C++ `TextFormat::PrintToString` output.
    pub fn to_text_format(&self) -> String {
        let mut w = TextWriter::default();
        for t in &self.tcp {
            w.message("tcp", |w| {
                if let Some(s) = &t.service {
                    w.message("service", |w| s.write_text(w));
                }
            });
        }
        for t in &self.tls {
            w.message("tls", |w| {
                if let Some(s) = &t.service {
                    w.message("service", |w| s.write_text(w));
                }
                w.scalar("known_device", t.known_device);
            });
        }
        for p in &self.pair {
            w.message("pair", |w| {
                if let Some(s) = &p.service {
                    w.message("service", |w| s.write_text(w));
                }
            });
        }
        w.out
    }
}

impl AdbKnownHosts {
    /// C++ `TextFormat::PrintToString` output.
    pub fn to_text_format(&self) -> String {
        let mut w = TextWriter::default();
        for h in &self.host_infos {
            w.message("host_infos", |w| w.implicit_str("guid", &h.guid));
        }
        w.out
    }
}

impl AdbServerStatus {
    /// C++ `TextFormat::PrintToString` output (AOSP `adb server-status`).
    pub fn to_text_format(&self) -> String {
        let usb = match UsbBackend::try_from(self.usb_backend) {
            Ok(UsbBackend::UnknownUsb) => None,
            Ok(UsbBackend::Native) => Some("NATIVE".to_string()),
            Ok(UsbBackend::Libusb) => Some("LIBUSB".to_string()),
            Ok(UsbBackend::UsbDisabled) => Some("USB_DISABLED".to_string()),
            Err(_) if self.usb_backend != 0 => Some(self.usb_backend.to_string()),
            Err(_) => None,
        };
        let mdns = match MdnsBackend::try_from(self.mdns_backend) {
            Ok(MdnsBackend::UnknownMdns) => None,
            Ok(MdnsBackend::Bonjour) => Some("BONJOUR".to_string()),
            Ok(MdnsBackend::Openscreen) => Some("OPENSCREEN".to_string()),
            Ok(MdnsBackend::Libadbmdns) => Some("LIBADBMDNS".to_string()),
            Ok(MdnsBackend::MdnsDisabled) => Some("MDNS_DISABLED".to_string()),
            Err(_) if self.mdns_backend != 0 => Some(self.mdns_backend.to_string()),
            Err(_) => None,
        };
        let mut w = TextWriter::default();
        if let Some(u) = usb {
            w.line(&format!("usb_backend: {u}"));
        }
        w.scalar("usb_backend_forced", self.usb_backend_forced);
        if let Some(m) = mdns {
            w.line(&format!("mdns_backend: {m}"));
        }
        w.scalar("mdns_backend_forced", self.mdns_backend_forced);
        w.implicit_str("version", &self.version);
        w.implicit_str("build", &self.build);
        w.implicit_str("executable_absolute_path", &self.executable_absolute_path);
        w.implicit_str("log_absolute_path", &self.log_absolute_path);
        w.implicit_str("os", &self.os);
        w.opt_str("trace_level", &self.trace_level);
        w.opt_scalar("burst_mode", &self.burst_mode);
        w.opt_scalar("mdns_enabled", &self.mdns_enabled);
        w.opt_str("keystore_path", &self.keystore_path);
        w.opt_str("known_hosts_path", &self.known_hosts_path);
        w.out
    }
}

impl AppProcesses {
    /// C++ `TextFormat::PrintToString` output.
    pub fn to_text_format(&self) -> String {
        let mut w = TextWriter::default();
        for p in &self.process {
            w.message("process", |w| {
                w.scalar("pid", p.pid);
                w.scalar("debuggable", p.debuggable);
                w.scalar("profileable", p.profileable);
                w.implicit_str("architecture", &p.architecture);
                w.opt_scalar("user_id", &p.user_id);
                w.opt_str("process_name", &p.process_name);
                for n in &p.package_names {
                    w.str_field("package_names", n);
                }
                w.opt_scalar("waiting_for_debugger", &p.waiting_for_debugger);
                w.opt_scalar("uid", &p.uid);
            });
        }
        w.out
    }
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

    #[test]
    fn android17_text_formats() {
        let procs = AppProcesses {
            process: vec![ProcessEntry {
                pid: 42,
                debuggable: true,
                profileable: false,
                architecture: "arm64".into(),
                user_id: Some(0),
                process_name: Some("com.example".into()),
                package_names: vec!["com.example".into()],
                waiting_for_debugger: Some(false),
                uid: None,
            }],
        };
        assert_eq!(
            procs.to_text_format(),
            "process {\n  pid: 42\n  debuggable: true\n  architecture: \"arm64\"\n  user_id: 0\n  \
             process_name: \"com.example\"\n  package_names: \"com.example\"\n  \
             waiting_for_debugger: false\n}\n"
        );
        let svcs = MdnsServices {
            tls: vec![ServiceAdbTls {
                service: Some(MdnsService {
                    instance: "adb-X-abc".into(),
                    service: "_adb-tls-connect._tcp".into(),
                    ipv4: Some("10.0.0.2".into()),
                    port: 37000,
                    mdns_service_version: Some("1".into()),
                    ..Default::default()
                }),
                known_device: true,
            }],
            ..Default::default()
        };
        let bin = svcs.encode_to_vec();
        assert_eq!(MdnsServices::decode(bin.as_slice()).unwrap(), svcs);
        assert_eq!(
            svcs.to_text_format(),
            "tls {\n  service {\n    instance: \"adb-X-abc\"\n    service: \"_adb-tls-connect._tcp\"\n    \
             ipv4: \"10.0.0.2\"\n    port: 37000\n    mdns_service_version: \"1\"\n  }\n  \
             known_device: true\n}\n"
        );
        let kh = AdbKnownHosts { host_infos: vec![HostInfo { guid: "adb-X-abc".into() }] };
        assert_eq!(kh.to_text_format(), "host_infos {\n  guid: \"adb-X-abc\"\n}\n");
    }

    #[test]
    fn server_status_text_format() {
        let st = AdbServerStatus {
            usb_backend: UsbBackend::UsbDisabled as i32,
            mdns_backend: MdnsBackend::Libadbmdns as i32,
            version: "1.0.41".into(),
            os: "linux".into(),
            burst_mode: Some(false),
            known_hosts_path: Some("/h/.android/adb_known_hosts.pb".into()),
            ..Default::default()
        };
        assert_eq!(
            st.to_text_format(),
            "usb_backend: USB_DISABLED\nmdns_backend: LIBADBMDNS\nversion: \"1.0.41\"\nos: \"linux\"\n\
             burst_mode: false\nknown_hosts_path: \"/h/.android/adb_known_hosts.pb\"\n"
        );
    }
}

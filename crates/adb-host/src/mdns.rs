use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};

use mdns_sd::{ScopedIp, ServiceDaemon, ServiceEvent};
use tokio::sync::broadcast;
use tracing::{debug, trace, warn};

pub const MDNS_ADB_TLS_CONNECT: &str = "_adb-tls-connect._tcp.local.";
pub const MDNS_ADB_TLS_PAIRING: &str = "_adb-tls-pairing._tcp.local.";
pub const MDNS_ADB_LEGACY: &str = "_adb._tcp.local.";

/// A discovered ADB mDNS service (AOSP Android 17 `ServiceInfo`, `client/discovered_services.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMdnsService {
    /// e.g. `adb-43081FDAS000ST-GIVKML`.
    pub instance_name: String,
    /// e.g. `_adb-tls-connect._tcp`.
    pub service_type: String,
    /// Preferred endpoint (IPv4 first, else the first IPv6 address).
    pub addr: SocketAddr,
    pub v4: Option<Ipv4Addr>,
    pub v6: BTreeSet<Ipv6Addr>,
    /// Interface scope IDs for link-local IPv6 addresses (`fe80::/10`), preserved from mDNS.
    pub v6_scopes: BTreeMap<Ipv6Addr, u32>,
    pub port: u16,
    /// TXT record key/values (`v`, `name`, `api`, ...).
    pub attributes: BTreeMap<String, String>,
    /// Local hostname the service is advertised under.
    pub hostname: String,
}

fn is_ipv6_link_local(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

impl DiscoveredMdnsService {
    fn endpoint(
        v4: Option<Ipv4Addr>,
        v6: &BTreeSet<Ipv6Addr>,
        v6_scopes: &BTreeMap<Ipv6Addr, u32>,
        port: u16,
    ) -> Option<SocketAddr> {
        if let Some(ip4) = v4 {
            return Some(SocketAddr::new(IpAddr::V4(ip4), port));
        }
        // Prefer routable global / ULA IPv6 addresses over link-local (`fe80::/10`), and among
        // link-local addresses prefer ones with a valid non-zero interface scope_id.
        let chosen = v6
            .iter()
            .find(|ip| !is_ipv6_link_local(ip))
            .or_else(|| {
                v6.iter()
                    .find(|ip| v6_scopes.get(*ip).copied().unwrap_or(0) != 0)
            })
            .or_else(|| v6.iter().next())?;
        let scope_id = if is_ipv6_link_local(chosen) {
            v6_scopes.get(chosen).copied().unwrap_or(0)
        } else {
            0
        };
        Some(SocketAddr::V6(SocketAddrV6::new(*chosen, port, 0, scope_id)))
    }

    /// AOSP `DiscoveredServices::ServiceUpdated`: merge a re-resolution; `true` if anything changed.
    fn merge(&mut self, new: &DiscoveredMdnsService) -> bool {
        let mut updated = false;
        if new.v4.is_some() && new.v4 != self.v4 {
            self.v4 = new.v4;
            updated = true;
        }
        // When a re-resolution provides IPv6 addresses, replace the v6 set so stale/rotated
        // SLAAC/privacy IPv6 addresses are pruned instead of accumulating forever.
        if !new.v6.is_empty() && (new.v6 != self.v6 || new.v6_scopes != self.v6_scopes) {
            self.v6 = new.v6.clone();
            self.v6_scopes = new.v6_scopes.clone();
            updated = true;
        }
        if new.port != self.port {
            self.port = new.port;
            updated = true;
        }
        if new.attributes != self.attributes {
            self.attributes = new.attributes.clone();
            updated = true;
        }
        if !new.hostname.is_empty() && new.hostname != self.hostname {
            self.hostname = new.hostname.clone();
        }
        if let Some(a) = Self::endpoint(self.v4, &self.v6, &self.v6_scopes, self.port) {
            self.addr = a;
        }
        updated
    }

    fn to_proto(&self) -> adb_proto::proto::MdnsService {
        let attr = |k: &str| self.attributes.get(k).cloned();
        adb_proto::proto::MdnsService {
            instance: self.instance_name.clone(),
            service: self.service_type.clone(),
            domain: String::new(),
            ipv4: self.v4.map(|a| a.to_string()),
            ipv6: self.v6.iter().map(|a| a.to_string()).collect(),
            port: u32::from(self.port),
            product_model: attr("name"),
            build_version_sdk_full: attr("api"),
            given_name: attr("given_name"),
            serial: attr("serial"),
            mdns_service_version: Some(attr("v").unwrap_or_else(|| "1".to_string())),
            hostname: Some(self.hostname.clone()),
        }
    }
}

/// Host-side mDNS (DNS-SD) discovery daemon for wireless Android devices.
pub struct MdnsDiscovery {
    daemon: Option<ServiceDaemon>,
    services: Arc<Mutex<BTreeMap<String, DiscoveredMdnsService>>>,
    /// Fires whenever the discovered set changes (`update_mdns_trackers`).
    changes: broadcast::Sender<()>,
    available: bool,
}

impl Default for MdnsDiscovery {
    fn default() -> Self {
        Self::new_inactive()
    }
}

impl MdnsDiscovery {
    pub fn new_inactive() -> Self {
        Self {
            daemon: None,
            services: Arc::new(Mutex::new(BTreeMap::new())),
            changes: broadcast::channel(16).0,
            available: false,
        }
    }

    /// Start background mDNS browsing for `_adb-tls-connect._tcp`, `_adb-tls-pairing._tcp`,
    /// and `_adb._tcp`. Respects `ADB_MDNS=0` and supports both IPv4 & IPv6 endpoints.
    pub fn start() -> Self {
        Self::start_with_callback(None)
    }

    /// Start background mDNS browsing with an optional callback invoked whenever a service is
    /// created or changes (used to implement `ADB_MDNS_AUTO_CONNECT`).
    #[allow(clippy::type_complexity)]
    pub fn start_with_callback(
        on_resolved: Option<Arc<dyn Fn(DiscoveredMdnsService) + Send + Sync>>,
    ) -> Self {
        if std::env::var("ADB_MDNS").ok().as_deref() == Some("0") {
            return Self::new_inactive();
        }
        let daemon = match ServiceDaemon::new() {
            Ok(d) => d,
            Err(e) => {
                warn!("mDNS discovery unavailable: {e}");
                return Self::new_inactive();
            }
        };

        let services: Arc<Mutex<BTreeMap<String, DiscoveredMdnsService>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let changes = broadcast::channel(16).0;
        for svc_type in [MDNS_ADB_TLS_CONNECT, MDNS_ADB_TLS_PAIRING, MDNS_ADB_LEGACY] {
            match daemon.browse(svc_type) {
                Ok(rx) => {
                    let store = services.clone();
                    let changes = changes.clone();
                    let cb = on_resolved.clone();
                    let ty = svc_type.trim_end_matches(".local.").to_string();
                    let suffix = format!(".{svc_type}");
                    std::thread::Builder::new()
                        .name(format!("radb-mdns-{ty}"))
                        .spawn(move || {
                            while let Ok(event) = rx.recv() {
                                match event {
                                    ServiceEvent::ServiceResolved(info) => {
                                        let fullname = info.get_fullname().to_string();
                                        let instance = fullname
                                            .strip_suffix(&suffix)
                                            .or_else(|| fullname.split('.').next())
                                            .unwrap_or(&fullname)
                                            .to_string();
                                        let v4 = info.get_addresses_v4().into_iter().min();
                                        let mut v6 = BTreeSet::new();
                                        let mut v6_scopes = BTreeMap::new();
                                        for sc in info.get_addresses() {
                                            if let ScopedIp::V6(a) = sc {
                                                let ip = *a.addr();
                                                let scope = a.scope_id().index;
                                                v6.insert(ip);
                                                if scope != 0 {
                                                    v6_scopes.insert(ip, scope);
                                                }
                                            }
                                        }
                                        let port = info.get_port();
                                        let Some(addr) = DiscoveredMdnsService::endpoint(
                                            v4,
                                            &v6,
                                            &v6_scopes,
                                            port,
                                        ) else {
                                            continue;
                                        };
                                        let attributes = info
                                            .get_properties()
                                            .iter()
                                            .filter(|p| !p.key().is_empty())
                                            .map(|p| (p.key().to_string(), p.val_str().to_string()))
                                            .collect();
                                        let svc = DiscoveredMdnsService {
                                            instance_name: instance,
                                            service_type: ty.clone(),
                                            addr,
                                            v4,
                                            v6,
                                            v6_scopes,
                                            port,
                                            attributes,
                                            hostname: info
                                                .get_hostname()
                                                .trim_end_matches('.')
                                                .to_string(),
                                        };
                                        let changed = match store.lock() {
                                            Ok(mut map) => match map.get_mut(&fullname) {
                                                Some(cur) => cur.merge(&svc).then(|| cur.clone()),
                                                None => {
                                                    map.insert(fullname, svc.clone());
                                                    Some(svc)
                                                }
                                            },
                                            Err(_) => None,
                                        };
                                        if let Some(svc) = changed {
                                            debug!(instance = %svc.instance_name, %ty, addr = %svc.addr,
                                                   "mDNS ADB service created/updated");
                                            let _ = changes.send(());
                                            if let Some(ref f) = cb {
                                                f(svc);
                                            }
                                        }
                                    }
                                    ServiceEvent::ServiceRemoved(_, fullname) => {
                                        trace!(%fullname, "mDNS removed ADB service");
                                        let removed = store
                                            .lock()
                                            .map(|mut map| map.remove(&fullname).is_some())
                                            .unwrap_or(false);
                                        if removed {
                                            let _ = changes.send(());
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        })
                        .ok();
                }
                Err(e) => {
                    warn!(%svc_type, "failed to browse mDNS service type: {e}");
                }
            }
        }

        Self {
            daemon: Some(daemon),
            services,
            changes,
            available: true,
        }
    }

    pub fn is_available(&self) -> bool {
        self.available
    }

    /// AOSP Android 17 `mdns_check`.
    pub fn check_string(&self) -> String {
        if self.available {
            "mdns daemon version [adb discovery 0.0.0]".to_string()
        } else {
            "ERROR: mdns discovery disabled".to_string()
        }
    }

    pub fn list_services(&self) -> Vec<DiscoveredMdnsService> {
        self.services
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// AOSP `DiscoveredServices::FindInstance(service, instance)`.
    pub fn find_instance(&self, service_type: &str, instance: &str) -> Option<DiscoveredMdnsService> {
        self.list_services()
            .into_iter()
            .find(|s| s.service_type == service_type && s.instance_name == instance)
    }

    /// AOSP `mdns_get_connect_service_info(name)`: `name` must carry its service
    /// (`<instance>.<service>.<_tcp|_udp>[.local[.]]`).
    pub fn connect_service_info(&self, name: &str) -> Option<DiscoveredMdnsService> {
        let inst = parse_instance_name(name)?;
        let service = inst.service?;
        self.find_instance(&service, &inst.instance)
    }

    /// AOSP `mdns_get_pairing_service_info(name)`: the instance of `name` among the discovered
    /// `_adb-tls-pairing._tcp` services.
    pub fn pairing_service_info(&self, name: &str) -> Option<DiscoveredMdnsService> {
        let inst = parse_instance_name(name)?;
        self.find_instance("_adb-tls-pairing._tcp", &inst.instance)
    }

    /// Notified whenever a service is created, changes or disappears.
    pub fn subscribe_changes(&self) -> broadcast::Receiver<()> {
        self.changes.subscribe()
    }

    /// AOSP `mdns_list_discovered_services`: `<instance>\t<service>\t<host>:<port>`.
    /// Formats IPv6-only endpoints as `[<ipv6>]:<port>` (never bare `:<port>`).
    pub fn format_services(&self) -> String {
        let mut out = String::new();
        for svc in self.list_services() {
            let endpoint = match svc.v4 {
                Some(v4) => format!("{v4}:{}", svc.port),
                None => svc.addr.to_string(),
            };
            out.push_str(&format!(
                "{}\t{}\t{endpoint}\n",
                svc.instance_name, svc.service_type
            ));
        }
        out
    }

    /// `host:track-mdns-services` payload (AOSP `list_mdns_services`).
    pub fn services_proto(&self, known_hosts: &[String]) -> adb_proto::proto::MdnsServices {
        use adb_proto::proto::{ServiceAdbPairing, ServiceAdbTcp, ServiceAdbTls};
        let mut out = adb_proto::proto::MdnsServices::default();
        for svc in self.list_services() {
            let service = Some(svc.to_proto());
            match svc.service_type.as_str() {
                "_adb._tcp" => out.tcp.push(ServiceAdbTcp { service }),
                "_adb-tls-pairing._tcp" => out.pair.push(ServiceAdbPairing { service }),
                "_adb-tls-connect._tcp" => out.tls.push(ServiceAdbTls {
                    service,
                    known_device: is_known_host(known_hosts, &svc.instance_name),
                }),
                other => warn!("Unknown service type: {other}"),
            }
        }
        out
    }
}

/// A parsed mDNS instance name (AOSP `MdnsInstance`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsInstanceName {
    pub instance: String,
    /// `<service>.<transport>` (e.g. `_adb-tls-connect._tcp`) when the name carried it.
    pub service: Option<String>,
}

/// AOSP `mdns_parse_instance_name` (client/mdns_utils.cpp): accepts `<instance>`,
/// `<instance>.<service>.<_tcp|_udp>` and the same with a `.local[.]` domain suffix.
pub fn parse_instance_name(name: &str) -> Option<MdnsInstanceName> {
    if name.is_empty() {
        return None;
    }
    let mut name = name;
    let mut has_local = false;
    let local_suffix = if name.ends_with('.') { ".local." } else { ".local" };
    if let Some(rest) = name.strip_suffix(local_suffix) {
        if rest.is_empty() {
            return None;
        }
        name = rest;
        has_local = true;
    }
    let mut transport = None;
    let dot = if !has_local && name.ends_with('.') { "." } else { "" };
    for t in ["._tcp", "._udp"] {
        if let Some(rest) = name.strip_suffix(&format!("{t}{dot}")) {
            if rest.is_empty() {
                return None;
            }
            name = rest;
            transport = Some(&t[1..]);
            break;
        }
    }
    let Some(transport) = transport else {
        if has_local {
            return None;
        }
        return Some(MdnsInstanceName { instance: name.to_string(), service: None });
    };
    // `<instance>.<service>`: the service is the last label and must start with `_`.
    let (instance, service) = name.rsplit_once('.')?;
    if instance.is_empty() || !service.starts_with('_') {
        return None;
    }
    Some(MdnsInstanceName {
        instance: instance.to_string(),
        service: Some(format!("{service}.{transport}")),
    })
}

/// AOSP Android 17 `KnownWifiHostsFile::IsKnownHost`: devices may register a new instance before
/// unregistering the previous one, so the mDNS stack de-duplicates it as `<guid> (2)`; a prefix
/// match still recognises the paired device.
pub fn is_known_host(known_hosts: &[String], instance: &str) -> bool {
    known_hosts.iter().any(|g| !g.is_empty() && instance.starts_with(g.as_str()))
}

impl Drop for MdnsDiscovery {
    fn drop(&mut self) {
        if let Some(ref daemon) = self.daemon {
            let _ = daemon.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(v4: Option<&str>, v6: &[&str], port: u16) -> DiscoveredMdnsService {
        let v4 = v4.map(|a| a.parse().unwrap());
        let v6: BTreeSet<Ipv6Addr> = v6.iter().map(|a| a.parse().unwrap()).collect();
        let v6_scopes = BTreeMap::new();
        DiscoveredMdnsService {
            instance_name: "adb-X-abc".into(),
            service_type: "_adb-tls-connect._tcp".into(),
            addr: DiscoveredMdnsService::endpoint(v4, &v6, &v6_scopes, port).unwrap(),
            v4,
            v6,
            v6_scopes,
            port,
            attributes: BTreeMap::from([("v".into(), "1".into())]),
            hostname: "Android.local".into(),
        }
    }

    #[test]
    fn merge_follows_aosp_service_updated() {
        let mut cur = svc(Some("10.0.0.2"), &[], 5555);
        assert!(!cur.merge(&svc(Some("10.0.0.2"), &[], 5555)));
        // v4 missing in the update keeps the old one; a new v6 is added.
        assert!(cur.merge(&svc(None, &["fe80::1"], 5555)));
        assert_eq!(cur.v4, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(cur.v6.len(), 1);
        assert!(cur.merge(&svc(Some("10.0.0.3"), &[], 6000)));
        assert_eq!(cur.addr, "10.0.0.3:6000".parse().unwrap());
    }

    #[test]
    fn parses_mdns_instance_names_like_aosp() {
        let p = |n: &str| parse_instance_name(n);
        assert_eq!(
            p("adb-X._adb-tls-connect._tcp"),
            Some(MdnsInstanceName { instance: "adb-X".into(), service: Some("_adb-tls-connect._tcp".into()) })
        );
        assert_eq!(p("adb-X._adb-tls-pairing._tcp.local."), p("adb-X._adb-tls-pairing._tcp"));
        assert_eq!(p("adb-X").unwrap().service, None);
        assert_eq!(p("adb-X.local"), None);
        assert_eq!(p("._tcp"), None);
    }

    #[test]
    fn known_host_prefix_matches_mdns_duplicates() {
        let known = vec!["adb-X-abc".to_string()];
        assert!(is_known_host(&known, "adb-X-abc"));
        assert!(is_known_host(&known, "adb-X-abc (2)"));
        assert!(!is_known_host(&known, "adb-Y-abc"));
        assert!(!is_known_host(&[String::new()], "adb-Y-abc"));
    }
}

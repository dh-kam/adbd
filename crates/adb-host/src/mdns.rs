use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mdns_sd::{ServiceDaemon, ServiceEvent};
use tracing::{debug, trace, warn};

pub const MDNS_ADB_TLS_CONNECT: &str = "_adb-tls-connect._tcp.local.";
pub const MDNS_ADB_TLS_PAIRING: &str = "_adb-tls-pairing._tcp.local.";
pub const MDNS_ADB_LEGACY: &str = "_adb._tcp.local.";

#[derive(Debug, Clone)]
pub struct DiscoveredMdnsService {
    pub instance_name: String,
    pub service_type: String,
    pub addr: SocketAddr,
}

/// Host-side mDNS (DNS-SD) discovery daemon for wireless Android devices.
pub struct MdnsDiscovery {
    daemon: Option<ServiceDaemon>,
    services: Arc<Mutex<BTreeMap<String, DiscoveredMdnsService>>>,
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
            available: false,
        }
    }

    /// Start background mDNS browsing for `_adb-tls-connect._tcp`, `_adb-tls-pairing._tcp`,
    /// and `_adb._tcp`. Respects `ADB_MDNS=0` and supports both IPv4 & IPv6 endpoints.
    pub fn start() -> Self {
        Self::start_with_callback(None)
    }

    /// Start background mDNS browsing with an optional callback invoked whenever a service resolves
    /// (used to implement `ADB_MDNS_AUTO_CONNECT`).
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

        let services = Arc::new(Mutex::new(BTreeMap::new()));
        for svc_type in [MDNS_ADB_TLS_CONNECT, MDNS_ADB_TLS_PAIRING, MDNS_ADB_LEGACY] {
            match daemon.browse(svc_type) {
                Ok(rx) => {
                    let store = services.clone();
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
                                        let ip_opt = info
                                            .get_addresses_v4()
                                            .into_iter()
                                            .next()
                                            .map(std::net::IpAddr::V4)
                                            .or_else(|| {
                                                info.get_addresses()
                                                    .iter()
                                                    .next()
                                                    .map(|sc| sc.to_ip_addr())
                                            });
                                        if let Some(ip) = ip_opt {
                                            let addr = SocketAddr::new(ip, info.get_port());
                                            debug!(%instance, %ty, %addr, "mDNS resolved ADB service");
                                            let svc = DiscoveredMdnsService {
                                                instance_name: instance,
                                                service_type: ty.clone(),
                                                addr,
                                            };
                                            if let Ok(mut map) = store.lock() {
                                                map.insert(fullname, svc.clone());
                                            }
                                            if let Some(ref f) = cb {
                                                f(svc);
                                            }
                                        }
                                    }
                                    ServiceEvent::ServiceRemoved(_, fullname) => {
                                        trace!(%fullname, "mDNS removed ADB service");
                                        if let Ok(mut map) = store.lock() {
                                            map.remove(&fullname);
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
            available: true,
        }
    }

    pub fn is_available(&self) -> bool {
        self.available
    }

    pub fn check_string(&self) -> String {
        if self.available {
            "mdns daemon version [radb-mdns 0.1.0]\n".to_string()
        } else {
            "ERROR: mdns daemon unavailable\n".to_string()
        }
    }

    pub fn list_services(&self) -> Vec<DiscoveredMdnsService> {
        self.services
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn format_services(&self) -> String {
        let mut out = String::new();
        for svc in self.list_services() {
            out.push_str(&format!(
                "{}\t{}\t{}\n",
                svc.instance_name, svc.service_type, svc.addr
            ));
        }
        out
    }
}

impl Drop for MdnsDiscovery {
    fn drop(&mut self) {
        if let Some(ref daemon) = self.daemon {
            let _ = daemon.shutdown();
        }
    }
}

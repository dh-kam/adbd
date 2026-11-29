use mdns_sd::{ServiceDaemon, ServiceInfo};
use tracing::{info, warn};

pub const MDNS_ADB_TLS_CONNECT: &str = "_adb-tls-connect._tcp.local.";
pub const MDNS_ADB_TLS_PAIRING: &str = "_adb-tls-pairing._tcp.local.";
pub const MDNS_ADB_LEGACY: &str = "_adb._tcp.local.";

/// Advertises `adbd` wireless connect and/or pairing services via mDNS (DNS-SD).
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    registered_fullnames: Vec<String>,
}

impl MdnsAdvertiser {
    pub fn new() -> Result<Self, String> {
        let daemon = ServiceDaemon::new().map_err(|e| format!("failed to start mDNS daemon: {e}"))?;
        Ok(Self {
            daemon,
            registered_fullnames: Vec::new(),
        })
    }

    pub fn advertise(
        &mut self,
        service_type: &str,
        instance_name: &str,
        port: u16,
        properties: &[(&str, &str)],
    ) -> Result<(), String> {
        let host_name = format!("{instance_name}.local.");
        let info = ServiceInfo::new(
            service_type,
            instance_name,
            &host_name,
            "",
            port,
            properties,
        )
        .map_err(|e| format!("failed to create mDNS ServiceInfo: {e}"))?
        .enable_addr_auto();

        let fullname = info.get_fullname().to_string();
        self.daemon
            .register(info)
            .map_err(|e| format!("failed to register mDNS service {fullname}: {e}"))?;
        info!(%fullname, port, "advertising ADB mDNS service");
        self.registered_fullnames.push(fullname);
        Ok(())
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        for fullname in self.registered_fullnames.drain(..) {
            if let Err(e) = self.daemon.unregister(&fullname) {
                warn!(%fullname, "failed to unregister mDNS service: {e}");
            }
        }
        let _ = self.daemon.shutdown();
    }
}

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use wisp_helper_ctl::{ComponentStatus, SessionStatus, TrafficSpeed, TunnelComponent};

use crate::transport::wireguard;

/// How one of the engine targets is shown to the user
#[derive(Clone, Default)]
pub struct PathMeta {
    pub wstunnel: bool,
    pub endpoint_display: String,
}

/// Shared session state store aggregating subsystem statuses with atomic WireGuard transport metrics
pub struct StateStore {
    components: RwLock<BTreeMap<TunnelComponent, ComponentStatus>>,
    wg_metrics: Arc<wireguard::Metrics>,
    profile_name: RwLock<String>,
    tunnel_ip: RwLock<String>,
    paths: RwLock<Vec<PathMeta>>,
}

impl StateStore {
    /// Creates a state store bound to `wg_metrics`
    pub fn new(wg_metrics: Arc<wireguard::Metrics>) -> Self {
        Self {
            components: RwLock::new(BTreeMap::new()),
            wg_metrics,
            profile_name: RwLock::new("default".to_string()),
            tunnel_ip: RwLock::new("10.0.0.2".to_string()),
            paths: RwLock::new(Vec::new()),
        }
    }

    /// Populates immutable session metadata for the active profile, with `paths` in the order of the engine targets
    pub fn init_meta(&self, profile_name: &str, tunnel_ip: &str, paths: Vec<PathMeta>) {
        *self.profile_name.write().unwrap() = profile_name.to_string();
        *self.tunnel_ip.write().unwrap() = tunnel_ip.to_string();
        *self.paths.write().unwrap() = paths;
    }

    /// Updates the operational status of a tunnel subsystem component
    pub fn set_status(&self, component: TunnelComponent, status: ComponentStatus) {
        self.components.write().unwrap().insert(component, status);
    }

    /// Captures a consistent operational status of the current tunnel session
    pub fn status(&self) -> SessionStatus {
        let path = self.paths.read().unwrap().get(self.wg_metrics.path()).cloned().unwrap_or_default();
        SessionStatus {
            tunnel_ip: self.tunnel_ip.read().unwrap().clone(),
            profile_name: self.profile_name.read().unwrap().clone(),
            endpoint_display: path.endpoint_display,
            wstunnel_enabled: path.wstunnel,
            speed: TrafficSpeed {
                tx_bps: self.wg_metrics.tx_bps(),
                rx_bps: self.wg_metrics.rx_bps(),
            },
            tx_bytes: self.wg_metrics.tx_bytes(),
            rx_bytes: self.wg_metrics.rx_bytes(),
            last_handshake_secs: self.wg_metrics.last_handshake_secs(),
            components: self.components.read().unwrap().clone(),
        }
    }
}

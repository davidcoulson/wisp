use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Result, anyhow};
use wisp_helper_ctl::{SessionNotice, SessionStatus};

use crate::config::{AppSettings, TunnelProfile};
use crate::controller::AppKernel;
use crate::controller::auto_connect::{AutoConnect, Observation, internet_address};
use crate::controller::home_check::HomeCheck;
use crate::ui::menu::TunnelController;

/// Tunnel domain controller implementing [`TunnelController`] against [`AppKernel`]
pub struct AppTunnelController {
    kernel: Arc<Mutex<AppKernel>>,
    auto_connect: AutoConnect,
    home_check: HomeCheck,
}

impl AppTunnelController {
    /// Creates a tunnel domain controller backed by `kernel`
    pub fn new(kernel: Arc<Mutex<AppKernel>>) -> Self {
        Self {
            kernel,
            auto_connect: AutoConnect::default(),
            home_check: HomeCheck::default(),
        }
    }
}

impl TunnelController for AppTunnelController {
    fn launching_profiles(&self) -> BTreeSet<String> {
        self.kernel.lock().map_or_else(|_| BTreeSet::new(), |k| k.tunnel().launching_profiles())
    }

    fn active_sessions(&self) -> Vec<SessionStatus> {
        self.kernel.lock().map_or_else(|_| Vec::new(), |k| k.tunnel().active_sessions())
    }

    fn drain_session_notices(&self) -> Vec<SessionNotice> {
        self.kernel.lock().map_or_else(|_| Vec::new(), |k| k.tunnel().drain_session_notices())
    }

    fn settings(&self) -> AppSettings {
        self.kernel.lock().map_or_else(|_| AppSettings::default(), |k| k.settings())
    }

    fn profiles(&self) -> BTreeMap<String, TunnelProfile> {
        self.kernel.lock().map_or_else(|_| BTreeMap::new(), |k| k.profiles())
    }

    fn connect(&mut self, profile_name: &str) -> Result<()> {
        let mut guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        guard.connect_profile(profile_name)
    }

    fn auto_connect(&mut self, active: &BTreeSet<String>) {
        let wanted: BTreeSet<String> = self.profiles().into_iter().filter(|(_, profile)| profile.auto_connect).map(|(name, _)| name).collect();
        let seen = Observation {
            active,
            wanted: &wanted,
            launching: &self.launching_profiles(),
            address: internet_address(),
        };
        for name in self.auto_connect.due(Instant::now(), &seen) {
            if let Ok(kernel) = self.kernel.lock()
                && let Err(err) = kernel.auto_connect_profile(&name)
            {
                log::warn!("auto-connect failed, profile={name}, err={err:#}");
            }
        }
    }

    fn home_profiles(&mut self, recheck: bool) -> BTreeSet<String> {
        let tunnels = self.profiles().into_iter().map(|(name, profile)| (name, profile.internal_hosts)).collect();
        let Ok(kernel) = self.kernel.lock() else {
            return BTreeSet::new();
        };
        let client = kernel.tunnel().client().clone();
        self.home_check.update(internet_address(), recheck, tunnels, move |hosts| client.detect_internal(hosts), kernel.tunnel().wake())
    }

    fn remember_running(&mut self, names: Vec<String>) {
        if let Ok(mut kernel) = self.kernel.lock() {
            kernel.remember(|settings| settings.reconnect = names);
        }
    }

    fn disconnect(&mut self, profile_name: &str) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        // Even if the helper reports an error, the user does not want this tunnel back
        self.auto_connect.pause([&profile_name.to_owned()]);
        guard.disconnect_profile(profile_name)
    }

    fn disconnect_all(&mut self) -> Result<()> {
        let guard = self.kernel.lock().map_err(|_| anyhow!("application state lock poisoned"))?;
        self.auto_connect.pause(guard.profiles().keys());
        guard.disconnect_all()
    }
}

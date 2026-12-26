//! Domain controller implementations bridging `ui/` inbound ports with `storage/`, `system/`, and `wisp-helper-ctl`

mod auto_connect;
mod daemon;
mod home_check;
mod log;
mod settings;
mod tunnel;
#[cfg(unix)]
mod update;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use winit::event_loop::EventLoopProxy;
use wisp_helper_ctl::{Client, Daemon, DaemonStatus, SessionNotice, SessionSpec, SessionStatus};

use crate::config::{AppSettings, Language, TunnelProfile};
use crate::storage::ProfileStore;
use crate::system::LogFiles;
use crate::ui::AppEvent;
use crate::ui::menu::LanguageController;

pub use self::daemon::AppDaemonController;
pub use self::log::AppLogController;
pub use self::settings::{FileProfileCatalogController, FileSettingsController};
pub use self::tunnel::AppTunnelController;
#[cfg(unix)]
pub use self::update::AppUpdateController;

/// Controls concurrent tunnel session lifecycles and tracks asynchronous launch transitions per profile
pub struct TunnelSession {
    client: Client,
    launching: Arc<Mutex<BTreeSet<String>>>,
    waker: Option<EventLoopProxy<AppEvent>>,
}

/// Shared application core coordinating configuration persistence, daemon deployment, tunnel sessions, and logs
pub struct AppKernel {
    logs: LogFiles,
    store: ProfileStore,
    daemon: Daemon,
    tunnel: TunnelSession,

    settings: AppSettings,
}

/// Language controller reading the persisted language preference from [`AppKernel`]
pub struct AppLanguageController {
    kernel: Arc<Mutex<AppKernel>>,
}

impl AppKernel {
    /// Creates a shared kernel owning `store`, `daemon`, `client`, and `logs`
    pub fn new(store: ProfileStore, daemon: Daemon, client: Client, logs: LogFiles, waker: Option<EventLoopProxy<AppEvent>>) -> Self {
        let settings = store.load_settings();
        let tunnel = TunnelSession::new(client, waker);
        Self {
            logs,
            store,
            daemon,
            tunnel,
            settings,
        }
    }

    /// Reloads profiles after settings are saved on disk and reconnects only running tunnels whose config changed
    pub fn reload_after_settings_saved(&mut self) -> Result<()> {
        let previous_profiles = self.store.all().clone();
        self.store.reload()?;
        self.settings = self.store.load_settings();

        let active_sessions = self.tunnel.active_sessions();
        for session in active_sessions {
            let name = &session.profile_name;
            let Some(updated) = self.store.find(name) else {
                ::log::info!("stopping removed tunnel after settings save, profile={name}");
                let _ = self.tunnel.stop(name);
                continue;
            };
            // Switching auto-connect does not change the running tunnel
            let changed = previous_profiles.get(name).cloned().is_none_or(|mut prev| {
                prev.auto_connect = updated.auto_connect;
                prev != *updated
            });
            if changed {
                ::log::info!("reconnecting tunnel after settings update, profile={name}, wstunnel={}", updated.wstunnel.enabled);
                // One bad tunnel must not keep the others on their old settings
                if let Err(err) = SessionSpec::try_from(updated).and_then(|spec| self.launch_session(spec, false)) {
                    ::log::warn!("failed to reconnect tunnel, profile={name}, err={err:#}");
                }
            }
        }

        Ok(())
    }

    /// Rescans `profiles/` on disk without reconnecting running tunnels
    pub fn reload_profiles(&mut self) -> Result<()> {
        self.store.reload()?;
        self.settings = self.store.load_settings();
        Ok(())
    }

    pub(super) fn settings(&self) -> AppSettings {
        self.settings.clone()
    }

    pub(super) fn profiles(&self) -> BTreeMap<String, TunnelProfile> {
        self.store.all().clone()
    }

    pub(super) fn daemon(&self) -> &Daemon {
        &self.daemon
    }

    pub(super) fn tunnel(&self) -> &TunnelSession {
        &self.tunnel
    }

    pub(super) fn logs(&self) -> &LogFiles {
        &self.logs
    }

    pub(super) fn connect_profile(&mut self, name: &str) -> Result<()> {
        // The settings window may have saved changes to other running tunnels, which a plain reload would hide from its own reconnect
        self.reload_after_settings_saved()?;
        let cfg = self.store.find(name).ok_or_else(|| anyhow!("profile not found: {name}"))?.clone();
        ::log::info!("connecting tunnel, profile={name}, wstunnel={}", cfg.wstunnel.enabled);
        let spec = SessionSpec::try_from(&cfg).inspect_err(|e| ::log::warn!("tunnel configuration not ready, profile={name}, err={e:#}"))?;
        if self.settings.last_tunnel.as_deref() != Some(name) {
            self.settings.last_tunnel = Some(name.to_owned());
            if let Err(err) = self.store.save_settings(&self.settings) {
                ::log::warn!("failed to remember the last tunnel: {err:#}");
            }
        }
        self.launch_session(spec, false).inspect_err(|e| ::log::warn!("failed to start tunnel session, profile={name}, err={e:#}"))
    }

    /// Connects without a notification on failure, since it is retried; uses the loaded profile so a refused Keychain prompt does not return each time
    pub(super) fn auto_connect_profile(&self, name: &str) -> Result<()> {
        if !self.store.auto_connect_on_disk(name) {
            return Ok(());
        }
        ::log::info!("auto-connecting tunnel, profile={name}");
        let cfg = self.store.find(name).ok_or_else(|| anyhow!("profile not found: {name}"))?;
        self.launch_session(SessionSpec::try_from(cfg)?, true)
    }

    pub(super) fn disconnect_profile(&self, name: &str) -> Result<()> {
        ::log::info!("disconnecting tunnel, profile={name}");
        self.tunnel.stop(name).inspect_err(|e| ::log::warn!("failed to stop tunnel session, profile={name}, err={e:#}"))
    }

    pub(super) fn disconnect_all(&self) -> Result<()> {
        ::log::info!("disconnecting all tunnels");
        self.tunnel.stop_all().inspect_err(|e| ::log::warn!("failed to stop all tunnel sessions: {e:#}"))
    }

    fn launch_session(&self, spec: SessionSpec, quiet: bool) -> Result<()> {
        spec.validate()?;
        if self.daemon.status(self.tunnel.client()) != DaemonStatus::Ready {
            return Err(anyhow!("helper daemon is not installed or outdated"));
        }
        self.tunnel.start_async(spec, quiet)
    }
}

impl TunnelSession {
    fn new(client: Client, waker: Option<EventLoopProxy<AppEvent>>) -> Self {
        Self {
            waker,
            client,
            launching: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    pub(super) fn client(&self) -> &Client {
        &self.client
    }

    pub(super) fn launching_profiles(&self) -> BTreeSet<String> {
        self.launching.lock().map_or_else(|_| BTreeSet::new(), |g| g.clone())
    }

    pub(super) fn active_sessions(&self) -> Vec<SessionStatus> {
        self.client.list_active_sessions()
    }

    pub(super) fn drain_session_notices(&self) -> Vec<SessionNotice> {
        self.client.drain_session_notices()
    }

    /// Returns a callback that makes the event loop read the state again
    pub(super) fn wake(&self) -> impl FnOnce() + Send + 'static {
        let waker = self.waker.clone();
        move || {
            if let Some(waker) = waker {
                let _ = waker.send_event(AppEvent::StateChanged);
            }
        }
    }

    pub(super) fn stop(&self, profile_name: &str) -> Result<()> {
        let res = self.client.stop_session(profile_name);
        if let Some(waker) = &self.waker {
            let _ = waker.send_event(AppEvent::StateChanged);
        }
        res
    }

    pub(super) fn stop_all(&self) -> Result<()> {
        let res = self.client.stop_all_sessions();
        if let Some(waker) = &self.waker {
            let _ = waker.send_event(AppEvent::StateChanged);
        }
        res
    }

    fn start_async(&self, spec: SessionSpec, quiet: bool) -> Result<()> {
        let profile_name = spec.wireguard.profile_name.clone();
        {
            let mut guard = self.launching.lock().map_err(|_| anyhow!("launching state lock poisoned"))?;
            if !guard.insert(profile_name.clone()) {
                return Ok(());
            }
        }

        let client = self.client.clone();
        let launching = Arc::clone(&self.launching);
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let event = match client.start_session(spec) {
                Ok(()) => AppEvent::StateChanged,
                Err(err) => {
                    ::log::warn!("failed to start tunnel session, profile={profile_name}, err={err:#}");
                    if quiet {
                        AppEvent::StateChanged
                    } else {
                        AppEvent::TunnelStartFailed {
                            profile: profile_name.clone(),
                            reason: format!("{err:#}"),
                        }
                    }
                }
            };
            if let Ok(mut guard) = launching.lock() {
                guard.remove(&profile_name);
            }
            if let Some(waker) = waker {
                let _ = waker.send_event(event);
            }
        });
        Ok(())
    }
}

impl AppLanguageController {
    /// Creates a language preference controller backed by `kernel`
    pub const fn new(kernel: Arc<Mutex<AppKernel>>) -> Self {
        Self { kernel }
    }
}

impl LanguageController for AppLanguageController {
    fn current_language(&self) -> Language {
        self.kernel.lock().map_or(Language::Auto, |guard| guard.settings.language)
    }
}

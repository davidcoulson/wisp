use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use std::io::Write as _;

use anyhow::{Context as _, Result, anyhow};
use wisp_helper_ctl::{Client, Daemon, DaemonStatus, SessionSpec};

use crate::config::{AppSettings, ImportConflictPolicy, ImportOutcome, ProfileDraft, TunnelProfile};
use crate::storage::ProfileStore;
use crate::system::{CHECK_UPDATE_REQUEST, SAVED_NOTICE, login_item};
use crate::ui::settings_window::{ProfileCatalogController, SettingsController, TunnelActionOutcome};

/// Disk-backed settings controller used inside the `--settings` subprocess
pub struct FileSettingsController {
    store: Arc<Mutex<ProfileStore>>,
}

/// Disk-backed profile catalog and live-tunnel status controller used inside `--settings`
pub struct FileProfileCatalogController {
    store: Arc<Mutex<ProfileStore>>,
    client: Client,
    daemon: Daemon,

    outcome_tx: Sender<TunnelActionOutcome>,
    outcome_rx: Receiver<TunnelActionOutcome>,
    /// Result of the last server test, once it is there
    server_test: Option<Receiver<Result<u64, String>>>,
    /// Result of the last helper install or removal, once it is there
    helper_change: Option<Receiver<Result<()>>>,
}

impl FileSettingsController {
    /// Creates a settings controller backed by `store`
    pub const fn new(store: Arc<Mutex<ProfileStore>>) -> Self {
        Self { store }
    }
}

impl SettingsController for FileSettingsController {
    fn load_settings(&self) -> AppSettings {
        self.store.lock().map_or_else(|_| AppSettings::default(), |s| s.load_settings())
    }

    fn save_settings(&mut self, settings: &AppSettings) -> Result<()> {
        let guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.save_settings(settings)
    }

    fn start_at_login(&self) -> bool {
        login_item::is_enabled()
    }

    fn set_start_at_login(&mut self, enabled: bool) -> Result<()> {
        login_item::set_enabled(enabled)
    }

    fn request_update_check(&self) -> Result<()> {
        writeln!(std::io::stdout(), "{CHECK_UPDATE_REQUEST}").context("failed to ask Wisp to look for updates")
    }

    fn notify_saved(&self) {
        // Nobody listens once the menu bar app has quit
        let _ = writeln!(std::io::stdout(), "{SAVED_NOTICE}");
    }

    fn config_dir(&self) -> PathBuf {
        self.store.lock().map_or_else(|_| PathBuf::new(), |s| s.config_dir())
    }
}

impl FileProfileCatalogController {
    /// Creates a profile catalog controller backed by `store`, helper `daemon`, and `client`
    pub fn new(store: Arc<Mutex<ProfileStore>>, daemon: Daemon, client: Client) -> Self {
        let (outcome_tx, outcome_rx) = mpsc::channel();
        Self {
            store,
            client,
            daemon,
            outcome_tx,
            outcome_rx,
            server_test: None,
            helper_change: None,
        }
    }
}

impl ProfileCatalogController for FileProfileCatalogController {
    fn daemon_status(&self) -> DaemonStatus {
        self.daemon.status(&self.client)
    }

    fn list_profiles(&self) -> BTreeMap<String, TunnelProfile> {
        self.store.lock().map_or_else(|_| BTreeMap::new(), |s| s.all().clone())
    }

    fn running_profiles(&self) -> BTreeSet<String> {
        self.client.list_active_sessions().into_iter().map(|s| s.profile_name).collect()
    }

    fn profile_path(&self, name: &str) -> Option<PathBuf> {
        self.store.lock().ok().and_then(|s| s.profile_path(name))
    }

    fn import_profile(&mut self, path: &Path, policy: ImportConflictPolicy) -> Result<ImportOutcome> {
        if policy == ImportConflictPolicy::Overwrite {
            let guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
            let stem = path.file_stem().and_then(|s| s.to_str()).map(|s| s.strip_suffix(".conf").unwrap_or(s)).unwrap_or("imported");
            if guard.find(stem).is_some() && self.running_profiles().contains(stem) {
                return Err(anyhow!("cannot overwrite running tunnel '{stem}'; disconnect it first"));
            }
        }
        let mut guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.import_file(path, None, policy)
    }

    fn delete_profile(&mut self, name: &str) -> Result<()> {
        if self.running_profiles().contains(name) {
            return Err(anyhow!("cannot delete running tunnel '{name}'; disconnect it first"));
        }
        let mut guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.delete_profile(name)
    }

    fn save_draft(&mut self, name: Option<&str>, draft: &ProfileDraft) -> Result<()> {
        if let Some(name) = name
            && name != draft.name.trim()
            && self.running_profiles().contains(name)
        {
            return Err(anyhow!("cannot rename running tunnel '{name}'; disconnect it first"));
        }
        let mut guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
        guard.save_profile_draft(name, draft)
    }

    fn start_connect_profile(&mut self, name: &str, draft: &ProfileDraft) -> Result<()> {
        if self.daemon.status(&self.client) != DaemonStatus::Ready {
            return Err(anyhow!("helper daemon is not installed or outdated"));
        }

        let profile = {
            let guard = self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?;
            let mut profile = guard.find(name).ok_or_else(|| anyhow!("profile not found: {name}"))?.clone();
            profile.apply_draft(draft.clone())?;
            profile
        };
        let spec = SessionSpec::try_from(&profile)?;
        let client = self.client.clone();
        let tx = self.outcome_tx.clone();
        let profile_name = name.to_owned();
        std::thread::spawn(move || {
            let outcome = match client.start_session(spec) {
                Ok(()) => TunnelActionOutcome::Connected(profile_name),
                Err(err) => TunnelActionOutcome::Failed(format!("{profile_name}: {err:#}")),
            };
            let _ = tx.send(outcome);
        });
        Ok(())
    }

    fn start_disconnect_profile(&mut self, name: &str) {
        let client = self.client.clone();
        let tx = self.outcome_tx.clone();
        let profile_name = name.to_owned();
        std::thread::spawn(move || {
            let outcome = match client.stop_session(&profile_name) {
                Ok(()) => TunnelActionOutcome::Disconnected(profile_name),
                Err(err) => TunnelActionOutcome::Failed(format!("{profile_name}: {err:#}")),
            };
            let _ = tx.send(outcome);
        });
    }

    fn poll_action_outcome(&mut self) -> Option<TunnelActionOutcome> {
        self.outcome_rx.try_recv().ok()
    }

    fn export_profile(&self, name: &str, path: &Path) -> Result<()> {
        self.store.lock().map_err(|_| anyhow!("profile store lock poisoned"))?.export_profile(name, path)
    }

    fn start_server_test(&mut self, name: Option<&str>, draft: &ProfileDraft) -> Result<()> {
        if self.daemon.status(&self.client) != DaemonStatus::Ready {
            return Err(anyhow!("helper daemon is not installed or outdated"));
        }
        // Checked as if WebSocket were on, since a server is usually tested before it is switched on
        // From the saved tunnel, as a save would, so that an emptied field falls back to the same value in both
        let saved = name.and_then(|name| self.store.lock().ok()?.find(name).map(|profile| profile.wstunnel.clone()));
        let mut config = saved.unwrap_or_default();
        config.apply_draft(ProfileDraft {
            enabled: true,
            ..draft.clone()
        })?;
        let spec = wisp_helper_ctl::WstunnelSpec::from(&config);
        let client = self.client.clone();
        let (tx, rx) = mpsc::channel();
        self.server_test = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(client.test_wstunnel(spec).map_err(|err| format!("{err:#}")));
        });
        Ok(())
    }

    fn poll_server_test(&mut self) -> Option<Result<u64, String>> {
        let result = self.server_test.as_ref()?.try_recv().ok()?;
        self.server_test = None;
        Some(result)
    }

    fn helper_version(&self) -> Option<String> {
        self.client.query_version()
    }

    fn start_helper_change(&mut self, install: bool) {
        let (daemon, client) = (self.daemon.clone(), self.client.clone());
        let (tx, rx) = mpsc::channel();
        self.helper_change = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(if install { daemon.install(&client) } else { daemon.uninstall(&client) });
        });
    }

    fn poll_helper_change(&mut self) -> Option<Result<()>> {
        let result = self.helper_change.as_ref()?.try_recv().ok()?;
        self.helper_change = None;
        Some(result)
    }

    fn log_paths(&self) -> [PathBuf; 2] {
        [self.daemon.log_path().to_path_buf(), crate::system::default_app_log_path()]
    }

    fn clear_logs(&self) -> Result<()> {
        let [core, app] = self.log_paths();
        crate::system::LogFiles::new(core, app).clear_all()
    }
}

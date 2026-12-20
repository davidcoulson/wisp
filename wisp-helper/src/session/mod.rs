mod connection;
mod state;
mod supervisor;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use wisp_helper_ctl::{SessionHandler, SessionNotice, SessionSpec, SessionStatus};

use self::state::{NoticeQueue, SessionState};
use self::supervisor::SessionSupervisor;
use crate::network::{
    HostInterfaceAddr, HostNetwork, HostNetworkWatcher, RoutePlan, TunCoordinator, default_gateway_key, list_host_ipv4_addrs,
};
use crate::power::WakeDetector;
use crate::transport::wireguard;

const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const NETWORK_SETTLE_DELAY: Duration = Duration::from_millis(300);
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(3);
const WAKE_POLL_INTERVAL: Duration = Duration::from_secs(15);
const WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(25);

struct ActiveSession {
    state: Arc<SessionState>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

/// Point-in-time snapshot of external host IPv4 addresses (excluding Wisp TUNs) and default gateway
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostNetworkSnapshot {
    addrs: Vec<HostInterfaceAddr>,
    default_gateway: Option<String>,
}

/// Manages multiple concurrent tunnel sessions keyed by profile name and implements [`SessionHandler`]
pub struct SessionManager {
    tuns: Arc<TunCoordinator>,
    notices: Arc<NoticeQueue>,
    sessions: Arc<Mutex<BTreeMap<String, ActiveSession>>>,
    network_tx: watch::Sender<HostNetwork>,
    monitor_cancel: CancellationToken,
}

impl SessionManager {
    /// Creates an idle session manager with a single shared host-network watch task
    pub fn new() -> Self {
        let tuns = Arc::new(TunCoordinator::new());
        let notices = Arc::new(NoticeQueue::new());
        let sessions = Arc::new(Mutex::new(BTreeMap::new()));
        // Capture once and share across both `network_tx` and the watcher baseline so initial reachability cannot diverge
        let initial_snapshot = HostNetworkSnapshot::capture(&tuns);
        let (network_tx, _) = watch::channel(initial_snapshot.host_network());
        let monitor_cancel = CancellationToken::new();

        if tokio::runtime::Handle::try_current().is_ok() {
            // Fall back to periodic polling in `watch_host_network` when OS notifications cannot be opened
            let watcher = match HostNetworkWatcher::open() {
                Ok(watcher) => Some(watcher),
                Err(err) => {
                    log::warn!("host network watcher unavailable, falling back to polling: {err:#}");
                    None
                }
            };
            let wake_detector = WakeDetector::new(WAKE_POLL_INTERVAL, WAKE_JUMP_THRESHOLD);
            tokio::spawn(watch_host_network(
                watcher,
                wake_detector,
                initial_snapshot,
                Arc::clone(&tuns),
                Arc::clone(&sessions),
                Arc::clone(&notices),
                network_tx.clone(),
                monitor_cancel.clone(),
            ));
        }

        Self {
            tuns,
            notices,
            sessions,
            network_tx,
            monitor_cancel,
        }
    }
}

impl SessionHandler for SessionManager {
    async fn start(&self, spec: SessionSpec) -> Result<()> {
        spec.validate()?;

        let profile_name = spec.wireguard.profile_name.clone();
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, session| session.is_active());

        for (existing_name, session) in guard.iter() {
            if existing_name == &profile_name {
                continue;
            }
            if let Some((ex_cidr, inc_cidr)) = RoutePlan::find_allowed_ips_overlap(session.allowed_ips(), &spec.wireguard.allowed_ips) {
                return Err(anyhow!("route conflict with active tunnel '{existing_name}': {inc_cidr} overlaps {ex_cidr}"));
            }
        }

        if let Some(prev) = guard.remove(&profile_name) {
            prev.stop().await;
        }

        let host_addrs = list_external_host_addrs(&self.tuns)?;
        RoutePlan::check_allowed_ips_against_addrs(&spec.wireguard.allowed_ips, &host_addrs)?;

        let started = ActiveSession::start(spec, Arc::clone(&self.notices), Arc::clone(&self.tuns), self.network_tx.subscribe())?;
        guard.insert(profile_name, started);
        Ok(())
    }

    async fn stop(&self, profile_name: &str) {
        let removed = self.sessions.lock().await.remove(profile_name);
        if let Some(session) = removed {
            session.stop().await;
        }
    }

    async fn stop_all(&self) {
        let drained: Vec<ActiveSession> = {
            let mut guard = self.sessions.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        for session in drained {
            session.stop().await;
        }
    }

    async fn active_sessions(&self) -> Vec<SessionStatus> {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, session| session.is_active());
        guard.values().map(ActiveSession::status).collect()
    }

    async fn drain_notices(&self) -> Vec<SessionNotice> {
        let drained = self.notices.drain();
        if !drained.is_empty() {
            log::debug!("drained {} pending session notices", drained.len());
        }
        drained
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        self.monitor_cancel.cancel();
    }
}

impl ActiveSession {
    fn start(spec: SessionSpec, notices: Arc<NoticeQueue>, tuns: Arc<TunCoordinator>, network_rx: watch::Receiver<HostNetwork>) -> Result<Self> {
        let wg_metrics = Arc::new(wireguard::Metrics::new());
        let state = Arc::new(SessionState::new(spec, wg_metrics)?);
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        let supervisor = SessionSupervisor::new(Arc::clone(&state), notices, tuns, network_rx, cancel.clone());
        tracker.spawn(supervisor.run());

        Ok(Self { state, cancel, tracker })
    }

    async fn stop(self) {
        self.cancel.cancel();
        self.tracker.close();

        if tokio::time::timeout(STOP_TIMEOUT, self.tracker.wait()).await.is_err() {
            log::warn!("session graceful stop timed out after 5s");
        } else {
            log::info!("active tunnel session stopped cleanly");
        }
        self.state.mark_stopped();
    }

    fn cancel_on_conflict(&self, notices: &NoticeQueue, reason: String) {
        if let Some(notice) = self.state.mark_conflict(reason) {
            notices.push(notice);
        }
        self.cancel.cancel();
    }

    fn allowed_ips(&self) -> &[String] {
        self.state.allowed_ips()
    }

    fn status(&self) -> SessionStatus {
        self.state.status()
    }

    fn is_active(&self) -> bool {
        !self.cancel.is_cancelled() && self.state.is_active()
    }
}

impl HostNetworkSnapshot {
    /// Captures external host IPv4 addresses (excluding active Wisp TUNs) and the current default gateway
    fn capture(tuns: &TunCoordinator) -> Self {
        let addrs = list_external_host_addrs(tuns).unwrap_or_default();
        let default_gateway = default_gateway_key();
        Self { addrs, default_gateway }
    }

    fn addrs(&self) -> &[HostInterfaceAddr] {
        &self.addrs
    }

    fn host_network(&self) -> HostNetwork {
        HostNetwork::from_gateway(self.default_gateway.is_some())
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::too_many_arguments)]
async fn watch_host_network(
    mut watcher: Option<HostNetworkWatcher>,
    mut wake_detector: WakeDetector,
    mut last_snapshot: HostNetworkSnapshot,
    tuns: Arc<TunCoordinator>,
    sessions: Arc<Mutex<BTreeMap<String, ActiveSession>>>,
    notices: Arc<NoticeQueue>,
    network_tx: watch::Sender<HostNetwork>,
    cancel: CancellationToken,
) {
    loop {
        let woke_from_sleep = tokio::select! {
            _ = cancel.cancelled() => return,
            _ = wait_network_signal(&mut watcher) => {
                // Check wall-clock jump immediately when an OS event arrives first on wake so we force refresh and avoid a duplicate wake tick
                if let Some(elapsed) = wake_detector.check_now() {
                    log::info!("system wake detected during network check after {}s", elapsed.as_secs());
                    true
                } else {
                    false
                }
            }
            elapsed = wake_detector.wait_wake() => {
                log::info!("system wake detected after {}s, refreshing host network", elapsed.as_secs());
                tokio::time::sleep(NETWORK_SETTLE_DELAY).await;
                true
            }
        };

        let current = HostNetworkSnapshot::capture(&tuns);
        // System wake forces reconnect even when local IP and gateway appear unchanged because NAT mappings and TCP sockets may be stale
        if !woke_from_sleep && current == last_snapshot {
            continue;
        }

        last_snapshot = current;
        apply_network_snapshot(&last_snapshot, &sessions, &notices, &network_tx).await;
    }
}

async fn wait_network_signal(watcher: &mut Option<HostNetworkWatcher>) {
    // Poll on a fixed interval when kernel notifications are unavailable so offline sessions recover once a gateway appears
    let Some(watcher) = watcher.as_mut() else {
        tokio::time::sleep(FALLBACK_POLL_INTERVAL).await;
        return;
    };

    watcher.wait_change().await;

    // Drain bursty OS link/address/route events over the settle window so snapshots see the converged network state
    let settle = tokio::time::sleep(NETWORK_SETTLE_DELAY);
    tokio::pin!(settle);
    loop {
        tokio::select! {
            _ = watcher.wait_change() => {}
            _ = &mut settle => return,
        }
    }
}

async fn apply_network_snapshot(
    snapshot: &HostNetworkSnapshot,
    sessions: &Mutex<BTreeMap<String, ActiveSession>>,
    notices: &NoticeQueue,
    network_tx: &watch::Sender<HostNetwork>,
) {
    let next_network = snapshot.host_network();
    let mut conflicted = Vec::new();
    {
        let mut guard = sessions.lock().await;
        guard.retain(|_, session| session.is_active());
        let names: Vec<String> = guard.keys().cloned().collect();
        for name in names {
            let Some(session) = guard.get(&name) else {
                continue;
            };
            match RoutePlan::check_allowed_ips_against_addrs(session.allowed_ips(), snapshot.addrs()) {
                Ok(()) => {
                    log::info!("host network changed, notifying session '{name}' to reconnect, network={next_network:?}");
                }
                Err(err) => {
                    let reason = format!("{err:#}");
                    log::warn!("host network changed into tunnel subnet, auto-stopping '{name}': {reason}");
                    if let Some(removed) = guard.remove(&name) {
                        removed.cancel_on_conflict(notices, reason);
                        conflicted.push(removed);
                    }
                }
            }
        }
    }

    let _ = network_tx.send(next_network);

    for session in conflicted {
        session.stop().await;
    }
}

/// Lists local non-loopback IPv4 interface addresses excluding active TUN interfaces owned by `tuns`
fn list_external_host_addrs(tuns: &TunCoordinator) -> Result<Vec<HostInterfaceAddr>> {
    // Sample active TUN indices before and after the OS query to close creation/teardown race windows
    let before = tuns.active_indices();
    let mut addrs = list_host_ipv4_addrs()?;
    let after = tuns.active_indices();
    addrs.retain(|addr| !before.contains(&addr.index()) && !after.contains(&addr.index()));
    Ok(addrs)
}

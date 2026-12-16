use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::lookup_host;
use tokio::sync::{Mutex, Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use url::Url;
use wisp_helper_ctl::{SessionHandler, SessionNotice, SessionSpec, SessionStatus};

use crate::state::SessionState;
use crate::transport::{wireguard, wstunnel};

const MAX_PENDING_NOTICES: usize = 64;
const NETWORK_DEBOUNCE: Duration = Duration::from_millis(300);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_BACKOFF_SECS: [u64; 4] = [1, 2, 4, 15];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostNetwork {
    Offline,
    Online,
}

enum ConnectionStopReason {
    Cancelled,
    NetworkChanged,
    HandshakeExpired,
    WstunnelStopped(Result<()>),
    Failed(anyhow::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkSnapshot {
    addrs: Vec<wireguard::HostInterfaceAddr>,
    default_gateway: Option<String>,
}

struct RoutingTarget {
    wg_endpoint: SocketAddr,
    local_ws_port: Option<u16>,
    outer_server_ip: Option<IpAddr>,
}

struct NoticeQueue {
    pending: std::sync::Mutex<Vec<SessionNotice>>,
}

struct Connection {
    tuns: Arc<wireguard::TunCoordinator>,
    state: Arc<SessionState>,
    target: RoutingTarget,
    notices: Arc<NoticeQueue>,

    session_cancel: CancellationToken,
}

struct ActiveSession {
    state: Arc<SessionState>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

struct SessionSupervisor {
    tuns: Arc<wireguard::TunCoordinator>,
    state: Arc<SessionState>,
    cancel: CancellationToken,
    notices: Arc<NoticeQueue>,
    network_rx: watch::Receiver<HostNetwork>,

    retry_index: usize,
}

/// Manages multiple concurrent tunnel sessions keyed by profile name and implements [`SessionHandler`]
pub struct SessionManager {
    tuns: Arc<wireguard::TunCoordinator>,
    notices: Arc<NoticeQueue>,
    sessions: Arc<Mutex<BTreeMap<String, ActiveSession>>>,
    network_tx: watch::Sender<HostNetwork>,
    monitor_cancel: CancellationToken,
}

impl SessionManager {
    /// Creates an idle session manager with a single shared host-network watcher task
    pub fn new() -> Self {
        let tuns = Arc::new(wireguard::TunCoordinator::new());
        let notices = Arc::new(NoticeQueue::new());
        let sessions = Arc::new(Mutex::new(BTreeMap::new()));
        let (network_tx, _) = watch::channel(HostNetwork::detect());
        let monitor_cancel = CancellationToken::new();

        if tokio::runtime::Handle::try_current().is_ok() {
            let watched_tuns = Arc::clone(&tuns);
            let watched_notices = Arc::clone(&notices);
            let watched_sessions = Arc::clone(&sessions);
            let watched_network = network_tx.clone();
            let cancel = monitor_cancel.clone();
            tokio::spawn(async move {
                run_network_watcher(watched_sessions, watched_tuns, watched_notices, watched_network, cancel).await;
            });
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
            if let Some((ex_cidr, inc_cidr)) = wireguard::RoutePlan::find_allowed_ips_overlap(session.allowed_ips(), &spec.wireguard.allowed_ips) {
                return Err(anyhow!("route conflict with active tunnel '{existing_name}': {inc_cidr} overlaps {ex_cidr}"));
            }
        }

        if let Some(prev) = guard.remove(&profile_name) {
            prev.stop().await;
        }

        let host_addrs = list_external_host_addrs(&self.tuns)?;
        wireguard::RoutePlan::check_allowed_ips_against_addrs(&spec.wireguard.allowed_ips, &host_addrs)?;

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

impl SessionSupervisor {
    fn new(
        state: Arc<SessionState>,
        notices: Arc<NoticeQueue>,
        tuns: Arc<wireguard::TunCoordinator>,
        network_rx: watch::Receiver<HostNetwork>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            tuns,
            state,
            cancel,
            notices,
            network_rx,
            retry_index: 0,
        }
    }

    async fn run(mut self) {
        loop {
            if self.cancel.is_cancelled() {
                break;
            }

            if *self.network_rx.borrow_and_update() == HostNetwork::Offline {
                if !self.wait_for_online().await {
                    break;
                }
                self.retry_index = 0;
            }

            let target = match resolve_routing_target(self.state.spec()).await {
                Ok(target) => target,
                Err(err) => {
                    let reason = format!("{err:#}");
                    log::warn!("failed to resolve routing target for '{}', retrying: {reason}", self.state.profile_name());
                    self.notices.push_opt(self.state.mark_reconnecting(reason));
                    let backoff = self.next_backoff();
                    if !self.wait_backoff_or_network(backoff).await {
                        break;
                    }
                    continue;
                }
            };

            let conn = Connection {
                target,
                tuns: Arc::clone(&self.tuns),
                state: Arc::clone(&self.state),
                notices: Arc::clone(&self.notices),
                session_cancel: self.cancel.clone(),
            };
            let stop_reason = conn.start(&mut self.network_rx).await;

            if self.state.is_connected() {
                self.retry_index = 0;
            }

            match stop_reason {
                ConnectionStopReason::Cancelled => break,
                ConnectionStopReason::NetworkChanged => {
                    self.retry_index = 0;
                    self.notices.push_opt(self.state.mark_reconnecting("host network changed"));
                }
                ConnectionStopReason::HandshakeExpired => {
                    log::warn!("wireguard handshake expired for '{}', reconnecting", self.state.profile_name());
                    self.notices.push_opt(self.state.mark_reconnecting("WireGuard handshake expired"));
                    let backoff = self.next_backoff();
                    if !self.wait_backoff_or_network(backoff).await {
                        break;
                    }
                }
                ConnectionStopReason::WstunnelStopped(res) => {
                    let reason = match res {
                        Ok(()) => String::from("wstunnel client exited unexpectedly"),
                        Err(err) => format!("{err:#}"),
                    };
                    log::warn!("wstunnel connection ended for '{}', reconnecting: {reason}", self.state.profile_name());
                    self.notices.push_opt(self.state.mark_reconnecting(reason));
                    let backoff = self.next_backoff();
                    if !self.wait_backoff_or_network(backoff).await {
                        break;
                    }
                }
                ConnectionStopReason::Failed(err) => {
                    self.fail_session(format!("{err:#}"));
                    break;
                }
            }
        }

        self.state.mark_stopped();
    }

    fn fail_session(&self, reason: String) {
        log::error!("wireguard engine fatal exit for '{}': {reason}", self.state.profile_name());
        self.notices.push_opt(self.state.mark_failed(reason));
        self.cancel.cancel();
    }

    fn next_backoff(&mut self) -> Duration {
        let idx = self.retry_index.min(RETRY_BACKOFF_SECS.len() - 1);
        self.retry_index = self.retry_index.saturating_add(1);
        Duration::from_secs(RETRY_BACKOFF_SECS[idx])
    }

    async fn wait_for_online(&mut self) -> bool {
        tokio::select! {
            _ = self.cancel.cancelled() => false,
            res = self.network_rx.wait_for(|net| *net == HostNetwork::Online) => res.is_ok(),
        }
    }

    async fn wait_backoff_or_network(&mut self, backoff: Duration) -> bool {
        tokio::select! {
            _ = self.cancel.cancelled() => false,
            _ = tokio::time::sleep(backoff) => true,
            res = self.network_rx.changed() => {
                if res.is_err() {
                    return false;
                }
                let _ = *self.network_rx.borrow_and_update();
                self.retry_index = 0;
                true
            }
        }
    }
}

impl ActiveSession {
    fn start(spec: SessionSpec, notices: Arc<NoticeQueue>, tuns: Arc<wireguard::TunCoordinator>, network_rx: watch::Receiver<HostNetwork>) -> Result<Self> {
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

    fn begin_conflict_stop(&self, notices: &NoticeQueue, reason: String) {
        notices.push_opt(self.state.mark_conflict(reason));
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

impl Connection {
    async fn start(self, network_rx: &mut watch::Receiver<HostNetwork>) -> ConnectionStopReason {
        let tun_cfg = match wireguard::TunConfig::try_from(&self.state.spec().wireguard) {
            Ok(cfg) => cfg,
            Err(err) => return ConnectionStopReason::Failed(err),
        };

        let tun = match self.tuns.open(&tun_cfg, None) {
            Ok(tun) => tun,
            Err(err) => return ConnectionStopReason::Failed(err),
        };

        let conn_cancel = self.session_cancel.child_token();
        let tracker = TaskTracker::new();
        let handshake_notify = Arc::new(Notify::new());
        let mut ws_exit_rx = self.spawn_wstunnel(&tracker, conn_cancel.clone());
        let mut wg_exit_rx = self.spawn_wireguard(&tracker, tun, Arc::clone(&handshake_notify), conn_cancel.clone());
        let mut handshake_completed = false;

        let stop_reason = loop {
            tokio::select! {
                _ = self.session_cancel.cancelled() => break ConnectionStopReason::Cancelled,
                res = network_rx.changed() => {
                    if res.is_err() {
                        break ConnectionStopReason::Cancelled;
                    }
                    let _ = *network_rx.borrow_and_update();
                    break ConnectionStopReason::NetworkChanged;
                }
                _ = handshake_notify.notified(), if !handshake_completed => {
                    handshake_completed = true;
                    self.notices.push_opt(self.state.mark_connected());
                }
                ws_res = wait_oneshot(&mut ws_exit_rx) => {
                    let res = ws_res.unwrap_or_else(|_| Err(anyhow!("wstunnel task aborted unexpectedly")));
                    break ConnectionStopReason::WstunnelStopped(res);
                }
                wg_res = &mut wg_exit_rx => {
                    break match wg_res {
                        Ok(Ok(wireguard::EngineExit::Cancelled)) => ConnectionStopReason::Cancelled,
                        Ok(Ok(wireguard::EngineExit::Expired)) => ConnectionStopReason::HandshakeExpired,
                        Ok(Err(err)) => ConnectionStopReason::Failed(err),
                        Err(_) => ConnectionStopReason::Failed(anyhow!("wireguard task aborted unexpectedly")),
                    };
                }
            }
        };

        Self::stop_tasks(&conn_cancel, &tracker).await;
        if self.session_cancel.is_cancelled() {
            return ConnectionStopReason::Cancelled;
        }

        stop_reason
    }

    fn spawn_wstunnel(&self, tracker: &TaskTracker, cancel: CancellationToken) -> Option<oneshot::Receiver<Result<()>>> {
        let (Some(ws), Some(port)) = (self.state.spec().wstunnel.clone(), self.target.local_ws_port) else {
            log::info!("wstunnel disabled, running in direct wireguard UDP mode");
            return None;
        };

        let (tx, rx) = oneshot::channel();
        let ws_client = wstunnel::Client::new(ws, port);
        tracker.spawn(async move {
            let res = ws_client.run(cancel).await;
            let _ = tx.send(res);
        });
        Some(rx)
    }

    fn spawn_wireguard(
        &self,
        tracker: &TaskTracker,
        tun: wireguard::TunDevice,
        handshake_notify: Arc<Notify>,
        cancel: CancellationToken,
    ) -> oneshot::Receiver<Result<wireguard::EngineExit>> {
        let (tx, rx) = oneshot::channel();
        let wg_engine = wireguard::Engine::new(
            tun,
            self.state.spec().wireguard.clone(),
            self.target.wg_endpoint,
            self.target.outer_server_ip,
            Arc::clone(self.state.metrics()),
            handshake_notify,
        );
        tracker.spawn(async move {
            let res = wg_engine.run(cancel).await;
            let _ = tx.send(res);
        });
        rx
    }

    async fn stop_tasks(cancel: &CancellationToken, tracker: &TaskTracker) {
        cancel.cancel();
        tracker.close();
        if tokio::time::timeout(STOP_TIMEOUT, tracker.wait()).await.is_err() {
            log::warn!("transport connection stop timed out after 5s");
        }
    }
}

impl NoticeQueue {
    fn new() -> Self {
        Self {
            pending: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn push_opt(&self, notice: Option<SessionNotice>) {
        let Some(notice) = notice else {
            return;
        };
        log::info!("queued session notice, profile={}, kind={:?}, reason={}", notice.profile_name, notice.kind, notice.reason);

        let Ok(mut queue) = self.pending.lock() else {
            return;
        };
        if queue.len() >= MAX_PENDING_NOTICES {
            queue.remove(0);
        }
        queue.push(notice);
    }

    fn drain(&self) -> Vec<SessionNotice> {
        self.pending.lock().map_or_else(|_| Vec::new(), |mut queue| std::mem::take(&mut *queue))
    }
}

impl HostNetwork {
    fn detect() -> Self {
        Self::from_gateway(wireguard::RoutePlan::default_gateway_key().is_some())
    }

    fn from_gateway(has_gateway: bool) -> Self {
        if has_gateway { Self::Online } else { Self::Offline }
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for NoticeQueue {
    fn default() -> Self {
        Self::new()
    }
}

async fn run_network_watcher(
    sessions: Arc<Mutex<BTreeMap<String, ActiveSession>>>,
    tuns: Arc<wireguard::TunCoordinator>,
    notices: Arc<NoticeQueue>,
    network_tx: watch::Sender<HostNetwork>,
    cancel: CancellationToken,
) {
    let watcher = match wireguard::HostAddrWatcher::open() {
        Ok(watcher) => watcher,
        Err(err) => {
            log::warn!("host address watcher unavailable, continuing without network monitoring: {err:#}");
            return;
        }
    };

    let mut last = capture_network_snapshot(&tuns);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            res = watcher.wait_change() => {
                if let Err(err) = res {
                    log::warn!("host address watcher failed, stopping network monitoring: {err:#}");
                    return;
                }
            }
        }

        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(NETWORK_DEBOUNCE) => {}
        }

        let current = capture_network_snapshot(&tuns);
        if current == last {
            continue;
        }
        last = current;

        let next_network = HostNetwork::from_gateway(last.default_gateway.is_some());
        let mut conflicted = Vec::new();
        {
            let mut guard = sessions.lock().await;
            guard.retain(|_, session| session.is_active());
            let names: Vec<String> = guard.keys().cloned().collect();
            for name in names {
                let Some(session) = guard.get(&name) else {
                    continue;
                };
                match wireguard::RoutePlan::check_allowed_ips_against_addrs(session.allowed_ips(), &last.addrs) {
                    Ok(()) => {
                        log::info!("host network changed, notifying session '{name}' to reconnect, network={next_network:?}");
                    }
                    Err(err) => {
                        let reason = format!("{err:#}");
                        log::warn!("host network changed into tunnel subnet, auto-stopping '{name}': {reason}");
                        if let Some(removed) = guard.remove(&name) {
                            removed.begin_conflict_stop(&notices, reason);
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
}

fn list_external_host_addrs(tuns: &wireguard::TunCoordinator) -> Result<Vec<wireguard::HostInterfaceAddr>> {
    let before = tuns.tunnels();
    let mut addrs = wireguard::RoutePlan::list_host_ipv4_addrs()?;
    let after = tuns.tunnels();
    addrs.retain(|addr| !before.contains_key(&addr.index()) && !after.contains_key(&addr.index()));
    Ok(addrs)
}

fn capture_network_snapshot(tuns: &wireguard::TunCoordinator) -> NetworkSnapshot {
    let addrs = list_external_host_addrs(tuns).unwrap_or_default();
    let default_gateway = wireguard::RoutePlan::default_gateway_key();
    NetworkSnapshot { addrs, default_gateway }
}

async fn resolve_routing_target(spec: &SessionSpec) -> Result<RoutingTarget> {
    if let Some(ws) = &spec.wstunnel {
        let local_port = allocate_ephemeral_udp_port()?;
        let url = Url::parse(ws.server_url.trim()).context("failed to parse wstunnel server_url")?;
        let host = url.host_str().ok_or_else(|| anyhow!("wstunnel server_url missing host"))?;
        let port = url.port_or_known_default().unwrap_or(443);
        let outer_server_ip = resolve_host_ip(host, port).await?;
        let wg_endpoint = SocketAddr::from(([127, 0, 0, 1], local_port));

        return Ok(RoutingTarget {
            wg_endpoint,
            local_ws_port: Some(local_port),
            outer_server_ip: Some(outer_server_ip),
        });
    }

    let raw_ep =
        spec.wireguard.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
    let wg_endpoint = lookup_host(raw_ep)
        .await
        .with_context(|| format!("failed to resolve wireguard endpoint: {raw_ep}"))?
        .find(|a| a.is_ipv4())
        .or_else(|| raw_ep.to_socket_addrs().ok().and_then(|mut it| it.next()))
        .ok_or_else(|| anyhow!("no resolvable IP address for wireguard endpoint: {raw_ep}"))?;

    Ok(RoutingTarget {
        wg_endpoint,
        local_ws_port: None,
        outer_server_ip: Some(wg_endpoint.ip()),
    })
}

fn allocate_ephemeral_udp_port() -> Result<u16> {
    let sock = UdpSocket::bind("127.0.0.1:0").context("failed to bind 127.0.0.1:0 for ephemeral UDP port")?;
    let port = sock.local_addr().context("failed to read local UDP addr")?.port();
    Ok(port)
}

async fn resolve_host_ip(host: &str, port: u16) -> Result<IpAddr> {
    resolve_host_ip_with(host, port, |lookup_name, lookup_port| async move {
        let addrs: Vec<SocketAddr> = lookup_host((lookup_name, lookup_port)).await?.collect();
        Ok(addrs)
    })
    .await
}

async fn resolve_host_ip_with<F, Fut>(host: &str, port: u16, lookup: F) -> Result<IpAddr>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    let unbracketed = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(ip);
    }

    let addrs = lookup(unbracketed.to_owned(), port)
        .await
        .with_context(|| format!("failed to resolve wstunnel host: {host}"))?;

    addrs
        .iter()
        .find(|addr| addr.is_ipv4())
        .or_else(|| addrs.first())
        .map(|addr| addr.ip())
        .ok_or_else(|| anyhow!("no resolvable IP address for wstunnel host: {host}"))
}

async fn wait_oneshot<T>(rx: &mut Option<oneshot::Receiver<T>>) -> std::result::Result<T, oneshot::error::RecvError> {
    match rx {
        Some(receiver) => receiver.await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use wisp_helper_ctl::{SessionNoticeKind, WireGuardSpec, WstunnelSpec};

    use super::*;

    fn test_wstunnel_spec(server_url: &str, allowed_ips: &[&str]) -> SessionSpec {
        SessionSpec {
            wireguard: WireGuardSpec {
                profile_name: String::from("home"),
                private_key: String::new(),
                preshared_key: None,
                peer_public_key: String::new(),
                endpoint: None,
                mtu: 1420,
                address: String::from("10.0.0.2"),
                netmask: String::from("255.255.255.0"),
                dns: Vec::new(),
                allowed_ips: allowed_ips.iter().map(|s| String::from(*s)).collect(),
                persistent_keepalive: None,
            },
            wstunnel: Some(WstunnelSpec {
                server_url: String::from(server_url),
                path_prefix: String::from("ws"),
                remote_wg_addr: String::from("127.0.0.1:51820"),
                ping_frequency_sec: 30,
                tls_verify_certificate: true,
            }),
        }
    }

    #[test]
    fn test_notice_queue_drops_oldest_when_full() {
        let queue = NoticeQueue::new();

        for idx in 0..(MAX_PENDING_NOTICES + 5) {
            queue.push_opt(Some(SessionNotice {
                kind: SessionNoticeKind::SessionFailed,
                reason: format!("err-{idx}"),
                profile_name: String::from("home"),
            }));
        }

        let drained = queue.drain();
        assert_eq!(drained.len(), MAX_PENDING_NOTICES);
        assert_eq!(drained.first().unwrap().reason, "err-5");
        assert_eq!(drained.last().unwrap().reason, format!("err-{}", MAX_PENDING_NOTICES + 4));
        assert!(queue.drain().is_empty());
    }

    #[tokio::test]
    async fn test_resolve_host_ip_prefers_ipv4_and_propagates_lookup_errors() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

        // IP literals bypass DNS lookup completely
        let parsed_v4 = resolve_host_ip_with("203.0.113.10", 443, |_, _| async { panic!("unexpected lookup") }).await.unwrap();
        assert_eq!(parsed_v4, v4);
        let parsed_v6 = resolve_host_ip_with("[2001:db8::1]", 443, |_, _| async { panic!("unexpected lookup") }).await.unwrap();
        assert_eq!(parsed_v6, v6);

        // DNS failure must return Err instead of swallowing it into None
        let failed = resolve_host_ip_with("vpn.example.com", 443, |_, _| async {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "dns unavailable"))
        })
        .await;
        assert!(failed.is_err());

        // Empty lookup result must return Err
        let empty = resolve_host_ip_with("vpn.example.com", 443, |_, _| async { Ok(Vec::new()) }).await;
        assert!(empty.is_err());

        // Prefers IPv4 when both IPv6 and IPv4 records are returned
        let dual = resolve_host_ip_with("vpn.example.com", 443, move |_, _| async move {
            Ok(vec![SocketAddr::new(v6, 443), SocketAddr::new(v4, 443)])
        })
        .await
        .unwrap();
        assert_eq!(dual, v4);

        // Falls back to IPv6 when only AAAA records exist
        let v6_only = resolve_host_ip_with("vpn.example.com", 443, move |_, _| async move { Ok(vec![SocketAddr::new(v6, 443)]) })
            .await
            .unwrap();
        assert_eq!(v6_only, v6);
    }

    #[tokio::test]
    async fn test_resolve_routing_target_wstunnel_handles_ip_literals_and_invalid_url() {
        let invalid = test_wstunnel_spec("not-a-valid-url", &["0.0.0.0/0"]);
        assert!(resolve_routing_target(&invalid).await.is_err());

        let ipv4_spec = test_wstunnel_spec("wss://203.0.113.10:443", &["0.0.0.0/0"]);
        let ipv4_target = resolve_routing_target(&ipv4_spec).await.unwrap();
        assert_eq!(ipv4_target.outer_server_ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))));
        assert!(ipv4_target.local_ws_port.is_some());

        let ipv6_spec = test_wstunnel_spec("wss://[2001:db8::1]:443", &["0.0.0.0/0"]);
        let ipv6_target = resolve_routing_target(&ipv6_spec).await.unwrap();
        assert_eq!(ipv6_target.outer_server_ip, Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))));
    }

    #[tokio::test]
    async fn test_connection_start_returns_failed_on_invalid_tun_config() {
        let mut spec = test_wstunnel_spec("wss://203.0.113.10:443", &["0.0.0.0/0"]);
        spec.wireguard.address = String::from("not-an-ip");

        let (_tx, mut network_rx) = watch::channel(HostNetwork::Online);
        let state = Arc::new(SessionState::new(spec, Arc::new(wireguard::Metrics::new())).unwrap());
        let target = RoutingTarget {
            wg_endpoint: SocketAddr::from(([127, 0, 0, 1], 51820)),
            local_ws_port: Some(51820),
            outer_server_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        };
        let conn = Connection {
            state,
            target,
            tuns: Arc::new(wireguard::TunCoordinator::new()),
            notices: Arc::new(NoticeQueue::new()),
            session_cancel: CancellationToken::new(),
        };

        let stop_reason = conn.start(&mut network_rx).await;
        assert!(matches!(stop_reason, ConnectionStopReason::Failed(_)));
    }
}

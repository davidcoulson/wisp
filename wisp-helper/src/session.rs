use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::lookup_host;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use url::Url;
use wisp_helper_ctl::{ComponentStatus, InternalHost, SessionHandler, SessionNotice, SessionSpec, SessionStatus, TunnelComponent, WireGuardSpec, WstunnelSpec};

use crate::internal_network;
use crate::state::{PathMeta, StateStore};
use crate::transport::{wireguard, wstunnel};

/// One way to reach the WireGuard server
struct RoutingTarget {
    wg_endpoint: SocketAddr,
    outer_server_ip: IpAddr,
    meta: PathMeta,
}

struct ActiveSession {
    cancel: CancellationToken,
    tracker: TaskTracker,
    state: Arc<StateStore>,
    allowed_ips: Vec<String>,
}

impl ActiveSession {
    async fn start(spec: SessionSpec, notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>) -> Result<Self> {
        spec.validate()?;
        // Before any lookup or connection, since nothing may be opened from inside
        anyhow::ensure!(!internal_network::detect(&spec.internal_hosts).await, "this is the internal network, no tunnel needed");
        wireguard::RoutePlan::check_allowed_ips_against_host(&spec.wireguard.allowed_ips)?;

        let allowed_ips = spec.wireguard.allowed_ips.clone();
        let targets = Self::resolve_routing_targets(&spec).await?;
        let wg_metrics = Arc::new(wireguard::Metrics::new());
        let state = Arc::new(StateStore::new(wg_metrics.clone()));
        state.init_meta(&spec.wireguard.profile_name, &spec.wireguard.address, targets.iter().map(|target| target.meta.clone()).collect());

        let profile_name = spec.wireguard.profile_name.clone();
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        Self::spawn_wstunnel_task(&tracker, spec.wstunnel, &targets, profile_name.clone(), state.clone(), notices.clone(), cancel.clone());
        let wg_engine = wireguard::Engine::new(
            spec.wireguard,
            targets.iter().map(|target| target.wg_endpoint).collect(),
            targets.iter().map(|target| target.outer_server_ip).collect(),
            spec.internal_hosts,
            wg_metrics,
        );
        Self::spawn_wireguard_task(&tracker, wg_engine, profile_name, state.clone(), notices, cancel.clone());

        Ok(Self {
            cancel,
            tracker,
            state,
            allowed_ips,
        })
    }

    async fn stop(self) {
        self.cancel.cancel();
        self.tracker.close();

        if tokio::time::timeout(Duration::from_secs(5), self.tracker.wait()).await.is_err() {
            log::warn!("session graceful stop timed out after 5s");
        } else {
            log::info!("active tunnel session stopped cleanly");
        }
    }

    fn status(&self) -> SessionStatus {
        self.state.status()
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Resolves the ways to the server in order of preference
    async fn resolve_routing_targets(spec: &SessionSpec) -> Result<Vec<RoutingTarget>> {
        let Some(ws) = &spec.wstunnel else {
            return Ok(vec![Self::resolve_direct_target(&spec.wireguard).await?]);
        };
        let mut targets = Vec::new();
        if ws.direct_first {
            match Self::resolve_direct_target(&spec.wireguard).await {
                Ok(target) => targets.push(target),
                Err(err) => log::warn!("direct endpoint unavailable, using the websocket tunnel only: {err:#}"),
            }
        }
        targets.push(Self::resolve_wstunnel_target(ws).await?);
        Ok(targets)
    }

    async fn resolve_wstunnel_target(ws: &WstunnelSpec) -> Result<RoutingTarget> {
        let local_port = Self::allocate_ephemeral_udp_port()?;
        let url = Url::parse(ws.server_url.trim()).context("failed to parse wstunnel server_url")?;
        let host = url.host_str().ok_or_else(|| anyhow!("wstunnel server_url missing host"))?;
        let port = url.port_or_known_default().unwrap_or(443);

        Ok(RoutingTarget {
            wg_endpoint: SocketAddr::from(([127, 0, 0, 1], local_port)),
            outer_server_ip: Self::resolve_server_ip(host, port).await?,
            meta: PathMeta {
                wstunnel: true,
                endpoint_display: format!("WS ({host}:{port})"),
            },
        })
    }

    async fn resolve_direct_target(wireguard: &WireGuardSpec) -> Result<RoutingTarget> {
        let raw_ep =
            wireguard.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
        let wg_endpoint = lookup_host(raw_ep)
            .await
            .with_context(|| format!("failed to resolve wireguard endpoint: {raw_ep}"))?
            .find(|a| a.is_ipv4())
            .or_else(|| raw_ep.to_socket_addrs().ok().and_then(|mut it| it.next()))
            .ok_or_else(|| anyhow!("no resolvable IP address for wireguard endpoint: {raw_ep}"))?;

        Ok(RoutingTarget {
            wg_endpoint,
            outer_server_ip: wg_endpoint.ip(),
            meta: PathMeta {
                wstunnel: false,
                endpoint_display: format!("UDP ({raw_ep})"),
            },
        })
    }

    fn spawn_wstunnel_task(
        tracker: &TaskTracker,
        ws_spec: Option<WstunnelSpec>,
        targets: &[RoutingTarget],
        profile_name: String,
        state: Arc<StateStore>,
        notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>,
        cancel: CancellationToken,
    ) {
        let (Some(ws), Some(target)) = (ws_spec, targets.iter().find(|target| target.meta.wstunnel)) else {
            state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Disabled);
            log::info!("wstunnel disabled, running in direct wireguard UDP mode");
            return;
        };

        let ws_client = wstunnel::Client::new(ws, target.wg_endpoint.port(), Some(target.outer_server_ip));
        tracker.spawn(async move {
            state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Starting);
            state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Running);
            let (connect_error, mut failure) = tokio::sync::watch::channel(None::<String>);
            let run = ws_client.run(cancel.clone(), connect_error);
            tokio::pin!(run);
            // A refused connection is tried again, so it only changes the status
            let watch = async {
                while failure.changed().await.is_ok() {
                    let status = failure.borrow_and_update().clone().map_or(ComponentStatus::Running, ComponentStatus::Failed);
                    state.set_status(TunnelComponent::Wstunnel, status);
                }
            };
            let result = tokio::select! {
                result = &mut run => result,
                () = watch => run.await,
            };
            match result {
                Ok(()) => state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Stopped),
                Err(e) => {
                    log::error!("wstunnel client fatal exit: {e:#}");
                    state.set_status(TunnelComponent::Wstunnel, ComponentStatus::Failed(format!("{e:#}")));
                    push_notice(&notices, profile_name, format!("{e:#}"));
                    cancel.cancel();
                }
            }
        });
    }

    fn spawn_wireguard_task(
        tracker: &TaskTracker,
        wg_engine: wireguard::Engine,
        profile_name: String,
        state: Arc<StateStore>,
        notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>,
        cancel: CancellationToken,
    ) {
        tracker.spawn(async move {
            state.set_status(TunnelComponent::WireGuard, ComponentStatus::Starting);
            state.set_status(TunnelComponent::WireGuard, ComponentStatus::Running);
            match wg_engine.run(cancel.clone()).await {
                Ok(wireguard::EngineExit::Cancelled) => state.set_status(TunnelComponent::WireGuard, ComponentStatus::Stopped),
                Ok(wireguard::EngineExit::NetworkConflict(reason)) => {
                    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Stopped);
                    push_notice(&notices, profile_name, reason);
                    cancel.cancel();
                }
                Err(e) => {
                    log::error!("wireguard engine fatal exit: {e:#}");
                    state.set_status(TunnelComponent::WireGuard, ComponentStatus::Failed(format!("{e:#}")));
                    push_notice(&notices, profile_name, format!("{e:#}"));
                    cancel.cancel();
                }
            }
        });
    }

    fn allocate_ephemeral_udp_port() -> Result<u16> {
        let sock = UdpSocket::bind("127.0.0.1:0").context("failed to bind 127.0.0.1:0 for ephemeral UDP port")?;
        let port = sock.local_addr().context("failed to read local UDP addr")?.port();
        Ok(port)
    }

    /// Resolves the server to the address that gets the bypass route: the first IPv4 one, or an IPv6 literal as it is
    async fn resolve_server_ip(host: &str, port: u16) -> Result<IpAddr> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
            return Ok(ip);
        }
        let mut addrs = lookup_host((host, port)).await.with_context(|| format!("failed to resolve wstunnel server {host}"))?;
        let addr = addrs.find(SocketAddr::is_ipv4).ok_or_else(|| anyhow!("wstunnel server {host} has no IPv4 address"))?;
        Ok(addr.ip())
    }
}

fn push_notice(notices: &std::sync::Mutex<Vec<SessionNotice>>, profile_name: String, reason: String) {
    if let Ok(mut queue) = notices.lock() {
        queue.push(SessionNotice { profile_name, reason });
    }
}

/// Manages multiple concurrent tunnel sessions keyed by profile name and implements [`SessionHandler`]
pub struct SessionManager {
    sessions: Mutex<BTreeMap<String, ActiveSession>>,
    /// Held for a whole start or stop, which can take seconds, so that status queries only wait for `sessions`
    changing: Mutex<()>,
    notices: Arc<std::sync::Mutex<Vec<SessionNotice>>>,
}

impl SessionManager {
    /// Creates an idle session manager with no active tunnels
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            changing: Mutex::new(()),
            notices: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }
}

impl SessionHandler for SessionManager {
    async fn start(&self, spec: SessionSpec) -> Result<()> {
        let profile_name = spec.wireguard.profile_name.clone();
        let _changing = self.changing.lock().await;
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, session| !session.is_cancelled());

        for (existing_name, session) in guard.iter() {
            if existing_name == &profile_name {
                continue;
            }
            if let Some((ex_cidr, inc_cidr)) = wireguard::RoutePlan::find_allowed_ips_overlap(&session.allowed_ips, &spec.wireguard.allowed_ips) {
                return Err(anyhow!("route conflict with active tunnel '{existing_name}': {inc_cidr} overlaps {ex_cidr}"));
            }
        }

        let previous = guard.remove(&profile_name);
        drop(guard);
        if let Some(previous) = previous {
            previous.stop().await;
        }

        let started = ActiveSession::start(spec, Arc::clone(&self.notices)).await?;
        self.sessions.lock().await.insert(profile_name, started);
        Ok(())
    }

    async fn stop(&self, profile_name: &str) {
        let _changing = self.changing.lock().await;
        let removed = self.sessions.lock().await.remove(profile_name);
        if let Some(session) = removed {
            session.stop().await;
        }
    }

    async fn stop_all(&self) {
        let _changing = self.changing.lock().await;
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
        guard.retain(|_, session| !session.is_cancelled());
        guard.values().map(ActiveSession::status).collect()
    }

    async fn drain_notices(&self) -> Vec<SessionNotice> {
        self.notices.lock().map_or_else(|_| Vec::new(), |mut queue| std::mem::take(&mut *queue))
    }

    async fn detect_internal(&self, mut hosts: Vec<InternalHost>) -> bool {
        // Each host costs a socket per DNS server; no real profile has more than a few
        hosts.dedup();
        hosts.truncate(16);
        internal_network::detect(&hosts).await
    }

    async fn test_wstunnel(&self, spec: WstunnelSpec) -> Result<u64> {
        spec.validate()?;
        Ok(wstunnel::probe(spec).await?.as_millis() as u64)
    }
}

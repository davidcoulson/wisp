use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::net::lookup_host;
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use url::Url;
use wisp_helper_ctl::{SessionSpec, WireGuardSpec};

use super::state::{NoticeQueue, SessionState};
use crate::network::{HostNetwork, TunConfig, TunCoordinator, TunDevice};
use crate::transport::{wireguard, wstunnel};

const STOP_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) enum ConnectionStopReason {
    Cancelled,
    NetworkChanged,
    HandshakeExpired,
    WstunnelStopped(Result<()>),
    Failed(anyhow::Error),
}

pub(super) struct RoutingTarget {
    wg_endpoint: SocketAddr,
    local_ws_port: Option<u16>,
    outer_server_ip: Option<IpAddr>,
}

pub(super) struct Connection {
    target: RoutingTarget,

    tuns: Arc<TunCoordinator>,
    state: Arc<SessionState>,
    notices: Arc<NoticeQueue>,
    session_cancel: CancellationToken,
}

impl Connection {
    pub(super) fn new(
        target: RoutingTarget,
        tuns: Arc<TunCoordinator>,
        state: Arc<SessionState>,
        notices: Arc<NoticeQueue>,
        session_cancel: CancellationToken,
    ) -> Self {
        Self {
            tuns,
            state,
            target,
            notices,
            session_cancel,
        }
    }

    pub(super) async fn start(self, network_rx: &mut watch::Receiver<HostNetwork>) -> ConnectionStopReason {
        let tun_cfg = match parse_tun_config(&self.state.spec().wireguard) {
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
                    if let Some(notice) = self.state.mark_connected() {
                        self.notices.push(notice);
                    }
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
        tun: TunDevice,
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

impl RoutingTarget {
    pub(super) async fn resolve(spec: &SessionSpec) -> Result<Self> {
        if let Some(ws) = &spec.wstunnel {
            let local_port = allocate_ephemeral_udp_port()?;
            let url = Url::parse(ws.server_url.trim()).context("failed to parse wstunnel server_url")?;
            let host = url.host_str().ok_or_else(|| anyhow!("wstunnel server_url missing host"))?;
            let port = url.port_or_known_default().unwrap_or(443);
            let outer_server_ip = resolve_host_ip(host, port).await?;
            let wg_endpoint = SocketAddr::from(([127, 0, 0, 1], local_port));

            return Ok(Self {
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

        Ok(Self {
            wg_endpoint,
            local_ws_port: None,
            outer_server_ip: Some(wg_endpoint.ip()),
        })
    }
}

fn parse_tun_config(spec: &WireGuardSpec) -> Result<TunConfig> {
    let address: Ipv4Addr = spec.address.trim().parse().with_context(|| format!("invalid tunnel IPv4 address: {}", spec.address))?;
    let netmask: Ipv4Addr = spec.netmask.trim().parse().with_context(|| format!("invalid tunnel netmask: {}", spec.netmask))?;

    Ok(TunConfig::new(address, netmask, spec.mtu))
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
    use std::net::Ipv6Addr;

    use wisp_helper_ctl::WstunnelSpec;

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
    fn test_parse_tun_config_from_wireguard_spec() {
        let spec = test_wstunnel_spec("wss://203.0.113.10:443", &["0.0.0.0/0"]);
        let cfg = parse_tun_config(&spec.wireguard).unwrap();
        assert_eq!(cfg, TunConfig::new(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(255, 255, 255, 0), 1420));

        let mut bad = spec.wireguard;
        bad.address = String::from("invalid");
        assert!(parse_tun_config(&bad).is_err());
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
        assert!(RoutingTarget::resolve(&invalid).await.is_err());

        let ipv4_spec = test_wstunnel_spec("wss://203.0.113.10:443", &["0.0.0.0/0"]);
        let ipv4_target = RoutingTarget::resolve(&ipv4_spec).await.unwrap();
        assert_eq!(ipv4_target.outer_server_ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))));
        assert!(ipv4_target.local_ws_port.is_some());

        let ipv6_spec = test_wstunnel_spec("wss://[2001:db8::1]:443", &["0.0.0.0/0"]);
        let ipv6_target = RoutingTarget::resolve(&ipv6_spec).await.unwrap();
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
        let conn = Connection::new(
            target,
            Arc::new(TunCoordinator::new()),
            state,
            Arc::new(NoticeQueue::new()),
            CancellationToken::new(),
        );

        let stop_reason = conn.start(&mut network_rx).await;
        assert!(matches!(stop_reason, ConnectionStopReason::Failed(_)));
    }
}

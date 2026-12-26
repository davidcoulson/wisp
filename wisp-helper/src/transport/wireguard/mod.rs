mod dns;
mod paths;
mod route;
mod tun;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use wisp_helper_ctl::{InternalHost, WireGuardSpec};

#[cfg(target_os = "macos")]
pub(crate) use self::dns::{remove_stale as remove_stale_dns, scutil};
use self::paths::Paths;
pub(crate) use self::route::RoutePlan;
#[cfg(target_os = "macos")]
pub(crate) use self::route::remove_stale as remove_stale_routes;
use self::route::{HostAddrWatcher, TunnelRoutes};
use self::tun::{TunConfig, TunDevice};
use crate::internal_network;

const MAX_PKT: usize = 65535;
const HANDSHAKE_RESPONSE: u8 = 2;
/// A new network may get its DNS servers a little after its address
const INTERNAL_RECHECK_DELAY: Duration = Duration::from_secs(5);

/// Clean termination reason returned by [`Engine::run`]
pub enum EngineExit {
    /// Stopped normally due to cancellation
    Cancelled,
    /// Auto-stopped because the host moved to the internal network or to one that overlaps tunnel `allowed_ips`
    NetworkConflict(String),
}

/// Lock-free atomic WireGuard transport counters updated by [`Engine`] and read by state reporting
pub struct Metrics {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bps: AtomicU64,
    rx_bps: AtomicU64,
    last_handshake_secs: AtomicI64,
    path: AtomicUsize,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Records which of the engine targets is in use
    fn record_path(&self, path: usize) {
        self.path.store(path, Ordering::Relaxed);
    }

    /// Returns the index of the engine target in use
    pub fn path(&self) -> usize {
        self.path.load(Ordering::Relaxed)
    }

    /// Creates zero-initialized transport counters
    pub fn new() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bps: AtomicU64::new(0),
            rx_bps: AtomicU64::new(0),
            last_handshake_secs: AtomicI64::new(-1),
            path: AtomicUsize::new(0),
        }
    }

    /// Accumulates encrypted bytes transmitted over UDP
    pub fn record_tx(&self, bytes: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Accumulates encrypted bytes received over UDP
    pub fn record_rx(&self, bytes: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Stores upload and download transfer rates in bytes per second for the latest sampling window
    pub fn record_speed(&self, tx_bps: u64, rx_bps: u64) {
        self.tx_bps.store(tx_bps, Ordering::Relaxed);
        self.rx_bps.store(rx_bps, Ordering::Relaxed);
    }

    /// Records elapsed seconds since the most recent completed handshake
    pub fn record_handshake(&self, secs: Option<u64>) {
        let val = secs.map(|s| s as i64).unwrap_or(-1);
        self.last_handshake_secs.store(val, Ordering::Relaxed);
    }

    /// Returns cumulative transmitted bytes
    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }

    /// Returns cumulative received bytes
    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }

    /// Returns latest sampled upload rate in bytes per second
    pub fn tx_bps(&self) -> u64 {
        self.tx_bps.load(Ordering::Relaxed)
    }

    /// Returns latest sampled download rate in bytes per second
    pub fn rx_bps(&self) -> u64 {
        self.rx_bps.load(Ordering::Relaxed)
    }

    /// Returns elapsed seconds since the last handshake, or `None` if no handshake has completed
    pub fn last_handshake_secs(&self) -> Option<u64> {
        let val = self.last_handshake_secs.load(Ordering::Relaxed);
        if val >= 0 { Some(val as u64) } else { None }
    }
}

/// WireGuard data-plane engine bridging the OS TUN interface with an encrypted UDP socket
pub struct Engine {
    spec: WireGuardSpec,
    targets: Vec<SocketAddr>,
    outer_server_ips: Vec<IpAddr>,
    internal_hosts: Vec<InternalHost>,
    metrics: Arc<Metrics>,
}

impl Engine {
    /// Creates a WireGuard engine that reaches the server through `targets`, the preferred one first
    pub fn new(spec: WireGuardSpec, targets: Vec<SocketAddr>, outer_server_ips: Vec<IpAddr>, internal_hosts: Vec<InternalHost>, metrics: Arc<Metrics>) -> Self {
        Self {
            spec,
            targets,
            outer_server_ips,
            internal_hosts,
            metrics,
        }
    }

    /// Runs the TUN and UDP packet loop along with protocol, speed, and host-network change watchers until cancelled or a fatal I/O error occurs
    pub async fn run(&self, cancel: CancellationToken) -> Result<EngineExit> {
        let mut tunn = self.build_tunn()?;
        let tun_cfg = TunConfig::try_from(&self.spec)?;
        let route_plan = RoutePlan::from_allowed_ips(&self.spec.allowed_ips, &self.outer_server_ips)?;

        let tun_dev = TunDevice::open(&tun_cfg)?;
        let mut routes = TunnelRoutes::install(tun_dev.interface(), &route_plan)?;
        let _dns = dns::TunnelDns::apply(tun_dev.interface().name(), tun_cfg.address, &self.spec.dns)?;
        let mut addr_watcher = match HostAddrWatcher::open() {
            Ok(watcher) => Some(watcher),
            Err(err) => {
                log::warn!("host address change watcher unavailable, continuing without auto-disconnect: {err:#}");
                None
            }
        };
        let mut last_host_addrs = RoutePlan::snapshot_host_ipv4_addrs(Some(tun_cfg.address)).unwrap_or_default();

        let mut paths = Paths::open(self.targets.clone(), self.metrics.clone()).await?;
        let mut internal_rechecks = JoinSet::new();
        let mut network_changed = false;
        let mut last_network_check = Instant::now();

        log::info!("wireguard engine started, targets={:?}", self.targets);

        // The tun crate allocates a buffer of this size for every packet
        let mut tun_buf = vec![0u8; usize::from(self.spec.mtu) + 64];
        let mut udp_buf = vec![0u8; MAX_PKT];
        let mut enc_buf = vec![0u8; MAX_PKT + 148];
        let mut dec_buf = vec![0u8; MAX_PKT];
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        let mut last_speed_at = Instant::now();
        let mut last_tx = 0u64;
        let mut last_rx = 0u64;

        // Proactively initiate the first handshake on startup rather than waiting for outbound traffic
        if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, false) {
            paths.send(pkt).await;
            log::debug!("sent initial wireguard handshake initiation");
        }

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    log::info!("wireguard engine cancelled, releasing tun device and routes");
                    return Ok(EngineExit::Cancelled);
                }
                res = wait_host_addr_change(addr_watcher.as_ref()) => {
                    match res {
                        // Handled on the timer, since one network change arrives as a burst of events
                        Ok(address_changed) => {
                            network_changed = true;
                            // Nothing may be sent before it is known whether this is the internal network
                            paths.suspended |= address_changed;
                        }
                        Err(err) => {
                            log::warn!("host address watcher failed, disabling auto-disconnect: {err:#}");
                            addr_watcher = None;
                        }
                    }
                }
                Some(Ok(true)) = internal_rechecks.join_next() => return Ok(internal_network_exit()),
                r = tun_dev.recv(&mut tun_buf) => {
                    let n = match r {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(e) => return Err(anyhow!("failed to read from tun device: {e}")),
                    };
                    match tunn.encapsulate(&tun_buf[..n], &mut enc_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            paths.send(pkt).await;
                        }
                        TunnResult::Err(e) => {
                            log::debug!("ignored boringtun encapsulate error, err={e:?}");
                        }
                        _ => {}
                    }
                }
                (path, r) = paths.recv(&mut udp_buf) => {
                    let n = match r {
                        Ok(n) if n > 0 => n,
                        Ok(_) => continue,
                        Err(e) => {
                            // Local wstunnel may not be bound yet during startup, yielding transient ECONNREFUSED
                            log::warn!("transient UDP receive error, retrying: {e}");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                    };
                    self.metrics.record_rx(n as u64);
                    let result = tunn.decapsulate(None, &udp_buf[..n], &mut dec_buf);
                    // Only an authenticated answer to our handshake proves that a path works both ways
                    if udp_buf[0] == HANDSHAKE_RESPONSE && !matches!(result, TunnResult::Err(_)) {
                        paths.handshake_answered(path);
                    }
                    match result {
                        TunnResult::WriteToTunnelV4(pkt, source) if route_plan.allows_source(source) => {
                            let _ = tun_dev.send(pkt).await;
                        }
                        TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                            log::debug!("dropped tunnel packet with a source outside allowed_ips");
                        }
                        TunnResult::WriteToNetwork(pkt) => {
                            paths.send_on(path, pkt).await;
                            while let TunnResult::WriteToNetwork(next) = tunn.decapsulate(None, &[], &mut dec_buf) {
                                paths.send_on(path, next).await;
                            }
                        }
                        TunnResult::Err(e) => {
                            log::debug!("ignored boringtun decapsulate error, err={e:?}");
                        }
                        _ => {}
                    }
                    self.metrics
                        .record_handshake(tunn.time_since_last_handshake().filter(|_| paths.confirmed()).map(|d| d.as_secs()));
                }
                _ = timer.tick() => {
                    if network_changed && last_network_check.elapsed() >= Duration::from_secs(1) {
                        network_changed = false;
                        last_network_check = Instant::now();
                        let mut addrs_changed = false;
                        if let Ok(current) = RoutePlan::snapshot_host_ipv4_addrs(Some(tun_cfg.address))
                            && current != last_host_addrs
                        {
                            last_host_addrs = current;
                            addrs_changed = true;
                        }
                        let gateway_changed = routes.refresh(addrs_changed).unwrap_or_else(|err| {
                            log::warn!("failed to move bypass route after a network change, retrying: {err:#}");
                            network_changed = true;
                            false
                        });
                        if addrs_changed || gateway_changed {
                            // Asked before anything is sent on the new network, so the tunnel never connects from inside
                            let internal = tokio::select! {
                                _ = cancel.cancelled() => return Ok(EngineExit::Cancelled),
                                internal = internal_network::detect(&self.internal_hosts) => internal,
                            };
                            if internal {
                                return Ok(internal_network_exit());
                            }
                            let hosts = self.internal_hosts.clone();
                            internal_rechecks = JoinSet::new();
                            internal_rechecks.spawn(async move {
                                tokio::time::sleep(INTERNAL_RECHECK_DELAY).await;
                                internal_network::detect(&hosts).await
                            });
                            if let Err(conflict) = RoutePlan::check_allowed_ips_against_addrs(&self.spec.allowed_ips, &last_host_addrs) {
                                let reason = format!("{conflict:#}");
                                log::warn!("host network changed into tunnel subnet, auto-stopping: {reason}");
                                return Ok(EngineExit::NetworkConflict(reason));
                            }
                            // Fresh sockets drop the old source address, and make wstunnel dial a new connection.
                            // Without the bypass route their packets could loop through the tunnel, so that is retried first.
                            if !network_changed {
                            match paths.reopen().await {
                                Ok(()) => {
                                    log::info!("host network changed, reconnecting to {}", paths.active_target());
                                    if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, true) {
                                        paths.send(pkt).await;
                                    }
                                }
                                Err(err) => {
                                    log::warn!("network not ready yet, retrying: {err:#}");
                                    routes.forget_gateway();
                                    network_changed = true;
                                }
                            }
                            }
                        }
                        paths.suspended = network_changed;
                    }
                    if paths.switch_if_unanswered()
                        && let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, true)
                    {
                        paths.send(pkt).await;
                    }
                    if paths.probe_due()
                        && let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, true)
                    {
                        // Without an answer the current session goes on, and boringtun repeats the handshake on the active path
                        paths.send_on(0, pkt).await;
                    }
                    match tunn.update_timers(&mut enc_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            paths.send(pkt).await;
                        }
                        TunnResult::Err(e) => {
                            log::warn!("wireguard session timer error, err={e:?}");
                        }
                        _ => {}
                    }
                    let hs = tunn.time_since_last_handshake();
                    // After a path change the old handshake says nothing about the new path
                    self.metrics.record_handshake(hs.filter(|_| paths.confirmed()).map(|d| d.as_secs()));
                    if hs.is_none()
                        && let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut enc_buf, false)
                    {
                        paths.send(pkt).await;
                    }
                    let elapsed = last_speed_at.elapsed();
                    if elapsed >= Duration::from_secs(1) {
                        let now_tx = self.metrics.tx_bytes();
                        let now_rx = self.metrics.rx_bytes();
                        let secs = elapsed.as_secs_f64();
                        let tx_bps = (now_tx.saturating_sub(last_tx) as f64 / secs).round() as u64;
                        let rx_bps = (now_rx.saturating_sub(last_rx) as f64 / secs).round() as u64;
                        self.metrics.record_speed(tx_bps, rx_bps);
                        last_tx = now_tx;
                        last_rx = now_rx;
                        last_speed_at = Instant::now();
                    }
                }
            }
        }
    }

    fn build_tunn(&self) -> Result<Tunn> {
        let priv_vec = B64.decode(self.spec.private_key.trim()).context("invalid base64 in wireguard client private_key")?;
        let priv_key: [u8; 32] = priv_vec.as_slice().try_into().context("wireguard client private_key must be 32 bytes")?;

        let pub_vec = B64.decode(self.spec.peer_public_key.trim()).context("invalid base64 in wireguard peer_public_key")?;
        let pub_key: [u8; 32] = pub_vec.as_slice().try_into().context("wireguard peer_public_key must be 32 bytes")?;

        let psk = match &self.spec.preshared_key {
            Some(s) if !s.trim().is_empty() => {
                let psk_vec = B64.decode(s.trim()).context("invalid base64 in wireguard preshared_key")?;
                let arr: [u8; 32] = psk_vec.as_slice().try_into().context("wireguard preshared_key must be 32 bytes")?;
                Some(arr)
            }
            _ => None,
        };

        Ok(Tunn::new(StaticSecret::from(priv_key), PublicKey::from(pub_key), psk, self.spec.persistent_keepalive, 0, None))
    }
}

fn internal_network_exit() -> EngineExit {
    log::info!("host is on the internal network, stopping the tunnel");
    EngineExit::NetworkConflict("this is the internal network, no tunnel needed".into())
}

async fn wait_host_addr_change(watcher: Option<&HostAddrWatcher>) -> Result<bool> {
    match watcher {
        Some(watcher) => watcher.wait_change().await,
        None => std::future::pending().await,
    }
}

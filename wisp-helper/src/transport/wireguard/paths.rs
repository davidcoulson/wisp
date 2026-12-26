//! Outer UDP sockets of a tunnel, one per way to the same WireGuard server, and the choice between them

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;

use super::Metrics;

/// Long enough for a second handshake attempt, which follows 5 s after the first
const FAILOVER_AFTER: Duration = Duration::from_secs(6);
const PROBE_INTERVAL: Duration = Duration::from_secs(300);

const HANDSHAKE_INITIATION: u8 = 1;

/// Sockets to `targets` in order of preference
pub(super) struct Paths {
    targets: Vec<SocketAddr>,
    sockets: Vec<UdpSocket>,
    failover: Failover,
    metrics: Arc<Metrics>,
    /// Drops outgoing packets while the network is unknown after a change
    pub(super) suspended: bool,
}

/// Decides which path is active, from handshakes only
struct Failover {
    paths: usize,
    active: usize,
    /// Whether the server answered a handshake on the active path since it became active
    confirmed: bool,
    /// When the oldest unanswered handshake went out on the active path
    waiting_since: Option<Instant>,
    probed_at: Instant,
}

impl Paths {
    pub(super) async fn open(targets: Vec<SocketAddr>, metrics: Arc<Metrics>) -> Result<Self> {
        let sockets = Self::open_sockets(&targets).await?;
        let failover = Failover::new(targets.len(), Instant::now());
        metrics.record_path(0);
        Ok(Self {
            targets,
            sockets,
            failover,
            metrics,
            suspended: false,
        })
    }

    /// Opens fresh sockets after a network change and starts with the preferred path again
    pub(super) async fn reopen(&mut self) -> Result<()> {
        self.sockets = Self::open_sockets(&self.targets).await?;
        self.failover = Failover::new(self.targets.len(), Instant::now());
        self.metrics.record_path(0);
        self.suspended = false;
        Ok(())
    }

    /// Returns whether the active path is known to work, unlike one just switched to
    pub(super) fn confirmed(&self) -> bool {
        self.failover.confirmed
    }

    pub(super) fn active_target(&self) -> SocketAddr {
        self.targets[self.failover.active]
    }

    /// Sends `pkt` on the active path
    pub(super) async fn send(&mut self, pkt: &[u8]) {
        if self.suspended {
            return;
        }
        self.send_on(self.failover.active, pkt).await;
        // Counted even when sending fails, since an unreachable network is a reason to switch too
        if pkt.first() == Some(&HANDSHAKE_INITIATION) {
            self.failover.initiation_sent(Instant::now());
        }
    }

    pub(super) async fn send_on(&self, path: usize, pkt: &[u8]) {
        if !self.suspended && self.sockets[path].send(pkt).await.is_ok() {
            self.metrics.record_tx(pkt.len() as u64);
        }
    }

    /// Receives from any path, returning its index with the result
    pub(super) async fn recv(&self, buf: &mut [u8]) -> (usize, io::Result<usize>) {
        loop {
            let second = async {
                match self.sockets.get(1) {
                    Some(socket) => socket.readable().await,
                    None => std::future::pending().await,
                }
            };
            let (path, ready) = tokio::select! {
                ready = self.sockets[0].readable() => (0, ready),
                ready = second => (1, ready),
            };
            match ready.and_then(|()| self.sockets[path].try_recv(buf)) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                result => return (path, result),
            }
        }
    }

    /// Makes `path` active because the server completed a handshake on it
    pub(super) fn handshake_answered(&mut self, path: usize) {
        if self.failover.answered(path, Instant::now()) {
            log::info!("handshake answered on another path, now using {}", self.active_target());
            self.metrics.record_path(path);
        }
    }

    /// Moves to the other path when handshakes stay unanswered; the caller must then send a new one
    pub(super) fn switch_if_unanswered(&mut self) -> bool {
        let switched = self.failover.switch_if_overdue(Instant::now());
        if switched {
            log::warn!("no handshake answer, trying {}", self.active_target());
            self.metrics.record_path(self.failover.active);
        }
        switched
    }

    /// Returns whether it is time to try the preferred path again with a handshake on path 0
    pub(super) fn probe_due(&mut self) -> bool {
        self.failover.probe_due(Instant::now())
    }

    async fn open_sockets(targets: &[SocketAddr]) -> Result<Vec<UdpSocket>> {
        let mut sockets = Vec::with_capacity(targets.len());
        for target in targets {
            let bind_addr = if target.ip().is_loopback() {
                "127.0.0.1:0"
            } else if target.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let udp = UdpSocket::bind(bind_addr).await.with_context(|| format!("failed to bind local UDP socket on {bind_addr}"))?;
            udp.connect(target).await.with_context(|| format!("failed to connect UDP endpoint {target}"))?;
            sockets.push(udp);
        }
        Ok(sockets)
    }
}

impl Failover {
    fn new(paths: usize, now: Instant) -> Self {
        Self {
            paths,
            active: 0,
            confirmed: false,
            waiting_since: None,
            probed_at: now,
        }
    }

    fn initiation_sent(&mut self, now: Instant) {
        self.waiting_since.get_or_insert(now);
    }

    fn answered(&mut self, path: usize, now: Instant) -> bool {
        self.waiting_since = None;
        self.confirmed = true;
        let changed = self.active != path;
        if changed {
            self.active = path;
            self.probed_at = now;
        }
        changed
    }

    fn switch_if_overdue(&mut self, now: Instant) -> bool {
        if self.paths < 2 || self.waiting_since.is_none_or(|since| now.duration_since(since) < FAILOVER_AFTER) {
            return false;
        }
        self.active = (self.active + 1) % self.paths;
        self.confirmed = false;
        self.waiting_since = None;
        self.probed_at = now;
        true
    }

    fn probe_due(&mut self, now: Instant) -> bool {
        let due = self.active != 0 && self.waiting_since.is_none() && now.duration_since(self.probed_at) >= PROBE_INTERVAL;
        if due {
            self.probed_at = now;
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};

    use super::*;

    #[test]
    fn test_failover_switches_probes_and_returns() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut failover = Failover::new(2, start);

        // Later attempts do not restart the clock
        failover.initiation_sent(at(0));
        failover.initiation_sent(at(5));
        assert!(!failover.switch_if_overdue(at(5)));
        assert!(failover.switch_if_overdue(at(6)));
        assert_eq!(failover.active, 1);
        assert!(!failover.confirmed);
        assert!(!failover.switch_if_overdue(at(60)));

        failover.initiation_sent(at(6));
        assert!(!failover.answered(1, at(7)));
        assert!(failover.confirmed);
        assert!(!failover.probe_due(at(100)));
        assert!(failover.probe_due(at(306)));
        assert!(!failover.probe_due(at(307)));
        assert!(failover.answered(0, at(307)));
        assert!(!failover.probe_due(at(9999)));

        // A fallback that fails as well leads back to the preferred path
        failover.active = 1;
        failover.initiation_sent(at(10_000));
        assert!(failover.switch_if_overdue(at(10_006)));
        assert_eq!(failover.active, 0);

        let mut single = Failover::new(1, start);
        single.initiation_sent(start);
        assert!(!single.switch_if_overdue(at(600)));
    }

    /// The running session must survive moving to the fallback and back
    #[tokio::test]
    async fn test_real_handshakes_move_between_paths() {
        let keys = |byte: u8| {
            let secret = StaticSecret::from([byte; 32]);
            let public = PublicKey::from(&secret);
            (secret, public)
        };
        let ((client_key, client_pub), (server_key, server_pub)) = (keys(1), keys(2));
        let mut client = Tunn::new(client_key, server_pub, None, None, 0, None);
        let mut server = Tunn::new(server_key, client_pub, None, None, 1, None);

        let direct = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let metrics = Arc::new(Metrics::new());
        let mut paths = Paths::open(vec![direct.local_addr().unwrap(), fallback.local_addr().unwrap()], metrics.clone()).await.unwrap();
        let mut out = vec![0u8; 2048];
        let mut buf = vec![0u8; 2048];

        // Nobody answers on the direct path
        let TunnResult::WriteToNetwork(pkt) = client.format_handshake_initiation(&mut out, false) else {
            panic!("no initiation");
        };
        paths.send(pkt).await;
        paths.failover.waiting_since = Instant::now().checked_sub(FAILOVER_AFTER);
        assert!(paths.switch_if_unanswered());
        assert_eq!(metrics.path(), 1);

        for (path, listener) in [(1, &fallback), (0, &direct)] {
            // WireGuard timestamps handshakes, and the server ignores one that is not newer
            tokio::time::sleep(Duration::from_millis(50)).await;
            let TunnResult::WriteToNetwork(pkt) = client.format_handshake_initiation(&mut out, true) else {
                panic!("no initiation");
            };
            paths.send_on(path, pkt).await;

            let (mut n, mut from) = listener.recv_from(&mut buf).await.unwrap();
            if path == 0 {
                // Skip the first attempt, which is still queued here
                (n, from) = listener.recv_from(&mut buf).await.unwrap();
            }
            let TunnResult::WriteToNetwork(reply) = server.decapsulate(None, &buf[..n], &mut out) else {
                panic!("server refused the handshake on path {path}");
            };
            listener.send_to(reply, from).await.unwrap();

            let (from_path, n) = paths.recv(&mut buf).await;
            assert_eq!(from_path, path);
            assert!(!matches!(client.decapsulate(None, &buf[..n.unwrap()], &mut out), TunnResult::Err(_)));
            paths.handshake_answered(from_path);
            assert_eq!(metrics.path(), path);
        }
        assert!(client.time_since_last_handshake().is_some());
    }
}

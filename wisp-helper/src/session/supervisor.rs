use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::connection::{Connection, ConnectionStopReason, RoutingTarget};
use super::state::{NoticeQueue, SessionState};
use crate::network::{HostNetwork, TunCoordinator};

const RETRY_BACKOFF_SECS: [u64; 4] = [1, 2, 4, 15];

pub(super) struct SessionSupervisor {
    tuns: Arc<TunCoordinator>,
    state: Arc<SessionState>,
    cancel: CancellationToken,
    notices: Arc<NoticeQueue>,
    network_rx: watch::Receiver<HostNetwork>,

    retry_index: usize,
}

impl SessionSupervisor {
    pub(super) fn new(
        state: Arc<SessionState>,
        notices: Arc<NoticeQueue>,
        tuns: Arc<TunCoordinator>,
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

    pub(super) async fn run(mut self) {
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

            let target = match RoutingTarget::resolve(self.state.spec()).await {
                Ok(target) => target,
                Err(err) => {
                    let reason = format!("{err:#}");
                    log::warn!("failed to resolve routing target for '{}', retrying: {reason}", self.state.profile_name());
                    if let Some(notice) = self.state.mark_reconnecting(reason) {
                        self.notices.push(notice);
                    }
                    let backoff = self.advance_backoff();
                    if !self.wait_backoff_or_network(backoff).await {
                        break;
                    }
                    continue;
                }
            };

            let conn = Connection::new(
                target,
                Arc::clone(&self.tuns),
                Arc::clone(&self.state),
                Arc::clone(&self.notices),
                self.cancel.clone(),
            );
            let stop_reason = conn.start(&mut self.network_rx).await;

            if self.state.is_connected() {
                self.retry_index = 0;
            }

            match stop_reason {
                ConnectionStopReason::Cancelled => break,
                ConnectionStopReason::NetworkChanged => {
                    self.retry_index = 0;
                    if let Some(notice) = self.state.mark_reconnecting("host network changed") {
                        self.notices.push(notice);
                    }
                }
                ConnectionStopReason::HandshakeExpired => {
                    log::warn!("wireguard handshake expired for '{}', reconnecting", self.state.profile_name());
                    if let Some(notice) = self.state.mark_reconnecting("WireGuard handshake expired") {
                        self.notices.push(notice);
                    }
                    let backoff = self.advance_backoff();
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
                    if let Some(notice) = self.state.mark_reconnecting(reason) {
                        self.notices.push(notice);
                    }
                    let backoff = self.advance_backoff();
                    if !self.wait_backoff_or_network(backoff).await {
                        break;
                    }
                }
                ConnectionStopReason::Failed(err) => {
                    let reason = format!("{err:#}");
                    log::error!("wireguard engine fatal exit for '{}': {reason}", self.state.profile_name());
                    if let Some(notice) = self.state.mark_failed(reason) {
                        self.notices.push(notice);
                    }
                    self.cancel.cancel();
                    break;
                }
            }
        }

        self.state.mark_stopped();
    }

    fn advance_backoff(&mut self) -> Duration {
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

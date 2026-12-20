use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Result, anyhow};
use wisp_helper_ctl::{ComponentStatus, ConnectionState, SessionNotice, SessionNoticeKind, SessionSpec, SessionStatus, TrafficSpeed, TunnelComponent};

use crate::transport::wireguard;

const MAX_PENDING_NOTICES: usize = 64;

/// Lifecycle phase of a single tunnel session
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SessionPhase {
    /// Establishing transport and awaiting the initial WireGuard handshake
    Connecting,
    /// Handshake completed and tunnel traffic is active
    Connected,
    /// Active tunnel interrupted and attempting to reconnect
    Reconnecting,
    /// Terminated by an unrecoverable error
    Failed(String),
    /// Stopped cleanly or due to a host network conflict
    Stopped,
}

/// Shared operational state of a single tunnel session
pub(super) struct SessionState {
    spec: SessionSpec,
    endpoint_display: String,

    phase: RwLock<SessionPhase>,
    metrics: Arc<wireguard::Metrics>,
}

/// Bounded queue of session notices awaiting retrieval by the control client
pub(super) struct NoticeQueue {
    pending: Mutex<Vec<SessionNotice>>,
}

impl SessionState {
    /// Creates a session state starting in [`SessionPhase::Connecting`] for `spec` and `metrics`
    pub(super) fn new(spec: SessionSpec, metrics: Arc<wireguard::Metrics>) -> Result<Self> {
        let endpoint_display = format_endpoint_display(&spec)?;
        Ok(Self {
            spec,
            metrics,
            endpoint_display,
            phase: RwLock::new(SessionPhase::Connecting),
        })
    }

    /// Returns the immutable launch specification of this session
    pub(super) fn spec(&self) -> &SessionSpec {
        &self.spec
    }

    /// Returns the shared WireGuard transport counters for this session
    pub(super) fn metrics(&self) -> &Arc<wireguard::Metrics> {
        &self.metrics
    }

    /// Returns the WireGuard `allowed_ips` list configured for this session
    pub(super) fn allowed_ips(&self) -> &[String] {
        &self.spec.wireguard.allowed_ips
    }

    /// Returns the profile name identifying this session
    pub(super) fn profile_name(&self) -> &str {
        &self.spec.wireguard.profile_name
    }

    /// Reports whether this session has not reached a terminal phase
    pub(super) fn is_active(&self) -> bool {
        self.phase.read().unwrap().is_active()
    }

    /// Reports whether this session has completed a handshake and is currently connected
    pub(super) fn is_connected(&self) -> bool {
        *self.phase.read().unwrap() == SessionPhase::Connected
    }

    /// Transitions into [`SessionPhase::Connected`] and returns a connect or reconnect notice on state change
    pub(super) fn mark_connected(&self) -> Option<SessionNotice> {
        let mut guard = self.phase.write().unwrap();
        let kind = match *guard {
            SessionPhase::Connecting => SessionNoticeKind::Connected,
            SessionPhase::Reconnecting => SessionNoticeKind::Reconnected,
            SessionPhase::Connected | SessionPhase::Failed(_) | SessionPhase::Stopped => return None,
        };
        *guard = SessionPhase::Connected;
        drop(guard);

        Some(self.build_notice(kind, String::new()))
    }

    /// Clears live speed and handshake age, and transitions `Connected -> Reconnecting` with a notice
    pub(super) fn mark_reconnecting(&self, reason: impl Into<String>) -> Option<SessionNotice> {
        self.metrics.reset_live();

        let mut guard = self.phase.write().unwrap();
        if *guard != SessionPhase::Connected {
            return None;
        }
        *guard = SessionPhase::Reconnecting;
        drop(guard);

        Some(self.build_notice(SessionNoticeKind::Reconnecting, reason.into()))
    }

    /// Clears live metrics, transitions an active session into [`SessionPhase::Failed`], and emits a failure notice
    pub(super) fn mark_failed(&self, reason: impl Into<String>) -> Option<SessionNotice> {
        self.metrics.reset_live();
        let reason = reason.into();

        let mut guard = self.phase.write().unwrap();
        if !guard.is_active() {
            return None;
        }
        *guard = SessionPhase::Failed(reason.clone());
        drop(guard);

        Some(self.build_notice(SessionNoticeKind::SessionFailed, reason))
    }

    /// Clears live metrics, transitions an active session into [`SessionPhase::Stopped`], and emits a conflict notice
    pub(super) fn mark_conflict(&self, reason: impl Into<String>) -> Option<SessionNotice> {
        self.metrics.reset_live();

        let mut guard = self.phase.write().unwrap();
        if !guard.is_active() {
            return None;
        }
        *guard = SessionPhase::Stopped;
        drop(guard);

        Some(self.build_notice(SessionNoticeKind::NetworkConflict, reason.into()))
    }

    /// Clears live metrics and transitions any active session into [`SessionPhase::Stopped`]
    pub(super) fn mark_stopped(&self) {
        self.metrics.reset_live();

        let mut guard = self.phase.write().unwrap();
        if guard.is_active() {
            *guard = SessionPhase::Stopped;
        }
    }

    /// Captures a consistent operational status snapshot of this tunnel session
    pub(super) fn status(&self) -> SessionStatus {
        let phase = self.phase.read().unwrap().clone();
        let wstunnel_enabled = self.spec.wstunnel.is_some();

        SessionStatus {
            tunnel_ip: self.spec.wireguard.address.clone(),
            profile_name: self.spec.wireguard.profile_name.clone(),
            endpoint_display: self.endpoint_display.clone(),
            wstunnel_enabled,
            connection_state: phase.connection_state(),
            speed: TrafficSpeed {
                tx_bps: self.metrics.tx_bps(),
                rx_bps: self.metrics.rx_bps(),
            },
            tx_bytes: self.metrics.tx_bytes(),
            rx_bytes: self.metrics.rx_bytes(),
            last_handshake_secs: self.metrics.last_handshake_secs(),
            components: phase.components(wstunnel_enabled),
        }
    }

    fn build_notice(&self, kind: SessionNoticeKind, reason: String) -> SessionNotice {
        SessionNotice {
            kind,
            reason,
            profile_name: self.spec.wireguard.profile_name.clone(),
        }
    }
}

impl NoticeQueue {
    pub(super) fn new() -> Self {
        Self {
            pending: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn push(&self, notice: SessionNotice) {
        log::info!("queued session notice, profile={}, kind={:?}, reason={}", notice.profile_name, notice.kind, notice.reason);

        let Ok(mut queue) = self.pending.lock() else {
            return;
        };
        if queue.len() >= MAX_PENDING_NOTICES {
            queue.remove(0);
        }
        queue.push(notice);
    }

    pub(super) fn drain(&self) -> Vec<SessionNotice> {
        self.pending.lock().map_or_else(|_| Vec::new(), |mut queue| std::mem::take(&mut *queue))
    }
}

impl SessionPhase {
    /// Reports whether this phase represents a non-terminal active session
    pub(super) fn is_active(&self) -> bool {
        matches!(self, Self::Connecting | Self::Connected | Self::Reconnecting)
    }

    /// Maps this lifecycle phase to the client-facing [`ConnectionState`]
    pub(super) fn connection_state(&self) -> ConnectionState {
        match self {
            Self::Connecting => ConnectionState::Connecting,
            Self::Connected => ConnectionState::Connected,
            Self::Reconnecting | Self::Failed(_) | Self::Stopped => ConnectionState::Reconnecting,
        }
    }

    /// Derives per-component statuses consistent with this lifecycle phase
    pub(super) fn components(&self, wstunnel_enabled: bool) -> BTreeMap<TunnelComponent, ComponentStatus> {
        let (wg, ws) = match self {
            Self::Connecting => (ComponentStatus::Starting, ComponentStatus::Starting),
            Self::Connected => (ComponentStatus::Running, ComponentStatus::Running),
            Self::Reconnecting => (ComponentStatus::Reconnecting, ComponentStatus::Reconnecting),
            Self::Failed(reason) => (ComponentStatus::Failed(reason.clone()), ComponentStatus::Stopped),
            Self::Stopped => (ComponentStatus::Stopped, ComponentStatus::Stopped),
        };

        let wstunnel_status = if wstunnel_enabled { ws } else { ComponentStatus::Disabled };
        BTreeMap::from([(TunnelComponent::WireGuard, wg), (TunnelComponent::Wstunnel, wstunnel_status)])
    }
}

impl Default for NoticeQueue {
    fn default() -> Self {
        Self::new()
    }
}

fn format_endpoint_display(spec: &SessionSpec) -> Result<String> {
    if let Some(ws) = &spec.wstunnel {
        return Ok(format!("WS ({})", ws.server_url));
    }

    let raw_ep =
        spec.wireguard.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing wireguard endpoint in direct UDP mode"))?;
    Ok(format!("UDP ({raw_ep})"))
}

#[cfg(test)]
mod tests {
    use wisp_helper_ctl::{WireGuardSpec, WstunnelSpec};

    use super::*;

    fn sample_spec(wstunnel: bool) -> SessionSpec {
        SessionSpec {
            wireguard: WireGuardSpec {
                profile_name: String::from("home"),
                private_key: String::from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
                preshared_key: None,
                peer_public_key: String::from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
                endpoint: (!wstunnel).then(|| String::from("1.2.3.4:51820")),
                mtu: 1280,
                address: String::from("10.0.0.2"),
                netmask: String::from("255.255.255.0"),
                dns: Vec::new(),
                allowed_ips: vec![String::from("10.0.0.0/24")],
                persistent_keepalive: Some(25),
            },
            wstunnel: wstunnel.then(|| WstunnelSpec {
                server_url: String::from("wss://example.com"),
                path_prefix: String::from("tunnel"),
                remote_wg_addr: String::from("127.0.0.1:51820"),
                ping_frequency_sec: 30,
                tls_verify_certificate: true,
            }),
        }
    }

    #[test]
    fn test_connection_state_transitions_and_notice_dedup() {
        let metrics = Arc::new(wireguard::Metrics::new());
        let state = SessionState::new(sample_spec(true), Arc::clone(&metrics)).unwrap();

        assert!(state.is_active());
        assert!(!state.is_connected());
        assert_eq!(state.status().connection_state, ConnectionState::Connecting);
        assert_eq!(state.status().components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Starting));
        assert_eq!(state.status().components.get(&TunnelComponent::Wstunnel), Some(&ComponentStatus::Starting));

        // Interrupting before the initial handshake keeps Connecting without emitting Reconnecting
        assert!(state.mark_reconnecting("host network changed").is_none());
        assert_eq!(state.status().connection_state, ConnectionState::Connecting);

        // First handshake: Connecting -> Connected
        let connected = state.mark_connected().unwrap();
        assert_eq!(connected.kind, SessionNoticeKind::Connected);
        assert!(state.is_connected());
        assert_eq!(state.status().connection_state, ConnectionState::Connected);
        assert!(state.mark_connected().is_none());

        // Interrupt after Connected: Connected -> Reconnecting (debounced on repeat)
        metrics.record_speed(1024, 2048);
        metrics.record_handshake(Some(5));
        let reconnecting = state.mark_reconnecting("host network changed").unwrap();
        assert_eq!(reconnecting.kind, SessionNoticeKind::Reconnecting);
        assert_eq!(reconnecting.reason, "host network changed");
        assert!(!state.is_connected());
        assert!(state.mark_reconnecting("duplicate event").is_none());

        let status = state.status();
        assert_eq!(status.connection_state, ConnectionState::Reconnecting);
        assert_eq!(status.speed, TrafficSpeed::default());
        assert_eq!(status.last_handshake_secs, None);
        assert_eq!(status.components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Reconnecting));

        // Recovery: Reconnecting -> Connected
        let reconnected = state.mark_connected().unwrap();
        assert_eq!(reconnected.kind, SessionNoticeKind::Reconnected);
        assert_eq!(state.status().connection_state, ConnectionState::Connected);
    }

    #[test]
    fn test_terminal_transitions_are_idempotent() {
        let metrics = Arc::new(wireguard::Metrics::new());
        let state = SessionState::new(sample_spec(false), metrics).unwrap();
        assert_eq!(state.status().components.get(&TunnelComponent::Wstunnel), Some(&ComponentStatus::Disabled));

        let failed = state.mark_failed("tun open failed").unwrap();
        assert_eq!(failed.kind, SessionNoticeKind::SessionFailed);
        assert_eq!(failed.reason, "tun open failed");
        assert!(!state.is_active());
        assert_eq!(state.status().components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Failed(String::from("tun open failed"))));

        // Once terminal, further transitions emit no notice and do not overwrite Failed
        assert!(state.mark_connected().is_none());
        assert!(state.mark_conflict("overlap").is_none());
        state.mark_stopped();
        assert_eq!(state.status().components.get(&TunnelComponent::WireGuard), Some(&ComponentStatus::Failed(String::from("tun open failed"))));
    }

    #[test]
    fn test_notice_queue_drops_oldest_when_full() {
        let queue = NoticeQueue::new();

        for idx in 0..(MAX_PENDING_NOTICES + 5) {
            queue.push(SessionNotice {
                kind: SessionNoticeKind::SessionFailed,
                reason: format!("err-{idx}"),
                profile_name: String::from("home"),
            });
        }

        let drained = queue.drain();
        assert_eq!(drained.len(), MAX_PENDING_NOTICES);
        assert_eq!(drained.first().unwrap().reason, "err-5");
        assert_eq!(drained.last().unwrap().reason, format!("err-{}", MAX_PENDING_NOTICES + 4));
        assert!(queue.drain().is_empty());
    }
}

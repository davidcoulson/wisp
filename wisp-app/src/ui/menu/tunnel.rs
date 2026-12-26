use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
#[cfg(target_os = "macos")]
use tray_icon::menu::IsMenuItem;
use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, MenuItemKind};
use wisp_helper_ctl::{ComponentStatus, DaemonStatus, SessionNotice, SessionStatus, TrafficSpeed};

use crate::config::{AppSettings, TunnelProfile};
use crate::ui::i18n::Messages;
#[cfg(target_os = "macos")]
use crate::ui::menu::panel::{Panel, TunnelRow};
#[cfg(target_os = "macos")]
use crate::ui::menu::panel_view::{self, Action, Focus, History};
use crate::ui::menu::{Notifier, Transport};

/// Derived tunnel status returned to [`super::MenuBar`] for bar-title rendering
#[derive(Debug, Clone)]
pub struct TunnelViewState {
    pub active_count: usize,
    /// How the connected tunnels reach the server, `None` unless it answered recently on at least one
    pub transport: Option<Transport>,
    /// Whether this is the internal network of at least one tunnel
    pub home: bool,
    pub bar_speed: Option<String>,
    /// Whether a tunnel the user started has no result yet
    pub connecting: bool,
    /// Results of connections the user started, each reported once
    pub results: Vec<(String, ConnectResult)>,
}

/// How a connection started by the user ended
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectResult {
    Connected(Transport),
    /// The tunnel ended, or its server refused it, for this reason
    Failed(String),
    NoAnswer,
}

/// Leaves time for the direct endpoint to stay silent and the WebSocket tunnel to take over
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// Inbound tunnel domain controller port defined by [`TunnelMenu`]
pub trait TunnelController {
    fn launching_profiles(&self) -> BTreeSet<String>;
    fn active_sessions(&self) -> Vec<SessionStatus>;
    fn drain_session_notices(&self) -> Vec<SessionNotice>;
    fn settings(&self) -> AppSettings;
    fn profiles(&self) -> BTreeMap<String, TunnelProfile>;
    fn connect(&mut self, profile_name: &str) -> Result<()>;
    /// Starts tunnels with auto-connect when needed
    fn auto_connect(&mut self, active: &BTreeSet<String>);
    /// Returns the tunnels that are not needed on the current network, as last seen; `recheck` looks again in the background
    fn home_profiles(&mut self, recheck: bool) -> BTreeSet<String>;
    fn disconnect(&mut self, profile_name: &str) -> Result<()>;
    fn disconnect_all(&mut self) -> Result<()>;
    /// Saves which tunnels to connect again after an update, for `AppSettings::reconnect`
    fn remember_running(&mut self, names: Vec<String>);
}

/// Tunnel rows shown directly in the main menu, above `disconnect_all`
struct TunnelRows {
    menu: Menu,
    disconnect_all: MenuItem,
    items: Vec<(String, CheckMenuItem)>,
    empty_item: Option<MenuItem>,
}

/// The macOS views on the menu, and the entries their buttons stand for
#[cfg(target_os = "macos")]
struct PanelRows {
    panel: Panel,
    traffic: MenuItem,
    retry: MenuItem,
    settings: MenuItem,
    helper: Option<MenuItem>,
    history: History,
}

/// Multi-tunnel domain menu managing the summary status line, one row per tunnel, and `Disconnect All` action
pub struct TunnelMenu {
    notifier: Arc<dyn Notifier>,
    controller: Box<dyn TunnelController>,

    status_entry: Option<MenuItem>,
    rows: Option<TunnelRows>,
    #[cfg(target_os = "macos")]
    panel: Option<PanelRows>,
    /// Look again whether this is the internal network
    recheck_home: bool,
    /// How the last connection the user started failed, kept until the next try
    failure: Option<(String, ConnectResult)>,
    /// The tunnel the header is about and whether its token was refused, which is where the settings window opens
    edit_target: Option<(String, bool)>,
    /// What is being done to the helper, during which no tunnel can start
    helper_busy: Option<&'static str>,

    active_names: BTreeSet<String>,
    /// Tunnels started by the user whose result was not reported yet
    pending: BTreeMap<String, Instant>,
    last_status: String,
    last_disconnect_enabled: bool,
    last_profile_names: Vec<String>,
    last_row_labels: BTreeMap<String, String>,
}

impl TunnelMenu {
    /// Creates a tunnel domain menu backed by `controller` and `notifier`
    pub fn new(controller: Box<dyn TunnelController>, notifier: Arc<dyn Notifier>) -> Self {
        Self {
            notifier,
            controller,
            status_entry: None,
            rows: None,
            #[cfg(target_os = "macos")]
            panel: None,
            recheck_home: true,
            failure: None,
            edit_target: None,
            helper_busy: None,
            active_names: BTreeSet::new(),
            pending: BTreeMap::new(),
            last_status: String::new(),
            last_disconnect_enabled: false,
            last_profile_names: Vec::new(),
            last_row_labels: BTreeMap::new(),
        }
    }

    /// Returns whether any tunnel is currently connected or starting up
    pub fn is_active(&self) -> bool {
        !self.active_names.is_empty() || !self.controller.launching_profiles().is_empty()
    }

    /// Mounts the top read-only summary status line
    pub fn mount_status(&mut self, menu: &Menu, msg: &Messages, daemon_status: DaemonStatus) -> Result<()> {
        let status_text = summary_status_text(msg, daemon_status, &[], None, TrafficSpeed::default());
        let status = MenuItem::new(&status_text, cfg!(target_os = "macos"), None);
        menu.append(&status).context("failed to append tunnel status item")?;

        self.last_status = status_text;
        self.status_entry = Some(status);
        Ok(())
    }

    /// Mounts the tunnel rows and the `Disconnect All` action entry
    pub fn mount_actions(&mut self, menu: &Menu, msg: &Messages, daemon_status: DaemonStatus) -> Result<()> {
        let disconnect_all = MenuItem::new(msg.menu_disconnect_all, false, None);

        menu.append(&disconnect_all).context("failed to append disconnect all item")?;

        self.last_disconnect_enabled = false;
        self.rows = Some(TunnelRows {
            menu: menu.clone(),
            disconnect_all,
            items: Vec::new(),
            empty_item: None,
        });
        let _ = self.sync(msg, daemon_status);
        Ok(())
    }

    /// Replaces the plain status line and tunnel rows of the complete `menu` with native views
    #[cfg(target_os = "macos")]
    pub fn attach_panel(&mut self, menu: &Menu, traffic: MenuItem, caption: &MenuItem, retry: MenuItem, settings: MenuItem, helper: Option<MenuItem>) {
        let Some(panel) = self.status_entry.as_ref().and_then(|status| Panel::new(menu, status, &traffic, caption)) else {
            log::warn!("cannot build the menu panel, showing plain rows");
            return;
        };
        panel.set_hidden(&retry, true);
        self.panel = Some(PanelRows {
            panel,
            traffic,
            retry,
            settings,
            helper,
            history: History::default(),
        });
    }

    /// Looks again whether this is the internal network, with the next `sync`
    pub fn recheck_home(&mut self) {
        self.recheck_home = true;
    }

    /// Shows what is being done to the helper, with the next `sync`
    pub const fn set_helper_busy(&mut self, busy: Option<&'static str>) {
        self.helper_busy = busy;
    }

    /// Returns the tunnel the settings window opens at, and whether at its token
    pub const fn edit_target(&self) -> Option<&(String, bool)> {
        self.edit_target.as_ref()
    }

    /// Remembers why a tunnel did not start, for the menu panel
    pub fn set_failed(&mut self, profile: &str, reason: &str) {
        self.failure = Some((profile.to_owned(), ConnectResult::Failed(reason.to_owned())));
        self.recheck_home = true;
    }

    /// Synchronizes summary status, per-tunnel rows, and returns bar-title state
    pub fn sync(&mut self, msg: &Messages, daemon_status: DaemonStatus) -> TunnelViewState {
        let mut results = Vec::new();
        for notice in self.controller.drain_session_notices() {
            if self.pending.remove(&notice.profile_name).is_some() {
                results.push((notice.profile_name, ConnectResult::Failed(notice.reason)));
                continue;
            }
            let body = msg.format_network_disconnected(&notice.profile_name, &msg.describe_failure(&notice.reason));
            self.notifier.notify(msg.notify_network_disconnected_title, &body);
        }

        let daemon_ready = daemon_status == DaemonStatus::Ready && self.helper_busy.is_none();
        if daemon_ready {
            results.extend(self.reconnect_after_update());
        }

        let profiles = self.controller.profiles();
        // Read first, so a tunnel that finishes launching in between still shows up in the sessions
        let launching = self.controller.launching_profiles();
        let sessions = self.controller.active_sessions();
        let settings = self.controller.settings();

        let active_sessions: BTreeMap<&str, &SessionStatus> = sessions.iter().map(|s| (s.profile_name.as_str(), s)).collect();
        self.active_names = sessions.iter().map(|s| s.profile_name.clone()).collect();

        let total_speed = aggregate_speed(sessions.iter().map(|s| s.speed));
        let active_count = sessions.len();
        if daemon_ready {
            self.controller.auto_connect(&self.active_names);
        }

        // Only the macOS panel explains why a tunnel is switched off at home
        let home = if cfg!(target_os = "macos") && daemon_ready {
            self.controller.home_profiles(std::mem::take(&mut self.recheck_home))
        } else {
            self.recheck_home = true;
            BTreeSet::new()
        };

        self.sync_rows(msg, &profiles, &active_sessions, &launching, &home, daemon_ready);
        self.set_disconnect_all_enabled(active_count > 0);

        self.pending.retain(|name, started| {
            let Some(session) = active_sessions.get(name.as_str()) else {
                // A failed launch is reported by its own event
                return launching.contains(name);
            };
            let result = connect_result(session, started.elapsed());
            let waiting = result.is_none();
            results.extend(result.map(|result| (name.clone(), result)));
            waiting
        });

        for (name, result) in &results {
            self.failure = (!matches!(result, ConnectResult::Connected(_))).then(|| (name.clone(), result.clone()));
        }
        #[cfg(target_os = "macos")]
        self.sync_panel(msg, daemon_status, &active_sessions, &launching, &home, settings.last_tunnel.as_deref());

        // The WebSocket tunnel may have failed before the direct endpoint answered
        let failed_reason = sessions.iter().filter(|s| !is_connected(s)).find_map(failure);

        let transport = if daemon_ready { active_transport(&sessions) } else { None };
        let status_text = summary_status_text(msg, daemon_status, &sessions, failed_reason, total_speed);
        self.set_status(status_text);

        let bar_speed = (active_count > 0 && settings.show_speed_in_bar).then(|| format_bar_speed(total_speed));

        TunnelViewState {
            active_count,
            transport,
            home: !home.is_empty(),
            bar_speed,
            connecting: !self.pending.is_empty(),
            results,
        }
    }

    /// Re-translates static labels when the resolved UI locale changes
    pub fn retranslate(&mut self, msg: &Messages, daemon_status: DaemonStatus) {
        if let Some(rows) = &self.rows {
            rows.disconnect_all.set_text(msg.menu_disconnect_all);
            if let Some(empty) = &rows.empty_item {
                empty.set_text(msg.menu_no_profiles);
            }
        }
        self.last_row_labels.clear();
        let _ = self.sync(msg, daemon_status);
    }

    /// Handles clicks on `Disconnect All` or any tunnel row
    pub fn on_click(&mut self, menu_id: &MenuId, daemon_status: DaemonStatus) -> Result<bool> {
        if let Some(rows) = &self.rows
            && menu_id == rows.disconnect_all.id()
        {
            self.pending.clear();
            self.failure = None;
            self.controller.disconnect_all()?;
            return Ok(true);
        }

        #[cfg(target_os = "macos")]
        let retry = if self.panel.as_ref().is_some_and(|rows| menu_id == rows.retry.id()) {
            self.focus_name(&self.controller.launching_profiles(), self.controller.settings().last_tunnel.as_deref())
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let retry: Option<String> = None;
        let retrying = retry.is_some();
        if let Some(target_name) = retry.or_else(|| self.find_clicked_profile(menu_id)) {
            self.failure = None;
            let running = self.active_names.contains(&target_name) || self.controller.launching_profiles().contains(&target_name);
            if !retrying && running {
                self.pending.remove(&target_name);
                self.controller.disconnect(&target_name)?;
                return Ok(true);
            }
            if daemon_status != DaemonStatus::Ready || self.helper_busy.is_some() {
                return Ok(true);
            }
            self.controller.connect(&target_name).inspect_err(|err| self.failure = Some((target_name.clone(), ConnectResult::Failed(format!("{err:#}")))))?;
            self.pending.insert(target_name, Instant::now());
            return Ok(true);
        }

        Ok(false)
    }

    /// Stops all active tunnel sessions before the app is replaced, which must not go on if that fails
    pub fn disconnect_for_update(&mut self) -> Result<()> {
        let running: BTreeSet<String> = self.active_names.iter().cloned().chain(self.controller.launching_profiles()).collect();
        if !running.is_empty() {
            self.controller.disconnect_all()?;
            self.controller.remember_running(running.into_iter().collect());
        }
        Ok(())
    }

    /// Connects the tunnels again that an update disconnected, and returns the ones that could not start
    fn reconnect_after_update(&mut self) -> Vec<(String, ConnectResult)> {
        let names = self.controller.settings().reconnect;
        if names.is_empty() {
            return Vec::new();
        }
        self.controller.remember_running(Vec::new());
        let profiles = self.controller.profiles();
        let mut failed = Vec::new();
        for name in names.into_iter().filter(|name| profiles.contains_key(name)) {
            log::info!("reconnecting tunnel after the update, profile={name}");
            match self.controller.connect(&name) {
                Ok(()) => {
                    self.pending.insert(name, Instant::now());
                }
                Err(err) => failed.push((name, ConnectResult::Failed(format!("{err:#}")))),
            }
        }
        failed
    }

    /// Stops all active tunnel sessions during application shutdown
    pub fn disconnect_if_connected(&mut self) {
        if self.is_active() {
            let _ = self.controller.disconnect_all();
        }
    }

    fn sync_rows(
        &mut self,
        msg: &Messages,
        profiles: &BTreeMap<String, TunnelProfile>,
        active_sessions: &BTreeMap<&str, &SessionStatus>,
        launching: &BTreeSet<String>,
        home: &BTreeSet<String>,
        daemon_ready: bool,
    ) {
        let Some(rows) = &mut self.rows else {
            return;
        };

        let names: Vec<String> = profiles.keys().cloned().collect();
        if names != self.last_profile_names || (rows.items.is_empty() && rows.empty_item.is_none()) {
            for (_, item) in rows.items.drain(..) {
                let _ = rows.menu.remove(&item);
            }
            if let Some(empty) = rows.empty_item.take() {
                let _ = rows.menu.remove(&empty);
            }
            self.last_row_labels.clear();
            let is_below = |item: &MenuItemKind| item.id() == rows.disconnect_all.id();
            let first = rows.menu.items().iter().position(is_below).unwrap_or_default();

            if names.is_empty() {
                let empty = MenuItem::new(msg.menu_no_profiles, false, None);
                let _ = rows.menu.insert(&empty, first);
                rows.empty_item = Some(empty);
            } else {
                for name in &names {
                    let Some(cfg) = profiles.get(name) else {
                        continue;
                    };
                    let session = active_sessions.get(name.as_str()).copied();
                    let is_launching = launching.contains(name);
                    let label = format_tunnel_row_label(name, cfg, session);
                    // A click on a launching tunnel cancels it
                    let enabled = session.is_some() || is_launching || (daemon_ready && !home.contains(name));
                    let item = CheckMenuItem::new(&label, enabled, session.is_some(), None);
                    let _ = rows.menu.insert(&item, first + rows.items.len());
                    self.last_row_labels.insert(name.clone(), label);
                    rows.items.push((name.clone(), item));
                }
            }
            self.last_profile_names = names;
            return;
        }

        for (name, item) in &rows.items {
            let Some(cfg) = profiles.get(name) else {
                continue;
            };
            let session = active_sessions.get(name.as_str()).copied();
            let is_launching = launching.contains(name);
            let label = format_tunnel_row_label(name, cfg, session);

            if self.last_row_labels.get(name).map(String::as_str) != Some(label.as_str()) {
                item.set_text(&label);
                self.last_row_labels.insert(name.clone(), label);
            }
            item.set_checked(session.is_some());
            item.set_enabled(session.is_some() || is_launching || (daemon_ready && !home.contains(name)));
        }
    }

    /// Returns the tunnel the header is about: a running one, else the one used last
    #[cfg(target_os = "macos")]
    fn focus_name(&self, launching: &BTreeSet<String>, last_used: Option<&str>) -> Option<String> {
        let running = || self.active_names.iter().chain(launching);
        let last_used = last_used.filter(|name| self.last_profile_names.iter().any(|other| other == name));
        let name = last_used.filter(|name| running().any(|other| other == name) || running().next().is_none());
        name.or_else(|| running().next().or(self.last_profile_names.first()).map(String::as_str)).map(str::to_owned)
    }

    #[cfg(target_os = "macos")]
    fn sync_panel(
        &mut self,
        msg: &Messages,
        daemon_status: DaemonStatus,
        active_sessions: &BTreeMap<&str, &SessionStatus>,
        launching: &BTreeSet<String>,
        home: &BTreeSet<String>,
        last_used: Option<&str>,
    ) {
        let name = self.focus_name(launching, last_used);
        let (Some(rows), Some(panel)) = (&self.rows, &mut self.panel) else {
            return;
        };
        let name = name.as_deref();
        let session = name.and_then(|name| active_sessions.get(name).copied());
        let is_focus = |other: &str| Some(other) == name;
        let focus = Focus {
            name,
            session,
            last_used: last_used == name,
            launching: launching.iter().any(|other| is_focus(other)),
            home: home.iter().any(|other| is_focus(other)),
            helper_busy: self.helper_busy,
            failure: self.failure.as_ref().filter(|(other, _)| is_focus(other)).map(|(_, result)| result),
        };
        let item = rows.items.iter().find(|(other, _)| is_focus(other)).map(|(_, item)| item as &dyn IsMenuItem);
        let views = &panel.panel;
        let header = panel_view::header(msg, daemon_status, focus);
        let refused = header.buttons.iter().any(|(action, _)| *action == Action::EditToken);
        self.edit_target = name.map(|name| (name.to_owned(), refused));
        views.set_header(header, item, |action| match action {
            Action::TryAgain => views.native(&panel.retry),
            Action::EditTunnel | Action::EditToken | Action::EditHome => views.native(&panel.settings),
            Action::Helper => panel.helper.as_ref().and_then(|helper| views.native(helper)),
        });

        let connected = session.filter(|session| is_connected(session));
        panel.history.record(connected, Instant::now());
        views.set_traffic(&panel.traffic, connected.map(|session| panel_view::traffic(msg, session, &panel.history)));

        views.set_caption(msg.panel().tunnels);
        views.set_tunnels(rows.items.iter().map(|(name, item)| {
            let session = active_sessions.get(name.as_str()).copied();
            let row = TunnelRow {
                name: name.clone(),
                note: panel_view::row_note(msg, session, launching.contains(name)),
                on: session.is_some_and(is_connected),
                enabled: item.is_enabled(),
            };
            (item as &dyn IsMenuItem, row)
        }));
        // The switch in the header covers a single tunnel
        views.set_hidden(&rows.disconnect_all, active_sessions.len() < 2);
    }

    fn find_clicked_profile(&self, menu_id: &MenuId) -> Option<String> {
        let rows = self.rows.as_ref()?;
        rows.items.iter().find(|(_, item)| item.id() == menu_id).map(|(name, _)| name.clone())
    }

    fn set_disconnect_all_enabled(&mut self, enabled: bool) {
        if self.last_disconnect_enabled != enabled {
            if let Some(rows) = &self.rows {
                rows.disconnect_all.set_enabled(enabled);
            }
            self.last_disconnect_enabled = enabled;
        }
    }

    fn set_status(&mut self, text: String) {
        if self.last_status != text {
            if let Some(entry) = &self.status_entry {
                entry.set_text(&text);
            }
            self.last_status = text;
        }
    }
}

fn summary_status_text(
    msg: &Messages,
    daemon_status: DaemonStatus,
    sessions: &[SessionStatus],
    failed_reason: Option<&str>,
    total_speed: TrafficSpeed,
) -> String {
    match daemon_status {
        DaemonStatus::NotInstalled => return msg.status_daemon_not_installed.to_string(),
        DaemonStatus::NotRunning => return format!("{}{}", msg.pick("Status: ", "状态: "), msg.panel().helper_stopped),
        DaemonStatus::Outdated | DaemonStatus::NeedsApproval => return msg.status_daemon_outdated.to_string(),
        DaemonStatus::Ready => {}
    }

    if let Some(err) = failed_reason {
        return msg.format_error(&msg.describe_failure(err));
    }

    let connected = connected_count(sessions);
    if connected == 0 {
        return sessions.first().map_or_else(|| msg.status_disconnected.to_string(), |s| msg.format_handshaking(s.wstunnel_enabled));
    }

    let speed_summary = format!("↑{} ↓{}", format_compact_rate(total_speed.tx_bps), format_compact_rate(total_speed.rx_bps));
    msg.format_multi_connected(connected, &speed_summary)
}

/// WireGuard drops a session 180 s after its last handshake, so an older one no longer proves a working tunnel
fn connected_count(sessions: &[SessionStatus]) -> usize {
    sessions.iter().filter(|s| is_connected(s)).count()
}

pub(super) fn is_connected(session: &SessionStatus) -> bool {
    session.last_handshake_secs.is_some_and(|secs| secs < 180)
}

pub(super) fn failure(session: &SessionStatus) -> Option<&str> {
    session.components.values().find_map(|c| match c {
        ComponentStatus::Failed(err) => Some(err.as_str()),
        _ => None,
    })
}

/// Returns how a connection started `elapsed` ago ended, or `None` while it is still open
fn connect_result(session: &SessionStatus, elapsed: Duration) -> Option<ConnectResult> {
    if is_connected(session) {
        let transport = if session.wstunnel_enabled { Transport::WebSocket } else { Transport::Udp };
        return Some(ConnectResult::Connected(transport));
    }
    if let Some(err) = failure(session) {
        return Some(ConnectResult::Failed(err.to_owned()));
    }
    (elapsed >= ANSWER_TIMEOUT).then_some(ConnectResult::NoAnswer)
}

/// Reports WebSocket when any connected tunnel uses it, as that is the slower path worth noticing
fn active_transport(sessions: &[SessionStatus]) -> Option<Transport> {
    sessions.iter().filter(|s| is_connected(s)).map(|s| if s.wstunnel_enabled { Transport::WebSocket } else { Transport::Udp }).max()
}

fn aggregate_speed(speeds: impl IntoIterator<Item = TrafficSpeed>) -> TrafficSpeed {
    speeds.into_iter().fold(TrafficSpeed::default(), |acc, s| TrafficSpeed {
        tx_bps: acc.tx_bps.saturating_add(s.tx_bps),
        rx_bps: acc.rx_bps.saturating_add(s.rx_bps),
    })
}

fn format_tunnel_row_label(name: &str, profile: &TunnelProfile, session: Option<&SessionStatus>) -> String {
    let ws = session.map_or(profile.wstunnel.enabled, |s| s.wstunnel_enabled);
    let mode = if ws { "WS" } else { "UDP" };
    let ip = session.map_or(profile.wireguard.address.as_str(), |s| s.tunnel_ip.as_str());

    if let Some(active) = session {
        return format!("{name}  ·  {mode} · {ip} · ↑{} ↓{}", format_compact_rate(active.speed.tx_bps), format_compact_rate(active.speed.rx_bps),);
    }

    format!("{name}  ·  {mode} · {ip}")
}

fn format_bar_speed(speed: TrafficSpeed) -> String {
    format!(" ↑{} ↓{}", format_compact_rate(speed.tx_bps), format_compact_rate(speed.rx_bps))
}

fn format_compact_rate(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bps as f64;
    if b >= GB {
        format!("{:.2}G", b / GB)
    } else if b >= MB {
        format!("{:.1}M", b / MB)
    } else if b >= KB {
        format!("{:.0}K", b / KB)
    } else {
        format!("{bps}B")
    }
}

#[cfg(test)]
mod tests {
    use wisp_helper_ctl::TunnelComponent;

    use super::*;

    #[test]
    fn test_connection_needs_a_recent_handshake() {
        let session = |last_handshake_secs, wstunnel_enabled| SessionStatus {
            tunnel_ip: String::new(),
            profile_name: String::new(),
            endpoint_display: String::new(),
            wstunnel_enabled,
            speed: TrafficSpeed::default(),
            tx_bytes: 0,
            rx_bytes: 0,
            last_handshake_secs,
            components: BTreeMap::new(),
        };
        assert_eq!(connected_count(&[session(None, false), session(Some(180), false)]), 0);
        assert_eq!(connected_count(&[session(None, false), session(Some(179), false)]), 1);
        assert_eq!(active_transport(&[session(Some(180), true)]), None);
        assert_eq!(active_transport(&[session(None, true), session(Some(5), false)]), Some(Transport::Udp));
        assert_eq!(active_transport(&[session(Some(5), true), session(Some(5), false)]), Some(Transport::WebSocket));

        let mut refused = session(None, true);
        assert_eq!(connect_result(&refused, Duration::from_secs(19)), None);
        assert_eq!(connect_result(&refused, ANSWER_TIMEOUT), Some(ConnectResult::NoAnswer));
        refused.components.insert(TunnelComponent::Wstunnel, ComponentStatus::Failed("403".into()));
        assert_eq!(connect_result(&refused, Duration::ZERO), Some(ConnectResult::Failed("403".into())));
        // Failover: the direct endpoint answered after all
        refused.last_handshake_secs = Some(1);
        refused.wstunnel_enabled = false;
        assert_eq!(connect_result(&refused, Duration::ZERO), Some(ConnectResult::Connected(Transport::Udp)));
    }

    #[test]
    fn test_format_compact_and_aggregate_rates() {
        assert_eq!(format_compact_rate(512), "512B");
        assert_eq!(format_compact_rate(4096), "4K");
        assert_eq!(
            format_bar_speed(TrafficSpeed {
                tx_bps: 2048,
                rx_bps: 1024 * 1024
            }),
            " ↑2K ↓1.0M"
        );

        let speeds = [TrafficSpeed { tx_bps: 100, rx_bps: 200 }, TrafficSpeed { tx_bps: 50, rx_bps: 300 }];
        assert_eq!(aggregate_speed(speeds), TrafficSpeed { tx_bps: 150, rx_bps: 500 });
    }
}

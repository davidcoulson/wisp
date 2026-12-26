//! What the macOS menu panel shows, worked out without any macOS types

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use wisp_helper_ctl::{DaemonStatus, SessionStatus};

use super::Transport;
use super::tunnel::{ConnectResult, failure, is_connected};
use crate::ui::i18n::Messages;

/// The graph covers the last minute at one sample per second
const HISTORY_LEN: usize = 60;
/// Slightly shorter than the poll interval, so that a poll never skips a sample
const SAMPLE_INTERVAL: Duration = Duration::from_millis(900);

/// Symbol in the disc of the header
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Off,
    On,
    Home,
    Warning,
}

/// What a button in the header does
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    TryAgain,
    EditTunnel,
    /// Like `EditTunnel`, for a server that refused the token
    EditToken,
    Helper,
    /// Opens the settings window at the tunnel whose home network this is
    EditHome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderView {
    pub mark: Mark,
    pub title: &'static str,
    pub subtitle: String,
    /// State of the connect switch, `None` hides it
    pub switch: Option<bool>,
    pub switch_label: &'static str,
    pub buttons: Vec<(Action, &'static str)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficView {
    /// Download and upload, each with its caption
    pub speeds: [(&'static str, String); 2],
    pub history: Vec<u64>,
    pub details: [(&'static str, String); 5],
}

/// The tunnel the header is about
#[derive(Debug, Clone, Copy, Default)]
pub struct Focus<'a> {
    pub name: Option<&'a str>,
    /// Whether the user connected it last
    pub last_used: bool,
    pub session: Option<&'a SessionStatus>,
    pub launching: bool,
    pub home: bool,
    /// How the last connection the user started failed
    pub failure: Option<&'a ConnectResult>,
    /// What is being done to the helper, which comes before everything else
    pub helper_busy: Option<&'static str>,
}

pub fn header(msg: &Messages, daemon: DaemonStatus, focus: Focus) -> HeaderView {
    let text = msg.panel();
    let view = |mark, title, subtitle: String, switch, buttons| HeaderView {
        mark,
        title,
        subtitle,
        switch,
        switch_label: text.connect_switch,
        buttons,
    };
    if let Some(busy) = focus.helper_busy {
        return view(Mark::Off, busy, text.helper_hint.into(), None, Vec::new());
    }
    match daemon {
        DaemonStatus::NotInstalled => return view(Mark::Warning, text.helper_missing, text.helper_hint.into(), None, vec![(Action::Helper, text.install)]),
        DaemonStatus::Outdated => return view(Mark::Warning, text.helper_outdated, text.helper_hint.into(), None, vec![(Action::Helper, text.update)]),
        DaemonStatus::NotRunning => return view(Mark::Warning, text.helper_stopped, text.helper_hint.into(), None, vec![(Action::Helper, text.restart)]),
        DaemonStatus::NeedsApproval => {
            let (title, _, button) = msg.approval();
            return view(Mark::Warning, title, text.approval_hint.into(), None, vec![(Action::Helper, button)]);
        }
        DaemonStatus::Ready => {}
    }
    let Some(name) = focus.name else {
        return view(Mark::Off, text.not_connected, text.no_tunnels.into(), None, vec![(Action::EditTunnel, text.settings)]);
    };
    if let Some(session) = focus.session
        && is_connected(session)
    {
        return view(Mark::On, text.connected, text.over.replace("{}", name) + transport(session).label(), Some(true), Vec::new());
    }
    if focus.launching {
        return view(Mark::Off, msg.connecting(), name.into(), Some(true), Vec::new());
    }

    let reason = focus.session.and_then(failure).or(match focus.failure {
        Some(ConnectResult::Failed(reason)) => Some(reason),
        _ => None,
    });
    if let Some(reason) = reason.filter(|_| !focus.home) {
        let refused = ["401", "403"].iter().any(|code| reason.contains(&format!("Invalid status code: {code}")));
        let edit = if refused {
            (Action::EditToken, text.edit_token)
        } else {
            (Action::EditTunnel, text.edit_tunnel)
        };
        // A refused session keeps trying, so it must be possible to switch it off
        let switch = focus.session.map(|_| true);
        let buttons = vec![(Action::TryAgain, text.try_again), edit];
        return view(Mark::Warning, text.failed, first_sentence(&msg.describe_failure(reason)).into(), switch, buttons);
    }
    if let Some(session) = focus.session {
        let subtitle = if focus.failure == Some(&ConnectResult::NoAnswer) {
            text.no_answer.into()
        } else {
            text.trying.replace("{}", name) + transport(session).label()
        };
        return view(Mark::Off, msg.connecting(), subtitle, Some(true), Vec::new());
    }
    if focus.home {
        return view(Mark::Home, text.home, text.home_hint.into(), None, vec![(Action::EditHome, text.edit_home)]);
    }
    let subtitle = if focus.last_used { text.last_used.replace("{}", name) } else { name.into() };
    view(Mark::Off, text.not_connected, subtitle, Some(false), Vec::new())
}

pub fn traffic(msg: &Messages, session: &SessionStatus, history: &History) -> TrafficView {
    let text = msg.panel();
    // The helper reports "UDP (host:port)"
    let server = session.endpoint_display.split_once('(').map_or(session.endpoint_display.as_str(), |(_, rest)| rest.trim_end_matches(')'));
    let handshake = session.last_handshake_secs.unwrap_or_default();
    TrafficView {
        speeds: [
            (text.download, format!("{}/s", format_bytes(session.speed.rx_bps))),
            (text.upload, format!("{}/s", format_bytes(session.speed.tx_bps))),
        ],
        history: history.samples.iter().copied().collect(),
        details: [
            (text.address, session.tunnel_ip.clone()),
            (text.server, server.to_owned()),
            (text.received, format_bytes(session.rx_bytes)),
            (text.sent, format_bytes(session.tx_bytes)),
            (text.handshake, text.seconds_ago.replace("{}", &handshake.to_string())),
        ],
    }
}

/// Short state shown at the end of a tunnel row
pub fn row_note(msg: &Messages, session: Option<&SessionStatus>, launching: bool) -> &'static str {
    match session {
        Some(session) if is_connected(session) => msg.panel().connected,
        Some(session) if failure(session).is_some() => msg.panel().failed,
        None if !launching => "",
        _ => msg.connecting(),
    }
}

/// Download speeds of the tunnel in the header, oldest first
#[derive(Default)]
pub struct History {
    name: String,
    samples: VecDeque<u64>,
    last: Option<Instant>,
}

impl History {
    pub fn record(&mut self, session: Option<&SessionStatus>, now: Instant) {
        let Some(session) = session else {
            *self = Self::default();
            return;
        };
        if self.name != session.profile_name {
            *self = Self {
                name: session.profile_name.clone(),
                ..Self::default()
            };
        }
        // Clicks and events refresh the menu in between the polls
        if self.last.is_some_and(|last| now.duration_since(last) < SAMPLE_INTERVAL) {
            return;
        }
        self.last = Some(now);
        if self.samples.len() == HISTORY_LEN {
            self.samples.pop_front();
        }
        self.samples.push_back(session.speed.rx_bps);
    }
}

fn transport(session: &SessionStatus) -> Transport {
    if session.wstunnel_enabled { Transport::WebSocket } else { Transport::Udp }
}

fn first_sentence(text: &str) -> &str {
    let end = text.find(". ").map(|at| at + 1).or_else(|| text.find('。').map(|at| at + '。'.len_utf8()));
    end.map_or(text, |end| &text[..end])
}

fn format_bytes(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    let decimals = match unit {
        "B" | "KB" => 0,
        "MB" if value < 100.0 => 1,
        "MB" => 0,
        _ => 2,
    };
    format!("{value:.decimals$} {unit}")
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeMap;

    use wisp_helper_ctl::{ComponentStatus, TrafficSpeed, TunnelComponent};

    use super::*;
    use crate::ui::i18n::Locale;

    pub fn session(last_handshake_secs: Option<u64>, wstunnel_enabled: bool) -> SessionStatus {
        SessionStatus {
            tunnel_ip: String::from("10.0.0.2"),
            profile_name: String::from("Home"),
            endpoint_display: String::from("UDP (vpn.example.com:51820)"),
            wstunnel_enabled,
            speed: TrafficSpeed {
                tx_bps: 640 * 1024,
                rx_bps: 8_808_038,
            },
            tx_bytes: 214 << 20,
            rx_bytes: 1_954_210_120,
            last_handshake_secs,
            components: BTreeMap::new(),
        }
    }

    #[test]
    fn test_header_follows_the_tunnel() {
        let msg = Locale::En.messages();
        let show = |focus| {
            let view = header(msg, DaemonStatus::Ready, focus);
            (view.mark, view.title, view.subtitle, view.switch, view.buttons.len())
        };
        let off = Focus {
            name: Some("Home"),
            last_used: true,
            ..Focus::default()
        };
        assert_eq!(show(off), (Mark::Off, "Not connected", "Last used: Home".into(), Some(false), 0));
        assert_eq!(show(Focus { home: true, ..off }), (Mark::Home, "On your home network", "No tunnel needed here".into(), None, 1));
        assert_eq!(show(Focus { launching: true, ..off }), (Mark::Off, "Connecting…", "Home".into(), Some(true), 0));

        let (waiting, connected, ws) = (session(None, false), session(Some(41), false), session(Some(41), true));
        let with = |session| Focus { session: Some(session), ..off };
        assert_eq!(show(with(&waiting)), (Mark::Off, "Connecting…", "Home, trying UDP".into(), Some(true), 0));
        assert_eq!(show(with(&connected)), (Mark::On, "Connected", "Home over UDP".into(), Some(true), 0));
        assert_eq!(show(with(&ws)).2, "Home over WebSocket");
        let silent = Focus {
            failure: Some(&ConnectResult::NoAnswer),
            ..with(&waiting)
        };
        assert_eq!(show(silent).2, "No answer yet, still trying");

        // The tunnel ended, so there is nothing to switch off, unlike a refused session that keeps trying
        let refusal = "Invalid status code: 403";
        let failed = ConnectResult::Failed(refusal.into());
        let ended = Focus { failure: Some(&failed), ..off };
        let text = "The server refused the access token (HTTP 403).";
        assert_eq!(show(ended), (Mark::Warning, "Couldn’t connect", text.into(), None, 2));
        assert_eq!(header(msg, DaemonStatus::Ready, ended).buttons[1].1, "Edit Token…");
        assert_eq!(show(Focus { home: true, ..ended }).0, Mark::Home);
        let mut refused = session(None, true);
        refused.components.insert(TunnelComponent::Wstunnel, ComponentStatus::Failed(refusal.into()));
        assert_eq!(show(with(&refused)), (Mark::Warning, "Couldn’t connect", text.into(), Some(true), 2));

        let notes = [
            row_note(msg, None, false),
            row_note(msg, None, true),
            row_note(msg, Some(&waiting), false),
            row_note(msg, Some(&connected), false),
        ];
        assert_eq!(notes, ["", "Connecting…", "Connecting…", "Connected"]);
        assert_eq!(row_note(msg, Some(&refused), false), "Couldn’t connect");

        assert_eq!(show(Focus::default()).2, "Add a tunnel in the settings");
        assert_eq!(header(msg, DaemonStatus::Outdated, with(&connected)).title, "Helper needs an update");
        let waiting = header(msg, DaemonStatus::NeedsApproval, with(&connected));
        assert_eq!((waiting.title, waiting.buttons[0].1), ("Allow the Wisp helper", "Open System Settings…"));
        let stopped = header(msg, DaemonStatus::NotRunning, with(&connected));
        assert_eq!((stopped.title, stopped.buttons[0].1), ("The helper is not running", "Restart Helper"));
        let busy = Focus {
            helper_busy: Some("Updating the helper…"),
            ..with(&connected)
        };
        assert_eq!(header(msg, DaemonStatus::Outdated, busy).title, "Updating the helper…");
        assert!(header(msg, DaemonStatus::Outdated, busy).buttons.is_empty());
    }

    #[test]
    fn test_traffic_card_texts_and_history() {
        let msg = Locale::En.messages();
        let session = session(Some(41), false);
        let start = Instant::now();
        let mut history = History::default();
        for second in 0..70 {
            history.record(Some(&session), start + Duration::from_secs(second));
            history.record(Some(&session), start + Duration::from_millis(second * 1000 + 100));
        }
        let view = traffic(msg, &session, &history);
        assert_eq!(view.history.len(), HISTORY_LEN);
        assert_eq!(view.speeds, [("↓ Download", "8.4 MB/s".into()), ("↑ Upload", "640 KB/s".into())]);
        let details = view.details.map(|(_, value)| value);
        assert_eq!(details, ["10.0.0.2", "vpn.example.com:51820", "1.82 GB", "214 MB", "41 s ago"]);
        history.record(None, start);
        assert!(traffic(msg, &session, &history).history.is_empty());
    }
}

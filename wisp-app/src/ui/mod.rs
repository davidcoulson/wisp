//! Presentation layer defining all inbound domain controller traits and cross-platform UI views without depending on `system`, `storage`, or `winit`

pub mod i18n;
pub mod menu;
pub mod settings_window;

use std::sync::Arc;

/// Standalone settings window variant opened from the status bar menu
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsPage {
    /// Multi-tunnel manager window (WireGuard profiles and per-profile WebSocket settings)
    Tunnels,
    /// Compact general preferences window (language and status bar speed toggle)
    General,
    /// Helper, logs and version
    Advanced,
}

/// What the menu bar app asks of a settings window that runs, one line each on its standard input
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowRequest {
    /// Come to the front on `page`, at the tunnel named and its WebSocket section if the flag is set
    Show { page: SettingsPage, tunnel: Option<(String, bool)> },
    /// Close, after asking about unsaved edits
    Close,
    /// The update check the window asked for has ended
    UpdateChecked,
}

impl WindowRequest {
    pub fn to_line(&self) -> String {
        match self {
            Self::Close => "close".to_owned(),
            Self::UpdateChecked => "update-checked".to_owned(),
            Self::Show { page, tunnel } => {
                let page = match page {
                    SettingsPage::Tunnels => "tunnels",
                    SettingsPage::General => "general",
                    SettingsPage::Advanced => "advanced",
                };
                // The name comes last, since it may hold spaces
                tunnel.as_ref().map_or_else(|| format!("show {page}"), |(name, websocket)| format!("show {page} {} {name}", u8::from(*websocket)))
            }
        }
    }

    pub fn parse(line: &str) -> Option<Self> {
        let mut parts = line.splitn(4, ' ');
        match parts.next()? {
            "close" => Some(Self::Close),
            "update-checked" => Some(Self::UpdateChecked),
            "show" => {
                let page = match parts.next()? {
                    "tunnels" => SettingsPage::Tunnels,
                    "general" => SettingsPage::General,
                    "advanced" => SettingsPage::Advanced,
                    _ => return None,
                };
                let tunnel = parts.next().zip(parts.next()).map(|(websocket, name)| (name.to_owned(), websocket == "1"));
                Some(Self::Show { page, tunnel })
            }
            _ => None,
        }
    }
}

/// Custom wake-up event driving the resident status bar event loop
#[derive(Debug, Clone)]
pub enum AppEvent {
    /// Status bar menu item clicked
    MenuClicked(tray_icon::menu::MenuId),
    /// Status bar menu is about to open
    MenuOpened,
    /// Async tunnel or daemon state transition completed
    StateChanged,
    /// The settings subprocess persisted changes, or exited after doing so
    SettingsSaved,
    /// Settings subprocess closed without saving (profiles on disk may still have changed via import/delete)
    SettingsClosed,
    /// Async tunnel session start failed with a user-facing reason
    /// `quiet` for a start nobody asked for just now, which is shown in the menu and not in a dialog
    TunnelStartFailed { profile: String, reason: String, quiet: bool },
    /// The helper was installed (`true`) or removed (`false`), or could not be; the error keeps its type, since a cancelled prompt is no failure
    HelperChanged { install: bool, result: Result<(), Arc<anyhow::Error>> },
    /// The settings window asks to look for a newer release
    CheckForUpdates,
    /// A look for a newer release ended; `manual` when the user asked for it
    UpdateChecked { manual: bool, newer: Result<Option<String>, String> },
    /// An update was downloaded and verified, or could not be
    UpdateStaged(Result<(), String>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_window_request_survives_its_line() {
        for request in [
            WindowRequest::Close,
            WindowRequest::UpdateChecked,
            WindowRequest::Show {
                page: SettingsPage::General,
                tunnel: None,
            },
            WindowRequest::Show {
                page: SettingsPage::Tunnels,
                tunnel: Some(("home office".to_owned(), true)),
            },
        ] {
            assert_eq!(WindowRequest::parse(&request.to_line()), Some(request));
        }
        assert_eq!(WindowRequest::parse("show nowhere"), None);
    }
}

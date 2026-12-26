//! Status bar menu orchestrator aggregating domain menu modules and the native status icon

mod daemon;
mod icon;
mod log;
mod tunnel;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rfd::{MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use tray_icon::menu::{Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use wisp_helper_ctl::DaemonStatus;

use crate::config::Language;
use crate::ui::SettingsPage;
use crate::ui::i18n::{Locale, Messages};

pub use self::daemon::{DaemonController, DaemonMenu};
pub use self::icon::{StatusIcon, Transport};
pub use self::log::{LogController, LogKind, LogMenu};
pub use self::tunnel::{ConnectResult, TunnelController, TunnelMenu};

const APP_VERSION_LABEL: &str = concat!("Wisp v", env!("CARGO_PKG_VERSION"));
const ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(1000);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(2500);
/// How long the menu bar shows that a tunnel connected
const CONFIRMATION_TIME: Duration = Duration::from_secs(5);
/// After a login the helper may start later than the app
const HELPER_START_TIME: Duration = Duration::from_secs(4);

/// Outbound port for delivering non-blocking desktop notifications
pub trait Notifier: Send + Sync {
    /// Enqueues a desktop notification with `title` and `body`
    fn notify(&self, title: &str, body: &str);
}

/// Outbound port for opening and closing the standalone settings window subprocess
pub trait SettingsWindowOpener {
    /// Opens the requested settings window page
    fn open_settings(&self, page: SettingsPage) -> Result<()>;
    /// Terminates any running settings window subprocess during application shutdown
    fn close(&self);
}

/// Inbound port providing the persisted UI language preference
pub trait LanguageController {
    /// Returns the currently configured UI language preference
    fn current_language(&self) -> Language;
}

/// Top-level status bar menu orchestrating the domain menus and [`StatusIcon`]
pub struct MenuBar {
    log: LogMenu,
    daemon: DaemonMenu,
    tunnel: TunnelMenu,

    language: Box<dyn LanguageController>,
    notifier: Arc<dyn Notifier>,
    settings_opener: Box<dyn SettingsWindowOpener>,

    msg: &'static Messages,
    icon: StatusIcon,
    last_locale: Locale,
    /// Shown next to the icon until the given time
    confirmation: Option<(String, Instant)>,
    /// When to offer a missing or outdated helper, once after the launch
    helper_offer_at: Option<Instant>,
    quit_entry: MenuItem,
    settings_submenu: Submenu,
    tunnel_settings_entry: MenuItem,
    general_settings_entry: MenuItem,
}

impl MenuBar {
    /// Builds the initial status bar menu and attaches it to the native status icon
    pub fn new(
        mut tunnel: TunnelMenu,
        mut daemon: DaemonMenu,
        mut log: LogMenu,
        language: Box<dyn LanguageController>,
        settings_opener: Box<dyn SettingsWindowOpener>,
        notifier: Arc<dyn Notifier>,
    ) -> Result<Self> {
        let locale = Locale::resolve(language.current_language());
        let msg = locale.messages();
        let daemon_status = daemon.status();

        let menu = Menu::new();
        tunnel.mount_status(&menu, msg, daemon_status)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        tunnel.mount_actions(&menu, msg, daemon_status)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        let settings_submenu = Submenu::new(msg.menu_settings, true);
        let tunnel_settings_entry = MenuItem::new(msg.menu_tunnel_settings, true, None);
        let general_settings_entry = MenuItem::new(msg.menu_general_settings, true, None);
        settings_submenu.append(&general_settings_entry).context("failed to append general settings menu item")?;
        settings_submenu.append(&tunnel_settings_entry).context("failed to append tunnel settings menu item")?;
        menu.append(&settings_submenu).context("failed to append settings submenu")?;
        log.mount(&menu, msg)?;
        daemon.mount(&menu, msg)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        let version_entry = MenuItem::new(APP_VERSION_LABEL, false, None);
        let quit_entry = MenuItem::new(msg.menu_quit, true, None);
        menu.append(&version_entry).context("failed to append version menu item")?;
        menu.append(&quit_entry).context("failed to append quit menu item")?;

        let icon = StatusIcon::new(menu, msg.tooltip)?;

        Ok(Self {
            log,
            msg,
            icon,
            daemon,
            tunnel,
            language,
            notifier,
            quit_entry,
            settings_opener,
            settings_submenu,
            tunnel_settings_entry,
            general_settings_entry,
            last_locale: locale,
            confirmation: None,
            helper_offer_at: Some(Instant::now() + HELPER_START_TIME),
        })
    }

    /// Returns the recommended next poll interval based on active tunnel state
    pub fn poll_interval(&self) -> Duration {
        if self.tunnel.is_active() { ACTIVE_POLL_INTERVAL } else { IDLE_POLL_INTERVAL }
    }

    /// Handles a menu click event; returns `true` when the user requested application exit
    pub fn on_click(&mut self, menu_id: &MenuId) -> bool {
        if menu_id == self.quit_entry.id() {
            ::log::info!("quit requested from status menu");
            return true;
        }

        if menu_id == self.tunnel_settings_entry.id() {
            if let Err(err) = self.settings_opener.open_settings(SettingsPage::Tunnels) {
                ::log::warn!("failed to open tunnel settings window: {err:#}");
                show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
            }
            return false;
        }

        if menu_id == self.general_settings_entry.id() {
            if let Err(err) = self.settings_opener.open_settings(SettingsPage::General) {
                ::log::warn!("failed to open general settings window: {err:#}");
                show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
            }
            return false;
        }

        if let Err(err) = self.dispatch_domain_click(menu_id) {
            ::log::warn!("menu action failed: {err:#}");
            show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
        }

        self.refresh();
        false
    }

    /// Synchronizes language, daemon status, tunnel metrics, and tray icon state
    pub fn refresh(&mut self) {
        let next_locale = Locale::resolve(self.language.current_language());
        let daemon_status = self.daemon.sync(self.msg);

        if next_locale != self.last_locale {
            self.last_locale = next_locale;
            self.msg = next_locale.messages();
            self.retranslate(daemon_status);
        }

        let tunnel_state = self.tunnel.sync(self.msg, daemon_status);
        if let Err(err) = self.icon.set_transport(tunnel_state.transport) {
            ::log::warn!("{err:#}");
        }

        if StatusIcon::supports_bar_title() {
            for (_, result) in &tunnel_state.results {
                if let ConnectResult::Connected(transport) = result {
                    self.confirmation = Some((format!(" {}", self.msg.format_confirmation(transport.label())), Instant::now() + CONFIRMATION_TIME));
                }
            }
            self.confirmation.take_if(|(_, until)| Instant::now() >= *until);
            let connecting = tunnel_state.connecting.then(|| format!(" {}", self.msg.connecting()));
            let confirmation = self.confirmation.as_ref().map(|(text, _)| text.clone());
            self.icon.set_title(&connecting.or(confirmation).or_else(|| tunnel_state.bar_speed.clone()).unwrap_or_default());
            self.icon.set_tooltip(match tunnel_state.transport {
                Some(Transport::Udp) => "Wisp · UDP",
                Some(Transport::WebSocket) => "Wisp · WebSocket",
                None => self.msg.tooltip,
            });
        } else if let Some(speed) = tunnel_state.bar_speed {
            self.icon.set_tooltip(&format!("Wisp ·{}", speed));
        } else {
            self.icon.set_tooltip(self.msg.tooltip);
        }

        self.report_results(tunnel_state.results);
        self.offer_helper(daemon_status);
    }

    /// Confirms with a notification, but explains a failure in a dialog, since notifications are easily missed or silenced
    fn report_results(&self, results: Vec<(String, ConnectResult)>) {
        for (name, result) in results {
            let reason = match result {
                ConnectResult::Connected(transport) => {
                    self.notifier.notify(&name, &self.msg.format_confirmation(transport.label()));
                    continue;
                }
                ConnectResult::Failed(err) => {
                    ::log::warn!("tunnel did not connect, profile={name}, err={err}");
                    self.msg.describe_failure(&err)
                }
                ConnectResult::NoAnswer => {
                    ::log::warn!("tunnel did not connect, profile={name}, err=no answer");
                    self.msg.no_answer().to_owned()
                }
            };
            show_info_alert(&self.msg.format_not_connected(&name), &reason);
        }
    }

    fn offer_helper(&mut self, status: DaemonStatus) {
        if status == DaemonStatus::Ready {
            self.helper_offer_at = None;
        }
        if self.helper_offer_at.take_if(|at| Instant::now() >= *at).is_none() {
            return;
        }
        let (title, body) = self.msg.helper_offer(status == DaemonStatus::Outdated);
        let answer = message_dialog().set_title(title).set_description(body).set_buttons(MessageButtons::OkCancel).show();
        if answer != MessageDialogResult::Ok {
            return;
        }
        if let Err(err) = self.daemon.install(self.msg) {
            ::log::warn!("helper installation failed: {err:#}");
            show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
        }
    }

    /// Refreshes the menu state and explains why a tunnel started by the user or a settings change could not start
    pub fn report_connect_failed(&mut self, profile: &str, reason: &str) {
        self.refresh();
        show_info_alert(&self.msg.format_not_connected(profile), &self.msg.describe_failure(reason));
    }

    /// Closes any open settings subprocess and disconnects all active tunnels before exit
    pub fn shutdown(&mut self) {
        self.settings_opener.close();
        self.tunnel.disconnect_if_connected();
    }

    fn dispatch_domain_click(&mut self, menu_id: &MenuId) -> Result<()> {
        let daemon_status = self.daemon.status();
        if self.tunnel.on_click(menu_id, daemon_status)? {
            return Ok(());
        }
        if self.daemon.on_click(menu_id, self.msg)? {
            return Ok(());
        }
        let _ = self.log.on_click(menu_id, self.msg)?;
        Ok(())
    }

    fn retranslate(&mut self, daemon_status: DaemonStatus) {
        self.settings_submenu.set_text(self.msg.menu_settings);
        self.tunnel_settings_entry.set_text(self.msg.menu_tunnel_settings);
        self.general_settings_entry.set_text(self.msg.menu_general_settings);
        self.quit_entry.set_text(self.msg.menu_quit);
        self.tunnel.retranslate(self.msg, daemon_status);
        self.daemon.retranslate(self.msg);
        self.log.retranslate(self.msg);
    }
}

/// Starts a dialog and brings the app to the front, since an app without a Dock icon could open it behind other windows
fn message_dialog() -> MessageDialog {
    #[cfg(target_os = "macos")]
    if let Some(mtm) = objc2::MainThreadMarker::new() {
        #[allow(deprecated)]
        objc2_app_kit::NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
    }
    MessageDialog::new()
}

fn show_info_alert(title: &str, body: &str) {
    message_dialog().set_level(MessageLevel::Info).set_title(title).set_description(body).set_buttons(MessageButtons::Ok).show();
}

fn show_error_alert(title: &str, body: &str) {
    message_dialog().set_level(MessageLevel::Error).set_title(title).set_description(body).set_buttons(MessageButtons::Ok).show();
}

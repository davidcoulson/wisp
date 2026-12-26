//! Status bar menu orchestrator aggregating domain menu modules and the native status icon

mod daemon;
mod icon;
mod log;
#[cfg(target_os = "macos")]
pub mod panel;
#[cfg(any(target_os = "macos", test))]
pub mod panel_view;
mod tunnel;
mod update;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rfd::{MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use tray_icon::menu::accelerator::{Accelerator, Code, Modifiers};
use tray_icon::menu::{Menu, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use wisp_helper_ctl::DaemonStatus;

use crate::config::Language;
use crate::ui::SettingsPage;
use crate::ui::i18n::{Locale, Messages};

pub use self::daemon::{DaemonController, DaemonMenu};
pub use self::icon::{StatusIcon, Transport};
pub use self::log::{LogController, LogKind, LogMenu};
pub use self::tunnel::{ConnectResult, TunnelController, TunnelMenu};
pub use self::update::{UpdateController, UpdateMenu};

const APP_VERSION_LABEL: &str = concat!("Wisp v", env!("CARGO_PKG_VERSION"));
const ACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(1000);
const DEFERRED_POLL_INTERVAL: Duration = Duration::from_millis(100);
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
    /// Opens the settings window on `page`, or brings the open one to the front; `tunnel` is the tunnel to show and whether to show its WebSocket section
    fn open_settings(&self, page: SettingsPage, tunnel: Option<&(String, bool)>) -> Result<()>;
    /// Asks a running settings window to close during application shutdown
    fn close(&self);
    /// Tells a running settings window that the update check it asked for has ended
    fn update_checked(&self);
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
    /// Only where Wisp can update itself
    update: Option<UpdateMenu>,

    language: Box<dyn LanguageController>,
    notifier: Arc<dyn Notifier>,
    settings_opener: Box<dyn SettingsWindowOpener>,

    msg: &'static Messages,
    icon: StatusIcon,
    last_locale: Locale,
    /// Shown next to the icon until the given time
    confirmation: Option<(String, Instant)>,
    /// A helper install (`true`) or removal that waits for the menu to close, because the open menu keeps the keyboard from its dialogs
    deferred_helper: Option<bool>,
    /// When to offer a missing or outdated helper, once after the launch
    helper_offer_at: Option<Instant>,
    quit_entry: MenuItem,
    settings_submenu: Submenu,
    tunnel_settings_entry: MenuItem,
}

impl MenuBar {
    /// Builds the initial status bar menu and attaches it to the native status icon
    pub fn new(
        mut tunnel: TunnelMenu,
        mut daemon: DaemonMenu,
        mut log: LogMenu,
        mut update: Option<UpdateMenu>,
        language: Box<dyn LanguageController>,
        settings_opener: Box<dyn SettingsWindowOpener>,
        notifier: Arc<dyn Notifier>,
    ) -> Result<Self> {
        let locale = Locale::resolve(language.current_language());
        let msg = locale.messages();
        let daemon_status = daemon.status();

        let menu = Menu::new();
        tunnel.mount_status(&menu, msg, daemon_status)?;
        #[cfg(target_os = "macos")]
        let traffic_entry = MenuItem::new("", true, None);
        #[cfg(target_os = "macos")]
        menu.append(&traffic_entry).context("failed to append traffic menu item")?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        #[cfg(target_os = "macos")]
        let caption_entry = MenuItem::new(msg.panel().tunnels, false, None);
        #[cfg(target_os = "macos")]
        menu.append(&caption_entry).context("failed to append caption menu item")?;
        tunnel.mount_actions(&menu, msg, daemon_status)?;
        menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;

        let settings_submenu = Submenu::new(settings_title(msg), true);
        let tunnel_settings_entry = MenuItem::new(tunnel_settings_title(msg), true, command_key(Code::Comma));
        let version_entry = MenuItem::new(APP_VERSION_LABEL, false, None);
        let quit_entry = MenuItem::new(msg.menu_quit, true, command_key(Code::KeyQ));

        // The panel keeps everything that is rarely used in the submenu
        #[cfg(target_os = "macos")]
        {
            menu.append(&tunnel_settings_entry).context("failed to append tunnel settings menu item")?;
            log.mount(|item| settings_submenu.append(item), msg)?;
            daemon.mount(|item| settings_submenu.append(item), msg)?;
            if let Some(update) = &mut update {
                update.mount(|item| settings_submenu.append(item), msg)?;
            }
            settings_submenu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;
            settings_submenu.append(&version_entry).context("failed to append version menu item")?;
            menu.append(&settings_submenu).context("failed to append settings submenu")?;
            let retry_entry = MenuItem::new(msg.panel().try_again, true, None);
            menu.append(&retry_entry).context("failed to append retry menu item")?;
            menu.append(&quit_entry).context("failed to append quit menu item")?;
            tunnel.attach_panel(&menu, traffic_entry, &caption_entry, retry_entry, tunnel_settings_entry.clone(), daemon.entry());
            let _ = tunnel.sync(msg, daemon_status);
        }
        #[cfg(not(target_os = "macos"))]
        {
            settings_submenu.append(&tunnel_settings_entry).context("failed to append tunnel settings menu item")?;
            menu.append(&settings_submenu).context("failed to append settings submenu")?;
            log.mount(|item| menu.append(item), msg)?;
            daemon.mount(|item| menu.append(item), msg)?;
            if let Some(update) = &mut update {
                update.mount(|item| menu.append(item), msg)?;
            }
            menu.append(&PredefinedMenuItem::separator()).context("failed to append menu separator")?;
            menu.append(&version_entry).context("failed to append version menu item")?;
            menu.append(&quit_entry).context("failed to append quit menu item")?;
        }

        let icon = StatusIcon::new(menu, msg.tooltip)?;

        Ok(Self {
            log,
            msg,
            icon,
            daemon,
            tunnel,
            update,
            language,
            notifier,
            quit_entry,
            settings_opener,
            settings_submenu,
            tunnel_settings_entry,
            last_locale: locale,
            confirmation: None,
            deferred_helper: None,
            helper_offer_at: Some(Instant::now() + HELPER_START_TIME),
        })
    }

    /// Returns the recommended next poll interval based on active tunnel state
    pub fn poll_interval(&self) -> Duration {
        if self.deferred_helper.is_some() || self.update.as_ref().is_some_and(UpdateMenu::has_dialog) {
            DEFERRED_POLL_INTERVAL
        } else if self.tunnel.is_active() {
            ACTIVE_POLL_INTERVAL
        } else {
            IDLE_POLL_INTERVAL
        }
    }

    /// Handles a menu click event; returns `true` when the user requested application exit
    pub fn on_click(&mut self, menu_id: &MenuId) -> bool {
        if menu_id == self.quit_entry.id() {
            ::log::info!("quit requested from status menu");
            return true;
        }

        // Keeps what was clicked, so that a helper that turned ready meanwhile is not uninstalled
        if self.daemon.is_entry(menu_id) {
            self.deferred_helper = Some(self.daemon.last_status() != DaemonStatus::Ready);
            self.refresh();
            return false;
        }

        if menu_id == self.tunnel_settings_entry.id() {
            self.open_tunnel_settings(self.tunnel.edit_target());
            return false;
        }

        if let Some(update) = &mut self.update
            && update.on_click(menu_id, self.msg)
        {
            self.refresh();
            return false;
        }

        if let Err(err) = self.dispatch_domain_click(menu_id) {
            self.report_action_error(&err, self.daemon.last_status());
        }

        self.refresh();
        false
    }

    /// Refreshes the menu that just opened, and looks again whether this is the internal network
    pub fn on_open(&mut self) {
        self.tunnel.recheck_home();
        self.refresh();
    }

    /// Synchronizes language, daemon status, tunnel metrics, and tray icon state
    pub fn refresh(&mut self) {
        let next_locale = Locale::resolve(self.language.current_language());
        let helper_waited = self.daemon.last_status() == DaemonStatus::NeedsApproval;
        let daemon_status = self.daemon.sync(self.msg);
        let helper_busy = self.daemon.busy_text(self.msg);
        if helper_waited && daemon_status == DaemonStatus::Ready && helper_busy.is_none() {
            self.notifier.notify("Wisp", self.msg.pick("The helper is allowed. Tunnels can connect now.", "后台服务已获允许，现在可以连接隧道。"));
        }

        if next_locale != self.last_locale {
            self.last_locale = next_locale;
            self.msg = next_locale.messages();
            self.retranslate(daemon_status);
        }

        self.tunnel.set_helper_busy(self.daemon.busy_text(self.msg));
        let tunnel_state = self.tunnel.sync(self.msg, daemon_status);
        if let Err(err) = self.icon.set_state(tunnel_state.transport, tunnel_state.home) {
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
        if let Some(update) = &mut self.update {
            update.check_daily();
            if !is_menu_open() {
                update.show_dialog(self.msg);
            }
        }
        if self.deferred_helper.is_none() && helper_busy.is_none() {
            self.offer_helper(daemon_status);
        }
        if !is_menu_open()
            && let Some(install) = self.deferred_helper.take()
        {
            self.helper_offer_at = None;
            if install && daemon_status != DaemonStatus::Ready || !install && ask(self.msg.uninstall_question(), self.msg.btn_cancel) {
                self.change_helper(install);
            }
        }
    }

    /// Installs or removes the helper in the background, and shows that in the menu
    fn change_helper(&mut self, install: bool) {
        self.daemon.change(install, self.msg);
        self.refresh();
    }

    /// Takes the end of a helper install or removal
    pub fn on_helper_changed(&mut self, install: bool, result: Result<(), Arc<anyhow::Error>>) {
        let before = self.daemon.on_changed(install, result.is_ok(), self.msg);
        self.refresh();
        if let Err(err) = result {
            self.report_action_error(&err, before);
        }
    }

    fn open_tunnel_settings(&self, tunnel: Option<&(String, bool)>) {
        if let Err(err) = self.settings_opener.open_settings(SettingsPage::Tunnels, tunnel) {
            ::log::warn!("failed to open tunnel settings window: {err:#}");
            show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
        }
    }

    /// Explains why a tunnel did not connect and offers to change it
    fn show_not_connected(&self, name: &str, reason: &str) {
        let edit = self.msg.panel().edit_tunnel;
        let answer = message_dialog()
            .set_level(MessageLevel::Info)
            .set_title(self.msg.format_not_connected(name))
            .set_description(reason)
            .set_buttons(MessageButtons::OkCancelCustom(self.msg.pick("OK", "好").to_owned(), edit.to_owned()))
            .show();
        if answer == MessageDialogResult::Custom(edit.to_owned()) {
            self.open_tunnel_settings(Some(&(name.to_owned(), false)));
        }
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
            // The open panel already says it
            if !is_menu_open() {
                self.show_not_connected(&name, &reason);
            }
        }
    }

    fn offer_helper(&mut self, status: DaemonStatus) {
        if status == DaemonStatus::Ready {
            self.helper_offer_at = None;
        }
        if is_menu_open() || self.helper_offer_at.take_if(|at| Instant::now() >= *at).is_none() {
            return;
        }
        // System Settings can only be opened from the menu, so that no window shows up unasked at each launch
        if status == DaemonStatus::NeedsApproval {
            let (title, ..) = self.msg.approval();
            self.notifier.notify(
                title,
                self.msg.pick("Tunnels cannot connect until then. Open the Wisp menu to allow it.", "在此之前无法连接隧道。请打开 Wisp 菜单以允许。"),
            );
            return;
        }
        if ask(self.msg.helper_offer(status), self.msg.not_now()) {
            self.change_helper(true);
        }
    }

    /// Shows why an action failed; a helper that waits to be allowed is explained before System Settings opens, as the next step and not as a failure
    fn report_action_error(&self, err: &anyhow::Error, status_before: DaemonStatus) {
        if err.downcast_ref::<wisp_helper_ctl::Cancelled>().is_some() {
            ::log::info!("password prompt cancelled");
            return;
        }
        if err.downcast_ref::<wisp_helper_ctl::ApprovalNeeded>().is_some() {
            ::log::info!("helper waits to be allowed in System Settings");
            let (title, body, open) = self.msg.approval();
            // Someone who pressed "Open System Settings…" in the menu has read this already
            let wanted = status_before == DaemonStatus::NeedsApproval
                || message_dialog()
                    .set_title(title)
                    .set_description(body)
                    .set_buttons(MessageButtons::OkCancelCustom(open.to_owned(), self.msg.btn_cancel.to_owned()))
                    .show()
                    == MessageDialogResult::Custom(open.to_owned());
            if wanted {
                wisp_helper_ctl::open_approval_settings();
            }
            return;
        }
        ::log::warn!("action failed: {err:#}");
        if is_menu_open() {
            self.notifier.notify(self.msg.alert_action_failed, &format!("{err:#}"));
        } else {
            show_error_alert(self.msg.alert_action_failed, &format!("{err:#}"));
        }
    }

    /// Looks for a newer release because the user asked in the settings window
    pub fn check_for_updates(&mut self) {
        if let Some(update) = &mut self.update {
            update.check_now(self.msg);
        }
        // Nothing to wait for where Wisp cannot update itself, or while a download runs
        if !self.update.as_ref().is_some_and(UpdateMenu::is_checking) {
            self.settings_opener.update_checked();
        }
    }

    /// Takes the answer of a look for a newer release
    pub fn on_update_checked(&mut self, manual: bool, newer: Result<Option<String>, String>) {
        if let Some(update) = &mut self.update
            && let Some(version) = update.on_checked(manual, newer, self.msg)
        {
            let title = format!("Wisp {version} {}", self.msg.pick("is available", "可供更新"));
            self.notifier.notify(&title, self.msg.pick("Open the Wisp menu, then More, to update.", "请打开 Wisp 菜单，在“更多”中更新。"));
        }
        if manual {
            self.settings_opener.update_checked();
        }
        self.refresh();
    }

    /// Swaps in a verified download after disconnecting; returns `true` when the app has to exit for the new one to start
    pub fn on_update_staged(&mut self, staged: Result<(), String>) -> bool {
        let Some(update) = &mut self.update else {
            return false;
        };
        let installed = staged.map_err(anyhow::Error::msg).and_then(|()| {
            self.tunnel.disconnect_for_update()?;
            update.install()
        });
        match installed {
            Ok(()) => true,
            Err(err) => {
                update.on_failed(&err, self.msg);
                self.refresh();
                false
            }
        }
    }

    /// Refreshes the menu state and explains why a tunnel could not start; a `quiet` one, started automatically, is explained in the menu only
    pub fn report_connect_failed(&mut self, profile: &str, reason: &str, quiet: bool) {
        self.tunnel.set_failed(profile, reason);
        self.refresh();
        if !quiet && !is_menu_open() {
            self.show_not_connected(profile, &self.msg.describe_failure(reason));
        }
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
        let _ = self.log.on_click(menu_id, self.msg)?;
        Ok(())
    }

    fn retranslate(&mut self, daemon_status: DaemonStatus) {
        self.settings_submenu.set_text(settings_title(self.msg));
        self.tunnel_settings_entry.set_text(tunnel_settings_title(self.msg));
        self.quit_entry.set_text(self.msg.menu_quit);
        self.tunnel.retranslate(self.msg, daemon_status);
        self.daemon.retranslate(self.msg);
        self.log.retranslate(self.msg);
        if let Some(update) = &mut self.update {
            update.retranslate(self.msg);
        }
    }
}

#[cfg(target_os = "macos")]
fn settings_title(msg: &Messages) -> &'static str {
    msg.panel().more
}

#[cfg(not(target_os = "macos"))]
const fn settings_title(msg: &Messages) -> &'static str {
    msg.menu_settings
}

/// The ⌘ shortcut of a menu entry; other systems show no shortcuts in a tray menu
fn command_key(code: Code) -> Option<Accelerator> {
    cfg!(target_os = "macos").then(|| Accelerator::new(Modifiers::META, code))
}

#[cfg(target_os = "macos")]
fn tunnel_settings_title(msg: &Messages) -> &'static str {
    msg.panel().settings
}

#[cfg(not(target_os = "macos"))]
const fn tunnel_settings_title(msg: &Messages) -> &'static str {
    msg.menu_tunnel_settings
}

/// Whether events arrive while the menu is open, which only macOS does; a dialog would then block it
fn is_menu_open() -> bool {
    #[cfg(target_os = "macos")]
    return panel::is_menu_open();
    #[cfg(not(target_os = "macos"))]
    false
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

/// Asks with a title, a text and the button that goes ahead
fn ask((title, body, verb): (&str, &str, &str), decline: &str) -> bool {
    let buttons = MessageButtons::OkCancelCustom(verb.to_owned(), decline.to_owned());
    message_dialog().set_title(title).set_description(body).set_buttons(buttons).show() == MessageDialogResult::Custom(verb.to_owned())
}

fn show_info_alert(title: &str, body: &str) {
    message_dialog().set_level(MessageLevel::Info).set_title(title).set_description(body).set_buttons(MessageButtons::Ok).show();
}

fn show_error_alert(title: &str, body: &str) {
    message_dialog().set_level(MessageLevel::Error).set_title(title).set_description(body).set_buttons(MessageButtons::Ok).show();
}

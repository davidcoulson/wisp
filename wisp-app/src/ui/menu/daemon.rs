use std::sync::Arc;

use anyhow::{Context, Result};
use tray_icon::menu::{IsMenuItem, MenuId, MenuItem};
use wisp_helper_ctl::DaemonStatus;

use crate::ui::i18n::Messages;
use crate::ui::menu::Notifier;

/// Inbound daemon deployment controller port defined by [`DaemonMenu`]
pub trait DaemonController {
    fn service_name(&self) -> &'static str;
    fn status(&self) -> DaemonStatus;
    /// Installs (`true`) or removes the helper in the background and reports with `AppEvent::HelperChanged`
    fn change(&self, install: bool);
}

/// Daemon deployment domain menu managing helper service install, upgrade, and uninstall actions
pub struct DaemonMenu {
    action: Option<MenuItem>,
    notifier: Arc<dyn Notifier>,
    controller: Box<dyn DaemonController>,

    last_status: DaemonStatus,
    /// Whether the helper is being installed (`true`) or removed, and its status before
    busy: Option<(bool, DaemonStatus)>,
}

impl DaemonMenu {
    /// Creates a daemon deployment menu backed by `controller` and `notifier`
    pub fn new(controller: Box<dyn DaemonController>, notifier: Arc<dyn Notifier>) -> Self {
        let last_status = controller.status();
        Self {
            notifier,
            controller,
            last_status,
            action: None,
            busy: None,
        }
    }

    /// Probes the current daemon installation and readiness status
    pub fn status(&self) -> DaemonStatus {
        self.controller.status()
    }

    /// Mounts the install / update / uninstall daemon entry with `append`
    pub fn mount(&mut self, append: impl Fn(&dyn IsMenuItem) -> tray_icon::menu::Result<()>, msg: &Messages) -> Result<()> {
        let status = self.controller.status();
        let entry = MenuItem::new(action_label(msg, status), true, None);
        append(&entry).context("failed to append daemon action menu item")?;

        self.last_status = status;
        self.action = Some(entry);
        Ok(())
    }

    /// Returns the status seen by the last `sync`
    pub const fn last_status(&self) -> DaemonStatus {
        self.last_status
    }

    /// Returns whether `menu_id` is the install / update / uninstall entry, which asks for the password
    pub fn is_entry(&self, menu_id: &MenuId) -> bool {
        self.action.as_ref().is_some_and(|entry| entry.id() == menu_id)
    }

    /// Returns the install / update / uninstall entry
    #[cfg(target_os = "macos")]
    pub fn entry(&self) -> Option<MenuItem> {
        self.action.clone()
    }

    /// Polls daemon status and updates the entry label when changed
    pub fn sync(&mut self, msg: &Messages) -> DaemonStatus {
        let next = self.controller.status();
        if self.last_status != next {
            log::info!("helper daemon status changed, status={next:?}");
            self.last_status = next;
            self.retranslate(msg);
        }
        next
    }

    /// Re-translates the daemon action label when UI locale changes
    pub fn retranslate(&self, msg: &Messages) {
        if let Some(entry) = &self.action {
            entry.set_text(self.busy_text(msg).unwrap_or_else(|| action_label(msg, self.last_status)));
            entry.set_enabled(self.busy.is_none());
        }
    }

    /// Installs, updates or removes the helper in the background, unless that is under way already
    pub fn change(&mut self, install: bool, msg: &Messages) {
        if self.busy.is_none() {
            self.busy = Some((install, self.last_status));
            self.controller.change(install);
            self.retranslate(msg);
        }
    }

    /// Returns what is being done to the helper, `None` while nothing is
    pub fn busy_text(&self, msg: &Messages) -> Option<&'static str> {
        self.busy.map(|(install, before)| match (install, before) {
            (false, _) => msg.pick("Removing the helper…", "正在卸载后台服务…"),
            (true, DaemonStatus::NotInstalled) => msg.pick("Installing the helper…", "正在安装后台服务…"),
            (true, DaemonStatus::NotRunning) => msg.pick("Restarting the helper…", "正在重启后台服务…"),
            (true, _) => msg.pick("Updating the helper…", "正在更新后台服务…"),
        })
    }

    /// Ends the busy state, confirms a success with a notification and returns the status from before
    pub fn on_changed(&mut self, install: bool, succeeded: bool, msg: &Messages) -> DaemonStatus {
        let before = self.busy.take().map_or(self.last_status, |(_, before)| before);
        self.retranslate(msg);
        if succeeded {
            let name = self.controller.service_name();
            let (title, body) = if install {
                (msg.notify_daemon_installed_title, msg.format_daemon_installed(name))
            } else {
                (msg.notify_daemon_uninstalled_title, msg.format_daemon_uninstalled(name))
            };
            self.notifier.notify(title, &body);
        }
        before
    }
}

fn action_label(msg: &Messages, status: DaemonStatus) -> &'static str {
    match status {
        DaemonStatus::NotInstalled => msg.menu_install_daemon,
        DaemonStatus::Outdated => msg.menu_update_daemon,
        DaemonStatus::NotRunning => msg.panel().restart,
        DaemonStatus::NeedsApproval => msg.approval().2,
        DaemonStatus::Ready => msg.menu_uninstall_daemon,
    }
}

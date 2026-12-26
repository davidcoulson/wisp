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
    fn install(&mut self) -> Result<()>;
    fn uninstall(&mut self) -> Result<()>;
}

/// Daemon deployment domain menu managing helper service install, upgrade, and uninstall actions
pub struct DaemonMenu {
    action: Option<MenuItem>,
    notifier: Arc<dyn Notifier>,
    controller: Box<dyn DaemonController>,

    last_status: DaemonStatus,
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
            if let Some(entry) = &self.action {
                entry.set_text(action_label(msg, next));
            }
        }
        next
    }

    /// Re-translates the daemon action label when UI locale changes
    pub fn retranslate(&self, msg: &Messages) {
        if let Some(entry) = &self.action {
            entry.set_text(action_label(msg, self.last_status));
        }
    }

    /// Installs or updates the helper and confirms it with a notification
    pub fn install(&mut self, msg: &Messages) -> Result<()> {
        self.controller.install()?;
        self.notifier.notify(msg.notify_daemon_installed_title, &msg.format_daemon_installed(self.controller.service_name()));
        Ok(())
    }

    /// Handles a menu click if it targets the daemon deployment item
    pub fn on_click(&mut self, menu_id: &MenuId, msg: &Messages) -> Result<bool> {
        let Some(entry) = &self.action else {
            return Ok(false);
        };
        if menu_id != entry.id() {
            return Ok(false);
        }

        if self.last_status == DaemonStatus::Ready {
            self.controller.uninstall()?;
            self.notifier.notify(msg.notify_daemon_uninstalled_title, &msg.format_daemon_uninstalled(self.controller.service_name()));
        } else {
            self.install(msg)?;
        }
        Ok(true)
    }
}

fn action_label(msg: &Messages, status: DaemonStatus) -> &'static str {
    match status {
        DaemonStatus::NotInstalled => msg.menu_install_daemon,
        DaemonStatus::Outdated => msg.menu_update_daemon,
        DaemonStatus::NeedsApproval => msg.approval().2,
        DaemonStatus::Ready => msg.menu_uninstall_daemon,
    }
}

//! The update entry and its dialogs; downloading and installing sit behind [`UpdateController`]

use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use rfd::{MessageButtons, MessageDialogResult};
use tray_icon::menu::{MenuId, MenuItem};

use super::{message_dialog, show_error_alert, show_info_alert};
use crate::ui::i18n::Messages;

const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Leaves the network and auto-connect time to come up after a login
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(60);

/// Outbound port for looking for, downloading and installing releases
pub trait UpdateController {
    /// Whether the user wants a daily look for a newer release
    fn daily_check_enabled(&self) -> bool;
    /// Looks for a newer release in the background
    fn check(&self, manual: bool);
    /// Downloads and verifies `version` in the background
    fn stage(&self, version: String);
    /// Replaces the installed app with the staged one, to start once this process has ended
    fn install(&self) -> Result<()>;
}

/// A dialog that waits for the menu to close
enum Dialog {
    Offer(String),
    UpToDate,
    Failed(String),
}

/// Update state of the status menu
pub struct UpdateMenu {
    controller: Box<dyn UpdateController>,
    entry: Option<MenuItem>,
    newer: Option<String>,
    /// So that the daily check offers each version once
    offered: Option<String>,
    dialog: Option<Dialog>,
    downloading: bool,
    next_check: SystemTime,
}

impl UpdateMenu {
    pub fn new(controller: Box<dyn UpdateController>) -> Self {
        Self {
            controller,
            entry: None,
            newer: None,
            offered: None,
            dialog: None,
            downloading: false,
            next_check: SystemTime::now() + FIRST_CHECK_DELAY,
        }
    }

    pub(super) fn mount(&mut self, append: impl FnOnce(&MenuItem) -> tray_icon::menu::Result<()>, msg: &Messages) -> Result<()> {
        let entry = MenuItem::new(self.title(msg), true, None);
        append(&entry).context("failed to append update menu item")?;
        self.entry = Some(entry);
        Ok(())
    }

    fn title(&self, msg: &Messages) -> String {
        if self.downloading {
            return msg.pick("Downloading Update…", "正在下载更新…").to_owned();
        }
        match &self.newer {
            Some(version) => format!("{} {version}…", msg.pick("Update to", "更新到")),
            None => msg.pick("Check for Updates…", "检查更新…").to_owned(),
        }
    }

    pub(super) fn retranslate(&mut self, msg: &Messages) {
        if let Some(entry) = &self.entry {
            entry.set_text(self.title(msg));
            entry.set_enabled(!self.downloading);
        }
    }

    pub(super) fn on_click(&mut self, menu_id: &MenuId, msg: &Messages) -> bool {
        if self.entry.as_ref().is_none_or(|entry| entry.id() != menu_id) {
            return false;
        }
        match &self.newer {
            Some(version) => self.dialog = Some(Dialog::Offer(version.clone())),
            None => self.check(true),
        }
        self.retranslate(msg);
        true
    }

    pub(super) fn check(&mut self, manual: bool) {
        if !self.downloading {
            self.controller.check(manual);
        }
    }

    /// By the wall clock, since a sleeping Mac stops the monotonic one
    pub(super) fn check_daily(&mut self) {
        if SystemTime::now() >= self.next_check && self.controller.daily_check_enabled() {
            self.next_check = SystemTime::now() + CHECK_INTERVAL;
            self.check(false);
        }
    }

    pub(super) fn on_checked(&mut self, manual: bool, newer: Result<Option<String>, String>, msg: &Messages) {
        match newer {
            Ok(Some(version)) => {
                if manual || self.offered.as_ref() != Some(&version) {
                    self.dialog = Some(Dialog::Offer(version.clone()));
                }
                self.newer = Some(version);
            }
            Ok(None) => {
                self.newer = None;
                if manual {
                    self.dialog = Some(Dialog::UpToDate);
                }
            }
            Err(err) => {
                log::warn!("failed to look for an update: {err}");
                if manual {
                    self.dialog = Some(Dialog::Failed(err));
                }
            }
        }
        self.retranslate(msg);
    }

    pub(super) const fn has_dialog(&self) -> bool {
        self.dialog.is_some()
    }

    pub(super) fn show_dialog(&mut self, msg: &Messages) {
        match self.dialog.take() {
            Some(Dialog::Offer(version)) => {
                self.offered = Some(version.clone());
                let title = format!("Wisp {version} {}", msg.pick("is available", "可供更新"));
                let body = msg.pick(
                    "Download and install it? Wisp disconnects its tunnels and restarts. macOS may then ask you to allow the helper again under Login Items.",
                    "要下载并安装吗？Wisp 会断开隧道并重新启动。之后 macOS 可能要求您在“登录项”中重新允许后台服务。",
                );
                let answer = message_dialog().set_title(title).set_description(body).set_buttons(MessageButtons::OkCancel).show();
                if answer == MessageDialogResult::Ok && !self.downloading {
                    self.downloading = true;
                    self.controller.stage(version);
                    self.retranslate(msg);
                }
            }
            Some(Dialog::UpToDate) => show_info_alert(msg.pick("Wisp is up to date", "Wisp 已是最新版本"), concat!("v", env!("CARGO_PKG_VERSION"))),
            Some(Dialog::Failed(err)) => show_error_alert(msg.pick("Update failed", "更新失败"), &err),
            None => {}
        }
    }

    pub(super) fn install(&mut self) -> Result<()> {
        self.controller.install()
    }

    pub(super) fn on_failed(&mut self, err: &anyhow::Error, msg: &Messages) {
        log::warn!("update failed: {err:#}");
        self.downloading = false;
        self.dialog = Some(Dialog::Failed(format!("{err:#}")));
        self.retranslate(msg);
    }
}

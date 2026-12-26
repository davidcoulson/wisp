//! The update entry and its dialogs; downloading and installing sit behind [`UpdateController`]

use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use rfd::{MessageButtons, MessageDialogResult};
use tray_icon::menu::{MenuId, MenuItem};

use super::{message_dialog, show_error_alert, show_info_alert};
use crate::ui::i18n::Messages;

const RELEASES: &str = "https://github.com/davidcoulson/wisp/releases";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Leaves the network and auto-connect time to come up after a login
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(60);

/// Outbound port for looking for, downloading and installing releases
pub trait UpdateController {
    /// Whether the user wants a daily look for a newer release
    fn daily_check_enabled(&self) -> bool;
    /// The release the user said no to last
    fn declined(&self) -> Option<String>;
    fn decline(&self, version: &str);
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
    CheckFailed(String),
    Failed(String),
}

/// Update state of the status menu
pub struct UpdateMenu {
    controller: Box<dyn UpdateController>,
    entry: Option<MenuItem>,
    newer: Option<String>,
    /// So that the daily check mentions each version once
    announced: Option<String>,
    dialog: Option<Dialog>,
    /// Whether a check the user asked for is under way
    checking: bool,
    downloading: bool,
    next_check: SystemTime,
}

impl UpdateMenu {
    pub fn new(controller: Box<dyn UpdateController>) -> Self {
        Self {
            controller,
            entry: None,
            newer: None,
            announced: None,
            dialog: None,
            checking: false,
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
        if self.checking {
            return msg.pick("Checking…", "正在检查…").to_owned();
        }
        match &self.newer {
            Some(version) => format!("{} {version}…", msg.pick("Update to", "更新到")),
            None => msg.pick("Check for Updates…", "检查更新…").to_owned(),
        }
    }

    pub(super) fn retranslate(&mut self, msg: &Messages) {
        if let Some(entry) = &self.entry {
            entry.set_text(self.title(msg));
            entry.set_enabled(!self.downloading && !self.checking);
        }
    }

    pub(super) fn on_click(&mut self, menu_id: &MenuId, msg: &Messages) -> bool {
        if self.entry.as_ref().is_none_or(|entry| entry.id() != menu_id) {
            return false;
        }
        match &self.newer {
            Some(version) => self.dialog = Some(Dialog::Offer(version.clone())),
            None => self.check_now(msg),
        }
        self.retranslate(msg);
        true
    }

    /// Looks for a newer release because the user asked
    pub(super) fn check_now(&mut self, msg: &Messages) {
        if !self.downloading && !self.checking {
            self.checking = true;
            self.controller.check(true);
            self.retranslate(msg);
        }
    }

    pub(super) const fn is_checking(&self) -> bool {
        self.checking
    }

    /// By the wall clock, since a sleeping Mac stops the monotonic one
    pub(super) fn check_daily(&mut self) {
        if SystemTime::now() >= self.next_check && self.controller.daily_check_enabled() {
            self.next_check = SystemTime::now() + CHECK_INTERVAL;
            if !self.downloading {
                self.controller.check(false);
            }
        }
    }

    /// Takes the answer of a check; returns the version to announce when a daily one found something new
    pub(super) fn on_checked(&mut self, manual: bool, newer: Result<Option<String>, String>, msg: &Messages) -> Option<String> {
        if manual {
            self.checking = false;
        }
        let mut announce = None;
        match newer {
            Ok(Some(version)) => {
                if manual {
                    self.dialog = Some(Dialog::Offer(version.clone()));
                } else if self.announced.as_ref() != Some(&version) && self.controller.declined().as_ref() != Some(&version) {
                    self.announced = Some(version.clone());
                    announce = Some(version.clone());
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
                    self.dialog = Some(Dialog::CheckFailed(err));
                }
            }
        }
        self.retranslate(msg);
        announce
    }

    pub(super) const fn has_dialog(&self) -> bool {
        self.dialog.is_some()
    }

    pub(super) fn show_dialog(&mut self, msg: &Messages) {
        match self.dialog.take() {
            Some(Dialog::Offer(version)) => {
                let title = format!("Wisp {version} {}", msg.pick("is available", "可供更新"));
                let body = msg.pick(
                    "Download and install it? Wisp disconnects its tunnels, restarts and connects them again. macOS may then ask you to allow the helper again under Login Items.",
                    "要下载并安装吗？Wisp 会断开隧道、重新启动并重新连接。之后 macOS 可能要求您在“登录项”中重新允许后台服务。",
                );
                let (update, notes) = (msg.pick("Update and Restart", "更新并重新启动"), msg.pick("Release Notes", "版本说明"));
                let buttons = MessageButtons::YesNoCancelCustom(update.to_owned(), msg.not_now().to_owned(), notes.to_owned());
                match message_dialog().set_title(title).set_description(body).set_buttons(buttons).show() {
                    MessageDialogResult::Custom(answer) if answer == update => {
                        if !self.downloading {
                            self.downloading = true;
                            self.controller.stage(version);
                            self.retranslate(msg);
                        }
                    }
                    MessageDialogResult::Custom(answer) if answer == notes => {
                        if let Err(err) = open::that_detached(format!("{RELEASES}/tag/{version}")) {
                            log::warn!("failed to open the release notes: {err}");
                        }
                    }
                    _ => self.controller.decline(&version),
                }
            }
            Some(Dialog::UpToDate) => show_info_alert(msg.pick("Wisp is up to date", "Wisp 已是最新版本"), concat!("v", env!("CARGO_PKG_VERSION"))),
            Some(Dialog::CheckFailed(err)) => {
                let hint =
                    msg.pick("Wisp could not reach GitHub. Check the internet connection and try again.", "Wisp 无法连接 GitHub。请检查网络连接后重试。");
                show_error_alert(msg.pick("Could not check for updates", "无法检查更新"), &format!("{hint}\n\n{err}"));
            }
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

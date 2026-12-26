//! Advanced tab: the helper, the logs and the version

use egui::Ui;
use wisp_helper_ctl::{ApprovalNeeded, Cancelled, DaemonStatus};

use super::SettingsController;
use super::rows;
use super::theme::Theme;
use super::tunnels_tab::ProfileCatalogController;
use crate::ui::i18n::Messages;

pub struct AdvancedTab {
    status: DaemonStatus,
    version: Option<String>,
    /// What is being done to the helper in the background
    busy: Option<&'static str>,
    /// Whether the menu bar app looks for an update that was asked for here
    checking: bool,
    /// Result of the last action, and whether it is an error
    message: Option<(String, bool)>,
}

impl AdvancedTab {
    pub fn new(catalog: &dyn ProfileCatalogController) -> Self {
        Self {
            status: catalog.daemon_status(),
            version: catalog.helper_version(),
            busy: None,
            checking: false,
            message: None,
        }
    }

    pub fn refresh(&mut self, catalog: &dyn ProfileCatalogController) {
        self.status = catalog.daemon_status();
        self.version = catalog.helper_version();
    }

    pub const fn update_checked(&mut self) {
        self.checking = false;
    }

    pub fn show(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController, settings: &dyn SettingsController) {
        let mut result = self.busy.and_then(|_| catalog.poll_helper_change());
        if result.is_some() {
            self.busy = None;
        } else if self.busy.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
        }
        let note = msg.pick("The helper runs the tunnels with administrator rights.", "后台服务以管理员权限运行隧道。");
        rows::group(ui, theme, msg.pick("Helper", "后台服务"), note, |ui, width| {
            let status = match self.status {
                DaemonStatus::Ready => msg.pick("Installed and running", "已安装并运行"),
                DaemonStatus::NotInstalled => msg.pick("Not installed", "未安装"),
                DaemonStatus::Outdated => msg.pick("Needs an update", "需要更新"),
                DaemonStatus::NotRunning => msg.pick("Not running", "未运行"),
                DaemonStatus::NeedsApproval => msg.approval().0,
            };
            let status = self.busy.unwrap_or(status);
            rows::value_row(ui, theme, width, msg.pick("Status", "状态"), status);
            rows::divider(ui, theme);
            rows::value_row(ui, theme, width, msg.pick("Version", "版本"), self.version.as_deref().unwrap_or("–"));
            rows::divider(ui, theme);
            let install = match self.status {
                DaemonStatus::NotInstalled => msg.menu_install_daemon,
                DaemonStatus::NeedsApproval => msg.approval().2,
                DaemonStatus::NotRunning => msg.panel().restart,
                DaemonStatus::Outdated | DaemonStatus::Ready => msg.pick("Reinstall or Update…", "重新安装或更新…"),
            };
            let buttons = [
                (msg.menu_uninstall_daemon, self.busy.is_none() && self.status != DaemonStatus::NotInstalled),
                (install, self.busy.is_none()),
            ];
            match rows::button_row(ui, theme, width, "", "", &buttons) {
                Some(0) if confirm_uninstall(msg) => {
                    self.busy = Some(msg.pick("Removing the helper…", "正在卸载后台服务…"));
                    catalog.start_helper_change(false);
                }
                Some(1) => {
                    self.busy = Some(msg.pick("Updating the helper…", "正在更新后台服务…"));
                    catalog.start_helper_change(true);
                }
                _ => {}
            }
        });

        let [core_log, app_log] = catalog.log_paths();
        rows::group(ui, theme, msg.menu_logs, "", |ui, width| {
            let open = msg.pick("Open", "打开");
            let targets = [
                (msg.menu_core_log, core_log),
                (msg.menu_app_log, app_log),
                (msg.pick("Config folder", "配置文件夹"), settings.config_dir()),
            ];
            for (label, path) in targets {
                if rows::button_row(ui, theme, width, label, "", &[(open, true)]).is_some() {
                    result = Some(open::that_detached(&path).map_err(Into::into));
                }
                rows::divider(ui, theme);
            }
            if rows::button_row(ui, theme, width, msg.pick("Both logs", "两份日志"), "", &[(msg.menu_clear_logs, true)]).is_some() {
                result = Some(catalog.clear_logs());
            }
        });

        rows::group(ui, theme, msg.pick("About", "关于"), "", |ui, width| {
            rows::value_row(ui, theme, width, "Wisp", concat!("v", env!("CARGO_PKG_VERSION")));
            if cfg!(target_os = "macos") {
                rows::divider(ui, theme);
                let label = if self.checking {
                    msg.pick("Checking…", "正在检查…")
                } else {
                    msg.pick("Check for Updates…", "检查更新…")
                };
                let check = [(label, !self.checking)];
                if rows::button_row(ui, theme, width, msg.pick("Updates", "更新"), "", &check).is_some() {
                    let asked = settings.request_update_check();
                    self.checking = asked.is_ok();
                    result = Some(asked);
                }
            }
        });

        if let Some(result) = result {
            self.refresh(catalog);
            self.message = match result {
                Ok(()) => None,
                // Waiting to be allowed in System Settings is the next step, not a failure
                Err(err) if err.downcast_ref::<ApprovalNeeded>().is_some() => {
                    wisp_helper_ctl::open_approval_settings();
                    Some((msg.approval().1.to_owned(), false))
                }
                Err(err) if err.downcast_ref::<Cancelled>().is_some() => None,
                Err(err) => Some((format!("{err:#}"), true)),
            };
        }
        if let Some((text, is_error)) = &self.message {
            let color = if *is_error { theme.palette.danger } else { theme.palette.secondary };
            ui.add(egui::Label::new(egui::RichText::new(text).size(12.0).color(color)).wrap());
        }
    }
}

fn confirm_uninstall(msg: &Messages) -> bool {
    let (title, body, verb) = msg.uninstall_question();
    let buttons = rfd::MessageButtons::OkCancelCustom(verb.to_owned(), msg.btn_cancel.to_owned());
    let answer = rfd::MessageDialog::new().set_title(title).set_description(body).set_buttons(buttons).show();
    answer == rfd::MessageDialogResult::Custom(verb.to_owned())
}

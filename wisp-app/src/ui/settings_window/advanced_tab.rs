//! Advanced tab: the helper service, the logs and the version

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
    /// Result of the last action, and whether it is an error
    message: Option<(String, bool)>,
}

impl AdvancedTab {
    pub fn new(catalog: &dyn ProfileCatalogController) -> Self {
        Self {
            status: catalog.daemon_status(),
            version: catalog.helper_version(),
            message: None,
        }
    }

    pub fn refresh(&mut self, catalog: &dyn ProfileCatalogController) {
        self.status = catalog.daemon_status();
        self.version = catalog.helper_version();
    }

    pub fn show(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController, settings: &dyn SettingsController) {
        let mut result: Option<anyhow::Result<()>> = None;
        let note = msg.pick("The helper runs the tunnels with administrator rights.", "后台服务以管理员权限运行隧道。");
        rows::group(ui, theme, msg.pick("Helper service", "后台服务"), note, |ui, width| {
            let status = match self.status {
                DaemonStatus::Ready => msg.pick("Installed and running", "已安装并运行"),
                DaemonStatus::NotInstalled => msg.pick("Not installed", "未安装"),
                DaemonStatus::Outdated => msg.pick("Needs an update", "需要更新"),
                DaemonStatus::NeedsApproval => msg.approval().0,
            };
            rows::value_row(ui, theme, width, msg.pick("Status", "状态"), status);
            rows::divider(ui, theme);
            rows::value_row(ui, theme, width, msg.pick("Version", "版本"), self.version.as_deref().unwrap_or("–"));
            rows::divider(ui, theme);
            let install = match self.status {
                DaemonStatus::NotInstalled => msg.menu_install_daemon,
                DaemonStatus::NeedsApproval => msg.approval().2,
                DaemonStatus::Outdated | DaemonStatus::Ready => msg.pick("Reinstall or Update…", "重新安装或更新…"),
            };
            let buttons = [(msg.menu_uninstall_daemon, self.status != DaemonStatus::NotInstalled), (install, true)];
            match rows::button_row(ui, theme, width, "", "", &buttons) {
                Some(0) => result = Some(catalog.uninstall_helper()),
                Some(_) => result = Some(catalog.install_helper()),
                None => {}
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
                let check = [(msg.pick("Check for Updates…", "检查更新…"), true)];
                if rows::button_row(ui, theme, width, msg.pick("Updates", "更新"), "", &check).is_some() {
                    result = Some(settings.request_update_check());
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

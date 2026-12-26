//! Cross-platform locale resolution and zero-allocation localized message catalog

use std::env;

use wisp_helper_ctl::DaemonStatus;

use crate::config::Language;

/// Concrete UI locale resolved from user preference and host system locale
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    /// Simplified Chinese
    ZhCn,
    /// English
    En,
}

/// Static read-only localized string catalog stored in the binary rodata segment
pub struct Messages {
    pub tooltip: &'static str,

    pub menu_disconnect_all: &'static str,
    pub menu_no_profiles: &'static str,
    pub menu_settings: &'static str,
    pub menu_tunnel_settings: &'static str,
    pub menu_logs: &'static str,
    pub menu_core_log: &'static str,
    pub menu_app_log: &'static str,
    pub menu_clear_logs: &'static str,
    pub menu_install_daemon: &'static str,
    pub menu_update_daemon: &'static str,
    pub menu_uninstall_daemon: &'static str,
    pub menu_quit: &'static str,

    pub status_disconnected: &'static str,
    pub status_daemon_not_installed: &'static str,
    pub status_daemon_outdated: &'static str,
    pub status_error_prefix: &'static str,
    pub status_handshaking_prefix: &'static str,
    pub status_connected_prefix: &'static str,
    pub mode_ws: &'static str,
    pub mode_udp: &'static str,

    pub btn_delete: &'static str,
    pub btn_overwrite: &'static str,
    pub modal_conflict_running_body: &'static str,
    pub picker_title: &'static str,

    pub label_start_at_login: &'static str,
    pub label_start_at_login_hint: &'static str,

    pub label_language: &'static str,
    pub lang_auto: &'static str,
    pub lang_zh_cn: &'static str,
    pub lang_en: &'static str,
    pub label_show_bar_speed: &'static str,
    pub label_show_bar_speed_hint: &'static str,

    pub btn_save: &'static str,
    pub btn_cancel: &'static str,

    pub alert_action_failed: &'static str,
    pub notify_network_disconnected_title: &'static str,
    pub notify_daemon_installed_title: &'static str,
    pub notify_daemon_installed_prefix: &'static str,
    pub notify_daemon_uninstalled_title: &'static str,
    pub notify_daemon_uninstalled_prefix: &'static str,
    pub notify_logs_cleared_title: &'static str,
    pub notify_logs_cleared_body: &'static str,
}

static ZH_CN: Messages = Messages {
    tooltip: "Wisp - WireGuard 与 WebSocket 隧道",

    menu_disconnect_all: "断开全部",
    menu_no_profiles: "暂无隧道",
    menu_settings: "设置",
    menu_tunnel_settings: "隧道设置…",
    menu_logs: "查看日志",
    menu_core_log: "内核日志 (tunnel.log)",
    menu_app_log: "应用日志 (app.log)",
    menu_clear_logs: "清理日志",
    menu_install_daemon: "安装后台服务…",
    menu_update_daemon: "更新后台服务…",
    menu_uninstall_daemon: "卸载后台服务…",
    menu_quit: "退出 Wisp",

    status_disconnected: "状态: 未连接",
    status_daemon_not_installed: "状态: 需要安装后台服务",
    status_daemon_outdated: "状态: 后台服务需要更新",
    status_error_prefix: "状态: 异常",
    status_handshaking_prefix: "状态: 正在握手",
    status_connected_prefix: "状态: 已连接",
    mode_ws: "WS 穿透",
    mode_udp: "UDP 直连",

    btn_delete: "删除",
    btn_overwrite: "覆盖",
    modal_conflict_running_body: "该隧道正在运行，无法覆盖，可重命名后保留两者。",
    picker_title: "选择 WireGuard 配置文件 (.conf 或 .toml)",

    label_start_at_login: "登录时启动 Wisp",
    label_start_at_login_hint: "与隧道的自动连接配合，登录后即建立连接",

    label_language: "界面语言",
    lang_auto: "跟随系统",
    lang_zh_cn: "简体中文",
    lang_en: "English",
    label_show_bar_speed: "在菜单栏显示实时网速",
    label_show_bar_speed_hint: "连接后在菜单栏图标旁显示上传与下载速率",

    btn_save: "保存",
    btn_cancel: "取消",

    alert_action_failed: "操作失败",
    notify_network_disconnected_title: "隧道已自动断开",
    notify_daemon_installed_title: "后台服务已就绪",
    notify_daemon_installed_prefix: "已安装并启动系统服务",
    notify_daemon_uninstalled_title: "后台服务已卸载",
    notify_daemon_uninstalled_prefix: "已移除系统服务",
    notify_logs_cleared_title: "日志已清理",
    notify_logs_cleared_body: "已清空内核日志与应用日志",
};

static EN: Messages = Messages {
    tooltip: "Wisp - WireGuard & WebSocket Tunnel",

    menu_disconnect_all: "Disconnect All",
    menu_no_profiles: "No Tunnels",
    menu_settings: "Settings",
    menu_tunnel_settings: "Tunnel Settings…",
    menu_logs: "Logs",
    menu_core_log: "Core Log (tunnel.log)",
    menu_app_log: "App Log (app.log)",
    menu_clear_logs: "Clear Logs",
    menu_install_daemon: "Install Helper…",
    menu_update_daemon: "Update Helper…",
    menu_uninstall_daemon: "Uninstall Helper…",
    menu_quit: "Quit Wisp",

    status_disconnected: "Status: Disconnected",
    status_daemon_not_installed: "Status: Helper Required",
    status_daemon_outdated: "Status: Helper Update Required",
    status_error_prefix: "Status: Error",
    status_handshaking_prefix: "Status: Handshaking",
    status_connected_prefix: "Status: Connected",
    mode_ws: "WS Tunnel",
    mode_udp: "Direct UDP",

    btn_delete: "Delete",
    btn_overwrite: "Overwrite",
    modal_conflict_running_body: "This tunnel is running and cannot be overwritten. You can keep both with a new name.",
    picker_title: "Choose WireGuard Config (.conf or .toml)",

    label_start_at_login: "Start Wisp at login",
    label_start_at_login_hint: "Tunnels set to connect automatically then come up on their own",

    label_language: "Language",
    lang_auto: "System Default",
    lang_zh_cn: "简体中文",
    lang_en: "English",
    label_show_bar_speed: "Show live speed in menu bar",
    label_show_bar_speed_hint: "Display upload and download rates beside the menu bar icon",

    btn_save: "Save",
    btn_cancel: "Cancel",

    alert_action_failed: "Operation Failed",
    notify_network_disconnected_title: "Tunnel Auto-Disconnected",
    notify_daemon_installed_title: "Helper Ready",
    notify_daemon_installed_prefix: "Installed and started system service",
    notify_daemon_uninstalled_title: "Helper Uninstalled",
    notify_daemon_uninstalled_prefix: "Removed system service",
    notify_logs_cleared_title: "Logs Cleared",
    notify_logs_cleared_body: "Cleared core and app log files",
};

impl Locale {
    /// Resolves `pref` to a concrete locale, querying the host system locale when set to [`Language::Auto`]
    pub fn resolve(pref: Language) -> Self {
        match pref {
            Language::Auto => Self::detect_system(),
            Language::ZhCn => Self::ZhCn,
            Language::En => Self::En,
        }
    }

    /// Returns the static read-only message catalog for this locale
    pub const fn messages(self) -> &'static Messages {
        match self {
            Self::ZhCn => &ZH_CN,
            Self::En => &EN,
        }
    }

    fn detect_system() -> Self {
        if let Some(locale) = sys_locale::get_locale()
            && locale.to_ascii_lowercase().starts_with("zh")
        {
            return Self::ZhCn;
        }
        if let Ok(lang) = env::var("LANG")
            && lang.to_ascii_lowercase().starts_with("zh")
        {
            return Self::ZhCn;
        }
        Self::En
    }
}

impl Messages {
    /// Formats the handshaking status line with transport mode
    pub fn format_handshaking(&self, wstunnel_enabled: bool) -> String {
        let mode = if wstunnel_enabled { self.mode_ws } else { self.mode_udp };
        format!("{} ({mode})…", self.status_handshaking_prefix)
    }

    /// Formats the summary line when one or more tunnels are active
    pub fn format_multi_connected(&self, count: usize, total_speed: &str) -> String {
        format!("{} ({count}) · {total_speed}", self.status_connected_prefix)
    }

    /// Formats the error status line
    pub fn format_error(&self, err: &str) -> String {
        format!("{} ({err})", self.status_error_prefix)
    }

    /// Formats the notification body when a tunnel auto-disconnects after a failure or host network change
    pub fn format_network_disconnected(&self, profile: &str, reason: &str) -> String {
        if self.btn_delete == "删除" {
            format!("已自动断开「{profile}」。{reason}")
        } else {
            format!("\"{profile}\" was disconnected. {reason}")
        }
    }

    /// Formats the delete confirmation modal title
    pub fn format_delete_title(&self, name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("删除隧道「{name}」？")
        } else {
            format!("Delete tunnel \"{name}\"?")
        }
    }

    /// Formats the import conflict modal title
    pub fn format_conflict_title(&self, existing_name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("隧道「{existing_name}」已存在")
        } else {
            format!("Tunnel \"{existing_name}\" already exists")
        }
    }

    /// Formats the import conflict modal body when overwrite is allowed
    pub fn format_conflict_body(&self, suggested_name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("请选择覆盖原有配置，或重命名为「{suggested_name}」保留两者。")
        } else {
            format!("Overwrite the existing tunnel or keep both as \"{suggested_name}\".")
        }
    }

    /// Formats the keep-both rename button label
    pub fn format_keep_both(&self, suggested_name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("保留为 {suggested_name}")
        } else {
            format!("Keep as {suggested_name}")
        }
    }

    fn is_chinese(&self) -> bool {
        self.btn_delete == "删除"
    }

    /// Explains why a tunnel failed in plain words, from the error text of the helper; unknown errors are returned as they are
    pub fn describe_failure(&self, err: &str) -> String {
        let status = err.split_once("Invalid status code: ").map(|(_, rest)| rest.chars().take_while(char::is_ascii_digit).collect::<String>());
        let zh = self.is_chinese();
        if err.contains("this is the internal network") {
            return if zh {
                "您在家庭网络中，无需隧道。"
            } else {
                "You are on your home network, so the tunnel is not needed."
            }
            .into();
        }
        if let Some(code) = status {
            return match (code.as_str(), zh) {
                ("401" | "403", false) => {
                    format!("The server refused the access token (HTTP {code}). Check the HTTP headers and path prefix in the tunnel settings.")
                }
                ("401" | "403", true) => format!("服务器拒绝了访问令牌（HTTP {code}）。请检查隧道设置中的 HTTP 请求头和路径前缀。"),
                (_, false) => format!("The server answered with HTTP {code} instead of opening the tunnel."),
                (_, true) => format!("服务器返回 HTTP {code}，未建立隧道。"),
            };
        }
        if err.contains("failed to resolve") {
            return if zh {
                "找不到服务器名称，请检查网络连接。"
            } else {
                "The name of the server could not be found. Check the internet connection."
            }
            .into();
        }
        // The first match wins, so the helper's own socket is not taken for the server
        let known: [(&[&str], &str, &str); 4] = [
            (
                &[
                    "helper daemon is not installed",
                    "helper control socket",
                    "control response",
                    "helper named pipe",
                ],
                "The helper is not running or needs an update. Open the Wisp menu to fix it.",
                "后台服务未运行或需要更新。请打开 Wisp 菜单进行修复。",
            ),
            (
                &["certificate"],
                "The certificate of the server could not be verified. Check the server URL, or switch off certificate verification in the tunnel settings if the server uses its own certificate.",
                "无法验证服务器证书。请检查服务器地址；若服务器使用自签名证书，可在隧道设置中关闭证书校验。",
            ),
            (
                &["Connection refused", "connection refused"],
                "The server refused the connection. Check the server address and port, and that the server is running.",
                "服务器拒绝了连接。请检查服务器地址和端口，并确认服务器正在运行。",
            ),
            (
                &["timed out", "deadline has elapsed", "no answer from the server"],
                "The server did not answer in time. Check the internet connection and the server address.",
                "服务器未及时应答。请检查网络连接和服务器地址。",
            ),
        ];
        if let Some((_, en, chinese)) = known.iter().find(|(texts, ..)| texts.iter().any(|text| err.contains(text))) {
            return if zh { *chinese } else { *en }.into();
        }
        err.into()
    }

    /// Returns the dialog title for a tunnel that did not connect
    pub fn format_not_connected(&self, profile: &str) -> String {
        if self.is_chinese() {
            format!("「{profile}」未连接")
        } else {
            format!("\"{profile}\" is not connected")
        }
    }

    /// Formats the message for a tunnel whose server stays silent
    pub fn no_answer(&self) -> &'static str {
        if self.is_chinese() {
            "服务器在 20 秒内没有应答。Wisp 会继续尝试，直到您断开隧道。请检查网络连接、服务器地址和 WireGuard 密钥。"
        } else {
            "The server did not answer within 20 seconds. Wisp keeps trying until you disconnect the tunnel. Check the internet connection, the server address and the WireGuard keys."
        }
    }

    /// Returns `en` or `zh` by the language of these messages, for texts used in a single place
    pub fn pick(&self, en: &'static str, zh: &'static str) -> &'static str {
        if self.is_chinese() { zh } else { en }
    }

    /// Returns the texts of the macOS menu panel
    pub fn panel(&self) -> &'static PanelText {
        if self.is_chinese() { &PANEL_ZH } else { &PANEL_EN }
    }

    pub fn connecting(&self) -> &'static str {
        if self.is_chinese() { "正在连接…" } else { "Connecting…" }
    }

    /// Formats the short confirmation shown next to the menu bar icon
    pub fn format_confirmation(&self, transport: &str) -> String {
        if self.is_chinese() {
            format!("已连接 · {transport}")
        } else {
            format!("Connected · {transport}")
        }
    }

    /// Returns the title, the explanation and the button for a helper that waits to be allowed in System Settings
    pub fn approval(&self) -> (&'static str, &'static str, &'static str) {
        if self.is_chinese() {
            (
                "请允许 Wisp 后台服务",
                "后台服务已注册。请在“系统设置 → 通用 → 登录项与扩展 → 允许在后台”中打开 Wisp，它会立即启动，以后更新不再需要密码。",
                "打开系统设置…",
            )
        } else {
            (
                "Allow the Wisp helper",
                "The helper is registered. In System Settings → General → Login Items & Extensions → Allow in the Background, switch Wisp on. It starts right away, and no password is needed from now on.",
                "Open System Settings…",
            )
        }
    }

    /// Returns the title, the text and the button of the offer to install, update or restart the helper
    pub fn helper_offer(&self, status: DaemonStatus) -> (&'static str, &'static str, &'static str) {
        match (status, self.is_chinese()) {
            (DaemonStatus::Outdated, false) => (
                "Update the Wisp helper?",
                "This version of Wisp needs a newer helper. Tunnels cannot connect until it is updated. Your system will ask you to allow it, or for your password.",
                "Update",
            ),
            (DaemonStatus::Outdated, true) => {
                ("更新 Wisp 后台服务？", "此版本的 Wisp 需要更新后台服务，更新前无法连接隧道。系统会要求您允许，或要求输入密码。", "更新")
            }
            (DaemonStatus::NotRunning, false) => (
                self.panel().helper_stopped,
                "Tunnels cannot connect until it runs again. Your system may ask you to allow it, or for your password.",
                self.panel().restart,
            ),
            (DaemonStatus::NotRunning, true) => {
                (self.panel().helper_stopped, "在它重新运行之前无法连接隧道。系统可能会要求您允许，或要求输入密码。", self.panel().restart)
            }
            (_, false) => {
                ("Install the Wisp helper?", "Wisp needs its helper to open tunnels. Your system will ask you to allow it, or for your password.", "Install")
            }
            (_, true) => ("安装 Wisp 后台服务？", "Wisp 需要后台服务才能建立隧道。系统会要求您允许，或要求输入密码。", "安装"),
        }
    }

    /// Returns the question, its text and the button for removing the helper
    pub fn uninstall_question(&self) -> (&'static str, &'static str, &'static str) {
        (
            self.pick("Uninstall the helper?", "卸载后台服务？"),
            self.pick("All tunnels disconnect. They cannot connect again until the helper is installed.", "所有隧道将断开，重新安装后台服务前无法再次连接。"),
            self.pick("Uninstall", "卸载"),
        )
    }

    /// Returns the button that turns an offer down for now
    pub fn not_now(&self) -> &'static str {
        self.pick("Not Now", "以后再说")
    }

    /// Formats the notification body for a newly installed daemon service
    pub fn format_daemon_installed(&self, service_name: &str) -> String {
        format!("{} {service_name}", self.notify_daemon_installed_prefix)
    }

    /// Formats the notification body for a removed daemon service
    pub fn format_daemon_uninstalled(&self, service_name: &str) -> String {
        format!("{} {service_name}", self.notify_daemon_uninstalled_prefix)
    }
}

/// Texts of the macOS menu panel; `{}` stands for the tunnel name
pub struct PanelText {
    pub not_connected: &'static str,
    pub last_used: &'static str,
    pub no_tunnels: &'static str,
    pub trying: &'static str,
    pub no_answer: &'static str,
    pub connected: &'static str,
    pub over: &'static str,
    pub home: &'static str,
    pub home_hint: &'static str,
    pub failed: &'static str,
    pub helper_missing: &'static str,
    pub helper_outdated: &'static str,
    pub helper_stopped: &'static str,
    pub helper_hint: &'static str,
    pub approval_hint: &'static str,
    pub try_again: &'static str,
    pub edit_token: &'static str,
    pub edit_tunnel: &'static str,
    pub install: &'static str,
    pub update: &'static str,
    pub restart: &'static str,
    pub edit_home: &'static str,
    pub connect_switch: &'static str,
    pub download: &'static str,
    pub upload: &'static str,
    pub address: &'static str,
    pub server: &'static str,
    pub received: &'static str,
    pub sent: &'static str,
    pub handshake: &'static str,
    pub seconds_ago: &'static str,
    pub tunnels: &'static str,
    pub settings: &'static str,
    pub more: &'static str,
}

static PANEL_EN: PanelText = PanelText {
    not_connected: "Not connected",
    last_used: "Last used: {}",
    no_tunnels: "Add a tunnel in the settings",
    trying: "{}, trying ",
    no_answer: "No answer yet, still trying",
    connected: "Connected",
    over: "{} over ",
    home: "On your home network",
    home_hint: "No tunnel needed here",
    failed: "Couldn’t connect",
    helper_missing: "Helper not installed",
    helper_outdated: "Helper needs an update",
    helper_stopped: "The helper is not running",
    helper_hint: "Tunnels can’t connect without it",
    approval_hint: "Switch Wisp on under Login Items",
    try_again: "Try Again",
    edit_token: "Edit Token…",
    edit_tunnel: "Edit Tunnel…",
    install: "Install…",
    update: "Update…",
    restart: "Restart Helper",
    edit_home: "Edit Home Network…",
    connect_switch: "Connect",
    download: "↓ Download",
    upload: "↑ Upload",
    address: "IP address",
    server: "Server",
    received: "Received",
    sent: "Sent",
    handshake: "Last handshake",
    seconds_ago: "{} s ago",
    tunnels: "Tunnels",
    settings: "Settings…",
    more: "More",
};

static PANEL_ZH: PanelText = PanelText {
    not_connected: "未连接",
    last_used: "上次使用：{}",
    no_tunnels: "请在设置中添加隧道",
    trying: "{}，正在尝试 ",
    no_answer: "尚无应答，仍在尝试",
    connected: "已连接",
    over: "{} · ",
    home: "您在家庭网络中",
    home_hint: "无需隧道",
    failed: "无法连接",
    helper_missing: "未安装后台服务",
    helper_outdated: "后台服务需要更新",
    helper_stopped: "后台服务未运行",
    helper_hint: "缺少它将无法连接隧道",
    approval_hint: "请在“登录项”中打开 Wisp",
    try_again: "重试",
    edit_token: "编辑令牌…",
    edit_tunnel: "编辑隧道…",
    install: "安装…",
    update: "更新…",
    restart: "重启后台服务",
    edit_home: "编辑家庭网络…",
    connect_switch: "连接",
    download: "↓ 下载",
    upload: "↑ 上传",
    address: "IP 地址",
    server: "服务器",
    received: "已接收",
    sent: "已发送",
    handshake: "上次握手",
    seconds_ago: "{} 秒前",
    tunnels: "隧道",
    settings: "设置…",
    more: "更多",
};

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[test]
    fn test_describe_failure() {
        let msg = Locale::En.messages();
        assert!(msg.describe_failure("home: this is the internal network, no tunnel needed").starts_with("You are on your home network"));
        assert!(msg.describe_failure("failed to do websocket handshake: Invalid status code: 401").contains("access token (HTTP 401)"));
        assert!(msg.describe_failure("Invalid status code: 502").contains("HTTP 502"));
        assert!(msg.describe_failure("io error: Connection refused (os error 61)").starts_with("The server refused the connection"));
        assert!(msg.describe_failure("failed to connect to helper control socket: Connection refused").starts_with("The helper is not running"));
        assert!(msg.describe_failure("invalid peer certificate: UnknownIssuer").starts_with("The certificate"));
        assert!(msg.describe_failure("no answer from the server within 10 seconds").starts_with("The server did not answer"));
        assert_eq!(msg.describe_failure("route conflict"), "route conflict");
    }
}

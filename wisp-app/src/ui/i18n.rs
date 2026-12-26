//! Cross-platform locale resolution and zero-allocation localized message catalog

use std::env;

use crate::config::{Language, TunnelProfile};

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

    pub menu_connect: &'static str,
    pub menu_disconnect: &'static str,
    pub menu_disconnect_all: &'static str,
    pub menu_no_profiles: &'static str,
    pub menu_settings: &'static str,
    pub menu_tunnel_settings: &'static str,
    pub menu_general_settings: &'static str,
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
    pub status_starting: &'static str,
    pub status_error_prefix: &'static str,
    pub status_handshaking_prefix: &'static str,
    pub status_connected_prefix: &'static str,
    pub handshake_prefix: &'static str,
    pub handshake_suffix: &'static str,
    pub mode_ws: &'static str,
    pub mode_udp: &'static str,
    pub profile_prefix: &'static str,
    pub endpoint_unset: &'static str,
    pub endpoint_none: &'static str,
    pub speed_prefix: &'static str,
    pub traffic_prefix: &'static str,

    pub settings_title: &'static str,
    pub tab_wireguard: &'static str,
    pub tab_wstunnel: &'static str,
    pub tab_general: &'static str,

    pub wg_section_hint: &'static str,
    pub sidebar_empty: &'static str,
    pub profile_list_empty: &'static str,
    pub profile_running_badge: &'static str,
    pub profile_idle_badge: &'static str,
    pub profile_connecting_badge: &'static str,
    pub profile_disconnecting_badge: &'static str,
    pub label_tunnel_address: &'static str,
    pub label_direct_endpoint: &'static str,
    pub label_internal_host: &'static str,
    pub label_allowed_ips: &'static str,
    pub label_enable_ws: &'static str,
    pub btn_import_short: &'static str,
    pub btn_delete: &'static str,
    pub btn_view_all: &'static str,
    pub btn_close: &'static str,
    pub btn_copy: &'static str,
    pub btn_discard: &'static str,
    pub btn_save_changes: &'static str,
    pub btn_overwrite: &'static str,
    pub modal_delete_body: &'static str,
    pub modal_conflict_running_body: &'static str,
    pub btn_open_config_dir: &'static str,
    pub picker_title: &'static str,
    pub feedback_imported_prefix: &'static str,
    pub feedback_deleted_prefix: &'static str,
    pub feedback_connected_prefix: &'static str,
    pub feedback_disconnected_prefix: &'static str,

    pub ws_section_hint: &'static str,
    pub label_server_url: &'static str,
    pub label_path_prefix: &'static str,
    pub label_remote_wg_addr: &'static str,
    pub placeholder_server_url: &'static str,
    pub placeholder_path_prefix: &'static str,
    pub placeholder_remote_wg_addr: &'static str,
    pub label_http_headers: &'static str,
    pub placeholder_http_headers: &'static str,
    pub label_tls_verify: &'static str,
    pub label_direct_first: &'static str,
    pub label_auto_connect: &'static str,
    pub label_start_at_login: &'static str,
    pub label_start_at_login_hint: &'static str,

    pub label_language: &'static str,
    pub lang_auto: &'static str,
    pub lang_zh_cn: &'static str,
    pub lang_en: &'static str,
    pub label_show_bar_speed: &'static str,
    pub label_show_bar_speed_hint: &'static str,

    pub btn_open_config: &'static str,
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

    menu_connect: "连接",
    menu_disconnect: "断开",
    menu_disconnect_all: "断开全部",
    menu_no_profiles: "暂无已导入节点",
    menu_settings: "设置",
    menu_tunnel_settings: "隧道设置...",
    menu_general_settings: "常规设置...",
    menu_logs: "查看日志",
    menu_core_log: "内核日志 (tunnel.log)",
    menu_app_log: "应用日志 (app.log)",
    menu_clear_logs: "清理日志",
    menu_install_daemon: "安装后台服务...",
    menu_update_daemon: "更新后台服务...",
    menu_uninstall_daemon: "卸载后台服务...",
    menu_quit: "退出 Wisp",

    status_disconnected: "状态: 未连接",
    status_daemon_not_installed: "状态: 需要安装后台服务",
    status_daemon_outdated: "状态: 后台服务需要更新",
    status_starting: "状态: 正在启动隧道...",
    status_error_prefix: "状态: 异常",
    status_handshaking_prefix: "状态: 正在握手",
    status_connected_prefix: "状态: 已连接",
    handshake_prefix: "握手 ",
    handshake_suffix: "s 前",
    mode_ws: "WS 穿透",
    mode_udp: "UDP 直连",
    profile_prefix: "节点",
    endpoint_unset: "未设置 Endpoint",
    endpoint_none: "无直连端点",
    speed_prefix: "速率",
    traffic_prefix: "流量",

    settings_title: "Wisp 设置",
    tab_wireguard: "WireGuard 节点",
    tab_wstunnel: "WebSocket 穿透",
    tab_general: "常规",

    wg_section_hint: "选择要使用的 WireGuard 节点，或导入新的 .conf / .toml 配置文件。",
    sidebar_empty: "无配置",
    profile_list_empty: "暂无节点，点击左上角「+ 导入」添加 .conf / .toml 配置。",
    profile_running_badge: "运行中",
    profile_idle_badge: "未连接",
    profile_connecting_badge: "连接中...",
    profile_disconnecting_badge: "断开中...",
    label_tunnel_address: "隧道地址",
    label_direct_endpoint: "直连端点",
    label_internal_host: "内网检测",
    label_allowed_ips: "AllowedIPs",
    label_enable_ws: "启用",
    btn_import_short: "导入",
    btn_delete: "删除",
    btn_view_all: "查看全部",
    btn_close: "关闭",
    btn_copy: "复制",
    btn_discard: "还原",
    btn_save_changes: "保存更改",
    btn_overwrite: "覆盖",
    modal_delete_body: "删除后将移除该节点配置，此操作无法撤销。",
    modal_conflict_running_body: "该节点正在运行，无法覆盖，可重命名后保留两者。",
    btn_open_config_dir: "打开配置目录",
    picker_title: "选择 WireGuard 配置文件 (.conf 或 .toml)",
    feedback_imported_prefix: "已导入节点",
    feedback_deleted_prefix: "已删除节点",
    feedback_connected_prefix: "已连接",
    feedback_disconnected_prefix: "已断开",

    ws_section_hint: "配置远端 wstunnel 服务端连接参数。",
    label_server_url: "服务端地址",
    label_path_prefix: "升级路径前缀",
    label_remote_wg_addr: "远端 WG 地址",
    placeholder_server_url: "wss://your.ddns.com:8443",
    placeholder_path_prefix: "v1 或自定义密钥前缀",
    placeholder_remote_wg_addr: "127.0.0.1:51820 或端口号",
    label_http_headers: "HTTP 请求头",
    placeholder_http_headers: "名称: 值 | 名称: 值",
    label_tls_verify: "严格校验服务端 TLS 证书",
    label_direct_first: "优先直连 UDP，无响应时使用 WebSocket",
    label_auto_connect: "自动连接并保持连接",
    label_start_at_login: "登录时启动 Wisp",
    label_start_at_login_hint: "与隧道的自动连接配合，登录后即建立连接",

    label_language: "界面语言",
    lang_auto: "跟随系统",
    lang_zh_cn: "简体中文",
    lang_en: "English",
    label_show_bar_speed: "在状态栏显示实时网速",
    label_show_bar_speed_hint: "连接后在状态栏图标旁显示上传与下载速率",

    btn_open_config: "打开配置文件",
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

    menu_connect: "Connect",
    menu_disconnect: "Disconnect",
    menu_disconnect_all: "Disconnect All",
    menu_no_profiles: "No Profiles",
    menu_settings: "Settings",
    menu_tunnel_settings: "Tunnel Settings...",
    menu_general_settings: "General Settings...",
    menu_logs: "Logs",
    menu_core_log: "Core Log (tunnel.log)",
    menu_app_log: "App Log (app.log)",
    menu_clear_logs: "Clear Logs",
    menu_install_daemon: "Install Helper Service...",
    menu_update_daemon: "Update Helper Service...",
    menu_uninstall_daemon: "Uninstall Helper Service...",
    menu_quit: "Quit Wisp",

    status_disconnected: "Status: Disconnected",
    status_daemon_not_installed: "Status: Helper Service Required",
    status_daemon_outdated: "Status: Helper Update Required",
    status_starting: "Status: Starting...",
    status_error_prefix: "Status: Error",
    status_handshaking_prefix: "Status: Handshaking",
    status_connected_prefix: "Status: Connected",
    handshake_prefix: "Handshake ",
    handshake_suffix: "s ago",
    mode_ws: "WS Tunnel",
    mode_udp: "Direct UDP",
    profile_prefix: "Profile",
    endpoint_unset: "No Endpoint",
    endpoint_none: "No Direct Endpoint",
    speed_prefix: "Speed",
    traffic_prefix: "Traffic",

    settings_title: "Wisp Settings",
    tab_wireguard: "WireGuard",
    tab_wstunnel: "WebSocket",
    tab_general: "General",

    wg_section_hint: "Select a WireGuard profile or import a .conf / .toml file.",
    sidebar_empty: "No Profiles",
    profile_list_empty: "No profiles yet. Click \"+ Import\" above to add one.",
    profile_running_badge: "Running",
    profile_idle_badge: "Idle",
    profile_connecting_badge: "Connecting...",
    profile_disconnecting_badge: "Disconnecting...",
    label_tunnel_address: "Address",
    label_direct_endpoint: "Endpoint",
    label_internal_host: "Internal Check",
    label_allowed_ips: "AllowedIPs",
    label_enable_ws: "Enable",
    btn_import_short: "Import",
    btn_delete: "Delete",
    btn_view_all: "View All",
    btn_close: "Close",
    btn_copy: "Copy",
    btn_discard: "Discard",
    btn_save_changes: "Save Changes",
    btn_overwrite: "Overwrite",
    modal_delete_body: "This permanently removes this profile and cannot be undone.",
    modal_conflict_running_body: "This profile is currently running and cannot be overwritten. You can keep both with a new name.",
    btn_open_config_dir: "Open Config Folder",
    picker_title: "Choose WireGuard Config (.conf or .toml)",
    feedback_imported_prefix: "Imported profile",
    feedback_deleted_prefix: "Deleted profile",
    feedback_connected_prefix: "Connected",
    feedback_disconnected_prefix: "Disconnected",

    ws_section_hint: "Configure remote wstunnel server connection parameters.",
    label_server_url: "Server URL",
    label_path_prefix: "Path Prefix",
    label_remote_wg_addr: "Remote WG Addr",
    placeholder_server_url: "wss://your.ddns.com:8443",
    placeholder_path_prefix: "v1 or custom secret prefix",
    placeholder_remote_wg_addr: "127.0.0.1:51820 or port",
    label_http_headers: "HTTP Headers",
    placeholder_http_headers: "Name: Value | Name: Value",
    label_tls_verify: "Strictly verify server TLS certificate",
    label_direct_first: "Try direct UDP first, WebSocket if it fails",
    label_auto_connect: "Connect automatically and stay connected",
    label_start_at_login: "Start Wisp at login",
    label_start_at_login_hint: "Tunnels set to connect automatically then come up on their own",

    label_language: "Language",
    lang_auto: "System Default",
    lang_zh_cn: "简体中文",
    lang_en: "English",
    label_show_bar_speed: "Show live speed in status bar",
    label_show_bar_speed_hint: "Display upload and download rates beside the status bar icon",

    btn_open_config: "Open Config File",
    btn_save: "Save",
    btn_cancel: "Cancel",

    alert_action_failed: "Operation Failed",
    notify_network_disconnected_title: "Tunnel Auto-Disconnected",
    notify_daemon_installed_title: "Helper Service Ready",
    notify_daemon_installed_prefix: "Installed and started system service",
    notify_daemon_uninstalled_title: "Helper Service Uninstalled",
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
    /// Formats the disconnected configuration summary line
    pub fn format_config_summary(&self, profile: &TunnelProfile) -> String {
        let mode = if profile.wstunnel.enabled {
            format!("WS ({})", profile.wstunnel.server_url)
        } else {
            let ep = profile.wireguard.endpoint.as_deref().unwrap_or(self.endpoint_unset);
            format!("UDP ({ep})")
        };
        format!("{}: {} ({}) · {mode}", self.profile_prefix, profile.wireguard.name, profile.wireguard.address)
    }

    /// Formats the active session profile summary line
    pub fn format_active_profile(&self, name: &str, ip: &str, endpoint: &str) -> String {
        format!("{}: {name} ({ip}) · {endpoint}", self.profile_prefix)
    }

    /// Formats the live upload/download speed line
    pub fn format_speed(&self, tx: &str, rx: &str) -> String {
        format!("{}: ↑{tx}  ↓{rx}", self.speed_prefix)
    }

    /// Formats the cumulative upload/download traffic line
    pub fn format_traffic(&self, tx: &str, rx: &str) -> String {
        format!("{}: ↑{tx}  ↓{rx}", self.traffic_prefix)
    }

    /// Formats the connected status line with transport mode and handshake age
    pub fn format_connected(&self, wstunnel_enabled: bool, hs_secs: u64) -> String {
        let mode = if wstunnel_enabled { self.mode_ws } else { self.mode_udp };
        format!("{} ({mode}) · {}{hs_secs}{}", self.status_connected_prefix, self.handshake_prefix, self.handshake_suffix)
    }

    /// Formats the handshaking status line with transport mode
    pub fn format_handshaking(&self, wstunnel_enabled: bool) -> String {
        let mode = if wstunnel_enabled { self.mode_ws } else { self.mode_udp };
        format!("{} ({mode})...", self.status_handshaking_prefix)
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
            format!("已自动断开「{profile}」（{reason}）")
        } else {
            format!("\"{profile}\" was disconnected ({reason})")
        }
    }

    /// Formats a compact single-line summary of a long AllowedIPs list
    pub fn format_allowed_ips_summary(&self, first: &str, total: usize) -> String {
        if self.btn_view_all == "查看全部" {
            format!("{first} 等 {total} 条路由")
        } else {
            format!("{first} and {} more", total.saturating_sub(1))
        }
    }

    /// Formats the delete confirmation modal title
    pub fn format_delete_title(&self, name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("删除节点「{name}」？")
        } else {
            format!("Delete profile \"{name}\"?")
        }
    }

    /// Formats the sidebar profile count label
    pub fn format_profile_count(&self, count: usize) -> String {
        if self.btn_delete == "删除" {
            format!("{count} 个节点")
        } else if count == 1 {
            String::from("1 profile")
        } else {
            format!("{count} profiles")
        }
    }

    /// Formats the import conflict modal title
    pub fn format_conflict_title(&self, existing_name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("节点「{existing_name}」已存在")
        } else {
            format!("Profile \"{existing_name}\" already exists")
        }
    }

    /// Formats the import conflict modal body when overwrite is allowed
    pub fn format_conflict_body(&self, suggested_name: &str) -> String {
        if self.btn_delete == "删除" {
            format!("请选择覆盖原有配置，或重命名为「{suggested_name}」保留两者。")
        } else {
            format!("Overwrite the existing profile or keep both as \"{suggested_name}\".")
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
                "当前位于内网，无需隧道。"
            } else {
                "You are on the internal network, so the tunnel is not needed."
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
                "打开设置…",
            )
        } else {
            (
                "Allow the Wisp helper",
                "The helper is registered. In System Settings → General → Login Items & Extensions → Allow in the Background, switch Wisp on. It starts right away, and no password is needed from now on.",
                "Open Settings…",
            )
        }
    }

    /// Returns the title and text of the offer to install or update the helper
    pub fn helper_offer(&self, outdated: bool) -> (&'static str, &'static str) {
        match (outdated, self.is_chinese()) {
            (true, false) => (
                "Update the Wisp helper?",
                "This version of Wisp needs a newer helper service. Tunnels cannot connect until it is updated. Your system will ask you to allow it, or for your password.",
            ),
            (false, false) => {
                ("Install the Wisp helper?", "Wisp needs its helper service to open tunnels. Your system will ask you to allow it, or for your password.")
            }
            (true, true) => ("更新 Wisp 后台服务？", "此版本的 Wisp 需要更新后台服务，更新前无法连接隧道。系统会要求您允许，或要求输入密码。"),
            (false, true) => ("安装 Wisp 后台服务？", "Wisp 需要后台服务才能建立隧道。系统会要求您允许，或要求输入密码。"),
        }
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
    pub helper_hint: &'static str,
    pub approval_hint: &'static str,
    pub try_again: &'static str,
    pub edit_token: &'static str,
    pub edit_tunnel: &'static str,
    pub install: &'static str,
    pub update: &'static str,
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
    helper_hint: "Tunnels can’t connect without it",
    approval_hint: "Switch Wisp on under Login Items",
    try_again: "Try Again",
    edit_token: "Edit Token…",
    edit_tunnel: "Edit Tunnel…",
    install: "Install…",
    update: "Update…",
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
    settings: "Wisp Settings…",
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
    home: "当前位于内网",
    home_hint: "无需隧道",
    failed: "无法连接",
    helper_missing: "未安装后台服务",
    helper_outdated: "后台服务需要更新",
    helper_hint: "缺少它将无法连接隧道",
    approval_hint: "请在“登录项”中打开 Wisp",
    try_again: "重试",
    edit_token: "编辑令牌…",
    edit_tunnel: "编辑隧道…",
    install: "安装…",
    update: "更新…",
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
    settings: "Wisp 设置…",
    more: "更多",
};

#[cfg(test)]
mod failure_tests {
    use super::*;

    #[test]
    fn test_describe_failure() {
        let msg = Locale::En.messages();
        assert!(msg.describe_failure("home: this is the internal network, no tunnel needed").starts_with("You are on the internal network"));
        assert!(msg.describe_failure("failed to do websocket handshake: Invalid status code: 401").contains("access token (HTTP 401)"));
        assert!(msg.describe_failure("Invalid status code: 502").contains("HTTP 502"));
        assert_eq!(msg.describe_failure("route conflict"), "route conflict");
    }
}

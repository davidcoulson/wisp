//! Tunnels tab: the list of tunnels at the left, and the selected tunnel as a form in three sections with Save and Revert

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use anyhow::Result;
use egui::{Align2, Area, CornerRadius, FontId, Id, Key, Margin, Modifiers, Order, Response, Role, Sense, Stroke, Ui, WidgetInfo, pos2, vec2};
use rfd::FileDialog;
use wisp_helper_ctl::DaemonStatus;

use super::fonts::SystemFontBundle;
use super::icon::Glyph;
use super::rows;
use super::theme::{Theme, paint_left_centered_elided, scale_alpha};
use super::widgets::{Button, SegmentedControl, paint_focus_ring, set_accessible_name};
use crate::config::{ImportConflictPolicy, ImportOutcome, ProfileDraft, TunnelProfile, is_wireguard_key};
use crate::ui::i18n::Messages;

const SIDEBAR_WIDTH: f32 = 216.0;
const ROW_HEIGHT: f32 = 40.0;

#[derive(Debug, Clone)]
pub enum TunnelActionOutcome {
    Connected(String),
    Disconnected(String),
    Failed(String),
}

/// Inbound profile catalog, tunnel control and helper port defined by the settings tabs
pub trait ProfileCatalogController {
    fn daemon_status(&self) -> DaemonStatus;
    fn list_profiles(&self) -> BTreeMap<String, TunnelProfile>;
    fn running_profiles(&self) -> BTreeSet<String>;
    fn profile_path(&self, name: &str) -> Option<PathBuf>;
    fn import_profile(&mut self, path: &Path, policy: ImportConflictPolicy) -> Result<ImportOutcome>;
    fn delete_profile(&mut self, name: &str) -> Result<()>;
    /// Saves the tunnel `name` under the name in `draft`; without `name` it creates a tunnel
    fn save_draft(&mut self, name: Option<&str>, draft: &ProfileDraft) -> Result<()>;
    fn start_connect_profile(&mut self, name: &str, draft: &ProfileDraft) -> Result<()>;
    fn start_disconnect_profile(&mut self, name: &str);
    fn poll_action_outcome(&mut self) -> Option<TunnelActionOutcome>;
    /// Writes the saved tunnel `name` as a `.conf` file
    fn export_profile(&self, name: &str, path: &Path) -> Result<()>;
    /// Starts a connection test of the WebSocket server in `draft`; its result comes from `poll_server_test`
    fn start_server_test(&mut self, name: Option<&str>, draft: &ProfileDraft) -> Result<()>;
    /// Returns the milliseconds the test took, or why it failed, once
    fn poll_server_test(&mut self) -> Option<Result<u64, String>>;
    /// Version of the running helper
    fn helper_version(&self) -> Option<String>;
    /// Installs (`true`) or removes the helper in the background; the result comes from `poll_helper_change`
    fn start_helper_change(&mut self, install: bool);
    /// Returns how the change ended, once
    fn poll_helper_change(&mut self) -> Option<Result<()>>;
    /// The log of the helper and the log of the app
    fn log_paths(&self) -> [PathBuf; 2];
    fn clear_logs(&self) -> Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    General,
    Connection,
    WebSocket,
}

/// The field an error belongs to
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    Hosts,
    Endpoint,
    PublicKey,
    PresharedKey,
    Keepalive,
    AllowedIps,
    PrivateKey,
    Address,
    Dns,
    Mtu,
    ServerUrl,
    RemoteAddr,
    Ping,
    Headers,
}

impl Field {
    const fn section(self) -> Section {
        match self {
            Self::Name | Self::Hosts => Section::General,
            Self::ServerUrl | Self::RemoteAddr | Self::Ping | Self::Headers => Section::WebSocket,
            _ => Section::Connection,
        }
    }
}

/// A tunnel as the form shows it: the draft, with its lists split into rows
#[derive(Debug, Clone, PartialEq, Eq)]
struct Form {
    draft: ProfileDraft,
    allowed_ips: Vec<String>,
    dns_servers: String,
    dns_domains: String,
    headers: Vec<(String, String)>,
}

fn split_list(list: &str) -> impl Iterator<Item = &str> {
    list.split([',', ' ']).map(str::trim).filter(|entry| !entry.is_empty())
}

impl From<ProfileDraft> for Form {
    fn from(mut draft: ProfileDraft) -> Self {
        // The placeholder is no server, and would let WebSocket be switched on
        if !draft.enabled && draft.server_url == crate::config::default_server_url() {
            draft.server_url.clear();
        }
        let (servers, domains): (Vec<&str>, Vec<&str>) = split_list(&draft.dns).partition(|entry| entry.parse::<IpAddr>().is_ok());
        Self {
            allowed_ips: split_list(&draft.allowed_ips).map(str::to_owned).collect(),
            dns_servers: servers.join(", "),
            dns_domains: domains.join(", "),
            headers: draft
                .http_headers
                .split('|')
                .filter(|header| !header.trim().is_empty())
                .map(|header| {
                    header.split_once(':').map_or((header.trim().to_owned(), String::new()), |(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
                })
                .collect(),
            draft,
        }
    }
}

impl Form {
    /// Returns the draft to save, with the rows joined again
    fn to_draft(&self) -> ProfileDraft {
        ProfileDraft {
            allowed_ips: self.allowed_ips.iter().map(|ip| ip.trim()).filter(|ip| !ip.is_empty()).collect::<Vec<_>>().join(", "),
            dns: split_list(&self.dns_servers).chain(split_list(&self.dns_domains)).collect::<Vec<_>>().join(", "),
            // shortcut: a `|` inside a header value splits it in two, give the draft a list of headers if a server ever needs one
            http_headers: self.headers.iter().map(|(name, value)| format!("{}: {}", name.trim(), value.trim())).collect::<Vec<_>>().join(" | "),
            ..self.draft.clone()
        }
    }

    /// Whether `field` differs from `other`
    fn differs(&self, other: &Self, field: Field) -> bool {
        let (a, b) = (&self.draft, &other.draft);
        match field {
            Field::Name => a.name != b.name,
            Field::Hosts => a.internal_hosts != b.internal_hosts,
            Field::Endpoint => a.endpoint != b.endpoint,
            Field::PublicKey => a.peer_public_key != b.peer_public_key,
            Field::PresharedKey => a.preshared_key != b.preshared_key,
            Field::Keepalive => a.keepalive != b.keepalive,
            Field::AllowedIps => self.allowed_ips != other.allowed_ips,
            Field::PrivateKey => a.private_key != b.private_key,
            Field::Address => a.address != b.address,
            Field::Dns => self.dns_servers != other.dns_servers || self.dns_domains != other.dns_domains,
            Field::Mtu => a.mtu != b.mtu,
            Field::ServerUrl => a.server_url != b.server_url,
            Field::RemoteAddr => a.remote_wg_addr != b.remote_wg_addr,
            Field::Ping => a.ping_frequency != b.ping_frequency,
            Field::Headers => self.headers != other.headers,
        }
    }

    /// Checks every field and returns what is wrong, in the order of the form; the row checks also mark the single bad row of a list
    fn errors(&self, msg: &Messages, taken: &[String]) -> Vec<(Field, &'static str)> {
        let draft = &self.draft;
        let mut errors = Vec::new();
        let mut check = |ok: bool, field, en, zh| {
            if !ok {
                errors.push((field, msg.pick(en, zh)));
            }
        };
        let name = draft.name.trim();
        let has_port = |addr: &str| addr.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
        let number = |raw: &str, min: u32, max: u32| raw.trim().parse::<u32>().is_ok_and(|n| (min..=max).contains(&n));

        check(!name.is_empty(), Field::Name, "A tunnel needs a name.", "隧道需要一个名称。");
        check(!taken.iter().any(|other| other.to_lowercase() == name.to_lowercase()), Field::Name, "Another tunnel already has this name.", "已有同名隧道。");
        check(
            !name.starts_with('.') && !name.contains(['/', '\\', ':']),
            Field::Name,
            "A name cannot start with a dot or contain / \\ :",
            "名称不能以点开头，也不能包含 / \\ :",
        );
        let hosts_ok = draft.internal_hosts.iter().all(|(ip, host)| is_host_row(ip, host));
        check(hosts_ok, Field::Hosts, "Each row needs an IPv4 address and a host name.", "每行需要一个 IPv4 地址和主机名。");

        let endpoint = draft.endpoint.trim();
        check(
            endpoint.is_empty() || has_port(endpoint),
            Field::Endpoint,
            "Add a port, like vpn.example.com:51820.",
            "请加上端口，例如 vpn.example.com:51820。",
        );
        check(!endpoint.is_empty() || draft.enabled, Field::Endpoint, "Needed while WebSocket is off.", "未启用 WebSocket 时必填。");
        check(
            is_wireguard_key(draft.peer_public_key.trim()),
            Field::PublicKey,
            "A public key is 44 characters ending in “=”.",
            "公钥为 44 个字符，以“=”结尾。",
        );
        let preshared = draft.preshared_key.trim();
        check(
            preshared.is_empty() || is_wireguard_key(preshared),
            Field::PresharedKey,
            "A preshared key is 44 characters ending in “=”.",
            "预共享密钥为 44 个字符，以“=”结尾。",
        );
        check(number(&draft.keepalive, 0, 65535), Field::Keepalive, "Seconds, or 0 for off.", "秒数，0 表示关闭。");
        let routes: Vec<&str> = self.allowed_ips.iter().map(|ip| ip.trim()).filter(|ip| !ip.is_empty()).collect();
        check(
            !routes.is_empty() && routes.iter().all(|route| is_route(route)),
            Field::AllowedIps,
            "Each row is an IPv4 route, like 10.0.0.0/24.",
            "每行是一条 IPv4 路由，例如 10.0.0.0/24。",
        );
        check(is_wireguard_key(draft.private_key.trim()), Field::PrivateKey, "A private key is 44 characters ending in “=”.", "私钥为 44 个字符，以“=”结尾。");
        check(
            is_route(draft.address.trim()),
            Field::Address,
            "Use an IPv4 address with a prefix, like 10.0.0.2/32.",
            "请使用带前缀的 IPv4 地址，例如 10.0.0.2/32。",
        );
        let servers_ok = split_list(&self.dns_servers).all(|server| server.parse::<IpAddr>().is_ok());
        check(servers_ok, Field::Dns, "Servers are IP addresses, separated by commas.", "服务器为 IP 地址，用逗号分隔。");
        check(
            split_list(&self.dns_servers).next().is_some() || !self.dns_domains.contains('~'),
            Field::Dns,
            "A ~domain needs a DNS server.",
            "~域名 需要一个 DNS 服务器。",
        );
        check(number(&draft.mtu, 576, 9000), Field::Mtu, "A number from 576 to 9000.", "576 到 9000 之间的数字。");

        if draft.enabled {
            let url = draft.server_url.trim();
            check(is_ws_url(url), Field::ServerUrl, "Starts with wss:// or ws://.", "以 wss:// 或 ws:// 开头。");
            let remote = draft.remote_wg_addr.trim();
            check(
                remote.is_empty() || has_port(remote) || remote.parse::<u16>().is_ok(),
                Field::RemoteAddr,
                "Host and port, like 127.0.0.1:51820.",
                "主机和端口，例如 127.0.0.1:51820。",
            );
            check(self.headers.iter().all(|(name, _)| is_header_name(name)), Field::Headers, "Every header needs a name.", "每个请求头都需要名称。");
        }
        check(draft.ping_frequency.trim().is_empty() || number(&draft.ping_frequency, 1, 3600), Field::Ping, "Seconds, 1 or more.", "秒数，至少为 1。");
        errors
    }
}

fn is_ws_url(url: &str) -> bool {
    ["wss://", "ws://"].iter().any(|scheme| url.strip_prefix(scheme).is_some_and(|rest| !rest.is_empty()))
}

/// One tunnel in the list
struct Entry {
    /// Name it is saved under, `None` until a new tunnel is saved
    original: Option<String>,
    saved: Form,
    form: Form,
    /// Save was tried with errors, so that a new tunnel shows all of them from now on
    tried: bool,
}

impl Entry {
    fn load(name: &str, profile: &TunnelProfile) -> Self {
        let form = Form::from(ProfileDraft::from(profile));
        Self {
            original: Some(name.to_owned()),
            saved: form.clone(),
            form,
            tried: false,
        }
    }

    fn is_edited(&self) -> bool {
        self.original.is_none() || self.form != self.saved
    }

    /// Whether closing the window would lose something; an untouched new tunnel is nothing to lose, a duplicate is
    fn has_unsaved_work(&self) -> bool {
        self.form != self.saved || (self.original.is_none() && self.form != Form::from(ProfileDraft::new_tunnel(self.form.draft.name.clone())))
    }

    /// Whether an error of `field` is shown: a new tunnel does not start out covered in red
    fn shows_error(&self, field: Field) -> bool {
        self.original.is_some() || self.tried || self.form.differs(&self.saved, field)
    }
}

/// The last server test, with the settings it ran on so that an edit clears it
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerTest {
    Running(TestInput),
    Done(TestInput, Result<u64, String>),
}

/// What a server test depends on: the tunnel and its WebSocket fields
type TestInput = (usize, [String; 4], bool, Vec<(String, String)>);

fn test_input(index: usize, form: &Form) -> TestInput {
    let draft = &form.draft;
    let texts = [
        draft.server_url.clone(),
        draft.path_prefix.clone(),
        draft.remote_wg_addr.clone(),
        draft.ping_frequency.clone(),
    ];
    (index, texts, draft.tls_verify_certificate, form.headers.clone())
}

#[derive(Debug, Clone)]
enum Modal {
    Delete(usize),
    /// The window is closing with unsaved edits
    Unsaved,
    ImportConflict {
        path: PathBuf,
        existing_name: String,
        suggested_name: String,
    },
}

pub struct TunnelsTab {
    entries: Vec<Entry>,
    selected: usize,
    section: Section,
    running: BTreeSet<String>,
    modal: Option<Modal>,
    /// The dialog was already on screen in the last frame
    modal_open: bool,
    /// Fields whose secret is shown, by a label that is unique within the tunnel
    shown: BTreeSet<String>,
    /// What the footer says after the last action, and whether it is an error
    status: Option<(String, bool)>,
    server_test: Option<ServerTest>,
    any_saved: bool,
}

impl TunnelsTab {
    pub fn new(profiles: &BTreeMap<String, TunnelProfile>, running: BTreeSet<String>) -> Self {
        Self {
            entries: profiles.iter().map(|(name, profile)| Entry::load(name, profile)).collect(),
            selected: 0,
            section: Section::General,
            running,
            modal: None,
            modal_open: false,
            shown: BTreeSet::new(),
            status: None,
            server_test: None,
            any_saved: false,
        }
    }

    /// Whether something was saved since the last call, so that the app has to read the tunnels again
    pub const fn take_saved(&mut self) -> bool {
        std::mem::replace(&mut self.any_saved, false)
    }

    pub fn has_edits(&self) -> bool {
        self.entries.iter().any(Entry::has_unsaved_work)
    }

    /// Asks whether to save the edits, since the window is about to close
    pub fn ask_about_edits(&mut self) {
        self.modal = Some(Modal::Unsaved);
    }

    /// Selects the tunnel saved as `name`, in its WebSocket section if asked
    pub fn show_tunnel(&mut self, name: &str, websocket: bool) {
        if let Some(index) = self.entries.iter().position(|entry| entry.original.as_deref() == Some(name)) {
            self.select(index);
            if websocket {
                self.section = Section::WebSocket;
            }
        }
    }

    fn errors_of(&self, index: usize, msg: &Messages) -> Vec<(Field, &'static str)> {
        let taken: Vec<String> =
            self.entries.iter().enumerate().filter(|(other, _)| *other != index).map(|(_, entry)| entry.form.draft.name.trim().to_owned()).collect();
        self.entries[index].form.errors(msg, &taken)
    }

    /// Saves the tunnel at `index` and says in the footer how it went; returns whether it is saved
    fn save(&mut self, index: usize, msg: &Messages, catalog: &mut dyn ProfileCatalogController) -> bool {
        let running = self.is_running(index);
        let entry = &self.entries[index];
        let draft = entry.form.to_draft();
        let name = draft.name.trim().to_owned();
        let saved = catalog.save_draft(entry.original.as_deref(), &draft);
        self.status = Some(match &saved {
            Ok(()) => {
                self.entries.remove(index);
                self.reload(catalog, Some(&name));
                let text = if running {
                    msg.pick("Saved. The tunnel reconnects with the new settings.", "已保存。隧道将使用新设置重新连接。")
                } else {
                    msg.pick("Saved.", "已保存。")
                };
                (text.to_owned(), false)
            }
            Err(err) => (format!("{err:#}"), true),
        });
        saved.is_ok()
    }

    /// Saves every edited tunnel; stops at the first that cannot be saved and shows it
    fn save_all(&mut self, msg: &Messages, catalog: &mut dyn ProfileCatalogController) -> bool {
        while let Some(index) = self.entries.iter().position(Entry::has_unsaved_work) {
            let errors = self.errors_of(index, msg);
            if !errors.is_empty() || !self.save(index, msg, catalog) {
                self.selected = index;
                self.entries[index].tried = true;
                if let Some((field, _)) = errors.first() {
                    self.section = field.section();
                }
                return false;
            }
        }
        true
    }

    /// Drops every unsaved edit and every tunnel that was never saved
    fn discard_edits(&mut self) {
        self.entries.retain(|entry| entry.original.is_some());
        for entry in &mut self.entries {
            entry.form = entry.saved.clone();
        }
        self.selected = self.selected.min(self.entries.len().saturating_sub(1));
    }

    pub fn refresh_status(&mut self, catalog: &dyn ProfileCatalogController) {
        self.running = catalog.running_profiles();
    }

    fn is_running(&self, index: usize) -> bool {
        self.entries.get(index).and_then(|entry| entry.original.as_ref()).is_some_and(|name| self.running.contains(name))
    }

    fn select(&mut self, index: usize) {
        self.selected = index;
        self.section = Section::General;
        self.shown.clear();
        self.status = None;
    }

    /// Returns a name no other tunnel has, from `base`
    fn free_name(&self, base: &str) -> String {
        let taken = |name: &str| {
            self.entries
                .iter()
                .any(|entry| entry.form.draft.name.eq_ignore_ascii_case(name) || entry.original.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(name)))
        };
        (1..).map(|n| if n == 1 { base.to_owned() } else { format!("{base} {n}") }).find(|name| !taken(name)).unwrap_or_default()
    }

    fn add(&mut self, draft: ProfileDraft) {
        let form = Form::from(draft);
        self.entries.push(Entry {
            original: None,
            saved: form.clone(),
            form,
            tried: false,
        });
        self.select(self.entries.len() - 1);
    }

    /// Reads the tunnels again after the store changed, keeping the forms that have unsaved edits
    fn reload(&mut self, catalog: &dyn ProfileCatalogController, select: Option<&str>) {
        let profiles = catalog.list_profiles();
        let mut edited: Vec<Entry> = std::mem::take(&mut self.entries).into_iter().filter(Entry::is_edited).collect();
        for (name, profile) in &profiles {
            let kept = edited.iter().position(|entry| entry.original.as_deref() == Some(name)).map(|at| edited.remove(at));
            self.entries.push(kept.unwrap_or_else(|| Entry::load(name, profile)));
        }
        // New tunnels that were never saved stay at the end
        self.entries.extend(edited.into_iter().filter(|entry| entry.original.is_none()));
        self.running = catalog.running_profiles();
        self.any_saved = true;
        // Another tunnel may be selected now
        self.shown.clear();
        self.server_test = None;
        let at = select.and_then(|name| self.entries.iter().position(|entry| entry.original.as_deref() == Some(name)));
        self.selected = at.unwrap_or(self.selected).min(self.entries.len().saturating_sub(1));
    }

    pub fn show(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        let area = ui.available_rect_before_wrap();
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let column = egui::Layout::top_down(egui::Align::Min);
            ui.allocate_ui_with_layout(vec2(SIDEBAR_WIDTH, area.height()), column, |ui| self.show_sidebar(ui, theme, msg, catalog));
            ui.painter().vline(area.left() + SIDEBAR_WIDTH, area.y_range(), Stroke::new(1.0, theme.palette.border));
            ui.allocate_ui_with_layout(vec2(area.width() - SIDEBAR_WIDTH - 1.0, area.height()), column, |ui| self.show_detail(ui, theme, msg, catalog));
        });
        self.show_modals(ui.ctx(), theme, msg, catalog);
    }

    fn show_sidebar(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        const BAR: f32 = 36.0;
        let rect = ui.available_rect_before_wrap();
        ui.painter().rect_filled(rect, CornerRadius::ZERO, theme.palette.sidebar);
        let mut clicked = None;
        let mut rows = Vec::with_capacity(self.entries.len());
        ui.allocate_ui(vec2(SIDEBAR_WIDTH, rect.height() - BAR), |ui| {
            egui::ScrollArea::vertical().id_salt("tunnel_list").auto_shrink(false).show(ui, |ui| {
                egui::Frame::NONE.inner_margin(Margin::same(8)).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    for (index, entry) in self.entries.iter().enumerate() {
                        let status = if entry.is_edited() {
                            msg.pick("Edited", "已修改")
                        } else if self.is_running(index) {
                            msg.panel().connected
                        } else {
                            msg.panel().not_connected
                        };
                        let name = Some(entry.form.draft.name.trim()).filter(|name| !name.is_empty()).unwrap_or(msg.pick("Untitled", "未命名"));
                        let row = paint_tunnel_row(ui, theme, name, status, self.is_running(index), index == self.selected);
                        if row.clicked() {
                            clicked = Some(index);
                        }
                        if row.has_focus() {
                            // The arrows select here instead of moving the focus
                            let filter = egui::EventFilter {
                                vertical_arrows: true,
                                ..Default::default()
                            };
                            ui.memory_mut(|memory| memory.set_focus_lock_filter(row.id, filter));
                        }
                        rows.push(row);
                    }
                });
            });
        });
        if self.modal.is_none()
            && let Some(index) = arrow_target(ui, &rows, self.selected)
        {
            rows[index].scroll_to_me(None);
            if rows.iter().any(Response::has_focus) {
                rows[index].request_focus();
            }
            clicked = Some(index);
        }
        if let Some(index) = clicked {
            self.select(index);
        }

        ui.painter().hline(rect.x_range(), rect.bottom() - BAR, Stroke::new(1.0, theme.palette.border));
        let bar = egui::Rect::from_min_max(pos2(rect.left() + 6.0, rect.bottom() - BAR), pos2(rect.right() - 6.0, rect.bottom()));
        ui.scope_builder(egui::UiBuilder::new().max_rect(bar).layout(egui::Layout::left_to_right(egui::Align::Center)), |ui| {
            let ghost = |label| Button::ghost(label, 24.0, theme.palette.text).with_pad_x(7.0);
            let plus = Button::ghost("", 24.0, theme.palette.text).with_glyph(Glyph::Plus).with_pad_x(7.0).show(ui, theme);
            set_accessible_name(&plus, msg.pick("New tunnel", "新建隧道"));
            if plus.on_hover_text(msg.pick("New tunnel", "新建隧道")).clicked() {
                let name = self.free_name(msg.pick("New tunnel", "新隧道"));
                self.add(ProfileDraft::new_tunnel(name));
            }
            let can_remove = self.selected < self.entries.len() && !self.is_running(self.selected);
            let minus = Button::ghost("", 24.0, theme.palette.text).with_glyph(Glyph::Minus).with_pad_x(7.0).with_enabled(can_remove);
            let minus = minus.show(ui, theme);
            set_accessible_name(&minus, msg.btn_delete);
            let hint = if self.is_running(self.selected) {
                disconnect_first(msg)
            } else {
                msg.btn_delete
            };
            if minus.on_hover_text(hint).clicked() {
                self.modal = Some(Modal::Delete(self.selected));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let can_copy = self.selected < self.entries.len();
                if ghost(msg.pick("Duplicate", "复制")).with_enabled(can_copy).show(ui, theme).clicked() {
                    let mut draft = self.entries[self.selected].form.to_draft();
                    draft.name = self.free_name(&format!("{} {}", draft.name.trim(), msg.pick("copy", "副本")));
                    // Two tunnels to the same server must not both come up on their own
                    draft.auto_connect = false;
                    self.add(draft);
                }
                if ghost(msg.pick("Import…", "导入…")).show(ui, theme).clicked()
                    && let Some(path) = FileDialog::new().set_title(msg.picker_title).add_filter("WireGuard", &["conf", "toml"]).pick_file()
                {
                    self.run_import(&path, ImportConflictPolicy::Reject, catalog);
                }
            });
        });
    }

    fn show_detail(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        const FOOTER: f32 = 50.0;
        let rect = ui.available_rect_before_wrap();
        if self.selected >= self.entries.len() {
            egui::Frame::NONE.inner_margin(Margin::symmetric(20, 14)).show(ui, |ui| {
                rows::group(ui, theme, "", "", |ui, width| {
                    rows::value_row(ui, theme, width, msg.pick("No tunnels", "暂无隧道"), msg.pick("Press + or Import…", "点按 + 或“导入…”"))
                });
            });
            return;
        }
        let mut errors = self.errors_of(self.selected, msg);
        let first_error = errors.first().map(|(field, _)| field.section());
        errors.retain(|(field, _)| self.entries[self.selected].shows_error(*field));
        let running = self.is_running(self.selected);

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let dot = |section| {
                if errors.iter().any(|(field, _)| field.section() == section) {
                    " ●"
                } else {
                    ""
                }
            };
            let labels = [
                format!("{}{}", msg.pick("General", "通用"), dot(Section::General)),
                format!("{}{}", msg.pick("Connection", "连接"), dot(Section::Connection)),
                format!("WebSocket{}", dot(Section::WebSocket)),
            ];
            let options = [
                (Section::General, labels[0].as_str()),
                (Section::Connection, labels[1].as_str()),
                (Section::WebSocket, labels[2].as_str()),
            ];
            ui.add_space(20.0);
            SegmentedControl::new(&options).show(ui, theme, &mut self.section);
        });
        ui.add_space(4.0);

        let section = self.section;
        let error_of = |field| errors.iter().find(|(other, _)| *other == field).map(|(_, text)| *text);
        // A finished test arrives here; one whose settings were edited since is dropped
        let input = test_input(self.selected, &self.entries[self.selected].form);
        if let (Some(ServerTest::Running(tested)), Some(result)) = (&self.server_test, catalog.poll_server_test()) {
            self.server_test = Some(ServerTest::Done(tested.clone(), result));
        }
        let test_view = match &self.server_test {
            Some(ServerTest::Running(tested)) if *tested == input => {
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
                TestView::Running
            }
            Some(ServerTest::Done(tested, result)) if *tested == input => match result {
                Ok(millis) => TestView::Passed(*millis),
                Err(err) => TestView::Failed(msg.describe_failure(err)),
            },
            _ => TestView::Idle,
        };
        let exportable = !self.entries[self.selected].is_edited();
        let (mut export, mut run_test) = (false, false);
        ui.allocate_ui(vec2(rect.width(), rect.bottom() - FOOTER - ui.cursor().top()), |ui| {
            egui::ScrollArea::vertical().id_salt(("tunnel_form", self.selected, section as u8)).auto_shrink(false).show(ui, |ui| {
                egui::Frame::NONE
                    .inner_margin(Margin {
                        left: 20,
                        right: 20,
                        top: 8,
                        bottom: 8,
                    })
                    .show(ui, |ui| {
                        let form = &mut self.entries[self.selected].form;
                        match section {
                            Section::General => export = show_general(ui, theme, msg, form, running, exportable, &error_of),
                            Section::Connection => show_connection(ui, theme, msg, form, &mut self.shown, &error_of),
                            Section::WebSocket => run_test = show_websocket(ui, theme, msg, form, &mut self.shown, test_view, &error_of),
                        }
                    });
            });
        });

        if run_test {
            let draft = self.entries[self.selected].form.to_draft();
            let original = self.entries[self.selected].original.clone();
            self.server_test = Some(match catalog.start_server_test(original.as_deref(), &draft) {
                Ok(()) => ServerTest::Running(input.clone()),
                Err(err) => ServerTest::Done(input.clone(), Err(format!("{err:#}"))),
            });
        }
        if export && let Some(name) = self.entries[self.selected].original.clone() {
            let picked = FileDialog::new().set_file_name(format!("{name}.conf")).save_file();
            if let Some(path) = picked {
                self.status = Some(match catalog.export_profile(&name, &path) {
                    Ok(()) => (msg.pick("Exported. The file contains the private key.", "已导出。该文件包含私钥。").to_owned(), false),
                    Err(err) => (format!("{err:#}"), true),
                });
            }
        }

        // Footer
        ui.painter().hline(rect.x_range(), rect.bottom() - FOOTER, Stroke::new(1.0, theme.palette.border));
        let bar = egui::Rect::from_min_max(pos2(rect.left() + 20.0, rect.bottom() - FOOTER), pos2(rect.right() - 20.0, rect.bottom()));
        let edited = self.entries[self.selected].is_edited();
        let (mut save, mut cancel, mut go_to) = (false, false, None);
        ui.scope_builder(egui::UiBuilder::new().max_rect(bar).layout(egui::Layout::right_to_left(egui::Align::Center)), |ui| {
            let can_save = edited && errors.is_empty();
            save = Button::primary(msg.btn_save, 64.0).with_height(28.0).with_enabled(can_save).show(ui, theme).clicked()
                || (can_save && self.modal.is_none() && ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::S)));
            ui.add_space(8.0);
            let undo = if self.entries[self.selected].original.is_some() {
                msg.pick("Revert", "还原")
            } else {
                msg.pick("Discard", "放弃")
            };
            cancel = Button::secondary(undo, 64.0).with_height(28.0).with_enabled(edited).show(ui, theme).clicked();
            ui.add_space(10.0);
            let (text, is_error) = match (errors.first(), &self.status) {
                (Some((field, text)), _) => {
                    let section = match field.section() {
                        Section::General => msg.pick("General", "通用"),
                        Section::Connection => msg.pick("Connection", "连接"),
                        Section::WebSocket => "WebSocket",
                    };
                    go_to = Some(field.section());
                    (format!("{section}: {text}"), true)
                }
                (None, Some((text, is_error))) => (text.clone(), *is_error),
                (None, None) if edited && running => {
                    (msg.pick("Stays connected with the old settings until you save.", "保存前，将保持使用旧设置的连接。").to_owned(), false)
                }
                _ => (String::new(), false),
            };
            let color = if is_error { theme.palette.danger } else { theme.palette.secondary };
            let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
            if paint_left_centered_elided(ui, rect, &text, FontId::proportional(12.0), color).1 {
                response.clone().on_hover_text(&text);
            }
            if !response.clicked() {
                go_to = None;
            }
        });
        if let Some(section) = go_to {
            self.section = section;
        }
        if cancel {
            self.status = None;
            self.shown.clear();
            if self.entries[self.selected].original.is_some() {
                let entry = &mut self.entries[self.selected];
                entry.form = entry.saved.clone();
            } else if self.entries[self.selected].has_unsaved_work() {
                self.modal = Some(Modal::Delete(self.selected));
            } else {
                self.entries.remove(self.selected);
                self.selected = self.selected.saturating_sub(1);
            }
        }
        if save {
            if let Some(section) = first_error {
                self.entries[self.selected].tried = true;
                self.section = section;
            } else {
                self.save(self.selected, msg, catalog);
            }
        }
    }

    fn run_import(&mut self, path: &Path, policy: ImportConflictPolicy, catalog: &mut dyn ProfileCatalogController) {
        match catalog.import_profile(path, policy) {
            Ok(ImportOutcome::Imported(profile)) => {
                let name = profile.wireguard.name;
                // An overwritten tunnel shows what was imported, not older edits
                self.entries.retain(|entry| entry.original.as_deref() != Some(&name));
                self.reload(catalog, Some(&name));
                self.section = Section::General;
                self.status = None;
            }
            Ok(ImportOutcome::Conflict { existing_name, suggested_name }) => {
                self.modal = Some(Modal::ImportConflict {
                    existing_name,
                    suggested_name,
                    path: path.to_path_buf(),
                });
            }
            Err(err) => self.status = Some((format!("{err:#}"), true)),
        }
    }

    fn show_modals(&mut self, ctx: &egui::Context, theme: &Theme, msg: &Messages, catalog: &mut dyn ProfileCatalogController) {
        let Some(modal) = self.modal.clone() else {
            self.modal_open = false;
            return;
        };
        // Return presses the focused button, so the default one gets the focus as the dialog opens
        let opened = !std::mem::replace(&mut self.modal_open, true);
        let default = |button: Response| {
            if opened {
                button.request_focus();
            }
            button.clicked()
        };
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.modal = None;
            return;
        }
        let screen = ctx.content_rect();
        let mut close = false;
        Area::new(Id::unique("wisp_modal_scrim")).order(Order::Middle).fixed_pos(screen.min).show(ctx, |ui| {
            // Keeps Tab inside the dialog
            ctx.memory_mut(|memory| memory.set_modal_layer(ui.layer_id()));
            let (rect, response) = ui.allocate_exact_size(screen.size(), Sense::CLICK);
            ui.painter().rect_filled(rect, CornerRadius::ZERO, theme.palette.scrim);
            close = response.clicked();
        });
        let card = |ui: &mut Ui, title: &str, body: &str, buttons: &mut dyn FnMut(&mut Ui)| {
            modal_card_frame(theme).show(ui, |ui| {
                ui.set_width(320.0);
                ui.label(egui::RichText::new(title).font(SystemFontBundle::semibold(13.0)).color(theme.palette.text));
                ui.add_space(6.0);
                ui.add(egui::Label::new(egui::RichText::new(body).size(11.5).color(theme.palette.secondary)).wrap());
                ui.add_space(16.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| buttons(ui));
            });
        };
        let area = Area::new(Id::unique("wisp_modal")).order(Order::Foreground).anchor(Align2::CENTER_TOP, vec2(0.0, 110.0));
        match modal {
            Modal::Unsaved => {
                let (mut save, mut discard) = (false, false);
                area.show(ctx, |ui| {
                    card(
                        ui,
                        msg.pick("Save the changes to your tunnels?", "要保存对隧道的更改吗？"),
                        msg.pick("Your changes are lost if you don't save them.", "如果不保存，更改将会丢失。"),
                        &mut |ui| {
                            save = default(Button::primary(msg.btn_save, 64.0).with_height(28.0).show(ui, theme));
                            ui.add_space(8.0);
                            close |= Button::secondary(msg.btn_cancel, 64.0).with_height(28.0).show(ui, theme).clicked();
                            ui.add_space(8.0);
                            discard = Button::secondary(msg.pick("Don't Save", "不保存"), 84.0).with_height(28.0).show(ui, theme).clicked();
                        },
                    );
                });
                if discard {
                    self.discard_edits();
                }
                if save || discard {
                    self.modal = None;
                    // What could not be saved is shown, and the window stays
                    if discard || self.save_all(msg, catalog) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    return;
                }
            }
            Modal::Delete(index) => {
                let Some(entry) = self.entries.get(index) else {
                    self.modal = None;
                    return;
                };
                let mut confirmed = false;
                // The saved name, since that is the tunnel that goes, whatever the form says now
                let title = msg.format_delete_title(entry.original.as_deref().unwrap_or(entry.form.draft.name.trim()));
                area.show(ctx, |ui| {
                    card(
                        ui,
                        &title,
                        msg.pick("Its keys and settings are deleted from this Mac.", "其密钥和设置将从这台电脑上删除。"),
                        &mut |ui| {
                            confirmed = Button::danger_solid(msg.btn_delete, 64.0).with_height(28.0).show(ui, theme).clicked();
                            ui.add_space(8.0);
                            close |= default(Button::secondary(msg.btn_cancel, 64.0).with_height(28.0).show(ui, theme));
                        },
                    );
                });
                if confirmed {
                    self.modal = None;
                    if let Some(Err(err)) = entry.original.as_ref().map(|name| catalog.delete_profile(name)) {
                        // Still there, so its form and edits stay
                        self.status = Some((format!("{err:#}"), true));
                        return;
                    }
                    self.status = None;
                    self.entries.remove(index);
                    self.reload(catalog, None);
                    self.selected = index.min(self.entries.len().saturating_sub(1));
                    return;
                }
            }
            Modal::ImportConflict {
                path,
                existing_name,
                suggested_name,
            } => {
                let is_running = self.running.contains(&existing_name);
                let mut chosen = None;
                let body = if is_running {
                    msg.modal_conflict_running_body.to_owned()
                } else {
                    msg.format_conflict_body(&suggested_name)
                };
                area.show(ctx, |ui| {
                    card(ui, &msg.format_conflict_title(&existing_name), &body, &mut |ui| {
                        if default(Button::primary(&msg.format_keep_both(&suggested_name), 76.0).with_height(28.0).show(ui, theme)) {
                            chosen = Some(ImportConflictPolicy::Rename);
                        }
                        ui.add_space(8.0);
                        if Button::danger_solid(msg.btn_overwrite, 60.0).with_height(28.0).with_enabled(!is_running).show(ui, theme).clicked() {
                            chosen = Some(ImportConflictPolicy::Overwrite);
                        }
                        ui.add_space(8.0);
                        close |= Button::secondary(msg.btn_cancel, 60.0).with_height(28.0).show(ui, theme).clicked();
                    });
                });
                if let Some(policy) = chosen {
                    self.modal = None;
                    self.run_import(&path, policy, catalog);
                    return;
                }
            }
        }
        if close {
            self.modal = None;
        }
    }
}

/// Why a running tunnel has a fixed name and no delete
fn disconnect_first(msg: &Messages) -> &'static str {
    msg.pick("Disconnect to rename or delete", "断开连接后才能重命名或删除")
}

type ErrorOf<'a> = &'a dyn Fn(Field) -> Option<&'static str>;

/// Returns whether Export was pressed
fn show_general(ui: &mut Ui, theme: &Theme, msg: &Messages, form: &mut Form, running: bool, exportable: bool, error_of: ErrorOf) -> bool {
    let draft = &mut form.draft;
    let note = if running { disconnect_first(msg) } else { "" };
    rows::group(ui, theme, "", note, |ui, width| {
        if running {
            // The store refuses to rename a running tunnel
            rows::value_row(ui, theme, width, msg.pick("Name", "名称"), &draft.name);
        } else {
            rows::text_row(ui, theme, width, msg.pick("Name", "名称"), "", &mut draft.name, "", error_of(Field::Name));
        }
        rows::divider(ui, theme);
        rows::switch_row(ui, theme, width, msg.pick("Connect automatically and stay connected", "自动连接并保持连接"), "", &mut draft.auto_connect, true);
    });

    rows::group(ui, theme, msg.pick("How it connects", "连接方式"), "", |ui, width| {
        let has_url = is_ws_url(draft.server_url.trim());
        let can_switch = draft.enabled || has_url;
        let hint = if can_switch {
            msg.pick("Carries the tunnel over HTTPS where UDP is blocked", "在 UDP 被屏蔽时通过 HTTPS 承载隧道")
        } else {
            msg.pick("Add a server URL in the WebSocket section first", "请先在 WebSocket 部分填写服务器 URL")
        };
        rows::switch_row(ui, theme, width, msg.pick("Use WebSocket", "使用 WebSocket"), hint, &mut draft.enabled, can_switch);
        rows::divider(ui, theme);
        let has_endpoint = !draft.endpoint.trim().is_empty();
        let hint = if !has_endpoint {
            msg.pick("Add an endpoint in the Connection section first", "请先在“连接”部分填写端点")
        } else if !draft.enabled {
            msg.pick("Needs WebSocket. Without it, Wisp always connects directly", "需要 WebSocket。未启用时 Wisp 始终直连")
        } else {
            msg.pick("Uses WebSocket only if this gets no answer", "仅在直连无应答时使用 WebSocket")
        };
        let usable = has_endpoint && draft.enabled;
        // Shown as off while it cannot apply, without losing the stored choice
        let mut shown = draft.direct_first && usable;
        if rows::switch_row(ui, theme, width, msg.pick("Try a direct connection first", "先尝试直连"), hint, &mut shown, usable) {
            draft.direct_first = shown;
        }
    });

    let note = msg.pick(
        "Wisp looks up each address. If one returns its name, you are at home and this tunnel stays off.",
        "Wisp 会查询每个地址。若其中一个返回对应的名称，说明您在家庭网络中，此隧道保持关闭。",
    );
    rows::group(ui, theme, msg.pick("Home network", "家庭网络"), note, |ui, width| {
        ui.add_space(8.0);
        let mut remove = None;
        for (index, (ip, host)) in draft.internal_hosts.iter_mut().enumerate() {
            let invalid = !is_host_row(ip, host);
            ui.horizontal(|ui| {
                let label = msg.pick("IP address", "IP 地址");
                rows::field(ui, theme, 130.0, label, ip, label, invalid, true);
                ui.add_space(6.0);
                let label = msg.pick("Expected reverse DNS name", "预期的反向 DNS 名称");
                rows::field(ui, theme, width - 130.0 - 12.0 - 24.0, label, host, label, invalid, true);
                ui.add_space(6.0);
                if rows::remove_button(ui, theme, msg.pick("Remove", "移除")) {
                    remove = Some(index);
                }
            });
            ui.add_space(6.0);
        }
        if let Some(index) = remove {
            draft.internal_hosts.remove(index);
        }
        if let Some(error) = error_of(Field::Hosts) {
            ui.label(egui::RichText::new(error).size(11.5).color(theme.palette.danger));
        }
        if rows::add_button(ui, theme, msg.pick("Add check", "添加检查")) {
            draft.internal_hosts.push(Default::default());
        }
    });

    let mut export = false;
    rows::group(ui, theme, "", "", |ui, width| {
        let hint = if exportable {
            msg.pick("A .conf file. It contains the private key.", "一个 .conf 文件，其中包含私钥。")
        } else {
            msg.pick("Save the tunnel first", "请先保存隧道")
        };
        let label = msg.pick("Export configuration", "导出配置");
        export = rows::button_row(ui, theme, width, label, hint, &[(msg.pick("Export…", "导出…"), exportable)]).is_some();
    });
    export
}

fn show_connection(ui: &mut Ui, theme: &Theme, msg: &Messages, form: &mut Form, shown: &mut BTreeSet<String>, error_of: ErrorOf) {
    let show_hide = (msg.pick("Show", "显示"), msg.pick("Hide", "隐藏"));
    let generate = msg.pick("Generate", "生成");
    let mut secret = |ui: &mut Ui, width: f32, label: &str, value: &mut String, placeholder: &str, field: Field| {
        let mut is_shown = shown.contains(label);
        // An empty private key has nothing to show, so its button makes one
        let can_generate = field == Field::PrivateKey && value.is_empty();
        let labels = if can_generate { (generate, generate) } else { show_hide };
        let before = is_shown;
        rows::secret_row(ui, theme, width, label, value, placeholder, error_of(field), &mut is_shown, labels);
        if can_generate && is_shown != before {
            *value = crate::config::new_private_key();
            is_shown = false;
        }
        if is_shown {
            shown.insert(label.to_owned());
        } else {
            shown.remove(label);
        }
    };
    let none = msg.pick("none", "无");
    rows::group(ui, theme, msg.pick("Server", "服务器"), "", |ui, width| {
        let draft = &mut form.draft;
        rows::text_row(ui, theme, width, msg.pick("Endpoint", "端点"), "", &mut draft.endpoint, "host:port", error_of(Field::Endpoint));
        rows::divider(ui, theme);
        rows::text_row(ui, theme, width, msg.pick("Public key", "公钥"), "", &mut draft.peer_public_key, "", error_of(Field::PublicKey));
        rows::divider(ui, theme);
        secret(ui, width, msg.pick("Preshared key", "预共享密钥"), &mut draft.preshared_key, none, Field::PresharedKey);
        rows::divider(ui, theme);
        rows::text_row(
            ui,
            theme,
            width,
            msg.pick("Keepalive", "保活"),
            msg.pick("seconds, 0 is off", "秒，0 为关闭"),
            &mut draft.keepalive,
            "",
            error_of(Field::Keepalive),
        );
    });

    rows::group(
        ui,
        theme,
        msg.pick("Allowed IPs", "允许的 IP"),
        msg.pick("Traffic to these networks goes through the tunnel.", "发往这些网络的流量经过隧道。"),
        |ui, width| {
            ui.add_space(8.0);
            let mut remove = None;
            // Without any route, the empty rows are what is wrong
            let no_routes = form.allowed_ips.iter().all(|route| route.trim().is_empty());
            for (index, route) in form.allowed_ips.iter_mut().enumerate() {
                let invalid = if route.trim().is_empty() { no_routes } else { !is_route(route.trim()) };
                ui.horizontal(|ui| {
                    let label = msg.pick("Network", "网络");
                    rows::field(ui, theme, width - 6.0 - 24.0, label, route, label, invalid, true);
                    ui.add_space(6.0);
                    if rows::remove_button(ui, theme, msg.pick("Remove", "移除")) {
                        remove = Some(index);
                    }
                });
                ui.add_space(6.0);
            }
            if let Some(index) = remove {
                form.allowed_ips.remove(index);
            }
            if let Some(error) = error_of(Field::AllowedIps) {
                ui.label(egui::RichText::new(error).size(11.5).color(theme.palette.danger));
            }
            if rows::add_button(ui, theme, msg.pick("Add network", "添加网络")) {
                form.allowed_ips.push(String::new());
            }
        },
    );

    rows::group(ui, theme, msg.pick("This computer", "本机"), "", |ui, width| {
        secret(ui, width, msg.pick("Private key", "私钥"), &mut form.draft.private_key, "", Field::PrivateKey);
        rows::divider(ui, theme);
        let public = crate::config::public_key_of(&form.draft.private_key);
        match public {
            Some(public) => rows::copy_row(ui, theme, width, msg.pick("Public key", "公钥"), &public, msg.pick("Copy", "拷贝")),
            None => rows::value_row(ui, theme, width, msg.pick("Public key", "公钥"), "–"),
        }
        rows::divider(ui, theme);
        rows::text_row(ui, theme, width, msg.pick("Address", "地址"), "", &mut form.draft.address, "10.0.0.2/32", error_of(Field::Address));
        rows::divider(ui, theme);
        rows::text_row(ui, theme, width, msg.pick("DNS servers", "DNS 服务器"), "", &mut form.dns_servers, none, error_of(Field::Dns));
        rows::divider(ui, theme);
        let hint = msg.pick("~domain sends only that domain to these servers", "~域名 表示仅该域名使用这些服务器");
        rows::text_row(ui, theme, width, msg.pick("DNS domains", "DNS 域名"), hint, &mut form.dns_domains, none, None);
        rows::divider(ui, theme);
        rows::text_row(ui, theme, width, "MTU", "", &mut form.draft.mtu, "", error_of(Field::Mtu));
    });
}

/// What the row of the server test shows
enum TestView {
    Idle,
    Running,
    Passed(u64),
    Failed(String),
}

/// Returns whether Test was pressed
fn show_websocket(ui: &mut Ui, theme: &Theme, msg: &Messages, form: &mut Form, shown: &mut BTreeSet<String>, test: TestView, error_of: ErrorOf) -> bool {
    let note = if form.draft.enabled {
        ""
    } else {
        msg.pick("WebSocket is off. Turn it on in General.", "WebSocket 已关闭。请在“通用”中打开。")
    };
    rows::group(ui, theme, msg.pick("Server", "服务器"), note, |ui, width| {
        let draft = &mut form.draft;
        rows::text_row(ui, theme, width, msg.pick("Server URL", "服务器 URL"), "", &mut draft.server_url, "wss://vpn.example.com", error_of(Field::ServerUrl));
        rows::divider(ui, theme);
        rows::text_row(ui, theme, width, msg.pick("Path prefix", "路径前缀"), "", &mut draft.path_prefix, "v1", None);
        rows::divider(ui, theme);
        let hint = msg.pick("as the server reaches it", "服务器访问它时使用的地址");
        rows::text_row(
            ui,
            theme,
            width,
            msg.pick("WireGuard address", "WireGuard 地址"),
            hint,
            &mut draft.remote_wg_addr,
            "127.0.0.1:51820",
            error_of(Field::RemoteAddr),
        );
        rows::divider(ui, theme);
        rows::text_row(ui, theme, width, msg.pick("Ping every", "Ping 间隔"), msg.pick("seconds", "秒"), &mut draft.ping_frequency, "", error_of(Field::Ping));
        rows::divider(ui, theme);
        let hint = if draft.tls_verify_certificate {
            ""
        } else {
            msg.pick("Off: anyone in between can pose as the server", "关闭后，中间人可以冒充服务器")
        };
        rows::switch_row(ui, theme, width, msg.pick("Verify TLS certificate", "验证 TLS 证书"), hint, &mut draft.tls_verify_certificate, true);
    });

    let mut run_test = false;
    rows::group(ui, theme, "", "", |ui, width| {
        let has_url = is_ws_url(form.draft.server_url.trim());
        let passed;
        let hint = match &test {
            _ if !has_url => msg.pick("Add a server URL first", "请先填写服务器 URL"),
            TestView::Passed(millis) => {
                passed = if msg.pick("", "zh").is_empty() {
                    format!("✓ The wstunnel server answered in {millis} ms")
                } else {
                    format!("✓ wstunnel 服务器在 {millis} 毫秒内应答")
                };
                passed.as_str()
            }
            TestView::Failed(_) => "",
            _ => msg.pick("Uses the settings on this page, saved or not", "使用此页上的设置，无论是否已保存"),
        };
        let running = matches!(test, TestView::Running);
        let button = if running {
            msg.pick("Testing…", "正在测试…")
        } else {
            msg.pick("Test", "测试")
        };
        run_test = rows::button_row(ui, theme, width, msg.pick("Test the server", "测试服务器"), hint, &[(button, has_url && !running)]).is_some();
        if let TestView::Failed(reason) = &test {
            let intro = msg
                .pick("The server did not accept the connection. Check the URL, path prefix and headers.", "服务器未接受连接。请检查 URL、路径前缀和请求头。");
            ui.add(egui::Label::new(egui::RichText::new(format!("{intro} ({reason})")).size(11.5).color(theme.palette.danger)).wrap());
            ui.add_space(6.0);
        }
    });

    rows::group(ui, theme, msg.pick("HTTP headers", "HTTP 请求头"), "", |ui, width| {
        ui.add_space(8.0);
        let show_hide = (msg.pick("Show", "显示"), msg.pick("Hide", "隐藏"));
        let mut remove = None;
        for (index, (name, value)) in form.headers.iter_mut().enumerate() {
            let invalid = !is_header_name(name);
            ui.horizontal(|ui| {
                let label = msg.pick("Header", "名称");
                rows::field(ui, theme, 170.0, label, name, label, invalid, true);
                ui.add_space(6.0);
                let key = format!("header {index}");
                let mut is_shown = shown.contains(&key);
                let label = msg.pick("Value", "值");
                rows::secret_field(ui, theme, width - 170.0 - 12.0 - 24.0, label, value, label, false, &mut is_shown, show_hide);
                if is_shown {
                    shown.insert(key);
                } else {
                    shown.remove(&key);
                }
                ui.add_space(6.0);
                if rows::remove_button(ui, theme, msg.pick("Remove", "移除")) {
                    remove = Some(index);
                }
            });
            ui.add_space(6.0);
        }
        if let Some(index) = remove {
            form.headers.remove(index);
            shown.retain(|key| !key.starts_with("header "));
        }
        if let Some(error) = error_of(Field::Headers) {
            ui.label(egui::RichText::new(error).size(11.5).color(theme.palette.danger));
        }
        if rows::add_button(ui, theme, msg.pick("Add header", "添加请求头")) {
            form.headers.push(Default::default());
        }
    });
    run_test
}

/// Returns the row the up and down keys go to, while the list or nothing at all has the focus
fn arrow_target(ui: &Ui, rows: &[Response], selected: usize) -> Option<usize> {
    if !rows.iter().any(Response::has_focus) && ui.memory(|memory| memory.focused()).is_some() {
        return None;
    }
    let (up, down) = ui.input(|i| (i.key_pressed(Key::ArrowUp), i.key_pressed(Key::ArrowDown)));
    let index = if up { selected.checked_sub(1)? } else { selected + usize::from(down) };
    (index != selected && index < rows.len()).then_some(index)
}

fn paint_tunnel_row(ui: &mut Ui, theme: &Theme, name: &str, status: &str, running: bool, selected: bool) -> Response {
    let palette = theme.palette;
    let (rect, response) = ui.allocate_exact_size(vec2(SIDEBAR_WIDTH - 16.0, ROW_HEIGHT), Sense::click());
    response.widget_info(|| WidgetInfo::selected(Role::RadioButton, true, selected, format!("{name}, {status}")));
    if ui.is_rect_visible(rect) {
        if selected {
            ui.painter().rect_filled(rect, CornerRadius::same(7), palette.action);
        } else if response.hovered() {
            ui.painter().rect_filled(rect, CornerRadius::same(7), palette.row_hover);
        }
        let (text, dim) = if selected {
            (palette.on_action, scale_alpha(palette.on_action, 0.8))
        } else {
            (palette.text, palette.secondary)
        };
        let disc = pos2(rect.left() + 20.0, rect.center().y);
        let (fill, mark) = match (selected, running) {
            (true, _) => (scale_alpha(palette.on_action, 0.25), palette.on_action),
            (false, true) => (palette.action, palette.on_action),
            (false, false) => (palette.control, palette.secondary),
        };
        ui.painter().circle_filled(disc, 12.0, fill);
        paint_shield(ui.painter(), disc, 6.5, mark);
        let text_rect = |top: f32, height: f32| egui::Rect::from_min_size(pos2(rect.left() + 40.0, rect.top() + top), vec2(rect.width() - 48.0, height));
        paint_left_centered_elided(ui, text_rect(5.0, 17.0), name, SystemFontBundle::medium(12.5), text);
        paint_left_centered_elided(ui, text_rect(21.0, 14.0), status, FontId::proportional(11.0), dim);
        paint_focus_ring(ui, palette, &response, rect, 7);
    }
    response
}

/// Paints a filled shield of half-width `r` around `center`
pub fn paint_shield(painter: &egui::Painter, center: egui::Pos2, r: f32, color: egui::Color32) {
    let at = |x: f32, y: f32| pos2(center.x + x * r, center.y + y * r);
    let points = vec![
        at(0.0, -1.15),
        at(1.0, -0.8),
        at(1.0, 0.1),
        at(0.7, 0.75),
        at(0.0, 1.2),
        at(-0.7, 0.75),
        at(-1.0, 0.1),
        at(-1.0, -0.8),
    ];
    painter.add(egui::Shape::convex_polygon(points, color, Stroke::NONE));
}

fn modal_card_frame(theme: &Theme) -> egui::Frame {
    let shadow = egui::epaint::Shadow {
        offset: [0, 16],
        blur: 36,
        spread: 0,
        color: egui::Color32::from_rgba_unmultiplied_const(0, 0, 0, 0x38),
    };
    egui::Frame::new()
        .fill(theme.palette.card)
        .stroke(Stroke::new(1.0, theme.palette.border))
        .corner_radius(CornerRadius::same(12))
        .shadow(shadow)
        .inner_margin(Margin::same(16))
}

/// Whether `route` is an IPv4 network with a prefix
fn is_route(route: &str) -> bool {
    route.split_once('/').is_some_and(|(ip, prefix)| ip.parse::<Ipv4Addr>().is_ok() && prefix.parse::<u8>().is_ok_and(|p| p <= 32))
}

fn is_host_row(ip: &str, host: &str) -> bool {
    format!("{} {}", ip.trim(), host.trim()).parse::<wisp_helper_ctl::InternalHost>().is_ok()
}

fn is_header_name(name: &str) -> bool {
    !name.trim().is_empty() && !name.contains(':')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::i18n::Locale;

    fn sample() -> Form {
        let key = format!("{}=", "A".repeat(43));
        Form::from(ProfileDraft {
            name: "Home".into(),
            private_key: key.clone(),
            peer_public_key: key,
            endpoint: "vpn.example.com:51820".into(),
            address: "10.0.0.2/32".into(),
            allowed_ips: "10.0.0.0/24, 192.168.1.0/24".into(),
            dns: "10.0.0.1, ~example.com, corp.example".into(),
            http_headers: "X-Token: abc:def | X-Two: 2".into(),
            ..ProfileDraft::new_tunnel(String::new())
        })
    }

    #[test]
    fn test_form_splits_lists_and_joins_them_again() {
        let form = sample();
        assert_eq!(form.allowed_ips, ["10.0.0.0/24", "192.168.1.0/24"]);
        assert_eq!((form.dns_servers.as_str(), form.dns_domains.as_str()), ("10.0.0.1", "~example.com, corp.example"));
        assert_eq!(form.headers, [("X-Token".to_owned(), "abc:def".to_owned()), ("X-Two".to_owned(), "2".to_owned())]);
        assert_eq!(form.to_draft(), form.draft);
        let mut profile = TunnelProfile::default();
        profile.apply_draft(form.to_draft()).unwrap();
        assert_eq!(Form::from(ProfileDraft::from(&profile)), form);
    }

    #[test]
    fn test_discard_drops_edits_and_new_tunnels() {
        let mut tab = TunnelsTab::new(&BTreeMap::new(), BTreeSet::new());
        let saved = sample();
        let mut form = saved.clone();
        form.draft.name = "renamed".to_owned();
        tab.entries.push(Entry {
            original: Some("office".to_owned()),
            saved,
            form,
            tried: false,
        });
        tab.add(sample().to_draft());
        assert!(tab.has_edits());
        tab.discard_edits();
        assert!(!tab.has_edits());
        // An untouched new tunnel is nothing to ask about, a duplicate is
        tab.add(ProfileDraft::new_tunnel("New tunnel".to_owned()));
        assert!(!tab.has_edits());
        tab.discard_edits();
        assert_eq!((tab.entries.len(), tab.selected), (1, 0));
    }

    /// A store without tunnels that accepts every delete
    struct NoTunnels;

    impl ProfileCatalogController for NoTunnels {
        fn daemon_status(&self) -> DaemonStatus {
            unreachable!()
        }
        fn list_profiles(&self) -> BTreeMap<String, TunnelProfile> {
            BTreeMap::new()
        }
        fn running_profiles(&self) -> BTreeSet<String> {
            BTreeSet::new()
        }
        fn profile_path(&self, _: &str) -> Option<PathBuf> {
            unreachable!()
        }
        fn import_profile(&mut self, _: &Path, _: ImportConflictPolicy) -> Result<ImportOutcome> {
            unreachable!()
        }
        fn delete_profile(&mut self, _: &str) -> Result<()> {
            Ok(())
        }
        fn save_draft(&mut self, _: Option<&str>, _: &ProfileDraft) -> Result<()> {
            unreachable!()
        }
        fn start_connect_profile(&mut self, _: &str, _: &ProfileDraft) -> Result<()> {
            unreachable!()
        }
        fn start_disconnect_profile(&mut self, _: &str) {}
        fn poll_action_outcome(&mut self) -> Option<TunnelActionOutcome> {
            None
        }
        fn export_profile(&self, _: &str, _: &Path) -> Result<()> {
            unreachable!()
        }
        fn start_server_test(&mut self, _: Option<&str>, _: &ProfileDraft) -> Result<()> {
            unreachable!()
        }
        fn poll_server_test(&mut self) -> Option<Result<u64, String>> {
            None
        }
        fn helper_version(&self) -> Option<String> {
            None
        }
        fn start_helper_change(&mut self, _: bool) {}
        fn poll_helper_change(&mut self) -> Option<Result<()>> {
            None
        }
        fn log_paths(&self) -> [PathBuf; 2] {
            unreachable!()
        }
        fn clear_logs(&self) -> Result<()> {
            unreachable!()
        }
    }

    #[test]
    fn test_keys_move_the_selection_and_answer_the_delete_dialog() {
        let ctx = egui::Context::default();
        SystemFontBundle::load().install(&ctx);
        let mut tab = TunnelsTab::new(&BTreeMap::new(), BTreeSet::new());
        for name in ["one", "two"] {
            tab.entries.push(Entry {
                original: Some(name.to_owned()),
                saved: sample(),
                form: sample(),
                tried: false,
            });
        }
        let press = |tab: &mut TunnelsTab, key: Option<Key>| {
            let events = key.map(|key| egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            });
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 560.0))),
                events: events.into_iter().collect(),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| tab.show(ui, &Theme::light(), Locale::En.messages(), &mut NoTunnels));
            output.textures_delta.clear();
        };
        press(&mut tab, None);
        press(&mut tab, Some(Key::ArrowDown));
        assert_eq!(tab.selected, 1);
        press(&mut tab, Some(Key::ArrowDown));
        assert_eq!(tab.selected, 1);

        // Return cancels a delete, and Tab goes to Delete, not to what is behind the dialog
        tab.modal = Some(Modal::Delete(1));
        press(&mut tab, None);
        press(&mut tab, None);
        press(&mut tab, Some(Key::Enter));
        assert!(tab.modal.is_none() && tab.entries.len() == 2);
        tab.modal = Some(Modal::Delete(1));
        for key in [None, None, None, Some(Key::Tab), None, Some(Key::Enter)] {
            press(&mut tab, key);
        }
        assert!(tab.modal.is_none() && tab.entries.is_empty());
    }

    #[test]
    fn test_new_tunnel_shows_errors_only_of_edited_fields() {
        let mut tab = TunnelsTab::new(&BTreeMap::new(), BTreeSet::new());
        tab.add(ProfileDraft::new_tunnel("New tunnel".to_owned()));
        let entry = &mut tab.entries[0];
        assert!(!entry.shows_error(Field::Address));
        entry.form.draft.address = "10.0.0".into();
        assert!(entry.shows_error(Field::Address) && !entry.shows_error(Field::PublicKey));
        entry.tried = true;
        assert!(entry.shows_error(Field::PublicKey));
    }

    #[test]
    fn test_row_checks_tell_the_bad_row_apart() {
        assert!(is_route("10.2.0.0/15") && !is_route("2003::/3") && !is_route("10.2.0.0") && !is_route("10.2.0.0/33"));
        assert!(is_host_row(" 10.2.0.1 ", "router.example.com") && !is_host_row("10.2.0.1", "") && !is_host_row("fe80::1", "router.example.com"));
        assert!(is_header_name("X-Token") && !is_header_name(" ") && !is_header_name("X: y"));
    }

    #[test]
    fn test_errors_name_the_field_and_follow_the_websocket_switch() {
        let msg = Locale::En.messages();
        let fields = |form: &Form, taken: &[String]| form.errors(msg, taken).into_iter().map(|(field, _)| field).collect::<Vec<_>>();
        let form = sample();
        assert!(fields(&form, &[]).is_empty());
        assert_eq!(fields(&form, &["home".into()]), [Field::Name]);

        let mut bad = form.clone();
        bad.draft.endpoint.clear();
        bad.draft.mtu = "90000".into();
        bad.allowed_ips.push("fd00::/8".into());
        bad.draft.internal_hosts.push(("10.0.0.1".into(), String::new()));
        bad.headers.push((String::new(), "x".into()));
        assert_eq!(fields(&bad, &[]), [Field::Hosts, Field::Endpoint, Field::AllowedIps, Field::Mtu]);
        // With WebSocket on no endpoint is needed, but its own fields are checked
        bad.draft.enabled = true;
        assert_eq!(fields(&bad, &[]), [Field::Hosts, Field::AllowedIps, Field::Mtu, Field::ServerUrl, Field::Headers]);
        assert_eq!(Field::Headers.section(), Section::WebSocket);
    }
}

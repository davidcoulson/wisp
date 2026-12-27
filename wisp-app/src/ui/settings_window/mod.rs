//! Standalone cross-platform settings windows rendered with `eframe` / `egui` inside `--settings`

mod advanced_tab;
mod fonts;
mod general_tab;
mod icon;
mod rows;
mod theme;
mod tunnels_tab;
mod widgets;

use std::io::BufRead as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
#[cfg(target_os = "macos")]
use egui::Sense;
use egui::{CornerRadius, FontId, Margin, Stroke, ViewportBuilder, ViewportCommand, pos2, vec2};

use self::advanced_tab::AdvancedTab;
use self::fonts::SystemFontBundle;
use self::general_tab::{GeneralTab, GeneralValues};
use self::theme::Theme;
use self::tunnels_tab::TunnelsTab;
use crate::config::AppSettings;
use crate::ui::i18n::{Locale, Messages};
use crate::ui::{SettingsPage, WindowRequest};

pub use self::tunnels_tab::{ProfileCatalogController, TunnelActionOutcome};

const WINDOW_SIZE: [f32; 2] = [760.0, 600.0];
const WINDOW_MIN_SIZE: [f32; 2] = [680.0, 440.0];
const TOOLBAR_HEIGHT: f32 = 58.0;
const STATUS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

/// Exit outcome reported by [`SettingsWindow::run`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsWindowResult {
    /// Changes were persisted and the parent process should reload
    Saved,
    /// Window closed without persisting changes
    Cancelled,
}

/// Inbound settings persistence controller port defined by [`SettingsWindow`]
pub trait SettingsController {
    fn load_settings(&self) -> AppSettings;
    fn save_settings(&mut self, settings: &AppSettings) -> Result<()>;
    /// Asks the menu bar app to look for a newer release; it answers with a dialog
    fn request_update_check(&self) -> Result<()>;
    /// Tells the menu bar app that something was saved, so that it applies it now
    fn notify_saved(&self);
    /// Returns whether the app starts when the user logs in
    fn start_at_login(&self) -> bool;
    /// Switches starting at login on or off
    fn set_start_at_login(&mut self, enabled: bool) -> Result<()>;
    fn config_dir(&self) -> PathBuf;
}

/// Standalone settings window rendering either the tunnel manager or general preferences
pub struct SettingsWindow {
    page: SettingsPage,
    profiles: Box<dyn ProfileCatalogController>,
    settings: Box<dyn SettingsController>,

    msg: &'static Messages,
    general: GeneralTab,
    tunnels: TunnelsTab,
    advanced: AdvancedTab,
    /// What the General tab showed when it was last saved
    general_saved: GeneralValues,

    theme: Theme,
    system_theme: egui::Theme,

    saved: Arc<AtomicBool>,
    /// What the menu bar app asks of this window
    requests: mpsc::Receiver<WindowRequest>,
    last_status_poll: Instant,
    validation_error: Option<String>,
}

impl SettingsWindow {
    /// Launches the requested native settings window and blocks until closed
    pub fn run(page: SettingsPage, settings: Box<dyn SettingsController>, profiles: Box<dyn ProfileCatalogController>) -> Result<SettingsWindowResult> {
        let initial_settings = settings.load_settings();
        let initial_msg = Locale::resolve(initial_settings.language).messages();
        let window_title = window_title_for(page, initial_msg);

        let saved = Arc::new(AtomicBool::new(false));
        let saved_flag = Arc::clone(&saved);

        let options = eframe::NativeOptions {
            viewport: settings_viewport(window_title),
            system_font_fallback: false,
            ..eframe::NativeOptions::default()
        };

        eframe::run_native(
            window_title,
            options,
            Box::new(move |cc| {
                SystemFontBundle::load().install(&cc.egui_ctx);
                let system_theme = Theme::sync_platform_theme(&cc.egui_ctx);
                let theme = Theme::for_egui(system_theme);
                theme.apply(&cc.egui_ctx);

                let loaded_settings = settings.load_settings();
                let msg = Locale::resolve(loaded_settings.language).messages();
                let tunnels = TunnelsTab::new(&profiles.list_profiles(), profiles.running_profiles());
                let advanced = AdvancedTab::new(profiles.as_ref());
                let general_saved = (loaded_settings.language, loaded_settings.show_speed_in_bar, settings.start_at_login(), loaded_settings.check_for_updates);
                let general = GeneralTab::new(general_saved);

                let (ask, requests) = mpsc::channel();
                let ctx = cc.egui_ctx.clone();
                std::thread::spawn(move || {
                    for request in std::io::stdin().lock().lines().map_while(std::io::Result::ok).filter_map(|line| WindowRequest::parse(&line)) {
                        if ask.send(request).is_err() {
                            return;
                        }
                        ctx.request_repaint();
                    }
                });

                Ok(Box::new(Self {
                    msg,
                    page,
                    theme,
                    general,
                    profiles,
                    settings,
                    tunnels,
                    advanced,
                    general_saved,
                    system_theme,
                    saved: saved_flag,
                    requests,
                    last_status_poll: Instant::now(),
                    validation_error: None,
                }))
            }),
        )
        .map_err(|err| anyhow!("failed to run settings window: {err}"))?;

        if saved.load(Ordering::Acquire) {
            Ok(SettingsWindowResult::Saved)
        } else {
            Ok(SettingsWindowResult::Cancelled)
        }
    }

    fn apply_theme(&mut self, ctx: &egui::Context, theme: Theme) {
        self.theme = theme;
        self.theme.apply(ctx);
    }

    /// Saves the General tab as soon as something on it changed
    fn apply_general(&mut self) {
        let shown = self.general.values();
        if shown == self.general_saved {
            return;
        }
        let next_settings = AppSettings {
            language: shown.0,
            show_speed_in_bar: shown.1,
            check_for_updates: shown.3,
            // The menu may have changed the rest while this window was open
            ..self.settings.load_settings()
        };
        let login_saved = if shown.2 == self.settings.start_at_login() {
            Ok(())
        } else {
            self.settings.set_start_at_login(shown.2)
        };
        self.validation_error = login_saved.and_then(|()| self.settings.save_settings(&next_settings)).err().map(|err| format!("{err:#}"));
        // Also after a failure, so that it is not tried again on every frame
        self.general_saved = shown;
        self.mark_saved();
    }

    fn mark_saved(&self) {
        self.saved.store(true, Ordering::Release);
        self.settings.notify_saved();
    }

    fn show_page(&mut self, ctx: &egui::Context, page: SettingsPage) {
        self.page = page;
        self.validation_error = None;
        ctx.send_viewport_cmd(ViewportCommand::Title(window_title_for(page, self.msg).to_owned()));
    }

    /// Does what the menu bar app asked for, and asks about unsaved edits before the window closes
    fn handle_requests(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::W)) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        while let Ok(request) = self.requests.try_recv() {
            match request {
                WindowRequest::UpdateChecked => self.advanced.update_checked(),
                WindowRequest::Close => ctx.send_viewport_cmd(ViewportCommand::Close),
                WindowRequest::Show { page, tunnel } => {
                    self.show_page(ctx, page);
                    if let Some((name, websocket)) = tunnel {
                        self.tunnels.show_tunnel(&name, websocket);
                    }
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                    #[cfg(target_os = "macos")]
                    bring_forward();
                }
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) && self.tunnels.has_edits() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.show_page(ctx, SettingsPage::Tunnels);
            self.tunnels.ask_about_edits();
            ctx.send_viewport_cmd(ViewportCommand::Focus);
        }
    }

    /// Shows the three tabs, macOS preferences style, and switches on a click
    fn show_toolbar(&mut self, ui: &mut egui::Ui) {
        let theme = self.theme;
        let tabs = [SettingsPage::General, SettingsPage::Tunnels, SettingsPage::Advanced];
        egui::Panel::top("settings_tabs").exact_size(TOOLBAR_HEIGHT).frame(egui::Frame::NONE).show_separator_line(false).show(ui, |ui| {
            let bar = ui.max_rect();
            const TAB: egui::Vec2 = vec2(78.0, 46.0);
            let left = bar.center().x - (TAB.x * 3.0 + 8.0) / 2.0;
            for (index, tab) in tabs.into_iter().enumerate() {
                let rect = egui::Rect::from_min_size(pos2(left + (TAB.x + 4.0) * index as f32, bar.top() + 4.0), TAB);
                let response = ui.interact(rect, ui.scope_id().with(("tab", index)), egui::Sense::click());
                let selected = self.page == tab;
                let title = window_title_for(tab, self.msg);
                response.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, true, selected, title));
                if selected {
                    ui.painter().rect_filled(rect, CornerRadius::same(7), theme.palette.control);
                } else if response.hovered() {
                    ui.painter().rect_filled(rect, CornerRadius::same(7), theme.palette.row_hover);
                }
                let color = if selected { theme.palette.accent_text } else { theme.palette.secondary };
                paint_tab_icon(ui.painter(), tab, pos2(rect.center().x, rect.top() + 16.0), color);
                let font = if selected {
                    fonts::SystemFontBundle::medium(11.0)
                } else {
                    FontId::proportional(11.0)
                };
                ui.painter().text(pos2(rect.center().x, rect.bottom() - 10.0), egui::Align2::CENTER_CENTER, title, font, color);
                widgets::paint_focus_ring(ui, theme.palette, &response, rect, 7);
                if response.clicked() {
                    self.show_page(ui.ctx(), tab);
                }
            }
            ui.painter().hline(bar.x_range(), bar.bottom(), Stroke::new(1.0, theme.palette.border));
        });
    }

    #[cfg(target_os = "macos")]
    fn show_titlebar(&self, ui: &mut egui::Ui) {
        let title = window_title_for(self.page, self.msg);
        egui::Panel::top("settings_title").exact_size(theme::TITLEBAR_HEIGHT).frame(egui::Frame::NONE).show_separator_line(false).show(ui, |ui| {
            let rect = ui.max_rect();
            let drag = ui.interact(rect, ui.scope_id().with("title_drag"), Sense::DRAG);
            if drag.drag_started() {
                ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
            }
            self.theme.paint_window_title(ui, rect, title);
            ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, self.theme.palette.softline));
        });
    }
}

impl eframe::App for SettingsWindow {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let current = ui.ctx().theme();
        if current != self.system_theme {
            self.system_theme = current;
            self.apply_theme(ui.ctx(), Theme::for_egui(current));
        }

        self.handle_requests(ui.ctx());
        if self.tunnels.take_saved() {
            self.mark_saved();
        }
        if self.last_status_poll.elapsed() >= STATUS_REFRESH_INTERVAL {
            self.tunnels.refresh_status(self.profiles.as_ref());
            self.advanced.refresh(self.profiles.as_ref());
            self.last_status_poll = Instant::now();
        }
        ui.ctx().request_repaint_after(STATUS_REFRESH_INTERVAL);

        self.theme.paint_backdrop(ui);

        #[cfg(target_os = "macos")]
        {
            self.show_titlebar(ui);
            frame.set_traffic_lights_position(ui.ctx(), egui::Rangef::new(0.0, theme::TITLEBAR_HEIGHT), theme::TITLE_PAD_X);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = frame;

        self.show_toolbar(ui);
        let theme = self.theme;
        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
            if self.page == SettingsPage::Tunnels {
                self.tunnels.show(ui, &theme, self.msg, self.profiles.as_mut());
                return;
            }
            egui::ScrollArea::vertical().id_salt(("settings_page", self.page as u8)).auto_shrink(false).show(ui, |ui| {
                egui::Frame::NONE
                    .inner_margin(Margin {
                        left: 20,
                        right: 20,
                        top: 14,
                        bottom: 18,
                    })
                    .show(ui, |ui| {
                        if let Some(error) = &self.validation_error {
                            ui.label(egui::RichText::new(error).size(12.0).color(theme.palette.danger));
                            ui.add_space(8.0);
                        }
                        if self.page == SettingsPage::General {
                            if self.general.show(ui, &theme, self.msg) {
                                self.msg = Locale::resolve(self.general.values().0).messages();
                                ui.ctx().send_viewport_cmd(ViewportCommand::Title(window_title_for(self.page, self.msg).to_owned()));
                            }
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(self.msg.pick("Changes here apply at once.", "此处的更改立即生效。"))
                                    .size(11.0)
                                    .color(theme.palette.secondary),
                            );
                            self.apply_general();
                        } else {
                            self.advanced.show(ui, &theme, self.msg, self.profiles.as_mut(), self.settings.as_ref());
                        }
                    });
            });
        });
    }
}

/// Paints the icon of a tab around `center`: a sun-like gear, a shield, or three sliders
fn paint_tab_icon(painter: &egui::Painter, tab: SettingsPage, center: egui::Pos2, color: egui::Color32) {
    let stroke = Stroke::new(1.7, color);
    match tab {
        SettingsPage::General => {
            painter.circle_stroke(center, 4.5, stroke);
            for tick in 0..8 {
                let (sin, cos) = (f32::from(tick as u8) * std::f32::consts::FRAC_PI_4).sin_cos();
                painter.line_segment([center + vec2(cos, sin) * 7.0, center + vec2(cos, sin) * 9.5], stroke);
            }
        }
        SettingsPage::Tunnels => tunnels_tab::paint_shield(painter, center, 8.0, color),
        SettingsPage::Advanced => {
            for (row, knob) in [(-6.0, 3.0), (0.0, -4.0), (6.0, 1.0)] {
                painter.line_segment([center + vec2(-9.0, row), center + vec2(9.0, row)], stroke);
                painter.circle_filled(center + vec2(knob, row), 3.0, color);
            }
        }
    }
}

fn window_title_for(page: SettingsPage, msg: &Messages) -> &'static str {
    match page {
        SettingsPage::General => msg.pick("General", "通用"),
        SettingsPage::Tunnels => msg.panel().tunnels,
        SettingsPage::Advanced => msg.pick("Advanced", "高级"),
    }
}

fn settings_viewport(title: &str) -> ViewportBuilder {
    let viewport = ViewportBuilder::default().with_title(title).with_inner_size(WINDOW_SIZE).with_min_inner_size(WINDOW_MIN_SIZE);

    #[cfg(target_os = "macos")]
    {
        viewport.with_fullsize_content_view(true).with_title_shown(false).with_titlebar_shown(false).with_titlebar_buttons_shown(true)
    }
    #[cfg(not(target_os = "macos"))]
    {
        viewport
    }
}

/// Index of the screen frame (x, y, width, height) that holds the point
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn screen_at(frames: &[[f64; 4]], point: [f64; 2]) -> Option<usize> {
    frames.iter().position(|[x, y, w, h]| (*x..x + w).contains(&point[0]) && (*y..y + h).contains(&point[1]))
}

/// Brings the window to the front of the Space and the screen the pointer is on: a window left on another
/// desktop or display would otherwise look as if Settings did nothing
#[cfg(target_os = "macos")]
fn bring_forward() {
    use objc2_app_kit::{NSApplication, NSEvent, NSScreen, NSWindowCollectionBehavior};
    let Some(mtm) = objc2::MainThreadMarker::new() else { return };
    let app = NSApplication::sharedApplication(mtm);
    let mouse = NSEvent::mouseLocation();
    let screens = NSScreen::screens(mtm);
    let frames: Vec<[f64; 4]> = screens.iter().map(|screen| screen.frame()).map(|f| [f.origin.x, f.origin.y, f.size.width, f.size.height]).collect();
    let target = screen_at(&frames, [mouse.x, mouse.y]).map(|index| screens.objectAtIndex(index));
    for window in app.windows() {
        window.setCollectionBehavior(NSWindowCollectionBehavior::MoveToActiveSpace);
        if window.isMiniaturized() {
            window.deminiaturize(None);
        }
        if let Some(target) = &target
            && window.screen().as_ref() != Some(target)
        {
            let (area, size) = (target.visibleFrame(), window.frame().size);
            let x = area.origin.x + (area.size.width - size.width) / 2.0;
            let y = area.origin.y + (area.size.height - size.height) / 2.0;
            window.setFrameOrigin(objc2_foundation::NSPoint::new(x, y));
        }
        window.makeKeyAndOrderFront(None);
    }
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
}

#[cfg(test)]
mod screen_tests {
    #[test]
    fn test_screen_at_picks_the_screen_under_the_pointer() {
        let frames = [[0.0, 0.0, 1512.0, 982.0], [1512.0, -200.0, 2560.0, 1440.0]];
        assert_eq!(super::screen_at(&frames, [100.0, 100.0]), Some(0));
        assert_eq!(super::screen_at(&frames, [1600.0, -100.0]), Some(1));
        assert_eq!(super::screen_at(&frames, [-5.0, 0.0]), None);
    }
}

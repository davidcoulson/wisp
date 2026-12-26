//! General preferences card section (UI language segmented control status bar speed and start at login toggles)

use egui::{FontId, Margin, Sense, Ui, vec2};

use super::fonts::SystemFontBundle;
use super::theme::{CARD_PAD, FORM_COL_GAP, Theme, paint_left_centered_text};
use super::widgets::{SegmentedControl, ToggleSwitch};
use crate::config::Language;
use crate::system::login_item;
use crate::ui::i18n::Messages;
use crate::ui::menu::StatusIcon;

/// General UI preferences card state and rendering
pub struct GeneralTab {
    language: Language,
    show_speed_in_bar: bool,
    start_at_login: bool,
    check_for_updates: bool,
}

/// Language, speed in the bar, start at login and the daily update check
pub type GeneralValues = (Language, bool, bool, bool);

impl GeneralTab {
    /// Initializes general preferences from persisted values
    pub const fn new((language, show_speed_in_bar, start_at_login, check_for_updates): GeneralValues) -> Self {
        Self {
            language,
            show_speed_in_bar,
            start_at_login,
            check_for_updates,
        }
    }

    /// Returns what the tab currently shows
    pub const fn values(&self) -> GeneralValues {
        (self.language, self.show_speed_in_bar, self.start_at_login, self.check_for_updates)
    }

    /// Renders the general preferences card; returns `true` if language changed
    pub fn show(&mut self, ui: &mut Ui, theme: &Theme, msg: &Messages) -> bool {
        let card_outer_w = ui.available_width();
        let inner_w = (card_outer_w - f32::from(CARD_PAD) * 2.0).max(240.0);
        let mut language_changed = false;

        theme.card_frame(Margin::same(CARD_PAD)).show(ui, |ui| {
            ui.set_width(inner_w);

            ui.horizontal(|ui| {
                let (label_rect, _) = ui.allocate_exact_size(vec2(104.0, 30.0), Sense::hover());
                paint_left_centered_text(ui, label_rect, msg.label_language, SystemFontBundle::medium(12.0), theme.palette.text);
                ui.add_space(FORM_COL_GAP);

                let options = [(Language::Auto, msg.lang_auto), (Language::ZhCn, msg.lang_zh_cn), (Language::En, msg.lang_en)];
                language_changed = SegmentedControl::new(&options).show(ui, theme, &mut self.language);
            });

            if StatusIcon::supports_bar_title() {
                toggle_row(ui, theme, inner_w, msg.label_show_bar_speed, msg.label_show_bar_speed_hint, &mut self.show_speed_in_bar);
            }
            if login_item::is_supported() {
                toggle_row(ui, theme, inner_w, msg.label_start_at_login, msg.label_start_at_login_hint, &mut self.start_at_login);
            }
            // Only the macOS app updates itself
            if cfg!(target_os = "macos") {
                let title = msg.pick("Check for updates daily", "每天检查更新");
                let hint = msg.pick("Notifies you. Nothing is downloaded until you choose to update", "仅发送通知，选择更新后才会下载");
                toggle_row(ui, theme, inner_w, title, hint, &mut self.check_for_updates);
            }
        });

        language_changed
    }
}

fn toggle_row(ui: &mut Ui, theme: &Theme, inner_w: f32, title: &str, hint: &str, value: &mut bool) {
    ui.add_space(12.0);
    theme.paint_hairline(ui);
    ui.add_space(12.0);

    ui.horizontal(|ui| {
        ui.set_width(inner_w);
        let text_w = (inner_w - 42.0).max(160.0);
        ui.vertical(|ui| {
            let (title_r, _) = ui.allocate_exact_size(vec2(text_w, 18.0), Sense::hover());
            paint_left_centered_text(ui, title_r, title, SystemFontBundle::medium(12.0), theme.palette.text);
            ui.add_space(2.0);
            let (hint_r, _) = ui.allocate_exact_size(vec2(text_w, 15.0), Sense::hover());
            paint_left_centered_text(ui, hint_r, hint, FontId::proportional(11.0), theme.palette.secondary);
        });

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ToggleSwitch::new(title).show(ui, theme, value);
        });
    });
}

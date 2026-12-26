//! Rows and groups shared by the settings tabs: a titled card of rows with a label at the left and a control at the right

use egui::{FontId, Margin, Role, Sense, Ui, WidgetInfo, vec2};

use super::fonts::SystemFontBundle;
use super::theme::{Theme, paint_left_centered_elided};
use super::widgets::{Button, TextInput, ToggleSwitch, set_accessible_name};

pub const LABEL_WIDTH: f32 = 150.0;
pub const FIELD_HEIGHT: f32 = 26.0;
const ROW_PAD_X: i8 = 12;
const GAP: f32 = 12.0;

/// Draws a card with an optional `title` above and `note` below, and returns the width its rows may use
pub fn group(ui: &mut Ui, theme: &Theme, title: &str, note: &str, rows: impl FnOnce(&mut Ui, f32)) {
    let width = ui.available_width();
    if !title.is_empty() {
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            ui.label(egui::RichText::new(title).font(SystemFontBundle::semibold(12.0)).color(theme.palette.text));
        });
        ui.add_space(5.0);
    }
    theme.card_frame(Margin::symmetric(ROW_PAD_X, 2)).show(ui, |ui| {
        let inner = width - f32::from(ROW_PAD_X) * 2.0 - 2.0;
        ui.set_width(inner);
        rows(ui, inner);
    });
    if !note.is_empty() {
        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            ui.add_space(4.0);
            ui.label(egui::RichText::new(note).size(11.0).color(theme.palette.secondary));
        });
    }
    ui.add_space(14.0);
}

/// Separates two rows of a group
pub fn divider(ui: &mut Ui, theme: &Theme) {
    theme.paint_hairline(ui);
}

fn label_cell(ui: &mut Ui, theme: &Theme, width: f32, label: &str, hint: &str) {
    ui.vertical(|ui| {
        let height = if hint.is_empty() { FIELD_HEIGHT } else { 18.0 };
        let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
        response.widget_info(|| WidgetInfo::labeled(Role::Label, true, label));
        paint_left_centered_elided(ui, rect, label, SystemFontBundle::medium(12.5), theme.palette.text);
        if !hint.is_empty() {
            let (rect, response) = ui.allocate_exact_size(vec2(width, 15.0), Sense::hover());
            response.widget_info(|| WidgetInfo::labeled(Role::Label, true, hint));
            if paint_left_centered_elided(ui, rect, hint, FontId::proportional(11.0), theme.palette.secondary).1 {
                response.on_hover_text(hint);
            }
        }
    });
}

fn error_line(ui: &mut Ui, theme: &Theme, error: Option<&str>) {
    if let Some(error) = error {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            ui.label(egui::RichText::new(error).size(11.5).color(theme.palette.danger));
        });
        ui.add_space(4.0);
    }
}

/// A field without a label of its own; `name` is what a screen reader calls it
#[allow(clippy::too_many_arguments)]
pub fn field(ui: &mut Ui, theme: &Theme, width: f32, name: &str, value: &mut String, placeholder: &str, invalid: bool, enabled: bool) -> bool {
    let input = TextInput {
        width,
        height: FIELD_HEIGHT,
        font_size: 12.0,
        mono: false,
        enabled,
        invalid,
        placeholder,
        name,
    };
    input.show(ui, theme, value).changed()
}

/// A field that shows dots until `shown`; an empty one can always be typed or pasted into
#[allow(clippy::too_many_arguments)]
pub fn secret_field(
    ui: &mut Ui,
    theme: &Theme,
    width: f32,
    name: &str,
    value: &mut String,
    placeholder: &str,
    invalid: bool,
    shown: &mut bool,
    labels: (&str, &str),
) -> bool {
    let button = Button::secondary(if *shown { labels.1 } else { labels.0 }, 52.0).with_height(FIELD_HEIGHT).with_pad_x(8.0);
    let field_width = width - button.measure(ui) - 6.0;
    let changed = if *shown || value.is_empty() {
        field(ui, theme, field_width, name, value, placeholder, invalid, true)
    } else {
        let mut dots = "•".repeat(value.chars().count().min(32));
        field(ui, theme, field_width, name, &mut dots, "", invalid, false);
        false
    };
    ui.add_space(6.0);
    if button.show(ui, theme).clicked() {
        *shown = !*shown;
    }
    changed
}

/// Label, optional hint under it, and a text field that fills the rest; returns whether the text changed
#[allow(clippy::too_many_arguments)]
pub fn text_row(ui: &mut Ui, theme: &Theme, width: f32, label: &str, hint: &str, value: &mut String, placeholder: &str, error: Option<&str>) -> bool {
    ui.add_space(6.0);
    let changed = ui
        .horizontal(|ui| {
            label_cell(ui, theme, LABEL_WIDTH, label, hint);
            ui.add_space(GAP);
            field(ui, theme, width - LABEL_WIDTH - GAP, label, value, placeholder, error.is_some(), true)
        })
        .inner;
    error_line(ui, theme, error);
    ui.add_space(6.0);
    changed
}

#[allow(clippy::too_many_arguments)]
pub fn secret_row(
    ui: &mut Ui,
    theme: &Theme,
    width: f32,
    label: &str,
    value: &mut String,
    placeholder: &str,
    error: Option<&str>,
    shown: &mut bool,
    labels: (&str, &str),
) -> bool {
    ui.add_space(6.0);
    let changed = ui
        .horizontal(|ui| {
            label_cell(ui, theme, LABEL_WIDTH, label, "");
            ui.add_space(GAP);
            secret_field(ui, theme, width - LABEL_WIDTH - GAP, label, value, placeholder, error.is_some(), shown, labels)
        })
        .inner;
    error_line(ui, theme, error);
    ui.add_space(6.0);
    changed
}

/// Label and hint with a switch at the right; a disabled switch shows `value` without changing it
pub fn switch_row(ui: &mut Ui, theme: &Theme, width: f32, label: &str, hint: &str, value: &mut bool, enabled: bool) -> bool {
    ui.add_space(6.0);
    let before = *value;
    ui.horizontal(|ui| {
        label_cell(ui, theme, width - 44.0, label, hint);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let mut switch = ToggleSwitch::new(label);
            switch.enabled = enabled;
            let mut shown = *value;
            switch.show(ui, theme, &mut shown);
            if enabled {
                *value = shown;
            }
        });
    });
    ui.add_space(6.0);
    before != *value
}

/// Label and hint with a read-only value at the right
pub fn value_row(ui: &mut Ui, theme: &Theme, width: f32, label: &str, value: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        label_cell(ui, theme, LABEL_WIDTH, label, "");
        ui.add_space(GAP);
        value_cell(ui, theme, width - LABEL_WIDTH - GAP, value);
    });
    ui.add_space(6.0);
}

/// A read-only value with a button that copies it
pub fn copy_row(ui: &mut Ui, theme: &Theme, width: f32, label: &str, value: &str, copy: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let button = Button::secondary(copy, 52.0).with_height(FIELD_HEIGHT).with_pad_x(8.0);
        label_cell(ui, theme, LABEL_WIDTH, label, "");
        ui.add_space(GAP);
        value_cell(ui, theme, width - LABEL_WIDTH - GAP - button.measure(ui) - 6.0, value);
        ui.add_space(6.0);
        if button.show(ui, theme).clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
    });
    ui.add_space(6.0);
}

fn value_cell(ui: &mut Ui, theme: &Theme, width: f32, value: &str) {
    let (rect, response) = ui.allocate_exact_size(vec2(width, FIELD_HEIGHT), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, value));
    let font = FontId::proportional(12.5);
    let text_width = ui.painter().layout_no_wrap(value.to_owned(), font.clone(), theme.palette.secondary).size().x;
    // Flush right like the switches and buttons of the other rows; a value wider than the row is cut at its end
    let rect = rect.with_min_x((rect.right() - text_width.ceil()).max(rect.left()));
    if paint_left_centered_elided(ui, rect, value, font, theme.palette.secondary).1 {
        response.on_hover_text(value);
    }
}

/// Label and hint with buttons at the right, the first one rightmost; returns the index of the clicked one
pub fn button_row(ui: &mut Ui, theme: &Theme, width: f32, label: &str, hint: &str, buttons: &[(&str, bool)]) -> Option<usize> {
    ui.add_space(6.0);
    let mut clicked = None;
    ui.horizontal(|ui| {
        let made: Vec<_> =
            buttons.iter().map(|(text, enabled)| Button::secondary(text, 56.0).with_height(FIELD_HEIGHT).with_pad_x(12.0).with_enabled(*enabled)).collect();
        let buttons_width: f32 = made.iter().map(|button| button.measure(ui) + 8.0).sum();
        label_cell(ui, theme, (width - buttons_width).max(80.0), label, hint);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            for (index, button) in made.iter().enumerate() {
                if button.show(ui, theme).clicked() {
                    clicked = Some(index);
                }
                ui.add_space(8.0);
            }
        });
    });
    ui.add_space(6.0);
    clicked
}

/// The round button that removes a list row
pub fn remove_button(ui: &mut Ui, theme: &Theme, name: &str) -> bool {
    let response = Button::secondary("−", 24.0).with_height(FIELD_HEIGHT).with_pad_x(0.0).show(ui, theme);
    set_accessible_name(&response, name);
    response.clicked()
}

/// The button under a list that adds a row
pub fn add_button(ui: &mut Ui, theme: &Theme, label: &str) -> bool {
    ui.add_space(4.0);
    let clicked = Button::secondary(label, 60.0).with_height(FIELD_HEIGHT).with_pad_x(12.0).show(ui, theme).clicked();
    ui.add_space(8.0);
    clicked
}

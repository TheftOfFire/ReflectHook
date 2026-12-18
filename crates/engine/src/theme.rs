//! ReflectHook's look: "flat minimal" (flat square-ish buttons, a navy primary
//! button, red-text destructive buttons, underlined tabs) and one point bigger
//! text everywhere except monospace (Connections / Intercept content).
//!
//! `apply` runs once at startup. The helpers below give individual buttons
//! their role styling without touching the global style.

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke};

pub const NAVY: Color32 = Color32::from_rgb(15, 27, 50);
pub const TEAL: Color32 = Color32::from_rgb(47, 184, 201);
pub const TEAL_DARK: Color32 = Color32::from_rgb(30, 149, 165);
const DANGER: Color32 = Color32::from_rgb(180, 35, 35);
const DANGER_HOVER: Color32 = Color32::from_rgb(251, 229, 229);

pub fn apply(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        // One size up for all UI text; monospace stays as is.
        for (text_style, font) in style.text_styles.iter_mut() {
            if *text_style != egui::TextStyle::Monospace {
                font.size += 1.0;
            }
        }
        style.spacing.button_padding = egui::vec2(12.0, 6.0);

        let radius = CornerRadius::same(4);
        let light = !style.visuals.dark_mode;
        let w = &mut style.visuals.widgets;
        for state in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
            state.corner_radius = radius;
        }
        if light {
            w.inactive.weak_bg_fill = Color32::from_rgb(233, 236, 241);
            w.inactive.bg_stroke = Stroke::NONE;
            w.hovered.weak_bg_fill = Color32::from_rgb(219, 224, 232);
            w.hovered.bg_stroke = Stroke::NONE;
            w.active.weak_bg_fill = Color32::from_rgb(203, 210, 221);
            w.active.bg_stroke = Stroke::NONE;
        }
    });
}

/// The main action on a screen (navy, teal on hover).
pub fn primary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.scope(|ui| {
        let w = &mut ui.visuals_mut().widgets;
        w.inactive.weak_bg_fill = NAVY;
        w.hovered.weak_bg_fill = TEAL_DARK;
        w.active.weak_bg_fill = TEAL;
        for state in [&mut w.inactive, &mut w.hovered, &mut w.active] {
            state.fg_stroke.color = Color32::WHITE;
        }
        ui.add(egui::Button::new(text))
    })
    .inner
}

/// Remove / Close: plain red text, pale red background on hover.
pub fn danger_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.scope(|ui| {
        let w = &mut ui.visuals_mut().widgets;
        w.inactive.weak_bg_fill = Color32::TRANSPARENT;
        w.hovered.weak_bg_fill = DANGER_HOVER;
        w.active.weak_bg_fill = DANGER_HOVER;
        for state in [&mut w.inactive, &mut w.hovered, &mut w.active] {
            state.fg_stroke.color = DANGER;
        }
        ui.add(egui::Button::new(text))
    })
    .inner
}

/// A tab: plain text with a teal underline when selected.
pub fn tab_button(ui: &mut egui::Ui, selected: bool, text: &str) -> egui::Response {
    let color = if selected { ui.visuals().strong_text_color() } else { ui.visuals().weak_text_color() };
    let response = ui.add(egui::Button::new(RichText::new(text).color(color)).frame(false).min_size(egui::vec2(0.0, 30.0)));
    if selected || response.hovered() {
        let r = response.rect;
        let line = egui::Rect::from_min_max(egui::pos2(r.left() + 4.0, r.bottom() - 3.0), egui::pos2(r.right() - 4.0, r.bottom()));
        let fill = if selected { TEAL } else { TEAL.gamma_multiply(0.4) };
        ui.painter().rect_filled(line, 0.0, fill);
    }
    response
}

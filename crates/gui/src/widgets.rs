

use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

use crate::theme::{self, Tokens};


pub fn card(t: &Tokens) -> Frame {
    Frame::new()
        .fill(t.card)
        .stroke(Stroke::new(1.0, t.card_border))
        .corner_radius(CornerRadius::same(t.radius as u8))
        .inner_margin(Margin::same(8))
}


pub fn strip(fill: egui::Color32) -> Frame {
    Frame::new()
        .fill(fill)
        .inner_margin(Margin::symmetric(6, 4))
}


pub fn caption(ui: &mut Ui, text: &str) {
    let t = Tokens::get(ui.ctx());
    ui.label(
        RichText::new(text.to_uppercase())
            .font(theme::semibold(10.5))
            .color(t.text_faint),
    );
}


pub fn status_dot(ui: &mut Ui, color: egui::Color32, text: impl Into<String>) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 3.5, color);
        ui.label(text.into());
    });
}


pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}


pub fn format_time(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}


pub fn mode_string(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}




pub fn group_box<R>(
    ui: &mut Ui,
    title: &str,
    _behind: egui::Color32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let t = Tokens::get(ui.ctx());
    let compact = ui.spacing().interact_size.y <= 26.0;
    card(&t).fill(t.field).inner_margin(Margin::same(if compact { 8 } else { 12 })).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if !title.is_empty() {
            ui.label(RichText::new(title).font(crate::dialogs::section_font(ui.ctx())).color(t.text));
            ui.add_space(if compact { 4.0 } else { 6.0 });
        }
        add(ui)
    }).inner
}



pub fn group_box_check<R>(
    ui: &mut Ui,
    title: &str,
    checked: &mut bool,
    enabled: bool,
    why: &str,
    _behind: egui::Color32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    let t = Tokens::get(ui.ctx());
    let compact = ui.spacing().interact_size.y <= 26.0;
    card(&t).fill(t.field).inner_margin(Margin::same(if compact { 8 } else { 12 })).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add_enabled(enabled, egui::Checkbox::new(checked,
            RichText::new(title).font(crate::dialogs::section_font(ui.ctx()))))
            .on_disabled_hover_text(why);
        ui.add_space(if compact { 4.0 } else { 6.0 });
        add(ui)
    }).inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn times() {
        assert_eq!(format_time(0), "1970-01-01 00:00");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00");
        assert_eq!(format_time(1_791_590_400 + 3_660), "2026-10-10 01:01");
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(0o755), "rwxr-xr-x");
        assert_eq!(mode_string(0o640), "rw-r-----");
    }
}

use crate::app::ProfileForm;
use crate::theme::Tokens;
use crate::widgets::group_box;
use egui::Ui;

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) {
    group_box(ui, "Telnet Server", t.card, |ui| {
        ui.horizontal(|ui| {
            let id = ui.label("Computer").id;
            let invalid = form.preferences.telnet.computer.chars().any(char::is_whitespace);
            let response = ui
                .add(
                    egui::TextEdit::singleline(&mut form.preferences.telnet.computer)
                        .hint_text("host or host:port; empty uses the profile host on port 23")
                        .desired_width(ui.available_width())
                        .text_color(if invalid { t.danger } else { ui.visuals().text_color() }),
                )
                .labelled_by(id);
            if invalid {
                response.on_hover_text("Must not contain spaces.");
            }
        });
        ui.label("Telnet sends everything, including passwords, unencrypted.");
    });
}

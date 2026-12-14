use crate::app::ProfileForm;
use crate::theme::Tokens;
use crate::widgets::group_box;
use egui::Ui;

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) {
    group_box(ui, "Serial Port", t.card, |ui| {
        ui.horizontal(|ui| {
            let id = ui.label("Port").id;
            ui.add(
                egui::TextEdit::singleline(&mut form.preferences.serial.path)
                    .hint_text("/dev/ttyUSB0; empty asks when opening")
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id);
        });
        ui.horizontal(|ui| {
            let id = ui.label("Config").id;
            ui.add(
                egui::TextEdit::singleline(&mut form.preferences.serial.config)
                    .hint_text("baud,data-bits,parity,stop-bits,flow")
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id)
            .on_hover_text("Missing fields default to 8,N,1,none.");
        });
    });
}

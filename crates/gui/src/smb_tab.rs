use crate::app::ProfileForm;
use crate::theme::Tokens;
use crate::widgets::group_box;
use egui::Ui;

const GAP: f32 = 4.0;


pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) -> bool {
    let mut find = false;
    group_box(ui, "SMB Server", t.card, |ui| {
        ui.horizontal(|ui| {
            let id = ui.label("Computer").id;
            ui.add(
                egui::TextEdit::singleline(&mut form.preferences.smb.computer)
                    .hint_text("IPv4 address or host name; empty uses the profile host")
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id);
        });
        ui.horizontal(|ui| {
            let id = ui.label("Share").id;
            ui.add(
                egui::TextEdit::singleline(&mut form.preferences.smb.share)
                    .hint_text("empty lists the shares on the host first")
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id);
        });
        ui.horizontal(|ui| {
            let id = ui.label("Workgroup").id;
            ui.add(
                egui::TextEdit::singleline(&mut form.preferences.smb.workgroup)
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id);
        });
        ui.add_space(GAP);
    });
    ui.add_space(6.0);
    group_box(ui, "Authentication", t.card, |ui| {
        ui.checkbox(&mut form.preferences.smb.use_profile_auth, "Use SSH login credentials");
        let own = !form.preferences.smb.use_profile_auth;
        ui.horizontal(|ui| {
            let id = ui.label("Username").id;
            ui.add_enabled(
                own,
                egui::TextEdit::singleline(&mut form.preferences.smb.username)
                    .hint_text("empty uses the profile user")
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id);
        });
        ui.add_enabled(
            own,
            egui::Checkbox::new(
                &mut form.preferences.smb.remember_login,
                "Store encrypted password in profile",
            ),
        )
        .on_disabled_hover_text("The SSH login password is used with SSH login credentials.");
        ui.horizontal(|ui| {
            let id = ui.label("Password").id;
            let hint = if form.smb_password_stored { "stored in the vault" } else { "" };
            let store = own && form.preferences.smb.remember_login;
            ui.add_enabled(
                store,
                egui::TextEdit::singleline(&mut form.smb_password)
                    .password(!form.show_smb_password)
                    .hint_text(hint)
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id)
            .on_disabled_hover_text("Tick Store encrypted password in profile to keep an SMB password.");
        });
        ui.checkbox(&mut form.show_smb_password, "Show password");
        ui.add_space(GAP);
    });
    ui.add_space(6.0);
    group_box(ui, "Network", t.card, |ui| {
        find = ui.add(crate::buttons::Button::new(crate::icons::MAGNIFYING_GLASS, "Find shares on network…")).clicked();
        ui.label("Scans the local network for SMB hosts and sends these credentials to each one found.");
        ui.add_space(GAP);
    });
    find
}

use crate::app::ProfileForm;
use crate::theme::Tokens;
use crate::widgets::group_box;
use egui::Ui;

const GAP: f32 = 4.0;

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) -> bool {
    group_box(ui, "Remote Unlock (Dropbear in initramfs)", t.card, |ui| {
        ui.checkbox(
            &mut form.preferences.remote_unlock.enabled,
            "Enable remote unlock",
        )
        .on_hover_text(
            "Unlock an encrypted root (LUKS) over SSH to Dropbear running in the initramfs.",
        );
        let enabled = form.preferences.remote_unlock.enabled;
        ui.add_enabled_ui(enabled, |ui| {
            ui.checkbox(
                &mut form.preferences.remote_unlock.unlock_before_connect,
                "Unlock automatically before connecting",
            )
            .on_hover_text(
                "Before any connect (SSH/VNC/RDP/Mosh) on this profile, if the main port is \
                 down, unlock via Dropbear and wait for the booted system to come up.",
            );
            ui.horizontal(|ui| {
                let id = ui.label("SSH port").id;
                ui.add(
                    egui::DragValue::new(&mut form.preferences.remote_unlock.port)
                        .range(1..=65535),
                )
                .labelled_by(id);
                ui.label("initramfs Dropbear port (e.g. 2222, separate from the booted SSH)");
            });
            ui.horizontal(|ui| {
                let id = ui.label("User").id;
                ui.add(
                    egui::TextEdit::singleline(&mut form.preferences.remote_unlock.user)
                        .hint_text("root")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(id);
            });
            ui.horizontal(|ui| {
                let id = ui.label("Identity file").id;
                ui.add(
                    egui::TextEdit::singleline(&mut form.preferences.remote_unlock.identity_file)
                        .hint_text("~/.ssh/remote-luks")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(id);
            });
            ui.horizontal(|ui| {
                let id = ui.label("Unlock command").id;
                ui.add(
                    egui::TextEdit::singleline(&mut form.preferences.remote_unlock.unlock_command)
                        .hint_text("cryptroot-unlock")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(id);
            })
            .response
            .on_hover_text(
                "cryptroot-unlock (Debian/Ubuntu), unlock (dracut), console_auth, \
                 or systemd-tty-ask-password-agent.",
            );
            ui.horizontal(|ui| {
                let id = ui.label("LUKS passphrase").id;
                ui.add(
                    egui::TextEdit::singleline(
                        &mut form.preferences.remote_unlock.luks_passphrase,
                    )
                    .password(true)
                    .hint_text("encrypted-root passphrase")
                    .desired_width(ui.available_width()),
                )
                .labelled_by(id);
            })
            .response
            .on_hover_text("Stored encrypted with the vault; sent over the SSH channel to the unlock command.");
            ui.horizontal(|ui| {
                let id = ui.label("Wait for boot").id;
                ui.add(
                    egui::DragValue::new(
                        &mut form.preferences.remote_unlock.wait_for_boot_seconds,
                    )
                    .range(0..=600)
                    .suffix(" s"),
                )
                .labelled_by(id);
                ui.label("poll the main port this long after a successful unlock");
            });
        });
        ui.add_space(GAP);
    });
    ui.add_space(6.0);
    group_box(ui, "Wake-on-LAN", t.card, |ui| {
        ui.checkbox(&mut form.preferences.wake_on_lan.enabled, "Send a magic packet")
            .on_hover_text(
                "Power on a switched-off host by its NIC's MAC address before connecting.",
            );
        let enabled = form.preferences.wake_on_lan.enabled;
        ui.add_enabled_ui(enabled, |ui| {
            ui.horizontal(|ui| {
                let id = ui.label("MAC address").id;
                ui.add(
                    egui::TextEdit::singleline(&mut form.preferences.wake_on_lan.mac)
                        .hint_text("aa:bb:cc:dd:ee:ff")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(id);
            });
            ui.horizontal(|ui| {
                let id = ui.label("Broadcast").id;
                ui.add(
                    egui::TextEdit::singleline(&mut form.preferences.wake_on_lan.broadcast)
                        .hint_text("255.255.255.255")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(id);
            });
            ui.horizontal(|ui| {
                let id = ui.label("Wait").id;
                ui.add(
                    egui::DragValue::new(&mut form.preferences.wake_on_lan.wait_seconds)
                        .range(0..=600)
                        .suffix(" s"),
                )
                .labelled_by(id);
                ui.label("pause after the packet before dialing");
            });
        });
        ui.add_space(GAP);
    });
    ui.add_space(6.0);
    ui.add_enabled(form.preferences.remote_unlock.enabled, crate::buttons::Button::new(crate::icons::KEY, "Unlock now"))
        .clicked()
}

use crate::app::ProfileForm;
use crate::theme::Tokens;
use crate::widgets::group_box;
use egui::Ui;

const GAP: f32 = 4.0;
const VNC_BASE_PORT: u16 = 5900;

fn vnc_computer(host: String, port: Option<u16>) -> String {
    match port {
        None | Some(22) => host,
        Some(display) if display < 100 => format!("{host}:{}", VNC_BASE_PORT + display),
        Some(port) => format!("{host}:{port}"),
    }
}

fn literal_port(text: &str) -> Option<String> {
    let text = text.trim();
    let (host, port) = text.rsplit_once("::")?;
    let hex_only = host.bytes().all(|b| b.is_ascii_hexdigit());
    if host.is_empty() || hex_only || host.contains([':', '/', '@']) || host.contains(char::is_whitespace) {
        return None;
    }
    let port = port.parse::<u16>().ok().filter(|p| *p > 0)?;
    Some(format!("{host}:{port}"))
}

struct VncPaste {
    computer: Option<String>,
    password: Option<String>,
    host: Option<String>,
    port: Option<u16>,
}

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) {
    use vault_core::paste_parser::{parse_connection, Scheme};

    let mut notes: Vec<VncPaste> = Vec::new();
    ui.input_mut(|input| {
        let mut keep = Vec::with_capacity(input.events.len());
        for event in std::mem::take(&mut input.events) {
            match event {
                egui::Event::Paste(text) => {
                    let parsed = parse_connection(&text);
                    if let Some(computer) = literal_port(&text) {
                        notes.push(VncPaste {
                            computer: Some(computer),
                            password: None,
                            host: parsed.host,
                            port: parsed.port,
                        });
                    } else if !matches!(parsed.scheme, Some(Scheme::Rdp | Scheme::Telnet))
                        && (parsed.host.is_some()
                            || parsed.port.is_some()
                            || parsed.user.is_some()
                            || parsed.password.is_some())
                    {
                        let computer = parsed.host.clone().map(|host| vnc_computer(host, parsed.port));
                        notes.push(VncPaste {
                            computer,
                            password: parsed.password,
                            host: parsed.host,
                            port: parsed.port,
                        });
                    } else {
                        keep.push(egui::Event::Paste(text));
                    }
                }
                other => keep.push(other),
            }
        }
        input.events = keep;
    });
    for note in notes {
        let computer_default = form.preferences.vnc.computer == vault_core::VncPreferences::default().computer;
        if form.preferences.vnc.computer.trim().is_empty() || computer_default {
            if let Some(computer) = note.computer {
                form.preferences.vnc.computer = computer;
            }
        }
        if form.vnc_password.is_empty() && !form.vnc_password_stored {
            if let Some(password) = note.password {
                form.vnc_password = password;
            }
        }
        if form.host.trim().is_empty() {
            if let Some(host) = note.host {
                form.host = host;
            }
        }
        if form.port.trim().is_empty() {
            if let Some(port) = note.port {
                form.port = port.to_string();
            }
        }
    }
    group_box(ui, "VNC Server", t.card, |ui| {
        ui.horizontal(|ui| {
            let id = ui.label("Computer").id;
            let invalid = form.preferences.vnc.computer.chars().any(char::is_whitespace);
            let response = ui.add(
                egui::TextEdit::singleline(&mut form.preferences.vnc.computer)
                    .hint_text("host, host:display or host::port")
                    .desired_width(ui.available_width())
                    .text_color(if invalid { t.danger } else { ui.visuals().text_color() }),
            );
            let response = response.labelled_by(id);
            if invalid {
                response.on_hover_text("Must not contain spaces.");
            }
        });
        ui.add_space(GAP);
    });
    ui.add_space(6.0);
    group_box(ui, "Authentication", t.card, |ui| {
        ui.checkbox(
            &mut form.preferences.vnc.use_profile_auth,
            "Use SSH login credentials",
        );
        let own = !form.preferences.vnc.use_profile_auth;
        ui.add_enabled(
            own,
            egui::Checkbox::new(
                &mut form.preferences.vnc.remember_login,
                "Store encrypted password in profile",
            ),
        )
        .on_disabled_hover_text("The SSH login password is used with SSH login credentials.");
        ui.horizontal(|ui| {
            let id = ui.label("Password").id;
            let hint = if form.vnc_password_stored {
                "stored in the vault"
            } else {
                ""
            };
            let store = own && form.preferences.vnc.remember_login;
            ui.add_enabled(
                store,
                egui::TextEdit::singleline(&mut form.vnc_password)
                    .password(!form.show_vnc_password)
                    .hint_text(hint)
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id)
            .on_disabled_hover_text(
                "Tick Store encrypted password in profile to keep a VNC password.",
            );
        });
        ui.checkbox(&mut form.show_vnc_password, "Show password");
        ui.add_space(GAP);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;

    fn pasted(text: &str) -> String {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 440.0])
            .build_ui(|ui| super::ui(ui, &Tokens::get(ui.ctx()), &mut form));
        harness.run();
        harness.event(egui::Event::Paste(text.into()));
        harness.run();
        drop(harness);
        form.preferences.vnc.computer
    }

    #[test]
    fn display_numbers_map_to_vnc_ports() {
        assert_eq!(vnc_computer("kvm.lan".into(), Some(1)), "kvm.lan:5901");
        assert_eq!(vnc_computer("kvm.lan".into(), Some(0)), "kvm.lan:5900");
        assert_eq!(vnc_computer("kvm.lan".into(), Some(5902)), "kvm.lan:5902");
        assert_eq!(vnc_computer("kvm.lan".into(), None), "kvm.lan");
        assert_eq!(pasted("vnc://kvm.lan:1"), "kvm.lan:5901");
        assert_eq!(pasted("vnc://kvm.lan:5905"), "kvm.lan:5905");
    }

    #[test]
    fn double_colon_is_a_literal_port() {
        assert_eq!(literal_port("kvm.lan::5999").as_deref(), Some("kvm.lan:5999"));
        assert_eq!(literal_port("kvm.lan::1").as_deref(), Some("kvm.lan:1"));
        assert_eq!(literal_port("fe80::1"), None);
        assert_eq!(literal_port("kvm.lan:1"), None);
        assert_eq!(pasted("kvm.lan::5999"), "kvm.lan:5999");
    }

    #[test]
    fn paste_also_fills_the_profile_host_and_port() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 440.0])
            .build_ui(|ui| super::ui(ui, &Tokens::get(ui.ctx()), &mut form));
        harness.run();
        harness.event(egui::Event::Paste("vnc://127.0.0.1:5900".into()));
        harness.run();
        drop(harness);
        assert_eq!(form.preferences.vnc.computer, "127.0.0.1:5900");
        assert_eq!(form.host, "127.0.0.1");
        assert_eq!(form.port, "5900");
    }
}

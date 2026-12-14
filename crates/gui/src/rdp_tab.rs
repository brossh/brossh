


use std::sync::{Arc, Mutex};

use crate::file_pick::{PickKind, Picker};
use crate::{app::ProfileForm, theme::Tokens, widgets::group_box};

const RDP_FILTER: (&str, &[&str]) = ("Remote Desktop file (*.rdp)", &["rdp"]);



#[derive(Default)]
struct RdpPickers {
    browse: Picker,
    new: Picker,
    message: Option<(String, bool)>,
}

fn rdp_pickers(ui: &Ui) -> Arc<Mutex<RdpPickers>> {
    ui.data_mut(|d| {
        d.get_temp_mut_or_default::<Arc<Mutex<RdpPickers>>>(egui::Id::unique("rdp-tab-pickers"))
            .clone()
    })
}


fn take_picked(ui: &mut Ui, form: &mut ProfileForm) {
    let pickers = rdp_pickers(ui);
    let mut p = pickers.lock().unwrap_or_else(|e| e.into_inner());
    let none = "No file chosen (no desktop file dialog here?); type the path instead.";
    if let Some(chosen) = p.browse.take() {
        p.message = Some(match chosen {
            Some(path) => {
                form.preferences.rdp.profile_path = path.display().to_string();
                ("RDP profile selected.".into(), false)
            }
            None => (none.into(), false),
        });
    }
    if let Some(chosen) = p.new.take() {
        p.message = Some(match chosen {
            Some(path) => match audit::observe(
                std::fs::write(&path, rdp_file_text(&form.preferences.rdp)),
                "gui",
                "take_picked",
                file!(),
                line!(),
            ) {
                Ok(()) => {
                    form.preferences.rdp.profile_path = path.display().to_string();
                    (format!("Wrote {}.", path.display()), false)
                }
                Err(e) => (format!("{}: {e}", path.display()), true),
            },
            None => (none.into(), false),
        });
    }
    if let Some((m, err)) = &p.message {
        let t = Tokens::get(ui.ctx());
        ui.colored_label(if *err { t.danger } else { t.text_dim }, m);
    }
}

fn custom_id() -> egui::Id {
    egui::Id::unique("rdp-custom-settings")
}



fn custom_settings_editor(ui: &mut Ui, form: &mut ProfileForm) {
    let Some(Some((mut draft, mut error))) =
        ui.data(|d| d.get_temp::<Option<(String, Option<String>)>>(custom_id()))
    else {
        return;
    };
    let t = Tokens::get(ui.ctx());
    let mut keep = true;
    let dialog = crate::dialogs::Dialog::new("Custom RDP settings").id(egui::Id::unique("rdp-custom-modal")).modal().show(ui.ctx(), |ui| {
        crate::dialogs::form_width(ui);

        ui.label(
            egui::RichText::new("One .rdp setting per line, name:type:value with type s (text), i (number) or b (hex). Added to the file FreeRDP reads for this profile.")
                .color(t.text_dim),
        );
        let l = ui.label("Settings");
        ui.add(
            egui::TextEdit::multiline(&mut draft)
                .font(crate::theme::mono(12.0))
                .hint_text("audiomode:i:2\nalternate shell:s:explorer.exe")
                .desired_rows(8)
                .desired_width(f32::INFINITY),
        )
        .labelled_by(l.id);
        if let Some(e) = &error {
            ui.colored_label(t.danger, e);
        }
        crate::dialogs::footer(ui, |ui| {
            if ui.add(crate::dialogs::primary(ui, crate::icons::CHECK, "OK")).clicked() {
                match audit::observe(crate::core::custom_rdp_lines(&draft), "gui", "custom_settings_editor", file!(), line!()) {
                    Ok(lines) => {
                        form.preferences.rdp.custom_settings = lines.join("\n");
                        keep = false;
                    }
                    Err(e) => error = Some(e),
                }
            }
            if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                keep = false;
            }
        });
    });
    keep &= !dialog.should_close();
    ui.data_mut(|d| d.insert_temp(custom_id(), keep.then_some((draft, error))));
}



pub fn rdp_file_text(rdp: &vault_core::RdpPreferences) -> String {
    let mut lines = vec![format!("full address:s:{}", rdp.computer.trim())];
    if !rdp.use_profile_auth && !rdp.username.trim().is_empty() {
        lines.push(format!("username:s:{}", rdp.username.trim()));
    }
    if !rdp.domain.trim().is_empty() {
        lines.push(format!("domain:s:{}", rdp.domain.trim()));
    }
    lines.push(format!(
        "screen mode id:i:{}",
        if rdp.full_screen { 2 } else { 1 }
    ));
    if let Some(w) = rdp.width {
        lines.push(format!("desktopwidth:i:{w}"));
    }
    if let Some(h) = rdp.height {
        lines.push(format!("desktopheight:i:{h}"));
    }
    for (key, on) in [
        ("redirectclipboard", rdp.share_clipboard),
        ("redirectprinters", rdp.share_printers),
        ("redirectsmartcards", rdp.share_smart_cards),
        ("smart sizing", rdp.smart_sizing),
        ("span monitors", rdp.span),
        ("administrative session", rdp.console),
    ] {
        lines.push(format!("{key}:i:{}", u8::from(on)));
    }
    lines.join("\r\n") + "\r\n"
}
use egui::{Align, Layout, Ui};

const LABEL_W: f32 = 76.0;

#[derive(Default, Debug, PartialEq)]
struct RdpPaste {
    computer: Option<String>,
    user: Option<String>,
    domain: Option<String>,
    password: Option<String>,
    host: Option<String>,
    port: Option<u16>,
}

fn split_domain(user: &str) -> (Option<&str>, &str) {
    match user.split_once(['\\', '/']) {
        Some((domain, name)) if !domain.is_empty() && !name.is_empty() => (Some(domain), name),
        _ => (None, user),
    }
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
}

fn rdp_uri_args(text: &str) -> Option<RdpPaste> {
    let text = text.trim();
    let rest = text.get(..6).filter(|s| s.eq_ignore_ascii_case("rdp://")).map(|_| &text[6..])?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest).replace("%5C", "\\").replace("%5c", "\\");
    let (userinfo, host) = match authority.rsplit_once('@') {
        Some((userinfo, host)) => (Some(userinfo), host),
        None => (None, authority.as_str()),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let (user, password) = match userinfo.map(|u| u.split_once(':').map_or((u, None), |(u, p)| (u, Some(p)))) {
        Some((user, password)) => (Some(user.to_owned()).filter(|u| !u.is_empty()), password.map(str::to_owned)),
        None => (None, None),
    };
    Some(RdpPaste {
        computer: Some(host.strip_suffix(":3389").unwrap_or(host).to_owned()),
        user,
        domain: None,
        password,
        ..Default::default()
    })
}

fn labelled_user(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (label, value) = line.split_once([':', '='])?;
        let label = label.trim().to_ascii_lowercase();
        let value = value.trim();
        (matches!(label.as_str(), "user" | "username" | "user name" | "login")
            && !value.is_empty()
            && !value.contains(char::is_whitespace))
        .then(|| value.to_owned())
    })
}

fn rdp_file_args(text: &str) -> Option<RdpPaste> {
    let mut out = RdpPaste::default();
    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once(":s:") else { continue };
        let value = Some(value.trim().to_owned()).filter(|v| !v.is_empty());
        match key.trim().to_ascii_lowercase().as_str() {
            "full address" => out.computer = value,
            "username" => out.user = value,
            "domain" => out.domain = value,
            _ => {}
        }
    }
    (out != RdpPaste::default()).then_some(out)
}

fn rdp_command_args(text: &str) -> Option<RdpPaste> {
    let mut out = RdpPaste::default();
    let (mut port, mut flagged, mut positional) = (None, false, None);
    let mut tokens = text.split_whitespace().map(unquote).peekable();
    if tokens.peek().is_some_and(|first| {
        matches!(first.to_ascii_lowercase().as_str(), "ssh" | "scp" | "sftp" | "mosh" | "telnet" | "vncviewer")
            || first.contains("://")
    }) {
        return None;
    }
    while let Some(token) = tokens.next() {
        let lower = token.to_ascii_lowercase();
        let colon = |prefix: &str| lower.starts_with(prefix).then(|| token[prefix.len()..].to_owned());
        if let Some(v) = colon("/v:") {
            out.computer = Some(v);
        } else if let Some(v) = colon("/u:") {
            out.user = Some(v);
        } else if let Some(v) = colon("/d:") {
            out.domain = Some(v);
        } else if let Some(v) = colon("/p:") {
            out.password = Some(v);
        } else if let Some(v) = colon("/port:") {
            port = v.parse::<u16>().ok();
        } else if matches!(token, "-u" | "-d" | "-p") {
            let value = tokens.next().filter(|v| *v != "-").map(str::to_owned);
            match token {
                "-u" => out.user = value,
                "-d" => out.domain = value,
                _ => out.password = value,
            }
        } else if token.starts_with(['-', '/', '+']) {
            continue;
        } else if !matches!(lower.as_str(), "xfreerdp" | "xfreerdp3" | "wlfreerdp" | "sdl-freerdp" | "sdl-freerdp3" | "rdesktop" | "mstsc" | "mstsc.exe") {
            positional = Some(token.to_owned());
            continue;
        }
        flagged |= token.starts_with(['/', '-']);
    }
    if !flagged {
        return None;
    }
    out.computer = out.computer.or(positional);
    if let (Some(computer), Some(port)) = (&mut out.computer, port) {
        if port != 3389 && !computer.contains(':') {
            *computer = format!("{computer}:{port}");
        }
    }
    (out != RdpPaste::default()).then_some(out)
}

const GAP: f32 = 4.0;
const SSH_USER: &str = "With SSH login credentials the SSH user name is used.";

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) {
    use vault_core::paste_parser::{parse_connection, Scheme};

    let mut notes = Vec::new();
    ui.input_mut(|input| {
        let mut keep = Vec::with_capacity(input.events.len());
        for event in std::mem::take(&mut input.events) {
            match event {
                egui::Event::Paste(text) => {
                    let args = rdp_file_args(&text)
                        .or_else(|| rdp_uri_args(&text))
                        .or_else(|| rdp_command_args(&text));
                    let parsed = parse_connection(&text);
                    if args.is_some() {
                        notes.push(args.unwrap_or_default());
                    } else if !matches!(parsed.scheme, Some(Scheme::Vnc | Scheme::Telnet))
                        && (parsed.host.is_some()
                            || parsed.port.is_some()
                            || parsed.user.is_some()
                            || parsed.password.is_some())
                    {
                        notes.push(RdpPaste {
                            computer: parsed.host.clone().map(|host| match parsed.port {
                                Some(port) if port != 22 && port != 3389 => format!("{host}:{port}"),
                                _ => host,
                            }),
                            user: parsed.user.or_else(|| labelled_user(&text)),
                            domain: parsed.domain,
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
        let rdp = &mut form.preferences.rdp;
        if rdp.computer.trim().is_empty() || rdp.computer == vault_core::RdpPreferences::default().computer {
            if let Some(computer) = note.computer {
                rdp.computer = computer;
            }
        }
        let (domain, user) = match note.user.as_deref().map(split_domain) {
            Some((domain, user)) => (note.domain.or(domain.map(str::to_owned)), Some(user.to_owned())),
            None => (note.domain, None),
        };
        if rdp.domain.trim().is_empty() {
            if let Some(domain) = domain {
                rdp.domain = domain;
            }
        }
        if rdp.username.trim().is_empty() {
            if let Some(user) = user {
                rdp.username = user;
            }
        }
        if form.rdp_password.is_empty() && !form.rdp_password_stored {
            if let Some(password) = note.password {
                form.rdp_password = password;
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
    let gap = 14.0;
    let left_w = ((ui.available_width() - gap) * 0.5).floor();
    let right_w = ui.available_width() - gap - left_w;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.vertical(|ui| {
            ui.set_width(left_w);
            group_box(ui, "Remote Desktop", t.card, |ui| {
                editable_text_row(ui, "Computer", &mut form.preferences.rdp.computer);
                
                let profile_label = ui
                    .horizontal(|ui| {
                        let id = ui.label("Profile").id;
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let pickers = rdp_pickers(ui);
                            let mut p = pickers.lock().unwrap_or_else(|e| e.into_inner());
                            if ui
                                .add_enabled(!p.browse.busy(), crate::buttons::Button::icon(crate::icons::FOLDER_OPEN, "Browse"))
                                .on_hover_text("Choose an .rdp file for FreeRDP.")
                                .clicked()
                            {
                                p.browse.start(
                                    ui.ctx(),
                                    PickKind::Open,
                                    "Choose RDP profile",
                                    RDP_FILTER,
                                    "",
                                );
                            }
                            ui.add_space(12.0);
                            if ui
                                .add_enabled(!p.new.busy(), crate::buttons::Button::icon(crate::icons::FILE_PLUS, "New"))
                                .on_hover_text("Write an .rdp file from these settings and use it.")
                                .clicked()
                            {
                                let name = format!(
                                    "{}.rdp",
                                    if form.name.trim().is_empty() {
                                        "profile"
                                    } else {
                                        form.name.trim()
                                    }
                                );
                                p.new.start(
                                    ui.ctx(),
                                    PickKind::Save,
                                    "New RDP profile",
                                    RDP_FILTER,
                                    &name,
                                );
                            }
                        });
                        id
                    })
                    .inner;
                ui.add(
                    egui::TextEdit::singleline(&mut form.preferences.rdp.profile_path)
                        .hint_text(".rdp file for FreeRDP (optional)")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(profile_label);
                take_picked(ui, form);
                ui.add_space(GAP);
            });
            ui.add_space(6.0);
            group_box(ui, "Authentication", t.card, |ui| {
                ui.checkbox(
                    &mut form.preferences.rdp.use_profile_auth,
                    "Use SSH login credentials",
                );
                editable_text_row(ui, "Domain", &mut form.preferences.rdp.domain);
                if form.preferences.rdp.use_profile_auth {
                    disabled_text_row(ui, "Username", &form.preferences.rdp.username);
                } else {
                    editable_text_row(ui, "Username", &mut form.preferences.rdp.username);
                }
                
                let own = !form.preferences.rdp.use_profile_auth;
                ui.add_enabled(
                    own,
                    egui::Checkbox::new(
                        &mut form.preferences.rdp.remember_login,
                        "Store encrypted password in profile",
                    ),
                )
                .on_disabled_hover_text(
                    "The SSH login password is used with SSH login credentials.",
                );
                ui.add_space(GAP);
                ui.horizontal(|ui| {
                    let store = own && form.preferences.rdp.remember_login;
                    let l = row_label(ui, "Password", store);
                    let hint = if form.rdp_password_stored {
                        "stored in the vault"
                    } else {
                        ""
                    };
                    ui.add_enabled(
                        store,
                        egui::TextEdit::singleline(&mut form.rdp_password)
                            .password(!form.show_rdp_password)
                            .hint_text(hint)
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(l)
                    .on_hover_text("Kept in the vault and given to FreeRDP on its standard input.")
                    .on_disabled_hover_text(
                        "Tick Store encrypted password in profile to keep an RDP password.",
                    );
                });
                ui.checkbox(&mut form.show_rdp_password, "Show password");
                ui.add_space(GAP);
            });
        });
        ui.vertical(|ui| {
            ui.set_width(right_w);
            group_box(ui, "Command-Line Parameters", t.card, |ui| {
                
                egui::Grid::new("rdp-cmdline")
                    .num_columns(4)
                    .spacing([10.0, 8.0])
                    .show(ui, |ui| {
                        ui.checkbox(&mut form.preferences.rdp.console, "Console")
                            .on_hover_text("FreeRDP /admin: connect to the console session.");
                        ui.checkbox(&mut form.preferences.rdp.full_screen, "Full-screen")
                            .on_hover_text("FreeRDP /f");
                        dimension(ui, "Width", &mut form.preferences.rdp.width);
                        ui.end_row();
                        disabled_check(ui, "Public", "FreeRDP has no equivalent of mstsc /public.");
                        ui.checkbox(&mut form.preferences.rdp.span, "Span")
                            .on_hover_text("FreeRDP /span: span all monitors.");
                        dimension(ui, "Height", &mut form.preferences.rdp.height);
                        ui.end_row();
                    });
                ui.add_space(GAP);
                ui.horizontal(|ui| {
                    let l = row_label(ui, "Custom", true);
                    ui.add(
                        egui::TextEdit::singleline(&mut form.preferences.rdp.command_parameters)
                            .hint_text("/sound /cert:ignore")
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(l)
                    .on_hover_text("Extra FreeRDP options, separated by spaces; added last.");
                });
            });
            ui.add_space(6.0);
            group_box(ui, "Profile Overrides", t.card, |ui| {
                let rdp = &mut form.preferences.rdp;
                ui.checkbox(&mut rdp.share_clipboard, "Share clipboard");
                ui.checkbox(&mut rdp.share_printers, "Share printers");
                ui.checkbox(&mut rdp.share_smart_cards, "Share smart cards");
                ui.checkbox(&mut rdp.smart_sizing, "Smart sizing");
                ui.add_space(5.0);
                
                let count = form
                    .preferences
                    .rdp
                    .custom_settings
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count();
                if ui
                    .add(crate::buttons::Button::new(crate::icons::SLIDERS, format!("Custom RDP settings ({count})")))
                    .on_hover_text("Extra .rdp settings, one per line: name:s|i|b:value")
                    .clicked()
                {
                    let draft = form.preferences.rdp.custom_settings.clone();
                    ui.data_mut(|d| d.insert_temp(custom_id(), Some((draft, None::<String>))));
                }
            });
            custom_settings_editor(ui, form);
            ui.with_layout(Layout::right_to_left(Align::Max), |ui| {
                crate::help::link(ui);
            });
        });
    });
}


fn row_label(ui: &mut Ui, label: &str, enabled: bool) -> egui::Id {
    let r = ui.add_enabled(enabled, egui::Label::new(label));
    ui.add_space((LABEL_W - r.rect.width()).max(4.0));
    r.id
}

fn editable_text_row(ui: &mut Ui, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        let id = row_label(ui, label, true);
        let invalid = value.chars().any(char::is_whitespace);
        let t = Tokens::get(ui.ctx());
        let response = ui.add(
            egui::TextEdit::singleline(value)
                .desired_width(ui.available_width())
                .text_color(if invalid { t.danger } else { ui.visuals().text_color() }),
        );
        let response = response.labelled_by(id);
        if invalid {
            response.on_hover_text("Must not contain spaces.");
        }
    });
    ui.add_space(GAP);
}

fn disabled_text_row(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        let id = row_label(ui, label, true);
        let mut value = value.to_owned();
        ui.add_enabled(
            false,
            egui::TextEdit::singleline(&mut value).desired_width(ui.available_width()),
        )
        .labelled_by(id)
        .on_disabled_hover_text(SSH_USER);
    });
    ui.add_space(GAP);
}

fn disabled_check(ui: &mut Ui, label: &str, why: &str) {
    let mut value = false;
    ui.add_enabled(false, egui::Checkbox::new(&mut value, label))
        .on_disabled_hover_text(why);
}



fn dimension(ui: &mut Ui, label: &str, value: &mut Option<u16>) {
    let l = ui.label(label);
    let id = l.id.with("text");
    let mut text = ui
        .data(|d| d.get_temp::<String>(id))
        .unwrap_or_else(|| value.map(|v| v.to_string()).unwrap_or_default());
    let parsed = match text.trim() {
        "" => Some(None),
        t => t
            .parse::<u16>()
            .ok()
            .filter(|n| (320..=8192).contains(n))
            .map(Some),
    };
    let mut edit = egui::TextEdit::singleline(&mut text).desired_width(48.0);
    if parsed.is_none() {
        edit = edit.text_color(ui.visuals().error_fg_color);
    }
    let response = ui.add(edit).labelled_by(l.id);
    let response = if parsed.is_none() {
        response.on_hover_text("Enter 320-8192 pixels, or leave empty.")
    } else {
        response
    };
    let parsed = match text.trim() {
        "" => Some(None),
        t => t
            .parse::<u16>()
            .ok()
            .filter(|n| (320..=8192).contains(n))
            .map(Some),
    };
    if let Some(v) = parsed {
        *value = v;
    }
    if response.has_focus() || parsed.is_none() {
        ui.data_mut(|d| d.insert_temp(id, text));
    } else {
        ui.data_mut(|d| d.remove::<String>(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn reference_rows_enable_only_preferences_applied_by_core() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 440.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                super::ui(ui, &Tokens::get(ui.ctx()), &mut form);
            });
        harness.run();
        for label in [
            "Computer",
            "Use SSH login credentials",
            "Domain",
            "Console",
            "Full-screen",
            "Span",
            "Custom",
            "Share clipboard",
            "Share printers",
            "Share smart cards",
            "Smart sizing",
        ] {
            assert!(
                !harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        for label in ["Browse", "New", "Custom RDP settings (0)"] {
            assert!(
                !harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        
        for label in [
            "Username",
            "Password",
            "Store encrypted password in profile",
            "Public",
        ] {
            assert!(
                harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
    }
}

#[cfg(test)]
mod paste_tests {
    use super::*;
    use egui_kittest::Harness;

    fn paste(form: &mut ProfileForm, text: &str) {
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 440.0])
            .build_ui(|ui| super::ui(ui, &Tokens::get(ui.ctx()), form));
        harness.run();
        harness.event(egui::Event::Paste(text.into()));
        harness.run();
    }

    fn pasted(text: &str) -> vault_core::RdpPreferences {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        paste(&mut form, text);
        form.preferences.rdp
    }

    #[test]
    fn domain_is_split_from_backslash_and_slash_users() {
        assert_eq!(split_domain("CORP\\alice"), (Some("CORP"), "alice"));
        assert_eq!(split_domain("corp/alice"), (Some("corp"), "alice"));
        assert_eq!(split_domain("alice@corp.example"), (None, "alice@corp.example"));
        assert_eq!(split_domain("\\alice"), (None, "\\alice"));
        let rdp = pasted("Host: desk.lan\nUser: CORP\\alice\nPassword: pw");
        assert_eq!(rdp.computer, "desk.lan");
        assert_eq!(rdp.domain, "CORP");
        assert_eq!(rdp.username, "alice");
    }

    #[test]
    fn existing_domain_is_kept_when_user_carries_one() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.preferences.rdp.domain = "KEEP".into();
        paste(&mut form, "/v:desk.lan /u:CORP\\alice");
        assert_eq!(form.preferences.rdp.domain, "KEEP");
        assert_eq!(form.preferences.rdp.username, "alice");
    }

    #[test]
    fn freerdp_and_rdesktop_command_lines_fill_the_form() {
        let rdp = pasted("xfreerdp /v:desk.lan:3390 /d:CORP /u:alice /p:\"pw\" /cert:ignore");
        assert_eq!((rdp.computer.as_str(), rdp.domain.as_str(), rdp.username.as_str()), ("desk.lan:3390", "CORP", "alice"));
        let rdp = pasted("rdesktop -u alice -d CORP -g 1280x1024 desk.lan");
        assert_eq!((rdp.computer.as_str(), rdp.domain.as_str(), rdp.username.as_str()), ("desk.lan", "CORP", "alice"));
        let rdp = pasted("-u alice -d CORP");
        assert_eq!((rdp.domain.as_str(), rdp.username.as_str()), ("CORP", "alice"));
        assert_eq!(rdp_command_args("/v:desk.lan /port:3390").and_then(|a| a.computer).as_deref(), Some("desk.lan:3390"));
        assert_eq!(rdp_command_args("ssh -p 2222 root@box"), None);
        assert_eq!(rdp_command_args("just some words"), None);
    }

    #[test]
    fn rdp_command_password_reaches_the_password_field() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        paste(&mut form, "xfreerdp /v:desk.lan /u:alice /p:hunter2");
        assert_eq!(form.rdp_password, "hunter2");
    }

    #[test]
    fn rdp_file_contents_fill_the_form() {
        let rdp = pasted("screen mode id:i:2\r\nfull address:s:desk.lan:3390\r\nusername:s:CORP\\alice\r\n");
        assert_eq!((rdp.computer.as_str(), rdp.domain.as_str(), rdp.username.as_str()), ("desk.lan:3390", "CORP", "alice"));
        let rdp = pasted("full address:s:desk.lan\nusername:s:alice\ndomain:s:CORP");
        assert_eq!((rdp.computer.as_str(), rdp.domain.as_str(), rdp.username.as_str()), ("desk.lan", "CORP", "alice"));
    }
}

#[cfg(test)]
mod file_tests {
    #[test]
    fn new_rdp_file_carries_the_tab_settings() {
        let rdp = vault_core::RdpPreferences {
            computer: "desk.lan:3390".into(),
            use_profile_auth: false,
            username: "alice".into(),
            domain: "CORP".into(),
            width: Some(1280),
            full_screen: true,
            ..Default::default()
        };
        let text = super::rdp_file_text(&rdp);
        for want in [
            "full address:s:desk.lan:3390\r\n",
            "username:s:alice\r\n",
            "domain:s:CORP\r\n",
            "screen mode id:i:2\r\n",
            "desktopwidth:i:1280\r\n",
            "redirectclipboard:i:1\r\n",
            "redirectprinters:i:0\r\n",
        ] {
            assert!(text.contains(want), "{want:?} missing from {text:?}");
        }
        assert!(!text.contains("desktopheight"));
    }
}

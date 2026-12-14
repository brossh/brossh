







use egui::{Align, Layout, RichText, Ui};
use vault_core::AuthMethod;

use crate::app::ProfileForm;
use crate::key_index::KeyEntry;
use crate::theme::Tokens;
use crate::widgets::group_box;


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginLink {
    ProxySettings,
    HostKeyManager,
    ClientKeyManager,
    PasteInto(PasteTarget, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteTarget {
    Rdp,
    Vnc,
    Telnet,
}

impl PasteTarget {
    fn from_scheme(scheme: Option<vault_core::paste_parser::Scheme>) -> Option<Self> {
        use vault_core::paste_parser::Scheme;
        match scheme {
            Some(Scheme::Rdp) => Some(Self::Rdp),
            Some(Scheme::Vnc) => Some(Self::Vnc),
            Some(Scheme::Telnet) => Some(Self::Telnet),
            _ => None,
        }
    }

    fn from_prefix(text: &str) -> Option<Self> {
        let text = text.trim_start();
        [("rdp://", Self::Rdp), ("vnc://", Self::Vnc), ("telnet://", Self::Telnet)]
            .into_iter()
            .find(|(prefix, _)| text.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix)))
            .map(|(_, target)| target)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
            Self::Telnet => "Telnet",
        }
    }

    fn prompt(self) -> String {
        match self {
            Self::Telnet => "That looks like Telnet — open it in a Telnet session?".into(),
            other => format!("That looks like {0} — switch to the {0} tab?", other.name()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteField {
    Host,
    Port,
    User,
    Password,
    TotpSecret,
    PortKnock,
}

#[derive(Clone)]
struct FilledField {
    field: PasteField,
    before: String,
    after: String,
    source: String,
}

#[derive(Clone, Default)]
pub struct PasteFill {
    fields: Vec<FilledField>,
}

impl Drop for PasteFill {
    fn drop(&mut self) {
        for filled in &mut self.fields {
            zeroize::Zeroize::zeroize(&mut filled.before);
            zeroize::Zeroize::zeroize(&mut filled.after);
            zeroize::Zeroize::zeroize(&mut filled.source);
        }
    }
}

fn slot(form: &mut ProfileForm, field: PasteField) -> &mut String {
    match field {
        PasteField::Host => &mut form.host,
        PasteField::Port => &mut form.port,
        PasteField::User => &mut form.user,
        PasteField::Password => &mut form.password,
        PasteField::TotpSecret => &mut form.preferences.login.totp_secret,
        PasteField::PortKnock => &mut form.preferences.port_knock.ports,
    }
}

impl PasteFill {
    fn live(&self, form: &mut ProfileForm) -> bool {
        self.fields.iter().any(|f| *slot(form, f.field) == f.after)
    }

    fn undo(&self, form: &mut ProfileForm) {
        for filled in &self.fields {
            let value = slot(form, filled.field);
            if *value == filled.after {
                *value = filled.before.clone();
            }
        }
    }

    pub fn source(&self, field: PasteField, current: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.field == field && f.after == current)
            .map(|f| f.source.as_str())
    }
}

fn source_line(text: &str, value: &str, secret: bool) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| line.contains(value))
        .map(|line| if secret { line.replace(value, "••••••") } else { line.to_owned() });
    let Some(line) = line else {
        return "not in the pasted text (default)".into();
    };
    if line.chars().count() > 80 {
        line.chars().take(79).chain(['…']).collect()
    } else {
        line
    }
}

fn hover_source(form: &ProfileForm, field: PasteField, current: &str) -> Option<String> {
    form.paste_fill
        .as_ref()
        .and_then(|fill| fill.source(field, current))
        .map(|source| format!("Filled from paste: {source}"))
}

fn undo_pressed(input: &mut egui::InputState) -> bool {
    let at = input.events.iter().position(|event| {
        matches!(
            event,
            egui::Event::Key { key: egui::Key::Z, pressed: true, modifiers, .. }
                if modifiers.command && !modifiers.shift && !modifiers.alt
        )
    });
    at.map(|at| input.events.remove(at)).is_some()
}

fn apply_paste(form: &mut ProfileForm, text: &str, parsed: vault_core::paste_parser::ParsedConnection) {
    let mut fill = PasteFill::default();
    let mut put = |form: &mut ProfileForm, field: PasteField, value: Option<String>| {
        let Some(value) = value else { return };
        let target = slot(form, field);
        let blank = match field {
            PasteField::Password => target.is_empty(),
            _ => target.trim().is_empty(),
        };
        if !blank {
            return;
        }
        fill.fields.push(FilledField {
            field,
            before: std::mem::replace(target, value.clone()),
            source: source_line(text, &value, field == PasteField::Password),
            after: value,
        });
    };
    put(form, PasteField::Host, parsed.host);
    put(form, PasteField::Port, parsed.port.map(|p| p.to_string()));
    put(form, PasteField::User, parsed.user);
    if !form.password_stored {
        put(form, PasteField::Password, parsed.password);
    }
    put(form, PasteField::TotpSecret, parsed.totp_secret);
    if !parsed.port_knock.is_empty() {
        let ports = parsed
            .port_knock
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        put(form, PasteField::PortKnock, Some(ports));
        form.preferences.port_knock.enabled = true;
    }
    if !fill.fields.is_empty() {
        form.paste_fill = Some(fill);
    }
}

fn paste_banner(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) -> Option<LoginLink> {
    let mut link = None;
    if let Some((target, text)) = form.paste_switch.clone() {
        ui.horizontal(|ui| {
            ui.colored_label(t.text_dim, target.prompt());
            if ui.add(crate::buttons::Button::new(crate::icons::ARROWS, format!("Switch to {}", target.name()))).clicked() {
                link = Some(LoginLink::PasteInto(target, text.to_string()));
                form.paste_switch = None;
            }
            if ui.add(crate::buttons::Button::new(crate::icons::XMARK, "Dismiss")).clicked() {
                form.paste_switch = None;
            }
        });
    }
    if let Some(count) = form.paste_fill.as_ref().map(|f| f.fields.len()) {
        ui.horizontal(|ui| {
            let noun = if count == 1 { "field" } else { "fields" };
            ui.colored_label(t.text_dim, format!("Filled {count} {noun} from the pasted text."));
            if ui.add(crate::buttons::Button::new(crate::icons::UNDO, "Undo paste")).on_hover_text("Ctrl+Z").clicked() {
                if let Some(fill) = form.paste_fill.take() {
                    fill.undo(form);
                }
            }
        });
    }
    link
}




const METHODS: [AuthMethod; 5] = [
    AuthMethod::None,
    AuthMethod::Password,
    AuthMethod::PublicKey,
    AuthMethod::Agent,
    AuthMethod::KeyboardInteractive,
];

const LABEL_W: f32 = 104.0;
const ROW_GAP: f32 = 6.0;

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm, keys: &[KeyEntry], profiles: &[vault_core::Profile]) -> Option<LoginLink> {
    
    
    
    let mut notes = Vec::new();
    let mut undo = false;
    ui.input_mut(|input| {
        let mut keep = Vec::with_capacity(input.events.len());
        for event in std::mem::take(&mut input.events) {
            match event {
                egui::Event::Paste(text) => {
                    let parsed = vault_core::paste_parser::parse_connection(&text);
                    let target = PasteTarget::from_scheme(parsed.scheme).or_else(|| PasteTarget::from_prefix(&text));
                    if let Some(target) = target {
                        form.paste_switch = Some((target, zeroize::Zeroizing::new(text)));
                    } else if parsed.host.is_some()
                        || parsed.port.is_some()
                        || parsed.user.is_some()
                        || parsed.password.is_some()
                    {
                        notes.push((text, parsed));
                    } else {
                        keep.push(egui::Event::Paste(text));
                    }
                }
                other => keep.push(other),
            }
        }
        input.events = keep;
        if form.paste_fill.is_some() && notes.is_empty() {
            undo = undo_pressed(input);
        }
    });
    if let Some(fill) = form.paste_fill.take() {
        if undo {
            fill.undo(form);
        } else if fill.live(form) {
            form.paste_fill = Some(fill);
        }
    }
    for (text, parsed) in notes {
        apply_paste(form, &text, parsed);
    }
    let banner = paste_banner(ui, t, form);
    let behind = t.card;
    let gap = 14.0;
    let left_w = ((ui.available_width() - gap) * 0.52).floor();
    let right_w = ui.available_width() - gap - left_w;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.vertical(|ui| {
            ui.set_width(left_w);
            group_box(ui, "Server", behind, |ui| server(ui, form, profiles));
        });
        ui.vertical(|ui| {
            ui.set_width(right_w);
            group_box(ui, "Authentication", behind, |ui| {
                authentication(ui, t, form, keys, profiles)
            });
        });
    });
    
    let row = crate::buttons::HEIGHT;
    ui.add_space((ui.available_height() - row).max(8.0));
    let mut link = None;
    let width = ui.available_width();
    ui.horizontal(|ui| {
        let start = ui.cursor().left();
        let at = |ui: &mut Ui, frac: f32| {
            let x = start + width * frac;
            ui.add_space((x - ui.cursor().left()).max(8.0));
        };
        at(ui, 0.03);
        if ui.add(crate::buttons::Button::new(crate::icons::GEAR, "Proxy settings")).clicked() {
            link = Some(LoginLink::ProxySettings);
        }
        at(ui, 0.29);
        let hk = ui.add_enabled(
            crate::host_keys_ui::AVAILABLE,
            crate::buttons::Button::new(crate::icons::SHIELD, "Host key manager"),
        );
        if hk
            .on_disabled_hover_text("Open the host key manager.")
            .clicked()
        {
            link = Some(LoginLink::HostKeyManager);
        }
        at(ui, 0.56);
        if ui.add(crate::buttons::Button::new(crate::icons::KEY, "Client key manager")).clicked() {
            link = Some(LoginLink::ClientKeyManager);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            crate::help::link(ui);
        });
    });
    banner.or(link)
}





#[derive(Clone, Default)]
struct AutocompleteState {
    selected: Option<usize>,
    closed: bool,
    popup_rect: Option<egui::Rect>,
}

fn matches_filter(value: &str, filter: &str) -> bool {
    value.to_lowercase().contains(&filter.to_lowercase())
}

fn host_suggestions<'a>(profiles: &'a [vault_core::Profile], filter: &str) -> Vec<(&'a str, &'a str)> {
    let mut hosts = std::collections::HashSet::new();
    profiles.iter().filter_map(|profile| {
        let host = profile.host.trim();
        if host.is_empty() || !matches_filter(host, filter) || !hosts.insert(host.to_lowercase()) {
            None
        } else {
            Some((host, profile.user.trim()))
        }
    }).collect()
}

fn user_suggestions<'a>(profiles: &'a [vault_core::Profile], filter: &str) -> Vec<(&'a str, &'a str)> {
    let mut users = std::collections::HashSet::new();
    profiles.iter().filter_map(|profile| {
        let user = profile.user.trim();
        if profile.host.trim().is_empty() || user.is_empty() || !matches_filter(user, filter) || !users.insert(user) {
            None
        } else {
            Some((user, ""))
        }
    }).collect()
}

fn autocomplete_keys(ui: &mut Ui, id: egui::Id, count: usize) -> Option<usize> {
    let state_id = id.with("autocomplete");
    let mut state = ui.data_mut(|data| data.get_temp::<AutocompleteState>(state_id).unwrap_or_default());
    let focused = ui.memory(|memory| memory.has_focus(id));
    let mut accepted = None;
    let over_popup = ui.ctx().pointer_interact_pos().is_some_and(|pos| state.popup_rect.is_some_and(|rect| rect.contains(pos)));
    if !focused && !over_popup {
        state = AutocompleteState::default();
    } else if focused {
        if state.selected.is_some_and(|index| index >= count) {
            state.selected = None;
        }
        ui.input_mut(|input| {
            if input.consume_key(egui::Modifiers::NONE, egui::Key::Escape) {
                state.closed = true;
                state.selected = None;
            } else if count > 0 && input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown) {
                state.closed = false;
                state.selected = Some(state.selected.map_or(0, |index| (index + 1) % count));
            } else if count > 0 && input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp) {
                state.closed = false;
                state.selected = Some(state.selected.map_or(count - 1, |index| (index + count - 1) % count));
            } else if !state.closed && state.selected.is_some() && input.consume_key(egui::Modifiers::NONE, egui::Key::Enter) {
                accepted = state.selected;
                state.closed = true;
                state.selected = None;
            }
        });
    }
    ui.data_mut(|data| data.insert_temp(state_id, state));
    accepted
}

fn autocomplete_popup(ui: &mut Ui, response: &egui::Response, suggestions: &[(&str, &str)], accepted: Option<usize>) -> Option<usize> {
    let state_id = response.id.with("autocomplete");
    let mut state = ui.data_mut(|data| data.get_temp::<AutocompleteState>(state_id).unwrap_or_default());
    if response.changed() {
        state.closed = false;
        state.selected = None;
    }
    let mut chosen = accepted;
    let over_popup = ui.ctx().pointer_interact_pos().is_some_and(|pos| state.popup_rect.is_some_and(|rect| rect.contains(pos)));
    if (response.has_focus() || over_popup) && !state.closed && !suggestions.is_empty() {
        let popup = egui::Area::new(response.id.with("suggestions"))
            .order(egui::Order::Foreground)
            .fixed_pos(response.rect.left_bottom())
            .show(ui.ctx(), |ui| {
                crate::dialogs::frame(ui.ctx()).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                    ui.set_min_width(response.rect.width());
                    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                        for (index, (value, user)) in suggestions.iter().enumerate() {
                            let label = if user.is_empty() { value.to_string() } else { format!("{value} — {user}") };
                            if ui.selectable_label(state.selected == Some(index), label).clicked() {
                                chosen = Some(index);
                            }
                        }
                    });
                });
            });
        state.popup_rect = Some(popup.response.rect);
    }
    if chosen.is_some() {
        state.closed = true;
        state.selected = None;
    }
    ui.data_mut(|data| data.insert_temp(state_id, state));
    chosen
}

fn row(ui: &mut Ui, label_w: f32, label: &str, add: impl FnOnce(&mut Ui, egui::Id)) {
    ui.horizontal(|ui| {
        let h = ui.spacing().interact_size.y;
        let id = ui
            .allocate_ui_with_layout(
                egui::vec2(label_w, h),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_width(label_w);
                    ui.label(label).id
                },
            )
            .inner;
        add(ui, id);
    });
    ui.add_space(ROW_GAP);
}

fn server(ui: &mut Ui, form: &mut ProfileForm, profiles: &[vault_core::Profile]) {
    const W: f32 = 44.0;
    let port_id = ui.make_persistent_id("login-port");
    row(ui, W, "Name", |ui, id| {
        ui.add(
            egui::TextEdit::singleline(&mut form.name)
                .hint_text("Defaults to host")
                .desired_width(ui.available_width()),
        )
        .labelled_by(id);
    });
    row(ui, W, "Host", |ui, id| {
        let t = Tokens::get(ui.ctx());
        let invalid = form.host.chars().any(char::is_whitespace);
        let suggestions = host_suggestions(profiles, &form.host);
        let field_id = ui.make_persistent_id("login-host");
        let selected = autocomplete_keys(ui, field_id, suggestions.len());
        let response = ui.add(
            egui::TextEdit::singleline(&mut form.host)
                .id(field_id)
                .desired_width(ui.available_width())
                .text_color(if invalid { t.danger } else { ui.visuals().text_color() }),
        );
        if let Some(index) = autocomplete_popup(ui, &response, &suggestions, selected) {
            form.host = suggestions[index].0.to_owned();
            if !suggestions[index].1.is_empty() {
                form.user = suggestions[index].1.to_owned();
            }
            ui.memory_mut(|memory| memory.request_focus(port_id));
        }
        let source = hover_source(form, PasteField::Host, &form.host);
        response.labelled_by(id).on_hover_text(if invalid {
            "Host must be a hostname or IP without spaces.".to_owned()
        } else {
            source.unwrap_or_else(|| "Hostname or IP address.".into())
        });
    });
    row(ui, W, "Port", |ui, id| {
        let trimmed = form.port.trim();
        let invalid = !trimmed.is_empty()
            && trimmed
                .parse::<u16>()
                .map_or(true, |p| p == 0);
        let t = Tokens::get(ui.ctx());
        let response = ui.add(
            egui::TextEdit::singleline(&mut form.port)
                .id(port_id)
                .desired_width(64.0)
                .text_color(if invalid { t.danger } else { ui.visuals().text_color() }),
        );
        let source = hover_source(form, PasteField::Port, &form.port);
        response
            .labelled_by(id)
            .on_hover_text(if invalid {
                "Port must be a number 1–65535.".to_owned()
            } else {
                source.unwrap_or_else(|| "Blank uses the standard SSH port, 22.".into())
            });
        ui.add_space(12.0);
        ui.checkbox(
            &mut form.preferences.login.obfuscation_enabled,
            "Enable obfuscation",
        )
        .on_hover_text("Compatible legacy stream obfuscation; the server must support it.");
    });
    ui.checkbox(&mut form.preferences.port_knock.enabled, "Enable port knocking");
    ui.add_enabled_ui(form.preferences.port_knock.enabled, |ui| {
        row(ui, 130.0, "Knock ports", |ui, id| {
            ui.add(egui::TextEdit::singleline(&mut form.preferences.port_knock.ports)
                .hint_text("7000, 8000, 9000")
                .desired_width(ui.available_width()))
                .labelled_by(id);
        });
        row(ui, 130.0, "Knock delay (ms)", |ui, id| {
            ui.add(egui::DragValue::new(&mut form.preferences.port_knock.wait_ms))
                .labelled_by(id);
        });
    });
    let enabled = form.preferences.login.obfuscation_enabled;
    ui.add_enabled_ui(enabled, |ui| {
        row(ui, 130.0, "Transport", |ui, id| {
            egui::ComboBox::from_id_salt("obfuscation-kind")
                .selected_text(obfuscation_kind_label(
                    form.preferences.login.obfuscation_kind,
                ))
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut form.preferences.login.obfuscation_kind,
                        vault_core::ObfuscationKind::None,
                        "None (plain)",
                    );
                    ui.selectable_value(
                        &mut form.preferences.login.obfuscation_kind,
                        vault_core::ObfuscationKind::Legacy,
                        "Legacy (RC4)",
                    );
                    ui.selectable_value(
                        &mut form.preferences.login.obfuscation_kind,
                        vault_core::ObfuscationKind::Obfs4,
                        "Obfs4 (XOR + padding)",
                    );
                })
                .response
                .labelled_by(id);
        });
        row(ui, 130.0, "Obfuscation keyword", |ui, id| {
            ui.add(
                egui::TextEdit::singleline(&mut form.preferences.login.obfuscation_keyword)
                    .desired_width(ui.available_width()),
            )
            .labelled_by(id);
        });
    });
    ui.add_space(12.0);
    row(ui, 130.0, "TOTP secret (base32)", |ui, id| {
        ui.add(
            egui::TextEdit::singleline(&mut form.preferences.login.totp_secret)
                .password(!form.show_totp_secret)
                .desired_width(ui.available_width() - 120.0)
                .hint_text("e.g. JBSWY3DPEHPK3PXP"),
        )
        .labelled_by(id)
        .on_hover_text(
            "RFC 6238 base32 secret. When set, the current 6-digit code is shown inline.",
        );
        let secret = form.preferences.login.totp_secret.trim();
        if !secret.is_empty() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            match crate::totp::totp(secret, now) {
                Some(code) => {
                    ui.monospace(&code);
                    if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy")).clicked() {
                        ui.ctx().copy_text(code);
                    }
                }
                None => {
                    let t = Tokens::get(ui.ctx());
                    ui.colored_label(t.danger, "invalid secret");
                }
            }
        }
    });
    ui.checkbox(&mut form.show_totp_secret, "Show TOTP secret");
}

fn obfuscation_kind_label(kind: vault_core::ObfuscationKind) -> &'static str {
    match kind {
        vault_core::ObfuscationKind::None => "None (plain)",
        vault_core::ObfuscationKind::Legacy => "Legacy (RC4)",
        vault_core::ObfuscationKind::Obfs4 => "Obfs4 (XOR + padding)",
    }
}

fn authentication(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm, keys: &[KeyEntry], profiles: &[vault_core::Profile]) {
    row(ui, LABEL_W, "Username", |ui, id| {
        let invalid = form.user.chars().any(char::is_whitespace);
        let suggestions = user_suggestions(profiles, &form.user);
        let field_id = ui.make_persistent_id("login-user");
        let selected = autocomplete_keys(ui, field_id, suggestions.len());
        let response = ui.add(
            egui::TextEdit::singleline(&mut form.user)
                .id(field_id)
                .desired_width(ui.available_width())
                .text_color(if invalid { t.danger } else { ui.visuals().text_color() }),
        );
        if let Some(index) = autocomplete_popup(ui, &response, &suggestions, selected) {
            form.user = suggestions[index].0.to_owned();
        }
        let source = hover_source(form, PasteField::User, &form.user);
        response.labelled_by(id).on_hover_text(if invalid {
            "Username must not contain spaces.".to_owned()
        } else {
            source.unwrap_or_else(|| "Login user on the remote host.".into())
        });
    });
    row(ui, LABEL_W, "Initial method", |ui, id| {
        egui::ComboBox::from_id_salt("login-method")
            .selected_text(brossh_control::api::auth_method_name(&form.auth))
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                for m in METHODS {
                    let label = brossh_control::api::auth_method_name(&m);
                    ui.selectable_value(&mut form.auth, m, label);
                }
            })
            .response
            .labelled_by(id);
    });
    match form.auth {
        AuthMethod::Password | AuthMethod::KeyboardInteractive => {
            
            
            
            ui.checkbox(
                &mut form.store_password,
                "Store encrypted password in profile",
            )
            .on_hover_text(
                "Sealed in the vault under the master password; never written in clear.",
            );
            ui.add_space(ROW_GAP);
            row(ui, LABEL_W, "Password", |ui, id| {
                let hint = if !form.store_password {
                    "asked at login"
                } else if form.password_stored {
                    "stored in vault"
                } else {
                    "type to store"
                };
                if !form.store_password {
                    zeroize::Zeroize::zeroize(&mut form.password);
                }
                let source = hover_source(form, PasteField::Password, &form.password);
                let response = ui
                    .add_enabled(
                        form.store_password,
                        egui::TextEdit::singleline(&mut form.password)
                            .password(!form.show_password)
                            .hint_text(hint)
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(id);
                if let Some(source) = source {
                    response.on_hover_text(source);
                }
            });
            let _show = ui.checkbox(&mut form.show_password, "Show password");
            ui.add_space(ROW_GAP);
            if form.auth == AuthMethod::Password {
                ui.checkbox(
                    &mut form.preferences.login.kbdi_fallback,
                    "Enable password over kbdi fallback",
                )
                .on_hover_text(
                    "If password auth is rejected, retry as keyboard-interactive with the same password (for servers that gate password behind a kbdi 2FA prompt).",
                );
                ui.add_space(ROW_GAP);
            }
        }
        AuthMethod::PublicKey => {
            
            row(ui, LABEL_W, "Client key", |ui, id| {
                let current = form
                    .key_id
                    .as_ref()
                    .and_then(|id| keys.iter().find(|k| &k.id == id))
                    .map(|k| k.name.clone())
                    .unwrap_or_else(|| "choose…".into());
                egui::ComboBox::from_id_salt("login-key")
                    .selected_text(current)
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        if keys.is_empty() {
                            ui.label(
                                RichText::new("No keys; create one in the Client key manager.")
                                    .color(t.text_faint),
                            );
                        }
                        for k in keys {
                            ui.selectable_value(
                                &mut form.key_id,
                                Some(k.id.clone()),
                                format!("{} ({})", k.name, k.algorithm),
                            );
                        }
                    })
                    .response
                    .labelled_by(id);
            });
            row(ui, LABEL_W, "Certificate", |ui, id| {
                ui.add(egui::TextEdit::singleline(&mut form.certificate)
                    .hint_text("Optional OpenSSH certificate")
                    .desired_width(ui.available_width()))
                    .labelled_by(id);
            });
        }
        AuthMethod::None | AuthMethod::Agent => {}
    }
    row(ui, LABEL_W, "Elevation", |ui, id| {
        ui.add_enabled_ui(false, |ui| {
            egui::ComboBox::from_id_salt("login-elevation")
                .selected_text("Default")
                .width(ui.available_width())
                .show_ui(ui, |_| {})
                .response
                .labelled_by(id);
        })
        .response
        .on_disabled_hover_text("Elevation is a Windows feature and does not apply here.");
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn matching_is_case_insensitive_and_finds_substrings() {
        assert!(matches_filter("Prod.Example.com", "EXAMPLE"));
        assert!(matches_filter("Prod.Example.com", "prod"));
        assert!(matches_filter("Prod.Example.com", ""));
        assert!(!matches_filter("Prod.Example.com", "staging"));
    }

    #[test]
    fn autocomplete_accepts_host_with_keyboard_and_click() {
        for keyboard in [true, false] {
            let mut saved = ProfileForm::new(&crate::settings::Settings::default());
            saved.name = "saved".into();
            saved.host = "server.example".into();
            saved.user = "alice".into();
            let profiles = vec![saved.to_profile().unwrap().0];
            let mut form = ProfileForm::new(&crate::settings::Settings::default());
            let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form, &[], &profiles);
            });
            harness.run();
            harness.get_by_label("Host").click();
            harness.run();
            if keyboard {
                harness.key_press(egui::Key::ArrowDown);
                harness.run();
                harness.key_press(egui::Key::Enter);
            } else {
                harness.get_by_label("server.example — alice").click();
            }
            harness.run();
            drop(harness);
            assert_eq!(form.host, "server.example", "keyboard={keyboard}");
            assert_eq!(form.user, "alice");
        }
    }

    #[test]
    fn certificate_survives_form_round_trip() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.name = "server".into();
        form.host = "example.com".into();
        form.user = "alice".into();
        form.auth = AuthMethod::PublicKey;
        form.key_id = Some("key".into());
        form.certificate = "ssh-ed25519-cert-v01@openssh.com test".into();
        let (profile, _) = form.to_profile().unwrap();
        assert_eq!(ProfileForm::edit(&profile).certificate, form.certificate);
    }

    #[test]
    fn pasted_connection_note_fills_blank_fields_and_preserves_existing_values() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.event(egui::Event::Paste(
            "ssh://root@box.example:2222 password: secret".into(),
        ));
        harness.run();
        drop(harness);
        assert_eq!(form.host, "box.example");
        assert_eq!(form.port, "2222");
        assert_eq!(form.user, "root");
        assert_eq!(form.password, "secret");
        form.password.clear();
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.event(egui::Event::Paste(
            "ssh://other@other.example:2200 password: new-secret".into(),
        ));
        harness.run();
        drop(harness);
        assert_eq!(form.host, "box.example");
        assert_eq!(form.port, "2222");
        assert_eq!(form.user, "root");
        assert_eq!(form.password, "new-secret");
    }

    #[test]
    fn pasted_prose_does_not_fill_credentials() {
        for text in [
            "Host: node.example\nThe password is below; your login is in the attachment.",
            "Host: node.example\nPassword: is below\nLogin: see attachment",
            "Host: node.example\nThank you\nadmin\nS3cret!",
        ] {
            let mut form = ProfileForm::new(&crate::settings::Settings::default());
            let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form, &[], &[]);
            });
            harness.run();
            harness.event(egui::Event::Paste(text.into()));
            harness.run();
            drop(harness);
            assert_eq!(form.host, "node.example");
            assert_eq!(form.port, "22");
            assert!(form.user.is_empty());
            assert!(form.password.is_empty());
        }
    }

    #[test]
    fn non_connection_paste_is_left_for_the_focused_field() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.event(egui::Event::Paste("just a password".into()));
        harness.run();
        drop(harness);
        assert!(form.host.is_empty());
        assert!(form.port.is_empty());
        assert!(form.user.is_empty());
        assert!(form.password.is_empty());
    }

    fn paste_harness(form: &mut ProfileForm) -> Harness<'_> {
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, form, &[], &[]);
        });
        harness.run();
        harness
    }

    #[test]
    fn ctrl_z_reverts_a_paste_fill_in_one_step() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.user = "kept".into();
        let mut harness = paste_harness(&mut form);
        harness.event(egui::Event::Paste("ssh://root@box.example:2222 password: secret".into()));
        harness.run();
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::Z]);
        harness.run();
        drop(harness);
        assert!(form.host.is_empty());
        assert!(form.port.is_empty());
        assert_eq!(form.user, "kept");
        assert!(form.password.is_empty());
        assert!(form.paste_fill.is_none());
    }

    #[test]
    fn undo_paste_link_keeps_fields_edited_after_the_paste() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = paste_harness(&mut form);
        harness.event(egui::Event::Paste("ssh://root@box.example:2222".into()));
        harness.run();
        harness.get_by_label("Filled 3 fields from the pasted text.");
        harness.get_by_label("Host").click();
        harness.run();
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::A]);
        harness.get_by_label("Host").type_text("other.example");
        harness.run();
        harness.get_by_label("Undo paste").click();
        harness.run();
        drop(harness);
        assert_eq!(form.host, "other.example");
        assert!(form.port.is_empty());
        assert!(form.user.is_empty());
    }

    #[test]
    fn paste_fill_is_dropped_once_every_filled_field_is_edited() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = paste_harness(&mut form);
        harness.event(egui::Event::Paste("ssh://box.example".into()));
        harness.run();
        drop(harness);
        let filled = form.paste_fill.as_ref().map(|f| f.fields.len());
        assert!(filled.is_some());
        form.host = "typed.example".into();
        form.port = "2200".into();
        let mut harness = paste_harness(&mut form);
        harness.run();
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::Z]);
        harness.run();
        drop(harness);
        assert!(form.paste_fill.is_none());
        assert_eq!(form.host, "typed.example");
    }

    #[test]
    fn filled_fields_name_their_source_line_and_mask_passwords() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let note = "Hi team,\nHost: db1.example\nUser: admin\nPassword: S3cret!\n";
        apply_paste(&mut form, note, vault_core::paste_parser::parse_connection(note));
        let fill = form.paste_fill.as_ref().expect("fill");
        assert_eq!(fill.source(PasteField::Host, "db1.example"), Some("Host: db1.example"));
        assert_eq!(fill.source(PasteField::User, "admin"), Some("User: admin"));
        assert_eq!(fill.source(PasteField::Password, "S3cret!"), Some("Password: ••••••"));
        assert_eq!(fill.source(PasteField::Host, "edited"), None);
        assert_eq!(
            hover_source(&form, PasteField::Host, "db1.example").as_deref(),
            Some("Filled from paste: Host: db1.example")
        );
    }

    #[test]
    fn paste_fills_totp_and_port_knock() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let note = "Host: box.example\nTOTP: JBSWY3DP\nPort knock: 7000,8000,9000\n";
        apply_paste(&mut form, note, vault_core::paste_parser::parse_connection(note));
        assert_eq!(form.host, "box.example");
        assert_eq!(form.preferences.login.totp_secret, "JBSWY3DP");
        assert_eq!(form.preferences.port_knock.ports, "7000,8000,9000");
        assert!(form.preferences.port_knock.enabled);
    }

    #[test]
    fn foreign_scheme_paste_offers_a_protocol_switch() {
        for (text, target, button) in [
            ("rdp://desk.lan", PasteTarget::Rdp, "Switch to RDP"),
            ("vnc://kvm.lan:5901", PasteTarget::Vnc, "Switch to VNC"),
            ("telnet://switch.lan", PasteTarget::Telnet, "Switch to Telnet"),
        ] {
            let mut form = ProfileForm::new(&crate::settings::Settings::default());
            let mut link = None;
            let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
                let theme = Tokens::get(ui.ctx());
                if let Some(l) = super::ui(ui, &theme, &mut form, &[], &[]) {
                    link = Some(l);
                }
            });
            harness.run();
            harness.get_by_label("Host").click();
            harness.run();
            harness.event(egui::Event::Paste(text.into()));
            harness.run();
            harness.get_by_label(button).click();
            harness.run();
            drop(harness);
            assert!(form.host.is_empty(), "{text}");
            assert_eq!(link, Some(LoginLink::PasteInto(target, text.into())));
            assert!(form.paste_switch.is_none());
        }
    }

    #[test]
    fn protocol_switch_chip_can_be_dismissed() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = paste_harness(&mut form);
        harness.event(egui::Event::Paste("rdp://desk.lan".into()));
        harness.run();
        harness.get_by_label("Dismiss").click();
        harness.run();
        assert!(harness.query_by_label("Switch to RDP").is_none());
        drop(harness);
        assert!(form.paste_switch.is_none());
    }

    #[test]
    fn loaded_profile_name_is_editable_for_rename() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.name = "before".into();
        form.original = Some("before".into());
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.get_by_label("Name").click();
        harness.run();
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::A]);
        harness.get_by_label("Name").type_text("after");
        harness.run();
        drop(harness);
        assert_eq!(form.name, "after");
        assert_eq!(form.original.as_deref(), Some("before"));
    }

    #[test]
    fn fresh_profile_name_is_editable_to_resolve_a_conflict() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.get_by_label("Name").click();
        harness.run();
        harness.get_by_label("Name").type_text("production");
        harness.run();
        drop(harness);
        assert_eq!(form.name, "production");
    }

    #[test]
    fn totp_secret_renders_code_and_copy_button() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.preferences.login.totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into();
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.get_by_label("Copy").click();
        harness.run();
        drop(harness);
    }

    #[test]
    fn show_password_checkbox_reveals_the_password() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.store_password = true;
        form.password = "hunter2".into();
        assert!(!form.show_password);
        let mut harness = Harness::builder().with_size([760.0, 560.0]).build_ui(|ui| {
            let theme = Tokens::get(ui.ctx());
            super::ui(ui, &theme, &mut form, &[], &[]);
        });
        harness.run();
        harness.get_by_label("Show password").click();
        harness.run();
        drop(harness);
        assert!(form.show_password);
    }

    #[test]
    fn obfuscation_keyword_is_editable_once_obfuscation_is_enabled() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 560.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form, &[], &[]);
            });
        harness.run();
        assert!(!harness
            .get_by_label("Enable obfuscation")
            .accesskit_node()
            .is_disabled());
        assert!(harness
            .get_by_label("Obfuscation keyword")
            .accesskit_node()
            .is_disabled());
        harness.get_by_label("Enable obfuscation").click();
        harness.run();
        assert!(!harness
            .get_by_label("Obfuscation keyword")
            .accesskit_node()
            .is_disabled());
        harness.get_by_label("Obfuscation keyword").click();
        harness.run();
        harness.get_by_label("Obfuscation keyword").type_text("kw");
        harness.run();
        drop(harness);
        assert!(form.preferences.login.obfuscation_enabled);
        assert_eq!(form.preferences.login.obfuscation_keyword, "kw");
    }
}

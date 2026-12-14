



use egui::{Align, Layout, Ui};
use ssh_transport::algorithms::{AlgorithmRow, SshAlgorithms};

use crate::{app::ProfileForm, theme::Tokens};

pub const NO_MODEL: &str = "Only algorithms supported by this SSH client can be saved.";


pub const ROWS: [(&str, AlgorithmRow, usize); 5] = [
    ("Key exchange", AlgorithmRow::Kex, 4),
    ("Host key", AlgorithmRow::HostKey, 2),
    ("Encryption", AlgorithmRow::Cipher, 2),
    ("Data integrity", AlgorithmRow::Mac, 1),
    ("Compression", AlgorithmRow::Compression, 1),
];

pub fn ui(ui: &mut Ui, _t: &Tokens, form: &mut ProfileForm) {
    let defaults = SshAlgorithms::default();
    let field_width = (ui.available_width() - 110.0).max(200.0);
    egui::Grid::new("ssh-tab")
        .num_columns(2)
        .spacing([10.0, 8.0])
        .show(ui, |ui| {
            for (label, row, rows) in ROWS {
                let values = match row {
                    AlgorithmRow::Kex => (&mut form.preferences.ssh.kex, &defaults.kex),
                    AlgorithmRow::HostKey => {
                        (&mut form.preferences.ssh.host_keys, &defaults.host_key)
                    }
                    AlgorithmRow::Cipher => (&mut form.preferences.ssh.ciphers, &defaults.cipher),
                    AlgorithmRow::Mac => (&mut form.preferences.ssh.macs, &defaults.mac),
                    AlgorithmRow::Compression => {
                        (&mut form.preferences.ssh.compression, &defaults.compression)
                    }
                };
                let link = algorithm_picker(ui, label, row, values.0, values.1);
                let mut value = if values.0.is_empty() {
                    values.1.join(", ")
                } else {
                    values.0.join(", ")
                };
                if row == AlgorithmRow::Compression {
                    ui.horizontal(|ui| {
                        let response = ui
                            .add(
                                
                                egui::TextEdit::multiline(&mut value)
                                    .desired_rows(1)
                                    .desired_width((ui.available_width() - 340.0).clamp(110.0, 200.0)),
                            )
                            .labelled_by(link.id)
                            .on_hover_text(NO_MODEL);
                        if response.changed() {
                            *values.0 = ssh_transport::algorithms::parse_list(&value);
                        }
                        ui.add_space(8.0);
                        
                        ui.checkbox(&mut form.preferences.ssh.prefer_zlib, "Prefer zlib compression");
                        ui.add_space(8.0);
                        
                        ui.add_enabled(false, egui::Checkbox::new(&mut true, "Start re-exchange"))
                            .on_disabled_hover_text("This client always re-keys on its data and time limits; that cannot be switched off.");
                    });
                } else {
                    let response = ui
                        .add(
                            egui::TextEdit::multiline(&mut value)
                                .desired_rows(rows)
                                .desired_width(field_width),
                        )
                        .labelled_by(link.id)
                        .on_hover_text(NO_MODEL);
                    if response.changed() {
                        *values.0 = ssh_transport::algorithms::parse_list(&value);
                    }
                }
                ui.end_row();
            }
            let l = ui.label("Send EXT_INFO");
            ui.horizontal(|ui| {
                disabled_combo(ui, "send-ext-info", "Default", l.id, "The SSH client controls EXT_INFO negotiation; the saved profile value is not applied.");
                ui.add_space(8.0);
                
                ui.add_enabled(
                    false,
                    egui::Checkbox::new(&mut false, "Require strict key exchange"),
                )
                .on_disabled_hover_text("Strict key exchange is always offered; the SSH library does not report whether it was agreed, so it cannot be required.");
                ui.add_space(8.0);
                if ui.add(crate::buttons::Button::new(crate::icons::SLIDERS, "SSH timeouts")).clicked() {
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(egui::Id::unique("ssh-timeouts"), true));
                }
            });
            ui.end_row();
            let l = ui.label("Global requests");
            ui.horizontal(|ui| {
                disabled_combo(ui, "global-requests", "Auto detect", l.id, "This SSH client detects global requests automatically; the saved profile value is not applied.");
                ui.add_space(8.0);
                let l = ui.label("DH gex min bits");
                gex_bits(ui, l.id, &mut form.preferences.ssh.dh_gex_min_bits);
            });
            ui.end_row();
        });
    
    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
        crate::help::link(ui);
    });
    timeouts_dialog(ui.ctx(), form);
}

fn timeouts_dialog(ctx: &egui::Context, form: &mut ProfileForm) {
    let open = ctx
        .data(|d| d.get_temp::<bool>(egui::Id::unique("ssh-timeouts")).unwrap_or(false));
    if !open {
        return;
    }
    let mut open = true;
    crate::dialogs::Dialog::new("SSH timeouts")
        .open(&mut open)
        
        .resizable(false)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new("Leave a field on its default when you want the client's built-in value.")
                    .weak()
                    .small(),
            );
            ui.add_space(6.0);
            let t = Tokens::get(ui.ctx());
            crate::widgets::group_box(ui, "Connection timing", t.card, |ui| {
            timeout_field(
                ui,
                "Keep-alive interval",
                &mut form.preferences.ssh.keep_alive_seconds,
                15,
            );
            timeout_field(
                ui,
                "Connect timeout",
                &mut form.preferences.ssh.connect_timeout_seconds,
                20,
            );
            });
            ui.add_space(6.0);
            crate::dialogs::footer(ui, |ui| {
                if ui.add(crate::dialogs::secondary("Close")).clicked() {
                    ui.ctx()
                        .data_mut(|d| d.remove::<bool>(egui::Id::unique("ssh-timeouts")));
                }
                if ui.add(crate::buttons::Button::new(crate::icons::UNDO, "Reset to defaults")).clicked() {
                    form.preferences.ssh.keep_alive_seconds = None;
                    form.preferences.ssh.connect_timeout_seconds = None;
                }
            });
        });
    if !open {
        ctx.data_mut(|d| d.remove::<bool>(egui::Id::unique("ssh-timeouts")));
    }
}

fn timeout_field(ui: &mut Ui, label: &str, value: &mut Option<u32>, default: u32) {
    ui.horizontal(|ui| {
        let mut enabled = value.is_some();
        if ui.checkbox(&mut enabled, label).changed() {
            *value = if enabled { Some(default) } else { None };
        }
        if let Some(v) = value {
            let mut n = *v;
            if ui
                .add(egui::DragValue::new(&mut n).range(1..=86400).suffix(" s"))
                .changed()
            {
                *value = Some(n);
            }
        } else {
            ui.label(egui::RichText::new(format!("{default} s (default)")).weak());
        }
    });
}



fn algorithm_picker(
    ui: &mut Ui,
    label: &str,
    row: AlgorithmRow,
    values: &mut Vec<String>,
    defaults: &[String],
) -> egui::Response {
    let supported = ssh_transport::algorithms::supported(row);
    let summary = if values.is_empty() {
        "client defaults".to_string()
    } else {
        values.join(", ")
    };
    let resp = crate::buttons::Button::new(crate::icons::SHIELD, label)
        .menu(ui, |ui| {
            ui.label(
                egui::RichText::new("Pick which algorithms to offer, in order of preference.")
                    .weak()
                    .small(),
            );
            ui.add_space(4.0);
            for name in &supported {
                let mut checked = values.iter().any(|v| v == name);
                if ui.checkbox(&mut checked, name.as_str()).changed() {
                    if checked {
                        values.push(name.clone());
                    } else {
                        values.retain(|v| v != name);
                    }
                }
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.add(crate::buttons::Button::new(crate::icons::UNDO, "Use client defaults")).clicked() {
                    *values = defaults.to_vec();
                    ui.close();
                }
                if ui.add(crate::buttons::Button::new(crate::icons::CHECK, "Allow all")).clicked() {
                    values.clear();
                    ui.close();
                }
            });
        })
        .response
        .on_hover_text(summary);
    resp
}

fn gex_bits(ui: &mut Ui, label: egui::Id, value: &mut u16) {
    let id = label.with("text");
    let mut text = ui
        .data(|d| d.get_temp::<String>(id))
        .unwrap_or_else(|| value.to_string());
    let parse = |t: &str| {
        t.trim()
            .parse::<u16>()
            .ok()
            .filter(|n| (2048..=8192).contains(n))
    };
    let invalid = parse(&text).is_none();
    let mut edit = egui::TextEdit::singleline(&mut text).desired_width(70.0);
    if invalid {
        edit = edit.text_color(ui.visuals().error_fg_color);
    }
    let response = ui
        .add(edit)
        .labelled_by(label)
        .on_hover_text("2048-8192 bits");
    let parsed = parse(&text);
    if let Some(n) = parsed {
        *value = n;
    }
    if response.has_focus() || parsed.is_none() {
        ui.data_mut(|d| d.insert_temp(id, text));
    } else {
        ui.data_mut(|d| d.remove::<String>(id));
    }
}

fn disabled_combo(ui: &mut Ui, id: &str, text: &str, label: egui::Id, reason: &str) {
    ui.add_enabled_ui(false, |ui| {
        egui::ComboBox::from_id_salt(id)
            .selected_text(text)
            .width(104.0)
            .show_ui(ui, |_| {})
            .response
            .labelled_by(label);
    })
    .response
    .on_disabled_hover_text(reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{self, ThemeKind};
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn timeouts_window_opens_and_closes_without_changing_the_form() {
        let form = crate::app::ProfileForm::new(&crate::settings::Settings::default());
        let mut h = Harness::builder().with_size([900.0, 700.0]).build_ui_state(|ui, form| {
            theme::install_fonts(ui.ctx());
            timeouts_dialog(ui.ctx(), form);
        }, form);
        h.ctx.data_mut(|d| d.insert_temp(egui::Id::unique("ssh-timeouts"), true));
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Window, "SSH timeouts");
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Close dialog").click(); h.run();
        assert!(h.query_by_label("SSH timeouts").is_none());
        assert!(h.state().preferences.ssh.connect_timeout_seconds.is_none());
    }

    #[test]
    fn rows_match_the_reference_and_show_the_transport_lists() {
        let mut harness = Harness::builder().with_size([620.0, 360.0]).build_ui(|ui| {
            theme::install_fonts(ui.ctx());
            theme::apply(ui.ctx(), ThemeKind::Studio);
            let t = Tokens::get(ui.ctx());
            let mut form = crate::app::ProfileForm::new(&crate::settings::Settings::default());
            super::ui(ui, &t, &mut form);
        });
        harness.run();
        for label in ["SSH timeouts", "Help"] {
            assert!(
                !harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        assert!(harness
            .get_all_by_role(egui::accesskit::Role::MultilineTextInput)
            .any(|n| !n.accesskit_node().is_disabled()));
        assert!(!harness
            .get_by_label("Prefer zlib compression")
            .accesskit_node()
            .is_disabled());
        for label in ["Start re-exchange", "Require strict key exchange"] {
            assert!(
                harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        harness.get_by_label("Send EXT_INFO");
        harness.get_by_label("Global requests");
        assert!(harness
            .get_all_by_label("DH gex min bits")
            .any(|n| n.value().as_deref() == Some("3072") && !n.accesskit_node().is_disabled()));
        
        SshAlgorithms::default().to_preferred().expect("valid");
    }
}

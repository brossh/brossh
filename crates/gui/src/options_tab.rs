





use egui::{Align, Layout, Ui};

use crate::{app::ProfileForm, theme::Tokens, widgets::group_box};

const ROW_GAP: f32 = 7.0;
const LABEL_W: f32 = 176.0;
const UNAVAILABLE: &str = "Disabled by a related option.";

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm, restore_sessions: &mut bool) -> bool {
    let mut changed = false;
    let gap = 14.0;
    let left_w = ((ui.available_width() - gap) * 0.5).floor();
    let right_w = ui.available_width() - gap - left_w;

    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.vertical(|ui| {
            ui.set_width(left_w);
            group_box(ui, "Connections", t.card, |ui| {
                changed |= ui
                    .checkbox(restore_sessions, "Restore sessions on startup")
                    .changed();
                ui.add_space(ROW_GAP);
                let p = &mut form.preferences.options;
                checkbox(ui, "Automatically reconnect", &mut p.reconnect, true);
                text_row(
                    ui,
                    "First reconnection timeout",
                    &mut p.reconnect_timeout_secs,
                    48.0,
                    p.reconnect,
                );
                disabled_checkbox_with_reason(
                    ui,
                    "Use trusted LSP providers only",
                    &mut p.trusted_lsp_only,
                    "Process-level LSP trust checks are not implemented; SSH host-key trust still applies.",
                );
                checkbox(ui, "Prefer IPv6 resolution", &mut p.ipv6, true);
                text_string_row(
                    ui,
                    "Connect-from interface",
                    &mut p.connect_interface,
                    ui.available_width(),
                    true,
                );
            });

            ui.add_space(10.0);
            let accessibility = ui.add_enabled_ui(false, |ui| {
                group_box(ui, "Sensitive Information Accessibility", t.card, |ui| {
                    disabled_combo_row(ui, "Profile scope", "Requires file-based profile")
                })
            });
            accessibility.response.on_disabled_hover_text(
                "The reference disables this group for file-based profiles.",
            );
        });

        ui.vertical(|ui| {
            ui.set_width(right_w);
            group_box(ui, "On Login", t.card, |ui| {
                let p = &mut form.preferences.options;
                combo_bool_row(
                    ui,
                    "Open Terminal",
                    &mut p.open_terminal_on_login,
                    ["Never", "After successful connection"],
                    true,
                );
                combo_bool_row(
                    ui,
                    "Open Remote Desktop",
                    &mut p.open_rdp_on_login,
                    ["Never", "After successful connection"],
                    true,
                );
                checkbox(ui, "Open SFTP", &mut p.open_sftp_on_login, true);
                ui.add_space(2.0);
                let command_picker = ui.add(crate::buttons::Button::new(crate::icons::CODE, "Execute Local Command"));
                let command_label = command_picker.id;
                ui.add_space(3.0);
                let command = ui
                    .add(
                    egui::TextEdit::singleline(&mut p.local_command)
                        .desired_width(ui.available_width()),
                )
                .labelled_by(command_label)
                .on_hover_text("Runs with /bin/sh after the profile connects.");
                if command_picker.clicked() {
                    command.request_focus();
                }
                ui.add_space(ROW_GAP);
                checkbox(
                    ui,
                    "Re-execute on reconnection",
                    &mut p.reexecute_local_command,
                    true,
                );
                checkbox(
                    ui,
                    "Terminate on disconnect",
                    &mut p.terminate_on_disconnect,
                    true,
                );
            });

            ui.add_space(12.0);
            checkbox(
                ui,
                "Show authentication banner automatically",
                &mut form.preferences.options.show_banner,
                true,
            );
            checkbox(
                ui,
                "Logout when connection activity is over",
                &mut form.preferences.options.logout_when_idle,
                true,
            );
        });
    });

    let help_height = crate::buttons::HEIGHT;
    ui.add_space((ui.available_height() - help_height).max(8.0));
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        crate::help::link(ui);
    });
    changed
}

fn text_row(ui: &mut Ui, label: &str, value: &mut u16, width: f32, enabled: bool) {
    ui.horizontal(|ui| {
        let id = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                Layout::left_to_right(Align::Center),
                |ui| ui.label(label),
            )
            .inner
            .id;
        let response = ui
            .add_enabled_ui(enabled, |ui| {
                ui.add_sized(
                    [
                        width.min(ui.available_width()),
                        ui.spacing().interact_size.y,
                    ],
                    egui::DragValue::new(value).range(1..=600),
                )
            })
            .inner
            .labelled_by(id);
        if !enabled {
            response.on_disabled_hover_text(UNAVAILABLE);
        }
    });
    ui.add_space(ROW_GAP);
}



fn disabled_combo_row(ui: &mut Ui, label: &str, selected: &str) {
    ui.add_enabled_ui(false, |ui| {
        let response = egui::ComboBox::from_id_salt(("options-disabled", label))
            .selected_text(selected)
            .width(ui.available_width())
            .show_ui(ui, |_| {})
            .response;
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::accesskit::Role::ComboBox, false, label)
        });
        response
    })
    .inner
    .on_disabled_hover_text(UNAVAILABLE);
}

fn text_string_row(ui: &mut Ui, label: &str, value: &mut String, width: f32, enabled: bool) {
    ui.horizontal(|ui| {
        let id = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                Layout::left_to_right(Align::Center),
                |ui| ui.label(label),
            )
            .inner
            .id;
        let response = ui
            .add_enabled_ui(enabled, |ui| {
                ui.add_sized(
                    [
                        width.min(ui.available_width()),
                        ui.spacing().interact_size.y,
                    ],
                    egui::TextEdit::singleline(value),
                )
            })
            .inner
            .labelled_by(id);
        if !enabled {
            response.on_disabled_hover_text(UNAVAILABLE);
        }
    });
    ui.add_space(ROW_GAP);
}

fn combo_bool_row(ui: &mut Ui, label: &str, value: &mut bool, choices: [&str; 2], enabled: bool) {
    ui.horizontal(|ui| {
        let id = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                Layout::left_to_right(Align::Center),
                |ui| ui.label(label),
            )
            .inner
            .id;
        let response = ui
            .add_enabled_ui(enabled, |ui| {
                egui::ComboBox::from_id_salt(("options", label))
                    .selected_text(choices[usize::from(*value)])
                    .width(ui.available_width())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(value, false, choices[0]);
                        ui.selectable_value(value, true, choices[1]);
                    })
                    .response
                    .labelled_by(id)
            })
            .response;
        if !enabled {
            response.on_disabled_hover_text(UNAVAILABLE);
        }
    });
    ui.add_space(ROW_GAP);
}

fn checkbox(ui: &mut Ui, label: &str, checked: &mut bool, enabled: bool) {
    let response = ui.add_enabled(enabled, egui::Checkbox::new(checked, label));
    if !enabled {
        response.on_disabled_hover_text(UNAVAILABLE);
    }
    ui.add_space(ROW_GAP);
}

fn disabled_checkbox_with_reason(ui: &mut Ui, label: &str, checked: &mut bool, reason: &str) {
    ui.add_enabled(false, egui::Checkbox::new(checked, label));
    ui.label(egui::RichText::new(reason).small().weak());
    ui.add_space(ROW_GAP);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn options_with_runtime_behavior_are_editable_and_others_disabled() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.preferences.options.reconnect = true;
        let mut restore_sessions = true;
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 360.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form, &mut restore_sessions);
            });
        harness.run();
        for label in [
            "Restore sessions on startup",
            "Automatically reconnect",
            "First reconnection timeout",
            "Open Terminal",
            "Open Remote Desktop",
            "Open SFTP",
            "Execute Local Command",
            "Show authentication banner automatically",
            "Logout when connection activity is over",
        ] {
            assert!(
                !harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        assert!(
            !harness
                .get_by_label("Execute Local Command")
                .accesskit_node()
                .is_disabled(),
            "the link focuses the editable command field"
        );
    }

    #[test]
    fn new_profile_options_show_defaults_and_supported_rows_are_editable() {
        let form = ProfileForm::new(&crate::settings::Settings::default());
        let defaults = vault_core::OptionsPreferences::default();
        assert_eq!(form.preferences.options, defaults);

        let mut form = form;
        let mut restore_sessions = true;
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 560.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form, &mut restore_sessions);
            });
        harness.run();
        for label in [
            "Automatically reconnect",
            "Open Terminal",
            "Open Remote Desktop",
            "Open SFTP",
            "Execute Local Command",
            "Re-execute on reconnection",
            "Terminate on disconnect",
            "Prefer IPv6 resolution",
            "Connect-from interface",
            "Show authentication banner automatically",
            "Logout when connection activity is over",
        ] {
            assert!(
                !harness.get_by_label(label).accesskit_node().is_disabled(),
                "new-profile {label} should be editable"
            );
        }
        let label = "Use trusted LSP providers only";
        assert!(
            harness.get_by_label(label).accesskit_node().is_disabled(),
            "unsupported {label} should remain honestly disabled"
        );
        let _visible_reason = harness.get_by_label(
            "Process-level LSP trust checks are not implemented; SSH host-key trust still applies.",
        );
    }
}

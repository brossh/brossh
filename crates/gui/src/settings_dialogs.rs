












use egui::Ui;

use crate::settings::{
    ChildWindowPlacement, PopupDuration, PopupSettings, Settings, UiFontSize, COLS_RANGE,
    FONT_SIZE_RANGE, ROWS_RANGE,
};
use crate::theme::{ThemeKind, Tokens};
use crate::widgets::group_box;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogResult {
    Open,
    
    Apply,
    
    Cancel,
}






fn ok_cancel(ui: &mut Ui, changed: bool, result: &mut DialogResult) {
    crate::dialogs::footer(ui, |ui| {
        if ui.add_enabled(changed, crate::dialogs::primary(ui, crate::icons::CHECK, "OK")).clicked() {
            *result = DialogResult::Apply;
        }
        let cancel = ui.add(crate::dialogs::secondary("Cancel"));
        if ui.memory(|m| m.focused().is_none()) { cancel.request_focus(); }
        if cancel.clicked() { *result = DialogResult::Cancel; }
    });
}


pub fn popup_settings(
    ctx: &egui::Context,
    t: &Tokens,
    draft: &mut PopupSettings,
    current: &PopupSettings,
) -> DialogResult {
    let mut result = DialogResult::Open;
    let mut open = true;
    crate::dialogs::Dialog::new("Popup settings")
        .open(&mut open)
        
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            
            crate::dialogs::form_width(ui);
            crate::dialogs::description(ui, "Choose which events appear as notifications and how long they stay visible.");
            group_box(ui, "Notifications", t.card, |ui| {
                ui.set_width(ui.available_width());
                ui.checkbox(&mut draft.on_information, "On information logs");
                ui.checkbox(&mut draft.on_warning, "On warning logs");
                ui.checkbox(&mut draft.on_error, "On error logs");
                ui.checkbox(&mut draft.when_reconnecting, "When reconnecting");
            });
            ui.add_space(8.0);
            group_box(ui, "Timing", t.card, |ui| {
            ui.set_width(ui.available_width());
            crate::dialogs::field(ui, "Popup display duration", |ui, label| {
            egui::ComboBox::from_id_salt("popup-duration")
                .selected_text(draft.duration.label())
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for d in PopupDuration::ALL {
                        ui.selectable_value(&mut draft.duration, d, d.label());
                    }
                })
                .response
                .labelled_by(label);
            });
            });
            ok_cancel(ui, draft != current, &mut result);
        });
    if !open {
        result = DialogResult::Cancel;
    }
    result
}


fn row(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui, egui::Id)) {
    let id = ui.label(label).id;
    ui.horizontal(|ui| {
        ui.set_width(300.0);
        add(ui, id);
    });
    ui.end_row();
}


fn fixed_row(ui: &mut Ui, label: &str, value: &str, why: &str) {
    row(ui, label, |ui, id| {
        ui.add_enabled_ui(false, |ui| {
            egui::ComboBox::from_id_salt(("fixed", label))
                .selected_text(value)
                .width(ui.available_width())
                .show_ui(ui, |_| {})
                .response
                .labelled_by(id);
        })
        .response
        .on_disabled_hover_text(why);
    });
}


pub fn app_settings(
    ctx: &egui::Context,
    t: &Tokens,
    draft: &mut Settings,
    current: &Settings,
    core: &crate::core::Core,
) -> DialogResult {
    let mut result = DialogResult::Open;
    let mut open = true;
    crate::dialogs::Dialog::new("App settings")
        .open(&mut open)
        
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            crate::dialogs::form_width(ui);
            crate::dialogs::description(ui, "Configure application behavior, appearance and terminal defaults.");
            let fields_height = (ui.available_height() - 112.0).max(100.0);
            egui::ScrollArea::vertical().id_salt("app-settings-fields")
                .max_height(fields_height).auto_shrink([false, true]).show(ui, |ui| {
            group_box(ui, "Application behavior", t.card, |ui| {
            egui::Grid::new("app-settings").num_columns(2).spacing([16.0, 8.0]).min_col_width(160.0).show(ui, |ui| {
                row(ui, "Diagnostics", |ui, _id| {
                    ui.checkbox(&mut draft.diagnostics_logging, "Enable diagnostics logging").on_hover_text("Writes full-content per-aspect logs. BROSSH_LOG=1 or 0 overrides this setting.");
                });
                row(ui, "Closing behavior", |ui, id| {
                    let text = |keep: bool| if keep { "Keep running while sessions are open" } else { "Always exit" };
                    egui::ComboBox::from_id_salt("closing")
                        .selected_text(text(draft.keep_running_on_close))
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut draft.keep_running_on_close, false, text(false));
                            ui.selectable_value(&mut draft.keep_running_on_close, true, text(true))
                                .on_hover_text("The main window hides while sessions are open; `brossh ctrl openControlPanel` shows it again.");
                        })
                        .response
                        .labelled_by(id);
                });
                ui.label("Restore from notification area");
                if ui.add(crate::buttons::Button::new(crate::icons::EXTERNAL, "Show BroSSH")).on_hover_text("Restore the main window through the same action as the tray menu.")
                    .clicked()
                {
                    core.notify(crate::core::UiEvent::ShowWindow);
                }
                ui.end_row();
                row(ui, "New child windows", |ui, id| {
                    egui::ComboBox::from_id_salt("child-windows")
                        .selected_text(draft.child_windows.label())
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for p in ChildWindowPlacement::ALL {
                                ui.selectable_value(&mut draft.child_windows, p, p.label());
                            }
                        })
                        .response
                        .labelled_by(id)
                        .on_hover_text("Where terminal and SFTP windows open. On Wayland the compositor always decides.");
                });
                #[cfg(target_os = "linux")]
                row(ui, "Prevent system sleep", |ui, id| {
                    ui.checkbox(&mut draft.prevent_sleep, "While sessions are open")
                        .labelled_by(id)
                        .on_hover_text("Uses a systemd-logind sleep inhibitor while at least one SSH session is connected.");
                });
                #[cfg(not(target_os = "linux"))]
                fixed_row(
                    ui,
                    "Prevent system sleep",
                    "Not available",
                    "Sleep inhibition is provided by systemd-logind on Linux.",
                );
                row(ui, "Logout behavior", |ui, id| {
                    egui::ComboBox::from_id_salt("logout-behavior")
                        .selected_text(draft.logout_behavior.label())
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for behavior in crate::settings::LogoutBehavior::ALL {
                                ui.selectable_value(
                                    &mut draft.logout_behavior,
                                    behavior,
                                    behavior.label(),
                                );
                            }
                        })
                        .response
                        .labelled_by(id)
                        .on_hover_text("Applies to the GUI Log out action while a connection is active; explicit CLI and MCP logout commands act immediately.");
                });
                fixed_row(
                    ui,
                    "Detect existing connections",
                    "Yes",
                    "Logging in to a profile that is already connected always reuses that connection.",
                );
                fixed_row(ui, "RDP profile signing", "Not applicable", "Signing .rdp files is a Windows Remote Desktop feature.");
                row(ui, "Color theme", |ui, id| {
                    egui::ComboBox::from_id_salt("theme")
                        .selected_text(draft.theme.label())
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for k in ThemeKind::ALL {
                                ui.selectable_value(&mut draft.theme, k, k.label());
                            }
                        })
                        .response
                        .labelled_by(id);
                });
            });
            });
            ui.add_space(12.0);
            group_box(ui, "Appearance and terminal", t.card, |ui| { brossh_section(ui, t, draft, core); });
            });
            ui.add_space(10.0);
            crate::help::link(ui);
            ok_cancel(ui, draft != current, &mut result);
        });
    if !open {
        result = DialogResult::Cancel;
    }
    result
}


fn brossh_section(ui: &mut Ui, _t: &Tokens, settings: &mut Settings, core: &crate::core::Core) {
    egui::Grid::new("brossh-settings")
        .num_columns(2)
        .max_col_width(300.0)
        .spacing([16.0, 6.0])
        .min_col_width(160.0)
        .show(ui, |ui| {
            let l = ui.label("Interface text size");
            egui::ComboBox::from_id_salt("ui-size")
                .selected_text(settings.ui_font_size.label())
                .width(300.0)
                .show_ui(ui, |ui| {
                    for s in UiFontSize::ALL {
                        ui.selectable_value(&mut settings.ui_font_size, s, s.label());
                    }
                })
                .response
                .labelled_by(l.id);
            ui.end_row();
            let l = ui.label("Terminal font size");
            ui.spacing_mut().slider_width = 240.0;
            ui.add(egui::Slider::new(&mut settings.font_size, FONT_SIZE_RANGE).step_by(0.5))
                .labelled_by(l.id);
            ui.end_row();
            let l = ui.label("Terminal font file");
            let mut path = settings.terminal_font_file.clone().unwrap_or_default();
            if ui
                .add(
                    egui::TextEdit::singleline(&mut path)
                        .hint_text("built-in JetBrains Mono")
                        .desired_width(300.0),
                )
                .labelled_by(l.id)
                .changed()
            {
                settings.terminal_font_file =
                    (!path.trim().is_empty()).then(|| path.trim().to_string());
            }
            ui.end_row();
            ui.label("Default terminal size");
            ui.horizontal(|ui| {
                let cols = ui.label("Columns");
                ui.add(egui::DragValue::new(&mut settings.default_cols).range(COLS_RANGE))
                    .labelled_by(cols.id);
                let rows = ui.label("Rows");
                ui.add(egui::DragValue::new(&mut settings.default_rows).range(ROWS_RANGE))
                    .labelled_by(rows.id);
            });
            ui.end_row();
            
            ui.label("Scrollback lines");
            ui.weak("Per profile: Terminal settings, from a terminal window's gear or Ctrl+K");
            ui.end_row();
            ui.label("AI assistant access");
            if ui.add(crate::buttons::Button::new(crate::icons::GEAR, "Configure MCP connection…")).clicked() {
                core.notify(crate::core::UiEvent::OpenMcpPanel);
            }
            ui.end_row();
        });
}

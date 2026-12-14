





use egui::{Align, Layout, Ui};

use crate::{app::ProfileForm, theme::Tokens, widgets::group_box};

const LABEL_W: f32 = 122.0;
const GAP: f32 = 7.0;
const BVTERM_LIMIT: &str =
    "bvterm is a proprietary terminal type with no public specification; the Protocol above is always used.";
const CODEPAGE_LIMIT: &str = "SSH terminal data is UTF-8; alternate code pages are not supported.";
const COOKIE_LIMIT: &str =
    "The display's cookie is read from xauth when the shell opens; the server only gets a random stand-in.";
const INTERFACE_LIMIT: &str =
    "Local X displays are reached directly; there is no interface to choose.";

fn dimensions_open_id() -> egui::Id {
    egui::Id::unique("terminal-tab-dimensions-open")
}

pub fn ui(ui: &mut Ui, t: &Tokens, form: &mut ProfileForm) {
    let gap = 14.0;
    let left_w = ((ui.available_width() - gap) * 0.5).floor();
    let right_w = ui.available_width() - gap - left_w;

    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.vertical(|ui| {
            ui.set_width(left_w);
            group_box(ui, "Terminal", t.card, |ui| {
                protocol_row(ui, &mut form.term);
                let p = &mut form.preferences.terminal;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.vertical(|ui| {
                        disabled_checkbox(ui, "Use bvterm if available", &mut p.bvterm, BVTERM_LIMIT);
                        ui.checkbox(&mut p.beep, "Enable beeping")
                            .on_hover_text("A bell (BEL) from the server sounds the X11 bell and flashes the terminal.");
                        ui.checkbox(&mut p.copy_on_select, "Copy on select")
                            .on_hover_text("Copy selected terminal text when the mouse button is released. Enabled by default.");
                        ui.checkbox(&mut p.clickable_links, "Clickable links")
                            .on_hover_text("Underline URLs in the terminal; Ctrl+click opens one in the OS default browser (file:// links are never opened). Enabled by default.");
                        ui.checkbox(&mut p.application_cursor, "App. cursor keys")
                            .on_hover_text("Start in application cursor mode: arrows send ESC O A..D.");
                    });
                    ui.vertical(|ui| {
                        ui.checkbox(&mut p.alt_backspace, "Alt. backspace")
                            .on_hover_text("Backspace sends ^H (0x08) instead of DEL (0x7f).");
                        ui.checkbox(&mut p.alt_fn, "Alt. Fn keys")
                            .on_hover_text("F1-F20 send PuTTY's ESC[n~ form (F1 = ESC[11~) instead of xterm's.");
                        ui.checkbox(&mut p.alt_shift_fn, "Alt. Shift+Fn")
                            .on_hover_text("Shift+F1-F10 send F11-F20, as PuTTY does (Shift+F1 = F11).");
                    });
                });
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    
                    
                    let link = ui.add(crate::buttons::Button::new(crate::icons::SLIDERS, "Default colors")).on_hover_text("Palette and default foreground/background (console attribute, e.g. 07).");
                    let popup = egui::Id::unique("terminal-tab-palette-open");
                    if link.clicked() {
                        ui.memory_mut(|m| m.data.insert_temp(popup, !m.data.get_temp(popup).unwrap_or(false)));
                    }
                    let attribute = ui
                        .add(egui::TextEdit::singleline(&mut p.color_scheme).desired_width(44.0))
                        .labelled_by(link.id);
                    if let Err(e) = audit::observe(crate::palette::parse_attribute(&p.color_scheme), "gui", "ui", file!(), line!()) {
                        attribute.on_hover_text(e);
                        ui.colored_label(t.danger, "!");
                    }
                    if ui.memory(|m| m.data.get_temp(popup).unwrap_or(false)) {
                        let shown = if p.palette.is_empty() { "(built-in)" } else { p.palette.as_str() };
                        let label = ui.label("Palette").id;
                        egui::ComboBox::from_id_salt("terminal-tab-palette")
                            .selected_text(shown)
                            .width(220.0)
                            .height(320.0)
                            .show_ui(ui, |ui| {
                                
                                
                                let search_id = egui::Id::unique("terminal-tab-palette-search");
                                let mut query = ui.data_mut(|d| {
                                    d.get_temp_mut_or_default::<String>(search_id).clone()
                                });
                                ui.add(
                                    egui::TextEdit::singleline(&mut query)
                                        .hint_text("Search\u{2026}")
                                        .desired_width(f32::INFINITY),
                                );
                                ui.data_mut(|d| d.insert_temp(search_id, query.clone()));
                                ui.selectable_value(&mut p.palette, String::new(), "(built-in)");
                                for name in crate::palette::matching(&query) {
                                    ui.selectable_value(&mut p.palette, name.to_owned(), name);
                                }
                            })
                            .response
                            .labelled_by(label);
                    }
                });
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                        Layout::left_to_right(Align::Center),
                        |ui| ui.add(egui::Label::new("Background opacity")),
                    )
                    .inner
                    .on_hover_text("Terminal background transparency (100 = fully opaque). Text stays opaque.");
                    
                    
                    
                    let value_w = ui.spacing().interact_size.x + ui.spacing().item_spacing.x;
                    ui.spacing_mut().slider_width = (ui.available_width() - value_w).max(40.0);
                    ui.add(egui::Slider::new(&mut p.opacity, 0..=100).suffix("%"))
                        .on_hover_text("Terminal background transparency (100 = fully opaque). Applies to the next opened terminal.");
                });
                disabled_combo_row(ui, "Code page", &p.codepage, CODEPAGE_LIMIT);
                let close = match p.close_on_exit_code {
                    Some(0) => "On exit code 0".to_owned(),
                    Some(n) => format!("On exit code {n}"),
                    None => "Never".to_owned(),
                };
                ui.horizontal(|ui| {
                    let id = ui
                        .allocate_ui_with_layout(
                            egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                            Layout::left_to_right(Align::Center),
                            |ui| ui.label("Auto close window"),
                        )
                        .inner
                        .id;
                    egui::ComboBox::from_id_salt("terminal-auto-close")
                        .selected_text(close)
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut p.close_on_exit_code, None, "Never");
                            ui.selectable_value(&mut p.close_on_exit_code, Some(0), "On exit code 0");
                        })
                        .response
                        .labelled_by(id)
                        .on_hover_text("Close the terminal window when the shell exits with this status.");
                });
                
                
                ui.horizontal_wrapped(|ui| {
                    for label in ["Window dimensions", "Recording", "Window title"] {
                        if label == "Window dimensions" {
                            if ui.add(crate::buttons::Button::new(crate::icons::TABLE_COLUMNS, label)).clicked() {
                                ui.ctx()
                                    .data_mut(|d| d.insert_temp(dimensions_open_id(), true));
                            }
                        } else if label == "Recording" {
                            let state = if p.recording { "on" } else { "off" };
                            let response = ui
                                .add(crate::buttons::Button::new(crate::icons::FILE_LINES, format!("{label}: {state}")))
                                .on_hover_text(format!("Recording is {state}; click to toggle"));
                            if response.clicked() {
                                p.recording = !p.recording;
                            }
                        } else {
                            let state = if p.window_title { "on" } else { "off" };
                            let response = ui
                                .add(crate::buttons::Button::new(crate::icons::FILE_LINES, format!("{label}: {state}")))
                                .on_hover_text(format!("Window title updates are {state}; click to toggle"));
                            if response.clicked() {
                                p.window_title = !p.window_title;
                            }
                        }
                        if label != "Window title" {
                            ui.add_space(6.0);
                        }
                    }
                });
            });
        });

        ui.vertical(|ui| {
            ui.set_width(right_w);
            let p = &mut form.preferences.terminal;
            group_box(ui, "", t.card, |ui| {
                let label = ui.checkbox(&mut p.execute_remote_command, "Execute Remote Command");
                ui.add_enabled(
                    p.execute_remote_command,
                    egui::TextEdit::singleline(&mut p.remote_command)
                        .desired_width(ui.available_width()),
                )
                .labelled_by(label.id)
                .on_hover_text("Runs this command in the remote terminal after the shell opens.")
                .on_disabled_hover_text("Tick Execute Remote Command to enter a command.");
                if p.execute_remote_command && p.remote_command.trim().is_empty() {
                    ui.colored_label(t.warning, "Enter a command, or untick the option.");
                }
            });

            ui.add_space(8.0);
            group_box(ui, "", t.card, |ui| {
                ui.checkbox(&mut p.x11_forwarding, "X11 Forwarding").on_hover_text(
                    "X clients run on the server open windows on this display.",
                );
                ui.horizontal(|ui| {
                    let label = ui.label("Display").id;
                    ui.add_enabled(
                        p.x11_forwarding,
                        egui::TextEdit::singleline(&mut p.x11_display)
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(label)
                    .on_hover_text("For example :0. Empty: this session's $DISPLAY.")
                    .on_disabled_hover_text("Tick X11 Forwarding to choose a display.");
                });
                if p.x11_forwarding && !x11_display_valid(&p.x11_display) {
                    ui.colored_label(t.warning, "Display must look like :0, :0.0 or host:0.");
                }
                ui.add_space(GAP);
                let mut cookie = if p.x11_cookie_configured {
                    "Configured"
                } else {
                    ""
                }
                .to_owned();
                disabled_text_row(ui, "MIT-Magic-Cookie-1", &mut cookie, COOKIE_LIMIT);
                let mut interface = String::new();
                disabled_text_row(ui, "Connect-from interface", &mut interface, INTERFACE_LIMIT);
            });

            ui.add_space(8.0);
            ui.checkbox(&mut p.agent_forwarding, "Enable authentication agent forwarding")
                .on_hover_text("The server's agent requests go to the local agent at $SSH_AUTH_SOCK.");
        });
    });

    let help_height = crate::buttons::HEIGHT;
    ui.add_space((ui.available_height() - help_height).max(4.0));
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        crate::help::link(ui);
    });

    let mut open = ui
        .ctx()
        .data_mut(|d| d.get_temp::<bool>(dimensions_open_id()).unwrap_or(false));
    if open {
        crate::dialogs::Dialog::new("Window dimensions")
            .open(&mut open)
            
            .resizable(false)
            .show(ui.ctx(), |ui| {
                let t = Tokens::get(ui.ctx());
                crate::widgets::group_box(ui, "Terminal grid", t.card, |ui| {
                ui.add(egui::Slider::new(&mut form.cols, 20..=300).text("Columns"));
                ui.add(egui::Slider::new(&mut form.rows, 5..=120).text("Rows"));
                });
                crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
            });
    }
    ui.ctx()
        .data_mut(|d| d.insert_temp(dimensions_open_id(), open));
}

fn protocol_row(ui: &mut Ui, term: &mut String) {
    ui.horizontal(|ui| {
        let label = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                Layout::left_to_right(Align::Center),
                |ui| ui.label("Protocol"),
            )
            .inner
            .id;
        egui::ComboBox::from_id_salt("terminal-protocol")
            .selected_text(term.as_str())
            .width(ui.available_width())
            .show_ui(ui, |ui| {
                
                
                for option in ["xterm", "xterm-256color", "vt100"] {
                    ui.selectable_value(term, option.to_owned(), option);
                }
            })
            .response
            .labelled_by(label);
    });
    ui.add_space(GAP);
}

fn x11_display_valid(display: &str) -> bool {
    let display = display.trim();
    if display.is_empty() {
        return true;
    }
    let Some((_, number)) = display.rsplit_once(':') else {
        return false;
    };
    let (display, screen) = number.split_once('.').unwrap_or((number, "0"));
    display.bytes().all(|b| b.is_ascii_digit())
        && display.parse::<u16>().is_ok()
        && !screen.is_empty()
        && screen.bytes().all(|b| b.is_ascii_digit())
}

fn disabled_checkbox(ui: &mut Ui, label: &str, checked: &mut bool, reason: &str) {
    ui.add_enabled(false, egui::Checkbox::new(checked, label))
        .on_disabled_hover_text(reason);
}

fn disabled_combo_row(ui: &mut Ui, label: &str, selected: &str, reason: &str) {
    ui.horizontal(|ui| {
        let id = ui
            .allocate_ui_with_layout(
                egui::vec2(LABEL_W, ui.spacing().interact_size.y),
                Layout::left_to_right(Align::Center),
                |ui| ui.label(label),
            )
            .inner
            .id;
        ui.add_enabled_ui(false, |ui| {
            egui::ComboBox::from_id_salt(("terminal-disabled", label))
                .selected_text(selected)
                .width(ui.available_width())
                .show_ui(ui, |_| {})
                .response
                .labelled_by(id)
        })
        .response
        .on_disabled_hover_text(reason);
    });
    ui.add_space(GAP);
}

fn disabled_text_row(ui: &mut Ui, label: &str, value: &mut String, reason: &str) {
    ui.horizontal(|ui| {
        let label = ui.label(egui::RichText::new(label).weak()).id;
        ui.add_enabled(
            false,
            egui::TextEdit::singleline(value).desired_width(ui.available_width()),
        )
        .labelled_by(label)
        .on_disabled_hover_text(reason);
    });
    ui.add_space(GAP);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn reference_controls_enable_terminal_settings_with_runtime_support() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 360.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form);
            });
        harness.run();
        for label in ["Use bvterm if available", "Code page"] {
            assert!(
                harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        
        
        for label in [
            "Execute Remote Command",
            "Alt. backspace",
            "App. cursor keys",
            "Alt. Fn keys",
            "Alt. Shift+Fn",
            "Enable beeping",
            "Enable authentication agent forwarding",
            "X11 Forwarding",
        ] {
            assert!(
                harness
                    .get_all_by_role(egui::accesskit::Role::CheckBox)
                    .any(|n| n.accesskit_node().label().as_deref() == Some(label)
                        && !n.accesskit_node().is_disabled()),
                "{label}"
            );
        }
        assert!(harness
            .get_all_by_label("Auto close window")
            .any(|n| !n.accesskit_node().is_disabled()));
        drop(harness);
        assert_eq!(form.term, "xterm");
    }

    #[test]
    fn x11_display_accepts_x_display_names_only() {
        for ok in ["", ":0", ":10.1", "localhost:0", "unix:1.0"] {
            assert!(x11_display_valid(ok), "{ok}");
        }
        for bad in ["0", ":", ":x", ":+1", ":70000", "host:0.", "host:0.a"] {
            assert!(!x11_display_valid(bad), "{bad}");
        }
    }

    #[test]
    fn opacity_slider_is_live_and_fits_its_column_when_narrow() {
        const W: f32 = 600.0;
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.preferences.terminal.opacity = 73;
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([W, 420.0])
            .build_ui(|ui| {
                
                crate::theme::apply(ui.ctx(), crate::theme::ThemeKind::Studio);
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form);
            });
        harness.run();
        harness.get_by_label("Background opacity");
        let slider = harness.get_by_role(egui::accesskit::Role::Slider);
        let node = slider.accesskit_node();
        assert!(!node.is_disabled());
        assert_eq!(node.numeric_value(), Some(73.0));
        let bounds = node.raw_bounds().expect("slider bounds");
        
        assert!(
            bounds.x1 <= f64::from((W - 14.0) * 0.5),
            "slider ends at {}",
            bounds.x1
        );
    }

    #[test]
    fn default_colors_opens_the_palette_choice_and_validates_the_attribute() {
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 420.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme, &mut form);
            });
        harness.run();
        assert!(harness.query_by_label("Palette").is_none());
        let link = harness.get_by_role_and_label(egui::accesskit::Role::Button, "Default colors");
        assert!(!link.accesskit_node().is_disabled());
        link.click();
        harness.run();
        harness.get_by_label("Palette");
        assert!(
            harness
                .get_all_by_role(egui::accesskit::Role::TextInput)
                .any(|n| n.accesskit_node().value().as_deref() == Some("07")
                    && !n.accesskit_node().is_disabled()),
            "the attribute field is live"
        );
    }

    #[test]
    fn terminal_settings_survive_profile_save_and_reload() {
        let dir = tempfile::tempdir().expect("temp dir");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = crate::core::Core::new(
            crate::paths::Paths::under(dir.path()),
            rt.handle().clone(),
            tx,
        )
        .expect("core");
        core.unlock(b"test master password").expect("unlock");

        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        form.name = "terminal-profile".into();
        form.host = "example.test".into();
        form.user = "tester".into();
        form.term = "xterm".into();
        form.cols = 132;
        form.rows = 43;
        let (profile, password) = form.to_profile().expect("valid profile");
        core.save_profile(profile, password.as_deref(), None)
            .expect("save");
        let (_, mut preferences) = core
            .get_profile_preferences("terminal-profile")
            .expect("preferences");
        preferences.options.open_terminal_on_login = true;
        preferences.options.open_sftp_on_login = true;
        preferences.terminal.execute_remote_command = true;
        preferences.terminal.remote_command = "printf profile-command-marker".into();
        preferences.terminal.recording = true;
        preferences.terminal.window_title = false;
        core.save_profile_preferences("terminal-profile", 0, &preferences)
            .expect("save preferences");

        let reloaded = ProfileForm::edit(&core.profile("terminal-profile").expect("reload"));
        assert_eq!(
            (reloaded.term.as_str(), reloaded.cols, reloaded.rows),
            ("xterm", 132, 43)
        );
        let (_, reloaded_preferences) = core
            .get_profile_preferences("terminal-profile")
            .expect("reopen preferences");
        assert!(reloaded_preferences.options.open_terminal_on_login);
        assert!(reloaded_preferences.options.open_sftp_on_login);
        assert!(reloaded_preferences.terminal.execute_remote_command);
        assert_eq!(
            reloaded_preferences.terminal.remote_command,
            "printf profile-command-marker"
        );
        assert!(reloaded_preferences.terminal.recording);
        assert!(!reloaded_preferences.terminal.window_title);
    }
}

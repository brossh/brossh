









use egui::{Align, Layout, Ui};

use crate::file_pick::{PickKind, Picker};
use crate::{
    app::ProfileForm,
    theme::Tokens,
    widgets::{group_box_check},
};

const LABEL_W: f32 = 76.0;
const GAP: f32 = 7.0;

fn mount_picker(ui: &Ui) -> std::sync::Arc<std::sync::Mutex<Picker>> {
    ui.data_mut(|d| {
        d.get_temp_mut_or_default::<std::sync::Arc<std::sync::Mutex<Picker>>>(egui::Id::unique(
            "sftp-mount-picker",
        ))
        .clone()
    })
}

fn row_label(ui: &mut Ui, label: &str, enabled: bool) -> egui::Id {
    let r = ui.add_enabled(enabled, egui::Label::new(label));
    ui.add_space((LABEL_W - r.rect.width()).max(4.0));
    r.id
}



const SFTP_VERSIONS: [&str; 5] = ["3-6", "3", "4", "5", "6"];



fn pipeline_kb(ui: &mut Ui, label: egui::Id, value: &mut u16) {
    let id = label.with("text");
    let mut text = ui
        .data(|d| d.get_temp::<String>(id))
        .unwrap_or_else(|| value.to_string());
    let parse = |t: &str| {
        t.trim()
            .parse::<u16>()
            .ok()
            .filter(|n| (16..=16384).contains(n))
    };
    let invalid = parse(&text).is_none();
    let mut edit = egui::TextEdit::singleline(&mut text).desired_width(52.0);
    if invalid {
        edit = edit.text_color(ui.visuals().error_fg_color);
    }
    let response = ui
        .add(edit)
        .labelled_by(label)
        .on_hover_text("Upload data kept in flight per file, 16-16384 kB. Downloads are not pipelined by this client.");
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

pub fn ui(
    ui: &mut Ui,
    t: &Tokens,
    core: &std::sync::Arc<crate::core::Core>,
    form: &mut ProfileForm,
) {
    let gap = 14.0;
    let left_w = ((ui.available_width() - gap) * 0.5).floor();
    let right_w = ui.available_width() - gap - left_w;
    let sftp = &mut form.preferences.sftp;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        ui.vertical(|ui| {
            ui.set_width(left_w);
            ui.add_space(10.0);
            
            
            let mounted = form.original.as_deref().and_then(|name| {
                core.mount_list().into_iter().find(|m| m.1 == name).map(|m| m.2)
            });
            group_box_check(ui, "SFTP Drive Mapping", &mut sftp.drive_mapping, true, "", t.card, |ui| {
                ui.set_min_width(ui.available_width());
                ui.add(egui::Label::new(egui::RichText::new("Mount the remote folder at login (sshfs over this session).").color(t.text_dim)).wrap());
                ui.add_space(GAP);
                ui.horizontal(|ui| {
                    let l = row_label(ui, "Mount at", true);
                    let picked = mount_picker(ui);
                    let mut p = picked.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(Some(dir)) = p.take() {
                        sftp.mountpoint = dir.display().to_string();
                    }
                    let browse = ui.add_enabled(!p.busy(), crate::buttons::Button::icon(crate::icons::FOLDER_OPEN, "Choose local folder")).on_hover_text("Choose an empty local folder");
                    if browse.clicked() {
                        p.start(ui.ctx(), PickKind::Folder, "Mount the remote folder at", ("Folders", &[]), "");
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut sftp.mountpoint)
                            .hint_text("/home/me/remote (an empty folder)")
                            .desired_width(ui.available_width()),
                    )
                    .labelled_by(l)
                    .on_hover_text("An empty local folder; the remote login folder appears there.");
                });
                ui.add_space(GAP);
                ui.horizontal(|ui| {
                    ui.checkbox(&mut sftp.read_only, "Read-only")
                        .on_hover_text("Mount read-only: files can be read, not changed.");
                    ui.add_space(12.0);
                    ui.checkbox(&mut sftp.multithreaded, "Multi-threaded")
                        .on_hover_text("Unticked, sshfs runs single-threaded (-s).");
                });
                ui.add_space(GAP);
                ui.horizontal(|ui| {
                    let l = row_label(ui, "sshfs options", true);
                    let mut text = sftp.sshfs_options.join(",");
                    let r = ui
                        .add(egui::TextEdit::singleline(&mut text).hint_text("reconnect,cache=yes").desired_width(ui.available_width()))
                        .labelled_by(l)
                        .on_hover_text("Extra sshfs -o options, comma separated. Options that would open another connection are refused.");
                    if r.changed() {
                        sftp.sshfs_options = text.split(',').map(str::trim).filter(|o| !o.is_empty()).map(str::to_string).collect();
                    }
                });
                if let Err(e) = audit::observe(crate::mounts::parse_options(&sftp.sshfs_options.join(",")), "sftp", "ui", file!(), line!()) {
                    ui.colored_label(t.danger, e);
                }
                ui.add_space(GAP);
                ui.horizontal(|ui| {
                    let live = form.original.as_deref().and_then(|n| core.sessions().into_iter().find(|s| s.profile.name == n));
                    let mp = std::path::PathBuf::from(sftp.mountpoint.trim());
                    match (&mounted, &live) {
                        (Some(at), _) => {
                            ui.add(egui::Label::new(egui::RichText::new(format!("Mounted at {}", at.display())).color(t.text_dim)).truncate());
                            if ui.add(crate::buttons::Button::new(crate::icons::SIGN_OUT, "Unmount")).clicked() {
                                let (c, name, at) = (core.clone(), form.original.clone().unwrap_or_default(), at.clone());
                                core.runtime().spawn(async move {
                                    match audit::observe(c.sftp_unmount(&name, &at).await, "sftp", "ui", file!(), line!()) {
                                        Ok(m) => c.info(m),
                                        Err(e) => c.error(e),
                                    }
                                });
                            }
                        }
                        (None, Some(_)) => {
                            let ok = mp.is_absolute();
                            if ui
                                .add_enabled(ok, crate::buttons::Button::new(crate::icons::HARD_DRIVE, "Mount now"))
                                .on_disabled_hover_text("Enter the folder to mount at.")
                                .clicked()
                            {
                                let (c, name) = (core.clone(), form.original.clone().unwrap_or_default());
                                let (ro, single, opts) = (sftp.read_only, !sftp.multithreaded, sftp.sshfs_options.join(","));
                                core.runtime().spawn(async move {
                                    match audit::observe(c.sftp_mount(&name, &mp, ro, single, &opts).await, "sftp", "ui", file!(), line!()) {
                                        Ok(m) => c.info(m),
                                        Err(e) => c.error(e),
                                    }
                                });
                            }
                        }
                        (None, None) => {
                            ui.add(egui::Label::new(egui::RichText::new("Log in to mount now; ticked, it mounts at login.").color(t.text_faint)).wrap());
                        }
                    }
                });
            });
        });
        ui.vertical(|ui| {
            ui.set_width(right_w);
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                let l = row_label(ui, "Subsystem", true);
                ui.add(
                    egui::TextEdit::singleline(&mut sftp.subsystem)
                        .hint_text("sftp")
                        .desired_width(ui.available_width()),
                )
                .labelled_by(l)
                .on_hover_text("Empty starts the standard sftp subsystem; a name requests that subsystem; a path starting with / is run as the SFTP server command.");
            });
            ui.add_space(GAP);
            ui.horizontal(|ui| {
                let l = row_label(ui, "Pipeline kB", true);
                pipeline_kb(ui, l, &mut sftp.pipeline_kb);
                egui::ComboBox::from_id_salt("sftp-version")
                    .selected_text(format!("Use SFTP v{}", sftp.protocol_version))
                    .width(104.0)
                    .show_ui(ui, |ui| {
                        for v in SFTP_VERSIONS {
                            ui.selectable_value(&mut sftp.protocol_version, v.to_string(), format!("Use SFTP v{v}"));
                        }
                    })
                    .response
                    .labelled_by(l)
                    .on_hover_text("The protocol versions to negotiate: v3 is OpenSSH's; v4-v6 add owner names, nanosecond and create times, hard links and byte-range locks.");
            });
        });
    });
    ui.with_layout(Layout::right_to_left(Align::Max), |ui| {
        crate::help::link(ui);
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
    fn backed_rows_are_editable_and_bind_to_the_profile() {
        let dir = tempfile::tempdir().expect("tmp");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("rt");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = crate::core::Core::new(
            crate::paths::Paths::under(dir.path()),
            rt.handle().clone(),
            tx,
        )
        .expect("core");
        let mut form = ProfileForm::new(&crate::settings::Settings::default());
        let mut harness = Harness::builder().with_size([760.0, 520.0]).build_ui_state(
            move |ui, form: &mut ProfileForm| {
                crate::theme::install_fonts(ui.ctx());
                super::ui(ui, &Tokens::get(ui.ctx()), &core, form);
            },
            form.clone(),
        );
        harness.run();
        assert!(harness
            .get_all_by_label("Help")
            .all(|n| !n.accesskit_node().is_disabled()));
        for label in [
            "SFTP Drive Mapping",
            "Mount at",
            "Read-only",
            "Multi-threaded",
            "sshfs options",
        ] {
            assert!(
                harness
                    .get_all_by_label(label)
                    .any(|n| !n.accesskit_node().is_disabled()),
                "{label}"
            );
        }
        harness.get_by_label("SFTP Drive Mapping").click();
        harness.get_by_label("Read-only").click();
        harness.run();
        assert!(
            harness.state().preferences.sftp.drive_mapping
                && harness.state().preferences.sftp.read_only
        );
        assert!(harness
            .get_all_by_label("Pipeline kB")
            .any(|n| !n.accesskit_node().is_disabled()));
        let version = harness.get_by_role_and_label(egui::accesskit::Role::ComboBox, "Pipeline kB");
        assert!(
            !version.accesskit_node().is_disabled(),
            "Use SFTP v3-6 is live"
        );
        assert_eq!(harness.state().preferences.sftp.protocol_version, "3-6");
        for v in super::SFTP_VERSIONS {
            assert!(
                ssh_transport::sftp_v6::parse_versions(v).is_ok(),
                "{v} is a range Core accepts"
            );
        }
        
        version.click();
        harness.run();
        harness.get_by_label("Use SFTP v3").click();
        harness.run();
        assert_eq!(harness.state().preferences.sftp.protocol_version, "3");
        let pipeline =
            harness.get_by_role_and_label(egui::accesskit::Role::TextInput, "Pipeline kB");
        pipeline.focus();
        harness.run();
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::A]);
        harness
            .get_by_role_and_label(egui::accesskit::Role::TextInput, "Pipeline kB")
            .type_text("64");
        harness.run();
        assert_eq!(harness.state().preferences.sftp.pipeline_kb, 64);
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::A]);
        harness
            .get_by_role_and_label(egui::accesskit::Role::TextInput, "Pipeline kB")
            .type_text("8");
        harness.run();
        assert_eq!(
            harness.state().preferences.sftp.pipeline_kb,
            64,
            "invalid text cannot replace the saved value"
        );
        let subsystem = harness.get_by_label("Subsystem");
        assert!(!subsystem.accesskit_node().is_disabled());
        subsystem.focus();
        harness.run();
        harness
            .get_by_label("Subsystem")
            .type_text("/usr/lib/sftp-server");
        harness.run();
        assert_eq!(
            harness.state().preferences.sftp.subsystem,
            "/usr/lib/sftp-server"
        );
        form = harness.state().clone();
        assert!(form.preferences.sftp.subsystem.starts_with('/'));
    }
}

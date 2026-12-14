



use std::sync::Arc;

use egui::{Align2, FontId, Rect, Sense, Stroke, Vec2};
use ssh_transport::known_hosts::{
    KnownHostEntry, KnownHostId, KnownHostsOperation as Op, KnownHostsOutput as Out,
};

use crate::core::Core;
use crate::theme::Tokens;

pub const AVAILABLE: bool = true;

#[derive(Clone)]
enum Dialog {
    Import {
        path: String,
        error: Option<String>,
    },
    Export {
        path: String,
        ids: Vec<KnownHostId>,
        all: bool,
        error: Option<String>,
    },
    Remove {
        id: KnownHostId,
    },
    Modify {
        id: KnownHostId,
        host: String,
        error: Option<String>,
    },
}

#[derive(Default)]
pub struct HostKeyManager {
    selected: Option<KnownHostId>,
    dialog: Option<Dialog>,
    message: Option<(String, bool)>,
}

impl HostKeyManager {
    pub fn show(&mut self, ctx: &egui::Context, core: &Arc<Core>, open: &mut bool) {
        if !*open {
            self.dialog = None;
            return;
        }
        let t = Tokens::get(ctx);
        let (entries, unsupported) = match audit::observe(
            core.manage_host_keys(Op::List),
            "keys",
            "show",
            file!(),
            line!(),
        ) {
            Ok(Out::Listed {
                entries,
                unsupported_lines,
            }) => (entries, unsupported_lines),
            Err(error) => {
                self.message = Some((error.to_string(), true));
                (Vec::new(), 0)
            }
            _ => {
                self.message = Some(("Unexpected host-key response.".into(), true));
                (Vec::new(), 0)
            }
        };
        if self
            .selected
            .as_ref()
            .is_some_and(|id| !entries.iter().any(|entry| entry.id == *id))
        {
            self.selected = None;
        }
        crate::dialogs::Dialog::new("Host key manager")
            .id(egui::Id::NULL.with("host-key-manager"))
            .default_size([780.0, 500.0]).min_width(550.0).max_height(500.0).open(open).show(ctx, |ui| {
                crate::dialogs::description(ui, "Manage the server keys trusted for SSH connections.");
                ui.add_space(4.0);
                let delete_key = self.dialog.is_none()
                    && ui.memory(|m| m.focused().is_none())
                    && ui.input(|i| i.key_pressed(egui::Key::Delete));
                ui.horizontal_wrapped(|ui| {
                    if ui.add(crate::dialogs::primary(ui, crate::icons::IMPORT, "Import")).clicked() {
                        self.dialog = Some(Dialog::Import { path: String::new(), error: None });
                    }
                    let export = ui.add_enabled(!entries.is_empty() || unsupported > 0, crate::buttons::Button::new(crate::icons::EXPORT, "Export"))
                        .on_hover_text("Export the selected key, or every record when nothing is selected.")
                        .on_disabled_hover_text("There are no host keys to export.");
                    if export.clicked() {
                        let ids: Vec<_> = self.selected.clone().into_iter().collect();
                        self.dialog = Some(Dialog::Export { all: ids.is_empty(), path: String::new(), ids, error: None });
                    }
                    if ui.add_enabled(self.selected.is_some(), crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Modify"))
                        .on_hover_text("Change the host pattern of the selected key (or double-click it).")
                        .on_disabled_hover_text("Select a host key to modify.").clicked() {
                        self.open_modify(&entries);
                    }
                    let remove = ui.add_enabled(self.selected.is_some(), crate::dialogs::danger(ui, crate::icons::TRASH, "Remove"))
                        .on_hover_text("Remove the selected key (Delete).")
                        .on_disabled_hover_text("Select a host key to remove.");
                    if remove.clicked() || delete_key {
                        if let Some(id) = &self.selected { self.dialog = Some(Dialog::Remove { id: id.clone() }); }
                    }
                });
                ui.add_space(12.0);
                self.table(ui, &t, &entries);
                if unsupported > 0 {
                    ui.colored_label(t.warning, format!("{unsupported} unsupported known_hosts record(s) are preserved but not enforced. Hashed hosts and marker policies are not supported."));
                }
                if let Some((message, error)) = &self.message { ui.colored_label(if *error { t.danger } else { t.text_dim }, message); }
                ui.add_space(8.0);
                crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
            });
        if !*open {
            self.dialog = None;
            return;
        }
        self.dialog_ui(ctx, core, &t);
    }

    fn open_modify(&mut self, entries: &[KnownHostEntry]) {
        if let Some(entry) = self.selected.as_ref().and_then(|id| entries.iter().find(|e| e.id == *id)) {
            self.dialog = Some(Dialog::Modify { id: entry.id.clone(), host: entry.host.clone(), error: None });
        }
    }

    fn table(&mut self, ui: &mut egui::Ui, t: &Tokens, entries: &[KnownHostEntry]) {
        let widths = [150.0, 52.0, 70.0, 110.0, 52.0, 280.0, 250.0, 340.0];
        let width = widths.iter().sum();
        let headers = [
            "Host",
            "Port",
            "Location",
            "Algorithm",
            "Size",
            "SHA-256 Fingerprint",
            "MD5 Fingerprint",
            "Bubble Babble",
        ];
        egui::Frame::new()
            .fill(t.field)
            .stroke(Stroke::new(1.0, t.field_border))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("host-key-table")
                    .max_height(220.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for row in 0usize..=entries.len().max(8) {
                            let (rect, response) = ui.allocate_exact_size(
                                Vec2::new(width, 21.0),
                                if row == 0 {
                                    Sense::hover()
                                } else {
                                    Sense::click()
                                },
                            );
                            let entry = row.checked_sub(1).and_then(|index| entries.get(index));
                            let selected = entry
                                .is_some_and(|entry| self.selected.as_ref() == Some(&entry.id));
                            if row == 0 || selected || (entry.is_some() && response.hovered()) {
                                ui.painter().rect_filled(
                                    rect,
                                    0.0,
                                    if selected {
                                        t.row_selected
                                    } else if row == 0 {
                                        t.chrome
                                    } else {
                                        t.hover
                                    },
                                );
                            }
                            let cells = if row == 0 {
                                headers.iter().map(|s| s.to_string()).collect::<Vec<_>>()
                            } else if let Some(entry) = entry {
                                vec![
                                    entry.host.clone(),
                                    entry
                                        .port
                                        .map(|p| p.to_string())
                                        .unwrap_or_else(|| "—".into()),
                                    if entry.is_certificate_authority {
                                        "CA".into()
                                    } else {
                                        "User".into()
                                    },
                                    entry.algorithm.clone(),
                                    entry.bits.map(|n| n.to_string()).unwrap_or_default(),
                                    entry.sha256.clone(),
                                    entry.md5.clone(),
                                    entry.bubblebabble.clone(),
                                ]
                            } else {
                                vec![String::new(); headers.len()]
                            };
                            let mut x = rect.left();
                            for (cell, width) in cells.iter().zip(widths) {
                                let cell_rect = Rect::from_min_size(
                                    egui::pos2(x, rect.top()),
                                    Vec2::new(width, rect.height()),
                                );
                                ui.painter()
                                    .with_clip_rect(cell_rect.shrink2(Vec2::new(4.0, 0.0)))
                                    .text(
                                        egui::pos2(x + 5.0, rect.center().y),
                                        Align2::LEFT_CENTER,
                                        cell,
                                        FontId::proportional(12.0),
                                        if row == 0 { t.text_dim } else { t.text },
                                    );
                                x += width;
                                ui.painter().vline(
                                    x,
                                    rect.y_range(),
                                    Stroke::new(1.0, t.separator),
                                );
                            }
                            ui.painter().hline(
                                rect.x_range(),
                                rect.bottom(),
                                Stroke::new(1.0, t.separator),
                            );
                            if let Some(entry) = entry {
                                response.widget_info(|| {
                                    egui::WidgetInfo::selected(
                                        egui::Role::ListItem,
                                        ui.is_enabled(),
                                        selected,
                                        format!(
                                            "{} {} {}",
                                            entry.host, entry.algorithm, entry.sha256
                                        ),
                                    )
                                });
                                if response.clicked() || response.double_clicked() {
                                    self.selected = Some(entry.id.clone());
                                }
                                if response.double_clicked() {
                                    self.open_modify(entries);
                                }
                                response.on_hover_text(format!(
                                    "{}\nSHA-256: {}\nMD5: {}\nBubble Babble: {}",
                                    entry.id.host_pattern,
                                    entry.sha256,
                                    entry.md5,
                                    entry.bubblebabble
                                ));
                            } else if response.clicked() {
                                self.selected = None;
                            }
                        }
                    });
            });
    }

    fn dialog_ui(&mut self, ctx: &egui::Context, core: &Core, t: &Tokens) {
        let Some(mut dialog) = self.dialog.take() else {
            return;
        };
        let mut close = false;
        let title = match &dialog {
            Dialog::Remove { .. } => "Remove trusted host key",
            Dialog::Modify { .. } => "Modify trusted host key",
            Dialog::Import { .. } => "Import OpenSSH known_hosts",
            Dialog::Export { .. } => "Export OpenSSH known_hosts",
        };
        let modal = crate::dialogs::Dialog::new(title).id(egui::Id::NULL.with("host-key-manager-action")).modal().show(ctx, |ui| {
            crate::dialogs::form_width(ui);
            match &mut dialog {
                Dialog::Remove { id } => {

                    ui.label(format!("{}\n{}", id.host_pattern, id.fingerprint));
                    ui.label("Future connections will need a trust decision. Existing connections are unchanged.");
                    crate::dialogs::footer(ui, |ui| {
                        if ui.add(crate::dialogs::danger(ui, crate::icons::TRASH, "Remove")).clicked() {
                            self.message = Some(match audit::observe(core.manage_host_keys(Op::Remove { id: id.clone() }), "keys", "dialog_ui", file!(), line!()) {
                                Ok(Out::Removed { removed: true }) => { self.selected = None; ("Host key removed.".into(), false) }
                                Ok(Out::Removed { removed: false }) => ("That key was already removed; the trust store was not changed.".into(), false),
                                Err(error) => (error.to_string(), true),
                                _ => ("Unexpected host-key response.".into(), true),
                            });
                            close = true;
                        }
                        if ui.add(crate::dialogs::secondary("Cancel")).clicked() { close = true; }
                    });
                }
                Dialog::Modify { id, host, error } => {

                    ui.label(format!("{}\n{}", id.host_pattern, id.fingerprint));
                    ui.label("Change the host pattern this key is trusted for. The key itself is unchanged; to replace the key, remove it and import the new one.");
                    crate::dialogs::field(ui, "Host pattern", |ui, label| ui.text_edit_singleline(host).labelled_by(label));
                    if let Some(error) = error { ui.colored_label(t.danger, error); }
                    crate::dialogs::footer(ui, |ui| {
                        let apply = ui.add_enabled(!host.trim().is_empty(), crate::dialogs::primary(ui, crate::icons::CHECK, "Apply"))
                            .on_disabled_hover_text("Enter a host pattern.");
                        let enter = !host.trim().is_empty() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if apply.clicked() || enter {
                            match audit::observe(core.manage_host_keys(Op::Modify { id: id.clone(), host: host.trim().into() }), "keys", "dialog_ui", file!(), line!()) {
                                Ok(Out::Modified { modified: true }) => { self.selected = None; self.message = Some(("Host pattern updated.".into(), false)); close = true; }
                                Ok(Out::Modified { modified: false }) => { self.message = Some(("That key was already removed; the trust store was not changed.".into(), false)); close = true; }
                                Err(e) => *error = Some(e.to_string()),
                                _ => *error = Some("Unexpected host-key response.".into()),
                            }
                        }
                        if ui.add(crate::dialogs::secondary("Cancel")).clicked() { close = true; }
                    });
                }
                Dialog::Import { path, error } => {

                    crate::dialogs::field(ui, "File on this machine", |ui, label| ui.text_edit_singleline(path).labelled_by(label));
                    ui.label("Merges literal host names/IPs and ports. Existing keys are not replaced. Hashed hosts, wildcard patterns and marker policies are rejected.");
                    if let Some(error) = error { ui.colored_label(t.danger, error); }
                    crate::dialogs::footer(ui, |ui| {
                        if ui.add_enabled(!path.trim().is_empty(), crate::dialogs::primary(ui, crate::icons::IMPORT, "Import file")).clicked() {
                            match audit::observe(core.manage_host_keys(Op::ImportFile { path: path.trim().into() }), "keys", "dialog_ui", file!(), line!()) {
                                Ok(Out::Imported(report)) => {
                                    self.message = Some((format!("Imported {} key(s); {} duplicate(s) skipped.", report.added, report.duplicates), false));
                                    close = true;
                                }
                                Err(e) => *error = Some(e.to_string()),
                                _ => *error = Some("Unexpected host-key response.".into()),
                            }
                        }
                        if ui.add(crate::dialogs::secondary("Cancel")).clicked() { close = true; }
                    });
                }
                Dialog::Export { path, ids, all, error } => {

                    ui.add_enabled(!ids.is_empty(), egui::Checkbox::new(all, "Export all records (including preserved unsupported lines)"))
                        .on_disabled_hover_text("No key is selected, so every record is exported.");
                    crate::dialogs::field(ui, "New file on this machine (existing files are never overwritten)", |ui, label| ui.text_edit_singleline(path).labelled_by(label));
                    if let Some(error) = error { ui.colored_label(t.danger, error); }
                    crate::dialogs::footer(ui, |ui| {
                        if ui.add_enabled(!path.trim().is_empty(), crate::dialogs::primary(ui, crate::icons::EXPORT, "Write export")).clicked() {
                            match audit::observe(core.manage_host_keys(Op::ExportFile { ids: if *all { Vec::new() } else { ids.clone() }, path: path.trim().into() }), "keys", "dialog_ui", file!(), line!()) {
                                Ok(Out::Written { entries }) => { self.message = Some((format!("Exported {entries} key(s)."), false)); close = true; }
                                Err(e) => *error = Some(e.to_string()),
                                _ => *error = Some("Unexpected host-key response.".into()),
                            }
                        }
                        if ui.add(crate::dialogs::secondary("Cancel")).clicked() { close = true; }
                    });
                }
            }
        });
        if !close && !modal.should_close() {
            self.dialog = Some(dialog);
        } else {
            ctx.request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        paths::Paths,
        theme::{self, ThemeKind},
    };
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn manager_import_export_remove_and_cancel_use_the_live_core_store() {
        let dir = tempfile::tempdir().expect("temp");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
        let key = keyring::Key::generate(keyring::KeyType::Ed25519, "UI test").expect("key");
        let input = dir.path().join("input");
        std::fs::write(
            &input,
            format!(
                "example.test {}\n",
                key.public_key().to_openssh().expect("public")
            ),
        )
        .expect("fixture");
        let app_core = core.clone();
        let mut harness = Harness::builder()
            .with_size([1100.0, 650.0])
            .build_ui_state(
                move |ui, state: &mut (HostKeyManager, bool)| {
                    theme::install_fonts(ui.ctx());
                    theme::apply(ui.ctx(), ThemeKind::Studio);
                    state.0.show(ui.ctx(), &app_core, &mut state.1);
                },
                (HostKeyManager::default(), true),
            );
        harness.run();
        assert!(harness
            .get_by_label("Remove")
            .accesskit_node()
            .is_disabled());
        assert!(harness
            .get_by_label("Export")
            .accesskit_node()
            .is_disabled());
        harness.get_by_label("Import").click_accesskit();
        harness.run();
        assert!(
            harness.state().0.dialog.is_some(),
            "Import opens its dialog"
        );
        harness.get_by_label("File on this machine").focus();
        harness.run();
        harness
            .get_by_label("File on this machine")
            .type_text(input.to_str().expect("path"));
        harness.run();
        assert!(
            matches!(
                &harness.state().0.dialog,
                Some(Dialog::Import { path, .. }) if path == input.to_str().expect("path")
            ),
            "import path was entered"
        );
        harness.get_by_label("Import file").click_accesskit();
        harness.run();
        assert!(
            harness
                .state()
                .0
                .message
                .as_ref()
                .is_some_and(|(_, error)| !error),
            "import result: {:?}",
            harness.state().0.message
        );
        assert_eq!(
            core.known_host_fingerprints("example.test", 22).len(),
            1,
            "the connection checker sees the imported key immediately"
        );
        let Out::Listed { entries, .. } = core.manage_host_keys(Op::List).expect("list") else {
            panic!("list")
        };
        assert_eq!(entries.len(), 1);
        harness.run();
        harness.get_by_label("Export").click();
        harness.run();
        assert!(
            matches!(&harness.state().0.dialog, Some(Dialog::Export { all: true, ids, .. }) if ids.is_empty()),
            "Export without a selection exports every record"
        );
        harness.get_by_label("Cancel").click();
        harness.run();
        harness.state_mut().0.selected = Some(entries[0].id.clone());
        harness.run();
        harness.get_by_label("Export").click();
        harness.run();
        let output = dir.path().join("export");
        harness
            .get_by_label("New file on this machine (existing files are never overwritten)")
            .focus();
        harness.run();
        harness
            .get_by_label("New file on this machine (existing files are never overwritten)")
            .type_text(output.to_str().expect("path"));
        harness.run();
        assert!(
            matches!(
                &harness.state().0.dialog,
                Some(Dialog::Export { path, .. }) if path == output.to_str().expect("path")
            ),
            "export path was entered"
        );
        harness.get_by_label("Write export").click_accesskit();
        harness.run();
        let exported = std::fs::read_to_string(&output).expect("exported");
        assert!(exported.starts_with("example.test ssh-ed25519 "));
        harness.get_by_label("Remove").click();
        harness.run();
        harness.get_by_label("Cancel").click();
        harness.run();
        assert_eq!(core.known_host_fingerprints("example.test", 22).len(), 1);
        harness.get_by_label("Remove").click();
        harness.run();
        harness
            .get_all_by_label("Remove")
            .last()
            .expect("confirm Remove")
            .click();
        harness.run();
        assert!(core.known_host_fingerprints("example.test", 22).is_empty());
        assert!(ssh_transport::KnownHosts::open(core.paths.known_hosts())
            .expect("reopen")
            .fingerprints("example.test", 22)
            .is_empty());
        assert!(harness
            .get_by_label("Remove")
            .accesskit_node()
            .is_disabled());
    }
}

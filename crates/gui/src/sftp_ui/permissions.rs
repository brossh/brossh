use super::*;

type ModeResult = Arc<Mutex<Option<Result<u32, String>>>>;

impl SftpTab {
    pub(super) fn can_change_permissions(&self, side: Side) -> bool {
        match side {
            Side::Local => cfg!(unix),
            Side::Remote => lock(&self.shared)
                .client
                .as_ref()
                .is_some_and(|fs| fs.supports_permissions()),
        }
    }
    pub(super) fn permissions_dialog(&mut self, side: Side, path: String) {
        if self.can_change_permissions(side) {
            self.dialog = Some(Dialog::Permissions(Editor::new(self, side, path)));
        }
    }
}

pub(super) fn parse_mode(text: &str) -> Result<u32, &'static str> {
    let text = text.trim();
    if !(3..=4).contains(&text.len()) || !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err("Enter 3 or 4 octal digits, for example 0644 or 0755.");
    }
    u32::from_str_radix(text, 8).map_err(|_| "Invalid permission mode.")
}

pub(super) struct Editor {
    pub side: Side,
    path: String,
    mode: Option<String>,
    load: ModeResult,
    save: Option<ModeResult>,
    rt: tokio::runtime::Handle,
    ctx: egui::Context,
    fs: Option<Arc<RemoteFilesystem>>,
}

impl Editor {
    pub fn new(tab: &SftpTab, side: Side, path: String) -> Self {
        let mut editor = Self {
            side,
            path,
            mode: None,
            load: Arc::new(Mutex::new(None)),
            save: None,
            rt: tab.rt.clone(),
            ctx: tab.ctx.clone(),
            fs: lock(&tab.shared).client.clone(),
        };
        editor.load = editor.request(None);
        editor
    }

    fn request(&self, mode: Option<u32>) -> ModeResult {
        let slot = Arc::new(Mutex::new(None));
        let output = slot.clone();
        let (side, path, fs, ctx) = (
            self.side,
            self.path.clone(),
            self.fs.clone(),
            self.ctx.clone(),
        );
        self.rt.spawn(async move {
            let result = async {
                match side {
                    Side::Remote => {
                        let fs = fs.ok_or("Not connected.")?;
                        if !fs.supports_permissions() {
                            return Err("Unix permissions require SFTP.".into());
                        }
                        if let Some(mode) = mode {
                            fs.set_permissions(&path, mode)
                                .await
                                .map_err(|e| e.to_string())?;
                            Ok(mode)
                        } else {
                            fs.stat(&path)
                                .await
                                .map_err(|e| e.to_string())?
                                .permissions
                                .ok_or_else(|| "The server did not report Unix permissions.".into())
                        }
                    }
                    Side::Local => tokio::task::spawn_blocking(move || local_mode(&path, mode))
                        .await
                        .map_err(|e| e.to_string())?,
                }
            }
            .await;
            *lock(&output) = Some(result);
            ctx.request_repaint();
        });
        slot
    }

    /// None: continue; false: cancel; true: saved and the pane needs refreshing.
    pub fn ui(&mut self, ui: &mut Ui) -> Option<bool> {
        let t = Tokens::get(ui.ctx());
        ui.add(egui::Label::new(RichText::new(&self.path).monospace()).wrap());
        if self.mode.is_none() {
            match lock(&self.load).clone() {
                Some(Ok(mode)) => self.mode = Some(format!("{:04o}", mode & 0o7777)),
                Some(Err(error)) => {
                    ui.colored_label(t.danger, error);
                }
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Reading permissions…");
                    });
                }
            }
        }
        let saving = self.save.as_ref().is_some_and(|slot| lock(slot).is_none());
        if let Some(result) = self.save.as_ref().and_then(|slot| lock(slot).clone()) {
            match result {
                Ok(_) => return Some(true),
                Err(error) => {
                    ui.colored_label(t.danger, error);
                }
            }
        }
        let mut valid = None;
        ui.add_enabled_ui(!saving, |ui| {
            if let Some(input) = self.mode.as_mut() {
                crate::dialogs::field(ui, "Octal mode", |ui, label| {
                    ui.text_edit_singleline(input).labelled_by(label)
                });
                match parse_mode(input) {
                    Err(error) => {
                        ui.colored_label(t.danger, error);
                    }
                    Ok(mut mode) => {
                        let mut changed = false;
                        egui::Grid::new("unix-permissions")
                            .spacing([16.0, 4.0])
                            .show(ui, |ui| {
                                ui.label("");
                                for label in ["Read", "Write", "Execute"] {
                                    ui.label(label);
                                }
                                ui.end_row();
                                for (who, shift) in [("Owner", 6), ("Group", 3), ("Others", 0)] {
                                    ui.label(who);
                                    for (action, bit) in [("read", 4), ("write", 2), ("execute", 1)]
                                    {
                                        let mask = bit << shift;
                                        let mut on = mode & mask != 0;
                                        let response = ui.checkbox(&mut on, "");
                                        response.widget_info(|| {
                                            egui::WidgetInfo::selected(
                                                egui::Role::CheckBox,
                                                ui.is_enabled(),
                                                on,
                                                format!("{who} {action}"),
                                            )
                                        });
                                        if response.changed() {
                                            if on {
                                                mode |= mask;
                                            } else {
                                                mode &= !mask;
                                            }
                                            changed = true;
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                        ui.horizontal(|ui| {
                            for (label, mask) in
                                [("setuid", 0o4000), ("setgid", 0o2000), ("sticky", 0o1000)]
                            {
                                let mut on = mode & mask != 0;
                                if ui.checkbox(&mut on, label).changed() {
                                    if on {
                                        mode |= mask;
                                    } else {
                                        mode &= !mask;
                                    }
                                    changed = true;
                                }
                            }
                        });
                        if changed {
                            *input = format!("{mode:04o}");
                        }
                        valid = Some(mode);
                        ui.label(super::view::mode_string(mode));
                    }
                }
            }
        });
        ui.label("Applies to this item only. Folder contents keep their permissions.");
        let mut choice = None;
        crate::dialogs::footer(ui, |ui| {
            if saving {
                ui.spinner();
            }
            if ui
                .add_enabled(
                    valid.is_some() && !saving,
                    crate::dialogs::primary(ui, crate::icons::SHIELD, "Apply permissions"),
                )
                .clicked()
            {
                self.save = Some(self.request(valid));
            }
            if ui
                .add_enabled(!saving, crate::dialogs::secondary("Cancel"))
                .clicked()
            {
                choice = Some(false);
            }
        });
        choice
    }
}

fn local_mode(path: &str, mode: Option<u32>) -> Result<u32, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if metadata.file_type().is_symlink() || !(metadata.is_file() || metadata.is_dir()) {
            return Err("Select a regular file or folder; symbolic links are not changed.".into());
        }
        if let Some(mode) = mode {
            if mode & !0o7777 != 0 {
                return Err("Invalid permission mode.".into());
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| e.to_string())?;
            Ok(mode)
        } else {
            Ok(metadata.permissions().mode() & 0o7777)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Err("Unix permissions are unavailable on this platform.".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn octal_modes_are_strict_and_keep_special_bits() {
        for (text, mode) in [
            ("0000", 0),
            ("644", 0o644),
            ("4755", 0o4755),
            (" 1777 ", 0o1777),
        ] {
            assert_eq!(parse_mode(text), Ok(mode));
        }
        for text in ["", "64", "888", "10000", "-755", "0o644", "7 55"] {
            assert!(parse_mode(text).is_err());
        }
    }
    #[cfg(unix)]
    #[test]
    fn local_permissions_preserve_content_and_refuse_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"unchanged").unwrap();
        let file = file.to_str().unwrap();
        assert_eq!(local_mode(file, Some(0o640)), Ok(0o640));
        assert_eq!(local_mode(file, None), Ok(0o640));
        assert_eq!(std::fs::read(file).unwrap(), b"unchanged");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(file, &link).unwrap();
        assert!(local_mode(link.to_str().unwrap(), Some(0o777)).is_err());
        assert_eq!(local_mode(file, None), Ok(0o640));
    }
}

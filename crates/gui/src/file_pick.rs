use std::path::PathBuf;
use std::sync::{Arc, Mutex};

type Slot = Mutex<Option<Option<PathBuf>>>;

#[derive(Clone)]
struct ActivePicker {
    dialog: Arc<Mutex<FileDialog>>,
    slot: std::sync::Weak<Slot>,
    viewport: egui::ViewportId,
}

fn registry() -> egui::Id {
    egui::Id::unique("file-pickers")
}

/// Render after parent dialogs, including in detached session viewports.
pub fn render(ctx: &egui::Context) {
    let active = ctx.data(|d| {
        d.get_temp::<Vec<ActivePicker>>(registry())
            .unwrap_or_default()
    });
    let mut remaining = Vec::new();
    for picker in active {
        let Some(slot) = picker.slot.upgrade() else {
            continue;
        };
        let result = if picker.viewport == ctx.viewport_id() {
            picker
                .dialog
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .ui(ctx)
        } else {
            None
        };
        if let Some(result) = result {
            *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(result);
            ctx.request_repaint();
        } else {
            remaining.push(picker);
        }
    }
    ctx.data_mut(|d| d.insert_temp(registry(), remaining));
}

#[derive(Clone)]
struct Entry {
    name: String,
    path: PathBuf,
    directory: bool,
}

type Listing = Arc<Mutex<Option<Result<Vec<Entry>, String>>>>;

struct FileDialog {
    id: egui::Id,
    kind: PickKind,
    title: String,
    directory: PathBuf,
    location: String,
    name: String,
    selected: Option<PathBuf>,
    filter: String,
    extensions: Vec<String>,
    all_files: bool,
    hidden: bool,
    listing: Listing,
    error: Option<String>,
    overwrite: Option<PathBuf>,
}

impl FileDialog {
    fn new(kind: PickKind, title: &str, filter: (&str, &[&str]), name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));
        let mut dialog = Self {
            id: egui::Id::unique((
                "file-picker",
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            )),
            kind,
            title: title.into(),
            directory: home.clone(),
            location: String::new(),
            name: name.into(),
            selected: None,
            filter: filter.0.into(),
            extensions: filter.1.iter().map(|e| e.to_ascii_lowercase()).collect(),
            all_files: false,
            hidden: false,
            listing: Arc::default(),
            error: None,
            overwrite: None,
        };
        dialog.navigate(home);
        dialog
    }

    fn navigate(&mut self, path: PathBuf) {
        self.selected = None;
        if self.kind == PickKind::Folder {
            self.name.clear();
        }
        self.directory = path.clone();
        self.location = path.display().to_string();
        self.error = None;
        self.listing = Arc::default();
        let listing = self.listing.clone();
        std::thread::spawn(move || {
            let result = std::fs::read_dir(&path)
                .map_err(|e| format!("{}: {e}", path.display()))
                .and_then(|entries| {
                    let mut files = Vec::new();
                    for entry in entries {
                        let entry = entry.map_err(|e| e.to_string())?;
                        files.push(Entry {
                            name: entry.file_name().to_string_lossy().into_owned(),
                            directory: entry.path().is_dir(),
                            path: entry.path(),
                        });
                    }
                    files.sort_by(|a, b| {
                        b.directory
                            .cmp(&a.directory)
                            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    });
                    Ok(files)
                });
            *listing.lock().unwrap_or_else(|p| p.into_inner()) = Some(result);
        });
    }

    fn visible(&self, entry: &Entry) -> bool {
        (self.hidden || !entry.name.starts_with('.'))
            && (entry.directory
                || (self.kind != PickKind::Folder
                    && (self.all_files
                        || self.extensions.is_empty()
                        || entry.path.extension().is_some_and(|ext| {
                            self.extensions
                                .iter()
                                .any(|e| ext.to_string_lossy().eq_ignore_ascii_case(e))
                        }))))
    }

    fn selected_path(&self) -> Result<PathBuf, String> {
        let path = if self.kind == PickKind::Folder && self.name.is_empty() {
            self.directory.clone()
        } else {
            if self.name.is_empty() {
                return Err("Choose a file or enter its name.".into());
            }
            if self.name.contains('\0') {
                return Err("The name contains a NUL character.".into());
            }
            self.selected
                .as_ref()
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|n| n.to_string_lossy() == self.name)
                })
                .cloned()
                .unwrap_or_else(|| self.directory.join(&self.name))
        };
        match self.kind {
            PickKind::Open if !path.is_file() => Err("Choose an existing file.".into()),
            PickKind::Folder if !path.is_dir() => Err("Choose an existing folder.".into()),
            PickKind::Save if path.is_dir() => {
                Err("This path is a folder. Enter a file name.".into())
            }
            PickKind::Save if !path.parent().is_some_and(|p| p.is_dir()) => {
                Err("The destination folder does not exist.".into())
            }
            _ => Ok(path),
        }
    }

    fn ui(&mut self, ctx: &egui::Context) -> Option<Option<PathBuf>> {
        let mut result = None;
        let mut choose = false;
        let t = crate::theme::Tokens::get(ctx);
        let modal = crate::dialogs::Dialog::new(if self.overwrite.is_some() { "File already exists" } else { &self.title }).id(self.id).modal().default_width(560.0).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 80.0).clamp(240.0, 560.0));
            if let Some(path) = self.overwrite.clone() {

                ui.add(
                    egui::Label::new(egui::RichText::new(path.display().to_string()).monospace())
                        .selectable(true)
                        .wrap(),
                );
                ui.label("Replace the existing file with the saved file?");
                crate::dialogs::footer(ui, |ui| {
                    if ui
                        .add(crate::dialogs::danger(ui, crate::icons::SHIELD, "Replace file"))
                        .clicked()
                    {
                        result = Some(Some(path));
                    }
                    if ui.add(crate::dialogs::secondary("Back")).clicked() {
                        self.overwrite = None;
                        ctx.request_repaint();
                    }
                });
                return;
            }

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.directory.parent().is_some(), crate::buttons::Button::icon(crate::icons::ARROW_UP, "Up"))
                    .clicked()
                {
                    if let Some(parent) = self.directory.parent() {
                        self.navigate(parent.to_path_buf());
                    }
                }
                if ui.add(crate::buttons::Button::icon(crate::icons::HOUSE, "Home")).clicked() {
                    if let Some(home) = std::env::var_os("HOME") {
                        self.navigate(home.into());
                    }
                }
                if ui.add(crate::buttons::Button::icon(crate::icons::ROTATE, "Refresh")).clicked() {
                    self.navigate(self.directory.clone());
                }
                ui.checkbox(&mut self.hidden, "Hidden files");
            });
            ui.horizontal(|ui| {
                let label = ui.label("Folder");
                let field = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.location)
                            .desired_width(ui.available_width() - 60.0),
                    )
                    .labelled_by(label.id);
                if ui.add(crate::buttons::Button::icon(crate::icons::CHEVRON_RIGHT, "Go")).clicked()
                    || (field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    self.name.clear();
                    self.navigate(PathBuf::from(&self.location));
                }
            });
            let listing = self
                .listing
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            egui::Frame::new()
                .fill(t.field)
                .inner_margin(8)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt(self.id.with("files"))
                        .min_scrolled_height(80.0)
                        .max_height((ctx.content_rect().height() - 475.0).clamp(64.0, 260.0))
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            match &listing {
                                None => {
                                    ui.spinner();
                                    ctx.request_repaint_after(std::time::Duration::from_millis(50));
                                }
                                Some(Err(error)) => {
                                    ui.colored_label(t.danger, error);
                                }
                                Some(Ok(entries)) => {
                                    let mut visible = 0;
                                    for entry in entries {
                                        if !self.visible(entry) {
                                            continue;
                                        }
                                        visible += 1;
                                        let label = if entry.directory {
                                            format!("{}/", entry.name)
                                        } else {
                                            entry.name.clone()
                                        };
                                        let response =
                                            ui.selectable_label(self.name == entry.name, label);
                                        if response.clicked() {
                                            self.name = entry.name.clone();
                                            self.selected = Some(entry.path.clone());
                                        }
                                        if response.double_clicked() {
                                            if entry.directory {
                                                // Apply after the listing borrow ends.
                                                ui.data_mut(|d| {
                                                    d.insert_temp(
                                                        self.id.with("navigate"),
                                                        entry.path.clone(),
                                                    )
                                                });
                                            } else {
                                                choose = true;
                                            }
                                        }
                                    }
                                    if visible == 0 {
                                        ui.colored_label(t.text_dim, "No matching files");
                                    }
                                }
                            }
                        });
                });
            if let Some(path) = ui.data_mut(|d| d.get_temp::<PathBuf>(self.id.with("navigate"))) {
                ui.data_mut(|d| d.remove::<PathBuf>(self.id.with("navigate")));
                self.name.clear();
                self.navigate(path);
            }
            if self.kind != PickKind::Folder || !self.name.is_empty() {
                let label = ui.label(if self.kind == PickKind::Folder {
                    "Folder name or path"
                } else {
                    "File name or path"
                });
                let field = ui
                    .add(egui::TextEdit::singleline(&mut self.name).desired_width(f32::INFINITY))
                    .labelled_by(label.id);
                choose |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }
            if self.kind != PickKind::Folder && !self.extensions.is_empty() {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        t.text_dim,
                        format!(
                            "{} ({})",
                            self.filter,
                            self.extensions
                                .iter()
                                .map(|e| format!("*.{e}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    );
                    ui.checkbox(&mut self.all_files, "All files");
                });
            }
            if let Some(error) = &self.error {
                ui.colored_label(t.danger, error);
            }
            crate::dialogs::footer(ui, |ui| {
                let action = match self.kind {
                    PickKind::Open => "Open",
                    PickKind::Save => "Save",
                    PickKind::Folder => "Choose folder",
                };
                choose |= ui
                    .add(
                        crate::dialogs::primary(ui, match self.kind { PickKind::Open => crate::icons::FOLDER_OPEN, PickKind::Save => crate::icons::SAVE, PickKind::Folder => crate::icons::FOLDER_OPEN }, action),
                    )
                    .clicked();
                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                    result = Some(None);
                }
            });
        });
        if result.is_none() && choose {
            match self.selected_path() {
                Ok(path) if self.kind == PickKind::Save && path.exists() => {
                    self.overwrite = Some(path);
                    ctx.request_repaint();
                }
                Ok(path) => {
                    result = Some(Some(path));
                }
                Err(error) => {
                    self.error = Some(error);
                }
            }
        }
        if modal.should_close() {
            if self.overwrite.is_some() {
                self.overwrite = None;
                ctx.request_repaint();
            } else {
                result = Some(None);
            }
        }
        result
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PickKind {
    Open,
    Save,
    Folder,
}

#[derive(Default)]
pub struct Picker {
    slot: Arc<Mutex<Option<Option<PathBuf>>>>,
    busy: bool,
}

impl Picker {
    pub fn busy(&self) -> bool {
        self.busy
    }

    pub fn start(
        &mut self,
        ctx: &egui::Context,
        kind: PickKind,
        title: &str,
        filter: (&str, &[&str]),
        file_name: &str,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        let active = ActivePicker {
            dialog: Arc::new(Mutex::new(FileDialog::new(kind, title, filter, file_name))),
            slot: Arc::downgrade(&self.slot),
            viewport: ctx.viewport_id(),
        };
        ctx.data_mut(|data| {
            let mut active_pickers = data
                .get_temp::<Vec<ActivePicker>>(registry())
                .unwrap_or_default();
            active_pickers.push(active);
            data.insert_temp(registry(), active_pickers);
        });
        ctx.request_repaint();
    }

    pub fn take(&mut self) -> Option<Option<PathBuf>> {
        let r = self.slot.lock().unwrap_or_else(|p| p.into_inner()).take();
        if r.is_some() {
            self.busy = false;
        }
        r
    }

    #[cfg(test)]
    pub fn complete_with(&mut self, path: Option<PathBuf>) {
        self.busy = true;
        *self.slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(path);
    }
}

#[derive(Default)]
pub struct FileRow {
    pub picker: Picker,
    pub path: String,
    pub message: Option<(String, bool)>,
}

impl FileRow {
    pub fn ui(
        &mut self,
        ui: &mut egui::Ui,
        t: &crate::theme::Tokens,
        kind: PickKind,
        button: &str,
        title: &str,
        filter: (&str, &[&str]),
        file_name: &str,
    ) -> Option<PathBuf> {
        let mut chosen = None;
        if let Some(result) = self.picker.take() {
            match result {
                Some(p) => {
                    self.path = p.display().to_string();
                    chosen = Some(p);
                }
                None => {}
            }
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.picker.busy(), crate::buttons::Button::new(crate::icons::FOLDER_OPEN, format!("{button}…")))
                .clicked()
            {
                self.message = None;
                self.picker.start(ui.ctx(), kind, title, filter, file_name);
            }
            if self.picker.busy() {
                ui.spinner();
            }
        });
        ui.horizontal(|ui| {
            let l = ui.label("Path");
            ui.add(
                egui::TextEdit::singleline(&mut self.path)
                    .hint_text("/path/to/profiles.json")
                    .desired_width(ui.available_width() - 70.0),
            )
            .labelled_by(l.id);
            if ui
                .add_enabled(!self.path.trim().is_empty(), crate::buttons::Button::new(if kind == PickKind::Save { crate::icons::EXPORT } else { crate::icons::IMPORT }, button))
                .clicked()
            {
                chosen = Some(PathBuf::from(self.path.trim()));
            }
        });
        if let Some((m, err)) = &self.message {
            ui.colored_label(if *err { t.danger } else { t.text_dim }, m);
        }
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{kittest::Queryable, Harness};

    fn harness(kind: PickKind, directory: &std::path::Path) -> Harness<'static, Picker> {
        let directory = directory.to_path_buf();
        Harness::builder().with_size([900.0, 720.0]).build_ui_state(
            move |ui, picker: &mut Picker| {
                // Match the application's fallback for filesystem names without a font glyph.
                ui.ctx()
                    .set_missing_glyph_policy(egui::epaint::text::MissingGlyphPolicy::Tofu);
                crate::theme::install_fonts(ui.ctx());
                crate::theme::apply(ui.ctx(), crate::theme::ThemeKind::Pro);
                if !picker.busy() {
                    picker.start(ui.ctx(), kind, "Choose a file", ("Text", &["txt"]), "");
                    let active = ui
                        .ctx()
                        .data(|d| d.get_temp::<Vec<ActivePicker>>(registry()).unwrap());
                    active[0].dialog.lock().unwrap().navigate(directory.clone());
                }
                render(ui.ctx());
            },
            Picker::default(),
        )
    }

    fn wait(h: &mut Harness<'_, Picker>, label: &str) {
        for _ in 0..100 {
            h.run_steps(1);
            if h.query_by_label(label).is_some() {
                h.run_steps(2);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("File picker did not show {label}");
    }

    #[test]
    fn open_picker_filters_files_and_returns_the_selected_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("visible.TXT");
        std::fs::write(&path, "keep").unwrap();
        std::fs::write(dir.path().join("hidden.bin"), "keep").unwrap();
        let mut h = harness(PickKind::Open, dir.path());
        wait(&mut h, "visible.TXT");
        assert!(h.ctx.memory(|m| m.top_modal_layer().is_some()));
        assert!(h.query_by_label("hidden.bin").is_none());
        h.get_by_label("visible.TXT").click();
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Open")
            .click();
        h.run();
        assert_eq!(h.state_mut().take(), Some(Some(path)));
        assert!(!h.state().busy());
    }

    #[test]
    fn save_picker_requires_explicit_replace_and_escape_goes_back_then_cancels() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.txt");
        std::fs::write(&path, "original").unwrap();
        let mut h = harness(PickKind::Save, dir.path());
        wait(&mut h, "report.txt");
        h.get_by_label("report.txt").click();
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Save")
            .click();
        h.run();
        h.get_by_label("File already exists");
        assert!(h.state_mut().take().is_none());
        h.key_press(egui::Key::Enter);
        h.run();
        assert!(
            h.state_mut().take().is_none(),
            "Enter must not silently overwrite"
        );
        h.key_press(egui::Key::Escape);
        h.run();
        h.get_by_label("Choose a file");
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Save")
            .click();
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Replace file")
            .click();
        h.run();
        assert_eq!(h.state_mut().take(), Some(Some(path.clone())));
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "original",
            "Picking must not write files"
        );

        let mut h = harness(PickKind::Save, dir.path());
        h.key_press(egui::Key::Escape);
        h.run();
        assert_eq!(h.state_mut().take(), Some(None));
    }

    #[test]
    fn folder_picker_returns_current_directory_and_displays_read_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = harness(PickKind::Folder, dir.path());
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Choose folder")
            .click();
        h.run();
        assert_eq!(h.state_mut().take(), Some(Some(dir.path().to_path_buf())));

        let mut h = harness(PickKind::Open, &dir.path().join("missing"));
        for _ in 0..100 {
            h.run_steps(1);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(h.state_mut().take().is_none());
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Cancel")
            .click();
        h.run();
        assert_eq!(h.state_mut().take(), Some(None));
    }

    #[test]
    fn picker_preserves_spaces_unicode_and_non_utf8_file_names() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        for name in [
            std::ffi::OsString::from(" отчет.txt "),
            std::ffi::OsString::from_vec(b"non-utf8-\xff.txt".to_vec()),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, "unchanged").unwrap();
            let mut h = harness(PickKind::Open, dir.path());
            h.get_by_label("All files").click();
            h.run();
            let label = path.file_name().unwrap().to_string_lossy();
            wait(&mut h, &label);
            h.get_by_label(label.as_ref()).click();
            h.run();
            h.get_by_role_and_label(egui::accesskit::Role::Button, "Open")
                .click();
            h.run();
            assert_eq!(h.state_mut().take(), Some(Some(path)));
        }
    }

    #[test]
    fn navigating_up_clears_the_previous_folder_selection() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("child")).unwrap();
        let mut h = harness(PickKind::Folder, dir.path());
        wait(&mut h, "child/");
        h.get_by_label("child/").click();
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Up")
            .click();
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Choose folder")
            .click();
        h.run();
        assert_eq!(
            h.state_mut().take(),
            Some(Some(dir.path().parent().unwrap().to_path_buf()))
        );
    }
}









use crate::theme::Tokens;
use egui::RichText;


pub const MIN_FILE_PASSWORD: usize = 4;

pub const PROFILE_FILE_FILTER: (&str, &[&str]) = ("BroSSH profile files (*.vssh)", &["vssh"]);



#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProfileFileReport {
    pub profile: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub origin: String,
    pub password: bool,
    pub rdp_password: bool,
    pub client_key: Option<String>,
    pub key_locked: bool,
    pub replaced: bool,
}

impl ProfileFileReport {
    
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "{} — {}@{}:{}",
            self.profile, self.user, self.host, self.port
        )];
        if !self.origin.is_empty() {
            out.push(format!("from vault {}", self.origin));
        }
        out.push(match self.password {
            true => "SSH password: in the file".into(),
            false => "SSH password: not in the file; password-based login will ask".into(),
        });
        if self.rdp_password {
            out.push("RDP password: in the file".into());
        }
        if let Some(key) = &self.client_key {
            out.push(match self.key_locked {
                true => format!("client key {key}: in the file, locked by its passphrase"),
                false => format!("client key {key}: in the file"),
            });
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDialogResult {
    Open,
    Cancel,
    Submit,
}


#[derive(Default)]
pub struct SaveAsDraft {
    pub password: String,
    pub confirm: String,
    
    pub path: String,
    pub error: Option<String>,
    
    pub submit: Option<String>,
}


#[derive(Default)]
pub struct LoadDraft {
    pub password: String,
    pub path: String,
    pub error: Option<String>,
    pub report: Option<ProfileFileReport>,
    pub header: Option<vault_core::ProfileFileHeader>,
    pub import_name: String,
    pub submit: Option<String>,
}

impl LoadDraft {
    pub fn for_path(path: &std::path::Path) -> Self {
        let mut draft = Self {
            path: path.display().to_string(),
            ..Default::default()
        };
        match audit::observe(
            vault_core::ProfileFile::read_header(path),
            "profile",
            "for_path",
            file!(),
            line!(),
        ) {
            Ok(header) => draft.header = Some(header),
            Err(e) => draft.error = Some(format!("{}: {e}", path.display())),
        }
        draft
    }
}

fn password_fields(
    ui: &mut egui::Ui,
    t: &Tokens,
    password: &mut String,
    confirm: Option<&mut String>,
) {
    crate::dialogs::field(ui, "File password", |ui, label| {
        ui.add(egui::TextEdit::singleline(password).password(true)
            .hint_text("password for this file only")).labelled_by(label)
    });
    if let Some(confirm) = confirm {
        crate::dialogs::field(ui, "Repeat", |ui, label| {
            ui.add(egui::TextEdit::singleline(confirm).password(true)).labelled_by(label)
        });
    }
    ui.label(
        RichText::new("Different from the vault's master password. The file opens on any machine with this password alone.")
            .color(t.text_dim),
    );
}


pub fn save_as(ctx: &egui::Context, t: &Tokens, draft: &mut SaveAsDraft) -> FileDialogResult {
    let mut result = FileDialogResult::Open;
    let dialog = crate::dialogs::Dialog::new("Save profile as").id(egui::Id::unique("save-profile-file")).modal()
        
        .show(ctx, |ui| {
            crate::dialogs::form_width(ui);

            ui.label(
                RichText::new(format!(
                    "{}. Sealed under the password below; it carries this one profile, its settings and the credentials the vault holds for it.",
                    draft.path
                ))
                .color(t.text_dim),
            );
            password_fields(ui, t, &mut draft.password, Some(&mut draft.confirm));
            if let Some(error) = &draft.error {
                ui.colored_label(t.danger, error);
            }
            crate::dialogs::footer(ui, |ui| {
                let ready = draft.password.trim().len() >= MIN_FILE_PASSWORD
                    && draft.password == draft.confirm;
                if ui
                    .add_enabled(ready, crate::dialogs::primary(ui, crate::icons::SAVE, "Save"))
                    .clicked()
                {
                    draft.submit = Some(draft.path.clone());
                    result = FileDialogResult::Submit;
                }
                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                    result = FileDialogResult::Cancel;
                }
            });
        });
    if dialog.should_close() { result = FileDialogResult::Cancel; }
    result
}


pub fn load(ctx: &egui::Context, t: &Tokens, draft: &mut LoadDraft) -> FileDialogResult {
    let mut result = FileDialogResult::Open;
    let dialog = crate::dialogs::Dialog::new("Load profile").id(egui::Id::unique("load-profile-file")).modal()
        
        .show(ctx, |ui| {
            crate::dialogs::form_width(ui);

            ui.label(RichText::new(&draft.path).color(t.text_dim));
            if let Some(header) = &draft.header {
                ui.label(format!("BroSSH sealed profile — version {}", header.format));
                ui.label(
                    "Origin is encrypted; it will be shown after the file password is accepted.",
                );
                password_fields(ui, t, &mut draft.password, None);
            }
            if let Some(report) = &draft.report {
                for line in report.lines() {
                    ui.label(RichText::new(line).color(t.text));
                }
            }
            if let Some(error) = &draft.error {
                ui.colored_label(t.danger, error);
            }
            crate::dialogs::footer(ui, |ui| {
                let ready = draft.header.is_some() && !draft.password.is_empty();
                if ui.add_enabled(ready, crate::dialogs::primary(ui, crate::icons::IMPORT, "Load")).clicked() {
                    draft.submit = Some(draft.path.clone());
                    result = FileDialogResult::Submit;
                }
                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                    result = FileDialogResult::Cancel;
                }
            });
        });
    if dialog.should_close() { result = FileDialogResult::Cancel; }
    result
}

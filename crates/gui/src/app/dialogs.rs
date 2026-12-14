use super::*;

impl BrosshApp {
    pub(super) fn agent_approval_window(&mut self, ctx: &egui::Context) {
        let Some(action) = self.core.pending_agent_actions().into_iter().next() else {
            self.agent_rejection_reason.clear();
            self.agent_approval_error = None;
            return;
        };
        let mut decision = None;
        crate::dialogs::Dialog::new("Agent action requires your decision")
            .id(egui::Id::unique(("agent-approval", &action.action_id)))
            .resizable(true)
            .show(ctx, |ui| {
                ui.label(format!("Session {} · {} · {}@{}:{}", action.session_id, action.profile, action.user, action.host, action.port));
                if let Some(terminal) = &action.terminal_id { ui.label(format!("Terminal: {terminal}")); }
                ui.label(format!("Agent identity (self-reported): {}", action.agent));
                let shell_text = match &action.action {
                    brossh_control::api::AgentAction::Command { command } => Some(command.clone()),
                    brossh_control::api::AgentAction::TerminalInput { text } => Some(text.replace('\r', "\n")),
                    _ => None,
                };
                let warn = ui.visuals().warn_fg_color;
                let danger = ui.visuals().error_fg_color;
                if let Some(check) = action.reason.strip_prefix("BroSSH safety check: ") {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.colored_label(warn, egui::RichText::new("Held by the BroSSH safety check").strong());
                        ui.colored_label(warn, crate::core::command_risk::display_safe(check));
                    });
                }
                ui.label("Exact proposed action (escaped):");
                egui::ScrollArea::vertical().id_salt("agent-action-text").max_height(160.0).show(ui, |ui| {
                    ui.monospace(format!("{:#?}", action.action));
                });
                if let Some(text) = &shell_text {
                    let hidden = crate::core::command_risk::hidden_code(text);
                    if !hidden.is_empty() {
                        ui.separator();
                        ui.label(egui::RichText::new("What will actually run").strong().size(16.0));
                        for (n, item) in hidden.iter().enumerate() {
                            ui.label(egui::RichText::new(&item.label).strong());
                            match &item.text {
                                Some(shown) => {
                                    egui::ScrollArea::vertical().id_salt(("agent-hidden", n)).max_height(120.0).show(ui, |ui| {
                                        ui.monospace(shown);
                                    });
                                }
                                None => {
                                    ui.colored_label(danger, "Contents cannot be shown \u{2014} approve only if you trust it.");
                                }
                            }
                        }
                        ui.separator();
                    }
                }
                if matches!(&action.action, brossh_control::api::AgentAction::Command { .. }) {
                    ui.label("Command timeout: 60 seconds; execution is interrupted after the timeout.");
                }
                if action.reason.starts_with("BroSSH safety check: ") {
                    ui.label("Agent's own explanation: none (held automatically)");
                } else {
                    ui.label(format!("Agent's stated reason (unverified): {}", action.reason));
                }
                ui.label(format!("Agent's rollback plan (unverified): {}", action.rollback.as_deref().unwrap_or("not provided")));
                ui.label("The remote environment can change. GUI approval does not verify the decision maker's identity.");
                crate::dialogs::field(ui, "Reason for rejection (optional)", |ui, label| {
                    ui.text_edit_singleline(&mut self.agent_rejection_reason).labelled_by(label)
                });
                if let Some(error) = &self.agent_approval_error { ui.colored_label(ui.visuals().error_fg_color, error); }
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::danger(ui, crate::icons::SIGN_IN, "Execute")).clicked() { decision = Some(true); }
                    if ui.add(crate::dialogs::secondary("Reject")).clicked() { decision = Some(false); }
                });
            });
        if let Some(approve) = decision {
            let result = if approve {
                self.core.approve_agent_action(&action.action_id)
            } else {
                self.core.reject_agent_action(&action.action_id, self.agent_rejection_reason.clone())
            };
            match result {
                Ok(()) => { self.agent_rejection_reason.clear(); self.agent_approval_error = None; }
                Err(error) => self.agent_approval_error = Some(error),
            }
        }
    }

    pub(super) fn serial_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.serial_dialog.as_mut() else {
            return;
        };
        let mut open = true;
        let mut cancel = false;
        let mut result: Option<(String, String)> = None;
        crate::dialogs::Dialog::new("Open serial port")
            .open(&mut open)
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                let mut notes = Vec::new();
                ui.input_mut(|input| {
                    let mut keep = Vec::with_capacity(input.events.len());
                    for event in std::mem::take(&mut input.events) {
                        match event {
                            egui::Event::Paste(text) => match split_serial_paste(&text) {
                                Some(note) => notes.push(note),
                                None => keep.push(egui::Event::Paste(text)),
                            },
                            other => keep.push(other),
                        }
                    }
                    input.events = keep;
                });
                for (device, config) in notes {
                    if dialog.path.trim().is_empty() {
                        dialog.path = device;
                    }
                    if matches!(dialog.config.trim(), "" | SERIAL_DEFAULT_CONFIG) {
                        dialog.config = config;
                    }
                }
                crate::dialogs::field(ui, "Port (e.g. /dev/ttyUSB0)", |ui, label| ui.text_edit_singleline(&mut dialog.path).labelled_by(label));
                crate::dialogs::field(ui, "Config", |ui, label| {
                    ui.text_edit_singleline(&mut dialog.config).labelled_by(label)
                        .on_hover_text("baud,data-bits,parity,stop-bits,flow. Missing fields default to 8,N,1,none. A pasted screen, minicom, picocom or plink command fills both fields.")
                });
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::primary(ui, crate::icons::SIGN_IN, "Connect")).clicked() {
                        result = Some((dialog.path.trim().to_owned(), complete_serial_config(&dialog.config)));
                    }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                        cancel = true;
                    }
                });
            });
        if !open || cancel || result.is_some() {
            self.serial_dialog = None;
        }
        if let Some((path, config)) = result {
            self.open_serial(ctx, &path, &config);
        }
    }

    pub(super) fn webdav_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.webdav_dialog.as_mut() else { return; };
        let mut open = true;
        let mut cancel = false;
        let mut result = None;
        crate::dialogs::Dialog::new("Open remote filesystem")
            .open(&mut open).resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                ui.label("WebDAV: https://host/path · FTPS: ftps://host · SMB: smb://host/share · S3: s3://bucket");
                crate::dialogs::field(ui, "URL", |ui, label| ui.text_edit_singleline(&mut dialog.url).labelled_by(label));
                let is_s3 = dialog.url.trim().starts_with("s3://");
                crate::dialogs::field(ui, if is_s3 { "Access key (optional)" } else { "Username" }, |ui, label| ui.text_edit_singleline(&mut dialog.username).labelled_by(label));
                crate::dialogs::field(ui, if is_s3 { "Secret key (optional)" } else { "Password" }, |ui, label| ui.add(egui::TextEdit::singleline(&mut *dialog.password).password(true)).labelled_by(label));
                if dialog.url.trim().starts_with("smb://") {
                    crate::dialogs::field(ui, "Workgroup", |ui, label| ui.text_edit_singleline(&mut dialog.workgroup).labelled_by(label));
                }
                if dialog.url.trim().starts_with("s3://") {
                    crate::dialogs::field(ui, "AWS region", |ui, label| ui.text_edit_singleline(&mut dialog.region).labelled_by(label));
                }
                if let Some(error) = &dialog.error { ui.colored_label(ui.visuals().error_fg_color, error); }
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::primary(ui, crate::icons::SIGN_IN, "Connect")).clicked() {
                        let parsed = reqwest::Url::parse(dialog.url.trim()).ok().filter(|url| {
                            url.host_str().is_some() && url.username().is_empty() && url.password().is_none()
                                && url.query().is_none() && url.fragment().is_none()
                        });
                        let target = parsed.and_then(|url| {
                            let username = dialog.username.clone();
                            let password = dialog.password.to_string();
                            let title = url.to_string();
                            let backend = match url.scheme() {
                                "http" | "https" => crate::remote_fs::Backend::Webdav { url: title.clone(), username, password },
                                "ftps" if url.path().is_empty() || url.path() == "/" => crate::remote_fs::Backend::Ftps {
                                    host: url.host_str()?.to_string(), port: url.port().unwrap_or(21), username, password,
                                },
                                "s3" if cfg!(feature = "s3") && (url.path().is_empty() || url.path() == "/") && url.port().is_none() && !dialog.region.trim().is_empty() && (username.is_empty() == password.is_empty()) => crate::remote_fs::Backend::S3 {
                                    bucket: url.host_str()?.to_string(), region: dialog.region.trim().to_string(),
                                    access_key: username, secret_key: password, endpoint: None,
                                },
                                "smb" if cfg!(feature = "smb") => {
                                    let share = url.path().trim_matches('/');
                                    if share.is_empty() || share.contains('/') { return None; }
                                    crate::remote_fs::Backend::Smb {
                                        server: format!("smb://{}{}", url.host_str()?, url.port().map(|port| format!(":{port}")).unwrap_or_default()), share: format!("/{share}"),
                                        username, password, workgroup: dialog.workgroup.clone(),
                                    }
                                }
                                _ => return None,
                            };
                            Some((title, backend))
                        });
                        if let Some(target) = target { result = Some(target); }
                        else {
                            let error = if dialog.url.trim().starts_with("smb://") && !cfg!(feature = "smb") {
                                "SMB is unavailable in this build; enable the smb feature."
                            } else if dialog.url.trim().starts_with("s3://") && !cfg!(feature = "s3") {
                                "S3 is unavailable in this build; enable the s3 feature."
                            } else {
                                "Enter an HTTP(S) URL without credentials, query or fragment, or a supported FTPS/SMB/S3 URL."
                            };
                            dialog.error = Some(error.into());
                        }
                    }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() { cancel = true; }
                });
            });
        if !open || cancel || result.is_some() { self.webdav_dialog = None; }
        if let Some((title, backend)) = result {
            let rt = self.core.runtime().clone();
            let discovery = match &backend {
                crate::remote_fs::Backend::Smb { username, password, workgroup, .. } => Some(UiEvent::OpenSmbDiscovery {
                    address: String::new(), username: username.clone(), password: zeroize::Zeroizing::new(password.clone()), workgroup: workgroup.clone(),
                }),
                _ => None,
            };
            let mut tab = SftpTab::open_network(self.core.clone(), &rt, ctx.clone(), title.clone(), backend, self.channel_log("Remote filesystem"));
            if let Some(discovery) = discovery { tab.set_smb_discovery(discovery); }
            self.open_window(ctx, title, SessionView::Sftp(Box::new(tab)));
        }
    }

    pub(super) fn telnet_dialog_ui(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.telnet_dialog.as_mut() else {
            return;
        };
        let mut open = true;
        let mut cancel = false;
        let mut result: Option<(String, u16)> = None;
        crate::dialogs::Dialog::new("Open Telnet session")
            .open(&mut open)
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                let mut notes = Vec::new();
                ui.input_mut(|input| {
                    let mut keep = Vec::with_capacity(input.events.len());
                    for event in std::mem::take(&mut input.events) {
                        match event {
                            egui::Event::Paste(text) => {
                                let parsed = vault_core::paste_parser::parse_connection(&text);
                                if matches!(parsed.scheme, None | Some(vault_core::paste_parser::Scheme::Telnet))
                                    && (parsed.host.is_some() || parsed.port.is_some())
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
                });
                for (text, parsed) in notes {
                    if dialog.host.trim().is_empty() {
                        if let Some(host) = parsed.host {
                            dialog.host = host;
                        }
                    }
                    if let Some(port) = parsed.port {
                        let port = port.to_string();
                        let default = dialog.port.trim() == "23" && text.contains(&port);
                        if dialog.port.trim().is_empty() || default {
                            dialog.port = port;
                        }
                    }
                }
                crate::dialogs::field(ui, "Host", |ui, label| ui.text_edit_singleline(&mut dialog.host).labelled_by(label));
                crate::dialogs::field(ui, "Port", |ui, label| ui.text_edit_singleline(&mut dialog.port).labelled_by(label));
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::primary(ui, crate::icons::SIGN_IN, "Connect")).clicked() {
                        let port = dialog.port.parse::<u16>().unwrap_or(23);
                        result = Some((dialog.host.clone(), port));
                    }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                        cancel = true;
                    }
                });
            });
        if !open || cancel || result.is_some() {
            self.telnet_dialog = None;
        }
        if let Some((host, port)) = result {
            self.open_telnet(ctx, &host, port);
        }
    }

    pub(super) fn profile_dialog(&mut self, ctx: &egui::Context, t: &Tokens) {
        use crate::profile_ui::FileDialogResult;
        let Some(dialog) = &mut self.profile_dialog else {
            return;
        };
        match dialog {
            ProfileDialog::Bundles {
                import,
                export,
                export_names,
            } => {
                let mut close = false;
                let mut imported = false;
                let dialog = crate::dialogs::Dialog::new("Profile bundles").id(egui::Id::unique("profile-bundles")).modal().show(ctx, |ui| {
                    crate::dialogs::form_width(ui);

                    ui.label("All profiles and their settings, without passwords or private keys. Imported names must be new; a conflict leaves the vault unchanged.");
                    egui::ScrollArea::vertical().id_salt("bundle-fields")
                        .max_height((ctx.content_rect().height() - 190.0).max(100.0))
                        .show(ui, |ui| {
                    ui.push_id("import", |ui| {
                        if let Some(path) = import.ui(ui, t, crate::file_pick::PickKind::Open, "Import", "Import profile bundle", BUNDLE_FILTER, "") {
                            match audit::observe(self.core.import_profile_bundle(&path), "profile", "profile_dialog", file!(), line!()) {
                                Ok(n) => { import.message = Some((format!("Imported {n} profiles. Choose their credentials before login."), false)); imported = true; }
                                Err(e) => import.message = Some((e, true)),
                            }
                            ctx.request_repaint();
                        }
                    });
                    ui.separator();
                    ui.push_id("export", |ui| {
                        let label = if export_names.is_some() { "Export selected" } else { "Export all" };
                        let description = if export_names.is_some() { "Export selected saved profiles" } else { "Export all saved profiles" };
                        if let Some(path) = export.ui(ui, t, crate::file_pick::PickKind::Save, label, description, BUNDLE_FILTER, "profiles.json") {
                            let result = match export_names.as_deref() {
                                Some(names) => self.core.export_profile_bundle_selected(&path, names),
                                None => self.core.export_profile_bundle(&path),
                            };
                            export.message = Some(match audit::observe(result, "profile", "profile_dialog", file!(), line!()) {
                                Ok(()) => (format!("Exported profile bundle to {}.", path.display()), false),
                                Err(e) => (e, true),
                            });
                            ctx.request_repaint();
                        }
                    });
                    });
                    crate::dialogs::footer(ui, |ui| { close = ui.add(crate::dialogs::secondary("Close")).clicked(); });
                });
                close |= dialog.should_close();
                if imported {
                    self.reload_profiles();
                }
                if close {
                    self.profile_dialog = None;
                }
            }
            ProfileDialog::SaveAs(draft) => {
                let result = crate::profile_ui::save_as(ctx, t, draft);
                match result {
                    FileDialogResult::Cancel => self.profile_dialog = None,
                    FileDialogResult::Open => {}
                    FileDialogResult::Submit => {
                        let path = draft.submit.take().unwrap_or_default();
                        let password = std::mem::take(&mut draft.password);
                        draft.confirm.clear();
                        
                        
                        let exported = self.commit_form().and_then(|name| {
                            self.core.export_profile_file(
                                &name,
                                std::path::Path::new(&path),
                                &password,
                            )
                        });
                        match audit::observe(
                            exported,
                            "profile",
                            "profile_dialog",
                            file!(),
                            line!(),
                        ) {
                            Ok(report) => {
                                self.log(
                                    LogLevel::Info,
                                    format!(
                                        "Saving profile to {path}.\nProfile saved successfully. {}",
                                        report.lines().join(" · ")
                                    ),
                                );
                                self.link_profile_file(&report.profile, &path);
                                self.profile_dialog = None;
                            }
                            Err(e) => {
                                if let Some(ProfileDialog::SaveAs(draft)) =
                                    self.profile_dialog.as_mut()
                                {
                                    draft.error = Some(e);
                                }
                            }
                        }
                    }
                }
            }
            ProfileDialog::Load(draft) => {
                if draft.report.is_some() {
                    let mut import = false;
                    let mut cancel = false;
                    let dialog = crate::dialogs::Dialog::new("Import this profile?").id(egui::Id::unique("import-profile-file")).modal()
                        
                        .show(ctx, |ui| {
                            crate::dialogs::form_width(ui);

                            for line in draft.report.as_ref().map(|r| r.lines()).unwrap_or_default()
                            {
                                ui.label(RichText::new(line).color(t.text_dim));
                            }
                            ui.horizontal(|ui| {
                                let label = ui.label("Import as");
                                ui.text_edit_singleline(&mut draft.import_name)
                                    .labelled_by(label.id);
                            });
                            if let Some(error) = &draft.error {
                                ui.colored_label(t.danger, error);
                            }
                            crate::dialogs::footer(ui, |ui| {
                                if ui.add(crate::dialogs::primary(ui, crate::icons::IMPORT, "Import")).clicked() {
                                    import = true;
                                }
                                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                                    cancel = true;
                                }
                            });
                        });
                    cancel |= dialog.should_close();
                    if cancel {
                        self.pending_profile_import = None;
                        self.profile_dialog = None;
                    } else if import {
                        if let Some((path, password)) = self.pending_profile_import.clone() {
                            let rename = (draft
                                .report
                                .as_ref()
                                .is_some_and(|r| r.profile != draft.import_name.trim()))
                            .then(|| draft.import_name.trim().to_string());
                            match audit::observe(
                                self.core
                                    .import_profile_file(&path, &password, rename.as_deref()),
                                "profile",
                                "profile_dialog",
                                file!(),
                                line!(),
                            ) {
                                Ok(report) => {
                                    self.log(
                                        LogLevel::Info,
                                        format!(
                                            "Imported {} from {}.",
                                            report.profile,
                                            path.display()
                                        ),
                                    );
                                    self.link_profile_file(
                                        &report.profile,
                                        &path.display().to_string(),
                                    );
                                    self.pending_profile_import = None;
                                    self.reload_profiles();
                                    self.load_profile(&report.profile);
                                    self.profile_dialog = None;
                                }
                                Err(e) => {
                                    if let Some(ProfileDialog::Load(draft)) =
                                        self.profile_dialog.as_mut()
                                    {
                                        draft.error = Some(e);
                                    }
                                }
                            }
                        }
                    }
                    return;
                }
                let result = crate::profile_ui::load(ctx, t, draft);
                match result {
                    FileDialogResult::Cancel => self.profile_dialog = None,
                    FileDialogResult::Open => {}
                    FileDialogResult::Submit => {
                        let path = draft.submit.take().unwrap_or_default();
                        let password = std::mem::take(&mut draft.password);
                        match audit::observe(
                            crate::core::Core::inspect_profile_file(
                                std::path::Path::new(&path),
                                &password,
                            ),
                            "profile",
                            "profile_dialog",
                            file!(),
                            line!(),
                        ) {
                            Ok(report) => {
                                draft.import_name = report.profile.clone();
                                draft.report = Some(report);
                                draft.error = None;
                                self.pending_profile_import = Some((
                                    std::path::PathBuf::from(&path),
                                    zeroize::Zeroizing::new(password),
                                ));
                                
                                
                                ctx.request_repaint();
                            }
                            Err(e) => draft.error = Some(e),
                        }
                    }
                }
            }
        }
    }

    
    pub(super) fn app_settings_window(&mut self, ctx: &egui::Context, t: &Tokens) {
        let Some(draft) = &mut self.app_settings_draft else {
            return;
        };
        match settings_dialogs::app_settings(ctx, t, draft, &self.settings, &self.core) {
            DialogResult::Open => {}
            DialogResult::Cancel => self.app_settings_draft = None,
            DialogResult::Apply => {
                if let Some(draft) = self.app_settings_draft.take() {
                    let mut draft = draft;
                    draft.mcp_http_addr = self.core.app_settings().mcp_http_addr;
                    self.settings = draft.sanitized();
                    self.save_settings();
                }
            }
        }
    }

    
    pub(super) fn popup_settings_window(&mut self, ctx: &egui::Context, t: &Tokens) {
        let Some(draft) = &mut self.popup_draft else {
            return;
        };
        match settings_dialogs::popup_settings(ctx, t, draft, &self.settings.popups) {
            DialogResult::Open => {}
            DialogResult::Cancel => self.popup_draft = None,
            DialogResult::Apply => {
                if let Some(draft) = self.popup_draft.take() {
                    self.settings.popups = draft;
                    self.save_settings();
                }
            }
        }
    }

    
    
    
    pub(super) fn popups_ui(&mut self, ctx: &egui::Context, t: &Tokens) {
        let life = Duration::from_secs_f32(self.settings.popups.duration.seconds());
        self.popups.retain(|p| p.shown.elapsed() < life);
        if self.popups.is_empty() {
            return;
        }
        let mut dismiss = None;
        let mut close = None;
        egui::Area::new(egui::Id::unique("warning-popups"))
            
            .anchor(egui::Align2::RIGHT_BOTTOM, [-4.0, -52.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for (i, p) in self.popups.iter().enumerate() {
                    let r = crate::dialogs::frame(ctx)
                        .show(ui, |ui| {
                            ui.set_width(300.0);
                            ui.horizontal(|ui| {
                                severity_icon(ui, t, p.level);
                                ui.label(
                                    RichText::new(self.title.as_str())
                                        .font(theme::semibold(12.0))
                                        .color(t.text),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    
                                    if ui.add(crate::buttons::Button::icon(crate::icons::XMARK, "Close notification")).clicked() {
                                        close = Some(i);
                                    }
                                });
                            });
                            ui.add(
                                egui::Label::new(RichText::new(p.text.as_str()).color(t.text))
                                    .wrap(),
                            );
                        })
                        .response
                        .interact(Sense::click());
                    if r.clicked() {
                        dismiss = Some(i);
                    }
                    ui.add_space(4.0);
                }
            });
        if let Some(i) = close.or(dismiss) {
            self.popups.remove(i);
        }
        
        ctx.request_repaint_after(Duration::from_millis(250));
    }

    pub(super) fn proxy_window(&mut self, ctx: &egui::Context) {
        use crate::proxy_ui::ProxyOutcome;
        let Some(dialog) = self.proxy.as_mut() else {
            return;
        };
        match dialog.show(ctx, &self.core) {
            ProxyOutcome::Open => {}
            ProxyOutcome::Cancelled => self.proxy = None,
            ProxyOutcome::Saved(settings) => {
                self.settings.proxy = settings;
                self.save_settings();
                self.proxy = None;
            }
            ProxyOutcome::ProfileSaved {
                name,
                revision,
                preferences,
            } => {
                if self.form.name == name || self.form.original.as_deref() == Some(name.as_str()) {
                    self.form.preferences.proxy = preferences.proxy;
                    self.form.preferences_revision = revision;
                }
                self.proxy = None;
            }
            ProxyOutcome::ProfileEdited(proxy) => {
                self.form.preferences.proxy = proxy;
                self.proxy = None;
            }
        }
    }

    pub(super) fn clipboard_window(&mut self, ctx: &egui::Context) {
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, egui::Key::V)) {
            self.clipboard_open = !self.clipboard_open;
        }
        if !self.clipboard_open { return; }
        let mut open = self.clipboard_open;
        crate::dialogs::Dialog::new("Clipboard history")
            .open(&mut open)
            .default_width(560.0)
            .show(ctx, |ui| {
                crate::clipboard_history::history_window(ui, &mut self.clipboard);
                crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
            });
        self.clipboard_open = open;
    }

    pub(super) fn record_copies(&mut self, ctx: &egui::Context) {
        let copied: Vec<String> = ctx.output(|o| {
            o.commands
                .iter()
                .filter_map(|c| match c {
                    egui::OutputCommand::CopyText(text) => Some(text.clone()),
                    _ => None,
                })
                .collect()
        });
        for text in copied {
            self.clipboard.record(&text);
        }
    }

    pub(super) fn snippets_window(&mut self, ctx: &egui::Context) {
        if !self.snippets_open { return; }
        let mut open = self.snippets_open;
        let mut changed = false;
        let mut remove = None;
        crate::dialogs::Dialog::new("Snippet manager").open(&mut open).show(ctx, |ui| {
            ui.label("Shift-click a snippet in the terminal menu to insert and run it.");
            egui::ScrollArea::vertical().max_height(400.0).show(ui, |ui| {
                for index in 0..self.settings.snippets.len() {
                    let mut snippet = self.settings.snippets[index].clone();
                    crate::widgets::group_box(ui, "", Tokens::get(ui.ctx()).card, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Name");
                            if ui.text_edit_singleline(&mut snippet.name).changed() {
                                self.settings.rename_snippet(index, snippet.name.clone());
                                changed = true;
                            }
                            if ui.add(crate::dialogs::danger(ui, crate::icons::TRASH, "Remove")).clicked() { remove = Some(index); }
                        });
                        ui.label("Command");
                        if ui.text_edit_multiline(&mut snippet.command).changed() {
                            self.settings.edit_snippet(index, snippet.command.clone());
                            changed = true;
                        }
                    });
                }
            });
            if ui.add(crate::buttons::Button::new(crate::icons::PLUS, "Add snippet")).clicked() {
                self.settings.add_snippet(crate::settings::Snippet { name: "New snippet".into(), command: String::new() });
                changed = true;
            }
            crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
        });
        if let Some(index) = remove { self.settings.remove_snippet(index); changed = true; }
        if changed { self.save_settings(); }
        self.snippets_open = open;
        if !open {
            for window in &mut self.windows {
                window.for_each_terminal(|tab| { tab.snippets = self.settings.snippets.clone(); });
            }
        }
    }

    pub(super) fn host_keys_window(&mut self, ctx: &egui::Context) {
        if self.host_keys_open {
            self.host_keys
                .show(ctx, &self.core, &mut self.host_keys_open);
        }
    }

    
    pub(super) fn key_login_window(&mut self, ctx: &egui::Context) {
        let Some((id, password, error)) = &mut self.key_login else {
            return;
        };
        let mut cancel = false;
        let mut unlocked = false;
        let dialog = crate::dialogs::Dialog::new("Unlock client key").id(egui::Id::unique("login-key-passphrase")).modal().show(ctx, |ui| {

            ui.label("This key travelled locked. Enter its own passphrase to log in.");
            crate::dialogs::field(ui, "Key passphrase", |ui, label| {
                ui.add(egui::TextEdit::singleline(&mut **password).password(true)).labelled_by(label)
            });
            if let Some(e) = error.as_ref() {
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            crate::dialogs::footer(ui, |ui| {
                if ui.add(crate::buttons::Button::new(crate::icons::KEY, "Unlock and log in")).clicked() {
                    match audit::observe(
                        self.core.unlock_key(id, password),
                        "keys",
                        "key_login_window",
                        file!(),
                        line!(),
                    ) {
                        Ok(()) => unlocked = true,
                        Err(e) => {
                            *error = Some(e);
                            password.clear();
                        }
                    }
                }
                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                    cancel = true;
                }
            });
        });
        cancel |= dialog.should_close();
        if cancel || unlocked {
            self.key_login = None;
        }
        if unlocked {
            self.log_in();
        }
    }

    pub(super) fn client_keys_window(&mut self, ctx: &egui::Context) {
        if self.keys_open {
            self.keys.show(ctx, &self.core, &mut self.keys_open);
        }
    }

    
    
    
    pub(super) fn host_key_verification(&mut self, ctx: &egui::Context, t: &Tokens) {
        let Some((challenge, facts)) =
            self.core
                .challenges()
                .into_iter()
                .find_map(|c| match &c.kind {
                    ChallengeKind::HostKey {
                        facts,
                        question: HostKeyQuestion::Unknown,
                    } => Some((c.clone(), facts.clone())),
                    _ => None,
                })
        else {
            return;
        };
        let mut answer = None;
        let mut open = true;
        crate::dialogs::Dialog::new("Host key verification")
            .id(egui::Id::unique(("host-key-verification", challenge.id)))
            .open(&mut open)
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                crate::dialogs::form_width(ui);
                Frame::new()
                    .fill(t.field)
                    .stroke(Stroke::new(1.0, t.field_border))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 4.0;
                        let para = |ui: &mut Ui, text: &str| {
                            ui.add(egui::Label::new(RichText::new(text).color(t.text)).wrap());
                            ui.add_space(6.0);
                        };
                        ui.label(RichText::new("New host key").font(theme::semibold(13.0)).color(t.text));
                        ui.add_space(6.0);
                        para(ui, "Either the connection to this host is being established for the first time or the host key has been removed from, or never saved to the database.");
                        para(ui, "Please contact the server's administrator and verify the received key. Accepting the host key without verification is not recommended.");
                        para(ui, &format!("Connecting to {}:{}", facts.host, facts.port));
                        para(ui, &format!("Host key algorithm: {}.", key_size_text(&facts)));
                        for (label, value) in [("SHA-256 Fingerprint:", &facts.sha256), ("MD5 Fingerprint:", &facts.md5), ("Bubble-Babble:", &facts.bubblebabble)] {
                            ui.label(RichText::new(label).color(t.text));
                            ui.horizontal(|ui| {
                                ui.add_space(12.0);
                                ui.add(egui::Label::new(RichText::new(value.as_str()).font(theme::mono(11.5)).color(t.text)).selectable(true));
                            });
                            ui.add_space(6.0);
                        }
                    });
                ui.add_space(8.0);
                crate::dialogs::footer(ui, |ui| {
                    let w = (ui.available_width() - 2.0 * ui.spacing().item_spacing.x) / 3.0;
                    let size = Vec2::new(w, crate::dialogs::CONTROL_HEIGHT);
                    if ui.add_sized(size, crate::dialogs::primary(ui, crate::icons::SHIELD, "Accept and Save")).clicked() {
                        answer = Some(HostKeyAnswer::AcceptAndSave);
                    }
                    if ui.add_sized(size, crate::buttons::Button::new(crate::icons::SHIELD, "Accept for This Connection")).clicked() {
                        answer = Some(HostKeyAnswer::AcceptOnce);
                    }
                    if ui.add_sized(size, crate::dialogs::secondary("Cancel")).clicked() {
                        answer = Some(HostKeyAnswer::Cancel);
                    }
                });
            });
        
        let answer = answer.or((!open).then_some(HostKeyAnswer::Cancel));
        if let Some(answer) = answer {
            let reply = Answer::HostKey {
                sha256: facts.sha256.clone(),
                answer,
            };
            match audit::observe(
                self.core.answer_challenge(challenge.id, reply, Some("gui")),
                "connection",
                "host_key_verification",
                file!(),
                line!(),
            ) {
                
                Ok(()) | Err(AnswerError::Stale) => {}
                Err(e) => self.log(
                    LogLevel::Error,
                    format!("Host key answer not accepted: {e}."),
                ),
            }
        }
    }

    
    
    
    
    
    pub(super) fn user_authentication(&mut self, ctx: &egui::Context, t: &Tokens) {
        
        let challenges = self.core.challenges();
        if challenges
            .iter()
            .any(|c| matches!(c.kind, ChallengeKind::HostKey { .. }))
        {
            return;
        }
        let Some((challenge, question)) = challenges.into_iter().find_map(|c| match &c.kind {
            ChallengeKind::Auth(q) => Some((c.clone(), q.clone())),
            _ => None,
        }) else {
            if let Some((_, mut values)) = self.auth_input.take() {
                values.iter_mut().for_each(zeroize::Zeroize::zeroize);
            }
            return;
        };
        let fields = match &question {
            AuthQuestion::Password { .. } => 1,
            AuthQuestion::KeyboardInteractive { prompts, .. } => prompts.len(),
        };
        if self.auth_input.as_ref().map(|(id, _)| *id) != Some(challenge.id) {
            if let Some((_, mut values)) = self.auth_input.take() {
                values.iter_mut().for_each(zeroize::Zeroize::zeroize);
            }
            self.auth_input = Some((challenge.id, vec![String::new(); fields]));
        }
        let endpoint = self
            .profiles
            .iter()
            .find(|p| p.name == challenge.profile)
            .map(|p| format!("{}:{}", p.host, p.port))
            .unwrap_or_else(|| challenge.profile.clone());
        let user = self
            .profiles
            .iter()
            .find(|p| p.name == challenge.profile)
            .map(|p| p.user.clone())
            .unwrap_or_default();
        let Some((_, values)) = self.auth_input.as_mut() else {
            return;
        };
        let mut submit = false;
        let mut cancel = false;
        let mut open = true;
        crate::dialogs::Dialog::new("User authentication")
            .id(egui::Id::unique(("user-authentication", challenge.id)))
            .open(&mut open)
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                crate::dialogs::form_width(ui);
                ui.label(RichText::new(format!("Connecting to: {endpoint}")).color(t.text));
                ui.add_space(10.0);
                let label_w = 90.0;
                let row = |ui: &mut Ui, label: &str, add: &mut dyn FnMut(&mut Ui, egui::Id)| {
                    ui.horizontal(|ui| {
                        let h = ui.spacing().interact_size.y;
                        let id = ui
                            .allocate_ui_with_layout(
                                Vec2::new(label_w, h),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.set_min_width(label_w);
                                    ui.label(label).id
                                },
                            )
                            .inner;
                        add(ui, id);
                    });
                    ui.add_space(4.0);
                };
                match &question {
                    AuthQuestion::Password {
                        user: asked_user,
                        error,
                        ..
                    } => {
                        let mut shown_user = asked_user.clone();
                        row(ui, "Username", &mut |ui, id| {
                            ui.add_enabled(
                                false,
                                egui::TextEdit::singleline(&mut shown_user)
                                    .desired_width(f32::INFINITY),
                            )
                            .labelled_by(id)
                            .on_disabled_hover_text("The user name is fixed for this connection.");
                        });
                        row(ui, "Method", &mut |ui, id| {
                            ui.add_enabled_ui(false, |ui| {
                                egui::ComboBox::from_id_salt("auth-method")
                                    .selected_text("password")
                                    .width(ui.available_width())
                                    .show_ui(ui, |_| {})
                                    .response
                                    .labelled_by(id);
                            });
                        });
                        row(ui, "Password", &mut |ui, id| {
                            let r = ui
                                .add(
                                    egui::TextEdit::singleline(&mut values[0])
                                        .password(true)
                                        .desired_width(f32::INFINITY),
                                )
                                .labelled_by(id);
                            
                            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                submit = true;
                            } else if !r.has_focus() && ui.memory(|m| m.focused().is_none()) {
                                r.request_focus();
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.add_space(label_w + ui.spacing().item_spacing.x);
                            let mut change = false;
                            ui.add_enabled(
                                false,
                                egui::Checkbox::new(&mut change, "Change password"),
                            )
                            .on_disabled_hover_text(
                                "Changing the password at login is not supported yet.",
                            );
                        });
                        if let Some(e) = error {
                            ui.add_space(4.0);
                            ui.colored_label(t.danger, e);
                        }
                    }
                    AuthQuestion::KeyboardInteractive {
                        name,
                        instruction,
                        prompts,
                    } => {
                        row(ui, "Username", &mut |ui, id| {
                            let mut shown_user = user.clone();
                            ui.add_enabled(
                                false,
                                egui::TextEdit::singleline(&mut shown_user)
                                    .desired_width(f32::INFINITY),
                            )
                            .labelled_by(id);
                        });
                        row(ui, "Method", &mut |ui, id| {
                            ui.add_enabled_ui(false, |ui| {
                                egui::ComboBox::from_id_salt("auth-method")
                                    .selected_text("keyboard-interactive")
                                    .width(ui.available_width())
                                    .show_ui(ui, |_| {})
                                    .response
                                    .labelled_by(id);
                            });
                        });
                        for text in [name, instruction]
                            .into_iter()
                            .filter(|x| !x.trim().is_empty())
                        {
                            ui.add(
                                egui::Label::new(RichText::new(text.as_str()).color(t.text)).wrap(),
                            );
                        }
                        for (i, (prompt, echo)) in prompts.iter().enumerate() {
                            row(ui, prompt.trim(), &mut |ui, id| {
                                let r = ui
                                    .add(
                                        egui::TextEdit::singleline(&mut values[i])
                                            .password(!echo)
                                            .desired_width(f32::INFINITY),
                                    )
                                    .labelled_by(id);
                                let enter =
                                    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if enter && i + 1 == prompts.len() {
                                    submit = true;
                                } else if i == 0
                                    && !enter
                                    && !r.has_focus()
                                    && ui.memory(|m| m.focused().is_none())
                                {
                                    r.request_focus();
                                }
                            });
                        }
                    }
                }
                ui.add_space(8.0);
                    crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::primary(ui, crate::icons::CHECK, "OK")).clicked() { submit = true; }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() { cancel = true; }
                });
            });
        let answer = if submit {
            Some(match &question {
                AuthQuestion::Password { .. } => {
                    AuthAnswer::Password(zeroize::Zeroizing::new(std::mem::take(&mut values[0])))
                }
                AuthQuestion::KeyboardInteractive { .. } => AuthAnswer::Responses(
                    values
                        .iter_mut()
                        .map(|v| zeroize::Zeroizing::new(std::mem::take(v)))
                        .collect(),
                ),
            })
        } else if cancel || !open {
            Some(AuthAnswer::Cancel)
        } else {
            None
        };
        if let Some(answer) = answer {
            if let Some((_, mut values)) = self.auth_input.take() {
                values.iter_mut().for_each(zeroize::Zeroize::zeroize);
            }
            match audit::observe(
                self.core
                    .answer_challenge(challenge.id, Answer::Auth(answer), Some("gui")),
                "gui",
                "user_authentication",
                file!(),
                line!(),
            ) {
                Ok(()) | Err(AnswerError::Stale) => {}
                Err(e) => self.log(
                    LogLevel::Error,
                    format!("Authentication answer not accepted: {e}."),
                ),
            }
        }
    }

    pub(super) fn host_key_dialog(&mut self, ctx: &egui::Context, t: &Tokens) {
        let Some(p) = &self.host_key else { return };
        let mut decision = None;
        let dialog = crate::dialogs::Dialog::new("Host key changed")
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.colored_label(t.danger, format!("The server at {} presented a different host key.", p.host));
                ui.label("This happens when the server was reinstalled — or when someone is intercepting the connection.");
                ui.add_space(6.0);
                egui::Grid::new("hk").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                    ui.label("Known");
                    ui.label(RichText::new(&p.expected).font(theme::mono(11.5)));
                    ui.end_row();
                    ui.label("Presented");
                    ui.label(RichText::new(&p.presented).font(theme::mono(11.5)).color(t.warning));
                    ui.end_row();
                });
                ui.add_space(6.0);
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::danger(ui, crate::icons::SHIELD, "Accept new key and connect")).clicked() {
                        decision = Some(true);
                    }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                        decision = Some(false);
                    }
                });
            });
        if dialog.should_close() { decision = Some(false); }
        if let Some(accept) = decision {
            if let Some(p) = self.host_key.take() {
                if accept {
                    let policy = HostKeyPolicy::AcceptChanged {
                        fingerprint: p.presented.clone(),
                    };
                    self.connect(&p.profile, Some(policy));
                }
            }
        }
    }

    
    
    pub(super) fn banner_dialog(&mut self, ctx: &egui::Context) {
        let Some((profile, text)) = &self.banner else {
            return;
        };
        let mut close = false;
        let dialog = crate::dialogs::Dialog::new(format!("{profile} - Authentication banner"))
            .id(egui::Id::unique("auth-banner"))
            
            .resizable(true)
            .default_width(460.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new(text.trim_end()).font(theme::mono(12.0)));
                    });
                ui.add_space(6.0);
                crate::dialogs::footer(ui, |ui| {
                    close = ui.add(crate::dialogs::primary(ui, crate::icons::CHECK, "OK")).clicked();
                });
            });
        if close || dialog.should_close() {
            self.banner = None;
        }
    }

    
}

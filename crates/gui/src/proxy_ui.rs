


use egui::Vec2;
use zeroize::Zeroizing;

use crate::core::Core;
use crate::settings::ProxySettings;
use crate::theme::Tokens;


pub struct ProxyDialog {
    profile_name: Option<String>,
    profile_scope: bool,
    profile_preferences: Option<(u64, vault_core::ProfilePreferences)>,
    draft: ProxySettings,
    original: ProxySettings,
    port: String,
    password: Zeroizing<String>,
    original_password: Zeroizing<String>,
    
    password_locked: bool,
    error: Option<String>,
}


pub enum ProxyOutcome {
    Open,
    Cancelled,
    
    Saved(ProxySettings),
    ProfileSaved {
        name: String,
        revision: u64,
        preferences: vault_core::ProfilePreferences,
    },
    
    
    ProfileEdited(Option<vault_core::ProfileProxySettings>),
}

impl ProxyDialog {
    
    
    pub fn open(
        core: &Core,
        profile_name: Option<&str>,
        unsaved: Option<&vault_core::ProfilePreferences>,
    ) -> Self {
        let profile_preferences = match profile_name {
            Some(name) => core.get_profile_preferences(name).ok(),
            None => unsaved.map(|p| (0, p.clone())),
        };
        let settings = core.proxy_settings();
        let (password, password_locked) =
            match audit::observe(core.proxy_password(), "proxy", "open", file!(), line!()) {
                Ok(p) => (p, false),
                Err(_) => (Zeroizing::new(String::new()), true),
            };
        Self {
            profile_name: profile_preferences
                .as_ref()
                .and_then(|_| profile_name.map(str::to_owned)),
            profile_scope: false,
            profile_preferences,
            port: settings.port.to_string(),
            draft: settings.clone(),
            original: settings,
            original_password: password.clone(),
            password,
            password_locked,
            error: None,
        }
    }

    fn parsed(&self) -> Result<ProxySettings, String> {
        let mut s = self.draft.clone();
        s.port = audit::observe(
            audit::observe(
                self.port
                    .trim()
                    .parse()
                    .map_err(|_| "the port must be a number from 1 to 65535".to_string()),
                "proxy",
                "parsed",
                file!(),
                line!(),
            ),
            "proxy",
            "parsed",
            file!(),
            line!(),
        )?;
        audit::observe(s.validate(), "proxy", "parsed", file!(), line!())?;
        audit::observe(Ok(s), "proxy", "parsed", file!(), line!())
    }

    fn dirty(&self) -> bool {
        self.profile_scope
            || self.draft != self.original
            || self.port.trim() != self.original.port.to_string()
            || *self.password != *self.original_password
    }

    pub fn show(&mut self, ctx: &egui::Context, core: &Core) -> ProxyOutcome {
        let t = Tokens::get(ctx);
        let mut outcome = ProxyOutcome::Open;
        let mut open = true;
        crate::dialogs::Dialog::new("Proxy settings")
            .id(egui::Id::NULL.with("proxy-settings"))
            
            .resizable(false)
            .default_width(440.0)
            .open(&mut open)
            .show(ctx, |ui| {
                crate::dialogs::form_width(ui);
                let height = (ui.available_height() - 112.0).max(100.0);
                egui::ScrollArea::vertical().id_salt("proxy-fields").max_height(height)
                    .auto_shrink([false, true]).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.radio(!self.profile_scope, "Use global proxy settings").clicked() {
                        self.profile_scope = false;
                        self.draft = self.original.clone();
                        self.port = self.original.port.to_string();
                    }
                    let available = self.profile_preferences.is_some();
                    let response = ui.add_enabled(available,
                        egui::RadioButton::new(self.profile_scope, "Use profile proxy settings"));
                    if response.clicked() {
                        self.profile_scope = true;
                        let (_, preferences) = self.profile_preferences.as_ref().expect("enabled above");
                        self.draft = preferences.proxy.as_ref().map(profile_to_ui).unwrap_or_default();
                        self.port = self.draft.port.to_string();
                    }
                    response.on_disabled_hover_text("The profile's settings could not be read from the vault.");
                });
                crate::dialogs::description(ui, "Global settings apply to profiles that do not override the proxy configuration.");
                crate::widgets::group_box(ui, "Proxy connection", t.card, |ui| {
                    ui.checkbox(&mut self.draft.use_proxy, "Use proxy");
                    let on = self.draft.use_proxy;
                    egui::Grid::new("proxy-grid").num_columns(2).spacing([16.0, 8.0])
                        .min_col_width(140.0).max_col_width(300.0).show(ui, |ui| {
                        let label = ui.add_enabled(on, egui::Label::new("Proxy type"));
                        ui.add_enabled_ui(on, |ui| {
                            egui::ComboBox::from_id_salt("proxy-type").width(300.0)
                                .selected_text(self.draft.kind.label()).show_ui(ui, |ui| {
                                    for kind in ssh_transport::ProxyKind::ALL {
                                        ui.selectable_value(&mut self.draft.kind, kind, kind.label());
                                    }
                                }).response.labelled_by(label.id);
                        });
                        ui.end_row();
                        let field = |ui: &mut egui::Ui, label: &str, text: &mut String, enabled, password| {
                            let label = ui.add_enabled(on, egui::Label::new(label));
                            let response = ui.add_enabled(enabled, egui::TextEdit::singleline(text)
                                .password(password).desired_width(300.0)).labelled_by(label.id);
                            ui.end_row();
                            response
                        };
                        field(ui, "Server", &mut self.draft.server, on, false);
                        field(ui, "Port", &mut self.port, on, false);
                        field(ui, "Username", &mut self.draft.username, on, false);
                        if self.profile_scope {
                            ui.label("Password");
                            let response = ui.add_enabled(on, crate::buttons::Button::new(crate::icons::KEY, "Use profile password"));
                            if response.clicked() {
                                match audit::observe(self.profile_name.as_deref().ok_or_else(|| "this profile is not stored in the vault yet, so it has no password to copy; it is stored when you log in".to_string())
                                    .and_then(|name| core.set_profile_proxy_password_from_profile(name)), "proxy", "show", file!(), line!()) {
                                    Ok(()) => self.error = Some("Profile password copied to the proxy credential slot.".into()),
                                    Err(error) => self.error = Some(error),
                                }
                            }
                            response.on_hover_text("Copies the encrypted profile SSH password inside the vault; the password is never sent through the protocol.");
                            ui.end_row();
                        } else {
                            let password = field(ui, "Password", &mut self.password, on && !self.password_locked, true);
                            if self.password_locked { password.on_disabled_hover_text("Unlock the vault to set the proxy password; it is stored there."); }
                        }
                    });
                    ui.add_enabled(on, egui::Checkbox::new(&mut self.draft.resolve_locally, "Resolve DNS names locally"));
                });
                ui.add_space(12.0);
                crate::widgets::group_box(ui, "Bypass proxy", t.card, |ui| {
                    ui.add_enabled_ui(self.draft.use_proxy, |ui| {
                        let label = ui.label("Do not use the proxy for these addresses");
                        ui.add(egui::TextEdit::multiline(&mut self.draft.bypass).desired_rows(3)
                            .desired_width(ui.available_width())).labelled_by(label.id);
                        crate::dialogs::description(ui, "Separate entries with semicolons, e.g. 127.0.0.1; 192.168.0.0/16; *.domain");
                    });
                });
                ui.add_space(12.0);
                crate::widgets::group_box(ui, "SSH jump host (optional)", t.card, |ui| {
                    egui::Grid::new("jump-host-fields").num_columns(2).spacing([16.0, 8.0])
                        .min_col_width(140.0).max_col_width(300.0).show(ui, |ui| {
                        let host = ui.label("Host");
                        ui.add(egui::TextEdit::singleline(&mut self.draft.jump_host).desired_width(300.0)).labelled_by(host.id);
                        ui.end_row();
                        let port = ui.label("Port");
                        ui.add(egui::DragValue::new(&mut self.draft.jump_port).range(1..=65535)).labelled_by(port.id);
                        ui.end_row();
                        let user = ui.label("User");
                        ui.add(egui::TextEdit::singleline(&mut self.draft.jump_user).desired_width(300.0)).labelled_by(user.id);
                        ui.end_row();
                    });
                });
                });
                if let Some(e) = &self.error {
                    ui.colored_label(t.danger, e);
                }
                ui.add_space(6.0);
                crate::dialogs::footer(ui, |ui| {
                    if ui.add_enabled(self.dirty(), crate::dialogs::primary(ui, crate::icons::CHECK, "OK").min_size(Vec2::new(86.0, 0.0))).clicked() {
                        match audit::observe(self.save(core), "proxy", "show", file!(), line!()) {
                            Ok(saved) => outcome = saved,
                            Err(e) => self.error = Some(e),
                        }
                    }
                    if ui.add(crate::dialogs::secondary("Cancel").min_size(Vec2::new(86.0, 0.0))).clicked() {
                        outcome = ProxyOutcome::Cancelled;
                    }
                });
            });
        if !open {
            outcome = ProxyOutcome::Cancelled;
        }
        outcome
    }

    fn save(&self, core: &Core) -> Result<ProxyOutcome, String> {
        let settings = audit::observe(self.parsed(), "proxy", "save", file!(), line!())?;
        if self.profile_scope {
            let Some(name) = self.profile_name.as_deref() else {
                return Ok(ProxyOutcome::ProfileEdited(Some(ui_to_profile(&settings))));
            };
            let (revision, mut preferences) = audit::observe(
                self.profile_preferences
                    .clone()
                    .ok_or("profile settings are unavailable"),
                "proxy",
                "save",
                file!(),
                line!(),
            )?;
            preferences.proxy = Some(ui_to_profile(&settings));
            let revision = audit::observe(
                core.save_profile_preferences(name, revision, &preferences),
                "proxy",
                "save",
                file!(),
                line!(),
            )?;
            return Ok(ProxyOutcome::ProfileSaved {
                name: name.to_owned(),
                revision,
                preferences,
            });
        }
        if !self.password_locked && *self.password != *self.original_password {
            audit::observe(
                core.set_proxy_password(&self.password),
                "proxy",
                "save",
                file!(),
                line!(),
            )?;
        }
        core.set_proxy(settings.clone());
        audit::observe(
            Ok(ProxyOutcome::Saved(settings)),
            "proxy",
            "save",
            file!(),
            line!(),
        )
    }
}

fn profile_to_ui(value: &vault_core::ProfileProxySettings) -> ProxySettings {
    ProxySettings {
        use_proxy: value.enabled,
        kind: match value.kind {
            vault_core::ProfileProxyKind::Socks4 => ssh_transport::ProxyKind::Socks4,
            vault_core::ProfileProxyKind::Socks5 => ssh_transport::ProxyKind::Socks5,
            vault_core::ProfileProxyKind::HttpConnect => ssh_transport::ProxyKind::HttpConnect,
        },
        server: value.server.clone(),
        port: value.port,
        username: value.username.clone(),
        resolve_locally: value.resolve_locally,
        bypass: value.bypass.clone(),
        jump_host: value.jump_host.clone(),
        jump_port: value.jump_port,
        jump_user: value.jump_user.clone(),
    }
}

fn ui_to_profile(value: &ProxySettings) -> vault_core::ProfileProxySettings {
    vault_core::ProfileProxySettings {
        enabled: value.use_proxy,
        kind: match value.kind {
            ssh_transport::ProxyKind::Socks4 => vault_core::ProfileProxyKind::Socks4,
            ssh_transport::ProxyKind::Socks5 => vault_core::ProfileProxyKind::Socks5,
            ssh_transport::ProxyKind::HttpConnect => vault_core::ProfileProxyKind::HttpConnect,
        },
        server: value.server.clone(),
        port: value.port,
        username: value.username.clone(),
        resolve_locally: value.resolve_locally,
        bypass: value.bypass.clone(),
        jump_host: value.jump_host.clone(),
        jump_port: value.jump_port,
        jump_user: value.jump_user.clone(),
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
    use std::sync::Arc;

    #[test]
    fn ok_saves_settings_to_core_and_password_to_vault() {
        let dir = tempfile::tempdir().expect("temp");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("rt");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
        core.unlock(b"correct horse").expect("unlock");
        let app_core: Arc<Core> = core.clone();
        let mut harness = Harness::builder().with_size([800.0, 700.0]).build_ui_state(
            move |ui, state: &mut (ProxyDialog, Option<ProxySettings>)| {
                theme::install_fonts(ui.ctx());
                theme::apply(ui.ctx(), ThemeKind::Studio);
                if let ProxyOutcome::Saved(s) = state.0.show(ui.ctx(), &app_core) {
                    state.1 = Some(s);
                }
            },
            (ProxyDialog::open(&core, None, None), None),
        );
        harness.run();
        assert!(
            harness.get_by_label("OK").accesskit_node().is_disabled(),
            "nothing changed yet"
        );
        harness.get_by_label("Use proxy").click();
        harness.run();
        
        harness.get_by_label("OK").click();
        harness.run();
        assert!(harness
            .state()
            .0
            .error
            .as_deref()
            .is_some_and(|e| e.contains("server")));
        {
            let d = &mut harness.state_mut().0;
            d.draft.server = "proxy.example".into();
            d.draft.kind = ssh_transport::ProxyKind::Socks5;
            d.draft.bypass = "bad host".into();
            d.port = "1081".into();
            d.password = Zeroizing::new("pp".into());
        }
        harness.run();
        harness.get_by_label("OK").click();
        harness.run();
        assert!(harness
            .state()
            .0
            .error
            .as_deref()
            .is_some_and(|e| e.contains("bad host")));
        harness.state_mut().0.draft.bypass = "127.0.0.1; *.lan".into();
        harness.run();
        harness.get_by_label("OK").click();
        harness.run();
        let saved = harness.state().1.clone().expect("saved");
        assert_eq!(
            (saved.port, saved.kind),
            (1081, ssh_transport::ProxyKind::Socks5)
        );
        assert_eq!(core.proxy_settings(), saved);
        assert_eq!(core.proxy_password().expect("pw").as_str(), "pp");
        let json = serde_json::to_string(&saved).expect("json");
        assert!(
            !json.contains("pp\""),
            "the password is not in settings: {json}"
        );
    }

    #[test]
    fn profile_proxy_scope_saves_and_reopens_without_changing_global_proxy() {
        let dir = tempfile::tempdir().expect("temp");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("rt");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
        core.unlock(b"correct horse").expect("unlock");
        core.save_profile(
            vault_core::Profile {
                certificate: None,
                name: "proxy-profile".into(),
                host: "example.test".into(),
                port: 22,
                user: "user".into(),
                auth_method: vault_core::AuthMethod::None,
                secret_id: None,
                forwarding: Vec::new(),
                terminal: Default::default(),
            },
            None,
            None,
        )
        .expect("save profile");
        let global_before = core.proxy_settings();
        let mut dialog = ProxyDialog::open(&core, Some("proxy-profile"), None);
        assert!(dialog.profile_preferences.is_some());
        dialog.profile_scope = true;
        dialog.draft = ProxySettings {
            use_proxy: true,
            kind: ssh_transport::ProxyKind::HttpConnect,
            server: "proxy.example.test".into(),
            port: 3128,
            username: "proxy-user".into(),
            resolve_locally: true,
            bypass: "localhost; *.internal".into(),
            jump_host: "jump.example.test".into(),
            jump_port: 2222,
            jump_user: "jump-user".into(),
        };
        dialog.port = "3128".into();
        let ProxyOutcome::ProfileSaved {
            name,
            revision,
            preferences,
        } = dialog.save(&core).expect("save proxy")
        else {
            panic!("expected profile scope save");
        };
        assert_eq!(name, "proxy-profile");
        assert_eq!(revision, 1);
        assert_eq!(core.proxy_settings(), global_before);
        assert_eq!(
            preferences.proxy.as_ref().expect("override").server,
            "proxy.example.test"
        );

        let reopened = ProxyDialog::open(&core, Some("proxy-profile"), None);
        assert_eq!(reopened.profile_preferences.as_ref().unwrap().0, revision);
        assert_eq!(
            profile_to_ui(
                reopened
                    .profile_preferences
                    .as_ref()
                    .unwrap()
                    .1
                    .proxy
                    .as_ref()
                    .unwrap()
            ),
            dialog.draft
        );
    }

    
    
    
    #[test]
    fn profile_proxy_scope_is_open_to_a_profile_not_yet_stored() {
        let dir = tempfile::tempdir().expect("temp");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("rt");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
        core.unlock(b"correct horse").expect("unlock");
        let app_core: Arc<Core> = core.clone();
        let unsaved = vault_core::ProfilePreferences::default();
        let mut harness = Harness::builder().with_size([800.0, 700.0]).build_ui_state(
            move |ui, state: &mut (ProxyDialog, Option<ProxyOutcome>)| {
                theme::install_fonts(ui.ctx());
                theme::apply(ui.ctx(), ThemeKind::Studio);
                match state.0.show(ui.ctx(), &app_core) {
                    ProxyOutcome::Open => {}
                    other => state.1 = Some(other),
                }
            },
            (ProxyDialog::open(&core, None, Some(&unsaved)), None),
        );
        harness.run();
        let scope = harness.get_by_label("Use profile proxy settings");
        assert!(
            !scope.accesskit_node().is_disabled(),
            "profile scope is grey for a new profile"
        );
        scope.click();
        harness.run();
        harness.get_by_label("Use proxy").click();
        harness.run();
        harness.get_by_label("Server").click();
        harness.run();
        harness
            .get_by_label("Server")
            .type_text("proxy.example.test");
        harness.run();
        harness.get_by_label("OK").click();
        harness.run();
        let Some(ProxyOutcome::ProfileEdited(Some(proxy))) = harness.state_mut().1.take() else {
            panic!("expected the proxy handed back to the editor");
        };
        assert!(proxy.enabled);
        assert_eq!(proxy.server, "proxy.example.test");
        assert!(
            core.profiles().expect("profiles").is_empty(),
            "nothing written to the vault"
        );
    }
}

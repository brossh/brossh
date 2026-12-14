use super::*;

impl BrosshApp {
    pub(super) fn editor(&mut self, ui: &mut Ui, t: &Tokens) {
        let body_fill = t.card;
        let border = Stroke::new(1.0, t.card_border);
        let selected = self.tab_strip(ui, t);

        let body_height = (ui.available_height() - LOG_HEIGHT - 6.0 - 10.0).max(120.0);
        let body = Frame::new()
            .fill(body_fill)
            .stroke(border)
            .corner_radius(CornerRadius {
                nw: 0,
                ne: t.radius_sm as u8,
                sw: t.radius_sm as u8,
                se: t.radius_sm as u8,
            })
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), body_height - 20.0));
                ui.set_max_height(body_height - 20.0);


                egui::ScrollArea::vertical()
                    .id_salt("tab-body")
                    .auto_shrink([false, false])
                    .max_height(body_height - 20.0)
                    .show(ui, |ui| {
                        if body_height < 400.0 {
                            let compact_spacing = ui.spacing().item_spacing.y.min(1.0);
                            ui.spacing_mut().item_spacing.y = compact_spacing;
                            ui.spacing_mut().interact_size.y = 24.0;
                            ui.spacing_mut().button_padding.y = 4.0;
                        }
                        self.tab_body(ui, t);
                    });
            });

        let y = body.response.rect.top();
        ui.painter().line_segment(
            [
                Pos2::new(selected.left() + 1.0, y),
                Pos2::new(selected.right() - 1.0, y),
            ],
            Stroke::new(1.5, body_fill),
        );
        ui.add_space(6.0);
        self.log_preview(ui, t);
    }

    fn find_smb_shares_on_network(&mut self) {
        let saved = self.form.original.clone().filter(|_| !self.form.differs_from(&self.baseline));
        let (username, password, workgroup) = match saved.map(|name| self.core.smb_credentials(&name)) {
            Some(Ok(credentials)) => credentials,
            Some(Err(error)) => {
                self.log(LogLevel::Error, format!("SMB credentials: {error}"));
                return;
            }
            None => {
                let smb = &self.form.preferences.smb;
                let username = if smb.use_profile_auth || smb.username.is_empty() {
                    self.form.user.clone()
                } else {
                    smb.username.clone()
                };
                let password = if smb.use_profile_auth { &self.form.password } else { &self.form.smb_password };
                (username, zeroize::Zeroizing::new(password.clone()), smb.workgroup.trim().to_owned())
            }
        };
        self.core.notify(UiEvent::OpenSmbDiscovery { address: String::new(), username, password, workgroup });
    }

    pub(super) fn tab_strip(&mut self, ui: &mut Ui, t: &Tokens) -> Rect {
        let mut selected_rect = Rect::NOTHING;
        egui::ScrollArea::horizontal()
            .id_salt("editor-tab-strip")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 1.0;
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    let galleys = EditorTab::ALL.map(|tab| {
                        ui.painter().layout_no_wrap(
                            tab.label().to_string(),
                            font.clone(),
                            Color32::PLACEHOLDER,
                        )
                    });



                    let gaps = ui.spacing().item_spacing.x * (galleys.len() - 1) as f32;
                    let natural: f32 = galleys
                        .iter()
                        .map(|g| (g.size().x + 18.0).max(44.0))
                        .sum::<f32>()
                        + gaps;
                    let text: f32 = galleys.iter().map(|g| g.size().x).sum();
                    let tight = natural > ui.available_width();
                    let pad = ((ui.available_width() - gaps - text) / galleys.len() as f32)
                        .floor()
                        .clamp(6.0, 18.0);
                    for (tab, galley) in EditorTab::ALL.into_iter().zip(galleys) {
                        let active = tab == self.tab;
                        let width = if tight {
                            galley.size().x + pad
                        } else {
                            (galley.size().x + 18.0).max(44.0)
                        };
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(width, TAB_HEIGHT), Sense::click());

                        let rect = if active {
                            rect
                        } else {
                            rect.with_min_y(rect.top() + 2.0)
                        };
                        let fill = if active {
                            t.card
                        } else if resp.hovered() {
                            t.hover
                        } else {
                            t.tab_strip
                        };
                        let r = t.radius_sm as u8;
                        ui.painter().rect(
                            rect,
                            CornerRadius {
                                nw: r,
                                ne: r,
                                sw: 0,
                                se: 0,
                            },
                            fill,
                            Stroke::new(1.0, if active { t.card_border } else { t.separator }),
                            egui::StrokeKind::Inside,
                        );
                        let color = if active { t.text } else { t.text_dim };
                        ui.painter().galley_with_override_text_color(
                            rect.center() - galley.size() / 2.0,
                            galley,
                            color,
                        );
                        if resp.clicked() {
                            self.tab = tab;
                        }
                        if active {
                            selected_rect = rect;
                        }
                    }
                });
            });
        selected_rect
    }



    pub(super) fn paste_into(&mut self, ctx: &egui::Context, target: login_tab::PasteTarget, text: String) {
        use login_tab::PasteTarget;
        match target {
            PasteTarget::Rdp | PasteTarget::Vnc => {
                self.tab = if target == PasteTarget::Rdp { EditorTab::Rdp } else { EditorTab::Vnc };
                self.pending_tab_paste = Some(zeroize::Zeroizing::new(text));
                ctx.request_repaint();
            }
            PasteTarget::Telnet => {
                let parsed = vault_core::paste_parser::parse_connection(&text);
                self.telnet_dialog = Some(TelnetDialog {
                    host: parsed.host.unwrap_or_default(),
                    port: parsed.port.unwrap_or(23).to_string(),
                });
            }
        }
    }

    pub(super) fn replay_tab_paste(&mut self, ui: &mut Ui) {
        if let Some(text) = self.pending_tab_paste.take() {
            ui.input_mut(|input| input.events.push(egui::Event::Paste(text.to_string())));
        }
    }

    pub(super) fn tab_body(&mut self, ui: &mut Ui, t: &Tokens) {
        match self.tab {
            EditorTab::Login => {
                let keys = self.core.keys();
                if self.form.auth == AuthMethod::PublicKey {
                    match self
                        .form
                        .key_id
                        .as_deref()
                        .and_then(|id| keys.iter().find(|k| k.id == id))
                    {
                        None => {
                            ui.colored_label(t.danger, "Client key is missing on this machine. Choose a key in Client key manager before login.");
                        }
                        Some(key)
                            if self.core.key_is_encrypted(&key.id).unwrap_or(false)
                                && !self.core.key_is_unlocked(&key.id) =>
                        {
                            ui.label(format!(
                                "Client key '{}': locked. Log in will ask for its passphrase.",
                                key.name
                            ));
                        }
                        _ => {}
                    }
                } else if matches!(
                    self.form.auth,
                    AuthMethod::Password | AuthMethod::KeyboardInteractive
                ) {
                    ui.add_visible(
                        !self.form.password_stored && self.form.password.is_empty(),
                        egui::Label::new("SSH password is not stored on this machine; it will be requested at login."),
                    );
                }
                match login_tab::ui(ui, t, &mut self.form, &keys, &self.profiles) {
                    Some(LoginLink::ClientKeyManager) => self.keys_open = true,
                    Some(LoginLink::ProxySettings) => {
                        self.proxy = Some(crate::proxy_ui::ProxyDialog::open(
                            &self.core,
                            self.form.original.as_deref(),
                            Some(&self.form.preferences),
                        ))
                    }
                    Some(LoginLink::HostKeyManager) => self.host_keys_open = true,
                    Some(LoginLink::PasteInto(target, text)) => self.paste_into(ui.ctx(), target, text),
                    None => {}
                }
            }
            EditorTab::C2s => forward_tabs::ui(
                ui,
                t,
                &self.core,
                &mut self.form,
                forward_tabs::Direction::C2s,
            ),
            EditorTab::S2c => forward_tabs::ui(
                ui,
                t,
                &self.core,
                &mut self.form,
                forward_tabs::Direction::S2c,
            ),
            EditorTab::Options => {
                if options_tab::ui(ui, t, &mut self.form, &mut self.settings.restore_sessions) {
                    self.save_settings();
                }
            }
            EditorTab::Terminal => terminal_tab::ui(ui, t, &mut self.form),
            EditorTab::Ssh => crate::ssh_tab::ui(ui, t, &mut self.form),
            EditorTab::Notes => notes_tab::ui(ui, t, &mut self.form),
            EditorTab::About => {
                let before = self.settings.update_feed_url.clone();
                about_tab::ui_with_updates(
                    ui,
                    t,
                    &self.core,
                    &mut self.settings.update_feed_url,
                    &self.update_ui,
                );
                if before != self.settings.update_feed_url {
                    self.save_settings();
                }
            }
            EditorTab::Rdp => {
                self.replay_tab_paste(ui);
                crate::rdp_tab::ui(ui, t, &mut self.form)
            }
            EditorTab::Vnc => {
                self.replay_tab_paste(ui);
                crate::vnc_tab::ui(ui, t, &mut self.form)
            }
            EditorTab::Telnet => crate::telnet_tab::ui(ui, t, &mut self.form),
            EditorTab::Serial => crate::serial_tab::ui(ui, t, &mut self.form),
            EditorTab::Smb => {
                if crate::smb_tab::ui(ui, t, &mut self.form) {
                    self.find_smb_shares_on_network();
                }
            }
            EditorTab::Unlock => {
                if crate::unlock_tab::ui(ui, t, &mut self.form) {
                    self.open_remote_unlock_from_profile();
                }
            }
            EditorTab::Sftp => crate::sftp_tab::ui(ui, t, &self.core, &mut self.form),
        }
    }



}

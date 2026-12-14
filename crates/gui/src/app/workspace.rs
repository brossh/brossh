use super::*;

impl BrosshApp {
    pub(super) fn detach_workspace(&mut self, ctx: &egui::Context, id: egui::ViewportId) {
        let previous = self.workspace_tabs();
        let Some(window) = self.windows.iter_mut().find(|window| window.viewport == id && !window.detached) else { return; };
        window.detached = true;
        self.reconcile_workspace(ctx, &previous);
        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    pub(super) fn attach_workspace(&mut self, ctx: &egui::Context, id: egui::ViewportId) {
        let Some(window) = self.windows.iter_mut().find(|window| window.viewport == id && window.detached) else { return; };
        window.detached = false;
        self.activate_workspace(ctx, Some(id));
        ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }

    pub(super) fn activate_workspace(&mut self, ctx: &egui::Context, target: Option<egui::ViewportId>) {
        if target != self.workspace_active {
            self.workspace_active = target;
            if let Some(window) = target.and_then(|id| self.windows.iter_mut().find(|window| window.viewport == id)) {
                match &mut window.view {
                    SessionView::Telnet(tab) => tab.request_focus(),
                    SessionView::Serial(tab) => tab.request_focus(),
                    _ => {}
                }
            }
            ctx.memory_mut(|memory| {
                if let Some(focused) = memory.focused() {
                    memory.surrender_focus(focused);
                }
            });
        }
    }

    pub(super) fn workspace_tabs(&self) -> Vec<egui::ViewportId> {
        self.windows.iter().filter(|window| !window.detached).map(|window| window.viewport).collect()
    }

    pub(super) fn reconcile_workspace(&mut self, ctx: &egui::Context, previous: &[egui::ViewportId]) {
        let Some(active) = self.workspace_active else { return; };
        let remaining = self.workspace_tabs();
        if remaining.contains(&active) { return; }
        let target = previous.iter().position(|id| *id == active).and_then(|index| {
            previous[index + 1..].iter().chain(previous[..index].iter().rev())
                .find(|id| remaining.contains(id)).copied()
        });
        self.activate_workspace(ctx, target);
    }

    pub(super) fn workspace(&mut self, ui: &mut Ui, t: &Tokens) {
        let tabs = self.workspace_tabs();
        if self.workspace_active.is_some_and(|id| !tabs.contains(&id)) {
            self.activate_workspace(ui.ctx(), None);
        }
        let mut select = None;
        let mut close = None;
        let mut detach = None;
        let mut new_profile = false;
        let close_shortcut = ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, egui::Key::W));
        let ctrl_w = self.workspace_active.is_some()
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::W));
        if close_shortcut || ctrl_w {
            close = self.workspace_active;
        }
        {
            egui::ScrollArea::horizontal()
                .id_salt("workspace-tab-strip")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        let (response, _) = workspace_tab(ui, t, crate::icons::PEN_TO_SQUARE, "Profile editor", "Edit the selected profile", self.workspace_active.is_none(), false);
                        if response.clicked() {
                            select = Some(None);
                        }
                        for window in self.windows.iter().filter(|w| !w.detached) {
                            let active = self.workspace_active == Some(window.viewport);
                            let (response, closed) = ui
                                .push_id(window.viewport, |ui| workspace_tab(ui, t, window.icon(), &window.tab_label(), &window.title(), active, true))
                                .inner;
                            response.context_menu(|ui| {
                                if ui.add(crate::buttons::Button::new(crate::icons::EXTERNAL, "Open in separate window")).clicked() {
                                    detach = Some(window.viewport);
                                    ui.close();
                                }
                            });
                            if closed || response.middle_clicked() {
                                close = Some(window.viewport);
                            } else if response.clicked() {
                                select = Some(Some(window.viewport));
                            }
                        }
                        if ui.add(crate::buttons::Button::icon(crate::icons::PLUS, "New connection"))
                            .on_hover_text("New connection").clicked() {
                            new_profile = true;
                        }
                    });
                });
            ui.add_space(4.0);
        }
        if new_profile {
            self.start_new_profile();
            select = Some(None);
        }
        if let Some(id) = detach {
            self.detach_workspace(ui.ctx(), id);
        }
        if let Some(id) = close {
            self.tab_actions.push((id, WindowAction::Close));
            if self.workspace_active == Some(id) {
                let index = tabs.iter().position(|tab| *tab == id).unwrap_or(0);
                select = Some(tabs.get(index + 1).or_else(|| index.checked_sub(1).and_then(|i| tabs.get(i))).copied());
            }
        }
        if let Some(target) = select {
            self.activate_workspace(ui.ctx(), target);
        }
        let Some(id) = self.workspace_active else {
            self.editor(ui, t);
            return;
        };
        let font = egui::FontId::monospace(self.settings.font_size);
        let Some(window) = self.windows.iter_mut().find(|w| w.viewport == id) else {
            return;
        };
        if matches!(window.view, SessionView::Terminal(_)) && ui.ctx().input(|i| i.viewport().focused == Some(true)) {
            self.active_terminal = Some(id);
        }
        if window.agent_mark.is_some() && crate::session_windows::human_touched(ui.ctx()) {
            window.agent_mark = None;
        }
        let action = Frame::new()
            .fill(t.canvas)
            .inner_margin(Margin::same(4))
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                ui.push_id(id, |ui| window.body(ui, &font)).inner
            })
            .inner;
        if action != WindowAction::None {
            self.tab_actions.push((id, action));
        }
    }
}

fn workspace_tab(ui: &mut Ui, t: &Tokens, icon: &str, label: &str, hover: &str, active: bool, closable: bool) -> (egui::Response, bool) {
    let r = t.radius_sm as u8;
    let mut closed = false;
    let frame = Frame::new()
        .fill(if active { t.card } else { t.tab_strip })
        .stroke(Stroke::new(1.0, t.card_border))
        .corner_radius(CornerRadius { nw: r, ne: r, sw: 0, se: 0 })
        .inner_margin(Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let glyph = ui.add(
                    egui::Label::new(RichText::new(icon).family(egui::FontFamily::Name(crate::icons::FAMILY.into())))
                        .selectable(false)
                        .sense(Sense::click()),
                );
                let text = RichText::new(label);
                let text = if active { text.strong() } else { text };
                let name = ui.add(egui::Label::new(text).selectable(false).sense(Sense::click()));
                if closable
                    && ui
                        .add(crate::buttons::Button::icon(crate::icons::XMARK, "Close tab"))
                        .on_hover_text("Close tab (Ctrl+Shift+W)")
                        .clicked()
                {
                    closed = true;
                }
                glyph.union(name)
            })
            .inner
        });
    (frame.inner.on_hover_text(hover), closed)
}

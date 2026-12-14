use super::*;

impl SftpTab {
    pub fn ui(&mut self, ui: &mut Ui) -> WindowAction {
        // Keep workspace chrome compact; dialog controls use the shared 32 px shell.
        ui.spacing_mut().interact_size.y = 24.0;
        ui.spacing_mut().button_padding.y = 4.0;
        ui.spacing_mut().item_spacing.y = 4.0;
        let t = Tokens::get(ui.ctx());
        self.watch_queue();
        if std::mem::take(&mut lock(&self.shared).local_stale) {
            self.refresh_local();
        }
        if std::mem::take(&mut lock(&self.shared).remote_stale) {
            self.remote_change(|_| async { Ok(()) });
        }
        let jobs = self.queue_jobs();
        self.deferred_transfer_conflicts.retain(|id| jobs.iter().any(|job| job.id == *id && job.state == JobState::TargetExists));
        let mut conflicts = jobs.iter().filter(|job| job.state == JobState::TargetExists && !self.deferred_transfer_conflicts.contains(&job.id));
        let conflict = conflicts.clone().find(|job| Some(job.id) == self.queue_sel)
            .or_else(|| conflicts.next());
        if let Some(job) = conflict {
            self.transfer_conflict_ui(ui.ctx(), &t, job);
        } else {
            self.shortcuts(ui);
        }
        egui::Panel::top("sftp-menu").show(ui, |ui| self.menu_bar(ui));
        if self.protocol == "SMB" {
            egui::Panel::top("smb-toolbar").show(ui, |ui| self.smb_toolbar(ui));
        }
        egui::Panel::top("sftp-views").show(ui, |ui| self.view_bar(ui));
        egui::Panel::bottom("sftp-status").show(ui, |ui| self.status_bar(ui, &t));
        // Keep navigation, file rows and transfer controls usable in a small workspace.
        let queue_max = (ui.available_height() - 220.0)
            .min(ui.available_height() * 0.55)
            .max(96.0);
        egui::Panel::bottom("sftp-transfers")
            .resizable(true)
            .default_size(140.0)
            .min_size(96.0)
            .max_size(queue_max)
            .show(ui, |ui| self.queue_ui(ui, &t));
        egui::CentralPanel::default().show(ui, |ui| match self.view {
            View::Browse => {
                let rect = ui.available_rect_before_wrap();
                let x = rect.left() + rect.width() * self.split;
                let divider = egui::Rect::from_min_max(
                    egui::pos2(x - 3.0, rect.top()),
                    egui::pos2(x + 3.0, rect.bottom()),
                );
                let response = ui.interact(divider, ui.scope_id().with("splitter"), Sense::drag());
                if response.dragged() {
                    if let Some(pos) = response.interact_pointer_pos() {
                        self.set_split((pos.x - rect.left()) / rect.width());
                    }
                }
                response.on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                ui.painter().rect_filled(divider, 0.0, t.accent);
                for (side, pane) in [
                    (
                        Side::Local,
                        egui::Rect::from_min_max(rect.min, egui::pos2(x - 4.0, rect.bottom())),
                    ),
                    (
                        Side::Remote,
                        egui::Rect::from_min_max(egui::pos2(x + 4.0, rect.top()), rect.max),
                    ),
                ] {
                    ui.scope_builder(
                        egui::UiBuilder::new()
                            .id_salt(("pane", side.index()))
                            .max_rect(pane),
                        |ui| self.pane_ui(ui, &t, side),
                    );
                }
            }
            View::Log => self.log_ui(ui, &t),
        });
        let ctx = ui.ctx().clone();
        self.dialog_ui(&ctx, &t);
        std::mem::replace(&mut self.action, WindowAction::None)
    }

    fn transfer_conflict_ui(&mut self, ctx: &egui::Context, t: &Tokens, job: &crate::transfers::Job) {
        self.queue_sel = Some(job.id);
        let id = egui::Id::unique(("sftp-transfer-conflict", self.session_id));
        let first_show = ctx.data_mut(|data| {
            let first = data.get_temp::<u64>(id.with("focused-job")) != Some(job.id);
            data.insert_temp(id.with("focused-job"), job.id);
            first
        });
        let (direction, source, destination) = match job.direction {
            Direction::Upload => ("Upload · Local → Remote", job.local.display().to_string(), job.remote.clone()),
            Direction::Download => ("Download · Remote → Local", job.remote.clone(), job.local.display().to_string()),
        };
        let mut result = None;
        let mut later = false;
        let modal = crate::dialogs::Dialog::new("File already exists").id(id).modal().default_width(500.0)
            .show(ctx, |ui| {
                let width = (ctx.content_rect().width() - 64.0).clamp(240.0, 500.0);
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.add(egui::Label::new(RichText::new(job.destination_name()).strong()).wrap());
                ui.colored_label(t.text_dim, direction);
                egui::Frame::new().fill(t.field).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt(("conflict-paths", job.id))
                        .max_height(100.0).auto_shrink([false, true]).show(ui, |ui| {
                            for (label, path) in [("Source", &source), ("Destination", &destination)] {
                                ui.small(RichText::new(label).color(t.text_dim));
                                ui.add(egui::Label::new(RichText::new(path).monospace()).selectable(true).wrap());
                            }
                        });
                });
                ui.add_space(6.0);
                let keep = ui.add_sized([width, crate::dialogs::CONTROL_HEIGHT], crate::buttons::Button::new(crate::icons::COPY, RichText::new("Keep both").color(t.primary_text)).icon_color(t.primary_text).fill(t.primary_bg));
                if first_show || ctx.memory(|memory| memory.focused().is_none()) {
                    keep.request_focus();
                }
                if keep.clicked() {
                    result = Some(self.queue.rename_with_timestamp(job.id));
                }
                ui.small(RichText::new("Save a copy with date and time added automatically.").color(t.text_dim));
                ui.add_space(4.0);
                if ui.add_sized([width, crate::dialogs::CONTROL_HEIGHT], crate::buttons::Button::new(crate::icons::SHIELD, RichText::new("Replace file").color(t.danger)).icon_color(t.danger)).clicked()
                {
                    result = Some(self.queue.start(job.id));
                }
                ui.small(RichText::new("Overwrite the existing destination file.").color(t.text_dim));
                ui.add_space(4.0);
                if ui.add_sized([width, crate::dialogs::CONTROL_HEIGHT], crate::buttons::Button::new(crate::icons::XMARK, "Skip file")).clicked() {
                    result = Some(self.queue.remove(job.id));
                }
                ui.small(RichText::new("Leave the existing file unchanged and skip this transfer.").color(t.text_dim));
                ui.add_space(6.0);
                ui.separator();
                ui.horizontal(|ui| {
                    later = ui.add(crate::buttons::Button::new(crate::icons::CLOCK, "Decide later")).on_hover_text("Leave transfers waiting; reopen this dialog from the queue.").clicked();
                    ui.small(RichText::new("This choice applies to this file only.").color(t.text_dim));
                });
            });
        if later || modal.should_close() {
            // Defer this batch only; new transfers must still offer a choice.
            self.deferred_transfer_conflicts.extend(self.queue_jobs().iter()
                .filter(|job| job.state == JobState::TargetExists).map(|job| job.id));
        }
        if let Some(Err(error)) = result {
            self.note(format!("Could not resolve transfer conflict: {error}"));
        }
    }

    pub(super) fn shortcuts(&mut self, ui: &mut Ui) {
        use egui::{Key, KeyboardShortcut, Modifiers};
        let cs = Modifiers::CTRL | Modifiers::SHIFT;
        let typing = ui.memory(|m| m.focused().is_some());
        let hit = |m: Modifiers, k: Key| {
            ui.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(m, k)))
        };
        if hit(cs, Key::S) {
            self.action = WindowAction::NewSftp;
        }
        if hit(cs, Key::E) {
            self.action = WindowAction::NewTerminal;
        }
        if hit(cs, Key::D) {
            self.action = WindowAction::NewRemoteDesktop;
        }
        if hit(Modifiers::NONE, Key::F5) {
            self.refresh(Side::Remote);
        }
        if self.listing_stoppable() && hit(Modifiers::NONE, Key::Escape) {
            self.stop_listing();
        }
        if hit(Modifiers::CTRL, Key::T) {
            self.transfer_selected(Side::Remote);
        }
        if hit(Modifiers::CTRL, Key::Q) {
            self.enqueue_paused[1] = !self.enqueue_paused[1];
        }
        if typing {
            return;
        }
        if self.active == Side::Remote && hit(Modifiers::CTRL, Key::O) {
            self.open_remote(false, false);
        }
        if self.active == Side::Remote && hit(Modifiers::NONE, Key::F3) {
            self.open_remote(true, false);
        }
        if self.active == Side::Remote {


            let (mut cut, mut copy, mut paste) = (false, false, false);
            ui.input_mut(|i| {
                i.events.retain(|e| match e {
                    egui::Event::Cut => !std::mem::replace(&mut cut, true),
                    egui::Event::Copy => !std::mem::replace(&mut copy, true),
                    egui::Event::Paste(_) => !std::mem::replace(&mut paste, true),
                    _ => true,
                })
            });
            if cut || hit(Modifiers::CTRL, Key::X) {
                self.clip_selected(self.active, true);
            }
            if copy || hit(Modifiers::CTRL, Key::C) {
                self.clip_selected(self.active, false);
            }
            if paste || hit(Modifiers::CTRL, Key::V) {
                self.paste(self.active);
            }
        }
        if hit(Modifiers::NONE, Key::Backspace) {
            self.up(self.active);
        }
        if hit(Modifiers::NONE, Key::Delete) {
            self.erase_dialog(self.active);
        }
        if hit(Modifiers::CTRL, Key::N) {
            self.rename_dialog(self.active);
        }
    }

    pub(super) fn menu_bar(&mut self, ui: &mut Ui) {
        let has_client = lock(&self.shared).client.is_some();
        let local_sel = self.selected_row(Side::Local);
        let remote_sel = self.selected_row(Side::Remote);
        egui::MenuBar::new().ui(ui, |ui| {
            crate::buttons::Button::icon(crate::icons::TABLE_COLUMNS, "Window").menu(ui,|ui| {
                let item = |ui: &mut Ui, icon: &str, text: &str, sc: &str| {
                    ui.add(crate::buttons::Button::new(icon, text).shortcut_text(sc)).clicked()
                };
                if item(ui, crate::icons::FOLDER_OPEN, "New SFTP window", "Ctrl+Shift+S") {
                    self.action = WindowAction::NewSftp;
                    ui.close();
                }
                if item(ui, crate::icons::TERMINAL, "New terminal window", "Ctrl+Shift+E") {
                    self.action = WindowAction::NewTerminal;
                    ui.close();
                }
                if item(ui, crate::icons::DISPLAY, "New Remote Desktop", "Ctrl+Shift+D") {
                    self.action = WindowAction::NewRemoteDesktop;
                    ui.close();
                }
                ui.add_enabled(
                    false,
                    crate::buttons::Button::new(crate::icons::GEAR, "SSH Server Control Panel").shortcut_text("Ctrl+Shift+A"),
                )
                .on_disabled_hover_text(
                    "BroSSH does not manage SSH servers; there is no server control panel.",
                );
                ui.separator();
                for (v, text) in [
                    (View::Browse, "Browse"),
                    (View::Log, "Log"),
                ] {
                    if ui
                        .add(crate::buttons::Button::new(if v == View::Browse { crate::icons::FOLDER_OPEN } else { crate::icons::FILE_LINES }, text).selected(self.view == v))
                        .clicked()
                    {
                        self.view = v;
                        ui.close();
                    }
                }
                ui.separator();
                if ui.add(crate::dialogs::secondary("Close")).clicked() {
                    self.action = WindowAction::Close;
                    ui.close();
                }
            });

            crate::buttons::Button::icon(crate::icons::FOLDER_OPEN, "Local").menu(ui,|ui| {
                let sel = local_sel.is_some();
                if ui
                    .add_enabled(sel, crate::buttons::Button::new(crate::icons::TRASH, "Erase").shortcut_text("Del"))
                    .clicked()
                {
                    self.erase_dialog(Side::Local);
                    ui.close();
                }
                if ui
                    .add_enabled(sel, crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Rename").shortcut_text("Ctrl+N"))
                    .clicked()
                {
                    self.rename_dialog(Side::Local);
                    ui.close();
                }
                if ui
                    .add_enabled(has_client, crate::buttons::Button::new(crate::icons::ARROWS, "Mirror to remote..."))
                    .clicked()
                {
                    self.mirror_dialog(TransferDirection::Upload);
                    ui.close();
                }
                ui.separator();
                if ui
                    .add_enabled(
                        local_sel.as_ref().is_some_and(|r| !r.is_dir),
                        crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Open with..."),
                    )
                    .clicked()
                {
                    self.open_local_with();
                    ui.close();
                }
                if ui
                    .add(crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Open folder in file manager").shortcut_text("Alt+E"))
                    .clicked()
                {
                    let path = self.local_dir.clone();
                    self.open_local_path(&path);
                    ui.close();
                }
                ui.separator();
                let clip_ok = self.clip.is_some();
                for (icon, text, sc, on) in [
                    (crate::icons::CUT, "Cut", "Ctrl+X", sel),
                    (crate::icons::COPY, "Copy", "Ctrl+C", sel),
                    (crate::icons::PASTE, "Paste", "Ctrl+V", clip_ok),
                ] {
                    if ui
                        .add_enabled(on, crate::buttons::Button::new(icon, text).shortcut_text(sc))
                        .clicked()
                    {
                        match text {
                            "Cut" => self.clip_selected(Side::Local, true),
                            "Copy" => self.clip_selected(Side::Local, false),
                            _ => self.paste(Side::Local),
                        }
                        ui.close();
                    }
                }
                ui.separator();
                if ui.add(crate::buttons::Button::new(crate::icons::FOLDER_PLUS, "Create folder")).clicked() {
                    self.dialog = Some(Dialog::NewFolder {
                        side: Side::Local,
                        name: String::new(),
                    });
                    ui.close();
                }
                if ui.add(crate::buttons::Button::new(crate::icons::FILE_PLUS, "Create file")).clicked() {
                    self.dialog = Some(Dialog::NewFile {
                        side: Side::Local,
                        name: String::new(),
                    });
                    ui.close();
                }
                if ui.add(crate::buttons::Button::new(crate::icons::LINK, "Create link...")).clicked() {
                    self.create_link_dialog(Side::Local, local_sel.as_ref());
                    ui.close();
                }
            });
            crate::buttons::Button::icon(crate::icons::HARD_DRIVE, "Remote").menu(ui,|ui| {


                let max_h = (ui.ctx().content_rect().height() - 40.0).max(120.0);
                egui::ScrollArea::vertical()
                    .max_height(max_h)
                    .show(ui, |ui| {
                        let sel = remote_sel.is_some();
                        let file_sel = remote_sel.as_ref().is_some_and(|r| !r.is_dir);
                        if ui
                            .add_enabled(
                                has_client,
                                crate::buttons::Button::new(crate::icons::ARROW_UP, "Up").shortcut_text("Backspace"),
                            )
                            .clicked()
                        {
                            self.up(Side::Remote);
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                self.listing_stoppable(),
                                crate::buttons::Button::new(crate::icons::STOP, "Stop").shortcut_text("Esc"),
                            )
                            .on_disabled_hover_text("Nothing is being listed.")
                            .clicked()
                        {
                            self.stop_listing();
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                has_client,
                                crate::buttons::Button::new(crate::icons::ROTATE, "Refresh").shortcut_text("F5"),
                            )
                            .clicked()
                        {
                            self.refresh(Side::Remote);
                            ui.close();
                        }
                        if ui
                            .add_enabled(has_client, crate::buttons::Button::new(crate::icons::HOUSE, "Home"))
                            .clicked()
                        {
                            self.home(Side::Remote);
                            ui.close();
                        }
                        ui.separator();
                        ui.checkbox(&mut self.auto_refresh, "Auto refresh");
                        let mut cache = self.cache_folders;
                        if ui.checkbox(&mut cache, "Cache folders").changed() {
                            self.set_cache_folders(cache);
                        }
                        let cached = !lock(&self.shared).cache.is_empty();
                        if ui
                            .add_enabled(cached, crate::buttons::Button::new(crate::icons::TRASH, "Clear folders cache"))
                            .clicked()
                        {
                            lock(&self.shared).cache.clear();
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                !self.panes[1].recent.is_empty(),
                                crate::buttons::Button::new(crate::icons::TRASH, "Clear recent folder history"),
                            )
                            .clicked()
                        {
                            self.panes[1].recent.clear();
                            ui.close();
                        }
                        ui.separator();
                        if ui
                            .add_enabled(
                                file_sel && has_client,
                                crate::buttons::Button::new(crate::icons::DOWNLOAD, "Download").shortcut_text("Ctrl+T"),
                            )
                            .clicked()
                        {
                            self.transfer_selected(Side::Remote);
                            ui.close();
                        }
                        if ui
                            .add(crate::buttons::Button::new(crate::icons::PAUSE, "Toggle Enqueue paused").shortcut_text("Ctrl+Q"))
                            .clicked()
                        {
                            self.enqueue_paused[1] = !self.enqueue_paused[1];
                            ui.close();
                        }
                        crate::buttons::Button::new(crate::icons::FILE, "Transfer mode for new downloads").menu(ui,|ui| {
                            let _ = ui.add(crate::buttons::Button::selectable(true, crate::icons::FILE, "Binary"));
                        });
                        crate::buttons::Button::new(crate::icons::FILE_SHIELD, "If new download target file exists").menu(ui,|ui| {
                            for p in IfExists::ALL {
                                if ui
                                    .add(crate::buttons::Button::selectable(
                                        self.if_exists[1] == p, p.icon(),
                                        p.label(),
                                    ))
                                    .clicked()
                                {
                                    self.if_exists[1] = p;
                                    ui.close();
                                }
                            }
                        });
                        ui.separator();
                        for (text, sc, edit) in [("Open", "Ctrl+O", false), ("Edit", "F3", true)] {
                            if ui
                                .add_enabled(
                                    file_sel && has_client,
                                    crate::buttons::Button::new(if edit { crate::icons::PEN_TO_SQUARE } else { crate::icons::FOLDER_OPEN }, text).shortcut_text(sc),
                                )
                                .clicked()
                            {
                                self.open_remote(edit, false);
                                ui.close();
                            }
                        }
                        if ui
                            .add_enabled(file_sel && has_client, crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Edit with..."))
                            .on_hover_text("Choose the application (desktop portal).")
                            .clicked()
                        {
                            self.open_remote(true, true);
                            ui.close();
                        }
                        if ui
                            .add_enabled(sel && has_client, crate::buttons::Button::new(crate::icons::ARROWS, "Move to..."))
                            .clicked()
                        {
                            self.move_dialog();
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                sel && has_client,
                                crate::buttons::Button::new(crate::icons::TRASH, "Erase").shortcut_text("Del"),
                            )
                            .clicked()
                        {
                            self.erase_dialog(Side::Remote);
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                sel && has_client,
                                crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Rename").shortcut_text("Ctrl+N"),
                            )
                            .clicked()
                        {
                            self.rename_dialog(Side::Remote);
                            ui.close();
                        }
                        if ui
                            .add_enabled(has_client, crate::buttons::Button::new(crate::icons::ARROWS, "Mirror to local..."))
                            .clicked()
                        {
                            self.mirror_dialog(TransferDirection::Download);
                            ui.close();
                        }
                        if ui
                            .add_enabled(file_sel && has_client, crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Open with..."))
                            .on_hover_text("Choose the application (desktop portal).")
                            .clicked()
                        {
                            self.open_remote(false, true);
                            ui.close();
                        }
                        ui.separator();
                        let clip_ok = has_client && self.clip.is_some();
                        for (icon, text, sc, on) in [
                            (crate::icons::CUT, "Cut", "Ctrl+X", sel && has_client),
                            (crate::icons::COPY, "Copy", "Ctrl+C", file_sel && has_client),
                            (crate::icons::PASTE, "Paste", "Ctrl+V", clip_ok),
                        ] {
                            if ui
                                .add_enabled(on, crate::buttons::Button::new(icon, text).shortcut_text(sc))
                                .clicked()
                            {
                                match text {
                                    "Cut" => self.clip_selected(Side::Remote, true),
                                    "Copy" => self.clip_selected(Side::Remote, false),
                                    _ => self.paste(Side::Remote),
                                }
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui
                            .add_enabled(has_client, crate::buttons::Button::new(crate::icons::FOLDER_PLUS, "Create folder"))
                            .clicked()
                        {
                            self.dialog = Some(Dialog::NewFolder {
                                side: Side::Remote,
                                name: String::new(),
                            });
                            ui.close();
                        }
                        if ui
                            .add_enabled(has_client, crate::buttons::Button::new(crate::icons::FILE_PLUS, "Create file"))
                            .clicked()
                        {
                            self.dialog = Some(Dialog::NewFile {
                                side: Side::Remote,
                                name: String::new(),
                            });
                            ui.close();
                        }
                        if ui
                            .add_enabled(has_client, crate::buttons::Button::new(crate::icons::LINK, "Create link..."))
                            .clicked()
                        {
                            self.create_link_dialog(Side::Remote, remote_sel.as_ref());
                            ui.close();
                        }
                    });
            });

            crate::buttons::Button::icon(crate::icons::LIST, "Queue").menu(ui,|ui| self.queue_menu(ui));

            crate::buttons::Button::icon(crate::icons::FILE_LINES, "Log").menu(ui,|ui| {
                if ui.add(crate::buttons::Button::new(crate::icons::FILE_LINES, "Show log")).clicked() {
                    self.view = View::Log;
                    ui.close();
                }
                if ui
                    .add_enabled(!self.log.is_empty(), crate::buttons::Button::new(crate::icons::TRASH, "Clear log"))
                    .clicked()
                {
                    self.log.clear();
                    ui.close();
                }
            });
        });
    }

    pub(super) fn queue_jobs(&self) -> Vec<crate::transfers::Job> {
        self.queue.jobs().into_iter().filter(|j| j.session_id == self.session_id).collect()
    }

    fn pause_queue(&self) {
        for job in self.queue_jobs().iter().filter(|j| matches!(j.state, JobState::Queued | JobState::Running)) {
            let _ = self.queue.pause(job.id);
        }
    }

    fn resume_queue(&self) {
        for job in self.queue_jobs().iter().filter(|j| j.state == JobState::Paused) {
            let _ = self.queue.start(job.id);
        }
    }

    fn clear_finished_queue(&self) {
        for job in self.queue_jobs().iter().filter(|j| j.state.finished()) {
            let _ = self.queue.remove(job.id);
        }
    }

    pub(super) fn queue_menu(&mut self, ui: &mut Ui) {
        let jobs = self.queue_jobs();
        let selected = jobs.iter().find(|j| Some(j.id) == self.queue_sel);
        if ui.add(crate::buttons::Button::new(crate::icons::LIST, "Show transfers")).clicked() {
            self.view = View::Browse;
            ui.close();
        }
        crate::buttons::Button::new(crate::icons::TRASH, "Remove").menu(ui,|ui| {
            if ui.add_enabled(selected.is_some(), crate::buttons::Button::new(crate::icons::CHECK, "Selected")).clicked() {
                if let Some(job) = selected { let _ = self.queue.remove(job.id); }
                ui.close();
            }
            if ui.add_enabled(jobs.iter().any(|j| j.state.finished()), crate::buttons::Button::new(crate::icons::TRASH, "Finished")).clicked() {
                self.clear_finished_queue();
                ui.close();
            }
        });
        if ui.add_enabled(jobs.iter().any(|j| matches!(j.state, JobState::Queued | JobState::Running)), crate::buttons::Button::new(crate::icons::PAUSE, "Pause all transfers")).clicked() {
            self.pause_queue();
            ui.close();
        }
        if ui.add_enabled(jobs.iter().any(|j| j.state == JobState::Paused), crate::buttons::Button::new(crate::icons::PLAY, "Resume all paused")).clicked() {
            self.resume_queue();
            ui.close();
        }
        crate::buttons::Button::new(crate::icons::ARROWS, "Move selected").menu(ui,|ui| {
            for (text, delta) in [("Up", -1), ("Down", 1)] {
                if ui.add_enabled(selected.is_some(), crate::buttons::Button::new(if delta < 0 { crate::icons::ARROW_UP } else { crate::icons::ARROW_DOWN }, text)).clicked() {
                    if let Some(job) = selected { let _ = self.queue.shift(job.id, delta); }
                    ui.close();
                }
            }
        }).response.on_hover_text("Change order within the selected transfer's direction.");
        crate::buttons::Button::new(crate::icons::FILE_SHIELD, "File exist rules for selected").menu(ui,|ui| {
            for policy in IfExists::ALL {
                if ui.add_enabled(selected.is_some_and(|j| j.state != JobState::Running), crate::buttons::Button::new(policy.icon(), policy.label())).clicked() {
                    if let Some(job) = selected { let _ = self.queue.set_if_exists(job.id, policy); }
                    ui.close();
                }
            }
        });
        ui.checkbox(&mut self.follow, "Follow active transfer");
    }

    pub(super) fn view_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for (v, text) in [
                (View::Browse, "Browse"),
                (View::Log, "Log"),
            ] {
                if ui
                    .add(crate::buttons::Button::icon(if v == View::Browse { crate::icons::FOLDER_OPEN } else { crate::icons::FILE_LINES }, text).selected(self.view == v))
                    .clicked()
                {
                    self.view = v;
                }
            }
        });
    }

    fn smb_toolbar(&mut self, ui: &mut Ui) {
        let ready = lock(&self.shared).client.is_some();
        ui.horizontal(|ui| {
            let button = |ui: &mut Ui, icon, hint, enabled| {
                crate::theme::icon_button(ui, icon, hint, hint, enabled).clicked()
            };
            if button(ui, crate::icons::ROTATE, "Refresh", ready) { self.refresh(Side::Remote); }
            if button(ui, crate::icons::ARROW_UP, "Up one folder", ready) { self.up(Side::Remote); }
            if button(ui, crate::icons::FOLDER_PLUS, "New folder", ready) {
                self.dialog = Some(Dialog::NewFolder { side: Side::Remote, name: String::new() });
            }
            if button(ui, crate::icons::DOWNLOAD, "Download selected file or folder", ready && self.selected_row(Side::Remote).is_some()) {
                self.transfer_selected(Side::Remote);
            }
            if button(ui, crate::icons::UPLOAD, "Upload selected file", ready && self.selected_row(Side::Local).is_some_and(|row| !row.is_dir)) {
                self.transfer_selected(Side::Local);
            }
            if button(ui, crate::icons::PLUG, "Map share", self.smb_discovery.is_some()) {
                #[cfg(all(feature = "smb", target_os = "linux"))]
                if let (Some((server, share)), Some(crate::core::UiEvent::OpenSmbDiscovery { username, password, workgroup, .. })) =
                    (self.title.strip_prefix("smb://").and_then(|title| title.split_once('/')), &self.smb_discovery)
                {
                    let (server, share, username, password, workgroup) = (server.to_owned(), share.to_owned(), username.clone(), password.clone(), workgroup.clone());
                    let core = self.core.clone();
                    self.rt.spawn(async move {
                        let result = crate::smb_fuse::mount(server, share, username, password, workgroup).await;
                        let (text, error) = match result {
                            Ok(path) => (format!("Mounted share at {}", path.display()), false),
                            Err(error) => (format!("Could not mount share: {error}"), true),
                        };
                        core.notify(crate::core::UiEvent::Notice { text, error });
                    });
                }
                #[cfg(not(all(feature = "smb", target_os = "linux")))]
                self.core.notify(crate::core::UiEvent::Notice { text: "SMB mounting is unavailable on this platform".into(), error: true });
            }
            if button(ui, crate::icons::MAGNIFYING_GLASS, "Find shares on network…", self.smb_discovery.is_some()) {
                if let Some(event) = &self.smb_discovery { self.core.notify(event.clone()); }
            }
        });
    }

    pub(super) fn status_bar(&mut self, ui: &mut Ui, t: &Tokens) {

        if self.view != View::Browse {
            ui.label("");
            return;
        }
        let side = self.active;
        let text = match self.selected_row(side) {
            Some(r) => {
                let what = if r.is_dir {
                    "1 folder".to_string()
                } else {
                    format!("1 file ({} bytes)", group_digits(r.size))
                };
                format!(
                    "{} selection: {what}",
                    if side == Side::Local {
                        "Local"
                    } else {
                        "Remote"
                    }
                )
            }
            None => String::new(),
        };
        ui.horizontal(|ui| {
            if self.protocol == "SMB" {
                let shared = lock(&self.shared);
                let state = if shared.loading { "Connecting…" } else if shared.client.is_some() { "Connected" } else { "Disconnected" };
                ui.label(RichText::new(state).color(t.text_dim));
                ui.separator();
            }
            ui.label(RichText::new(text).color(t.text_dim));
        });
    }

    pub(super) fn pane_ui(&mut self, ui: &mut Ui, t: &Tokens, side: Side) {


        let column = ui.max_rect();
        ui.set_clip_rect(column.intersect(ui.clip_rect()));
        let i = side.index();
        let (loading, error, has_client, remote_dir) = {
            let s = lock(&self.shared);
            (
                s.loading,
                s.error.clone(),
                s.client.is_some(),
                s.remote_dir.clone(),
            )
        };
        let ready = side == Side::Local || has_client;

        let heading_id = ui
            .horizontal(|ui| {
                let heading = if side == Side::Local {
                    "Local files"
                } else {
                    "Remote files"
                };
                let heading_id = ui
                    .label(
                        RichText::new(heading)
                            .font(crate::theme::semibold(15.0))
                            .color(t.accent),
                    )
                    .id;
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let w = (ui.available_width() * 0.45).clamp(80.0, 200.0);
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut self.panes[i].filter).desired_width(w),
                    );
                    let label = ui.label("Filter:");
                    r.labelled_by(label.id);
                });
                heading_id
            })
            .inner;

        let mut nav: Option<&str> = None;
        let mut go_path: Option<String> = None;
        let stoppable = side == Side::Remote && self.listing_stoppable();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let b = |ui: &mut Ui, icon: &str, enabled: bool, hint: &str| {
                crate::theme::icon_button(ui, icon, hint, hint, enabled).clicked()
            };
            if b(ui, crate::icons::CHEVRON_LEFT, ready && !self.panes[i].back.is_empty(), "Back") {
                nav = Some("back");
            }
            if b(
                ui,
                crate::icons::CHEVRON_RIGHT,
                ready && !self.panes[i].forward.is_empty(),
                "Forward",
            ) {
                nav = Some("forward");
            }
            if b(ui, crate::icons::ARROW_UP, ready, "Up one folder") {
                nav = Some("up");
            }
            if b(ui, crate::icons::STOP, stoppable, "Stop listing (Esc)") {
                nav = Some("stop");
            }
            if b(ui, crate::icons::ROTATE, ready, "Refresh") {
                nav = Some("refresh");
            }
            if b(ui, crate::icons::HOUSE, ready, "Home folder") {
                nav = Some("home");
            }
            if b(ui, crate::icons::FOLDER_PLUS, ready, "Create folder") {
                nav = Some("mkdir");
            }
            {
                let eye = if self.show_hidden { crate::icons::EYE } else { crate::icons::EYE_SLASH };
                if ui.add(crate::buttons::Button::icon(eye, "Show hidden files").selected(self.show_hidden)
                    .hint(if self.show_hidden { "Hide dot-files" } else { "Show dot-files" }))
                    .clicked()
                {
                    self.show_hidden = !self.show_hidden;
                }
            }
            {
                if ui.add_enabled(has_client, crate::buttons::Button::icon(crate::icons::LAYER_GROUP, "Compare directories").selected(self.compare)
                    .hint(if self.compare { "Stop comparing directories" } else { "Compare local and remote directories" }))
                    .clicked()
                {
                    self.compare = !self.compare;
                }
            }
            if side == Side::Remote && loading {
                ui.spinner();
            }
        });
        ui.horizontal(|ui| {
            let pane = &mut self.panes[i];
            let recent = pane.recent.clone();
            let button_w = 26.0;
            if side == Side::Remote && self.protocol == "SMB" {
                ui.label(&self.title).on_hover_text("SMB share");
            }
            let path_w = (ui.available_width() - button_w - ui.spacing().item_spacing.x).max(60.0);
            let r = ui
                .add_sized(
                    [path_w, ui.spacing().interact_size.y],
                    egui::TextEdit::singleline(&mut pane.path_input),
                )
                .labelled_by(heading_id);
            if r.lost_focus() && ui.input(|inp| inp.key_pressed(egui::Key::Enter)) {
                go_path = Some(pane.path_input.trim().to_string());
            }
            crate::buttons::Button::icon(crate::icons::CHEVRON_DOWN, "Recent folders").menu(ui, |ui| {
                if recent.is_empty() {
                    ui.label("No recent folders");
                }
                for d in recent {
                    if ui.selectable_label(false, &d).clicked() {
                        go_path = Some(d);
                        ui.close();
                    }
                }
            })
            .response
            .on_hover_text("Recent folders");
        });
        if side == Side::Remote
            && !self.panes[1].path_input.is_empty()
            && ui.memory(|m| m.focused().is_none())
            && self.panes[1].path_input != remote_dir
        {
            self.panes[1].path_input = remote_dir.clone();
        }
        if side == Side::Remote && self.panes[1].path_input.is_empty() {
            self.panes[1].path_input = remote_dir.clone();
        }
        if side == Side::Remote
            && !remote_dir.is_empty()
            && self.panes[1].recent.first() != Some(&remote_dir)
        {
            self.panes[1].remember(&remote_dir);
        }
        let err = match side {
            Side::Local => self.local_error.clone(),
            Side::Remote => error,
        };
        if let Some(e) = err {
            ui.colored_label(t.danger, e);
        }
        if let Some(cmp) = self.comparison() {
            ui.horizontal(|ui| {
                ui.colored_label(t.warning, format!("Compare: {}", cmp.summary()));
                if ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Clear")).clicked() {
                    self.compare = false;
                }
            });
        }
        if side == Side::Remote {
            for (remote, local, stale) in self.core.recovered_edits(self.session_id) {
                ui.label(format!("Working copy: {remote} — {}", local.display()));
                if stale {
                    ui.colored_label(t.danger, "remote changed since the copy was taken");
                }
                ui.horizontal(|ui| {
                    if !stale && ui.add(crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Reopen edit")).clicked() {
                        let (core, session, local) =
                            (self.core.clone(), self.session_id, local.clone());
                        self.rt.spawn(async move {
                            if let Err(e) = audit::observe(
                                core.reopen_edit(session, &local).await,
                                "sftp",
                                "pane_ui",
                                file!(),
                                line!(),
                            ) {
                                core.error(e);
                            }
                        });
                    }
                    for (label, upload) in [("Upload copy", true), ("Discard copy", false)] {
                        if ui.add(crate::buttons::Button::new(if upload { crate::icons::UPLOAD } else { crate::icons::TRASH }, label)).clicked() {
                            let (core, local, session) =
                                (self.core.clone(), local.clone(), self.session_id);
                            self.rt.spawn(async move {
                                if let Err(e) = audit::observe(
                                    core.resolve_edit(session, &local, upload).await,
                                    "sftp",
                                    "pane_ui",
                                    file!(),
                                    line!(),
                                ) {
                                    core.error(e);
                                }
                            });
                        }
                    }
                });
            }
        }

        let rows = self.rows(side);
        let can_modify_permissions = self.can_change_permissions(side);
        let can_paste = self.clip.as_ref().is_some_and(|clip| clip.side == side);
        let mut clicked: Option<String> = None;
        let mut double: Option<Row> = None;
        let mut sort_click: Option<SortKey> = None;
        let mut context: Option<(&'static str, Row)> = None;
        let mut drop_folder = None;
        let mut observed_widths = [0_u16; 4];
        let selected = self.panes[i].selected.clone();
        let sort = self.panes[i].sort;
        let bottom_h = crate::buttons::HEIGHT * 2.0 + ui.spacing().item_spacing.y * 3.0;
        let table_h = (ui.available_height() - bottom_h).max(24.0);
        let list_rect = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), table_h));
        // Register behind the rows so a row's context menu keeps its own target.
        let background = ui.interact(list_rect, ui.make_persistent_id(("file-list-background", i)), Sense::click());
        let drag_ctx = ui.ctx().clone();
        ui.push_id(("table", i), |ui| {
            ui.set_height(table_h);

            ui.style_mut().interaction.selectable_labels = false;
            TableBuilder::new(ui)
                .id_salt(("files", i))
                .striped(true)
                .resizable(true)
                .sense(Sense::click_and_drag())
                .min_scrolled_height(0.0)
                .max_scroll_height(table_h)
                .column(if self.file_column_widths[i * 4] == 0 {
                    Column::remainder().at_least(120.0).clip(true)
                } else {
                    Column::initial(self.file_column_widths[i * 4] as f32)
                        .at_least(120.0)
                        .clip(true)
                })
                .column(
                    Column::initial(self.file_column_widths[i * 4 + 1].max(40) as f32)
                        .at_least(40.0),
                )
                .column(
                    Column::initial(self.file_column_widths[i * 4 + 2].max(40) as f32)
                        .at_least(40.0)
                        .clip(true),
                )
                .column(
                    Column::initial(self.file_column_widths[i * 4 + 3].max(60) as f32)
                        .at_least(60.0)
                        .clip(true),
                )
                .header(20.0, |mut h| {
                    for (key, text) in [
                        (SortKey::Name, "Name"),
                        (SortKey::Size, "Size"),
                        (SortKey::Type, "Type"),
                        (SortKey::Modified, "Date Modified"),
                    ] {
                        h.col(|ui| {
                            observed_widths[match key {
                                SortKey::Name => 0,
                                SortKey::Size => 1,
                                SortKey::Type => 2,
                                SortKey::Modified => 3,
                            }] = ui.max_rect().width().round().clamp(0.0, u16::MAX as f32) as u16;

                            let layout = if key == SortKey::Size {
                                Layout::right_to_left(Align::Center)
                            } else {
                                Layout::left_to_right(Align::Center)
                            };
                            ui.with_layout(layout, |ui| {
                                let mark = if sort.0 == key {
                                    if sort.1 {
                                        " ^"
                                    } else {
                                        " v"
                                    }
                                } else {
                                    ""
                                };
                                if ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(format!("{text}{mark}")).strong(),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .clicked()
                                {
                                    sort_click = Some(key);
                                }
                            });
                        });
                    }
                })
                .body(|body| {
                    body.rows(18.0, rows.len(), |mut row| {
                        let r = &rows[row.index()];
                        row.set_selected(selected.as_deref() == Some(r.name.as_str()));
                        row.col(|ui| {
                            let name = match r.diff {
                                Some(DiffStatus::OnlyHere) => RichText::new(format!("+ {}", r.name))
                                    .color(t.accent),
                                Some(DiffStatus::Differs) => RichText::new(format!("* {}", r.name))
                                    .color(t.warning),
                                None => RichText::new(&r.name),
                            };
                            let label = ui.add(egui::Label::new(name).truncate());
                            match r.diff {
                                Some(DiffStatus::OnlyHere) => {
                                    label.on_hover_text(match side {
                                        Side::Local => "Only in the local folder",
                                        Side::Remote => "Only in the remote folder",
                                    });
                                }
                                Some(DiffStatus::Differs) => {
                                    label.on_hover_text("Size differs from the other side");
                                }
                                None => {}
                            }
                        });
                        row.col(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(group_digits(r.size));
                            });
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(type_label(&r.name, r.is_dir)).truncate());
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(date_label(r.modified)).truncate());
                        });
                        let resp = row.response();
                        if resp.drag_started() {
                            let id = self.begin_drag(side, r.clone());
                            egui::DragAndDrop::set_payload(&drag_ctx, id);
                        }
                        if r.is_dir && resp.contains_pointer() {
                            drop_folder = Some(r.path.clone());
                        }

                        if resp.clicked() {
                            clicked = Some(r.name.clone());
                        }
                        if resp.double_clicked() {
                            double = Some(r.clone());
                        }
                        resp.context_menu(|ui| {
                            self.active = side;
                            clicked = Some(r.name.clone());
                            ui.spacing_mut().item_spacing.y = 2.0;
                            let action = match side {
                                Side::Local => {
                                    local_context_menu(ui, r, has_client, can_paste, &mut self.enqueue_paused[0], &mut self.if_exists[0])
                                }
                                Side::Remote => remote_context_menu(
                                    ui,
                                    r,
                                    has_client,
                                    self.protocol == "SMB",
                                    can_modify_permissions,
                                    can_paste,
                                    &mut self.enqueue_paused[1],
                                    &mut self.if_exists[1],
                                ),
                            };
                            if let Some(a) = action {
                                context = Some((a, r.clone()));
                            }
                        });
                    });
                });
        });
        let mut folder_action = None;
        let permissions = self.can_change_permissions(side);
        if background.clicked() || background.secondary_clicked() {
            self.active = side;
            self.panes[i].selected = None;
        }
        background.context_menu(|ui| {
            folder_action = folder_context_menu(ui, side, ready, can_paste, permissions, self.protocol == "SFTP");
        });
        if let Some(action) = folder_action {
            self.folder_context_action(side, action, ui.ctx());
        }
        let old_widths = &self.file_column_widths[i * 4..i * 4 + 4];
        if observed_widths.iter().all(|width| *width > 0)
            && observed_widths.as_slice() != old_widths
        {
            self.file_column_widths[i * 4..i * 4 + 4].copy_from_slice(&observed_widths);
            self.persist_display_preferences();
        }
        if let Some(id) = egui::DragAndDrop::payload::<String>(ui.ctx()) {
            if has_client
                && self
                    .drag_rows
                    .get(id.as_str())
                    .is_some_and(|(source, _)| *source != side)
            {
                ui.painter().rect_stroke(
                    column.shrink(2.0),
                    0.0,
                    egui::Stroke::new(2.0, t.accent),
                    egui::StrokeKind::Inside,
                );
                if ui.rect_contains_pointer(column) && ui.input(|i| i.pointer.any_released()) {
                    self.drop_drag(&id, side, drop_folder);
                    egui::DragAndDrop::clear_payload(ui.ctx());
                }
            }
        }

        let d = i;
        let file_sel = self.selected_row(side).is_some_and(|r| !r.is_dir);
        let transfer_label = ui.horizontal(|ui| {
            let label = if side == Side::Local {
                "Upload"
            } else {
                "Download"
            };
            let transfer_label = ui
                .add_enabled(file_sel && has_client, crate::buttons::Button::icon(if side == Side::Local { crate::icons::UPLOAD } else { crate::icons::DOWNLOAD }, label))
                .on_disabled_hover_text("Select a file (folders are not transferred yet).");
            if transfer_label.clicked() {
                self.transfer_selected(side);
            }
            ui.checkbox(&mut self.enqueue_paused[d], "Enqueue paused");
            egui::ComboBox::from_id_salt(("mode", i))
                .selected_text("Binary")
                .width(80.0)
                .show_ui(ui, |ui| {
                    let _ = ui.selectable_label(true, "Binary");
                })
                .response
                .labelled_by(transfer_label.id);
            transfer_label.id
        }).inner;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt(("exists", i))
                .selected_text(self.if_exists[d].label())
                .width(ui.available_width())
                .show_ui(ui, |ui| {
                    for p in IfExists::ALL {
                        ui.selectable_value(&mut self.if_exists[d], p, p.label());
                    }
                })
                .response
                .labelled_by(transfer_label);
        });

        if let Some(key) = sort_click {
            let s = &mut self.panes[i].sort;
            *s = if s.0 == key { (key, !s.1) } else { (key, true) };
        }
        if clicked.is_some() || double.is_some() || context.is_some() {
            self.active = side;
        }
        if let Some(name) = clicked {
            self.panes[i].selected = Some(name);
        }
        if let Some(r) = double {
            if r.is_dir {
                match side {
                    Side::Local => self.go_local(PathBuf::from(&r.path), true),
                    Side::Remote => self.go_remote(r.path.clone(), true),
                }
            } else {
                self.panes[i].selected = Some(r.name.clone());
                if side == Side::Remote && self.protocol == "SMB" {
                    self.open_remote(false, false);
                } else {
                    self.transfer_selected(side);
                }
            }
        }
        if let Some((action, r)) = context {
            self.panes[i].selected = Some(r.name.clone());
            match (side, action) {
                (_, "permissions") => self.permissions_dialog(side, r.path.clone()),
                (_, "refresh") => self.refresh(side),
                (Side::Remote, "new_folder") => self.dialog = Some(Dialog::NewFolder { side, name: String::new() }),
                (Side::Remote, "new_file") => self.dialog = Some(Dialog::NewFile { side, name: String::new() }),
                (Side::Remote, "paste") => self.paste(side),
                (Side::Local, "properties") => self.dialog = Some(Dialog::Properties { row: r.clone() }),
                (Side::Local, "copy_path") => { ui.ctx().copy_text(r.path.clone()); },
                (Side::Local, "upload") => self.transfer_selected(Side::Local),
                (Side::Local, "paused") => self.enqueue_paused[0] = !self.enqueue_paused[0],
                (Side::Local, "erase") => self.erase_dialog(Side::Local),
                (Side::Local, "rename") => self.rename_dialog(Side::Local),
                (Side::Local, "open") if r.is_dir => self.go_local(PathBuf::from(&r.path), true),
                (Side::Local, "open") => self.open_local_path(Path::new(&r.path)),
                (Side::Local, "local_copy_content") => {
                    let path = r.path.clone();
                    let ctx = self.ctx.clone();
                    self.rt.spawn(async move {
                        let read = tokio::task::spawn_blocking(move || std::fs::read_to_string(&path))
                            .await;
                        match read {
                            Ok(Ok(text)) => ctx.copy_text(text),
                            Ok(Err(e)) => log::warn!("copy file content: {e}"),
                            Err(e) => log::warn!("copy file content join: {e}"),
                        }
                    });
                }
                (Side::Local, "new_folder") => {
                    self.dialog = Some(Dialog::NewFolder {
                        side: Side::Local,
                        name: String::new(),
                    });
                }
                (Side::Local, "new_file") => {
                    self.dialog = Some(Dialog::NewFile {
                        side: Side::Local,
                        name: String::new(),
                    });
                }
                (Side::Local, "open_folder") => {
                    let path = if r.is_dir {
                        PathBuf::from(&r.path)
                    } else {
                        Path::new(&r.path)
                            .parent()
                            .unwrap_or(&self.local_dir)
                            .to_path_buf()
                    };
                    self.open_local_path(&path);
                }
                (Side::Local, "cut") => self.clip_selected(Side::Local, true),
                (Side::Local, "copy") => self.clip_selected(Side::Local, false),
                (Side::Local, "paste") => self.paste(Side::Local),
                (Side::Local, "open_with") => self.open_local_with(),
                (Side::Local, "current_folder_properties") => {
                    self.current_folder_properties_dialog(Side::Local)
                }
                (Side::Remote, "download") => self.transfer_selected(Side::Remote),
                (Side::Remote, "open_terminal_here") => {
                    let directory = if r.is_dir {
                        join_remote(&lock(&self.shared).remote_dir, &r.name)
                    } else {
                        lock(&self.shared).remote_dir.clone()
                    };
                    self.core.notify(UiEvent::OpenTerminalAt {
                        session_id: self.session_id,
                        directory,
                    });
                }
                (Side::Remote, "erase") => self.erase_dialog(Side::Remote),
                (Side::Remote, "rename") => self.rename_dialog(Side::Remote),
                (Side::Remote, "move") => self.move_dialog(),
                (Side::Remote, "open") if r.is_dir => self.go_remote(r.path.clone(), true),
                (Side::Remote, "open") => self.open_remote(false, false),
                (Side::Remote, "mirror") => self.mirror_dialog(TransferDirection::Download),
                (Side::Local, "mirror") => self.mirror_dialog(TransferDirection::Upload),
                (Side::Remote, "cut") => self.clip_selected(Side::Remote, true),
                (Side::Remote, "copy") => self.clip_selected(Side::Remote, false),
                (Side::Remote, "edit") => self.open_remote(true, false),
                (Side::Remote, "open_with") => self.open_remote(false, true),
                (Side::Remote, "edit_with") => self.open_remote(true, true),
                (Side::Remote, action) if HASH_ACTIONS.contains(&action) => {
                    let i = HASH_ACTIONS.iter().position(|a| *a == action).unwrap_or(0);
                    self.hash_dialog(r.path.clone(), SftpHashAlgorithm::ALL[i]);
                }
                (Side::Remote, "copy_path") => {
                    let path = if self.protocol == "SMB" {
                        smb_full_uri(&self.title, &r.path).unwrap_or_else(|| r.path.clone())
                    } else { r.path.clone() };
                    ui.ctx().copy_text(path);
                }
                (Side::Remote, "copy_content") => {
                    let remote = r.path.clone();
                    let fs = lock(&self.shared).client.clone();
                    if let Some(fs) = fs {
                        let ctx = self.ctx.clone();
                        self.rt.spawn(async move {
                            let result = audit::observe(
                                fs.read_file(&remote).await,
                                "gui",
                                "copy_file_content",
                                file!(),
                                line!(),
                            );
                            match result {
                                Ok(bytes) => {
                                    ctx.copy_text(String::from_utf8_lossy(&bytes).into_owned())
                                }
                                Err(e) => log::warn!("copy file content: {e}"),
                            }
                        });
                    } else {
                        self.note("Not connected.");
                    }
                }
                (Side::Remote, "properties") => self.properties_dialog(),
                (Side::Remote, "current_folder_properties") => {
                    self.current_folder_properties_dialog(Side::Remote)
                }
                (Side::Local, "create_link") => self.create_link_dialog(Side::Local, Some(&r)),
                (Side::Remote, "create_link") => self.create_link_dialog(Side::Remote, Some(&r)),
                _ => {}
            }
        }
        match nav {
            Some("back") => self.back(side),
            Some("forward") => self.forward(side),
            Some("up") => self.up(side),
            Some("refresh") => self.refresh(side),
            Some("stop") => self.stop_listing(),
            Some("home") => self.home(side),
            Some("mkdir") => {
                self.dialog = Some(Dialog::NewFolder {
                    side,
                    name: String::new(),
                })
            }
            _ => {}
        }
        if let Some(p) = go_path.filter(|p| !p.is_empty()) {
            match side {
                Side::Local => self.go_local(PathBuf::from(p), true),
                Side::Remote => self.go_remote(p, true),
            }
        }
        let _ = remote_dir;
    }

    pub(super) fn queue_ui(&mut self, ui: &mut Ui, t: &Tokens) {
        let jobs = self.queue_jobs();
        self.queue_sel = self.queue_sel.filter(|id| jobs.iter().any(|j| j.id == *id));
        let selected = jobs.iter().find(|j| Some(j.id) == self.queue_sel);
        let running = jobs.iter().filter(|j| j.state == JobState::Running).count();
        let uploads = jobs.iter().filter(|j| j.direction == Direction::Upload).count();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Transfers").font(crate::theme::semibold(15.0)).color(t.accent));
            if running > 0 { ui.spinner(); }
            ui.label(format!("{} uploads · {} downloads · {running} active", uploads, jobs.len() - uploads));
            if ui.add_enabled(jobs.iter().any(|j| matches!(j.state, JobState::Queued | JobState::Running)), crate::buttons::Button::icon(crate::icons::PAUSE, "Pause all")).clicked() {
                self.pause_queue();
            }
            if ui.add_enabled(jobs.iter().any(|j| j.state == JobState::Paused), crate::buttons::Button::icon(crate::icons::PLAY, "Resume all")).clicked() {
                self.resume_queue();
            }
            if ui.add_enabled(jobs.iter().any(|j| j.state.finished()), crate::buttons::Button::icon(crate::icons::TRASH, "Clear finished")).clicked() {
                self.clear_finished_queue();
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(selected.is_some_and(|j| matches!(j.state, JobState::Queued | JobState::Running)), crate::buttons::Button::icon(crate::icons::PAUSE, "Pause")).clicked() {
                if let Some(job) = selected { let _ = self.queue.pause(job.id); }
            }
            let conflict = selected.is_some_and(|job| job.state == JobState::TargetExists);
            let start_label = if conflict { "Resolve conflict" } else { "Start / Retry" };
            if ui.add_enabled(selected.is_some_and(|j| matches!(j.state, JobState::Paused | JobState::Failed(_) | JobState::TargetExists)), crate::buttons::Button::icon(if conflict { crate::icons::TRIANGLE_EXCLAMATION } else { crate::icons::PLAY }, start_label)).clicked() {
                if let Some(job) = selected {
                    if conflict {
                        self.deferred_transfer_conflicts.remove(&job.id);
                    } else {
                        let _ = self.queue.start(job.id);
                    }
                }
            }
            if ui.add_enabled(selected.is_some(), crate::buttons::Button::icon(crate::icons::TRASH, "Remove")).on_hover_text("Cancel and remove the selected transfer; already transferred data is kept.").clicked() {
                if let Some(job) = selected { let _ = self.queue.remove(job.id); }
            }
            crate::buttons::Button::icon(crate::icons::MORE, "More").menu(ui,|ui| self.queue_menu(ui));
            ui.checkbox(&mut self.follow, "Follow active transfer");
        });
        if jobs.is_empty() {
            ui.colored_label(t.text_dim, "No transfers. Uploads and downloads will appear here.");
            ui.take_available_space();
            return;
        }
        let mut clicked = None;
        egui::ScrollArea::horizontal().id_salt("transfer-columns").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_min_width(600.0);
            let height = (ui.available_height() - 20.0).max(0.0);
            ui.style_mut().interaction.selectable_labels = false;
            let mut table = TableBuilder::new(ui)
                .id_salt("transfer-table")
                .striped(true)
                .resizable(true)
                .sense(Sense::click())
                .min_scrolled_height(0.0)
                .max_scroll_height(height)
                .column(Column::initial(72.0).clip(true))
                .column(Column::remainder().at_least(120.0).clip(true))
                .column(Column::initial(145.0).at_least(90.0).clip(true))
                .column(Column::initial(145.0).clip(true))
                .column(Column::initial(72.0).clip(true));
            if self.follow {
                if let Some(index) = jobs.iter().position(|j| Some(j.id) == self.queue_sel) {
                    table = table.scroll_to_row(index, None);
                }
            }
            table.header(20.0, |mut header| {
                for text in ["Direction", "File", "Progress", "Status", "Speed"] {
                    header.col(|ui| { ui.strong(text); });
                }
            }).body(|body| {
                body.rows(24.0, jobs.len(), |mut row| {
                    let job = &jobs[row.index()];
                    row.set_selected(self.queue_sel == Some(job.id));
                    row.col(|ui| {
                        let (label, hint) = match job.direction {
                            Direction::Upload => ("Upload", "Local → Remote"),
                            Direction::Download => ("Download", "Remote → Local"),
                        };
                        ui.label(label).on_hover_text(hint);
                    });
                    row.col(|ui| {
                        let name = job.destination_name();
                        let secs = job.elapsed.as_secs();
                        ui.add(egui::Label::new(name).truncate()).on_hover_text(format!(
                            "Local: {}\nRemote: {}\nElapsed: {:02}:{:02}:{:02}",
                            job.local.display(), job.remote, secs / 3600, (secs / 60) % 60, secs % 60
                        ));
                    });
                    row.col(|ui| {
                        let fraction = job.size.filter(|s| *s > 0).map(|size| job.done as f32 / size as f32)
                            .unwrap_or(if job.state == JobState::Done { 1.0 } else { 0.0 }).clamp(0.0, 1.0);
                        let done = crate::widgets::human_size(job.done);
                        let (text, detail) = match job.size {
                            Some(size) => (format!("{:.0}% · {done}", fraction * 100.0), format!("{done} / {}", crate::widgets::human_size(size))),
                            None => (done.clone(), done),
                        };
                        ui.add(egui::ProgressBar::new(fraction).desired_width(ui.available_width())
                            .animate(job.state == JobState::Running && job.size.is_none()).text(text)).on_hover_text(detail);
                    });
                    row.col(|ui| {
                        let status = match (&job.origin, job.unseen) {
                            (Some(origin), true) => format!("• {} · {origin}", job.state.label()),
                            (Some(origin), false) => format!("{} · {origin}", job.state.label()),
                            (None, _) => job.state.label(),
                        };
                        let color = match job.state {
                            JobState::Failed(_) => t.danger,
                            JobState::TargetExists => t.warning,
                            _ => t.text,
                        };
                        ui.add(egui::Label::new(RichText::new(&status).color(color)).truncate()).on_hover_text(status);
                    });
                    row.col(|ui| {
                        let speed = if job.state == JobState::Running {
                            format!("{}/s", crate::widgets::human_size(job.speed as u64))
                        } else { String::new() };
                        ui.add(egui::Label::new(speed).truncate());
                    });
                    if row.response().clicked() { clicked = Some(job.id); }
                });
            });
        });
        if let Some(id) = clicked {
            self.queue_sel = Some(id);
            self.follow = false;
            self.queue.mark_seen(id);
        }
    }

    pub(super) fn log_ui(&mut self, ui: &mut Ui, t: &Tokens) {
        ui.label(
            RichText::new("Log")
                .font(crate::theme::semibold(15.0))
                .color(t.accent),
        );
        egui::ScrollArea::both()
            .id_salt("sftp-log")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for line in &self.log {
                    ui.add(
                        egui::Label::new(
                            RichText::new(line)
                                .font(crate::theme::mono(12.0))
                                .color(t.text),
                        )
                        .selectable(true)
                        .wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            });
    }

    pub(super) fn dialog_ui(&mut self, ctx: &egui::Context, t: &Tokens) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let mut close = false;
        let mut action: Option<DialogAction> = None;
        let title = match dialog {
            Dialog::Permissions(_) => "Permissions",
            Dialog::CreateLink { .. } => "Create link",
            Dialog::Rename { .. } => "Rename",
            Dialog::MoveTo { .. } => "Move to",
            Dialog::Hash { .. } => "Calculate hashes",
            Dialog::Mirror {
                direction: TransferDirection::Upload,
                ..
            } => "Mirror to remote",
            Dialog::Mirror { .. } => "Mirror to local",
            Dialog::Erase { .. } => "Erase",
            Dialog::Properties { .. } => "Properties",
            Dialog::NewFolder { .. } => "Create folder",
            Dialog::NewFile { .. } => "Create file",
        };
        let mut focus_cancel = false;
        let mut has_footer = false;
        let dismiss = if matches!(
            dialog,
            Dialog::Hash { .. } | Dialog::Mirror { .. } | Dialog::Properties { .. }
        ) {
            "Close"
        } else {
            "Cancel"
        };
        let dialog_response = crate::dialogs::Dialog::new(title)
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                crate::dialogs::form_width(ui);
                match dialog {
                    Dialog::Permissions(editor) => {
                        has_footer = true;
                        match editor.ui(ui) {
                            Some(false) => close = true,
                            Some(true) => {
                                let side = editor.side;
                                action = Some(Box::new(move |tab| { tab.refresh(side); tab.note("Permissions updated."); }));
                            }
                            None => {}
                        }
                    }
                    Dialog::CreateLink {
                        side,
                        link_path,
                        target_path,
                    } => {
                        crate::dialogs::field(ui, "Link path:", |ui, label| ui.text_edit_singleline(link_path).labelled_by(label));
                        let target = crate::dialogs::field(ui, "Target path:", |ui, label| ui.text_edit_singleline(target_path).labelled_by(label));
                        has_footer = true;
                        let (commit, cancel) = crate::dialogs::confirm(ui, crate::dialogs::primary(ui, crate::icons::LINK, "Create link"), true);
                        close |= cancel.clicked();
                        let go = commit.clicked()
                            || (target.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                        if go {
                            let link_path = link_path.trim().to_string();
                            let target_path = target_path.trim().to_string();
                            if link_path.is_empty()
                                || target_path.is_empty()
                                || link_path.contains('\0')
                                || target_path.contains('\0')
                            {
                                ui.colored_label(
                                    t.danger,
                                    "Both paths must be non-empty and contain no NUL byte.",
                                );
                            } else {
                                let side = *side;
                                action = Some(Box::new(move |tab| {
                                    tab.submit_create_link(side, link_path, target_path);
                                }));
                            }
                        }
                    }
                    Dialog::Rename {
                        side,
                        from,
                        to,
                        focus,
                    } => {
                        crate::dialogs::description(ui, format!("Rename {from}"));
                        let r = crate::dialogs::field(ui, "New name", |ui, label| {
                        let mut field = egui::TextEdit::singleline(to).show(ui);
                        if std::mem::take(focus) {


                            let stem = name_stem_chars(to);
                            field.state.cursor.set_char_range(Some(
                                egui::text::CCursorRange::two(
                                    egui::text::CCursor::new(0),
                                    egui::text::CCursor::new(stem),
                                ),
                            ));
                            field.state.store(ui.ctx(), field.response.response.id);
                            field.response.response.request_focus();
                        }
                        field.response.response.labelled_by(label)
                        });
                        has_footer = true;
                        let (commit, cancel) = crate::dialogs::confirm(ui, crate::dialogs::primary(ui, crate::icons::PEN_TO_SQUARE, "Rename"), true);
                        close |= cancel.clicked();
                        let go = commit.clicked()
                            || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                        if go {
                            match audit::observe(valid_name(to), "sftp", "dialog_ui", file!(), line!()) {
                                Err(e) => {
                                    ui.colored_label(t.danger, e);
                                }
                                Ok(n) => {
                                    let (side, from, n) = (*side, from.clone(), n.to_string());
                                    action = Some(Box::new(move |tab: &mut SftpTab| match side {
                                        Side::Remote => {
                                            let to_path = join_remote(&parent_remote(&from), &n);
                                            tab.panes[1].selected = None;
                                            tab.core_remote_op(Command::SftpRename {
                                                profile: tab.profile_name.clone(),
                                                from_path: from,
                                                to_path,
                                            });
                                        }
                                        Side::Local => {
                                            let src = PathBuf::from(&from);
                                            let dest = src.with_file_name(&n);
                                            if let Err(e) = audit::observe(std::fs::rename(&src, &dest), "sftp", "dialog_ui", file!(), line!()) {
                                                tab.local_error =
                                                    Some(format!("{}: {e}", src.display()));
                                            }
                                            tab.refresh_local();
                                        }
                                    }));
                                }
                            }
                        }
                    }
                    Dialog::Mirror {
                        direction,
                        local,
                        remote,
                        delete_extra,
                        result,
                    } => {
                        let upload = *direction == TransferDirection::Upload;
                        let busy = result.as_ref().is_some_and(|r| lock(r).is_none());
                        ui.add_enabled_ui(!busy, |ui| {
                            let (src, dst) = if upload {
                                (&mut *local, &mut *remote)
                            } else {
                                (&mut *remote, &mut *local)
                            };
                            let l = ui.label("Source folder:").id;
                            ui.text_edit_singleline(src).labelled_by(l);
                            let l = ui.label("Destination folder:").id;
                            ui.text_edit_singleline(dst).labelled_by(l);
                            ui.checkbox(delete_extra, "Delete files not in the source")
                                .on_hover_text(
                                    "Remove destination files and folders the source lacks.",
                                );
                            ui.horizontal(|ui| {
                                for (text, dry_run) in [("Preview", true), ("Mirror", false)] {
                                    if ui.add(crate::buttons::Button::new(if dry_run { crate::icons::EYE } else { crate::icons::ARROWS }, text)).clicked() {
                                        let (d, l, r, x) =
                                            (*direction, local.clone(), remote.clone(), *delete_extra);
                                        action = Some(Box::new(move |tab: &mut SftpTab| {
                                            tab.run_mirror(d, l, r, x, dry_run)
                                        }));
                                    }
                                }
                            });
                        });
                        match result.as_ref().map(|r| lock(r).clone()) {
                            None => {}
                            Some(None) => {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label("Mirroring...");
                                });
                            }
                            Some(Some(Err(e))) => {
                                ui.colored_label(t.danger, e);
                            }
                            Some(Some(Ok(info))) => {
                                let verb = if info.dry_run { "Would copy" } else { "Copied" };
                                ui.label(format!(
                                    "{verb} {} file(s), {} {} folder(s), {} {} entr{}; {} unchanged.",
                                    info.copied.len(),
                                    if info.dry_run { "create" } else { "created" },
                                    info.created_folders.len(),
                                    if info.dry_run { "delete" } else { "deleted" },
                                    info.deleted.len(),
                                    if info.deleted.len() == 1 { "y" } else { "ies" },
                                    info.unchanged,
                                ));
                                egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                                    for (head, list) in [
                                        ("Copy", &info.copied),
                                        ("Create folder", &info.created_folders),
                                        ("Delete", &info.deleted),
                                        ("Skipped", &info.skipped),
                                    ] {
                                        for item in list {
                                            ui.label(format!("{head}: {item}"));
                                        }
                                    }
                                });
                            }
                        }
                    }
                    Dialog::Hash {
                        path,
                        algorithm,
                        result,
                    } => {
                        ui.label(format!("{} of {path}:", algorithm.label()));
                        match &*lock(result) {
                            None => {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label("Calculating...");
                                });
                            }
                            Some(Ok(hex)) => {
                                let mut shown = hex.as_str();
                                ui.add(
                                    egui::TextEdit::singleline(&mut shown)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(f32::INFINITY),
                                );
                                if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy")).clicked() {
                                    ui.ctx().copy_text(hex.clone());
                                }
                            }
                            Some(Err(e)) => {
                                ui.colored_label(t.danger, e.as_str());
                            }
                        }
                    }
                    Dialog::MoveTo {
                        from,
                        folder,
                        error,
                    } => {
                        crate::dialogs::description(ui, format!("Move {from}"));
                        let r = crate::dialogs::field(ui, "Destination folder", |ui, label| ui.text_edit_singleline(folder).labelled_by(label));
                        has_footer = true;
                        let (commit, cancel) = crate::dialogs::confirm(ui, crate::dialogs::primary(ui, crate::icons::ARROWS, "Move"), true);
                        close |= cancel.clicked();
                        let go = commit.clicked()
                            || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                        if go {
                            match audit::observe(move_destination(from, folder), "sftp", "dialog_ui", file!(), line!()) {
                                Err(e) => *error = Some(e),
                                Ok(to_path) => {
                                    let from_path = from.clone();
                                    action = Some(Box::new(move |tab: &mut SftpTab| {
                                        tab.panes[1].selected = None;
                                        tab.core_remote_op(Command::SftpRename {
                                            profile: tab.profile_name.clone(),
                                            from_path,
                                            to_path,
                                        });
                                    }));
                                }
                            }
                        }
                        if let Some(e) = error {
                            ui.colored_label(t.danger, e.as_str());
                        }
                    }
                    Dialog::Erase {
                        side,
                        path,
                        is_dir,
                        items,
                        focus,
                    } => {
                        focus_cancel = std::mem::take(focus);


                        if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter)) {
                            close = true;
                        }
                        let count = items.as_ref().map(|c| lock(c).clone());
                        let (text, blocked) = erase_prompt(path, *is_dir, count.as_ref());
                        ui.label(text);
                        let button = crate::dialogs::danger(ui, crate::icons::TRASH, "Erase");
                        has_footer = true;
                        let (erase, cancel) = crate::dialogs::confirm(ui, button, blocked.is_none() && !close);
                        if focus_cancel { cancel.request_focus(); }
                        close |= cancel.clicked();
                        if erase.on_disabled_hover_text(blocked.unwrap_or_default()).clicked()
                        {
                            let (side, path, is_dir) = (*side, path.clone(), *is_dir);
                            action = Some(Box::new(move |tab: &mut SftpTab| match side {
                                Side::Remote => {
                                    tab.panes[1].selected = None;
                                    let profile = tab.profile_name.clone();
                                    tab.core_remote_op(if is_dir {
                                        Command::SftpRemoveDir { profile, path }
                                    } else {
                                        Command::SftpRemoveFile { profile, path }
                                    });
                                }
                                Side::Local => {
                                    let p = PathBuf::from(&path);
                                    let r = if is_dir {
                                        std::fs::remove_dir(&p)
                                    } else {
                                        std::fs::remove_file(&p)
                                    };
                                    if let Err(e) = audit::observe(r, "sftp", "dialog_ui", file!(), line!()) {
                                        tab.local_error = Some(format!("{}: {e}", p.display()));
                                    }
                                    tab.panes[0].selected = None;
                                    tab.refresh_local();
                                }
                            }));
                        }
                    }
                    Dialog::Properties { row } => properties_grid(ui, row),
                    Dialog::NewFolder { side, name } | Dialog::NewFile { side, name } => {
                        let folder = title == "Create folder";
                        let r = crate::dialogs::field(ui, if folder { "Folder name:" } else { "File name:" }, |ui, label| {
                            ui.text_edit_singleline(name).labelled_by(label)
                        });
                        has_footer = true;
                        let (commit, cancel) = crate::dialogs::confirm(ui, crate::dialogs::primary(ui, crate::icons::PLUS, "Create"), true);
                        close |= cancel.clicked();
                        let go = commit.clicked()
                            || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                        if go {
                            match audit::observe(valid_name(name), "sftp", "dialog_ui", file!(), line!()) {
                                Err(e) => {
                                    ui.colored_label(t.danger, e);
                                }
                                Ok(n) => {
                                    let (side, n) = (*side, n.to_string());
                                    action = Some(Box::new(move |tab: &mut SftpTab| match side {
                                        Side::Remote => {
                                            let path =
                                                join_remote(&lock(&tab.shared).remote_dir, &n);
                                            if folder {
                                                tab.remote_change(move |c| async move {
                                                    audit::observe(c.create_dir(&path)
                                                        .await
                                                        .map_err(|e| e.to_string()), "sftp", "dialog_ui", file!(), line!())
                                                });
                                            } else {
                                                tab.remote_change(move |c| async move {
                                                    audit::observe(c.create_file(&path)
                                                        .await
                                                        .map_err(|e| e.to_string()), "sftp", "dialog_ui", file!(), line!())
                                                });
                                            }
                                        }
                                        Side::Local => {
                                            let p = tab.local_dir.join(&n);
                                            let r = if folder {
                                                std::fs::create_dir(&p)
                                            } else {
                                                std::fs::File::create_new(&p).map(|_| ())
                                            };
                                            if let Err(e) = audit::observe(r, "sftp", "dialog_ui", file!(), line!()) {
                                                tab.local_error =
                                                    Some(format!("{}: {e}", p.display()));
                                            }
                                            tab.refresh_local();
                                        }
                                    }));
                                }
                            }
                        }
                    }
                }
                if !has_footer {
                    crate::dialogs::footer(ui, |ui| {
                        if ui.add(crate::dialogs::secondary(dismiss)).clicked() { close = true; }
                    });
                }
            });
        if close || dialog_response.should_close() {
            self.dialog = None;
        } else if let Some(a) = action {
            self.dialog = None;
            a(self);
        }
    }
}

pub(super) fn name_stem_chars(name: &str) -> usize {
    match name.rfind('.') {
        Some(i) if i > 0 => name[..i].chars().count(),
        _ => name.chars().count(),
    }
}




pub(super) fn erase_prompt(
    path: &str,
    is_dir: bool,
    count: Option<&Option<Result<usize, String>>>,
) -> (String, Option<&'static str>) {
    if !is_dir {
        return (format!("Erase file {path}?"), None);
    }
    match count {
        None | Some(None) => (
            format!("Counting the items in {path}..."),
            Some("Counting the folder's items."),
        ),
        Some(Some(Ok(0))) => (format!("Erase empty folder {path}?"), None),
        Some(Some(Ok(n))) => (
            format!(
                "{path} is a non-empty folder ({n} item{}). Erase removes empty \
                 folders only; empty it first.",
                if *n == 1 { "" } else { "s" }
            ),
            Some("BroSSH erases empty folders only; empty this one first."),
        ),
        Some(Some(Err(e))) => (
            format!("Could not read folder {path}: {e}"),
            Some("The folder could not be read."),
        ),
    }
}


pub(super) fn mode_string(mode: u32) -> String {
    let bit = |m: u32, c: char| if mode & m != 0 { c } else { '-' };
    let special = |x: u32, s: u32, lower: char, upper: char| match (mode & x != 0, mode & s != 0) {
        (true, true) => lower,
        (false, true) => upper,
        (true, false) => 'x',
        (false, false) => '-',
    };
    [
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        special(0o100, 0o4000, 's', 'S'),
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        special(0o010, 0o2000, 's', 'S'),
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        special(0o001, 0o1000, 't', 'T'),
    ]
    .into_iter()
    .collect()
}


fn owner_label(name: Option<&String>, id: Option<u32>, what: &str) -> String {
    match (name, id) {
        (Some(n), _) => n.clone(),
        (None, Some(id)) => format!("{what} {id}"),
        (None, None) => "—".into(),
    }
}


fn properties_grid(ui: &mut Ui, row: &Row) {
    let stat = row.stat.as_ref();
    egui::Grid::new("sftp-properties")
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            ui.label("Path:");
            ui.label(&row.path);
            ui.end_row();
            ui.label("Type:");
            ui.label(match stat.map(|s| s.kind) {
                Some(EntryKind::Symlink) => "Symbolic link".to_string(),
                Some(EntryKind::Other) => "Special file".to_string(),
                _ => type_label(&row.name, row.is_dir),
            });
            ui.end_row();
            if row.is_dir {
                ui.label("Items:");
                ui.label("—")
                    .on_hover_text("The folder listing does not count a folder's items.");
            } else {
                ui.label("Size:");
                ui.label(format!(
                    "{} bytes ({})",
                    group_digits(row.size),
                    crate::widgets::human_size(row.size)
                ));
            }
            ui.end_row();
            ui.label("Permissions:");
            match stat.and_then(|s| s.permissions) {
                Some(p) => ui.label(format!("{} ({p:04o})", mode_string(p))),
                None => ui
                    .label("—")
                    .on_hover_text("The server did not report permissions."),
            };
            ui.end_row();
            let ids_only = "SFTP v3 servers send numeric ids; names come with v4 and later.";
            ui.label("Owner:");
            let owner = ui.label(owner_label(
                stat.and_then(|s| s.owner.as_ref()),
                stat.and_then(|s| s.uid),
                "uid",
            ));
            if stat.is_some_and(|s| s.owner.is_none() && s.uid.is_some()) {
                owner.on_hover_text(ids_only);
            }
            ui.end_row();
            ui.label("Group:");
            let group = ui.label(owner_label(
                stat.and_then(|s| s.group.as_ref()),
                stat.and_then(|s| s.gid),
                "gid",
            ));
            if stat.is_some_and(|s| s.group.is_none() && s.gid.is_some()) {
                group.on_hover_text(ids_only);
            }
            ui.end_row();
            ui.label("Modified:");
            match row
                .modified
                .and_then(|s| chrono::DateTime::from_timestamp(s as i64, 0))
            {
                Some(d) => {
                    let nanos = stat.and_then(|s| s.modified_nanos);
                    let epoch = match nanos {
                        Some(n) => format!("{}.{n:09}", d.timestamp()),
                        None => d.timestamp().to_string(),
                    };
                    ui.label(
                        d.with_timezone(&chrono::Local)
                            .format("%Y-%m-%d %H:%M:%S (UTC%:z)")
                            .to_string(),
                    )
                    .on_hover_text(format!("{epoch} seconds since the Unix epoch"));
                }
                None => {
                    ui.label("—");
                }
            }
            ui.end_row();
        });
}




fn smb_full_uri(share: &str, path: &str) -> Option<String> {
    let mut uri = reqwest::Url::parse(share).ok()?;
    if uri.scheme() != "smb" { return None; }
    {
        let mut segments = uri.path_segments_mut().ok()?;
        segments.pop_if_empty().extend(path.trim_start_matches('/').split('/').filter(|part| !part.is_empty()));
    }
    Some(uri.to_string())
}

#[cfg(test)]
mod smb_path_tests {
    use super::smb_full_uri;

    #[test]
    fn full_path_escapes_each_file_component() {
        assert_eq!(smb_full_uri("smb://host/share%20name", "/dir/a #%.txt").as_deref(),
            Some("smb://host/share%20name/dir/a%20%23%25.txt"));
    }
}

fn creation_menu(ui: &mut Ui, ready: bool) -> Option<&'static str> {
    let mut chosen = None;
    for (icon, label, action) in [
        (crate::icons::FOLDER_PLUS, "Create folder", "new_folder"),
        (crate::icons::FILE_PLUS, "Create file", "new_file"),
    ] {
        if ui.add_enabled(ready, crate::buttons::Button::new(icon, label)).clicked() {
            chosen = Some(action);
        }
    }
    if chosen.is_some() { ui.close(); }
    chosen
}

fn folder_context_menu(ui: &mut Ui, side: Side, ready: bool, paste: bool, permissions: bool, ssh: bool) -> Option<&'static str> {
    let mut chosen = creation_menu(ui, ready);
    if ui.add_enabled(ready, crate::buttons::Button::new(crate::icons::LINK, "Create link…")).clicked() {
        chosen = Some("create_link");
    }
    ui.separator();
    if ui.add_enabled(ready && paste, crate::buttons::Button::new(crate::icons::PASTE, "Paste"))
        .on_disabled_hover_text("Copy or cut an item from this pane first; transfer between panes uses Upload/Download.").clicked() { chosen = Some("paste"); }
    if ui.add_enabled(ready, crate::buttons::Button::new(crate::icons::ROTATE, "Refresh")).clicked() { chosen = Some("refresh"); }
    match side {
        Side::Remote if ssh => {
            if ui.add_enabled(ready, crate::buttons::Button::new(crate::icons::TERMINAL, "Open terminal here")).clicked() { chosen = Some("terminal"); }
        }
        Side::Local => {
            if ui.add(crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Open folder in file manager")).clicked() { chosen = Some("open_folder"); }
        }
        _ => {}
    }
    if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy folder path")).clicked() { chosen = Some("copy_path"); }
    ui.separator();
    if ui.add_enabled(permissions, crate::buttons::Button::new(crate::icons::SHIELD, "Folder permissions…"))
        .on_disabled_hover_text("Unix permissions require SFTP or a local Unix filesystem.").clicked() { chosen = Some("permissions"); }
    if ui.add_enabled(ready, crate::buttons::Button::new(crate::icons::GEAR, "Current folder properties")).clicked() { chosen = Some("properties"); }
    if chosen.is_some() { ui.close(); }
    chosen
}

fn context_action(ui: &mut Ui, icon: &str, label: &str, enabled: bool, action: &'static str, chosen: &mut Option<&'static str>) {
    if ui.add_enabled(enabled, crate::buttons::Button::new(icon, label))
        .on_disabled_hover_text("Unavailable for this item or connection.").clicked() { *chosen = Some(action); }
}

fn transfer_options(ui: &mut Ui, local: bool, paused: &mut bool, if_exists: &mut IfExists) {
    crate::buttons::Button::new(crate::icons::SLIDERS, "Transfer options").menu(ui, |ui| {
        if ui.checkbox(paused, if local { "Enqueue new uploads paused" } else { "Enqueue new downloads paused" }).changed() { ui.close(); }
        crate::buttons::Button::new(crate::icons::FILE, if local { "Transfer mode for new uploads" } else { "Transfer mode for new downloads: Binary" }).menu(ui, |ui| {
            ui.add(crate::buttons::Button::selectable(true, crate::icons::FILE, "Binary"));
        });
        let label = if local { "If new upload target file exists".into() } else { format!("File exist rules for new downloads: {}", if_exists.label()) };
        crate::buttons::Button::new(crate::icons::FILE_SHIELD, label).menu(ui, |ui| {
            for rule in IfExists::ALL {
                if ui.add(crate::buttons::Button::selectable(*if_exists == rule, rule.icon(), rule.label())).clicked() {
                    *if_exists = rule; ui.close();
                }
            }
        });
    });
}

fn remote_context_menu(ui: &mut Ui, r: &Row, connected: bool, smb: bool, permissions: bool, paste: bool, paused: &mut bool, if_exists: &mut IfExists) -> Option<&'static str> {
    use crate::icons as i;
    let mut chosen = None;
    let file = !r.is_dir;
    crate::buttons::Button::new(i::PLUS, "Create").menu(ui, |ui| {
        chosen = creation_menu(ui, connected).or(chosen);
        context_action(ui, i::LINK, "Create link...", connected, "create_link", &mut chosen);
    });
    context_action(ui, i::SHIELD, "Permissions…", connected && permissions && r.stat.as_ref().is_none_or(|s| s.kind != EntryKind::Symlink), "permissions", &mut chosen);
    context_action(ui, i::GEAR, "Properties", connected, "properties", &mut chosen);
    ui.separator();
    context_action(ui, i::TERMINAL, "Open terminal here", connected && permissions, "open_terminal_here", &mut chosen);
    context_action(ui, i::FOLDER_OPEN, "Open", connected, "open", &mut chosen);
    context_action(ui, i::PEN_TO_SQUARE, "Edit", file && connected, "edit", &mut chosen);
    crate::buttons::Button::new(i::EXTERNAL, "Applications").menu(ui, |ui| {
        context_action(ui, i::FOLDER_OPEN, "Open with...", file && connected, "open_with", &mut chosen);
        context_action(ui, i::PEN_TO_SQUARE, "Edit with...", file && connected, "edit_with", &mut chosen);
    });
    context_action(ui, i::DOWNLOAD, "Download", (file || smb) && connected, "download", &mut chosen);
    transfer_options(ui, false, paused, if_exists);
    ui.separator();
    context_action(ui, i::PEN_TO_SQUARE, "Rename", connected, "rename", &mut chosen);
    context_action(ui, i::ARROWS, "Move to...", connected, "move", &mut chosen);
    context_action(ui, i::TRASH, "Erase", connected, "erase", &mut chosen);
    ui.separator();
    context_action(ui, i::CUT, "Cut", connected, "cut", &mut chosen);
    context_action(ui, i::COPY, "Copy", file && connected, "copy", &mut chosen);
    context_action(ui, i::PASTE, "Paste", paste && connected, "paste", &mut chosen);
    context_action(ui, i::COPY, "Copy full path", true, "copy_path", &mut chosen);
    context_action(ui, i::COPY, "Copy file content", file && connected, "copy_content", &mut chosen);
    crate::buttons::Button::new(i::MORE, "Tools").menu(ui, |ui| {
        ui.add_enabled_ui(file && connected, |ui| {
            crate::buttons::Button::new(i::CODE, "Calculate hashes").menu(ui, |ui| {
                for (algorithm, action) in SftpHashAlgorithm::ALL.into_iter().zip(HASH_ACTIONS) {
                    context_action(ui, i::SHIELD, algorithm.label(), true, action, &mut chosen);
                }
            });
        });
        context_action(ui, i::ARROWS, "Mirror to local...", r.is_dir && connected, "mirror", &mut chosen);
        context_action(ui, i::ROTATE, "Refresh", connected, "refresh", &mut chosen);
        context_action(ui, i::GEAR, "Current folder properties", connected, "current_folder_properties", &mut chosen);
    });
    if chosen.is_some() { ui.close(); }
    chosen
}

fn local_context_menu(ui: &mut Ui, r: &Row, connected: bool, paste: bool, paused: &mut bool, if_exists: &mut IfExists) -> Option<&'static str> {
    use crate::icons as i;
    let file = !r.is_dir;
    let mut chosen = None;
    crate::buttons::Button::new(i::PLUS, "Create").menu(ui, |ui| {
        chosen = creation_menu(ui, true).or(chosen);
        context_action(ui, i::LINK, "Create link...", true, "create_link", &mut chosen);
    });
    context_action(ui, i::SHIELD, "Permissions…", cfg!(unix), "permissions", &mut chosen);
    context_action(ui, i::GEAR, "Properties", true, "properties", &mut chosen);
    ui.separator();
    context_action(ui, i::FOLDER_OPEN, "Open", true, "open", &mut chosen);
    context_action(ui, i::FOLDER_OPEN, "Open with...", file, "open_with", &mut chosen);
    context_action(ui, i::UPLOAD, "Upload", file && connected, "upload", &mut chosen);
    transfer_options(ui, true, paused, if_exists);
    ui.separator();
    context_action(ui, i::PEN_TO_SQUARE, "Rename", true, "rename", &mut chosen);
    context_action(ui, i::TRASH, "Erase", true, "erase", &mut chosen);
    ui.separator();
    context_action(ui, i::CUT, "Cut", true, "cut", &mut chosen);
    context_action(ui, i::COPY, "Copy", file, "copy", &mut chosen);
    context_action(ui, i::PASTE, "Paste", paste, "paste", &mut chosen);
    context_action(ui, i::COPY, "Copy full path", true, "copy_path", &mut chosen);
    context_action(ui, i::COPY, "Copy file content", file, "local_copy_content", &mut chosen);
    crate::buttons::Button::new(i::MORE, "Tools").menu(ui, |ui| {
        context_action(ui, i::ARROWS, "Mirror to remote...", r.is_dir && connected, "mirror", &mut chosen);
        context_action(ui, i::FOLDER_OPEN, "Open folder in file manager", true, "open_folder", &mut chosen);
        context_action(ui, i::ROTATE, "Refresh", true, "refresh", &mut chosen);
        context_action(ui, i::GEAR, "Current folder properties", true, "current_folder_properties", &mut chosen);
    });
    if chosen.is_some() { ui.close(); }
    chosen
}

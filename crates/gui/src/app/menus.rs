use super::*;

impl BrosshApp {
    pub(super) fn park_header(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            let connected = self
                .park_rows
                .iter()
                .filter(|r| r.state == crate::server_park::ParkState::Connected)
                .count();
            let mut label = format!("{} profiles", self.park_rows.len());
            if connected > 0 {
                label.push_str(&format!(" · {connected} connected"));
            }
            ui.label(RichText::new(label).small().strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::icon_button(ui, crate::icons::IMPORT, "Import", "Import", true)
                    .clicked()
                {
                    self.show_bundle_dialog();
                }
                if theme::icon_button(ui, crate::icons::PLUS, "New", "New", true).clicked() {
                    self.start_new_profile();
                }
            });
        });
    }

    pub(super) fn profile_view_menus(&mut self, ui: &mut Ui) {
        let mut save_settings = false;
        crate::buttons::Button::new(crate::icons::LAYER_GROUP, "Profile").menu(ui,|ui| {
            if ui.add(crate::buttons::Button::new(crate::icons::IMPORT, "Load profile")).clicked() {
                self.reload_profiles();
                self.open_profile_picker(ui.ctx(), crate::file_pick::PickKind::Open);
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::SAVE, "Save profile as")).clicked() {
                self.open_profile_picker(ui.ctx(), crate::file_pick::PickKind::Save);
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::PLUS, "New profile")).clicked() {
                self.start_new_profile();
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::UNDO, "Reset profile")).clicked() {
                self.reset_profile();
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::LAYER_GROUP, "Profile bundles…")).clicked() {
                self.show_bundle_dialog();
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::MAGNIFYING_GLASS, "Scan folder for profiles…")).clicked() {
                self.open_profile_picker(ui.ctx(), crate::file_pick::PickKind::Folder);
                ui.close();
            }
            let recent = self.settings.server_park.recent_profile_files.clone();
            crate::buttons::Button::new(crate::icons::CLOCK, "Recent profile files").menu(ui,|ui| {
                if recent.is_empty() {
                    ui.label("No profile files yet — save or load one.");
                }
                for path in &recent {
                    ui.horizontal(|ui| {
                        if ui.add(crate::buttons::Button::new(crate::icons::FILE_SHIELD, path.as_str())).clicked() {
                            let path = std::path::PathBuf::from(path.clone());
                            self.queue_profile_document(path);
                            ui.close();
                        }
                        if theme::icon_button(
                            ui,
                            crate::icons::XMARK,
                            "Forget path",
                            "Forget this path",
                            true,
                        )
                        .clicked()
                        {
                            self.forget_profile_file(path);
                        }
                    });
                }
            });
        });
        crate::buttons::Button::new(crate::icons::FILTER, "View").menu(ui,|ui| {
            if ui.add(crate::buttons::Button::new(crate::icons::MAGNIFYING_GLASS, "Network scanner…")).clicked() {
                self.open_network_scanner(ui.ctx());
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::CODE, "Snippet manager…")).clicked() {
                self.snippets_open = true;
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::FILE_LINES, "Clipboard history…").shortcut_text("Ctrl+Shift+V")).clicked() {
                self.clipboard_open = true;
                ui.close();
            }
            if ui.add(crate::buttons::Button::new(crate::icons::ROBOT, "AI assistant connection (MCP)…")).clicked() {
                self.mcp_panel.open(&self.core);
                ui.close();
            }
            ui.separator();
            ui.label("Group hosts by");
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.grouping,
                    crate::settings::ParkGrouping::Flat,
                    "Flat",
                )
                .changed();
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.grouping,
                    crate::settings::ParkGrouping::Tag,
                    "Tag",
                )
                .changed();
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.grouping,
                    crate::settings::ParkGrouping::HostnamePrefix,
                    "Hostname prefix",
                )
                .changed();
            ui.separator();
            ui.label("Sort hosts by");
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.sort,
                    crate::settings::ParkSort::Manual,
                    "Manual order",
                )
                .changed();
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.sort,
                    crate::settings::ParkSort::Recent,
                    "Recently connected",
                )
                .changed();
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.sort,
                    crate::settings::ParkSort::Name,
                    "Name",
                )
                .changed();
            ui.separator();
            ui.label("Row density");
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.density,
                    crate::settings::ParkDensity::Comfortable,
                    "Comfortable",
                )
                .changed();
            save_settings |= ui
                .selectable_value(
                    &mut self.settings.server_park.density,
                    crate::settings::ParkDensity::Compact,
                    "Compact",
                )
                .changed();
        });
        if save_settings {
            self.save_settings();
        }
    }

    pub(super) fn show_bundle_dialog(&mut self) {
        self.show_bundle_dialog_for(None);
    }

    pub(super) fn show_bundle_dialog_for(&mut self, export_names: Option<Vec<String>>) {
        self.profile_dialog = Some(ProfileDialog::Bundles {
            import: Default::default(),
            export: Default::default(),
            export_names,
        });
    }

    pub(super) fn park_list(&mut self, ui: &mut Ui, t: &Tokens, ctx: &egui::Context) {
        let previous_filter = self.park_filter.clone();
        let other_text_has_focus;
        if self.settings.server_park.grouping == crate::settings::ParkGrouping::Flat {
            self.park_filter = Default::default();
            other_text_has_focus = ctx.egui_wants_keyboard_input();
        } else {
            let search = ui.add(
                egui::TextEdit::singleline(&mut self.park_filter.text)
                    .hint_text("Search hosts, users, tags, profiles")
                    .desired_width(ui.available_width()),
            );
            search.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::Role::TextInput,
                    true,
                    "Search hosts, users, tags, profiles",
                )
            });
            other_text_has_focus = ctx.egui_wants_keyboard_input() && !search.has_focus();
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.park_filter.failed_only, "Failed");
                ui.checkbox(&mut self.park_filter.connected_only, "Connected");
                ui.checkbox(&mut self.park_filter.favourites_only, "Favourites");
                if theme::icon_button(
                    ui,
                    crate::icons::LAYER_GROUP,
                    "Select all matching",
                    "Select all matching",
                    true,
                )
                .clicked()
                {
                    let ids = self
                        .park_index
                        .matching_ids(&self.park_rows, &self.park_filter);
                    self.park_selection.select_all_visible(&ids);
                }
            });
        }
        if previous_filter != self.park_filter {
            let ids = self
                .park_index
                .matching_ids(&self.park_rows, &self.park_filter);
            self.park_selection.retain_visible(&ids);
        }
        if ctx.input(|input| input.key_pressed(egui::Key::Escape)) {
            if !self.park_filter.text.is_empty()
                || self.park_filter.failed_only
                || self.park_filter.connected_only
                || self.park_filter.favourites_only
            {
                self.park_filter = Default::default();
            } else {
                self.park_selection = Default::default();
            }
        }
        let mut ids: Vec<String> = self
            .park_index
            .matching_ids(&self.park_rows, &self.park_filter)
            .into_iter()
            .map(str::to_owned)
            .collect();
        
        if self.settings.server_park.grouping == crate::settings::ParkGrouping::Flat {
            let rows: HashMap<_, _> = self
                .park_rows
                .iter()
                .map(|row| (row.id.as_str(), row))
                .collect();
            ids.sort_by(|a, b| {
                let (a, b) = (rows[a.as_str()], rows[b.as_str()]);
                match self.settings.server_park.sort {
                    crate::settings::ParkSort::Manual => a
                        .order
                        .cmp(&b.order)
                        .then_with(|| a.profile_name.cmp(&b.profile_name)),
                    crate::settings::ParkSort::Recent => {
                        let a_ts = self
                            .settings
                            .server_park
                            .last_connected
                            .get(&a.profile_name)
                            .copied()
                            .unwrap_or(0);
                        let b_ts = self
                            .settings
                            .server_park
                            .last_connected
                            .get(&b.profile_name)
                            .copied()
                            .unwrap_or(0);
                        b_ts.cmp(&a_ts)
                            .then_with(|| a.profile_name.cmp(&b.profile_name))
                    }
                    crate::settings::ParkSort::Name => {
                        a.profile_name.cmp(&b.profile_name)
                    }
                }
            });
        }
        if self.settings.server_park.grouping != crate::settings::ParkGrouping::Flat {
            ui.label(
                RichText::new(format!(
                    "Showing {} of {} hosts",
                    ids.len(),
                    self.park_rows.len()
                ))
                .small()
                .color(t.text_dim),
            );
        }
        let selected_rows: Vec<crate::server_park::ParkRow> = self
            .park_rows
            .iter()
            .filter(|row| self.park_selection.selected.contains(&row.id))
            .cloned()
            .collect();
        if selected_rows.len() > 1 {
            let (mut connect, mut disconnect, mut export, mut delete) =
                (false, false, false, false);
            ui.horizontal_wrapped(|ui| {
                if theme::icon_button(
                    ui,
                    crate::icons::PLUG,
                    "Connect selected",
                    "Connect selected",
                    true,
                )
                .clicked()
                {
                    connect = true;
                }
                if theme::icon_button(
                    ui,
                    crate::icons::CIRCLE_MINUS,
                    "Disconnect selected",
                    "Disconnect selected",
                    true,
                )
                .clicked()
                {
                    disconnect = true;
                }
                if theme::icon_button(
                    ui,
                    crate::icons::FILE_ARROW_UP,
                    "Export selected",
                    "Export selected",
                    true,
                )
                .clicked()
                {
                    export = true;
                }
                if theme::icon_button(
                    ui,
                    crate::icons::TRASH,
                    "Delete selected",
                    "Delete selected",
                    true,
                )
                .clicked()
                {
                    delete = true;
                }
            });
            if connect {
                for row in &selected_rows {
                    if row.unsaved {
                        self.log_in();
                    } else {
                        self.connect(&row.profile_name, None);
                    }
                }
            }
            if disconnect {
                for row in &selected_rows {
                    if let Some(session) = self.core.sessions().into_iter().find(|session| {
                        session.profile.name == row.profile_name && !session.session.is_closed()
                    }) {
                        self.log_out_session(session.id, &row.profile_name);
                    }
                }
            }
            if export {
                let names = selected_rows
                    .iter()
                    .filter(|row| !row.unsaved)
                    .map(|row| row.profile_name.clone())
                    .collect::<Vec<_>>();
                if names.is_empty() {
                    self.log(
                        LogLevel::Warning,
                        "Select at least one saved host to export.",
                    );
                } else {
                    self.show_bundle_dialog_for(Some(names));
                }
            }
            if delete {
                let mut failures = Vec::new();
                for row in selected_rows.iter().filter(|row| !row.unsaved) {
                    if let Err(error) = audit::observe(
                        self.core.delete_profile(&row.profile_name),
                        "gui",
                        "park_list",
                        file!(),
                        line!(),
                    ) {
                        failures.push(format!("{}: {error}", row.profile_name));
                    }
                }
                self.reload_profiles();
                if failures.is_empty() {
                    self.log(LogLevel::Info, "Deleted selected profiles.");
                } else {
                    self.log(
                        LogLevel::Error,
                        format!(
                            "Some selected profiles could not be deleted: {}",
                            failures.join("; ")
                        ),
                    );
                }
            }
        }
        if ids.is_empty() {
            if self.park_rows.is_empty() {
                ui.label(
                    RichText::new("No saved hosts yet. Create a host or import a profile.")
                        .color(t.text_dim),
                );
            } else {
                ui.label(
                    RichText::new("No hosts match the current search and filters.")
                        .color(t.text_dim),
                );
                if ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Clear search and filters")).clicked() {
                    self.park_filter = Default::default();
                }
            }
            return;
        }
        let rows_by_id: HashMap<String, crate::server_park::ParkRow> = self
            .park_rows
            .iter()
            .cloned()
            .map(|row| (row.id.clone(), row))
            .collect();
        let grouping = self.settings.server_park.grouping;
        let groups = crate::server_park::groups(
            &self.park_rows,
            &ids.iter().map(String::as_str).collect::<Vec<_>>(),
            grouping,
        );
        let mut entries = Vec::new();
        for group in groups {
            if grouping != crate::settings::ParkGrouping::Flat {
                let label = match &group.key {
                    crate::server_park::GroupKey::Tag(tag) => tag.clone(),
                    crate::server_park::GroupKey::HostnamePrefix(prefix) => prefix.clone(),
                    crate::server_park::GroupKey::Flat => "Hosts".into(),
                };
                entries.push(ParkListEntry::Group {
                    key: group.key.clone(),
                    label,
                    count: group.row_ids.len(),
                    state: group.state,
                });
                if self.park_collapsed.contains(&group.key) {
                    continue;
                }
            }
            entries.extend(group.row_ids.into_iter().map(ParkListEntry::Host));
        }
        
        
        let displayed_ids: Vec<String> = entries
            .iter()
            .filter_map(|entry| match entry {
                ParkListEntry::Host(id) => Some(id.clone()),
                ParkListEntry::Group { .. } => None,
            })
            .collect();
        let row_height = 26.0;
        
        
        
        let moved = if other_text_has_focus {
            None
        } else {
            ctx.input(|input| {
                if input.key_pressed(egui::Key::ArrowDown) {
                    Some((1, input.modifiers.shift))
                } else if input.key_pressed(egui::Key::ArrowUp) {
                    Some((-1, input.modifiers.shift))
                } else {
                    None
                }
            })
        };
        if let Some((delta, extend)) = moved {
            let visible: Vec<&str> = displayed_ids.iter().map(String::as_str).collect();
            let active = self
                .park_selection
                .move_active(delta, &visible)
                .map(str::to_owned);
            if let Some(id) = active {
                if extend {
                    self.park_selection.click(&id, false, true, &visible);
                } else {
                    self.park_selection.selected.clear();
                    self.park_selection.selected.insert(id.clone());
                }
                self.park_scroll_to = Some(id);
            }
        }
        if !other_text_has_focus && ctx.input(|input| input.key_pressed(egui::Key::Space)) {
            self.park_selection.toggle_active();
        }
        let scroll_to = self
            .park_scroll_to
            .take()
            .and_then(|id| {
                entries.iter().position(
                    |entry| matches!(entry, ParkListEntry::Host(candidate) if candidate == &id),
                )
            })
            .map(|index| index as f32 * row_height);
        let mut list = egui::ScrollArea::vertical().auto_shrink([false, false]);
        if let Some(offset) = scroll_to {
            list = list.vertical_scroll_offset(offset);
        }
        list
            .id_salt("server-park-virtual-list")
            .show_rows(ui, row_height, entries.len(), |ui, range| {
                for index in range {
                    let Some(entry) = entries.get(index).cloned() else { continue };
                    if let ParkListEntry::Group { key, label, count, state } = entry {
                        let (state_name, glyph, color) = match state {
                            crate::server_park::ParkState::Connected => ("Connected", crate::icons::PLUG_CIRCLE_CHECK, Color32::from_rgb(40, 180, 90)),
                            crate::server_park::ParkState::Connecting => ("Connecting", crate::icons::HOURGLASS_HALF, t.accent),
                            crate::server_park::ParkState::Failed => ("Failed", crate::icons::TRIANGLE_EXCLAMATION, t.danger),
                            crate::server_park::ParkState::Idle => ("Idle", crate::icons::CIRCLE_MINUS, t.text_faint),
                        };
                        let collapsed = self.park_collapsed.contains(&key);
                        let mut clicked = false;
                        ui.horizontal(|ui| {
                            let response = ui.add(crate::buttons::Button::cell(if collapsed { crate::icons::CHEVRON_RIGHT } else { crate::icons::CHEVRON_DOWN }, if collapsed { "Expand group" } else { "Collapse group" }));
                            response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, format!("{} group {label}, {count} hosts, {state_name}", if collapsed { "Expand" } else { "Collapse" })));
                            clicked = response.clicked();
                            ui.label(format!("{label} · {count} hosts · {state_name}"));
                            ui.label(RichText::new(glyph).family(egui::FontFamily::Name(crate::icons::FAMILY.into())).color(color));
                        });
                        if clicked {
                            if collapsed { self.park_collapsed.remove(&key); } else { self.park_collapsed.insert(key); }
                        }
                        continue;
                    }
                    let ParkListEntry::Host(id) = entry else { continue };
                    let Some(row) = rows_by_id.get(&id).cloned() else { continue };
                    let state_name = match row.state {
                        crate::server_park::ParkState::Connected => "Connected",
                        crate::server_park::ParkState::Connecting => "Connecting",
                        crate::server_park::ParkState::Failed => "Failed",
                        crate::server_park::ParkState::Idle => "Idle",
                    };
                    let color = match row.state {
                        crate::server_park::ParkState::Connected => Color32::from_rgb(40, 180, 90),
                        crate::server_park::ParkState::Connecting => t.accent,
                        crate::server_park::ParkState::Failed => t.danger,
                        crate::server_park::ParkState::Idle => t.text_faint,
                    };
                    let selected = self.park_selection.selected.contains(&row.id);
                    let title = row.profile_name.clone();
                    let identity = format!("{}@{}:{}", row.user, row.host, row.port);
                    let outcome = row.outcome.map(profile_attempt_result_label).unwrap_or_else(|| "Not tried".into());
                    let mut fav_toggled = false;
                    let row_response = {
                        let (row_rect, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), row_height),
                            Sense::hover(),
                        );
                        let fill = if selected {
                            Some(ui.style().visuals.selection.bg_fill)
                        } else if ui.rect_contains_pointer(row_rect) {
                            Some(ui.style().visuals.widgets.hovered.bg_fill)
                        } else {
                            None
                        };
                        if let Some(fill) = fill {
                            ui.painter().rect_filled(row_rect, 3.0, fill);
                        }
                        ui.painter().line_segment(
                            [row_rect.left_bottom(), row_rect.right_bottom()],
                            egui::Stroke::new(1.0, t.card_border),
                        );
                        let content_rect = row_rect.shrink2(Vec2::new(8.0, 4.0));
                        let star_width = 18.0;
                        let has_file = self
                            .settings
                            .server_park
                            .profile_files
                            .contains_key(&row.profile_name);
                        let file_width = if has_file { 16.0 } else { 0.0 };
                        let star_rect = egui::Rect::from_min_size(
                            egui::pos2(content_rect.right() - star_width, content_rect.top()),
                            Vec2::new(star_width, content_rect.height()),
                        );
                        let file_rect = egui::Rect::from_min_size(
                            egui::pos2(
                                content_rect.right() - star_width - file_width,
                                content_rect.top(),
                            ),
                            Vec2::new(file_width, content_rect.height()),
                        );
                        ui.scope_builder(
                            egui::UiBuilder::new().max_rect(content_rect),
                            |ui| {
                                
                                let width = ui.available_width();
                                let dot_width = 16.0;
                                let text_width = (width - dot_width - star_width - file_width).max(0.0);
                                let host_port = format!("{}:{}", row.host, row.port);
                                let tag_tint = row.tag.as_deref().map(crate::server_park::tag_color);
                                let cells = [
                                    (title.as_str(), 0.34, true),
                                    (host_port.as_str(), 0.42, false),
                                    (row.user.as_str(), 0.24, false),
                                ];
                                let mut x = content_rect.left();
                                let dot = egui::Rect::from_min_size(
                                    egui::pos2(x, content_rect.top()),
                                    Vec2::new(dot_width, content_rect.height()),
                                );
                                ui.painter().circle_filled(dot.center(), 3.5, color);
                                let state_marker = ui.allocate_rect(dot, Sense::hover());
                                state_marker.widget_info(|| egui::WidgetInfo::labeled(
                                    egui::Role::Image, true, format!("{state_name} state"),
                                ));
                                x += dot_width;
                                for (value, proportion, strong) in cells {
                                    let rect = egui::Rect::from_min_size(
                                        egui::pos2(x, content_rect.top()),
                                        Vec2::new(text_width * proportion, content_rect.height()),
                                    );
                                    let color = if strong { tag_tint.unwrap_or(t.text_dim) } else { t.text_dim };
                                    let text = RichText::new(value).color(color);
                                    ui.put(rect, egui::Label::new(if strong { text.strong() } else { text }).truncate());
                                    x += rect.width();
                                }
                                if has_file {
                                    ui.painter().text(
                                        file_rect.center(),
                                        egui::Align2::CENTER_CENTER,
                                        crate::icons::FILE,
                                        egui::FontId::new(
                                            12.0,
                                            egui::FontFamily::Name(crate::icons::FAMILY.into()),
                                        ),
                                        t.text_faint,
                                    );
                                }
                            },
                        );
                        let star_resp = ui.push_id(("server-park-fav", row.id.as_str()), |ui| {
                            ui.put(star_rect, crate::buttons::Button::cell(crate::icons::STAR,
                                format!("Toggle favorite for {}", row.profile_name))
                                .selected(row.favourite)
                                .icon_color(if row.favourite { Color32::from_rgb(245, 190, 40) } else { t.text_faint }))
                        }).inner;
                        if star_resp.clicked() {
                            fav_toggled = true;
                        }
                        if has_file {
                            ui.interact(
                                file_rect,
                                ui.make_persistent_id(("server-park-file", row.id.as_str())),
                                Sense::hover(),
                            )
                            .on_hover_text("Profile file on disk");
                        }
                        ui.interact(
                            row_rect,
                            ui.make_persistent_id(("server-park-row", row.id.as_str())),
                            Sense::click(),
                        )
                    };
                    if fav_toggled {
                        self.toggle_favourite(&row.id);
                    }
                    let file_line = self
                        .settings
                        .server_park
                        .profile_files
                        .get(&row.profile_name)
                        .map(|f| format!("\nProfile file: {f}"))
                        .unwrap_or_default();
                    let last_line = self
                        .settings
                        .server_park
                        .last_connected
                        .get(&row.profile_name)
                        .map(|ts| {
                            format!(
                                "\nLast connected {}",
                                crate::settings::relative_time(*ts)
                            )
                        })
                        .unwrap_or_default();
                    let response = row_response.on_hover_text(format!("{}\n{identity}\n{state_name} · {outcome}\n{}{file_line}{last_line}", row.profile_name, row.tag.as_deref().unwrap_or("Untagged")));
                    let favorite_name = if row.favourite { "favorite" } else { "not favorite" };
                    let tag_name = row.tag.as_deref().unwrap_or("untagged");
                    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::ListItem, true, selected, format!("{state_name}: {} {identity}, profile {}, {outcome}, tag {tag_name}, {favorite_name}", row.host, row.profile_name)));
                    if response.clicked() {
                        let modifiers = ctx.input(|input| input.modifiers);
                        let visible: Vec<&str> = displayed_ids.iter().map(String::as_str).collect();
                        self.park_selection.click(&row.id, modifiers.ctrl || modifiers.command, modifiers.shift, &visible);
                    }
                    if response.double_clicked() {
                        if row.unsaved { self.log_in(); } else { self.connect(&row.profile_name, None); }
                    }
                    response.context_menu(|ui| {
                        if ui.add(crate::buttons::Button::new(crate::icons::SIGN_IN, if row.unsaved { "Save and connect" } else { "Connect / reconnect" })).clicked() {
                            if row.unsaved { self.log_in(); } else { self.connect(&row.profile_name, None); }
                            ui.close();
                        }
                        if !row.unsaved {
                            if let Some(session) = self.live_session_for(&row.profile_name) {
                                if ui.add(crate::buttons::Button::new(crate::icons::SIGN_OUT, "Disconnect")).clicked() { self.log_out_session(session.id, &row.profile_name); ui.close(); }
                            }
                            for (icon, label, kind) in [
                                (crate::icons::TERMINAL, "Open terminal", WindowKind::Terminal),
                                (crate::icons::FOLDER_OPEN, "Open SFTP", WindowKind::Sftp),
                                (crate::icons::DISPLAY, "Open RDP", WindowKind::Rdp),
                                (crate::icons::DISPLAY, "Open VNC", WindowKind::Vnc),
                                (crate::icons::TERMINAL, "Open Mosh", WindowKind::Mosh),
                                (crate::icons::TERMINAL, "Open Telnet", WindowKind::Telnet),
                                (crate::icons::FOLDER_OPEN, "Open SMB", WindowKind::Smb),
                                (crate::icons::PLUG, "Open Serial", WindowKind::Serial),
                                (crate::icons::DISPLAY, "Open System Monitor", WindowKind::System),
                            ] {
                                if ui.add(crate::buttons::Button::new(icon, label)).clicked() {
                                    self.open_profile_window(ctx, &row.profile_name, kind);
                                    ui.close();
                                }
                            }
                            ui.separator();
                        }
                        if row.unsaved {
                            if ui.add(crate::buttons::Button::new(crate::icons::SAVE, "Save host as profile")).clicked() {
                                match audit::observe(self.commit_form(), "gui", "park_list", file!(), line!()) {
                                    Ok(name) => { self.log(LogLevel::Info, format!("Saved host as profile '{name}'.")); self.reload_profiles(); }
                                    Err(error) => self.log(LogLevel::Error, format!("Could not save host: {error}")),
                                }
                                ui.close();
                            }
                        } else if ui.add(crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Edit profile")).clicked() {
                            self.load_profile(&row.profile_name);
                            ui.close();
                        }
                        if !row.unsaved {
                            if ui.add(crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Rename profile")).clicked() {
                                self.duplicate_profile(&row.profile_name);
                                ui.close();
                            }
                            if ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Delete profile")).clicked() {
                                match audit::observe(self.core.delete_profile(&row.profile_name), "gui", "park_list", file!(), line!()) {
                                    Ok(()) => { self.log(LogLevel::Info, format!("Deleted profile '{}'.", row.profile_name)); self.reload_profiles(); }
                                    Err(error) => self.log(LogLevel::Error, format!("Could not delete profile '{}': {error}", row.profile_name)),
                                }
                                ui.close();
                            }
                            if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy connection string")).clicked() {
                                ctx.copy_text(row.connection_string());
                                ui.close();
                            }
                            if ui.add(crate::buttons::Button::new(crate::icons::ARROW_UP, "Move up")).clicked() {
                                self.move_profile(&row.id, true);
                                ui.close();
                            }
                            if ui.add(crate::buttons::Button::new(crate::icons::ARROW_DOWN, "Move down")).clicked() {
                                self.move_profile(&row.id, false);
                                ui.close();
                            }
                            if ui.add(crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Reveal profile file")).clicked() {
                                self.reveal_profile_file(&row.profile_name);
                                ui.close();
                            }
                            let startup = self
                                .core
                                .get_profile_preferences(&row.profile_name)
                                .map(|(_, p)| p.park.connect_on_startup)
                                .unwrap_or(false);
                            let mut toggle = startup;
                            if ui.checkbox(&mut toggle, "Connect on startup").changed() {
                                let result = self
                                    .core
                                    .get_profile_preferences(&row.profile_name)
                                    .and_then(|(revision, mut preferences)| {
                                        preferences.park.connect_on_startup = toggle;
                                        self.core
                                            .save_profile_preferences(&row.profile_name, revision, &preferences)
                                            .map(|_| ())
                                    });
                                match audit::observe(result, "gui", "park_list", file!(), line!()) {
                                    Ok(()) => self.reload_profiles(),
                                    Err(error) => self
                                        .log(LogLevel::Error, format!("Could not save startup flag: {error}")),
                                }
                                ui.close();
                            }
                        }
                        ui.separator();
                        ui.label("Host tag (travels with this profile)");
                        let tag_text = self.park_tag_drafts.entry(row.id.clone()).or_insert_with(|| row.tag.clone().unwrap_or_default());
                        let tag_editor = ui.text_edit_singleline(tag_text);
                        tag_editor.widget_info(|| egui::WidgetInfo::labeled(egui::Role::TextInput, true, format!("Host tag for {}", row.profile_name)));
                        if ui.add(crate::buttons::Button::new(crate::icons::SAVE, "Save tag")).clicked() {
                            let tag = self.park_tag_drafts.get(&row.id).map(|value| value.trim().to_owned()).unwrap_or_default();
                            if row.unsaved {
                                self.form.preferences.park.tag = (!tag.is_empty()).then_some(tag);
                            } else {
                                let result = self.core.get_profile_preferences(&row.profile_name).and_then(|(revision, mut preferences)| {
                                    preferences.park.tag = (!tag.is_empty()).then_some(tag);
                                    self.core.save_profile_preferences(&row.profile_name, revision, &preferences).map(|_| ())
                                });
                                match audit::observe(result, "gui", "park_list", file!(), line!()) {
                                    Ok(()) => self.reload_profiles(),
                                    Err(error) => self.log(LogLevel::Error, format!("Could not save host tag: {error}")),
                                }
                            }
                            ui.close();
                        }
                    });
                }
            });
        if !other_text_has_focus && ctx.input(|input| input.key_pressed(egui::Key::Enter)) {
            if let Some(name) = self
                .park_rows
                .iter()
                .find(|row| self.park_selection.active.as_deref() == Some(&row.id))
                .map(|row| row.profile_name.clone())
            {
                self.connect(&name, None);
            }
        }
    }

    
}

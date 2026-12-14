use super::*;

impl BrosshApp {
    pub(super) fn log_preview(&mut self, ui: &mut Ui, t: &Tokens) {
        Frame::new()
            .fill(t.field)
            .stroke(Stroke::new(1.0, t.field_border))
            .corner_radius(CornerRadius::same(t.radius_sm as u8))
            .inner_margin(Margin::symmetric(4, 3))
            .show(ui, |ui| {
                ui.set_min_size(Vec2::new(ui.available_width(), LOG_HEIGHT - 8.0));
                ui.set_max_height(LOG_HEIGHT - 8.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.log_filter_text)
                            .hint_text("Filter log text")
                            .desired_width(180.0),
                    );
                    for (label, index) in [("Info", 0), ("Warn", 1), ("Error", 2)] {
                        ui.checkbox(&mut self.log_levels[index], label);
                    }
                    let shown = self
                        .log
                        .iter()
                        .filter(|entry| self.log_entry_visible(entry))
                        .count();
                    let hidden = self.log.len().saturating_sub(shown);
                    ui.label(format!("{hidden} hidden"));
                });
                let area = egui::ScrollArea::vertical()
                    .id_salt("log-preview")
                    .auto_shrink([false, false])
                    .stick_to_bottom(true);
                area.show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let mono = theme::mono(11.5);
                    for entry in &self.log {
                        if !self.log_entry_visible(entry) {
                            continue;
                        }
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            severity_icon(ui, t, entry.level);
                            ui.label(
                                RichText::new(&entry.time)
                                    .font(mono.clone())
                                    .color(t.text_dim),
                            );
                            let color = match entry.level {
                                LogLevel::Info => t.text,
                                LogLevel::Warning => t.warning,
                                LogLevel::Error => t.danger,
                            };
                            ui.add(
                                egui::Label::new(RichText::new(&entry.text).color(color)).wrap(),
                            );
                        });
                    }
                    if self.log.len() != self.log_seen {
                        self.log_follow = 3;
                    }
                    if self.log_follow > 0 {
                        ui.scroll_to_cursor(Some(Align::BOTTOM));
                        self.log_follow -= 1;
                        ui.ctx().request_repaint();
                    }
                });
            });
        self.log_seen = self.log.len();
    }

    pub(super) fn log_entry_visible(&self, entry: &LogEntry) -> bool {
        let severity = match entry.level {
            LogLevel::Info => self.log_levels[0],
            LogLevel::Warning => self.log_levels[1],
            LogLevel::Error => self.log_levels[2],
        };
        severity
            && (self.log_filter_text.is_empty()
                || entry
                    .text
                    .to_lowercase()
                    .contains(&self.log_filter_text.to_lowercase()))
    }

    

    
    
}


use crate::{
    scrollback_search::ScrollbackSearch, terminal::KeyOwner, terminal_actions::TerminalAction,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Commands,
    Sessions,
    Hits,
}
pub fn prefix(text: &str) -> (Option<Group>, &str) {
    match text.chars().next() {
        Some('>') => (Some(Group::Commands), text[1..].trim_start()),
        Some(':') => (Some(Group::Sessions), text[1..].trim_start()),
        Some('/') => (Some(Group::Hits), text[1..].trim_start()),
        _ => (None, text),
    }
}
#[derive(Clone, Debug)]
pub enum Target {
    Command(TerminalAction),
    Session(egui::ViewportId),
    Hit(String),
}
#[derive(Clone, Debug)]
pub struct Row {
    pub group: Group,
    pub label: String,
    pub target: Target,
    pub reason: Option<&'static str>,
}
pub struct CommandPalette {
    pub open: bool,
    pub settings_requested: bool,
    pub network_scanner_requested: bool,
    pub session_requested: Option<egui::ViewportId>,
    pub query: String,
    pub selected: usize,
    pub previous: KeyOwner,
    pub search: ScrollbackSearch,
    pub sessions: Vec<(String, egui::ViewportId)>,
    field: egui::Id,
}
impl CommandPalette {
    pub fn new(id: impl std::hash::Hash + std::fmt::Debug) -> Self {
        Self {
            open: false,
            settings_requested: false,
            network_scanner_requested: false,
            session_requested: None,
            query: String::new(),
            selected: 0,
            previous: KeyOwner::Emulator,
            field: egui::Id::unique(("palette", &id)),
            search: ScrollbackSearch::new(("palette", id)),
            sessions: Vec::new(),
        }
    }
    pub fn open(&mut self, ctx: &egui::Context, owner: KeyOwner) {
        if !self.open {
            self.previous = owner;
            self.query.clear();
            self.selected = 0;
        }
        self.open = true;
        self.search.open(ctx, owner);
        ctx.memory_mut(|m| m.request_focus(self.field));
    }
    pub fn release(&mut self, ctx: &egui::Context) {
        ctx.memory_mut(|m| m.surrender_focus(self.field));
        ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(self.field));
        self.search.release();
    }
    pub fn close(&mut self, ctx: &egui::Context) -> KeyOwner {
        self.open = false;
        self.search.close();
        self.release(ctx);
        self.previous
    }
    pub fn rows(&self, reason: impl Fn(TerminalAction) -> Option<&'static str>) -> Vec<Row> {
        let (group, query) = prefix(&self.query);
        let needle = query.to_lowercase();
        let mut rows = Vec::new();
        if group.is_none() || group == Some(Group::Commands) {
            for a in
                TerminalAction::catalogue().filter(|a| a.label().to_lowercase().contains(&needle))
            {
                rows.push(Row {
                    group: Group::Commands,
                    label: a.label().into(),
                    target: Target::Command(a),
                    reason: reason(a),
                });
            }
        }
        if group.is_none() || group == Some(Group::Sessions) {
            for (title, id) in &self.sessions {
                if title.to_lowercase().contains(&needle) {
                    rows.push(Row {
                        group: Group::Sessions,
                        label: title.clone(),
                        target: Target::Session(*id),
                        reason: None,
                    });
                }
            }
        }
        if (group.is_none() || group == Some(Group::Hits))
            && !query.is_empty()
            && self.search.counter() != "…"
        {
            for hit in self.search.hits() {
                rows.push(Row {
                    group: Group::Hits,
                    label: format!(
                        "{} — line {}, column {}",
                        query,
                        hit.line,
                        hit.start_col + 1
                    ),
                    target: Target::Hit(query.into()),
                    reason: None,
                });
            }
        }
        rows
    }
    pub fn step(&mut self, delta: isize, n: usize) {
        if n > 0 {
            self.selected = (self.selected as isize + delta).rem_euclid(n as isize) as usize;
        }
    }
    pub fn complete(&mut self, row: &Row) {
        if row.group == Group::Sessions {
            self.query = format!(":{}", row.label);
            self.selected = 0;
        }
    }
    pub fn run(&mut self, ctx: &egui::Context, row: &Row) -> Option<Target> {
        if row.reason.is_some() {
            return None;
        }
        self.close(ctx);
        Some(row.target.clone())
    }
    pub fn empty(group: Group, query: &str) -> &'static str {
        match group {
            Group::Commands => "No matching commands",
            Group::Sessions => "No matching open sessions or tabs",
            Group::Hits if query.is_empty() => "No query — type to search scrollback",
            Group::Hits => "No scrollback hits",
        }
    }
    pub fn ui(&mut self, ctx: &egui::Context, rows: &[Row]) -> (bool, Option<Target>) {
        let mut close = false;
        let mut run = false;
        ctx.input_mut(|i| {
            close = i.consume_key(egui::Modifiers::NONE, egui::Key::Escape);
            for (key, delta) in [
                (egui::Key::ArrowUp, -1),
                (egui::Key::ArrowDown, 1),
                (egui::Key::PageUp, -8),
                (egui::Key::PageDown, 8),
            ] {
                if i.consume_key(egui::Modifiers::NONE, key) {
                    self.step(delta, rows.len());
                }
            }
            if i.consume_key(egui::Modifiers::NONE, egui::Key::Tab) {
                if let Some(row) = rows.get(self.selected) {
                    self.complete(row);
                }
            }
            run = i.consume_key(egui::Modifiers::NONE, egui::Key::Enter);
        });
        self.selected = self.selected.min(rows.len().saturating_sub(1));
        let dialog = crate::dialogs::Dialog::new("Command palette")
            .id(self.field.with("window"))
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .fixed_size(egui::vec2(
                (ctx.content_rect().width() * 0.6).min(640.0),
                280.0,
            ))
            
            .resizable(false)
            .show(ctx, |ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.query)
                        .id(self.field)
                        .hint_text("Filter commands, :sessions, /scrollback")
                        .desired_width(f32::INFINITY),
                );
                r.request_focus();
                if r.changed() {
                    self.selected = 0;
                }
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .show(ui, |ui| {
                        let (filter, query) = prefix(&self.query);
                        for group in [Group::Commands, Group::Sessions, Group::Hits] {
                            if filter.is_some_and(|f| f != group) {
                                continue;
                            }
                            ui.weak(match group {
                                Group::Commands => "Commands",
                                Group::Sessions => "Sessions and tabs",
                                Group::Hits => "Scrollback",
                            });
                            if !rows.iter().any(|r| r.group == group) {
                                ui.weak(Self::empty(group, query));
                            }
                            for (i, row) in
                                rows.iter().enumerate().filter(|(_, r)| r.group == group)
                            {
                                ui.horizontal(|ui| {
                                    let icon = match &row.target {
                                        Target::Command(action) => action.icon(),
                                        Target::Session(_) => crate::icons::TERMINAL,
                                        Target::Hit(_) => crate::icons::MAGNIFYING_GLASS,
                                    };
                                    let r = ui.add_enabled(
                                        row.reason.is_none(),
                                        crate::buttons::Button::selectable(i == self.selected, icon, &row.label),
                                    );
                                    if r.clicked() {
                                        self.selected = i;
                                        run = true;
                                    }
                                    if i == self.selected {
                                        r.scroll_to_me(None);
                                    }
                                    if let Target::Command(a) = row.target {
                                        ui.weak(a.keys());
                                    }
                                });
                                if let Some(reason) = row.reason {
                                    ui.weak(reason);
                                }
                            }
                        }
                    });
            });
        if dialog.should_close() { close = true; run = false; self.close(ctx); }
        let target = if run {
            rows.get(self.selected).and_then(|r| self.run(ctx, r))
        } else {
            None
        };
        (close, target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_action_appears_in_the_palette() {
        let mut p = palette();
        p.query = ">Terminal settings".into();
        let rows = p.rows(|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].label, TerminalAction::TerminalSettings.label());
        assert!(matches!(
            rows[0].target,
            Target::Command(TerminalAction::TerminalSettings)
        ));
        assert!(TerminalAction::catalogue().any(|a| a == TerminalAction::TerminalSettings));
    }

    fn palette() -> CommandPalette {
        CommandPalette::new("test")
    }
    #[test]
    fn palette_prefix_parsers_split_commands_sessions_hits() {
        for (s, g, q) in [
            ("> Copy", Some(Group::Commands), "Copy"),
            (":tab", Some(Group::Sessions), "tab"),
            ("/err", Some(Group::Hits), "err"),
            ("all", None, "all"),
        ] {
            assert_eq!(prefix(s), (g, q));
        }
    }
    #[test]
    fn palette_filter_is_case_insensitive() {
        let mut p = palette();
        p.query = ">cOpY".into();
        assert_eq!(p.rows(|_| None)[0].label, TerminalAction::Copy.label());
    }
    #[test]
    fn palette_up_and_down_move_the_cursor() {
        let mut p = palette();
        p.step(-1, 10);
        assert_eq!(p.selected, 9);
        p.step(1, 10);
        assert_eq!(p.selected, 0);
        p.step(8, 10);
        assert_eq!(p.selected, 8);
        p.step(-8, 10);
        assert_eq!(p.selected, 0);
    }
    #[test]
    fn palette_enter_closes_before_dispatching() {
        let mut p = palette();
        let ctx = egui::Context::default();
        p.open(&ctx, KeyOwner::Emulator);
        let row = p.rows(|_| None).remove(0);
        assert!(p.run(&ctx, &row).is_some());
        assert!(!p.open);
    }
    #[test]
    fn palette_disabled_row_does_not_run_and_stays_open() {
        let mut p = palette();
        let ctx = egui::Context::default();
        p.open(&ctx, KeyOwner::Emulator);
        let row = p.rows(|_| Some("Select output")).remove(0);
        assert!(p.run(&ctx, &row).is_none());
        assert!(p.open);
    }
    #[test]
    fn palette_empty_state_says_so() {
        for g in [Group::Commands, Group::Sessions, Group::Hits] {
            assert!(CommandPalette::empty(g, "").starts_with("No"));
        }
    }
    #[test]
    fn palette_tab_completes_only_session_rows() {
        let mut p = palette();
        let command = p.rows(|_| None).remove(0);
        p.complete(&command);
        assert!(p.query.is_empty());
        p.sessions
            .push(("Production".into(), egui::ViewportId::ROOT));
        p.query = ":prod".into();
        let row = p.rows(|_| None).remove(0);
        p.complete(&row);
        assert_eq!(p.query, ":Production");
    }
    #[test]
    fn palette_catalogue_covers_every_action_without_a_second_list() {
        let all: Vec<_> = TerminalAction::catalogue().collect();
        assert_eq!(all.len(), TerminalAction::ALL.len());
        for a in TerminalAction::ALL {
            assert_eq!(all.iter().filter(|b| *b == a).count(), 1);
        }
        assert_eq!(&all[..TerminalAction::TOOLBAR.len()], &TerminalAction::TOOLBAR);
    }
}

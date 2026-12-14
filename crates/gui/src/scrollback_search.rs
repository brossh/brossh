























use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::TermMode;
use egui::{Id, Key, Modifiers};
use egui_term::{BackendCommand, SearchLine, TerminalBackend};

use crate::icons;
use crate::terminal::KeyOwner;
use crate::theme::icon_button;


pub const LINE_CAP: usize = 100_000;

pub const HIT_CAP: usize = 10_000;

pub const DEBOUNCE: f64 = 0.120;


pub const FIELD_LABEL: &str = "Search output";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub lines: usize,
    pub hits: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            lines: LINE_CAP,
            hits: HIT_CAP,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchQuery {
    pub text: String,
    
    pub case_sensitive: bool,
}




#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub line: i32,
    pub start_col: usize,
    pub end_col: usize,
}

impl Match {
    
    pub fn points(self, columns: usize) -> (Point, Point) {
        let columns = columns.max(1);
        let at = |cell: usize| {
            Point::new(
                Line(self.line + (cell / columns) as i32),
                Column(cell % columns),
            )
        };
        (at(self.start_col), at(self.end_col))
    }
}


#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hits {
    pub matches: Vec<Match>,
    pub more: bool,
}



fn fold(c: char, case_sensitive: bool) -> char {
    if case_sensitive {
        c
    } else if c.is_ascii() {
        c.to_ascii_lowercase()
    } else {
        let mut lower = c.to_lowercase();
        match (lower.next(), lower.next()) {
            (Some(l), None) => l,
            _ => c,
        }
    }
}





pub fn search(lines: &[SearchLine], query: &SearchQuery, max_hits: usize) -> Hits {
    let needle: Vec<char> = query
        .text
        .chars()
        .map(|c| fold(c, query.case_sensitive))
        .collect();
    let mut hits = Hits::default();
    if needle.is_empty() {
        return hits;
    }
    let needle_text: String = needle.iter().collect();
    let ascii_needle = needle_text.is_ascii();
    
    let mut lowered = String::new();
    let mut hay: Vec<char> = Vec::new();
    let mut on_line: Vec<usize> = Vec::new();
    for line in lines.iter().rev() {
        
        if line.text.len() < needle.len() {
            continue;
        }
        on_line.clear();
        if ascii_needle && line.text.is_ascii() {
            
            
            let text = if query.case_sensitive {
                line.text.as_str()
            } else {
                lowered.clear();
                lowered.push_str(&line.text);
                lowered.make_ascii_lowercase();
                lowered.as_str()
            };
            let mut from = 0;
            while let Some(i) = text[from..].find(needle_text.as_str()) {
                on_line.push(from + i);
                from += i + needle_text.len();
            }
        } else {
            hay.clear();
            hay.extend(line.text.chars().map(|c| fold(c, query.case_sensitive)));
            let mut i = 0;
            while i + needle.len() <= hay.len() {
                if hay[i] == needle[0] && hay[i..i + needle.len()] == needle[..] {
                    on_line.push(i);
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
        }
        let cell = |k: usize| {
            if line.cells.is_empty() {
                (k as u32, k as u32)
            } else {
                line.cells[k]
            }
        };
        for &i in on_line.iter().rev() {
            if hits.matches.len() == max_hits {
                hits.more = true;
                return hits;
            }
            hits.matches.push(Match {
                line: line.line,
                start_col: cell(i).0 as usize,
                end_col: cell(i + needle.len() - 1).1 as usize,
            });
        }
    }
    hits
}




pub fn scroll_delta(
    hit_line: i32,
    display_offset: usize,
    screen_lines: usize,
    history: usize,
) -> i32 {
    let middle = (screen_lines / 2) as i64;
    let wanted = (middle - i64::from(hit_line)).clamp(0, history as i64);
    (wanted - display_offset as i64) as i32
}


#[derive(Default)]
pub struct BarOutput {
    pub next: bool,
    pub previous: bool,
    pub close: bool,
    
    pub focused: bool,
}


pub struct ScrollbackSearch {
    open: bool,
    pub query: SearchQuery,
    field_id: Id,
    
    previous_owner: Option<KeyOwner>,
    hits: Hits,
    current: Option<usize>,
    
    
    found: Option<(SearchQuery, u64)>,
    
    edited_at: f64,
    
    
    text: Option<(u64, usize, Vec<SearchLine>)>,
    
    
    rows: usize,
    line_capped: bool,
    pub limits: Limits,
    
    pub runs: u64,
    
    highlights_dirty: bool,
    
    jump_pending: bool,
    focus_field: bool,
    ctx: Option<egui::Context>,
}

impl ScrollbackSearch {
    pub fn new(salt: impl std::hash::Hash + std::fmt::Debug) -> Self {
        Self {
            open: false,
            query: SearchQuery::default(),
            field_id: Id::unique(("scrollback-search", &salt)),
            previous_owner: None,
            hits: Hits::default(),
            current: None,
            found: None,
            edited_at: f64::NEG_INFINITY,
            text: None,
            rows: 0,
            line_capped: false,
            limits: Limits::default(),
            runs: 0,
            highlights_dirty: false,
            jump_pending: false,
            focus_field: false,
            ctx: None,
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn field_id(&self) -> Id {
        self.field_id
    }

    pub fn hits(&self) -> &[Match] {
        &self.hits.matches
    }

    pub fn current(&self) -> Option<usize> {
        self.current
    }

    
    pub fn open(&mut self, ctx: &egui::Context, owner: KeyOwner) {
        if !self.open {
            self.open = true;
            self.previous_owner = Some(owner);
            
            self.found = None;
            self.edited_at = f64::NEG_INFINITY;
        }
        self.ctx = Some(ctx.clone());
        self.focus_field = true;
    }

    
    
    pub fn close(&mut self) -> Option<KeyOwner> {
        if !self.open {
            return None;
        }
        self.open = false;
        self.hits = Hits::default();
        self.current = None;
        self.found = None;
        self.text = None;
        self.jump_pending = false;
        self.highlights_dirty = true;
        self.release();
        self.previous_owner.take()
    }

    
    
    pub fn release(&mut self) {
        if let Some(ctx) = self.ctx.take() {
            let id = self.field_id;
            ctx.memory_mut(|m| m.surrender_focus(id));
            ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(id));
        }
    }

    
    
    
    pub fn counter(&self) -> String {
        if self.query.text.is_empty() {
            return String::new();
        }
        let searched = self.found.as_ref().is_some_and(|(q, _)| *q == self.query);
        if !searched {
            return "…".into();
        }
        let more = if self.hits.more { "+" } else { "" };
        let n = self.hits.matches.len();
        let at = self.current.map_or(0, |i| i + 1);
        if self.line_capped {
            format!("{at}/{n}{more} in last {} lines", self.rows)
        } else {
            format!("{at}/{n}{more}")
        }
    }

    fn counter_hover(&self) -> String {
        let mut text = if self.line_capped {
            format!(
                "Searched the newest {} lines; older output is not searched.",
                self.rows
            )
        } else {
            format!("Searched all {} lines of output and scrollback.", self.rows)
        };
        if self.hits.more {
            text.push_str(&format!(
                " Only the newest {} hits are listed.",
                self.limits.hits
            ));
        }
        text
    }

    
    pub fn step(&mut self, forward: bool) {
        let n = self.hits.matches.len();
        if n == 0 {
            return;
        }
        self.current = Some(match self.current {
            None => 0,
            Some(i) if forward => (i + 1) % n,
            Some(i) => (i + n - 1) % n,
        });
        self.highlights_dirty = true;
        self.jump_pending = true;
    }

    
    
    pub fn take_keys(&mut self, ui: &mut egui::Ui) -> BarOutput {
        let mut out = BarOutput::default();
        ui.input_mut(|i| {
            
            out.previous = i.consume_key(Modifiers::SHIFT, Key::Enter);
            out.next = i.consume_key(Modifiers::NONE, Key::Enter);
            out.close = i.consume_key(Modifiers::NONE, Key::Escape);
        });
        out
    }

    
    pub fn bar(&mut self, ui: &mut egui::Ui) -> BarOutput {
        let mut out = BarOutput::default();
        let now = ui.input(|i| i.time);
        ui.horizontal(|ui| {
            let field = egui::TextEdit::singleline(&mut self.query.text)
                .id(self.field_id)
                .hint_text(FIELD_LABEL)
                .desired_width((ui.available_width() * 0.4).clamp(120.0, 360.0));
            let r = ui.add(field).on_hover_text(
                "Type to search this window's output and scrollback. Enter: next (older) hit, \
                 Shift+Enter: previous (newer), Escape: close.",
            );
            ui.ctx()
                .accesskit_node_builder(r.id, |node| node.set_label(FIELD_LABEL));
            if r.changed() {
                self.edited_at = now;
            }
            if std::mem::take(&mut self.focus_field) {
                r.request_focus();
            }
            out.focused = r.has_focus() || ui.memory(|m| m.has_focus(self.field_id));

            let counter = self.counter();
            let hover = self.counter_hover();
            ui.label(counter).on_hover_text(hover);

            let any = !self.hits.matches.is_empty();
            out.previous = icon_button(
                ui,
                icons::CHEVRON_DOWN,
                "Previous hit",
                "Previous hit: newer output, further down (Shift+Enter)",
                any,
            )
            .clicked();
            out.next = icon_button(
                ui,
                icons::CHEVRON_UP,
                "Next hit",
                "Next hit: older output, further up (Enter)",
                any,
            )
            .clicked();
            if case_toggle(ui, self.query.case_sensitive).clicked() {
                self.query.case_sensitive = !self.query.case_sensitive;
            }
            out.close = icon_button(
                ui,
                icons::XMARK,
                "Close search",
                "Close the search bar (Escape)",
                true,
            )
            .clicked();
        });
        out
    }

    
    
    pub fn sync(&mut self, ctx: &egui::Context, backend: &mut TerminalBackend) {
        self.refresh(ctx, backend);
        let generation = backend.snapshot_generation();
        self.paint_hits(ctx, backend, generation);
    }

    pub fn set_query(&mut self, text: String, now: f64) {
        if self.query.text != text {
            self.query.text = text;
            self.edited_at = now;
        }
    }

    
    pub fn refresh(&mut self, ctx: &egui::Context, backend: &TerminalBackend) {
        let now = ctx.input(|i| i.time);
        let generation = backend.snapshot_generation();
        if self.open && !self.query.text.is_empty() {
            let query_changed = self.found.as_ref().is_none_or(|(q, _)| *q != self.query);
            let grid_changed = self.found.as_ref().is_some_and(|(_, g)| *g != generation);
            let waited = now - self.edited_at;
            if query_changed && waited < DEBOUNCE {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(DEBOUNCE - waited));
            } else if query_changed || grid_changed {
                self.run(backend, query_changed);
                self.found = Some((self.query.clone(), generation));
                ctx.request_repaint();
            }
        } else if self.open && (self.found.is_some() || !self.hits.matches.is_empty()) {
            
            self.hits = Hits::default();
            self.current = None;
            self.found = None;
            self.highlights_dirty = true;
        }
    }

    fn paint_hits(&mut self, ctx: &egui::Context, backend: &mut TerminalBackend, generation: u64) {
        
        let in_this_grid = !self.open || self.found.as_ref().is_some_and(|(_, g)| *g == generation);
        if !in_this_grid {
            return;
        }
        let content = backend.last_content();
        let columns = content.grid.columns();
        if self.highlights_dirty {
            self.highlights_dirty = false;
            let current = self.current.map(|i| self.hits.matches[i].points(columns));
            let hits = (self.hits.matches.iter().enumerate())
                .filter(|(i, _)| Some(*i) != self.current)
                .map(|(_, m)| m.points(columns))
                .collect();
            backend.process_command(BackendCommand::SetSearchHighlights { hits, current });
            ctx.request_repaint();
        }
        let jump = std::mem::take(&mut self.jump_pending);
        if let Some(hit) = self.current.map(|i| self.hits.matches[i]).filter(|_| jump) {
            let content = backend.last_content();
            
            
            if content.terminal_mode.contains(TermMode::ALT_SCREEN) {
                return;
            }
            let grid = &content.grid;
            let line = hit.points(columns).0.line.0;
            let delta = scroll_delta(
                line,
                grid.display_offset(),
                grid.screen_lines(),
                grid.history_size(),
            );
            if delta != 0 {
                backend.process_command(BackendCommand::Scroll(delta));
                ctx.request_repaint();
            }
        }
    }

    fn run(&mut self, backend: &TerminalBackend, query_changed: bool) {
        let generation = backend.snapshot_generation();
        let cap = self.limits.lines;
        if !matches!(&self.text, Some((g, c, _)) if *g == generation && *c == cap) {
            self.text = Some((generation, cap, backend.search_lines(cap)));
        }
        let lines = self
            .text
            .as_ref()
            .map_or(&[][..], |(_, _, lines)| &lines[..]);
        let total = backend.last_content().grid.total_lines();
        self.rows = total.min(cap);
        self.line_capped = total > cap;
        let before = (self.hits.matches.len(), self.current);
        self.hits = search(lines, &self.query, self.limits.hits);
        self.runs += 1;
        let n = self.hits.matches.len();
        self.current = if n == 0 {
            None
        } else if query_changed {
            
            self.jump_pending = true;
            Some(0)
        } else {
            
            
            before.1.map(|i| (n - 1).saturating_sub(before.0 - 1 - i))
        };
        self.highlights_dirty = true;
    }
}


fn case_toggle(ui: &mut egui::Ui, on: bool) -> egui::Response {
    let response = ui.add(crate::buttons::Button::icon(icons::FONT, "Match case").selected(on));
    response
        .widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, on, "Match case"));
    response.on_hover_text("Match case: off finds ERROR for error; on finds only the exact case")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(texts: &[&str]) -> Vec<SearchLine> {
        texts
            .iter()
            .enumerate()
            .map(|(i, t)| SearchLine {
                line: i as i32,
                text: (*t).into(),
                cells: Vec::new(),
            })
            .collect()
    }

    fn query(text: &str, case_sensitive: bool) -> SearchQuery {
        SearchQuery {
            text: text.into(),
            case_sensitive,
        }
    }

    fn at(line: i32, start_col: usize, end_col: usize) -> Match {
        Match {
            line,
            start_col,
            end_col,
        }
    }

    #[test]
    fn search_is_case_insensitive_by_default() {
        let q = SearchQuery {
            text: "error".into(),
            ..Default::default()
        };
        assert!(!q.case_sensitive);
        let hits = search(&lines(&["ok", "ERROR: disk", "an Error"]), &q, HIT_CAP);
        assert_eq!(hits.matches, [at(2, 3, 7), at(1, 0, 4)], "newest first");
        
        let hits = search(&lines(&["ÄRGER"]), &query("ärger", false), HIT_CAP);
        assert_eq!(hits.matches, [at(0, 0, 4)]);
    }

    #[test]
    fn search_case_toggle_is_respected() {
        let text = lines(&["error", "Error", "ERROR"]);
        assert_eq!(
            search(&text, &query("Error", true), HIT_CAP).matches,
            [at(1, 0, 4)]
        );
        assert_eq!(
            search(&text, &query("Error", false), HIT_CAP).matches.len(),
            3
        );
    }

    #[test]
    fn search_finds_every_hit_on_a_line() {
        let hits = search(&lines(&["foo bar foo", "x"]), &query("foo", false), HIT_CAP);
        assert_eq!(
            hits.matches,
            [at(0, 8, 10), at(0, 0, 2)],
            "right to left within the line"
        );
        
        let hits = search(&lines(&["aaaaa"]), &query("aa", false), HIT_CAP);
        assert_eq!(hits.matches, [at(0, 2, 3), at(0, 0, 1)]);
    }

    #[test]
    fn search_maps_wide_chars_and_wrapped_lines_to_cells() {
        
        let line = SearchLine {
            line: -3,
            text: "a中文b".into(),
            cells: vec![(0, 0), (1, 2), (3, 4), (5, 5)],
        };
        let hits = search(std::slice::from_ref(&line), &query("中文", false), HIT_CAP);
        assert_eq!(hits.matches, [at(-3, 1, 4)]);
        assert_eq!(
            hits.matches[0].points(80),
            (
                Point::new(Line(-3), Column(1)),
                Point::new(Line(-3), Column(4))
            )
        );
        
        
        let wrapped = SearchLine {
            line: -3,
            text: "0123456789abcdef".into(),
            cells: Vec::new(),
        };
        let hit = search(&[wrapped], &query("89abc", false), HIT_CAP).matches[0];
        assert_eq!(
            hit.points(10),
            (
                Point::new(Line(-3), Column(8)),
                Point::new(Line(-2), Column(2))
            )
        );
    }

    #[test]
    fn search_stops_at_the_hit_cap_keeping_the_newest() {
        let text: Vec<String> = (0..50).map(|i| format!("hit {i}")).collect();
        let text: Vec<&str> = text.iter().map(String::as_str).collect();
        let hits = search(&lines(&text), &query("hit", false), 10);
        assert_eq!(hits.matches.len(), 10);
        assert!(hits.more);
        assert_eq!(hits.matches[0].line, 49);
        assert_eq!(hits.matches[9].line, 40);
        let exact = search(&lines(&text[..10]), &query("hit", false), 10);
        assert!(!exact.more, "exactly at the cap is not more");
    }

    #[test]
    fn search_on_empty_input_finds_nothing() {
        assert_eq!(search(&[], &query("x", false), HIT_CAP), Hits::default());
        assert_eq!(
            search(&lines(&["", "abc"]), &query("", false), HIT_CAP),
            Hits::default()
        );
        assert_eq!(
            search(&lines(&["ab"]), &query("abc", false), HIT_CAP),
            Hits::default()
        );
    }

    #[test]
    fn scroll_delta_centres_the_hit_and_stays_in_the_history() {
        
        let d = scroll_delta(-100, 0, 24, 500);
        assert_eq!(d, 112);
        assert_eq!(-100 + d, 12);
        
        assert_eq!(scroll_delta(-100, 300, 24, 500), 112 - 300);
        
        assert_eq!(scroll_delta(-495, 0, 24, 500), 500);
        
        assert_eq!(scroll_delta(20, 0, 24, 500), 0);
        assert_eq!(scroll_delta(20, 40, 24, 500), -40);
    }

    #[test]
    fn counter_reads_position_total_and_caps() {
        let mut s = ScrollbackSearch::new(1);
        assert_eq!(s.counter(), "");
        s.query.text = "x".into();
        assert_eq!(s.counter(), "…", "waiting for the debounce");
        s.found = Some((s.query.clone(), 0));
        assert_eq!(s.counter(), "0/0");
        s.hits = Hits {
            matches: vec![at(0, 0, 0); 17],
            more: false,
        };
        s.current = Some(0);
        assert_eq!(s.counter(), "1/17");
        s.hits = Hits {
            matches: vec![at(0, 0, 0); HIT_CAP],
            more: true,
        };
        assert_eq!(s.counter(), "1/10000+");
        (s.rows, s.line_capped) = (LINE_CAP, true);
        assert_eq!(s.counter(), "1/10000+ in last 100000 lines");
    }

    
    
    
    
    #[test]
    fn search_outline_reads_on_dark_and_light_palettes() {
        use alacritty_terminal::vte::ansi::{Color, NamedColor};
        use egui_term::TerminalTheme;
        let measure = |name: &str, attribute: &str| {
            let theme = TerminalTheme::new(Box::new(
                crate::palette::palette(name, attribute).expect(name),
            ));
            let fg = theme.get_color(Color::Named(NamedColor::Foreground));
            let bg = theme.get_color(Color::Named(NamedColor::Background));
            let outline = TerminalTheme::contrast_ratio(theme.search_outline(), bg);
            let text = TerminalTheme::contrast_ratio(fg, bg);
            (
                outline,
                text,
                theme.search_outline() == theme.get_color(Color::Named(NamedColor::Blue)),
            )
        };
        for (name, attribute, light) in [
            ("Solarized Darcula", "07", false),
            ("iTerm2 Solarized Light", "70", true),
            ("iTerm2 Solarized Light", "F0", true),
        ] {
            let (outline, text, blue) = measure(name, attribute);
            println!(
                "{name} {attribute} ({}): outline {} {outline:.2}:1 on the background; text {text:.2}:1, unchanged when inverted",
                if light { "light" } else { "dark" },
                if blue { "blue" } else { "foreground" },
            );
            assert!(outline >= 3.0, "{name} {attribute}: {outline}");
        }
        
        
        let mut weakest = f32::MAX;
        for name in crate::palette::names() {
            for attribute in ["07", "F0"] {
                let (outline, text, _) = measure(name, attribute);
                assert!(
                    outline >= 3.0 || outline >= text - 1e-3,
                    "{name} {attribute}: outline {outline}, text {text}"
                );
                weakest = weakest.min(outline);
            }
        }
        println!(
            "weakest outline over {} schemes x 2: {weakest:.2}:1",
            crate::palette::names().count()
        );
    }

    
    
    #[test]
    fn search_timing_over_the_full_line_cap() {
        let width = 250;
        let filler = "lorem ipsum dolor sit amet consectetur adipiscing elit ".repeat(5);
        let lines: Vec<SearchLine> = (0..LINE_CAP)
            .map(|i| {
                let mut text = format!("{i:06} {filler}");
                text.truncate(width);
                if i % 97 == 0 {
                    text.replace_range(10..15, "ERROR");
                }
                SearchLine {
                    line: i as i32 - LINE_CAP as i32,
                    text,
                    cells: Vec::new(),
                }
            })
            .collect();
        let start = std::time::Instant::now();
        let hits = search(&lines, &query("error", false), HIT_CAP);
        let took = start.elapsed();
        println!(
            "search timing: {} lines x {} cols, {} hits, {:.1} ms (debug build)",
            lines.len(),
            width,
            hits.matches.len(),
            took.as_secs_f64() * 1000.0
        );
        assert_eq!(hits.matches.len(), LINE_CAP.div_ceil(97));
        let start = std::time::Instant::now();
        let none = search(&lines, &query("no such text", true), HIT_CAP);
        println!(
            "search timing, no hit, case-sensitive: {:.1} ms",
            start.elapsed().as_secs_f64() * 1000.0
        );
        assert!(none.matches.is_empty());
    }
}

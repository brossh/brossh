




use alacritty_terminal::{
    grid::{Dimensions, Grid},
    index::{Column, Line},
    term::cell::{Cell, Flags},
};
use local_autocomplete::direct::{local_completion, suggestion, InputContext, Suggestion};
use std::sync::{Arc, Mutex};

pub type InputState = Arc<Mutex<InputContext>>;
#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    prefix: String,
    revision: u64,
    grid: u64,
    cwd: String,
}
impl Stamp {
    fn relevant(&self, prefix: &str) -> bool {
        prefix.starts_with(&self.prefix)
    }
}

#[derive(Default)]
pub struct InlineSuggestions {
    pub input_context: InputState,
    seen: Option<Stamp>,
    ready: Option<(Stamp, String)>,
    paused: bool,
    pub credentials: Option<local_autocomplete::context::ConnectionCredentials>,
}
impl InlineSuggestions {
    pub fn clear(&mut self) {
        
        self.paused = true;
    }

    
    
    pub fn frame(
        &mut self,
        ui: &mut egui::Ui,
        backend: &egui_term::TerminalBackend,
        cwd: &str,
        host: &str,
        active: bool,
    ) -> Option<String> {
        self.paused = true;
        let content = backend.last_content();
        let mode_ok = !content
            .terminal_mode
            .contains(alacritty_terminal::term::TermMode::ALT_SCREEN);
        if mode_ok && backend.current_generation() == backend.snapshot_generation() {
            
            let mut b = self.input_context.lock().unwrap_or_else(|p| p.into_inner());
            if b.awaiting_resync() {
                b.resync_from_screen(&text_before_cursor(&content.grid));
            }
            
            b.observe_screen(
                cursor_ends_row(&content.grid)
                    .then(|| text_before_cursor(&content.grid))
                    .as_deref(),
            );
        }
        let (prefix, revision) = {
            let b = self.input_context.lock().unwrap_or_else(|p| p.into_inner());
            (b.prefix().to_owned(), b.revision)
        };
        if !active || !mode_ok || backend.current_generation() != backend.snapshot_generation() {
            self.seen = None;
            return None;
        }
        let stamp = Stamp {
            prefix: prefix.clone(),
            revision,
            grid: backend.snapshot_generation(),
            cwd: cwd.into(),
        };
        let input_unchanged = self.seen.as_ref().is_some_and(|s| s.prefix == prefix);
        let has_input = !prefix.is_empty() && content.selectable_range.is_none();
        self.paused = !has_input;
        if self.seen.as_ref() != Some(&stamp) {
            self.seen = Some(stamp.clone());
            self.ready = None;
            if has_input {
                let (commands, input) = {
                    let b = self.input_context.lock().unwrap_or_else(|p| p.into_inner());
                    (b.commands.clone(), b.raw_input.clone())
                };
                let snapshot = local_autocomplete::context::Snapshot {
                    host: host.into(),
                    credentials: self.credentials.clone(),
                    cwd: (cwd != "unknown").then(|| cwd.to_owned()),
                    prefix: prefix.clone(),
                    commands,
                    input,
                    output: screen_output(backend),
                };
                self.ready = local_completion(&snapshot).map(|command| (stamp.clone(), command));
            }
        }
        let mut ghost = self.proposal(&prefix).filter(|_| has_input);
        let events = ui.input(|i| i.events.clone());
        let edits: Vec<_> = events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    egui::Event::Text(_)
                        | egui::Event::Paste(_)
                        | egui::Event::Cut
                        | egui::Event::Ime(_)
                        | egui::Event::Key { pressed: true, .. }
                )
            })
            .collect();
        let tab = edits.len() == 1
            && matches!(edits[0], egui::Event::Key { key:egui::Key::Tab, pressed:true, repeat:false, modifiers, .. } if modifiers.is_none());
        
        
        if tab && input_unchanged {
            if let Some(proposal) = ghost.take() {
                
                let mut b = self.input_context.lock().unwrap_or_else(|p| p.into_inner());
                if b.revision == stamp.revision {
                    ui.input_mut(|i| {
                        i.consume_key(egui::Modifiers::NONE, egui::Key::Tab);
                    });
                    let input = proposal.input();
                    b.input(input.as_bytes());
                    self.ready = None;
                    return Some(input); 
                }
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn seed(&mut self, backend: &egui_term::TerminalBackend, command: &str) {
        let b = self.input_context.lock().unwrap();
        let stamp = Stamp {
            prefix: b.prefix().to_owned(),
            revision: b.revision,
            grid: backend.snapshot_generation(),
            cwd: "unknown".into(),
        };
        self.ready = suggestion(b.prefix(), command).map(|_| (stamp.clone(), command.to_owned()));
        self.seen = Some(stamp);
    }

    
    
    
    fn proposal(&self, prefix: &str) -> Option<Suggestion> {
        let (stamp, command) = self.ready.as_ref()?;
        stamp.relevant(prefix).then_some(())?;
        suggestion(prefix, command)
            .filter(|s| matches!(s, Suggestion::Append(_)) || stamp.prefix == prefix)
    }

    
    pub fn ghost(&self) -> Option<String> {
        if self.paused {
            return None;
        }
        let b = self.input_context.lock().unwrap_or_else(|p| p.into_inner());
        self.proposal(b.prefix()).map(|s| s.ghost())
    }
}


const OUTPUT_LINES: usize = 200;




fn screen_output(backend: &egui_term::TerminalBackend) -> String {
    let content = backend.last_content();
    let cursor = content.grid.cursor.point.line.0;
    let lines = backend.search_lines(content.grid.screen_lines() + OUTPUT_LINES);
    let mut lines: Vec<_> = lines.iter().filter(|l| l.line <= cursor).collect();
    while lines.last().is_some_and(|l| l.text.is_empty()) {
        lines.pop();
    }
    let start = lines.len().saturating_sub(OUTPUT_LINES);
    lines[start..]
        .iter()
        .map(|l| format!("{}\n", l.text))
        .collect()
}


fn cursor_ends_row(grid: &Grid<Cell>) -> bool {
    let columns = grid.columns();
    let cursor = grid.cursor.point;
    if columns == 0 {
        return false;
    }
    if grid.cursor.input_needs_wrap {
        return true;
    }
    let row = &grid[cursor.line];
    !row[Column(columns - 1)].flags.contains(Flags::WRAPLINE)
        && (cursor.column.0..columns).all(|c| matches!(row[Column(c)].c, ' ' | '\0'))
}


fn text_before_cursor(grid: &Grid<Cell>) -> String {
    let columns = grid.columns();
    if columns == 0 {
        return String::new();
    }
    let cursor = grid.cursor.point;
    let end = if grid.cursor.input_needs_wrap {
        columns
    } else {
        cursor.column.0.min(columns)
    };
    let mut rows = vec![(cursor.line, end)];
    let mut line = cursor.line;
    
    while rows.len() < 4096 / columns + 2
        && line.0 > grid.topmost_line().0
        && grid[Line(line.0 - 1)][Column(columns - 1)]
            .flags
            .contains(Flags::WRAPLINE)
    {
        line = Line(line.0 - 1);
        rows.push((line, columns));
    }
    let mut out = String::new();
    for (line, end) in rows.into_iter().rev() {
        for column in 0..end {
            let cell = &grid[line][Column(column)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            out.push(if cell.c == '\0' { ' ' } else { cell.c });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp() -> Stamp {
        Stamp {
            prefix: "ls".into(),
            revision: 1,
            grid: 1,
            cwd: "unknown".into(),
        }
    }

    #[test]
    fn output_ends_at_the_cursor_line_not_the_blank_screen_bottom() {
        struct Sink;
        impl egui_term::RemoteIo for Sink {
            fn write(&self, _: Vec<u8>) {}
            fn resize(&self, _: u16, _: u16) {}
        }
        let (events, _rx) = std::sync::mpsc::channel();
        let (mut backend, feed) = egui_term::TerminalBackend::new_remote(
            1,
            egui::Context::default(),
            events,
            Arc::new(Sink),
        )
        .unwrap();
        let listing: String = (0..40).map(|i| format!("file-{i}\r\n")).collect();
        feed.feed(format!("first\r\n{listing}[user@host ~]$ cd ").as_bytes());
        backend.sync();
        let output = screen_output(&backend);
        assert!(output.starts_with("first\nfile-0\n"), "{output:?}");
        assert!(
            output.ends_with("file-39\n[user@host ~]$ cd\n"),
            "{output:?}"
        );

        
        let grid = |b: &egui_term::TerminalBackend| b.last_content().grid.clone();
        let mut context = local_autocomplete::direct::InputContext::default();
        feed.feed(b"\r\n[user@host ~]$ ");
        backend.sync();
        let row = |g: &Grid<Cell>| cursor_ends_row(g).then(|| text_before_cursor(g));
        context.observe_screen(row(&grid(&backend)).as_deref());
        context.input(b"\x1b[A");
        feed.feed(b"ls -la\x1b[3D");
        backend.sync();
        assert_eq!(
            row(&grid(&backend)),
            None,
            "cursor inside the recalled line"
        );
        feed.feed(b"\x1b[3C");
        backend.sync();
        context.observe_screen(row(&grid(&backend)).as_deref());
        context.input(b"\r");
        assert_eq!(context.commands, ["ls -la"]);
    }

    #[test]
    fn ready_ghost_shrinks_as_the_input_grows() {
        let mut inline = InlineSuggestions::default();
        inline.input_context.lock().unwrap().input(b"ls");
        inline.ready = Some((stamp(), "ls -la".into()));
        inline.paused = false;
        assert_eq!(inline.ghost().as_deref(), Some(" -la"));
        inline.input_context.lock().unwrap().input(b" ");
        assert_eq!(inline.ghost().as_deref(), Some("-la"));
        inline.input_context.lock().unwrap().input(b"-la");
        assert_eq!(inline.ghost(), None, "the command is already complete");
    }

    
    
    #[test]
    fn correction_never_replaces_text_typed_since() {
        let mut inline = InlineSuggestions::default();
        let asked = Stamp {
            prefix: "cta".into(),
            ..stamp()
        };
        inline.ready = Some((asked, "cat".into()));
        assert_eq!(
            inline.proposal("cta"),
            Some(Suggestion::Replace("cat".into()))
        );
        assert_eq!(inline.proposal("cta read"), None);
    }

    fn remote() -> (egui_term::TerminalBackend, egui_term::RemoteFeed) {
        struct Sink;
        impl egui_term::RemoteIo for Sink {
            fn write(&self, _: Vec<u8>) {}
            fn resize(&self, _: u16, _: u16) {}
        }
        let (events, _rx) = std::sync::mpsc::channel();
        egui_term::TerminalBackend::new_remote(1, egui::Context::default(), events, Arc::new(Sink))
            .unwrap()
    }

    type State = (InlineSuggestions, egui_term::TerminalBackend, Vec<String>);
    fn harness(
        inline: InlineSuggestions,
        backend: egui_term::TerminalBackend,
    ) -> egui_kittest::Harness<'static, State> {
        egui_kittest::Harness::builder().build_ui_state(
            |ui, (inline, backend, edits): &mut State| {
                if let Some(edit) = inline.frame(ui, backend, "unknown", "test", true) {
                    edits.push(edit);
                }
            },
            (inline, backend, Vec::new()),
        )
    }

    
    
    #[test]
    fn fallback_ghost_follows_typing_and_tab_applies_the_live_suffix() {
        let (mut backend, feed) = remote();
        let inline = InlineSuggestions::default();
        inline
            .input_context
            .lock()
            .unwrap()
            .seed_history(vec!["ls -la".into()]);
        inline.input_context.lock().unwrap().input(b"ls");
        feed.feed(b"test$ ls");
        backend.sync();
        let mut h = harness(inline, backend);
        h.run();
        assert_eq!(h.state().0.ghost().as_deref(), Some(" -la"));

        h.event(egui::Event::Text(" -".into()));
        h.run();
        h.state().0.input_context.lock().unwrap().input(b" -");
        feed.feed(b" -");
        h.run(); 
        assert!(
            h.state().0.ghost().is_none(),
            "paused frames hide the ghost"
        );
        h.state_mut().1.sync();
        h.run();
        assert_eq!(h.state().0.ghost().as_deref(), Some("la"));

        h.key_press(egui::Key::Tab);
        h.run();
        assert_eq!(h.state().2, ["la"]);
        assert_eq!(h.state().0.input_context.lock().unwrap().prefix(), "ls -la");
    }

    #[test]
    fn fallback_completes_a_name_listed_on_the_screen() {
        let (mut backend, feed) = remote();
        let inline = InlineSuggestions::default();
        inline
            .input_context
            .lock()
            .unwrap()
            .seed_history(vec!["ls".into()]);
        inline.input_context.lock().unwrap().input(b"cat re");
        feed.feed(b"test$ ls\r\nblob.bin  readme.txt\r\ntest$ cat re");
        backend.sync();
        let mut h = harness(inline, backend);
        h.run();
        assert_eq!(h.state().0.ghost().as_deref(), Some("adme.txt"));
    }
}

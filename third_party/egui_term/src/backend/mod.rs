pub mod settings;

use crate::types::Size;
use alacritty_terminal::event::{
    Event, EventListener, Notify, OnResize, WindowSize,
};
use alacritty_terminal::event_loop::{EventLoop, Msg, Notifier};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Direction, Line, Point, Side};
use alacritty_terminal::selection::{
    Selection, SelectionRange, SelectionType as AlacrittySelectionType,
};
use alacritty_terminal::sync::FairMutex;
use alacritty_terminal::term::search::{Match, RegexIter, RegexSearch};
use alacritty_terminal::term::{
    self,
    cell::{Cell, Flags},
    test::TermSize,
    viewport_to_point, Term, TermMode,
};
use alacritty_terminal::vte::ansi::CursorStyle;
use alacritty_terminal::{tty, Grid};
use egui::Modifiers;
use settings::BackendSettings;
use std::borrow::Cow;
use std::cmp::min;
use std::io::Result;
use std::ops::{Index, RangeInclusive};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{mpsc, Arc, Mutex};

pub type TerminalMode = TermMode;
pub type PtyEvent = Event;
pub type SelectionType = AlacrittySelectionType;

#[derive(Debug, Clone)]
pub enum BackendCommand {
    Write(Vec<u8>),
    Scroll(i32),
    Resize(Size, Size),
    SelectStart(SelectionType, f32, f32),
    SelectUpdate(f32, f32),
    ProcessLink(LinkAction, Point),
    MouseReport(MouseButton, Modifiers, Point, bool),





    SetSearchHighlights {
        hits: Vec<(Point, Point)>,
        current: Option<(Point, Point)>,
    },
}

#[derive(Debug, Clone)]
pub enum MouseMode {
    Sgr,
    Normal(bool),
}

impl From<TermMode> for MouseMode {
    fn from(term_mode: TermMode) -> Self {
        if term_mode.contains(TermMode::SGR_MOUSE) {
            MouseMode::Sgr
        } else if term_mode.contains(TermMode::UTF8_MOUSE) {
            MouseMode::Normal(true)
        } else {
            MouseMode::Normal(false)
        }
    }
}

#[derive(Debug, Clone)]
pub enum MouseButton {
    LeftButton = 0,
    MiddleButton = 1,
    RightButton = 2,
    LeftMove = 32,
    MiddleMove = 33,
    RightMove = 34,
    NoneMove = 35,
    ScrollUp = 64,
    ScrollDown = 65,
    Other = 99,
}

#[derive(Debug, Clone)]
pub enum LinkAction {
    Clear,
    Hover,
    Open,
}

#[derive(Clone, Copy, Debug)]
pub struct TerminalSize {
    pub cell_width: u16,
    pub cell_height: u16,
    num_cols: u16,
    num_lines: u16,
    layout_size: Size,
}

impl Default for TerminalSize {
    fn default() -> Self {
        Self {
            cell_width: 1,
            cell_height: 1,
            num_cols: 80,
            num_lines: 50,
            layout_size: Size::default(),
        }
    }
}

impl Dimensions for TerminalSize {
    fn total_lines(&self) -> usize {
        self.screen_lines()
    }

    fn screen_lines(&self) -> usize {
        self.num_lines as usize
    }

    fn columns(&self) -> usize {
        self.num_cols as usize
    }

    fn last_column(&self) -> Column {
        Column(self.num_cols as usize - 1)
    }

    fn bottommost_line(&self) -> Line {
        Line(self.num_lines as i32 - 1)
    }
}

impl From<TerminalSize> for WindowSize {
    fn from(size: TerminalSize) -> Self {
        Self {
            num_lines: size.num_lines,
            num_cols: size.num_cols,
            cell_width: size.cell_width,
            cell_height: size.cell_height,
        }
    }
}



pub trait RemoteIo: Send + Sync {

    fn write(&self, bytes: Vec<u8>);
    fn write_reply(&self, bytes: Vec<u8>) {
        self.write(bytes);
    }

    fn resize(&self, cols: u16, rows: u16);
}



enum Sink {
    Pty(Notifier),
    Remote(Arc<dyn RemoteIo>),
}

impl Sink {
    fn notify<B: Into<Cow<'static, [u8]>>>(&self, bytes: B) {
        match self {
            Sink::Pty(n) => n.notify(bytes),
            Sink::Remote(io) => io.write(bytes.into().into_owned()),
        }
    }

    fn on_resize(&mut self, size: WindowSize) {
        match self {
            Sink::Pty(n) => n.on_resize(size),
            Sink::Remote(io) => io.resize(size.num_cols, size.num_lines),
        }
    }
}



#[derive(Clone)]
pub struct RemoteFeed {
    term: Arc<FairMutex<Term<EventProxy>>>,
    parser: Arc<Mutex<alacritty_terminal::vte::ansi::Processor>>,
    app_context: egui::Context,
    generation: Arc<AtomicU64>,


    scrolled: Arc<AtomicU64>,
    history: usize,
}




#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkPos {
    pub row: i64,
    pub column: usize,

    pub alt_screen: bool,
}

impl RemoteFeed {
    /// Inspect live terminal state even when its GUI tab is in the background.
    pub fn inspect<R>(&self, inspect: impl FnOnce(&Grid<Cell>, TermMode) -> R) -> R {
        let term = self.term.lock();
        inspect(term.grid(), *term.mode())
    }

    pub fn feed(&self, bytes: &[u8]) {
        self.feed_marked(bytes, &[]);
    }




    pub fn feed_marked(&self, bytes: &[u8], offsets: &[usize]) -> Vec<MarkPos> {
        let mut marks = Vec::with_capacity(offsets.len());
        {
            let mut term = self.term.lock();
            let mut parser =
                self.parser.lock().unwrap_or_else(|p| p.into_inner());
            let mut done = 0;
            for &cut in offsets {
                let cut = cut.clamp(done, bytes.len());
                self.advance(&mut term, &mut parser, &bytes[done..cut]);
                done = cut;
                marks.push(MarkPos {
                    row: self.scrolled.load(Ordering::Acquire) as i64
                        + i64::from(term.grid().cursor.point.line.0),
                    column: term.grid().cursor.point.column.0,
                    alt_screen: term.mode().contains(TermMode::ALT_SCREEN),
                });
            }
            self.advance(&mut term, &mut parser, &bytes[done..]);

            self.generation.fetch_add(1, Ordering::Release);
        }
        self.app_context.request_repaint();
        marks
    }





    fn advance(
        &self,
        term: &mut Term<EventProxy>,
        parser: &mut alacritty_terminal::vte::ansi::Processor,
        chunk: &[u8],
    ) {
        if chunk.is_empty() {
            return;
        }
        let alt = term.mode().contains(TermMode::ALT_SCREEN);
        let feeds = chunk.iter().filter(|&&b| b == b'\n').count();
        if !alt
            && self.history > 0
            && term.grid().history_size() + feeds >= self.history
        {
            for piece in chunk.split_inclusive(|&b| b == b'\n') {
                let bottom = term.grid().cursor.point.line.0 as usize + 1
                    == term.screen_lines();
                let before = term.grid().history_size();
                parser.advance(&mut *term, piece);
                let grown = term.grid().history_size().saturating_sub(before);
                let fed = usize::from(bottom && piece.last() == Some(&b'\n'));
                self.scrolled
                    .fetch_add(grown.max(fed) as u64, Ordering::Release);
            }
            return;
        }
        let before = term.grid().history_size();
        parser.advance(&mut *term, chunk);
        if !alt && !term.mode().contains(TermMode::ALT_SCREEN) {
            let grown = term.grid().history_size().saturating_sub(before);
            self.scrolled.fetch_add(grown as u64, Ordering::Release);
        }
    }
}

pub struct TerminalBackend {
    id: u64,
    pty_id: u32,
    url_regex: RegexSearch,
    term: Arc<FairMutex<Term<EventProxy>>>,
    size: TerminalSize,
    notifier: Sink,
    last_content: RenderableContent,


    generation: Arc<AtomicU64>,

    snapshot_generation: u64,

    highlight_generation: u64,


    history: usize,

    scrolled: Arc<AtomicU64>,


    hovered_uri: Option<String>,
}




pub fn openable(uri: &str) -> bool {
    const SCHEMES: [&str; 9] = [
        "https://",
        "http://",
        "ftp://",
        "mailto:",
        "gemini://",
        "gopher://",
        "news:",
        "ipfs:",
        "ipns:",
    ];
    uri.len() <= 4096
        && !uri.chars().any(char::is_control)
        && SCHEMES.iter().any(|s| {
            uri.len() > s.len() && uri[..s.len()].eq_ignore_ascii_case(s)
        })
}






pub fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    if !bracketed {
        return text.as_bytes().to_vec();
    }
    let mut out = Vec::with_capacity(text.len() + 12);
    out.extend_from_slice(b"\x1b[200~");
    out.extend(text.bytes().filter(|&b| b != 0x1b));
    out.extend_from_slice(b"\x1b[201~");
    out
}

impl TerminalBackend {
    pub fn new(
        id: u64,
        app_context: egui::Context,
        pty_event_proxy_sender: Sender<(u64, PtyEvent)>,
        settings: BackendSettings,
    ) -> Result<Self> {
        let pty_config = tty::Options {
            shell: Some(tty::Shell::new(settings.shell, settings.args)),
            working_directory: settings.working_directory,
            ..tty::Options::default()
        };
        let config = term::Config::default();
        let terminal_size = TerminalSize::default();
        let pty = tty::new(&pty_config, terminal_size.into(), id)?;
        #[cfg(not(windows))]
        let pty_id = pty.child().id();
        #[cfg(windows)]
        let pty_id = pty
            .child_watcher()
            .pid()
            .ok_or(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Failed to get child process ID",
            ))?
            .into();
        let (event_sender, event_receiver) = mpsc::channel();
        let event_proxy = EventProxy(event_sender);
        let mut term = Term::new(config, &terminal_size, event_proxy.clone());
        let initial_content = RenderableContent {
            grid: term.grid().clone(),
            selectable_range: None,
            terminal_mode: *term.mode(),
            terminal_size,
            cursor: term.grid_mut().cursor_cell().clone(),
            cursor_style: term.cursor_style(),
            hovered_hyperlink: None,
            search_highlights: Vec::new(),
            search_current: None,
            scrolled: 0,
        };
        let term = Arc::new(FairMutex::new(term));
        let pty_event_loop =
            EventLoop::new(term.clone(), event_proxy, pty, false, false)?;
        let notifier = Sink::Pty(Notifier(pty_event_loop.channel()));
        let pty_notifier = Notifier(pty_event_loop.channel());
        let url_regex = RegexSearch::new(r#"(ipfs:|ipns:|magnet:|mailto:|gemini://|gopher://|https://|http://|news:|file://|git://|ssh:|ftp://)[^\u{0000}-\u{001F}\u{007F}-\u{009F}<>"\s{-}\^⟨⟩`]+"#).unwrap();
        let generation = Arc::new(AtomicU64::new(0));
        let wakeups = generation.clone();
        let _pty_event_loop_thread = pty_event_loop.spawn();
        let _pty_event_subscription = std::thread::Builder::new()
            .name(format!("pty_event_subscription_{}", id))
            .spawn(move || loop {
                if let Ok(event) = event_receiver.recv() {
                    pty_event_proxy_sender
                        .send((id, event.clone()))
                        .unwrap_or_else(|_| {
                            panic!("pty_event_subscription_{}: sending PtyEvent is failed", id)
                        });


                    if matches!(event, Event::Wakeup) {
                        wakeups.fetch_add(1, Ordering::Release);
                    }
                    app_context.clone().request_repaint();
                    match event {
                        Event::Exit => break,
                        Event::PtyWrite(pty) => pty_notifier.notify(pty.into_bytes()),
                        _ => {}
                    }
                }
            })?;

        Ok(Self {
            id,
            pty_id,
            url_regex,
            term: term.clone(),
            size: terminal_size,
            notifier,
            last_content: initial_content,
            generation,
            snapshot_generation: 0,
            highlight_generation: 0,
            history: term::Config::default().scrolling_history,
            scrolled: Arc::new(AtomicU64::new(0)),
            hovered_uri: None,
        })
    }





    pub fn new_remote(
        id: u64,
        app_context: egui::Context,
        pty_event_proxy_sender: Sender<(u64, PtyEvent)>,
        io: Arc<dyn RemoteIo>,
    ) -> Result<(Self, RemoteFeed)> {
        let history = term::Config::default().scrolling_history;
        Self::new_remote_with_history(
            id,
            app_context,
            pty_event_proxy_sender,
            io,
            history,
        )
    }



    pub fn new_remote_with_history(
        id: u64,
        app_context: egui::Context,
        pty_event_proxy_sender: Sender<(u64, PtyEvent)>,
        io: Arc<dyn RemoteIo>,
        history: usize,
    ) -> Result<(Self, RemoteFeed)> {
        let config = term::Config {
            scrolling_history: history,
            ..Default::default()
        };
        let terminal_size = TerminalSize::default();
        let (event_sender, event_receiver) = mpsc::channel();
        let event_proxy = EventProxy(event_sender);
        let mut term = Term::new(config, &terminal_size, event_proxy);
        let initial_content = RenderableContent {
            grid: term.grid().clone(),
            selectable_range: None,
            terminal_mode: *term.mode(),
            terminal_size,
            cursor: term.grid_mut().cursor_cell().clone(),
            cursor_style: term.cursor_style(),
            hovered_hyperlink: None,
            search_highlights: Vec::new(),
            search_current: None,
            scrolled: 0,
        };
        let term = Arc::new(FairMutex::new(term));
        let replies = io.clone();
        let ctx = app_context.clone();
        std::thread::Builder::new()
            .name(format!("remote_term_events_{id}"))
            .spawn(move || {
                while let Ok(event) = event_receiver.recv() {
                    if let Event::PtyWrite(text) = &event {
                        replies.write_reply(text.clone().into_bytes());
                    }
                    let exit = matches!(event, Event::Exit);
                    if pty_event_proxy_sender.send((id, event)).is_err() || exit
                    {
                        break;
                    }
                    ctx.request_repaint();
                }
            })?;
        let generation = Arc::new(AtomicU64::new(0));
        let scrolled = Arc::new(AtomicU64::new(0));
        let feed = RemoteFeed {
            scrolled: scrolled.clone(),
            history,
            term: term.clone(),
            parser: Arc::new(Mutex::new(
                alacritty_terminal::vte::ansi::Processor::new(),
            )),
            app_context,
            generation: generation.clone(),
        };
        let url_regex = RegexSearch::new(r#"(ipfs:|ipns:|magnet:|mailto:|gemini://|gopher://|https://|http://|news:|file://|git://|ssh:|ftp://)[^\u{0000}-\u{001F}\u{007F}-\u{009F}<>"\s{-}\^⟨⟩`]+"#).unwrap();
        Ok((
            Self {
                id,
                pty_id: 0,
                url_regex,
                term,
                size: terminal_size,
                notifier: Sink::Remote(io),
                last_content: initial_content,
                generation,
                snapshot_generation: 0,
                highlight_generation: 0,
                history,
                scrolled,
                hovered_uri: None,
            },
            feed,
        ))
    }




    pub fn set_cursor_style(&mut self, style: CursorStyle) {
        let config = term::Config {
            scrolling_history: self.history,
            default_cursor_style: style,
            ..Default::default()
        };
        self.term.lock().set_options(config);
    }


    pub fn history_limit(&self) -> usize {
        self.history
    }




    pub fn scroll_to_line(&mut self, line: i32) {
        let mut term = self.term.lock();
        if term.mode().contains(TermMode::ALT_SCREEN) {
            return;
        }
        let grid = term.grid_mut();
        let target = (-i64::from(line)).clamp(0, grid.history_size() as i64);
        let delta = target - grid.display_offset() as i64;
        grid.scroll_display(Scroll::Delta(delta as i32));
    }


    pub fn select_all(&mut self) {
        let mut term = self.term.lock();
        let (top, bottom) =
            (term.grid().topmost_line(), term.bottommost_line());
        let last = term.last_column();
        let mut selection = Selection::new(
            AlacrittySelectionType::Simple,
            Point::new(top, Column(0)),
            Side::Left,
        );
        selection.update(Point::new(bottom, last), Side::Right);
        term.selection = Some(selection);
    }



    pub fn clear_scrollback(&mut self) {
        let mut term = self.term.lock();
        term.grid_mut().clear_history();
        term.selection = None;
        self.generation.fetch_add(1, Ordering::Release);
    }


    pub fn clear_screen_and_scrollback(&mut self) {
        use alacritty_terminal::vte::ansi::{ClearMode, Handler};
        let mut term = self.term.lock();
        term.clear_screen(ClearMode::All);
        term.grid_mut().clear_history();
        term.selection = None;
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn process_command(&mut self, cmd: BackendCommand) {
        let term = self.term.clone();
        let mut term = term.lock();
        match cmd {
            BackendCommand::Write(input) => {
                self.write(input);
                term.scroll_display(Scroll::Bottom);
            },
            BackendCommand::Scroll(delta) => {
                self.scroll(&mut term, delta);
            },
            BackendCommand::Resize(layout_size, font_size) => {
                self.resize(&mut term, layout_size, font_size);
            },
            BackendCommand::SelectStart(selection_type, x, y) => {
                self.start_selection(&mut term, selection_type, x, y);
            },
            BackendCommand::SelectUpdate(x, y) => {
                self.update_selection(&mut term, x, y);
            },
            BackendCommand::ProcessLink(link_action, point) => {
                self.process_link_action(&term, link_action, point);
            },
            BackendCommand::MouseReport(button, modifiers, point, pressed) => {
                self.process_mouse_report(button, modifiers, point, pressed);
            },
            BackendCommand::SetSearchHighlights { hits, current } => {
                self.last_content.search_highlights = hits;
                self.last_content.search_current = current;
                self.highlight_generation = self.snapshot_generation;
            },
        };
    }

    pub fn selection_point(
        x: f32,
        y: f32,
        terminal_size: &TerminalSize,
        display_offset: usize,
    ) -> Point {
        let col = (x as usize) / (terminal_size.cell_width as usize);
        let col = min(Column(col), Column(terminal_size.num_cols as usize - 1));

        let line = (y as usize) / (terminal_size.cell_height as usize);
        let line = min(line, terminal_size.num_lines as usize - 1);

        viewport_to_point(display_offset, Point::new(line, col))
    }

    pub fn selectable_content(&self) -> String {
        let content = self.last_content();
        let mut result = String::new();
        if let Some(range) = content.selectable_range {


            let top = Point::new(content.grid.topmost_line(), Column(0));

            if range.contains(top) {
                result.push(content.grid.index(top).c);
            }
            for indexed in content.grid.iter_from(top) {
                if range.contains(indexed.point) {
                    result.push(indexed.c);
                }
            }
        }
        result
    }

    pub fn sync(&mut self) -> &RenderableContent {
        let term = self.term.clone();
        let mut terminal = term.lock();
        let selectable_range = match &terminal.selection {
            Some(s) => s.to_range(&terminal),
            None => None,
        };

        let cursor = terminal.grid_mut().cursor_cell().clone();
        self.snapshot_generation = self.generation.load(Ordering::Acquire);
        if self.snapshot_generation != self.highlight_generation {

            self.last_content.search_highlights.clear();
            self.last_content.search_current = None;
        }
        self.last_content.grid = terminal.grid().clone();
        self.last_content.selectable_range = selectable_range;
        self.last_content.cursor = cursor.clone();
        self.last_content.cursor_style = terminal.cursor_style();
        self.last_content.terminal_mode = *terminal.mode();
        self.last_content.terminal_size = self.size;
        self.last_content.scrolled = self.scrolled.load(Ordering::Acquire);
        self.last_content()
    }

    pub fn last_content(&self) -> &RenderableContent {
        &self.last_content
    }




    pub fn paste_bytes(&self, text: &str) -> Vec<u8> {
        let bracketed =
            self.term.lock().mode().contains(TermMode::BRACKETED_PASTE);
        paste_bytes(text, bracketed)
    }






    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn snapshot_generation(&self) -> u64 {
        self.snapshot_generation
    }








    pub fn search_lines(&self, max_rows: usize) -> Vec<SearchLine> {
        let grid = &self.last_content.grid;
        let columns = grid.columns();
        let (top, bottom) = (grid.topmost_line().0, grid.bottommost_line().0);
        if columns == 0 || max_rows == 0 || bottom < top {
            return Vec::new();
        }
        let first =
            top.max(bottom - (max_rows.min(i32::MAX as usize) as i32) + 1);
        let mut lines = Vec::new();


        let mut spans: Vec<(u32, u32)> = Vec::new();
        let mut start = first;
        let mut text = String::new();
        let mut chars = 0usize;
        let mut identity = true;
        for line in first..=bottom {
            let row = &grid[Line(line)][..];
            let base = (line - start) as usize * columns;
            for (col, cell) in row.iter().take(columns).enumerate() {
                let at = (base + col) as u32;
                let wide = cell.flags.intersects(
                    Flags::WIDE_CHAR
                        | Flags::WIDE_CHAR_SPACER
                        | Flags::LEADING_WIDE_CHAR_SPACER,
                );
                if identity && (wide || at as usize != chars) {
                    identity = false;
                    spans.extend((0..chars as u32).map(|k| (k, k)));
                }
                if wide
                    && cell.flags.intersects(
                        Flags::WIDE_CHAR_SPACER
                            | Flags::LEADING_WIDE_CHAR_SPACER,
                    )
                {
                    continue;
                }
                if !identity {
                    let last = if wide { at + 1 } else { at };
                    spans.push((at, last));
                }
                text.push(if cell.c == '\t' { ' ' } else { cell.c });
                chars += 1;
            }
            let wraps = row
                .get(columns - 1)
                .is_some_and(|c| c.flags.contains(Flags::WRAPLINE));
            if wraps && line < bottom {
                continue;
            }
            let kept = text.trim_end_matches(' ').len();
            if !identity {
                spans.truncate(text[..kept].chars().count());
            }
            text.truncate(kept);
            lines.push(SearchLine {
                line: start,
                text: std::mem::take(&mut text),
                cells: if identity { Vec::new() } else { spans.clone() },
            });
            spans.clear();
            chars = 0;
            identity = true;
            start = line + 1;
        }
        lines
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn pty_id(&self) -> u32 {
        self.pty_id
    }

    fn process_link_action(
        &mut self,
        terminal: &Term<EventProxy>,
        link_action: LinkAction,
        point: Point,
    ) {
        match link_action {
            LinkAction::Hover => {
                self.hovered_uri = None;
                if let Some((range, uri)) = hyperlink_at(terminal, point) {
                    self.last_content.hovered_hyperlink = Some(range);
                    self.hovered_uri = Some(uri);
                    return;
                }
                self.last_content.hovered_hyperlink = self.regex_match_at(
                    terminal,
                    point,
                    &mut self.url_regex.clone(),
                );
            },
            LinkAction::Clear => {
                self.hovered_uri = None;
                self.last_content.hovered_hyperlink = None;
            },
            LinkAction::Open => {
                self.open_link();
            },
        };
    }

    fn open_link(&self) {
        let Some(range) = &self.last_content.hovered_hyperlink else {
            return;
        };
        let url = match &self.hovered_uri {
            Some(uri) => uri.clone(),
            None => {
                let (start, end) = (range.start(), range.end());
                let mut url =
                    String::from(self.last_content.grid.index(*start).c);
                for indexed in self.last_content.grid.iter_from(*start) {
                    url.push(indexed.c);
                    if indexed.point == *end {
                        break;
                    }
                }
                url
            },
        };
        if !openable(&url) {
            log::warn!("not opening a link with an unsupported scheme");
            return;
        }
        if let Err(e) = open::that(url) {
            log::warn!("link opening failed: {e}");
        }
    }

    fn process_mouse_report(
        &self,
        button: MouseButton,
        modifiers: Modifiers,
        point: Point,
        pressed: bool,
    ) {
        let mut mods = 0;
        if modifiers.contains(Modifiers::SHIFT) {
            mods += 4;
        }
        if modifiers.contains(Modifiers::ALT) {
            mods += 8;
        }
        if modifiers.contains(Modifiers::COMMAND) {
            mods += 16;
        }

        match MouseMode::from(self.last_content().terminal_mode) {
            MouseMode::Sgr => {
                self.sgr_mouse_report(point, button as u8 + mods, pressed)
            },
            MouseMode::Normal(is_utf8) => {
                if pressed {
                    self.normal_mouse_report(
                        point,
                        button as u8 + mods,
                        is_utf8,
                    )
                } else {
                    self.normal_mouse_report(point, 3 + mods, is_utf8)
                }
            },
        }
    }

    fn sgr_mouse_report(&self, point: Point, button: u8, pressed: bool) {
        let c = if pressed { 'M' } else { 'm' };

        let msg = format!(
            "\x1b[<{};{};{}{}",
            button,
            point.column + 1,
            point.line + 1,
            c
        );

        self.notifier.notify(msg.as_bytes().to_vec());
    }

    fn normal_mouse_report(&self, point: Point, button: u8, is_utf8: bool) {
        let Point { line, column } = point;
        let max_point = if is_utf8 { 2015 } else { 223 };

        if line >= max_point || column >= max_point {
            return;
        }

        let mut msg = vec![b'\x1b', b'[', b'M', 32 + button];

        let mouse_pos_encode = |pos: usize| -> Vec<u8> {
            let pos = 32 + 1 + pos;
            let first = 0xC0 + pos / 64;
            let second = 0x80 + (pos & 63);
            vec![first as u8, second as u8]
        };

        if is_utf8 && column >= Column(95) {
            msg.append(&mut mouse_pos_encode(column.0));
        } else {
            msg.push(32 + 1 + column.0 as u8);
        }

        if is_utf8 && line >= 95 {
            msg.append(&mut mouse_pos_encode(line.0 as usize));
        } else {
            msg.push(32 + 1 + line.0 as u8);
        }

        self.notifier.notify(msg);
    }

    fn start_selection(
        &mut self,
        terminal: &mut Term<EventProxy>,
        selection_type: SelectionType,
        x: f32,
        y: f32,
    ) {
        let location = Self::selection_point(
            x,
            y,
            &self.size,
            terminal.grid().display_offset(),
        );
        terminal.selection = Some(Selection::new(
            selection_type,
            location,
            self.selection_side(x),
        ));
    }

    fn update_selection(
        &mut self,
        terminal: &mut Term<EventProxy>,
        x: f32,
        y: f32,
    ) {
        let display_offset = terminal.grid().display_offset();
        if let Some(ref mut selection) = terminal.selection {
            let location =
                Self::selection_point(x, y, &self.size, display_offset);
            selection.update(location, self.selection_side(x));
        }
    }

    fn selection_side(&self, x: f32) -> Side {
        let cell_x = x as usize % self.size.cell_width as usize;
        let half_cell_width = (self.size.cell_width as f32 / 2.0) as usize;

        if cell_x > half_cell_width {
            Side::Right
        } else {
            Side::Left
        }
    }

    fn resize(
        &mut self,
        terminal: &mut Term<EventProxy>,
        layout_size: Size,
        font_size: Size,
    ) {
        if layout_size == self.size.layout_size
            && font_size.width as u16 == self.size.cell_width
            && font_size.height as u16 == self.size.cell_height
        {
            return;
        }

        let lines = (layout_size.height / font_size.height.floor()) as u16;
        let cols = (layout_size.width / font_size.width.floor()) as u16;
        if lines > 0 && cols > 0 {
            self.size = TerminalSize {
                layout_size,
                cell_height: font_size.height as u16,
                cell_width: font_size.width as u16,
                num_lines: lines,
                num_cols: cols,
            };

            self.notifier.on_resize(self.size.into());
            let before = terminal.grid().history_size() as i64;
            terminal.resize(TermSize::new(
                self.size.num_cols as usize,
                self.size.num_lines as usize,
            ));


            if !terminal.mode().contains(TermMode::ALT_SCREEN) {
                let moved = terminal.grid().history_size() as i64 - before;
                self.scrolled.fetch_add(moved as u64, Ordering::Release);
            }

            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    fn write<I: Into<Cow<'static, [u8]>>>(&self, input: I) {
        self.notifier.notify(input);
    }

    fn scroll(&mut self, terminal: &mut Term<EventProxy>, delta_value: i32) {
        if delta_value != 0 {
            let scroll = Scroll::Delta(delta_value);
            if terminal
                .mode()
                .contains(TermMode::ALTERNATE_SCROLL | TermMode::ALT_SCREEN)
            {
                let line_cmd = if delta_value > 0 { b'A' } else { b'B' };
                let mut content = vec![];

                for _ in 0..delta_value.abs() {
                    content.push(0x1b);
                    content.push(b'O');
                    content.push(line_cmd);
                }

                self.notifier.notify(content);
            } else {
                terminal.grid_mut().scroll_display(scroll);
            }
        }
    }



    fn regex_match_at(
        &self,
        terminal: &Term<EventProxy>,
        point: Point,
        regex: &mut RegexSearch,
    ) -> Option<Match> {
        let x = visible_regex_match_iter(terminal, regex)
            .find(|rm| rm.contains(&point));
        x
    }
}



fn hyperlink_at(
    term: &Term<EventProxy>,
    point: Point,
) -> Option<(RangeInclusive<Point>, String)> {
    let grid = term.grid();
    if point.line < grid.topmost_line()
        || point.line > grid.bottommost_line()
        || point.column.0 >= grid.columns()
    {
        return None;
    }
    let link = grid[point].hyperlink()?;
    let row = &grid[point.line];
    let same = |c: usize| row[Column(c)].hyperlink().as_ref() == Some(&link);
    let mut first = point.column.0;
    while first > 0 && same(first - 1) {
        first -= 1;
    }
    let mut last = point.column.0;
    while last + 1 < grid.columns() && same(last + 1) {
        last += 1;
    }
    Some((
        Point::new(point.line, Column(first))
            ..=Point::new(point.line, Column(last)),
        link.uri().to_owned(),
    ))
}



fn visible_regex_match_iter<'a>(
    term: &'a Term<EventProxy>,
    regex: &'a mut RegexSearch,
) -> impl Iterator<Item = Match> + 'a {
    let viewport_start = Line(-(term.grid().display_offset() as i32));
    let viewport_end = viewport_start + term.bottommost_line();
    let mut start =
        term.line_search_left(Point::new(viewport_start, Column(0)));
    let mut end = term.line_search_right(Point::new(viewport_end, Column(0)));
    start.line = start.line.max(viewport_start - 100);
    end.line = end.line.min(viewport_end + 100);

    RegexIter::new(start, end, Direction::Right, term, regex)
        .skip_while(move |rm| rm.end().line < viewport_start)
        .take_while(move |rm| rm.start().line <= viewport_end)
}



#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchLine {

    pub line: i32,


    pub text: String,



    pub cells: Vec<(u32, u32)>,
}

pub struct RenderableContent {
    pub grid: Grid<Cell>,
    pub hovered_hyperlink: Option<RangeInclusive<Point>>,
    pub selectable_range: Option<SelectionRange>,
    pub cursor: Cell,


    pub cursor_style: CursorStyle,
    pub terminal_mode: TermMode,
    pub terminal_size: TerminalSize,


    pub search_highlights: Vec<(Point, Point)>,

    pub search_current: Option<(Point, Point)>,


    pub scrolled: u64,
}

impl Default for RenderableContent {
    fn default() -> Self {
        Self {
            grid: Grid::new(0, 0, 0),
            hovered_hyperlink: None,
            selectable_range: None,
            cursor: Cell::default(),
            cursor_style: CursorStyle::default(),
            terminal_mode: TermMode::empty(),
            terminal_size: TerminalSize::default(),
            search_highlights: Vec::new(),
            search_current: None,
            scrolled: 0,
        }
    }
}

impl Drop for TerminalBackend {
    fn drop(&mut self) {


        if let Sink::Pty(n) = &self.notifier {
            let _ = n.0.send(Msg::Shutdown);
        }
    }
}

#[derive(Clone)]
pub struct EventProxy(mpsc::Sender<Event>);

impl EventListener for EventProxy {
    fn send_event(&self, event: Event) {
        let _ = self.0.send(event.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::{RemoteIo, SearchLine, TerminalBackend};
    use alacritty_terminal::index::{Column, Line};
    use std::sync::Arc;

    struct Sink;
    impl RemoteIo for Sink {
        fn write(&self, _: Vec<u8>) {}
        fn resize(&self, _: u16, _: u16) {}
    }


    fn terminal(output: &str) -> TerminalBackend {
        let (tx, _rx) = std::sync::mpsc::channel();
        let (mut backend, feed) = TerminalBackend::new_remote(
            1,
            egui::Context::default(),
            tx,
            Arc::new(Sink),
        )
        .unwrap();
        feed.feed(output.as_bytes());
        backend.sync();
        backend
    }

    fn line(line: i32, text: &str, cells: &[(u32, u32)]) -> SearchLine {
        SearchLine {
            line,
            text: text.into(),
            cells: cells.to_vec(),
        }
    }

    #[test]
    fn paste_is_bracketed_only_in_bracketed_paste_mode() {
        assert_eq!(super::paste_bytes("ls\n", false), b"ls\n");
        assert_eq!(super::paste_bytes("ls\n", true), b"\x1b[200~ls\n\x1b[201~");

        assert_eq!(
            super::paste_bytes("a\x1b[201~b", true),
            b"\x1b[200~a[201~b\x1b[201~"
        );
        let backend = terminal("");
        assert_eq!(backend.paste_bytes("x"), b"x");
        let backend = terminal("\x1b[?2004h");
        assert_eq!(backend.paste_bytes("x"), b"\x1b[200~x\x1b[201~");
    }

    #[test]
    fn search_lines_map_wide_chars_to_both_cells() {
        let lines = terminal("中文ab\tc").search_lines(usize::MAX);

        assert_eq!(
            lines[0],
            line(
                0,
                "中文ab  c",
                &[(0, 1), (2, 3), (4, 4), (5, 5), (6, 6), (7, 7), (8, 8)]
            )
        );
        assert!(lines[1..]
            .iter()
            .all(|l| l.text.is_empty() && l.cells.is_empty()));
        assert_eq!(lines.len(), 50);
    }

    #[test]
    fn search_lines_join_soft_wrapped_rows() {
        let long = "x".repeat(100);
        let lines =
            terminal(&format!("{long}\r\nnext")).search_lines(usize::MAX);
        assert_eq!(lines[0], line(0, &long, &[]), "rows 0 and 1 are one line");
        assert_eq!(lines[1], line(2, "next", &[]));


        let lines =
            terminal(&format!("{}中", "a".repeat(79))).search_lines(usize::MAX);
        assert_eq!(lines[0].text, format!("{}中", "a".repeat(79)));
        assert_eq!(lines[0].cells[78], (78, 78));
        assert_eq!(lines[0].cells[79], (80, 81));
    }

    #[test]
    fn search_lines_reach_into_the_scrollback_and_stop_at_the_cap() {
        let output: String = (0..120).map(|i| format!("row {i}\r\n")).collect();
        let backend = terminal(&output);
        let lines = backend.search_lines(usize::MAX);

        assert_eq!(lines.first().unwrap(), &line(-71, "row 0", &[]));
        assert_eq!(lines.len(), 121);
        let capped = backend.search_lines(10);
        assert_eq!(capped.len(), 10);
        assert_eq!(capped[0].line, 40);
        assert_eq!(capped[0].text, "row 111");
        assert!(backend.search_lines(0).is_empty());
    }

    #[test]
    fn hovering_an_osc8_link_selects_its_cells_and_uri_and_only_safe_schemes_open(
    ) {
        use super::{BackendCommand, LinkAction};
        use alacritty_terminal::index::Point;
        let mut backend = terminal(
            "a \x1b]8;;https://x.example/p\x1b\\click\x1b]8;;\x1b\\ b",
        );
        backend.process_command(BackendCommand::ProcessLink(
            LinkAction::Hover,
            Point::new(Line(0), Column(4)),
        ));
        let range = backend
            .last_content()
            .hovered_hyperlink
            .clone()
            .expect("link");
        assert_eq!((range.start().column.0, range.end().column.0), (2, 6));
        assert_eq!(backend.hovered_uri.as_deref(), Some("https://x.example/p"));
        backend.process_command(BackendCommand::ProcessLink(
            LinkAction::Hover,
            Point::new(Line(0), Column(0)),
        ));
        assert!(backend.last_content().hovered_hyperlink.is_none());
        assert!(
            super::openable("https://a.b/c") && super::openable("MAILTO:a@b")
        );
        for bad in [
            "file:///etc/passwd",
            "ssh://h",
            "git://h/r",
            "javascript:x",
            "https://",
            "https://a\nb",
            "",
        ] {
            assert!(!super::openable(bad), "{bad:?}");
        }
    }

    #[test]
    fn marked_rows_stay_true_while_output_scrolls_past_a_full_history() {
        let (tx, _rx) = std::sync::mpsc::channel();

        let (mut backend, feed) = TerminalBackend::new_remote_with_history(
            3,
            egui::Context::default(),
            tx,
            Arc::new(Sink),
            10,
        )
        .unwrap();
        let output: String = (0..200).map(|i| format!("row {i}\r\n")).collect();

        let at = |n: usize| output.find(&format!("row {n}\r\n")).unwrap();
        let marks = feed.feed_marked(output.as_bytes(), &[at(4), at(151)]);


        assert_eq!((marks[0].row, marks[0].column), (4, 0));
        assert_eq!((marks[1].row, marks[1].column), (151, 0));
        let content = backend.sync();
        let scrolled = content.scrolled as i64;

        assert_eq!(scrolled, 151);
        let line = (150 - scrolled) as i32;
        let text: String = (0..8)
            .map(|c| content.grid[Line(line)][Column(c)].c)
            .collect();
        assert_eq!(text.trim_end(), "row 150");
    }

    #[test]
    fn search_lines_before_any_output_or_sync_are_blank() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let (backend, _feed) = TerminalBackend::new_remote(
            2,
            egui::Context::default(),
            tx,
            Arc::new(Sink),
        )
        .unwrap();

        let lines = backend.search_lines(usize::MAX);
        assert_eq!(lines.len(), 50);
        assert!(lines.iter().all(|l| l.text.is_empty()));
    }
}

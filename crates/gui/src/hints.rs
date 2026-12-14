








use std::sync::OnceLock;

use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::{Cell, Flags, Hyperlink};
use regex::Regex;


pub const URL_PATTERN: &str = "(ipfs:|ipns:|magnet:|mailto:|gemini://|gopher://|https://|http://|news:|file:|git://|ssh:|ftp://)[^\\x00-\\x1F\\x7F-\\x9F<>\"\\s{-}\\^⟨⟩`\\\\]+";


const ALPHABET: &str = "jfkdlsahgurieowncmtyvbxqzp";

const MAX_LINE_CHARS: usize = 4096;

const MAX_TARGETS: usize = 26 * 26;

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    
    RE.get_or_init(|| Regex::new(URL_PATTERN).unwrap_or_else(|e| unreachable!("the constant URL pattern must compile: {e}")))
}



pub fn post_process(url: &str) -> &str {
    let mut end = url.len();
    while let Some(c) = url[..end].chars().next_back() {
        let open = match c {
            ')' => Some('('),
            ']' => Some('['),
            _ => None,
        };
        let trim = match open {
            Some(o) => url[..end].matches(o).count() < url[..end].matches(c).count(),
            None => matches!(c, '.' | ',' | ':' | ';' | '?' | '!' | '\'' | '"'),
        };
        if !trim {
            break;
        }
        end -= c.len_utf8();
    }
    &url[..end]
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HintAction {
    Open(String),
    Copy(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Open,
    Copy,
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub start: Point,
    pub end: Point,
    pub text: String,
}

struct Cells {
    chars: Vec<(char, Point, Option<Hyperlink>)>,
}


pub fn scan(grid: &Grid<Cell>) -> Vec<Target> {
    let columns = grid.columns();
    let top = -(grid.display_offset() as i32);
    let bottom = top + grid.screen_lines() as i32 - 1;
    let mut targets = Vec::new();
    if columns == 0 {
        return targets;
    }
    let mut line = top.max(grid.topmost_line().0);
    let last = bottom.min(grid.bottommost_line().0);
    while line <= last && targets.len() < MAX_TARGETS {
        let mut cells = Cells { chars: Vec::new() };
        loop {
            let row = &grid[Line(line)];
            for col in 0..columns {
                let cell = &row[Column(col)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                    || cells.chars.len() >= MAX_LINE_CHARS
                {
                    continue;
                }
                let c = if cell.c == '\0' || cell.c == '\t' {
                    ' '
                } else {
                    cell.c
                };
                cells
                    .chars
                    .push((c, Point::new(Line(line), Column(col)), cell.hyperlink()));
            }
            let wraps = row[Column(columns - 1)].flags.contains(Flags::WRAPLINE);
            line += 1;
            if !wraps || line > last {
                break;
            }
        }
        logical_line(&cells, &mut targets);
    }
    targets.truncate(MAX_TARGETS);
    targets
}

fn logical_line(cells: &Cells, out: &mut Vec<Target>) {
    let first = out.len();
    
    let mut i = 0;
    while i < cells.chars.len() {
        let Some(link) = &cells.chars[i].2 else {
            i += 1;
            continue;
        };
        let mut j = i;
        while j + 1 < cells.chars.len() && cells.chars[j + 1].2.as_ref() == Some(link) {
            j += 1;
        }
        out.push(Target {
            start: cells.chars[i].1,
            end: cells.chars[j].1,
            text: link.uri().to_owned(),
        });
        i = j + 1;
    }
    
    let text: String = cells.chars.iter().map(|c| c.0).collect();
    let starts: Vec<usize> = text.char_indices().map(|(b, _)| b).collect();
    for m in url_regex().find_iter(&text) {
        let url = post_process(m.as_str());
        if url.is_empty() {
            continue;
        }
        let from = starts.partition_point(|&b| b < m.start());
        let count = url.chars().count();
        let (start, end) = (cells.chars[from].1, cells.chars[from + count - 1].1);
        let covered = out[first..]
            .iter()
            .any(|t| t.start <= end && start <= t.end);
        if !covered {
            out.push(Target {
                start,
                end,
                text: url.to_owned(),
            });
        }
    }
    out[first..].sort_by_key(|t| (t.start.line, t.start.column));
}


pub fn labels(n: usize) -> Vec<String> {
    let letters: Vec<char> = ALPHABET.chars().collect();
    if n <= letters.len() {
        return letters.iter().take(n).map(|c| c.to_string()).collect();
    }
    letters
        .iter()
        .flat_map(|a| letters.iter().map(move |b| format!("{a}{b}")))
        .take(n)
        .collect()
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    
    Pending,
    
    Done(HintAction),
    
    Cancel,
}


#[derive(Clone, Debug)]
pub struct HintMode {
    pub mode: Mode,
    pub targets: Vec<Target>,
    pub labels: Vec<String>,
    pub typed: String,
}

impl HintMode {
    
    pub fn start(mode: Mode, grid: &Grid<Cell>) -> Option<Self> {
        let targets = scan(grid);
        if targets.is_empty() {
            return None;
        }
        Some(Self {
            mode,
            labels: labels(targets.len()),
            targets,
            typed: String::new(),
        })
    }

    
    pub fn visible(&self) -> impl Iterator<Item = (&Target, &str)> {
        self.targets
            .iter()
            .zip(&self.labels)
            .filter(|(_, l)| l.starts_with(&self.typed))
            .map(|(t, l)| (t, l.as_str()))
    }

    pub fn key(&mut self, text: &str) -> Step {
        for c in text.chars().map(|c| c.to_ascii_lowercase()) {
            let mut next = self.typed.clone();
            next.push(c);
            if !self.labels.iter().any(|l| l.starts_with(&next)) {
                continue;
            }
            self.typed = next;
            if let Some(i) = self.labels.iter().position(|l| *l == self.typed) {
                let text = self.targets[i].text.clone();
                return Step::Done(match self.mode {
                    Mode::Open => HintAction::Open(text),
                    Mode::Copy => HintAction::Copy(text),
                });
            }
        }
        Step::Pending
    }

    pub fn backspace(&mut self) {
        self.typed.pop();
    }
}



pub fn perform(ctx: &egui::Context, action: &HintAction) {
    match action {
        HintAction::Copy(text) => ctx.copy_text(text.clone()),
        HintAction::Open(uri) => {
            if !egui_term::openable(uri) {
                log::warn!("not opening a link with an unsupported scheme");
            } else if let Err(e) = open::that(uri) {
                log::warn!("link opening failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct Sink;
    impl egui_term::RemoteIo for Sink {
        fn write(&self, _: Vec<u8>) {}
        fn resize(&self, _: u16, _: u16) {}
    }

    pub(crate) fn grid_with(output: &str) -> egui_term::TerminalBackend {
        let (tx, _rx) = std::sync::mpsc::channel();
        let (mut backend, feed) =
            egui_term::TerminalBackend::new_remote(7, egui::Context::default(), tx, Arc::new(Sink))
                .expect("backend");
        feed.feed(output.as_bytes());
        backend.sync();
        backend
    }

    #[test]
    fn the_pattern_matches_the_documented_schemes() {
        for url in [
            "ipfs:Qm1",
            "ipns:k5",
            "magnet:?xt=urn",
            "mailto:a@b.c",
            "gemini://x/y",
            "gopher://x",
            "https://example.org/a?b=c#d",
            "http://x",
            "news:comp.lang",
            "file:///etc/hosts",
            "git://host/repo.git",
            "ssh:host",
            "ftp://h/f",
        ] {
            let m = url_regex().find(url).unwrap_or_else(|| panic!("{url}"));
            assert_eq!(m.as_str(), url);
        }
        assert!(url_regex().find("gopherx://nope").is_none());
        assert_eq!(
            url_regex()
                .find("see <https://a.b/c> now")
                .unwrap()
                .as_str(),
            "https://a.b/c"
        );
        assert_eq!(
            url_regex().find("\"https://a.b\"").unwrap().as_str(),
            "https://a.b"
        );
    }

    #[test]
    fn post_processing_trims_trailing_punctuation_and_unbalanced_brackets() {
        assert_eq!(post_process("https://a.b/c."), "https://a.b/c");
        assert_eq!(post_process("https://a.b/c.,;"), "https://a.b/c");
        assert_eq!(post_process("https://a.b/c)"), "https://a.b/c");
        assert_eq!(post_process("https://a.b/f(x)"), "https://a.b/f(x)");
        assert_eq!(post_process("https://a.b/c"), "https://a.b/c");
        assert_eq!(post_process("."), "");
    }

    #[test]
    fn plain_urls_are_found_with_cells_and_the_trailing_period_trimmed() {
        let b = grid_with("go to https://example.org/x. then\r\nnothing here\r\nftp://h/f");
        let found = scan(&b.last_content().grid);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].text, "https://example.org/x");
        assert_eq!((found[0].start.column.0, found[0].end.column.0), (6, 26));
        assert_eq!(found[1].text, "ftp://h/f");
        assert_eq!(found[1].start.line.0, 2);
    }

    #[test]
    fn osc8_ranges_are_extracted_and_not_doubled_by_the_regex() {
        let b = grid_with(
            "a \x1b]8;;https://one.example/\x1b\\click me\x1b]8;;\x1b\\ b \
             \x1b]8;;https://two.example/\x07https://two.example/\x1b]8;;\x07 c",
        );
        let found = scan(&b.last_content().grid);
        assert_eq!(
            found.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(),
            ["https://one.example/", "https://two.example/"]
        );
        assert_eq!((found[0].start.column.0, found[0].end.column.0), (2, 9));
    }

    #[test]
    fn a_url_wrapping_rows_is_one_target() {
        let b = grid_with(&format!(
            "{}https://wrap.example/{}",
            "x ".repeat(35),
            "p".repeat(40)
        ));
        let found = scan(&b.last_content().grid);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].text,
            format!("https://wrap.example/{}", "p".repeat(40))
        );
        assert_ne!(found[0].start.line, found[0].end.line);
    }

    #[test]
    fn labels_are_distinct_prefix_free_and_bounded() {
        assert_eq!(labels(3), ["j", "f", "k"]);
        for n in [1, 26, 27, 200, MAX_TARGETS] {
            let l = labels(n);
            assert_eq!(l.len(), n);
            let set: std::collections::HashSet<_> = l.iter().collect();
            assert_eq!(set.len(), n);
            assert!(l
                .iter()
                .all(|a| l.iter().all(|b| a == b || !b.starts_with(a.as_str()))));
        }
        let many: String = (0..30)
            .map(|i| format!("https://h{i}.example/\r\n"))
            .collect();
        let b = grid_with(&many);
        assert_eq!(scan(&b.last_content().grid).len(), 30);
    }

    #[test]
    fn typing_a_label_selects_by_mode_and_other_keys_are_ignored() {
        let b = grid_with("https://a.example/\r\nhttps://b.example/");
        let mut hint = HintMode::start(Mode::Copy, &b.last_content().grid).unwrap();
        assert_eq!(hint.key("1"), Step::Pending, "not a label");
        assert!(hint.typed.is_empty());
        assert_eq!(
            hint.key("f"),
            Step::Done(HintAction::Copy("https://b.example/".into()))
        );
        let mut hint = HintMode::start(Mode::Open, &b.last_content().grid).unwrap();
        assert_eq!(
            hint.key("J"),
            Step::Done(HintAction::Open("https://a.example/".into()))
        );
        assert!(HintMode::start(Mode::Open, &grid_with("nothing").last_content().grid).is_none());
    }

    #[test]
    fn two_letter_labels_narrow_then_complete() {
        let many: String = (0..30)
            .map(|i| format!("https://h{i}.example/\r\n"))
            .collect();
        let b = grid_with(&many);
        let mut hint = HintMode::start(Mode::Open, &b.last_content().grid).unwrap();
        assert_eq!(hint.key("j"), Step::Pending);
        assert_eq!(hint.visible().count(), 26);
        hint.backspace();
        assert_eq!(hint.visible().count(), 30);
        hint.key("j");
        assert_eq!(
            hint.key("f"),
            Step::Done(HintAction::Open("https://h1.example/".into()))
        );
    }
}



























use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::TermMode;

use crate::command_completion::{DirectoryStatus, PathLookup};


pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub const PROMPT_QUIET: Duration = Duration::from_millis(400);

const REPLY_GRACE: Duration = Duration::from_millis(600);

const BACKOFF: Duration = Duration::from_secs(30);

const MAX_LOST: u32 = 3;

const MAX_OSC: usize = 4096;

const MAX_HELD: usize = 256 * 1024;

const MAX_HEARD: usize = 64;




#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Heard {
    
    Cwd {
        path: String,
        pid: Option<u32>,
        host: Option<String>,
        via: Source,
    },
    
    Exit(i32),
    
    Reply {
        nonce: String,
        pid: Option<u32>,
        cwd: String,
    },
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    
    
    Answered {
        pid: Option<u32>,
        cwd: String,
        hidden: bool,
    },
    
    Lost,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Scan {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
}


#[derive(Default)]
struct Scanner {
    state: Scan,
    osc: Vec<u8>,
    
    start: u64,
}

impl Scanner {
    
    
    fn byte(&mut self, b: u8, pos: u64) -> Option<(Vec<u8>, u64, u64)> {
        match self.state {
            Scan::Ground => {
                if b == 0x1b {
                    self.state = Scan::Esc;
                    self.start = pos;
                }
            }
            Scan::Esc => self.esc(b, pos),
            Scan::Osc => match b {
                0x07 => {
                    self.state = Scan::Ground;
                    return Some((std::mem::take(&mut self.osc), self.start, pos + 1));
                }
                0x1b => self.state = Scan::OscEsc,
                0x18 | 0x1a => self.state = Scan::Ground,
                _ if self.osc.len() < MAX_OSC => self.osc.push(b),
                _ => self.state = Scan::Ground,
            },
            Scan::OscEsc => {
                
                let done = (
                    std::mem::take(&mut self.osc),
                    self.start,
                    if b == b'\\' { pos + 1 } else { pos - 1 },
                );
                if b == b'\\' {
                    self.state = Scan::Ground;
                } else {
                    self.start = pos - 1;
                    self.esc(b, pos);
                }
                return Some(done);
            }
        }
        None
    }

    fn esc(&mut self, b: u8, pos: u64) {
        match b {
            b']' => {
                self.state = Scan::Osc;
                self.osc.clear();
            }
            0x1b => self.start = pos,
            _ => self.state = Scan::Ground,
        }
    }
}


fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = audit::observe(
                s.get(i + 1..i + 3),
                "gui",
                "percent_decode",
                file!(),
                line!(),
            )?;
            out.push(audit::observe(
                u8::from_str_radix(hex, 16).ok(),
                "gui",
                "percent_decode",
                file!(),
                line!(),
            )?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}


fn absolute(p: &str) -> Option<String> {
    (p.starts_with('/') && !p.chars().any(char::is_control)).then(|| p.to_string())
}


pub fn parse_osc(payload: &[u8]) -> Option<Heard> {
    let s = audit::observe(
        std::str::from_utf8(payload).ok(),
        "gui",
        "parse_osc",
        file!(),
        line!(),
    )?;
    let (code, rest) = audit::observe(s.split_once(';'), "gui", "parse_osc", file!(), line!())?;
    match code {
        "7" => {
            let rest = audit::observe(
                rest.strip_prefix("file://"),
                "gui",
                "parse_osc",
                file!(),
                line!(),
            )?;
            let slash = audit::observe(rest.find('/'), "gui", "parse_osc", file!(), line!())?;
            let host = &rest[..slash];
            Some(Heard::Cwd {
                path: audit::observe(
                    absolute(&audit::observe(
                        percent_decode(&rest[slash..]),
                        "gui",
                        "parse_osc",
                        file!(),
                        line!(),
                    )?),
                    "gui",
                    "parse_osc",
                    file!(),
                    line!(),
                )?,
                pid: None,
                host: (!host.is_empty() && host != "localhost").then(|| host.to_string()),
                via: Source::Osc7,
            })
        }
        "3008" => {
            let mut fields = rest.split(';');
            let first = audit::observe(fields.next(), "gui", "parse_osc", file!(), line!())?;
            let field = |name: &str| {
                rest.split(';')
                    .find_map(|f| f.strip_prefix(name))
                    .map(str::to_string)
            };
            if first.starts_with("end=") {
                return field("exit=").map(|e| Heard::Exit(if e == "success" { 0 } else { 1 }));
            }
            audit::observe(
                first.strip_prefix("start="),
                "gui",
                "parse_osc",
                file!(),
                line!(),
            )?;
            if field("type=").as_deref() != Some("shell") {
                return None;
            }
            let cwd = audit::observe(field("cwd="), "gui", "parse_osc", file!(), line!())?;
            if cwd.contains('\\') {
                
                return None;
            }
            Some(Heard::Cwd {
                path: audit::observe(absolute(&cwd), "gui", "parse_osc", file!(), line!())?,
                pid: field("pid=").and_then(|p| p.parse().ok()),
                host: field("hostname="),
                via: Source::Context,
            })
        }
        "133" => {
            let mut f = rest.split(';');
            audit::observe(
                (audit::observe(f.next(), "gui", "parse_osc", file!(), line!())? == "D")
                    .then_some(()),
                "gui",
                "parse_osc",
                file!(),
                line!(),
            )?;
            Some(Heard::Exit(audit::observe(
                audit::observe(f.next(), "gui", "parse_osc", file!(), line!())?
                    .parse()
                    .ok(),
                "gui",
                "parse_osc",
                file!(),
                line!(),
            )?))
        }
        "777" => {
            let mut f = audit::observe(
                rest.strip_prefix("vsh;"),
                "gui",
                "parse_osc",
                file!(),
                line!(),
            )?
            .splitn(3, ';');
            let nonce = audit::observe(f.next(), "gui", "parse_osc", file!(), line!())?.to_string();
            let pid = audit::observe(f.next(), "gui", "parse_osc", file!(), line!())?
                .parse()
                .ok();
            Some(Heard::Reply {
                nonce,
                pid,
                cwd: audit::observe(
                    absolute(audit::observe(
                        f.next(),
                        "gui",
                        "parse_osc",
                        file!(),
                        line!(),
                    )?),
                    "gui",
                    "parse_osc",
                    file!(),
                    line!(),
                )?,
            })
        }
        _ => None,
    }
}



pub fn plain(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if b != 0x1b {
            if b >= 0x20 && b != 0x7f {
                out.push(b);
            }
            continue;
        }
        let Some(&kind) = bytes.get(i) else { break };
        i += 1;
        match kind {
            b'[' => {
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                i += 1;
            }
            b']' | b'P' | b'X' | b'^' | b'_' => {
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b')' | b'*' | b'+' | b'#' | b'%' => i += 1,
            _ => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}



fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}


struct Armed {
    nonce: String,
    
    sent: Vec<u8>,
    
    echo: String,
    
    
    prompts: Vec<String>,
    held: Vec<u8>,
    
    from: u64,
    
    reply: Option<(usize, usize, Option<u32>, String)>,
    deadline: Instant,
    done: Option<tokio::sync::oneshot::Sender<()>>,
}



#[derive(Default)]
pub struct Tap {
    scanner: Scanner,
    pos: u64,
    heard: Vec<Heard>,
    armed: Option<Armed>,
    outcome: Option<ProbeOutcome>,
    
    pub wake: Arc<tokio::sync::Notify>,
}

impl Tap {
    
    
    pub fn arm(
        &mut self,
        nonce: String,
        sent: &str,
        prompts: Vec<String>,
        done: tokio::sync::oneshot::Sender<()>,
        now: Instant,
    ) {
        self.armed = Some(Armed {
            nonce,
            sent: sent.as_bytes().to_vec(),
            echo: squeeze(sent),
            prompts,
            held: Vec::new(),
            from: self.pos,
            reply: None,
            deadline: now + PROBE_TIMEOUT,
            done: Some(done),
        });
        self.wake.notify_one();
    }

    
    pub fn disarm(&mut self) {
        self.armed = None;
    }

    pub fn armed(&self) -> bool {
        self.armed.is_some()
    }

    
    pub fn deadline(&self) -> Option<Instant> {
        self.armed.as_ref().map(|a| a.deadline)
    }

    
    pub fn take(&mut self) -> (Vec<Heard>, Option<ProbeOutcome>) {
        (std::mem::take(&mut self.heard), self.outcome.take())
    }

    
    pub fn push(&mut self, bytes: &[u8], now: Instant) -> Vec<u8> {
        let mut out = self.tick(now);
        if let Some(a) = &mut self.armed {
            a.held.extend_from_slice(bytes);
        } else {
            out.extend_from_slice(bytes);
        }
        for &b in bytes {
            let pos = self.pos;
            self.pos += 1;
            let Some((payload, start, end)) = self.scanner.byte(b, pos) else {
                continue;
            };
            match parse_osc(&payload) {
                Some(Heard::Reply { nonce, pid, cwd }) => {
                    if let Some(a) = &mut self.armed {
                        if a.nonce == nonce && a.reply.is_none() && start >= a.from {
                            a.reply = Some((
                                (start - a.from) as usize,
                                (end - a.from) as usize,
                                pid,
                                cwd,
                            ));
                            a.deadline = a.deadline.min(now + REPLY_GRACE);
                        }
                    }
                }
                Some(h) => {
                    if self.heard.len() == MAX_HEARD {
                        self.heard.remove(0);
                    }
                    self.heard.push(h);
                }
                None => {}
            }
        }
        out.extend(self.settle());
        out
    }

    
    pub fn tick(&mut self, now: Instant) -> Vec<u8> {
        match &self.armed {
            Some(a) if now >= a.deadline => {
                let a = self.armed.take().expect("armed");
                self.end(a, false)
            }
            _ => Vec::new(),
        }
    }

    
    fn settle(&mut self) -> Vec<u8> {
        let Some(a) = &self.armed else {
            return Vec::new();
        };
        let Some((start, end, _, _)) = &a.reply else {
            if a.held.len() > MAX_HELD {
                let a = self.armed.take().expect("armed");
                return self.end(a, false);
            }
            return Vec::new();
        };
        let echo_ok = squeeze(&plain(&a.held[..*start])) == a.echo;
        let after = squeeze(&plain(&a.held[*end..]));
        let longest = a.prompts.iter().map(String::len).max().unwrap_or(0);
        if echo_ok && a.prompts.contains(&after) {
            let a = self.armed.take().expect("armed");
            self.end(a, true)
        } else if !echo_ok || after.len() > longest || a.held.len() > MAX_HELD {
            let a = self.armed.take().expect("armed");
            self.end(a, false)
        } else {
            Vec::new()
        }
    }

    
    
    
    fn end(&mut self, mut a: Armed, hidden: bool) -> Vec<u8> {
        if let Some(done) = a.done.take() {
            let _ = done.send(());
        }
        match a.reply.take() {
            Some((_, _, pid, cwd)) => {
                self.outcome = Some(ProbeOutcome::Answered { pid, cwd, hidden });
                if hidden {
                    Vec::new()
                } else {
                    scrub_probe(a.held, &a.sent)
                }
            }
            None => {
                self.outcome = Some(ProbeOutcome::Lost);
                scrub_probe(a.held, &a.sent)
            }
        }
    }
}



pub(crate) fn scrub_probe(bytes: Vec<u8>, sent: &[u8]) -> Vec<u8> {
    let mut keep = vec![true; bytes.len()];
    let mut visible = Vec::new();
    let mut scanner = Scanner::default();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((payload, start, end)) = scanner.byte(bytes[i], i as u64) {
            if matches!(parse_osc(&payload), Some(Heard::Reply { .. })) {
                keep[start as usize..end as usize].fill(false);
            }
        }
        i += 1;
    }
    i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            i += 1;
            match bytes.get(i) {
                Some(b'[') => {
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                    i += 1;
                }
                Some(b']' | b'P' | b'X' | b'^' | b'_') => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 7 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                Some(b'(' | b')') => i += 2,
                _ => i += 1,
            }
        } else {
            if !bytes[i].is_ascii_whitespace() && bytes[i] >= 0x20 {
                visible.push((bytes[i], i));
            }
            i += 1;
        }
    }
    let needle: Vec<u8> = sent
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    
    for start in 0..visible.len() {
        let count = visible[start..]
            .iter()
            .zip(&needle)
            .take_while(|((b, _), n)| b == *n)
            .count();
        if count == needle.len() || (count >= 5 && start + count == visible.len()) {
            keep[visible[start].1..=visible[start + count - 1].1].fill(false);
            break;
        }
    }
    bytes
        .into_iter()
        .zip(keep)
        .filter_map(|(b, keep)| keep.then_some(b))
        .collect()
}






pub fn probe_line(nonce: &str) -> String {
    format!(
        " __vs=$?;__vh=$HISTCONTROL;HISTCONTROL=ignorespace;printf '\\33]777;vsh;{nonce};%s;%s\\7' $$ \"$PWD\";[ \"$BASH_VERSION\" ]&&case $(history 1) in *{nonce}*)history -d $HISTCMD;esac;HISTCONTROL=$__vh;eval \"unset __vh __vs;(exit $__vs)\""
    )
}

pub(crate) fn nonce() -> String {
    use std::hash::BuildHasher;
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let h = std::collections::hash_map::RandomState::new()
        .hash_one((Instant::now(), COUNT.fetch_add(1, Ordering::Relaxed)));
    format!("{:012x}", h & 0xffff_ffff_ffff)
}




#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Screen {
    
    pub line: String,
    
    pub above: Vec<String>,
    
    pub rest_blank: bool,
    
    pub alt: bool,
}

fn cell_char(cell: &Cell) -> Option<char> {
    if cell
        .flags
        .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
    {
        None
    } else if cell.c == '\t' || cell.c == '\0' {
        Some(' ')
    } else {
        Some(cell.c)
    }
}

fn row_text(grid: &Grid<Cell>, line: Line, upto: usize) -> String {
    let row = &grid[line];
    (0..upto.min(grid.columns()))
        .filter_map(|c| cell_char(&row[Column(c)]))
        .collect()
}

pub fn screen(grid: &Grid<Cell>, mode: TermMode) -> Screen {
    let cols = grid.columns();
    if cols == 0 || grid.screen_lines() == 0 {
        return Screen::default();
    }
    let cursor = grid.cursor.point;
    let top = grid.topmost_line();
    let mut start = cursor.line;
    
    while start > top
        && cursor.line.0 - start.0 < 8
        && grid[Line(start.0 - 1)][Column(cols - 1)]
            .flags
            .contains(Flags::WRAPLINE)
    {
        start = Line(start.0 - 1);
    }
    let mut line = String::new();
    let mut l = start;
    while l < cursor.line {
        line.push_str(&row_text(grid, l, cols));
        l = Line(l.0 + 1);
    }
    line.push_str(&row_text(grid, cursor.line, cursor.column.0));
    let mut above = Vec::new();
    let mut l = start;
    while above.len() < 2 && l > top {
        l = Line(l.0 - 1);
        above.insert(0, row_text(grid, l, cols).trim_end().to_string());
    }
    let blank = |s: String| s.trim().is_empty();
    let rest_row: String = (cursor.column.0..cols)
        .filter_map(|c| cell_char(&grid[cursor.line][Column(c)]))
        .collect();
    let mut rest_blank = blank(rest_row);
    let mut l = cursor.line;
    while rest_blank && l < grid.bottommost_line() {
        l = Line(l.0 + 1);
        rest_blank = blank(row_text(grid, l, cols));
    }
    Screen {
        line,
        above,
        rest_blank,
        alt: mode.contains(TermMode::ALT_SCREEN),
    }
}




#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptPath {
    
    Full(String),
    
    Base(String),
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    pub path: PromptPath,
    
    pub host: Option<String>,
    
    
    pub probe_ok: bool,
}


fn path_word(w: &str, base_ok: bool) -> PromptPath {
    if w.is_empty()
        || w.chars().any(|c| c.is_whitespace() || c.is_control())
        || w.contains("...")
        || w.contains('…')
    {
        return PromptPath::Absent;
    }
    if w == "~" || w == "/" {
        return PromptPath::Full(w.into());
    }
    if w.starts_with('/') || w.starts_with("~/") {
        return PromptPath::Full(w.trim_end_matches('/').into());
    }
    if base_ok && !w.contains('/') && !w.starts_with('~') {
        return PromptPath::Base(w.into());
    }
    PromptPath::Absent
}


fn host_of(s: &str) -> Option<String> {
    let (user, rest) = audit::observe(s.split_once('@'), "gui", "host_of", file!(), line!())?;
    let host: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .collect();
    (!user.is_empty() && !user.contains(char::is_whitespace) && !host.is_empty()).then_some(host)
}














pub fn parse_prompt(line: &str) -> Option<Prompt> {
    let body = line.strip_suffix(' ').unwrap_or(line);
    let sigil = body.chars().last()?;
    if !matches!(sigil, '$' | '#' | '%' | '>' | '❯') {
        return None;
    }
    let body = body[..body.len() - sigil.len_utf8()].trim();
    if body.ends_with(['=', '-', '>', '\'', '"']) {
        return None;
    }
    let probe_ok = matches!(sigil, '$' | '#' | '%') && !body.chars().any(char::is_control);
    let host = body
        .trim_start_matches(['[', '('])
        .split_whitespace()
        .find(|w| w.contains('@'))
        .and_then(host_of);
    let path = if let Some(inner) = body
        .strip_suffix(']')
        .and_then(|b| b.rfind('[').map(|i| &b[i + 1..]))
    {
        match inner.rsplit_once(' ') {
            Some((who, dir)) if who.contains('@') => path_word(dir, true),
            _ => PromptPath::Absent,
        }
    } else if let Some(rest) = body
        .find('@')
        .and_then(|at| body[at..].find(':').map(|c| &body[at + c + 1..]))
    {
        let mut words = rest.split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(p), None, None) => path_word(p, false),
            (Some(p), Some(g), None)
                if (g.starts_with('(') && g.ends_with(')'))
                    || (g.starts_with('[') && g.ends_with(']')) =>
            {
                path_word(p, false)
            }
            _ => PromptPath::Absent,
        }
    } else {
        let words: Vec<&str> = body.split_whitespace().collect();
        match words.as_slice() {
            [who, dir] if who.contains('@') => path_word(dir, true),
            [.., last] => path_word(last, false),
            [] => PromptPath::Absent,
        }
    };
    Some(Prompt {
        path,
        host,
        probe_ok,
    })
}




fn prompt_with_input(line: &str) -> Option<Prompt> {
    let who = line.trim_start_matches('[').split_whitespace().next()?;
    if !who.contains('@') {
        return None;
    }
    host_of(who)?;
    line.char_indices().find_map(|(i, c)| {
        if !matches!(c, '$' | '#' | '%') || !line[i + c.len_utf8()..].starts_with(' ') {
            return None;
        }
        let mut prompt = parse_prompt(&line[..i + c.len_utf8()])?;
        if prompt.host.is_none() || prompt.path == PromptPath::Absent {
            return None;
        }
        prompt.probe_ok = false;
        Some(prompt)
    })
}




#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    
    Keeps,
    
    Cd(String),
    
    Unknown,
}



const CHANGERS: &[&str] = &[
    ".",
    "bash",
    "builtin",
    "cd",
    "chroot",
    "command",
    "conda",
    "csh",
    "dash",
    "doas",
    "docker",
    "env",
    "eval",
    "exec",
    "exit",
    "fish",
    "ksh",
    "kubectl",
    "logout",
    "lxc",
    "mosh",
    "newgrp",
    "nix-shell",
    "nsenter",
    "pipenv",
    "podman",
    "popd",
    "poetry",
    "pushd",
    "screen",
    "sg",
    "sh",
    "source",
    "ssh",
    "su",
    "sudo",
    "tcsh",
    "telnet",
    "tmux",
    "zsh",
];

pub fn effect(draft: &str) -> Effect {
    let line = draft.trim();
    if line.contains('\n') || line.contains(crate::command_completion::UNSUPPORTED) {
        return Effect::Unknown;
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [] => Effect::Keeps,
        ["cd"] => Effect::Cd("~".into()),
        ["cd", arg]
            if !arg.starts_with('-')
                && (!arg.starts_with('~') || *arg == "~" || arg.starts_with("~/")) =>
        {
            Effect::Cd((*arg).into())
        }
        [first, ..] if first.contains('=') || CHANGERS.contains(first) => Effect::Unknown,
        _ => Effect::Keeps,
    }
}



pub fn resolve(current: Option<&str>, arg: &str) -> Option<String> {
    let joined = if arg.starts_with('/') || arg == "~" || arg.starts_with("~/") {
        arg.to_string()
    } else {
        format!("{}/{arg}", current?)
    };
    let (root, rest) = match joined.strip_prefix('~') {
        Some(rest) => ("~", rest),
        None => ("", joined.as_str()),
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." if root == "~" && parts.is_empty() => return None,
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    Some(match (root, parts.is_empty()) {
        ("~", true) => "~".into(),
        ("~", false) => format!("~/{}", parts.join("/")),
        _ => format!("/{}", parts.join("/")),
    })
}




#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Osc7,
    Context,
    Prompt,
    Cd,
    Proc,
    Probe,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Osc7 => "the shell (OSC 7)",
            Source::Context => "the shell (OSC 3008)",
            Source::Prompt => "the prompt",
            Source::Cd => "your cd, not yet confirmed",
            Source::Proc => "/proc over SFTP",
            Source::Probe => "a hidden pwd probe",
        }
    }
}


fn same_host(a: &str, b: &str) -> bool {
    let short = |h: &str| h.split('.').next().unwrap_or(h).to_ascii_lowercase();
    short(a) == short(b)
}

enum Asked {
    Path(String),
    Proc(u32),
}



pub struct ShellCwd {
    pub tap: Arc<Mutex<Tap>>,
    
    
    pub inputs: Arc<AtomicU64>,
    
    known: Option<(String, Source)>,
    confirmed: bool,
    why_unknown: String,
    pid: Option<u32>,
    host: Option<String>,
    
    generation: u64,
    changed_at: Option<Instant>,
    evaluated: Option<u64>,
    
    at_prompt: Option<(Prompt, Screen)>,
    inputs_at_eval: u64,
    runs: u64,
    effects: Vec<Effect>,
    
    reported: bool,
    exit_failed: bool,
    
    asked: Option<(u64, Asked)>,
    
    pushed: Option<String>,
    proc_failed: Option<u32>,
    probing: bool,
    lost: u32,
    retry_at: Option<Instant>,
    disabled: Option<String>,
    probed_at: Option<u64>,
}

impl Default for ShellCwd {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellCwd {
    pub fn new() -> Self {
        Self {
            tap: Arc::default(),
            inputs: Arc::default(),
            known: None,
            confirmed: false,
            why_unknown: "the shell has not shown it yet".into(),
            pid: None,
            host: None,
            generation: 0,
            changed_at: None,
            evaluated: None,
            at_prompt: None,
            inputs_at_eval: 0,
            runs: 0,
            effects: Vec::new(),
            reported: false,
            exit_failed: false,
            asked: None,
            pushed: None,
            proc_failed: None,
            probing: false,
            lost: 0,
            retry_at: None,
            disabled: None,
            probed_at: None,
        }
    }

    
    pub fn known(&self) -> Option<(&str, Source)> {
        self.known.as_ref().map(|(p, s)| (p.as_str(), *s))
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    
    pub fn probes_disabled(&self) -> Option<&str> {
        self.disabled.as_deref()
    }

    
    pub fn ran(&mut self, draft: &str) {
        
        self.reported = false;
        self.exit_failed = false;
        self.effects.push(effect(draft));
        self.runs += 1;
    }

    fn set_known(&mut self, path: String, source: Source, confirmed: bool) {
        self.known = Some((path, source));
        self.confirmed = confirmed;
    }

    fn set_unknown(&mut self, why: impl Into<String>) {
        self.known = None;
        self.confirmed = false;
        self.why_unknown = why.into();
    }

    
    pub fn describe(&self, lookup: Option<&PathLookup>) -> (String, bool) {
        match (&self.known, lookup.map(|l| &l.directory)) {
            (Some((_, s)), Some(DirectoryStatus::Resolved(d))) => {
                (format!("{d} (from {})", s.label()), true)
            }
            (Some((p, _)), Some(DirectoryStatus::Checking)) => {
                (format!("{p} (checking over SFTP…)"), false)
            }
            (Some((p, s)), None) => (format!("{p} (from {})", s.label()), false),
            (Some((p, _)), _) => (format!("{p} (not resolved)"), false),
            (None, _) => (
                format!(
                    "unknown: {}; only /absolute and ~/ paths complete",
                    self.why_unknown
                ),
                false,
            ),
        }
    }

    
    pub fn repaint_after(&self, now: Instant) -> Option<Duration> {
        if self.evaluated == Some(self.generation) {
            return None;
        }
        Some(self.changed_at.map_or(Duration::ZERO, |t| {
            PROMPT_QUIET.saturating_sub(now.duration_since(t))
        }))
    }

    
    
    
    
    #[allow(clippy::too_many_arguments)]
    pub fn frame(
        &mut self,
        generation: u64,
        grid: &Grid<Cell>,
        mode: TermMode,
        may_probe: bool,
        mut lookup: Option<&mut PathLookup>,
        now: Instant,
    ) -> Option<(Vec<u8>, tokio::sync::oneshot::Receiver<()>)> {
        self.listen(now);
        if let Some(lookup) = lookup.as_deref_mut() {
            self.lookup_result(lookup);
        }
        if generation != self.generation {
            self.generation = generation;
            self.changed_at = Some(now);
            self.at_prompt = None;
        }
        let settled = self
            .changed_at
            .is_none_or(|t| now.duration_since(t) >= PROMPT_QUIET);
        if self.evaluated != Some(generation) && settled {
            self.evaluated = Some(generation);
            let s = screen(grid, mode);
            if !s.alt && s.rest_blank {
                let idle = parse_prompt(&s.line);
                let is_idle = idle.is_some();
                if let Some(p) = idle.or_else(|| prompt_with_input(&s.line)) {
                    
                    
                    if is_idle
                        || self.reported
                        || !self.effects.is_empty()
                        || matches!(p.path, PromptPath::Full(_))
                        || p.host
                            .as_ref()
                            .zip(self.host.as_ref())
                            .is_some_and(|(a, b)| !same_host(a, b))
                    {
                        self.evaluate(&p);
                    }
                    
                    
                    let local_host = match (&p.host, &self.host) {
                        (Some(a), Some(b)) => same_host(a, b),
                        _ => true,
                    };
                    if local_host && is_idle {
                        self.at_prompt = Some((p, s));
                    }
                }
            }
        }
        let lookup = audit::observe(lookup, "gui", "frame", file!(), line!())?;
        self.push(lookup, now);
        if self.at_prompt.is_none()
            || (self.known.is_some() && self.confirmed)
            || self.asked.is_some()
            || self.probing
        {
            return None;
        }
        if let Some(pid) = self.pid.filter(|p| self.proc_failed != Some(*p)) {
            lookup.set_directory_proc(pid, now);
            self.asked = Some((lookup.directory_revision, Asked::Proc(pid)));
            return None;
        }
        self.probe(may_probe, now)
    }

    
    fn listen(&mut self, now: Instant) {
        let (heard, outcome) = self.tap.lock().unwrap_or_else(|p| p.into_inner()).take();
        let has_osc7 = heard.iter().any(|h| {
            matches!(
                h,
                Heard::Cwd {
                    via: Source::Osc7,
                    ..
                }
            )
        });
        for h in heard {
            match h {
                Heard::Cwd {
                    path,
                    pid,
                    host,
                    via,
                } => {
                    match (&host, &self.host) {
                        (Some(h), Some(ours)) if !same_host(h, ours) => {
                            self.set_unknown(format!("the shell at the prompt is on {h}"));
                            self.reported = true;
                            continue;
                        }
                        (Some(h), None) => self.host = Some(h.clone()),
                        _ => {}
                    }
                    if via != Source::Context || !has_osc7 {
                        self.set_known(path, via, true);
                    }
                    if pid.is_some() {
                        self.pid = pid;
                    }
                    self.reported = true;
                    self.effects.clear();
                }
                Heard::Exit(code) => self.exit_failed = code != 0,
                Heard::Reply { .. } => {}
            }
        }
        match outcome {
            Some(ProbeOutcome::Answered { pid, cwd, hidden }) => {
                self.probing = false;
                self.lost = 0;
                self.set_known(cwd, Source::Probe, true);
                if pid.is_some() {
                    self.pid = pid;
                    self.proc_failed = None;
                }
                if !hidden {
                    self.disabled = Some(
                        "a probe could not be hidden (the shell redrew differently), so this window sends no more".into(),
                    );
                }
            }
            Some(ProbeOutcome::Lost) => {
                self.probing = false;
                self.lost += 1;
                self.retry_at = Some(now + BACKOFF * 2u32.pow(self.lost - 1));
                if self.lost >= MAX_LOST {
                    self.disabled = Some(format!("the shell did not answer {MAX_LOST} probes"));
                }
            }
            None => {}
        }
    }

    
    fn lookup_result(&mut self, lookup: &PathLookup) {
        let Some((revision, asked)) = &self.asked else {
            return;
        };
        if *revision != lookup.directory_revision {
            
            if !matches!(lookup.directory, DirectoryStatus::Checking) {
                self.asked = None;
            }
            return;
        }
        match (&lookup.directory, asked) {
            (DirectoryStatus::Checking, _) => return,
            (DirectoryStatus::Resolved(d), Asked::Proc(_)) => {
                self.set_known(d.clone(), Source::Proc, true);
                self.pushed = Some(d.clone());
            }
            (DirectoryStatus::Resolved(_), Asked::Path(..)) => {}
            (DirectoryStatus::Invalid(m) | DirectoryStatus::Unavailable(m), Asked::Proc(pid)) => {
                log::debug!("/proc/{pid}/cwd: {m}");
                self.proc_failed = Some(*pid);
            }
            (DirectoryStatus::Invalid(m) | DirectoryStatus::Unavailable(m), Asked::Path(p)) => {
                let why = format!("{p} did not resolve over SFTP ({m})");
                self.set_unknown(why);
            }
            (DirectoryStatus::Unresolved, _) => {}
        }
        self.asked = None;
    }

    
    fn push(&mut self, lookup: &mut PathLookup, now: Instant) {
        match &self.known {
            Some((path, _source)) if self.pushed.as_deref() != Some(path) => {
                lookup.set_directory(path.clone(), now, false);
                self.asked = Some((lookup.directory_revision, Asked::Path(path.clone())));
                self.pushed = Some(path.clone());
            }
            None if self.pushed.is_some() => {
                lookup.clear_directory();
                self.pushed = None;
                self.asked = None;
            }
            _ => {}
        }
    }

    
    fn evaluate(&mut self, p: &Prompt) {
        let inputs = self.inputs.load(Ordering::Acquire);
        let others = inputs.saturating_sub(self.inputs_at_eval) > self.runs;
        let effects = std::mem::take(&mut self.effects);
        let (reported, exit_failed) = (self.reported, self.exit_failed);
        self.inputs_at_eval = inputs;
        self.runs = 0;
        self.reported = false;
        self.exit_failed = false;
        match (&p.host, &self.host) {
            (Some(h), Some(ours)) if !same_host(h, ours) => {
                self.set_unknown(format!("the prompt shows another host ({h})"));
                return;
            }
            (Some(h), None) => self.host = Some(h.clone()),
            _ => {}
        }
        if reported {
            return;
        }
        if let PromptPath::Full(path) = &p.path {
            self.set_known(path.clone(), Source::Prompt, true);
            return;
        }
        let mut candidate = if others {
            None
        } else {
            self.known
                .clone()
                .map(|(path, source)| (path, source, self.confirmed))
        };
        let undo = exit_failed && matches!(effects.as_slice(), [Effect::Cd(_)]);
        for e in &effects {
            candidate = match (e, candidate) {
                (Effect::Keeps, c) => c,
                (Effect::Cd(_), c) if undo => c,
                (Effect::Cd(arg), c) => {
                    resolve(c.as_ref().map(|c| c.0.as_str()), arg).map(|p| (p, Source::Cd, false))
                }
                (Effect::Unknown, _) => None,
            };
        }
        if let PromptPath::Base(base) = &p.path {
            let tail = candidate
                .as_ref()
                .map(|c| c.0.rsplit('/').next().unwrap_or("").to_string());
            match (tail.as_deref(), &candidate) {
                (Some(t), Some((path, source, _))) if t == base || (path == "~" && base == "~") => {
                    candidate = Some((path.clone(), *source, true));
                }
                _ => candidate = None,
            }
        }
        match candidate {
            Some((path, source, confirmed)) => self.set_known(path, source, confirmed),
            None if others => {
                self.set_unknown("input went to the shell since it last showed its directory")
            }
            None if self.known.is_some() || !effects.is_empty() => {
                self.set_unknown("a command may have changed it and the prompt does not show it")
            }
            None => {}
        }
    }

    
    fn probe(
        &mut self,
        may_probe: bool,
        now: Instant,
    ) -> Option<(Vec<u8>, tokio::sync::oneshot::Receiver<()>)> {
        let (prompt, screen) =
            audit::observe(self.at_prompt.as_ref(), "gui", "probe", file!(), line!())?;
        let inputs = self.inputs.load(Ordering::Acquire);
        if !may_probe
            || !prompt.probe_ok
            || self.disabled.is_some()
            || self.retry_at.is_some_and(|t| now < t)
            
            || self.probed_at == Some(inputs)
        {
            return None;
        }
        let nonce = nonce();
        let line = probe_line(&nonce);
        let mut prompts = vec![squeeze(&screen.line)];
        let mut acc = prompts[0].clone();
        for row in screen.above.iter().rev() {
            acc = squeeze(row) + &acc;
            prompts.push(acc.clone());
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.tap
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .arm(nonce, &line, prompts, tx, now);
        self.probing = true;
        self.probed_at = Some(inputs);
        let mut bytes = line.into_bytes();
        bytes.push(b'\r');
        Some((bytes, rx))
    }

    
    pub fn probe_not_sent(&mut self) {
        self.tap.lock().unwrap_or_else(|p| p.into_inner()).disarm();
        self.probing = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    
    
    fn stand_reply(nonce: &str, line: &str) -> Vec<u8> {
        let ctx = "\x1b]3008;start=569213d0;machineid=60;user=vsshtest;hostname=sandbox;bootid=2b;pid=00000000000002486187;type=shell;cwd=/home/vsshtest\x1b\\";
        format!(
            "{line}\r\n\x1b[?2004l\r\x1b]3008;start=ddedbeb5;user=vsshtest;hostname=sandbox;pid=00000000000002486187;type=command;cwd=/home/vsshtest\x1b\\\
             \x1b]777;vsh;{nonce};2486187;/home/vsshtest\x07\x1b]3008;end=ddedbeb5;exit=success\x1b\\{ctx}\x1b[?2004hvsshtest@sandbox:~$ "
        )
        .into_bytes()
    }

    fn armed(
        tap: &mut Tap,
        nonce: &str,
        prompts: &[&str],
    ) -> (String, tokio::sync::oneshot::Receiver<()>) {
        let line = probe_line(nonce);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tap.arm(
            nonce.into(),
            &line,
            prompts.iter().map(|p| squeeze(p)).collect(),
            tx,
            Instant::now(),
        );
        (line, rx)
    }

    #[test]
    fn shell_cwd_reads_osc7_osc3008_and_exit_status() {
        assert_eq!(
            parse_osc(b"7;file://web1/var/log%20old"),
            Some(Heard::Cwd {
                path: "/var/log old".into(),
                pid: None,
                host: Some("web1".into()),
                via: Source::Osc7
            })
        );
        assert_eq!(
            parse_osc(b"7;file:///srv"),
            Some(Heard::Cwd {
                path: "/srv".into(),
                pid: None,
                host: None,
                via: Source::Osc7
            })
        );
        assert_eq!(
            parse_osc(b"7;file://h/x%0a"),
            None,
            "control characters refused"
        );
        assert_eq!(parse_osc(b"7;http://h/x"), None);
        assert_eq!(
            parse_osc(b"3008;start=56;user=v;hostname=sandbox;pid=00000000000002486187;type=shell;cwd=/home/vsshtest"),
            Some(Heard::Cwd {
                path: "/home/vsshtest".into(),
                pid: Some(2486187),
                host: Some("sandbox".into()),
                via: Source::Context
            })
        );
        assert_eq!(parse_osc(b"3008;end=dd;exit=failure"), Some(Heard::Exit(1)));
        assert_eq!(parse_osc(b"3008;end=dd;exit=success"), Some(Heard::Exit(0)));
        assert_eq!(parse_osc(b"133;D;2"), Some(Heard::Exit(2)));
        assert_eq!(parse_osc(b"133;D"), None, "no status, no claim");
        assert_eq!(parse_osc(b"0;title"), None);
        assert_eq!(
            parse_osc(b"777;vsh;abc;42;/a;b"),
            Some(Heard::Reply {
                nonce: "abc".into(),
                pid: Some(42),
                cwd: "/a;b".into()
            }),
            "the directory is last: it may hold a semicolon"
        );
    }

    #[test]
    fn shell_cwd_tap_passes_output_through_and_hears_osc_split_across_reads() {
        let mut tap = Tap::default();
        let now = Instant::now();
        let all = b"ls\r\n\x1b]7;file://h/home/u/src\x1b\\u@h:~/src$ ".to_vec();
        let mut out = Vec::new();
        for chunk in all.chunks(3) {
            out.extend(tap.push(chunk, now));
        }
        assert_eq!(out, all, "nothing is removed without a probe");
        let (heard, outcome) = tap.take();
        assert_eq!(
            heard,
            [Heard::Cwd {
                path: "/home/u/src".into(),
                pid: None,
                host: Some("h".into()),
                via: Source::Osc7
            }]
        );
        assert_eq!(outcome, None);
    }

    #[test]
    fn shell_cwd_probe_reply_is_swallowed_whole_and_matched_by_nonce() {
        let mut tap = Tap::default();
        let now = Instant::now();
        let (line, mut done) = armed(&mut tap, "n1", &["vsshtest@sandbox:~$ "]);
        let bytes = stand_reply("n1", &line);
        let mut out = Vec::new();
        
        for chunk in bytes.chunks(17) {
            out.extend(tap.push(chunk, now));
        }
        assert!(
            out.is_empty(),
            "nothing reaches the grid: {:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(!tap.armed());
        assert!(done.try_recv().is_ok(), "the writer is released");
        let (heard, outcome) = tap.take();
        assert_eq!(
            outcome,
            Some(ProbeOutcome::Answered {
                pid: Some(2486187),
                cwd: "/home/vsshtest".into(),
                hidden: true
            })
        );
        assert!(
            heard.iter().any(|h| matches!(
                h,
                Heard::Cwd {
                    via: Source::Context,
                    ..
                }
            )),
            "reports inside still count"
        );
        
        assert_eq!(tap.push(b"more", now), b"more");
    }

    #[test]
    fn shell_cwd_probe_with_a_foreign_nonce_or_other_output_is_shown_not_lost() {
        
        let mut tap = Tap::default();
        let t0 = Instant::now();
        let (line, _done) = armed(&mut tap, "mine", &["u@h:~$"]);
        assert!(tap.push(&stand_reply("other", &line), t0).is_empty());
        assert!(tap.armed(), "still waiting for its own reply");
        
        let out = tap.tick(t0 + PROBE_TIMEOUT + Duration::from_secs(1));
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("__vs"), "{text}");
        assert!(text.ends_with("vsshtest@sandbox:~$ "));
        assert_eq!(tap.take().1, Some(ProbeOutcome::Lost));

        
        
        let mut tap = Tap::default();
        let (line, _done) = armed(&mut tap, "n2", &["vsshtest@sandbox:~$"]);
        let mut bytes = stand_reply("n2", &line);
        let at = bytes.windows(8).position(|w| w == b"\x1b[?2004h").unwrap();
        bytes.splice(at..at, b"[1]+  Done   sleep 5\r\n".iter().copied());
        let out = tap.push(&bytes, t0);
        assert!(!String::from_utf8_lossy(&out).contains("__vs"));
        assert!(String::from_utf8_lossy(&out).contains("[1]+  Done   sleep 5"));
        assert!(matches!(
            tap.take().1,
            Some(ProbeOutcome::Answered { hidden: false, .. })
        ));
    }

    #[test]
    fn shell_cwd_probe_waits_for_a_prompt_that_arrives_late_then_gives_up() {
        let mut tap = Tap::default();
        let t0 = Instant::now();
        let (line, _done) = armed(&mut tap, "n3", &["$"]);
        let reply = format!("{line}\r\n\x1b]777;vsh;n3;7;/srv\x07");
        assert!(tap.push(reply.as_bytes(), t0).is_empty());
        assert!(tap.armed(), "the prompt is still to come");
        assert!(tap.push(b"$ ", t0).is_empty());
        assert_eq!(
            tap.take().1,
            Some(ProbeOutcome::Answered {
                pid: Some(7),
                cwd: "/srv".into(),
                hidden: true
            })
        );

        let (line, _done) = armed(&mut tap, "n4", &["$"]);
        let reply = format!("{line}\r\n\x1b]777;vsh;n4;7;/srv\x07");
        assert!(tap.push(reply.as_bytes(), t0).is_empty());
        let out = tap.tick(t0 + REPLY_GRACE);
        assert!(!String::from_utf8_lossy(&out).contains("__vs"));
        assert!(!String::from_utf8_lossy(&out).contains("777;vsh"));
    }

    #[test]
    fn shell_cwd_probe_line_is_one_short_read_only_line() {
        let line = probe_line("0123456789ab");
        assert!(
            line.starts_with(' '),
            "leading space for HISTCONTROL=ignorespace"
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        assert!(line.len() < 384, "{}", line.len());
        for word in ["printf", "history", "eval", "case", "unset"] {
            assert!(line.contains(word));
        }
        for bad in ["rm ", ">", "|", "cd ", "export"] {
            assert!(!line.contains(bad), "{bad}");
        }
    }

    #[test]
    fn shell_cwd_plain_strips_escapes() {
        assert_eq!(
            plain(b"\x1b[?2004hu@h:~$ \x1b]0;t\x07x\x1b(By\r\n"),
            "u@h:~$ xy"
        );
        assert_eq!(squeeze(" a b\tc "), "abc");
    }

    #[test]
    fn shell_cwd_prompts_parse_conservatively() {
        let full = |l: &str| parse_prompt(l).map(|p| p.path);
        assert_eq!(
            full("vsshtest@sandbox:~$ "),
            Some(PromptPath::Full("~".into()))
        );
        assert_eq!(
            full("user@host:/var/log$ "),
            Some(PromptPath::Full("/var/log".into()))
        );
        assert_eq!(
            full("root@web1:/etc# "),
            Some(PromptPath::Full("/etc".into()))
        );
        assert_eq!(
            full("(venv) u@h:~/p (main)$ "),
            Some(PromptPath::Full("~/p".into()))
        );
        assert_eq!(
            full("~/projects/x $ "),
            Some(PromptPath::Full("~/projects/x".into()))
        );
        assert_eq!(
            full("/var/log # "),
            Some(PromptPath::Full("/var/log".into()))
        );
        assert_eq!(
            full("[root@web1 etc]# "),
            Some(PromptPath::Base("etc".into()))
        );
        assert_eq!(
            full("[root@web1 /etc/ssh]# "),
            Some(PromptPath::Full("/etc/ssh".into()))
        );
        assert_eq!(full("[root@web1 ~]# "), Some(PromptPath::Full("~".into())));
        assert_eq!(full("u@h src % "), Some(PromptPath::Base("src".into())));
        assert_eq!(full("$ "), Some(PromptPath::Absent));
        assert_eq!(full("# "), Some(PromptPath::Absent));
        
        assert_eq!(full("u@h:~bob$ "), Some(PromptPath::Absent), "~user");
        assert_eq!(
            full("u@h:.../deep/dir$ "),
            Some(PromptPath::Absent),
            "PROMPT_DIRTRIM"
        );
        assert_eq!(
            full("u@h:~/my dir$ "),
            Some(PromptPath::Absent),
            "whitespace"
        );
        assert_eq!(full("u@h:~/p (main) x$ "), Some(PromptPath::Absent));
        assert_eq!(
            full("build x$ "),
            Some(PromptPath::Absent),
            "a bare word is not a basename"
        );
        
        assert_eq!(
            parse_prompt("vsshtest@sandbox:~$ ls"),
            None,
            "something typed after it"
        );
        assert_eq!(parse_prompt("Password: "), None);
        assert_eq!(parse_prompt("postgres=# "), None, "psql");
        assert_eq!(parse_prompt(">>> "), None, "python");
        assert_eq!(parse_prompt("output line"), None);
        assert_eq!(
            parse_prompt("u@h:~$  "),
            None,
            "two spaces: the cursor moved on"
        );
        
        assert!(parse_prompt("$ ").unwrap().probe_ok);
        assert!(!parse_prompt("mysql> ").unwrap().probe_ok);
        assert_eq!(
            parse_prompt("u@web1:~$ ").unwrap().host.as_deref(),
            Some("web1")
        );
        assert_eq!(
            parse_prompt("[root@web1 etc]# ").unwrap().host.as_deref(),
            Some("web1")
        );
    }

    #[test]
    fn shell_cwd_cd_effects_and_resolution() {
        assert_eq!(effect("cd /var/log"), Effect::Cd("/var/log".into()));
        assert_eq!(effect("  cd   src "), Effect::Cd("src".into()));
        assert_eq!(effect("cd"), Effect::Cd("~".into()));
        assert_eq!(effect("cd ~/x"), Effect::Cd("~/x".into()));
        for unknown in [
            "cd -",
            "cd -P x",
            "cd a b",
            "cd ~bob",
            "cd x && ls",
            "cd $HOME",
            "cd x; ls",
            "cd `pwd`",
            "cd x\nls",
            "pushd /tmp",
            "sudo -i",
            "ssh h",
            "A=1 ls",
            "exec zsh",
            ". ./env",
        ] {
            assert_eq!(effect(unknown), Effect::Unknown, "{unknown}");
        }
        assert_eq!(effect("ls -la"), Effect::Keeps);
        assert_eq!(effect("vim notes.txt"), Effect::Keeps);

        assert_eq!(resolve(None, "/etc/../var/./log/"), Some("/var/log".into()));
        assert_eq!(resolve(Some("/home/u"), "src"), Some("/home/u/src".into()));
        assert_eq!(resolve(Some("/home/u"), "../.."), Some("/".into()));
        assert_eq!(resolve(Some("/"), ".."), Some("/".into()));
        assert_eq!(resolve(Some("~"), "x/y"), Some("~/x/y".into()));
        assert_eq!(resolve(Some("~/x"), ".."), Some("~".into()));
        assert_eq!(
            resolve(Some("~"), ".."),
            None,
            "above home needs home's real path"
        );
        assert_eq!(resolve(None, "src"), None, "relative needs a directory");
        assert_eq!(resolve(None, "~"), Some("~".into()));
    }

    fn grid_of(text: &str) -> (Grid<Cell>, TermMode) {
        let (tx, _rx) = std::sync::mpsc::channel();
        struct Sink;
        impl egui_term::RemoteIo for Sink {
            fn write(&self, _: Vec<u8>) {}
            fn resize(&self, _: u16, _: u16) {}
        }
        let (mut backend, feed) =
            egui_term::TerminalBackend::new_remote(9, egui::Context::default(), tx, Arc::new(Sink))
                .unwrap();
        feed.feed(text.as_bytes());
        let content = backend.sync();
        (content.grid.clone(), content.terminal_mode)
    }

    #[test]
    fn shell_cwd_screen_finds_the_prompt_line_even_when_wrapped() {
        let (g, m) = grid_of("out 1\r\nout 2\r\nu@h:~/src$ ");
        let s = screen(&g, m);
        assert_eq!(s.line, "u@h:~/src$ ");
        assert_eq!(s.above, ["out 1", "out 2"]);
        assert!(s.rest_blank && !s.alt);
        
        let long = format!("u@h:/{}$ ", "d".repeat(90));
        let (g, m) = grid_of(&format!("x\r\n{long}"));
        let s = screen(&g, m);
        assert_eq!(s.line, long);
        assert_eq!(s.above, ["x"]);
        assert_eq!(
            parse_prompt(&s.line).unwrap().path,
            PromptPath::Full(format!("/{}", "d".repeat(90)))
        );
        
        let (g, m) = grid_of("u@h:~$ ls\x1b[2D");
        assert!(!screen(&g, m).rest_blank);
        let (g, m) = grid_of("\x1b[?1049hu@h:~$ ");
        assert!(screen(&g, m).alt);
    }

    fn at_prompt(
        cwd: &mut ShellCwd,
        text: &str,
        generation: u64,
        t: Instant,
    ) -> Option<(Vec<u8>, tokio::sync::oneshot::Receiver<()>)> {
        let (g, m) = grid_of(text);
        cwd.frame(generation, &g, m, true, None, t);
        cwd.frame(generation, &g, m, true, None, t + PROMPT_QUIET)
    }

    #[test]
    fn shell_cwd_reads_directory_while_the_next_command_is_being_typed() {
        let mut cwd = ShellCwd::new();
        let t = Instant::now();
        at_prompt(&mut cwd, "[brosshtest@os-x8664 ~]$ cd ", 1, t);
        assert_eq!(cwd.known(), Some(("~", Source::Prompt)));
        assert!(
            cwd.at_prompt.is_none(),
            "a draft is never an idle probe target"
        );

        cwd.ran("cd content");
        cwd.inputs.fetch_add(1, Ordering::Release);
        at_prompt(&mut cwd, "[brosshtest@os-x8664 content]$ ls", 2, t);
        assert_eq!(cwd.known(), Some(("~/content", Source::Cd)));
        assert!(cwd.confirmed);
        assert!(cwd.at_prompt.is_none());

        cwd.inputs.fetch_add(2, Ordering::Release);
        at_prompt(&mut cwd, "[brosshtest@os-x8664 content]$ ls -l", 3, t);
        assert_eq!(cwd.known(), Some(("~/content", Source::Cd)));
        assert!(cwd.at_prompt.is_none());

        
        let mut unknown = ShellCwd::new();
        at_prompt(&mut unknown, "echo ~/wrong $ ls", 1, t);
        assert_eq!(unknown.known(), None);
        at_prompt(&mut unknown, "echo u@h:~/wrong$ ls", 2, t);
        assert_eq!(unknown.known(), None);
    }

    #[test]
    fn shell_cwd_resolver_ranks_report_over_prompt_over_cd() {
        let mut cwd = ShellCwd::new();
        let t = Instant::now();
        
        at_prompt(&mut cwd, "u@h:/srv$ ", 1, t);
        assert_eq!(cwd.known(), Some(("/srv", Source::Prompt)));
        
        cwd.tap
            .lock()
            .unwrap()
            .push(b"\x1b]7;file://h/opt/app\x07", t);
        at_prompt(&mut cwd, "u@h:/srv$ ", 2, t);
        assert_eq!(cwd.known(), Some(("/opt/app", Source::Osc7)));
        
        cwd.ran("cd logs");
        cwd.inputs.fetch_add(1, Ordering::Release);
        at_prompt(&mut cwd, "$ ", 3, t);
        assert_eq!(cwd.known(), Some(("/opt/app/logs", Source::Cd)));
        assert!(!cwd.confirmed, "optimistic");
        
        cwd.ran("ls -la");
        cwd.inputs.fetch_add(1, Ordering::Release);
        at_prompt(&mut cwd, "$ ", 4, t);
        assert_eq!(cwd.known(), Some(("/opt/app/logs", Source::Cd)));
        
        cwd.ran("cd nowhere");
        cwd.inputs.fetch_add(1, Ordering::Release);
        cwd.tap.lock().unwrap().push(b"\x1b]133;D;1\x07", t);
        at_prompt(&mut cwd, "$ ", 5, t);
        assert_eq!(cwd.known(), Some(("/opt/app/logs", Source::Cd)));
        
        cwd.inputs.fetch_add(3, Ordering::Release);
        at_prompt(&mut cwd, "$ ", 6, t);
        assert_eq!(cwd.known(), None);
        
        cwd.set_known("/etc".into(), Source::Cd, false);
        at_prompt(&mut cwd, "[root@h etc]# ", 7, t);
        assert_eq!(cwd.known(), Some(("/etc", Source::Cd)));
        assert!(cwd.confirmed);
        cwd.ran("cd /var");
        cwd.inputs.fetch_add(1, Ordering::Release);
        at_prompt(&mut cwd, "[root@h tmp]# ", 8, t);
        assert_eq!(cwd.known(), None, "the prompt says tmp, the cd said var");
    }

    #[test]
    fn shell_cwd_new_submission_outvotes_an_old_unevaluated_report() {
        let mut cwd = ShellCwd::new();
        let t = Instant::now();
        cwd.tap.lock().unwrap().push(b"\x1b]7;file:///srv\x07", t);
        cwd.listen(t);
        cwd.ran("cd app");
        cwd.inputs.fetch_add(1, Ordering::Release);
        at_prompt(&mut cwd, "$ ", 1, t);
        assert_eq!(cwd.known(), Some(("/srv/app", Source::Cd)));
    }

    #[test]
    fn shell_cwd_osc7_wins_over_context_in_the_same_batch() {
        let mut cwd = ShellCwd::new();
        let t = Instant::now();
        cwd.tap.lock().unwrap().push(
            b"\x1b]7;file:///srv\x07\x1b]3008;start=x;type=shell;pid=42;cwd=/wrong\x07",
            t,
        );
        at_prompt(&mut cwd, "u@h:/prompt$ ", 1, t);
        assert_eq!(cwd.known(), Some(("/srv", Source::Osc7)));
        assert_eq!(cwd.pid(), Some(42));
        assert!(parse_osc(b"3008;start=x;type=command;pid=43;cwd=/child").is_none());
    }

    #[test]
    fn shell_cwd_failed_probe_scrubs_wrapped_echo_and_keeps_job_output() {
        let sent = probe_line("testnonce");
        let mut bytes = Vec::new();
        for part in sent.as_bytes().chunks(40) {
            bytes.extend_from_slice(part);
            bytes.extend_from_slice(b"\r\n\x1b[0m");
        }
        bytes.extend_from_slice(b"[1] job done\r\n$ ");
        let out = scrub_probe(bytes, sent.as_bytes());
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("__vs"));
        assert!(!text.contains("testnonce"));
        assert!(text.contains("[1] job done"));
    }

    #[test]
    fn shell_cwd_another_host_at_the_prompt_is_unknown() {
        let mut cwd = ShellCwd::new();
        let t = Instant::now();
        at_prompt(&mut cwd, "u@web1:/srv$ ", 1, t);
        assert_eq!(cwd.known(), Some(("/srv", Source::Prompt)));
        cwd.ran("ssh db1");
        cwd.inputs.fetch_add(1, Ordering::Release);
        at_prompt(&mut cwd, "u@db1:/srv$ ", 2, t);
        assert_eq!(cwd.known(), None, "same path, another machine");
        assert!(
            cwd.at_prompt.is_none(),
            "do not probe a foreign host via this SFTP session"
        );
    }

    #[test]
    fn shell_cwd_probes_only_when_idle_and_bounded() {
        let mut cwd = ShellCwd::new();
        let t = Instant::now();
        let (g, m) = grid_of("$ ");
        
        assert!(cwd.frame(1, &g, m, true, None, t).is_none());
        
        assert!(cwd.frame(1, &g, m, true, None, t + PROMPT_QUIET).is_none());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut lookup = crate::command_completion::PathLookup::new(
            Arc::new(NoSftp),
            rt.handle().clone(),
            Arc::new(|| {}),
        );
        let t2 = t + PROMPT_QUIET * 2;
        
        assert!(cwd.frame(1, &g, m, false, Some(&mut lookup), t2).is_none());
        let (bytes, _done) = cwd
            .frame(1, &g, m, true, Some(&mut lookup), t2)
            .expect("a probe at an idle $ prompt");
        assert!(
            bytes.starts_with(b" __vs=$?;__vh=$HISTCONTROL;HISTCONTROL=ignorespace;printf")
                && bytes.ends_with(b"\r")
        );
        assert!(cwd.tap.lock().unwrap().armed());
        
        assert!(cwd.frame(1, &g, m, true, Some(&mut lookup), t2).is_none());
        
        cwd.tap.lock().unwrap().tick(t2 + PROBE_TIMEOUT);
        assert!(cwd
            .frame(1, &g, m, true, Some(&mut lookup), t2 + PROBE_TIMEOUT)
            .is_none());
        assert_eq!(cwd.lost, 1);
        cwd.inputs.fetch_add(1, Ordering::Release);
        assert!(
            cwd.frame(1, &g, m, true, Some(&mut lookup), t2 + PROBE_TIMEOUT)
                .is_none(),
            "backing off"
        );
        for n in 2..=MAX_LOST {
            cwd.retry_at = None;
            cwd.inputs.fetch_add(1, Ordering::Release);
            assert!(
                cwd.frame(1, &g, m, true, Some(&mut lookup), t2).is_some(),
                "probe {n}"
            );
            cwd.tap.lock().unwrap().tick(t2 + PROBE_TIMEOUT);
            cwd.frame(1, &g, m, true, Some(&mut lookup), t2);
        }
        assert!(
            cwd.probes_disabled().is_some(),
            "a shell that never answers stops getting probes"
        );
        cwd.retry_at = None;
        cwd.inputs.fetch_add(1, Ordering::Release);
        assert!(cwd.frame(1, &g, m, true, Some(&mut lookup), t2).is_none());
    }

    struct NoSftp;
    impl crate::command_completion::DirectoryProvider for NoSftp {
        fn canonicalize(
            &self,
            _: String,
        ) -> crate::command_completion::BoxFuture<
            Result<String, crate::command_completion::ProviderError>,
        > {
            Box::pin(std::future::pending())
        }
        fn list(
            &self,
            _: String,
        ) -> crate::command_completion::BoxFuture<
            Result<
                Vec<crate::command_completion::Listed>,
                crate::command_completion::ProviderError,
            >,
        > {
            Box::pin(std::future::pending())
        }
    }
}

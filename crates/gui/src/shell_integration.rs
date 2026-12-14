














use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};


const MAX_ZONES: usize = 4096;

const MAX_PAYLOAD: usize = 128;





pub const BASH_SNIPPET: &str = r#"__brossh_prompt() { local s=$?; printf '\e]133;D;%s\a\e]133;A\a' "$s"; return $s; }
PROMPT_COMMAND="__brossh_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
PS1="${PS1}\[\e]133;B\a\]"
PS0='\e]133;C\a'
"#;


pub const ZSH_SNIPPET: &str = r#"__brossh_precmd() { printf '\e]133;D;%s\a\e]133;A\a' "$?"; }
__brossh_preexec() { printf '\e]133;C\a'; }
precmd_functions=(__brossh_precmd $precmd_functions)
preexec_functions+=(__brossh_preexec)
PS1="${PS1}%{$(printf '\e]133;B\a')%}"
"#;


pub fn snippet_text() -> String {
    format!("# ~/.bashrc\n{BASH_SNIPPET}\n# ~/.zshrc\n{ZSH_SNIPPET}")
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    PromptStart,
    PromptEnd,
    OutputStart,
    
    OutputEnd(Option<i32>),
}


pub fn parse_payload(payload: &[u8]) -> Option<Mark> {
    let rest = payload.strip_prefix(b"133;")?;
    let mut fields = rest.split(|&b| b == b';');
    let kind = fields.next()?;
    match kind {
        b"A" => Some(Mark::PromptStart),
        b"B" => Some(Mark::PromptEnd),
        b"C" => Some(Mark::OutputStart),
        b"D" => {
            let status = fields
                .next()
                .and_then(|f| std::str::from_utf8(f).ok())
                .and_then(|f| f.parse().ok());
            Some(Mark::OutputEnd(status))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Scan {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
}


#[derive(Debug, Default)]
pub struct MarkScanner {
    state: Scan,
    payload: Vec<u8>,
    
    overlong: bool,
}

impl MarkScanner {
    
    
    
    pub fn scan(&mut self, bytes: &[u8]) -> Vec<(usize, Mark)> {
        let mut found = Vec::new();
        for (i, &b) in bytes.iter().enumerate() {
            match self.state {
                Scan::Ground => {
                    if b == 0x1b {
                        self.state = Scan::Esc;
                    }
                }
                Scan::Esc => match b {
                    b']' => {
                        self.state = Scan::Osc;
                        self.payload.clear();
                        self.overlong = false;
                    }
                    0x1b => {}
                    _ => self.state = Scan::Ground,
                },
                Scan::Osc => match b {
                    0x07 => {
                        self.finish(i + 1, &mut found);
                    }
                    0x1b => self.state = Scan::OscEsc,
                    
                    0x18 | 0x1a => self.state = Scan::Ground,
                    _ if self.payload.len() < MAX_PAYLOAD => self.payload.push(b),
                    _ => self.overlong = true,
                },
                Scan::OscEsc => {
                    if b == b'\\' {
                        self.finish(i + 1, &mut found);
                    } else {
                        
                        
                        self.finish(i, &mut found);
                        self.state = if b == b']' {
                            self.payload.clear();
                            self.overlong = false;
                            Scan::Osc
                        } else if b == 0x1b {
                            Scan::Esc
                        } else {
                            Scan::Ground
                        };
                    }
                }
            }
        }
        found
    }

    fn finish(&mut self, offset: usize, found: &mut Vec<(usize, Mark)>) {
        self.state = Scan::Ground;
        if !self.overlong {
            if let Some(mark) = parse_payload(&self.payload) {
                found.push((offset, mark));
            }
        }
        self.payload.clear();
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    pub prompt_row: i64,
    
    pub command_row: Option<i64>,
    
    
    pub output_start: Option<i64>,
    pub output_end: Option<i64>,
    pub exit: Option<i32>,
}


#[derive(Debug, Default)]
pub struct Zones {
    zones: Vec<Zone>,
    
    
    columns: usize,
}

impl Zones {
    pub fn zones(&self) -> &[Zone] {
        &self.zones
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    
    
    pub fn apply(&mut self, mark: Mark, row: i64, column: usize) {
        match mark {
            Mark::PromptStart => {
                
                if let Some(last) = self.zones.last() {
                    if last.output_start.is_none() && last.exit.is_none() {
                        self.zones.pop();
                    }
                }
                if self.zones.len() == MAX_ZONES {
                    self.zones.remove(0);
                }
                self.zones.push(Zone {
                    prompt_row: row,
                    command_row: None,
                    output_start: None,
                    output_end: None,
                    exit: None,
                });
            }
            Mark::PromptEnd => {
                if let Some(z) = self.zones.last_mut().filter(|z| z.command_row.is_none()) {
                    z.command_row = Some(row);
                }
            }
            Mark::OutputStart => {
                if let Some(z) = self.zones.last_mut().filter(|z| z.output_start.is_none()) {
                    
                    
                    z.output_start =
                        Some(row + i64::from(Some(row) == z.command_row && column > 0));
                }
            }
            Mark::OutputEnd(status) => {
                if let Some(z) = self
                    .zones
                    .last_mut()
                    .filter(|z| z.output_start.is_some() && z.output_end.is_none())
                {
                    
                    
                    z.output_end = Some(row + i64::from(column > 0));
                    z.exit = status;
                }
            }
        }
    }

    
    
    pub fn prune(&mut self, scrolled: u64, history: usize, columns: usize) {
        if self.columns != columns {
            if self.columns != 0 {
                self.zones.clear();
            }
            self.columns = columns;
        }
        let oldest = scrolled as i64 - history as i64;
        self.zones.retain(|z| z.prompt_row >= oldest);
    }

    
    pub fn drop_scrollback(&mut self, scrolled: u64) {
        self.zones.retain(|z| z.prompt_row >= scrolled as i64);
    }

    
    
    pub fn jump(&self, top: i32, scrolled: u64, up: bool) -> Option<i32> {
        let lines = self
            .zones
            .iter()
            .map(|z| (z.prompt_row - scrolled as i64) as i32);
        if up {
            lines.filter(|&l| l < top).max()
        } else {
            lines.filter(|&l| l > top).min()
        }
    }

    
    pub fn last_output(&self, scrolled: u64) -> Option<(i32, i32)> {
        self.zones.iter().rev().find_map(|z| {
            let (s, e) = (z.output_start?, z.output_end?);
            (e > s).then(|| ((s - scrolled as i64) as i32, (e - scrolled as i64) as i32))
        })
    }

    
    
    
    pub fn markers(&self, top: i32, rows: usize, scrolled: u64) -> Vec<(i32, Option<i32>)> {
        let bottom = top + rows as i32;
        self.zones
            .iter()
            .filter_map(|z| {
                let line = (z.prompt_row - scrolled as i64) as i32;
                (line >= top && line < bottom && z.output_end.is_some()).then_some((line, z.exit))
            })
            .collect()
    }
}




pub fn grid_text(grid: &Grid<Cell>, start: i32, end: i32) -> String {
    let (top, bottom) = (grid.topmost_line().0, grid.bottommost_line().0);
    let columns = grid.columns();
    let mut out = String::new();
    if columns == 0 {
        return out;
    }
    for line in start.max(top)..end.min(bottom + 1) {
        let row = &grid[Line(line)];
        let mut text = String::new();
        for col in 0..columns {
            let cell = &row[Column(col)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            text.push(if cell.c == '\0' { ' ' } else { cell.c });
        }
        let wraps = row[Column(columns - 1)].flags.contains(Flags::WRAPLINE);
        if wraps {
            out.push_str(&text);
        } else {
            out.push_str(text.trim_end());
            out.push('\n');
        }
    }
    out.truncate(out.trim_end_matches(['\n', ' ']).len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marks(bytes: &[u8]) -> Vec<Mark> {
        MarkScanner::default()
            .scan(bytes)
            .into_iter()
            .map(|(_, m)| m)
            .collect()
    }

    #[test]
    fn a_synthetic_stream_gives_the_marks_in_order_with_the_exit_code() {
        let stream = b"\x1b]133;A\x07$ \x1b]133;B\x07ls\r\n\x1b]133;C\x07out\r\n\x1b]133;D;3\x1b\\";
        assert_eq!(
            marks(stream),
            [
                Mark::PromptStart,
                Mark::PromptEnd,
                Mark::OutputStart,
                Mark::OutputEnd(Some(3))
            ]
        );
        let found = MarkScanner::default().scan(b"x\x1b]133;A\x07y");
        assert_eq!(
            found,
            [(9, Mark::PromptStart)],
            "offset is just past the BEL"
        );
    }

    #[test]
    fn markers_split_across_chunks_and_extra_attributes_are_found() {
        let mut s = MarkScanner::default();
        assert!(s.scan(b"\x1b]13").is_empty());
        assert!(s.scan(b"3;D;0;aid=7").is_empty());
        assert_eq!(s.scan(b"\x07"), [(1, Mark::OutputEnd(Some(0)))]);
        assert_eq!(marks(b"\x1b]133;A;k=i\x07"), [Mark::PromptStart]);
        assert_eq!(marks(b"\x1b]133;D\x07"), [Mark::OutputEnd(None)]);
        assert_eq!(marks(b"\x1b]133;D;x\x07"), [Mark::OutputEnd(None)]);
    }

    #[test]
    fn malformed_markers_and_other_oscs_are_ignored() {
        assert!(marks(b"").is_empty());
        assert!(marks(b"plain \x1b[31mred\x1b[0m").is_empty());
        assert!(
            marks(b"\x1b]133;Z\x07\x1b]133\x07\x1b]0;title\x07\x1b]7;file:///x\x07").is_empty()
        );
        
        assert!(marks(b"\x1b]133;A").is_empty());
        assert!(marks(b"\x1b]133;A\x18\x07").is_empty());
        let mut long = b"\x1b]133;A;".to_vec();
        long.extend(std::iter::repeat_n(b'x', 1000));
        long.push(0x07);
        assert!(marks(&long).is_empty());
        
        long.extend_from_slice(b"\x1b]133;B\x07");
        assert_eq!(marks(&long), [Mark::PromptEnd]);
        
        assert_eq!(marks(b"\x1b]0;t\x1b]133;C\x07"), [Mark::OutputStart]);
    }

    fn cycle(z: &mut Zones, prompt: i64, status: i32) {
        z.apply(Mark::PromptStart, prompt, 0);
        z.apply(Mark::PromptEnd, prompt, 2);
        z.apply(Mark::OutputStart, prompt + 1, 0);
        z.apply(Mark::OutputEnd(Some(status)), prompt + 4, 0);
    }

    #[test]
    fn zones_record_prompt_command_output_range_and_exit() {
        let mut z = Zones::default();
        cycle(&mut z, 10, 0);
        cycle(&mut z, 14, 2);
        assert_eq!(
            z.zones()[0],
            Zone {
                prompt_row: 10,
                command_row: Some(10),
                output_start: Some(11),
                output_end: Some(14),
                exit: Some(0)
            }
        );
        assert_eq!(z.zones()[1].exit, Some(2));
        assert_eq!(z.last_output(0), Some((15, 18)));
        
        assert_eq!(z.last_output(5), Some((10, 13)));
        assert_eq!(z.markers(0, 30, 0), [(10, Some(0)), (14, Some(2))]);
        assert_eq!(z.markers(11, 30, 0), [(14, Some(2))]);
    }

    #[test]
    fn out_of_order_markers_degrade_to_no_zones() {
        let mut z = Zones::default();
        z.apply(Mark::PromptEnd, 1, 0);
        z.apply(Mark::OutputStart, 2, 0);
        z.apply(Mark::OutputEnd(Some(0)), 3, 0);
        assert!(z.is_empty());
        assert_eq!(z.last_output(0), None);
        assert_eq!(z.jump(5, 0, true), None);
        
        z.apply(Mark::PromptStart, 4, 0);
        z.apply(Mark::OutputEnd(Some(0)), 5, 0);
        assert_eq!(z.zones()[0].exit, None);
        
        z.apply(Mark::PromptStart, 6, 0);
        assert_eq!(z.zones().len(), 1);
        assert_eq!(z.zones()[0].prompt_row, 6);
    }

    #[test]
    fn jumps_go_to_the_prompt_above_or_below_the_viewport() {
        let mut z = Zones::default();
        for p in [5, 12, 20] {
            cycle(&mut z, p, 0);
        }
        assert_eq!(z.jump(20, 0, true), Some(12));
        assert_eq!(z.jump(12, 0, true), Some(5));
        assert_eq!(z.jump(5, 0, true), None);
        assert_eq!(z.jump(5, 0, false), Some(12));
        assert_eq!(z.jump(20, 0, false), None);
        
        assert_eq!(z.jump(0, 10, true), Some(-5));
    }

    #[test]
    fn prune_drops_scrolled_out_zones_and_reflowed_ones() {
        let mut z = Zones::default();
        cycle(&mut z, 5, 0);
        cycle(&mut z, 50, 0);
        z.prune(100, 60, 80);
        assert_eq!(z.zones().len(), 1, "row 5 is older than the history");
        z.prune(100, 60, 120);
        assert!(z.is_empty(), "a width change reflows the rows");
    }

    #[test]
    fn clearing_the_scrollback_drops_zones_above_the_screen() {
        let mut z = Zones::default();
        cycle(&mut z, 5, 0);
        cycle(&mut z, 50, 0);
        z.drop_scrollback(20);
        assert_eq!(z.zones().len(), 1);
        assert_eq!(z.zones()[0].prompt_row, 50);
    }

    #[test]
    fn a_long_stream_of_markers_is_bounded() {
        let mut z = Zones::default();
        for i in 0..(MAX_ZONES as i64 + 100) {
            cycle(&mut z, i * 5, 0);
        }
        assert_eq!(z.zones().len(), MAX_ZONES);
    }

    #[test]
    fn snippets_emit_all_four_markers() {
        for s in [BASH_SNIPPET, ZSH_SNIPPET] {
            for k in ["133;A", "133;B", "133;C", "133;D"] {
                assert!(s.contains(k), "{k}");
            }
        }
        assert!(snippet_text().contains("~/.zshrc"));
    }

    #[test]
    fn the_bash_hook_hands_the_status_on_to_the_users_prompt_hooks() {
        
        
        let script =
            format!("{BASH_SNIPPET}\n(exit 3); __brossh_prompt >/dev/null; echo \"status=$?\"");
        let out = match std::process::Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &script])
            .output()
        {
            Ok(out) => out,
            Err(e) => return eprintln!("skipped: no bash ({e})"),
        };
        assert_eq!(String::from_utf8_lossy(&out.stdout), "status=3\n");
    }
}

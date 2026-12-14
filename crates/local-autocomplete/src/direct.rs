







#[derive(Default)]
pub struct InputContext {
    
    prefix: String,
    
    cursor: usize,
    pub raw_input: Vec<u8>,
    pub revision: u64,
    pub commands: Vec<String>,
    pub submitted: Option<String>,
    unknown_line: bool,
    
    partial_utf8: Vec<u8>,
    escape: Escape,
    
    pasting: bool,
    
    tab_anchor: Option<String>,
    
    prompt_row: Option<String>,
    
    
    unknown_row: Option<(u64, String)>,
}

#[derive(Default)]
enum Escape {
    #[default]
    None,
    Esc,
    Csi(String),
    Ss3,
}


const CSI_PARAMS: usize = 16;

impl InputContext {
    
    
    pub fn prefix(&self) -> &str {
        if self.unknown_line || self.cursor != self.prefix.len() {
            ""
        } else {
            &self.prefix
        }
    }
    pub fn input(&mut self, bytes: &[u8]) {
        
        let mut from_screen = self.unknown_command();
        self.revision = self.revision.wrapping_add(1);
        self.raw_input.extend_from_slice(bytes);
        if self.raw_input.len() > 65536 {
            self.raw_input.drain(..self.raw_input.len() - 65536);
        }
        for c in self.decode(bytes).chars() {
            let screen_command = from_screen.take();
            if !matches!(self.escape, Escape::None) {
                self.escape_char(c);
                continue;
            }
            if c != '\t' {
                self.tab_anchor = None;
            }
            if self.pasting {
                match c {
                    '\u{1b}' => self.escape = Escape::Esc,
                    
                    '\t' => self.insert(c),
                    c if c.is_control() => self.forget(),
                    c => self.insert(c),
                }
                continue;
            }
            match c {
                '\r' | '\n' => {
                    let command = if self.unknown_line {
                        screen_command
                    } else {
                        Some(std::mem::take(&mut self.prefix))
                    };
                    if let Some(command) = command.filter(|c| !c.is_empty() && c.len() <= 4096) {
                        self.submitted = Some(command.clone());
                        self.commands.push(command);
                        self.trim_history();
                    }
                    self.reset();
                }
                '\u{3}' => self.reset(),
                
                
                
                '\u{15}' => {
                    if self.unknown_line || self.cursor == self.prefix.len() {
                        self.reset();
                    } else {
                        self.forget();
                    }
                }
                '\u{c}' => {}
                '\u{8}' | '\u{7f}' => {
                    if let Some(c) = self.prefix[..self.cursor].chars().next_back() {
                        self.cursor -= c.len_utf8();
                        self.prefix.remove(self.cursor);
                    }
                }
                '\u{1}' => self.cursor = 0,
                '\u{5}' => self.cursor = self.prefix.len(),
                '\u{2}' => self.left(),
                '\u{6}' => self.right(),
                '\u{b}' => self.prefix.truncate(self.cursor),
                
                '\u{4}' => self.delete(),
                '\u{17}' => {
                    let before = &self.prefix[..self.cursor];
                    let start = before
                        .trim_end_matches(char::is_whitespace)
                        .trim_end_matches(|c: char| !c.is_whitespace())
                        .len();
                    self.prefix.drain(start..self.cursor);
                    self.cursor = start;
                }
                '\t' => {
                    
                    let known = self.prefix();
                    self.tab_anchor = (!known.is_empty()).then(|| known.to_owned());
                    self.forget();
                }
                '\u{1b}' => self.escape = Escape::Esc,
                c if c.is_control() => self.forget(),
                c => self.insert(c),
            }
        }
        if self.prefix.len() > 4096 {
            self.forget();
        }
    }
    
    
    fn escape_char(&mut self, c: char) {
        match std::mem::take(&mut self.escape) {
            Escape::None => {}
            Escape::Esc => match c {
                '[' => self.escape = Escape::Csi(String::new()),
                'O' => self.escape = Escape::Ss3,
                _ => self.forget(),
            },
            Escape::Ss3 => match c {
                'C' => self.right(),
                'D' => self.left(),
                'H' => self.cursor = 0,
                'F' => self.cursor = self.prefix.len(),
                _ => self.forget(),
            },
            Escape::Csi(mut params) => match c {
                '\u{20}'..='\u{3f}' if params.len() < CSI_PARAMS => {
                    params.push(c);
                    self.escape = Escape::Csi(params);
                }
                '\u{40}'..='\u{7e}' => match (params.as_str(), c) {
                    ("200", '~') => self.pasting = true,
                    ("201", '~') => self.pasting = false,
                    _ if self.pasting => self.forget(),
                    ("", 'C') => self.right(),
                    ("", 'D') => self.left(),
                    ("", 'H') | ("1" | "7", '~') => self.cursor = 0,
                    ("", 'F') | ("4" | "8", '~') => self.cursor = self.prefix.len(),
                    ("3", '~') => self.delete(),
                    _ => self.forget(),
                },
                _ => self.forget(),
            },
        }
    }
    fn insert(&mut self, c: char) {
        if !self.unknown_line {
            self.prefix.insert(self.cursor, c);
            self.cursor += c.len_utf8();
        }
    }
    fn delete(&mut self) {
        if self.cursor < self.prefix.len() {
            self.prefix.remove(self.cursor);
        }
    }
    fn left(&mut self) {
        if let Some(c) = self.prefix[..self.cursor].chars().next_back() {
            self.cursor -= c.len_utf8();
        }
    }
    fn right(&mut self) {
        if let Some(c) = self.prefix[self.cursor..].chars().next() {
            self.cursor += c.len_utf8();
        }
    }
    
    fn forget(&mut self) {
        self.prefix.clear();
        self.cursor = 0;
        self.unknown_line = true;
    }
    fn reset(&mut self) {
        self.prefix.clear();
        self.cursor = 0;
        self.unknown_line = false;
        self.pasting = false;
        self.tab_anchor = None;
        self.unknown_row = None;
    }
    
    
    
    
    pub fn observe_screen(&mut self, row: Option<&str>) {
        match row {
            Some(row) if !self.unknown_line && self.prefix.is_empty() => {
                self.prompt_row = Some(row.to_owned());
            }
            Some(row) if self.unknown_line => {
                self.unknown_row = Some((self.revision, row.to_owned()));
            }
            _ => self.unknown_row = None,
        }
    }
    
    fn unknown_command(&self) -> Option<String> {
        let (revision, row) = self.unknown_row.as_ref()?;
        let command = row.strip_prefix(self.prompt_row.as_deref()?)?.trim();
        (*revision == self.revision && !command.chars().any(char::is_control))
            .then(|| command.to_owned())
    }
    
    
    pub fn awaiting_resync(&self) -> bool {
        self.tab_anchor.is_some()
    }
    
    
    
    
    pub fn resync_from_screen(&mut self, before_cursor: &str) -> bool {
        let Some(anchor) = &self.tab_anchor else {
            return false;
        };
        let Some(start) = before_cursor.rfind(anchor.as_str()) else {
            return false;
        };
        let line = &before_cursor[start..];
        if line.len() > 4096 || line.chars().any(char::is_control) {
            return false;
        }
        if self.unknown_line || self.prefix != line || self.cursor != self.prefix.len() {
            self.prefix = line.to_owned();
            self.cursor = self.prefix.len();
            self.unknown_line = false;
            self.revision = self.revision.wrapping_add(1);
        }
        true
    }
    
    
    fn decode(&mut self, bytes: &[u8]) -> String {
        let mut pending = std::mem::take(&mut self.partial_utf8);
        pending.extend_from_slice(bytes);
        let mut text = String::new();
        let mut rest = pending.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    text.push_str(valid);
                    break;
                }
                Err(e) => {
                    let (valid, after) = rest.split_at(e.valid_up_to());
                    
                    text.push_str(std::str::from_utf8(valid).unwrap_or_default());
                    match e.error_len() {
                        Some(bad) => {
                            text.push(char::REPLACEMENT_CHARACTER);
                            rest = &after[bad..];
                        }
                        None => {
                            self.partial_utf8 = after.to_vec();
                            break;
                        }
                    }
                }
            }
        }
        text
    }
    pub fn seed_history(&mut self, mut commands: Vec<String>) {
        commands.append(&mut self.commands);
        self.commands = commands;
        self.trim_history();
    }
    fn trim_history(&mut self) {
        let mut bytes: usize = self.commands.iter().map(String::len).sum();
        let mut remove = 0;
        while self.commands.len() - remove > 500 || bytes > 2 * 1024 * 1024 {
            bytes -= self.commands[remove].len();
            remove += 1;
        }
        self.commands.drain(..remove);
    }
    pub fn output(&mut self, _bytes: &[u8]) {
        self.revision = self.revision.wrapping_add(1);
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suggestion {
    Append(String),
    Replace(String),
}
impl Suggestion {
    pub fn ghost(&self) -> String {
        match self {
            Self::Append(text) => text.clone(),
            Self::Replace(command) => format!(" ↦ {command}"),
        }
    }
    pub fn input(&self) -> String {
        match self {
            Self::Append(text) => text.clone(),
            Self::Replace(command) => format!("\u{15}{command}"),
        }
    }
}




pub fn suggestion(prefix: &str, result: &str) -> Option<Suggestion> {
    
    let command = result.trim_end();
    if command.is_empty()
        || command == prefix.trim_end()
        || command.len() > 4096
        || command.chars().any(char::is_control)
        || command.contains("```")
        || (command.starts_with('`') && command.ends_with('`') && !prefix.starts_with('`'))
        || command.contains("<think")
        || command.contains("</think")
    {
        return None;
    }
    match command.strip_prefix(prefix) {
        Some(tail) => Some(Suggestion::Append(tail.to_owned())),
        None => is_correction(prefix, command).then(|| Suggestion::Replace(command.to_owned())),
    }
}






fn is_correction(prefix: &str, command: &str) -> bool {
    let typed = prefix.trim_end();
    let length = typed.chars().count();
    if length < 3 || typed.starts_with(command) {
        return false;
    }
    let last = typed.rsplit(char::is_whitespace).next().unwrap_or("");
    let position = typed.split_whitespace().count().saturating_sub(1);
    if last.chars().count() < 3
        && !command
            .split_whitespace()
            .nth(position)
            .is_some_and(|w| w.starts_with(last))
    {
        return false;
    }
    start_distance(typed, command) <= (length / 4).max(1)
}




fn start_distance(typed: &str, text: &str) -> usize {
    let length = typed.chars().count();
    let ends: Vec<usize> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain([text.len()])
        .collect();
    (length..=length + 1)
        .filter_map(|n| ends.get(n))
        .map(|&end| strsim::damerau_levenshtein(typed, &text[..end]))
        .min()
        .unwrap_or_else(|| strsim::damerau_levenshtein(typed, text))
}




pub fn rejection(snapshot: &crate::context::Snapshot, command: &str) -> Option<&'static str> {
    if suggestion(&snapshot.prefix, command).is_none() {
        return Some("it repeats the Input or does not begin with it");
    }
    let mut words = command.split_whitespace();
    let name = words.next().unwrap_or("");
    
    
    if name == snapshot.prefix && unfinished_name(snapshot) {
        return Some("its command name is unfinished");
    }
    let target = words.last().unwrap_or("").trim_end_matches('/');
    if name == "cd" {
        let cwd = snapshot.cwd.as_deref().unwrap_or("").trim_end_matches('/');
        if matches!(target, "" | ".") || (!cwd.is_empty() && target == cwd) {
            return Some("cd to the current directory does nothing");
        }
    }
    
    let failed = !target.is_empty()
        && snapshot.output.lines().any(|line| {
            line.contains(&format!("{name}: {target}:"))
                || (line.contains(&format!("{name}:"))
                    && line.trim_end().ends_with(&format!(": {target}")))
        });
    match (failed, name) {
        (false, _) => None,
        (true, "cd") => Some("the terminal output reports that directory missing"),
        (true, _) => Some("the terminal output reports that file missing"),
    }
}

fn unfinished_name(snapshot: &crate::context::Snapshot) -> bool {
    let typed = snapshot.prefix.as_str();
    let names = || {
        snapshot
            .commands
            .iter()
            .filter_map(|c| c.split_whitespace().next())
    };
    !typed.is_empty()
        && !typed.contains(char::is_whitespace)
        && names().any(|n| n.len() > typed.len() && n.starts_with(typed))
        && !names().any(|n| n == typed)
}




pub fn local_completion(snapshot: &crate::context::Snapshot) -> Option<String> {
    let prefix = &snapshot.prefix;
    let usable = |command: &str| rejection(snapshot, command).is_none();
    if let Some(command) = snapshot
        .commands
        .iter()
        .rev()
        .find(|c| c.starts_with(prefix.as_str()) && usable(c))
    {
        return Some(command.clone());
    }
    let start = prefix.rfind(char::is_whitespace)? + 1;
    name_candidates(snapshot)
        .into_iter()
        .map(|name| format!("{}{name}", &prefix[..start]))
        .find(|command| usable(command))
}





fn name_candidates(snapshot: &crate::context::Snapshot) -> Vec<String> {
    let prefix = snapshot.prefix.as_str();
    let partial = prefix.rsplit(char::is_whitespace).next().unwrap_or("");
    if partial.is_empty() || partial.len() == prefix.len() {
        return Vec::new();
    }
    let tolerance = (partial.chars().count() / 4).max(1);
    let mut ranked: Vec<(usize, bool, String)> = Vec::new();
    for (listed, word) in &screen_words(snapshot) {
        let listed = *listed;
        let word = word.trim_matches(|c| matches!(c, '\'' | '"' | ',' | ';'));
        if word.is_empty() || word.ends_with(':') || word == partial {
            continue;
        }
        let distance = if word.starts_with(partial) {
            0
        } else if partial.chars().count() >= 3 {
            start_distance(partial, word)
        } else {
            continue;
        };
        if distance <= tolerance && !ranked.iter().any(|(_, _, w)| w == word) {
            ranked.push((distance, !listed, word.to_owned()));
        }
    }
    
    ranked.sort_by_key(|(distance, unlisted, _)| (*distance, *unlisted));
    ranked.into_iter().map(|(_, _, word)| word).collect()
}



fn screen_words(snapshot: &crate::context::Snapshot) -> Vec<(bool, String)> {
    const LISTINGS: &[&str] = &[
        "ls", "ll", "la", "l", "dir", "vdir", "tree", "find", "exa", "eza",
    ];
    let output = crate::context::readable_output(&snapshot.output);
    let mut words = Vec::new();
    let mut listing = false;
    for line in output.lines() {
        if let Some(command) = prompt_command(snapshot, line) {
            let mut parts = command.split_whitespace();
            listing = parts.next().is_some_and(|name| LISTINGS.contains(&name));
            words.extend(parts.map(|w| (false, w.to_owned())));
        } else if line != "[binary output omitted]" {
            words.extend(line.split_whitespace().map(|w| (listing, w.to_owned())));
        }
    }
    words.reverse();
    words
}



fn prompt_command<'a>(snapshot: &crate::context::Snapshot, line: &'a str) -> Option<&'a str> {
    let line = line.trim_end();
    if line.ends_with(['$', '#', '%', '>']) {
        return Some("");
    }
    let typed = snapshot.prefix.trim_end();
    let known = |command: &str| {
        !command.is_empty()
            && (command == typed
                || snapshot
                    .commands
                    .iter()
                    .rev()
                    .take(100)
                    .any(|c| c == command))
    };
    ["$ ", "# ", "% ", "> "]
        .iter()
        .filter_map(|sign| {
            line.match_indices(sign)
                .map(|(i, _)| &line[i + 2..])
                .find(|c| known(c))
        })
        .next()
}


pub fn suffix(prefix: &str, result: &str) -> Option<String> {
    match suggestion(prefix, result)? {
        Suggestion::Append(text) => Some(text),
        Suggestion::Replace(_) => None,
    }
}

#[cfg(test)]
mod suggestion_tests {
    use super::*;

    #[test]
    fn recalled_commands_are_recorded_from_the_screen() {
        let mut b = InputContext::default();
        b.input(b"cd content\r");
        b.observe_screen(Some("[u@h content]$ "));
        b.input(b"\x1b[A"); 
        assert_eq!(b.prefix(), "");
        b.observe_screen(Some("[u@h content]$ cd content"));
        b.input(b"\r");
        assert_eq!(b.commands, ["cd content", "cd content"]);
        assert_eq!(b.submitted.as_deref(), Some("cd content"));

        
        b.observe_screen(Some("[u@h content]$ "));
        b.input(b"\x1b[A");
        b.observe_screen(Some("[u@h content]$ cd content"));
        b.input(b"\x1b[A");
        b.input(b"\r");
        assert_eq!(b.commands.len(), 2);

        
        b.observe_screen(Some("Password: "));
        b.input(b"\x1b[A");
        b.observe_screen(Some("Password: "));
        b.input(b"\r");
        assert_eq!(b.commands.len(), 2);

        
        b.observe_screen(Some("[u@h content]$ "));
        b.input(b"\x12");
        b.observe_screen(Some("(reverse-i-search)`cd': cd content"));
        b.input(b"\r");
        assert_eq!(b.commands.len(), 2);
    }

    #[test]
    fn suffix_tracks_the_current_input_including_unicode() {
        for (prefix, tail) in [("ls", " -la"), ("ls -", "la"), ("ls -l", "a")] {
            assert_eq!(
                suggestion(prefix, "ls -la"),
                Some(Suggestion::Append(tail.into()))
            );
        }
        assert_eq!(suggestion("ls -la", "ls -la"), None);
        assert_eq!(
            suggestion("cat 文", "cat 文件"),
            Some(Suggestion::Append("件".into()))
        );
    }

    #[test]
    fn echoed_commands_never_produce_a_suggestion() {
        for (prefix, result) in [
            ("ls", "ls"),
            ("ls", "ls\n"),
            ("ls ", "ls "),
            ("ls ", "ls \n"),
            ("git status", "git status\r\n"),
        ] {
            assert_eq!(suggestion(prefix, result), None, "{prefix:?}: {result:?}");
        }
        assert_eq!(
            suggestion("ls ", "ls -la\n"),
            Some(Suggestion::Append("-la".into()))
        );
        assert_eq!(
            suggestion("gti statsu", "git status"),
            Some(Suggestion::Replace("git status".into()))
        );
    }

    fn session(prefix: &str) -> crate::context::Snapshot {
        crate::context::Snapshot {
            host: "h".into(),
            cwd: Some("/home/u/content".into()),
            prefix: prefix.into(),
            commands: vec!["cd content".into(), "ls".into(), "cat blob.bin".into()],
            output: format!(
                "[u@h content]$ ls\nblob.bin  readme.txt  three-lines.txt\n\
                 [u@h content]$ cd content\n-bash: cd: content: Нет такого файла или каталога\n\
                 [u@h content]$ {prefix}\n"
            ),
            input: Vec::new(),
            credentials: None,
        }
    }

    
    
    #[test]
    fn rejected_answers_fall_back_to_history_and_screen_words() {
        assert!(rejection(&session("cat re"), "cat re").is_some(), "echo");
        assert!(
            rejection(&session("cd"), "cd content").is_some(),
            "reported missing"
        );
        assert!(
            rejection(&session("cd "), "cd /home/u/content/").is_some(),
            "cwd"
        );
        assert!(rejection(&session("cd "), "cd .").is_some());
        assert_eq!(rejection(&session("cd "), "cd docs"), None);
        assert_eq!(rejection(&session("cat "), "cat readme.txt"), None);
        assert!(
            rejection(&session("ca"), "ca content").is_some(),
            "unfinished name"
        );
        assert_eq!(rejection(&session("ls"), "ls -la"), None, "a known name");
        assert_eq!(
            rejection(&session("vi"), "vi notes"),
            None,
            "unknown to history"
        );

        assert_eq!(
            local_completion(&session("ca")).as_deref(),
            Some("cat blob.bin")
        );
        assert_eq!(
            local_completion(&session("cat re")).as_deref(),
            Some("cat readme.txt")
        );
        assert_eq!(
            local_completion(&session("cat th")).as_deref(),
            Some("cat three-lines.txt")
        );
        assert_eq!(local_completion(&session("cd")), None, "the only cd failed");
        assert_eq!(
            local_completion(&session("cat ")),
            Some("cat blob.bin".into())
        );
        assert_eq!(local_completion(&session("vim zz")), None);
    }

    
    
    #[test]
    fn commands_the_screen_reports_failing_are_not_offered() {
        let mut s = session("ca");
        s.commands
            .extend(["cat tree-line".into(), "cat tree-linelines.txt".into()]);
        s.output = "[u@h content]$ cat tree-line\ncat: tree-line: Нет такого файла или каталога\n\
                    [u@h content]$ cat tree-linelines.txt\n\
                    cat: tree-linelines.txt: No such file or directory\n[u@h content]$ ca"
            .into();
        let missing = Some("the terminal output reports that file missing");
        assert_eq!(rejection(&s, "cat tree-line"), missing);
        assert_eq!(rejection(&s, "cat tree-linelines.txt"), missing);
        assert_eq!(rejection(&s, "cat blob.bin"), None);
        assert_eq!(local_completion(&s).as_deref(), Some("cat blob.bin"));
        
        s.output = "cd: no such file or directory: docs\n".into();
        assert!(rejection(&session("cd "), "cd docs").is_none());
        assert!(rejection(&s, "cd docs").is_some());
    }

    
    
    
    #[test]
    fn fallback_completes_listed_names_without_error_labels() {
        let screen =
            "[u@h ~]$ cd content\n[u@h content]$ ls\nblob.bin  readme.txt  three-lines.txt\n\
                      [u@h content]$ cat readme.txt\nhello from brossh test server\n";
        let at = |prefix: &str, before: &str| {
            let mut s = session(prefix);
            s.commands = vec!["cd content".into(), "ls".into(), "cat readme.txt".into()];
            s.output = format!("{screen}{before}[u@h content]$ {prefix}");
            local_completion(&s)
        };
        for prefix in [
            "cat t",
            "cat tre",
            "cat tree",
            "cat tree-l",
            "cat tree-line",
        ] {
            assert_eq!(
                at(prefix, "").as_deref(),
                Some("cat three-lines.txt"),
                "{prefix:?}"
            );
        }
        let failed =
            "[u@h content]$ cat tree-line\ncat: tree-line: Нет такого файла или каталога\n";
        assert_eq!(
            at("cat tree-line", failed).as_deref(),
            Some("cat three-lines.txt")
        );
        assert_eq!(
            at("cat tree-linelin", failed),
            None,
            "too far from any name"
        );
        assert_eq!(
            at("cat te", "").as_deref(),
            Some("cat test"),
            "no listed name fits"
        );
        assert_eq!(at("cd con", "").as_deref(), Some("cd content"));
        assert_eq!(at("cat re", "").as_deref(), Some("cat readme.txt"));
        assert_eq!(at("cat readme.txt", ""), None, "already complete");
        assert_eq!(at("cat bl", "").as_deref(), Some("cat blob.bin"));
        assert_eq!(at("cat x", ""), None);
    }

    
    #[test]
    fn replacements_must_be_corrections_of_the_typed_text() {
        for (prefix, result) in [
            ("ca", "cd content"),
            ("ks", "cd content"),
            ("cat", "cd content"),
            ("cat ", "ls content"),
            ("cat thr", "cat readme.txt"),
            ("ls -la /tmp", "ls -la"),
            
            ("cat tree-linel", "cat tree-line"),
            ("cat t", "cat readme.txt"),
        ] {
            assert_eq!(suggestion(prefix, result), None, "{prefix:?}: {result:?}");
        }
        for (prefix, result) in [
            ("cd contnet", "cd content"),
            ("git sttaus --short", "git status --short"),
            ("sl -la", "ls -la"),
            
            ("cat tre", "cat three-lines.txt"),
            ("cat tree", "cat three-lines.txt"),
            ("cat tree-line", "cat three-lines.txt"),
        ] {
            assert_eq!(
                suggestion(prefix, result),
                Some(Suggestion::Replace(result.into())),
                "{prefix:?}"
            );
        }
    }
}

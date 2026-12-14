//! Capture one shell command without opening a second SSH execution channel.

use std::fmt::Write as _;

pub const OUTPUT_LIMIT: usize = 1024 * 1024;

pub struct Capture {
    pub command: String,
    pub wire: String,
    start: Vec<u8>,
    end: Vec<u8>,
    pending: Vec<u8>,
    output: Vec<u8>,
    started: bool,
    finished: bool,
    truncated: bool,
}

#[derive(Debug, PartialEq)]
pub struct Completed {
    pub output: Vec<u8>,
    pub exit_code: u32,
    pub truncated: bool,
}

#[derive(Default)]
pub struct Update {
    pub display: Vec<u8>,
    pub preamble: Option<Vec<u8>>,
    pub completed: Option<Result<Completed, String>>,
}

impl Capture {
    pub fn waiting_for_start(&self) -> Option<&[u8]> {
        (!self.started && !self.finished).then_some(self.pending.as_slice())
    }

    pub fn new(command: &str, nonce: &str) -> Self {
        Self::for_shell(command, nonce, false)
    }

    pub fn for_shell(command: &str, nonce: &str, fish: bool) -> Self {
        assert!(nonce.bytes().all(|c| c.is_ascii_hexdigit()) && !nonce.is_empty());
        // Keep readline on one physical line; PS2 prompts otherwise break echo removal.
        let mut encoded = String::new();
        for ch in command.chars() {
            if ch == '\\' || ch.is_control() {
                for byte in ch.encode_utf8(&mut [0; 4]).as_bytes() {
                    write!(encoded, "\\0{byte:03o}").unwrap();
                }
            } else {
                encoded.push(ch);
            }
        }
        let quoted = encoded.replace('\'', "'\\''");
        let marker = format!("777;brossh-run;{nonce}");
        let (prepare, run, finish) = if fish {
            (
                format!("set --local __brossh_prev $status; set --local __brossh_cmd (printf '%b' '{quoted}' | string collect)"),
                "eval \"set --erase __brossh_prev; set --erase __brossh_cmd; command sh -c 'exit $__brossh_prev'; $__brossh_cmd\"".to_owned(),
                format!("set --local __brossh_rc $status; printf '\\033]{marker};end;%s\\007' \"$__brossh_rc\"; eval \"set --erase __brossh_rc; command sh -c 'exit $__brossh_rc'\""),
            )
        } else {
            (
                format!("__brossh_prev=$?; __brossh_cmd=$(printf '%b' '{quoted}')"),
                "eval \"unset __brossh_prev __brossh_cmd; (exit $__brossh_prev); $__brossh_cmd\"".to_owned(),
                format!("__brossh_rc=$?; if [ -n \"$BASH_VERSION\" ]; then case $(history 1) in *{nonce}*) history -d \"$HISTCMD\";; esac; fi; printf '\\033]{marker};end;%s\\007' \"$__brossh_rc\"; eval \"unset __brossh_rc; (exit $__brossh_rc)\""),
            )
        };
        let wire = format!(
            " {prepare}; printf '\\033]{marker};start\\007'; {run}; {finish}\r"
        );
        Self {
            command: command.to_owned(),
            wire,
            start: format!("\x1b]{marker};start\x07").into_bytes(),
            end: format!("\x1b]{marker};end;").into_bytes(),
            pending: Vec::new(),
            output: Vec::new(),
            started: false,
            finished: false,
            truncated: false,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Update {
        if self.finished {
            return Update {
                display: bytes.to_vec(),
                ..Default::default()
            };
        }
        self.pending.extend_from_slice(bytes);
        let mut update = Update::default();
        if !self.started {
            let Some(at) = find(&self.pending, &self.start) else {
                if self.pending.len() > OUTPUT_LIMIT {
                    update.display = std::mem::take(&mut self.pending);
                    update.completed =
                        Some(Err("Terminal did not accept the shell command".into()));
                    self.finished = true;
                }
                return update;
            };
            update.preamble = Some(self.pending[..at].to_vec());
            self.pending.drain(..at + self.start.len());
            self.started = true;
        }
        if let Some(at) = find(&self.pending, &self.end) {
            let output: Vec<_> = self.pending.drain(..at).collect();
            self.forward(&output, &mut update);
            if let Some(end) = self.pending[self.end.len()..].iter().position(|&b| b == 7) {
                let end = self.end.len() + end;
                let code = std::str::from_utf8(&self.pending[self.end.len()..end])
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok());
                update.completed = Some(
                    code.map(|exit_code| Completed {
                        output: std::mem::take(&mut self.output),
                        exit_code,
                        truncated: self.truncated,
                    })
                    .ok_or_else(|| "Invalid terminal exit status".to_string()),
                );
                update.display.extend_from_slice(&self.pending[end + 1..]);
                self.pending.clear();
                self.finished = true;
            } else if self.pending.len() > self.end.len() + 16 {
                update.completed = Some(Err("Invalid terminal completion marker".into()));
                update.display.extend(std::mem::take(&mut self.pending));
                self.finished = true;
            }
        } else {
            let held = (1..self.end.len().min(self.pending.len() + 1))
                .rev()
                .find(|&n| self.pending.ends_with(&self.end[..n]))
                .unwrap_or(0);
            let output: Vec<_> = self.pending.drain(..self.pending.len() - held).collect();
            self.forward(&output, &mut update);
        }
        update
    }

    fn forward(&mut self, bytes: &[u8], update: &mut Update) {
        let count = bytes.len().min(OUTPUT_LIMIT - self.output.len());
        self.output.extend_from_slice(&bytes[..count]);
        self.truncated |= count != bytes.len();
        update.display.extend_from_slice(bytes);
    }
}

fn find(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Readline's pre-start output can contain repeated or abbreviated wrapper redraws.
/// Keep terminal mode changes, but never replay that editor text or cursor movement.
pub fn preamble_modes(bytes: &[u8]) -> Vec<u8> {
    let mut modes = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] != 0x1b {
            i += 1;
            continue;
        }
        if bytes[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'h' | b'l') {
                modes.extend_from_slice(&bytes[start..=i]);
            }
            i += 1;
        } else if matches!(bytes[i + 1], b']' | b'P' | b'X' | b'^' | b'_') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == 7 { i += 1; break; }
                if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'\\') { i += 2; break; }
                i += 1;
            }
        } else {
            i += 2;
        }
    }
    modes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_redraws_are_hidden_but_terminal_modes_are_preserved() {
        let echoed = b"\x1b[?2004l\x1b[32m__brossh_prev\r\x1b[K__brossh_prev\x1b[3A\x1b[?1h\x1b]0;title\x1b[?9h\x07";
        assert_eq!(preamble_modes(echoed), b"\x1b[?2004l\x1b[?1h");
        assert!(preamble_modes(b"truncated \x1b[").is_empty());
    }

    #[test]
    fn multiline_command_does_not_send_secondary_prompt_input() {
        let capture = Capture::new("cat <<'EOF'\nПривет\nEOF\nprintf '\\t\\n'", "abc123");
        assert!(!capture.wire.contains('\n'), "readline must receive a single line, without PS2 prompts interleaved into the wrapper echo");
    }

    #[test]
    fn streams_split_markers_and_utf8_without_exposing_protocol() {
        let mut capture = Capture::new("printf 'привет'", "abc123");
        let start = capture.start.clone();
        let end = capture.end.clone();
        let mut bytes = capture.wire.trim_end_matches('\r').as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(&start);
        bytes.extend_from_slice("привет\r\n".as_bytes());
        bytes.extend_from_slice(&end);
        bytes.extend_from_slice(b"7\x07root# ");
        let mut shown = Vec::new();
        let mut result = None;
        let mut preamble = Vec::new();
        for byte in bytes {
            let update = capture.feed(&[byte]);
            shown.extend(update.display);
            if let Some(prefix) = update.preamble {
                preamble.extend(prefix);
            }
            if update.completed.is_some() {
                result = update.completed;
            }
        }
        assert_eq!(shown, "привет\r\nroot# ".as_bytes());
        assert!(String::from_utf8_lossy(&preamble).contains("eval"));
        assert_eq!(
            result.unwrap().unwrap(),
            Completed {
                output: "привет\r\n".as_bytes().to_vec(),
                exit_code: 7,
                truncated: false,
            }
        );
    }

    #[test]
    fn output_is_live_and_capture_is_bounded() {
        let mut capture = Capture::new("yes", "abc123");
        assert!(capture.feed(&capture.start.clone()).preamble.is_some());
        let bytes = vec![b'x'; OUTPUT_LIMIT + 100];
        let update = capture.feed(&bytes);
        assert_eq!(
            update.display.len(),
            bytes.len(),
            "GUI receives all live output"
        );
        let mut end = capture.end.clone();
        end.extend_from_slice(b"0\x07");
        let result = capture.feed(&end).completed.unwrap().unwrap();
        assert_eq!(result.output.len(), OUTPUT_LIMIT);
        assert!(result.truncated);
    }

    #[test]
    fn foreign_markers_are_remote_output_and_quotes_are_shell_safe() {
        let mut capture = Capture::new("echo 'a'; cd /tmp", "abc123");
        capture.feed(&capture.start.clone());
        let foreign = b"\x1b]777;brossh-run;deadbeef;end;0\x07";
        assert_eq!(capture.feed(foreign).display, foreign);
        let mut end = capture.end.clone();
        end.extend_from_slice(b"3\x07");
        assert_eq!(
            capture.feed(&end).completed.unwrap().unwrap().output,
            foreign
        );
    }

    #[test]
    fn native_shells_preserve_context_status_and_multiline_text() {
        for (shell, options, status, assign, failure) in [
            ("bash", vec!["--noprofile", "--norc"], "$?", "PAIR=kept", "(exit 7)"),
            ("fish", vec!["--no-config"], "$status", "set --global PAIR kept", "command sh -c 'exit 7'"),
        ] {
            if shell == "fish" && std::process::Command::new(shell).arg("--version").output().is_err() {
                continue;
            }
            let command = format!("printf 'previous=%s\\n' \"{status}\"\n{assign}\nprintf '%s\\n' \"quote:'\"\nprintf 'line\\tПривет\\n'\ncd /tmp\n{failure}");
            let mut capture = Capture::for_shell(&command, "abc123", shell == "fish");
            let script = format!("false\n{}\nprintf 'after=%s:%s:%s\\n' \"{status}\" \"$PWD\" \"$PAIR\"\n", capture.wire.trim_end_matches('\r'));
            let out = std::process::Command::new(shell).args(options).arg("-c").arg(script).output().unwrap();
            assert!(out.status.success(), "{shell}: {:?}", out.stderr);
            assert!(out.stderr.is_empty(), "{shell}: {:?}", out.stderr);
            assert!(String::from_utf8_lossy(&out.stdout).contains("after=7:/tmp:kept\n"), "{shell}: {:?}", out.stdout);
            let result = capture.feed(&out.stdout).completed.unwrap().unwrap();
            assert_eq!(result.exit_code, 7, "{shell}");
            assert_eq!(String::from_utf8(result.output).unwrap(), "previous=1\nquote:'\nline\tПривет\n", "{shell}");
        }
    }
}

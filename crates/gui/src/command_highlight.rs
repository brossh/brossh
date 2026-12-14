

use crate::theme::Tokens;
use egui::Color32;

pub const MAX_LINE: usize = 4096;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Command,
    Argument,
    Option,
    String,
    Variable,
    Operator,
    Redirection,
    Comment,
    Path,
}
#[derive(Clone, Copy)]
enum Mode {
    
    
    Command {
        first: bool,
        target: bool,
        depth: u16,
    },
    Quote(char),
    Parameter,
}


pub fn roles(line: &str) -> Vec<Role> {
    if line.len() > MAX_LINE {
        return Vec::new();
    }
    let chars: Vec<char> = line.chars().collect();
    let mut out = vec![Role::Argument; chars.len()];
    let mut stack = vec![Mode::Command {
        first: true,
        target: false,
        depth: 0,
    }];
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let mode = *stack.last().unwrap();
        if matches!(mode, Mode::Quote('\'')) {
            out[i] = Role::String;
            if c == '\'' {
                stack.pop();
            }
            i += 1;
            continue;
        }
        if c == '\\' {
            let role = if matches!(mode, Mode::Quote(_)) {
                Role::String
            } else {
                Role::Argument
            };
            out[i] = role;
            i += 1;
            if i < chars.len() {
                out[i] = role;
                i += 1;
            }
            continue;
        }
        if c == '$' {
            out[i] = Role::Variable;
            i += 1;
            match chars.get(i) {
                Some('(') => {
                    out[i] = Role::Variable;
                    stack.push(Mode::Command {
                        first: true,
                        target: false,
                        depth: 0,
                    });
                    i += 1;
                }
                Some('{') => {
                    out[i] = Role::Variable;
                    stack.push(Mode::Parameter);
                    i += 1;
                }
                _ => {
                    while i < chars.len()
                        && (chars[i].is_alphanumeric() || "_?#!*@0123456789".contains(chars[i]))
                    {
                        out[i] = Role::Variable;
                        i += 1;
                    }
                }
            }
            continue;
        }
        match mode {
            Mode::Parameter => {
                out[i] = Role::Variable;
                if c == '}' {
                    stack.pop();
                }
                i += 1;
            }
            Mode::Quote(q) => {
                out[i] = Role::String;
                if c == q {
                    stack.pop();
                }
                i += 1;
            }
            Mode::Command {
                mut first,
                mut target,
                mut depth,
            } => {
                if c.is_whitespace() {
                    i += 1;
                    continue;
                }
                if c == '#'
                    && (i == 0 || chars[i - 1].is_whitespace() || ";|&(".contains(chars[i - 1]))
                {
                    out[i..].fill(Role::Comment);
                    break;
                }
                if c == ')' && depth == 0 && stack.len() > 1 {
                    out[i] = Role::Variable;
                    stack.pop();
                    i += 1;
                    continue;
                }
                if c == '\'' || c == '"' {
                    *stack.last_mut().unwrap() = Mode::Command {
                        first: false,
                        target: false,
                        depth,
                    };
                    out[i] = Role::String;
                    stack.push(Mode::Quote(c));
                    i += 1;
                    continue;
                }
                let mut end = i;
                while end < chars.len() && chars[end].is_ascii_digit() {
                    end += 1;
                }
                if matches!(chars.get(end), Some('<' | '>')) {
                    end += 1;
                    while end < chars.len() && "<>&0123456789-".contains(chars[end]) {
                        end += 1;
                    }
                    out[i..end].fill(Role::Redirection);
                    target = true;
                } else if "|&;()".contains(c) {
                    match c {
                        '(' => depth = depth.saturating_add(1),
                        ')' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    end = i + 1;
                    while end < chars.len() && "|&;".contains(chars[end]) {
                        end += 1;
                    }
                    out[i..end].fill(Role::Operator);
                    first = true;
                    target = false;
                } else {
                    end = i + 1;
                    while end < chars.len()
                        && !chars[end].is_whitespace()
                        && !"'\"$\\|&;()< >".contains(chars[end])
                    {
                        end += 1;
                    }
                    let word: String = chars[i..end].iter().collect();
                    let role = if target {
                        Role::Path
                    } else if first {
                        Role::Command
                    } else if word.starts_with('-') {
                        Role::Option
                    } else if word.contains('/') || word.starts_with('~') {
                        Role::Path
                    } else {
                        Role::Argument
                    };
                    out[i..end].fill(role);
                    
                    if !target && !word.contains('=') {
                        first = false;
                    }
                    target = false;
                }
                *stack.last_mut().unwrap() = Mode::Command {
                    first,
                    target,
                    depth,
                };
                i = end;
            }
        }
    }
    out
}

pub fn colors(line: &str, t: &Tokens) -> Vec<Color32> {
    roles(line)
        .into_iter()
        .map(|r| match r {
            Role::Command => t.accent,
            Role::Option | Role::Redirection => t.warning,
            Role::String => t.accent_text,
            Role::Variable | Role::Path => t.icon,
            Role::Operator => t.danger,
            Role::Comment => t.text_faint,
            Role::Argument => t.text,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shell_corpus_and_bounded_cost() {
        for s in [
            "echo hello",
            "ls --all /tmp/é",
            "echo \"${x:-$(ls /tmp)}\"",
            "echo 'unfinished",
            "echo hi | grep h && cat <in 2>>out # comment",
            "",
            "echo a#b",
        ] {
            assert_eq!(roles(s).len(), s.chars().count(), "{s}");
        }
        let line = "echo --all 'hi' $x ${x} $(ls) | cat 2>>/tmp/é # end";
        let r = roles(line);
        for (s, role) in [
            ("echo", Role::Command),
            ("--all", Role::Option),
            ("'hi'", Role::String),
            ("$x", Role::Variable),
            ("ls", Role::Command),
            ("|", Role::Operator),
            ("2>>", Role::Redirection),
            ("/tmp/é", Role::Path),
            ("# end", Role::Comment),
        ] {
            let at = line[..line.find(s).unwrap()].chars().count();
            assert!(
                r[at..at + s.chars().count()].iter().all(|r| *r == role),
                "{s}"
            );
        }
        assert_eq!(roles("echo a#b")[6], Role::Argument);
        
        let nested = "echo $( (cd /tmp; ls) ) done";
        let r = roles(nested);
        let at = |s: &str| nested[..nested.find(s).unwrap()].chars().count();
        assert_eq!(r[at("ls)")], Role::Command);
        assert_eq!(r[at(") )")], Role::Operator, "the group's `)`");
        assert_eq!(r[at(") done")], Role::Variable, "the substitution's `)`");
        assert_eq!(r[at("done")], Role::Argument, "back in echo's arguments");
        assert!(roles(&"é".repeat(MAX_LINE)).is_empty());
        let start = std::time::Instant::now();
        let _ = roles(line);
        let cold = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..1000 {
            std::hint::black_box(roles(line));
        }
        println!(
            "coarse lexer cold: {cold:?}, per edit: {:?}",
            start.elapsed() / 1000
        );
    }
}

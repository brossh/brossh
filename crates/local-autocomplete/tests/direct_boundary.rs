use local_autocomplete::direct::{self, InputContext};

#[test]
fn all_input_is_retained_without_terminal_echo() {
    let mut input = InputContext::default();
    input.input(b"sudo command\r");
    input.input(b"password-123");
    assert_eq!(input.prefix(), "password-123");
    input.input(b"\r");
    assert_eq!(input.commands, vec!["sudo command", "password-123"]);
    assert_eq!(input.raw_input, b"sudo command\rpassword-123\r");
    input.input("echo 中文".as_bytes());
    assert_eq!(input.prefix(), "echo 中文");
    input.input(b"\x1b[D");
    assert!(input.raw_input.ends_with(b"\x1b[D"));
}
#[test]
fn input_storage_is_bounded_without_content_filtering() {
    let mut input = InputContext::default();
    input.input(&vec![b'x'; 100000]);
    assert_eq!(input.raw_input.len(), 65536);
    input.input(b"SECRET=value");
    assert!(input.raw_input.ends_with(b"SECRET=value"));
}
#[test]
fn suggestion_corpus_only_accepts_single_line_extensions() {
    for (prefix, answer, expected) in [
        ("ls", "ls -la", Some(" -la")),
        ("systemctl ", "systemctl status sshd", Some("status sshd")),
        ("echo 中", "echo 中文", Some("文")),
        ("", "df -h", Some("df -h")),
        ("ls", "pwd", None),
        ("ls", "ls", None),
        ("ls", "ls\nrm -rf /", None),
        ("ls", "ls\r", None),
        ("ls", "ls\x1b[31m", None),
        ("ls", "```ls -la```", None),
        ("ls", "ls\t-a", None),
        ("ls", "ls -la\n", Some(" -la")),
        ("ls", "ls -la \r\n", Some(" -la")),
        ("ls", "ls -la\n\n", Some(" -la")),
    ] {
        assert_eq!(
            direct::suffix(prefix, answer).as_deref(),
            expected,
            "{answer:?}"
        );
    }
}
#[test]
fn retains_five_hundred_commands_and_does_not_parse_escape_tails_as_input() {
    let mut input = InputContext::default();
    for i in 0..520 {
        input.input(format!("echo item-{i}\r").as_bytes());
    }
    assert_eq!(input.commands.len(), 500);
    assert_eq!(input.commands[0], "echo item-20");
    input.input(b"git statsu\x1b[D");
    assert!(input.prefix().is_empty(), "the cursor is inside the line");
    input.input(b"x");
    assert!(input.prefix().is_empty());
    input.input(b"\x1b[C");
    assert_eq!(input.prefix(), "git statsxu", "no escape tail became text");
    input.input(b"\x15git statsu");
    assert_eq!(input.prefix(), "git statsu");
}

#[test]
fn cursor_and_editing_keys_keep_the_line_known() {
    let mut input = InputContext::default();
    
    input.input(b"gti status\x1b[D\x1b[D\x1bOH\x1b[C\x1b[3~\x1b[Ct\x1bOF");
    assert_eq!(input.prefix(), "git status");
    input.input(b"\x01\x06\x06\x0b\x05");
    assert_eq!(input.prefix(), "gi");
    input.input(b"t log --all\x17");
    assert_eq!(input.prefix(), "git log ");
    input.input(b"--oneline\x02\x02\x02\x08\x05");
    assert_eq!(input.prefix(), "git log --oneine");
    input.input(b"\r");
    assert_eq!(input.commands, vec!["git log --oneine"]);
}

#[test]
fn bracketed_paste_is_inserted_literally() {
    let mut input = InputContext::default();
    input.input(b"echo \x1b[200~hello world\x1b[201~");
    assert_eq!(input.prefix(), "echo hello world");
    
    input.input(b"\x1b[200~a\nb\x1b[201~");
    assert!(input.prefix().is_empty());
    assert!(input.commands.is_empty());
    input.input(b"\x03ls");
    assert_eq!(input.prefix(), "ls");
}

#[test]
fn history_recall_and_alt_keys_make_the_line_unknown_until_resync() {
    for key in [&b"\x1b[A"[..], b"\x1bOB", b"\x1bb", b"\x12", b"\x1b[1;5C"] {
        let mut input = InputContext::default();
        input.input(b"ls");
        input.input(key);
        input.input(b"x");
        assert!(input.prefix().is_empty(), "{key:?}");
        input.input(b"\r");
        assert!(input.commands.is_empty(), "{key:?}");
        input.input(b"pwd");
        assert_eq!(input.prefix(), "pwd", "{key:?}");
    }
}

#[test]
fn shell_tab_completion_is_recovered_from_the_screen() {
    let mut input = InputContext::default();
    input.input(b"git ch");
    input.input(b"\t");
    assert!(input.prefix().is_empty());
    assert!(input.awaiting_resync());
    let revision = input.revision;
    
    assert!(input.resync_from_screen("user@host:~/src$ git ch"));
    assert_eq!(input.prefix(), "git ch");
    assert!(input.resync_from_screen("user@host:~/src$ git checkout "));
    assert_eq!(input.prefix(), "git checkout ");
    assert!(input.revision > revision);
    let revision = input.revision;
    assert!(input.resync_from_screen("user@host:~/src$ git checkout "));
    assert_eq!(
        input.revision, revision,
        "an unchanged screen is not an edit"
    );
    input.input(b"main\r");
    assert_eq!(input.commands, vec!["git checkout main"]);
    assert!(!input.awaiting_resync());
    
    input.input(b"\t");
    assert!(!input.resync_from_screen("user@host:~/src$ ls"));
    assert!(input.prefix().is_empty());
    
    input.input(b"\x03cd sr\t");
    assert!(!input.resync_from_screen("Display all 300 possibilities? (y or n)"));
    assert!(input.prefix().is_empty());
}

#[test]
fn tab_proposals_replace_typos_without_submitting() {
    let edit = direct::suggestion("gti statsu", "git status").unwrap();
    assert_eq!(edit.ghost(), " ↦ git status");
    assert_eq!(edit.input(), "\x15git status");
    let mut line = InputContext::default();
    line.input(b"gti statsu");
    line.input(edit.input().as_bytes());
    assert_eq!(line.prefix(), "git status");
    assert!(line.commands.is_empty());
    assert!(line.submitted.is_none());
    assert_eq!(direct::suggestion("ls", "ls -la").unwrap().input(), " -la");
    for bad in [
        "ls\nwhoami",
        "ls\x1b[D",
        "<think>ls</think>",
        "```ls```",
        "`ls`",
        "",
    ] {
        assert!(direct::suggestion("sl", bad).is_none(), "{bad:?}");
    }
}

#[test]
fn seeding_profile_history_preserves_local_order_with_the_same_cap() {
    let mut input = InputContext::default();
    input.input(b"most recent local command\r");
    input.seed_history((0..500).map(|i| format!("old command {i}")).collect());
    assert_eq!(input.commands.len(), 500);
    assert_eq!(input.commands.first().unwrap(), "old command 1");
    assert_eq!(input.commands.last().unwrap(), "most recent local command");
}

#[test]
fn multibyte_characters_split_across_writes_are_kept() {
    let mut input = InputContext::default();
    let text = "echo 中文é".as_bytes();
    for byte in text {
        input.input(&[*byte]);
    }
    assert_eq!(input.prefix(), "echo 中文é");
    input.input(b"\xff!");
    assert_eq!(input.prefix(), "echo 中文é\u{fffd}!");
}

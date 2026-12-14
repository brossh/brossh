use std::process::Command;

#[test]
fn dry_run_exits_without_a_display_home_or_payload() {
    let output = Command::new(env!("CARGO_BIN_EXE_brossh-installer"))
        .env_clear()
        .arg("--dry-run")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text, installer::dry_run(&installer::Plan::default()));
}

#[test]
fn unknown_arguments_fail_before_gui_initialization() {
    let output = Command::new(env!("CARGO_BIN_EXE_brossh-installer"))
        .env_clear()
        .arg("--install")
        .arg("--bogus")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("unknown argument"));
}

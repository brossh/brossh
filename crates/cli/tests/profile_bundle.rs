use brossh_control::{api, bind, serve, Command, ControlTarget, Reply};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct CoreFixture(Mutex<Vec<Command>>);

impl ControlTarget for CoreFixture {
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        let reply = match command {
            Command::ImportProfileBundle { .. } => {
                Reply::data(&api::ProfileBundleImportInfo { imported: 3 })?
            }
            Command::ExportProfileBundle { .. } => Reply::none(),
            Command::SftpCreateFile { .. }
            | Command::SftpMakeDir { .. }
            | Command::SftpRemoveFile { .. }
            | Command::SftpRemoveDir { .. }
            | Command::SftpRename { .. }
            | Command::SftpCreateLink { .. }
            | Command::NewTerminal { .. }
            | Command::WriteTerminal { .. }
            | Command::ResizeTerminal { .. }
            | Command::CloseTerminal { .. }
            | Command::NewRemoteDesktop { .. }
            | Command::CloseRemoteDesktop { .. }
            | Command::SftpUnmount { .. }
            | Command::OpenLocalPath { .. }
            | Command::OpenProfileFile { .. }
            | Command::ClearProfilePassword { .. }
            | Command::UnlockKey { .. }
            | Command::ChangeKeyPassphrase { .. }
            | Command::GenerateKey { .. }
            | Command::RemoveTunnel { .. }
            | Command::SetTunnelRunning { .. }
            | Command::ApplySavedTunnels { .. } => Reply::none(),
            Command::SetProxyPasswordFromProfile { .. }
            | Command::ClearProxyPassword
            | Command::SetProfileProxyPasswordFromProfile { .. }
            | Command::ClearProfileProxyPassword { .. } => Reply::none(),
            Command::AcceptChangedHostKey { .. } => Reply::data(&api::ChangedHostKeyInfo {
                session: api::SessionInfo {
                    id: 17,
                    profile: "prod".into(),
                    endpoint: "operator@example.test:22".into(),
                    socket_peer_address: "127.0.0.1:22".into(),
                    connected_at: 1,
                    alive: true,
                    lost_reason: None,
                    tunnels: 0,
                },
                replaced: Vec::new(),
            })?,
            Command::GetAppSettings => Reply::data(&api::AppSettingsInfo {
                settings: serde_json::json!({"theme":"studio"}),
                proxy_configured: false,
            })?,
            Command::UpdateAppSettings { ref settings } => Reply::data(&api::AppSettingsInfo {
                settings: settings.clone(),
                proxy_configured: false,
            })?,
            Command::GetProxySettings => Reply::data(&api::ProxySettingsInfo {
                settings: serde_json::json!({"use_proxy":false}),
                configured: false,
            })?,
            Command::UpdateProxySettings { ref settings } => {
                Reply::data(&api::ProxySettingsInfo {
                    settings: settings.clone(),
                    configured: false,
                })?
            }
            Command::SftpMount { ref profile } => Reply::data(&api::SftpMountInfo {
                profile: profile.clone(),
                mountpoint: "/tmp/remote".into(),
                remote_path: ".".into(),
                read_only: false,
            })?,
            Command::ListTerminalChannels => Reply::data(&Vec::<api::TerminalChannelInfo>::new())?,
            Command::ListRemoteDesktops => Reply::data(&Vec::<api::RemoteDesktopInfo>::new())?,
            Command::ListProxyListeners => Reply::data(&Vec::<api::ProxyListenerInfo>::new())?,
            Command::ListTransfers => Reply::data(&Vec::<api::QueuedTransferInfo>::new())?,
            Command::EnqueueTransfer { session, .. } => Reply::data(&api::QueuedTransferInfo {
                id: 42,
                session_id: session,
                direction: "upload".into(),
                local_path: "/tmp/source".into(),
                remote_path: "/remote/source".into(),
                state: "queued".into(),
                error: None,
                if_exists: "ask".into(),
                size: None,
                done: 0,
                elapsed_secs: 0.0,
                bytes_per_sec: 0.0,
            })?,
            Command::PauseTransfer { .. }
            | Command::StartTransfer { .. }
            | Command::RemoveTransfer { .. } => Reply::none(),
            Command::ListSessions => Reply::data(&vec![api::SessionInfo {
                id: 17,
                profile: "prod".into(),
                endpoint: "operator@example.test:22".into(),
                socket_peer_address: "127.0.0.1:22".into(),
                connected_at: 1,
                alive: true,
                lost_reason: None,
                tunnels: 0,
            }])?,
            other => return Err(format!("unexpected command {}", other.kind())),
        };
        self.0.lock().expect("command log lock").push(command);
        Ok(reply)
    }
}

#[tokio::test]
async fn local_folder_reveal_cli_uses_the_shared_control_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let path = dir.path().to_str().unwrap();
    let output = run_cli(&[
        "open-local-path",
        path,
        "--socket",
        socket.to_str().unwrap(),
    ])
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(matches!(
        target.0.lock().expect("command log lock").as_slice(),
        [Command::OpenLocalPath { path: actual }] if actual == path
    ));
    server.abort();
}

#[tokio::test]
async fn terminal_and_rdp_cli_actions_use_control_commands() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let sock = socket.to_str().unwrap();
    let cases: &[&[&str]] = &[
        &["terminal", "open", "17", "--socket", sock],
        &["terminal", "list", "--socket", sock],
        &["terminal", "write", "term-1", "vim", "--socket", sock],
        &[
            "terminal", "resize", "term-1", "120", "40", "--socket", sock,
        ],
        &["terminal", "close", "term-1", "--socket", sock],
        &["rdp", "open", "17", "--socket", sock],
        &["rdp", "list", "--socket", sock],
        &["rdp", "close", "rdp-1", "--socket", sock],
    ];
    for args in cases {
        let output = run_cli(args).await;
        assert!(
            output.status.success(),
            "{}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let commands = target.0.lock().expect("command log lock");
    assert!(matches!(&commands[0], Command::ListSessions));
    assert!(matches!(&commands[1], Command::NewTerminal { profile } if profile == "prod"));
    assert!(matches!(&commands[2], Command::ListTerminalChannels));
    assert!(
        matches!(&commands[3], Command::WriteTerminal { terminal_id, text } if terminal_id == "term-1" && text == "vim")
    );
    assert!(
        matches!(&commands[4], Command::ResizeTerminal { terminal_id, columns: 120, rows: 40 } if terminal_id == "term-1")
    );
    assert!(
        matches!(&commands[5], Command::CloseTerminal { terminal_id } if terminal_id == "term-1")
    );
    assert!(matches!(&commands[6], Command::ListSessions));
    assert!(matches!(&commands[7], Command::NewRemoteDesktop { profile } if profile == "prod"));
    assert!(matches!(&commands[8], Command::ListRemoteDesktops));
    assert!(
        matches!(&commands[9], Command::CloseRemoteDesktop { desktop_id } if desktop_id == "rdp-1")
    );
    server.abort();
}

#[tokio::test]
async fn services_proxy_status_uses_shared_control_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let output = run_cli(&[
        "services",
        "proxy-status",
        "--socket",
        socket.to_str().unwrap(),
    ])
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("[]"));
    assert!(matches!(
        target.0.lock().expect("command log lock").as_slice(),
        [Command::ListProxyListeners]
    ));
    server.abort();
}

#[tokio::test]
async fn sftp_transfer_cli_controls_the_shared_core_queue() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let socket_arg = socket.to_str().unwrap();
    let cases: &[&[&str]] = &[
        &["sftp", "transfers", "list", "--socket", socket_arg],
        &[
            "sftp",
            "transfers",
            "enqueue",
            "17",
            "upload",
            "/tmp/source",
            "/remote/source",
            "--if-exists",
            "overwrite",
            "--paused",
            "--socket",
            socket_arg,
        ],
        &["sftp", "transfers", "pause", "42", "--socket", socket_arg],
        &["sftp", "transfers", "resume", "42", "--socket", socket_arg],
        &["sftp", "transfers", "cancel", "42", "--socket", socket_arg],
    ];
    for args in cases {
        let output = run_cli(args).await;
        assert!(
            output.status.success(),
            "{}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let commands = target.0.lock().expect("command log lock");
    assert!(matches!(commands.as_slice(), [
        Command::ListTransfers,
        Command::EnqueueTransfer { session: 17, direction: brossh_control::TransferDirection::Upload, local_path, remote_path, if_exists: Some(brossh_control::IfExistsPolicy::Overwrite), paused: true },
        Command::PauseTransfer { id: 42 },
        Command::StartTransfer { id: 42 },
        Command::RemoveTransfer { id: 42 },
    ] if local_path == "/tmp/source" && remote_path == "/remote/source"));
    server.abort();
}

#[tokio::test]
async fn sftp_cli_mutations_reach_the_shared_control_core() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let socket_arg = socket.to_str().unwrap();
    let cases: &[&[&str]] = &[
        &[
            "sftp",
            "create-file",
            "prod",
            "/tmp/new",
            "--socket",
            socket_arg,
        ],
        &[
            "sftp", "make-dir", "prod", "/tmp/dir", "--socket", socket_arg,
        ],
        &[
            "sftp",
            "remove-file",
            "prod",
            "/tmp/file",
            "--socket",
            socket_arg,
        ],
        &[
            "sftp",
            "remove-dir",
            "prod",
            "/tmp/dir",
            "--socket",
            socket_arg,
        ],
        &[
            "sftp", "rename", "prod", "/tmp/a", "/tmp/b", "--socket", socket_arg,
        ],
        &["sftp", "mount", "prod", "--socket", socket_arg],
        &["sftp", "unmount", "prod", "--socket", socket_arg],
    ];
    for args in cases {
        let output = run_cli(args).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let commands = target.0.lock().expect("command log lock");
    assert!(
        matches!(&commands[0], Command::SftpCreateFile { profile, path } if profile == "prod" && path == "/tmp/new")
    );
    assert!(
        matches!(&commands[1], Command::SftpMakeDir { profile, path } if profile == "prod" && path == "/tmp/dir")
    );
    assert!(
        matches!(&commands[2], Command::SftpRemoveFile { profile, path } if profile == "prod" && path == "/tmp/file")
    );
    assert!(
        matches!(&commands[3], Command::SftpRemoveDir { profile, path } if profile == "prod" && path == "/tmp/dir")
    );
    assert!(
        matches!(&commands[4], Command::SftpRename { profile, from_path, to_path } if profile == "prod" && from_path == "/tmp/a" && to_path == "/tmp/b")
    );
    assert!(matches!(&commands[5], Command::SftpMount { profile } if profile == "prod"));
    assert!(matches!(&commands[6], Command::SftpUnmount { profile } if profile == "prod"));
    server.abort();
}

#[tokio::test]
async fn profile_bundle_commands_reach_the_shared_control_core() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let bundle = dir.path().join("profiles.json");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));

    let import = run_cli(&[
        "import-profiles",
        bundle.to_str().unwrap(),
        "--socket",
        socket.to_str().unwrap(),
    ])
    .await;
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    assert!(String::from_utf8_lossy(&import.stdout).contains("Imported 3 profile(s)"));

    let export = run_cli(&[
        "export-profiles",
        bundle.to_str().unwrap(),
        "--socket",
        socket.to_str().unwrap(),
    ])
    .await;
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    assert!(String::from_utf8_lossy(&export.stdout).contains("Exported profile bundle"));

    let commands = target.0.lock().expect("command log lock");
    assert!(matches!(
        &commands[0],
        Command::ImportProfileBundle { path } if path == bundle.to_str().unwrap()
    ));
    assert!(matches!(
        &commands[1],
        Command::ExportProfileBundle { path } if path == bundle.to_str().unwrap()
    ));
    server.abort();
}

#[tokio::test]
async fn live_tunnel_cli_uses_stable_control_ids() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let sock = socket.to_str().unwrap();
    for args in [
        &["tunnel", "start", "prod", "tunnel-17-1", "--socket", sock][..],
        &["tunnel", "stop", "prod", "tunnel-17-1", "--socket", sock][..],
        &["tunnel", "remove", "prod", "tunnel-17-1", "--socket", sock][..],
        &["tunnel", "apply", "prod", "--socket", sock][..],
    ] {
        let output = run_cli(args).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let commands = target.0.lock().expect("command log lock");
    assert!(
        matches!(&commands[0], Command::SetTunnelRunning { profile, tunnel_id, running: true } if profile == "prod" && tunnel_id == "tunnel-17-1")
    );
    assert!(
        matches!(&commands[1], Command::SetTunnelRunning { profile, tunnel_id, running: false } if profile == "prod" && tunnel_id == "tunnel-17-1")
    );
    assert!(
        matches!(&commands[2], Command::RemoveTunnel { profile, tunnel_id } if profile == "prod" && tunnel_id == "tunnel-17-1")
    );
    assert!(matches!(&commands[3], Command::ApplySavedTunnels { profile } if profile == "prod"));
    server.abort();
}

#[tokio::test]
async fn cli_agent_parity_commands_reach_core_without_proxy_secret_values() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("control.sock");
    let app_file = dir.path().join("app.json");
    let proxy_file = dir.path().join("proxy.json");
    std::fs::write(&app_file, r#"{"theme":"studio"}"#).unwrap();
    std::fs::write(&proxy_file, r#"{"use_proxy":false,"kind":"socks4","server":"","port":1080,"username":"","resolve_locally":false,"bypass":""}"#).unwrap();
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.expect("bind control socket");
    let server = tokio::spawn(serve(listener, target.clone()));
    let sock = socket.to_str().unwrap();
    let app_path = app_file.to_str().unwrap();
    let proxy_path = proxy_file.to_str().unwrap();
    let cases: &[&[&str]] = &[
        &[
            "accept-changed-host-key",
            "prod",
            "SHA256:new",
            "--socket",
            sock,
        ],
        &["app-settings", "get", "--socket", sock],
        &["app-settings", "set", app_path, "--socket", sock],
        &["app-settings", "get-proxy", "--socket", sock],
        &["app-settings", "set-proxy", proxy_path, "--socket", sock],
        &[
            "app-settings",
            "proxy-password-from-profile",
            "prod",
            "--socket",
            sock,
        ],
        &["app-settings", "clear-proxy-password", "--socket", sock],
        &[
            "app-settings",
            "profile-proxy-password-from-profile",
            "prod",
            "--socket",
            sock,
        ],
        &[
            "app-settings",
            "clear-profile-proxy-password",
            "prod",
            "--socket",
            sock,
        ],
        &["clear-profile-password", "prod", "--socket", sock],
    ];
    for args in cases {
        let output = run_cli(args).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for (args, input) in [
        (
            &[
                "key",
                "generate",
                "agent-key",
                "--algorithm",
                "ed25519",
                "--socket",
                sock,
            ][..],
            "cli-key-passphrase\n",
        ),
        (
            &["key", "unlock", "key:17", "--socket", sock][..],
            "unlock-secret\n",
        ),
        (
            &["key", "change-passphrase", "key:17", "--socket", sock][..],
            "current-secret\nnew-secret\n",
        ),
    ] {
        let output = run_cli_with_stdin(args, input.as_bytes()).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let commands = target.0.lock().expect("command log lock");
    assert!(
        matches!(&commands[0], Command::AcceptChangedHostKey { profile, presented_sha256 } if profile == "prod" && presented_sha256 == "SHA256:new")
    );
    assert!(matches!(&commands[1], Command::GetAppSettings));
    assert!(
        matches!(&commands[2], Command::UpdateAppSettings { settings } if settings["theme"] == "studio")
    );
    assert!(matches!(&commands[3], Command::GetProxySettings));
    assert!(
        matches!(&commands[4], Command::UpdateProxySettings { settings } if settings["port"] == 1080)
    );
    assert!(
        matches!(&commands[5], Command::SetProxyPasswordFromProfile { profile } if profile == "prod")
    );
    assert!(matches!(&commands[6], Command::ClearProxyPassword));
    assert!(matches!(
        &commands[7],
        Command::SetProfileProxyPasswordFromProfile { profile } if profile == "prod"
    ));
    assert!(matches!(
        &commands[8],
        Command::ClearProfileProxyPassword { profile } if profile == "prod"
    ));
    assert!(matches!(
        &commands[9],
        Command::ClearProfilePassword { name } if name == "prod"
    ));
    assert!(matches!(
        &commands[10],
        Command::GenerateKey { passphrase: Some(secret), .. } if secret.expose() == "cli-key-passphrase"
    ));
    assert!(matches!(
        &commands[11],
        Command::UnlockKey { passphrase, .. } if passphrase.expose() == "unlock-secret"
    ));
    assert!(matches!(
        &commands[12],
        Command::ChangeKeyPassphrase { current_passphrase: Some(current), new_passphrase: Some(new), .. }
            if current.expose() == "current-secret" && new.expose() == "new-secret"
    ));
    let serialized = serde_json::to_string(&commands[5]).unwrap();
    assert!(!serialized.contains("never-exposed-password"));
    let debug = format!("{:?}", &commands[10..13]);
    for value in [
        "cli-key-passphrase",
        "unlock-secret",
        "current-secret",
        "new-secret",
    ] {
        assert!(!debug.contains(value), "secret leaked in debug output");
    }
    server.abort();
}

#[tokio::test]
async fn profile_open_uses_the_shared_window_command() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("control.sock");
    let target = Arc::new(CoreFixture::default());
    let listener = bind(&socket).await.unwrap();
    let server = tokio::spawn(serve(listener, target.clone()));
    let path = dir.path().join("copied profile.vssh");
    let output = run_cli(&[
        "profile",
        "open",
        path.to_str().unwrap(),
        "--socket",
        socket.to_str().unwrap(),
    ])
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        matches!(target.0.lock().unwrap().as_slice(), [Command::OpenProfileFile { path: p }] if p == path.to_str().unwrap())
    );
    server.abort();
}

#[tokio::test]
async fn profile_open_starts_a_window_when_the_default_core_is_absent() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let launcher = dir.path().join("fake.AppImage");
    let log = dir.path().join("launch-args");
    std::fs::write(
        &launcher,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$DOCUMENT_FALLBACK_LOG\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("copied profile.vssh");
    let command = || {
        let mut c = tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh"));
        c.args(["profile", "open"])
            .arg(&path)
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .env("APPIMAGE", &launcher)
            .env("DOCUMENT_FALLBACK_LOG", &log);
        c
    };
    let result = command().output().await.unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for _ in 0..100 {
        if log.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        format!("gui\n{}\n", path.display())
    );
    std::fs::remove_file(&log).unwrap();
    let result = command()
        .arg("--socket")
        .arg(dir.path().join("missing.sock"))
        .output()
        .await
        .unwrap();
    assert!(
        !result.status.success(),
        "an explicit socket must not select another Core"
    );
    assert!(!log.exists());
}

async fn run_cli(args: &[&str]) -> std::process::Output {
    let args = args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_brossh"))
            .args(args)
            .output()
            .expect("run CLI")
    })
    .await
    .expect("CLI task")
}

async fn run_cli_with_stdin(args: &[&str], input: &[u8]) -> std::process::Output {
    use tokio::io::AsyncWriteExt;
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh"));
    command
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().expect("run CLI");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input)
        .await
        .expect("write secret input");
    child.wait_with_output().await.expect("CLI output")
}

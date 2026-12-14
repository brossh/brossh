use super::connection::knock_ports;
use super::session::IDLE_TICK;
use super::*;

#[test]
fn poisoned_core_mutex_recovers_its_value() {
    let mutex = Arc::new(Mutex::new(0));
    let other = Arc::clone(&mutex);
    let _ = std::thread::spawn(move || {
        let mut value = lock(&other);
        *value = 42;
        panic!("poison mutex for recovery test");
    }).join();
    assert_eq!(*lock(&mutex), 42);
}

#[tokio::test]
async fn port_knocks_accept_mixed_separators_and_skip_bad_ports() {
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prefs = vault_core::PortKnockPreferences {
        enabled: true,
        ports: format!(
            "{}, invalid  {}",
            first.local_addr().unwrap().port(),
            second.local_addr().unwrap().port()
        ),
        wait_ms: 0,
    };
    knock_ports("127.0.0.1", &prefs, Duration::from_secs(2)).await;
    tokio::time::timeout(Duration::from_secs(1), first.accept()).await.unwrap().unwrap();
    tokio::time::timeout(Duration::from_secs(1), second.accept()).await.unwrap().unwrap();
}

#[test]
fn magic_packet_has_six_ff_and_sixteen_mac_copies() {
    let packet = build_magic_packet("aa:bb:cc:dd:ee:ff").expect("valid mac");
    assert_eq!(packet.len(), 6 + 16 * 6);
    assert_eq!(&packet[..6], &[0xff; 6]);
    for i in 0..16 {
        let off = 6 + i * 6;
        assert_eq!(&packet[off..off + 6], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }
}

#[test]
fn magic_packet_accepts_dash_separators_and_rejects_bad_mac() {
    assert!(build_magic_packet("AA-BB-CC-DD-EE-FF").is_ok());
    assert!(build_magic_packet("aa:bb:cc").is_err());
    assert!(build_magic_packet("zz:bb:cc:dd:ee:ff").is_err());
}

#[test]
fn transfer_failure_notice_names_file_and_reason_but_success_is_silent() {
    assert_eq!(
        Core::transfer_failure_notification("finished", "/tmp/archive.tar"),
        None
    );
    assert_eq!(
        Core::transfer_failure_notification("failed: connection reset", "/tmp/archive.tar"),
        Some((
            "Transfer failed".into(),
            "/tmp/archive.tar: connection reset".into()
        ))
    );
}
use vault_core::{AuthMethod, ForwardDirection, ForwardRule, TerminalPreferences};

fn profile(name: &str) -> Profile {
    Profile {
        certificate: None,
        name: name.into(),
        host: "127.0.0.1".into(),
        port: 1,
        user: name.into(),
        auth_method: AuthMethod::Password,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    }
}

fn core() -> (
    tempfile::TempDir,
    Arc<Core>,
    std::sync::mpsc::Receiver<UiEvent>,
    tokio::runtime::Runtime,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let (tx, rx) = std::sync::mpsc::channel();
    let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
    (dir, core, rx, rt)
}

#[test]
fn noninteractive_login_refuses_an_unknown_host_key() {
    let (dir, core, _events, rt) = core();
    core.test_trust_unknown_hosts.store(false, std::sync::atomic::Ordering::SeqCst);
    core.unlock(b"host-key-test").unwrap();
    let port = rt.block_on(ssh_transport::testing::spawn_shell_server(dir.path()));
    let mut p = profile("untrusted-host");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None).unwrap();
    let error = match rt.block_on(core.login("untrusted-host", None)) {
        Ok(_) => panic!("noninteractive login trusted an unknown host automatically"),
        Err(error) => error,
    };
    assert!(error.contains("is not known"), "unexpected login failure: {error}");
}

#[test]
fn agent_policy_allows_ordinary_work_and_reserves_vault_settings_for_humans() {
    let (_dir, core, _events, _rt) = core();
    let run = |command: &str| Command::RunCommand { profile: "p".into(), command: command.into(), timeout_secs: None };
    let write = || Command::WriteTerminal { terminal_id: "terminal".into(), text: "id\r".into() };
    assert!(core.check_agent_action(&Command::ListSessions).is_ok());
    assert!(core.check_agent_action(&Command::SftpList { profile: "not-connected".into(), path: ".".into() }).is_ok());
    assert!(core.check_agent_action(&write()).is_ok());
    assert!(core.check_agent_action(&run("uptime")).is_ok());
    assert!(core.check_agent_action(&Command::UnlockVault {
        password: api::WriteOnlySecret::new("secret".into()),
    }).is_err());
    assert!(core.check_agent_action(&Command::UpdateAppSettings {
        settings: serde_json::json!({"mcp_http_addr":"0.0.0.0:8765"}),
    }).is_err());
    core.pause_agents();
    assert!(core.check_agent_action(&Command::ListSessions).is_ok());
    assert!(core.check_agent_action(&run("uptime")).is_err());
    assert!(core.check_agent_action(&write()).is_err());
}

#[test]
fn dangerous_agent_commands_wait_for_approval_and_safe_ones_run() {
    use brossh_control::events::{as_client_from, Origin};
    use crate::terminal::TerminalTab;
    if std::process::Command::new("script").arg("--version").output().is_err() { return; }
    let (dir, core, _events, rt) = core();
    core.unlock(b"risk-test").unwrap();
    core.set_interactive(true);
    let port = rt.block_on(ssh_transport::testing::spawn_shell_server(dir.path()));
    let mut p = profile("risk-live");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None).unwrap();
    let live = rt.block_on(core.login("risk-live", Some(HostKeyPolicy::TrustOnFirstUse))).unwrap();
    let mut tab = TerminalTab::open(rt.handle(), egui::Context::default(), live.session.clone(), live.id,
        "risk-live".into(), "xterm", 100, 30,
        vault_core::TerminalTabPreferences { recording: true, ..Default::default() },
        Some(live.transcript.clone()), Box::new(|r| r.unwrap()),
        Arc::new(crate::terminal::BroadcastInput::new(&core)), vec![], None).unwrap();
    tab.register(&core);
    let exec = |command: Command| rt.block_on(as_client_from("risk-test", Origin::mcp("test"), core.execute(command))).unwrap();
    let marker = dir.path().join("must-survive");
    std::fs::write(&marker, b"x").unwrap();
    let delete = format!("rm -rf '{}'", marker.display());

    let safe = exec(Command::RunCommand { profile: "risk-live".into(), command: "printf 'safe-ran\\n'".into(), timeout_secs: Some(10) }).unwrap();
    let out: api::CommandOutput = serde_json::from_value(safe.data.unwrap()).unwrap();
    assert_eq!(out.stdout, "safe-ran\n");

    let held = exec(Command::RunCommand { profile: "risk-live".into(), command: delete.clone(), timeout_secs: Some(10) }).unwrap_err();
    assert!(held.starts_with("Approval required:") && held.contains("action_id="), "{held}");
    let pending = core.pending_agent_actions();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].action, api::AgentAction::Command { command: delete.clone() });
    assert!(pending[0].reason.starts_with("BroSSH safety check: "), "{}", pending[0].reason);

    let terminal_id = core.existing_agent_terminal(live.id).unwrap().id;
    let typed = exec(Command::WriteTerminal { terminal_id: terminal_id.clone(), text: format!("{delete}\r") }).unwrap_err();
    assert!(typed.starts_with("Approval required:"), "{typed}");
    let pending = core.pending_agent_actions();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[1].action, api::AgentAction::TerminalInput { text: format!("{delete}\r") });
    // Still pending: explicit fields and message, and waiting never decides anything.
    let first = pending[0].clone();
    let still = core.agent_action(&first.action_id).unwrap();
    assert_eq!((still.status.as_str(), still.decided_by.clone()), ("pending_approval", None));
    assert!(still.message.starts_with("Still waiting"), "{}", still.message);
    let started = std::time::Instant::now();
    let waited = rt.block_on(as_client_from("risk-test", Origin::mcp("test"), core.execute(Command::GetAction { action_id: first.action_id.clone(), wait_seconds: Some(1) }))).unwrap().unwrap();
    let waited: api::AgentActionInfo = serde_json::from_value(waited.data.unwrap()).unwrap();
    assert_eq!(waited.status, "pending_approval", "a timeout must never turn into approval");
    assert!(started.elapsed() >= Duration::from_millis(900), "wait_seconds did not wait");
    core.pause_agents();
    assert_eq!(core.agent_action(&first.action_id).unwrap().status, "pending_approval");
    core.resume_agents();
    // A decision ends the wait at once.
    let waiter = {
        let core = core.clone();
        let id = first.action_id.clone();
        rt.spawn(async move {
            as_client_from("risk-test", Origin::mcp("test"), core.execute(Command::GetAction { action_id: id, wait_seconds: Some(60) })).await.unwrap()
        })
    };
    std::thread::sleep(Duration::from_millis(400));
    let started = std::time::Instant::now();
    core.reject_agent_action(&first.action_id, "проверка".into()).unwrap();
    let decided: api::AgentActionInfo = serde_json::from_value(rt.block_on(waiter).unwrap().unwrap().data.unwrap()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5), "the wait did not return on the decision");
    assert_eq!(decided.status, "rejected");
    assert_eq!(decided.rejection_reason.as_deref(), Some("проверка"));
    assert_eq!(decided.result, None);
    assert_eq!(decided.decided_by.as_deref(), Some("human (GUI)"));
    assert!(chrono::DateTime::parse_from_rfc3339(decided.decided_at.as_deref().unwrap()).is_ok());
    assert!(decided.message.contains("REJECTED") && decided.message.contains("проверка") && decided.message.contains("Do not retry"), "{}", decided.message);
    let journal = std::fs::read_to_string(core.paths.data_dir.join("agent-decisions.jsonl")).unwrap();
    let rejected_line = journal.lines().find(|l| l.contains("rejected_by_gui")).expect("journal line");
    let rejected_json: serde_json::Value = serde_json::from_str(rejected_line).unwrap();
    assert_eq!(rejected_json["rejection_reason"], "проверка");
    assert_eq!(rejected_json["action"]["rejection_reason"], "проверка");
    for action in core.pending_agent_actions() {
        core.reject_agent_action(&action.action_id, "not now".into()).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(marker.exists(), "a dangerous command ran without approval");

    // An approved terminal line is written exactly once.
    let harmless = format!("rm -f '{}'; printf 'approved-typed\\n'\r", dir.path().join("does-not-exist").display());
    assert!(exec(Command::WriteTerminal { terminal_id: terminal_id.clone(), text: harmless }).is_err());
    let approved = core.pending_agent_actions().pop().unwrap();
    core.approve_agent_action(&approved.action_id).unwrap();
    assert!(core.approve_agent_action(&approved.action_id).is_err());
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !lock(&live.transcript).text().contains("approved-typed\n") {
        assert!(std::time::Instant::now() < until, "approved terminal input did not run");
        std::thread::sleep(Duration::from_millis(20));
    }
    let finished = core.agent_action(&approved.action_id).unwrap();
    assert_eq!(finished.status, "completed");
    assert!(finished.message.contains("written to the terminal once"), "{}", finished.message);

    exec(Command::WriteTerminal { terminal_id, text: "printf 'typed-safe\\n'\r".into() }).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !lock(&live.transcript).text().contains("typed-safe\n") {
        assert!(std::time::Instant::now() < until, "safe terminal input did not run");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(marker.exists());
    drop(tab);
    rt.block_on(core.close_session(live.id)).unwrap();
}

#[test]
fn proposed_command_waits_for_gui_and_executes_only_once() {
    use brossh_control::events::{as_client_from, Origin};
    use crate::terminal::TerminalTab;
    if std::process::Command::new("script").arg("--version").output().is_err() { return; }
    let (dir, core, _events, rt) = core();
    core.unlock(b"approval-test").unwrap();
    core.set_interactive(true);
    let port = rt.block_on(ssh_transport::testing::spawn_shell_server(dir.path()));
    let mut p = profile("approval-live");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None).unwrap();
    let live = rt.block_on(core.login("approval-live", Some(HostKeyPolicy::TrustOnFirstUse))).unwrap();
    let mut tab = TerminalTab::open(rt.handle(), egui::Context::default(), live.session.clone(), live.id,
        "approval-live".into(), "xterm", 100, 30,
        vault_core::TerminalTabPreferences { recording: true, ..Default::default() },
        Some(live.transcript.clone()), Box::new(|r| r.unwrap()),
        Arc::new(crate::terminal::BroadcastInput::new(&core)), vec![], None).unwrap();
    tab.register(&core);
    let request = Command::ProposeAction {
        session_id: live.id,
        action: api::AgentAction::Command { command: "printf 'approved-once\\n'".into() },
        reason: "confirm approval behavior".into(), rollback: None,
    };
    let reply = rt.block_on(as_client_from("test", Origin::mcp("test"), core.execute(request))).unwrap().unwrap();
    let proposal: api::AgentActionInfo = serde_json::from_value(reply.data.unwrap()).unwrap();
    assert_eq!(proposal.status, "pending_approval");
    assert!(!lock(&live.transcript).text().contains("approved-once"));
    core.pause_agents();
    assert!(core.approve_agent_action(&proposal.action_id).is_err());
    assert_eq!(core.agent_action(&proposal.action_id).unwrap().status, "pending_approval");
    core.resume_agents();
    let (input, _receiver) = tokio::sync::mpsc::unbounded_channel();
    core.register_terminal(crate::terminal::TerminalHandle {
        id: "other-terminal".into(), session_id: live.id, profile: "approval-live".into(),
        title: Arc::new(Mutex::new(String::new())), size: Arc::new(Mutex::new((80, 24))),
        closed: Arc::new(std::sync::atomic::AtomicBool::new(false)), input, agent: Arc::default(),
    });
    assert!(core.bind_agent_terminal(live.id, "other-terminal"));
    assert!(core.approve_agent_action(&proposal.action_id).is_err());
    assert!(core.bind_agent_terminal(live.id, proposal.terminal_id.as_deref().unwrap()));
    core.approve_agent_action(&proposal.action_id).unwrap();
    assert!(core.approve_agent_action(&proposal.action_id).is_err());
    let until = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let status = core.agent_action(&proposal.action_id).unwrap();
        if status.status == "completed" {
            assert!(status.result.clone().unwrap().contains("approved-once"));
            assert_eq!(status.decided_by.as_deref(), Some("human (GUI)"));
            assert!(status.decided_at.as_deref().is_some_and(|t| chrono::DateTime::parse_from_rfc3339(t).is_ok()), "{:?}", status.decided_at);
            assert!(status.rejection_reason.is_none());
            assert!(status.message.contains("executed once") && status.message.contains("exit status 0"), "{}", status.message);
            break;
        }
        assert_ne!(status.status, "failed", "{:?}", status.result);
        assert!(std::time::Instant::now() < until, "action timed out: {status:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let journal = std::fs::read_to_string(core.paths.data_dir.join("agent-decisions.jsonl")).unwrap();
    for event in ["proposed", "approved_by_gui", "finished"] { assert!(journal.contains(event), "missing {event}"); }
    drop(tab);
    rt.block_on(core.close_session(live.id)).unwrap();
}

#[test]
fn broadcast_targets_other_open_terminals() {
    let (_dir, core, _events, _rt) = core();
    let mut receivers = Vec::new();
    for (id, closed) in [("source", false), ("open", false), ("closed", true)] {
        let (input, receiver) = tokio::sync::mpsc::unbounded_channel();
        core.register_terminal(crate::terminal::TerminalHandle {
            id: id.into(),
            session_id: 1,
            profile: String::new(),
            title: Arc::new(Mutex::new(String::new())),
            size: Arc::new(Mutex::new((80, 24))),
            closed: Arc::new(std::sync::atomic::AtomicBool::new(closed)),
            input,
            agent: Arc::default(),
        });
        receivers.push(receiver);
    }
    let broadcast = crate::terminal::BroadcastInput::new(&core);
    assert!(!broadcast.enabled.load(Ordering::Relaxed));
    core.broadcast_terminal_input("source", b"hello");
    assert!(receivers[0].try_recv().is_err());
    assert!(matches!(receivers[1].try_recv(), Ok(crate::terminal::TermInput::Bytes(bytes)) if bytes == b"hello"));
    assert!(receivers[2].try_recv().is_err());
}

#[test]
fn jump_host_wiring_builds_nested_connect_options() {
    let (_dir, core, _events, _rt) = core();
    let base = ssh_transport::ConnectOptions::new("target.example", 22, "target-user");
    let creds = ssh_transport::Credentials::Agent { socket: None };
    let none = core
        .jump_host_for_connect(
            "prof",
            &vault_core::ProfilePreferences::default(),
            &creds,
            &base,
        )
        .unwrap();
    assert!(none.is_none());
    let mut preferences = vault_core::ProfilePreferences::default();
    preferences.proxy = Some(vault_core::ProfileProxySettings {
        jump_host: "bastion.example".into(),
        jump_port: 2222,
        jump_user: "jump".into(),
        ..Default::default()
    });
    let jump = core
        .jump_host_for_connect("prof", &preferences, &creds, &base)
        .unwrap()
        .unwrap();
    assert_eq!(jump.options.host, "bastion.example");
    assert_eq!(jump.options.port, 2222);
    assert_eq!(jump.options.user, "jump");
    assert!(matches!(
        jump.credentials,
        ssh_transport::Credentials::Agent { .. }
    ));
    preferences.proxy.as_mut().unwrap().jump_user.clear();
    let inherited = core
        .jump_host_for_connect("prof", &preferences, &creds, &base)
        .unwrap()
        .unwrap();
    assert_eq!(inherited.options.user, "target-user");
}

#[test]
fn sftp_mirror_previews_copies_preserves_times_and_deletes_on_request() {
    use brossh_control::TransferDirection::{Download, Upload};
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("files");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let local = d.path().join("local");
    let remote = d.path().join("remote/site");
    std::fs::create_dir_all(local.join("css")).expect("local tree");

    std::fs::create_dir(d.path().join("remote")).expect("remote parent");
    std::fs::write(local.join("index.html"), b"<h1>hi</h1>").expect("index");
    std::fs::write(local.join("css/site.css"), b"body{}").expect("css");
    let mirror = |direction, delete_extra, dry_run| -> api::SftpMirrorInfo {
        let reply = rt
            .block_on(core.execute(Command::SftpMirror {
                profile: "files".into(),
                direction,
                local_path: local.display().to_string(),
                remote_path: remote.display().to_string(),
                delete_extra,
                dry_run,
            }))
            .expect("mirror through Core");
        serde_json::from_value(reply.data.expect("data")).expect("mirror info")
    };

    let preview = mirror(Upload, false, true);
    assert_eq!(preview.copied, ["css/site.css", "index.html"]);
    assert_eq!(preview.created_folders, ["css"]);
    assert!(!remote.exists(), "a dry run changes nothing");

    let done = mirror(Upload, false, false);
    assert_eq!(done.copied.len(), 2);
    assert_eq!(
        std::fs::read(remote.join("css/site.css")).expect("up"),
        b"body{}"
    );
    let mtime = |p: &Path| {
        std::fs::metadata(p)
            .expect("meta")
            .modified()
            .expect("mtime")
    };
    let secs = |t: SystemTime| {
        t.duration_since(std::time::UNIX_EPOCH)
            .expect("epoch")
            .as_secs()
    };
    assert_eq!(
        secs(mtime(&remote.join("index.html"))),
        secs(mtime(&local.join("index.html"))),
        "the copy carries the source time"
    );
    let again = mirror(Upload, false, false);
    assert!(again.copied.is_empty() && again.unchanged == 2, "{again:?}");

    std::fs::write(remote.join("stale.txt"), b"old").expect("extra remote file");
    assert!(mirror(Upload, false, false).deleted.is_empty());
    assert!(
        remote.join("stale.txt").exists(),
        "kept without delete_extra"
    );
    assert_eq!(mirror(Upload, true, false).deleted, ["stale.txt"]);
    assert!(!remote.join("stale.txt").exists());

    std::fs::write(remote.join("new-on-server.txt"), b"srv").expect("remote change");
    std::fs::remove_file(local.join("css/site.css")).expect("local change");
    let down = mirror(Download, false, false);
    assert_eq!(down.copied, ["css/site.css", "new-on-server.txt"]);
    assert_eq!(
        std::fs::read(local.join("new-on-server.txt")).expect("down"),
        b"srv"
    );

    assert!(
        rt.block_on(core.execute(Command::SftpMirror {
            profile: "files".into(),
            direction: Upload,
            local_path: d.path().join("nope").display().to_string(),
            remote_path: remote.display().to_string(),
            delete_extra: true,
            dry_run: false,
        }))
        .is_err(),
        "a missing source is refused, never mirrored as empty"
    );
    assert!(remote.join("index.html").exists());
}

#[test]
fn sftp_open_and_edit_use_working_copies_and_edit_uploads_saves() {
    let (d, core, rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("files");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let open = |edit: bool| -> api::SftpOpenInfo {
        let reply = exec(Command::SftpOpen {
            profile: "files".into(),
            path: d.path().join("remote/notes.txt").display().to_string(),
            edit,
            choose_application: false,
        })
        .expect("open through Core");
        serde_json::from_value(reply.data.expect("data")).expect("open info")
    };
    let remote = d.path().join("remote/notes.txt");
    std::fs::create_dir(d.path().join("remote")).expect("remote dir");
    std::fs::write(&remote, b"v1").expect("remote file");

    let edit = open(true);
    let local = PathBuf::from(&edit.local_path);
    assert!(edit.edit);
    assert_eq!(std::fs::read(&local).expect("working copy"), b"v1");
    assert!(
        rx.try_iter()
            .any(|e| matches!(e, UiEvent::OpenLocalPath { path } if path == edit.local_path)),
        "the desktop is asked to open the copy"
    );
    std::fs::write(&local, b"v2 saved").expect("save");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::fs::read(&remote).expect("remote") != b"v2 saved" {
        assert!(
            std::time::Instant::now() < deadline,
            "the save was uploaded"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        open(true).local_path,
        edit.local_path,
        "Edit again reuses the copy"
    );

    let view = open(false);
    assert_ne!(view.local_path, edit.local_path);
    assert!(
        std::fs::metadata(&view.local_path)
            .expect("view copy")
            .permissions()
            .readonly(),
        "an Open copy is read-only: it is never uploaded"
    );




    match exec(Command::SftpOpen {
        profile: "files".into(),
        path: remote.display().to_string(),
        edit: false,
        choose_application: true,
    }) {
        Ok(reply) => {
            let info: api::SftpOpenInfo =
                serde_json::from_value(reply.data.expect("data")).expect("open info");
            assert_eq!(info.local_path, view.local_path);
        }
        Err(e) => assert!(e.contains("desktop portal"), "{e}"),
    }

    std::fs::write(&local, b"v3 at logout").expect("last save");
    exec(Command::Logout {
        profile: "files".into(),
    })
    .expect("logout");
    assert_eq!(std::fs::read(&remote).expect("remote"), b"v3 at logout");
    assert!(!local.exists() && !Path::new(&view.local_path).exists());
    assert!(exec(Command::SftpOpen {
        profile: "files".into(),
        path: d.path().join("remote/missing.txt").display().to_string(),
        edit: true,
        choose_application: false,
    })
    .is_err());
}

#[test]
fn profile_validation() {
    assert!(validate_profile(&profile("ok")).is_ok());
    let mut p = profile("");
    assert!(validate_profile(&p).is_err());
    p = profile("x");
    p.port = 0;
    assert!(validate_profile(&p).is_err());
    p = profile("x");
    p.host = "a b".into();
    assert!(validate_profile(&p).is_err());
    p = profile("x");
    p.forwarding.push(ForwardRule {
        direction: ForwardDirection::Local,
        bind_address: "127.0.0.1".into(),
        bind_port: 8080,
        target: None,
        comment: String::new(),
        connect_interface: None,
    });
    assert!(validate_profile(&p).unwrap_err().contains("target"));
}

#[test]
fn login_preferences_open_surfaces_on_connect_and_reconnect() {
    use std::time::{Duration, Instant};

    let (_dir, core, events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let mut app_settings = core.app_settings();
    app_settings.prevent_sleep = true;
    core.update_app_settings(app_settings)
        .expect("enable sleep inhibition");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("on-login");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save profile");
    let (revision, mut prefs) = core
        .get_profile_preferences("on-login")
        .expect("read preferences");
    prefs.options.reconnect = true;
    prefs.options.reconnect_timeout_secs = 1;
    prefs.options.open_terminal_on_login = true;
    prefs.options.open_sftp_on_login = true;
    core.save_profile_preferences("on-login", revision, &prefs)
        .expect("save login preferences");

    rt.block_on(core.execute(Command::Login {
        profile: "on-login".into(),
    }))
    .expect("login through Core command");
    let first_id = core.live_for("on-login").expect("live session").id;
    let logind_permitted = lock(&core.sleep_inhibitors).contains_key(&first_id);
    if !logind_permitted {
        eprintln!("logind denied the sleep inhibitor for this non-interactive VM session");
    }
    let opened = events.try_iter().collect::<Vec<_>>();
    assert!(opened.contains(&UiEvent::OpenTerminal {
        session_id: first_id
    }));
    assert!(opened.contains(&UiEvent::OpenSftp {
        session_id: first_id
    }));
    assert!(opened.iter().any(|event| matches!(event,
        UiEvent::DesktopNotification { title, level: NotificationLevel::Information, .. }
            if title == "Session established"
    )));



    let (revision, mut prefs) = core
        .get_profile_preferences("on-login")
        .expect("read current preferences");
    prefs.options.open_terminal_on_login = false;
    core.save_profile_preferences("on-login", revision, &prefs)
        .expect("update login preferences while connected");

    let first_live = core.live_for("on-login").expect("session");
    rt.block_on(first_live.session.disconnect())
        .expect("force a dropped connection");
    let deadline = Instant::now() + Duration::from_secs(10);
    let reconnected_id = loop {
        if let Some(live) = core.live_for("on-login") {
            if live.id != first_id {
                break live.id;
            }
        }
        assert!(
            Instant::now() < deadline,
            "Core did not reconnect the profile"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut reopened = Vec::new();
    loop {
        let received = events.try_iter().collect::<Vec<_>>();
        let opened_sftp = received.contains(&UiEvent::OpenSftp {
            session_id: reconnected_id,
        });
        reopened.extend(received);
        if opened_sftp {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "login preferences were not replayed on reconnect"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!reopened.contains(&UiEvent::OpenTerminal {
        session_id: reconnected_id
    }));
    assert!(reopened.contains(&UiEvent::OpenSftp {
        session_id: reconnected_id
    }));
    assert!(reopened.iter().any(|event| matches!(event,
        UiEvent::DesktopNotification { title, .. } if title == "Reconnection succeeded"
    )));
    assert_eq!(
        lock(&core.sleep_inhibitors).contains_key(&reconnected_id),
        logind_permitted,
        "reconnect either acquires the inhibitor again or follows the same OS denial"
    );
    rt.block_on(core.close_session(reconnected_id))
        .expect("logout");
    assert!(
        !lock(&core.sleep_inhibitors).contains_key(&reconnected_id),
        "logout releases the inhibitor"
    );
}

#[test]
fn live_tunnel_commands_use_stable_ids_for_toggle_remove_and_sync() {
    fn port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let ssh_port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut profile = profile("tunnels");
    profile.port = ssh_port;
    let saved_a = ForwardRule {
        direction: ForwardDirection::Local,
        bind_address: "127.0.0.1".into(),
        bind_port: port(),
        target: Some("127.0.0.1:9".into()),
        comment: String::new(),
        connect_interface: None,
    };
    profile.forwarding = vec![saved_a.clone()];
    core.save_profile(
        profile.clone(),
        Some(ssh_transport::testing::PASSWORD),
        None,
    )
    .expect("save");

    let reply = rt
        .block_on(core.execute(Command::Login {
            profile: "tunnels".into(),
        }))
        .expect("login");
    assert!(reply
        .detail
        .as_deref()
        .is_some_and(|s| s.contains("connected")));
    let dynamic = |bind_port| ForwardRule {
        direction: ForwardDirection::Dynamic,
        bind_address: "127.0.0.1".into(),
        bind_port,
        target: None,
        comment: String::new(),
        connect_interface: None,
    };
    let added: api::TunnelInfo = serde_json::from_value(
        rt.block_on(core.execute(Command::AddTunnel {
            profile: "tunnels".into(),
            rule: dynamic(port()),
        }))
        .expect("add live tunnel")
        .data
        .expect("tunnel DTO"),
    )
    .expect("decode tunnel");
    let list = || -> Vec<api::TunnelInfo> {
        serde_json::from_value(
            rt.block_on(core.execute(Command::ListTunnels {
                profile: Some("tunnels".into()),
            }))
            .unwrap()
            .data
            .unwrap(),
        )
        .unwrap()
    };
    let before = list();
    let saved_id = before
        .iter()
        .find(|t| t.rule.bind_port == saved_a.bind_port)
        .unwrap()
        .id
        .clone();
    assert_ne!(saved_id, added.id);
    assert!(before.iter().all(|t| !t.id.is_empty()));

    rt.block_on(core.execute(Command::SetTunnelRunning {
        profile: "tunnels".into(),
        tunnel_id: added.id.clone(),
        running: false,
    }))
    .expect("stop by stable id");
    assert!(list()
        .iter()
        .find(|t| t.id == added.id)
        .unwrap()
        .status
        .contains("stopped"));



    let saved_c = dynamic(port());
    profile.forwarding.push(saved_c.clone());
    core.save_profile(profile, None, Some("tunnels"))
        .expect("update saved rules");
    rt.block_on(core.execute(Command::ApplySavedTunnels {
        profile: "tunnels".into(),
    }))
    .expect("apply saved rules");
    let after = list();
    assert_eq!(after.len(), 2);
    assert!(
        after.iter().any(|t| t.id == saved_id),
        "unchanged rule keeps its identity"
    );
    assert!(
        after.iter().all(|t| t.id != added.id),
        "unsaved rule is removed"
    );
    let new_id = after
        .iter()
        .find(|t| t.rule.bind_port == saved_c.bind_port)
        .unwrap()
        .id
        .clone();
    assert_ne!(new_id, saved_id);


    rt.block_on(core.execute(Command::RemoveTunnel {
        profile: "tunnels".into(),
        tunnel_id: saved_id.clone(),
    }))
    .expect("remove saved tunnel by id");
    assert_eq!(
        list().iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
        std::slice::from_ref(&new_id)
    );
    rt.block_on(core.execute(Command::SetTunnelRunning {
        profile: "tunnels".into(),
        tunnel_id: new_id.clone(),
        running: false,
    }))
    .expect("stop after list shifted");
    assert!(list()[0].status.contains("stopped"));
    for stale in [&saved_id, "0"] {
        assert!(
            rt.block_on(core.execute(Command::RemoveTunnel {
                profile: "tunnels".into(),
                tunnel_id: stale.to_string(),
            }))
            .is_err(),
            "stale IDs and list indices cannot remove the surviving tunnel"
        );
    }
    assert_eq!(list()[0].id, new_id);
}

#[test]
fn transcript_strips_escapes_and_is_bounded() {
    assert_eq!(
        strip_ansi("\x1b[1;31mred\x1b[0m\r\n\x1b]0;title\x07ok\t!"),
        "red\nok\t!"
    );
    let mut t = Transcript::default();
    t.push(b"abc");
    assert_eq!(t.text(), "abc");
    assert!(!t.truncated());
    t.push(&vec![b'x'; TRANSCRIPT_LIMIT]);
    assert_eq!(t.text().len(), TRANSCRIPT_LIMIT);
    assert!(t.truncated());
    assert!(t.text().starts_with('x'));
}

#[test]
fn listings_through_the_control_target_are_secret_free_data() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    core.save_profile(profile("web"), Some("hunter2-pw"), None)
        .expect("save");
    let r = rt
        .block_on(core.execute(Command::ListProfiles))
        .expect("list");
    let text = serde_json::to_string(&r.data).expect("json");
    assert!(text.contains("\"web\""));
    assert!(!text.contains("hunter2"), "password leaked: {text}");
    let r = rt
        .block_on(core.execute(Command::ListSessions))
        .expect("sessions");
    assert_eq!(r.data, Some(serde_json::json!([])));
    let r = rt
        .block_on(core.execute(Command::GenerateKey {
            name: "agent-key".into(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: None,
            passphrase: None,
        }))
        .expect("generate");
    let key: api::KeyInfo = serde_json::from_value(r.data.expect("data")).expect("decode");
    assert!(key.public_openssh.starts_with("ssh-ed25519 "));
    let text = serde_json::to_string(
        &rt.block_on(core.execute(Command::ListKeys))
            .expect("keys")
            .data,
    )
    .expect("json");
    assert!(!text.contains("PRIVATE KEY"));
    assert!(rt
        .block_on(core.execute(Command::SessionLog { session: 99 }))
        .is_err());
    assert!(rt
        .block_on(core.execute(Command::RemoveTunnel {
            profile: "web".into(),
            tunnel_id: "no-such-id".into()
        }))
        .unwrap_err()
        .contains("no open session"));
}

#[test]
fn key_and_trust_commands_use_the_core_stores() {
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let decode = |r: Result<Reply, String>| -> serde_json::Value {
        r.expect("reply").data.expect("data")
    };

    let source = keyring::Key::generate(keyring::KeyType::Ed25519, "laptop").expect("key");
    let file = d.path().join("id_ed25519");
    source.save_file(&file, b"file-pass").expect("save");
    let text = std::fs::read_to_string(&file).expect("read");
    let import = |name: &str, pass: Option<&str>| Command::ImportKey {
        name: name.into(),
        format: PrivateKeyFormat::OpenSsh,
        private_key: api::WriteOnlySecret::new(text.clone()),
        passphrase: pass.map(|p| api::WriteOnlySecret::new(p.into())),
    };
    assert!(exec(import("work", None))
        .unwrap_err()
        .contains("passphrase"));
    assert!(exec(import("work", Some("wrong"))).is_err());
    let key: api::KeyInfo =
        serde_json::from_value(decode(exec(import("work", Some("file-pass"))))).expect("key");
    assert_eq!(
        key.public_openssh,
        source.public_key().to_openssh().expect("pub")
    );
    assert_eq!(core.keys()[0].comment, "laptop");
    assert!(exec(import("work", Some("file-pass")))
        .unwrap_err()
        .contains("already exists"));
    assert!(exec(import(" ", Some("file-pass"))).is_err());


    let renamed: api::KeyInfo = serde_json::from_value(decode(exec(Command::RenameKey {
        id: key.id.clone(),
        name: "Global 1".into(),
    })))
    .expect("renamed");
    assert_eq!(
        (renamed.id.as_str(), renamed.name.as_str()),
        (key.id.as_str(), "Global 1")
    );
    assert_eq!(
        KeyIndex::load(&core.paths.key_index()).expect("index").keys[0].name,
        "Global 1"
    );


    let public: api::TextExport =
        serde_json::from_value(decode(exec(Command::ExportPublicKey {
            id: key.id.clone(),
            format: PublicKeyFormat::Rfc4716,
        })))
        .expect("export");
    assert!(public.text.starts_with("---- BEGIN SSH2 PUBLIC KEY ----"));
    let out = d.path().join("backup");
    assert!(exec(Command::ExportPrivateKey {
        id: key.id.clone(),
        path: out.display().to_string(),
        format: PrivateKeyFormat::OpenSsh,
        passphrase: api::WriteOnlySecret::new(String::new()),
    })
    .is_err());
    let r = exec(Command::ExportPrivateKey {
        id: key.id.clone(),
        path: out.display().to_string(),
        format: PrivateKeyFormat::OpenSsh,
        passphrase: api::WriteOnlySecret::new("backup-pass".into()),
    })
    .expect("private export");
    assert!(!format!("{r:?}").contains("PRIVATE KEY"));
    let back = keyring::Key::load_file(&out, b"backup-pass").expect("reload");
    assert_eq!(back.public_key().key_data(), source.public_key().key_data());
    assert!(
        exec(Command::ExportPrivateKey {
            id: key.id.clone(),
            path: out.display().to_string(),
            format: PrivateKeyFormat::OpenSsh,
            passphrase: api::WriteOnlySecret::new("x".into()),
        })
        .is_err(),
        "an existing file is never replaced"
    );
    let ppk_out = d.path().join("backup.ppk");
    let r = exec(Command::ExportPrivateKey {
        id: key.id.clone(),
        path: ppk_out.display().to_string(),
        format: PrivateKeyFormat::Putty,
        passphrase: api::WriteOnlySecret::new("backup-pass".into()),
    })
    .expect("PuTTY private export");
    assert!(!format!("{r:?}").contains("PRIVATE KEY"));
    let ppk_text = std::fs::read_to_string(&ppk_out).expect("read PPK");
    assert!(ppk_text.starts_with("PuTTY-User-Key-File-3:"));
    let imported =
        keyring::Key::import_ppk(&ppk_text, Some("backup-pass")).expect("reload PPK");
    assert_eq!(
        imported.public_key().key_data(),
        source.public_key().key_data()
    );
    let facts = Core::key_facts(&core.keys()[0]).expect("facts");
    assert_eq!(facts.bits, Some(256));
    assert_eq!(facts.md5.len(), 47);


    let mut p = profile("web");
    p.auth_method = AuthMethod::PublicKey;
    p.secret_id = Some(key.id.clone());
    core.save_profile(p, None, None).expect("save");
    assert!(exec(Command::DeleteKey { id: key.id.clone() })
        .unwrap_err()
        .contains("web"));
    core.delete_profile("web").expect("delete profile");
    exec(Command::DeleteKey { id: key.id.clone() }).expect("delete");
    assert!(core.keys().is_empty());
    assert!(exec(Command::DeleteKey { id: key.id.clone() }).is_err());


    let line = format!(
        "example.test {}\n",
        source.public_key().to_openssh().expect("pub")
    );
    let imported: api::KnownHostsImportInfo =
        serde_json::from_value(decode(exec(Command::ImportKnownHosts { text: line })))
            .expect("import");
    assert_eq!(imported.added, 1);
    assert_eq!(core.known_host_fingerprints("example.test", 22).len(), 1);
    let listed: api::KnownHostsInfo =
        serde_json::from_value(decode(exec(Command::ListKnownHosts))).expect("list");
    let id = listed.entries[0].id.clone();
    let exported: api::TextExport =
        serde_json::from_value(decode(exec(Command::ExportKnownHosts {
            ids: vec![id.clone()],
        })))
        .expect("export");
    assert!(exported.text.starts_with("example.test ssh-ed25519 "));
    exec(Command::RemoveKnownHost { id: id.clone() }).expect("remove");
    assert!(core.known_host_fingerprints("example.test", 22).is_empty());
    assert!(exec(Command::RemoveKnownHost { id }).is_err());
}

#[test]
fn encrypted_key_passphrase_is_validated_changed_and_cleared_on_vault_lock() {
    let (_dir, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let generated = rt
        .block_on(core.execute(Command::GenerateKey {
            name: "protected".into(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: None,
            passphrase: Some(api::WriteOnlySecret::new("old-passphrase".into())),
        }))
        .expect("generate protected key");
    let key: api::KeyInfo =
        serde_json::from_value(generated.data.expect("key info")).expect("decode key");
    assert!(core.key_is_encrypted(&key.id).expect("inspect encryption"));
    assert!(core.key_is_unlocked(&key.id));

    core.lock_vault();
    assert!(!core.key_is_unlocked(&key.id));
    core.unlock(b"correct horse").expect("reopen vault");
    assert!(rt
        .block_on(core.execute(Command::UnlockKey {
            id: key.id.clone(),
            passphrase: api::WriteOnlySecret::new("wrong".into()),
        }))
        .is_err());
    rt.block_on(core.execute(Command::UnlockKey {
        id: key.id.clone(),
        passphrase: api::WriteOnlySecret::new("old-passphrase".into()),
    }))
    .expect("unlock with right passphrase");
    assert!(rt
        .block_on(core.execute(Command::ChangeKeyPassphrase {
            id: key.id.clone(),
            current_passphrase: Some(api::WriteOnlySecret::new("wrong".into())),
            new_passphrase: Some(api::WriteOnlySecret::new("new-passphrase".into())),
        }))
        .is_err());
    rt.block_on(core.execute(Command::ChangeKeyPassphrase {
        id: key.id.clone(),
        current_passphrase: None,
        new_passphrase: Some(api::WriteOnlySecret::new("new-passphrase".into())),
    }))
    .expect("change passphrase using unlocked key");
    core.lock_vault();
    core.unlock(b"correct horse").expect("reopen vault");
    assert!(rt
        .block_on(core.execute(Command::UnlockKey {
            id: key.id.clone(),
            passphrase: api::WriteOnlySecret::new("old-passphrase".into()),
        }))
        .is_err());
    rt.block_on(core.execute(Command::UnlockKey {
        id: key.id,
        passphrase: api::WriteOnlySecret::new("new-passphrase".into()),
    }))
    .expect("unlock with changed passphrase");
}

#[test]
fn portable_import_conflict_preserves_existing_profile() {
    let (dir, core, _events, _rt) = core();
    core.unlock(b"test vault").unwrap();
    core.save_profile(profile("original"), Some("exported-password"), None).unwrap();
    let mut preferences = vault_core::ProfilePreferences::default();
    preferences.notes = "exported notes".into();
    core.with_vault(|v| v.save_profile_preferences("original", 0, &preferences).map_err(vault_error)).unwrap();
    let path = dir.path().join("duplicate.brossh");
    core.export_profile_file("original", &path, "file-password").unwrap();
    core.save_profile(profile("original"), Some("current-password"), Some("original")).unwrap();
    let before = core.profile_infos().unwrap();
    let prefs_before = core.get_profile_preferences("original").unwrap();

    assert!(core.import_profile_file(&path, "file-password", Some("renamed")).is_err());

    assert_eq!(core.profile_infos().unwrap(), before, "failed import must not rename or revise the existing identity");
    assert_eq!(core.get_profile_preferences("original").unwrap(), prefs_before);
    assert!(core.profile("renamed").is_err());
    core.with_vault(|v| {
        let (_, credentials) = ssh_transport::resolve(v, "original").map_err(|e| e.to_string())?;
        assert!(matches!(credentials, ssh_transport::Credentials::Password(ref p) if p.as_str() == "current-password"));
        Ok(())
    }).unwrap();
}

#[test]
fn portable_credentials_use_local_ids_and_preserve_locked_keys() {
    let (source_dir, source, _events, _rt) = core();
    source.unlock(b"source vault").unwrap();
    let key = source
        .generate_key_with_passphrase(
            keyring::KeyType::Ed25519,
            "same-name",
            "source",
            Some("key-passphrase"),
        )
        .unwrap();
    let mut p = profile("original");
    p.auth_method = AuthMethod::PublicKey;
    p.secret_id = Some(key.id.clone());
    source.save_profile(p, None, None).unwrap();
    source.lock_vault();
    source.unlock(b"source vault").unwrap();
    let path = source_dir.path().join("key.vssh");
    source
        .export_profile_file("original", &path, "file-password")
        .unwrap();
    let (_fresh_dir, receiver, _events2, _rt2) = core();
    receiver.unlock(b"receiver vault").unwrap();
    let collision = receiver
        .generate_key(keyring::KeyType::Ed25519, "same-name", "other key")
        .unwrap();
    let report = receiver
        .import_profile_file(&path, "file-password", Some("renamed"))
        .unwrap();
    assert_eq!(report.profile, "renamed");
    assert_eq!(report.client_key.as_deref(), Some("same-name (2)"));
    assert!(report.key_locked);
    let imported = receiver.profile("renamed").unwrap();
    let id = imported.secret_id.unwrap();
    assert_ne!(id, key.id);
    assert_ne!(id, collision.id);
    assert_eq!(
        receiver
            .keys()
            .iter()
            .find(|k| k.id == id)
            .unwrap()
            .fingerprint,
        key.fingerprint
    );
    assert!(receiver.key_is_encrypted(&id).unwrap());
    assert!(!receiver.key_is_unlocked(&id));
    assert!(receiver.unlock_key(&id, "wrong").is_err());
    receiver.unlock_key(&id, "key-passphrase").unwrap();
    let before = receiver.profile_infos().unwrap();
    let keys_before = receiver.keys();
    assert!(receiver.import_profile_file(&path, "file-password", Some("duplicate")).is_err());
    assert_eq!(receiver.profile_infos().unwrap(), before);
    assert_eq!(receiver.keys(), keys_before);

    source
        .save_profile(profile("pw-source"), Some("portable-password"), None)
        .unwrap();
    source
        .export_profile_file("pw-source", &path, "file-password")
        .unwrap();
    receiver
        .import_profile_file(&path, "file-password", Some("pw-renamed"))
        .unwrap();
    assert_eq!(
        receiver.profile("pw-renamed").unwrap().secret_id.as_deref(),
        Some("password:pw-renamed")
    );
    receiver.with_vault(|v| {
        let (_, creds) = ssh_transport::resolve(v, "pw-renamed").map_err(|e| e.to_string())?;
        assert!(matches!(creds, ssh_transport::Credentials::Password(ref p) if p.as_str() == "portable-password")); Ok(())
    }).unwrap();
}

#[test]
fn profile_bundle_commands_round_trip_without_credentials() {
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    core.save_profile(profile("web"), Some("hunter2-pw"), None)
        .expect("save");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let file = d.path().join("profiles.json");
    exec(Command::ExportProfileBundle {
        path: file.display().to_string(),
    })
    .expect("export");
    assert!(!std::fs::read_to_string(&file)
        .expect("read")
        .contains("hunter2"));
    assert!(
        exec(Command::ImportProfileBundle {
            path: file.display().to_string()
        })
        .is_err(),
        "an existing name is a conflict"
    );
    core.delete_profile("web").expect("delete");
    let r = exec(Command::ImportProfileBundle {
        path: file.display().to_string(),
    })
    .expect("import");
    let info: api::ProfileBundleImportInfo =
        serde_json::from_value(r.data.expect("data")).expect("decode");
    assert_eq!(info.imported, 1);
    assert_eq!(core.profile("web").expect("imported").host, "127.0.0.1");
}

#[test]
fn login_dials_through_the_global_proxy_unless_bypassed() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    core.save_profile(profile("web"), Some("pw"), None)
        .expect("save");
    let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_port = dead.local_addr().expect("addr").port();
    drop(dead);
    let mut proxy = crate::settings::ProxySettings {
        use_proxy: true,
        kind: ssh_transport::ProxyKind::Socks5,
        server: "127.0.0.1".into(),
        port: proxy_port,
        ..Default::default()
    };
    core.set_proxy(proxy.clone());
    core.set_proxy_password("pp").expect("password");
    let e = match rt.block_on(core.login("web", None)) {
        Err(e) => e,
        Ok(_) => panic!("nothing listens; login must fail"),
    };
    assert!(e.contains(&format!("proxy 127.0.0.1:{proxy_port}")), "{e}");
    assert!(!e.contains("pp"), "{e}");
    let failed_attempt = core
        .with_vault(|vault| {
            let id = vault
                .get_profile_record("web")
                .map_err(|e| e.to_string())?
                .id;
            vault.get_profile_attempt(&id).map_err(|e| e.to_string())
        })
        .expect("saved attempt");
    assert_eq!(
        failed_attempt.unwrap().outcome,
        vault_core::ProfileAttemptOutcome::TransportFailed
    );
    proxy.bypass = "127.0.0.1".into();
    core.set_proxy(proxy);
    let e = match rt.block_on(core.login("web", None)) {
        Err(e) => e,
        Ok(_) => panic!("port 1 is closed"),
    };
    assert!(
        !e.contains("proxy"),
        "bypassed hosts are dialled directly: {e}"
    );
    core.set_proxy_password("").expect("clear");
    assert!(core.proxy_password().expect("read").is_empty());
}




#[test]
fn saved_rdp_settings_survive_reopen_and_reach_the_rdp_client() {
    use std::os::unix::fs::PermissionsExt;
    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("desk");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let (rev, mut prefs) = core.get_profile_preferences("desk").expect("prefs");
    let base_rdp = d.path().join("work.rdp");
    std::fs::write(&base_rdp, "full address:s:ignored\r\nsession bpp:i:16\r\n")
        .expect("base rdp");
    prefs.rdp.profile_path = base_rdp.display().to_string();
    prefs.rdp.width = Some(1280);
    prefs.rdp.height = Some(800);
    prefs.rdp.share_clipboard = false;
    prefs.rdp.smart_sizing = false;
    prefs.rdp.console = true;
    prefs.rdp.full_screen = true;
    prefs.rdp.span = true;
    prefs.rdp.command_parameters = "/sound  /cert:ignore".into();
    prefs.rdp.custom_settings = "audiomode:i:2\nalternate shell:s:explorer".into();
    prefs.rdp.use_profile_auth = false;
    prefs.rdp.username = "alice".into();
    prefs.rdp.remember_login = true;
    core.save_profile_preferences("desk", rev, &prefs)
        .expect("save prefs");
    core.set_rdp_password("desk", "rdp-secret")
        .expect("rdp password");
    drop(core);

    let bin = d.path().join("bin");
    std::fs::create_dir(&bin).expect("bin");
    let log = d.path().join("rdp-args");
    let fake = bin.join("xfreerdp3");
    std::fs::write(&fake, format!("#!/bin/sh\nread -r pw; printf '%s\\n' \"$pw\" > {0}.stdin; printf '%s\\n' \"$@\" > {0}.tmp && mv {0}.tmp {0}\nexec sleep 30\n", log.display()))
        .expect("script");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![bin.clone()];
    dirs.extend(std::env::split_paths(&path));
    std::env::set_var("PATH", std::env::join_paths(dirs).expect("PATH"));

    let (tx, _rx2) = std::sync::mpsc::channel();
    let reopened = Core::new(Paths::under(d.path()), rt.handle().clone(), tx).expect("reopen");
    reopened.unlock(b"correct horse").expect("unlock");
    let msg = rt
        .block_on(reopened.remote_desktop("desk"))
        .expect("launch");
    assert!(msg.contains("xfreerdp3 started"), "{msg}");
    let mut args = String::new();
    for _ in 0..200 {
        if let Ok(a) = std::fs::read_to_string(&log) {
            args = a;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let args: Vec<&str> = args.lines().collect();

    let merged = std::path::PathBuf::from(args[0]);
    assert!(merged.starts_with(std::env::temp_dir()), "{args:?}");
    let merged_text = std::fs::read_to_string(&merged).expect("merged file");
    assert!(
        merged_text.contains("session bpp:i:16")
            && merged_text.contains("audiomode:i:2")
            && merged_text.contains("alternate shell:s:explorer"),
        "{merged_text:?}"
    );
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&merged)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    assert!(args[1].starts_with("/v:127.0.0.1:"), "{args:?}");
    for want in [
        "/u:alice",
        "/w:1280",
        "/h:800",
        "-clipboard",
        "/admin",
        "/f",
        "/span",
        "/from-stdin",
        "/sound",
        "/cert:ignore",
    ] {
        assert!(args.contains(&want), "{want} missing from {args:?}");
    }
    assert!(!args.contains(&"/smart-sizing"), "{args:?}");
    assert!(
        !args.iter().any(|a| a.contains("rdp-secret")),
        "the password is not on the command line"
    );
    assert_eq!(
        std::fs::read_to_string(format!("{}.stdin", log.display()))
            .expect("stdin")
            .trim(),
        "rdp-secret",
        "the password reached the client on stdin"
    );


    let exec = |c: Command| rt.block_on(reopened.execute(c));
    let listed: Vec<api::RemoteDesktopInfo> = serde_json::from_value(
        exec(Command::ListRemoteDesktops)
            .expect("list")
            .data
            .expect("data"),
    )
    .expect("decode");
    assert_eq!(listed.len(), 1, "{listed:?}");
    let d = &listed[0];
    assert!(d.running && d.process_id.is_some(), "{d:?}");
    assert_eq!(d.computer, "127.0.0.1");
    let pid = d.process_id.expect("pid");
    exec(Command::CloseRemoteDesktop {
        desktop_id: d.id.clone(),
    })
    .expect("close");
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "the client was stopped"
    );
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", d.local_port)).is_err(),
        "the tunnel was closed"
    );
    assert!(
        !merged.exists(),
        "the temporary .rdp file is removed with the desktop"
    );
    let listed: Vec<api::RemoteDesktopInfo> = serde_json::from_value(
        exec(Command::ListRemoteDesktops)
            .expect("list")
            .data
            .expect("data"),
    )
    .expect("decode");
    assert!(listed.is_empty());
    assert!(exec(Command::CloseRemoteDesktop {
        desktop_id: d.id.clone()
    })
    .is_err());
}



#[test]
fn a_shell_exiting_with_the_saved_status_closes_its_window() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("closer");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let live = rt.block_on(core.login("closer", None)).expect("login");
    let open = |close: Option<i32>| {
        crate::terminal::TerminalTab::open(
            rt.handle(),
            egui::Context::default(),
            live.session.clone(),
            live.id,
            "closer".into(),
            "xterm",
            80,
            24,
            vault_core::TerminalTabPreferences {
                close_on_exit_code: close,
                ..Default::default()
            },
            Some(live.transcript.clone()),
            Box::new(|_| {}),
            Arc::new(crate::terminal::BroadcastInput::new(&core)),
            Vec::new(),
            None,
        ).expect("terminal widget")
    };
    for (policy, should_close) in [(Some(0), true), (None, false)] {
        let mut tab = open(policy);
        tab.register(&core);
        let t = core
            .terminal_infos()
            .into_iter()
            .find(|t| !t.closed)
            .expect("terminal");
        rt.block_on(core.execute(Command::WriteTerminal {
            terminal_id: t.id.clone(),
            text: "exit\n".into(),
        }))
        .expect("exit");
        for _ in 0..300 {
            if tab.ended().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            tab.ended().is_some_and(|r| r.contains("status 0")),
            "{:?}",
            tab.ended()
        );
        assert_eq!(tab.wants_close(), should_close, "policy {policy:?}");
    }
}



#[test]
fn agents_drive_a_terminal_window_through_core() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("shell");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let live = rt.block_on(core.login("shell", None)).expect("login");
    let mut tab = crate::terminal::TerminalTab::open(
        rt.handle(),
        egui::Context::default(),
        live.session.clone(),
        live.id,
        "shell".into(),
        "xterm",
        80,
        24,
        vault_core::TerminalTabPreferences {
            recording: true,
            execute_remote_command: true,
            remote_command: r"printf '\120\122\117\106\111\114\105\105\130\105\103'".into(),
            ..Default::default()
        },
        Some(live.transcript.clone()),
        Box::new(|_| {}),
        Arc::new(crate::terminal::BroadcastInput::new(&core)),
            Vec::new(),
        None,
    ).expect("terminal widget");
    tab.register(&core);
    let exec = |c: Command| rt.block_on(core.execute(c));
    let wait_for = |needle: &str| {
        for _ in 0..300 {
            if lock(&live.transcript).text().contains(needle) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!(
            "{needle:?} never appeared in: {:?}",
            lock(&live.transcript).text()
        );
    };


    wait_for("ECHO:printf");
    wait_for("READY");
    let list = || -> Vec<api::TerminalChannelInfo> {
        serde_json::from_value(
            exec(Command::ListTerminalChannels)
                .expect("list")
                .data
                .expect("data"),
        )
        .expect("decode")
    };
    let t = list().pop().expect("one terminal");
    assert_eq!(
        (
            t.session_id,
            t.profile.as_str(),
            t.columns,
            t.rows,
            t.closed
        ),
        (live.id, "shell", 80, 24, false)
    );
    exec(Command::WriteTerminal {
        terminal_id: t.id.clone(),
        text: "héllo".into(),
    })
    .expect("write");
    wait_for("ECHO:héllo");
    exec(Command::ResizeTerminal {
        terminal_id: t.id.clone(),
        columns: 120,
        rows: 40,
    })
    .expect("resize");
    wait_for("SIZE 120x40");
    assert_eq!((list()[0].columns, list()[0].rows), (120, 40));
    assert!(exec(Command::ResizeTerminal {
        terminal_id: t.id.clone(),
        columns: 0,
        rows: 40
    })
    .is_err());
    assert!(exec(Command::WriteTerminal {
        terminal_id: "terminal-x".into(),
        text: "x".into()
    })
    .is_err());
    exec(Command::CloseTerminal {
        terminal_id: t.id.clone(),
    })
    .expect("close");
    for _ in 0..300 {
        if list()[0].closed {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(list()[0].closed, "the channel closed");
    assert!(tab.ended().is_some(), "the window shows it ended");
    assert!(
        !live.session.is_closed(),
        "only the channel closed, not the connection"
    );
    assert!(exec(Command::WriteTerminal {
        terminal_id: t.id.clone(),
        text: "x".into()
    })
    .is_err());
    drop(tab);
    assert!(list().is_empty(), "closing the window unlists it");
}



#[test]
fn saved_sftp_subsystem_survives_reopen_and_starts_sftp_that_way() {
    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    for (name, subsystem) in [
        ("by-path", ssh_transport::testing::SFTP_SERVER),
        ("by-name", "no-such-subsystem"),
    ] {
        let mut p = profile(name);
        p.port = port;

        core.write_profile_inner(p, Some(ssh_transport::testing::PASSWORD), None)
            .expect("save");
        let (rev, mut prefs) = core.get_profile_preferences(name).expect("prefs");
        prefs.sftp.subsystem = subsystem.into();
        prefs.sftp.pipeline_kb = 8;
        assert!(
            core.save_profile_preferences(name, rev, &prefs).is_err(),
            "pipeline below 16 kB"
        );
        prefs.sftp.pipeline_kb = 64;
        core.save_profile_preferences(name, rev, &prefs)
            .expect("save prefs");
    }
    drop(core);
    let (tx, _rx2) = std::sync::mpsc::channel();
    let core = Core::new(Paths::under(d.path()), rt.handle().clone(), tx).expect("reopen");
    core.unlock(b"correct horse").expect("unlock");
    assert_eq!(
        core.get_profile_preferences("by-path")
            .expect("prefs")
            .1
            .sftp
            .subsystem,
        ssh_transport::testing::SFTP_SERVER
    );
    let dir = d.path().join("made").display().to_string();
    rt.block_on(core.execute(Command::SftpMakeDir {
        profile: "by-path".into(),
        path: dir.clone(),
    }))
    .expect("SFTP started by running the configured command");
    assert!(d.path().join("made").is_dir());
    let live = core
        .sessions()
        .into_iter()
        .find(|l| l.profile.name == "by-path")
        .expect("live");
    assert_eq!(
        live.session.options().sftp_pipeline_kb,
        Some(64),
        "the saved pipeline is applied"
    );
    assert!(
        rt.block_on(core.execute(Command::SftpMakeDir {
            profile: "by-name".into(),
            path: dir + "2"
        }))
        .is_err(),
        "an unknown subsystem name is requested, and refused"
    );
}

#[test]
fn profile_notes_survive_core_reopen() {
    let (dir, core, _events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    core.save_profile(profile("notes"), None, None)
        .expect("save profile");
    let (revision, mut preferences) = core
        .get_profile_preferences("notes")
        .expect("read profile preferences");
    preferences.notes = "Production jump host; contact ops before changing.".into();
    core.save_profile_preferences("notes", revision, &preferences)
        .expect("save notes with profile preferences");
    drop(core);

    let (tx, _reopened_events) = std::sync::mpsc::channel();
    let reopened =
        Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("reopen core");
    reopened
        .unlock(b"correct horse")
        .expect("unlock reopened vault");
    assert_eq!(
        reopened
            .get_profile_preferences("notes")
            .expect("load saved notes")
            .1
            .notes,
        "Production jump host; contact ops before changing."
    );
}




#[test]
fn saved_ssh_protocol_settings_survive_reopen_and_apply_at_login() {
    let prefs = vault_core::SshPreferences {
        prefer_zlib: true,
        ..Default::default()
    };
    let lists = configured_algorithms(&prefs)
        .expect("valid")
        .expect("not default");
    assert!(
        lists.compression[0].starts_with("zlib"),
        "{:?}",
        lists.compression
    );
    assert_eq!(lists.compression.last().map(String::as_str), Some("none"));

    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("gex");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let (rev, mut prefs) = core.get_profile_preferences("gex").expect("prefs");
    prefs.ssh.dh_gex_min_bits = 1536;
    assert!(
        core.save_profile_preferences("gex", rev, &prefs).is_err(),
        "below the library floor"
    );
    prefs.ssh.dh_gex_min_bits = 2048;
    prefs.ssh.prefer_zlib = true;
    prefs.ssh.kex = vec!["diffie-hellman-group-exchange-sha256".into()];
    core.save_profile_preferences("gex", rev, &prefs)
        .expect("save prefs");
    drop(core);
    let (tx, _rx2) = std::sync::mpsc::channel();
    let core = Core::new(Paths::under(d.path()), rt.handle().clone(), tx).expect("reopen");
    core.unlock(b"correct horse").expect("unlock");
    let saved = core.get_profile_preferences("gex").expect("prefs").1.ssh;
    assert_eq!((saved.dh_gex_min_bits, saved.prefer_zlib), (2048, true));
    let live = rt.block_on(core.login("gex", None)).expect("GEX login");
    assert_eq!(live.session.options().dh_gex_min_bits, Some(2048));
    let outcome = core
        .with_vault(|vault| {
            let id = vault
                .get_profile_record("gex")
                .map_err(|e| e.to_string())?
                .id;
            vault.get_profile_attempt(&id).map_err(|e| e.to_string())
        })
        .expect("attempt record")
        .expect("successful attempt");
    assert_eq!(
        outcome.outcome,
        vault_core::ProfileAttemptOutcome::Connected
    );
    let offered = &live
        .session
        .options()
        .algorithms
        .as_ref()
        .expect("lists")
        .compression;
    assert!(offered[0].starts_with("zlib"), "{offered:?}");
}




#[test]
fn the_auth_banner_is_logged_and_shown_only_when_asked() {
    let (_d, core, rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    for (name, show) in [("quiet", false), ("loud", true)] {
        let mut p = profile(name);
        p.port = port;

        core.write_profile_inner(p, Some(ssh_transport::testing::PASSWORD), None)
            .expect("save");
        let (rev, mut prefs) = core.get_profile_preferences(name).expect("prefs");
        prefs.options.show_banner = show;
        core.save_profile_preferences(name, rev, &prefs)
            .expect("save prefs");
        while rx.try_recv().is_ok() {}
        let live = rt.block_on(core.login(name, None)).expect("login");
        let log = core.session_log(live.id).expect("log").text;
        assert!(log.contains("Authorized use only."), "{log:?}");
        let shown: Vec<_> = rx
            .try_iter()
            .filter_map(|e| match e {
                UiEvent::AuthBanner { profile, text } => Some((profile, text)),
                _ => None,
            })
            .collect();
        if show {
            assert_eq!(
                shown,
                [(name.to_string(), ssh_transport::testing::BANNER.to_string())]
            );
        } else {
            assert!(shown.is_empty(), "{shown:?}");
        }
    }
}







#[test]
fn obfuscation_setting_round_trips_and_carries_a_real_login() {
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let target = rt.block_on(ssh_transport::testing::spawn_server());

    let relay = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("relay");
    let relay_port = relay.local_addr().expect("addr").port();
    rt.spawn(async move {
        while let Ok((outside, _)) = relay.accept().await {
            tokio::spawn(async move {
                let Ok(mut outside) =
                    ssh_transport::obfuscation::server_stream(outside, "s3cret").await
                else {
                    return;
                };
                let Ok(mut inside) =
                    tokio::net::TcpStream::connect(("127.0.0.1", target)).await
                else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut outside, &mut inside).await;
            });
        }
    });
    let mut p = profile("obf");
    p.port = relay_port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let set = |enabled: bool, keyword: &str| {
        let (rev, mut prefs) = core.get_profile_preferences("obf").expect("prefs");
        prefs.login.obfuscation_enabled = enabled;
        prefs.login.obfuscation_keyword = keyword.into();
        core.save_profile_preferences("obf", rev, &prefs)
            .expect("save prefs");
    };
    set(false, "");
    assert!(
        rt.block_on(core.login("obf", None)).is_err(),
        "plain SSH does not pass the relay"
    );
    set(true, "wrong");
    assert!(
        rt.block_on(core.login("obf", None)).is_err(),
        "a wrong keyword does not pass the relay"
    );
    set(true, "s3cret");
    drop(core);
    let (tx, _rx2) = std::sync::mpsc::channel();
    let core = Core::new(Paths::under(d.path()), rt.handle().clone(), tx).expect("reopen");
    core.unlock(b"correct horse").expect("unlock");
    let login = core.get_profile_preferences("obf").expect("prefs").1.login;
    assert_eq!(
        (
            login.obfuscation_enabled,
            login.obfuscation_keyword.as_str()
        ),
        (true, "s3cret")
    );
    let live = rt
        .block_on(core.login("obf", None))
        .expect("obfuscated login");
    assert_eq!(
        live.session.options().obfuscation,
        ssh_transport::obfuscation::Transport::Legacy("s3cret".to_string())
    );
    let out = rt.block_on(core.execute(Command::SftpList {
        profile: "obf".into(),
        path: ".".into(),
    }));
    assert!(
        out.is_ok(),
        "SFTP runs over the obfuscated session: {out:?}"
    );
}





#[test]
fn logout_when_idle_fires_after_the_last_window_closes() {
    use std::time::Duration;
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let alive = |id: u64| {
        core.sessions()
            .iter()
            .any(|s| s.id == id && !s.session.is_closed())
    };
    for (name, enabled) in [("idle-on", true), ("idle-off", false)] {
        let mut p = profile(name);
        p.port = port;

        core.write_profile_inner(p, Some(ssh_transport::testing::PASSWORD), None)
            .expect("save");
        let (rev, mut prefs) = core.get_profile_preferences(name).expect("prefs");
        prefs.options.logout_when_idle = enabled;
        core.save_profile_preferences(name, rev, &prefs)
            .expect("save prefs");
        let id = rt.block_on(core.login(name, None)).expect("login").id;
        std::thread::sleep(IDLE_TICK * 3);
        assert!(
            alive(id),
            "{name}: no activity yet is not the end of activity"
        );
        let first = core.hold_session(id).expect("window");
        std::thread::sleep(IDLE_TICK * 3);
        let second = core.hold_session(id).expect("second window");
        drop(first);
        std::thread::sleep(IDLE_TICK * 3);
        assert!(alive(id), "{name}: the second window keeps the session");
        drop(second);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while alive(id) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if enabled {
            assert!(
                !alive(id),
                "{name}: logged out after the last window closed"
            );
        } else {
            assert!(alive(id), "{name}: the option is off");
        }
    }
}




#[test]
fn connect_from_interface_and_ipv6_preference_apply_at_login() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("src");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let (rev, mut prefs) = core.get_profile_preferences("src").expect("prefs");
    prefs.options.connect_interface = "eth0".into();
    assert!(
        core.save_profile_preferences("src", rev, &prefs).is_err(),
        "not an IP address"
    );
    prefs.options.connect_interface = "127.0.0.2".into();
    prefs.options.ipv6 = true;
    core.save_profile_preferences("src", rev, &prefs)
        .expect("save prefs");
    let live = rt
        .block_on(core.login("src", None))
        .expect("login from 127.0.0.2");
    let o = live.session.options();
    assert_eq!(
        (o.prefer_ipv6, o.bind_address),
        (true, Some("127.0.0.2".parse().unwrap()))
    );
}


fn sshfs_for_tests() -> bool {
    if crate::mounts::sshfs_binary().is_some() {
        return true;
    }
    let local = std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".local/sshfs/usr/bin/sshfs");
    if local.is_file() {
        std::env::set_var("BROSSH_SSHFS", &local);
        return true;
    }
    false
}




#[test]
fn sshfs_mount_reads_writes_and_always_unmounts_cleanly() {
    if !ssh_transport::testing::sftp_server_available()
        || !sshfs_for_tests()
        || !std::path::Path::new("/dev/fuse").exists()
    {
        eprintln!("skipped: sftp-server, sshfs or /dev/fuse missing");
        return;
    }
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let remote = d.path().join("remote");
    std::fs::create_dir(&remote).expect("remote");
    std::fs::write(remote.join("hello.txt"), b"from the server\n").expect("seed");
    let port = rt.block_on(ssh_transport::testing::spawn_server_with_home(&remote));
    let mut p = profile("files");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let mnt = d.path().join("mnt");
    std::fs::create_dir(&mnt).expect("mnt");
    let (revision, mut preferences) = core.get_profile_preferences("files").expect("prefs");
    preferences.sftp.mountpoint = mnt.display().to_string();
    preferences.sftp.sshfs_options = vec!["cache=yes".into()];
    core.save_profile_preferences("files", revision, &preferences)
        .expect("save mount preferences");
    drop(core);
    let (tx, _rx) = std::sync::mpsc::channel();
    let core = Core::new(Paths::under(d.path()), rt.handle().clone(), tx).expect("reopen");
    core.unlock(b"correct horse")
        .expect("unlock reopened vault");
    let saved = core
        .get_profile_preferences("files")
        .expect("reload preferences")
        .1
        .sftp;
    assert_eq!(saved.mountpoint, mnt.display().to_string());
    assert_eq!(saved.sshfs_options, ["cache=yes"]);

    assert!(
        rt.block_on(core.sftp_mount("files", &mnt, false, false, "passive"))
            .is_err(),
        "bypass options refused"
    );
    assert!(
        validate_mount_options("rw").is_err(),
        "profile options cannot override read-only mode"
    );
    let reply = rt
        .block_on(core.execute(Command::SftpMount {
            profile: "files".into(),
        }))
        .expect("typed mount operation");
    let info: api::SftpMountInfo =
        serde_json::from_value(reply.data.expect("mount dto")).expect("decode mount dto");
    assert_eq!(info.mountpoint, mnt.display().to_string());
    assert!(crate::mounts::is_mounted(&mnt));
    assert_eq!(
        std::fs::read_to_string(mnt.join("hello.txt")).expect("read through the mount"),
        "from the server\n"
    );
    std::fs::write(mnt.join("back.txt"), b"written through the mount")
        .expect("write through the mount");
    assert_eq!(
        std::fs::read(remote.join("back.txt")).expect("landed remotely"),
        b"written through the mount"
    );
    let listed = core.mount_list();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].4, "listed as mounted");
    assert!(
        rt.block_on(core.sftp_mount("files", &mnt, false, false, ""))
            .is_err(),
        "no double mount"
    );


    let held = std::fs::File::open(mnt.join("hello.txt")).expect("hold a file open");
    rt.block_on(core.execute(Command::SftpUnmount {
        profile: "files".into(),
    }))
    .expect("typed unmount operation");
    drop(held);
    assert!(!crate::mounts::is_mounted(&mnt), "mountpoint is clean");
    assert_eq!(
        std::fs::read_dir(&mnt).expect("dir").count(),
        0,
        "nothing left in the folder"
    );
    assert!(core.mount_list().is_empty());


    let (revision, mut preferences) = core.get_profile_preferences("files").expect("prefs");
    preferences.sftp.read_only = true;
    core.save_profile_preferences("files", revision, &preferences)
        .expect("save read-only preference");
    rt.block_on(core.execute(Command::SftpMount {
        profile: "files".into(),
    }))
    .expect("mount read-only");
    assert!(
        std::fs::write(mnt.join("nope.txt"), b"x").is_err(),
        "read-only mount refuses writes"
    );
    let live = core.live_for("files").expect("live");
    rt.block_on(live.session.disconnect())
        .expect("drop the connection");
    let mut gone = false;
    for _ in 0..300 {
        if !crate::mounts::is_mounted(&mnt) {
            gone = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(gone, "connection loss leaves no stale mount");


    let (rev, mut prefs) = core.get_profile_preferences("files").expect("prefs");
    prefs.sftp.drive_mapping = true;
    prefs.sftp.mountpoint = mnt.display().to_string();
    prefs.sftp.read_only = false;
    core.save_profile_preferences("files", rev, &prefs)
        .expect("save");
    rt.block_on(core.close_session(live.id)).ok();
    rt.block_on(core.login("files", None))
        .expect("login mounts");
    assert!(crate::mounts::is_mounted(&mnt), "mounted at login");
    assert_eq!(
        std::fs::read_to_string(mnt.join("back.txt")).expect("read"),
        "written through the mount"
    );
    let live = core.live_for("files").expect("live");
    rt.block_on(core.close_session(live.id)).expect("logout");
    assert!(!crate::mounts::is_mounted(&mnt), "logout unmounts");
}

#[test]
fn sftp_filesystem_commands_change_the_remote_through_core() {
    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("files");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let root = d.path().join("remote");
    std::fs::create_dir(&root).expect("root");
    let at = |n: &str| root.join(n).display().to_string();
    exec(Command::SftpMakeDir {
        profile: "files".into(),
        path: at("dir"),
    })
    .expect("mkdir");
    assert!(root.join("dir").is_dir());
    exec(Command::SftpCreateFile {
        profile: "files".into(),
        path: at("dir/new.txt"),
    })
    .expect("create");
    assert!(root.join("dir/new.txt").is_file());
    exec(Command::SftpCreateLink {
        profile: "files".into(),
        location: SftpLinkLocation::Remote,
        link_path: at("dir/remote-link"),
        target_path: at("dir/new.txt"),
    })
    .expect("create remote link through SFTP");
    assert_eq!(
        std::fs::read_link(root.join("dir/remote-link")).expect("remote symlink"),
        root.join("dir/new.txt")
    );
    let local_link = root.join("dir/local-link");
    exec(Command::SftpCreateLink {
        profile: "files".into(),
        location: SftpLinkLocation::Local,
        link_path: local_link.display().to_string(),
        target_path: root.join("dir/new.txt").display().to_string(),
    })
    .expect("create local link through Core");
    assert_eq!(
        std::fs::read_link(&local_link).expect("local symlink"),
        root.join("dir/new.txt")
    );
    std::fs::write(root.join("dir/abc.txt"), b"abc").expect("hash input");
    for (algorithm, hex) in [
        (SftpHashAlgorithm::Md5, "900150983cd24fb0d6963f7d28e17f72"),
        (
            SftpHashAlgorithm::Sha1,
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ),
        (
            SftpHashAlgorithm::Sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            SftpHashAlgorithm::Sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
    ] {
        let reply = exec(Command::SftpHash {
            profile: "files".into(),
            path: at("dir/abc.txt"),
            algorithm,
        })
        .expect("hash through SFTP");
        let info: brossh_control::api::SftpHashInfo =
            serde_json::from_value(reply.data.expect("hash data")).expect("hash info");
        assert_eq!(
            (info.hex.as_str(), info.size, info.algorithm),
            (hex, 3, algorithm)
        );
    }
    assert!(
        exec(Command::SftpHash {
            profile: "files".into(),
            path: at("dir/missing.txt"),
            algorithm: SftpHashAlgorithm::Sha256,
        })
        .is_err(),
        "hashing a missing file fails"
    );
    let copy = |to: &str| {
        exec(Command::SftpCopy {
            profile: "files".into(),
            from_path: at("dir/abc.txt"),
            to_path: at(to),
        })
    };
    copy("dir/abc-copy.txt").expect("copy through SFTP");
    assert_eq!(
        std::fs::read(root.join("dir/abc-copy.txt")).expect("copy"),
        b"abc"
    );
    assert!(copy("dir/abc-copy.txt").is_err(), "copy never overwrites");
    assert!(exec(Command::SftpCopy {
        profile: "files".into(),
        from_path: at("dir/missing.txt"),
        to_path: at("dir/never.txt"),
    })
    .is_err());
    assert!(!root.join("dir/never.txt").exists());
    std::fs::remove_file(root.join("dir/abc-copy.txt")).expect("copy cleanup");
    std::fs::remove_file(root.join("dir/abc.txt")).expect("hash input cleanup");
    assert!(
        exec(Command::SftpCreateFile {
            profile: "files".into(),
            path: at("dir/new.txt")
        })
        .is_err(),
        "create-file refuses an existing path"
    );
    exec(Command::SftpRename {
        profile: "files".into(),
        from_path: at("dir/new.txt"),
        to_path: at("dir/moved.txt"),
    })
    .expect("rename");
    assert!(root.join("dir/moved.txt").is_file() && !root.join("dir/new.txt").exists());
    exec(Command::SftpRemoveFile {
        profile: "files".into(),
        path: at("dir/remote-link"),
    })
    .expect("remove remote link");
    std::fs::remove_file(&local_link).expect("remove local link");
    assert!(
        exec(Command::SftpRemoveDir {
            profile: "files".into(),
            path: at("dir")
        })
        .is_err(),
        "a non-empty directory is not removed"
    );
    exec(Command::SftpRemoveFile {
        profile: "files".into(),
        path: at("dir/moved.txt"),
    })
    .expect("rm");
    exec(Command::SftpRemoveDir {
        profile: "files".into(),
        path: at("dir"),
    })
    .expect("rmdir");
    assert!(!root.join("dir").exists());
}

#[test]
fn removing_an_active_transfer_cancels_it_and_releases_the_queue_runner() {
    use std::time::{Duration, Instant};

    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (dir, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let remote_root = dir.path().join("transfer-server");
    std::fs::create_dir(&remote_root).expect("remote root");
    let large_remote = remote_root.join("large.bin");
    std::fs::write(&large_remote, vec![0x5a; 30_000_000]).expect("large remote file");
    std::fs::write(remote_root.join("small.txt"), b"after cancellation")
        .expect("small remote file");

    let port = rt.block_on(ssh_transport::testing::spawn_server_with_home(&remote_root));
    let mut p = profile("cancel-transfer");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save profile");
    let exec = |command: Command| rt.block_on(core.execute(command));
    let session = rt
        .block_on(core.login("cancel-transfer", None))
        .expect("login")
        .id;
    let list = || -> Vec<api::QueuedTransferInfo> {
        serde_json::from_value(
            exec(Command::ListTransfers)
                .expect("list transfers")
                .data
                .expect("data"),
        )
        .expect("decode jobs")
    };
    let enqueue = |local: &std::path::Path, remote: &str| -> u64 {
        serde_json::from_value::<api::QueuedTransferInfo>(
            exec(Command::EnqueueTransfer {
                session,
                direction: brossh_control::TransferDirection::Download,
                local_path: local.display().to_string(),
                remote_path: remote.into(),
                if_exists: None,
                paused: true,
            })
            .expect("enqueue")
            .data
            .expect("job data"),
        )
        .expect("decode job")
        .id
    };
    let large = enqueue(&dir.path().join("cancelled.bin"), "large.bin");
    exec(Command::StartTransfer { id: large }).expect("start large transfer");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let job = list()
            .into_iter()
            .find(|job| job.id == large)
            .expect("large job");
        if job.state == "running" && job.done > 0 {
            break;
        }
        assert!(Instant::now() < deadline, "transfer did not begin: {job:?}");
        std::thread::sleep(Duration::from_millis(2));
    }
    exec(Command::RemoveTransfer { id: large }).expect("cancel active transfer");
    assert!(
        list().iter().all(|job| job.id != large),
        "cancelled job is removed"
    );

    let small_local = dir.path().join("after-cancel.txt");
    let small = enqueue(&small_local, "small.txt");
    exec(Command::StartTransfer { id: small }).expect("start next transfer");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let job = list()
            .into_iter()
            .find(|job| job.id == small)
            .expect("small job");
        if job.state == "done" {
            break;
        }
        assert!(
            job.state != "failed",
            "queue runner failed after cancellation: {job:?}"
        );
        assert!(
            Instant::now() < deadline,
            "next transfer did not finish: {job:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        std::fs::read(small_local).expect("read downloaded file"),
        b"after cancellation"
    );
}




#[test]
fn app_settings_are_core_owned_saved_applied_and_announced() {
    let (d, core, rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let mut s = core.app_settings();
    s.font_size = 17.0;
    s.popups.on_information = true;
    s.proxy.use_proxy = true;
    s.proxy.server = "proxy.lan".into();
    s.proxy.port = 3128;
    s.proxy.kind = ssh_transport::ProxyKind::HttpConnect;
    let saved: api::AppSettingsInfo = serde_json::from_value(
        rt.block_on(core.execute(Command::UpdateAppSettings {
            settings: serde_json::to_value(s.clone()).unwrap(),
        }))
        .expect("update command")
        .data
        .unwrap(),
    )
    .unwrap();
    assert_eq!(saved.settings["font_size"], 17.0);
    assert_eq!(
        core.proxy_settings().server,
        "proxy.lan",
        "proxy applied for new logins"
    );
    assert!(
        rx.try_iter().any(|e| e == UiEvent::SettingsChanged),
        "window told to reload"
    );
    assert!(rt
        .block_on(core.execute(Command::UpdateAppSettings {
            settings: serde_json::json!({"proxy":{"password":"must-not-cross-control"}}),
        }))
        .unwrap_err()
        .contains("secret material cannot be supplied"));
    let mut bad = s.clone();
    bad.proxy.server.clear();
    assert!(
        core.update_app_settings(bad).is_err(),
        "a proxy without a server is refused"
    );
    assert_eq!(
        core.app_settings().proxy.server,
        "proxy.lan",
        "nothing changed on refusal"
    );
    drop(core);
    let (tx, _rx2) = std::sync::mpsc::channel();
    let reopened = Core::new(Paths::under(d.path()), rt.handle().clone(), tx).expect("reopen");
    reopened.unlock(b"correct horse").expect("unlock");
    let back: api::AppSettingsInfo = serde_json::from_value(
        rt.block_on(reopened.execute(Command::GetAppSettings))
            .unwrap()
            .data
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            back.settings["font_size"].as_f64().unwrap(),
            back.settings["popups"]["on_information"].as_bool().unwrap(),
            back.settings["proxy"]["port"].as_u64().unwrap()
        ),
        (17.0, true, 3128)
    );
    assert_eq!(
        reopened.proxy_settings().kind,
        ssh_transport::ProxyKind::HttpConnect
    );
}

#[test]
fn proxy_commands_copy_and_clear_vault_credentials_without_wire_values() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    core.save_profile(profile("proxy-source"), Some("proxy-source-secret"), None)
        .expect("save password profile");
    let settings = serde_json::to_value(crate::settings::ProxySettings {
        use_proxy: true,
        kind: ssh_transport::ProxyKind::HttpConnect,
        server: "proxy.example".into(),
        port: 8080,
        username: "operator".into(),
        resolve_locally: true,
        bypass: "localhost".into(),
        ..Default::default()
    })
    .unwrap();
    rt.block_on(core.execute(Command::UpdateProxySettings { settings }))
        .expect("update proxy");
    assert_eq!(core.proxy_settings().server, "proxy.example");
    rt.block_on(core.execute(Command::SetProxyPasswordFromProfile {
        profile: "proxy-source".into(),
    }))
    .expect("copy vault secret by handle");
    assert_eq!(
        core.proxy_password().unwrap().as_str(),
        "proxy-source-secret"
    );
    let read: api::ProxySettingsInfo = serde_json::from_value(
        rt.block_on(core.execute(Command::GetProxySettings))
            .unwrap()
            .data
            .unwrap(),
    )
    .unwrap();
    assert!(read.configured);
    assert!(!serde_json::to_string(&read)
        .unwrap()
        .contains("proxy-source-secret"));

    let (revision, mut preferences) = core
        .get_profile_preferences("proxy-source")
        .expect("profile prefs");
    preferences.proxy = Some(vault_core::ProfileProxySettings {
        enabled: true,
        kind: vault_core::ProfileProxyKind::Socks5,
        server: "proxy.internal".into(),
        port: 1080,
        username: "alice".into(),
        resolve_locally: false,
        bypass: "*.internal".into(),
        ..Default::default()
    });
    let saved: api::ProfilePreferencesInfo = serde_json::from_value(
        rt.block_on(core.execute(Command::UpdateProfilePreferences {
            name: "proxy-source".into(),
            revision,
            preferences: preferences.clone(),
        }))
        .expect("save profile override")
        .data
        .unwrap(),
    )
    .unwrap();
    assert_eq!(saved.preferences.proxy, preferences.proxy);
    rt.block_on(core.execute(Command::SetProfileProxyPasswordFromProfile {
        profile: "proxy-source".into(),
    }))
    .expect("copy SSH credential into profile proxy slot");
    assert_eq!(
        core.profile_proxy_password("proxy-source")
            .unwrap()
            .as_str(),
        "proxy-source-secret"
    );
    let request = serde_json::to_string(&Command::SetProfileProxyPasswordFromProfile {
        profile: "proxy-source".into(),
    })
    .unwrap();
    assert!(!request.contains("proxy-source-secret"));
    rt.block_on(core.execute(Command::ClearProfileProxyPassword {
        profile: "proxy-source".into(),
    }))
    .expect("clear profile proxy credential");
    assert!(core
        .profile_proxy_password("proxy-source")
        .unwrap()
        .is_empty());

    rt.block_on(core.execute(Command::ClearProxyPassword))
        .expect("clear");
    assert!(core.proxy_password().unwrap().is_empty());
    let request = serde_json::to_string(&Command::SetProxyPasswordFromProfile {
        profile: "proxy-source".into(),
    })
    .unwrap();
    assert!(!request.contains("proxy-source-secret"));
}




#[test]
fn a_changed_host_key_is_accepted_in_one_decision_with_a_record() {
    let (_d, core, rx, rt) = core();
    core.test_trust_unknown_hosts.store(false, std::sync::atomic::Ordering::SeqCst);
    core.set_interactive(true);
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("moved");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let stale = keyring::Key::generate(keyring::KeyType::Ed25519, "old").expect("key");
    let line = format!(
        "[127.0.0.1]:{port} {}\n",
        stale.public_key().to_openssh().expect("pub")
    );
    core.manage_host_keys(KnownHostsOperation::Import { text: line })
        .expect("seed stale key");
    assert!(
        rt.block_on(core.login("moved", None)).is_err(),
        "the changed key is refused"
    );
    let presented = rx
        .try_iter()
        .find_map(|e| match e {
            UiEvent::HostKeyChanged { presented, .. } => Some(presented),
            _ => None,
        })
        .expect("mismatch reported with the presented key");
    assert!(
        rt.block_on(core.accept_changed_host_key("moved", "SHA256:not-it"))
            .is_err(),
        "only the presented key"
    );
    let accepted: api::ChangedHostKeyInfo = serde_json::from_value(
        rt.block_on(core.execute(Command::AcceptChangedHostKey {
            profile: "moved".into(),
            presented_sha256: presented.strip_prefix("SHA256:").unwrap().to_string(),
        }))
        .expect("accept via Core command")
        .data
        .unwrap(),
    )
    .unwrap();
    assert!(accepted.session.alive);
    assert_eq!(accepted.replaced.len(), 1, "{accepted:?}");
    assert_eq!(
        accepted.replaced[0].id.fingerprint,
        stale
            .public_key()
            .fingerprint(Default::default())
            .to_string()
    );
    let now = core.known_host_fingerprints("127.0.0.1", port);
    assert_eq!(
        now,
        vec![presented.clone()],
        "the presented key is now the trusted one"
    );
}

#[test]
fn a_changed_host_key_is_refused_and_preserved_in_headless_mode() {
    let (_d, core, _rx, rt) = core();
    core.test_trust_unknown_hosts.store(false, std::sync::atomic::Ordering::SeqCst);
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut p = profile("moved-headless");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let stale = keyring::Key::generate(keyring::KeyType::Ed25519, "old").expect("key");
    let line = format!(
        "[127.0.0.1]:{port} {}\n",
        stale.public_key().to_openssh().expect("pub")
    );
    core.manage_host_keys(KnownHostsOperation::Import { text: line })
        .expect("seed stale key");
    let before = core.known_host_fingerprints("127.0.0.1", port);
    let error = match rt.block_on(core.login("moved-headless", None)) {
        Ok(_) => panic!("headless login accepted a changed host key"),
        Err(error) => error,
    };
    assert!(error.contains("has changed"), "unexpected login failure: {error}");
    let now = core.known_host_fingerprints("127.0.0.1", port);
    assert_eq!(now, before, "a refused key must not replace the stored key");
}

#[test]
fn rdp_client_arguments() {
    assert_eq!(
        custom_rdp_lines(" audiomode:i:2 \n\nalternate shell:s:a:b\nhash:b:0aFF")
            .expect("valid"),
        ["audiomode:i:2", "alternate shell:s:a:b", "hash:b:0aFF"]
    );
    for bad in ["noformat", "x:i:notnum", "x:b:abc", ":s:v", "x:q:1"] {
        assert!(custom_rdp_lines(bad).is_err(), "{bad}");
    }
    assert!(custom_rdp_lines("ok:i:1\nbad")
        .unwrap_err()
        .contains("line 2"));
    assert_eq!(
        rdp_command("xfreerdp", 4000, "bob"),
        ["/v:127.0.0.1:4000", "/u:bob"]
    );
    assert_eq!(
        parse_rdp_endpoint("rdp.internal").unwrap(),
        HostPort {
            host: "rdp.internal".into(),
            port: 3389
        }
    );
    assert_eq!(
        parse_rdp_endpoint("rdp.internal:3390").unwrap(),
        HostPort {
            host: "rdp.internal".into(),
            port: 3390
        }
    );
    assert_eq!(
        parse_rdp_endpoint("[::1]:3391").unwrap(),
        HostPort {
            host: "::1".into(),
            port: 3391
        }
    );
    assert!(parse_rdp_endpoint("bad host").is_err());
    assert!(parse_rdp_endpoint("rdp.internal:bad").is_err());
    assert_eq!(
        rdp_command("remmina", 4000, "bob"),
        ["-c", "rdp://bob@127.0.0.1:4000"]
    );
    let mut prefs = vault_core::RdpPreferences {
        use_profile_auth: false,
        username: "alice".into(),
        domain: "WORK".into(),
        width: Some(1280),
        height: Some(720),
        share_clipboard: false,
        share_printers: true,
        profile_path: " /home/u/work.rdp ".into(),
        ..Default::default()
    };
    assert_eq!(
        rdp_command_for_preferences("xfreerdp", 4000, &prefs, "fallback"),
        [
            "/home/u/work.rdp",
            "/v:127.0.0.1:4000",
            "/u:alice",
            "/d:WORK",
            "/w:1280",
            "/h:720",
            "-clipboard",
            "/printer",
            "/smart-sizing",
        ]
    );
    prefs.use_profile_auth = true;
    prefs.profile_path.clear();
    assert_eq!(
        &rdp_command_for_preferences("xfreerdp", 4000, &prefs, "ssh-user")[..2],
        ["/v:127.0.0.1:4000", "/u:ssh-user"]
    );
}

#[test]
fn ftp_bridge_password_is_vault_only_and_write_only() {
    let (_dir, core, _events, _rt) = core();
    core.unlock(b"correct horse").expect("unlock");
    core.save_profile(profile("ftp"), Some("ssh-secret"), None)
        .expect("save profile");
    assert!(!core.ftp_password_is_set("ftp").unwrap());
    let reply = _rt
        .block_on(core.execute(Command::SetFtpPassword {
            name: "ftp".into(),
            password: Some(api::WriteOnlySecret::new("bridge-secret".into())),
        }))
        .expect("store through the shared control handler");
    assert_eq!(reply.detail.as_deref(), Some("FTP password stored"));
    assert!(!format!("{reply:?}").contains("bridge-secret"));
    assert!(core.ftp_password_is_set("ftp").unwrap());
    assert_eq!(&*core.ftp_password("ftp").unwrap(), "bridge-secret");
    _rt.block_on(core.execute(Command::SetFtpPassword {
        name: "ftp".into(),
        password: None,
    }))
    .expect("clear through the shared control handler");
    assert!(!core.ftp_password_is_set("ftp").unwrap());

    assert!(core.has_stored_password("ftp"));
    let cleared = _rt
        .block_on(core.execute(Command::ClearProfilePassword { name: "ftp".into() }))
        .expect("clear profile password through the shared control handler");
    assert_eq!(
        cleared.detail.as_deref(),
        Some("stored password cleared for profile ftp")
    );
    assert!(!core.has_stored_password("ftp"));
}

#[tokio::test]
async fn profile_local_command_spawns_through_linux_shell() {
    assert!(spawn_local_command("  ").unwrap().is_none());
    let mut child = spawn_local_command("exit 17").unwrap().unwrap();
    let status = child.wait().await.unwrap();
    assert_eq!(status.code(), Some(17));
}

#[test]
fn terminate_on_disconnect_kills_the_local_command_process_group() {
    use std::time::{Duration, Instant};

    let (dir, core, _events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut profile = profile("terminate-command");
    profile.port = port;
    core.save_profile(profile, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save profile");
    let (revision, mut preferences) = core
        .get_profile_preferences("terminate-command")
        .expect("read defaults");
    let pid_file = dir.path().join("command-child.pid");
    preferences.options.local_command =
        format!("sleep 60 & echo $! > '{}'; wait", pid_file.display());
    preferences.options.terminate_on_disconnect = true;
    core.save_profile_preferences("terminate-command", revision, &preferences)
        .expect("save command policy");
    drop(core);



    let (tx, _reopened_events) = std::sync::mpsc::channel();
    let core =
        Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("reopen core");
    core.unlock(b"correct horse")
        .expect("unlock reopened vault");
    assert!(
        core.get_profile_preferences("terminate-command")
            .expect("reopened preferences")
            .1
            .options
            .terminate_on_disconnect
    );
    let live = rt
        .block_on(core.login("terminate-command", None))
        .expect("login through Core");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pid_file.is_file() {
        assert!(Instant::now() < deadline, "local command did not launch");
        std::thread::sleep(Duration::from_millis(10));
    }
    let group = {
        let children = lock(&core.local_commands);
        nix::unistd::Pid::from_raw(
            children
                .get(&live.id)
                .and_then(tokio::process::Child::id)
                .expect("Core tracks the profile command") as i32,
        )
    };
    rt.block_on(async {
        core.close_session(live.id)
            .await
            .expect("disconnect through Core");
        tokio::time::timeout(Duration::from_secs(2), async {
            while nix::sys::signal::killpg(group, None).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("process group should terminate on disconnect");
    });
}

#[test]
fn challenges_are_answered_through_the_core() {
    let (_d, core, _rx, _rt) = core();
    assert!(core.challenges().is_empty());
    let answer = Answer::HostKey {
        sha256: "x".into(),
        answer: ssh_transport::HostKeyAnswer::Cancel,
    };
    assert_eq!(
        core.answer_challenge(1, answer, Some("gui")),
        Err(AnswerError::Unknown)
    );
    assert_eq!(core.attempt_for("web"), None);
    assert!(
        !core.cancel_attempt(7),
        "attempt ids are issued by logins only"
    );
}

#[test]
fn host_key_store_is_managed_through_the_core() {
    use ssh_transport::known_hosts::{KnownHostsOperation, KnownHostsOutput};
    let (_d, core, _rx, _rt) = core();
    match core
        .manage_host_keys(KnownHostsOperation::List)
        .expect("list")
    {
        KnownHostsOutput::Listed { entries, .. } => assert!(entries.is_empty()),
        other => panic!("unexpected {other:?}"),
    }
}


#[test]
fn cancelling_an_attempt_aborts_a_stalled_login() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("unlock");

    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    rt.spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let profile = Profile {
        certificate: None,
        name: "stall".into(),
        host: "127.0.0.1".into(),
        port,
        user: "u".into(),
        auth_method: vault_core::AuthMethod::Agent,
        secret_id: None,
        forwarding: Vec::new(),
        terminal: vault_core::TerminalPreferences {
            terminal_type: "xterm".into(),
            columns: 80,
            rows: 24,
        },
    };
    core.save_profile(profile, None, None).expect("save");
    let c2 = core.clone();
    let login = rt.spawn(async move { c2.login("stall", None).await.map(|_| ()) });
    let attempt = (0..200)
        .find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            core.attempt_for("stall")
        })
        .expect("attempt registered");
    assert!(core.cancel_attempt(attempt));
    let r = rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(5), login).await
    });
    assert_eq!(
        r.expect("aborted promptly").expect("join"),
        Err("Login aborted.".to_string())
    );
    assert_eq!(core.attempt_for("stall"), None, "the attempt is forgotten");
    assert!(!core.cancel_attempt(attempt));
}





#[test]
#[ignore]
fn control_commands_resolve_a_real_logins_questions() {
    let var = |k: &str| std::env::var(k).ok();
    let (Some(host), Some(user), Some(agent)) = (
        var("BROSSH_TEST_HOST"),
        var("BROSSH_TEST_USER"),
        var("BROSSH_TEST_AGENT"),
    ) else {
        eprintln!("skipped: BROSSH_TEST_HOST / _USER / _AGENT not set");
        return;
    };
    let port: u16 = var("BROSSH_TEST_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(22);
    std::env::set_var("SSH_AUTH_SOCK", &agent);
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("unlock");
    core.set_interactive(true);
    let profile = Profile {
        certificate: None,
        name: "live".into(),
        host,
        port,
        user,
        auth_method: vault_core::AuthMethod::Agent,
        secret_id: None,
        forwarding: Vec::new(),
        terminal: vault_core::TerminalPreferences {
            terminal_type: "xterm".into(),
            columns: 80,
            rows: 24,
        },
    };
    core.save_profile(profile, None, None).expect("save");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let start = || {
        let c2 = core.clone();
        rt.spawn(async move { c2.login("live", None).await.map(|l| l.id) })
    };
    let question = || -> api::ChallengeInfo {
        for _ in 0..500 {
            let reply = exec(Command::ListChallenges).expect("list");
            let list: Vec<api::ChallengeInfo> =
                serde_json::from_value(reply.data.expect("data")).expect("decode");
            if let Some(c) = list.into_iter().next() {
                return c;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("no question listed");
    };


    let login = start();
    let c = question();
    assert_eq!(c.kind, "host_key");
    let hk = c.host_key.clone().expect("host key facts");
    assert_eq!((hk.reason.as_str(), hk.port), ("unknown", port));
    assert!(
        exec(Command::AnswerHostKey {
            challenge: c.id,
            sha256: "not-it".into(),
            decision: brossh_control::HostKeyDecision::AcceptOnce
        })
        .is_err(),
        "a decision about another key is refused"
    );
    exec(Command::DeclineChallenge { challenge: c.id }).expect("decline");
    assert!(rt.block_on(login).expect("join").is_err());
    assert!(
        exec(Command::DeclineChallenge { challenge: c.id }).is_err(),
        "already resolved"
    );


    let login = start();
    let c = question();
    exec(Command::AnswerHostKey {
        challenge: c.id,
        sha256: c.host_key.expect("facts").sha256,
        decision: brossh_control::HostKeyDecision::AcceptOnce,
    })
    .expect("answer");
    let id = rt.block_on(login).expect("join").expect("connected");
    rt.block_on(core.close_session(id)).expect("logout");


    let login = start();
    let c = question();
    exec(Command::CancelLogin { attempt: c.attempt }).expect("cancel");
    assert_eq!(
        rt.block_on(login).expect("join"),
        Err("Login aborted.".to_string())
    );
    assert!(
        exec(Command::CancelLogin { attempt: c.attempt }).is_err(),
        "no longer in progress"
    );
}






#[test]
#[ignore]
fn transfer_queue_pauses_resumes_and_asks_over_control() {
    use std::time::{Duration, Instant};
    let var = |k: &str| std::env::var(k).ok();
    let (Some(host), Some(user), Some(agent)) = (
        var("BROSSH_TEST_HOST"),
        var("BROSSH_TEST_USER"),
        var("BROSSH_TEST_AGENT"),
    ) else {
        eprintln!("skipped: BROSSH_TEST_HOST / _USER / _AGENT not set");
        return;
    };
    let port: u16 = var("BROSSH_TEST_PORT")
        .and_then(|p| p.parse().ok())
        .unwrap_or(22);
    std::env::set_var("SSH_AUTH_SOCK", &agent);
    let (dir, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("unlock");
    let profile = Profile {
        certificate: None,
        name: "live".into(),
        host,
        port,
        user,
        auth_method: vault_core::AuthMethod::Agent,
        secret_id: None,
        forwarding: Vec::new(),
        terminal: vault_core::TerminalPreferences {
            terminal_type: "xterm".into(),
            columns: 80,
            rows: 24,
        },
    };
    core.save_profile(profile, None, None).expect("save");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let session = rt.block_on(core.login("live", None)).expect("login").id;
    let remote = format!("/tmp/brossh-queue-{}", std::process::id());
    let run = |cmd: String| {
        let r = exec(Command::RunCommand {
            profile: "live".into(),
            command: cmd,
            timeout_secs: Some(60),
        })
        .expect("run");
        let out: api::CommandOutput =
            serde_json::from_value(r.data.expect("data")).expect("decode");
        out.stdout
    };
    run(format!("head -c 30000000 /dev/urandom > {remote}.big"));
    let local = dir.path().join("big.bin");
    let list = || -> Vec<api::QueuedTransferInfo> {
        serde_json::from_value(
            exec(Command::ListTransfers)
                .expect("list")
                .data
                .expect("data"),
        )
        .expect("decode")
    };
    let job = |id: u64| list().into_iter().find(|j| j.id == id).expect("job listed");
    let wait = |id: u64, what: &str, done: &dyn Fn(&api::QueuedTransferInfo) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let j = job(id);
            if done(&j) {
                return j;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {j:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let enqueue = |direction, local: &std::path::Path, remote: &str, paused| -> u64 {
        let r = exec(Command::EnqueueTransfer {
            session,
            direction,
            local_path: local.display().to_string(),
            remote_path: remote.into(),
            if_exists: None,
            paused,
        })
        .expect("enqueue");
        serde_json::from_value::<api::QueuedTransferInfo>(r.data.expect("data"))
            .expect("decode")
            .id
    };


    let id = enqueue(
        brossh_control::TransferDirection::Download,
        &local,
        &format!("{remote}.big"),
        true,
    );
    assert_eq!(job(id).state, "paused", "queued paused");
    exec(Command::StartTransfer { id }).expect("start");
    wait(id, "progress", &|j| j.state == "running" && j.done > 0);
    exec(Command::PauseTransfer { id }).expect("pause");
    let paused = wait(id, "the pause", &|j| j.state == "paused");
    assert!(
        paused.done < 30_000_000,
        "paused before the end: {paused:?}"
    );
    exec(Command::StartTransfer { id }).expect("resume");
    let done = wait(id, "completion", &|j| {
        j.state == "done" || j.state == "failed"
    });
    assert_eq!(
        (done.state.as_str(), done.done),
        ("done", 30_000_000),
        "{done:?}"
    );
    let remote_sum = run(format!("sha256sum {remote}.big | cut -d' ' -f1"));
    let local_sum = std::process::Command::new("sha256sum")
        .arg(&local)
        .output()
        .expect("sha256sum")
        .stdout;
    assert_eq!(
        remote_sum.trim(),
        String::from_utf8_lossy(&local_sum)
            .split(' ')
            .next()
            .unwrap_or(""),
        "resumed file is identical"
    );


    let again = enqueue(
        brossh_control::TransferDirection::Download,
        &local,
        &format!("{remote}.big"),
        false,
    );
    wait(again, "the existing-target question", &|j| {
        j.state == "target_exists"
    });
    exec(Command::StartTransfer { id: again }).expect("overwrite");
    wait(again, "the overwrite", &|j| j.state == "done");


    let small = dir.path().join("small.txt");
    std::fs::write(&small, b"queued upload\n").expect("write");
    let up = enqueue(
        brossh_control::TransferDirection::Upload,
        &small,
        &format!("{remote}.up"),
        false,
    );
    wait(up, "the upload", &|j| j.state == "done");
    assert_eq!(run(format!("cat {remote}.up")), "queued upload\n");



    let cancelled_local = dir.path().join("cancelled.bin");
    let cancelled = enqueue(
        brossh_control::TransferDirection::Download,
        &cancelled_local,
        &format!("{remote}.big"),
        true,
    );
    exec(Command::StartTransfer { id: cancelled }).expect("start cancellable download");
    wait(cancelled, "cancellable transfer progress", &|j| {
        j.state == "running" && j.done > 0
    });
    exec(Command::RemoveTransfer { id: cancelled }).expect("cancel active transfer");
    assert!(
        list().iter().all(|j| j.id != cancelled),
        "removed job disappears"
    );
    let after_cancel_local = dir.path().join("after-cancel.txt");
    let after_cancel = enqueue(
        brossh_control::TransferDirection::Download,
        &after_cancel_local,
        &format!("{remote}.up"),
        false,
    );
    let recovered = wait(after_cancel, "next transfer after cancellation", &|j| {
        j.state == "done" || j.state == "failed"
    });
    assert_eq!(recovered.state, "done", "queue resumes after cancellation");
    assert_eq!(
        std::fs::read(&after_cancel_local).expect("downloaded file"),
        b"queued upload\n"
    );

    exec(Command::RemoveTransfer { id: up }).expect("remove");
    assert!(list().iter().all(|j| j.id != up));
    run(format!("rm -f {remote}.big {remote}.up"));
}



#[test]
#[ignore]
fn live_standing_server_forwards_local_remote_and_dynamic_traffic() {
    use std::{
        env,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        time::Duration,
    };
    let (Some(host), Some(user), Some(agent)) = (
        env::var("BROSSH_TEST_HOST").ok(),
        env::var("BROSSH_TEST_USER").ok(),
        env::var("BROSSH_TEST_AGENT").ok(),
    ) else {
        panic!("set BROSSH_TEST_HOST, BROSSH_TEST_USER and BROSSH_TEST_AGENT");
    };
    let ssh_port = env::var("BROSSH_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    env::set_var("SSH_AUTH_SOCK", agent);
    let free_port = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let local_port = free_port();
    let dynamic_port = free_port();
    let target = TcpListener::bind("127.0.0.1:0").expect("bind reverse-forward target");
    let target_port = target.local_addr().unwrap().port();
    let target_thread = std::thread::spawn(move || {
        let (mut stream, _) = target.accept().expect("remote forward connects to target");
        stream
            .write_all(b"through remote forward")
            .expect("write target response");
    });

    let (_dir, core, _events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let mut p = profile("live-forwards");
    p.host = host;
    p.port = ssh_port;
    p.user = user;
    p.auth_method = vault_core::AuthMethod::Agent;
    p.forwarding = vec![
        ForwardRule {
            direction: ForwardDirection::Local,
            bind_address: "127.0.0.1".into(),
            bind_port: local_port,
            target: Some(format!("127.0.0.1:{ssh_port}")),
            comment: String::new(),
            connect_interface: None,
        },
        ForwardRule {
            direction: ForwardDirection::Dynamic,
            bind_address: "127.0.0.1".into(),
            bind_port: dynamic_port,
            target: None,
            comment: String::new(),
            connect_interface: None,
        },
        ForwardRule {
            direction: ForwardDirection::Remote,
            bind_address: "127.0.0.1".into(),
            bind_port: 0,
            target: Some(format!("127.0.0.1:{target_port}")),
            comment: String::new(),
            connect_interface: None,
        },
    ];
    core.save_profile(p, None, None)
        .expect("save forwarding profile");
    let live = rt
        .block_on(core.login("live-forwards", None))
        .expect("SSH login with all forwards");
    let remote_port = lock(&live.forwards)
        .iter()
        .find_map(|forward| match &forward.state {
            ForwardState::Running(handle)
                if matches!(&forward.rule.direction, ForwardDirection::Remote) =>
            {
                handle.remote_port()
            }
            _ => None,
        })
        .and_then(|port| u16::try_from(port).ok())
        .expect("server-assigned remote port");
    for (port, label) in [(local_port, "local"), (dynamic_port, "dynamic")] {
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_ok(),
            "{label} listener accepts TCP"
        );
    }

    let mut local =
        TcpStream::connect(("127.0.0.1", local_port)).expect("connect local forward");
    local
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut banner = [0; 64];
    let n = local.read(&mut banner).expect("read forwarded SSH banner");
    assert!(
        std::str::from_utf8(&banner[..n])
            .unwrap()
            .starts_with("SSH-2.0-"),
        "local forward reaches SSH server"
    );

    let mut socks =
        TcpStream::connect(("127.0.0.1", dynamic_port)).expect("connect SOCKS listener");
    socks
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socks.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    socks.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0], "SOCKS5 no-auth negotiation");
    socks
        .write_all(&[
            5,
            1,
            0,
            1,
            127,
            0,
            0,
            1,
            (ssh_port >> 8) as u8,
            ssh_port as u8,
        ])
        .unwrap();
    let mut response = [0; 10];
    socks.read_exact(&mut response).unwrap();
    assert_eq!(&response[..2], &[5, 0], "SOCKS5 CONNECT succeeds");
    let n = socks
        .read(&mut banner)
        .expect("read SOCKS-forwarded SSH banner");
    assert!(
        std::str::from_utf8(&banner[..n])
            .unwrap()
            .starts_with("SSH-2.0-"),
        "dynamic forward reaches SSH server"
    );

    let mut remote =
        TcpStream::connect(("127.0.0.1", remote_port)).expect("connect server-side listener");
    remote
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut response = [0; 64];
    let n = remote
        .read(&mut response)
        .expect("read reverse-forward target response");
    assert_eq!(
        &response[..n],
        b"through remote forward",
        "remote forward reaches client-side target"
    );
    target_thread.join().expect("target thread");
    rt.block_on(core.close_session(live.id))
        .expect("close SSH session and forwards");
}



#[test]
#[ignore]
fn live_standing_server_reconnects_and_accepts_rotated_host_key() {
    use std::{
        env,
        process::Command as ProcessCommand,
        time::{Duration, Instant},
    };
    struct RestartOnDrop;
    impl Drop for RestartOnDrop {
        fn drop(&mut self) {
            let _ = ProcessCommand::new("/home/devops/sshtest/ctl.sh")
                .arg("start")
                .status();
        }
    }
    let _restart_on_exit = RestartOnDrop;
    let (Some(host), Some(user), Some(agent)) = (
        env::var("BROSSH_TEST_HOST").ok(),
        env::var("BROSSH_TEST_USER").ok(),
        env::var("BROSSH_TEST_AGENT").ok(),
    ) else {
        panic!("set BROSSH_TEST_HOST, BROSSH_TEST_USER and BROSSH_TEST_AGENT");
    };
    let port = env::var("BROSSH_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    env::set_var("SSH_AUTH_SOCK", agent);
    let (_dir, core, _events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let mut p = profile("live-reconnect");
    p.host = host;
    p.port = port;
    p.user = user;
    p.auth_method = vault_core::AuthMethod::Agent;
    core.save_profile(p, None, None).expect("save profile");
    let (revision, mut prefs) = core
        .get_profile_preferences("live-reconnect")
        .expect("preferences");
    prefs.options.reconnect = true;
    prefs.options.reconnect_timeout_secs = 1;
    core.save_profile_preferences("live-reconnect", revision, &prefs)
        .expect("enable reconnect");
    let first = rt
        .block_on(core.login("live-reconnect", None))
        .expect("initial live SSH login")
        .id;

    assert!(
        ProcessCommand::new("/home/devops/sshtest/ctl.sh")
            .arg("stop")
            .status()
            .unwrap()
            .success(),
        "stop dedicated test sshd"
    );
    std::thread::sleep(Duration::from_millis(1800));
    assert!(
        ProcessCommand::new("/home/devops/sshtest/ctl.sh")
            .arg("start")
            .status()
            .unwrap()
            .success(),
        "restart dedicated test sshd"
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let reconnected = loop {
        if let Some(live) = core.live_for("live-reconnect") {
            if live.id != first {
                break live.id;
            }
        }
        assert!(
            Instant::now() < deadline,
            "Core did not reconnect after the test sshd restart"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    rt.block_on(core.close_session(reconnected))
        .expect("close reconnected session");

    assert!(
        ProcessCommand::new("/home/devops/sshtest/ctl.sh")
            .arg("stop")
            .status()
            .unwrap()
            .success(),
        "stop before key rotation"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
        assert!(
            Instant::now() < deadline,
            "test sshd stopped before rotating host key"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        ProcessCommand::new("/home/devops/sshtest/ctl.sh")
            .arg("rotate")
            .status()
            .unwrap()
            .success(),
        "rotate dedicated test host key"
    );
    assert!(
        ProcessCommand::new("/home/devops/sshtest/ctl.sh")
            .arg("start")
            .status()
            .unwrap()
            .success(),
        "start with rotated host key"
    );
    let fingerprint = ProcessCommand::new("ssh-keygen")
        .args([
            "-lf",
            "/home/devops/sshtest/etc/ssh_host_ed25519_key.pub",
            "-E",
            "sha256",
        ])
        .output()
        .expect("read rotated key fingerprint");
    assert!(
        fingerprint.status.success(),
        "ssh-keygen fingerprint command"
    );
    let line = String::from_utf8(fingerprint.stdout).expect("fingerprint utf8");
    let fingerprint = line.split_whitespace().nth(1).expect("SHA256 fingerprint");
    let (live, replaced) = rt
        .block_on(core.accept_changed_host_key("live-reconnect", fingerprint))
        .expect("one-call changed-host-key acceptance");
    assert_eq!(replaced.len(), 1, "the replaced trust record is returned");
    rt.block_on(core.close_session(live.id))
        .expect("close post-rotation session");
}



#[test]
#[ignore]
fn live_standing_server_connects_through_socks5_and_http_connect_proxies() {
    use std::{env, time::Duration};
    async fn one_shot_proxy(kind: ssh_transport::ProxyKind) -> u16 {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.expect("proxy accept");
            let target = if kind == ssh_transport::ProxyKind::Socks5 {
                let mut hello = [0; 2];
                client.read_exact(&mut hello).await.expect("SOCKS greeting");
                let mut methods = vec![0; hello[1] as usize];
                client
                    .read_exact(&mut methods)
                    .await
                    .expect("SOCKS methods");
                client
                    .write_all(&[5, 0])
                    .await
                    .expect("SOCKS no-auth selection");
                let mut request = [0; 4];
                client
                    .read_exact(&mut request)
                    .await
                    .expect("SOCKS CONNECT");
                assert_eq!(&request[..3], &[5, 1, 0]);
                let host = match request[3] {
                    1 => {
                        let mut addr = [0; 4];
                        client.read_exact(&mut addr).await.expect("SOCKS IPv4");
                        std::net::Ipv4Addr::from(addr).to_string()
                    }
                    3 => {
                        let n = client.read_u8().await.expect("SOCKS domain length") as usize;
                        let mut name = vec![0; n];
                        client.read_exact(&mut name).await.expect("SOCKS domain");
                        String::from_utf8(name).expect("SOCKS host UTF-8")
                    }
                    atyp => panic!("unexpected SOCKS address type {atyp}"),
                };
                let port = client.read_u16().await.expect("SOCKS target port");
                (host, port, true)
            } else {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(client.read_u8().await.expect("HTTP CONNECT header"));
                    assert!(head.len() < 8192, "bounded CONNECT header");
                }
                let line = String::from_utf8(head).expect("CONNECT UTF-8");
                let authority = line
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap();
                let (host, port) = authority.rsplit_once(':').expect("CONNECT host:port");
                (host.to_owned(), port.parse().expect("CONNECT port"), false)
            };
            let mut upstream = TcpStream::connect((target.0.as_str(), target.1))
                .await
                .expect("proxy upstream SSH server");
            if !target.2 {
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .expect("CONNECT success");
            } else {
                client
                    .write_all(&[
                        5,
                        0,
                        0,
                        1,
                        127,
                        0,
                        0,
                        1,
                        (target.1 >> 8) as u8,
                        target.1 as u8,
                    ])
                    .await
                    .expect("SOCKS success");
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        port
    }

    let (Some(host), Some(user), Some(agent)) = (
        env::var("BROSSH_TEST_HOST").ok(),
        env::var("BROSSH_TEST_USER").ok(),
        env::var("BROSSH_TEST_AGENT").ok(),
    ) else {
        panic!("set BROSSH_TEST_HOST, BROSSH_TEST_USER and BROSSH_TEST_AGENT");
    };
    let ssh_port = env::var("BROSSH_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    env::set_var("SSH_AUTH_SOCK", agent);
    let (_dir, core, _events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let mut p = profile("live-proxy");
    p.host = host;
    p.port = ssh_port;
    p.user = user;
    p.auth_method = vault_core::AuthMethod::Agent;
    core.save_profile(p, None, None).expect("save profile");
    for kind in [
        ssh_transport::ProxyKind::Socks5,
        ssh_transport::ProxyKind::HttpConnect,
    ] {
        let proxy_port = rt.block_on(one_shot_proxy(kind));
        let mut settings = core.app_settings();
        settings.proxy = crate::settings::ProxySettings {
            use_proxy: true,
            kind,
            server: "127.0.0.1".into(),
            port: proxy_port,
            username: String::new(),
            resolve_locally: false,
            bypass: String::new(),
            ..Default::default()
        };
        core.update_app_settings(settings)
            .expect("save global proxy");
        let live = rt
            .block_on(core.login("live-proxy", None))
            .unwrap_or_else(|error| {
                panic!("Core SSH login through {} failed: {error}", kind.label())
            });
        rt.block_on(core.close_session(live.id))
            .expect("close proxied session");


        let mut global = core.app_settings();
        global.proxy.use_proxy = false;
        core.update_app_settings(global)
            .expect("disable global proxy");
        let profile_proxy_port = rt.block_on(one_shot_proxy(kind));
        let (revision, mut preferences) = core
            .get_profile_preferences("live-proxy")
            .expect("profile preferences");
        preferences.proxy = Some(vault_core::ProfileProxySettings {
            enabled: true,
            kind: match kind {
                ssh_transport::ProxyKind::Socks4 => vault_core::ProfileProxyKind::Socks4,
                ssh_transport::ProxyKind::Socks5 => vault_core::ProfileProxyKind::Socks5,
                ssh_transport::ProxyKind::HttpConnect => {
                    vault_core::ProfileProxyKind::HttpConnect
                }
            },
            server: "127.0.0.1".into(),
            port: profile_proxy_port,
            username: String::new(),
            resolve_locally: false,
            bypass: String::new(),
            ..Default::default()
        });
        core.save_profile_preferences("live-proxy", revision, &preferences)
            .expect("save profile proxy override");
        let live = rt
            .block_on(core.login("live-proxy", None))
            .unwrap_or_else(|error| {
                panic!("profile SSH login through {} failed: {error}", kind.label())
            });
        rt.block_on(core.close_session(live.id))
            .expect("close profile-proxied session");
        let (revision, mut preferences) = core
            .get_profile_preferences("live-proxy")
            .expect("profile preferences");
        preferences.proxy = None;
        core.save_profile_preferences("live-proxy", revision, &preferences)
            .expect("clear profile override for next kind");
        std::thread::sleep(Duration::from_millis(50));
    }
}



#[test]
#[ignore]
fn ftp_bridge_round_trips_against_standing_ssh_server() {
    use std::{
        env, fs,
        process::Command as ProcessCommand,
        time::{Duration, Instant},
    };

    let (Some(host), Some(user), Some(agent)) = (
        env::var("BROSSH_TEST_HOST").ok(),
        env::var("BROSSH_TEST_USER").ok(),
        env::var("BROSSH_TEST_AGENT").ok(),
    ) else {
        panic!("set BROSSH_TEST_HOST, BROSSH_TEST_USER and BROSSH_TEST_AGENT");
    };
    let port = env::var("BROSSH_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    env::set_var("SSH_AUTH_SOCK", agent);
    let (dir, core, _events, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let mut p = profile("live-ftp");
    p.host = host;
    p.port = port;
    p.user = user;
    p.auth_method = vault_core::AuthMethod::Agent;
    core.save_profile(p, None, None).expect("save profile");
    core.set_ftp_password("live-ftp", "bridge-test-password")
        .expect("set bridge password");
    let (revision, mut preferences) = core
        .get_profile_preferences("live-ftp")
        .expect("preferences");
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve FTP port");
    preferences.services.ftp_bridge = true;
    preferences.services.ftp_listen_interface = "127.0.0.1".into();
    preferences.services.ftp_port = probe.local_addr().unwrap().port();
    preferences.services.pasv_min = 0;
    preferences.services.pasv_max = 0;
    drop(probe);
    let ftp_port = preferences.services.ftp_port;
    core.save_profile_preferences("live-ftp", revision, &preferences)
        .expect("save FTP settings");
    let live = rt
        .block_on(core.login("live-ftp", None))
        .expect("SSH and Core FTP bridge login");

    let ftp = format!("ftp://127.0.0.1:{ftp_port}");
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(format!("127.0.0.1:{ftp_port}")).is_err() {
        assert!(
            Instant::now() < deadline,
            "Core FTP listener did not become ready"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let curl = |args: &[&str]| {
        ProcessCommand::new("curl")
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--user",
                "vsshtest:bridge-test-password",
            ])
            .args(args)
            .output()
            .expect("run curl")
    };
    let listing = curl(&[&format!("{ftp}/")]);
    assert!(
        listing.status.success(),
        "FTP LIST: {}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let listing = String::from_utf8_lossy(&listing.stdout);
    assert!(
        listing.contains("home"),
        "LIST should show the standing-server home: {listing}"
    );
    let content_url = format!("{ftp}/home/vsshtest/content");
    let listing = curl(&[&format!("{content_url}/")]);
    assert!(
        listing.status.success(),
        "FTP LIST content: {}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let listing = String::from_utf8_lossy(&listing.stdout);
    assert!(
        listing.contains("readme.txt") && listing.contains("blob.bin"),
        "LIST should show standing-server content: {listing}"
    );

    let local_upload = dir.path().join("live-ftp-upload.txt");
    fs::write(&local_upload, b"stored through Core FTP -> SSH SFTP\n").expect("write fixture");
    let local_upload = local_upload.to_string_lossy().into_owned();
    let remote_upload = format!("{content_url}/brossh-live-upload.txt");
    let stored = curl(&["--upload-file", &local_upload, &remote_upload]);
    assert!(
        stored.status.success(),
        "FTP STOR: {}",
        String::from_utf8_lossy(&stored.stderr)
    );

    let local_download = dir.path().join("live-ftp-download.txt");
    let local_download_arg = local_download.to_string_lossy().into_owned();
    let retrieved = curl(&[
        "--output",
        &local_download_arg,
        &format!("{content_url}/brossh-live-upload.txt"),
    ]);
    assert!(
        retrieved.status.success(),
        "FTP RETR: {}",
        String::from_utf8_lossy(&retrieved.stderr)
    );
    assert_eq!(
        fs::read(local_download).expect("read RETR"),
        b"stored through Core FTP -> SSH SFTP\n"
    );
    let cancellation_payload = dir.path().join("live-ftp-cancel.bin");
    fs::write(&cancellation_payload, vec![0x5a; 16 * 1024 * 1024])
        .expect("write large fixture");
    let cancellation_payload = cancellation_payload.to_string_lossy().into_owned();
    let cancelled_remote = format!("{content_url}/brossh-cancelled-upload.bin");
    let mut upload = ProcessCommand::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--user",
            "vsshtest:bridge-test-password",
            "--limit-rate",
            "128k",
            "--upload-file",
            &cancellation_payload,
            &cancelled_remote,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start rate-limited FTP upload");
    std::thread::sleep(Duration::from_millis(500));
    upload.kill().expect("cancel FTP upload");
    let cancelled = upload.wait().expect("wait for cancelled FTP upload");
    assert!(
        !cancelled.success(),
        "curl should report the aborted upload"
    );
    std::thread::sleep(Duration::from_millis(150));
    let sftp = rt
        .block_on(live.session.sftp())
        .expect("SFTP verify cancellation");
    let partial = rt
        .block_on(sftp.stat("/home/vsshtest/content/brossh-cancelled-upload.bin"))
        .expect("partial file remains after cancel");
    assert!(
        partial.size > 0 && partial.size < 16 * 1024 * 1024,
        "cancel stops mid-transfer, left {} bytes",
        partial.size
    );
    rt.block_on(sftp.remove_file("/home/vsshtest/content/brossh-cancelled-upload.bin"))
        .expect("remove cancelled partial");
    rt.block_on(core.close_session(live.id))
        .expect("close Core session");
}




#[test]
fn profile_crud_over_control_uses_revisions() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("unlock");
    let exec = |c: Command| rt.block_on(core.execute(c));
    let draft = |name: &str, host: &str| api::ProfileDraft {
        name: name.into(),
        host: host.into(),
        port: 22,
        user: "me".into(),
        auth_method: api::ProfileAuthMethod::Password,
        key_id: None,
        forwarding: Vec::new(),
        terminal_type: "xterm".into(),
        columns: 80,
        rows: 24,
    };
    let info = |r: Reply| -> api::ProfileInfo {
        serde_json::from_value(r.data.expect("data")).expect("decode")
    };
    let created = info(
        exec(Command::CreateProfile {
            profile: draft("web", "a.example"),
            password: Some(api::WriteOnlySecret::new("pw1".into())),
        })
        .expect("create"),
    );
    assert_eq!((created.revision, created.host.as_str()), (1, "a.example"));
    assert!(core.has_stored_password("web"));
    assert!(
        exec(Command::CreateProfile {
            profile: draft("web", "b.example"),
            password: None
        })
        .is_err(),
        "names are unique"
    );

    let updated = info(
        exec(Command::UpdateProfile {
            name: "web".into(),
            revision: 1,
            profile: draft("web", "b.example"),
            password: None,
        })
        .expect("update"),
    );
    assert_eq!(
        (updated.revision, updated.id.as_str()),
        (2, created.id.as_str()),
        "same identity, next revision"
    );
    let stale = exec(Command::UpdateProfile {
        name: "web".into(),
        revision: 1,
        profile: draft("web", "c.example"),
        password: None,
    });
    assert!(
        stale.unwrap_err().contains("changed elsewhere"),
        "a stale revision is refused"
    );


    let renamed = info(
        exec(Command::UpdateProfile {
            name: "web".into(),
            revision: 2,
            profile: draft("site", "b.example"),
            password: None,
        })
        .expect("rename"),
    );
    assert_eq!(renamed.name, "site");
    assert!(core.has_stored_password("site") && !core.has_stored_password("web"));


    let mut p = core
        .profiles()
        .expect("profiles")
        .into_iter()
        .find(|p| p.name == "site")
        .expect("site");
    p.host = "d.example".into();
    core.save_profile(p, None, Some("site")).expect("gui save");
    let listed: Vec<api::ProfileInfo> = serde_json::from_value(
        exec(Command::ListProfiles)
            .expect("list")
            .data
            .expect("data"),
    )
    .expect("decode");
    assert_eq!(
        (listed[0].revision, listed[0].host.as_str()),
        (4, "d.example")
    );

    assert!(
        exec(Command::DeleteProfile {
            name: "site".into(),
            revision: 3
        })
        .is_err(),
        "stale delete refused"
    );
    exec(Command::DeleteProfile {
        name: "site".into(),
        revision: 4,
    })
    .expect("delete");
    assert!(!core.has_stored_password("site"), "its password goes too");
    assert!(core.profiles().expect("profiles").is_empty());
}

#[test]
fn locked_vault_is_an_error_value() {
    let (_d, core, _rx, rt) = core();
    assert!(!core.is_unlocked());
    assert!(core.profiles().unwrap_err().contains("locked"));
    let r = rt.block_on(core.execute(Command::Login {
        profile: "web".into(),
    }));
    assert!(r.unwrap_err().contains("locked"));
}

#[test]
fn vault_events_follow_successful_transitions_only() {
    let (_d, core, _rx, rt) = core();
    let mut events = core.events();
    core.unlock(b"correct horse").expect("create");
    let unlocked = rt.block_on(events.next()).expect("unlock event");
    assert_eq!(unlocked.kind, LifecycleKind::VaultUnlocked);
    core.lock_vault();
    core.lock_vault();
    let locked = rt.block_on(events.next()).expect("lock event");
    assert_eq!(locked.kind, LifecycleKind::VaultLocked);
    assert!(core.unlock(b"wrong password").is_err());
    core.unlock(b"correct horse").expect("reopen");
    let reopened = rt.block_on(events.next()).expect("reopen event");
    assert_eq!(reopened.kind, LifecycleKind::VaultUnlocked);
    assert_eq!(reopened.seq, locked.seq + 1);
    assert!(!serde_json::to_string(&reopened)
        .expect("encode")
        .contains("correct horse"));
}

#[test]
fn vault_unlock_rate_limits_repeated_wrong_passwords() {
    let (_dir, core, _rx, _rt) = core();
    core.unlock(b"correct horse battery staple")
        .expect("create vault");
    core.lock_vault();
    for attempt in 1..5 {
        let error = core.unlock(b"wrong password").unwrap_err();
        assert!(
            error.contains("wrong master password; check it and try again"),
            "{attempt}: {error}"
        );
    }
    let fifth = core.unlock(b"wrong password").unwrap_err();
    assert!(fifth.contains("wait 30 seconds"), "{fifth}");
    let sixth = core.unlock(b"correct horse battery staple").unwrap_err();
    assert!(
        sixth.contains("wait") && sixth.contains("then try again"),
        "{sixth}"
    );
    assert!(!core.is_unlocked());
}

#[test]
fn unlock_create_and_reopen() {
    let (_d, core, _rx, _rt) = core();
    assert!(!core.vault_exists());
    assert!(
        core.unlock(b"short").is_err(),
        "weak first password refused"
    );
    core.unlock(b"correct horse").expect("create");
    assert!(core.vault_exists());
    core.lock_vault();
    assert_eq!(
        core.unlock(b"wrong password").unwrap_err(),
        "wrong master password; check it and try again"
    );
    core.unlock(b"correct horse").expect("reopen");
}

#[test]
fn explicit_repair_command_prunes_settings_and_keeps_the_survivor_id() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").unwrap();
    let mut kept = profile("keeper");
    kept.host = "127.0.0.01".into();
    core.write_profile(kept.clone(), Some("kept-password"), None)
        .unwrap();
    let mut duplicate = kept.clone();
    duplicate.name = "keeper (2)".into();
    duplicate.host = "127.0.0.1".into();
    duplicate.user = "other-user".into();
    let duplicate_record = core.write_profile(duplicate, None, None).unwrap();


    let mut legacy = duplicate_record.profile.clone();
    legacy.user = kept.user.clone();
    assert_eq!(legacy.identity_key(), kept.identity_key());
    rusqlite::Connection::open(core.paths.vault())
        .unwrap()
        .execute(
            "UPDATE profiles SET data=?1,revision=99 WHERE id=?2",
            rusqlite::params![serde_json::to_string(&legacy).unwrap(), duplicate_record.id],
        )
        .unwrap();
    let kept_record = core
        .with_vault(|v| v.get_profile_record("keeper").map_err(vault_error))
        .unwrap();
    let mut settings = core.app_settings();
    for info in core.profile_infos().unwrap() {
        settings.server_park.ensure_row(info.id);
    }
    settings.server_park.ensure_row("already-dangling");
    core.update_app_settings(settings.clone()).unwrap();
    let mut legacy_trust = String::new();
    for (host, name) in [("127.0.0.01", "trust-a"), ("127.0.0.1", "trust-b")] {
        let key = core
            .generate_key(keyring::KeyType::Ed25519, name, "repair-test")
            .unwrap();
        legacy_trust.push_str(&format!("[{host}]:1 {}\n", key.public_openssh));
    }


    std::fs::write(core.paths.known_hosts(), legacy_trust).unwrap();
    *lock(&core.known_hosts) = KnownHosts::open(core.paths.known_hosts()).unwrap();
    let report = rt
        .block_on(core.execute(brossh_control::Command::DedupeProfiles { dry_run: true }))
        .unwrap();
    assert!(report.detail.is_some());
    let plan: Vec<vault_core::ProfileDedupeGroup> =
        serde_json::from_value(report.data.unwrap()).unwrap();
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].kept_name, "keeper");
    assert_eq!(plan[0].kept_id, kept_record.id);
    assert_eq!(plan[0].removed_ids, [duplicate_record.id]);
    assert_eq!(plan[0].keys_retained, 2);
    assert_eq!(core.profile_infos().unwrap().len(), 2);
    assert_eq!(core.app_settings(), settings);
    rt.block_on(core.execute(brossh_control::Command::DedupeProfiles { dry_run: false }))
        .unwrap();
    let profiles = core.profile_infos().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].id, kept_record.id);
    assert_eq!(core.app_settings().server_park.rows.len(), 1);
    assert!(core
        .app_settings()
        .server_park
        .rows
        .contains_key(&kept_record.id));
    assert_eq!(
        crate::settings::Settings::load(&core.paths.settings())
            .unwrap()
            .server_park
            .rows
            .len(),
        1
    );
    assert!(core.has_stored_password("keeper"));
    assert_eq!(core.known_host_fingerprints("127.0.0.01", 1).len(), 2);
    assert_eq!(core.known_host_fingerprints("127.0.0.1", 1).len(), 2);
}

#[test]
fn creating_a_canonical_identity_alias_merges_and_renames() {
    let (_d, core, _rx, _rt) = core();
    core.unlock(b"correct horse").unwrap();
    let mut first = profile("original");
    first.host = "127.0.0.01".into();
    let original = core
        .write_profile(first.clone(), Some("secret"), None)
        .unwrap();
    let mut alias = first;
    alias.name = "alias".into();
    alias.host = "127.0.0.1".into();
    alias.terminal.columns += 1;
    let saved = core.write_profile(alias, None, None).unwrap();
    assert_eq!(saved.profile.name, "alias");
    assert_eq!(saved.id, original.id);
    assert_eq!(saved.revision, original.revision + 1);
    assert_eq!(core.profiles().unwrap().len(), 1);
}

#[test]
fn profiles_store_password_as_secret_and_rename_moves_it() {
    let (_d, core, _rx, _rt) = core();
    core.unlock(b"correct horse").expect("create");
    core.save_profile(profile("web"), Some("pw1"), None)
        .expect("save");
    let original = core
        .with_vault(|v| v.get_profile_record("web").map_err(vault_error))
        .unwrap();
    let p = core.profile("web").expect("get");
    core.save_profile(p.clone(), Some("pw2"), Some("web"))
        .expect("password-only update");
    assert_eq!(p.secret_id.as_deref(), Some("password:web"));

    let resaved = core.write_profile(profile("web"), None, None).unwrap();
    assert_eq!(resaved.id, original.id);
    assert_eq!(resaved.revision, original.revision + 2);
    assert_eq!(core.profiles().unwrap().len(), 1);
    let mut collision = profile("web");
    collision.user = "different-user".into();
    assert!(core
        .save_profile(collision, None, None)
        .unwrap_err()
        .contains("different host identity"));

    let mut renamed = p.clone();
    renamed.name = "web2".into();
    core.save_profile(renamed, None, Some("web"))
        .expect("rename");
    assert!(core.profile("web").is_err());
    let renamed_record = core
        .with_vault(|v| v.get_profile_record("web2").map_err(vault_error))
        .unwrap();
    assert_eq!(renamed_record.id, original.id);
    assert_eq!(renamed_record.revision, resaved.revision + 1);
    core.with_vault(|v| {
        assert!(v.get_secret("password:web").is_err());
        Ok(())
    })
    .unwrap();
    let (_, creds) = core
        .with_vault(|v| ssh_transport::resolve(&*v, "web2").map_err(|e| e.to_string()))
        .expect("resolve");
    assert!(matches!(creds, ssh_transport::Credentials::Password(p) if p.as_str() == "pw2"));
    core.delete_profile("web2").expect("delete");
    assert!(core.profiles().expect("list").is_empty());
}

#[test]
fn keys_generate_export_and_guard_deletion() {
    let (_d, core, _rx, _rt) = core();
    core.unlock(b"correct horse").expect("create");
    let k = core
        .generate_key(keyring::KeyType::Ed25519, "work", "me@host")
        .expect("generate");
    assert!(k.public_openssh.starts_with("ssh-ed25519 "));
    assert!(core
        .generate_key(keyring::KeyType::Ed25519, "work", "")
        .is_err());
    let rfc = core
        .export_public(&k.id, keyring::PublicFormat::Rfc4716)
        .expect("export");
    assert!(rfc.contains("BEGIN SSH2 PUBLIC KEY"));

    let mut p = profile("web");
    p.auth_method = AuthMethod::PublicKey;
    p.secret_id = Some(k.id.clone());
    core.save_profile(p, None, None).expect("save");
    assert!(core.delete_key(&k.id).unwrap_err().contains("web"));

    let (_, creds) = core
        .with_vault(|v| ssh_transport::resolve(&*v, "web").map_err(|e| e.to_string()))
        .expect("resolve");
    assert!(matches!(
        creds,
        ssh_transport::Credentials::PublicKey { .. }
    ));
    core.delete_profile("web").expect("delete profile");
    core.delete_key(&k.id).expect("delete key");
    assert!(core.keys().is_empty());
    assert!(KeyIndex::load(&core.paths.key_index())
        .expect("index")
        .keys
        .is_empty());
}

#[test]
fn locked_vault_error_does_not_suggest_an_unknown_command() {
    let (_d, core, _rx, _rt) = core();
    let error = core.with_vault(|_| Ok(())).unwrap_err();
    assert!(error.contains("BroSSH window"), "{error}");
    assert!(!error.contains("brossh vault unlock"), "{error}");
}

#[test]
fn new_terminal_requires_a_gui() {
    let (_d, core, _rx, rt) = core();
    let error = rt
        .block_on(core.execute(Command::NewTerminal {
            profile: "missing".into(),
        }))
        .unwrap_err();
    assert!(error.contains("GUI"), "{error}");
}

#[test]
fn control_commands_without_a_session() {
    let (_d, core, rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let r = rt.block_on(core.execute(Command::OpenControlPanel));
    assert_eq!(r, Ok(Reply::none()));
    let r = rt.block_on(core.execute(Command::Logout {
        profile: "web".into(),
    }));
    assert!(r.unwrap_err().contains("no open session"));
    let r = rt.block_on(core.execute(Command::NewTerminal {
        profile: "missing".into(),
    }));
    assert!(r.is_err());

    core.save_profile(profile("down"), Some("pw"), None)
        .expect("save");
    let r = rt.block_on(core.execute(Command::Login {
        profile: "down".into(),
    }));
    assert!(r.unwrap_err().contains("could not connect"));
    let events: Vec<UiEvent> = rx.try_iter().collect();
    assert!(events.contains(&UiEvent::ShowWindow));
    let r = rt.block_on(core.execute(Command::Exit));
    assert_eq!(r, Ok(Reply::none()));
    assert!(rx.try_iter().any(|e| e == UiEvent::Quit));
}

#[test]
fn open_local_path_control_command_reaches_the_ui_handler() {
    let (_d, core, rx, rt) = core();
    let folder = tempfile::tempdir().expect("folder");
    let expected = folder.path().canonicalize().expect("canonical path");
    let reply = rt
        .block_on(core.execute(Command::OpenLocalPath {
            path: folder.path().to_string_lossy().into_owned(),
        }))
        .expect("open-path command");
    assert!(reply
        .detail
        .unwrap()
        .contains(&expected.display().to_string()));
    assert_eq!(
        rx.try_recv().expect("UI event"),
        UiEvent::OpenLocalPath {
            path: expected.to_string_lossy().into_owned()
        }
    );

    let file = folder.path().join("file.txt");
    std::fs::write(&file, "file").expect("file");
    let reply = rt
        .block_on(core.execute(Command::OpenLocalPath {
            path: file.to_string_lossy().into_owned(),
        }))
        .expect("open-file command");
    assert!(reply.detail.unwrap().contains("file.txt"));
    assert!(
        matches!(rx.try_recv(), Ok(UiEvent::OpenLocalPath { path }) if path.ends_with("file.txt"))
    );
    assert!(rt
        .block_on(core.execute(Command::OpenLocalPath {
            path: folder.path().join("missing").to_string_lossy().into_owned(),
        }))
        .unwrap_err()
        .contains("cannot access local path"));
}

#[test]
fn profile_ssh_algorithm_preferences_validate_and_feed_shared_login_options() {
    let mut prefs = vault_core::ProfilePreferences::default();
    assert!(configured_algorithms(&prefs.ssh).unwrap().is_none());
    let defaults = ssh_transport::algorithms::SshAlgorithms::default();
    prefs.ssh.kex = vec![defaults.kex[0].clone()];
    let configured = configured_algorithms(&prefs.ssh).unwrap().unwrap();
    assert_eq!(configured.kex, prefs.ssh.kex);
    assert!(configured.to_preferred().is_ok());
    prefs.ssh.kex = vec!["not-a-real-kex".into()];
    assert!(validate_profile_preferences(&prefs).is_err());
}

#[test]
fn profile_socks_http_listener_starts_reports_and_stops_with_core_preferences() {
    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (_dir, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let ssh_port = rt.block_on(ssh_transport::testing::spawn_server());
    let mut profile = profile("proxy-listener");
    profile.port = ssh_port;
    core.save_profile(profile, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save profile");
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve listener port");
    let proxy_port = probe.local_addr().expect("local address").port();
    drop(probe);
    let (revision, mut preferences) = core
        .get_profile_preferences("proxy-listener")
        .expect("preferences");
    preferences.services.inbound_forwarding = true;
    preferences.services.listen_interface = "127.0.0.1".into();
    preferences.services.listen_port = proxy_port;
    let revision = core
        .save_profile_preferences("proxy-listener", revision, &preferences)
        .expect("save listener preferences");

    let live = rt
        .block_on(core.login("proxy-listener", None))
        .expect("login starts listener");
    let reply = rt
        .block_on(core.execute(Command::ListProxyListeners))
        .expect("list listener");
    let listeners: Vec<api::ProxyListenerInfo> =
        serde_json::from_value(reply.data.expect("listener data")).expect("listener DTO");
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].session_id, live.id);
    assert_eq!(listeners[0].status, "listening");
    assert_eq!(listeners[0].bind_address, format!("127.0.0.1:{proxy_port}"));
    assert!(std::net::TcpStream::connect(&listeners[0].bind_address).is_ok());

    preferences.services.inbound_forwarding = false;
    core.save_profile_preferences("proxy-listener", revision, &preferences)
        .expect("disable listener");


    let mut closed = false;
    for _ in 0..200 {
        if std::net::TcpStream::connect(format!("127.0.0.1:{proxy_port}")).is_err() {
            closed = true;
            break;
        }
        rt.block_on(async { tokio::time::sleep(std::time::Duration::from_millis(10)).await });
    }
    assert!(closed, "disabling the listener closes its port");
    rt.block_on(core.close_session(live.id))
        .expect("close session");
}

#[test]
fn command_history_is_newest_first_deduplicated_and_bounded() {
    let mut h = CommandHistories::default();
    for d in ["ls", "pwd", "ls", "echo one\necho two"] {
        h.record("p", d);
    }
    assert_eq!(
        h.profiles["p"]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["echo one\necho two", "ls", "pwd"],
        "newest first, an exact repeat moves to the front"
    );

    for i in 0..HISTORY_ENTRIES + 7 {
        h.record("p", &format!("cmd {i}"));
    }
    let list = &h.profiles["p"];
    assert_eq!(list.len(), HISTORY_ENTRIES);
    assert_eq!(
        list.front().map(String::as_str),
        Some(format!("cmd {}", HISTORY_ENTRIES + 6).as_str())
    );
    assert!(!list.iter().any(|d| d == "pwd"), "oldest evicted");

    let mut h = CommandHistories::default();
    for i in 0..40 {
        h.record("p", &format!("{i:02}{}", "x".repeat(64 * 1024 - 2)));
    }
    let list = &h.profiles["p"];
    let bytes: usize = list.iter().map(String::len).sum();
    assert!(bytes <= HISTORY_BYTES, "{bytes}");
    assert_eq!(list.len(), HISTORY_BYTES / (64 * 1024));
    assert!(list.front().unwrap().starts_with("39") && list.back().unwrap().starts_with("08"));
}

#[test]
fn command_history_suggests_strict_single_line_extensions() {
    let h = CommandHistory::detached("p");
    h.record("git status");
    h.record("git stash\npop");
    h.record("git st");
    assert_eq!(
        h.suggestion("git st").as_deref(),
        Some("git status"),
        "strict, single-line, newest"
    );
    assert_eq!(h.suggestion("git status"), None, "nothing longer");
    assert_eq!(h.suggestion(""), None);
    assert_eq!(h.suggestion("git\n"), None, "multiline drafts get no ghost");
    h.record("grün");
    assert_eq!(h.suggestion("gr").as_deref(), Some("grün"));
}




#[test]
fn command_history_follows_stable_profile_ids_and_clears_on_lock_and_delete() {
    let (_d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    for name in ["alpha", "beta"] {
        let mut p = profile(name);
        p.port = port;

        core.write_profile_inner(p, Some(ssh_transport::testing::PASSWORD), None)
            .expect("save");
    }
    let a = rt.block_on(core.login("alpha", None)).expect("login alpha");
    let b = rt.block_on(core.login("beta", None)).expect("login beta");
    let alpha_id = core
        .with_vault(|v| v.get_profile_record("alpha").map_err(vault_error))
        .unwrap()
        .id;
    assert_eq!(
        a.profile_id.as_deref(),
        Some(alpha_id.as_str()),
        "the record id, not the name"
    );
    let (a1, a2) = (
        core.command_history(a.id).unwrap(),
        core.command_history(a.id).unwrap(),
    );
    let b1 = core.command_history(b.id).unwrap();
    a1.record("uptime");
    assert_eq!(
        a2.suggestion("up").as_deref(),
        Some("uptime"),
        "same profile shares"
    );
    assert_eq!(b1.suggestion("up"), None, "other profile isolated");
    b1.record("df -h");
    assert_eq!(a1.suggestion("df"), None);

    core.lock_vault();
    assert_eq!(a1.suggestion("up"), None, "cleared on lock");
    a1.record("after lock");
    assert_eq!(
        a1.with_entries(|e| e.count()),
        0,
        "a window from before the lock records nothing"
    );
    core.unlock(b"correct horse").expect("unlock");
    let a3 = core.command_history(a.id).unwrap();
    assert_eq!(a3.with_entries(|e| e.count()), 0, "nothing came back");
    a3.record("ls");
    assert_eq!(a3.suggestion("l").as_deref(), Some("ls"));

    core.delete_profile("alpha").expect("delete");
    assert_eq!(
        a3.with_entries(|e| e.count()),
        0,
        "dropped with the profile"
    );
    a3.record("ls -la");
    assert_eq!(
        a3.with_entries(|e| e.count()),
        0,
        "and not brought back by an open window"
    );
}





#[test]
fn command_completion_sftp_provider_lists_on_the_logged_in_session() {
    use crate::command_completion::{select_paths, DirectoryProvider, SftpProvider};
    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (d, core, _rx, rt) = core();
    core.unlock(b"correct horse").expect("create");
    let home = d.path().join("remote-home");
    std::fs::create_dir_all(home.join("nodes")).unwrap();
    std::fs::write(home.join("notes.txt"), b"x").unwrap();
    std::fs::write(home.join("no space"), b"x").unwrap();
    let port = rt.block_on(ssh_transport::testing::spawn_server_with_home(&home));
    let mut p = profile("files");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save");
    let live = rt.block_on(core.login("files", None)).expect("login");
    let provider = SftpProvider::new(live.session.clone());
    let resolved = rt
        .block_on(provider.canonicalize(".".into()))
        .expect("canonicalize");
    assert_eq!(
        std::path::Path::new(&resolved),
        home.canonicalize().unwrap()
    );
    let listed = rt.block_on(provider.list(resolved.clone())).expect("list");
    let (keep, truncated) = select_paths(listed, "no");
    assert!(!truncated);
    assert_eq!(
        keep.iter()
            .map(|e| (e.name.as_str(), e.directory))
            .collect::<Vec<_>>(),
        [("nodes", true), ("notes.txt", false)]
    );
    let file = format!("{resolved}/notes.txt");
    assert!(
        rt.block_on(provider.canonicalize(file)).is_err(),
        "a file is not a completion directory"
    );
}

#[test]
fn agent_operations_are_logged_and_marked_with_their_transport_origin() {
    use brossh_control::events::{as_client_from, Origin};
    if !ssh_transport::testing::sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let (dir, core, rx, rt) = core();
    core.unlock(b"correct horse").expect("create vault");
    let remote_root = dir.path().join("agent-server");
    std::fs::create_dir(&remote_root).expect("remote root");
    std::fs::write(remote_root.join("a.bin"), b"bytes").expect("remote file");
    let port = rt.block_on(ssh_transport::testing::spawn_server_with_home(&remote_root));
    let mut p = profile("agent-log");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None)
        .expect("save profile");
    let session = rt
        .block_on(core.login("agent-log", None))
        .expect("login")
        .id;
    let transcript = || {
        let live = core.session(session).expect("live session");
        let text = lock(&live.transcript).text().to_owned();
        text
    };
    let agent_lines = || {
        transcript()
            .lines()
            .filter(|l| l.starts_with("agent: "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let as_origin = |origin: Origin, command: Command| {
        rt.block_on(as_client_from("test", origin, core.execute(command)))
            .expect("identity scope")
    };
    while rx.try_recv().is_ok() {}


    rt.block_on(core.execute(Command::SftpList {
        profile: "agent-log".into(),
        path: ".".into(),
    }))
    .expect("list as the gui");
    assert!(agent_lines().is_empty(), "{:?}", transcript());
    assert!(
        rx.try_iter()
            .all(|e| !matches!(e, UiEvent::AgentActivity { .. })),
        "no marker for the human's own action"
    );


    as_origin(
        Origin::mcp("claude-code"),
        Command::SftpGet {
            profile: "agent-log".into(),
            remote_path: "a.bin".into(),
            local_path: Some(dir.path().join("a.local").display().to_string()),
        },
    )
    .expect("get");
    assert_eq!(agent_lines(), ["agent: sftp_get a.bin — mcp:claude-code"]);
    assert!(
        rx.try_iter().any(|e| matches!(
            e,
            UiEvent::AgentActivity { session_id, origin } if session_id == session && origin == "mcp:claude-code"
        )),
        "the session's windows are told"
    );


    as_origin(
        Origin::Control,
        Command::SftpList {
            profile: "agent-log".into(),
            path: ".".into(),
        },
    )
    .expect("list");
    as_origin(Origin::Control, Command::ListSessions).expect("read");
    assert_eq!(agent_lines().len(), 2);
    assert_eq!(agent_lines()[1], "agent: sftp_list . — control");


    let _ = rt.block_on(as_client_from(
        "test",
        Origin::mcp("claude-code"),
        core.execute(Command::SftpRemoveFile {
            profile: "agent-log".into(),
            path: "x\nagent: forged — gui".into(),
        }),
    ));
    assert!(
        agent_lines()
            .iter()
            .all(|l| !l.starts_with("agent: forged")),
        "{:?}",
        agent_lines()
    );


    let queued = |origin: Option<Origin>| -> u64 {
        let command = Command::EnqueueTransfer {
            session,
            direction: brossh_control::TransferDirection::Download,
            local_path: dir.path().join("q.bin").display().to_string(),
            remote_path: "a.bin".into(),
            if_exists: None,
            paused: true,
        };
        let reply = match origin {
            Some(origin) => as_origin(origin, command),
            None => rt.block_on(core.execute(command)),
        };
        serde_json::from_value::<api::QueuedTransferInfo>(
            reply.expect("enqueue").data.expect("data"),
        )
        .expect("job")
        .id
    };
    let by_agent = queued(Some(Origin::mcp("claude-code")));
    let by_human = queued(None);
    let jobs = core.transfers.jobs();
    let job = |id| jobs.iter().find(|j| j.id == id).expect("job").clone();
    assert_eq!(job(by_agent).origin.as_deref(), Some("mcp:claude-code"));
    assert!(job(by_agent).unseen);
    assert_eq!(job(by_human).origin, None);
    core.transfers.mark_seen(by_agent);
    let seen = core
        .transfers
        .jobs()
        .into_iter()
        .find(|j| j.id == by_agent)
        .expect("job");
    assert!(
        !seen.unseen && seen.origin.is_some(),
        "marker clears, the label stays"
    );
}

#[test]
fn ephemeral_login_fails_closed_without_interaction_and_never_saves_profile() {
    let (_dir, core, _events, rt) = core();
    core.unlock(b"correct horse").unwrap();
    let error = rt.block_on(core.login_ephemeral("127.0.0.1", 22, "user")).err().unwrap();
    assert!(error.contains("interactive host-key"));
    assert!(core.profiles().unwrap().is_empty());
}

#[test]
fn ephemeral_login_rejects_changed_host_key_without_saving_profile() {
    let (_dir, core, rx, rt) = core();
    core.unlock(b"correct horse").unwrap();
    core.set_interactive(true);
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let stale = keyring::Key::generate(keyring::KeyType::Ed25519, "old").unwrap();
    let line = format!("[127.0.0.1]:{port} {}\n", stale.public_key().to_openssh().unwrap());
    core.manage_host_keys(KnownHostsOperation::Import { text: line }).unwrap();
    assert!(rt.block_on(core.login_ephemeral("127.0.0.1", port, "test")).is_err());
    assert!(rx.try_iter().any(|event| matches!(event, UiEvent::Notice { error: true, .. })));
    assert!(core.profiles().unwrap().is_empty());
}

#[test]
fn ephemeral_login_connects_with_prompt_without_saving_profile() {
    let (_dir, core, _rx, rt) = core();
    core.unlock(b"correct horse").unwrap();
    core.set_interactive(true);
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let login_core = core.clone();
    let task = rt.spawn(async move { login_core.login_ephemeral("127.0.0.1", port, "test").await });
    let live = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                for challenge in core.challenges() {
                    match challenge.kind {
                        ssh_transport::ChallengeKind::HostKey { facts, .. } => {
                            core.answer_challenge(challenge.id, Answer::HostKey {
                                sha256: facts.sha256,
                                answer: ssh_transport::HostKeyAnswer::AcceptOnce,
                            }, Some("gui")).unwrap();
                        }
                        ssh_transport::ChallengeKind::Auth(_) => {
                            core.answer_challenge(challenge.id,
                                Answer::Auth(ssh_transport::AuthAnswer::Password(zeroize::Zeroizing::new(
                                    ssh_transport::testing::PASSWORD.to_string()))),
                                Some("gui")).unwrap();
                        }
                    }
                }
                if task.is_finished() { break task.await.unwrap().unwrap(); }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap()
    });
    assert_eq!(live.profile.host, "127.0.0.1");
    assert_eq!(live.profile_id, None);
    assert!(core.profiles().unwrap().is_empty());
    rt.block_on(core.close_session(live.id)).unwrap();
}


#[test]
fn ephemeral_edit_identity_is_stable_across_reconnects() {
    let mut first = profile("discovery-first");
    let mut second = first.clone();
    second.name = "discovery-second".into();
    assert_eq!(remote_edit_identity(None, &first), remote_edit_identity(None, &second));
    first.name = "saved-profile".into();
    assert_ne!(remote_edit_identity(None, &first), remote_edit_identity(None, &second));
}

#[test]
fn ephemeral_login_refuses_unknown_key_before_password() {
    let (_dir, core, _rx, rt) = core();
    core.unlock(b"correct horse").unwrap();
    core.set_interactive(true);
    let port = rt.block_on(ssh_transport::testing::spawn_server());
    let login_core = core.clone();
    let task = rt.spawn(async move { login_core.login_ephemeral("127.0.0.1", port, "test").await });
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                for challenge in core.challenges() {
                    match challenge.kind {
                        ssh_transport::ChallengeKind::HostKey { facts, .. } => {
                            core.answer_challenge(challenge.id, Answer::HostKey {
                                sha256: facts.sha256,
                                answer: ssh_transport::HostKeyAnswer::Cancel,
                            }, Some("gui")).unwrap();
                        }
                        ssh_transport::ChallengeKind::Auth(_) => panic!("password requested before host-key acceptance"),
                    }
                }
                if task.is_finished() { assert!(task.await.unwrap().is_err()); break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
    });
    assert!(core.profiles().unwrap().is_empty());
}

#[cfg(feature = "smb")]
#[test]
fn smb_credentials_use_explicit_vault_profile_and_fail_when_missing() {
    let (_dir, core, _events, _rt) = core();
    core.unlock(b"correct horse").unwrap();
    let saved = profile("smb-vault-test");
    let username = saved.user.clone();
    core.save_profile(saved, Some("vault-password"), None).unwrap();
    let (actual_user, password) = core.smb_profile_credentials("smb-vault-test").unwrap();
    assert_eq!(actual_user, username);
    assert_eq!(password.as_str(), "vault-password");
    assert!(core.smb_profile_credentials("missing").is_err());
}

#[test]
fn telnet_endpoint_defaults_to_profile_host_and_port_23() {
    assert_eq!(parse_telnet_endpoint("", "router.lan"), Ok(("router.lan".into(), 23)));
    assert_eq!(parse_telnet_endpoint("sw1", "router.lan"), Ok(("sw1".into(), 23)));
    assert_eq!(parse_telnet_endpoint("sw1:2323", "x"), Ok(("sw1".into(), 2323)));
    assert_eq!(parse_telnet_endpoint("[fe80::1]:24", "x"), Ok(("fe80::1".into(), 24)));
    assert_eq!(parse_telnet_endpoint("fe80::1", "x"), Ok(("fe80::1".into(), 23)));
    assert!(parse_telnet_endpoint("", " ").is_err());
    assert!(parse_telnet_endpoint("sw1:0", "x").is_err());
    assert!(parse_telnet_endpoint("sw 1", "x").is_err());
}

#[test]
fn smb_profile_opens_share_or_lists_shares_with_vault_credentials() {
    let (_dir, core, _events, rt) = core();
    core.unlock(b"correct horse").unwrap();
    let saved = profile("smb-open");
    let user = saved.user.clone();
    core.save_profile(saved, Some("ssh-pw"), None).unwrap();
    let (rev, mut prefs) = core.get_profile_preferences("smb-open").unwrap();
    prefs.smb.computer = "127.0.0.1".into();
    prefs.smb.share = "/media/".into();
    core.save_profile_preferences("smb-open", rev, &prefs).unwrap();
    match rt.block_on(core.smb_target("smb-open")).unwrap() {
        UiEvent::OpenSmbShare { host, share, username, password, workgroup } => {
            assert_eq!(host, std::net::Ipv4Addr::LOCALHOST);
            assert_eq!(share, "media");
            assert_eq!(username, user);
            assert_eq!(password.as_str(), "ssh-pw");
            assert_eq!(workgroup, "WORKGROUP");
        }
        other => panic!("unexpected {other:?}"),
    }
    let (rev, mut prefs) = core.get_profile_preferences("smb-open").unwrap();
    prefs.smb.share.clear();
    prefs.smb.use_profile_auth = false;
    prefs.smb.username = "nas".into();
    prefs.smb.remember_login = true;
    core.save_profile_preferences("smb-open", rev, &prefs).unwrap();
    core.set_smb_password("smb-open", "smb-pw").unwrap();
    assert!(core.has_smb_password("smb-open"));
    match rt.block_on(core.smb_target("smb-open")).unwrap() {
        UiEvent::OpenSmbDiscovery { address, username, password, .. } => {
            assert_eq!(address, "127.0.0.1");
            assert_eq!(username, "nas");
            assert_eq!(password.as_str(), "smb-pw");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn paired_commands_share_one_real_pty_and_stop_without_losing_it() {
    use brossh_control::events::{as_client_from, Origin};
    use crate::terminal::{TerminalTab, TermInput};
    if std::process::Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipped: util-linux script is required for real PTY testing");
        return;
    }
    let (dir, core, events, rt) = core();
    core.unlock(b"correct horse").unwrap();
    core.set_interactive(true);
    let port = rt.block_on(ssh_transport::testing::spawn_shell_server(dir.path()));
    let mut p = profile("paired");
    p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None).unwrap();
    let live = rt.block_on(core.login("paired", None)).unwrap();
    while events.try_recv().is_ok() {}
    let run = |command: String| {
        let core = core.clone();
        rt.spawn(async move {
            as_client_from("pair-test", Origin::mcp("test"), core.execute(Command::RunCommand {
                profile: "paired".into(), command, timeout_secs: Some(10),
            })).await.unwrap()
        })
    };
    // The first command requests one GUI terminal; the remaining jobs must wait.
    let first = run("PAIR_VAR=preserved; cd /; printf 'first-output\\n'".into());
    let until = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if matches!(events.try_recv(), Ok(UiEvent::EnsureAgentTerminal { session_id }) if session_id == live.id) { break }
        assert!(std::time::Instant::now() < until, "terminal was not requested");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut tab = TerminalTab::open(rt.handle(), egui::Context::default(), live.session.clone(), live.id,
        "paired".into(), "xterm", 100, 30,
        vault_core::TerminalTabPreferences { recording: true, ..Default::default() },
        Some(live.transcript.clone()), Box::new(|r| r.unwrap()),
        Arc::new(crate::terminal::BroadcastInput::new(&core)), vec![], None).unwrap();
    tab.register(&core);
    let first: api::CommandOutput = serde_json::from_value(rt.block_on(first).unwrap().unwrap().data.unwrap()).unwrap();
    assert_eq!(first.stdout, "first-output\n");
    assert_eq!(first.exit_status, Some(0));
    let terminal = core.existing_agent_terminal(live.id).unwrap();
    let terminal_id = terminal.id.clone();
    let jobs: Vec<_> = (0..12).map(|i| run(format!("printf '%s:%s:{i}\\n' \"$PWD\" \"$PAIR_VAR\""))).collect();
    for (i, job) in jobs.into_iter().enumerate() {
        let out: api::CommandOutput = serde_json::from_value(rt.block_on(job).unwrap().unwrap().data.unwrap()).unwrap();
        assert_eq!(out.stdout, format!("/:preserved:{i}\n"));
    }
    assert_eq!(core.terminal_infos().len(), 1);
    assert_eq!(core.agent_terminal_id(live.id).as_deref(), Some(terminal_id.as_str()));
    assert!(!events.try_iter().any(|e| matches!(e, UiEvent::EnsureAgentTerminal { .. } | UiEvent::OpenTerminal { .. })));
    let multiline: api::CommandOutput = serde_json::from_value(rt.block_on(run("cat <<'EOF'\nПривет\nquote:'\nEOF".into())).unwrap().unwrap().data.unwrap()).unwrap();
    assert_eq!(multiline.stdout, "Привет\nquote:'\n");
    let transcript = lock(&live.transcript).text().to_owned();
    assert!(transcript.contains("PAIR_VAR=preserved; cd /; printf"));
    assert!(!transcript.contains("brossh-run;"), "protocol leaked into terminal: {transcript:?}");

    let running = run("printf 'before-stop\\n'; sleep 30; printf 'must-not-run\\n'".into());
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !lock(&live.transcript).text().contains("before-stop\n") {
        assert!(std::time::Instant::now() < until, "live output unavailable before completion: {:?}", lock(&live.transcript).text());
        std::thread::sleep(Duration::from_millis(10));
    }
    let queued = run("printf 'queued-must-not-run\\n'".into());
    core.pause_agents();
    assert!(rt.block_on(running).unwrap().is_err());
    assert!(rt.block_on(queued).unwrap().is_err());
    let write = Command::WriteTerminal { terminal_id: terminal_id.clone(), text: "bad\r".into() };
    assert!(rt.block_on(as_client_from("pair-test", Origin::mcp("test"), core.execute(write))).unwrap().is_err());
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !terminal.agent.ready() {
        assert!(std::time::Instant::now() < until, "terminal did not recover after interrupt");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!terminal.closed.load(Ordering::Acquire));
    // Manual input remains available while the agent is paused.
    core.terminal_input(&terminal_id, TermInput::Bytes(b"printf 'manual-still-works\\n'\r".to_vec())).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !lock(&live.transcript).text().contains("manual-still-works\n") {
        assert!(std::time::Instant::now() < until, "manual input was blocked");
        std::thread::sleep(Duration::from_millis(10));
    }
    core.resume_agents();
    let out: api::CommandOutput = serde_json::from_value(rt.block_on(run("printf '%s\\n' \"$PAIR_VAR\"; false".into())).unwrap().unwrap().data.unwrap()).unwrap();
    assert_eq!(out.stdout, "preserved\n");
    assert_eq!(out.exit_status, Some(1));
    let status: api::CommandOutput = serde_json::from_value(rt.block_on(run("printf '%s\\n' \"$?\"".into())).unwrap().unwrap().data.unwrap()).unwrap();
    assert_eq!(status.stdout, "1\n", "the wrapper must preserve the previous shell status");
    let timed = rt.block_on(as_client_from("pair-test", Origin::mcp("test"), core.execute(Command::RunCommand {
        profile: "paired".into(), command: "sleep 30".into(), timeout_secs: Some(1),
    }))).unwrap();
    assert!(timed.unwrap_err().contains("exceeded 1 seconds"));
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !terminal.agent.ready() {
        assert!(std::time::Instant::now() < until, "terminal did not recover after timeout");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!terminal.closed.load(Ordering::Acquire));
    assert_eq!(core.terminal_infos().len(), 1);
    drop(tab);
    rt.block_on(core.close_session(live.id)).unwrap();
}

#[test]
#[ignore = "launches a native GUI; set BROSSH_PAIR_GUI_BINARY and BROSSH_PAIR_CLI_BINARY"]
fn native_paired_http_and_stdio_reuse_the_gui_terminal() {
    use std::io::{BufRead, Write};
    use std::process::{Command as Process, Stdio};
    use serde_json::{json, Value};
    struct GuiChild(std::process::Child);
    impl Drop for GuiChild {
        fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); }
    }
    let gui = std::env::var("BROSSH_PAIR_GUI_BINARY").expect("GUI binary path");
    let cli = std::env::var("BROSSH_PAIR_CLI_BINARY").expect("CLI binary path");
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let base = dir.path().to_str().unwrap();
    let paths = Paths::from_vars(Some(base), Some(base), Some(base), None).unwrap();
    let port = rt.block_on(ssh_transport::testing::spawn_shell_server(dir.path()));
    let (tx, _) = std::sync::mpsc::channel();
    let core = Core::new(paths.clone(), rt.handle().clone(), tx).unwrap();
    core.unlock(b"native-test-password").unwrap();
    let mut p = profile("paired-native"); p.port = port;
    core.save_profile(p, Some(ssh_transport::testing::PASSWORD), None).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap(); drop(listener);
    let mut settings = core.app_settings(); settings.mcp_http_addr = Some(address.to_string());
    core.update_app_settings(settings).unwrap();
    drop(core);
    let wayland = std::env::var("WAYLAND_DISPLAY").unwrap_or_default();
    let wayland = if wayland.starts_with('/') { wayland } else { format!("{}/{}", std::env::var("XDG_RUNTIME_DIR").unwrap_or_default(), wayland) };
    let mut child = GuiChild(Process::new(gui).env_remove("RUST_MIN_STACK")
        .env("XDG_RUNTIME_DIR", base).env("XDG_DATA_HOME", base).env("XDG_CONFIG_HOME", base)
        .env("WAYLAND_DISPLAY", wayland).env("RUST_BACKTRACE", "1")
        .stdout(Stdio::null()).stderr(Stdio::inherit()).spawn().unwrap());
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while !paths.control_socket.exists() || !paths.mcp_token().exists() {
        assert!(child.0.try_wait().unwrap().is_none(), "native GUI exited");
        assert!(std::time::Instant::now() < until, "GUI did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    let control = brossh_control::ControlClient::new(&paths.control_socket);
    rt.block_on(control.execute(Command::UnlockVault { password: api::WriteOnlySecret::new("native-test-password".into()) })).unwrap();
    let token = std::fs::read_to_string(paths.mcp_token()).unwrap();
    let http = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    let call = |method: &str, params: Value| {
        let response = rt.block_on(async {
            http.post(format!("http://{address}/mcp")).bearer_auth(token.trim())
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", "2025-06-18")
                .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
                .send().await.unwrap().error_for_status().unwrap().json::<Value>().await.unwrap()
        });
        assert!(response.get("error").is_none(), "{response}");
        assert_ne!(response["result"]["isError"], true, "{response}");
        response["result"].clone()
    };
    call("initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pair-native-test","version":"1"}}));
    let session = call("tools/call", json!({"name":"connect","arguments":{"profile":"paired-native"}}))["structuredContent"]["id"].as_u64().unwrap();
    for (command, expected) in [("PAIR_NATIVE=shared; cd /; printf 'http-one\\n'", "http-one\n"), ("printf '%s:%s\\n' \"$PWD\" \"$PAIR_NATIVE\"", "/:shared\n")] {
        let out = call("tools/call", json!({"name":"run_command","arguments":{"session_id":session,"command":command}}));
        assert_eq!(out["structuredContent"]["stdout"], expected, "{out}");
    }
    // The actual CLI must work outside Cargo's inherited stack workaround.
    let mut stdio = GuiChild(Process::new(cli).args(["mcp", "--stdio", "--profile", "paired-native", "--socket"])
        .arg(&paths.control_socket).env_remove("RUST_MIN_STACK")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap());
    let mut input = stdio.0.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(stdio.0.stdout.take().unwrap());
    let mut request = |id: u64, method: &str, params: Value| {
        writeln!(input, "{}", json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})).unwrap();
        input.flush().unwrap();
        loop {
            let mut line = String::new(); assert!(output.read_line(&mut line).unwrap() > 0, "stdio exited");
            let value: Value = serde_json::from_str(&line).unwrap();
            if value["id"] == id {
                if method == "initialize" {
                    writeln!(input, "{}", json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})).unwrap();
                    input.flush().unwrap();
                }
                return value;
            }
        }
    };
    let init = request(1, "initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pair-native-stdio","version":"1"}}));
    assert!(init["result"].is_object());
    let connected = request(2, "tools/call", json!({"name":"connect","arguments":{}}));
    assert_eq!(connected["result"]["structuredContent"]["id"], session);
    let result = request(3, "tools/call", json!({"name":"run_command","arguments":{"session_id":session,"command":"printf '%s:%s:stdio\\n' \"$PWD\" \"$PAIR_NATIVE\""}}));
    assert_eq!(result["result"]["structuredContent"]["stdout"], "/:shared:stdio\n", "{result}");
    drop(request); drop(input);
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while stdio.0.try_wait().unwrap().is_none() {
        assert!(std::time::Instant::now() < until, "stdio did not exit on EOF");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(stdio.0.wait().unwrap().success());
    for _ in 0..5 { call("tools/call", json!({"name":"open_terminal","arguments":{"session_id":session}})); }
    let channels = rt.block_on(control.execute(Command::ListTerminalChannels)).unwrap().data.unwrap();
    assert_eq!(channels.as_array().unwrap().len(), 1, "{channels}");
    assert_eq!(channels[0]["closed"], false);
    println!("Native GUI + HTTP + CLI stdio: one shared terminal, shell context preserved, five open requests reused it");
    rt.block_on(control.execute(Command::Exit)).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while child.0.try_wait().unwrap().is_none() {
        assert!(std::time::Instant::now() < until, "GUI did not exit");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(child.0.wait().unwrap().success());
}

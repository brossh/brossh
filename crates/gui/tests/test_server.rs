










use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use brossh_control::{api, Command, ControlTarget};
use brossh_gui::core::{Core, UiEvent};
use brossh_gui::paths::Paths;
use egui_kittest::kittest::{NodeT, Queryable};
use rmcp::{model::CallToolRequestParams, ServiceExt};
use vault_core::{AuthMethod, ForwardDirection, ForwardRule, Profile};

const HOST: &str = "127.0.0.1";
const PORT: u16 = 2222;
const USER: &str = "vsshtest";
const PASSWORD: &str = "vsshtest";
const CTL: &str = "/home/devops/sshtest/ctl.sh";

static SERVER: Mutex<()> = Mutex::new(());



const STAND_LOCK: &str = "/home/devops/sshtest/run/stand.lock";

struct StandLock {
    _in_process: std::sync::MutexGuard<'static, ()>,
    file: std::fs::File,
}

impl Drop for StandLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn lock_stand() -> StandLock {
    let in_process = SERVER.lock().unwrap_or_else(|e| e.into_inner());
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(STAND_LOCK)
        .expect("stand lock file");
    file.lock().expect("lock the stand");
    
    if TcpStream::connect((HOST, PORT)).is_err() {
        let _ = std::process::Command::new(CTL).arg("start").output();
        wait_for("the stand to listen", 10, || {
            TcpStream::connect((HOST, PORT)).is_ok()
        });
    }
    StandLock {
        _in_process: in_process,
        file,
    }
}


const STAND_KEY: &str = "/home/devops/sshtest/keys/id_ed25519";



fn stand_shell(script: &str) -> std::process::Output {
    std::process::Command::new("ssh")
        .args([
            "-i",
            STAND_KEY,
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
        ])
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
        ])
        .args(["-p", &PORT.to_string(), &format!("{USER}@{HOST}"), script])
        .output()
        .expect("ssh")
}




struct RemoteScratch {
    
    path: String,
}

impl RemoteScratch {
    fn new(test: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = format!("content/run-{test}-{}-{nanos}", std::process::id());
        let out = stand_shell(&format!(
            "mkdir -p {path} && cp content/readme.txt content/blob.bin content/three-lines.txt {path}/"
        ));
        assert!(
            out.status.success(),
            "create {path}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self { path }
    }
}

impl Drop for RemoteScratch {
    fn drop(&mut self) {
        let out = stand_shell(&format!("rm -rf -- {}", self.path));
        if !out.status.success() {
            eprintln!(
                "could not remove {} on the stand: {}",
                self.path,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}



macro_rules! only {
    ($harness:expr, $label:expr, $context:expr) => {{
        let mut all: Vec<_> = $harness.get_all_by_label($label).collect();
        assert!(
            all.len() == 1,
            "{} nodes labelled {:?}, expected one; {}",
            all.len(),
            $label,
            $context
        );
        all.remove(0)
    }};
}

struct RestoreHome(Option<std::ffi::OsString>);

impl Drop for RestoreHome {
    fn drop(&mut self) {
        if let Some(home) = self.0.take() {
            std::env::set_var("HOME", home);
        } else {
            std::env::remove_var("HOME");
        }
    }
}

struct Stand {
    _dir: tempfile::TempDir,
    core: Arc<Core>,
    events: std::sync::mpsc::Receiver<UiEvent>,
    rt: tokio::runtime::Runtime,
}

fn stand() -> Option<Stand> {
    if std::env::var_os("BROSSH_TEST_SERVER").is_none() {
        eprintln!("skipped: set BROSSH_TEST_SERVER=1 (needs a running test server)");
        return None;
    }
    let dir = tempfile::tempdir().expect("tmp");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let (tx, events) = std::sync::mpsc::channel();
    let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
    core.unlock(b"correct horse").expect("vault");
    Some(Stand {
        _dir: dir,
        core,
        events,
        rt,
    })
}

impl Stand {
    fn exec(&self, c: Command) -> Result<brossh_control::Reply, String> {
        self.rt.block_on(self.core.execute(c))
    }
    fn data<T: serde::de::DeserializeOwned>(&self, c: Command) -> T {
        serde_json::from_value(self.exec(c).expect("command").data.expect("data")).expect("decode")
    }
    fn profile(&self, name: &str) {
        let p = Profile {
            certificate: None,
            name: name.into(),
            host: HOST.into(),
            port: PORT,
            user: USER.into(),
            auth_method: AuthMethod::Password,
            secret_id: None,
            forwarding: vec![],
            terminal: Default::default(),
        };
        self.core
            .save_profile(p, Some(PASSWORD), None)
            .expect("save profile");
    }
    fn prefs(&self, name: &str, f: impl FnOnce(&mut vault_core::ProfilePreferences)) {
        let (rev, mut p) = self.core.get_profile_preferences(name).expect("prefs");
        f(&mut p);
        self.core
            .save_profile_preferences(name, rev, &p)
            .expect("save prefs");
    }
    fn run(&self, name: &str, cmd: &str) -> String {
        let out: api::CommandOutput = self.data(Command::RunCommand {
            profile: name.into(),
            command: cmd.into(),
            timeout_secs: Some(20),
        });
        assert_eq!(out.exit_status, Some(0), "{cmd}: {}", out.stderr);
        out.stdout
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}


fn banner(mut stream: TcpStream) -> String {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).expect("read banner");
    String::from_utf8_lossy(&buf[..n]).to_string()
}


fn socks5(proxy: u16, host: &str, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).expect("proxy");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(&[5, 1, 0]).expect("greet");
    let mut r = [0u8; 2];
    s.read_exact(&mut r).expect("method");
    assert_eq!(r, [5, 0], "no-auth accepted");
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).expect("connect");
    let mut head = [0u8; 4];
    s.read_exact(&mut head).expect("reply");
    assert_eq!(head[1], 0, "SOCKS5 CONNECT succeeded");
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).expect("len");
            l[0] as usize + 2
        }
        t => panic!("address type {t}"),
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).expect("bound address");
    s
}

fn http_connect(proxy: u16, host: &str, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).expect("proxy");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    write!(
        s,
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
    )
    .expect("connect");
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).expect("reply");
        head.push(b[0]);
    }
    let line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(line.contains(" 200"), "CONNECT refused: {line}");
    s
}

fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

fn ctl(arg: &str) {
    let out = std::process::Command::new(CTL)
        .arg(arg)
        .output()
        .expect("ctl.sh");
    assert!(
        out.status.success(),
        "ctl.sh {arg}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}



struct RestartOnDrop;
impl Drop for RestartOnDrop {
    fn drop(&mut self) {
        let _ = std::process::Command::new(CTL).arg("start").output();
    }
}


fn drop_test_sessions() {
    let _ = std::process::Command::new("sudo")
        .env("SUDO_ASKPASS", "/home/devops/.sudo-askpass.sh")
        
        .args(["-A", "pkill", "-f", "^sshd(-session)?: vsshtest"])
        .status();
}

#[test]
#[ignore]
fn live_mcp_client_connects_and_uses_the_standing_server_session() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("mcp-live");
    s.rt.block_on(async {
        let server = brossh_mcp::server::BroSshMcp::new(Arc::new(
            brossh_mcp::backend::TargetBackend::from_target(s.core.clone()),
        ));
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let serving = tokio::spawn(async move {
            let running = server.serve(server_io).await?;
            running.waiting().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });
        let client = ().serve(client_io).await.expect("MCP initialize");
        let call = |name: &'static str, args: serde_json::Value| {
            CallToolRequestParams::new(name)
                .with_arguments(args.as_object().expect("object args").clone())
        };
        let connected = client
            .call_tool(call("connect", serde_json::json!({"profile":"mcp-live"})))
            .await
            .expect("MCP connect");
        assert_ne!(connected.is_error, Some(true), "{:?}", connected.content);
        let session: api::SessionInfo =
            serde_json::from_value(connected.structured_content.expect("typed session result"))
                .expect("session DTO");

        let ran = client
            .call_tool(call(
                "run_command",
                serde_json::json!({"session_id":session.id,"command":"id -un; pwd"}),
            ))
            .await
            .expect("MCP run_command");
        assert_ne!(ran.is_error, Some(true), "{:?}", ran.content);
        let output: brossh_mcp::types::CommandOutput =
            serde_json::from_value(ran.structured_content.expect("typed command result"))
                .expect("command DTO");
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(output.stdout, "vsshtest\n/home/vsshtest\n");

        let listed = client
            .call_tool(call(
                "sftp_list",
                serde_json::json!({"session_id":session.id,"path":"content"}),
            ))
            .await
            .expect("MCP sftp_list");
        assert_ne!(listed.is_error, Some(true), "{:?}", listed.content);
        let files: brossh_mcp::types::FileList =
            serde_json::from_value(listed.structured_content.expect("typed SFTP result"))
                .expect("SFTP DTO");
        assert!(files.entries.iter().any(|f| f.name == "readme.txt"));

        let disconnected = client
            .call_tool(call(
                "disconnect",
                serde_json::json!({"session_id":session.id}),
            ))
            .await
            .expect("MCP disconnect");
        assert_ne!(
            disconnected.is_error,
            Some(true),
            "{:?}",
            disconnected.content
        );
        client.cancel().await.expect("close MCP client");
        serving.abort();
    });
}

#[test]
#[ignore]
fn live_terminal_window_applies_saved_command_and_exit_policy() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("terminal-live");
    s.prefs("terminal-live", |p| {
        p.terminal.execute_remote_command = true;
        p.terminal.remote_command = "printf BROSSH_LIVE_TERMINAL; sleep 1; exit 0".into();
        p.terminal.recording = true;
        p.terminal.close_on_exit_code = Some(0);
    });
    let live =
        s.rt.block_on(s.core.login("terminal-live", None))
            .expect("login");
    let (_, prefs) = s
        .core
        .get_profile_preferences("terminal-live")
        .expect("saved terminal settings");
    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let mut tab = brossh_gui::terminal::TerminalTab::open(
        s.rt.handle(),
        egui::Context::default(),
        live.session.clone(),
        live.id,
        "terminal-live".into(),
        "xterm",
        80,
        24,
        prefs.terminal,
        Some(live.transcript.clone()),
        Box::new(move |result| {
            let _ = opened_tx.send(result.map_err(|e| e.to_string()));
        }),
        std::sync::Arc::new(brossh_gui::terminal::BroadcastInput::new(&s.core)),
        Vec::new(),
        None,
    ).expect("terminal widget");
    tab.register(&s.core);
    opened_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("terminal shell opens")
        .expect("SSH shell channel");
    wait_for("terminal command and exit", 15, || {
        tab.ended().is_some() && tab.wants_close()
    });
    assert!(
        live.transcript
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .text()
            .contains("BROSSH_LIVE_TERMINAL"),
        "saved command output reaches the terminal transcript"
    );
    assert!(tab.ended().is_some_and(|s| s.contains("status 0")));
}

#[test]
#[ignore]
fn live_sftp_window_lists_standing_server_files_in_remote_pane() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("sftp-window-live");
    s.prefs("sftp-window-live", |p| {
        p.services.sftp_start_directory = "content".into()
    });
    let live =
        s.rt.block_on(s.core.login("sftp-window-live", None))
            .expect("login");
    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let mut tab = brossh_gui::sftp_ui::SftpTab::open(
        s.core.clone(),
        s.rt.handle(),
        egui::Context::default(),
        live.session.clone(),
        live.id,
        "sftp-window-live".into(),
        "content".into(),
        s.core.transfers().clone(),
        Box::new(move |result| {
            let _ = opened_tx.send(result.map_err(|e| e.to_string()));
        }),
    );
    opened_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("SFTP channel opens")
        .expect("remote directory list");
    let mut harness = egui_kittest::Harness::builder()
        .with_accessibility_check(false)
        .with_size([1280.0, 800.0])
        .with_max_steps(16)
        .build_ui(|ui| {
            brossh_gui::theme::install_fonts(ui.ctx());
            tab.ui(ui);
        });
    harness.run();
    for file in ["readme.txt", "blob.bin", "three-lines.txt"] {
        harness.get_by_label(file);
    }
    harness.get_by_label("Local files");
    harness.get_by_label("Remote files");
}

#[test]
#[ignore]
fn live_sftp_window_downloads_a_remote_file_into_the_local_pane() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("sftp-transfer-live");
    let scratch = RemoteScratch::new("sftp-transfer");
    let live =
        s.rt.block_on(s.core.login("sftp-transfer-live", None))
            .expect("login");
    let home = s._dir.path().join("sftp-local");
    std::fs::create_dir_all(&home).expect("local pane directory");
    std::fs::write(home.join("upload.txt"), b"uploaded by SFTP window\n")
        .expect("local upload fixture");
    let _restore_home = RestoreHome(std::env::var_os("HOME"));
    std::env::set_var("HOME", &home);
    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let mut tab = brossh_gui::sftp_ui::SftpTab::open(
        s.core.clone(),
        s.rt.handle(),
        egui::Context::default(),
        live.session.clone(),
        live.id,
        "sftp-transfer-live".into(),
        scratch.path.clone(),
        s.core.transfers().clone(),
        Box::new(move |result| {
            let _ = opened_tx.send(result.map_err(|e| e.to_string()));
        }),
    );
    opened_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("SFTP channel opens")
        .expect("remote directory list");
    let mut harness = egui_kittest::Harness::builder()
        .with_accessibility_check(false)
        .with_size([1280.0, 800.0])
        
        
        .with_max_steps(16)
        .build_ui(|ui| {
            brossh_gui::theme::install_fonts(ui.ctx());
            tab.ui(ui);
        });
    harness.run();
    let panes = format!(
        "local pane {}, remote pane {}",
        home.display(),
        scratch.path
    );
    let from = only!(harness, "readme.txt", &panes).rect().center();
    let to = egui::pos2(250.0, 420.0);
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    for event in [
        egui::Event::PointerMoved(from),
        button(from, true),
        egui::Event::PointerMoved(from + egui::vec2(-20.0, 0.0)),
        egui::Event::PointerMoved(to),
        button(to, false),
    ] {
        harness.input_mut().events.push(event);
        harness.run();
    }
    let downloaded = home.join("readme.txt");
    let expected = s
        .run(
            "sftp-transfer-live",
            &format!("cat {}/readme.txt", scratch.path),
        )
        .into_bytes();
    wait_for("SFTP window download to finish", 20, || {
        std::fs::read(&downloaded).ok().as_deref() == Some(expected.as_slice())
    });
    assert_eq!(
        std::fs::read(&downloaded).expect("downloaded file"),
        expected
    );

    
    harness.run();
    only!(harness, "upload.txt", &panes).click_secondary();
    harness.run();
    harness
        .get_all_by_label("Upload")
        .find(|node| node.accesskit_node().role() == egui::accesskit::Role::Button)
        .expect("Local menu Upload action")
        .click();
    harness.run();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline
        && !s.core.transfers().jobs().iter().any(|job| {
            job.session_id == live.id
                && job.direction == brossh_gui::transfers::Direction::Upload
                && job.remote.ends_with("/upload.txt")
                && job.state == brossh_gui::transfers::JobState::Done
        })
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    let jobs = s.core.transfers().jobs();
    assert!(
        jobs.iter().any(|job| {
            job.session_id == live.id
                && job.direction == brossh_gui::transfers::Direction::Upload
                && job.remote.ends_with("/upload.txt")
                && job.state == brossh_gui::transfers::JobState::Done
        }),
        "SFTP window upload did not finish: {jobs:?}"
    );
    assert_eq!(
        s.run(
            "sftp-transfer-live",
            &format!("cat {}/upload.txt", scratch.path)
        ),
        "uploaded by SFTP window\n"
    );

    drop(harness);
    drop(tab);
}



#[test]
#[ignore]
fn live_sftp_window_erase_asks_and_cancel_keeps_the_file() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("sftp-erase-live");
    let scratch = RemoteScratch::new("sftp-erase");
    let live =
        s.rt.block_on(s.core.login("sftp-erase-live", None))
            .expect("login");
    let home = s._dir.path().join("sftp-erase-local");
    std::fs::create_dir_all(&home).expect("local pane directory");
    let _restore_home = RestoreHome(std::env::var_os("HOME"));
    std::env::set_var("HOME", &home);
    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let mut tab = brossh_gui::sftp_ui::SftpTab::open(
        s.core.clone(),
        s.rt.handle(),
        egui::Context::default(),
        live.session.clone(),
        live.id,
        "sftp-erase-live".into(),
        scratch.path.clone(),
        s.core.transfers().clone(),
        Box::new(move |result| {
            let _ = opened_tx.send(result.map_err(|e| e.to_string()));
        }),
    );
    opened_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("SFTP channel opens")
        .expect("remote directory list");
    let mut harness = egui_kittest::Harness::builder()
        .with_accessibility_check(false)
        .with_size([1280.0, 800.0])
        .build_ui(|ui| {
            brossh_gui::theme::install_fonts(ui.ctx());
            tab.ui(ui);
        });
    harness.run();
    let exists = || {
        stand_shell(&format!("test -e {}/readme.txt", scratch.path))
            .status
            .success()
    };
    let button = |h: &egui_kittest::Harness<'_>, label: &str| {
        h.get_all_by_label(label)
            .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
            .unwrap_or_else(|| panic!("{label} button"))
            .click();
    };
    let panes = format!(
        "local pane {}, remote pane {}",
        home.display(),
        scratch.path
    );

    only!(harness, "readme.txt", &panes).click_secondary();
    harness.run();
    button(&harness, "Erase");
    harness.run();
    harness.get_by_label_contains("Erase file ");
    harness.key_press(egui::Key::Enter);
    harness.run();
    assert!(
        harness.query_by_label_contains("Erase file ").is_none(),
        "Enter closed the dialog"
    );
    std::thread::sleep(Duration::from_millis(500));
    assert!(exists(), "the file is still there after Cancel");

    only!(harness, "readme.txt", &panes).click_secondary();
    harness.run();
    button(&harness, "Erase");
    harness.run();
    button(&harness, "Erase");
    
    harness.run_steps(6);
    wait_for("the confirmed erase", 20, || !exists());
    drop(harness);
    drop(tab);
}

#[test]
#[ignore]
fn live_sftp_window_pauses_and_resumes_a_download() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("sftp-queue-ui-live");
    let scratch = RemoteScratch::new("sftp-queue-ui");
    let live =
        s.rt.block_on(s.core.login("sftp-queue-ui-live", None))
            .expect("login");
    let remote = format!("{}/queue-pause.bin", scratch.path);
    assert_eq!(
        s.run(
            "sftp-queue-ui-live",
            &format!("head -c 30000000 /dev/urandom > {remote}")
        ),
        ""
    );
    let local = s._dir.path().join("queue-pause.bin");
    let queued: api::QueuedTransferInfo = s.data(Command::EnqueueTransfer {
        session: live.id,
        direction: brossh_control::TransferDirection::Download,
        local_path: local.display().to_string(),
        remote_path: remote.clone(),
        if_exists: None,
        paused: true,
    });

    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let mut tab = brossh_gui::sftp_ui::SftpTab::open(
        s.core.clone(),
        s.rt.handle(),
        egui::Context::default(),
        live.session.clone(),
        live.id,
        "sftp-queue-ui-live".into(),
        scratch.path.clone(),
        s.core.transfers().clone(),
        Box::new(move |result| {
            let _ = opened_tx.send(result.map_err(|e| e.to_string()));
        }),
    );
    opened_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("SFTP channel opens")
        .expect("remote directory list");
    let mut harness = egui_kittest::Harness::builder()
        .with_accessibility_check(false)
        .with_size([1280.0, 800.0])
        .with_max_steps(16)
        .build_ui(|ui| {
            brossh_gui::theme::install_fonts(ui.ctx());
            tab.ui(ui);
        });
    harness.run();
    let queues: Vec<_> = harness.get_all_by_label("Download queue").collect();
    assert!(
        queues.len() >= 2,
        "view bar and menu should expose Download queue"
    );
    queues.last().expect("view-bar Download queue").click();
    harness.run();
    only!(harness, remote.as_str(), "Download queue").click();
    harness.run();
    s.exec(Command::StartTransfer { id: queued.id })
        .expect("resume the paused UI job through the shared Core command");
    wait_for("UI start to begin the live download", 10, || {
        s.core.transfers().jobs().iter().any(|job| {
            job.id == queued.id
                && job.state == brossh_gui::transfers::JobState::Running
                && job.done > 0
        })
    });
    only!(harness, "Pause", "Download queue controls").click();
    harness.run();
    wait_for("UI pause to stop the live download", 10, || {
        s.core
            .transfers()
            .jobs()
            .iter()
            .any(|job| job.id == queued.id && job.state == brossh_gui::transfers::JobState::Paused)
    });
    let paused_at = s
        .core
        .transfers()
        .jobs()
        .into_iter()
        .find(|job| job.id == queued.id)
        .expect("queued download")
        .done;
    assert!(
        paused_at > 0 && paused_at < 30_000_000,
        "pause offset {paused_at}"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        s.core
            .transfers()
            .jobs()
            .into_iter()
            .find(|job| job.id == queued.id)
            .expect("paused download")
            .done,
        paused_at,
        "paused progress remains stable"
    );

    s.exec(Command::StartTransfer { id: queued.id })
        .expect("resume the paused UI job through the shared Core command");
    wait_for("UI resume to finish the download", 60, || {
        s.core
            .transfers()
            .jobs()
            .iter()
            .any(|job| job.id == queued.id && job.state == brossh_gui::transfers::JobState::Done)
    });
    assert_eq!(
        std::fs::metadata(&local).expect("downloaded file").len(),
        30_000_000
    );
    let remote_hash = s.run(
        "sftp-queue-ui-live",
        &format!("sha256sum {remote} | cut -d' ' -f1"),
    );
    let local_hash = std::process::Command::new("sha256sum")
        .arg(&local)
        .output()
        .expect("sha256sum")
        .stdout;
    assert_eq!(
        remote_hash.trim(),
        String::from_utf8_lossy(&local_hash)
            .split(' ')
            .next()
            .unwrap()
    );
    drop(harness);
    drop(tab);
    s.rt.block_on(s.core.logout("sftp-queue-ui-live"))
        .expect("logout");
}

#[test]
#[ignore]
fn live_session_parity_paths() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("stand");
    s.exec(Command::Login {
        profile: "stand".into(),
    })
    .expect("password login");
    assert_eq!(s.run("stand", "id -un; pwd"), "vsshtest\n/home/vsshtest\n");
    let listed: Vec<api::FileEntry> = s.data(Command::SftpList {
        profile: "stand".into(),
        path: "content".into(),
    });
    for want in ["readme.txt", "blob.bin", "three-lines.txt"] {
        assert!(
            listed.iter().any(|e| e.name == want),
            "{want} in {listed:?}"
        );
    }
    let local = s._dir.path().join("blob.bin");
    s.exec(Command::SftpGet {
        profile: "stand".into(),
        remote_path: "content/blob.bin".into(),
        local_path: Some(local.display().to_string()),
    })
    .expect("download");
    assert_eq!(std::fs::metadata(&local).expect("downloaded").len(), 4096);
    let up = s._dir.path().join("up.txt");
    std::fs::write(&up, b"uploaded by the acceptance run\n").expect("local file");
    let scratch = RemoteScratch::new("parity");
    let link_path = format!("{}/readme-link", scratch.path);
    s.exec(Command::SftpCreateLink {
        profile: "stand".into(),
        location: brossh_control::SftpLinkLocation::Remote,
        link_path: link_path.clone(),
        target_path: format!("{}/readme.txt", scratch.path),
    })
    .expect("create symlink through live SFTP session");
    let entries: Vec<api::FileEntry> = s.data(Command::SftpList {
        profile: "stand".into(),
        path: scratch.path.clone(),
    });
    assert!(
        entries
            .iter()
            .any(|entry| entry.name == "readme-link" && entry.kind == "symlink"),
        "live SFTP listing identifies the created symbolic link: {entries:?}"
    );
    s.exec(Command::SftpRemoveFile {
        profile: "stand".into(),
        path: link_path,
    })
    .expect("remove the live SFTP link");
    let remote = format!("{}/acceptance.txt", scratch.path);
    s.exec(Command::SftpPut {
        profile: "stand".into(),
        remote_path: remote.clone(),
        local_path: Some(up.display().to_string()),
        content: None,
    })
    .expect("upload");
    assert_eq!(
        s.run("stand", &format!("cat {remote}")),
        "uploaded by the acceptance run\n"
    );
    s.exec(Command::SftpRename {
        profile: "stand".into(),
        from_path: remote.clone(),
        to_path: format!("{remote}.moved"),
    })
    .expect("rename");
    s.exec(Command::SftpRemoveFile {
        profile: "stand".into(),
        path: format!("{remote}.moved"),
    })
    .expect("remove");
    let sessions: Vec<api::SessionInfo> = s.data(Command::ListSessions);
    assert_eq!(sessions.len(), 1);
    s.exec(Command::Logout {
        profile: "stand".into(),
    })
    .expect("logout");
}

#[test]
#[ignore]
fn local_remote_and_dynamic_tunnels_carry_traffic() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("tunnels");
    s.exec(Command::Login {
        profile: "tunnels".into(),
    })
    .expect("login");
    let add = |direction,
               bind_port,
               target: Option<String>,
               connect_interface: Option<String>|
     -> api::TunnelInfo {
        s.data(Command::AddTunnel {
            profile: "tunnels".into(),
            rule: ForwardRule {
                direction,
                bind_address: "127.0.0.1".into(),
                bind_port,
                target,
                comment: String::new(),
                connect_interface,
            },
        })
    };
    
    let l = free_port();
    let local = add(
        ForwardDirection::Local,
        l,
        Some(format!("{HOST}:{PORT}")),
        None,
    );
    assert!(
        banner(TcpStream::connect(("127.0.0.1", l)).expect("local tunnel")).starts_with("SSH-2.0")
    );
    
    let echo = TcpListener::bind("127.0.0.1:0").expect("echo");
    let echo_port = echo.local_addr().expect("addr").port();
    let (peer_tx, peer_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for c in echo.incoming().flatten() {
            let mut c = c;
            let _ = peer_tx.send(c.peer_addr().expect("echo peer").ip());
            let mut b = [0u8; 5];
            if c.read_exact(&mut b).is_ok() {
                let _ = c.write_all(&b);
            }
        }
    });
    let r = free_port();
    add(
        ForwardDirection::Remote,
        r,
        Some(format!("127.0.0.1:{echo_port}")),
        Some("127.0.0.2".into()),
    );
    let mut via_server = TcpStream::connect(("127.0.0.1", r)).expect("remote tunnel");
    via_server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .ok();
    via_server.write_all(b"hello").expect("write");
    let mut back = [0u8; 5];
    via_server
        .read_exact(&mut back)
        .expect("echo through the server");
    assert_eq!(&back, b"hello");
    assert_eq!(
        peer_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("echo peer address"),
        "127.0.0.2".parse::<std::net::IpAddr>().unwrap(),
        "S2C Connect intf. must bind the client-side target connection"
    );
    
    let d = free_port();
    add(ForwardDirection::Dynamic, d, None, None);
    assert!(banner(socks5(d, HOST, PORT)).starts_with("SSH-2.0"));
    
    s.exec(Command::SetTunnelRunning {
        profile: "tunnels".into(),
        tunnel_id: local.id.clone(),
        running: false,
    })
    .expect("stop");
    wait_for("the stopped tunnel to refuse", 5, || {
        TcpStream::connect(("127.0.0.1", l)).is_err()
    });
    s.exec(Command::SetTunnelRunning {
        profile: "tunnels".into(),
        tunnel_id: local.id.clone(),
        running: true,
    })
    .expect("start");
    assert!(
        banner(TcpStream::connect(("127.0.0.1", l)).expect("restarted")).starts_with("SSH-2.0")
    );
    s.exec(Command::RemoveTunnel {
        profile: "tunnels".into(),
        tunnel_id: local.id,
    })
    .expect("remove by id");
    wait_for("the removed tunnel to refuse", 5, || {
        TcpStream::connect(("127.0.0.1", l)).is_err()
    });
    s.exec(Command::Logout {
        profile: "tunnels".into(),
    })
    .expect("logout");
}

#[test]
#[ignore]
fn socks_and_http_listener_front_the_server_and_carry_a_proxied_login() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("front");
    let p = free_port();
    s.prefs("front", |pr| {
        pr.services.inbound_forwarding = true;
        pr.services.listen_interface = "127.0.0.1".into();
        pr.services.listen_port = p;
    });
    s.exec(Command::Login {
        profile: "front".into(),
    })
    .expect("login starts the listener");
    let listeners: Vec<api::ProxyListenerInfo> = s.data(Command::ListProxyListeners);
    assert_eq!(
        listeners.first().map(|l| l.status.as_str()),
        Some("listening"),
        "{listeners:?}"
    );
    assert!(
        banner(socks5(p, HOST, PORT)).starts_with("SSH-2.0"),
        "SOCKS5 through the session"
    );
    assert!(
        banner(http_connect(p, HOST, PORT)).starts_with("SSH-2.0"),
        "HTTP CONNECT through the session"
    );
    
    
    let mut proxy = s.core.proxy_settings();
    proxy.use_proxy = true;
    proxy.kind = ssh_transport::ProxyKind::Socks5;
    proxy.server = "127.0.0.1".into();
    proxy.port = p;
    s.core.set_proxy(proxy);
    s.profile("behind");
    s.exec(Command::Login {
        profile: "behind".into(),
    })
    .expect("login through the SOCKS proxy");
    assert_eq!(s.run("behind", "echo via-proxy"), "via-proxy\n");
    s.exec(Command::Logout {
        profile: "behind".into(),
    })
    .expect("logout");
    s.exec(Command::Logout {
        profile: "front".into(),
    })
    .expect("logout stops the listener");
    wait_for("the listener to close", 5, || {
        TcpStream::connect(("127.0.0.1", p)).is_err()
    });
    assert!(
        s.exec(Command::Login {
            profile: "behind".into()
        })
        .is_err(),
        "no proxy, no login: it really went through it"
    );
}

#[test]
#[ignore]
fn ftp_bridge_end_to_end_with_curl() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("ftp");
    let f = free_port();
    s.prefs("ftp", |pr| {
        pr.services.ftp_bridge = true;
        pr.services.ftp_listen_interface = "127.0.0.1".into();
        pr.services.ftp_port = f;
        pr.services.sftp_start_directory = "/home/vsshtest/content".into();
    });
    s.exec(Command::SetFtpPassword {
        name: "ftp".into(),
        password: Some(api::WriteOnlySecret::new("ftp-secret".into())),
    })
    .expect("ftp password");
    s.exec(Command::Login {
        profile: "ftp".into(),
    })
    .expect("login starts the bridge");
    wait_for("the FTP listener", 10, || {
        TcpStream::connect(("127.0.0.1", f)).is_ok()
    });
    let curl = |args: &[&str]| {
        let out = std::process::Command::new("curl")
            .args(["-sS", "--max-time", "20", "--user", "vsshtest:ftp-secret"])
            .args(args)
            .output()
            .expect("curl");
        assert!(
            out.status.success(),
            "curl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    
    let readme = curl(&[&format!("ftp://127.0.0.1:{f}/readme.txt")]);
    assert_eq!(
        readme,
        s.run("ftp", "cat content/readme.txt"),
        "RETR matches the server's file"
    );
    let listing = curl(&["--list-only", &format!("ftp://127.0.0.1:{f}/")]);
    assert!(listing.contains("blob.bin"), "{listing}");
    let up = s._dir.path().join("stor.txt");
    std::fs::write(&up, b"stored over FTP\n").expect("local");
    let name = format!("ftp-acceptance-{}.txt", std::process::id());
    curl(&[
        "-T",
        up.to_str().expect("path"),
        &format!("ftp://127.0.0.1:{f}/{name}"),
    ]);
    assert_eq!(
        s.run("ftp", &format!("cat content/{name} && rm content/{name}")),
        "stored over FTP\n"
    );
    s.exec(Command::Logout {
        profile: "ftp".into(),
    })
    .expect("logout");
    wait_for("the bridge to stop", 5, || {
        TcpStream::connect(("127.0.0.1", f)).is_err()
    });
}

fn system_inhibitors() -> String {
    let output = std::process::Command::new("systemd-inhibit")
        .args(["--list", "--no-pager"])
        .output()
        .expect("systemd-inhibit is installed");
    assert!(
        output.status.success(),
        "systemd-inhibit --list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn wait_for_brossh_inhibitor(present: bool, timeout_secs: u64) {
    wait_for("BroSSH logind inhibitor state", timeout_secs, || {
        let listed = system_inhibitors().contains("An SSH session is active");
        listed == present
    });
}

#[test]
#[ignore]
#[cfg(target_os = "linux")]
fn sleep_inhibitor_is_held_and_released_with_standing_server_sessions() {
    let Some(s) = stand() else { return };
    let _g = SERVER.lock().unwrap_or_else(|e| e.into_inner());
    let mut settings = s.core.app_settings();
    settings.prevent_sleep = true;
    s.core
        .update_app_settings(settings)
        .expect("enable sleep protection");

    s.profile("sleep-logout");
    s.exec(Command::Login {
        profile: "sleep-logout".into(),
    })
    .expect("login");
    wait_for_brossh_inhibitor(true, 15);
    assert!(
        system_inhibitors().contains("BroSSH"),
        "the inhibitor belongs to this application"
    );
    s.exec(Command::Logout {
        profile: "sleep-logout".into(),
    })
    .expect("logout");
    wait_for_brossh_inhibitor(false, 15);

    
    
    
    s.profile("sleep-drop");
    s.exec(Command::Login {
        profile: "sleep-drop".into(),
    })
    .expect("login");
    wait_for_brossh_inhibitor(true, 15);
    let _ = s.exec(Command::RunCommand {
        profile: "sleep-drop".into(),
        command: "kill -9 $PPID".into(),
        timeout_secs: Some(5),
    });
    wait_for_brossh_inhibitor(false, 15);

    s.profile("sleep-shutdown");
    s.exec(Command::Login {
        profile: "sleep-shutdown".into(),
    })
    .expect("login");
    wait_for_brossh_inhibitor(true, 15);
    drop(s); 
    wait_for_brossh_inhibitor(false, 15);
}

#[test]
#[ignore]
fn a_dropped_session_reconnects_when_the_server_returns() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("again");
    s.prefs("again", |pr| {
        pr.options.reconnect = true;
        pr.options.reconnect_timeout_secs = 1;
    });
    s.exec(Command::Login {
        profile: "again".into(),
    })
    .expect("login");
    let first: Vec<api::SessionInfo> = s.data(Command::ListSessions);
    let first_id = first[0].id;
    let _restart = RestartOnDrop;
    ctl("stop");
    drop_test_sessions();
    wait_for("the session to be lost", 15, || {
        let now: Vec<api::SessionInfo> = s.data(Command::ListSessions);
        now.iter().all(|x| x.id != first_id || !x.alive)
    });
    std::thread::sleep(Duration::from_secs(2));
    ctl("start");
    wait_for("a reconnected session", 30, || {
        let now: Vec<api::SessionInfo> = s.data(Command::ListSessions);
        now.iter()
            .any(|x| x.profile == "again" && x.alive && x.id != first_id)
    });
    assert_eq!(s.run("again", "echo back"), "back\n");
    s.exec(Command::Logout {
        profile: "again".into(),
    })
    .expect("logout");
}

#[test]
#[ignore]
fn a_rotated_host_key_is_refused_then_accepted_in_one_decision() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("rekey");
    s.exec(Command::Login {
        profile: "rekey".into(),
    })
    .expect("first login learns the key");
    let before = s.core.known_host_fingerprints(HOST, PORT);
    s.exec(Command::Logout {
        profile: "rekey".into(),
    })
    .expect("logout");
    ctl("rotate");
    let _restart = RestartOnDrop;
    ctl("stop");
    std::thread::sleep(Duration::from_millis(500));
    ctl("start");
    wait_for("the server", 10, || {
        TcpStream::connect((HOST, PORT)).is_ok()
    });
    while s.events.try_recv().is_ok() {}
    let refused = s
        .exec(Command::Login {
            profile: "rekey".into(),
        })
        .unwrap_err();
    assert!(refused.contains("changed"), "{refused}");
    let presented = s
        .events
        .try_iter()
        .find_map(|e| match e {
            UiEvent::HostKeyChanged { presented, .. } => Some(presented),
            _ => None,
        })
        .expect("the presented key");
    assert!(!before.contains(&presented), "a really new key");
    let accepted: api::ChangedHostKeyInfo = s.data(Command::AcceptChangedHostKey {
        profile: "rekey".into(),
        presented_sha256: presented.clone(),
    });
    assert!(
        accepted
            .replaced
            .iter()
            .any(|r| before.contains(&r.sha256) || before.iter().any(|b| b.ends_with(&r.sha256))),
        "{:?} vs {before:?}",
        accepted.replaced
    );
    assert_eq!(s.core.known_host_fingerprints(HOST, PORT), vec![presented]);
    assert_eq!(s.run("rekey", "echo trusted"), "trusted\n");
    s.exec(Command::Logout {
        profile: "rekey".into(),
    })
    .expect("logout");
}

#[test]
#[ignore]
fn encrypted_client_key_unlocks_from_core_after_vault_reopen_and_authenticates_live() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    let source = std::fs::read_to_string(STAND_KEY).expect("stand private key");
    let key: api::KeyInfo = s.data(Command::ImportKey {
        name: "encrypted-stand-key".into(),
        format: brossh_control::PrivateKeyFormat::OpenSsh,
        private_key: api::WriteOnlySecret::new(source),
        passphrase: Some(api::WriteOnlySecret::new("key-passphrase".into())),
    });
    let p = Profile {
        certificate: None,
        name: "encrypted-key-login".into(),
        host: HOST.into(),
        port: PORT,
        user: USER.into(),
        auth_method: AuthMethod::PublicKey,
        secret_id: Some(key.id.clone()),
        forwarding: vec![],
        terminal: Default::default(),
    };
    s.core
        .save_profile(p.clone(), None, None)
        .expect("save profile");
    
    
    s.core.lock_vault();
    s.core.unlock(b"correct horse").expect("reopen vault");
    let locked_login = s
        .exec(Command::Login {
            profile: p.name.clone(),
        })
        .unwrap_err();
    assert!(locked_login.contains("is locked"), "{locked_login}");
    assert!(s
        .exec(Command::UnlockKey {
            id: key.id.clone(),
            passphrase: api::WriteOnlySecret::new("wrong".into()),
        })
        .is_err());
    s.exec(Command::UnlockKey {
        id: key.id.clone(),
        passphrase: api::WriteOnlySecret::new("key-passphrase".into()),
    })
    .expect("unlock key");
    s.exec(Command::Login {
        profile: p.name.clone(),
    })
    .expect("public-key login");
    assert_eq!(
        s.run(&p.name, "echo encrypted-key-ok"),
        "encrypted-key-ok\n"
    );
    s.exec(Command::Logout {
        profile: p.name.clone(),
    })
    .expect("logout");
    s.exec(Command::ChangeKeyPassphrase {
        id: key.id.clone(),
        current_passphrase: Some(api::WriteOnlySecret::new("key-passphrase".into())),
        new_passphrase: Some(api::WriteOnlySecret::new("changed-passphrase".into())),
    })
    .expect("change key passphrase");
    s.core.lock_vault();
    s.core.unlock(b"correct horse").expect("reopen vault");
    assert!(s
        .exec(Command::Login {
            profile: p.name.clone()
        })
        .unwrap_err()
        .contains("is locked"));
    assert!(s
        .exec(Command::UnlockKey {
            id: key.id.clone(),
            passphrase: api::WriteOnlySecret::new("key-passphrase".into()),
        })
        .is_err());
    s.exec(Command::UnlockKey {
        id: key.id.clone(),
        passphrase: api::WriteOnlySecret::new("changed-passphrase".into()),
    })
    .expect("unlock with changed passphrase");
    s.exec(Command::Login {
        profile: p.name.clone(),
    })
    .expect("reopened login");
    assert_eq!(s.run(&p.name, "echo reopened-key-ok"), "reopened-key-ok\n");
    s.exec(Command::Logout {
        profile: p.name.clone(),
    })
    .expect("logout");
}


fn occurrences(dir: &std::path::Path, needle: &[u8]) -> usize {
    let mut n = 0;
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            n += occurrences(&path, needle);
        } else if let Ok(bytes) = std::fs::read(&path) {
            n += bytes.windows(needle.len()).filter(|w| *w == needle).count();
        }
    }
    n
}






#[test]
#[ignore]
fn a_stored_password_logs_in_after_reopen_and_a_wrong_master_fails_closed() {
    if std::env::var_os("BROSSH_TEST_SERVER").is_none() {
        eprintln!("skipped: set BROSSH_TEST_SERVER=1 (needs a running test server)");
        return;
    }
    let _g = lock_stand();
    let dir = tempfile::tempdir().expect("tmp");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("rt");
    let open_in = |d: &std::path::Path| {
        let (tx, rx) = std::sync::mpsc::channel();
        (
            Core::new(Paths::under(d), rt.handle().clone(), tx).expect("core"),
            rx,
        )
    };
    let open = || open_in(dir.path());
    let (core, _rx) = open();
    core.unlock(b"master one").expect("create vault");
    let p = Profile {
        certificate: None,
        name: "sealed".into(),
        host: HOST.into(),
        port: PORT,
        user: USER.into(),
        auth_method: AuthMethod::Password,
        secret_id: None,
        forwarding: vec![],
        terminal: Default::default(),
    };
    
    
    let control = tempfile::tempdir().expect("tmp");
    {
        let (c, _rx) = open_in(control.path());
        c.unlock(b"master one").expect("control vault");
        c.save_profile(p.clone(), None, None)
            .expect("control profile");
    }
    core.save_profile(p, Some(PASSWORD), None)
        .expect("save with password");
    assert!(core.has_stored_password("sealed"));
    rt.block_on(core.login("sealed", None))
        .expect("first login");
    rt.block_on(core.logout("sealed")).expect("logout");
    drop(core);

    
    
    let (with_pw, without) = (
        occurrences(dir.path(), PASSWORD.as_bytes()),
        occurrences(control.path(), PASSWORD.as_bytes()),
    );
    assert!(without > 0, "the control vault holds the user name");
    assert_eq!(
        with_pw, without,
        "the stored password is not on disk in clear"
    );
    let args = std::fs::read("/proc/self/cmdline").expect("cmdline");
    assert!(!args
        .windows(PASSWORD.len())
        .any(|w| w == PASSWORD.as_bytes()));

    
    let (core, _rx) = open();
    assert!(core.unlock(b"master two").is_err(), "wrong master password");
    assert!(
        rt.block_on(core.login("sealed", None)).is_err(),
        "locked vault cannot log in"
    );
    drop(core);

    
    let (core, _rx) = open();
    core.unlock(b"master one").expect("unlock");
    assert!(core.has_stored_password("sealed"));
    let live = rt
        .block_on(core.login("sealed", None))
        .expect("login after reopen");
    assert!(!live.session.is_closed());
    rt.block_on(core.logout("sealed")).expect("logout");

    
    rt.block_on(core.execute(Command::ClearProfilePassword {
        name: "sealed".into(),
    }))
    .expect("clear profile password through the shared command");
    assert!(!core.has_stored_password("sealed"));
    assert!(
        rt.block_on(core.login("sealed", None)).is_err(),
        "no stored password, nobody to ask"
    );
}




#[test]
#[ignore]
fn logout_when_idle_follows_forwarded_connections_on_the_stand() {
    let Some(s) = stand() else { return };
    let _g = lock_stand();
    s.profile("idle-fwd");
    s.prefs("idle-fwd", |p| p.options.logout_when_idle = true);
    s.exec(Command::Login {
        profile: "idle-fwd".into(),
    })
    .expect("login");
    let l = free_port();
    let _: api::TunnelInfo = s.data(Command::AddTunnel {
        profile: "idle-fwd".into(),
        rule: ForwardRule {
            direction: ForwardDirection::Local,
            bind_address: "127.0.0.1".into(),
            bind_port: l,
            target: Some(format!("{HOST}:{PORT}")),
            comment: String::new(),
            connect_interface: None,
        },
    });
    let sessions = || -> usize { s.data::<Vec<api::SessionInfo>>(Command::ListSessions).len() };
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(sessions(), 1, "no activity yet is not the end of activity");
    let tunnel = TcpStream::connect(("127.0.0.1", l)).expect("local tunnel");
    let mut first = [0u8; 8];
    (&tunnel)
        .read_exact(&mut first)
        .expect("the stand's banner through the tunnel");
    assert_eq!(&first, b"SSH-2.0-");
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        sessions(),
        1,
        "an open forwarded connection keeps the session"
    );
    drop(tunnel);
    wait_for("logout after the forwarded connection closed", 10, || {
        sessions() == 0
    });
}

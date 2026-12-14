use brossh_control::{api, bind, serve, Command, ControlTarget, Reply};
use std::sync::{Arc, Mutex};
use vault_core::ProfilePreferences;

#[derive(Default)]
struct Recording(Mutex<Vec<Command>>);

impl ControlTarget for Recording {
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        let reply = match &command {
            Command::DedupeProfiles { .. } => Reply {
                detail: None,
                data: Some(serde_json::json!([])),
            },
            Command::CreateProfile { profile, .. } => Reply::data(&api::ProfileInfo {
                id: "profile-1".into(),
                revision: 1,
                name: profile.name.clone(),
                host: profile.host.clone(),
                port: profile.port,
                user: profile.user.clone(),
                auth_method: "password".into(),
                key_name: None,
                key_id: None,
                tunnels: vec![],
                terminal_type: profile.terminal_type.clone(),
                columns: profile.columns,
                rows: profile.rows,
            })
            .map_err(|e| e.to_string())?,
            Command::GetProfilePreferences { .. } => Reply::data(&api::ProfilePreferencesInfo {
                revision: 7,
                preferences: ProfilePreferences::default(),
            })
            .map_err(|e| e.to_string())?,
            Command::UpdateProfilePreferences {
                revision,
                preferences,
                ..
            } => {
                if *revision != 7 {
                    return Err("unexpected preference revision".into());
                }
                Reply::data(&api::ProfilePreferencesInfo {
                    revision: 8,
                    preferences: preferences.clone(),
                })
                .map_err(|e| e.to_string())?
            }
            other => return Err(format!("unexpected command {}", other.kind())),
        };
        self.0.lock().map_err(|e| e.to_string())?.push(command);
        Ok(reply)
    }
}

async fn start() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    Arc<Recording>,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("control.sock");
    let target = Arc::new(Recording::default());
    let listener = bind(&socket).await.unwrap();
    let task = tokio::spawn(serve(listener, target.clone()));
    (dir, socket, target, task)
}

#[tokio::test]
async fn profile_create_sends_the_shared_create_profile_operation() {
    let (_dir, socket, target, task) = start().await;
    let output = run(&[
        "profile",
        "create",
        "prod",
        "--host",
        "db.example.test",
        "--user",
        "operator",
        "--socket",
        socket.to_str().unwrap(),
    ])
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let commands = target.0.lock().unwrap();
    assert!(
        matches!(commands.as_slice(), [Command::CreateProfile { profile, password: None }]
        if profile == &api::ProfileDraft {
            name: "prod".into(), host: "db.example.test".into(), port: 22,
            user: "operator".into(), auth_method: api::ProfileAuthMethod::Password,
            key_id: None, forwarding: vec![], terminal_type: "xterm-256color".into(),
            columns: 80, rows: 24,
        })
    );
    task.abort();
}

async fn run(args: &[&str]) -> std::process::Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh"))
        .args(args)
        .output()
        .await
        .unwrap()
}

#[tokio::test]
async fn profile_dedupe_sends_the_explicit_dry_run_operation() {
    let (_dir, socket, target, task) = start().await;
    let output = run(&[
        "profile",
        "dedupe",
        "--dry-run",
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
        target.0.lock().unwrap().as_slice(),
        [Command::DedupeProfiles { dry_run: true }]
    ));
    task.abort();
}

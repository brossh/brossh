use brossh_control::{api, Command, ControlTarget, Reply};
use brossh_mcp::{
    backend::{TargetBackend, UnixControl},
    server::BroSshMcp,
};
use rmcp::{
    model::{CallToolRequestParams, GetPromptRequestParams, ReadResourceRequestParams},
    ServiceExt,
};
use serde_json::{json, Value};
use std::{
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};
use vault_core::{
    AuthMethod, Profile, ProfileCredentialChange, ProfileRecord, TerminalPreferences, Vault,
};
type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
const TOOLS_COUNT: usize = 85;
const RESOURCES_COUNT: usize = 8;
const RESOURCE_TEMPLATES_COUNT: usize = 1;
const PROMPTS_COUNT: usize = 7;

struct Core {
    vault: Mutex<Vault>,
    seen: Mutex<Vec<String>>,
}
impl Core {
    fn new(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut vault = Vault::create(path, b"never-exposed-master")?;
        vault.put_secret("password", "password", b"never-exposed-password")?;
        vault.put_profile(&Profile {
            certificate: None,
            name: "prod".into(),
            host: "host.example".into(),
            port: 22,
            user: "operator".into(),
            auth_method: AuthMethod::Password,
            secret_id: Some("password".into()),
            forwarding: vec![],
            terminal: TerminalPreferences::default(),
        })?;
        Ok(Self {
            vault: Mutex::new(vault),
            seen: Mutex::new(vec![]),
        })
    }
}
fn profile_info(record: ProfileRecord) -> api::ProfileInfo {
    api::ProfileInfo {
        id: record.id,
        revision: record.revision,
        name: record.profile.name,
        host: record.profile.host,
        port: record.profile.port,
        user: record.profile.user,
        auth_method: api::auth_method_name(&record.profile.auth_method).into(),
        key_name: None,
        key_id: None,
        tunnels: record
            .profile
            .forwarding
            .iter()
            .map(api::RuleInfo::from)
            .collect(),
        terminal_type: record.profile.terminal.terminal_type.clone(),
        columns: record.profile.terminal.columns,
        rows: record.profile.terminal.rows,
    }
}
impl ControlTarget for Core {
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        self.seen
            .lock()
            .map_err(|_| "poisoned")?
            .push(command.kind().into());
        match command {
            Command::ListProfiles => {
                let vault = self.vault.lock().map_err(|_| "poisoned")?;
                let profiles = vault
                    .list_profile_records()
                    .map_err(|_| "vault error")?
                    .into_iter()
                    .map(profile_info)
                    .collect::<Vec<_>>();
                Reply::data(&profiles)
            }
            Command::CreateProfile { profile, password } => {
                let mut profile = profile.into_profile().map_err(str::to_owned)?;
                let pw_id = format!("password:{}", profile.name);
                let credential = if matches!(
                    profile.auth_method,
                    AuthMethod::Password | AuthMethod::KeyboardInteractive
                ) {
                    profile.secret_id = Some(pw_id.clone());
                    match password.as_ref() {
                        Some(value) => ProfileCredentialChange::Set {
                            id: &pw_id,
                            name: "profile password",
                            payload: value.expose().as_bytes(),
                            delete_old: None,
                        },
                        None => ProfileCredentialChange::Keep,
                    }
                } else if password.is_some() {
                    return Err("password only applies to password authentication".into());
                } else {
                    ProfileCredentialChange::Keep
                };
                let mut vault = self.vault.lock().map_err(|_| "poisoned")?;
                let record = vault
                    .save_profile_atomic(None, None, &profile, credential)
                    .map_err(|e| e.to_string())?;
                Reply::data(&profile_info(record))
            }
            Command::UpdateProfile {
                name,
                revision,
                profile,
                password,
            } => {
                let mut profile = profile.into_profile().map_err(str::to_owned)?;
                let old_pw = format!("password:{name}");
                let new_pw = format!("password:{}", profile.name);
                let credential = if matches!(
                    profile.auth_method,
                    AuthMethod::Password | AuthMethod::KeyboardInteractive
                ) {
                    profile.secret_id = Some(new_pw.clone());
                    match password.as_ref() {
                        Some(value) => ProfileCredentialChange::Set {
                            id: &new_pw,
                            name: "profile password",
                            payload: value.expose().as_bytes(),
                            delete_old: Some(&old_pw),
                        },
                        None if old_pw != new_pw => ProfileCredentialChange::Move {
                            from: &old_pw,
                            to: &new_pw,
                            name: "profile password",
                        },
                        None => ProfileCredentialChange::Keep,
                    }
                } else if password.is_some() {
                    return Err("password only applies to password authentication".into());
                } else {
                    ProfileCredentialChange::Delete { id: &old_pw }
                };
                let mut vault = self.vault.lock().map_err(|_| "poisoned")?;
                let record = vault
                    .save_profile_atomic(Some(&name), Some(revision), &profile, credential)
                    .map_err(|e| e.to_string())?;
                Reply::data(&profile_info(record))
            }
            Command::DeleteProfile { name, revision } => {
                let mut vault = self.vault.lock().map_err(|_| "poisoned")?;
                vault
                    .delete_profile_atomic(&name, revision, Some(&format!("password:{name}")))
                    .map_err(|e| e.to_string())?;
                Ok(Reply::none())
            }
            Command::ClearProfilePassword { name } => {
                self.vault
                    .lock()
                    .map_err(|_| "poisoned")?
                    .delete_secret(&format!("password:{name}"))
                    .map_err(|_| "vault error".to_owned())?;
                Ok(Reply::none())
            }
            Command::ListSessions => Reply::data(&vec![api::SessionInfo {
                id: 7,
                profile: "prod".into(),
                endpoint: "operator@host.example:22".into(),
                socket_peer_address: "192.0.2.1:22".into(),
                connected_at: 1,
                alive: true,
                lost_reason: None,
                tunnels: 0,
            }]),
            Command::Login { profile } if profile == "bad" => {
                Err("never-exposed-password: backend failure".into())
            }
            Command::Login { .. }
            | Command::Logout { .. }
            | Command::NewTerminal { .. }
            | Command::RemoveTunnel { .. }
            | Command::SetTunnelRunning { .. }
            | Command::ApplySavedTunnels { .. } => Ok(Reply::none()),
            Command::AcceptChangedHostKey { .. } => Reply::data(&api::ChangedHostKeyInfo {
                session: api::SessionInfo {
                    id: 7,
                    profile: "prod".into(),
                    endpoint: "operator@host.example:22".into(),
                    socket_peer_address: "192.0.2.1:22".into(),
                    connected_at: 1,
                    alive: true,
                    lost_reason: None,
                    tunnels: 0,
                },
                replaced: Vec::new(),
            }),
            Command::GetAppSettings => Reply::data(&api::AppSettingsInfo {
                settings: json!({"theme":"studio"}),
                proxy_configured: false,
            }),
            Command::UpdateAppSettings { settings } => Reply::data(&api::AppSettingsInfo {
                settings,
                proxy_configured: false,
            }),
            Command::GetProxySettings => Reply::data(&api::ProxySettingsInfo {
                settings: json!({"use_proxy":false,"port":1080}),
                configured: false,
            }),
            Command::UpdateProxySettings { settings } => Reply::data(&api::ProxySettingsInfo {
                settings,
                configured: false,
            }),
            Command::SetProxyPasswordFromProfile { .. } | Command::ClearProxyPassword => {
                Ok(Reply::none())
            }
            Command::RunCommand { command, .. } => {
                assert_eq!(command, "echo TOP_SECRET");
                Reply::data(&api::CommandOutput {
                    exit_status: Some(0),
                    exit_signal: None,
                    stdout: "result".into(),
                    stderr: String::new(),
                    truncated: false,
                })
            }
            Command::SftpList { .. } => Reply::data(&vec![api::FileEntry {
                name: "report.txt".into(),
                path: "/report.txt".into(),
                kind: "file".into(),
                size: 10,
                permissions: Some(0o600),
                modified: None,
                owner: None,
                group: None,
                uid: Some(1000),
                gid: Some(1000),
            }]),
            Command::SftpMount { profile } => Reply::data(&api::SftpMountInfo {
                profile,
                mountpoint: "/tmp/remote".into(),
                remote_path: ".".into(),
                read_only: false,
            }),
            Command::SftpUnmount { .. } | Command::SftpCopy { .. } => Ok(Reply::none()),
            Command::SftpMirror {
                direction,
                local_path,
                remote_path,
                dry_run,
                ..
            } => Reply::data(&api::SftpMirrorInfo {
                direction,
                local_path,
                remote_path,
                dry_run,
                created_folders: vec![],
                copied: vec!["index.html".into()],
                deleted: vec![],
                skipped: vec![],
                unchanged: 4,
            }),
            Command::SftpOpen { path, edit, .. } => Reply::data(&api::SftpOpenInfo {
                remote_path: path,
                local_path: "/home/u/.local/share/brossh/sftp-edit/7/0/notes.txt".into(),
                edit,
            }),
            Command::SftpHash {
                path, algorithm, ..
            } => Reply::data(&api::SftpHashInfo {
                path,
                algorithm,
                hex: "ba7816bf".into(),
                size: 3,
            }),
            Command::SftpGet {
                local_path,
                remote_path,
                ..
            }
            | Command::SftpPut {
                local_path,
                remote_path,
                ..
            } => Reply::data(&api::TransferInfo {
                local_path,
                remote_path,
                bytes: 10,
                content: None,
            }),
            Command::ListTunnels { .. } => Reply::data(&Vec::<api::TunnelInfo>::new()),
            Command::AddTunnel { rule, .. } => Reply::data(&api::TunnelInfo {
                id: "tunnel-7-1".into(),
                session_id: 7,
                profile: "prod".into(),
                rule: (&rule).into(),
                status: "running".into(),
                failed: false,
            }),
            Command::ListKeys => Reply::data(&Vec::<api::KeyInfo>::new()),
            Command::GenerateKey {
                name, passphrase, ..
            } => {
                assert!(!format!("{:?}", passphrase).contains("mcp-key-passphrase-sentinel"));
                let key = keyring::Key::generate(keyring::KeyType::Ed25519, &name)
                    .map_err(|_| "generation error")?;
                key.store(
                    &mut *self.vault.lock().map_err(|_| "poisoned")?,
                    &name,
                    &name,
                )
                .map_err(|_| "store error")?;
                let public =
                    keyring::export_public(key.public_key(), keyring::PublicFormat::OpenSsh)
                        .map_err(|_| "export error")?;
                Reply::data(&api::KeyInfo {
                    id: name.clone(),
                    name,
                    algorithm: "ssh-ed25719".into(),
                    fingerprint: "SHA256:test".into(),
                    public_openssh: public,
                })
            }
            Command::UnlockKey { id, passphrase } => {
                assert_eq!(id, "key:1");
                assert!(!format!("{:?}", passphrase).contains("secret"));
                Ok(Reply::none())
            }
            Command::ChangeKeyPassphrase {
                id,
                current_passphrase,
                new_passphrase,
            } => {
                assert_eq!(id, "key:1");
                assert!(!format!("{:?}{:?}", current_passphrase, new_passphrase).contains("secret"));
                Ok(Reply::none())
            }
            Command::SessionLog { session } => Reply::data(&api::SessionLog {
                session_id: session,
                text: "remote transcript".into(),
                truncated: false,
            }),
            _ => Err("unsupported fixture operation".into()),
        }
    }
}
fn args(name: &'static str, value: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name).with_arguments(value.as_object().cloned().unwrap_or_default())
}

#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);
struct CaptureWriter(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for CaptureWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("capture poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = CaptureWriter;
    fn make_writer(&'a self) -> Self::Writer {
        CaptureWriter(self.0.clone())
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_lists_all_schemas_and_round_trips_every_handler() -> TestResult {
    let logs = Arc::new(Mutex::new(vec![]));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Capture(logs.clone()))
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .finish();
    
    
    
    tracing::subscriber::set_global_default(subscriber)?;

    let dir = tempfile::tempdir()?;
    let core = Arc::new(Core::new(&dir.path().join("vault.db"))?);
    let server = BroSshMcp::new(Arc::new(TargetBackend::from_target(core.clone())));
    let (a, b) = tokio::io::duplex(1024 * 1024);
    let serving = tokio::spawn(async move {
        let running = server.serve(a).await?;
        running.waiting().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let client = ().serve(b).await?;
    let tools = client.list_tools(None).await?;
    
    
    assert!(
        String::from_utf8(logs.lock().map_err(|_| "poisoned")?.clone())?
            .contains("Service initialized as server"),
        "capture is not receiving the spawned rmcp server's lifecycle events"
    );
    assert_eq!(tools.tools.len(), TOOLS_COUNT, "tools/list primitive count");
    for name in [
        "set_profile_proxy_password_from_profile",
        "clear_profile_proxy_password",
    ] {
        assert!(
            tools.tools.iter().any(|tool| tool.name == name),
            "missing {name}"
        );
    }
    let export_private_schema = tools
        .tools
        .iter()
        .find(|tool| tool.name == "export_private_key")
        .ok_or("missing export_private_key tool")?;
    assert_eq!(
        export_private_schema.input_schema["properties"]["format"]["$ref"],
        json!("#/$defs/PrivateKeyFormat"),
        "private export references the typed format schema"
    );
    assert_eq!(
        export_private_schema.input_schema["$defs"]["PrivateKeyFormat"]["enum"],
        json!(["openssh", "putty"]),
        "private export advertises both supported formats"
    );
    for expected in [
        "open_local_path",
        "sftp_create_file",
        "sftp_mount",
        "sftp_unmount",
        "sftp_make_dir",
        "sftp_remove_file",
        "sftp_remove_dir",
        "sftp_rename",
        "sftp_create_link",
        "sftp_hash",
        "sftp_open",
        "sftp_copy",
        "sftp_mirror",
        "import_profiles",
        "export_profiles",
        "import_key",
        "rename_key",
        "delete_key",
        "export_public_key",
        "export_private_key",
        "list_known_hosts",
        "import_known_hosts",
        "remove_known_host",
        "export_known_hosts",
        "list_terminal_channels",
        "write_terminal",
        "resize_terminal",
        "close_terminal",
        "open_remote_desktop",
        "list_remote_desktops",
        "close_remote_desktop",
        "list_proxy_listeners",
        "set_tunnel_running",
        "apply_saved_tunnels",
        "get_app_settings",
        "get_proxy_settings",
        "update_proxy_settings",
        "set_proxy_password_from_profile",
        "clear_proxy_password",
        "clear_profile_password",
    ] {
        assert!(
            tools.tools.iter().any(|tool| tool.name == expected),
            "missing tool {expected}"
        );
    }
    let cases = [
        ("list_profiles", json!({})),
        (
            "create_profile",
            json!({"profile":{"name":"agent-created","host":"created.example","port":22,"user":"operator","auth_method":"password","key_id":null,"forwarding":[],"terminal_type":"xterm-256color","columns":80,"rows":24},"password":"tool-secret-not-logged"}),
        ),
        (
            "update_profile",
            json!({"name":"agent-created","revision":1,"profile":{"name":"agent-created","host":"created.example","port":22,"user":"alice","auth_method":"password","key_id":null,"forwarding":[],"terminal_type":"xterm-256color","columns":80,"rows":24},"password":null}),
        ),
        ("clear_profile_password", json!({"name":"agent-created"})),
        (
            "delete_profile",
            json!({"name":"agent-created","revision":2}),
        ),
        ("connect", json!({"profile":"prod"})),
        ("disconnect", json!({"session_id":7})),
        ("list_sessions", json!({})),
        (
            "run_command",
            json!({"session_id":7,"command":"echo TOP_SECRET"}),
        ),
        ("open_terminal", json!({"session_id":7})),
        ("sftp_list", json!({"session_id":7,"path":"/"})),
        ("sftp_mount", json!({"session_id":7})),
        ("sftp_unmount", json!({"session_id":7})),
        (
            "sftp_hash",
            json!({"session_id":7,"path":"/abc.txt","algorithm":"sha256"}),
        ),
        (
            "sftp_open",
            json!({"session_id":7,"path":"/notes.txt","edit":true}),
        ),
        (
            "sftp_copy",
            json!({"session_id":7,"from_path":"/a.txt","to_path":"/b.txt"}),
        ),
        (
            "sftp_mirror",
            json!({"session_id":7,"direction":"upload","local_path":"/tmp/site","remote_path":"/srv/site","dry_run":true}),
        ),
        (
            "sftp_get",
            json!({"session_id":7,"local_path":"/tmp/report","remote_path":"/report.txt"}),
        ),
        (
            "sftp_put",
            json!({"session_id":7,"local_path":"/tmp/report","remote_path":"/report.txt"}),
        ),
        (
            "add_tunnel",
            json!({"session_id":7,"direction":"local","bind_address":"127.0.0.1","bind_port":8888,"target":"localhost:80"}),
        ),
        (
            "remove_tunnel",
            json!({"session_id":7,"tunnel_id":"tunnel-7-1"}),
        ),
        (
            "set_tunnel_running",
            json!({"session_id":7,"tunnel_id":"tunnel-7-1","running":false}),
        ),
        ("apply_saved_tunnels", json!({"session_id":7})),
        ("get_app_settings", json!({})),
        ("get_proxy_settings", json!({})),
        (
            "update_proxy_settings",
            json!({"settings":{"use_proxy":false,"port":1080}}),
        ),
        ("set_proxy_password_from_profile", json!({"profile":"prod"})),
        ("clear_proxy_password", json!({})),
        ("list_tunnels", json!({})),
        (
            "generate_key",
            json!({"name":"new-key","algorithm":"ed25519","passphrase":"mcp-key-passphrase-sentinel"}),
        ),
        ("unlock_key", json!({"id":"key:1","passphrase":"secret"})),
        (
            "change_key_passphrase",
            json!({"id":"key:1","current_passphrase":"old","new_passphrase":"new"}),
        ),
        ("list_keys", json!({})),
    ];
    for (name, arguments) in cases {
        let schema = tools
            .tools
            .iter()
            .find(|t| t.name == name)
            .ok_or("missing tool")?;
        assert_eq!(schema.input_schema.get("type"), Some(&json!("object")));
        assert!(schema.output_schema.is_some(), "{name} output is typed");
        let result = client.call_tool(args(name, arguments)).await?;
        assert_ne!(result.is_error, Some(true), "{name}");
        let serialized = serde_json::to_string(&result)?;
        assert!(!serialized.contains("never-exposed"));
        if name == "sftp_mirror" {
            let out = result.structured_content.clone().ok_or("mirror output")?;
            assert_eq!(out["copied"], json!(["index.html"]));
            assert_eq!(out["dry_run"], json!(true));
            assert_eq!(out["direction"], json!("upload"));
        }
        if name == "sftp_open" {
            assert_eq!(
                result.structured_content,
                Some(json!({
                    "remote_path": "/notes.txt",
                    "local_path": "/home/u/.local/share/brossh/sftp-edit/7/0/notes.txt",
                    "edit": true
                }))
            );
        }
        if name == "sftp_hash" {
            assert_eq!(
                result.structured_content,
                Some(json!({"path":"/abc.txt","algorithm":"sha256","hex":"ba7816bf","size":3}))
            );
        }
        if name == "list_profiles" {
            assert_eq!(
                result.structured_content,
                Some(json!({"profiles":[{"name":"prod","host":"host.example"}]}))
            );
        }
    }
    assert!(
        !String::from_utf8(logs.lock().map_err(|_| "poisoned")?.clone())?
            .contains("tool-secret-not-logged")
    );
    assert!(
        !String::from_utf8(logs.lock().map_err(|_| "poisoned")?.clone())?
            .contains("mcp-key-passphrase-sentinel")
    );
    assert!(client
        .call_tool(CallToolRequestParams::new("unknown_tool"))
        .await
        .is_err());
    for (forbidden, arguments) in [
        ("unlock_vault", json!({"password":"example"})),
        ("accept_changed_host_key", json!({"profile":"prod","presented_sha256":"SHA256:new"})),
        ("update_app_settings", json!({"settings":{"theme":"studio"}})),
    ] {
        assert!(client.call_tool(args(forbidden, arguments)).await.is_err(), "{forbidden}");
    }
    let bad = client
        .call_tool(args("connect", json!({"profile":"bad"})))
        .await;
    assert!(!format!("{bad:?}").contains("never-exposed"));
    let tool_names: Vec<String> = tools.tools.iter().map(|t| t.name.to_string()).collect();
    for tool in tools.tools {
        let mut properties = vec![];
        api::schema_property_names(&serde_json::to_value(tool.output_schema)?, &mut properties);
        for property in properties {
            for forbidden in api::FORBIDDEN_FIELD_WORDS {
                assert!(!property.to_lowercase().contains(forbidden), "{property}");
            }
        }
    }
    let resources = client.list_resources(None).await?;
    assert_eq!(
        resources.resources.len(),
        RESOURCES_COUNT,
        "resources/list primitive count"
    );
    
    let help = client
        .read_resource(ReadResourceRequestParams::new("brossh://help"))
        .await?;
    let help = serde_json::to_string(&help)?;
    for name in &tool_names {
        assert!(help.contains(&format!("### `{name}`")), "help lacks {name}");
    }
    let errors = client
        .read_resource(ReadResourceRequestParams::new("brossh://help/errors"))
        .await?;
    assert!(serde_json::to_string(&errors)?.contains("core_rejected"));
    let templates = client.list_resource_templates(None).await?;
    assert_eq!(
        templates.resource_templates.len(),
        RESOURCE_TEMPLATES_COUNT,
        "resources/templates/list primitive count"
    );
    for uri in [
        "brossh://profiles",
        "brossh://sessions",
        "brossh://tunnels",
        "brossh://keys",
        "brossh://sessions/7/log",
    ] {
        let resource = client
            .read_resource(ReadResourceRequestParams::new(uri))
            .await?;
        assert_eq!(resource.contents.len(), 1);
        assert!(!serde_json::to_string(&resource)?.contains("never-exposed"));
    }
    assert!(client
        .read_resource(ReadResourceRequestParams::new("brossh://keys/private"))
        .await
        .is_err());
    let prompts = client.list_prompts(None).await?;
    assert_eq!(
        prompts.prompts.len(),
        PROMPTS_COUNT,
        "prompts/list primitive count"
    );
    for prompt in prompts.prompts {
        let arguments = prompt
            .arguments
            .unwrap_or_default()
            .into_iter()
            .map(|a| (a.name, Value::String("value".into())))
            .collect();
        let result = client
            .get_prompt(GetPromptRequestParams::new(prompt.name).with_arguments(arguments))
            .await?;
        assert_eq!(result.messages.len(), 1);
    }
    assert!(client
        .get_prompt(GetPromptRequestParams::new("connect_and_run"))
        .await
        .is_err());
    client.cancel().await?;
    serving.await??;
    let captured = String::from_utf8(logs.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(captured.contains("MCP tool call received"));
    assert!(captured.contains("run_command"));
    assert!(!captured.contains("TOP_SECRET"));
    assert!(!captured.contains("never-exposed"));
    Ok(())
}

#[tokio::test]
async fn tool_call_reaches_real_control_socket() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("control.sock");
    let core = Arc::new(Core::new(&dir.path().join("vault.db"))?);
    let listener = brossh_control::bind(&path).await?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    let core_task = tokio::spawn(brossh_control::serve(listener, core.clone()));
    let server = BroSshMcp::new(Arc::new(UnixControl::new(path)));
    let (a, b) = tokio::io::duplex(65736);
    let task = tokio::spawn(async move {
        let running = server.serve(a).await?;
        running.waiting().await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let client = ().serve(b).await?;
    let response = client
        .call_tool(CallToolRequestParams::new("list_profiles"))
        .await?;
    assert_eq!(
        response.structured_content,
        Some(json!({"profiles":[{"name":"prod","host":"host.example"}]}))
    );
    assert!(core
        .seen
        .lock()
        .map_err(|_| "poisoned")?
        .contains(&"list_profiles".to_owned()));
    client.cancel().await?;
    task.await??;
    core_task.abort();
    Ok(())
}

#[tokio::test]
async fn connect_uses_profile_default_and_allows_explicit_override() -> TestResult {
    use brossh_mcp::backend::{InProcess, Operation, Output, CoreError};
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let backend = InProcess(move |operation| {
        let recorded = recorded.clone();
        async move {
            let Operation::Connect { profile } = operation else { return Err(CoreError::Rejected) };
            recorded.lock().unwrap().push(profile.clone());
            Ok(Output::Session(api::SessionInfo {
                id: 1, profile, endpoint: "fixture".into(), socket_peer_address: "127.0.0.1:22".into(),
                connected_at: 1, alive: true, lost_reason: None, tunnels: 0,
            }))
        }
    });
    let server = BroSshMcp::new(Arc::new(backend)).with_default_profile(Some("preferred".into()));
    let (a, b) = tokio::io::duplex(64 * 1024);
    let serving = tokio::spawn(async move {
        server.serve(a).await?.waiting().await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });
    let client = ().serve(b).await?;
    for (arguments, expected) in [(json!({}), "preferred"), (json!({"profile":"explicit"}), "explicit")] {
        let response = client.call_tool(args("connect", arguments)).await?;
        assert_eq!(response.structured_content.unwrap()["profile"], expected);
    }
    assert_eq!(*seen.lock().unwrap(), ["preferred", "explicit"]);
    client.cancel().await?;
    serving.await??;
    Ok(())
}

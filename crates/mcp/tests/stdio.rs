use rmcp::{transport::TokioChildProcess, ServiceExt};
type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
#[tokio::test]
async fn subprocess_stdio_lists_all_three_primitives_without_a_core() -> TestResult {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh-mcp"));
    command
        .args(["--stdio", "--profile", "legacy-profile"])
        .env_remove("RUST_MIN_STACK")
        .env("RUST_LOG", "trace");
    let process = TokioChildProcess::new(command)?;
    let client = ().serve(process).await?;
    
    let listed = client.list_tools(None).await?.tools;
    let tools: Vec<String> = listed
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    for expected in [
        "propose_action",
        "get_action",
        "list_profiles",
        "connect",
        "disconnect",
        "list_sessions",
        "run_command",
        "open_terminal",
        "sftp_list",
        "sftp_get",
        "sftp_put",
        "add_tunnel",
        "remove_tunnel",
        "list_tunnels",
        "generate_key",
        "unlock_key",
        "change_key_passphrase",
        "list_keys",
        "list_challenges",
        "answer_host_key",
        "decline_challenge",
        "cancel_login",
        
        "list_transfers",
        "enqueue_transfer",
        "pause_transfer",
        "start_transfer",
        "remove_transfer",
    ] {
        assert!(
            tools.contains(&expected.to_string()),
            "missing tool {expected}"
        );
    }
    for forbidden in ["unlock_vault", "accept_changed_host_key", "update_app_settings"] {
        assert!(!tools.iter().any(|name| name == forbidden), "unsafe tool {forbidden} is exposed");
    }
    let read = listed.iter().find(|tool| tool.name == "list_sessions").unwrap();
    assert_eq!(read.annotations.as_ref().and_then(|a| a.read_only_hint), Some(true));
    let command = listed.iter().find(|tool| tool.name == "run_command").unwrap();
    assert_eq!(command.annotations.as_ref().and_then(|a| a.destructive_hint), Some(true));
    let resources: Vec<String> = client
        .list_resources(None)
        .await?
        .resources
        .iter()
        .map(|r| r.uri.to_string())
        .collect();
    for name in [
        "profiles",
        "sessions",
        "tunnels",
        "keys",
        "challenges",
        "transfers",
        "help",
        "help/errors",
    ] {
        assert!(
            resources.contains(&format!("brossh://{name}")),
            "missing resource {name}"
        );
    }
    let prompts: Vec<String> = client
        .list_prompts(None)
        .await?
        .prompts
        .iter()
        .map(|p| p.name.to_string())
        .collect();
    for name in [
        "connect_and_run",
        "deploy_file",
        "review_tunnels",
        "summarize_session",
        "connect_and_check",
        "move_a_file",
        "diagnose_a_failed_login",
    ] {
        assert!(prompts.contains(&name.to_string()), "missing prompt {name}");
    }
    client.cancel().await?;
    Ok(())
}

#[tokio::test]
async fn subprocess_stdio_tool_reaches_the_unix_control_socket() -> TestResult {
    use brossh_control::{Command, Request, Response, Status};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("core.sock");
    let listener = brossh_control::bind(&socket).await?;
    assert_eq!(
        std::fs::metadata(&socket)?.permissions().mode() & 0o777,
        0o600
    );

    let core = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let frame = brossh_control::read_frame(&mut stream)
            .await?
            .expect("one command frame");
        let request: Request = serde_json::from_slice(&frame)?;
        assert_eq!(request.command, Command::ListProfiles);
        let response = Response {
            id: Some(request.id),
            status: Status::Ok,
            detail: None,
            data: Some(serde_json::json!([{
                "id": "profile-1",
                "revision": 7,
                "name": "fixture-profile",
                "host": "fixture.example",
                "port": 22,
                "user": "vsshtest",
                "auth_method": "password",
                "key_name": null,
                "tunnels": []
            }])),
        };
        let body = serde_json::to_vec(&response)?;
        brossh_control::write_frame(&mut stream, &body).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh-mcp"));
    command
        .arg("--stdio")
        .arg("--socket")
        .arg(&socket)
        .env_remove("RUST_MIN_STACK")
        .env("RUST_LOG", "trace");
    let child = TokioChildProcess::new(command)?;
    let client = ().serve(child).await?;
    let response = client
        .call_tool(rmcp::model::CallToolRequestParams::new("list_profiles"))
        .await?;
    assert_eq!(
        response.structured_content,
        Some(serde_json::json!({
            "profiles": [{"name": "fixture-profile", "host": "fixture.example"}]
        }))
    );
    client.cancel().await?;
    core.await??;
    Ok(())
}

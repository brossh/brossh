use rmcp::{transport::TokioChildProcess, ServiceExt};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

#[tokio::test]
async fn suite_mcp_stdio_discovers_all_primitives() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh"));
    command.args(["mcp", "--stdio", "--socket"]);
    command.arg(dir.path().join("absent.sock"));
    let client = ().serve(TokioChildProcess::new(command)?).await?;
    
    
    let tools: Vec<String> = client
        .list_tools(None)
        .await?
        .tools
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    for expected in [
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
    ] {
        let uri = format!("brossh://{name}");
        assert!(resources.contains(&uri), "missing resource {uri}");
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
    ] {
        assert!(prompts.contains(&name.to_string()), "missing prompt {name}");
    }
    client.cancel().await?;
    Ok(())
}

#[test]
fn suite_mcp_help_and_conflicting_transports() -> TestResult {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_brossh"))
        .args(["mcp", "--help"])
        .output()?;
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout)?;
    for option in ["--stdio", "--http", "--socket", "--token-file"] {
        assert!(help.contains(option), "missing {option}");
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_brossh"))
        .args(["mcp", "--stdio", "--http"])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}

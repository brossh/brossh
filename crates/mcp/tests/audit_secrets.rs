use rmcp::{model::CallToolRequestParams, transport::TokioChildProcess, ServiceExt};
use serde_json::json;

#[tokio::test]
async fn mcp_requests_do_not_write_secrets_to_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_brossh-mcp"));
    command.args(["--stdio", "--socket"]).arg(dir.path().join("absent.sock"))
        .env("BROSSH_LOG", "1").env("BROSSH_LOG_DIR", dir.path());
    let client = ().serve(TokioChildProcess::new(command).unwrap()).await.unwrap();
    let arguments = json!({"name":"test","algorithm":"ed25519","passphrase":"mcp-secret-sentinel"});
    let _ = client.call_tool(CallToolRequestParams::new("generate_key")
        .with_arguments(arguments.as_object().unwrap().clone())).await;
    client.cancel().await.unwrap();
    let path = dir.path().join("mcp.log");
    let mut log = String::new();
    for _ in 0..50 {
        if let Ok(value) = std::fs::read_to_string(&path) {
            if value.contains("tool_request") { log = value; break; }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(log.contains("tool_request"), "request was not logged");
    assert!(!log.contains("mcp-secret-sentinel"), "diagnostic log exposed a credential");
}

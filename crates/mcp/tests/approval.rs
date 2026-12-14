use brossh_control::{api, Command, ControlTarget, Reply};
use brossh_mcp::{backend::TargetBackend, server::BroSshMcp};
use rmcp::{model::CallToolRequestParams, ServiceExt};
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Target(Mutex<Option<api::AgentActionInfo>>);
impl ControlTarget for Target {
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        match command {
            Command::ProposeAction { session_id, action, reason, rollback } => {
                let info = api::AgentActionInfo {
                    action_id: "fixture-action".into(), session_id, profile: "test".into(),
                    host: "host.example".into(), user: "operator".into(), port: 22,
                    terminal_id: Some("terminal-1".into()), action, reason, rollback,
                    agent: "mcp:fixture".into(), status: "pending_approval".into(), result: None,
                    decided_by: None, decided_at: None, rejection_reason: None, message: String::new(),
                };
                *self.0.lock().unwrap() = Some(info.clone());
                Reply::data(&info)
            }
            Command::GetAction { action_id, .. } => {
                let guard = self.0.lock().unwrap();
                let info = guard.as_ref().filter(|info| info.action_id == action_id).ok_or("not found")?;
                Reply::data(info)
            }
            _ => Err("unexpected control operation".into()),
        }
    }
}

#[tokio::test]
async fn proposals_return_pending_and_can_be_polled_without_approval_tool() {
    let server = BroSshMcp::new(Arc::new(TargetBackend::from_target(Arc::new(Target::default()))));
    let (a, b) = tokio::io::duplex(1024 * 1024);
    let task = tokio::spawn(async move { server.serve(a).await.unwrap().waiting().await.unwrap() });
    let client = ().serve(b).await.unwrap();
    let arguments = json!({"session_id":42,"action":{"kind":"command","command":"id"},"reason":"inspect"});
    let reply = client.call_tool(CallToolRequestParams::new("propose_action")
        .with_arguments(arguments.as_object().unwrap().clone())).await.unwrap();
    let proposed = reply.structured_content.unwrap();
    assert_eq!(proposed["status"], "pending_approval");
    assert_eq!(proposed["action"]["command"], "id");
    let reply = client.call_tool(CallToolRequestParams::new("get_action")
        .with_arguments(json!({"action_id":"fixture-action"}).as_object().unwrap().clone())).await.unwrap();
    assert_eq!(reply.structured_content.unwrap()["status"], "pending_approval");
    assert!(client.call_tool(CallToolRequestParams::new("approve_action")
        .with_arguments(json!({"action_id":"fixture-action"}).as_object().unwrap().clone())).await.is_err());
    client.cancel().await.unwrap();
    task.await.unwrap();
}


const ACTION_ID: &str = "0123456789abcdef0123456789abcdef";

struct Held;
impl ControlTarget for Held {
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        match command {
            Command::ListSessions => Reply::data(&vec![api::SessionInfo {
                id: 7, profile: "prod".into(), endpoint: "host:22".into(), socket_peer_address: String::new(),
                connected_at: 0, alive: true, lost_reason: None, tunnels: 0,
            }]),
            Command::RunCommand { command, .. } if command.contains("rm -rf") => Err(format!(
                "Approval required: deletes data. The action has NOT run; it is queued for a human decision in the BroSSH window. action_id={ACTION_ID}. Poll get_action."
            )),
            Command::RunCommand { .. } => Reply::data(&api::CommandOutput {
                exit_status: Some(0), exit_signal: None, stdout: "ok\n".into(), stderr: String::new(), truncated: false,
            }),
            Command::WriteTerminal { .. } => Err(format!("Approval required: reboots the host. action_id={ACTION_ID}. Poll get_action.")),
            Command::SftpRemoveFile { .. } => Err(format!("Approval required: deletes a remote file. action_id={ACTION_ID}. Poll get_action.")),
            Command::ResizeTerminal { .. } => Err("Agent action is not permitted: resize is reserved for the administrator".into()),
            Command::GetAction { action_id, wait_seconds } => {
                assert_eq!(action_id, ACTION_ID);
                let _ = wait_seconds;
                Reply::data(&api::AgentActionInfo {
                    action_id, session_id: 7, profile: "prod".into(), host: "h".into(), user: "root".into(), port: 22,
                    terminal_id: None, action: api::AgentAction::Command { command: "rm -rf /srv/x".into() },
                    reason: "BroSSH safety check: deletes data".into(), rollback: None, agent: "mcp:test".into(),
                    status: "rejected".into(), result: None, decided_by: Some("human (GUI)".into()),
                    decided_at: Some("2026-12-14T20:40:00+00:00".into()), rejection_reason: Some("проверка".into()),
                    message: "The administrator REJECTED this action: «проверка». It was not run.".into(),
                })
            }
            _ => Err("unexpected control operation".into()),
        }
    }
}

async fn call(client: &rmcp::service::RunningService<rmcp::RoleClient, ()>, tool: &'static str, arguments: serde_json::Value) -> rmcp::model::CallToolResult {
    client.call_tool(CallToolRequestParams::new(tool).with_arguments(arguments.as_object().unwrap().clone())).await
        .unwrap_or_else(|e| panic!("{tool} must return a tool result, not a protocol error: {e}"))
}

#[tokio::test]
async fn held_actions_are_normal_results_and_blocked_ones_are_readable_tool_errors() {
    let server = BroSshMcp::new(Arc::new(TargetBackend::from_target(Arc::new(Held))));
    let (a, b) = tokio::io::duplex(1024 * 1024);
    let task = tokio::spawn(async move { server.serve(a).await.unwrap().waiting().await.unwrap() });
    let client = ().serve(b).await.unwrap();

    // A safe command still returns its output.
    let ok = call(&client, "run_command", json!({"session_id": 7, "command": "uptime"})).await;
    assert_ne!(ok.is_error, Some(true));
    let ok = ok.structured_content.unwrap();
    assert_eq!((ok["status"].as_str(), ok["stdout"].as_str(), ok["exit_code"].as_u64()), (Some("completed"), Some("ok\n"), Some(0)));
    assert!(ok.get("action_id").is_none());

    // A dangerous command is held: isError is not set, nothing ran, and the result says what to do.
    let held = call(&client, "run_command", json!({"session_id": 7, "command": "rm -rf /srv/x"})).await;
    assert_ne!(held.is_error, Some(true), "a held action is not an error");
    let held = held.structured_content.unwrap();
    assert_eq!(held["status"], "pending_approval");
    assert_eq!(held["action_id"], ACTION_ID);
    assert_eq!(held["reason"], "deletes data");
    assert_eq!(held["stdout"], "");
    let message = held["message"].as_str().unwrap();
    assert!(message.contains("NOT run") && message.contains("get_action") && message.contains("wait_seconds") && message.contains("Do not resend"), "{message}");

    // write_terminal and SFTP changes use the same shape.
    let typed = call(&client, "write_terminal", json!({"terminal_id": "t1", "text": "reboot\r"})).await.structured_content.unwrap();
    assert_eq!((typed["status"].as_str(), typed["success"].as_bool(), typed["action_id"].as_str()), (Some("pending_approval"), Some(false), Some(ACTION_ID)));
    let removed = call(&client, "sftp_remove_file", json!({"session_id": 7, "path": "/srv/x"})).await.structured_content.unwrap();
    assert_eq!((removed["status"].as_str(), removed["reason"].as_str()), (Some("pending_approval"), Some("deletes data")));

    // Truly blocked: an isError tool result with a readable text, not a JSON-RPC error.
    let blocked = call(&client, "resize_terminal", json!({"terminal_id": "t1", "columns": 80, "rows": 24})).await;
    assert_eq!(blocked.is_error, Some(true));
    let text = serde_json::to_string(&blocked.content).unwrap();
    assert!(text.contains("NOT PERMITTED") && text.contains("reserved for the administrator") || text.contains("not available to agents"), "{text}");

    // get_action: explicit fields, the reason is separate from the result.
    let decided = call(&client, "get_action", json!({"action_id": ACTION_ID, "wait_seconds": 5})).await.structured_content.unwrap();
    assert_eq!(decided["status"], "rejected");
    assert_eq!(decided["rejection_reason"], "проверка");
    assert!(decided["result"].is_null());
    assert_eq!(decided["decided_by"], "human (GUI)");
    assert_eq!(decided["decided_at"], "2026-12-14T20:40:00+00:00");
    assert!(decided["message"].as_str().unwrap().contains("REJECTED"));

    // The schemas describe the new shapes.
    let tools = client.list_all_tools().await.unwrap();
    let schema = |name: &str| serde_json::to_string(tools.iter().find(|t| t.name == name).unwrap().output_schema.as_ref().unwrap()).unwrap();
    assert!(schema("run_command").contains("pending_approval") || schema("run_command").contains("action_id"));
    assert!(schema("write_terminal").contains("action_id"));
    let get = tools.iter().find(|t| t.name == "get_action").unwrap();
    assert!(serde_json::to_string(&get.input_schema).unwrap().contains("wait_seconds"));
    assert!(schema("get_action").contains("rejection_reason") && schema("get_action").contains("decided_by"));
    client.cancel().await.unwrap();
    task.await.unwrap();
}

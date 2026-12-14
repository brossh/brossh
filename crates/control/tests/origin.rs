

use brossh_control::{self as control, Command, ControlTarget, Reply};
use control::events::{request_identity, Origin};
use std::sync::Arc;
use tokio::net::UnixStream;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;


struct Echo;
impl ControlTarget for Echo {
    async fn execute(&self, _: Command) -> Result<Reply, String> {
        let identity = request_identity().ok_or("no identity")?;
        Ok(Reply::text(identity.origin.to_string()))
    }
}

async fn ask(
    path: &std::path::Path,
    body: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let mut stream = UnixStream::connect(path).await?;
    control::write_frame(&mut stream, body.as_bytes()).await?;
    let response = control::read_response(&mut stream).await?;
    Ok(response.detail.unwrap_or_default())
}

#[tokio::test]
async fn a_client_cannot_claim_to_be_the_gui() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("control.sock");
    let server = tokio::spawn(control::serve(control::bind(&path).await?, Arc::new(Echo)));
    let plain = r#"{"id":1,"command":{"kind":"open_control_panel"}}"#;
    assert_eq!(ask(&path, plain).await?, "control");
    
    for claim in [
        r#"{"id":2,"origin":"gui","command":{"kind":"open_control_panel"}}"#,
        r#"{"id":3,"origin":{"mcp":"gui"},"command":{"kind":"open_control_panel"}}"#,
        r#"{"id":4,"client":{"id":"x:1:gui","application":"gui"},"command":{"kind":"open_control_panel"}}"#,
        r#"{"id":5,"client":{"id":"x:1:brossh-gui","application":"brossh-gui"},"origin":"gui","command":{"kind":"open_control_panel"}}"#,
    ] {
        assert_eq!(ask(&path, claim).await?, "control", "{claim}");
    }
    server.abort();

    
    
    let path = dir.path().join("agent.sock");
    let listener = control::bind(&path).await?;
    let server = tokio::spawn(control::serve_as(
        listener,
        Arc::new(Echo),
        Origin::mcp("claude-code"),
    ));
    let claim = r#"{"id":6,"origin":"gui","command":{"kind":"open_control_panel"}}"#;
    assert_eq!(ask(&path, claim).await?, "mcp:claude-code");
    server.abort();
    Ok(())
}

#[test]
fn an_agent_name_cannot_pose_as_another_origin_or_another_log_line() {
    assert_eq!(Origin::mcp("claude-code").to_string(), "mcp:claude-code");
    
    assert_eq!(Origin::mcp("gui").to_string(), "mcp:gui");
    assert_eq!(
        Origin::mcp("evil\nagent: forged — gui").to_string(),
        "mcp:evilagent forged  gui"
    );
    assert_eq!(Origin::mcp("\n\t").to_string(), "mcp:unknown");
    assert_eq!(
        Origin::mcp(&"x".repeat(500)).to_string().len(),
        "mcp:".len() + 40
    );
    assert!(Origin::Gui.is_gui());
    assert!(!Origin::mcp("gui").is_gui());
}

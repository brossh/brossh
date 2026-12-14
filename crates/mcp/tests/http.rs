#[path = "support/ffi.rs"]
mod ffi;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use brossh_mcp::{
    backend::{CoreError, InProcess, Operation, Output},
    server::BroSshMcp,
    transport::{http_router, HttpConfig, HttpToken},
    types::{ProfileList, ProfileSummary},
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::{os::unix::fs::PermissionsExt, sync::Arc};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
const TOOLS_COUNT: usize = 85;
const RESOURCES_COUNT: usize = 8;
const PROMPTS_COUNT: usize = 7;

fn server() -> BroSshMcp {
    BroSshMcp::new(Arc::new(InProcess(|op| async move {
        match op {
            Operation::ListProfiles => Ok(Output::Profiles(ProfileList {
                profiles: vec![ProfileSummary {
                    name: "prod".into(),
                    host: "host.example".into(),
                }],
            })),
            _ => Err(CoreError::NotFound),
        }
    })))
}
fn request(method: &str, params: Value, bearer: Option<&str>, protocol: bool) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if protocol {
        request = request
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", method);
        if let Some(name) = params.get("name").and_then(Value::as_str) {
            request = request.header("mcp-name", name);
        }
    }
    request
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string(),
        ))
        .expect("static request")
}
fn params() -> Value {
    json!({"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}})
}
#[tokio::test]
async fn http_accepts_2025_clients_without_stateless_metadata() -> TestResult {
    let token = "a".repeat(64);
    let app = http_router(
        server(),
        HttpToken::parse(token.clone())?,
        &HttpConfig::default(),
        CancellationToken::new(),
    );
    let mut req = request("tools/list", json!({}), Some(&token), false);
    req.headers_mut()
        .insert("mcp-protocol-version", "2025-06-18".parse()?);
    let response = app.oneshot(req).await?;
    let status = response.status();
    let body = response.into_body().collect().await?.to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let body: Value = serde_json::from_slice(&body)?;
    assert_eq!(
        body["result"]["tools"].as_array().ok_or("missing tools")?.len(),
        TOOLS_COUNT
    );
    Ok(())
}
#[tokio::test]
async fn auth_is_mandatory_and_requests_are_stateless() -> TestResult {
    let token = "a".repeat(64);
    let app = http_router(
        server(),
        HttpToken::parse(token.clone())?,
        &HttpConfig::default(),
        CancellationToken::new(),
    );
    for bearer in [None, Some("wrong")] {
        assert_eq!(
            app.clone()
                .oneshot(request("tools/list", params(), bearer, true))
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    
    
    
    for (method, field, count) in [
        ("tools/list", "tools", TOOLS_COUNT),
        ("resources/list", "resources", RESOURCES_COUNT),
        ("prompts/list", "prompts", PROMPTS_COUNT),
    ] {
        let response = app
            .clone()
            .oneshot(request(method, params(), Some(&token), true))
            .await?;
        let status = response.status();
        assert!(response.headers().get("mcp-session-id").is_none());
        let bytes = response.into_body().collect().await?.to_bytes();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let body: Value = serde_json::from_slice(&bytes)?;
        if method == "tools/list" {
            let tools = body["result"][field]
                .as_array()
                .ok_or("missing tools list")?;
            assert!(
                tools.iter().any(|tool| tool["name"] == "open_local_path"),
                "tools/list must expose the local-path reveal operation"
            );
            for name in [
                "set_profile_proxy_password_from_profile",
                "clear_profile_proxy_password",
                "unlock_key",
                "change_key_passphrase",
            ] {
                assert!(
                    tools.iter().any(|tool| tool["name"] == name),
                    "missing {name}"
                );
            }
        }
        assert_eq!(
            body["result"][field]
                .as_array()
                .ok_or("missing primitive list")?
                .len(),
            count,
            "unexpected {field} count returned by {method}"
        );
    }
    let mut call = params();
    call["name"] = json!("list_profiles");
    call["arguments"] = json!({});
    let response = app
        .clone()
        .oneshot(request("tools/call", call, Some(&token), true))
        .await?;
    let body: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(
        body["result"]["structuredContent"]["profiles"][0]["name"],
        "prod"
    );
    assert_eq!(
        app.clone()
            .oneshot(request("tools/list", params(), Some(&token), false))
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut origin = request("tools/list", params(), Some(&token), true);
    origin
        .headers_mut()
        .insert("origin", "https://untrusted.example".parse()?);
    assert_eq!(
        app.clone().oneshot(origin).await?.status(),
        StatusCode::FORBIDDEN
    );
    let mut host = request("tools/list", params(), Some(&token), true);
    host.headers_mut()
        .insert("host", "untrusted.example".parse()?);
    assert_eq!(app.oneshot(host).await?.status(), StatusCode::FORBIDDEN);
    assert!(HttpConfig::default().address.ip().is_loopback());
    Ok(())
}
#[test]
fn token_is_private_persistent_and_never_debugged() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("private/mcp.token");
    let first = HttpToken::load_or_create(&path)?;
    let bytes = std::fs::read_to_string(&path)?;
    assert_eq!(bytes.len(), 64);
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    assert!(!format!("{first:?}").contains(&bytes));
    let _second = HttpToken::load_or_create(&path)?;
    assert_eq!(std::fs::read_to_string(&path)?, bytes);
    assert!(HttpToken::parse("short".into()).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    assert!(HttpToken::load_or_create(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link)?;
    assert!(HttpToken::load_or_create(&link).is_err());
    Ok(())
}

#[test]
fn token_file_rejects_fifo_without_waiting_for_a_writer() -> TestResult {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("token.fifo");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    
    ffi::make_fifo(&name)?;
    assert!(matches!(
        HttpToken::load_or_create(&path),
        Err(brossh_mcp::transport::Error::InsecureToken)
    ));
    Ok(())
}

struct Recorder(std::sync::Mutex<Vec<String>>);
impl brossh_control::ControlTarget for Recorder {
    async fn execute(&self, _: brossh_control::Command) -> Result<brossh_control::Reply, String> {
        let origin = brossh_control::events::request_identity()
            .map(|identity| identity.origin.to_string())
            .unwrap_or_default();
        self.0.lock().map_err(|_| "poisoned")?.push(origin);
        Ok(brossh_control::Reply {
            detail: None,
            data: Some(json!([])),
        })
    }
}

#[tokio::test]
async fn http_tool_calls_reach_the_core_tagged_as_the_agent_that_made_them() -> TestResult {
    let recorder = Arc::new(Recorder(Default::default()));
    let server = BroSshMcp::new(Arc::new(brossh_mcp::backend::TargetBackend::from_target(
        recorder.clone(),
    )));
    let token = "b".repeat(64);
    let app = http_router(
        server,
        HttpToken::parse(token.clone())?,
        &HttpConfig::default(),
        CancellationToken::new(),
    );
    
    
    for agent in ["claude-code", "gui", "x\nagent: forged"] {
        let mut call = params();
        call["name"] = json!("list_profiles");
        call["arguments"] = json!({});
        call["_meta"]["io.modelcontextprotocol/clientInfo"] =
            json!({"name": agent, "version": "1"});
        let response = app
            .clone()
            .oneshot(request("tools/call", call, Some(&token), true))
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().collect().await?;
    }
    let seen = recorder.0.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(seen, ["mcp:claude-code", "mcp:gui", "mcp:xagent forged"]);
    Ok(())
}

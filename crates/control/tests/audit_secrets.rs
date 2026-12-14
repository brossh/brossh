use brossh_control::{Command, ControlTarget, Reply};

struct Target;
impl ControlTarget for Target {
    async fn execute(&self, _: Command) -> Result<Reply, String> { Ok(Reply::none()) }
}

#[tokio::test]
async fn control_requests_do_not_write_secrets_to_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("BROSSH_LOG", "1");
    std::env::set_var("BROSSH_LOG_DIR", dir.path());
    audit::initialize(true);
    let request = br#"{"id":1,"command":{"kind":"unlock_vault","password":"control-secret-sentinel"}}"#;
    let response = brossh_control::dispatch(&Target, request).await;
    assert_eq!(response.status, brossh_control::Status::Ok);
    audit::flush();
    let log = std::fs::read_to_string(dir.path().join("control.log")).unwrap();
    assert!(!log.contains("control-secret-sentinel"), "diagnostic log exposed a credential");
}

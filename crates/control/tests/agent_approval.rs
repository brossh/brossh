use brossh_control::parse_request;

#[test]
fn approval_proposals_and_status_are_valid_control_requests() {
    let proposal = br#"{"id":1,"command":{"kind":"propose_action","session_id":42,"action":{"kind":"command","command":"id"},"reason":"inspect","rollback":null}}"#;
    assert!(parse_request(proposal).is_ok());
    let status = br#"{"id":2,"command":{"kind":"get_action","action_id":"example"}}"#;
    assert!(parse_request(status).is_ok());
    let smuggled = br#"{"id":3,"command":{"kind":"propose_action","session_id":42,"action":{"kind":"command","command":"id","extra":true},"reason":"inspect","rollback":null}}"#;
    assert!(parse_request(smuggled).is_err());
}

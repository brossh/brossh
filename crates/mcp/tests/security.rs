use brossh_mcp::{
    backend::Operation,
    types::{CommandText, KeyFormat, PublicKeyText},
};
type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
#[test]
fn private_material_cannot_be_a_public_key_output() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut vault = vault_core::Vault::create(dir.path().join("vault.db"), b"test")?;
    let key = keyring::Key::generate(keyring::KeyType::Ed25519, "safe comment")?;
    key.store(&mut vault, "id", "name")?;
    let private = vault.get_secret("id")?;
    let private = std::str::from_utf8(&private.payload.0)?;
    for format in [KeyFormat::OpenSsh, KeyFormat::Rfc4716, KeyFormat::Pem] {
        assert!(PublicKeyText::parse(format, private.into()).is_err());
    }
    let text = keyring::export_public(key.public_key(), keyring::PublicFormat::OpenSsh)?;
    let text = format!("{text} arbitrary-metadata");
    let checked = PublicKeyText::parse(KeyFormat::OpenSsh, text)?;
    assert!(!checked.text().contains("safe comment"));
    assert!(!checked.text().contains("arbitrary-metadata"));
    let wire = serde_json::json!({"format":"open_ssh","text":private});
    assert!(serde_json::from_value::<PublicKeyText>(wire).is_err());
    Ok(())
}
#[test]
fn command_logging_is_redacted_but_wire_payload_is_preserved() -> TestResult {
    let operation = Operation::RunCommand {
        session_id: 7,
        command: CommandText("echo hidden-password".into()),
    };
    assert!(!format!("{operation:?}").contains("hidden-password"));
    let wire = serde_json::to_value(&operation)?;
    assert_eq!(wire["command"], "echo hidden-password");
    let restored: Operation = serde_json::from_value(wire)?;
    assert!(!format!("{restored:?}").contains("hidden-password"));
    Ok(())
}

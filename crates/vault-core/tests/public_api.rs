
use vault_core::api::{AuthMethod, Profile, TerminalPreferences, Vault};

#[test]
fn command_can_open_list_and_read_profiles() -> vault_core::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vault.db");
    let mut vault = Vault::create(&path, b"master")?;
    let profile = Profile {
        certificate: None,
        name: "production".into(),
        host: "server.example".into(),
        port: 22,
        user: "operator".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    vault.put_profile(&profile)?;
    drop(vault);
    let reopened = Vault::open(&path, b"master")?;
    assert_eq!(reopened.list_profiles()?, vec![profile.clone()]);
    assert_eq!(reopened.get_profile("production")?, profile);
    assert!(reopened.get_profile("missing").is_err());
    Ok(())
}

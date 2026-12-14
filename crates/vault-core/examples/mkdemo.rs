use vault_core::api::{AuthMethod, Profile, TerminalPreferences, Vault};
fn main() {
    let dir = std::env::args().nth(1).expect("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let path = format!("{dir}/vault.db");
    let _ = std::fs::remove_file(&path);
    let mut v = Vault::create(&path, b"testpw123").expect("create");
    let profile = Profile {
        certificate: None,
        name: "demo".into(),
        host: "127.0.0.1".into(),
        port: 22,
        user: "devops".into(),
        auth_method: AuthMethod::Password,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    match v.put_profile(&profile) {
        Ok(_) => println!("profile ok"),
        Err(e) => println!("err: {e}"),
    }
    println!("vault {path}");
}

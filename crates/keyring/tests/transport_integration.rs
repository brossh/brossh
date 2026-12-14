
use keyring::{export_public, import_public, AgentServer, Key, KeyType, PublicFormat};
use russh::keys::signature::Verifier;
use russh::keys::{
    agent::{client::AgentClient, AgentIdentity},
    decode_secret_key, HashAlg,
};
use ssh_transport::{resolve, Credentials};
use vault_core::{AuthMethod, Profile, TerminalPreferences, Vault};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn profile(name: &str, auth_method: AuthMethod, secret_id: Option<&str>) -> Profile {
    Profile {
        certificate: None,
        name: name.into(),
        host: "localhost".into(),
        port: 2200,
        user: "vault-user".into(),
        auth_method,
        secret_id: secret_id.map(str::to_owned),
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persisted_keys_resolve_and_sign_through_transport_agent_client() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path, b"integration master")?;
    for (id, kind) in [
        ("ed25519", KeyType::Ed25519),
        ("rsa", KeyType::Rsa2048),
        ("p256", KeyType::EcdsaP256),
    ] {
        Key::generate(kind, id)?.store(&mut vault, id, id)?;
        vault.put_profile(&profile(id, AuthMethod::PublicKey, Some(id)))?;
    }
    vault.put_secret("password", "password", b"integration password")?;
    vault.put_profile(&profile("password", AuthMethod::Password, Some("password")))?;
    vault.put_profile(&profile("agent", AuthMethod::Agent, None))?;
    drop(vault);
    let vault = Vault::open(&path, b"integration master")?;
    let mut keys = vec![];
    for id in ["ed25519", "rsa", "p256"] {
        let (options, credentials) = resolve(&vault, id)?;
        assert_eq!(
            (options.host.as_str(), options.port, options.user.as_str()),
            ("localhost", 2200, "vault-user")
        );
        let Credentials::PublicKey {
            private_key,
            passphrase,
        } = credentials
        else {
            return Err("expected public key credentials".into());
        };
        assert!(passphrase.is_none());
        
        
        let decoded = decode_secret_key(std::str::from_utf8(&private_key)?, None)?;
        let key = Key::load(&vault, id)?;
        assert_eq!(
            decoded.public_key().to_openssh()?,
            key.public_key().to_openssh()?
        );
        for format in [
            PublicFormat::OpenSsh,
            PublicFormat::Rfc4716,
            PublicFormat::Pem,
        ] {
            let text = export_public(key.public_key(), format)?;
            assert_eq!(
                import_public(&text, format)?.key_data(),
                key.public_key().key_data()
            );
        }
        keys.push(key);
    }
    assert!(
        matches!(resolve(&vault, "password")?.1, Credentials::Password(p) if p.as_str() == "integration password")
    );
    assert!(matches!(
        resolve(&vault, "agent")?.1,
        Credentials::Agent { socket: None }
    ));
    let socket = dir.path().join("agent.sock");
    let agent = AgentServer::bind(&socket, keys)?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(agent.run(async {
        let _ = stopped.await;
    }));
    let mut client = AgentClient::connect_uds(&socket).await?;
    let identities = client.request_identities().await?;
    assert_eq!(identities.len(), 3);
    for identity in identities {
        let AgentIdentity::PublicKey { key, .. } = identity else {
            return Err("unexpected certificate identity".into());
        };
        for hash in [HashAlg::Sha256, HashAlg::Sha512] {
            let signature = client
                .sign_request_signature(&key, Some(hash), b"transport agent proof")
                .await?;
            Verifier::verify(&key, b"transport agent proof", &signature)?;
            assert!(Verifier::verify(&key, b"changed", &signature).is_err());
        }
    }
    stop.send(()).map_err(|_| "agent stopped early")?;
    server.await??;
    assert!(!socket.exists());
    Ok(())
}

#[test]
fn imported_openssh_ed25519_key_resolves_for_transport_auth() -> TestResult {
    let openssh = include_str!("fixtures/ssh-key-id-ed25519.openssh");
    let imported = Key::import_openssh(openssh, None)?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path, b"integration master")?;
    imported.store(&mut vault, "imported", "imported")?;
    vault.put_profile(&profile("imported", AuthMethod::PublicKey, Some("imported")))?;
    let (_, credentials) = resolve(&vault, "imported")?;
    let Credentials::PublicKey { private_key, .. } = credentials else {
        return Err("expected public key credentials".into());
    };
    let decoded = decode_secret_key(std::str::from_utf8(&private_key)?, None)?;
    assert_eq!(
        decoded.public_key().to_openssh()?,
        imported.public_key().to_openssh()?
    );
    assert_eq!(
        decoded.public_key().to_openssh()?,
        decode_secret_key(openssh, None)?.public_key().to_openssh()?
    );
    let signature = russh::keys::signature::Signer::try_sign(&decoded, b"auth proof")?;
    Verifier::verify(decoded.public_key(), b"auth proof", &signature)?;
    Ok(())
}

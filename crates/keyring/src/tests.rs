use super::*;
use signature::Verifier;
use std::os::unix::fs::PermissionsExt;
type TestResult = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn putty_ppk_import_normalizes_to_vault_openssh() -> TestResult {
    
    
    let ppk = include_str!("../tests/fixtures/ssh-key-id-ed25519.ppk");
    let openssh = include_str!("../tests/fixtures/ssh-key-id-ed25519.openssh");
    let imported = Key::import_ppk(ppk, None)?;
    let expected = PrivateKey::from_openssh(openssh)?;
    assert_eq!(imported.public_key(), expected.public_key());

    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("ppk.db"), b"master")?;
    imported.store(&mut vault, "putty", "Imported PuTTY key")?;
    let loaded = Key::load(&vault, "putty")?;
    assert_eq!(loaded.public_key(), expected.public_key());
    let signature = loaded.sign("brossh", b"PPK import")?;
    loaded
        .public_key()
        .verify("brossh", b"PPK import", &signature)?;
    Ok(())
}

#[test]
fn rsa_3072_generation_signing_and_export() -> TestResult {
    let key = Key::generate(KeyType::Rsa3072, "default RSA")?;
    let rsa = key.private.key_data().rsa().ok_or("not RSA")?;
    assert_eq!(rsa.public().key_size(), 3072);
    let signature = key.sign("brossh", b"RSA-3072")?;
    key.public_key().verify("brossh", b"RSA-3072", &signature)?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rsa3072");
    key.save_file(&path, b"pw")?;
    assert_eq!(Key::load_file(&path, b"pw")?.public_key(), key.public_key());
    Ok(())
}

#[test]
fn every_algorithm_storage_signing_and_exports() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path, b"master")?;
    for (i, kind) in [
        KeyType::Ed25519,
        KeyType::Rsa2048,
        KeyType::Rsa4096,
        KeyType::EcdsaP256,
    ]
    .into_iter()
    .enumerate()
    {
        let key = Key::generate(kind, "test key")?;
        let id = i.to_string();
        key.store(&mut vault, &id, "key")?;
        let loaded = Key::load(&vault, &id)?;
        assert_eq!(loaded.public_key(), key.public_key());
        let sig = loaded.sign("brossh", b"message")?;
        loaded.public_key().verify("brossh", b"message", &sig)?;
        assert!(loaded
            .public_key()
            .verify("brossh", b"changed", &sig)
            .is_err());
        for format in [
            PublicFormat::OpenSsh,
            PublicFormat::Rfc4716,
            PublicFormat::Pem,
        ] {
            let exported = export_public(key.public_key(), format)?;
            assert_eq!(
                import_public(&exported, format)?.key_data(),
                key.public_key().key_data()
            );
        }
        if let Some(rsa) = key.private.key_data().rsa() {
            assert_eq!(
                rsa.public().key_size(),
                if kind == KeyType::Rsa2048 { 2048 } else { 4096 }
            );
        }
        let file = dir.path().join(format!("key-{i}"));
        key.save_file(&file, b"file-password")?;
        assert_eq!(
            std::fs::metadata(&file)?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            Key::load_file(&file, b"file-password")?.public_key(),
            key.public_key()
        );
        assert!(Key::load_file(&file, b"wrong").is_err());
        assert!(key.save_file(&file, b"pw").is_err());
        
        
        if kind == KeyType::Rsa2048 {
            for hash in [HashAlg::Sha256, HashAlg::Sha512] {
                let raw = key.sign_raw(b"raw RSA signature", hash)?;
                Verifier::verify(key.public_key(), b"raw RSA signature", &raw)?;
                assert_eq!(raw.algorithm(), Algorithm::Rsa { hash: Some(hash) });
            }
        }
        let pem = key.private.to_openssh(LineEnding::LF)?;
        assert!(!format!("{key:?}").contains(pem.as_str()));
    }
    drop(vault);
    let vault = Vault::open(path, b"master")?;
    assert!(Key::load(&vault, "3").is_ok());
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_agent_client_lists_adds_and_signs() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent.sock");
    let key = Key::generate(KeyType::Ed25519, "initial")?;
    let agent = AgentServer::bind(&path, vec![key.clone()])?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    assert!(AgentServer::bind(&path, vec![]).is_err());
    assert!(!format!("{agent:?}").contains("PRIVATE"));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(agent.run(async {
        let _ = rx.await;
    }));
    let mut client = russh::keys::agent::client::AgentClient::connect_uds(&path).await?;
    assert_eq!(client.request_identities().await?.len(), 1);
    for kind in [KeyType::Ed25519, KeyType::EcdsaP256, KeyType::Rsa2048] {
        let added = Key::generate(kind, "added")?;
        client.add_identity(&added.private, &[]).await?;
        client.add_identity(&added.private, &[]).await?;
        let hash = if kind == KeyType::Rsa2048 {
            Some(HashAlg::Sha512)
        } else {
            None
        };
        let sig = client
            .sign_request_signature(added.public_key(), hash, b"agent data")
            .await?;
        Verifier::verify(added.public_key(), b"agent data", &sig)?;
        assert!(Verifier::verify(added.public_key(), b"bad data", &sig).is_err());
        let mut second = russh::keys::agent::client::AgentClient::connect_uds(&path).await?;
        assert!(second
            .request_identities()
            .await?
            .iter()
            .any(|identity| identity.public_key().key_data() == added.public_key().key_data()));
    }
    assert_eq!(client.request_identities().await?.len(), 4);
    let missing = Key::generate(KeyType::Ed25519, "")?;
    assert!(client
        .sign_request_signature(missing.public_key(), None, b"data")
        .await
        .is_err());
    let private_path = dir.path().join("openssh-key");
    let public_path = dir.path().join("openssh-key.pub");
    let openssh_key = Key::generate(KeyType::Ed25519, "openssh client")?;
    std::fs::write(
        &private_path,
        openssh_key.private.to_openssh(LineEnding::LF)?.as_bytes(),
    )?;
    std::fs::set_permissions(&private_path, std::fs::Permissions::from_mode(0o600))?;
    std::fs::write(&public_path, openssh_key.public_key().to_openssh()?)?;
    let socket = path.clone();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        for args in [&private_path, &public_path] {
            let mut command = std::process::Command::new("ssh-add");
            command.env("SSH_AUTH_SOCK", &socket);
            if args == &public_path {
                command.arg("-T");
            }
            let output = match command.arg(args).output() {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            if !output.status.success() {
                return Err(std::io::Error::other(
                    String::from_utf8_lossy(&output.stderr).into_owned(),
                ));
            }
        }
        Ok(())
    })
    .await??;
    tx.send(())
        .map_err(|_| std::io::Error::other("shutdown receiver closed"))?;
    server.await??;
    assert!(!path.exists());
    Ok(())
}

#[test]
fn malformed_exports_and_empty_passphrase() -> TestResult {
    for format in [
        PublicFormat::OpenSsh,
        PublicFormat::Rfc4716,
        PublicFormat::Pem,
    ] {
        assert!(import_public("bad", format).is_err());
    }
    let dir = tempfile::tempdir()?;
    let key = Key::generate(KeyType::Ed25519, "")?;
    assert!(key.save_file(dir.path().join("key"), b"").is_err());
    Ok(())
}

#[test]
fn openssh_import_handles_encryption_and_refuses_missing_passphrases() -> TestResult {
    let key = Key::generate(KeyType::Ed25519, "imported")?;
    let plain = key.private.to_openssh(LineEnding::LF)?;
    assert_eq!(
        Key::import_openssh(&plain, None)?.public_key(),
        key.public_key()
    );

    let encrypted = key
        .private
        .encrypt(&mut SysRng, b"secret")?
        .to_openssh(LineEnding::LF)?;
    assert!(Key::import_openssh(&encrypted, None).is_err());
    assert!(Key::import_openssh(&encrypted, Some(b"wrong")).is_err());
    assert_eq!(
        Key::import_openssh(&encrypted, Some(b"secret"))?.public_key(),
        key.public_key()
    );
    Ok(())
}

#[test]
fn vault_key_passphrase_can_be_changed_and_wrong_values_fail_closed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("keys.db"), b"master")?;
    let key = Key::generate(KeyType::Ed25519, "protected")?;
    key.store_with_passphrase(&mut vault, "protected", "protected", "old passphrase")?;
    assert!(Key::load(&vault, "protected").is_err());
    assert!(Key::load_with_passphrase(&vault, "protected", Some("wrong")).is_err());
    let loaded = Key::load_with_passphrase(&vault, "protected", Some("old passphrase"))?;
    assert_eq!(loaded.public_key().key_data(), key.public_key().key_data());

    loaded.store_with_passphrase(&mut vault, "protected", "protected", "new passphrase")?;
    assert!(Key::load_with_passphrase(&vault, "protected", Some("old passphrase")).is_err());
    let reloaded = Key::load_with_passphrase(&vault, "protected", Some("new passphrase"))?;
    assert_eq!(
        reloaded.public_key().key_data(),
        key.public_key().key_data()
    );
    Ok(())
}

#[test]
fn private_key_export_preserves_existing_destination_on_publish_failure() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("existing-key");
    std::fs::write(&path, b"keep this file")?;
    let key = Key::generate(KeyType::Ed25519, "export")?;

    assert!(key.save_file(&path, b"passphrase").is_err());
    assert_eq!(std::fs::read(&path)?, b"keep this file");
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn putty_export_ed25519_seed_mpint_boundaries() -> TestResult {
    use ssh_key::private::Ed25519Keypair;

    for prefix in [[0x80, 0x01], [0x00, 0x80], [0x00, 0x00], [0x7f, 0x01]] {
        let mut seed = [0x42; 32];
        seed[..2].copy_from_slice(&prefix);
        let private = PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "mpint")?;
        let key = Key { private };
        let ppk = key.export_ppk("export-passphrase")?;
        let imported = Key::import_ppk(&ppk, Some("export-passphrase"))?;
        let signature = imported.sign("brossh", b"ed25519 mpint")?;
        key.public_key().verify("brossh", b"ed25519 mpint", &signature)?;
    }
    Ok(())
}

#[test]
fn putty_export_round_trips_encrypted_keys_and_publishes_private_files() -> TestResult {
    for kind in [KeyType::Ed25519, KeyType::EcdsaP256, KeyType::Rsa2048] {
        let key = Key::generate(kind, "PuTTY export")?;
        let exported = key.export_ppk("export-passphrase")?;
        assert!(exported.starts_with("PuTTY-User-Key-File-3:"));
        let imported =
            ssh_key_ppk::PrivateKey::from_ppk(&exported, Some("export-passphrase".to_owned()))?;
        let round_trip_public = PublicKey::from_openssh(&imported.public_key().to_openssh()?)?;
        assert_eq!(round_trip_public.key_data(), key.public_key().key_data());
        assert!(
            ssh_key_ppk::PrivateKey::from_ppk(&exported, Some("wrong-passphrase".to_owned()),)
                .is_err()
        );

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("key.ppk");
        key.save_ppk_file(&path, "export-passphrase")?;
        let saved = std::fs::read_to_string(&path)?;
        let saved_key =
            ssh_key_ppk::PrivateKey::from_ppk(&saved, Some("export-passphrase".to_owned()))?;
        assert_eq!(
            PublicKey::from_openssh(&saved_key.public_key().to_openssh()?)?.key_data(),
            key.public_key().key_data()
        );
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
        assert!(key.save_ppk_file(&path, "another-passphrase").is_err());
        assert_eq!(std::fs::read_to_string(path)?, saved);
    }
    let key = Key::generate(KeyType::Ed25519, "empty passphrase")?;
    assert!(key.export_ppk("").is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_rejects_bad_frames_and_shutdown_closes_idle_clients() -> TestResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent.sock");
    let agent = AgentServer::bind(&path, vec![])?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(agent.run(async {
        let _ = rx.await;
    }));
    let mut stream = tokio::net::UnixStream::connect(&path).await?;
    
    for byte in [0u8, 0, 0, 1, 11] {
        stream.write_all(&[byte]).await?;
        tokio::task::yield_now().await;
    }
    assert_eq!(stream.read_u32().await?, 5);
    let mut answer = [0u8; 5];
    stream.read_exact(&mut answer).await?;
    assert_eq!(answer, [12, 0, 0, 0, 0]);
    
    
    for payload in [&[255u8][..], &[13][..], &[11, 0][..], &[17][..]] {
        stream.write_u32(payload.len() as u32).await?;
        stream.write_all(payload).await?;
        assert_eq!(stream.read_u32().await?, 1);
        assert_eq!(stream.read_u8().await?, 5);
    }
    for length in [0u32, 1024 * 1024 + 1] {
        let mut bad = tokio::net::UnixStream::connect(&path).await?;
        bad.write_u32(length).await?;
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), bad.read(&mut byte)).await??,
            0
        );
    }
    let mut idle = tokio::net::UnixStream::connect(&path).await?;
    idle.write_all(&[0, 0]).await?;
    tx.send(())
        .map_err(|_| std::io::Error::other("shutdown receiver closed"))?;
    server.await??;
    let mut byte = [0];
    let closed =
        tokio::time::timeout(std::time::Duration::from_secs(2), idle.read(&mut byte)).await?;
    assert!(matches!(closed, Ok(0) | Err(_)));
    assert!(!path.exists());
    Ok(())
}

#[test]
fn agent_drop_preserves_replaced_paths() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("agent.sock");
    let agent = AgentServer::bind(&path, vec![])?;
    std::fs::remove_file(&path)?;
    std::fs::write(&path, b"replacement")?;
    drop(agent);
    assert_eq!(std::fs::read(&path)?, b"replacement");
    Ok(())
}

#[test]
fn openssh_encrypted_fixtures_remain_compatible() -> TestResult {
    for (text, public) in [
        (
            include_str!("../tests/fixtures/compat-rsa.openssh"),
            include_str!("../tests/fixtures/compat-rsa.openssh.pub"),
        ),
        (
            include_str!("../tests/fixtures/compat-ecdsa.openssh"),
            include_str!("../tests/fixtures/compat-ecdsa.openssh.pub"),
        ),
        (
            include_str!("../tests/fixtures/compat-ed25519.openssh"),
            include_str!("../tests/fixtures/compat-ed25519.openssh.pub"),
        ),
    ] {
        assert!(Key::import_openssh(text, Some(b"wrong-passphrase")).is_err());
        let key = Key::import_openssh(text, Some(b"fixture-passphrase"))?;
        assert_eq!(
            key.public_key().key_data(),
            PublicKey::from_openssh(public)?.key_data()
        );
        let signature = key.sign("brossh", b"compatibility")?;
        key.public_key()
            .verify("brossh", b"compatibility", &signature)?;
    }
    Ok(())
}

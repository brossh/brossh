use super::*;
#[test]
fn persistence_authentication_and_redaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path, b"master-password")?;
    vault.put_secret("one", "password", b"hidden-password")?;
    let first: Vec<u8> =
        vault
            .connection
            .query_row("SELECT payload FROM secrets WHERE id='one'", [], |r| {
                r.get(0)
            })?;
    vault.put_secret("one", "password", b"hidden-password")?;
    let second: Vec<u8> =
        vault
            .connection
            .query_row("SELECT payload FROM secrets WHERE id='one'", [], |r| {
                r.get(0)
            })?;
    assert_ne!(first, second);
    assert!(!format!("{vault:?}").contains("master-password"));
    assert!(!format!("{:?}", vault.get_secret("one")?).contains("hidden-password"));
    drop(vault);
    assert!(matches!(
        Vault::open(&path, b"wrong"),
        Err(Error::Authentication)
    ));
    let mut vault = Vault::open(&path, b"master-password")?;
    assert_eq!(
        vault.get_secret("one")?.payload.0.as_slice(),
        b"hidden-password"
    );
    vault.put_secret("two", "other", b"other")?;
    vault.connection.execute(
        "UPDATE secrets SET payload=(SELECT payload FROM secrets WHERE id='one') WHERE id='two'",
        [],
    )?;
    assert!(matches!(
        vault.get_secret("two"),
        Err(Error::Authentication)
    ));
    assert!(vault.delete_secret("one")?);
    assert!(!vault.delete_secret("one")?);
    assert!(matches!(vault.get_secret("one"), Err(Error::NotFound)));
    Ok(())
}
#[test]
fn profile_preferences_are_versioned_validated_and_persisted() -> Result<()> {
    let older: ProfilePreferences = serde_json::from_str(r#"{"version":1,"notes":"legacy"}"#)?;
    assert_eq!(older.login, Default::default());
    assert_eq!(older.proxy, None);
    assert_eq!(older.park, Default::default());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("prefs.db");
    let profile = Profile {
        certificate: None,
        name: "settings".into(),
        host: "example.test".into(),
        port: 22,
        user: "u".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let mut vault = Vault::create(&path, b"pw")?;
    vault.put_profile(&profile)?;
    let (rev, mut prefs) = vault.get_profile_preferences("settings")?;
    assert_eq!(rev, 0);
    prefs.notes = "persistent note".into();
    prefs.login.obfuscation_enabled = true;
    prefs.login.obfuscation_keyword = "test keyword".into();
    prefs.options.reconnect = true;
    prefs.options.reconnect_timeout_secs = 0;
    prefs.rdp.console = true;
    prefs.rdp.full_screen = true;
    prefs.rdp.span = true;
    prefs.proxy = Some(ProfileProxySettings {
        enabled: true,
        kind: ProfileProxyKind::Socks5,
        server: "127.0.0.1".into(),
        port: 1080,
        username: "proxy-user".into(),
        resolve_locally: true,
        bypass: "*.internal".into(),
        ..Default::default()
    });
    assert!(vault
        .save_profile_preferences("settings", rev, &prefs)
        .is_err());
    prefs.options.reconnect_timeout_secs = 2;
    let mut invalid_proxy = prefs.clone();
    invalid_proxy.proxy.as_mut().unwrap().port = 0;
    assert!(vault
        .save_profile_preferences("settings", rev, &invalid_proxy)
        .is_err());
    let mut invalid_tag = prefs.clone();
    invalid_tag.park.tag = Some("p".repeat(129));
    assert!(vault
        .save_profile_preferences("settings", rev, &invalid_tag)
        .is_err());
    assert_eq!(vault.save_profile_preferences("settings", rev, &prefs)?, 1);
    assert!(matches!(
        vault.save_profile_preferences("settings", rev, &prefs),
        Err(Error::Conflict)
    ));
    drop(vault);
    let mut vault = Vault::open(&path, b"pw")?;
    let (rev, loaded) = vault.get_profile_preferences("settings")?;
    assert_eq!(rev, 1);
    assert_eq!(loaded, prefs);
    assert!(vault
        .save_profile_preferences(
            "settings",
            rev,
            &ProfilePreferences {
                version: 99,
                ..Default::default()
            }
        )
        .is_err());
    let version: u32 = vault.connection.query_row(
        "SELECT CAST(value AS INTEGER) FROM meta WHERE key='schema_version'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(version, SCHEMA_VERSION);
    Ok(())
}

#[test]
fn profile_preferences_v1_upgrade_to_v2_on_read_and_write() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("legacy-prefs.db");
    let profile = Profile {
        certificate: None,
        name: "legacy-prefs".into(),
        host: "example.test".into(),
        port: 22,
        user: "u".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let mut vault = Vault::create(&path, b"pw")?;
    vault.put_profile(&profile)?;
    vault.connection.execute(
        "INSERT INTO profile_preferences(profile_name,data,revision) VALUES(?1,?2,1)",
        params!["legacy-prefs", r#"{"version":1,"notes":"old"}"#],
    )?;
    let (revision, loaded) = vault.get_profile_preferences("legacy-prefs")?;
    assert_eq!(revision, 1);
    assert_eq!(loaded.version, 2);
    assert_eq!(loaded.notes, "old");
    assert_eq!(loaded.park, Default::default());
    assert_eq!(
        vault.save_profile_preferences("legacy-prefs", revision, &loaded)?,
        2
    );
    let encoded: String = vault.connection.query_row(
        "SELECT data FROM profile_preferences WHERE profile_name='legacy-prefs'",
        [],
        |row| row.get(0),
    )?;
    assert!(encoded.contains("\"version\":2"));
    Ok(())
}

#[test]
fn rdp_display_preferences_default_when_absent_in_older_settings() -> Result<()> {
    let mut value = serde_json::to_value(crate::RdpPreferences::default())?;
    let object = value.as_object_mut().expect("RDP preferences object");
    object.remove("console");
    object.remove("full_screen");
    object.remove("span");
    let loaded: crate::RdpPreferences = serde_json::from_value(value)?;
    assert!(!loaded.console && !loaded.full_screen && !loaded.span);
    Ok(())
}
#[test]
fn migration_and_profiles() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let vault = Vault::create(&path, b"pw")?;
    vault.connection.execute_batch("DROP TABLE secrets; DROP TABLE profiles; UPDATE meta SET value='0' WHERE key='schema_version';")?;
    drop(vault);
    let mut vault = Vault::open(&path, b"pw")?;
    let version: u32 = vault.connection.query_row(
        "SELECT CAST(value AS INTEGER) FROM meta WHERE key='schema_version'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(version, SCHEMA_VERSION);
    let profile = Profile {
        certificate: None,
        name: "prod".into(),
        host: "host".into(),
        port: 22,
        user: "user".into(),
        auth_method: AuthMethod::PublicKey,
        secret_id: Some("key".into()),
        forwarding: vec![ForwardRule {
            direction: ForwardDirection::Local,
            bind_address: "127.0.0.1".into(),
            bind_port: 8000,
            target: Some("localhost:80".into()),
            comment: "forward label".into(),
            connect_interface: None,
        }],
        terminal: TerminalPreferences::default(),
    };
    vault.put_profile(&profile)?;
    assert_eq!(vault.get_profile("prod")?, profile);
    assert_eq!(vault.list_profiles()?, vec![profile.clone()]);
    
    let mut legacy = serde_json::to_value(&profile)?;
    legacy["forwarding"][0]
        .as_object_mut()
        .unwrap()
        .remove("comment");
    legacy["forwarding"][0]
        .as_object_mut()
        .unwrap()
        .remove("connect_interface");
    let legacy: Profile = serde_json::from_value(legacy)?;
    assert_eq!(legacy.forwarding[0].comment, "");
    assert_eq!(legacy.forwarding[0].connect_interface, None);
    
    
    vault.connection.execute_batch("ALTER TABLE profiles RENAME TO profiles_v2; CREATE TABLE profiles(name TEXT PRIMARY KEY,data TEXT NOT NULL); INSERT INTO profiles(name,data) SELECT name,data FROM profiles_v2; DROP TABLE profiles_v2; UPDATE meta SET value='1' WHERE key='schema_version';")?;
    drop(vault);
    let mut vault = Vault::open(&path, b"pw")?;
    let migrated = vault.get_profile_record("prod")?;
    assert_eq!(migrated.revision, 1);
    assert_eq!(migrated.profile, profile);
    assert!(vault.delete_profile("prod")?);
    assert!(!vault.delete_profile("prod")?);
    assert!(matches!(vault.get_profile("prod"), Err(Error::NotFound)));
    vault
        .connection
        .execute("UPDATE meta SET value='999' WHERE key='schema_version'", [])?;
    drop(vault);
    assert!(matches!(
        Vault::open(&path, b"pw"),
        Err(Error::SchemaVersion(999))
    ));
    Ok(())
}
#[test]
fn profile_records_have_stable_ids_and_revision_guards() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "one".into(),
        host: "example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let created = vault.save_profile_atomic(None, None, &profile, ProfileCredentialChange::Keep)?;
    assert_eq!(created.revision, 1);
    let mut renamed = profile.clone();
    renamed.name = "renamed".into();
    let updated = vault.save_profile_atomic(
        Some("one"),
        Some(created.revision),
        &renamed,
        ProfileCredentialChange::Keep,
    )?;
    assert_eq!(updated.id, created.id);
    assert_eq!(updated.revision, 2);
    assert!(matches!(
        vault.save_profile_atomic(
            Some("renamed"),
            Some(1),
            &profile,
            ProfileCredentialChange::Keep
        ),
        Err(Error::Conflict)
    ));
    assert_eq!(vault.get_profile_record("renamed")?, updated);
    assert!(matches!(
        vault.delete_profile_atomic("renamed", 1, None),
        Err(Error::Conflict)
    ));
    assert!(vault.delete_profile_atomic("renamed", 2, None)?);
    Ok(())
}

#[test]
fn profile_attempt_outcome_is_secret_free_stable_and_persistent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("attempts.db");
    let mut vault = Vault::create(&path, b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "attempted".into(),
        host: "example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Password,
        secret_id: Some("secret-ref-not-secret-material".into()),
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let created = vault.save_profile_atomic(None, None, &profile, ProfileCredentialChange::Keep)?;
    let result =
        vault.record_profile_attempt(&created.id, ProfileAttemptOutcome::AuthenticationRejected)?;
    assert_eq!(result.profile_id, created.id);
    assert!(result.attempted_at > 0);
    assert!(!format!("{result:?}").contains("secret-ref"));
    drop(vault);

    let mut vault = Vault::open(&path, b"pw")?;
    assert_eq!(vault.get_profile_attempt(&created.id)?, Some(result));
    let mut renamed = profile.clone();
    renamed.name = "renamed-attempted".into();
    vault.save_profile_atomic(
        Some("attempted"),
        Some(created.revision),
        &renamed,
        ProfileCredentialChange::Keep,
    )?;
    assert_eq!(
        vault.get_profile_attempt(&created.id)?.unwrap().outcome,
        ProfileAttemptOutcome::AuthenticationRejected
    );
    assert!(vault.delete_profile_atomic("renamed-attempted", 2, None)?);
    assert_eq!(vault.get_profile_attempt(&created.id)?, None);
    Ok(())
}

#[test]
fn profile_bundle_round_trips_without_credentials_and_rejects_partial_conflicts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut source = Vault::create(dir.path().join("source.db"), b"pw")?;
    let credentialed = Profile {
        certificate: Some("ssh-ed25519-cert-v01@openssh.com public-cert".into()),
        name: "prod".into(),
        host: "example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Password,
        secret_id: Some("password:prod".into()),
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    source.put_profile(&credentialed)?;
    source.put_secret("password:prod", "prod password", b"never-export-this")?;
    let mut settings = ProfilePreferences {
        notes: "profile notes survive exchange".into(),
        ..Default::default()
    };
    settings.park.tag = Some("production".into());
    settings.options.reconnect = true;
    settings.terminal.remote_command = "printf ready".into();
    source.save_profile_preferences("prod", 0, &settings)?;

    let bundle = source.export_profile_bundle()?;
    let json = String::from_utf8(bundle.clone()).expect("json utf8");
    assert!(!json.contains("never-export-this"));
    assert!(!json.contains("password:prod"));
    assert!(json.contains("profile notes survive exchange"));
    assert!(json.contains("production"));
    assert!(!json.contains("favourite"));
    let mut imported = Vault::create(dir.path().join("imported.db"), b"pw")?;
    assert_eq!(imported.import_profile_bundle(&bundle)?, 1);
    let profile = imported.get_profile("prod")?;
    assert_eq!(profile.secret_id, None);
    assert_eq!(profile.certificate, credentialed.certificate);
    assert_eq!(profile.host, credentialed.host);
    assert_eq!(imported.get_profile_preferences("prod")?.1, settings);
    assert!(matches!(
        imported.get_secret("password:prod"),
        Err(Error::NotFound)
    ));

    let legacy_vault = Vault::create(dir.path().join("legacy.db"), b"pw")?;
    let legacy_profile = Profile {
        name: "legacy".into(),
        secret_id: None,
        ..profile.clone()
    };
    let mut legacy_profile = serde_json::to_value(legacy_profile)?;
    legacy_profile.as_object_mut().unwrap().remove("certificate");
    let legacy_bundle = serde_json::to_vec(&serde_json::json!({
        "format_version": 1,
        "profiles": [legacy_profile],
    }))?;
    let mut legacy_vault = legacy_vault;
    assert_eq!(legacy_vault.import_profile_bundle(&legacy_bundle)?, 1);
    assert_eq!(legacy_vault.get_profile("legacy")?.certificate, None);
    assert_eq!(
        legacy_vault.get_profile_preferences("legacy")?.1,
        ProfilePreferences::default()
    );

    let invalid_settings_bundle = serde_json::to_vec(&ProfileBundle {
        format_version: 2,
        profiles: vec![Profile {
            name: "invalid-settings".into(),
            secret_id: None,
            ..credentialed.clone()
        }],
        preferences: [(
            "invalid-settings".into(),
            ProfilePreferences {
                version: 99,
                ..ProfilePreferences::default()
            },
        )]
        .into_iter()
        .collect(),
    })?;
    assert!(matches!(
        imported.import_profile_bundle(&invalid_settings_bundle),
        Err(Error::InvalidData)
    ));
    assert!(matches!(
        imported.get_profile("invalid-settings"),
        Err(Error::NotFound)
    ));

    let occupied = Profile {
        name: "occupied".into(),
        ..credentialed.clone()
    };
    imported.put_profile(&occupied)?;
    let partial_settings = ProfilePreferences {
        notes: "must roll back with its profile".into(),
        ..ProfilePreferences::default()
    };
    let conflict_bundle = serde_json::to_vec(&ProfileBundle {
        format_version: 2,
        profiles: vec![
            Profile {
                name: "would-be-partial".into(),
                secret_id: None,
                ..credentialed.clone()
            },
            Profile {
                name: "occupied".into(),
                secret_id: None,
                ..credentialed
            },
        ],
        preferences: [("would-be-partial".into(), partial_settings)]
            .into_iter()
            .collect(),
    })?;
    assert!(matches!(
        imported.import_profile_bundle(&conflict_bundle),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        imported.get_profile("would-be-partial"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        imported.get_profile_preferences("would-be-partial"),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn selected_profile_bundle_contains_only_selected_credential_free_records() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("selected.db"), b"pw")?;
    for name in ["alpha", "beta"] {
        vault.put_profile(&Profile {
            certificate: None,
            name: name.into(),
            host: format!("{name}.example.test"),
            port: 22,
            user: "operator".into(),
            auth_method: AuthMethod::Password,
            secret_id: Some(format!("password:{name}")),
            forwarding: vec![],
            terminal: TerminalPreferences::default(),
        })?;
        vault.put_secret(&format!("password:{name}"), "password", b"private")?;
    }

    let bytes = vault.export_profile_bundle_selected(&["beta".to_owned()])?;
    let bundle: ProfileBundle = serde_json::from_slice(&bytes)?;
    assert_eq!(
        bundle
            .profiles
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["beta"]
    );
    assert!(bundle.profiles[0].secret_id.is_none());
    assert!(!String::from_utf8(bytes).unwrap().contains("private"));
    Ok(())
}

#[test]
fn profile_bundle_file_is_atomically_written_with_private_permissions() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "dev".into(),
        host: "localhost".into(),
        port: 22,
        user: "dev".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    vault.put_profile(&profile)?;
    let path = dir.path().join("profiles.json");
    vault.export_profile_bundle_to(&path)?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );

    let mut restored = Vault::create(dir.path().join("restored.db"), b"pw")?;
    assert_eq!(restored.import_profile_bundle_from(path)?, 1);
    assert_eq!(restored.get_profile("dev")?.host, "localhost");
    Ok(())
}

#[test]
fn failed_bundle_settings_insert_rolls_back_preceding_profile_insert() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    vault.connection.execute_batch(
        "CREATE TRIGGER fail_bundle_settings BEFORE INSERT ON profile_preferences
         BEGIN SELECT RAISE(ABORT, 'injected settings insert failure'); END;",
    )?;
    let profile = Profile {
        certificate: None,
        name: "atomic-bundle".into(),
        host: "example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Password,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let bundle = serde_json::to_vec(&ProfileBundle {
        format_version: 2,
        profiles: vec![profile],
        preferences: [("atomic-bundle".into(), ProfilePreferences::default())]
            .into_iter()
            .collect(),
    })?;

    assert!(vault.import_profile_bundle(&bundle).is_err());
    assert!(matches!(
        vault.get_profile_record("atomic-bundle"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        vault.get_profile_preferences("atomic-bundle"),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn oversized_profile_bundle_file_is_rejected_at_the_size_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let path = dir.path().join("oversized.bundle");
    let file = std::fs::File::create(&path)?;
    file.set_len(32 * 1024 * 1024)?;

    assert!(matches!(
        vault.import_profile_bundle_from(&path),
        Err(Error::InvalidData)
    ));
    Ok(())
}

#[test]
fn profile_and_credential_save_is_one_transaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "before".into(),
        host: "example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Password,
        secret_id: Some("password:before".into()),
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let created = vault.save_profile_atomic(
        None,
        None,
        &profile,
        ProfileCredentialChange::Set {
            id: "password:before",
            name: "password for before",
            payload: b"hidden",
            delete_old: None,
        },
    )?;
    let mut renamed = profile.clone();
    renamed.name = "after".into();
    renamed.secret_id = Some("password:after".into());
    let moved = vault.save_profile_atomic(
        Some("before"),
        Some(created.revision),
        &renamed,
        ProfileCredentialChange::Move {
            from: "password:before",
            to: "password:after",
            name: "password for after",
        },
    )?;
    assert_eq!(moved.id, created.id);
    assert_eq!(moved.revision, 2);
    assert_eq!(
        vault.get_secret("password:after")?.payload.0.as_slice(),
        b"hidden"
    );
    assert!(matches!(
        vault.get_secret("password:before"),
        Err(Error::NotFound)
    ));

    let target = Profile {
        name: "occupied".into(),
        host: "other.example.test".into(),
        ..renamed.clone()
    };
    vault.save_profile_atomic(None, None, &target, ProfileCredentialChange::Keep)?;
    let conflict = Profile {
        name: "occupied".into(),
        ..renamed.clone()
    };
    let attempted = vault.save_profile_atomic(
        Some("after"),
        Some(2),
        &conflict,
        ProfileCredentialChange::Set {
            id: "password:rollback",
            name: "rollback",
            payload: b"must roll back",
            delete_old: None,
        },
    );
    assert!(attempted.is_err());
    assert!(matches!(
        vault.get_secret("password:rollback"),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn failed_profile_delete_rolls_back_profile_preferences_and_credential() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "atomic-delete".into(),
        host: "example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Password,
        secret_id: Some("password:atomic-delete".into()),
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let record = vault.save_profile_atomic(
        None,
        None,
        &profile,
        ProfileCredentialChange::Set {
            id: "password:atomic-delete",
            name: "atomic delete password",
            payload: b"preserve this credential",
            delete_old: None,
        },
    )?;
    let (preference_revision, mut preferences) = vault.get_profile_preferences("atomic-delete")?;
    preferences.notes = "preserve these preferences".into();
    vault.save_profile_preferences("atomic-delete", preference_revision, &preferences)?;
    vault.connection.execute_batch(
        "CREATE TRIGGER fail_credential_delete BEFORE DELETE ON secrets
         BEGIN SELECT RAISE(ABORT, 'injected credential delete failure'); END;",
    )?;

    assert!(vault
        .delete_profile_atomic(
            "atomic-delete",
            record.revision,
            profile.secret_id.as_deref()
        )
        .is_err());
    assert_eq!(vault.get_profile_record("atomic-delete")?, record);
    assert_eq!(
        vault.get_profile_preferences("atomic-delete")?.1,
        preferences
    );
    assert_eq!(
        vault
            .get_secret("password:atomic-delete")?
            .payload
            .0
            .as_slice(),
        b"preserve this credential"
    );
    Ok(())
}

#[test]
fn failed_profile_update_rolls_back_profile_and_credential_move() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "before-update".into(),
        host: "old.example.test".into(),
        port: 22,
        user: "alice".into(),
        auth_method: AuthMethod::Password,
        secret_id: Some("password:before-update".into()),
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    let record = vault.save_profile_atomic(
        None,
        None,
        &profile,
        ProfileCredentialChange::Set {
            id: "password:before-update",
            name: "old password",
            payload: b"old secret",
            delete_old: None,
        },
    )?;
    vault.connection.execute_batch(
        "CREATE TRIGGER fail_profile_update BEFORE UPDATE ON profiles
         BEGIN SELECT RAISE(ABORT, 'injected profile update failure'); END;",
    )?;

    let updated = Profile {
        name: "after-update".into(),
        host: "new.example.test".into(),
        secret_id: Some("password:after-update".into()),
        ..profile.clone()
    };
    assert!(vault
        .save_profile_atomic(
            Some("before-update"),
            Some(record.revision),
            &updated,
            ProfileCredentialChange::Move {
                from: "password:before-update",
                to: "password:after-update",
                name: "new password",
            },
        )
        .is_err());

    assert_eq!(vault.get_profile_record("before-update")?, record);
    assert!(matches!(
        vault.get_profile_record("after-update"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        vault
            .get_secret("password:before-update")?
            .payload
            .0
            .as_slice(),
        b"old secret"
    );
    assert!(matches!(
        vault.get_secret("password:after-update"),
        Err(Error::NotFound)
    ));
    Ok(())
}
#[test]
fn device_state_and_invalid_inputs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state.json");
    let state = DeviceState {
        recent_hosts: vec!["host".into()],
        ..Default::default()
    };
    state.save(&path)?;
    assert_eq!(DeviceState::load(&path)?, state);
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    assert!(vault.put_secret("", "", b"").is_err());
    assert!(Vault::create(dir.path().join("vault.db"), b"pw").is_err());
    assert!(decrypt(&[0; 32], "id", b"bad").is_err());
    assert!(derive(b"pw", b"12345678", (u32::MAX, 1, 1)).is_err());
    Ok(())
}

#[test]
fn ciphertext_tampering_permissions_and_kdf_metadata() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path, b"master")?;
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    vault.put_secret("one", "secret", b"plaintext-never-on-disk")?;
    assert!(!std::fs::read(&path)?
        .windows(23)
        .any(|b| b == b"plaintext-never-on-disk"));
    let mut blob: Vec<u8> =
        vault
            .connection
            .query_row("SELECT payload FROM secrets WHERE id='one'", [], |r| {
                r.get(0)
            })?;
    blob[12] ^= 1;
    vault
        .connection
        .execute("UPDATE secrets SET payload=?1 WHERE id='one'", [blob])?;
    assert!(matches!(
        vault.get_secret("one"),
        Err(Error::Authentication)
    ));
    
    
    let salt: Vec<u8> =
        vault
            .connection
            .query_row("SELECT value FROM meta WHERE key='salt'", [], |r| r.get(0))?;
    let key = derive(b"master", &salt, (8192, 1, 1))?;
    for (name, number) in [("argon_memory", 8192u32), ("argon_time", 1u32)] {
        vault.connection.execute(
            "UPDATE meta SET value=?1 WHERE key=?2",
            params![number.to_le_bytes().to_vec(), name],
        )?;
    }
    vault.connection.execute(
        "UPDATE meta SET value=?1 WHERE key='password_check'",
        [encrypt(&key, "vault-password-check", b"brossh")?],
    )?;
    drop(vault);
    let vault = Vault::open(&path, b"master")?;
    vault.connection.execute(
        "UPDATE meta SET value=?1 WHERE key='argon_memory'",
        [u32::MAX.to_le_bytes().to_vec()],
    )?;
    drop(vault);
    assert!(matches!(
        Vault::open(&path, b"master"),
        Err(Error::InvalidData)
    ));
    Ok(())
}

#[test]
fn device_state_replacement_is_private_and_profile_validation() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state");
    let mut state = DeviceState::default();
    state.save(&path)?;
    state.recent_hosts.push("new".into());
    state.save(&path)?;
    assert_eq!(DeviceState::load(&path)?, state);
    assert_eq!(
        std::fs::metadata(&path)?.permissions().mode() & 0o777,
        0o600
    );
    let mut vault = Vault::create(dir.path().join("vault.db"), b"pw")?;
    let profile = Profile {
        certificate: None,
        name: "invalid".into(),
        host: "".into(),
        port: 22,
        user: "user".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    };
    assert!(vault.put_profile(&profile).is_err());
    Ok(())
}

#[test]
fn malformed_schema_version_is_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.db");
    let vault = Vault::create(&path, b"pw")?;
    vault.connection.execute(
        "UPDATE meta SET value='invalid' WHERE key='schema_version'",
        [],
    )?;
    drop(vault);
    assert!(matches!(Vault::open(path, b"pw"), Err(Error::InvalidData)));
    Ok(())
}

fn terminal_settings_vault(dir: &tempfile::TempDir) -> Result<Vault> {
    let mut vault = Vault::create(dir.path().join("terminal.db"), b"pw")?;
    vault.put_profile(&Profile {
        certificate: None,
        name: "term".into(),
        host: "example.test".into(),
        port: 22,
        user: "u".into(),
        auth_method: AuthMethod::Agent,
        secret_id: None,
        forwarding: vec![],
        terminal: TerminalPreferences::default(),
    })?;
    Ok(vault)
}



fn store_raw_preferences(vault: &Vault, json: &str) -> Result<()> {
    vault.connection.execute(
        "INSERT INTO profile_preferences(profile_name,data,revision) VALUES('term',?1,1)
         ON CONFLICT(profile_name) DO UPDATE SET data=excluded.data",
        [json],
    )?;
    Ok(())
}

#[test]
fn cursor_default_is_block_no_blink() {
    let t = TerminalTabPreferences::default();
    assert_eq!(t.cursor, CursorShape::Block);
    assert!(!t.cursor_blink);
    assert_eq!(t.scrollback_lines, 10_000);
    assert_eq!((t.font_family, t.font_size), (None, None));
    assert_eq!(
        serde_json::to_value(CursorShape::Underline).unwrap(),
        "underline"
    );
}

#[test]
fn old_profile_file_opens_with_defaults() -> Result<()> {
    
    let mut old = serde_json::to_value(ProfilePreferences::default())?;
    let terminal = old["terminal"].as_object_mut().expect("terminal object");
    for key in [
        "cursor",
        "cursor_blink",
        "scrollback_lines",
        "font_family",
        "font_size",
    ] {
        assert!(terminal.remove(key).is_some(), "{key} is serialized");
    }
    terminal.insert("beep".into(), false.into());
    let dir = tempfile::tempdir()?;
    let vault = terminal_settings_vault(&dir)?;
    store_raw_preferences(&vault, &old.to_string())?;
    drop(vault);
    let vault = Vault::open(dir.path().join("terminal.db"), b"pw")?;
    let (revision, loaded) = vault.get_profile_preferences("term")?;
    assert_eq!(revision, 1);
    assert!(!loaded.terminal.beep, "old values survive");
    let defaults = TerminalTabPreferences::default();
    assert_eq!(
        loaded.terminal,
        TerminalTabPreferences {
            beep: false,
            ..defaults
        }
    );
    Ok(())
}

#[test]
fn scrollback_depth_clamps_to_range() -> Result<()> {
    for (stored, loaded) in [
        (0, 1_000),
        (999, 1_000),
        (1_000, 1_000),
        (55_555, 55_555),
        (100_000, 100_000),
        (100_001, 100_000),
        (usize::MAX, 100_000),
    ] {
        let mut t = TerminalTabPreferences {
            scrollback_lines: stored,
            ..Default::default()
        };
        assert_eq!(t.clamp(), stored != loaded, "{stored}");
        assert_eq!(t.scrollback_lines, loaded, "{stored}");
    }
    assert_eq!(*TerminalTabPreferences::SCROLLBACK_RANGE.end(), 100_000);
    
    let dir = tempfile::tempdir()?;
    let mut vault = terminal_settings_vault(&dir)?;
    store_raw_preferences(
        &vault,
        r#"{"version":1,"terminal":{"scrollback_lines":5000000}}"#,
    )?;
    let (revision, mut loaded) = vault.get_profile_preferences("term")?;
    assert_eq!(loaded.terminal.scrollback_lines, 100_000);
    loaded.terminal.scrollback_lines = 12;
    vault.save_profile_preferences("term", revision, &loaded)?;
    assert_eq!(
        vault
            .get_profile_preferences("term")?
            .1
            .terminal
            .scrollback_lines,
        1_000
    );
    Ok(())
}

#[test]
fn font_size_clamps_to_range() -> Result<()> {
    for (stored, loaded) in [
        (Some(1.0), Some(6.0)),
        (Some(6.0), Some(6.0)),
        (Some(13.5), Some(13.5)),
        (Some(32.0), Some(32.0)),
        (Some(400.0), Some(32.0)),
        (Some(f32::NAN), None),
        (Some(f32::INFINITY), None),
        (None, None),
    ] {
        let mut t = TerminalTabPreferences {
            font_size: stored,
            ..Default::default()
        };
        t.clamp();
        assert_eq!(t.font_size, loaded, "{stored:?}");
    }
    let mut blank = TerminalTabPreferences {
        font_family: Some("  ".into()),
        ..Default::default()
    };
    assert!(blank.clamp());
    assert_eq!(blank.font_family, None, "a blank family is the app default");
    let dir = tempfile::tempdir()?;
    let vault = terminal_settings_vault(&dir)?;
    store_raw_preferences(
        &vault,
        r#"{"version":1,"terminal":{"font_size":2.5,"font_family":" DejaVu Sans Mono "}}"#,
    )?;
    let loaded = vault.get_profile_preferences("term")?.1.terminal;
    assert_eq!(loaded.font_size, Some(6.0));
    assert_eq!(loaded.font_family.as_deref(), Some("DejaVu Sans Mono"));
    Ok(())
}

#[test]
fn retired_mcp_preferences_load_from_existing_database_and_disappear_on_save() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut vault = terminal_settings_vault(&dir)?;
    let baseline = serde_json::to_value(ProfilePreferences::default())?;
    let mut legacy = baseline.clone();
    legacy["mcp"] = serde_json::json!({"version":1,"servers":[
        {"name":"local","transport":"stdio","command":"legacy-server","args":[],"cwd":null,"env":{},"url":"","auth":{"kind":"none"},"approved":true,"tools":[{"name":"read","approved":true,"hash":"abc"}],"last_test":null,"server_info":null,"tools_hash":"abc","previous_server_info":null,"previous_tools_hash":null,"tools_changed":false,"tool_changes":null},
        {"name":"remote","transport":"http","command":"","args":[],"cwd":null,"env":{},"url":"https://example.test/mcp","auth":{"kind":"secret","ref":"mcp:old:token"},"approved":false,"tools":[],"last_test":null,"server_info":null,"tools_hash":null,"previous_server_info":null,"previous_tools_hash":null,"tools_changed":false,"tool_changes":null}
    ]});
    let json = serde_json::to_string(&legacy)?;
    let parsed: ProfilePreferences = serde_json::from_str(&json)?;
    assert_eq!(serde_json::to_value(&parsed)?, baseline);
    store_raw_preferences(&vault, &json)?;
    drop(vault);
    vault = Vault::open(dir.path().join("terminal.db"), b"pw")?;
    let (revision, prefs) = vault.get_profile_preferences("term")?;
    assert_eq!(serde_json::to_value(&prefs)?, baseline);
    vault.save_profile_preferences("term", revision, &prefs)?;
    let saved: String = vault.connection.query_row(
        "SELECT data FROM profile_preferences WHERE profile_name='term'",
        [],
        |row| row.get(0),
    )?;
    assert!(serde_json::from_str::<serde_json::Value>(&saved)?
        .get("mcp")
        .is_none());
    let current: ProfilePreferences = serde_json::from_value(baseline.clone())?;
    assert_eq!(serde_json::to_value(current)?, baseline);
    assert!(serde_json::from_str::<ProfilePreferences>(r#"{"unexpected":{}}"#).is_err());
    println!("legacy SQLite preferences: two MCP servers loaded; next save omits mcp; current JSON round-trip unchanged");
    Ok(())
}

#[test]
fn os_random_failure_is_returned() {
    struct FailingRng;
    impl rand::TryRng for FailingRng {
        type Error = std::io::Error;
        fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
            Err(std::io::Error::other("unavailable"))
        }
        fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
            Err(std::io::Error::other("unavailable"))
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> std::result::Result<(), Self::Error> {
            Err(std::io::Error::other("unavailable"))
        }
    }
    impl rand::TryCryptoRng for FailingRng {}
    let error = fill_random(&mut FailingRng, &mut [0; 32]).unwrap_err();
    let Error::Io(error) = error else {
        panic!("expected IO error")
    };
    assert!(error.to_string().contains("unavailable"));
}

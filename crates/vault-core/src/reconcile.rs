
use crate::{ProfileIdentity, ProfileRecord, Result, Vault};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDedupeGroup {
    pub identity: ProfileIdentity,
    pub kept_name: String,
    pub kept_id: String,
    pub removed_names: Vec<String>,
    pub removed_ids: Vec<String>,
    pub keys_retained: usize,
}

impl Vault {
    
    
    
    pub fn dedupe_profiles(&mut self, dry_run: bool) -> Result<Vec<ProfileDedupeGroup>> {
        let tx = audit::observe(
            self.connection.transaction(),
            "vault",
            "dedupe_profiles",
            file!(),
            line!(),
        )?;
        let records = audit::observe(
            read_records(&tx),
            "vault",
            "dedupe_profiles",
            file!(),
            line!(),
        )?;
        let mut groups: HashMap<ProfileIdentity, Vec<ProfileRecord>> = HashMap::new();
        for record in records {
            groups
                .entry(record.profile.identity_key())
                .or_default()
                .push(record);
        }
        let mut plan = Vec::new();
        for (identity, mut records) in groups {
            if records.len() < 2 {
                continue;
            }
            records.sort_by(|a, b| {
                has_copy_suffix(&a.profile.name)
                    .cmp(&has_copy_suffix(&b.profile.name))
                    .then_with(|| b.revision.cmp(&a.revision))
                    .then_with(|| a.profile.name.cmp(&b.profile.name))
            });
            let mut kept = records.remove(0);
            records.sort_by(|a, b| a.profile.name.cmp(&b.profile.name));
            let group = ProfileDedupeGroup {
                identity,
                kept_name: kept.profile.name.clone(),
                kept_id: kept.id.clone(),
                removed_names: records.iter().map(|r| r.profile.name.clone()).collect(),
                removed_ids: records.iter().map(|r| r.id.clone()).collect(),
                keys_retained: 0,
            };
            if !dry_run {
                
                
                let mut preference_donors: Vec<_> = records.iter().collect();
                preference_donors.sort_by(|a, b| {
                    has_copy_suffix(&a.profile.name)
                        .cmp(&has_copy_suffix(&b.profile.name))
                        .then_with(|| b.revision.cmp(&a.revision))
                        .then_with(|| a.profile.name.cmp(&b.profile.name))
                });
                for donor in &preference_donors {
                    audit::observe(tx.execute("INSERT OR IGNORE INTO profile_preferences(profile_name,data,revision) SELECT ?1,data,revision FROM profile_preferences WHERE profile_name=?2", params![kept.profile.name, donor.profile.name]), "vault", "dedupe_profiles", file!(), line!())?;
                }
                for donor in &records {
                    audit::observe(tx.execute("INSERT INTO profile_attempts(profile_id,attempted_at,outcome) SELECT ?1,attempted_at,outcome FROM profile_attempts WHERE profile_id=?2 ON CONFLICT(profile_id) DO UPDATE SET attempted_at=excluded.attempted_at,outcome=excluded.outcome WHERE excluded.attempted_at > profile_attempts.attempted_at", params![kept.id, donor.id]), "vault", "dedupe_profiles", file!(), line!())?;
                }
                if matches!(
                    kept.profile.auth_method,
                    crate::AuthMethod::Password | crate::AuthMethod::KeyboardInteractive
                ) {
                    let destination = format!("password:{}", kept.profile.name);
                    let mut candidates = vec![kept
                        .profile
                        .secret_id
                        .clone()
                        .unwrap_or_else(|| destination.clone())];
                    candidates.extend(records.iter().map(|r| {
                        r.profile
                            .secret_id
                            .clone()
                            .unwrap_or_else(|| format!("password:{}", r.profile.name))
                    }));
                    use rusqlite::OptionalExtension;
                    for source in candidates {
                        let secret: Option<(Vec<u8>, i64, i64)> = audit::observe(
                            tx.query_row(
                                "SELECT payload,created_at,updated_at FROM secrets WHERE id=?1",
                                [&source],
                                |r| {
                                    Ok((
                                        audit::observe(
                                            r.get(0),
                                            "vault",
                                            "dedupe_profiles",
                                            file!(),
                                            line!(),
                                        )?,
                                        audit::observe(
                                            r.get(1),
                                            "vault",
                                            "dedupe_profiles",
                                            file!(),
                                            line!(),
                                        )?,
                                        audit::observe(
                                            r.get(2),
                                            "vault",
                                            "dedupe_profiles",
                                            file!(),
                                            line!(),
                                        )?,
                                    ))
                                },
                            )
                            .optional(),
                            "vault",
                            "dedupe_profiles",
                            file!(),
                            line!(),
                        )?;
                        if let Some((blob, created, updated)) = secret {
                            let clear = audit::observe(
                                crate::decrypt(&self.key, &format!("secret:{source}"), &blob),
                                "vault",
                                "dedupe_profiles",
                                file!(),
                                line!(),
                            )?;
                            let encrypted = audit::observe(
                                crate::encrypt(&self.key, &format!("secret:{destination}"), &clear),
                                "vault",
                                "dedupe_profiles",
                                file!(),
                                line!(),
                            )?;
                            audit::observe(tx.execute("INSERT INTO secrets(id,name,payload,created_at,updated_at) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload", params![destination, format!("password for {}", kept.profile.name), encrypted, created, updated]), "vault", "dedupe_profiles", file!(), line!())?;
                            kept.profile.secret_id = Some(destination);
                            break;
                        }
                    }
                }
                audit::observe(
                    tx.execute(
                        "UPDATE profiles SET data=?1 WHERE id=?2",
                        params![serde_json::to_string(&kept.profile)?, kept.id],
                    ),
                    "vault",
                    "dedupe_profiles",
                    file!(),
                    line!(),
                )?;
                for record in records {
                    audit::observe(
                        tx.execute(
                            "DELETE FROM profile_attempts WHERE profile_id=?1",
                            [&record.id],
                        ),
                        "vault",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    )?;
                    audit::observe(
                        tx.execute(
                            "DELETE FROM profile_preferences WHERE profile_name=?1",
                            [&record.profile.name],
                        ),
                        "vault",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    )?;
                    audit::observe(
                        tx.execute(
                            "DELETE FROM secrets WHERE id=?1",
                            [format!("password:{}", record.profile.name)],
                        ),
                        "vault",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    )?;
                    audit::observe(
                        tx.execute(
                            "DELETE FROM profiles WHERE id=?1 AND revision=?2",
                            params![record.id, record.revision],
                        ),
                        "vault",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    )?;
                }
            }
            plan.push(group);
        }
        plan.sort_by(|a, b| a.kept_name.cmp(&b.kept_name));
        if !dry_run {
            audit::observe(tx.commit(), "vault", "dedupe_profiles", file!(), line!())?;
        }
        Ok(plan)
    }
}

fn has_copy_suffix(name: &str) -> bool {
    name.strip_suffix(')')
        .and_then(|s| s.rsplit_once(" ("))
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn read_records(connection: &rusqlite::Connection) -> Result<Vec<ProfileRecord>> {
    let mut stmt = audit::observe(
        connection.prepare("SELECT id,revision,data FROM profiles ORDER BY name"),
        "vault",
        "read_records",
        file!(),
        line!(),
    )?;
    let rows = audit::observe(
        stmt.query_map([], |r| {
            Ok((
                audit::observe(
                    r.get::<_, String>(0),
                    "vault",
                    "read_records",
                    file!(),
                    line!(),
                )?,
                audit::observe(
                    r.get::<_, u64>(1),
                    "vault",
                    "read_records",
                    file!(),
                    line!(),
                )?,
                audit::observe(
                    r.get::<_, String>(2),
                    "vault",
                    "read_records",
                    file!(),
                    line!(),
                )?,
            ))
        }),
        "vault",
        "read_records",
        file!(),
        line!(),
    )?;
    rows.map(|row| {
        let (id, revision, data) = audit::observe(row, "vault", "read_records", file!(), line!())?;
        Ok(ProfileRecord {
            id,
            revision,
            profile: audit::observe(
                serde_json::from_str(&data),
                "vault",
                "read_records",
                file!(),
                line!(),
            )?,
        })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthMethod, Profile, ProfileAttemptOutcome};
    #[test]
    fn open_collapses_connection_duplicates_and_migrates_survivor_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut vault = Vault::create(&path, b"master").unwrap();
        let mut seeded = Vec::new();
        for (name, host, revision) in [
            ("host", "127.0.0.01", 3),
            ("host (2)", "127.0.0.1", 9),
            ("host (3)", "127.000.0.1", 7),
        ] {
            let profile = Profile {
                certificate: None,
                name: name.into(),
                host: host.into(),
                port: 22,
                user: "alice".into(),
                auth_method: AuthMethod::Password,
                secret_id: Some(format!("password:{name}")),
                forwarding: vec![],
                terminal: Default::default(),
            };
            let id = crate::new_profile_id().unwrap();
            vault
                .connection
                .execute(
                    "INSERT INTO profiles(name,data,id,revision) VALUES(?1,?2,?3,?4)",
                    params![name, serde_json::to_string(&profile).unwrap(), id, revision],
                )
                .unwrap();
            if name == "host" {
                let prefs = crate::ProfilePreferences {
                    notes: "canonical notes".into(),
                    ..Default::default()
                };
                vault.save_profile_preferences(name, 0, &prefs).unwrap();
            }
            if name == "host (2)" {
                vault
                    .put_secret(&format!("password:{name}"), "password", b"migrate me")
                    .unwrap();
            }
            let outcome = if name == "host (3)" {
                ProfileAttemptOutcome::Connected
            } else {
                ProfileAttemptOutcome::Cancelled
            };
            vault.connection.execute("INSERT INTO profile_attempts(profile_id,attempted_at,outcome) VALUES(?1,?2,?3)", params![id, if name == "host (3)" { 300 } else if name == "host (2)" { 200 } else { 100 }, serde_json::to_string(&outcome).unwrap()]).unwrap();
            seeded.push((name, id, revision));
        }
        drop(vault);
        let vault = Vault::open(&path, b"master").unwrap();
        let profiles = vault.list_profile_records().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(
            profiles[0].profile.name, "host",
            "an unsuffixed name wins over revision"
        );
        assert_eq!(profiles[0].id, seeded[0].1);
        assert_eq!(profiles[0].revision, 3);
        assert_eq!(
            vault.get_profile_preferences("host").unwrap().1.notes,
            "canonical notes"
        );
        assert_eq!(
            vault
                .get_profile_attempt(&profiles[0].id)
                .unwrap()
                .unwrap()
                .attempted_at,
            300
        );
        assert_eq!(
            vault
                .get_secret("password:host")
                .unwrap()
                .payload
                .0
                .as_slice(),
            b"migrate me"
        );
        for (name, id, _) in &seeded[1..] {
            assert!(matches!(
                vault.get_profile_record(name),
                Err(crate::Error::NotFound)
            ));
            assert!(vault.get_profile_attempt(id).unwrap().is_none());
            assert!(matches!(
                vault.get_secret(&format!("password:{name}")),
                Err(crate::Error::NotFound)
            ));
        }
        drop(vault);
        let reopened = Vault::open(&path, b"master").unwrap();
        assert_eq!(
            reopened.list_profile_records().unwrap().len(),
            1,
            "repair is idempotent"
        );
    }

    #[test]
    fn repair_is_deterministic_dry_run_safe_and_transactional() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(dir.path().join("vault.db"), b"master").unwrap();
        let mut before = Vec::new();
        for (name, host) in [
            ("alpha", "127.0.0.01"),
            ("beta", "127.0.0.1"),
            ("gamma", "127.000.0.1"),
        ] {
            let profile = Profile {
                certificate: None,
                name: name.into(),
                host: host.into(),
                port: 22022,
                user: "vsshtest".into(),
                auth_method: AuthMethod::Password,
                secret_id: Some(format!("password:{name}")),
                terminal: Default::default(),
                forwarding: vec![],
            };
            let revision = if name == "alpha" { 1 } else { 2 };
            let record = ProfileRecord {
                id: crate::new_profile_id().unwrap(),
                revision,
                profile: profile.clone(),
            };
            vault
                .connection
                .execute(
                    "INSERT INTO profiles(name,data,id,revision) VALUES(?1,?2,?3,?4)",
                    params![
                        name,
                        serde_json::to_string(&profile).unwrap(),
                        record.id,
                        revision
                    ],
                )
                .unwrap();
            vault
                .put_secret(&format!("password:{name}"), name, b"password")
                .unwrap();
            vault
                .save_profile_preferences(name, 0, &Default::default())
                .unwrap();
            vault
                .record_profile_attempt(&record.id, ProfileAttemptOutcome::Connected)
                .unwrap();
            before.push(record);
        }
        let plan = vault.dedupe_profiles(true).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].kept_name, "beta");
        assert_eq!(plan[0].removed_names, ["alpha", "gamma"]);
        assert_eq!(vault.list_profile_records().unwrap(), before);
        vault.connection.execute_batch("CREATE TRIGGER refuse_repair BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'test failure'); END;").unwrap();
        assert!(vault.dedupe_profiles(false).is_err());
        assert_eq!(vault.list_profile_records().unwrap(), before);
        for record in &before {
            assert!(vault
                .get_secret(&format!("password:{}", record.profile.name))
                .is_ok());
            assert!(vault.get_profile_attempt(&record.id).unwrap().is_some());
            assert!(
                vault
                    .get_profile_preferences(&record.profile.name)
                    .unwrap()
                    .0
                    > 0
            );
        }
        vault
            .connection
            .execute_batch("DROP TRIGGER refuse_repair;")
            .unwrap();
        assert_eq!(vault.dedupe_profiles(false).unwrap(), plan);
        assert_eq!(vault.list_profile_records().unwrap(), [before[1].clone()]);
        for record in [&before[0], &before[2]] {
            assert!(vault
                .get_secret(&format!("password:{}", record.profile.name))
                .is_err());
            assert!(vault.get_profile_attempt(&record.id).unwrap().is_none());
            let count: u64 = vault
                .connection
                .query_row(
                    "SELECT COUNT(*) FROM profile_preferences WHERE profile_name=?1",
                    [&record.profile.name],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 0);
        }
        assert!(vault.get_secret("password:beta").is_ok());
        assert!(vault.dedupe_profiles(false).unwrap().is_empty());
    }
}

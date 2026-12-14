

pub mod paste_parser;
mod reconcile;
pub use reconcile::ProfileDedupeGroup;
mod identity;
pub use identity::{canonical_host, valid_profile_host, ProfileIdentity};
pub mod api;
pub mod profile_file;
pub mod keepass_import;
pub use keepass_import::{parse_kdbx, read_kdbx, KeepassEntry};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
pub use api::*;
use argon2::{Algorithm, Argon2, Params, Version};
pub use profile_file::{PortableKey, PortableProfile, ProfileFile, ProfileFileHeader};
use rand::{rngs::SysRng, TryCryptoRng};
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
pub const SCHEMA_VERSION: u32 = 4;
const PROFILE_BUNDLE_LIMIT: usize = 1024 * 1024;

impl Vault {


    pub fn record_profile_attempt(
        &mut self,
        profile_id: &str,
        outcome: ProfileAttemptOutcome,
    ) -> Result<ProfileAttemptRecord> {
        let now = audit::observe(
            audit::observe(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::InvalidData),
                "profile",
                "record_profile_attempt",
                file!(),
                line!(),
            ),
            "profile",
            "record_profile_attempt",
            file!(),
            line!(),
        )?
        .as_secs();
        let exists: bool = audit::observe(
            self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE id=?1)",
                [profile_id],
                |row| row.get(0),
            ),
            "profile",
            "record_profile_attempt",
            file!(),
            line!(),
        )?;
        if !exists {
            return audit::observe(
                Err(Error::NotFound),
                "profile",
                "record_profile_attempt",
                file!(),
                line!(),
            );
        }
        audit::observe(self.connection.execute(
            "INSERT INTO profile_attempts(profile_id,attempted_at,outcome) VALUES(?1,?2,?3) ON CONFLICT(profile_id) DO UPDATE SET attempted_at=excluded.attempted_at,outcome=excluded.outcome",
            params![profile_id, now as i64, serde_json::to_string(&outcome)?],
        ), "profile", "record_profile_attempt", file!(), line!())?;
        Ok(ProfileAttemptRecord {
            profile_id: profile_id.to_owned(),
            attempted_at: now,
            outcome,
        })
    }

    pub fn get_profile_attempt(&self, profile_id: &str) -> Result<Option<ProfileAttemptRecord>> {
        let record = audit::observe(
            self.connection
                .query_row(
                    "SELECT attempted_at,outcome FROM profile_attempts WHERE profile_id=?1",
                    [profile_id],
                    |row| {
                        Ok((
                            audit::observe(
                                row.get::<_, i64>(0),
                                "profile",
                                "get_profile_attempt",
                                file!(),
                                line!(),
                            )?,
                            audit::observe(
                                row.get::<_, String>(1),
                                "profile",
                                "get_profile_attempt",
                                file!(),
                                line!(),
                            )?,
                        ))
                    },
                )
                .optional(),
            "profile",
            "get_profile_attempt",
            file!(),
            line!(),
        )?;
        record
            .map(|(at, outcome)| {
                if at < 0 {
                    return audit::observe(
                        Err(Error::InvalidData),
                        "profile",
                        "get_profile_attempt",
                        file!(),
                        line!(),
                    );
                }
                Ok(ProfileAttemptRecord {
                    profile_id: profile_id.to_owned(),
                    attempted_at: at as u64,
                    outcome: audit::observe(
                        serde_json::from_str(&outcome),
                        "profile",
                        "get_profile_attempt",
                        file!(),
                        line!(),
                    )?,
                })
            })
            .transpose()
    }


    pub fn create(path: impl AsRef<Path>, password: &[u8]) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = audit::observe(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.as_ref()),
            "vault",
            "create",
            file!(),
            line!(),
        )?;
        drop(file);
        let mut connection =
            audit::observe(Connection::open(path), "vault", "create", file!(), line!())?;
        audit::observe(
            migrate(&mut connection),
            "vault",
            "create",
            file!(),
            line!(),
        )?;
        let mut salt = [0; 16];
        fill_random(&mut SysRng, &mut salt)?;
        let settings = (19456u32, 2u32, 1u32);
        let key = audit::observe(
            derive(password, &salt, settings),
            "vault",
            "create",
            file!(),
            line!(),
        )?;
        let tx = audit::observe(
            connection.transaction(),
            "vault",
            "create",
            file!(),
            line!(),
        )?;
        for (name, value) in [
            ("salt", salt.to_vec()),
            ("argon_memory", settings.0.to_le_bytes().to_vec()),
            ("argon_time", settings.1.to_le_bytes().to_vec()),
            ("argon_lanes", settings.2.to_le_bytes().to_vec()),
        ] {
            audit::observe(
                tx.execute(
                    "INSERT INTO meta(key,value) VALUES(?1,?2)",
                    params![name, value],
                ),
                "vault",
                "create",
                file!(),
                line!(),
            )?;
        }
        let check = audit::observe(
            encrypt(&key, "vault-password-check", b"brossh"),
            "vault",
            "create",
            file!(),
            line!(),
        )?;
        audit::observe(
            tx.execute(
                "INSERT INTO meta(key,value) VALUES('password_check',?1)",
                [check],
            ),
            "vault",
            "create",
            file!(),
            line!(),
        )?;
        audit::observe(tx.commit(), "vault", "create", file!(), line!())?;
        Ok(Self { connection, key })
    }
    pub fn open(path: impl AsRef<Path>, password: &[u8]) -> Result<Self> {
        let mut connection = audit::observe(
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE),
            "vault",
            "open",
            file!(),
            line!(),
        )?;

        let get = |name: &str| -> Result<Vec<u8>> {
            Ok(audit::observe(
                connection.query_row("SELECT value FROM meta WHERE key=?1", [name], |r| r.get(0)),
                "vault",
                "open",
                file!(),
                line!(),
            )?)
        };
        let number = |name: &str| -> Result<u32> {
            Ok(u32::from_le_bytes(audit::observe(
                audit::observe(
                    audit::observe(get(name), "vault", "open", file!(), line!())?
                        .try_into()
                        .map_err(|_| Error::InvalidData),
                    "vault",
                    "open",
                    file!(),
                    line!(),
                ),
                "vault",
                "open",
                file!(),
                line!(),
            )?))
        };
        let key = audit::observe(
            derive(
                password,
                &audit::observe(get("salt"), "vault", "open", file!(), line!())?,
                (
                    audit::observe(number("argon_memory"), "vault", "open", file!(), line!())?,
                    audit::observe(number("argon_time"), "vault", "open", file!(), line!())?,
                    audit::observe(number("argon_lanes"), "vault", "open", file!(), line!())?,
                ),
            ),
            "vault",
            "open",
            file!(),
            line!(),
        )?;
        let check = audit::observe(
            decrypt(
                &key,
                "vault-password-check",
                &audit::observe(get("password_check"), "vault", "open", file!(), line!())?,
            ),
            "vault",
            "open",
            file!(),
            line!(),
        )?;
        if check.as_slice() != b"brossh" {
            return audit::observe(
                Err(Error::Authentication),
                "vault",
                "open",
                file!(),
                line!(),
            );
        }
        audit::observe(migrate(&mut connection), "vault", "open", file!(), line!())?;
        let mut vault = Self { connection, key };
        audit::observe(
            vault.dedupe_profiles(false),
            "vault",
            "open",
            file!(),
            line!(),
        )?;
        Ok(vault)
    }
    pub fn put_secret(&mut self, id: &str, name: &str, payload: &[u8]) -> Result<()> {
        if id.is_empty() {
            return audit::observe(
                Err(Error::InvalidData),
                "vault",
                "put_secret",
                file!(),
                line!(),
            );
        }
        let blob = audit::observe(
            encrypt(&self.key, &format!("secret:{id}"), payload),
            "vault",
            "put_secret",
            file!(),
            line!(),
        )?;
        let now = audit::observe(
            audit::observe(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::InvalidData),
                "vault",
                "put_secret",
                file!(),
                line!(),
            ),
            "vault",
            "put_secret",
            file!(),
            line!(),
        )?
        .as_secs() as i64;
        audit::observe(self.connection.execute("INSERT INTO secrets(id,name,payload,created_at,updated_at) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name,payload=excluded.payload,updated_at=excluded.updated_at",params![id,name,blob,now]), "vault", "put_secret", file!(), line!())?;
        Ok(())
    }
    pub fn get_secret(&self, id: &str) -> Result<SecretRecord> {
        let (name, blob, created_at, updated_at): (String, Vec<u8>, i64, i64) = audit::observe(
            audit::observe(
                self.connection
                    .query_row(
                        "SELECT name,payload,created_at,updated_at FROM secrets WHERE id=?1",
                        [id],
                        |r| {
                            Ok((
                                audit::observe(r.get(0), "vault", "get_secret", file!(), line!())?,
                                audit::observe(r.get(1), "vault", "get_secret", file!(), line!())?,
                                audit::observe(r.get(2), "vault", "get_secret", file!(), line!())?,
                                audit::observe(r.get(3), "vault", "get_secret", file!(), line!())?,
                            ))
                        },
                    )
                    .optional(),
                "vault",
                "get_secret",
                file!(),
                line!(),
            )?
            .ok_or(Error::NotFound),
            "vault",
            "get_secret",
            file!(),
            line!(),
        )?;
        Ok(SecretRecord {
            id: id.into(),
            name,
            payload: SecretBytes(audit::observe(
                decrypt(&self.key, &format!("secret:{id}"), &blob),
                "vault",
                "get_secret",
                file!(),
                line!(),
            )?),
            created_at,
            updated_at,
        })
    }
    pub fn delete_secret(&mut self, id: &str) -> Result<bool> {
        Ok(audit::observe(
            self.connection
                .execute("DELETE FROM secrets WHERE id=?1", [id]),
            "vault",
            "delete_secret",
            file!(),
            line!(),
        )? != 0)
    }
    pub fn put_profile(&mut self, profile: &Profile) -> Result<()> {
        let existing = match audit::observe(
            self.get_profile_record(&profile.name),
            "profile",
            "put_profile",
            file!(),
            line!(),
        ) {
            Ok(r) => Some(r),
            Err(Error::NotFound) => None,
            Err(e) => return audit::observe(Err(e), "profile", "put_profile", file!(), line!()),
        };
        audit::observe(
            self.save_profile_atomic(
                existing.as_ref().map(|r| r.profile.name.as_str()),
                existing.as_ref().map(|r| r.revision),
                profile,
                ProfileCredentialChange::Keep,
            ),
            "profile",
            "put_profile",
            file!(),
            line!(),
        )?;
        Ok(())
    }


    pub fn save_profile_atomic(
        &mut self,
        old_name: Option<&str>,
        expected_revision: Option<u64>,
        profile: &Profile,
        credential: ProfileCredentialChange<'_>,
    ) -> Result<ProfileRecord> {
        self.save_profile_atomic_inner(old_name, expected_revision, profile, credential, false)
    }

    /// Insert a new identity without updating or renaming an existing profile.
    pub fn insert_profile_atomic(
        &mut self,
        profile: &Profile,
        credential: ProfileCredentialChange<'_>,
    ) -> Result<ProfileRecord> {
        self.save_profile_atomic_inner(None, None, profile, credential, true)
    }

    fn save_profile_atomic_inner(
        &mut self,
        old_name: Option<&str>,
        expected_revision: Option<u64>,
        profile: &Profile,
        credential: ProfileCredentialChange<'_>,
        insert_only: bool,
    ) -> Result<ProfileRecord> {
        audit::observe(
            validate_profile(profile),
            "profile",
            "save_profile_atomic",
            file!(),
            line!(),
        )?;
        if old_name.is_some() != expected_revision.is_some() {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "save_profile_atomic",
                file!(),
                line!(),
            );
        }


        let tx = audit::observe(
            self.connection.transaction(),
            "profile",
            "save_profile_atomic",
            file!(),
            line!(),
        )?;
        let records = audit::observe(
            reconcile::read_records(&tx),
            "profile",
            "save_profile_atomic",
            file!(),
            line!(),
        )?;
        let identity = profile.identity_key();
        let previous = if let Some(name) = old_name {
            let record = audit::observe(
                records
                    .iter()
                    .find(|r| r.profile.name == name)
                    .ok_or(Error::NotFound),
                "profile",
                "save_profile_atomic",
                file!(),
                line!(),
            )?;
            if Some(record.revision) != expected_revision {
                return audit::observe(
                    Err(Error::Conflict),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                );
            }
            Some(record)
        } else {
            records
                .iter()
                .find(|r| r.profile.identity_key() == identity)
        };
        if insert_only && previous.is_some() {
            return Err(Error::Conflict);
        }
        if records.iter().any(|r| {
            Some(r.id.as_str()) != previous.map(|p| p.id.as_str())
                && (r.profile.name == profile.name || r.profile.identity_key() == identity)
        }) {
            return audit::observe(
                Err(Error::Conflict),
                "profile",
                "save_profile_atomic",
                file!(),
                line!(),
            );
        }
        let (id, revision) = match previous {
            Some(record) => (
                record.id.clone(),
                audit::observe(
                    record.revision.checked_add(1).ok_or(Error::InvalidData),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                )?,
            ),
            None => (new_profile_id()?, 1),
        };
        let old_name = previous.map(|r| r.profile.name.as_str());
        let expected_revision = previous.map(|r| r.revision);
        let mut profile = profile.clone();
        let old_password = old_name.map(|name| format!("password:{name}"));
        let new_password = format!("password:{}", profile.name);
        let password_label = format!("password for {}", profile.name);
        let uses_password = matches!(
            profile.auth_method,
            AuthMethod::Password | AuthMethod::KeyboardInteractive
        );
        let credential = if uses_password
            && old_password
                .as_ref()
                .is_some_and(|old| old != &new_password)
        {
            if profile.secret_id.is_none() || profile.secret_id == old_password {
                profile.secret_id = Some(new_password.clone());
            }
            match credential {
                ProfileCredentialChange::Keep => ProfileCredentialChange::Move {
                    from: audit::observe(
                        old_password.as_deref().ok_or(Error::InvalidData),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    )?,
                    to: &new_password,
                    name: &password_label,
                },
                change => change,
            }
        } else {
            credential
        };

        match credential {
            ProfileCredentialChange::Keep => {}
            ProfileCredentialChange::Set {
                id,
                name,
                payload,
                delete_old,
            } => {
                let blob = audit::observe(
                    encrypt(&self.key, &format!("secret:{id}"), payload),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                )?;
                let now = audit::observe(
                    audit::observe(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map_err(|_| Error::InvalidData),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                )?
                .as_secs() as i64;
                audit::observe(tx.execute("INSERT INTO secrets(id,name,payload,created_at,updated_at) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name,payload=excluded.payload,updated_at=excluded.updated_at", params![id, name, blob, now]), "profile", "save_profile_atomic", file!(), line!())?;
                if let Some(old) = delete_old.filter(|old| *old != id) {
                    audit::observe(
                        tx.execute("DELETE FROM secrets WHERE id=?1", [old]),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    )?;
                }
            }
            ProfileCredentialChange::Move { from, to, name } if from != to => {
                let prior: Option<Vec<u8>> = audit::observe(
                    tx.query_row("SELECT payload FROM secrets WHERE id=?1", [from], |r| {
                        r.get(0)
                    })
                    .optional(),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                )?;
                if let Some(blob) = prior {
                    let clear = audit::observe(
                        decrypt(&self.key, &format!("secret:{from}"), &blob),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    )?;
                    let encrypted = audit::observe(
                        encrypt(&self.key, &format!("secret:{to}"), &clear),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    )?;
                    let now = audit::observe(
                        audit::observe(
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_err(|_| Error::InvalidData),
                            "profile",
                            "save_profile_atomic",
                            file!(),
                            line!(),
                        ),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    )?
                    .as_secs() as i64;
                    audit::observe(tx.execute("INSERT INTO secrets(id,name,payload,created_at,updated_at) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name,payload=excluded.payload,updated_at=excluded.updated_at", params![to, name, encrypted, now]), "profile", "save_profile_atomic", file!(), line!())?;
                    audit::observe(
                        tx.execute("DELETE FROM secrets WHERE id=?1", [from]),
                        "profile",
                        "save_profile_atomic",
                        file!(),
                        line!(),
                    )?;
                }
            }
            ProfileCredentialChange::Move { .. } => {}
            ProfileCredentialChange::Delete { id } => {
                audit::observe(
                    tx.execute("DELETE FROM secrets WHERE id=?1", [id]),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                )?;
            }
        }
        if let Some(old) = old_password.as_deref().filter(|old| *old != new_password) {
            audit::observe(
                tx.execute("DELETE FROM secrets WHERE id=?1", [old]),
                "profile",
                "save_profile_atomic",
                file!(),
                line!(),
            )?;
        }
        let encoded = audit::observe(
            serde_json::to_string(&profile),
            "profile",
            "save_profile_atomic",
            file!(),
            line!(),
        )?;
        if let Some(old_name) = old_name {
            let changed = audit::observe(
                tx.execute(
                    "UPDATE profiles SET name=?1,data=?2,revision=?3 WHERE name=?4 AND revision=?5",
                    params![profile.name, encoded, revision, old_name, expected_revision],
                ),
                "profile",
                "save_profile_atomic",
                file!(),
                line!(),
            )?;
            if changed != 1 {
                return audit::observe(
                    Err(Error::Conflict),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                );
            }
            if old_name != profile.name {
                audit::observe(
                    tx.execute(
                        "UPDATE profile_preferences SET profile_name=?1 WHERE profile_name=?2",
                        params![profile.name, old_name],
                    ),
                    "profile",
                    "save_profile_atomic",
                    file!(),
                    line!(),
                )?;
            }
        } else {
            audit::observe(
                tx.execute(
                    "INSERT INTO profiles(name,data,id,revision) VALUES(?1,?2,?3,1)",
                    params![profile.name, encoded, id],
                ),
                "profile",
                "save_profile_atomic",
                file!(),
                line!(),
            )?;
        }
        audit::observe(
            tx.commit(),
            "profile",
            "save_profile_atomic",
            file!(),
            line!(),
        )?;
        Ok(ProfileRecord {
            id,
            revision,
            profile: profile.clone(),
        })
    }
    pub fn get_profile_record(&self, name: &str) -> Result<ProfileRecord> {
        let (id, revision, data): (String, i64, String) = audit::observe(
            audit::observe(
                self.connection
                    .query_row(
                        "SELECT id,revision,data FROM profiles WHERE name=?1",
                        [name],
                        |r| {
                            Ok((
                                audit::observe(
                                    r.get(0),
                                    "profile",
                                    "get_profile_record",
                                    file!(),
                                    line!(),
                                )?,
                                audit::observe(
                                    r.get(1),
                                    "profile",
                                    "get_profile_record",
                                    file!(),
                                    line!(),
                                )?,
                                audit::observe(
                                    r.get(2),
                                    "profile",
                                    "get_profile_record",
                                    file!(),
                                    line!(),
                                )?,
                            ))
                        },
                    )
                    .optional(),
                "profile",
                "get_profile_record",
                file!(),
                line!(),
            )?
            .ok_or(Error::NotFound),
            "profile",
            "get_profile_record",
            file!(),
            line!(),
        )?;
        if revision < 0 {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "get_profile_record",
                file!(),
                line!(),
            );
        }
        Ok(ProfileRecord {
            id,
            revision: revision as u64,
            profile: audit::observe(
                serde_json::from_str(&data),
                "profile",
                "get_profile_record",
                file!(),
                line!(),
            )?,
        })
    }
    pub fn list_profile_records(&self) -> Result<Vec<ProfileRecord>> {
        let mut stmt = audit::observe(
            self.connection
                .prepare("SELECT id,revision,data FROM profiles ORDER BY name"),
            "profile",
            "list_profile_records",
            file!(),
            line!(),
        )?;
        let rows = audit::observe(
            stmt.query_map([], |r| {
                Ok((
                    audit::observe(
                        r.get::<_, String>(0),
                        "profile",
                        "list_profile_records",
                        file!(),
                        line!(),
                    )?,
                    audit::observe(
                        r.get::<_, i64>(1),
                        "profile",
                        "list_profile_records",
                        file!(),
                        line!(),
                    )?,
                    audit::observe(
                        r.get::<_, String>(2),
                        "profile",
                        "list_profile_records",
                        file!(),
                        line!(),
                    )?,
                ))
            }),
            "profile",
            "list_profile_records",
            file!(),
            line!(),
        )?;
        rows.map(|row| {
            let (id, revision, data) =
                audit::observe(row, "profile", "list_profile_records", file!(), line!())?;
            if revision < 0 {
                return audit::observe(
                    Err(Error::InvalidData),
                    "profile",
                    "list_profile_records",
                    file!(),
                    line!(),
                );
            }
            Ok(ProfileRecord {
                id,
                revision: revision as u64,
                profile: audit::observe(
                    serde_json::from_str(&data),
                    "profile",
                    "list_profile_records",
                    file!(),
                    line!(),
                )?,
            })
        })
        .collect()
    }

    pub fn export_profile_bundle(&self) -> Result<Vec<u8>> {
        let names = audit::observe(
            self.list_profiles(),
            "profile",
            "export_profile_bundle",
            file!(),
            line!(),
        )?
        .into_iter()
        .map(|profile| profile.name)
        .collect::<Vec<_>>();
        self.export_profile_bundle_selected(&names)
    }


    pub fn export_profile_bundle_selected(&self, names: &[String]) -> Result<Vec<u8>> {
        let mut unique = std::collections::BTreeSet::new();
        let mut profiles = Vec::with_capacity(names.len());
        let mut preferences = std::collections::BTreeMap::new();
        for name in names {
            if !unique.insert(name.as_str()) {
                continue;
            }
            let mut profile = audit::observe(
                self.get_profile(name),
                "profile",
                "export_profile_bundle_selected",
                file!(),
                line!(),
            )?;
            profile.secret_id = None;
            let (_, settings) = audit::observe(
                self.get_profile_preferences(&profile.name),
                "profile",
                "export_profile_bundle_selected",
                file!(),
                line!(),
            )?;
            preferences.insert(profile.name.clone(), settings);
            profiles.push(profile);
        }
        if profiles.is_empty() {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "export_profile_bundle_selected",
                file!(),
                line!(),
            );
        }
        let bytes = audit::observe(
            serde_json::to_vec_pretty(&ProfileBundle {
                format_version: 2,
                profiles,
                preferences,
            }),
            "profile",
            "export_profile_bundle_selected",
            file!(),
            line!(),
        )?;
        if bytes.len() > PROFILE_BUNDLE_LIMIT {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "export_profile_bundle_selected",
                file!(),
                line!(),
            );
        }
        Ok(bytes)
    }



    pub fn import_profile_bundle(&mut self, bytes: &[u8]) -> Result<usize> {
        if bytes.len() > PROFILE_BUNDLE_LIMIT {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            );
        }
        let mut bundle: ProfileBundle = audit::observe(
            serde_json::from_slice(bytes),
            "profile",
            "import_profile_bundle",
            file!(),
            line!(),
        )?;
        if !matches!(bundle.format_version, 1 | 2) {
            return audit::observe(
                Err(Error::SchemaVersion(bundle.format_version)),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            );
        }
        let mut names = std::collections::HashSet::new();
        for profile in &bundle.profiles {
            audit::observe(
                validate_profile(profile),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            )?;
            if profile.secret_id.is_some() || !names.insert(profile.name.clone()) {
                return audit::observe(
                    Err(Error::InvalidData),
                    "profile",
                    "import_profile_bundle",
                    file!(),
                    line!(),
                );
            }
        }
        for (name, settings) in &mut bundle.preferences {
            if !names.contains(name) {
                return audit::observe(
                    Err(Error::InvalidData),
                    "profile",
                    "import_profile_bundle",
                    file!(),
                    line!(),
                );
            }
            audit::observe(
                migrate_profile_preferences(settings),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            )?;
            settings.terminal.clamp();
            audit::observe(
                validate_preferences(settings),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            )?;
            if audit::observe(
                serde_json::to_vec(settings),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            )?
            .len()
                > 1024 * 1024
            {
                return audit::observe(
                    Err(Error::InvalidData),
                    "profile",
                    "import_profile_bundle",
                    file!(),
                    line!(),
                );
            }
        }

        let tx = audit::observe(
            self.connection.transaction(),
            "profile",
            "import_profile_bundle",
            file!(),
            line!(),
        )?;
        let mut identities: std::collections::HashSet<_> = audit::observe(
            crate::reconcile::read_records(&tx),
            "profile",
            "import_profile_bundle",
            file!(),
            line!(),
        )?
        .into_iter()
        .map(|record| record.profile.identity_key())
        .collect();
        for profile in &bundle.profiles {
            let exists: bool = audit::observe(
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE name=?1)",
                    [&profile.name],
                    |row| row.get(0),
                ),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            )?;
            if exists || !identities.insert(profile.identity_key()) {
                return audit::observe(
                    Err(Error::Conflict),
                    "profile",
                    "import_profile_bundle",
                    file!(),
                    line!(),
                );
            }
            audit::observe(
                tx.execute(
                    "INSERT INTO profiles(name,data,id,revision) VALUES(?1,?2,?3,1)",
                    params![
                        profile.name,
                        serde_json::to_string(profile)?,
                        new_profile_id()?
                    ],
                ),
                "profile",
                "import_profile_bundle",
                file!(),
                line!(),
            )?;
            if let Some(settings) = bundle.preferences.get(&profile.name) {
                audit::observe(tx.execute(
                    "INSERT INTO profile_preferences(profile_name,data,revision) VALUES(?1,?2,1)",
                    params![profile.name, serde_json::to_string(settings)?],
                ), "profile", "import_profile_bundle", file!(), line!())?;
            }
        }
        audit::observe(
            tx.commit(),
            "profile",
            "import_profile_bundle",
            file!(),
            line!(),
        )?;
        Ok(bundle.profiles.len())
    }



    pub fn export_profile_bundle_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let names = audit::observe(
            self.list_profiles(),
            "profile",
            "export_profile_bundle_to",
            file!(),
            line!(),
        )?
        .into_iter()
        .map(|profile| profile.name)
        .collect::<Vec<_>>();
        self.export_profile_bundle_selected_to(path, &names)
    }

    pub fn export_profile_bundle_selected_to(
        &self,
        path: impl AsRef<Path>,
        names: &[String],
    ) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = audit::observe(
            tempfile::NamedTempFile::new_in(parent),
            "profile",
            "export_profile_bundle_selected_to",
            file!(),
            line!(),
        )?;
        audit::observe(
            staged
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600)),
            "profile",
            "export_profile_bundle_selected_to",
            file!(),
            line!(),
        )?;
        audit::observe(
            staged.write_all(&audit::observe(
                self.export_profile_bundle_selected(names),
                "profile",
                "export_profile_bundle_selected_to",
                file!(),
                line!(),
            )?),
            "profile",
            "export_profile_bundle_selected_to",
            file!(),
            line!(),
        )?;
        audit::observe(
            staged.as_file().sync_all(),
            "profile",
            "export_profile_bundle_selected_to",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                staged.persist(path).map_err(|error| error.error),
                "profile",
                "export_profile_bundle_selected_to",
                file!(),
                line!(),
            ),
            "profile",
            "export_profile_bundle_selected_to",
            file!(),
            line!(),
        )?;
        Ok(())
    }

    pub fn import_profile_bundle_from(&mut self, path: impl AsRef<Path>) -> Result<usize> {
        let file = audit::observe(
            std::fs::File::open(path),
            "profile",
            "import_profile_bundle_from",
            file!(),
            line!(),
        )?;
        let mut bytes = Vec::new();
        audit::observe(
            file.take(1024 * 1024 + 1).read_to_end(&mut bytes),
            "profile",
            "import_profile_bundle_from",
            file!(),
            line!(),
        )?;
        self.import_profile_bundle(&bytes)
    }



    pub fn delete_profile_atomic(
        &mut self,
        name: &str,
        expected_revision: u64,
        credential_id: Option<&str>,
    ) -> Result<bool> {
        let tx = audit::observe(
            self.connection.transaction(),
            "profile",
            "delete_profile_atomic",
            file!(),
            line!(),
        )?;
        let profile_id: Option<String> = audit::observe(
            tx.query_row(
                "SELECT id FROM profiles WHERE name=?1 AND revision=?2",
                params![name, expected_revision],
                |r| r.get(0),
            )
            .optional(),
            "profile",
            "delete_profile_atomic",
            file!(),
            line!(),
        )?;
        let changed = audit::observe(
            tx.execute(
                "DELETE FROM profiles WHERE name=?1 AND revision=?2",
                params![name, expected_revision],
            ),
            "profile",
            "delete_profile_atomic",
            file!(),
            line!(),
        )?;
        if changed == 0 {
            let exists: bool = audit::observe(
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE name=?1)",
                    [name],
                    |r| r.get(0),
                ),
                "profile",
                "delete_profile_atomic",
                file!(),
                line!(),
            )?;
            if exists {
                return audit::observe(
                    Err(Error::Conflict),
                    "profile",
                    "delete_profile_atomic",
                    file!(),
                    line!(),
                );
            }
        }
        if changed == 1 {
            if let Some(id) = profile_id {
                audit::observe(
                    tx.execute("DELETE FROM profile_attempts WHERE profile_id=?1", [id]),
                    "profile",
                    "delete_profile_atomic",
                    file!(),
                    line!(),
                )?;
            }
            audit::observe(
                tx.execute(
                    "DELETE FROM profile_preferences WHERE profile_name=?1",
                    [name],
                ),
                "profile",
                "delete_profile_atomic",
                file!(),
                line!(),
            )?;
            if let Some(id) = credential_id {
                audit::observe(
                    tx.execute("DELETE FROM secrets WHERE id=?1", [id]),
                    "profile",
                    "delete_profile_atomic",
                    file!(),
                    line!(),
                )?;
            }
        }
        audit::observe(
            tx.commit(),
            "profile",
            "delete_profile_atomic",
            file!(),
            line!(),
        )?;
        Ok(changed == 1)
    }
    pub fn get_profile(&self, name: &str) -> Result<Profile> {
        let data: String = audit::observe(
            audit::observe(
                self.connection
                    .query_row("SELECT data FROM profiles WHERE name=?1", [name], |r| {
                        r.get(0)
                    })
                    .optional(),
                "profile",
                "get_profile",
                file!(),
                line!(),
            )?
            .ok_or(Error::NotFound),
            "profile",
            "get_profile",
            file!(),
            line!(),
        )?;
        Ok(audit::observe(
            serde_json::from_str(&data),
            "profile",
            "get_profile",
            file!(),
            line!(),
        )?)
    }
    pub fn get_profile_preferences(&self, name: &str) -> Result<(u64, ProfilePreferences)> {
        let exists: bool = audit::observe(
            self.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE name=?1)",
                [name],
                |r| r.get(0),
            ),
            "profile",
            "get_profile_preferences",
            file!(),
            line!(),
        )?;
        if !exists {
            return audit::observe(
                Err(Error::NotFound),
                "profile",
                "get_profile_preferences",
                file!(),
                line!(),
            );
        }
        let row: Option<(i64, String)> = audit::observe(
            self.connection
                .query_row(
                    "SELECT revision,data FROM profile_preferences WHERE profile_name=?1",
                    [name],
                    |r| {
                        Ok((
                            audit::observe(
                                r.get(0),
                                "profile",
                                "get_profile_preferences",
                                file!(),
                                line!(),
                            )?,
                            audit::observe(
                                r.get(1),
                                "profile",
                                "get_profile_preferences",
                                file!(),
                                line!(),
                            )?,
                        ))
                    },
                )
                .optional(),
            "profile",
            "get_profile_preferences",
            file!(),
            line!(),
        )?;
        match row {
            Some((revision, data)) if revision > 0 => {
                let mut settings: ProfilePreferences = audit::observe(
                    serde_json::from_str(&data),
                    "profile",
                    "get_profile_preferences",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    migrate_profile_preferences(&mut settings),
                    "profile",
                    "get_profile_preferences",
                    file!(),
                    line!(),
                )?;

                settings.terminal.clamp();
                audit::observe(
                    validate_preferences(&settings),
                    "profile",
                    "get_profile_preferences",
                    file!(),
                    line!(),
                )?;
                Ok((revision as u64, settings))
            }
            Some(_) => audit::observe(
                Err(Error::InvalidData),
                "profile",
                "get_profile_preferences",
                file!(),
                line!(),
            ),
            None => Ok((0, ProfilePreferences::default())),
        }
    }
    pub fn save_profile_preferences(
        &mut self,
        name: &str,
        expected_revision: u64,
        settings: &ProfilePreferences,
    ) -> Result<u64> {
        let mut settings = settings.clone();
        audit::observe(
            migrate_profile_preferences(&mut settings),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        settings.terminal.clamp();
        audit::observe(
            validate_preferences(&settings),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        let encoded = audit::observe(
            serde_json::to_string(&settings),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        if encoded.len() > 1024 * 1024 {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "save_profile_preferences",
                file!(),
                line!(),
            );
        }
        let tx = audit::observe(
            self.connection.transaction(),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        let exists: bool = audit::observe(
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE name=?1)",
                [name],
                |r| r.get(0),
            ),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        if !exists {
            return audit::observe(
                Err(Error::NotFound),
                "profile",
                "save_profile_preferences",
                file!(),
                line!(),
            );
        }
        let current: Option<i64> = audit::observe(
            tx.query_row(
                "SELECT revision FROM profile_preferences WHERE profile_name=?1",
                [name],
                |r| r.get(0),
            )
            .optional(),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        let current = match current {
            Some(v) if v > 0 => v as u64,
            Some(_) => {
                return audit::observe(
                    Err(Error::InvalidData),
                    "profile",
                    "save_profile_preferences",
                    file!(),
                    line!(),
                )
            }
            None => 0,
        };
        if current != expected_revision {
            return audit::observe(
                Err(Error::Conflict),
                "profile",
                "save_profile_preferences",
                file!(),
                line!(),
            );
        }
        let revision = audit::observe(
            current.checked_add(1).ok_or(Error::InvalidData),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        audit::observe(tx.execute("INSERT INTO profile_preferences(profile_name,data,revision) VALUES(?1,?2,?3) ON CONFLICT(profile_name) DO UPDATE SET data=excluded.data,revision=excluded.revision",params![name,encoded,revision]), "profile", "save_profile_preferences", file!(), line!())?;
        audit::observe(
            tx.commit(),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        Ok(revision)
    }
    pub fn list_profiles(&self) -> Result<Vec<Profile>> {
        let mut stmt = audit::observe(
            self.connection
                .prepare("SELECT data FROM profiles ORDER BY name"),
            "profile",
            "list_profiles",
            file!(),
            line!(),
        )?;
        let rows = audit::observe(
            stmt.query_map([], |r| r.get::<_, String>(0)),
            "profile",
            "list_profiles",
            file!(),
            line!(),
        )?;
        rows.map(|r| {
            Ok(audit::observe(
                serde_json::from_str(&audit::observe(
                    r,
                    "profile",
                    "list_profiles",
                    file!(),
                    line!(),
                )?),
                "profile",
                "list_profiles",
                file!(),
                line!(),
            )?)
        })
        .collect()
    }
    pub fn delete_profile(&mut self, name: &str) -> Result<bool> {
        let tx = audit::observe(
            self.connection.transaction(),
            "profile",
            "delete_profile",
            file!(),
            line!(),
        )?;
        let id: Option<String> = audit::observe(
            tx.query_row("SELECT id FROM profiles WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional(),
            "profile",
            "delete_profile",
            file!(),
            line!(),
        )?;
        audit::observe(
            tx.execute(
                "DELETE FROM profile_preferences WHERE profile_name=?1",
                [name],
            ),
            "profile",
            "delete_profile",
            file!(),
            line!(),
        )?;
        if let Some(id) = id {
            audit::observe(
                tx.execute("DELETE FROM profile_attempts WHERE profile_id=?1", [id]),
                "profile",
                "delete_profile",
                file!(),
                line!(),
            )?;
        }
        let changed = audit::observe(
            tx.execute("DELETE FROM profiles WHERE name=?1", [name]),
            "profile",
            "delete_profile",
            file!(),
            line!(),
        )?;
        audit::observe(tx.commit(), "profile", "delete_profile", file!(), line!())?;
        Ok(changed != 0)
    }
}

fn migrate(connection: &mut Connection) -> Result<()> {
    let tx = audit::observe(
        connection.transaction(),
        "vault",
        "migrate",
        file!(),
        line!(),
    )?;
    audit::observe(
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value BLOB NOT NULL);",
        ),
        "vault",
        "migrate",
        file!(),
        line!(),
    )?;
    let version_text: Option<String> = audit::observe(
        tx.query_row(
            "SELECT CAST(value AS TEXT) FROM meta WHERE key='schema_version'",
            [],
            |r| r.get(0),
        )
        .optional(),
        "vault",
        "migrate",
        file!(),
        line!(),
    )?;
    let version = match version_text {
        Some(text) => audit::observe(
            audit::observe(
                text.parse::<u32>().map_err(|_| Error::InvalidData),
                "vault",
                "migrate",
                file!(),
                line!(),
            ),
            "vault",
            "migrate",
            file!(),
            line!(),
        )?,
        None => 0,
    };
    if version > SCHEMA_VERSION {
        return audit::observe(
            Err(Error::SchemaVersion(version)),
            "vault",
            "migrate",
            file!(),
            line!(),
        );
    }
    if version == 0 {
        audit::observe(tx.execute_batch("CREATE TABLE IF NOT EXISTS secrets(id TEXT PRIMARY KEY,name TEXT NOT NULL,payload BLOB NOT NULL,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS profiles(name TEXT PRIMARY KEY,data TEXT NOT NULL,id TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 1);"), "vault", "migrate", file!(), line!())?;
        audit::observe(tx.execute("INSERT INTO meta(key,value) VALUES('schema_version','2') ON CONFLICT(key) DO UPDATE SET value='2'",[]), "vault", "migrate", file!(), line!())?;
        audit::observe(
            tx.execute_batch("CREATE UNIQUE INDEX profiles_id_unique ON profiles(id);"),
            "vault",
            "migrate",
            file!(),
            line!(),
        )?;
    }
    if version == 1 {
        audit::observe(tx.execute_batch("ALTER TABLE profiles ADD COLUMN id TEXT; ALTER TABLE profiles ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;"), "vault", "migrate", file!(), line!())?;
        let names = {
            let mut stmt = audit::observe(
                tx.prepare("SELECT name FROM profiles WHERE id IS NULL"),
                "vault",
                "migrate",
                file!(),
                line!(),
            )?;
            let rows = audit::observe(
                stmt.query_map([], |r| r.get::<_, String>(0)),
                "vault",
                "migrate",
                file!(),
                line!(),
            )?;
            audit::observe(
                rows.collect::<std::result::Result<Vec<_>, _>>(),
                "vault",
                "migrate",
                file!(),
                line!(),
            )?
        };
        for name in names {
            audit::observe(
                tx.execute(
                    "UPDATE profiles SET id=?1 WHERE name=?2",
                    params![new_profile_id()?, name],
                ),
                "vault",
                "migrate",
                file!(),
                line!(),
            )?;
        }
        audit::observe(tx.execute_batch("CREATE UNIQUE INDEX profiles_id_unique ON profiles(id); UPDATE meta SET value='2' WHERE key='schema_version';"), "vault", "migrate", file!(), line!())?;
    }
    if version <= 2 {
        audit::observe(tx.execute_batch("CREATE TABLE IF NOT EXISTS profile_preferences(profile_name TEXT PRIMARY KEY,data TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision > 0)); UPDATE meta SET value='3' WHERE key='schema_version';"), "vault", "migrate", file!(), line!())?;
    }
    if version <= 3 {
        audit::observe(tx.execute_batch("CREATE TABLE IF NOT EXISTS profile_attempts(profile_id TEXT PRIMARY KEY,attempted_at INTEGER NOT NULL,outcome TEXT NOT NULL CHECK(outcome IN ('\"connected\"','\"authentication_rejected\"','\"transport_failed\"','\"host_key_rejected\"','\"cancelled\"'))); UPDATE meta SET value='4' WHERE key='schema_version';"), "vault", "migrate", file!(), line!())?;
    }
    audit::observe(tx.commit(), "vault", "migrate", file!(), line!())?;
    Ok(())
}
fn validate_profile(profile: &Profile) -> Result<()> {
    if profile.name.trim().is_empty()
        || profile.host.trim().is_empty()
        || profile.port == 0
        || !valid_profile_host(&profile.host)
    {
        return audit::observe(
            Err(Error::InvalidData),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    Ok(())
}
fn validate_preferences(p: &ProfilePreferences) -> Result<()> {
    if p.version != 2
        || p.options.reconnect_timeout_secs == 0
        || p.options.reconnect_timeout_secs > 3600
        || p.services.listen_port == 0
        || p.services.ftp_port == 0
        || (p.services.pasv_min > p.services.pasv_max && p.services.pasv_max != 0)
        || p.sftp.pipeline_kb == 0
        || p.ssh.dh_gex_min_bits < 1024
        || p.rdp.width == Some(0)
        || p.rdp.height == Some(0)
        || p.terminal.codepage.trim().is_empty()
        || (p.terminal.execute_remote_command && p.terminal.remote_command.trim().is_empty())
        || p.notes.len() > 65_536
        || p.park
            .tag
            .as_ref()
            .is_some_and(|tag| tag.len() > 128 || tag.chars().any(char::is_control))
        || p.options.connect_interface.len() > 1024
        || p.options.local_command.len() > 4096
        || p.terminal.remote_command.len() > 4096
        || p.terminal.x11_display.len() > 1024
        || p.terminal
            .font_family
            .as_ref()
            .is_some_and(|f| f.len() > 1024)
        || p.services.listen_interface.len() > 1024
        || p.services.ftp_listen_interface.len() > 1024
        || p.services.ftp_port_interface.len() > 1024
        || p.services.sftp_start_directory.len() > 4096
        || p.sftp.subsystem.len() > 1024
        || p.rdp.computer.len() > 1024
        || p.rdp.profile_path.len() > 4096
        || p.rdp.custom_settings.len() > 4096
        || p.ssh.kex.len() > 256
        || p.ssh.host_keys.len() > 256
        || p.ssh.ciphers.len() > 256
        || p.ssh.macs.len() > 256
        || p.ssh.compression.len() > 256
        || p.proxy.as_ref().is_some_and(|proxy| {
            (proxy.enabled && (proxy.server.trim().is_empty() || proxy.port == 0))
                || proxy.server.len() > 1024
                || proxy.username.len() > 1024
                || proxy.bypass.len() > 4096
                || proxy.jump_host.len() > 1024
                || proxy.jump_user.len() > 1024
                || (!proxy.jump_host.trim().is_empty()
                    && (proxy.jump_port == 0 || proxy.jump_user.trim().is_empty()))
        })
    {
        return audit::observe(
            Err(Error::InvalidData),
            "vault",
            "validate_preferences",
            file!(),
            line!(),
        );
    }
    Ok(())
}



fn migrate_profile_preferences(p: &mut ProfilePreferences) -> Result<()> {
    match p.version {
        1 => p.version = 2,
        2 => {}
        _ => {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "migrate_profile_preferences",
                file!(),
                line!(),
            )
        }
    }
    Ok(())
}
fn fill_random<R: TryCryptoRng>(rng: &mut R, bytes: &mut [u8]) -> Result<()>
where
    R::Error: std::fmt::Display,
{
    rng.try_fill_bytes(bytes).map_err(|error| {
        Error::Io(std::io::Error::other(format!("OS random source failed: {error}")))
    })
}
fn new_profile_id() -> Result<String> {
    let mut bytes = [0; 16];
    fill_random(&mut SysRng, &mut bytes)?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut id, "{byte:02x}");
    }
    Ok(id)
}
fn derive(password: &[u8], salt: &[u8], settings: (u32, u32, u32)) -> Result<Zeroizing<[u8; 32]>> {
    if settings.0 > 1048576 || settings.1 > 20 || settings.2 > 16 {
        return audit::observe(Err(Error::InvalidData), "vault", "derive", file!(), line!());
    }
    let params = audit::observe(
        audit::observe(
            Params::new(settings.0, settings.1, settings.2, Some(32))
                .map_err(|_| Error::InvalidData),
            "vault",
            "derive",
            file!(),
            line!(),
        ),
        "vault",
        "derive",
        file!(),
        line!(),
    )?;
    let mut key = Zeroizing::new([0; 32]);
    audit::observe(
        audit::observe(
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password, salt, key.as_mut())
                .map_err(|_| Error::InvalidData),
            "vault",
            "derive",
            file!(),
            line!(),
        ),
        "vault",
        "derive",
        file!(),
        line!(),
    )?;
    Ok(key)
}
fn encrypt(key: &[u8; 32], identity: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; 12];
    fill_random(&mut SysRng, &mut nonce)?;
    let cipher = Aes256Gcm::new(key.into());
    let mut blob = nonce.to_vec();
    blob.extend(audit::observe(
        audit::observe(
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: bytes,
                        aad: identity.as_bytes(),
                    },
                )
                .map_err(|_| Error::Authentication),
            "vault",
            "encrypt",
            file!(),
            line!(),
        ),
        "vault",
        "encrypt",
        file!(),
        line!(),
    )?);
    Ok(blob)
}
fn decrypt(key: &[u8; 32], identity: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < 28 {
        return audit::observe(
            Err(Error::Authentication),
            "vault",
            "decrypt",
            file!(),
            line!(),
        );
    }
    Ok(Zeroizing::new(audit::observe(
        audit::observe(
            Aes256Gcm::new(key.into())
                .decrypt(
                    Nonce::from_slice(&blob[..12]),
                    Payload {
                        msg: &blob[12..],
                        aad: identity.as_bytes(),
                    },
                )
                .map_err(|_| Error::Authentication),
            "vault",
            "decrypt",
            file!(),
            line!(),
        ),
        "vault",
        "decrypt",
        file!(),
        line!(),
    )?))
}
impl DeviceState {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Ok(audit::observe(
            serde_json::from_slice(&audit::observe(
                std::fs::read(path),
                "vault",
                "load",
                file!(),
                line!(),
            )?),
            "vault",
            "load",
            file!(),
            line!(),
        )?)
    }
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        use std::io::Write;



        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temporary = audit::observe(
            tempfile::NamedTempFile::new_in(parent),
            "vault",
            "save",
            file!(),
            line!(),
        )?;
        audit::observe(
            temporary.write_all(&audit::observe(
                serde_json::to_vec(self),
                "vault",
                "save",
                file!(),
                line!(),
            )?),
            "vault",
            "save",
            file!(),
            line!(),
        )?;
        audit::observe(
            temporary.as_file().sync_all(),
            "vault",
            "save",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                temporary.persist(path).map_err(|e| e.error),
                "vault",
                "save",
                file!(),
                line!(),
            ),
            "vault",
            "save",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                std::fs::File::open(parent),
                "vault",
                "save",
                file!(),
                line!(),
            )?
            .sync_all(),
            "vault",
            "save",
            file!(),
            line!(),
        )?;
        Ok(())
    }
}
#[cfg(test)]
mod tests;

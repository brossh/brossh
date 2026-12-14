use crate::{encrypt, Error, Result, SecretBytes, Vault};
use keepass::{db::DatabaseOpenError, Database, DatabaseKey};
use rusqlite::params;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const KDBX_LIMIT: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct KeepassEntry {
    pub uuid: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub password: SecretBytes,
}
impl KeepassEntry {
    pub fn secret_id(&self) -> String {
        format!("keepass:{}", self.uuid)
    }

    pub fn secret_name(&self) -> String {
        let mut name = if self.title.is_empty() {
            "KeePass entry".to_owned()
        } else {
            self.title.clone()
        };
        match (self.username.is_empty(), self.url.is_empty()) {
            (false, false) => name.push_str(&format!(" ({} @ {})", self.username, self.url)),
            (false, true) => name.push_str(&format!(" ({})", self.username)),
            (true, false) => name.push_str(&format!(" ({})", self.url)),
            (true, true) => {}
        }
        name
    }
}

fn open_error(error: DatabaseOpenError) -> Error {
    match error {
        DatabaseOpenError::Io(e) => Error::Io(e),
        DatabaseOpenError::Key(_) | DatabaseOpenError::Cryptography(_) => Error::Authentication,
        _ => Error::InvalidData,
    }
}

fn read_limited(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let file = audit::observe(
        std::fs::File::open(path),
        "keepass",
        "read_limited",
        file!(),
        line!(),
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    audit::observe(
        file.take(KDBX_LIMIT + 1).read_to_end(&mut bytes),
        "keepass",
        "read_limited",
        file!(),
        line!(),
    )?;
    if bytes.len() as u64 > KDBX_LIMIT {
        return audit::observe(
            Err(Error::InvalidData),
            "keepass",
            "read_limited",
            file!(),
            line!(),
        );
    }
    Ok(bytes)
}

pub fn parse_kdbx(
    data: &[u8],
    password: Option<&str>,
    keyfile: Option<&[u8]>,
) -> Result<Vec<KeepassEntry>> {
    let mut key = DatabaseKey::new();
    if let Some(password) = password {
        key = key.with_password(password);
    }
    if let Some(mut keyfile) = keyfile {
        key = audit::observe(
            key.with_keyfile(&mut keyfile),
            "keepass",
            "parse_kdbx",
            file!(),
            line!(),
        )?;
    }
    let db = audit::observe(
        Database::parse(data, key).map_err(open_error),
        "keepass",
        "parse_kdbx",
        file!(),
        line!(),
    )?;
    let recycle_bin = db.recycle_bin().map(|group| group.id());
    let mut entries = Vec::new();
    for entry in db.iter_all_entries() {
        if recycle_bin.is_some() {
            let mut group = Some(entry.parent().id());
            let mut recycled = false;
            while let Some(id) = group {
                if Some(id) == recycle_bin {
                    recycled = true;
                    break;
                }
                group = db.group(id).and_then(|g| g.parent().map(|p| p.id()));
            }
            if recycled {
                continue;
            }
        }
        let Some(password) = entry.get_password().filter(|p| !p.is_empty()) else {
            continue;
        };
        entries.push(KeepassEntry {
            uuid: entry.id().uuid().to_string(),
            title: entry.get_title().unwrap_or_default().to_owned(),
            username: entry.get_username().unwrap_or_default().to_owned(),
            url: entry.get_url().unwrap_or_default().to_owned(),
            password: SecretBytes(Zeroizing::new(password.as_bytes().to_vec())),
        });
    }
    entries.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.uuid.cmp(&b.uuid)));
    Ok(entries)
}

pub fn read_kdbx(
    path: impl AsRef<Path>,
    password: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<Vec<KeepassEntry>> {
    let data = audit::observe(
        read_limited(path.as_ref()),
        "keepass",
        "read_kdbx",
        file!(),
        line!(),
    )?;
    let keyfile = keyfile.map(read_limited).transpose()?;
    parse_kdbx(&data, password, keyfile.as_deref().map(Vec::as_slice))
}

impl Vault {
    pub fn import_keepass_entries(&mut self, entries: &[KeepassEntry]) -> Result<usize> {
        let now = audit::observe(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::InvalidData),
            "keepass",
            "import_keepass_entries",
            file!(),
            line!(),
        )?
        .as_secs() as i64;
        let tx = audit::observe(
            self.connection.transaction(),
            "keepass",
            "import_keepass_entries",
            file!(),
            line!(),
        )?;
        for entry in entries {
            let id = entry.secret_id();
            let blob = audit::observe(
                encrypt(&self.key, &format!("secret:{id}"), &entry.password.0),
                "keepass",
                "import_keepass_entries",
                file!(),
                line!(),
            )?;
            audit::observe(tx.execute("INSERT INTO secrets(id,name,payload,created_at,updated_at) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name,payload=excluded.payload,updated_at=excluded.updated_at", params![id, entry.secret_name(), blob, now]), "keepass", "import_keepass_entries", file!(), line!())?;
        }
        audit::observe(
            tx.commit(),
            "keepass",
            "import_keepass_entries",
            file!(),
            line!(),
        )?;
        Ok(entries.len())
    }

    pub fn import_kdbx(
        &mut self,
        path: impl AsRef<Path>,
        password: Option<&str>,
        keyfile: Option<&Path>,
    ) -> Result<usize> {
        let entries = audit::observe(
            read_kdbx(path, password, keyfile),
            "keepass",
            "import_kdbx",
            file!(),
            line!(),
        )?;
        self.import_keepass_entries(&entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::fields;

    fn sample_kdbx(password: &str) -> Vec<u8> {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "router");
            e.set_unprotected(fields::USERNAME, "admin");
            e.set_unprotected(fields::URL, "ssh://10.0.0.1");
            e.set_protected(fields::PASSWORD, "hunter2");
        });
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "no password");
        });
        let mut root = db.root_mut();
        let mut bin = root.add_group();
        bin.add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "deleted");
            e.set_protected(fields::PASSWORD, "gone");
        });
        let bin_uuid = bin.id().uuid();
        db.meta.recyclebin_uuid = Some(bin_uuid);
        let mut out = Vec::new();
        db.save(&mut out, DatabaseKey::new().with_password(password))
            .unwrap();
        out
    }

    #[test]
    fn parses_entries_and_rejects_wrong_password() {
        let data = sample_kdbx("pw");
        let entries = parse_kdbx(&data, Some("pw"), None).unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.title, "router");
        assert_eq!(entry.username, "admin");
        assert_eq!(entry.url, "ssh://10.0.0.1");
        assert_eq!(entry.password.0.as_slice(), b"hunter2");
        assert!(!format!("{entry:?}").contains("hunter2"));
        assert!(matches!(
            parse_kdbx(&data, Some("wrong"), None),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            parse_kdbx(b"not a kdbx", Some("pw"), None),
            Err(Error::InvalidData)
        ));
    }

    #[test]
    fn imports_into_vault_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("db.kdbx");
        std::fs::write(&kdbx, sample_kdbx("pw")).unwrap();
        let mut vault = Vault::create(dir.path().join("vault.db"), b"master").unwrap();
        assert_eq!(vault.import_kdbx(&kdbx, Some("pw"), None).unwrap(), 1);
        assert_eq!(vault.import_kdbx(&kdbx, Some("pw"), None).unwrap(), 1);
        let id = read_kdbx(&kdbx, Some("pw"), None).unwrap()[0].secret_id();
        let record = vault.get_secret(&id).unwrap();
        assert_eq!(record.name, "router (admin @ ssh://10.0.0.1)");
        assert_eq!(record.payload.0.as_slice(), b"hunter2");
        let count: i64 = vault
            .connection
            .query_row("SELECT COUNT(*) FROM secrets", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}

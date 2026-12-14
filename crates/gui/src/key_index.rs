





use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEntry {
    
    pub id: String,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    
    pub public_openssh: String,
    
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyIndex {
    pub keys: Vec<KeyEntry>,
}

impl KeyIndex {
    pub fn load(path: &Path) -> Result<Self, String> {
        audit::observe(
            match audit::observe(std::fs::read(path), "gui", "load", file!(), line!()) {
                Ok(b) => audit::observe(
                    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
                    "gui",
                    "load",
                    file!(),
                    line!(),
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
                Err(e) => audit::observe(
                    Err(format!("{}: {e}", path.display())),
                    "gui",
                    "load",
                    file!(),
                    line!(),
                ),
            },
            "gui",
            "load",
            file!(),
            line!(),
        )
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        if let Some(dir) = path.parent() {
            audit::observe(
                audit::observe(
                    std::fs::create_dir_all(dir).map_err(|e| err(&e)),
                    "gui",
                    "save",
                    file!(),
                    line!(),
                ),
                "gui",
                "save",
                file!(),
                line!(),
            )?;
        }
        let tmp = path.with_extension("tmp");
        audit::observe(
            audit::observe(
                std::fs::write(
                    &tmp,
                    audit::observe(
                        audit::observe(
                            serde_json::to_vec_pretty(self).map_err(|e| err(&e)),
                            "gui",
                            "save",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "save",
                        file!(),
                        line!(),
                    )?,
                )
                .map_err(|e| err(&e)),
                "gui",
                "save",
                file!(),
                line!(),
            ),
            "gui",
            "save",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                std::fs::rename(&tmp, path).map_err(|e| err(&e)),
                "gui",
                "save",
                file!(),
                line!(),
            ),
            "gui",
            "save",
            file!(),
            line!(),
        )
    }

    pub fn get(&self, id: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|k| k.id == id)
    }

    
    pub fn add(&mut self, entry: KeyEntry) -> Result<(), String> {
        if entry.name.trim().is_empty() {
            return audit::observe(
                Err("key name is empty".into()),
                "gui",
                "add",
                file!(),
                line!(),
            );
        }
        if self.keys.iter().any(|k| k.name == entry.name) {
            return audit::observe(
                Err(format!("a key named '{}' already exists", entry.name)),
                "gui",
                "add",
                file!(),
                line!(),
            );
        }
        if self.keys.iter().any(|k| k.id == entry.id) {
            return audit::observe(
                Err(format!("duplicate key id '{}'", entry.id)),
                "gui",
                "add",
                file!(),
                line!(),
            );
        }
        self.keys.push(entry);
        audit::observe(Ok(()), "gui", "add", file!(), line!())
    }

    
    pub fn rename(&mut self, id: &str, name: &str) -> Result<(), String> {
        if name.trim().is_empty() {
            return audit::observe(
                Err("key name is empty".into()),
                "gui",
                "rename",
                file!(),
                line!(),
            );
        }
        if self.keys.iter().any(|k| k.name == name && k.id != id) {
            return audit::observe(
                Err(format!("a key named '{name}' already exists")),
                "gui",
                "rename",
                file!(),
                line!(),
            );
        }
        let entry = audit::observe(
            self.keys
                .iter_mut()
                .find(|k| k.id == id)
                .ok_or("no such key"),
            "gui",
            "rename",
            file!(),
            line!(),
        )?;
        entry.name = name.to_string();
        audit::observe(Ok(()), "gui", "rename", file!(), line!())
    }

    pub fn remove(&mut self, id: &str) -> Option<KeyEntry> {
        let pos = audit::observe(
            self.keys.iter().position(|k| k.id == id),
            "gui",
            "remove",
            file!(),
            line!(),
        )?;
        Some(self.keys.remove(pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, name: &str) -> KeyEntry {
        KeyEntry {
            id: id.into(),
            name: name.into(),
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:x".into(),
            public_openssh: "ssh-ed25519 AAAA".into(),
            comment: String::new(),
        }
    }

    #[test]
    fn add_rejects_duplicates_and_empty_names() {
        let mut ix = KeyIndex::default();
        ix.add(entry("k1", "work")).expect("add");
        assert!(ix.add(entry("k2", "work")).is_err());
        assert!(ix.add(entry("k1", "other")).is_err());
        assert!(ix.add(entry("k3", " ")).is_err());
        assert_eq!(ix.keys.len(), 1);
        ix.add(entry("k2", "home")).expect("add");
        assert!(
            ix.rename("k2", "work").is_err(),
            "rename keeps names unique"
        );
        assert!(ix.rename("k2", "").is_err());
        ix.rename("k2", "laptop").expect("rename");
        ix.rename("k2", "laptop").expect("same name is fine");
        assert!(ix.rename("k9", "x").is_err());
        ix.remove("k2");
        assert_eq!(ix.remove("k1").map(|k| k.name), Some("work".into()));
        assert!(ix.remove("k1").is_none());
    }

    #[test]
    fn persists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("keys.json");
        assert_eq!(KeyIndex::load(&path).expect("missing"), KeyIndex::default());
        let mut ix = KeyIndex::default();
        ix.add(entry("k1", "work")).expect("add");
        ix.save(&path).expect("save");
        assert_eq!(KeyIndex::load(&path).expect("load"), ix);
        assert_eq!(ix.get("k1").map(|k| k.name.as_str()), Some("work"));
    }
}

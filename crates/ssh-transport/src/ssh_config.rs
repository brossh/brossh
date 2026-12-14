use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::auth::Credentials;
use crate::client::ConnectOptions;

pub const DEFAULT_PORT: u16 = 22;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostEntry {
    pub host_name: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<PathBuf>,
}

pub fn default_path() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".ssh").join("config"))
}

pub fn lookup(path: &Path, host: &str) -> Option<HostEntry> {
    let text = std::fs::read_to_string(path).ok()?;
    parse(&text, host)
}

pub fn parse(text: &str, host: &str) -> Option<HostEntry> {
    match russh_config::parse(text, host) {
        Ok(c) => {
            let h = c.host_config;
            Some(HostEntry {
                host_name: h.hostname.map(|n| n.replace("%h", host)),
                user: h.user,
                port: h.port,
                identity_files: h.identity_file.unwrap_or_default(),
            })
        }
        Err(e) => {
            log::warn!("ignoring ssh config: {e:?}");
            None
        }
    }
}

impl HostEntry {

    pub fn apply(self, o: &mut ConnectOptions) {
        if let Some(h) = self.host_name {
            o.host = h;
        }
        if o.user.is_empty() {
            if let Some(u) = self.user {
                o.user = u;
            }
        }
        if matches!(o.port, 0 | DEFAULT_PORT) {
            o.port = self.port.unwrap_or(DEFAULT_PORT);
        }
        if o.identity_files.is_empty() {
            o.identity_files = self.identity_files;
        }
    }
}

pub fn identity_credentials(paths: &[PathBuf]) -> Option<Credentials> {
    paths.iter().find_map(|p| {
        let pem = Zeroizing::new(std::fs::read_to_string(p).ok()?);
        russh::keys::decode_secret_key(&pem, None).ok()?;
        Some(Credentials::public_key(pem.as_bytes(), None))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "\
Host myserver
    HostName real.example.com
    User alice
    Port 2222
    IdentityFile /tmp/brossh-test-id

Host *.internal
    User ops
";

    #[test]
    fn alias_resolves_to_its_target() {
        let e = parse(CONFIG, "myserver").expect("entry");
        assert_eq!(e.host_name.as_deref(), Some("real.example.com"));
        assert_eq!(e.user.as_deref(), Some("alice"));
        assert_eq!(e.port, Some(2222));
        assert_eq!(e.identity_files, vec![PathBuf::from("/tmp/brossh-test-id")]);
    }

    #[test]
    fn config_fills_only_unspecified_fields() {
        let mut o = ConnectOptions::new("myserver", 22, "");
        parse(CONFIG, "myserver").expect("entry").apply(&mut o);
        assert_eq!(
            (o.host.as_str(), o.port, o.user.as_str()),
            ("real.example.com", 2222, "alice")
        );
        assert_eq!(o.identity_files.len(), 1);

        let mut o = ConnectOptions::new("myserver", 2200, "bob");
        o.identity_files = vec![PathBuf::from("/explicit")];
        parse(CONFIG, "myserver").expect("entry").apply(&mut o);
        assert_eq!(
            (o.host.as_str(), o.port, o.user.as_str()),
            ("real.example.com", 2200, "bob")
        );
        assert_eq!(o.identity_files, vec![PathBuf::from("/explicit")]);
    }

    #[test]
    fn unmatched_host_is_left_alone() {
        let mut o = ConnectOptions::new("db.internal", 0, "");
        parse(CONFIG, "db.internal").expect("entry").apply(&mut o);
        assert_eq!(
            (o.host.as_str(), o.port, o.user.as_str()),
            ("db.internal", 22, "ops")
        );

        let mut o = ConnectOptions::new("other", 22, "u");
        parse(CONFIG, "other").expect("entry").apply(&mut o);
        assert_eq!((o.host.as_str(), o.port, o.user.as_str()), ("other", 22, "u"));
    }

    #[test]
    fn missing_identity_files_yield_no_credentials() {
        assert!(identity_credentials(&[PathBuf::from("/nonexistent/brossh-id")]).is_none());
    }
}

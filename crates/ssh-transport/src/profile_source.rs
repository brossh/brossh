





use std::collections::BTreeMap;

use vault_core::{AuthMethod, Profile, SecretBytes, Vault};

use crate::auth::Credentials;
use crate::client::ConnectOptions;
use crate::error::{Result, TransportError};

pub trait ProfileSource {
    
    fn profile(&self, name: &str) -> Result<Profile>;
    
    fn secret(&self, id: &str) -> Result<SecretBytes>;
}

impl ProfileSource for Vault {
    fn profile(&self, name: &str) -> Result<Profile> {
        audit::observe(
            self.get_profile(name)
                .map_err(|e| TransportError::Profile(format!("'{name}': {e}"))),
            "connection",
            "profile",
            file!(),
            line!(),
        )
    }

    fn secret(&self, id: &str) -> Result<SecretBytes> {
        audit::observe(
            self.get_secret(id)
                .map(|r| r.payload)
                .map_err(|e| TransportError::Profile(format!("secret '{id}': {e}"))),
            "connection",
            "secret",
            file!(),
            line!(),
        )
    }
}


#[derive(Debug, Default, Clone)]
pub struct MemoryProfiles {
    pub profiles: BTreeMap<String, Profile>,
    pub secrets: BTreeMap<String, SecretBytes>,
}

impl ProfileSource for MemoryProfiles {
    fn profile(&self, name: &str) -> Result<Profile> {
        self.profiles
            .get(name)
            .cloned()
            .ok_or_else(|| TransportError::Profile(format!("no profile named '{name}'")))
    }

    fn secret(&self, id: &str) -> Result<SecretBytes> {
        self.secrets
            .get(id)
            .cloned()
            .ok_or_else(|| TransportError::Profile(format!("no secret with id '{id}'")))
    }
}


pub fn resolve(source: &dyn ProfileSource, name: &str) -> Result<(ConnectOptions, Credentials)> {
    let profile = audit::observe(
        source.profile(name),
        "connection",
        "resolve",
        file!(),
        line!(),
    )?;
    let secret = match &profile.secret_id {
        
        
        Some(id)
            if matches!(
                profile.auth_method,
                AuthMethod::Password | AuthMethod::KeyboardInteractive
            ) =>
        {
            source.secret(id).ok()
        }
        Some(id) => Some(audit::observe(
            source.secret(id),
            "connection",
            "resolve",
            file!(),
            line!(),
        )?),
        None => None,
    };
    let creds = audit::observe(
        Credentials::from_profile(&profile.auth_method, secret.as_ref()),
        "connection",
        "resolve",
        file!(),
        line!(),
    )?;
    let creds = match (creds, profile.certificate.as_deref().filter(|cert| !cert.trim().is_empty())) {
        (Credentials::PublicKey { private_key, passphrase }, Some(cert)) => Credentials::PublicKeyCertificate {
            private_key, cert: cert.trim().to_string(), passphrase,
        },
        (creds, _) => creds,
    };
    Ok((ConnectOptions::from_profile(&profile), creds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::TerminalPreferences;
    use zeroize::Zeroizing;

    fn profile(secret: Option<&str>) -> Profile {
        Profile {
            certificate: None,
            name: "web".into(),
            host: "web.example".into(),
            port: 2200,
            user: "deploy".into(),
            auth_method: AuthMethod::Password,
            secret_id: secret.map(String::from),
            forwarding: vec![],
            terminal: TerminalPreferences::default(),
        }
    }

    #[test]
    fn resolve_builds_options_and_credentials() {
        let mut src = MemoryProfiles::default();
        src.profiles.insert("web".into(), profile(Some("s1")));
        src.secrets
            .insert("s1".into(), SecretBytes(Zeroizing::new(b"pw".to_vec())));
        let (opts, creds) = resolve(&src, "web").expect("resolve");
        assert_eq!(opts.host, "web.example");
        assert_eq!(opts.port, 2200);
        assert_eq!(opts.user, "deploy");
        assert!(matches!(creds, Credentials::Password(p) if p.as_str() == "pw"));
    }

    #[test]
    fn resolve_uses_certificate_for_public_key() {
        let mut src = MemoryProfiles::default();
        let mut keyed = profile(Some("key"));
        keyed.auth_method = AuthMethod::PublicKey;
        keyed.certificate = Some("certificate line".into());
        src.profiles.insert("web".into(), keyed);
        src.secrets.insert("key".into(), SecretBytes(Zeroizing::new(b"private key".to_vec())));
        assert!(matches!(resolve(&src, "web"), Ok((_, Credentials::PublicKeyCertificate { private_key, cert, passphrase: None })) if private_key.as_slice() == b"private key" && cert == "certificate line"));
        src.profiles.get_mut("web").unwrap().certificate = Some("  ".into());
        assert!(matches!(resolve(&src, "web"), Ok((_, Credentials::PublicKey { .. }))));
    }

    #[test]
    fn resolve_reports_missing_profile_and_secret() {
        let mut src = MemoryProfiles::default();
        assert!(matches!(
            resolve(&src, "nope"),
            Err(TransportError::Profile(_))
        ));
        let mut keyed = profile(Some("missing"));
        keyed.auth_method = AuthMethod::PublicKey;
        src.profiles.insert("web".into(), keyed);
        assert!(matches!(
            resolve(&src, "web"),
            Err(TransportError::Profile(_))
        ));
        
        src.profiles.insert("web".into(), profile(Some("missing")));
        assert!(matches!(
            resolve(&src, "web"),
            Ok((
                _,
                Credentials::Interactive {
                    keyboard_interactive: false
                }
            ))
        ));
    }

    #[test]
    fn vault_is_a_profile_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = Vault::create(dir.path().join("vault.db"), b"master").expect("vault");
        vault
            .put_secret("s1", "web password", b"pw")
            .expect("secret");
        vault.put_profile(&profile(Some("s1"))).expect("profile");
        let (opts, creds) = resolve(&vault, "web").expect("resolve");
        assert_eq!(opts.port, 2200);
        assert!(matches!(creds, Credentials::Password(p) if p.as_str() == "pw"));
        assert!(matches!(
            vault.profile("other"),
            Err(TransportError::Profile(_))
        ));
    }
}

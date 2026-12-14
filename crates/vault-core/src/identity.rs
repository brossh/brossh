
use crate::{AuthMethod, Profile};
use serde::{Deserialize, Serialize};



pub fn valid_profile_host(raw: &str) -> bool {
    let parts: Vec<_> = raw.trim().split('.').collect();
    if parts.len() == 4
        && parts
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return parts.iter().all(|s| s.parse::<u8>().is_ok());
    }
    true
}




pub fn canonical_host(raw: &str) -> String {
    let lowered = raw.trim().to_lowercase();
    let host = lowered
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<std::net::Ipv6Addr>().is_ok())
        .unwrap_or(&lowered);
    let octets: Vec<_> = host.split('.').collect();
    if octets.len() == 4
        && octets
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        let parsed: Option<Vec<u8>> = octets.iter().map(|s| s.parse().ok()).collect();
        if let Some(parts) = parsed {
            return std::net::Ipv4Addr::new(parts[0], parts[1], parts[2], parts[3]).to_string();
        }
    }
    if let Ok(address) = host.parse::<std::net::Ipv6Addr>() {
        return address.to_string();
    }
    
    
    if !host.contains(':') && host.ends_with('.') && host.len() > 1 {
        return host[..host.len() - 1].to_string();
    }
    host.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProfileIdentity {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth_method: AuthMethod,
    pub key_id: Option<String>,
}

impl Profile {
    pub fn identity_key(&self) -> ProfileIdentity {
        ProfileIdentity {
            host: canonical_host(&self.host),
            port: self.port,
            user: self.user.clone(),
            auth_method: self.auth_method.clone(),
            key_id: (self.auth_method == AuthMethod::PublicKey)
                .then(|| self.secret_id.clone())
                .flatten(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_hosts_are_syntactic_and_decimal() {
        for (raw, expected) in [
            (" 127.0.0.01 ", "127.0.0.1"),
            ("001.002.003.004", "1.2.3.4"),
            ("[0:0:0:0:0:0:0:1]", "::1"),
            ("::1", "::1"),
            (" EXAMPLE.COM. ", "example.com"),
            ("LOCALHOST", "localhost"),
            ("256.0.0.1", "256.0.0.1"),
            ("bad:HOST", "bad:host"),
        ] {
            assert_eq!(canonical_host(raw), expected);
        }
        assert_ne!(canonical_host("localhost"), canonical_host("127.0.0.1"));
        assert!(!valid_profile_host("256.0.0.1"));
        assert!(valid_profile_host("127.0.0.01"));
        assert_eq!(canonical_host("[unparseable]"), "[unparseable]");
    }
    #[test]
    fn identity_ignores_names_password_ids_and_host_spelling_only() {
        let mut a = Profile {
            certificate: None,
            name: "a".into(),
            host: "127.0.0.01".into(),
            port: 22022,
            user: "vsshtest".into(),
            auth_method: AuthMethod::Password,
            secret_id: Some("password:a".into()),
            forwarding: vec![],
            terminal: Default::default(),
        };
        let mut b = a.clone();
        b.name = "b".into();
        b.host = "127.0.0.1".into();
        b.secret_id = Some("password:b".into());
        assert_eq!(a.identity_key(), b.identity_key());
        b.port += 1;
        assert_ne!(a.identity_key(), b.identity_key());
        b.port -= 1;
        b.user = "other".into();
        assert_ne!(a.identity_key(), b.identity_key());
        b.user = a.user.clone();
        a.auth_method = AuthMethod::PublicKey;
        b.auth_method = AuthMethod::PublicKey;
        assert_ne!(a.identity_key(), b.identity_key());
    }
}

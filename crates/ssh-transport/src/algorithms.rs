





use std::borrow::Cow;
use std::str::FromStr;

use russh::keys::Algorithm;
use russh::{cipher, compression, kex, mac, Preferred};


#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SshAlgorithms {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub cipher: Vec<String>,
    pub mac: Vec<String>,
    pub compression: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmRow {
    Kex,
    HostKey,
    Cipher,
    Mac,
    Compression,
}

impl Default for SshAlgorithms {
    
    fn default() -> Self {
        let d = Preferred::DEFAULT;
        let extension = |n: &str| n.starts_with("ext-info-") || n.starts_with("kex-strict-");
        Self {
            kex: d
                .kex
                .iter()
                .map(|n| n.as_ref().to_string())
                .filter(|n| !extension(n))
                .collect(),
            host_key: d.key.iter().map(|a| a.to_string()).collect(),
            cipher: d.cipher.iter().map(|n| n.as_ref().to_string()).collect(),
            mac: d.mac.iter().map(|n| n.as_ref().to_string()).collect(),
            compression: d
                .compression
                .iter()
                .map(|n| n.as_ref().to_string())
                .collect(),
        }
    }
}


pub fn parse_list(text: &str) -> Vec<String> {
    text.split([',', '\n', ' ', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}



pub fn supported(row: AlgorithmRow) -> Vec<String> {
    fn names<N: AsRef<str>>(all: &[&N], allow_none: bool) -> Vec<String> {
        all.iter()
            .map(|n| n.as_ref().to_string())
            .filter(|n| allow_none || !matches!(n.as_str(), "none" | "clear"))
            .collect()
    }
    match row {
        AlgorithmRow::Kex => names(kex::ALL_KEX_ALGORITHMS, false),
        AlgorithmRow::HostKey => Preferred::DEFAULT
            .key
            .iter()
            .map(|a| a.to_string())
            .collect(),
        AlgorithmRow::Cipher => names(cipher::ALL_CIPHERS, false),
        AlgorithmRow::Mac => names(mac::ALL_MAC_ALGORITHMS, false),
        AlgorithmRow::Compression => names(compression::ALL_COMPRESSION_ALGORITHMS, true),
    }
}

fn pick<N: Copy + AsRef<str>>(
    row: &str,
    wanted: &[String],
    all: &[&N],
    allow_none: bool,
) -> Result<Vec<N>, String> {
    if wanted.is_empty() {
        return audit::observe(
            Err(format!("{row}: the list is empty")),
            "connection",
            "pick",
            file!(),
            line!(),
        );
    }
    wanted
        .iter()
        .map(|w| {
            all.iter()
                .find(|n| {
                    n.as_ref() == w && (allow_none || !matches!(w.as_str(), "none" | "clear"))
                })
                .map(|n| **n)
                .ok_or_else(|| format!("{row}: '{w}' is not supported by this client"))
        })
        .collect()
}

impl SshAlgorithms {
    
    pub fn to_preferred(&self) -> Result<Preferred, String> {
        let mut kex = audit::observe(
            pick("Key exchange", &self.kex, kex::ALL_KEX_ALGORITHMS, false),
            "connection",
            "to_preferred",
            file!(),
            line!(),
        )?;
        
        
        kex.extend([
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]);
        let key = audit::observe(
            self.host_key
                .iter()
                .map(|n| {
                    Algorithm::from_str(n)
                        .ok()
                        .filter(|a| Preferred::DEFAULT.key.contains(a))
                        .ok_or_else(|| format!("Host key: '{n}' is not supported by this client"))
                })
                .collect::<Result<Vec<_>, _>>(),
            "connection",
            "to_preferred",
            file!(),
            line!(),
        )?;
        if key.is_empty() {
            return audit::observe(
                Err("Host key: the list is empty".into()),
                "connection",
                "to_preferred",
                file!(),
                line!(),
            );
        }
        Ok(Preferred {
            kex: Cow::Owned(kex),
            key: Cow::Owned(key),
            host_key_certificates: Cow::Borrowed(&[]),
            cipher: Cow::Owned(audit::observe(
                pick("Encryption", &self.cipher, cipher::ALL_CIPHERS, false),
                "connection",
                "to_preferred",
                file!(),
                line!(),
            )?),
            mac: Cow::Owned(audit::observe(
                pick("Data integrity", &self.mac, mac::ALL_MAC_ALGORITHMS, false),
                "connection",
                "to_preferred",
                file!(),
                line!(),
            )?),
            compression: Cow::Owned(audit::observe(
                pick(
                    "Compression",
                    &self.compression,
                    compression::ALL_COMPRESSION_ALGORITHMS,
                    true,
                ),
                "connection",
                "to_preferred",
                file!(),
                line!(),
            )?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip_and_vendor_only_names_are_refused() {
        let d = SshAlgorithms::default();
        assert!(
            d.kex.contains(&"curve25519-sha256".to_string()),
            "{:?}",
            d.kex
        );
        assert!(!d.kex.iter().any(|n| n.starts_with("ext-info")));
        assert!(
            d.cipher.contains(&"aes256-gcm@openssh.com".to_string()),
            "{:?}",
            d.cipher
        );
        let p = d.to_preferred().expect("defaults are valid");
        assert!(p
            .kex
            .iter()
            .any(|n| n.as_ref() == "kex-strict-c-v00@openssh.com"));
        let mut bad = d.clone();
        bad.kex = parse_list("mlkem1024nistp384-sha384, curve25519-sha256");
        assert!(bad
            .to_preferred()
            .unwrap_err()
            .contains("mlkem1024nistp384-sha384"));
        let mut bad = d.clone();
        bad.cipher = parse_list("none");
        assert!(
            bad.to_preferred().is_err(),
            "an unencrypted cipher is never accepted"
        );
        let mut bad = d.clone();
        bad.mac.clear();
        assert!(bad.to_preferred().unwrap_err().contains("empty"));
        let mut ok = d;
        ok.compression = parse_list("none, zlib@openssh.com");
        ok.to_preferred().expect("compression none is allowed");
        assert_eq!(parse_list("a,b\n c  d"), ["a", "b", "c", "d"]);
    }
}

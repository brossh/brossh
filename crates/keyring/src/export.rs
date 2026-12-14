use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding};
use ssh_key::{public::KeyData, PublicKey};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicFormat {
    OpenSsh,
    Rfc4716,
    Pem,
}
pub fn export_public(key: &PublicKey, format: PublicFormat) -> Result<String> {
    match format {
        PublicFormat::OpenSsh => Ok(audit::observe(
            key.to_openssh(),
            "keys",
            "export_public",
            file!(),
            line!(),
        )?),
        PublicFormat::Rfc4716 => {
            let text = STANDARD.encode(audit::observe(
                key.to_bytes(),
                "keys",
                "export_public",
                file!(),
                line!(),
            )?);
            let mut out = String::from("---- BEGIN SSH2 PUBLIC KEY ----\n");
            for line in text.as_bytes().chunks(70) {
                out.push_str(audit::observe(
                    audit::observe(
                        std::str::from_utf8(line).map_err(|_| Error::Encoding),
                        "keys",
                        "export_public",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "export_public",
                    file!(),
                    line!(),
                )?);
                out.push('\n');
            }
            out.push_str("---- END SSH2 PUBLIC KEY ----\n");
            Ok(out)
        }
        PublicFormat::Pem => match key.key_data() {
            KeyData::Rsa(k) => audit::observe(
                audit::observe(
                    audit::observe(
                        rsa::RsaPublicKey::try_from(k).map_err(|_| Error::Encoding),
                        "keys",
                        "export_public",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "export_public",
                    file!(),
                    line!(),
                )?
                .to_public_key_pem(LineEnding::LF)
                .map_err(|_| Error::Encoding),
                "keys",
                "export_public",
                file!(),
                line!(),
            ),
            KeyData::Ed25519(k) => audit::observe(
                audit::observe(
                    audit::observe(
                        ed25519_dalek::VerifyingKey::try_from(k).map_err(|_| Error::Encoding),
                        "keys",
                        "export_public",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "export_public",
                    file!(),
                    line!(),
                )?
                .to_public_key_pem(LineEnding::LF)
                .map_err(|_| Error::Encoding),
                "keys",
                "export_public",
                file!(),
                line!(),
            ),
            KeyData::Ecdsa(k) => audit::observe(
                audit::observe(
                    audit::observe(
                        p256::ecdsa::VerifyingKey::try_from(k).map_err(|_| Error::Encoding),
                        "keys",
                        "export_public",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "export_public",
                    file!(),
                    line!(),
                )?
                .to_public_key_pem(LineEnding::LF)
                .map_err(|_| Error::Encoding),
                "keys",
                "export_public",
                file!(),
                line!(),
            ),
            _ => audit::observe(
                Err(Error::Encoding),
                "keys",
                "export_public",
                file!(),
                line!(),
            ),
        },
    }
}


pub fn import_public(text: &str, format: PublicFormat) -> Result<PublicKey> {
    let key = match format {
        PublicFormat::OpenSsh => {
            return Ok(audit::observe(
                PublicKey::from_openssh(text),
                "keys",
                "import_public",
                file!(),
                line!(),
            )?)
        }
        PublicFormat::Rfc4716 => {
            let mut lines = text.trim().lines();
            if lines.next() != Some("---- BEGIN SSH2 PUBLIC KEY ----") {
                return audit::observe(
                    Err(Error::Encoding),
                    "keys",
                    "import_public",
                    file!(),
                    line!(),
                );
            }
            let mut encoded = String::new();
            let mut ended = false;
            let mut continuation = false;
            for line in lines {
                if ended {
                    return audit::observe(
                        Err(Error::Encoding),
                        "keys",
                        "import_public",
                        file!(),
                        line!(),
                    );
                }
                if line == "---- END SSH2 PUBLIC KEY ----" {
                    ended = true;
                    continue;
                }
                if encoded.is_empty() && (continuation || line.contains(':')) {
                    continuation = line.ends_with('\\');
                    continue;
                }
                encoded.push_str(line);
            }
            if !ended || continuation {
                return audit::observe(
                    Err(Error::Encoding),
                    "keys",
                    "import_public",
                    file!(),
                    line!(),
                );
            }
            return Ok(audit::observe(
                PublicKey::from_bytes(&audit::observe(
                    audit::observe(
                        STANDARD.decode(encoded).map_err(|_| Error::Encoding),
                        "keys",
                        "import_public",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "import_public",
                    file!(),
                    line!(),
                )?),
                "keys",
                "import_public",
                file!(),
                line!(),
            )?);
        }
        PublicFormat::Pem => {
            if let Ok(k) = rsa::RsaPublicKey::from_public_key_pem(text) {
                KeyData::Rsa(audit::observe(
                    audit::observe(
                        (&k).try_into().map_err(|_| Error::Encoding),
                        "keys",
                        "import_public",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "import_public",
                    file!(),
                    line!(),
                )?)
            } else if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_pem(text) {
                KeyData::Ed25519(k.into())
            } else if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_pem(text) {
                KeyData::Ecdsa(k.into())
            } else {
                return audit::observe(
                    Err(Error::Encoding),
                    "keys",
                    "import_public",
                    file!(),
                    line!(),
                );
            }
        }
    };
    Ok(audit::observe(
        PublicKey::from_bytes(&audit::observe(
            PublicKey::new(key, "").to_bytes(),
            "keys",
            "import_public",
            file!(),
            line!(),
        )?),
        "keys",
        "import_public",
        file!(),
        line!(),
    )?)
}

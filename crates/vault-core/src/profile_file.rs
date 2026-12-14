























use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

use crate::api::{Error, Profile, ProfilePreferences, Result};


pub const PROFILE_FILE_MAGIC: &[u8; 8] = b"VSSHPF\0\0";
pub const PROFILE_FILE_FORMAT: u16 = 1;



pub const PROFILE_FILE_ARGON: (u32, u32, u32) = (19456, 2, 1);

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

const HEADER_LEN: usize = 8 + 2 + 12 + SALT_LEN + NONCE_LEN;

const PAYLOAD_LIMIT: usize = 4 * 1024 * 1024;
const PASSWORD_CHECK: &str = "brossh-profile-file";







#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PortableProfile {
    pub origin: String,
    pub profile: Profile,
    pub preferences: ProfilePreferences,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<PortableKey>,
}







#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableKey {
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub public_line: String,
    #[serde(default)]
    pub passphrase_protected: bool,
}

impl std::fmt::Debug for PortableKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableKey")
            .field("name", &self.name)
            .field("text", &"<redacted>")
            .field("public_line", &self.public_line)
            .field("passphrase_protected", &self.passphrase_protected)
            .finish()
    }
}

impl std::fmt::Debug for PortableProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableProfile")
            .field("origin", &self.origin)
            .field("profile", &self.profile)
            .field("preferences", &self.preferences)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "rdp_password",
                &self.rdp_password.as_ref().map(|_| "<redacted>"),
            )
            .field("client_key", &self.client_key)
            .finish()
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileFileHeader {
    pub format: u16,
    pub argon_memory: u32,
    pub argon_time: u32,
    pub argon_lanes: u32,
}


pub struct ProfileFile {
    payload: PortableProfile,
}

impl ProfileFile {
    pub fn new(payload: PortableProfile) -> Self {
        Self { payload }
    }

    pub fn payload(&self) -> &PortableProfile {
        &self.payload
    }

    
    
    pub fn suggested_file_name(profile_name: &str, host: &str) -> String {
        let base: String = profile_name
            .chars()
            .map(|c| match c {
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
                c if c.is_control() => '_',
                c => c,
            })
            .collect();
        let base = base.trim().trim_matches('.').to_string();
        let base = if base.is_empty() {
            let host: String = host
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .collect();
            if host.is_empty() {
                "profile".to_string()
            } else {
                host
            }
        } else {
            base
        };
        format!("{base}.vssh")
    }

    
    pub fn seal(&self, password: &str) -> Result<Vec<u8>> {
        if password.is_empty() {
            return audit::observe(Err(Error::InvalidData), "profile", "seal", file!(), line!());
        }
        let settings = PROFILE_FILE_ARGON;
        let mut salt = [0u8; SALT_LEN];
        crate::fill_random(&mut SysRng, &mut salt)?;
        let key = audit::observe(
            profile_key(password, &salt, settings),
            "profile",
            "seal",
            file!(),
            line!(),
        )?;
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(PROFILE_FILE_MAGIC);
        header.extend_from_slice(&PROFILE_FILE_FORMAT.to_le_bytes());
        header.extend_from_slice(&settings.0.to_le_bytes());
        header.extend_from_slice(&settings.1.to_le_bytes());
        header.extend_from_slice(&settings.2.to_le_bytes());
        header.extend_from_slice(&salt);
        let mut nonce = [0u8; NONCE_LEN];
        crate::fill_random(&mut SysRng, &mut nonce)?;
        header.extend_from_slice(&nonce);

        let mut plain = Zeroizing::new(audit::observe(
            audit::observe(
                serde_json::to_vec(&self.payload).map_err(|_| Error::InvalidData),
                "profile",
                "seal",
                file!(),
                line!(),
            ),
            "profile",
            "seal",
            file!(),
            line!(),
        )?);
        plain.extend_from_slice(PASSWORD_CHECK.as_bytes());
        let cipher = Aes256Gcm::new((&*key).into());
        let sealed = audit::observe(
            audit::observe(
                cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: plain.as_ref(),
                            aad: &header,
                        },
                    )
                    .map_err(|_| Error::InvalidData),
                "profile",
                "seal",
                file!(),
                line!(),
            ),
            "profile",
            "seal",
            file!(),
            line!(),
        )?;
        let mut out = header;
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    
    
    pub fn write(&self, path: &Path, password: &str) -> Result<()> {
        let bytes = audit::observe(self.seal(password), "profile", "write", file!(), line!())?;
        write_file_atomic(path, &bytes)
    }

    
    pub fn read_header(path: &Path) -> Result<ProfileFileHeader> {
        use std::io::Read;
        let mut bytes = [0u8; HEADER_LEN];
        audit::observe(
            audit::observe(
                std::fs::File::open(path),
                "profile",
                "read_header",
                file!(),
                line!(),
            )?
            .read_exact(&mut bytes),
            "profile",
            "read_header",
            file!(),
            line!(),
        )?;
        header_of(&bytes)
    }

    
    pub fn open(path: &Path, password: &str) -> Result<PortableProfile> {
        let bytes = audit::observe(std::fs::read(path), "profile", "open", file!(), line!())?;
        Self::unseal(&bytes, password)
    }

    pub fn unseal(bytes: &[u8], password: &str) -> Result<PortableProfile> {
        let header = audit::observe(header_of(bytes), "profile", "unseal", file!(), line!())?;
        if bytes.len() > HEADER_LEN + PAYLOAD_LIMIT + PASSWORD_CHECK.len() {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "unseal",
                file!(),
                line!(),
            );
        }
        
        const SALT_AT: usize = 22;
        let salt = &bytes[SALT_AT..SALT_AT + SALT_LEN];
        let nonce = &bytes[SALT_AT + SALT_LEN..HEADER_LEN];
        let key = audit::observe(
            profile_key(
                password,
                salt,
                (header.argon_memory, header.argon_time, header.argon_lanes),
            ),
            "profile",
            "unseal",
            file!(),
            line!(),
        )?;
        let cipher = Aes256Gcm::new((&*key).into());
        let clear = Zeroizing::new(audit::observe(
            audit::observe(
                cipher
                    .decrypt(
                        Nonce::from_slice(nonce),
                        Payload {
                            msg: &bytes[HEADER_LEN..],
                            aad: &bytes[..HEADER_LEN],
                        },
                    )
                    .map_err(|_| Error::Authentication),
                "profile",
                "unseal",
                file!(),
                line!(),
            ),
            "profile",
            "unseal",
            file!(),
            line!(),
        )?);
        let split = audit::observe(
            clear
                .len()
                .checked_sub(PASSWORD_CHECK.len())
                .ok_or(Error::Authentication),
            "profile",
            "unseal",
            file!(),
            line!(),
        )?;
        if &clear[split..] != PASSWORD_CHECK.as_bytes() {
            return audit::observe(
                Err(Error::Authentication),
                "profile",
                "unseal",
                file!(),
                line!(),
            );
        }
        let mut payload: PortableProfile = audit::observe(
            audit::observe(
                serde_json::from_slice(&clear[..split]).map_err(|_| Error::Authentication),
                "profile",
                "unseal",
                file!(),
                line!(),
            ),
            "profile",
            "unseal",
            file!(),
            line!(),
        )?;
        payload.preferences.terminal.clamp();
        if payload.profile.name.is_empty() {
            return audit::observe(
                Err(Error::InvalidData),
                "profile",
                "unseal",
                file!(),
                line!(),
            );
        }
        Ok(payload)
    }
}

fn header_of(bytes: &[u8]) -> Result<ProfileFileHeader> {
    if bytes.len() < HEADER_LEN {
        return audit::observe(
            Err(Error::InvalidData),
            "profile",
            "header_of",
            file!(),
            line!(),
        );
    }
    if &bytes[..8] != PROFILE_FILE_MAGIC {
        return audit::observe(
            Err(Error::InvalidData),
            "profile",
            "header_of",
            file!(),
            line!(),
        );
    }
    let format = u16::from_le_bytes(audit::observe(
        audit::observe(
            bytes[8..10].try_into().map_err(|_| Error::InvalidData),
            "profile",
            "header_of",
            file!(),
            line!(),
        ),
        "profile",
        "header_of",
        file!(),
        line!(),
    )?);
    if format != PROFILE_FILE_FORMAT {
        return audit::observe(
            Err(Error::SchemaVersion(format as u32)),
            "profile",
            "header_of",
            file!(),
            line!(),
        );
    }
    let number = |at: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(audit::observe(
            audit::observe(
                bytes[at..at + 4].try_into().map_err(|_| Error::InvalidData),
                "profile",
                "header_of",
                file!(),
                line!(),
            ),
            "profile",
            "header_of",
            file!(),
            line!(),
        )?))
    };
    
    let (argon_memory, argon_time, argon_lanes) = (
        audit::observe(number(10), "profile", "header_of", file!(), line!())?,
        audit::observe(number(14), "profile", "header_of", file!(), line!())?,
        audit::observe(number(18), "profile", "header_of", file!(), line!())?,
    );
    Ok(ProfileFileHeader {
        format,
        argon_memory,
        argon_time,
        argon_lanes,
    })
}

fn profile_key(
    password: &str,
    salt: &[u8],
    settings: (u32, u32, u32),
) -> Result<Zeroizing<[u8; 32]>> {
    if settings.0 > 1048576 || settings.1 > 20 || settings.2 > 16 {
        return audit::observe(
            Err(Error::InvalidData),
            "profile",
            "profile_key",
            file!(),
            line!(),
        );
    }
    let params = audit::observe(
        audit::observe(
            Params::new(settings.0, settings.1, settings.2, Some(32))
                .map_err(|_| Error::InvalidData),
            "profile",
            "profile_key",
            file!(),
            line!(),
        ),
        "profile",
        "profile_key",
        file!(),
        line!(),
    )?;
    let mut key = Zeroizing::new([0u8; 32]);
    audit::observe(
        audit::observe(
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password.as_bytes(), salt, key.as_mut())
                .map_err(|_| Error::InvalidData),
            "profile",
            "profile_key",
            file!(),
            line!(),
        ),
        "profile",
        "profile_key",
        file!(),
        line!(),
    )?;
    Ok(key)
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp = parent.join(format!(".vssh-{}-{stamp}", std::process::id()));
    let written = (|| -> std::io::Result<()> {
        let mut file = audit::observe(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp),
            "profile",
            "write_file_atomic",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.write_all(bytes),
            "profile",
            "write_file_atomic",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.sync_all(),
            "profile",
            "write_file_atomic",
            file!(),
            line!(),
        )?;
        std::fs::rename(&temp, path)
    })();
    if let Err(error) = audit::observe(written, "profile", "write_file_atomic", file!(), line!()) {
        let _ = std::fs::remove_file(&temp);
        return audit::observe(
            Err(Error::Io(error)),
            "profile",
            "write_file_atomic",
            file!(),
            line!(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;

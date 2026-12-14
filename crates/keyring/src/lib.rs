
mod agent;
mod agent_protocol;
mod export;
pub use agent::AgentServer;
pub use export::{export_public, import_public, PublicFormat};
use rand::{rngs::{StdRng, SysRng}, SeedableRng};
use ssh_key as ssh_key_ppk;
use signature::{SignatureEncoding, Signer};
use ssh_key::{
    private::RsaKeypair, Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig,
};
use std::{fmt, io::Write, path::Path};
use vault_core::Vault;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key operation failed")]
    Key(#[from] ssh_key::Error),
    #[error("vault operation failed")]
    Vault(#[from] vault_core::Error),
    #[error("file or socket operation failed")]
    Io(#[from] std::io::Error),
    #[error("invalid public key encoding")]
    Encoding,
    #[error("invalid agent request")]
    Protocol,
    #[error("RSA operation failed")]
    Rsa(#[from] rsa::errors::Error),
    #[error("signature operation failed")]
    Signature(#[from] signature::Error),
    #[error("PuTTY private key import failed")]
    Ppk(ssh_key_ppk::Error),
    #[error("PuTTY private key export failed: {0}")]
    PpkExport(String),
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
}

#[derive(Clone)]
pub struct Key {
    pub(crate) private: PrivateKey,
}
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key([REDACTED])")
    }
}
impl Key {
    
    
    
    pub fn import_ppk(ppk: &str, passphrase: Option<&str>) -> Result<Self> {
        let parsed = audit::observe(
            ssh_key_ppk::PrivateKey::from_ppk(ppk, passphrase.map(str::to_owned)).map_err(Error::Ppk),
            "keys",
            "import_ppk",
            file!(),
            line!(),
        )?;
        let openssh = audit::observe(
            parsed.to_openssh(LineEnding::LF),
            "keys",
            "import_ppk",
            file!(),
            line!(),
        )?;
        Ok(Self {
            private: audit::observe(
                PrivateKey::from_openssh(openssh.as_bytes()),
                "keys",
                "import_ppk",
                file!(),
                line!(),
            )?,
        })
    }

    
    
    pub fn import_openssh(text: &str, passphrase: Option<&[u8]>) -> Result<Self> {
        let private = audit::observe(
            PrivateKey::from_openssh(text.as_bytes()),
            "keys",
            "import_openssh",
            file!(),
            line!(),
        )?;
        let private = if private.is_encrypted() {
            audit::observe(
                private.decrypt(audit::observe(
                    passphrase.ok_or(Error::Encoding),
                    "keys",
                    "import_openssh",
                    file!(),
                    line!(),
                )?),
                "keys",
                "import_openssh",
                file!(),
                line!(),
            )?
        } else {
            private
        };
        Ok(Self { private })
    }

    pub fn generate(kind: KeyType, comment: &str) -> Result<Self> {
        let mut rng = StdRng::try_from_rng(&mut SysRng)
            .map_err(|error| std::io::Error::other(format!("OS random source failed: {error}")))?;
        let mut private = match kind {
            KeyType::Ed25519 => audit::observe(
                PrivateKey::random(&mut rng, Algorithm::Ed25519),
                "keys",
                "generate",
                file!(),
                line!(),
            )?,
            KeyType::EcdsaP256 => audit::observe(
                PrivateKey::random(
                    &mut rng,
                    Algorithm::Ecdsa {
                        curve: EcdsaCurve::NistP256,
                    },
                ),
                "keys",
                "generate",
                file!(),
                line!(),
            )?,
            KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => audit::observe(
                PrivateKey::new(
                    audit::observe(
                        RsaKeypair::random(
                            &mut rng,
                            match kind {
                                KeyType::Rsa2048 => 2048,
                                KeyType::Rsa3072 => 3072,
                                KeyType::Rsa4096 => 4096,
                                _ => unreachable!("matched RSA key types"),
                            },
                        ),
                        "keys",
                        "generate",
                        file!(),
                        line!(),
                    )?
                    .into(),
                    comment,
                ),
                "keys",
                "generate",
                file!(),
                line!(),
            )?,
        };
        private.set_comment(comment);
        Ok(Self { private })
    }
    pub fn public_key(&self) -> &PublicKey {
        self.private.public_key()
    }
    pub fn store(&self, vault: &mut Vault, id: &str, name: &str) -> Result<()> {
        let pem = audit::observe(
            self.private.to_openssh(LineEnding::LF),
            "keys",
            "store",
            file!(),
            line!(),
        )?;
        audit::observe(
            vault.put_secret(id, name, pem.as_bytes()),
            "keys",
            "store",
            file!(),
            line!(),
        )?;
        Ok(())
    }

    
    pub fn store_with_passphrase(
        &self,
        vault: &mut Vault,
        id: &str,
        name: &str,
        passphrase: &str,
    ) -> Result<()> {
        if passphrase.is_empty() {
            return audit::observe(
                Err(Error::Encoding),
                "keys",
                "store_with_passphrase",
                file!(),
                line!(),
            );
        }
        let encrypted = audit::observe(
            audit::observe(
                self.private.encrypt(&mut SysRng, passphrase.as_bytes()),
                "keys",
                "store_with_passphrase",
                file!(),
                line!(),
            )?
            .to_openssh(LineEnding::LF),
            "keys",
            "store_with_passphrase",
            file!(),
            line!(),
        )?;
        audit::observe(
            vault.put_secret(id, name, encrypted.as_bytes()),
            "keys",
            "store_with_passphrase",
            file!(),
            line!(),
        )?;
        Ok(())
    }

    pub fn load(vault: &Vault, id: &str) -> Result<Self> {
        Self::load_with_passphrase(vault, id, None)
    }

    
    pub fn load_with_passphrase(vault: &Vault, id: &str, passphrase: Option<&str>) -> Result<Self> {
        let secret = audit::observe(
            vault.get_secret(id),
            "keys",
            "load_with_passphrase",
            file!(),
            line!(),
        )?;
        let private = audit::observe(
            PrivateKey::from_openssh(secret.payload.0.as_slice()),
            "keys",
            "load_with_passphrase",
            file!(),
            line!(),
        )?;
        let private = if private.is_encrypted() {
            audit::observe(
                private.decrypt(
                    audit::observe(
                        passphrase.ok_or(Error::Encoding),
                        "keys",
                        "load_with_passphrase",
                        file!(),
                        line!(),
                    )?
                    .as_bytes(),
                ),
                "keys",
                "load_with_passphrase",
                file!(),
                line!(),
            )?
        } else {
            private
        };
        Ok(Self { private })
    }

    
    
    pub fn inspect_openssh(text: &str) -> Result<(PublicKey, bool)> {
        let key = audit::observe(
            PrivateKey::from_openssh(text.as_bytes()),
            "keys",
            "inspect_openssh",
            file!(),
            line!(),
        )?;
        Ok((key.public_key().clone(), key.is_encrypted()))
    }

    
    pub fn openssh_is_encrypted(text: &[u8]) -> Result<bool> {
        Ok(audit::observe(
            PrivateKey::from_openssh(text),
            "keys",
            "openssh_is_encrypted",
            file!(),
            line!(),
        )?
        .is_encrypted())
    }
    pub fn sign(&self, namespace: &str, message: &[u8]) -> Result<SshSig> {
        let data = audit::observe(
            SshSig::signed_data(namespace, HashAlg::Sha512, message),
            "keys",
            "sign",
            file!(),
            line!(),
        )?;
        let signature = audit::observe(
            self.sign_raw(&data, HashAlg::Sha512),
            "keys",
            "sign",
            file!(),
            line!(),
        )?;
        Ok(audit::observe(
            SshSig::new(
                self.public_key().key_data().clone(),
                namespace,
                HashAlg::Sha512,
                signature,
            ),
            "keys",
            "sign",
            file!(),
            line!(),
        )?)
    }
    pub(crate) fn sign_raw(&self, message: &[u8], hash: HashAlg) -> Result<ssh_key::Signature> {
        let Some(key) = self.private.key_data().rsa() else {
            return Ok(audit::observe(
                self.private.try_sign(message),
                "keys",
                "sign_raw",
                file!(),
                line!(),
            )?);
        };
        
        
        
        let rsa = rsa::RsaPrivateKey::try_from(key)?;
        let bytes = match hash {
            HashAlg::Sha256 => audit::observe(
                rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa).try_sign(message),
                "keys",
                "sign_raw",
                file!(),
                line!(),
            )?
            .to_vec(),
            HashAlg::Sha512 => audit::observe(
                rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa).try_sign(message),
                "keys",
                "sign_raw",
                file!(),
                line!(),
            )?
            .to_vec(),
            _ => return audit::observe(Err(Error::Protocol), "keys", "sign_raw", file!(), line!()),
        };
        Ok(audit::observe(
            ssh_key::Signature::new(Algorithm::Rsa { hash: Some(hash) }, bytes),
            "keys",
            "sign_raw",
            file!(),
            line!(),
        )?)
    }
    
    pub fn save_file(&self, path: impl AsRef<Path>, passphrase: &[u8]) -> Result<()> {
        if passphrase.is_empty() {
            return audit::observe(Err(Error::Encoding), "keys", "save_file", file!(), line!());
        }
        let encrypted = audit::observe(
            audit::observe(
                self.private.encrypt(&mut SysRng, passphrase),
                "keys",
                "save_file",
                file!(),
                line!(),
            )?
            .to_openssh(LineEnding::LF),
            "keys",
            "save_file",
            file!(),
            line!(),
        )?;
        publish_private_file(path.as_ref(), encrypted.as_bytes())
    }

    
    pub fn save_ppk_file(&self, path: impl AsRef<Path>, passphrase: &str) -> Result<()> {
        if passphrase.is_empty() {
            return audit::observe(
                Err(Error::Encoding),
                "keys",
                "save_ppk_file",
                file!(),
                line!(),
            );
        }
        let openssh = audit::observe(
            self.private.to_openssh(LineEnding::LF),
            "keys",
            "save_ppk_file",
            file!(),
            line!(),
        )?;
        let converted = audit::observe(
            audit::observe(
                ssh_key_ppk::PrivateKey::from_openssh(openssh.as_bytes())
                    .map_err(|error| Error::PpkExport(error.to_string())),
                "keys",
                "save_ppk_file",
                file!(),
                line!(),
            ),
            "keys",
            "save_ppk_file",
            file!(),
            line!(),
        )?;
        let ppk = audit::observe(
            audit::observe(
                rooste_keys::ppk::export(&converted, Some(passphrase))
                    .map_err(|error| Error::PpkExport(error.to_string())),
                "keys",
                "save_ppk_file",
                file!(),
                line!(),
            ),
            "keys",
            "save_ppk_file",
            file!(),
            line!(),
        )?;
        publish_private_file(path.as_ref(), ppk.as_bytes())
    }

    
    pub fn export_ppk(&self, passphrase: &str) -> Result<String> {
        if passphrase.is_empty() {
            return audit::observe(Err(Error::Encoding), "keys", "export_ppk", file!(), line!());
        }
        let openssh = audit::observe(
            self.private.to_openssh(LineEnding::LF),
            "keys",
            "export_ppk",
            file!(),
            line!(),
        )?;
        let converted = audit::observe(
            audit::observe(
                ssh_key_ppk::PrivateKey::from_openssh(openssh.as_bytes())
                    .map_err(|error| Error::PpkExport(error.to_string())),
                "keys",
                "export_ppk",
                file!(),
                line!(),
            ),
            "keys",
            "export_ppk",
            file!(),
            line!(),
        )?;
        audit::observe(
            rooste_keys::ppk::export(&converted, Some(passphrase))
                .map_err(|error| Error::PpkExport(error.to_string())),
            "keys",
            "export_ppk",
            file!(),
            line!(),
        )
    }

    pub fn load_file(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self> {
        let bytes = zeroize::Zeroizing::new(audit::observe(
            std::fs::read(path),
            "keys",
            "load_file",
            file!(),
            line!(),
        )?);
        let private = audit::observe(
            PrivateKey::from_openssh(bytes.as_slice()),
            "keys",
            "load_file",
            file!(),
            line!(),
        )?;
        if !private.is_encrypted() {
            return audit::observe(Err(Error::Encoding), "keys", "load_file", file!(), line!());
        }
        Ok(Self {
            private: audit::observe(
                private.decrypt(passphrase),
                "keys",
                "load_file",
                file!(),
                line!(),
            )?,
        })
    }
}


fn publish_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    
    
    
    
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = audit::observe(
        tempfile::Builder::new()
            .prefix(".brossh-key-")
            .tempfile_in(parent),
        "keys",
        "publish_private_file",
        file!(),
        line!(),
    )?;
    audit::observe(
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600)),
        "keys",
        "publish_private_file",
        file!(),
        line!(),
    )?;
    audit::observe(
        staged.write_all(contents),
        "keys",
        "publish_private_file",
        file!(),
        line!(),
    )?;
    audit::observe(
        staged.as_file().sync_all(),
        "keys",
        "publish_private_file",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            staged
                .persist_noclobber(path)
                .map_err(|error| Error::Io(error.error)),
            "keys",
            "publish_private_file",
            file!(),
            line!(),
        ),
        "keys",
        "publish_private_file",
        file!(),
        line!(),
    )?;
    Ok(())
}
#[cfg(test)]
mod tests;

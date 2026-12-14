use crate::{Error, Key, Result};
use crate::agent_protocol::{Identity, PublicCredential, Request, Response};
use ssh_encoding::Encode;
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use std::{
    future::Future,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Mutex,
    task::JoinSet,
};
use zeroize::Zeroizing;
const MAX_FRAME: usize = 1024 * 1024;
const MAX_KEYS: usize = 256;

fn identity_len(private: &PrivateKey) -> Result<usize> {
    let public = private.public_key();
    let key_len = public
        .key_data()
        .encoded_len_prefixed()
        .map_err(|_| Error::Protocol)?;
    let comment_len = std::str::from_utf8(public.comment().as_bytes())
        .map_err(|_| Error::Protocol)?
        .len();
    let private_len = private
        .key_data()
        .encoded_len()
        .map_err(|_| Error::Protocol)?;
    key_len
        .checked_add(private_len)
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(comment_len))
        .ok_or(Error::Protocol)
}

fn identities_len(keys: &[Key]) -> Result<usize> {
    keys.iter().try_fold(5usize, |len, key| {
        len.checked_add(identity_len(&key.private)?)
            .filter(|n| *n <= MAX_FRAME)
            .ok_or(Error::Protocol)
    })
}

pub struct AgentServer {
    listener: std::os::unix::net::UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    keys: Arc<Mutex<Vec<Key>>>,
}
impl std::fmt::Debug for AgentServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentServer([REDACTED])")
    }
}
impl AgentServer {
    pub fn bind(path: impl AsRef<Path>, keys: Vec<Key>) -> Result<Self> {
        if keys.len() > MAX_KEYS {
            return audit::observe(Err(Error::Protocol), "keys", "bind", file!(), line!());
        }
        identities_len(&keys)?;
        let path = audit::observe(std::path::absolute(path), "keys", "bind", file!(), line!())?;
        let parent = audit::observe(
            path.parent().ok_or(Error::Protocol),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        
        
        let staging = audit::observe(
            tempfile::Builder::new()
                .prefix(".brossh-agent-")
                .tempdir_in(parent),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        let staged = staging.path().join("socket");
        let listener = audit::observe(
            std::os::unix::net::UnixListener::bind(&staged),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        audit::observe(
            listener.set_nonblocking(true),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        audit::observe(
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600)),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        let metadata = audit::observe(
            std::fs::symlink_metadata(&staged),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        audit::observe(
            std::fs::hard_link(&staged, &path),
            "keys",
            "bind",
            file!(),
            line!(),
        )?;
        Ok(Self {
            listener,
            path,
            identity: (metadata.dev(), metadata.ino()),
            keys: Arc::new(Mutex::new(keys)),
        })
    }
    
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        let listener = audit::observe(
            UnixListener::from_std(audit::observe(
                self.listener.try_clone(),
                "keys",
                "run",
                file!(),
                line!(),
            )?),
            "keys",
            "run",
            file!(),
            line!(),
        )?;
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                _=&mut shutdown=>break,
                accepted=listener.accept()=> {
                    let (stream,_)=accepted?;
                    
                    if stream.peer_cred()?.uid()!=std::fs::symlink_metadata(&self.path)?.uid() {continue;}
                    if clients.len()>=64 {continue;}
                    let keys=Arc::clone(&self.keys);
                    clients.spawn(async move {let _=serve_client(stream,keys).await;});
                }
                Some(_)=clients.join_next(),if !clients.is_empty()=>{}
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
        Ok(())
    }
}
impl Drop for AgentServer {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if (meta.dev(), meta.ino()) == self.identity {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}
async fn serve_client(mut stream: UnixStream, keys: Arc<Mutex<Vec<Key>>>) -> Result<()> {
    loop {
        let len = match audit::observe(
            stream.read_u32().await,
            "keys",
            "serve_client",
            file!(),
            line!(),
        ) {
            Ok(n) => n as usize,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => {
                return audit::observe(Err(e.into()), "keys", "serve_client", file!(), line!())
            }
        };
        if len == 0 || len > MAX_FRAME {
            return audit::observe(
                Err(Error::Protocol),
                "keys",
                "serve_client",
                file!(),
                line!(),
            );
        }
        let mut frame = Zeroizing::new(vec![0; len]);
        audit::observe(
            stream.read_exact(&mut frame).await,
            "keys",
            "serve_client",
            file!(),
            line!(),
        )?;
        let mut input = frame.as_slice();
        
        
        let response = if matches!(frame[0], 11 | 13 | 17) {
            match Request::decode(&mut input) {
                Ok(request) if input.is_empty() => {
                    dispatch(request, &keys).await.unwrap_or(Response::Failure)
                }
                _ => Response::Failure,
            }
        } else {
            Response::Failure
        };
        let mut out = Vec::new();
        audit::observe(
            audit::observe(
                response.encode(&mut out).map_err(|_| Error::Protocol),
                "keys",
                "serve_client",
                file!(),
                line!(),
            ),
            "keys",
            "serve_client",
            file!(),
            line!(),
        )?;
        audit::observe(
            stream
                .write_u32(audit::observe(
                    audit::observe(
                        u32::try_from(out.len()).map_err(|_| Error::Protocol),
                        "keys",
                        "serve_client",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "serve_client",
                    file!(),
                    line!(),
                )?)
                .await,
            "keys",
            "serve_client",
            file!(),
            line!(),
        )?;
        audit::observe(
            stream.write_all(&out).await,
            "keys",
            "serve_client",
            file!(),
            line!(),
        )?;
    }
}
async fn dispatch(request: Request, keys: &Mutex<Vec<Key>>) -> Result<Response> {
    match request {
        Request::Identities => {
            let keys = keys.lock().await;
            identities_len(&keys)?;
            Ok(Response::IdentitiesAnswer(
                keys.iter()
                    .map(|k| Identity {
                        credential: PublicCredential::from(k.public_key().key_data().clone()),
                        comment: k.public_key().comment().to_string(),
                    })
                    .collect(),
            ))
        }
        Request::AddIdentity { privkey, comment } => {
            let private = audit::observe(
                PrivateKey::new(privkey, comment),
                "keys",
                "dispatch",
                file!(),
                line!(),
            )?;
            if !matches!(
                private.algorithm(),
                Algorithm::Ed25519
                    | Algorithm::Ecdsa {
                        curve: ssh_key::EcdsaCurve::NistP256
                    }
                    | Algorithm::Rsa { .. }
            ) {
                return audit::observe(Err(Error::Protocol), "keys", "dispatch", file!(), line!());
            }
            let mut keys = keys.lock().await;
            let old_index = keys
                .iter()
                .position(|key| key.public_key().key_data() == private.public_key().key_data());
            if old_index.is_none() && keys.len() >= MAX_KEYS {
                return Err(Error::Protocol);
            }
            let old_len = match old_index {
                Some(index) => identity_len(&keys[index].private)?,
                None => 0,
            };
            let new_len = identity_len(&private)?;
            identities_len(&keys)?
                .checked_sub(old_len)
                .and_then(|len| len.checked_add(new_len))
                .filter(|len| *len <= MAX_FRAME)
                .ok_or(Error::Protocol)?;
            if let Some(index) = old_index {
                keys[index].private = private;
            } else {
                keys.push(Key { private });
            }
            Ok(Response::Success)
        }
        Request::Sign(request) => {
            let key = audit::observe(
                keys.lock()
                    .await
                    .iter()
                    .find(|k| k.public_key().key_data() == request.credential.key_data())
                    .cloned()
                    .ok_or(Error::Protocol),
                "keys",
                "dispatch",
                file!(),
                line!(),
            )?;
            let hash = if key.private.key_data().rsa().is_some() {
                if request.flags & !6 != 0 || request.flags == 0 {
                    return audit::observe(
                        Err(Error::Protocol),
                        "keys",
                        "dispatch",
                        file!(),
                        line!(),
                    );
                }
                if request.flags & 4 != 0 {
                    HashAlg::Sha512
                } else {
                    HashAlg::Sha256
                }
            } else {
                if request.flags != 0 {
                    return audit::observe(
                        Err(Error::Protocol),
                        "keys",
                        "dispatch",
                        file!(),
                        line!(),
                    );
                }
                HashAlg::Sha512
            };
            let sig = audit::observe(
                key.sign_raw(&request.data, hash),
                "keys",
                "dispatch",
                file!(),
                line!(),
            )?;
            Ok(Response::Signature(sig))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_protocol::SignRequest;
    use crate::KeyType;
    use signature::Verifier;
    #[tokio::test]
    async fn identities_response_is_bounded_before_cloning_comments() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut first = Key::generate(KeyType::Ed25519, "")?;
        let mut second = Key::generate(KeyType::Ed25519, "")?;
        let comments_len =
            MAX_FRAME - 5 - identity_len(&first.private)? - identity_len(&second.private)?;
        let first_len = comments_len / 2;
        let second_len = comments_len - first_len;
        first.private.set_comment("x".repeat(first_len));
        second.private.set_comment("y".repeat(second_len));
        let keys = Arc::new(Mutex::new(vec![first.clone(), second.clone()]));
        let response = dispatch(Request::Identities, &keys).await?;
        let mut out = Vec::new();
        response.encode(&mut out)?;
        assert!(out.len() <= MAX_FRAME);
        assert_eq!(identities_len(&keys.lock().await)?, MAX_FRAME);
        let replacement = Request::AddIdentity {
            privkey: second.private.key_data().clone(),
            comment: "y".repeat(second_len + 1),
        };
        assert!(matches!(
            dispatch(replacement, &keys).await,
            Err(Error::Protocol)
        ));
        assert_eq!(identities_len(&keys.lock().await)?, MAX_FRAME);
        let new_key = Key::generate(KeyType::Ed25519, "")?;
        let addition = Request::AddIdentity {
            privkey: new_key.private.key_data().clone(),
            comment: String::new(),
        };
        assert!(matches!(
            dispatch(addition, &keys).await,
            Err(Error::Protocol)
        ));
        assert_eq!(keys.lock().await.len(), 2);
        second.private.set_comment("y".repeat(second_len + 1));
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("over-limit.sock");
        assert!(AgentServer::bind(&socket, vec![first.clone(), second.clone()]).is_err());
        assert!(!socket.exists());
        *keys.lock().await = vec![first, second];
        assert!(matches!(
            dispatch(Request::Identities, &keys).await,
            Err(Error::Protocol)
        ));
        let (mut client, server) = UnixStream::pair()?;
        let task = tokio::spawn(serve_client(server, keys));
        client.write_u32(1).await?;
        client.write_u8(11).await?;
        assert_eq!(client.read_u32().await?, 1);
        assert_eq!(client.read_u8().await?, 5);
        drop(client);
        task.await.map_err(|_| Error::Protocol)??;
        Ok(())
    }
    #[tokio::test]
    async fn oversized_rsa_private_components_are_counted() -> Result<()> {
        use ssh_key::{
            private::{RsaKeypair, RsaPrivateKey},
            public::RsaPublicKey,
            Mpint,
        };
        let make_key = |n: u8| -> Result<PrivateKey> {
            let small = Mpint::from_positive_bytes(&[3]);
            let large = Mpint::from_positive_bytes(&vec![1; MAX_FRAME / 2]);
            let public = RsaPublicKey::new(small.clone(), Mpint::from_positive_bytes(&[n]))?;
            let private = RsaPrivateKey::new(large, small.clone(), small.clone(), small)?;
            Ok(PrivateKey::new(
                RsaKeypair::new(public, private)?.into(),
                "",
            )?)
        };
        let first = make_key(7)?;
        let second = make_key(11)?;
        let keys = Mutex::new(vec![Key { private: first }]);
        let request = Request::AddIdentity {
            privkey: second.key_data().clone(),
            comment: String::new(),
        };
        assert!(matches!(
            dispatch(request, &keys).await,
            Err(Error::Protocol)
        ));
        assert_eq!(keys.lock().await.len(), 1);
        Ok(())
    }
    #[tokio::test]
    async fn certificate_sign_request_uses_the_certified_key() -> Result<()> {
        use ssh_encoding::Encode;
        use ssh_key::certificate::{Builder, CertType};
        let key = Key::generate(KeyType::Ed25519, "user")?;
        let ca = Key::generate(KeyType::Ed25519, "CA")?;
        let mut builder = Builder::new(vec![0; 32], key.public_key(), 0, u64::MAX)?;
        builder.cert_type(CertType::User)?;
        builder.key_id("agent-test")?;
        builder.valid_principal("test-user")?;
        let cert = builder.sign(&ca.private)?;
        let mut frame = vec![13];
        cert.to_bytes()?
            .encode(&mut frame)
            .map_err(|_| Error::Protocol)?;
        b"certificate data"
            .as_slice()
            .encode(&mut frame)
            .map_err(|_| Error::Protocol)?;
        0u32.encode(&mut frame).map_err(|_| Error::Protocol)?;
        let mut input = frame.as_slice();
        let request = Request::decode(&mut input)?;
        assert!(input.is_empty());
        let keys = Mutex::new(vec![key.clone()]);
        let Response::Signature(signature) = dispatch(request, &keys).await? else {
            return Err(Error::Protocol);
        };
        Verifier::verify(key.public_key(), b"certificate data", &signature)?;
        Ok(())
    }
    #[tokio::test]
    async fn rsa_flags_select_hash_and_reject_unsupported_modes() -> Result<()> {
        let key = Key::generate(KeyType::Rsa2048, "RSA flags")?;
        let keys = Mutex::new(vec![key.clone()]);
        for (flags, hash) in [
            (2, HashAlg::Sha256),
            (4, HashAlg::Sha512),
            (6, HashAlg::Sha512),
        ] {
            let request = Request::Sign(SignRequest {
                credential: PublicCredential::from(key.public_key().key_data().clone()),
                data: b"flags".to_vec(),
                flags,
            });
            let Response::Signature(sig) = dispatch(request, &keys).await? else {
                return Err(Error::Protocol);
            };
            assert_eq!(sig.algorithm(), Algorithm::Rsa { hash: Some(hash) });
            Verifier::verify(key.public_key(), b"flags", &sig)?;
        }
        for flags in [0, 1, 8] {
            assert!(dispatch(
                Request::Sign(SignRequest {
                    credential: PublicCredential::from(key.public_key().key_data().clone()),
                    data: vec![],
                    flags
                }),
                &keys
            )
            .await
            .is_err());
        }
        Ok(())
    }
}
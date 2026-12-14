

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::{decode_secret_key, PrivateKeyWithHashAlg};
use russh::MethodSet;
use vault_core::{AuthMethod, SecretBytes};
use zeroize::Zeroizing;

use crate::challenge::{AuthAnswer, AuthOutcome, AuthQuestion, PromptContext};
use crate::client::ClientHandler;
use crate::error::{map_russh_error, Result, TransportError};
use crate::progress::{ConnectEvent, Progress};


#[derive(Clone)]
pub enum Credentials {
    
    None,
    
    Password(Zeroizing<String>),
    
    KeyboardInteractive(Zeroizing<String>),
    
    PasswordKbdi(Zeroizing<String>),
    
    PublicKey {
        private_key: Zeroizing<Vec<u8>>,
        passphrase: Option<Zeroizing<String>>,
    },
    
    PublicKeyCertificate {
        private_key: Zeroizing<Vec<u8>>,
        cert: String,
        passphrase: Option<Zeroizing<String>>,
    },
    Agent { socket: Option<PathBuf> },
    
    
    Interactive { keyboard_interactive: bool },
}

impl fmt::Debug for Credentials {
    
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credentials::None => f.write_str("None"),
            Credentials::Password(_) => f.write_str("Password([REDACTED])"),
            Credentials::KeyboardInteractive(_) => f.write_str("KeyboardInteractive([REDACTED])"),
            Credentials::PasswordKbdi(_) => f.write_str("PasswordKbdi([REDACTED])"),
            Credentials::PublicKey { passphrase, .. } => write!(
                f,
                "PublicKey {{ private_key: [REDACTED], passphrase: {} }}",
                if passphrase.is_some() {
                    "[REDACTED]"
                } else {
                    "None"
                }
            ),
            Credentials::PublicKeyCertificate { passphrase, .. } => write!(
                f, "PublicKeyCertificate {{ private_key: [REDACTED], passphrase: {} }}",
                if passphrase.is_some() { "[REDACTED]" } else { "None" }
            ),
            Credentials::Agent { socket } => {
                write!(f, "Agent {{ socket: {socket:?} }}")
            }
            Credentials::Interactive {
                keyboard_interactive,
            } => {
                write!(
                    f,
                    "Interactive {{ keyboard_interactive: {keyboard_interactive} }}"
                )
            }
        }
    }
}

impl Credentials {
    pub fn password(p: impl Into<String>) -> Self {
        Credentials::Password(Zeroizing::new(p.into()))
    }

    pub fn public_key(private_key: &[u8], passphrase: Option<&str>) -> Self {
        Credentials::PublicKey {
            private_key: Zeroizing::new(private_key.to_vec()),
            passphrase: passphrase.map(|p| Zeroizing::new(p.to_string())),
        }
    }

    pub fn agent(socket: Option<PathBuf>) -> Self {
        Credentials::Agent { socket }
    }

    
    
    pub fn from_profile(method: &AuthMethod, secret: Option<&SecretBytes>) -> Result<Self> {
        let need_secret = || {
            secret.ok_or_else(|| {
                TransportError::AuthSetup(format!(
                    "{method:?} authentication needs a secret but the profile has none"
                ))
            })
        };
        let as_text = |s: &SecretBytes| -> Result<Zeroizing<String>> {
            audit::observe(
                std::str::from_utf8(&s.0)
                    .map(|t| Zeroizing::new(t.to_string()))
                    .map_err(|_| {
                        TransportError::AuthSetup("password secret is not valid UTF-8".into())
                    }),
                "connection",
                "from_profile",
                file!(),
                line!(),
            )
        };
        Ok(match (method, secret) {
            (AuthMethod::None, _) => Credentials::None,
            
            (AuthMethod::Password, None) => Credentials::Interactive {
                keyboard_interactive: false,
            },
            (AuthMethod::KeyboardInteractive, None) => Credentials::Interactive {
                keyboard_interactive: true,
            },
            (AuthMethod::Password, Some(s)) => Credentials::Password(audit::observe(
                as_text(s),
                "connection",
                "from_profile",
                file!(),
                line!(),
            )?),
            (AuthMethod::KeyboardInteractive, Some(s)) => Credentials::KeyboardInteractive(
                audit::observe(as_text(s), "connection", "from_profile", file!(), line!())?,
            ),
            (method, _) => match method {
                AuthMethod::PublicKey => Credentials::PublicKey {
                    private_key: Zeroizing::new(
                        audit::observe(
                            need_secret(),
                            "connection",
                            "from_profile",
                            file!(),
                            line!(),
                        )?
                        .0
                        .to_vec(),
                    ),
                    passphrase: None,
                },
                AuthMethod::Agent => Credentials::Agent { socket: None },
                AuthMethod::Password | AuthMethod::KeyboardInteractive => {
                    unreachable!("matched above")
                }
                AuthMethod::None => unreachable!("matched above"),
            },
        })
    }

    pub fn method_name(&self) -> &'static str {
        match self {
            Credentials::None => "none",
            Credentials::Password(_) => "password",
            Credentials::KeyboardInteractive(_) => "keyboard-interactive",
            Credentials::PasswordKbdi(_) => "password",
            Credentials::PublicKey { .. } | Credentials::PublicKeyCertificate { .. } => "publickey",
            Credentials::Agent { .. } => "agent",
            Credentials::Interactive {
                keyboard_interactive: false,
            } => "password",
            Credentials::Interactive {
                keyboard_interactive: true,
            } => "keyboard-interactive",
        }
    }
}

fn rejected(user: &str, remaining: &MethodSet) -> TransportError {
    let names: Vec<String> = remaining
        .iter()
        .map(|m| String::from(<&str>::from(m)))
        .collect();
    TransportError::AuthRejected {
        user: user.to_string(),
        remaining: if names.is_empty() {
            "nothing".into()
        } else {
            names.join(",")
        },
    }
}

fn check(user: &str, result: AuthResult) -> Result<()> {
    match result {
        AuthResult::Success => Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => audit::observe(
            Err(rejected(user, &remaining_methods)),
            "connection",
            "check",
            file!(),
            line!(),
        ),
    }
}


pub(crate) struct AuthCtx<'a> {
    
    pub prompt: Option<&'a PromptContext>,
    
    pub asking: &'a AtomicBool,
    pub progress: &'a Option<Progress>,
    pub accepted_password: &'a std::sync::Mutex<Option<Zeroizing<String>>>,
}

impl AuthCtx<'_> {
    async fn ask(&self, question: AuthQuestion) -> Result<AuthAnswer> {
        let Some(prompt) = self.prompt else {
            return audit::observe(
                Err(TransportError::AuthSetup(
                    "no password is stored and there is nobody to ask".into(),
                )),
                "connection",
                "ask",
                file!(),
                line!(),
            );
        };
        self.asking.store(true, Ordering::SeqCst);
        let outcome = prompt.challenges.ask_auth(prompt, question).await;
        self.asking.store(false, Ordering::SeqCst);
        match outcome {
            AuthOutcome::Answered(AuthAnswer::Cancel) | AuthOutcome::Cancelled => audit::observe(
                Err(TransportError::AuthCancelled { timed_out: false }),
                "connection",
                "ask",
                file!(),
                line!(),
            ),
            AuthOutcome::TimedOut => audit::observe(
                Err(TransportError::AuthCancelled { timed_out: true }),
                "connection",
                "ask",
                file!(),
                line!(),
            ),
            AuthOutcome::Answered(a) => Ok(a),
        }
    }

    fn attempt(&self, method: &'static str) {
        Progress::emit(self.progress, ConnectEvent::AuthAttempt { method });
    }
}


pub(crate) async fn authenticate(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    creds: &Credentials,
    ctx: &AuthCtx<'_>,
) -> Result<()> {
    let map = |e| map_russh_error(e, None);
    match creds {
        Credentials::None => {
            ctx.attempt("none");
            check(
                user,
                audit::observe(
                    audit::observe(
                        handle.authenticate_none(user).await.map_err(map),
                        "connection",
                        "authenticate",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "authenticate",
                    file!(),
                    line!(),
                )?,
            )
        }
        Credentials::Password(pw) => password(handle, user, Some(pw.clone()), ctx).await,
        Credentials::PasswordKbdi(pw) => {
            if password(handle, user, Some(pw.clone()), ctx).await.is_ok() {
                return Ok(());
            }
            keyboard_interactive(handle, user, Some(pw), ctx).await
        }
        Credentials::Interactive {
            keyboard_interactive: false,
        } => password(handle, user, None, ctx).await,
        Credentials::KeyboardInteractive(pw) => {
            keyboard_interactive(handle, user, Some(pw), ctx).await
        }
        Credentials::Interactive {
            keyboard_interactive: true,
        } => keyboard_interactive(handle, user, None, ctx).await,
        Credentials::PublicKey {
            private_key,
            passphrase,
        } => {
            let text = audit::observe(
                audit::observe(
                    std::str::from_utf8(private_key).map_err(|_| {
                        TransportError::Key("private key is not text (PEM/OpenSSH)".into())
                    }),
                    "connection",
                    "authenticate",
                    file!(),
                    line!(),
                ),
                "connection",
                "authenticate",
                file!(),
                line!(),
            )?;
            let key = audit::observe(
                audit::observe(
                    decode_secret_key(text, passphrase.as_ref().map(|p| p.as_str()))
                        .map_err(|e| TransportError::Key(e.to_string())),
                    "connection",
                    "authenticate",
                    file!(),
                    line!(),
                ),
                "connection",
                "authenticate",
                file!(),
                line!(),
            )?;
            let hash = audit::observe(
                audit::observe(
                    handle.best_supported_rsa_hash().await.map_err(map),
                    "connection",
                    "authenticate",
                    file!(),
                    line!(),
                ),
                "connection",
                "authenticate",
                file!(),
                line!(),
            )?
            .flatten();
            ctx.attempt("publickey");
            let r = audit::observe(
                audit::observe(
                    handle
                        .authenticate_publickey(
                            user,
                            PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                        )
                        .await
                        .map_err(map),
                    "connection",
                    "authenticate",
                    file!(),
                    line!(),
                ),
                "connection",
                "authenticate",
                file!(),
                line!(),
            )?;
            check(user, r)
        }
        Credentials::PublicKeyCertificate { private_key, cert, passphrase } => {
            let text = audit::observe(
                std::str::from_utf8(private_key).map_err(|_| TransportError::Key("private key is not text (PEM/OpenSSH)".into())),
                "connection", "authenticate", file!(), line!(),
            )?;
            let key = audit::observe(
                decode_secret_key(text, passphrase.as_ref().map(|p| p.as_str())).map_err(|e| TransportError::Key(e.to_string())),
                "connection", "authenticate", file!(), line!(),
            )?;
            let cert = audit::observe(
                russh::keys::ssh_key::Certificate::from_openssh(cert).map_err(|e| TransportError::Key(e.to_string())),
                "connection", "authenticate", file!(), line!(),
            )?;
            ctx.attempt("publickey");
            let result = audit::observe(
                handle.authenticate_openssh_cert(user, Arc::new(key), cert).await.map_err(map),
                "connection", "authenticate", file!(), line!(),
            )?;
            check(user, result)
        }
        Credentials::Agent { socket } => {
            ctx.attempt("publickey");
            agent(handle, user, socket.as_ref()).await
        }
    }
}





async fn password(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    stored: Option<Zeroizing<String>>,
    ctx: &AuthCtx<'_>,
) -> Result<()> {
    let map = |e| map_russh_error(e, None);
    let mut next = stored;
    let mut retry = false;
    loop {
        let pw = match next.take() {
            Some(pw) => pw,
            None => {
                let error = retry.then(|| "The password was not accepted.".to_string());
                match audit::observe(
                    ctx.ask(AuthQuestion::Password {
                        user: user.to_string(),
                        retry,
                        error,
                    })
                    .await,
                    "connection",
                    "password",
                    file!(),
                    line!(),
                )? {
                    AuthAnswer::Password(pw) => pw,
                    _ => {
                        return audit::observe(
                            Err(TransportError::AuthCancelled { timed_out: false }),
                            "connection",
                            "password",
                            file!(),
                            line!(),
                        )
                    }
                }
            }
        };
        ctx.attempt("password");
        match audit::observe(
            audit::observe(
                handle
                    .authenticate_password(user, pw.as_str())
                    .await
                    .map_err(map),
                "connection",
                "password",
                file!(),
                line!(),
            ),
            "connection",
            "password",
            file!(),
            line!(),
        )? {
            AuthResult::Success => {
                *crate::client::lock(ctx.accepted_password) = Some(pw.clone());
                return Ok(());
            }
            AuthResult::Failure {
                remaining_methods, ..
            } => {
                Progress::emit(
                    ctx.progress,
                    ConnectEvent::AuthRejected { method: "password" },
                );
                let can_retry = remaining_methods.contains(&russh::MethodKind::Password);
                if ctx.prompt.is_none() || !can_retry {
                    return audit::observe(
                        Err(rejected(user, &remaining_methods)),
                        "connection",
                        "password",
                        file!(),
                        line!(),
                    );
                }
                retry = true;
            }
        }
    }
}



fn is_password_prompt(prompts: &[russh::client::Prompt]) -> bool {
    matches!(prompts, [p] if !p.echo && p.prompt.to_ascii_lowercase().contains("password"))
}






async fn keyboard_interactive(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    stored: Option<&Zeroizing<String>>,
    ctx: &AuthCtx<'_>,
) -> Result<()> {
    let map = |e| map_russh_error(e, None);
    let mut stored_unused = stored.is_some();
    let mut candidate: Option<Zeroizing<String>> = None;
    ctx.attempt("keyboard-interactive");
    let mut reply = audit::observe(
        audit::observe(
            handle
                .authenticate_keyboard_interactive_start(user, None)
                .await
                .map_err(map),
            "connection",
            "keyboard_interactive",
            file!(),
            line!(),
        ),
        "connection",
        "keyboard_interactive",
        file!(),
        line!(),
    )?;
    
    
    for _ in 0..32 {
        match reply {
            KeyboardInteractiveAuthResponse::Success => {
                *crate::client::lock(ctx.accepted_password) = candidate;
                return Ok(());
            }
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods, ..
            } => {
                Progress::emit(
                    ctx.progress,
                    ConnectEvent::AuthRejected {
                        method: "keyboard-interactive",
                    },
                );
                if ctx.prompt.is_none()
                    || !remaining_methods.contains(&russh::MethodKind::KeyboardInteractive)
                {
                    return audit::observe(
                        Err(rejected(user, &remaining_methods)),
                        "connection",
                        "keyboard_interactive",
                        file!(),
                        line!(),
                    );
                }
                candidate = None;
                ctx.attempt("keyboard-interactive");
                reply = audit::observe(
                    audit::observe(
                        handle
                            .authenticate_keyboard_interactive_start(user, None)
                            .await
                            .map_err(map),
                        "connection",
                        "keyboard_interactive",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "keyboard_interactive",
                    file!(),
                    line!(),
                )?;
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let answers: Vec<String> = if prompts.is_empty() {
                    Vec::new()
                } else if let (true, Some(pw)) =
                    (stored_unused && is_password_prompt(&prompts), stored)
                {
                    stored_unused = false;
                    vec![pw.as_str().to_string()]
                } else if ctx.prompt.is_some() {
                    let question = AuthQuestion::KeyboardInteractive {
                        name,
                        instruction: instructions,
                        prompts: prompts.iter().map(|p| (p.prompt.clone(), p.echo)).collect(),
                    };
                    match audit::observe(
                        ctx.ask(question).await,
                        "connection",
                        "keyboard_interactive",
                        file!(),
                        line!(),
                    )? {
                        AuthAnswer::Responses(r) if r.len() == prompts.len() => {
                            r.iter().map(|z| z.as_str().to_string()).collect()
                        }
                        _ => {
                            return audit::observe(
                                Err(TransportError::AuthCancelled { timed_out: false }),
                                "connection",
                                "keyboard_interactive",
                                file!(),
                                line!(),
                            )
                        }
                    }
                } else if let Some(pw) = stored {
                    prompts
                        .iter()
                        .map(|p| {
                            if p.echo {
                                String::new()
                            } else {
                                pw.as_str().to_string()
                            }
                        })
                        .collect()
                } else {
                    return audit::observe(
                        Err(TransportError::AuthSetup(
                            "the server asks questions and there is nobody to answer them".into(),
                        )),
                        "connection",
                        "keyboard_interactive",
                        file!(),
                        line!(),
                    );
                };
                for (prompt, answer) in prompts.iter().zip(&answers) {
                    if !prompt.echo && prompt.prompt.to_ascii_lowercase().contains("password") {
                        candidate = Some(Zeroizing::new(answer.clone()));
                    }
                }
                reply = audit::observe(
                    audit::observe(
                        handle
                            .authenticate_keyboard_interactive_respond(answers)
                            .await
                            .map_err(map),
                        "connection",
                        "keyboard_interactive",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "keyboard_interactive",
                    file!(),
                    line!(),
                )?;
            }
        }
    }
    audit::observe(
        Err(TransportError::AuthRejected {
            user: user.to_string(),
            remaining: "keyboard-interactive (too many rounds)".into(),
        }),
        "connection",
        "keyboard_interactive",
        file!(),
        line!(),
    )
}

async fn agent(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    socket: Option<&PathBuf>,
) -> Result<()> {
    let path = match socket {
        Some(p) => p.clone(),
        None => audit::observe(
            std::env::var_os("SSH_AUTH_SOCK")
                .map(PathBuf::from)
                .ok_or_else(|| TransportError::Agent("SSH_AUTH_SOCK is not set".into())),
            "connection",
            "agent",
            file!(),
            line!(),
        )?,
    };
    let mut client = audit::observe(
        audit::observe(
            AgentClient::connect_uds(&path)
                .await
                .map_err(|e| TransportError::Agent(format!("connect {}: {e}", path.display()))),
            "connection",
            "agent",
            file!(),
            line!(),
        ),
        "connection",
        "agent",
        file!(),
        line!(),
    )?;
    let identities = audit::observe(
        audit::observe(
            client
                .request_identities()
                .await
                .map_err(|e| TransportError::Agent(format!("list identities: {e}"))),
            "connection",
            "agent",
            file!(),
            line!(),
        ),
        "connection",
        "agent",
        file!(),
        line!(),
    )?;
    let keys: Vec<_> = identities
        .into_iter()
        .filter_map(|id| match id {
            AgentIdentity::PublicKey { key, .. } => Some(key),
            AgentIdentity::Certificate { .. } => None,
        })
        .collect();
    if keys.is_empty() {
        return audit::observe(
            Err(TransportError::Agent(
                "the agent holds no usable keys".into(),
            )),
            "connection",
            "agent",
            file!(),
            line!(),
        );
    }
    let hash = audit::observe(
        audit::observe(
            handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| map_russh_error(e, None)),
            "connection",
            "agent",
            file!(),
            line!(),
        ),
        "connection",
        "agent",
        file!(),
        line!(),
    )?
    .flatten();
    let mut last = MethodSet::empty();
    for key in keys {
        let r = audit::observe(
            audit::observe(
                handle
                    .authenticate_publickey_with(user, key, hash, &mut client)
                    .await
                    .map_err(|e| TransportError::Agent(format!("signing failed: {e}"))),
                "connection",
                "agent",
                file!(),
                line!(),
            ),
            "connection",
            "agent",
            file!(),
            line!(),
        )?;
        match r {
            AuthResult::Success => return Ok(()),
            AuthResult::Failure {
                remaining_methods, ..
            } => last = remaining_methods,
        }
    }
    audit::observe(
        Err(rejected(user, &last)),
        "connection",
        "agent",
        file!(),
        line!(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(s: &str) -> SecretBytes {
        SecretBytes(Zeroizing::new(s.as_bytes().to_vec()))
    }

    #[test]
    fn openssh_certificate_parsing_and_user_type() {
        use russh::keys::ssh_key::{certificate::{Builder, CertType}, Algorithm, Certificate, PrivateKey};
        assert!(Certificate::from_openssh("garbage").is_err());
        let mut rng = rand::rng();
        let ca = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let mut builder = Builder::new(vec![0; 32], key.public_key(), 0, u64::MAX).unwrap();
        builder.cert_type(CertType::User).unwrap();
        builder.valid_principal("alice").unwrap();
        let cert = builder.sign(&ca).unwrap();
        let parsed = Certificate::from_openssh(&cert.to_openssh().unwrap()).unwrap();
        assert_eq!(parsed.cert_type(), CertType::User);
    }

    #[test]
    fn debug_never_prints_secrets() {
        let all = [
            Credentials::password("hunter2-secret"),
            Credentials::KeyboardInteractive(Zeroizing::new("hunter2-secret".into())),
            Credentials::PasswordKbdi(Zeroizing::new("hunter2-secret".into())),
            Credentials::public_key(b"-----BEGIN hunter2-secret", Some("hunter2-secret")),
        ];
        for c in all {
            let s = format!("{c:?}");
            assert!(!s.contains("hunter2"), "leaked: {s}");
            assert!(s.contains("REDACTED"));
        }
    }

    #[test]
    fn from_profile_maps_each_method() {
        let s = secret("pw");
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::None, None),
            Ok(Credentials::None)
        ));
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::Password, Some(&s)),
            Ok(Credentials::Password(p)) if p.as_str() == "pw"
        ));
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::KeyboardInteractive, Some(&s)),
            Ok(Credentials::KeyboardInteractive(_))
        ));
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::PublicKey, Some(&s)),
            Ok(Credentials::PublicKey { private_key, passphrase: None }) if private_key.as_slice() == b"pw"
        ));
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::Agent, None),
            Ok(Credentials::Agent { socket: None })
        ));
    }

    #[test]
    fn password_kbdi_reports_password_as_its_method_name() {
        let creds = Credentials::PasswordKbdi(Zeroizing::new("pw".into()));
        assert_eq!(creds.method_name(), "password");
    }

    #[test]
    fn from_profile_needs_a_key_but_asks_for_a_missing_password() {
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::PublicKey, None),
            Err(TransportError::AuthSetup(_))
        ));
        
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::Password, None),
            Ok(Credentials::Interactive {
                keyboard_interactive: false
            })
        ));
        assert!(matches!(
            Credentials::from_profile(&AuthMethod::KeyboardInteractive, None),
            Ok(Credentials::Interactive {
                keyboard_interactive: true
            })
        ));
    }

    #[test]
    fn non_utf8_password_is_rejected_without_echoing_it() {
        let bad = SecretBytes(Zeroizing::new(vec![0xff, 0xfe]));
        let e = Credentials::from_profile(&AuthMethod::Password, Some(&bad)).expect_err("bad");
        assert!(matches!(e, TransportError::AuthSetup(_)));
    }

    #[test]
    fn rejected_lists_remaining_methods() {
        let mut m = MethodSet::empty();
        m.push(russh::MethodKind::PublicKey);
        match rejected("bob", &m) {
            TransportError::AuthRejected { user, remaining } => {
                assert_eq!(user, "bob");
                assert_eq!(remaining, "publickey");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(check("bob", AuthResult::Success).is_ok());
    }
}

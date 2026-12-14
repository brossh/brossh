

















use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use crate::client::lock;
use std::time::{Duration, SystemTime};

use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKey};
use sha1::{Digest as _, Sha1};
use tokio::sync::oneshot;
use zeroize::Zeroizing;


pub const DEFAULT_WAIT: Duration = Duration::from_secs(120);


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyFacts {
    pub host: String,
    pub port: u16,
    
    pub algorithm: String,
    
    pub bits: Option<u32>,
    
    pub sha256: String,
    
    pub md5: String,
    
    pub bubblebabble: String,
}

impl HostKeyFacts {
    pub fn from_key(host: &str, port: u16, key: &PublicKey) -> Self {
        let blob = key.to_bytes().unwrap_or_default();
        let sha256 = key.fingerprint(HashAlg::Sha256).to_string();
        let sha256 = sha256
            .strip_prefix("SHA256:")
            .unwrap_or(&sha256)
            .to_string();
        let md5 = md5::compute(&blob)
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let (algorithm, bits) = match key.algorithm() {
            Algorithm::Rsa { .. } => (
                "RSA".to_string(),
                key.key_data().rsa().map(|k| k.key_size()),
            ),
            Algorithm::Ed25519 => ("Ed25519".to_string(), Some(256)),
            Algorithm::Ecdsa { curve } => {
                let bits = match curve {
                    EcdsaCurve::NistP256 => 256,
                    EcdsaCurve::NistP384 => 384,
                    EcdsaCurve::NistP521 => 521,
                };
                (format!("ECDSA/{}", curve.as_str()), Some(bits))
            }
            other => (other.as_str().to_string(), None),
        };
        Self {
            host: host.to_string(),
            port,
            algorithm,
            bits,
            sha256,
            md5,
            bubblebabble: bubblebabble(&Sha1::digest(&blob)),
        }
    }
}


pub fn bubblebabble(data: &[u8]) -> String {
    const V: &[u8] = b"aeiouy";
    const C: &[u8] = b"bcdfghklmnprstvzx";
    let rounds = data.len() / 2 + 1;
    let mut out = String::from("x");
    let mut seed = 1usize;
    for i in 0..rounds {
        if i + 1 < rounds || !data.len().is_multiple_of(2) {
            let b0 = data[2 * i] as usize;
            out.push(V[(((b0 >> 6) & 3) + seed) % 6] as char);
            out.push(C[(b0 >> 2) & 15] as char);
            out.push(V[((b0 & 3) + seed / 6) % 6] as char);
            if i + 1 < rounds {
                let b1 = data[2 * i + 1] as usize;
                out.push(C[(b1 >> 4) & 15] as char);
                out.push('-');
                out.push(C[b1 & 15] as char);
                seed = (seed * 5 + b0 * 7 + b1) % 36;
            }
        } else {
            out.push(V[seed % 6] as char);
            out.push(C[16] as char);
            out.push(V[seed / 6] as char);
        }
    }
    out.push('x');
    out
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyQuestion {
    
    Unknown,
    
    
    Changed { known_sha256: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyAnswer {
    
    AcceptAndSave,
    
    AcceptOnce,
    
    Cancel,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthQuestion {
    
    Password {
        user: String,
        retry: bool,
        error: Option<String>,
    },
    
    
    KeyboardInteractive {
        name: String,
        instruction: String,
        prompts: Vec<(String, bool)>,
    },
}


#[derive(Clone, PartialEq, Eq)]
pub enum AuthAnswer {
    Password(Zeroizing<String>),
    
    Responses(Vec<Zeroizing<String>>),
    Cancel,
}

impl fmt::Debug for AuthAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthAnswer::Password(_) => f.write_str("Password([REDACTED])"),
            AuthAnswer::Responses(r) => {
                write!(f, "Responses([{} REDACTED])", r.len())
            }
            AuthAnswer::Cancel => f.write_str("Cancel"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeKind {
    HostKey {
        facts: HostKeyFacts,
        question: HostKeyQuestion,
    },
    Auth(AuthQuestion),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    
    pub id: u64,
    
    pub attempt: u64,
    pub profile: String,
    
    pub client: Option<String>,
    pub created: SystemTime,
    pub kind: ChallengeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    HostKey {
        sha256: String,
        answer: HostKeyAnswer,
    },
    Auth(AuthAnswer),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    
    Unknown,
    
    Stale,
    
    WrongKind,
    
    FingerprintMismatch,
}

impl fmt::Display for AnswerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AnswerError::Unknown => "no such challenge",
            AnswerError::Stale => "the challenge is already resolved",
            AnswerError::WrongKind => {
                "the answer does not fit this challenge (kind or number of responses)"
            }
            AnswerError::FingerprintMismatch => "the answer names a different host key",
        })
    }
}

impl std::error::Error for AnswerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    
    Answered(HostKeyAnswer),
    
    Responded,
    TimedOut,
    Cancelled,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Answered(AuthAnswer),
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeEvent {
    Pending {
        id: u64,
        attempt: u64,
        profile: String,
    },
    Resolved {
        id: u64,
        attempt: u64,
        profile: String,
        outcome: Outcome,
        by: Option<String>,
    },
}



#[derive(Clone)]
pub struct PromptContext {
    pub challenges: Arc<Challenges>,
    pub attempt: u64,
    pub profile: String,
    pub client: Option<String>,
    
    pub wait: Duration,
}


pub type HostKeyPrompt = PromptContext;

impl PromptContext {
    pub fn new(challenges: Arc<Challenges>, attempt: u64, profile: impl Into<String>) -> Self {
        Self {
            challenges,
            attempt,
            profile: profile.into(),
            client: None,
            wait: DEFAULT_WAIT,
        }
    }
}

impl PartialEq for PromptContext {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.challenges, &other.challenges) && self.attempt == other.attempt
    }
}

impl Eq for PromptContext {}

impl fmt::Debug for PromptContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PromptContext(attempt {}, {})",
            self.attempt, self.profile
        )
    }
}

type Listener = Arc<dyn Fn(&ChallengeEvent) + Send + Sync>;

enum Reply {
    HostKey(oneshot::Sender<HostKeyAnswer>),
    Auth(oneshot::Sender<AuthAnswer>),
}

struct Open {
    challenge: Challenge,
    reply: Reply,
}

#[derive(Default)]
struct Inner {
    next_id: u64,
    next_attempt: u64,
    open: Vec<Open>,
    cancelled: HashSet<u64>,
}


#[derive(Default)]
pub struct Challenges {
    inner: Mutex<Inner>,
    listener: Mutex<Option<Listener>>,
}

impl Challenges {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    
    pub fn set_listener(&self, f: impl Fn(&ChallengeEvent) + Send + Sync + 'static) {
        *lock(&self.listener) = Some(Arc::new(f));
    }

    fn emit(&self, ev: ChallengeEvent) {
        let listener = lock(&self.listener).clone();
        if let Some(f) = listener {
            f(&ev);
        }
    }

    
    pub fn new_attempt(&self) -> u64 {
        let mut g = lock(&self.inner);
        g.next_attempt += 1;
        g.next_attempt
    }

    
    pub fn pending(&self) -> Vec<Challenge> {
        lock(&self.inner)
            .open
            .iter()
            .map(|o| o.challenge.clone())
            .collect()
    }

    
    pub fn answer(&self, id: u64, answer: Answer, by: Option<&str>) -> Result<(), AnswerError> {
        let (open, answer) = {
            let mut g = lock(&self.inner);
            let Some(idx) = g.open.iter().position(|o| o.challenge.id == id) else {
                return audit::observe(
                    Err(if id >= 1 && id <= g.next_id {
                        AnswerError::Stale
                    } else {
                        AnswerError::Unknown
                    }),
                    "connection",
                    "answer",
                    file!(),
                    line!(),
                );
            };
            match (&answer, &g.open[idx].challenge.kind) {
                (Answer::HostKey { sha256, .. }, ChallengeKind::HostKey { facts, .. }) => {
                    let given = sha256.strip_prefix("SHA256:").unwrap_or(sha256);
                    if given != facts.sha256 {
                        return audit::observe(
                            Err(AnswerError::FingerprintMismatch),
                            "connection",
                            "answer",
                            file!(),
                            line!(),
                        );
                    }
                }
                (Answer::Auth(AuthAnswer::Cancel), ChallengeKind::Auth(_))
                | (
                    Answer::Auth(AuthAnswer::Password(_)),
                    ChallengeKind::Auth(AuthQuestion::Password { .. }),
                ) => {}
                (
                    Answer::Auth(AuthAnswer::Responses(r)),
                    ChallengeKind::Auth(AuthQuestion::KeyboardInteractive { prompts, .. }),
                ) if r.len() == prompts.len() => {}
                _ => {
                    return audit::observe(
                        Err(AnswerError::WrongKind),
                        "connection",
                        "answer",
                        file!(),
                        line!(),
                    )
                }
            }
            (g.open.remove(idx), answer)
        };
        let (id, attempt, profile) = (
            open.challenge.id,
            open.challenge.attempt,
            open.challenge.profile.clone(),
        );
        let outcome = match (open.reply, answer) {
            (Reply::HostKey(tx), Answer::HostKey { answer, .. }) => {
                let _ = tx.send(answer);
                Outcome::Answered(answer)
            }
            (Reply::Auth(tx), Answer::Auth(a)) => {
                let outcome = if a == AuthAnswer::Cancel {
                    Outcome::Cancelled
                } else {
                    Outcome::Responded
                };
                let _ = tx.send(a);
                outcome
            }
            
            _ => Outcome::Cancelled,
        };
        self.emit(ChallengeEvent::Resolved {
            id,
            attempt,
            profile,
            outcome,
            by: by.map(str::to_string),
        });
        Ok(())
    }

    
    
    
    pub fn cancel_attempt(&self, attempt: u64) -> bool {
        let closed: Vec<Open> = {
            let mut g = lock(&self.inner);
            if attempt == 0 || attempt > g.next_attempt || !g.cancelled.insert(attempt) {
                return false;
            }
            let (closed, keep) = std::mem::take(&mut g.open)
                .into_iter()
                .partition(|o| o.challenge.attempt == attempt);
            g.open = keep;
            closed
        };
        for o in closed {
            
            let (id, profile) = (o.challenge.id, o.challenge.profile.clone());
            drop(o);
            self.emit(ChallengeEvent::Resolved {
                id,
                attempt,
                profile,
                outcome: Outcome::Cancelled,
                by: None,
            });
        }
        true
    }

    
    
    fn withdraw(&self, id: u64, attempt: u64, outcome: Outcome) -> bool {
        let removed = {
            let mut g = lock(&self.inner);
            g.open
                .iter()
                .position(|o| o.challenge.id == id)
                .map(|i| g.open.remove(i))
        };
        let Some(open) = removed else { return false };
        self.emit(ChallengeEvent::Resolved {
            id,
            attempt,
            profile: open.challenge.profile,
            outcome,
            by: None,
        });
        true
    }

    
    
    async fn ask<T>(
        &self,
        prompt: &PromptContext,
        kind: ChallengeKind,
        reply: impl FnOnce(oneshot::Sender<T>) -> Reply,
    ) -> Result<T, Outcome> {
        let (tx, mut rx) = oneshot::channel();
        let id = {
            let mut g = lock(&self.inner);
            if g.cancelled.contains(&prompt.attempt) {
                return audit::observe(
                    Err(Outcome::Cancelled),
                    "connection",
                    "ask",
                    file!(),
                    line!(),
                );
            }
            g.next_id += 1;
            let id = g.next_id;
            g.open.push(Open {
                challenge: Challenge {
                    id,
                    attempt: prompt.attempt,
                    profile: prompt.profile.clone(),
                    client: prompt.client.clone(),
                    created: SystemTime::now(),
                    kind,
                },
                reply: reply(tx),
            });
            id
        };
        self.emit(ChallengeEvent::Pending {
            id,
            attempt: prompt.attempt,
            profile: prompt.profile.clone(),
        });
        let mut guard = Withdraw {
            reg: self,
            id,
            attempt: prompt.attempt,
            armed: true,
        };
        let result = tokio::select! {
            r = &mut rx => r.map_err(|_| Outcome::Cancelled),
            _ = tokio::time::sleep(prompt.wait) => {
                if self.withdraw(id, prompt.attempt, Outcome::TimedOut) {
                    Err(Outcome::TimedOut)
                } else {
                    
                    rx.await.map_err(|_| Outcome::Cancelled)
                }
            }
        };
        guard.armed = false;
        result
    }

    
    
    
    pub async fn ask_host_key(
        &self,
        prompt: &PromptContext,
        facts: HostKeyFacts,
        question: HostKeyQuestion,
    ) -> Outcome {
        match audit::observe(
            self.ask(
                prompt,
                ChallengeKind::HostKey { facts, question },
                Reply::HostKey,
            )
            .await,
            "connection",
            "ask_host_key",
            file!(),
            line!(),
        ) {
            Ok(a) => Outcome::Answered(a),
            Err(o) => o,
        }
    }

    
    pub async fn ask_auth(&self, prompt: &PromptContext, question: AuthQuestion) -> AuthOutcome {
        match audit::observe(
            self.ask(prompt, ChallengeKind::Auth(question), Reply::Auth)
                .await,
            "connection",
            "ask_auth",
            file!(),
            line!(),
        ) {
            
            Ok(AuthAnswer::Cancel) => AuthOutcome::Cancelled,
            Ok(a) => AuthOutcome::Answered(a),
            Err(Outcome::TimedOut) => AuthOutcome::TimedOut,
            Err(_) => AuthOutcome::Cancelled,
        }
    }
}


struct Withdraw<'a> {
    reg: &'a Challenges,
    id: u64,
    attempt: u64,
    armed: bool,
}

impl Drop for Withdraw<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.reg.withdraw(self.id, self.attempt, Outcome::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(sha: &str) -> HostKeyFacts {
        HostKeyFacts {
            host: "127.0.0.1".into(),
            port: 22,
            algorithm: "Ed25519".into(),
            bits: Some(256),
            sha256: sha.into(),
            md5: String::new(),
            bubblebabble: String::new(),
        }
    }

    fn recorder(reg: &Challenges) -> Arc<Mutex<Vec<ChallengeEvent>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        reg.set_listener(move |e| lock(&s2).push(e.clone()));
        seen
    }

    async fn wait_open(reg: &Challenges) -> Challenge {
        for _ in 0..200 {
            if let Some(c) = reg.pending().into_iter().next() {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("no challenge opened");
    }

    #[test]
    fn bubblebabble_matches_the_published_vectors() {
        assert_eq!(bubblebabble(b""), "xexax");
        assert_eq!(
            bubblebabble(b"1234567890"),
            "xesef-disof-gytuf-katof-movif-baxux"
        );
        assert_eq!(bubblebabble(b"Pineapple"), "xigak-nyryk-humil-bosek-sonax");
    }

    #[test]
    fn facts_describe_the_key() {
        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let public = key.public_key().clone();
        let f = HostKeyFacts::from_key("h", 2222, &public);
        assert_eq!((f.algorithm.as_str(), f.bits), ("Ed25519", Some(256)));
        assert_eq!(
            format!("SHA256:{}", f.sha256),
            crate::known_hosts::fingerprint(&public)
        );
        assert_eq!(
            f.md5.split(':').count(),
            16,
            "MD5 is 16 colon-separated bytes"
        );
        assert_eq!(
            f.bubblebabble.split('-').count(),
            11,
            "SHA-1 encodes to 11 groups, as in the reference"
        );
    }

    #[tokio::test]
    async fn an_answer_resolves_the_waiting_question() {
        let reg = Challenges::new();
        let seen = recorder(&reg);
        let attempt = reg.new_attempt();
        let prompt = HostKeyPrompt::new(reg.clone(), attempt, "web");
        let r2 = reg.clone();
        let waiter = tokio::spawn(async move {
            r2.ask_host_key(&prompt, facts("abc"), HostKeyQuestion::Unknown)
                .await
        });
        let c = wait_open(&reg).await;
        assert_eq!((c.attempt, c.profile.as_str()), (attempt, "web"));
        assert_eq!(
            reg.answer(
                c.id,
                Answer::HostKey {
                    sha256: "zzz".into(),
                    answer: HostKeyAnswer::AcceptOnce
                },
                None
            ),
            Err(AnswerError::FingerprintMismatch),
            "an answer about another key is refused and the question stays open"
        );
        assert_eq!(reg.pending().len(), 1);
        reg.answer(
            c.id,
            Answer::HostKey {
                sha256: "SHA256:abc".into(),
                answer: HostKeyAnswer::AcceptOnce,
            },
            Some("gui"),
        )
        .expect("answer");
        assert_eq!(
            waiter.await.expect("join"),
            Outcome::Answered(HostKeyAnswer::AcceptOnce)
        );
        assert_eq!(
            reg.answer(
                c.id,
                Answer::HostKey {
                    sha256: "abc".into(),
                    answer: HostKeyAnswer::Cancel
                },
                None
            ),
            Err(AnswerError::Stale),
            "the first answer wins"
        );
        assert_eq!(
            reg.answer(
                99,
                Answer::HostKey {
                    sha256: "abc".into(),
                    answer: HostKeyAnswer::Cancel
                },
                None
            ),
            Err(AnswerError::Unknown)
        );
        assert!(reg.pending().is_empty());
        let ev = lock(&seen).clone();
        assert_eq!(
            ev[0],
            ChallengeEvent::Pending {
                id: c.id,
                attempt,
                profile: "web".into()
            }
        );
        assert_eq!(
            ev[1],
            ChallengeEvent::Resolved {
                id: c.id,
                attempt,
                profile: "web".into(),
                outcome: Outcome::Answered(HostKeyAnswer::AcceptOnce),
                by: Some("gui".into()),
            }
        );
    }

    #[tokio::test]
    async fn cancelling_the_attempt_cancels_now_and_later() {
        let reg = Challenges::new();
        let attempt = reg.new_attempt();
        let prompt = HostKeyPrompt::new(reg.clone(), attempt, "web");
        let (r2, p2) = (reg.clone(), prompt.clone());
        let waiter = tokio::spawn(async move {
            r2.ask_host_key(&p2, facts("abc"), HostKeyQuestion::Unknown)
                .await
        });
        wait_open(&reg).await;
        assert!(reg.cancel_attempt(attempt));
        assert_eq!(waiter.await.expect("join"), Outcome::Cancelled);
        assert!(!reg.cancel_attempt(attempt), "already cancelled");
        assert!(!reg.cancel_attempt(42), "never issued");
        assert_eq!(
            reg.ask_host_key(&prompt, facts("abc"), HostKeyQuestion::Unknown)
                .await,
            Outcome::Cancelled
        );
        assert!(reg.pending().is_empty());
    }

    #[tokio::test]
    async fn unanswered_questions_time_out_and_dropped_ones_withdraw() {
        let reg = Challenges::new();
        let seen = recorder(&reg);
        let mut prompt = HostKeyPrompt::new(reg.clone(), reg.new_attempt(), "web");
        prompt.wait = Duration::from_millis(30);
        assert_eq!(
            reg.ask_host_key(&prompt, facts("abc"), HostKeyQuestion::Unknown)
                .await,
            Outcome::TimedOut
        );
        assert!(reg.pending().is_empty());

        prompt.wait = Duration::from_secs(60);
        let (r2, p2) = (reg.clone(), prompt.clone());
        let waiter = tokio::spawn(async move {
            r2.ask_host_key(&p2, facts("abc"), HostKeyQuestion::Unknown)
                .await
        });
        wait_open(&reg).await;
        waiter.abort();
        let _ = waiter.await;
        assert!(
            reg.pending().is_empty(),
            "an abandoned question does not linger"
        );
        let outcomes: Vec<_> = lock(&seen)
            .iter()
            .filter_map(|e| match e {
                ChallengeEvent::Resolved { outcome, .. } => Some(*outcome),
                _ => None,
            })
            .collect();
        assert_eq!(outcomes, [Outcome::TimedOut, Outcome::Cancelled]);
    }
}

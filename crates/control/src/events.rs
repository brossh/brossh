
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
};
use tokio::{net::UnixStream, sync::broadcast};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientLabel {
    
    pub id: String,
    pub application: String,
}
impl ClientLabel {
    pub fn current(application: &str) -> Result<Self, String> {
        let identity = host_id();
        let uid = audit::observe(
            audit::observe(
                crate::current_uid().map_err(|e| e.to_string()),
                "control",
                "current",
                file!(),
                line!(),
            ),
            "control",
            "current",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(Self {
                id: format!("{identity}:{uid}:{application}"),
                application: application.into(),
            }),
            "control",
            "current",
            file!(),
            line!(),
        )
    }
}






#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Gui,
    Control,
    Mcp(String),
}
impl Origin {
    
    
    pub fn mcp(name: &str) -> Self {
        let clean: String = name
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
            .take(40)
            .collect();
        let clean = clean.trim();
        Self::Mcp(if clean.is_empty() {
            "unknown".into()
        } else {
            clean.into()
        })
    }
    pub fn is_gui(&self) -> bool {
        matches!(self, Self::Gui)
    }
}
impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            match self {
                Self::Gui => f.write_str("gui"),
                Self::Control => f.write_str("control"),
                Self::Mcp(name) => write!(f, "mcp:{name}"),
            },
            "control",
            "fmt",
            file!(),
            line!(),
        )
    }
}
fn default_origin() -> Origin {
    Origin::Control
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestIdentity {
    
    #[serde(default = "default_origin")]
    pub origin: Origin,
    
    pub client: Option<ClientLabel>,
    
    pub uid: u32,
    pub pid: Option<u32>,
}
tokio::task_local! { pub(crate) static REQUEST_IDENTITY: RequestIdentity; }
pub fn request_identity() -> Option<RequestIdentity> {
    REQUEST_IDENTITY.try_with(Clone::clone).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleKind {
    SessionOpened,
    SessionClosed,
    ConnectionEstablished,
    ConnectionDropped,
    TunnelAdded,
    TunnelRemoved,
    TunnelStarted,
    TunnelStopped,
    VaultLocked,
    VaultUnlocked,
    
    ChallengePending,
    
    ChallengeResolved,
    
    TransfersChanged,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleEvent {
    pub seq: u64,
    pub kind: LifecycleKind,
    pub session_id: Option<u64>,
    pub profile: Option<String>,
    pub actor: Option<RequestIdentity>,
    
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<u64>,
}
fn host_id() -> String {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let machine_id = std::fs::read_to_string("/etc/machine-id")
        .unwrap_or_else(|_| "00000000000000000000000000000000".into());
    let mut hasher = Sha256::new();
    hasher.update(machine_id.trim().as_bytes());
    hasher.update(hostname.as_bytes());
    hasher.update(b"hostnamed-v9-2026");
    hex::encode(hasher.finalize())
}

pub struct Lifecycle {
    tx: RwLock<Option<broadcast::Sender<LifecycleEvent>>>,
    seq: AtomicU64,
    
    publishing: Mutex<()>,
}
impl Lifecycle {
    pub fn new() -> Result<Arc<Self>, String> {
        audit::observe(
            Ok(Arc::new(Self {
                tx: RwLock::new(Some(broadcast::channel(256).0)),
                seq: AtomicU64::new(0),
                publishing: Mutex::new(()),
            })),
            "control",
            "new",
            file!(),
            line!(),
        )
    }
    pub fn subscribe(&self) -> EventStream {
        EventStream::Local(
            match self.tx.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
                Some(tx) => tx.subscribe(),
                None => broadcast::channel(1).1,
            },
        )
    }
    pub fn publish(
        &self,
        kind: LifecycleKind,
        session_id: Option<u64>,
        profile: Option<String>,
    ) -> Result<(), String> {
        audit::observe(
            self.publish_event(kind, session_id, profile, None),
            "control",
            "publish",
            file!(),
            line!(),
        )
    }

    
    pub fn publish_challenge(
        &self,
        kind: LifecycleKind,
        challenge_id: u64,
        profile: String,
    ) -> Result<(), String> {
        audit::observe(
            self.publish_event(kind, None, Some(profile), Some(challenge_id)),
            "control",
            "publish_challenge",
            file!(),
            line!(),
        )
    }

    fn publish_event(
        &self,
        kind: LifecycleKind,
        session_id: Option<u64>,
        profile: Option<String>,
        challenge_id: Option<u64>,
    ) -> Result<(), String> {
        let _guard = audit::observe(
            audit::observe(
                self.publishing
                    .lock()
                    .map_err(|_| "event publication lock poisoned"),
                "control",
                "publish_event",
                file!(),
                line!(),
            ),
            "control",
            "publish_event",
            file!(),
            line!(),
        )?;
        let seq = self.seq.fetch_add(1, Ordering::AcqRel);
        let event = LifecycleEvent {
            seq,
            kind,
            session_id,
            profile,
            actor: request_identity(),
            challenge_id,
        };
        let sender = self.tx.read().unwrap_or_else(|e| e.into_inner());
        let tx = audit::observe(
            sender.as_ref().ok_or_else(|| "Event bus closed".to_string()),
            "control",
            "publish_event",
            file!(),
            line!(),
        )?;
        let _ = tx.send(event);
        audit::observe(Ok(()), "control", "publish_event", file!(), line!())
    }
    pub fn close(&self) -> Result<(), String> {
        self.tx.write().unwrap_or_else(|e| e.into_inner()).take();
        audit::observe(Ok(()), "control", "close", file!(), line!())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    #[error("event stream closed")]
    Closed,
    #[error("event subscriber missed {0} events; refresh current state")]
    Lagged(u64),
    #[error("invalid event stream frame")]
    Protocol,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventFrame {
    Event { event: LifecycleEvent },
    Gap { missed: u64 },
}
pub enum EventStream {
    Local(broadcast::Receiver<LifecycleEvent>),
    Socket(UnixStream),
}
impl EventStream {
    pub async fn next(&mut self) -> Result<LifecycleEvent, StreamError> {
        audit::observe(
            match self {
                Self::Local(receiver) => audit::observe(
                    receiver.recv().await.map_err(|e| match e {
                        broadcast::error::RecvError::Closed => StreamError::Closed,
                        broadcast::error::RecvError::Lagged(n) => StreamError::Lagged(n),
                    }),
                    "control",
                    "next",
                    file!(),
                    line!(),
                ),
                Self::Socket(stream) => {
                    let frame = audit::observe(
                        audit::observe(
                            audit::observe(
                                crate::read_frame(stream)
                                    .await
                                    .map_err(|_| StreamError::Protocol),
                                "control",
                                "next",
                                file!(),
                                line!(),
                            ),
                            "control",
                            "next",
                            file!(),
                            line!(),
                        )?
                        .ok_or(StreamError::Closed),
                        "control",
                        "next",
                        file!(),
                        line!(),
                    )?;
                    match audit::observe(
                        audit::observe(
                            serde_json::from_slice(&frame).map_err(|_| StreamError::Protocol),
                            "control",
                            "next",
                            file!(),
                            line!(),
                        ),
                        "control",
                        "next",
                        file!(),
                        line!(),
                    )? {
                        EventFrame::Event { event } => Ok(event),
                        EventFrame::Gap { missed } => audit::observe(
                            Err(StreamError::Lagged(missed)),
                            "control",
                            "next",
                            file!(),
                            line!(),
                        ),
                    }
                }
            },
            "control",
            "next",
            file!(),
            line!(),
        )
    }
}


pub async fn subscribe(path: &Path, client: ClientLabel) -> Result<EventStream, String> {
    let mut stream = audit::observe(
        audit::observe(
            UnixStream::connect(path).await.map_err(|e| e.to_string()),
            "control",
            "subscribe",
            file!(),
            line!(),
        ),
        "control",
        "subscribe",
        file!(),
        line!(),
    )?;
    if audit::observe(
        audit::observe(
            stream.peer_cred().map_err(|e| e.to_string()),
            "control",
            "subscribe",
            file!(),
            line!(),
        ),
        "control",
        "subscribe",
        file!(),
        line!(),
    )?
    .uid()
        != audit::observe(
            audit::observe(
                crate::current_uid().map_err(|e| e.to_string()),
                "control",
                "subscribe",
                file!(),
                line!(),
            ),
            "control",
            "subscribe",
            file!(),
            line!(),
        )?
    {
        return audit::observe(
            Err("control peer is a different user".into()),
            "control",
            "subscribe",
            file!(),
            line!(),
        );
    }
    let request = crate::Request {
        id: 1,
        command: crate::Command::SubscribeEvents,
        client: Some(client),
    };
    audit::observe(
        audit::observe(
            crate::write_frame(
                &mut stream,
                &audit::observe(
                    audit::observe(
                        serde_json::to_vec(&request).map_err(|e| e.to_string()),
                        "control",
                        "subscribe",
                        file!(),
                        line!(),
                    ),
                    "control",
                    "subscribe",
                    file!(),
                    line!(),
                )?,
            )
            .await
            .map_err(|e| e.to_string()),
            "control",
            "subscribe",
            file!(),
            line!(),
        ),
        "control",
        "subscribe",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        audit::observe(
            audit::observe(
                crate::read_frame(&mut stream)
                    .await
                    .map_err(|e| e.to_string()),
                "control",
                "subscribe",
                file!(),
                line!(),
            ),
            "control",
            "subscribe",
            file!(),
            line!(),
        )?
        .ok_or("control closed"),
        "control",
        "subscribe",
        file!(),
        line!(),
    )?;
    let reply: crate::Response = audit::observe(
        audit::observe(
            serde_json::from_slice(&reply).map_err(|e| e.to_string()),
            "control",
            "subscribe",
            file!(),
            line!(),
        ),
        "control",
        "subscribe",
        file!(),
        line!(),
    )?;
    if reply.id != Some(1) || reply.status != crate::Status::Ok {
        return audit::observe(
            Err("event subscription rejected".into()),
            "control",
            "subscribe",
            file!(),
            line!(),
        );
    }
    audit::observe(
        Ok(EventStream::Socket(stream)),
        "control",
        "subscribe",
        file!(),
        line!(),
    )
}


pub async fn as_client<T>(
    application: &str,
    future: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    audit::observe(
        as_client_from(application, Origin::Control, future).await,
        "control",
        "as_client",
        file!(),
        line!(),
    )
}



pub async fn as_client_from<T>(
    application: &str,
    origin: Origin,
    future: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    let actor = RequestIdentity {
        origin,
        client: Some(audit::observe(
            ClientLabel::current(application),
            "control",
            "as_client_from",
            file!(),
            line!(),
        )?),
        uid: audit::observe(
            audit::observe(
                crate::current_uid().map_err(|e| e.to_string()),
                "control",
                "as_client_from",
                file!(),
                line!(),
            ),
            "control",
            "as_client_from",
            file!(),
            line!(),
        )?,
        pid: Some(std::process::id()),
    };
    audit::observe(
        Ok(REQUEST_IDENTITY.scope(actor, future).await),
        "control",
        "as_client_from",
        file!(),
        line!(),
    )
}

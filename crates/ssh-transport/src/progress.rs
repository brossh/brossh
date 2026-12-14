






use std::fmt;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectEvent {
    Connecting {
        host: String,
        port: u16,
    },
    
    Connected,
    
    HostKeyReceived {
        algorithm: String,
        bits: Option<u32>,
        sha256: String,
    },
    
    HostKeyTrusted,
    
    HostKeyAccepted {
        saved: bool,
    },
    AuthAttempt {
        method: &'static str,
    },
    AuthRejected {
        method: &'static str,
    },
    Authenticated,
}

impl fmt::Display for ConnectEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectEvent::Connecting { host, port } => {
                write!(f, "Connecting to {host}:{port}.")
            }
            ConnectEvent::Connected => f.write_str("Connection established."),
            ConnectEvent::HostKeyReceived {
                algorithm,
                bits,
                sha256,
            } => {
                audit::observe(
                    write!(
                        f,
                        "Received host key from the server. Algorithm: {algorithm}"
                    ),
                    "connection",
                    "fmt",
                    file!(),
                    line!(),
                )?;
                if let Some(bits) = bits {
                    audit::observe(
                        write!(f, ", size: {bits} bits"),
                        "connection",
                        "fmt",
                        file!(),
                        line!(),
                    )?;
                }
                write!(f, ", SHA-256 fingerprint: {sha256}.")
            }
            ConnectEvent::HostKeyTrusted => {
                f.write_str("Host key verified: it is in the trusted keys.")
            }
            ConnectEvent::HostKeyAccepted { saved: true } => {
                f.write_str("Host key accepted and saved.")
            }
            ConnectEvent::HostKeyAccepted { saved: false } => {
                f.write_str("Host key accepted for this connection.")
            }
            ConnectEvent::AuthAttempt { method } => {
                write!(f, "Attempting {method} authentication.")
            }
            ConnectEvent::AuthRejected { method } => {
                write!(f, "The server rejected {method} authentication.")
            }
            ConnectEvent::Authenticated => f.write_str("Authentication completed."),
        }
    }
}


#[derive(Clone)]
pub struct Progress(pub Arc<dyn Fn(&ConnectEvent) + Send + Sync>);

impl Progress {
    pub fn new(f: impl Fn(&ConnectEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub(crate) fn emit(this: &Option<Progress>, event: ConnectEvent) {
        if let Some(p) = this {
            (p.0)(&event);
        }
    }
}

impl fmt::Debug for Progress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Progress")
    }
}

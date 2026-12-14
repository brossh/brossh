








use std::io;

use crate::known_hosts::HostKeyVerdict;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    
    #[error("could not connect to {host}:{port}: {source}")]
    Connect {
        host: String,
        port: u16,
        #[source]
        source: io::Error,
    },

    
    #[error("timed out while {0}")]
    Timeout(&'static str),

    
    #[error("ssh protocol error: {0}")]
    Protocol(String),

    
    #[error("server refused authentication for user '{user}' (server still accepts: {remaining})")]
    AuthRejected { user: String, remaining: String },

    
    #[error(
        "host key for {host} has changed: known {expected}, presented {presented}; \
         refusing to connect (accept the new key explicitly if this change is expected)"
    )]
    HostKeyMismatch {
        host: String,
        expected: String,
        presented: String,
    },

    
    #[error("host key for {host} is not known ({presented}) and the policy requires a known key")]
    HostKeyUnknown { host: String, presented: String },

    
    #[error("authentication cancelled{}", if *timed_out { ": nobody answered in time" } else { "" })]
    AuthCancelled { timed_out: bool },

    
    #[error("host key for {host} ({presented}) was not accepted{}", if *timed_out { ": nobody answered in time" } else { "" })]
    HostKeyDeclined {
        host: String,
        presented: String,
        timed_out: bool,
    },

    
    #[error("known-hosts store {path}: {source}")]
    KnownHostsIo {
        path: String,
        #[source]
        source: io::Error,
    },

    
    #[error("known-hosts store, line {line}: {reason}")]
    KnownHostsFormat { line: usize, reason: String },

    
    #[error("private key could not be used: {0}")]
    Key(String),

    
    #[error("ssh agent: {0}")]
    Agent(String),

    
    #[error("authentication setup: {0}")]
    AuthSetup(String),

    
    #[error("connection to the server was lost: {0}")]
    ConnectionLost(String),

    
    #[error("channel error: {0}")]
    Channel(String),

    
    #[error("invalid forwarding rule: {0}")]
    InvalidRule(String),

    
    #[error("could not listen on {addr}: {source}")]
    Bind {
        addr: String,
        #[source]
        source: io::Error,
    },

    
    #[error("server refused to listen on {addr}")]
    RemoteForwardRefused { addr: String },

    
    #[error("sftp {op} '{path}': {kind}")]
    Sftp {
        op: &'static str,
        path: String,
        kind: SftpErrorKind,
    },

    
    #[error("local file {path}: {source}")]
    LocalIo {
        path: String,
        #[source]
        source: io::Error,
    },

    
    #[error("profile: {0}")]
    Profile(String),
}


#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SftpErrorKind {
    #[error("no such file or directory")]
    NotFound,
    #[error("permission denied")]
    PermissionDenied,
    #[error("operation failed on the server: {0}")]
    Failure(String),
    #[error("operation not supported by the server")]
    Unsupported,
    #[error("timed out")]
    Timeout,
    #[error("connection problem: {0}")]
    Connection(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

pub type Result<T> = std::result::Result<T, TransportError>;

impl TransportError {
    
    
    pub fn is_auth_rejected(&self) -> bool {
        matches!(self, TransportError::AuthRejected { .. })
    }

    
    pub fn is_host_key_problem(&self) -> bool {
        matches!(
            self,
            TransportError::HostKeyMismatch { .. }
                | TransportError::HostKeyUnknown { .. }
                | TransportError::HostKeyDeclined { .. }
        )
    }

    
    pub fn is_connection_failure(&self) -> bool {
        matches!(
            self,
            TransportError::Connect { .. }
                | TransportError::Timeout(_)
                | TransportError::Protocol(_)
                | TransportError::ConnectionLost(_)
        )
    }
}






pub fn map_russh_error(err: russh::Error, verdict: Option<&HostKeyVerdict>) -> TransportError {
    if let Some(v) = verdict {
        match v {
            HostKeyVerdict::Mismatch {
                host,
                expected,
                presented,
            } => {
                return TransportError::HostKeyMismatch {
                    host: host.clone(),
                    expected: expected.clone(),
                    presented: presented.clone(),
                }
            }
            HostKeyVerdict::UnknownRefused { host, presented } => {
                return TransportError::HostKeyUnknown {
                    host: host.clone(),
                    presented: presented.clone(),
                }
            }
            HostKeyVerdict::Declined {
                host,
                presented,
                timed_out,
            } => {
                return TransportError::HostKeyDeclined {
                    host: host.clone(),
                    presented: presented.clone(),
                    timed_out: *timed_out,
                }
            }
            HostKeyVerdict::StoreFailed(msg) => {
                return TransportError::Protocol(format!(
                    "host key accepted but could not be recorded: {msg}"
                ))
            }
            HostKeyVerdict::Trusted | HostKeyVerdict::Learned | HostKeyVerdict::AcceptedOnce => {}
        }
    }
    match err {
        russh::Error::Disconnect
        | russh::Error::HUP
        | russh::Error::SendError
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout => TransportError::ConnectionLost(err.to_string()),
        russh::Error::ConnectionTimeout => TransportError::Timeout("connecting"),
        russh::Error::IO(e) => TransportError::ConnectionLost(e.to_string()),
        russh::Error::Elapsed(_) => TransportError::Timeout("waiting for the server"),
        russh::Error::ChannelOpenFailure(reason) => {
            TransportError::Channel(format!("server refused to open channel: {reason:?}"))
        }
        russh::Error::RequestDenied => TransportError::Channel("request denied by server".into()),
        russh::Error::Keys(e) => TransportError::Key(e.to_string()),
        other => TransportError::Protocol(other.to_string()),
    }
}


pub fn map_sftp_error(
    op: &'static str,
    path: &str,
    err: russh_sftp::client::error::Error,
) -> TransportError {
    use russh_sftp::client::error::Error as E;
    use russh_sftp::protocol::StatusCode;
    let kind = match err {
        E::Status(status) => match status.status_code {
            StatusCode::NoSuchFile => SftpErrorKind::NotFound,
            StatusCode::PermissionDenied => SftpErrorKind::PermissionDenied,
            StatusCode::OpUnsupported => SftpErrorKind::Unsupported,
            StatusCode::NoConnection | StatusCode::ConnectionLost => {
                SftpErrorKind::Connection(status.error_message)
            }
            StatusCode::BadMessage => SftpErrorKind::Protocol(status.error_message),
            StatusCode::Ok | StatusCode::Eof | StatusCode::Failure => {
                SftpErrorKind::Failure(status.error_message)
            }
        },
        E::IO(msg) => SftpErrorKind::Connection(msg),
        E::Timeout => SftpErrorKind::Timeout,
        E::Limited(msg) => SftpErrorKind::Failure(msg),
        E::UnexpectedPacket => SftpErrorKind::Protocol("unexpected packet".into()),
        E::UnexpectedBehavior(msg) => SftpErrorKind::Protocol(msg),
    };
    TransportError::Sftp {
        op,
        path: path.to_string(),
        kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::protocol::{Status, StatusCode};

    fn status(code: StatusCode) -> russh_sftp::client::error::Error {
        russh_sftp::client::error::Error::Status(Status {
            id: 1,
            status_code: code,
            error_message: "msg".into(),
            language_tag: "en".into(),
        })
    }

    #[test]
    fn unknown_key_with_mismatch_verdict_becomes_host_key_mismatch() {
        let verdict = HostKeyVerdict::Mismatch {
            host: "h:22".into(),
            expected: "SHA256:old".into(),
            presented: "SHA256:new".into(),
        };
        let e = map_russh_error(russh::Error::UnknownKey, Some(&verdict));
        assert!(e.is_host_key_problem());
        assert!(!e.is_auth_rejected());
        assert!(!e.is_connection_failure());
        match e {
            TransportError::HostKeyMismatch {
                expected,
                presented,
                ..
            } => {
                assert_eq!(expected, "SHA256:old");
                assert_eq!(presented, "SHA256:new");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unknown_refused_verdict_becomes_host_key_unknown() {
        let verdict = HostKeyVerdict::UnknownRefused {
            host: "h:22".into(),
            presented: "SHA256:x".into(),
        };
        let e = map_russh_error(russh::Error::UnknownKey, Some(&verdict));
        assert!(matches!(e, TransportError::HostKeyUnknown { .. }));
    }

    #[test]
    fn trusted_verdict_does_not_mask_the_real_error() {
        let e = map_russh_error(russh::Error::Disconnect, Some(&HostKeyVerdict::Trusted));
        assert!(matches!(e, TransportError::ConnectionLost(_)));
        assert!(e.is_connection_failure());
    }

    #[test]
    fn transport_errors_map_to_connection_failures() {
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(map_russh_error(russh::Error::IO(io), None).is_connection_failure());
        assert!(map_russh_error(russh::Error::HUP, None).is_connection_failure());
        assert!(matches!(
            map_russh_error(russh::Error::ConnectionTimeout, None),
            TransportError::Timeout(_)
        ));
        assert!(matches!(
            map_russh_error(russh::Error::Kex, None),
            TransportError::Protocol(_)
        ));
    }

    #[test]
    fn request_denied_is_a_channel_error_not_a_connection_failure() {
        let e = map_russh_error(russh::Error::RequestDenied, None);
        assert!(matches!(e, TransportError::Channel(_)));
        assert!(!e.is_connection_failure());
    }

    #[test]
    fn auth_rejected_is_classified_as_auth() {
        let e = TransportError::AuthRejected {
            user: "u".into(),
            remaining: "publickey".into(),
        };
        assert!(e.is_auth_rejected());
        assert!(!e.is_connection_failure());
        assert!(!e.is_host_key_problem());
    }

    #[test]
    fn sftp_status_codes_map_to_kinds() {
        let cases = [
            (StatusCode::NoSuchFile, SftpErrorKind::NotFound),
            (
                StatusCode::PermissionDenied,
                SftpErrorKind::PermissionDenied,
            ),
            (StatusCode::OpUnsupported, SftpErrorKind::Unsupported),
            (StatusCode::Failure, SftpErrorKind::Failure("msg".into())),
            (
                StatusCode::ConnectionLost,
                SftpErrorKind::Connection("msg".into()),
            ),
        ];
        for (code, want) in cases {
            match map_sftp_error("stat", "/x", status(code)) {
                TransportError::Sftp { op, path, kind } => {
                    assert_eq!(op, "stat");
                    assert_eq!(path, "/x");
                    assert_eq!(kind, want);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        match map_sftp_error("read", "/y", russh_sftp::client::error::Error::Timeout) {
            TransportError::Sftp { kind, .. } => {
                assert_eq!(kind, SftpErrorKind::Timeout)
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

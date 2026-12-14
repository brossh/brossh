
use rmcp::schemars::{self, JsonSchema};
use serde::{Deserialize, Serialize};
use std::fmt;


#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct CommandText(pub String);
impl fmt::Debug for CommandText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        audit::observe(
            f.write_str("[REDACTED command]"),
            "mcp",
            "fmt",
            file!(),
            line!(),
        )
    }
}



#[derive(Clone, Serialize, JsonSchema)]
pub struct PublicKeyText {
    format: KeyFormat,
    text: String,
}
impl fmt::Debug for PublicKeyText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        audit::observe(
            f.debug_struct("PublicKeyText")
                .field("format", &self.format)
                .finish_non_exhaustive(),
            "mcp",
            "fmt",
            file!(),
            line!(),
        )
    }
}
impl PublicKeyText {
    pub fn parse(format: KeyFormat, text: String) -> Result<Self, crate::backend::CoreError> {
        let mut public = audit::observe(
            audit::observe(
                keyring::import_public(&text, format.into())
                    .map_err(|_| crate::backend::CoreError::InvalidPublicKey),
                "mcp",
                "parse",
                file!(),
                line!(),
            ),
            "mcp",
            "parse",
            file!(),
            line!(),
        )?;
        public.set_comment("");
        let text = audit::observe(
            audit::observe(
                keyring::export_public(&public, format.into())
                    .map_err(|_| crate::backend::CoreError::InvalidPublicKey),
                "mcp",
                "parse",
                file!(),
                line!(),
            ),
            "mcp",
            "parse",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(Self { format, text }), "mcp", "parse", file!(), line!())
    }
    pub fn text(&self) -> &str {
        &self.text
    }
}
impl<'de> Deserialize<'de> for PublicKeyText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            format: KeyFormat,
            text: String,
        }
        let wire = audit::observe(
            Wire::deserialize(deserializer),
            "mcp",
            "deserialize",
            file!(),
            line!(),
        )?;
        audit::observe(
            Self::parse(wire.format, wire.text).map_err(serde::de::Error::custom),
            "mcp",
            "deserialize",
            file!(),
            line!(),
        )
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyFormat {
    OpenSsh,
    Rfc4716,
    Pem,
}
impl From<KeyFormat> for keyring::PublicFormat {
    fn from(f: KeyFormat) -> Self {
        match f {
            KeyFormat::OpenSsh => Self::OpenSsh,
            KeyFormat::Rfc4716 => Self::Rfc4716,
            KeyFormat::Pem => Self::Pem,
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
}
impl From<KeyAlgorithm> for keyring::KeyType {
    fn from(k: KeyAlgorithm) -> Self {
        match k {
            KeyAlgorithm::Ed25519 => Self::Ed25519,
            KeyAlgorithm::Rsa2048 => Self::Rsa2048,
            KeyAlgorithm::Rsa3072 => Self::Rsa3072,
            KeyAlgorithm::Rsa4096 => Self::Rsa4096,
            KeyAlgorithm::EcdsaP256 => Self::EcdsaP256,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileSummary {
    pub name: String,
    pub host: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileList {
    pub profiles: Vec<ProfileSummary>,
}
pub use brossh_control::api::{ProfileInfo as PublicProfile, SessionInfo};
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionList {
    pub sessions: Vec<SessionInfo>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Acknowledged {
    pub success: bool,
}


/// A dangerous action held for a human decision. This is a normal tool result,
/// not an error: nothing went wrong, the action is simply waiting.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PendingApproval {
    /// Always "pending_approval".
    pub status: String,
    /// Poll get_action with this ID.
    pub action_id: String,
    /// Why the BroSSH safety check held it.
    pub reason: String,
    /// What the agent must do next.
    pub message: String,
}
impl PendingApproval {
    pub fn new(action_id: String, reason: String) -> Self {
        Self {
            status: "pending_approval".into(),
            message: format!(
                "Held for human approval in the BroSSH GUI ({reason}). It has NOT run. Call get_action with action_id {action_id} and wait_seconds (up to 100) to get the decision and the output. Do not resend, rephrase or split it to get around the check; if it is rejected, explain to the human and ask how to proceed."
            ),
            action_id,
            reason,
        }
    }
}

/// run_command result: either the command output (status "completed") or a
/// pending approval (status "pending_approval", nothing ran).
#[derive(Clone, Serialize, Deserialize, JsonSchema)]
pub struct CommandResult {
    /// "completed" or "pending_approval".
    pub status: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub truncated: bool,
    /// Present when status is "pending_approval".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
impl CommandResult {
    pub fn done(out: CommandOutput) -> Self {
        Self { status: "completed".into(), stdout: out.stdout, stderr: out.stderr, exit_code: out.exit_code, truncated: out.truncated, action_id: None, reason: None, message: None }
    }
    pub fn pending(p: PendingApproval) -> Self {
        Self { status: p.status, stdout: String::new(), stderr: String::new(), exit_code: None, truncated: false, action_id: Some(p.action_id), reason: Some(p.reason), message: Some(p.message) }
    }
}

/// Result of a write_terminal or remote file change: done (success true) or
/// held for approval (success false, status "pending_approval").
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionAck {
    /// true when the action was carried out; false when it is held for approval.
    pub success: bool,
    /// "completed" or "pending_approval".
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
impl ActionAck {
    pub fn done(ack: Acknowledged) -> Self {
        Self { success: ack.success, status: "completed".into(), action_id: None, reason: None, message: None }
    }
    pub fn pending(p: PendingApproval) -> Self {
        Self { success: false, status: p.status, action_id: Some(p.action_id), reason: Some(p.reason), message: Some(p.message) }
    }
}

#[derive(Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub truncated: bool,
}
impl fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        audit::observe(
            f.write_str("CommandOutput([REDACTED remote output])"),
            "mcp",
            "fmt",
            file!(),
            line!(),
        )
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub name: String,
    pub size: Option<u64>,
    pub is_directory: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileList {
    pub entries: Vec<FileEntry>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferResult {
    pub local_path: String,
    pub remote_path: String,
    pub bytes: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelInfo {
    pub id: String,
    pub session_id: u64,
    #[schemars(schema_with = "direction_schema")]
    pub direction: TunnelDirection,
    pub bind_address: String,
    pub bind_port: u16,
    pub target: Option<String>,
    pub state: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelList {
    pub tunnels: Vec<TunnelInfo>,
}
pub type TunnelDirection = vault_core::ForwardDirection;
pub fn direction_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"string","enum":["local","remote","dynamic"]})
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyInfo {
    /// Stable vault identifier accepted by key tools and profile.key_id.
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub public_keys: Vec<PublicKeyText>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyList {
    pub keys: Vec<KeyInfo>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLog {
    pub session_id: u64,
    pub transcript: String,
    pub truncated: bool,
}
impl fmt::Debug for SessionLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        audit::observe(
            f.write_str("SessionLog([REDACTED transcript])"),
            "mcp",
            "fmt",
            file!(),
            line!(),
        )
    }
}



#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChallengeList {
    pub challenges: Vec<brossh_control::api::ChallengeInfo>,
}


#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TransferQueueList {
    pub transfers: Vec<brossh_control::api::QueuedTransferInfo>,
}

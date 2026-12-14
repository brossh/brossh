









use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

mod sealed {
    pub trait Sealed {}
}


pub trait ApiType: Serialize + sealed::Sealed {}

macro_rules! api_types {
    ($($t:ty),* $(,)?) => {
        $(impl sealed::Sealed for $t {} impl ApiType for $t {})*
    };
}

impl<T: ApiType> sealed::Sealed for Vec<T> {}
impl<T: ApiType> ApiType for Vec<T> {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentAction {
    Command { command: String },
    CreateFile { path: String },
    CreateDirectory { path: String },
    RemoveFile { path: String },
    RemoveDirectory { path: String },
    Rename { from: String, to: String },
    /// Raw input for one terminal (write_terminal held by the safety check).
    TerminalInput { text: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentActionInfo {
    pub action_id: String,
    pub session_id: u64,
    pub profile: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub terminal_id: Option<String>,
    pub action: AgentAction,
    pub reason: String,
    pub rollback: Option<String>,
    pub agent: String,
    /// pending_approval | running | completed | rejected | failed
    pub status: String,
    /// Execution output only (JSON of the command output for commands). Never holds a rejection reason.
    pub result: Option<String>,
    /// Who decided: "human (GUI)" once a person approved or rejected it.
    #[serde(default)]
    pub decided_by: Option<String>,
    /// When the person decided (RFC 3339).
    #[serde(default)]
    pub decided_at: Option<String>,
    /// The reason the person typed when rejecting.
    #[serde(default)]
    pub rejection_reason: Option<String>,
    /// One plain sentence telling an agent what happened and what to do next.
    #[serde(default)]
    pub message: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleInfo {
    
    pub direction: String,
    pub bind_address: String,
    pub bind_port: u16,
    
    pub target: Option<String>,
    #[serde(default)]
    pub comment: String,
    
    #[serde(default)]
    pub connect_interface: Option<String>,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SftpMirrorInfo {
    
    pub direction: crate::TransferDirection,
    pub local_path: String,
    pub remote_path: String,
    pub dry_run: bool,
    pub created_folders: Vec<String>,
    pub copied: Vec<String>,
    pub deleted: Vec<String>,
    
    pub skipped: Vec<String>,
    pub unchanged: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SftpOpenInfo {
    pub remote_path: String,
    
    pub local_path: String,
    
    pub edit: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SftpHashInfo {
    pub path: String,
    pub algorithm: crate::SftpHashAlgorithm,
    
    pub hex: String,
    
    pub size: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SftpMountInfo {
    pub profile: String,
    pub mountpoint: String,
    pub remote_path: String,
    pub read_only: bool,
}

impl From<&vault_core::ForwardRule> for RuleInfo {
    fn from(r: &vault_core::ForwardRule) -> Self {
        let direction = match r.direction {
            vault_core::ForwardDirection::Local => "local",
            vault_core::ForwardDirection::Remote => "remote",
            vault_core::ForwardDirection::Dynamic => "dynamic",
        };
        Self {
            direction: direction.into(),
            bind_address: r.bind_address.clone(),
            bind_port: r.bind_port,
            target: r.target.clone(),
            comment: r.comment.clone(),
            connect_interface: r.connect_interface.clone(),
        }
    }
}


pub fn auth_method_name(m: &vault_core::AuthMethod) -> &'static str {
    match m {
        vault_core::AuthMethod::None => "none",
        vault_core::AuthMethod::Password => "password",
        vault_core::AuthMethod::PublicKey => "publickey",
        vault_core::AuthMethod::Agent => "agent",
        vault_core::AuthMethod::KeyboardInteractive => "keyboard-interactive",
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProfileInfo {
    
    pub id: String,
    
    pub revision: u64,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    
    pub auth_method: String,
    
    pub key_name: Option<String>,
    
    #[serde(default)]
    pub key_id: Option<String>,
    pub tunnels: Vec<RuleInfo>,
    
    #[serde(default)]
    pub terminal_type: String,
    #[serde(default)]
    pub columns: u16,
    #[serde(default)]
    pub rows: u16,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileDraft {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth_method: ProfileAuthMethod,
    #[serde(default)]
    pub key_id: Option<String>,
    pub forwarding: Vec<RuleInfo>,
    pub terminal_type: String,
    pub columns: u16,
    pub rows: u16,
}
impl ProfileDraft {
    pub fn into_profile(self) -> Result<vault_core::Profile, &'static str> {
        if self.name.trim().is_empty()
            || self.host.trim().is_empty()
            || self.user.trim().is_empty()
            || self.port == 0
        {
            return audit::observe(
                Err("profile name, host, user and nonzero port are required"),
                "control",
                "into_profile",
                file!(),
                line!(),
            );
        }
        if self.terminal_type.trim().is_empty() || self.columns == 0 || self.rows == 0 {
            return audit::observe(
                Err("terminal type and nonzero dimensions are required"),
                "control",
                "into_profile",
                file!(),
                line!(),
            );
        }
        if self.auth_method == ProfileAuthMethod::PublicKey
            && self.key_id.as_deref().is_none_or(str::is_empty)
        {
            return audit::observe(
                Err("public-key authentication requires key_id"),
                "control",
                "into_profile",
                file!(),
                line!(),
            );
        }
        if self.auth_method != ProfileAuthMethod::PublicKey && self.key_id.is_some() {
            return audit::observe(
                Err("key_id only applies to public-key authentication"),
                "control",
                "into_profile",
                file!(),
                line!(),
            );
        }
        let auth_method = match self.auth_method {
            ProfileAuthMethod::None => vault_core::AuthMethod::None,
            ProfileAuthMethod::Password => vault_core::AuthMethod::Password,
            ProfileAuthMethod::PublicKey => vault_core::AuthMethod::PublicKey,
            ProfileAuthMethod::Agent => vault_core::AuthMethod::Agent,
            ProfileAuthMethod::KeyboardInteractive => vault_core::AuthMethod::KeyboardInteractive,
        };
        let forwarding = audit::observe(
            self.forwarding
                .into_iter()
                .map(|r| {
                    let direction = match r.direction.as_str() {
                        "local" => vault_core::ForwardDirection::Local,
                        "remote" => vault_core::ForwardDirection::Remote,
                        "dynamic" => vault_core::ForwardDirection::Dynamic,
                        _ => {
                            return audit::observe(
                                Err("invalid forwarding direction"),
                                "control",
                                "into_profile",
                                file!(),
                                line!(),
                            )
                        }
                    };
                    Ok(vault_core::ForwardRule {
                        direction,
                        bind_address: r.bind_address,
                        bind_port: r.bind_port,
                        target: r.target,
                        comment: r.comment,
                        connect_interface: r.connect_interface,
                    })
                })
                .collect::<Result<Vec<_>, _>>(),
            "control",
            "into_profile",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(vault_core::Profile {
                certificate: None,
                name: self.name,
                host: self.host,
                port: self.port,
                user: self.user,
                auth_method,
                secret_id: self.key_id,
                forwarding,
                terminal: vault_core::TerminalPreferences {
                    terminal_type: self.terminal_type,
                    columns: self.columns,
                    rows: self.rows,
                },
            }),
            "control",
            "into_profile",
            file!(),
            line!(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAuthMethod {
    None,
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
}



#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
#[schemars(transparent)]
pub struct WriteOnlySecret(String);
impl WriteOnlySecret {
    pub fn new(value: String) -> Self {
        Self(value)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for WriteOnlySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        audit::observe(
            f.write_str("WriteOnlySecret([REDACTED])"),
            "control",
            "fmt",
            file!(),
            line!(),
        )
    }
}
impl Drop for WriteOnlySecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionInfo {
    pub id: u64,
    pub profile: String,
    
    pub endpoint: String,
    
    
    #[serde(default)]
    pub socket_peer_address: String,
    
    pub connected_at: u64,
    pub alive: bool,
    
    pub lost_reason: Option<String>,
    pub tunnels: usize,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TerminalChannelInfo {
    pub id: String,
    pub session_id: u64,
    pub profile: String,
    pub title: String,
    pub columns: u16,
    pub rows: u16,
    pub closed: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemoteDesktopInfo {
    pub id: String,
    pub session_id: u64,
    pub profile: String,
    pub computer: String,
    pub local_port: u16,
    pub process_id: Option<u32>,
    pub running: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProxyListenerInfo {
    pub id: String,
    pub session_id: u64,
    pub profile: String,
    pub bind_address: String,
    
    pub status: String,
    pub error: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TunnelInfo {
    
    pub id: String,
    pub session_id: u64,
    pub profile: String,
    pub rule: RuleInfo,
    
    pub status: String,
    pub failed: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyInfo {
    pub id: String,
    pub name: String,
    pub algorithm: String,
    
    pub fingerprint: String,
    
    pub public_openssh: String,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KnownHostId {
    pub host_pattern: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KnownHostInfo {
    pub id: KnownHostId,
    pub host: String,
    pub port: Option<u16>,
    pub algorithm: String,
    pub bits: Option<u32>,
    pub sha256: String,
    pub md5: String,
    pub bubblebabble: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KnownHostsInfo {
    pub entries: Vec<KnownHostInfo>,
    pub unsupported_lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KnownHostsImportInfo {
    pub added: usize,
    pub duplicates: usize,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChangedHostKeyInfo {
    pub session: SessionInfo,
    pub replaced: Vec<KnownHostInfo>,
}



#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AppSettingsInfo {
    pub settings: serde_json::Value,
    pub proxy_configured: bool,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProxySettingsInfo {
    pub settings: serde_json::Value,
    pub configured: bool,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProfileFileInfo {
    pub profile: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    
    pub origin: String,
    pub stores_login: bool,
    pub stores_rdp_login: bool,
    pub client_key: Option<String>,
    
    pub key_locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProfileBundleImportInfo {
    pub imported: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProfilePreferencesInfo {
    pub revision: u64,
    pub preferences: vault_core::ProfilePreferences,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProfileAttemptInfo {
    pub attempt: Option<vault_core::ProfileAttemptRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultStatusInfo {
    pub unlocked: bool,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpdateCheckInfo {
    pub checked_at: String,
    
    pub status: String,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub size: Option<u64>,
    pub changelog_url: Option<String>,
    pub reason: Option<String>,
    pub staged_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpdateDownloadInfo {
    pub staged_path: String,
    pub version: String,
    pub size: u64,
    pub sha256: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TextExport {
    pub text: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CommandOutput {
    pub exit_status: Option<u32>,
    pub exit_signal: Option<String>,
    pub stdout: String,
    pub stderr: String,
    
    pub truncated: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    
    pub kind: String,
    pub size: u64,
    pub permissions: Option<u32>,
    
    pub modified: Option<u32>,
    
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransferInfo {
    pub remote_path: String,
    pub local_path: Option<String>,
    pub bytes: u64,
    
    pub content: Option<String>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionLog {
    pub session_id: u64,
    pub text: String,
    
    pub truncated: bool,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChallengeInfo {
    pub id: u64,
    
    pub attempt: u64,
    pub profile: String,
    
    pub client: Option<String>,
    
    pub age_secs: u64,
    
    pub kind: String,
    pub host_key: Option<HostKeyQuestionInfo>,
    pub auth: Option<AuthQuestionInfo>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostKeyQuestionInfo {
    pub host: String,
    pub port: u16,
    
    pub algorithm: String,
    pub bits: Option<u32>,
    
    pub sha256: String,
    pub md5: String,
    pub bubblebabble: String,
    
    pub reason: String,
    pub known_sha256: Vec<String>,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthQuestionInfo {
    
    pub method: String,
    pub user: Option<String>,
    
    pub retry: bool,
    pub error: Option<String>,
    pub name: Option<String>,
    pub instruction: Option<String>,
    pub prompts: Vec<PromptInfo>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PromptInfo {
    pub text: String,
    
    pub echo: bool,
}


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct QueuedTransferInfo {
    pub id: u64,
    pub session_id: u64,
    
    pub direction: String,
    pub local_path: String,
    pub remote_path: String,
    
    pub state: String,
    
    pub error: Option<String>,
    
    pub if_exists: String,
    pub size: Option<u64>,
    
    pub done: u64,
    pub elapsed_secs: f64,
    pub bytes_per_sec: f64,
}

api_types!(
    AgentActionInfo,
    RuleInfo,
    SftpMountInfo,
    SftpHashInfo,
    SftpOpenInfo,
    SftpMirrorInfo,
    ProfileInfo,
    ProfileAttemptInfo,
    SessionInfo,
    TerminalChannelInfo,
    RemoteDesktopInfo,
    ProxyListenerInfo,
    TunnelInfo,
    KeyInfo,
    KnownHostId,
    KnownHostInfo,
    KnownHostsInfo,
    KnownHostsImportInfo,
    ChangedHostKeyInfo,
    AppSettingsInfo,
    ProxySettingsInfo,
    ProfileBundleImportInfo,
    ProfileFileInfo,
    ProfilePreferencesInfo,
    VaultStatusInfo,
    TextExport,
    CommandOutput,
    FileEntry,
    TransferInfo,
    SessionLog,
    ChallengeInfo,
    QueuedTransferInfo,
    UpdateCheckInfo,
    UpdateDownloadInfo,
);


pub const FORBIDDEN_FIELD_WORDS: [&str; 6] = [
    "password",
    "passphrase",
    "secret",
    "private",
    "token",
    "credential",
];


pub fn schema_property_names(schema: &serde_json::Value, out: &mut Vec<String>) {
    match schema {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::Object(props)) = map.get("properties") {
                out.extend(props.keys().cloned());
            }
            for v in map.values() {
                schema_property_names(v, out);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items {
                schema_property_names(v, out);
            }
        }
        _ => {}
    }
}


pub fn all_schemas() -> Vec<(&'static str, serde_json::Value)> {
    fn s<T: JsonSchema>() -> serde_json::Value {
        serde_json::to_value(schemars::schema_for!(T)).unwrap_or(serde_json::Value::Null)
    }
    vec![
        ("RuleInfo", s::<RuleInfo>()),
        ("ProfileInfo", s::<ProfileInfo>()),
        ("SessionInfo", s::<SessionInfo>()),
        ("TunnelInfo", s::<TunnelInfo>()),
        ("KeyInfo", s::<KeyInfo>()),
        ("CommandOutput", s::<CommandOutput>()),
        ("FileEntry", s::<FileEntry>()),
        ("TransferInfo", s::<TransferInfo>()),
        ("SessionLog", s::<SessionLog>()),
        ("ChangedHostKeyInfo", s::<ChangedHostKeyInfo>()),
        ("AppSettingsInfo", s::<AppSettingsInfo>()),
        ("ProxySettingsInfo", s::<ProxySettingsInfo>()),
        ("ChallengeInfo", s::<ChallengeInfo>()),
        ("QueuedTransferInfo", s::<QueuedTransferInfo>()),
        ("ProfileBundleImportInfo", s::<ProfileBundleImportInfo>()),
        ("ProfileFileInfo", s::<ProfileFileInfo>()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_api_type_has_a_field_that_could_carry_a_secret() {
        for (name, schema) in all_schemas() {
            assert!(!schema.is_null(), "{name} has a schema");
            let mut props = Vec::new();
            schema_property_names(&schema, &mut props);
            assert!(!props.is_empty(), "{name} has fields");
            for p in props {
                let lower = p.to_lowercase();
                for w in FORBIDDEN_FIELD_WORDS {
                    assert!(
                        !lower.contains(w),
                        "{name}.{p} looks like it could carry secret material"
                    );
                }
            }
        }
    }

    #[test]
    fn rule_info_from_forward_rule() {
        let r = vault_core::ForwardRule {
            direction: vault_core::ForwardDirection::Dynamic,
            bind_address: "127.0.0.1".into(),
            bind_port: 1080,
            target: None,
            comment: "local test label".into(),
            connect_interface: None,
        };
        let i = RuleInfo::from(&r);
        assert_eq!(i.direction, "dynamic");
        assert_eq!(i.bind_port, 1080);
        assert_eq!(i.comment, "local test label");
        assert_eq!(
            auth_method_name(&vault_core::AuthMethod::PublicKey),
            "publickey"
        );
    }

    #[test]
    fn write_only_profile_secret_debug_is_redacted() {
        let secret = WriteOnlySecret::new("do-not-print".into());
        assert_eq!(format!("{secret:?}"), "WriteOnlySecret([REDACTED])");
    }

    #[test]
    fn profile_draft_validates_and_maps_to_vault_model() {
        let draft = ProfileDraft {
            name: "prod".into(),
            host: "host.example".into(),
            port: 22,
            user: "alice".into(),
            auth_method: ProfileAuthMethod::PublicKey,
            key_id: Some("key-id".into()),
            forwarding: vec![],
            terminal_type: "xterm-256color".into(),
            columns: 80,
            rows: 24,
        };
        let profile = draft.into_profile().expect("valid profile");
        assert_eq!(profile.secret_id.as_deref(), Some("key-id"));
        let no_auth = ProfileDraft {
            auth_method: ProfileAuthMethod::None,
            key_id: None,
            ..ProfileDraft {
                name: "anonymous".into(),
                host: "host.example".into(),
                port: 22,
                user: "guest".into(),
                auth_method: ProfileAuthMethod::Agent,
                key_id: None,
                forwarding: vec![],
                terminal_type: "xterm".into(),
                columns: 80,
                rows: 24,
            }
        }
        .into_profile()
        .expect("none auth is a valid SSH method");
        assert_eq!(no_auth.auth_method, vault_core::AuthMethod::None);
        assert_eq!(auth_method_name(&no_auth.auth_method), "none");
        assert!(ProfileDraft {
            auth_method: ProfileAuthMethod::PublicKey,
            key_id: None,
            ..ProfileDraft {
                name: "p".into(),
                host: "h".into(),
                port: 22,
                user: "u".into(),
                auth_method: ProfileAuthMethod::Agent,
                key_id: None,
                forwarding: vec![],
                terminal_type: "xterm".into(),
                columns: 80,
                rows: 24,
            }
        }
        .into_profile()
        .is_err());
    }
}

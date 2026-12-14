




















use std::future::Future;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};


pub const MAX_FRAME: u32 = 64 * 1024;

pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const RESPONSE_CHUNK_BYTES: usize = 24 * 1024;





#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    ProposeAction {
        session_id: u64,
        action: crate::api::AgentAction,
        reason: String,
        rollback: Option<String>,
    },
    GetAction {
        action_id: String,
        /// Wait up to this many seconds for a human decision (capped by the core).
        wait_seconds: Option<u64>,
    },
    UnlockVault {
        password: crate::api::WriteOnlySecret,
    },
    LockVault,
    GetVaultStatus,
    CheckForUpdates,
    GetUpdateStatus,
    DownloadUpdate,
    Login {
        profile: String,
    },
    Logout {
        profile: String,
    },
    Exit,
    NewTerminal {
        profile: String,
    },
    NewSftp {
        profile: String,
    },
    NewRemoteDesktop {
        profile: String,
    },
    OpenControlPanel,
    
    OpenProfileFile {
        path: String,
    },
    
    OpenLocalPath {
        path: String,
    },
    
    SubscribeEvents,
    ListProfiles,
    DedupeProfiles {
        #[serde(default)]
        dry_run: bool,
    },
    
    ImportProfileBundle {
        path: String,
    },
    
    ExportProfileBundle {
        path: String,
    },
    
    ExportProfileFile {
        name: String,
        path: String,
        password: crate::api::WriteOnlySecret,
    },
    
    InspectProfileFile {
        path: String,
        password: crate::api::WriteOnlySecret,
    },
    
    ImportProfileFile {
        path: String,
        password: crate::api::WriteOnlySecret,
        #[serde(default)]
        name: Option<String>,
    },
    CreateProfile {
        profile: crate::api::ProfileDraft,
        #[serde(default)]
        password: Option<crate::api::WriteOnlySecret>,
    },
    UpdateProfile {
        name: String,
        revision: u64,
        profile: crate::api::ProfileDraft,
        #[serde(default)]
        password: Option<crate::api::WriteOnlySecret>,
    },
    DeleteProfile {
        name: String,
        revision: u64,
    },
    GetProfilePreferences {
        name: String,
    },
    GetProfileAttempt {
        name: String,
    },
    UpdateProfilePreferences {
        name: String,
        revision: u64,
        preferences: vault_core::ProfilePreferences,
    },
    SetFtpPassword {
        name: String,
        password: Option<crate::api::WriteOnlySecret>,
    },
    
    
    SetSudoPassword {
        name: String,
        password: Option<crate::api::WriteOnlySecret>,
    },
    
    ClearProfilePassword {
        name: String,
    },
    
    
    AcceptChangedHostKey {
        profile: String,
        presented_sha256: String,
    },
    GetAppSettings,
    UpdateAppSettings {
        settings: serde_json::Value,
    },
    GetProxySettings,
    UpdateProxySettings {
        settings: serde_json::Value,
    },
    
    
    SetProxyPasswordFromProfile {
        profile: String,
    },
    ClearProxyPassword,
    
    SetProfileProxyPasswordFromProfile {
        profile: String,
    },
    ClearProfileProxyPassword {
        profile: String,
    },
    ListSessions,
    
    ListTerminalChannels,
    
    WriteTerminal {
        terminal_id: String,
        text: String,
    },
    
    ResizeTerminal {
        terminal_id: String,
        columns: u16,
        rows: u16,
    },
    CloseTerminal {
        terminal_id: String,
    },
    ListRemoteDesktops,
    CloseRemoteDesktop {
        desktop_id: String,
    },
    ListProxyListeners,
    ListKeys,
    
    ListTunnels {
        #[serde(default)]
        profile: Option<String>,
    },
    
    RunCommand {
        profile: String,
        command: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    SftpList {
        profile: String,
        path: String,
    },
    SftpCreateFile {
        profile: String,
        path: String,
    },
    SftpMakeDir {
        profile: String,
        path: String,
    },
    SftpRemoveFile {
        profile: String,
        path: String,
    },
    SftpRemoveDir {
        profile: String,
        path: String,
    },
    SftpRename {
        profile: String,
        from_path: String,
        to_path: String,
    },
    SftpCreateLink {
        profile: String,
        location: SftpLinkLocation,
        link_path: String,
        target_path: String,
    },
    
    
    
    
    SftpMirror {
        profile: String,
        direction: TransferDirection,
        local_path: String,
        remote_path: String,
        #[serde(default)]
        delete_extra: bool,
        #[serde(default)]
        dry_run: bool,
    },
    
    
    SftpCopy {
        profile: String,
        from_path: String,
        to_path: String,
    },
    
    
    SftpOpen {
        profile: String,
        path: String,
        #[serde(default)]
        edit: bool,
        
        
        #[serde(default)]
        choose_application: bool,
    },
    
    SftpHash {
        profile: String,
        path: String,
        algorithm: SftpHashAlgorithm,
    },
    
    
    SftpGet {
        profile: String,
        remote_path: String,
        #[serde(default)]
        local_path: Option<String>,
    },
    
    SftpPut {
        profile: String,
        remote_path: String,
        #[serde(default)]
        local_path: Option<String>,
        #[serde(default)]
        content: Option<String>,
    },
    
    SftpMount {
        profile: String,
    },
    
    SftpUnmount {
        profile: String,
    },
    
    AddTunnel {
        profile: String,
        rule: vault_core::ForwardRule,
    },
    
    RemoveTunnel {
        profile: String,
        tunnel_id: String,
    },
    SetTunnelRunning {
        profile: String,
        tunnel_id: String,
        running: bool,
    },
    ApplySavedTunnels {
        profile: String,
    },
    GenerateKey {
        name: String,
        algorithm: KeyAlgorithm,
        #[serde(default)]
        comment: Option<String>,
        #[serde(default)]
        passphrase: Option<crate::api::WriteOnlySecret>,
    },
    ImportKey {
        name: String,
        format: PrivateKeyFormat,
        private_key: crate::api::WriteOnlySecret,
        #[serde(default)]
        passphrase: Option<crate::api::WriteOnlySecret>,
    },
    UnlockKey {
        id: String,
        passphrase: crate::api::WriteOnlySecret,
    },
    ChangeKeyPassphrase {
        id: String,
        #[serde(default)]
        current_passphrase: Option<crate::api::WriteOnlySecret>,
        #[serde(default)]
        new_passphrase: Option<crate::api::WriteOnlySecret>,
    },
    RenameKey {
        id: String,
        name: String,
    },
    DeleteKey {
        id: String,
    },
    ExportPublicKey {
        id: String,
        format: PublicKeyFormat,
    },
    ExportPrivateKey {
        id: String,
        path: String,
        #[serde(default)]
        format: PrivateKeyFormat,
        passphrase: crate::api::WriteOnlySecret,
    },
    ListKnownHosts,
    ImportKnownHosts {
        text: String,
    },
    RemoveKnownHost {
        id: crate::api::KnownHostId,
    },
    ExportKnownHosts {
        ids: Vec<crate::api::KnownHostId>,
    },
    
    SessionLog {
        session: u64,
    },
    
    
    ListChallenges,
    
    
    AnswerHostKey {
        challenge: u64,
        sha256: String,
        decision: HostKeyDecision,
    },
    
    
    DeclineChallenge {
        challenge: u64,
    },
    
    CancelLogin {
        attempt: u64,
    },
    
    ListTransfers,
    
    EnqueueTransfer {
        session: u64,
        direction: TransferDirection,
        local_path: String,
        remote_path: String,
        
        #[serde(default)]
        if_exists: Option<IfExistsPolicy>,
        
        #[serde(default)]
        paused: bool,
    },
    
    PauseTransfer {
        id: u64,
    },
    
    
    StartTransfer {
        id: u64,
    },
    
    RemoveTransfer {
        id: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IfExistsPolicy {
    Ask,
    Overwrite,
    Fail,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyDecision {
    
    AcceptAndSave,
    
    AcceptOnce,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivateKeyFormat {
    #[default]
    #[serde(rename = "openssh")]
    OpenSsh,
    Putty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PublicKeyFormat {
    #[serde(rename = "openssh")]
    OpenSsh,
    Rfc4716,
    Pem,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SftpLinkLocation {
    Local,
    Remote,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SftpHashAlgorithm {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

impl SftpHashAlgorithm {
    pub const ALL: [Self; 4] = [Self::Md5, Self::Sha1, Self::Sha256, Self::Sha512];

    pub fn label(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
        }
    }
}


pub const KIND_FIELDS: &[(&str, &[&str])] = &[
    ("propose_action", &["session_id", "action", "reason", "rollback"]),
    ("get_action", &["action_id", "wait_seconds"]),
    ("unlock_vault", &["password"]),
    ("lock_vault", &[]),
    ("get_vault_status", &[]),
    ("check_for_updates", &[]),
    ("get_update_status", &[]),
    ("download_update", &[]),
    ("login", &["profile"]),
    ("logout", &["profile"]),
    ("exit", &[]),
    ("new_terminal", &["profile"]),
    ("new_sftp", &["profile"]),
    ("new_remote_desktop", &["profile"]),
    ("open_control_panel", &[]),
    ("subscribe_events", &[]),
    ("list_profiles", &[]),
    ("dedupe_profiles", &["dry_run"]),
    ("import_profile_bundle", &["path"]),
    ("export_profile_bundle", &["path"]),
    ("export_profile_file", &["name", "path", "password"]),
    ("inspect_profile_file", &["path", "password"]),
    ("import_profile_file", &["path", "password", "name"]),
    ("create_profile", &["profile", "password"]),
    (
        "update_profile",
        &["name", "revision", "profile", "password"],
    ),
    ("delete_profile", &["name", "revision"]),
    ("get_profile_preferences", &["name"]),
    ("get_profile_attempt", &["name"]),
    (
        "update_profile_preferences",
        &["name", "revision", "preferences"],
    ),
    ("set_ftp_password", &["name", "password"]),
    ("set_sudo_password", &["name", "password"]),
    ("clear_profile_password", &["name"]),
    ("accept_changed_host_key", &["profile", "presented_sha256"]),
    ("get_app_settings", &[]),
    ("update_app_settings", &["settings"]),
    ("get_proxy_settings", &[]),
    ("update_proxy_settings", &["settings"]),
    ("set_proxy_password_from_profile", &["profile"]),
    ("clear_proxy_password", &[]),
    ("set_profile_proxy_password_from_profile", &["profile"]),
    ("clear_profile_proxy_password", &["profile"]),
    ("list_sessions", &[]),
    ("open_local_path", &["path"]),
    ("open_profile_file", &["path"]),
    ("list_terminal_channels", &[]),
    ("write_terminal", &["terminal_id", "text"]),
    ("resize_terminal", &["terminal_id", "columns", "rows"]),
    ("close_terminal", &["terminal_id"]),
    ("list_remote_desktops", &[]),
    ("close_remote_desktop", &["desktop_id"]),
    ("list_proxy_listeners", &[]),
    ("list_keys", &[]),
    ("list_tunnels", &["profile"]),
    ("run_command", &["profile", "command", "timeout_secs"]),
    ("sftp_list", &["profile", "path"]),
    ("sftp_create_file", &["profile", "path"]),
    ("sftp_make_dir", &["profile", "path"]),
    ("sftp_remove_file", &["profile", "path"]),
    ("sftp_remove_dir", &["profile", "path"]),
    ("sftp_rename", &["profile", "from_path", "to_path"]),
    (
        "sftp_create_link",
        &["profile", "location", "link_path", "target_path"],
    ),
    ("sftp_copy", &["profile", "from_path", "to_path"]),
    (
        "sftp_mirror",
        &[
            "profile",
            "direction",
            "local_path",
            "remote_path",
            "delete_extra",
            "dry_run",
        ],
    ),
    (
        "sftp_open",
        &["profile", "path", "edit", "choose_application"],
    ),
    ("sftp_hash", &["profile", "path", "algorithm"]),
    ("sftp_get", &["profile", "remote_path", "local_path"]),
    (
        "sftp_put",
        &["profile", "remote_path", "local_path", "content"],
    ),
    ("sftp_mount", &["profile"]),
    ("sftp_unmount", &["profile"]),
    ("add_tunnel", &["profile", "rule"]),
    ("remove_tunnel", &["profile", "tunnel_id"]),
    ("set_tunnel_running", &["profile", "tunnel_id", "running"]),
    ("apply_saved_tunnels", &["profile"]),
    (
        "generate_key",
        &["name", "algorithm", "comment", "passphrase"],
    ),
    ("unlock_key", &["id", "passphrase"]),
    (
        "change_key_passphrase",
        &["id", "current_passphrase", "new_passphrase"],
    ),
    (
        "import_key",
        &["name", "format", "private_key", "passphrase"],
    ),
    ("rename_key", &["id", "name"]),
    ("delete_key", &["id"]),
    ("export_public_key", &["id", "format"]),
    (
        "export_private_key",
        &["id", "path", "format", "passphrase"],
    ),
    ("list_known_hosts", &[]),
    ("import_known_hosts", &["text"]),
    ("remove_known_host", &["id"]),
    ("export_known_hosts", &["ids"]),
    ("session_log", &["session"]),
    ("list_challenges", &[]),
    ("answer_host_key", &["challenge", "sha256", "decision"]),
    ("decline_challenge", &["challenge"]),
    ("cancel_login", &["attempt"]),
    ("list_transfers", &[]),
    (
        "enqueue_transfer",
        &[
            "session",
            "direction",
            "local_path",
            "remote_path",
            "if_exists",
            "paused",
        ],
    ),
    ("pause_transfer", &["id"]),
    ("start_transfer", &["id"]),
    ("remove_transfer", &["id"]),
];


pub const REFERENCE_KINDS: [&str; 7] = [
    "login",
    "logout",
    "exit",
    "new_terminal",
    "new_sftp",
    "new_remote_desktop",
    "open_control_panel",
];

fn fields_of(kind: &str) -> Option<&'static [&'static str]> {
    KIND_FIELDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, f)| *f)
}


pub fn kinds() -> Vec<&'static str> {
    KIND_FIELDS.iter().map(|(k, _)| *k).collect()
}



pub fn kind_from_name(name: &str) -> Option<&'static str> {
    let mut snake = String::with_capacity(name.len() + 4);
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            snake.push('_');
            snake.push(c.to_ascii_lowercase());
        } else if c == '-' {
            snake.push('_');
        } else {
            snake.push(c);
        }
    }
    kinds().into_iter().find(|k| *k == snake)
}

impl Command {
    pub fn kind(&self) -> &'static str {
        match self {
            Command::ProposeAction { .. } => "propose_action",
            Command::GetAction { .. } => "get_action",
            Command::UnlockVault { .. } => "unlock_vault",
            Command::LockVault => "lock_vault",
            Command::GetVaultStatus => "get_vault_status",
            Command::CheckForUpdates => "check_for_updates",
            Command::GetUpdateStatus => "get_update_status",
            Command::DownloadUpdate => "download_update",
            Command::Login { .. } => "login",
            Command::Logout { .. } => "logout",
            Command::Exit => "exit",
            Command::NewTerminal { .. } => "new_terminal",
            Command::NewSftp { .. } => "new_sftp",
            Command::NewRemoteDesktop { .. } => "new_remote_desktop",
            Command::OpenControlPanel => "open_control_panel",
            Command::OpenLocalPath { .. } => "open_local_path",
            Command::OpenProfileFile { .. } => "open_profile_file",
            Command::SubscribeEvents => "subscribe_events",
            Command::ListProfiles => "list_profiles",
            Command::DedupeProfiles { .. } => "dedupe_profiles",
            Command::ImportProfileBundle { .. } => "import_profile_bundle",
            Command::ExportProfileBundle { .. } => "export_profile_bundle",
            Command::ExportProfileFile { .. } => "export_profile_file",
            Command::InspectProfileFile { .. } => "inspect_profile_file",
            Command::ImportProfileFile { .. } => "import_profile_file",
            Command::CreateProfile { .. } => "create_profile",
            Command::UpdateProfile { .. } => "update_profile",
            Command::DeleteProfile { .. } => "delete_profile",
            Command::GetProfilePreferences { .. } => "get_profile_preferences",
            Command::GetProfileAttempt { .. } => "get_profile_attempt",
            Command::UpdateProfilePreferences { .. } => "update_profile_preferences",
            Command::SetFtpPassword { .. } => "set_ftp_password",
            Command::SetSudoPassword { .. } => "set_sudo_password",
            Command::ClearProfilePassword { .. } => "clear_profile_password",
            Command::AcceptChangedHostKey { .. } => "accept_changed_host_key",
            Command::GetAppSettings => "get_app_settings",
            Command::UpdateAppSettings { .. } => "update_app_settings",
            Command::GetProxySettings => "get_proxy_settings",
            Command::UpdateProxySettings { .. } => "update_proxy_settings",
            Command::SetProxyPasswordFromProfile { .. } => "set_proxy_password_from_profile",
            Command::ClearProxyPassword => "clear_proxy_password",
            Command::SetProfileProxyPasswordFromProfile { .. } => {
                "set_profile_proxy_password_from_profile"
            }
            Command::ClearProfileProxyPassword { .. } => "clear_profile_proxy_password",
            Command::ListSessions => "list_sessions",
            Command::ListTerminalChannels => "list_terminal_channels",
            Command::WriteTerminal { .. } => "write_terminal",
            Command::ResizeTerminal { .. } => "resize_terminal",
            Command::CloseTerminal { .. } => "close_terminal",
            Command::ListRemoteDesktops => "list_remote_desktops",
            Command::CloseRemoteDesktop { .. } => "close_remote_desktop",
            Command::ListProxyListeners => "list_proxy_listeners",
            Command::ListKeys => "list_keys",
            Command::ListTunnels { .. } => "list_tunnels",
            Command::RunCommand { .. } => "run_command",
            Command::SftpList { .. } => "sftp_list",
            Command::SftpCreateFile { .. } => "sftp_create_file",
            Command::SftpMakeDir { .. } => "sftp_make_dir",
            Command::SftpRemoveFile { .. } => "sftp_remove_file",
            Command::SftpRemoveDir { .. } => "sftp_remove_dir",
            Command::SftpRename { .. } => "sftp_rename",
            Command::SftpCreateLink { .. } => "sftp_create_link",
            Command::SftpCopy { .. } => "sftp_copy",
            Command::SftpMirror { .. } => "sftp_mirror",
            Command::SftpOpen { .. } => "sftp_open",
            Command::SftpHash { .. } => "sftp_hash",
            Command::SftpGet { .. } => "sftp_get",
            Command::SftpPut { .. } => "sftp_put",
            Command::SftpMount { .. } => "sftp_mount",
            Command::SftpUnmount { .. } => "sftp_unmount",
            Command::AddTunnel { .. } => "add_tunnel",
            Command::RemoveTunnel { .. } => "remove_tunnel",
            Command::SetTunnelRunning { .. } => "set_tunnel_running",
            Command::ApplySavedTunnels { .. } => "apply_saved_tunnels",
            Command::GenerateKey { .. } => "generate_key",
            Command::ImportKey { .. } => "import_key",
            Command::UnlockKey { .. } => "unlock_key",
            Command::ChangeKeyPassphrase { .. } => "change_key_passphrase",
            Command::RenameKey { .. } => "rename_key",
            Command::DeleteKey { .. } => "delete_key",
            Command::ExportPublicKey { .. } => "export_public_key",
            Command::ExportPrivateKey { .. } => "export_private_key",
            Command::ListKnownHosts => "list_known_hosts",
            Command::ImportKnownHosts { .. } => "import_known_hosts",
            Command::RemoveKnownHost { .. } => "remove_known_host",
            Command::ExportKnownHosts { .. } => "export_known_hosts",
            Command::SessionLog { .. } => "session_log",
            Command::ListChallenges => "list_challenges",
            Command::AnswerHostKey { .. } => "answer_host_key",
            Command::DeclineChallenge { .. } => "decline_challenge",
            Command::CancelLogin { .. } => "cancel_login",
            Command::ListTransfers => "list_transfers",
            Command::EnqueueTransfer { .. } => "enqueue_transfer",
            Command::PauseTransfer { .. } => "pause_transfer",
            Command::StartTransfer { .. } => "start_transfer",
            Command::RemoveTransfer { .. } => "remove_transfer",
        }
    }

    
    pub fn profile(&self) -> Option<&str> {
        match self {
            Command::Login { profile }
            | Command::Logout { profile }
            | Command::NewTerminal { profile }
            | Command::NewSftp { profile }
            | Command::NewRemoteDesktop { profile }
            | Command::RunCommand { profile, .. }
            | Command::SftpList { profile, .. }
            | Command::SftpCreateFile { profile, .. }
            | Command::SftpMakeDir { profile, .. }
            | Command::SftpRemoveFile { profile, .. }
            | Command::SftpRemoveDir { profile, .. }
            | Command::SftpRename { profile, .. }
            | Command::SftpCreateLink { profile, .. }
            | Command::SftpCopy { profile, .. }
            | Command::SftpMirror { profile, .. }
            | Command::SftpOpen { profile, .. }
            | Command::SftpHash { profile, .. }
            | Command::SftpGet { profile, .. }
            | Command::SftpPut { profile, .. }
            | Command::SftpMount { profile }
            | Command::SftpUnmount { profile }
            | Command::AddTunnel { profile, .. }
            | Command::RemoveTunnel { profile, .. } => Some(profile),
            Command::SetTunnelRunning { profile, .. } | Command::ApplySavedTunnels { profile } => {
                Some(profile)
            }
            Command::CreateProfile { profile, .. } | Command::UpdateProfile { profile, .. } => {
                Some(&profile.name)
            }
            Command::DeleteProfile { name, .. }
            | Command::GetProfilePreferences { name }
            | Command::GetProfileAttempt { name }
            | Command::UpdateProfilePreferences { name, .. }
            | Command::SetFtpPassword { name, .. } => Some(name),
            Command::SetSudoPassword { name, .. } => Some(name),
            Command::ClearProfilePassword { name } => Some(name),
            Command::AcceptChangedHostKey { profile, .. }
            | Command::SetProxyPasswordFromProfile { profile }
            | Command::SetProfileProxyPasswordFromProfile { profile }
            | Command::ClearProfileProxyPassword { profile } => Some(profile),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<crate::events::ClientLabel>,
    pub id: u64,
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    
    pub id: Option<u64>,
    pub status: Status,
    pub detail: Option<String>,
    
    
    
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl Response {
    pub fn ok(id: u64, detail: Option<String>) -> Self {
        Self {
            id: Some(id),
            status: Status::Ok,
            detail,
            data: None,
        }
    }
    pub fn error(id: Option<u64>, detail: impl Into<String>) -> Self {
        Self {
            id,
            status: Status::Error,
            detail: Some(detail.into()),
            data: None,
        }
    }
    fn from_reply(id: u64, reply: Reply) -> Self {
        Self {
            id: Some(id),
            status: Status::Ok,
            detail: reply.detail,
            data: reply.data,
        }
    }
}


#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub detail: Option<String>,
    pub data: Option<serde_json::Value>,
}

impl Reply {
    pub fn none() -> Self {
        Self::default()
    }
    pub fn text(detail: impl Into<String>) -> Self {
        Self {
            detail: Some(detail.into()),
            data: None,
        }
    }
    
    
    pub fn data<T: crate::api::ApiType>(value: &T) -> Result<Self, String> {
        audit::observe(
            serde_json::to_value(value)
                .map(|v| Self {
                    detail: None,
                    data: Some(v),
                })
                .map_err(|e| format!("could not encode the result: {e}")),
            "control",
            "data",
            file!(),
            line!(),
        )
    }
}


#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("request is not valid JSON: {0}")]
    Json(String),
    #[error("request has no numeric 'id'")]
    MissingId,
    #[error("request has no 'command' object")]
    MissingCommand,
    #[error("command has no 'kind'")]
    MissingKind,
    #[error("unknown command kind '{0}' (expected one of: {list})", list = kinds().join(", "))]
    UnknownKind(String),
    #[error("invalid '{kind}' command: {reason}")]
    BadCommand { kind: String, reason: String },
}



pub fn parse_request(body: &[u8]) -> Result<Request, (Option<u64>, ParseError)> {
    let value: serde_json::Value = audit::observe(
        audit::observe(
            serde_json::from_slice(body).map_err(|e| (None, ParseError::Json(e.to_string()))),
            "control",
            "parse_request",
            file!(),
            line!(),
        ),
        "control",
        "parse_request",
        file!(),
        line!(),
    )?;
    let id = value.get("id").and_then(|v| v.as_u64());
    let Some(id) = id else {
        return audit::observe(
            Err((None, ParseError::MissingId)),
            "control",
            "parse_request",
            file!(),
            line!(),
        );
    };
    let Some(command) = value.get("command").filter(|c| c.is_object()) else {
        return audit::observe(
            Err((Some(id), ParseError::MissingCommand)),
            "control",
            "parse_request",
            file!(),
            line!(),
        );
    };
    let Some(kind) = command.get("kind").and_then(|k| k.as_str()) else {
        return audit::observe(
            Err((Some(id), ParseError::MissingKind)),
            "control",
            "parse_request",
            file!(),
            line!(),
        );
    };
    let Some(allowed) = fields_of(kind) else {
        return audit::observe(
            Err((Some(id), ParseError::UnknownKind(kind.to_string()))),
            "control",
            "parse_request",
            file!(),
            line!(),
        );
    };
    
    
    if let Some(extra) = command.as_object().and_then(|o| {
        o.keys()
            .find(|k| *k != "kind" && !allowed.contains(&k.as_str()))
    }) {
        return audit::observe(
            Err((
                Some(id),
                ParseError::BadCommand {
                    kind: kind.to_string(),
                    reason: format!("unexpected field '{extra}'"),
                },
            )),
            "control",
            "parse_request",
            file!(),
            line!(),
        );
    }
    let command: Command = audit::observe(
        audit::observe(
            serde_json::from_value(command.clone()).map_err(|e| {
                (
                    Some(id),
                    ParseError::BadCommand {
                        kind: kind.to_string(),
                        reason: e.to_string(),
                    },
                )
            }),
            "control",
            "parse_request",
            file!(),
            line!(),
        ),
        "control",
        "parse_request",
        file!(),
        line!(),
    )?;
    if let Some(p) = command.profile() {
        if p.trim().is_empty() {
            return audit::observe(
                Err((
                    Some(id),
                    ParseError::BadCommand {
                        kind: kind.to_string(),
                        reason: "profile name is empty".into(),
                    },
                )),
                "control",
                "parse_request",
                file!(),
                line!(),
            );
        }
    }
    let client = audit::observe(
        value
            .get("client")
            .filter(|v| !v.is_null())
            .map(|v| {
                audit::observe(
                    serde_json::from_value(v.clone()).map_err(|e| {
                        (
                            Some(id),
                            ParseError::BadCommand {
                                kind: kind.into(),
                                reason: format!("invalid client label: {e}"),
                            },
                        )
                    }),
                    "control",
                    "parse_request",
                    file!(),
                    line!(),
                )
            })
            .transpose(),
        "control",
        "parse_request",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok(Request {
            id,
            command,
            client,
        }),
        "control",
        "parse_request",
        file!(),
        line!(),
    )
}




pub trait ControlTarget: Send + Sync + 'static {
    fn subscribe_events(&self) -> Option<crate::events::EventStream> {
        None
    }
    fn execute(&self, command: Command) -> impl Future<Output = Result<Reply, String>> + Send;
}

pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;



pub trait DynControlTarget: Send + Sync + 'static {
    fn execute_dyn(&self, command: Command) -> BoxFuture<'_, Result<Reply, String>>;
}

impl<T: ControlTarget> DynControlTarget for T {
    fn execute_dyn(&self, command: Command) -> BoxFuture<'_, Result<Reply, String>> {
        Box::pin(self.execute(command))
    }
}


pub async fn dispatch<T: ControlTarget>(target: &T, body: &[u8]) -> Response {
    audit::info(
        "control",
        "request",
        || audit::json!({"bytes":body.len()}),
    );
    match audit::observe(parse_request(body), "control", "dispatch", file!(), line!()) {
        Err((id, e)) => Response::error(id, e.to_string()),
        Ok(req) => {
            let mut actor =
                crate::events::request_identity().unwrap_or(crate::events::RequestIdentity {
                    origin: crate::events::Origin::Control,
                    client: None,
                    uid: current_uid().unwrap_or(u32::MAX),
                    pid: Some(std::process::id()),
                });
            actor.client = req.client;
            crate::events::REQUEST_IDENTITY
                .scope(actor, async {
                    match audit::observe(
                        target.execute(req.command).await,
                        "control",
                        "dispatch",
                        file!(),
                        line!(),
                    ) {
                        Ok(reply) => Response::from_reply(req.id, reply),
                        Err(msg) => Response::error(Some(req.id), msg),
                    }
                })
                .await
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the {MAX_FRAME}-byte limit")]
    TooLarge(u32),
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
}


pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut len = [0u8; 4];
    match audit::observe(
        r.read_exact(&mut len).await,
        "control",
        "read_frame",
        file!(),
        line!(),
    ) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return audit::observe(Err(e.into()), "control", "read_frame", file!(), line!()),
    }
    read_frame_body(r, len).await.map(Some)
}

async fn read_frame_body<R: AsyncRead + Unpin>(
    r: &mut R,
    len: [u8; 4],
) -> Result<Vec<u8>, FrameError> {
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME {
        return audit::observe(
            Err(FrameError::TooLarge(len)),
            "control",
            "read_frame",
            file!(),
            line!(),
        );
    }
    let mut body = vec![0u8; len as usize];
    audit::observe(
        r.read_exact(&mut body).await,
        "control",
        "read_frame",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(body), "control", "read_frame", file!(), line!())
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> Result<(), FrameError> {
    let len = audit::observe(
        u32::try_from(body.len())
            .ok()
            .filter(|l| *l <= MAX_FRAME)
            .ok_or(FrameError::TooLarge(u32::MAX)),
        "control",
        "write_frame",
        file!(),
        line!(),
    )?;
    audit::observe(
        w.write_all(&len.to_be_bytes()).await,
        "control",
        "write_frame",
        file!(),
        line!(),
    )?;
    audit::observe(
        w.write_all(body).await,
        "control",
        "write_frame",
        file!(),
        line!(),
    )?;
    audit::observe(w.flush().await, "control", "write_frame", file!(), line!())?;
    audit::observe(Ok(()), "control", "write_frame", file!(), line!())
}

fn encode(resp: &Response) -> Vec<u8> {
    
    serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"id":null,"status":"error","detail":"internal encoding error"}"#.to_vec()
    })
}

#[derive(Serialize, Deserialize)]
struct ResponseFragment {
    frame: String,
    id: u64,
    sequence: u32,
    final_fragment: bool,
    payload_hex: String,
}



pub async fn write_response<W: AsyncWrite + Unpin>(
    stream: &mut W,
    response: &Response,
) -> Result<(), FrameError> {
    let bytes = encode(response);
    if bytes.len() <= MAX_FRAME as usize {
        return write_frame(stream, &bytes).await;
    }
    if bytes.len() > MAX_RESPONSE_BYTES {
        let error = Response::error(response.id, "response exceeds the 16 MiB limit");
        return write_frame(stream, &encode(&error)).await;
    }
    let id = audit::observe(
        response.id.ok_or_else(|| {
            FrameError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot fragment a response without a request id",
            ))
        }),
        "control",
        "write_response",
        file!(),
        line!(),
    )?;
    let count = bytes.len().div_ceil(RESPONSE_CHUNK_BYTES);
    for (sequence, chunk) in bytes.chunks(RESPONSE_CHUNK_BYTES).enumerate() {
        let fragment = ResponseFragment {
            frame: "response_fragment".into(),
            id,
            sequence: sequence as u32,
            final_fragment: sequence + 1 == count,
            payload_hex: hex::encode(chunk),
        };
        let encoded = audit::observe(
            audit::observe(
                serde_json::to_vec(&fragment)
                    .map_err(|error| FrameError::Io(io::Error::other(error))),
                "control",
                "write_response",
                file!(),
                line!(),
            ),
            "control",
            "write_response",
            file!(),
            line!(),
        )?;
        audit::observe(
            write_frame(stream, &encoded).await,
            "control",
            "write_response",
            file!(),
            line!(),
        )?;
    }
    audit::observe(Ok(()), "control", "write_response", file!(), line!())
}


pub async fn read_response<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Response, FrameError> {
    let first = audit::observe(
        audit::observe(
            read_frame(stream).await,
            "control",
            "read_response",
            file!(),
            line!(),
        )?
        .ok_or_else(|| FrameError::Io(io::ErrorKind::UnexpectedEof.into())),
        "control",
        "read_response",
        file!(),
        line!(),
    )?;
    let value: serde_json::Value = audit::observe(
        audit::observe(
            serde_json::from_slice(&first).map_err(|error| FrameError::Io(io::Error::other(error))),
            "control",
            "read_response",
            file!(),
            line!(),
        ),
        "control",
        "read_response",
        file!(),
        line!(),
    )?;
    if value.get("frame").and_then(serde_json::Value::as_str) != Some("response_fragment") {
        return audit::observe(
            serde_json::from_value(value).map_err(|error| FrameError::Io(io::Error::other(error))),
            "control",
            "read_response",
            file!(),
            line!(),
        );
    }

    let first_fragment: ResponseFragment = audit::observe(
        audit::observe(
            serde_json::from_value(value).map_err(|error| FrameError::Io(io::Error::other(error))),
            "control",
            "read_response",
            file!(),
            line!(),
        ),
        "control",
        "read_response",
        file!(),
        line!(),
    )?;
    let id = first_fragment.id;
    let mut assembled = Vec::new();
    let mut fragment = first_fragment;
    let mut sequence = 0u32;
    loop {
        if fragment.id != id || fragment.sequence != sequence {
            return audit::observe(
                Err(FrameError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response fragment id or sequence mismatch",
                ))),
                "control",
                "read_response",
                file!(),
                line!(),
            );
        }
            let decoded = audit::observe(
                audit::observe(
                    hex::decode(&fragment.payload_hex).map_err(|error| {
                        FrameError::Io(io::Error::new(io::ErrorKind::InvalidData, error))
                    }),
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                ),
                "control",
                "read_response",
                file!(),
                line!(),
            )?;
            if decoded.is_empty() && !fragment.final_fragment {
                return audit::observe(
                    Err(FrameError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty non-final response fragment",
                    ))),
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                );
            }
            if assembled.len().saturating_add(decoded.len()) > MAX_RESPONSE_BYTES {
                return audit::observe(
                    Err(FrameError::TooLarge(u32::MAX)),
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                );
            }
            assembled.extend_from_slice(&decoded);
            if fragment.final_fragment {
                let response: Response = audit::observe(
                    audit::observe(
                        serde_json::from_slice(&assembled)
                            .map_err(|error| FrameError::Io(io::Error::other(error))),
                        "control",
                        "read_response",
                        file!(),
                        line!(),
                    ),
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                )?;
                if response.id != Some(id) {
                    return audit::observe(
                        Err(FrameError::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "fragmented response id did not match its envelope",
                        ))),
                        "control",
                        "read_response",
                        file!(),
                        line!(),
                    );
                }
                return Ok(response);
            }
            sequence = audit::observe(
                sequence.checked_add(1).ok_or_else(|| {
                    FrameError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many response fragments",
                    ))
                }),
                "control",
                "read_response",
                file!(),
                line!(),
            )?;
            let next = audit::observe(
                audit::observe(
                    read_frame(stream).await,
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                )?
                .ok_or_else(|| FrameError::Io(io::ErrorKind::UnexpectedEof.into())),
                "control",
                "read_response",
                file!(),
                line!(),
            )?;
            fragment = audit::observe(
                audit::observe(
                    serde_json::from_slice(&next)
                        .map_err(|error| FrameError::Io(io::Error::other(error))),
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                ),
                "control",
                "read_response",
                file!(),
                line!(),
            )?;
            if fragment.frame != "response_fragment" {
                return audit::observe(
                    Err(FrameError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected frame in fragmented response",
                    ))),
                    "control",
                    "read_response",
                    file!(),
                    line!(),
                );
            }
        }
    }


pub async fn serve_connection<T>(stream: &mut UnixStream, target: &T) -> Result<(), FrameError>
where
    T: ControlTarget,
{
    serve_legacy_connection(stream, target, None).await
}

async fn serve_legacy_connection<T>(
    stream: &mut UnixStream,
    target: &T,
    mut first_len: Option<[u8; 4]>,
) -> Result<(), FrameError>
where
    T: ControlTarget,
{
    loop {
        let frame = match first_len.take() {
                Some(len) => read_frame_body(stream, len).await.map(Some),
                None => read_frame(stream).await,
            };
            let body = match audit::observe(
                frame,
                "control",
                "serve_connection",
                file!(),
                line!(),
            ) {
                Ok(Some(b)) => b,
                Ok(None) => return Ok(()),
                Err(FrameError::TooLarge(n)) => {
                    
                    
                    let resp = Response::error(None, FrameError::TooLarge(n).to_string());
                    audit::observe(
                        write_frame(stream, &encode(&resp)).await,
                        "control",
                        "serve_connection",
                        file!(),
                        line!(),
                    )?;
                    return Ok(());
                }
                Err(e) => {
                    return audit::observe(Err(e), "control", "serve_connection", file!(), line!())
                }
            };
            if let Ok(req) = parse_request(&body) {
                if req.command == Command::SubscribeEvents {
                    
                    
                    let Some(mut events) = target.subscribe_events() else {
                        audit::observe(
                            write_frame(
                                stream,
                                &encode(&Response::error(Some(req.id), "events unavailable")),
                            )
                            .await,
                            "control",
                            "serve_connection",
                            file!(),
                            line!(),
                        )?;
                        continue;
                    };
                    audit::observe(
                        write_frame(stream, &encode(&Response::ok(req.id, None))).await,
                        "control",
                        "serve_connection",
                        file!(),
                        line!(),
                    )?;
                    loop {
                        let frame = tokio::select! {
                            event = events.next() => match event {
                                Ok(event) => crate::events::EventFrame::Event { event },
                                Err(crate::events::StreamError::Lagged(missed)) => crate::events::EventFrame::Gap { missed },
                                Err(_) => return Ok(()),
                            },
                            
                            
                            _ = stream.read_u8() => return Ok(()),
                        };
                        let bytes = audit::observe(
                            audit::observe(
                                serde_json::to_vec(&frame)
                                    .map_err(|e| FrameError::Io(io::Error::other(e))),
                                "control",
                                "serve_connection",
                                file!(),
                                line!(),
                            ),
                            "control",
                            "serve_connection",
                            file!(),
                            line!(),
                        )?;
                        audit::observe(
                            write_frame(stream, &bytes).await,
                            "control",
                            "serve_connection",
                            file!(),
                            line!(),
                        )?;
                    }
                }
            }
            
            
            
            let resp = tokio::select! {
                response = dispatch(target, &body) => response,
                peer = peer_disconnected(stream) => match peer {
                    Ok(()) => return Ok(()),
                    Err(error) => return Err(error.into()),
                },
            };
            audit::observe(
                write_response(stream, &resp).await,
                "control",
                "serve_connection",
                file!(),
                line!(),
            )?;
    }
}




async fn peer_disconnected(stream: &UnixStream) -> io::Result<()> {
    let mut byte = [0u8; 1];
    loop {
            audit::observe(
                stream.readable().await,
                "control",
                "peer_disconnected",
                file!(),
                line!(),
            )?;
            match audit::observe(
                stream.try_read(&mut byte),
                "control",
                "peer_disconnected",
                file!(),
                line!(),
            ) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return audit::observe(
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "client pipelined a request before the prior response",
                        )),
                        "control",
                        "peer_disconnected",
                        file!(),
                        line!(),
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    return audit::observe(
                        Err(error),
                        "control",
                        "peer_disconnected",
                        file!(),
                        line!(),
                    )
                }
            }
        }
    }

#[derive(Debug, thiserror::Error)]
pub enum SocketError {
    #[error("neither XDG_RUNTIME_DIR nor HOME is set")]
    NoLocation,
    #[error("another brossh instance is already serving {0}")]
    AlreadyRunning(PathBuf),
    #[error("{path}: {reason}")]
    Insecure { path: PathBuf, reason: String },
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}


pub fn socket_path_from(xdg_runtime: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    match (
        xdg_runtime.filter(|s| !s.is_empty()),
        home.filter(|s| !s.is_empty()),
    ) {
        (Some(x), _) => Some(Path::new(x).join("brossh").join("control.sock")),
        (None, Some(h)) => Some(Path::new(h).join(".brossh").join("control.sock")),
        (None, None) => None,
    }
}

pub fn default_socket_path() -> Result<PathBuf, SocketError> {
    let x = std::env::var("XDG_RUNTIME_DIR").ok();
    let h = std::env::var("HOME").ok();
    audit::observe(
        socket_path_from(x.as_deref(), h.as_deref()).ok_or(SocketError::NoLocation),
        "control",
        "default_socket_path",
        file!(),
        line!(),
    )
}


pub fn current_uid() -> io::Result<u32> {
    audit::observe(
        std::fs::metadata("/proc/self").map(|m| m.uid()),
        "control",
        "current_uid",
        file!(),
        line!(),
    )
}


pub fn peer_allowed(peer_uid: u32, our_uid: u32) -> bool {
    peer_uid == our_uid
}


pub fn prepare_dir(dir: &Path, uid: u32) -> Result<(), SocketError> {
    let io_err = |source| SocketError::Io {
        path: dir.to_path_buf(),
        source,
    };
    audit::observe(
        audit::observe(
            std::fs::create_dir_all(dir).map_err(io_err),
            "control",
            "prepare_dir",
            file!(),
            line!(),
        ),
        "control",
        "prepare_dir",
        file!(),
        line!(),
    )?;
    let meta = audit::observe(
        audit::observe(
            std::fs::symlink_metadata(dir).map_err(io_err),
            "control",
            "prepare_dir",
            file!(),
            line!(),
        ),
        "control",
        "prepare_dir",
        file!(),
        line!(),
    )?;
    if !meta.is_dir() {
        return audit::observe(
            Err(SocketError::Insecure {
                path: dir.to_path_buf(),
                reason: "not a directory".into(),
            }),
            "control",
            "prepare_dir",
            file!(),
            line!(),
        );
    }
    if meta.uid() != uid {
        return audit::observe(
            Err(SocketError::Insecure {
                path: dir.to_path_buf(),
                reason: format!("owned by uid {}, not {uid}", meta.uid()),
            }),
            "control",
            "prepare_dir",
            file!(),
            line!(),
        );
    }
    if meta.mode() & 0o777 != 0o700 {
        audit::observe(
            audit::observe(
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(io_err),
                "control",
                "prepare_dir",
                file!(),
                line!(),
            ),
            "control",
            "prepare_dir",
            file!(),
            line!(),
        )?;
    }
    audit::observe(Ok(()), "control", "prepare_dir", file!(), line!())
}



pub async fn bind(path: &Path) -> Result<UnixListener, SocketError> {
    let uid = audit::observe(
        audit::observe(
            current_uid().map_err(|source| SocketError::Io {
                path: "/proc/self".into(),
                source,
            }),
            "control",
            "bind",
            file!(),
            line!(),
        ),
        "control",
        "bind",
        file!(),
        line!(),
    )?;
    if let Some(dir) = path.parent() {
        audit::observe(prepare_dir(dir, uid), "control", "bind", file!(), line!())?;
    }
    if path.exists() {
        if UnixStream::connect(path).await.is_ok() {
            return audit::observe(
                Err(SocketError::AlreadyRunning(path.to_path_buf())),
                "control",
                "bind",
                file!(),
                line!(),
            );
        }
        audit::observe(
            audit::observe(
                std::fs::remove_file(path).map_err(|source| SocketError::Io {
                    path: path.to_path_buf(),
                    source,
                }),
                "control",
                "bind",
                file!(),
                line!(),
            ),
            "control",
            "bind",
            file!(),
            line!(),
        )?;
    }
    let listener = audit::observe(
        audit::observe(
            UnixListener::bind(path).map_err(|source| SocketError::Io {
                path: path.to_path_buf(),
                source,
            }),
            "control",
            "bind",
            file!(),
            line!(),
        ),
        "control",
        "bind",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |source| SocketError::Io {
                    path: path.to_path_buf(),
                    source,
                },
            ),
            "control",
            "bind",
            file!(),
            line!(),
        ),
        "control",
        "bind",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(listener), "control", "bind", file!(), line!())
}


pub async fn serve<T: ControlTarget>(listener: UnixListener, target: Arc<T>) {
    serve_as(listener, target, crate::events::Origin::Control).await
}



pub async fn serve_as<T: ControlTarget>(
    listener: UnixListener,
    target: Arc<T>,
    origin: crate::events::Origin,
) {
    let our_uid = match audit::observe(current_uid(), "control", "serve_as", file!(), line!()) {
        Ok(u) => u,
        Err(e) => {
            log::error!("control socket disabled: cannot determine our uid: {e}");
            return;
        }
    };
    loop {
        let (mut stream, _) = match audit::observe(
            listener.accept().await,
            "control",
            "serve_as",
            file!(),
            line!(),
        ) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("control socket accept failed: {e}");
                continue;
            }
        };
        let credentials = stream.peer_cred();
        let peer = credentials.as_ref().map(|c| c.uid());
        match audit::observe(peer, "control", "serve_as", file!(), line!()) {
            Ok(uid) if peer_allowed(uid, our_uid) => {}
            Ok(uid) => {
                log::warn!("control socket: refused peer with uid {uid}");
                let resp = Response::error(None, "permission denied: peer is a different user");
                let _ = write_frame(&mut stream, &encode(&resp)).await;
                continue;
            }
            Err(e) => {
                log::warn!("control socket: cannot read peer credentials: {e}");
                continue;
            }
        }
        let identity = crate::events::RequestIdentity {
            origin: origin.clone(),
            client: None,
            uid: our_uid,
            pid: credentials
                .ok()
                .and_then(|c| c.pid())
                .and_then(|p| u32::try_from(p).ok()),
        };
        let target = target.clone();
        tokio::spawn(crate::events::REQUEST_IDENTITY.scope(identity.clone(), async move {
            let mut first = [0u8; 4];
            match stream.read_exact(&mut first).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return,
                Err(e) => {
                    log::debug!("control connection ended: {e}");
                    return;
                }
            }
            if first == crate::rpc::RPC_PREFACE {
                crate::rpc::serve_rpc_connection(stream, target, identity).await;
                return;
            }
            if let Err(e) = audit::observe(
                serve_legacy_connection(&mut stream, target.as_ref(), Some(first)).await,
                "control",
                "serve_as",
                file!(),
                line!(),
            ) {
                log::debug!("control connection ended: {e}");
            }
        }));
    }
}



pub async fn send(path: &Path, id: u64, command: Command) -> Result<Response, FrameError> {
    audit::observe(
        send_as(path, id, command, "brossh-cli").await,
        "control",
        "send",
        file!(),
        line!(),
    )
}

pub async fn send_as(
    path: &Path,
    id: u64,
    command: Command,
    application: &str,
) -> Result<Response, FrameError> {
    let mut s = audit::observe(
        UnixStream::connect(path).await,
        "control",
        "send_as",
        file!(),
        line!(),
    )?;
    let body = audit::observe(
        audit::observe(
            serde_json::to_vec(&Request {
                id,
                command,
                client: Some(audit::observe(
                    audit::observe(
                        crate::events::ClientLabel::current(application)
                            .map_err(|e| FrameError::Io(io::Error::other(e))),
                        "control",
                        "send_as",
                        file!(),
                        line!(),
                    ),
                    "control",
                    "send_as",
                    file!(),
                    line!(),
                )?),
            })
            .map_err(|e| FrameError::Io(io::Error::other(e))),
            "control",
            "send_as",
            file!(),
            line!(),
        ),
        "control",
        "send_as",
        file!(),
        line!(),
    )?;
    audit::observe(
        write_frame(&mut s, &body).await,
        "control",
        "send_as",
        file!(),
        line!(),
    )?;
    audit::observe(
        read_response(&mut s).await,
        "control",
        "send_as",
        file!(),
        line!(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    
    #[derive(Default)]
    struct Fake {
        seen: Mutex<Vec<Command>>,
    }

    impl ControlTarget for Fake {
        async fn execute(&self, command: Command) -> Result<Reply, String> {
            self.seen
                .lock()
                .map_err(|e| e.to_string())?
                .push(command.clone());
            match command {
                Command::Login { profile } if profile == "down" => {
                    Err("could not connect to down:22".into())
                }
                Command::Login { profile } => Ok(Reply::text(format!("connected {profile}"))),
                Command::Exit => Ok(Reply::none()),
                Command::ListKeys => Reply::data(&Vec::<crate::api::KeyInfo>::new()),
                other => Ok(Reply::text(other.kind())),
            }
        }
    }

    async fn run(body: &str) -> (Response, Vec<Command>) {
        let fake = Fake::default();
        let r = dispatch(&fake, body.as_bytes()).await;
        let seen = fake.seen.lock().expect("lock").clone();
        (r, seen)
    }

    #[test]
    fn parses_every_kind() {
        let cases = [
            (
                r#"{"kind":"login","profile":"p"}"#,
                Command::Login {
                    profile: "p".into(),
                },
            ),
            (
                r#"{"kind":"logout","profile":"p"}"#,
                Command::Logout {
                    profile: "p".into(),
                },
            ),
            (r#"{"kind":"exit"}"#, Command::Exit),
            (
                r#"{"kind":"new_terminal","profile":"p"}"#,
                Command::NewTerminal {
                    profile: "p".into(),
                },
            ),
            (
                r#"{"kind":"new_sftp","profile":"p"}"#,
                Command::NewSftp {
                    profile: "p".into(),
                },
            ),
            (
                r#"{"kind":"new_remote_desktop","profile":"p"}"#,
                Command::NewRemoteDesktop {
                    profile: "p".into(),
                },
            ),
            (
                r#"{"kind":"open_control_panel"}"#,
                Command::OpenControlPanel,
            ),
        ];
        assert_eq!(cases.len(), REFERENCE_KINDS.len());
        for (cmd, want) in cases {
            let body = format!(r#"{{"id": 7, "command": {cmd}}}"#);
            let req = parse_request(body.as_bytes()).expect(cmd);
            assert_eq!(req.id, 7);
            assert_eq!(req.command.kind(), want.kind());
            assert_eq!(req.command, want);
        }
    }

    #[test]
    fn parses_extension_commands() {
        let req = parse_request(
            br#"{"id":1,"command":{"kind":"run_command","profile":"web","command":"uptime"}}"#,
        )
        .expect("run_command");
        assert_eq!(
            req.command,
            Command::RunCommand {
                profile: "web".into(),
                command: "uptime".into(),
                timeout_secs: None
            }
        );
        let req = parse_request(
            br#"{"id":2,"command":{"kind":"add_tunnel","profile":"web","rule":{"direction":"local","bind_address":"127.0.0.1","bind_port":8080,"target":"db:5432"}}}"#,
        )
        .expect("add_tunnel");
        assert!(
            matches!(req.command, Command::AddTunnel { ref rule, .. } if rule.bind_port == 8080)
        );
        let req = parse_request(
            br#"{"id":3,"command":{"kind":"generate_key","name":"k","algorithm":"ed25519"}}"#,
        )
        .expect("generate_key");
        assert!(matches!(
            req.command,
            Command::GenerateKey {
                algorithm: KeyAlgorithm::Ed25519,
                ..
            }
        ));
        let generated_secret = parse_request(
            br#"{"id":14,"command":{"kind":"generate_key","name":"k2","algorithm":"ed25519","passphrase":"generated-secret-value"}}"#,
        ).expect("generate protected key");
        assert!(!format!("{:?}", generated_secret.command).contains("generated-secret-value"));
        let unlock = parse_request(
            br#"{"id":12,"command":{"kind":"unlock_key","id":"key:1","passphrase":"secret"}}"#,
        )
        .expect("unlock key");
        assert!(!format!("{:?}", unlock.command).contains("secret"));
        assert_eq!(unlock.command.kind(), "unlock_key");
        let change = parse_request(
            br#"{"id":13,"command":{"kind":"change_key_passphrase","id":"key:1","current_passphrase":"old-secret-value","new_passphrase":"new-secret-value"}}"#,
        )
        .expect("change passphrase");
        let debug = format!("{:?}", change.command);
        assert!(!debug.contains("old-secret-value") && !debug.contains("new-secret-value"));
        assert_eq!(change.command.kind(), "change_key_passphrase");
        for (kind, fields) in [
            ("sftp_create_file", r#""path":"/tmp/new""#),
            ("sftp_make_dir", r#""path":"/tmp/new-dir""#),
            ("sftp_remove_file", r#""path":"/tmp/file""#),
            ("sftp_remove_dir", r#""path":"/tmp/dir""#),
            (
                "sftp_rename",
                r#""from_path":"/tmp/old","to_path":"/tmp/new""#,
            ),
        ] {
            let request =
                format!(r#"{{"id":10,"command":{{"kind":"{kind}","profile":"web",{fields}}}}}"#);
            let parsed = parse_request(request.as_bytes()).expect(kind);
            assert_eq!(parsed.command.kind(), kind);
            assert_eq!(parsed.command.profile(), Some("web"));
        }
        let req = parse_request(
            br#"{"id":6,"command":{"kind":"import_key","name":"work","format":"openssh","private_key":"PRIVATE-KEY","passphrase":"secret"}}"#,
        )
        .expect("import_key");
        assert!(!format!("{:?}", req.command).contains("PRIVATE-KEY"));
        assert!(!format!("{:?}", req.command).contains("secret"));
        assert!(matches!(
            req.command,
            Command::ImportKey {
                format: PrivateKeyFormat::OpenSsh,
                ..
            }
        ));
        let old_export = parse_request(
            br#"{"id":9,"command":{"kind":"export_private_key","id":"k1","path":"/tmp/key" ,"passphrase":"hidden"}}"#,
        )
        .expect("legacy OpenSSH export");
        assert!(matches!(
            old_export.command,
            Command::ExportPrivateKey {
                format: PrivateKeyFormat::OpenSsh,
                ..
            }
        ));
        let ppk_export = parse_request(
            br#"{"id":10,"command":{"kind":"export_private_key","id":"k1","path":"/tmp/key.ppk","format":"putty","passphrase":"hidden"}}"#,
        )
        .expect("PuTTY export");
        assert!(matches!(
            ppk_export.command,
            Command::ExportPrivateKey {
                format: PrivateKeyFormat::Putty,
                ..
            }
        ));
        assert!(!format!("{:?}", ppk_export.command).contains("hidden"));
        let clear_password = parse_request(
            br#"{"id":11,"command":{"kind":"clear_profile_password","name":"prod"}}"#,
        )
        .expect("clear_profile_password");
        assert_eq!(
            clear_password.command,
            Command::ClearProfilePassword {
                name: "prod".into()
            }
        );
        assert_eq!(clear_password.command.profile(), Some("prod"));
        for (id, kind, path) in [
            (7, "import_profile_bundle", "/tmp/in.json"),
            (8, "export_profile_bundle", "/tmp/out.json"),
        ] {
            let request = format!(r#"{{"id":{id},"command":{{"kind":"{kind}","path":"{path}"}}}}"#);
            assert_eq!(
                parse_request(request.as_bytes())
                    .expect(kind)
                    .command
                    .kind(),
                kind
            );
        }
        assert!(matches!(
            parse_request(br#"{"id":4,"command":{"kind":"list_keys","password":"x"}}"#),
            Err((Some(4), ParseError::BadCommand { .. }))
        ));
        assert!(matches!(
            parse_request(br#"{"id":5,"command":{"kind":"run_command","profile":"web"}}"#),
            Err((Some(5), ParseError::BadCommand { .. }))
        ));
        assert_eq!(kinds().len(), KIND_FIELDS.len());
        for k in kinds() {
            assert_eq!(kind_from_name(k), Some(k));
        }
        let link = Command::SftpCreateLink {
            profile: "prod".into(),
            location: SftpLinkLocation::Remote,
            link_path: "/tmp/link".into(),
            target_path: "/tmp/target".into(),
        };
        assert_eq!(link.kind(), "sftp_create_link");
        let wire = serde_json::to_vec(&link).expect("serialize link command");
        assert_eq!(
            serde_json::from_slice::<Command>(&wire).expect("deserialize link command"),
            link
        );
    }

    #[test]
    fn profile_credential_is_wire_only_and_redacted_from_debug() {
        let wire = br#"{"id":8,"command":{"kind":"create_profile","profile":{"name":"p","host":"h","port":22,"user":"u","auth_method":"password","key_id":null,"forwarding":[],"terminal_type":"xterm-256color","columns":80,"rows":24},"password":"do-not-log"}}"#;
        let req = parse_request(wire).expect("valid create profile command");
        assert!(matches!(req.command, Command::CreateProfile { .. }));
        assert!(!format!("{:?}", req.command).contains("do-not-log"));
        assert!(serde_json::to_vec(&req)
            .unwrap()
            .windows(10)
            .any(|w| w == b"do-not-log"));
    }

    #[test]
    fn reference_spellings_map_to_kinds() {
        assert_eq!(kind_from_name("newTerminal"), Some("new_terminal"));
        assert_eq!(
            kind_from_name("openControlPanel"),
            Some("open_control_panel")
        );
        assert_eq!(
            kind_from_name("new-remote-desktop"),
            Some("new_remote_desktop")
        );
        assert_eq!(kind_from_name("login"), Some("login"));
        assert_eq!(kind_from_name("reboot"), None);
    }

    #[tokio::test]
    async fn data_is_carried_and_omitted_when_absent() {
        let fake = Fake::default();
        let r = dispatch(&fake, br#"{"id":1,"command":{"kind":"list_keys"}}"#).await;
        assert_eq!(r.data, Some(serde_json::json!([])));
        let text =
            serde_json::to_string(&dispatch(&fake, br#"{"id":2,"command":{"kind":"exit"}}"#).await)
                .expect("encode");
        assert_eq!(text, r#"{"id":2,"status":"ok","detail":null}"#);
    }

    #[test]
    fn request_round_trips_through_serde() {
        let req = Request {
            client: None,
            id: 42,
            command: Command::NewTerminal {
                profile: "prod-web".into(),
            },
        };
        let text = serde_json::to_string(&req).expect("encode");
        assert_eq!(
            text,
            r#"{"id":42,"command":{"kind":"new_terminal","profile":"prod-web"}}"#
        );
        assert_eq!(parse_request(text.as_bytes()).expect("parse"), req);
    }

    #[test]
    fn response_matches_documented_shape() {
        let ok = serde_json::to_string(&Response::ok(7, None)).expect("encode");
        assert_eq!(ok, r#"{"id":7,"status":"ok","detail":null}"#);
        let err = serde_json::to_string(&Response::error(Some(7), "nope")).expect("encode");
        assert_eq!(err, r#"{"id":7,"status":"error","detail":"nope"}"#);
    }

    #[test]
    fn parse_errors_are_specific() {
        let p = |s: &str| parse_request(s.as_bytes()).expect_err(s);
        assert!(matches!(p("not json"), (None, ParseError::Json(_))));
        assert_eq!(
            p(r#"{"command":{"kind":"exit"}}"#),
            (None, ParseError::MissingId)
        );
        assert_eq!(
            p(r#"{"id":"7","command":{"kind":"exit"}}"#),
            (None, ParseError::MissingId)
        );
        assert_eq!(p(r#"{"id":1}"#), (Some(1), ParseError::MissingCommand));
        assert_eq!(
            p(r#"{"id":1,"command":"exit"}"#),
            (Some(1), ParseError::MissingCommand)
        );
        assert_eq!(
            p(r#"{"id":1,"command":{}}"#),
            (Some(1), ParseError::MissingKind)
        );
        assert_eq!(
            p(r#"{"id":1,"command":{"kind":"newTerminal","profile":"p"}}"#),
            (Some(1), ParseError::UnknownKind("newTerminal".into()))
        );
        assert!(matches!(
            p(r#"{"id":1,"command":{"kind":"login"}}"#),
            (Some(1), ParseError::BadCommand { kind, .. }) if kind == "login"
        ));
        assert!(matches!(
            p(r#"{"id":1,"command":{"kind":"login","profile":"  "}}"#),
            (Some(1), ParseError::BadCommand { .. })
        ));
        assert!(matches!(
            p(r#"{"id":1,"command":{"kind":"exit","profile":"x"}}"#),
            (Some(1), ParseError::BadCommand { .. })
        ));
        assert!(matches!(
            p(r#"{"id":1,"command":{"kind":"login","profile":7}}"#),
            (Some(1), ParseError::BadCommand { .. })
        ));
    }

    #[tokio::test]
    async fn dispatch_executes_valid_requests() {
        let (r, seen) = run(r#"{"id":3,"command":{"kind":"login","profile":"web"}}"#).await;
        assert_eq!(r, Response::ok(3, Some("connected web".into())));
        assert_eq!(
            seen,
            vec![Command::Login {
                profile: "web".into()
            }]
        );
        let (r, _) = run(r#"{"id":4,"command":{"kind":"exit"}}"#).await;
        assert_eq!(r, Response::ok(4, None));
    }

    #[tokio::test]
    async fn dispatch_turns_target_failures_into_error_responses() {
        let (r, _) = run(r#"{"id":5,"command":{"kind":"login","profile":"down"}}"#).await;
        assert_eq!(r.status, Status::Error);
        assert_eq!(r.id, Some(5));
        assert_eq!(r.detail.as_deref(), Some("could not connect to down:22"));
    }

    #[tokio::test]
    async fn dispatch_never_reaches_the_target_on_bad_input() {
        for body in [
            "{",
            r#"{"id":1,"command":{"kind":"reboot"}}"#,
            r#"{"id":1,"command":{"kind":"login"}}"#,
        ] {
            let (r, seen) = run(body).await;
            assert_eq!(r.status, Status::Error, "{body}");
            assert!(r.detail.is_some());
            assert!(seen.is_empty(), "{body} reached the target");
        }
        let (r, _) = run(r#"{"id":9,"command":{"kind":"reboot"}}"#).await;
        assert_eq!(r.id, Some(9), "id is echoed when readable");
        assert!(r.detail.unwrap_or_default().contains("reboot"));
    }

    #[tokio::test]
    async fn frames_round_trip_and_eof_is_clean() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_frame(&mut a, b"hello").await.expect("write");
        write_frame(&mut a, b"").await.expect("write empty");
        drop(a);
        assert_eq!(
            read_frame(&mut b).await.expect("read"),
            Some(b"hello".to_vec())
        );
        assert_eq!(read_frame(&mut b).await.expect("read"), Some(Vec::new()));
        assert_eq!(read_frame(&mut b).await.expect("eof"), None);
    }

    #[tokio::test]
    async fn large_responses_are_chunked_and_reassembled_with_id_intact() {
        let response = Response {
            id: Some(42),
            status: Status::Ok,
            detail: None,
            data: Some(serde_json::json!({ "text": "λ".repeat(90_000) })),
        };
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let send = tokio::spawn(async move { write_response(&mut writer, &response).await });
        let received = read_response(&mut reader)
            .await
            .expect("reassemble response");
        send.await.expect("writer task").expect("write fragments");
        assert_eq!(received.id, Some(42));
        assert_eq!(received.status, Status::Ok);
        assert_eq!(
            received.data.unwrap()["text"].as_str().unwrap().len(),
            180_000
        );
    }

    #[tokio::test]
    async fn fragmented_response_rejects_sequence_gaps() {
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        let first = ResponseFragment {
            frame: "response_fragment".into(),
            id: 8,
            sequence: 0,
            final_fragment: false,
            payload_hex: hex::encode(b"{}"),
        };
        let second = ResponseFragment {
            sequence: 2,
            final_fragment: true,
            ..first
        };
        write_frame(&mut writer, &serde_json::to_vec(&second).unwrap())
            .await
            .unwrap();
        let error = read_response(&mut reader).await.unwrap_err();
        assert!(error.to_string().contains("sequence mismatch"));
    }

    #[tokio::test]
    async fn oversized_frame_is_refused() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(MAX_FRAME + 1).to_be_bytes())
            .await
            .expect("w");
        assert!(matches!(
            read_frame(&mut b).await,
            Err(FrameError::TooLarge(_))
        ));
    }

    #[tokio::test]
    async fn truncated_frame_is_an_error_not_eof() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.expect("w");
        a.write_all(b"abc").await.expect("w");
        drop(a);
        assert!(matches!(read_frame(&mut b).await, Err(FrameError::Io(_))));
    }

    #[tokio::test]
    async fn connection_serves_several_requests_then_ends() {
        let (mut client, mut server) = UnixStream::pair().expect("socket pair");
        let fake = Arc::new(Fake::default());
        let f2 = fake.clone();
        let srv = tokio::spawn(async move { serve_connection(&mut server, f2.as_ref()).await });
        for (i, body) in [
            r#"{"id":1,"command":{"kind":"open_control_panel"}}"#,
            "garbage",
            r#"{"id":2,"command":{"kind":"new_sftp","profile":"x"}}"#,
        ]
        .iter()
        .enumerate()
        {
            write_frame(&mut client, body.as_bytes()).await.expect("w");
            let resp = read_frame(&mut client).await.expect("r").expect("frame");
            let resp: Response = serde_json::from_slice(&resp).expect("json");
            match i {
                0 => assert_eq!(resp, Response::ok(1, Some("open_control_panel".into()))),
                1 => assert_eq!((resp.id, resp.status), (None, Status::Error)),
                _ => assert_eq!(resp, Response::ok(2, Some("new_sftp".into()))),
            }
        }
        drop(client);
        srv.await.expect("join").expect("clean end");
        assert_eq!(fake.seen.lock().expect("lock").len(), 2);
    }

    #[tokio::test]
    async fn client_disconnect_cancels_in_flight_dispatch() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Pending {
            started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            dropped: Arc<AtomicBool>,
        }
        impl ControlTarget for Pending {
            async fn execute(&self, _command: Command) -> Result<Reply, String> {
                struct OnDrop(Arc<AtomicBool>);
                impl Drop for OnDrop {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = OnDrop(self.dropped.clone());
                if let Some(started) = self.started.lock().expect("lock").take() {
                    let _ = started.send(());
                }
                std::future::pending().await
            }
        }

        let (mut client, mut server) = UnixStream::pair().expect("socket pair");
        let dropped = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let target = Pending {
            started: std::sync::Mutex::new(Some(started_tx)),
            dropped: dropped.clone(),
        };
        let serving = tokio::spawn(async move { serve_connection(&mut server, &target).await });
        write_frame(&mut client, br#"{"id":1,"command":{"kind":"exit"}}"#)
            .await
            .expect("write request");
        started_rx.await.expect("dispatch started");
        drop(client);

        serving
            .await
            .expect("server task")
            .expect("clean disconnect");
        assert!(
            dropped.load(Ordering::SeqCst),
            "dispatch future was retained"
        );
    }

    #[test]
    fn socket_path_prefers_xdg_runtime_dir() {
        assert_eq!(
            socket_path_from(Some("/run/user/1000"), Some("/home/u")),
            Some(PathBuf::from("/run/user/1000/brossh/control.sock"))
        );
        assert_eq!(
            socket_path_from(None, Some("/home/u")),
            Some(PathBuf::from("/home/u/.brossh/control.sock"))
        );
        assert_eq!(
            socket_path_from(Some(""), Some("/home/u")),
            Some(PathBuf::from("/home/u/.brossh/control.sock"))
        );
        assert_eq!(socket_path_from(None, None), None);
    }

    #[test]
    fn only_the_same_user_is_allowed() {
        assert!(peer_allowed(1000, 1000));
        assert!(!peer_allowed(0, 1000));
        assert!(!peer_allowed(1001, 1000));
    }

    #[test]
    fn prepare_dir_tightens_permissions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("brossh");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let uid = current_uid().expect("uid");
        prepare_dir(&dir, uid).expect("prepare");
        let mode = std::fs::metadata(&dir).expect("stat").mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(matches!(
            prepare_dir(&dir, uid.wrapping_add(1)),
            Err(SocketError::Insecure { .. })
        ));
    }

    #[tokio::test]
    async fn real_socket_end_to_end() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("brossh").join("control.sock");
        let listener = bind(&path).await.expect("bind");
        let mode = std::fs::metadata(&path).expect("stat").mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(path.parent().expect("dir"))
            .expect("stat")
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let server = tokio::spawn(serve(listener, Arc::new(Fake::default())));
        let r = send(
            &path,
            11,
            Command::Login {
                profile: "web".into(),
            },
        )
        .await
        .expect("send");
        assert_eq!(r, Response::ok(11, Some("connected web".into())));

        
        assert!(matches!(
            bind(&path).await,
            Err(SocketError::AlreadyRunning(_))
        ));

        
        server.abort();
        let _ = server.await;
        bind(&path).await.expect("rebind over stale socket");
    }
}

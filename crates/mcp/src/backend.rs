
use crate::types::*;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::net::UnixStream;

tokio::task_local! {
    
    pub static AGENT: String;
}

#[derive(Debug, Clone, Copy, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreError {
    #[error("control core unavailable")]
    Unavailable,
    #[error("control request timed out")]
    Timeout,
    #[error("control request was rejected")]
    Rejected,
    #[error("invalid control response")]
    Protocol,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid forwarding rule")]
    InvalidTunnel,
    #[error("resource or session not found")]
    NotFound,
    #[error("vault is locked")]
    Locked,
    #[error("agent actions are paused by the administrator; resume them in the BroSSH GUI")]
    AgentPaused,
    #[error("shared terminal is busy; wait for its shell prompt or use write_terminal for a foreground application")]
    TerminalBusy,
    #[error("a shell command is already running; wait for it or use Stop agent in the BroSSH GUI")]
    CommandRunning,
    #[error("agent command was cancelled")]
    CommandCancelled,
    #[error("agent command timed out and was interrupted")]
    CommandTimeout,
    #[error("approval required: the action was queued for a human decision in the BroSSH GUI and has NOT run; poll get_action with action_id {} for the decision and output, and do not resend it", hex_id(.0))]
    ApprovalRequired([u8; 16]),
    #[error("this action is not available to agents; ask the administrator to do it in the BroSSH GUI")]
    NotPermitted,
}
fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}
fn parse_action_id(message: &str) -> Option<[u8; 16]> {
    let id = message.split("action_id=").nth(1)?.get(..32)?;
    let mut bytes = [0u8; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(id.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(bytes)
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    ProposeAction {
        session_id: u64,
        action: brossh_control::api::AgentAction,
        reason: String,
        rollback: Option<String>,
    },
    GetAction {
        action_id: String,
        #[serde(default)]
        wait_seconds: Option<u64>,
    },
    UnlockVault {
        password: brossh_control::api::WriteOnlySecret,
    },
    LockVault,
    GetVaultStatus,
    CheckForUpdates,
    GetUpdateStatus,
    DownloadUpdate,
    ListProfiles,
    ReadProfiles,
    ImportProfiles {
        path: String,
    },
    ExportProfiles {
        path: String,
    },
    ExportProfileFile {
        name: String,
        path: String,
        password: brossh_control::api::WriteOnlySecret,
    },
    InspectProfileFile {
        path: String,
        password: brossh_control::api::WriteOnlySecret,
    },
    ImportProfileFile {
        path: String,
        password: brossh_control::api::WriteOnlySecret,
        #[serde(default)]
        name: Option<String>,
    },
    CreateProfile {
        profile: brossh_control::api::ProfileDraft,
        password: Option<brossh_control::api::WriteOnlySecret>,
    },
    UpdateProfile {
        name: String,
        revision: u64,
        profile: brossh_control::api::ProfileDraft,
        password: Option<brossh_control::api::WriteOnlySecret>,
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
        password: Option<brossh_control::api::WriteOnlySecret>,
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
    OpenLocalPath {
        path: String,
    },
    OpenProfileFile {
        path: String,
    },
    Connect {
        profile: String,
    },
    Disconnect {
        session_id: u64,
    },
    ListSessions,
    RunCommand {
        session_id: u64,
        command: CommandText,
    },
    OpenTerminal {
        session_id: u64,
    },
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
    OpenRemoteDesktop {
        session_id: u64,
    },
    ListRemoteDesktops,
    CloseRemoteDesktop {
        desktop_id: String,
    },
    ListProxyListeners,
    SftpList {
        session_id: u64,
        path: String,
    },
    SftpCreateFile {
        session_id: u64,
        path: String,
    },
    SftpMakeDir {
        session_id: u64,
        path: String,
    },
    SftpRemoveFile {
        session_id: u64,
        path: String,
    },
    SftpRemoveDir {
        session_id: u64,
        path: String,
    },
    SftpRename {
        session_id: u64,
        from_path: String,
        to_path: String,
    },
    SftpCreateLink {
        session_id: u64,
        location: brossh_control::SftpLinkLocation,
        link_path: String,
        target_path: String,
    },
    SftpHash {
        session_id: u64,
        path: String,
        algorithm: brossh_control::SftpHashAlgorithm,
    },
    SftpOpen {
        session_id: u64,
        path: String,
        edit: bool,
        choose_application: bool,
    },
    SftpCopy {
        session_id: u64,
        from_path: String,
        to_path: String,
    },
    SftpMirror {
        session_id: u64,
        direction: brossh_control::TransferDirection,
        local_path: String,
        remote_path: String,
        delete_extra: bool,
        dry_run: bool,
    },
    SftpGet {
        session_id: u64,
        local_path: String,
        remote_path: String,
    },
    SftpPut {
        session_id: u64,
        local_path: String,
        remote_path: String,
    },
    SftpMount {
        session_id: u64,
    },
    SftpUnmount {
        session_id: u64,
    },
    AddTunnel {
        session_id: u64,
        direction: TunnelDirection,
        bind_address: String,
        bind_port: u16,
        target: Option<String>,
        #[serde(default)]
        connect_interface: Option<String>,
    },
    RemoveTunnel {
        session_id: u64,
        tunnel_id: String,
    },
    SetTunnelRunning {
        session_id: u64,
        tunnel_id: String,
        running: bool,
    },
    ApplySavedTunnels {
        session_id: u64,
    },
    ListTunnels,
    GenerateKey {
        name: String,
        algorithm: KeyAlgorithm,
        passphrase: Option<brossh_control::api::WriteOnlySecret>,
    },
    UnlockKey {
        id: String,
        passphrase: brossh_control::api::WriteOnlySecret,
    },
    ChangeKeyPassphrase {
        id: String,
        current_passphrase: Option<brossh_control::api::WriteOnlySecret>,
        new_passphrase: Option<brossh_control::api::WriteOnlySecret>,
    },
    ImportKey {
        name: String,
        format: brossh_control::PrivateKeyFormat,
        private_key: brossh_control::api::WriteOnlySecret,
        passphrase: Option<brossh_control::api::WriteOnlySecret>,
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
        format: brossh_control::PublicKeyFormat,
    },
    ExportPrivateKey {
        id: String,
        path: String,
        format: brossh_control::PrivateKeyFormat,
        passphrase: brossh_control::api::WriteOnlySecret,
    },
    ListKeys,
    ListKnownHosts,
    ImportKnownHosts {
        text: String,
    },
    RemoveKnownHost {
        id: brossh_control::api::KnownHostId,
    },
    ExportKnownHosts {
        ids: Vec<brossh_control::api::KnownHostId>,
    },
    SessionLog {
        session_id: u64,
    },
    ListChallenges,
    AnswerHostKey {
        challenge: u64,
        sha256: String,
        decision: brossh_control::HostKeyDecision,
    },
    DeclineChallenge {
        challenge: u64,
    },
    CancelLogin {
        attempt: u64,
    },
    ListTransfers,
    EnqueueTransfer {
        session_id: u64,
        direction: brossh_control::TransferDirection,
        local_path: String,
        remote_path: String,
        if_exists: Option<brossh_control::IfExistsPolicy>,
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
impl Operation {
    pub fn name(&self) -> &'static str {
        match self {
            Self::ProposeAction { .. } => "propose_action",
            Self::GetAction { .. } => "get_action",
            Self::UnlockVault { .. } => "unlock_vault",
            Self::LockVault => "lock_vault",
            Self::GetVaultStatus => "get_vault_status",
            Self::CheckForUpdates => "check_for_updates",
            Self::GetUpdateStatus => "get_update_status",
            Self::DownloadUpdate => "download_update",
            Self::ListProfiles => "list_profiles",
            Self::ReadProfiles => "read_profiles",
            Self::ImportProfiles { .. } => "import_profiles",
            Self::ExportProfiles { .. } => "export_profiles",
            Self::ExportProfileFile { .. } => "export_profile_file",
            Self::InspectProfileFile { .. } => "inspect_profile_file",
            Self::ImportProfileFile { .. } => "import_profile_file",
            Self::CreateProfile { .. } => "create_profile",
            Self::UpdateProfile { .. } => "update_profile",
            Self::DeleteProfile { .. } => "delete_profile",
            Self::GetProfilePreferences { .. } => "get_profile_preferences",
            Self::GetProfileAttempt { .. } => "get_profile_attempt",
            Self::UpdateProfilePreferences { .. } => "update_profile_preferences",
            Self::SetFtpPassword { .. } => "set_ftp_password",
            Self::ClearProfilePassword { .. } => "clear_profile_password",
            Self::AcceptChangedHostKey { .. } => "accept_changed_host_key",
            Self::GetAppSettings => "get_app_settings",
            Self::UpdateAppSettings { .. } => "update_app_settings",
            Self::GetProxySettings => "get_proxy_settings",
            Self::UpdateProxySettings { .. } => "update_proxy_settings",
            Self::SetProxyPasswordFromProfile { .. } => "set_proxy_password_from_profile",
            Self::ClearProxyPassword => "clear_proxy_password",
            Self::SetProfileProxyPasswordFromProfile { .. } => {
                "set_profile_proxy_password_from_profile"
            }
            Self::ClearProfileProxyPassword { .. } => "clear_profile_proxy_password",
            Self::OpenLocalPath { .. } => "open_local_path",
            Self::OpenProfileFile { .. } => "open_profile_file",
            Self::Connect { .. } => "connect",
            Self::Disconnect { .. } => "disconnect",
            Self::ListSessions => "list_sessions",
            Self::RunCommand { .. } => "run_command",
            Self::OpenTerminal { .. } => "open_terminal",
            Self::ListTerminalChannels => "list_terminal_channels",
            Self::WriteTerminal { .. } => "write_terminal",
            Self::ResizeTerminal { .. } => "resize_terminal",
            Self::CloseTerminal { .. } => "close_terminal",
            Self::OpenRemoteDesktop { .. } => "open_remote_desktop",
            Self::ListRemoteDesktops => "list_remote_desktops",
            Self::CloseRemoteDesktop { .. } => "close_remote_desktop",
            Self::ListProxyListeners => "list_proxy_listeners",
            Self::SftpList { .. } => "sftp_list",
            Self::SftpCreateFile { .. } => "sftp_create_file",
            Self::SftpMakeDir { .. } => "sftp_make_dir",
            Self::SftpRemoveFile { .. } => "sftp_remove_file",
            Self::SftpRemoveDir { .. } => "sftp_remove_dir",
            Self::SftpRename { .. } => "sftp_rename",
            Self::SftpCreateLink { .. } => "sftp_create_link",
            Self::SftpHash { .. } => "sftp_hash",
            Self::SftpOpen { .. } => "sftp_open",
            Self::SftpCopy { .. } => "sftp_copy",
            Self::SftpMirror { .. } => "sftp_mirror",
            Self::SftpGet { .. } => "sftp_get",
            Self::SftpPut { .. } => "sftp_put",
            Self::SftpMount { .. } => "sftp_mount",
            Self::SftpUnmount { .. } => "sftp_unmount",
            Self::AddTunnel { .. } => "add_tunnel",
            Self::RemoveTunnel { .. } => "remove_tunnel",
            Self::SetTunnelRunning { .. } => "set_tunnel_running",
            Self::ApplySavedTunnels { .. } => "apply_saved_tunnels",
            Self::ListTunnels => "list_tunnels",
            Self::GenerateKey { .. } => "generate_key",
            Self::UnlockKey { .. } => "unlock_key",
            Self::ChangeKeyPassphrase { .. } => "change_key_passphrase",
            Self::ImportKey { .. } => "import_key",
            Self::RenameKey { .. } => "rename_key",
            Self::DeleteKey { .. } => "delete_key",
            Self::ExportPublicKey { .. } => "export_public_key",
            Self::ExportPrivateKey { .. } => "export_private_key",
            Self::ListKeys => "list_keys",
            Self::ListKnownHosts => "list_known_hosts",
            Self::ImportKnownHosts { .. } => "import_known_hosts",
            Self::RemoveKnownHost { .. } => "remove_known_host",
            Self::ExportKnownHosts { .. } => "export_known_hosts",
            Self::SessionLog { .. } => "session_log",
            Self::ListChallenges => "list_challenges",
            Self::AnswerHostKey { .. } => "answer_host_key",
            Self::DeclineChallenge { .. } => "decline_challenge",
            Self::CancelLogin { .. } => "cancel_login",
            Self::ListTransfers => "list_transfers",
            Self::EnqueueTransfer { .. } => "enqueue_transfer",
            Self::PauseTransfer { .. } => "pause_transfer",
            Self::StartTransfer { .. } => "start_transfer",
            Self::RemoveTransfer { .. } => "remove_transfer",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Output {
    AgentAction(brossh_control::api::AgentActionInfo),
    VaultStatus(brossh_control::api::VaultStatusInfo),
    UpdateStatus(brossh_control::api::UpdateCheckInfo),
    UpdateDownload(brossh_control::api::UpdateDownloadInfo),
    Profiles(ProfileList),
    ProfileDetails(Vec<PublicProfile>),
    ProfileBundleImport(brossh_control::api::ProfileBundleImportInfo),
    ProfileFile(brossh_control::api::ProfileFileInfo),
    ProfilePreferences(brossh_control::api::ProfilePreferencesInfo),
    ProfileAttempt(brossh_control::api::ProfileAttemptInfo),
    AppSettings(brossh_control::api::AppSettingsInfo),
    ProxySettings(brossh_control::api::ProxySettingsInfo),
    Profile(PublicProfile),
    Session(SessionInfo),
    Sessions(SessionList),
    TerminalChannels(Vec<brossh_control::api::TerminalChannelInfo>),
    RemoteDesktops(Vec<brossh_control::api::RemoteDesktopInfo>),
    ProxyListeners(Vec<brossh_control::api::ProxyListenerInfo>),
    Ack(Acknowledged),
    Command(CommandOutput),
    Pending(PendingApproval),
    Files(FileList),
    Transfer(TransferResult),
    SftpMount(brossh_control::api::SftpMountInfo),
    SftpHash(brossh_control::api::SftpHashInfo),
    SftpOpen(brossh_control::api::SftpOpenInfo),
    SftpMirror(brossh_control::api::SftpMirrorInfo),
    Tunnel(TunnelInfo),
    ChangedHostKey(brossh_control::api::ChangedHostKeyInfo),
    Tunnels(TunnelList),
    Key(KeyInfo),
    Keys(KeyList),
    PublicKeyExport(String),
    KnownHosts(brossh_control::api::KnownHostsInfo),
    KnownHostsImport(brossh_control::api::KnownHostsImportInfo),
    KnownHostsExport(String),
    Log(SessionLog),
    Challenges(ChallengeList),
    Transfers(TransferQueueList),
    QueuedTransfer(brossh_control::api::QueuedTransferInfo),
}

#[async_trait]
pub trait CoreBackend: Send + Sync + 'static {
    async fn subscribe_events(&self) -> Result<brossh_control::events::EventStream, CoreError> {
        audit::observe(
            audit::observe(
                Err(CoreError::Unavailable),
                "mcp",
                "operation",
                file!(),
                line!(),
            ),
            "mcp",
            "operation",
            file!(),
            line!(),
        )
    }
    async fn execute(&self, operation: Operation) -> Result<Output, CoreError>;
}

pub struct InProcess<F>(pub F);
#[async_trait]
impl<F, Fut> CoreBackend for InProcess<F>
where
    F: Fn(Operation) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Output, CoreError>> + Send,
{
    async fn execute(&self, op: Operation) -> Result<Output, CoreError> {
        audit::observe((self.0)(op).await, "mcp", "execute", file!(), line!())
    }
}


pub struct TargetBackend<T> {
    target: Arc<T>,
}
impl<T> TargetBackend<T> {
    pub fn from_target(target: Arc<T>) -> Self {
        Self { target }
    }
}
#[async_trait]
impl<T: brossh_control::ControlTarget> CoreBackend for TargetBackend<T> {
    async fn subscribe_events(&self) -> Result<brossh_control::events::EventStream, CoreError> {
        audit::observe(
            self.target.subscribe_events().ok_or(CoreError::Unavailable),
            "mcp",
            "subscribe_events",
            file!(),
            line!(),
        )
    }
    async fn execute(&self, operation: Operation) -> Result<Output, CoreError> {
        
        
        let origin =
            brossh_control::events::Origin::mcp(&AGENT.try_with(Clone::clone).unwrap_or_default());
        audit::observe(
            audit::observe(
                brossh_control::events::as_client_from(
                    "brossh-mcp",
                    origin,
                    execute_target(self.target.as_ref(), operation),
                )
                .await
                .map_err(|_| CoreError::Unavailable),
                "mcp",
                "execute",
                file!(),
                line!(),
            ),
            "mcp",
            "execute",
            file!(),
            line!(),
        )?
    }
}
#[derive(Clone)]
pub struct UnixControl {
    client: Arc<VerifiedClient>,
}
impl UnixControl {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            client: Arc::new(VerifiedClient {
                path: path.into(),
                next_id: AtomicU64::new(1),
            }),
        }
    }
    pub fn default_path() -> Result<PathBuf, CoreError> {
        audit::observe(
            brossh_control::default_socket_path().map_err(|_| CoreError::Unavailable),
            "mcp",
            "default_path",
            file!(),
            line!(),
        )
    }
}
struct VerifiedClient {
    path: PathBuf,
    next_id: AtomicU64,
}
impl brossh_control::ControlTarget for VerifiedClient {
    async fn execute(
        &self,
        command: brossh_control::Command,
    ) -> Result<brossh_control::Reply, String> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let send = async {
            let uid = audit::observe(
                audit::observe(
                    std::fs::metadata("/proc/self").map_err(|_| CoreError::Unavailable),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?
            .uid();
            let meta = audit::observe(
                audit::observe(
                    std::fs::symlink_metadata(&self.path).map_err(|_| CoreError::Unavailable),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?;
            if !meta.file_type().is_socket() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
                return audit::observe(
                    Err(CoreError::Rejected),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                );
            }
            let mut stream = audit::observe(
                audit::observe(
                    UnixStream::connect(&self.path)
                        .await
                        .map_err(|_| CoreError::Unavailable),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?;
            if audit::observe(
                audit::observe(
                    stream.peer_cred().map_err(|_| CoreError::Rejected),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?
            .uid()
                != uid
            {
                return audit::observe(
                    Err(CoreError::Rejected),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                );
            }
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let request = brossh_control::Request {
                id,
                command,
                client: Some(audit::observe(
                    audit::observe(
                        brossh_control::events::ClientLabel::current("brossh-mcp")
                            .map_err(|_| CoreError::Unavailable),
                        "mcp",
                        "execute",
                        file!(),
                        line!(),
                    ),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                )?),
            };
            let bytes = audit::observe(
                audit::observe(
                    serde_json::to_vec(&request).map_err(|_| CoreError::Protocol),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    brossh_control::write_frame(&mut stream, &bytes)
                        .await
                        .map_err(|_| CoreError::Protocol),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?;
            let response = audit::observe(
                audit::observe(
                    brossh_control::read_response(&mut stream)
                        .await
                        .map_err(|_| CoreError::Protocol),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?;
            if response.id != Some(id) {
                return audit::observe(
                    Err(CoreError::Protocol),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                );
            }
            if response.status != brossh_control::Status::Ok {
                return audit::observe(
                    Err(CoreError::Rejected),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                );
            }
            Ok(brossh_control::Reply {
                detail: None,
                data: response.data,
            })
        };
        audit::observe(
            audit::observe(
                audit::observe(
                    tokio::time::timeout(Duration::from_secs(120), send)
                        .await
                        .map_err(|_| CoreError::Timeout.to_string()),
                    "mcp",
                    "execute",
                    file!(),
                    line!(),
                ),
                "mcp",
                "execute",
                file!(),
                line!(),
            )?
            .map_err(|e| e.to_string()),
            "mcp",
            "execute",
            file!(),
            line!(),
        )
    }
}
#[async_trait]
impl CoreBackend for UnixControl {
    async fn subscribe_events(&self) -> Result<brossh_control::events::EventStream, CoreError> {
        let client = audit::observe(
            audit::observe(
                brossh_control::events::ClientLabel::current("brossh-mcp")
                    .map_err(|_| CoreError::Unavailable),
                "mcp",
                "subscribe_events",
                file!(),
                line!(),
            ),
            "mcp",
            "subscribe_events",
            file!(),
            line!(),
        )?;
        audit::observe(
            brossh_control::events::subscribe(&self.client.path, client)
                .await
                .map_err(|_| CoreError::Unavailable),
            "mcp",
            "subscribe_events",
            file!(),
            line!(),
        )
    }

    async fn execute(&self, operation: Operation) -> Result<Output, CoreError> {
        audit::observe(
            execute_target(self.client.as_ref(), operation).await,
            "mcp",
            "execute",
            file!(),
            line!(),
        )
    }
}
async fn call<T: brossh_control::ControlTarget>(
    target: &T,
    command: brossh_control::Command,
) -> Result<brossh_control::Reply, CoreError> {
    
    
    audit::observe(
        target
            .execute(command)
            .await
            .map_err(|message| public_control_error(&message)),
        "mcp",
        "call",
        file!(),
        line!(),
    )
}
fn public_control_error(message: &str) -> CoreError {
    if message.starts_with("Approval required:") {
        return parse_action_id(message).map_or(CoreError::NotPermitted, CoreError::ApprovalRequired);
    }
    if message.starts_with("Blocked:") || message.starts_with("Agent action is not permitted") {
        return CoreError::NotPermitted;
    }
    if message.starts_with("Agent actions are paused by the administrator;") {
        CoreError::AgentPaused
    } else if message.starts_with("A shell command is running in this terminal;")
        || message.starts_with("An agent command is already running in this terminal") {
        CoreError::CommandRunning
    } else if message.starts_with("The existing terminal is not at an idle shell prompt;")
        || message.starts_with("Terminal is busy or is not at a shell prompt;") {
        CoreError::TerminalBusy
    } else if message.starts_with("Agent command cancelled")
        || message.starts_with("Queued agent command cancelled")
        || message.starts_with("Agent command interrupted") {
        CoreError::CommandCancelled
    } else if message.starts_with("Agent command exceeded ") {
        CoreError::CommandTimeout
    } else {
        CoreError::Rejected
    }
}
fn decode<T: serde::de::DeserializeOwned>(reply: brossh_control::Reply) -> Result<T, CoreError> {
    audit::observe(
        serde_json::from_value(audit::observe(
            reply.data.ok_or(CoreError::Protocol),
            "mcp",
            "decode",
            file!(),
            line!(),
        )?)
        .map_err(|_| CoreError::Protocol),
        "mcp",
        "decode",
        file!(),
        line!(),
    )
}
async fn sessions<T: brossh_control::ControlTarget>(
    target: &T,
) -> Result<Vec<SessionInfo>, CoreError> {
    audit::observe(
        decode(audit::observe(
            call(target, brossh_control::Command::ListSessions).await,
            "mcp",
            "sessions",
            file!(),
            line!(),
        )?),
        "mcp",
        "sessions",
        file!(),
        line!(),
    )
}
async fn profile_for<T: brossh_control::ControlTarget>(
    target: &T,
    id: u64,
) -> Result<String, CoreError> {
    audit::observe(
        sessions(target).await,
        "mcp",
        "profile_for",
        file!(),
        line!(),
    )?
    .into_iter()
    .find(|s| s.id == id)
    .map(|s| s.profile)
    .ok_or(CoreError::NotFound)
}
fn public_key(key: brossh_control::api::KeyInfo) -> Result<KeyInfo, CoreError> {
    let public = audit::observe(
        audit::observe(
            keyring::import_public(&key.public_openssh, keyring::PublicFormat::OpenSsh)
                .map_err(|_| CoreError::InvalidPublicKey),
            "mcp",
            "public_key",
            file!(),
            line!(),
        ),
        "mcp",
        "public_key",
        file!(),
        line!(),
    )?;
    let public_keys = audit::observe(
        [KeyFormat::OpenSsh, KeyFormat::Rfc4716, KeyFormat::Pem]
            .into_iter()
            .map(|format| {
                let text = audit::observe(
                    audit::observe(
                        keyring::export_public(&public, format.into())
                            .map_err(|_| CoreError::InvalidPublicKey),
                        "mcp",
                        "public_key",
                        file!(),
                        line!(),
                    ),
                    "mcp",
                    "public_key",
                    file!(),
                    line!(),
                )?;
                PublicKeyText::parse(format, text)
            })
            .collect::<Result<Vec<_>, _>>(),
        "mcp",
        "public_key",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok(KeyInfo {
            id: key.id,
            name: key.name,
            fingerprint: key.fingerprint,
            public_keys,
        }),
        "mcp",
        "public_key",
        file!(),
        line!(),
    )
}
fn tunnel(info: brossh_control::api::TunnelInfo) -> Result<TunnelInfo, CoreError> {
    let direction = match info.rule.direction.as_str() {
        "local" => TunnelDirection::Local,
        "remote" => TunnelDirection::Remote,
        "dynamic" => TunnelDirection::Dynamic,
        _ => return audit::observe(Err(CoreError::Protocol), "mcp", "tunnel", file!(), line!()),
    };
    audit::observe(
        Ok(TunnelInfo {
            id: info.id,
            session_id: info.session_id,
            direction,
            bind_address: info.rule.bind_address,
            bind_port: info.rule.bind_port,
            target: info.rule.target,
            state: info.status,
        }),
        "mcp",
        "tunnel",
        file!(),
        line!(),
    )
}
/// Dangerous actions held by the safety check come back as a pending result
/// (a normal tool result), not as an error.
async fn execute_target<T: brossh_control::ControlTarget>(
    target: &T,
    op: Operation,
) -> Result<Output, CoreError> {
    match execute_target_inner(target, op).await {
        Err(CoreError::ApprovalRequired(id)) => {
            let action_id = hex_id(&id);
            let reason = match call(target, brossh_control::Command::GetAction { action_id: action_id.clone(), wait_seconds: None }).await {
                Ok(reply) => decode::<brossh_control::api::AgentActionInfo>(reply)
                    .map(|info| info.reason.strip_prefix("BroSSH safety check: ").unwrap_or(&info.reason).to_owned())
                    .unwrap_or_else(|_| "flagged as dangerous".into()),
                Err(_) => "flagged as dangerous".into(),
            };
            Ok(Output::Pending(PendingApproval::new(action_id, reason)))
        }
        other => other,
    }
}
async fn execute_target_inner<T: brossh_control::ControlTarget>(
    target: &T,
    op: Operation,
) -> Result<Output, CoreError> {
    use brossh_control::{api, Command};
    let is_get = matches!(&op, Operation::SftpGet { .. });
    audit::observe(
        match op {
            Operation::ProposeAction { session_id, action, reason, rollback } => {
                Ok(Output::AgentAction(decode(call(target, Command::ProposeAction {
                    session_id, action, reason, rollback,
                }).await?)?))
            }
            Operation::GetAction { action_id, wait_seconds } => {
                Ok(Output::AgentAction(decode(call(target, Command::GetAction { action_id, wait_seconds }).await?)?))
            }
            Operation::UnlockVault { password } => {
                audit::observe(
                    call(target, Command::UnlockVault { password }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::LockVault => {
                audit::observe(
                    call(target, Command::LockVault).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::GetVaultStatus => Ok(Output::VaultStatus(audit::observe(
                decode(audit::observe(
                    call(target, Command::GetVaultStatus).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::CheckForUpdates => Ok(Output::UpdateStatus(audit::observe(
                decode(audit::observe(
                    call(target, Command::CheckForUpdates).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::GetUpdateStatus => Ok(Output::UpdateStatus(audit::observe(
                decode(audit::observe(
                    call(target, Command::GetUpdateStatus).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::DownloadUpdate => Ok(Output::UpdateDownload(audit::observe(
                decode(audit::observe(
                    call(target, Command::DownloadUpdate).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::ListProfiles => {
                let profiles: Vec<api::ProfileInfo> = audit::observe(
                    decode(audit::observe(
                        call(target, Command::ListProfiles).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Profiles(ProfileList {
                    profiles: profiles
                        .into_iter()
                        .map(|p| ProfileSummary {
                            name: p.name,
                            host: p.host,
                        })
                        .collect(),
                }))
            }
            Operation::ReadProfiles => Ok(Output::ProfileDetails(audit::observe(
                decode(audit::observe(
                    call(target, Command::ListProfiles).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::ImportProfiles { path } => Ok(Output::ProfileBundleImport(audit::observe(
                decode(audit::observe(
                    call(target, Command::ImportProfileBundle { path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::ExportProfiles { path } => {
                audit::observe(
                    call(target, Command::ExportProfileBundle { path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ExportProfileFile {
                name,
                path,
                password,
            } => {
                audit::observe(
                    call(
                        target,
                        Command::ExportProfileFile {
                            name,
                            path,
                            password,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::InspectProfileFile { path, password } => {
                Ok(Output::ProfileFile(audit::observe(
                    decode(audit::observe(
                        call(target, Command::InspectProfileFile { path, password }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::ImportProfileFile {
                path,
                password,
                name,
            } => {
                audit::observe(
                    call(
                        target,
                        Command::ImportProfileFile {
                            path,
                            password,
                            name,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::CreateProfile { profile, password } => {
                let result = audit::observe(
                    call(target, Command::CreateProfile { profile, password }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Profile(audit::observe(
                    decode(result),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::UpdateProfile {
                name,
                revision,
                profile,
                password,
            } => {
                let result = audit::observe(
                    call(
                        target,
                        Command::UpdateProfile {
                            name,
                            revision,
                            profile,
                            password,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Profile(audit::observe(
                    decode(result),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::DeleteProfile { name, revision } => {
                audit::observe(
                    call(target, Command::DeleteProfile { name, revision }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::GetProfilePreferences { name } => {
                Ok(Output::ProfilePreferences(audit::observe(
                    decode(audit::observe(
                        call(target, Command::GetProfilePreferences { name }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::GetProfileAttempt { name } => Ok(Output::ProfileAttempt(audit::observe(
                decode(audit::observe(
                    call(target, Command::GetProfileAttempt { name }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::UpdateProfilePreferences {
                name,
                revision,
                preferences,
            } => Ok(Output::ProfilePreferences(audit::observe(
                decode(audit::observe(
                    call(
                        target,
                        Command::UpdateProfilePreferences {
                            name,
                            revision,
                            preferences,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::SetFtpPassword { name, password } => {
                audit::observe(
                    call(target, Command::SetFtpPassword { name, password }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ClearProfilePassword { name } => {
                audit::observe(
                    call(target, Command::ClearProfilePassword { name }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::AcceptChangedHostKey {
                profile,
                presented_sha256,
            } => Ok(Output::ChangedHostKey(audit::observe(
                decode(audit::observe(
                    call(
                        target,
                        Command::AcceptChangedHostKey {
                            profile,
                            presented_sha256,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::GetAppSettings => Ok(Output::AppSettings(audit::observe(
                decode(audit::observe(
                    call(target, Command::GetAppSettings).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::UpdateAppSettings { settings } => Ok(Output::AppSettings(audit::observe(
                decode(audit::observe(
                    call(target, Command::UpdateAppSettings { settings }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::GetProxySettings => Ok(Output::ProxySettings(audit::observe(
                decode(audit::observe(
                    call(target, Command::GetProxySettings).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::UpdateProxySettings { settings } => {
                Ok(Output::ProxySettings(audit::observe(
                    decode(audit::observe(
                        call(target, Command::UpdateProxySettings { settings }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::SetProxyPasswordFromProfile { profile } => {
                audit::observe(
                    call(target, Command::SetProxyPasswordFromProfile { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ClearProxyPassword => {
                audit::observe(
                    call(target, Command::ClearProxyPassword).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SetProfileProxyPasswordFromProfile { profile } => {
                audit::observe(
                    call(
                        target,
                        Command::SetProfileProxyPasswordFromProfile { profile },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ClearProfileProxyPassword { profile } => {
                audit::observe(
                    call(target, Command::ClearProfileProxyPassword { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::OpenProfileFile { path } => {
                audit::observe(
                    call(target, Command::OpenProfileFile { path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::OpenLocalPath { path } => {
                audit::observe(
                    call(target, Command::OpenLocalPath { path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::Connect { profile } => {
                audit::observe(
                    call(
                        target,
                        Command::Login {
                            profile: profile.clone(),
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let session = audit::observe(
                    audit::observe(
                        sessions(target).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?
                    .into_iter()
                    .find(|s| s.profile == profile)
                    .ok_or(CoreError::NotFound),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Session(session))
            }
            Operation::Disconnect { session_id } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::Logout { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListSessions => Ok(Output::Sessions(SessionList {
                sessions: audit::observe(
                    sessions(target).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?,
            })),
            Operation::RunCommand {
                session_id,
                command,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let out: api::CommandOutput = audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::RunCommand {
                                profile,
                                command: command.0,
                                timeout_secs: Some(60),
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Command(CommandOutput {
                    stdout: out.stdout,
                    stderr: out.stderr,
                    exit_code: out.exit_status,
                    truncated: out.truncated,
                }))
            }
            Operation::OpenTerminal { session_id } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::NewTerminal { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListTerminalChannels => Ok(Output::TerminalChannels(audit::observe(
                decode(audit::observe(
                    call(target, Command::ListTerminalChannels).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::WriteTerminal { terminal_id, text } => {
                audit::observe(
                    call(target, Command::WriteTerminal { terminal_id, text }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ResizeTerminal {
                terminal_id,
                columns,
                rows,
            } => {
                if columns == 0 || rows == 0 {
                    return audit::observe(
                        Err(CoreError::Rejected),
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    );
                }
                audit::observe(
                    call(
                        target,
                        Command::ResizeTerminal {
                            terminal_id,
                            columns,
                            rows,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::CloseTerminal { terminal_id } => {
                audit::observe(
                    call(target, Command::CloseTerminal { terminal_id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::OpenRemoteDesktop { session_id } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::NewRemoteDesktop { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListRemoteDesktops => Ok(Output::RemoteDesktops(audit::observe(
                decode(audit::observe(
                    call(target, Command::ListRemoteDesktops).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::CloseRemoteDesktop { desktop_id } => {
                audit::observe(
                    call(target, Command::CloseRemoteDesktop { desktop_id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListProxyListeners => Ok(Output::ProxyListeners(audit::observe(
                decode(audit::observe(
                    call(target, Command::ListProxyListeners).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::SftpList { session_id, path } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let entries: Vec<api::FileEntry> = audit::observe(
                    decode(audit::observe(
                        call(target, Command::SftpList { profile, path }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Files(FileList {
                    entries: entries
                        .into_iter()
                        .map(|f| FileEntry {
                            name: f.name,
                            size: Some(f.size),
                            is_directory: f.kind == "directory",
                        })
                        .collect(),
                }))
            }
            Operation::SftpHash {
                session_id,
                path,
                algorithm,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::SftpHash(audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::SftpHash {
                                profile,
                                path,
                                algorithm,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::SftpMirror {
                session_id,
                direction,
                local_path,
                remote_path,
                delete_extra,
                dry_run,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::SftpMirror(audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::SftpMirror {
                                profile,
                                direction,
                                local_path,
                                remote_path,
                                delete_extra,
                                dry_run,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::SftpCopy {
                session_id,
                from_path,
                to_path,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(
                        target,
                        Command::SftpCopy {
                            profile,
                            from_path,
                            to_path,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpOpen {
                session_id,
                path,
                edit,
                choose_application,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::SftpOpen(audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::SftpOpen {
                                profile,
                                path,
                                edit,
                                choose_application,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::SftpMount { session_id } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let info: api::SftpMountInfo = audit::observe(
                    decode(audit::observe(
                        call(target, Command::SftpMount { profile }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::SftpMount(info))
            }
            Operation::SftpUnmount { session_id } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::SftpUnmount { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpCreateFile { session_id, path } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::SftpCreateFile { profile, path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpMakeDir { session_id, path } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::SftpMakeDir { profile, path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpRemoveFile { session_id, path } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::SftpRemoveFile { profile, path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpRemoveDir { session_id, path } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::SftpRemoveDir { profile, path }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpRename {
                session_id,
                from_path,
                to_path,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(
                        target,
                        Command::SftpRename {
                            profile,
                            from_path,
                            to_path,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpCreateLink {
                session_id,
                location,
                link_path,
                target_path,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(
                        target,
                        Command::SftpCreateLink {
                            profile,
                            location,
                            link_path,
                            target_path,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SftpGet {
                session_id,
                local_path,
                remote_path,
            }
            | Operation::SftpPut {
                session_id,
                local_path,
                remote_path,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let command = if is_get {
                    Command::SftpGet {
                        profile,
                        local_path: Some(local_path.clone()),
                        remote_path: remote_path.clone(),
                    }
                } else {
                    Command::SftpPut {
                        profile,
                        local_path: Some(local_path.clone()),
                        remote_path: remote_path.clone(),
                        content: None,
                    }
                };
                let info: api::TransferInfo = audit::observe(
                    decode(audit::observe(
                        call(target, command).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Transfer(TransferResult {
                    local_path,
                    remote_path,
                    bytes: info.bytes,
                }))
            }
            Operation::AddTunnel {
                session_id,
                direction,
                bind_address,
                bind_port,
                target: destination,
                connect_interface,
            } => {
                audit::observe(
                    validate_tunnel(
                        direction.clone(),
                        &bind_address,
                        bind_port,
                        destination.as_deref(),
                        connect_interface.as_deref(),
                    ),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                let rule = vault_core::ForwardRule {
                    direction,
                    bind_address,
                    bind_port,
                    target: destination,
                    comment: String::new(),
                    connect_interface,
                };
                let reply = audit::observe(
                    call(
                        target,
                        Command::AddTunnel {
                            profile: profile.clone(),
                            rule,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                if reply.data.is_some() {
                    let info: api::TunnelInfo =
                        audit::observe(decode(reply), "mcp", "execute_target", file!(), line!())?;
                    return Ok(Output::Tunnel(audit::observe(
                        tunnel(info),
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?));
                }
                let infos: Vec<api::TunnelInfo> = audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::ListTunnels {
                                profile: Some(profile),
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Tunnel(audit::observe(
                    tunnel(audit::observe(
                        infos.into_iter().last().ok_or(CoreError::NotFound),
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::RemoveTunnel {
                session_id,
                tunnel_id,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::RemoveTunnel { profile, tunnel_id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::SetTunnelRunning {
                session_id,
                tunnel_id,
                running,
            } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(
                        target,
                        Command::SetTunnelRunning {
                            profile,
                            tunnel_id,
                            running,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ApplySavedTunnels { session_id } => {
                let profile = audit::observe(
                    profile_for(target, session_id).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    call(target, Command::ApplySavedTunnels { profile }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListTunnels => {
                let infos: Vec<api::TunnelInfo> = audit::observe(
                    decode(audit::observe(
                        call(target, Command::ListTunnels { profile: None }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Tunnels(TunnelList {
                    tunnels: audit::observe(
                        infos.into_iter().map(tunnel).collect::<Result<_, _>>(),
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?,
                }))
            }
            Operation::GenerateKey {
                name,
                algorithm,
                passphrase,
            } => {
                let algorithm = match algorithm {
                    KeyAlgorithm::Ed25519 => brossh_control::KeyAlgorithm::Ed25519,
                    KeyAlgorithm::Rsa2048 => brossh_control::KeyAlgorithm::Rsa2048,
                    KeyAlgorithm::Rsa3072 => brossh_control::KeyAlgorithm::Rsa3072,
                    KeyAlgorithm::Rsa4096 => brossh_control::KeyAlgorithm::Rsa4096,
                    KeyAlgorithm::EcdsaP256 => brossh_control::KeyAlgorithm::EcdsaP256,
                };
                let key = audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::GenerateKey {
                                name,
                                algorithm,
                                comment: None,
                                passphrase,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Key(audit::observe(
                    public_key(key),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::UnlockKey { id, passphrase } => {
                audit::observe(
                    call(target, Command::UnlockKey { id, passphrase }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ChangeKeyPassphrase {
                id,
                current_passphrase,
                new_passphrase,
            } => {
                audit::observe(
                    call(
                        target,
                        Command::ChangeKeyPassphrase {
                            id,
                            current_passphrase,
                            new_passphrase,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ImportKey {
                name,
                format,
                private_key,
                passphrase,
            } => {
                let key = audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::ImportKey {
                                name,
                                format,
                                private_key,
                                passphrase,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Key(audit::observe(
                    public_key(key),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?))
            }
            Operation::RenameKey { id, name } => {
                audit::observe(
                    call(target, Command::RenameKey { id, name }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::DeleteKey { id } => {
                audit::observe(
                    call(target, Command::DeleteKey { id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ExportPublicKey { id, format } => {
                let exported: api::TextExport = audit::observe(
                    decode(audit::observe(
                        call(target, Command::ExportPublicKey { id, format }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::PublicKeyExport(exported.text))
            }
            Operation::ExportPrivateKey {
                id,
                path,
                format,
                passphrase,
            } => {
                audit::observe(
                    call(
                        target,
                        Command::ExportPrivateKey {
                            id,
                            path,
                            format,
                            passphrase,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListChallenges => Ok(Output::Challenges(ChallengeList {
                challenges: audit::observe(
                    decode(audit::observe(
                        call(target, Command::ListChallenges).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?,
            })),
            Operation::AnswerHostKey {
                challenge,
                sha256,
                decision,
            } => {
                audit::observe(
                    call(
                        target,
                        Command::AnswerHostKey {
                            challenge,
                            sha256,
                            decision,
                        },
                    )
                    .await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::DeclineChallenge { challenge } => {
                audit::observe(
                    call(target, Command::DeclineChallenge { challenge }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListTransfers => Ok(Output::Transfers(TransferQueueList {
                transfers: audit::observe(
                    decode(audit::observe(
                        call(target, Command::ListTransfers).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?,
            })),
            Operation::EnqueueTransfer {
                session_id,
                direction,
                local_path,
                remote_path,
                if_exists,
                paused,
            } => {
                let job = audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::EnqueueTransfer {
                                session: session_id,
                                direction,
                                local_path,
                                remote_path,
                                if_exists,
                                paused,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::QueuedTransfer(job))
            }
            Operation::PauseTransfer { id } => {
                audit::observe(
                    call(target, Command::PauseTransfer { id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::StartTransfer { id } => {
                audit::observe(
                    call(target, Command::StartTransfer { id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::RemoveTransfer { id } => {
                audit::observe(
                    call(target, Command::RemoveTransfer { id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::CancelLogin { attempt } => {
                audit::observe(
                    call(target, Command::CancelLogin { attempt }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ListKeys => {
                let keys: Vec<api::KeyInfo> = audit::observe(
                    decode(audit::observe(
                        call(target, Command::ListKeys).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Keys(KeyList {
                    keys: audit::observe(
                        keys.into_iter().map(public_key).collect::<Result<_, _>>(),
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?,
                }))
            }
            Operation::ListKnownHosts => Ok(Output::KnownHosts(audit::observe(
                decode(audit::observe(
                    call(target, Command::ListKnownHosts).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::ImportKnownHosts { text } => Ok(Output::KnownHostsImport(audit::observe(
                decode(audit::observe(
                    call(target, Command::ImportKnownHosts { text }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?),
                "mcp",
                "execute_target",
                file!(),
                line!(),
            )?)),
            Operation::RemoveKnownHost { id } => {
                audit::observe(
                    call(target, Command::RemoveKnownHost { id }).await,
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Ack(Acknowledged { success: true }))
            }
            Operation::ExportKnownHosts { ids } => {
                let exported: api::TextExport = audit::observe(
                    decode(audit::observe(
                        call(target, Command::ExportKnownHosts { ids }).await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::KnownHostsExport(exported.text))
            }
            Operation::SessionLog { session_id } => {
                let log: api::SessionLog = audit::observe(
                    decode(audit::observe(
                        call(
                            target,
                            Command::SessionLog {
                                session: session_id,
                            },
                        )
                        .await,
                        "mcp",
                        "execute_target",
                        file!(),
                        line!(),
                    )?),
                    "mcp",
                    "execute_target",
                    file!(),
                    line!(),
                )?;
                Ok(Output::Log(SessionLog {
                    session_id: log.session_id,
                    transcript: log.text,
                    truncated: log.truncated,
                }))
            }
        },
        "mcp",
        "execute_target",
        file!(),
        line!(),
    )
}
pub fn validate_tunnel(
    direction: TunnelDirection,
    bind_address: &str,
    bind_port: u16,
    target: Option<&str>,
    connect_interface: Option<&str>,
) -> Result<(), CoreError> {
    let rule = vault_core::ForwardRule {
        direction,
        bind_address: bind_address.into(),
        bind_port,
        target: target.map(str::to_owned),
        comment: String::new(),
        connect_interface: connect_interface.map(str::to_owned),
    };
    audit::observe(
        audit::observe(
            ssh_transport::validate_rule(&rule).map_err(|_| CoreError::InvalidTunnel),
            "mcp",
            "validate_tunnel",
            file!(),
            line!(),
        ),
        "mcp",
        "validate_tunnel",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "mcp", "validate_tunnel", file!(), line!())
}

#[cfg(test)]
mod tests {
    #[test]
    fn agent_failures_are_actionable_without_exposing_backend_details() {
        use super::{public_control_error, CoreError};
        for (detail, expected) in [
            ("Agent actions are paused by the administrator; SECRET", "paused by the administrator"),
            ("The existing terminal is not at an idle shell prompt; SECRET", "write_terminal"),
            ("A shell command is running in this terminal; SECRET", "Stop agent"),
            ("Queued agent command cancelled SECRET", "cancelled"),
            ("database password SECRET", "control request was rejected"),
        ] {
            let public = public_control_error(detail).to_string();
            assert!(public.contains(expected));
            assert!(!public.contains("SECRET"));
        }
        assert!(matches!(public_control_error("prefix Agent actions are paused by the administrator; SECRET"), CoreError::Rejected));
    }
    use super::*;
    use brossh_control::{api, ControlTarget};
    use std::sync::Mutex;

    #[test]
    fn agent_s2c_source_interface_uses_the_core_forward_validator() {
        assert!(validate_tunnel(
            vault_core::ForwardDirection::Remote,
            "127.0.0.1",
            9000,
            Some("127.0.0.1:22"),
            Some("127.0.0.2"),
        )
        .is_ok());
        assert!(validate_tunnel(
            vault_core::ForwardDirection::Remote,
            "127.0.0.1",
            9000,
            Some("127.0.0.1:22"),
            Some("not-an-ip"),
        )
        .is_err());
    }

    #[derive(Default)]
    struct RecordingTarget(Mutex<Vec<brossh_control::Command>>);

    impl ControlTarget for RecordingTarget {
        async fn execute(
            &self,
            command: brossh_control::Command,
        ) -> Result<brossh_control::Reply, String> {
                let reply = match &command {
                    brossh_control::Command::GenerateKey { name, .. } => {
                        brossh_control::Reply::data(&api::KeyInfo {
                            id: "generated-id".into(),
                            name: name.clone(),
                            algorithm: "ssh-ed25519".into(),
                            fingerprint: "SHA256:abc".into(),
                            public_openssh: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti".into(),
                        })?
                    }
                    brossh_control::Command::ImportProfileBundle { .. } => {
                        brossh_control::Reply::data(&api::ProfileBundleImportInfo {
                            imported: 2,
                        })?
                    }
                    brossh_control::Command::GetProfilePreferences { .. } => {
                        brossh_control::Reply::data(&api::ProfilePreferencesInfo {
                            revision: 0,
                            preferences: vault_core::ProfilePreferences::default(),
                        })?
                    }
                    brossh_control::Command::GetProfileAttempt { .. } => {
                        brossh_control::Reply::data(&api::ProfileAttemptInfo { attempt: None })?
                    }
                    brossh_control::Command::UpdateProfilePreferences { revision, preferences, .. } => {
                        brossh_control::Reply::data(&api::ProfilePreferencesInfo { revision: revision + 1, preferences: preferences.clone() })?
                    }
                    brossh_control::Command::ImportKey { .. } => {
                        brossh_control::Reply::data(&api::KeyInfo {
                            id: "k1".into(),
                            name: "work".into(),
                            algorithm: "ssh-ed25519".into(),
                            fingerprint: "SHA256:abc".into(),
                            public_openssh: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti".into(),
                        })?
                    }
                    brossh_control::Command::ListKnownHosts => {
                        brossh_control::Reply::data(&api::KnownHostsInfo {
                            entries: Vec::new(),
                            unsupported_lines: 2,
                        })?
                    }
                    brossh_control::Command::ExportKnownHosts { .. }
                    | brossh_control::Command::ExportPublicKey { .. } => {
                        brossh_control::Reply::data(&api::TextExport {
                            text: "host ssh-ed25519 AAAA".into(),
                        })?
                    }
                    brossh_control::Command::ListSessions => {
                        brossh_control::Reply::data(&vec![api::SessionInfo {
                            id: 7,
                            profile: "prod".into(),
                            endpoint: "operator@example.test:22".into(),
                            socket_peer_address: "127.0.0.1:22".into(),
                            connected_at: 1,
                            alive: true,
                            lost_reason: None,
                            tunnels: 0,
                        }])?
                    }
                    brossh_control::Command::ListTerminalChannels => {
                        brossh_control::Reply::data(&Vec::<api::TerminalChannelInfo>::new())?
                    }
                    brossh_control::Command::ListRemoteDesktops => {
                        brossh_control::Reply::data(&Vec::<api::RemoteDesktopInfo>::new())?
                    }
                    brossh_control::Command::ListProxyListeners => {
                        brossh_control::Reply::data(&Vec::<api::ProxyListenerInfo>::new())?
                    }
                    brossh_control::Command::SftpMount { profile } => {
                        brossh_control::Reply::data(&api::SftpMountInfo {
                            profile: profile.clone(),
                            mountpoint: "/tmp/remote".into(),
                            remote_path: ".".into(),
                            read_only: false,
                        })?
                    }
                    _ => brossh_control::Reply::none(),
                };
                self.0.lock().expect("commands lock").push(command);
                Ok(reply)
        }
    }

    #[tokio::test]
    async fn terminal_and_rdp_operations_use_typed_core_commands() {
        let target = RecordingTarget::default();
        assert!(matches!(
            execute_target(&target, Operation::ListTerminalChannels).await.unwrap(),
            Output::TerminalChannels(channels) if channels.is_empty()
        ));
        for operation in [
            Operation::WriteTerminal {
                terminal_id: "term-1".into(),
                text: "vim".into(),
            },
            Operation::ResizeTerminal {
                terminal_id: "term-1".into(),
                columns: 120,
                rows: 40,
            },
            Operation::CloseTerminal {
                terminal_id: "term-1".into(),
            },
        ] {
            assert!(matches!(
                execute_target(&target, operation).await.unwrap(),
                Output::Ack(_)
            ));
        }
        assert!(matches!(
            execute_target(&target, Operation::OpenRemoteDesktop { session_id: 7 })
                .await
                .unwrap(),
            Output::Ack(_)
        ));
        assert!(matches!(
            execute_target(&target, Operation::ListRemoteDesktops).await.unwrap(),
            Output::RemoteDesktops(desktops) if desktops.is_empty()
        ));
        assert!(matches!(
            execute_target(
                &target,
                Operation::CloseRemoteDesktop {
                    desktop_id: "rdp-1".into()
                }
            )
            .await
            .unwrap(),
            Output::Ack(_)
        ));

        let commands = target.0.lock().expect("commands lock");
        assert!(matches!(
            commands.as_slice(),
            [
                brossh_control::Command::ListTerminalChannels,
                brossh_control::Command::WriteTerminal { terminal_id: t1, text },
                brossh_control::Command::ResizeTerminal { terminal_id: t2, columns: 120, rows: 40 },
                brossh_control::Command::CloseTerminal { terminal_id: t3 },
                brossh_control::Command::ListSessions,
                brossh_control::Command::NewRemoteDesktop { profile },
                brossh_control::Command::ListRemoteDesktops,
                brossh_control::Command::CloseRemoteDesktop { desktop_id },
            ] if t1 == "term-1" && t2 == "term-1" && t3 == "term-1"
                && text == "vim" && profile == "prod" && desktop_id == "rdp-1"
        ));
    }

    #[tokio::test]
    async fn proxy_listener_status_uses_shared_control_command() {
        let target = RecordingTarget::default();
        assert!(matches!(
            execute_target(&target, Operation::ListProxyListeners)
                .await
                .unwrap(),
            Output::ProxyListeners(listeners) if listeners.is_empty()
        ));
        assert!(matches!(
            target.0.lock().expect("commands lock").as_slice(),
            [brossh_control::Command::ListProxyListeners]
        ));
    }

    #[tokio::test]
    async fn profile_proxy_credentials_use_vault_handle_commands() {
        let target = RecordingTarget::default();
        for operation in [
            Operation::SetProfileProxyPasswordFromProfile {
                profile: "build-host".into(),
            },
            Operation::ClearProfileProxyPassword {
                profile: "build-host".into(),
            },
        ] {
            assert!(matches!(
                execute_target(&target, operation).await.unwrap(),
                Output::Ack(Acknowledged { success: true })
            ));
        }
        assert!(matches!(
            target.0.lock().expect("commands lock").as_slice(),
            [
                brossh_control::Command::SetProfileProxyPasswordFromProfile { profile: set },
                brossh_control::Command::ClearProfileProxyPassword { profile: clear },
            ] if set == "build-host" && clear == "build-host"
        ));
    }

    #[tokio::test]
    async fn profile_document_uses_the_shared_window_command() {
        let target = RecordingTarget::default();
        assert!(matches!(
            execute_target(
                &target,
                Operation::OpenProfileFile {
                    path: "/tmp/copied profile.vssh".into()
                }
            )
            .await
            .unwrap(),
            Output::Ack(_)
        ));
        assert!(
            matches!(target.0.lock().unwrap().as_slice(), [brossh_control::Command::OpenProfileFile { path }] if path == "/tmp/copied profile.vssh")
        );
    }

    #[tokio::test]
    async fn local_folder_reveal_uses_the_shared_control_command() {
        let target = RecordingTarget::default();
        assert!(matches!(
            execute_target(
                &target,
                Operation::OpenLocalPath {
                    path: "/tmp/downloads".into(),
                }
            )
            .await
            .unwrap(),
            Output::Ack(Acknowledged { success: true })
        ));
        assert!(matches!(
            target.0.lock().expect("commands lock").as_slice(),
            [brossh_control::Command::OpenLocalPath { path }]
                if path == "/tmp/downloads"
        ));
    }

    #[tokio::test]
    async fn key_and_trust_operations_use_typed_commands_and_redact_secrets() {
        let target = RecordingTarget::default();
        let imported = execute_target(
            &target,
            Operation::ImportKey {
                name: "work".into(),
                format: brossh_control::PrivateKeyFormat::OpenSsh,
                private_key: api::WriteOnlySecret::new("PRIVATE-MATERIAL".into()),
                passphrase: Some(api::WriteOnlySecret::new("file-password".into())),
            },
        )
        .await
        .expect("import dispatch");
        if let Output::Key(key) = &imported {
            assert_eq!(serde_json::to_value(key).unwrap()["id"], "k1");
        }
        assert!(matches!(imported, Output::Key(KeyInfo { name, .. }) if name == "work"));

        let listed = execute_target(&target, Operation::ListKnownHosts)
            .await
            .expect("trust list");
        assert!(matches!(listed, Output::KnownHosts(info) if info.unsupported_lines == 2));
        let exported = execute_target(&target, Operation::ExportKnownHosts { ids: Vec::new() })
            .await
            .expect("trust export");
        assert!(matches!(exported, Output::KnownHostsExport(text) if text.contains("ssh-ed25519")));

        let private_export = execute_target(
            &target,
            Operation::ExportPrivateKey {
                id: "k1".into(),
                path: "/tmp/key.ppk".into(),
                format: brossh_control::PrivateKeyFormat::Putty,
                passphrase: api::WriteOnlySecret::new("private-export-pass".into()),
            },
        )
        .await
        .expect("private export dispatch");
        assert!(matches!(
            private_export,
            Output::Ack(Acknowledged { success: true })
        ));

        let commands = target.0.lock().expect("commands lock");
        assert!(matches!(
            commands[0],
            brossh_control::Command::ImportKey { .. }
        ));
        assert!(matches!(
            commands[1],
            brossh_control::Command::ListKnownHosts
        ));
        assert!(
            matches!(commands[2], brossh_control::Command::ExportKnownHosts { ref ids } if ids.is_empty())
        );
        assert!(matches!(
            &commands[3],
            brossh_control::Command::ExportPrivateKey {
                id,
                path,
                format: brossh_control::PrivateKeyFormat::Putty,
                passphrase,
            } if id == "k1" && path == "/tmp/key.ppk" && passphrase.expose() == "private-export-pass"
        ));
        let debug = format!("{commands:?}");
        assert!(!debug.contains("PRIVATE-MATERIAL"));
        assert!(!debug.contains("file-password"));
        assert!(!debug.contains("private-export-pass"));
    }

    #[tokio::test]
    async fn profile_bundle_operations_use_core_commands_with_local_paths() {
        let target = RecordingTarget::default();
        let imported = execute_target(
            &target,
            Operation::ImportProfiles {
                path: "/tmp/profiles.json".into(),
            },
        )
        .await
        .expect("import dispatch");
        assert!(matches!(
            imported,
            Output::ProfileBundleImport(api::ProfileBundleImportInfo { imported: 2 })
        ));

        let exported = execute_target(
            &target,
            Operation::ExportProfiles {
                path: "/tmp/profiles-out.json".into(),
            },
        )
        .await
        .expect("export dispatch");
        assert!(matches!(
            exported,
            Output::Ack(Acknowledged { success: true })
        ));

        let commands = target.0.lock().expect("commands lock");
        assert!(matches!(
            &commands[0],
            brossh_control::Command::ImportProfileBundle { path }
                if path == "/tmp/profiles.json"
        ));
        assert!(matches!(
            &commands[1],
            brossh_control::Command::ExportProfileBundle { path }
                if path == "/tmp/profiles-out.json"
        ));
    }

    #[tokio::test]
    async fn profile_preferences_use_the_shared_typed_control_commands() {
        let target = RecordingTarget::default();
        let read = execute_target(
            &target,
            Operation::GetProfilePreferences {
                name: "prod".into(),
            },
        )
        .await
        .expect("settings read");
        assert!(matches!(
            read,
            Output::ProfilePreferences(api::ProfilePreferencesInfo { revision: 0, .. })
        ));
        let prefs = vault_core::ProfilePreferences {
            notes: "agent-set note".into(),
            ..Default::default()
        };
        let updated = execute_target(
            &target,
            Operation::UpdateProfilePreferences {
                name: "prod".into(),
                revision: 1,
                preferences: prefs.clone(),
            },
        )
        .await
        .expect("settings update");
        let password = execute_target(
            &target,
            Operation::SetFtpPassword {
                name: "prod".into(),
                password: Some(api::WriteOnlySecret::new("ftp-secret".into())),
            },
        )
        .await
        .expect("write-only FTP password dispatch");
        let clear_password = execute_target(
            &target,
            Operation::ClearProfilePassword {
                name: "prod".into(),
            },
        )
        .await
        .expect("stored profile password clear dispatch");
        assert!(matches!(
            password,
            Output::Ack(Acknowledged { success: true })
        ));
        assert!(
            matches!(updated, Output::ProfilePreferences(api::ProfilePreferencesInfo { revision: 2, preferences }) if preferences == prefs)
        );
        let commands = target.0.lock().expect("commands lock");
        assert!(
            matches!(&commands[0], brossh_control::Command::GetProfilePreferences { name } if name == "prod")
        );
        assert!(
            matches!(&commands[1], brossh_control::Command::UpdateProfilePreferences { name, revision: 1, preferences } if name == "prod" && preferences.notes == "agent-set note")
        );
        assert!(matches!(
            &commands[2],
            brossh_control::Command::SetFtpPassword { name, password: Some(secret) }
                if name == "prod" && secret.expose() == "ftp-secret"
        ));
        assert!(matches!(
            clear_password,
            Output::Ack(Acknowledged { success: true })
        ));
        assert!(matches!(
            &commands[3],
            brossh_control::Command::ClearProfilePassword { name } if name == "prod"
        ));
    }

    #[tokio::test]
    async fn profile_attempt_read_uses_the_shared_control_command() {
        let target = RecordingTarget::default();
        let output = execute_target(
            &target,
            Operation::GetProfileAttempt {
                name: "prod".into(),
            },
        )
        .await
        .expect("attempt read");
        assert!(matches!(
            output,
            Output::ProfileAttempt(api::ProfileAttemptInfo { attempt: None })
        ));
        assert!(
            matches!(target.0.lock().expect("commands lock").as_slice(), [brossh_control::Command::GetProfileAttempt { name }] if name == "prod")
        );
    }

    #[tokio::test]
    async fn rsa_3072_generation_is_preserved_through_mcp_dispatch() {
        let target = RecordingTarget::default();
        let output = execute_target(
            &target,
            Operation::GenerateKey {
                name: "default-key".into(),
                algorithm: KeyAlgorithm::Rsa3072,
                passphrase: None,
            },
        )
        .await
        .expect("generate dispatch");
        assert!(matches!(output, Output::Key(KeyInfo { name, .. }) if name == "default-key"));
        let commands = target.0.lock().expect("commands lock");
        assert!(matches!(
            &commands[0],
            brossh_control::Command::GenerateKey {
                algorithm: brossh_control::KeyAlgorithm::Rsa3072,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn sftp_filesystem_operations_use_session_targeted_typed_commands() {
        let target = RecordingTarget::default();
        let operations = [
            Operation::SftpCreateFile {
                session_id: 7,
                path: "/tmp/new.txt".into(),
            },
            Operation::SftpMakeDir {
                session_id: 7,
                path: "/tmp/new-dir".into(),
            },
            Operation::SftpRemoveFile {
                session_id: 7,
                path: "/tmp/file.txt".into(),
            },
            Operation::SftpRemoveDir {
                session_id: 7,
                path: "/tmp/dir".into(),
            },
            Operation::SftpRename {
                session_id: 7,
                from_path: "/tmp/old.txt".into(),
                to_path: "/tmp/new.txt".into(),
            },
            Operation::SftpCreateLink {
                session_id: 7,
                location: brossh_control::SftpLinkLocation::Remote,
                link_path: "/tmp/link".into(),
                target_path: "/tmp/target".into(),
            },
            Operation::SftpCopy {
                session_id: 7,
                from_path: "/tmp/a".into(),
                to_path: "/tmp/b".into(),
            },
        ];
        for operation in operations {
            assert!(matches!(
                execute_target(&target, operation)
                    .await
                    .expect("SFTP dispatch"),
                Output::Ack(Acknowledged { success: true })
            ));
        }
        let commands = target.0.lock().expect("commands lock");
        let filesystem_commands = commands
            .iter()
            .filter(|command| !matches!(command, brossh_control::Command::ListSessions))
            .collect::<Vec<_>>();
        assert!(matches!(
            filesystem_commands.as_slice(),
            [
                brossh_control::Command::SftpCreateFile { profile, path },
                brossh_control::Command::SftpMakeDir { profile: profile2, path: path2 },
                brossh_control::Command::SftpRemoveFile { profile: profile3, path: path3 },
                brossh_control::Command::SftpRemoveDir { profile: profile4, path: path4 },
                brossh_control::Command::SftpRename { profile: profile5, from_path, to_path },
                brossh_control::Command::SftpCreateLink { profile: profile6, location, link_path, target_path },
                brossh_control::Command::SftpCopy { profile: profile7, from_path: copy_from, to_path: copy_to },
            ] if profile == "prod"
                && profile7 == "prod" && copy_from == "/tmp/a" && copy_to == "/tmp/b"
                && profile2 == "prod" && path2 == "/tmp/new-dir"
                && profile3 == "prod" && path3 == "/tmp/file.txt"
                && profile4 == "prod" && path4 == "/tmp/dir"
                && profile5 == "prod" && from_path == "/tmp/old.txt" && to_path == "/tmp/new.txt"
                && profile6 == "prod" && *location == brossh_control::SftpLinkLocation::Remote
                && link_path == "/tmp/link" && target_path == "/tmp/target"
                && path == "/tmp/new.txt"
        ));
    }

    #[tokio::test]
    async fn sftp_mount_operations_use_the_shared_profile_commands() {
        let target = RecordingTarget::default();
        let mounted = execute_target(&target, Operation::SftpMount { session_id: 7 })
            .await
            .expect("mount dispatch");
        assert!(
            matches!(mounted, Output::SftpMount(info) if info.profile == "prod" && info.mountpoint == "/tmp/remote")
        );
        assert!(matches!(
            execute_target(&target, Operation::SftpUnmount { session_id: 7 })
                .await
                .expect("unmount dispatch"),
            Output::Ack(Acknowledged { success: true })
        ));
        let commands = target.0.lock().expect("commands lock");
        assert!(matches!(commands.as_slice(), [
            brossh_control::Command::ListSessions,
            brossh_control::Command::SftpMount { profile },
            brossh_control::Command::ListSessions,
            brossh_control::Command::SftpUnmount { profile: profile2 },
        ] if profile == "prod" && profile2 == "prod"));
    }

    #[tokio::test]
    async fn live_tunnel_operations_preserve_stable_ids_through_core() {
        let target = RecordingTarget::default();
        for operation in [
            Operation::RemoveTunnel {
                session_id: 7,
                tunnel_id: "tunnel-7-42".into(),
            },
            Operation::SetTunnelRunning {
                session_id: 7,
                tunnel_id: "tunnel-7-42".into(),
                running: false,
            },
            Operation::ApplySavedTunnels { session_id: 7 },
        ] {
            assert!(matches!(
                execute_target(&target, operation)
                    .await
                    .expect("tunnel dispatch"),
                Output::Ack(Acknowledged { success: true })
            ));
        }
        let commands = target.0.lock().expect("commands lock");
        assert!(matches!(commands.as_slice(), [
            brossh_control::Command::ListSessions,
            brossh_control::Command::RemoveTunnel { profile, tunnel_id },
            brossh_control::Command::ListSessions,
            brossh_control::Command::SetTunnelRunning { profile: profile2, tunnel_id: id2, running: false },
            brossh_control::Command::ListSessions,
            brossh_control::Command::ApplySavedTunnels { profile: profile3 },
        ] if profile == "prod" && tunnel_id == "tunnel-7-42"
            && profile2 == "prod" && id2 == "tunnel-7-42" && profile3 == "prod"));
    }

    #[tokio::test]
    async fn session_scoped_operation_rejects_a_stale_session_id() {
        #[derive(Default)]
        struct NoSessions(Mutex<Vec<brossh_control::Command>>);
        impl brossh_control::ControlTarget for NoSessions {
            async fn execute(
                &self,
                command: brossh_control::Command,
            ) -> Result<brossh_control::Reply, String> {
                self.0.lock().expect("command log").push(command.clone());
                match command {
                    brossh_control::Command::ListSessions => {
                        brossh_control::Reply::data(&Vec::<api::SessionInfo>::new())
                    }
                    _ => Err("session-scoped command must not reach Core".into()),
                }
            }
        }

        let target = NoSessions::default();
        let error = execute_target(
            &target,
            Operation::SftpList {
                session_id: 91,
                path: "/".into(),
            },
        )
        .await
        .expect_err("stale session ID must be rejected");
        assert!(matches!(error, CoreError::NotFound));
        assert!(matches!(
            target.0.lock().expect("command log").as_slice(),
            [brossh_control::Command::ListSessions]
        ));
    }
}

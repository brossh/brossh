use std::io;
use std::sync::Arc;

use futures::stream::{FuturesUnordered, StreamExt};
use tarpc::server::{BaseChannel, Channel};
use tarpc::tokio_serde::formats::Json;
use tarpc::tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio::net::UnixStream;

use crate::api::{KnownHostId, ProfileDraft, WriteOnlySecret};
use crate::events::{ClientLabel, RequestIdentity, REQUEST_IDENTITY};
use crate::protocol::{
    Command, DynControlTarget, HostKeyDecision, IfExistsPolicy, KeyAlgorithm, PrivateKeyFormat,
    PublicKeyFormat, Reply, SftpHashAlgorithm, SftpLinkLocation, TransferDirection,
    MAX_RESPONSE_BYTES,
};



pub const RPC_PREFACE: [u8; 4] = *b"\xffRPC";

const MAX_RPC_FRAME: usize = MAX_RESPONSE_BYTES + 64 * 1024;

macro_rules! control_service {
    ($($method:ident => $variant:ident { $($field:ident : $ty:ty),* $(,)? }),* $(,)?) => {
        #[tarpc::service]
        pub trait ControlService {
            $(async fn $method(client: Option<ClientLabel>, $($field: $ty),*) -> Result<Reply, String>;)*
        }

        impl ControlService for RpcServer {
            $(async fn $method(
                self,
                _: tarpc::context::Context,
                client: Option<ClientLabel>,
                $($field: $ty),*
            ) -> Result<Reply, String> {
                self.run(client, Command::$variant { $($field),* }).await
            })*
        }

        pub(crate) async fn call(
            rpc: &ControlServiceClient,
            ctx: tarpc::context::Context,
            client: Option<ClientLabel>,
            command: Command,
        ) -> Result<Result<Reply, String>, tarpc::client::RpcError> {
            match command {
                $(Command::$variant { $($field),* } => Box::pin(rpc.$method(ctx, client, $($field),*)).await,)*
                Command::SubscribeEvents => Ok(Err(
                    "subscribe_events is only served on the streaming control channel".into(),
                )),
            }
        }
    };
}

control_service! {
    propose_action => ProposeAction { session_id: u64, action: crate::api::AgentAction, reason: String, rollback: Option<String> },
    get_action => GetAction { action_id: String, wait_seconds: Option<u64> },
    unlock_vault => UnlockVault { password: WriteOnlySecret },
    lock_vault => LockVault {},
    get_vault_status => GetVaultStatus {},
    check_for_updates => CheckForUpdates {},
    get_update_status => GetUpdateStatus {},
    download_update => DownloadUpdate {},
    login => Login { profile: String },
    logout => Logout { profile: String },
    exit => Exit {},
    new_terminal => NewTerminal { profile: String },
    new_sftp => NewSftp { profile: String },
    new_remote_desktop => NewRemoteDesktop { profile: String },
    open_control_panel => OpenControlPanel {},
    open_profile_file => OpenProfileFile { path: String },
    open_local_path => OpenLocalPath { path: String },
    list_profiles => ListProfiles {},
    dedupe_profiles => DedupeProfiles { dry_run: bool },
    import_profile_bundle => ImportProfileBundle { path: String },
    export_profile_bundle => ExportProfileBundle { path: String },
    export_profile_file => ExportProfileFile { name: String, path: String, password: WriteOnlySecret },
    inspect_profile_file => InspectProfileFile { path: String, password: WriteOnlySecret },
    import_profile_file => ImportProfileFile { path: String, password: WriteOnlySecret, name: Option<String> },
    create_profile => CreateProfile { profile: ProfileDraft, password: Option<WriteOnlySecret> },
    update_profile => UpdateProfile { name: String, revision: u64, profile: ProfileDraft, password: Option<WriteOnlySecret> },
    delete_profile => DeleteProfile { name: String, revision: u64 },
    get_profile_preferences => GetProfilePreferences { name: String },
    get_profile_attempt => GetProfileAttempt { name: String },
    update_profile_preferences => UpdateProfilePreferences { name: String, revision: u64, preferences: vault_core::ProfilePreferences },
    set_ftp_password => SetFtpPassword { name: String, password: Option<WriteOnlySecret> },
    set_sudo_password => SetSudoPassword { name: String, password: Option<WriteOnlySecret> },
    clear_profile_password => ClearProfilePassword { name: String },
    accept_changed_host_key => AcceptChangedHostKey { profile: String, presented_sha256: String },
    get_app_settings => GetAppSettings {},
    update_app_settings => UpdateAppSettings { settings: serde_json::Value },
    get_proxy_settings => GetProxySettings {},
    update_proxy_settings => UpdateProxySettings { settings: serde_json::Value },
    set_proxy_password_from_profile => SetProxyPasswordFromProfile { profile: String },
    clear_proxy_password => ClearProxyPassword {},
    set_profile_proxy_password_from_profile => SetProfileProxyPasswordFromProfile { profile: String },
    clear_profile_proxy_password => ClearProfileProxyPassword { profile: String },
    list_sessions => ListSessions {},
    list_terminal_channels => ListTerminalChannels {},
    write_terminal => WriteTerminal { terminal_id: String, text: String },
    resize_terminal => ResizeTerminal { terminal_id: String, columns: u16, rows: u16 },
    close_terminal => CloseTerminal { terminal_id: String },
    list_remote_desktops => ListRemoteDesktops {},
    close_remote_desktop => CloseRemoteDesktop { desktop_id: String },
    list_proxy_listeners => ListProxyListeners {},
    list_keys => ListKeys {},
    list_tunnels => ListTunnels { profile: Option<String> },
    run_command => RunCommand { profile: String, command: String, timeout_secs: Option<u64> },
    sftp_list => SftpList { profile: String, path: String },
    sftp_create_file => SftpCreateFile { profile: String, path: String },
    sftp_make_dir => SftpMakeDir { profile: String, path: String },
    sftp_remove_file => SftpRemoveFile { profile: String, path: String },
    sftp_remove_dir => SftpRemoveDir { profile: String, path: String },
    sftp_rename => SftpRename { profile: String, from_path: String, to_path: String },
    sftp_create_link => SftpCreateLink { profile: String, location: SftpLinkLocation, link_path: String, target_path: String },
    sftp_mirror => SftpMirror { profile: String, direction: TransferDirection, local_path: String, remote_path: String, delete_extra: bool, dry_run: bool },
    sftp_copy => SftpCopy { profile: String, from_path: String, to_path: String },
    sftp_open => SftpOpen { profile: String, path: String, edit: bool, choose_application: bool },
    sftp_hash => SftpHash { profile: String, path: String, algorithm: SftpHashAlgorithm },
    sftp_get => SftpGet { profile: String, remote_path: String, local_path: Option<String> },
    sftp_put => SftpPut { profile: String, remote_path: String, local_path: Option<String>, content: Option<String> },
    sftp_mount => SftpMount { profile: String },
    sftp_unmount => SftpUnmount { profile: String },
    add_tunnel => AddTunnel { profile: String, rule: vault_core::ForwardRule },
    remove_tunnel => RemoveTunnel { profile: String, tunnel_id: String },
    set_tunnel_running => SetTunnelRunning { profile: String, tunnel_id: String, running: bool },
    apply_saved_tunnels => ApplySavedTunnels { profile: String },
    generate_key => GenerateKey { name: String, algorithm: KeyAlgorithm, comment: Option<String>, passphrase: Option<WriteOnlySecret> },
    import_key => ImportKey { name: String, format: PrivateKeyFormat, private_key: WriteOnlySecret, passphrase: Option<WriteOnlySecret> },
    unlock_key => UnlockKey { id: String, passphrase: WriteOnlySecret },
    change_key_passphrase => ChangeKeyPassphrase { id: String, current_passphrase: Option<WriteOnlySecret>, new_passphrase: Option<WriteOnlySecret> },
    rename_key => RenameKey { id: String, name: String },
    delete_key => DeleteKey { id: String },
    export_public_key => ExportPublicKey { id: String, format: PublicKeyFormat },
    export_private_key => ExportPrivateKey { id: String, path: String, format: PrivateKeyFormat, passphrase: WriteOnlySecret },
    list_known_hosts => ListKnownHosts {},
    import_known_hosts => ImportKnownHosts { text: String },
    remove_known_host => RemoveKnownHost { id: KnownHostId },
    export_known_hosts => ExportKnownHosts { ids: Vec<KnownHostId> },
    session_log => SessionLog { session: u64 },
    list_challenges => ListChallenges {},
    answer_host_key => AnswerHostKey { challenge: u64, sha256: String, decision: HostKeyDecision },
    decline_challenge => DeclineChallenge { challenge: u64 },
    cancel_login => CancelLogin { attempt: u64 },
    list_transfers => ListTransfers {},
    enqueue_transfer => EnqueueTransfer { session: u64, direction: TransferDirection, local_path: String, remote_path: String, if_exists: Option<IfExistsPolicy>, paused: bool },
    pause_transfer => PauseTransfer { id: u64 },
    start_transfer => StartTransfer { id: u64 },
    remove_transfer => RemoveTransfer { id: u64 },
}

#[derive(Clone)]
pub struct RpcServer {
    target: Arc<dyn DynControlTarget>,
    identity: RequestIdentity,
}

impl RpcServer {
    async fn run(self, client: Option<ClientLabel>, command: Command) -> Result<Reply, String> {
        if command.profile().is_some_and(|p| p.trim().is_empty()) {
            return Err(format!(
                "invalid '{}' command: profile name is empty",
                command.kind()
            ));
        }
        audit::info(
            "control",
            "rpc_request",
            || audit::json!({"kind": command.kind()}),
        );
        let mut identity = self.identity;
        identity.client = client;
        let target = self.target;
        let reply = REQUEST_IDENTITY
            .scope(identity, async move { target.execute_dyn(command).await })
            .await;
        let reply = audit::observe(reply, "control", "rpc_run", file!(), line!())?;
        let encoded = reply.data.as_ref().map_or(0, |data| {
            serde_json::to_vec(data).map_or(usize::MAX, |bytes| bytes.len())
        });
        if encoded.saturating_add(reply.detail.as_ref().map_or(0, String::len)) > MAX_RESPONSE_BYTES
        {
            return Err("response exceeds the 16 MiB limit".into());
        }
        Ok(reply)
    }
}

fn codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_RPC_FRAME)
        .new_codec()
}



pub(crate) async fn serve_rpc_connection(
    stream: UnixStream,
    target: Arc<dyn DynControlTarget>,
    identity: RequestIdentity,
) {
    let transport = tarpc::serde_transport::new(Framed::new(stream, codec()), Json::default());
    let server = RpcServer { target, identity };
    let mut requests = BaseChannel::with_defaults(transport).requests();
    let mut in_flight = FuturesUnordered::new();
    loop {
        tokio::select! {
            request = requests.next() => match request {
                Some(Ok(request)) => in_flight.push(request.execute(server.clone().serve())),
                Some(Err(e)) => {
                    log::debug!("control rpc connection failed: {e}");
                    return;
                }
                None => return,
            },
            Some(()) = in_flight.next(), if !in_flight.is_empty() => {}
        }
    }
}


pub async fn connect(path: &std::path::Path) -> io::Result<ControlServiceClient> {
    use tokio::io::AsyncWriteExt;
    let mut stream = audit::observe(
        UnixStream::connect(path).await,
        "control",
        "rpc_connect",
        file!(),
        line!(),
    )?;
    audit::observe(
        stream.write_all(&RPC_PREFACE).await,
        "control",
        "rpc_connect",
        file!(),
        line!(),
    )?;
    let transport = tarpc::serde_transport::new(Framed::new(stream, codec()), Json::default());
    Ok(ControlServiceClient::new(tarpc::client::Config::default(), transport).spawn())
}

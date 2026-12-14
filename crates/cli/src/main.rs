use brossh_mcp::{cli::McpArgs, transport};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

mod serial;
mod telnet;

#[derive(Parser)]
#[command(name = "brossh", about = "BroSSH client commands")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

use brossh_cli::admin::ProfileCommand;

#[derive(Subcommand)]
enum Command {

    Telnet { host: String, #[arg(default_value_t = 23)] port: u16 },

    Serial {
        #[command(subcommand)]
        action: serial::SerialCommand,
    },

    Profile {
        #[command(subcommand)]
        action: ProfileCommand,
    },

    Mcp(McpArgs),

    Events {
        #[arg(long)]
        socket: Option<std::path::PathBuf>,
    },

    OpenLocalPath {
        path: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    ImportProfiles {
        path: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    ExportProfiles {
        path: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    ExportProfileFile {
        name: String,
        path: PathBuf,

        #[arg(long)]
        password: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    InspectProfileFile {
        path: PathBuf,
        #[arg(long)]
        password: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    ImportProfileFile {
        path: PathBuf,
        #[arg(long)]
        password: String,

        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    GetProfileSettings {
        name: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    SetProfileSettings {
        name: String,
        revision: u64,
        file: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    SetFtpPassword {
        name: String,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    SetSudoPassword {
        name: String,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    ClearProfilePassword {
        name: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    Sftp {
        #[command(subcommand)]
        action: SftpCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },

    Terminal {
        #[command(subcommand)]
        action: TerminalCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },

    Rdp {
        #[command(subcommand)]
        action: RdpCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },

    Services {
        #[command(subcommand)]
        action: ServicesCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },

    Tunnel {
        #[command(subcommand)]
        action: TunnelCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },

    AppSettings {
        #[command(subcommand)]
        action: AppSettingsCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },

    AcceptChangedHostKey {
        profile: String,
        presented_sha256: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },

    Key {
        #[command(subcommand)]
        action: KeyCommand,
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum KeyCommand {

    Generate {
        name: String,
        #[arg(long, value_enum, default_value = "ed25519")]
        algorithm: KeyAlgorithmArg,
        #[arg(long)]
        comment: Option<String>,
    },

    Import {
        name: String,
        path: PathBuf,
        #[arg(long, value_enum)]
        format: KeyFormatArg,
    },

    Unlock { id: String },

    ChangePassphrase { id: String },
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum KeyAlgorithmArg {
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum KeyFormatArg {
    Openssh,
    Putty,
}

#[derive(Subcommand)]
enum SftpCommand {

    Mount { profile: String },

    Unmount { profile: String },

    List { profile: String, path: String },

    CreateFile { profile: String, path: String },

    MakeDir { profile: String, path: String },

    RemoveFile { profile: String, path: String },

    RemoveDir { profile: String, path: String },

    Rename {
        profile: String,
        from_path: String,
        to_path: String,
    },

    CreateLink {
        profile: String,
        #[arg(value_enum)]
        location: SftpLinkLocationArg,
        link_path: String,
        target_path: String,
    },



    Mirror {
        profile: String,
        #[arg(value_enum)]
        direction: MirrorDirectionArg,
        local_path: String,
        remote_path: String,
        #[arg(long)]
        delete: bool,
        #[arg(long)]
        dry_run: bool,
    },

    Copy {
        profile: String,
        from_path: String,
        to_path: String,
    },


    Open {
        profile: String,
        path: String,
        #[arg(long)]
        edit: bool,

        #[arg(long)]
        choose: bool,
    },

    Hash {
        profile: String,
        #[arg(value_enum)]
        algorithm: SftpHashAlgorithmArg,
        path: String,
    },

    Transfers {
        #[command(subcommand)]
        action: TransferCommand,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, PartialEq, Eq, Debug)]
enum MirrorDirectionArg {

    ToRemote,

    ToLocal,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum SftpHashAlgorithmArg {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum SftpLinkLocationArg {
    Local,
    Remote,
}

#[derive(Subcommand)]
enum TransferCommand {

    List,

    Enqueue {
        session_id: u64,
        #[arg(value_enum)]
        direction: TransferDirectionArg,
        local_path: String,
        remote_path: String,
        #[arg(long, value_enum)]
        if_exists: Option<IfExistsArg>,
        #[arg(long)]
        paused: bool,
    },

    Pause { id: u64 },

    Resume { id: u64 },

    Cancel { id: u64 },
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum TransferDirectionArg {
    Upload,
    Download,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum IfExistsArg {
    Ask,
    Overwrite,
    Fail,
}

#[derive(Subcommand)]
enum TerminalCommand {

    Open { session_id: u64 },

    List,

    Write { terminal_id: String, text: String },

    Resize {
        terminal_id: String,
        columns: u16,
        rows: u16,
    },

    Close { terminal_id: String },
}

#[derive(Subcommand)]
enum RdpCommand {

    Open { session_id: u64 },

    List,

    Close { desktop_id: String },
}

#[derive(Subcommand)]
enum ServicesCommand {

    ProxyStatus,
}

#[derive(Subcommand)]
enum TunnelCommand {

    Start { profile: String, tunnel_id: String },

    Stop { profile: String, tunnel_id: String },

    Remove { profile: String, tunnel_id: String },

    Apply { profile: String },
}

#[derive(Subcommand)]
enum AppSettingsCommand {
    Get,
    Set {
        file: PathBuf,
    },
    GetProxy,
    SetProxy {
        file: PathBuf,
    },

    ProxyPasswordFromProfile {
        profile: String,
    },
    ClearProxyPassword,

    ProfileProxyPasswordFromProfile {
        profile: String,
    },
    ClearProfileProxyPassword {
        profile: String,
    },
}



fn main() -> ExitCode {
    if let Some(name) = std::env::args_os()
        .next()
        .as_deref()
        .and_then(|arg0| std::path::Path::new(arg0).file_name())
        .map(|n| n.to_string_lossy().into_owned())
    {
        match name.as_str() {
            "brossh-ctrl" => {
                return brossh_control::cli::run_ctrl(std::env::args().skip(1).collect())
            }
            "brossh-mcp" => return brossh_mcp::run_mcp(),
            _ => {}
        }
    }


    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("ctrl") {
        return brossh_control::cli::run_ctrl(args.into_iter().skip(1).collect());
    }
    cli_main()
}

fn cli_main() -> ExitCode {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
    {
        Ok(runtime) => runtime.block_on(cli_main_async()),
        Err(error) => {
            eprintln!("could not start the async runtime: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn cli_main_async() -> ExitCode {
    audit::initialize(false);
    let _diagnostics = audit::Shutdown;
    transport::init_logging();
    let result = match Args::parse().command {
        Command::Serial { action } => serial::run(action).await,
        Command::Telnet { host, port } => telnet::run(&host, port).await,
        Command::Mcp(args) => args.run().await,
        Command::Events { socket } => events(socket).await,
        Command::Profile {
            action: ProfileCommand::Open { path, socket },
        } => open_profile_document(path, socket).await,
        Command::Profile { action } => brossh_cli::admin::profile(action)
            .await
            .map(|out| println!("{out}")),
        Command::OpenLocalPath { path, socket } => open_local_path(path, socket).await,
        Command::ImportProfiles { path, socket } => import_profiles(path, socket).await,
        Command::ExportProfiles { path, socket } => export_profiles(path, socket).await,
        Command::ExportProfileFile {
            name,
            path,
            password,
            socket,
        } => export_profile_file(name, path, password, socket).await,
        Command::InspectProfileFile {
            path,
            password,
            socket,
        } => inspect_profile_file(path, password, socket).await,
        Command::ImportProfileFile {
            path,
            password,
            name,
            socket,
        } => import_profile_file(path, password, name, socket).await,
        Command::GetProfileSettings { name, socket } => {
            profile_settings(name, None, None, socket).await
        }
        Command::SetProfileSettings {
            name,
            revision,
            file,
            socket,
        } => profile_settings(name, Some(revision), Some(file), socket).await,
        Command::SetFtpPassword {
            name,
            clear,
            socket,
        } => set_ftp_password(name, clear, socket).await,
        Command::SetSudoPassword {
            name,
            clear,
            socket,
        } => set_sudo_password(name, clear, socket).await,
        Command::ClearProfilePassword { name, socket } => {
            clear_profile_password(name, socket).await
        }
        Command::Sftp { action, socket } => sftp(action, socket).await,
        Command::Terminal { action, socket } => terminal(action, socket).await,
        Command::Rdp { action, socket } => rdp(action, socket).await,
        Command::Services { action, socket } => services(action, socket).await,
        Command::Tunnel { action, socket } => tunnel(action, socket).await,
        Command::AppSettings { action, socket } => app_settings(action, socket).await,
        Command::AcceptChangedHostKey {
            profile,
            presented_sha256,
            socket,
        } => accept_changed_host_key(profile, presented_sha256, socket).await,
        Command::Key { action, socket } => key_command(action, socket).await,
    };
    match audit::observe(result, "gui", "main", file!(), line!()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("brossh: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn open_profile_document(
    path: PathBuf,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{ControlClient, ControlTarget};
    let explicit_socket = socket.is_some();
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "open_profile_document",
        file!(),
        line!(),
    )?;
    let path = audit::observe(
        std::path::absolute(path),
        "gui",
        "open_profile_document",
        file!(),
        line!(),
    )?;
    audit::observe(
        match audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(brossh_control::Command::OpenProfileFile {
                    path: path.display().to_string(),
                })
                .await,
            "gui",
            "open_profile_document",
            file!(),
            line!(),
        ) {
            Ok(reply) => print_reply(reply),
            Err(error) if explicit_socket => audit::observe(
                Err(error.into()),
                "gui",
                "open_profile_document",
                file!(),
                line!(),
            ),
            Err(_) => {


                let mut launch = if let Some(image) =
                    std::env::var_os("APPIMAGE").filter(|p| std::path::Path::new(p).is_file())
                {
                    let mut c = std::process::Command::new(image);
                    c.arg("gui");
                    c
                } else {
                    let sibling = audit::observe(
                        std::env::current_exe(),
                        "gui",
                        "open_profile_document",
                        file!(),
                        line!(),
                    )?
                    .with_file_name("brossh-gui");
                    std::process::Command::new(if sibling.is_file() {
                        sibling
                    } else {
                        PathBuf::from("brossh-gui")
                    })
                };
                audit::observe(
                    launch
                        .arg(&path)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn(),
                    "gui",
                    "open_profile_document",
                    file!(),
                    line!(),
                )?;
                println!("Opening {} in BroSSH.", path.display());
                Ok(())
            }
        },
        "gui",
        "open_profile_document",
        file!(),
        line!(),
    )
}

async fn open_local_path(
    path: PathBuf,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "open_local_path",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        ControlClient::new(socket)
            .with_application("brossh-cli")
            .execute(Command::OpenLocalPath {
                path: path.to_string_lossy().into_owned(),
            })
            .await,
        "gui",
        "open_local_path",
        file!(),
        line!(),
    )?;
    audit::observe(
        print_reply(reply),
        "gui",
        "open_local_path",
        file!(),
        line!(),
    )
}

async fn key_command(
    action: KeyCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget, KeyAlgorithm};
    use std::io::{BufRead, Read};
    let mut input = std::io::stdin().lock();
    let mut read_line = || -> Result<String, Box<dyn std::error::Error>> {
        let mut line = String::new();
        audit::observe(
            input.read_line(&mut line),
            "gui",
            "key_command",
            file!(),
            line!(),
        )?;
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        Ok(line)
    };
    let command = match action {
        KeyCommand::Generate {
            name,
            algorithm,
            comment,
        } => {
            let secret = audit::observe(read_line(), "gui", "key_command", file!(), line!())?;
            Command::GenerateKey {
                algorithm: match algorithm {
                    KeyAlgorithmArg::Ed25519 => KeyAlgorithm::Ed25519,
                    KeyAlgorithmArg::Rsa2048 => KeyAlgorithm::Rsa2048,
                    KeyAlgorithmArg::Rsa3072 => KeyAlgorithm::Rsa3072,
                    KeyAlgorithmArg::Rsa4096 => KeyAlgorithm::Rsa4096,
                    KeyAlgorithmArg::EcdsaP256 => KeyAlgorithm::EcdsaP256,
                },
                comment,
                passphrase: Some(brossh_control::api::WriteOnlySecret::new(secret)),
                name,
            }
        }
        KeyCommand::Import { name, path, format } => {
            let mut private_key = String::new();
            audit::observe(
                audit::observe(
                    std::fs::File::open(path),
                    "gui",
                    "key_command",
                    file!(),
                    line!(),
                )?
                .take(1024 * 1024)
                .read_to_string(&mut private_key),
                "gui",
                "key_command",
                file!(),
                line!(),
            )?;
            let secret = audit::observe(read_line(), "gui", "key_command", file!(), line!())?;
            Command::ImportKey {
                name,
                format: match format {
                    KeyFormatArg::Openssh => brossh_control::PrivateKeyFormat::OpenSsh,
                    KeyFormatArg::Putty => brossh_control::PrivateKeyFormat::Putty,
                },
                private_key: brossh_control::api::WriteOnlySecret::new(std::mem::take(
                    &mut private_key,
                )),
                passphrase: Some(brossh_control::api::WriteOnlySecret::new(secret)),
            }
        }
        KeyCommand::Unlock { id } => Command::UnlockKey {
            id,
            passphrase: brossh_control::api::WriteOnlySecret::new(audit::observe(
                read_line(),
                "gui",
                "key_command",
                file!(),
                line!(),
            )?),
        },
        KeyCommand::ChangePassphrase { id } => {
            let current = audit::observe(read_line(), "gui", "key_command", file!(), line!())?;
            let new = audit::observe(read_line(), "gui", "key_command", file!(), line!())?;
            Command::ChangeKeyPassphrase {
                id,
                current_passphrase: Some(brossh_control::api::WriteOnlySecret::new(current)),
                new_passphrase: Some(brossh_control::api::WriteOnlySecret::new(new)),
            }
        }
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "key_command",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        ControlClient::new(socket)
            .with_application("brossh-cli")
            .execute(command)
            .await,
        "gui",
        "key_command",
        file!(),
        line!(),
    )?;
    audit::observe(print_reply(reply), "gui", "key_command", file!(), line!())
}

async fn services(
    action: ServicesCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "services",
        file!(),
        line!(),
    )?;
    let command = match action {
        ServicesCommand::ProxyStatus => Command::ListProxyListeners,
    };
    let reply = audit::observe(
        ControlClient::new(socket)
            .with_application("brossh-cli")
            .execute(command)
            .await,
        "gui",
        "services",
        file!(),
        line!(),
    )?;
    audit::observe(print_reply(reply), "gui", "services", file!(), line!())
}

async fn tunnel(
    action: TunnelCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let command = match action {
        TunnelCommand::Start { profile, tunnel_id } => Command::SetTunnelRunning {
            profile,
            tunnel_id,
            running: true,
        },
        TunnelCommand::Stop { profile, tunnel_id } => Command::SetTunnelRunning {
            profile,
            tunnel_id,
            running: false,
        },
        TunnelCommand::Remove { profile, tunnel_id } => {
            Command::RemoveTunnel { profile, tunnel_id }
        }
        TunnelCommand::Apply { profile } => Command::ApplySavedTunnels { profile },
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "tunnel",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(command)
                .await
                .map_err(std::io::Error::other),
            "gui",
            "tunnel",
            file!(),
            line!(),
        ),
        "gui",
        "tunnel",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "gui", "tunnel", file!(), line!())
}

async fn app_settings(
    action: AppSettingsCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let command = match action {
        AppSettingsCommand::Get => Command::GetAppSettings,
        AppSettingsCommand::Set { file } => Command::UpdateAppSettings {
            settings: audit::observe(
                serde_json::from_slice(&audit::observe(
                    std::fs::read(file),
                    "gui",
                    "app_settings",
                    file!(),
                    line!(),
                )?),
                "gui",
                "app_settings",
                file!(),
                line!(),
            )?,
        },
        AppSettingsCommand::GetProxy => Command::GetProxySettings,
        AppSettingsCommand::SetProxy { file } => Command::UpdateProxySettings {
            settings: audit::observe(
                serde_json::from_slice(&audit::observe(
                    std::fs::read(file),
                    "gui",
                    "app_settings",
                    file!(),
                    line!(),
                )?),
                "gui",
                "app_settings",
                file!(),
                line!(),
            )?,
        },
        AppSettingsCommand::ProxyPasswordFromProfile { profile } => {
            Command::SetProxyPasswordFromProfile { profile }
        }
        AppSettingsCommand::ClearProxyPassword => Command::ClearProxyPassword,
        AppSettingsCommand::ProfileProxyPasswordFromProfile { profile } => {
            Command::SetProfileProxyPasswordFromProfile { profile }
        }
        AppSettingsCommand::ClearProfileProxyPassword { profile } => {
            Command::ClearProfileProxyPassword { profile }
        }
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "app_settings",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        ControlClient::new(socket)
            .with_application("brossh-cli")
            .execute(command)
            .await,
        "gui",
        "app_settings",
        file!(),
        line!(),
    )?;
    audit::observe(print_reply(reply), "gui", "app_settings", file!(), line!())
}

async fn accept_changed_host_key(
    profile: String,
    presented_sha256: String,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "accept_changed_host_key",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        ControlClient::new(socket)
            .with_application("brossh-cli")
            .execute(Command::AcceptChangedHostKey {
                profile,
                presented_sha256,
            })
            .await,
        "gui",
        "accept_changed_host_key",
        file!(),
        line!(),
    )?;
    audit::observe(
        print_reply(reply),
        "gui",
        "accept_changed_host_key",
        file!(),
        line!(),
    )
}

async fn terminal(
    action: TerminalCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "terminal",
        file!(),
        line!(),
    )?;
    let client = ControlClient::new(socket).with_application("brossh-cli");
    let command = match action {
        TerminalCommand::Open { session_id } => {
            let profile = audit::observe(
                session_profile(&client, session_id).await,
                "gui",
                "terminal",
                file!(),
                line!(),
            )?;
            Command::NewTerminal { profile }
        }
        TerminalCommand::List => Command::ListTerminalChannels,
        TerminalCommand::Write { terminal_id, text } => {
            Command::WriteTerminal { terminal_id, text }
        }
        TerminalCommand::Resize {
            terminal_id,
            columns,
            rows,
        } => {
            if columns == 0 || rows == 0 {
                return audit::observe(
                    Err("terminal dimensions must be nonzero".into()),
                    "gui",
                    "terminal",
                    file!(),
                    line!(),
                );
            }
            Command::ResizeTerminal {
                terminal_id,
                columns,
                rows,
            }
        }
        TerminalCommand::Close { terminal_id } => Command::CloseTerminal { terminal_id },
    };
    audit::observe(
        print_reply(audit::observe(
            client.execute(command).await,
            "gui",
            "terminal",
            file!(),
            line!(),
        )?),
        "gui",
        "terminal",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "gui", "terminal", file!(), line!())
}

async fn rdp(
    action: RdpCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "rdp",
        file!(),
        line!(),
    )?;
    let client = ControlClient::new(socket).with_application("brossh-cli");
    let command = match action {
        RdpCommand::Open { session_id } => {
            let profile = audit::observe(
                session_profile(&client, session_id).await,
                "gui",
                "rdp",
                file!(),
                line!(),
            )?;
            Command::NewRemoteDesktop { profile }
        }
        RdpCommand::List => Command::ListRemoteDesktops,
        RdpCommand::Close { desktop_id } => Command::CloseRemoteDesktop { desktop_id },
    };
    audit::observe(
        print_reply(audit::observe(
            client.execute(command).await,
            "gui",
            "rdp",
            file!(),
            line!(),
        )?),
        "gui",
        "rdp",
        file!(),
        line!(),
    )
}

async fn session_profile(
    client: &brossh_control::ControlClient,
    session_id: u64,
) -> Result<String, Box<dyn std::error::Error>> {
    use brossh_control::{api, Command, ControlTarget};
    let reply = audit::observe(
        client.execute(Command::ListSessions).await,
        "gui",
        "session_profile",
        file!(),
        line!(),
    )?;
    let sessions: Vec<api::SessionInfo> = audit::observe(
        serde_json::from_value(audit::observe(
            reply.data.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Core returned no session list",
                )
            }),
            "gui",
            "session_profile",
            file!(),
            line!(),
        )?),
        "gui",
        "session_profile",
        file!(),
        line!(),
    )?;
    audit::observe(
        sessions
            .into_iter()
            .find(|session| session.id == session_id && session.alive)
            .map(|session| session.profile)
            .ok_or_else(|| format!("active session {session_id} was not found").into()),
        "gui",
        "session_profile",
        file!(),
        line!(),
    )
}

fn print_reply(reply: brossh_control::Reply) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(data) = reply.data {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else if let Some(detail) = reply.detail {
        println!("{detail}");
    }
    audit::observe(Ok(()), "gui", "print_reply", file!(), line!())
}

async fn sftp(
    action: SftpCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let command = match action {
        SftpCommand::Mount { profile } => Command::SftpMount { profile },
        SftpCommand::Unmount { profile } => Command::SftpUnmount { profile },
        SftpCommand::List { profile, path } => Command::SftpList { profile, path },
        SftpCommand::CreateFile { profile, path } => Command::SftpCreateFile { profile, path },
        SftpCommand::MakeDir { profile, path } => Command::SftpMakeDir { profile, path },
        SftpCommand::RemoveFile { profile, path } => Command::SftpRemoveFile { profile, path },
        SftpCommand::RemoveDir { profile, path } => Command::SftpRemoveDir { profile, path },
        SftpCommand::Rename {
            profile,
            from_path,
            to_path,
        } => Command::SftpRename {
            profile,
            from_path,
            to_path,
        },
        SftpCommand::CreateLink {
            profile,
            location,
            link_path,
            target_path,
        } => Command::SftpCreateLink {
            profile,
            location: match location {
                SftpLinkLocationArg::Local => brossh_control::SftpLinkLocation::Local,
                SftpLinkLocationArg::Remote => brossh_control::SftpLinkLocation::Remote,
            },
            link_path,
            target_path,
        },
        SftpCommand::Mirror {
            profile,
            direction,
            local_path,
            remote_path,
            delete,
            dry_run,
        } => Command::SftpMirror {
            profile,
            direction: match direction {
                MirrorDirectionArg::ToRemote => brossh_control::TransferDirection::Upload,
                MirrorDirectionArg::ToLocal => brossh_control::TransferDirection::Download,
            },
            local_path,
            remote_path,
            delete_extra: delete,
            dry_run,
        },
        SftpCommand::Copy {
            profile,
            from_path,
            to_path,
        } => Command::SftpCopy {
            profile,
            from_path,
            to_path,
        },
        SftpCommand::Open {
            profile,
            path,
            edit,
            choose,
        } => Command::SftpOpen {
            profile,
            path,
            edit,
            choose_application: choose,
        },
        SftpCommand::Hash {
            profile,
            algorithm,
            path,
        } => Command::SftpHash {
            profile,
            path,
            algorithm: match algorithm {
                SftpHashAlgorithmArg::Md5 => brossh_control::SftpHashAlgorithm::Md5,
                SftpHashAlgorithmArg::Sha1 => brossh_control::SftpHashAlgorithm::Sha1,
                SftpHashAlgorithmArg::Sha256 => brossh_control::SftpHashAlgorithm::Sha256,
                SftpHashAlgorithmArg::Sha512 => brossh_control::SftpHashAlgorithm::Sha512,
            },
        },
        SftpCommand::Transfers { action } => {
            return sftp_transfers(action, socket).await;
        }
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "sftp",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(command)
                .await
                .map_err(std::io::Error::other),
            "gui",
            "sftp",
            file!(),
            line!(),
        ),
        "gui",
        "sftp",
        file!(),
        line!(),
    )?;
    if let Some(data) = reply.data {
        println!("{}", serde_json::to_string_pretty(&data)?);
    }
    audit::observe(Ok(()), "gui", "sftp", file!(), line!())
}

async fn sftp_transfers(
    action: TransferCommand,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{
        Command, ControlClient, ControlTarget, IfExistsPolicy, TransferDirection,
    };
    let command = match action {
        TransferCommand::List => Command::ListTransfers,
        TransferCommand::Enqueue {
            session_id,
            direction,
            local_path,
            remote_path,
            if_exists,
            paused,
        } => Command::EnqueueTransfer {
            session: session_id,
            direction: match direction {
                TransferDirectionArg::Upload => TransferDirection::Upload,
                TransferDirectionArg::Download => TransferDirection::Download,
            },
            local_path,
            remote_path,
            if_exists: if_exists.map(|policy| match policy {
                IfExistsArg::Ask => IfExistsPolicy::Ask,
                IfExistsArg::Overwrite => IfExistsPolicy::Overwrite,
                IfExistsArg::Fail => IfExistsPolicy::Fail,
            }),
            paused,
        },
        TransferCommand::Pause { id } => Command::PauseTransfer { id },
        TransferCommand::Resume { id } => Command::StartTransfer { id },
        TransferCommand::Cancel { id } => Command::RemoveTransfer { id },
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "sftp_transfers",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(command)
                .await
                .map_err(std::io::Error::other),
            "gui",
            "sftp_transfers",
            file!(),
            line!(),
        ),
        "gui",
        "sftp_transfers",
        file!(),
        line!(),
    )?;
    audit::observe(
        print_reply(reply),
        "gui",
        "sftp_transfers",
        file!(),
        line!(),
    )
}

async fn set_ftp_password(
    name: String,
    clear: bool,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    use std::io::Read;
    let password = if clear {
        None
    } else {
        let mut value = String::new();
        audit::observe(
            std::io::stdin().read_to_string(&mut value),
            "gui",
            "set_ftp_password",
            file!(),
            line!(),
        )?;
        while value.ends_with(['\n', '\r']) {
            value.pop();
        }
        Some(brossh_control::api::WriteOnlySecret::new(value))
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "set_ftp_password",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::SetFtpPassword { name, password })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "set_ftp_password",
            file!(),
            line!(),
        ),
        "gui",
        "set_ftp_password",
        file!(),
        line!(),
    )?;
    println!("FTP password updated");
    audit::observe(Ok(()), "gui", "set_ftp_password", file!(), line!())
}

async fn set_sudo_password(
    name: String,
    clear: bool,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    use std::io::Read;
    let password = if clear {
        None
    } else {
        let mut value = String::new();
        audit::observe(
            std::io::stdin().read_to_string(&mut value),
            "gui",
            "set_sudo_password",
            file!(),
            line!(),
        )?;
        while value.ends_with(['\n', '\r']) {
            value.pop();
        }
        Some(brossh_control::api::WriteOnlySecret::new(value))
    };
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "set_sudo_password",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::SetSudoPassword { name, password })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "set_sudo_password",
            file!(),
            line!(),
        ),
        "gui",
        "set_sudo_password",
        file!(),
        line!(),
    )?;
    println!("sudo password updated");
    audit::observe(Ok(()), "gui", "set_sudo_password", file!(), line!())
}

async fn clear_profile_password(
    name: String,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "clear_profile_password",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::ClearProfilePassword { name })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "clear_profile_password",
            file!(),
            line!(),
        ),
        "gui",
        "clear_profile_password",
        file!(),
        line!(),
    )?;
    println!("stored profile password cleared");
    audit::observe(Ok(()), "gui", "clear_profile_password", file!(), line!())
}

async fn profile_settings(
    name: String,
    revision: Option<u64>,
    file: Option<PathBuf>,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "profile_settings",
        file!(),
        line!(),
    )?;
    let client = ControlClient::new(socket).with_application("brossh-cli");
    let command = if let (Some(revision), Some(file)) = (revision, file) {
        let prefs: vault_core::ProfilePreferences = audit::observe(
            serde_json::from_slice(&audit::observe(
                std::fs::read(file),
                "gui",
                "profile_settings",
                file!(),
                line!(),
            )?),
            "gui",
            "profile_settings",
            file!(),
            line!(),
        )?;
        Command::UpdateProfilePreferences {
            name: name.clone(),
            revision,
            preferences: prefs,
        }
    } else {
        Command::GetProfilePreferences { name: name.clone() }
    };
    let reply = audit::observe(
        audit::observe(
            client.execute(command).await.map_err(std::io::Error::other),
            "gui",
            "profile_settings",
            file!(),
            line!(),
        ),
        "gui",
        "profile_settings",
        file!(),
        line!(),
    )?;
    if let Some(data) = reply.data {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        return audit::observe(
            Err(
                std::io::Error::new(std::io::ErrorKind::InvalidData, "core returned no settings")
                    .into(),
            ),
            "gui",
            "profile_settings",
            file!(),
            line!(),
        );
    }
    audit::observe(Ok(()), "gui", "profile_settings", file!(), line!())
}

async fn import_profiles(
    path: PathBuf,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "import_profiles",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::ImportProfileBundle {
                    path: path.display().to_string(),
                })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "import_profiles",
            file!(),
            line!(),
        ),
        "gui",
        "import_profiles",
        file!(),
        line!(),
    )?;
    let data = audit::observe(
        reply.data.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "core returned no import result",
            )
        }),
        "gui",
        "import_profiles",
        file!(),
        line!(),
    )?;
    let imported: brossh_control::api::ProfileBundleImportInfo = audit::observe(
        serde_json::from_value(data),
        "gui",
        "import_profiles",
        file!(),
        line!(),
    )?;
    println!("Imported {} profile(s)", imported.imported);
    audit::observe(Ok(()), "gui", "import_profiles", file!(), line!())
}

async fn export_profiles(
    path: PathBuf,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "export_profiles",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::ExportProfileBundle {
                    path: path.display().to_string(),
                })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "export_profiles",
            file!(),
            line!(),
        ),
        "gui",
        "export_profiles",
        file!(),
        line!(),
    )?;
    println!("Exported profile bundle to {}", path.display());
    audit::observe(Ok(()), "gui", "export_profiles", file!(), line!())
}

async fn export_profile_file(
    name: String,
    path: PathBuf,
    password: String,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::api::WriteOnlySecret;
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "export_profile_file",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::ExportProfileFile {
                    name: name.clone(),
                    path: path.display().to_string(),
                    password: WriteOnlySecret::new(password),
                })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "export_profile_file",
            file!(),
            line!(),
        ),
        "gui",
        "export_profile_file",
        file!(),
        line!(),
    )?;
    println!("Saved profile {name} to {}", path.display());
    audit::observe(Ok(()), "gui", "export_profile_file", file!(), line!())
}

async fn inspect_profile_file(
    path: PathBuf,
    password: String,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::api::WriteOnlySecret;
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "inspect_profile_file",
        file!(),
        line!(),
    )?;
    let reply = audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::InspectProfileFile {
                    path: path.display().to_string(),
                    password: WriteOnlySecret::new(password),
                })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "inspect_profile_file",
            file!(),
            line!(),
        ),
        "gui",
        "inspect_profile_file",
        file!(),
        line!(),
    )?;
    let data = audit::observe(
        reply.data.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "core returned no profile file",
            )
        }),
        "gui",
        "inspect_profile_file",
        file!(),
        line!(),
    )?;
    let info: brossh_control::api::ProfileFileInfo = audit::observe(
        serde_json::from_value(data),
        "gui",
        "inspect_profile_file",
        file!(),
        line!(),
    )?;
    println!("{}", serde_json::to_string_pretty(&info)?);
    audit::observe(Ok(()), "gui", "inspect_profile_file", file!(), line!())
}

async fn import_profile_file(
    path: PathBuf,
    password: String,
    name: Option<String>,
    socket: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::api::WriteOnlySecret;
    use brossh_control::{Command, ControlClient, ControlTarget};
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "import_profile_file",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            ControlClient::new(socket)
                .with_application("brossh-cli")
                .execute(Command::ImportProfileFile {
                    path: path.display().to_string(),
                    password: WriteOnlySecret::new(password),
                    name,
                })
                .await
                .map_err(std::io::Error::other),
            "gui",
            "import_profile_file",
            file!(),
            line!(),
        ),
        "gui",
        "import_profile_file",
        file!(),
        line!(),
    )?;
    println!("Imported profile from {}", path.display());
    audit::observe(Ok(()), "gui", "import_profile_file", file!(), line!())
}

async fn events(socket: Option<std::path::PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    use brossh_control::events::{ClientLabel, StreamError};
    use std::io::Write;
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "gui",
        "events",
        file!(),
        line!(),
    )?;
    let mut events = audit::observe(
        brossh_control::events::subscribe(
            &socket,
            audit::observe(
                ClientLabel::current("brossh-cli"),
                "gui",
                "events",
                file!(),
                line!(),
            )?,
        )
        .await,
        "gui",
        "events",
        file!(),
        line!(),
    )?;
    loop {
        match audit::observe(events.next().await, "gui", "events", file!(), line!()) {
            Ok(event) => {
                let mut out = std::io::stdout().lock();
                audit::observe(
                    serde_json::to_writer(&mut out, &event),
                    "gui",
                    "events",
                    file!(),
                    line!(),
                )?;
                audit::observe(writeln!(out), "gui", "events", file!(), line!())?;
                audit::observe(out.flush(), "gui", "events", file!(), line!())?;
            }
            Err(StreamError::Lagged(n)) => {
                eprintln!("missed {n} events; refresh current state")
            }
            Err(StreamError::Closed) => return Ok(()),
            Err(e) => return audit::observe(Err(e.into()), "gui", "events", file!(), line!()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_profile_password_has_a_named_cli_route() {
        let args = Args::try_parse_from(["brossh", "clear-profile-password", "prod-web"])
            .expect("clear-profile-password parses");
        assert!(matches!(
            args.command,
            Command::ClearProfilePassword { name, socket: None } if name == "prod-web"
        ));
    }

    #[test]
    fn sftp_mirror_cli_route_names_the_direction_and_is_safe_by_default() {
        let args = Args::try_parse_from([
            "brossh",
            "sftp",
            "mirror",
            "prod",
            "to-remote",
            "./site",
            "/srv/site",
        ])
        .expect("mirror parses");
        assert!(matches!(
            args.command,
            Command::Sftp {
                action: SftpCommand::Mirror {
                    direction: MirrorDirectionArg::ToRemote,
                    delete: false,
                    dry_run: false,
                    ..
                },
                ..
            }
        ));
        let args = Args::try_parse_from([
            "brossh",
            "sftp",
            "mirror",
            "prod",
            "to-local",
            "./site",
            "/srv/site",
            "--delete",
            "--dry-run",
        ])
        .expect("mirror flags parse");
        assert!(matches!(
            args.command,
            Command::Sftp {
                action: SftpCommand::Mirror {
                    direction: MirrorDirectionArg::ToLocal,
                    delete: true,
                    dry_run: true,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn sftp_copy_cli_route_takes_both_paths() {
        let args = Args::try_parse_from(["brossh", "sftp", "copy", "prod", "/a", "/b"])
            .expect("copy parses");
        assert!(matches!(
            args.command,
            Command::Sftp {
                action: SftpCommand::Copy { profile, from_path, to_path },
                ..
            } if profile == "prod" && from_path == "/a" && to_path == "/b"
        ));
    }

    #[test]
    fn sftp_open_cli_route_views_by_default_and_edits_on_request() {
        for (extra, want) in [(None, false), (Some("--edit"), true)] {
            let mut argv = vec!["brossh", "sftp", "open", "prod", "/etc/hosts"];
            argv.extend(extra);
            let args = Args::try_parse_from(argv).expect("open parses");
            assert!(matches!(
                args.command,
                Command::Sftp {
                    action: SftpCommand::Open { profile, path, edit, choose: false },
                    ..
                } if profile == "prod" && path == "/etc/hosts" && edit == want
            ));
        }
    }

    #[test]
    fn sftp_hash_cli_route_takes_an_algorithm_and_a_path() {
        let args = Args::try_parse_from(["brossh", "sftp", "hash", "prod", "sha256", "/etc/hosts"])
            .expect("hash parses");
        assert!(matches!(
            args.command,
            Command::Sftp {
                action: SftpCommand::Hash {
                    profile,
                    algorithm: SftpHashAlgorithmArg::Sha256,
                    path,
                },
                ..
            } if profile == "prod" && path == "/etc/hosts"
        ));
        assert!(Args::try_parse_from(["brossh", "sftp", "hash", "prod", "crc32", "/x"]).is_err());
    }

    #[test]
    fn sftp_create_link_cli_route_takes_location_and_both_paths() {
        let args = Args::try_parse_from([
            "brossh",
            "sftp",
            "create-link",
            "prod",
            "remote",
            "/tmp/link",
            "/tmp/target",
        ])
        .expect("create-link parses");
        assert!(matches!(
            args.command,
            Command::Sftp {
                action: SftpCommand::CreateLink {
                    profile,
                    location: SftpLinkLocationArg::Remote,
                    link_path,
                    target_path,
                },
                ..
            } if profile == "prod" && link_path == "/tmp/link" && target_path == "/tmp/target"
        ));
    }
}

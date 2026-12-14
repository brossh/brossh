
use brossh_control::{api, Command, ControlClient, ControlTarget};
use clap::{Subcommand, ValueEnum};
use std::{io::BufRead, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AuthArg {
    None,
    Password,
    Publickey,
    Agent,
    KeyboardInteractive,
}
impl From<AuthArg> for api::ProfileAuthMethod {
    fn from(auth: AuthArg) -> Self {
        match auth {
            AuthArg::None => Self::None,
            AuthArg::Password => Self::Password,
            AuthArg::Publickey => Self::PublicKey,
            AuthArg::Agent => Self::Agent,
            AuthArg::KeyboardInteractive => Self::KeyboardInteractive,
        }
    }
}

fn auth_from_name(name: &str) -> Result<api::ProfileAuthMethod> {
    audit::observe(
        Ok(match name {
            "none" => api::ProfileAuthMethod::None,
            "password" => api::ProfileAuthMethod::Password,
            "publickey" => api::ProfileAuthMethod::PublicKey,
            "agent" => api::ProfileAuthMethod::Agent,
            "keyboard-interactive" => api::ProfileAuthMethod::KeyboardInteractive,
            other => {
                return audit::observe(
                    Err(format!("core reported an unknown auth method '{other}'").into()),
                    "profile",
                    "auth_from_name",
                    file!(),
                    line!(),
                )
            }
        }),
        "profile",
        "auth_from_name",
        file!(),
        line!(),
    )
}

#[derive(Subcommand, Debug)]
pub enum ProfileCommand {
    
    Dedupe {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    
    Open {
        path: PathBuf,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    
    List {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    
    
    Create {
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long)]
        user: String,
        #[arg(long, value_enum, default_value = "password")]
        auth: AuthArg,
        
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, default_value = "xterm-256color")]
        terminal_type: String,
        #[arg(long, default_value_t = 80)]
        columns: u16,
        #[arg(long, default_value_t = 24)]
        rows: u16,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    
    Update {
        name: String,
        #[arg(long)]
        rename: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long, value_enum)]
        auth: Option<AuthArg>,
        #[arg(long)]
        key_id: Option<String>,
        
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    
    Delete {
        name: String,
        #[arg(long)]
        socket: Option<PathBuf>,
    },
}

fn client(socket: Option<PathBuf>) -> Result<ControlClient> {
    let socket = audit::observe(
        socket
            .map(Ok)
            .unwrap_or_else(brossh_control::default_socket_path),
        "profile",
        "client",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok(ControlClient::new(socket).with_application("brossh-cli")),
        "profile",
        "client",
        file!(),
        line!(),
    )
}

async fn data<T: serde::de::DeserializeOwned>(
    client: &ControlClient,
    command: Command,
) -> Result<T> {
    let reply = audit::observe(
        audit::observe(
            client.execute(command).await.map_err(std::io::Error::other),
            "profile",
            "data",
            file!(),
            line!(),
        ),
        "profile",
        "data",
        file!(),
        line!(),
    )?;
    let data = audit::observe(
        reply.data.ok_or("core returned no data"),
        "profile",
        "data",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok(audit::observe(
            serde_json::from_value(data),
            "profile",
            "data",
            file!(),
            line!(),
        )?),
        "profile",
        "data",
        file!(),
        line!(),
    )
}

async fn detail(client: &ControlClient, command: Command) -> Result<String> {
    let reply = audit::observe(
        audit::observe(
            client.execute(command).await.map_err(std::io::Error::other),
            "profile",
            "detail",
            file!(),
            line!(),
        ),
        "profile",
        "detail",
        file!(),
        line!(),
    )?;
    audit::observe(
        Ok(reply.detail.unwrap_or_else(|| "done".into())),
        "profile",
        "detail",
        file!(),
        line!(),
    )
}


fn stdin_secret(what: &str) -> Result<api::WriteOnlySecret> {
    let mut line = String::new();
    audit::observe(
        std::io::stdin().lock().read_line(&mut line),
        "profile",
        "stdin_secret",
        file!(),
        line!(),
    )?;
    let value = line.trim_end_matches(['\n', '\r']).to_owned();
    if value.is_empty() {
        return audit::observe(
            Err(format!("no {what} on standard input").into()),
            "profile",
            "stdin_secret",
            file!(),
            line!(),
        );
    }
    audit::observe(
        Ok(api::WriteOnlySecret::new(value)),
        "profile",
        "stdin_secret",
        file!(),
        line!(),
    )
}

async fn profile_info(client: &ControlClient, name: &str) -> Result<api::ProfileInfo> {
    let profiles: Vec<api::ProfileInfo> = audit::observe(
        data(client, Command::ListProfiles).await,
        "profile",
        "profile_info",
        file!(),
        line!(),
    )?;
    audit::observe(
        profiles
            .into_iter()
            .find(|profile| profile.name == name)
            .ok_or_else(|| format!("no profile named '{name}'").into()),
        "profile",
        "profile_info",
        file!(),
        line!(),
    )
}


pub async fn profile(command: ProfileCommand) -> Result<String> {
    audit::observe(
        match command {
            ProfileCommand::Dedupe { dry_run, socket } => {
                let groups: Vec<vault_core::ProfileDedupeGroup> = audit::observe(
                    data(
                        &audit::observe(client(socket), "profile", "profile", file!(), line!())?,
                        Command::DedupeProfiles { dry_run },
                    )
                    .await,
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                Ok(groups
                    .iter()
                    .map(|g| {
                        format!(
                            "{}kept '{}'; removed [{}]; keys retained: {}",
                            if dry_run { "dry-run: " } else { "" },
                            g.kept_name,
                            g.removed_names.join(", "),
                            g.keys_retained
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            ProfileCommand::Open { .. } => audit::observe(
                Err("`profile open` is handled by the binary".into()),
                "profile",
                "profile",
                file!(),
                line!(),
            ),
            ProfileCommand::List { socket } => {
                let profiles: serde_json::Value = audit::observe(
                    data(
                        &audit::observe(client(socket), "profile", "profile", file!(), line!())?,
                        Command::ListProfiles,
                    )
                    .await,
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                Ok(audit::observe(
                    serde_json::to_string_pretty(&profiles),
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?)
            }
            ProfileCommand::Create {
                name,
                host,
                port,
                user,
                auth,
                key_id,
                password_stdin,
                terminal_type,
                columns,
                rows,
                socket,
            } => {
                let password = audit::observe(
                    password_stdin.then(|| stdin_secret("password")).transpose(),
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                let draft = api::ProfileDraft {
                    name,
                    host,
                    port,
                    user,
                    auth_method: auth.into(),
                    key_id,
                    forwarding: vec![],
                    terminal_type,
                    columns,
                    rows,
                };
                let info: api::ProfileInfo = audit::observe(
                    data(
                        &audit::observe(client(socket), "profile", "profile", file!(), line!())?,
                        Command::CreateProfile {
                            profile: draft,
                            password,
                        },
                    )
                    .await,
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                Ok(format!(
                    "profile {} stored (revision {})",
                    info.name, info.revision
                ))
            }
            ProfileCommand::Update {
                name,
                rename,
                host,
                port,
                user,
                auth,
                key_id,
                password_stdin,
                socket,
            } => {
                let client =
                    audit::observe(client(socket), "profile", "profile", file!(), line!())?;
                let current = audit::observe(
                    profile_info(&client, &name).await,
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                let password = audit::observe(
                    password_stdin.then(|| stdin_secret("password")).transpose(),
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                let auth_method = match auth {
                    Some(auth) => auth.into(),
                    None => audit::observe(
                        auth_from_name(&current.auth_method),
                        "profile",
                        "profile",
                        file!(),
                        line!(),
                    )?,
                };
                let key_id = match auth_method {
                    api::ProfileAuthMethod::PublicKey => key_id.or(current.key_id),
                    _ => None,
                };
                let draft = api::ProfileDraft {
                    name: rename.unwrap_or(current.name),
                    host: host.unwrap_or(current.host),
                    port: port.unwrap_or(current.port),
                    user: user.unwrap_or(current.user),
                    auth_method,
                    key_id,
                    forwarding: current.tunnels,
                    terminal_type: current.terminal_type,
                    columns: current.columns,
                    rows: current.rows,
                };
                let info: api::ProfileInfo = audit::observe(
                    data(
                        &client,
                        Command::UpdateProfile {
                            name,
                            revision: current.revision,
                            profile: draft,
                            password,
                        },
                    )
                    .await,
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                Ok(format!(
                    "profile {} updated (revision {})",
                    info.name, info.revision
                ))
            }
            ProfileCommand::Delete { name, socket } => {
                let client =
                    audit::observe(client(socket), "profile", "profile", file!(), line!())?;
                let current = audit::observe(
                    profile_info(&client, &name).await,
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )?;
                detail(
                    &client,
                    Command::DeleteProfile {
                        name,
                        revision: current.revision,
                    },
                )
                .await
            }
        },
        "profile",
        "profile",
        file!(),
        line!(),
    )
}

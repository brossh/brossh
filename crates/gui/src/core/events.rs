use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    Terminal,
    Sftp,
    System,
    Rdp,
    Vnc,
    Mosh,
    Telnet,
    Serial,
    Smb,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UiEvent {
    OpenMcpPanel,
    OpenNetworkScanner,
    NetworkScannerSettingsChanged(crate::settings::NetworkSettings),
    OpenNetworkConnection { host: String, username: String, sftp: bool },
    OpenSmbShare {
        host: std::net::Ipv4Addr,
        share: String,
        username: String,
        password: zeroize::Zeroizing<String>,
        workgroup: String,
    },
    OpenSmbDiscovery {
        address: String,
        username: String,
        password: zeroize::Zeroizing<String>,
        workgroup: String,
    },
    OpenTerminal {
        session_id: u64,
    },
    EnsureAgentTerminal {
        session_id: u64,
    },
    OpenTerminalAt {
        session_id: u64,
        directory: String,
    },
    OpenSftp {
        session_id: u64,
    },
    OpenSystem {
        session_id: u64,
    },
    OpenRemoteDesktop {
        session_id: u64,
    },
    OpenVnc {
        host: String,
        port: u16,
        password: String,
    },
    OpenRdp {
        host: String,
        port: u16,
        username: String,
        password: String,
        width: u16,
        height: u16,
    },
    OpenVncTunnel {
        session_id: u64,
    },
    OpenMosh {
        session_id: u64,
    },
    OpenTelnet {
        host: String,
        port: u16,
    },
    OpenSerial {
        path: String,
        config: String,
    },
    OpenTunnels {
        profile: String,
    },
    OpenLocalPath {
        path: String,
    },
    ShowWindow,
    OpenProfileFile {
        path: String,
    },
    Quit,
    Notice {
        text: String,
        error: bool,
    },
    
    
    DesktopNotification {
        title: String,
        body: String,
        level: NotificationLevel,
        reconnecting: bool,
    },
    
    HostKeyChanged {
        profile: String,
        host: String,
        expected: String,
        presented: String,
    },
    Changed,
    
    
    AuthBanner {
        profile: String,
        text: String,
    },
    
    SettingsChanged,
    
    ConnectFinished {
        profile: String,
        success: bool,
    },
    
    ChallengesChanged,
    
    SessionLoggedOut {
        session_id: u64,
    },
    
    
    
    AgentActivity {
        session_id: u64,
        origin: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationLevel {
    Information,
    Warning,
    Error,
}



impl Core {
    pub fn events(&self) -> EventStream {
        self.lifecycle.subscribe()
    }

    pub(super) fn publish(&self, kind: LifecycleKind, live: Option<&LiveSession>) {
        if let Err(error) = audit::observe(
            self.lifecycle.publish(
                kind,
                live.map(|s| s.id),
                live.map(|s| s.profile.name.clone()),
            ),
            "gui",
            "publish",
            file!(),
            line!(),
        ) {
            log::warn!("lifecycle event: {error}");
        }
    }

    pub fn notify(&self, ev: UiEvent) {
        
        
        let raise = ev == UiEvent::ShowWindow;
        let quit = ev == UiEvent::Quit;
        let _ = self.ui.send(ev);
        if let Some(ctx) = lock(&self.ctx).as_ref() {
            if raise {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            if quit {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint();
        }
    }

    
}

enum AgentSubject {
    Profile(String),
    Session(u64),
}



fn log_safe(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(200)
        .collect()
}




fn agent_note(
    command: &Command,
    transfers: &crate::transfers::TransferQueue,
) -> Option<(AgentSubject, String)> {
    use AgentSubject::{Profile, Session};
    let kind = command.kind();
    let with = |subject, detail: &str| {
        Some((
            subject,
            format!("{kind} {}", log_safe(detail)).trim_end().to_owned(),
        ))
    };
    match command {
        Command::Login { profile }
        | Command::Logout { profile }
        | Command::NewTerminal { profile }
        | Command::NewSftp { profile }
        | Command::NewRemoteDesktop { profile }
        | Command::RunCommand { profile, .. }
        | Command::SftpMount { profile }
        | Command::SftpUnmount { profile }
        | Command::AddTunnel { profile, .. }
        | Command::RemoveTunnel { profile, .. }
        | Command::SetTunnelRunning { profile, .. }
        | Command::ApplySavedTunnels { profile } => with(Profile(profile.clone()), ""),
        Command::SftpList { profile, path }
        | Command::SftpCreateFile { profile, path }
        | Command::SftpMakeDir { profile, path }
        | Command::SftpRemoveFile { profile, path }
        | Command::SftpRemoveDir { profile, path }
        | Command::SftpOpen { profile, path, .. }
        | Command::SftpHash { profile, path, .. } => with(Profile(profile.clone()), path),
        Command::SftpGet {
            profile,
            remote_path,
            ..
        }
        | Command::SftpPut {
            profile,
            remote_path,
            ..
        }
        | Command::SftpMirror {
            profile,
            remote_path,
            ..
        } => with(Profile(profile.clone()), remote_path),
        Command::SftpRename {
            profile,
            from_path,
            to_path,
        }
        | Command::SftpCopy {
            profile,
            from_path,
            to_path,
        } => with(
            Profile(profile.clone()),
            &format!("{from_path} -> {to_path}"),
        ),
        Command::SftpCreateLink {
            profile, link_path, ..
        } => with(Profile(profile.clone()), link_path),
        Command::EnqueueTransfer {
            session,
            remote_path,
            ..
        } => with(Session(*session), remote_path),
        Command::PauseTransfer { id }
        | Command::StartTransfer { id }
        | Command::RemoveTransfer { id } => {
            let job = audit::observe(
                transfers.jobs().into_iter().find(|j| j.id == *id),
                "gui",
                "agent_note",
                file!(),
                line!(),
            )?;
            with(Session(job.session_id), &job.remote)
        }
        _ => None,
    }
}

impl ControlTarget for Core {
    fn subscribe_events(&self) -> Option<EventStream> {
        Some(self.events())
    }
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        
        
        
        audit::observe(
            Box::pin(self.dispatch(command)).await,
            "gui",
            "execute",
            file!(),
            line!(),
        )
    }
}

impl Core {
    
    
    
    async fn dispatch(&self, command: Command) -> Result<Reply, String> {
        let origin = brossh_control::events::request_identity()
            .map(|identity| identity.origin)
            .unwrap_or(brossh_control::events::Origin::Gui);
        if !origin.is_gui() {
            self.check_agent_action(&command)?;
            // Dangerous shell commands and remote file changes become approval
            // proposals here instead of running.
            self.queue_dangerous_agent_action(&command).await?;
        }
        let note = (!origin.is_gui())
            .then(|| agent_note(&command, &self.transfers))
            .flatten();
        let Some((subject, text)) = note else {
            return self.dispatch_command(command).await;
        };
        let line = format!("agent: {text} — {origin}\n");
        let before = self.subject_session(&subject);
        if let Some(live) = &before {
            self.record_agent(live, &line, &origin);
        }
        let result = self.dispatch_command(command).await;
        if before.is_none() && result.is_ok() {
            
            if let Some(live) = self.subject_session(&subject) {
                self.record_agent(&live, &line, &origin);
            }
        }
        audit::observe(result, "gui", "dispatch", file!(), line!())
    }

    fn subject_session(&self, subject: &AgentSubject) -> Option<Arc<LiveSession>> {
        match subject {
            AgentSubject::Profile(profile) => self.live_for(profile),
            AgentSubject::Session(id) => self.session(*id),
        }
    }

    fn record_agent(
        &self,
        live: &LiveSession,
        line: &str,
        origin: &brossh_control::events::Origin,
    ) {
        lock(&live.transcript).push(line.as_bytes());
        self.notify(UiEvent::AgentActivity {
            session_id: live.id,
            origin: origin.to_string(),
        });
    }

    async fn dispatch_command(&self, command: Command) -> Result<Reply, String> {
        let actor = brossh_control::events::request_identity();
        log::info!("control: {} actor={actor:?}", command.kind());
        audit::observe(
            match command {
                Command::UnlockVault { password } => {
                    audit::observe(
                        self.unlock(password.expose().as_bytes()),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text("vault unlocked"))
                }
                Command::LockVault => {
                    self.lock_vault();
                    Ok(Reply::text("vault locked"))
                }
                Command::GetVaultStatus => Reply::data(&api::VaultStatusInfo {
                    unlocked: self.is_unlocked(),
                }),
                Command::CheckForUpdates => {
                    let feed = lock(&self.settings).update_feed_url.clone();
                    let info = crate::updates::check(
                        &self.paths.update_cache(),
                        &feed,
                        env!("CARGO_PKG_VERSION"),
                    )
                    .await;
                    Reply::data(&info)
                }
                Command::GetUpdateStatus => {
                    let info = if lock(&self.settings).update_feed_url.trim().is_empty() {
                        api::UpdateCheckInfo {
                            checked_at: String::new(),
                            status: "unconfigured".into(),
                            current_version: env!("CARGO_PKG_VERSION").into(),
                            latest_version: None,
                            size: None,
                            changelog_url: None,
                            reason: None,
                            staged_path: None,
                        }
                    } else {
                        crate::updates::cached(&self.paths.update_cache()).unwrap_or_else(|| {
                            api::UpdateCheckInfo {
                                checked_at: String::new(),
                                status: "not_checked".into(),
                                current_version: env!("CARGO_PKG_VERSION").into(),
                                latest_version: None,
                                size: None,
                                changelog_url: None,
                                reason: None,
                                staged_path: None,
                            }
                        })
                    };
                    Reply::data(&info)
                }
                Command::DownloadUpdate => {
                    let downloaded = audit::observe(
                        crate::updates::stage(&self.paths.update_cache(), &self.paths.data_dir)
                            .await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Reply::data(&downloaded)
                }
                Command::SubscribeEvents => audit::observe(
                    Err("use a dedicated event subscription connection".into()),
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                ),
                Command::Login { profile } => {
                    let live = audit::observe(
                        self.login(&profile, None).await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "connected {} ({})",
                        profile,
                        live.label()
                    )))
                }
                Command::Logout { profile } => {
                    let n = audit::observe(
                        self.logout(&profile).await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("closed {n} session(s) of {profile}")))
                }
                Command::Exit => {
                    self.disconnect_all().await;
                    self.notify(UiEvent::Quit);
                    Ok(Reply::none())
                }
                Command::NewTerminal { profile } => {
                    if !self.interactive.load(Ordering::SeqCst) {
                        return Err("opening a terminal window requires the GUI".into());
                    }
                    let was_connected = self.live_for(&profile).is_some();
                    let open_on_login = self
                        .get_profile_preferences(&profile)
                        .map(|(_, p)| p.options.open_terminal_on_login)
                        .unwrap_or(false);
                    let live = audit::observe(
                        self.login(&profile, None).await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    if actor.as_ref().is_some_and(|a| !a.origin.is_gui()) {
                        if let Some(terminal) = self.existing_agent_terminal(live.id) {
                            return Ok(Reply::text(format!("using existing terminal {}", terminal.id)));
                        }
                        self.notify(UiEvent::EnsureAgentTerminal { session_id: live.id });
                        return Ok(Reply::text("agent terminal requested"));
                    }
                    if was_connected || !open_on_login {
                        self.notify(UiEvent::OpenTerminal {
                            session_id: live.id,
                        });
                    }
                    Ok(Reply::text(format!("terminal opened on {}", live.label())))
                }
                Command::NewSftp { profile } => {
                    let was_connected = self.live_for(&profile).is_some();
                    let open_on_login = self
                        .get_profile_preferences(&profile)
                        .map(|(_, p)| p.options.open_sftp_on_login)
                        .unwrap_or(false);
                    let live = audit::observe(
                        self.login(&profile, None).await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    if was_connected || !open_on_login {
                        self.notify(UiEvent::OpenSftp {
                            session_id: live.id,
                        });
                    }
                    Ok(Reply::text(format!(
                        "SFTP browser opened on {}",
                        live.label()
                    )))
                }
                Command::NewRemoteDesktop { profile } => {
                    self.remote_desktop(&profile).await.map(Reply::text)
                }
                Command::OpenProfileFile { path } => {
                    if path.is_empty() {
                        return audit::observe(
                            Err("a profile file path is required".into()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        );
                    }
                    let path = audit::observe(
                        audit::observe(
                            std::path::absolute(&path).map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    self.notify(UiEvent::ShowWindow);
                    self.notify(UiEvent::OpenProfileFile {
                        path: path.display().to_string(),
                    });
                    Ok(Reply::text(
                        "profile file queued in the window; enter its file password there",
                    ))
                }
                Command::OpenControlPanel => {
                    self.notify(UiEvent::ShowWindow);
                    Ok(Reply::none())
                }
                Command::OpenLocalPath { path } => self
                    .open_local_path(&path)
                    .map(|path| Reply::text(format!("opened local path {path}"))),
                Command::ListProfiles => data(&audit::observe(
                    self.profile_infos(),
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::ListSessions => data(&self.session_infos()),
                Command::ListKeys => data(&self.key_infos()),
                Command::ListTunnels { profile } => data(&self.tunnel_infos(profile.as_deref())),
                Command::RunCommand {
                    profile,
                    command,
                    timeout_secs,
                } => data(&audit::observe(
                    self.run_command(&profile, &command, timeout_secs).await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::SftpList { profile, path } => data(&audit::observe(
                    self.sftp_list(&profile, &path).await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::ListProxyListeners => data(&self.proxy_listener_infos()),
                Command::ListTerminalChannels => data(&self.terminal_infos()),
                Command::WriteTerminal { terminal_id, text } => {
                    let result = if actor.as_ref().is_some_and(|a| !a.origin.is_gui()) {
                        self.write_agent_terminal(&terminal_id, text)
                    } else { self.terminal_input(
                        &terminal_id,
                        crate::terminal::TermInput::Bytes(text.into_bytes()),
                    ) };
                    result.map(|_| Reply::text(format!("wrote to {terminal_id}")))
                },
                Command::ResizeTerminal {
                    terminal_id,
                    columns,
                    rows,
                } => {
                    if columns == 0 || rows == 0 {
                        return audit::observe(
                            Err("terminal size must be at least 1x1".into()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        );
                    }
                    self.terminal_input(
                        &terminal_id,
                        crate::terminal::TermInput::Resize(columns, rows),
                    )
                    .map(|_| Reply::text(format!("{terminal_id} resized to {columns}x{rows}")))
                }
                Command::CloseTerminal { terminal_id } => self
                    .terminal_input(&terminal_id, crate::terminal::TermInput::Close)
                    .map(|_| Reply::text(format!("closing {terminal_id}"))),
                Command::ListRemoteDesktops => data(&self.remote_desktop_infos()),
                Command::CloseRemoteDesktop { desktop_id } => self
                    .close_remote_desktop(&desktop_id)
                    .await
                    .map(Reply::text),
                Command::ProposeAction { session_id, action, reason, rollback } => {
                    // Only the core may label a proposal as held by its safety check.
                    let reason = if reason.trim_start().starts_with("BroSSH safety check:") { format!("(agent-supplied) {reason}") } else { reason };
                    data(&self.propose_agent_action(session_id, action, reason, rollback)?)
                }
                Command::GetAction { action_id, wait_seconds } => data(&self.agent_action_wait(&action_id, wait_seconds).await?),
                Command::SftpCreateFile { profile, path } => self
                    .sftp_change(&profile, SftpChange::CreateFile(&path))
                    .await
                    .map(Reply::text),
                Command::SftpMakeDir { profile, path } => self
                    .sftp_change(&profile, SftpChange::MakeDir(&path))
                    .await
                    .map(Reply::text),
                Command::SftpRemoveFile { profile, path } => self
                    .sftp_change(&profile, SftpChange::RemoveFile(&path))
                    .await
                    .map(Reply::text),
                Command::SftpRemoveDir { profile, path } => self
                    .sftp_change(&profile, SftpChange::RemoveDir(&path))
                    .await
                    .map(Reply::text),
                Command::SftpRename {
                    profile,
                    from_path,
                    to_path,
                } => self
                    .sftp_change(&profile, SftpChange::Rename(&from_path, &to_path))
                    .await
                    .map(Reply::text),
                Command::SftpCreateLink {
                    profile,
                    location,
                    link_path,
                    target_path,
                } => match location {
                    SftpLinkLocation::Remote => self
                        .sftp_change(
                            &profile,
                            SftpChange::CreateLink {
                                link_path: &link_path,
                                target_path: &target_path,
                            },
                        )
                        .await
                        .map(Reply::text),
                    SftpLinkLocation::Local => audit::observe(
                        std::os::unix::fs::symlink(&target_path, &link_path)
                            .map(|_| {
                                Reply::text(format!("created link {link_path} -> {target_path}"))
                            })
                            .map_err(|e| format!("{}: {e}", link_path)),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    ),
                },
                Command::SftpMirror {
                    profile,
                    direction,
                    local_path,
                    remote_path,
                    delete_extra,
                    dry_run,
                } => data(&audit::observe(
                    self.sftp_mirror(
                        &profile,
                        direction,
                        &local_path,
                        &remote_path,
                        delete_extra,
                        dry_run,
                    )
                    .await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::SftpCopy {
                    profile,
                    from_path,
                    to_path,
                } => self
                    .sftp_change(&profile, SftpChange::Copy(&from_path, &to_path))
                    .await
                    .map(Reply::text),
                Command::SftpOpen {
                    profile,
                    path,
                    edit,
                    choose_application,
                } => data(&audit::observe(
                    self.sftp_open(&profile, &path, edit, choose_application)
                        .await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::SftpHash {
                    profile,
                    path,
                    algorithm,
                } => data(&audit::observe(
                    self.sftp_hash(&profile, &path, algorithm).await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::SftpGet {
                    profile,
                    remote_path,
                    local_path,
                } => data(&audit::observe(
                    self.sftp_get(&profile, &remote_path, local_path.as_deref())
                        .await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::SftpPut {
                    profile,
                    remote_path,
                    local_path,
                    content,
                } => data(&audit::observe(
                    self.sftp_put(
                        &profile,
                        &remote_path,
                        local_path.as_deref(),
                        content.as_deref(),
                    )
                    .await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::SftpMount { profile } => {
                    let (_, preferences) = audit::observe(
                        self.get_profile_preferences(&profile),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let mountpoint = PathBuf::from(preferences.sftp.mountpoint.trim());
                    audit::observe(
                        self.sftp_mount(
                            &profile,
                            &mountpoint,
                            preferences.sftp.read_only,
                            !preferences.sftp.multithreaded,
                            &preferences.sftp.sshfs_options.join(","),
                        )
                        .await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::SftpMountInfo {
                        profile,
                        mountpoint: mountpoint.display().to_string(),
                        remote_path: ".".into(),
                        read_only: preferences.sftp.read_only,
                    })
                }
                Command::SftpUnmount { profile } => {
                    let (_, preferences) = audit::observe(
                        self.get_profile_preferences(&profile),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let mountpoint = PathBuf::from(preferences.sftp.mountpoint.trim());
                    self.sftp_unmount(&profile, &mountpoint)
                        .await
                        .map(Reply::text)
                }
                Command::AddTunnel { profile, rule } => data(&audit::observe(
                    self.add_tunnel(&profile, &rule).await,
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::RemoveTunnel { profile, tunnel_id } => self
                    .remove_tunnel(&profile, &tunnel_id)
                    .await
                    .map(Reply::text),
                Command::SetTunnelRunning {
                    profile,
                    tunnel_id,
                    running,
                } => self
                    .set_forward_by_id(&profile, &tunnel_id, running)
                    .await
                    .map(|()| Reply::none()),
                Command::ApplySavedTunnels { profile } => self
                    .sync_forwards(&profile)
                    .await
                    .map(|()| Reply::text("saved tunnels applied")),
                Command::GenerateKey {
                    name,
                    algorithm,
                    comment,
                    passphrase,
                } => {
                    let kind = match algorithm {
                        KeyAlgorithm::Ed25519 => keyring::KeyType::Ed25519,
                        KeyAlgorithm::Rsa2048 => keyring::KeyType::Rsa2048,
                        KeyAlgorithm::Rsa3072 => keyring::KeyType::Rsa3072,
                        KeyAlgorithm::Rsa4096 => keyring::KeyType::Rsa4096,
                        KeyAlgorithm::EcdsaP256 => keyring::KeyType::EcdsaP256,
                    };
                    let comment = comment.unwrap_or_else(|| name.clone());
                    
                    let secret = passphrase.as_ref().map(|p| p.expose());
                    let entry = audit::observe(
                        tokio::task::block_in_place(|| {
                            self.generate_key_with_passphrase(kind, &name, &comment, secret)
                        }),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&key_info(entry))
                }
                Command::ImportKey {
                    name,
                    format,
                    private_key,
                    passphrase,
                } => {
                    let entry = audit::observe(
                        self.import_key(
                            &name,
                            format,
                            private_key.expose(),
                            passphrase.as_ref().map(|p| p.expose()),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&key_info(entry))
                }
                Command::UnlockKey { id, passphrase } => {
                    audit::observe(
                        self.unlock_key(&id, passphrase.expose()),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("key {id} unlocked")))
                }
                Command::ChangeKeyPassphrase {
                    id,
                    current_passphrase,
                    new_passphrase,
                } => {
                    audit::observe(
                        self.change_key_passphrase(
                            &id,
                            current_passphrase.as_ref().map(|p| p.expose()),
                            new_passphrase.as_ref().map(|p| p.expose()),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("key {id} passphrase updated")))
                }
                Command::RenameKey { id, name } => data(&key_info(audit::observe(
                    self.rename_key(&id, &name),
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?)),
                Command::DeleteKey { id } => {
                    audit::observe(
                        self.delete_key(&id),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("key {id} deleted")))
                }
                Command::ExportPublicKey { id, format } => {
                    let format = match format {
                        PublicKeyFormat::OpenSsh => keyring::PublicFormat::OpenSsh,
                        PublicKeyFormat::Rfc4716 => keyring::PublicFormat::Rfc4716,
                        PublicKeyFormat::Pem => keyring::PublicFormat::Pem,
                    };
                    data(&api::TextExport {
                        text: audit::observe(
                            self.export_public(&id, format),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?,
                    })
                }
                Command::ExportPrivateKey {
                    id,
                    path,
                    format,
                    passphrase,
                } => {
                    let path = PathBuf::from(path);
                    audit::observe(
                        self.export_private(&id, &path, format, passphrase.expose()),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "encrypted {:?} private key written to {}",
                        format,
                        path.display()
                    )))
                }
                Command::ListKnownHosts => match self.manage_host_keys(KnownHostsOperation::List) {
                    Ok(KnownHostsOutput::Listed {
                        entries,
                        unsupported_lines,
                    }) => data(&api::KnownHostsInfo {
                        entries: entries.into_iter().map(known_host_info).collect(),
                        unsupported_lines,
                    }),
                    other => audit::observe(
                        Err(unexpected_host_keys(other)),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    ),
                },
                Command::ImportKnownHosts { text } => {
                    match self.manage_host_keys(KnownHostsOperation::Import { text }) {
                        Ok(KnownHostsOutput::Imported(r)) => data(&api::KnownHostsImportInfo {
                            added: r.added,
                            duplicates: r.duplicates,
                        }),
                        other => audit::observe(
                            Err(unexpected_host_keys(other)),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                    }
                }
                Command::RemoveKnownHost { id } => {
                    let label = format!("{} {}", id.host_pattern, id.fingerprint);
                    match self.manage_host_keys(KnownHostsOperation::Remove {
                        id: known_host_id(id),
                    }) {
                        Ok(KnownHostsOutput::Removed { removed: true }) => {
                            Ok(Reply::text(format!("removed {label}")))
                        }
                        Ok(KnownHostsOutput::Removed { removed: false }) => audit::observe(
                            Err(format!("no trusted key {label}")),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        other => audit::observe(
                            Err(unexpected_host_keys(other)),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                    }
                }
                Command::ExportKnownHosts { ids } => {
                    match self.manage_host_keys(KnownHostsOperation::Export {
                        ids: ids.into_iter().map(known_host_id).collect(),
                    }) {
                        Ok(KnownHostsOutput::Exported { text }) => data(&api::TextExport { text }),
                        other => audit::observe(
                            Err(unexpected_host_keys(other)),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                    }
                }
                Command::ImportProfileBundle { path } => data(&api::ProfileBundleImportInfo {
                    imported: audit::observe(
                        self.import_profile_bundle(Path::new(&path)),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?,
                }),
                Command::ExportProfileBundle { path } => {
                    audit::observe(
                        self.export_profile_bundle(Path::new(&path)),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("profiles exported to {path}")))
                }
                Command::ExportProfileFile {
                    name,
                    path,
                    password,
                } => {
                    let report = audit::observe(
                        self.export_profile_file(&name, Path::new(&path), password.expose()),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "profile {} saved to {path} ({})",
                        report.profile,
                        describe_export(&report)
                    )))
                }
                Command::InspectProfileFile { path, password } => {
                    data(&profile_file_info(&audit::observe(
                        Self::inspect_profile_file(Path::new(&path), password.expose()),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?))
                }
                Command::ImportProfileFile {
                    path,
                    password,
                    name,
                } => {
                    let report = audit::observe(
                        self.import_profile_file(
                            Path::new(&path),
                            password.expose(),
                            name.as_deref(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "profile {} imported from {path}",
                        report.profile
                    )))
                }
                Command::SessionLog { session } => data(&audit::observe(
                    self.session_log(session),
                    "gui",
                    "dispatch_command",
                    file!(),
                    line!(),
                )?),
                Command::ListChallenges => data(&self.challenge_infos()),
                Command::AnswerHostKey {
                    challenge,
                    sha256,
                    decision,
                } => {
                    let answer = match decision {
                        brossh_control::HostKeyDecision::AcceptAndSave => {
                            ssh_transport::HostKeyAnswer::AcceptAndSave
                        }
                        brossh_control::HostKeyDecision::AcceptOnce => {
                            ssh_transport::HostKeyAnswer::AcceptOnce
                        }
                    };
                    audit::observe(
                        audit::observe(
                            self.answer_challenge(
                                challenge,
                                Answer::HostKey { sha256, answer },
                                answering_client().as_deref(),
                            )
                            .map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("challenge {challenge} answered")))
                }
                Command::DeclineChallenge { challenge } => {
                    let open = self.challenges().into_iter().find(|c| c.id == challenge);
                    let answer = match open.map(|c| c.kind) {
                        Some(ChallengeKind::HostKey { facts, .. }) => Answer::HostKey {
                            sha256: facts.sha256,
                            answer: ssh_transport::HostKeyAnswer::Cancel,
                        },
                        Some(ChallengeKind::Auth(_)) => {
                            Answer::Auth(ssh_transport::AuthAnswer::Cancel)
                        }
                        
                        None => Answer::Auth(ssh_transport::AuthAnswer::Cancel),
                    };
                    audit::observe(
                        audit::observe(
                            self.answer_challenge(challenge, answer, answering_client().as_deref())
                                .map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("challenge {challenge} declined")))
                }
                Command::DedupeProfiles { dry_run } => {
                    let groups = audit::observe(
                        self.dedupe_profiles(dry_run),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let summary = groups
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
                        .join("\n");
                    Ok(Reply {
                        detail: Some(summary),
                        data: Some(audit::observe(
                            audit::observe(
                                serde_json::to_value(groups).map_err(|e| e.to_string()),
                                "gui",
                                "dispatch_command",
                                file!(),
                                line!(),
                            ),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?),
                    })
                }
                Command::CreateProfile { profile, password } => {
                    let profile = audit::observe(
                        audit::observe(
                            profile.into_profile().map_err(str::to_string),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let record = audit::observe(
                        self.write_profile(profile, password.as_ref().map(|p| p.expose()), None),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&self.profile_info(&record, &self.keys()))
                }
                Command::UpdateProfile {
                    name,
                    revision,
                    profile,
                    password,
                } => {
                    let profile = audit::observe(
                        audit::observe(
                            profile.into_profile().map_err(str::to_string),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let record = audit::observe(
                        self.write_profile(
                            profile,
                            password.as_ref().map(|p| p.expose()),
                            Some((&name, revision)),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&self.profile_info(&record, &self.keys()))
                }
                Command::DeleteProfile { name, revision } => {
                    audit::observe(
                        self.delete_profile_at(&name, revision),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("profile {name} deleted")))
                }
                Command::GetProfilePreferences { name } => {
                    let (revision, preferences) = audit::observe(
                        self.with_vault(|v| {
                            audit::observe(
                                v.get_profile_preferences(&name).map_err(|e| e.to_string()),
                                "gui",
                                "dispatch_command",
                                file!(),
                                line!(),
                            )
                        }),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::ProfilePreferencesInfo {
                        revision,
                        preferences,
                    })
                }
                Command::GetProfileAttempt { name } => {
                    let attempt = audit::observe(
                        self.with_vault(|vault| {
                            let profile = audit::observe(
                                audit::observe(
                                    vault.get_profile_record(&name).map_err(|e| e.to_string()),
                                    "gui",
                                    "dispatch_command",
                                    file!(),
                                    line!(),
                                ),
                                "gui",
                                "dispatch_command",
                                file!(),
                                line!(),
                            )?;
                            audit::observe(
                                vault
                                    .get_profile_attempt(&profile.id)
                                    .map_err(|e| e.to_string()),
                                "gui",
                                "dispatch_command",
                                file!(),
                                line!(),
                            )
                        }),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::ProfileAttemptInfo { attempt })
                }
                Command::UpdateProfilePreferences {
                    name,
                    revision,
                    preferences,
                } => {
                    let revision = audit::observe(
                        self.save_profile_preferences(&name, revision, &preferences),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::ProfilePreferencesInfo {
                        revision,
                        preferences,
                    })
                }
                Command::SetFtpPassword { name, password } => {
                    let is_set = password.is_some();
                    audit::observe(
                        self.set_ftp_password(
                            &name,
                            password.as_ref().map_or("", |secret| secret.expose()),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(if is_set {
                        "FTP password stored"
                    } else {
                        "FTP password cleared"
                    }))
                }
                Command::SetSudoPassword { name, password } => {
                    let is_set = password.is_some();
                    audit::observe(
                        self.set_sudo_password(
                            &name,
                            password.as_ref().map_or("", |secret| secret.expose()),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(if is_set {
                        "sudo password stored"
                    } else {
                        "sudo password cleared"
                    }))
                }
                Command::ClearProfilePassword { name } => {
                    audit::observe(
                        self.forget_password(&name),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "stored password cleared for profile {name}"
                    )))
                }
                Command::AcceptChangedHostKey {
                    profile,
                    presented_sha256,
                } => {
                    let (live, replaced) = audit::observe(
                        self.accept_changed_host_key(&profile, &presented_sha256)
                            .await,
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let session = audit::observe(
                        self.session_infos()
                            .into_iter()
                            .find(|s| s.id == live.id)
                            .ok_or_else(|| "connected session disappeared".to_string()),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::ChangedHostKeyInfo {
                        session,
                        replaced: replaced.into_iter().map(known_host_info).collect(),
                    })
                }
                Command::GetAppSettings => {
                    let settings = audit::observe(
                        audit::observe(
                            serde_json::to_value(self.app_settings()).map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::AppSettingsInfo {
                        settings,
                        proxy_configured: !audit::observe(
                            self.proxy_password(),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?
                        .is_empty(),
                    })
                }
                Command::UpdateAppSettings { settings } => {
                    audit::observe(
                        reject_secret_settings_fields(&settings),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let settings: crate::settings::Settings = audit::observe(
                        audit::observe(
                            serde_json::from_value(settings)
                                .map_err(|e| format!("invalid app settings: {e}")),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let settings = audit::observe(
                        self.update_app_settings(settings),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::AppSettingsInfo {
                        settings: audit::observe(
                            audit::observe(
                                serde_json::to_value(settings).map_err(|e| e.to_string()),
                                "gui",
                                "dispatch_command",
                                file!(),
                                line!(),
                            ),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?,
                        proxy_configured: !audit::observe(
                            self.proxy_password(),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?
                        .is_empty(),
                    })
                }
                Command::GetProxySettings => data(&api::ProxySettingsInfo {
                    settings: audit::observe(
                        audit::observe(
                            serde_json::to_value(self.proxy_settings()).map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?,
                    configured: !audit::observe(
                        self.proxy_password(),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?
                    .is_empty(),
                }),
                Command::UpdateProxySettings { settings } => {
                    audit::observe(
                        reject_secret_settings_fields(&settings),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let proxy: crate::settings::ProxySettings = audit::observe(
                        audit::observe(
                            serde_json::from_value(settings)
                                .map_err(|e| format!("invalid proxy settings: {e}")),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    let mut app = self.app_settings();
                    app.proxy = proxy;
                    let app = audit::observe(
                        self.update_app_settings(app),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&api::ProxySettingsInfo {
                        settings: audit::observe(
                            audit::observe(
                                serde_json::to_value(app.proxy).map_err(|e| e.to_string()),
                                "gui",
                                "dispatch_command",
                                file!(),
                                line!(),
                            ),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?,
                        configured: !audit::observe(
                            self.proxy_password(),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )?
                        .is_empty(),
                    })
                }
                Command::SetProxyPasswordFromProfile { profile } => {
                    audit::observe(
                        self.set_proxy_password_from_profile(&profile),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(
                        "global proxy password copied from vault profile",
                    ))
                }
                Command::ClearProxyPassword => {
                    audit::observe(
                        self.set_proxy_password(""),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text("global proxy password cleared"))
                }
                Command::SetProfileProxyPasswordFromProfile { profile } => {
                    audit::observe(
                        self.set_profile_proxy_password_from_profile(&profile),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "profile proxy password copied from {profile}"
                    )))
                }
                Command::ClearProfileProxyPassword { profile } => {
                    audit::observe(
                        self.clear_profile_proxy_password(&profile),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!(
                        "profile proxy password cleared for {profile}"
                    )))
                }
                Command::ListTransfers => data(
                    &self
                        .transfers
                        .jobs()
                        .iter()
                        .map(transfer_info)
                        .collect::<Vec<_>>(),
                ),
                Command::EnqueueTransfer {
                    session,
                    direction,
                    local_path,
                    remote_path,
                    if_exists,
                    paused,
                } => {
                    if self.session(session).is_none_or(|s| s.session.is_closed()) {
                        return audit::observe(
                            Err(format!("no live session {session}")),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        );
                    }
                    if local_path.trim().is_empty() || remote_path.trim().is_empty() {
                        return audit::observe(
                            Err("local_path and remote_path are required".into()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        );
                    }
                    let direction = match direction {
                        brossh_control::TransferDirection::Upload => {
                            crate::transfers::Direction::Upload
                        }
                        brossh_control::TransferDirection::Download => {
                            crate::transfers::Direction::Download
                        }
                    };
                    let if_exists = match if_exists.unwrap_or(brossh_control::IfExistsPolicy::Ask) {
                        brossh_control::IfExistsPolicy::Ask => crate::transfers::IfExists::Ask,
                        brossh_control::IfExistsPolicy::Overwrite => {
                            crate::transfers::IfExists::Overwrite
                        }
                        brossh_control::IfExistsPolicy::Fail => crate::transfers::IfExists::Fail,
                    };
                    let id = self.transfers.enqueue(
                        session,
                        direction,
                        PathBuf::from(local_path),
                        remote_path,
                        if_exists,
                        paused,
                    );
                    if let Some(identity) = brossh_control::events::request_identity() {
                        if !identity.origin.is_gui() {
                            self.transfers.tag_origin(id, identity.origin.to_string());
                        }
                    }
                    let job = audit::observe(
                        self.transfers
                            .jobs()
                            .into_iter()
                            .find(|j| j.id == id)
                            .ok_or("transfer vanished"),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    data(&transfer_info(&job))
                }
                Command::PauseTransfer { id } => {
                    audit::observe(
                        audit::observe(
                            self.transfers.pause(id).map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("transfer {id} paused")))
                }
                Command::StartTransfer { id } => {
                    audit::observe(
                        audit::observe(
                            self.transfers.start(id).map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("transfer {id} started")))
                }
                Command::RemoveTransfer { id } => {
                    audit::observe(
                        audit::observe(
                            self.transfers.remove(id).map_err(|e| e.to_string()),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "dispatch_command",
                        file!(),
                        line!(),
                    )?;
                    Ok(Reply::text(format!("transfer {id} removed")))
                }
                Command::CancelLogin { attempt } => {
                    if self.cancel_attempt(attempt) {
                        Ok(Reply::text(format!("login {attempt} aborted")))
                    } else {
                        audit::observe(
                            Err(format!("no login {attempt} in progress")),
                            "gui",
                            "dispatch_command",
                            file!(),
                            line!(),
                        )
                    }
                }
            },
            "gui",
            "dispatch_command",
            file!(),
            line!(),
        )
    }
}




fn known_host_id(id: api::KnownHostId) -> KnownHostId {
    KnownHostId {
        host_pattern: id.host_pattern,
        fingerprint: id.fingerprint,
    }
}

fn known_host_info(e: KnownHostEntry) -> api::KnownHostInfo {
    api::KnownHostInfo {
        id: api::KnownHostId {
            host_pattern: e.id.host_pattern,
            fingerprint: e.id.fingerprint,
        },
        host: e.host,
        port: e.port,
        algorithm: e.algorithm,
        bits: e.bits,
        sha256: e.sha256,
        md5: e.md5,
        bubblebabble: e.bubblebabble,
    }
}

fn unexpected_host_keys(r: ssh_transport::Result<KnownHostsOutput>) -> String {
    match audit::observe(r, "connection", "unexpected_host_keys", file!(), line!()) {
        Err(e) => e.to_string(),
        Ok(_) => "unexpected known-hosts response".into(),
    }
}

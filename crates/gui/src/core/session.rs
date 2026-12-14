use super::*;


pub struct TelnetSession {
    pub client: telnet_client::TelnetClient,
}

impl TelnetSession {
    pub async fn connect(host: &str, port: u16) -> std::io::Result<Self> {
        Ok(Self { client: telnet_client::TelnetClient::connect(host, port).await? })
    }
}


pub struct MoshSession {
    pub id: u64,
    pub profile: String,
    pub client: mosh::MoshClient,
}

pub struct LiveSession {
    pub(super) closing: AtomicBool,
    pub id: u64,
    pub profile: Profile,


    pub profile_id: Option<String>,
    pub session: SshSession,

    pub socket_peer_address: String,
    pub connected_at: SystemTime,
    pub forwards: Mutex<Vec<LiveForward>>,

    pub desktop: Mutex<Vec<RemoteDesktop>>,

    pub mounts: Mutex<Vec<crate::mounts::Mount>>,

    pub working_copies: Mutex<Vec<crate::remote_edit::WorkingCopy>>,
    pub transcript: Arc<Mutex<Transcript>>,

    pub proxy_listener: Mutex<Option<proxy_bridge::ProxyForwardHandle>>,
    pub proxy_error: Mutex<Option<String>>,

    pub(super) holds: AtomicUsize,
}



pub struct SessionHold(pub(super) Arc<LiveSession>);

impl Drop for SessionHold {
    fn drop(&mut self) {
        self.0.holds.fetch_sub(1, Ordering::AcqRel);
    }
}


pub(super) const IDLE_TICK: std::time::Duration = std::time::Duration::from_millis(500);

impl LiveSession {
    pub fn label(&self) -> String {
        format!(
            "{}@{}:{}",
            self.profile.user, self.profile.host, self.profile.port
        )
    }
}


pub struct RemoteDesktop {
    pub id: String,
    pub computer: String,
    pub local_port: u16,
    pub forward: ForwardHandle,
    pub client: Option<std::process::Child>,

    pub rdp_file: Option<PathBuf>,
    pub native: Option<NativeRdpParams>,
    pub vnc: Option<NativeVncParams>,
}

pub struct NativeRdpParams {
    pub username: String,
    pub password: String,
    pub width: u16,
    pub height: u16,
}

pub struct NativeVncParams {
    pub password: String,
    pub width: u16,
    pub height: u16,
}


impl Core {
    pub fn hold_session(&self, id: u64) -> Option<SessionHold> {
        let live = audit::observe(
            self.session(id),
            "connection",
            "hold_session",
            file!(),
            line!(),
        )?;
        live.holds.fetch_add(1, Ordering::AcqRel);
        Some(SessionHold(live))
    }



    pub(super) fn session_busy(&self, live: &LiveSession) -> bool {
        live.holds.load(Ordering::Acquire) > 0
            || lock(&live.forwards)
                .iter()
                .any(|f| matches!(&f.state, ForwardState::Running(h) if h.active_connections() > 0))
            || self.transfers.jobs().iter().any(|j| {
                j.session_id == live.id
                    && matches!(
                        j.state,
                        crate::transfers::JobState::Queued
                            | crate::transfers::JobState::Running
                            | crate::transfers::JobState::Paused
                    )
            })
            || !lock(&live.desktop).is_empty()
    }




    pub(super) fn watch_idle(&self, live: Arc<LiveSession>) {
        let weak = lock(&self.self_ref).clone();
        self.rt.spawn(async move {
            let mut had_activity = false;
            loop {
                tokio::time::sleep(IDLE_TICK).await;
                if live.session.is_closed() || live.closing.load(Ordering::Acquire) {
                    return;
                }
                let Some(core) = weak.upgrade() else { return };
                if core.session_busy(&live) {
                    had_activity = true;
                    continue;
                }
                if !had_activity {
                    continue;
                }
                had_activity = false;
                let name = live.profile.name.clone();
                let enabled = core
                    .get_profile_preferences(&name)
                    .is_ok_and(|(_, p)| p.options.logout_when_idle);
                if enabled {
                    core.info(format!("{name}: connection activity is over; logging out"));
                    if let Err(e) = audit::observe(
                        core.close_session(live.id).await,
                        "gui",
                        "watch_idle",
                        file!(),
                        line!(),
                    ) {
                        core.error(format!("{name}: logout when idle failed: {e}"));
                    }
                    return;
                }
            }
        });
    }

    pub(super) fn watch(&self, live: Arc<LiveSession>) {
        let lifecycle = self.lifecycle.clone();
        let ui = self.ui.clone();
        let ctx = lock(&self.ctx).clone();
        let core_ref = lock(&self.self_ref).clone();
        self.rt.spawn(async move {
            let reason = live.session.wait_lost().await;


            let mounts: Vec<_> = lock(&live.mounts).drain(..).collect();
            for m in mounts {
                crate::mounts::drop_mount(m).await;
            }


            lock(&live.working_copies).clear();
            if !live.closing.load(Ordering::Acquire) {
                for f in lock(&live.forwards).iter() {
                    if matches!(&f.state, ForwardState::Running(_)) {
                        let _ = lifecycle.publish(
                            LifecycleKind::TunnelStopped,
                            Some(live.id),
                            Some(live.profile.name.clone()),
                        );
                    }
                }
                for _ in lock(&live.desktop).iter() {
                    let _ = lifecycle.publish(
                        LifecycleKind::TunnelStopped,
                        Some(live.id),
                        Some(live.profile.name.clone()),
                    );
                }
                let _ = lifecycle.publish(
                    LifecycleKind::ConnectionDropped,
                    Some(live.id),
                    Some(live.profile.name.clone()),
                );
                let _ = ui.send(UiEvent::Notice {
                    text: format!("{}: connection lost: {reason}", live.profile.name),
                    error: true,
                });
                let _ = ui.send(UiEvent::DesktopNotification {
                    title: "Session dropped".into(),
                    body: format!("{}: {reason}", live.profile.name),
                    level: NotificationLevel::Error,
                    reconnecting: false,
                });
            }
            if let Some(ctx) = ctx {
                ctx.request_repaint();
            }
            if live.closing.load(Ordering::Acquire) {
                return;
            }
            let Some(core) = core_ref.upgrade() else {
                return;
            };
            core.release_sleep_inhibitor(live.id);
            core.stop_ftp_bridge(&live.profile.name);
            let Ok((_, preferences)) = core.get_profile_preferences(&live.profile.name) else {
                core.stop_local_command(live.id, false).await;
                return;
            };
            core.stop_local_command(live.id, preferences.options.terminate_on_disconnect)
                .await;
            if !preferences.options.reconnect {
                return;
            }
            let _ = ui.send(UiEvent::DesktopNotification {
                title: "Reconnection started".into(),
                body: format!("{}: retrying after connection loss", live.profile.name),
                level: NotificationLevel::Warning,
                reconnecting: true,
            });
            let delay = std::time::Duration::from_secs(u64::from(
                preferences.options.reconnect_timeout_secs,
            ));
            tokio::time::sleep(delay).await;
            if live.closing.load(Ordering::Acquire) {
                return;
            }
            loop {
                if live.closing.load(Ordering::Acquire) {
                    return;
                }
                let options = match audit::observe(
                    core.get_profile_preferences(&live.profile.name),
                    "gui",
                    "watch",
                    file!(),
                    line!(),
                ) {
                    Ok((_, p)) => p.options,
                    Err(error) => {
                        core.notify(UiEvent::DesktopNotification {
                            title: "Reconnection stopped".into(),
                            body: format!("{}: {error}", live.profile.name),
                            level: NotificationLevel::Error,
                            reconnecting: true,
                        });
                        return;
                    }
                };
                if !options.reconnect {
                    core.notify(UiEvent::DesktopNotification {
                        title: "Reconnection stopped".into(),
                        body: format!("{}: automatic reconnection was disabled", live.profile.name),
                        level: NotificationLevel::Warning,
                        reconnecting: true,
                    });
                    return;
                }
                match audit::observe(
                    core.login_with_local_command(
                        &live.profile.name,
                        None,
                        options.reexecute_local_command,
                        true,
                    )
                    .await,
                    "gui",
                    "watch",
                    file!(),
                    line!(),
                ) {
                    Ok(reconnected) => {
                        core.info(format!("Reconnected {}.", reconnected.label()));
                        break;
                    }
                    Err(error) => {
                        log::warn!(
                            "{}: reconnect failed: {error}; retrying in {}s",
                            live.profile.name,
                            options.reconnect_timeout_secs
                        );
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        });
    }

    pub(super) async fn stop_all(live: &LiveSession) {
        let forwards: Vec<_> = lock(&live.forwards)
            .iter_mut()
            .map(|f| std::mem::replace(&mut f.state, ForwardState::Stopped))
            .collect();
        for f in forwards {
            if let ForwardState::Running(h) = f {
                let _ = h.stop().await;
            }
        }
        let mounts: Vec<_> = lock(&live.mounts).drain(..).collect();
        for m in mounts {
            if let Err(e) = audit::observe(
                crate::mounts::unmount(m).await,
                "gui",
                "stop_all",
                file!(),
                line!(),
            ) {
                log::warn!("unmount on logout: {e}");
            }
        }
        let copies: Vec<_> = lock(&live.working_copies).drain(..).collect();
        for kept in crate::remote_edit::close_all(&live.session, copies).await {
            log::warn!("edited copy not uploaded, kept at {}", kept.display());
        }
        let desk: Vec<_> = lock(&live.desktop).drain(..).collect();
        for d in desk {
            let _ = d.forward.stop().await;
            if let Some(f) = d.rdp_file {
                let _ = std::fs::remove_file(f);
            }
        }
    }


    pub async fn close_session(&self, id: u64) -> Result<(), String> {
        let live = {
            let mut s = lock(&self.sessions);
            let pos = audit::observe(
                s.iter().position(|l| l.id == id).ok_or("no such session"),
                "connection",
                "close_session",
                file!(),
                line!(),
            )?;
            let live = s.remove(pos);
            live.closing.store(true, Ordering::Release);
            self.publish(LifecycleKind::SessionClosed, Some(&live));
            live
        };
        let terminate = self
            .get_profile_preferences(&live.profile.name)
            .is_ok_and(|(_, preferences)| preferences.options.terminate_on_disconnect);
        self.forget_agent_session(id);
        self.stop_local_command(id, terminate).await;
        self.release_sleep_inhibitor(id);
        for f in lock(&live.forwards).iter() {
            if matches!(&f.state, ForwardState::Running(_)) && !live.session.is_closed() {
                self.publish(LifecycleKind::TunnelStopped, Some(&live));
            }
            self.publish(LifecycleKind::TunnelRemoved, Some(&live));
        }
        for _ in lock(&live.desktop).iter() {
            if !live.session.is_closed() {
                self.publish(LifecycleKind::TunnelStopped, Some(&live));
            }
            self.publish(LifecycleKind::TunnelRemoved, Some(&live));
        }
        self.stop_ftp_bridge(&live.profile.name);
        self.stop_proxy_listener(&live).await;
        Self::stop_all(&live).await;
        self.transfers.drop_session(id);
        self.notify(UiEvent::SessionLoggedOut { session_id: id });
        audit::observe(
            audit::observe(
                live.session.disconnect().await.map_err(|e| e.to_string()),
                "connection",
                "close_session",
                file!(),
                line!(),
            ),
            "connection",
            "close_session",
            file!(),
            line!(),
        )
    }


    pub async fn logout(&self, name: &str) -> Result<usize, String> {
        let ids: Vec<u64> = lock(&self.sessions)
            .iter()
            .filter(|s| s.profile.name == name)
            .map(|s| s.id)
            .collect();
        if ids.is_empty() {
            return audit::observe(
                Err(format!("profile '{name}' has no open session")),
                "gui",
                "logout",
                file!(),
                line!(),
            );
        }
        for id in &ids {
            audit::observe(
                self.close_session(*id).await,
                "gui",
                "logout",
                file!(),
                line!(),
            )?;
        }
        audit::observe(Ok(ids.len()), "gui", "logout", file!(), line!())
    }

    pub async fn disconnect_all(&self) {
        let ids: Vec<u64> = lock(&self.sessions).iter().map(|s| s.id).collect();
        for id in ids {
            let _ = self.close_session(id).await;
        }
    }


}

impl Core {
    pub fn sessions(&self) -> Vec<Arc<LiveSession>> {
        lock(&self.sessions).clone()
    }

    pub fn session(&self, id: u64) -> Option<Arc<LiveSession>> {
        lock(&self.sessions).iter().find(|s| s.id == id).cloned()
    }




    pub(super) fn live_for(&self, profile: &str) -> Option<Arc<LiveSession>> {
        lock(&self.sessions)
            .iter()
            .find(|s| s.profile.name == profile && !s.session.is_closed())
            .cloned()
    }

}

impl Core {
    pub fn mosh_sessions(&self) -> Vec<Arc<MoshSession>> {
        lock(&self.mosh_sessions).clone()
    }

    pub fn close_mosh(&self, id: u64) {
        lock(&self.mosh_sessions).retain(|m| {
            if m.id == id {
                m.client.shutdown();
            }
            m.id != id
        });
    }

    pub fn command_history(&self, session_id: u64) -> Option<CommandHistory> {
        let profile_id = audit::observe(
            audit::observe(
                self.session(session_id),
                "gui",
                "command_history",
                file!(),
                line!(),
            )?
            .profile_id
            .clone(),
            "gui",
            "command_history",
            file!(),
            line!(),
        )?;
        Some(CommandHistory {
            store: self.command_history.clone(),
            epoch: lock(&self.command_history).epoch,
            profile_id,
        })
    }

    pub fn register_terminal(&self, handle: crate::terminal::TerminalHandle) {
        lock(&self.terminals).push(handle);
    }

    pub fn broadcast_terminal_input(&self, source: &str, bytes: &[u8]) {
        for terminal in lock(&self.terminals).iter() {
            if terminal.id != source && !terminal.closed.load(Ordering::Acquire) {
                let _ = terminal.input.send(crate::terminal::TermInput::Bytes(bytes.to_vec()));
            }
        }
    }

    pub fn unregister_terminal(&self, id: &str) {
        lock(&self.terminals).retain(|t| t.id != id);
    }

    pub fn terminal_infos(&self) -> Vec<api::TerminalChannelInfo> {
        lock(&self.terminals)
            .iter()
            .map(|t| {
                let (columns, rows) = *lock(&t.size);
                api::TerminalChannelInfo {
                    id: t.id.clone(),
                    session_id: t.session_id,
                    profile: t.profile.clone(),
                    title: lock(&t.title).clone(),
                    columns,
                    rows,
                    closed: t.closed.load(Ordering::Acquire),
                }
            })
            .collect()
    }



    pub fn terminal_input(
        &self,
        id: &str,
        input: crate::terminal::TermInput,
    ) -> Result<(), String> {
        let terminals = lock(&self.terminals);
        let t = audit::observe(
            terminals
                .iter()
                .find(|t| t.id == id)
                .ok_or_else(|| format!("no terminal {id}")),
            "terminal",
            "terminal_input",
            file!(),
            line!(),
        )?;
        if t.closed.load(Ordering::Acquire) {
            return audit::observe(
                Err(format!("terminal {id} is closed")),
                "terminal",
                "terminal_input",
                file!(),
                line!(),
            );
        }
        audit::observe(
            audit::observe(
                t.input
                    .send(input)
                    .map_err(|_| format!("terminal {id} is closed")),
                "terminal",
                "terminal_input",
                file!(),
                line!(),
            ),
            "terminal",
            "terminal_input",
            file!(),
            line!(),
        )
    }

    pub fn remote_desktop_infos(&self) -> Vec<api::RemoteDesktopInfo> {
        let mut out = Vec::new();
        for live in lock(&self.sessions).iter() {
            for d in lock(&live.desktop).iter_mut() {
                let client_running = d
                    .client
                    .as_mut()
                    .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
                out.push(api::RemoteDesktopInfo {
                    id: d.id.clone(),
                    session_id: live.id,
                    profile: live.profile.name.clone(),
                    computer: d.computer.clone(),
                    local_port: d.local_port,
                    process_id: d.client.as_ref().map(|c| c.id()),
                    running: !live.session.is_closed() && (d.client.is_none() || client_running),
                });
            }
        }
        out
    }


    pub async fn close_remote_desktop(&self, id: &str) -> Result<String, String> {
        let found = lock(&self.sessions).iter().find_map(|live| {
            let mut desk = lock(&live.desktop);
            let pos = audit::observe(
                desk.iter().position(|d| d.id == id),
                "gui",
                "close_remote_desktop",
                file!(),
                line!(),
            )?;
            Some((live.clone(), desk.remove(pos)))
        });
        let (live, mut d) = audit::observe(
            found.ok_or_else(|| format!("no remote desktop {id}")),
            "gui",
            "close_remote_desktop",
            file!(),
            line!(),
        )?;
        if let Some(c) = d.client.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = d.forward.stop().await;
        if let Some(f) = d.rdp_file.take() {
            let _ = std::fs::remove_file(f);
        }
        self.publish(LifecycleKind::TunnelStopped, Some(&live));
        self.publish(LifecycleKind::TunnelRemoved, Some(&live));
        audit::observe(
            Ok(format!("remote desktop {id} closed")),
            "gui",
            "close_remote_desktop",
            file!(),
            line!(),
        )
    }



    pub fn session_infos(&self) -> Vec<api::SessionInfo> {
        self.sessions()
            .iter()
            .map(|s| api::SessionInfo {
                id: s.id,
                profile: s.profile.name.clone(),
                endpoint: s.label(),
                socket_peer_address: s.socket_peer_address.clone(),
                connected_at: now_secs(s.connected_at),
                alive: !s.session.is_closed(),
                lost_reason: s.session.lost_reason(),
                tunnels: lock(&s.forwards).len(),
            })
            .collect()
    }

    pub fn session_log(&self, id: u64) -> Result<api::SessionLog, String> {
        let s = audit::observe(
            self.session(id).ok_or_else(|| format!("no session {id}")),
            "connection",
            "session_log",
            file!(),
            line!(),
        )?;
        let t = lock(&s.transcript);
        audit::observe(
            Ok(api::SessionLog {
                session_id: id,
                text: t.text().to_string(),
                truncated: t.truncated(),
            }),
            "connection",
            "session_log",
            file!(),
            line!(),
        )
    }
}

impl Core {
    pub async fn remote_desktop(&self, name: &str) -> Result<String, String> {
        let live = audit::observe(
            self.login(name, None).await,
            "gui",
            "remote_desktop",
            file!(),
            line!(),
        )?;
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "remote_desktop",
            file!(),
            line!(),
        )?;
        if let Some(existing) = lock(&live.desktop).first() {
            return Ok(format!("Remote Desktop {} is already open", existing.id));
        }
        audit::observe(
            self.open_remote_desktop_for_live(&live, &preferences.rdp)
                .await,
            "gui",
            "remote_desktop",
            file!(),
            line!(),
        )
    }

    pub async fn remote_desktop_native(&self, name: &str) -> Result<String, String> {
        let live = audit::observe(
            self.login(name, None).await,
            "gui",
            "remote_desktop_native",
            file!(),
            line!(),
        )?;
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "remote_desktop_native",
            file!(),
            line!(),
        )?;
        if let Some(existing) = lock(&live.desktop).first() {
            return Ok(format!("Remote Desktop {} is already open", existing.id));
        }
        audit::observe(
            self.open_remote_desktop_native_for_live(&live, &preferences.rdp)
                .await,
            "gui",
            "remote_desktop_native",
            file!(),
            line!(),
        )
    }

    async fn open_remote_desktop_native_for_live(
        &self,
        live: &Arc<LiveSession>,
        rdp: &vault_core::RdpPreferences,
    ) -> Result<String, String> {
        let name = &live.profile.name;
        let target = parse_rdp_endpoint(&rdp.computer)?;
        let fwd = start_local(
            live.session.clone(),
            HostPort {
                host: "127.0.0.1".into(),
                port: 0,
            },
            target.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let port = fwd.local_addr().map(|a| a.port()).unwrap_or(0);
        let desktop_id = format!("rdp-{}", NEXT_DESKTOP.fetch_add(1, Ordering::Relaxed));

        let username = if rdp.use_profile_auth {
            live.profile.user.clone()
        } else {
            rdp.username.clone()
        };
        let password = self
            .rdp_password_for(name, rdp)
            .map(|z| z.to_string())
            .unwrap_or_default();
        let width = rdp.width.unwrap_or(1280);
        let height = rdp.height.unwrap_or(800);

        lock(&live.desktop).push(RemoteDesktop {
            id: desktop_id.clone(),
            computer: rdp.computer.trim().to_string(),
            local_port: port,
            forward: fwd,
            client: None,
            rdp_file: None,
            native: Some(NativeRdpParams {
                username,
                password,
                width,
                height,
            }),
            vnc: None,
        });
        self.publish(LifecycleKind::TunnelAdded, Some(live));
        self.publish(LifecycleKind::TunnelStarted, Some(live));
        self.notify(UiEvent::OpenRemoteDesktop { session_id: live.id });

        Ok(format!(
            "Native RDP opened via tunnel 127.0.0.1:{port} -> {}:{}",
            target.host, target.port
        ))
    }

    pub(super) async fn open_remote_desktop_for_live(
        &self,
        live: &Arc<LiveSession>,
        rdp: &vault_core::RdpPreferences,
    ) -> Result<String, String> {
        let name = &live.profile.name;
        let target = audit::observe(
            parse_rdp_endpoint(&rdp.computer),
            "gui",
            "open_remote_desktop_for_live",
            file!(),
            line!(),
        )?;
        let fwd = audit::observe(
            audit::observe(
                start_local(
                    live.session.clone(),
                    HostPort {
                        host: "127.0.0.1".into(),
                        port: 0,
                    },
                    target.clone(),
                )
                .await
                .map_err(|e| e.to_string()),
                "gui",
                "open_remote_desktop_for_live",
                file!(),
                line!(),
            ),
            "gui",
            "open_remote_desktop_for_live",
            file!(),
            line!(),
        )?;
        let port = fwd.local_addr().map(|a| a.port()).unwrap_or(0);
        let desktop_id = format!("rdp-{}", NEXT_DESKTOP.fetch_add(1, Ordering::Relaxed));
        lock(&live.desktop).push(RemoteDesktop {
            id: desktop_id.clone(),
            computer: rdp.computer.trim().to_string(),
            local_port: port,
            forward: fwd,
            client: None,
            rdp_file: None,
            native: None,
            vnc: None,
        });
        self.publish(LifecycleKind::TunnelAdded, Some(live));
        self.publish(LifecycleKind::TunnelStarted, Some(live));
        let Some((client, path)) = RDP_CLIENTS
            .iter()
            .find_map(|c| find_in_path(c).map(|p| (*c, p)))
        else {
            return Ok(format!(
                "RDP tunnel open at 127.0.0.1:{port} -> {}:{}; no RDP client found in PATH \
                 (tried {}), connect one to that address",
                target.host,
                target.port,
                RDP_CLIENTS.join(", ")
            ));
        };



        let password = if client == "remmina" {
            None
        } else {
            self.rdp_password_for(name, rdp)
        };



        let mut rdp = rdp.clone();
        let custom = audit::observe(
            custom_rdp_lines(&rdp.custom_settings),
            "gui",
            "open_remote_desktop_for_live",
            file!(),
            line!(),
        )?;
        if !custom.is_empty() && client != "remmina" {
            let base = if rdp.profile_path.trim().is_empty() {
                String::new()
            } else {
                audit::observe(
                    audit::observe(
                        std::fs::read_to_string(rdp.profile_path.trim())
                            .map_err(|e| format!("{}: {e}", rdp.profile_path.trim())),
                        "gui",
                        "open_remote_desktop_for_live",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "open_remote_desktop_for_live",
                    file!(),
                    line!(),
                )?
            };
            let file = std::env::temp_dir()
                .join(format!("brossh-{}-{desktop_id}.rdp", std::process::id()));
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = audit::observe(
                    audit::observe(
                        std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&file)
                            .map_err(|e| format!("{}: {e}", file.display())),
                        "gui",
                        "open_remote_desktop_for_live",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "open_remote_desktop_for_live",
                    file!(),
                    line!(),
                )?;
                let mut text = base.trim_end().to_string();
                if !text.is_empty() {
                    text.push_str("\r\n");
                }
                text.push_str(&custom.join("\r\n"));
                text.push_str("\r\n");
                audit::observe(
                    audit::observe(
                        f.write_all(text.as_bytes())
                            .map_err(|e| format!("{}: {e}", file.display())),
                        "gui",
                        "open_remote_desktop_for_live",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "open_remote_desktop_for_live",
                    file!(),
                    line!(),
                )?;
            }
            rdp.profile_path = file.display().to_string();
            if let Some(d) = lock(&live.desktop).iter_mut().find(|d| d.id == desktop_id) {
                d.rdp_file = Some(file);
            }
        }
        let mut args = rdp_command_for_preferences(client, port, &rdp, &live.profile.user);
        if password.is_some() {
            args.push("/from-stdin".into());
        }
        let mut child = audit::observe(
            audit::observe(
                std::process::Command::new(&path)
                    .args(args)
                    .stdin(if password.is_some() {
                        std::process::Stdio::piped()
                    } else {
                        std::process::Stdio::null()
                    })
                    .spawn()
                    .map_err(|e| {
                        format!(
                            "tunnel open at 127.0.0.1:{port}, but starting {client} failed: {e}"
                        )
                    }),
                "gui",
                "open_remote_desktop_for_live",
                file!(),
                line!(),
            ),
            "gui",
            "open_remote_desktop_for_live",
            file!(),
            line!(),
        )?;
        if let (Some(pw), Some(mut stdin)) = (password, child.stdin.take()) {
            use std::io::Write;
            let _ = stdin
                .write_all(pw.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"));
        }
        if let Some(d) = lock(&live.desktop).iter_mut().find(|d| d.id == desktop_id) {
            d.client = Some(child);
        }
        audit::observe(
            Ok(format!(
                "RDP tunnel 127.0.0.1:{port} -> {}:{}, {client} started",
                target.host, target.port,
            )),
            "gui",
            "open_remote_desktop_for_live",
            file!(),
            line!(),
        )
    }



    pub async fn open_discovered_ssh_profile(
        &self,
        name: &str,
        host: &str,
        sftp: bool,
    ) -> Result<(), String> {


        let live = self.login_with_expected_host(name, None, true, false, Some(host)).await?;
        self.notify(if sftp {
            UiEvent::OpenSftp { session_id: live.id }
        } else {
            UiEvent::OpenTerminal { session_id: live.id }
        });
        Ok(())
    }

    pub async fn open_profile_window(&self, name: &str, kind: WindowKind) -> Result<(), String> {
        match kind {
            WindowKind::Rdp => audit::observe(
                self.open_rdp(name).await, "gui", "open_profile_window", file!(), line!(),
            ),
            WindowKind::Vnc => audit::observe(
                self.open_vnc(name).await, "gui", "open_profile_window", file!(), line!(),
            ),
            WindowKind::Mosh => {
                let session = audit::observe(
                    self.open_mosh(name).await, "gui", "open_profile_window", file!(), line!(),
                )?;
                self.notify(UiEvent::OpenMosh {
                    session_id: session.id,
                });
                audit::observe(Ok(()), "gui", "open_profile_window", file!(), line!())
            }
            WindowKind::Telnet => {
                let (host, port) = audit::observe(
                    self.telnet_target(name), "gui", "open_profile_window", file!(), line!(),
                )?;
                self.notify(UiEvent::OpenTelnet { host, port });
                Ok(())
            }
            WindowKind::Smb => {
                let event = audit::observe(
                    self.smb_target(name).await, "gui", "open_profile_window", file!(), line!(),
                )?;
                self.notify(event);
                Ok(())
            }
            WindowKind::Serial => {
                let (_, preferences) = audit::observe(
                    self.get_profile_preferences(name), "gui", "open_profile_window", file!(), line!(),
                )?;
                self.notify(UiEvent::OpenSerial {
                    path: preferences.serial.path.trim().to_owned(),
                    config: preferences.serial.config,
                });
                Ok(())
            }
            WindowKind::Terminal | WindowKind::Sftp | WindowKind::System => {
                let live = match self.live_for(name) {
                    Some(live) => live,
                    None => audit::observe(
                        self.login(name, None).await, "gui", "open_profile_window", file!(), line!(),
                    )?,
                };
                self.notify(match kind {
                    WindowKind::Terminal => UiEvent::OpenTerminal { session_id: live.id },
                    WindowKind::Sftp => UiEvent::OpenSftp { session_id: live.id },
                    WindowKind::System => UiEvent::OpenSystem { session_id: live.id },
                    _ => unreachable!(),
                });
                audit::observe(Ok(()), "gui", "open_profile_window", file!(), line!())
            }
        }
    }


    pub fn open_discovered_desktop(&self, name: &str, host: &str, rdp: bool) -> Result<(), String> {
        let profile = self.profile(name)?;
        let (_, preferences) = self.get_profile_preferences(name)?;
        if rdp {
            let settings = &preferences.rdp;
            let username = if settings.use_profile_auth || settings.username.is_empty() {
                profile.user
            } else {
                settings.username.clone()
            };
            let password = self.rdp_password_for(name, settings).map(|v| v.to_string()).unwrap_or_default();
            self.notify(UiEvent::OpenRdp {
                host: host.to_owned(), port: 3389, username, password,
                width: settings.width.unwrap_or(1280), height: settings.height.unwrap_or(800),
            });
        } else {
            let password = self.vnc_password_for(name, &preferences.vnc).map(|v| v.to_string()).unwrap_or_default();
            self.notify(UiEvent::OpenVnc { host: host.to_owned(), port: 5900, password });
        }
        Ok(())
    }

    pub async fn smb_target(&self, name: &str) -> Result<UiEvent, String> {
        let profile = self.profile(name)?;
        let (_, preferences) = self.get_profile_preferences(name)?;
        let smb = &preferences.smb;
        let computer = if smb.computer.trim().is_empty() { profile.host.trim() } else { smb.computer.trim() };
        let host = resolve_ipv4(computer).await?;
        let (username, password, workgroup) = self.smb_credentials(name)?;
        let share = smb.share.trim().trim_matches('/').to_owned();
        Ok(if share.is_empty() {
            UiEvent::OpenSmbDiscovery { address: host.to_string(), username, password, workgroup }
        } else {
            UiEvent::OpenSmbShare { host, share, username, password, workgroup }
        })
    }

    pub fn smb_credentials(&self, name: &str) -> Result<(String, zeroize::Zeroizing<String>, String), String> {
        let profile = self.profile(name)?;
        let (_, preferences) = self.get_profile_preferences(name)?;
        let smb = &preferences.smb;
        let username = if smb.use_profile_auth || smb.username.is_empty() {
            profile.user
        } else {
            smb.username.clone()
        };
        let password = self.smb_password_for(name, smb).unwrap_or_default();
        Ok((username, password, smb.workgroup.trim().to_owned()))
    }

    pub fn telnet_target(&self, name: &str) -> Result<(String, u16), String> {
        let profile = self.profile(name)?;
        let (_, preferences) = self.get_profile_preferences(name)?;
        parse_telnet_endpoint(&preferences.telnet.computer, &profile.host)
    }

    pub async fn open_vnc(&self, name: &str) -> Result<(), String> {
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "open_vnc",
            file!(),
            line!(),
        )?;
        let target = parse_vnc_endpoint(&preferences.vnc.computer)?;
        let password = self
            .vnc_password_for(name, &preferences.vnc)
            .map(|z| z.to_string())
            .unwrap_or_default();
        self.notify(UiEvent::OpenVnc {
            host: target.host,
            port: target.port,
            password,
        });
        Ok(())
    }

    pub async fn open_rdp(&self, name: &str) -> Result<(), String> {
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "open_rdp",
            file!(),
            line!(),
        )?;
        let target = parse_rdp_endpoint(&preferences.rdp.computer)?;
        let fallback_user = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.get_profile_record(name).map_err(vault_error),
                    "gui",
                    "open_rdp",
                    file!(),
                    line!(),
                )
            }),
            "gui",
            "open_rdp",
            file!(),
            line!(),
        )?
        .profile
        .user;
        let username = if preferences.rdp.use_profile_auth || preferences.rdp.username.is_empty() {
            fallback_user
        } else {
            preferences.rdp.username.clone()
        };
        let password = self
            .rdp_password_for(name, &preferences.rdp)
            .map(|z| z.to_string())
            .unwrap_or_default();
        let width = preferences.rdp.width.unwrap_or(1280);
        let height = preferences.rdp.height.unwrap_or(800);
        self.notify(UiEvent::OpenRdp {
            host: target.host,
            port: target.port,
            username,
            password,
            width,
            height,
        });
        Ok(())
    }

    pub async fn open_mosh(&self, name: &str) -> Result<Arc<MoshSession>, String> {
        let live = audit::observe(self.login(name, None).await, "gui", "open_mosh", file!(), line!())?;
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "open_mosh",
            file!(),
            line!(),
        )?;
        let prefs = &preferences.mosh;
        let mut endpoint = audit::observe(
            mosh::bootstrap(
                &live.session,
                &prefs.server_command,
                prefs.udp_port.as_deref(),
                &live.profile.host,
            )
            .await,
            "gui",
            "open_mosh",
            file!(),
            line!(),
        )?;
        if !prefs.ip.trim().is_empty() {
            endpoint.host = prefs.ip.trim().to_string();
        }
        let term = &live.profile.terminal;
        let (cols, rows) = if term.columns > 0 && term.rows > 0 {
            (term.columns, term.rows)
        } else {
            (80, 24)
        };
        let ctx = lock(&self.ctx).clone();
        let client = mosh::MoshClient::connect(endpoint, cols, rows, move || {
            if let Some(ctx) = &ctx {
                ctx.request_repaint();
            }
        })?;
        let mosh = Arc::new(MoshSession {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            profile: name.to_string(),
            client,
        });
        lock(&self.mosh_sessions).push(mosh.clone());
        let target = format!("{}:{}", mosh.client.endpoint.host, mosh.client.endpoint.port);
        self.info(format!("Mosh: mosh-server for {name} listening on udp {target}."));
        let weak = lock(&self.self_ref).clone();
        let watched = mosh.clone();
        self.rt.spawn(async move {
            for _ in 0..100 {
                if watched.client.heard_from_server() || watched.client.is_closed() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            let Some(core) = weak.upgrade() else { return };
            if watched.client.heard_from_server() {
                core.info(format!("Mosh: session {} to {target} is synchronized.", watched.id));
            } else {
                core.error(format!("Mosh: no UDP reply from {target} (firewall or NAT?)."));
            }
        });
        Ok(mosh)
    }

    pub async fn vnc_native(&self, name: &str) -> Result<String, String> {
        let live = audit::observe(
            self.login(name, None).await,
            "gui",
            "vnc_native",
            file!(),
            line!(),
        )?;
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "vnc_native",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.open_vnc_native_for_live(&live, &preferences.vnc)
                .await,
            "gui",
            "vnc_native",
            file!(),
            line!(),
        )
    }

    async fn open_vnc_native_for_live(
        &self,
        live: &Arc<LiveSession>,
        vnc: &vault_core::VncPreferences,
    ) -> Result<String, String> {
        let name = &live.profile.name;
        let target = parse_vnc_endpoint(&vnc.computer)?;
        let fwd = start_local(
            live.session.clone(),
            HostPort {
                host: "127.0.0.1".into(),
                port: 0,
            },
            target.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let port = fwd.local_addr().map(|a| a.port()).unwrap_or(0);
        let desktop_id = format!("vnc-{}", NEXT_DESKTOP.fetch_add(1, Ordering::Relaxed));
        let password = self
            .vnc_password_for(name, vnc)
            .map(|z| z.to_string())
            .unwrap_or_default();
        let width = vnc.width.unwrap_or(1280);
        let height = vnc.height.unwrap_or(800);

        lock(&live.desktop).push(RemoteDesktop {
            id: desktop_id.clone(),
            computer: vnc.computer.trim().to_string(),
            local_port: port,
            forward: fwd,
            client: None,
            rdp_file: None,
            native: None,
            vnc: Some(NativeVncParams {
                password,
                width,
                height,
            }),
        });
        self.publish(LifecycleKind::TunnelAdded, Some(live));
        self.publish(LifecycleKind::TunnelStarted, Some(live));
        self.notify(UiEvent::OpenVncTunnel {
            session_id: live.id,
        });

        Ok(format!(
            "Native VNC opened via tunnel 127.0.0.1:{port} -> {}:{}",
            target.host, target.port
        ))
    }






    pub async fn sftp_mount(
        &self,
        profile: &str,
        mountpoint: &Path,
        read_only: bool,
        single_threaded: bool,
        options: &str,
    ) -> Result<String, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_mount",
            file!(),
            line!(),
        )?;
        audit::observe(
            validate_mount_options(options),
            "sftp",
            "sftp_mount",
            file!(),
            line!(),
        )?;
        if lock(&live.mounts)
            .iter()
            .any(|m| m.mountpoint == mountpoint)
        {
            return audit::observe(
                Err(format!("{} is already mounted", mountpoint.display())),
                "sftp",
                "sftp_mount",
                file!(),
                line!(),
            );
        }
        let m = audit::observe(
            crate::mounts::mount(
                &live.session,
                profile,
                mountpoint,
                read_only,
                single_threaded,
                options,
            )
            .await,
            "sftp",
            "sftp_mount",
            file!(),
            line!(),
        )?;
        lock(&live.mounts).push(m);
        audit::observe(
            Ok(format!(
                "{profile} mounted at {}{}",
                mountpoint.display(),
                if read_only { " (read-only)" } else { "" }
            )),
            "sftp",
            "sftp_mount",
            file!(),
            line!(),
        )
    }

    pub async fn sftp_unmount(&self, profile: &str, mountpoint: &Path) -> Result<String, String> {
        let live = audit::observe(
            self.live_for(profile)
                .ok_or_else(|| format!("profile '{profile}' has no open session")),
            "sftp",
            "sftp_unmount",
            file!(),
            line!(),
        )?;
        let m = {
            let mut mounts = lock(&live.mounts);
            let pos = audit::observe(
                mounts
                    .iter()
                    .position(|m| m.mountpoint == mountpoint)
                    .ok_or_else(|| format!("{} is not mounted by {profile}", mountpoint.display())),
                "sftp",
                "sftp_unmount",
                file!(),
                line!(),
            )?;
            mounts.remove(pos)
        };
        audit::observe(
            crate::mounts::unmount(m).await,
            "sftp",
            "sftp_unmount",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(format!("{} unmounted", mountpoint.display())),
            "sftp",
            "sftp_unmount",
            file!(),
            line!(),
        )
    }


    pub fn mount_list(&self) -> Vec<(u64, String, PathBuf, bool, bool)> {
        let mut out = Vec::new();
        for live in self.sessions() {
            for m in lock(&live.mounts).iter() {
                out.push((
                    live.id,
                    live.profile.name.clone(),
                    m.mountpoint.clone(),
                    m.read_only,
                    crate::mounts::is_mounted(&m.mountpoint),
                ));
            }
        }
        out
    }




    pub async fn run_command(
        &self,
        profile: &str,
        command: &str,
        timeout_secs: Option<u64>,
    ) -> Result<api::CommandOutput, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "gui",
            "run_command",
            file!(),
            line!(),
        )?;
        let secs = timeout_secs.unwrap_or(60).clamp(1, 3600);
        let agent = brossh_control::events::request_identity().is_some_and(|actor| !actor.origin.is_gui());
        if agent && self.interactive.load(Ordering::Acquire) {
            return self.run_agent_command(&live, command, secs, None).await;
        }
        let out = audit::observe(
            audit::observe(
                audit::observe(
                    audit::observe(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(secs),
                            live.session.exec(command),
                        )
                        .await
                        .map_err(|_| format!("'{command}' did not finish within {secs} s")),
                        "gui",
                        "run_command",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "run_command",
                    file!(),
                    line!(),
                )?
                .map_err(|e| e.to_string()),
                "gui",
                "run_command",
                file!(),
                line!(),
            ),
            "gui",
            "run_command",
            file!(),
            line!(),
        )?;
        {
            let mut t = lock(&live.transcript);
            t.push(format!("$ {command}\n").as_bytes());
            t.push(&out.stdout);
            t.push(&out.stderr);
        }
        let (stdout, t1) = lossy_limited(&out.stdout);
        let (stderr, t2) = lossy_limited(&out.stderr);
        audit::observe(
            Ok(api::CommandOutput {
                exit_status: out.exit_status,
                exit_signal: out.exit_signal,
                stdout,
                stderr,
                truncated: t1 || t2,
            }),
            "gui",
            "run_command",
            file!(),
            line!(),
        )
    }




}

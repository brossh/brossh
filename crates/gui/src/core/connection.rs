use super::*;

pub(super) async fn knock_ports(host: &str, prefs: &vault_core::PortKnockPreferences, timeout: Duration) {
    if !prefs.enabled {
        return;
    }
    let sequence = async {
        let mut first = true;
        for item in prefs.ports.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
            let port = match item.parse::<u16>() {
                Ok(port) if port != 0 => port,
                _ => {
                    log::warn!("invalid port knock port: {item}");
                    continue;
                }
            };
            if !first {
                tokio::time::sleep(Duration::from_millis(u64::from(prefs.wait_ms))).await;
            }
            first = false;
            match tokio::time::timeout(
                Duration::from_secs(1),
                tokio::net::TcpStream::connect((host, port)),
            ).await {
                Ok(Ok(stream)) => drop(stream),
                Ok(Err(error)) => log::debug!("port knock {host}:{port} failed: {error}"),
                Err(_) => log::debug!("port knock {host}:{port} timed out"),
            }
        }
    };
    if tokio::time::timeout(timeout, sequence).await.is_err() {
        log::debug!("port knock sequence for {host} timed out");
    }
}


struct ResolvedLogin {
    profile: Profile,
    options: ConnectOptions,
    creds: ssh_transport::Credentials,
    preferences: vault_core::ProfilePreferences,
    profile_id: Option<String>,
    policy: Option<HostKeyPolicy>,
    run_local_command: bool,
    reconnecting: bool,
    ask_unknown_host_key: bool,
}

impl Core {
    pub async fn login(
        &self,
        name: &str,
        policy: Option<HostKeyPolicy>,
    ) -> Result<Arc<LiveSession>, String> {
        if let Err(e) = audit::observe(
            self.wake_and_unlock(name).await,
            "gui",
            "login",
            file!(),
            line!(),
        ) {

            self.info(format!("Wake/unlock skipped for {name}: {e}"));
        }
        audit::observe(
            self.login_with_local_command(name, policy, true, false)
                .await,
            "gui",
            "login",
            file!(),
            line!(),
        )
    }

    pub(super) async fn login_with_local_command(
        &self,
        name: &str,
        policy: Option<HostKeyPolicy>,
        run_local_command: bool,
        reconnecting: bool,
    ) -> Result<Arc<LiveSession>, String> {
        self.login_with_expected_host(name, policy, run_local_command, reconnecting, None).await
    }

    pub(super) async fn login_with_expected_host(
        &self,
        name: &str,
        policy: Option<HostKeyPolicy>,
        run_local_command: bool,
        reconnecting: bool,
        expected_host: Option<&str>,
    ) -> Result<Arc<LiveSession>, String> {
        if let Some(s) = self.live_for(name) {
            ensure_discovered_host(&s.profile.host, expected_host)?;
            return Ok(s);
        }
        let (profile, options, creds, preferences, profile_id) = audit::observe(
            self.with_vault(|v| {
                let (options, creds) = audit::observe(
                    audit::observe(
                        ssh_transport::resolve(&*v, name).map_err(|e| e.to_string()),
                        "gui",
                        "login_with_local_command",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "login_with_local_command",
                    file!(),
                    line!(),
                )?;
                let profile = audit::observe(
                    audit::observe(
                        v.get_profile(name).map_err(|e| e.to_string()),
                        "gui",
                        "login_with_local_command",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "login_with_local_command",
                    file!(),
                    line!(),
                )?;

                ensure_discovered_host(&profile.host, expected_host)?;
                ensure_discovered_host(&options.host, expected_host)?;
                let (_, preferences) = audit::observe(
                    audit::observe(
                        v.get_profile_preferences(name).map_err(|e| e.to_string()),
                        "gui",
                        "login_with_local_command",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "login_with_local_command",
                    file!(),
                    line!(),
                )?;
                let profile_id = v.get_profile_record(name).ok().map(|r| r.id);
                Ok((profile, options, creds, preferences, profile_id))
            }),
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )?;
        self.login_resolved(ResolvedLogin {
            profile, options, creds, preferences, profile_id, policy,
            run_local_command, reconnecting, ask_unknown_host_key: false,
        }).await
    }

    pub async fn login_ephemeral(
        &self,
        host: &str,
        port: u16,
        user: &str,
    ) -> Result<Arc<LiveSession>, String> {
        if !self.interactive.load(Ordering::SeqCst) {
            return Err("Network Scanner connections require interactive host-key verification".into());
        }
        let serial = self.next_id.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0);
        let profile = Profile {
            name: format!("discovery-{nanos:x}-{serial:x}"),
            host: host.trim().to_owned(),
            port,
            user: user.trim().to_owned(),
            auth_method: AuthMethod::Password,
            secret_id: None,
            certificate: None,
            forwarding: Vec::new(),
            terminal: Default::default(),
        };
        validate_profile(&profile)?;
        let options = ConnectOptions::from_profile(&profile);
        let creds = ssh_transport::Credentials::Interactive { keyboard_interactive: false };
        self.login_resolved(ResolvedLogin {
            profile, options, creds, preferences: Default::default(), profile_id: None,
            policy: None, run_local_command: false, reconnecting: false, ask_unknown_host_key: true,
        }).await
    }

    async fn login_resolved(&self, login: ResolvedLogin) -> Result<Arc<LiveSession>, String> {
        let ResolvedLogin {
            profile, mut options, mut creds, preferences, profile_id, policy,
            run_local_command, reconnecting, ask_unknown_host_key,
        } = login;
        let name = profile.name.as_str();
        if preferences.login.kbdi_fallback {
            if let ssh_transport::Credentials::Password(pw) = &creds {
                creds = ssh_transport::Credentials::PasswordKbdi(pw.clone());
            }
        }
        if let (
            Some(id),
            ssh_transport::Credentials::PublicKey {
                private_key,
                passphrase,
            },
        ) = (profile.secret_id.as_deref(), &mut creds)
        {
            if audit::observe(
                audit::observe(
                    keyring::Key::openssh_is_encrypted(private_key).map_err(|e| e.to_string()),
                    "gui",
                    "login_with_local_command",
                    file!(),
                    line!(),
                ),
                "gui",
                "login_with_local_command",
                file!(),
                line!(),
            )? {
                let cached = audit::observe(
                    lock(&self.key_passphrases)
                        .get(id)
                        .cloned()
                        .ok_or_else(|| format!("client key {id} is locked; unlock it first")),
                    "gui",
                    "login_with_local_command",
                    file!(),
                    line!(),
                )?;
                *passphrase = Some(cached);
            }
        }
        options.algorithms = audit::observe(
            configured_algorithms(&preferences.ssh),
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )?;
        options.sftp_subsystem = preferences.sftp.subsystem.trim().to_string();
        options.sftp_versions = audit::observe(
            ssh_transport::sftp_v6::parse_versions(&preferences.sftp.protocol_version),
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )?;
        options.sftp_pipeline_kb = Some(u32::from(preferences.sftp.pipeline_kb));
        options.dh_gex_min_bits = Some(u32::from(preferences.ssh.dh_gex_min_bits));
        if let Some(secs) = preferences.ssh.keep_alive_seconds {
            options.keepalive = Some(Duration::from_secs(u64::from(secs)));
        }
        if let Some(secs) = preferences.ssh.connect_timeout_seconds {
            options.timeout = Duration::from_secs(u64::from(secs));
        }
        options.prefer_ipv6 = preferences.options.ipv6;
        options.bind_address = audit::observe(
            connect_interface(&preferences.options.connect_interface),
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )?;
        options.obfuscation = match preferences.login.obfuscation_kind {
            vault_core::ObfuscationKind::Obfs4 => {
                ssh_transport::obfuscation::Transport::Obfs4
            }
            vault_core::ObfuscationKind::Legacy => {
                ssh_transport::obfuscation::Transport::Legacy(
                    preferences.login.obfuscation_keyword.clone(),
                )
            }
            vault_core::ObfuscationKind::None => {

                if preferences.login.obfuscation_enabled {
                    ssh_transport::obfuscation::Transport::Legacy(
                        preferences.login.obfuscation_keyword.clone(),
                    )
                } else {
                    ssh_transport::obfuscation::Transport::None
                }
            }
        };
        let attempt = self.challenges.new_attempt();
        let prompt = HostKeyPrompt::new(self.challenges.clone(), attempt, name);
        let interactive = self.interactive.load(Ordering::SeqCst);
        if ask_unknown_host_key {
            options.host_key_policy = HostKeyPolicy::Ask(prompt.clone());
        } else {
            #[cfg(test)]
            let policy = policy.or_else(|| {
                self.test_trust_unknown_hosts.load(Ordering::SeqCst).then_some(HostKeyPolicy::TrustOnFirstUse)
            });
            match policy {
                Some(p) => options.host_key_policy = p,
                None if !interactive => options.host_key_policy = HostKeyPolicy::Strict,
                None => options.host_key_policy = HostKeyPolicy::Ask(prompt.clone()),
            }
        }
        if interactive {
            options.auth_prompt = Some(prompt);
        }
        options.progress = Some(self.progress_to_log());
        options.proxy = audit::observe(
            self.proxy_for_connect(name, &preferences),
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )?;
        let jump = self.jump_host_for_connect(name, &preferences, &creds, &options)?;
        options.jump_host = jump;
        let token = CancellationToken::new();
        lock(&self.attempts).push((name.to_string(), attempt, token.clone()));
        let _attempt_done = AttemptGuard {
            core: self,
            attempt,
        };
        tokio::select! {
            _ = knock_ports(&options.host, &preferences.port_knock, options.timeout) => {},
            _ = token.cancelled() => {
                self.record_profile_attempt(profile_id.as_deref(), vault_core::ProfileAttemptOutcome::Cancelled);
                return Err("Login aborted.".into());
            },
        }
        let connect = SshSession::connect(options.clone(), &creds, self.known_hosts.clone());
        let result = tokio::select! {
            r = connect => r,
            _ = token.cancelled() => {
                self.record_profile_attempt(profile_id.as_deref(), vault_core::ProfileAttemptOutcome::Cancelled);
                return Err("Login aborted.".into());
            },
        };
        let session =
            match audit::observe(result, "gui", "login_with_local_command", file!(), line!()) {
                Ok(s) => {
                    self.record_profile_attempt(
                        profile_id.as_deref(),
                        vault_core::ProfileAttemptOutcome::Connected,
                    );
                    s
                }
                Err(e) => {
                    if let TransportError::HostKeyMismatch {
                        expected,
                        presented,
                        ..
                    } = &e
                    {
                        if ask_unknown_host_key {
                            self.notify(UiEvent::Notice {
                                text: format!("Host key changed for {}:{}. Known: {expected}; presented: {presented}. Verify the new fingerprint independently, then remove the old key in Host Keys and reconnect.", options.host, options.port),
                                error: true,
                            });
                        } else {
                            self.notify(UiEvent::HostKeyChanged {
                                profile: name.to_string(),
                                host: format!("{}:{}", options.host, options.port),
                                expected: expected.clone(),
                                presented: presented.clone(),
                            });
                        }
                    }
                    let outcome = match &e {
                        TransportError::AuthRejected { .. } => {
                            vault_core::ProfileAttemptOutcome::AuthenticationRejected
                        }
                        TransportError::HostKeyMismatch { .. }
                        | TransportError::HostKeyUnknown { .. }
                        | TransportError::HostKeyDeclined { .. } => {
                            vault_core::ProfileAttemptOutcome::HostKeyRejected
                        }
                        TransportError::AuthCancelled { .. } => {
                            vault_core::ProfileAttemptOutcome::Cancelled
                        }
                        _ => vault_core::ProfileAttemptOutcome::TransportFailed,
                    };
                    self.record_profile_attempt(profile_id.as_deref(), outcome);
                    return audit::observe(
                        Err(e.to_string()),
                        "gui",
                        "login_with_local_command",
                        file!(),
                        line!(),
                    );
                }
            };
        let identity = remote_edit_identity(profile_id.as_deref(), &profile);
        let recovered = audit::observe(
            crate::remote_edit::recover(
                &session,
                &self.paths.data_dir.join("sftp-edit"),
                &identity,
            )
            .await,
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )?;
        let live = Arc::new(LiveSession {
            closing: AtomicBool::new(false),
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            profile: profile.clone(),
            profile_id,
            socket_peer_address: session.socket_peer().to_string(),
            session,
            connected_at: SystemTime::now(),
            forwards: Mutex::new(Vec::new()),
            desktop: Mutex::new(Vec::new()),
            mounts: Mutex::new(Vec::new()),
            working_copies: Mutex::new(recovered),
            transcript: Arc::new(Mutex::new(Transcript::default())),
            proxy_listener: Mutex::new(None),
            proxy_error: Mutex::new(None),
            holds: AtomicUsize::new(0),
        });
        self.notify(UiEvent::DesktopNotification {
            title: if reconnecting {
                "Reconnection succeeded"
            } else {
                "Session established"
            }
            .into(),
            body: live.label(),
            level: NotificationLevel::Information,
            reconnecting: false,
        });

        let rules = validate_rules(&profile.forwarding).unwrap_or_default();
        for rule in rules {
            let state = match audit::observe(
                start_rule(&live.session, &rule).await,
                "gui",
                "login_with_local_command",
                file!(),
                line!(),
            ) {
                Ok(h) => ForwardState::Running(h),
                Err(e) => ForwardState::StartFailed(e.to_string()),
            };
            lock(&live.forwards).push(LiveForward {
                id: next_tunnel_id(live.id),
                rule,
                state,
            });
        }
        {
            let mut sessions = lock(&self.sessions);
            sessions.push(live.clone());
            self.publish(LifecycleKind::SessionOpened, Some(&live));
            self.publish(LifecycleKind::ConnectionEstablished, Some(&live));
            for forward in lock(&live.forwards).iter() {
                self.publish(LifecycleKind::TunnelAdded, Some(&live));
                if matches!(&forward.state, ForwardState::Running(_)) {
                    self.publish(LifecycleKind::TunnelStarted, Some(&live));
                }
            }
        }


        if let Some(banner) = live.session.auth_banner().filter(|b| !b.trim().is_empty()) {
            self.info(format!("{name}: server banner: {}", banner.trim_end()));
            lock(&live.transcript).push(format!("{}\n", banner.trim_end()).as_bytes());
            if preferences.options.show_banner {
                self.notify(UiEvent::AuthBanner {
                    profile: name.to_string(),
                    text: banner,
                });
            }
        }
        self.watch(live.clone());
        self.watch_idle(live.clone());
        self.sync_sleep_inhibitors().await;
        if run_local_command {
            self.run_profile_local_command(&live, &preferences.options.local_command);
        }
        if preferences.services.ftp_bridge {
            if let Err(error) = audit::observe(
                self.start_ftp_bridge(name).await,
                "gui",
                "login_with_local_command",
                file!(),
                line!(),
            ) {
                self.error(format!("{name}: FTP bridge could not start: {error}"));
            }
        }
        if preferences.services.inbound_forwarding {
            if let Err(error) = audit::observe(
                self.start_proxy_listener(&live, &preferences.services)
                    .await,
                "gui",
                "login_with_local_command",
                file!(),
                line!(),
            ) {
                self.error(format!(
                    "{name}: SOCKS/HTTP listener could not start: {error}"
                ));
            }
        }

        let sftp = &preferences.sftp;
        if sftp.drive_mapping && !sftp.mountpoint.trim().is_empty() {
            let mountpoint = PathBuf::from(sftp.mountpoint.trim());
            let mounted = crate::mounts::mount(
                &live.session,
                name,
                &mountpoint,
                sftp.read_only,
                !sftp.multithreaded,
                &sftp.sshfs_options.join(","),
            )
            .await;
            match audit::observe(mounted, "gui", "login_with_local_command", file!(), line!()) {
                Ok(m) => {
                    lock(&live.mounts).push(m);
                    self.info(format!(
                        "{name}: remote folder mounted at {}",
                        mountpoint.display()
                    ));
                }
                Err(error) => self.error(format!(
                    "{name}: could not mount the remote folder: {error}"
                )),
            }
        }


        if preferences.options.open_terminal_on_login {
            self.notify(UiEvent::OpenTerminal {
                session_id: live.id,
            });
        }
        if preferences.options.open_sftp_on_login {
            self.notify(UiEvent::OpenSftp {
                session_id: live.id,
            });
        }
        if preferences.options.open_rdp_on_login {
            if let Err(error) = audit::observe(
                self.open_remote_desktop_for_live(&live, &preferences.rdp)
                    .await,
                "gui",
                "login_with_local_command",
                file!(),
                line!(),
            ) {
                self.error(format!("{name}: could not open Remote Desktop: {error}"));
            }
        }
        audit::observe(
            Ok(live),
            "gui",
            "login_with_local_command",
            file!(),
            line!(),
        )
    }

    pub(super) fn run_profile_local_command(&self, live: &LiveSession, command: &str) {
        match audit::observe(
            spawn_local_command(command),
            "profile",
            "run_profile_local_command",
            file!(),
            line!(),
        ) {
            Ok(Some(child)) => {
                lock(&self.local_commands).insert(live.id, child);
            }
            Ok(None) => {}
            Err(error) => self.error(format!(
                "{}: could not start local command: {error}",
                live.profile.name
            )),
        }
    }

    pub(super) async fn stop_local_command(&self, session_id: u64, terminate: bool) {
        let Some(mut child) = lock(&self.local_commands).remove(&session_id) else {
            return;
        };
        if terminate {
            #[cfg(unix)]
            if let Some(pid) = child.id() {
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid as i32),
                    nix::sys::signal::Signal::SIGTERM,
                );
            }
            #[cfg(not(unix))]
            if let Err(error) = audit::observe(
                child.start_kill(),
                "gui",
                "stop_local_command",
                file!(),
                line!(),
            ) {
                self.error(format!("could not terminate local command: {error}"));
            }
            if tokio::time::timeout(std::time::Duration::from_secs(2), child.wait())
                .await
                .is_err()
            {
                #[cfg(unix)]
                if let Some(pid) = child.id() {
                    let _ = nix::sys::signal::killpg(
                        nix::unistd::Pid::from_raw(pid as i32),
                        nix::sys::signal::Signal::SIGKILL,
                    );
                }
                #[cfg(not(unix))]
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        }
    }



}

impl Core {
    pub async fn accept_changed_host_key(
        &self,
        profile: &str,
        presented_sha256: &str,
    ) -> Result<
        (
            Arc<LiveSession>,
            Vec<ssh_transport::known_hosts::KnownHostEntry>,
        ),
        String,
    > {
        let p = audit::observe(
            self.profile(profile),
            "connection",
            "accept_changed_host_key",
            file!(),
            line!(),
        )?;
        let canonical = vault_core::canonical_host(&p.host);
        let listed =
            |core: &Core| -> Result<Vec<ssh_transport::known_hosts::KnownHostEntry>, String> {
                match audit::observe(
                    audit::observe(
                        core.manage_host_keys(KnownHostsOperation::List)
                            .map_err(|e| e.to_string()),
                        "connection",
                        "accept_changed_host_key",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "accept_changed_host_key",
                    file!(),
                    line!(),
                )? {
                    KnownHostsOutput::Listed { entries, .. } => Ok(entries
                        .into_iter()
                        .filter(|e| {
                            vault_core::canonical_host(&e.host) == canonical
                                && e.port.unwrap_or(22) == p.port
                        })
                        .collect()),
                    _ => audit::observe(
                        Err("unexpected known-hosts response".into()),
                        "connection",
                        "accept_changed_host_key",
                        file!(),
                        line!(),
                    ),
                }
            };
        let before = audit::observe(
            listed(self),
            "connection",
            "accept_changed_host_key",
            file!(),
            line!(),
        )?;
        let live = audit::observe(
            self.login(
                profile,
                Some(HostKeyPolicy::AcceptChanged {
                    fingerprint: format!(
                        "SHA256:{}",
                        presented_sha256.strip_prefix("SHA256:").unwrap_or(presented_sha256)
                    ),
                }),
            )
            .await,
            "connection",
            "accept_changed_host_key",
            file!(),
            line!(),
        )?;
        let after = audit::observe(
            listed(self),
            "connection",
            "accept_changed_host_key",
            file!(),
            line!(),
        )?;
        let replaced: Vec<_> = before
            .into_iter()
            .filter(|b| !after.iter().any(|a| a.id == b.id))
            .collect();
        for r in &replaced {
            self.info(format!(
                "{profile}: host key for {} replaced: {} {} -> {presented_sha256}",
                r.id.host_pattern, r.algorithm, r.id.fingerprint
            ));
        }
        audit::observe(
            Ok((live, replaced)),
            "connection",
            "accept_changed_host_key",
            file!(),
            line!(),
        )
    }





}

impl Core {
    pub fn manage_host_keys(
        &self,
        operation: ssh_transport::known_hosts::KnownHostsOperation,
    ) -> ssh_transport::Result<ssh_transport::known_hosts::KnownHostsOutput> {
        audit::observe(
            lock(&self.known_hosts).manage(operation),
            "connection",
            "manage_host_keys",
            file!(),
            line!(),
        )
    }




    pub fn challenges(&self) -> Vec<Challenge> {
        self.challenges.pending()
    }


    pub fn challenge_infos(&self) -> Vec<api::ChallengeInfo> {
        let now = SystemTime::now();
        self.challenges()
            .into_iter()
            .map(|c| {
                let age_secs = now
                    .duration_since(c.created)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let (kind, host_key, auth) = match c.kind {
                    ChallengeKind::HostKey { facts, question } => {
                        let (reason, known_sha256) = match question {
                            ssh_transport::HostKeyQuestion::Unknown => ("unknown", Vec::new()),
                            ssh_transport::HostKeyQuestion::Changed { known_sha256 } => {
                                ("changed", known_sha256)
                            }
                        };
                        let info = api::HostKeyQuestionInfo {
                            host: facts.host,
                            port: facts.port,
                            algorithm: facts.algorithm,
                            bits: facts.bits,
                            sha256: facts.sha256,
                            md5: facts.md5,
                            bubblebabble: facts.bubblebabble,
                            reason: reason.into(),
                            known_sha256,
                        };
                        ("host_key", Some(info), None)
                    }
                    ChallengeKind::Auth(q) => {
                        let info = match q {
                            ssh_transport::AuthQuestion::Password { user, retry, error } => {
                                api::AuthQuestionInfo {
                                    method: "password".into(),
                                    user: Some(user),
                                    retry,
                                    error,
                                    name: None,
                                    instruction: None,
                                    prompts: Vec::new(),
                                }
                            }
                            ssh_transport::AuthQuestion::KeyboardInteractive {
                                name,
                                instruction,
                                prompts,
                            } => api::AuthQuestionInfo {
                                method: "keyboard_interactive".into(),
                                user: None,
                                retry: false,
                                error: None,
                                name: Some(name),
                                instruction: Some(instruction),
                                prompts: prompts
                                    .into_iter()
                                    .map(|(text, echo)| api::PromptInfo { text, echo })
                                    .collect(),
                            },
                        };
                        ("auth", None, Some(info))
                    }
                };
                api::ChallengeInfo {
                    id: c.id,
                    attempt: c.attempt,
                    profile: c.profile,
                    client: c.client,
                    age_secs,
                    kind: kind.into(),
                    host_key,
                    auth,
                }
            })
            .collect()
    }



    pub fn challenge_registry(&self) -> &Arc<Challenges> {
        &self.challenges
    }


    pub fn answer_challenge(
        &self,
        id: u64,
        answer: Answer,
        by: Option<&str>,
    ) -> Result<(), AnswerError> {
        audit::observe(
            self.challenges.answer(id, answer, by),
            "gui",
            "answer_challenge",
            file!(),
            line!(),
        )
    }




    pub fn cancel_attempt(&self, attempt: u64) -> bool {
        let token = lock(&self.attempts)
            .iter()
            .find(|(_, a, _)| *a == attempt)
            .map(|(_, _, t)| t.clone());
        let asked = self.challenges.cancel_attempt(attempt);
        match token {
            Some(t) => {
                t.cancel();
                true
            }
            None => asked,
        }
    }


    pub fn attempt_for(&self, profile: &str) -> Option<u64> {
        lock(&self.attempts)
            .iter()
            .rev()
            .find(|(p, _, _)| p == profile)
            .map(|(_, a, _)| *a)
    }




    pub fn set_interactive(&self, on: bool) {
        self.interactive.store(on, Ordering::SeqCst);
    }


    fn progress_to_log(&self) -> Progress {
        let ui = self.ui.clone();
        let ctx = lock(&self.ctx).clone();
        Progress::new(move |event| {
            let _ = ui.send(UiEvent::Notice {
                text: event.to_string(),
                error: false,
            });
            if let Some(ctx) = &ctx {
                ctx.request_repaint();
            }
        })
    }

    pub fn connecting_count(&self) -> usize {
        lock(&self.attempts).len()
    }

    fn record_profile_attempt(
        &self,
        profile_id: Option<&str>,
        outcome: vault_core::ProfileAttemptOutcome,
    ) {
        let Some(profile_id) = profile_id else {
            return;
        };
        if let Err(error) = audit::observe(
            self.with_vault(|vault| {
                audit::observe(
                    vault
                        .record_profile_attempt(profile_id, outcome)
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                    "profile",
                    "record_profile_attempt",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "record_profile_attempt",
            file!(),
            line!(),
        ) {
            self.error(format!(
                "Could not save the connection result for this profile: {error}"
            ));
        } else {
            self.notify(UiEvent::Changed);
        }
    }


    fn proxy_for_connect(
        &self,
        profile: &str,
        preferences: &vault_core::ProfilePreferences,
    ) -> Result<Option<ssh_transport::Proxy>, String> {
        if let Some(settings) = &preferences.proxy {
            if !settings.enabled {
                return Ok(None);
            }
            return Ok(Some(ssh_transport::Proxy {
                kind: match settings.kind {
                    vault_core::ProfileProxyKind::Socks4 => ssh_transport::ProxyKind::Socks4,
                    vault_core::ProfileProxyKind::Socks5 => ssh_transport::ProxyKind::Socks5,
                    vault_core::ProfileProxyKind::HttpConnect => {
                        ssh_transport::ProxyKind::HttpConnect
                    }
                },
                host: settings.server.trim().to_string(),
                port: settings.port,
                username: settings.username.clone(),
                password: audit::observe(
                    self.profile_proxy_password(profile),
                    "connection",
                    "proxy_for_connect",
                    file!(),
                    line!(),
                )?,
                resolve_locally: settings.resolve_locally,
                bypass: settings.bypass.clone(),
            }));
        }
        let s = self.proxy_settings();
        if !s.use_proxy {
            return Ok(None);
        }
        audit::observe(
            Ok(Some(ssh_transport::Proxy {
                kind: s.kind,
                host: s.server.trim().to_string(),
                port: s.port,
                username: s.username,
                password: audit::observe(
                    self.proxy_password(),
                    "connection",
                    "proxy_for_connect",
                    file!(),
                    line!(),
                )?,
                resolve_locally: s.resolve_locally,
                bypass: s.bypass,
            })),
            "connection",
            "proxy_for_connect",
            file!(),
            line!(),
        )
    }

    pub(super) fn jump_host_for_connect(
        &self,
        _profile: &str,
        preferences: &vault_core::ProfilePreferences,
        creds: &ssh_transport::Credentials,
        base: &ssh_transport::ConnectOptions,
    ) -> Result<Option<Box<ssh_transport::JumpHost>>, String> {
        let (jump_host, jump_port, jump_user) = match &preferences.proxy {
            Some(settings) if !settings.jump_host.trim().is_empty() => (
                settings.jump_host.clone(),
                settings.jump_port,
                settings.jump_user.clone(),
            ),
            _ => {
                let s = self.proxy_settings();
                (s.jump_host.clone(), s.jump_port, s.jump_user.clone())
            }
        };
        if jump_host.trim().is_empty() {
            return Ok(None);
        }
        let mut jump_options = ssh_transport::ConnectOptions::new(
            jump_host.trim().to_string(),
            jump_port,
            if jump_user.trim().is_empty() {
                base.user.clone()
            } else {
                jump_user.trim().to_string()
            },
        );
        jump_options.timeout = base.timeout;
        jump_options.host_key_policy = base.host_key_policy.clone();
        jump_options.auth_prompt = base.auth_prompt.clone();
        jump_options.progress = base.progress.clone();
        jump_options.identity_files = base.identity_files.clone();
        jump_options.ssh_config = base.ssh_config.clone();
        Ok(Some(Box::new(ssh_transport::JumpHost {
            options: Box::new(jump_options),
            credentials: creds.clone(),
        })))
    }

    pub fn known_host_fingerprints(&self, host: &str, port: u16) -> Vec<String> {
        lock(&self.known_hosts).fingerprints(&vault_core::canonical_host(host), port)
    }
}

fn ensure_discovered_host(host: &str, expected_host: Option<&str>) -> Result<(), String> {
    if expected_host.is_some_and(|expected| expected != host) {
        return Err("The selected profile no longer targets this address".into());
    }
    Ok(())
}

#[cfg(test)]
mod discovered_host_tests {
    use super::ensure_discovered_host;

    #[test]
    fn refuses_stale_profile_or_reused_session_with_different_target() {
        assert!(ensure_discovered_host("192.0.2.2", Some("192.0.2.1")).is_err());
        assert!(ensure_discovered_host("192.0.2.1", Some("192.0.2.1")).is_ok());
        assert!(ensure_discovered_host("192.0.2.2", None).is_ok());
    }
}

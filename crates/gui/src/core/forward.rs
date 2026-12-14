use super::*;

pub struct LiveForward {
    pub id: String,
    pub rule: ValidRule,
    pub state: ForwardState,
}

pub enum ForwardState {
    Running(ForwardHandle),
    
    StartFailed(String),
    
    Stopped,
}

impl LiveForward {
    pub fn status_text(&self) -> (String, bool) {
        match &self.state {
            ForwardState::Running(h) => match h.status() {
                ForwardStatus::Running => {
                    let at = h
                        .local_addr()
                        .map(|a| a.to_string())
                        .or_else(|| h.remote_port().map(|p| format!("server port {p}")))
                        .unwrap_or_default();
                    (format!("running {at} · {} conn", h.connections()), false)
                }
                ForwardStatus::Stopped => ("stopped".into(), false),
                ForwardStatus::Failed(why) => (format!("failed: {why}"), true),
            },
            ForwardState::StartFailed(why) => (format!("could not start: {why}"), true),
            ForwardState::Stopped => ("stopped".into(), false),
        }
    }
}



impl Core {
    pub async fn set_forward(
        &self,
        session_id: u64,
        index: usize,
        run: bool,
    ) -> Result<(), String> {
        let live = audit::observe(
            self.session(session_id).ok_or("no such session"),
            "gui",
            "set_forward",
            file!(),
            line!(),
        )?;
        let id = audit::observe(
            lock(&live.forwards)
                .get(index)
                .map(|f| f.id.clone())
                .ok_or("no such tunnel"),
            "gui",
            "set_forward",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.set_forward_by_id(&live.profile.name, &id, run).await,
            "gui",
            "set_forward",
            file!(),
            line!(),
        )
    }

    
    pub async fn set_forward_by_id(
        &self,
        profile: &str,
        tunnel_id: &str,
        run: bool,
    ) -> Result<(), String> {
        let live = audit::observe(
            self.live_for(profile)
                .filter(|s| lock(&s.forwards).iter().any(|f| f.id == tunnel_id))
                .ok_or("no such tunnel"),
            "gui",
            "set_forward_by_id",
            file!(),
            line!(),
        )?;
        let current = {
            let mut f = lock(&live.forwards);
            let slot = audit::observe(
                f.iter_mut()
                    .find(|f| f.id == tunnel_id)
                    .ok_or("no such tunnel"),
                "gui",
                "set_forward_by_id",
                file!(),
                line!(),
            )?;
            std::mem::replace(&mut slot.state, ForwardState::Stopped)
        };
        if let ForwardState::Running(h) = current {
            self.publish(LifecycleKind::TunnelStopped, Some(&live));
            if let Err(e) =
                audit::observe(h.stop().await, "gui", "set_forward_by_id", file!(), line!())
            {
                log::debug!("tunnel stop: {e}");
            }
        }
        if run {
            let rule = audit::observe(
                lock(&live.forwards)
                    .iter()
                    .find(|f| f.id == tunnel_id)
                    .ok_or("no such tunnel"),
                "gui",
                "set_forward_by_id",
                file!(),
                line!(),
            )?
            .rule
            .clone();
            let state = match audit::observe(
                start_rule(&live.session, &rule).await,
                "gui",
                "set_forward_by_id",
                file!(),
                line!(),
            ) {
                Ok(h) => ForwardState::Running(h),
                Err(e) => ForwardState::StartFailed(e.to_string()),
            };
            let failed = matches!(state, ForwardState::StartFailed(_));
            if let Some(slot) = lock(&live.forwards).iter_mut().find(|f| f.id == tunnel_id) {
                slot.state = state;
            }
            if failed {
                self.notify(UiEvent::Changed);
                return audit::observe(
                    Err(format!("could not start {rule}")),
                    "gui",
                    "set_forward_by_id",
                    file!(),
                    line!(),
                );
            }
        }
        if run {
            self.publish(LifecycleKind::TunnelStarted, Some(&live));
        }
        audit::observe(Ok(()), "gui", "set_forward_by_id", file!(), line!())
    }

    
    
    pub async fn sync_forwards(&self, profile: &str) -> Result<(), String> {
        let Some(live) = self.live_for(profile) else {
            return Ok(());
        };
        let saved = audit::observe(
            audit::observe(
                validate_rules(
                    &audit::observe(
                        self.profile(profile),
                        "gui",
                        "sync_forwards",
                        file!(),
                        line!(),
                    )?
                    .forwarding,
                )
                .map_err(|e| e.to_string()),
                "gui",
                "sync_forwards",
                file!(),
                line!(),
            ),
            "gui",
            "sync_forwards",
            file!(),
            line!(),
        )?;
        let removed: Vec<LiveForward> = {
            let mut f = lock(&live.forwards);
            let (keep, gone): (Vec<_>, Vec<_>) =
                f.drain(..).partition(|lf| saved.contains(&lf.rule));
            *f = keep;
            gone
        };
        for lf in removed {
            self.publish(LifecycleKind::TunnelRemoved, Some(&live));
            if let ForwardState::Running(h) = lf.state {
                let _ = h.stop().await;
            }
        }
        let missing: Vec<ValidRule> = saved
            .into_iter()
            .filter(|r| !lock(&live.forwards).iter().any(|lf| &lf.rule == r))
            .collect();
        for rule in missing {
            let state = match audit::observe(
                start_rule(&live.session, &rule).await,
                "gui",
                "sync_forwards",
                file!(),
                line!(),
            ) {
                Ok(h) => ForwardState::Running(h),
                Err(e) => ForwardState::StartFailed(e.to_string()),
            };
            let running = matches!(&state, ForwardState::Running(_));
            lock(&live.forwards).push(LiveForward {
                id: next_tunnel_id(live.id),
                rule,
                state,
            });
            self.publish(LifecycleKind::TunnelAdded, Some(&live));
            if running {
                self.publish(LifecycleKind::TunnelStarted, Some(&live));
            }
        }
        audit::observe(Ok(()), "gui", "sync_forwards", file!(), line!())
    }

    
}

impl Core {
    pub async fn add_tunnel(
        &self,
        profile: &str,
        rule: &vault_core::ForwardRule,
    ) -> Result<api::TunnelInfo, String> {
        let rule = audit::observe(
            audit::observe(
                validate_rule(rule).map_err(|e| e.to_string()),
                "proxy",
                "add_tunnel",
                file!(),
                line!(),
            ),
            "proxy",
            "add_tunnel",
            file!(),
            line!(),
        )?;
        let live = audit::observe(
            self.login(profile, None).await,
            "proxy",
            "add_tunnel",
            file!(),
            line!(),
        )?;
        let handle = audit::observe(
            audit::observe(
                start_rule(&live.session, &rule)
                    .await
                    .map_err(|e| e.to_string()),
                "proxy",
                "add_tunnel",
                file!(),
                line!(),
            ),
            "proxy",
            "add_tunnel",
            file!(),
            line!(),
        )?;
        let id = next_tunnel_id(live.id);
        {
            let mut f = lock(&live.forwards);
            f.push(LiveForward {
                id: id.clone(),
                rule,
                state: ForwardState::Running(handle),
            });
        }
        self.publish(LifecycleKind::TunnelAdded, Some(&live));
        self.publish(LifecycleKind::TunnelStarted, Some(&live));
        let (rule, status, failed) = {
            let forwards = lock(&live.forwards);
            let f = audit::observe(
                forwards
                    .iter()
                    .find(|f| f.id == id)
                    .ok_or("new tunnel disappeared"),
                "proxy",
                "add_tunnel",
                file!(),
                line!(),
            )?;
            let (status, failed) = f.status_text();
            (rule_info(&f.rule), status, failed)
        };
        audit::observe(
            Ok(api::TunnelInfo {
                id,
                session_id: live.id,
                profile: profile.into(),
                rule,
                status,
                failed,
            }),
            "proxy",
            "add_tunnel",
            file!(),
            line!(),
        )
    }

    pub async fn remove_tunnel(&self, profile: &str, tunnel_id: &str) -> Result<String, String> {
        let live = audit::observe(
            self.live_for(profile)
                .ok_or_else(|| format!("profile '{profile}' has no open session")),
            "proxy",
            "remove_tunnel",
            file!(),
            line!(),
        )?;
        let removed = {
            let mut f = lock(&live.forwards);
            let index = audit::observe(
                f.iter()
                    .position(|entry| entry.id == tunnel_id)
                    .ok_or_else(|| format!("no tunnel {tunnel_id} on {profile}")),
                "proxy",
                "remove_tunnel",
                file!(),
                line!(),
            )?;
            f.remove(index)
        };
        if let ForwardState::Running(h) = removed.state {
            let _ = h.stop().await;
        }
        self.publish(LifecycleKind::TunnelRemoved, Some(&live));
        audit::observe(
            Ok(format!("removed {}", removed.rule)),
            "proxy",
            "remove_tunnel",
            file!(),
            line!(),
        )
    }

}

impl Core {
    pub(super) async fn start_proxy_listener(
        &self,
        live: &Arc<LiveSession>,
        settings: &vault_core::ServicesPreferences,
    ) -> Result<(), String> {
        let bind = match audit::observe(
            settings.listen_interface.parse::<std::net::IpAddr>(),
            "proxy",
            "start_proxy_listener",
            file!(),
            line!(),
        ) {
            Ok(ip) => std::net::SocketAddr::new(ip, settings.listen_port),
            Err(_) => {
                let error = "listen interface must be an IP address".to_string();
                *lock(&live.proxy_error) = Some(error.clone());
                return audit::observe(
                    Err(error),
                    "proxy",
                    "start_proxy_listener",
                    file!(),
                    line!(),
                );
            }
        };
        audit::observe(
            match audit::observe(
                proxy_bridge::start_socks_http(live.session.clone(), bind).await,
                "proxy",
                "start_proxy_listener",
                file!(),
                line!(),
            ) {
                Ok(handle) => {
                    *lock(&live.proxy_error) = None;
                    *lock(&live.proxy_listener) = Some(handle);
                    Ok(())
                }
                Err(error) => {
                    let message = error.to_string();
                    *lock(&live.proxy_error) = Some(message.clone());
                    audit::observe(
                        Err(message),
                        "proxy",
                        "start_proxy_listener",
                        file!(),
                        line!(),
                    )
                }
            },
            "proxy",
            "start_proxy_listener",
            file!(),
            line!(),
        )
    }

    pub(super) async fn stop_proxy_listener(&self, live: &LiveSession) {
        let listener = { lock(&live.proxy_listener).take() };
        if let Some(mut listener) = listener {
            listener.stop();
            let _ = listener.finished().await;
        }
        *lock(&live.proxy_error) = None;
    }

    pub fn proxy_listener_infos(&self) -> Vec<api::ProxyListenerInfo> {
        self.sessions()
            .into_iter()
            .filter_map(|live| {
                let (_, preferences) = audit::observe(
                    self.get_profile_preferences(&live.profile.name).ok(),
                    "proxy",
                    "proxy_listener_infos",
                    file!(),
                    line!(),
                )?;
                if !preferences.services.inbound_forwarding
                    && lock(&live.proxy_listener).is_none()
                    && lock(&live.proxy_error).is_none()
                {
                    return None;
                }
                let listeners = lock(&live.proxy_listener);
                let (status, bind_address, error) = match listeners.as_ref() {
                    Some(handle) => match handle.status() {
                        proxy_bridge::ListenerStatus::Listening(address) => {
                            ("listening".to_string(), address.to_string(), None)
                        }
                        proxy_bridge::ListenerStatus::Stopped => {
                            ("stopped".to_string(), handle.address().to_string(), None)
                        }
                        proxy_bridge::ListenerStatus::Failed(error) => (
                            "failed".to_string(),
                            handle.address().to_string(),
                            Some(error),
                        ),
                    },
                    None => (
                        "failed".to_string(),
                        format!(
                            "{}:{}",
                            preferences.services.listen_interface, preferences.services.listen_port
                        ),
                        lock(&live.proxy_error).clone(),
                    ),
                };
                Some(api::ProxyListenerInfo {
                    id: format!("proxy-{}", live.id),
                    session_id: live.id,
                    profile: live.profile.name.clone(),
                    bind_address,
                    status,
                    error: error.or_else(|| lock(&live.proxy_error).clone()),
                })
            })
            .collect()
    }

    
    pub fn tunnel_infos(&self, profile: Option<&str>) -> Vec<api::TunnelInfo> {
        let mut out = Vec::new();
        for s in self.sessions() {
            if profile.is_some_and(|p| p != s.profile.name) {
                continue;
            }
            for f in lock(&s.forwards).iter() {
                let (status, failed) = f.status_text();
                out.push(api::TunnelInfo {
                    id: f.id.clone(),
                    session_id: s.id,
                    profile: s.profile.name.clone(),
                    rule: rule_info(&f.rule),
                    status,
                    failed,
                });
            }
        }
        out
    }


}

fn rule_info(r: &ValidRule) -> api::RuleInfo {
    let direction = match r.direction {
        vault_core::ForwardDirection::Local => "local",
        vault_core::ForwardDirection::Remote => "remote",
        vault_core::ForwardDirection::Dynamic => "dynamic",
    };
    api::RuleInfo {
        direction: direction.into(),
        bind_address: r.bind.host.clone(),
        bind_port: r.bind.port,
        target: r.target.as_ref().map(|t| t.to_string()),
        comment: r.comment.clone(),
        connect_interface: r.connect_interface.map(|ip| ip.to_string()),
    }
}


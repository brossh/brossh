use super::*;
use super::command_risk::{self, InputRisk, Risk};

/// Read-only operations: always allowed, even while agents are paused.
const AGENT_READ_ONLY: &[&str] = &[
    "list_profiles", "list_sessions", "list_keys", "list_tunnels", "list_terminal_channels",
    "list_remote_desktops", "list_proxy_listeners", "list_known_hosts", "list_challenges", "list_transfers",
    "session_log", "get_vault_status", "get_app_settings", "get_proxy_settings", "get_profile_preferences",
    "get_profile_attempt", "get_action", "get_update_status",
];

/// Ordinary work an agent may do while agents are not paused. Shell input
/// (run_command, write_terminal) is classified line by line by command_risk:
/// safe lines run at once, dangerous ones become approval proposals.
const AGENT_ALLOWED: &[&str] = &[
    "propose_action", "run_command", "write_terminal", "resize_terminal", "login", "new_terminal", "new_sftp",
    "sftp_list", "sftp_hash", "sftp_make_dir", "lock_vault", "decline_challenge", "cancel_login",
];

/// Remote file changes that are always queued for a human decision.
const AGENT_QUEUED: &[&str] = &["sftp_create_file", "sftp_remove_file", "sftp_remove_dir", "sftp_rename"];

fn approval_message(reason: &str, action_id: &str) -> String {
    format!(
        "Approval required: {reason}. The action has NOT run; it is queued for a human decision in the BroSSH window. \
         action_id={action_id}. Poll get_action with this action_id for the decision and output, and do not resend it."
    )
}

fn new_local_target(path: Option<&str>) -> Result<(), String> {
    match path {
        Some(path) if std::fs::symlink_metadata(path).is_ok() => Err(format!(
            "Agent action is not permitted: the download would overwrite the existing local path {path}; choose a new file name or ask the administrator"
        )),
        _ => Ok(()),
    }
}

fn not_queued(reason: &str, error: &str) -> String {
    format!("Blocked: {reason}. This needs human approval, but it could not be queued ({error}); ask the administrator.")
}

#[derive(Default)]
pub(super) struct AgentControl {
    paused: bool,
    epoch: CancellationToken,
    targets: HashMap<u64, String>,
    focused: HashMap<u64, String>,
    lanes: HashMap<u64, Arc<tokio::sync::Mutex<()>>>,
    /// What the agent has typed on each terminal's current line.
    lines: HashMap<String, command_risk::LineBuffer>,
}

impl Core {
    pub(super) fn forget_agent_session(&self, session_id: u64) {
        let mut state = lock(&self.agent_control);
        state.targets.remove(&session_id);
        state.focused.remove(&session_id);
        state.lanes.remove(&session_id);
    }

    pub fn agents_paused(&self) -> bool {
        lock(&self.agent_control).paused
    }

    pub fn pause_agents(&self) {
        {
            let mut state = lock(&self.agent_control);
            state.paused = true;
            state.epoch.cancel();
        }
        for terminal in lock(&self.terminals).iter() {
            if terminal.agent.has_work() {
                terminal.agent.cancel();
                let _ = terminal
                    .input
                    .send(crate::terminal::TermInput::InterruptAgent);
            }
        }
        if let Some(ctx) = lock(&self.ctx).as_ref() {
            ctx.request_repaint();
        }
    }

    pub fn resume_agents(&self) {
        let mut state = lock(&self.agent_control);
        state.epoch = CancellationToken::new();
        state.paused = false;
        drop(state);
        if let Some(ctx) = lock(&self.ctx).as_ref() {
            ctx.request_repaint();
        }
    }

    pub fn agent_terminal_id(&self, session_id: u64) -> Option<String> {
        lock(&self.agent_control).targets.get(&session_id).cloned()
    }

    pub fn note_active_terminal(&self, session_id: u64, terminal_id: &str) {
        lock(&self.agent_control)
            .focused
            .insert(session_id, terminal_id.to_owned());
    }

    pub fn bind_agent_terminal(&self, session_id: u64, terminal_id: &str) -> bool {
        let mut state = lock(&self.agent_control);
        if state
            .lanes
            .get(&session_id)
            .is_some_and(|lane| lane.try_lock().is_err())
        {
            return false;
        }
        state.targets.insert(session_id, terminal_id.to_owned());
        true
    }

    pub(super) fn agent_epoch(&self) -> Result<CancellationToken, String> {
        let state = lock(&self.agent_control);
        if state.paused {
            return Err(
                "Agent actions are paused by the administrator; resume them in the GUI".into(),
            );
        }
        Ok(state.epoch.clone())
    }

    pub(super) fn check_agent_action(&self, command: &Command) -> Result<(), String> {
        let kind = command.kind();
        if AGENT_READ_ONLY.contains(&kind) {
            return Ok(());
        }
        if self.agents_paused() {
            return Err("Agent actions are paused by the administrator; resume them in the GUI".into());
        }
        if AGENT_ALLOWED.contains(&kind) || AGENT_QUEUED.contains(&kind) {
            return Ok(());
        }
        // Downloads may create new local files but never overwrite one.
        match command {
            Command::SftpGet { local_path, .. } => return new_local_target(local_path.as_deref()),
            Command::EnqueueTransfer { direction: brossh_control::TransferDirection::Download, local_path, .. } => {
                return new_local_target(Some(local_path));
            }
            Command::PauseTransfer { .. } | Command::StartTransfer { .. } | Command::RemoveTransfer { .. } => return Ok(()),
            _ => {}
        }
        Err(format!("Agent action is not permitted: {kind} is reserved for the administrator in the BroSSH GUI"))
    }

    /// Turn a dangerous agent request into an approval proposal. Returns Ok
    /// when the request may run now, Err(message) when it was queued (the
    /// message carries the action ID) or blocked.
    pub(super) async fn queue_dangerous_agent_action(&self, command: &Command) -> Result<(), String> {
        let (profile, action, reason) = match command {
            Command::RunCommand { profile, command, .. } => match command_risk::classify(command) {
                Risk::Safe => return Ok(()),
                Risk::Dangerous(reason) => (profile, api::AgentAction::Command { command: command.clone() }, reason),
            },
            Command::SftpCreateFile { profile, path } => (profile, api::AgentAction::CreateFile { path: path.clone() }, "creating a remote file can overwrite an existing one".to_owned()),
            Command::SftpRemoveFile { profile, path } => (profile, api::AgentAction::RemoveFile { path: path.clone() }, "deletes a remote file".to_owned()),
            Command::SftpRemoveDir { profile, path } => (profile, api::AgentAction::RemoveDirectory { path: path.clone() }, "deletes a remote directory".to_owned()),
            Command::SftpRename { profile, from_path, to_path } => (profile, api::AgentAction::Rename { from: from_path.clone(), to: to_path.clone() }, "renames or moves a remote path".to_owned()),
            _ => return Ok(()),
        };
        if !self.interactive.load(Ordering::Acquire) {
            return Err(not_queued(&reason, "approval requires the BroSSH GUI"));
        }
        let live = self.login(profile, None).await.map_err(|e| not_queued(&reason, &e))?;
        if matches!(action, api::AgentAction::Command { .. }) {
            let cancel = self.agent_epoch()?.child_token();
            self.ensure_agent_terminal(live.id, &cancel).await.map_err(|e| not_queued(&reason, &e))?;
        }
        let info = self
            .propose_agent_action(live.id, action, format!("BroSSH safety check: {reason}"), None)
            .map_err(|e| not_queued(&reason, &e))?;
        Err(approval_message(&reason, &info.action_id))
    }

    /// Write input a human approved in the GUI to its terminal.
    pub(super) fn write_approved_terminal_input(&self, session_id: u64, terminal_id: &str, text: &str) -> Result<String, String> {
        let epoch = self.agent_epoch()?;
        if self.agent_terminal_id(session_id).as_deref() != Some(terminal_id) {
            return Err("the approved terminal changed".into());
        }
        let terminal = lock(&self.terminals)
            .iter()
            .find(|t| t.id == terminal_id && !t.closed.load(Ordering::Acquire))
            .cloned()
            .ok_or("the approved terminal is no longer available")?;
        if terminal.agent.active() {
            return Err("A shell command is running in this terminal; wait for it or use Stop agent in the GUI".into());
        }
        self.terminal_input(
            terminal_id,
            crate::terminal::TermInput::AgentBytes(text.as_bytes().to_vec(), epoch.child_token()),
        )?;
        lock(&self.agent_control).lines.remove(terminal_id);
        Ok("input written to the terminal; read session_log for its output".into())
    }

    pub(super) fn existing_agent_terminal(
        &self,
        session_id: u64,
    ) -> Option<crate::terminal::TerminalHandle> {
        let target = self.agent_terminal_id(session_id);
        let focused = lock(&self.agent_control).focused.get(&session_id).cloned();
        let terminals = lock(&self.terminals);
        let available = |t: &&crate::terminal::TerminalHandle| {
            t.session_id == session_id && !t.closed.load(Ordering::Acquire)
        };
        let terminal = target
            .as_ref()
            .and_then(|id| terminals.iter().filter(available).find(|t| &t.id == id))
            .or_else(|| {
                focused
                    .as_ref()
                    .and_then(|id| terminals.iter().filter(available).find(|t| &t.id == id))
            })
            .or_else(|| terminals.iter().rev().filter(available).next())
            .cloned();
        drop(terminals);
        if let Some(terminal) = &terminal {
            lock(&self.agent_control)
                .targets
                .insert(session_id, terminal.id.clone());
        }
        terminal
    }

    async fn ensure_agent_terminal(
        &self,
        session_id: u64,
        cancel: &CancellationToken,
    ) -> Result<crate::terminal::TerminalHandle, String> {
        if cancel.is_cancelled() {
            return Err("Agent command cancelled".into());
        }
        if let Some(terminal) = self.existing_agent_terminal(session_id) {
            return Ok(terminal);
        }
        self.notify(UiEvent::EnsureAgentTerminal { session_id });
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Err("Agent command cancelled before opening the terminal".into()),
                _ = tokio::time::sleep_until(until) => return Err("The GUI did not open a terminal for the agent".into()),
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
            if let Some(terminal) = self.existing_agent_terminal(session_id) {
                return Ok(terminal);
            }
        }
    }

    pub(super) fn write_agent_terminal(
        &self,
        terminal_id: &str,
        text: String,
    ) -> Result<(), String> {
        let epoch = self.agent_epoch()?;
        let terminal = lock(&self.terminals)
            .iter()
            .find(|t| t.id == terminal_id)
            .cloned()
            .ok_or_else(|| format!("no terminal {terminal_id}"))?;
        lock(&self.agent_control)
            .targets
            .insert(terminal.session_id, terminal.id.clone());
        if terminal.agent.active() {
            return Err("A shell command is running in this terminal; wait for it or use Stop agent in the GUI".into());
        }
        let buffer = lock(&self.agent_control).lines.get(terminal_id).cloned().unwrap_or_default();
        match buffer.check(&text, terminal.agent.ready()) {
            InputRisk::Safe(next) => {
                self.terminal_input(
                    terminal_id,
                    crate::terminal::TermInput::AgentBytes(text.into_bytes(), epoch.child_token()),
                )?;
                lock(&self.agent_control).lines.insert(terminal_id.to_owned(), next);
                Ok(())
            }
            InputRisk::Dangerous { line, reason } => {
                let shown: String = line.chars().filter(|c| !c.is_control()).take(512).collect();
                let info = self
                    .propose_agent_action(
                        terminal.session_id,
                        api::AgentAction::TerminalInput { text },
                        format!("BroSSH safety check: {reason}. Line to be submitted: {shown}"),
                        None,
                    )
                    .map_err(|e| not_queued(&reason, &e))?;
                Err(approval_message(&reason, &info.action_id))
            }
        }
    }

    pub(super) async fn run_agent_command(
        &self,
        live: &LiveSession,
        command: &str,
        secs: u64,
        expected_terminal: Option<&str>,
    ) -> Result<api::CommandOutput, String> {
        let epoch = self.agent_epoch()?;
        let cancel = epoch.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        let lane = lock(&self.agent_control)
            .lanes
            .entry(live.id)
            .or_default()
            .clone();
        let _guard = tokio::select! {
            _ = cancel.cancelled() => return Err("Queued agent command cancelled".into()),
            guard = lane.lock_owned() => guard,
        };
        let terminal = if let Some(expected) = expected_terminal {
            if self.agent_terminal_id(live.id).as_deref() != Some(expected) {
                return Err("the approved terminal changed".into());
            }
            self.existing_agent_terminal(live.id).filter(|terminal| terminal.id == expected)
                .ok_or("the approved terminal is no longer available")?
        } else {
            self.ensure_agent_terminal(live.id, &cancel).await?
        };
        let until = tokio::time::Instant::now() + Duration::from_secs(5);
        while !terminal.agent.ready() {
            if terminal.closed.load(Ordering::Acquire) {
                return Err("Agent terminal is closed".into());
            }
            tokio::select! {
                _ = cancel.cancelled() => return Err("Agent command cancelled".into()),
                _ = tokio::time::sleep_until(until) => return Err("The existing terminal is not at an idle shell prompt; use write_terminal for its foreground application, or return it to the shell".into()),
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
        let (reply, result) = tokio::sync::oneshot::channel();
        self.terminal_input(
            &terminal.id,
            crate::terminal::TermInput::Execute(crate::terminal_agent::Request {
                command: command.to_owned(),
                cancel: cancel.clone(),
                reply,
            }),
        )?;
        let result = tokio::time::timeout(Duration::from_secs(secs), result)
            .await
            .map_err(|_| format!("Agent command exceeded {secs} seconds and was interrupted"))?
            .map_err(|_| "Agent terminal closed before the command completed".to_string())??;
        let stdout = strip_ansi(&String::from_utf8_lossy(&result.output)).replace("\r\n", "\n");
        Ok(api::CommandOutput {
            stdout,
            stderr: String::new(),
            exit_status: Some(result.exit_code),
            exit_signal: None,
            truncated: result.truncated,
        })
    }
}

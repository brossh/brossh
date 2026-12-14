use super::{approvals, api, lock, Core, LiveSession, Ordering};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::Arc;
use std::time::Duration;

/// Longest get_action wait; below the 120 s control-request timeout.
pub(crate) const MAX_WAIT_SECONDS: u64 = 100;

fn action_from_api(action: api::AgentAction) -> approvals::Action {
    match action {
        api::AgentAction::Command { command } => approvals::Action::Command(command),
        api::AgentAction::CreateFile { path } => approvals::Action::CreateFile(path),
        api::AgentAction::CreateDirectory { path } => approvals::Action::CreateDirectory(path),
        api::AgentAction::RemoveFile { path } => approvals::Action::RemoveFile(path),
        api::AgentAction::RemoveDirectory { path } => approvals::Action::RemoveDirectory(path),
        api::AgentAction::Rename { from, to } => approvals::Action::Rename { from, to },
        api::AgentAction::TerminalInput { text } => approvals::Action::TerminalInput(text),
    }
}

fn action_to_api(action: &approvals::Action) -> api::AgentAction {
    match action {
        approvals::Action::Command(command) => api::AgentAction::Command { command: command.clone() },
        approvals::Action::CreateFile(path) => api::AgentAction::CreateFile { path: path.clone() },
        approvals::Action::CreateDirectory(path) => api::AgentAction::CreateDirectory { path: path.clone() },
        approvals::Action::RemoveFile(path) => api::AgentAction::RemoveFile { path: path.clone() },
        approvals::Action::RemoveDirectory(path) => api::AgentAction::RemoveDirectory { path: path.clone() },
        approvals::Action::Rename { from, to } => api::AgentAction::Rename { from: from.clone(), to: to.clone() },
        approvals::Action::TerminalInput(text) => api::AgentAction::TerminalInput { text: text.clone() },
    }
}

fn exit_summary(result: &str) -> Option<String> {
    let output: api::CommandOutput = serde_json::from_str(result).ok()?;
    Some(match (output.exit_status, output.exit_signal) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(signal)) => format!("terminated by signal {signal}"),
        (None, None) => "no exit status reported".into(),
    })
}

/// The sentence an agent reads to learn what happened to its proposal.
pub(crate) fn status_message(status: &approvals::Status, action: &approvals::Action) -> String {
    match status {
        approvals::Status::Pending => "Still waiting for the human decision in the BroSSH GUI. It has NOT run. Do not resend or rephrase it; call get_action again (with wait_seconds) to wait.".into(),
        approvals::Status::Running => "Approved by the administrator; it is running now. Call get_action again to get the output.".into(),
        approvals::Status::Rejected(reason) if reason.trim().is_empty() => "The administrator REJECTED this action (no reason given). It was not run. Do not retry it or achieve the same effect another way; explain to the human and ask how to proceed.".into(),
        approvals::Status::Rejected(reason) => format!("The administrator REJECTED this action: \u{ab}{}\u{bb}. It was not run. Do not retry it or achieve the same effect another way; explain to the human and ask how to proceed.", reason.trim()),
        approvals::Status::Completed(result) => match action {
            approvals::Action::Command(_) => match exit_summary(result) {
                Some(summary) => format!("Approved by the administrator and executed once; {summary}. The output is in result."),
                None => "Approved by the administrator and executed once. The output is in result.".into(),
            },
            approvals::Action::TerminalInput(_) => "Approved by the administrator and the input was written to the terminal once; read session_log for the output.".into(),
            _ => "Approved by the administrator and executed once.".into(),
        },
        approvals::Status::Failed(error) => format!("Approved by the administrator, but execution failed: {error}. It may have partly run; check the state before trying anything again."),
    }
}

fn info(id: &str, entry: &approvals::Entry) -> api::AgentActionInfo {
    let proposal = &entry.proposal;
    let (status, result, rejection_reason) = match &entry.status {
        approvals::Status::Pending => ("pending_approval", None, None),
        approvals::Status::Running => ("running", None, None),
        approvals::Status::Rejected(reason) => ("rejected", None, Some(reason.clone()).filter(|r| !r.trim().is_empty())),
        approvals::Status::Completed(result) => ("completed", Some(result.clone()), None),
        approvals::Status::Failed(error) => ("failed", Some(error.clone()), None),
    };
    let decided = !matches!(entry.status, approvals::Status::Pending);
    api::AgentActionInfo {
        action_id: id.into(), session_id: proposal.target.session_id,
        profile: proposal.target.profile.clone(), host: proposal.target.host.clone(),
        user: proposal.target.user.clone(), port: proposal.target.port, terminal_id: proposal.target.terminal_id.clone(),
        action: action_to_api(&proposal.action), reason: proposal.reason.clone(),
        rollback: proposal.rollback.clone(), agent: proposal.agent.clone(),
        status: status.into(), result,
        decided_by: decided.then(|| "human (GUI)".to_owned()),
        decided_at: entry.decided_at.clone(),
        rejection_reason,
        message: status_message(&entry.status, &proposal.action),
    }
}

fn validate_text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.contains('\0')
}

fn valid_action(action: &api::AgentAction) -> bool {
    match action {
        api::AgentAction::Command { command } => validate_text(command, 32 * 1024),
        api::AgentAction::CreateFile { path } | api::AgentAction::CreateDirectory { path }
        | api::AgentAction::RemoveFile { path } | api::AgentAction::RemoveDirectory { path } => validate_text(path, 4096),
        api::AgentAction::Rename { from, to } => validate_text(from, 4096) && validate_text(to, 4096),
        api::AgentAction::TerminalInput { text } => !text.is_empty() && text.len() <= 32 * 1024 && !text.contains('\0'),
    }
}

impl Core {
    fn journal_agent_action(&self, event: &str, info: &api::AgentActionInfo) -> Result<(), String> {
        std::fs::create_dir_all(&self.paths.data_dir).map_err(|e| format!("approval journal directory: {e}"))?;
        let path = self.paths.data_dir.join("agent-decisions.jsonl");
        let mut file = std::fs::OpenOptions::new().create(true).append(true).mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&path).map_err(|e| format!("approval journal: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("approval journal: {e}"))?;
        let uid = brossh_control::current_uid().map_err(|e| format!("approval journal: {e}"))?;
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err("approval journal must be an owner-only regular file".into());
        }
        let line = serde_json::json!({"time": chrono::Utc::now().to_rfc3339(), "event": event, "rejection_reason": info.rejection_reason, "decided_by": info.decided_by, "action": info});
        writeln!(file, "{line}").and_then(|_| file.sync_data())
            .and_then(|_| std::fs::File::open(&self.paths.data_dir)?.sync_all())
            .map_err(|e| format!("approval journal: {e}"))
    }

    pub(super) fn propose_agent_action(&self, session_id: u64, action: api::AgentAction, reason: String, rollback: Option<String>) -> Result<api::AgentActionInfo, String> {
        if !self.interactive.load(Ordering::Acquire) { return Err("action approval requires the GUI".into()); }
        if !self.is_unlocked() { return Err("the vault is locked; unlock it in the BroSSH window".into()); }
        if self.agents_paused() { return Err("Agent actions are paused by the administrator; resume them in the GUI".into()); }
        if !valid_action(&action) || !validate_text(&reason, 4096)
            || rollback.as_ref().is_some_and(|text| !validate_text(text, 4096)) {
            return Err("invalid action, reason, or rollback".into());
        }
        let live = self.session(session_id).filter(|live| !live.closing.load(Ordering::Acquire) && !live.session.is_closed())
            .ok_or("action requires an existing live session")?;
        let terminal_id = if matches!(&action, api::AgentAction::Command { .. } | api::AgentAction::TerminalInput { .. }) {
            Some(self.existing_agent_terminal(session_id).ok_or("open a terminal in the GUI before proposing a command")?.id)
        } else { None };
        let mut bytes = [0u8; 16];
        std::fs::File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut bytes))
            .map_err(|e| format!("cannot generate action ID: {e}"))?;
        let id = hex::encode(bytes);
        let agent = brossh_control::events::request_identity().map(|actor| {
            let origin = actor.origin.to_string();
            match actor.client {
                Some(client) => format!("{origin} ({})", client.application.chars().filter(|c| !c.is_control()).take(80).collect::<String>()),
                None => origin,
            }
        }).unwrap_or_else(|| "unknown".into());
        let options = live.session.options();
        let proposal = approvals::Proposal {
            target: approvals::Target { session_id, profile: live.profile.name.clone(), host: options.host.clone(), user: options.user.clone(), port: options.port, terminal_id },
            action: action_from_api(action), reason, rollback, agent,
        };
        let mut queue = lock(&self.agent_approvals);
        if queue.entries().count() >= 1024 { return Err("approval queue is full".into()); }
        let entry = approvals::Entry::pending(proposal.clone());
        let result = info(&id, &entry);
        self.journal_agent_action("proposed", &result)?;
        queue.propose(id, proposal).map_err(str::to_string)?;
        drop(queue);
        if let Some(ctx) = lock(&self.ctx).as_ref() { ctx.request_repaint(); }
        Ok(result)
    }

    pub(super) fn agent_action(&self, action_id: &str) -> Result<api::AgentActionInfo, String> {
        let queue = lock(&self.agent_approvals);
        queue.get(action_id).map(|entry| info(action_id, entry)).ok_or_else(|| "action not found".into())
    }

    /// get_action with optional long polling. Waiting never decides anything:
    /// pausing agents or closing the window leaves a pending action pending.
    pub(super) async fn agent_action_wait(&self, action_id: &str, wait_seconds: Option<u64>) -> Result<api::AgentActionInfo, String> {
        let wait = Duration::from_secs(wait_seconds.unwrap_or(0).min(MAX_WAIT_SECONDS));
        let until = tokio::time::Instant::now() + wait;
        loop {
            let info = self.agent_action(action_id)?;
            if !matches!(info.status.as_str(), "pending_approval" | "running") || tokio::time::Instant::now() >= until {
                return Ok(info);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub(crate) fn pending_agent_actions(&self) -> Vec<api::AgentActionInfo> {
        lock(&self.agent_approvals).entries()
            .filter(|(_, entry)| entry.status == approvals::Status::Pending)
            .map(|(id, entry)| info(id, entry)).collect()
    }

    pub(crate) fn reject_agent_action(&self, action_id: &str, reason: String) -> Result<(), String> {
        if reason.len() > 4096 || reason.contains('\0') { return Err("invalid rejection reason".into()); }
        let mut queue = lock(&self.agent_approvals);
        let entry = queue.get(action_id).ok_or("action not found")?;
        if entry.status != approvals::Status::Pending { return Err("action is no longer pending".into()); }
        let mut record = info(action_id, entry);
        record.status = "rejected".into();
        record.decided_by = Some("human (GUI)".into());
        record.decided_at = Some(chrono::Utc::now().to_rfc3339());
        record.rejection_reason = Some(reason.clone()).filter(|r| !r.trim().is_empty());
        record.message = status_message(&approvals::Status::Rejected(reason.clone()), &entry.proposal.action);
        // Older journals kept the reason in result; keep writing it there as well.
        record.result = Some(reason.clone());
        self.journal_agent_action("rejected_by_gui", &record)?;
        queue.reject(action_id, reason).map_err(str::to_string)
    }

    pub(crate) fn approve_agent_action(self: &Arc<Self>, action_id: &str) -> Result<(), String> {
        if !self.is_unlocked() { return Err("the vault is locked; unlock it in the BroSSH window".into()); }
        let cancel = self.agent_epoch()?;
        let mut queue = lock(&self.agent_approvals);
        let entry = queue.get(action_id).ok_or("action not found")?;
        if entry.status != approvals::Status::Pending { return Err("action is no longer pending".into()); }
        let target = entry.proposal.target.clone();
        let live = self.session(target.session_id)
            .filter(|s| !s.closing.load(Ordering::Acquire) && !s.session.is_closed())
            .ok_or("the original session is no longer available")?;
        let options = live.session.options();
        let current = approvals::Target { session_id: live.id, profile: live.profile.name.clone(),
            host: options.host.clone(), user: options.user.clone(), port: options.port,
            terminal_id: if target.terminal_id.is_some() { self.existing_agent_terminal(live.id).map(|terminal| terminal.id) } else { None } };
        if current != target { return Err("action target changed; a new proposal is required".into()); }
        if cancel.is_cancelled() { return Err("agent actions are paused".into()); }
        let mut record = info(action_id, entry);
        record.status = "running".into();
        record.decided_by = Some("human (GUI)".into());
        record.decided_at = Some(chrono::Utc::now().to_rfc3339());
        self.journal_agent_action("approved_by_gui", &record)?;
        let proposal = queue.claim(action_id, &current, false).map_err(str::to_string)?;
        drop(queue);
        let id = action_id.to_owned();
        let core = self.clone();
        self.rt.spawn(async move {
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err("agent action cancelled; remote outcome may be unknown".to_owned()),
                result = core.run_approved_action(&live, proposal.action, proposal.target.terminal_id.as_deref()) => result,
            };
            let mut queue = lock(&core.agent_approvals);
            if queue.finish(&id, result).is_ok() {
                if let Some(entry) = queue.get(&id) {
                    if let Err(error) = core.journal_agent_action("finished", &info(&id, entry)) {
                        core.error(format!("Could not record agent action result: {error}"));
                    }
                }
            }
            drop(queue);
            if let Some(ctx) = lock(&core.ctx).as_ref() { ctx.request_repaint(); }
        });
        Ok(())
    }

    async fn run_approved_action(&self, live: &LiveSession, action: approvals::Action, terminal_id: Option<&str>) -> Result<String, String> {
        if live.closing.load(Ordering::Acquire) || live.session.is_closed() {
            return Err("the original session is no longer available".into());
        }
        if let approvals::Action::Command(command) = &action {
            let output = self.run_agent_command(live, command, 60, terminal_id).await?;
            return serde_json::to_string(&output).map_err(|e| e.to_string());
        }
        if let approvals::Action::TerminalInput(text) = &action {
            let terminal = terminal_id.ok_or("the approved terminal is missing")?;
            return self.write_approved_terminal_input(live.id, terminal, text);
        }
        let sftp = live.session.sftp().await.map_err(|e| e.to_string())?;
        let result = match action {
            approvals::Action::CreateFile(path) => sftp.create_file(&path).await,
            approvals::Action::CreateDirectory(path) => sftp.create_dir(&path).await,
            approvals::Action::RemoveFile(path) => sftp.remove_file(&path).await,
            approvals::Action::RemoveDirectory(path) => sftp.remove_dir(&path).await,
            approvals::Action::Rename { from, to } => sftp.rename(&from, &to).await,
            approvals::Action::Command(_) | approvals::Action::TerminalInput(_) => unreachable!(),
        };
        let _ = sftp.close().await;
        result.map(|_| "completed".into()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use approvals::{Action, Status};

    fn command() -> Action {
        Action::Command("id".into())
    }

    #[test]
    fn agents_get_a_readable_message_for_every_state() {
        let pending = status_message(&Status::Pending, &command());
        assert!(pending.starts_with("Still waiting for the human decision"), "{pending}");
        assert!(pending.contains("NOT run"));
        let rejected = status_message(&Status::Rejected("проверка".into()), &command());
        assert!(rejected.contains("REJECTED") && rejected.contains("\u{ab}проверка\u{bb}"), "{rejected}");
        assert!(rejected.contains("It was not run") && rejected.contains("Do not retry"), "{rejected}");
        let no_reason = status_message(&Status::Rejected("  ".into()), &command());
        assert!(no_reason.contains("no reason given"), "{no_reason}");
        let output = r#"{"exit_status":3,"exit_signal":null,"stdout":"","stderr":"","truncated":false}"#;
        let done = status_message(&Status::Completed(output.into()), &command());
        assert!(done.contains("executed once") && done.contains("exit status 3"), "{done}");
        let failed = status_message(&Status::Failed("boom".into()), &command());
        assert!(failed.contains("execution failed: boom"), "{failed}");
        assert!(status_message(&Status::Running, &command()).contains("running now"));
        let typed = status_message(&Status::Completed("input written".into()), &Action::TerminalInput("ls\r".into()));
        assert!(typed.contains("written to the terminal once"), "{typed}");
    }

    #[test]
    fn rejection_reason_is_its_own_field_not_the_result() {
        let proposal = approvals::Proposal {
            target: approvals::Target { session_id: 1, profile: "p".into(), host: "h".into(), user: "u".into(), port: 22, terminal_id: None },
            action: command(), reason: "r".into(), rollback: None, agent: "mcp:test".into(),
        };
        let mut entry = approvals::Entry::pending(proposal);
        let pending = info("a1", &entry);
        assert_eq!((pending.status.as_str(), pending.decided_by, pending.decided_at), ("pending_approval", None, None));
        entry.status = Status::Rejected("проверка".into());
        entry.decided_at = Some("2026-12-14T20:40:00+00:00".into());
        let rejected = info("a1", &entry);
        assert_eq!(rejected.status, "rejected");
        assert_eq!(rejected.rejection_reason.as_deref(), Some("проверка"));
        assert_eq!(rejected.result, None, "the human's reason must not look like command output");
        assert_eq!(rejected.decided_by.as_deref(), Some("human (GUI)"));
        assert_eq!(rejected.decided_at.as_deref(), Some("2026-12-14T20:40:00+00:00"));
        assert!(rejected.message.contains("REJECTED"));
    }
}

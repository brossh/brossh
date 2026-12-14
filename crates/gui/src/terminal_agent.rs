use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::pty_command::{Capture, Completed};

pub struct Request {
    pub command: String,
    pub cancel: CancellationToken,
    pub reply: oneshot::Sender<Result<Completed, String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(
        command: &str,
        cancel: CancellationToken,
    ) -> (Request, oneshot::Receiver<Result<Completed, String>>) {
        let (reply, result) = oneshot::channel();
        (
            Request {
                command: command.into(),
                cancel,
                reply,
            },
            result,
        )
    }

    #[test]
    fn fish_prompt_is_ready_but_application_prompt_is_not() {
        let agent = Agent::default();
        agent.observe_shell("/usr/bin/fish");
        assert!(agent.at_shell_prompt("❯ "));
        assert!(agent.at_shell_prompt("borris@server ~> "));
        assert!(!agent.at_shell_prompt("mysql> "));
        assert!(!agent.at_shell_prompt("password: "));
        assert!(!agent.at_shell_prompt("❯ unfinished input"));
        agent.set_ready(true);
        let (r, _) = request("set -g TEST fish", CancellationToken::new());
        let wire = agent.begin(r).unwrap();
        assert!(wire.contains("set --local __brossh_prev $status"));
    }

    #[test]
    fn refuses_busy_terminal_and_resolves_closed_command() {
        let agent = Agent::default();
        let (r, mut result) = request("id", CancellationToken::new());
        assert!(agent.begin(r).is_none());
        assert!(result.try_recv().unwrap().unwrap_err().contains("busy"));
        agent.set_ready(true);
        let (r, mut result) = request("id", CancellationToken::new());
        assert!(agent.begin(r).is_some());
        let (r, mut second) = request("pwd", CancellationToken::new());
        assert!(agent.begin(r).is_none());
        assert!(second
            .try_recv()
            .unwrap()
            .unwrap_err()
            .contains("already running"));
        agent.fail("connection lost");
        assert_eq!(result.try_recv().unwrap().unwrap_err(), "connection lost");
        assert!(!agent.has_work());
    }

    #[test]
    fn cancelled_command_returns_to_prompt_without_closing_terminal() {
        let agent = Agent::default();
        agent.set_ready(true);
        let cancel = CancellationToken::new();
        let (r, mut result) = request("sleep 60", cancel.clone());
        agent.begin(r).unwrap();
        cancel.cancel();
        assert!(agent.needs_interrupt());
        assert!(!agent.needs_interrupt(), "send Ctrl+C only once");
        assert!(result.try_recv().unwrap().is_err());
        agent.set_ready(true);
        assert!(agent.ready());
        assert!(!agent.interruption_expired());
    }

    #[test]
    fn closing_raw_input_cancels_only_its_child_token() {
        let agent = Agent::default();
        let epoch = CancellationToken::new();
        agent.note_input(epoch.child_token());
        agent.cancel();
        assert!(agent.needs_interrupt());
        assert!(!epoch.is_cancelled());
        agent.set_ready(true);
        assert!(!agent.has_work());
    }

    #[test]
    fn interrupt_during_readline_hides_partial_wrapper_and_releases_reply() {
        let agent = Agent::default();
        agent.set_ready(true);
        let cancel = CancellationToken::new();
        let (r, mut result) = request("id", cancel.clone());
        let wire = agent.begin(r).unwrap();
        assert!(agent.feed(&wire.as_bytes()[..40]).is_empty());
        cancel.cancel();
        assert!(agent.needs_interrupt());
        let shown = agent.feed(b"^C\r\nroot@fixture:~# ");
        assert_eq!(shown, b"^C\r\nroot@fixture:~# ");
        assert!(result.try_recv().unwrap().is_err());
        assert!(!agent.active());
    }

    #[test]
    fn prompt_cannot_swallow_a_pending_interrupt() {
        let agent = Agent::default();
        agent.note_input(CancellationToken::new());
        agent.cancel();
        agent.set_ready(true);
        assert!(!agent.ready());
        assert!(agent.needs_interrupt());
        agent.set_ready(true);
        assert!(agent.ready());

        let (r, _) = request("sleep 60", CancellationToken::new());
        agent.begin(r).unwrap();
        agent.cancel();
        agent.set_ready(true);
        assert!(!agent.ready());
        assert!(agent.needs_interrupt());
        agent.set_ready(true);
        assert!(agent.ready());
    }
}

struct Active {
    capture: Capture,
    cancel: CancellationToken,
    reply: Option<oneshot::Sender<Result<Completed, String>>>,
    interrupted: Option<Instant>,
}

#[derive(Default)]
pub struct Agent {
    ready: AtomicBool,
    fish: AtomicBool,
    active: Mutex<Option<Active>>,
    raw: AtomicBool,
    raw_cancel: Mutex<Option<CancellationToken>>,
    raw_interrupted: Mutex<Option<Instant>>,
}

impl Agent {
    pub fn observe_shell(&self, name: &str) {
        match name.trim().rsplit('/').next().unwrap_or("") {
            "fish" => self.fish.store(true, Ordering::Release),
            "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" => self.fish.store(false, Ordering::Release),
            _ => {}
        }
    }

    pub fn at_shell_prompt(&self, line: &str) -> bool {
        crate::shell_cwd::parse_prompt(line).is_some_and(|p| {
            p.probe_ok || line.trim_end().ends_with('❯')
                || (self.fish.load(Ordering::Acquire) && p.host.is_some() && line.trim_end().ends_with('>'))
        })
    }

    pub fn active(&self) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && !self.has_work()
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
        if ready {
            // Interactive shells may abandon the rest of the wrapper on SIGINT,
            // so no completion marker follows. A returned prompt releases the
            // cancelled command without destroying the administrator's terminal.
            let mut active = self.active.lock().unwrap_or_else(|p| p.into_inner());
            if active.as_ref().is_some_and(|a| a.interrupted.is_some()) {
                if let Some(reply) = active.take().and_then(|a| a.reply) {
                    let _ = reply.send(Err("Agent command interrupted".into()));
                }
            }
            drop(active);
            // Do not discard a cancellation before the writer has sent Ctrl+C.
            let awaiting_interrupt = self
                .raw_cancel
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .is_some_and(|c| c.is_cancelled())
                && self
                    .raw_interrupted
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_none();
            if awaiting_interrupt {
                return;
            }
            self.raw.store(false, Ordering::Release);
            *self.raw_cancel.lock().unwrap_or_else(|p| p.into_inner()) = None;
            *self
                .raw_interrupted
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
        }
    }

    pub fn note_input(&self, cancel: CancellationToken) {
        *self.raw_cancel.lock().unwrap_or_else(|p| p.into_inner()) = Some(cancel);
        self.raw.store(true, Ordering::Release);
        self.set_ready(false);
    }

    pub fn has_work(&self) -> bool {
        self.active() || self.raw.load(Ordering::Acquire)
    }

    pub fn begin(&self, request: Request) -> Option<String> {
        let mut active = self.active.lock().unwrap_or_else(|p| p.into_inner());
        let error = if request.cancel.is_cancelled() {
            Some("Agent command cancelled")
        } else if active.is_some() {
            Some("An agent command is already running in this terminal")
        } else if !self.ready.load(Ordering::Acquire) {
            Some("Terminal is busy or is not at a shell prompt; use write_terminal to interact with the foreground application")
        } else if request.command.contains('\0') || request.command.len() > 64 * 1024 {
            Some("Shell command must contain no NUL bytes and be at most 64 KiB")
        } else {
            None
        };
        if let Some(error) = error {
            let _ = request.reply.send(Err(error.into()));
            return None;
        }
        let capture = Capture::for_shell(&request.command, &crate::shell_cwd::nonce(), self.fish.load(Ordering::Acquire));
        let wire = capture.wire.clone();
        *active = Some(Active {
            capture,
            cancel: request.cancel,
            reply: Some(request.reply),
            interrupted: None,
        });
        self.ready.store(false, Ordering::Release);
        Some(wire)
    }

    pub fn feed(&self, bytes: &[u8]) -> Vec<u8> {
        let mut slot = self.active.lock().unwrap_or_else(|p| p.into_inner());
        let Some(active) = slot.as_mut() else {
            return bytes.to_vec();
        };
        let update = active.capture.feed(bytes);
        let mut shown = Vec::new();
        if active.interrupted.is_some() {
            if let Some(waiting) = active.capture.waiting_for_start() {
                let text = crate::core::strip_ansi(&String::from_utf8_lossy(waiting));
                if let Some(prompt) = text
                    .lines()
                    .last()
                    .filter(|line| self.at_shell_prompt(line))
                {
                    // Ctrl+C can cancel readline before the start marker exists.
                    // Discard the partial wrapper echo, keeping the returned prompt.
                    shown.extend_from_slice(b"^C\r\n");
                    shown.extend_from_slice(prompt.as_bytes());
                    if let Some(reply) = active.reply.take() {
                        let _ =
                            reply.send(Err("Agent command interrupted before execution".into()));
                    }
                    *slot = None;
                    return shown;
                }
            }
        }
        if let Some(preamble) = update.preamble {
            shown.extend(crate::pty_command::preamble_modes(&preamble));
            for ch in active.capture.command.chars() {
                match ch {
                    '\n' => shown.extend_from_slice(b"\r\n"),
                    '\t' => shown.push(b'\t'),
                    c if c.is_control() => shown.extend(c.escape_default().to_string().as_bytes()),
                    c => {
                        let mut buf = [0; 4];
                        shown.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                }
            }
            shown.extend_from_slice(b"\r\n");
        }
        shown.extend(update.display);
        if let Some(result) = update.completed {
            if let Some(reply) = active.reply.take() {
                let result = if active.cancel.is_cancelled() {
                    Err("Agent command cancelled".into())
                } else {
                    result
                };
                let _ = reply.send(result);
            }
            *slot = None;
        }
        shown
    }

    pub fn needs_interrupt(&self) -> bool {
        if self.raw.load(Ordering::Acquire)
            && self
                .raw_cancel
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .is_some_and(|c| c.is_cancelled())
        {
            let mut interrupted = self
                .raw_interrupted
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if interrupted.is_none() {
                *interrupted = Some(Instant::now());
                return true;
            }
        }
        let mut slot = self.active.lock().unwrap_or_else(|p| p.into_inner());
        let Some(active) = slot.as_mut() else {
            return false;
        };
        if !active.cancel.is_cancelled() || active.interrupted.is_some() {
            return false;
        }
        active.interrupted = Some(Instant::now());
        if let Some(reply) = active.reply.take() {
            let _ = reply.send(Err("Agent command cancelled by the administrator".into()));
        }
        true
    }

    pub fn cancel(&self) {
        if let Some(active) = self
            .active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            active.cancel.cancel();
        }
        if let Some(cancel) = self
            .raw_cancel
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            cancel.cancel();
        }
    }

    pub fn interruption_expired(&self) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|a| a.interrupted)
            .is_some_and(|at| at.elapsed() >= Duration::from_secs(2))
            || self
                .raw_interrupted
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some_and(|at| at.elapsed() >= Duration::from_secs(2))
    }

    pub fn fail(&self, error: &str) {
        if let Some(mut active) = self.active.lock().unwrap_or_else(|p| p.into_inner()).take() {
            if let Some(reply) = active.reply.take() {
                let _ = reply.send(Err(error.into()));
            }
        }
        self.ready.store(false, Ordering::Release);
        self.raw.store(false, Ordering::Release);
        *self.raw_cancel.lock().unwrap_or_else(|p| p.into_inner()) = None;
        *self
            .raw_interrupted
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }
}

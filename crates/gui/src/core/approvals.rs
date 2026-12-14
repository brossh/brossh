use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub session_id: u64,
    pub profile: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub terminal_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Command(String),
    CreateFile(String),
    CreateDirectory(String),
    RemoveFile(String),
    RemoveDirectory(String),
    Rename { from: String, to: String },
    TerminalInput(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub target: Target,
    pub action: Action,
    pub reason: String,
    pub rollback: Option<String>,
    pub agent: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Pending,
    Running,
    Rejected(String),
    Completed(String),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub proposal: Proposal,
    pub status: Status,
    /// RFC 3339 time of the human's decision (approve or reject).
    pub decided_at: Option<String>,
}

impl Entry {
    pub fn pending(proposal: Proposal) -> Self {
        Self { proposal, status: Status::Pending, decided_at: None }
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[derive(Default)]
pub struct ApprovalQueue {
    entries: BTreeMap<String, Entry>,
    order: Vec<String>,
}

impl ApprovalQueue {
    pub fn propose(&mut self, id: String, proposal: Proposal) -> Result<(), &'static str> {
        if self.entries.contains_key(&id) {
            return Err("duplicate action ID");
        }
        self.order.push(id.clone());
        self.entries.insert(id, Entry::pending(proposal));
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.order.iter().filter_map(|id| self.entries.get(id).map(|entry| (id.as_str(), entry)))
    }

    pub fn claim(&mut self, id: &str, target: &Target, paused: bool) -> Result<Proposal, &'static str> {
        let entry = self.entries.get_mut(id).ok_or("action not found")?;
        if entry.status != Status::Pending { return Err("action is no longer pending"); }
        if paused { return Err("agent actions are paused"); }
        if &entry.proposal.target != target { return Err("action target changed"); }
        entry.status = Status::Running;
        entry.decided_at = Some(now());
        Ok(entry.proposal.clone())
    }

    pub fn reject(&mut self, id: &str, reason: String) -> Result<(), &'static str> {
        let entry = self.entries.get_mut(id).ok_or("action not found")?;
        if entry.status != Status::Pending { return Err("action is no longer pending"); }
        entry.status = Status::Rejected(reason);
        entry.decided_at = Some(now());
        Ok(())
    }

    pub fn finish(&mut self, id: &str, result: Result<String, String>) -> Result<(), &'static str> {
        let entry = self.entries.get_mut(id).ok_or("action not found")?;
        if entry.status != Status::Running { return Err("action is not running"); }
        entry.status = match result { Ok(text) => Status::Completed(text), Err(error) => Status::Failed(error) };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target { session_id: 17, profile: "production".into(), host: "host.example".into(), user: "root".into(), port: 22, terminal_id: None }
    }

    fn proposal() -> Proposal {
        Proposal { target: target(), action: Action::Command("id".into()), reason: "inspect".into(), rollback: None, agent: "mcp:test".into() }
    }

    #[test]
    fn decision_is_bound_to_the_exact_target_and_can_only_be_claimed_once() {
        let mut queue = ApprovalQueue::default();
        let id = "action-1";
        queue.propose(id.into(), proposal()).unwrap();
        let mut changed = target();
        changed.session_id += 1;
        assert!(queue.claim(id, &changed, false).is_err());
        assert!(queue.claim(id, &target(), true).is_err());
        assert_eq!(queue.claim(id, &target(), false).unwrap(), proposal());
        assert!(queue.claim(id, &target(), false).is_err());
        assert!(queue.finish(id, Ok("done".into())).is_ok());
        assert!(queue.finish(id, Ok("again".into())).is_err());
    }

    #[test]
    fn rejection_is_terminal_and_retains_the_reason() {
        let mut queue = ApprovalQueue::default();
        let id = "action-1";
        queue.propose(id.into(), proposal()).unwrap();
        queue.reject(id, "not now".into()).unwrap();
        assert_eq!(queue.get(id).unwrap().status, Status::Rejected("not now".into()));
        assert!(queue.claim(id, &target(), false).is_err());
        assert!(queue.reject(id, "again".into()).is_err());
    }

    #[test]
    fn changing_the_terminal_invalidates_the_proposed_target() {
        let mut queue = ApprovalQueue::default();
        let mut p = proposal();
        p.target.terminal_id = Some("terminal-one".into());
        queue.propose("action-1".into(), p.clone()).unwrap();
        let mut changed = p.target;
        changed.terminal_id = Some("terminal-two".into());
        assert!(queue.claim("action-1", &changed, false).is_err());
    }

    #[test]
    fn proposals_are_shown_in_arrival_order() {
        let mut queue = ApprovalQueue::default();
        queue.propose("z-first".into(), proposal()).unwrap();
        queue.propose("a-second".into(), proposal()).unwrap();
        assert_eq!(queue.entries().map(|(id, _)| id).collect::<Vec<_>>(), ["z-first", "a-second"]);
    }
}

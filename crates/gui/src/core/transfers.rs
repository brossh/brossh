use super::*;

pub(super) fn transfer_info(j: &crate::transfers::Job) -> api::QueuedTransferInfo {
    use crate::transfers::{Direction, IfExists, JobState};
    let (state, error) = match &j.state {
        JobState::Queued => ("queued", None),
        JobState::Paused => ("paused", None),
        JobState::Running => ("running", None),
        JobState::Done => ("done", None),
        JobState::Failed(e) => ("failed", Some(e.clone())),
        JobState::TargetExists => ("target_exists", None),
    };
    api::QueuedTransferInfo {
        id: j.id,
        session_id: j.session_id,
        direction: match j.direction {
            Direction::Upload => "upload",
            Direction::Download => "download",
        }
        .into(),
        local_path: j.local.display().to_string(),
        remote_path: j.remote.clone(),
        state: state.into(),
        error,
        if_exists: match j.if_exists {
            IfExists::Ask => "ask",
            IfExists::Overwrite => "overwrite",
            IfExists::Fail => "fail",
        }
        .into(),
        size: j.size,
        done: j.done,
        elapsed_secs: j.elapsed.as_secs_f64(),
        bytes_per_sec: j.speed,
    }
}



impl Core {
    pub(super) fn transfer_failure_notification(state: &str, remote: &str) -> Option<(String, String)> {
        let reason = audit::observe(
            state.strip_prefix("failed: "),
            "sftp",
            "transfer_failure_notification",
            file!(),
            line!(),
        )?;
        Some(("Transfer failed".into(), format!("{remote}: {reason}")))
    }

    
    
    pub fn transfers(&self) -> &Arc<TransferQueue> {
        &self.transfers
    }

    
    
}

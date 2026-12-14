














use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use ssh_transport::{SftpClient, SshSession};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Upload,
    Download,
}

impl Direction {
    fn index(self) -> usize {
        match self {
            Direction::Upload => 0,
            Direction::Download => 1,
        }
    }
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IfExists {
    #[default]
    Ask,
    Overwrite,
    Fail,
}

impl IfExists {
    pub const ALL: [IfExists; 3] = [IfExists::Ask, IfExists::Overwrite, IfExists::Fail];


    pub fn icon(self) -> &'static str {
        match self { Self::Ask => crate::icons::HELP, Self::Overwrite => crate::icons::SHIELD, Self::Fail => crate::icons::XMARK }
    }

    pub fn label(self) -> &'static str {
        match self {
            IfExists::Ask => "Ask if file exists",
            IfExists::Overwrite => "Overwrite if file exists",
            IfExists::Fail => "Fail if file exists",
        }
    }
}

#[cfg(feature = "smb")]
fn smb_outcome(result: Result<Option<JobState>, String>, cancelled: bool) -> Option<Result<Option<JobState>, String>> {
    if cancelled && !matches!(&result, Ok(None) | Ok(Some(JobState::Failed(_)))) {
        None
    } else {
        Some(result)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobState {
    Queued,
    Paused,
    Running,
    Done,
    Failed(String),

    TargetExists,
}

impl JobState {
    pub fn label(&self) -> String {
        match self {
            JobState::Queued => "Queued".into(),
            JobState::Paused => "Paused".into(),
            JobState::Running => "Transferring".into(),
            JobState::Done => "Done".into(),
            JobState::Failed(e) => format!("Failed: {e}"),
            JobState::TargetExists => "Target exists".into(),
        }
    }
    pub fn finished(&self) -> bool {
        matches!(self, JobState::Done | JobState::Failed(_))
    }
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: u64,
    pub session_id: u64,
    pub direction: Direction,
    pub local: PathBuf,
    pub remote: String,
    pub state: JobState,
    pub if_exists: IfExists,

    pub size: Option<u64>,

    pub done: u64,
    pub created: SystemTime,

    pub elapsed: Duration,

    pub speed: f64,

    pub origin: Option<String>,

    pub unseen: bool,
}

impl Job {
    pub fn destination_name(&self) -> String {
        match self.direction {
            Direction::Upload => self.remote.rsplit('/').next().unwrap_or_default().to_owned(),
            Direction::Download => self.local.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default(),
        }
    }
}


pub type SessionLookup = Arc<dyn Fn(u64) -> Option<SshSession> + Send + Sync>;


type OnChange = Arc<dyn Fn(bool) + Send + Sync>;

struct Running {
    id: u64,
    token: CancellationToken,
}

#[derive(Default)]
struct Inner {
    jobs: Vec<Job>,
    next_id: u64,
    running: [Option<Running>; 2],

    clients: HashMap<u64, Arc<SftpClient>>,
    #[cfg(feature = "smb")]
    smb_clients: HashMap<u64, std::sync::Weak<crate::smb_transfer::SmbTransfer>>,
}

pub struct TransferQueue {
    inner: Mutex<Inner>,
    wake: [Arc<Notify>; 2],
    sessions: SessionLookup,

    on_change: Mutex<Option<OnChange>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    NoSuchJob,

    NotApplicable(&'static str),
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            match self {
                QueueError::NoSuchJob => f.write_str("no such transfer"),
                QueueError::NotApplicable(why) => f.write_str(why),
            },
            "gui",
            "fmt",
            file!(),
            line!(),
        )
    }
}

impl TransferQueue {

    pub fn new(rt: &tokio::runtime::Handle, sessions: SessionLookup) -> Arc<Self> {
        let q = Arc::new(Self {
            inner: Mutex::new(Inner::default()),
            wake: [Arc::new(Notify::new()), Arc::new(Notify::new())],
            sessions,
            on_change: Mutex::new(None),
        });
        for direction in [Direction::Upload, Direction::Download] {
            let weak = Arc::downgrade(&q);
            rt.spawn(async move {
                loop {
                    let Some(q) = weak.upgrade() else { return };
                    match q.next_job(direction) {
                        Some((job, token)) => q.run(job, token).await,
                        None => {

                            let wake = q.wake[direction.index()].clone();
                            drop(q);
                            wake.notified().await;
                        }
                    }
                }
            });
        }
        q
    }


    pub fn set_on_change(&self, f: impl Fn(bool) + Send + Sync + 'static) {
        *lock(&self.on_change) = Some(Arc::new(f));
    }

    fn changed(&self, state: bool) {
        let f = lock(&self.on_change).clone();
        if let Some(f) = f {
            f(state);
        }
    }

    pub fn jobs(&self) -> Vec<Job> {
        lock(&self.inner).jobs.clone()
    }


    pub fn tag_origin(&self, id: u64, origin: String) {
        if let Some(job) = lock(&self.inner).jobs.iter_mut().find(|j| j.id == id) {
            job.origin = Some(origin);
            job.unseen = true;
        }
    }


    pub fn mark_seen(&self, id: u64) {
        if let Some(job) = lock(&self.inner).jobs.iter_mut().find(|j| j.id == id) {
            job.unseen = false;
        }
    }

    pub fn enqueue(
        &self,
        session_id: u64,
        direction: Direction,
        local: PathBuf,
        remote: String,
        if_exists: IfExists,
        paused: bool,
    ) -> u64 {
        let id = {
            let mut g = lock(&self.inner);
            g.next_id += 1;
            let id = g.next_id;
            g.jobs.push(Job {
                id,
                session_id,
                direction,
                local,
                remote,
                state: if paused {
                    JobState::Paused
                } else {
                    JobState::Queued
                },
                if_exists,
                size: None,
                done: 0,
                created: SystemTime::now(),
                elapsed: Duration::ZERO,
                speed: 0.0,
                origin: None,
                unseen: false,
            });
            id
        };
        self.wake[direction.index()].notify_one();
        self.changed(true);
        id
    }


    pub fn pause(&self, id: u64) -> Result<(), QueueError> {
        let mut g = lock(&self.inner);
        let idx = audit::observe(
            g.jobs
                .iter()
                .position(|j| j.id == id)
                .ok_or(QueueError::NoSuchJob),
            "gui",
            "pause",
            file!(),
            line!(),
        )?;
        match g.jobs[idx].state {
            JobState::Queued => g.jobs[idx].state = JobState::Paused,
            JobState::Running => {
                g.jobs[idx].state = JobState::Paused;
                let d = g.jobs[idx].direction.index();
                if let Some(r) = g.running[d].as_ref().filter(|r| r.id == id) {
                    r.token.cancel();
                }
            }
            _ => {
                return audit::observe(
                    Err(QueueError::NotApplicable(
                        "only a queued or running transfer can be paused",
                    )),
                    "gui",
                    "pause",
                    file!(),
                    line!(),
                );
            }
        }
        drop(g);
        self.changed(true);
        audit::observe(Ok(()), "gui", "pause", file!(), line!())
    }



    pub fn start(&self, id: u64) -> Result<(), QueueError> {
        let direction = {
            let mut g = lock(&self.inner);
            let job = audit::observe(
                g.jobs
                    .iter_mut()
                    .find(|j| j.id == id)
                    .ok_or(QueueError::NoSuchJob),
                "gui",
                "start",
                file!(),
                line!(),
            )?;
            match job.state {
                JobState::Paused => {}
                JobState::TargetExists => job.if_exists = IfExists::Overwrite,
                JobState::Failed(_) => job.done = 0,
                _ => {
                    return audit::observe(
                        Err(QueueError::NotApplicable(
                            "only a paused, failed or waiting transfer can be started",
                        )),
                        "gui",
                        "start",
                        file!(),
                        line!(),
                    );
                }
            }
            job.state = JobState::Queued;
            job.direction
        };
        self.wake[direction.index()].notify_one();
        self.changed(true);
        audit::observe(Ok(()), "gui", "start", file!(), line!())
    }


    pub fn rename_with_timestamp(&self, id: u64) -> Result<(), QueueError> {
        let direction = {
            let mut inner = lock(&self.inner);
            let job = inner.jobs.iter_mut().find(|job| job.id == id).ok_or(QueueError::NoSuchJob)?;
            if job.state != JobState::TargetExists {
                return Err(QueueError::NotApplicable("only a transfer waiting for its destination can be renamed"));
            }
            let original = job.destination_name();
            if original.is_empty() || matches!(original.as_str(), "." | "..") {
                return Err(QueueError::NotApplicable("the destination has no file name"));
            }
            let name = format!("{}_{}", chrono::Local::now().format("%Y-%m-%d_%H-%M-%S-%3f"), original);
            match job.direction {
                Direction::Upload => {
                    job.remote = ssh_transport::sftp::join_remote(&ssh_transport::sftp::parent_remote(&job.remote), &name);
                }
                Direction::Download => job.local.set_file_name(name),
            }
            // Renaming starts a fresh destination and must never confirm overwrite.
            job.if_exists = IfExists::Ask;
            job.done = 0;
            job.size = None;
            job.elapsed = Duration::ZERO;
            job.speed = 0.0;
            job.state = JobState::Queued;
            job.direction
        };
        self.wake[direction.index()].notify_one();
        self.changed(true);
        Ok(())
    }

    pub fn remove(&self, id: u64) -> Result<(), QueueError> {
        let mut g = lock(&self.inner);
        let idx = audit::observe(
            g.jobs
                .iter()
                .position(|j| j.id == id)
                .ok_or(QueueError::NoSuchJob),
            "gui",
            "remove",
            file!(),
            line!(),
        )?;
        let job = g.jobs.remove(idx);
        if let Some(r) = g.running[job.direction.index()]
            .as_ref()
            .filter(|r| r.id == id)
        {
            r.token.cancel();
        }
        drop(g);
        self.changed(true);
        audit::observe(Ok(()), "gui", "remove", file!(), line!())
    }


    pub fn pause_all(&self, direction: Direction) {
        let ids: Vec<u64> = lock(&self.inner)
            .jobs
            .iter()
            .filter(|j| {
                j.direction == direction && matches!(j.state, JobState::Queued | JobState::Running)
            })
            .map(|j| j.id)
            .collect();
        for id in ids {
            let _ = self.pause(id);
        }
    }


    pub fn start_all(&self, direction: Direction) {
        let ids: Vec<u64> = lock(&self.inner)
            .jobs
            .iter()
            .filter(|j| j.direction == direction && j.state == JobState::Paused)
            .map(|j| j.id)
            .collect();
        for id in ids {
            let _ = self.start(id);
        }
    }


    pub fn set_if_exists(&self, id: u64, policy: IfExists) -> Result<(), QueueError> {
        let mut g = lock(&self.inner);
        let job = audit::observe(
            g.jobs
                .iter_mut()
                .find(|j| j.id == id)
                .ok_or(QueueError::NoSuchJob),
            "gui",
            "set_if_exists",
            file!(),
            line!(),
        )?;
        if job.state == JobState::Running {
            return audit::observe(
                Err(QueueError::NotApplicable(
                    "a running transfer keeps its policy",
                )),
                "gui",
                "set_if_exists",
                file!(),
                line!(),
            );
        }
        job.if_exists = policy;
        drop(g);
        self.changed(true);
        audit::observe(Ok(()), "gui", "set_if_exists", file!(), line!())
    }


    pub fn clear_finished(&self, direction: Direction) {
        lock(&self.inner)
            .jobs
            .retain(|j| j.direction != direction || !j.state.finished());
        self.changed(true);
    }


    pub fn shift(&self, id: u64, delta: i32) -> Result<(), QueueError> {
        let mut g = lock(&self.inner);
        let idx = audit::observe(
            g.jobs
                .iter()
                .position(|j| j.id == id)
                .ok_or(QueueError::NoSuchJob),
            "gui",
            "shift",
            file!(),
            line!(),
        )?;
        let dir = g.jobs[idx].direction;
        let same: Vec<usize> = (0..g.jobs.len())
            .filter(|&i| g.jobs[i].direction == dir)
            .collect();
        let pos = same.iter().position(|&i| i == idx).unwrap_or(0) as i32;
        let target = pos + delta;
        if target < 0 || target as usize >= same.len() {
            return Ok(());
        }
        g.jobs.swap(idx, same[target as usize]);
        drop(g);
        self.changed(true);
        audit::observe(Ok(()), "gui", "shift", file!(), line!())
    }


    pub fn drop_session(&self, session_id: u64) {
        let mut inner = lock(&self.inner);
        inner.clients.remove(&session_id);
        #[cfg(feature = "smb")]
        inner.smb_clients.remove(&session_id);
    }

    #[cfg(feature = "smb")]
    pub(crate) fn register_smb(&self, session_id: u64, client: Arc<crate::smb_transfer::SmbTransfer>) {
        lock(&self.inner).smb_clients.insert(session_id, Arc::downgrade(&client));
    }

    #[cfg(feature = "smb")]
    pub(crate) fn close_smb_session(&self, session_id: u64) {
        let mut inner = lock(&self.inner);
        inner.smb_clients.remove(&session_id);
        let ids: Vec<u64> = inner.jobs.iter().filter(|job| job.session_id == session_id && !job.state.finished()).map(|job| job.id).collect();
        for running in inner.running.iter().flatten() {
            if ids.contains(&running.id) { running.token.cancel(); }
        }
        for job in &mut inner.jobs {
            if ids.contains(&job.id) { job.state = JobState::Failed("SMB tab closed".into()); }
        }
        drop(inner);
        self.changed(true);
    }


    fn next_job(&self, direction: Direction) -> Option<(Job, CancellationToken)> {
        let mut g = lock(&self.inner);
        if g.running[direction.index()].is_some() {
            return None;
        }
        let job = audit::observe(
            g.jobs
                .iter_mut()
                .find(|j| j.direction == direction && j.state == JobState::Queued),
            "gui",
            "next_job",
            file!(),
            line!(),
        )?;
        job.state = JobState::Running;
        let job = job.clone();
        let token = CancellationToken::new();
        g.running[direction.index()] = Some(Running {
            id: job.id,
            token: token.clone(),
        });
        Some((job, token))
    }

    fn update(&self, id: u64, f: impl FnOnce(&mut Job)) {
        if let Some(j) = lock(&self.inner).jobs.iter_mut().find(|j| j.id == id) {
            f(j);
        }
    }

    async fn client(&self, session_id: u64) -> Result<Arc<SftpClient>, String> {
        if let Some(c) = lock(&self.inner).clients.get(&session_id).cloned() {
            return Ok(c);
        }
        let session = audit::observe(
            (self.sessions)(session_id).ok_or("the session is closed"),
            "gui",
            "client",
            file!(),
            line!(),
        )?;
        let client = Arc::new(audit::observe(
            audit::observe(
                session.sftp().await.map_err(|e| e.to_string()),
                "gui",
                "client",
                file!(),
                line!(),
            ),
            "gui",
            "client",
            file!(),
            line!(),
        )?);
        lock(&self.inner).clients.insert(session_id, client.clone());
        audit::observe(Ok(client), "gui", "client", file!(), line!())
    }

    async fn run(&self, job: Job, token: CancellationToken) {
        self.changed(true);
        #[cfg(feature = "smb")]
        let smb = lock(&self.inner).smb_clients.get(&job.session_id).and_then(std::sync::Weak::upgrade);
        #[cfg(not(feature = "smb"))]
        let smb: Option<()> = None;
        #[cfg(feature = "smb")]
        let outcome = if let Some(smb) = smb {
            let result = smb.transfer(&job, token.clone()).await;
            if matches!(&result, Ok(None)) {
                if let Ok(metadata) = tokio::fs::metadata(&job.local).await {
                    self.update(job.id, |queued| { queued.size = Some(metadata.len()); queued.done = metadata.len(); });
                }
            }
            smb_outcome(result, token.is_cancelled())
        } else { tokio::select! {
            r = self.transfer(&job) => Some(r),
            _ = token.cancelled() => None,
        }};
        #[cfg(not(feature = "smb"))]
        let outcome = { let _ = smb; tokio::select! {
            r = self.transfer(&job) => Some(r),
            _ = token.cancelled() => None,
        }};
        {
            let mut g = lock(&self.inner);
            g.running[job.direction.index()] = None;

            if let Some(r) = outcome {
                let state = match audit::observe(r, "gui", "run", file!(), line!()) {
                    Ok(Some(state)) => state,
                    Ok(None) => JobState::Done,
                    Err(e) => {

                        g.clients.remove(&job.session_id);
                        JobState::Failed(e)
                    }
                };
                if let Some(j) = g.jobs.iter_mut().find(|j| j.id == job.id) {
                    j.state = state;
                }
            }
        }
        self.changed(true);
    }


    async fn transfer(&self, job: &Job) -> Result<Option<JobState>, String> {
        let client = audit::observe(
            self.client(job.session_id).await,
            "gui",
            "transfer",
            file!(),
            line!(),
        )?;


        let at_destination = match job.direction {
            Direction::Upload => client.stat(&job.remote).await.ok().map(|s| s.size),
            Direction::Download => tokio::fs::metadata(&job.local).await.ok().map(|m| m.len()),
        };
        let mut offset = 0;
        if let Some(existing) = at_destination {
            if job.done > 0 {
                offset = existing.min(job.done);
            } else {
                match job.if_exists {
                    IfExists::Ask => return Ok(Some(JobState::TargetExists)),
                    IfExists::Fail => {
                        return Ok(Some(JobState::Failed("the target file exists".into())));
                    }
                    IfExists::Overwrite => {}
                }
            }
        }
        let started = Instant::now();
        let base_elapsed = job.elapsed;
        let mut last_tick = Instant::now();
        let id = job.id;
        let mut progress = |done: u64, total: Option<u64>| {
            let secs = started.elapsed().as_secs_f64();
            let speed = if secs > 0.0 {
                (done.saturating_sub(offset)) as f64 / secs
            } else {
                0.0
            };
            self.update(id, |j| {
                j.done = done;
                j.size = total.or(j.size);
                j.elapsed = base_elapsed + started.elapsed();
                j.speed = speed;
            });
            if last_tick.elapsed() > Duration::from_millis(200) {
                last_tick = Instant::now();
                self.changed(false);
            }
        };
        let r = match job.direction {
            Direction::Upload => {
                client
                    .upload_from(&job.local, &job.remote, offset, &mut progress)
                    .await
            }
            Direction::Download => {
                client
                    .download_from(&job.remote, &job.local, offset, &mut progress)
                    .await
            }
        };
        audit::observe(
            audit::observe(
                r.map(|_| None).map_err(|e| e.to_string()),
                "gui",
                "transfer",
                file!(),
                line!(),
            ),
            "gui",
            "transfer",
            file!(),
            line!(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue() -> (tokio::runtime::Runtime, Arc<TransferQueue>) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("rt");

        let q = TransferQueue::new(rt.handle(), Arc::new(|_| None));
        (rt, q)
    }

    fn settle() {
        std::thread::sleep(Duration::from_millis(100));
    }

    #[cfg(feature = "smb")]
    #[test]
    fn unknown_publication_remains_failed_after_pause() {
        let (_rt, q) = queue();
        let id = q.enqueue(1, Direction::Upload, "/tmp/source".into(), "/destination".into(), IfExists::Overwrite, true);
        let message = "SMB publication result is unknown; check destination".to_owned();
        let outcome = smb_outcome(Ok(Some(JobState::Failed(message.clone()))), true);
        let Some(Ok(Some(state))) = outcome else { panic!("unknown result must survive cancellation"); };
        q.update(id, |job| job.state = state);
        settle();
        assert_eq!(q.jobs().iter().find(|job| job.id == id).unwrap().state, JobState::Failed(message));
        assert!(smb_outcome(Err("Transfer cancelled".into()), true).is_none());
    }

    #[test]
    fn timestamp_rename_rejects_non_conflicts_without_changing_the_job() {
        let (_rt, q) = queue();
        let id = q.enqueue(1, Direction::Upload, "/local/report.txt".into(), "/remote/report.txt".into(), IfExists::Ask, true);
        assert_eq!(q.rename_with_timestamp(999), Err(QueueError::NoSuchJob));
        assert_eq!(q.rename_with_timestamp(id), Err(QueueError::NotApplicable("only a transfer waiting for its destination can be renamed")));
        let job = q.jobs().pop().unwrap();
        assert_eq!(job.local, PathBuf::from("/local/report.txt"));
        assert_eq!(job.remote, "/remote/report.txt");
        assert_eq!(job.state, JobState::Paused);
    }

    #[test]
    fn paused_jobs_wait_and_state_rules_hold() {
        let (_rt, q) = queue();
        let a = q.enqueue(
            1,
            Direction::Upload,
            "/tmp/a".into(),
            "/r/a".into(),
            IfExists::Ask,
            true,
        );
        let b = q.enqueue(
            1,
            Direction::Download,
            "/tmp/b".into(),
            "/r/b".into(),
            IfExists::Fail,
            true,
        );
        settle();
        assert!(
            q.jobs().iter().all(|j| j.state == JobState::Paused),
            "enqueued paused, nothing runs"
        );
        assert_eq!(
            q.pause(a),
            Err(QueueError::NotApplicable(
                "only a queued or running transfer can be paused"
            ))
        );
        q.shift(b, -1).expect("shift");
        assert_eq!(q.remove(99), Err(QueueError::NoSuchJob));
        q.remove(a).expect("remove");
        assert_eq!(q.jobs().len(), 1);
    }

    #[test]
    fn a_started_job_runs_and_reports_why_it_failed() {
        let (_rt, q) = queue();
        let changes = Arc::new(Mutex::new(0));
        let c2 = changes.clone();
        q.set_on_change(move |_| *lock(&c2) += 1);
        let a = q.enqueue(
            7,
            Direction::Upload,
            "/tmp/a".into(),
            "/r/a".into(),
            IfExists::Ask,
            true,
        );
        q.start(a).expect("start");
        settle();
        let job = q.jobs().into_iter().find(|j| j.id == a).expect("job");
        assert_eq!(job.state, JobState::Failed("the session is closed".into()));
        assert!(
            *lock(&changes) >= 3,
            "enqueue, start, run and finish are announced"
        );
        q.start(a).expect("a failed job can be started again");
        settle();
        q.clear_finished(Direction::Upload);
        assert!(q.jobs().is_empty());
    }

    #[test]
    fn pause_all_and_start_all_cover_one_direction() {
        let (_rt, q) = queue();
        q.enqueue(
            1,
            Direction::Download,
            "/tmp/a".into(),
            "/r/a".into(),
            IfExists::Ask,
            true,
        );
        q.enqueue(
            1,
            Direction::Download,
            "/tmp/b".into(),
            "/r/b".into(),
            IfExists::Ask,
            true,
        );
        let up = q.enqueue(
            1,
            Direction::Upload,
            "/tmp/c".into(),
            "/r/c".into(),
            IfExists::Ask,
            true,
        );
        q.start_all(Direction::Download);
        settle();
        let jobs = q.jobs();
        assert!(jobs
            .iter()
            .filter(|j| j.direction == Direction::Download)
            .all(|j| matches!(j.state, JobState::Failed(_))));
        assert_eq!(
            jobs.iter().find(|j| j.id == up).expect("up").state,
            JobState::Paused,
            "other direction untouched"
        );
    }
}

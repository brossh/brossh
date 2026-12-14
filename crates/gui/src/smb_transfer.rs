use crate::transfers::{Direction, IfExists, Job, JobState};
use std::{
    io::{Read, Write},
    path::{Component, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

pub struct SmbNative {
    server: String,
    share: String,
    username: String,
    password: zeroize::Zeroizing<String>,
    workgroup: String,
}

pub(crate) struct SmbTransfer {
    native: Arc<SmbNative>,
    fs: Arc<crate::remote_fs::RemoteFilesystem>,
}

impl SmbTransfer {
    pub(crate) fn new(native: Arc<SmbNative>, fs: Arc<crate::remote_fs::RemoteFilesystem>) -> Self {
        Self { native, fs }
    }

    pub(crate) async fn transfer(
        self: Arc<Self>,
        job: &Job,
        cancel: CancellationToken,
    ) -> Result<Option<JobState>, String> {
        if cancel.is_cancelled() {
            return Err("Transfer cancelled".into());
        }
        match job.direction {
            Direction::Upload => {
                publish(
                    &self.fs,
                    self.native.clone(),
                    UploadSource::Path(job.local.clone()),
                    &job.remote,
                    job.if_exists,
                    cancel,
                )
                .await
            }
            Direction::Download => {
                if job.if_exists != IfExists::Overwrite
                    && tokio::fs::try_exists(&job.local)
                        .await
                        .map_err(|error| error.to_string())?
                {
                    return Ok(Some(existing(job.if_exists)));
                }
                let parent = job
                    .local
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let temp = tempfile::Builder::new()
                    .prefix(".brossh-download-")
                    .tempfile_in(parent)
                    .map_err(|error| error.to_string())?;
                let mut file =
                    tokio::fs::File::from_std(temp.reopen().map_err(|error| error.to_string())?);
                let temp = temp.into_temp_path();
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err("Transfer cancelled".into()),
                    result = self.fs.download_to(&job.remote, &mut file) => result.map_err(|error| error.to_string())?,
                };
                file.sync_all().await.map_err(|error| error.to_string())?;
                drop(file);
                if cancel.is_cancelled() {
                    return Err("Transfer cancelled".into());
                }
                let saved = if job.if_exists == IfExists::Overwrite {
                    temp.persist(&job.local)
                } else {
                    temp.persist_noclobber(&job.local)
                };
                match saved {
                    Ok(_) => Ok(None),
                    Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                        Ok(Some(existing(job.if_exists)))
                    }
                    Err(error) => Err(error.error.to_string()),
                }
            }
        }
    }
}

pub(crate) enum UploadSource {
    Path(PathBuf),
    File(std::fs::File),
    Bytes(Vec<u8>),
}

impl UploadSource {
    fn reader(&self) -> std::io::Result<Box<dyn Read + Send>> {
        match self {
            Self::Path(path) => Ok(Box::new(std::fs::File::open(path)?)),
            Self::File(file) => Ok(Box::new(file.try_clone()?)),
            Self::Bytes(bytes) => Ok(Box::new(std::io::Cursor::new(bytes.clone()))),
        }
    }
}

pub(crate) async fn publish(
    fs: &crate::remote_fs::RemoteFilesystem,
    native: Arc<SmbNative>,
    source: UploadSource,
    remote_path: &str,
    policy: IfExists,
    cancel: CancellationToken,
) -> Result<Option<JobState>, String> {
    let source = Arc::new(source);
    validate_remote(&remote_path)?;
    if policy != IfExists::Overwrite && fs.stat(&remote_path).await.is_ok() {
        return Ok(Some(existing(policy)));
    }
    let parent = remote_path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("");
    let mut prepared = None;
    for _ in 0..16 {
        let temp = format!(
            "{parent}/.brossh-upload-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let source = source.clone();
        let remote = temp.clone();
        let claimed = Arc::new(AtomicBool::new(false));
        let write_claimed = claimed.clone();
        let native = native.clone();
        let write_cancel = cancel.clone();
        let result = tokio::task::spawn_blocking(move || {
            let input = source.reader().map_err(|error| error.to_string())?;
            native.write(
                input,
                &remote,
                IfExists::Fail,
                &write_cancel,
                Some(&write_claimed),
            )
        })
        .await
        .map_err(|error| format!("SMB upload worker failed: {error}"))
        .and_then(|result| result);
        let owned = claimed.load(Ordering::Acquire);
        if matches!(&result, Ok(None)) && !cancel.is_cancelled() {
            prepared = Some(temp);
            break;
        }
        if owned {
            let _ = fs.remove_file(&temp).await;
        }
        if cancel.is_cancelled() {
            return Err("Transfer cancelled".into());
        }
        match result {
            Ok(Some(JobState::Failed(_))) if !owned => continue,
            Err(error) => return Err(error),
            _ => return Err("Could not create temporary SMB upload file".into()),
        }
    }
    let temp = prepared.ok_or("Could not allocate a unique temporary SMB upload file")?;
    let result = native
        .rename_cancellable(&temp, &remote_path, policy == IfExists::Overwrite, &cancel)
        .await;
    match result {
        Ok(()) => Ok(None),
        Err(crate::smb_atomic::RenameFailure::Unknown(message)) => {
            Ok(Some(JobState::Failed(message)))
        }
        Err(crate::smb_atomic::RenameFailure::Before(error)) => {
            let _ = fs.remove_file(&temp).await;
            if cancel.is_cancelled() {
                Err("Transfer cancelled".into())
            } else if policy != IfExists::Overwrite && fs.stat(&remote_path).await.is_ok() {
                Ok(Some(existing(policy)))
            } else {
                Err(error)
            }
        }
    }
}

impl SmbNative {
    pub(crate) async fn list_safe(
        self: Arc<Self>,
        directory: String,
        alive: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<Vec<(String, ssh_transport::EntryKind)>, String> {
        tokio::task::spawn_blocking(move || {
            let credentials = remotefs_smb::PavaoSmbCredentials::default()
                .server(&self.server)
                .share(&self.share)
                .username(&self.username)
                .password(self.password.as_str())
                .workgroup(&self.workgroup);
            let fs = remotefs_smb::PavaoSmbFs::try_new(
                credentials,
                remotefs_smb::PavaoSmbOptions::default(),
            )
            .map_err(|error| error.to_string())?;
            fs.client()
                .set_timeout(Duration::from_secs(8))
                .map_err(|error| error.to_string())?;
            let mut out = Vec::new();
            for entry in fs
                .client()
                .list_dir(&directory)
                .map_err(|error| error.to_string())?
            {
                if !alive() {
                    return Err("SMB tab closed".into());
                }
                let name = entry.name().to_owned();
                if name == "." || name == ".." {
                    continue;
                }
                if !crate::smb_folder::safe_name(&name) {
                    return Err(format!("Unsafe SMB entry name: {name:?}"));
                }
                let kind = match entry.get_type() {
                    pavao::SmbDirentType::Link => ssh_transport::EntryKind::Symlink,
                    pavao::SmbDirentType::Dir | pavao::SmbDirentType::File => {
                        let path = format!("{}/{}", directory.trim_end_matches('/'), name);
                        let mode = fs
                            .client()
                            .stat(&path)
                            .map_err(|error| error.to_string())?
                            .mode;
                        if mode.is_dir() {
                            ssh_transport::EntryKind::Directory
                        } else if mode.is_file() {
                            ssh_transport::EntryKind::File
                        } else if mode.is_symlink() {
                            ssh_transport::EntryKind::Symlink
                        } else {
                            ssh_transport::EntryKind::Other
                        }
                    }
                    _ => ssh_transport::EntryKind::Other,
                };
                out.push((name, kind));
            }
            Ok(out)
        })
        .await
        .map_err(|error| format!("SMB directory worker failed: {error}"))?
    }
    pub(crate) fn new(
        server: String,
        share: String,
        username: String,
        password: String,
        workgroup: String,
    ) -> Self {
        Self {
            server,
            share,
            username,
            password: zeroize::Zeroizing::new(password),
            workgroup,
        }
    }

    pub(crate) fn write(
        &self,
        mut input: impl Read,
        remote: &str,
        policy: IfExists,
        cancel: &CancellationToken,
        claimed: Option<&AtomicBool>,
    ) -> Result<Option<JobState>, String> {
        validate_remote(remote)?;
        if cancel.is_cancelled() {
            return Err("Transfer cancelled".into());
        }
        let credentials = remotefs_smb::PavaoSmbCredentials::default()
            .server(&self.server)
            .share(&self.share)
            .username(&self.username)
            .password(self.password.as_str())
            .workgroup(&self.workgroup);
        let fs = remotefs_smb::PavaoSmbFs::try_new(
            credentials,
            remotefs_smb::PavaoSmbOptions::default(),
        )
        .map_err(|error| error.to_string())?;
        fs.client()
            .set_timeout(Duration::from_secs(8))
            .map_err(|error| error.to_string())?;
        let overwrite = policy == IfExists::Overwrite;
        let options = pavao::SmbOpenOptions::default()
            .write(true)
            .create(true)
            .exclusive(!overwrite)
            .truncate(overwrite);
        let mut output = match fs.client().open_with(remote, options) {
            Ok(file) => {
                if let Some(claimed) = claimed {
                    claimed.store(true, Ordering::Release);
                }
                file
            }
            Err(pavao::SmbError::Io(error))
                if error.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                return Ok(Some(existing(policy)))
            }
            Err(error) => return Err(error.to_string()),
        };
        let mut buffer = [0; 64 * 1024];
        loop {
            if cancel.is_cancelled() {
                return Err("Transfer cancelled".into());
            }
            let n = input.read(&mut buffer).map_err(|error| error.to_string())?;
            if n == 0 {
                break;
            }
            output
                .write_all(&buffer[..n])
                .map_err(|error| error.to_string())?;
        }
        output.flush().map_err(|error| error.to_string())?;
        Ok(None)
    }

    pub(crate) async fn rename(&self, from: &str, to: &str, replace: bool) -> Result<(), String> {
        crate::smb_atomic::rename(
            &self.server,
            &self.share,
            &self.username,
            self.password.as_str(),
            &self.workgroup,
            from,
            to,
            replace,
        )
        .await
    }

    async fn rename_cancellable(
        &self,
        from: &str,
        to: &str,
        replace: bool,
        cancel: &CancellationToken,
    ) -> Result<(), crate::smb_atomic::RenameFailure> {
        crate::smb_atomic::rename_cancellable(
            &self.server,
            &self.share,
            &self.username,
            self.password.as_str(),
            &self.workgroup,
            from,
            to,
            replace,
            Some(cancel),
        )
        .await
    }
}

fn existing(policy: IfExists) -> JobState {
    if policy == IfExists::Ask {
        JobState::TargetExists
    } else {
        JobState::Failed("the target file exists".into())
    }
}

fn validate_remote(remote: &str) -> Result<(), String> {
    let path = PathBuf::from(remote);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::Prefix(_)))
        || remote.contains('\0')
    {
        return Err("Invalid SMB path".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conflicts_and_paths_are_checked_without_overwriting() {
        assert_eq!(existing(IfExists::Ask), JobState::TargetExists);
        assert!(matches!(existing(IfExists::Fail), JobState::Failed(_)));
        assert!(validate_remote("/dir/file").is_ok());
        for bad in ["../escape", "/dir/../escape", "/bad\0path"] {
            assert!(validate_remote(bad).is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires writable Samba guest share on 127.0.0.1:38767/share"]
    async fn live_queue_streams_and_obeys_conflict_policies() {
        use crate::remote_fs::{Backend, RemoteFilesystem};
        let fs = Arc::new(
            RemoteFilesystem::connect(Backend::Smb {
                server: "smb://127.0.0.1:38767".into(),
                share: "/share".into(),
                username: "guest".into(),
                password: String::new(),
                workgroup: "WORKGROUP".into(),
            })
            .await
            .unwrap(),
        );
        let transfer = Arc::new(SmbTransfer::new(fs.smb_native().unwrap(), fs.clone()));
        let directory = format!("/brossh-queue-{}", std::process::id());
        fs.create_dir(&directory).await.unwrap();
        let remote = format!("{directory}/data.bin");
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("data.bin");
        let data = vec![42; 2 * 1024 * 1024 + 1];
        tokio::fs::write(&local, &data).await.unwrap();
        let queue = crate::transfers::TransferQueue::new(
            &tokio::runtime::Handle::current(),
            Arc::new(|_| None),
        );
        queue.register_smb(91, transfer.clone());
        let collision = format!(
            "{directory}/.brossh-upload-{}-{}",
            std::process::id(),
            NEXT_TEMP.load(Ordering::Relaxed) + 1
        );
        fs.write_file(&collision, b"someone else's file")
            .await
            .unwrap();
        async fn state(queue: &crate::transfers::TransferQueue, id: u64) -> JobState {
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let state = queue
                        .jobs()
                        .into_iter()
                        .find(|job| job.id == id)
                        .unwrap()
                        .state;
                    if !matches!(state, JobState::Queued | JobState::Running) {
                        return state;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap()
        }
        let upload = queue.enqueue(
            91,
            Direction::Upload,
            local.clone(),
            remote.clone(),
            IfExists::Ask,
            false,
        );
        assert_eq!(state(&queue, upload).await, JobState::Done);
        assert_eq!(
            fs.read_file(&collision).await.unwrap(),
            b"someone else's file"
        );
        fs.remove_file(&collision).await.unwrap();
        assert_eq!(fs.read_file(&remote).await.unwrap(), data);
        let conflict = queue.enqueue(
            91,
            Direction::Upload,
            local.clone(),
            remote.clone(),
            IfExists::Ask,
            false,
        );
        assert_eq!(state(&queue, conflict).await, JobState::TargetExists);
        let failed = queue.enqueue(
            91,
            Direction::Upload,
            local.clone(),
            remote.clone(),
            IfExists::Fail,
            false,
        );
        assert!(matches!(state(&queue, failed).await, JobState::Failed(_)));
        assert_eq!(fs.read_file(&remote).await.unwrap(), data);
        let changed = vec![7; 90000];
        tokio::fs::write(&local, &changed).await.unwrap();
        queue.start(conflict).unwrap();
        assert_eq!(state(&queue, conflict).await, JobState::Done);
        assert_eq!(fs.read_file(&remote).await.unwrap(), changed);
        let missing = queue.enqueue(
            91,
            Direction::Upload,
            temp.path().join("missing-source"),
            remote.clone(),
            IfExists::Overwrite,
            false,
        );
        assert!(matches!(state(&queue, missing).await, JobState::Failed(_)));
        assert_eq!(fs.read_file(&remote).await.unwrap(), changed);
        let output = temp.path().join("download.bin");
        let download = queue.enqueue(
            91,
            Direction::Download,
            output.clone(),
            remote.clone(),
            IfExists::Ask,
            false,
        );
        assert_eq!(state(&queue, download).await, JobState::Done);
        assert_eq!(tokio::fs::read(&output).await.unwrap(), changed);
        let existing = queue.enqueue(
            91,
            Direction::Download,
            output.clone(),
            remote.clone(),
            IfExists::Ask,
            false,
        );
        assert_eq!(state(&queue, existing).await, JobState::TargetExists);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let cancelled = queue
            .jobs()
            .into_iter()
            .find(|job| job.id == upload)
            .unwrap();
        assert!(transfer.clone().transfer(&cancelled, cancel).await.is_err());
        assert_eq!(fs.read_file(&remote).await.unwrap(), changed);
        let large_local = temp.path().join("large.bin");
        let large_file = tokio::fs::File::create(&large_local).await.unwrap();
        large_file.set_len(64 * 1024 * 1024).await.unwrap();
        drop(large_file);
        let large_remote = format!("{directory}/large.bin");
        let large = queue.enqueue(
            91,
            Direction::Upload,
            large_local.clone(),
            large_remote.clone(),
            IfExists::Ask,
            false,
        );
        assert_eq!(state(&queue, large).await, JobState::Done);
        let paused_upload = queue.enqueue(
            91,
            Direction::Upload,
            large_local,
            remote.clone(),
            IfExists::Overwrite,
            true,
        );
        let upload_job = queue
            .jobs()
            .into_iter()
            .find(|job| job.id == paused_upload)
            .unwrap();
        let upload_token = CancellationToken::new();
        let worker_token = upload_token.clone();
        let upload_transfer = transfer.clone();
        let upload_task =
            tokio::spawn(async move { upload_transfer.transfer(&upload_job, worker_token).await });
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let writing =
                    fs.list_dir(&directory).await.unwrap().iter().any(|entry| {
                        entry.name.starts_with(".brossh-upload-") && entry.stat.size > 0
                    });
                if writing {
                    break;
                }
                assert!(
                    !upload_task.is_finished(),
                    "upload finished before cancellation"
                );
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        upload_token.cancel();
        assert!(upload_task.await.unwrap().is_err());
        assert_eq!(fs.read_file(&remote).await.unwrap(), changed);
        assert!(!fs
            .list_dir(&directory)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.name.starts_with(".brossh-upload-")));
        let destination = temp.path().join("preserve.bin");
        tokio::fs::write(&destination, b"original").await.unwrap();
        let paused = queue.enqueue(
            91,
            Direction::Download,
            destination.clone(),
            large_remote.clone(),
            IfExists::Overwrite,
            true,
        );
        let job = queue
            .jobs()
            .into_iter()
            .find(|job| job.id == paused)
            .unwrap();
        let token = CancellationToken::new();
        let task_token = token.clone();
        let download_transfer = transfer.clone();
        let task = tokio::spawn(async move { download_transfer.transfer(&job, task_token).await });
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let writing = std::fs::read_dir(temp.path())
                    .unwrap()
                    .filter_map(Result::ok)
                    .any(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with(".brossh-download-")
                            && entry.metadata().is_ok_and(|metadata| metadata.len() > 0)
                    });
                if writing {
                    break;
                }
                assert!(!task.is_finished(), "download finished before cancellation");
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        token.cancel();
        assert!(task.await.unwrap().is_err());
        assert_eq!(tokio::fs::read(&destination).await.unwrap(), b"original");
        assert!(!std::fs::read_dir(temp.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(".brossh-download-")));
        fs.remove_file(&large_remote).await.unwrap();
        fs.remove_file(&remote).await.unwrap();
        fs.remove_dir(&directory).await.unwrap();
    }
}

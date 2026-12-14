use crate::{
    remote_fs::RemoteFilesystem,
    transfers::{Direction, IfExists, TransferQueue},
};
use ssh_transport::EntryKind;
use std::{
    collections::VecDeque,
    path::{Component, Path},
    sync::Arc,
};

const MAX_ENTRIES: usize = 100_000;
const MAX_DEPTH: usize = 64;

pub(crate) fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['/', '\\', '\0'])
        && matches!(
            (
                Path::new(name).components().next(),
                Path::new(name).components().nth(1)
            ),
            (Some(Component::Normal(_)), None)
        )
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Directory,
    File,
    Skip,
}
fn action(kind: EntryKind) -> Action {
    match kind {
        EntryKind::Directory => Action::Directory,
        EntryKind::File => Action::File,
        _ => Action::Skip,
    }
}


pub(crate) async fn download(
    fs: Arc<RemoteFilesystem>,
    queue: Arc<TransferQueue>,
    session_id: u64,
    remote: String,
    local: std::path::PathBuf,
    policy: IfExists,
    paused: bool,
    alive: Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<(usize, usize), String> {
    let root_name = local
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Invalid folder name")?;
    if !safe_name(root_name) {
        return Err("Unsafe folder name".into());
    }
    if !alive() {
        return Err("SMB tab closed".into());
    }
    let mut root = tokio::fs::DirBuilder::new();
    #[cfg(unix)]
    root.mode(0o700);
    root.create(&local)
        .await
        .map_err(|error| format!("Could not create {}: {error}", local.display()))?;
    let mut pending = VecDeque::from([(remote, local, 0usize)]);
    let native = fs.smb_native().ok_or("SMB connection unavailable")?;
    let mut visited = 0usize;
    let mut queued = 0usize;
    let mut skipped = 0usize;
    while let Some((remote_dir, local_dir, depth)) = pending.pop_front() {
        if !alive() {
            return Err("SMB tab closed".into());
        }
        for (name, kind) in native
            .clone()
            .list_safe(remote_dir.clone(), alive.clone())
            .await?
        {
            if !alive() {
                return Err("SMB tab closed".into());
            }
            visited += 1;
            if visited > MAX_ENTRIES {
                return Err("Folder has too many entries".into());
            }
            if !safe_name(&name) {
                return Err(format!("Unsafe SMB entry name: {name:?}"));
            }
            let remote_path = format!("{}/{}", remote_dir.trim_end_matches('/'), name);
            let local_path = local_dir.join(&name);
            match action(kind) {
                Action::Directory => {
                    if depth >= MAX_DEPTH {
                        return Err("Folder nesting exceeds the limit".into());
                    }
                    tokio::fs::create_dir(&local_path).await.map_err(|error| {
                        format!("Could not create {}: {error}", local_path.display())
                    })?;
                    pending.push_back((remote_path, local_path, depth + 1));
                }
                Action::File => {
                    queue.enqueue(
                        session_id,
                        Direction::Download,
                        local_path,
                        remote_path,
                        policy,
                        paused,
                    );
                    queued += 1;
                }
                Action::Skip => skipped += 1,
            }
        }
    }
    Ok((queued, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsafe_child_names() {
        assert!(safe_name("file #1"));
        for name in ["", ".", "..", "../escape", "a/b", "a\\b", "x\0y"] {
            assert!(!safe_name(name), "{name:?}");
        }
    }
    #[test]
    fn never_follows_remote_symlinks_or_special_entries() {
        assert_eq!(action(EntryKind::Symlink), Action::Skip);
        assert_eq!(action(EntryKind::Other), Action::Skip);
        assert_eq!(action(EntryKind::Directory), Action::Directory);
        assert_eq!(action(EntryKind::File), Action::File);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires writable Samba guest share on 127.0.0.1:38767/share"]
    async fn nested_tree_is_queued_and_existing_destination_is_preserved() {
        use crate::remote_fs::Backend;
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
        let root = format!("/brossh-folder-{}", std::process::id());
        let nested = format!("{root}/nested");
        fs.create_dir(&root).await.unwrap();
        fs.create_dir(&nested).await.unwrap();
        fs.write_file(&format!("{root}/top.txt"), b"top")
            .await
            .unwrap();
        fs.write_file(&format!("{nested}/child.txt"), b"child")
            .await
            .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("downloaded");
        let queue = TransferQueue::new(&tokio::runtime::Handle::current(), Arc::new(|_| None));
        let smb = Arc::new(crate::smb_transfer::SmbTransfer::new(
            fs.smb_native().unwrap(),
            fs.clone(),
        ));
        queue.register_smb(99, smb.clone());
        let (files, skipped) = download(
            fs.clone(),
            queue.clone(),
            99,
            root.clone(),
            destination.clone(),
            IfExists::Ask,
            false,
            Arc::new(|| true),
        )
        .await
        .unwrap();
        assert_eq!((files, skipped), (2, 0));
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            loop {
                let jobs = queue.jobs();
                if jobs.len() == 2 && jobs.iter().all(|job| job.state.finished()) {
                    assert!(
                        jobs.iter()
                            .all(|job| job.state == crate::transfers::JobState::Done),
                        "{jobs:?}"
                    );
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            tokio::fs::read(destination.join("top.txt")).await.unwrap(),
            b"top"
        );
        assert_eq!(
            tokio::fs::read(destination.join("nested/child.txt"))
                .await
                .unwrap(),
            b"child"
        );
        assert!(download(
            fs.clone(),
            queue.clone(),
            99,
            root.clone(),
            destination.clone(),
            IfExists::Overwrite,
            false,
            Arc::new(|| true)
        )
        .await
        .is_err());
        assert_eq!(
            tokio::fs::read(destination.join("top.txt")).await.unwrap(),
            b"top"
        );
        #[cfg(unix)]
        {
            let link = temp.path().join("link");
            std::os::unix::fs::symlink(&destination, &link).unwrap();
            assert!(download(
                fs.clone(),
                queue.clone(),
                99,
                root.clone(),
                link,
                IfExists::Overwrite,
                false,
                Arc::new(|| true)
            )
            .await
            .is_err());
            assert_eq!(
                tokio::fs::read(destination.join("top.txt")).await.unwrap(),
                b"top"
            );
        }
        fs.remove_file(&format!("{nested}/child.txt"))
            .await
            .unwrap();
        fs.remove_file(&format!("{root}/top.txt")).await.unwrap();
        fs.remove_dir(&nested).await.unwrap();
        fs.remove_dir(&root).await.unwrap();
    }
}









use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ssh_transport::SshSession;
use tokio_util::sync::CancellationToken;

use crate::core::lock;


pub const POLL: Duration = Duration::from_millis(300);


type Stamp = Option<(u64, SystemTime)>;

fn stamp(path: &Path) -> Stamp {
    let m = audit::observe(
        std::fs::metadata(path).ok(),
        "gui",
        "stamp",
        file!(),
        line!(),
    )?;
    Some((
        m.len(),
        audit::observe(m.modified().ok(), "gui", "stamp", file!(), line!())?,
    ))
}


pub struct WorkingCopy {
    pub remote_path: String,
    pub local_path: PathBuf,
    pub edit: bool,
    
    synced: Arc<Mutex<Stamp>>,
    cancel: CancellationToken,
    record: Arc<Mutex<Record>>,
    index: PathBuf,
    watcher: Option<tokio::task::JoinHandle<()>>,
    pub recovered: bool,
    pub stale: bool,
}

impl Drop for WorkingCopy {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(watcher) = &self.watcher {
            watcher.abort();
        }
        let _ = self.persist();
        lock(&CLAIMED).remove(&self.local_path);
    }
}



fn local_path_for(root: &Path, session_id: u64, n: usize, remote: &str) -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};
    let base = audit::observe(
        remote
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
            .ok_or_else(|| format!("{remote} does not name a file")),
        "gui",
        "local_path_for",
        file!(),
        line!(),
    )?;
    let safe: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".-_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe: String = safe.chars().take(100).collect();
    let (stem, ext) = safe
        .rsplit_once('.')
        .map(|(s, e)| (s, format!(".{e}")))
        .unwrap_or((&safe, String::new()));
    let name = format!("{stem}-{:x}{ext}", Sha256::digest(remote.as_bytes()));
    let dir = root.join(session_id.to_string()).join(n.to_string());
    audit::observe(
        audit::observe(
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display())),
            "gui",
            "local_path_for",
            file!(),
            line!(),
        ),
        "gui",
        "local_path_for",
        file!(),
        line!(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [
            root.to_path_buf(),
            root.join(session_id.to_string()),
            dir.clone(),
        ] {
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        }
    }
    audit::observe(
        Ok(dir.join(name)),
        "gui",
        "local_path_for",
        file!(),
        line!(),
    )
}

async fn upload(session: &SshSession, local: &Path, remote: &str) -> Result<(), String> {
    let sftp = audit::observe(
        audit::observe(
            session.sftp().await.map_err(|e| e.to_string()),
            "gui",
            "upload",
            file!(),
            line!(),
        ),
        "gui",
        "upload",
        file!(),
        line!(),
    )?;
    let r = sftp.upload(local, remote, &mut |_, _| {}).await;
    let _ = sftp.close().await;
    audit::observe(
        audit::observe(
            r.map(|_| ()).map_err(|e| e.to_string()),
            "gui",
            "upload",
            file!(),
            line!(),
        ),
        "gui",
        "upload",
        file!(),
        line!(),
    )
}



pub async fn open(
    session: &SshSession,
    root: &Path,
    session_id: u64,
    remote: &str,
    identity: &str,
    edit: bool,
    report: Arc<dyn Fn(Result<String, String>) + Send + Sync>,
) -> Result<WorkingCopy, String> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let local = audit::observe(
        local_path_for(root, session_id, n, remote),
        "gui",
        "open",
        file!(),
        line!(),
    )?;
    
    let index = local.parent().unwrap().parent().unwrap().join("index.json");
    let sftp = audit::observe(
        audit::observe(
            session.sftp().await.map_err(|e| e.to_string()),
            "gui",
            "open",
            file!(),
            line!(),
        ),
        "gui",
        "open",
        file!(),
        line!(),
    )?;
    let remote_stamp = remote_stamp(&audit::observe(
        audit::observe(
            sftp.stat(remote).await.map_err(|e| e.to_string()),
            "gui",
            "open",
            file!(),
            line!(),
        ),
        "gui",
        "open",
        file!(),
        line!(),
    )?);
    let r = sftp.download(remote, &local, &mut |_, _| {}).await;
    let _ = sftp.close().await;
    if let Err(e) = audit::observe(r, "gui", "open", file!(), line!()) {
        if let Some(dir) = local.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
        return audit::observe(Err(e.to_string()), "gui", "open", file!(), line!());
    }
    #[cfg(unix)]
    if !edit {
        
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o400));
    }
    let synced = Arc::new(Mutex::new(stamp(&local)));
    let cancel = CancellationToken::new();
    let record = Arc::new(Mutex::new(Record {
        remote_path: remote.into(),
        local_file: format!("{n}/{}", local.file_name().unwrap().to_string_lossy()),
        remote_stamp,
        synced: *lock(&synced),
        unuploaded: false,
        edit,
    }));
    audit::observe(
        write_record(&index, identity, &lock(&record)),
        "gui",
        "open",
        file!(),
        line!(),
    )?;
    let mut copy = WorkingCopy {
        remote_path: remote.into(),
        local_path: local,
        edit,
        synced,
        cancel,
        record,
        index,
        watcher: None,
        recovered: false,
        stale: false,
    };
    lock(&CLAIMED).insert(copy.local_path.clone());
    audit::observe(
        copy.resume(session, report),
        "gui",
        "open",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(copy), "gui", "open", file!(), line!())
}




pub async fn close_all(session: &SshSession, copies: Vec<WorkingCopy>) -> Vec<PathBuf> {
    let mut kept = Vec::new();
    for mut c in copies {
        c.cancel.cancel();
        if let Some(watcher) = c.watcher.take() {
            let _ = watcher.await;
        }
        
        if c.persist().is_err() || c.recovered || c.stale {
            kept.push(c.local_path.clone());
            continue;
        }
        let before = stamp(&c.local_path);
        let unsynced = c.edit && before != *lock(&c.synced);
        if unsynced {
            if upload(session, &c.local_path, &c.remote_path)
                .await
                .is_err()
            {
                kept.push(c.local_path.clone());
                continue;
            }
            *lock(&c.synced) = before;
            
            if stamp(&c.local_path) != before || c.persist().is_err() {
                kept.push(c.local_path.clone());
                continue;
            }
        }
        if let Some(dir) = c.local_path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_get_private_folders_and_keep_the_extension() {
        let root = tempfile::tempdir().expect("root");
        let a = local_path_for(root.path(), 3, 0, "/srv/a/notes.txt").expect("a");
        let b = local_path_for(root.path(), 3, 1, "/srv/b/notes.txt").expect("b");
        assert_ne!(a, b);
        assert_ne!(a.file_name(), b.file_name());
        assert_eq!(a.extension().unwrap(), "txt");
        assert!(a.starts_with(root.path().join("3")));
        for bad in ["/", "/srv/..", ""] {
            assert!(local_path_for(root.path(), 3, 2, bad).is_err(), "{bad:?}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(a.parent().expect("dir"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Record {
    remote_path: String,
    local_file: String,
    remote_stamp: (u64, Option<u32>, Option<u32>),
    synced: Stamp,
    unuploaded: bool,
    edit: bool,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Index {
    version: u32,
    identity: String,
    copies: Vec<Record>,
}
static CLAIMED: std::sync::LazyLock<Mutex<std::collections::HashSet<PathBuf>>> =
    std::sync::LazyLock::new(|| Mutex::new(Default::default()));
static INDEX_LOCK: Mutex<()> = Mutex::new(());

fn remote_stamp(s: &ssh_transport::RemoteStat) -> (u64, Option<u32>, Option<u32>) {
    (s.size, s.modified, s.modified_nanos)
}
fn read_index(path: &Path) -> Result<Index, String> {
    let index: Index = audit::observe(
        audit::observe(
            serde_json::from_slice(&audit::observe(
                audit::observe(
                    std::fs::read(path).map_err(|e| e.to_string()),
                    "gui",
                    "read_index",
                    file!(),
                    line!(),
                ),
                "gui",
                "read_index",
                file!(),
                line!(),
            )?)
            .map_err(|e| e.to_string()),
            "gui",
            "read_index",
            file!(),
            line!(),
        ),
        "gui",
        "read_index",
        file!(),
        line!(),
    )?;
    if index.version != 1 {
        return audit::observe(
            Err("Unsupported working-copy index version".into()),
            "gui",
            "read_index",
            file!(),
            line!(),
        );
    }
    audit::observe(Ok(index), "gui", "read_index", file!(), line!())
}
fn write_record(path: &Path, identity: &str, record: &Record) -> Result<(), String> {
    let _guard = lock(&INDEX_LOCK);
    let mut index = if path.exists() {
        audit::observe(read_index(path), "gui", "write_record", file!(), line!())?
    } else {
        Index {
            version: 1,
            identity: identity.into(),
            copies: Vec::new(),
        }
    };
    index.copies.retain(|r| r.local_file != record.local_file);
    index.copies.push(record.clone());
    let bytes = audit::observe(
        audit::observe(
            serde_json::to_vec_pretty(&index).map_err(|e| e.to_string()),
            "gui",
            "write_record",
            file!(),
            line!(),
        ),
        "gui",
        "write_record",
        file!(),
        line!(),
    )?;
    let temp = path.with_extension("json.tmp");
    use std::io::Write;
    let mut file = audit::observe(
        audit::observe(
            std::fs::File::create(&temp).map_err(|e| e.to_string()),
            "gui",
            "write_record",
            file!(),
            line!(),
        ),
        "gui",
        "write_record",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| e.to_string()),
            "gui",
            "write_record",
            file!(),
            line!(),
        ),
        "gui",
        "write_record",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            std::fs::rename(temp, path).map_err(|e| e.to_string()),
            "gui",
            "write_record",
            file!(),
            line!(),
        ),
        "gui",
        "write_record",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            std::fs::File::open(path.parent().unwrap())
                .and_then(|d| d.sync_all())
                .map_err(|e| e.to_string()),
            "gui",
            "write_record",
            file!(),
            line!(),
        ),
        "gui",
        "write_record",
        file!(),
        line!(),
    )
}
impl WorkingCopy {
    pub async fn validate(&mut self, session: &SshSession) -> Result<(), String> {
        let sftp = audit::observe(
            audit::observe(
                session.sftp().await.map_err(|e| e.to_string()),
                "gui",
                "validate",
                file!(),
                line!(),
            ),
            "gui",
            "validate",
            file!(),
            line!(),
        )?;
        let result = sftp.stat(&self.remote_path).await;
        let _ = sftp.close().await;
        self.stale = result
            .map(|s| remote_stamp(&s) != lock(&self.record).remote_stamp)
            .unwrap_or(true);
        audit::observe(
            if self.stale {
                audit::observe(
                    Err("remote changed since the copy was taken; choose Upload or Discard".into()),
                    "gui",
                    "validate",
                    file!(),
                    line!(),
                )
            } else {
                Ok(())
            },
            "gui",
            "validate",
            file!(),
            line!(),
        )
    }
    pub fn persist(&self) -> Result<(), String> {
        let mut r = lock(&self.record);
        r.synced = *lock(&self.synced);
        r.unuploaded = self.edit && stamp(&self.local_path) != r.synced;
        audit::observe(
            write_record(&self.index, "", &r),
            "gui",
            "persist",
            file!(),
            line!(),
        )
    }
    pub fn resume(
        &mut self,
        session: &SshSession,
        report: Arc<dyn Fn(Result<String, String>) + Send + Sync>,
    ) -> Result<(), String> {
        if self.stale {
            return audit::observe(
                Err("remote changed since the copy was taken; choose Upload or Discard".into()),
                "gui",
                "resume",
                file!(),
                line!(),
            );
        }
        self.recovered = false;
        if !self.edit {
            return Ok(());
        }
        self.cancel.cancel();
        self.cancel = CancellationToken::new();
        let (session, local, remote) = (
            session.clone(),
            self.local_path.clone(),
            self.remote_path.clone(),
        );
        let (synced, stop, record, index) = (
            self.synced.clone(),
            self.cancel.clone(),
            self.record.clone(),
            self.index.clone(),
        );
        self.watcher = Some(tokio::spawn(async move {
            let mut failed = None;
            loop {
                tokio::select! { _ = stop.cancelled() => return, _ = tokio::time::sleep(POLL) => {} }
                let now = stamp(&local);
                if now.is_none() || now == *lock(&synced) || now == failed {
                    continue;
                }
                let mut r = lock(&record).clone();
                r.unuploaded = true;
                if let Err(e) = audit::observe(
                    write_record(&index, "", &r),
                    "gui",
                    "resume",
                    file!(),
                    line!(),
                ) {
                    report(audit::observe(Err(e), "gui", "resume", file!(), line!()));
                    continue;
                }
                match audit::observe(
                    upload(&session, &local, &remote).await,
                    "gui",
                    "resume",
                    file!(),
                    line!(),
                ) {
                    Ok(()) => {
                        *lock(&synced) = now;
                        r.synced = now;
                        r.unuploaded = stamp(&local) != now;
                        if let Ok(sftp) = session.sftp().await {
                            if let Ok(s) = sftp.stat(&remote).await {
                                r.remote_stamp = remote_stamp(&s);
                            }
                            let _ = sftp.close().await;
                        }
                        *lock(&record) = r.clone();
                        if let Err(e) = audit::observe(
                            write_record(&index, "", &r),
                            "gui",
                            "resume",
                            file!(),
                            line!(),
                        ) {
                            report(audit::observe(Err(e), "gui", "resume", file!(), line!()));
                        }
                        failed = None;
                        report(Ok(format!("Uploaded edited {remote}.")));
                    }
                    Err(e) => {
                        failed = now;
                        report(audit::observe(Err(e), "gui", "resume", file!(), line!()));
                    }
                }
            }
        }));
        audit::observe(Ok(()), "gui", "resume", file!(), line!())
    }
    pub async fn resolve(&mut self, session: &SshSession, upload_copy: bool) -> Result<(), String> {
        if upload_copy {
            audit::observe(self.persist(), "gui", "resolve", file!(), line!())?;
            let before = stamp(&self.local_path);
            audit::observe(
                upload(session, &self.local_path, &self.remote_path).await,
                "gui",
                "resolve",
                file!(),
                line!(),
            )?;
            *lock(&self.synced) = before;
            let sftp = audit::observe(
                audit::observe(
                    session.sftp().await.map_err(|e| e.to_string()),
                    "gui",
                    "resolve",
                    file!(),
                    line!(),
                ),
                "gui",
                "resolve",
                file!(),
                line!(),
            )?;
            let stat = audit::observe(
                sftp.stat(&self.remote_path)
                    .await
                    .map_err(|e| e.to_string()),
                "gui",
                "resolve",
                file!(),
                line!(),
            );
            let _ = sftp.close().await;
            lock(&self.record).remote_stamp =
                remote_stamp(&audit::observe(stat, "gui", "resolve", file!(), line!())?);
            self.stale = false;
            audit::observe(self.persist(), "gui", "resolve", file!(), line!())?;
        } else {
            audit::observe(self.persist(), "gui", "resolve", file!(), line!())?;
            audit::observe(
                audit::observe(
                    std::fs::remove_file(&self.local_path).map_err(|e| e.to_string()),
                    "gui",
                    "resolve",
                    file!(),
                    line!(),
                ),
                "gui",
                "resolve",
                file!(),
                line!(),
            )?;
        }
        audit::observe(Ok(()), "gui", "resolve", file!(), line!())
    }
}


pub fn clean_orphans(root: &Path) -> Result<usize, String> {
    if !root.exists() {
        return Ok(0);
    }
    let mut count = 0;
    for entry in audit::observe(
        audit::observe(
            std::fs::read_dir(root).map_err(|e| e.to_string()),
            "gui",
            "clean_orphans",
            file!(),
            line!(),
        ),
        "gui",
        "clean_orphans",
        file!(),
        line!(),
    )? {
        let entry = audit::observe(
            audit::observe(
                entry.map_err(|e| e.to_string()),
                "gui",
                "clean_orphans",
                file!(),
                line!(),
            ),
            "gui",
            "clean_orphans",
            file!(),
            line!(),
        )?;
        if audit::observe(
            audit::observe(
                entry.file_type().map_err(|e| e.to_string()),
                "gui",
                "clean_orphans",
                file!(),
                line!(),
            ),
            "gui",
            "clean_orphans",
            file!(),
            line!(),
        )?
        .is_dir()
            && !entry.path().join("index.json").exists()
        {
            audit::observe(
                audit::observe(
                    std::fs::remove_dir_all(entry.path()).map_err(|e| e.to_string()),
                    "gui",
                    "clean_orphans",
                    file!(),
                    line!(),
                ),
                "gui",
                "clean_orphans",
                file!(),
                line!(),
            )?;
            count += 1;
        }
    }
    audit::observe(Ok(count), "gui", "clean_orphans", file!(), line!())
}

pub async fn recover(
    session: &SshSession,
    root: &Path,
    identity: &str,
) -> Result<Vec<WorkingCopy>, String> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let sftp = audit::observe(
        audit::observe(
            session.sftp().await.map_err(|e| e.to_string()),
            "gui",
            "recover",
            file!(),
            line!(),
        ),
        "gui",
        "recover",
        file!(),
        line!(),
    )?;
    let mut copies = Vec::new();
    for entry in audit::observe(
        audit::observe(
            std::fs::read_dir(root).map_err(|e| e.to_string()),
            "gui",
            "recover",
            file!(),
            line!(),
        ),
        "gui",
        "recover",
        file!(),
        line!(),
    )? {
        let index = audit::observe(
            audit::observe(
                entry.map_err(|e| e.to_string()),
                "gui",
                "recover",
                file!(),
                line!(),
            ),
            "gui",
            "recover",
            file!(),
            line!(),
        )?
        .path()
        .join("index.json");
        let data = match audit::observe(read_index(&index), "gui", "recover", file!(), line!()) {
            Ok(d) => d,
            Err(_) => continue,
        };
        if data.identity != identity {
            continue;
        }
        for mut r in data.copies {
            
            if !Path::new(&r.local_file)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
            {
                continue;
            }
            let local = index.parent().unwrap().join(&r.local_file);
            if !local.is_file() || !lock(&CLAIMED).insert(local.clone()) {
                continue;
            }
            r.unuploaded = r.edit && stamp(&local) != r.synced;
            if let Err(error) = audit::observe(
                write_record(&index, identity, &r),
                "gui",
                "recover",
                file!(),
                line!(),
            ) {
                lock(&CLAIMED).remove(&local);
                let _ = sftp.close().await;
                return audit::observe(Err(error), "gui", "recover", file!(), line!());
            }
            let stale = sftp
                .stat(&r.remote_path)
                .await
                .map(|s| remote_stamp(&s) != r.remote_stamp)
                .unwrap_or(true);
            copies.push(WorkingCopy {
                remote_path: r.remote_path.clone(),
                local_path: local,
                edit: r.edit,
                synced: Arc::new(Mutex::new(r.synced)),
                cancel: CancellationToken::new(),
                record: Arc::new(Mutex::new(r)),
                index: index.clone(),
                watcher: None,
                recovered: true,
                stale,
            });
        }
    }
    let _ = sftp.close().await;
    audit::observe(Ok(copies), "gui", "recover", file!(), line!())
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    fn scenario(changed: bool) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let core = crate::core::Core::new(
            crate::paths::Paths::under(dir.path()),
            rt.handle().clone(),
            std::sync::mpsc::channel().0,
        )
        .unwrap();
        core.unlock(b"test password").unwrap();
        let port = rt.block_on(ssh_transport::testing::spawn_server());
        core.save_profile(
            vault_core::Profile {
                certificate: None,
                name: "recovery".into(),
                host: "127.0.0.1".into(),
                port,
                user: "u".into(),
                auth_method: vault_core::AuthMethod::Password,
                secret_id: None,
                forwarding: vec![],
                terminal: Default::default(),
            },
            Some(ssh_transport::testing::PASSWORD),
            None,
        )
        .unwrap();
        let live = rt.block_on(core.login("recovery", None)).unwrap();
        let remote = dir.path().join("remote.txt");
        std::fs::write(&remote, b"original").unwrap();
        let root = dir.path().join("copies");
        rt.block_on(async {
            let copy = open(
                &live.session,
                &root,
                1,
                remote.to_str().unwrap(),
                "identity",
                true,
                Arc::new(|_| {}),
            )
            .await
            .unwrap();
            let local = copy.local_path.clone();
            let index = copy.index.clone();
            let checkpoint = std::fs::read(&index).unwrap();
            
            
            drop(copy);
            std::fs::write(&index, checkpoint).unwrap();
            std::fs::write(&local, b"unsent save").unwrap();
            if changed {
                std::fs::write(&remote, b"changed on the server").unwrap();
            }
            let mut copies = recover(&live.session, &root, "identity").await.unwrap();
            assert_eq!(copies.len(), 1);
            assert_eq!(copies[0].local_path, local);
            assert!(lock(&copies[0].record).unuploaded);
            assert_eq!(copies[0].stale, changed);
            assert!(recover(&live.session, &root, "other session identity")
                .await
                .unwrap()
                .is_empty());
            if changed {
                assert!(copies[0]
                    .resume(&live.session, Arc::new(|_| {}))
                    .unwrap_err()
                    .contains("remote changed since the copy was taken"));
                assert_eq!(std::fs::read(&remote).unwrap(), b"changed on the server");
                copies[0].resolve(&live.session, true).await.unwrap();
                assert_eq!(std::fs::read(&remote).unwrap(), b"unsent save");
            } else {
                copies[0].resume(&live.session, Arc::new(|_| {})).unwrap();
                close_all(&live.session, copies).await;
                assert_eq!(std::fs::read(&remote).unwrap(), b"unsent save");
                assert!(!local.exists());
            }
        });
    }
    #[test]
    fn working_copy_index_survives_a_simulated_crash() {
        scenario(false);
    }
    #[test]
    fn stale_copy_after_a_remote_change_asks_instead_of_overwriting() {
        scenario(true);
    }
    #[test]
    fn remote_path_with_dotdot_cannot_escape_the_session_directory() {
        let dir = tempfile::tempdir().unwrap();
        let evil = local_path_for(dir.path(), 1, 0, "../../evil").unwrap();
        let other = local_path_for(dir.path(), 1, 0, "evil").unwrap();
        assert!(evil.starts_with(dir.path().join("1/0")));
        assert_ne!(evil, other);
        let a = local_path_for(dir.path(), 1, 0, "a?b").unwrap();
        let b = local_path_for(dir.path(), 1, 0, "a*b").unwrap();
        assert_ne!(a, b);
        std::fs::write(&evil, b"confined").unwrap();
        assert!(!dir.path().join("evil").exists());
        assert_eq!(clean_orphans(dir.path()).unwrap(), 1);
        assert_eq!(clean_orphans(dir.path()).unwrap(), 0);
    }
}

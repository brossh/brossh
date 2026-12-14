

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use russh_sftp::client::fs::Metadata;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::client::SshSession;
use crate::error::{map_sftp_error, Result, TransportError};

const CHUNK: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteStat {
    pub kind: EntryKind,
    pub size: u64,
    
    pub permissions: Option<u32>,
    
    pub modified: Option<u32>,
    
    pub modified_nanos: Option<u32>,
    
    pub created: Option<i64>,
    
    pub owner: Option<String>,
    pub group: Option<String>,
    
    
    
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl RemoteStat {
    fn from_metadata(m: &Metadata) -> Self {
        let kind = if m.is_dir() {
            EntryKind::Directory
        } else if m.is_symlink() {
            EntryKind::Symlink
        } else if m.is_regular() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        Self {
            kind,
            size: m.size.unwrap_or(0),
            permissions: m.permissions.map(|p| p & 0o7777),
            modified: m.mtime,
            modified_nanos: None,
            created: None,
            owner: m.user.clone(),
            group: m.group.clone(),
            uid: m.uid,
            gid: m.gid,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Directory
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub path: String,
    pub stat: RemoteStat,
}


pub fn join_remote(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}


pub fn parent_remote(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() && path.starts_with('/') {
        return "/".into();
    }
    match trimmed.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => trimmed[..i].to_string(),
        None => ".".into(),
    }
}


pub fn sort_entries(entries: &mut [RemoteEntry]) {
    entries.sort_by(|a, b| {
        b.stat
            .is_dir()
            .cmp(&a.stat.is_dir())
            .then_with(|| a.name.cmp(&b.name))
    });
}


pub type Progress<'a> = &'a mut (dyn FnMut(u64, Option<u64>) + Send);

pub struct SftpClient {
    inner: Backend,
}

impl std::fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SftpClient")
    }
}



pub fn sftp_config(pipeline_kb: Option<u32>) -> russh_sftp::client::Config {
    let mut cfg = russh_sftp::client::Config::default();
    if let Some(kb) = pipeline_kb.filter(|kb| *kb > 0) {
        let bytes = u64::from(kb) * 1024;
        let packet = bytes.clamp(4 * 1024, 256 * 1024);
        cfg.max_packet_len = packet as u32;
        cfg.max_concurrent_writes = bytes.div_ceil(packet).max(1) as usize;
    }
    cfg
}

impl SshSession {
    
    
    
    
    
    
    
    pub async fn sftp(&self) -> Result<SftpClient> {
        let (min, max) = self.options().sftp_versions;
        let known = self.shared.sftp_version.load(Ordering::Relaxed);
        if max > 3 && known != 3 {
            let stream =
                audit::observe(self.sftp_stream().await, "sftp", "sftp", file!(), line!())?;
            match audit::observe(
                crate::sftp_v6::V6Client::connect(stream, min.max(3), max).await,
                "sftp",
                "sftp",
                file!(),
                line!(),
            ) {
                Ok(c) if c.version() >= 4 => {
                    self.shared
                        .sftp_version
                        .store(c.version(), Ordering::Relaxed);
                    return Ok(SftpClient {
                        inner: Backend::V6(Arc::new(c)),
                    });
                }
                Ok(_) => {}
                Err(e) => return audit::observe(Err(e), "sftp", "sftp", file!(), line!()),
            }
            
            self.shared.sftp_version.store(3, Ordering::Relaxed);
        }
        if min > 3 {
            return audit::observe(
                Err(TransportError::Protocol(format!(
                    "sftp: the server speaks version 3, below the profile's minimum {min}"
                ))),
                "sftp",
                "sftp",
                file!(),
                line!(),
            );
        }
        let stream = audit::observe(self.sftp_stream().await, "sftp", "sftp", file!(), line!())?;
        let inner = audit::observe(
            audit::observe(
                SftpSession::new_with_config(stream, sftp_config(self.options().sftp_pipeline_kb))
                    .await
                    .map_err(|e| map_sftp_error("start", "", e)),
                "sftp",
                "sftp",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp",
            file!(),
            line!(),
        )?;
        Ok(SftpClient {
            inner: Backend::V3(inner),
        })
    }

    
    
    pub async fn sftp_stream(&self) -> Result<russh::ChannelStream<russh::client::Msg>> {
        let mut ch = audit::observe(
            self.open_session_channel().await,
            "sftp",
            "sftp_stream",
            file!(),
            line!(),
        )?;
        let target = self.options().sftp_subsystem.trim().to_string();
        audit::observe(
            audit::observe(
                if target.starts_with('/') {
                    ch.exec(true, target.as_str()).await
                } else {
                    ch.request_subsystem(true, if target.is_empty() { "sftp" } else { &target })
                        .await
                }
                .map_err(|e| self.map_err(e)),
                "sftp",
                "sftp_stream",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_stream",
            file!(),
            line!(),
        )?;
        
        
        let answer = tokio::time::timeout(self.options().timeout, async {
            loop {
                match ch.wait().await {
                    Some(russh::ChannelMsg::Success) => return Ok(()),
                    Some(russh::ChannelMsg::Failure) | None => {
                        return audit::observe(Err(()), "sftp", "sftp_stream", file!(), line!())
                    }
                    Some(_) => continue,
                }
            }
        })
        .await;
        if !matches!(answer, Ok(Ok(()))) {
            let what = if target.is_empty() {
                "sftp"
            } else {
                target.as_str()
            };
            return audit::observe(
                Err(TransportError::Protocol(format!(
                    "the server refused to start SFTP ({what})"
                ))),
                "sftp",
                "sftp_stream",
                file!(),
                line!(),
            );
        }
        Ok(ch.into_stream())
    }
}


enum Backend {
    
    V3(SftpSession),
    
    V6(Arc<crate::sftp_v6::V6Client>),
}


#[derive(Clone, Copy)]
enum Mode {
    Read,
    
    Create,
    
    WriteExisting,
    
    CreateNew,
}

fn v6_stat(a: &lftp_sftp_codec::Attrs) -> RemoteStat {
    use lftp_sftp_codec as c;
    let kind = match a.kind {
        c::TYPE_DIRECTORY => EntryKind::Directory,
        c::TYPE_SYMLINK => EntryKind::Symlink,
        c::TYPE_REGULAR => EntryKind::File,
        _ => EntryKind::Other,
    };
    let sub = a.flags & c::ATTR_SUBSECOND_TIMES != 0;
    RemoteStat {
        kind,
        size: a.size.unwrap_or(0),
        permissions: (a.flags & c::ATTR_PERMISSIONS != 0).then_some(a.permissions & 0o7777),
        modified: a.mtime.and_then(|t| u32::try_from(t).ok()),
        modified_nanos: (sub && a.mtime.is_some()).then_some(a.mtime_nseconds),
        created: a.createtime,
        owner: (a.flags & c::ATTR_OWNERGROUP != 0).then(|| a.owner.clone()),
        group: (a.flags & c::ATTR_OWNERGROUP != 0).then(|| a.group.clone()),
        uid: None,
        gid: None,
    }
}

impl SftpClient {
    
    pub fn protocol_version(&self) -> u32 {
        match &self.inner {
            Backend::V3(_) => 3,
            Backend::V6(c) => c.version(),
        }
    }

    
    pub fn v6(&self) -> Option<&crate::sftp_v6::V6Client> {
        match &self.inner {
            Backend::V6(c) => Some(c),
            Backend::V3(_) => None,
        }
    }

    
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.canonicalize(path)
                    .await
                    .map_err(|e| map_sftp_error("canonicalize", path, e)),
                "sftp",
                "canonicalize",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.realpath(path, None, &[]).await.map(|(p, _)| p),
        }
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<RemoteEntry>> {
        let mut out: Vec<RemoteEntry> = match &self.inner {
            Backend::V3(s) => {
                let rd = audit::observe(
                    audit::observe(
                        s.read_dir(path)
                            .await
                            .map_err(|e| map_sftp_error("list", path, e)),
                        "sftp",
                        "list_dir",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "list_dir",
                    file!(),
                    line!(),
                )?;
                rd.filter(|e| {
                    let n = e.file_name();
                    n != "." && n != ".."
                })
                .map(|e| {
                    let name = e.file_name();
                    RemoteEntry {
                        path: join_remote(path, &name),
                        stat: RemoteStat::from_metadata(&e.metadata()),
                        name,
                    }
                })
                .collect()
            }
            Backend::V6(c) => {
                audit::observe(c.list(path).await, "sftp", "list_dir", file!(), line!())?
                    .into_iter()
                    .filter(|e| e.name != "." && e.name != "..")
                    .map(|e| RemoteEntry {
                        path: join_remote(path, &e.name),
                        stat: v6_stat(&e.attrs),
                        name: e.name,
                    })
                    .collect()
            }
        };
        sort_entries(&mut out);
        Ok(out)
    }

    
    pub async fn stat(&self, path: &str) -> Result<RemoteStat> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.metadata(path)
                    .await
                    .map(|m| RemoteStat::from_metadata(&m))
                    .map_err(|e| map_sftp_error("stat", path, e)),
                "sftp",
                "stat",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.stat(path).await.map(|a| v6_stat(&a)),
        }
    }

    pub async fn exists(&self, path: &str) -> Result<bool> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.try_exists(path)
                    .await
                    .map_err(|e| map_sftp_error("stat", path, e)),
                "sftp",
                "exists",
                file!(),
                line!(),
            ),
            Backend::V6(c) => {
                match audit::observe(c.stat(path).await, "sftp", "exists", file!(), line!()) {
                    Ok(_) => Ok(true),
                    Err(TransportError::Sftp {
                        kind: crate::error::SftpErrorKind::NotFound,
                        ..
                    }) => Ok(false),
                    Err(e) => audit::observe(Err(e), "sftp", "exists", file!(), line!()),
                }
            }
        }
    }

    
    async fn open_mode(&self, path: &str, mode: Mode, op: &'static str) -> Result<RemoteFile> {
        match &self.inner {
            Backend::V3(s) => {
                let f = audit::observe(
                    audit::observe(
                        match mode {
                            Mode::Read => s.open(path).await,
                            Mode::Create => s.create(path).await,
                            Mode::WriteExisting => s.open_with_flags(path, OpenFlags::WRITE).await,
                            Mode::CreateNew => {
                                s.open_with_flags(
                                    path,
                                    OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                                )
                                .await
                            }
                        }
                        .map_err(|e| map_sftp_error(op, path, e)),
                        "sftp",
                        "open_mode",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "open_mode",
                    file!(),
                    line!(),
                )?;
                Ok(RemoteFile::new(FileImpl::V3(f)))
            }
            Backend::V6(c) => {
                use lftp_sftp_codec as k;
                let (access, flags) = match mode {
                    Mode::Read => (k::ACE4_READ_DATA, k::FXF_OPEN_EXISTING),
                    Mode::Create => (k::ACE4_WRITE_DATA, k::FXF_CREATE_TRUNCATE),
                    Mode::WriteExisting => (k::ACE4_WRITE_DATA, k::FXF_OPEN_EXISTING),
                    Mode::CreateNew => (k::ACE4_WRITE_DATA, k::FXF_CREATE_NEW),
                };
                let h = audit::observe(
                    c.open(path, access, flags, &k::Attrs::default()).await,
                    "sftp",
                    "open_mode",
                    file!(),
                    line!(),
                )?;
                Ok(RemoteFile::new(FileImpl::V6(crate::sftp_v6::V6File::new(
                    c.clone(),
                    h,
                    0,
                ))))
            }
        }
    }

    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let mut f = audit::observe(
            self.open_mode(path, Mode::Read, "read").await,
            "sftp",
            "read_file",
            file!(),
            line!(),
        )?;
        let mut out = Vec::new();
        audit::observe(
            audit::observe(
                f.read_to_end(&mut out)
                    .await
                    .map_err(|e| map_sftp_error("read", path, e.into())),
                "sftp",
                "read_file",
                file!(),
                line!(),
            ),
            "sftp",
            "read_file",
            file!(),
            line!(),
        )?;
        let _ = f.shutdown().await;
        Ok(out)
    }

    
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let mut f = audit::observe(
            self.open_mode(path, Mode::Create, "write").await,
            "sftp",
            "write_file",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                f.write_all(data)
                    .await
                    .map_err(|e| map_sftp_error("write", path, e.into())),
                "sftp",
                "write_file",
                file!(),
                line!(),
            ),
            "sftp",
            "write_file",
            file!(),
            line!(),
        )?;
        audit::observe(
            f.shutdown()
                .await
                .map_err(|e| map_sftp_error("write", path, e.into())),
            "sftp",
            "write_file",
            file!(),
            line!(),
        )
    }

    pub async fn create_dir(&self, path: &str) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.create_dir(path)
                    .await
                    .map_err(|e| map_sftp_error("mkdir", path, e)),
                "sftp",
                "create_dir",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.mkdir(path, &lftp_sftp_codec::Attrs::default()).await,
        }
    }

    pub async fn remove_dir(&self, path: &str) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.remove_dir(path)
                    .await
                    .map_err(|e| map_sftp_error("rmdir", path, e)),
                "sftp",
                "remove_dir",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.rmdir(path).await,
        }
    }

    pub async fn remove_file(&self, path: &str) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.remove_file(path)
                    .await
                    .map_err(|e| map_sftp_error("remove", path, e)),
                "sftp",
                "remove_file",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.remove(path).await,
        }
    }

    
    
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.rename(from, to)
                    .await
                    .map_err(|e| map_sftp_error("rename", from, e)),
                "sftp",
                "rename",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.rename(from, to, 0).await,
        }
    }

    
    
    
    
    
    
    
    pub async fn symlink(&self, target_path: &str, link_path: &str) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.symlink(target_path, link_path)
                    .await
                    .map_err(|e| map_sftp_error("symlink", link_path, e)),
                "sftp",
                "symlink",
                file!(),
                line!(),
            ),
            Backend::V6(c) => c.symlink(target_path, link_path).await,
        }
    }

    
    pub async fn download(
        &self,
        remote: &str,
        local: &Path,
        progress: Progress<'_>,
    ) -> Result<u64> {
        self.download_from(remote, local, 0, progress).await
    }

    
    
    
    pub async fn download_from(
        &self,
        remote: &str,
        local: &Path,
        offset: u64,
        progress: Progress<'_>,
    ) -> Result<u64> {
        let total = self.stat(remote).await.ok().map(|s| s.size);
        let mut src = audit::observe(
            self.open_mode(remote, Mode::Read, "download").await,
            "sftp",
            "download_from",
            file!(),
            line!(),
        )?;
        let local_err = |source| TransportError::LocalIo {
            path: local.display().to_string(),
            source,
        };
        let mut dst = if offset == 0 {
            audit::observe(
                audit::observe(
                    tokio::fs::File::create(local).await.map_err(local_err),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?
        } else {
            audit::observe(
                audit::observe(
                    src.seek(std::io::SeekFrom::Start(offset))
                        .await
                        .map_err(|e| map_sftp_error("download", remote, e.into())),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?;
            let f = audit::observe(
                audit::observe(
                    tokio::fs::OpenOptions::new()
                        .write(true)
                        .open(local)
                        .await
                        .map_err(local_err),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    f.set_len(offset).await.map_err(local_err),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?;
            let mut f = f;
            audit::observe(
                audit::observe(
                    f.seek(std::io::SeekFrom::Start(offset))
                        .await
                        .map_err(local_err),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?;
            f
        };
        let mut buf = vec![0u8; CHUNK];
        let mut done = offset;
        progress(done, total);
        loop {
            let n = audit::observe(
                audit::observe(
                    src.read(&mut buf)
                        .await
                        .map_err(|e| map_sftp_error("download", remote, e.into())),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?;
            if n == 0 {
                break;
            }
            audit::observe(
                audit::observe(
                    dst.write_all(&buf[..n]).await.map_err(local_err),
                    "sftp",
                    "download_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "download_from",
                file!(),
                line!(),
            )?;
            done += n as u64;
            progress(done, total);
        }
        let _ = src.shutdown().await;
        audit::observe(
            audit::observe(
                dst.flush().await.map_err(local_err),
                "sftp",
                "download_from",
                file!(),
                line!(),
            ),
            "sftp",
            "download_from",
            file!(),
            line!(),
        )?;
        Ok(done)
    }

    
    
    /// Change Unix mode bits without sending size, ownership or timestamps.
    pub async fn set_permissions(&self, path: &str, mode: u32) -> Result<()> {
        if mode & !0o7777 != 0 {
            return Err(TransportError::Protocol("permissions must be between 0000 and 7777".into()));
        }
        let kind = match &self.inner {
            Backend::V3(s) => RemoteStat::from_metadata(&s.symlink_metadata(path).await.map_err(|e| map_sftp_error("set permissions", path, e))?).kind,
            Backend::V6(c) => v6_stat(&c.lstat(path).await?).kind,
        };
        if !matches!(kind, EntryKind::File | EntryKind::Directory) {
            return Err(TransportError::Protocol("permissions can be changed only on regular files and folders; symbolic links are not changed".into()));
        }
        match &self.inner {
            Backend::V3(s) => {
                let attrs = Metadata { permissions: Some(mode), ..Metadata::empty() };
                audit::observe(s.set_metadata(path, attrs).await.map_err(|e| map_sftp_error("set permissions", path, e)),
                    "sftp", "set_permissions", file!(), line!())
            }
            Backend::V6(c) => {
                let attrs = lftp_sftp_codec::Attrs {
                    flags: lftp_sftp_codec::ATTR_PERMISSIONS,
                    permissions: mode,
                    ..Default::default()
                };
                audit::observe(c.setstat(path, &attrs).await, "sftp", "set_permissions", file!(), line!())
            }
        }
    }

    pub async fn set_modified(&self, path: &str, mtime: u32) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => {
                let attrs = Metadata {
                    atime: Some(mtime),
                    mtime: Some(mtime),
                    ..Default::default()
                };
                audit::observe(
                    s.set_metadata(path, attrs)
                        .await
                        .map_err(|e| map_sftp_error("set times", path, e)),
                    "sftp",
                    "set_modified",
                    file!(),
                    line!(),
                )
            }
            Backend::V6(c) => {
                use lftp_sftp_codec as k;
                let attrs = k::Attrs {
                    flags: k::ATTR_ACCESSTIME | k::ATTR_MODIFYTIME,
                    atime: Some(i64::from(mtime)),
                    mtime: Some(i64::from(mtime)),
                    ..Default::default()
                };
                c.setstat(path, &attrs).await
            }
        }
    }

    
    
    pub async fn copy(&self, from: &str, to: &str) -> Result<u64> {
        let mut src = audit::observe(
            self.open_mode(from, Mode::Read, "copy").await,
            "sftp",
            "copy",
            file!(),
            line!(),
        )?;
        let mut dst = audit::observe(
            self.open_mode(to, Mode::CreateNew, "copy").await,
            "sftp",
            "copy",
            file!(),
            line!(),
        )?;
        let mut buf = vec![0u8; CHUNK];
        let mut done = 0u64;
        loop {
            let n = audit::observe(
                audit::observe(
                    src.read(&mut buf)
                        .await
                        .map_err(|e| map_sftp_error("copy", from, e.into())),
                    "sftp",
                    "copy",
                    file!(),
                    line!(),
                ),
                "sftp",
                "copy",
                file!(),
                line!(),
            )?;
            if n == 0 {
                break;
            }
            audit::observe(
                audit::observe(
                    dst.write_all(&buf[..n])
                        .await
                        .map_err(|e| map_sftp_error("copy", to, e.into())),
                    "sftp",
                    "copy",
                    file!(),
                    line!(),
                ),
                "sftp",
                "copy",
                file!(),
                line!(),
            )?;
            done += n as u64;
        }
        let _ = src.shutdown().await;
        audit::observe(
            audit::observe(
                dst.shutdown()
                    .await
                    .map_err(|e| map_sftp_error("copy", to, e.into())),
                "sftp",
                "copy",
                file!(),
                line!(),
            ),
            "sftp",
            "copy",
            file!(),
            line!(),
        )?;
        Ok(done)
    }

    
    
    pub async fn digest<D: sha2::Digest>(&self, remote: &str) -> Result<(Vec<u8>, u64)> {
        let mut src = audit::observe(
            self.open_mode(remote, Mode::Read, "hash").await,
            "sftp",
            "digest",
            file!(),
            line!(),
        )?;
        let mut hasher = D::new();
        let mut buf = vec![0u8; CHUNK];
        let mut done = 0u64;
        loop {
            let n = audit::observe(
                audit::observe(
                    src.read(&mut buf)
                        .await
                        .map_err(|e| map_sftp_error("hash", remote, e.into())),
                    "sftp",
                    "digest",
                    file!(),
                    line!(),
                ),
                "sftp",
                "digest",
                file!(),
                line!(),
            )?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            done += n as u64;
        }
        let _ = src.shutdown().await;
        Ok((hasher.finalize().to_vec(), done))
    }

    
    pub async fn upload(&self, local: &Path, remote: &str, progress: Progress<'_>) -> Result<u64> {
        self.upload_from(local, remote, 0, progress).await
    }

    
    
    pub async fn upload_from(
        &self,
        local: &Path,
        remote: &str,
        offset: u64,
        progress: Progress<'_>,
    ) -> Result<u64> {
        let local_err = |source| TransportError::LocalIo {
            path: local.display().to_string(),
            source,
        };
        let mut src = audit::observe(
            audit::observe(
                tokio::fs::File::open(local).await.map_err(local_err),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            ),
            "sftp",
            "upload_from",
            file!(),
            line!(),
        )?;
        let total = audit::observe(
            audit::observe(
                src.metadata().await.map_err(local_err),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            ),
            "sftp",
            "upload_from",
            file!(),
            line!(),
        )?
        .len();
        let mut dst = if offset == 0 {
            audit::observe(
                self.open_mode(remote, Mode::Create, "upload").await,
                "sftp",
                "upload_from",
                file!(),
                line!(),
            )?
        } else {
            audit::observe(
                audit::observe(
                    src.seek(std::io::SeekFrom::Start(offset))
                        .await
                        .map_err(local_err),
                    "sftp",
                    "upload_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            )?;
            let mut f = audit::observe(
                self.open_mode(remote, Mode::WriteExisting, "upload").await,
                "sftp",
                "upload_from",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    f.seek(std::io::SeekFrom::Start(offset))
                        .await
                        .map_err(|e| map_sftp_error("upload", remote, e.into())),
                    "sftp",
                    "upload_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            )?;
            f
        };
        let mut buf = vec![0u8; CHUNK];
        let mut done = offset;
        progress(done, Some(total));
        loop {
            let n = audit::observe(
                audit::observe(
                    src.read(&mut buf).await.map_err(local_err),
                    "sftp",
                    "upload_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            )?;
            if n == 0 {
                break;
            }
            audit::observe(
                audit::observe(
                    dst.write_all(&buf[..n])
                        .await
                        .map_err(|e| map_sftp_error("upload", remote, e.into())),
                    "sftp",
                    "upload_from",
                    file!(),
                    line!(),
                ),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            )?;
            done += n as u64;
            progress(done, Some(total));
        }
        audit::observe(
            audit::observe(
                dst.shutdown()
                    .await
                    .map_err(|e| map_sftp_error("upload", remote, e.into())),
                "sftp",
                "upload_from",
                file!(),
                line!(),
            ),
            "sftp",
            "upload_from",
            file!(),
            line!(),
        )?;
        Ok(done)
    }

    
    
    pub async fn open_read(&self, path: &str, offset: u64) -> Result<RemoteFile> {
        let size =
            audit::observe(self.stat(path).await, "sftp", "open_read", file!(), line!())?.size;
        if offset > size {
            return audit::observe(
                Err(offset_error("read", path, offset, size)),
                "sftp",
                "open_read",
                file!(),
                line!(),
            );
        }
        let mut f = audit::observe(
            self.open_mode(path, Mode::Read, "read").await,
            "sftp",
            "open_read",
            file!(),
            line!(),
        )?;
        if offset > 0 {
            audit::observe(
                audit::observe(
                    f.seek(std::io::SeekFrom::Start(offset))
                        .await
                        .map_err(|e| map_sftp_error("read", path, e.into())),
                    "sftp",
                    "open_read",
                    file!(),
                    line!(),
                ),
                "sftp",
                "open_read",
                file!(),
                line!(),
            )?;
        }
        Ok(f)
    }

    
    
    
    
    pub async fn open_write(&self, path: &str, offset: u64) -> Result<RemoteFile> {
        if offset == 0 {
            return self.open_mode(path, Mode::Create, "write").await;
        }
        let size = audit::observe(
            self.stat(path).await,
            "sftp",
            "open_write",
            file!(),
            line!(),
        )?
        .size;
        if offset > size {
            return audit::observe(
                Err(offset_error("write", path, offset, size)),
                "sftp",
                "open_write",
                file!(),
                line!(),
            );
        }
        if offset < size {
            match &self.inner {
                Backend::V3(s) => {
                    let mut attrs = Metadata::empty();
                    attrs.size = Some(offset);
                    audit::observe(
                        audit::observe(
                            s.set_metadata(path, attrs)
                                .await
                                .map_err(|e| map_sftp_error("write", path, e)),
                            "sftp",
                            "open_write",
                            file!(),
                            line!(),
                        ),
                        "sftp",
                        "open_write",
                        file!(),
                        line!(),
                    )?;
                }
                Backend::V6(c) => {
                    let attrs = lftp_sftp_codec::Attrs {
                        flags: lftp_sftp_codec::ATTR_SIZE,
                        size: Some(offset),
                        ..Default::default()
                    };
                    audit::observe(
                        c.setstat(path, &attrs).await,
                        "sftp",
                        "open_write",
                        file!(),
                        line!(),
                    )?;
                }
            }
        }
        let mut f = audit::observe(
            self.open_mode(path, Mode::WriteExisting, "write").await,
            "sftp",
            "open_write",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                f.seek(std::io::SeekFrom::Start(offset))
                    .await
                    .map_err(|e| map_sftp_error("write", path, e.into())),
                "sftp",
                "open_write",
                file!(),
                line!(),
            ),
            "sftp",
            "open_write",
            file!(),
            line!(),
        )?;
        Ok(f)
    }

    
    pub async fn create_file(&self, path: &str) -> Result<()> {
        let mut f = audit::observe(
            self.open_mode(path, Mode::CreateNew, "create file").await,
            "sftp",
            "create_file",
            file!(),
            line!(),
        )?;
        audit::observe(
            f.shutdown()
                .await
                .map_err(|e| map_sftp_error("create file", path, e.into())),
            "sftp",
            "create_file",
            file!(),
            line!(),
        )
    }

    pub async fn close(&self) -> Result<()> {
        match &self.inner {
            Backend::V3(s) => audit::observe(
                s.close().await.map_err(|e| map_sftp_error("close", "", e)),
                "sftp",
                "close",
                file!(),
                line!(),
            ),
            
            Backend::V6(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod pipeline_tests {
    use super::sftp_config;

    #[test]
    fn pipeline_kb_bounds_upload_data_in_flight() {
        let d = sftp_config(None);
        assert_eq!((d.max_packet_len, d.max_concurrent_writes), (262144, 8));
        let c = sftp_config(Some(512));
        assert_eq!((c.max_packet_len, c.max_concurrent_writes), (262144, 2));
        let c = sftp_config(Some(2048));
        assert_eq!((c.max_packet_len, c.max_concurrent_writes), (262144, 8));
        let c = sftp_config(Some(64));
        assert_eq!((c.max_packet_len, c.max_concurrent_writes), (65536, 1));
        let c = sftp_config(Some(1));
        assert_eq!((c.max_packet_len, c.max_concurrent_writes), (4096, 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, kind: EntryKind) -> RemoteEntry {
        RemoteEntry {
            name: name.into(),
            path: join_remote("/d", name),
            stat: RemoteStat {
                kind,
                size: 0,
                permissions: None,
                modified: None,
                modified_nanos: None,
                created: None,
                owner: None,
                group: None,
                uid: None,
                gid: None,
            },
        }
    }

    #[test]
    fn join_and_parent() {
        assert_eq!(join_remote("/home/u", "f"), "/home/u/f");
        assert_eq!(join_remote("/", "f"), "/f");
        assert_eq!(join_remote("", "f"), "f");
        assert_eq!(parent_remote("/home/u/f"), "/home/u");
        assert_eq!(parent_remote("/home/u/"), "/home");
        assert_eq!(parent_remote("/home"), "/");
        assert_eq!(parent_remote("/"), "/");
        assert_eq!(parent_remote("rel"), ".");
    }

    #[test]
    fn directories_sort_first_then_by_name() {
        let mut v = vec![
            entry("b.txt", EntryKind::File),
            entry("z", EntryKind::Directory),
            entry("a.txt", EntryKind::File),
            entry("c", EntryKind::Directory),
        ];
        sort_entries(&mut v);
        let names: Vec<_> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["c", "z", "a.txt", "b.txt"]);
    }

    #[test]
    fn stat_from_metadata_classifies_and_masks_mode() {
        let m = Metadata {
            permissions: Some(0o040755),
            size: Some(4096),
            uid: Some(1000),
            gid: Some(100),
            ..Default::default()
        };
        let s = RemoteStat::from_metadata(&m);
        assert_eq!(s.kind, EntryKind::Directory);
        assert_eq!(s.permissions, Some(0o755));
        assert_eq!((s.uid, s.gid), (Some(1000), Some(100)));
        let f = Metadata {
            permissions: Some(0o100644),
            ..Default::default()
        };
        assert_eq!(RemoteStat::from_metadata(&f).kind, EntryKind::File);
    }
}

fn offset_error(op: &'static str, path: &str, offset: u64, size: u64) -> TransportError {
    map_sftp_error(
        op,
        path,
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("offset {offset} is beyond the end of the file ({size} bytes)"),
        )
        .into(),
    )
}





pub struct RemoteFile {
    inner: std::sync::Mutex<FileImpl>,
}


enum FileImpl {
    V3(russh_sftp::client::fs::File),
    V6(crate::sftp_v6::V6File),
}

macro_rules! file_dispatch {
    ($self:ident, $f:ident => $e:expr) => {
        match $self
            .inner
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            FileImpl::V3(x) => {
                let $f = std::pin::Pin::new(x);
                $e
            }
            FileImpl::V6(x) => {
                let $f = std::pin::Pin::new(x);
                $e
            }
        }
    };
}

impl std::fmt::Debug for RemoteFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemoteFile")
    }
}

impl RemoteFile {
    fn new(f: FileImpl) -> Self {
        Self {
            inner: std::sync::Mutex::new(f),
        }
    }

    
    
    pub async fn finish(mut self) -> std::io::Result<()> {
        self.shutdown().await
    }
}

impl tokio::io::AsyncRead for RemoteFile {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        file_dispatch!(self, f => f.poll_read(cx, buf))
    }
}

impl tokio::io::AsyncWrite for RemoteFile {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        file_dispatch!(self, f => f.poll_write(cx, buf))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        file_dispatch!(self, f => f.poll_flush(cx))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        file_dispatch!(self, f => f.poll_shutdown(cx))
    }
}

impl tokio::io::AsyncSeek for RemoteFile {
    fn start_seek(
        mut self: std::pin::Pin<&mut Self>,
        position: std::io::SeekFrom,
    ) -> std::io::Result<()> {
        file_dispatch!(self, f => f.start_seek(position))
    }

    fn poll_complete(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<u64>> {
        file_dispatch!(self, f => f.poll_complete(cx))
    }
}


const _: fn() = || {
    fn storage_stream<
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin + 'static,
    >() {
    }
    storage_stream::<RemoteFile>();
};

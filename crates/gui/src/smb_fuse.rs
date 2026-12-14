use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyWrite, Request, TimeOrNow,
};
use nix::libc;
use smb2::{
    FileInfo, SmbClient, Tree,
    msg::{
        create::{
            CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
        },
        read::{ReadRequest, ReadResponse},
        set_info::SetInfoRequest,
        write::{WriteRequest, WriteResponse},
    },
    pack::{ReadCursor, Unpack},
    types::{Command, FileId, OplockLevel, flags::FileAccessMask, status::NtStatus},
};
use std::{
    collections::HashMap,
    ffi::OsStr,
    time::{Duration, UNIX_EPOCH},
};
const TTL: Duration = Duration::from_secs(1);
fn parent_path(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}
fn errno(e: smb2::Error) -> i32 {
    use smb2::ErrorKind::*;
    match e.kind() {
        NotFound => libc::ENOENT,
        AlreadyExists => libc::EEXIST,
        AccessDenied | AuthRequired => libc::EACCES,
        IsADirectory => libc::EISDIR,
        NotADirectory => libc::ENOTDIR,
        DiskFull => libc::ENOSPC,
        InvalidName => libc::EINVAL,
        TimedOut => libc::ETIMEDOUT,
        _ => libc::EIO,
    }
}
fn protocol(frame: smb2::Frame, command: Command) -> Result<smb2::Frame, i32> {
    if frame.header.status == NtStatus::SUCCESS {
        Ok(frame)
    } else {
        Err(errno(smb2::Error::Protocol {
            status: frame.header.status,
            command,
        }))
    }
}
pub struct Fs {
    rt: tokio::runtime::Runtime,
    client: SmbClient,
    tree: Tree,
    paths: HashMap<u64, String>,
    inodes: HashMap<String, u64>,
    handles: HashMap<u64, (FileId, u64, bool)>,
    next_inode: u64,
    next_handle: u64,
    uid: u32,
    gid: u32,
}
impl Fs {
    pub fn new(
        rt: tokio::runtime::Runtime,
        client: SmbClient,
        tree: Tree,
        uid: u32,
        gid: u32,
    ) -> Self {
        Self {
            rt,
            client,
            tree,
            paths: HashMap::from([(1, "".into())]),
            inodes: HashMap::from([("".into(), 1)]),
            handles: HashMap::new(),
            next_inode: 2,
            next_handle: 1,
            uid,
            gid,
        }
    }
    fn path(&self, ino: u64) -> Result<String, i32> {
        self.paths.get(&ino).cloned().ok_or(libc::ENOENT)
    }
    fn child(&self, parent: u64, name: &OsStr) -> Result<String, i32> {
        let parent = self.path(parent)?;
        let name = name.to_str().ok_or(libc::EINVAL)?;
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(libc::EINVAL);
        };
        Ok(if parent.is_empty() {
            name.to_owned()
        } else {
            format!("{parent}/{name}")
        })
    }
    fn inode(&mut self, path: &str) -> u64 {
        if let Some(i) = self.inodes.get(path) {
            *i
        } else {
            let i = self.next_inode;
            self.next_inode += 1;
            self.inodes.insert(path.into(), i);
            self.paths.insert(i, path.into());
            i
        }
    }
    fn attr(&self, ino: u64, info: &FileInfo) -> FileAttr {
        let tm = |t: smb2::pack::FileTime| t.to_system_time().unwrap_or(UNIX_EPOCH);
        FileAttr {
            ino,
            size: info.size,
            blocks: info.size.div_ceil(512),
            atime: tm(info.accessed),
            mtime: tm(info.modified),
            ctime: tm(info.changed),
            crtime: tm(info.created),
            kind: if info.is_directory {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm: if info.attributes.is_readonly() {
                0o555
            } else if info.is_directory {
                0o755
            } else {
                0o644
            },
            nlink: 1,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
    fn stat(&mut self, ino: u64) -> Result<FileAttr, i32> {
        let path = self.path(ino)?;
        let info = self
            .rt
            .block_on(self.client.stat(&mut self.tree, &path))
            .map_err(errno)?;
        if info.is_link() {
            return Err(libc::EOPNOTSUPP);
        };
        Ok(self.attr(ino, &info))
    }
    fn open(&mut self, path: &str, flags: i32, create: bool) -> Result<u64, i32> {
        if flags & libc::O_APPEND != 0 {
            return Err(libc::EOPNOTSUPP);
        }
        let ino = self.inode(path);
        let mode = flags & libc::O_ACCMODE;
        let mut access = FileAccessMask::FILE_READ_ATTRIBUTES | FileAccessMask::SYNCHRONIZE;
        if mode != libc::O_WRONLY {
            access |= FileAccessMask::FILE_READ_DATA
        };
        if mode != libc::O_RDONLY {
            access |= FileAccessMask::FILE_WRITE_DATA | FileAccessMask::FILE_WRITE_ATTRIBUTES
        };
        let disposition = if create && flags & libc::O_EXCL != 0 {
            CreateDisposition::FileCreate
        } else if create {
            CreateDisposition::FileOpenIf
        } else {
            CreateDisposition::FileOpen
        };
        let req = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(access),
            file_attributes: 0,
            share_access: ShareAccess(7),
            create_disposition: disposition,
            create_options: 0x40 | 0x0020_0000,
            name: smb2::encode_path(path),
            create_contexts: vec![],
        };
        let frame = self
            .rt
            .block_on(self.client.connection().execute(
                Command::Create,
                &req,
                Some(self.tree.tree_id),
            ))
            .map_err(errno)
            .and_then(|f| protocol(f, Command::Create))?;
        let opened = CreateResponse::unpack(&mut ReadCursor::new(&frame.body)).map_err(errno)?;
        let id = opened.file_id;
        if opened.file_attributes & smb2::FileAttributes::REPARSE_POINT != 0 {
            let _ = self.rt.block_on(self.tree.close_handle(self.client.connection_mut(), id));
            return Err(libc::EOPNOTSUPP);
        }
        let fh = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(fh, (id, ino, mode != libc::O_RDONLY));
        if flags & libc::O_TRUNC != 0 {
            if let Err(error) = self.truncate(fh, 0) {
                self.handles.remove(&fh);
                let _ = self.rt.block_on(self.tree.close_handle(self.client.connection_mut(), id));
                return Err(error);
            }
        }
        Ok(fh)
    }
    fn handle(&self, fh: u64) -> Result<FileId, i32> {
        self.handles.get(&fh).map(|h| h.0).ok_or(libc::EBADF)
    }
    fn sync(&mut self, fh: u64) -> Result<(), i32> {
        let &(id, _, writable) = self.handles.get(&fh).ok_or(libc::EBADF)?;
        if !writable {
            return Ok(());
        }
        self.rt
            .block_on(self.client.flush_file(&self.tree, id))
            .map_err(errno)
    }
    fn truncate(&mut self, fh: u64, size: u64) -> Result<(), i32> {
        let req = SetInfoRequest {
            info_type: smb2::msg::query_info::InfoType::File,
            file_info_class: 20,
            additional_information: 0,
            file_id: self.handle(fh)?,
            buffer: size.to_le_bytes().to_vec(),
        };
        self.rt
            .block_on(self.client.connection().execute(
                Command::SetInfo,
                &req,
                Some(self.tree.tree_id),
            ))
            .map_err(errno)
            .and_then(|f| protocol(f, Command::SetInfo))
            .map(|_| ())
    }
}
impl Filesystem for Fs {
    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let r = self.child(parent, name).and_then(|p| {
            let i = self.inode(&p);
            self.stat(i)
        });
        match r {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }
    fn getattr(&mut self, _: &Request<'_>, ino: u64, _: Option<u64>, reply: ReplyAttr) {
        match self.stat(ino) {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }
    fn setattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        ctime: Option<std::time::SystemTime>,
        fh: Option<u64>,
        _: Option<std::time::SystemTime>,
        _: Option<std::time::SystemTime>,
        _: Option<std::time::SystemTime>,
        flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        if mode.is_some()
            || uid.is_some()
            || gid.is_some()
            || atime.is_some()
            || mtime.is_some()
            || ctime.is_some()
            || flags.is_some()
        {
            reply.error(libc::EOPNOTSUPP);
            return;
        }
        let result = (|| {
            if let Some(size) = size {
                let handle = if let Some(h) = fh {
                    h
                } else {
                    let path = self.path(ino)?;
                    self.open(&path, libc::O_WRONLY, false)?
                };
                let result = self.truncate(handle, size);
                if fh.is_none() {
                    if let Some((id, _, _)) = self.handles.remove(&handle) {
                        let _ = self
                            .rt
                            .block_on(self.tree.close_handle(self.client.connection_mut(), id));
                    }
                }
                result?
            }
            self.stat(ino)
        })();
        match result {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }
    fn open(&mut self, _: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let result = self.path(ino).and_then(|p| self.open(&p, flags, false));
        match result {
            Ok(fh) => reply.opened(fh, 1),
            Err(e) => reply.error(e),
        }
    }
    fn create(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _: u32,
        _: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let r = self.child(parent, name).and_then(|p| {
            let fh = self.open(&p, flags, true)?;
            let ino = self.inode(&p);
            match self.stat(ino) {
                Ok(a) => Ok((a, fh)),
                Err(e) => {
                    if let Some((id, _, _)) = self.handles.remove(&fh) {
                        let _ = self
                            .rt
                            .block_on(self.tree.close_handle(self.client.connection_mut(), id));
                    }
                    Err(e)
                }
            }
        });
        match r {
            Ok((a, fh)) => reply.created(&TTL, &a, 0, fh, 1),
            Err(e) => reply.error(e),
        }
    }
    fn read(
        &mut self,
        _: &Request<'_>,
        _: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyData,
    ) {
        let result = (|| {
            let req = ReadRequest {
                padding: 0x50,
                flags: 0,
                length: size.min(65536),
                offset: u64::try_from(offset).map_err(|_| libc::EINVAL)?,
                file_id: self.handle(fh)?,
                minimum_count: 0,
                channel: 0,
                remaining_bytes: 0,
                read_channel_info: vec![],
            };
            let f = self
                .rt
                .block_on(self.client.connection().execute(
                    Command::Read,
                    &req,
                    Some(self.tree.tree_id),
                ))
                .map_err(errno)?;
            if f.header.status == NtStatus::END_OF_FILE {
                return Ok(vec![]);
            }
            let f = protocol(f, Command::Read)?;
            ReadResponse::unpack(&mut ReadCursor::new(&f.body))
                .map(|r| r.data)
                .map_err(errno)
        })();
        match result {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(e),
        }
    }
    fn write(
        &mut self,
        _: &Request<'_>,
        _: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyWrite,
    ) {
        let r = (|| {
            let req = WriteRequest {
                data_offset: 112,
                offset: u64::try_from(offset).map_err(|_| libc::EINVAL)?,
                file_id: self.handle(fh)?,
                channel: 0,
                remaining_bytes: 0,
                write_channel_info_offset: 0,
                write_channel_info_length: 0,
                flags: 0,
                data: data[..data.len().min(65536)].to_vec(),
            };
            let f = self
                .rt
                .block_on(self.client.connection().execute(
                    Command::Write,
                    &req,
                    Some(self.tree.tree_id),
                ))
                .map_err(errno)
                .and_then(|f| protocol(f, Command::Write))?;
            WriteResponse::unpack(&mut ReadCursor::new(&f.body))
                .map(|r| r.count)
                .map_err(errno)
        })();
        match r {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }
    fn flush(&mut self, _: &Request<'_>, _: u64, fh: u64, _: u64, reply: ReplyEmpty) {
        match self.sync(fh) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
    fn fsync(&mut self, _: &Request<'_>, _: u64, fh: u64, _: bool, reply: ReplyEmpty) {
        match self.sync(fh) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
    fn release(
        &mut self,
        _: &Request<'_>,
        _: u64,
        fh: u64,
        _: i32,
        _: Option<u64>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        let r = self
            .handles
            .remove(&fh)
            .ok_or(libc::EBADF)
            .and_then(|(id, _, _)| {
                self.rt
                    .block_on(self.tree.close_handle(self.client.connection_mut(), id))
                    .map_err(errno)
            });
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
    fn readdir(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let r = self.path(ino).and_then(|p| {
            self.rt
                .block_on(self.client.list_directory(&mut self.tree, &p))
                .map(|e| (p, e))
                .map_err(errno)
        });
        match r {
            Ok((path, entries)) => {
                let parent = self.inode(parent_path(&path));
                let mut all = vec![
                    (ino, FileType::Directory, ".".to_string()),
                    (parent, FileType::Directory, "..".to_string()),
                ];
                for e in entries {
                    if e.name == "." || e.name == ".." {
                        continue;
                    }
                    let p = if path.is_empty() {
                        e.name.clone()
                    } else {
                        format!("{path}/{}", e.name)
                    };
                    let id = self.inode(&p);
                    all.push((
                        id,
                        if e.is_directory {
                            FileType::Directory
                        } else {
                            FileType::RegularFile
                        },
                        e.name,
                    ));
                }
                for (i, (id, k, n)) in all.into_iter().enumerate().skip(offset.max(0) as usize) {
                    if reply.add(id, (i + 1) as i64, k, n) {
                        break;
                    }
                }
                reply.ok()
            }
            Err(e) => reply.error(e),
        }
    }
    fn mkdir(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _: u32,
        _: u32,
        reply: ReplyEntry,
    ) {
        let r = self.child(parent, name).and_then(|p| {
            self.rt
                .block_on(self.client.create_directory(&self.tree, &p))
                .map_err(errno)?;
            let i = self.inode(&p);
            self.stat(i)
        });
        match r {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }
    fn unlink(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let r = self.child(parent, name).and_then(|p| {

            if !self.handles.is_empty() {
                return Err(libc::EBUSY);
            }
            self.rt
                .block_on(self.client.delete_file(&self.tree, &p))
                .map_err(errno)?;
            if let Some(i) = self.inodes.remove(&p) {
                self.paths.remove(&i);
            }
            Ok(())
        });
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
    fn rmdir(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let r = self.child(parent, name).and_then(|p| {
            if !self.handles.is_empty() {
                return Err(libc::EBUSY);
            }
            self.rt
                .block_on(self.client.delete_directory(&self.tree, &p))
                .map_err(errno)?;
            if let Some(i) = self.inodes.remove(&p) {
                self.paths.remove(&i);
            }
            Ok(())
        });
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
    fn rename(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let r = (|| {
            if flags & !(libc::RENAME_NOREPLACE as u32) != 0 {
                return Err(libc::EINVAL);
            }
            let from = self.child(parent, name)?;
            let to = self.child(newparent, newname)?;
            if from == to {
                return Ok(());
            }

            if !self.handles.is_empty() {
                return Err(libc::EBUSY);
            }
            self.rt
                .block_on(self.client.rename_with(
                    &self.tree,
                    &from,
                    &to,
                    smb2::RenameOptions::new().replace_if_exists(flags == 0),
                ))
                .map_err(errno)?;
            if let Some(i) = self.inodes.remove(&to) {
                self.paths.remove(&i);
            }
            let moved: Vec<_> = self
                .paths
                .iter()
                .filter(|(_, p)| *p == &from || p.starts_with(&(from.clone() + "/")))
                .map(|(i, p)| (*i, p.clone()))
                .collect();
            for (i, p) in moved {
                self.inodes.remove(&p);
                let new = format!("{to}{}", &p[from.len()..]);
                self.inodes.insert(new.clone(), i);
                self.paths.insert(i, new);
            }
            Ok(())
        })();
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }
}

struct MountedShare {
    _session: fuser::BackgroundSession,
    _directory: tempfile::TempDir,
    _watcher: std::process::Child,
}

static MOUNTS: std::sync::OnceLock<std::sync::Mutex<Vec<MountedShare>>> =
    std::sync::OnceLock::new();


pub(crate) async fn mount(
    server: String,
    share: String,
    username: String,
    password: zeroize::Zeroizing<String>,
    workgroup: String,
) -> Result<std::path::PathBuf, String> {
    tokio::task::spawn_blocking(move || {
        use std::process::{Command, Stdio};
        let mut mounts = MOUNTS.get_or_init(Default::default).lock().map_err(|_| "Mount registry unavailable")?;
        if (username.is_empty() || username.eq_ignore_ascii_case("guest")) && !password.is_empty() {
            return Err("Guest authentication cannot use a password".into());
        }
        if server.is_empty() || server.contains(['/', '@', '\0']) || share.is_empty() || share.contains(['/', '\\', '\0']) {
            return Err("Invalid SMB server or share".into());
        }
        let runtime = tokio::runtime::Runtime::new().map_err(|e|e.to_string())?;
        let address = if server.starts_with('[') || server.matches(':').count() == 1 { server.clone() }
            else if server.contains(':') { format!("[{server}]:445") } else { format!("{server}:445") };
        let mut client = runtime.block_on(SmbClient::connect(smb2::ClientConfig { addr:address, username, password:password.to_string(), domain:workgroup, timeout:Duration::from_secs(10), auto_reconnect:false, ..Default::default() })).map_err(|e|e.to_string())?;
        let tree = runtime.block_on(client.connect_share(&share)).map_err(|e|e.to_string())?;
        let base = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let directory = tempfile::Builder::new().prefix("brossh-smb-").tempdir_in(base).map_err(|e|e.to_string())?;
        let path = directory.path().to_owned();
        let fs = Fs::new(runtime,client,tree,nix::unistd::Uid::current().as_raw(),nix::unistd::Gid::current().as_raw());
        let session = fuser::spawn_mount2(fs,&path,&[fuser::MountOption::FSName("brossh-smb".into()),fuser::MountOption::NoSuid,fuser::MountOption::NoDev]).map_err(|e|format!("FUSE mount failed: {e}"))?;

        let watcher = Command::new("sh").arg("-c").arg("cat >/dev/null; fusermount3 -uz -- \"$1\" >/dev/null 2>&1; rmdir -- \"$1\" >/dev/null 2>&1").arg("brossh-mount-watch").arg(&path).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e|format!("Could not start mount cleanup: {e}"))?;
        mounts.push(MountedShare{_session:session,_directory:directory,_watcher:watcher});
        Ok(path)
    }).await.map_err(|e|format!("Mount worker failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn directory_parent_paths_stay_within_share() {
        assert_eq!(parent_path(""), "");
        assert_eq!(parent_path("folder"), "");
        assert_eq!(parent_path("folder/nested"), "folder");
        assert_eq!(parent_path("folder/nested/deep"), "folder/nested");
    }

    #[tokio::test]
    async fn guest_password_is_rejected_before_mounting() {
        let result = mount(
            "127.0.0.1:1".into(),
            "share".into(),
            "guest".into(),
            zeroize::Zeroizing::new("secret".into()),
            "".into(),
        )
        .await;
        assert!(result.unwrap_err().contains("Guest authentication"));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires /dev/fuse, fusermount3, and writable guest Samba share 127.0.0.1:38767/share"]
    async fn live_mount_writes_flushes_renames_and_unmounts() {
        let root = mount(
            "127.0.0.1:38767".into(),
            "share".into(),
            "guest".into(),
            zeroize::Zeroizing::new(String::new()),
            "WORKGROUP".into(),
        )
        .await
        .unwrap();
        let work = root.clone();
        tokio::task::spawn_blocking(move || {
            let dir = work.join(format!("brossh-fuse-test-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let source = dir.join("source");
            let target = dir.join("target");
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&source)
                .unwrap();
            file.write_all(b"hello").unwrap();
            file.sync_all().unwrap();
            file.seek(SeekFrom::Start(1)).unwrap();
            file.write_all(b"XYZ").unwrap();
            file.sync_all().unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            let mut content = String::new();
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "hXYZo");
            drop(file);
            std::fs::write(&target, b"keep").unwrap();
            let held = std::fs::File::open(&target).unwrap();
            assert_eq!(
                std::fs::rename(&source, &target)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EBUSY)
            );
            assert_eq!(std::fs::read(&target).unwrap(), b"keep");
            drop(held);
            std::fs::rename(&source, &target).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"hXYZo");
            std::fs::OpenOptions::new()
                .write(true)
                .open(&target)
                .unwrap()
                .set_len(2)
                .unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), b"hX");
            std::fs::remove_file(&target).unwrap();
            std::fs::remove_dir(&dir).unwrap();
        })
        .await
        .unwrap();
        let path = root.clone();
        tokio::task::spawn_blocking(move || {
            let mut mounts = MOUNTS.get().unwrap().lock().unwrap();
            let index = mounts
                .iter()
                .position(|mount| mount._directory.path() == path)
                .unwrap();
            drop(mounts.remove(index));
        })
        .await
        .unwrap();
        assert!(!crate::mounts::is_mounted(&root));
    }
}

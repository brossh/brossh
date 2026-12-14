
use remotefs::{
    AsyncRemoteFs, File, RemoteError, RemoteErrorType as Kind, RemoteResult,
    fs::{
        Capabilities, ExecOutput, FileType, Metadata, ReadOptions, SetMetadata, UnixPex,
        WriteOptions,
        stream::r#async::{AsyncReadStream, AsyncRemoteWrite, AsyncWriteStream},
    },
};
use ssh_transport::{EntryKind, RemoteStat, SftpClient, TransportError};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};
use tokio::io::AsyncReadExt;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

pub(super) struct Adapter(pub Arc<SftpClient>, std::sync::atomic::AtomicBool);
impl Adapter {
    pub(super) fn new(client: Arc<SftpClient>) -> Self {
        Self(client, std::sync::atomic::AtomicBool::new(true))
    }
}
fn path(p: &Path) -> RemoteResult<&str> {
    if !p.is_absolute() {
        return Err(RemoteError::new(Kind::InvalidPath));
    }
    p.to_str()
        .ok_or_else(|| RemoteError::new(Kind::InvalidPath))
}
fn map(e: TransportError) -> RemoteError {
    use ssh_transport::error::SftpErrorKind;
    let kind = match &e {
        TransportError::Sftp {
            kind: SftpErrorKind::NotFound,
            ..
        } => Kind::NoSuchFileOrDirectory,
        TransportError::Sftp {
            kind: SftpErrorKind::PermissionDenied,
            ..
        } => Kind::PermissionDenied,
        TransportError::Sftp {
            kind: SftpErrorKind::Unsupported,
            ..
        } => Kind::UnsupportedFeature,
        TransportError::Sftp {
            kind: SftpErrorKind::Connection(_),
            ..
        }
        | TransportError::ConnectionLost(_) => Kind::ConnectionError,
        _ => Kind::ProtocolError,
    };
    RemoteError::with_source(kind, e)
}
fn unsupported<T>() -> RemoteResult<T> {
    Err(RemoteError::new(Kind::UnsupportedFeature))
}
fn metadata(stat: RemoteStat) -> Metadata {
    let mut m = Metadata::default()
        .size(stat.size)
        .file_type(match stat.kind {
            EntryKind::Directory => FileType::Directory,
            EntryKind::Symlink => FileType::Symlink,
            _ => FileType::File,
        });
    m.mode = stat.permissions.map(UnixPex::from);
    m.uid = stat.uid;
    m.gid = stat.gid;
    m.modified = stat.modified.and_then(|t| {
        UNIX_EPOCH.checked_add(Duration::new(t.into(), stat.modified_nanos.unwrap_or(0)))
    });
    m.created = stat
        .created
        .and_then(|t| u64::try_from(t).ok())
        .and_then(|t| UNIX_EPOCH.checked_add(Duration::from_secs(t)));
    m
}

struct Writer(Compat<ssh_transport::sftp::RemoteFile>);
impl futures::io::AsyncWrite for Writer {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        b: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, b)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_close(cx)
    }
}
#[remotefs::async_trait]
impl AsyncRemoteWrite for Writer {
    async fn finish(self: Box<Self>) -> RemoteResult<()> {
        self.0
            .into_inner()
            .finish()
            .await
            .map_err(RemoteError::from)
    }
}

#[remotefs::async_trait]
impl AsyncRemoteFs for Adapter {
    async fn connect(&mut self) -> RemoteResult<()> {
        Err(RemoteError::new(if self.is_connected() {
            Kind::AlreadyConnected
        } else {
            Kind::NotConnected
        }))
    }
    async fn disconnect(&mut self) -> RemoteResult<()> {
        if !self.is_connected() {
            return Err(RemoteError::new(Kind::NotConnected));
        }
        self.0.close().await.map_err(map)?;
        self.1.store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }
    fn is_connected(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::Acquire)
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::STREAM_READ
            | Capabilities::STREAM_WRITE
            | Capabilities::RANGE_READ
            | Capabilities::COPY
            | Capabilities::SYMLINK
    }
    async fn list_dir(&self, p: &Path) -> RemoteResult<Vec<File>> {
        Ok(self
            .0
            .list_dir(path(p)?)
            .await
            .map_err(map)?
            .into_iter()
            .map(|e| File::new(e.path, metadata(e.stat)))
            .collect())
    }
    async fn stat(&self, p: &Path) -> RemoteResult<File> {
        Ok(File::new(
            p,
            metadata(self.0.stat(path(p)?).await.map_err(map)?),
        ))
    }
    async fn exists(&self, p: &Path) -> RemoteResult<bool> {
        self.0.exists(path(p)?).await.map_err(map)
    }
    async fn set_metadata(&self, _p: &Path, _metadata: &SetMetadata) -> RemoteResult<()> {
        unsupported()
    }
    async fn create_dir(&self, p: &Path, mode: Option<UnixPex>) -> RemoteResult<()> {
        if mode.is_some() {
            return unsupported();
        }
        self.0.create_dir(path(p)?).await.map_err(map)
    }
    async fn remove_file(&self, p: &Path) -> RemoteResult<()> {
        self.0.remove_file(path(p)?).await.map_err(map)
    }
    async fn remove_dir(&self, p: &Path) -> RemoteResult<()> {
        self.0.remove_dir(path(p)?).await.map_err(map)
    }
    async fn rename(&self, src: &Path, dest: &Path) -> RemoteResult<()> {
        self.0.rename(path(src)?, path(dest)?).await.map_err(map)
    }
    async fn copy(&self, src: &Path, dest: &Path) -> RemoteResult<()> {
        self.0
            .copy(path(src)?, path(dest)?)
            .await
            .map(|_| ())
            .map_err(map)
    }
    async fn symlink(&self, p: &Path, target: &Path) -> RemoteResult<()> {
        self.0.symlink(path(target)?, path(p)?).await.map_err(map)
    }
    async fn open(&self, p: &Path, opts: &ReadOptions) -> RemoteResult<AsyncReadStream> {
        let remote_path = path(p)?;
        let size = self.0.stat(remote_path).await.map_err(map)?.size;
        let offset = opts.offset.unwrap_or(0).min(size);
        let f = self.0.open_read(remote_path, offset).await.map_err(map)?;
        Ok(AsyncReadStream::from_tokio(
            f.take(opts.length.unwrap_or(u64::MAX)),
        ))
    }
    async fn create(&self, p: &Path, opts: &WriteOptions) -> RemoteResult<AsyncWriteStream> {
        if opts.mode.is_some() || opts.modified.is_some() {
            return unsupported();
        }
        let f = self.0.open_write(path(p)?, 0).await.map_err(map)?;
        Ok(AsyncWriteStream::new(Writer(f.compat_write())))
    }
    async fn append(&self, _p: &Path, _opts: &WriteOptions) -> RemoteResult<AsyncWriteStream> {
        unsupported()
    }
    async fn exec(&self, _cmd: &str) -> RemoteResult<ExecOutput> {
        unsupported()
    }
}

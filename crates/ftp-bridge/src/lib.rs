




use std::{
    fmt::Debug,
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use libunftp::ServerBuilder;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Mutex;
use unftp_core::{
    auth::{AuthenticationError, Authenticator, Credentials, DefaultUser, Principal},
    storage::{Error, ErrorKind, Fileinfo, Metadata, Result, StorageBackend, FEATURE_RESTART},
};




#[async_trait]
pub trait RemoteFilesystem: Send + Sync + Debug + 'static {
    async fn metadata(&self, path: &str) -> io::Result<RemoteMetadata>;
    async fn list(&self, path: &str) -> io::Result<Vec<(String, RemoteMetadata)>>;
    async fn read(&self, path: &str, offset: u64) -> io::Result<Vec<u8>>;
    async fn write(&self, path: &str, offset: u64, bytes: Vec<u8>) -> io::Result<u64>;
    
    
    async fn read_stream(
        &self,
        path: &str,
        offset: u64,
    ) -> io::Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        Ok(Box::new(io::Cursor::new(audit::observe(
            self.read(path, offset).await,
            "sftp",
            "operation",
            file!(),
            line!(),
        )?)))
    }
    
    async fn write_stream(
        &self,
        path: &str,
        offset: u64,
        mut input: Box<dyn AsyncRead + Send + Sync + Unpin>,
    ) -> io::Result<u64> {
        let mut bytes = Vec::new();
        audit::observe(
            input.read_to_end(&mut bytes).await,
            "sftp",
            "operation",
            file!(),
            line!(),
        )?;
        self.write(path, offset, bytes).await
    }
    async fn remove_file(&self, path: &str) -> io::Result<()>;
    async fn create_dir(&self, path: &str) -> io::Result<()>;
    async fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    async fn remove_dir(&self, path: &str) -> io::Result<()>;
    async fn canonicalize(&self, path: &str) -> io::Result<String>;
}



pub struct SshSftpFilesystem {
    client: Mutex<ssh_transport::sftp::SftpClient>,
}

impl Debug for SshSftpFilesystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            f.write_str("SshSftpFilesystem"),
            "sftp",
            "fmt",
            file!(),
            line!(),
        )
    }
}

impl SshSftpFilesystem {
    pub fn new(client: ssh_transport::sftp::SftpClient) -> Self {
        Self {
            client: Mutex::new(client),
        }
    }
}

fn transport_io(error: ssh_transport::TransportError) -> io::Error {
    let kind = match &error {
        ssh_transport::TransportError::Sftp {
            kind: ssh_transport::SftpErrorKind::NotFound,
            ..
        } => io::ErrorKind::NotFound,
        ssh_transport::TransportError::Sftp {
            kind: ssh_transport::SftpErrorKind::PermissionDenied,
            ..
        } => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

#[async_trait]
impl RemoteFilesystem for SshSftpFilesystem {
    async fn metadata(&self, path: &str) -> io::Result<RemoteMetadata> {
        use ssh_transport::sftp::EntryKind;
        let stat = audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .stat(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "metadata",
                file!(),
                line!(),
            ),
            "sftp",
            "metadata",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(RemoteMetadata {
                size: stat.size,
                directory: stat.kind == EntryKind::Directory,
                symlink: stat.kind == EntryKind::Symlink,
                modified: stat
                    .modified
                    .map(|seconds| UNIX_EPOCH + std::time::Duration::from_secs(seconds.into())),
                permissions: stat.permissions,
            }),
            "sftp",
            "metadata",
            file!(),
            line!(),
        )
    }

    async fn list(&self, path: &str) -> io::Result<Vec<(String, RemoteMetadata)>> {
        let entries = audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .list_dir(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "list",
                file!(),
                line!(),
            ),
            "sftp",
            "list",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(entries
                .into_iter()
                .map(|entry| {
                    let kind = entry.stat.kind;
                    (
                        entry.name,
                        RemoteMetadata {
                            size: entry.stat.size,
                            directory: kind == ssh_transport::sftp::EntryKind::Directory,
                            symlink: kind == ssh_transport::sftp::EntryKind::Symlink,
                            modified: entry.stat.modified.map(|seconds| {
                                UNIX_EPOCH + std::time::Duration::from_secs(seconds.into())
                            }),
                            permissions: entry.stat.permissions,
                        },
                    )
                })
                .collect()),
            "sftp",
            "list",
            file!(),
            line!(),
        )
    }

    async fn read(&self, path: &str, offset: u64) -> io::Result<Vec<u8>> {
        let bytes = audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .read_file(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "read",
                file!(),
                line!(),
            ),
            "sftp",
            "read",
            file!(),
            line!(),
        )?;
        let offset = audit::observe(
            audit::observe(
                usize::try_from(offset)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset too large")),
                "sftp",
                "read",
                file!(),
                line!(),
            ),
            "sftp",
            "read",
            file!(),
            line!(),
        )?;
        if offset > bytes.len() {
            return audit::observe(
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "offset beyond end of file",
                )),
                "sftp",
                "read",
                file!(),
                line!(),
            );
        }
        audit::observe(
            Ok(bytes[offset..].to_vec()),
            "sftp",
            "read",
            file!(),
            line!(),
        )
    }

    async fn write(&self, path: &str, offset: u64, mut bytes: Vec<u8>) -> io::Result<u64> {
        let client = self.client.lock().await;
        if offset > 0 {
            let mut existing = audit::observe(
                audit::observe(
                    client.read_file(path).await.map_err(transport_io),
                    "sftp",
                    "write",
                    file!(),
                    line!(),
                ),
                "sftp",
                "write",
                file!(),
                line!(),
            )?;
            let offset = audit::observe(
                audit::observe(
                    usize::try_from(offset).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "offset too large")
                    }),
                    "sftp",
                    "write",
                    file!(),
                    line!(),
                ),
                "sftp",
                "write",
                file!(),
                line!(),
            )?;
            if offset > existing.len() {
                return audit::observe(
                    Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "offset beyond end of file",
                    )),
                    "sftp",
                    "write",
                    file!(),
                    line!(),
                );
            }
            existing.truncate(offset);
            existing.append(&mut bytes);
            bytes = existing;
        }
        let len = bytes.len() as u64;
        audit::observe(
            audit::observe(
                client.write_file(path, &bytes).await.map_err(transport_io),
                "sftp",
                "write",
                file!(),
                line!(),
            ),
            "sftp",
            "write",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(len), "sftp", "write", file!(), line!())
    }

    async fn read_stream(
        &self,
        path: &str,
        offset: u64,
    ) -> io::Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        let file = audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .open_read(path, offset)
                    .await
                    .map_err(transport_io),
                "sftp",
                "read_stream",
                file!(),
                line!(),
            ),
            "sftp",
            "read_stream",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(Box::new(file)), "sftp", "read_stream", file!(), line!())
    }

    async fn write_stream(
        &self,
        path: &str,
        offset: u64,
        mut input: Box<dyn AsyncRead + Send + Sync + Unpin>,
    ) -> io::Result<u64> {
        let mut file = audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .open_write(path, offset)
                    .await
                    .map_err(transport_io),
                "sftp",
                "write_stream",
                file!(),
                line!(),
            ),
            "sftp",
            "write_stream",
            file!(),
            line!(),
        )?;
        let written = audit::observe(
            tokio::io::copy(&mut input, &mut file).await,
            "sftp",
            "write_stream",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.finish().await,
            "sftp",
            "write_stream",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(written), "sftp", "write_stream", file!(), line!())
    }

    async fn remove_file(&self, path: &str) -> io::Result<()> {
        audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .remove_file(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "remove_file",
                file!(),
                line!(),
            ),
            "sftp",
            "remove_file",
            file!(),
            line!(),
        )
    }
    async fn create_dir(&self, path: &str) -> io::Result<()> {
        audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .create_dir(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "create_dir",
                file!(),
                line!(),
            ),
            "sftp",
            "create_dir",
            file!(),
            line!(),
        )
    }
    async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .rename(from, to)
                    .await
                    .map_err(transport_io),
                "sftp",
                "rename",
                file!(),
                line!(),
            ),
            "sftp",
            "rename",
            file!(),
            line!(),
        )
    }
    async fn remove_dir(&self, path: &str) -> io::Result<()> {
        audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .remove_dir(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "remove_dir",
                file!(),
                line!(),
            ),
            "sftp",
            "remove_dir",
            file!(),
            line!(),
        )
    }
    async fn canonicalize(&self, path: &str) -> io::Result<String> {
        audit::observe(
            audit::observe(
                self.client
                    .lock()
                    .await
                    .canonicalize(path)
                    .await
                    .map_err(transport_io),
                "sftp",
                "canonicalize",
                file!(),
                line!(),
            ),
            "sftp",
            "canonicalize",
            file!(),
            line!(),
        )
    }
}

#[derive(Clone, Debug)]
pub struct RemoteMetadata {
    pub size: u64,
    pub directory: bool,
    pub symlink: bool,
    pub modified: Option<SystemTime>,
    pub permissions: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct FtpMetadata(RemoteMetadata);

impl Metadata for FtpMetadata {
    fn len(&self) -> u64 {
        self.0.size
    }
    fn is_dir(&self) -> bool {
        self.0.directory
    }
    fn is_file(&self) -> bool {
        !self.0.directory && !self.0.symlink
    }
    fn is_symlink(&self) -> bool {
        self.0.symlink
    }
    fn modified(&self) -> Result<SystemTime> {
        audit::observe(
            Ok(self.0.modified.unwrap_or(UNIX_EPOCH)),
            "sftp",
            "modified",
            file!(),
            line!(),
        )
    }
    fn gid(&self) -> u32 {
        0
    }
    fn uid(&self) -> u32 {
        0
    }
    fn permissions(&self) -> unftp_core::storage::Permissions {
        unftp_core::storage::Permissions(self.0.permissions.unwrap_or(0o755))
    }
}

#[derive(Clone)]
pub struct SftpStorage {
    remote: Arc<dyn RemoteFilesystem>,
    root: String,
}



pub struct FtpPasswordAuth {
    username: String,
    password: zeroize::Zeroizing<String>,
}

impl Debug for FtpPasswordAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            f.debug_struct("FtpPasswordAuth")
                .field("username", &self.username)
                .field("password", &"[redacted]")
                .finish(),
            "sftp",
            "fmt",
            file!(),
            line!(),
        )
    }
}

impl FtpPasswordAuth {
    pub fn new(username: String, password: String) -> Self {
        Self {
            username,
            password: zeroize::Zeroizing::new(password),
        }
    }
}

#[async_trait]
impl Authenticator for FtpPasswordAuth {
    async fn authenticate(
        &self,
        username: &str,
        creds: &Credentials,
    ) -> std::result::Result<Principal, AuthenticationError> {
        audit::observe(
            if username == self.username
                && creds.password.as_deref() == Some(self.password.as_str())
            {
                Ok(Principal {
                    username: username.to_owned(),
                })
            } else {
                audit::observe(
                    Err(AuthenticationError::BadPassword),
                    "sftp",
                    "authenticate",
                    file!(),
                    line!(),
                )
            },
            "sftp",
            "authenticate",
            file!(),
            line!(),
        )
    }
}

impl Debug for SftpStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            f.debug_struct("SftpStorage").finish_non_exhaustive(),
            "sftp",
            "fmt",
            file!(),
            line!(),
        )
    }
}

impl SftpStorage {
    pub fn new(remote: Arc<dyn RemoteFilesystem>) -> Self {
        Self {
            remote,
            root: "/".into(),
        }
    }

    
    pub fn rooted(remote: Arc<dyn RemoteFilesystem>, remote_root: &str) -> io::Result<Self> {
        let mut parts = Vec::new();
        for component in Path::new(remote_root).components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(part) => parts.push(
                    audit::observe(
                        part.to_str().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "root is not UTF-8")
                        }),
                        "sftp",
                        "rooted",
                        file!(),
                        line!(),
                    )?
                    .to_owned(),
                ),
                Component::ParentDir | Component::Prefix(_) => {
                    return audit::observe(
                        Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "root cannot contain parent traversal",
                        )),
                        "sftp",
                        "rooted",
                        file!(),
                        line!(),
                    );
                }
            }
        }
        let root = if parts.is_empty() {
            "/".into()
        } else {
            format!("/{}", parts.join("/"))
        };
        audit::observe(
            Ok(Self { remote, root }),
            "sftp",
            "rooted",
            file!(),
            line!(),
        )
    }

    fn path(&self, path: &Path) -> Result<String> {
        let mut parts = Vec::new();
        for c in path.components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(n) => parts.push(
                    audit::observe(
                        n.to_str().ok_or(ErrorKind::FileNameNotAllowedError),
                        "sftp",
                        "path",
                        file!(),
                        line!(),
                    )?
                    .to_owned(),
                ),
                Component::ParentDir | Component::Prefix(_) => {
                    return audit::observe(
                        Err(ErrorKind::FileNameNotAllowedError.into()),
                        "sftp",
                        "path",
                        file!(),
                        line!(),
                    );
                }
            }
        }
        let suffix = parts.join("/");
        audit::observe(
            Ok(match (self.root.as_str(), suffix.is_empty()) {
                ("/", true) => "/".into(),
                ("/", false) => format!("/{suffix}"),
                (root, true) => root.into(),
                (root, false) => format!("{root}/{suffix}"),
            }),
            "sftp",
            "path",
            file!(),
            line!(),
        )
    }

    fn map_io(error: io::Error) -> Error {
        Error::from(error)
    }
}

#[async_trait]
impl StorageBackend<DefaultUser> for SftpStorage {
    type Metadata = FtpMetadata;

    fn supported_features(&self) -> u32 {
        FEATURE_RESTART
    }

    async fn metadata<P: AsRef<Path> + Send + Debug>(
        &self,
        _user: &DefaultUser,
        path: P,
    ) -> Result<Self::Metadata> {
        audit::observe(
            audit::observe(
                self.remote
                    .metadata(&audit::observe(
                        self.path(path.as_ref()),
                        "sftp",
                        "metadata",
                        file!(),
                        line!(),
                    )?)
                    .await
                    .map(FtpMetadata)
                    .map_err(Self::map_io),
                "sftp",
                "metadata",
                file!(),
                line!(),
            ),
            "sftp",
            "metadata",
            file!(),
            line!(),
        )
    }

    async fn list<P: AsRef<Path> + Send + Debug>(
        &self,
        _user: &DefaultUser,
        path: P,
    ) -> Result<Vec<Fileinfo<PathBuf, Self::Metadata>>> {
        let path = audit::observe(self.path(path.as_ref()), "sftp", "list", file!(), line!())?;
        audit::observe(
            audit::observe(
                audit::observe(
                    self.remote.list(&path).await.map_err(Self::map_io),
                    "sftp",
                    "list",
                    file!(),
                    line!(),
                ),
                "sftp",
                "list",
                file!(),
                line!(),
            )?
            .into_iter()
            .map(|(name, meta)| {
                if name == "." || name == ".." || name.contains('/') {
                    return audit::observe(
                        Err(ErrorKind::FileNameNotAllowedError.into()),
                        "sftp",
                        "list",
                        file!(),
                        line!(),
                    );
                }
                Ok(Fileinfo {
                    path: PathBuf::from(name),
                    metadata: FtpMetadata(meta),
                })
            })
            .collect(),
            "sftp",
            "list",
            file!(),
            line!(),
        )
    }

    async fn get<P: AsRef<Path> + Send + Debug>(
        &self,
        _user: &DefaultUser,
        path: P,
        start_pos: u64,
    ) -> Result<Box<dyn AsyncRead + Send + Sync + Unpin>> {
        audit::observe(
            audit::observe(
                self.remote
                    .read_stream(
                        &audit::observe(self.path(path.as_ref()), "sftp", "get", file!(), line!())?,
                        start_pos,
                    )
                    .await
                    .map_err(Self::map_io),
                "sftp",
                "get",
                file!(),
                line!(),
            ),
            "sftp",
            "get",
            file!(),
            line!(),
        )
    }

    async fn put<P, R>(&self, _user: &DefaultUser, input: R, path: P, start_pos: u64) -> Result<u64>
    where
        P: AsRef<Path> + Send + Debug,
        R: AsyncRead + Send + Sync + Unpin + 'static,
    {
        audit::observe(
            audit::observe(
                self.remote
                    .write_stream(
                        &audit::observe(self.path(path.as_ref()), "sftp", "put", file!(), line!())?,
                        start_pos,
                        Box::new(input),
                    )
                    .await
                    .map_err(Self::map_io),
                "sftp",
                "put",
                file!(),
                line!(),
            ),
            "sftp",
            "put",
            file!(),
            line!(),
        )
    }

    async fn del<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<()> {
        audit::observe(
            audit::observe(
                self.remote
                    .remove_file(&audit::observe(
                        self.path(path.as_ref()),
                        "sftp",
                        "del",
                        file!(),
                        line!(),
                    )?)
                    .await
                    .map_err(Self::map_io),
                "sftp",
                "del",
                file!(),
                line!(),
            ),
            "sftp",
            "del",
            file!(),
            line!(),
        )
    }
    async fn mkd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<()> {
        audit::observe(
            audit::observe(
                self.remote
                    .create_dir(&audit::observe(
                        self.path(path.as_ref()),
                        "sftp",
                        "mkd",
                        file!(),
                        line!(),
                    )?)
                    .await
                    .map_err(Self::map_io),
                "sftp",
                "mkd",
                file!(),
                line!(),
            ),
            "sftp",
            "mkd",
            file!(),
            line!(),
        )
    }
    async fn rename<P: AsRef<Path> + Send + Debug>(
        &self,
        _user: &DefaultUser,
        from: P,
        to: P,
    ) -> Result<()> {
        audit::observe(
            audit::observe(
                self.remote
                    .rename(
                        &audit::observe(
                            self.path(from.as_ref()),
                            "sftp",
                            "rename",
                            file!(),
                            line!(),
                        )?,
                        &audit::observe(
                            self.path(to.as_ref()),
                            "sftp",
                            "rename",
                            file!(),
                            line!(),
                        )?,
                    )
                    .await
                    .map_err(Self::map_io),
                "sftp",
                "rename",
                file!(),
                line!(),
            ),
            "sftp",
            "rename",
            file!(),
            line!(),
        )
    }
    async fn rmd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<()> {
        audit::observe(
            audit::observe(
                self.remote
                    .remove_dir(&audit::observe(
                        self.path(path.as_ref()),
                        "sftp",
                        "rmd",
                        file!(),
                        line!(),
                    )?)
                    .await
                    .map_err(Self::map_io),
                "sftp",
                "rmd",
                file!(),
                line!(),
            ),
            "sftp",
            "rmd",
            file!(),
            line!(),
        )
    }
    async fn cwd<P: AsRef<Path> + Send + Debug>(&self, _user: &DefaultUser, path: P) -> Result<()> {
        let path = self.path(path.as_ref())?;
        let path = self
            .remote
            .canonicalize(&path)
            .await
            .map_err(Self::map_io)?;
        let metadata = self.remote.metadata(&path).await.map_err(Self::map_io)?;
        audit::observe(
            if metadata.directory {
                Ok(())
            } else {
                Err(ErrorKind::PermanentDirectoryNotAvailable.into())
            },
            "sftp",
            "cwd",
            file!(),
            line!(),
        )
    }
}


pub fn server(
    remote: Arc<dyn RemoteFilesystem>,
    username: String,
    password: String,
    passive_ports: std::ops::RangeInclusive<u16>,
) -> libunftp::Server<SftpStorage, DefaultUser> {
    server_at(remote, username, password, passive_ports, "/")
        .expect("the default FTP root is valid")
}


pub fn server_at(
    remote: Arc<dyn RemoteFilesystem>,
    username: String,
    password: String,
    passive_ports: std::ops::RangeInclusive<u16>,
    remote_root: &str,
) -> std::result::Result<libunftp::Server<SftpStorage, DefaultUser>, String> {
    let storage = audit::observe(
        audit::observe(
            SftpStorage::rooted(remote, remote_root).map_err(|error| error.to_string()),
            "sftp",
            "server_at",
            file!(),
            line!(),
        ),
        "sftp",
        "server_at",
        file!(),
        line!(),
    )?;
    let root = storage.root.clone();
    let remote = storage.remote.clone();
    let auth = Arc::new(FtpPasswordAuth::new(username, password));
    audit::observe(
        audit::observe(
            ServerBuilder::with_authenticator(
                Box::new(move || SftpStorage {
                    remote: remote.clone(),
                    root: root.clone(),
                }),
                auth,
            )
            .passive_ports(passive_ports)
            .build()
            .map_err(|error| format!("invalid FTP bridge configuration: {error:?}")),
            "sftp",
            "server_at",
            file!(),
            line!(),
        ),
        "sftp",
        "server_at",
        file!(),
        line!(),
    )
}

pub fn local_only(address: std::net::SocketAddr) -> bool {
    address.ip().is_loopback()
}



pub async fn serve_loopback(
    remote: Arc<dyn RemoteFilesystem>,
    username: String,
    password: String,
    port: u16,
    passive_ports: std::ops::RangeInclusive<u16>,
) -> std::result::Result<(), libunftp::ServerError> {
    audit::observe(
        server(remote, username, password, passive_ports)
            .listen(format!("127.0.0.1:{port}"))
            .await,
        "sftp",
        "serve_loopback",
        file!(),
        line!(),
    )
}


pub async fn serve_loopback_at(
    remote: Arc<dyn RemoteFilesystem>,
    username: String,
    password: String,
    port: u16,
    passive_ports: std::ops::RangeInclusive<u16>,
    remote_root: &str,
) -> std::result::Result<(), String> {
    audit::observe(
        audit::observe(
            audit::observe(
                server_at(remote, username, password, passive_ports, remote_root),
                "sftp",
                "serve_loopback_at",
                file!(),
                line!(),
            )?
            .listen(format!("127.0.0.1:{port}"))
            .await
            .map_err(|error| format!("{error:?}")),
            "sftp",
            "serve_loopback_at",
            file!(),
            line!(),
        ),
        "sftp",
        "serve_loopback_at",
        file!(),
        line!(),
    )
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeStatus {
    Starting,
    Listening,
    Stopped(std::result::Result<(), String>),
}



pub struct BridgeHandle {
    task: tokio::task::JoinHandle<()>,
    status: tokio::sync::watch::Receiver<BridgeStatus>,
    status_tx: tokio::sync::watch::Sender<BridgeStatus>,
}

impl Debug for BridgeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            f.debug_struct("BridgeHandle")
                .field("status", &self.status())
                .finish(),
            "sftp",
            "fmt",
            file!(),
            line!(),
        )
    }
}

impl BridgeHandle {
    pub fn status(&self) -> BridgeStatus {
        self.status.borrow().clone()
    }

    pub fn stop(&self) {
        self.task.abort();
        self.status_tx.send_replace(BridgeStatus::Stopped(Ok(())));
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.task.abort();
        self.status_tx.send_replace(BridgeStatus::Stopped(Ok(())));
    }
}




pub async fn start_loopback(
    remote: Arc<dyn RemoteFilesystem>,
    username: String,
    password: String,
    port: u16,
    passive_ports: std::ops::RangeInclusive<u16>,
) -> std::result::Result<BridgeHandle, String> {
    let (status_tx, status) = tokio::sync::watch::channel(BridgeStatus::Starting);
    let task_tx = status_tx.clone();
    let task = tokio::spawn(async move {
        let result = audit::observe(
            serve_loopback(remote, username, password, port, passive_ports)
                .await
                .map_err(|error| format!("{error:?}")),
            "sftp",
            "start_loopback",
            file!(),
            line!(),
        );
        task_tx.send_replace(BridgeStatus::Stopped(result));
    });
    let handle = BridgeHandle {
        task,
        status,
        status_tx,
    };
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
            match handle.status() {
                BridgeStatus::Stopped(Err(error)) => {
                    return audit::observe(Err(error), "sftp", "start_loopback", file!(), line!())
                }
                BridgeStatus::Stopped(Ok(())) => {
                    return audit::observe(
                        Err("FTP listener stopped during startup".into()),
                        "sftp",
                        "start_loopback",
                        file!(),
                        line!(),
                    );
                }
                BridgeStatus::Listening => return Ok(handle),
                BridgeStatus::Starting => {}
            }
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                handle.status_tx.send_if_modified(|state| {
                    if matches!(state, BridgeStatus::Starting) {
                        *state = BridgeStatus::Listening;
                        true
                    } else {
                        false
                    }
                });
                if matches!(handle.status(), BridgeStatus::Listening) {
                    return Ok(handle);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return audit::observe(
                    Err("timed out waiting for FTP listener to accept connections".into()),
                    "sftp",
                    "start_loopback",
                    file!(),
                    line!(),
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn sftp_errors_keep_permanent_ftp_error_types() {
        for (kind, expected) in [
            (
                ssh_transport::SftpErrorKind::NotFound,
                ErrorKind::PermanentFileNotAvailable,
            ),
            (
                ssh_transport::SftpErrorKind::PermissionDenied,
                ErrorKind::PermissionDenied,
            ),
        ] {
            let error = ssh_transport::TransportError::Sftp {
                op: "read",
                path: "/test".into(),
                kind,
            };
            assert_eq!(SftpStorage::map_io(transport_io(error)).kind(), expected);
        }
    }

    #[test]
    fn paths_are_rooted_and_cannot_escape() {
        let storage = SftpStorage::new(Arc::new(MemoryRemote::default()));
        assert_eq!(storage.path(Path::new("/a/b")).unwrap(), "/a/b");
        assert_eq!(storage.path(Path::new(".")).unwrap(), "/");
        assert_eq!(
            storage.path(Path::new("../secret")).unwrap_err().kind(),
            ErrorKind::FileNameNotAllowedError
        );
    }

    #[test]
    fn ftp_root_maps_to_configured_remote_directory_without_escape() {
        let storage = SftpStorage::rooted(
            Arc::new(MemoryRemote::default()),
            "/home/vsshtest/content/.",
        )
        .unwrap();
        assert_eq!(
            storage.path(Path::new("/")).unwrap(),
            "/home/vsshtest/content"
        );
        assert_eq!(
            storage.path(Path::new("readme.txt")).unwrap(),
            "/home/vsshtest/content/readme.txt"
        );
        assert_eq!(
            storage.path(Path::new("../secret")).unwrap_err().kind(),
            ErrorKind::FileNameNotAllowedError
        );
        assert!(SftpStorage::rooted(Arc::new(MemoryRemote::default()), "../../etc").is_err());
    }

    #[test]
    fn non_loopback_listener_requires_explicit_review() {
        assert!(local_only("127.0.0.1:2121".parse().unwrap()));
        assert!(!local_only("0.0.0.0:2121".parse().unwrap()));
    }

    #[tokio::test]
    async fn credentials_are_checked_without_debug_leaks() {
        use unftp_core::auth::ChannelEncryptionState;
        let auth = FtpPasswordAuth::new("ftp-user".into(), "secret-value".into());
        let right = Credentials {
            password: Some("secret-value".into()),
            certificate_chain: None,
            source_ip: "127.0.0.1".parse().unwrap(),
            command_channel_security: ChannelEncryptionState::Plaintext,
        };
        let wrong = Credentials {
            password: Some("wrong".into()),
            ..right.clone()
        };
        assert!(auth.authenticate("ftp-user", &right).await.is_ok());
        assert!(auth.authenticate("ftp-user", &wrong).await.is_err());
        assert!(!format!("{auth:?}").contains("secret-value"));
    }

    #[derive(Debug, Default)]
    struct MemoryRemote(Mutex<BTreeMap<String, Vec<u8>>>);

    #[async_trait]
    impl RemoteFilesystem for MemoryRemote {
        async fn metadata(&self, path: &str) -> io::Result<RemoteMetadata> {
            let files = self.0.lock().await;
            if path != "/" && !files.contains_key(path) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "missing file"));
            }
            Ok(RemoteMetadata {
                size: files.get(path).map_or(0, |bytes| bytes.len() as u64),
                directory: path == "/",
                symlink: false,
                modified: None,
                permissions: Some(if path == "/" { 0o755 } else { 0o644 }),
            })
        }
        async fn list(&self, path: &str) -> io::Result<Vec<(String, RemoteMetadata)>> {
            let files = self.0.lock().await;
            let prefix = if path == "/" {
                "/".to_owned()
            } else {
                format!("{path}/")
            };
            Ok(files
                .iter()
                .filter_map(|(name, bytes)| {
                    name.strip_prefix(&prefix)
                        .filter(|tail| !tail.contains('/'))
                        .map(|tail| {
                            (
                                tail.to_owned(),
                                RemoteMetadata {
                                    size: bytes.len() as u64,
                                    directory: false,
                                    symlink: false,
                                    modified: None,
                                    permissions: Some(0o644),
                                },
                            )
                        })
                })
                .collect())
        }
        async fn read(&self, path: &str, offset: u64) -> io::Result<Vec<u8>> {
            let files = self.0.lock().await;
            let bytes = files
                .get(path)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing file"))?;
            let offset = usize::try_from(offset)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset too large"))?;
            Ok(bytes
                .get(offset..)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset beyond end"))?
                .to_vec())
        }
        async fn write(&self, path: &str, offset: u64, bytes: Vec<u8>) -> io::Result<u64> {
            let mut files = self.0.lock().await;
            let existing = files.entry(path.to_owned()).or_default();
            let offset = usize::try_from(offset)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset too large"))?;
            if offset > existing.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "offset beyond end",
                ));
            }
            existing.truncate(offset);
            existing.extend_from_slice(&bytes);
            Ok(existing.len() as u64)
        }
        async fn remove_file(&self, path: &str) -> io::Result<()> {
            self.0
                .lock()
                .await
                .remove(path)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing file"))?;
            Ok(())
        }
        async fn create_dir(&self, _path: &str) -> io::Result<()> {
            Ok(())
        }
        async fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            let mut files = self.0.lock().await;
            let bytes = files
                .remove(from)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing file"))?;
            files.insert(to.to_owned(), bytes);
            Ok(())
        }
        async fn remove_dir(&self, path: &str) -> io::Result<()> {
            if path != "/" {
                return Err(io::Error::new(io::ErrorKind::NotFound, "missing directory"));
            }
            Ok(())
        }
        async fn canonicalize(&self, path: &str) -> io::Result<String> {
            Ok(path.to_owned())
        }
    }

    #[tokio::test]
    async fn libunftp_accepts_login_and_answers_pwd_over_loopback() {
        use tokio::{
            io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
            net::TcpStream,
        };
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let memory = Arc::new(MemoryRemote::default());
        memory
            .0
            .lock()
            .await
            .insert("/seed.txt".into(), b"listed".to_vec());
        let remote: Arc<dyn RemoteFilesystem> = memory.clone();
        let server = start_loopback(remote, "user".into(), "pass".into(), port, 41000..=41001)
            .await
            .expect("listener reports successful bind");
        assert_eq!(server.status(), BridgeStatus::Listening);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let stream = loop {
                match TcpStream::connect(("127.0.0.1", port)).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                }
            };
            let (read, mut write) = stream.into_split();
            let mut read = BufReader::new(read);
            let mut line = String::new();
            read.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("220"), "{line}");
            write.write_all(b"USER user\r\n").await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("331"), "{line}");
            write.write_all(b"PASS pass\r\n").await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("230"), "{line}");
            write.write_all(b"PWD\r\n").await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("257"), "{line}");

            write.write_all(b"CWD /missing\r\n").await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("550"), "{line}");
            write.write_all(b"CWD /seed.txt\r\n").await.unwrap();
            line.clear();
            read.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("550"), "{line}");

            async fn reply(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
                let mut line = String::new();
                tokio::time::timeout(std::time::Duration::from_secs(3), read.read_line(&mut line))
                    .await
                    .expect("FTP reply timed out")
                    .unwrap();
                line
            }
            async fn passive_port(
                read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
                write: &mut tokio::net::tcp::OwnedWriteHalf,
            ) -> u16 {
                write.write_all(b"PASV\r\n").await.unwrap();
                let line = reply(read).await;
                assert!(line.starts_with("227"), "{line}");
                let tuple = line
                    .split('(')
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                    .unwrap();
                let values: Vec<u16> = tuple.split(',').map(|v| v.parse().unwrap()).collect();
                values[4] * 256 + values[5]
            }
            let port = passive_port(&mut read, &mut write).await;
            let mut listing = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write.write_all(b"LIST\r\n").await.unwrap();
            let first = reply(&mut read).await;
            assert!(first.starts_with("150"), "{first}");
            let mut listing_bytes = Vec::new();
            listing.read_to_end(&mut listing_bytes).await.unwrap();
            let done = reply(&mut read).await;
            assert!(done.starts_with("226"), "{done}");
            assert!(String::from_utf8_lossy(&listing_bytes).contains("seed.txt"));

            let payload = b"round trip from FTP through SFTP storage\n";
            let port = passive_port(&mut read, &mut write).await;
            let mut upload = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write.write_all(b"STOR /upload.txt\r\n").await.unwrap();
            let first = reply(&mut read).await;
            assert!(first.starts_with("150"), "{first}");
            upload.write_all(payload).await.unwrap();
            drop(upload);
            let done = reply(&mut read).await;
            assert!(done.starts_with("226"), "{done}");
            assert_eq!(memory.0.lock().await.get("/upload.txt").unwrap(), payload);

            let port = passive_port(&mut read, &mut write).await;
            let mut download = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            write.write_all(b"RETR /upload.txt\r\n").await.unwrap();
            let first = reply(&mut read).await;
            assert!(first.starts_with("150"), "{first}");
            let mut downloaded = Vec::new();
            download.read_to_end(&mut downloaded).await.unwrap();
            let done = reply(&mut read).await;
            assert!(done.starts_with("226"), "{done}");
            assert_eq!(downloaded, payload);
        })
        .await;
        server.stop();
        assert_eq!(server.status(), BridgeStatus::Stopped(Ok(())));
        result.expect("FTP loopback smoke timed out");
    }

    #[tokio::test]
    async fn supervised_start_returns_bind_failure_instead_of_false_readiness() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        let error = start_loopback(
            Arc::new(MemoryRemote::default()),
            "user".into(),
            "password".into(),
            port,
            41002..=41003,
        )
        .await
        .expect_err("occupied port must fail before reporting ready");
        assert!(error.contains("Address already in use"), "{error}");
    }

    
    
    #[tokio::test]
    async fn ssh_sftp_storage_adapter_round_trips_files_over_ftp() {
        use ssh_transport::{ConnectOptions, Credentials, HostKeyPolicy, KnownHosts, SshSession};
        use tokio::{
            io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
            net::TcpStream,
        };

        if !ssh_transport::testing::sftp_server_available() {
            eprintln!("skipped: OpenSSH sftp-server is not installed");
            return;
        }
        let remote_home = tempfile::tempdir().expect("remote home");
        let port = ssh_transport::testing::spawn_server_with_home(remote_home.path()).await;
        let mut options = ConnectOptions::new("127.0.0.1", port, "bridge-test");
        options.host_key_policy = HostKeyPolicy::TrustOnFirstUse;
        let known_hosts = Arc::new(std::sync::Mutex::new(KnownHosts::in_memory()));
        let session = SshSession::connect(
            options,
            &Credentials::password(ssh_transport::testing::PASSWORD),
            known_hosts,
        )
        .await
        .expect("SSH connect");
        let filesystem = Arc::new(SshSftpFilesystem::new(
            session.sftp().await.expect("SFTP channel"),
        ));

        let directory = remote_home.path().display().to_string();
        let missing = format!("{directory}/does-not-exist");
        assert_eq!(
            filesystem.metadata(&missing).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            filesystem
                .read_stream(&missing, 0)
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotFound
        );
        let seed = format!("{directory}/seed.txt");
        let file = format!("{directory}/ftp-upload.txt");
        let payload = b"FTP upload through the real SSH/SFTP storage adapter\n";
        filesystem
            .write(&seed, 0, b"seed".to_vec())
            .await
            .expect("seed remote home");

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ftp_port = probe.local_addr().unwrap().port();
        drop(probe);
        let remote: Arc<dyn RemoteFilesystem> = filesystem.clone();
        let server = tokio::spawn(serve_loopback(
            remote,
            "bridge-test".into(),
            "bridge-password".into(),
            ftp_port,
            42000..=42003,
        ));
        
        
        let curl_upload = format!("{directory}/curl-upload.txt");
        let directory_url = format!("ftp://127.0.0.1:{ftp_port}{directory}/");
        let upload_url = format!("ftp://127.0.0.1:{ftp_port}{curl_upload}");
        let download_url = upload_url.clone();
        let curl_payload = payload.to_vec();
        let curl_directory = directory.clone();
        type CurlResult = std::result::Result<Option<(Vec<u8>, Vec<u8>, String, u64, Option<String>)>, String>;
        let curl_result = tokio::task::spawn_blocking(
            move || -> CurlResult {
                use std::io::Write;
                use std::process::{Command, Stdio};

                if Command::new("curl").arg("--version").output().is_err() {
                    return Ok(None);
                }
                let credentials = "bridge-test:bridge-password";
                let listing = Command::new("curl")
                    .args([
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--max-time",
                        "8",
                        "--disable-epsv",
                        "--list-only",
                        "--user",
                        credentials,
                        &directory_url,
                    ])
                    .output()
                    .map_err(|error| error.to_string())?;
                if !listing.status.success() {
                    return Err(format!(
                        "curl FTP LIST failed: {}",
                        String::from_utf8_lossy(&listing.stderr)
                    ));
                }
                let mut child = Command::new("curl")
                    .args([
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--max-time",
                        "8",
                        "--disable-epsv",
                        "--user",
                        credentials,
                        "--upload-file",
                        "-",
                        &upload_url,
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|error| error.to_string())?;
                child
                    .stdin
                    .take()
                    .ok_or("curl stdin unavailable")?
                    .write_all(&curl_payload)
                    .map_err(|error| error.to_string())?;
                let uploaded = child
                    .wait_with_output()
                    .map_err(|error| error.to_string())?;
                if !uploaded.status.success() {
                    return Err(format!(
                        "curl FTP STOR failed: {}",
                        String::from_utf8_lossy(&uploaded.stderr)
                    ));
                }
                let retrieved = Command::new("curl")
                    .args([
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--max-time",
                        "8",
                        "--disable-epsv",
                        "--user",
                        credentials,
                        &download_url,
                    ])
                    .output()
                    .map_err(|error| error.to_string())?;
                if !retrieved.status.success() {
                    return Err(format!(
                        "curl FTP RETR failed: {}",
                        String::from_utf8_lossy(&retrieved.stderr)
                    ));
                }
                let cancellation_source = tempfile::tempdir().map_err(|error| error.to_string())?;
                let source_path = cancellation_source.path().join("large.bin");
                let source_size = 16 * 1024 * 1024;
                std::fs::write(&source_path, vec![b'x'; source_size])
                    .map_err(|error| error.to_string())?;
                let cancelled_path = format!("{curl_directory}/curl-cancelled.bin");
                let cancelled_url = format!("ftp://127.0.0.1:{ftp_port}{cancelled_path}");
                let mut child = Command::new("curl")
                    .args([
                        "--silent",
                        "--show-error",
                        "--max-time",
                        "30",
                        "--limit-rate",
                        "32K",
                        "--user",
                        credentials,
                        "--upload-file",
                    ])
                    .arg(&source_path)
                    .arg(&cancelled_url)
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|error| error.to_string())?;
                std::thread::sleep(std::time::Duration::from_secs(1));
                child.kill().map_err(|error| error.to_string())?;
                let cancelled = child
                    .wait_with_output()
                    .map_err(|error| error.to_string())?;
                if cancelled.status.success() {
                    return Err("curl upload completed before the cancellation check".into());
                }
                let ftp_uploaded_path = if Command::new("ftp").arg("-V").output().is_ok() {
                    let ftp_files = tempfile::tempdir().map_err(|error| error.to_string())?;
                    let local_upload = ftp_files.path().join("ftp-client-upload.txt");
                    let local_download = ftp_files.path().join("ftp-client-download.txt");
                    std::fs::write(&local_upload, &curl_payload)
                        .map_err(|error| error.to_string())?;
                    let remote_path = format!("{curl_directory}/ftp-client-roundtrip.txt");
                    let commands = format!(
                        
                        "user bridge-test bridge-password\nbinary\nls {curl_directory}\nput {} {remote_path}\nget {remote_path} {}\nquit\n",
                        local_upload.display(),
                        local_download.display(),
                    );
                    let mut child = Command::new("ftp")
                        .args(["-p", "-n", "-v", "127.0.0.1", &ftp_port.to_string()])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|error| error.to_string())?;
                    child
                        .stdin
                        .take()
                        .ok_or("ftp stdin unavailable")?
                        .write_all(commands.as_bytes())
                        .map_err(|error| error.to_string())?;
                    let output = child.wait_with_output().map_err(|error| error.to_string())?;
                    let transcript = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                    );
                    if !output.status.success()
                        || !transcript.contains("226 File successfully written")
                        || !transcript.contains("226 Successfully sent")
                        || !transcript.contains("seed.txt")
                    {
                        return Err(format!("ftp CLI round trip failed: {transcript}"));
                    }
                    let downloaded = std::fs::read(&local_download)
                        .map_err(|error| format!("ftp CLI RETR did not create output: {error}; {transcript}"))?;
                    if downloaded != curl_payload {
                        return Err(format!("ftp CLI RETR content mismatch: {transcript}"));
                    }
                    Some(remote_path)
                } else {
                    eprintln!("skipped ftp CLI acceptance: ftp is not installed");
                    None
                };
                Ok(Some((
                    listing.stdout,
                    retrieved.stdout,
                    cancelled_path,
                    source_size as u64,
                    ftp_uploaded_path,
                )))
            },
        )
        .await
        .expect("curl worker panicked")
        .expect("external FTP client round trip");
        if let Some((listing, retrieved, cancelled_path, source_size, ftp_uploaded_path)) =
            curl_result
        {
            assert!(String::from_utf8_lossy(&listing).contains("seed.txt"));
            assert_eq!(filesystem.read(&curl_upload, 0).await.unwrap(), payload);
            assert_eq!(retrieved, payload);
            let partial = filesystem.metadata(&cancelled_path).await.unwrap();
            eprintln!(
                "curl FTP cancellation left {} of {} bytes on the remote SFTP file",
                partial.size, source_size
            );
            assert!(
                partial.size > 0 && partial.size < source_size,
                "cancelled transfer size: {}",
                partial.size
            );
            filesystem.remove_file(&cancelled_path).await.unwrap();
            filesystem.remove_file(&curl_upload).await.unwrap();
            if let Some(path) = ftp_uploaded_path {
                assert_eq!(filesystem.read(&path, 0).await.unwrap(), payload);
                filesystem.remove_file(&path).await.unwrap();
            }
        } else {
            eprintln!("skipped external FTP-client check: curl is not installed");
        }

        let stream = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match TcpStream::connect(("127.0.0.1", ftp_port)).await {
                    Ok(stream) => break stream,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                }
            }
        })
        .await
        .expect("FTP listener ready");
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        async fn reply(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
            let mut line = String::new();
            tokio::time::timeout(std::time::Duration::from_secs(5), read.read_line(&mut line))
                .await
                .expect("FTP reply timeout")
                .unwrap();
            line
        }
        async fn pasv(
            read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
            write: &mut tokio::net::tcp::OwnedWriteHalf,
        ) -> u16 {
            write.write_all(b"PASV\r\n").await.unwrap();
            let line = reply(read).await;
            assert!(line.starts_with("227"), "{line}");
            let tuple = line.split('(').nth(1).unwrap().split(')').next().unwrap();
            let values: Vec<u16> = tuple.split(',').map(|part| part.parse().unwrap()).collect();
            values[4] * 256 + values[5]
        }
        assert!(reply(&mut read).await.starts_with("220"));
        write.write_all(b"USER bridge-test\r\n").await.unwrap();
        assert!(reply(&mut read).await.starts_with("331"));
        write.write_all(b"PASS bridge-password\r\n").await.unwrap();
        assert!(reply(&mut read).await.starts_with("230"));

        let data_port = pasv(&mut read, &mut write).await;
        let mut listing = TcpStream::connect(("127.0.0.1", data_port)).await.unwrap();
        write
            .write_all(format!("LIST {directory}\r\n").as_bytes())
            .await
            .unwrap();
        assert!(reply(&mut read).await.starts_with("150"));
        let mut listing_bytes = Vec::new();
        listing.read_to_end(&mut listing_bytes).await.unwrap();
        assert!(reply(&mut read).await.starts_with("226"));
        assert!(String::from_utf8_lossy(&listing_bytes).contains("seed.txt"));

        let data_port = pasv(&mut read, &mut write).await;
        let mut upload = TcpStream::connect(("127.0.0.1", data_port)).await.unwrap();
        write
            .write_all(format!("STOR {file}\r\n").as_bytes())
            .await
            .unwrap();
        assert!(reply(&mut read).await.starts_with("150"));
        upload.write_all(payload).await.unwrap();
        drop(upload);
        assert!(reply(&mut read).await.starts_with("226"));
        assert_eq!(
            filesystem
                .read(&file, 0)
                .await
                .expect("verify remote upload"),
            payload
        );

        let data_port = pasv(&mut read, &mut write).await;
        let mut download = TcpStream::connect(("127.0.0.1", data_port)).await.unwrap();
        write
            .write_all(format!("RETR {file}\r\n").as_bytes())
            .await
            .unwrap();
        assert!(reply(&mut read).await.starts_with("150"));
        let mut downloaded = Vec::new();
        download.read_to_end(&mut downloaded).await.unwrap();
        assert!(reply(&mut read).await.starts_with("226"));
        assert_eq!(downloaded, payload);

        server.abort();
        let _ = server.await;

        filesystem.remove_file(&file).await.expect("remote remove");
        filesystem.remove_file(&seed).await.expect("remove seed");
    }
}

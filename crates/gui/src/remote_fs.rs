



mod sftp;
mod webdav;

use futures::io::Cursor;
use remotefs::{
    AsyncRemoteFs,
    fs::{ReadOptions, WriteOptions},
};
use ssh_transport::{EntryKind, RemoteEntry, RemoteStat, SftpClient, TransportError};
use std::{path::Path, sync::Arc, time::UNIX_EPOCH};


pub enum Backend {
    Sftp(Arc<SftpClient>),
    Webdav {
        url: String,
        username: String,
        password: String,
    },
    Smb {
        server: String,
        share: String,
        username: String,
        password: String,
        workgroup: String,
    },
    Ftps {
        host: String,
        port: u16,
        username: String,
        password: String,
    },
    S3 {
        bucket: String,
        region: String,
        access_key: String,
        secret_key: String,
        endpoint: Option<String>,
    },
}

pub enum RemoteFilesystem {
    Sftp(Arc<SftpClient>, Box<dyn AsyncRemoteFs>),
    Webdav(Box<dyn AsyncRemoteFs>, webdav::ConditionalDav),
    Smb(Box<dyn AsyncRemoteFs>, #[cfg(feature = "smb")] Arc<crate::smb_transfer::SmbNative>),
    Other(Box<dyn AsyncRemoteFs>),
}

type Result<T> = std::result::Result<T, TransportError>;
fn error(e: impl std::fmt::Display) -> TransportError {
    TransportError::Protocol(e.to_string())
}

impl RemoteFilesystem {
    pub fn from_sftp(client: Arc<SftpClient>) -> Self {
        Self::Sftp(client.clone(), Box::new(sftp::Adapter::new(client)))
    }
    fn fs(&self) -> &dyn AsyncRemoteFs {
        match self {
            Self::Sftp(_, fs) | Self::Webdav(fs, _) | Self::Smb(fs, ..) | Self::Other(fs) => fs.as_ref(),
        }
    }
    pub async fn connect(backend: Backend) -> Result<Self> {
        match backend {
            Backend::Sftp(client) => Ok(Self::from_sftp(client)),
            Backend::Webdav {
                url,
                username,
                password,
            } => {
                let mut client = remotefs_webdav::WebDAVFs::new(
                    &url,
                    remotefs_webdav::Auth::basic(&username, &password),
                )
                .map_err(error)?;
                client.connect().await.map_err(error)?;
                let conditional = webdav::ConditionalDav::new(&url, username, password)?;
                Ok(Self::Webdav(Box::new(client), conditional))
            }
            Backend::Ftps {
                host,
                port,
                username,
                password,
            } => {
                let mut client = remotefs_ftp::TokioFtpFs::new(&host, port)
                    .username(&username)
                    .password(&password)
                    .secure(false, false);
                client.connect().await.map_err(error)?;
                Ok(Self::Other(Box::new(client)))
            }
            #[cfg(feature = "smb")]
            Backend::Smb {
                server,
                share,
                username,
                password,
                workgroup,
            } => {
                let native = Arc::new(crate::smb_transfer::SmbNative::new(server.clone(), share.clone(), username.clone(), password.clone(), workgroup.clone()));
                let credentials = remotefs_smb::PavaoSmbCredentials::default()
                    .server(&server)
                    .share(&share)
                    .username(&username)
                    .password(&password)
                    .workgroup(&workgroup);
                let client = tokio::task::spawn_blocking(move || {
                    remotefs_smb::PavaoSmbFs::try_new(
                        credentials,
                        remotefs_smb::PavaoSmbOptions::default(),
                    )
                })
                .await
                .map_err(error)?
                .map_err(error)?;
                let mut client = remotefs::adapters::r#async::Unblock::new(client);
                client.connect().await.map_err(error)?;
                Ok(Self::Smb(Box::new(client), native))
            }
            #[cfg(not(feature = "smb"))]
            Backend::Smb { .. } => Err(error("SMB support is not enabled in this build")),
            #[cfg(feature = "s3")]
            Backend::S3 {
                bucket,
                region,
                access_key,
                secret_key,
                endpoint,
            } => {
                if access_key.is_empty() != secret_key.is_empty() {
                    return Err(error("both S3 access and secret keys must be provided"));
                }
                let mut client = remotefs_aws_s3::AwsS3Fs::new(bucket).region(region);
                if !access_key.is_empty() {
                    client = client.access_key(access_key).secret_access_key(secret_key);
                }
                if let Some(endpoint) = endpoint {
                    client = client.endpoint(endpoint).new_path_style(true);
                }
                client.connect().await.map_err(error)?;
                Ok(Self::Other(Box::new(client)))
            }
            #[cfg(not(feature = "s3"))]
            Backend::S3 { .. } => Err(error("S3 support is not enabled in this build")),
        }
    }
    #[cfg(feature = "smb")]
    pub(crate) fn smb_native(&self) -> Option<Arc<crate::smb_transfer::SmbNative>> {
        match self { Self::Smb(_, native) => Some(native.clone()), _ => None }
    }
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        match self {
            Self::Sftp(client, _) => client.canonicalize(path).await,
            Self::Webdav(client, _) | Self::Smb(client, ..) | Self::Other(client) => {
                let path = if path == "." || path.is_empty() {
                    "/"
                } else {
                    path
                };
                let file = client.stat(Path::new(path)).await.map_err(error)?;
                if !file.is_dir() {
                    return Err(error("not a directory"));
                }
                Ok(path.to_string())
            }
        }
    }
    pub async fn close(&self) -> Result<()> {
        match self {
            Self::Sftp(client, _) => client.close().await,

            Self::Webdav(_, _) | Self::Smb(..) | Self::Other(_) => Ok(()),
        }
    }
    pub async fn create_file(&self, path: &str) -> Result<()> {
        match self {
            Self::Sftp(client, _) => client.create_file(path).await,
            Self::Webdav(_, conditional) => conditional.create_new(path, &[]).await,
            Self::Smb(..) => self.write_new(path, &[]).await,

            Self::Other(_) => Err(error("safe create-new is not supported by this backend")),
        }
    }
    pub async fn list_dir(&self, path: &str) -> Result<Vec<RemoteEntry>> {
        match self {
            Self::Sftp(client, _) => client.list_dir(path).await,
            Self::Webdav(client, _) | Self::Smb(client, ..) | Self::Other(client) => {
                let mut entries = client
                    .list_dir(Path::new(path))
                    .await
                    .map_err(error)?
                    .into_iter()
                    .map(entry)
                    .collect::<Vec<_>>();
                ssh_transport::sftp::sort_entries(&mut entries);
                Ok(entries)
            }
        }
    }
    pub async fn stat(&self, path: &str) -> Result<RemoteStat> {
        match self {
            Self::Sftp(client, _) => client.stat(path).await,
            Self::Webdav(client, _) | Self::Smb(client, ..) | Self::Other(client) => {
                Ok(entry(client.stat(Path::new(path)).await.map_err(error)?).stat)
            }
        }
    }
    pub fn supports_permissions(&self) -> bool {
        matches!(self, Self::Sftp(..))
    }
    pub async fn set_permissions(&self, path: &str, mode: u32) -> Result<()> {
        match self {
            Self::Sftp(client, _) => client.set_permissions(path, mode).await,
            _ => Err(error("Unix permissions are supported only by SFTP")),
        }
    }
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let mut bytes = Cursor::new(Vec::new());
        self.fs()
            .read_file(Path::new(path), &ReadOptions::default(), &mut bytes)
            .await
            .map_err(error)?;
        Ok(bytes.into_inner())
    }
    pub async fn download_to(&self, path: &str, output: &mut tokio::fs::File) -> Result<()> {
        use futures::AsyncWriteExt;
        use tokio_util::compat::TokioAsyncWriteCompatExt;
        let mut output = output.compat_write();
        self.fs()
            .read_file(Path::new(path), &ReadOptions::default(), &mut output)
            .await
            .map_err(error)?;
        output.flush().await.map_err(error)?;
        Ok(())
    }
    pub async fn write_new(&self, path: &str, data: &[u8]) -> Result<()> {
        match self {
            Self::Webdav(_, conditional) => conditional.create_new(path, data).await,
            #[cfg(feature = "smb")]
            Self::Smb(_, native) => {
                crate::smb_transfer::publish(self, native.clone(), crate::smb_transfer::UploadSource::Bytes(data.to_vec()), path,
                    crate::transfers::IfExists::Fail, tokio_util::sync::CancellationToken::new()).await
                    .map_err(error)?.map_or(Ok(()), |state| match state {
                        crate::transfers::JobState::Failed(message) => Err(error(message)),
                        _ => Err(error("the target file exists")),
                    })
            }
            #[cfg(not(feature = "smb"))]
            Self::Smb(..) => Err(error("SMB support is not enabled")),
            _ => Err(error("safe create-new is not supported by this backend")),
        }
    }
    pub async fn upload_from(&self, path: &str, mut input: tokio::fs::File, overwrite: bool) -> Result<()> {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        #[cfg(feature = "smb")]
        if let Self::Smb(_, native) = self {
            return crate::smb_transfer::publish(self, native.clone(), crate::smb_transfer::UploadSource::File(input.into_std().await), path,
                if overwrite { crate::transfers::IfExists::Overwrite } else { crate::transfers::IfExists::Fail },
                tokio_util::sync::CancellationToken::new()).await
                .map_err(error)?.map_or(Ok(()), |state| match state {
                    crate::transfers::JobState::Failed(message) => Err(error(message)),
                    _ => Err(error("the target file exists")),
                });
        }
        if !overwrite {
            match self {
                #[cfg(not(feature = "smb"))]
                Self::Smb(..) => return Err(error("SMB support is not enabled")),
                _ => {
                    use tokio::io::AsyncReadExt;
                    let mut data = Vec::new();
                    input.read_to_end(&mut data).await.map_err(error)?;
                    return self.write_new(path, &data).await;
                }
            }
        }
        let size = input.metadata().await.map_err(error)?.len();
        let mut input = input.compat();
        self.fs()
            .write_file(Path::new(path), &WriteOptions::default().size_hint(size), &mut input)
            .await
            .map_err(error)?;
        Ok(())
    }
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        #[cfg(feature = "smb")]
        if let Self::Smb(_, native) = self {
            return crate::smb_transfer::publish(self, native.clone(), crate::smb_transfer::UploadSource::Bytes(data.to_vec()), path,
                crate::transfers::IfExists::Overwrite, tokio_util::sync::CancellationToken::new()).await
                .map_err(error)?.map_or(Ok(()), |state| match state {
                    crate::transfers::JobState::Failed(message) => Err(error(message)),
                    _ => Err(error("SMB publish failed")),
                });
        }
        let mut bytes = Cursor::new(data);
        self.fs()
            .write_file(
                Path::new(path),
                &WriteOptions::default().size_hint(data.len() as u64),
                &mut bytes,
            )
            .await
            .map_err(error)?;
        Ok(())
    }
    pub async fn create_dir(&self, path: &str) -> Result<()> {
        self.fs()
            .create_dir(Path::new(path), None)
            .await
            .map_err(error)
    }
    pub async fn remove_file(&self, path: &str) -> Result<()> {
        self.fs().remove_file(Path::new(path)).await.map_err(error)
    }
    pub async fn remove_dir(&self, path: &str) -> Result<()> {
        self.fs().remove_dir(Path::new(path)).await.map_err(error)
    }
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        if let Self::Webdav(fs, conditional) = self {
            let collection = fs.stat(Path::new(from)).await.map_err(error)?.is_dir();
            return conditional.move_or_copy(from, to, collection, false).await;
        }
        match self {
            Self::Sftp(_, fs) => fs
                .rename(Path::new(from), Path::new(to))
                .await
                .map_err(error),
            #[cfg(feature = "smb")]
            Self::Smb(_, native) => native.rename(from, to, false).await.map_err(error),
            #[cfg(not(feature = "smb"))]
            Self::Smb(..) => Err(error("SMB support is not enabled")),
            Self::Other(_) => Err(error(
                "safe rename without overwriting is not supported by this backend",
            )),
            Self::Webdav(_, _) => unreachable!(),
        }
    }
    pub async fn copy(&self, from: &str, to: &str) -> Result<()> {
        if let Self::Webdav(fs, conditional) = self {
            let collection = fs.stat(Path::new(from)).await.map_err(error)?.is_dir();
            return conditional.move_or_copy(from, to, collection, true).await;
        }
        self.fs()
            .copy(Path::new(from), Path::new(to))
            .await
            .map_err(error)
    }
}

fn entry(file: remotefs::File) -> RemoteEntry {
    let name = file.name();
    let path = file.path.to_string_lossy().into_owned();
    let m = file.metadata;
    let kind = if m.is_dir() {
        EntryKind::Directory
    } else if m.is_symlink() {
        EntryKind::Symlink
    } else if m.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    };
    let modified = m
        .modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|t| u32::try_from(t.as_secs()).ok());
    let created = m
        .created
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|t| i64::try_from(t.as_secs()).ok());
    RemoteEntry {
        name,
        path,
        stat: RemoteStat {
            kind,
            size: m.size.unwrap_or(0),
            permissions: m.mode.map(u32::from),
            modified,
            modified_nanos: None,
            created,
            owner: None,
            group: None,
            uid: m.uid,
            gid: m.gid,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_directory_metadata() {
        let f = remotefs::File::new(
            "/docs",
            remotefs::fs::Metadata::default().file_type(remotefs::fs::FileType::Directory),
        );
        let e = entry(f);
        assert_eq!(e.name, "docs");
        assert_eq!(e.path, "/docs");
        assert!(e.stat.is_dir());
    }
    #[cfg(any(not(feature = "s3"), not(feature = "smb")))]
    #[tokio::test]
    async fn disabled_backends_return_errors() {
        #[cfg(not(feature = "smb"))]
        assert!(
            RemoteFilesystem::connect(Backend::Smb {
                server: String::new(),
                share: String::new(),
                username: String::new(),
                password: String::new(),
                workgroup: String::new(),
            })
            .await
            .is_err()
        );
        #[cfg(not(feature = "s3"))]
        assert!(
            RemoteFilesystem::connect(Backend::S3 {
                bucket: "test".into(),
                region: "test".into(),
                access_key: String::new(),
                secret_key: String::new(),
                endpoint: None
            })
            .await
            .is_err()
        );
    }
    #[tokio::test]
    async fn webdav_lists_over_http() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for request_index in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let header_end = loop {
                    let mut buffer = [0; 4096];
                    let n = socket.read(&mut buffer).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buffer[..n]);
                    if let Some(i) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]).to_lowercase();
                assert!(headers.starts_with("propfind "));
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|n| n.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while request.len() < header_end + length {
                    let mut buffer = [0; 4096];
                    let n = socket.read(&mut buffer).unwrap();
                    assert_ne!(n, 0);
                    request.extend_from_slice(&buffer[..n]);
                }
                let child = if request_index == 1 {
                    "<D:response><D:href>/file.txt</D:href><D:propstat><D:prop><D:getcontentlength>3</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                } else {
                    ""
                };
                let body = format!(
                    "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>{child}</D:multistatus>"
                );
                write!(socket, "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
        });
        let client = RemoteFilesystem::connect(Backend::Webdav {
            url: format!("http://{address}"),
            username: "user".into(),
            password: "password".into(),
        })
        .await
        .unwrap();
        let files = client.list_dir("/").await.unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "/file.txt");
        assert_eq!(files[0].stat.size, 3);
        server.join().unwrap();
    }
    #[tokio::test]
    #[ignore = "requires a writable local WebDAV stand on port 38765"]
    async fn webdav_live_file_operations() {
        let fs = RemoteFilesystem::connect(Backend::Webdav {
            url: "http://127.0.0.1:38765".into(),
            username: String::new(),
            password: String::new(),
        })
        .await
        .unwrap();
        let dir = format!("/brossh-test-{}", std::process::id());
        fs.create_dir(&dir).await.unwrap();
        let source = format!("{dir}/source.txt");
        let moved = format!("{dir}/moved.txt");
        let copied = format!("{dir}/copy.txt");
        fs.write_new(&source, b"webdav content").await.unwrap();
        assert!(fs.write_new(&source, b"must not overwrite").await.is_err());
        let existing = format!("{dir}/existing.txt");
        fs.create_file(&existing).await.unwrap();
        assert!(fs.create_file(&existing).await.is_err());
        assert!(fs.rename(&source, &existing).await.is_err());
        assert!(fs.copy(&source, &existing).await.is_err());
        assert_eq!(fs.read_file(&existing).await.unwrap(), b"");
        fs.remove_file(&existing).await.unwrap();
        assert_eq!(fs.stat(&source).await.unwrap().size, 14);
        assert_eq!(fs.read_file(&source).await.unwrap(), b"webdav content");
        assert_eq!(fs.list_dir(&dir).await.unwrap().len(), 1);
        fs.rename(&source, &moved).await.unwrap();
        fs.copy(&moved, &copied).await.unwrap();
        assert_eq!(fs.read_file(&copied).await.unwrap(), b"webdav content");
        fs.remove_file(&moved).await.unwrap();
        fs.remove_file(&copied).await.unwrap();
        fs.remove_dir(&dir).await.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires local FTPS stand on port 38766 with trusted test certificate"]
    async fn ftps_live_file_operations() {
        let fs = RemoteFilesystem::connect(Backend::Ftps {
            host: "localhost".into(),
            port: 38766,
            username: "brossh".into(),
            password: "test-password".into(),
        })
        .await
        .unwrap();
        assert_eq!(fs.canonicalize(".").await.unwrap(), "/");
        let dir = format!("/brossh-ftps-test-{}", std::process::id());
        fs.create_dir(&dir).await.unwrap();
        let source = format!("{dir}/source.txt");
        let renamed = format!("{dir}/renamed.txt");
        fs.write_file(&source, b"ftps content").await.unwrap();
        assert_eq!(fs.read_file(&source).await.unwrap(), b"ftps content");
        assert_eq!(fs.list_dir(&dir).await.unwrap().len(), 1);
        assert!(fs.rename(&source, &renamed).await.is_err());
        fs.remove_file(&source).await.unwrap();
        fs.remove_dir(&dir).await.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires local FTPS stand and system trust store without its test certificate"]
    async fn ftps_rejects_untrusted_certificate() {
        let result = RemoteFilesystem::connect(Backend::Ftps {
            host: "localhost".into(),
            port: 38766,
            username: "brossh".into(),
            password: "test-password".into(),
        })
        .await;
        assert!(
            result.is_err(),
            "untrusted FTPS server certificate was accepted"
        );
    }
    #[cfg(feature = "smb")]
    #[tokio::test]
    #[ignore = "requires local SMB stand on port 38767"]
    async fn smb_live_file_operations() {
        let fs = RemoteFilesystem::connect(Backend::Smb {
            server: "smb://127.0.0.1:38767".into(),
            share: "/share".into(),
            username: "guest".into(),
            password: String::new(),
            workgroup: "WORKGROUP".into(),
        })
        .await
        .unwrap();
        assert_eq!(fs.canonicalize(".").await.unwrap(), "/");
        let dir = format!("/brossh-smb-test-{}", std::process::id());
        fs.create_dir(&dir).await.unwrap();
        let source = format!("{dir}/source.txt");
        let renamed = format!("{dir}/renamed.txt");
        fs.write_file(&source, b"smb content").await.unwrap();
        let existing = format!("{dir}/existing.txt");
        fs.write_file(&existing, b"must survive").await.unwrap();
        assert!(fs.rename(&source, &existing).await.is_err());
        assert_eq!(fs.read_file(&existing).await.unwrap(), b"must survive");
        fs.remove_file(&existing).await.unwrap();
        assert_eq!(fs.read_file(&source).await.unwrap(), b"smb content");
        let mut downloaded = tokio::fs::File::from_std(tempfile::tempfile().unwrap());
        fs.download_to(&source, &mut downloaded).await.unwrap();
        let mut downloaded = downloaded.into_std().await;
        use std::io::{Read, Seek};
        downloaded.rewind().unwrap();
        let mut contents = Vec::new();
        downloaded.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"smb content");
        assert_eq!(fs.list_dir(&dir).await.unwrap().len(), 1);
        assert!(fs.write_new(&source, b"clobber").await.is_err());
        fs.rename(&source, &renamed).await.unwrap();
        assert_eq!(fs.read_file(&renamed).await.unwrap(), b"smb content");
        let upload = format!("{dir}/upload.bin");
        let payload = vec![7u8; 3 * 1024 * 1024 + 17];
        let mut local = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut local, &payload).unwrap();
        let open = || async { tokio::fs::File::open(local.path()).await.unwrap() };
        fs.upload_from(&upload, open().await, false).await.unwrap();
        assert!(fs.upload_from(&upload, open().await, false).await.is_err());
        fs.upload_from(&upload, open().await, true).await.unwrap();
        assert_eq!(fs.read_file(&upload).await.unwrap(), payload);
        fs.remove_file(&upload).await.unwrap();
        fs.remove_file(&renamed).await.unwrap();
        fs.remove_dir(&dir).await.unwrap();
    }
    #[cfg(feature = "s3")]
    #[tokio::test]
    #[ignore = "requires local S3-compatible stand and brossh-test bucket on port 38768"]
    async fn s3_live_file_operations() {
        let fs = RemoteFilesystem::connect(Backend::S3 {
            bucket: "brossh-test".into(),
            region: "us-east-1".into(),
            access_key: "test".into(),
            secret_key: "test".into(),
            endpoint: Some("http://127.0.0.1:38768".into()),
        })
        .await
        .unwrap();
        assert_eq!(fs.canonicalize(".").await.unwrap(), "/");
        let dir = format!("/brossh-s3-test-{}", std::process::id());
        fs.create_dir(&dir).await.unwrap();
        let source = format!("{dir}/source.txt");
        fs.write_file(&source, b"s3 content").await.unwrap();
        assert_eq!(fs.read_file(&source).await.unwrap(), b"s3 content");
        assert_eq!(fs.list_dir(&dir).await.unwrap().len(), 1);
        fs.remove_file(&source).await.unwrap();
        fs.remove_dir(&dir).await.unwrap();
    }
}

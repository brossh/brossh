fn remote_path(path: &str) -> Result<String, String> {
    let path = path.strip_prefix('/').ok_or("SMB path must be absolute")?;
    if path.is_empty() || path.contains(['\\', '\0']) || path.split('/').any(|part| part.is_empty() || part == "." || part == "..") {
        return Err("Invalid SMB path".into());
    }
    Ok(path.to_owned())
}

fn server_and_port(server: &str) -> Result<(&str, Option<u16>), String> {
    let server = server.strip_prefix("smb://").unwrap_or(server).trim_end_matches('/');
    if server.is_empty() || server.contains('/') || server.contains('@') { return Err("Invalid SMB server".into()); }
    if let Some(rest) = server.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("Invalid IPv6 SMB server")?;
        let port = if suffix.is_empty() { None } else { Some(suffix.strip_prefix(':').ok_or("Invalid SMB port")?.parse::<u16>().map_err(|_| "Invalid SMB port")?) };
        return Ok((host, port));
    }
    if server.matches(':').count() == 1 {
        let (host, port) = server.split_once(':').unwrap();
        return Ok((host, Some(port.parse::<u16>().map_err(|_| "Invalid SMB port")?)));
    }
    Ok((server, None))
}

#[derive(Debug)]
pub(crate) enum RenameFailure {
    Before(String),
    Unknown(String),
}

pub(crate) async fn disk_space(server: &str, share: &str, username: &str, password: &str, workgroup: &str) -> Result<(u64, u64), String> {
    if (username.is_empty() || username.eq_ignore_ascii_case("guest")) && !password.is_empty() {
        return Err("Guest authentication cannot use a password".into());
    }
    let (host, port) = server_and_port(server)?;
    let addr = if host.contains(':') { format!("[{host}]:{}", port.unwrap_or(445)) } else { format!("{host}:{}", port.unwrap_or(445)) };
    let config = smb2::ClientConfig { addr, username: username.to_owned(), password: password.to_owned(), domain: workgroup.to_owned(), timeout: std::time::Duration::from_secs(10), auto_reconnect: false, ..Default::default() };
    let mut client = smb2::SmbClient::connect(config).await.map_err(|e| e.to_string())?;
    let mut tree = client.connect_share(share.trim_matches('/')).await.map_err(|e| e.to_string())?;
    let result = client.fs_info(&mut tree).await.map(|info| (info.free_bytes, info.total_bytes)).map_err(|e| e.to_string());
    let _ = client.disconnect_share(&tree).await;
    result
}

pub(crate) async fn rename(server: &str, share: &str, username: &str, password: &str, workgroup: &str, from: &str, to: &str, replace: bool) -> Result<(), String> {
    rename_cancellable(server, share, username, password, workgroup, from, to, replace, None).await.map_err(|error| match error {
        RenameFailure::Before(message) | RenameFailure::Unknown(message) => message,
    })
}

pub(crate) async fn rename_cancellable(server: &str, share: &str, username: &str, password: &str, workgroup: &str, from: &str, to: &str, replace: bool, cancel: Option<&tokio_util::sync::CancellationToken>) -> Result<(), RenameFailure> {
    if (username.is_empty() || username.eq_ignore_ascii_case("guest")) && !password.is_empty() {
        return Err(RenameFailure::Before("Guest authentication cannot use a password".into()));
    }
    let source = remote_path(from).map_err(RenameFailure::Before)?;
    let target = remote_path(to).map_err(RenameFailure::Before)?;
    let (host, port) = server_and_port(server).map_err(RenameFailure::Before)?;
    let addr = if host.contains(':') { format!("[{host}]:{}", port.unwrap_or(445)) } else { format!("{host}:{}", port.unwrap_or(445)) };
    let config = smb2::ClientConfig { addr, username: username.to_owned(), password: password.to_owned(), domain: workgroup.to_owned(), timeout: std::time::Duration::from_secs(10), auto_reconnect: false, ..Default::default() };
    let mut client = smb2::SmbClient::connect(config).await.map_err(|e| RenameFailure::Before(e.to_string()))?;
    let tree = client.connect_share(share.trim_matches('/')).await.map_err(|e| RenameFailure::Before(e.to_string()))?;
    let result = if cancel.is_some_and(|cancel| cancel.is_cancelled()) {
        Err(RenameFailure::Before("Transfer cancelled".into()))
    } else {
        client.rename_with(&tree, &source, &target, smb2::RenameOptions::new().replace_if_exists(replace)).await.map_err(|error| {
            match error {
                smb2::Error::Protocol { command: smb2::types::Command::Create | smb2::types::Command::SetInfo, .. } => RenameFailure::Before(error.to_string()),
                _ => RenameFailure::Unknown(format!("SMB publication result is unknown; check destination {to} and temporary file {from}: {error}")),
            }
        })
    };
    let _ = client.disconnect_share(&tree).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_cannot_escape_share() {
        assert_eq!(remote_path("/folder/name").unwrap(), "folder/name");
        for path in ["", "/", "relative", "/../file", "/dir/./file", "/a//b", "/a\\..\\b", "/x\0y"] {
            assert!(remote_path(path).is_err(), "{path:?}");
        }
        assert_eq!(server_and_port("smb://127.0.0.1:38767").unwrap(), ("127.0.0.1", Some(38767)));
    }

    #[tokio::test]
    async fn guest_with_password_is_rejected_before_connection() {
        assert!(matches!(rename_cancellable("invalid", "share", "Guest", "secret", "", "/a", "/b", true, None).await,
            Err(RenameFailure::Before(message)) if message.contains("Guest authentication")));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires writable Samba guest share on 127.0.0.1:38767/share"]
    async fn atomic_rename_rejects_existing_and_can_replace() {
        use crate::remote_fs::{Backend, RemoteFilesystem};
        let fs = RemoteFilesystem::connect(Backend::Smb {
            server: "smb://127.0.0.1:38767".into(), share: "/share".into(),
            username: "guest".into(), password: String::new(), workgroup: "WORKGROUP".into(),
        }).await.unwrap();
        let directory = format!("/brossh-atomic-{}", std::process::id());
        fs.create_dir(&directory).await.unwrap();
        let source = format!("{directory}/source");
        let target = format!("{directory}/target");
        let renamed = format!("{directory}/renamed");
        fs.write_file(&source, b"source").await.unwrap();
        fs.write_file(&target, b"keep").await.unwrap();
        let cancelled = tokio_util::sync::CancellationToken::new();
        cancelled.cancel();
        assert!(rename_cancellable("smb://127.0.0.1:38767", "/share", "guest", "", "WORKGROUP", &source, &target, true, Some(&cancelled)).await.is_err());
        assert_eq!(fs.read_file(&source).await.unwrap(), b"source");
        assert_eq!(fs.read_file(&target).await.unwrap(), b"keep");
        assert!(rename("smb://127.0.0.1:38767", "/share", "guest", "", "WORKGROUP", &source, &target, false).await.is_err());
        assert_eq!(fs.read_file(&source).await.unwrap(), b"source");
        assert_eq!(fs.read_file(&target).await.unwrap(), b"keep");
        rename("smb://127.0.0.1:38767", "/share", "guest", "", "WORKGROUP", &source, &renamed, false).await.unwrap();
        rename("smb://127.0.0.1:38767", "/share", "guest", "", "WORKGROUP", &renamed, &target, true).await.unwrap();
        assert_eq!(fs.read_file(&target).await.unwrap(), b"source");
        assert!(fs.stat(&renamed).await.is_err());
        fs.remove_file(&target).await.unwrap();
        fs.remove_dir(&directory).await.unwrap();
    }
}





use std::sync::{Arc, Mutex};
use std::time::Duration;

use ssh_transport::testing::{sftp_server_available, spawn_server, PASSWORD};
use ssh_transport::{ConnectOptions, Credentials, KnownHosts, SshSession};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

async fn connect() -> Option<SshSession> {
    if !sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return None;
    }
    let port = spawn_server().await;
    let mut o = ConnectOptions::new("127.0.0.1", port, "tester");
    o.timeout = Duration::from_secs(5);
    let known = Arc::new(Mutex::new(KnownHosts::in_memory()));
    Some(
        SshSession::connect(o, &Credentials::password(PASSWORD), known)
            .await
            .expect("login"),
    )
}
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[tokio::test]
async fn streams_large_files_both_ways_with_offsets() {
    let Some(session) = connect().await else {
        return;
    };
    let sftp = session.sftp().await.expect("sftp");
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("big.bin").display().to_string();
    let data = pattern(3 * 1024 * 1024 + 17);

    
    let mut w = sftp.open_write(&path, 0).await.expect("open write");
    for chunk in data.chunks(50_000) {
        w.write_all(chunk).await.expect("write");
    }
    w.finish().await.expect("finish");
    assert_eq!(std::fs::read(&path).expect("local view"), data);

    
    let mut r = sftp.open_read(&path, 0).await.expect("open read");
    let mut back = Vec::new();
    r.read_to_end(&mut back).await.expect("read");
    assert_eq!(back, data);
    let mut r = sftp
        .open_read(&path, 1_000_000)
        .await
        .expect("open at offset");
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).await.expect("read tail");
    assert_eq!(tail, data[1_000_000..]);

    
    let mut r = sftp.open_read(&path, 0).await.expect("open");
    r.seek(std::io::SeekFrom::Start(42)).await.expect("seek");
    let mut b = [0u8; 8];
    r.read_exact(&mut b).await.expect("read after seek");
    assert_eq!(b, data[42..50]);

    
    let mut w = sftp.open_write(&path, 500).await.expect("resume write");
    w.write_all(b"RESUMED").await.expect("write");
    w.finish().await.expect("finish");
    let now = std::fs::read(&path).expect("local view");
    assert_eq!(now.len(), 507);
    assert_eq!(&now[..500], &data[..500]);
    assert_eq!(&now[500..], b"RESUMED");

    
    assert!(sftp.open_read(&path, 508).await.is_err());
    assert!(sftp.open_write(&path, 508).await.is_err());
    
    sftp.open_read(&path, 507).await.expect("read at end");
}

#[tokio::test]
async fn handles_outlive_the_borrow_and_report_missing_files() {
    let Some(session) = connect().await else {
        return;
    };
    let sftp = session.sftp().await.expect("sftp");
    let dir = tempfile::tempdir().expect("tmp");
    let missing = dir.path().join("nope").display().to_string();
    assert!(sftp.open_read(&missing, 0).await.is_err());
    let path = dir.path().join("a.txt").display().to_string();
    let w = sftp.open_write(&path, 0).await.expect("create");
    
    tokio::spawn(async move {
        let mut w = w;
        w.write_all(b"from a task").await.expect("write");
        w.finish().await.expect("finish");
    })
    .await
    .expect("task");
    assert_eq!(std::fs::read(&path).expect("read"), b"from a task");
}

#[tokio::test]
async fn the_sftp_subsystem_setting_chooses_how_sftp_starts() {
    if !sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let port = spawn_server().await;
    let connect = |subsystem: &str| {
        let mut o = ConnectOptions::new("127.0.0.1", port, "tester");
        o.timeout = Duration::from_secs(5);
        o.sftp_subsystem = subsystem.into();
        let known = Arc::new(Mutex::new(KnownHosts::in_memory()));
        async move {
            SshSession::connect(o, &Credentials::password(PASSWORD), known)
                .await
                .expect("login")
        }
    };
    
    let s = connect(ssh_transport::testing::SFTP_SERVER).await;
    let sftp = s.sftp().await.expect("sftp via exec");
    assert!(sftp
        .canonicalize(".")
        .await
        .expect("canonicalize")
        .starts_with('/'));
    
    let s = connect("no-such-subsystem").await;
    assert!(s.sftp().await.is_err());
    
    let s = connect("  ").await;
    s.sftp().await.expect("default subsystem");
}

#[tokio::test]
async fn a_small_pipeline_still_moves_large_files_intact() {
    if !sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    let port = spawn_server().await;
    let mut o = ConnectOptions::new("127.0.0.1", port, "tester");
    o.timeout = Duration::from_secs(5);
    o.sftp_pipeline_kb = Some(16);
    let known = Arc::new(Mutex::new(KnownHosts::in_memory()));
    let s = SshSession::connect(o, &Credentials::password(PASSWORD), known)
        .await
        .expect("login");
    let sftp = s.sftp().await.expect("sftp");
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("p.bin").display().to_string();
    let data = pattern(1024 * 1024 + 3);
    let mut w = sftp.open_write(&path, 0).await.expect("open");
    w.write_all(&data).await.expect("write");
    w.finish().await.expect("finish");
    assert_eq!(std::fs::read(&path).expect("read"), data);
}




#[tokio::test]
async fn a_v3_only_server_falls_back_to_russh_sftp_and_v4_minimum_is_refused() {
    if !sftp_server_available() {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    }
    for (versions, ok) in [((3, 6), true), ((4, 6), false)] {
        let port = spawn_server().await;
        let mut o = ConnectOptions::new("127.0.0.1", port, "tester");
        o.timeout = Duration::from_secs(5);
        o.sftp_versions = versions;
        let known = Arc::new(Mutex::new(KnownHosts::in_memory()));
        let session = SshSession::connect(o, &Credentials::password(PASSWORD), known)
            .await
            .expect("login");
        match session.sftp().await {
            Ok(sftp) if ok => {
                assert_eq!(sftp.protocol_version(), 3);
                let dir = tempfile::tempdir().expect("dir");
                let path = dir.path().join("f").display().to_string();
                sftp.write_file(&path, b"v3 still")
                    .await
                    .expect("write over russh-sftp");
                assert_eq!(sftp.read_file(&path).await.expect("read"), b"v3 still");
                
                assert_eq!(session.sftp().await.expect("again").protocol_version(), 3);
            }
            Err(e) if !ok => assert!(e.to_string().contains("version 3"), "{e}"),
            other => panic!("{versions:?}: {:?}", other.map(|s| s.protocol_version())),
        }
    }
}

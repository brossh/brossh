



















use std::io::BufRead;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};

use lftp_sftp_codec as codec;
use ssh_transport::sftp_v6::{RealpathControl, V6Client, LOCK_READ};
use ssh_transport::{ConnectOptions, Credentials, HostKeyPolicy, KnownHosts, SshSession};

struct Peer {
    child: std::process::Child,
    port: u16,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_port(child: &mut std::process::Child) -> u16 {
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("port line");
    line.trim()
        .strip_prefix("PORT ")
        .and_then(|p| p.parse().ok())
        .expect("PORT n")
}



fn selected() -> String {
    std::env::var("BROSSH_SFTP6_PEER").unwrap_or_else(|_| "asyncssh".into())
}

fn mina_selected() -> bool {
    selected() == "mina"
}

thread_local! {
    
    
    static BASE: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}


fn at(p: &str) -> String {
    BASE.with(|b| {
        let b = b.borrow();
        if b.is_empty() {
            p.to_string()
        } else if p == "/" {
            b.clone()
        } else {
            format!("{b}{p}")
        }
    })
}

fn peer(root: &std::path::Path, version: u32) -> Option<Peer> {
    BASE.with(|b| b.borrow_mut().clear());
    if mina_selected() {
        return mina(root);
    }
    if selected() == "proftpd" {
        return proftpd(root);
    }
    let python = std::env::var_os("BROSSH_ASYNCSSH_PYTHON")?;
    let src = std::env::var_os("BROSSH_ASYNCSSH_SRC")?;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/asyncssh_sftp_server.py"
    );
    let mut child = std::process::Command::new(python)
        .arg("-I")
        .arg(script)
        .arg(src)
        .arg(root)
        .arg(version.to_string())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start AsyncSSH");
    let port = read_port(&mut child);
    Some(Peer { child, port })
}



fn proftpd(root: &std::path::Path) -> Option<Peer> {
    let binary = std::env::var_os("BROSSH_PROFTPD")?;
    let work = tempfile::tempdir().expect("proftpd work dir").keep();
    eprintln!("ProFTPD work dir: {}", work.display());
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/proftpd_sftp_server.sh"
    );
    let real = root.canonicalize().expect("root path");
    let mut child = std::process::Command::new("sh")
        .arg(script)
        .arg(binary)
        .arg(&real)
        .arg(&work)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start ProFTPD");
    let port = read_port(&mut child);
    
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    BASE.with(|b| *b.borrow_mut() = real.display().to_string());
    Some(Peer { child, port })
}


fn mina(root: &std::path::Path) -> Option<Peer> {
    let java_home = std::path::PathBuf::from(std::env::var_os("BROSSH_JAVA_HOME")?);
    let cp = std::env::var("BROSSH_MINA_CLASSPATH").ok()?;
    let classes = std::env::temp_dir().join(format!("brossh-mina-{}", std::process::id()));
    std::fs::create_dir_all(&classes).expect("classes dir");
    let src = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/MinaSftpServer.java"
    );
    let built = std::process::Command::new(java_home.join("bin/javac"))
        .args(["-cp", &cp, "-d"])
        .arg(&classes)
        .arg(src)
        .status()
        .expect("javac");
    assert!(built.success(), "compile MinaSftpServer.java");
    let mut child = std::process::Command::new(java_home.join("bin/java"))
        .arg("-cp")
        .arg(format!("{cp}:{}", classes.display()))
        .arg("MinaSftpServer")
        .arg(root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start MINA SSHD");
    let port = read_port(&mut child);
    Some(Peer { child, port })
}

async fn session(port: u16) -> SshSession {
    let mut options = ConnectOptions::new("127.0.0.1", port, "tester");
    options.host_key_policy = HostKeyPolicy::TrustOnFirstUse;
    SshSession::connect(
        options,
        &Credentials::password("pw"),
        Arc::new(Mutex::new(KnownHosts::in_memory())),
    )
    .await
    .expect("login")
}

#[tokio::test]
#[ignore]
async fn v4_v5_v6_operations_against_the_peer() {
    for version in [4u32, 5, 6] {
        let root = tempfile::tempdir().expect("root");
        let Some(p) = peer(root.path(), 6) else {
            eprintln!("skipped: BROSSH_ASYNCSSH_PYTHON / BROSSH_ASYNCSSH_SRC not set");
            return;
        };
        let s = session(p.port).await;
        let c = V6Client::connect(s.sftp_stream().await.expect("channel"), version, version)
            .await
            .unwrap_or_else(|e| panic!("v{version} negotiate: {e}"));
        assert_eq!(c.version(), version);

        c.mkdir(&at("/d"), &codec::Attrs::default())
            .await
            .expect("mkdir");
        let h = c
            .open(
                &at("/d/a.txt"),
                codec::ACE4_WRITE_DATA,
                codec::FXF_CREATE_TRUNCATE,
                &codec::Attrs::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("v{version} open: {e}"));
        c.write(&h, 0, b"hello v6").await.expect("write");
        c.close(&h).await.expect("close");
        assert_eq!(
            std::fs::read(root.path().join("d/a.txt")).expect("on disk"),
            b"hello v6"
        );

        let st = c.stat(&at("/d/a.txt")).await.expect("stat");
        assert_eq!(st.size, Some(8), "v{version}");
        assert_eq!(
            st.kind,
            codec::TYPE_REGULAR,
            "v{version}: the v4+ type byte"
        );
        assert!(!st.owner.is_empty(), "v{version}: owner names from v4");
        let on_disk = std::fs::metadata(root.path().join("d/a.txt")).expect("meta");
        assert_eq!(st.mtime, Some(on_disk.mtime()), "v{version}");
        
        if version < 6 {
            assert_eq!(st.ctime, None, "no ctime before v6");
        }

        let h = c
            .open(
                &at("/d/a.txt"),
                codec::ACE4_READ_DATA,
                codec::FXF_OPEN_EXISTING,
                &codec::Attrs::default(),
            )
            .await
            .expect("open r");
        assert_eq!(
            c.read(&h, 6, 100).await.expect("read").as_deref(),
            Some(&b"v6"[..])
        );
        assert_eq!(c.read(&h, 8, 100).await.expect("eof"), None);
        if version >= 6 {
            c.block(&h, 2, 4, LOCK_READ).await.expect("block");
            
            
            
            if selected() != "proftpd" {
                c.unblock(&h, 2, 4).await.expect("unblock");
            }
            
            if selected() == "asyncssh" {
                let log =
                    std::fs::read_to_string(root.path().join(".locks.log")).expect("lock log");
                assert_eq!(
                    log, "lock 2 4 0x40\nunlock 2 4\n",
                    "the server parsed BLOCK/UNBLOCK as sent"
                );
                std::fs::remove_file(root.path().join(".locks.log")).expect("cleanup");
            }
        }
        c.close(&h).await.expect("close r");

        let names: Vec<String> = c
            .list(&at("/d"))
            .await
            .expect("list")
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert!(names.iter().any(|n| n == "a.txt"), "v{version}: {names:?}");

        std::fs::write(root.path().join("d/b.txt"), b"old").expect("b");
        let flags = if version >= 5 {
            codec::FXF_RENAME_OVERWRITE
        } else {
            0
        };
        if version >= 5 {
            c.rename(&at("/d/a.txt"), &at("/d/b.txt"), flags)
                .await
                .expect("rename with OVERWRITE (v5+)");
            assert_eq!(
                std::fs::read(root.path().join("d/b.txt")).expect("b"),
                b"hello v6"
            );
        } else {
            std::fs::remove_file(root.path().join("d/b.txt")).expect("rm b");
            c.rename(&at("/d/a.txt"), &at("/d/b.txt"), 0)
                .await
                .expect("rename");
        }

        let (canonical, _) = if version >= 6 {
            c.realpath(&at("/d/../d/b.txt"), Some(RealpathControl::StatAlways), &[])
                .await
                .expect("realpath v6")
        } else {
            c.realpath(&at("/d/../d/b.txt"), None, &[])
                .await
                .expect("realpath")
        };
        assert_eq!(canonical, at("/d/b.txt"), "v{version}");

        
        
        c.symlink(&at("/d/b.txt"), &at("/d/link"))
            .await
            .unwrap_or_else(|e| panic!("v{version} symlink: {e}"));
        assert_eq!(
            c.readlink(&at("/d/link")).await.expect("readlink"),
            at("/d/b.txt"),
            "v{version}"
        );
        assert!(std::fs::symlink_metadata(root.path().join("d/link"))
            .expect("link")
            .file_type()
            .is_symlink());
        if version >= 6 {
            c.hard_link(&at("/d/b.txt"), &at("/d/hard"))
                .await
                .expect("hard link (v6 LINK)");
            assert_eq!(
                std::fs::metadata(root.path().join("d/b.txt"))
                    .expect("meta")
                    .nlink(),
                2
            );
        } else {
            assert!(
                c.hard_link(&at("/d/b.txt"), &at("/d/hard")).await.is_err(),
                "hard links are v6-only"
            );
        }

        for f in ["link", "b.txt", "hard"] {
            let _ = c.remove(&at(&format!("/d/{f}"))).await;
        }
        c.rmdir(&at("/d")).await.expect("rmdir");
        assert!(!root.path().join("d").exists());
        let missing = c.stat(&at("/nope")).await.expect_err("missing");
        assert!(missing.to_string().contains("no such file"), "{missing}");
    }
}

async fn session_versions(port: u16, versions: (u32, u32)) -> SshSession {
    let mut options = ConnectOptions::new("127.0.0.1", port, "tester");
    options.host_key_policy = HostKeyPolicy::TrustOnFirstUse;
    options.sftp_versions = versions;
    SshSession::connect(
        options,
        &Credentials::password("pw"),
        Arc::new(Mutex::new(KnownHosts::in_memory())),
    )
    .await
    .expect("login")
}



#[tokio::test]
#[ignore]
async fn sftp_client_negotiates_v6_and_runs_core_operations() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let root = tempfile::tempdir().expect("root");
    let Some(p) = peer(root.path(), 6) else {
        eprintln!("skipped: BROSSH_ASYNCSSH_PYTHON / BROSSH_ASYNCSSH_SRC not set");
        return;
    };
    let s = session_versions(p.port, (3, 6)).await;
    let sftp = s.sftp().await.expect("sftp");
    assert_eq!(sftp.protocol_version(), 6);
    assert_eq!(
        sftp.canonicalize(&at("/")).await.expect("realpath"),
        at("/")
    );

    let local = tempfile::tempdir().expect("local");
    let src = local.path().join("in.bin");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &data).expect("local file");
    let mut seen = 0;
    assert_eq!(
        sftp.upload(&src, &at("/up.bin"), &mut |d, _| seen = d)
            .await
            .expect("upload"),
        300_000
    );
    assert_eq!(seen, 300_000);
    assert_eq!(
        std::fs::read(root.path().join("up.bin")).expect("server side"),
        data
    );

    let back = local.path().join("back.bin");
    sftp.download(&at("/up.bin"), &back, &mut |_, _| {})
        .await
        .expect("download");
    assert_eq!(std::fs::read(&back).expect("back"), data);
    
    std::fs::write(&back, &data[..1000]).expect("partial");
    sftp.download_from(&at("/up.bin"), &back, 1000, &mut |_, _| {})
        .await
        .expect("resume");
    assert_eq!(std::fs::read(&back).expect("back"), data);

    let mut r = sftp
        .open_read(&at("/up.bin"), 299_990)
        .await
        .expect("open_read");
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).await.expect("stream read");
    assert_eq!(tail, &data[299_990..]);
    let mut w = sftp
        .open_write(&at("/up.bin"), 10)
        .await
        .expect("open_write at 10");
    w.write_all(b"XYZ").await.expect("stream write");
    w.finish().await.expect("finish");
    assert_eq!(
        std::fs::read(root.path().join("up.bin")).expect("trunc+write"),
        [&data[..10], b"XYZ"].concat()
    );

    assert_eq!(
        sftp.copy(&at("/up.bin"), &at("/copy.bin"))
            .await
            .expect("copy"),
        13
    );
    assert!(
        sftp.copy(&at("/up.bin"), &at("/copy.bin")).await.is_err(),
        "copy never overwrites"
    );
    let (digest, n) = sftp
        .digest::<sha2::Sha256>(&at("/copy.bin"))
        .await
        .expect("digest");
    use sha2::Digest;
    assert_eq!(
        (digest, n),
        (
            sha2::Sha256::digest([&data[..10], b"XYZ"].concat()).to_vec(),
            13
        )
    );

    sftp.create_dir(&at("/dir")).await.expect("mkdir");
    sftp.create_file(&at("/dir/empty"))
        .await
        .expect("create_file");
    assert!(
        sftp.create_file(&at("/dir/empty")).await.is_err(),
        "create_file refuses an existing path"
    );
    let st = sftp.stat(&at("/copy.bin")).await.expect("stat");
    assert_eq!(st.size, 13);
    assert!(
        st.owner.is_some() && st.group.is_some(),
        "v4+ owner/group names: {st:?}"
    );
    
    if selected() == "asyncssh" {
        assert!(st.modified_nanos.is_some(), "v4+ subsecond times: {st:?}");
    }
    sftp.set_modified(&at("/copy.bin"), 1_600_000_000)
        .await
        .expect("set_modified");
    assert_eq!(
        sftp.stat(&at("/copy.bin")).await.expect("stat").modified,
        Some(1_600_000_000)
    );
    let names: Vec<_> = sftp
        .list_dir(&at("/"))
        .await
        .expect("list")
        .into_iter()
        .map(|e| (e.name, e.stat.is_dir()))
        .collect();
    assert_eq!(
        names,
        [
            ("dir".to_string(), true),
            ("copy.bin".to_string(), false),
            ("up.bin".to_string(), false)
        ]
    );
    sftp.rename(&at("/copy.bin"), &at("/dir/c.bin"))
        .await
        .expect("rename");
    assert!(
        sftp.rename(&at("/up.bin"), &at("/dir/c.bin"))
            .await
            .is_err(),
        "rename never replaces"
    );
    sftp.symlink(&at("/dir/c.bin"), &at("/l"))
        .await
        .expect("symlink");
    assert!(sftp.exists(&at("/l")).await.expect("exists"));
    assert!(!sftp.exists(&at("/nope")).await.expect("exists"));
    for f in ["/l", "/dir/c.bin", "/dir/empty", "/up.bin"] {
        sftp.remove_file(&at(f)).await.expect(f);
    }
    sftp.remove_dir(&at("/dir")).await.expect("rmdir");
    assert_eq!(std::fs::read_dir(root.path()).expect("root").count(), 0);
}


#[tokio::test]
#[ignore]
async fn sftp_client_honours_the_profile_maximum() {
    let root = tempfile::tempdir().expect("root");
    let Some(p) = peer(root.path(), 6) else {
        eprintln!("skipped: BROSSH_ASYNCSSH_PYTHON / BROSSH_ASYNCSSH_SRC not set");
        return;
    };
    let s = session_versions(p.port, (4, 4)).await;
    assert_eq!(s.sftp().await.expect("sftp").protocol_version(), 4);
}

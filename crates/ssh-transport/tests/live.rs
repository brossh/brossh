
















use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ssh_transport::{
    fingerprint, start_dynamic, start_local, start_remote, ConnectOptions, Credentials,
    ForwardStatus, HostKeyPolicy, HostPort, KnownHosts, PtyOptions, ShellEvent, SshSession,
    TransportError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Env {
    host: String,
    port: u16,
    user: String,
    password: Option<String>,
    key: Option<PathBuf>,
    agent: Option<PathBuf>,
    target: HostPort,
}

fn env() -> Option<Env> {
    let host = std::env::var("BROSSH_TEST_HOST").ok()?;
    let user = std::env::var("BROSSH_TEST_USER").ok()?;
    let port = std::env::var("BROSSH_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(22);
    let target =
        std::env::var("BROSSH_TEST_FORWARD_TARGET").unwrap_or_else(|_| "127.0.0.1:22".into());
    let target = ssh_transport::parse_host_port(&target).expect("BROSSH_TEST_FORWARD_TARGET");
    Some(Env {
        host,
        port,
        user,
        password: std::env::var("BROSSH_TEST_PASSWORD").ok(),
        key: std::env::var_os("BROSSH_TEST_KEY").map(PathBuf::from),
        agent: std::env::var_os("BROSSH_TEST_AGENT").map(PathBuf::from),
        target,
    })
}

macro_rules! need_env {
    () => {
        match env() {
            Some(e) => e,
            None => {
                eprintln!("skipped: BROSSH_TEST_HOST / BROSSH_TEST_USER not set");
                return;
            }
        }
    };
}

impl Env {
    fn options(&self) -> ConnectOptions {
        let mut o = ConnectOptions::new(self.host.clone(), self.port, self.user.clone());
        o.timeout = Duration::from_secs(15);
        o
    }

    
    fn credentials(&self) -> Credentials {
        if let Some(p) = &self.password {
            return Credentials::password(p.clone());
        }
        let path = self
            .key
            .as_ref()
            .expect("set BROSSH_TEST_PASSWORD or BROSSH_TEST_KEY");
        let bytes = std::fs::read(path).expect("read BROSSH_TEST_KEY");
        Credentials::public_key(&bytes, None)
    }

    async fn connect(&self) -> SshSession {
        SshSession::connect(self.options(), &self.credentials(), fresh_known_hosts())
            .await
            .expect("connect")
    }
}

fn fresh_known_hosts() -> Arc<Mutex<KnownHosts>> {
    Arc::new(Mutex::new(KnownHosts::in_memory()))
}

async fn read_banner(stream: &mut TcpStream) -> String {
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .expect("banner in time")
        .expect("read banner");
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
#[ignore]
async fn exec_with_configured_credentials() {
    let e = need_env!();
    let s = e.connect().await;
    let out = s
        .exec("echo brossh-$((40+2)); echo err >&2; exit 3")
        .await
        .expect("exec");
    assert_eq!(out.stdout_lossy().trim(), "brossh-42");
    assert_eq!(String::from_utf8_lossy(&out.stderr).trim(), "err");
    assert_eq!(out.exit_status, Some(3));
    s.disconnect().await.expect("disconnect");
    assert!(s.is_closed());
}

#[tokio::test]
#[ignore]
async fn exec_stdin_feeds_the_command_stdin() {
    let e = need_env!();
    let s = e.connect().await;
    let out = s
        .exec_stdin("cat", b"remote-unlock-passphrase")
        .await
        .expect("exec_stdin");
    assert_eq!(out.stdout_lossy().trim(), "remote-unlock-passphrase");
    assert!(out.success());
    s.disconnect().await.expect("disconnect");
}

#[tokio::test]
#[ignore]
async fn password_auth_when_configured() {
    let e = need_env!();
    let Some(pw) = e.password.clone() else {
        eprintln!("skipped: BROSSH_TEST_PASSWORD not set");
        return;
    };
    let s = SshSession::connect(e.options(), &Credentials::password(pw), fresh_known_hosts())
        .await
        .expect("password auth");
    assert!(s.exec("true").await.expect("exec").success());
}

#[tokio::test]
#[ignore]
async fn public_key_auth_when_configured() {
    let e = need_env!();
    let Some(path) = e.key.clone() else {
        eprintln!("skipped: BROSSH_TEST_KEY not set");
        return;
    };
    let bytes = std::fs::read(path).expect("read key");
    let s = SshSession::connect(
        e.options(),
        &Credentials::public_key(&bytes, None),
        fresh_known_hosts(),
    )
    .await
    .expect("key auth");
    assert!(s.exec("true").await.expect("exec").success());
}

#[tokio::test]
#[ignore]
async fn agent_auth_when_configured() {
    let e = need_env!();
    let Some(sock) = e.agent.clone() else {
        eprintln!("skipped: BROSSH_TEST_AGENT not set");
        return;
    };
    let s = SshSession::connect(
        e.options(),
        &Credentials::agent(Some(sock)),
        fresh_known_hosts(),
    )
    .await
    .expect("agent auth");
    assert!(s.exec("true").await.expect("exec").success());
}

#[tokio::test]
#[ignore]
async fn wrong_password_is_rejected_not_a_connection_failure() {
    let e = need_env!();
    let err = SshSession::connect(
        e.options(),
        &Credentials::password("definitely-not-the-password"),
        fresh_known_hosts(),
    )
    .await
    .expect_err("must be refused");
    assert!(err.is_auth_rejected(), "{err:?}");
    assert!(
        !err.to_string().contains("definitely-not"),
        "password leaked: {err}"
    );
}

#[tokio::test]
#[ignore]
async fn changed_host_key_is_refused_until_explicitly_accepted() {
    let e = need_env!();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("known_hosts");

    
    let known = Arc::new(Mutex::new(KnownHosts::open(&path).expect("open")));
    let s = SshSession::connect(e.options(), &e.credentials(), known.clone())
        .await
        .expect("first connect");
    s.disconnect().await.expect("disconnect");
    let real = KnownHosts::open(&path)
        .expect("reopen")
        .fingerprints(&e.host, e.port);
    assert_eq!(real.len(), 1, "key recorded on first use");

    
    let s = SshSession::connect(e.options(), &e.credentials(), known.clone())
        .await
        .expect("second connect");
    s.disconnect().await.expect("disconnect");

    
    let impostor =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
            .expect("key");
    known
        .lock()
        .expect("lock")
        .accept_new(&e.host, e.port, impostor.public_key());
    let err = SshSession::connect(e.options(), &e.credentials(), known.clone())
        .await
        .expect_err("changed key must be refused");
    let presented = match &err {
        TransportError::HostKeyMismatch {
            expected,
            presented,
            ..
        } => {
            assert_eq!(expected, &fingerprint(impostor.public_key()));
            presented.clone()
        }
        other => panic!("expected HostKeyMismatch, got {other:?}"),
    };
    assert_eq!(presented, real[0]);
    assert!(!err.is_auth_rejected() && !err.is_connection_failure());

    
    let mut wrong = e.options();
    wrong.host_key_policy = HostKeyPolicy::AcceptChanged {
        fingerprint: fingerprint(impostor.public_key()),
    };
    assert!(SshSession::connect(wrong, &e.credentials(), known.clone())
        .await
        .expect_err("wrong fingerprint")
        .is_host_key_problem());

    
    let mut accept = e.options();
    accept.host_key_policy = HostKeyPolicy::AcceptChanged {
        fingerprint: presented.clone(),
    };
    let s = SshSession::connect(accept, &e.credentials(), known.clone())
        .await
        .expect("accepted");
    s.disconnect().await.expect("disconnect");
    let on_disk = KnownHosts::open(&path)
        .expect("reopen")
        .fingerprints(&e.host, e.port);
    assert_eq!(on_disk, vec![presented]);
}

#[tokio::test]
#[ignore]
async fn strict_policy_refuses_unknown_host() {
    let e = need_env!();
    let mut o = e.options();
    o.host_key_policy = HostKeyPolicy::Strict;
    let err = SshSession::connect(o, &e.credentials(), fresh_known_hosts())
        .await
        .expect_err("unknown host");
    assert!(
        matches!(err, TransportError::HostKeyUnknown { .. }),
        "{err:?}"
    );
}

#[tokio::test]
#[ignore]
async fn interactive_shell_with_pty() {
    let e = need_env!();
    let s = e.connect().await;
    let (mut reader, writer) = s.open_shell(&PtyOptions::default()).await.expect("shell");
    writer.resize(100, 30).await.expect("resize");
    writer
        .send(b"stty size; echo mark-$((6*7)); exit\n")
        .await
        .expect("send");
    let mut seen = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let ev = tokio::time::timeout_at(deadline, reader.next())
            .await
            .expect("shell output in time");
        match ev {
            Some(ShellEvent::Output(b)) => seen.push_str(&String::from_utf8_lossy(&b)),
            Some(ShellEvent::Exit(code)) => {
                assert_eq!(code, 0);
            }
            Some(ShellEvent::Closed) | None => break,
        }
    }
    assert!(seen.contains("mark-42"), "output: {seen}");
    assert!(seen.contains("30 100"), "pty size not applied: {seen}");
}

#[tokio::test]
#[ignore]
async fn local_forward_reaches_target() {
    let e = need_env!();
    let s = e.connect().await;
    let fwd = start_local(
        s.clone(),
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        },
        e.target.clone(),
    )
    .await
    .expect("start local");
    let addr = fwd.local_addr().expect("addr");
    for _ in 0..2 {
        let mut c = TcpStream::connect(addr).await.expect("connect");
        assert_eq!(read_banner(&mut c).await, "SSH-");
    }
    assert_eq!(fwd.connections(), 2);
    fwd.stop().await.expect("stop");
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "listener closed after stop"
    );
}

#[tokio::test]
#[ignore]
async fn dynamic_forward_reaches_target() {
    let e = need_env!();
    let s = e.connect().await;
    let fwd = start_dynamic(
        s.clone(),
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        },
    )
    .await
    .expect("start dynamic");
    let mut c = TcpStream::connect(fwd.local_addr().expect("addr"))
        .await
        .expect("connect");
    c.write_all(&[5, 1, 0]).await.expect("greet");
    let mut sel = [0u8; 2];
    c.read_exact(&mut sel).await.expect("method");
    assert_eq!(sel, [5, 0]);
    let host = e.target.host.as_bytes();
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&e.target.port.to_be_bytes());
    c.write_all(&req).await.expect("request");
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.expect("reply");
    assert_eq!(rep[1], 0, "SOCKS reply code");
    assert_eq!(read_banner(&mut c).await, "SSH-");
    fwd.stop().await.expect("stop");
}

#[tokio::test]
#[ignore]
async fn remote_forward_round_trip() {
    let e = need_env!();
    let s = e.connect().await;
    
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr: SocketAddr = echo.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut c, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = c.read(&mut buf).await {
                    if n == 0 || c.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let fwd = start_remote(
        &s,
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        },
        HostPort {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    )
    .await
    .expect("start remote");
    let port = fwd.remote_port().expect("server port");
    assert_ne!(port, 0);
    
    let cmd =
        format!("exec 3<>/dev/tcp/127.0.0.1/{port}; printf 'round-trip\\n' >&3; head -n1 <&3");
    let out = s
        .exec(&format!("bash -c '{}'", cmd.replace('\'', "'\\''")))
        .await
        .expect("exec");
    assert_eq!(
        out.stdout_lossy().trim(),
        "round-trip",
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fwd.connections(), 1);
    fwd.stop().await.expect("stop");
    
    let probe = s
        .exec(&format!(
            "bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>/dev/null; echo $?"
        ))
        .await
        .expect("exec");
    assert_ne!(
        probe.stdout_lossy().trim(),
        "0",
        "server still listening after stop"
    );
}

#[tokio::test]
#[ignore]
async fn forwards_fail_loudly_when_the_connection_drops() {
    let e = need_env!();
    let s = e.connect().await;
    let mut local = start_local(
        s.clone(),
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        },
        e.target.clone(),
    )
    .await
    .expect("local");
    let mut dynamic = start_dynamic(
        s.clone(),
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        },
    )
    .await
    .expect("dynamic");
    let mut remote = start_remote(
        &s,
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        },
        HostPort {
            host: "127.0.0.1".into(),
            port: 9,
        },
    )
    .await
    .expect("remote");

    s.disconnect().await.expect("disconnect");

    for fwd in [&mut local, &mut dynamic, &mut remote] {
        let status = tokio::time::timeout(Duration::from_secs(10), fwd.finished())
            .await
            .expect("forward notices the drop");
        assert!(
            matches!(status, ForwardStatus::Failed(ref why) if why.contains("lost")),
            "{status:?}"
        );
    }
    assert!(matches!(
        local.stop().await,
        Err(TransportError::ConnectionLost(_))
    ));
    
    assert!(matches!(
        s.exec("true").await,
        Err(TransportError::ConnectionLost(_))
    ));
}

#[tokio::test]
#[ignore]
async fn sftp_operations() {
    let e = need_env!();
    let s = e.connect().await;
    let sftp = s.sftp().await.expect("sftp");
    let home = sftp.canonicalize(".").await.expect("canonicalize");
    let base = format!("{home}/brossh-test-{}", std::process::id());

    sftp.create_dir(&base).await.expect("mkdir");
    assert!(sftp.stat(&base).await.expect("stat dir").is_dir());

    let file = format!("{base}/hello.txt");
    sftp.write_file(&file, b"hello sftp\n")
        .await
        .expect("write");
    assert_eq!(sftp.read_file(&file).await.expect("read"), b"hello sftp\n");
    let st = sftp.stat(&file).await.expect("stat");
    assert_eq!(st.size, 11);
    assert_eq!(st.kind, ssh_transport::EntryKind::File);

    sftp.create_dir(&format!("{base}/sub"))
        .await
        .expect("mkdir sub");
    let names: Vec<_> = sftp
        .list_dir(&base)
        .await
        .expect("list")
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["sub", "hello.txt"]);

    let renamed = format!("{base}/renamed.txt");
    sftp.rename(&file, &renamed).await.expect("rename");
    assert!(!sftp.exists(&file).await.expect("exists"));
    match sftp.stat(&file).await {
        Err(TransportError::Sftp {
            kind: ssh_transport::SftpErrorKind::NotFound,
            ..
        }) => {}
        other => panic!("expected NotFound, got {other:?}"),
    }

    
    let dir = tempfile::tempdir().expect("tempdir");
    let local_src = dir.path().join("up.bin");
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&local_src, &payload).expect("write local");
    let mut ticks = 0u32;
    let mut cb = |_done: u64, _total: Option<u64>| ticks += 1;
    let up = format!("{base}/up.bin");
    assert_eq!(
        sftp.upload(&local_src, &up, &mut cb).await.expect("upload"),
        200_000
    );
    let local_dst = dir.path().join("down.bin");
    let mut last = (0u64, None);
    let mut cb2 = |d: u64, t: Option<u64>| last = (d, t);
    sftp.download(&up, &local_dst, &mut cb2)
        .await
        .expect("download");
    assert_eq!(last, (200_000, Some(200_000)));
    assert_eq!(std::fs::read(&local_dst).expect("read local"), payload);
    assert!(ticks > 2);

    sftp.remove_file(&renamed).await.expect("rm");
    sftp.remove_file(&up).await.expect("rm");
    sftp.remove_dir(&format!("{base}/sub"))
        .await
        .expect("rmdir sub");
    sftp.remove_dir(&base).await.expect("rmdir");
    assert!(!sftp.exists(&base).await.expect("exists"));
    sftp.close().await.expect("close");
}



#[tokio::test]
#[ignore]
async fn ask_policy_waits_for_the_answer_and_records_only_what_it_says() {
    use ssh_transport::{Challenges, HostKeyAnswer, HostKeyPrompt};
    let e = need_env!();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("known_hosts");
    let known = Arc::new(Mutex::new(KnownHosts::open(&path).expect("open store")));
    let reg = Challenges::new();

    let attempt = |answer, delay, wait| ask_attempt(&e, &reg, &known, answer, delay, wait);

    
    let (r, sha) = attempt(
        Some(HostKeyAnswer::AcceptOnce),
        Duration::from_secs(3),
        Duration::from_secs(30),
    )
    .await;
    let s = r.expect("accept once connects");
    assert_eq!(
        s.exec("echo once")
            .await
            .expect("exec")
            .stdout_lossy()
            .trim(),
        "once"
    );
    let sha = sha.expect("was asked");
    assert!(
        KnownHosts::open(&path)
            .expect("reopen")
            .fingerprints(&e.host, e.port)
            .is_empty(),
        "accept once writes nothing"
    );

    let (r, _) = attempt(
        Some(HostKeyAnswer::Cancel),
        Duration::ZERO,
        Duration::from_secs(30),
    )
    .await;
    assert!(
        matches!(
            r,
            Err(TransportError::HostKeyDeclined {
                timed_out: false,
                ..
            })
        ),
        "{:?}",
        r.err()
    );

    let (r, _) = attempt(
        Some(HostKeyAnswer::AcceptAndSave),
        Duration::ZERO,
        Duration::from_secs(30),
    )
    .await;
    r.expect("accept and save connects");
    assert_eq!(
        KnownHosts::open(&path)
            .expect("reopen")
            .fingerprints(&e.host, e.port),
        vec![format!("SHA256:{sha}")],
        "exactly the answered key is recorded"
    );

    
    let (r, _) = attempt(None, Duration::ZERO, Duration::from_secs(30)).await;
    r.expect("known key connects without asking");
    assert!(reg.pending().is_empty());

    
    let mut o = e.options();
    let mut prompt = HostKeyPrompt::new(reg.clone(), reg.new_attempt(), "live");
    prompt.wait = Duration::from_millis(300);
    o.host_key_policy = HostKeyPolicy::Ask(prompt);
    let r = SshSession::connect(o, &e.credentials(), fresh_known_hosts()).await;
    assert!(
        matches!(
            r,
            Err(TransportError::HostKeyDeclined {
                timed_out: true,
                ..
            })
        ),
        "{:?}",
        r.err()
    );
}



async fn ask_attempt(
    e: &Env,
    reg: &Arc<ssh_transport::Challenges>,
    known: &Arc<Mutex<KnownHosts>>,
    answer: Option<ssh_transport::HostKeyAnswer>,
    delay: Duration,
    wait: Duration,
) -> (Result<SshSession, TransportError>, Option<String>) {
    use ssh_transport::{Answer, ChallengeKind, HostKeyPrompt};
    let mut o = e.options();
    o.timeout = Duration::from_secs(2);
    let mut prompt = HostKeyPrompt::new(reg.clone(), reg.new_attempt(), "live");
    prompt.wait = wait;
    o.host_key_policy = HostKeyPolicy::Ask(prompt);
    let (creds, known2) = (e.credentials(), known.clone());
    let connect = tokio::spawn(async move { SshSession::connect(o, &creds, known2).await });
    let mut asked = None;
    if let Some(a) = answer {
        let c = loop {
            if let Some(c) = reg.pending().into_iter().next() {
                break c;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let ChallengeKind::HostKey { facts, .. } = &c.kind else {
            panic!("expected a host-key question")
        };
        assert_eq!((facts.port, facts.host.as_str()), (e.port, e.host.as_str()));
        tokio::time::sleep(delay).await;
        reg.answer(
            c.id,
            Answer::HostKey {
                sha256: facts.sha256.clone(),
                answer: a,
            },
            Some("test"),
        )
        .expect("answer");
        asked = Some(facts.sha256.clone());
    }
    (connect.await.expect("join"), asked)
}


async fn shell_output(s: &SshSession, pty: &PtyOptions, script: &[u8]) -> String {
    let (mut reader, writer) = s.open_shell(pty).await.expect("shell");
    writer.send(script).await.expect("send");
    let mut seen = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match tokio::time::timeout_at(deadline, reader.next())
            .await
            .expect("shell output in time")
        {
            Some(ShellEvent::Output(b)) => seen.push_str(&String::from_utf8_lossy(&b)),
            Some(ShellEvent::Exit(_)) => {}
            Some(ShellEvent::Closed) | None => break,
        }
    }
    seen
}




#[tokio::test]
#[ignore]
async fn agent_forwarding_reaches_the_local_agent() {
    let e = need_env!();
    let Some(key) = e.key.clone() else {
        eprintln!("skipped: set BROSSH_TEST_KEY");
        return;
    };
    let dir = tempfile::tempdir().expect("dir");
    let sock = dir.path().join("agent.sock");
    let mut agent = std::process::Command::new("ssh-agent")
        .arg("-D")
        .arg("-a")
        .arg(&sock)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("ssh-agent");
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let added = std::process::Command::new("ssh-add")
        .arg(&key)
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .expect("ssh-add");
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let listed = std::process::Command::new("ssh-add")
        .args(["-l", "-E", "sha256"])
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .expect("ssh-add -l");
    let local = String::from_utf8_lossy(&listed.stdout);
    let fp = local
        .split_whitespace()
        .nth(1)
        .expect("fingerprint")
        .to_string();

    let script = b"ssh-add -l -E sha256; echo rc=$?; exit\n";
    let s = e.connect().await;
    let pty = PtyOptions {
        agent: Some(sock.clone()),
        ..PtyOptions::default()
    };
    let out = shell_output(&s, &pty, script).await;
    assert!(out.contains(&fp), "forwarded agent lists {fp}: {out}");
    assert!(out.contains("rc=0"), "{out}");

    let s = e.connect().await;
    let out = shell_output(&s, &PtyOptions::default(), script).await;
    assert!(!out.contains(&fp), "no agent without forwarding: {out}");
    assert!(out.contains("rc=2"), "ssh-add finds no agent: {out}");
    let _ = agent.kill();
    let _ = agent.wait();
}





#[tokio::test]
#[ignore]
async fn x11_forwarding_reaches_a_local_display() {
    let e = need_env!();
    if std::process::Command::new("Xvfb")
        .arg("-help")
        .output()
        .is_err()
    {
        eprintln!("skipped: Xvfb is not installed");
        return;
    }
    let dir = tempfile::tempdir().expect("dir");
    let auth = dir.path().join("Xauthority");
    let cookie: Vec<u8> = (0..16).map(|_| rand::random::<u8>()).collect();
    let hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
    let display = (90..140)
        .find(|n| !std::path::Path::new(&format!("/tmp/.X11-unix/X{n}")).exists())
        .expect("a free display");
    let status = std::process::Command::new("xauth")
        .arg("-f")
        .arg(&auth)
        .args(["add", &format!(":{display}"), ".", &hex])
        .status()
        .expect("xauth");
    assert!(status.success());
    let mut xvfb = std::process::Command::new("Xvfb")
        .arg(format!(":{display}"))
        .arg("-auth")
        .arg(&auth)
        .args(["-nolisten", "tcp", "-screen", "0", "320x200x24"])
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("Xvfb");
    let socket = std::path::PathBuf::from(format!("/tmp/.X11-unix/X{display}"));
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let script = b"xdpyinfo | grep -m1 dimensions; echo rc=$?; exit\n";
    let run = |cookie: Vec<u8>| {
        let e = &e;
        async move {
            let s = e.connect().await;
            let target = ssh_transport::X11Target {
                display: format!(":{display}"),
                cookie: Some(cookie),
            };
            let pty = PtyOptions {
                x11: Some(target),
                ..PtyOptions::default()
            };
            shell_output(&s, &pty, script).await
        }
    };
    let out = run(cookie.clone()).await;
    let wrong = run(vec![0u8; 16]).await;
    let _ = xvfb.kill();
    let _ = xvfb.wait();
    assert!(
        out.contains("320x200 pixels"),
        "xdpyinfo through the forward: {out}"
    );
    assert!(
        !wrong.contains("320x200 pixels"),
        "a wrong cookie is refused: {wrong}"
    );
}

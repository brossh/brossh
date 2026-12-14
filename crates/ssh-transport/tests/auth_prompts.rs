







use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Response};
use russh::{MethodKind, MethodSet};
use ssh_transport::{
    Answer, AuthAnswer, AuthQuestion, ChallengeKind, Challenges, ConnectEvent, ConnectOptions,
    Credentials, KnownHosts, Progress, PromptContext, SshSession, TransportError,
};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[derive(Clone)]
struct Server;

fn both() -> MethodSet {
    let mut methods = MethodSet::empty();
    methods.push(MethodKind::Password);
    methods.push(MethodKind::KeyboardInteractive);
    methods
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "right" {
            Auth::Accept
        } else {
            
            Auth::Reject {
                proceed_with_methods: Some(both()),
                partial_success: false,
            }
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Two questions"),
                instructions: Cow::Borrowed("Answer both."),
                prompts: Cow::Owned(vec![
                    (Cow::Borrowed("Password: "), false),
                    (Cow::Borrowed("Code: "), true),
                ]),
            }),
            Some(r) => {
                let answers: Vec<String> = r
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .collect();
                Ok(if answers == ["right", "123456"] {
                    Auth::Accept
                } else {
                    Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    }
                })
            }
        }
    }
}


async fn server() -> u16 {
    let config = Arc::new(russh::server::Config {
        methods: both(),
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key")],
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = config.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, stream, Server).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

struct Run {
    reg: Arc<Challenges>,
    events: Arc<Mutex<Vec<ConnectEvent>>>,
}

impl Run {
    fn new() -> Self {
        Self {
            reg: Challenges::new(),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn options(&self, port: u16, ask: bool) -> ConnectOptions {
        let mut o = ConnectOptions::new("127.0.0.1", port, "tester");
        o.timeout = Duration::from_secs(5);
        if ask {
            o.auth_prompt = Some(PromptContext::new(
                self.reg.clone(),
                self.reg.new_attempt(),
                "scripted",
            ));
        }
        let events = self.events.clone();
        o.progress = Some(Progress::new(move |e| {
            events.lock().expect("events").push(e.clone())
        }));
        o
    }

    
    async fn question(&self) -> (u64, AuthQuestion) {
        for _ in 0..500 {
            if let Some(c) = self.reg.pending().into_iter().next() {
                match c.kind {
                    ChallengeKind::Auth(q) => return (c.id, q),
                    other => panic!("unexpected question {other:?}"),
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no auth question opened");
    }

    fn count(&self, f: impl Fn(&ConnectEvent) -> bool) -> usize {
        self.events
            .lock()
            .expect("events")
            .iter()
            .filter(|e| f(e))
            .count()
    }
}

fn known() -> Arc<Mutex<KnownHosts>> {
    Arc::new(Mutex::new(KnownHosts::in_memory()))
}

fn pw(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

#[tokio::test]
async fn rejected_stored_password_is_asked_again_on_the_same_connection() {
    let port = server().await;
    let run = Run::new();
    let o = run.options(port, true);
    let connect = tokio::spawn(async move {
        SshSession::connect(o, &Credentials::password("wrong"), known()).await
    });
    let (id, q) = run.question().await;
    assert_eq!(
        q,
        AuthQuestion::Password {
            user: "tester".into(),
            retry: true,
            error: Some("The password was not accepted.".into())
        }
    );
    run.reg
        .answer(
            id,
            Answer::Auth(AuthAnswer::Password(pw("right"))),
            Some("test"),
        )
        .expect("answer");
    let session = connect
        .await
        .expect("join")
        .expect("connected after the retry");
    assert_eq!(
        session.login_password().as_deref().map(|s| s.as_str()),
        Some("right")
    );
    assert_eq!(
        run.count(|e| *e == ConnectEvent::AuthAttempt { method: "password" }),
        2
    );
    assert_eq!(
        run.count(|e| *e == ConnectEvent::AuthRejected { method: "password" }),
        1
    );
    assert_eq!(run.count(|e| *e == ConnectEvent::Authenticated), 1);
}

#[tokio::test]
async fn a_missing_password_is_asked_for_and_cancel_stops() {
    let port = server().await;
    let run = Run::new();
    let o = run.options(port, true);
    let creds = Credentials::Interactive {
        keyboard_interactive: false,
    };
    let c2 = creds.clone();
    let connect = tokio::spawn(async move { SshSession::connect(o, &c2, known()).await });
    let (id, q) = run.question().await;
    assert_eq!(
        q,
        AuthQuestion::Password {
            user: "tester".into(),
            retry: false,
            error: None
        }
    );
    run.reg
        .answer(id, Answer::Auth(AuthAnswer::Password(pw("right"))), None)
        .expect("answer");
    let session = connect.await.expect("join").expect("connected");
    assert_eq!(
        session.login_password().as_deref().map(|s| s.as_str()),
        Some("right")
    );
    assert!(!format!("{session:?}").contains("right"));

    let o = run.options(port, true);
    let connect = tokio::spawn(async move { SshSession::connect(o, &creds, known()).await });
    let (id, _) = run.question().await;
    run.reg
        .answer(id, Answer::Auth(AuthAnswer::Cancel), None)
        .expect("answer");
    let r = connect.await.expect("join");
    assert!(
        matches!(r, Err(TransportError::AuthCancelled { timed_out: false })),
        "{:?}",
        r.err()
    );
}

#[tokio::test]
async fn keyboard_interactive_shows_the_servers_own_prompts() {
    let port = server().await;
    let run = Run::new();
    let o = run.options(port, true);
    
    let creds = Credentials::KeyboardInteractive(pw("right"));
    let connect = tokio::spawn(async move { SshSession::connect(o, &creds, known()).await });
    let (id, q) = run.question().await;
    assert_eq!(
        q,
        AuthQuestion::KeyboardInteractive {
            name: "Two questions".into(),
            instruction: "Answer both.".into(),
            prompts: vec![("Password: ".into(), false), ("Code: ".into(), true)],
        }
    );
    assert_eq!(
        run.reg.answer(
            id,
            Answer::Auth(AuthAnswer::Responses(vec![pw("right")])),
            None
        ),
        Err(ssh_transport::AnswerError::WrongKind),
        "one response per prompt"
    );
    
    run.reg
        .answer(
            id,
            Answer::Auth(AuthAnswer::Responses(vec![pw("right"), pw("000000")])),
            None,
        )
        .expect("answer");
    let (id, _) = run.question().await;
    run.reg
        .answer(
            id,
            Answer::Auth(AuthAnswer::Responses(vec![pw("right"), pw("123456")])),
            None,
        )
        .expect("answer");
    let session = connect.await.expect("join").expect("connected");
    assert_eq!(
        session.login_password().as_deref().map(|s| s.as_str()),
        Some("right")
    );
    assert!(!format!("{session:?}").contains("right"));
    assert_eq!(
        run.count(|e| *e
            == ConnectEvent::AuthRejected {
                method: "keyboard-interactive"
            }),
        1
    );
}

#[tokio::test]
async fn without_anyone_to_ask_a_rejection_is_final() {
    let port = server().await;
    let run = Run::new();
    let r = SshSession::connect(
        run.options(port, false),
        &Credentials::password("wrong"),
        known(),
    )
    .await;
    assert!(
        matches!(r, Err(TransportError::AuthRejected { .. })),
        "{:?}",
        r.err()
    );
    assert!(run.reg.pending().is_empty());
    let r = SshSession::connect(
        run.options(port, false),
        &Credentials::Interactive {
            keyboard_interactive: false,
        },
        known(),
    )
    .await;
    assert!(
        matches!(r, Err(TransportError::AuthSetup(_))),
        "{:?}",
        r.err()
    );
}


async fn http_proxy() -> (u16, tokio::task::JoinHandle<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.expect("read"));
        }
        let head = String::from_utf8(head).expect("utf8");
        let target = head.split_whitespace().nth(1).expect("target").to_string();
        let mut up = tokio::net::TcpStream::connect(target)
            .await
            .expect("upstream");
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .expect("reply");
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        });
        head
    });
    (port, task)
}

fn via(kind: ssh_transport::ProxyKind, port: u16, bypass: &str) -> ssh_transport::Proxy {
    ssh_transport::Proxy {
        kind,
        host: "127.0.0.1".into(),
        port,
        username: String::new(),
        password: Zeroizing::new(String::new()),
        resolve_locally: false,
        bypass: bypass.into(),
    }
}

#[tokio::test]
async fn logs_in_through_an_http_connect_proxy() {
    let port = server().await;
    let (proxy_port, proxy) = http_proxy().await;
    let run = Run::new();
    let mut o = run.options(port, false);
    o.proxy = Some(via(
        ssh_transport::ProxyKind::HttpConnect,
        proxy_port,
        "10.0.0.0/8",
    ));
    let session = SshSession::connect(o, &Credentials::password("right"), known())
        .await
        .expect("login through the proxy");
    assert!(!session.is_closed());
    let head = proxy.await.expect("proxy");
    assert!(
        head.starts_with(&format!("CONNECT 127.0.0.1:{port} HTTP/1.1")),
        "{head}"
    );
}

#[tokio::test]
async fn bypassed_hosts_are_dialled_directly() {
    let port = server().await;
    
    let dead = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_port = dead.local_addr().expect("addr").port();
    drop(dead);
    let run = Run::new();
    let mut o = run.options(port, false);
    o.proxy = Some(via(
        ssh_transport::ProxyKind::Socks5,
        dead_port,
        "localhost; 127.0.0.0/8",
    ));
    SshSession::connect(o, &Credentials::password("right"), known())
        .await
        .expect("direct login");
    let mut o = run.options(port, false);
    o.proxy = Some(via(ssh_transport::ProxyKind::Socks5, dead_port, ""));
    let e = SshSession::connect(o, &Credentials::password("right"), known())
        .await
        .expect_err("the dead proxy is used");
    assert!(matches!(e, TransportError::Connect { .. }), "{e}");
}

#[tokio::test]
async fn algorithm_preferences_are_what_the_client_offers() {
    use ssh_transport::algorithms::parse_list;
    let port = server().await;
    let run = Run::new();
    let narrow = ssh_transport::SshAlgorithms {
        kex: parse_list("curve25519-sha256"),
        cipher: parse_list("aes128-ctr"),
        mac: parse_list("hmac-sha2-256"),
        compression: parse_list("none"),
        ..Default::default()
    };
    let mut o = run.options(port, false);
    o.algorithms = Some(narrow);
    SshSession::connect(o, &Credentials::password("right"), known())
        .await
        .expect("a narrowed list the server shares still connects");
    
    let disjoint = ssh_transport::SshAlgorithms {
        kex: parse_list("diffie-hellman-group1-sha1"),
        ..Default::default()
    };
    let mut o = run.options(port, false);
    o.algorithms = Some(disjoint);
    assert!(
        SshSession::connect(o, &Credentials::password("right"), known())
            .await
            .is_err(),
        "no common key exchange: the handshake fails"
    );
    let invalid = ssh_transport::SshAlgorithms {
        cipher: parse_list("rot13"),
        ..Default::default()
    };
    let mut o = run.options(port, false);
    o.algorithms = Some(invalid);
    let e = SshSession::connect(o, &Credentials::password("right"), known())
        .await
        .expect_err("refused");
    assert!(e.to_string().contains("rot13"), "{e}");
}




use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use russh::client::{self, ChannelOpenHandle, DisconnectReason, Handle, Msg, Session};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use vault_core::Profile;

use crate::auth::{self, Credentials};
use crate::challenge::{HostKeyAnswer, HostKeyFacts, HostKeyQuestion, Outcome, PromptContext};
use crate::error::{map_russh_error, Result, TransportError};
use crate::forward::pipe;
use crate::known_hosts::{HostKeyPolicy, HostKeyStatus, HostKeyVerdict, KnownHosts};
use crate::progress::{ConnectEvent, Progress};


#[derive(Debug, Clone)]
pub struct JumpHost {
    pub options: Box<ConnectOptions>,
    pub credentials: Credentials,
}

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub user: String,

    pub timeout: Duration,


    pub keepalive: Option<Duration>,
    pub host_key_policy: HostKeyPolicy,


    pub auth_prompt: Option<PromptContext>,

    pub progress: Option<Progress>,

    pub proxy: Option<crate::proxy::Proxy>,
    pub jump_host: Option<Box<JumpHost>>,

    pub algorithms: Option<crate::algorithms::SshAlgorithms>,



    pub sftp_subsystem: String,


    pub sftp_pipeline_kb: Option<u32>,



    pub sftp_versions: (u32, u32),


    pub dh_gex_min_bits: Option<u32>,


    pub prefer_ipv6: bool,

    pub bind_address: Option<std::net::IpAddr>,



    pub obfuscation: crate::obfuscation::Transport,
    pub identity_files: Vec<std::path::PathBuf>,
    pub ssh_config: Option<std::path::PathBuf>,
}

impl ConnectOptions {
    pub fn new(host: impl Into<String>, port: u16, user: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            user: user.into(),
            timeout: Duration::from_secs(20),
            keepalive: Some(Duration::from_secs(15)),
            host_key_policy: HostKeyPolicy::default(),
            auth_prompt: None,
            progress: None,
            proxy: None,
            jump_host: None,
            algorithms: None,
            sftp_subsystem: String::new(),
            sftp_pipeline_kb: None,
            sftp_versions: (3, 3),
            dh_gex_min_bits: None,
            prefer_ipv6: false,
            bind_address: None,
            obfuscation: crate::obfuscation::Transport::None,
            identity_files: Vec::new(),
            ssh_config: crate::ssh_config::default_path(),
        }
    }

    pub fn apply_ssh_config(&mut self) {
        let Some(path) = self.ssh_config.take() else {
            return;
        };
        if let Some(entry) = crate::ssh_config::lookup(&path, &self.host) {
            entry.apply(self);
        }
    }

    pub fn from_profile(p: &Profile) -> Self {
        Self::new(vault_core::canonical_host(&p.host), p.port, p.user.clone())
    }
}



async fn direct_connect(
    host: &str,
    port: u16,
    prefer_ipv6: bool,
    bind: Option<std::net::IpAddr>,
) -> std::io::Result<TcpStream> {
    let mut addrs: Vec<std::net::SocketAddr> = audit::observe(
        tokio::net::lookup_host((host, port)).await,
        "connection",
        "direct_connect",
        file!(),
        line!(),
    )?
    .collect();

    addrs.sort_by_key(|a| a.is_ipv6() != prefer_ipv6);
    if let Some(b) = bind {
        addrs.retain(|a| a.is_ipv6() == b.is_ipv6());
    }
    let mut last = std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        match bind {
            Some(b) => format!("{host} has no address reachable from {b}"),
            None => format!("{host} resolved to no address"),
        },
    );
    for addr in addrs {
        let attempt = async {
            let socket = if addr.is_ipv6() {
                audit::observe(
                    tokio::net::TcpSocket::new_v6(),
                    "connection",
                    "direct_connect",
                    file!(),
                    line!(),
                )?
            } else {
                audit::observe(
                    tokio::net::TcpSocket::new_v4(),
                    "connection",
                    "direct_connect",
                    file!(),
                    line!(),
                )?
            };
            if let Some(b) = bind {
                audit::observe(
                    socket.bind(std::net::SocketAddr::new(b, 0)),
                    "connection",
                    "direct_connect",
                    file!(),
                    line!(),
                )?;
            }
            socket.connect(addr).await
        };
        match audit::observe(
            attempt.await,
            "connection",
            "direct_connect",
            file!(),
            line!(),
        ) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = e,
        }
    }
    audit::observe(Err(last), "connection", "direct_connect", file!(), line!())
}



#[derive(Debug, Clone)]
pub(crate) struct RemoteBinding {
    pub bind_address: String,
    pub bound_port: u32,
    pub target_host: String,
    pub target_port: u16,
    pub connect_interface: Option<std::net::IpAddr>,
    pub connections: Arc<AtomicU64>,

    pub active: Arc<AtomicU64>,
}



pub(crate) fn lookup_remote<'a>(
    bindings: &'a [RemoteBinding],
    address: &str,
    port: u32,
) -> Option<&'a RemoteBinding> {
    let mut by_port = bindings.iter().filter(|b| b.bound_port == port);
    let first = audit::observe(
        by_port.next(),
        "connection",
        "lookup_remote",
        file!(),
        line!(),
    )?;
    if first.bind_address == address {
        return Some(first);
    }
    by_port.find(|b| b.bind_address == address).or(Some(first))
}


pub(crate) struct Shared {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    known_hosts: Arc<Mutex<KnownHosts>>,
    verdict: Mutex<Option<HostKeyVerdict>>,


    asking: AtomicBool,
    progress: Option<Progress>,
    pub(crate) remote: Mutex<Vec<RemoteBinding>>,


    pub(crate) sftp_version: std::sync::atomic::AtomicU32,


    agent: Mutex<Option<std::path::PathBuf>>,


    x11: Mutex<Option<crate::x11::X11Forward>>,

    banner: Mutex<Option<String>>,
    lost: watch::Sender<Option<String>>,
}


pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| {
        log::warn!("recovering poisoned SSH transport mutex");
        m.clear_poison();
        p.into_inner()
    })
}

impl Shared {
    fn mark_lost(&self, reason: String) {
        self.lost.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(reason);
                true
            } else {
                false
            }
        });
    }
}



pub struct ClientHandler {
    shared: Arc<Shared>,
}

impl Drop for ClientHandler {
    fn drop(&mut self) {


        self.shared.mark_lost("session ended".into());
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let key = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                PublicKey::new(cert.public_key().clone(), "")
            }
        };
        let s = &self.shared;
        let facts = HostKeyFacts::from_key(&s.host, s.port, &key);
        Progress::emit(
            &s.progress,
            ConnectEvent::HostKeyReceived {
                algorithm: facts.algorithm.clone(),
                bits: facts.bits,
                sha256: facts.sha256.clone(),
            },
        );
        let ca_trusted = match server_key {
            PublicKeyOrCertificate::Certificate(cert) => {
                lock(&s.known_hosts).check_certificate(&s.host, s.port, cert)
                    == HostKeyStatus::Known
            }
            _ => false,
        };
        let verdict = if ca_trusted {
            HostKeyVerdict::Trusted
        } else {
            match &s.policy {
                HostKeyPolicy::Ask(prompt) => {
                    let status = lock(&s.known_hosts).check(&s.host, s.port, &key);
                    match status {
                        HostKeyStatus::Unknown => {
                            let presented = format!("SHA256:{}", facts.sha256);
                            s.asking.store(true, Ordering::SeqCst);
                            let outcome = prompt
                                .challenges
                                .ask_host_key(prompt, facts, HostKeyQuestion::Unknown)
                                .await;
                            s.asking.store(false, Ordering::SeqCst);
                            let host = format!("{}:{}", s.host, s.port);
                            match outcome {
                                Outcome::Answered(HostKeyAnswer::AcceptAndSave) => {
                                    lock(&s.known_hosts).record_answered(&s.host, s.port, &key)
                                }
                                Outcome::Answered(HostKeyAnswer::AcceptOnce) => {
                                    HostKeyVerdict::AcceptedOnce
                                }

                                Outcome::Answered(HostKeyAnswer::Cancel)
                                | Outcome::Cancelled
                                | Outcome::Responded => HostKeyVerdict::Declined {
                                    host,
                                    presented,
                                    timed_out: false,
                                },
                                Outcome::TimedOut => HostKeyVerdict::Declined {
                                    host,
                                    presented,
                                    timed_out: true,
                                },
                            }
                        }

                        _ => lock(&s.known_hosts).verify(
                            &s.host,
                            s.port,
                            &key,
                            &HostKeyPolicy::Strict,
                        ),
                    }
                }
                policy => lock(&s.known_hosts).verify(&s.host, s.port, &key, policy),
            }
        };
        match &verdict {
            HostKeyVerdict::Trusted => Progress::emit(&s.progress, ConnectEvent::HostKeyTrusted),
            HostKeyVerdict::Learned => {
                Progress::emit(&s.progress, ConnectEvent::HostKeyAccepted { saved: true })
            }
            HostKeyVerdict::AcceptedOnce => {
                Progress::emit(&s.progress, ConnectEvent::HostKeyAccepted { saved: false })
            }
            _ => {}
        }
        let ok = verdict.accepted();
        *lock(&s.verdict) = Some(verdict);
        Ok(ok)
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {

        lock(&self.shared.banner)
            .get_or_insert_with(String::new)
            .push_str(banner);
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let fwd = lock(&self.shared.x11).clone();
        let Some(fwd) = fwd else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            if let Err(e) = audit::observe(
                crate::x11::serve(channel.into_stream(), fwd).await,
                "connection",
                "server_channel_open_x11",
                file!(),
                line!(),
            ) {
                log::warn!("X11 forwarding: {e}");
            }
        });
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let socket = lock(&self.shared.agent).clone();
        let Some(socket) = socket else {

            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        tokio::spawn(async move {
            match audit::observe(
                tokio::net::UnixStream::connect(&socket).await,
                "connection",
                "server_channel_open_agent_forward",
                file!(),
                line!(),
            ) {
                Ok(agent) => {
                    reply.accept().await;
                    pipe(agent, channel.into_stream()).await;
                }
                Err(e) => {
                    log::warn!("agent forwarding: {}: {e}", socket.display());
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let binding = lookup_remote(
            &lock(&self.shared.remote),
            connected_address,
            connected_port,
        )
        .cloned();
        let Some(b) = binding else {
            log::warn!(
                "server opened forwarded-tcpip for unknown {connected_address}:{connected_port}"
            );
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        tokio::spawn(async move {
            let connect = async {
                if let Some(source) = b.connect_interface {
                    direct_connect(&b.target_host, b.target_port, false, Some(source)).await
                } else {
                    TcpStream::connect((b.target_host.as_str(), b.target_port)).await
                }
            };
            match audit::observe(
                tokio::time::timeout(Duration::from_secs(10), connect).await,
                "connection",
                "server_channel_open_forwarded_tcpip",
                file!(),
                line!(),
            ) {
                Ok(Ok(tcp)) => {
                    reply.accept().await;
                    b.connections
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _open = crate::forward::ActiveConnection::new(&b.active);
                    pipe(tcp, channel.into_stream()).await;
                }
                Ok(Err(e)) => {
                    log::warn!(
                        "remote forward: connect to {}:{} failed: {e}",
                        b.target_host,
                        b.target_port
                    );
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
                Err(_) => {
                    log::warn!(
                        "remote forward: connect to {}:{} timed out",
                        b.target_host,
                        b.target_port
                    );
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> std::result::Result<(), Self::Error> {
        let text = match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                format!("server disconnected: {}", info.message)
            }
            DisconnectReason::Error(e) => e.to_string(),
        };
        self.shared.mark_lost(text);
        Ok(())
    }
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,


    pub exit_status: Option<u32>,
    pub exit_signal: Option<String>,
}

impl ExecOutput {
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn success(&self) -> bool {
        self.exit_status == Some(0)
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOptions {
    pub term: String,
    pub cols: u32,
    pub rows: u32,


    pub agent: Option<std::path::PathBuf>,

    pub x11: Option<crate::x11::X11Target>,
}

impl Default for PtyOptions {
    fn default() -> Self {
        Self {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            agent: None,
            x11: None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    Output(Vec<u8>),
    Exit(u32),
    Closed,
}


pub struct ShellReader {
    inner: ChannelReadHalf,
}

impl ShellReader {

    pub async fn next(&mut self) -> Option<ShellEvent> {
        loop {
            match audit::observe(
                self.inner.wait().await,
                "connection",
                "next",
                file!(),
                line!(),
            )? {
                ChannelMsg::Data { data } => return Some(ShellEvent::Output(data.to_vec())),
                ChannelMsg::ExtendedData { data, .. } => {
                    return Some(ShellEvent::Output(data.to_vec()));
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    return Some(ShellEvent::Exit(exit_status));
                }
                ChannelMsg::Close => return Some(ShellEvent::Closed),
                _ => continue,
            }
        }
    }
}


#[derive(Clone)]
pub struct ShellWriter {
    inner: Arc<ChannelWriteHalf<Msg>>,
}

impl fmt::Debug for ShellWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShellWriter")
    }
}

impl ShellWriter {
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        audit::observe(
            self.inner
                .data_bytes(bytes.to_vec())
                .await
                .map_err(|e| map_russh_error(e, None)),
            "connection",
            "send",
            file!(),
            line!(),
        )
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<()> {
        audit::observe(
            self.inner
                .window_change(cols, rows, 0, 0)
                .await
                .map_err(|e| map_russh_error(e, None)),
            "connection",
            "resize",
            file!(),
            line!(),
        )
    }

    pub async fn close(&self) -> Result<()> {
        audit::observe(
            self.inner
                .close()
                .await
                .map_err(|e| map_russh_error(e, None)),
            "connection",
            "close",
            file!(),
            line!(),
        )
    }
}


#[derive(Clone)]
pub struct SshSession {
    handle: Arc<Handle<ClientHandler>>,
    pub(crate) shared: Arc<Shared>,
    options: ConnectOptions,
    socket_peer: std::net::SocketAddr,
    accepted_password: Arc<Mutex<Option<zeroize::Zeroizing<String>>>>,
    _jump_session: Option<Arc<SshSession>>,
}

impl fmt::Debug for SshSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshSession")
            .field("host", &self.options.host)
            .field("port", &self.options.port)
            .field("user", &self.options.user)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl SshSession {




    pub fn login_password(&self) -> Option<zeroize::Zeroizing<String>> {
        lock(&self.accepted_password).clone()
    }

    pub fn socket_peer(&self) -> std::net::SocketAddr {
        self.socket_peer
    }


    pub async fn connect(
        mut options: ConnectOptions,
        credentials: &Credentials,
        known_hosts: Arc<Mutex<KnownHosts>>,
    ) -> Result<Self> {
        options.apply_ssh_config();
        let identity = match credentials {
            Credentials::None => crate::ssh_config::identity_credentials(&options.identity_files),
            _ => None,
        };
        let credentials = identity.as_ref().unwrap_or(credentials);
        let (lost, _) = watch::channel(None);
        let shared = Arc::new(Shared {
            host: options.host.clone(),
            port: options.port,
            policy: options.host_key_policy.clone(),
            known_hosts: known_hosts.clone(),
            verdict: Mutex::new(None),
            asking: AtomicBool::new(false),
            progress: options.progress.clone(),
            remote: Mutex::new(Vec::new()),
            sftp_version: std::sync::atomic::AtomicU32::new(0),
            agent: Mutex::new(None),
            x11: Mutex::new(None),
            banner: Mutex::new(None),
            lost,
        });
        let mut preferred: russh::Preferred = match &options.algorithms {
            Some(a) => audit::observe(
                audit::observe(
                    a.to_preferred().map_err(TransportError::Protocol),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                ),
                "connection",
                "connect",
                file!(),
                line!(),
            )?,
            None => Default::default(),
        };
        preferred.host_key_certificates = preferred.key.clone();
        let gex = match options.dh_gex_min_bits {
            Some(bits) if (2048..=8192).contains(&bits) => {
                let bits = bits as usize;
                audit::observe(
                    audit::observe(
                        client::GexParams::new(bits, bits.max(8192), 8192)
                            .map_err(|e| TransportError::Protocol(e.to_string())),
                        "connection",
                        "connect",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                )?
            }
            Some(bits) => {
                return audit::observe(
                    Err(TransportError::Protocol(format!(
                        "DH group-exchange minimum must be 2048-8192 bits, not {bits}"
                    ))),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                );
            }
            None => Default::default(),
        };
        let config = Arc::new(client::Config {
            preferred,
            gex,
            keepalive_interval: options.keepalive,
            keepalive_max: 3,
            inactivity_timeout: None,
            ..Default::default()
        });

        Progress::emit(
            &options.progress,
            ConnectEvent::Connecting {
                host: options.host.clone(),
                port: options.port,
            },
        );
        let (stream, socket_peer, jump_session): (Box<dyn SshIo>, _, _) = if let Some(jump) = &options.jump_host {
            let session = Box::pin(Self::connect((*jump.options).clone(), &jump.credentials, known_hosts.clone())).await?;
            let channel = tokio::time::timeout(options.timeout, session.handle.channel_open_direct_tcpip(
                &options.host, u32::from(options.port), "127.0.0.1", 0,
            )).await.map_err(|_| TransportError::Timeout("opening jump-host channel"))?
                .map_err(|e| session.map_err(e))?;
            let peer = session.socket_peer;
            (Box::new(channel.into_stream()), peer, Some(Arc::new(session)))
        } else {
            let proxy = options
                .proxy
                .as_ref()
                .filter(|p| !p.bypasses(&options.host));
            if let Some(p) = proxy {
                log::info!(
                    "connecting to {}:{} through {} proxy {}:{}",
                    options.host,
                    options.port,
                    p.kind.label(),
                    p.host,
                    p.port
                );
            }
            let tcp = audit::observe(
                audit::observe(
                    audit::observe(
                        audit::observe(
                            tokio::time::timeout(options.timeout, async {
                                match proxy {
                                    Some(p) => p.connect(&options.host, options.port).await,
                                    None => {
                                        direct_connect(
                                            &options.host,
                                            options.port,
                                            options.prefer_ipv6,
                                            options.bind_address,
                                        )
                                        .await
                                    }
                                }
                            })
                            .await
                            .map_err(|_| TransportError::Timeout("connecting")),
                            "connection",
                            "connect",
                            file!(),
                            line!(),
                        ),
                        "connection",
                        "connect",
                        file!(),
                        line!(),
                    )?
                    .map_err(|source| TransportError::Connect {
                        host: options.host.clone(),
                        port: options.port,
                        source,
                    }),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                ),
                "connection",
                "connect",
                file!(),
                line!(),
            )?;
            let socket_peer = audit::observe(
                audit::observe(
                    tcp.peer_addr().map_err(|source| TransportError::Connect {
                        host: options.host.clone(),
                        port: options.port,
                        source,
                    }),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                ),
                "connection",
                "connect",
                file!(),
                line!(),
            )?;
            let _ = tcp.set_nodelay(true);
            let stream: Box<dyn SshIo> = Box::new(tcp);
            (stream, socket_peer, None)
        };
        let stream: Box<dyn SshIo> = match &options.obfuscation {
            crate::obfuscation::Transport::None => stream,
            crate::obfuscation::Transport::Legacy(keyword) => {
                let stream = audit::observe(
                    audit::observe(
                        audit::observe(
                            audit::observe(
                                tokio::time::timeout(
                                    options.timeout,
                                    crate::obfuscation::client_stream(stream, keyword),
                                )
                                .await
                                .map_err(|_| {
                                    TransportError::Timeout("sending SSH obfuscation preamble")
                                }),
                                "connection",
                                "connect",
                                file!(),
                                line!(),
                            ),
                            "connection",
                            "connect",
                            file!(),
                            line!(),
                        )?
                        .map_err(|source| TransportError::Connect {
                            host: options.host.clone(),
                            port: options.port,
                            source,
                        }),
                        "connection",
                        "connect",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                )?;
                Box::new(stream)
            }
            crate::obfuscation::Transport::Obfs4 => {
                let stream = audit::observe(
                    tokio::time::timeout(
                        options.timeout,
                        crate::obfuscation::obfs4_client_stream(stream),
                    )
                    .await
                    .map_err(|_| {
                        TransportError::Timeout("sending SSH obfs4 preamble")
                    })
                    .and_then(|r| {
                        r.map_err(|source| TransportError::Connect {
                            host: options.host.clone(),
                            port: options.port,
                            source,
                        })
                    }),
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                )?;
                Box::new(stream)
            }
        };
        Progress::emit(&options.progress, ConnectEvent::Connected);
        let handler = ClientHandler { shared: shared.clone() };
        let handshake = client::connect_stream(config, stream, handler);
        let mut handle =
            match within_unless_asking(options.timeout, &shared.asking, handshake).await {
                None => {
                    return audit::observe(
                        Err(TransportError::Timeout("negotiating with the server")),
                        "connection",
                        "connect",
                        file!(),
                        line!(),
                    )
                }
                Some(Err(e)) => {
                    let verdict = lock(&shared.verdict).clone();
                    return audit::observe(
                        Err(map_russh_error(e, verdict.as_ref())),
                        "connection",
                        "connect",
                        file!(),
                        line!(),
                    );
                }
                Some(Ok(h)) => h,
            };

        let accepted_password = Arc::new(Mutex::new(None));
        let ctx = auth::AuthCtx {
            accepted_password: &accepted_password,
            prompt: options.auth_prompt.as_ref(),
            asking: &shared.asking,
            progress: &options.progress,
        };
        audit::observe(
            audit::observe(
                within_unless_asking(
                    options.timeout,
                    &shared.asking,
                    auth::authenticate(&mut handle, &options.user, credentials, &ctx),
                )
                .await
                .ok_or(TransportError::Timeout("authenticating")),
                "connection",
                "connect",
                file!(),
                line!(),
            )?,
            "connection",
            "connect",
            file!(),
            line!(),
        )?;
        Progress::emit(&options.progress, ConnectEvent::Authenticated);
        audit::info(
            "connection",
            "authenticated",
            || audit::json!({"host":options.host,"port":options.port,"username":options.user,"peer":socket_peer.to_string()}),
        );

        Ok(Self {
            handle: Arc::new(handle),
            shared,
            options,
            socket_peer,
            accepted_password,
            _jump_session: jump_session,
        })
    }

    pub fn options(&self) -> &ConnectOptions {
        &self.options
    }


    pub fn is_closed(&self) -> bool {
        self.handle.is_closed() || self.shared.lost.borrow().is_some()
    }



    pub fn auth_banner(&self) -> Option<String> {
        lock(&self.shared.banner).clone()
    }

    pub fn lost_reason(&self) -> Option<String> {
        if let Some(r) = self.shared.lost.borrow().clone() {
            return Some(r);
        }
        self.handle.is_closed().then(|| "session ended".to_string())
    }


    pub fn watch_lost(&self) -> watch::Receiver<Option<String>> {
        self.shared.lost.subscribe()
    }


    pub async fn wait_lost(&self) -> String {
        let mut rx = self.watch_lost();
        let seen = rx.wait_for(|r| r.is_some()).await.map(|r| r.clone());
        match audit::observe(seen, "connection", "wait_lost", file!(), line!()) {
            Ok(r) => r.unwrap_or_default(),
            Err(_) => "session ended".into(),
        }
    }

    pub(crate) fn handle(&self) -> &Handle<ClientHandler> {
        &self.handle
    }

    pub(crate) fn ensure_open(&self) -> Result<()> {
        match self.lost_reason() {
            Some(r) => audit::observe(
                Err(TransportError::ConnectionLost(r)),
                "connection",
                "ensure_open",
                file!(),
                line!(),
            ),
            None => Ok(()),
        }
    }

    pub(crate) fn map_err(&self, e: russh::Error) -> TransportError {
        if let Some(r) = self.lost_reason() {
            return TransportError::ConnectionLost(r);
        }
        map_russh_error(e, None)
    }

    pub(crate) async fn open_session_channel(&self) -> Result<Channel<Msg>> {
        audit::observe(
            self.ensure_open(),
            "connection",
            "open_session_channel",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.handle
                .channel_open_session()
                .await
                .map_err(|e| self.map_err(e)),
            "connection",
            "open_session_channel",
            file!(),
            line!(),
        )
    }


    pub async fn exec(&self, command: &str) -> Result<ExecOutput> {
        let mut ch = audit::observe(
            self.open_session_channel().await,
            "connection",
            "exec",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                ch.exec(true, command).await.map_err(|e| self.map_err(e)),
                "connection",
                "exec",
                file!(),
                line!(),
            ),
            "connection",
            "exec",
            file!(),
            line!(),
        )?;
        let mut out = ExecOutput::default();
        let mut closed = false;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => out.stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => out.exit_status = Some(exit_status),
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    out.exit_signal = Some(format!("{signal_name:?}"))
                }
                ChannelMsg::Failure => {
                    return audit::observe(
                        Err(TransportError::Channel(format!(
                            "server refused to run the command '{command}'"
                        ))),
                        "connection",
                        "exec",
                        file!(),
                        line!(),
                    );
                }
                ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
        if !closed && out.exit_status.is_none() {

            audit::observe(self.ensure_open(), "connection", "exec", file!(), line!())?;
        }
        Ok(out)
    }




    pub async fn exec_stdin(&self, command: &str, stdin: &[u8]) -> Result<ExecOutput> {
        let mut ch = audit::observe(
            self.open_session_channel().await,
            "connection",
            "exec_stdin",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                ch.exec(true, command).await.map_err(|e| self.map_err(e)),
                "connection",
                "exec_stdin",
                file!(),
                line!(),
            ),
            "connection",
            "exec_stdin",
            file!(),
            line!(),
        )?;
        ch.data(stdin).await.map_err(|e| self.map_err(e))?;
        ch.eof().await.map_err(|e| self.map_err(e))?;
        let mut out = ExecOutput::default();
        let mut closed = false;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => out.stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => out.exit_status = Some(exit_status),
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    out.exit_signal = Some(format!("{signal_name:?}"))
                }
                ChannelMsg::Failure => {
                    return audit::observe(
                        Err(TransportError::Channel(format!(
                            "server refused to run the command '{command}'"
                        ))),
                        "connection",
                        "exec_stdin",
                        file!(),
                        line!(),
                    );
                }
                ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
        if !closed && out.exit_status.is_none() {
            audit::observe(self.ensure_open(), "connection", "exec_stdin", file!(), line!())?;
        }
        Ok(out)
    }


    pub async fn open_shell(&self, pty: &PtyOptions) -> Result<(ShellReader, ShellWriter)> {
        let ch = audit::observe(
            self.open_session_channel().await,
            "connection",
            "open_shell",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                ch.request_pty(true, &pty.term, pty.cols, pty.rows, 0, 0, &[])
                    .await
                    .map_err(|e| self.map_err(e)),
                "connection",
                "open_shell",
                file!(),
                line!(),
            ),
            "connection",
            "open_shell",
            file!(),
            line!(),
        )?;
        if let Some(agent) = &pty.agent {
            *lock(&self.shared.agent) = Some(agent.clone());
            audit::observe(
                audit::observe(
                    ch.agent_forward(true).await.map_err(|e| self.map_err(e)),
                    "connection",
                    "open_shell",
                    file!(),
                    line!(),
                ),
                "connection",
                "open_shell",
                file!(),
                line!(),
            )?;
        }
        if let Some(target) = &pty.x11 {
            let fake = audit::observe(
                audit::observe(
                    crate::x11::fake_cookie()
                        .map_err(|e| TransportError::Protocol(format!("X11 cookie: {e}"))),
                    "connection",
                    "open_shell",
                    file!(),
                    line!(),
                ),
                "connection",
                "open_shell",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    ch.request_x11(
                        true,
                        false,
                        crate::x11::PROTOCOL,
                        crate::x11::hex(&fake),
                        crate::x11::screen(&target.display),
                    )
                    .await
                    .map_err(|e| self.map_err(e)),
                    "connection",
                    "open_shell",
                    file!(),
                    line!(),
                ),
                "connection",
                "open_shell",
                file!(),
                line!(),
            )?;
            *lock(&self.shared.x11) = Some(crate::x11::X11Forward {
                target: target.clone(),
                fake,
            });
        }
        audit::observe(
            audit::observe(
                ch.request_shell(true).await.map_err(|e| self.map_err(e)),
                "connection",
                "open_shell",
                file!(),
                line!(),
            ),
            "connection",
            "open_shell",
            file!(),
            line!(),
        )?;
        let (read, write) = ch.split();
        Ok((
            ShellReader { inner: read },
            ShellWriter {
                inner: Arc::new(write),
            },
        ))
    }


    pub async fn disconnect(&self) -> Result<()> {
        let r = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "closed by user", "en")
            .await;
        self.shared.mark_lost("closed by user".into());
        match audit::observe(r, "connection", "disconnect", file!(), line!()) {
            Ok(()) => Ok(()),

            Err(russh::Error::SendError) | Err(russh::Error::Disconnect) => Ok(()),
            Err(e) => audit::observe(
                Err(map_russh_error(e, None)),
                "connection",
                "disconnect",
                file!(),
                line!(),
            ),
        }
    }
}

trait SshIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SshIo for T {}





async fn within_unless_asking<F: std::future::Future>(
    timeout: Duration,
    asking: &AtomicBool,
    handshake: F,
) -> Option<F::Output> {
    tokio::pin!(handshake);
    let mut deadline = tokio::time::Instant::now() + timeout;
    loop {
        tokio::select! {
            r = &mut handshake => return Some(r),
            _ = tokio::time::sleep_until(deadline) => {
                if !asking.load(Ordering::SeqCst) {
                    return None;
                }
                deadline = tokio::time::Instant::now() + timeout;
            }
        }
    }
}

#[cfg(test)]
mod connect_tests {
    #[tokio::test]
    async fn direct_connect_orders_families_and_binds_the_source() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let src: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        let tcp = super::direct_connect("127.0.0.1", port, false, Some(src))
            .await
            .expect("connect");
        assert_eq!(tcp.local_addr().unwrap().ip(), src);
        let (_, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), src);

        let err = super::direct_connect("127.0.0.1", port, true, Some("::1".parse().unwrap()))
            .await
            .expect_err("no v6 address");
        assert!(
            err.to_string().contains("no address reachable from ::1"),
            "{err}"
        );

        super::direct_connect("127.0.0.1", port, true, None)
            .await
            .expect("v4 fallback");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_mutex_is_recovered_and_cleared() {
        let mutex = Arc::new(Mutex::new(1));
        let other = mutex.clone();
        let _ = std::thread::spawn(move || {
            let mut value = other.lock().unwrap();
            *value = 2;
            panic!("poison mutex");
        })
        .join();
        assert!(mutex.is_poisoned());
        assert_eq!(*lock(&mutex), 2);
        assert!(!mutex.is_poisoned());
    }

    fn binding(addr: &str, port: u32, target: &str) -> RemoteBinding {
        RemoteBinding {
            bind_address: addr.into(),
            bound_port: port,
            target_host: target.into(),
            target_port: 80,
            connect_interface: None,
            connections: Arc::new(AtomicU64::new(0)),
            active: Arc::new(AtomicU64::new(0)),
        }
    }

    #[test]
    fn remote_lookup_matches_port_then_address() {
        let b = vec![
            binding("0.0.0.0", 8080, "a"),
            binding("127.0.0.1", 8080, "b"),
            binding("127.0.0.1", 9090, "c"),
        ];
        assert_eq!(
            lookup_remote(&b, "127.0.0.1", 8080).map(|x| x.target_host.as_str()),
            Some("b")
        );
        assert_eq!(
            lookup_remote(&b, "0.0.0.0", 8080).map(|x| x.target_host.as_str()),
            Some("a")
        );

        assert_eq!(
            lookup_remote(&b, "::", 9090).map(|x| x.target_host.as_str()),
            Some("c")
        );
        assert!(lookup_remote(&b, "127.0.0.1", 7070).is_none());
    }

    #[test]
    fn options_from_profile_copy_the_endpoint() {
        let p = Profile {
            certificate: None,
            name: "n".into(),
            host: "h".into(),
            port: 2022,
            user: "u".into(),
            auth_method: vault_core::AuthMethod::Agent,
            secret_id: None,
            forwarding: vec![],
            terminal: Default::default(),
        };
        let o = ConnectOptions::from_profile(&p);
        assert_eq!((o.host.as_str(), o.port, o.user.as_str()), ("h", 2022, "u"));
        assert_eq!(o.host_key_policy, HostKeyPolicy::TrustOnFirstUse);
    }

    #[test]
    fn profile_connections_use_the_shared_canonical_endpoint() {
        let mut profile = Profile {
            certificate: None,
            name: "alias".into(),
            host: "127.0.0.01".into(),
            port: 22022,
            user: "vsshtest".into(),
            auth_method: vault_core::AuthMethod::Agent,
            secret_id: None,
            forwarding: vec![],
            terminal: Default::default(),
        };
        assert_eq!(ConnectOptions::from_profile(&profile).host, "127.0.0.1");
        profile.host = "[0:0:0:0:0:0:0:1]".into();
        assert_eq!(ConnectOptions::from_profile(&profile).host, "::1");
        profile.host = "EXAMPLE.COM.".into();
        assert_eq!(ConnectOptions::from_profile(&profile).host, "example.com");
    }

    #[test]
    fn exec_output_success_requires_status_zero() {
        let mut o = ExecOutput::default();
        assert!(!o.success());
        o.exit_status = Some(1);
        assert!(!o.success());
        o.exit_status = Some(0);
        assert!(o.success());
    }

    #[tokio::test]
    async fn connect_to_closed_port_is_a_connection_failure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let opts = ConnectOptions::new("127.0.0.1", port, "u");
        let err = SshSession::connect(
            opts,
            &Credentials::password("x"),
            Arc::new(Mutex::new(KnownHosts::in_memory())),
        )
        .await
        .expect_err("nothing listens there");
        assert!(err.is_connection_failure(), "{err:?}");
        assert!(!err.is_auth_rejected());
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn none_authentication_connects_to_a_server_that_accepts_it() {
        let port = crate::testing::spawn_server().await;
        let session = SshSession::connect(
            ConnectOptions {
                ssh_config: None,
                ..ConnectOptions::new("127.0.0.1", port, "no-password-user")
            },
            &crate::auth::Credentials::None,
            Arc::new(Mutex::new(KnownHosts::in_memory())),
        )
        .await
        .expect("server accepts SSH none authentication");
        session.disconnect().await.expect("close session");
    }

    #[tokio::test]
    async fn non_ssh_peer_is_a_protocol_or_connection_failure() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        let mut opts = ConnectOptions::new("127.0.0.1", port, "u");
        opts.timeout = Duration::from_secs(5);
        let err = SshSession::connect(
            opts,
            &Credentials::password("x"),
            Arc::new(Mutex::new(KnownHosts::in_memory())),
        )
        .await
        .expect_err("not ssh");
        assert!(err.is_connection_failure(), "{err:?}");
    }
}

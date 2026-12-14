










use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use russh::client::Msg;
use russh::ChannelStream;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use vault_core::{ForwardDirection, ForwardRule};

use crate::client::{lock, RemoteBinding, SshSession};
use crate::error::{Result, TransportError};
use crate::socks5;




#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostPort {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

fn valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}


pub fn parse_host_port(s: &str) -> Result<HostPort> {
    let bad = |why: &str| TransportError::InvalidRule(format!("target '{s}': {why}"));
    let s = s.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = audit::observe(
            rest.split_once("]:")
                .ok_or_else(|| bad("expected [address]:port")),
            "connection",
            "parse_host_port",
            file!(),
            line!(),
        )?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return audit::observe(
                Err(bad("bracketed host must be an IPv6 address")),
                "connection",
                "parse_host_port",
                file!(),
                line!(),
            );
        }
        (h, p)
    } else {
        let (h, p) = audit::observe(
            s.rsplit_once(':').ok_or_else(|| bad("expected host:port")),
            "connection",
            "parse_host_port",
            file!(),
            line!(),
        )?;
        if h.contains(':') {
            return audit::observe(
                Err(bad("IPv6 addresses must be written as [address]:port")),
                "connection",
                "parse_host_port",
                file!(),
                line!(),
            );
        }
        (h, p)
    };
    if !valid_host(host) {
        return audit::observe(
            Err(bad("invalid host name")),
            "connection",
            "parse_host_port",
            file!(),
            line!(),
        );
    }
    let port: u16 = audit::observe(
        audit::observe(
            port.parse()
                .map_err(|_| bad("port must be a number 1-65535")),
            "connection",
            "parse_host_port",
            file!(),
            line!(),
        ),
        "connection",
        "parse_host_port",
        file!(),
        line!(),
    )?;
    if port == 0 {
        return audit::observe(
            Err(bad("port must be 1-65535")),
            "connection",
            "parse_host_port",
            file!(),
            line!(),
        );
    }
    Ok(HostPort {
        host: host.to_string(),
        port,
    })
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidRule {
    pub direction: ForwardDirection,
    pub bind: HostPort,
    
    pub target: Option<HostPort>,
    
    pub comment: String,
    
    pub connect_interface: Option<std::net::IpAddr>,
}

impl fmt::Display for ValidRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.direction, &self.target) {
            (ForwardDirection::Local, Some(t)) => write!(f, "local {} -> {}", self.bind, t),
            (ForwardDirection::Remote, Some(t)) => write!(f, "remote {} -> {}", self.bind, t),
            _ => write!(f, "dynamic (SOCKS5) {}", self.bind),
        }
    }
}





pub fn validate_rule(rule: &ForwardRule) -> Result<ValidRule> {
    let addr = rule.bind_address.trim();
    let addr = addr
        .strip_prefix('[')
        .and_then(|a| a.strip_suffix(']'))
        .unwrap_or(addr);
    if !valid_host(addr) {
        return audit::observe(
            Err(TransportError::InvalidRule(format!(
                "bind address '{}' is not a host name or IP address",
                rule.bind_address
            ))),
            "connection",
            "validate_rule",
            file!(),
            line!(),
        );
    }
    if rule.bind_port == 0 && rule.direction != ForwardDirection::Remote {
        return audit::observe(
            Err(TransportError::InvalidRule(
                "bind port must be 1-65535 for local and dynamic forwards".into(),
            )),
            "connection",
            "validate_rule",
            file!(),
            line!(),
        );
    }
    let target = match (&rule.direction, &rule.target) {
        (ForwardDirection::Dynamic, None) => None,
        (ForwardDirection::Dynamic, Some(t)) if t.trim().is_empty() => None,
        (ForwardDirection::Dynamic, Some(_)) => {
            return audit::observe(
                Err(TransportError::InvalidRule(
                    "a dynamic (SOCKS5) forward has no fixed target".into(),
                )),
                "connection",
                "validate_rule",
                file!(),
                line!(),
            )
        }
        (_, None) => {
            return audit::observe(
                Err(TransportError::InvalidRule(
                    "local and remote forwards need a target host:port".into(),
                )),
                "connection",
                "validate_rule",
                file!(),
                line!(),
            )
        }
        (_, Some(t)) => Some(audit::observe(
            parse_host_port(t),
            "connection",
            "validate_rule",
            file!(),
            line!(),
        )?),
    };
    let connect_interface = match rule.connect_interface.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(value) if rule.direction == ForwardDirection::Remote => Some(audit::observe(
            audit::observe(
                value.parse::<std::net::IpAddr>().map_err(|_| {
                    TransportError::InvalidRule(format!(
                        "S2C connect interface '{value}' must be a local IP address"
                    ))
                }),
                "connection",
                "validate_rule",
                file!(),
                line!(),
            ),
            "connection",
            "validate_rule",
            file!(),
            line!(),
        )?),
        Some(_) => {
            return audit::observe(
                Err(TransportError::InvalidRule(
                    "connect interface only applies to S2C (remote) rules".into(),
                )),
                "connection",
                "validate_rule",
                file!(),
                line!(),
            );
        }
    };
    Ok(ValidRule {
        direction: rule.direction.clone(),
        bind: HostPort {
            host: addr.to_string(),
            port: rule.bind_port,
        },
        target,
        comment: rule.comment.clone(),
        connect_interface,
    })
}


pub fn validate_rules(rules: &[ForwardRule]) -> Result<Vec<ValidRule>> {
    let mut out: Vec<ValidRule> = Vec::with_capacity(rules.len());
    for (i, r) in rules.iter().enumerate() {
        let v = audit::observe(
            audit::observe(
                validate_rule(r)
                    .map_err(|e| TransportError::InvalidRule(format!("rule {}: {e}", i + 1))),
                "connection",
                "validate_rules",
                file!(),
                line!(),
            ),
            "connection",
            "validate_rules",
            file!(),
            line!(),
        )?;
        let remote = v.direction == ForwardDirection::Remote;
        let clash = out.iter().position(|o| {
            (o.direction == ForwardDirection::Remote) == remote
                && o.bind == v.bind
                && v.bind.port != 0
        });
        if let Some(j) = clash {
            return audit::observe(
                Err(TransportError::InvalidRule(format!(
                    "rule {} listens on {} like rule {}",
                    i + 1,
                    v.bind,
                    j + 1
                ))),
                "connection",
                "validate_rules",
                file!(),
                line!(),
            );
        }
        out.push(v);
    }
    Ok(out)
}




pub trait TunnelOpener: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    
    fn open_tunnel(
        &self,
        host: &str,
        port: u16,
        originator: SocketAddr,
    ) -> impl Future<Output = Result<Self::Stream>> + Send;

    
    fn watch_lost(&self) -> watch::Receiver<Option<String>>;
}

impl TunnelOpener for SshSession {
    type Stream = ChannelStream<Msg>;

    async fn open_tunnel(
        &self,
        host: &str,
        port: u16,
        originator: SocketAddr,
    ) -> Result<Self::Stream> {
        audit::observe(
            self.ensure_open(),
            "connection",
            "open_tunnel",
            file!(),
            line!(),
        )?;
        let ch = audit::observe(
            audit::observe(
                self.handle()
                    .channel_open_direct_tcpip(
                        host,
                        u32::from(port),
                        originator.ip().to_string(),
                        u32::from(originator.port()),
                    )
                    .await
                    .map_err(|e| self.map_err(e)),
                "connection",
                "open_tunnel",
                file!(),
                line!(),
            ),
            "connection",
            "open_tunnel",
            file!(),
            line!(),
        )?;
        Ok(ch.into_stream())
    }

    fn watch_lost(&self) -> watch::Receiver<Option<String>> {
        SshSession::watch_lost(self)
    }
}


pub(crate) async fn pipe<A, B>(mut a: A, mut b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(e) = audit::observe(
        tokio::io::copy_bidirectional(&mut a, &mut b).await,
        "connection",
        "pipe",
        file!(),
        line!(),
    ) {
        log::debug!("forwarded connection ended: {e}");
    }
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardStatus {
    Running,
    
    Stopped,
    
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}


pub struct ForwardHandle {
    kind: ForwardKind,
    description: String,
    local_addr: Option<SocketAddr>,
    remote_port: Option<u32>,
    stop: watch::Sender<bool>,
    status: watch::Receiver<ForwardStatus>,
    task: Option<JoinHandle<()>>,
    connections: Arc<AtomicU64>,
    active: Arc<AtomicU64>,
}


pub(crate) struct ActiveConnection(Arc<AtomicU64>);

impl ActiveConnection {
    pub(crate) fn new(counter: &Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter.clone())
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl fmt::Debug for ForwardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardHandle")
            .field("kind", &self.kind)
            .field("description", &self.description)
            .field("status", &self.status())
            .finish()
    }
}

impl ForwardHandle {
    pub fn kind(&self) -> ForwardKind {
        self.kind
    }
    pub fn description(&self) -> &str {
        &self.description
    }
    
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }
    
    pub fn remote_port(&self) -> Option<u32> {
        self.remote_port
    }
    pub fn status(&self) -> ForwardStatus {
        self.status.borrow().clone()
    }
    
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }
    
    pub fn active_connections(&self) -> u64 {
        self.active.load(Ordering::Relaxed)
    }

    
    pub async fn finished(&mut self) -> ForwardStatus {
        let seen = self
            .status
            .wait_for(|s| *s != ForwardStatus::Running)
            .await
            .map(|s| s.clone());
        match audit::observe(seen, "connection", "finished", file!(), line!()) {
            Ok(s) => s,
            Err(_) => self.status(),
        }
    }

    
    
    pub async fn stop(mut self) -> Result<()> {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        match self.status() {
            ForwardStatus::Failed(reason) => audit::observe(
                Err(TransportError::ConnectionLost(reason)),
                "connection",
                "stop",
                file!(),
                line!(),
            ),
            _ => Ok(()),
        }
    }
}

impl Drop for ForwardHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}


#[derive(Clone)]
enum Mode {
    Fixed(HostPort),
    Socks,
}

async fn wait_lost(rx: &mut watch::Receiver<Option<String>>) -> String {
    let seen = rx.wait_for(|r| r.is_some()).await.map(|r| r.clone());
    match audit::observe(seen, "connection", "wait_lost", file!(), line!()) {
        Ok(r) => r.unwrap_or_default(),
        Err(_) => "session ended".into(),
    }
}


async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

async fn serve_one<O: TunnelOpener>(
    opener: Arc<O>,
    mut tcp: TcpStream,
    peer: SocketAddr,
    mode: Mode,
) {
    match mode {
        Mode::Fixed(t) => match audit::observe(
            opener.open_tunnel(&t.host, t.port, peer).await,
            "connection",
            "serve_one",
            file!(),
            line!(),
        ) {
            Ok(stream) => pipe(tcp, stream).await,
            Err(e) => {
                log::warn!("forward to {t} for {peer}: {e}");
                let _ = tcp.shutdown().await;
            }
        },
        Mode::Socks => {
            let target = match audit::observe(
                socks5::handshake(&mut tcp).await,
                "connection",
                "serve_one",
                file!(),
                line!(),
            ) {
                Ok(t) => t,
                Err(e) => {
                    log::debug!("socks client {peer}: {e}");
                    return;
                }
            };
            match audit::observe(
                opener
                    .open_tunnel(&target.host_string(), target.port, peer)
                    .await,
                "connection",
                "serve_one",
                file!(),
                line!(),
            ) {
                Ok(stream) => {
                    let ok = socks5::encode_reply(socks5::Reply::Succeeded, tcp.local_addr().ok());
                    if tcp.write_all(&ok).await.is_ok() {
                        pipe(tcp, stream).await;
                    }
                }
                Err(e) => {
                    log::warn!(
                        "socks forward to {}:{} for {peer}: {e}",
                        target.host_string(),
                        target.port
                    );
                    let code = match e {
                        TransportError::Channel(_) => socks5::Reply::ConnectionRefused,
                        _ => socks5::Reply::GeneralFailure,
                    };
                    let _ = tcp.write_all(&socks5::encode_reply(code, None)).await;
                    let _ = tcp.shutdown().await;
                }
            }
        }
    }
}

async fn start_listener<O: TunnelOpener>(
    opener: O,
    bind: HostPort,
    mode: Mode,
) -> Result<ForwardHandle> {
    let mut lost = opener.watch_lost();
    if let Some(r) = lost.borrow().clone() {
        return audit::observe(
            Err(TransportError::ConnectionLost(r)),
            "connection",
            "start_listener",
            file!(),
            line!(),
        );
    }
    let listener = audit::observe(
        audit::observe(
            TcpListener::bind((bind.host.as_str(), bind.port))
                .await
                .map_err(|source| TransportError::Bind {
                    addr: bind.to_string(),
                    source,
                }),
            "connection",
            "start_listener",
            file!(),
            line!(),
        ),
        "connection",
        "start_listener",
        file!(),
        line!(),
    )?;
    let local = audit::observe(
        audit::observe(
            listener
                .local_addr()
                .map_err(|source| TransportError::Bind {
                    addr: bind.to_string(),
                    source,
                }),
            "connection",
            "start_listener",
            file!(),
            line!(),
        ),
        "connection",
        "start_listener",
        file!(),
        line!(),
    )?;
    let (kind, description) = match &mode {
        Mode::Fixed(t) => (ForwardKind::Local, format!("local {local} -> {t}")),
        Mode::Socks => (ForwardKind::Dynamic, format!("dynamic (SOCKS5) {local}")),
    };
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (status_tx, status_rx) = watch::channel(ForwardStatus::Running);
    let connections = Arc::new(AtomicU64::new(0));
    let counter = connections.clone();
    let active_count = Arc::new(AtomicU64::new(0));
    let active_counter = active_count.clone();
    let opener = Arc::new(opener);
    let desc = description.clone();

    let task = tokio::spawn(async move {
        let mut active = JoinSet::new();
        let end = loop {
            tokio::select! {
                _ = wait_stop(&mut stop_rx) => break ForwardStatus::Stopped,
                reason = wait_lost(&mut lost) => {
                    break ForwardStatus::Failed(format!("{desc}: SSH connection lost: {reason}"))
                }
                accepted = listener.accept() => match accepted {
                    Ok((tcp, peer)) => {
                        counter.fetch_add(1, Ordering::Relaxed);
                        let _ = tcp.set_nodelay(true);
                        let open = ActiveConnection::new(&active_counter);
                        let serve = serve_one(opener.clone(), tcp, peer, mode.clone());
                        active.spawn(async move {
                            let _open = open;
                            serve.await
                        });
                    }
                    Err(e) => break ForwardStatus::Failed(format!("{desc}: accept failed: {e}")),
                },
                Some(_) = active.join_next(), if !active.is_empty() => {}
            }
        };
        active.abort_all();
        drop(listener);
        let _ = status_tx.send(end);
    });

    Ok(ForwardHandle {
        kind,
        description,
        local_addr: Some(local),
        remote_port: None,
        stop: stop_tx,
        status: status_rx,
        task: Some(task),
        connections,
        active: active_count,
    })
}


pub async fn start_local<O: TunnelOpener>(
    opener: O,
    bind: HostPort,
    target: HostPort,
) -> Result<ForwardHandle> {
    start_listener(opener, bind, Mode::Fixed(target)).await
}


pub async fn start_dynamic<O: TunnelOpener>(opener: O, bind: HostPort) -> Result<ForwardHandle> {
    start_listener(opener, bind, Mode::Socks).await
}



pub async fn start_remote(
    session: &SshSession,
    bind: HostPort,
    target: HostPort,
) -> Result<ForwardHandle> {
    start_remote_from(session, bind, target, None).await
}



pub async fn start_remote_from(
    session: &SshSession,
    bind: HostPort,
    target: HostPort,
    connect_interface: Option<std::net::IpAddr>,
) -> Result<ForwardHandle> {
    audit::observe(
        session.ensure_open(),
        "connection",
        "start_remote_from",
        file!(),
        line!(),
    )?;
    let bound = audit::observe(
        audit::observe(
            session
                .handle()
                .tcpip_forward(bind.host.clone(), u32::from(bind.port))
                .await
                .map_err(|e| match e {
                    russh::Error::RequestDenied => TransportError::RemoteForwardRefused {
                        addr: bind.to_string(),
                    },
                    other => session.map_err(other),
                }),
            "connection",
            "start_remote_from",
            file!(),
            line!(),
        ),
        "connection",
        "start_remote_from",
        file!(),
        line!(),
    )?;
    
    let port = if bind.port == 0 {
        bound
    } else {
        u32::from(bind.port)
    };
    let connections = Arc::new(AtomicU64::new(0));
    let active = Arc::new(AtomicU64::new(0));
    lock(&session.shared.remote).push(RemoteBinding {
        bind_address: bind.host.clone(),
        bound_port: port,
        target_host: target.host.clone(),
        target_port: target.port,
        connect_interface,
        connections: connections.clone(),
        active: active.clone(),
    });

    let description = format!("remote {}:{port} -> {target}", bind.host);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (status_tx, status_rx) = watch::channel(ForwardStatus::Running);
    let mut lost = session.watch_lost();
    let sess = session.clone();
    let desc = description.clone();
    let host = bind.host.clone();

    let task = tokio::spawn(async move {
        let end = tokio::select! {
            _ = wait_stop(&mut stop_rx) => {
                if let Err(e) = sess.handle().cancel_tcpip_forward(host.clone(), port).await {
                    log::debug!("cancel remote forward {host}:{port}: {e}");
                }
                ForwardStatus::Stopped
            }
            reason = wait_lost(&mut lost) => {
                ForwardStatus::Failed(format!("{desc}: SSH connection lost: {reason}"))
            }
        };
        lock(&sess.shared.remote).retain(|b| !(b.bound_port == port && b.bind_address == host));
        let _ = status_tx.send(end);
    });

    Ok(ForwardHandle {
        kind: ForwardKind::Remote,
        description,
        local_addr: None,
        remote_port: Some(port),
        stop: stop_tx,
        status: status_rx,
        task: Some(task),
        connections,
        active,
    })
}


pub async fn start_rule(session: &SshSession, rule: &ValidRule) -> Result<ForwardHandle> {
    match (&rule.direction, &rule.target) {
        (ForwardDirection::Local, Some(t)) => {
            start_local(session.clone(), rule.bind.clone(), t.clone()).await
        }
        (ForwardDirection::Remote, Some(t)) => {
            start_remote_from(
                session,
                rule.bind.clone(),
                t.clone(),
                rule.connect_interface,
            )
            .await
        }
        (ForwardDirection::Dynamic, None) => {
            start_dynamic(session.clone(), rule.bind.clone()).await
        }
        _ => audit::observe(
            Err(TransportError::InvalidRule(format!(
                "inconsistent rule: {rule}"
            ))),
            "connection",
            "start_rule",
            file!(),
            line!(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::sync::Mutex as AsyncMutex;

    fn rule(dir: ForwardDirection, addr: &str, port: u16, target: Option<&str>) -> ForwardRule {
        ForwardRule {
            direction: dir,
            bind_address: addr.into(),
            bind_port: port,
            target: target.map(String::from),
            comment: String::new(),
            connect_interface: None,
        }
    }

    #[test]
    fn s2c_connect_interface_is_a_validated_source_ip() {
        let mut remote = rule(
            ForwardDirection::Remote,
            "127.0.0.1",
            9000,
            Some("127.0.0.1:80"),
        );
        remote.connect_interface = Some("127.0.0.2".into());
        assert_eq!(
            validate_rule(&remote)
                .expect("valid source address")
                .connect_interface,
            Some("127.0.0.2".parse().unwrap())
        );

        remote.connect_interface = Some("not-an-interface".into());
        assert!(validate_rule(&remote)
            .unwrap_err()
            .to_string()
            .contains("must be a local IP address"));

        let mut local = rule(
            ForwardDirection::Local,
            "127.0.0.1",
            9000,
            Some("127.0.0.1:80"),
        );
        local.connect_interface = Some("127.0.0.2".into());
        assert!(validate_rule(&local)
            .unwrap_err()
            .to_string()
            .contains("only applies to S2C"));
    }

    #[test]
    fn host_port_parsing() {
        assert_eq!(
            parse_host_port("db.internal:5432").expect("ok"),
            HostPort {
                host: "db.internal".into(),
                port: 5432
            }
        );
        assert_eq!(parse_host_port("[::1]:22").expect("ok").host, "::1");
        assert_eq!(
            parse_host_port("[::1]:22").expect("ok").to_string(),
            "[::1]:22"
        );
        for bad in [
            "nohost",
            "h:0",
            "h:70000",
            "h:x",
            "::1:22",
            "[nothex]:1",
            ":22",
            "bad host:1",
            "-x:1",
        ] {
            assert!(parse_host_port(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn local_rule_needs_target_and_port() {
        let ok = validate_rule(&rule(
            ForwardDirection::Local,
            "127.0.0.1",
            8080,
            Some("web:80"),
        ))
        .expect("valid");
        assert_eq!(
            ok.target,
            Some(HostPort {
                host: "web".into(),
                port: 80
            })
        );
        assert_eq!(ok.to_string(), "local 127.0.0.1:8080 -> web:80");
        assert!(validate_rule(&rule(ForwardDirection::Local, "127.0.0.1", 8080, None)).is_err());
        assert!(validate_rule(&rule(
            ForwardDirection::Local,
            "127.0.0.1",
            0,
            Some("web:80")
        ))
        .is_err());
        assert!(validate_rule(&rule(ForwardDirection::Local, "", 8080, Some("web:80"))).is_err());
        assert!(
            validate_rule(&rule(ForwardDirection::Local, "a b", 8080, Some("web:80"))).is_err()
        );
    }

    #[test]
    fn remote_rule_allows_server_chosen_port() {
        let v = validate_rule(&rule(
            ForwardDirection::Remote,
            "0.0.0.0",
            0,
            Some("localhost:3000"),
        ))
        .expect("valid");
        assert_eq!(v.bind.port, 0);
        assert!(validate_rule(&rule(ForwardDirection::Remote, "0.0.0.0", 0, None)).is_err());
    }

    #[test]
    fn dynamic_rule_has_no_target() {
        let v =
            validate_rule(&rule(ForwardDirection::Dynamic, "[::1]", 1080, None)).expect("valid");
        assert_eq!(v.bind.host, "::1");
        assert!(v.target.is_none());
        assert!(validate_rule(&rule(
            ForwardDirection::Dynamic,
            "localhost",
            1080,
            Some("")
        ))
        .expect("empty target is no target")
        .target
        .is_none());
        assert!(validate_rule(&rule(
            ForwardDirection::Dynamic,
            "localhost",
            1080,
            Some("x:1")
        ))
        .is_err());
        assert!(validate_rule(&rule(ForwardDirection::Dynamic, "localhost", 0, None)).is_err());
    }

    #[test]
    fn duplicate_binds_are_rejected_per_side() {
        let local = rule(ForwardDirection::Local, "127.0.0.1", 8080, Some("a:1"));
        let dynamic = rule(ForwardDirection::Dynamic, "127.0.0.1", 8080, None);
        let remote = rule(ForwardDirection::Remote, "127.0.0.1", 8080, Some("a:1"));
        
        assert_eq!(
            validate_rules(&[local.clone(), remote.clone()])
                .expect("ok")
                .len(),
            2
        );
        
        let e = validate_rules(&[local, dynamic]).expect_err("clash");
        assert!(e.to_string().contains("rule 2"), "{e}");
        assert!(validate_rules(&[remote.clone(), remote]).is_err());
        
        let r0 = rule(ForwardDirection::Remote, "0.0.0.0", 0, Some("a:1"));
        assert!(validate_rules(&[r0.clone(), r0]).is_ok());
    }

    
    
    #[derive(Clone)]
    struct FakeOpener {
        lost: Arc<watch::Sender<Option<String>>>,
        opened: Arc<AsyncMutex<Vec<(String, u16)>>>,
        refuse: bool,
    }

    impl FakeOpener {
        fn new(refuse: bool) -> Self {
            Self {
                lost: Arc::new(watch::channel(None).0),
                opened: Arc::new(AsyncMutex::new(Vec::new())),
                refuse,
            }
        }
        fn drop_connection(&self) {
            
            self.lost.send_replace(Some("peer reset".into()));
        }
    }

    impl TunnelOpener for FakeOpener {
        type Stream = DuplexStream;

        async fn open_tunnel(&self, host: &str, port: u16, _o: SocketAddr) -> Result<DuplexStream> {
            if let Some(r) = self.lost.borrow().clone() {
                return Err(TransportError::ConnectionLost(r));
            }
            if self.refuse {
                return Err(TransportError::Channel("refused".into()));
            }
            self.opened.lock().await.push((host.to_string(), port));
            let (a, mut b) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = b.read(&mut buf).await {
                    if n == 0 || b.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(a)
        }

        fn watch_lost(&self) -> watch::Receiver<Option<String>> {
            self.lost.subscribe()
        }
    }

    fn any_local() -> HostPort {
        HostPort {
            host: "127.0.0.1".into(),
            port: 0,
        }
    }

    async fn echo_through(addr: SocketAddr, msg: &[u8]) -> Vec<u8> {
        let mut c = TcpStream::connect(addr).await.expect("connect");
        c.write_all(msg).await.expect("write");
        let mut back = vec![0u8; msg.len()];
        c.read_exact(&mut back).await.expect("read");
        back
    }

    #[tokio::test]
    async fn active_connections_count_open_connections_only() {
        let opener = FakeOpener::new(false);
        let fwd = start_local(
            opener,
            any_local(),
            HostPort {
                host: "db".into(),
                port: 1,
            },
        )
        .await
        .expect("start");
        let addr = fwd.local_addr().expect("addr");
        assert_eq!(fwd.active_connections(), 0);
        let mut open = TcpStream::connect(addr).await.expect("connect");
        open.write_all(b"x").await.expect("write");
        let mut b = [0u8; 1];
        open.read_exact(&mut b).await.expect("echo");
        assert_eq!((fwd.connections(), fwd.active_connections()), (1, 1));
        drop(open);
        for _ in 0..100 {
            if fwd.active_connections() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!((fwd.connections(), fwd.active_connections()), (1, 0));
    }

    #[tokio::test]
    async fn local_forward_carries_data_and_stops() {
        let opener = FakeOpener::new(false);
        let target = HostPort {
            host: "db".into(),
            port: 5432,
        };
        let fwd = start_local(opener.clone(), any_local(), target)
            .await
            .expect("start");
        let addr = fwd.local_addr().expect("addr");
        assert_eq!(echo_through(addr, b"hello").await, b"hello");
        assert_eq!(
            opener.opened.lock().await.as_slice(),
            &[("db".to_string(), 5432)]
        );
        assert_eq!(fwd.connections(), 1);
        assert_eq!(fwd.status(), ForwardStatus::Running);
        fwd.stop().await.expect("clean stop");
        
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn local_forward_reports_connection_loss() {
        let opener = FakeOpener::new(false);
        let mut fwd = start_local(
            opener.clone(),
            any_local(),
            HostPort {
                host: "x".into(),
                port: 1,
            },
        )
        .await
        .expect("start");
        opener.drop_connection();
        match fwd.finished().await {
            ForwardStatus::Failed(why) => assert!(why.contains("peer reset"), "{why}"),
            other => panic!("expected failure, got {other:?}"),
        }
        assert!(matches!(
            fwd.stop().await,
            Err(TransportError::ConnectionLost(_))
        ));
    }

    #[tokio::test]
    async fn forward_cannot_start_on_a_dead_connection() {
        let opener = FakeOpener::new(false);
        opener.drop_connection();
        let e = start_dynamic(opener, any_local()).await.expect_err("dead");
        assert!(matches!(e, TransportError::ConnectionLost(_)));
    }

    #[tokio::test]
    async fn bind_failure_is_typed() {
        let taken = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = taken.local_addr().expect("addr").port();
        let e = start_local(
            FakeOpener::new(false),
            HostPort {
                host: "127.0.0.1".into(),
                port,
            },
            HostPort {
                host: "x".into(),
                port: 1,
            },
        )
        .await
        .expect_err("port in use");
        assert!(matches!(e, TransportError::Bind { .. }));
    }

    #[tokio::test]
    async fn dynamic_forward_speaks_socks5() {
        let opener = FakeOpener::new(false);
        let fwd = start_dynamic(opener.clone(), any_local())
            .await
            .expect("start");
        let mut c = TcpStream::connect(fwd.local_addr().expect("addr"))
            .await
            .expect("connect");
        c.write_all(&[5, 1, 0]).await.expect("w");
        let mut sel = [0u8; 2];
        c.read_exact(&mut sel).await.expect("r");
        assert_eq!(sel, [5, 0]);
        let mut req = vec![5, 1, 0, 3, 7];
        req.extend_from_slice(b"example");
        req.extend_from_slice(&80u16.to_be_bytes());
        c.write_all(&req).await.expect("w");
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.expect("r");
        assert_eq!(rep[1], 0, "succeeded");
        c.write_all(b"ping").await.expect("w");
        let mut back = [0u8; 4];
        c.read_exact(&mut back).await.expect("r");
        assert_eq!(&back, b"ping");
        assert_eq!(
            opener.opened.lock().await.as_slice(),
            &[("example".to_string(), 80)]
        );
        fwd.stop().await.expect("stop");
    }

    #[tokio::test]
    async fn dynamic_forward_reports_refused_target_to_client() {
        let fwd = start_dynamic(FakeOpener::new(true), any_local())
            .await
            .expect("start");
        let mut c = TcpStream::connect(fwd.local_addr().expect("addr"))
            .await
            .expect("connect");
        c.write_all(&[5, 1, 0]).await.expect("w");
        let mut sel = [0u8; 2];
        c.read_exact(&mut sel).await.expect("r");
        c.write_all(&[5, 1, 0, 1, 10, 0, 0, 1, 0, 80])
            .await
            .expect("w");
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.expect("r");
        assert_eq!(rep[1], socks5::Reply::ConnectionRefused as u8);
        
        assert_eq!(fwd.status(), ForwardStatus::Running);
        fwd.stop().await.expect("stop");
    }
}

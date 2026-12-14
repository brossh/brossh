



use std::io;
use std::net::IpAddr;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Socks4,
    Socks5,
    HttpConnect,
}

impl ProxyKind {
    pub const ALL: [ProxyKind; 3] = [ProxyKind::Socks4, ProxyKind::Socks5, ProxyKind::HttpConnect];

    pub fn label(self) -> &'static str {
        match self {
            ProxyKind::Socks4 => "SOCKS4",
            ProxyKind::Socks5 => "SOCKS5",
            ProxyKind::HttpConnect => "HTTP CONNECT",
        }
    }
}


#[derive(Clone)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    
    pub username: String,
    
    pub password: Zeroizing<String>,
    
    
    pub resolve_locally: bool,
    
    
    pub bypass: String,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("resolve_locally", &self.resolve_locally)
            .field("bypass", &self.bypass)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    
    pub fn bypasses(&self, host: &str) -> bool {
        bypass_entries(&self.bypass).any(|entry| matches_entry(entry, host))
    }

    
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let target = if self.resolve_locally {
            let addr = audit::observe(
                audit::observe(
                    tokio::net::lookup_host((host, port)).await,
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                )?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("{host}: no address"))
                }),
                "connection",
                "connect",
                file!(),
                line!(),
            )?;
            addr.ip().to_string()
        } else {
            host.to_string()
        };
        let proxy = (self.host.as_str(), self.port);
        let socks = |e: tokio_socks::Error| {
            io::Error::other(format!("proxy {}:{}: {e}", self.host, self.port))
        };
        match self.kind {
            ProxyKind::Socks4 => {
                let stream = if self.username.is_empty() {
                    tokio_socks::tcp::Socks4Stream::connect(proxy, (target.as_str(), port)).await
                } else {
                    tokio_socks::tcp::Socks4Stream::connect_with_userid(
                        proxy,
                        (target.as_str(), port),
                        &self.username,
                    )
                    .await
                };
                Ok(audit::observe(
                    audit::observe(
                        stream.map_err(socks),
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
                .into_inner())
            }
            ProxyKind::Socks5 => {
                let stream = if self.username.is_empty() {
                    tokio_socks::tcp::Socks5Stream::connect(proxy, (target.as_str(), port)).await
                } else {
                    tokio_socks::tcp::Socks5Stream::connect_with_password(
                        proxy,
                        (target.as_str(), port),
                        &self.username,
                        &self.password,
                    )
                    .await
                };
                Ok(audit::observe(
                    audit::observe(
                        stream.map_err(socks),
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
                .into_inner())
            }
            ProxyKind::HttpConnect => {
                let mut tcp = audit::observe(
                    TcpStream::connect(proxy).await,
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    http_connect(&mut tcp, &target, port, &self.username, &self.password).await,
                    "connection",
                    "connect",
                    file!(),
                    line!(),
                )?;
                Ok(tcp)
            }
        }
    }
}


pub fn bypass_entries(list: &str) -> impl Iterator<Item = &str> {
    list.split([';', '\n'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
}



pub fn validate_bypass(list: &str) -> Result<(), String> {
    for entry in bypass_entries(list) {
        let ok = if let Some((net, bits)) = entry.split_once('/') {
            match (net.parse::<IpAddr>(), bits.parse::<u8>()) {
                (Ok(IpAddr::V4(_)), Ok(b)) => b <= 32,
                (Ok(IpAddr::V6(_)), Ok(b)) => b <= 128,
                _ => false,
            }
        } else {
            let name = entry.strip_prefix("*.").unwrap_or(entry);
            entry.parse::<IpAddr>().is_ok()
                || (!name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        };
        if !ok {
            return audit::observe(
                Err(format!("'{entry}' is not an address, range or domain")),
                "connection",
                "validate_bypass",
                file!(),
                line!(),
            );
        }
    }
    Ok(())
}

fn matches_entry(entry: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let entry = entry.to_ascii_lowercase();
    if let Some((net, bits)) = entry.split_once('/') {
        let (Ok(net), Ok(bits), Ok(ip)) = (
            net.parse::<IpAddr>(),
            bits.parse::<u32>(),
            host.parse::<IpAddr>(),
        ) else {
            return false;
        };
        return match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) if bits <= 32 => {
                let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) if bits <= 128 => {
                let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        };
    }
    if let Some(suffix) = entry.strip_prefix("*.") {
        return host.ends_with(&format!(".{suffix}"));
    }
    match (entry.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        (Ok(e), Ok(h)) => e == h,
        _ => entry == host,
    }
}


async fn http_connect(
    tcp: &mut TcpStream,
    host: &str,
    port: u16,
    user: &str,
    password: &str,
) -> io::Result<()> {
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut request = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if !user.is_empty() {
        let token = Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}")),
        );
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            token.as_str()
        ));
    }
    request.push_str("\r\n");
    audit::observe(
        tcp.write_all(request.as_bytes()).await,
        "connection",
        "http_connect",
        file!(),
        line!(),
    )?;
    
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return audit::observe(
                Err(io::Error::other("proxy reply headers are too long")),
                "connection",
                "http_connect",
                file!(),
                line!(),
            );
        }
        let b = audit::observe(
            audit::observe(
                tcp.read_u8().await.map_err(|e| {
                    io::Error::new(e.kind(), format!("proxy closed the connection: {e}"))
                }),
                "connection",
                "http_connect",
                file!(),
                line!(),
            ),
            "connection",
            "http_connect",
            file!(),
            line!(),
        )?;
        head.push(b);
    }
    let status = String::from_utf8_lossy(&head);
    let line = status.lines().next().unwrap_or_default();
    let code = line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        Some(200..=299) => Ok(()),
        Some(407) => audit::observe(
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("proxy requires authentication: {line}"),
            )),
            "connection",
            "http_connect",
            file!(),
            line!(),
        ),
        _ => audit::observe(
            Err(io::Error::other(format!("proxy refused CONNECT: {line}"))),
            "connection",
            "http_connect",
            file!(),
            line!(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn proxy(kind: ProxyKind, port: u16) -> Proxy {
        Proxy {
            kind,
            host: "127.0.0.1".into(),
            port,
            username: String::new(),
            password: Zeroizing::new(String::new()),
            resolve_locally: false,
            bypass: String::new(),
        }
    }

    #[test]
    fn bypass_list_matches_reference_examples() {
        let mut p = proxy(ProxyKind::Socks5, 1080);
        p.bypass = "127.0.0.1; 192.168.0.0/16; *.domain; entity.domain; fd00::/8".into();
        assert!(validate_bypass(&p.bypass).is_ok());
        for host in [
            "127.0.0.1",
            "192.168.4.2",
            "a.domain",
            "x.y.DOMAIN",
            "entity.domain",
            "fd12::1",
        ] {
            assert!(p.bypasses(host), "{host}");
        }
        for host in ["127.0.0.2", "192.169.0.1", "domain", "other.org", "fe80::1"] {
            assert!(!p.bypasses(host), "{host}");
        }
        assert!(validate_bypass("10.0.0.0/33").is_err());
        assert!(validate_bypass("bad host").is_err());
        assert!(validate_bypass(" ; ;").is_ok());
    }

    
    
    async fn http_proxy(reply: &'static str) -> (u16, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.expect("read"));
            }
            s.write_all(reply.as_bytes()).await.expect("reply");
            let mut buf = [0u8; 4];
            if s.read_exact(&mut buf).await.is_ok() {
                s.write_all(&buf).await.expect("echo");
            }
            String::from_utf8(head).expect("utf8")
        });
        (port, task)
    }

    #[tokio::test]
    async fn http_connect_tunnels_and_authenticates() {
        let (port, task) =
            http_proxy("HTTP/1.1 200 Connection established\r\nVia: test\r\n\r\n").await;
        let mut p = proxy(ProxyKind::HttpConnect, port);
        p.username = "alice".into();
        p.password = Zeroizing::new("s3cret".into());
        let mut tcp = p.connect("ssh.example", 2222).await.expect("tunnel");
        tcp.write_all(b"SSH-").await.expect("write");
        let mut buf = [0u8; 4];
        tcp.read_exact(&mut buf).await.expect("echo");
        assert_eq!(&buf, b"SSH-");
        let head = task.await.expect("proxy");
        assert!(
            head.starts_with("CONNECT ssh.example:2222 HTTP/1.1\r\n"),
            "{head}"
        );
        let token = base64::engine::general_purpose::STANDARD.encode("alice:s3cret");
        assert!(head.contains(&format!("Proxy-Authorization: Basic {token}\r\n")));
        assert!(!format!("{p:?}").contains("s3cret"));
    }

    #[tokio::test]
    async fn http_connect_refusal_is_an_error() {
        let (port, _task) = http_proxy("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").await;
        let e = proxy(ProxyKind::HttpConnect, port)
            .connect("h", 22)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("407"));
    }

    #[tokio::test]
    async fn socks5_reaches_the_target_through_the_proxy() {
        
        let target = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target_port = target.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.expect("accept");
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.expect("read");
            s.write_all(&buf).await.expect("echo");
        });
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut greet = [0u8; 2];
            s.read_exact(&mut greet).await.expect("greet");
            let mut methods = vec![0u8; greet[1] as usize];
            s.read_exact(&mut methods).await.expect("methods");
            s.write_all(&[5, 0]).await.expect("choose");
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.expect("req");
            assert_eq!(req[3], 3, "domain address type: the proxy resolves");
            let len = s.read_u8().await.expect("len") as usize;
            let mut name = vec![0u8; len];
            s.read_exact(&mut name).await.expect("name");
            let dport = s.read_u16().await.expect("port");
            let mut up = TcpStream::connect(("127.0.0.1", dport))
                .await
                .expect("upstream");
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .expect("ok");
            tokio::io::copy_bidirectional(&mut s, &mut up).await.ok();
            String::from_utf8(name).expect("utf8")
        });
        let mut tcp = proxy(ProxyKind::Socks5, port)
            .connect("localhost", target_port)
            .await
            .expect("socks5");
        tcp.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        tcp.read_exact(&mut buf).await.expect("echo");
        assert_eq!(&buf, b"ping");
        drop(tcp);
        assert_eq!(server.await.expect("server"), "localhost");
    }
}

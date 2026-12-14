





use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
pub const CMD_CONNECT: u8 = 0x01;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetHost {
    Ip(std::net::IpAddr),
    Domain(String),
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: TargetHost,
    pub port: u16,
}

impl Target {
    pub fn host_string(&self) -> String {
        match &self.host {
            TargetHost::Ip(ip) => ip.to_string(),
            TargetHost::Domain(d) => d.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Socks5Error {
    #[error("not a SOCKS5 client (version byte {0:#04x})")]
    BadVersion(u8),
    #[error("client offers no acceptable authentication method")]
    NoAcceptableMethod,
    #[error("unsupported command {0:#04x}")]
    UnsupportedCommand(u8),
    #[error("unsupported address type {0:#04x}")]
    UnsupportedAddressType(u8),
    #[error("malformed request: {0}")]
    Malformed(&'static str),
    #[error("i/o during handshake: {0}")]
    Io(String),
}

impl Socks5Error {
    
    pub fn reply(&self) -> Option<Reply> {
        match self {
            Socks5Error::UnsupportedCommand(_) => Some(Reply::CommandNotSupported),
            Socks5Error::UnsupportedAddressType(_) => Some(Reply::AddressTypeNotSupported),
            Socks5Error::Malformed(_) => Some(Reply::GeneralFailure),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed<T> {
    
    Incomplete,
    
    Done(T, usize),
}


pub fn parse_greeting(buf: &[u8]) -> Result<Parsed<Vec<u8>>, Socks5Error> {
    let Some(&ver) = buf.first() else {
        return Ok(Parsed::Incomplete);
    };
    if ver != VERSION {
        return audit::observe(
            Err(Socks5Error::BadVersion(ver)),
            "connection",
            "parse_greeting",
            file!(),
            line!(),
        );
    }
    let Some(&n) = buf.get(1) else {
        return Ok(Parsed::Incomplete);
    };
    let n = n as usize;
    if n == 0 {
        return audit::observe(
            Err(Socks5Error::Malformed("greeting lists no methods")),
            "connection",
            "parse_greeting",
            file!(),
            line!(),
        );
    }
    if buf.len() < 2 + n {
        return Ok(Parsed::Incomplete);
    }
    Ok(Parsed::Done(buf[2..2 + n].to_vec(), 2 + n))
}


pub fn select_method(methods: &[u8]) -> Result<u8, Socks5Error> {
    if methods.contains(&METHOD_NO_AUTH) {
        Ok(METHOD_NO_AUTH)
    } else {
        audit::observe(
            Err(Socks5Error::NoAcceptableMethod),
            "connection",
            "select_method",
            file!(),
            line!(),
        )
    }
}


pub fn parse_request(buf: &[u8]) -> Result<Parsed<Target>, Socks5Error> {
    if buf.len() < 4 {
        if let Some(&v) = buf.first() {
            if v != VERSION {
                return audit::observe(
                    Err(Socks5Error::BadVersion(v)),
                    "connection",
                    "parse_request",
                    file!(),
                    line!(),
                );
            }
        }
        return Ok(Parsed::Incomplete);
    }
    if buf[0] != VERSION {
        return audit::observe(
            Err(Socks5Error::BadVersion(buf[0])),
            "connection",
            "parse_request",
            file!(),
            line!(),
        );
    }
    let cmd = buf[1];
    let atyp = buf[3];
    let (host, addr_end) = match atyp {
        ATYP_IPV4 => {
            if buf.len() < 4 + 4 {
                return Ok(Parsed::Incomplete);
            }
            let o: [u8; 4] = [buf[4], buf[5], buf[6], buf[7]];
            (TargetHost::Ip(Ipv4Addr::from(o).into()), 8)
        }
        ATYP_IPV6 => {
            if buf.len() < 4 + 16 {
                return Ok(Parsed::Incomplete);
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[4..20]);
            (TargetHost::Ip(Ipv6Addr::from(o).into()), 20)
        }
        ATYP_DOMAIN => {
            let Some(&len) = buf.get(4) else {
                return Ok(Parsed::Incomplete);
            };
            let len = len as usize;
            if len == 0 {
                return audit::observe(
                    Err(Socks5Error::Malformed("empty domain name")),
                    "connection",
                    "parse_request",
                    file!(),
                    line!(),
                );
            }
            if buf.len() < 5 + len {
                return Ok(Parsed::Incomplete);
            }
            let name = audit::observe(
                audit::observe(
                    std::str::from_utf8(&buf[5..5 + len])
                        .map_err(|_| Socks5Error::Malformed("domain name is not UTF-8")),
                    "connection",
                    "parse_request",
                    file!(),
                    line!(),
                ),
                "connection",
                "parse_request",
                file!(),
                line!(),
            )?;
            (TargetHost::Domain(name.to_string()), 5 + len)
        }
        other => {
            return audit::observe(
                Err(Socks5Error::UnsupportedAddressType(other)),
                "connection",
                "parse_request",
                file!(),
                line!(),
            )
        }
    };
    if buf.len() < addr_end + 2 {
        return Ok(Parsed::Incomplete);
    }
    
    
    if cmd != CMD_CONNECT {
        return audit::observe(
            Err(Socks5Error::UnsupportedCommand(cmd)),
            "connection",
            "parse_request",
            file!(),
            line!(),
        );
    }
    let port = u16::from_be_bytes([buf[addr_end], buf[addr_end + 1]]);
    if port == 0 {
        return audit::observe(
            Err(Socks5Error::Malformed("destination port 0")),
            "connection",
            "parse_request",
            file!(),
            line!(),
        );
    }
    Ok(Parsed::Done(Target { host, port }, addr_end + 2))
}


pub fn encode_reply(code: Reply, bound: Option<SocketAddr>) -> Vec<u8> {
    let mut out = vec![VERSION, code as u8, 0x00];
    match bound {
        Some(SocketAddr::V6(a)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Some(SocketAddr::V4(a)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        None => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    out
}

const MAX_HANDSHAKE: usize = 2 + 255 + 4 + 1 + 255 + 2;

async fn read_until<S, T>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    parse: impl Fn(&[u8]) -> Result<Parsed<T>, Socks5Error>,
) -> Result<T, Socks5Error>
where
    S: AsyncRead + Unpin,
{
    loop {
        if let Parsed::Done(v, used) =
            audit::observe(parse(buf), "connection", "read_until", file!(), line!())?
        {
            buf.drain(..used);
            return Ok(v);
        }
        if buf.len() > MAX_HANDSHAKE {
            return audit::observe(
                Err(Socks5Error::Malformed("handshake too long")),
                "connection",
                "read_until",
                file!(),
                line!(),
            );
        }
        let mut chunk = [0u8; 512];
        let n = audit::observe(
            audit::observe(
                stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| Socks5Error::Io(e.to_string())),
                "connection",
                "read_until",
                file!(),
                line!(),
            ),
            "connection",
            "read_until",
            file!(),
            line!(),
        )?;
        if n == 0 {
            return audit::observe(
                Err(Socks5Error::Io("client closed during handshake".into())),
                "connection",
                "read_until",
                file!(),
                line!(),
            );
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}




pub async fn handshake<S>(stream: &mut S) -> Result<Target, Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let methods = audit::observe(
        read_until(stream, &mut buf, parse_greeting).await,
        "connection",
        "handshake",
        file!(),
        line!(),
    )?;
    let io = |e: std::io::Error| Socks5Error::Io(e.to_string());
    match audit::observe(
        select_method(&methods),
        "connection",
        "handshake",
        file!(),
        line!(),
    ) {
        Ok(m) => audit::observe(
            audit::observe(
                stream.write_all(&[VERSION, m]).await.map_err(io),
                "connection",
                "handshake",
                file!(),
                line!(),
            ),
            "connection",
            "handshake",
            file!(),
            line!(),
        )?,
        Err(e) => {
            let _ = stream.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await;
            return audit::observe(Err(e), "connection", "handshake", file!(), line!());
        }
    }
    match audit::observe(
        read_until(stream, &mut buf, parse_request).await,
        "connection",
        "handshake",
        file!(),
        line!(),
    ) {
        Ok(t) => Ok(t),
        Err(e) => {
            if let Some(code) = e.reply() {
                let _ = stream.write_all(&encode_reply(code, None)).await;
            }
            audit::observe(Err(e), "connection", "handshake", file!(), line!())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_incomplete_then_done() {
        assert_eq!(parse_greeting(&[]), Ok(Parsed::Incomplete));
        assert_eq!(parse_greeting(&[5]), Ok(Parsed::Incomplete));
        assert_eq!(parse_greeting(&[5, 2, 0]), Ok(Parsed::Incomplete));
        assert_eq!(
            parse_greeting(&[5, 2, 0, 2, 9]),
            Ok(Parsed::Done(vec![0, 2], 4))
        );
    }

    #[test]
    fn greeting_rejects_socks4_and_empty_list() {
        assert_eq!(parse_greeting(&[4, 1, 0]), Err(Socks5Error::BadVersion(4)));
        assert!(matches!(
            parse_greeting(&[5, 0]),
            Err(Socks5Error::Malformed(_))
        ));
    }

    #[test]
    fn method_selection_requires_no_auth() {
        assert_eq!(select_method(&[2, 0]), Ok(METHOD_NO_AUTH));
        assert_eq!(select_method(&[2]), Err(Socks5Error::NoAcceptableMethod));
    }

    #[test]
    fn request_ipv4() {
        let req = [5, 1, 0, 1, 10, 0, 0, 7, 0x1f, 0x90];
        let want = Target {
            host: TargetHost::Ip("10.0.0.7".parse().expect("ip")),
            port: 8080,
        };
        assert_eq!(parse_request(&req), Ok(Parsed::Done(want, 10)));
        for cut in 0..req.len() {
            assert_eq!(
                parse_request(&req[..cut]),
                Ok(Parsed::Incomplete),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn request_ipv6() {
        let mut req = vec![5, 1, 0, 4];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&22u16.to_be_bytes());
        match parse_request(&req) {
            Ok(Parsed::Done(t, 22)) => {
                assert_eq!(t.host_string(), "::1");
                assert_eq!(t.port, 22);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn request_domain_and_trailing_bytes_are_left() {
        let mut req = vec![5, 1, 0, 3, 11];
        req.extend_from_slice(b"example.org");
        req.extend_from_slice(&443u16.to_be_bytes());
        req.extend_from_slice(b"GET");
        match parse_request(&req) {
            Ok(Parsed::Done(t, used)) => {
                assert_eq!(t.host, TargetHost::Domain("example.org".into()));
                assert_eq!(t.port, 443);
                assert_eq!(&req[used..], b"GET");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn request_errors() {
        assert_eq!(
            parse_request(&[5, 2, 0, 1, 1, 2, 3, 4, 0, 80]),
            Err(Socks5Error::UnsupportedCommand(2))
        );
        assert_eq!(
            parse_request(&[5, 1, 0, 9, 0, 0]),
            Err(Socks5Error::UnsupportedAddressType(9))
        );
        assert!(matches!(
            parse_request(&[5, 1, 0, 3, 0, 0, 80]),
            Err(Socks5Error::Malformed(_))
        ));
        assert!(matches!(
            parse_request(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 0]),
            Err(Socks5Error::Malformed(_))
        ));
        assert_eq!(parse_request(&[4, 1]), Err(Socks5Error::BadVersion(4)));
        assert_eq!(
            Socks5Error::UnsupportedCommand(3).reply(),
            Some(Reply::CommandNotSupported)
        );
        assert_eq!(Socks5Error::NoAcceptableMethod.reply(), None);
    }

    #[test]
    fn reply_encoding() {
        assert_eq!(
            encode_reply(
                Reply::Succeeded,
                Some("127.0.0.1:1080".parse().expect("addr"))
            ),
            vec![5, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38]
        );
        assert_eq!(
            encode_reply(Reply::ConnectionRefused, None),
            vec![5, 5, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        let v6 = encode_reply(Reply::Succeeded, Some("[::1]:22".parse().expect("addr")));
        assert_eq!(v6.len(), 4 + 16 + 2);
        assert_eq!(v6[3], ATYP_IPV6);
    }

    #[tokio::test]
    async fn handshake_over_a_stream_in_fragments() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let srv = tokio::spawn(async move { handshake(&mut server).await });
        client.write_all(&[5, 1]).await.expect("w");
        client.write_all(&[0]).await.expect("w");
        let mut sel = [0u8; 2];
        client.read_exact(&mut sel).await.expect("r");
        assert_eq!(sel, [5, 0]);
        client
            .write_all(&[5, 1, 0, 3, 4, b'h', b'o'])
            .await
            .expect("w");
        client.write_all(&[b's', b't', 0, 22]).await.expect("w");
        let target = srv.await.expect("join").expect("handshake");
        assert_eq!(target.host_string(), "host");
        assert_eq!(target.port, 22);
    }

    #[tokio::test]
    async fn handshake_refuses_auth_only_clients() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let srv = tokio::spawn(async move { handshake(&mut server).await });
        client.write_all(&[5, 1, 2]).await.expect("w");
        let mut sel = [0u8; 2];
        client.read_exact(&mut sel).await.expect("r");
        assert_eq!(sel, [5, 0xff]);
        assert_eq!(
            srv.await.expect("join"),
            Err(Socks5Error::NoAcceptableMethod)
        );
    }

    #[tokio::test]
    async fn handshake_replies_to_unsupported_command() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let srv = tokio::spawn(async move { handshake(&mut server).await });
        client.write_all(&[5, 1, 0]).await.expect("w");
        let mut sel = [0u8; 2];
        client.read_exact(&mut sel).await.expect("r");
        client
            .write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 53])
            .await
            .expect("w");
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.expect("r");
        assert_eq!(rep[1], Reply::CommandNotSupported as u8);
        assert_eq!(
            srv.await.expect("join"),
            Err(Socks5Error::UnsupportedCommand(3))
        );
    }
}

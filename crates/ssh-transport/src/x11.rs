




use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const PROTOCOL: &str = "MIT-MAGIC-COOKIE-1";


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Target {
    
    pub display: String,
    
    pub cookie: Option<Vec<u8>>,
}



#[derive(Debug, Clone)]
pub(crate) struct X11Forward {
    pub target: X11Target,
    pub fake: [u8; 16],
}

pub(crate) fn fake_cookie() -> std::io::Result<[u8; 16]> {
    let mut c = [0u8; 16];
    audit::observe(
        std::io::Read::read_exact(
            &mut audit::observe(
                std::fs::File::open("/dev/urandom"),
                "connection",
                "fake_cookie",
                file!(),
                line!(),
            )?,
            &mut c,
        ),
        "connection",
        "fake_cookie",
        file!(),
        line!(),
    )?;
    Ok(c)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}


pub(crate) fn screen(display: &str) -> u32 {
    display
        .rsplit_once(':')
        .and_then(|(_, d)| d.split_once('.'))
        .and_then(|(_, s)| s.parse().ok())
        .unwrap_or(0)
}

enum Endpoint {
    Unix(PathBuf),
    Tcp(String, u16),
}

fn endpoint(display: &str) -> Result<Endpoint, String> {
    let (host, rest) = audit::observe(
        display
            .rsplit_once(':')
            .ok_or_else(|| format!("X11 display '{display}' has no ':'")),
        "connection",
        "endpoint",
        file!(),
        line!(),
    )?;
    let number: u16 = audit::observe(
        rest.split('.')
            .next()
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| format!("X11 display '{display}' has no display number")),
        "connection",
        "endpoint",
        file!(),
        line!(),
    )?;
    Ok(if host.is_empty() || host == "unix" {
        Endpoint::Unix(PathBuf::from(format!("/tmp/.X11-unix/X{number}")))
    } else {
        Endpoint::Tcp(host.to_string(), 6000 + number)
    })
}



pub(crate) async fn serve<S>(mut remote: S, fwd: X11Forward) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let e = |e: std::io::Error| e.to_string();
    let mut head = [0u8; 12];
    audit::observe(
        audit::observe(
            remote.read_exact(&mut head).await.map_err(e),
            "connection",
            "serve",
            file!(),
            line!(),
        ),
        "connection",
        "serve",
        file!(),
        line!(),
    )?;
    let u16_at = |i: usize| match head[0] {
        b'B' => u16::from_be_bytes([head[i], head[i + 1]]),
        b'l' => u16::from_le_bytes([head[i], head[i + 1]]),
        _ => 0,
    };
    if !matches!(head[0], b'B' | b'l') {
        return audit::observe(
            Err("X11 setup has an unknown byte order".into()),
            "connection",
            "serve",
            file!(),
            line!(),
        );
    }
    let (name_len, data_len) = (u16_at(6) as usize, u16_at(8) as usize);
    let pad = |n: usize| (4 - n % 4) % 4;
    let mut name = vec![0u8; name_len + pad(name_len)];
    let mut data = vec![0u8; data_len + pad(data_len)];
    audit::observe(
        audit::observe(
            remote.read_exact(&mut name).await.map_err(e),
            "connection",
            "serve",
            file!(),
            line!(),
        ),
        "connection",
        "serve",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            remote.read_exact(&mut data).await.map_err(e),
            "connection",
            "serve",
            file!(),
            line!(),
        ),
        "connection",
        "serve",
        file!(),
        line!(),
    )?;
    if &name[..name_len] != PROTOCOL.as_bytes() || data[..data_len] != fwd.fake {
        return audit::observe(
            Err("X11 connection did not present the forwarded cookie".into()),
            "connection",
            "serve",
            file!(),
            line!(),
        );
    }
    let (real_name, real_data): (&[u8], &[u8]) = match &fwd.target.cookie {
        Some(c) => (PROTOCOL.as_bytes(), c),
        None => (b"", b""),
    };
    let put = |n: usize| match head[0] {
        b'B' => (n as u16).to_be_bytes(),
        _ => (n as u16).to_le_bytes(),
    };
    let mut setup = head.to_vec();
    setup[6..8].copy_from_slice(&put(real_name.len()));
    setup[8..10].copy_from_slice(&put(real_data.len()));
    for part in [real_name, real_data] {
        setup.extend_from_slice(part);
        setup.extend(std::iter::repeat_n(0, pad(part.len())));
    }
    match audit::observe(
        endpoint(&fwd.target.display),
        "connection",
        "serve",
        file!(),
        line!(),
    )? {
        Endpoint::Unix(path) => {
            let mut local = audit::observe(
                audit::observe(
                    tokio::net::UnixStream::connect(&path)
                        .await
                        .map_err(|err| format!("{}: {err}", path.display())),
                    "connection",
                    "serve",
                    file!(),
                    line!(),
                ),
                "connection",
                "serve",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    local.write_all(&setup).await.map_err(e),
                    "connection",
                    "serve",
                    file!(),
                    line!(),
                ),
                "connection",
                "serve",
                file!(),
                line!(),
            )?;
            crate::forward::pipe(local, remote).await;
        }
        Endpoint::Tcp(host, port) => {
            let mut local = audit::observe(
                audit::observe(
                    tokio::net::TcpStream::connect((host.as_str(), port))
                        .await
                        .map_err(|err| format!("{host}:{port}: {err}")),
                    "connection",
                    "serve",
                    file!(),
                    line!(),
                ),
                "connection",
                "serve",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    local.write_all(&setup).await.map_err(e),
                    "connection",
                    "serve",
                    file!(),
                    line!(),
                ),
                "connection",
                "serve",
                file!(),
                line!(),
            )?;
            crate::forward::pipe(local, remote).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_and_screens_parse() {
        assert!(
            matches!(endpoint(":57").unwrap(), Endpoint::Unix(p) if p == std::path::Path::new("/tmp/.X11-unix/X57"))
        );
        assert!(matches!(endpoint("unix:3.0").unwrap(), Endpoint::Unix(p) if p.ends_with("X3")));
        assert!(
            matches!(endpoint("127.0.0.1:0.0").unwrap(), Endpoint::Tcp(h, 6000) if h == "127.0.0.1")
        );
        assert!(endpoint("nothing").is_err());
        assert_eq!(screen("127.0.0.1:0.1"), 1);
        assert_eq!(screen(":0"), 0);
    }

    #[tokio::test]
    async fn the_fake_cookie_is_swapped_for_the_real_one() {
        
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fake = [7u8; 16];
        let fwd = X11Forward {
            target: X11Target {
                display: format!("127.0.0.1:{}", port - 6000),
                cookie: Some(vec![9u8; 16]),
            },
            fake,
        };
        let (mut client, server_side) = tokio::io::duplex(4096);
        let task = tokio::spawn(serve(server_side, fwd));
        let mut setup = vec![b'l', 0, 11, 0, 0, 0];
        setup.extend_from_slice(&18u16.to_le_bytes());
        setup.extend_from_slice(&16u16.to_le_bytes());
        setup.extend_from_slice(&[0, 0]);
        setup.extend_from_slice(PROTOCOL.as_bytes());
        setup.extend_from_slice(&[0, 0]);
        setup.extend_from_slice(&fake);
        client.write_all(&setup).await.unwrap();
        let (mut display, _) = listener.accept().await.unwrap();
        let mut got = vec![0u8; setup.len()];
        display.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..12], &setup[..12]);
        assert_eq!(&got[12..30], PROTOCOL.as_bytes());
        assert_eq!(&got[32..48], &[9u8; 16]);
        drop(client);
        drop(display);
        let _ = task.await;
    }
}

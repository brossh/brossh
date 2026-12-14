




use std::{convert::Infallible, fmt, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{
    body::Incoming, server::conn::http1, service::service_fn, Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use ssh_transport::{ForwardStatus, HostPort, TunnelOpener};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListenerStatus {
    Listening(SocketAddr),
    Stopped,
    Failed(String),
}

pub struct ProxyForwardHandle {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    status: watch::Receiver<ListenerStatus>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for ProxyForwardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        audit::observe(
            f.debug_struct("ProxyForwardHandle")
                .field("address", &self.address)
                .field("status", &self.status())
                .finish(),
            "proxy",
            "fmt",
            file!(),
            line!(),
        )
    }
}

impl ProxyForwardHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn status(&self) -> ListenerStatus {
        self.status.borrow().clone()
    }

    pub async fn finished(&mut self) -> ListenerStatus {
        let waited = self
            .status
            .wait_for(|s| *s != ListenerStatus::Listening(self.address))
            .await
            .map(|status| status.clone());
        let result = waited.unwrap_or_else(|_| self.status());
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        result
    }

    pub fn stop(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for ProxyForwardHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}




pub async fn start_socks_http<O>(opener: O, bind: SocketAddr) -> std::io::Result<ProxyForwardHandle>
where
    O: TunnelOpener,
{
    let listener = audit::observe(
        TcpListener::bind(bind).await,
        "proxy",
        "start_socks_http",
        file!(),
        line!(),
    )?;
    let address = audit::observe(
        listener.local_addr(),
        "proxy",
        "start_socks_http",
        file!(),
        line!(),
    )?;
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (status_tx, status_rx) = watch::channel(ListenerStatus::Listening(address));
    let opener = Arc::new(opener);
    let task = tokio::spawn(async move {
        let mut lost = opener.watch_lost();
        loop {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        status_tx.send_replace(ListenerStatus::Stopped);
                        return;
                    }
                }
                reason = wait_session_loss(&mut lost) => {
                    status_tx.send_replace(ListenerStatus::Failed(format!("SSH connection lost: {reason}")));
                    return;
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        let opener = opener.clone();
                        tokio::spawn(async move { route_connection(stream, peer, opener).await; });
                    }
                    Err(error) => {
                        status_tx.send_replace(ListenerStatus::Failed(format!("accept failed: {error}")));
                        return;
                    }
                }
            }
        }
    });
    audit::observe(
        Ok(ProxyForwardHandle {
            address,
            stop: stop_tx,
            status: status_rx,
            task: Some(task),
        }),
        "proxy",
        "start_socks_http",
        file!(),
        line!(),
    )
}

async fn route_connection<O: TunnelOpener>(stream: TcpStream, peer: SocketAddr, opener: Arc<O>) {
    let mut first = [0u8; 1];
    match stream.peek(&mut first).await {
        Ok(1) if first[0] == ssh_transport::socks5::VERSION => {
            serve_socks(stream, peer, opener).await;
        }
        Ok(1) => serve_http_connect(stream, peer, opener).await,
        _ => {}
    }
}

async fn serve_socks<O: TunnelOpener>(mut stream: TcpStream, peer: SocketAddr, opener: Arc<O>) {
    use ssh_transport::socks5::{self, Reply};
    let target = match audit::observe(
        socks5::handshake(&mut stream).await,
        "proxy",
        "serve_socks",
        file!(),
        line!(),
    ) {
        Ok(target) => target,
        Err(_) => return,
    };
    match audit::observe(
        opener
            .open_tunnel(&target.host_string(), target.port, peer)
            .await,
        "proxy",
        "serve_socks",
        file!(),
        line!(),
    ) {
        Ok(mut tunnel) => {
            if stream
                .write_all(&socks5::encode_reply(Reply::Succeeded, None))
                .await
                .is_ok()
            {
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
            }
        }
        Err(_) => {
            let _ = stream
                .write_all(&socks5::encode_reply(Reply::GeneralFailure, None))
                .await;
        }
    }
}

async fn wait_session_loss(rx: &mut watch::Receiver<Option<String>>) -> String {
    loop {
        match audit::observe(
            rx.changed().await,
            "proxy",
            "wait_session_loss",
            file!(),
            line!(),
        ) {
            Ok(()) => {
                if let Some(reason) = rx.borrow().clone() {
                    return reason;
                }
            }
            Err(_) => return "SSH session ended".into(),
        }
    }
}

async fn serve_http_connect<O: TunnelOpener>(stream: TcpStream, peer: SocketAddr, opener: Arc<O>) {
    let service = service_fn(move |mut request: Request<Incoming>| {
        let opener = opener.clone();
        async move {
            let response = if request.method() != Method::CONNECT {
                response(StatusCode::METHOD_NOT_ALLOWED)
            } else {
                match audit::observe(
                    request
                        .uri()
                        .authority()
                        .map(|authority| authority.as_str())
                        .ok_or_else(|| "CONNECT requires host:port authority".to_owned())
                        .and_then(|authority| {
                            audit::observe(
                                ssh_transport::parse_host_port(authority)
                                    .map_err(|error| error.to_string()),
                                "proxy",
                                "serve_http_connect",
                                file!(),
                                line!(),
                            )
                        }),
                    "proxy",
                    "serve_http_connect",
                    file!(),
                    line!(),
                ) {
                    Ok(HostPort { host, port }) => {
                        match audit::observe(
                            opener.open_tunnel(&host, port, peer).await,
                            "proxy",
                            "serve_http_connect",
                            file!(),
                            line!(),
                        ) {
                            Ok(mut tunnel) => {
                                let upgrade = hyper::upgrade::on(&mut request);
                                tokio::spawn(async move {
                                    if let Ok(upgraded) = upgrade.await {
                                        let mut local = TokioIo::new(upgraded);
                                        let _ =
                                            tokio::io::copy_bidirectional(&mut local, &mut tunnel)
                                                .await;
                                    }
                                });
                                response(StatusCode::OK)
                            }
                            Err(_) => response(StatusCode::BAD_GATEWAY),
                        }
                    }
                    Err(_) => response(StatusCode::BAD_REQUEST),
                }
            };
            Ok::<_, Infallible>(response)
        }
    });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

fn response(status: StatusCode) -> Response<Empty<Bytes>> {
    Response::builder()
        .status(status)
        .body(Empty::new())
        .expect("static response is valid")
}



pub fn to_forward_status(status: &ListenerStatus) -> ForwardStatus {
    match status {
        ListenerStatus::Listening(_) => ForwardStatus::Running,
        ListenerStatus::Stopped => ForwardStatus::Stopped,
        ListenerStatus::Failed(reason) => ForwardStatus::Failed(reason.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io, sync::Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    #[derive(Clone)]
    struct MockOpener {
        lost: watch::Receiver<Option<String>>,
        targets: Arc<Mutex<Vec<(String, u16)>>>,
    }

    impl TunnelOpener for MockOpener {
        type Stream = DuplexStream;

        async fn open_tunnel(
            &self,
            host: &str,
            port: u16,
            _originator: SocketAddr,
        ) -> ssh_transport::Result<Self::Stream> {
            self.targets.lock().unwrap().push((host.into(), port));
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut payload = [0; 4];
                if server.read_exact(&mut payload).await.is_ok() {
                    let _ = server.write_all(&payload).await;
                }
            });
            Ok(client)
        }

        fn watch_lost(&self) -> watch::Receiver<Option<String>> {
            self.lost.clone()
        }
    }

    fn mock() -> (MockOpener, watch::Sender<Option<String>>) {
        let (lost_tx, lost) = watch::channel(None);
        (
            MockOpener {
                lost,
                targets: Arc::new(Mutex::new(Vec::new())),
            },
            lost_tx,
        )
    }

    #[tokio::test]
    async fn connect_request_tunnels_bytes_and_reports_target() {
        let (opener, _lost) = mock();
        let targets = opener.targets.clone();
        let mut listener = start_socks_http(opener, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            listener.status(),
            ListenerStatus::Listening(listener.address())
        );
        let mut client = TcpStream::connect(listener.address()).await.unwrap();
        client
            .write_all(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut header = Vec::new();
        loop {
            let byte = client.read_u8().await.unwrap();
            header.push(byte);
            if header.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            header.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&header)
        );
        client.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ping");
        assert_eq!(*targets.lock().unwrap(), vec![("example.test".into(), 443)]);
        listener.stop();
        assert_eq!(listener.finished().await, ListenerStatus::Stopped);
    }

    #[tokio::test]
    async fn occupied_listener_port_is_reported_synchronously() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap();
        let (opener, _lost) = mock();
        let error = start_socks_http(opener, address).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn socks5_and_http_connect_share_one_listener() {
        use ssh_transport::socks5;
        let (opener, _lost) = mock();
        let targets = opener.targets.clone();
        let listener = start_socks_http(opener, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let mut client = TcpStream::connect(listener.address()).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let host = b"example.test";
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend_from_slice(host);
        request.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], socks5::Reply::Succeeded as u8);
        client.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ping");
        assert_eq!(*targets.lock().unwrap(), vec![("example.test".into(), 443)]);
        listener.stop();
    }
}

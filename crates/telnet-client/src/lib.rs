
mod ffi;

use ffi::Codec;
use std::io;
use tokio::{io::AsyncWriteExt, net::TcpStream};

pub struct TelnetClient {
    stream: TcpStream,
    codec: Codec,
}
impl TelnetClient {
    pub async fn connect(host: &str, port: u16) -> io::Result<Self> {
        Ok(Self {
            stream: TcpStream::connect((host, port)).await?,
            codec: Codec::new()?,
        })
    }
    pub async fn readable(&self) -> io::Result<()> {
        self.stream.readable().await
    }

    pub async fn receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut bytes = [0; 8192];
        let n = match self.stream.try_read(&mut bytes) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Some(Vec::new())),
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(None);
        }
        self.codec.recv(&bytes[..n])?;
        self.flush().await?;
        Ok(Some(std::mem::take(&mut self.codec.events.received)))
    }
    pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.codec.send(bytes)?;
        self.flush().await
    }
    pub async fn send_text(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.codec.send_text(bytes)?;
        self.flush().await
    }
    pub async fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        self.codec.resize(cols, rows)?;
        self.flush().await
    }
    async fn flush(&mut self) -> io::Result<()> {
        self.stream.write_all(&self.codec.events.outgoing).await?;
        self.codec.events.outgoing.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    #[test]
    fn negotiation_and_iac_escaping() {
        let mut c = Codec::new().unwrap();
        c.recv(&[255, 251]).unwrap();
        assert!(c.events.outgoing.is_empty());
        c.recv(&[1, b'A', 255, 255]).unwrap();
        assert_eq!(c.events.outgoing, [255, 253, 1]);
        assert_eq!(c.events.received, [b'A', 255]);
        c.events.outgoing.clear();
        c.recv(&[255, 251, 42]).unwrap();
        assert_eq!(c.events.outgoing, [255, 254, 42]);
        c.events.outgoing.clear();
        c.send(&[b'B', 255]).unwrap();
        assert_eq!(c.events.outgoing, [b'B', 255, 255]);
        c.events.outgoing.clear();
        c.send_text(b"a\nb\rc").unwrap();
        assert_eq!(c.events.outgoing, b"a\r\nb\r\0c");
    }
    #[tokio::test]
    async fn local_server_exchange() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&[255, 251, 1, b'h', b'i']).await.unwrap();
            let mut buf = [0; 6];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, &[255, 253, 1, b'x', 255, 255]);
        };
        let client = async {
            let mut c = TelnetClient::connect("127.0.0.1", port).await.unwrap();
            let mut got = Vec::new();
            while got.len() < 2 {
                c.readable().await.unwrap();
                got.extend(c.receive().await.unwrap().unwrap());
            }
            assert_eq!(got, b"hi");
            c.send(&[b'x', 255]).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn naws_is_sent_only_after_negotiation_and_escapes_iac() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TelnetClient::connect("127.0.0.1", listener.local_addr().unwrap().port())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        client.resize(255, 40).await.unwrap();
        assert!(peer.try_read(&mut [0; 32]).is_err());
        peer.write_all(&[255, 253, 31]).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), client.readable())
            .await
            .unwrap()
            .unwrap();
        client.receive().await.unwrap();
        let mut frame = [0; 13];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            frame,
            [255, 251, 31, 255, 250, 31, 0, 255, 255, 0, 40, 255, 240]
        );
        client.resize(80, 25).await.unwrap();
        let mut frame = [0; 9];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut frame),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame, [255, 250, 31, 0, 80, 0, 25, 255, 240]);
        peer.write_all(&[255, 254, 31]).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), client.readable())
            .await
            .unwrap()
            .unwrap();
        client.receive().await.unwrap();
        let mut refused = [0; 3];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut refused),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(refused, [255, 252, 31]);
        client.resize(81, 26).await.unwrap();
        assert!(peer.try_read(&mut [0; 32]).is_err());
    }
}

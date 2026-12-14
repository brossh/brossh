







use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rand::RngExt;
use sha1::{Digest, Sha1};
use sha2::{Digest as Sha2Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAGIC: u32 = 0x0bf5_ca7e;
const SEED_LEN: usize = 16;
const MAX_PADDING: usize = 8192;



pub struct ObfuscatedStream<T> {
    inner: T,
    input: Rc4,
    output: Rc4,
}


pub async fn client_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
    keyword: &str,
) -> io::Result<ObfuscatedStream<T>> {
    let mut seed = [0u8; SEED_LEN];
    rand::rng().fill(&mut seed);
    let (client_to_server, server_to_client) = derive_keys(&seed, keyword);
    let padding_len = (u16::from_be_bytes(random_u16()) as usize) % MAX_PADDING;
    let mut encrypted_header = Vec::with_capacity(8 + padding_len);
    encrypted_header.extend_from_slice(&MAGIC.to_be_bytes());
    encrypted_header.extend_from_slice(&(padding_len as u32).to_be_bytes());
    let mut padding = vec![0; padding_len];
    rand::rng().fill(&mut padding);
    encrypted_header.extend_from_slice(&padding);
    let mut output = Rc4::new(&client_to_server);
    output.apply(&mut encrypted_header);
    audit::observe(
        inner.write_all(&seed).await,
        "connection",
        "client_stream",
        file!(),
        line!(),
    )?;
    audit::observe(
        inner.write_all(&encrypted_header).await,
        "connection",
        "client_stream",
        file!(),
        line!(),
    )?;
    Ok(ObfuscatedStream {
        inner,
        input: Rc4::new(&server_to_client),
        output,
    })
}



pub async fn server_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
    keyword: &str,
) -> io::Result<ObfuscatedStream<T>> {
    let mut seed = [0u8; SEED_LEN];
    audit::observe(
        inner.read_exact(&mut seed).await,
        "connection",
        "server_stream",
        file!(),
        line!(),
    )?;
    let (client_to_server, server_to_client) = derive_keys(&seed, keyword);
    let mut input = Rc4::new(&client_to_server);
    let mut header = [0u8; 8];
    audit::observe(
        inner.read_exact(&mut header).await,
        "connection",
        "server_stream",
        file!(),
        line!(),
    )?;
    input.apply(&mut header);
    let [a, b, c, d, e, f, g, h] = header;
    let magic = u32::from_be_bytes([a, b, c, d]);
    if magic != MAGIC {
        return audit::observe(
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid obfuscated SSH magic",
            )),
            "connection",
            "server_stream",
            file!(),
            line!(),
        );
    }
    let padding_len = u32::from_be_bytes([e, f, g, h]) as usize;
    if padding_len >= MAX_PADDING {
        return audit::observe(
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid obfuscated SSH padding length",
            )),
            "connection",
            "server_stream",
            file!(),
            line!(),
        );
    }
    let mut padding = vec![0; padding_len];
    audit::observe(
        inner.read_exact(&mut padding).await,
        "connection",
        "server_stream",
        file!(),
        line!(),
    )?;
    input.apply(&mut padding);
    Ok(ObfuscatedStream {
        inner,
        input,
        output: Rc4::new(&server_to_client),
    })
}

fn random_u16() -> [u8; 2] {
    let mut bytes = [0; 2];
    rand::rng().fill(&mut bytes);
    bytes
}

fn derive_keys(seed: &[u8; SEED_LEN], keyword: &str) -> ([u8; 16], [u8; 16]) {
    fn derive(seed: &[u8; SEED_LEN], keyword: &str, direction: &[u8]) -> [u8; 16] {
        let mut hash = Sha1::new();
        hash.update(seed);
        hash.update(keyword.as_bytes());
        hash.update(direction);
        let mut digest = hash.finalize();
        for _ in 0..6000 {
            digest = Sha1::digest(digest);
        }
        let mut key = [0; 16];
        key.copy_from_slice(&digest[..16]);
        key
    }
    (
        derive(seed, keyword, b"client_to_server"),
        derive(seed, keyword, b"server_to_client"),
    )
}

#[derive(Clone)]
struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8; 16]) -> Self {
        let mut state = [0; 256];
        for (index, value) in state.iter_mut().enumerate() {
            *value = index as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, j as usize);
        }
        Self { state, i: 0, j: 0 }
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.state[self.i as usize]);
            self.state.swap(self.i as usize, self.j as usize);
            let index = self.state[self.i as usize].wrapping_add(self.state[self.j as usize]);
            *byte ^= self.state[index as usize];
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for ObfuscatedStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                self.input.apply(&mut buf.filled_mut()[before..after]);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ObfuscatedStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut encrypted = bytes.to_vec();
        let mut trial = self.output.clone();
        trial.apply(&mut encrypted);
        match Pin::new(&mut self.inner).poll_write(cx, &encrypted) {
            Poll::Ready(Ok(written)) => {
                let mut accepted = bytes[..written].to_vec();
                self.output.apply(&mut accepted);
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Transport {
    #[default]
    None,
    Legacy(String),
    Obfs4,
}

pub enum TransportStream<T> {
    Plain(T),
    Legacy(ObfuscatedStream<T>),
    Obfs4(Obfs4Stream<T>),
}

pub async fn connect<T: AsyncRead + AsyncWrite + Unpin>(
    inner: T,
    transport: &Transport,
) -> io::Result<TransportStream<T>> {
    match transport {
        Transport::None => Ok(TransportStream::Plain(inner)),
        Transport::Legacy(keyword) => {
            Ok(TransportStream::Legacy(client_stream(inner, keyword).await?))
        }
        Transport::Obfs4 => Ok(TransportStream::Obfs4(obfs4_client_stream(inner).await?)),
    }
}

const OBFS4_MAGIC: u32 = 0x4f42_5334;
const OBFS4_SALT: &[u8] = b"brossh-obfs4-v1";

pub struct Obfs4Stream<T> {
    inner: T,
    input: Sha256Xor,
    output: Sha256Xor,
}

pub async fn obfs4_client_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
) -> io::Result<Obfs4Stream<T>> {
    let mut seed = [0u8; SEED_LEN];
    rand::rng().fill(&mut seed);
    let (client_to_server, server_to_client) = obfs4_keys(&seed);
    let padding_len = (u16::from_be_bytes(random_u16()) as usize) % MAX_PADDING;
    let mut header = Vec::with_capacity(8 + padding_len);
    header.extend_from_slice(&OBFS4_MAGIC.to_be_bytes());
    header.extend_from_slice(&(padding_len as u32).to_be_bytes());
    let mut padding = vec![0; padding_len];
    rand::rng().fill(&mut padding);
    header.extend_from_slice(&padding);
    let mut output = Sha256Xor::new(&client_to_server);
    output.apply(&mut header);
    audit::observe(
        inner.write_all(&seed).await,
        "connection",
        "obfs4_client_stream",
        file!(),
        line!(),
    )?;
    audit::observe(
        inner.write_all(&header).await,
        "connection",
        "obfs4_client_stream",
        file!(),
        line!(),
    )?;
    Ok(Obfs4Stream {
        inner,
        input: Sha256Xor::new(&server_to_client),
        output,
    })
}

pub async fn obfs4_server_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut inner: T,
) -> io::Result<Obfs4Stream<T>> {
    let mut seed = [0u8; SEED_LEN];
    audit::observe(
        inner.read_exact(&mut seed).await,
        "connection",
        "obfs4_server_stream",
        file!(),
        line!(),
    )?;
    let (client_to_server, server_to_client) = obfs4_keys(&seed);
    let mut input = Sha256Xor::new(&client_to_server);
    let mut header = [0u8; 8];
    audit::observe(
        inner.read_exact(&mut header).await,
        "connection",
        "obfs4_server_stream",
        file!(),
        line!(),
    )?;
    input.apply(&mut header);
    let [a, b, c, d, e, f, g, h] = header;
    let magic = u32::from_be_bytes([a, b, c, d]);
    if magic != OBFS4_MAGIC {
        return audit::observe(
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid obfs4 magic",
            )),
            "connection",
            "obfs4_server_stream",
            file!(),
            line!(),
        );
    }
    let padding_len = u32::from_be_bytes([e, f, g, h]) as usize;
    if padding_len >= MAX_PADDING {
        return audit::observe(
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid obfs4 padding length",
            )),
            "connection",
            "obfs4_server_stream",
            file!(),
            line!(),
        );
    }
    let mut padding = vec![0; padding_len];
    audit::observe(
        inner.read_exact(&mut padding).await,
        "connection",
        "obfs4_server_stream",
        file!(),
        line!(),
    )?;
    input.apply(&mut padding);
    Ok(Obfs4Stream {
        inner,
        input,
        output: Sha256Xor::new(&server_to_client),
    })
}

fn obfs4_keys(seed: &[u8; SEED_LEN]) -> ([u8; 32], [u8; 32]) {
    fn derive(seed: &[u8; SEED_LEN], direction: &[u8]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(OBFS4_SALT);
        hash.update(seed);
        hash.update(direction);
        hash.finalize().into()
    }
    (
        derive(seed, b"client_to_server"),
        derive(seed, b"server_to_client"),
    )
}


#[derive(Clone)]
struct Sha256Xor {
    key: [u8; 32],
    block: [u8; 32],
    offset: usize,
    counter: u64,
}

impl Sha256Xor {
    fn new(key: &[u8; 32]) -> Self {
        let mut cipher = Self {
            key: *key,
            block: [0; 32],
            offset: 32,
            counter: 0,
        };
        cipher.refill();
        cipher
    }

    fn refill(&mut self) {
        let mut hash = Sha256::new();
        hash.update(self.key);
        hash.update(self.counter.to_be_bytes());
        self.block = hash.finalize().into();
        self.counter += 1;
        self.offset = 0;
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            if self.offset == 32 {
                self.refill();
            }
            *byte ^= self.block[self.offset];
            self.offset += 1;
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for Obfs4Stream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                self.input.apply(&mut buf.filled_mut()[before..after]);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Obfs4Stream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut encrypted = bytes.to_vec();
        let mut trial = self.output.clone();
        trial.apply(&mut encrypted);
        match Pin::new(&mut self.inner).poll_write(cx, &encrypted) {
            Poll::Ready(Ok(written)) => {
                let mut accepted = bytes[..written].to_vec();
                self.output.apply(&mut accepted);
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for TransportStream<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            TransportStream::Plain(inner) => Pin::new(inner).poll_read(cx, buf),
            TransportStream::Legacy(inner) => Pin::new(inner).poll_read(cx, buf),
            TransportStream::Obfs4(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TransportStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            TransportStream::Plain(inner) => Pin::new(inner).poll_write(cx, bytes),
            TransportStream::Legacy(inner) => Pin::new(inner).poll_write(cx, bytes),
            TransportStream::Obfs4(inner) => Pin::new(inner).poll_write(cx, bytes),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            TransportStream::Plain(inner) => Pin::new(inner).poll_flush(cx),
            TransportStream::Legacy(inner) => Pin::new(inner).poll_flush(cx),
            TransportStream::Obfs4(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            TransportStream::Plain(inner) => Pin::new(inner).poll_shutdown(cx),
            TransportStream::Legacy(inner) => Pin::new(inner).poll_shutdown(cx),
            TransportStream::Obfs4(inner) => Pin::new(inner).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn client_and_server_streams_exchange_obfuscated_bytes() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut stream = server_stream(server_io, "shared keyword").await.unwrap();
            let mut request = [0; 19];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"client payload data");
            stream.write_all(b"server response").await.unwrap();
        });
        let mut client = client_stream(client_io, "shared keyword").await.unwrap();
        client.write_all(b"client payload data").await.unwrap();
        let mut reply = [0; 15];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"server response");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_keyword_is_rejected_by_peer() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { server_stream(server_io, "wrong").await });
        let _client = client_stream(client_io, "right").await.unwrap();
        match server.await.unwrap() {
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::InvalidData),
            Ok(_) => panic!("peer accepted an obfuscation preamble with the wrong keyword"),
        }
    }

    #[tokio::test]
    async fn obfs4_client_and_server_streams_exchange_bytes() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut stream = obfs4_server_stream(server_io).await.unwrap();
            let mut request = [0; 19];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"client payload data");
            stream.write_all(b"server response").await.unwrap();
        });
        let mut client = obfs4_client_stream(client_io).await.unwrap();
        client.write_all(b"client payload data").await.unwrap();
        let mut reply = [0; 15];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"server response");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn transport_dispatch_plain_passes_bytes_untouched() {
        let (client_io, server_io) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let mut stream = server_io;
            let mut buf = [0; 3];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"abc");
        });
        let mut client = connect(client_io, &Transport::None).await.unwrap();
        client.write_all(b"abc").await.unwrap();
        server.await.unwrap();
    }
}

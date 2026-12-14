

















use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use lftp_sftp_codec as codec;
use lftp_sftp_codec::{Attrs, Reply};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{oneshot, Mutex};

use crate::error::{Result, SftpErrorKind, TransportError};

type Stream = russh::ChannelStream<russh::client::Msg>;
type Waiters = Arc<std::sync::Mutex<HashMap<u32, oneshot::Sender<Reply>>>>;


const MAX_PACKET: u32 = 4 * 1024 * 1024;


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerInfo {
    pub version: u32,
    
    pub extensions: Vec<(String, Vec<u8>)>,
    
    pub supported: Option<Supported>,
    
    pub acl_capabilities: Option<u32>,
    
    pub versions: Option<String>,
    
    pub newline: Option<String>,
    
    pub vendor: Option<(String, String, String)>,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Supported {
    pub attribute_mask: u32,
    pub attribute_bits: u32,
    pub open_flags: u32,
    pub access_mask: u32,
    pub max_read_size: u32,
    
    pub open_block_vector: u16,
    pub block_vector: u16,
    pub attrib_extension_names: Vec<String>,
    pub extension_names: Vec<String>,
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn u16(&mut self) -> Option<u16> {
        let (a, b) = (
            audit::observe(self.0.first(), "sftp", "u16", file!(), line!())?,
            audit::observe(self.0.get(1), "sftp", "u16", file!(), line!())?,
        );
        let v = u16::from_be_bytes([*a, *b]);
        self.0 = &self.0[2..];
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = audit::observe(
            audit::observe(self.0.get(..4), "sftp", "u32", file!(), line!())?
                .try_into()
                .ok(),
            "sftp",
            "u32",
            file!(),
            line!(),
        )?;
        self.0 = &self.0[4..];
        Some(u32::from_be_bytes(b))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = audit::observe(self.u32(), "sftp", "bytes", file!(), line!())? as usize;
        let v = audit::observe(self.0.get(..n), "sftp", "bytes", file!(), line!())?.to_vec();
        self.0 = &self.0[n..];
        Some(v)
    }
    fn string(&mut self) -> Option<String> {
        self.bytes()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

fn parse_supported2(data: &[u8]) -> Option<Supported> {
    let mut d = Reader(data);
    let mut s = Supported {
        attribute_mask: audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())?,
        attribute_bits: audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())?,
        open_flags: audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())?,
        access_mask: audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())?,
        max_read_size: audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())?,
        open_block_vector: audit::observe(d.u16(), "sftp", "parse_supported2", file!(), line!())?,
        block_vector: audit::observe(d.u16(), "sftp", "parse_supported2", file!(), line!())?,
        ..Default::default()
    };
    for _ in 0..audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())? {
        s.attrib_extension_names.push(audit::observe(
            d.string(),
            "sftp",
            "parse_supported2",
            file!(),
            line!(),
        )?);
    }
    for _ in 0..audit::observe(d.u32(), "sftp", "parse_supported2", file!(), line!())? {
        s.extension_names.push(audit::observe(
            d.string(),
            "sftp",
            "parse_supported2",
            file!(),
            line!(),
        )?);
    }
    Some(s)
}




fn parse_supported(data: &[u8]) -> Option<Supported> {
    let mut d = Reader(data);
    let mut s = Supported {
        attribute_mask: audit::observe(d.u32(), "sftp", "parse_supported", file!(), line!())?,
        attribute_bits: audit::observe(d.u32(), "sftp", "parse_supported", file!(), line!())?,
        open_flags: audit::observe(d.u32(), "sftp", "parse_supported", file!(), line!())?,
        access_mask: audit::observe(d.u32(), "sftp", "parse_supported", file!(), line!())?,
        max_read_size: audit::observe(d.u32(), "sftp", "parse_supported", file!(), line!())?,
        ..Default::default()
    };
    let rest = d.0;
    let mut to_end = Reader(rest);
    let mut names = Vec::new();
    let mut ok = true;
    while !to_end.0.is_empty() {
        match to_end.string() {
            Some(n) => names.push(n),
            None => {
                ok = false;
                break;
            }
        }
    }
    if ok {
        s.extension_names = names;
        return Some(s);
    }
    let mut c = Reader(rest);
    for _ in 0..audit::observe(c.u32(), "sftp", "parse_supported", file!(), line!())? {
        s.extension_names.push(audit::observe(
            c.string(),
            "sftp",
            "parse_supported",
            file!(),
            line!(),
        )?);
    }
    c.0.is_empty().then_some(s)
}





pub fn parse_version(body: &[u8]) -> Option<ServerInfo> {
    let mut r = Reader(body);
    let mut info = ServerInfo {
        version: audit::observe(r.u32(), "sftp", "parse_version", file!(), line!())?,
        ..Default::default()
    };
    while !r.0.is_empty() {
        let name = audit::observe(r.string(), "sftp", "parse_version", file!(), line!())?;
        let data = audit::observe(r.bytes(), "sftp", "parse_version", file!(), line!())?;
        let mut d = Reader(&data);
        match name.as_str() {
            "supported2" => info.supported = parse_supported2(&data).or(info.supported.take()),
            "supported" if info.supported.is_none() => info.supported = parse_supported(&data),
            "acl-supported" => info.acl_capabilities = d.u32(),
            "versions" => info.versions = Some(String::from_utf8_lossy(&data).into_owned()),
            "newline" => info.newline = Some(String::from_utf8_lossy(&data).into_owned()),
            "vendor-id" => {
                info.vendor = (|| {
                    Some((
                        audit::observe(d.string(), "sftp", "parse_version", file!(), line!())?,
                        audit::observe(d.string(), "sftp", "parse_version", file!(), line!())?,
                        audit::observe(d.string(), "sftp", "parse_version", file!(), line!())?,
                    ))
                })();
            }
            _ => {}
        }
        info.extensions.push((name, data));
    }
    Some(info)
}



fn draft_packet(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(9 + body.len());
    p.extend_from_slice(&((5 + body.len()) as u32).to_be_bytes());
    p.push(kind);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(body);
    p
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealpathControl {
    NoCheck = 1,
    StatIf = 2,
    StatAlways = 3,
}


pub const LOCK_READ: u32 = 0x40;
pub const LOCK_WRITE: u32 = 0x80;
pub const LOCK_DELETE: u32 = 0x100;
pub const LOCK_ADVISORY: u32 = 0x200;

pub struct V6Client {
    pub info: ServerInfo,
    next_id: AtomicU32,
    writer: Mutex<WriteHalf<Stream>>,
    waiters: Waiters,
    reader: tokio::task::JoinHandle<()>,
    
    
    
    
    to_close: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl Drop for V6Client {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

async fn read_frame(r: &mut ReadHalf<Stream>) -> std::io::Result<Vec<u8>> {
    let len = audit::observe(r.read_u32().await, "sftp", "read_frame", file!(), line!())?;
    if len == 0 || len > MAX_PACKET {
        return audit::observe(
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("sftp packet length {len}"),
            )),
            "sftp",
            "read_frame",
            file!(),
            line!(),
        );
    }
    let mut frame = vec![0u8; 4 + len as usize];
    frame[..4].copy_from_slice(&len.to_be_bytes());
    audit::observe(
        r.read_exact(&mut frame[4..]).await,
        "sftp",
        "read_frame",
        file!(),
        line!(),
    )?;
    Ok(frame)
}

fn proto(msg: impl Into<String>) -> TransportError {
    TransportError::Protocol(msg.into())
}


fn status_error(op: &'static str, path: &str, code: i32, message: String) -> TransportError {
    let text = if message.is_empty() {
        format!("status {code}")
    } else {
        message
    };
    let kind = match code {
        2 | 10 => SftpErrorKind::NotFound,
        3 => SftpErrorKind::PermissionDenied,
        8 => SftpErrorKind::Unsupported,
        6 | 7 => SftpErrorKind::Connection(text),
        5 => SftpErrorKind::Protocol(text),
        _ => SftpErrorKind::Failure(text),
    };
    TransportError::Sftp {
        op,
        path: path.to_string(),
        kind,
    }
}

impl V6Client {
    
    pub async fn connect(stream: Stream, min: u32, max: u32) -> Result<V6Client> {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let io = |e: std::io::Error| proto(format!("sftp: {e}"));
        audit::observe(
            audit::observe(
                wr.write_all(&codec::pack_init(max)).await.map_err(io),
                "sftp",
                "connect",
                file!(),
                line!(),
            ),
            "sftp",
            "connect",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                wr.flush().await.map_err(io),
                "sftp",
                "connect",
                file!(),
                line!(),
            ),
            "sftp",
            "connect",
            file!(),
            line!(),
        )?;
        let frame = audit::observe(
            audit::observe(
                read_frame(&mut rd).await.map_err(io),
                "sftp",
                "connect",
                file!(),
                line!(),
            ),
            "sftp",
            "connect",
            file!(),
            line!(),
        )?;
        if frame.get(4) != Some(&codec::SSH_FXP_VERSION) {
            return audit::observe(
                Err(proto("sftp: the server did not answer INIT with VERSION")),
                "sftp",
                "connect",
                file!(),
                line!(),
            );
        }
        let info = audit::observe(
            parse_version(&frame[5..]).ok_or_else(|| proto("sftp: malformed VERSION packet")),
            "sftp",
            "connect",
            file!(),
            line!(),
        )?;
        if info.version < min || info.version > max {
            return audit::observe(
                Err(proto(format!(
                    "sftp: the server speaks version {}, outside the profile's {min}-{max}",
                    info.version
                ))),
                "sftp",
                "connect",
                file!(),
                line!(),
            );
        }
        let version = info.version;
        let waiters: Waiters = Arc::default();
        let routes = waiters.clone();
        let reader = tokio::spawn(async move {
            while let Ok(frame) = read_frame(&mut rd).await {
                let Ok(reply) = codec::unpack(&frame, version) else {
                    continue;
                };
                let id = match &reply {
                    Reply::Status { id, .. }
                    | Reply::Handle { id, .. }
                    | Reply::Data { id, .. }
                    | Reply::Name { id, .. }
                    | Reply::Attrs { id, .. } => *id,
                    Reply::Version(_) => continue,
                };
                let waiter = crate::client::lock(&routes).remove(&id);
                if let Some(w) = waiter {
                    let _ = w.send(reply);
                }
            }
            
            crate::client::lock(&routes).clear();
        });
        Ok(V6Client {
            info,
            next_id: AtomicU32::new(1),
            writer: Mutex::new(wr),
            waiters,
            reader,
            to_close: std::sync::Mutex::new(Vec::new()),
        })
    }

    pub fn version(&self) -> u32 {
        self.info.version
    }

    async fn call(
        &self,
        op: &'static str,
        path: &str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<Reply> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        crate::client::lock(&self.waiters)
            .insert(id, tx);
        let packet = build(id);
        {
            let mut w = self.writer.lock().await;
            let lost = |e: std::io::Error| TransportError::Sftp {
                op,
                path: path.to_string(),
                kind: SftpErrorKind::Connection(e.to_string()),
            };
            audit::observe(
                audit::observe(
                    w.write_all(&packet).await.map_err(lost),
                    "sftp",
                    "call",
                    file!(),
                    line!(),
                ),
                "sftp",
                "call",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    w.flush().await.map_err(lost),
                    "sftp",
                    "call",
                    file!(),
                    line!(),
                ),
                "sftp",
                "call",
                file!(),
                line!(),
            )?;
        }
        audit::observe(
            rx.await.map_err(|_| TransportError::Sftp {
                op,
                path: path.to_string(),
                kind: SftpErrorKind::Connection("the SFTP channel closed".into()),
            }),
            "sftp",
            "call",
            file!(),
            line!(),
        )
    }

    
    async fn ok(
        &self,
        op: &'static str,
        path: &str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<()> {
        match audit::observe(
            self.call(op, path, build).await,
            "sftp",
            "ok",
            file!(),
            line!(),
        )? {
            Reply::Status { code: 0, .. } => Ok(()),
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error(op, path, code, message)),
                "sftp",
                "ok",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp {op}: unexpected {other:?}"))),
                "sftp",
                "ok",
                file!(),
                line!(),
            ),
        }
    }

    async fn attrs(
        &self,
        op: &'static str,
        path: &str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<Attrs> {
        match audit::observe(
            self.call(op, path, build).await,
            "sftp",
            "attrs",
            file!(),
            line!(),
        )? {
            Reply::Attrs { attrs, .. } => Ok(attrs),
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error(op, path, code, message)),
                "sftp",
                "attrs",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp {op}: unexpected {other:?}"))),
                "sftp",
                "attrs",
                file!(),
                line!(),
            ),
        }
    }

    async fn handle(
        &self,
        op: &'static str,
        path: &str,
        build: impl FnOnce(u32) -> Vec<u8>,
    ) -> Result<Vec<u8>> {
        match audit::observe(
            self.call(op, path, build).await,
            "sftp",
            "handle",
            file!(),
            line!(),
        )? {
            Reply::Handle { handle, .. } => Ok(handle),
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error(op, path, code, message)),
                "sftp",
                "handle",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp {op}: unexpected {other:?}"))),
                "sftp",
                "handle",
                file!(),
                line!(),
            ),
        }
    }

    
    fn wanted(&self) -> u32 {
        match self.version() {
            4 => codec::ATTR_MASK_V4,
            5 => codec::ATTR_MASK_V5,
            _ => codec::ATTR_MASK_V6,
        }
    }

    pub async fn stat(&self, path: &str) -> Result<Attrs> {
        let (v, w) = (self.version(), self.wanted());
        self.attrs("stat", path, |id| {
            codec::pack_stat(id, codec::SSH_FXP_STAT, path.as_bytes(), w, v)
        })
        .await
    }

    pub async fn lstat(&self, path: &str) -> Result<Attrs> {
        let (v, w) = (self.version(), self.wanted());
        self.attrs("lstat", path, |id| {
            codec::pack_stat(id, codec::SSH_FXP_LSTAT, path.as_bytes(), w, v)
        })
        .await
    }

    pub async fn fstat(&self, handle: &[u8]) -> Result<Attrs> {
        let (v, w) = (self.version(), self.wanted());
        self.attrs("fstat", "", |id| {
            codec::pack_stat(id, codec::SSH_FXP_FSTAT, handle, w, v)
        })
        .await
    }

    
    
    
    pub async fn realpath(
        &self,
        path: &str,
        control: Option<RealpathControl>,
        compose: &[&str],
    ) -> Result<(String, Attrs)> {
        let v6 = self.version() >= 6;
        let reply = audit::observe(
            self.call("realpath", path, |id| {
                let mut p = codec::pack_string(id, codec::SSH_FXP_REALPATH, path.as_bytes());
                
                
                
                if v6 {
                    p.push(control.unwrap_or(RealpathControl::NoCheck) as u8);
                    for c in compose {
                        put_string(&mut p, c.as_bytes());
                    }
                    let len = (p.len() - 4) as u32;
                    p[..4].copy_from_slice(&len.to_be_bytes());
                }
                p
            })
            .await,
            "sftp",
            "realpath",
            file!(),
            line!(),
        )?;
        match reply {
            Reply::Name { mut entries, .. } if !entries.is_empty() => {
                let e = entries.swap_remove(0);
                Ok((e.name, e.attrs))
            }
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error("realpath", path, code, message)),
                "sftp",
                "realpath",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp realpath: unexpected {other:?}"))),
                "sftp",
                "realpath",
                file!(),
                line!(),
            ),
        }
    }

    
    async fn close_dropped(&self) {
        let pending: Vec<_> =
            std::mem::take(&mut *crate::client::lock(&self.to_close));
        for h in pending {
            let _ = self.close(&h).await;
        }
    }

    
    pub fn close_later(&self, handle: Vec<u8>) {
        crate::client::lock(&self.to_close)
            .push(handle);
    }

    pub async fn open_dir(&self, path: &str) -> Result<Vec<u8>> {
        self.close_dropped().await;
        self.handle("opendir", path, |id| {
            codec::pack_string(id, codec::SSH_FXP_OPENDIR, path.as_bytes())
        })
        .await
    }

    
    pub async fn read_dir(
        &self,
        handle: &[u8],
        path: &str,
    ) -> Result<Option<Vec<codec::NameEntry>>> {
        match audit::observe(
            self.call("readdir", path, |id| {
                codec::pack_string(id, codec::SSH_FXP_READDIR, handle)
            })
            .await,
            "sftp",
            "read_dir",
            file!(),
            line!(),
        )? {
            Reply::Name { entries, .. } => Ok(Some(entries)),
            Reply::Status {
                code: codec::FX_EOF,
                ..
            } => Ok(None),
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error("readdir", path, code, message)),
                "sftp",
                "read_dir",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp readdir: unexpected {other:?}"))),
                "sftp",
                "read_dir",
                file!(),
                line!(),
            ),
        }
    }

    pub async fn close(&self, handle: &[u8]) -> Result<()> {
        self.ok("close", "", |id| {
            codec::pack_string(id, codec::SSH_FXP_CLOSE, handle)
        })
        .await
    }

    
    pub async fn list(&self, path: &str) -> Result<Vec<codec::NameEntry>> {
        let h = audit::observe(self.open_dir(path).await, "sftp", "list", file!(), line!())?;
        let mut out = Vec::new();
        let result = async {
            while let Some(batch) = audit::observe(
                self.read_dir(&h, path).await,
                "sftp",
                "list",
                file!(),
                line!(),
            )? {
                out.extend(batch);
            }
            Ok::<_, TransportError>(())
        }
        .await;
        let _ = self.close(&h).await;
        result.map(|_| out)
    }

    
    
    pub async fn open(
        &self,
        path: &str,
        access: u32,
        flags: u32,
        attrs: &Attrs,
    ) -> Result<Vec<u8>> {
        self.close_dropped().await;
        let v = self.version();
        let pflags = if v <= 4 { pflags_for(access, flags) } else { 0 };
        self.handle("open", path, |id| {
            codec::pack_open(id, path, pflags, access, flags, attrs, v)
        })
        .await
    }

    
    pub async fn read(&self, handle: &[u8], offset: u64, len: u32) -> Result<Option<Vec<u8>>> {
        match audit::observe(
            self.call("read", "", |id| codec::pack_read(id, handle, offset, len))
                .await,
            "sftp",
            "read",
            file!(),
            line!(),
        )? {
            Reply::Data { data, .. } => Ok(Some(data)),
            Reply::Status {
                code: codec::FX_EOF,
                ..
            } => Ok(None),
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error("read", "", code, message)),
                "sftp",
                "read",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp read: unexpected {other:?}"))),
                "sftp",
                "read",
                file!(),
                line!(),
            ),
        }
    }

    pub async fn write(&self, handle: &[u8], offset: u64, data: &[u8]) -> Result<()> {
        self.ok("write", "", |id| {
            codec::pack_write(id, handle, offset, data)
        })
        .await
    }

    pub async fn remove(&self, path: &str) -> Result<()> {
        self.ok("remove", path, |id| {
            codec::pack_string(id, codec::SSH_FXP_REMOVE, path.as_bytes())
        })
        .await
    }

    pub async fn rmdir(&self, path: &str) -> Result<()> {
        self.ok("rmdir", path, |id| {
            codec::pack_string(id, codec::SSH_FXP_RMDIR, path.as_bytes())
        })
        .await
    }

    pub async fn mkdir(&self, path: &str, attrs: &Attrs) -> Result<()> {
        let v = self.version();
        self.ok("mkdir", path, |id| {
            codec::pack_attrs_request(id, codec::SSH_FXP_MKDIR, path.as_bytes(), attrs, v)
        })
        .await
    }

    pub async fn setstat(&self, path: &str, attrs: &Attrs) -> Result<()> {
        let v = self.version();
        self.ok("setstat", path, |id| {
            codec::pack_attrs_request(id, codec::SSH_FXP_SETSTAT, path.as_bytes(), attrs, v)
        })
        .await
    }

    
    pub async fn rename(&self, from: &str, to: &str, flags: u32) -> Result<()> {
        let v = self.version();
        self.ok("rename", from, |id| {
            codec::pack_rename(id, from, to, flags, v)
        })
        .await
    }

    pub async fn readlink(&self, path: &str) -> Result<String> {
        match audit::observe(
            self.call("readlink", path, |id| {
                codec::pack_string(id, codec::SSH_FXP_READLINK, path.as_bytes())
            })
            .await,
            "sftp",
            "readlink",
            file!(),
            line!(),
        )? {
            Reply::Name { mut entries, .. } if !entries.is_empty() => {
                Ok(entries.swap_remove(0).name)
            }
            Reply::Status { code, message, .. } => audit::observe(
                Err(status_error("readlink", path, code, message)),
                "sftp",
                "readlink",
                file!(),
                line!(),
            ),
            other => audit::observe(
                Err(proto(format!("sftp readlink: unexpected {other:?}"))),
                "sftp",
                "readlink",
                file!(),
                line!(),
            ),
        }
    }

    
    
    
    
    
    
    
    
    
    
    
    pub async fn symlink(&self, target: &str, link_path: &str) -> Result<()> {
        if self.version() >= 6 {
            return self.link(target, link_path, true).await;
        }
        let (first, second) = if self.symlink_in_draft_order() {
            (link_path, target)
        } else {
            (target, link_path)
        };
        
        self.ok("symlink", link_path, |id| {
            codec::pack_symlink(id, first, second)
        })
        .await
    }

    
    
    
    
    async fn link(&self, existing: &str, new_link: &str, symbolic: bool) -> Result<()> {
        let op = if symbolic { "symlink" } else { "link" };
        let (a, b) = if self.vendor_is("org.apache.sshd", "") {
            (new_link, existing)
        } else {
            (existing, new_link)
        };
        
        self.ok(op, new_link, |id| codec::pack_link(id, a, b, symbolic))
            .await
    }

    
    fn symlink_in_draft_order(&self) -> bool {
        self.vendor_is("", "AsyncSSH")
    }

    
    
    fn vendor_is(&self, vendor: &str, product: &str) -> bool {
        self.info.vendor.as_ref().is_some_and(|(v, p, _)| {
            (vendor.is_empty() || v == vendor) && (product.is_empty() || p == product)
        })
    }

    
    pub async fn hard_link(&self, existing: &str, new_link: &str) -> Result<()> {
        if self.version() < 6 {
            return audit::observe(
                Err(status_error(
                    "link",
                    new_link,
                    codec::FX_OP_UNSUPPORTED,
                    String::new(),
                )),
                "sftp",
                "hard_link",
                file!(),
                line!(),
            );
        }
        self.link(existing, new_link, false).await
    }

    
    pub async fn block(
        &self,
        handle: &[u8],
        offset: u64,
        length: u64,
        lock_mask: u32,
    ) -> Result<()> {
        if self.version() < 6 {
            return audit::observe(
                Err(status_error(
                    "block",
                    "",
                    codec::FX_OP_UNSUPPORTED,
                    String::new(),
                )),
                "sftp",
                "block",
                file!(),
                line!(),
            );
        }
        let mut body = Vec::new();
        put_string(&mut body, handle);
        body.extend_from_slice(&offset.to_be_bytes());
        body.extend_from_slice(&length.to_be_bytes());
        body.extend_from_slice(&lock_mask.to_be_bytes());
        self.ok("block", "", |id| {
            draft_packet(codec::SSH_FXP_BLOCK, id, &body)
        })
        .await
    }

    
    pub async fn unblock(&self, handle: &[u8], offset: u64, length: u64) -> Result<()> {
        if self.version() < 6 {
            return audit::observe(
                Err(status_error(
                    "unblock",
                    "",
                    codec::FX_OP_UNSUPPORTED,
                    String::new(),
                )),
                "sftp",
                "unblock",
                file!(),
                line!(),
            );
        }
        let mut body = Vec::new();
        put_string(&mut body, handle);
        body.extend_from_slice(&offset.to_be_bytes());
        body.extend_from_slice(&length.to_be_bytes());
        self.ok("unblock", "", |id| {
            draft_packet(codec::SSH_FXP_UNBLOCK, id, &body)
        })
        .await
    }
}


fn pflags_for(access: u32, flags: u32) -> u32 {
    let mut p = 0;
    if access & codec::ACE4_READ_DATA != 0 {
        p |= codec::FXF_READ;
    }
    if access & (codec::ACE4_WRITE_DATA | codec::ACE4_APPEND_DATA) != 0 {
        p |= codec::FXF_WRITE;
    }
    if access & codec::ACE4_APPEND_DATA != 0 || flags & codec::FXF_ACCESS_APPEND_DATA != 0 {
        p |= codec::FXF_APPEND;
    }
    match flags & 0x7 {
        codec::FXF_CREATE_NEW => p |= codec::FXF_CREAT | codec::FXF_EXCL,
        codec::FXF_CREATE_TRUNCATE => p |= codec::FXF_CREAT | codec::FXF_TRUNC,
        codec::FXF_OPEN_OR_CREATE => p |= codec::FXF_CREAT,
        codec::FXF_TRUNCATE_EXISTING => p |= codec::FXF_TRUNC,
        _ => {}
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(out: &mut Vec<u8>, v: &[u8]) {
        put_string(out, v);
    }

    #[test]
    fn version_extensions_are_parsed_per_the_drafts() {
        let mut supported2 = Vec::new();
        for v in [0x8000_fffd_u32, 0x7, 0x3ff, 0x1f01ff, 262_144] {
            supported2.extend_from_slice(&v.to_be_bytes());
        }
        supported2.extend_from_slice(&0x1u16.to_be_bytes());
        supported2.extend_from_slice(&0x3u16.to_be_bytes());
        supported2.extend_from_slice(&0u32.to_be_bytes());
        supported2.extend_from_slice(&1u32.to_be_bytes());
        s(&mut supported2, b"check-file");
        let mut body = 6u32.to_be_bytes().to_vec();
        s(&mut body, b"supported2");
        s(&mut body, &supported2);
        s(&mut body, b"acl-supported");
        s(&mut body, &7u32.to_be_bytes());
        s(&mut body, b"newline");
        s(&mut body, b"\n");
        s(&mut body, b"versions");
        s(&mut body, b"3,4,5,6");
        let info = parse_version(&body).expect("parse");
        assert_eq!(info.version, 6);
        let sup = info.supported.expect("supported2");
        assert_eq!(
            (sup.attribute_mask, sup.max_read_size, sup.block_vector),
            (0x8000_fffd, 262_144, 3)
        );
        assert_eq!(sup.extension_names, ["check-file"]);
        assert_eq!(info.acl_capabilities, Some(7));
        assert_eq!(info.newline.as_deref(), Some("\n"));
        assert_eq!(info.versions.as_deref(), Some("3,4,5,6"));
        assert!(
            parse_version(&body[..body.len() - 2]).is_none(),
            "truncated"
        );

        
        let mut sup = Vec::new();
        for v in [0xad_u32, 0, 0x187, 0x1f, 0, 2] {
            sup.extend_from_slice(&v.to_be_bytes());
        }
        s(&mut sup, b"check-file");
        s(&mut sup, b"copy-data");
        let mut v5 = 5u32.to_be_bytes().to_vec();
        s(&mut v5, b"supported");
        s(&mut v5, &sup);
        let sup = parse_version(&v5)
            .expect("ProFTPD v5")
            .supported
            .expect("supported");
        assert_eq!((sup.attribute_mask, sup.open_flags), (0xad, 0x187));
        assert_eq!(sup.extension_names, ["check-file", "copy-data"]);
        
        let mut junk = 6u32.to_be_bytes().to_vec();
        s(&mut junk, b"supported2");
        s(&mut junk, &[1, 2, 3]);
        let info = parse_version(&junk).expect("junk tolerated");
        assert_eq!((info.version, info.supported), (6, None));
    }

    #[test]
    fn v4_pflags_match_the_v5_open_form() {
        use codec::*;
        assert_eq!(pflags_for(ACE4_READ_DATA, FXF_OPEN_EXISTING), FXF_READ);
        assert_eq!(
            pflags_for(ACE4_WRITE_DATA, FXF_CREATE_TRUNCATE),
            FXF_WRITE | FXF_CREAT | FXF_TRUNC
        );
        assert_eq!(
            pflags_for(ACE4_WRITE_DATA, FXF_CREATE_NEW),
            FXF_WRITE | FXF_CREAT | FXF_EXCL
        );
    }

    #[test]
    fn block_packet_follows_draft_13() {
        let mut body = Vec::new();
        put_string(&mut body, b"h1");
        body.extend_from_slice(&10u64.to_be_bytes());
        body.extend_from_slice(&5u64.to_be_bytes());
        body.extend_from_slice(&LOCK_WRITE.to_be_bytes());
        let p = draft_packet(codec::SSH_FXP_BLOCK, 9, &body);
        assert_eq!(
            u32::from_be_bytes(p[..4].try_into().unwrap()) as usize,
            p.len() - 4
        );
        assert_eq!(p[4], 22);
        assert_eq!(&p[5..9], &9u32.to_be_bytes());
        assert_eq!(&p[9..15], &[0, 0, 0, 2, b'h', b'1']);
    }
}

type Fut<T> = std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<T>> + Send>>;


const IO_CHUNK: u32 = 32 * 1024;

fn io_err(e: TransportError) -> std::io::Error {
    std::io::Error::other(e)
}



pub struct V6File {
    client: Arc<V6Client>,
    handle: Arc<Vec<u8>>,
    pos: u64,
    leftover: Vec<u8>,
    read: Option<Fut<Option<Vec<u8>>>>,
    write: Option<(Fut<()>, usize)>,
    seek: Option<Fut<u64>>,
    close: Option<Fut<()>>,
    closed: bool,
}

impl V6File {
    pub fn new(client: Arc<V6Client>, handle: Vec<u8>, pos: u64) -> Self {
        V6File {
            client,
            handle: Arc::new(handle),
            pos,
            leftover: Vec::new(),
            read: None,
            write: None,
            seek: None,
            close: None,
            closed: false,
        }
    }
}

impl Drop for V6File {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        
        self.client.close_later(self.handle.as_ref().clone());
    }
}

use std::task::{ready, Context, Poll};

impl tokio::io::AsyncRead for V6File {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.leftover.is_empty() {
            if this.read.is_none() {
                let (c, h, pos) = (this.client.clone(), this.handle.clone(), this.pos);
                let want = (buf.remaining() as u32).clamp(1, IO_CHUNK);
                this.read = Some(Box::pin(async move {
                    audit::observe(
                        c.read(&h, pos, want).await.map_err(io_err),
                        "sftp",
                        "poll_read",
                        file!(),
                        line!(),
                    )
                }));
            }
            let Some(read) = this.read.as_mut() else {
                return Poll::Ready(Err(std::io::Error::other("missing SFTP read future")));
            };
            let got = ready!(read.as_mut().poll(cx));
            this.read = None;
            match audit::observe(got, "sftp", "poll_read", file!(), line!())? {
                None => return Poll::Ready(Ok(())),
                Some(data) => {
                    this.pos += data.len() as u64;
                    this.leftover = data;
                }
            }
        }
        let n = this.leftover.len().min(buf.remaining());
        buf.put_slice(&this.leftover[..n]);
        this.leftover.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for V6File {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if this.write.is_none() {
            let n = buf.len().min(IO_CHUNK as usize);
            let (c, h, pos, data) = (
                this.client.clone(),
                this.handle.clone(),
                this.pos,
                buf[..n].to_vec(),
            );
            this.write = Some((
                Box::pin(async move {
                    audit::observe(
                        c.write(&h, pos, &data).await.map_err(io_err),
                        "sftp",
                        "poll_write",
                        file!(),
                        line!(),
                    )
                }),
                n,
            ));
        }
        let Some((fut, n)) = this.write.as_mut() else {
            return Poll::Ready(Err(std::io::Error::other("missing SFTP write future")));
        };
        let n = *n;
        let r = ready!(fut.as_mut().poll(cx));
        this.write = None;
        audit::observe(r, "sftp", "poll_write", file!(), line!())?;
        this.pos += n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if let Some((fut, n)) = this.write.as_mut() {
            let n = *n;
            let r = ready!(fut.as_mut().poll(cx));
            this.write = None;
            audit::observe(r, "sftp", "poll_flush", file!(), line!())?;
            this.pos += n as u64;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        audit::observe(
            ready!(self.as_mut().poll_flush(cx)),
            "sftp",
            "poll_shutdown",
            file!(),
            line!(),
        )?;
        let this = &mut *self;
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        if this.close.is_none() {
            let (c, h) = (this.client.clone(), this.handle.clone());
            this.close = Some(Box::pin(async move {
                audit::observe(
                    c.close(&h).await.map_err(io_err),
                    "sftp",
                    "poll_shutdown",
                    file!(),
                    line!(),
                )
            }));
        }
        let Some(close) = this.close.as_mut() else {
            return Poll::Ready(Err(std::io::Error::other("missing SFTP close future")));
        };
        let r = ready!(close.as_mut().poll(cx));
        this.close = None;
        this.closed = true;
        Poll::Ready(r)
    }
}

impl tokio::io::AsyncSeek for V6File {
    fn start_seek(
        mut self: std::pin::Pin<&mut Self>,
        position: std::io::SeekFrom,
    ) -> std::io::Result<()> {
        let this = &mut *self;
        this.leftover.clear();
        match position {
            std::io::SeekFrom::Start(n) => this.pos = n,
            std::io::SeekFrom::Current(d) => {
                this.pos = audit::observe(
                    this.pos
                        .checked_add_signed(d)
                        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput)),
                    "sftp",
                    "start_seek",
                    file!(),
                    line!(),
                )?
            }
            std::io::SeekFrom::End(d) => {
                let (c, h) = (this.client.clone(), this.handle.clone());
                this.seek = Some(Box::pin(async move {
                    let size = audit::observe(
                        audit::observe(
                            c.fstat(&h).await.map_err(io_err),
                            "sftp",
                            "start_seek",
                            file!(),
                            line!(),
                        ),
                        "sftp",
                        "start_seek",
                        file!(),
                        line!(),
                    )?
                    .size
                    .unwrap_or(0);
                    size.checked_add_signed(d)
                        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
                }));
            }
        }
        Ok(())
    }

    fn poll_complete(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<u64>> {
        let this = &mut *self;
        if let Some(fut) = this.seek.as_mut() {
            let r = ready!(fut.as_mut().poll(cx));
            this.seek = None;
            this.pos = audit::observe(r, "sftp", "poll_complete", file!(), line!())?;
        }
        Poll::Ready(Ok(this.pos))
    }
}



pub fn parse_versions(text: &str) -> std::result::Result<(u32, u32), String> {
    let t = text.trim();
    let bad = || format!("{text:?} is not an SFTP version range like 3-6");
    let (a, b) = t.split_once('-').unwrap_or((t, t));
    let (min, max): (u32, u32) = (
        audit::observe(
            audit::observe(
                a.trim().parse().map_err(|_| bad()),
                "sftp",
                "parse_versions",
                file!(),
                line!(),
            ),
            "sftp",
            "parse_versions",
            file!(),
            line!(),
        )?,
        audit::observe(
            audit::observe(
                b.trim().parse().map_err(|_| bad()),
                "sftp",
                "parse_versions",
                file!(),
                line!(),
            ),
            "sftp",
            "parse_versions",
            file!(),
            line!(),
        )?,
    );
    if !(3..=6).contains(&min) || !(3..=6).contains(&max) || min > max {
        return audit::observe(Err(bad()), "sftp", "parse_versions", file!(), line!());
    }
    Ok((min, max))
}

#[cfg(test)]
mod version_tests {
    #[test]
    fn version_ranges_parse_like_the_sftp_tab_shows_them() {
        assert_eq!(super::parse_versions("3-6"), Ok((3, 6)));
        assert_eq!(super::parse_versions(" 4 - 6 "), Ok((4, 6)));
        assert_eq!(super::parse_versions("5"), Ok((5, 5)));
        for bad in ["", "2-6", "3-7", "6-3", "x", "3-"] {
            assert!(super::parse_versions(bad).is_err(), "{bad:?}");
        }
    }
}

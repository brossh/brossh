





use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;


pub const PASSWORD: &str = "right";

pub const BANNER: &str = "Authorized use only. BroSSH test server.\n";

pub const SFTP_SERVER: &str = "/usr/lib/openssh/sftp-server";

#[derive(Clone, Default)]
struct Server {
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    
    shells: Arc<Mutex<std::collections::HashSet<ChannelId>>>,
    
    home: Option<Arc<std::path::PathBuf>>,
    real_shell: bool,
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(Some(BANNER.to_string()))
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels
            .lock()
            .expect("lock")
            .insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        _cols: u32,
        _rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        Ok(())
    }

    
    async fn channel_close(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().expect("lock").remove(&id);
        self.shells.lock().expect("lock").remove(&id);
        session.close(id)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.lock().expect("lock").remove(&id);
        if self.real_shell {
            let channel = channel.expect("shell channel");
            let mut child = tokio::process::Command::new("script")
                .args(["--quiet", "--flush", "--return", "--command", "/bin/bash --noprofile --norc -i", "/dev/null"])
                .env("PS1", "fixture@localhost:/tmp$ ")
                .env("HISTFILE", "/dev/null")
                .env("TERM", "xterm")
                .current_dir(self.home.as_deref().expect("shell home"))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true).spawn().expect("spawn fixture PTY shell");
            session.channel_success(id)?;
            tokio::spawn(async move {
                let mut stdin = child.stdin.take().expect("stdin");
                let mut stdout = child.stdout.take().expect("stdout");
                let (mut rx, mut tx) = tokio::io::split(channel.into_stream());
                tokio::select! {
                    _ = tokio::io::copy(&mut rx, &mut stdin) => {},
                    _ = tokio::io::copy(&mut stdout, &mut tx) => {},
                }
                drop(stdin);
                let _ = child.kill().await;
                let _ = child.wait().await;
            });
            return Ok(());
        }
        self.shells.lock().expect("lock").insert(id);
        session.channel_success(id)?;
        session.data(id, b"READY\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.shells.lock().expect("lock").contains(&id) {
            return Ok(());
        }
        
        if data == b"exit\n" || data == b"exit\r" {
            session.exit_status_request(id, 0)?;
            session.eof(id)?;
            session.close(id)?;
            return Ok(());
        }
        let mut out = b"ECHO:".to_vec();
        out.extend_from_slice(data);
        session.data(id, out)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        id: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shells.lock().expect("lock").contains(&id) {
            session.data(id, format!("SIZE {cols}x{rows}\n").into_bytes())?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.lock().expect("lock").remove(&id);
        let (Some(channel), "sftp") = (channel, name) else {
            session.channel_failure(id)?;
            return Ok(());
        };
        serve_sftp(channel, id, session, self.home.clone())
    }

    
    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.lock().expect("lock").remove(&id);
        match (channel, data == SFTP_SERVER.as_bytes()) {
            (Some(channel), true) => serve_sftp(channel, id, session, self.home.clone()),
            _ => {
                session.channel_failure(id)?;
                Ok(())
            }
        }
    }
}

fn serve_sftp(
    channel: Channel<Msg>,
    id: ChannelId,
    session: &mut Session,
    home: Option<Arc<std::path::PathBuf>>,
) -> Result<(), russh::Error> {
    {
        let mut cmd = tokio::process::Command::new(sftp_server_binary().unwrap_or(SFTP_SERVER));
        if let Some(home) = home {
            cmd.arg("-d").arg(home.as_os_str());
        }
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn sftp-server");
        session.channel_success(id)?;
        tokio::spawn(async move {
            let mut stdin = child.stdin.take().expect("stdin");
            let mut stdout = child.stdout.take().expect("stdout");
            let (mut rx, mut tx) = tokio::io::split(channel.into_stream());
            let up = async { tokio::io::copy(&mut rx, &mut stdin).await };
            let down = async {
                let r = tokio::io::copy(&mut stdout, &mut tx).await;
                let _ = tx.shutdown().await;
                r
            };
            let _ = tokio::join!(up, down);
            let _ = child.wait().await;
        });
        Ok(())
    }
}


pub fn sftp_server_available() -> bool {
    sftp_server_binary().is_some()
}


pub async fn spawn_server() -> u16 {
    spawn(None, false).await
}


pub async fn spawn_server_with_home(home: &std::path::Path) -> u16 {
    spawn(Some(Arc::new(home.to_path_buf())), false).await
}

/// A real local bash PTY for integration tests; requires util-linux `script`.
pub async fn spawn_shell_server(home: &std::path::Path) -> u16 {
    spawn(Some(Arc::new(home.to_path_buf())), true).await
}

async fn spawn(home: Option<Arc<std::path::PathBuf>>, real_shell: bool) -> u16 {
    let config = Arc::new(russh::server::Config {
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
            let server = Server {
                home: home.clone(),
                real_shell,
                ..Server::default()
            };
            tokio::spawn(async move {
                if let Ok(s) = russh::server::run_stream(config, stream, server).await {
                    let _ = s.await;
                }
            });
        }
    });
    port
}


fn sftp_server_binary() -> Option<&'static str> {
    [SFTP_SERVER, "/usr/lib/ssh/sftp-server"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
}

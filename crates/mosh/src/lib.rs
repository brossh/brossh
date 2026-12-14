

use mosh_rs::{Base64Key, HostEvent, MoshSession};
use ssh_transport::SshSession;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub key: String,
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}


pub fn server_command(server: &str, udp_port: Option<&str>) -> String {
    let server = if server.trim().is_empty() { "mosh-server" } else { server.trim() };
    let mut cmd = format!("exec {server} new -s -c 256 -l LANG=en_US.UTF-8");
    if let Some(port) = udp_port.map(str::trim).filter(|p| !p.is_empty()) {
        cmd.push_str(&format!(" -p {}", shell_quote(port)));
    }
    let script = format!(
        "[ -n \"$SSH_CONNECTION\" ] && printf '\\nMOSH SSH_CONNECTION %s\\n' \"$SSH_CONNECTION\"; {cmd}"
    );
    format!("sh -c {}", shell_quote(&script))
}



pub fn parse_connect(output: &str, fallback_host: &str) -> Result<Endpoint, String> {
    let mut connect = None;
    let mut ip = None;
    let mut ssh_ip = None;
    for line in output.lines().map(str::trim) {
        let mut words = line.split_whitespace();
        if words.next() != Some("MOSH") {
            continue;
        }
        match words.next() {
            Some("CONNECT") => {
                let port = words.next().and_then(|p| p.parse::<u16>().ok()).filter(|p| *p != 0);
                let key = words.next();
                match (port, key) {
                    (Some(port), Some(key)) => {
                        Base64Key::from_printable(key).map_err(|e| format!("bad MOSH_KEY: {e}"))?;
                        connect = Some((port, key.to_string()));
                    }
                    _ => return Err(format!("malformed mosh-server line: {line}")),
                }
            }
            Some("IP") => ip = words.next().map(str::to_string),
            Some("SSH_CONNECTION") => ssh_ip = words.nth(2).map(str::to_string),
            _ => {}
        }
    }
    let (port, key) = connect.ok_or_else(|| "mosh-server did not print MOSH CONNECT".to_string())?;
    let host = ip.or(ssh_ip).unwrap_or_else(|| fallback_host.to_string());
    Ok(Endpoint { host, port, key })
}


pub async fn bootstrap(
    session: &SshSession,
    server: &str,
    udp_port: Option<&str>,
    fallback_host: &str,
) -> Result<Endpoint, String> {
    let out = session
        .exec(&server_command(server, udp_port))
        .await
        .map_err(|e| format!("mosh-server: {e}"))?;
    let stdout = out.stdout_lossy();
    parse_connect(&stdout, fallback_host).map_err(|e| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr = stderr.trim();
        if stderr.is_empty() { e } else { format!("{e}: {stderr}") }
    })
}

enum Command {
    Input(Vec<u8>),
    Resize(u16, u16),
    Shutdown,
}

#[derive(Default)]
struct State {
    screen: String,
    title: Option<String>,
    error: Option<String>,
}

pub struct MoshClient {
    pub endpoint: Endpoint,
    commands: mpsc::UnboundedSender<Command>,
    state: Arc<Mutex<State>>,
    heard: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
}

impl MoshClient {


    pub fn connect(
        endpoint: Endpoint,
        cols: u16,
        rows: u16,
        on_update: impl Fn() + Send + 'static,
    ) -> Result<Self, String> {
        let key = Base64Key::from_printable(&endpoint.key).map_err(|e| e.to_string())?;
        let mut session =
            MoshSession::connect_with_size(&endpoint.host, endpoint.port, &key, cols, rows)
                .map_err(|e| format!("mosh connect {}:{}: {e}", endpoint.host, endpoint.port))?;
        log::info!(
            "mosh: session to {}:{} from local port {:?}",
            endpoint.host,
            endpoint.port,
            session.local_port()
        );
        let (commands, mut rx) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(State::default()));
        let heard = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let (shared, heard_flag, done) = (state.clone(), heard.clone(), closed.clone());
        let target = format!("{}:{}", endpoint.host, endpoint.port);
        tokio::task::spawn_blocking(move || {
            let mut shutting = false;
            loop {
                loop {
                    match rx.try_recv() {
                        Ok(Command::Input(bytes)) => session.send_input(&bytes),
                        Ok(Command::Resize(c, r)) => session.send_resize(c.into(), r.into()),
                        Ok(Command::Shutdown) | Err(mpsc::error::TryRecvError::Disconnected) => {
                            if !shutting {
                                shutting = true;
                                session.shutdown();
                            }
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
                match session.pump() {
                    Ok(events) => {
                        if events.iter().any(|e| matches!(e, HostEvent::Bytes(_)))
                            && !heard_flag.swap(true, Ordering::AcqRel)
                        {
                            log::info!("mosh: first state received from {target}");
                        }
                    }
                    Err(e) => {
                        log::debug!("mosh: {target}: {e}");
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
                session.advance();
                let text = session.displayed_text();
                {
                    let mut s = shared.lock().unwrap();
                    if s.screen != text {
                        s.screen = text;
                        s.title = session.title();
                        drop(s);
                        on_update();
                    }
                }
                if session.finished() {
                    break;
                }
            }
            if !shutting {
                shared.lock().unwrap().error = Some("mosh-server ended the session".into());
            }
            log::info!("mosh: session to {target} closed");
            done.store(true, Ordering::Release);
            on_update();
        });
        Ok(Self { endpoint, commands, state, heard, closed })
    }

    pub fn send(&self, bytes: &[u8]) {
        let _ = self.commands.send(Command::Input(bytes.to_vec()));
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.commands.send(Command::Resize(cols, rows));
    }

    pub fn shutdown(&self) {
        let _ = self.commands.send(Command::Shutdown);
    }

    pub fn screen_text(&self) -> String {
        self.state.lock().unwrap().screen.clone()
    }

    pub fn title(&self) -> Option<String> {
        self.state.lock().unwrap().title.clone()
    }

    pub fn error(&self) -> Option<String> {
        self.state.lock().unwrap().error.clone()
    }


    pub fn heard_from_server(&self) -> bool {
        self.heard.load(Ordering::Acquire)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for MoshClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "4NeCCgvZFe2RnPgrcU1PQw";

    #[test]
    fn parses_mosh_connect() {
        let out = "\r\n\r\nMOSH CONNECT 60001 4NeCCgvZFe2RnPgrcU1PQw\r\n\r\nmosh-server (mosh 1.4.0)\r\n";
        assert_eq!(
            parse_connect(out, "example.org").unwrap(),
            Endpoint { host: "example.org".into(), port: 60001, key: KEY.into() }
        );
    }

    #[test]
    fn host_priority() {
        let ssh = format!("\nMOSH SSH_CONNECTION 10.0.0.2 51000 192.0.2.7 22\nMOSH CONNECT 60002 {KEY}\n");
        assert_eq!(parse_connect(&ssh, "jump").unwrap().host, "192.0.2.7");
        let ip = format!("MOSH IP 198.51.100.1\n{ssh}");
        assert_eq!(parse_connect(&ip, "jump").unwrap().host, "198.51.100.1");
    }

    #[test]
    fn rejects_bad_output() {
        assert!(parse_connect("mosh-server: command not found\n", "h").is_err());
        assert!(parse_connect("MOSH CONNECT 60001 short\n", "h").is_err());
        assert!(parse_connect(&format!("MOSH CONNECT 0 {KEY}\n"), "h").is_err());
        assert!(parse_connect("MOSH CONNECT abc\n", "h").is_err());
    }

    #[test]
    fn command_shape() {
        assert_eq!(
            server_command("", None),
            "sh -c '[ -n \"$SSH_CONNECTION\" ] && printf '\\''\\nMOSH SSH_CONNECTION %s\\n'\\'' \"$SSH_CONNECTION\"; exec mosh-server new -s -c 256 -l LANG=en_US.UTF-8'"
        );
        assert!(server_command("mosh-server", Some("60000:61000")).contains(
            "-l LANG=en_US.UTF-8 -p '\\''60000:61000'\\''"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sends_encrypted_datagrams_to_server() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let endpoint = Endpoint {
            host: "127.0.0.1".into(),
            port: server.local_addr().unwrap().port(),
            key: KEY.into(),
        };
        let client = MoshClient::connect(endpoint, 80, 24, || {}).unwrap();
        client.send(b"ls\r");
        let mut buf = [0u8; 2048];
        let (n, _) = server.recv_from(&mut buf).unwrap();
        let crypto = mosh_rs::Session::new(&Base64Key::from_printable(KEY).unwrap());
        let incoming = crypto.decrypt(&buf[..n]).unwrap();
        assert_eq!(incoming.direction, mosh_rs::Direction::ToServer);
        assert!(!client.heard_from_server());
        assert!(!client.is_closed());
    }
}

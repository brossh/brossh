use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::sync::mpsc;

static NEXT_ID: AtomicU64 = AtomicU64::new(1 << 63);
use crate::simple_terminal::Screen;

pub(crate) enum FileChunk {
    Data(Vec<u8>),
    Done,
    Failed(String),
}

#[derive(Default)]
pub(crate) struct FileState {
    busy: bool,
    message: String,
}

pub(crate) struct FileSender {
    picker: crate::file_pick::Picker,
    tx: mpsc::Sender<FileChunk>,
    state: Arc<Mutex<FileState>>,
}

impl FileSender {
    pub(crate) fn new() -> (Self, mpsc::Receiver<FileChunk>) {
        let (tx, rx) = mpsc::channel(1);
        (
            Self {
                picker: crate::file_pick::Picker::default(),
                tx,
                state: Arc::default(),
            },
            rx,
        )
    }

    pub(crate) fn status(&self) -> String {
        self.state.lock().unwrap().message.clone()
    }

    pub(crate) fn busy(&self) -> bool {
        self.state.lock().unwrap().busy
    }

    fn update(state: &Mutex<FileState>, ctx: &egui::Context, busy: bool, message: String) {
        let mut state = state.lock().unwrap();
        state.busy = busy;
        state.message = message;
        ctx.request_repaint();
    }

    pub(crate) fn signal(&self) -> Arc<Mutex<FileState>> {
        self.state.clone()
    }

    pub(crate) fn finished(state: &Mutex<FileState>, ctx: &egui::Context) {
        Self::update(state, ctx, false, "File sent".into());
    }

    pub(crate) fn failed(state: &Mutex<FileState>, ctx: &egui::Context, error: String) {
        Self::update(state, ctx, false, format!("File transfer failed: {error}"));
    }

    pub(crate) fn disconnected(state: &Mutex<FileState>, ctx: &egui::Context) {
        let busy = state.lock().unwrap().busy;
        if busy {
            Self::update(
                state,
                ctx,
                false,
                "File transfer interrupted: disconnected".into(),
            );
        }
    }

    pub(crate) fn ui(&mut self, ui: &mut egui::Ui, rt: &tokio::runtime::Handle, connected: bool) {
        if let Some(Some(path)) = self.picker.take() {
            if connected {
                self.send(rt, ui.ctx().clone(), path);
            } else {
                Self::update(
                    &self.state,
                    ui.ctx(),
                    false,
                    "File transfer failed: disconnected".into(),
                );
            }
        }
        let enabled = connected && !self.picker.busy() && !self.state.lock().unwrap().busy;
        if crate::theme::icon_button(
            ui,
            crate::icons::FILE_ARROW_UP,
            "Send file",
            "Send file as raw bytes",
            enabled,
        )
        .clicked()
        {
            self.picker.start(
                ui.ctx(),
                crate::file_pick::PickKind::Open,
                "Send file",
                ("All files", &[]),
                "",
            );
        }
    }

    pub(crate) fn send(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: egui::Context,
        path: std::path::PathBuf,
    ) {
        let state = self.state.clone();
        let tx = self.tx.clone();
        Self::update(&state, &ctx, true, format!("Sending {}…", path.display()));
        rt.spawn(async move {
            use tokio::io::AsyncReadExt;
            let result: std::io::Result<()> = async {
                let mut file = tokio::fs::File::open(&path).await?;
                let mut buffer = vec![0; 16 * 1024];
                loop {
                    let n = file.read(&mut buffer).await?;
                    if n == 0 {
                        break;
                    }
                    tx.send(FileChunk::Data(buffer[..n].to_vec()))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "connection closed")
                        })?;
                }
                tx.send(FileChunk::Done).await.map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "connection closed")
                })?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                let error = error.to_string();
                if tx.send(FileChunk::Failed(error.clone())).await.is_err() {
                    Self::failed(&state, &ctx, error);
                }
            }
        });
    }
}

enum Input {
    Data(Vec<u8>),
    Raw(Vec<u8>),
    Resize(u16, u16),
    Close,
}

struct ChannelIo {
    tx: mpsc::UnboundedSender<Input>,
}
impl egui_term::RemoteIo for ChannelIo {
    fn write(&self, bytes: Vec<u8>) {
        let bytes = if bytes == b"\r" {
            b"\n".to_vec()
        } else {
            bytes
        };
        let _ = self.tx.send(Input::Data(bytes));
    }
    fn write_reply(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Input::Raw(bytes));
    }
    fn resize(&self, cols: u16, rows: u16) {
        let _ = self.tx.send(Input::Resize(cols, rows));
    }
}

fn input_event(event: &egui::Event, telnet: bool) -> Option<Input> {
    match event {
        egui::Event::Text(text) | egui::Event::Paste(text) => {
            Some(Input::Data(text.as_bytes().to_vec()))
        }
        egui::Event::Key {
            key,
            pressed: true,
            modifiers,
            ..
        } => {
            if modifiers.ctrl && *key == egui::Key::CloseBracket {
                return Some(Input::Close);
            }
            if modifiers.ctrl {
                let letter = match key {
                    egui::Key::A => 1,
                    egui::Key::B => 2,
                    egui::Key::C => 3,
                    egui::Key::D => 4,
                    egui::Key::E => 5,
                    egui::Key::F => 6,
                    egui::Key::G => 7,
                    egui::Key::H => 8,
                    egui::Key::I => 9,
                    egui::Key::J => 10,
                    egui::Key::K => 11,
                    egui::Key::L => 12,
                    egui::Key::M => 13,
                    egui::Key::N => 14,
                    egui::Key::O => 15,
                    egui::Key::P => 16,
                    egui::Key::Q => 17,
                    egui::Key::R => 18,
                    egui::Key::S => 19,
                    egui::Key::T => 20,
                    egui::Key::U => 21,
                    egui::Key::V => 22,
                    egui::Key::W => 23,
                    egui::Key::X => 24,
                    egui::Key::Y => 25,
                    egui::Key::Z => 26,
                    _ => return None,
                };
                return Some(Input::Data(vec![letter]));
            }
            let bytes: &[u8] = match key {
                egui::Key::Enter if telnet => b"\n",
                egui::Key::Enter => b"\r",
                egui::Key::Backspace => b"\x7f",
                egui::Key::Tab => b"\t",
                egui::Key::Escape => b"\x1b",
                egui::Key::Delete => b"\x1b[3~",
                egui::Key::ArrowUp => b"\x1b[A",
                egui::Key::ArrowDown => b"\x1b[B",
                egui::Key::ArrowRight => b"\x1b[C",
                egui::Key::ArrowLeft => b"\x1b[D",
                egui::Key::Home => b"\x1b[H",
                egui::Key::End => b"\x1b[F",
                egui::Key::PageUp => b"\x1b[5~",
                egui::Key::PageDown => b"\x1b[6~",
                egui::Key::Insert => b"\x1b[2~",
                _ => return None,
            };
            Some(Input::Data(bytes.to_vec()))
        }
        _ => None,
    }
}

pub struct TelnetTab {
    pub session_id: u64,
    screen: Arc<Mutex<Screen>>,
    closed: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    input: mpsc::UnboundedSender<Input>,
    file_sender: FileSender,
    rt: tokio::runtime::Handle,
    ctx: egui::Context,
    close_requested: bool,
    reconnect_pending: bool,
    claim_focus: bool,
    terminal_focus_id: Option<egui::Id>,
    show_find: bool,
    query: String,
    error: Option<String>,
    host: String,
    port: String,
}

impl Drop for TelnetTab {
    fn drop(&mut self) {
        let _ = self.input.send(Input::Close);
    }
}

impl TelnetTab {
    pub fn request_focus(&mut self) {
        self.claim_focus = true;
    }

    pub fn wants_close(&self) -> bool {
        self.close_requested
    }

    fn reconnect(&mut self) {
        if !self.closed.load(Ordering::Acquire) {
            self.reconnect_pending = true;
            let _ = self.input.send(Input::Close);
            return;
        }
        self.reconnect_pending = false;
        let port = match self.port.parse::<u16>() {
            Ok(port) if port != 0 && !self.host.trim().is_empty() => port,
            _ => {
                self.error = Some("Enter a host and valid port".into());
                return;
            }
        };
        let result = Self::connect(
            &self.rt,
            self.ctx.clone(),
            self.host.trim().to_owned(),
            port,
        );
        match result {
            Ok(mut next) => {
                next.session_id = self.session_id;
                next.query = std::mem::take(&mut self.query);
                next.show_find = self.show_find;
                *self = next;
            }
            Err(error) => self.error = Some(error),
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        if self.reconnect_pending && self.closed.load(Ordering::Acquire) {
            self.reconnect();
        }
        let connected = !self.closed.load(Ordering::Acquire);
        egui::Panel::bottom(egui::Id::new(("terminal-status", self.session_id))).show(ui, |ui| {
            ui.label(if self.connected.load(Ordering::Acquire) {
                "Connected"
            } else if connected {
                "Connecting…"
            } else {
                "Disconnected"
            });
            if let Some(error) = &self.error {
                ui.colored_label(crate::theme::Tokens::get(ui.ctx()).danger, error);
            }
            ui.label(self.file_sender.status());
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Telnet");
            ui.add_enabled(
                !connected,
                egui::TextEdit::singleline(&mut self.host)
                    .id(egui::Id::new((self.session_id, "address")))
                    .hint_text("Host")
                    .desired_width(170.0),
            );
            ui.label(":");
            ui.add_enabled(
                !connected,
                egui::TextEdit::singleline(&mut self.port)
                    .hint_text("23")
                    .desired_width(48.0),
            );
            if ui
                .add(crate::buttons::Button::icon(if connected { crate::icons::SIGN_OUT } else { crate::icons::SIGN_IN }, if connected { "Disconnect" } else { "Connect" }))
                .clicked()
            {
                if connected {
                    let _ = self.input.send(Input::Close);
                } else {
                    self.reconnect();
                }
            }
            if crate::theme::icon_button(ui, crate::icons::ROTATE, "Reconnect", "Reconnect", true)
                .clicked()
            {
                self.reconnect();
            }
            if crate::theme::icon_button(
                ui,
                crate::icons::TRASH,
                "Clear",
                "Clear terminal output",
                true,
            )
            .clicked()
            {
                self.screen.lock().unwrap().clear();
            }
            if crate::theme::icon_button(
                ui,
                crate::icons::MAGNIFYING_GLASS,
                "Find",
                "Find in terminal output",
                true,
            )
            .clicked()
            {
                self.show_find = !self.show_find;
            }
            self.file_sender
                .ui(ui, &self.rt, self.connected.load(Ordering::Acquire));
        });
        if self.show_find {
            ui.horizontal(|ui| {
                ui.label("Find:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.query)
                        .id(egui::Id::new((self.session_id, "find"))),
                );
                let text = self.screen.lock().unwrap().text();
                let count = if self.query.is_empty() {
                    0
                } else {
                    text.matches(&self.query).count()
                };
                ui.label(format!("{count} matches"));
                if ui.add(crate::buttons::Button::icon(crate::icons::XMARK, "Close search")).clicked() {
                    self.show_find = false;
                }
            });
        }
        if self.show_find && !self.query.is_empty() {
            let matches = self.screen.lock().unwrap().matches(&self.query);
            egui::ScrollArea::vertical()
                .id_salt((self.session_id, "search-results"))
                .max_height(90.0)
                .show(ui, |ui| {
                    for (line, text) in matches.into_iter().take(100) {
                        let excerpt: String = text.chars().take(120).collect();
                        if ui.selectable_label(false, excerpt).clicked() {
                            self.screen.lock().unwrap().go_to(line);
                        }
                    }
                });
        }
        let focused = ui.ctx().memory(|memory| memory.focused());
        let can_input = !self.file_sender.busy() && self.connected.load(Ordering::Acquire);
        let claim_focus = can_input && std::mem::take(&mut self.claim_focus);
        let direct_focus = focused == self.terminal_focus_id || (claim_focus && focused.is_none());
        if direct_focus
            && ui.input_mut(|input| {
                input.consume_key(egui::Modifiers::CTRL, egui::Key::CloseBracket)
            })
        {
            self.close_requested = true;
            let _ = self.input.send(Input::Close);
        }
        let response = self.screen.lock().unwrap().ui(ui, direct_focus, can_input);
        self.terminal_focus_id = Some(response.id);
        if response.clicked() {
            response.request_focus();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn screen_and_keyboard() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut screen =
            Screen::new(1, egui::Context::default(), Arc::new(ChannelIo { tx })).unwrap();
        screen.push(b"hello\r\nwor");
        screen.push(b"ld");
        assert!(screen.text().contains("hello\nworld"));
        assert!(
            matches!(input_event(&egui::Event::Text("x".into()), true), Some(Input::Data(v)) if v == b"x")
        );
        let key = egui::Event::Key {
            key: egui::Key::CloseBracket,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers {
                ctrl: true,
                ..Default::default()
            },
        };
        assert!(matches!(input_event(&key, true), Some(Input::Close)));
    }

    #[tokio::test]
    async fn file_error_is_reported_only_after_queued_chunks_are_processed() {
        let (sender, mut rx) = FileSender::new();
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        sender.send(
            &tokio::runtime::Handle::current(),
            ctx.clone(),
            dir.path().join("missing"),
        );
        let Some(FileChunk::Failed(error)) = rx.recv().await else {
            panic!("expected file error")
        };
        assert!(sender.busy());
        FileSender::failed(&sender.signal(), &ctx, error);
        assert!(!sender.busy());
        assert!(sender.status().contains("failed"));
    }
}

impl TelnetTab {
    pub fn connect(
        rt: &tokio::runtime::Handle,
        ctx: egui::Context,
        host: String,
        port: u16,
    ) -> Result<Self, String> {
        let saved_host = host.clone();
        let saved_ctx = ctx.clone();
        let closed = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(false));
        let (file_sender, mut file_rx) = FileSender::new();
        let file_state = file_sender.signal();
        let (input, mut rx) = mpsc::unbounded_channel();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let screen = Arc::new(Mutex::new(Screen::new(
            id,
            ctx.clone(),
            Arc::new(ChannelIo { tx: input.clone() }),
        )?));
        let (shared, done) = (screen.clone(), closed.clone());
        let connected_task = connected.clone();
        let handle = rt.clone();

        rt.spawn_blocking(move || {
            handle.block_on(async move {
                let connect = telnet_client::TelnetClient::connect(&host, port);
                tokio::pin!(connect);
                let mut initial_size = (80, 24);
                let client = loop {
                    tokio::select! {
                        result = &mut connect => break match result {
                            Ok(client) => Some(client),
                            Err(error) => {
                                shared.lock().unwrap().push(format!("Connection failed: {error}\r\n").as_bytes());
                                None
                            }
                        },
                        item = rx.recv() => match item {
                            Some(Input::Resize(cols, rows)) => initial_size = (cols, rows),
                            Some(Input::Close) | None => break None,
                            _ => {},
                        },
                    }
                };
                if let Some(mut client) = client {
                    let _ = client.resize(initial_size.0, initial_size.1).await;
                    connected_task.store(true, Ordering::Release);
                    ctx.request_repaint();
                    loop {
                        tokio::select! {
                            ready = client.readable() => {
                                if ready.is_err() { break; }
                                match client.receive().await {
                                    Ok(Some(bytes)) => { if !bytes.is_empty() { shared.lock().unwrap().push(&bytes); ctx.request_repaint(); } },
                                    Ok(None) | Err(_) => break,
                                }
                            },
                            item = rx.recv() => match item {
                                Some(Input::Data(bytes)) => if client.send_text(&bytes).await.is_err() { break; },
                                Some(Input::Raw(bytes)) => if client.send(&bytes).await.is_err() { break; },
                                Some(Input::Resize(cols, rows)) => if client.resize(cols, rows).await.is_err() { break; },
                                Some(Input::Close) | None => break,
                            },
                            chunk = file_rx.recv() => match chunk {
                                Some(FileChunk::Data(bytes)) => if client.send(&bytes).await.is_err() { break; },
                                Some(FileChunk::Done) => FileSender::finished(&file_state, &ctx),
                                Some(FileChunk::Failed(error)) => FileSender::failed(&file_state, &ctx, error),
                                None => {},
                            },
                        }
                    }
                }
                connected_task.store(false, Ordering::Release);
                FileSender::disconnected(&file_state, &ctx);
                done.store(true, Ordering::Release);
                ctx.request_repaint();
            });
        });
        Ok(Self {
            session_id: id,
            screen,
            closed,
            connected,
            input,
            file_sender,
            rt: rt.clone(),
            ctx: saved_ctx,
            close_requested: false,
            reconnect_pending: false,
            claim_focus: true,
            terminal_focus_id: None,
            show_find: false,
            query: String::new(),
            error: None,
            host: saved_host,
            port: port.to_string(),
        })
    }
}

#[cfg(test)]
mod connection_test {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_telnet_session() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tab = TelnetTab::connect(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            "127.0.0.1".into(),
            listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        peer.write_all(&[255, 251, 1, b'O', b'K']).await.unwrap();
        let mut response = [0; 3];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response, [255, 253, 1]);
        tab.input.send(Input::Data(b"hi\n".to_vec())).unwrap();
        let mut data = [0; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&data, b"hi\r\n");
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.screen.lock().unwrap().text().contains("OK") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop(peer);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.closed.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnected_tab_can_reconnect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut tab = TelnetTab::connect(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            "127.0.0.1".into(),
            listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let id = tab.session_id;
        let (peer, _) = listener.accept().await.unwrap();
        drop(peer);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.closed.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!tab.wants_close());
        tab.reconnect();
        let (mut peer, _) =
            tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(tab.session_id, id);
        peer.write_all(b"again").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.screen.lock().unwrap().text().contains("again") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_file_streams_binary_through_telnet_codec() {
        use std::io::Write;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tab = TelnetTab::connect(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            "127.0.0.1".into(),
            listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut input = vec![b'a'; 40_000];
        input[3] = 255;
        input[20] = b'\n';
        file.write_all(&input).unwrap();
        tab.file_sender.send(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            file.path().to_owned(),
        );
        let mut expected = input.clone();
        expected.insert(3, 255);
        let mut received = vec![0; expected.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, expected);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while tab.file_sender.status() != "File sent" {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn activation_focus_does_not_steal_search_or_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctx = egui::Context::default();
        let mut tab = TelnetTab::connect(
            &tokio::runtime::Handle::current(),
            ctx.clone(),
            "127.0.0.1".into(),
            listener.local_addr().unwrap().port(),
        )
        .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.connected.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let frame = |ctx: &egui::Context, tab: &mut TelnetTab| {
            ctx.run_ui(Default::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| tab.ui(ui));
            })
            .textures_delta
            .clear();
        };
        tab.show_find = true;
        tab.connected.store(false, Ordering::Release);
        frame(&ctx, &mut tab);
        assert!(
            tab.claim_focus,
            "focus request must survive the connecting state"
        );
        tab.connected.store(true, Ordering::Release);
        frame(&ctx, &mut tab);
        let terminal = tab.terminal_focus_id.unwrap();
        assert_eq!(ctx.memory(|m| m.focused()), Some(terminal));
        let find = egui::Id::new((tab.session_id, "find"));
        ctx.memory_mut(|m| m.request_focus(find));
        tab.request_focus();
        frame(&ctx, &mut tab);
        assert_eq!(ctx.memory(|m| m.focused()), Some(find));
        ctx.memory_mut(|m| m.surrender_focus(find));
        tab.request_focus();
        frame(&ctx, &mut tab);
        assert_eq!(ctx.memory(|m| m.focused()), Some(terminal));
        let input = egui::RawInput {
            events: vec![egui::Event::Text("z".into())],
            ..Default::default()
        };
        ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| tab.ui(ui));
        })
        .textures_delta
        .clear();
        let mut received = [0];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, *b"z");
        tab.closed.store(true, Ordering::Release);
        let address = egui::Id::new((tab.session_id, "address"));
        frame(&ctx, &mut tab);
        ctx.memory_mut(|m| m.request_focus(address));
        tab.request_focus();
        frame(&ctx, &mut tab);
        assert_eq!(ctx.memory(|m| m.focused()), Some(address));
    }
}

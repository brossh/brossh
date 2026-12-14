use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use tokio::sync::mpsc;

static NEXT_ID: AtomicU64 = AtomicU64::new(1 << 62);
use crate::simple_terminal::Screen;

enum Input {
    Data(Vec<u8>),
    Close,
}

struct ChannelIo {
    tx: mpsc::UnboundedSender<Input>,
}
impl egui_term::RemoteIo for ChannelIo {
    fn write(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Input::Data(bytes));
    }
    fn write_reply(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Input::Data(bytes));
    }
    fn resize(&self, _cols: u16, _rows: u16) {}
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

pub struct SerialTab {
    pub session_id: u64,
    screen: Arc<Mutex<Screen>>,
    closed: Arc<AtomicBool>,
    input: mpsc::UnboundedSender<Input>,
    file_sender: crate::telnet_view::FileSender,
    rt: tokio::runtime::Handle,
    ctx: egui::Context,
    close_requested: bool,
    reconnect_pending: bool,
    claim_focus: bool,
    terminal_focus_id: Option<egui::Id>,
    show_find: bool,
    query: String,
    error: Option<String>,
    path: String,
    config: brossh_serial::Config,
}

impl Drop for SerialTab {
    fn drop(&mut self) {
        let _ = self.input.send(Input::Close);
    }
}

impl SerialTab {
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
        if self.path.trim().is_empty() {
            self.error = Some("Enter a serial device".into());
            return;
        }
        let result = Self::connect(
            &self.rt,
            self.ctx.clone(),
            self.path.trim().to_owned(),
            self.config.clone(),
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
            ui.label(if connected {
                "Connected"
            } else {
                "Disconnected"
            });
            if let Some(error) = &self.error {
                ui.colored_label(crate::theme::Tokens::get(ui.ctx()).danger, error);
            }
            ui.label(self.file_sender.status());
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Serial");
            ui.add_enabled(
                !connected,
                egui::TextEdit::singleline(&mut self.path)
                    .id(egui::Id::new((self.session_id, "address")))
                    .hint_text("/dev/ttyUSB0")
                    .desired_width(160.0),
            );
            ui.add_enabled_ui(!connected, |ui| {
                egui::ComboBox::from_id_salt((self.session_id, "ports"))
                    .selected_text("Devices")
                    .show_ui(ui, |ui| match brossh_serial::available_ports() {
                        Ok(ports) => {
                            for port in ports {
                                ui.selectable_value(
                                    &mut self.path,
                                    port.port_name.clone(),
                                    port.port_name,
                                );
                            }
                        }
                        Err(error) => {
                            ui.label(error.to_string());
                        }
                    });
                egui::ComboBox::from_id_salt((self.session_id, "baud"))
                    .selected_text(self.config.baud_rate.to_string())
                    .show_ui(ui, |ui| {
                        for rate in [9600, 19200, 38400, 57600, 115200, 230400] {
                            ui.selectable_value(&mut self.config.baud_rate, rate, rate.to_string());
                        }
                    });
            });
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
            self.file_sender.ui(ui, &self.rt, connected);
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
        let claim_focus = std::mem::take(&mut self.claim_focus);
        let direct_focus = focused == self.terminal_focus_id || (claim_focus && focused.is_none());
        if direct_focus
            && ui.input_mut(|input| {
                input.consume_key(egui::Modifiers::CTRL, egui::Key::CloseBracket)
            })
        {
            self.close_requested = true;
            let _ = self.input.send(Input::Close);
        }
        let response =
            self.screen
                .lock()
                .unwrap()
                .ui(ui, direct_focus, !self.file_sender.busy() && connected);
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
            matches!(input_event(&egui::Event::Text("x".into()), false), Some(Input::Data(v)) if v == b"x")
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
        assert!(matches!(input_event(&key, false), Some(Input::Close)));
    }
}

impl SerialTab {
    pub fn connect(
        rt: &tokio::runtime::Handle,
        ctx: egui::Context,
        path: String,
        config: brossh_serial::Config,
    ) -> Result<Self, String> {

        let port = {
            let _guard = rt.enter();
            brossh_serial::open(&path, &config).map_err(|e| e.to_string())?
        };
        let saved_path = path.clone();
        let saved_config = config.clone();
        let saved_ctx = ctx.clone();
        let closed = Arc::new(AtomicBool::new(false));
        let (input, mut rx) = mpsc::unbounded_channel();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let screen = Arc::new(Mutex::new(Screen::new(
            id,
            ctx.clone(),
            Arc::new(ChannelIo { tx: input.clone() }),
        )?));
        let (file_sender, mut file_rx) = crate::telnet_view::FileSender::new();
        let file_state = file_sender.signal();
        let (shared, done) = (screen.clone(), closed.clone());
        rt.spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut reader, mut writer) = tokio::io::split(port);
            let mut buf = [0u8; 8192];
            loop {
                tokio::select! {
                    result = reader.read(&mut buf) => match result {
                        Ok(0) | Err(_) => break,
                        Ok(n) => { shared.lock().unwrap().push(&buf[..n]); ctx.request_repaint(); }
                    },
                    item = rx.recv() => match item {
                        Some(Input::Data(bytes)) => if writer.write_all(&bytes).await.is_err() { break; },
                        Some(Input::Close) | None => break,
                    },
                    chunk = file_rx.recv() => match chunk {
                        Some(crate::telnet_view::FileChunk::Data(bytes)) => if writer.write_all(&bytes).await.is_err() { break; },
                        Some(crate::telnet_view::FileChunk::Done) => crate::telnet_view::FileSender::finished(&file_state, &ctx),
                        Some(crate::telnet_view::FileChunk::Failed(error)) => crate::telnet_view::FileSender::failed(&file_state, &ctx, error),
                        None => {},
                    },
                }
            }
            drop(reader);
            drop(writer);
            crate::telnet_view::FileSender::disconnected(&file_state, &ctx);
            done.store(true, Ordering::Release);
            ctx.request_repaint();
        });
        Ok(Self {
            session_id: id,
            screen,
            closed,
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
            path: saved_path,
            config: saved_config,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod connection_test {
    use super::*;
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pseudo_terminal_session() {
        let (mut peer, slave) = brossh_serial::SerialStream::pair().unwrap();
        let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
        let tab = SerialTab::connect(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            path,
            brossh_serial::Config::default(),
        )
        .unwrap();
        peer.write_all(b"ready").await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.screen.lock().unwrap().text().contains("ready") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tab.input.send(Input::Data(b"go".to_vec())).unwrap();
        let mut buf = [0; 2];
        tokio::time::timeout(std::time::Duration::from_secs(3), peer.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"go");
        tab.input.send(Input::Close).unwrap();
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
        let (mut peer, slave) = brossh_serial::SerialStream::pair().unwrap();
        let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
        let mut tab = SerialTab::connect(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            path,
            brossh_serial::Config::default(),
        )
        .unwrap();
        let id = tab.session_id;
        tab.input.send(Input::Close).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !tab.closed.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!tab.wants_close());
        tab.reconnect();
        assert_eq!(tab.session_id, id);
        assert!(!tab.closed.load(Ordering::Acquire));
        tab.input.send(Input::Data(b"again".to_vec())).unwrap();
        let mut bytes = [0; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            peer.read_exact(&mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&bytes, b"again");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_file_streams_raw_bytes_to_serial() {
        use std::io::Write;
        let (mut peer, slave) = brossh_serial::SerialStream::pair().unwrap();
        let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
        let tab = SerialTab::connect(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            path,
            brossh_serial::Config::default(),
        )
        .unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut input = vec![b'x'; 40_000];
        input[17] = 255;
        file.write_all(&input).unwrap();
        tab.file_sender.send(
            &tokio::runtime::Handle::current(),
            egui::Context::default(),
            file.path().to_owned(),
        );
        let mut received = vec![0; input.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, input);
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
        let (mut peer, slave) = brossh_serial::SerialStream::pair().unwrap();
        let path = format!("/proc/self/fd/{}", slave.as_raw_fd());
        let ctx = egui::Context::default();
        let mut tab = SerialTab::connect(
            &tokio::runtime::Handle::current(),
            ctx.clone(),
            path,
            brossh_serial::Config::default(),
        )
        .unwrap();
        let frame = |ctx: &egui::Context, tab: &mut SerialTab| {
            ctx.run_ui(Default::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| tab.ui(ui));
            })
            .textures_delta
            .clear();
        };
        tab.show_find = true;
        frame(&ctx, &mut tab);
        let terminal = tab.terminal_focus_id.unwrap();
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

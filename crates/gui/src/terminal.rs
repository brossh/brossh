















use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use egui::FontId;
use egui_term::{FontSettings, PtyEvent, RemoteIo, TerminalBackend, TerminalFont, TerminalView};
use ssh_transport::{PtyOptions, ShellEvent, SshSession};
use tokio::sync::mpsc;
use vault_core::TerminalTabPreferences;

use crate::command_completion::{PathLookup, SftpProvider};
use crate::core::CommandHistory;
use crate::local_suggestions::{InlineSuggestions, InputState};
use crate::scrollback_search::ScrollbackSearch;
use crate::shell_cwd::{self, ShellCwd};
use crate::terminal_actions::{self, TerminalAction};
use crate::terminal_settings::{self, SettingsPanel, TerminalFontChoice, TerminalPrefsStore};
use crate::theme::{icon_button, Tokens};


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOwner {
    
    Emulator,
    
    
    Search,
    Palette,
}


pub enum TermInput {
    Bytes(Vec<u8>),
    AgentBytes(Vec<u8>, tokio_util::sync::CancellationToken),
    Execute(crate::terminal_agent::Request),
    InterruptAgent,
    
    ObservedBytes(Vec<u8>),
    Reply(Vec<u8>),
    
    
    Probe(Vec<u8>, tokio::sync::oneshot::Receiver<()>),
    Resize(u16, u16),
    
    Close,
}



#[derive(Clone)]
pub struct TerminalHandle {
    pub id: String,
    pub session_id: u64,
    pub profile: String,
    pub title: Arc<Mutex<String>>,
    pub size: Arc<Mutex<(u16, u16)>>,
    pub closed: Arc<std::sync::atomic::AtomicBool>,
    pub input: mpsc::UnboundedSender<TermInput>,
    pub agent: Arc<crate::terminal_agent::Agent>,
}


pub struct BroadcastInput {
    pub enabled: AtomicBool,
    core: std::sync::Weak<crate::core::Core>,
}

impl BroadcastInput {
    pub fn new(core: &Arc<crate::core::Core>) -> Self {
        Self {
            enabled: AtomicBool::new(false),
            core: Arc::downgrade(core),
        }
    }

    fn send(&self, source: &str, bytes: &[u8]) {
        if self.enabled.load(Ordering::Relaxed) {
            if let Some(core) = self.core.upgrade() {
                core.broadcast_terminal_input(source, bytes);
            }
        }
    }
}

struct ChannelIo {
    broadcast: Option<Arc<BroadcastInput>>,
    id: String,
    tx: mpsc::UnboundedSender<TermInput>,
    
    alt_backspace: bool,
    input_context: InputState,
    agent: Arc<crate::terminal_agent::Agent>,
}

impl RemoteIo for ChannelIo {
    fn write(&self, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            if bytes.contains(&3) { self.agent.cancel(); }
            self.agent.set_ready(false);
            audit::info(
                "terminal",
                "input",
                || audit::json!({"bytes":bytes,"text":String::from_utf8_lossy(&bytes)}),
            );
            lock(&self.input_context).input(&bytes);
            let bytes = backspace(bytes, self.alt_backspace);
            if let Some(broadcast) = &self.broadcast {
                broadcast.send(&self.id, &bytes);
            }
            let _ = self.tx.send(TermInput::ObservedBytes(bytes));
        }
    }
    fn write_reply(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(TermInput::Reply(bytes));
    }
    fn resize(&self, cols: u16, rows: u16) {
        let _ = self.tx.send(TermInput::Resize(cols, rows));
    }
}



fn agent_socket(enabled: bool) -> Option<std::path::PathBuf> {
    if !enabled {
        return None;
    }
    let socket = std::env::var_os("SSH_AUTH_SOCK").map(std::path::PathBuf::from);
    if socket.is_none() {
        log::warn!("agent forwarding is on but SSH_AUTH_SOCK is not set; not forwarding");
    }
    socket
}



fn x11_target(p: &TerminalTabPreferences) -> Option<ssh_transport::X11Target> {
    if !p.x11_forwarding {
        return None;
    }
    let display = match p.x11_display.trim() {
        "" => std::env::var("DISPLAY").unwrap_or_default(),
        d => d.to_string(),
    };
    if display.is_empty() {
        log::warn!("X11 forwarding is on but no display is set; not forwarding");
        return None;
    }
    let cookie = std::process::Command::new("xauth")
        .args(["list", &display])
        .output()
        .ok()
        .and_then(|o| xauth_cookie(&String::from_utf8_lossy(&o.stdout)));
    if cookie.is_none() {
        log::info!("no xauth cookie for {display}; connecting without one");
    }
    Some(ssh_transport::X11Target { display, cookie })
}


fn xauth_cookie(list: &str) -> Option<Vec<u8>> {
    let hex = audit::observe(
        list.lines().find_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            (f.len() == 3 && f[1] == "MIT-MAGIC-COOKIE-1").then(|| f[2].to_string())
        }),
        "terminal",
        "xauth_cookie",
        file!(),
        line!(),
    )?;
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect()
}


const APP_CURSOR_ON: &[u8] = b"\x1b[?1h";


fn backspace(bytes: Vec<u8>, alt: bool) -> Vec<u8> {
    if alt && bytes == [0x7f] {
        vec![0x08]
    } else {
        bytes
    }
}

#[derive(Debug, Clone, Default)]
struct Shared {
    connected: bool,
    
    ended: Option<String>,
    
    exit_code: Option<u32>,
    
    session_lost: bool,
}


fn feed_output(
    feed: &egui_term::RemoteFeed,
    scanner: &mut crate::shell_integration::MarkScanner,
    zones: &Mutex<crate::shell_integration::Zones>,
    bytes: &[u8],
) {
    let found = scanner.scan(bytes);
    if found.is_empty() {
        feed.feed(bytes);
        return;
    }
    let offsets: Vec<usize> = found.iter().map(|(offset, _)| *offset).collect();
    let positions = feed.feed_marked(bytes, &offsets);
    let mut zones = lock(zones);
    for ((_, mark), at) in found.into_iter().zip(positions) {
        if !at.alt_screen {
            zones.apply(mark, at.row, at.column);
        }
    }
}


static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub struct TerminalTab {
    pub title: String,
    pub session_id: u64,
    host: String,
    backend: TerminalBackend,
    events: std::sync::mpsc::Receiver<(u64, PtyEvent)>,
    shared: Arc<Mutex<Shared>>,
    
    remote_title: Option<String>,
    window_title_enabled: bool,
    
    close_on_exit_code: Option<i32>,
    handle: TerminalHandle,
    broadcast: Option<Arc<BroadcastInput>>,
    pub snippets: Vec<crate::settings::Snippet>,
    
    registered: Option<std::sync::Weak<crate::core::Core>>,
    log_picker: crate::file_pick::Picker,
    log_text: Option<String>,
    log_error: Option<String>,
    log_write_error: Arc<Mutex<Option<String>>>,
    
    
    fn_keys: Vec<(egui_term::KeyboardBinding, egui_term::BindingAction)>,
    
    bell: crate::bell::Bell,
    
    theme: egui_term::TerminalTheme,
    
    
    font_size: Option<f32>,
    inline: InlineSuggestions,
    owner: KeyOwner,
    
    history: Option<CommandHistory>,
    
    lookup: Option<PathLookup>,
    
    cwd: ShellCwd,
    
    seen_end: bool,
    
    
    
    view_id: Option<egui::Id>,
    toolbar_ids: Vec<egui::Id>,
    
    claim_focus: bool,
    
    search: ScrollbackSearch,
    pub palette: crate::command_palette::CommandPalette,
    
    prefs: TerminalTabPreferences,
    
    settings: SettingsPanel,
    store: Option<Arc<dyn TerminalPrefsStore>>,
    font_choice: TerminalFontChoice,
    
    
    pub saved: Option<(u64, TerminalTabPreferences)>,
    reconnect_requested: bool,
    
    zones: Arc<Mutex<crate::shell_integration::Zones>>,
    
    
    hint: Option<(crate::hints::HintMode, u64, usize)>,
    
    hint_action: Box<dyn FnMut(&egui::Context, &crate::hints::HintAction) + Send>,
    
    
    paste_source: Box<dyn Fn() -> Option<String> + Send>,
    pending_paste: Option<PendingPaste>,
    selection_drag: Option<(egui::Pos2, bool)>,
    links: Option<((u64, usize, usize), Vec<crate::hints::Target>)>,
}

fn native_clipboard_text() -> Option<String> {
    let mut clipboard = crate::ffi::clipboard();
    clipboard.get()
}

#[derive(Default)]
struct PasteReport { invisible: usize, bidi: usize, controls: usize }

fn paste_character_class(c: char) -> u8 {
    match c {
        '\u{200b}'..='\u{200d}' | '\u{feff}' | '\u{2060}'..='\u{2064}' => 1,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => 2,
        '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' if !matches!(c, '\t' | '\r' | '\n') => 3,
        _ => 0,
    }
}

fn scan_paste(text: &str) -> PasteReport {
    let mut report = PasteReport::default();
    for c in text.chars() {
        match paste_character_class(c) {
            1 => report.invisible += 1,
            2 => report.bidi += 1,
            3 => report.controls += 1,
            _ => {}
        }
    }
    report
}

fn defang_paste(text: &str) -> String {
    text.replace("\x1b[200~", "").replace("\x1b[201~", "")
}

struct PendingPaste { text: String, hidden: bool }

impl Drop for TerminalTab {
    fn drop(&mut self) {
        self.handle.agent.cancel();
        let _ = self.handle.input.send(TermInput::Close);
        
        self.search.release();
        if let Some(core) = self.registered.take().and_then(|w| w.upgrade()) {
            core.unregister_terminal(&self.handle.id);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl TerminalTab {
    
    
    
    
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        rt: &tokio::runtime::Handle,
        ctx: egui::Context,
        session: SshSession,
        session_id: u64,
        title: String,
        term: &str,
        cols: u16,
        rows: u16,
        mut preferences: TerminalTabPreferences,
        transcript: Option<Arc<Mutex<crate::core::Transcript>>>,
        on_open: Box<dyn FnOnce(Result<(), String>) + Send>,
        broadcast: Arc<BroadcastInput>,
        snippets: Vec<crate::settings::Snippet>,
        initial_command: Option<String>,
    ) -> Result<Self, String> {
        preferences.clamp();
        let (tx, mut rx) = mpsc::unbounded_channel::<TermInput>();
        let (event_tx, events) = std::sync::mpsc::channel();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::new(Mutex::new(Shared::default()));
        let agent = Arc::new(crate::terminal_agent::Agent::default());
        let handle = TerminalHandle {
            id: format!("terminal-{id}"),
            session_id,
            profile: title.clone(),
            title: Arc::new(Mutex::new(title.clone())),
            size: Arc::new(Mutex::new((cols, rows))),
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            input: tx.clone(),
            agent: agent.clone(),
        };
        let (size, closed) = (handle.size.clone(), handle.closed.clone());
        let repaint_ctx = ctx.clone();
        let lookup = PathLookup::new(
            Arc::new(SftpProvider::new(session.clone())),
            rt.clone(),
            Arc::new(move || repaint_ctx.request_repaint()),
        );
        let inline = InlineSuggestions::default();
        let input_context = inline.input_context.clone();
        let (mut backend, feed) = audit::observe(
            TerminalBackend::new_remote_with_history(
                id,
                ctx.clone(),
                event_tx,
                Arc::new(ChannelIo {
                    broadcast: Some(broadcast.clone()),
                    id: handle.id.clone(),
                    tx,
                    alt_backspace: preferences.alt_backspace,
                    input_context: input_context.clone(),
                    agent: agent.clone(),
                }),
                preferences.scrollback_lines,
            ),
            "terminal",
            "open",
            file!(),
            line!(),
        )
        .map_err(|e| format!("cannot start the terminal widget: {e}"))?;
        backend.set_cursor_style(terminal_settings::cursor_style(&preferences));
        
        
        if preferences.application_cursor {
            feed.feed(APP_CURSOR_ON);
        }
        let pty = PtyOptions {
            term: term.to_string(),
            cols: u32::from(cols),
            rows: u32::from(rows),
            agent: agent_socket(preferences.agent_forwarding),
            x11: x11_target(&preferences),
        };
        let window_title_enabled = preferences.window_title;
        let s2 = shared.clone();
        let command = if preferences.execute_remote_command {
            preferences.remote_command.trim().to_owned()
        } else {
            String::new()
        };
        let recording = preferences.recording;
        let cwd = ShellCwd::new();
        let (tap, inputs) = (cwd.tap.clone(), cwd.inputs.clone());
        let zones = Arc::new(Mutex::new(crate::shell_integration::Zones::default()));
        let task_zones = zones.clone();
        let input_input_context = input_context.clone();
        let writer_agent = agent.clone();
        rt.spawn(async move {
            // Detect the login shell without sending a probe into the shared PTY.
            if let Ok(Ok(out)) = tokio::time::timeout(std::time::Duration::from_secs(2), session.exec("command sh -c 'ps -p \"$PPID\" -o comm='; true")).await {
                if let Some(name) = String::from_utf8_lossy(&out.stdout).lines().last() {
                    agent.observe_shell(name);
                }
            }
            let (mut reader, writer) = match audit::observe(session.open_shell(&pty).await, "terminal", "open", file!(), line!()) {
                Ok(rw) => {
                    lock(&s2).connected = true;
                    ctx.request_repaint();
                    on_open(Ok(()));
                    rw
                }
                Err(e) => {
                    on_open(audit::observe(Err(e.to_string()), "terminal", "open", file!(), line!()));
                    closed.store(true, Ordering::Release);
                    lock(&s2).ended = Some(format!("could not open a shell: {e}"));
                    ctx.request_repaint();
                    return;
                }
            };
            let w2 = writer.clone();
            if !command.is_empty() {
                if let Err(e) = audit::observe(w2.send(format!("{command}\n").as_bytes()).await, "terminal", "open", file!(), line!()) {
                    lock(&s2).ended = Some(format!("could not run the profile command: {e}"));
                    closed.store(true, Ordering::Release);
                    let _ = w2.close().await;
                    ctx.request_repaint();
                    return;
                }
            }
            if let Some(command) = initial_command {
                if let Err(e) = audit::observe(w2.send(format!("{command}\r").as_bytes()).await, "terminal", "open", file!(), line!()) {
                    lock(&s2).ended = Some(format!("could not run the initial command: {e}"));
                    closed.store(true, Ordering::Release);
                    let _ = w2.close().await;
                    ctx.request_repaint();
                    return;
                }
            }
            
            
            let (closed_here, mut closed_rx) = tokio::sync::oneshot::channel::<()>();
            let writer_task = tokio::spawn(async move {
                loop {
                    if writer_agent.needs_interrupt() {
                        if w2.send(&[3]).await.is_err() { break; }
                    }
                    if writer_agent.interruption_expired() {
                        writer_agent.fail("Agent command did not stop; its terminal channel was closed");
                        break;
                    }
                    let msg = tokio::select! {
                        msg = rx.recv() => match msg { Some(msg) => msg, None => break },
                        _ = tokio::time::sleep(std::time::Duration::from_millis(100)), if writer_agent.has_work() => continue,
                    };
                    let r = match msg {
                        TermInput::Execute(request) => {
                            if let Some(wire) = writer_agent.begin(request) {
                                w2.send(wire.as_bytes()).await
                            } else { continue }
                        }
                        TermInput::AgentBytes(b, cancel) => {
                            if cancel.is_cancelled() { continue; }
                            writer_agent.note_input(cancel.clone());
                            lock(&input_input_context).input(&b);
                            inputs.fetch_add(1, Ordering::Release);
                            w2.send(&b).await
                        }
                        TermInput::InterruptAgent => {
                            writer_agent.cancel();
                            continue;
                        }
                        TermInput::Bytes(b) => {
                            writer_agent.set_ready(false);
                            audit::info("terminal", "agent_input", || audit::json!({"bytes":b,"text":String::from_utf8_lossy(&b)}));
                            
                            lock(&input_input_context).input(&b);
                            inputs.fetch_add(1, Ordering::Release);
                            w2.send(&b).await
                        }
                        TermInput::ObservedBytes(b) => {
                            writer_agent.set_ready(false);
                            inputs.fetch_add(1, Ordering::Release);
                            w2.send(&b).await
                        }
                        // Device reports answer the shell; they are not user edits.
                        TermInput::Reply(b) => w2.send(&b).await,
                        TermInput::Probe(b, done) => {
                            if writer_agent.active() { continue; }
                            let r = w2.send(&b).await;
                            if r.is_ok() {
                                
                                
                                let hold = shell_cwd::PROBE_TIMEOUT + std::time::Duration::from_millis(500);
                                let _ = tokio::time::timeout(hold, done).await;
                            }
                            r
                        }
                        TermInput::Resize(c, r) => {
                            *lock(&size) = (c, r);
                            w2.resize(u32::from(c), u32::from(r)).await
                        }
                        TermInput::Close => break,
                    };
                    if let Err(e) = audit::observe(r, "terminal", "open", file!(), line!()) {
                        log::debug!("terminal write failed: {e}");
                        break;
                    }
                }
                
                
                
                let _ = w2.close().await;
                writer_agent.fail("Terminal channel closed");
                let _ = closed_here.send(());
            });
            let mut exit = None;
            let wake = lock(&tap).wake.clone();
            
            
            let mut scanner = crate::shell_integration::MarkScanner::default();
            let mut emit = |bytes: Vec<u8>| {
                if bytes.is_empty() {
                    return;
                }
                feed_output(&feed, &mut scanner, &task_zones, &bytes);
                let ready = feed.inspect(|grid, mode| {
                    let screen = shell_cwd::screen(grid, mode);
                    !screen.alt && screen.rest_blank
                        && lock(&input_context).prefix().is_empty()
                        && agent.at_shell_prompt(&screen.line)
                });
                agent.set_ready(ready);
                if recording {
                    if let Some(t) = &transcript {
                        lock(t).push(&bytes);
                    }
                }
            };
            enum Step {
                Event(Option<ShellEvent>),
                Wake,
                Tick,
            }
            loop {
                let deadline = lock(&tap).deadline();
                let step = tokio::select! {
                    e = reader.next() => Step::Event(e),
                    _ = &mut closed_rx => Step::Event(None),
                    _ = wake.notified() => Step::Wake,
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline.unwrap_or_else(std::time::Instant::now))), if deadline.is_some() => Step::Tick,
                };
                let event = match step {
                    Step::Event(e) => e,
                    Step::Wake => continue,
                    Step::Tick => {
                        emit(lock(&tap).tick(std::time::Instant::now()));
                        continue;
                    }
                };
                match event {
                    Some(ShellEvent::Output(bytes)) => {
                        audit::info("terminal", "output", || audit::json!({"session_id":session_id,"bytes":bytes,"text":String::from_utf8_lossy(&bytes)}));
                        let agent_output = agent.active();
                        let bytes = agent.feed(&bytes);
                        if agent_output && !recording {
                            if let Some(transcript) = &transcript { lock(transcript).push(&bytes); }
                        }
                        lock(&input_context).output(&bytes);
                        emit(lock(&tap).push(&bytes, std::time::Instant::now()));
                    }
                    Some(ShellEvent::Exit(code)) => exit = Some(code),
                    Some(ShellEvent::Closed) | None => break,
                }
            }
            writer_task.abort();
            agent.fail("Terminal channel closed before the agent command completed");
            let reason = match (exit, session.lost_reason()) {
                (Some(code), _) => format!("shell exited with status {code}"),
                (None, Some(lost)) => format!("connection lost: {lost}"),
                (None, None) => "shell closed".to_string(),
            };
            {
                let mut shared = lock(&s2);
                shared.ended = Some(reason);
                shared.exit_code = exit;
                shared.session_lost = session.lost_reason().is_some();
            }
            closed.store(true, Ordering::Release);
            ctx.request_repaint();
        });
        Ok(Self {
            title,
            session_id,
            host: "unknown".into(),
            backend,
            events,
            shared,
            remote_title: None,
            window_title_enabled,
            close_on_exit_code: preferences.close_on_exit_code,
            handle,
            broadcast: Some(broadcast),
            snippets,
            registered: None,
            log_picker: Default::default(),
            log_text: None,
            log_error: None,
            log_write_error: Default::default(),
            fn_keys: crate::fn_keys::bindings(preferences.alt_fn, preferences.alt_shift_fn),
            bell: crate::bell::Bell::new(preferences.beep, Box::new(crate::bell::x11_beep)),
            theme: match audit::observe(
                crate::palette::palette(&preferences.palette, &preferences.color_scheme),
                "terminal",
                "open",
                file!(),
                line!(),
            ) {
                Ok(p) => egui_term::TerminalTheme::new(Box::new(p))
                    .with_opacity(f32::from(preferences.opacity) / 100.0),
                Err(e) => {
                    log::warn!("terminal palette: {e}; using the built-in palette");
                    egui_term::TerminalTheme::default()
                        .with_opacity(f32::from(preferences.opacity) / 100.0)
                }
            },
            font_size: None,
            inline,
            owner: KeyOwner::Emulator,
            history: None,
            lookup: Some(lookup),
            cwd,
            seen_end: false,
            view_id: None,
            toolbar_ids: Vec::new(),
            claim_focus: true,
            search: ScrollbackSearch::new(("terminal", id)),
            palette: crate::command_palette::CommandPalette::new(id),
            settings: SettingsPanel::new(("terminal", id)),
            prefs: preferences,
            store: None,
            font_choice: TerminalFontChoice::default(),
            reconnect_requested: false,
            saved: None,
            zones,
            hint: None,
            hint_action: Box::new(crate::hints::perform),
            paste_source: Box::new(native_clipboard_text),
            pending_paste: None,
            selection_drag: None,
            links: None,
        })
    }

    
    
    
    
    pub fn register(&mut self, core: &Arc<crate::core::Core>) {
        if let Some(session) = core.session(self.session_id) {
            self.host = format!("session-{}", self.session_id);
            let options = session.session.options();
            self.inline.credentials = Some(local_autocomplete::context::ConnectionCredentials {
                host: options.host.clone(),
                
                server_ip: if options.proxy.is_none() {
                    Some(session.session.socket_peer().ip().to_string())
                } else {
                    options
                        .host
                        .parse::<std::net::IpAddr>()
                        .ok()
                        .map(|ip| ip.to_string())
                },
                port: options.port,
                username: options.user.clone(),
                password: session
                    .session
                    .login_password()
                    .map(|p| p.as_str().to_owned()),
            });
        }
        core.register_terminal(self.handle.clone());
        self.registered = Some(Arc::downgrade(core));
        self.history = core.command_history(self.session_id);
        if let Some(history) = &self.history {
            let mut commands = history
                .with_entries(|entries| entries.take(500).map(str::to_owned).collect::<Vec<_>>());
            commands.reverse();
            lock(&self.inline.input_context).seed_history(commands);
        }
        self.store = Some(Arc::new(terminal_settings::CoreStore(Arc::downgrade(core))));
    }

    
    pub fn set_store(&mut self, store: Arc<dyn TerminalPrefsStore>) {
        self.store = Some(store);
    }

    
    pub fn profile(&self) -> &str {
        &self.handle.profile
    }

    
    
    pub fn apply_preferences(&mut self, prefs: &TerminalTabPreferences) {
        terminal_settings::copy_panel_fields(prefs, &mut self.prefs);
        self.prefs.copy_on_select = prefs.copy_on_select;
        self.prefs.clickable_links = prefs.clickable_links;
        self.backend
            .set_cursor_style(terminal_settings::cursor_style(&self.prefs));
    }

    
    
    fn save_settings(&mut self, typed: TerminalTabPreferences) {
        let Some(store) = &self.store else {
            self.settings.error = Some("this window has no profile store".into());
            return;
        };
        match audit::observe(
            store.update_terminal(&self.handle.profile, &mut |t| {
                terminal_settings::copy_panel_fields(&typed, t)
            }),
            "terminal",
            "save_settings",
            file!(),
            line!(),
        ) {
            Ok((revision, stored)) => {
                self.settings.saved(&typed, &stored);
                self.apply_preferences(&stored);
                self.saved = Some((revision, stored));
            }
            Err(e) => self.settings.error = Some(e),
        }
    }

    pub fn key_owner(&self) -> KeyOwner {
        self.owner
    }

    
    pub fn shell_directory(&self) -> Option<(&str, shell_cwd::Source)> {
        self.cwd.known()
    }

    
    
    pub fn wants_close(&self) -> bool {
        let exit = lock(&self.shared).exit_code;
        matches!((self.close_on_exit_code, exit), (Some(want), Some(got)) if i64::from(want) == i64::from(got))
    }

    pub fn ended(&self) -> Option<String> {
        lock(&self.shared).ended.clone()
    }

    pub fn take_reconnect_request(&mut self) -> bool {
        std::mem::take(&mut self.reconnect_requested)
    }

    
    pub fn remote_title(&self) -> Option<&str> {
        self.remote_title.as_deref()
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, font: &FontId) {
        if let Some(chosen) = self.log_picker.take() {
            if let (Some(path), Some(text)) = (chosen, self.log_text.take()) {
                let error = self.log_write_error.clone();
                let ctx = ui.ctx().clone();
                std::thread::spawn(move || {
                    if let Err(e) = audit::observe(
                        std::fs::write(path, text), "terminal", "save_session_log", file!(), line!(),
                    ) {
                        *lock(&error) = Some(format!("Could not save session log: {e}"));
                        ctx.request_repaint();
                    }
                });
            }
        }
        if let Some(error) = lock(&self.log_write_error).take() {
            self.log_error = Some(error);
        }
        if let Some(error) = &self.log_error {
            let dismiss = ui.horizontal(|ui| {
                ui.colored_label(Tokens::get(ui.ctx()).danger, error);
                ui.add(crate::buttons::Button::new(crate::icons::XMARK, "Dismiss")).clicked()
            }).inner;
            if dismiss {
                self.log_error = None;
            }
        }
        while let Ok((_, event)) = self.events.try_recv() {
            match event {
                PtyEvent::Title(t) => {
                    self.handle.agent.observe_shell(t.rsplit(" - ").next().unwrap_or(&t));
                    if self.window_title_enabled {
                        *lock(&self.handle.title) = t.clone();
                        self.remote_title = Some(t);
                    }
                }
                PtyEvent::ResetTitle if self.window_title_enabled => {
                    *lock(&self.handle.title) = self.title.clone();
                    self.remote_title = None;
                }
                PtyEvent::Bell => {
                    let focused = ui.ctx().input(|i| i.viewport().focused.unwrap_or(true));
                    let mode = self.backend.last_content().terminal_mode;
                    self.bell.ring(ui.ctx(), focused, mode);
                }
                PtyEvent::ClipboardStore(_, text) if self.prefs.osc52_clipboard => {
                    ui.ctx().copy_text(text);
                }
                _ => {}
            }
        }
        if let Some(reason) = self.ended() {
            let t = Tokens::get(ui.ctx());
            ui.horizontal(|ui| {
                ui.colored_label(t.warning, reason);
            });
            if !self.seen_end {
                self.seen_end = true;
                if let Some(lookup) = &mut self.lookup {
                    lookup.invalidate_session();
                }
            }
        }
        let app_font_size = font.size;
        let mut font = font.clone();
        font.size = self.prefs.font_size.unwrap_or(font.size);
        font = self
            .font_choice
            .font_id(ui.ctx(), self.prefs.font_family.as_deref(), &font);
        font.size = self.font_size.unwrap_or(font.size);

        
        
        
        let ctx = ui.ctx().clone();
        
        
        let search_keys = self.search.is_open()
            && (self.owner == KeyOwner::Search
                || ctx.memory(|m| m.has_focus(self.search.field_id())));
        let holds_keys = self.palette.open
            || search_keys
            || (self.view_id.is_some() && ctx.memory(|m| m.focused()) == self.view_id);
        let pointer_here = ctx
            .pointer_hover_pos()
            .is_some_and(|p| ui.max_rect().contains(p));
        let ctrl_shift = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
        if !self.palette.open && !self.search.is_open() && self.hint.is_none()
            && holds_keys && pointer_here
        {
            let mut pastes = Vec::new();
            ui.input_mut(|input| {
                let is_paste = cfg!(any(target_os = "ios", target_os = "macos"))
                    || input.modifiers.contains(ctrl_shift);
                if is_paste {
                    input.events.retain(|event| {
                        if let egui::Event::Paste(text) = event {
                            pastes.push(text.clone());
                            false
                        } else { true }
                    });
                }
            });
            for text in pastes { self.prepare_paste(text); }
        }
        if !self.palette.open
            && !self.search.is_open()
            && holds_keys
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::SHIFT, egui::Key::Insert))
        {
            self.paste();
        }

        if (holds_keys || pointer_here) && ui.input_mut(|i| i.consume_key(ctrl_shift, egui::Key::F))
        {
            self.dispatch(&ctx, TerminalAction::Search, font.size);
        }
        if !self.palette.open && !self.search.is_open() && (holds_keys || pointer_here) {
            for (key, action) in [
                (egui::Key::ArrowUp, TerminalAction::PreviousPrompt),
                (egui::Key::ArrowDown, TerminalAction::NextPrompt),
            ] {
                if ui.input_mut(|i| i.consume_key(ctrl_shift, key)) {
                    self.dispatch(&ctx, action, font.size);
                }
            }
        }
        if !self.palette.open && !self.search.is_open() && (holds_keys || pointer_here) {
            for (key, action) in [
                (egui::Key::U, TerminalAction::HintOpen),
                (egui::Key::O, TerminalAction::HintCopy),
            ] {
                if ui.input_mut(|i| i.consume_key(ctrl_shift, key)) {
                    self.dispatch(&ctx, action, font.size);
                }
            }
        }
        self.hint_keys(ui);
        if (holds_keys || pointer_here)
            && ui.input_mut(|i| {
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::K)
                    || i.consume_key(ctrl_shift, egui::Key::P)
            })
        {
            self.dispatch(&ctx, TerminalAction::Palette, font.size);
        }
        if self.palette.open {
            let (group, text) = crate::command_palette::prefix(&self.palette.query);
            let query = if group.is_none() || group == Some(crate::command_palette::Group::Hits) {
                text.to_string()
            } else {
                String::new()
            };
            self.palette.search.set_query(query, ctx.input(|i| i.time));
            self.palette.search.refresh(&ctx, &self.backend);
            let rows = self.palette.rows(|a| self.disabled_reason(a, font.size));
            let (close, target) = self.palette.ui(&ctx, &rows);
            if close || target.is_some() {
                let previous = self.palette.close(&ctx);
                self.restore_owner(&ctx, previous);
            }
            if let Some(target) = target {
                match target {
                    crate::command_palette::Target::Command(a) => self.dispatch(&ctx, a, font.size),
                    crate::command_palette::Target::Session(id) => {
                        self.palette.session_requested = Some(id);
                        ctx.send_viewport_cmd_to(id, egui::ViewportCommand::Focus)
                    }
                    crate::command_palette::Target::Hit(query) => {
                        self.search.query.text = query;
                        self.dispatch(&ctx, TerminalAction::Search, font.size);
                    }
                }
            }
        }
        
        if !self.palette.open && search_keys && self.search.is_open() {
            let keys = self.search.take_keys(ui);
            self.search_keys(&ctx, &keys);
        }

        let mut clicked = None;
        let mut toolbar_ids = Vec::new();
        egui::Panel::bottom(egui::Id::new(("terminal-status", self.handle.id.clone())))
            .show(ui, |ui| {
                ui.label(if self.handle.closed.load(Ordering::Acquire) { "Disconnected" } else if lock(&self.shared).connected { "Connected" } else { "Connecting…" });
            });
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let reconnect = icon_button(ui, crate::icons::ROTATE, "Reconnect", "Reconnect", true);
            toolbar_ids.push(reconnect.id);
            if reconnect.clicked() {
                self.reconnect_requested = true;
            }
            let clear = icon_button(ui, crate::icons::TRASH, "Clear screen", "Clear screen and scrollback", true);
            toolbar_ids.push(clear.id);
            if clear.clicked() {
                self.backend.clear_screen_and_scrollback();
                *lock(&self.zones) = crate::shell_integration::Zones::default();
            }
            for action in TerminalAction::TOOLBAR {
                let enabled = self.enabled(action, font.size);
                let r = icon_button(ui, action.icon(), action.label(), action.hover(), enabled);
                toolbar_ids.push(r.id);
                if r.clicked() {
                    clicked = Some(action);
                }
            }
            ui.separator();
            if let Some(broadcast) = &self.broadcast {
                let mut enabled = broadcast.enabled.load(Ordering::Relaxed);
                let toggle = ui.add(crate::buttons::Button::icon(crate::icons::NETWORK, "Broadcast input")
                    .selected(enabled).hint("Send input to all open SSH terminals"));
                toolbar_ids.push(toggle.id);
                if toggle.clicked() {
                    enabled = !enabled;
                    broadcast.enabled.store(enabled, Ordering::Relaxed);
                }
            }
            {
                let action = TerminalAction::TerminalSettings;
                let r = icon_button(ui, action.icon(), action.label(), action.hover(), true);
                toolbar_ids.push(r.id);
                if r.clicked() {
                    clicked = Some(action);
                }
            }
        });
        if let Some(core) = self.registered.as_ref().and_then(|core| core.upgrade()) {
            ui.horizontal(|ui| {
                let paused = core.agents_paused();
                let control = ui.add(crate::buttons::Button::icon(if paused { crate::icons::PLAY } else { crate::icons::STOP }, if paused { "Resume agent" } else { "Stop agent" }));
                toolbar_ids.push(control.id);
                if control.on_hover_text("Stop agent commands and pause new agent actions. Completed changes are not undone.").clicked() {
                    if paused { core.resume_agents(); } else { core.pause_agents(); }
                }
                let selected = core.agent_terminal_id(self.session_id).as_deref() == Some(&self.handle.id);
                let target = ui.add_enabled(!self.handle.agent.has_work(), crate::buttons::Button::icon(crate::icons::ROBOT, if selected { "Agent terminal" } else { "Use for agent" }).selected(selected));
                toolbar_ids.push(target.id);
                if target.on_hover_text("Reuse this terminal for subsequent MCP commands in this SSH session").clicked() {
                    core.bind_agent_terminal(self.session_id, &self.handle.id);
                }
                ui.label(if paused { "Agent paused" } else if self.handle.agent.active() { "Agent command running" } else if self.handle.agent.has_work() { "Agent interacting" } else { "Shared terminal" });
            });
        }
        self.toolbar_ids = toolbar_ids;
        if let Some(action) = clicked {
            self.dispatch(&ctx, action, font.size);
            font.size = self.font_size.unwrap_or(font.size);
        }

        let panel = self.settings.ui(
            &ctx,
            &self.prefs,
            self.backend.history_limit(),
            &self.font_choice.resolution,
            app_font_size,
        );
        if let Some(typed) = panel.edited {
            self.save_settings(typed);
        }

        
        
        if self.search.is_open() && !self.palette.open {
            let bar = self.search.bar(ui);
            if bar.focused {
                self.owner = KeyOwner::Search;
            } else if self.owner == KeyOwner::Search {
                
                self.owner = KeyOwner::Emulator;
            }
            self.search_keys(&ctx, &bar);
        }

        if let Some(command) = lock(&self.inline.input_context).submitted.take() {
            self.cwd.ran(&command);
            if let Some(history) = &self.history {
                history.record(&command);
            }
        }
        
        let now = std::time::Instant::now();
        let channel_open = !self.handle.closed.load(Ordering::Acquire);
        let content = self.backend.last_content();
        let _ = self.cwd.frame(
            self.backend.snapshot_generation(),
            &content.grid,
            content.terminal_mode,
            false,
            self.lookup.as_mut(),
            now,
        );
        let active = channel_open
            && self.hint.is_none()
            && !self.palette.open
            && !self.search.is_open()
            && self
                .view_id
                .is_some_and(|id| ctx.memory(|m| m.has_focus(id)));
        let cwd = self
            .cwd
            .known()
            .map(|(s, _)| s)
            .unwrap_or("unknown")
            .to_owned();
        if let Some(edit) = self
            .inline
            .frame(ui, &self.backend, &cwd, &self.host, active)
        {
            if let Some(broadcast) = &self.broadcast {
                broadcast.send(&self.handle.id, edit.as_bytes());
            }
            let _ = self
                .handle
                .input
                .send(TermInput::ObservedBytes(edit.into_bytes()));
        }
        let history_ghost = self.history_ghost(ui, active);
        let ghost = self
            .inline
            .ghost()
            .or(history_ghost)
            .map(|s| (self.backend.snapshot_generation(), s));

        
        
        let direct_focus = !self.palette.open && !self.search.is_open() && {
            let focused = ctx.memory(|m| m.focused());
            self.claim_focus
                || focused.is_none()
                || focused == self.view_id
                || focused.is_some_and(|f| self.toolbar_ids.contains(&f))
        };
        self.claim_focus = false;
        let size = ui.available_size();
        let input_context = self.inline.input_context.clone();
        let revision = lock(&input_context).revision;
        let command_colors = {
            let b = lock(&input_context);
            (active
                && !self
                    .backend
                    .last_content()
                    .terminal_mode
                    .contains(alacritty_terminal::term::TermMode::ALT_SCREEN)
                && self.backend.last_content().selectable_range.is_none())
            .then(|| {
                (
                    self.backend.current_generation(),
                    b.prefix().to_owned(),
                    crate::command_highlight::colors(b.prefix(), &Tokens::get(&ctx)),
                )
            })
        };
        let ghost_allowed = || lock(&input_context).revision == revision;
        let font_size = font.size;
        let view = TerminalView::new(ui, &mut self.backend)
            .set_focus(direct_focus)
            .set_remote_input(!self.palette.open && !self.search.is_open() && self.hint.is_none() && self.pending_paste.is_none())
            .set_ghost_text(ghost)
            .set_command_colors(command_colors)
            .set_ghost_permission(&ghost_allowed)
            .set_font(TerminalFont::new(FontSettings { font_type: font }))
            .set_size(size)
            .set_theme(self.theme.clone())
            .add_bindings(self.fn_keys.clone())
            .add_bindings(vec![(link_open_binding(), egui_term::BindingAction::Ignore)]);
        let response = ui.add(view);
        if response.has_focus() {
            if let Some(core) = self.registered.as_ref().and_then(|core| core.upgrade()) {
                core.note_active_terminal(self.session_id, &self.handle.id);
            }
        }
        self.view_id = Some(response.id);
        self.paint_gutter(ui, response.rect);
        self.paint_hints(ui, response.rect);
        self.clickable_links(ui, &response);
        self.pointer_actions(&ctx, &response, font_size);
        if response.clicked() {
            self.claim_focus = true;
        }
        self.bell.paint(ui, response.rect);
        
        
        self.search.sync(&ctx, &mut self.backend);
        self.paste_confirmation(&ctx);
    }

    
    
    
    pub fn insert_text(&mut self, text: &str, run: bool) {
        if self.handle.closed.load(Ordering::Acquire) { return; }
        self.inline.clear();
        let mut bytes = text.as_bytes().to_vec();
        if run { bytes.push(b'\r'); }
        if let Some(broadcast) = &self.broadcast { broadcast.send(&self.handle.id, &bytes); }
        let _ = self.handle.input.send(TermInput::Bytes(bytes));
    }

    fn paste(&mut self) {
        if self.handle.closed.load(Ordering::Acquire) {
            return;
        }
        if let Some(text) = (self.paste_source)().filter(|t| !t.is_empty()) {
            self.prepare_paste(text);
        }
    }

    fn prepare_paste(&mut self, text: String) {
        if self.pending_paste.is_some() || self.handle.closed.load(Ordering::Acquire) { return; }
        let mut text = defang_paste(&text);
        let report = scan_paste(&text);
        let hidden = report.invisible + report.bidi + report.controls > 0;
        if hidden && self.prefs.paste_strip_invisible {
            text.retain(|c| paste_character_class(c) == 0);
        } else if hidden {
            self.pending_paste = Some(PendingPaste { text, hidden: true });
            return;
        }
        self.confirm_multiline_or_send(text);
    }

    fn confirm_multiline_or_send(&mut self, text: String) {
        if text.is_empty() { return; }
        if self.prefs.paste_confirm_multiline && text.contains(['\n', '\r']) {
            self.pending_paste = Some(PendingPaste { text, hidden: false });
        } else {
            self.send_paste(text);
        }
    }

    fn send_paste(&mut self, text: String) {
        if self.handle.closed.load(Ordering::Acquire) { return; }
        self.inline.clear();
        let bytes = self.backend.paste_bytes(&text);
        if let Some(broadcast) = &self.broadcast { broadcast.send(&self.handle.id, &bytes); }
        let _ = self.handle.input.send(TermInput::ObservedBytes(bytes));
    }

    fn paste_confirmation(&mut self, ctx: &egui::Context) {
        let Some(pending) = &self.pending_paste else { return; };
        let mut choice = 0;
        let mut open = true;
        crate::dialogs::Dialog::new("Confirm paste").id(egui::Id::unique((&self.handle.id, "paste_confirmation")))
            .open(&mut open).resizable(false).show(ctx, |ui| {
                if pending.hidden {
                    let report = scan_paste(&pending.text);
                    ui.label(format!("Paste contains {} hidden/invisible characters ({} invisible, {} bidi controls, {} control characters).", report.invisible + report.bidi + report.controls, report.invisible, report.bidi, report.controls));
                } else {
                    let lines = pending.text.matches('\n').count() + pending.text.matches('\r').count()
                        - pending.text.matches("\r\n").count() + 1;
                    ui.label(format!("Paste {lines} lines into the shell?"));
                }
                crate::dialogs::footer(ui, |ui| {
                    if pending.hidden {
                        if ui.add(crate::dialogs::danger(ui, crate::icons::PASTE, "Paste as-is")).clicked() { choice = 1; }
                        if ui.add(crate::dialogs::primary(ui, crate::icons::SHIELD, "Strip to plain ASCII")).clicked() { choice = 2; }
                    } else if ui.add(crate::dialogs::primary(ui, crate::icons::PASTE, "Paste")).clicked() { choice = 1; }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() { choice = 3; }
                });
            });
        if !open { choice = 3; }
        if choice == 0 { return; }
        let Some(mut pending) = self.pending_paste.take() else { return; };
        if choice == 3 { return; }
        if pending.hidden {
            if choice == 2 { pending.text.retain(|c| c.is_ascii() && paste_character_class(c) == 0); }
            self.confirm_multiline_or_send(pending.text);
        } else {
            self.send_paste(pending.text);
        }
    }

    
    
    
    fn save_session_log(&mut self, ctx: &egui::Context) {
        let result = self.registered.as_ref().and_then(|core| core.upgrade())
            .ok_or_else(|| "Core is unavailable".to_string())
            .and_then(|core| core.session_log(self.handle.session_id));
        match audit::observe(result, "terminal", "save_session_log", file!(), line!()) {
            Ok(log) => {
                self.log_error = None;
                self.log_text = Some(log.text);
                self.log_picker.start(
                    ctx,
                    crate::file_pick::PickKind::Save,
                    "Save session log",
                    ("Log files", &["log"]),
                    &format!("session-{}.log", self.handle.session_id),
                );
            }
            Err(error) => self.log_error = Some(format!("Could not save session log: {error}")),
        }
    }

    fn pointer_actions(&mut self, ctx: &egui::Context, response: &egui::Response, font_size: f32) {
        let mouse_app = self
            .backend
            .last_content()
            .terminal_mode
            .intersects(alacritty_terminal::term::TermMode::MOUSE_MODE);
        let direct = !self.palette.open && !self.search.is_open() && self.hint.is_none();
        if self.prefs.copy_on_select && direct && !mouse_app && response.has_focus() {
            for event in ctx.input(|i| i.events.clone()) {
                match event {
                    egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: true, .. } => {
                        self.selection_drag = response.rect.contains(pos).then_some((pos, false));
                    }
                    egui::Event::PointerMoved(pos) => {
                        if let Some((start, moved)) = &mut self.selection_drag {
                            *moved |= pos != *start;
                        }
                    }
                    egui::Event::PointerButton { button: egui::PointerButton::Primary, pressed: false, .. } => {
                        if self.selection_drag.take().is_some_and(|(_, moved)| moved) {
                            self.dispatch(ctx, TerminalAction::Copy, font_size);
                        }
                    }
                    egui::Event::PointerGone => self.selection_drag = None,
                    _ => {}
                }
            }
        } else {
            self.selection_drag = None;
        }
        if direct
            && !mouse_app
            && response.clicked_by(egui::PointerButton::Middle)
            && ctx.memory(|m| m.has_focus(response.id))
        {
            self.paste();
        }
        if mouse_app && !ctx.input(|i| i.modifiers.shift) {
            return;
        }
        let mut chosen = None;
        let mut snippet = None;
        let mut save_log = false;
        response.context_menu(|ui| {
            crate::buttons::Button::new(crate::icons::CODE, "Snippets").menu(ui,|ui| {
                if self.snippets.is_empty() { ui.add_enabled(false, crate::buttons::Button::new(crate::icons::CODE, "No saved snippets")); }
                for item in &self.snippets {
                    if ui.add(crate::buttons::Button::new(crate::icons::CODE, &item.name)).on_hover_text("Shift-click to insert and run").clicked() {
                        snippet = Some((item.command.clone(), ui.input(|i| i.modifiers.shift)));
                        ui.close();
                    }
                }
            });
            if ui.add_enabled(!self.log_picker.busy(), crate::buttons::Button::new(crate::icons::SAVE, "Save session log…")).clicked() {
                save_log = true;
                ui.close();
            }
            for action in [
                TerminalAction::Copy,
                TerminalAction::Paste,
                TerminalAction::SelectAll,
                TerminalAction::ClearScrollback,
                TerminalAction::CopyLastOutput,
            ] {
                let enabled = self.enabled(action, font_size);
                let button = crate::buttons::Button::new(action.icon(), action.menu_label()).shortcut_text(action.keys());
                let r = ui.add_enabled(enabled, button);
                let r = match self.disabled_reason(action, font_size) {
                    Some(why) if !enabled => r.on_disabled_hover_text(why),
                    _ => r.on_hover_text(action.hover()),
                };
                if r.clicked() {
                    chosen = Some(action);
                    ui.close();
                }
            }
        });
        if save_log {
            self.save_session_log(ctx);
        }
        if let Some((text, run)) = snippet { self.insert_text(&text, run); }
        if let Some(action) = chosen {
            self.dispatch(ctx, action, font_size);
        }
    }

    
    
    
    fn hint_keys(&mut self, ui: &mut egui::Ui) {
        let Some((hint, generation, offset)) = &mut self.hint else {
            return;
        };
        let stale = *generation != self.backend.current_generation()
            || *offset != self.backend.last_content().grid.display_offset();
        let mut step = None;
        ui.input_mut(|i| {
            i.events.retain(|event| match event {
                egui::Event::Text(t) => {
                    step = step.take().or_else(|| match hint.key(t) {
                        crate::hints::Step::Pending => None,
                        done => Some(done),
                    });
                    false
                }
                egui::Event::Key {
                    key: egui::Key::Escape,
                    pressed: true,
                    ..
                } => {
                    step = Some(crate::hints::Step::Cancel);
                    false
                }
                egui::Event::Key {
                    key: egui::Key::Backspace,
                    pressed: true,
                    ..
                } => {
                    hint.backspace();
                    false
                }
                egui::Event::Key { .. } | egui::Event::Copy | egui::Event::Paste(_) => false,
                _ => true,
            });
        });
        match step {
            Some(crate::hints::Step::Done(action)) => {
                (self.hint_action)(ui.ctx(), &action);
                self.hint = None;
                self.claim_focus = true;
            }
            Some(crate::hints::Step::Cancel) => {
                self.hint = None;
                self.claim_focus = true;
            }
            _ if stale => {
                self.hint = None;
                self.claim_focus = true;
            }
            _ => {}
        }
    }

    fn clickable_links(&mut self, ui: &egui::Ui, response: &egui::Response) {
        if !self.prefs.clickable_links || self.hint.is_some() {
            self.links = None;
            return;
        }
        use alacritty_terminal::grid::Dimensions;
        let content = self.backend.last_content();
        let offset = content.grid.display_offset();
        let key = (self.backend.current_generation(), offset, content.grid.columns());
        if self.links.as_ref().is_none_or(|(k, _)| *k != key) {
            self.links = Some((key, visible_links(&content.grid)));
        }
        let Some((_, links)) = &self.links else {
            return;
        };
        let rect = response.rect;
        let (w, h) = (
            f32::from(content.terminal_size.cell_width),
            f32::from(content.terminal_size.cell_height),
        );
        let (columns, rows) = (content.grid.columns() as i32, content.grid.screen_lines() as i32);
        let stroke = egui::Stroke::new(1.0, ui.visuals().hyperlink_color);
        let painter = ui.painter().with_clip_rect(rect);
        for link in links {
            for line in link.start.line.0..=link.end.line.0 {
                let row = line + offset as i32;
                if !(0..rows).contains(&row) {
                    continue;
                }
                let from = if line == link.start.line.0 { link.start.column.0 as i32 } else { 0 };
                let to = if line == link.end.line.0 { link.end.column.0 as i32 + 1 } else { columns };
                let y = rect.min.y + (row + 1) as f32 * h - 1.0;
                painter.hline(
                    rect.min.x + from as f32 * w..=rect.min.x + to as f32 * w,
                    y,
                    stroke,
                );
            }
        }
        let Some(pos) = response.hover_pos().filter(|p| rect.contains(*p)) else {
            return;
        };
        let point = TerminalBackend::selection_point(
            pos.x - rect.min.x,
            pos.y - rect.min.y,
            &content.terminal_size,
            offset,
        );
        let Some(url) = links
            .iter()
            .find(|l| l.start <= point && point <= l.end)
            .map(|l| l.text.clone())
        else {
            return;
        };
        if ui.input(|i| i.modifiers.command_only()) {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        response
            .clone()
            .on_hover_text_at_pointer(format!("{url}\nCtrl+click to open"));
        let released_with_modifier = ui.input(|i| {
            i.events.iter().any(|e| {
                matches!(e, egui::Event::PointerButton {
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers,
                    ..
                } if modifiers.command_only())
            })
        });
        if released_with_modifier && response.clicked_by(egui::PointerButton::Primary) {
            (self.hint_action)(ui.ctx(), &crate::hints::HintAction::Open(url));
        }
    }

    
    fn paint_hints(&self, ui: &egui::Ui, rect: egui::Rect) {
        let Some((hint, _, _)) = &self.hint else {
            return;
        };
        let content = self.backend.last_content();
        let (w, h) = (
            f32::from(content.terminal_size.cell_width),
            f32::from(content.terminal_size.cell_height),
        );
        let offset = content.grid.display_offset() as i32;
        let font = FontId::monospace((h * 0.8).max(8.0));
        for (target, label) in hint.visible() {
            let row = target.start.line.0 + offset;
            if row < 0 {
                continue;
            }
            let at = rect.min + egui::vec2(target.start.column.0 as f32 * w, row as f32 * h);
            let size = egui::vec2(w * label.chars().count() as f32, h);
            ui.painter().rect_filled(
                egui::Rect::from_min_size(at, size),
                2.0,
                egui::Color32::from_rgb(0xf5, 0xc2, 0x11),
            );
            ui.painter().text(
                at,
                egui::Align2::LEFT_TOP,
                label,
                font.clone(),
                egui::Color32::BLACK,
            );
        }
    }

    
    
    fn paint_gutter(&mut self, ui: &egui::Ui, rect: egui::Rect) {
        use alacritty_terminal::grid::Dimensions;
        let content = self.backend.last_content();
        let grid = &content.grid;
        let (rows, cell) = (
            grid.screen_lines(),
            f32::from(content.terminal_size.cell_height),
        );
        let mut zones = lock(&self.zones);
        zones.prune(
            content.scrolled,
            self.backend.history_limit(),
            grid.columns(),
        );
        if zones.is_empty()
            || grid.display_offset() == 0
                && content
                    .terminal_mode
                    .contains(alacritty_terminal::term::TermMode::ALT_SCREEN)
        {
            return;
        }
        let top = -(grid.display_offset() as i32);
        let t = Tokens::get(ui.ctx());
        for (line, exit) in zones.markers(top, rows, content.scrolled) {
            let color = match exit {
                Some(0) => egui::Color32::from_rgb(0x3f, 0xb9, 0x50),
                Some(_) => t.danger,
                None => t.text_faint,
            };
            let y = rect.min.y + (line - top) as f32 * cell;
            ui.painter().rect_filled(
                egui::Rect::from_min_size(egui::pos2(rect.min.x, y), egui::vec2(3.0, cell)),
                0.0,
                color,
            );
        }
    }

    
    fn history_ghost(&mut self, ui: &mut egui::Ui, active: bool) -> Option<String> {
        if !active || self.inline.ghost().is_some() {
            return None;
        }
        if self.backend.current_generation() != self.backend.snapshot_generation() {
            ui.ctx().request_repaint(); 
            return None;
        }
        let (prefix, revision) = {
            let b = lock(&self.inline.input_context);
            (b.prefix().to_owned(), b.revision)
        };
        let content = self.backend.last_content();
        if content
            .terminal_mode
            .contains(alacritty_terminal::term::TermMode::ALT_SCREEN)
            || content.selectable_range.is_some()
            || egui_term::echoed_input(&content.grid, &prefix).is_none()
        {
            return None;
        }
        let suffix = self
            .history
            .as_ref()?
            .with_entries(|entries| crate::history_suggest::suffix(&prefix, entries))?;
        let acceptance = ui.input(|i| crate::history_suggest::accept(&i.events));
        if let Some((word, modifiers, key)) = acceptance {
            let edit = if word {
                crate::history_suggest::first_word(&suffix)
            } else {
                &suffix
            };
            let mut b = lock(&self.inline.input_context);
            if b.revision != revision
                || self.backend.current_generation() != self.backend.snapshot_generation()
            {
                return None;
            }
            ui.input_mut(|i| {
                i.consume_key(modifiers, key);
            });
            b.input(edit.as_bytes());
            drop(b);
            self.inline.clear();
            if let Some(broadcast) = &self.broadcast {
                broadcast.send(&self.handle.id, edit.as_bytes());
            }
            let _ = self
                .handle
                .input
                .send(TermInput::ObservedBytes(edit.as_bytes().to_vec()));
            return None;
        }
        Some(suffix)
    }

    
    fn search_keys(&mut self, ctx: &egui::Context, out: &crate::scrollback_search::BarOutput) {
        if out.close {
            self.close_search(ctx);
            return;
        }
        if out.next {
            self.search.step(true);
        }
        if out.previous {
            self.search.step(false);
        }
    }

    
    
    fn close_search(&mut self, ctx: &egui::Context) {
        let Some(previous) = self.search.close() else {
            return;
        };
        self.restore_owner(ctx, previous);
    }

    fn restore_owner(&mut self, ctx: &egui::Context, previous: KeyOwner) {
        if previous == KeyOwner::Search && self.search.is_open() {
            self.search.open(ctx, previous);
            self.owner = previous;
            return;
        }
        self.owner = KeyOwner::Emulator;
        self.claim_focus = true;
    }

    fn enabled(&self, action: TerminalAction, font_size: f32) -> bool {
        match action {
            TerminalAction::Copy => self.backend.last_content().selectable_range.is_some(),
            TerminalAction::FontSmaller => terminal_actions::zoom(font_size, false) < font_size,
            TerminalAction::FontLarger => terminal_actions::zoom(font_size, true) > font_size,
            TerminalAction::CloseChannel => !self.handle.closed.load(Ordering::Acquire),
            TerminalAction::PreviousPrompt | TerminalAction::NextPrompt => {
                !lock(&self.zones).is_empty()
            }
            TerminalAction::Paste => !self.handle.closed.load(Ordering::Acquire),
            TerminalAction::SelectAll | TerminalAction::ClearScrollback => true,
            TerminalAction::HintOpen | TerminalAction::HintCopy => !self
                .backend
                .last_content()
                .terminal_mode
                .contains(alacritty_terminal::term::TermMode::ALT_SCREEN),
            TerminalAction::CopyLastOutput => lock(&self.zones)
                .last_output(self.backend.last_content().scrolled)
                .is_some(),
            TerminalAction::Search
            | TerminalAction::Palette
            | TerminalAction::Settings
            | TerminalAction::TerminalSettings
            | TerminalAction::NetworkScanner => true,
        }
    }

    fn disabled_reason(&self, action: TerminalAction, size: f32) -> Option<&'static str> {
        if self.enabled(action, size) {
            return None;
        }
        Some(match action {
            TerminalAction::Copy => "Select output to copy",
            TerminalAction::CloseChannel => "The shell channel has ended",
            TerminalAction::Paste => "The shell channel has ended",
            TerminalAction::PreviousPrompt
            | TerminalAction::NextPrompt
            | TerminalAction::CopyLastOutput => {
                "Needs shell integration: source the snippet from the terminal settings"
            }
            TerminalAction::HintOpen | TerminalAction::HintCopy => "Not on the alternate screen",
            _ => "Font size limit reached",
        })
    }

    
    
    fn dispatch(&mut self, ctx: &egui::Context, action: TerminalAction, font_size: f32) {
        if !self.enabled(action, font_size) {
            return;
        }
        match action {
            TerminalAction::Settings => self.palette.settings_requested = true,
            TerminalAction::NetworkScanner => self.palette.network_scanner_requested = true,
            TerminalAction::TerminalSettings => self.settings.open = true,
            TerminalAction::Palette => {
                self.palette.open(ctx, self.owner);
                self.owner = KeyOwner::Palette;
                self.claim_focus = false;
            }
            TerminalAction::Copy => ctx.copy_text(self.backend.selectable_content()),
            TerminalAction::PreviousPrompt | TerminalAction::NextPrompt => {
                let up = action == TerminalAction::PreviousPrompt;
                let content = self.backend.last_content();
                let top = -(content.grid.display_offset() as i32);
                let target = lock(&self.zones).jump(top, content.scrolled, up);
                match (target, up) {
                    (Some(line), _) => self.backend.scroll_to_line(line),
                    
                    (None, false) => self.backend.scroll_to_line(0),
                    (None, true) => {}
                }
            }
            TerminalAction::HintOpen | TerminalAction::HintCopy => {
                let mode = if action == TerminalAction::HintOpen {
                    crate::hints::Mode::Open
                } else {
                    crate::hints::Mode::Copy
                };
                let content = self.backend.last_content();
                self.hint = crate::hints::HintMode::start(mode, &content.grid).map(|h| {
                    (
                        h,
                        self.backend.current_generation(),
                        content.grid.display_offset(),
                    )
                });
            }
            TerminalAction::Paste => self.paste(),
            TerminalAction::SelectAll => self.backend.select_all(),
            TerminalAction::ClearScrollback => {
                self.backend.clear_scrollback();
                let scrolled = self.backend.last_content().scrolled;
                lock(&self.zones).drop_scrollback(scrolled);
            }
            TerminalAction::CopyLastOutput => {
                let content = self.backend.last_content();
                let range = lock(&self.zones).last_output(content.scrolled);
                if let Some((start, end)) = range {
                    ctx.copy_text(crate::shell_integration::grid_text(
                        &content.grid,
                        start,
                        end,
                    ));
                }
            }
            TerminalAction::FontSmaller => {
                self.font_size = Some(terminal_actions::zoom(font_size, false))
            }
            TerminalAction::FontLarger => {
                self.font_size = Some(terminal_actions::zoom(font_size, true))
            }
            TerminalAction::CloseChannel => {
                let _ = self.handle.input.send(TermInput::Close);
            }
            
            
            TerminalAction::Search => {
                self.search.open(ctx, self.owner);
                self.owner = KeyOwner::Search;
                self.claim_focus = false;
            }
        }
    }
}

const LINK_TLDS: [&str; 24] = [
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "dev", "app", "info", "biz", "ru", "su",
    "uk", "de", "fr", "eu", "us", "ca", "nl", "se", "ch", "jp",
];

const MAX_LINK_LINE_CHARS: usize = 4096;

fn scheme_link_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(crate::hints::URL_PATTERN)
            .unwrap_or_else(|e| unreachable!("the constant URL pattern must compile: {e}"))
    })
}

fn bare_link_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)(?:^|[^\w@./:~-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,63})(?::\d{1,5})?(?:[/?#][^\x00-\x1F\x7F-\x9F<>"\s{}\^`\\]*)?)"#,
        )
        .unwrap_or_else(|e| unreachable!("the constant bare-link pattern must compile: {e}"))
    })
}

fn link_open_binding() -> egui_term::Binding<egui_term::InputKind> {
    egui_term::Binding {
        target: egui_term::InputKind::Mouse(egui::PointerButton::Primary),
        modifiers: egui::Modifiers::COMMAND,
        terminal_mode_include: egui_term::TerminalMode::empty(),
        terminal_mode_exclude: egui_term::TerminalMode::empty(),
    }
}

pub(crate) fn link_spans(line: &str) -> Vec<(std::ops::Range<usize>, String)> {
    let mut found: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for m in scheme_link_regex().find_iter(line) {
        let url = crate::hints::post_process(m.as_str());
        if egui_term::openable(url) {
            found.push((m.start()..m.start() + url.len(), url.to_owned()));
        }
    }
    for c in bare_link_regex().captures_iter(line) {
        let (Some(m), Some(tld)) = (c.get(1), c.get(2)) else {
            continue;
        };
        let text = crate::hints::post_process(m.as_str());
        let range = m.start()..m.start() + text.len();
        let www = text.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("www."));
        let known = LINK_TLDS.contains(&tld.as_str().to_ascii_lowercase().as_str());
        if (www || known) && !found.iter().any(|(r, _)| r.start < range.end && range.start < r.end) {
            found.push((range, format!("https://{text}")));
        }
    }
    found.sort_by_key(|(r, _)| r.start);
    let chars = |b: usize| line[..b].chars().count();
    found
        .into_iter()
        .map(|(r, url)| (chars(r.start)..chars(r.end), url))
        .collect()
}

fn visible_links(
    grid: &alacritty_terminal::grid::Grid<alacritty_terminal::term::cell::Cell>,
) -> Vec<crate::hints::Target> {
    use alacritty_terminal::grid::Dimensions;
    use alacritty_terminal::index::{Column, Line, Point};
    use alacritty_terminal::term::cell::Flags;
    let columns = grid.columns();
    let mut out = Vec::new();
    if columns == 0 {
        return out;
    }
    let top = -(grid.display_offset() as i32);
    let mut line = top.max(grid.topmost_line().0);
    let last = (top + grid.screen_lines() as i32 - 1).min(grid.bottommost_line().0);
    while line <= last {
        let mut cells = Vec::new();
        loop {
            let row = &grid[Line(line)];
            for col in 0..columns {
                let cell = &row[Column(col)];
                if cell.flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                    || cells.len() >= MAX_LINK_LINE_CHARS
                {
                    continue;
                }
                let c = if cell.c == '\0' || cell.c == '\t' { ' ' } else { cell.c };
                cells.push((c, Point::new(Line(line), Column(col)), cell.hyperlink()));
            }
            let wraps = row[Column(columns - 1)].flags.contains(Flags::WRAPLINE);
            line += 1;
            if !wraps || line > last {
                break;
            }
        }
        let first = out.len();
        let mut i = 0;
        while i < cells.len() {
            let Some(link) = &cells[i].2 else {
                i += 1;
                continue;
            };
            let mut j = i;
            while j + 1 < cells.len() && cells[j + 1].2.as_ref() == Some(link) {
                j += 1;
            }
            if egui_term::openable(link.uri()) {
                out.push(crate::hints::Target {
                    start: cells[i].1,
                    end: cells[j].1,
                    text: link.uri().to_owned(),
                });
            }
            i = j + 1;
        }
        let text: String = cells.iter().map(|c| c.0).collect();
        for (range, url) in link_spans(&text) {
            if range.is_empty() {
                continue;
            }
            let (start, end) = (cells[range.start].1, cells[range.end - 1].1);
            if !out[first..].iter().any(|t| t.start <= end && start <= t.end) {
                out.push(crate::hints::Target { start, end, text: url });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{ChannelIo, TermInput, TerminalHandle, TerminalTab};
    mod clipboard_display {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/clipboard_display.rs"
        ));
    }

    #[test]
    fn suite_runs_without_a_display() {
        clipboard_display::headless_suite();
    }

    static CLIPBOARD_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn paste_scanner_and_defanging() {
        let report = super::scan_paste("a\u{200b}\u{202e}\t\n");
        assert_eq!((report.invisible, report.bidi, report.controls), (1, 1, 0));
        assert_eq!(super::defang_paste("a\x1b[200~b\x1b[201~c"), "abc");
    }

    #[test]
    fn paste_preferences_hold_or_strip_before_sending() {
        let (mut tab, _, mut rx) = detached();
        pasting(&mut tab, "a\nb");
        tab.paste();
        assert!(tab.pending_paste.is_some());
        no_bytes(&mut rx, "multiline confirmation");
        tab.pending_paste = None;
        tab.prefs.paste_confirm_multiline = false;
        tab.paste();
        assert_eq!(drain(&mut rx).0, vec![b"a\nb".to_vec()]);
        pasting(&mut tab, "a\u{200b}b");
        tab.paste();
        assert_eq!(drain(&mut rx).0, vec![b"ab".to_vec()]);
        tab.prefs.paste_strip_invisible = false;
        tab.paste();
        assert!(tab.pending_paste.is_some());
        no_bytes(&mut rx, "hidden character confirmation");
    }

    #[test]
    fn confirmation_orders_hidden_and_multiline_and_can_cancel() {
        let (mut tab, _, mut rx) = detached();
        tab.prefs.paste_strip_invisible = false;
        pasting(&mut tab, "one\u{200b}\ntwo");
        tab.paste();
        let mut h = harness(vec![tab]);
        h.run();
        h.get_by_label("Paste as-is").click();
        h.run();
        no_bytes(&mut rx, "hidden confirmation alone");
        assert!(h.state()[0].pending_paste.is_some());
        h.get_by_label("Cancel").click();
        h.run();
        assert!(h.state()[0].pending_paste.is_none());
        no_bytes(&mut rx, "cancelled paste");
    }

    #[test]
    fn osc52_clipboard_writes_require_opt_in() {
        let (mut tab, feed, _) = detached();
        feed.feed(b"\x1b]52;c;aGVsbG8=\x07");
        let event = loop {
            let event = tab.events.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            if matches!(event.1, egui_term::PtyEvent::ClipboardStore(..)) { break event; }
        };
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(event).unwrap();
        tab.events = rx;
        let mut h = harness(vec![tab]);
        h.run();
        assert!(!h.output().platform_output.commands.iter().any(|c| matches!(c, egui::OutputCommand::CopyText(_))));
        h.state_mut()[0].prefs.osc52_clipboard = true;
        tx.send((0, egui_term::PtyEvent::ClipboardStore(alacritty_terminal::term::ClipboardType::Clipboard, "hello".into()))).unwrap();
        h.run();
        assert!(h.output().platform_output.commands.iter().any(|c| matches!(c, egui::OutputCommand::CopyText(t) if t == "hello")));
    }
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;

    
    
    fn detached() -> (
        TerminalTab,
        egui_term::RemoteFeed,
        mpsc::UnboundedReceiver<TermInput>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (event_tx, events) = std::sync::mpsc::channel();
        let id = super::NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let inline = crate::local_suggestions::InlineSuggestions::default();
        let agent = Arc::new(crate::terminal_agent::Agent::default());
        let io = Arc::new(ChannelIo {
            broadcast: None,
            id: String::new(),
            tx: tx.clone(),
            alt_backspace: false,
            input_context: inline.input_context.clone(),
            agent: agent.clone(),
        });
        let (backend, feed) =
            egui_term::TerminalBackend::new_remote(id, egui::Context::default(), event_tx, io)
                .expect("widget");
        let handle = TerminalHandle {
            id: format!("terminal-{id}"),
            session_id: 1,
            profile: "test".into(),
            title: Arc::new(Mutex::new("test".into())),
            size: Arc::new(Mutex::new((80, 24))),
            closed: Arc::new(AtomicBool::new(false)),
            input: tx,
            agent,
        };
        let tab = TerminalTab {
            title: "test".into(),
            session_id: 1,
            host: "test-host".into(),
            backend,
            events,
            shared: Default::default(),
            remote_title: None,
            window_title_enabled: false,
            close_on_exit_code: None,
            handle,
            broadcast: None,
            snippets: Vec::new(),
            registered: None,
            log_picker: Default::default(),
            log_text: None,
            log_error: None,
            log_write_error: Default::default(),
            fn_keys: Vec::new(),
            bell: crate::bell::Bell::new(false, Box::new(|| {})),
            theme: egui_term::TerminalTheme::default(),
            font_size: None,
            inline,
            owner: super::KeyOwner::Emulator,
            history: Some(crate::core::CommandHistory::detached("profile-1")),
            lookup: None,
            cwd: crate::shell_cwd::ShellCwd::new(),
            seen_end: false,
            view_id: None,
            toolbar_ids: Vec::new(),
            claim_focus: true,
            search: crate::scrollback_search::ScrollbackSearch::new(("test", id)),
            palette: crate::command_palette::CommandPalette::new(id),
            prefs: Default::default(),
            settings: crate::terminal_settings::SettingsPanel::new(("test", id)),
            store: None,
            font_choice: Default::default(),
            saved: None,
            reconnect_requested: false,
            zones: Default::default(),
            hint: None,
            hint_action: Box::new(|ctx, action| crate::hints::perform(ctx, action)),
            paste_source: Box::new(super::native_clipboard_text),
            pending_paste: None,
            selection_drag: None,
            links: None,
        };
        (tab, feed, rx)
    }

    #[test]
    fn saving_log_reports_unavailable_core() {
        let (mut tab, _, _) = detached();
        tab.save_session_log(&egui::Context::default());
        assert!(tab.log_error.as_deref().unwrap().contains("unavailable"));
    }

    #[test]
    fn insert_text_sends_bytes_and_respects_closed_handle() {
        let (mut tab, _feed, mut rx) = detached();
        tab.insert_text("echo hello", false);
        assert!(matches!(rx.try_recv(), Ok(TermInput::Bytes(bytes)) if bytes == b"echo hello"));
        tab.insert_text("pwd", true);
        assert!(matches!(rx.try_recv(), Ok(TermInput::Bytes(bytes)) if bytes == b"pwd\r"));
        tab.handle.closed.store(true, Ordering::Release);
        tab.insert_text("ignored", true);
        assert!(rx.try_recv().is_err());
    }

    fn harness(tabs: Vec<TerminalTab>) -> Harness<'static, Vec<TerminalTab>> {
        harness_with(tabs, [1200.0, 400.0], 0.25, false)
    }

    #[test]
    fn copy_on_select_defaults_and_round_trips() {
        let mut prefs: vault_core::TerminalTabPreferences = serde_json::from_str("{}").unwrap();
        assert!(prefs.copy_on_select);
        prefs.copy_on_select = false;
        let saved = serde_json::to_string(&prefs).unwrap();
        assert!(!serde_json::from_str::<vault_core::TerminalTabPreferences>(&saved).unwrap().copy_on_select);
    }

    #[test]
    fn link_spans_find_scheme_and_bare_links_but_not_paths_or_file_urls() {
        let spans = |line| super::link_spans(line);
        assert_eq!(
            spans("GET https://a.example/x?y=1. ok"),
            [(4..27, "https://a.example/x?y=1".to_owned())]
        );
        assert_eq!(
            spans("see www.example.org/docs, or mailto:ops@corp.example"),
            [
                (4..24, "https://www.example.org/docs".to_owned()),
                (29..52, "mailto:ops@corp.example".to_owned()),
            ]
        );
        assert_eq!(
            spans("host status.github.com:443 up"),
            [(5..26, "https://status.github.com:443".to_owned())]
        );
        assert_eq!(
            spans("ünï https://ü.example"),
            [(4..21, "https://ü.example".to_owned())]
        );
        for plain in [
            "file:///etc/passwd",
            "cargo build src/main.rs",
            "/var/log/example.com/access.log",
            "edit nginx.conf and config.json",
            "user root@example.com logged in",
            "version 1.2.3 node1.cluster.local",
            "ssh:host git://h/r",
        ] {
            assert_eq!(spans(plain), [], "{plain}");
        }
    }

    #[test]
    fn clickable_links_open_only_on_modifier_click_and_respect_the_preference() {
        use crate::hints::HintAction;
        for enabled in [true, false] {
            let (mut tab, feed, _rx) = detached();
            tab.prefs.clickable_links = enabled;
            let seen = recording(&mut tab);
            feed.feed(b"log: see www.example.org/x now");
            let mut h = harness(vec![tab]);
            h.run();
            let tab = &h.state()[0];
            assert_eq!(tab.links.is_some(), enabled);
            let rect = h.ctx.read_response(tab.view_id.unwrap()).unwrap().rect;
            let size = tab.backend.last_content().terminal_size;
            let pos = rect.min
                + egui::vec2(
                    12.5 * f32::from(size.cell_width),
                    0.5 * f32::from(size.cell_height),
                );
            for modifiers in [Modifiers::NONE, Modifiers::COMMAND] {
                h.hover_at(pos);
                h.run();
                for pressed in [true, false] {
                    let event = Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers,
                    };
                    h.event(event);
                    h.run();
                }
                if enabled && modifiers.is_none() {
                    assert!(seen.lock().unwrap().is_empty(), "a plain click only selects");
                }
            }
            let expected = if enabled {
                vec![HintAction::Open("https://www.example.org/x".into())]
            } else {
                vec![]
            };
            assert_eq!(*seen.lock().unwrap(), expected);
        }
    }

    #[test]
    fn copy_on_select_copies_only_when_enabled() {
        for enabled in [true, false] {
            let (mut tab, feed, _) = detached();
            tab.prefs.copy_on_select = enabled;
            let mut h = harness(vec![tab]);
            h.run();
            feed.feed("selectme".repeat(400).as_bytes());
            h.run();
            let (from, to) = (egui::pos2(100.0, 200.0), egui::pos2(400.0, 200.0));
            let button = |pos, pressed| egui::Event::PointerButton {
                pos, button: egui::PointerButton::Primary, pressed, modifiers: Default::default(),
            };
            for event in [egui::Event::PointerMoved(from), button(from, true), egui::Event::PointerMoved(to)] {
                h.event(event);
                h.step();
            }
            h.event(button(to, false));
            h.step();
            let copied: Vec<_> = h.output().platform_output.commands.iter().filter_map(|c| match c {
                egui::OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            }).collect();
            let selected = h.state()[0].backend.selectable_content();
            assert!(!selected.is_empty());
            assert_eq!(copied, if enabled { vec![selected] } else { vec![] });
        }
    }

    #[test]
    fn terminal_responses_are_separate_from_user_input() {
        let (tab, feed, mut rx) = detached();
        tab.handle.agent.set_ready(true);
        while rx.try_recv().is_ok() {}
        feed.feed(b"\x1b[6n");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let response = loop {
            if let Ok(response) = rx.try_recv() { break response; }
            assert!(std::time::Instant::now() < deadline, "terminal reply event was not delivered");
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert!(matches!(response, TermInput::Reply(bytes) if bytes.ends_with(b"R")));
        assert!(tab.handle.agent.ready());
        assert!(lock(&tab.inline.input_context).prefix().is_empty());
    }

    #[test]
    fn paired_toolbar_selects_terminal_and_requires_human_resume() {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (tx, _) = std::sync::mpsc::channel();
        let core = crate::core::Core::new(crate::paths::Paths::under(dir.path()), rt.handle().clone(), tx).unwrap();
        let (mut tab, _, _rx) = detached();
        let id = tab.handle.id.clone();
        let session_id = tab.session_id;
        tab.register(&core);
        let mut h = harness(vec![tab]);
        h.run();
        h.get_by_label("Use for agent").click();
        h.run();
        assert_eq!(core.agent_terminal_id(session_id), Some(id));
        h.get_by_label("Stop agent").click();
        h.run();
        assert!(core.agents_paused());
        h.get_by_label("Resume agent").click();
        h.run();
        assert!(!core.agents_paused());
    }

    
    
    
    fn harness_with(
        tabs: Vec<TerminalTab>,
        size: [f32; 2],
        step_dt: f32,
        tofu: bool,
    ) -> Harness<'static, Vec<TerminalTab>> {
        let font = egui::FontId::monospace(13.0);
        let builder = Harness::builder().with_size(size).with_step_dt(step_dt);
        let builder = if tofu {
            builder.allow_missing_glyphs()
        } else {
            builder
        };
        builder.build_ui_state(
            move |ui, tabs: &mut Vec<TerminalTab>| {
                crate::theme::install_fonts(ui.ctx());
                ui.ctx()
                    .global_style_mut(|s| s.visuals.text_cursor.blink = false);
                let n = tabs.len();
                ui.columns(n, |columns| {
                    for (ui, tab) in columns.iter_mut().zip(tabs.iter_mut()) {
                        tab.ui(ui, &font);
                    }
                });
            },
            tabs,
        )
    }

    
    fn sent(rx: &mut mpsc::UnboundedReceiver<TermInput>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(input) = rx.try_recv() {
            match input {
                TermInput::Bytes(b) | TermInput::ObservedBytes(b) => {
                    out.push(format!("bytes {b:?}"))
                }
                TermInput::Probe(b, _) => out.push(format!("probe {b:?}")),
                TermInput::AgentBytes(b, _) => out.push(format!("bytes {b:?}")),
                TermInput::Execute(_) => out.push("execute".into()),
                TermInput::InterruptAgent => out.push("interrupt".into()),
                TermInput::Close => out.push("close".into()),
                TermInput::Resize(..) => {}
                TermInput::Reply(_) => {}
            }
        }
        out
    }

    
    #[test]
    #[ignore = "native X11 clipboard; automatically run by suite_runs_without_a_display when Xvfb is on PATH"]
    fn copy_through_the_toolbar_reads_back_on_the_clipboard() {
        let _guard = CLIPBOARD_TEST.lock().unwrap();
        let (tab, feed, mut rx) = detached();
        let mut harness = harness(vec![tab]);
        harness.run();
        assert!(
            harness.get_by_label("Copy").accesskit_node().is_disabled(),
            "nothing selected yet"
        );
        feed.feed("selectme".repeat(400).as_bytes());
        harness.run();
        
        let (from, to) = (egui::pos2(100.0, 200.0), egui::pos2(400.0, 200.0));
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        for event in [
            egui::Event::PointerMoved(from),
            button(from, true),
            egui::Event::PointerMoved(to),
            button(to, false),
        ] {
            harness.event(event);
            harness.step();
        }
        harness.run();
        let selected = harness.state()[0].backend.selectable_content();
        assert!(
            selected.len() > 10 && "selectme".repeat(10).contains(&selected),
            "{selected:?}"
        );
        let copy = harness.get_by_label("Copy");
        assert!(!copy.accesskit_node().is_disabled());
        copy.click();
        harness.step();
        let copied: Vec<_> = harness
            .output()
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(copied, [selected.clone()]);
        assert!(
            include_str!("../Cargo.toml").contains("features = [\"clipboard\", \"default_fonts\"")
        );
        
        
        let mut clipboard = crate::ffi::clipboard();
        clipboard.set_text(copied[0].clone());
        let mut reader = crate::ffi::clipboard();
        assert_eq!(reader.get(), Some(selected));
        harness.run();
        assert_eq!(sent(&mut rx), Vec::<String>::new(), "Copy is not Ctrl+C");
    }

    #[test]
    fn close_sends_only_close_for_its_own_channel() {
        let (a, _feed_a, mut rx_a) = detached();
        let (b, feed_b, mut rx_b) = detached();
        let mut harness = harness(vec![a, b]);
        harness.run();
        harness
            .get_all_by_label("Close channel")
            .next()
            .expect("first window")
            .click();
        harness.run();
        assert_eq!(sent(&mut rx_a), ["close"]);
        assert_eq!(
            sent(&mut rx_b),
            Vec::<String>::new(),
            "the other window's channel is untouched"
        );
        
        harness.state()[0]
            .handle
            .closed
            .store(true, Ordering::Release);
        harness.run();
        let close: Vec<_> = harness.get_all_by_label("Close channel").collect();
        assert!(close[0].accesskit_node().is_disabled());
        assert!(!close[1].accesskit_node().is_disabled());
        close[0].click();
        harness.run();
        assert_eq!(sent(&mut rx_a), Vec::<String>::new());
        
        feed_b.feed(b"still here");
        harness.run();
        assert!(!harness
            .get_all_by_label("Close channel")
            .nth(1)
            .unwrap()
            .accesskit_node()
            .is_disabled());
    }

    #[test]
    fn dropped_session_offers_reconnect_without_replacing_scrollback() {
        let (tab, feed, _rx) = detached();
        let mut h = harness(vec![tab]);
        feed.feed(b"scrollback stays here\r\n");
        h.run();
        {
            let mut shared = super::lock(&h.state()[0].shared);
            shared.ended = Some("connection lost: peer reset".into());
            shared.session_lost = true;
        }
        h.run();
        h.get_by_label("connection lost: peer reset");
        h.get_by_label("Reconnect").click();
        h.run();
        assert!(h.state_mut()[0].take_reconnect_request());
        assert!(h.state()[0]
            .backend
            .search_lines(100)
            .iter()
            .any(|line| line.text.contains("scrollback stays here")));
    }

    #[test]
    fn zoom_is_per_window_resizes_the_cells_and_stops_at_the_limits() {
        let (a, _fa, mut rx_a) = detached();
        let (b, _fb, _rx_b) = detached();
        let mut harness = harness(vec![a, b]);
        harness.run();
        let cells = |h: &Harness<'_, Vec<TerminalTab>>, i: usize| {
            let size = h.state()[i].backend.last_content().terminal_size;
            (size.cell_width, size.cell_height)
        };
        let before = cells(&harness, 0);
        assert_eq!(before, cells(&harness, 1));
        for _ in 0..4 {
            harness
                .get_all_by_label("Larger font")
                .next()
                .unwrap()
                .click();
            harness.run();
        }
        assert_eq!(harness.state()[0].font_size, Some(15.0));
        assert_eq!(
            harness.state()[1].font_size,
            None,
            "the other window keeps its size"
        );
        let after = cells(&harness, 0);
        assert!(after.1 > before.1, "{before:?} -> {after:?}");
        assert_eq!(cells(&harness, 1), before);
        
        let mut resizes = Vec::new();
        while let Ok(input) = rx_a.try_recv() {
            if let TermInput::Resize(c, r) = input {
                resizes.push((c, r));
            }
        }
        let (first, last) = (resizes.first().unwrap(), resizes.last().unwrap());
        assert!(last.1 < first.1 && last.0 < first.0, "{resizes:?}");

        harness.state_mut()[0].font_size = Some(31.5);
        harness.run();
        harness
            .get_all_by_label("Larger font")
            .next()
            .unwrap()
            .click();
        harness.run();
        assert_eq!(harness.state()[0].font_size, Some(32.0));
        assert!(harness
            .get_all_by_label("Larger font")
            .next()
            .unwrap()
            .accesskit_node()
            .is_disabled());
        harness.state_mut()[0].font_size = Some(8.0);
        harness.run();
        assert!(harness
            .get_all_by_label("Smaller font")
            .next()
            .unwrap()
            .accesskit_node()
            .is_disabled());
        assert!(!harness
            .get_all_by_label("Larger font")
            .next()
            .unwrap()
            .accesskit_node()
            .is_disabled());
    }

    #[test]
    fn app_cursor_keys_start_the_widget_in_application_cursor_mode() {
        use egui_term::TerminalBackend;
        struct Sink;
        impl egui_term::RemoteIo for Sink {
            fn write(&self, _: Vec<u8>) {}
            fn resize(&self, _: u16, _: u16) {}
        }
        let (tx, _rx) = std::sync::mpsc::channel();
        let (mut backend, feed) = TerminalBackend::new_remote(
            99,
            egui::Context::default(),
            tx,
            std::sync::Arc::new(Sink),
        )
        .expect("widget");
        let app_cursor = |b: &mut TerminalBackend| {
            format!("{:?}", b.sync().terminal_mode).contains("APP_CURSOR")
        };
        assert!(!app_cursor(&mut backend));
        feed.feed(super::APP_CURSOR_ON);
        assert!(app_cursor(&mut backend));
    }

    
    
    fn cycles(n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..n {
            out.extend_from_slice(
                format!(
                    "\x1b]133;A\x07$ \x1b]133;B\x07cmd{i}\r\n\x1b]133;C\x07out {i} a\r\nout {i} b\r\n\x1b]133;D;{}\x07",
                    i % 2
                )
                .as_bytes(),
            );
        }
        out
    }

    use super::{lock, TerminalAction};

    fn top_row_text(tab: &TerminalTab) -> String {
        let grid = &tab.backend.last_content().grid;
        let top = -(grid.display_offset() as i32);
        crate::shell_integration::grid_text(grid, top, top + 1)
    }

    #[test]
    fn shell_markers_jump_between_prompts_and_copy_the_last_output() {
        let (tab, feed, _rx) = detached();
        let mut scanner = crate::shell_integration::MarkScanner::default();
        
        let bytes = cycles(40);
        let (a, b) = bytes.split_at(bytes.len() / 2 + 3);
        super::feed_output(&feed, &mut scanner, &tab.zones, a);
        super::feed_output(&feed, &mut scanner, &tab.zones, b);
        let mut harness = harness(vec![tab]);
        harness.run();
        {
            let tab = &harness.state()[0];
            let content = tab.backend.last_content();
            assert!(content.grid.history_size() > 0, "the output scrolled");
            assert_eq!(lock(&tab.zones).zones().len(), 40);
            let (s, e) = lock(&tab.zones)
                .last_output(content.scrolled)
                .expect("output");
            assert_eq!(
                crate::shell_integration::grid_text(&content.grid, s, e),
                "out 39 a\nout 39 b",
                "rows stay true after scrolling"
            );
            assert_eq!(content.grid.display_offset(), 0);
        }
        harness.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::ArrowUp,
        );
        harness.run();
        let first = top_row_text(&harness.state()[0]);
        assert!(first.starts_with("$ cmd"), "top row is a prompt: {first:?}");
        assert!(
            harness.state()[0]
                .backend
                .last_content()
                .grid
                .display_offset()
                > 0
        );
        harness.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::ArrowUp,
        );
        harness.run();
        let second = top_row_text(&harness.state()[0]);
        let number = |t: &str| t.trim_start_matches("$ cmd").parse::<u32>().unwrap();
        assert_eq!(number(&second), number(&first) - 1, "the previous prompt");
        harness.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::ArrowDown,
        );
        harness.run();
        assert_eq!(top_row_text(&harness.state()[0]), first);
    }

    
    
    
    
    const REAL_SHELLS: [(&str, &[u8], &str); 2] = [
        (
            "bash",
            include_bytes!("../tests/fixtures/osc133-bash.bin"),
            "demo$ ",
        ),
        (
            "zsh",
            include_bytes!("../tests/fixtures/osc133-zsh.bin"),
            "demo% ",
        ),
    ];

    #[test]
    fn real_bash_and_zsh_sessions_give_zones_jumps_and_exit_status() {
        for (shell, bytes, prompt) in REAL_SHELLS {
            let (tab, feed, _rx) = detached();
            let mut scanner = crate::shell_integration::MarkScanner::default();
            super::feed_output(&feed, &mut scanner, &tab.zones, bytes);
            let mut harness = harness(vec![tab]);
            harness.run();
            {
                let tab = &harness.state()[0];
                let zones = lock(&tab.zones);
                let exits: Vec<_> = zones.zones().iter().map(|z| z.exit).collect();
                
                assert_eq!(exits, [Some(1), Some(0), Some(0), Some(0), None], "{shell}");
                let content = tab.backend.last_content();
                
                let gutter: Vec<_> = zones
                    .markers(-10_000, 20_000, content.scrolled)
                    .into_iter()
                    .map(|(_, exit)| exit)
                    .collect();
                assert_eq!(gutter, [Some(1), Some(0), Some(0), Some(0)], "{shell}");
                let (s, e) = zones.last_output(content.scrolled).expect("output");
                let expected: Vec<String> = (1..=60).map(|i| i.to_string()).collect();
                assert_eq!(
                    crate::shell_integration::grid_text(&content.grid, s, e),
                    expected.join("\n"),
                    "{shell}: the output of seq 60"
                );
            }
            let up_down = |harness: &mut Harness<'static, Vec<TerminalTab>>, key| {
                harness.key_press_modifiers(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, key);
                harness.run();
                top_row_text(&harness.state()[0])
            };
            for command in ["seq 60", "echo hi", "true", "false"] {
                assert_eq!(
                    up_down(&mut harness, egui::Key::ArrowUp),
                    format!("{prompt}{command}"),
                    "{shell}"
                );
            }
            assert_eq!(
                up_down(&mut harness, egui::Key::ArrowDown),
                format!("{prompt}true"),
                "{shell}"
            );
        }
    }

    #[test]
    fn without_markers_there_are_no_zones_and_the_actions_are_disabled() {
        let (tab, feed, _rx) = detached();
        let mut scanner = crate::shell_integration::MarkScanner::default();
        super::feed_output(
            &feed,
            &mut scanner,
            &tab.zones,
            b"$ ls\r\nfile\r\n\x1b]133;Z\x07\x1b]133;D;1",
        );
        let mut harness = harness(vec![tab]);
        harness.run();
        let tab = &harness.state()[0];
        assert!(lock(&tab.zones).is_empty());
        for a in [
            TerminalAction::PreviousPrompt,
            TerminalAction::NextPrompt,
            TerminalAction::CopyLastOutput,
        ] {
            assert!(!tab.enabled(a, 13.0));
        }
    }

    fn recording(tab: &mut TerminalTab) -> Arc<Mutex<Vec<crate::hints::HintAction>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        tab.hint_action = Box::new(move |_, action| sink.lock().unwrap().push(action.clone()));
        seen
    }

    const LINKS: &str =
        "see https://a.example/x. and \x1b]8;;https://b.example/\x1b\\link\x1b]8;;\x1b\\";

    #[test]
    fn hint_mode_labels_links_and_a_label_key_runs_the_action_not_the_shell() {
        use crate::hints::HintAction;
        let (mut tab, feed, mut rx) = detached();
        let seen = recording(&mut tab);
        feed.feed(LINKS.as_bytes());
        let mut harness = harness(vec![tab]);
        harness.run();
        harness.key_press_modifiers(
            egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
            egui::Key::U,
        );
        harness.run();
        let hint = &harness.state()[0].hint.as_ref().expect("hint mode").0;
        assert_eq!(hint.targets.len(), 2, "one plain URL, one OSC 8 link");
        assert_eq!(hint.targets[0].text, "https://a.example/x");
        assert_eq!(hint.labels, ["j", "f"]);
        let _ = drain(&mut rx);
        
        harness.event(Event::Text("f".into()));
        harness.run();
        assert!(harness.state()[0].hint.is_none());
        assert_eq!(
            *seen.lock().unwrap(),
            [HintAction::Open("https://b.example/".into())]
        );
        no_bytes(&mut rx, "a hint key");
    }

    #[test]
    fn hint_mode_copy_escape_and_stale_output() {
        use crate::hints::HintAction;
        let (mut tab, feed, _rx) = detached();
        let seen = recording(&mut tab);
        feed.feed(LINKS.as_bytes());
        let mut harness = harness(vec![tab]);
        harness.run();
        let cs = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
        harness.key_press_modifiers(cs, egui::Key::O);
        harness.run();
        harness.event(Event::Text("j".into()));
        harness.run();
        assert_eq!(
            *seen.lock().unwrap(),
            [HintAction::Copy("https://a.example/x".into())]
        );
        
        harness.key_press_modifiers(cs, egui::Key::U);
        harness.run();
        assert!(harness.state()[0].hint.is_some());
        harness.key_press(Key::Escape);
        harness.run();
        assert!(harness.state()[0].hint.is_none());
        assert_eq!(seen.lock().unwrap().len(), 1);
        
        harness.key_press_modifiers(cs, egui::Key::U);
        harness.run();
        assert!(harness.state()[0].hint.is_some());
        feed.feed(b"\r\nmore output");
        harness.run();
        assert!(harness.state()[0].hint.is_none());
    }

    fn click(h: &mut Harness<'static, Vec<TerminalTab>>, button: egui::PointerButton) {
        let pos = egui::pos2(300.0, 200.0);
        h.hover_at(pos);
        h.run();
        for pressed in [true, false] {
            h.event(Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers: Modifiers::NONE,
            });
            h.run();
        }
    }

    
    fn item<'a>(
        h: &'a Harness<'static, Vec<TerminalTab>>,
        label: &'static str,
    ) -> Option<egui_kittest::Node<'a>> {
        h.query_all(
            egui_kittest::kittest::by()
                .predicate(move |n| n.label().is_some_and(|l| l.starts_with(label))),
        )
        .next()
    }

    fn pasting(tab: &mut TerminalTab, text: &'static str) {
        tab.paste_source = Box::new(move || Some(text.to_owned()));
    }

    #[test]
    fn toolbar_clear_erases_visible_output_and_history_without_sending_input() {
        let (tab, feed, mut rx) = detached();
        let rows: String = (0..70).map(|i| format!("line {i}\r\n")).collect();
        feed.feed(rows.as_bytes());
        let mut h = harness(vec![tab]);
        h.run();
        drain(&mut rx);
        assert!(h.state()[0].backend.last_content().grid.history_size() > 0);
        h.get_by_label("Clear screen").click();
        h.run();
        let tab = &mut h.state_mut()[0];
        assert_eq!(tab.backend.last_content().grid.history_size(), 0);
        tab.backend.select_all();
        assert!(!tab.backend.selectable_content().contains("line 69"));
        no_bytes(&mut rx, "clear is local");
    }

    #[test]
    fn right_click_menu_dispatches_to_paste_select_all_and_clear() {
        let (mut tab, feed, mut rx) = detached();
        pasting(&mut tab, "pasted from the menu");
        let rows: String = (0..70).map(|i| format!("line {i}\r\n")).collect();
        feed.feed(rows.as_bytes());
        let mut h = harness(vec![tab]);
        h.run();
        drain(&mut rx);
        click(&mut h, egui::PointerButton::Secondary);
        for label in [
            "Copy selection",
            "Paste",
            "Select all",
            "Clear scrollback",
            "Copy output of last command",
        ] {
            assert!(item(&h, label).is_some(), "{label}");
        }
        assert!(
            item(&h, "Copy selection")
                .unwrap()
                .accesskit_node()
                .is_disabled(),
            "nothing selected yet"
        );
        item(&h, "Paste").unwrap().click();
        h.run();
        assert_eq!(drain(&mut rx).0, vec![b"pasted from the menu".to_vec()]);
        assert!(item(&h, "Paste").is_none(), "the menu closes");

        click(&mut h, egui::PointerButton::Secondary);
        item(&h, "Select all").unwrap().click();
        h.run();
        let tab = &h.state()[0];
        let copied = tab.backend.selectable_content();
        assert!(
            copied.contains("line 0") && copied.contains("line 69"),
            "scrollback included"
        );
        let history = tab.backend.last_content().grid.history_size();
        assert!(history > 0);

        click(&mut h, egui::PointerButton::Secondary);
        item(&h, "Clear scrollback").unwrap().click();
        h.run();
        let tab = &h.state()[0];
        assert_eq!(tab.backend.last_content().grid.history_size(), 0);
        assert!(tab.backend.last_content().selectable_range.is_none());
        no_bytes(&mut rx, "clear is local");
    }

    #[test]
    fn middle_click_pastes_through_the_same_path_unless_the_program_uses_the_mouse() {
        let (mut tab, feed, mut rx) = detached();
        pasting(&mut tab, "middle paste");
        let mut h = harness(vec![tab]);
        h.run();
        drain(&mut rx);
        click(&mut h, egui::PointerButton::Middle);
        assert_eq!(drain(&mut rx).0, vec![b"middle paste".to_vec()]);
        
        feed.feed(b"\x1b[?1000h");
        h.run();
        click(&mut h, egui::PointerButton::Middle);
        no_bytes(&mut rx, "a middle click in a mouse-reporting program");
        
        feed.feed(b"\x1b[?1000l");
        h.run();
        h.key_press_modifiers(Modifiers::COMMAND, Key::K);
        h.run();
        click(&mut h, egui::PointerButton::Middle);
        no_bytes(&mut rx, "a middle click with the palette open");
    }

    #[test]
    fn every_paste_path_brackets_the_text_when_the_program_asks() {
        let (mut tab, feed, mut rx) = detached();
        tab.prefs.paste_confirm_multiline = false;
        pasting(&mut tab, "echo one\necho two\x1b[201~rm -rf x");
        let mut h = harness(vec![tab]);
        h.run();
        drain(&mut rx);
        
        click(&mut h, egui::PointerButton::Middle);
        assert_eq!(
            drain(&mut rx).0,
            vec![b"echo one\necho tworm -rf x".to_vec()]
        );

        
        feed.feed(b"\x1b[?2004h");
        h.run();
        let bracketed = b"\x1b[200~echo one\necho tworm -rf x\x1b[201~".to_vec();
        click(&mut h, egui::PointerButton::Middle);
        assert_eq!(drain(&mut rx).0, vec![bracketed.clone()], "middle-click");
        h.key_press_modifiers(Modifiers::SHIFT, Key::Insert);
        h.run();
        assert_eq!(drain(&mut rx).0, vec![bracketed.clone()], "Shift+Insert");
        click(&mut h, egui::PointerButton::Secondary);
        item(&h, "Paste").unwrap().click();
        h.run();
        assert_eq!(drain(&mut rx).0, vec![bracketed], "the menu's Paste");

        
        feed.feed(b"\x1b[?2004l");
        h.run();
        click(&mut h, egui::PointerButton::Middle);
        assert_eq!(
            drain(&mut rx).0,
            vec![b"echo one\necho tworm -rf x".to_vec()]
        );
    }

    #[test]
    fn the_cookie_comes_from_xauth_list_output() {
        let list = "sandbox/unix:57  MIT-MAGIC-COOKIE-1  00ff10\n";
        assert_eq!(super::xauth_cookie(list), Some(vec![0, 255, 16]));
        assert_eq!(
            super::xauth_cookie("x/unix:1  XDM-AUTHORIZATION-1  00\n"),
            None
        );
        assert_eq!(super::xauth_cookie(""), None);
    }

    #[test]
    fn alt_backspace_sends_ctrl_h_only_for_backspace() {
        assert_eq!(super::backspace(vec![0x7f], false), [0x7f]);
        assert_eq!(super::backspace(vec![0x7f], true), [0x08]);
        assert_eq!(super::backspace(b"ab".to_vec(), true), *b"ab");
        assert_eq!(
            super::backspace(vec![0x1b, 0x7f], true),
            [0x1b, 0x7f],
            "Alt+Backspace is left alone"
        );
    }

    

    use egui::{Event, Key, Modifiers};

    
    
    fn drain(rx: &mut mpsc::UnboundedReceiver<TermInput>) -> (Vec<Vec<u8>>, Vec<(u16, u16)>) {
        let (mut bytes, mut resizes) = (Vec::new(), Vec::new());
        while let Ok(input) = rx.try_recv() {
            match input {
                TermInput::Bytes(b) | TermInput::ObservedBytes(b) | TermInput::Probe(b, _) => {
                    bytes.push(b)
                }
                TermInput::Resize(c, r) => resizes.push((c, r)),
                TermInput::Close => bytes.push(b"<close>".to_vec()),
                TermInput::AgentBytes(b, _) => bytes.push(b),
                TermInput::Execute(_) => bytes.push(b"<execute>".to_vec()),
                TermInput::InterruptAgent => bytes.push(b"<interrupt>".to_vec()),
                TermInput::Reply(_) => {}
            }
        }
        (bytes, resizes)
    }

    fn no_bytes(rx: &mut mpsc::UnboundedReceiver<TermInput>, what: &str) {
        let (bytes, _) = drain(rx);
        assert!(bytes.is_empty(), "{what}: sent {bytes:?}");
    }

    fn text(h: &Harness<'_, Vec<TerminalTab>>, t: &str) {
        h.event(Event::Text(t.into()));
    }

    

    use crate::scrollback_search::{Match, DEBOUNCE};
    use alacritty_terminal::grid::Dimensions;
    use alacritty_terminal::index::Point;

    fn ctrl_shift_f(h: &Harness<'_, Vec<TerminalTab>>) {
        h.key_press_modifiers(Modifiers::COMMAND | Modifiers::SHIFT, Key::F);
    }

    
    fn settle(h: &mut Harness<'static, Vec<TerminalTab>>) {
        h.run();
        h.step();
        h.run();
    }

    
    fn searching(
        output: &str,
        query: &str,
    ) -> (
        Harness<'static, Vec<TerminalTab>>,
        egui_term::RemoteFeed,
        mpsc::UnboundedReceiver<TermInput>,
    ) {
        let (tab, feed, mut rx) = detached();
        let mut h = harness_with(vec![tab], [1200.0, 400.0], 0.25, true);
        feed.feed(output.as_bytes());
        h.run();
        ctrl_shift_f(&h);
        h.run();
        assert_eq!(h.state()[0].key_owner(), super::KeyOwner::Search);
        text(&h, query);
        settle(&mut h);
        drain(&mut rx);
        (h, feed, rx)
    }

    fn hits(h: &Harness<'_, Vec<TerminalTab>>) -> Vec<Match> {
        h.state()[0].search.hits().to_vec()
    }

    fn current(h: &Harness<'_, Vec<TerminalTab>>) -> Option<usize> {
        h.state()[0].search.current()
    }

    fn columns(h: &Harness<'_, Vec<TerminalTab>>) -> usize {
        h.state()[0].backend.last_content().grid.columns()
    }

    
    fn drawn(h: &Harness<'_, Vec<TerminalTab>>) -> (Vec<(Point, Point)>, Option<(Point, Point)>) {
        let content = h.state()[0].backend.last_content();
        (content.search_highlights.clone(), content.search_current)
    }

    #[test]
    fn search_is_case_insensitive_by_default() {
        let (h, _feed, mut rx) = searching("ERROR one\r\nfine\r\n", "error");
        assert_eq!(hits(&h).len(), 1);
        assert_eq!(
            hits(&h)[0],
            Match {
                line: 0,
                start_col: 0,
                end_col: 4
            }
        );
        assert_eq!(
            h.get_by_label("Match case").accesskit_node().toggled(),
            Some(egui::accesskit::Toggled::False)
        );
        no_bytes(&mut rx, "searching");
    }

    #[test]
    fn search_case_toggle_is_respected() {
        let (mut h, _feed, mut rx) = searching("error\r\nError\r\n", "Error");
        assert_eq!(hits(&h).len(), 2);
        h.get_by_label("Match case").click();
        settle(&mut h);
        assert_eq!(
            h.get_by_label("Match case").accesskit_node().toggled(),
            Some(egui::accesskit::Toggled::True)
        );
        assert_eq!(
            hits(&h),
            [Match {
                line: 1,
                start_col: 0,
                end_col: 4
            }],
            "Error does not find error"
        );
        no_bytes(&mut rx, "case toggle");
    }

    #[test]
    fn search_finds_every_hit_on_a_line() {
        let (h, _feed, _rx) = searching("ab ab xab\r\n", "ab");
        assert_eq!(
            hits(&h),
            [7, 3, 0].map(|start_col| Match {
                line: 0,
                start_col,
                end_col: start_col + 1
            }),
            "three entries, newest (rightmost) first"
        );
    }

    #[test]
    fn search_enter_wraps() {
        let (mut h, _feed, mut rx) = searching("a error\r\nb error\r\nc error\r\n", "error");
        assert_eq!(current(&h), Some(0), "starts at the newest hit");
        assert_eq!(hits(&h)[0].line, 2);
        for want in [1, 2, 0] {
            h.key_press(Key::Enter);
            h.run();
            assert_eq!(current(&h), Some(want));
        }
        assert!(
            h.query_by_label("1/3").is_some(),
            "from the last, Enter lands on the first"
        );
        no_bytes(&mut rx, "Enter in the search bar");
        
        h.get_by_label("Next hit").click();
        h.run();
        assert_eq!(current(&h), Some(1));
    }

    #[test]
    fn search_shift_enter_wraps() {
        let (mut h, _feed, mut rx) = searching("a error\r\nb error\r\nc error\r\n", "error");
        assert_eq!(current(&h), Some(0));
        h.key_press_modifiers(Modifiers::SHIFT, Key::Enter);
        h.run();
        assert_eq!(
            current(&h),
            Some(2),
            "from the first, Shift+Enter lands on the last"
        );
        assert!(h.query_by_label("3/3").is_some());
        h.get_by_label("Previous hit").click();
        h.run();
        assert_eq!(current(&h), Some(1));
        no_bytes(&mut rx, "Shift+Enter in the search bar");
    }

    #[test]
    fn search_escape_returns_the_keys() {
        
        let (mut h, _feed, mut rx) = searching("error\r\n", "error");
        h.key_press(Key::Escape);
        h.run();
        assert!(!h.state()[0].search.is_open());
        assert_eq!(h.state()[0].key_owner(), super::KeyOwner::Emulator);
        assert_eq!(drawn(&h), (Vec::new(), None), "highlights cleared");
        no_bytes(&mut rx, "Escape closing the bar");
        h.hover_at(egui::pos2(600.0, 250.0));
        h.run();
        text(&h, "x");
        h.run();
        assert_eq!(
            drain(&mut rx).0,
            [b"x".to_vec()],
            "typing reaches the remote again"
        );
    }

    #[test]
    fn search_highlights_track_the_current_hit() {
        let (mut h, _feed, _rx) = searching("one x\r\ntwo x\r\nthree x\r\n", "x");
        let cols = columns(&h);
        let all: Vec<_> = hits(&h).iter().map(|m| m.points(cols)).collect();
        for step in 0..4 {
            let (others, current) = drawn(&h);
            let current = current.expect("a current hit");
            assert_eq!(current, all[step % 3]);
            assert!(
                !others.contains(&current),
                "the current hit is not among the others"
            );
            assert_eq!(others.len() + 1, all.len());
            let mut union = others.clone();
            union.push(current);
            union.sort();
            let mut want = all.clone();
            want.sort();
            assert_eq!(union, want);
            h.key_press(Key::Enter);
            h.run();
        }
    }

    #[test]
    fn search_wide_characters_highlight_the_whole_cell() {
        let (h, _feed, _rx) = searching("前 中文 后\r\n", "中文");
        
        let (_, current) = drawn(&h);
        let (start, end) = current.unwrap();
        assert_eq!(
            (start.column.0, end.column.0),
            (3, 6),
            "both cells of each wide char"
        );
        let (h, _feed, _rx) = searching("中\r\n", "中");
        let (start, end) = drawn(&h).1.unwrap();
        assert_eq!((start.column.0, end.column.0), (0, 1));
        
        
        let (tab, feed, _rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        let cols = columns(&h);
        feed.feed(format!("{}NEEDLE\r\n", "x".repeat(cols - 3)).as_bytes());
        h.run();
        ctrl_shift_f(&h);
        h.run();
        text(&h, "needle");
        settle(&mut h);
        let (start, end) = drawn(&h).1.unwrap();
        assert_eq!((start.line, start.column.0), (end.line - 1, cols - 3));
        assert_eq!(end.column.0, 2);
    }

    #[test]
    fn search_respects_the_line_cap() {
        let (tab, feed, _rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        let rows = h.state()[0].backend.last_content().grid.screen_lines();
        let filler: String = (0..rows + 40).map(|i| format!("filler {i}\r\n")).collect();
        feed.feed(format!("needle old\r\n{filler}needle new").as_bytes());
        h.run();
        h.state_mut()[0].search.limits.lines = rows + 10;
        ctrl_shift_f(&h);
        h.run();
        text(&h, "needle");
        settle(&mut h);
        assert_eq!(hits(&h).len(), 1, "the hit beyond the cap is not found");
        let counter = format!("1/1 in last {} lines", rows + 10);
        assert_eq!(h.state()[0].search.counter(), counter);
        assert!(
            h.query_by_label(&counter).is_some(),
            "the counter on screen shows the cap"
        );
        
        h.state_mut()[0].search.limits.lines = crate::scrollback_search::LINE_CAP;
        h.key_press(Key::Backspace);
        text(&h, "e");
        settle(&mut h);
        assert_eq!(hits(&h).len(), 2);
        assert!(h.query_by_label("1/2").is_some());
    }

    #[test]
    fn stale_search_after_output_change() {
        
        let (mut h, feed, _rx) = searching("needle one\r\n", "needle");
        let runs = h.state()[0].search.runs;
        let before = hits(&h);
        assert_eq!(before.len(), 1);
        
        for _ in 0..5 {
            h.step();
        }
        assert_eq!(h.state()[0].search.runs, runs);
        
        let rows = h.state()[0].backend.last_content().grid.screen_lines();
        feed.feed(format!("{}needle two", "\r\n".repeat(rows + 3)).as_bytes());
        h.step();
        h.step();
        let after = hits(&h);
        assert_eq!(
            h.state()[0].search.runs,
            runs + 1,
            "re-run once for one batch"
        );
        assert_eq!(after.len(), 2);
        assert!(
            after[1].line < before[0].line,
            "the old hit moved up: {before:?} -> {after:?}"
        );
        
        assert_eq!(current(&h), Some(1));
        let content = h.state()[0].backend.last_content();
        let cols = content.grid.columns();
        assert_eq!(
            content.search_current,
            Some(after[1].points(cols)),
            "drawn at its new line"
        );
        let start = after[1].points(cols).0;
        let text: String = (0..6)
            .map(|c| content.grid[Point::new(start.line, alacritty_terminal::index::Column(c))].c)
            .collect();
        assert_eq!(text, "needle");
        
        let runs = h.state()[0].search.runs;
        for i in 0..5 {
            feed.feed(format!("\r\nneedle {i}").as_bytes());
        }
        h.step();
        h.step();
        assert_eq!(h.state()[0].search.runs, runs + 1);
        assert_eq!(hits(&h).len(), 7);
    }

    #[test]
    fn search_on_empty_grid_does_not_panic() {
        let (mut h, _feed, mut rx) = searching("", "anything");
        assert!(hits(&h).is_empty());
        assert!(h.query_by_label("0/0").is_some());
        h.key_press(Key::Enter);
        h.key_press_modifiers(Modifiers::SHIFT, Key::Enter);
        h.run();
        assert_eq!(current(&h), None);
        h.get_by_label("Close search").click();
        h.run();
        no_bytes(&mut rx, "empty search");
    }

    #[test]
    fn search_typing_is_debounced() {
        let (tab, feed, _rx) = detached();
        
        let mut h = harness_with(vec![tab], [1200.0, 400.0], 0.03, false);
        feed.feed(b"error\r\n");
        h.run();
        ctrl_shift_f(&h);
        h.run();
        for c in ["e", "r", "r", "o", "r"] {
            text(&h, c);
            h.step();
        }
        assert_eq!(h.state()[0].search.runs, 0, "no search per keystroke");
        assert_eq!(h.state()[0].search.counter(), "…");
        let frames = (DEBOUNCE / 0.03).ceil() as usize;
        for _ in 0..frames + 1 {
            h.step();
        }
        assert_eq!(h.state()[0].search.runs, 1, "one search once typing paused");
        assert_eq!(hits(&h).len(), 1);
    }

    #[test]
    fn search_jump_centres_the_hit() {
        let (tab, feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        let rows = h.state()[0].backend.last_content().grid.screen_lines();
        
        let mut output: String = (0..rows * 2).map(|i| format!("above {i}\r\n")).collect();
        output.push_str("first needle\r\n");
        for i in 0..rows * 4 {
            output.push_str(&format!("line {i}\r\n"));
        }
        output.push_str("second needle");
        feed.feed(output.as_bytes());
        h.run();
        ctrl_shift_f(&h);
        h.run();
        text(&h, "needle");
        settle(&mut h);
        let row_of = |h: &Harness<'_, Vec<TerminalTab>>, i: usize| {
            let grid = &h.state()[0].backend.last_content().grid;
            hits(h)[i].line + grid.display_offset() as i32
        };
        assert_eq!(
            h.state()[0].backend.last_content().grid.display_offset(),
            0,
            "the newest hit is on screen"
        );
        h.key_press(Key::Enter);
        h.run();
        
        let rows = h.state()[0].backend.last_content().grid.screen_lines();
        let row = row_of(&h, 1);
        assert_eq!(
            row,
            (rows / 2) as i32,
            "the older hit is on the middle row, not at the edge"
        );
        
        h.key_press(Key::Enter);
        h.run();
        assert_eq!(h.state()[0].backend.last_content().grid.display_offset(), 0);
        no_bytes(&mut rx, "jumps");
    }

    #[test]
    fn search_in_the_alternate_screen_sends_no_arrow_keys() {
        let (tab, feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        
        feed.feed(b"\x1b[?1049h\x1b[?1007hone needle\r\ntwo needle\r\n");
        h.run();
        ctrl_shift_f(&h);
        h.run();
        text(&h, "needle");
        settle(&mut h);
        assert_eq!(hits(&h).len(), 2);
        h.key_press(Key::Enter);
        h.run();
        assert_eq!(current(&h), Some(1));
        no_bytes(&mut rx, "alternate screen search");
    }

    #[test]
    fn search_bar_takes_rows_only_while_open() {
        let (tab, _feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        let rows = |rx: &mut mpsc::UnboundedReceiver<TermInput>, last: u16| {
            let (bytes, resizes) = drain(rx);
            assert!(bytes.is_empty(), "{bytes:?}");
            resizes.last().map_or(last, |r| r.1)
        };
        let closed = rows(&mut rx, 0);
        ctrl_shift_f(&h);
        h.run();
        let open = rows(&mut rx, closed);
        assert!(open < closed, "{closed} -> {open}");
        
        let field = h.get_by_label(crate::scrollback_search::FIELD_LABEL).rect();
        assert!(field.top() >= h.get_by_label("Copy").rect().bottom());
        h.key_press(Key::Escape);
        h.run();
        assert_eq!(
            rows(&mut rx, open),
            closed,
            "closed, the emulator has its rows back"
        );
    }

    #[test]
    fn search_keeps_the_users_selection() {
        let (tab, feed, _rx) = detached();
        let mut h = harness(vec![tab]);
        feed.feed("selectme ".repeat(30).as_bytes());
        h.run();
        let (from, to) = (egui::pos2(100.0, 60.0), egui::pos2(400.0, 60.0));
        let button = |pos, pressed| Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        for event in [
            Event::PointerMoved(from),
            button(from, true),
            Event::PointerMoved(to),
            button(to, false),
        ] {
            h.event(event);
            h.step();
        }
        h.run();
        let selected = h.state()[0].backend.selectable_content();
        assert!(selected.contains("selectme"), "{selected:?}");
        ctrl_shift_f(&h);
        h.run();
        text(&h, "selectme");
        settle(&mut h);
        assert!(hits(&h).len() > 5);
        h.key_press(Key::Enter);
        h.run();
        assert_eq!(
            h.state()[0].backend.selectable_content(),
            selected,
            "a hit is not a selection"
        );
        assert!(h.state()[0].backend.last_content().search_current.is_some());
    }

    #[test]
    fn search_closed_window_leaves_nothing_behind() {
        let (a, feed, _rx_a) = detached();
        let (b, _fb, _rx_b) = detached();
        let mut h = harness(vec![a, b]);
        feed.feed(b"needle\r\n");
        h.run();
        
        h.hover_at(egui::pos2(300.0, 250.0));
        h.run();
        ctrl_shift_f(&h);
        h.run();
        text(&h, "needle");
        settle(&mut h);
        let field = h.state()[0].search.field_id();
        assert!(h.ctx.memory(|m| m.has_focus(field)));
        assert!(h
            .ctx
            .data(|d| d.get_temp::<egui::text_edit::TextEditState>(field))
            .is_some());
        
        drop(h.state_mut().remove(0));
        assert!(!h.ctx.memory(|m| m.has_focus(field)), "focus released");
        assert!(
            h.ctx
                .data(|d| d.get_temp::<egui::text_edit::TextEditState>(field))
                .is_none(),
            "field state removed"
        );
        h.run();
        assert!(!h.state()[0].search.is_open());
    }

    
    
    #[test]
    fn search_timing_on_a_full_scrollback_in_a_wide_window() {
        let (tab, feed, _rx) = detached();
        let mut h = harness_with(vec![tab], [3000.0, 900.0], 0.25, false);
        h.run();
        let cols = columns(&h);
        let line: String = "lorem ipsum dolor sit amet ERROR "
            .chars()
            .cycle()
            .take(cols - 1)
            .collect();
        let mut output = String::with_capacity(12_000 * (line.len() + 2));
        for _ in 0..12_000 {
            output.push_str(&line);
            output.push_str("\r\n");
        }
        feed.feed(output.as_bytes());
        h.run();
        let backend = &h.state()[0].backend;
        let grid = &backend.last_content().grid;
        let (total, history) = (grid.total_lines(), grid.history_size());
        let query = crate::scrollback_search::SearchQuery {
            text: "error".into(),
            case_sensitive: false,
        };
        let start = std::time::Instant::now();
        let lines = backend.search_lines(crate::scrollback_search::LINE_CAP);
        let read = start.elapsed();
        let found =
            crate::scrollback_search::search(&lines, &query, crate::scrollback_search::HIT_CAP);
        let all = start.elapsed();
        println!(
            "search timing (debug build): {total} rows ({history} history) x {cols} cols; read {:.1} ms, read+match {:.1} ms, {} hits{}",
            read.as_secs_f64() * 1000.0,
            all.as_secs_f64() * 1000.0,
            found.matches.len(),
            if found.more { " (hit cap)" } else { "" },
        );
        assert_eq!(
            history, 10_000,
            "alacritty's default scrollback is the cap that applies"
        );
        assert!(total < crate::scrollback_search::LINE_CAP);
        assert!(found.more);
    }
    #[test]
    fn palette_opens_on_ctrl_k_and_takes_the_keys() {
        let (tab, _feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.key_press_modifiers(Modifiers::COMMAND, Key::K);
        h.run();
        assert_eq!(h.state()[0].owner, super::KeyOwner::Palette);
        text(&h, "copy");
        h.run();
        assert_eq!(h.state()[0].palette.query, "copy");
        no_bytes(&mut rx, "palette");
    }

    #[test]
    fn palette_escape_returns_direct_input() {
        let (tab, _feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.key_press_modifiers(Modifiers::COMMAND, Key::K);
        h.run();
        h.key_press(Key::Escape);
        h.run();
        assert_eq!(h.state()[0].owner, super::KeyOwner::Emulator);
        no_bytes(&mut rx, "palette close");
    }

    #[test]
    fn palette_timing_on_full_scrollback() {
        let (tab, feed, _rx) = detached();
        let mut h = harness_with(vec![tab], [3000.0, 900.0], 0.25, false);
        h.run();
        feed.feed(
            format!("{}\r\n", "output ".repeat(35))
                .repeat(12000)
                .as_bytes(),
        );
        h.run();
        assert_eq!(
            h.state()[0].backend.last_content().grid.history_size(),
            10000
        );
        let start = std::time::Instant::now();
        h.key_press_modifiers(Modifiers::COMMAND, Key::K);
        h.run();
        println!(
            "palette open on full scrollback: {:.3} ms",
            start.elapsed().as_secs_f64() * 1000.0
        );
        assert!(h.state()[0].palette.open);
        assert_eq!(h.state()[0].palette.search.runs, 0);
    }
    #[test]
    fn command_highlight_echo_permission_rejects_hidden_and_stale_input() {
        let (mut tab, feed, _rx) = detached();
        feed.feed(b"password: ");
        tab.backend.sync();
        assert!(egui_term::echoed_input(&tab.backend.last_content().grid, "secret").is_none());
        feed.feed("echo /tmp/é界".as_bytes());
        tab.backend.sync();
        let grid = &tab.backend.last_content().grid;
        assert!(egui_term::echoed_input(grid, "echo /tmp/é界").is_some());
        assert!(egui_term::echoed_input(grid, "echo /tmp/é界x").is_none());
        assert!(egui_term::echoed_input(grid, "").is_none());
        feed.feed(b"\r\n");
        tab.backend.sync();
        assert!(
            egui_term::echoed_input(&tab.backend.last_content().grid, "echo /tmp/é界").is_none()
        );
    }

    #[test]
    fn command_highlight_colors_echoed_input_only() {
        let (tab, feed, _rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "echo --flag '$HOME'");
        h.run();
        feed.feed(b"test$ echo --flag '$HOME'");
        h.run();
        let colors: std::collections::HashSet<_> = h
            .output()
            .shapes
            .iter()
            .filter_map(|s| {
                if let egui::Shape::Text(t) = &s.shape {
                    if t.galley.job.text == "e" || t.galley.job.text == "-" {
                        return t.galley.job.sections.first().map(|s| s.format.color);
                    }
                }
                None
            })
            .collect();
        assert!(
            colors.len() >= 2,
            "echoed command and option must have distinct colors"
        );
    }

    #[test]
    fn history_suggest_paints_accepts_and_invalidates() {
        let (tab, feed, mut rx) = detached();
        tab.history.as_ref().unwrap().record("git status");
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "git");
        h.run();
        feed.feed(b"test$ git");
        h.run();
        h.run();
        assert!(
            h.output().shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Text(t) if t.galley.job.text == " status")),
            "instant history ghost"
        );
        drain(&mut rx);
        h.key_press(Key::ArrowRight);
        h.run();
        assert_eq!(drain(&mut rx).0, vec![b" status".to_vec()]);
        assert_eq!(
            h.state()[0].inline.input_context.lock().unwrap().prefix(),
            "git status"
        );
        text(&h, "x");
        h.run();
        assert!(!h.output().shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Text(t) if t.galley.job.text == " status")));
    }

    #[test]
    fn history_suggest_accepts_ctrl_f_and_alt_right_but_not_tab() {
        for (modifiers, key, expected) in [
            (Modifiers::CTRL, Key::F, " status --short"),
            (Modifiers::ALT, Key::ArrowRight, " status"),
        ] {
            let (tab, feed, mut rx) = detached();
            tab.history.as_ref().unwrap().record("git status --short");
            let mut h = harness(vec![tab]);
            h.run();
            h.hover_at(egui::pos2(300.0, 200.0));
            h.run();
            text(&h, "git");
            h.run();
            feed.feed(b"test$ git");
            h.run();
            drain(&mut rx);
            h.key_press_modifiers(modifiers, key);
            h.run();
            assert_eq!(drain(&mut rx).0, vec![expected.as_bytes().to_vec()]);
        }
        let (tab, feed, mut rx) = detached();
        tab.history.as_ref().unwrap().record("git status");
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "git");
        h.run();
        feed.feed(b"test$ git");
        h.run();
        drain(&mut rx);
        h.key_press(Key::Tab);
        h.run();
        assert_eq!(
            drain(&mut rx).0,
            vec![vec![b'\t']],
            "history does not claim Tab"
        );
    }

    #[test]
    fn inline_ghost_replaces_history_and_edits_reject_acceptance() {
        let (tab, feed, mut rx) = detached();
        tab.history.as_ref().unwrap().record("git status");
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "git");
        h.run();
        feed.feed(b"test$ git");
        h.run();
        let tab = &mut h.state_mut()[0];
        tab.inline.seed(&tab.backend, "git diff");
        h.run();
        assert!(h.output().shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Text(t) if t.galley.job.text == " diff")));
        assert!(!h.output().shapes.iter().any(|s| matches!(&s.shape,
            egui::Shape::Text(t) if t.galley.job.text == " status")));
        drain(&mut rx);
        text(&h, "x");
        h.key_press(Key::ArrowRight);
        h.run();
        let bytes = drain(&mut rx).0.concat();
        assert!(!bytes.windows(7).any(|s| s == b" status"));
        assert!(!bytes.contains(&b'\r'));
    }

    #[test]
    fn inline_shell_tab_completion_is_read_back_from_the_screen() {
        let (tab, feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "git ch");
        h.run();
        feed.feed(b"test$ git ch");
        h.run();
        
        h.key_press(Key::Tab);
        h.run();
        assert!(drain(&mut rx).0.contains(&b"\t".to_vec()));
        feed.feed(b"eckout ");
        h.run();
        h.run();
        assert_eq!(
            h.state()[0].inline.input_context.lock().unwrap().prefix(),
            "git checkout "
        );
    }

    #[test]
    fn inline_tab_accepts_only_suffix_and_no_enter() {
        let (tab, feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "ls");
        h.run();
        feed.feed(b"test$ ls");
        h.run();
        drain(&mut rx);
        let tab = &mut h.state_mut()[0];
        tab.inline.seed(&tab.backend, "ls -la");
        h.run();
        assert!(
            h.output().shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.job.text == " -la")),
            "ghost suffix is painted inline"
        );
        assert!(h.query_by_label("Composer input").is_none());
        assert!(h.query_by_label("Run (Ctrl+Enter)").is_none());
        no_bytes(&mut rx, "painting the ghost");
        h.key_press(Key::Tab);
        h.run();
        assert_eq!(drain(&mut rx).0, vec![b" -la".to_vec()]);
        assert_eq!(
            h.state()[0].inline.input_context.lock().unwrap().prefix(),
            "ls -la"
        );
    }

    #[test]
    fn inline_tab_replaces_typo_and_does_not_execute() {
        let (tab, feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "gti statsu");
        h.run();
        feed.feed(b"test$ gti statsu");
        h.run();
        drain(&mut rx);
        let tab = &mut h.state_mut()[0];
        tab.inline.seed(&tab.backend, "git status");
        h.run();
        assert!(
            h.output().shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.job.text == " ↦ git status")),
            "replacement is visible before acceptance"
        );
        no_bytes(&mut rx, "painting the correction");
        h.key_press(Key::Tab);
        h.run();
        assert_eq!(drain(&mut rx).0, vec![b"\x15git status".to_vec()]);
        let context = h.state()[0].inline.input_context.lock().unwrap();
        assert_eq!(context.prefix(), "git status");
        assert!(context.commands.is_empty());
        assert!(context.submitted.is_none());
    }

    #[test]
    fn inline_edit_in_tab_frame_rejects_typo_replacement() {
        let (tab, _feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "gti statsu");
        h.run();
        drain(&mut rx);
        let tab = &mut h.state_mut()[0];
        tab.inline.seed(&tab.backend, "git status");
        text(&h, "x");
        h.key_press(Key::Tab);
        h.run();
        let bytes = drain(&mut rx).0.concat();
        assert!(!bytes.contains(&0x15));
        assert!(!bytes.contains(&b'\r'));
        assert!(!bytes.windows(10).any(|w| w == b"git status"));
    }

    #[test]
    fn inline_hidden_input_can_accept_without_rendered_echo() {
        let (tab, _feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "secret");
        h.run();
        drain(&mut rx);
        let tab = &mut h.state_mut()[0];
        tab.inline.seed(&tab.backend, "secret-value");
        h.key_press(Key::Tab);
        h.run();
        assert_eq!(drain(&mut rx).0, vec![b"-value".to_vec()]);
        assert_eq!(
            h.state()[0].inline.input_context.lock().unwrap().prefix(),
            "secret-value"
        );
    }

    #[test]
    fn inline_edit_in_tab_frame_rejects_the_old_suggestion() {
        let (tab, feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        text(&h, "ls");
        h.run();
        feed.feed(b"test$ ls");
        h.run();
        drain(&mut rx);
        let tab = &mut h.state_mut()[0];
        tab.inline.seed(&tab.backend, "ls -la");
        text(&h, "x");
        h.key_press(Key::Tab);
        h.run();
        let bytes = drain(&mut rx).0.concat();
        assert!(!bytes.windows(4).any(|w| w == b" -la"));
        assert!(!bytes.contains(&b'\r'));
    }

    #[test]
    #[ignore = "native X11 clipboard; automatically run by suite_runs_without_a_display when Xvfb is on PATH"]
    fn shift_insert_reads_native_clipboard_into_direct_input() {
        let _guard = CLIPBOARD_TEST.lock().unwrap();
        let mut clipboard = crate::ffi::clipboard();
        clipboard.set_text("native paste proof".into());
        let (tab, _feed, mut rx) = detached();
        let mut h = harness(vec![tab]);
        h.run();
        h.hover_at(egui::pos2(300.0, 200.0));
        h.run();
        drain(&mut rx);
        h.key_press_modifiers(Modifiers::SHIFT, Key::Insert);
        h.run();
        assert_eq!(drain(&mut rx).0, vec![b"native paste proof".to_vec()]);
    }
}

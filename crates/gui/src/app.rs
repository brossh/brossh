mod dialogs;
mod menus;
mod status;
mod tabs;
mod workspace;
use std::collections::HashMap;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{
    Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, Ui,
    Vec2,
};
use ssh_transport::{
    Answer, AnswerError, AuthAnswer, AuthQuestion, ChallengeKind, HostKeyAnswer, HostKeyFacts,
    HostKeyPolicy, HostKeyQuestion,
};
use vault_core::{AuthMethod, Profile, TerminalPreferences};

use crate::about_tab;
use crate::core::{Core, LiveSession, UiEvent, WindowKind};
use crate::forward_tabs;
use crate::host_keys_ui::HostKeyManager;
use crate::keys_ui::ClientKeyManager;
use crate::login_tab::{self, LoginLink};
use crate::notes_tab;
use crate::options_tab;
use crate::session_windows::{SessionView, SessionWindow};
use crate::rdp_view::RdpTab;
use crate::vnc_view::VncTab;
use crate::serial_view::SerialTab;
use crate::telnet_view::TelnetTab;
use crate::mosh_view::MoshTab;
use crate::settings::{ChildWindowPlacement, PopupSettings, Settings, UiFontSize};
use crate::settings_dialogs::{self, DialogResult};
use crate::sftp_ui::SftpTab;
use crate::sftp_ui::WindowAction;
use crate::terminal::TerminalTab;
use crate::terminal_tab;
use crate::theme::{self, ThemeKind, Tokens};

pub const APP_ID: &str = "io.github.brossh.BroSSH";



const NATIVE_SESSION_BASE: u64 = 1 << 48;



pub fn product_title() -> String {
    format!("BroSSH {}", env!("CARGO_PKG_VERSION"))
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorTab {
    Login,
    Options,
    Terminal,
    Rdp,
    Vnc,
    Telnet,
    Serial,
    Smb,
    Unlock,
    Sftp,
    C2s,
    S2c,
    Ssh,
    Notes,
    About,
}

impl EditorTab {
    pub const ALL: [EditorTab; 15] = [
        EditorTab::Login,
        EditorTab::Options,
        EditorTab::Terminal,
        EditorTab::Rdp,
        EditorTab::Vnc,
        EditorTab::Telnet,
        EditorTab::Serial,
        EditorTab::Smb,
        EditorTab::Unlock,
        EditorTab::Sftp,
        EditorTab::C2s,
        EditorTab::S2c,
        EditorTab::Ssh,
        EditorTab::Notes,
        EditorTab::About,
    ];

    pub fn label(self) -> &'static str {
        match self {
            EditorTab::Login => "Login",
            EditorTab::Options => "Options",
            EditorTab::Terminal => "Terminal",
            EditorTab::Rdp => "RDP",
            EditorTab::Vnc => "VNC",
            EditorTab::Telnet => "Telnet",
            EditorTab::Serial => "Serial",
            EditorTab::Smb => "SMB",
            EditorTab::Unlock => "Unlock",
            EditorTab::Sftp => "SFTP",
            EditorTab::C2s => "C2S",
            EditorTab::S2c => "S2C",
            EditorTab::Ssh => "SSH",
            EditorTab::Notes => "Notes",
            EditorTab::About => "About",
        }
    }
}


#[derive(Clone)]
pub struct ProfileForm {
    pub original: Option<String>,
    pub name: String,
    pub host: String,
    pub port: String,
    pub user: String,
    pub auth: AuthMethod,
    pub password: String,
    pub show_password: bool,
    pub show_totp_secret: bool,
    pub key_id: Option<String>,
    pub certificate: String,
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    pub forwarding: Vec<vault_core::ForwardRule>,
    pub error: Option<String>,

    pub password_stored: bool,



    pub store_password: bool,


    pub rdp_password: String,

    pub rdp_password_stored: bool,
    pub show_rdp_password: bool,
    pub vnc_password: String,
    pub vnc_password_stored: bool,
    pub show_vnc_password: bool,
    pub smb_password: String,
    pub smb_password_stored: bool,
    pub show_smb_password: bool,
    pub preferences: vault_core::ProfilePreferences,
    pub preferences_revision: u64,
    pub paste_fill: Option<login_tab::PasteFill>,
    pub paste_switch: Option<(login_tab::PasteTarget, zeroize::Zeroizing<String>)>,
}

impl ProfileForm {
    pub fn new(settings: &Settings) -> Self {
        Self {
            original: None,
            name: String::new(),
            host: String::new(),

            port: String::new(),
            user: String::new(),
            auth: AuthMethod::Password,
            password: String::new(),
            show_password: false,
            show_totp_secret: false,
            key_id: None,
            certificate: String::new(),
            term: "xterm".into(),
            cols: settings.default_cols,
            rows: settings.default_rows,
            forwarding: Vec::new(),
            error: None,
            password_stored: false,
            store_password: true,
            rdp_password: String::new(),
            rdp_password_stored: false,
            show_rdp_password: false,
            vnc_password: String::new(),
            vnc_password_stored: false,
            show_vnc_password: false,
            smb_password: String::new(),
            smb_password_stored: false,
            show_smb_password: false,
            preferences: Default::default(),
            preferences_revision: 0,
            paste_fill: None,
            paste_switch: None,
        }
    }

    pub fn edit(p: &Profile) -> Self {
        Self {
            original: Some(p.name.clone()),
            name: p.name.clone(),
            host: p.host.clone(),
            port: p.port.to_string(),
            user: p.user.clone(),
            auth: p.auth_method.clone(),
            password: String::new(),
            show_password: false,
            show_totp_secret: false,
            key_id: match p.auth_method {
                AuthMethod::PublicKey => p.secret_id.clone(),
                _ => None,
            },
            certificate: p.certificate.clone().unwrap_or_default(),
            term: p.terminal.terminal_type.clone(),
            cols: p.terminal.columns,
            rows: p.terminal.rows,
            forwarding: p.forwarding.clone(),
            error: None,
            password_stored: false,
            store_password: true,
            rdp_password: String::new(),
            rdp_password_stored: false,
            show_rdp_password: false,
            vnc_password: String::new(),
            vnc_password_stored: false,
            show_vnc_password: false,
            smb_password: String::new(),
            smb_password_stored: false,
            show_smb_password: false,
            preferences: Default::default(),
            preferences_revision: 0,
            paste_fill: None,
            paste_switch: None,
        }
    }



    pub fn to_profile(&self) -> Result<(Profile, Option<String>), String> {
        audit::observe(
            crate::core::validate_profile_preferences(&self.preferences),
            "gui",
            "to_profile",
            file!(),
            line!(),
        )?;
        let port: u16 = match self.port.trim() {
            "" => 22,
            p => audit::observe(
                audit::observe(
                    p.parse()
                        .map_err(|_| format!("port '{}' is not a number 1-65535", self.port)),
                    "gui",
                    "to_profile",
                    file!(),
                    line!(),
                ),
                "gui",
                "to_profile",
                file!(),
                line!(),
            )?,
        };

        let needs_pw = matches!(
            self.auth,
            AuthMethod::Password | AuthMethod::KeyboardInteractive
        );
        let profile = Profile {
            name: self.name.trim().to_string(),
            host: self.host.trim().to_string(),
            port,
            user: self.user.trim().to_string(),
            auth_method: self.auth.clone(),
            secret_id: match self.auth {
                AuthMethod::PublicKey => self.key_id.clone(),
                _ => None,
            },
            certificate: (!self.certificate.trim().is_empty()).then(|| self.certificate.trim().to_string()),
            forwarding: self.forwarding.clone(),
            terminal: TerminalPreferences {
                terminal_type: self.term.trim().to_string(),
                columns: self.cols,
                rows: self.rows,
            },
        };
        audit::observe(
            crate::core::validate_profile(&profile),
            "gui",
            "to_profile",
            file!(),
            line!(),
        )?;
        let pw = (needs_pw && self.store_password && !self.password.is_empty())
            .then(|| self.password.clone());
        audit::observe(Ok((profile, pw)), "gui", "to_profile", file!(), line!())
    }



    pub fn differs_from(&self, other: &ProfileForm) -> bool {
        !self.password.is_empty()
            || !self.rdp_password.is_empty()
            || !self.vnc_password.is_empty()
            || !self.smb_password.is_empty()
            || self.name != other.name
            || self.host != other.host
            || self.port != other.port
            || self.user != other.user
            || self.auth != other.auth
            || self.store_password != other.store_password
            || self.key_id != other.key_id
            || self.term != other.term
            || (self.cols, self.rows) != (other.cols, other.rows)
            || self.forwarding != other.forwarding
            || self.preferences != other.preferences
    }
}

struct HostKeyPrompt {
    profile: String,
    host: String,
    expected: String,
    presented: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warning,
    Error,
}

pub struct LogEntry {
    pub level: LogLevel,

    pub time: String,
    pub text: String,
}


pub struct Popup {
    pub level: LogLevel,
    pub text: String,
    pub shown: Instant,
}






enum ProfileDialog {
    Load(crate::profile_ui::LoadDraft),
    SaveAs(crate::profile_ui::SaveAsDraft),
    Bundles {
        import: crate::file_pick::FileRow,
        export: crate::file_pick::FileRow,
        export_names: Option<Vec<String>>,
    },
}

#[derive(Clone)]
enum ParkListEntry {
    Group {
        key: crate::server_park::GroupKey,
        label: String,
        count: usize,
        state: crate::server_park::ParkState,
    },
    Host(String),
}

const BUNDLE_FILTER: (&str, &[&str]) = ("BroSSH profiles (*.json)", &["json"]);

struct SerialDialog {
    path: String,
    config: String,
}

struct TelnetDialog {
    host: String,
    port: String,
}

const SERIAL_DEFAULT_CONFIG: &str = "9600";

fn split_serial_paste(text: &str) -> Option<(String, String)> {
    if let Some((device, config)) = text.trim().split_once(',') {
        let (device, config) = (device.trim(), config.trim());
        if !device.is_empty() && !config.is_empty() && !device.contains(char::is_whitespace) {
            return Some((device.into(), config.into()));
        }
    }
    serial_command(text)
}

fn is_serial_device(token: &str) -> bool {
    let com = token.strip_prefix(r"\\.\").unwrap_or(token);
    token.starts_with("/dev/")
        || com.len() > 3
            && com[..3].eq_ignore_ascii_case("com")
            && com[3..].bytes().all(|b| b.is_ascii_digit())
}

fn serial_frame(token: &str) -> Option<[&str; 3]> {
    let [data @ b'5'..=b'8', parity, stop @ (b'1' | b'2')] = token.as_bytes() else {
        return None;
    };
    let parity = match parity.to_ascii_uppercase() {
        b'N' => "N",
        b'O' => "O",
        b'E' => "E",
        _ => return None,
    };
    let data = ["5", "6", "7", "8"][usize::from(data - b'5')];
    Some([data, parity, if *stop == b'1' { "1" } else { "2" }])
}

fn serial_baud(token: &str) -> Option<&str> {
    let baud = token.split(',').next()?;
    baud.parse::<u32>().is_ok_and(|b| b > 0).then_some(baud)
}

fn putty_sercfg(cfg: &str) -> String {
    let parts: Vec<_> = cfg.split(',').map(str::trim).collect();
    let flow = match parts.get(4).map(|f| f.to_ascii_uppercase()) {
        Some(f) if f == "X" => "software",
        Some(f) if f == "R" || f == "D" => "hardware",
        _ => "none",
    };
    let mut fields: Vec<String> = parts.iter().take(4).map(|p| p.to_ascii_uppercase()).collect();
    if parts.len() > 4 {
        fields.push(flow.into());
    }
    fields.join(",")
}

fn serial_command(text: &str) -> Option<(String, String)> {
    let mut tokens = text.split_whitespace();
    let (mut device, mut baud, mut frame, mut flow, mut sercfg) = (None, None, None, None, None);
    while let Some(token) = tokens.next() {
        match token {
            "-b" | "-s" | "--baud" | "--baudrate" | "-baud" => baud = tokens.next().and_then(serial_baud),
            "-D" | "-l" | "--device" | "--line" | "-serial" => device = tokens.next(),
            "-sercfg" => sercfg = tokens.next().map(putty_sercfg),
            "-f" | "--flow" => {
                flow = match tokens.next() {
                    Some("h" | "hard" | "hardware") => Some("hardware"),
                    Some("s" | "soft" | "software") => Some("software"),
                    _ => Some("none"),
                }
            }
            "crtscts" | "-h" | "--rtscts" => flow = Some("hardware"),
            "--xonxoff" => flow = Some("software"),
            token if is_serial_device(token) => device = Some(token),
            token if device.is_some() && serial_baud(token).is_some() => baud = serial_baud(token),
            token if serial_frame(token).is_some() => frame = serial_frame(token),
            _ => {}
        }
    }
    let device = device.filter(|d| is_serial_device(d))?;
    let config = match (sercfg, baud) {
        (Some(cfg), _) => cfg,
        (None, Some(baud)) => {
            let mut fields = vec![baud];
            if frame.is_some() || flow.is_some() {
                fields.extend(frame.unwrap_or(["8", "N", "1"]));
            }
            fields.extend(flow);
            fields.join(",")
        }
        (None, None) => return None,
    };
    Some((device.into(), config))
}

fn complete_serial_config(config: &str) -> String {
    let defaults = ["9600", "8", "N", "1", "none"];
    let mut fields: Vec<String> = if config.contains(',') {
        config.split(',').map(|f| f.trim().to_owned()).collect()
    } else {
        let mut fields = Vec::new();
        for token in config.split_whitespace() {
            match serial_frame(token) {
                Some(frame) if fields.len() == 1 => fields.extend(frame.map(String::from)),
                _ => fields.push(token.to_owned()),
            }
        }
        fields
    };
    if fields.first().is_none_or(|f| f.is_empty()) {
        return config.to_owned();
    }
    for default in defaults.iter().skip(fields.len()) {
        fields.push((*default).into());
    }
    fields.join(",")
}

struct WebdavDialog {
    url: String,
    username: String,
    password: zeroize::Zeroizing<String>,
    workgroup: String,
    region: String,
    error: Option<String>,
}

pub struct BrosshApp {
    core: Arc<Core>,
    tray: crate::desktop_tray::TrayController,
    events: Receiver<UiEvent>,
    settings: Settings,
    settings_error: Option<String>,
    applied: Option<(ThemeKind, UiFontSize)>,
    fonts_installed: bool,
    terminal_font: Option<String>,
    master: String,
    master_confirm: String,
    unlock_error: Option<String>,
    profiles: Vec<Profile>,
    profile_attempts: HashMap<String, Result<Option<vault_core::ProfileAttemptRecord>, String>>,
    park_rows: Vec<crate::server_park::ParkRow>,
    park_index: crate::server_park::ParkSearchIndex,
    park_filter: crate::server_park::ParkFilter,
    park_selection: crate::server_park::ParkSelection,
    park_collapsed: std::collections::BTreeSet<crate::server_park::GroupKey>,
    park_scroll_to: Option<String>,
    park_tag_drafts: HashMap<String, String>,
    profiles_error: Option<String>,

    form: ProfileForm,
    baseline: ProfileForm,
    tab: EditorTab,
    pending_tab_paste: Option<zeroize::Zeroizing<String>>,
    update_ui: Arc<std::sync::Mutex<about_tab::UpdateUiState>>,
    log: Vec<LogEntry>,
    log_filter_text: String,
    log_levels: [bool; 3],


    log_seen: usize,
    log_follow: u8,
    windows: Vec<SessionWindow>,
    workspace_active: Option<egui::ViewportId>,
    tab_actions: Vec<(egui::ViewportId, WindowAction)>,
    snippet_popup: crate::session_windows::SnippetPopup,
    active_terminal: Option<egui::ViewportId>,
    broadcast_input: Arc<crate::terminal::BroadcastInput>,
    window_serial: u64,
    profile_dialog: Option<ProfileDialog>,
    serial_dialog: Option<SerialDialog>,
    telnet_dialog: Option<TelnetDialog>,
    webdav_dialog: Option<WebdavDialog>,



    profile_picker: crate::file_pick::Picker,

    profile_pick_kind: Option<crate::file_pick::PickKind>,

    pending_profile_import: Option<(std::path::PathBuf, zeroize::Zeroizing<String>)>,
    pending_document: Option<std::path::PathBuf>,
    key_login: Option<(String, zeroize::Zeroizing<String>, Option<String>)>,

    app_settings_draft: Option<Settings>,
    mcp_panel: crate::mcp_ui::McpPanel,
    logout_confirmation: Option<u64>,
    agent_rejection_reason: String,
    agent_approval_error: Option<String>,
    keys: ClientKeyManager,
    keys_open: bool,

    popup_draft: Option<PopupSettings>,

    popups: Vec<Popup>,
    host_keys: HostKeyManager,
    host_keys_open: bool,
    snippets_open: bool,
    clipboard: crate::clipboard_history::ClipboardHistory,
    clipboard_open: bool,

    proxy: Option<crate::proxy_ui::ProxyDialog>,
    host_key: Option<HostKeyPrompt>,

    banner: Option<(String, String)>,
    allow_close: bool,
    dirty_close_confirmation: bool,
    pending_connects: Vec<String>,

    connect_tasks: Vec<(String, tokio::task::JoinHandle<()>)>,

    autoconnect_done: bool,
    auth_input: Option<(u64, Vec<String>)>,
    pending_pane_splits: Vec<(String, u16)>,
    title: String,
}



const LOG_HEIGHT: f32 = 72.0;
const TAB_HEIGHT: f32 = 24.0;
const ACTION_BUTTON: Vec2 = Vec2::new(108.0, 28.0);

fn cd_command(directory: &str) -> String {
    format!("cd '{}'", directory.replace('\'', "'\\''"))
}

impl BrosshApp {
    pub fn new(core: Arc<Core>, events: Receiver<UiEvent>) -> Self {
        let tray = crate::desktop_tray::TrayController::start(core.clone());


        let (settings, settings_error) = (core.app_settings(), core.settings_error());
        let update_state = about_tab::UpdateUiState {
            info: crate::updates::cached(&core.paths.update_cache()),
            ..Default::default()
        };
        let form = ProfileForm::new(&settings);
        let mut app = Self {
            core: core.clone(),
            tray,
            events,
            baseline: form.clone(),
            form,
            settings,
            settings_error,
            applied: None,
            fonts_installed: false,
            terminal_font: None,
            master: String::new(),
            master_confirm: String::new(),
            unlock_error: None,
            profiles: Vec::new(),
            profile_attempts: HashMap::new(),
            park_rows: Vec::new(),
            park_index: Default::default(),
            park_filter: Default::default(),
            park_selection: Default::default(),
            park_collapsed: Default::default(),
            park_scroll_to: None,
            park_tag_drafts: HashMap::new(),
            profiles_error: None,
            tab: EditorTab::Login,
            pending_tab_paste: None,
            update_ui: Arc::new(std::sync::Mutex::new(update_state)),
            log: Vec::new(),
            log_filter_text: String::new(),
            log_levels: [true; 3],
            log_seen: 0,
            log_follow: 0,
            windows: Vec::new(),
            workspace_active: None,
            tab_actions: Vec::new(),
            snippet_popup: Default::default(),
            active_terminal: None,
            broadcast_input: Arc::new(crate::terminal::BroadcastInput::new(&core)),
            window_serial: 0,
            profile_dialog: None,
            serial_dialog: None,
            telnet_dialog: None,
            webdav_dialog: None,
            profile_picker: Default::default(),
            profile_pick_kind: None,
            pending_profile_import: None,
            pending_document: None,
            key_login: None,
            app_settings_draft: None,
            mcp_panel: Default::default(),
            logout_confirmation: None,
            agent_rejection_reason: String::new(),
            agent_approval_error: None,
            keys: ClientKeyManager::default(),
            keys_open: false,
            popup_draft: None,
            popups: Vec::new(),
            host_keys: HostKeyManager::default(),
            host_keys_open: false,
            snippets_open: false,
            clipboard: Default::default(),
            clipboard_open: false,
            proxy: None,
            host_key: None,
            banner: None,
            allow_close: false,
            dirty_close_confirmation: false,
            pending_connects: Vec::new(),
            connect_tasks: Vec::new(),
            autoconnect_done: false,
            auth_input: None,
            pending_pane_splits: Vec::new(),
            title: String::new(),
        };
        app.log(LogLevel::Info, product_title());
        if let Some(e) = app.settings_error.clone() {
            app.log(
                LogLevel::Warning,
                format!("Settings could not be read ({e}); using defaults."),
            );
        }
        app.reload_profiles();


        app.core.set_interactive(true);
        app
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    fn reload_profiles(&mut self) {
        if !self.core.is_unlocked() {
            self.profiles.clear();
            self.profile_attempts.clear();
            self.park_rows.clear();
            self.park_index.rebuild(&self.park_rows);
            return;
        }
        match audit::observe(
            self.core.profiles(),
            "gui",
            "reload_profiles",
            file!(),
            line!(),
        ) {
            Ok(p) => {
                self.profile_attempts = p
                    .iter()
                    .map(|profile| {
                        (
                            profile.name.clone(),
                            self.core.profile_attempt(&profile.name),
                        )
                    })
                    .collect();
                self.profiles = p;
                if let Ok(infos) = self.core.profile_infos() {
                    let live: std::collections::BTreeSet<String> = self
                        .core
                        .sessions()
                        .into_iter()
                        .filter(|session| !session.session.is_closed())
                        .map(|session| session.profile.name.clone())
                        .collect();
                    let previous = self.settings.server_park.clone();
                    let ids: std::collections::BTreeSet<String> =
                        infos.iter().map(|info| info.id.clone()).collect();
                    self.settings.server_park.retain_profiles(&ids);
                    self.park_rows = infos.iter().map(|info| {
                        let local = *self.settings.server_park.ensure_row(info.id.clone());
                        let tag = self.core.get_profile_preferences(&info.name).ok()
                            .and_then(|(_, prefs)| prefs.park.tag);
                        let state = if live.contains(&info.name) {
                            crate::server_park::ParkState::Connected
                        } else if self.pending_connects.contains(&info.name) {
                            crate::server_park::ParkState::Connecting
                        } else if self.profile_attempts.get(&info.name).is_some_and(|result| {
                            matches!(result, Ok(Some(attempt)) if attempt.outcome != vault_core::ProfileAttemptOutcome::Connected)
                        }) {
                            crate::server_park::ParkState::Failed
                        } else {
                            crate::server_park::ParkState::Idle
                        };
                        let outcome = self.profile_attempts.get(&info.name)
                            .and_then(|result| result.as_ref().ok())
                            .and_then(Option::as_ref)
                            .map(|attempt| attempt.outcome);
                        crate::server_park::ParkRow::from_profile(info, tag, local, state, outcome)
                    }).collect();
                    self.park_index.rebuild(&self.park_rows);
                    if previous != self.settings.server_park {
                        self.save_settings();
                    }
                    let visible = self
                        .park_index
                        .matching_ids(&self.park_rows, &self.park_filter);
                    self.park_selection.retain_visible(&visible);
                }
                self.profiles_error = None;
            }
            Err(e) => self.profiles_error = Some(e),
        }
    }

    fn log(&mut self, level: LogLevel, text: impl Into<String>) {
        let text = text.into();
        if level != LogLevel::Info {
            log::warn!("{text}");
        }
        let time = chrono::Local::now().format("%H:%M:%S%.3f").to_string();
        let p = &self.settings.popups;
        let popup = match level {
            LogLevel::Info => p.on_information,
            LogLevel::Warning => p.on_warning,
            LogLevel::Error => p.on_error,
        };
        if popup {
            self.popups.push(Popup {
                level,
                text: text.clone(),
                shown: Instant::now(),
            });

            if self.popups.len() > 3 {
                self.popups.remove(0);
            }
        }
        self.log.push(LogEntry { level, time, text });
        if self.log.len() > 1000 {
            self.log.remove(0);
            self.log_seen = self.log_seen.saturating_sub(1);
        }
    }

    fn save_settings(&mut self) {
        match audit::observe(
            self.core.update_app_settings(self.settings.clone()),
            "gui",
            "save_settings",
            file!(),
            line!(),
        ) {
            Ok(saved) => self.settings = saved,
            Err(e) => self.log(LogLevel::Error, format!("Could not save settings: {e}")),
        }
    }

    fn remember_profile_file(&mut self, path: &str) {
        if self.settings.server_park.remember_profile_file(path) {
            self.save_settings();
        }
    }

    fn link_profile_file(&mut self, profile: &str, path: &str) {
        let before = self.settings.server_park.profile_files.clone();
        self.settings.server_park.link_profile_file(profile, path);
        if self.settings.server_park.profile_files != before
            || self.settings.server_park.recent_profile_files.first().map(String::as_str)
                != Some(path.trim())
        {
            self.save_settings();
        }
    }

    fn forget_profile_file(&mut self, path: &str) {
        if self.settings.server_park.forget_profile_file(path) {
            self.save_settings();
        }
    }

    fn toggle_favourite(&mut self, row_id: &str) {
        let row = self.settings.server_park.ensure_row(row_id);
        row.favourite = !row.favourite;
        self.save_settings();
        self.reload_profiles();
    }

    fn move_profile(&mut self, row_id: &str, up: bool) {
        let mut ordered: Vec<&crate::server_park::ParkRow> = self.park_rows.iter().collect();
        ordered.sort_by(|a, b| {
            a.order
                .cmp(&b.order)
                .then_with(|| a.profile_name.cmp(&b.profile_name))
        });
        let Some(pos) = ordered.iter().position(|r| r.id == row_id) else {
            return;
        };
        let target = if up {
            pos.checked_sub(1)
        } else {
            (pos + 1 < ordered.len()).then_some(pos + 1)
        };
        let Some(target) = target else {
            return;
        };
        let a = ordered[pos].id.clone();
        let b = ordered[target].id.clone();
        let a_order = self.settings.server_park.ensure_row(&a).order;
        let b_order = self.settings.server_park.ensure_row(&b).order;
        self.settings.server_park.ensure_row(&a).order = b_order;
        self.settings.server_park.ensure_row(&b).order = a_order;
        self.save_settings();
        self.reload_profiles();
    }

    fn reveal_profile_file(&mut self, profile_name: &str) {
        let Some(path) = self
            .settings
            .server_park
            .profile_files
            .get(profile_name)
            .map(std::path::PathBuf::from)
        else {
            self.log(
                LogLevel::Info,
                "This profile has no linked file yet — save it as a profile file first.",
            );
            return;
        };
        let folder = path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or(path);
        if let Err(e) = audit::observe(
            self.core.open_local_path(&folder.to_string_lossy()),
            "gui",
            "reveal_profile_file",
            file!(),
            line!(),
        ) {
            self.log(LogLevel::Error, format!("Could not reveal profile file: {e}"));
        }
    }


    fn live_session(&self) -> Option<Arc<LiveSession>> {
        let name = audit::observe(
            self.form.original.as_deref(),
            "gui",
            "live_session",
            file!(),
            line!(),
        )?;
        self.core
            .sessions()
            .into_iter()
            .find(|s| s.profile.name == name && !s.session.is_closed())
    }


    fn form_endpoint(&self) -> String {
        let port = if self.form.port.trim().is_empty() {
            "22"
        } else {
            self.form.port.trim()
        };
        format!(
            "{}@{}:{}",
            self.form.user.trim(),
            self.form.host.trim(),
            port
        )
    }

    fn connecting(&self) -> bool {
        self.form
            .original
            .as_ref()
            .is_some_and(|n| self.pending_connects.contains(n))
    }



    fn open_window(&mut self, ctx: &egui::Context, endpoint: String, view: SessionView) {
        self.window_serial += 1;
        let mut window = SessionWindow::new(self.window_serial, endpoint, view);
        window.hold = self.core.hold_session(window.session_id());


        if self.settings.child_windows == ChildWindowPlacement::CenterToParent {
            if let Some(parent) = ctx.input(|i| i.viewport().outer_rect) {
                let pos = parent.center() - window.size() / 2.0;
                window.position = Some(egui::pos2(pos.x.max(0.0), pos.y.max(0.0)));
            }
        }
        if !window.detached {
            self.activate_workspace(ctx, Some(window.viewport));
        }
        self.windows.push(window);
    }

    fn open_network_scanner(&mut self, ctx: &egui::Context) {
        if let Some(window) = self.windows.iter().find(|window| matches!(&window.view, SessionView::Discovery(tab) if !tab.is_smb_discovery())) {
            if window.detached {
                ctx.send_viewport_cmd_to(window.viewport, egui::ViewportCommand::Focus);
            } else {
                let viewport = window.viewport;
                self.activate_workspace(ctx, Some(viewport));
            }
            return;
        }
        let tab = crate::netscan_tab::NetscanTab::new(self.core.clone());
        self.open_window(ctx, "Network Scanner".into(), SessionView::Discovery(Box::new(tab)));
    }

    fn open_terminal(&mut self, ctx: &egui::Context, session_id: u64) {
        self.open_terminal_with_command(ctx, session_id, None);
    }

    fn open_terminal_with_command(
        &mut self,
        ctx: &egui::Context,
        session_id: u64,
        initial_command: Option<String>,
    ) {
        if let Some((label, tab)) = self.make_terminal(ctx, session_id, initial_command) {
            self.open_window(ctx, label, SessionView::Terminal(Box::new(tab)));
        }
    }

    fn make_terminal(&mut self, ctx: &egui::Context, session_id: u64, initial_command: Option<String>) -> Option<(String, TerminalTab)> {
        let Some(live) = self.core.session(session_id) else {
            self.log(LogLevel::Error, "That session is gone.");
            return None;
        };
        let term = &live.profile.terminal;
        let terminal_preferences = self
            .core
            .get_profile_preferences(&live.profile.name)
            .map(|(_, preferences)| preferences.terminal)
            .unwrap_or_default();
        let (cols, rows) = if term.columns > 0 && term.rows > 0 {
            (term.columns, term.rows)
        } else {
            (self.settings.default_cols, self.settings.default_rows)
        };
        let mut tab = match TerminalTab::open(
            self.core.runtime(),
            ctx.clone(),
            live.session.clone(),
            session_id,
            live.profile.name.clone(),
            &term.terminal_type,
            cols,
            rows,
            terminal_preferences,
            Some(live.transcript.clone()),
            self.channel_log("Terminal"),
            self.broadcast_input.clone(),
            self.settings.snippets.clone(),
            initial_command,
        ) {
            Ok(tab) => tab,
            Err(error) => {
                self.log(LogLevel::Error, error);
                return None;
            }
        };
        tab.register(&self.core);
        Some((live.label(), tab))
    }





    fn pass_on_terminal_settings(&mut self) {
        let mut saved: Vec<(String, u64, vault_core::TerminalTabPreferences)> = Vec::new();
        for window in &mut self.windows {
            window.for_each_terminal(|t| {
                if let Some((rev, prefs)) = t.saved.take() { saved.push((t.profile().to_owned(), rev, prefs)); }
            });
        }
        for (profile, revision, prefs) in saved {
            for w in &mut self.windows {
                w.for_each_terminal(|t| {
                    if t.profile() == profile { t.apply_preferences(&prefs); }
                });
            }
            let shown = self.form.original.as_deref() == Some(profile.as_str());
            if shown {
                for form in [&mut self.form, &mut self.baseline] {
                    crate::terminal_settings::copy_panel_fields(
                        &prefs,
                        &mut form.preferences.terminal,
                    );
                    form.preferences_revision = revision;
                }
            }
        }
    }

    fn open_system(&mut self, ctx: &egui::Context, session_id: u64) {
        let Some(live) = self.core.session(session_id) else {
            self.log(LogLevel::Error, "That session is gone.");
            return;
        };
        let label = live.label();
        let tab = crate::system_view::SystemTab::new(session_id, label.clone(), live.session.clone(), self.core.runtime().clone());
        self.open_window(ctx, label, SessionView::System(Box::new(tab)));
    }

    fn open_sftp(&mut self, ctx: &egui::Context, session_id: u64) {
        let Some(live) = self.core.session(session_id) else {
            self.log(LogLevel::Error, "That session is gone.");
            return;
        };
        let (start_directory, local_directory, file_column_widths) = self
            .core
            .get_profile_preferences(&live.profile.name)
            .map(|(_, preferences)| {
                (
                    preferences.services.sftp_start_directory,
                    preferences.sftp.local_directory,
                    preferences.sftp.file_column_widths,
                )
            })
            .unwrap_or_default();
        let tab = SftpTab::open_for_profile(
            self.core.clone(),
            self.core.runtime(),
            ctx.clone(),
            live.session.clone(),
            session_id,
            live.profile.name.clone(),
            live.label(),
            start_directory,
            local_directory,
            file_column_widths,
            self.core.transfers().clone(),
            self.channel_log("SFTP"),
        );
        self.open_window(ctx, live.label(), SessionView::Sftp(Box::new(tab)));
    }

    fn open_rdp(&mut self, ctx: &egui::Context, session_id: u64) {
        let Some(live) = self.core.session(session_id) else {
            self.log(LogLevel::Error, "That session is gone.");
            return;
        };
        let (local_port, params) = {
            let mut desktops = crate::core::lock(&live.desktop);
            let Some(d) = desktops.iter_mut().find(|d| d.native.is_some()) else {
                self.log(
                    LogLevel::Error,
                    "No native RDP target available for this session.",
                );
                return;
            };
            (d.local_port, d.native.take().unwrap())
        };
        let endpoint = live.label();
        let tab = match RdpTab::connect(
            ctx,
            session_id,
            "127.0.0.1",
            local_port,
            &params.username,
            &params.password,
            params.width,
            params.height,
        ) {
            Ok(tab) => tab,
            Err(e) => {
                self.log(LogLevel::Error, format!("Native RDP connect failed: {e}"));
                return;
            }
        };
        self.open_window(ctx, endpoint, SessionView::Rdp(Box::new(tab)));
    }

    fn open_vnc_addr(&mut self, ctx: &egui::Context, host: &str, port: u16, password: &str) {
        let session_id = NATIVE_SESSION_BASE + self.window_serial + 1;
        let tab = match VncTab::connect(ctx, session_id, host, port, password, 1280, 800) {
            Ok(tab) => tab,
            Err(e) => {
                self.log(LogLevel::Error, format!("VNC connect failed: {e}"));
                return;
            }
        };
        self.open_window(
            ctx,
            format!("{host}:{port}"),
            SessionView::Vnc(Box::new(tab)),
        );
    }

    fn open_rdp_addr(
        &mut self,
        ctx: &egui::Context,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        (width, height): (u16, u16),
    ) {
        let session_id = NATIVE_SESSION_BASE + self.window_serial + 1;
        let tab = match RdpTab::connect(ctx, session_id, host, port, username, password, width, height)
        {
            Ok(tab) => tab,
            Err(e) => {
                self.log(LogLevel::Error, format!("RDP connect failed: {e}"));
                return;
            }
        };
        self.open_window(ctx, format!("{host}:{port}"), SessionView::Rdp(Box::new(tab)));
    }

    fn open_vnc_tunnel(&mut self, ctx: &egui::Context, session_id: u64) {
        let Some(live) = self.core.session(session_id) else {
            self.log(LogLevel::Error, "That session is gone.");
            return;
        };
        let (local_port, params) = {
            let mut desktops = crate::core::lock(&live.desktop);
            let Some(d) = desktops.iter_mut().find(|d| d.vnc.is_some()) else {
                self.log(LogLevel::Error, "No native VNC target available for this session.");
                return;
            };
            (d.local_port, d.vnc.take().unwrap())
        };
        let endpoint = live.label();
        let tab = match VncTab::connect(
            ctx,
            session_id,
            "127.0.0.1",
            local_port,
            &params.password,
            params.width,
            params.height,
        ) {
            Ok(tab) => tab,
            Err(e) => {
                self.log(LogLevel::Error, format!("Native VNC connect failed: {e}"));
                return;
            }
        };
        self.open_window(ctx, endpoint, SessionView::Vnc(Box::new(tab)));
    }

    fn live_session_for(&self, name: &str) -> Option<Arc<LiveSession>> {
        self.core
            .sessions()
            .into_iter()
            .find(|session| session.profile.name == name && !session.session.is_closed())
    }

    fn target_profile(&self, live: Option<&LiveSession>) -> Option<String> {
        self.park_selection
            .active
            .as_deref()
            .and_then(|id| self.park_rows.iter().find(|row| row.id == id && !row.unsaved))
            .map(|row| row.profile_name.clone())
            .or_else(|| live.map(|live| live.profile.name.clone()))
            .or_else(|| self.form.original.clone())
    }

    fn open_profile_window(&mut self, ctx: &egui::Context, name: &str, kind: WindowKind) {
        let needs_ssh = matches!(kind, WindowKind::Terminal | WindowKind::Sftp | WindowKind::System);
        if needs_ssh {
            if let Some(live) = self.live_session_for(name) {
                match kind {
                    WindowKind::Terminal => self.open_terminal(ctx, live.id),
                    WindowKind::Sftp => self.open_sftp(ctx, live.id),
                    _ => self.open_system(ctx, live.id),
                }
                return;
            }
            if self.pending_connects.iter().any(|p| p == name) {
                self.log(LogLevel::Info, format!("{name}: still connecting, try again once it is connected."));
                return;
            }
            self.pending_connects.push(name.to_string());
            self.reload_profiles();
        }
        let core = self.core.clone();
        let name = name.to_string();
        self.core.runtime().spawn(async move {
            let result = core.open_profile_window(&name, kind).await;
            if let Err(e) = &result {
                core.error(format!("{name}: {e}"));
            }
            if needs_ssh {
                core.notify(UiEvent::ConnectFinished {
                    profile: name,
                    success: result.is_ok(),
                });
            }
        });
    }

    fn open_remote_unlock_from_profile(&mut self) {
        let Some(name) = self.form.original.clone() else {
            self.log(LogLevel::Error, "Open a profile first, then use Remote unlock.");
            return;
        };
        let core = self.core.clone();
        self.core.runtime().spawn(async move {
            match audit::observe(
                core.remote_unlock(&name).await,
                "gui",
                "remote_unlock",
                file!(),
                line!(),
            ) {
                Ok(text) => core.notify(UiEvent::Notice {
                    text: format!("{name}: LUKS unlocked via Dropbear.{text}"),
                    error: false,
                }),
                Err(e) => core.error(format!("Remote unlock failed for {name}: {e}")),
            }
        });
    }

    fn open_mosh(&mut self, ctx: &egui::Context, session_id: u64) {
        let Some(session) = self
            .core
            .mosh_sessions()
            .into_iter()
            .find(|s| s.id == session_id)
        else {
            self.log(LogLevel::Error, "Mosh session is gone.");
            return;
        };
        let endpoint = session.profile.clone();
        self.open_window(ctx, endpoint, SessionView::Mosh(Box::new(MoshTab::new(session))));
    }

    fn open_serial(&mut self, ctx: &egui::Context, path: &str, config: &str) {
        let config = match config.parse::<brossh_serial::Config>() {
            Ok(c) => c,
            Err(e) => {
                self.log(LogLevel::Error, format!("Invalid serial config: {e}"));
                return;
            }
        };
        let rt = self.core.runtime().clone();
        let tab = match SerialTab::connect(&rt, ctx.clone(), path.to_string(), config) {
            Ok(tab) => tab,
            Err(e) => {
                self.log(LogLevel::Error, format!("Serial connect failed: {e}"));
                return;
            }
        };
        self.open_window(ctx, path.to_string(), SessionView::Serial(Box::new(tab)));
    }

    fn open_telnet(&mut self, ctx: &egui::Context, host: &str, port: u16) {
        let rt = self.core.runtime().clone();
        let tab = match TelnetTab::connect(&rt, ctx.clone(), host.to_string(), port) {
            Ok(tab) => tab,
            Err(e) => {
                self.log(LogLevel::Error, format!("Telnet connect failed: {e}"));
                return;
            }
        };
        self.open_window(
            ctx,
            format!("{host}:{port}"),
            SessionView::Telnet(Box::new(tab)),
        );
    }



    fn channel_log(&self, kind: &'static str) -> Box<dyn FnOnce(Result<(), String>) + Send> {
        let core = self.core.clone();
        Box::new(
            move |r| match audit::observe(r, "gui", "channel_log", file!(), line!()) {
                Ok(()) => core.info(format!("{kind} channel opened.")),
                Err(e) => core.error(format!("{kind} channel failed to open: {e}")),
            },
        )
    }

    fn open_remote_desktop(&mut self, profile: &str) {
        let core = self.core.clone();
        let profile = profile.to_string();
        self.core.runtime().spawn(async move {
            match audit::observe(
                core.remote_desktop_native(&profile).await,
                "gui",
                "open_remote_desktop",
                file!(),
                line!(),
            ) {
                Ok(text) => core.info(text),
                Err(e) => core.error(e),
            }
        });
    }






    fn reconnect_session(&self, session_id: u64) {
        let Some(old) = self.core.session(session_id) else {
            self.core
                .error("That session is no longer available to reconnect.");
            return;
        };
        let profile = old.profile.name.clone();
        let open_terminal_on_login = self
            .core
            .get_profile_preferences(&profile)
            .is_ok_and(|(_, p)| p.options.open_terminal_on_login);
        let core = self.core.clone();
        self.core.runtime().spawn(async move {
            match audit::observe(
                core.login(&profile, None).await,
                "gui",
                "reconnect_session",
                file!(),
                line!(),
            ) {
                Ok(live) => {
                    core.info(format!(
                        "Reconnected {} at {}.",
                        live.label(),
                        live.socket_peer_address
                    ));

                    if !open_terminal_on_login {
                        core.notify(UiEvent::OpenTerminal {
                            session_id: live.id,
                        });
                    }
                }
                Err(error) => core.error(format!("{profile}: reconnect failed: {error}")),
            }
        });
    }


    fn connect(&mut self, name: &str, policy: Option<HostKeyPolicy>) {
        if self.pending_connects.iter().any(|p| p == name) {
            return;
        }
        self.pending_connects.push(name.to_string());
        self.reload_profiles();
        let core = self.core.clone();
        let name = name.to_string();
        let task_name = name.clone();
        self.connect_tasks.retain(|(_, h)| !h.is_finished());
        let handle = self.core.runtime().spawn(async move {
            let success = match audit::observe(
                core.login(&name, policy).await,
                "gui",
                "connect",
                file!(),
                line!(),
            ) {
                Ok(live) => {
                    core.info(format!(
                        "Connected {} at {}.",
                        live.label(),
                        live.socket_peer_address
                    ));
                    true
                }
                Err(e) => {
                    core.error(format!("{name}: {e}"));
                    false
                }
            };
            core.notify(UiEvent::ConnectFinished {
                profile: name,
                success,
            });
        });
        self.connect_tasks.push((task_name, handle));
    }





    fn abort_login(&mut self, name: &str) {
        if let Some(attempt) = self.core.attempt_for(name) {
            self.core.cancel_attempt(attempt);
            return;
        }
        for (_, h) in self.connect_tasks.iter().filter(|(n, _)| n == name) {
            h.abort();
        }
        self.connect_tasks.retain(|(n, _)| n != name);
        self.pending_connects.retain(|p| p != name);
        self.log(LogLevel::Info, "Login aborted.");
    }

    fn log_out(&mut self, live: &LiveSession) {
        if self.settings.logout_behavior == crate::settings::LogoutBehavior::PromptIfConnected {
            self.logout_confirmation = Some(live.id);
        } else {
            self.log_out_session(live.id, &live.profile.name);
        }
    }

    fn log_out_session(&self, id: u64, profile: &str) {
        let core = self.core.clone();
        let profile = profile.to_owned();
        self.core.runtime().spawn(async move {
            if let Err(e) = audit::observe(
                core.close_session(id).await,
                "gui",
                "log_out_session",
                file!(),
                line!(),
            ) {
                core.error(format!("Could not disconnect '{profile}': {e}"));
            }
        });
    }

    fn logout_confirmation_window(&mut self, ctx: &egui::Context) {
        let Some(id) = self.logout_confirmation else {
            return;
        };
        let Some(profile_name) = self
            .core
            .sessions()
            .into_iter()
            .find(|s| s.id == id)
            .map(|s| s.profile.name.clone())
        else {
            self.logout_confirmation = None;
            return;
        };
        let dialog = crate::dialogs::Dialog::new("Confirm logout").id(egui::Id::unique(("logout-confirmation", id))).modal().show(ctx, |ui| {

            ui.label(format!(
                "Disconnect the active connection to '{profile_name}'?"
            ));
            ui.add_space(8.0);
            crate::dialogs::footer(ui, |ui| {
                if ui.add(crate::dialogs::danger(ui, crate::icons::SIGN_OUT, "Disconnect")).clicked() {
                    self.logout_confirmation = None;
                    self.log_out_session(id, &profile_name);
                }
                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                    self.logout_confirmation = None;
                }
            });
        });
        if dialog.should_close() { self.logout_confirmation = None; }
    }

    fn exit(&mut self, ctx: &egui::Context) {
        if self.form.differs_from(&self.baseline) {
            self.dirty_close_confirmation = true;
            return;
        }
        self.allow_close = true;
        ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
    }

    fn dirty_close_window(&mut self, ctx: &egui::Context) {
        if !self.dirty_close_confirmation {
            return;
        }
        let dialog = crate::dialogs::Dialog::new("Unsaved profile changes").id(egui::Id::unique("unsaved-profile-close")).modal().show(ctx, |ui| {

            ui.label("This profile has edits that are not saved. Save them before closing?");
            ui.add_space(8.0);
            crate::dialogs::footer(ui, |ui| {
                if ui.add(crate::dialogs::primary(ui, crate::icons::SAVE, "Save and close")).clicked() {
                    match audit::observe(
                        self.commit_form(),
                        "gui",
                        "dirty_close_window",
                        file!(),
                        line!(),
                    ) {
                        Ok(_) => {
                            self.dirty_close_confirmation = false;
                            self.allow_close = true;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        Err(error) => {
                            self.log(LogLevel::Error, format!("Profile was not saved: {error}"))
                        }
                    }
                }
                if ui.add(crate::dialogs::danger(ui, crate::icons::TRASH, "Discard changes")).clicked() {
                    self.dirty_close_confirmation = false;
                    self.allow_close = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if ui.add(crate::dialogs::secondary("Keep editing")).clicked() {
                    self.dirty_close_confirmation = false;
                }
            });
        });
        if dialog.should_close() { self.dirty_close_confirmation = false; }
    }

    fn load_profile(&mut self, name: &str) {
        if self.edit_stored(name) {
            self.log(LogLevel::Info, format!("Loaded profile '{name}'."));
        }
    }


    fn edit_stored(&mut self, name: &str) -> bool {
        let Some(p) = self.profiles.iter().find(|p| p.name == name) else {
            self.log(
                LogLevel::Error,
                format!("Profile '{name}' no longer exists."),
            );
            return false;
        };
        self.form = ProfileForm::edit(p);
        if let Ok((revision, preferences)) = self.core.get_profile_preferences(name) {
            self.form.preferences_revision = revision;
            self.form.preferences = preferences;
        }
        self.form.password_stored = self.core.has_stored_password(name);
        self.form.store_password = self.form.password_stored;
        self.form.rdp_password_stored = self.core.has_rdp_password(name);
        self.form.vnc_password_stored = self.core.has_vnc_password(name);
        self.form.smb_password_stored = self.core.has_smb_password(name);
        self.baseline = self.form.clone();
        true
    }


    fn stored_name(&self) -> String {
        match (self.form.name.trim(), self.form.host.trim()) {
            ("", "") => "Default profile",
            ("", host) => host,
            (name, _) => name,
        }
        .to_string()
    }

    fn resolved_form(&self) -> Result<ProfileForm, String> {
        let mut form = self.form.clone();
        form.name = self.stored_name();
        let (candidate, _) =
            audit::observe(form.to_profile(), "gui", "resolved_form", file!(), line!())?;
        if form.original.is_some() {
            return Ok(form);
        }
        let matches: Vec<_> = self
            .profiles
            .iter()
            .filter(|p| p.identity_key() == candidate.identity_key())
            .collect();
        if self
            .profiles
            .iter()
            .any(|p| p.name == form.name && p.identity_key() != candidate.identity_key())
        {
            return audit::observe(Err(format!("Profile '{}' already belongs to a different host identity. Choose another name.", form.name)), "gui", "resolved_form", file!(), line!());
        }
        let Some(matched) = matches.first() else {
            return Ok(form);
        };
        if self.form.name.trim().is_empty() {
            form.name = matched.name.clone();
        }
        form.original = Some(matched.name.clone());
        let (revision, preferences) = audit::observe(
            self.core.get_profile_preferences(&matched.name),
            "gui",
            "resolved_form",
            file!(),
            line!(),
        )?;
        form.preferences_revision = revision;
        if form.preferences == ProfileForm::new(&self.settings).preferences {
            form.preferences = preferences;
        }
        audit::observe(Ok(form), "gui", "resolved_form", file!(), line!())
    }



    fn login_blocker(&self) -> Option<String> {
        let e = audit::observe(
            self.resolved_form().err(),
            "gui",
            "login_blocker",
            file!(),
            line!(),
        )?;
        let mut chars = e.chars();
        let first = chars.next().map(|c| c.to_uppercase().collect::<String>());
        Some(format!("{}{}.", first.unwrap_or_default(), chars.as_str()))
    }





    fn commit_form(&mut self) -> Result<String, String> {
        let resolved = audit::observe(
            self.resolved_form().inspect_err(|error| {
                self.form.error = Some(error.clone());
            }),
            "profile",
            "commit_form",
            file!(),
            line!(),
        )?;
        let name = resolved.name.clone();
        if self.form.original.is_some() && !self.form.differs_from(&self.baseline) {
            return Ok(name);
        }
        let mut form = resolved;
        let original = form.original.clone();
        if original.is_none() {
            form.preferences_revision = 0;
        }
        let result = form.to_profile().and_then(|(p, pw)| {
            let uses_password = matches!(
                p.auth_method,
                AuthMethod::Password | AuthMethod::KeyboardInteractive
            );
            audit::observe(
                self.core
                    .save_profile(p, pw.as_deref(), original.as_deref()),
                "profile",
                "commit_form",
                file!(),
                line!(),
            )?;
            if uses_password && !form.store_password {
                audit::observe(
                    self.core.forget_password(&name),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            }
            audit::observe(
                self.core.save_profile_preferences(
                    &name,
                    form.preferences_revision,
                    &form.preferences,
                ),
                "profile",
                "commit_form",
                file!(),
                line!(),
            )?;


            if !form.preferences.rdp.remember_login {
                audit::observe(
                    self.core.set_rdp_password(&name, ""),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            } else if !form.rdp_password.is_empty() {
                audit::observe(
                    self.core.set_rdp_password(&name, &form.rdp_password),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            }
            if !form.preferences.vnc.remember_login {
                audit::observe(
                    self.core.set_vnc_password(&name, ""),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            } else if !form.vnc_password.is_empty() {
                audit::observe(
                    self.core.set_vnc_password(&name, &form.vnc_password),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            }
            if !form.preferences.smb.remember_login {
                audit::observe(
                    self.core.set_smb_password(&name, ""),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            } else if !form.smb_password.is_empty() {
                audit::observe(
                    self.core.set_smb_password(&name, &form.smb_password),
                    "profile",
                    "commit_form",
                    file!(),
                    line!(),
                )?;
            }
            Ok(())
        });
        zeroize::Zeroize::zeroize(&mut form.password);
        zeroize::Zeroize::zeroize(&mut form.rdp_password);
        zeroize::Zeroize::zeroize(&mut form.vnc_password);
        zeroize::Zeroize::zeroize(&mut form.smb_password);
        audit::observe(result, "profile", "commit_form", file!(), line!())?;
        self.reload_profiles();
        self.edit_stored(&name);
        audit::observe(Ok(name), "profile", "commit_form", file!(), line!())
    }



    fn log_in(&mut self) {
        if self.form.auth == AuthMethod::PublicKey {
            if !self
                .form
                .key_id
                .as_deref()
                .is_some_and(|id| self.core.keys().iter().any(|k| k.id == id))
            {
                self.keys_open = true;
                self.log(
                    LogLevel::Warning,
                    "The client key is missing. Import or choose a key before login.",
                );
                return;
            }
            if let Some(id) = self.form.key_id.as_deref() {
                if self.core.key_is_encrypted(id).unwrap_or(false) && !self.core.key_is_unlocked(id)
                {
                    self.key_login =
                        Some((id.to_string(), zeroize::Zeroizing::new(String::new()), None));
                    return;
                }
            }
        }
        if let Some(why) = self.login_blocker() {
            self.log(LogLevel::Error, format!("Cannot log in: {why}"));
            return;
        }
        match audit::observe(self.commit_form(), "gui", "log_in", file!(), line!()) {
            Ok(name) => self.connect(&name, None),
            Err(e) => self.log(LogLevel::Error, format!("Cannot log in: {e}")),
        }
    }

    fn new_profile(&mut self) -> bool {
        if self.form.original.is_none() && !self.form.host.trim().is_empty() {
            self.log(
                LogLevel::Warning,
                "Save or reset the unsaved host before starting another.",
            );
            return false;
        }
        self.form = ProfileForm::new(&self.settings);
        self.baseline = self.form.clone();
        true
    }

    fn start_new_profile(&mut self) {
        if self.new_profile() {
            self.tab = EditorTab::Login;
            self.log(
                LogLevel::Info,
                "Started a new profile — fill in the host to connect.",
            );
        }
    }

    fn reset_profile(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.form.password);
        self.form = self.baseline.clone();
    }

    fn duplicate_profile(&mut self, name: &str) {
        let result = (|| {
            let mut profile = audit::observe(
                self.core.profile(name),
                "gui",
                "duplicate_profile",
                file!(),
                line!(),
            )?;
            let base = format!("{} copy", profile.name);
            let mut candidate = base.clone();
            let mut suffix = 2u32;
            while self.core.profile(&candidate).is_ok() {
                candidate = format!("{base} {suffix}");
                suffix = suffix.saturating_add(1);
            }
            profile.name = candidate.clone();
            audit::observe(
                self.core.save_profile(profile, None, Some(name)),
                "gui",
                "duplicate_profile",
                file!(),
                line!(),
            )?;
            Ok::<_, String>(candidate)
        })();
        match audit::observe(result, "gui", "duplicate_profile", file!(), line!()) {
            Ok(renamed) => {
                self.log(LogLevel::Info, format!("Renamed profile as '{renamed}'."));
                self.reload_profiles();
            }
            Err(error) => self.log(
                LogLevel::Error,
                format!("Could not rename profile '{name}': {error}"),
            ),
        }
    }

    fn sync_park_draft(&mut self) {
        let previous = self.park_rows.iter().find(|row| row.unsaved).cloned();
        self.park_rows.retain(|row| !row.unsaved);
        let draft = if self.form.original.is_none() && !self.form.host.trim().is_empty() {
            let order = self
                .park_rows
                .iter()
                .map(|row| row.order)
                .max()
                .map_or(0, |n| n.saturating_add(1));
            Some(crate::server_park::ParkRow {
                id: "__brossh_unsaved_host__".into(),
                profile_name: "Unsaved host".into(),
                host: self.form.host.trim().into(),
                user: self.form.user.trim().into(),
                port: self.form.port.parse().unwrap_or(22),
                tag: self.form.preferences.park.tag.clone(),
                favourite: false,
                order,
                state: crate::server_park::ParkState::Idle,
                outcome: None,
                unsaved: true,
            })
        } else {
            None
        };
        let changed = previous != draft;
        if let Some(draft) = draft {
            self.park_rows.push(draft);
        }
        if changed {
            self.park_index.rebuild(&self.park_rows);
        }
    }

    fn handle_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                UiEvent::OpenTerminal { session_id } => self.open_terminal(ctx, session_id),
                UiEvent::OpenTerminalAt { session_id, directory } => {
                    self.open_terminal_with_command(ctx, session_id, Some(cd_command(&directory)));
                }
                UiEvent::OpenSftp { session_id } => self.open_sftp(ctx, session_id),
                UiEvent::OpenSystem { session_id } => self.open_system(ctx, session_id),
                UiEvent::OpenRemoteDesktop { session_id } => self.open_rdp(ctx, session_id),
                UiEvent::OpenVnc {
                    host,
                    port,
                    password,
                } => self.open_vnc_addr(ctx, &host, port, &password),
                UiEvent::OpenRdp {
                    host,
                    port,
                    username,
                    password,
                    width,
                    height,
                } => self.open_rdp_addr(ctx, &host, port, &username, &password, (width, height)),
                UiEvent::OpenVncTunnel { session_id } => self.open_vnc_tunnel(ctx, session_id),
                UiEvent::OpenMosh { session_id } => self.open_mosh(ctx, session_id),
                UiEvent::OpenTelnet { host, port } => self.open_telnet(ctx, &host, port),
                UiEvent::OpenSerial { path, config } => {
                    let config = if config.trim().is_empty() { SERIAL_DEFAULT_CONFIG.to_owned() } else { config };
                    if path.is_empty() {
                        self.serial_dialog = Some(SerialDialog { path, config });
                    } else {
                        self.open_serial(ctx, &path, &complete_serial_config(&config));
                    }
                }

                UiEvent::OpenTunnels { profile } => {
                    if self.form.original.as_deref() != Some(&profile)
                        && self.profiles.iter().any(|p| p.name == profile)
                    {
                        self.load_profile(&profile);
                    }
                    self.tab = EditorTab::C2s;
                }
                UiEvent::ShowWindow => {}
                UiEvent::OpenProfileFile { path } => self.queue_profile_document(path.into()),
                UiEvent::OpenLocalPath { path } => {
                    if let Err(error) =
                        audit::observe(open::that(&path), "gui", "handle_events", file!(), line!())
                    {
                        self.log(
                            LogLevel::Error,
                            format!("Could not open local path {}: {error}", path),
                        );
                    }
                }
                UiEvent::Quit => self.exit(ctx),
                UiEvent::Notice { text, error } => {
                    self.log(
                        if error {
                            LogLevel::Error
                        } else {
                            LogLevel::Info
                        },
                        text,
                    );
                }
                UiEvent::DesktopNotification {
                    title,
                    body,
                    level,
                    reconnecting,
                } => {
                    let enabled = if reconnecting {
                        self.settings.popups.when_reconnecting
                    } else {
                        match level {
                            crate::core::NotificationLevel::Information => {
                                self.settings.popups.on_information
                            }
                            crate::core::NotificationLevel::Warning => {
                                self.settings.popups.on_warning
                            }
                            crate::core::NotificationLevel::Error => self.settings.popups.on_error,
                        }
                    };
                    if enabled {
                        send_desktop_notification(title, body, self.settings.popups.duration);
                    }
                }
                UiEvent::ConnectFinished { profile, success } => {
                    self.pending_connects.retain(|p| *p != profile);
                    if success {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        self.settings.server_park.touch_connected(&profile, now);
                        self.save_settings();
                    }
                    self.reload_profiles();
                }
                UiEvent::HostKeyChanged {
                    profile,
                    host,
                    expected,
                    presented,
                } => {
                    self.host_key = Some(HostKeyPrompt {
                        profile,
                        host,
                        expected,
                        presented,
                    });
                }
                UiEvent::AuthBanner { profile, text } => self.banner = Some((profile, text)),
                UiEvent::OpenMcpPanel => self.mcp_panel.open(&self.core),
                UiEvent::OpenNetworkScanner => self.open_network_scanner(ctx),
                UiEvent::NetworkScannerSettingsChanged(settings) => {
                    self.settings.network_scanner = settings;
                    self.save_settings();
                }
                UiEvent::OpenNetworkConnection { host, username, sftp } => {
                    let core = self.core.clone();
                    let runtime = core.runtime().clone();
                    runtime.spawn(async move {
                        match core.login_ephemeral(&host, 22, &username).await {
                            Ok(live) => core.notify(if sftp { UiEvent::OpenSftp { session_id: live.id } } else { UiEvent::OpenTerminal { session_id: live.id } }),
                            Err(error) => core.notify(UiEvent::Notice { text: format!("Connection to {host} failed: {error}"), error: true }),
                        }
                    });
                }
                UiEvent::OpenSmbShare { host, share, username, password, workgroup } => {
                    if !cfg!(feature = "smb") {
                        self.log(LogLevel::Error, "SMB is unavailable in this build; enable the smb feature.");
                        continue;
                    }
                    let title = format!("smb://{host}/{share}");
                    let discovery = UiEvent::OpenSmbDiscovery {
                        address: String::new(),
                        username: username.clone(),
                        password: password.clone(),
                        workgroup: workgroup.clone(),
                    };
                    let backend = crate::remote_fs::Backend::Smb {
                        server: format!("smb://{host}"), share: format!("/{share}"),
                        username, password: password.to_string(), workgroup,
                    };
                    let rt = self.core.runtime().clone();
                    let mut tab = SftpTab::open_network(self.core.clone(), &rt, ctx.clone(), title.clone(), backend, self.channel_log("Remote filesystem"));
                    tab.set_smb_discovery(discovery);
                    self.open_window(ctx, title, SessionView::Sftp(Box::new(tab)));
                }
                UiEvent::OpenSmbDiscovery { address, username, password, workgroup } => {
                    #[cfg(feature = "smb")]
                    {
                        let title = if address.is_empty() { "SMB discovery".to_owned() } else { format!("SMB shares on {address}") };
                        let tab = crate::netscan_tab::NetscanTab::for_smb(self.core.clone(), address, username, password, workgroup);
                        self.open_window(ctx, title, SessionView::Discovery(Box::new(tab)));
                    }
                    #[cfg(not(feature = "smb"))]
                    {
                        let _ = (address, username, password, workgroup);
                        self.log(LogLevel::Error, "SMB is unavailable in this build; enable the smb feature.");
                    }
                }
                UiEvent::Changed => self.reload_profiles(),
                UiEvent::SettingsChanged => self.settings = self.core.app_settings(),

                UiEvent::ChallengesChanged => {}
                UiEvent::SessionLoggedOut { session_id } => {
                    let previous_tabs = self.workspace_tabs();
                    self.windows.retain(|w| w.session_id() != session_id);
                    self.reconcile_workspace(ctx, &previous_tabs);
                    self.reload_profiles();
                }
                UiEvent::EnsureAgentTerminal { session_id } => {
                    if !self.core.terminal_infos().iter().any(|t| t.session_id == session_id && !t.closed) {
                        self.open_terminal(ctx, session_id);
                    }
                }
                UiEvent::AgentActivity { session_id, origin } => {
                    for window in self
                        .windows
                        .iter_mut()
                        .filter(|w| w.session_id() == session_id)
                    {
                        window.agent_mark = Some(origin.clone());
                    }
                }
            }
        }
    }



    fn apply_theme(&mut self, ctx: &egui::Context) {
        if !self.fonts_installed {
            theme::install_fonts(ctx);
            self.fonts_installed = true;
        }
        let want = (self.settings.theme, self.settings.ui_font_size);
        if self.applied != Some(want) {
            theme::apply(ctx, want.0);
            theme::set_ui_font_size(ctx, want.1);

            let accent = Tokens::get(ctx).accent;
            ctx.all_styles_mut(|s| s.visuals.hyperlink_color = accent);
            self.applied = Some(want);
        }
        if self.terminal_font != self.settings.terminal_font_file {
            self.terminal_font = self.settings.terminal_font_file.clone();
            if let Some(path) = &self.terminal_font {
                match audit::observe(std::fs::read(path), "gui", "apply_theme", file!(), line!()) {
                    Ok(bytes) => ctx.add_font(egui::epaint::text::FontInsert::new(
                        "terminal-custom",
                        egui::FontData::from_owned(bytes),
                        vec![egui::epaint::text::InsertFontFamily {
                            family: egui::FontFamily::Monospace,
                            priority: egui::epaint::text::FontPriority::Highest,
                        }],
                    )),
                    Err(e) => self.log(LogLevel::Error, format!("Terminal font {path}: {e}")),
                }
            }
        }
    }




    pub fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let mut snippet_choice = self.snippet_popup.show(&ctx, &self.settings.snippets);
        self.core.attach(ctx.clone());
        self.apply_theme(&ctx);
        self.handle_events(&ctx);
        self.sync_park_draft();
        if !self.autoconnect_done && self.core.is_unlocked() {
            self.autoconnect_done = true;
            let autostart: Vec<String> = self
                .profiles
                .iter()
                .filter(|profile| {
                    (self.settings.restore_sessions
                        && self.settings.last_sessions.contains(&profile.name))
                        || self.core
                            .get_profile_preferences(&profile.name)
                            .map(|(_, prefs)| prefs.park.connect_on_startup)
                            .unwrap_or(false)
                })
                .map(|profile| profile.name.clone())
                .collect();
            for name in autostart {
                if let Some((_, panes)) = self
                    .settings
                    .last_session_panes
                    .iter()
                    .find(|(n, _)| n == &name)
                    .cloned()
                {
                    if panes > 1 {
                        self.pending_pane_splits.push((name.clone(), panes));
                    }
                }
                self.connect(&name, None);
            }
        }
        let connected = self
            .core
            .sessions()
            .iter()
            .filter(|session| !session.session.is_closed())
            .count();
        self.tray.refresh(
            connected,
            self.core
                .connecting_count()
                .max(self.pending_connects.len()),
        );
        let t = Tokens::get(&ctx);
        let unlocked = self.core.is_unlocked();
        let live = self.live_session();

        let title = match &live {
            Some(l) => format!("{} - {}", l.label(), product_title()),

            None if self.connecting() => {
                format!("{} - {}", self.form_endpoint(), product_title())
            }
            None => product_title(),
        };
        if title != self.title {
            ctx.send_viewport_cmd_to(
                egui::ViewportId::ROOT,
                egui::ViewportCommand::Title(title.clone()),
            );
            self.title = title;
        }

        ui.add_enabled_ui(unlocked, |ui| {
            egui::Panel::top("header")
                .frame(Frame::new().fill(t.chrome).inner_margin(Margin {
                    left: 14,
                    right: 14,
                    top: 6,
                    bottom: 8,
                }))
                .show_separator_line(false)
                .show(ui, |ui| self.header(ui, &t));
            egui::Panel::bottom("actions")
                .frame(Frame::new().fill(t.chrome).inner_margin(Margin {
                    left: 14,
                    right: 14,
                    top: 8,
                    bottom: 12,
                }))
                .show_separator_line(false)
                .show(ui, |ui| self.actions(ui, live.as_deref()));
            let park_panel = egui::Panel::left("profile-column")
                .default_size(f32::from(self.settings.server_park.width) + 14.0)
                .min_size(154.0)
                .max_size(534.0)
                .resizable(true)
                .show_separator_line(false)
                .frame(Frame::new().fill(t.chrome).inner_margin(Margin {
                    left: 14,
                    right: 0,
                    top: 0,
                    bottom: 0,
                }))
                .show(ui, |ui| self.profile_column(ui, &t, live.as_deref()));
            if park_panel.response.drag_stopped() {
                self.settings.server_park.width =
                    (park_panel.response.rect.width() - 14.0).clamp(140.0, 520.0) as u16;
                self.save_settings();
            }
            egui::CentralPanel::default()
                .frame(Frame::new().fill(t.chrome).inner_margin(Margin {
                    left: 10,
                    right: 14,
                    top: 0,
                    bottom: 0,
                }))
                .show(ui, |ui| self.workspace(ui, &t));
        });

        if !unlocked {
            self.unlock_modal(&ctx, &t);
        }
        if unlocked {
            if let Some(path) = self.pending_document.take() {
                self.open_profile_document(&path);
            }
        }
        self.collect_profile_picker();
        self.profile_dialog(&ctx, &t);
        self.serial_dialog_ui(&ctx);
        self.telnet_dialog_ui(&ctx);
        self.webdav_dialog_ui(&ctx);
        self.app_settings_window(&ctx, &t);
        self.mcp_panel.show(&ctx, &t, &self.core);
        self.logout_confirmation_window(&ctx);
        if unlocked { self.agent_approval_window(&ctx); }
        self.client_keys_window(&ctx);
        self.key_login_window(&ctx);
        self.popup_settings_window(&ctx, &t);
        self.popups_ui(&ctx, &t);
        self.host_keys_window(&ctx);
        self.snippets_window(&ctx);
        self.clipboard_window(&ctx);
        self.proxy_window(&ctx);
        self.host_key_verification(&ctx, &t);
        self.user_authentication(&ctx, &t);
        self.host_key_dialog(&ctx, &t);
        self.banner_dialog(&ctx);
        self.dirty_close_window(&ctx);

        let font = egui::FontId::monospace(self.settings.font_size);
        let mut requests = Vec::new();
        let mut palette_sessions: Vec<_> = self
            .windows
            .iter()
            .map(|w| (w.title(), w.viewport))
            .collect();
        palette_sessions.extend(
            self.core
                .sessions()
                .iter()
                .map(|s| (s.profile.name.clone(), egui::ViewportId::ROOT)),
        );
        let mut open_network_scanner = false;
        let mut requested_tab = None;
        for w in &mut self.windows {
            w.for_each_terminal(|t| {
                open_network_scanner |= std::mem::take(&mut t.palette.network_scanner_requested);
                requested_tab = t.palette.session_requested.take().or(requested_tab);
                t.palette.sessions = palette_sessions.clone();
                if std::mem::take(&mut t.palette.settings_requested) {
                    self.app_settings_draft = Some(self.settings.clone());
                    ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Focus);
                }
            });
        }
        if let Some(id) = requested_tab.filter(|id| self.windows.iter().any(|w| !w.detached && w.viewport == *id)) {
            self.activate_workspace(&ctx, Some(id));
        }
        if open_network_scanner { self.open_network_scanner(&ctx); }
        self.pass_on_terminal_settings();
        let mut tab_actions = std::mem::take(&mut self.tab_actions);
        let previous_tabs = self.workspace_tabs();
        self.windows.retain_mut(|w| match if w.detached {
            w.show_with_snippets(&ctx, &font, &mut self.snippet_popup, &self.settings.snippets, &mut self.active_terminal, &mut snippet_choice, &mut self.clipboard)
        } else {
            w.background(&ctx);
            tab_actions.iter().position(|(id, _)| *id == w.viewport).map(|i| tab_actions.swap_remove(i).1).unwrap_or(WindowAction::None)
        } {
            WindowAction::Close => false,
            WindowAction::None => true,
            other => {
                requests.push((w.session_id(), other));
                true
            }
        });
        let returned: Vec<_> = self.windows.iter_mut().filter_map(|window| {
            std::mem::take(&mut window.return_to_workspace).then_some(window.viewport)
        }).collect();
        for id in returned {
            self.attach_workspace(&ctx, id);
        }
        self.reconcile_workspace(&ctx, &previous_tabs);
        let splits: Vec<_> = self.windows.iter_mut().filter_map(|w| w.split_request.take().map(|(id, axis)| (w.viewport, w.session_id(), id, axis))).collect();
        for (viewport, session_id, pane, axis) in splits {
            if let Some((_, tab)) = self.make_terminal(&ctx, session_id, None) {
                if let Some(window) = self.windows.iter_mut().find(|w| w.viewport == viewport) { window.split(pane, axis, tab); }
            }
        }

        let mut still_pending: Vec<(String, u16)> = Vec::new();
        for (profile, target) in std::mem::take(&mut self.pending_pane_splits) {
            let mut reached = false;
            for window in self.windows.iter_mut() {
                let matches_profile = match &window.view {
                    SessionView::Terminal(t) => self
                        .core
                        .session(t.session_id)
                        .map(|s| s.profile.name == profile)
                        .unwrap_or(false),
                    _ => false,
                };
                if !matches_profile {
                    continue;
                }
                if window.pane_count() >= target {
                    reached = true;
                    break;
                }
                let axis = if window.pane_count() % 2 == 0 {
                    crate::session_windows::SplitAxis::Down
                } else {
                    crate::session_windows::SplitAxis::Right
                };
                window.split_request = Some((0, axis));
                break;
            }
            if !reached {
                still_pending.push((profile, target));
            }
        }
        self.pending_pane_splits = still_pending;
        if let Some((command, run)) = snippet_choice {
            let index = self.windows.iter().position(|w| Some(w.viewport) == self.active_terminal && matches!(w.view, SessionView::Terminal(_)))
                .or_else(|| self.windows.iter().position(|w| matches!(w.view, SessionView::Terminal(_))));
            if let Some(tab) = index.and_then(|i| self.windows[i].active_terminal()) {
                tab.insert_text(&command, run);
            }
        }
        for (session_id, request) in requests {
            match request {
                WindowAction::NewSftp => self.open_sftp(&ctx, session_id),
                WindowAction::NewTerminal => self.open_terminal(&ctx, session_id),
                WindowAction::NewRemoteDesktop => {
                    if let Some(live) = self.core.session(session_id) {
                        let name = live.profile.name.clone();
                        self.open_remote_desktop(&name);
                    }
                }
                WindowAction::Reconnect => self.reconnect_session(session_id),
                WindowAction::None | WindowAction::Close => {}
            }
        }
        self.record_copies(&ctx);
    }


    fn header(&mut self, ui: &mut Ui, t: &Tokens) {
        let dirty = self.form.differs_from(&self.baseline);
        ui.horizontal(|ui| {
            let name = self
                .form
                .original
                .clone()
                .unwrap_or_else(|| "Default profile".into());
            ui.label(
                RichText::new(name)
                    .font(theme::semibold(19.0))
                    .color(t.accent),
            );
            if dirty {
                ui.colored_label(t.warning, "Unsaved changes");
            }
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if ui.add(crate::buttons::Button::new(crate::icons::GEAR, "App settings")).clicked() {
                    self.app_settings_draft = Some(self.settings.clone());
                }
                ui.add_space(10.0);
                if ui.add(crate::buttons::Button::new(crate::icons::BELL, "Popup settings")).clicked() {
                    self.popup_draft = Some(self.settings.popups.clone());
                }
                self.profile_view_menus(ui);
            });
        });
    }


    fn actions(&mut self, ui: &mut Ui, live: Option<&LiveSession>) {
        ui.horizontal(|ui| {
            ui.add_space(f32::from(self.settings.server_park.width) + 10.0 + 22.0);
            match live {
                Some(l) => {
                    if ui
                        .add_sized(ACTION_BUTTON, crate::buttons::Button::new(crate::icons::SIGN_OUT, "Log out"))
                        .clicked()
                    {
                        self.log_out(l);
                    }
                }
                None if self.connecting() => {
                    if ui
                        .add_sized(ACTION_BUTTON, crate::buttons::Button::new(crate::icons::XMARK, "Abort"))
                        .clicked()
                    {
                        if let Some(name) = self.form.original.clone() {
                            self.abort_login(&name);
                        }
                    }
                }
                None => {


                    let mut r = ui.add_sized(ACTION_BUTTON, crate::buttons::Button::new(crate::icons::SIGN_IN, "Log in"));
                    if let Some(why) = self.login_blocker() {
                        r = r.on_hover_text(why);
                    }
                    if r.clicked() {
                        self.log_in();
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(24.0);
                if ui
                    .add_sized(ACTION_BUTTON, crate::dialogs::secondary("Exit"))
                    .clicked()
                {
                    self.exit(ui.ctx());
                }
            });
        });
    }



    fn profile_column(&mut self, ui: &mut Ui, t: &Tokens, live: Option<&LiveSession>) {
        let ctx = ui.ctx().clone();
        let full = ui.available_height();
        Frame::new()
            .fill(t.dock)
            .corner_radius(CornerRadius::same(t.radius_sm as u8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.set_min_height(full);
                ui.set_width(ui.available_width());
                ui.add_space(6.0);
                self.park_header(ui);
                if theme::icon_button(ui, crate::icons::FOLDER_TREE, "Open remote filesystem", "WebDAV, FTPS, SMB and S3", true).clicked() {
                    self.webdav_dialog = Some(WebdavDialog { url: String::new(), username: String::new(), password: zeroize::Zeroizing::new(String::new()), workgroup: "WORKGROUP".into(), region: "us-east-1".into(), error: None });
                }
                self.park_list(ui, t, &ctx);
                let target = self.target_profile(live);
                let hover = |what: &str| match &target {
                    Some(name) => format!("{what} for {name}"),
                    None => format!("{what}: select a profile first"),
                };
                let mut open = None;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.0;
                    ui.spacing_mut().button_padding = egui::vec2(4.0, 1.0);
                    let enabled = target.is_some();
                    for (icon, label, kind) in [
                        (crate::icons::TERMINAL, "Terminal", WindowKind::Terminal),
                        (crate::icons::FOLDER_TREE, "SFTP", WindowKind::Sftp),
                        (crate::icons::DISPLAY, "System", WindowKind::System),
                    ] {
                        if theme::icon_button(ui, icon, label, &hover(label), enabled).clicked() {
                            open = Some(kind);
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.0;
                    ui.spacing_mut().button_padding = egui::vec2(4.0, 1.0);
                    let enabled = target.is_some();
                    for (icon, label, kind) in [
                        (crate::icons::LAYER_GROUP, "RDP", WindowKind::Rdp),
                        (crate::icons::DISPLAY, "VNC", WindowKind::Vnc),
                        (crate::icons::TERMINAL, "Mosh", WindowKind::Mosh),
                    ] {
                        if theme::icon_button(ui, icon, label, &hover(label), enabled).clicked() {
                            open = Some(kind);
                        }
                    }
                    if theme::icon_button(ui, crate::icons::PLUG, "Serial", "Serial", true)
                        .clicked()
                    {
                        self.serial_dialog = Some(SerialDialog {
                            path: String::new(),
                            config: SERIAL_DEFAULT_CONFIG.into(),
                        });
                    }
                    if theme::icon_button(ui, crate::icons::TERMINAL, "Telnet", "Telnet", true)
                        .clicked()
                    {
                        self.telnet_dialog = Some(TelnetDialog {
                            host: String::new(),
                            port: "23".into(),
                        });
                    }
                });
                if let (Some(kind), Some(name)) = (open, target.as_deref()) {
                    self.open_profile_window(&ctx, name, kind);
                }
            });
    }

    fn unlock_modal(&mut self, ctx: &egui::Context, t: &Tokens) {
        let exists = self.core.vault_exists();


        let title = if exists {
            "Unlock vault"
        } else {
            "Create vault"
        };
        let dialog = crate::dialogs::Dialog::new(title).id(egui::Id::unique("unlock-vault")).modal().dismissible(false).default_width(380.0)
            .show(ctx, |ui| {
                ui.set_width(380.0);

                {
                        ui.label(
                            RichText::new(if exists {
                                "Profiles and keys are kept in an encrypted vault."
                            } else {
                                "Create an encrypted vault for your profiles and keys."
                            })
                            .color(t.text_dim),
                        );
                        ui.add_space(2.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(self.core.paths.vault().display().to_string())
                                    .font(theme::mono(11.0))
                                    .color(t.text_faint),
                            )
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        let r = crate::dialogs::field(ui, "Master password", |ui, label| {
                            ui.add(egui::TextEdit::singleline(&mut self.master).password(true)).labelled_by(label)
                        });

                        let mut repeat_enter = false;
                        if !exists {
                            ui.add_space(4.0);
                            let rr = crate::dialogs::field(ui, "Repeat master password", |ui, label| {
                                ui.add(egui::TextEdit::singleline(&mut self.master_confirm).password(true)).labelled_by(label)
                            });
                            repeat_enter =
                                rr.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        }
                        if self.master.is_empty()
                            && !r.has_focus()
                            && ui.memory(|m| m.focused().is_none())
                        {
                            r.request_focus();
                        }
                        let enter = (r.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && exists)
                            || repeat_enter
                            || (r.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                && !exists
                                && !self.master_confirm.is_empty());
                        if let Some(e) = &self.unlock_error {
                            ui.colored_label(t.danger, e);
                        }
                        ui.add_space(4.0);
                        let mut submit = enter;
                        crate::dialogs::footer(ui, |ui| {
                            if ui.add(crate::dialogs::primary(ui, crate::icons::KEY, if exists { "Unlock" } else { "Create vault" })).clicked() {
                                submit = true;
                            }
                            if ui.add(crate::dialogs::secondary("Exit")).clicked() {
                                self.allow_close = true;
                                ui.ctx().send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
                            }
                        });
                        if submit {
                            if !exists && self.master != self.master_confirm {
                                self.unlock_error = Some("The two passwords differ.".into());
                            } else {
                                match audit::observe(
                                    self.core.unlock(self.master.as_bytes()),
                                    "gui",
                                    "unlock_modal",
                                    file!(),
                                    line!(),
                                ) {
                                    Ok(()) => {
                                        self.unlock_error = None;
                                        self.reload_profiles();
                                    }
                                    Err(e) => self.unlock_error = Some(e),
                                }
                            }
                            zeroize::Zeroize::zeroize(&mut self.master);
                            zeroize::Zeroize::zeroize(&mut self.master_confirm);
                        }
                }
            });
        if dialog.should_close() {
            self.allow_close = true;
            ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
        }
    }







    fn open_profile_picker(&mut self, ctx: &egui::Context, kind: crate::file_pick::PickKind) {
        self.profile_pick_kind = Some(kind);
        match kind {
            crate::file_pick::PickKind::Open => {
                self.profile_picker.start(
                    ctx,
                    kind,
                    "Load profile",
                    crate::profile_ui::PROFILE_FILE_FILTER,
                    "",
                );
            }
            crate::file_pick::PickKind::Folder => {
                self.profile_picker.start(
                    ctx,
                    kind,
                    "Scan folder for profiles",
                    crate::profile_ui::PROFILE_FILE_FILTER,
                    "",
                );
            }
            _ => {
                let suggested = vault_core::ProfileFile::suggested_file_name(
                    self.form.name.trim(),
                    self.form.host.trim(),
                );
                self.profile_picker.start(
                    ctx,
                    kind,
                    "Save profile as",
                    crate::profile_ui::PROFILE_FILE_FILTER,
                    &suggested,
                );
            }
        }
    }


    pub fn queue_profile_document(&mut self, path: std::path::PathBuf) {
        if self.pending_document.is_some() || self.profile_dialog.is_some() {
            self.log(
                LogLevel::Warning,
                "Only one profile file can be opened at a time; the additional file was ignored.",
            );
            return;
        }
        self.pending_document = Some(path);
    }

    fn open_profile_document(&mut self, path: &std::path::Path) {
        self.remember_profile_file(&path.display().to_string());
        self.new_profile();
        self.tab = EditorTab::Login;
        let draft = crate::profile_ui::LoadDraft::for_path(path);
        if let Some(error) = &draft.error {
            self.log(
                LogLevel::Error,
                format!("Cannot open profile: {error}. The default profile remains open."),
            );
        }
        self.profile_dialog = Some(ProfileDialog::Load(draft));
    }


    fn collect_profile_picker(&mut self) {
        let Some(outcome) = self.profile_picker.take() else {
            return;
        };
        let kind = self.profile_pick_kind.take();
        match (kind, outcome) {
            (Some(crate::file_pick::PickKind::Save), Some(path)) => {
                let draft = crate::profile_ui::SaveAsDraft {
                    path: path.display().to_string(),
                    ..Default::default()
                };
                self.profile_dialog = Some(ProfileDialog::SaveAs(draft));
            }
            (Some(crate::file_pick::PickKind::Folder), Some(folder)) => {
                self.scan_profile_folder(&folder);
            }
            (Some(_), Some(path)) => {
                self.open_profile_document(&path);
            }
            _ => {}
        }
    }

    fn scan_profile_folder(&mut self, folder: &std::path::Path) {
        let mut found = 0usize;
        if let Ok(entries) = std::fs::read_dir(folder) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("vssh") {
                    self.remember_profile_file(&path.display().to_string());
                    found += 1;
                }
            }
        }
        self.log(
            LogLevel::Info,
            format!("Found {found} profile file(s) in {}.", folder.display()),
        );
    }

    fn on_close_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) || self.allow_close {
            return;
        }
        if self.form.differs_from(&self.baseline) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.dirty_close_confirmation = true;
            return;
        }
        let open = self.core.sessions().iter().any(|s| !s.session.is_closed());
        if open && self.settings.keep_running_on_close {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.log(
                LogLevel::Info,
                "Window hidden; sessions keep running (brossh ctrl openControlPanel shows it).",
            );
        }
    }
}



fn profile_attempt_outcome_text(outcome: vault_core::ProfileAttemptOutcome) -> &'static str {
    match outcome {
        vault_core::ProfileAttemptOutcome::Connected => "connected",
        vault_core::ProfileAttemptOutcome::AuthenticationRejected => "authentication rejected",
        vault_core::ProfileAttemptOutcome::TransportFailed => "connection failed",
        vault_core::ProfileAttemptOutcome::HostKeyRejected => "host key rejected",
        vault_core::ProfileAttemptOutcome::Cancelled => "cancelled",
    }
}

fn profile_attempt_result_label(outcome: vault_core::ProfileAttemptOutcome) -> String {
    format!("Result: {}", profile_attempt_outcome_text(outcome))
}


fn key_size_text(f: &HostKeyFacts) -> String {
    match f.bits {
        Some(bits) => format!("{}, size: {bits} bits", f.algorithm),
        None => f.algorithm.clone(),
    }
}




fn desktop_notification(
    title: &str,
    body: &str,
    duration: crate::settings::PopupDuration,
) -> notify_rust::Notification {
    let mut notification = notify_rust::Notification::new();
    notification
        .summary(title)
        .body(body)
        .timeout(notify_rust::Timeout::Milliseconds(
            (duration.seconds() * 1000.0) as u32,
        ));
    notification
}

fn send_desktop_notification(
    title: String,
    body: String,
    duration: crate::settings::PopupDuration,
) {
    let result = std::thread::Builder::new()
        .name("brossh-notification".into())
        .spawn(move || {
            if let Err(error) = audit::observe(
                desktop_notification(&title, &body, duration).show(),
                "gui",
                "send_desktop_notification",
                file!(),
                line!(),
            ) {
                log::warn!("desktop notification unavailable: {error}");
            }
        });
    if let Err(error) = audit::observe(result, "gui", "send_desktop_notification", file!(), line!())
    {
        log::warn!("could not start desktop notification request: {error}");
    }
}

fn severity_icon(ui: &mut Ui, t: &Tokens, level: LogLevel) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(16.0, 16.0), Sense::hover());
    let c = rect.center();
    let p = ui.painter();
    match level {
        LogLevel::Info => {
            p.circle_stroke(c, 6.5, Stroke::new(1.3, t.accent));
            p.circle_filled(c + Vec2::new(0.0, -3.0), 1.1, t.accent);
            p.line_segment(
                [c + Vec2::new(0.0, -0.8), c + Vec2::new(0.0, 3.8)],
                Stroke::new(1.6, t.accent),
            );
        }
        LogLevel::Warning => {
            let tri = vec![
                c + Vec2::new(0.0, -6.5),
                c + Vec2::new(7.0, 5.5),
                c + Vec2::new(-7.0, 5.5),
            ];
            p.add(egui::Shape::convex_polygon(
                tri,
                Color32::TRANSPARENT,
                Stroke::new(1.3, t.warning),
            ));
            p.line_segment(
                [c + Vec2::new(0.0, -2.5), c + Vec2::new(0.0, 1.5)],
                Stroke::new(1.6, t.warning),
            );
            p.circle_filled(c + Vec2::new(0.0, 3.6), 1.0, t.warning);
        }
        LogLevel::Error => {
            p.circle_stroke(c, 6.5, Stroke::new(1.3, t.danger));
            p.line_segment(
                [c + Vec2::new(-3.0, -3.0), c + Vec2::new(3.0, 3.0)],
                Stroke::new(1.6, t.danger),
            );
            p.line_segment(
                [c + Vec2::new(3.0, -3.0), c + Vec2::new(-3.0, 3.0)],
                Stroke::new(1.6, t.danger),
            );
        }
    }
}

impl eframe::App for BrosshApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {


        self.handle_events(ctx);
        self.on_close_request(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
        crate::help::render(ui.ctx());
        crate::file_pick::render(ui.ctx());

        if !self.core.sessions().is_empty() {
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        while let Ok(event) = self.events.try_recv() {
            if let UiEvent::NetworkScannerSettingsChanged(settings) = event {
                self.settings.network_scanner = settings;
            }
        }
        if let Some(settings) = self.windows.iter().find_map(|window| match &window.view {
            SessionView::Discovery(tab) if !tab.is_smb_discovery() => Some(tab.settings_snapshot()),
            _ => None,
        }) {
            self.settings.network_scanner = settings;
        }
        self.settings.last_sessions = self
            .core
            .sessions()
            .iter()
            .filter(|session| !session.session.is_closed())
            .map(|session| session.profile.name.clone())
            .collect();
        let mut panes: Vec<(String, u16)> = Vec::new();
        for window in &self.windows {
            if let SessionView::Terminal(tab) = &window.view {
                if window.pane_count() > 1 {
                    if let Some(live) = self.core.session(tab.session_id) {
                        panes.push((live.profile.name.clone(), window.pane_count()));
                    }
                }
            }
        }
        self.settings.last_session_panes = panes;
        self.save_settings();
        let core = self.core.clone();
        let rt = core.runtime().clone();
        let _ = std::thread::spawn(move || rt.block_on(core.disconnect_all())).join();
    }
}

#[cfg(test)]
mod tests;

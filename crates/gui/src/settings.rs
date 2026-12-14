

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::theme::ThemeKind;



#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiFontSize {
    Tiny,
    #[default]
    Small,
    Medium,
    Large,
}

impl UiFontSize {
    pub const ALL: [UiFontSize; 4] = [
        UiFontSize::Tiny,
        UiFontSize::Small,
        UiFontSize::Medium,
        UiFontSize::Large,
    ];
    pub fn label(self) -> &'static str {
        match self {
            UiFontSize::Tiny => "Tiny",
            UiFontSize::Small => "Small (default)",
            UiFontSize::Medium => "Medium",
            UiFontSize::Large => "Large",
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PopupSettings {
    pub on_information: bool,
    pub on_warning: bool,
    pub on_error: bool,

    pub when_reconnecting: bool,
    pub duration: PopupDuration,
}

impl Default for PopupSettings {

    fn default() -> Self {
        Self {
            on_information: false,
            on_warning: true,
            on_error: true,
            when_reconnecting: false,
            duration: PopupDuration::Normal,
        }
    }
}



#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PopupDuration {
    #[default]
    Normal,
}

impl PopupDuration {
    pub const ALL: [PopupDuration; 1] = [PopupDuration::Normal];
    pub fn label(self) -> &'static str {
        match self {
            PopupDuration::Normal => "Normal (1x)",
        }
    }
    pub fn seconds(self) -> f32 {
        match self {
            PopupDuration::Normal => 6.0,
        }
    }
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChildWindowPlacement {
    #[default]
    CenterToParent,


    WindowManager,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogoutBehavior {
    #[default]
    PromptIfConnected,
    Immediately,
}



#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParkGrouping {
    #[default]
    Flat,
    Tag,
    HostnamePrefix,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParkSort {
    #[default]
    Manual,
    Recent,
    Name,
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParkDensity {
    Comfortable,
    #[default]
    Compact,
}



#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParkRowPreferences {
    pub favourite: bool,
    pub order: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerParkSettings {
    pub version: u32,
    pub grouping: ParkGrouping,
    pub sort: ParkSort,
    pub density: ParkDensity,

    pub width: u16,

    pub rows: BTreeMap<String, ParkRowPreferences>,

    pub next_order: u64,



    pub recent_profile_files: Vec<String>,


    pub profile_files: BTreeMap<String, String>,


    pub last_connected: BTreeMap<String, u64>,
}

impl Default for ServerParkSettings {
    fn default() -> Self {
        Self {
            version: 1,
            grouping: ParkGrouping::Flat,
            sort: ParkSort::Manual,
            density: ParkDensity::Compact,
            width: 140,
            rows: BTreeMap::new(),
            next_order: 0,
            recent_profile_files: Vec::new(),
            profile_files: BTreeMap::new(),
            last_connected: BTreeMap::new(),
        }
    }
}

impl ServerParkSettings {


    pub fn ensure_row(&mut self, profile_id: impl Into<String>) -> &mut ParkRowPreferences {
        let profile_id = profile_id.into();
        if !self.rows.contains_key(&profile_id) {
            self.next_order = self.next_order.max(
                self.rows
                    .values()
                    .map(|row| row.order)
                    .max()
                    .map_or(0, |last| last.saturating_add(1)),
            );
            let order = self.next_order;
            self.next_order = self.next_order.saturating_add(1);
            self.rows.insert(
                profile_id.clone(),
                ParkRowPreferences {
                    favourite: false,
                    order,
                },
            );
        }
        self.rows
            .get_mut(&profile_id)
            .expect("row inserted or already present")
    }


    pub fn retain_profiles(&mut self, profile_ids: &std::collections::BTreeSet<String>) {
        self.next_order = self.next_order.max(
            self.rows
                .values()
                .map(|row| row.order)
                .max()
                .map_or(0, |last| last.saturating_add(1)),
        );
        self.rows.retain(|id, _| profile_ids.contains(id));
    }



    pub fn remember_profile_file(&mut self, path: &str) -> bool {
        let path = path.trim();
        if path.is_empty() || self.recent_profile_files.first().map(String::as_str) == Some(path) {
            return false;
        }
        self.recent_profile_files.retain(|p| p != path);
        self.recent_profile_files.insert(0, path.to_string());
        self.recent_profile_files.truncate(50);
        true
    }

    pub fn forget_profile_file(&mut self, path: &str) -> bool {
        let before = self.recent_profile_files.len();
        self.recent_profile_files.retain(|p| p != path);
        self.recent_profile_files.len() != before
    }



    pub fn link_profile_file(&mut self, profile: &str, path: &str) {
        let path = path.trim();
        if profile.trim().is_empty() || path.is_empty() {
            return;
        }
        self.profile_files
            .insert(profile.trim().to_string(), path.to_string());
        self.remember_profile_file(path);
    }


    pub fn touch_connected(&mut self, profile: &str, timestamp: u64) {
        if profile.trim().is_empty() {
            return;
        }
        self.last_connected
            .insert(profile.trim().to_string(), timestamp);
    }
}


pub fn relative_time(timestamp: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let elapsed = now.saturating_sub(timestamp);
    if elapsed < 60 {
        "just now".into()
    } else if elapsed < 3600 {
        format!("{} min ago", elapsed / 60)
    } else if elapsed < 86_400 {
        format!("{} h ago", elapsed / 3600)
    } else {
        format!("{} d ago", elapsed / 86_400)
    }
}

impl LogoutBehavior {
    pub const ALL: [Self; 2] = [Self::PromptIfConnected, Self::Immediately];

    pub fn label(self) -> &'static str {
        match self {
            Self::PromptIfConnected => "Prompt if connection is active",
            Self::Immediately => "Log out immediately",
        }
    }
}

impl ChildWindowPlacement {
    pub const ALL: [ChildWindowPlacement; 2] = [
        ChildWindowPlacement::CenterToParent,
        ChildWindowPlacement::WindowManager,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ChildWindowPlacement::CenterToParent => "Center to parent",
            ChildWindowPlacement::WindowManager => "Let the window manager place them",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMethod { Icmp, Arp, #[default] Both }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPreset { Quick, #[default] Ports, Shares }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSort { #[default] Address, Name, Rtt, Mac, Vendor, Ports, Shares }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkColumn { Address, Name, Rtt, Mac, Vendor, Ports, Shares }

impl NetworkColumn {
    pub const ALL: [Self; 7] = [Self::Address, Self::Mac, Self::Rtt, Self::Name, Self::Vendor, Self::Ports, Self::Shares];
    pub fn label(self) -> &'static str {
        match self { Self::Address => "IP address", Self::Name => "Name", Self::Rtt => "RTT",
            Self::Mac => "MAC address", Self::Vendor => "Vendor", Self::Ports => "Open ports", Self::Shares => "Shares" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkColumnSettings {
    pub column: NetworkColumn,
    pub visible: bool,
    pub width: u16,
}

fn default_network_columns() -> Vec<NetworkColumnSettings> {
    NetworkColumn::ALL.into_iter().map(|column| NetworkColumnSettings { column, visible: true, width: 140 }).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkSettings {
    pub method: NetworkMethod,
    pub preset: NetworkPreset,
    pub max_in_flight: usize,
    pub timeout_ms: u64,
    pub attempts: u8,
    pub always_probe: bool,
    pub display_inactive: bool,
    pub resolve_names: bool,
    pub resolve_vendor: bool,
    pub resolve_mdns: bool,
    pub resolve_netbios: bool,
    pub allow_arp_outside_subnet: bool,
    pub ports: String,
    pub port_timeout_ms: u64,
    pub filter: String,
    pub hide_admin_shares: bool,
    pub only_shares: bool,
    pub scan_shares: bool,
    pub enumerate_folders: bool,
    pub enumerate_printers: bool,
    pub enumerate_other_shares: bool,
    pub sort: NetworkSort,
    pub descending: bool,
    pub columns: Vec<NetworkColumnSettings>,
}
impl Default for NetworkSettings {
    fn default() -> Self {
        Self { method: NetworkMethod::Both, preset: NetworkPreset::Ports, max_in_flight: 128,
            timeout_ms: 1000, attempts: 1, always_probe: false, display_inactive: false, resolve_names: true, resolve_vendor: true, resolve_mdns: false, resolve_netbios: false, allow_arp_outside_subnet: false,
            ports: "22,80,443,445,3389,5900,139,21,23,8080".into(), port_timeout_ms: 1000,
            filter: String::new(), hide_admin_shares: true, only_shares: false,
            scan_shares: false, enumerate_folders: true, enumerate_printers: false, enumerate_other_shares: false,
            sort: NetworkSort::Address, descending: false, columns: default_network_columns() }
    }
}
impl NetworkSettings {
    pub fn sanitize(&mut self) {
        self.max_in_flight = self.max_in_flight.clamp(1, 1024);
        self.timeout_ms = self.timeout_ms.clamp(10, 60_000);
        self.port_timeout_ms = self.port_timeout_ms.clamp(10, 60_000);
        self.attempts = self.attempts.clamp(1, 10);
        let mut seen = std::collections::HashSet::new();
        self.columns.retain(|entry| seen.insert(entry.column));
        for column in NetworkColumn::ALL {
            if !seen.contains(&column) {
                self.columns.push(NetworkColumnSettings { column, visible: true, width: 140 });
            }
        }
        for entry in &mut self.columns { entry.width = entry.width.clamp(40, 1200); }

        if !self.columns.iter().any(|entry| entry.visible && entry.column != NetworkColumn::Shares) {
            if let Some(entry) = self.columns.iter_mut().find(|entry| entry.column == NetworkColumn::Address) { entry.visible = true; }
        }

    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub snippets: Vec<Snippet>,
    pub diagnostics_logging: bool,
    pub theme: ThemeKind,
    pub ui_font_size: UiFontSize,

    pub font_size: f32,

    pub terminal_font_file: Option<String>,
    pub default_cols: u16,
    pub default_rows: u16,





    pub keep_running_on_close: bool,
    pub restore_sessions: bool,
    pub last_sessions: Vec<String>,
    pub last_session_panes: Vec<(String, u16)>,

    pub logout_behavior: LogoutBehavior,

    pub prevent_sleep: bool,
    pub popups: PopupSettings,
    pub child_windows: ChildWindowPlacement,

    pub mcp_http_addr: Option<String>,

    pub update_feed_url: String,

    pub proxy: ProxySettings,

    pub server_park: ServerParkSettings,
    pub network_scanner: NetworkSettings,
}



#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub use_proxy: bool,
    pub kind: ssh_transport::ProxyKind,
    pub server: String,
    pub port: u16,
    pub username: String,
    pub resolve_locally: bool,

    pub bypass: String,
    pub jump_host: String,
    pub jump_port: u16,
    pub jump_user: String,
}

impl Default for ProxySettings {
    fn default() -> Self {

        Self {
            use_proxy: false,
            kind: ssh_transport::ProxyKind::Socks4,
            server: String::new(),
            port: 1080,
            username: String::new(),
            resolve_locally: false,
            bypass: String::new(),
            jump_host: String::new(),
            jump_port: 22,
            jump_user: String::new(),
        }
    }
}

impl ProxySettings {

    pub fn validate(&self) -> Result<(), String> {
        if !self.jump_host.trim().is_empty() && (self.jump_port == 0 || self.jump_user.trim().is_empty()) {
            return Err("enter the jump host user and port".into());
        }
        if self.use_proxy {
            if self.server.trim().is_empty() {
                return audit::observe(
                    Err("enter the proxy server".into()),
                    "gui",
                    "validate",
                    file!(),
                    line!(),
                );
            }
            if self.port == 0 {
                return audit::observe(
                    Err("enter the proxy port".into()),
                    "gui",
                    "validate",
                    file!(),
                    line!(),
                );
            }
        }
        audit::observe(
            ssh_transport::proxy::validate_bypass(&self.bypass),
            "gui",
            "validate",
            file!(),
            line!(),
        )
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            snippets: Vec::new(),
            diagnostics_logging: false,
            theme: ThemeKind::Studio,
            ui_font_size: UiFontSize::Small,
            font_size: 13.0,
            terminal_font_file: None,
            default_cols: 80,
            default_rows: 24,

            keep_running_on_close: false,
            restore_sessions: true,
            last_sessions: Vec::new(),
            last_session_panes: Vec::new(),
            logout_behavior: LogoutBehavior::PromptIfConnected,
            prevent_sleep: false,
            popups: PopupSettings::default(),
            child_windows: ChildWindowPlacement::CenterToParent,
            mcp_http_addr: None,
            update_feed_url: option_env!("BROSSH_UPDATE_FEED_URL")
                .unwrap_or("")
                .to_string(),
            proxy: ProxySettings::default(),
            server_park: ServerParkSettings::default(),
            network_scanner: NetworkSettings::default(),
        }
    }
}

pub const FONT_SIZE_RANGE: std::ops::RangeInclusive<f32> = 8.0..=32.0;
pub const COLS_RANGE: std::ops::RangeInclusive<u16> = 20..=500;
pub const ROWS_RANGE: std::ops::RangeInclusive<u16> = 5..=200;

impl Settings {
    pub fn add_snippet(&mut self, snippet: Snippet) {
        self.snippets.push(snippet);
    }

    pub fn rename_snippet(&mut self, index: usize, name: String) {
        if let Some(snippet) = self.snippets.get_mut(index) { snippet.name = name; }
    }

    pub fn edit_snippet(&mut self, index: usize, command: String) {
        if let Some(snippet) = self.snippets.get_mut(index) { snippet.command = command; }
    }

    pub fn remove_snippet(&mut self, index: usize) {
        if index < self.snippets.len() { self.snippets.remove(index); }
    }


    pub fn sanitized(mut self) -> Self {
        self.font_size = if self.font_size.is_finite() {
            self.font_size
                .clamp(*FONT_SIZE_RANGE.start(), *FONT_SIZE_RANGE.end())
        } else {
            14.0
        };
        self.default_cols = self
            .default_cols
            .clamp(*COLS_RANGE.start(), *COLS_RANGE.end());
        self.default_rows = self
            .default_rows
            .clamp(*ROWS_RANGE.start(), *ROWS_RANGE.end());
        self.server_park.width = self.server_park.width.clamp(140, 520);
        if self
            .terminal_font_file
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            self.terminal_font_file = None;
        }
        self
    }


    pub fn load(path: &Path) -> Result<Self, String> {
        audit::observe(
            match audit::observe(std::fs::read(path), "gui", "load", file!(), line!()) {
                Ok(bytes) => audit::observe(
                    serde_json::from_slice::<Settings>(&bytes)
                        .map(Settings::sanitized)
                        .map_err(|e| format!("{}: {e}", path.display())),
                    "gui",
                    "load",
                    file!(),
                    line!(),
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
                Err(e) => audit::observe(
                    Err(format!("{}: {e}", path.display())),
                    "gui",
                    "load",
                    file!(),
                    line!(),
                ),
            },
            "gui",
            "load",
            file!(),
            line!(),
        )
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let err = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        if let Some(dir) = path.parent() {
            audit::observe(
                audit::observe(
                    std::fs::create_dir_all(dir).map_err(|e| err(&e)),
                    "gui",
                    "save",
                    file!(),
                    line!(),
                ),
                "gui",
                "save",
                file!(),
                line!(),
            )?;
        }
        let text = audit::observe(
            audit::observe(
                serde_json::to_vec_pretty(self).map_err(|e| err(&e)),
                "gui",
                "save",
                file!(),
                line!(),
            ),
            "gui",
            "save",
            file!(),
            line!(),
        )?;
        let tmp = path.with_extension("tmp");
        audit::observe(
            audit::observe(
                std::fs::write(&tmp, text).map_err(|e| err(&e)),
                "gui",
                "save",
                file!(),
                line!(),
            ),
            "gui",
            "save",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                std::fs::rename(&tmp, path).map_err(|e| err(&e)),
                "gui",
                "save",
                file!(),
                line!(),
            ),
            "gui",
            "save",
            file!(),
            line!(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippets_round_trip() {
        let mut settings = Settings::default();
        settings.add_snippet(Snippet { name: "old".into(), command: "pwd".into() });
        settings.add_snippet(Snippet { name: "remove".into(), command: "true".into() });
        settings.rename_snippet(0, "new".into());
        settings.edit_snippet(0, "ls\nwhoami".into());
        settings.remove_snippet(1);
        let restored: Settings = serde_json::from_str(&serde_json::to_string(&settings).unwrap()).unwrap();
        assert_eq!(restored.snippets, settings.snippets);
        assert_eq!(restored.snippets[0].name, "new");
        assert_eq!(restored.snippets[0].command, "ls\nwhoami");
        assert!(serde_json::from_str::<Settings>("{}").unwrap().snippets.is_empty());
    }

    #[test]
    fn session_restore_settings_round_trip_and_default() {
        let settings = Settings {
            last_sessions: vec!["one".into(), "two".into()],
            ..Default::default()
        };
        let json = serde_json::to_string(&settings).unwrap();
        let restored: Settings = serde_json::from_str(&json).unwrap();
        assert!(restored.restore_sessions);
        assert_eq!(restored.last_sessions, settings.last_sessions);
        let old: Settings = serde_json::from_str("{}").unwrap();
        assert!(old.restore_sessions);
        assert!(old.last_sessions.is_empty());
    }

    #[test]
    fn profile_file_registry_dedupes_newest_first_and_forgets() {
        let mut park = ServerParkSettings::default();
        assert!(!park.remember_profile_file("   "), "blank is ignored");
        assert!(park.remember_profile_file("/home/me/Desktop/prod.vssh"));
        assert!(!park.remember_profile_file("/home/me/Desktop/prod.vssh"), "dupe is a no-op");
        assert!(park.remember_profile_file("/run/media/me/usb/backup.vssh"));
        assert_eq!(
            park.recent_profile_files,
            vec![
                "/run/media/me/usb/backup.vssh".to_string(),
                "/home/me/Desktop/prod.vssh".to_string(),
            ]
        );

        assert!(park.remember_profile_file("/home/me/Desktop/prod.vssh"));
        assert_eq!(park.recent_profile_files[0], "/home/me/Desktop/prod.vssh");
        assert!(park.forget_profile_file("/home/me/Desktop/prod.vssh"));
        assert_eq!(park.recent_profile_files, vec!["/run/media/me/usb/backup.vssh".to_string()]);
        assert!(!park.forget_profile_file("/gone.vssh"), "missing path is a no-op");
    }

    #[test]
    fn link_profile_file_maps_profile_to_path_and_recent() {
        let mut park = ServerParkSettings::default();
        park.link_profile_file("prod", "/mnt/usb/prod.vssh");
        assert_eq!(
            park.profile_files.get("prod").map(String::as_str),
            Some("/mnt/usb/prod.vssh")
        );
        assert_eq!(
            park.recent_profile_files.first().map(String::as_str),
            Some("/mnt/usb/prod.vssh")
        );
        park.link_profile_file("prod", "/mnt/usb/prod2.vssh");
        assert_eq!(
            park.profile_files.get("prod").map(String::as_str),
            Some("/mnt/usb/prod2.vssh")
        );
        park.link_profile_file("", "/mnt/usb/ignored.vssh");
        assert!(!park.profile_files.values().any(|p| p == "/mnt/usb/ignored.vssh"));
    }

    #[test]
    fn touch_connected_records_and_relative_time_humanizes() {
        let mut park = ServerParkSettings::default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        park.touch_connected("prod", now - 300);
        assert_eq!(park.last_connected.get("prod"), Some(&(now - 300)));
        assert_eq!(relative_time(now), "just now");
        assert_eq!(relative_time(now - 300), "5 min ago");
        assert_eq!(relative_time(now - 7200), "2 h ago");
        assert_eq!(relative_time(now - 3 * 86_400), "3 d ago");
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cfg").join("gui.json");
        assert_eq!(
            Settings::load(&path).expect("missing is default"),
            Settings::default()
        );
        let s = Settings {
            theme: ThemeKind::BreezeLight,
            ui_font_size: UiFontSize::Large,
            font_size: 18.0,
            default_cols: 132,
            default_rows: 43,
            prevent_sleep: true,
            logout_behavior: LogoutBehavior::Immediately,
            ..Settings::default()
        };
        s.save(&path).expect("save");
        assert_eq!(Settings::load(&path).expect("load"), s);
    }

    #[test]
    fn server_park_arrangement_is_operator_local_and_appends_new_ids() {
        let mut park = ServerParkSettings {
            grouping: ParkGrouping::Tag,
            density: ParkDensity::Compact,
            rows: [(
                "stable-profile-a".into(),
                ParkRowPreferences {
                    favourite: true,
                    order: 7,
                },
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let imported = park.ensure_row("new-imported-profile-id");
        assert_eq!(
            *imported,
            ParkRowPreferences {
                favourite: false,
                order: 8,
            }
        );
        assert!(park.rows["stable-profile-a"].favourite);
        assert_eq!(park.rows["stable-profile-a"].order, 7);

        let surviving: std::collections::BTreeSet<String> =
            ["new-imported-profile-id".into()].into_iter().collect();
        park.retain_profiles(&surviving);
        assert!(!park.rows.contains_key("stable-profile-a"));
        assert!(park.rows.contains_key("new-imported-profile-id"));
    }

    #[test]
    fn server_park_width_is_clamped_and_persisted() {
        let settings = Settings {
            server_park: ServerParkSettings {
                width: 600,
                ..Default::default()
            },
            ..Default::default()
        }
        .sanitized();
        assert_eq!(settings.server_park.width, 520);

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("brossh-park-width-{}-{nonce}", std::process::id()));
        settings.save(&path).expect("save settings");
        assert_eq!(
            Settings::load(&path)
                .expect("load settings")
                .server_park
                .width,
            520
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn server_park_settings_round_trip_without_profile_tags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("gui.json");
        let mut settings = Settings::default();
        settings.server_park.grouping = ParkGrouping::HostnamePrefix;
        settings.server_park.density = ParkDensity::Compact;
        settings.server_park.rows.insert(
            "vault-profile-id".into(),
            ParkRowPreferences {
                favourite: true,
                order: 3,
            },
        );
        settings.save(&path).expect("save");
        let loaded = Settings::load(&path).expect("load");
        assert_eq!(loaded.server_park, settings.server_park);
        assert!(
            !std::fs::read_to_string(path)
                .expect("settings JSON")
                .contains("production"),
            "host tags stay in portable profile preferences"
        );
    }

    #[test]
    fn out_of_range_values_are_clamped_and_partial_files_fill_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("gui.json");
        std::fs::write(
            &path,
            r#"{"font_size": 300, "default_rows": 1, "terminal_font_file": " "}"#,
        )
        .expect("write");
        let s = Settings::load(&path).expect("load");
        assert_eq!(s.font_size, 32.0);
        assert_eq!(s.default_rows, 5);
        assert_eq!(s.default_cols, 80);
        assert_eq!(s.terminal_font_file, None);
        assert_eq!(s.theme, ThemeKind::Studio, "Studio is the default theme");
        assert_eq!(
            s.popups,
            PopupSettings::default(),
            "files from before D1 get the reference defaults"
        );
        assert!(!s.keep_running_on_close, "Always exit");
        assert_eq!(s.logout_behavior, LogoutBehavior::PromptIfConnected);
        assert_eq!(s.server_park, ServerParkSettings::default());
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("gui.json");
        std::fs::write(&path, "{nope").expect("write");
        assert!(Settings::load(&path).is_err());
    }
}

#[cfg(test)]
mod diagnostics_tests {
    #[test]
    fn logging_default_off_and_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui.json");
        let mut settings = super::Settings::load(&path).unwrap();
        assert!(!settings.diagnostics_logging);
        settings.diagnostics_logging = true;
        settings.save(&path).unwrap();
        assert!(super::Settings::load(&path).unwrap().diagnostics_logging);
    }
}

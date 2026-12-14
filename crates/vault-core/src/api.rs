
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct SecretBytes(pub Zeroizing<Vec<u8>>);
impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}
#[derive(Debug, Clone)]
pub struct SecretRecord {
    pub id: String,
    pub name: String,
    pub payload: SecretBytes,
    pub created_at: i64,
    pub updated_at: i64,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    None,
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardDirection {
    Local,
    Remote,
    Dynamic,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRule {
    pub direction: ForwardDirection,
    pub bind_address: String,
    pub bind_port: u16,
    pub target: Option<String>,

    #[serde(default)]
    pub comment: String,


    #[serde(default)]
    pub connect_interface: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalPreferences {
    pub terminal_type: String,
    pub columns: u16,
    pub rows: u16,
}
impl Default for TerminalPreferences {
    fn default() -> Self {
        Self {
            terminal_type: "xterm-256color".into(),
            columns: 80,
            rows: 24,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth_method: AuthMethod,
    pub secret_id: Option<String>,
    #[serde(default)]
    pub certificate: Option<String>,
    pub forwarding: Vec<ForwardRule>,
    pub terminal: TerminalPreferences,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRecord {
    pub id: String,
    pub revision: u64,
    pub profile: Profile,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAttemptOutcome {
    Connected,
    AuthenticationRejected,
    TransportFailed,
    HostKeyRejected,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProfileAttemptRecord {
    pub profile_id: String,
    pub attempted_at: u64,
    pub outcome: ProfileAttemptOutcome,
}




#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProfilePreferences {
    pub version: u32,
    pub notes: String,


    pub park: ProfileParkPreferences,
    pub login: LoginPreferences,
    pub options: OptionsPreferences,
    pub terminal: TerminalTabPreferences,
    pub services: ServicesPreferences,
    pub sftp: SftpPreferences,
    pub ssh: SshPreferences,
    pub rdp: RdpPreferences,
    pub vnc: VncPreferences,
    pub mosh: MoshPreferences,
    #[serde(default)]
    pub telnet: TelnetPreferences,
    #[serde(default)]
    pub serial: SerialPreferences,
    #[serde(default)]
    pub smb: SmbPreferences,
    #[serde(default)]
    pub remote_unlock: RemoteUnlockPreferences,
    #[serde(default)]
    pub wake_on_lan: WakeOnLanPreferences,
    pub port_knock: PortKnockPreferences,

    #[doc(hidden)]
    #[serde(
        default,
        skip_serializing,
        rename = "mcp",
        deserialize_with = "discard_retired_mcp"
    )]
    #[schemars(skip)]
    pub retired_mcp: (),


    pub proxy: Option<ProfileProxySettings>,
}
impl Default for ProfilePreferences {
    fn default() -> Self {
        Self {
            version: 2,
            notes: String::new(),
            park: Default::default(),
            login: Default::default(),
            options: Default::default(),
            terminal: Default::default(),
            services: Default::default(),
            sftp: Default::default(),
            ssh: Default::default(),
            rdp: Default::default(),
            vnc: Default::default(),
            mosh: Default::default(),
            telnet: Default::default(),
            serial: Default::default(),
            smb: Default::default(),
            remote_unlock: Default::default(),
            wake_on_lan: Default::default(),
            port_knock: Default::default(),
            retired_mcp: (),
            proxy: None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PortKnockPreferences {
    pub enabled: bool,
    pub ports: String,
    pub wait_ms: u32,
}

impl Default for PortKnockPreferences {
    fn default() -> Self {
        Self {
            enabled: false,
            ports: String::new(),
            wait_ms: 250,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileParkPreferences {

    pub tag: Option<String>,

    pub connect_on_startup: bool,
}




#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileProxySettings {
    pub enabled: bool,
    pub kind: ProfileProxyKind,
    pub server: String,
    pub port: u16,
    pub username: String,
    pub resolve_locally: bool,
    pub bypass: String,
    pub jump_host: String,
    pub jump_port: u16,
    pub jump_user: String,
}

impl Default for ProfileProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: ProfileProxyKind::Socks4,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileProxyKind {
    Socks4,
    Socks5,
    HttpConnect,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObfuscationKind {
    #[default]
    None,
    Legacy,
    Obfs4,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LoginPreferences {
    pub obfuscation_enabled: bool,
    pub obfuscation_keyword: String,
    pub obfuscation_kind: ObfuscationKind,

    #[schemars(skip)]
    pub totp_secret: String,

    pub kbdi_fallback: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OptionsPreferences {
    pub reconnect: bool,
    pub reconnect_timeout_secs: u16,
    pub trusted_lsp_only: bool,
    pub ipv6: bool,
    pub connect_interface: String,
    pub open_terminal_on_login: bool,
    pub open_sftp_on_login: bool,
    pub open_rdp_on_login: bool,
    pub local_command: String,
    pub reexecute_local_command: bool,
    pub terminate_on_disconnect: bool,
    pub show_banner: bool,
    pub logout_when_idle: bool,
}
impl Default for OptionsPreferences {
    fn default() -> Self {
        Self {
            reconnect: false,
            reconnect_timeout_secs: 2,
            trusted_lsp_only: true,
            ipv6: false,
            connect_interface: String::new(),
            open_terminal_on_login: false,
            open_sftp_on_login: false,
            open_rdp_on_login: false,
            local_command: String::new(),
            reexecute_local_command: false,
            terminate_on_disconnect: false,
            show_banner: true,
            logout_when_idle: false,
        }
    }
}


#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CursorShape {
    #[default]
    Block,
    Beam,
    Underline,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TerminalTabPreferences {
    pub paste_confirm_multiline: bool,
    pub paste_strip_invisible: bool,
    pub osc52_clipboard: bool,
    pub bvterm: bool,
    pub alt_backspace: bool,
    pub beep: bool,
    pub copy_on_select: bool,
    pub clickable_links: bool,
    pub alt_fn: bool,
    pub application_cursor: bool,
    pub alt_shift_fn: bool,


    pub color_scheme: String,

    pub palette: String,



    pub opacity: u8,
    pub codepage: String,
    pub close_on_exit_code: Option<i32>,
    pub recording: bool,
    pub window_title: bool,
    pub execute_remote_command: bool,
    pub remote_command: String,
    pub x11_forwarding: bool,
    pub x11_display: String,
    pub x11_cookie_configured: bool,
    pub agent_forwarding: bool,
    pub cursor: CursorShape,
    pub cursor_blink: bool,



    pub scrollback_lines: usize,

    pub font_family: Option<String>,


    pub font_size: Option<f32>,
}
impl TerminalTabPreferences {


    pub const SCROLLBACK_RANGE: std::ops::RangeInclusive<usize> = 1_000..=100_000;
    pub const SCROLLBACK_DEFAULT: usize = 10_000;
    pub const FONT_SIZE_RANGE: std::ops::RangeInclusive<f32> = 6.0..=32.0;




    pub fn clamp(&mut self) -> bool {
        let before = (
            self.scrollback_lines,
            self.font_size,
            self.font_family.clone(),
            self.opacity,
        );
        self.scrollback_lines = self.scrollback_lines.clamp(
            *Self::SCROLLBACK_RANGE.start(),
            *Self::SCROLLBACK_RANGE.end(),
        );
        self.opacity = self.opacity.min(100);
        self.font_size = self
            .font_size
            .filter(|s| s.is_finite())
            .map(|s| s.clamp(*Self::FONT_SIZE_RANGE.start(), *Self::FONT_SIZE_RANGE.end()));
        if let Some(family) = &self.font_family {
            let trimmed = family.trim();
            self.font_family = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }

        before.0 != self.scrollback_lines
            || before.1.map(f32::to_bits) != self.font_size.map(f32::to_bits)
            || before.2 != self.font_family
            || before.3 != self.opacity
    }
}
impl Default for TerminalTabPreferences {
    fn default() -> Self {
        Self {
            paste_confirm_multiline: true,
            paste_strip_invisible: true,
            osc52_clipboard: false,
            bvterm: false,
            alt_backspace: false,
            beep: true,
            copy_on_select: true,
            clickable_links: true,
            alt_fn: false,
            application_cursor: false,
            alt_shift_fn: false,
            color_scheme: "07".into(),
            palette: String::new(),
            opacity: 100,
            codepage: "UTF-8".into(),
            close_on_exit_code: Some(0),
            recording: false,
            window_title: true,
            execute_remote_command: false,
            remote_command: String::new(),
            x11_forwarding: false,
            x11_display: "127.0.0.1:0.0".into(),
            x11_cookie_configured: false,
            agent_forwarding: false,
            cursor: CursorShape::Block,
            cursor_blink: false,
            scrollback_lines: Self::SCROLLBACK_DEFAULT,
            font_family: None,
            font_size: None,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServicesPreferences {
    pub inbound_forwarding: bool,
    pub listen_interface: String,
    pub listen_port: u16,
    pub bind_ipv4: String,
    pub bind_ipv6: String,
    pub public_ipv4: bool,
    pub public_ipv6: bool,
    pub ftp_bridge: bool,
    pub ftp_listen_interface: String,
    pub ftp_port: u16,
    pub pasv_min: u16,
    pub pasv_max: u16,
    pub ftp_port_interface: String,
    pub sftp_newline: String,
    pub sftp_start_directory: String,
}
impl Default for ServicesPreferences {
    fn default() -> Self {
        Self {
            inbound_forwarding: false,
            listen_interface: "127.0.0.1".into(),
            listen_port: 1080,
            bind_ipv4: "0.0.0.0".into(),
            bind_ipv6: "::".into(),
            public_ipv4: false,
            public_ipv6: false,
            ftp_bridge: false,
            ftp_listen_interface: "127.0.0.1".into(),
            ftp_port: 21,
            pasv_min: 0,
            pasv_max: 0,
            ftp_port_interface: String::new(),
            sftp_newline: "Automatic".into(),
            sftp_start_directory: String::new(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SftpPreferences {

    pub mountpoint: String,

    pub read_only: bool,


    pub sshfs_options: Vec<String>,
    pub drive_mapping: bool,
    pub assign_drive: bool,
    pub drive: String,
    pub unc_path: String,
    pub current_user_only: bool,
    pub multithreaded: bool,
    pub subsystem: String,
    pub pipeline_kb: u16,
    pub protocol_version: String,

    pub local_directory: String,


    pub file_column_widths: [u16; 8],
}
impl Default for SftpPreferences {
    fn default() -> Self {
        Self {
            mountpoint: String::new(),
            read_only: false,
            sshfs_options: Vec::new(),
            drive_mapping: false,
            assign_drive: true,
            drive: "Auto".into(),
            unc_path: r"\\sftp-share\SFTP_%PID%".into(),
            current_user_only: true,
            multithreaded: false,
            subsystem: String::new(),
            pipeline_kb: 512,
            protocol_version: "3-6".into(),
            local_directory: String::new(),
            file_column_widths: [0, 80, 100, 120, 0, 80, 100, 120],
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SshPreferences {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub compression: Vec<String>,
    pub prefer_zlib: bool,
    pub rekey: bool,
    pub ext_info: String,
    pub strict_kex: bool,
    pub global_requests: String,
    pub dh_gex_min_bits: u16,

    pub keep_alive_seconds: Option<u32>,

    pub connect_timeout_seconds: Option<u32>,
}
impl Default for SshPreferences {
    fn default() -> Self {
        Self {
            kex: vec![],
            host_keys: vec![],
            ciphers: vec![],
            macs: vec![],
            compression: vec![],
            prefer_zlib: false,
            rekey: true,
            ext_info: "Default".into(),
            strict_kex: false,
            global_requests: "Auto detect".into(),
            dh_gex_min_bits: 3072,
            keep_alive_seconds: None,
            connect_timeout_seconds: None,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RdpPreferences {
    pub computer: String,
    pub profile_path: String,
    pub use_profile_auth: bool,
    pub domain: String,
    pub username: String,
    pub remember_login: bool,
    pub command_parameters: String,
    pub width: Option<u16>,
    pub height: Option<u16>,
    #[serde(default)]
    pub console: bool,
    #[serde(default)]
    pub full_screen: bool,
    #[serde(default)]
    pub span: bool,
    pub share_clipboard: bool,
    pub share_printers: bool,
    pub share_smart_cards: bool,
    pub smart_sizing: bool,
    pub custom_settings: String,
}
impl Default for RdpPreferences {
    fn default() -> Self {
        Self {
            computer: "127.0.0.1".into(),
            profile_path: String::new(),
            use_profile_auth: true,
            domain: String::new(),
            username: String::new(),
            remember_login: false,
            command_parameters: String::new(),
            width: None,
            height: None,
            console: false,
            full_screen: false,
            span: false,
            share_clipboard: true,
            share_printers: false,
            share_smart_cards: false,
            smart_sizing: true,
            custom_settings: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct VncPreferences {
    pub computer: String,
    pub use_profile_auth: bool,
    pub username: String,
    pub remember_login: bool,
    pub width: Option<u16>,
    pub height: Option<u16>,
}
impl Default for VncPreferences {
    fn default() -> Self {
        Self {
            computer: "127.0.0.1:5900".into(),
            use_profile_auth: false,
            username: String::new(),
            remember_login: false,
            width: None,
            height: None,
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MoshPreferences {
    pub server_command: String,
    pub ip: String,
    pub udp_port: Option<String>,
}
impl Default for MoshPreferences {
    fn default() -> Self {
        Self {
            server_command: "mosh-server".into(),
            ip: String::new(),
            udp_port: None,
        }
    }
}


#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TelnetPreferences {
    pub computer: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SerialPreferences {
    pub path: String,
    pub config: String,
}
impl Default for SerialPreferences {
    fn default() -> Self {
        Self {
            path: String::new(),
            config: "9600".into(),
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SmbPreferences {
    pub computer: String,
    pub share: String,
    pub use_profile_auth: bool,
    pub username: String,
    pub workgroup: String,
    pub remember_login: bool,
}
impl Default for SmbPreferences {
    fn default() -> Self {
        Self {
            computer: String::new(),
            share: String::new(),
            use_profile_auth: true,
            username: String::new(),
            workgroup: "WORKGROUP".into(),
            remember_login: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RemoteUnlockPreferences {


    pub enabled: bool,


    pub port: u16,

    pub user: String,


    pub identity_file: String,



    pub unlock_command: String,

    #[schemars(skip)]
    pub luks_passphrase: String,



    pub unlock_before_connect: bool,


    pub wait_for_boot_seconds: u32,
}
impl Default for RemoteUnlockPreferences {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 2222,
            user: "root".into(),
            identity_file: String::new(),
            unlock_command: "cryptroot-unlock".into(),
            luks_passphrase: String::new(),
            unlock_before_connect: false,
            wait_for_boot_seconds: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct WakeOnLanPreferences {

    pub enabled: bool,

    pub mac: String,

    pub broadcast: String,

    pub wait_seconds: u32,
}
impl Default for WakeOnLanPreferences {
    fn default() -> Self {
        Self {
            enabled: false,
            mac: String::new(),
            broadcast: String::new(),
            wait_seconds: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileBundle {
    pub format_version: u32,
    pub profiles: Vec<Profile>,

    #[serde(default)]
    pub preferences: std::collections::BTreeMap<String, ProfilePreferences>,
}


pub enum ProfileCredentialChange<'a> {
    Keep,
    Set {
        id: &'a str,
        name: &'a str,
        payload: &'a [u8],
        delete_old: Option<&'a str>,
    },
    Move {
        from: &'a str,
        to: &'a str,
        name: &'a str,
    },
    Delete {
        id: &'a str,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DeviceState {
    pub window_geometry: Option<(i32, i32, u32, u32)>,
    pub recent_hosts: Vec<String>,
    pub known_hosts: std::collections::BTreeMap<String, String>,
}
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database operation failed")]
    Database(#[from] rusqlite::Error),
    #[error("invalid metadata or record")]
    InvalidData,
    #[error("authentication failed")]
    Authentication,
    #[error("unsupported schema version {0}")]
    SchemaVersion(u32),
    #[error("record not found")]
    NotFound,
    #[error("profile revision conflict")]
    Conflict,
    #[error("serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("file operation failed")]
    Io(#[from] std::io::Error),
}
pub type Result<T> = std::result::Result<T, Error>;



pub struct Vault {
    pub(crate) connection: rusqlite::Connection,
    pub(crate) key: Zeroizing<[u8; 32]>,
}
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vault([REDACTED])")
    }
}


fn discard_retired_mcp<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<(), D::Error> {
    let _ = audit::observe(
        <serde::de::IgnoredAny as serde::Deserialize>::deserialize(deserializer),
        "vault",
        "discard_retired_mcp",
        file!(),
        line!(),
    )?;
    Ok(())
}

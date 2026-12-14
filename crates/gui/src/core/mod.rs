mod connection;
mod agent;
pub(crate) mod approvals;
pub(crate) mod command_risk;
mod agent_approvals;
mod events;
mod forward;
mod session;
mod transfers;

pub use events::{NotificationLevel, UiEvent, WindowKind};
pub use forward::{ForwardState, LiveForward};
pub use session::{LiveSession, MoshSession, NativeRdpParams, NativeVncParams, RemoteDesktop, SessionHold, TelnetSession};
use transfers::transfer_info;









use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use crate::profile_ui::ProfileFileReport;
use ssh_transport::forward::{start_local, start_rule, validate_rule, validate_rules};
use ssh_transport::{
    Answer, AnswerError, Challenge, ChallengeKind, Challenges, ConnectOptions, ForwardHandle,
    ForwardStatus, HostKeyPolicy, HostKeyPrompt, HostPort, KnownHosts, Progress, SshSession,
    TransportError, ValidRule,
};
use tokio_util::sync::CancellationToken;
use vault_core::{AuthMethod, PortableKey, PortableProfile, Profile, ProfileFile, Vault};

use crate::key_index::{KeyEntry, KeyIndex};
use crate::paths::Paths;
use crate::transfers::TransferQueue;
use brossh_control::api::{self as api, ApiType};
use brossh_control::events::{EventStream, Lifecycle, LifecycleKind};
use brossh_control::{
    Command, ControlTarget, KeyAlgorithm, PrivateKeyFormat, PublicKeyFormat, Reply,
    SftpHashAlgorithm, SftpLinkLocation,
};
use ssh_transport::known_hosts::{
    KnownHostEntry, KnownHostId, KnownHostsOperation, KnownHostsOutput,
};


#[derive(Debug, Default)]
pub struct Transcript {
    text: String,
    truncated: bool,
}

pub const TRANSCRIPT_LIMIT: usize = 256 * 1024;
const FTP_PASSWORD_PREFIX: &str = "ftp-password:";

impl Transcript {

    pub fn push(&mut self, bytes: &[u8]) {
        self.text
            .push_str(&strip_ansi(&String::from_utf8_lossy(bytes)));
        if self.text.len() > TRANSCRIPT_LIMIT {
            let mut cut = self.text.len() - TRANSCRIPT_LIMIT;
            while !self.text.is_char_boundary(cut) {
                cut += 1;
            }
            self.text.drain(..cut);
            self.truncated = true;
        }
    }
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}



pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                Some('[') => {
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            },
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

static NEXT_DESKTOP: AtomicU64 = AtomicU64::new(1);
static NEXT_TUNNEL: AtomicU64 = AtomicU64::new(1);

fn next_tunnel_id(session_id: u64) -> String {
    format!(
        "tunnel-{session_id}-{}",
        NEXT_TUNNEL.fetch_add(1, Ordering::Relaxed)
    )
}



#[derive(Default, Clone)]
struct SessionSlot(Arc<Mutex<std::sync::Weak<Core>>>);

impl SessionSlot {
    fn set(&self, core: std::sync::Weak<Core>) {
        *lock(&self.0) = core;
    }
    fn lookup(&self) -> crate::transfers::SessionLookup {
        let slot = self.0.clone();
        Arc::new(move |id| {
            let core = audit::observe(lock(&slot).upgrade(), "gui", "lookup", file!(), line!())?;
            core.session(id)
                .filter(|s| !s.session.is_closed())
                .map(|s| s.session.clone())
        })
    }
}

fn vault_error(e: vault_core::Error) -> String {
    match e {
        vault_core::Error::Conflict => {
            "the profile was changed elsewhere since it was read; reload it and try again".into()
        }
        vault_core::Error::NotFound => "no such profile".into(),
        other => other.to_string(),
    }
}


fn answering_client() -> Option<String> {
    brossh_control::events::request_identity()
        .and_then(|r| r.client)
        .map(|c| c.application)
}


struct AttemptGuard<'a> {
    core: &'a Core,
    attempt: u64,
}

impl Drop for AttemptGuard<'_> {
    fn drop(&mut self) {
        lock(&self.core.attempts).retain(|(_, a, _)| *a != self.attempt);
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| {
        log::warn!("recovering poisoned core mutex");
        poisoned.into_inner()
    })
}


pub fn password_secret_id(profile: &str) -> String {
    format!("password:{profile}")
}





pub fn sudo_password_secret_id(profile: &str) -> String {
    format!("sudo-password:{profile}")
}


pub fn validate_profile(p: &Profile) -> Result<(), String> {
    if p.name.trim().is_empty() {
        return audit::observe(
            Err("the profile needs a name".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    if p.name.chars().any(|c| c.is_control()) {
        return audit::observe(
            Err("the profile name contains control characters".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    if p.host.trim().is_empty()
        || p.host.contains(char::is_whitespace)
        || !vault_core::valid_profile_host(&p.host)
    {
        return audit::observe(
            Err("the host must be a host name or address".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    if p.port == 0 {
        return audit::observe(
            Err("the port must be 1-65535".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    if p.user.trim().is_empty() {
        return audit::observe(
            Err("the profile needs a user name".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    if p.auth_method == vault_core::AuthMethod::PublicKey && p.secret_id.is_none() {
        return audit::observe(
            Err("public-key authentication needs a key from the keyring".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    if p.terminal.columns == 0 || p.terminal.rows == 0 {
        return audit::observe(
            Err("terminal size must be at least 1x1".into()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        );
    }
    audit::observe(
        audit::observe(
            validate_rules(&p.forwarding).map_err(|e| e.to_string()),
            "profile",
            "validate_profile",
            file!(),
            line!(),
        ),
        "profile",
        "validate_profile",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "profile", "validate_profile", file!(), line!())
}



pub fn rdp_command(client: &str, port: u16, user: &str) -> Vec<String> {
    match client {
        "remmina" => vec!["-c".into(), format!("rdp://{user}@127.0.0.1:{port}")],
        _ => vec![format!("/v:127.0.0.1:{port}"), format!("/u:{user}")],
    }
}

fn rdp_command_for_preferences(
    client: &str,
    port: u16,
    preferences: &vault_core::RdpPreferences,
    fallback_user: &str,
) -> Vec<String> {
    let user = if preferences.use_profile_auth || preferences.username.is_empty() {
        fallback_user
    } else {
        &preferences.username
    };
    let mut args = rdp_command(client, port, user);
    if client == "remmina" {
        return args;
    }


    let rdp_file = preferences.profile_path.trim();
    if !rdp_file.is_empty() {
        args.insert(0, rdp_file.to_string());
    }
    if !preferences.domain.is_empty() {
        args.push(format!("/d:{}", preferences.domain));
    }
    if let Some(width) = preferences.width {
        args.push(format!("/w:{width}"));
    }
    if let Some(height) = preferences.height {
        args.push(format!("/h:{height}"));
    }
    args.push(if preferences.share_clipboard {
        "/clipboard".into()
    } else {


        "-clipboard".into()
    });
    if preferences.share_printers {
        args.push("/printer".into());
    }
    if preferences.share_smart_cards {
        args.push("/smartcard".into());
    }
    if preferences.smart_sizing {
        args.push("/smart-sizing".into());
    }
    let flags = [
        (preferences.console, "/admin"),
        (preferences.full_screen, "/f"),
        (preferences.span, "/span"),
    ];
    args.extend(
        flags
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, f)| f.to_string()),
    );

    args.extend(
        preferences
            .command_parameters
            .split_whitespace()
            .map(str::to_string),
    );
    args
}




pub fn custom_rdp_lines(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ':');
        let (name, kind, value) = (parts.next().unwrap_or(""), parts.next(), parts.next());
        let ok = !name.trim().is_empty()
            && match (kind, value) {
                (Some("s"), Some(_)) => true,
                (Some("i"), Some(v)) => v.trim().parse::<i64>().is_ok(),
                (Some("b"), Some(v)) => {
                    v.trim().len() % 2 == 0 && v.trim().chars().all(|c| c.is_ascii_hexdigit())
                }
                _ => false,
            };
        if !ok {
            return audit::observe(
                Err(format!(
                    "Custom RDP settings line {}: expected name:s|i|b:value, got '{line}'",
                    n + 1
                )),
                "gui",
                "custom_rdp_lines",
                file!(),
                line!(),
            );
        }
        out.push(line.to_string());
    }
    audit::observe(Ok(out), "gui", "custom_rdp_lines", file!(), line!())
}



pub fn rdp_password_secret_id(record_id: &str) -> String {
    format!("rdp-password:{record_id}")
}

pub fn vnc_password_secret_id(record_id: &str) -> String {
    format!("vnc-password:{record_id}")
}

pub fn smb_password_secret_id(record_id: &str) -> String {
    format!("smb-password:{record_id}")
}

pub(crate) async fn resolve_ipv4(computer: &str) -> Result<std::net::Ipv4Addr, String> {
    if computer.is_empty() {
        return Err("SMB needs a profile host or an SMB computer".into());
    }
    if let Ok(ip) = computer.parse::<std::net::Ipv4Addr>() {
        return Ok(ip);
    }
    tokio::net::lookup_host((computer, 445))
        .await
        .map_err(|e| format!("cannot resolve {computer}: {e}"))?
        .find_map(|addr| match addr.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("{computer} has no IPv4 address; SMB needs IPv4"))
}

pub(crate) fn parse_telnet_endpoint(computer: &str, profile_host: &str) -> Result<(String, u16), String> {
    let computer = computer.trim();
    if computer.is_empty() {
        let host = profile_host.trim();
        return if host.is_empty() {
            Err("Telnet needs a profile host or a Telnet computer".into())
        } else {
            Ok((host.to_owned(), 23))
        };
    }
    if computer.contains(char::is_whitespace) {
        return Err("Telnet computer must be a host or host:port".into());
    }
    let parse_port = |port: &str| {
        port.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| "invalid Telnet port".to_string())
    };
    if let Some(rest) = computer.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("invalid bracketed Telnet host")?;
        let port = match suffix.strip_prefix(':') {
            Some(port) => parse_port(port)?,
            None if suffix.is_empty() => 23,
            None => return Err("invalid Telnet port".into()),
        };
        return Ok((host.to_owned(), port));
    }
    match computer.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') && !host.is_empty() => Ok((host.to_owned(), parse_port(port)?)),
        Some(_) if computer.parse::<std::net::Ipv6Addr>().is_ok() => Ok((computer.to_owned(), 23)),
        Some(_) => Err("Telnet computer must be a host or host:port".into()),
        None => Ok((computer.to_owned(), 23)),
    }
}

fn parse_rdp_endpoint(computer: &str) -> Result<HostPort, String> {
    let computer = computer.trim();
    if computer.is_empty() || computer.contains(char::is_whitespace) {
        return audit::observe(
            Err("RDP computer must be a host or host:port".into()),
            "gui",
            "parse_rdp_endpoint",
            file!(),
            line!(),
        );
    }
    if computer.starts_with('[') {
        let close = audit::observe(
            computer
                .find(']')
                .ok_or_else(|| "invalid bracketed RDP host".to_string()),
            "gui",
            "parse_rdp_endpoint",
            file!(),
            line!(),
        )?;
        let ip = audit::observe(
            audit::observe(
                computer[1..close]
                    .parse::<std::net::Ipv6Addr>()
                    .map_err(|_| "invalid bracketed RDP host".to_string()),
                "gui",
                "parse_rdp_endpoint",
                file!(),
                line!(),
            ),
            "gui",
            "parse_rdp_endpoint",
            file!(),
            line!(),
        )?;
        let suffix = &computer[close + 1..];
        let port = if suffix.is_empty() {
            3389
        } else {
            audit::observe(
                audit::observe(
                    suffix
                        .strip_prefix(':')
                        .ok_or_else(|| "invalid RDP port".to_string()),
                    "gui",
                    "parse_rdp_endpoint",
                    file!(),
                    line!(),
                )?
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| "invalid RDP port".to_string()),
                "gui",
                "parse_rdp_endpoint",
                file!(),
                line!(),
            )?
        };
        return Ok(HostPort {
            host: ip.to_string(),
            port,
        });
    }
    if computer.matches(':').count() > 1 {
        let ip = audit::observe(
            audit::observe(
                computer.parse::<std::net::Ipv6Addr>().map_err(|_| {
                    "invalid RDP host; bracket IPv6 when specifying a port".to_string()
                }),
                "gui",
                "parse_rdp_endpoint",
                file!(),
                line!(),
            ),
            "gui",
            "parse_rdp_endpoint",
            file!(),
            line!(),
        )?;
        return Ok(HostPort {
            host: ip.to_string(),
            port: 3389,
        });
    }
    if let Some((host, port)) = computer.rsplit_once(':') {
        if host.is_empty() {
            return audit::observe(
                Err("RDP host cannot be empty".into()),
                "gui",
                "parse_rdp_endpoint",
                file!(),
                line!(),
            );
        }
        let port = audit::observe(
            port.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| "invalid RDP port".to_string()),
            "gui",
            "parse_rdp_endpoint",
            file!(),
            line!(),
        )?;
        return Ok(HostPort {
            host: host.to_string(),
            port,
        });
    }
    audit::observe(
        Ok(HostPort {
            host: computer.to_string(),
            port: 3389,
        }),
        "gui",
        "parse_rdp_endpoint",
        file!(),
        line!(),
    )
}

fn parse_vnc_endpoint(computer: &str) -> Result<HostPort, String> {
    let computer = computer.trim();
    if computer.is_empty() || computer.contains(char::is_whitespace) {
        return Err("VNC computer must be a host or host:port".into());
    }
    if computer.starts_with('[') {
        let close = computer
            .find(']')
            .ok_or_else(|| "invalid bracketed VNC host".to_string())?;
        let ip: std::net::Ipv6Addr = computer[1..close]
            .parse()
            .map_err(|_| "invalid bracketed VNC host".to_string())?;
        let suffix = &computer[close + 1..];
        let port = if suffix.is_empty() {
            5900
        } else {
            suffix
                .strip_prefix(':')
                .ok_or_else(|| "invalid VNC port".to_string())?
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| "invalid VNC port".to_string())?
        };
        return Ok(HostPort {
            host: ip.to_string(),
            port,
        });
    }
    if computer.matches(':').count() > 1 {
        let ip = computer
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid VNC host; bracket IPv6 when specifying a port".to_string())?;
        return Ok(HostPort {
            host: ip.to_string(),
            port: 5900,
        });
    }
    if let Some((host, port)) = computer.rsplit_once(':') {
        if host.is_empty() {
            return Err("VNC host cannot be empty".into());
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| "invalid VNC port".to_string())?;
        return Ok(HostPort {
            host: host.to_string(),
            port,
        });
    }
    Ok(HostPort {
        host: computer.to_string(),
        port: 5900,
    })
}

pub const RDP_CLIENTS: [&str; 4] = ["xfreerdp3", "xfreerdp", "wlfreerdp", "remmina"];
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = audit::observe(
        std::env::var_os("PATH"),
        "gui",
        "find_in_path",
        file!(),
        line!(),
    )?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn spawn_local_command(command: &str) -> std::io::Result<Option<tokio::process::Child>> {
    if command.trim().is_empty() {
        return Ok(None);
    }
    let mut child = tokio::process::Command::new("/bin/sh");
    child
        .arg("-c")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(child.as_std_mut(), 0);
    audit::observe(
        child.spawn().map(Some),
        "gui",
        "spawn_local_command",
        file!(),
        line!(),
    )
}

pub struct Core {
    agent_control: Mutex<agent::AgentControl>,
    agent_approvals: Mutex<approvals::ApprovalQueue>,
    pub(crate) mcp: crate::mcp::ListenerControl,
    lifecycle: Arc<Lifecycle>,
    self_ref: Arc<Mutex<std::sync::Weak<Core>>>,
    pub paths: Paths,
    rt: tokio::runtime::Handle,
    vault: Mutex<Option<Vault>>,
    vault_unlock_throttle: Mutex<VaultUnlockThrottle>,
    vault_unlock_epoch: AtomicU64,
    known_hosts: Arc<Mutex<KnownHosts>>,

    proxy: Mutex<crate::settings::ProxySettings>,


    settings: Mutex<crate::settings::Settings>,
    settings_error: Option<String>,
    sessions: Mutex<Vec<Arc<LiveSession>>>,
    mosh_sessions: Mutex<Vec<Arc<MoshSession>>>,


    #[cfg(target_os = "linux")]
    sleep_inhibitors: Mutex<HashMap<u64, zbus::zvariant::OwnedFd>>,

    terminals: Mutex<Vec<crate::terminal::TerminalHandle>>,
    keys: Mutex<KeyIndex>,


    key_passphrases: Mutex<HashMap<String, zeroize::Zeroizing<String>>>,
    ui: std::sync::mpsc::Sender<UiEvent>,
    ctx: Mutex<Option<egui::Context>>,
    next_id: AtomicU64,


    challenges: Arc<Challenges>,



    interactive: AtomicBool,
    /// Tests log in to throwaway local servers; trust their keys on first use
    /// unless a test checks the strict default.
    #[cfg(test)]
    pub(crate) test_trust_unknown_hosts: AtomicBool,

    attempts: Mutex<Vec<(String, u64, CancellationToken)>>,

    transfers: Arc<TransferQueue>,

    ftp_bridges: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,

    local_commands: Mutex<HashMap<u64, tokio::process::Child>>,

    command_history: Arc<Mutex<CommandHistories>>,
}





#[derive(Default)]
struct VaultUnlockThrottle {
    failures: u8,
    locked_until: Option<Instant>,
}

const VAULT_UNLOCK_MAX_FAILURES: u8 = 5;
const VAULT_UNLOCK_LOCKOUT: Duration = Duration::from_secs(30);
const VAULT_UNLOCK_TTL: Duration = Duration::from_secs(30 * 60);




pub const HISTORY_ENTRIES: usize = 500;

pub const HISTORY_BYTES: usize = 2 * 1024 * 1024;





#[derive(Default)]
struct CommandHistories {

    epoch: u64,
    profiles: HashMap<String, VecDeque<String>>,

    deleted: HashSet<String>,
}

impl CommandHistories {
    fn record(&mut self, profile_id: &str, draft: &str) {
        if self.deleted.contains(profile_id) {
            return;
        }
        let list = self.profiles.entry(profile_id.to_string()).or_default();
        list.retain(|d| d != draft);
        list.push_front(draft.to_string());
        let mut bytes: usize = list.iter().map(String::len).sum();
        while list.len() > HISTORY_ENTRIES || bytes > HISTORY_BYTES {
            match list.pop_back() {
                Some(old) => bytes -= old.len(),
                None => break,
            }
        }
    }

    fn clear(&mut self) {
        self.epoch += 1;
        self.profiles.clear();
        self.deleted.clear();
    }

    fn forget(&mut self, profile_id: &str) {
        self.profiles.remove(profile_id);
        self.deleted.insert(profile_id.to_string());
    }
}



#[derive(Clone)]
pub struct CommandHistory {
    store: Arc<Mutex<CommandHistories>>,
    profile_id: String,
    epoch: u64,
}

impl CommandHistory {

    pub fn detached(profile_id: &str) -> Self {
        Self {
            store: Arc::default(),
            profile_id: profile_id.to_string(),
            epoch: 0,
        }
    }


    pub fn record(&self, draft: &str) {
        let mut store = lock(&self.store);
        if store.epoch == self.epoch {
            store.record(&self.profile_id, draft);
        }
    }


    pub fn with_entries<R>(&self, f: impl FnOnce(&mut dyn Iterator<Item = &str>) -> R) -> R {
        let store = lock(&self.store);
        let mut iter = store
            .profiles
            .get(&self.profile_id)
            .filter(|_| store.epoch == self.epoch)
            .into_iter()
            .flatten()
            .map(String::as_str);
        f(&mut iter)
    }


    pub fn suggestion(&self, prefix: &str) -> Option<String> {
        if prefix.is_empty() || prefix.contains('\n') {
            return None;
        }
        self.with_entries(|entries| {
            for d in entries {
                if d.len() > prefix.len() && d.starts_with(prefix) && !d.contains('\n') {
                    return Some(d.to_string());
                }
            }
            None
        })
    }
}

fn report_of(portable: &PortableProfile, replaced: bool) -> ProfileFileReport {
    ProfileFileReport {
        profile: portable.profile.name.clone(),
        host: portable.profile.host.clone(),
        port: portable.profile.port,
        user: portable.profile.user.clone(),
        origin: portable.origin.clone(),
        password: portable.password.is_some(),
        rdp_password: portable.rdp_password.is_some(),
        client_key: portable.client_key.as_ref().map(|k| k.name.clone()),
        key_locked: portable
            .client_key
            .as_ref()
            .is_some_and(|k| k.passphrase_protected),
        replaced,
    }
}

fn open_file(path: &Path, file_password: &str) -> Result<PortableProfile, String> {
    audit::observe(
        audit::observe(
            ProfileFile::open(path, file_password).map_err(|e| match e {
                vault_core::Error::Authentication => {
                    "the file password is wrong, or the file is damaged".to_string()
                }
                e => format!("{}: {e}", path.display()),
            }),
            "gui",
            "open_file",
            file!(),
            line!(),
        ),
        "gui",
        "open_file",
        file!(),
        line!(),
    )
}


fn describe_export(report: &ProfileFileReport) -> String {
    let mut parts = Vec::new();
    parts.push(if report.password {
        "password stored".to_string()
    } else {
        "no password stored".to_string()
    });
    if report.rdp_password {
        parts.push("rdp password stored".into());
    }
    if let Some(key) = &report.client_key {
        parts.push(if report.key_locked {
            format!("key {key} locked")
        } else {
            format!("key {key}")
        });
    }
    if report.replaced {
        parts.push("replaced an existing file".into());
    }
    parts.join(", ")
}

fn profile_file_info(report: &ProfileFileReport) -> api::ProfileFileInfo {
    api::ProfileFileInfo {
        profile: report.profile.clone(),
        host: report.host.clone(),
        port: report.port,
        user: report.user.clone(),
        origin: report.origin.clone(),
        stores_login: report.password,
        stores_rdp_login: report.rdp_password,
        client_key: report.client_key.clone(),
        key_locked: report.key_locked,
    }
}

impl Core {




    #[cfg(target_os = "linux")]
    async fn request_logind_sleep_inhibitor() -> Result<zbus::zvariant::OwnedFd, String> {
        use std::time::Duration;
        let connection = audit::observe(
            audit::observe(
                audit::observe(
                    audit::observe(
                        tokio::time::timeout(Duration::from_secs(2), zbus::Connection::system())
                            .await
                            .map_err(|_| "timed out connecting to the system bus".to_string()),
                        "gui",
                        "request_logind_sleep_inhibitor",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "request_logind_sleep_inhibitor",
                    file!(),
                    line!(),
                )?
                .map_err(|e| e.to_string()),
                "gui",
                "request_logind_sleep_inhibitor",
                file!(),
                line!(),
            ),
            "gui",
            "request_logind_sleep_inhibitor",
            file!(),
            line!(),
        )?;
        let proxy = audit::observe(
            audit::observe(
                audit::observe(
                    audit::observe(
                        tokio::time::timeout(
                            Duration::from_secs(2),
                            zbus::Proxy::new(
                                &connection,
                                "org.freedesktop.login1",
                                "/org/freedesktop/login1",
                                "org.freedesktop.login1.Manager",
                            ),
                        )
                        .await
                        .map_err(|_| "timed out creating the logind proxy".to_string()),
                        "gui",
                        "request_logind_sleep_inhibitor",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "request_logind_sleep_inhibitor",
                    file!(),
                    line!(),
                )?
                .map_err(|e| e.to_string()),
                "gui",
                "request_logind_sleep_inhibitor",
                file!(),
                line!(),
            ),
            "gui",
            "request_logind_sleep_inhibitor",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                audit::observe(
                    audit::observe(
                        tokio::time::timeout(
                            Duration::from_secs(2),
                            proxy.call(
                                "Inhibit",
                                &("sleep", "BroSSH", "An SSH session is active", "block"),
                            ),
                        )
                        .await
                        .map_err(|_| "timed out requesting a logind sleep inhibitor".to_string()),
                        "gui",
                        "request_logind_sleep_inhibitor",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "request_logind_sleep_inhibitor",
                    file!(),
                    line!(),
                )?
                .map_err(|e| e.to_string()),
                "gui",
                "request_logind_sleep_inhibitor",
                file!(),
                line!(),
            ),
            "gui",
            "request_logind_sleep_inhibitor",
            file!(),
            line!(),
        )
    }

    async fn sync_sleep_inhibitors(&self) {
        #[cfg(target_os = "linux")]
        {
            let enabled = lock(&self.settings).prevent_sleep;
            if !enabled {
                lock(&self.sleep_inhibitors).clear();
                return;
            }
            let sessions: Vec<_> = lock(&self.sessions)
                .iter()
                .filter(|session| !session.session.is_closed())
                .map(|session| (session.id, session.label()))
                .collect();
            for (id, label) in sessions {
                if lock(&self.sleep_inhibitors).contains_key(&id) {
                    continue;
                }
                match audit::observe(Self::request_logind_sleep_inhibitor().await, "gui", "sync_sleep_inhibitors", file!(), line!()) {
                    Ok(fd) => {
                        let still_needed = lock(&self.settings).prevent_sleep
                            && self.session(id).is_some_and(|s| !s.session.is_closed());
                        if still_needed {
                            lock(&self.sleep_inhibitors).entry(id).or_insert(fd);
                        }
                    }
                    Err(error) => log::warn!(
                        "could not inhibit system sleep for {label}: {error}; session remains active"
                    ),
                }
            }
        }
    }

    fn release_sleep_inhibitor(&self, session_id: u64) {
        #[cfg(target_os = "linux")]
        drop(lock(&self.sleep_inhibitors).remove(&session_id));
        #[cfg(not(target_os = "linux"))]
        let _ = session_id;
    }

    pub fn new(
        paths: Paths,
        rt: tokio::runtime::Handle,
        ui: std::sync::mpsc::Sender<UiEvent>,
    ) -> Result<Arc<Self>, String> {
        let orphans = audit::observe(
            crate::remote_edit::clean_orphans(&paths.data_dir.join("sftp-edit")),
            "gui",
            "new",
            file!(),
            line!(),
        )?;
        if orphans != 0 {
            eprintln!("Removed {orphans} orphan SFTP edit directories.");
        }
        let known = audit::observe(
            audit::observe(
                KnownHosts::open(paths.known_hosts()).map_err(|e| e.to_string()),
                "gui",
                "new",
                file!(),
                line!(),
            ),
            "gui",
            "new",
            file!(),
            line!(),
        )?;
        let (settings, settings_error) = match audit::observe(
            crate::settings::Settings::load(&paths.settings()),
            "gui",
            "new",
            file!(),
            line!(),
        ) {
            Ok(s) => (s, None),
            Err(e) => (crate::settings::Settings::default(), Some(e)),
        };
        audit::initialize(settings.diagnostics_logging);
        let keys = audit::observe(
            KeyIndex::load(&paths.key_index()),
            "gui",
            "new",
            file!(),
            line!(),
        )?;
        let lifecycle = audit::observe(Lifecycle::new(), "gui", "new", file!(), line!())?;
        let rt_for_queue = rt.clone();
        let sessions_slot = SessionSlot::default();
        let mut events = lifecycle.subscribe();
        let self_ref = Arc::new(Mutex::new(std::sync::Weak::new()));
        let core = Arc::new(Self {
            agent_control: Mutex::default(),
            agent_approvals: Mutex::default(),
            mcp: Default::default(),
            lifecycle,
            self_ref: self_ref.clone(),
            paths,
            rt,
            vault: Mutex::new(None),
            vault_unlock_throttle: Mutex::new(VaultUnlockThrottle::default()),
            vault_unlock_epoch: AtomicU64::new(0),
            known_hosts: Arc::new(Mutex::new(known)),
            proxy: Mutex::new(settings.proxy.clone()),
            settings: Mutex::new(settings),
            settings_error,
            terminals: Mutex::new(Vec::new()),
            sessions: Mutex::new(Vec::new()),
            mosh_sessions: Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            sleep_inhibitors: Mutex::new(HashMap::new()),
            keys: Mutex::new(keys),
            key_passphrases: Mutex::new(HashMap::new()),
            ui,
            ctx: Mutex::new(None),
            next_id: AtomicU64::new(1),
            challenges: Challenges::new(),


            interactive: AtomicBool::new(false),
            #[cfg(test)]
            test_trust_unknown_hosts: AtomicBool::new(true),
            attempts: Mutex::new(Vec::new()),
            transfers: TransferQueue::new(&rt_for_queue, sessions_slot.lookup()),
            ftp_bridges: Mutex::new(HashMap::new()),
            local_commands: Mutex::new(HashMap::new()),
            command_history: Arc::default(),
        });
        *lock(&self_ref) = Arc::downgrade(&core);
        sessions_slot.set(Arc::downgrade(&core));
        {
            let weak = Arc::downgrade(&core);
            let terminal_transfers =
                Arc::new(Mutex::new(HashMap::<u64, crate::transfers::JobState>::new()));
            core.transfers.set_on_change(move |state_changed| {
                let Some(core) = weak.upgrade() else { return };
                if state_changed {
                    core.publish(LifecycleKind::TransfersChanged, None);
                    let jobs = core.transfers.jobs();
                    let live_ids: std::collections::HashSet<_> =
                        jobs.iter().map(|job| job.id).collect();
                    let mut completed = Vec::new();
                    {
                        let mut seen = lock(&terminal_transfers);
                        seen.retain(|id, _| live_ids.contains(id));
                        for job in jobs {
                            use crate::transfers::JobState;
                            if !matches!(&job.state, JobState::Done | JobState::Failed(_))
                                || seen.get(&job.id) == Some(&job.state)
                            {
                                continue;
                            }
                            seen.insert(job.id, job.state.clone());
                            let state = match job.state {
                                JobState::Done => "finished".to_string(),
                                JobState::Failed(error) => format!("failed: {error}"),
                                _ => unreachable!(),
                            };
                            completed.push((job.id, state, job.remote));
                        }
                    }
                    for (_id, state, remote) in completed {


                        let Some((title, body)) =
                            Self::transfer_failure_notification(&state, &remote)
                        else {
                            continue;
                        };
                        core.notify(UiEvent::DesktopNotification {
                            title,
                            body,
                            level: NotificationLevel::Error,
                            reconnecting: false,
                        });
                    }
                }
                let ctx = lock(&core.ctx).clone();
                if let Some(ctx) = ctx {
                    ctx.request_repaint();
                }
            });
        }
        let weak = Arc::downgrade(&core);
        core.challenges.set_listener(move |event| {
            if let Some(core) = weak.upgrade() {

                let (kind, id, profile) = match event {
                    ssh_transport::ChallengeEvent::Pending { id, profile, .. } => {
                        (LifecycleKind::ChallengePending, *id, profile)
                    }
                    ssh_transport::ChallengeEvent::Resolved { id, profile, .. } => {
                        (LifecycleKind::ChallengeResolved, *id, profile)
                    }
                };
                if let Err(e) = audit::observe(
                    core.lifecycle.publish_challenge(kind, id, profile.clone()),
                    "gui",
                    "new",
                    file!(),
                    line!(),
                ) {
                    log::warn!("lifecycle event: {e}");
                }
                core.notify(UiEvent::ChallengesChanged);
            }
        });
        let weak = Arc::downgrade(&core);
        core.rt.spawn(async move {
            while let Ok(_) | Err(brossh_control::events::StreamError::Lagged(_)) =
                events.next().await
            {
                let Some(core) = weak.upgrade() else { break };
                core.notify(UiEvent::Changed);
            }
        });
        audit::observe(Ok(core), "gui", "new", file!(), line!())
    }

    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.rt
    }


    pub fn attach(&self, ctx: egui::Context) {
        *lock(&self.ctx) = Some(ctx);
    }

    pub fn open_local_path(&self, path: &str) -> Result<String, String> {
        let path = Path::new(path);
        let path = audit::observe(
            audit::observe(
                path.canonicalize()
                    .map_err(|e| format!("cannot access local path {}: {e}", path.display())),
                "gui",
                "open_local_path",
                file!(),
                line!(),
            ),
            "gui",
            "open_local_path",
            file!(),
            line!(),
        )?;
        let path = path.to_string_lossy().into_owned();
        self.notify(UiEvent::OpenLocalPath { path: path.clone() });
        audit::observe(Ok(path), "gui", "open_local_path", file!(), line!())
    }

    pub fn error(&self, text: impl Into<String>) {
        let text = text.into();
        audit::error("gui", "notice", || audit::json!({"message":text}));
        self.notify(UiEvent::Notice {
            text,
            error: true,
        });
    }

    pub fn info(&self, text: impl Into<String>) {
        let text = text.into();
        audit::info("gui", "notice", || audit::json!({"message":text}));
        self.notify(UiEvent::Notice {
            text,
            error: false,
        });
    }



    pub fn vault_exists(&self) -> bool {
        self.paths.vault().exists()
    }

    pub fn is_unlocked(&self) -> bool {
        lock(&self.vault).is_some()
    }


    pub fn unlock(&self, master: &[u8]) -> Result<(), String> {
        let mut throttle = lock(&self.vault_unlock_throttle);
        if let Some(until) = throttle.locked_until {
            let remaining = until.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                return audit::observe(
                    Err(format!(
                        "too many wrong vault passwords; wait {} seconds, then try again",
                        remaining.as_secs().max(1)
                    )),
                    "vault",
                    "unlock",
                    file!(),
                    line!(),
                );
            }
            throttle.locked_until = None;
            throttle.failures = 0;
        }
        let path = self.paths.vault();
        let vault = if path.exists() {
            match audit::observe(
                Vault::open(&path, master),
                "vault",
                "unlock",
                file!(),
                line!(),
            ) {
                Ok(vault) => vault,
                Err(vault_core::Error::Authentication) => {
                    throttle.failures = throttle.failures.saturating_add(1);
                    if throttle.failures >= VAULT_UNLOCK_MAX_FAILURES {
                        throttle.locked_until = Some(Instant::now() + VAULT_UNLOCK_LOCKOUT);
                        return audit::observe(
                            Err(
                                "too many wrong vault passwords; wait 30 seconds, then try again"
                                    .into(),
                            ),
                            "vault",
                            "unlock",
                            file!(),
                            line!(),
                        );
                    }
                    return audit::observe(
                        Err("wrong master password; check it and try again".into()),
                        "vault",
                        "unlock",
                        file!(),
                        line!(),
                    );
                }
                Err(other) => {
                    return audit::observe(
                        Err(format!("could not open {}: {other}", path.display())),
                        "vault",
                        "unlock",
                        file!(),
                        line!(),
                    )
                }
            }
        } else {
            if master.len() < 8 {
                return audit::observe(
                    Err("choose a master password of at least 8 characters".into()),
                    "vault",
                    "unlock",
                    file!(),
                    line!(),
                );
            }
            audit::observe(
                audit::observe(
                    std::fs::create_dir_all(&self.paths.data_dir)
                        .map_err(|e| format!("{}: {e}", self.paths.data_dir.display())),
                    "vault",
                    "unlock",
                    file!(),
                    line!(),
                ),
                "vault",
                "unlock",
                file!(),
                line!(),
            )?;
            audit::observe(
                audit::observe(
                    Vault::create(&path, master)
                        .map_err(|e| format!("could not create {}: {e}", path.display())),
                    "vault",
                    "unlock",
                    file!(),
                    line!(),
                ),
                "vault",
                "unlock",
                file!(),
                line!(),
            )?
        };
        throttle.failures = 0;
        throttle.locked_until = None;
        drop(throttle);
        let mut slot = lock(&self.vault);
        let was_locked = slot.is_none();
        *slot = Some(vault);
        if was_locked {
            self.publish(LifecycleKind::VaultUnlocked, None);
            self.schedule_vault_auto_lock();
        }
        audit::observe(Ok(()), "vault", "unlock", file!(), line!())
    }

    fn schedule_vault_auto_lock(&self) {
        let epoch = self.vault_unlock_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let weak = lock(&self.self_ref).clone();
        self.rt.spawn(async move {
            tokio::time::sleep(VAULT_UNLOCK_TTL).await;
            let Some(core) = weak.upgrade() else { return };
            if core.vault_unlock_epoch.load(Ordering::Acquire) == epoch {
                core.lock_vault();
            }
        });
    }

    pub fn lock_vault(&self) {
        self.vault_unlock_epoch.fetch_add(1, Ordering::AcqRel);
        let mut slot = lock(&self.vault);
        if slot.take().is_some() {
            lock(&self.key_passphrases).clear();
            lock(&self.command_history).clear();
            self.publish(LifecycleKind::VaultLocked, None);
        }
    }

    fn with_vault<R>(&self, f: impl FnOnce(&mut Vault) -> Result<R, String>) -> Result<R, String> {
        let mut guard = lock(&self.vault);
        let vault = audit::observe(guard
            .as_mut()
            .ok_or_else(|| "the vault is locked; unlock it in the BroSSH window".to_string()), "vault", "with_vault", file!(), line!())?;
        audit::observe(f(vault), "vault", "with_vault", file!(), line!())
    }

    pub fn profiles(&self) -> Result<Vec<Profile>, String> {
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.list_profiles().map_err(|e| e.to_string()),
                    "profile",
                    "profiles",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "profiles",
            file!(),
            line!(),
        )
    }


    #[cfg(feature = "smb")]
    pub(crate) fn smb_profile_credentials(&self, name: &str) -> Result<(String, zeroize::Zeroizing<String>), String> {
        self.with_vault(|vault| {
            let profile = vault.get_profile(name).map_err(vault_error)?;
            let secret = vault.get_secret(&password_secret_id(name)).map_err(|error| match error {
                vault_core::Error::NotFound => "Selected profile has no saved password".to_owned(),
                other => other.to_string(),
            })?;
            let password = std::str::from_utf8(&secret.payload.0)
                .map_err(|_| "Saved password is not valid UTF-8".to_owned())?;
            Ok((profile.user, zeroize::Zeroizing::new(password.to_owned())))
        })
    }

    pub fn profile(&self, name: &str) -> Result<Profile, String> {
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.get_profile(name)
                        .map_err(|_| format!("no profile named '{name}'")),
                    "profile",
                    "profile",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "profile",
            file!(),
            line!(),
        )
    }





    pub fn save_profile(
        &self,
        profile: Profile,
        password: Option<&str>,
        previous_name: Option<&str>,
    ) -> Result<(), String> {
        let previous = match previous_name {
            Some(name) => {
                let revision = audit::observe(
                    self.with_vault(|v| {
                        audit::observe(
                            v.get_profile_record(name)
                                .map(|r| r.revision)
                                .map_err(vault_error),
                            "profile",
                            "save_profile",
                            file!(),
                            line!(),
                        )
                    }),
                    "profile",
                    "save_profile",
                    file!(),
                    line!(),
                )?;
                Some((name, revision))
            }
            None => None,
        };
        audit::observe(
            self.write_profile(profile, password, previous).map(|_| ()),
            "profile",
            "save_profile",
            file!(),
            line!(),
        )
    }

    pub fn get_profile_preferences(
        &self,
        name: &str,
    ) -> Result<(u64, vault_core::ProfilePreferences), String> {
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.get_profile_preferences(name).map_err(vault_error),
                    "profile",
                    "get_profile_preferences",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "get_profile_preferences",
            file!(),
            line!(),
        )
    }




    pub fn update_terminal_preferences(
        &self,
        name: &str,
        edit: &mut dyn FnMut(&mut vault_core::TerminalTabPreferences),
    ) -> Result<(u64, vault_core::TerminalTabPreferences), String> {
        audit::observe(
            self.with_vault(|v| {
                let (revision, mut preferences) = audit::observe(
                    audit::observe(
                        v.get_profile_preferences(name).map_err(vault_error),
                        "terminal",
                        "update_terminal_preferences",
                        file!(),
                        line!(),
                    ),
                    "terminal",
                    "update_terminal_preferences",
                    file!(),
                    line!(),
                )?;
                edit(&mut preferences.terminal);
                preferences.terminal.clamp();
                let revision = audit::observe(
                    audit::observe(
                        v.save_profile_preferences(name, revision, &preferences)
                            .map_err(vault_error),
                        "terminal",
                        "update_terminal_preferences",
                        file!(),
                        line!(),
                    ),
                    "terminal",
                    "update_terminal_preferences",
                    file!(),
                    line!(),
                )?;
                Ok((revision, preferences.terminal))
            }),
            "terminal",
            "update_terminal_preferences",
            file!(),
            line!(),
        )
    }
    pub fn save_profile_preferences(
        &self,
        name: &str,
        revision: u64,
        preferences: &vault_core::ProfilePreferences,
    ) -> Result<u64, String> {
        audit::observe(
            validate_profile_preferences(preferences),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        let preferences = preferences.clone();
        let (_, old) = audit::observe(
            self.get_profile_preferences(name),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        let saved_revision = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.save_profile_preferences(name, revision, &preferences)
                        .map_err(vault_error),
                    "profile",
                    "save_profile_preferences",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )?;
        if self.live_for(name).is_some() && old.services != preferences.services {
            let weak = lock(&self.self_ref).clone();
            let name = name.to_owned();
            let enabled = preferences.services.ftp_bridge;
            let proxy_services = preferences.services.clone();
            self.rt.spawn(async move {
                let Some(core) = weak.upgrade() else { return };
                core.stop_ftp_bridge(&name);
                if enabled {
                    if let Err(error) = audit::observe(
                        core.start_ftp_bridge(&name).await,
                        "profile",
                        "save_profile_preferences",
                        file!(),
                        line!(),
                    ) {
                        core.error(format!("{name}: FTP bridge could not start: {error}"));
                    }
                } else {
                    core.stop_ftp_bridge(&name);
                }
                if let Some(live) = core.live_for(&name) {
                    core.stop_proxy_listener(&live).await;
                    if proxy_services.inbound_forwarding {
                        if let Err(error) = audit::observe(
                            core.start_proxy_listener(&live, &proxy_services).await,
                            "profile",
                            "save_profile_preferences",
                            file!(),
                            line!(),
                        ) {
                            core.error(format!(
                                "{name}: SOCKS/HTTP listener could not start: {error}"
                            ));
                        }
                    }
                }
            });
        }
        audit::observe(
            Ok(saved_revision),
            "profile",
            "save_profile_preferences",
            file!(),
            line!(),
        )
    }

    pub fn ftp_password_is_set(&self, name: &str) -> Result<bool, String> {
        let id = format!("{FTP_PASSWORD_PREFIX}{name}");
        audit::observe(
            self.with_vault(|v| {
                match audit::observe(
                    v.get_secret(&id),
                    "gui",
                    "ftp_password_is_set",
                    file!(),
                    line!(),
                ) {
                    Ok(_) => Ok(true),
                    Err(vault_core::Error::NotFound) => Ok(false),
                    Err(error) => audit::observe(
                        Err(error.to_string()),
                        "gui",
                        "ftp_password_is_set",
                        file!(),
                        line!(),
                    ),
                }
            }),
            "gui",
            "ftp_password_is_set",
            file!(),
            line!(),
        )
    }


    pub fn set_ftp_password(&self, name: &str, password: &str) -> Result<(), String> {
        audit::observe(
            self.profile(name),
            "gui",
            "set_ftp_password",
            file!(),
            line!(),
        )?;
        let id = format!("{FTP_PASSWORD_PREFIX}{name}");
        audit::observe(
            self.with_vault(|vault| {
                if password.is_empty() {
                    audit::observe(
                        vault.delete_secret(&id).map(|_| ()).map_err(vault_error),
                        "gui",
                        "set_ftp_password",
                        file!(),
                        line!(),
                    )
                } else {
                    audit::observe(
                        vault
                            .put_secret(
                                &id,
                                &format!("{name} FTP bridge password"),
                                password.as_bytes(),
                            )
                            .map_err(vault_error),
                        "gui",
                        "set_ftp_password",
                        file!(),
                        line!(),
                    )
                }
            }),
            "gui",
            "set_ftp_password",
            file!(),
            line!(),
        )?;
        if password.is_empty() {
            self.stop_ftp_bridge(name);
        } else if self.live_for(name).is_some()
            && self
                .get_profile_preferences(name)
                .is_ok_and(|(_, preferences)| preferences.services.ftp_bridge)
        {
            let weak = lock(&self.self_ref).clone();
            let name = name.to_owned();
            self.rt.spawn(async move {
                let Some(core) = weak.upgrade() else { return };
                if let Err(error) = audit::observe(
                    core.start_ftp_bridge(&name).await,
                    "gui",
                    "set_ftp_password",
                    file!(),
                    line!(),
                ) {
                    core.error(format!("{name}: FTP bridge could not start: {error}"));
                }
            });
        }
        audit::observe(Ok(()), "gui", "set_ftp_password", file!(), line!())
    }


    pub fn set_sudo_password(&self, name: &str, password: &str) -> Result<(), String> {
        audit::observe(
            self.profile(name),
            "gui",
            "set_sudo_password",
            file!(),
            line!(),
        )?;
        let id = sudo_password_secret_id(name);
        audit::observe(
            self.with_vault(|vault| {
                if password.is_empty() {
                    audit::observe(
                        vault.delete_secret(&id).map(|_| ()).map_err(vault_error),
                        "gui",
                        "set_sudo_password",
                        file!(),
                        line!(),
                    )
                } else {
                    audit::observe(
                        vault
                            .put_secret(&id, &format!("{name} sudo password"), password.as_bytes())
                            .map_err(vault_error),
                        "gui",
                        "set_sudo_password",
                        file!(),
                        line!(),
                    )
                }
            }),
            "gui",
            "set_sudo_password",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(()), "gui", "set_sudo_password", file!(), line!())
    }

    fn ftp_password(&self, name: &str) -> Result<zeroize::Zeroizing<String>, String> {
        let id = format!("{FTP_PASSWORD_PREFIX}{name}");
        audit::observe(
            self.with_vault(|vault| {
                match audit::observe(
                    vault.get_secret(&id),
                    "gui",
                    "ftp_password",
                    file!(),
                    line!(),
                ) {
                    Ok(secret) => Ok(zeroize::Zeroizing::new(audit::observe(
                        audit::observe(
                            String::from_utf8(secret.payload.0.to_vec())
                                .map_err(|_| "FTP password is not UTF-8"),
                            "gui",
                            "ftp_password",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "ftp_password",
                        file!(),
                        line!(),
                    )?)),
                    Err(error) => audit::observe(
                        Err(vault_error(error)),
                        "gui",
                        "ftp_password",
                        file!(),
                        line!(),
                    ),
                }
            }),
            "gui",
            "ftp_password",
            file!(),
            line!(),
        )
    }

    async fn start_ftp_bridge(&self, name: &str) -> Result<(), String> {
        if lock(&self.ftp_bridges)
            .get(name)
            .is_some_and(|task| !task.is_finished())
        {
            return Ok(());
        }
        let live = audit::observe(
            self.live_for(name)
                .ok_or_else(|| "connect the profile before starting its FTP bridge".to_string()),
            "gui",
            "start_ftp_bridge",
            file!(),
            line!(),
        )?;
        let (_, preferences) = audit::observe(
            self.get_profile_preferences(name),
            "gui",
            "start_ftp_bridge",
            file!(),
            line!(),
        )?;
        let settings = preferences.services;
        if !settings.ftp_bridge {
            return audit::observe(
                Err("FTP bridge is disabled in profile settings".into()),
                "gui",
                "start_ftp_bridge",
                file!(),
                line!(),
            );
        }
        if settings.ftp_listen_interface != "127.0.0.1" {
            return audit::observe(
                Err("plain FTP is restricted to 127.0.0.1".into()),
                "gui",
                "start_ftp_bridge",
                file!(),
                line!(),
            );
        }
        let mut password = audit::observe(
            self.ftp_password(name),
            "gui",
            "start_ftp_bridge",
            file!(),
            line!(),
        )?;
        if password.is_empty() {
            return audit::observe(
                Err("set an FTP password in the vault first".into()),
                "gui",
                "start_ftp_bridge",
                file!(),
                line!(),
            );
        }
        let password = std::mem::take(&mut *password);
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "gui",
                "start_ftp_bridge",
                file!(),
                line!(),
            ),
            "gui",
            "start_ftp_bridge",
            file!(),
            line!(),
        )?;
        let remote = Arc::new(ftp_bridge::SshSftpFilesystem::new(sftp));
        let ports = if settings.pasv_min == 0 && settings.pasv_max == 0 {
            49152..=65535
        } else {
            settings.pasv_min..=settings.pasv_max
        };
        let username = live.profile.user.clone();
        let port = settings.ftp_port;
        let remote_root = settings.sftp_start_directory.clone();
        let profile = name.to_owned();
        let task = self.rt.spawn(async move {
            if let Err(error) = audit::observe(
                ftp_bridge::serve_loopback_at(
                    remote,
                    username,
                    password,
                    port,
                    ports,
                    &remote_root,
                )
                .await,
                "gui",
                "start_ftp_bridge",
                file!(),
                line!(),
            ) {
                log::warn!("{profile}: FTP bridge stopped: {error}");
            }
        });
        let mut bridges = lock(&self.ftp_bridges);
        if bridges
            .get(name)
            .is_some_and(|existing| !existing.is_finished())
        {
            task.abort();
        } else {
            bridges.insert(name.to_owned(), task);
        }
        audit::observe(Ok(()), "gui", "start_ftp_bridge", file!(), line!())
    }

    fn stop_ftp_bridge(&self, name: &str) {
        if let Some(task) = lock(&self.ftp_bridges).remove(name) {
            task.abort();
        }
    }

    pub fn dedupe_profiles(
        &self,
        dry_run: bool,
    ) -> Result<Vec<vault_core::ProfileDedupeGroup>, String> {
        let (groups, ids) = audit::observe(
            self.with_vault(|vault| {
                let mut plan = audit::observe(
                    audit::observe(
                        vault.dedupe_profiles(true).map_err(vault_error),
                        "profile",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "dedupe_profiles",
                    file!(),
                    line!(),
                )?;
                let mut known = lock(&self.known_hosts);


                for group in &mut plan {
                    group.keys_retained = audit::observe(
                        audit::observe(
                            known
                                .reconcile_aliases(
                                    &group.identity.host,
                                    group.identity.port,
                                    dry_run,
                                )
                                .map_err(|e| e.to_string()),
                            "profile",
                            "dedupe_profiles",
                            file!(),
                            line!(),
                        ),
                        "profile",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    )?;
                }
                if !dry_run {
                    audit::observe(
                        audit::observe(
                            vault.dedupe_profiles(false).map_err(vault_error),
                            "profile",
                            "dedupe_profiles",
                            file!(),
                            line!(),
                        ),
                        "profile",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    )?;
                }
                let ids = audit::observe(
                    audit::observe(
                        vault.list_profile_records().map_err(vault_error),
                        "profile",
                        "dedupe_profiles",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "dedupe_profiles",
                    file!(),
                    line!(),
                )?
                .into_iter()
                .map(|r| r.id)
                .collect();
                Ok((plan, ids))
            }),
            "profile",
            "dedupe_profiles",
            file!(),
            line!(),
        )?;
        if !dry_run {
            let mut settings = self.app_settings();
            settings.server_park.retain_profiles(&ids);
            audit::observe(
                self.update_app_settings(settings),
                "profile",
                "dedupe_profiles",
                file!(),
                line!(),
            )?;
            self.notify(UiEvent::Changed);
        }
        audit::observe(Ok(groups), "profile", "dedupe_profiles", file!(), line!())
    }





    pub fn write_profile(
        &self,
        profile: Profile,
        password: Option<&str>,
        previous: Option<(&str, u64)>,
    ) -> Result<vault_core::ProfileRecord, String> {
        audit::observe(
            self.write_profile_inner(profile, password, previous),
            "profile",
            "write_profile",
            file!(),
            line!(),
        )
    }

    fn write_profile_inner(
        &self,
        mut profile: Profile,
        password: Option<&str>,
        previous: Option<(&str, u64)>,
    ) -> Result<vault_core::ProfileRecord, String> {
        audit::observe(
            validate_profile(&profile),
            "profile",
            "write_profile_inner",
            file!(),
            line!(),
        )?;
        use vault_core::AuthMethod::*;
        if profile.auth_method == PublicKey {
            let id = audit::observe(
                profile
                    .secret_id
                    .clone()
                    .ok_or("choose a key for public-key authentication"),
                "profile",
                "write_profile_inner",
                file!(),
                line!(),
            )?;
            if !self.keys().iter().any(|k| k.id == id) {
                return audit::observe(
                    Err(format!("no key with id '{id}' in the vault")),
                    "profile",
                    "write_profile_inner",
                    file!(),
                    line!(),
                );
            }
        }
        let new_pw = password_secret_id(&profile.name);
        let old_pw = previous.map(|(name, _)| password_secret_id(name));
        let label = format!("password for {}", profile.name);
        let uses_password = matches!(profile.auth_method, Password | KeyboardInteractive);
        profile.secret_id = match profile.auth_method {
            None => std::option::Option::None,
            Password | KeyboardInteractive => Some(new_pw.clone()),
            Agent => std::option::Option::None,
            PublicKey => profile.secret_id.clone(),
        };
        let credential = match (uses_password, password, old_pw.as_deref()) {
            (true, Some(pw), old) => vault_core::ProfileCredentialChange::Set {
                id: &new_pw,
                name: &label,
                payload: pw.as_bytes(),
                delete_old: old,
            },
            (true, std::option::Option::None, Some(old)) if old != new_pw => {
                vault_core::ProfileCredentialChange::Move {
                    from: old,
                    to: &new_pw,
                    name: &label,
                }
            }
            (false, _, Some(old)) => vault_core::ProfileCredentialChange::Delete { id: old },
            _ => vault_core::ProfileCredentialChange::Keep,
        };
        let record = audit::observe(self.with_vault(|v| {
            if let Ok(named) = v.get_profile_record(&profile.name) {
                if previous.map(|p| p.0) != Some(profile.name.as_str())
                    && named.profile.identity_key() != profile.identity_key()
                {
                    return audit::observe(Err(format!("Profile '{}' already belongs to a different host identity. Choose another name.", profile.name)), "profile", "write_profile_inner", file!(), line!());
                }
            }
            audit::observe(v.save_profile_atomic(
                previous.map(|p| p.0),
                previous.map(|p| p.1),
                &profile,
                credential,
            )
            .map_err(vault_error), "profile", "write_profile_inner", file!(), line!())
        }), "profile", "write_profile_inner", file!(), line!())?;
        self.notify(UiEvent::Changed);
        audit::observe(
            Ok(record),
            "profile",
            "write_profile_inner",
            file!(),
            line!(),
        )
    }








    pub fn vault_handle(&self) -> String {
        self.paths
            .vault()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault".into())
    }

    fn portable_profile(&self, name: &str) -> Result<PortableProfile, String> {
        let record = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.get_profile_record(name).map_err(vault_error),
                    "profile",
                    "portable_profile",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "portable_profile",
            file!(),
            line!(),
        )?;
        let preferences = self
            .with_vault(|v| {
                audit::observe(
                    v.get_profile_preferences(name).map_err(vault_error),
                    "profile",
                    "portable_profile",
                    file!(),
                    line!(),
                )
            })
            .map(|(_, p)| p)
            .unwrap_or_default();
        let secret = |id: &str| -> std::option::Option<std::string::String> {
            self.with_vault(|v| Ok(v.get_secret(id).ok()))
                .ok()
                .flatten()
                .map(|s| std::string::String::from_utf8_lossy(&s.payload.0).into_owned())
        };
        let password = secret(&password_secret_id(name));
        let rdp_password = secret(&rdp_password_secret_id(&record.id));
        let client_key = match record
            .profile
            .secret_id
            .as_deref()
            .and_then(|id| lock(&self.keys).get(id).cloned())
        {
            Some(entry) => {
                let text = audit::observe(
                    secret(&entry.id).ok_or_else(|| {
                        format!("client key '{}' is missing from the vault", entry.name)
                    }),
                    "profile",
                    "portable_profile",
                    file!(),
                    line!(),
                )?;
                let (_, encrypted) = audit::observe(
                    audit::observe(
                        keyring::Key::inspect_openssh(&text).map_err(|e| e.to_string()),
                        "profile",
                        "portable_profile",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "portable_profile",
                    file!(),
                    line!(),
                )?;
                Some(PortableKey {
                    name: entry.name,
                    text,
                    public_line: entry.public_openssh,
                    passphrase_protected: encrypted,
                })
            }
            None => None,
        };
        audit::observe(
            Ok(PortableProfile {
                origin: self.vault_handle(),
                profile: record.profile,
                preferences,
                password,
                rdp_password,
                client_key,
            }),
            "profile",
            "portable_profile",
            file!(),
            line!(),
        )
    }




    fn adopt_portable_key(&self, key: &PortableKey) -> Result<String, String> {
        let (public, _) = audit::observe(
            audit::observe(
                keyring::Key::inspect_openssh(&key.text)
                    .map_err(|e| format!("key '{}': {e}", key.name)),
                "keys",
                "adopt_portable_key",
                file!(),
                line!(),
            ),
            "keys",
            "adopt_portable_key",
            file!(),
            line!(),
        )?;
        let public_line = audit::observe(
            audit::observe(
                keyring::export_public(&public, keyring::PublicFormat::OpenSsh)
                    .map_err(|e| e.to_string()),
                "keys",
                "adopt_portable_key",
                file!(),
                line!(),
            ),
            "keys",
            "adopt_portable_key",
            file!(),
            line!(),
        )?;
        if public_line
            .split_whitespace()
            .take(2)
            .ne(key.public_line.split_whitespace().take(2))
        {
            return audit::observe(
                Err(format!(
                    "key '{}': public metadata does not match the private key",
                    key.name
                )),
                "keys",
                "adopt_portable_key",
                file!(),
                line!(),
            );
        }
        let fingerprint = public.fingerprint(Default::default()).to_string();
        let keys = self.keys();
        if let Some(existing) = keys.iter().find(|k| k.fingerprint == fingerprint) {
            return Ok(existing.id.clone());
        }
        let base = if key.name.trim().is_empty() {
            "Imported key"
        } else {
            key.name.trim()
        };
        let mut name = base.to_string();
        for n in 2.. {
            if !keys.iter().any(|k| k.name == name) {
                break;
            }
            name = format!("{base} ({n})");
        }
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let entry = KeyEntry {
            id: format!("key:{nanos:x}"),
            name,
            algorithm: public.algorithm().to_string(),
            fingerprint,
            public_openssh: public_line,
            comment: String::new(),
        };


        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.put_secret(&entry.id, &entry.name, key.text.as_bytes())
                        .map_err(vault_error),
                    "keys",
                    "adopt_portable_key",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "adopt_portable_key",
            file!(),
            line!(),
        )?;

        let mut index = lock(&self.keys);
        audit::observe(
            index.add(entry.clone()),
            "keys",
            "adopt_portable_key",
            file!(),
            line!(),
        )?;
        audit::observe(
            index.save(&self.paths.key_index()),
            "keys",
            "adopt_portable_key",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(entry.id), "keys", "adopt_portable_key", file!(), line!())
    }






    pub fn export_profile_file(
        &self,
        name: &str,
        path: &Path,
        file_password: &str,
    ) -> Result<ProfileFileReport, String> {
        if file_password.trim().len() < crate::profile_ui::MIN_FILE_PASSWORD {
            return audit::observe(
                Err(format!(
                    "the file password must be at least {} characters",
                    crate::profile_ui::MIN_FILE_PASSWORD
                )),
                "profile",
                "export_profile_file",
                file!(),
                line!(),
            );
        }
        let portable = audit::observe(
            self.portable_profile(name),
            "profile",
            "export_profile_file",
            file!(),
            line!(),
        )?;
        let report = report_of(&portable, path.exists());
        audit::observe(
            audit::observe(
                ProfileFile::new(portable)
                    .write(path, file_password)
                    .map_err(|e| format!("{}: {e}", path.display())),
                "profile",
                "export_profile_file",
                file!(),
                line!(),
            ),
            "profile",
            "export_profile_file",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(report),
            "profile",
            "export_profile_file",
            file!(),
            line!(),
        )
    }


    pub fn inspect_profile_file(
        path: &Path,
        file_password: &str,
    ) -> Result<ProfileFileReport, String> {
        audit::observe(
            Ok(report_of(
                &audit::observe(
                    open_file(path, file_password),
                    "profile",
                    "inspect_profile_file",
                    file!(),
                    line!(),
                )?,
                false,
            )),
            "profile",
            "inspect_profile_file",
            file!(),
            line!(),
        )
    }









    pub fn import_profile_file(
        &self,
        path: &Path,
        file_password: &str,
        new_name: std::option::Option<&str>,
    ) -> Result<ProfileFileReport, String> {
        let mut portable = audit::observe(
            open_file(path, file_password),
            "profile",
            "import_profile_file",
            file!(),
            line!(),
        )?;
        audit::observe(
            validate_profile_preferences(&portable.preferences),
            "profile",
            "import_profile_file",
            file!(),
            line!(),
        )?;
        let mut validated = portable.profile.clone();
        if validated.auth_method == AuthMethod::PublicKey {
            validated.secret_id = Some("portable-key-pending".into());
        }
        audit::observe(
            validate_profile(&validated),
            "profile",
            "import_profile_file",
            file!(),
            line!(),
        )?;
        let taken = |name: &str| -> bool {
            self.with_vault(|v| Ok(v.get_profile_record(name).is_ok()))
                .unwrap_or(false)
        };
        let wanted = portable.profile.name.clone();
        let name = match new_name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) => {
                if taken(n) {
                    return audit::observe(
                        Err(format!("a profile named '{n}' already exists")),
                        "profile",
                        "import_profile_file",
                        file!(),
                        line!(),
                    );
                }
                n.to_string()
            }
            None if !taken(&wanted) => wanted.clone(),
            None => audit::observe(
                (2u32..)
                    .map(|n| format!("{wanted} ({n})"))
                    .find(|candidate| !taken(candidate))
                    .ok_or("no free profile name"),
                "profile",
                "import_profile_file",
                file!(),
                line!(),
            )?,
        };

        let mut profile = portable.profile.clone();
        profile.name = name.clone();
        profile.secret_id = if matches!(
            profile.auth_method,
            AuthMethod::Password | AuthMethod::KeyboardInteractive
        ) {
            Some(password_secret_id(&name))
        } else {
            None
        };
        if let Some(key) = portable.client_key.as_ref() {
            let id = audit::observe(
                self.adopt_portable_key(key),
                "profile",
                "import_profile_file",
                file!(),
                line!(),
            )?;
            if profile.auth_method == AuthMethod::PublicKey {
                profile.secret_id = Some(id.clone());
            }
            if let Some(imported) = portable.client_key.as_mut() {
                if let Some(entry) = self.keys().into_iter().find(|k| k.id == id) {
                    imported.name = entry.name;
                }
                imported.passphrase_protected = audit::observe(
                    self.key_is_encrypted(&id),
                    "profile",
                    "import_profile_file",
                    file!(),
                    line!(),
                )?;
            }
        }

        let record = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.insert_profile_atomic(
                        &profile,
                        vault_core::ProfileCredentialChange::Keep,
                    )
                    .map_err(vault_error),
                    "profile",
                    "import_profile_file",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "import_profile_file",
            file!(),
            line!(),
        )?;
        if let Some(pw) = portable.password.as_deref() {
            audit::observe(
                self.with_vault(|v| {
                    audit::observe(
                        v.put_secret(
                            &password_secret_id(&name),
                            &format!("password for {name}"),
                            pw.as_bytes(),
                        )
                        .map_err(vault_error),
                        "profile",
                        "import_profile_file",
                        file!(),
                        line!(),
                    )
                }),
                "profile",
                "import_profile_file",
                file!(),
                line!(),
            )?;
        }
        if let Some(pw) = portable.rdp_password.as_deref() {
            audit::observe(
                self.with_vault(|v| {
                    audit::observe(
                        v.put_secret(
                            &rdp_password_secret_id(&record.id),
                            &format!("RDP password for {name}"),
                            pw.as_bytes(),
                        )
                        .map_err(vault_error),
                        "profile",
                        "import_profile_file",
                        file!(),
                        line!(),
                    )
                }),
                "profile",
                "import_profile_file",
                file!(),
                line!(),
            )?;
        }
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.save_profile_preferences(&name, 0, &portable.preferences)
                        .map(|_| ())
                        .map_err(vault_error),
                    "profile",
                    "import_profile_file",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "import_profile_file",
            file!(),
            line!(),
        )?;
        self.notify(UiEvent::Changed);
        portable.profile = profile;
        audit::observe(
            Ok(report_of(&portable, false)),
            "profile",
            "import_profile_file",
            file!(),
            line!(),
        )
    }


    pub fn forget_password(&self, profile: &str) -> Result<(), String> {
        let id = password_secret_id(profile);
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.delete_secret(&id).map(|_| ()).map_err(vault_error),
                    "gui",
                    "forget_password",
                    file!(),
                    line!(),
                )
            }),
            "gui",
            "forget_password",
            file!(),
            line!(),
        )?;
        self.notify(UiEvent::Changed);
        audit::observe(Ok(()), "gui", "forget_password", file!(), line!())
    }


    pub fn has_stored_password(&self, profile: &str) -> bool {
        self.with_vault(|v| Ok(v.get_secret(&password_secret_id(profile)).is_ok()))
            .unwrap_or(false)
    }




    pub fn import_profile_bundle(&self, path: &Path) -> Result<usize, String> {
        let n = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.import_profile_bundle_from(path)
                        .map_err(|e| format!("{}: {}", path.display(), vault_error(e))),
                    "profile",
                    "import_profile_bundle",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "import_profile_bundle",
            file!(),
            line!(),
        )?;
        self.notify(UiEvent::Changed);
        audit::observe(Ok(n), "profile", "import_profile_bundle", file!(), line!())
    }


    pub fn export_profile_bundle(&self, path: &Path) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.export_profile_bundle_to(path)
                        .map_err(|e| format!("{}: {}", path.display(), vault_error(e))),
                    "profile",
                    "export_profile_bundle",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "export_profile_bundle",
            file!(),
            line!(),
        )
    }


    pub fn export_profile_bundle_selected(
        &self,
        path: &Path,
        names: &[String],
    ) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.export_profile_bundle_selected_to(path, names)
                        .map_err(|e| format!("{}: {}", path.display(), vault_error(e))),
                    "profile",
                    "export_profile_bundle_selected",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "export_profile_bundle_selected",
            file!(),
            line!(),
        )
    }

    pub fn delete_profile(&self, name: &str) -> Result<(), String> {
        let revision = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.get_profile_record(name)
                        .map(|r| r.revision)
                        .map_err(vault_error),
                    "profile",
                    "delete_profile",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "delete_profile",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.delete_profile_at(name, revision),
            "profile",
            "delete_profile",
            file!(),
            line!(),
        )
    }


    pub fn delete_profile_at(&self, name: &str, revision: u64) -> Result<(), String> {
        let pw = password_secret_id(name);
        let record_id = self
            .with_vault(|v| {
                audit::observe(
                    v.get_profile_record(name).map_err(vault_error),
                    "profile",
                    "delete_profile_at",
                    file!(),
                    line!(),
                )
            })
            .ok()
            .map(|r| r.id);
        let rdp_pw = record_id.as_deref().map(rdp_password_secret_id);
        let removed = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.delete_profile_atomic(name, revision, Some(&pw))
                        .map_err(vault_error),
                    "profile",
                    "delete_profile_at",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "delete_profile_at",
            file!(),
            line!(),
        )?;
        if !removed {
            return audit::observe(
                Err(format!("no profile named '{name}'")),
                "profile",
                "delete_profile_at",
                file!(),
                line!(),
            );
        }
        if let Some(id) = rdp_pw {
            let _ = self.with_vault(|v| {
                audit::observe(
                    v.delete_secret(&id).map(|_| ()).map_err(|e| e.to_string()),
                    "profile",
                    "delete_profile_at",
                    file!(),
                    line!(),
                )
            });
        }
        if let Some(id) = &record_id {
            lock(&self.command_history).forget(id);
        }
        self.notify(UiEvent::Changed);
        audit::observe(Ok(()), "profile", "delete_profile_at", file!(), line!())
    }

    fn profile_info(
        &self,
        record: &vault_core::ProfileRecord,
        keys: &[KeyEntry],
    ) -> api::ProfileInfo {
        let p = &record.profile;
        api::ProfileInfo {
            id: record.id.clone(),
            revision: record.revision,
            name: p.name.clone(),
            host: p.host.clone(),
            port: p.port,
            user: p.user.clone(),
            auth_method: api::auth_method_name(&p.auth_method).into(),
            key_name: match p.auth_method {
                vault_core::AuthMethod::PublicKey => p
                    .secret_id
                    .as_ref()
                    .and_then(|id| keys.iter().find(|k| &k.id == id))
                    .map(|k| k.name.clone()),
                _ => None,
            },
            key_id: match p.auth_method {
                vault_core::AuthMethod::PublicKey => p.secret_id.clone(),
                _ => None,
            },
            tunnels: p.forwarding.iter().map(api::RuleInfo::from).collect(),
            terminal_type: p.terminal.terminal_type.clone(),
            columns: p.terminal.columns,
            rows: p.terminal.rows,
        }
    }





    fn rdp_password_for(
        &self,
        name: &str,
        rdp: &vault_core::RdpPreferences,
    ) -> Option<zeroize::Zeroizing<String>> {
        let id = if rdp.use_profile_auth {
            password_secret_id(name)
        } else if rdp.remember_login {
            rdp_password_secret_id(
                &audit::observe(
                    self.with_vault(|v| {
                        audit::observe(
                            v.get_profile_record(name).map_err(vault_error),
                            "gui",
                            "rdp_password_for",
                            file!(),
                            line!(),
                        )
                    })
                    .ok(),
                    "gui",
                    "rdp_password_for",
                    file!(),
                    line!(),
                )?
                .id,
            )
        } else {
            return None;
        };
        let secret = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.get_secret(&id).map_err(|e| e.to_string()),
                    "gui",
                    "rdp_password_for",
                    file!(),
                    line!(),
                )
            })
            .ok(),
            "gui",
            "rdp_password_for",
            file!(),
            line!(),
        )?;
        Some(zeroize::Zeroizing::new(
            String::from_utf8_lossy(&secret.payload.0).into_owned(),
        ))
    }


    pub fn set_rdp_password(&self, name: &str, password: &str) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                let id = rdp_password_secret_id(
                    &audit::observe(
                        audit::observe(
                            v.get_profile_record(name).map_err(vault_error),
                            "gui",
                            "set_rdp_password",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "set_rdp_password",
                        file!(),
                        line!(),
                    )?
                    .id,
                );
                if password.is_empty() {
                    audit::observe(
                        v.delete_secret(&id).map(|_| ()).map_err(|e| e.to_string()),
                        "gui",
                        "set_rdp_password",
                        file!(),
                        line!(),
                    )
                } else {
                    audit::observe(
                        v.put_secret(
                            &id,
                            &format!("RDP password for {name}"),
                            password.as_bytes(),
                        )
                        .map_err(|e| e.to_string()),
                        "gui",
                        "set_rdp_password",
                        file!(),
                        line!(),
                    )
                }
            }),
            "gui",
            "set_rdp_password",
            file!(),
            line!(),
        )
    }

    pub fn has_rdp_password(&self, name: &str) -> bool {
        self.with_vault(|v| {
            let id = rdp_password_secret_id(
                &audit::observe(
                    audit::observe(
                        v.get_profile_record(name).map_err(vault_error),
                        "gui",
                        "has_rdp_password",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "has_rdp_password",
                    file!(),
                    line!(),
                )?
                .id,
            );
            Ok(v.get_secret(&id).is_ok())
        })
        .unwrap_or(false)
    }

    pub fn has_vnc_password(&self, name: &str) -> bool {
        self.with_vault(|v| {
            let id = vnc_password_secret_id(
                &audit::observe(
                    v.get_profile_record(name).map_err(vault_error),
                    "gui",
                    "has_vnc_password",
                    file!(),
                    line!(),
                )?
                .id,
            );
            Ok(v.get_secret(&id).is_ok())
        })
        .unwrap_or(false)
    }

    fn vnc_password_for(
        &self,
        name: &str,
        vnc: &vault_core::VncPreferences,
    ) -> Option<zeroize::Zeroizing<String>> {
        let id = if vnc.use_profile_auth {
            password_secret_id(name)
        } else if vnc.remember_login {
            let record = self
                .with_vault(|v| v.get_profile_record(name).map_err(vault_error))
                .ok()?;
            vnc_password_secret_id(&record.id)
        } else {
            return None;
        };
        let secret = self
            .with_vault(|v| v.get_secret(&id).map_err(|e| e.to_string()))
            .ok()?;
        Some(zeroize::Zeroizing::new(
            String::from_utf8_lossy(&secret.payload.0).into_owned(),
        ))
    }

    pub fn has_smb_password(&self, name: &str) -> bool {
        self.with_vault(|v| {
            let record = v.get_profile_record(name).map_err(vault_error)?;
            Ok(v.get_secret(&smb_password_secret_id(&record.id)).is_ok())
        })
        .unwrap_or(false)
    }

    fn smb_password_for(
        &self,
        name: &str,
        smb: &vault_core::SmbPreferences,
    ) -> Option<zeroize::Zeroizing<String>> {
        let id = if smb.use_profile_auth {
            password_secret_id(name)
        } else if smb.remember_login {
            let record = self
                .with_vault(|v| v.get_profile_record(name).map_err(vault_error))
                .ok()?;
            smb_password_secret_id(&record.id)
        } else {
            return None;
        };
        let secret = self
            .with_vault(|v| v.get_secret(&id).map_err(|e| e.to_string()))
            .ok()?;
        Some(zeroize::Zeroizing::new(
            String::from_utf8_lossy(&secret.payload.0).into_owned(),
        ))
    }

    pub fn set_smb_password(&self, name: &str, password: &str) -> Result<(), String> {
        self.with_vault(|v| {
            let record = v.get_profile_record(name).map_err(vault_error)?;
            let id = smb_password_secret_id(&record.id);
            if password.is_empty() {
                v.delete_secret(&id).map(|_| ()).map_err(|e| e.to_string())
            } else {
                v.put_secret(&id, &format!("SMB password for {name}"), password.as_bytes())
                    .map_err(|e| e.to_string())
            }
        })
    }

    pub fn set_vnc_password(&self, name: &str, password: &str) -> Result<(), String> {
        self.with_vault(|v| {
            let record = v.get_profile_record(name).map_err(vault_error)?;
            let id = vnc_password_secret_id(&record.id);
            if password.is_empty() {
                v.delete_secret(&id).map(|_| ()).map_err(|e| e.to_string())
            } else {
                v.put_secret(
                    &id,
                    &format!("VNC password for {name}"),
                    password.as_bytes(),
                )
                .map_err(|e| e.to_string())
            }
        })
    }

    pub async fn remote_unlock(&self, name: &str) -> Result<String, String> {
        let (base_options, preferences) = audit::observe(
            self.with_vault(|v| {
                let (options, _creds) = audit::observe(
                    ssh_transport::resolve(&*v, name).map_err(|e| e.to_string()),
                    "gui",
                    "remote_unlock",
                    file!(),
                    line!(),
                )?;
                let (_, preferences) = audit::observe(
                    v.get_profile_preferences(name).map_err(|e| e.to_string()),
                    "gui",
                    "remote_unlock",
                    file!(),
                    line!(),
                )?;
                Ok((options, preferences))
            }),
            "gui",
            "remote_unlock",
            file!(),
            line!(),
        )?;
        let ru = &preferences.remote_unlock;
        if !ru.enabled {
            return Err("Remote unlock is disabled for this profile.".into());
        }
        if ru.identity_file.trim().is_empty() {
            return Err("Remote unlock needs an identity file (public-key auth only).".into());
        }
        if ru.luks_passphrase.is_empty() {
            return Err("Remote unlock needs the LUKS passphrase.".into());
        }
        let mut options = base_options;
        options.port = ru.port;
        options.user = if ru.user.trim().is_empty() {
            "root".to_string()
        } else {
            ru.user.clone()
        };
        options.identity_files = vec![PathBuf::from(ru.identity_file.trim())];


        options.host_key_policy = HostKeyPolicy::Strict;
        let creds = ssh_transport::ssh_config::identity_credentials(&options.identity_files)
            .ok_or_else(|| "Cannot load the remote-unlock identity file.".to_string())?;
        let session = audit::observe(
            SshSession::connect(options.clone(), &creds, self.known_hosts.clone())
                .await
                .map_err(|e| e.to_string()),
            "gui",
            "remote_unlock",
            file!(),
            line!(),
        )?;
        let out = audit::observe(
            session
                .exec_stdin(&ru.unlock_command, ru.luks_passphrase.as_bytes())
                .await
                .map_err(|e| e.to_string()),
            "gui",
            "remote_unlock",
            file!(),
            line!(),
        )?;
        let _ = session.disconnect().await;
        let success = out.success();
        let mut text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !err.is_empty() {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&err);
        }
        if success {
            Ok(text)
        } else {
            let status = out
                .exit_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "signal".to_string());
            Err(format!("Remote unlock failed (exit {status}): {text}"))
        }
    }




    async fn wake_and_unlock(&self, name: &str) -> Result<(), String> {
        let (wol, ru, host, port) = audit::observe(
            self.with_vault(|v| {
                let profile = audit::observe(
                    v.get_profile(name).map_err(|e| e.to_string()),
                    "gui",
                    "wake_and_unlock",
                    file!(),
                    line!(),
                )?;
                let (_, preferences) = audit::observe(
                    v.get_profile_preferences(name).map_err(|e| e.to_string()),
                    "gui",
                    "wake_and_unlock",
                    file!(),
                    line!(),
                )?;
                Ok((
                    preferences.wake_on_lan.clone(),
                    preferences.remote_unlock.clone(),
                    profile.host.clone(),
                    profile.port,
                ))
            }),
            "gui",
            "wake_and_unlock",
            file!(),
            line!(),
        )?;

        if wol.enabled {
            if wol.mac.trim().is_empty() {
                return Err("Wake-on-LAN is enabled but no MAC address is set.".into());
            }
            self.info(format!("Wake-on-LAN: magic packet to {}.", wol.mac.trim()));
            audit::observe(
                send_magic_packet(wol.mac.trim(), Some(wol.broadcast.as_str())),
                "gui",
                "wake_and_unlock",
                file!(),
                line!(),
            )?;
            if wol.wait_seconds > 0 {
                tokio::time::sleep(Duration::from_secs(u64::from(wol.wait_seconds))).await;
            }
        }

        if ru.enabled && ru.unlock_before_connect {

            if tcp_port_open(&host, port, Duration::from_secs(2)).await {
                return Ok(());
            }
            self.info(format!(
                "{name}: main port is down, trying remote unlock via Dropbear."
            ));
            self.remote_unlock(name).await?;
            if ru.wait_for_boot_seconds > 0 {
                let deadline =
                    Instant::now() + Duration::from_secs(u64::from(ru.wait_for_boot_seconds));
                loop {
                    if tcp_port_open(&host, port, Duration::from_secs(2)).await {
                        self.info(format!("{name}: booted system is up."));
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        Ok(())
    }

    pub fn keys(&self) -> Vec<KeyEntry> {
        lock(&self.keys).keys.clone()
    }


    pub fn generate_key(
        &self,
        kind: keyring::KeyType,
        name: &str,
        comment: &str,
    ) -> Result<KeyEntry, String> {
        audit::observe(
            self.check_new_key_name(name),
            "keys",
            "generate_key",
            file!(),
            line!(),
        )?;
        let key = audit::observe(
            audit::observe(
                keyring::Key::generate(kind, comment).map_err(|e| e.to_string()),
                "keys",
                "generate_key",
                file!(),
                line!(),
            ),
            "keys",
            "generate_key",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.store_key(&key, name),
            "keys",
            "generate_key",
            file!(),
            line!(),
        )
    }




    pub fn generate_key_with_passphrase(
        &self,
        kind: keyring::KeyType,
        name: &str,
        comment: &str,
        passphrase: Option<&str>,
    ) -> Result<KeyEntry, String> {
        audit::observe(
            self.check_new_key_name(name),
            "keys",
            "generate_key_with_passphrase",
            file!(),
            line!(),
        )?;
        let key = audit::observe(
            audit::observe(
                keyring::Key::generate(kind, comment).map_err(|e| e.to_string()),
                "keys",
                "generate_key_with_passphrase",
                file!(),
                line!(),
            ),
            "keys",
            "generate_key_with_passphrase",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.store_key_with_passphrase(&key, name, passphrase),
            "keys",
            "generate_key_with_passphrase",
            file!(),
            line!(),
        )
    }



    pub fn import_key(
        &self,
        name: &str,
        format: PrivateKeyFormat,
        text: &str,
        passphrase: Option<&str>,
    ) -> Result<KeyEntry, String> {
        audit::observe(
            self.check_new_key_name(name),
            "keys",
            "import_key",
            file!(),
            line!(),
        )?;
        let passphrase = passphrase.filter(|p| !p.is_empty());
        let key = audit::observe(
            audit::observe(
                match format {
                    PrivateKeyFormat::OpenSsh => {
                        keyring::Key::import_openssh(text, passphrase.map(str::as_bytes))
                    }
                    PrivateKeyFormat::Putty => keyring::Key::import_ppk(text, passphrase),
                }
                .map_err(|e| match (e, passphrase) {
                    (keyring::Error::Encoding, None) => {
                        "the key is encrypted; give its passphrase".to_string()
                    }
                    (e, Some(_)) => format!("{e} (wrong passphrase or unsupported key)"),
                    (e, None) => format!("{e} (not a supported private key)"),
                }),
                "keys",
                "import_key",
                file!(),
                line!(),
            ),
            "keys",
            "import_key",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.store_key_with_passphrase(&key, name, passphrase),
            "keys",
            "import_key",
            file!(),
            line!(),
        )
    }

    fn check_new_key_name(&self, name: &str) -> Result<(), String> {
        if name.trim().is_empty() {
            return audit::observe(
                Err("give the key a name".into()),
                "keys",
                "check_new_key_name",
                file!(),
                line!(),
            );
        }
        if lock(&self.keys).keys.iter().any(|k| k.name == name) {
            return audit::observe(
                Err(format!("a key named '{name}' already exists")),
                "keys",
                "check_new_key_name",
                file!(),
                line!(),
            );
        }
        audit::observe(Ok(()), "keys", "check_new_key_name", file!(), line!())
    }

    fn store_key(&self, key: &keyring::Key, name: &str) -> Result<KeyEntry, String> {
        audit::observe(
            self.store_key_with_passphrase(key, name, None),
            "keys",
            "store_key",
            file!(),
            line!(),
        )
    }

    fn store_key_with_passphrase(
        &self,
        key: &keyring::Key,
        name: &str,
        passphrase: Option<&str>,
    ) -> Result<KeyEntry, String> {
        let public = key.public_key();
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let entry = KeyEntry {
            id: format!("key:{nanos:x}"),
            name: name.to_string(),
            algorithm: public.algorithm().to_string(),
            fingerprint: public.fingerprint(Default::default()).to_string(),
            public_openssh: audit::observe(
                audit::observe(
                    keyring::export_public(public, keyring::PublicFormat::OpenSsh)
                        .map_err(|e| e.to_string()),
                    "keys",
                    "store_key_with_passphrase",
                    file!(),
                    line!(),
                ),
                "keys",
                "store_key_with_passphrase",
                file!(),
                line!(),
            )?,
            comment: public.comment().to_string(),
        };
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    match passphrase.filter(|p| !p.is_empty()) {
                        Some(passphrase) => {
                            key.store_with_passphrase(v, &entry.id, name, passphrase)
                        }
                        None => key.store(v, &entry.id, name),
                    }
                    .map_err(|e| e.to_string()),
                    "keys",
                    "store_key_with_passphrase",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "store_key_with_passphrase",
            file!(),
            line!(),
        )?;
        {
            let mut ix = lock(&self.keys);
            audit::observe(
                ix.add(entry.clone()),
                "keys",
                "store_key_with_passphrase",
                file!(),
                line!(),
            )?;
            audit::observe(
                ix.save(&self.paths.key_index()),
                "keys",
                "store_key_with_passphrase",
                file!(),
                line!(),
            )?;
        }
        if let Some(passphrase) = passphrase.filter(|p| !p.is_empty()) {
            lock(&self.key_passphrases).insert(
                entry.id.clone(),
                zeroize::Zeroizing::new(passphrase.to_owned()),
            );
        }
        self.notify(UiEvent::Changed);
        audit::observe(
            Ok(entry),
            "keys",
            "store_key_with_passphrase",
            file!(),
            line!(),
        )
    }



    pub fn key_is_encrypted(&self, id: &str) -> Result<bool, String> {
        audit::observe(
            self.with_vault(|v| {
                let secret = audit::observe(
                    audit::observe(
                        v.get_secret(id).map_err(|e| e.to_string()),
                        "keys",
                        "key_is_encrypted",
                        file!(),
                        line!(),
                    ),
                    "keys",
                    "key_is_encrypted",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    keyring::Key::openssh_is_encrypted(&secret.payload.0)
                        .map_err(|e| e.to_string()),
                    "keys",
                    "key_is_encrypted",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "key_is_encrypted",
            file!(),
            line!(),
        )
    }

    pub fn key_is_unlocked(&self, id: &str) -> bool {
        lock(&self.key_passphrases).contains_key(id)
    }


    pub fn unlock_key(&self, id: &str, passphrase: &str) -> Result<(), String> {
        if passphrase.is_empty() {
            return audit::observe(
                Err("key passphrase cannot be empty".into()),
                "keys",
                "unlock_key",
                file!(),
                line!(),
            );
        }
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    keyring::Key::load_with_passphrase(v, id, Some(passphrase))
                        .map_err(|e| e.to_string()),
                    "keys",
                    "unlock_key",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "unlock_key",
            file!(),
            line!(),
        )?;
        lock(&self.key_passphrases).insert(
            id.to_owned(),
            zeroize::Zeroizing::new(passphrase.to_owned()),
        );
        audit::observe(Ok(()), "keys", "unlock_key", file!(), line!())
    }



    pub fn change_key_passphrase(
        &self,
        id: &str,
        current_passphrase: Option<&str>,
        new_passphrase: Option<&str>,
    ) -> Result<(), String> {
        if lock(&self.keys).get(id).is_none() {
            return audit::observe(
                Err(format!("no key {id}")),
                "keys",
                "change_key_passphrase",
                file!(),
                line!(),
            );
        }
        let cached = lock(&self.key_passphrases).get(id).cloned();
        let current = current_passphrase
            .filter(|p| !p.is_empty())
            .or_else(|| cached.as_ref().map(|p| p.as_str()));
        let key = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    keyring::Key::load_with_passphrase(v, id, current).map_err(|e| {
                        if current.is_none() {
                            "key is locked; provide its current passphrase".to_string()
                        } else {
                            format!("wrong key passphrase: {e}")
                        }
                    }),
                    "keys",
                    "change_key_passphrase",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "change_key_passphrase",
            file!(),
            line!(),
        )?;
        let new_passphrase = new_passphrase.filter(|p| !p.is_empty());
        let name = audit::observe(
            lock(&self.keys)
                .get(id)
                .map(|k| k.name.clone())
                .ok_or_else(|| format!("no key {id}")),
            "keys",
            "change_key_passphrase",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    match new_passphrase {
                        Some(passphrase) => key.store_with_passphrase(v, id, &name, passphrase),
                        None => key.store(v, id, &name),
                    }
                    .map_err(|e| e.to_string()),
                    "keys",
                    "change_key_passphrase",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "change_key_passphrase",
            file!(),
            line!(),
        )?;
        let mut cache = lock(&self.key_passphrases);
        if let Some(passphrase) = new_passphrase {
            cache.insert(
                id.to_owned(),
                zeroize::Zeroizing::new(passphrase.to_owned()),
            );
        } else {
            cache.remove(id);
        }
        audit::observe(Ok(()), "keys", "change_key_passphrase", file!(), line!())
    }


    pub fn rename_key(&self, id: &str, name: &str) -> Result<KeyEntry, String> {
        let entry = {
            let mut ix = lock(&self.keys);
            let before = ix.clone();
            audit::observe(ix.rename(id, name), "keys", "rename_key", file!(), line!())?;
            if let Err(e) = audit::observe(
                ix.save(&self.paths.key_index()),
                "keys",
                "rename_key",
                file!(),
                line!(),
            ) {
                *ix = before;
                return audit::observe(Err(e), "keys", "rename_key", file!(), line!());
            }
            audit::observe(
                ix.get(id).cloned().ok_or("no such key"),
                "keys",
                "rename_key",
                file!(),
                line!(),
            )?
        };
        self.notify(UiEvent::Changed);
        audit::observe(Ok(entry), "keys", "rename_key", file!(), line!())
    }

    pub fn delete_key(&self, id: &str) -> Result<(), String> {
        if lock(&self.keys).get(id).is_none() {
            return audit::observe(
                Err(format!("no key {id}")),
                "keys",
                "delete_key",
                file!(),
                line!(),
            );
        }
        let users: Vec<String> =
            audit::observe(self.profiles(), "keys", "delete_key", file!(), line!())?
                .into_iter()
                .filter(|p| p.secret_id.as_deref() == Some(id))
                .map(|p| p.name)
                .collect();
        if !users.is_empty() {
            return audit::observe(
                Err(format!("the key is used by: {}", users.join(", "))),
                "keys",
                "delete_key",
                file!(),
                line!(),
            );
        }
        audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.delete_secret(id).map(|_| ()).map_err(|e| e.to_string()),
                    "keys",
                    "delete_key",
                    file!(),
                    line!(),
                )
            }),
            "keys",
            "delete_key",
            file!(),
            line!(),
        )?;
        {
            let mut ix = lock(&self.keys);
            ix.remove(id);
            audit::observe(
                ix.save(&self.paths.key_index()),
                "keys",
                "delete_key",
                file!(),
                line!(),
            )?;
        }
        self.notify(UiEvent::Changed);
        lock(&self.key_passphrases).remove(id);
        audit::observe(Ok(()), "keys", "delete_key", file!(), line!())
    }


    pub fn export_public(&self, id: &str, format: keyring::PublicFormat) -> Result<String, String> {
        let entry = audit::observe(
            lock(&self.keys).get(id).cloned().ok_or("no such key"),
            "gui",
            "export_public",
            file!(),
            line!(),
        )?;
        let key = audit::observe(
            audit::observe(
                keyring::import_public(&entry.public_openssh, keyring::PublicFormat::OpenSsh)
                    .map_err(|e| e.to_string()),
                "gui",
                "export_public",
                file!(),
                line!(),
            ),
            "gui",
            "export_public",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                keyring::export_public(&key, format).map_err(|e| e.to_string()),
                "gui",
                "export_public",
                file!(),
                line!(),
            ),
            "gui",
            "export_public",
            file!(),
            line!(),
        )
    }




    pub fn export_private(
        &self,
        id: &str,
        path: &Path,
        format: PrivateKeyFormat,
        passphrase: &str,
    ) -> Result<(), String> {
        if passphrase.is_empty() {
            return audit::observe(
                Err("an exported private key must be passphrase protected".into()),
                "gui",
                "export_private",
                file!(),
                line!(),
            );
        }
        if lock(&self.keys).get(id).is_none() {
            return audit::observe(
                Err(format!("no key {id}")),
                "gui",
                "export_private",
                file!(),
                line!(),
            );
        }
        let key_passphrase = lock(&self.key_passphrases).get(id).cloned();
        let key = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    keyring::Key::load_with_passphrase(
                        v,
                        id,
                        key_passphrase.as_ref().map(|p| p.as_str()),
                    )
                    .map_err(|e| e.to_string()),
                    "gui",
                    "export_private",
                    file!(),
                    line!(),
                )
            }),
            "gui",
            "export_private",
            file!(),
            line!(),
        )?;
        let result = match format {
            PrivateKeyFormat::OpenSsh => key.save_file(path, passphrase.as_bytes()),
            PrivateKeyFormat::Putty => key.save_ppk_file(path, passphrase),
        };
        audit::observe(
            audit::observe(
                result.map_err(|e| format!("{}: {e}", path.display())),
                "gui",
                "export_private",
                file!(),
                line!(),
            ),
            "gui",
            "export_private",
            file!(),
            line!(),
        )
    }


    pub fn key_facts(entry: &KeyEntry) -> Option<ssh_transport::HostKeyFacts> {
        let key = audit::observe(
            ssh_transport::PublicKey::from_openssh(&entry.public_openssh).ok(),
            "keys",
            "key_facts",
            file!(),
            line!(),
        )?;
        Some(ssh_transport::HostKeyFacts::from_key("", 0, &key))
    }





    pub fn change_mcp(self: &Arc<Self>, address: Option<String>, regenerate: bool) {
        if !self.mcp.begin() {
            return;
        }
        let core = self.clone();
        self.rt.spawn(async move {
            core.apply_mcp(address, regenerate).await;
        });
    }

    pub fn app_settings(&self) -> crate::settings::Settings {
        lock(&self.settings).clone()
    }


    pub fn settings_error(&self) -> Option<String> {
        self.settings_error.clone()
    }



    pub fn update_app_settings(
        &self,
        settings: crate::settings::Settings,
    ) -> Result<crate::settings::Settings, String> {
        let settings = settings.sanitized();
        audit::observe(
            settings.proxy.validate(),
            "gui",
            "update_app_settings",
            file!(),
            line!(),
        )?;
        audit::observe(
            settings.save(&self.paths.settings()),
            "gui",
            "update_app_settings",
            file!(),
            line!(),
        )?;
        audit::set_enabled(settings.diagnostics_logging);
        audit::info(
            "gui",
            "diagnostics_setting",
            || audit::json!({"enabled":settings.diagnostics_logging,"effective_enabled":audit::enabled()}),
        );
        *lock(&self.proxy) = settings.proxy.clone();
        *lock(&self.settings) = settings.clone();
        self.notify(UiEvent::SettingsChanged);
        #[cfg(target_os = "linux")]
        {
            let weak = lock(&self.self_ref).clone();
            self.rt.spawn(async move {
                if let Some(core) = weak.upgrade() {
                    core.sync_sleep_inhibitors().await;
                }
            });
        }
        audit::observe(Ok(settings), "gui", "update_app_settings", file!(), line!())
    }


    pub fn set_proxy(&self, settings: crate::settings::ProxySettings) {
        lock(&self.settings).proxy = settings.clone();
        *lock(&self.proxy) = settings;
    }

    pub fn proxy_settings(&self) -> crate::settings::ProxySettings {
        lock(&self.proxy).clone()
    }


    pub fn proxy_password(&self) -> Result<zeroize::Zeroizing<String>, String> {
        audit::observe(
            self.with_vault(|v| {
                match audit::observe(
                    v.get_secret(PROXY_SECRET),
                    "proxy",
                    "proxy_password",
                    file!(),
                    line!(),
                ) {
                    Ok(s) => Ok(zeroize::Zeroizing::new(
                        String::from_utf8_lossy(&s.payload.0).into_owned(),
                    )),
                    Err(vault_core::Error::NotFound) => Ok(zeroize::Zeroizing::new(String::new())),
                    Err(e) => audit::observe(
                        Err(e.to_string()),
                        "proxy",
                        "proxy_password",
                        file!(),
                        line!(),
                    ),
                }
            }),
            "proxy",
            "proxy_password",
            file!(),
            line!(),
        )
    }


    pub fn set_proxy_password(&self, password: &str) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                if password.is_empty() {
                    audit::observe(
                        v.delete_secret(PROXY_SECRET)
                            .map(|_| ())
                            .map_err(|e| e.to_string()),
                        "proxy",
                        "set_proxy_password",
                        file!(),
                        line!(),
                    )
                } else {
                    audit::observe(
                        v.put_secret(PROXY_SECRET, "proxy password", password.as_bytes())
                            .map_err(|e| e.to_string()),
                        "proxy",
                        "set_proxy_password",
                        file!(),
                        line!(),
                    )
                }
            }),
            "proxy",
            "set_proxy_password",
            file!(),
            line!(),
        )
    }



    pub fn set_proxy_password_from_profile(&self, profile: &str) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                let record = audit::observe(
                    audit::observe(
                        v.get_profile_record(profile).map_err(vault_error),
                        "profile",
                        "set_proxy_password_from_profile",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "set_proxy_password_from_profile",
                    file!(),
                    line!(),
                )?;
                if !matches!(
                    record.profile.auth_method,
                    vault_core::AuthMethod::Password | vault_core::AuthMethod::KeyboardInteractive
                ) {
                    return audit::observe(
                        Err(
                            "proxy password source profile must use password authentication".into(),
                        ),
                        "profile",
                        "set_proxy_password_from_profile",
                        file!(),
                        line!(),
                    );
                }
                let secret_id = audit::observe(
                    record
                        .profile
                        .secret_id
                        .ok_or("profile has no stored password"),
                    "profile",
                    "set_proxy_password_from_profile",
                    file!(),
                    line!(),
                )?;
                let secret = audit::observe(
                    audit::observe(
                        v.get_secret(&secret_id).map_err(vault_error),
                        "profile",
                        "set_proxy_password_from_profile",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "set_proxy_password_from_profile",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    v.put_secret(PROXY_SECRET, "proxy password", &secret.payload.0)
                        .map_err(vault_error),
                    "profile",
                    "set_proxy_password_from_profile",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "set_proxy_password_from_profile",
            file!(),
            line!(),
        )
    }



    pub fn set_profile_proxy_password_from_profile(&self, profile: &str) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                let record = audit::observe(
                    audit::observe(
                        v.get_profile_record(profile).map_err(vault_error),
                        "profile",
                        "set_profile_proxy_password_from_profile",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "set_profile_proxy_password_from_profile",
                    file!(),
                    line!(),
                )?;
                if !matches!(
                    record.profile.auth_method,
                    vault_core::AuthMethod::Password | vault_core::AuthMethod::KeyboardInteractive
                ) {
                    return audit::observe(
                        Err(
                            "proxy password source profile must use password authentication".into(),
                        ),
                        "profile",
                        "set_profile_proxy_password_from_profile",
                        file!(),
                        line!(),
                    );
                }
                let source = audit::observe(
                    record
                        .profile
                        .secret_id
                        .ok_or("profile has no stored password"),
                    "profile",
                    "set_profile_proxy_password_from_profile",
                    file!(),
                    line!(),
                )?;
                let secret = audit::observe(
                    audit::observe(
                        v.get_secret(&source).map_err(vault_error),
                        "profile",
                        "set_profile_proxy_password_from_profile",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "set_profile_proxy_password_from_profile",
                    file!(),
                    line!(),
                )?;
                let target = profile_proxy_secret_id(&record.id);
                audit::observe(
                    v.put_secret(&target, "profile proxy password", &secret.payload.0)
                        .map_err(vault_error),
                    "profile",
                    "set_profile_proxy_password_from_profile",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "set_profile_proxy_password_from_profile",
            file!(),
            line!(),
        )
    }

    pub fn clear_profile_proxy_password(&self, profile: &str) -> Result<(), String> {
        audit::observe(
            self.with_vault(|v| {
                let record = audit::observe(
                    audit::observe(
                        v.get_profile_record(profile).map_err(vault_error),
                        "profile",
                        "clear_profile_proxy_password",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "clear_profile_proxy_password",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    v.delete_secret(&profile_proxy_secret_id(&record.id))
                        .map(|_| ())
                        .map_err(vault_error),
                    "profile",
                    "clear_profile_proxy_password",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "clear_profile_proxy_password",
            file!(),
            line!(),
        )
    }

    fn profile_proxy_password(&self, profile: &str) -> Result<zeroize::Zeroizing<String>, String> {
        audit::observe(
            self.with_vault(|v| {
                let record = audit::observe(
                    audit::observe(
                        v.get_profile_record(profile).map_err(vault_error),
                        "profile",
                        "profile_proxy_password",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "profile_proxy_password",
                    file!(),
                    line!(),
                )?;
                match audit::observe(
                    v.get_secret(&profile_proxy_secret_id(&record.id)),
                    "profile",
                    "profile_proxy_password",
                    file!(),
                    line!(),
                ) {
                    Ok(secret) => Ok(zeroize::Zeroizing::new(
                        String::from_utf8_lossy(&secret.payload.0).into_owned(),
                    )),
                    Err(vault_core::Error::NotFound) => Ok(zeroize::Zeroizing::new(String::new())),
                    Err(error) => audit::observe(
                        Err(vault_error(error)),
                        "profile",
                        "profile_proxy_password",
                        file!(),
                        line!(),
                    ),
                }
            }),
            "profile",
            "profile_proxy_password",
            file!(),
            line!(),
        )
    }


}


#[derive(Debug, Clone, Copy)]
pub enum SftpChange<'a> {

    CreateFile(&'a str),
    MakeDir(&'a str),
    RemoveFile(&'a str),
    RemoveDir(&'a str),
    Rename(&'a str, &'a str),
    Copy(&'a str, &'a str),
    CreateLink {
        link_path: &'a str,
        target_path: &'a str,
    },
}


pub const PROXY_SECRET: &str = "proxy:global";

fn profile_proxy_secret_id(profile_id: &str) -> String {
    format!("proxy:profile:{profile_id}")
}



pub const OUTPUT_LIMIT: usize = 1024 * 1024;

fn now_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lossy_limited(bytes: &[u8]) -> (String, bool) {
    if bytes.len() > OUTPUT_LIMIT {
        (
            String::from_utf8_lossy(&bytes[..OUTPUT_LIMIT]).into_owned(),
            true,
        )
    } else {
        (String::from_utf8_lossy(bytes).into_owned(), false)
    }
}

fn data<T: ApiType>(v: &T) -> Result<Reply, String> {
    audit::observe(Reply::data(v), "gui", "data", file!(), line!())
}

fn reject_secret_settings_fields(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, child) in fields {
                let name = name.to_ascii_lowercase();
                if ["password", "passphrase", "secret", "credential", "token"]
                    .iter()
                    .any(|word| name.contains(word))
                {
                    return audit::observe(
                        Err(
                            "secret material cannot be supplied in settings; use a vault handle"
                                .into(),
                        ),
                        "gui",
                        "reject_secret_settings_fields",
                        file!(),
                        line!(),
                    );
                }
                audit::observe(
                    reject_secret_settings_fields(child),
                    "gui",
                    "reject_secret_settings_fields",
                    file!(),
                    line!(),
                )?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                audit::observe(
                    reject_secret_settings_fields(item),
                    "gui",
                    "reject_secret_settings_fields",
                    file!(),
                    line!(),
                )?;
            }
        }
        _ => {}
    }
    audit::observe(
        Ok(()),
        "gui",
        "reject_secret_settings_fields",
        file!(),
        line!(),
    )
}

fn key_info(k: KeyEntry) -> api::KeyInfo {
    api::KeyInfo {
        id: k.id,
        name: k.name,
        algorithm: k.algorithm,
        fingerprint: k.fingerprint,
        public_openssh: k.public_openssh,
    }
}

impl Core {
    pub fn profile_attempt(
        &self,
        name: &str,
    ) -> Result<Option<vault_core::ProfileAttemptRecord>, String> {
        audit::observe(
            self.with_vault(|vault| {
                let profile = audit::observe(
                    audit::observe(
                        vault.get_profile_record(name).map_err(|e| e.to_string()),
                        "profile",
                        "profile_attempt",
                        file!(),
                        line!(),
                    ),
                    "profile",
                    "profile_attempt",
                    file!(),
                    line!(),
                )?;
                audit::observe(
                    vault
                        .get_profile_attempt(&profile.id)
                        .map_err(|e| e.to_string()),
                    "profile",
                    "profile_attempt",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "profile_attempt",
            file!(),
            line!(),
        )
    }

    pub fn profile_infos(&self) -> Result<Vec<api::ProfileInfo>, String> {
        let keys = self.keys();
        let records = audit::observe(
            self.with_vault(|v| {
                audit::observe(
                    v.list_profile_records().map_err(vault_error),
                    "profile",
                    "profile_infos",
                    file!(),
                    line!(),
                )
            }),
            "profile",
            "profile_infos",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(records
                .iter()
                .map(|r| self.profile_info(r, &keys))
                .collect()),
            "profile",
            "profile_infos",
            file!(),
            line!(),
        )
    }

    pub fn key_infos(&self) -> Vec<api::KeyInfo> {
        self.keys().into_iter().map(key_info).collect()
    }

    pub fn recovered_edits(&self, session_id: u64) -> Vec<(String, PathBuf, bool)> {
        self.session(session_id)
            .map(|live| {
                lock(&live.working_copies)
                    .iter()
                    .filter(|c| c.recovered || c.stale)
                    .map(|c| (c.remote_path.clone(), c.local_path.clone(), c.stale))
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn prepare_reopen(&self, session_id: u64, local: &std::path::Path) -> Result<(), String> {
        let live = audit::observe(
            self.session(session_id).ok_or("Session ended"),
            "gui",
            "prepare_reopen",
            file!(),
            line!(),
        )?;
        let mut copy = {
            let mut copies = lock(&live.working_copies);
            let i = audit::observe(
                copies
                    .iter()
                    .position(|c| c.local_path == local)
                    .ok_or("Copy no longer available"),
                "gui",
                "prepare_reopen",
                file!(),
                line!(),
            )?;
            copies.remove(i)
        };
        let report_core = lock(&self.self_ref).clone();
        let report = Arc::new(move |r| {
            if let Some(core) = report_core.upgrade() {
                match audit::observe(r, "gui", "prepare_reopen", file!(), line!()) {
                    Ok(s) => core.info(s),
                    Err(e) => core.error(e),
                }
            }
        });
        let result = match audit::observe(
            copy.validate(&live.session).await,
            "gui",
            "prepare_reopen",
            file!(),
            line!(),
        ) {
            Ok(()) => copy.resume(&live.session, report),
            Err(e) => audit::observe(Err(e), "gui", "prepare_reopen", file!(), line!()),
        };
        lock(&live.working_copies).push(copy);
        audit::observe(result, "gui", "prepare_reopen", file!(), line!())
    }

    pub async fn reopen_edit(
        &self,
        session_id: u64,
        local: &std::path::Path,
    ) -> Result<(), String> {
        audit::observe(
            self.prepare_reopen(session_id, local).await,
            "gui",
            "reopen_edit",
            file!(),
            line!(),
        )?;
        audit::observe(
            self.open_local_path(&local.to_string_lossy()).map(|_| ()),
            "gui",
            "reopen_edit",
            file!(),
            line!(),
        )
    }

    pub async fn resolve_edit(
        &self,
        session_id: u64,
        local: &std::path::Path,
        upload: bool,
    ) -> Result<(), String> {
        let live = audit::observe(
            self.session(session_id).ok_or("Session ended"),
            "gui",
            "resolve_edit",
            file!(),
            line!(),
        )?;
        let mut copy = {
            let mut copies = lock(&live.working_copies);
            let i = audit::observe(
                copies
                    .iter()
                    .position(|c| c.local_path == local)
                    .ok_or("Copy no longer available"),
                "gui",
                "resolve_edit",
                file!(),
                line!(),
            )?;
            copies.remove(i)
        };
        let result = copy.resolve(&live.session, upload).await;
        if upload || result.is_err() {
            lock(&live.working_copies).push(copy);
        }
        audit::observe(result, "gui", "resolve_edit", file!(), line!())
    }






    pub async fn sftp_open(
        &self,
        profile: &str,
        path: &str,
        edit: bool,
        choose_application: bool,
    ) -> Result<brossh_control::api::SftpOpenInfo, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_open",
            file!(),
            line!(),
        )?;
        let reuse = lock(&live.working_copies)
            .iter()
            .find(|c| c.remote_path == path && c.edit == edit)
            .map(|c| (c.local_path.clone(), c.recovered || c.stale));
        let reuse = match reuse {
            Some((local, true)) => {
                audit::observe(
                    self.prepare_reopen(live.id, &local).await,
                    "sftp",
                    "sftp_open",
                    file!(),
                    line!(),
                )?;
                Some(local)
            }
            Some((local, false)) => Some(local),
            None => None,
        };
        let local = match reuse {
            Some(local) => local,
            None => {
                let core = lock(&self.self_ref).clone();
                let report: Arc<dyn Fn(Result<String, String>) + Send + Sync> =
                    Arc::new(move |r| {
                        if let Some(core) = core.upgrade() {
                            match audit::observe(r, "sftp", "sftp_open", file!(), line!()) {
                                Ok(text) => core.info(text),
                                Err(text) => core.error(text),
                            }
                        }
                    });
                let copy = audit::observe(
                    crate::remote_edit::open(
                        &live.session,
                        &self.paths.data_dir.join("sftp-edit"),
                        live.connected_at
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64,
                        path,
                        &remote_edit_identity(live.profile_id.as_deref(), &live.profile),
                        edit,
                        report,
                    )
                    .await,
                    "sftp",
                    "sftp_open",
                    file!(),
                    line!(),
                )?;
                let local = copy.local_path.clone();
                lock(&live.working_copies).push(copy);
                local
            }
        };
        let local_path = if choose_application {
            audit::observe(
                crate::portal::open_with(&local, edit).await,
                "sftp",
                "sftp_open",
                file!(),
                line!(),
            )?;
            local.to_string_lossy().into_owned()
        } else {
            audit::observe(
                self.open_local_path(&local.to_string_lossy()),
                "sftp",
                "sftp_open",
                file!(),
                line!(),
            )?
        };
        audit::observe(
            Ok(brossh_control::api::SftpOpenInfo {
                remote_path: path.to_string(),
                local_path,
                edit,
            }),
            "sftp",
            "sftp_open",
            file!(),
            line!(),
        )
    }


    pub async fn sftp_mirror(
        &self,
        profile: &str,
        direction: brossh_control::TransferDirection,
        local_path: &str,
        remote_path: &str,
        delete_extra: bool,
        dry_run: bool,
    ) -> Result<brossh_control::api::SftpMirrorInfo, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_mirror",
            file!(),
            line!(),
        )?;
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_mirror",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_mirror",
            file!(),
            line!(),
        )?;
        let result = crate::mirror::mirror(
            &sftp,
            direction,
            Path::new(local_path),
            remote_path,
            delete_extra,
            dry_run,
        )
        .await;
        let _ = sftp.close().await;
        audit::observe(result, "sftp", "sftp_mirror", file!(), line!())
    }


    pub async fn sftp_hash(
        &self,
        profile: &str,
        path: &str,
        algorithm: SftpHashAlgorithm,
    ) -> Result<brossh_control::api::SftpHashInfo, String> {
        use SftpHashAlgorithm as A;
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_hash",
            file!(),
            line!(),
        )?;
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_hash",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_hash",
            file!(),
            line!(),
        )?;
        let result = match algorithm {
            A::Md5 => sftp.digest::<md5::Md5>(path).await,
            A::Sha1 => sftp.digest::<sha1::Sha1>(path).await,
            A::Sha256 => sftp.digest::<sha2::Sha256>(path).await,
            A::Sha512 => sftp.digest::<sha2::Sha512>(path).await,
        };
        let _ = sftp.close().await;
        let (digest, size) = audit::observe(
            audit::observe(
                result.map_err(|e| e.to_string()),
                "sftp",
                "sftp_hash",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_hash",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(brossh_control::api::SftpHashInfo {
                path: path.to_string(),
                algorithm,
                hex: hex::encode(digest),
                size,
            }),
            "sftp",
            "sftp_hash",
            file!(),
            line!(),
        )
    }

    pub async fn sftp_change(
        &self,
        profile: &str,
        change: SftpChange<'_>,
    ) -> Result<String, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_change",
            file!(),
            line!(),
        )?;
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_change",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_change",
            file!(),
            line!(),
        )?;
        let result = match change {
            SftpChange::CreateFile(p) => sftp.create_file(p).await.map(|_| format!("created {p}")),
            SftpChange::MakeDir(p) => sftp
                .create_dir(p)
                .await
                .map(|_| format!("created directory {p}")),
            SftpChange::RemoveFile(p) => sftp.remove_file(p).await.map(|_| format!("removed {p}")),
            SftpChange::RemoveDir(p) => sftp
                .remove_dir(p)
                .await
                .map(|_| format!("removed directory {p}")),
            SftpChange::Rename(from, to) => sftp
                .rename(from, to)
                .await
                .map(|_| format!("renamed {from} to {to}")),
            SftpChange::Copy(from, to) => sftp
                .copy(from, to)
                .await
                .map(|n| format!("copied {from} to {to} ({n} bytes)")),
            SftpChange::CreateLink {
                link_path,
                target_path,
            } => sftp
                .symlink(target_path, link_path)
                .await
                .map(|_| format!("created link {link_path} -> {target_path}")),
        };
        let _ = sftp.close().await;
        audit::observe(
            audit::observe(
                result.map_err(|e| e.to_string()),
                "sftp",
                "sftp_change",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_change",
            file!(),
            line!(),
        )
    }

    pub async fn sftp_list(
        &self,
        profile: &str,
        path: &str,
    ) -> Result<Vec<api::FileEntry>, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_list",
            file!(),
            line!(),
        )?;
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_list",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_list",
            file!(),
            line!(),
        )?;
        let entries = audit::observe(
            audit::observe(
                sftp.list_dir(path).await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_list",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_list",
            file!(),
            line!(),
        )?;
        let _ = sftp.close().await;
        audit::observe(
            Ok(entries
                .into_iter()
                .map(|e| api::FileEntry {
                    kind: match e.stat.kind {
                        ssh_transport::EntryKind::File => "file",
                        ssh_transport::EntryKind::Directory => "directory",
                        ssh_transport::EntryKind::Symlink => "symlink",
                        ssh_transport::EntryKind::Other => "other",
                    }
                    .into(),
                    size: e.stat.size,
                    permissions: e.stat.permissions,
                    modified: e.stat.modified,
                    owner: e.stat.owner,
                    group: e.stat.group,
                    uid: e.stat.uid,
                    gid: e.stat.gid,
                    name: e.name,
                    path: e.path,
                })
                .collect()),
            "sftp",
            "sftp_list",
            file!(),
            line!(),
        )
    }

    pub async fn sftp_get(
        &self,
        profile: &str,
        remote: &str,
        local: Option<&str>,
    ) -> Result<api::TransferInfo, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_get",
            file!(),
            line!(),
        )?;
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_get",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_get",
            file!(),
            line!(),
        )?;
        let result = match local {
            Some(l) => {
                let bytes = audit::observe(
                    audit::observe(
                        sftp.download(remote, std::path::Path::new(l), &mut |_, _| {})
                            .await
                            .map_err(|e| e.to_string()),
                        "sftp",
                        "sftp_get",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "sftp_get",
                    file!(),
                    line!(),
                )?;
                api::TransferInfo {
                    remote_path: remote.into(),
                    local_path: Some(l.into()),
                    bytes,
                    content: None,
                }
            }
            None => {
                let st = audit::observe(
                    audit::observe(
                        sftp.stat(remote).await.map_err(|e| e.to_string()),
                        "sftp",
                        "sftp_get",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "sftp_get",
                    file!(),
                    line!(),
                )?;
                if st.size as usize > OUTPUT_LIMIT {
                    return audit::observe(Err(format!(
                        "{remote} is {} bytes; give local_path to download files over {OUTPUT_LIMIT} bytes",
                        st.size
                    )), "sftp", "sftp_get", file!(), line!());
                }
                let bytes = audit::observe(
                    audit::observe(
                        sftp.read_file(remote).await.map_err(|e| e.to_string()),
                        "sftp",
                        "sftp_get",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "sftp_get",
                    file!(),
                    line!(),
                )?;
                let text = audit::observe(
                    audit::observe(
                        String::from_utf8(bytes).map_err(|_| {
                            format!("{remote} is not UTF-8 text; give local_path to download it")
                        }),
                        "sftp",
                        "sftp_get",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "sftp_get",
                    file!(),
                    line!(),
                )?;
                api::TransferInfo {
                    remote_path: remote.into(),
                    local_path: None,
                    bytes: text.len() as u64,
                    content: Some(text),
                }
            }
        };
        let _ = sftp.close().await;
        audit::observe(Ok(result), "sftp", "sftp_get", file!(), line!())
    }

    pub async fn sftp_put(
        &self,
        profile: &str,
        remote: &str,
        local: Option<&str>,
        content: Option<&str>,
    ) -> Result<api::TransferInfo, String> {
        let live = audit::observe(
            self.login(profile, None).await,
            "sftp",
            "sftp_put",
            file!(),
            line!(),
        )?;
        let sftp = audit::observe(
            audit::observe(
                live.session.sftp().await.map_err(|e| e.to_string()),
                "sftp",
                "sftp_put",
                file!(),
                line!(),
            ),
            "sftp",
            "sftp_put",
            file!(),
            line!(),
        )?;
        let result = match (local, content) {
            (Some(l), None) => {
                let bytes = audit::observe(
                    audit::observe(
                        sftp.upload(std::path::Path::new(l), remote, &mut |_, _| {})
                            .await
                            .map_err(|e| e.to_string()),
                        "sftp",
                        "sftp_put",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "sftp_put",
                    file!(),
                    line!(),
                )?;
                api::TransferInfo {
                    remote_path: remote.into(),
                    local_path: Some(l.into()),
                    bytes,
                    content: None,
                }
            }
            (None, Some(c)) => {
                audit::observe(
                    audit::observe(
                        sftp.write_file(remote, c.as_bytes())
                            .await
                            .map_err(|e| e.to_string()),
                        "sftp",
                        "sftp_put",
                        file!(),
                        line!(),
                    ),
                    "sftp",
                    "sftp_put",
                    file!(),
                    line!(),
                )?;
                api::TransferInfo {
                    remote_path: remote.into(),
                    local_path: None,
                    bytes: c.len() as u64,
                    content: None,
                }
            }
            _ => {
                return audit::observe(
                    Err("give exactly one of local_path or content".into()),
                    "sftp",
                    "sftp_put",
                    file!(),
                    line!(),
                )
            }
        };
        let _ = sftp.close().await;
        audit::observe(Ok(result), "sftp", "sftp_put", file!(), line!())
    }


}


fn configured_algorithms(
    settings: &vault_core::SshPreferences,
) -> Result<Option<ssh_transport::algorithms::SshAlgorithms>, String> {
    let defaults = ssh_transport::algorithms::SshAlgorithms::default();
    let lists = ssh_transport::algorithms::SshAlgorithms {
        kex: if settings.kex.is_empty() {
            defaults.kex
        } else {
            settings.kex.clone()
        },
        host_key: if settings.host_keys.is_empty() {
            defaults.host_key
        } else {
            settings.host_keys.clone()
        },
        cipher: if settings.ciphers.is_empty() {
            defaults.cipher
        } else {
            settings.ciphers.clone()
        },
        mac: if settings.macs.is_empty() {
            defaults.mac
        } else {
            settings.macs.clone()
        },
        compression: {
            let mut list = if settings.compression.is_empty() {
                defaults.compression
            } else {
                settings.compression.clone()
            };

            if settings.prefer_zlib {
                list.sort_by_key(|name| !name.starts_with("zlib"));
            }
            list
        },
    };
    audit::observe(
        lists.to_preferred(),
        "gui",
        "configured_algorithms",
        file!(),
        line!(),
    )?;
    let is_default = settings.kex.is_empty()
        && settings.host_keys.is_empty()
        && settings.ciphers.is_empty()
        && settings.macs.is_empty()
        && settings.compression.is_empty()
        && !settings.prefer_zlib;
    audit::observe(
        Ok((!is_default).then_some(lists)),
        "gui",
        "configured_algorithms",
        file!(),
        line!(),
    )
}


fn build_magic_packet(mac: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = mac
        .split([':', '-'])
        .map(|p| u8::from_str_radix(p.trim(), 16).map_err(|_| format!("WOL: bad MAC '{mac}'")))
        .collect::<Result<_, _>>()?;
    if bytes.len() != 6 {
        return Err(format!("WOL: MAC '{mac}' must have 6 octets"));
    }
    let mut packet = vec![0xffu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&bytes);
    }
    Ok(packet)
}

fn remote_edit_identity(profile_id: Option<&str>, profile: &Profile) -> String {
    let name = if profile_id.is_none() && profile.name.starts_with("discovery-") { "discovery" } else { &profile.name };
    format!("{:?}|{}|{}|{}|{}", profile_id, name, profile.host, profile.port, profile.user)
}

pub(crate) fn send_magic_packet(mac: &str, broadcast: Option<&str>) -> Result<(), String> {
    let packet = build_magic_packet(mac)?;
    let target = broadcast
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .unwrap_or("255.255.255.255");
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("WOL: bind: {e}"))?;
    socket
        .set_broadcast(true)
        .map_err(|e| format!("WOL: broadcast: {e}"))?;
    socket
        .send_to(&packet, format!("{target}:9"))
        .map_err(|e| format!("WOL: send: {e}"))?;
    Ok(())
}

async fn tcp_port_open(host: &str, port: u16, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

fn connect_interface(text: &str) -> Result<Option<std::net::IpAddr>, String> {
    audit::observe(
        match text.trim() {
            "" => Ok(None),
            t => audit::observe(
                t.parse().map(Some).map_err(|_| {
                    format!("Options: connect-from interface '{t}' must be a local IP address")
                }),
                "connection",
                "connect_interface",
                file!(),
                line!(),
            ),
        },
        "connection",
        "connect_interface",
        file!(),
        line!(),
    )
}

pub fn validate_profile_preferences(
    preferences: &vault_core::ProfilePreferences,
) -> Result<(), String> {
    audit::observe(
        connect_interface(&preferences.options.connect_interface),
        "profile",
        "validate_profile_preferences",
        file!(),
        line!(),
    )?;
    if !(2048..=8192).contains(&preferences.ssh.dh_gex_min_bits) {
        return audit::observe(
            Err("SSH: DH gex min bits must be 2048-8192".into()),
            "profile",
            "validate_profile_preferences",
            file!(),
            line!(),
        );
    }
    if preferences.services.inbound_forwarding {
        if preferences.services.listen_port == 0 {
            return audit::observe(
                Err("Services: listen port must be 1-65535".into()),
                "profile",
                "validate_profile_preferences",
                file!(),
                line!(),
            );
        }
        audit::observe(
            audit::observe(
                preferences
                    .services
                    .listen_interface
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| "Services: listen interface must be an IP address".to_string()),
                "profile",
                "validate_profile_preferences",
                file!(),
                line!(),
            ),
            "profile",
            "validate_profile_preferences",
            file!(),
            line!(),
        )?;
    }
    audit::observe(
        custom_rdp_lines(&preferences.rdp.custom_settings),
        "profile",
        "validate_profile_preferences",
        file!(),
        line!(),
    )?;
    if !(16..=16384).contains(&preferences.sftp.pipeline_kb) {
        return audit::observe(
            Err("SFTP: Pipeline kB must be 16-16384".into()),
            "profile",
            "validate_profile_preferences",
            file!(),
            line!(),
        );
    }
    if !preferences.sftp.mountpoint.trim().is_empty()
        && !Path::new(preferences.sftp.mountpoint.trim()).is_absolute()
    {
        return audit::observe(
            Err("SFTP: mountpoint must be an absolute path".into()),
            "profile",
            "validate_profile_preferences",
            file!(),
            line!(),
        );
    }
    audit::observe(
        validate_mount_options(&preferences.sftp.sshfs_options.join(",")),
        "profile",
        "validate_profile_preferences",
        file!(),
        line!(),
    )?;
    if let Some(proxy) = &preferences.proxy {
        if proxy.enabled && (proxy.server.trim().is_empty() || proxy.port == 0) {
            return audit::observe(
                Err("Proxy: enter a server and a port from 1 to 65535".into()),
                "profile",
                "validate_profile_preferences",
                file!(),
                line!(),
            );
        }
        audit::observe(
            audit::observe(
                ssh_transport::proxy::validate_bypass(&proxy.bypass)
                    .map_err(|error| format!("Proxy: {error}")),
                "profile",
                "validate_profile_preferences",
                file!(),
                line!(),
            ),
            "profile",
            "validate_profile_preferences",
            file!(),
            line!(),
        )?;
    }
    audit::observe(
        configured_algorithms(&preferences.ssh).map(|_| ()),
        "profile",
        "validate_profile_preferences",
        file!(),
        line!(),
    )
}

fn validate_mount_options(options: &str) -> Result<(), String> {
    let parsed = audit::observe(
        crate::mounts::parse_options(options),
        "gui",
        "validate_mount_options",
        file!(),
        line!(),
    )?;
    for option in parsed {
        let key = option
            .split('=')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if [
            "ro",
            "rw",
            "allow_other",
            "default_permissions",
            "fsname",
            "subtype",
        ]
        .contains(&key.as_str())
        {
            return audit::observe(
                Err(format!("sshfs option '{key}' is controlled by Core")),
                "gui",
                "validate_mount_options",
                file!(),
                line!(),
            );
        }
    }
    audit::observe(Ok(()), "gui", "validate_mount_options", file!(), line!())
}


pub fn describe(p: &Profile) -> String {
    let o = ConnectOptions::from_profile(p);
    format!("{}@{}:{}", o.user, o.host, o.port)
}

impl Drop for Core {
    fn drop(&mut self) {
        for session in lock(&self.sessions).iter() {
            lock(&session.working_copies).clear();
        }
        let _ = self.lifecycle.close();
    }
}

#[cfg(test)]
mod tests;

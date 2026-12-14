

mod writer;
pub use serde_json::json;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
        OnceLock,
    },
};
pub const ASPECTS: [&str; 13] = [
    "terminal",
    "connection",
    "profile",
    "keys",
    "vault",
    "sftp",
    "knowledge",
    "model",
    "mcp",
    "control",
    "proxy",
    "updates",
    "gui",
];
static ENABLED: AtomicBool = AtomicBool::new(false);
static LOGGER: OnceLock<Logger> = OnceLock::new();
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}
impl Level {
    fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
    fn parse(value: &str) -> Self {
        match value {
            "error" => Self::Error,
            "warn" => Self::Warn,
            "debug" => Self::Debug,
            _ => Self::Info,
        }
    }
}
enum Message {
    Entry(usize, String),
    Barrier(mpsc::Sender<()>),
}
struct Logger {
    tx: SyncSender<Message>,
    override_enabled: Option<bool>,
    level: Level,
}
fn env_enabled(value: Option<&str>) -> Option<bool> {
    match value {
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    }
}
pub fn initialize(default_enabled: bool) {
    let logger = LOGGER.get_or_init(|| {
        let override_enabled = env_enabled(std::env::var("BROSSH_LOG").ok().as_deref());
        let level = Level::parse(&std::env::var("BROSSH_LOG_LEVEL").unwrap_or_else(|_| "info".into()));
        let directory = std::env::var_os("BROSSH_LOG_DIR").map(PathBuf::from).unwrap_or_else(|| {
            std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(".local/share")).join("brossh/logs")
        });
        let (tx, rx) = mpsc::sync_channel(1024);
        let _ = std::thread::Builder::new().name("diagnostics-writer".into()).spawn(move || {
            let mut writers: Vec<Option<writer::Writer>> = (0..ASPECTS.len()).map(|_| None).collect();
            let mut failed = [false; 13];
            while let Ok(message) = rx.recv() { match message {
                Message::Barrier(done) => { let _ = done.send(()); },
                Message::Entry(aspect, line) => {
                    if !ENABLED.load(Ordering::Acquire) || failed[aspect] { continue; }
                    let result = (|| {
                        if writers[aspect].is_none() { writers[aspect] = Some(writer::Writer::open(&directory.join(format!("{}.log", ASPECTS[aspect])), 5*1024*1024, 5)?); }
                        writers[aspect].as_mut().unwrap().write(&line)
                    })();
                    if let Err(error) = result { failed[aspect] = true; eprintln!("brossh diagnostics: {} writer unavailable: {error} (further failures suppressed)", ASPECTS[aspect]); }
                }
            }}
        });
        Logger { tx, override_enabled, level }
    });
    ENABLED.store(
        logger.override_enabled.unwrap_or(default_enabled),
        Ordering::Release,
    );
}
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}
pub fn set_enabled(value: bool) {
    initialize(value);
}

pub fn emit(
    level: Level,
    aspect: &'static str,
    event: &'static str,
    ctx: impl FnOnce() -> serde_json::Value,
) {
    if !enabled() {
        return;
    }
    let Some(logger) = LOGGER.get() else {
        return;
    };
    if level > logger.level {
        return;
    }
    let Some(index) = ASPECTS.iter().position(|a| *a == aspect) else {
        return;
    };
    // Subscriber callbacks must not replace the dispatcher they are borrowing.
    let line = json!({"ts":timestamp(),"level":level.name(),"aspect":aspect,"event":event,"ctx":ctx()})
        .to_string();
    let _ = logger.tx.try_send(Message::Entry(index, line));
}
pub fn error(aspect: &'static str, event: &'static str, ctx: impl FnOnce() -> serde_json::Value) {
    emit(Level::Error, aspect, event, ctx);
}
pub fn warn(aspect: &'static str, event: &'static str, ctx: impl FnOnce() -> serde_json::Value) {
    emit(Level::Warn, aspect, event, ctx);
}
pub fn info(aspect: &'static str, event: &'static str, ctx: impl FnOnce() -> serde_json::Value) {
    emit(Level::Info, aspect, event, ctx);
}

pub trait Outcome {
    fn failure(&self) -> Option<String>;
}
impl<T, E: std::fmt::Debug> Outcome for Result<T, E> {
    fn failure(&self) -> Option<String> {
        self.as_ref().err().map(|e| format!("{e:?}"))
    }
}
impl<T> Outcome for Option<T> {
    fn failure(&self) -> Option<String> {
        self.is_none().then(|| "None".into())
    }
}
impl<T: Outcome + ?Sized> Outcome for &T {
    fn failure(&self) -> Option<String> {
        T::failure(*self)
    }
}
pub fn observe<T: Outcome>(
    result: T,
    aspect: &'static str,
    operation: &'static str,
    file: &'static str,
    line: u32,
) -> T {
    if enabled() {
        if let Some(error_detail) = result.failure() {
            error(
                aspect,
                operation,
                || json!({"file":file,"line":line,"error":error_detail}),
            );
        }
    }
    result
}

pub fn flush() {
    if let Some(logger) = LOGGER.get() {
        let (tx, rx) = mpsc::channel();
        if logger.tx.send(Message::Barrier(tx)).is_ok() {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
        }
    }
}
pub struct Shutdown;
impl Drop for Shutdown {
    fn drop(&mut self) {
        flush();
    }
}
fn timestamp() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (seconds / 86400) as i64;
    
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotates_five_bounded_backups() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("terminal.log");
        let mut writer = writer::Writer::open(&path, 32, 5).unwrap();
        for n in 0..20 {
            writer.write(&format!("{{\"n\":{n},\"ok\":true}}")).unwrap();
        }
        assert!(dir.path().join("terminal.log.5").exists());
        assert!(!dir.path().join("terminal.log.6").exists());
        for file in std::fs::read_dir(dir.path()).unwrap() {
            let file = file.unwrap();
            assert!(file.metadata().unwrap().len() <= 32);
        }
    }
    #[test]
    fn off_is_lazy_and_routing_is_per_aspect() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("logs");
        std::env::remove_var("BROSSH_LOG");
        std::env::remove_var("BROSSH_LOG_LEVEL");
        std::env::set_var("BROSSH_LOG_DIR", &root);
        initialize(false);
        error("terminal", "disabled", || {
            panic!("disabled context must never run")
        });
        flush();
        assert!(!root.exists());
        set_enabled(true);
        emit(Level::Debug, "terminal", "filtered", || panic!("below level"));
        for aspect in ASPECTS {
            error(
                aspect,
                "test_failure",
                || json!({"password":"secret-never","line":1}),
            );
        }
        flush();
        for aspect in ASPECTS {
            let text = std::fs::read_to_string(root.join(format!("{aspect}.log"))).unwrap();
            assert!(text.contains("secret-never"));
            let event: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
            assert_eq!(event["aspect"], aspect);
            assert_eq!(event["level"], "error");
            assert_eq!(event["event"], "test_failure");
            assert_eq!(event["ctx"]["password"], "secret-never");
            assert!(event["ts"].as_str().unwrap().ends_with('Z'));
        }
        tracing::dispatcher::with_default(&tracing::Dispatch::none(), || {
            tracing::dispatcher::get_default(|_| {
                for n in 0..128 {
                    warn("gui", "nested_log", || json!({"held_key":"ArrowDown","n":n}));
                }
            });
        });
        flush();
        let text = std::fs::read_to_string(root.join("gui.log")).unwrap();
        let nested: Vec<serde_json::Value> = text.lines().skip(1)
            .map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(nested.len(), 128);
        for (n, entry) in nested.iter().enumerate() {
            assert_eq!(entry["event"], "nested_log");
            assert_eq!(entry["level"], "warn");
            assert_eq!(entry["ctx"]["n"], n);
        }
        set_enabled(false);
        let before = std::fs::metadata(root.join("terminal.log")).unwrap().len();
        error("terminal", "disabled_again", || panic!("off"));
        flush();
        assert_eq!(
            std::fs::metadata(root.join("terminal.log")).unwrap().len(),
            before
        );
        assert_eq!(env_enabled(Some("1")), Some(true));
        assert_eq!(env_enabled(Some("0")), Some(false));
        assert_eq!(env_enabled(None), None);
    }
}

#[cfg(test)]
mod full_content_tests {
    #[test]
    fn json_roundtrip_preserves_full_diagnostics() {
        let ctx = super::json!({"prompt":"system\npassword=pw\nuser", "completion":"<think></think>ls", "credentials":{"password":"pw","token":"token"}, "input":[0,255,10]});
        let encoded = super::json!({"ctx":ctx}).to_string();
        assert!(!encoded.contains('\n'));
        let decoded: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded["ctx"], ctx);
        let result: Result<(), String> = Err("full failure password=pw".into());
        assert!(super::Outcome::failure(&result)
            .unwrap()
            .contains("password=pw"));
    }
}

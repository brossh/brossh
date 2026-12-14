






















use std::collections::VecDeque;
use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher};




pub fn fuzzy_pattern(query: &str) -> Pattern {
    Pattern::parse(query, CaseMatching::Smart, Normalization::Smart)
}


pub const DEBOUNCE: Duration = Duration::from_millis(150);

pub const TIMEOUT: Duration = Duration::from_secs(5);

pub const CACHE_ENTRIES: usize = 8;
pub const CACHE_TTL: Duration = Duration::from_secs(5);

pub const MAX_PATHS: usize = 100;

const MAX_HISTORY: usize = 20;


pub const CATALOG_PROVENANCE: &str = "common syntax; remote availability not verified";



pub const CATALOG: &[(&str, &[&str])] = &[
    ("awk", &["-F", "-v"]),
    ("cat", &["-n", "-A"]),
    ("cd", &[]),
    ("chmod", &["-R", "-v"]),
    ("chown", &["-R", "-v"]),
    ("cp", &["-a", "-i", "-p", "-r", "-v"]),
    (
        "curl",
        &["-I", "-L", "-O", "-X", "-d", "-H", "-o", "-s", "-v"],
    ),
    ("df", &["-h", "-T"]),
    ("diff", &["-r", "-u"]),
    ("docker", &[]),
    ("du", &["-c", "-h", "-s"]),
    ("echo", &["-e", "-n"]),
    ("env", &[]),
    ("find", &["-maxdepth", "-name", "-type"]),
    ("free", &["-h", "-m"]),
    ("git", &[]),
    (
        "grep",
        &["-E", "-F", "-c", "-i", "-l", "-n", "-r", "-v", "-w"],
    ),
    ("head", &["-c", "-n"]),
    ("htop", &[]),
    ("journalctl", &["-b", "-e", "-f", "-n", "-u"]),
    ("kill", &["-9", "-l"]),
    ("less", &[]),
    ("ln", &["-f", "-s"]),
    ("ls", &["-1", "-a", "-d", "-h", "-l", "-r", "-R", "-t"]),
    ("man", &[]),
    ("mkdir", &["-p", "-v"]),
    ("mv", &["-i", "-n", "-v"]),
    ("nano", &[]),
    ("ping", &["-c"]),
    ("ps", &["-e", "-f"]),
    ("pwd", &[]),
    ("rm", &["-f", "-i", "-r", "-v"]),
    ("rsync", &["-a", "-n", "-v", "-z", "-P", "--delete"]),
    ("sed", &["-E", "-e", "-i", "-n"]),
    ("sort", &["-k", "-n", "-r", "-u"]),
    ("ss", &["-l", "-n", "-p", "-t", "-u"]),
    ("sudo", &[]),
    ("systemctl", &[]),
    ("tail", &["-F", "-f", "-n"]),
    ("tar", &["-C", "-c", "-f", "-j", "-t", "-v", "-x", "-z"]),
    ("top", &[]),
    ("touch", &[]),
    ("uname", &["-a", "-r"]),
    ("uniq", &["-c", "-d"]),
    ("uptime", &[]),
    ("vim", &[]),
    ("wc", &["-c", "-l", "-w"]),
    ("wget", &["-O", "-c", "-q"]),
    ("whoami", &[]),
];


pub(crate) const UNSUPPORTED: &[char] = &[
    '\'', '"', '`', '\\', '$', '|', '&', ';', '<', '>', '(', ')', '{', '}', '*', '?', '[', ']',
    '#', '!',
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Command,
    Flag,
    Path,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Command => "Command",
            Kind::Flag => "Flag",
            Kind::Path => "Path",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    History,
    Catalog,
    Sftp,
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub kind: Kind,
    pub source: Source,
    
    pub insert: String,
    
    pub span: Range<usize>,
    
    pub directory: bool,
}

impl Candidate {
    
    pub fn provenance(&self) -> &'static str {
        match self.source {
            Source::History => "submitted history",
            Source::Catalog => CATALOG_PROVENANCE,
            Source::Sftp => "SFTP listing",
        }
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    
    Command { span: Range<usize>, text: String },
    
    Flag {
        command: String,
        span: Range<usize>,
        text: String,
    },
    
    Path { span: Range<usize>, text: String },
}

impl Token {
    pub fn span(&self) -> &Range<usize> {
        match self {
            Token::Command { span, .. } | Token::Flag { span, .. } | Token::Path { span, .. } => {
                span
            }
        }
    }
    pub fn text(&self) -> &str {
        match self {
            Token::Command { text, .. } | Token::Flag { text, .. } | Token::Path { text, .. } => {
                text
            }
        }
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoToken {
    
    Multiline,
    
    MidWord,
    
    Unsupported,
}

impl NoToken {
    pub fn explain(&self) -> &'static str {
        match self {
            NoToken::Multiline => "Completion works on a single command line",
            NoToken::MidWord => "Move the caret to the end of a word to complete it",
            NoToken::Unsupported => {
                "No completion for quoted, escaped, substituted, piped or globbed text"
            }
        }
    }
}


pub fn token_at(draft: &str, cursor: usize) -> Result<Token, NoToken> {
    if draft.contains('\n') {
        return audit::observe(Err(NoToken::Multiline), "gui", "token_at", file!(), line!());
    }
    if draft.contains(UNSUPPORTED) || draft.chars().any(|c| c.is_control() && c != '\t') {
        return audit::observe(
            Err(NoToken::Unsupported),
            "gui",
            "token_at",
            file!(),
            line!(),
        );
    }
    
    let mut cursor = cursor.min(draft.len());
    while !draft.is_char_boundary(cursor) {
        cursor -= 1;
    }
    if draft[cursor..]
        .chars()
        .next()
        .is_some_and(|c| !c.is_whitespace())
    {
        return audit::observe(Err(NoToken::MidWord), "gui", "token_at", file!(), line!());
    }
    let start = draft[..cursor]
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace())
        .map_or(0, |(i, c)| i + c.len_utf8());
    let text = draft[start..cursor].to_string();
    let span = start..cursor;
    if (text.starts_with('~') && text != "~" && !text.starts_with("~/")) || text.contains('=') {
        
        return audit::observe(
            Err(NoToken::Unsupported),
            "gui",
            "token_at",
            file!(),
            line!(),
        );
    }
    let mut before = draft[..start].split_whitespace();
    let Some(command) = before.next() else {
        
        return Ok(if looks_like_path(&text) {
            Token::Path { span, text }
        } else {
            Token::Command { span, text }
        });
    };
    if command.contains('=') {
        
        return audit::observe(
            Err(NoToken::Unsupported),
            "gui",
            "token_at",
            file!(),
            line!(),
        );
    }
    if text.starts_with('-') {
        return Ok(Token::Flag {
            command: command.to_string(),
            span,
            text,
        });
    }
    audit::observe(
        Ok(Token::Path { span, text }),
        "gui",
        "token_at",
        file!(),
        line!(),
    )
}

fn looks_like_path(text: &str) -> bool {
    text.contains('/') || text == "." || text == ".." || text == "~"
}




pub fn local_candidates(
    draft: &str,
    cursor: usize,
    history: &mut dyn Iterator<Item = &str>,
) -> (Result<Token, NoToken>, Vec<Candidate>) {
    let mut out = Vec::new();
    let mut matcher = Matcher::new(Config::DEFAULT);
    if !draft.trim().is_empty() {
        let pattern = fuzzy_pattern(draft);
        let mut ranked = pattern.match_list(history.take(500), &mut matcher);
        ranked.retain(|(d, _)| d.len() > draft.len());
        
        out.extend(
            ranked
                .into_iter()
                .take(MAX_HISTORY)
                .map(|(d, _)| Candidate {
                    kind: Kind::Command,
                    source: Source::History,
                    insert: d.to_string(),
                    span: 0..draft.len(),
                    directory: false,
                }),
        );
    }
    let token = token_at(draft, cursor);
    match &token {
        Ok(Token::Command { span, text }) => {
            let pattern = fuzzy_pattern(text);
            let names = CATALOG
                .iter()
                .map(|(n, _)| *n)
                .filter(|n| *n != text.as_str());
            let ranked = pattern.match_list(names, &mut matcher);
            out.extend(ranked.into_iter().map(|(name, _)| Candidate {
                kind: Kind::Command,
                source: Source::Catalog,
                insert: name.to_string(),
                span: span.clone(),
                directory: false,
            }));
        }
        Ok(Token::Flag {
            command,
            span,
            text,
        }) => {
            if let Some((_, flags)) = CATALOG.iter().find(|(name, _)| name == command) {
                let pattern = fuzzy_pattern(text);
                let names = flags.iter().copied().filter(|f| *f != text.as_str());
                let ranked = pattern.match_list(names, &mut matcher);
                out.extend(ranked.into_iter().map(|(f, _)| Candidate {
                    kind: Kind::Flag,
                    source: Source::Catalog,
                    insert: f.to_string(),
                    span: span.clone(),
                    directory: false,
                }));
            }
        }
        _ => {}
    }
    (token, out)
}


pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}


fn join(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        base.to_string()
    } else if base.ends_with('/') {
        format!("{base}{rel}")
    } else {
        format!("{base}/{rel}")
    }
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathQuery {
    
    pub directory: String,
    
    pub head: String,
    
    pub prefix: String,
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathProblem {
    
    NoDirectory,
    
    NoHome,
}



pub fn path_query(
    token: &str,
    cwd: Option<&str>,
    home: Option<&str>,
) -> Result<PathQuery, PathProblem> {
    if token == "~" {
        let home = audit::observe(
            home.ok_or(PathProblem::NoHome),
            "gui",
            "path_query",
            file!(),
            line!(),
        )?;
        return Ok(PathQuery {
            directory: home.to_string(),
            head: "~/".into(),
            prefix: String::new(),
        });
    }
    let (head, prefix) = match token.rfind('/') {
        Some(i) => (&token[..=i], &token[i + 1..]),
        None => ("", token),
    };
    let directory = if head.starts_with('/') {
        head.to_string()
    } else if let Some(rest) = head.strip_prefix("~/") {
        join(
            audit::observe(
                home.ok_or(PathProblem::NoHome),
                "gui",
                "path_query",
                file!(),
                line!(),
            )?,
            rest.trim_end_matches('/'),
        )
    } else {
        join(
            audit::observe(
                cwd.ok_or(PathProblem::NoDirectory),
                "gui",
                "path_query",
                file!(),
                line!(),
            )?,
            head.trim_end_matches('/'),
        )
    };
    audit::observe(
        Ok(PathQuery {
            directory,
            head: head.to_string(),
            prefix: prefix.to_string(),
        }),
        "gui",
        "path_query",
        file!(),
        line!(),
    )
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub directory: bool,
}

impl AsRef<str> for Listed {
    fn as_ref(&self) -> &str {
        &self.name
    }
}





pub fn select_paths(all: Vec<Listed>, prefix: &str) -> (Vec<Listed>, bool) {
    let mut matcher = Matcher::new(Config::DEFAULT);
    let pattern = fuzzy_pattern(prefix);
    let mut scored: Vec<(Listed, u32)> = pattern.match_list(
        all.into_iter().filter(|e| {
            plain_name(&e.name) && (prefix.starts_with('.') || !e.name.starts_with('.'))
        }),
        &mut matcher,
    );
    scored.sort_by(|a, b| {
        b.0.directory
            .cmp(&a.0.directory)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.name.cmp(&b.0.name))
    });
    let truncated = scored.len() > MAX_PATHS;
    let keep: Vec<Listed> = scored.into_iter().take(MAX_PATHS).map(|(e, _)| e).collect();
    (keep, truncated)
}

pub fn path_candidates(
    listed: &[Listed],
    query: &PathQuery,
    span: &Range<usize>,
) -> Vec<Candidate> {
    listed
        .iter()
        .map(|e| Candidate {
            kind: Kind::Path,
            source: Source::Sftp,
            insert: format!(
                "{}{}{}",
                query.head,
                e.name,
                if e.directory { "/" } else { "" }
            ),
            span: span.clone(),
            directory: e.directory,
        })
        .collect()
}




pub fn apply(draft: &str, candidate: &Candidate, expected: &str) -> Option<(String, usize)> {
    let span = &candidate.span;
    if span.end > draft.len()
        || !draft.is_char_boundary(span.start)
        || !draft.is_char_boundary(span.end)
        || &draft[span.clone()] != expected
    {
        return None;
    }
    let mut out = String::with_capacity(draft.len() + candidate.insert.len());
    out.push_str(&draft[..span.start]);
    out.push_str(&candidate.insert);
    let caret = out.len();
    out.push_str(&draft[span.end..]);
    Some((out, caret))
}



pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderError {
    
    pub unavailable: bool,
    pub message: String,
}



pub trait DirectoryProvider: Send + Sync + 'static {
    fn canonicalize(&self, path: String) -> BoxFuture<Result<String, ProviderError>>;
    fn list(&self, path: String) -> BoxFuture<Result<Vec<Listed>, ProviderError>>;
    
    fn read(&self, path: String) -> BoxFuture<Result<Vec<u8>, ProviderError>> {
        Box::pin(async move {
            audit::observe(
                Err(ProviderError {
                    unavailable: false,
                    message: format!("cannot read {path}"),
                }),
                "gui",
                "operation",
                file!(),
                line!(),
            )
        })
    }
}



pub fn owns_terminal(stat: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stat);
    
    let Some(rest) = text.rfind(')').map(|i| &text[i + 1..]) else {
        return false;
    };
    let f: Vec<&str> = rest.split_whitespace().collect();
    
    match (
        f.get(2).and_then(|p| p.parse::<i64>().ok()),
        f.get(5).and_then(|p| p.parse::<i64>().ok()),
    ) {
        (Some(pgrp), Some(tpgid)) => tpgid > 0 && pgrp == tpgid,
        _ => false,
    }
}



pub struct SftpProvider {
    session: ssh_transport::SshSession,
    client: tokio::sync::Mutex<Option<Arc<ssh_transport::SftpClient>>>,
}

impl SftpProvider {
    pub fn new(session: ssh_transport::SshSession) -> Arc<Self> {
        Arc::new(Self {
            session,
            client: tokio::sync::Mutex::new(None),
        })
    }

    async fn client(&self) -> Result<Arc<ssh_transport::SftpClient>, ProviderError> {
        let mut slot = self.client.lock().await;
        if let Some(c) = slot.as_ref() {
            return Ok(c.clone());
        }
        let c = Arc::new(audit::observe(
            audit::observe(
                self.session.sftp().await.map_err(|e| ProviderError {
                    unavailable: true,
                    message: format!("SFTP unavailable: {e}"),
                }),
                "gui",
                "client",
                file!(),
                line!(),
            ),
            "gui",
            "client",
            file!(),
            line!(),
        )?);
        *slot = Some(c.clone());
        audit::observe(Ok(c), "gui", "client", file!(), line!())
    }
}

impl DirectoryProvider for Arc<SftpProvider> {
    fn canonicalize(&self, path: String) -> BoxFuture<Result<String, ProviderError>> {
        let this = self.clone();
        Box::pin(async move {
            let client =
                audit::observe(this.client().await, "gui", "canonicalize", file!(), line!())?;
            let resolved = audit::observe(
                audit::observe(
                    client.canonicalize(&path).await.map_err(|e| ProviderError {
                        unavailable: false,
                        message: e.to_string(),
                    }),
                    "gui",
                    "canonicalize",
                    file!(),
                    line!(),
                ),
                "gui",
                "canonicalize",
                file!(),
                line!(),
            )?;
            
            audit::observe(
                audit::observe(
                    client.list_dir(&resolved).await.map_err(|e| ProviderError {
                        unavailable: false,
                        message: e.to_string(),
                    }),
                    "gui",
                    "canonicalize",
                    file!(),
                    line!(),
                ),
                "gui",
                "canonicalize",
                file!(),
                line!(),
            )?;
            Ok(resolved)
        })
    }

    fn read(&self, path: String) -> BoxFuture<Result<Vec<u8>, ProviderError>> {
        let this = self.clone();
        Box::pin(async move {
            let client = audit::observe(this.client().await, "gui", "read", file!(), line!())?;
            audit::observe(
                client.read_file(&path).await.map_err(|e| ProviderError {
                    unavailable: false,
                    message: e.to_string(),
                }),
                "gui",
                "read",
                file!(),
                line!(),
            )
        })
    }

    fn list(&self, path: String) -> BoxFuture<Result<Vec<Listed>, ProviderError>> {
        let this = self.clone();
        Box::pin(async move {
            let client = audit::observe(this.client().await, "gui", "list", file!(), line!())?;
            let entries = audit::observe(
                audit::observe(
                    client.list_dir(&path).await.map_err(|e| ProviderError {
                        unavailable: false,
                        message: e.to_string(),
                    }),
                    "gui",
                    "list",
                    file!(),
                    line!(),
                ),
                "gui",
                "list",
                file!(),
                line!(),
            )?;
            Ok(entries
                .into_iter()
                .map(|e| Listed {
                    directory: e.stat.is_dir(),
                    name: e.name,
                })
                .collect())
        })
    }
}



#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub session: u64,
    pub draft_revision: u64,
    pub directory_revision: u64,
    
    pub cursor: usize,
    pub span: Range<usize>,
    
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathStatus {
    Idle,
    Waiting,
    Listed {
        count: usize,
        truncated: bool,
    },
    TimedOut,
    Failed(String),
    
    Unavailable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectoryStatus {
    
    Unresolved,
    Checking,
    Resolved(String),
    Invalid(String),
    Unavailable(String),
}

struct Request {
    stamp: Stamp,
    query: PathQuery,
}


enum Target {
    Path(String),
    Proc(u32),
}

enum Done {
    Listing {
        stamp: Stamp,
        query: PathQuery,
        result: Result<(Vec<Listed>, bool), ProviderError>,
    },
    Directory {
        revision: u64,
        session: u64,
        result: Result<String, ProviderError>,
    },
    Home {
        session: u64,
        result: Result<String, ProviderError>,
    },
    TimedOut {
        stamp: Stamp,
    },
}

struct CacheEntry {
    directory: String,
    prefix: String,
    at: Instant,
    listed: Arc<Vec<Listed>>,
    truncated: bool,
}





pub struct PathLookup {
    provider: Arc<dyn DirectoryProvider>,
    rt: tokio::runtime::Handle,
    repaint: Arc<dyn Fn() + Send + Sync>,
    session: u64,
    tx: mpsc::Sender<Done>,
    rx: mpsc::Receiver<Done>,
    pending: Option<(Request, Instant)>,
    in_flight: Option<(Stamp, tokio::task::JoinHandle<()>)>,
    cache: VecDeque<CacheEntry>,
    pub status: PathStatus,
    
    pub ready: Option<(Stamp, Vec<Candidate>)>,
    last_request: Option<Request>,
    pub directory: DirectoryStatus,
    pub directory_revision: u64,
    directory_task: Option<tokio::task::JoinHandle<()>>,
    directory_pending: Option<(Target, Instant)>,
    
    pub home: DirectoryStatus,
    home_task: Option<tokio::task::JoinHandle<()>>,
    
    timeout: Duration,
}

impl Drop for PathLookup {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl PathLookup {
    pub fn new(
        provider: Arc<dyn DirectoryProvider>,
        rt: tokio::runtime::Handle,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            provider,
            rt,
            repaint,
            session: 0,
            tx,
            rx,
            pending: None,
            in_flight: None,
            cache: VecDeque::new(),
            status: PathStatus::Idle,
            ready: None,
            last_request: None,
            directory: DirectoryStatus::Unresolved,
            directory_revision: 0,
            directory_task: None,
            directory_pending: None,
            home: DirectoryStatus::Unresolved,
            home_task: None,
            timeout: TIMEOUT,
        }
    }

    pub fn session(&self) -> u64 {
        self.session
    }

    
    pub fn cancel(&mut self) {
        if let Some((_, h)) = self.in_flight.take() {
            h.abort();
        }
        if let Some(h) = self.directory_task.take() {
            h.abort();
        }
        if let Some(h) = self.home_task.take() {
            h.abort();
        }
        self.pending = None;
        self.directory_pending = None;
    }

    
    pub fn invalidate_session(&mut self) {
        self.cancel();
        self.session += 1;
        self.cache.clear();
        self.ready = None;
        self.status = PathStatus::Idle;
        self.directory = DirectoryStatus::Unresolved;
        self.directory_revision += 1;
        self.home = DirectoryStatus::Unresolved;
    }

    
    
    pub fn request(&mut self, stamp: Stamp, query: PathQuery, now: Instant) {
        if matches!(self.status, PathStatus::Unavailable(_)) {
            return;
        }
        self.cache.retain(|e| now.duration_since(e.at) < CACHE_TTL);
        if let Some(e) = self
            .cache
            .iter()
            .find(|e| e.directory == query.directory && e.prefix == query.prefix)
        {
            let candidates = path_candidates(&e.listed, &query, &stamp.span);
            self.status = PathStatus::Listed {
                count: candidates.len(),
                truncated: e.truncated,
            };
            self.ready = Some((stamp, candidates));
            self.pending = None;
            return;
        }
        self.status = PathStatus::Waiting;
        self.pending = Some((Request { stamp, query }, now + DEBOUNCE));
    }

    
    pub fn retry(&mut self, now: Instant) {
        self.status = PathStatus::Idle;
        if matches!(self.directory, DirectoryStatus::Unavailable(_)) {
            self.directory = DirectoryStatus::Unresolved;
        }
        if let Some(r) = self.last_request.take() {
            self.pending = Some((r, now));
            self.status = PathStatus::Waiting;
        }
    }

    
    
    pub fn set_directory(&mut self, path: String, now: Instant, debounce: bool) {
        self.set_target(Target::Path(path), now, debounce);
    }

    
    
    pub fn set_directory_proc(&mut self, pid: u32, now: Instant) {
        self.set_target(Target::Proc(pid), now, false);
    }

    fn set_target(&mut self, target: Target, now: Instant, debounce: bool) {
        self.directory_revision += 1;
        if let Some(h) = self.directory_task.take() {
            h.abort();
        }
        self.directory = DirectoryStatus::Checking;
        self.directory_pending = Some((target, if debounce { now + DEBOUNCE } else { now }));
    }

    
    pub fn clear_directory(&mut self) {
        self.directory_revision += 1;
        if let Some(h) = self.directory_task.take() {
            h.abort();
        }
        self.directory_pending = None;
        self.directory = DirectoryStatus::Unresolved;
    }

    pub fn resolved_directory(&self) -> Option<&str> {
        match &self.directory {
            DirectoryStatus::Resolved(d) => Some(d),
            _ => None,
        }
    }

    pub fn resolved_home(&self) -> Option<&str> {
        match &self.home {
            DirectoryStatus::Resolved(d) => Some(d),
            _ => None,
        }
    }

    
    pub fn ensure_home(&mut self) {
        if !matches!(
            self.home,
            DirectoryStatus::Unresolved | DirectoryStatus::Invalid(_)
        ) {
            return;
        }
        self.home = DirectoryStatus::Checking;
        let (provider, tx, repaint) =
            (self.provider.clone(), self.tx.clone(), self.repaint.clone());
        let (session, timeout) = (self.session, self.timeout);
        self.home_task = Some(self.rt.spawn(async move {
            let result = match audit::observe(
                tokio::time::timeout(timeout, provider.canonicalize(".".into())).await,
                "gui",
                "ensure_home",
                file!(),
                line!(),
            ) {
                Ok(r) => r,
                Err(_) => audit::observe(
                    Err(ProviderError {
                        unavailable: false,
                        message: "timed out".into(),
                    }),
                    "gui",
                    "ensure_home",
                    file!(),
                    line!(),
                ),
            };
            let _ = tx.send(Done::Home { session, result });
            repaint();
        }));
    }

    
    pub fn poll(&mut self, now: Instant, current: &dyn Fn(&Stamp) -> bool) {
        while let Ok(done) = self.rx.try_recv() {
            match done {
                Done::Listing {
                    stamp,
                    query,
                    result,
                } => {
                    if self.in_flight.as_ref().is_some_and(|(s, _)| *s == stamp) {
                        self.in_flight = None;
                    }
                    if stamp.session != self.session {
                        continue;
                    }
                    match audit::observe(result, "gui", "poll", file!(), line!()) {
                        Ok((listed, truncated)) => {
                            self.cache.push_front(CacheEntry {
                                directory: query.directory.clone(),
                                prefix: query.prefix.clone(),
                                at: now,
                                listed: Arc::new(listed.clone()),
                                truncated,
                            });
                            self.cache.truncate(CACHE_ENTRIES);
                            if current(&stamp) {
                                let candidates = path_candidates(&listed, &query, &stamp.span);
                                self.status = PathStatus::Listed {
                                    count: candidates.len(),
                                    truncated,
                                };
                                self.ready = Some((stamp, candidates));
                            }
                        }
                        Err(e) if e.unavailable => {
                            self.status = PathStatus::Unavailable(e.message);
                            self.pending = None;
                            self.last_request = Some(Request { stamp, query });
                        }
                        Err(e) => {
                            if current(&stamp) {
                                self.status = PathStatus::Failed(e.message);
                            }
                            self.last_request = Some(Request { stamp, query });
                        }
                    }
                }
                Done::TimedOut { stamp } => {
                    if self.in_flight.as_ref().is_some_and(|(s, _)| *s == stamp) {
                        self.in_flight = None;
                    }
                    if stamp.session == self.session && current(&stamp) {
                        self.status = PathStatus::TimedOut;
                    }
                }
                Done::Home { session, result } => {
                    if session != self.session {
                        continue;
                    }
                    self.home_task = None;
                    self.home = match audit::observe(result, "gui", "poll", file!(), line!()) {
                        Ok(d) => DirectoryStatus::Resolved(d),
                        Err(e) if e.unavailable => DirectoryStatus::Unavailable(e.message),
                        Err(e) => DirectoryStatus::Invalid(e.message),
                    };
                }
                Done::Directory {
                    revision,
                    session,
                    result,
                } => {
                    if revision != self.directory_revision || session != self.session {
                        continue;
                    }
                    self.directory_task = None;
                    self.directory = match audit::observe(result, "gui", "poll", file!(), line!()) {
                        Ok(d) => DirectoryStatus::Resolved(d),
                        Err(e) if e.unavailable => DirectoryStatus::Unavailable(e.message),
                        Err(e) => DirectoryStatus::Invalid(e.message),
                    };
                }
            }
        }
        if self.in_flight.is_none() {
            if let Some((_, due)) = &self.pending {
                if *due <= now {
                    let (request, _) = self.pending.take().expect("pending");
                    self.start(request);
                }
            }
        }
        if let Some((_, due)) = &self.directory_pending {
            if *due <= now {
                let (target, _) = self.directory_pending.take().expect("pending");
                self.start_directory(target);
            }
        }
    }

    
    pub fn busy(&self) -> bool {
        self.pending.is_some() || self.in_flight.is_some() || self.directory_pending.is_some()
    }

    pub fn in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    fn start(&mut self, request: Request) {
        let Request { stamp, query } = request;
        self.last_request = Some(Request {
            stamp: stamp.clone(),
            query: query.clone(),
        });
        let (provider, tx, repaint) =
            (self.provider.clone(), self.tx.clone(), self.repaint.clone());
        let s2 = stamp.clone();
        let timeout = self.timeout;
        let handle = self.rt.spawn(async move {
            let listing = provider.list(query.directory.clone());
            let done = match audit::observe(
                tokio::time::timeout(timeout, listing).await,
                "gui",
                "start",
                file!(),
                line!(),
            ) {
                
                Ok(result) => Done::Listing {
                    stamp: s2,
                    result: result.map(|all| select_paths(all, &query.prefix)),
                    query,
                },
                Err(_) => Done::TimedOut { stamp: s2 },
            };
            let _ = tx.send(done);
            repaint();
        });
        self.in_flight = Some((stamp, handle));
    }

    fn start_directory(&mut self, target: Target) {
        let (provider, tx, repaint) =
            (self.provider.clone(), self.tx.clone(), self.repaint.clone());
        let (revision, session, timeout) = (self.directory_revision, self.session, self.timeout);
        let home = self.resolved_home().map(str::to_string);
        self.directory_task = Some(self.rt.spawn(async move {
            let resolve = async move {
                match target {
                    Target::Path(path) => {
                        let path = match path.strip_prefix('~') {
                            Some(rest) if rest.is_empty() || rest.starts_with('/') => {
                                let home = match home {
                                    Some(h) => h,
                                    None => audit::observe(
                                        provider.canonicalize(".".into()).await,
                                        "gui",
                                        "start_directory",
                                        file!(),
                                        line!(),
                                    )?,
                                };
                                join(&home, rest.trim_start_matches('/'))
                            }
                            _ => path,
                        };
                        provider.canonicalize(path).await
                    }
                    Target::Proc(pid) => {
                        let stat = audit::observe(
                            provider.read(format!("/proc/{pid}/stat")).await,
                            "gui",
                            "start_directory",
                            file!(),
                            line!(),
                        )?;
                        if !owns_terminal(&stat) {
                            return audit::observe(
                                Err(ProviderError {
                                    unavailable: false,
                                    message: format!("process {pid} is not in the foreground"),
                                }),
                                "gui",
                                "start_directory",
                                file!(),
                                line!(),
                            );
                        }
                        provider.canonicalize(format!("/proc/{pid}/cwd")).await
                    }
                }
            };
            let result = match audit::observe(
                tokio::time::timeout(timeout, resolve).await,
                "gui",
                "start_directory",
                file!(),
                line!(),
            ) {
                Ok(r) => r,
                Err(_) => audit::observe(
                    Err(ProviderError {
                        unavailable: false,
                        message: "timed out".into(),
                    }),
                    "gui",
                    "start_directory",
                    file!(),
                    line!(),
                ),
            };
            let _ = tx.send(Done::Directory {
                revision,
                session,
                result,
            });
            repaint();
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn command_completion_token_rules() {
        let t = |d: &str| token_at(d, d.len());
        assert!(matches!(t("gi"), Ok(Token::Command { ref text, .. }) if text == "gi"));
        assert!(
            matches!(t("ls -"), Ok(Token::Flag { ref command, ref text, .. }) if command == "ls" && text == "-")
        );
        assert!(
            matches!(t("cat /et"), Ok(Token::Path { ref text, ref span }) if text == "/et" && *span == (4..7))
        );
        assert!(
            matches!(t("./scr"), Ok(Token::Path { .. })),
            "path-like first word"
        );
        assert!(matches!(t("vim ../a"), Ok(Token::Path { .. })));
        assert!(
            matches!(t("vim notes"), Ok(Token::Path { .. })),
            "bare relative argument"
        );
        assert!(matches!(t("ls "), Ok(Token::Path { ref text, .. }) if text.is_empty()));
        for bad in [
            "echo 'a",
            "echo \"a",
            "echo a\\ b",
            "echo $HO",
            "ls | gr",
            "ls; ca",
            "cat <in",
            "ls *.t",
            "echo $(ls",
            "cat ~bob/x",
            "A=1 ls",
        ] {
            assert_eq!(t(bad), Err(NoToken::Unsupported), "{bad}");
        }
        assert_eq!(
            t("echo\u{1b}x"),
            Err(NoToken::Unsupported),
            "control characters"
        );
        assert!(
            matches!(t("cat ~/x"), Ok(Token::Path { ref text, .. }) if text == "~/x"),
            "home-relative"
        );
        assert!(
            matches!(t("~"), Ok(Token::Path { .. })),
            "a lone ~ is a path"
        );
        assert_eq!(t("echo one\necho tw"), Err(NoToken::Multiline));
        assert_eq!(token_at("lsx -l", 1), Err(NoToken::MidWord));
        
        assert_eq!(token_at("cat é", 5), Err(NoToken::MidWord));
        assert!(matches!(token_at("cd ü/é", 4), Err(NoToken::MidWord)));
        
        let tok = t("cat dé").unwrap();
        assert_eq!(tok.span(), &(4..7));
        assert_eq!(tok.text(), "dé");
    }

    #[test]
    fn command_completion_catalog_and_history_candidates() {
        let history = ["git status", "git stash pop", "gitk", "ls -la\nls"];
        let (_, c) = local_candidates("git st", 6, &mut history.iter().copied());
        let inserts: Vec<_> = c.iter().map(|c| c.insert.as_str()).collect();
        assert_eq!(
            inserts,
            ["git status", "git stash pop"],
            "history replaces the whole draft"
        );
        assert!(c
            .iter()
            .all(|c| c.span == (0..6) && c.source == Source::History));

        let (_, c) = local_candidates("sy", 2, &mut std::iter::empty());
        
        
        assert_eq!(
            c.iter().map(|c| c.insert.as_str()).collect::<Vec<_>>(),
            ["systemctl", "rsync"]
        );
        assert_eq!(c[0].provenance(), CATALOG_PROVENANCE);

        let (_, c) = local_candidates("ls -l", 5, &mut std::iter::empty());
        assert!(
            c.is_empty(),
            "-l is complete and nothing longer starts with it"
        );
        let (_, c) = local_candidates("tail -", 6, &mut std::iter::empty());
        assert_eq!(
            c.iter().map(|c| c.insert.as_str()).collect::<Vec<_>>(),
            ["-F", "-f", "-n"]
        );
        assert!(c.iter().all(|c| c.kind == Kind::Flag && c.span == (5..6)));
        let (_, c) = local_candidates("mytool -", 8, &mut std::iter::empty());
        assert!(c.is_empty(), "no invented flags for unknown commands");
        
        let (tok, c) = local_candidates("echo 'a", 7, &mut ["echo 'a b'"].into_iter());
        assert_eq!(tok, Err(NoToken::Unsupported));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn command_completion_fuzzy_ranking_and_edges() {
        let ranked = |q: &str, items: &[&str]| -> Vec<String> {
            let pattern = fuzzy_pattern(q);
            let mut matcher = Matcher::new(Config::DEFAULT);
            pattern
                .match_list(items.iter().copied(), &mut matcher)
                .into_iter()
                .map(|(s, _)| s.to_string())
                .collect()
        };

        
        let mut got = ranked("gst", &["git status", "cat", "ghost"]);
        got.sort_unstable();
        assert_eq!(got, ["ghost", "git status"]);
        assert_eq!(
            ranked("sy", &["rsync", "systemctl"]),
            ["systemctl", "rsync"]
        );
        
        assert_eq!(ranked("sys", &["Systemctl"]), ["Systemctl"]);
        
        assert_eq!(ranked("dé", &["dérive", "depart"]), ["dérive"]);
        
        assert_eq!(ranked("", &["b", "a", "c"]), ["b", "a", "c"]);
        
        let long = "x".repeat(4096);
        let _ = ranked(&long, &["x", "xy", "y"]);
    }

    #[test]
    fn command_completion_path_queries_and_selection() {
        assert_eq!(
            path_query("/etc/ss", None, None),
            Ok(PathQuery {
                directory: "/etc/".into(),
                head: "/etc/".into(),
                prefix: "ss".into()
            })
        );
        assert_eq!(path_query("/", None, None).unwrap().directory, "/");
        assert_eq!(
            path_query("src/ma", None, Some("/home/u")),
            Err(PathProblem::NoDirectory),
            "relative needs the shell's directory"
        );
        let q = path_query("src/ma", Some("/home/u"), None).unwrap();
        assert_eq!(
            (q.directory.as_str(), q.head.as_str(), q.prefix.as_str()),
            ("/home/u/src", "src/", "ma")
        );
        let q = path_query("../x", Some("/home/u/"), None).unwrap();
        assert_eq!(q.directory, "/home/u/..");
        let q = path_query("no", Some("/srv"), None).unwrap();
        assert_eq!((q.directory.as_str(), q.head.as_str()), ("/srv", ""));
        
        assert_eq!(path_query("~/.ss", None, None), Err(PathProblem::NoHome));
        let q = path_query("~/src/ma", None, Some("/home/u")).unwrap();
        assert_eq!(
            (q.directory.as_str(), q.head.as_str(), q.prefix.as_str()),
            ("/home/u/src", "~/src/", "ma")
        );
        let q = path_query("~/", None, Some("/home/u")).unwrap();
        assert_eq!(
            (q.directory.as_str(), q.head.as_str(), q.prefix.as_str()),
            ("/home/u", "~/", "")
        );
        let q = path_query("~", None, Some("/home/u")).unwrap();
        assert_eq!(
            (q.directory.as_str(), q.head.as_str(), q.prefix.as_str()),
            ("/home/u", "~/", "")
        );

        let l = |n: &str, d: bool| Listed {
            name: n.into(),
            directory: d,
        };
        let (keep, truncated) = select_paths(
            vec![
                l("notes.txt", false),
                l("nodes", true),
                l("no space", false),
                l("no\u{7}bell", false),
                l(".nohidden", false),
                l("näme", false),
                l("other", true),
            ],
            "n",
        );
        assert!(!truncated);
        
        assert_eq!(
            keep.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["nodes", "notes.txt", "näme"],
            "dirs first, then name; quoting/control names skipped"
        );
        let (keep, _) = select_paths(vec![l(".bashrc", false), l("b", false)], ".");
        assert_eq!(keep.len(), 1, "dot names only for a dot prefix");
        let many: Vec<_> = (0..250).map(|i| l(&format!("f{i:03}"), false)).collect();
        let (keep, truncated) = select_paths(many, "f");
        assert_eq!(keep.len(), MAX_PATHS);
        assert!(truncated);

        let q = path_query("src/ma", Some("/h"), None).unwrap();
        let c = path_candidates(&[l("main.rs", false), l("macros", true)], &q, &(4..10));
        assert_eq!(c[0].insert, "src/main.rs");
        assert_eq!(c[1].insert, "src/macros/");
    }

    #[test]
    fn command_completion_never_replaces_outside_its_span() {
        let draft = "cat src/ma --x";
        let c = Candidate {
            kind: Kind::Path,
            source: Source::Sftp,
            insert: "src/main.rs".into(),
            span: 4..10,
            directory: false,
        };
        let (out, caret) = apply(draft, &c, "src/ma").unwrap();
        assert_eq!(out, "cat src/main.rs --x");
        assert_eq!(&out[..4], &draft[..4]);
        assert_eq!(&out[caret..], &draft[10..]);
        assert_eq!(
            apply("cat src/mb --x", &c, "src/ma"),
            None,
            "span holds other text: stale"
        );
        assert_eq!(apply("cat", &c, "src/ma"), None, "span past the end: stale");
        let u = Candidate { span: 1..2, ..c };
        assert_eq!(apply("é", &u, "x"), None, "not a char boundary");
    }

    type Gate = tokio::sync::oneshot::Sender<Result<Vec<Listed>, ProviderError>>;

    
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        gates: Mutex<Vec<Gate>>,
        canonical: Mutex<Option<Result<String, ProviderError>>>,
    }

    impl DirectoryProvider for Arc<Fake> {
        fn canonicalize(&self, path: String) -> BoxFuture<Result<String, ProviderError>> {
            let r = self
                .canonical
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(Ok(format!("/abs/{path}")));
            Box::pin(async move { r })
        }
        fn list(&self, path: String) -> BoxFuture<Result<Vec<Listed>, ProviderError>> {
            self.calls.lock().unwrap().push(path);
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.gates.lock().unwrap().push(tx);
            Box::pin(async move { rx.await.unwrap_or(Ok(Vec::new())) })
        }
    }

    fn setup() -> (tokio::runtime::Runtime, Arc<Fake>, PathLookup) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let fake = Arc::new(Fake::default());
        let lookup = PathLookup::new(Arc::new(fake.clone()), rt.handle().clone(), Arc::new(|| {}));
        (rt, fake, lookup)
    }

    fn stamp(rev: u64, token: &str) -> Stamp {
        Stamp {
            session: 0,
            draft_revision: rev,
            directory_revision: 0,
            cursor: 4 + token.len(),
            span: 4..4 + token.len(),
            token: token.into(),
        }
    }

    fn query(prefix: &str) -> PathQuery {
        PathQuery {
            directory: "/d".into(),
            head: "/d/".into(),
            prefix: prefix.into(),
        }
    }

    fn settle(lookup: &mut PathLookup, now: Instant, current: &dyn Fn(&Stamp) -> bool) {
        for _ in 0..200 {
            lookup.poll(now, current);
            std::thread::sleep(Duration::from_millis(2));
            if !lookup.in_flight() && lookup.pending.is_none() {
                break;
            }
        }
    }

    
    
    fn calls_reach(fake: &Fake, n: usize) {
        let end = Instant::now() + Duration::from_secs(5);
        while fake.calls.lock().unwrap().len() < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn release(fake: &Fake, names: &[&str]) {
        let gate = fake.gates.lock().unwrap().remove(0);
        let _ = gate.send(Ok(names
            .iter()
            .map(|n| Listed {
                name: n.to_string(),
                directory: false,
            })
            .collect()));
    }

    #[test]
    fn command_completion_debounces_and_coalesces_to_one_in_flight_and_latest_pending() {
        let (_rt, fake, mut lookup) = setup();
        let t0 = Instant::now();
        lookup.request(stamp(1, "/d/a"), query("a"), t0);
        lookup.request(
            stamp(2, "/d/ab"),
            query("ab"),
            t0 + Duration::from_millis(50),
        );
        lookup.poll(t0 + Duration::from_millis(100), &|_| true);
        assert!(
            fake.calls.lock().unwrap().is_empty(),
            "still within the debounce"
        );
        lookup.poll(t0 + Duration::from_millis(210), &|_| true);
        calls_reach(&fake, 1);
        assert_eq!(
            fake.calls.lock().unwrap().len(),
            1,
            "one listing for both edits"
        );
        
        lookup.request(
            stamp(3, "/d/abc"),
            query("abc"),
            t0 + Duration::from_millis(220),
        );
        lookup.request(
            stamp(4, "/d/abcd"),
            query("abcd"),
            t0 + Duration::from_millis(230),
        );
        lookup.poll(t0 + Duration::from_secs(1), &|_| true);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(fake.calls.lock().unwrap().len(), 1, "never two in flight");
        release(&fake, &["abcde"]);
        
        settle(&mut lookup, t0 + Duration::from_secs(1), &|s| {
            s.draft_revision == 4
        });
        std::thread::sleep(Duration::from_millis(20));
        lookup.poll(t0 + Duration::from_secs(1), &|s| s.draft_revision == 4);
        calls_reach(&fake, 2);
        assert_eq!(
            fake.calls.lock().unwrap().len(),
            2,
            "the latest pending request ran next"
        );
        assert!(lookup.ready.is_none(), "stale arrival not shown");
        release(&fake, &["abcde", "abcdz", "x"]);
        settle(&mut lookup, t0 + Duration::from_secs(1), &|s| {
            s.draft_revision == 4
        });
        let (s, c) = lookup.ready.clone().expect("current listing shown");
        assert_eq!(s.draft_revision, 4);
        assert_eq!(
            c.iter().map(|c| c.insert.as_str()).collect::<Vec<_>>(),
            ["/d/abcde", "/d/abcdz"]
        );
    }

    #[test]
    fn command_completion_caches_eight_directories_for_five_seconds() {
        let (_rt, fake, mut lookup) = setup();
        let t0 = Instant::now();
        lookup.request(stamp(1, "/d/a"), query("a"), t0);
        lookup.poll(t0 + DEBOUNCE, &|_| true);
        calls_reach(&fake, 1);
        release(&fake, &["a1"]);
        settle(&mut lookup, t0 + DEBOUNCE, &|_| true);
        assert_eq!(lookup.cache.len(), 1);
        
        lookup.request(stamp(2, "/d/a"), query("a"), t0 + Duration::from_secs(2));
        assert_eq!(lookup.ready.as_ref().unwrap().0.draft_revision, 2);
        assert!(lookup.pending.is_none());
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
        
        lookup.request(stamp(3, "/d/a"), query("a"), t0 + Duration::from_secs(6));
        assert!(lookup.pending.is_some());
        lookup.pending = None;
        for i in 0..12 {
            lookup.cache.push_front(CacheEntry {
                directory: format!("/x{i}"),
                prefix: String::new(),
                at: t0,
                listed: Arc::default(),
                truncated: false,
            });
            lookup.cache.truncate(CACHE_ENTRIES);
        }
        assert_eq!(lookup.cache.len(), CACHE_ENTRIES);
    }

    #[test]
    fn command_completion_timeout_denied_sftp_and_retry() {
        let (_rt, fake, mut lookup) = setup();
        let t0 = Instant::now();
        lookup.timeout = Duration::from_millis(100);
        lookup.request(stamp(1, "/d/a"), query("a"), t0);
        lookup.poll(t0 + DEBOUNCE, &|_| true);
        
        let deadline = Instant::now() + Duration::from_secs(10);
        while lookup.status != PathStatus::TimedOut && Instant::now() < deadline {
            lookup.poll(t0 + DEBOUNCE, &|_| true);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(lookup.status, PathStatus::TimedOut);
        assert!(!lookup.in_flight());
        fake.gates.lock().unwrap().clear();

        
        let (_rt2, fake2, mut lookup2) = setup();
        lookup2.request(stamp(1, "/d/a"), query("a"), t0);
        lookup2.poll(t0 + DEBOUNCE, &|_| true);
        calls_reach(&fake2, 1);
        let gate = fake2.gates.lock().unwrap().remove(0);
        let _ = gate.send(Err(ProviderError {
            unavailable: true,
            message: "SFTP unavailable: denied".into(),
        }));
        settle(&mut lookup2, t0 + DEBOUNCE, &|_| true);
        assert!(matches!(lookup2.status, PathStatus::Unavailable(ref m) if m.contains("denied")));
        lookup2.request(stamp(2, "/d/ab"), query("ab"), t0 + Duration::from_secs(1));
        lookup2.poll(t0 + Duration::from_secs(2), &|_| true);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            fake2.calls.lock().unwrap().len(),
            1,
            "no retries by themselves"
        );
        lookup2.retry(t0 + Duration::from_secs(3));
        lookup2.poll(t0 + Duration::from_secs(3), &|_| true);
        calls_reach(&fake2, 2);
        assert_eq!(fake2.calls.lock().unwrap().len(), 2, "Retry asks again");
    }

    #[test]
    fn command_completion_session_change_and_close_cancel_in_flight_work() {
        let (_rt, fake, mut lookup) = setup();
        let t0 = Instant::now();
        lookup.request(stamp(1, "/d/a"), query("a"), t0);
        lookup.poll(t0 + DEBOUNCE, &|_| true);
        calls_reach(&fake, 1);
        assert!(lookup.in_flight());
        lookup.invalidate_session();
        assert!(!lookup.in_flight() && lookup.cache.is_empty());
        
        for gate in fake.gates.lock().unwrap().drain(..) {
            let _ = gate.send(Ok(vec![Listed {
                name: "a1".into(),
                directory: false,
            }]));
        }
        settle(&mut lookup, t0 + DEBOUNCE, &|_| true);
        assert!(lookup.ready.is_none());

        lookup.request(
            Stamp {
                session: 1,
                ..stamp(2, "/d/a")
            },
            query("a"),
            t0,
        );
        lookup.poll(t0 + DEBOUNCE, &|_| true);
        calls_reach(&fake, 1);
        let handle_finished = {
            let (_, h) = lookup.in_flight.as_ref().unwrap();
            h.is_finished()
        };
        assert!(!handle_finished);
        drop(lookup);
        let end = Instant::now() + Duration::from_secs(5);
        while !fake.gates.lock().unwrap().iter().all(|g| g.is_closed()) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            fake.gates.lock().unwrap().iter().all(|g| g.is_closed()),
            "close aborted the listing"
        );
    }

    #[test]
    fn command_completion_directory_resolves_and_validates_with_revisions() {
        let (_rt, fake, mut lookup) = setup();
        let t0 = Instant::now();
        lookup.set_directory("/srv".into(), t0, false);
        assert_eq!(lookup.directory, DirectoryStatus::Checking);
        settle_dir(&mut lookup, t0);
        assert_eq!(lookup.resolved_directory(), Some("/abs//srv"));
        
        lookup.set_directory("~/x".into(), t0, false);
        settle_dir(&mut lookup, t0);
        assert_eq!(lookup.resolved_directory(), Some("/abs//abs/./x"));
        lookup.clear_directory();
        assert_eq!(lookup.resolved_directory(), None);
        
        *fake.canonical.lock().unwrap() = Some(Err(ProviderError {
            unavailable: false,
            message: "no such directory".into(),
        }));
        lookup.set_directory("/nope".into(), t0, true);
        lookup.poll(t0, &|_| true);
        assert_eq!(lookup.directory, DirectoryStatus::Checking, "debounced");
        settle_dir(&mut lookup, t0 + DEBOUNCE);
        assert!(
            matches!(lookup.directory, DirectoryStatus::Invalid(ref m) if m.contains("no such"))
        );
        assert_eq!(
            lookup.resolved_directory(),
            None,
            "relative completion waits for a valid directory"
        );
    }

    #[test]
    fn command_completion_proc_cwd_only_for_the_foreground_shell() {
        let stat = |pgrp: i32, tpgid: i32| {
            format!("4242 (ba sh) S 1 {pgrp} 4242 34816 {tpgid} 4194560 0 0").into_bytes()
        };
        assert!(
            owns_terminal(&stat(4242, 4242)),
            "the shell reads the prompt"
        );
        assert!(
            !owns_terminal(&stat(4242, 5000)),
            "a child (sudo, ssh, a nested shell) has the terminal"
        );
        assert!(!owns_terminal(&stat(4242, -1)), "no terminal");
        assert!(!owns_terminal(b"garbage"));

        struct Proc(Vec<u8>);
        impl DirectoryProvider for Proc {
            fn canonicalize(&self, path: String) -> BoxFuture<Result<String, ProviderError>> {
                Box::pin(async move {
                    if path == "/proc/4242/cwd" {
                        Ok("/srv/app".into())
                    } else {
                        Err(ProviderError {
                            unavailable: false,
                            message: "no".into(),
                        })
                    }
                })
            }
            fn list(&self, _: String) -> BoxFuture<Result<Vec<Listed>, ProviderError>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn read(&self, path: String) -> BoxFuture<Result<Vec<u8>, ProviderError>> {
                let stat = self.0.clone();
                Box::pin(async move {
                    if path == "/proc/4242/stat" {
                        Ok(stat)
                    } else {
                        Err(ProviderError {
                            unavailable: false,
                            message: "no".into(),
                        })
                    }
                })
            }
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let t0 = Instant::now();
        let mut lookup = PathLookup::new(
            Arc::new(Proc(stat(4242, 4242))),
            rt.handle().clone(),
            Arc::new(|| {}),
        );
        lookup.set_directory_proc(4242, t0);
        settle_dir(&mut lookup, t0);
        assert_eq!(lookup.resolved_directory(), Some("/srv/app"));
        let mut lookup = PathLookup::new(
            Arc::new(Proc(stat(4242, 5000))),
            rt.handle().clone(),
            Arc::new(|| {}),
        );
        lookup.set_directory_proc(4242, t0);
        settle_dir(&mut lookup, t0);
        assert!(
            matches!(lookup.directory, DirectoryStatus::Invalid(ref m) if m.contains("foreground")),
            "{:?}",
            lookup.directory
        );
    }

    fn settle_dir(lookup: &mut PathLookup, now: Instant) {
        for _ in 0..200 {
            lookup.poll(now, &|_| true);
            if lookup.directory != DirectoryStatus::Checking {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

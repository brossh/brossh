












use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use russh::keys::ssh_key::known_hosts::{Entry, HostPatterns, Marker};
use russh::keys::ssh_key::{certificate::CertType, Certificate};
use russh::keys::{HashAlg, PublicKey};

use crate::challenge::HostKeyPrompt;
use crate::error::{Result, TransportError};


#[derive(Clone, PartialEq, Eq, Default)]
pub enum HostKeyPolicy {

    #[default]
    TrustOnFirstUse,

    Strict,





    AcceptChanged { fingerprint: String },


    Ask(HostKeyPrompt),
    AcceptAll,
}

impl fmt::Debug for HostKeyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostKeyPolicy::TrustOnFirstUse => f.write_str("TrustOnFirstUse"),
            HostKeyPolicy::Strict => f.write_str("Strict"),
            HostKeyPolicy::AcceptChanged { fingerprint } => {
                write!(f, "AcceptChanged({fingerprint})")
            }
            HostKeyPolicy::Ask(p) => write!(f, "Ask({p:?})"),
            HostKeyPolicy::AcceptAll => f.write_str("AcceptAll"),
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {

    Known,

    Unknown,


    Changed { expected: Vec<String> },
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerdict {
    Trusted,
    Learned,

    AcceptedOnce,

    Declined {
        host: String,
        presented: String,
        timed_out: bool,
    },
    Mismatch {
        host: String,
        expected: String,
        presented: String,
    },
    UnknownRefused {
        host: String,
        presented: String,
    },
    StoreFailed(String),
}

impl HostKeyVerdict {
    pub fn accepted(&self) -> bool {
        matches!(
            self,
            HostKeyVerdict::Trusted | HostKeyVerdict::Learned | HostKeyVerdict::AcceptedOnce
        )
    }
}

#[derive(Debug, Clone)]
enum Line {
    Entry {
        host: String,
        key: PublicKey,
    },

    CertAuthority {
        host: String,
        key: PublicKey,
        raw: String,
    },
    Opaque(String),
}


pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}


pub fn host_pattern(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_ascii_lowercase()
    } else {
        format!("[{}]:{}", host.to_ascii_lowercase(), port)
    }
}

#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    path: Option<PathBuf>,
    lines: Vec<Line>,
}


#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KnownHostId {
    pub host_pattern: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KnownHostEntry {
    pub id: KnownHostId,
    pub host: String,
    pub port: Option<u16>,
    pub algorithm: String,
    pub bits: Option<u32>,
    pub sha256: String,
    pub md5: String,
    pub bubblebabble: String,

    #[serde(default)]
    pub is_certificate_authority: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportReport {
    pub added: usize,
    pub duplicates: usize,
}



#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KnownHostsOperation {
    List,
    Import {
        text: String,
    },
    ImportFile {
        path: PathBuf,
    },
    Remove {
        id: KnownHostId,
    },
    Modify {
        id: KnownHostId,
        host: String,
    },
    Export {
        ids: Vec<KnownHostId>,
    },
    ExportFile {
        ids: Vec<KnownHostId>,
        path: PathBuf,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KnownHostsOutput {
    Listed {
        entries: Vec<KnownHostEntry>,
        unsupported_lines: usize,
    },
    Imported(ImportReport),
    Removed {
        removed: bool,
    },
    Modified {
        modified: bool,
    },
    Exported {
        text: String,
    },
    Written {
        entries: usize,
    },
}

impl KnownHosts {


    pub fn reconcile_aliases(&mut self, host: &str, port: u16, dry_run: bool) -> Result<usize> {
        let canonical = vault_core::canonical_host(host);
        let mut keys = std::collections::BTreeMap::new();
        for line in &self.lines {
            if let Line::Entry { host, key } = line {
                if endpoint(host).is_some_and(|(name, p)| {
                    p == port && vault_core::canonical_host(&name) == canonical
                }) {
                    keys.insert(fingerprint(key), key.clone());
                }
            }
        }
        if !dry_run {
            let mut candidate = self.clone();
            let mut patterns = vec![format!("[{canonical}]:{port}")];
            if port == 22 {
                patterns.push(host_pattern(&canonical, port));
            }
            for pattern in patterns {
                for key in keys.values() {
                    if !candidate.lines.iter().any(|l| matches!(l, Line::Entry { host, key: existing } if host == &pattern && fingerprint(existing) == fingerprint(key))) {
                        candidate.lines.push(Line::Entry { host: pattern.clone(), key: key.clone() });
                    }
                }
            }
            audit::observe(
                candidate.save(),
                "connection",
                "reconcile_aliases",
                file!(),
                line!(),
            )?;
            *self = candidate;
        }
        Ok(keys.len())
    }


    pub fn in_memory() -> Self {
        Self::default()
    }


    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let text = match audit::observe(
            fs::read_to_string(&path),
            "connection",
            "open",
            file!(),
            line!(),
        ) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(source) => {
                return audit::observe(
                    Err(TransportError::KnownHostsIo {
                        path: path.display().to_string(),
                        source,
                    }),
                    "connection",
                    "open",
                    file!(),
                    line!(),
                )
            }
        };
        let mut store = audit::observe(Self::parse(&text), "connection", "open", file!(), line!())?;
        store.path = Some(path);
        Ok(store)
    }


    pub fn parse(text: &str) -> Result<Self> {
        let mut lines = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                lines.push(Line::Opaque(raw.to_string()));
                continue;
            }
            let normalized = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
            let entry = match normalized.parse::<Entry>() {
                Ok(entry) => entry,
                Err(_) if trimmed.starts_with('|') || trimmed.starts_with('@') => {
                    lines.push(Line::Opaque(raw.to_string()));
                    continue;
                }
                Err(e) => {
                    return audit::observe(
                        Err(TransportError::KnownHostsFormat {
                            line: idx + 1,
                            reason: format!("expected '<host> <algorithm> <key>': {e}"),
                        }),
                        "connection",
                        "parse",
                        file!(),
                        line!(),
                    )
                }
            };

            if entry.marker() == Some(&Marker::CertAuthority) {
                if let HostPatterns::Patterns(hosts) = entry.host_patterns() {
                    lines.push(Line::CertAuthority {
                        host: hosts.join(",").to_ascii_lowercase(),
                        key: entry.public_key().clone(),
                        raw: raw.to_string(),
                    });
                } else {
                    lines.push(Line::Opaque(raw.to_string()));
                }
                continue;
            }
            let HostPatterns::Patterns(hosts) = entry.host_patterns() else {
                lines.push(Line::Opaque(raw.to_string()));
                continue;
            };
            if entry.marker().is_some() {
                lines.push(Line::Opaque(raw.to_string()));
                continue;
            }
            for host in hosts.iter().filter(|h| !h.is_empty()) {
                lines.push(Line::Entry {
                    host: host.to_ascii_lowercase(),
                    key: entry.public_key().clone(),
                });
            }
        }
        Ok(Self { path: None, lines })
    }


    pub fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            match line {
                Line::Opaque(s) | Line::CertAuthority { raw: s, .. } => out.push_str(s),
                Line::Entry { host, key } => {
                    let mut k = key.clone();
                    k.set_comment("");
                    let encoded = k.to_openssh().unwrap_or_default();
                    out.push_str(host);
                    out.push(' ');
                    out.push_str(encoded.trim());
                }
            }
            out.push('\n');
        }
        out
    }

    fn entries_for<'a>(&'a self, pattern: &'a str) -> impl Iterator<Item = &'a PublicKey> + 'a {
        self.lines.iter().filter_map(move |l| match l {
            Line::Entry { host, key } if same_endpoint(host, pattern) => Some(key),
            _ => None,
        })
    }


    pub fn check(&self, host: &str, port: u16, key: &PublicKey) -> HostKeyStatus {
        let pattern = host_pattern(host, port);
        let presented = fingerprint(key);
        let mut expected = Vec::new();
        for known in self.entries_for(&pattern) {
            let fp = fingerprint(known);
            if fp == presented {
                return HostKeyStatus::Known;
            }
            expected.push(fp);
        }
        if expected.is_empty() {
            HostKeyStatus::Unknown
        } else {
            HostKeyStatus::Changed { expected }
        }
    }


    pub fn check_certificate(&self, host: &str, _port: u16, cert: &Certificate) -> HostKeyStatus {
        let now = audit::observe(
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH),
            "connection",
            "check_certificate",
            file!(),
            line!(),
        );
        let Ok(now) = now else {
            return HostKeyStatus::Unknown;
        };
        if cert.cert_type() != CertType::Host
            || now.as_secs() < cert.valid_after()
            || now.as_secs() >= cert.valid_before()
            || !cert.critical_options().is_empty()
            || (!cert.valid_principals().is_empty()
                && !cert
                    .valid_principals()
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(host)))
            || audit::observe(
                cert.verify_signature(),
                "connection",
                "check_certificate",
                file!(),
                line!(),
            )
            .is_err()
        {
            return HostKeyStatus::Unknown;
        }
        let hostname = host.to_ascii_lowercase();
        if self.lines.iter().any(|line| {
            let Line::CertAuthority {
                host: ca_pattern,
                key,
                ..
            } = line
            else {
                return false;
            };
            key.key_data() == cert.signature_key()
                && matches_host_patterns(ca_pattern, &hostname)
        }) {
            HostKeyStatus::Known
        } else {
            HostKeyStatus::Unknown
        }
    }

    pub fn fingerprints(&self, host: &str, port: u16) -> Vec<String> {
        let pattern = host_pattern(host, port);
        self.entries_for(&pattern)
            .map(fingerprint)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }



    pub fn learn(&mut self, host: &str, port: u16, key: &PublicKey) -> Result<()> {
        match self.check(host, port, key) {
            HostKeyStatus::Known => Ok(()),
            HostKeyStatus::Unknown => {
                self.lines.push(Line::Entry {
                    host: host_pattern(host, port),
                    key: key.clone(),
                });
                Ok(())
            }
            HostKeyStatus::Changed { expected } => audit::observe(
                Err(TransportError::HostKeyMismatch {
                    host: format!("{host}:{port}"),
                    expected: expected.join(", "),
                    presented: fingerprint(key),
                }),
                "connection",
                "learn",
                file!(),
                line!(),
            ),
        }
    }


    pub fn accept_new(&mut self, host: &str, port: u16, key: &PublicKey) {
        self.forget(host, port);
        self.lines.push(Line::Entry {
            host: host_pattern(host, port),
            key: key.clone(),
        });
    }


    pub fn forget(&mut self, host: &str, port: u16) -> usize {
        let pattern = host_pattern(host, port);
        let before = self.lines.len();
        self.lines
            .retain(|l| !matches!(l, Line::Entry { host, .. } if same_endpoint(host, &pattern)));
        before - self.lines.len()
    }



    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let io_err = |source| TransportError::KnownHostsIo {
            path: path.display().to_string(),
            source,
        };
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                audit::observe(
                    audit::observe(
                        fs::create_dir_all(dir).map_err(io_err),
                        "connection",
                        "save",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "save",
                    file!(),
                    line!(),
                )?;
            }
        }
        audit::observe(
            write_atomic(path, self.render().as_bytes()).map_err(io_err),
            "connection",
            "save",
            file!(),
            line!(),
        )
    }



    pub fn record_answered(&mut self, host: &str, port: u16, key: &PublicKey) -> HostKeyVerdict {
        if let Err(e) = audit::observe(
            self.learn(host, port, key),
            "connection",
            "record_answered",
            file!(),
            line!(),
        ) {
            return HostKeyVerdict::StoreFailed(e.to_string());
        }
        match audit::observe(
            self.save(),
            "connection",
            "record_answered",
            file!(),
            line!(),
        ) {
            Ok(()) => HostKeyVerdict::Learned,
            Err(e) => HostKeyVerdict::StoreFailed(e.to_string()),
        }
    }



    pub fn verify(
        &mut self,
        host: &str,
        port: u16,
        key: &PublicKey,
        policy: &HostKeyPolicy,
    ) -> HostKeyVerdict {
        let presented = fingerprint(key);
        let host_id = format!("{host}:{port}");
        let status = self.check(host, port, key);
        let record = |store: &mut Self, replace: bool| {
            if replace {
                store.accept_new(host, port, key);
            } else if let Err(e) = audit::observe(
                store.learn(host, port, key),
                "connection",
                "verify",
                file!(),
                line!(),
            ) {
                return HostKeyVerdict::StoreFailed(e.to_string());
            }
            match audit::observe(store.save(), "connection", "verify", file!(), line!()) {
                Ok(()) => HostKeyVerdict::Learned,
                Err(e) => HostKeyVerdict::StoreFailed(e.to_string()),
            }
        };
        match (status, policy) {
            (HostKeyStatus::Known, _) => HostKeyVerdict::Trusted,
            (_, HostKeyPolicy::AcceptChanged { fingerprint }) if *fingerprint == presented => {
                record(self, true)
            }
            (HostKeyStatus::Unknown, HostKeyPolicy::TrustOnFirstUse | HostKeyPolicy::AcceptAll) => record(self, false),


            (HostKeyStatus::Unknown, _) => HostKeyVerdict::UnknownRefused {
                host: host_id,
                presented,
            },
            (HostKeyStatus::Changed { .. }, HostKeyPolicy::AcceptAll) => record(self, true),
            (HostKeyStatus::Changed { expected }, _) => HostKeyVerdict::Mismatch {
                host: host_id,
                expected: expected.join(", "),
                presented,
            },
        }
    }
}

const MAX_IMPORT_BYTES: u64 = 8 * 1024 * 1024;

fn endpoint(pattern: &str) -> Option<(String, u16)> {
    if pattern
        .chars()
        .any(|c| c.is_whitespace() || "*?!,|@".contains(c))
    {
        return None;
    }
    let address = if pattern.starts_with('[') {
        let (host, port) = audit::observe(
            audit::observe(
                pattern.strip_prefix('['),
                "connection",
                "endpoint",
                file!(),
                line!(),
            )?
            .split_once("]:"),
            "connection",
            "endpoint",
            file!(),
            line!(),
        )?;
        let port: u16 = audit::observe(
            port.parse().ok(),
            "connection",
            "endpoint",
            file!(),
            line!(),
        )?;
        if port == 0 {
            return None;
        }

        let target = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        audit::observe(
            crate::parse_host_port(&target).ok(),
            "connection",
            "endpoint",
            file!(),
            line!(),
        )?
    } else {
        let target = if pattern.contains(':') {
            format!("[{pattern}]:22")
        } else {
            format!("{pattern}:22")
        };
        audit::observe(
            crate::parse_host_port(&target).ok(),
            "connection",
            "endpoint",
            file!(),
            line!(),
        )?
    };
    Some((address.host, address.port))
}



fn same_endpoint(a: &str, b: &str) -> bool {
    match (endpoint(a), endpoint(b)) {
        (Some((a, ap)), Some((b, bp))) => {
            ap == bp && vault_core::canonical_host(&a) == vault_core::canonical_host(&b)
        }
        _ => a == b,
    }
}

fn matches_host_patterns(patterns: &str, host: &str) -> bool {
    let mut matched = false;
    for pattern in patterns.split(',') {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pattern),
        };
        if wildcard_match(pattern.as_bytes(), host.as_bytes()) {
            if negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

fn wildcard_match(pattern: &[u8], host: &[u8]) -> bool {
    let (mut p, mut h, mut star, mut retry) = (0, 0, None, 0);
    while h < host.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == host[h]) {
            p += 1;
            h += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = h;
        } else if let Some(s) = star {
            retry += 1;
            h = retry;
            p = s + 1;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn line_id(host: &str, key: &PublicKey) -> KnownHostId {
    KnownHostId {
        host_pattern: host.into(),
        fingerprint: fingerprint(key),
    }
}

fn file_error(path: &Path, source: io::Error) -> TransportError {
    TransportError::KnownHostsIo {
        path: path.display().to_string(),
        source,
    }
}



fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    for _ in 0..32 {
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".brossh-known-hosts-{}-{serial}.tmp",
            std::process::id()
        ));
        let mut file = match audit::observe(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary),
            "connection",
            "write_atomic",
            file!(),
            line!(),
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return audit::observe(Err(error), "connection", "write_atomic", file!(), line!())
            }
        };
        let result = (|| {
            audit::observe(
                file.write_all(bytes),
                "connection",
                "write_atomic",
                file!(),
                line!(),
            )?;
            audit::observe(
                file.sync_all(),
                "connection",
                "write_atomic",
                file!(),
                line!(),
            )?;
            drop(file);
            audit::observe(
                fs::rename(&temporary, path),
                "connection",
                "write_atomic",
                file!(),
                line!(),
            )?;
            audit::observe(
                fs::File::open(parent),
                "connection",
                "write_atomic",
                file!(),
                line!(),
            )?
            .sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return result;
    }
    audit::observe(
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create an exclusive staging file",
        )),
        "connection",
        "write_atomic",
        file!(),
        line!(),
    )
}

impl KnownHosts {
    fn management_error(&self, kind: io::ErrorKind, message: &str) -> TransportError {
        file_error(
            self.path.as_deref().unwrap_or(Path::new("<in-memory>")),
            io::Error::new(kind, message),
        )
    }

    fn export_ids(&self, ids: &[KnownHostId]) -> Result<String> {
        if ids.is_empty() {
            return Ok(self.render());
        }
        let mut selected = Self::in_memory();
        for id in ids {
            let matches: Vec<_> = self
                .lines
                .iter()
                .filter(|line| match line {
                    Line::Entry { host, key } => line_id(host, key) == *id,
                    Line::CertAuthority { host, key, .. } => line_id(host, key) == *id,
                    _ => false,
                })
                .cloned()
                .collect();
            if matches.is_empty() {
                return audit::observe(
                    Err(self.management_error(
                        io::ErrorKind::NotFound,
                        "selected host key no longer exists; refresh the selection",
                    )),
                    "connection",
                    "export_ids",
                    file!(),
                    line!(),
                );
            }
            selected.lines.extend(matches);
        }
        Ok(selected.render())
    }

    fn import_text(&mut self, text: &str) -> Result<ImportReport> {
        if text.len() as u64 > MAX_IMPORT_BYTES {
            return audit::observe(
                Err(self.management_error(io::ErrorKind::InvalidData, "import exceeds 8 MiB")),
                "connection",
                "import_text",
                file!(),
                line!(),
            );
        }


        for (index, line) in text.lines().enumerate() {
            let first = line.split_whitespace().next().unwrap_or_default();
            if !first.is_empty()
                && !first.starts_with('#')
                && (first.starts_with('|')
                    || first.starts_with('@')
                    || first.split(',').any(|host| endpoint(host).is_none()))
            {
                return audit::observe(Err(TransportError::KnownHostsFormat { line: index + 1, reason: "only literal OpenSSH host names/IPs and ports are supported; hashed hosts, patterns and marker policies cannot be imported".into() }), "connection", "import_text", file!(), line!());
            }
        }
        let imported = audit::observe(
            Self::parse(text),
            "connection",
            "import_text",
            file!(),
            line!(),
        )?;
        let mut candidate = self.clone();
        let mut report = ImportReport {
            added: 0,
            duplicates: 0,
        };
        for line in imported.lines {
            match line {
                Line::Entry { host, key } => {
                    let (name, port) = audit::observe(
                        endpoint(&host).ok_or_else(|| {
                            self.management_error(
                                io::ErrorKind::InvalidData,
                                "unsupported host pattern",
                            )
                        }),
                        "connection",
                        "import_text",
                        file!(),
                        line!(),
                    )?;


                    let host = host_pattern(&name, port);
                    let id = line_id(&host, &key);
                    if candidate.lines.iter().any(|line| matches!(line, Line::Entry { host, key } if line_id(host, key) == id)) {
                        report.duplicates += 1;
                        continue;
                    }
                    if candidate.check(&name, port, &key) == HostKeyStatus::Known {
                        report.duplicates += 1;
                        continue;
                    }

                    audit::observe(
                        candidate.learn(&name, port, &key),
                        "connection",
                        "import_text",
                        file!(),
                        line!(),
                    )?;
                    report.added += 1;
                }
                Line::Opaque(raw) if !raw.trim().is_empty() => {
                    if !candidate
                        .lines
                        .iter()
                        .any(|line| matches!(line, Line::Opaque(existing) if existing == &raw))
                    {
                        candidate.lines.push(Line::Opaque(raw));
                    }
                }
                Line::Opaque(_) | Line::CertAuthority { .. } => {}
            }
        }
        audit::observe(
            candidate.save(),
            "connection",
            "import_text",
            file!(),
            line!(),
        )?;
        *self = candidate;
        Ok(report)
    }

    pub fn manage(&mut self, operation: KnownHostsOperation) -> Result<KnownHostsOutput> {
        match operation {
            KnownHostsOperation::List => {
                let mut entries = Vec::new();
                let mut unsupported_lines = 0;
                for line in &self.lines {
                    match line {
                        Line::Entry { host, key } => {
                            let address = endpoint(host);
                            let (name, port) = address
                                .clone()
                                .map(|(name, port)| (name, Some(port)))
                                .unwrap_or((host.clone(), None));
                            if address.is_none() {
                                unsupported_lines += 1;
                            }
                            let facts = crate::challenge::HostKeyFacts::from_key(
                                &name,
                                port.unwrap_or(22),
                                key,
                            );
                            entries.push(KnownHostEntry {
                                id: line_id(host, key),
                                host: name,
                                port,
                                algorithm: facts.algorithm,
                                bits: facts.bits,
                                sha256: facts.sha256,
                                md5: facts.md5,
                                bubblebabble: facts.bubblebabble,
                                is_certificate_authority: false,
                            });
                        }
                        Line::CertAuthority { host, key, .. } => {
                            let facts = crate::challenge::HostKeyFacts::from_key(host, 22, key);
                            entries.push(KnownHostEntry {
                                id: line_id(host, key),
                                host: host.clone(),
                                port: None,
                                algorithm: "cert-authority".into(),
                                bits: None,
                                sha256: facts.sha256,
                                md5: facts.md5,
                                bubblebabble: facts.bubblebabble,
                                is_certificate_authority: true,
                            });
                        }
                        Line::Opaque(raw)
                            if !raw.trim().is_empty() && !raw.trim().starts_with('#') =>
                        {
                            unsupported_lines += 1
                        }
                        _ => {}
                    }
                }
                Ok(KnownHostsOutput::Listed {
                    entries,
                    unsupported_lines,
                })
            }
            KnownHostsOperation::Import { text } => {
                self.import_text(&text).map(KnownHostsOutput::Imported)
            }
            KnownHostsOperation::ImportFile { path } => {
                use std::io::Read;
                if !audit::observe(
                    audit::observe(
                        fs::symlink_metadata(&path).map_err(|error| file_error(&path, error)),
                        "connection",
                        "manage",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "manage",
                    file!(),
                    line!(),
                )?
                .file_type()
                .is_file()
                {
                    return audit::observe(
                        Err(file_error(
                            &path,
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "import source must be a regular file, not a link or special file",
                            ),
                        )),
                        "connection",
                        "manage",
                        file!(),
                        line!(),
                    );
                }
                let mut text = String::new();
                audit::observe(
                    audit::observe(
                        audit::observe(
                            audit::observe(
                                fs::File::open(&path).map_err(|error| file_error(&path, error)),
                                "connection",
                                "manage",
                                file!(),
                                line!(),
                            ),
                            "connection",
                            "manage",
                            file!(),
                            line!(),
                        )?
                        .take(MAX_IMPORT_BYTES + 1)
                        .read_to_string(&mut text)
                        .map_err(|error| file_error(&path, error)),
                        "connection",
                        "manage",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "manage",
                    file!(),
                    line!(),
                )?;
                self.import_text(&text).map(KnownHostsOutput::Imported)
            }
            KnownHostsOperation::Remove { id } => {
                let mut candidate = self.clone();
                let before = candidate.lines.len();
                candidate.lines.retain(|line| match line {
                    Line::Entry { host, key } => line_id(host, key) != id,
                    Line::CertAuthority { host, key, .. } => line_id(host, key) != id,
                    Line::Opaque(_) => true,
                });
                let removed = candidate.lines.len() != before;
                if removed {
                    audit::observe(candidate.save(), "connection", "manage", file!(), line!())?;
                    *self = candidate;
                }
                Ok(KnownHostsOutput::Removed { removed })
            }
            KnownHostsOperation::Modify { id, host } => {
                let mut candidate = self.clone();
                let mut modified = false;
                for line in &mut candidate.lines {
                    if let Line::Entry { host: h, key } = line {
                        if line_id(h, key).fingerprint == id.fingerprint {
                            *h = host.clone();
                            modified = true;
                            break;
                        }
                    }
                }
                if modified {
                    audit::observe(candidate.save(), "connection", "manage", file!(), line!())?;
                    *self = candidate;
                }
                Ok(KnownHostsOutput::Modified { modified })
            }
            KnownHostsOperation::Export { ids } => self
                .export_ids(&ids)
                .map(|text| KnownHostsOutput::Exported { text }),
            KnownHostsOperation::ExportFile { ids, path } => {
                use std::os::unix::fs::OpenOptionsExt;
                let text = audit::observe(
                    self.export_ids(&ids),
                    "connection",
                    "manage",
                    file!(),
                    line!(),
                )?;
                let entries =
                    audit::observe(Self::parse(&text), "connection", "manage", file!(), line!())?
                        .lines
                        .iter()
                        .filter(|line| matches!(line, Line::Entry { .. }))
                        .count();


                let mut file = audit::observe(
                    audit::observe(
                        fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&path)
                            .map_err(|error| file_error(&path, error)),
                        "connection",
                        "manage",
                        file!(),
                        line!(),
                    ),
                    "connection",
                    "manage",
                    file!(),
                    line!(),
                )?;
                let result = file
                    .write_all(text.as_bytes())
                    .and_then(|_| file.sync_all());
                drop(file);
                if let Err(error) = audit::observe(result, "connection", "manage", file!(), line!())
                {
                    let _ = fs::remove_file(&path);
                    return audit::observe(
                        Err(file_error(&path, error)),
                        "connection",
                        "manage",
                        file!(),
                        line!(),
                    );
                }
                Ok(KnownHostsOutput::Written { entries })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};

    fn key() -> PublicKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .expect("generate")
            .public_key()
            .clone()
    }

    #[test]
    fn certificate_authorities_validate_hosts_and_preserve_lines() {
        use russh::keys::ssh_key::certificate::Builder;
        let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let other = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let make_cert = |signer: &PrivateKey, kind, after, before, principal: &str| {
            let mut builder = Builder::new_with_random_nonce(
                &mut rand::rng(),
                other.public_key().clone(),
                after,
                before,
            )
            .unwrap();
            builder.cert_type(kind).unwrap();
            builder.valid_principal(principal).unwrap();
            builder.sign(signer).unwrap()
        };
        let line = format!(
            "  @cert-authority\t*.example.org,!bad.example.org {}  ca comment",
            ca.public_key().to_openssh().unwrap()
        );
        let hosts = KnownHosts::parse(&format!("{line}\n")).unwrap();
        assert_eq!(hosts.render(), format!("{line}\n"));
        let cert = make_cert(&ca, CertType::Host, now - 1, now + 60, "good.example.org");
        assert_eq!(
            hosts.check_certificate("good.example.org", 22, &cert),
            HostKeyStatus::Known
        );
        assert_eq!(
            hosts.check_certificate("good.example.org", 2222, &cert),
            HostKeyStatus::Known
        );
        assert_eq!(
            hosts.check_certificate("bad.example.org", 22, &cert),
            HostKeyStatus::Unknown
        );
        assert_eq!(
            hosts.check_certificate("other.example.org", 22, &cert),
            HostKeyStatus::Unknown
        );
        let unknown = make_cert(
            &other,
            CertType::Host,
            now - 1,
            now + 60,
            "good.example.org",
        );
        assert_eq!(
            hosts.check_certificate("good.example.org", 22, &unknown),
            HostKeyStatus::Unknown
        );
        let expired = make_cert(&ca, CertType::Host, now - 60, now - 1, "good.example.org");
        assert_eq!(
            hosts.check_certificate("good.example.org", 22, &expired),
            HostKeyStatus::Unknown
        );
        let user = make_cert(&ca, CertType::User, now - 1, now + 60, "good.example.org");
        assert_eq!(
            hosts.check_certificate("good.example.org", 22, &user),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn certificate_authority_rows_list_export_and_remove() {
        let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let line = format!(
            "@cert-authority *.example.org {}\n",
            ca.public_key().to_openssh().unwrap()
        );
        let mut store = KnownHosts::parse(&line).unwrap();
        let KnownHostsOutput::Listed {
            entries,
            unsupported_lines,
        } = store.manage(KnownHostsOperation::List).unwrap()
        else {
            panic!("list")
        };
        assert_eq!(unsupported_lines, 0);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_certificate_authority);
        assert_eq!(entries[0].algorithm, "cert-authority");
        assert_eq!(entries[0].host, "*.example.org");
        let id = entries[0].id.clone();
        let KnownHostsOutput::Exported { text } = store
            .manage(KnownHostsOperation::Export { ids: vec![id.clone()] })
            .unwrap()
        else {
            panic!("export")
        };
        assert!(text.contains("@cert-authority"));
        assert!(matches!(
            store.manage(KnownHostsOperation::Remove { id }).unwrap(),
            KnownHostsOutput::Removed { removed: true }
        ));
        assert_eq!(store.render(), "");
    }

    #[test]
    fn modify_updates_a_host_pattern_without_replacing_the_key() {
        let a = key();
        let mut store = KnownHosts::in_memory();
        store.learn("old.example.org", 22, &a).unwrap();
        let KnownHostsOutput::Listed { entries, .. } =
            store.manage(KnownHostsOperation::List).unwrap()
        else {
            panic!("list")
        };
        let id = entries[0].id.clone();
        assert!(matches!(
            store
                .manage(KnownHostsOperation::Modify {
                    id,
                    host: "new.example.org".into()
                })
                .unwrap(),
            KnownHostsOutput::Modified { modified: true }
        ));
        assert_eq!(store.check("new.example.org", 22, &a), HostKeyStatus::Known);
        assert_eq!(store.check("old.example.org", 22, &a), HostKeyStatus::Unknown);
    }

    #[test]
    fn canonical_alias_checks_preserve_trust_without_writing_or_learning_a_changed_key() {
        let mut hosts = KnownHosts::in_memory();
        let (a, b) = (key(), key());
        hosts.learn("127.0.0.01", 22022, &a).unwrap();
        let before = hosts.render();
        assert_eq!(hosts.check("127.0.0.1", 22022, &a), HostKeyStatus::Known);
        assert!(matches!(
            hosts.check("127.0.0.1", 22022, &b),
            HostKeyStatus::Changed { .. }
        ));
        assert!(hosts.learn("127.0.0.1", 22022, &b).is_err());
        assert_eq!(hosts.render(), before);
        hosts.accept_new("127.0.0.1", 22022, &b);
        assert_eq!(hosts.check("127.0.0.01", 22022, &b), HostKeyStatus::Known);
        assert!(matches!(
            hosts.check("127.0.0.01", 22022, &a),
            HostKeyStatus::Changed { .. }
        ));
    }

    #[test]
    fn explicit_alias_repair_keeps_every_trusted_key_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        let (a, b) = (key(), key());


        std::fs::write(
            &path,
            format!(
                "[127.0.0.01]:22022 {}\n[127.0.0.1]:22022 {}\n",
                a.to_openssh().unwrap(),
                b.to_openssh().unwrap()
            ),
        )
        .unwrap();
        let mut hosts = KnownHosts::open(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            hosts.reconcile_aliases("127.0.0.1", 22022, true).unwrap(),
            2
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        hosts.reconcile_aliases("127.0.0.1", 22022, false).unwrap();
        let after = std::fs::read(&path).unwrap();
        hosts.reconcile_aliases("127.0.0.01", 22022, false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), after);
        let reopened = KnownHosts::open(&path).unwrap();
        assert_eq!(reopened.check("127.0.0.1", 22022, &a), HostKeyStatus::Known);
        assert_eq!(reopened.check("127.0.0.1", 22022, &b), HostKeyStatus::Known);
        assert_eq!(
            reopened.check("127.0.0.01", 22022, &a),
            HostKeyStatus::Known
        );
    }

    #[test]
    fn unknown_then_learned_then_known() {
        let mut kh = KnownHosts::in_memory();
        let k = key();
        assert_eq!(kh.check("example.org", 22, &k), HostKeyStatus::Unknown);
        kh.learn("example.org", 22, &k).expect("learn");
        assert_eq!(kh.check("example.org", 22, &k), HostKeyStatus::Known);
    }

    #[test]
    fn changed_key_is_detected_and_learn_refuses_it() {
        let mut kh = KnownHosts::in_memory();
        let (a, b) = (key(), key());
        kh.learn("h", 2222, &a).expect("learn");
        match kh.check("h", 2222, &b) {
            HostKeyStatus::Changed { expected } => assert_eq!(expected, vec![fingerprint(&a)]),
            other => panic!("expected Changed, got {other:?}"),
        }
        assert!(matches!(
            kh.learn("h", 2222, &b),
            Err(TransportError::HostKeyMismatch { .. })
        ));

        assert_eq!(kh.check("h", 2222, &a), HostKeyStatus::Known);
    }

    #[test]
    fn port_is_part_of_the_identity() {
        let mut kh = KnownHosts::in_memory();
        let (a, b) = (key(), key());
        kh.learn("h", 22, &a).expect("learn");
        assert_eq!(kh.check("h", 2222, &b), HostKeyStatus::Unknown);
        assert_eq!(
            kh.check("H", 22, &a),
            HostKeyStatus::Known,
            "host is case-insensitive"
        );
    }

    #[test]
    fn accept_new_replaces_the_old_key() {
        let mut kh = KnownHosts::in_memory();
        let (a, b) = (key(), key());
        kh.learn("h", 22, &a).expect("learn");
        kh.accept_new("h", 22, &b);
        assert_eq!(kh.check("h", 22, &b), HostKeyStatus::Known);
        assert!(matches!(
            kh.check("h", 22, &a),
            HostKeyStatus::Changed { .. }
        ));
        assert_eq!(kh.fingerprints("h", 22).len(), 1);
    }

    #[test]
    fn verify_tofu_learns_unknown_and_refuses_changed() {
        let mut kh = KnownHosts::in_memory();
        let (a, b) = (key(), key());
        let p = HostKeyPolicy::TrustOnFirstUse;
        assert_eq!(kh.verify("h", 22, &a, &p), HostKeyVerdict::Learned);
        assert_eq!(kh.verify("h", 22, &a, &p), HostKeyVerdict::Trusted);
        let v = kh.verify("h", 22, &b, &p);
        assert!(!v.accepted());
        assert!(matches!(v, HostKeyVerdict::Mismatch { .. }));
    }

    #[test]
    fn verify_strict_refuses_unknown() {
        let mut kh = KnownHosts::in_memory();
        let v = kh.verify("h", 22, &key(), &HostKeyPolicy::Strict);
        assert!(matches!(v, HostKeyVerdict::UnknownRefused { .. }));
        assert!(kh.fingerprints("h", 22).is_empty());
    }

    #[test]
    fn accept_changed_needs_the_exact_fingerprint() {
        let mut kh = KnownHosts::in_memory();
        let (a, b) = (key(), key());
        kh.learn("h", 22, &a).expect("learn");
        let wrong = HostKeyPolicy::AcceptChanged {
            fingerprint: fingerprint(&a),
        };
        assert!(matches!(
            kh.verify("h", 22, &b, &wrong),
            HostKeyVerdict::Mismatch { .. }
        ));
        let right = HostKeyPolicy::AcceptChanged {
            fingerprint: fingerprint(&b),
        };
        assert_eq!(kh.verify("h", 22, &b, &right), HostKeyVerdict::Learned);
        assert_eq!(kh.check("h", 22, &b), HostKeyStatus::Known);
        assert!(matches!(
            kh.check("h", 22, &a),
            HostKeyStatus::Changed { .. }
        ));
    }

    #[test]
    fn file_round_trip_preserves_entries_and_opaque_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sub").join("known_hosts");
        let (a, b) = (key(), key());
        let mut kh = KnownHosts::open(&path).expect("open missing");
        kh.lines.push(Line::Opaque("# a comment".into()));
        kh.learn("one", 22, &a).expect("learn");
        kh.learn("two", 2200, &b).expect("learn");
        kh.save().expect("save");

        let text = fs::read_to_string(&path).expect("read");
        assert!(text.contains("# a comment"));
        assert!(text.contains("[two]:2200 ssh-ed25519 "));

        let again = KnownHosts::open(&path).expect("reopen");
        assert_eq!(again.check("one", 22, &a), HostKeyStatus::Known);
        assert_eq!(again.check("two", 2200, &b), HostKeyStatus::Known);
        assert!(matches!(
            again.check("one", 22, &b),
            HostKeyStatus::Changed { .. }
        ));
    }

    #[test]
    fn parses_openssh_comma_hosts_and_skips_hashed() {
        let k = key();
        let mut k2 = k.clone();
        k2.set_comment("");
        let line = k2.to_openssh().expect("encode");
        let text = format!("|1|abc|def {line}\nalpha,[beta]:2022 {line}\n");
        let kh = KnownHosts::parse(&text).expect("parse");
        assert_eq!(kh.check("alpha", 22, &k), HostKeyStatus::Known);
        assert_eq!(kh.check("beta", 2022, &k), HostKeyStatus::Known);
        assert!(kh.render().starts_with("|1|abc|def"));
    }

    #[test]
    fn openssh_ed25519_line_drives_every_policy() {
        let text = "# comment\n\
            example.org,10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN797ajiQfZfG1KaT0PtFDJ/XFSqti user@host\n\
            [tabbed]:2222\tssh-ed25519   AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN797ajiQfZfG1KaT0PtFDJ/XFSqti\n\
            @cert-authority *.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN797ajiQfZfG1KaT0PtFDJ/XFSqti\n";
        let known = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN797ajiQfZfG1KaT0PtFDJ/XFSqti",
        )
        .expect("key");
        let kh = KnownHosts::parse(text).expect("parse");
        assert_eq!(kh.check("example.org", 22, &known), HostKeyStatus::Known);
        assert_eq!(kh.check("10.0.0.1", 22, &known), HostKeyStatus::Known);
        assert_eq!(kh.check("tabbed", 2222, &known), HostKeyStatus::Known);
        assert_eq!(kh.check("ca.example.org", 22, &known), HostKeyStatus::Unknown);
        assert!(kh.render().contains("@cert-authority *.example.org"));

        let other = key();
        for policy in [
            HostKeyPolicy::TrustOnFirstUse,
            HostKeyPolicy::Strict,
            HostKeyPolicy::Ask(HostKeyPrompt::new(
                crate::challenge::Challenges::new(),
                1,
                "test",
            )),
            HostKeyPolicy::AcceptAll,
        ] {
            let mut kh = kh.clone();
            assert_eq!(
                kh.verify("example.org", 22, &known, &policy),
                HostKeyVerdict::Trusted
            );
            let changed = kh.verify("example.org", 22, &other, &policy);
            if policy == HostKeyPolicy::AcceptAll {
                assert_eq!(changed, HostKeyVerdict::Learned);
            } else {
                assert!(matches!(changed, HostKeyVerdict::Mismatch { .. }));
            }
            let unknown = kh.verify("new.example", 22, &other, &policy);
            match policy {
                HostKeyPolicy::TrustOnFirstUse | HostKeyPolicy::AcceptAll => {
                    assert_eq!(unknown, HostKeyVerdict::Learned)
                }
                _ => assert!(matches!(unknown, HostKeyVerdict::UnknownRefused { .. })),
            }
        }
    }

    #[test]
    fn malformed_lines_are_errors_with_line_numbers() {
        let err = KnownHosts::parse("# ok\nhost-only\n").expect_err("must fail");
        assert!(matches!(
            err,
            TransportError::KnownHostsFormat { line: 2, .. }
        ));
        let err = KnownHosts::parse("h ssh-ed25519 !!!notbase64\n").expect_err("must fail");
        assert!(matches!(
            err,
            TransportError::KnownHostsFormat { line: 1, .. }
        ));
    }

    #[test]
    fn management_import_merge_conflicts_and_policy_rejection_are_atomic() {
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("known_hosts");
        let (a, b) = (key(), key());
        let mut store = KnownHosts::open(&path).expect("open");
        store.learn("existing", 22, &a).expect("learn");
        store.save().expect("save");
        let original = store.render();
        let text = format!(
            "newhost {}\nexisting {}\n",
            b.to_openssh().expect("key"),
            b.to_openssh().expect("key")
        );
        assert!(store.manage(KnownHostsOperation::Import { text }).is_err());
        assert_eq!(
            store.render(),
            original,
            "a later conflict must roll back earlier additions"
        );
        assert_eq!(fs::read_to_string(&path).expect("read"), original);
        for text in [
            format!("|1|abc|def {}", b.to_openssh().expect("key")),
            format!("@revoked host {}", b.to_openssh().expect("key")),
            format!("*.example {}", b.to_openssh().expect("key")),
            "host-only".into(),
        ] {
            assert!(store.manage(KnownHostsOperation::Import { text }).is_err());
            assert_eq!(store.render(), original);
        }
        let text = format!(
            "# imported\nnewhost,[porthost]:2200 {}\n[existing]:22 {}\n",
            b.to_openssh().expect("key"),
            a.to_openssh().expect("key")
        );
        let KnownHostsOutput::Imported(report) = store
            .manage(KnownHostsOperation::Import { text: text.clone() })
            .expect("import")
        else {
            panic!("report")
        };
        assert_eq!(
            report,
            ImportReport {
                added: 2,
                duplicates: 1
            }
        );
        let KnownHostsOutput::Imported(report) = store
            .manage(KnownHostsOperation::Import { text })
            .expect("repeat")
        else {
            panic!("report")
        };
        assert_eq!(
            report,
            ImportReport {
                added: 0,
                duplicates: 3
            }
        );
        let reopened = KnownHosts::open(&path).expect("reopen");
        assert_eq!(reopened.check("newhost", 22, &b), HostKeyStatus::Known);
        assert_eq!(reopened.check("porthost", 2200, &b), HostKeyStatus::Known);
        assert_eq!(reopened.check("existing", 22, &a), HostKeyStatus::Known);
        assert_eq!(reopened.render().matches("# imported").count(), 1);
    }

    #[test]
    fn management_ids_preserve_other_hosts_and_reject_stale_exports() {
        let (a, b) = (key(), key());
        let mut store = KnownHosts::parse(&format!(
            "# keep\n|1|opaque|line {}\none,two {}\n",
            a.to_openssh().expect("key"),
            a.to_openssh().expect("key")
        ))
        .expect("parse");
        let KnownHostsOutput::Listed {
            entries,
            unsupported_lines,
        } = store.manage(KnownHostsOperation::List).expect("list")
        else {
            panic!("list")
        };
        assert_eq!(unsupported_lines, 1);
        assert_eq!(entries.len(), 2);
        let facts = crate::challenge::HostKeyFacts::from_key("one", 22, &a);
        assert_eq!(entries[0].sha256, facts.sha256);
        assert_eq!(entries[0].md5, facts.md5);
        assert_eq!(entries[0].bubblebabble, facts.bubblebabble);
        let one = entries[0].id.clone();
        let KnownHostsOutput::Exported { text } = store
            .manage(KnownHostsOperation::Export {
                ids: vec![one.clone()],
            })
            .expect("export")
        else {
            panic!("text")
        };
        assert_eq!(
            KnownHosts::parse(&text)
                .expect("parse export")
                .check("one", 22, &a),
            HostKeyStatus::Known
        );
        assert!(!text.contains("two"));
        store.accept_new("one", 22, &b);
        assert!(matches!(
            store
                .manage(KnownHostsOperation::Remove { id: one.clone() })
                .expect("remove"),
            KnownHostsOutput::Removed { removed: false }
        ));
        assert!(store
            .manage(KnownHostsOperation::Export { ids: vec![one] })
            .is_err());
        assert_eq!(store.check("one", 22, &b), HostKeyStatus::Known);
        let two = entries[1].id.clone();
        assert!(matches!(
            store
                .manage(KnownHostsOperation::Remove { id: two })
                .expect("remove two"),
            KnownHostsOutput::Removed { removed: true }
        ));
        assert_eq!(store.check("two", 22, &a), HostKeyStatus::Unknown);
        assert!(store.render().contains("|1|opaque|line"));
    }

    #[test]
    fn file_management_export_is_exclusive_and_failures_do_not_change_trust() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().expect("temp");
        let input = dir.path().join("input");
        let public = key();
        fs::write(
            &input,
            format!("host {}\n", public.to_openssh().expect("key")),
        )
        .expect("input");
        let path = dir.path().join("known_hosts");
        let mut store = KnownHosts::open(&path).expect("open");
        store
            .manage(KnownHostsOperation::ImportFile {
                path: input.clone(),
            })
            .expect("import file");
        let output = dir.path().join("export");
        store
            .manage(KnownHostsOperation::ExportFile {
                ids: vec![],
                path: output.clone(),
            })
            .expect("export");
        assert_eq!(fs::read_to_string(&output).expect("read"), store.render());
        assert_eq!(
            fs::metadata(&output).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert!(store
            .manage(KnownHostsOperation::ExportFile {
                ids: vec![],
                path: output.clone()
            })
            .is_err());
        assert!(
            store
                .manage(KnownHostsOperation::ExportFile {
                    ids: vec![],
                    path: path.clone()
                })
                .is_err(),
            "cannot overwrite the active store"
        );
        let link = dir.path().join("link");
        symlink(&input, &link).expect("link");
        assert!(store
            .manage(KnownHostsOperation::ImportFile { path: link.clone() })
            .is_err());
        assert!(store
            .manage(KnownHostsOperation::ExportFile {
                ids: vec![],
                path: link
            })
            .is_err());
        let before = store.render();
        let blocker = dir.path().join("not-a-directory");
        fs::write(&blocker, "keep").expect("blocker");
        store.path = Some(blocker.join("known_hosts"));
        let id = line_id("host", &public);
        assert!(store.manage(KnownHostsOperation::Remove { id }).is_err());
        assert_eq!(
            store.render(),
            before,
            "failed removal must not change the live cache"
        );
        let other = key();
        assert!(store
            .manage(KnownHostsOperation::Import {
                text: format!("other {}", other.to_openssh().expect("key"))
            })
            .is_err());
        assert_eq!(
            store.render(),
            before,
            "failed import must not change the live cache"
        );
    }

    #[test]
    fn atomic_save_does_not_follow_legacy_staging_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().expect("temp");
        let path = dir.path().join("known_hosts");
        let victim = dir.path().join("victim");
        fs::write(&victim, "unchanged").expect("victim");
        symlink(&victim, path.with_extension("tmp")).expect("staging symlink");
        let mut store = KnownHosts::open(&path).expect("open");
        store.learn("host", 22, &key()).expect("learn");
        store.save().expect("safe save");
        assert_eq!(fs::read_to_string(&victim).expect("victim"), "unchanged");
        assert_eq!(
            fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert!(fs::read_dir(dir.path()).expect("dir").all(|entry| !entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .starts_with(".brossh-known-hosts-")));
    }

    #[test]
    fn host_pattern_matches_openssh() {
        assert_eq!(host_pattern("Example.org", 22), "example.org");
        assert_eq!(host_pattern("10.0.0.1", 2222), "[10.0.0.1]:2222");
    }
}

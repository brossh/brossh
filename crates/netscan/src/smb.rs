
use pavao::SmbDirentType;
use std::{
    net::Ipv4Addr,
    sync::{Arc, OnceLock},
    time::Duration,
};



fn global_permits() -> Arc<tokio::sync::Semaphore> {
    static PERMITS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    PERMITS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2)))
        .clone()
}

#[derive(Clone, Default)]
pub struct Credentials {
    pub username: String,
    pub password: zeroize::Zeroizing<String>,
    pub workgroup: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub name: String,
    pub comment: String,
    pub kind: ShareKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind { File, Printer, Communications, Ipc }


fn keep_share(kind: SmbDirentType, name: &str, hide_admin: bool) -> bool {
    kind == SmbDirentType::FileShare
        && !name.is_empty()
        && !name.contains(['/', '\\', '\0'])
        && name != "."
        && name != ".."
        && !(hide_admin && name.ends_with('$'))
}

fn share_kind(kind: SmbDirentType, folders: bool, printers: bool, other: bool) -> Option<ShareKind> {
    match kind {
        SmbDirentType::FileShare if folders => Some(ShareKind::File),
        SmbDirentType::PrinterShare if printers => Some(ShareKind::Printer),
        SmbDirentType::CommsShare if other => Some(ShareKind::Communications),
        SmbDirentType::IpcShare if other => Some(ShareKind::Ipc),
        _ => None,
    }
}



pub struct ShareScanner {
    permits: Arc<tokio::sync::Semaphore>,
    timeout: Duration,
}

impl ShareScanner {
    pub fn new(max_parallel: usize, timeout: Duration) -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(max_parallel.max(1))),
            timeout,
        }
    }

    pub async fn scan(
        &self,
        host: Ipv4Addr,
        creds: Credentials,
        hide_admin: bool,
    ) -> Result<Vec<Share>, String> {
        self.scan_with_types(host, creds, hide_admin, true, false, false).await
    }

    pub async fn scan_with_types(
        &self, host: Ipv4Addr, creds: Credentials, hide_admin: bool, folders: bool, printers: bool, other: bool,
    ) -> Result<Vec<Share>, String> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let permit = tokio::time::timeout_at(deadline, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| "SMB share scan timed out".to_string())?
            .map_err(|_| "SMB scanner unavailable".to_string())?;
        let global = tokio::time::timeout_at(deadline, global_permits().acquire_owned())
            .await
            .map_err(|_| "SMB share scan timed out".to_string())?
            .map_err(|_| "SMB scanner unavailable".to_string())?;
        let timeout = self.timeout;
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _global = global;
            let credentials = remotefs_smb::PavaoSmbCredentials::default()
                .server(format!("smb://{host}"))
                .username(creds.username)
                .password(creds.password.as_str())
                .workgroup(creds.workgroup);

            let fs = remotefs_smb::PavaoSmbFs::try_new(
                credentials,
                remotefs_smb::PavaoSmbOptions::default(),
            )
            .map_err(|e| e.to_string())?;
            fs.client()
                .set_timeout(timeout)
                .map_err(|e| e.to_string())?;
            let entries = fs.client().list_dir("").map_err(|e| e.to_string())?;
            let mut shares: Vec<_> = entries
                .into_iter()
                .filter_map(|e| {
                    let kind = share_kind(e.get_type(), folders, printers, other)?;
                    if !keep_share(SmbDirentType::FileShare, e.name(), hide_admin) { return None; }
                    Some(Share { name: e.name().to_owned(), comment: e.comment().to_owned(), kind })
                })
                .collect();
            shares.sort_by_key(|entry| entry.name.to_lowercase());
            Ok(shares)
        });
        tokio::time::timeout_at(deadline, task)
            .await
            .map_err(|_| "SMB share scan timed out".to_string())?
            .map_err(|e| format!("SMB scanner task failed: {e}"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn share_types_are_opt_in_and_distinguishable() {
        assert_eq!(share_kind(SmbDirentType::FileShare, false, false, false), None);
        assert_eq!(share_kind(SmbDirentType::FileShare, true, false, false), Some(ShareKind::File));
        assert_eq!(share_kind(SmbDirentType::PrinterShare, true, false, false), None);
        assert_eq!(share_kind(SmbDirentType::PrinterShare, true, true, false), Some(ShareKind::Printer));
        assert_eq!(share_kind(SmbDirentType::IpcShare, true, false, true), Some(ShareKind::Ipc));
        assert_eq!(share_kind(SmbDirentType::CommsShare, true, false, true), Some(ShareKind::Communications));
    }
    #[test]
    fn zeroizing_debug_never_prints_password() {
        let password = zeroize::Zeroizing::new("sensitive-password".to_string());
        assert!(!format!("{password:?}").contains("sensitive-password"));
    }
    #[test]
    fn only_filesystem_shares_and_optional_admin_shares() {
        assert!(keep_share(SmbDirentType::FileShare, "Documents", true));
        assert!(!keep_share(SmbDirentType::FileShare, "C$", true));
        assert!(keep_share(SmbDirentType::FileShare, "C$", false));
        assert!(!keep_share(SmbDirentType::PrinterShare, "printer", false));
        assert!(!keep_share(SmbDirentType::FileShare, "../malicious", false));
        assert!(!keep_share(SmbDirentType::FileShare, "", false));
    }

    #[tokio::test]
    async fn process_limit_applies_to_separate_scanners() {
        let permits = global_permits().acquire_many_owned(2).await.unwrap();
        let scanner1 = ShareScanner::new(2, Duration::from_millis(30));
        let scanner2 = ShareScanner::new(2, Duration::from_millis(30));
        let (a, b) = tokio::join!(
            scanner1.scan(Ipv4Addr::LOCALHOST, Credentials::default(), true),
            scanner2.scan(Ipv4Addr::LOCALHOST, Credentials::default(), true),
        );
        assert_eq!(a.unwrap_err(), "SMB share scan timed out");
        assert_eq!(b.unwrap_err(), "SMB share scan timed out");
        drop(permits);
        assert_eq!(global_permits().available_permits(), 2);
    }

    #[tokio::test]
    #[ignore = "requires local Samba on 127.0.0.1 with guest shares public and hidden$"]
    async fn live_samba_enumeration() {
        let scanner = ShareScanner::new(2, Duration::from_secs(5));
        let host = Ipv4Addr::LOCALHOST;
        let public = scanner
            .scan(host, Credentials::default(), true)
            .await
            .unwrap();
        assert!(
            public.iter().any(|share| share.name == "public"),
            "{public:?}"
        );
        assert!(!public.iter().any(|share| share.name == "hidden$"));
        let all = scanner
            .scan(host, Credentials::default(), false)
            .await
            .unwrap();
        assert!(all.iter().any(|share| share.name == "hidden$"), "{all:?}");
    }
}

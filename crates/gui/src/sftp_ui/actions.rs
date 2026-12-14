use super::*;

fn copy_no_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    let mut source = std::fs::File::open(source)?;
    let permissions = source.metadata()?.permissions();
    let mut destination = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    std::io::copy(&mut source, &mut destination)?;
    destination.set_permissions(permissions)
}

struct BackendOptions {
    session_id: u64,
    profile_name: String,
    title: String,
    start_directory: String,
    local_directory: String,
    file_column_widths: [u16; 8],
    queue: Arc<TransferQueue>,
    on_open: Box<dyn FnOnce(Result<(), String>) + Send>,
    webdav: bool,
    protocol: &'static str,
}

impl SftpTab {
    pub(super) fn folder_context_action(&mut self, side: Side, action: &str, ctx: &egui::Context) {
        let path = match side {
            Side::Local => self.local_dir.display().to_string(),
            Side::Remote => lock(&self.shared).remote_dir.clone(),
        };
        match action {
            "new_folder" => self.dialog = Some(Dialog::NewFolder { side, name: String::new() }),
            "new_file" => self.dialog = Some(Dialog::NewFile { side, name: String::new() }),
            "create_link" => self.create_link_dialog(side, None),
            "paste" => self.paste(side),
            "refresh" => self.refresh(side),
            "copy_path" => ctx.copy_text(path),
            "permissions" => self.permissions_dialog(side, path),
            "properties" => self.current_folder_properties_dialog(side),
            "terminal" => self.core.notify(UiEvent::OpenTerminalAt { session_id: self.session_id, directory: path }),
            "open_folder" => self.open_local_path(Path::new(&path)),
            _ => {}
        }
    }
    pub fn open(
        core: Arc<Core>,
        rt: &tokio::runtime::Handle,
        ctx: egui::Context,
        session: SshSession,
        session_id: u64,
        title: String,
        start_directory: String,
        queue: Arc<TransferQueue>,
        on_open: Box<dyn FnOnce(Result<(), String>) + Send>,
    ) -> Self {
        Self::open_for_profile(
            core,
            rt,
            ctx,
            session,
            session_id,
            title.clone(),
            title,
            start_directory,
            String::new(),
            [0, 80, 100, 120, 0, 80, 100, 120],
            queue,
            on_open,
        )
    }

    pub fn open_for_profile(
        core: Arc<Core>,
        rt: &tokio::runtime::Handle,
        ctx: egui::Context,
        session: SshSession,
        session_id: u64,
        profile_name: String,
        title: String,
        start_directory: String,
        local_directory: String,
        file_column_widths: [u16; 8],
        queue: Arc<TransferQueue>,
        on_open: Box<dyn FnOnce(Result<(), String>) + Send>,
    ) -> Self {
        let backend = async move {
            session.sftp().await.map(|client| RemoteFilesystem::from_sftp(Arc::new(client)))
        };
        Self::open_backend(core, rt, ctx, BackendOptions {
            session_id, profile_name, title, start_directory, local_directory, file_column_widths,
            queue, on_open, webdav: false, protocol: "SFTP",
        }, Box::pin(backend))
    }

    pub fn open_webdav(
        core: Arc<Core>, rt: &tokio::runtime::Handle, ctx: egui::Context,
        url: String, username: String, password: String,
        on_open: Box<dyn FnOnce(Result<(), String>) + Send>,
    ) -> Self {
        let title = url.clone();
        Self::open_network(core, rt, ctx, title, crate::remote_fs::Backend::Webdav { url, username, password }, on_open)
    }

    pub fn set_smb_discovery(&mut self, event: crate::core::UiEvent) {
        self.smb_discovery = Some(event);
    }

    pub fn open_network(
        core: Arc<Core>, rt: &tokio::runtime::Handle, ctx: egui::Context,
        title: String, target: crate::remote_fs::Backend,
        on_open: Box<dyn FnOnce(Result<(), String>) + Send>,
    ) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(3 << 61);
        let session_id = NEXT.fetch_add(1, Ordering::Relaxed);
        let protocol = match &target {
            crate::remote_fs::Backend::Webdav { .. } => "WebDAV",
            crate::remote_fs::Backend::Ftps { .. } => "FTPS",
            crate::remote_fs::Backend::Smb { .. } => "SMB",
            crate::remote_fs::Backend::S3 { .. } => "S3",
            crate::remote_fs::Backend::Sftp(_) => "SFTP",
        };
        let queue = core.transfers().clone();
        let backend = async move { RemoteFilesystem::connect(target).await };
        Self::open_backend(core, rt, ctx, BackendOptions {
            session_id, profile_name: String::new(), title, start_directory: "/".into(),
            local_directory: String::new(), file_column_widths: [0, 80, 100, 120, 0, 80, 100, 120],
            queue, on_open, webdav: true, protocol,
        }, Box::pin(backend))
    }

    fn open_backend(
        core: Arc<Core>, rt: &tokio::runtime::Handle, ctx: egui::Context,
        options: BackendOptions,
        backend: std::pin::Pin<Box<dyn std::future::Future<Output = Result<RemoteFilesystem, ssh_transport::TransportError>> + Send>>,
    ) -> Self {
        let BackendOptions { session_id, profile_name, title, start_directory, local_directory,
            file_column_widths, queue, on_open, webdav, protocol,
        } = options;
        let shared = Arc::new(Mutex::new(Shared { loading: true, ..Default::default() }));
        let (s2, c2) = (shared.clone(), ctx.clone());
        #[cfg(feature = "smb")]
        let network_queue = queue.clone();
        rt.spawn(async move {
            let result = async {
                let client = backend.await?;
                let start = if start_directory.trim().is_empty() { "." } else { start_directory.trim() };
                let remote_dir = client.canonicalize(start).await?;
                let list = client.list_dir(&remote_dir).await?;
                Ok::<_, ssh_transport::TransportError>((client, remote_dir, list))
            }.await;
            on_open(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
            let mut s = lock(&s2);
            s.loading = false;
            match result {
                Ok((client, home, list)) => {
                    let client = Arc::new(client);
                    #[cfg(feature = "smb")]
                    if let Some(native) = client.smb_native() {
                        let transfer = Arc::new(crate::smb_transfer::SmbTransfer::new(native, client.clone()));
                        network_queue.register_smb(session_id, transfer.clone());
                        s.smb_transfer = Some(transfer);
                    }
                    s.client = Some(client); s.remote_dir = home; s.remote = list;
                }
                Err(e) => s.error = Some(e.to_string()),
            }
            c2.request_repaint();
        });
        let default_local = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let local_dir = if local_directory.is_empty() {
            default_local
        } else {
            PathBuf::from(&local_directory)
        };
        let mut tab = Self {
            profile_name,
            title,
            session_id,
            webdav,
            protocol,
            core,
            rt: rt.clone(),
            ctx,
            shared,
            queue,
            view: View::Browse,
            local_dir,
            file_column_widths,
            persisted_display: (local_directory, file_column_widths),
            local: Vec::new(),
            local_error: None,
            panes: [Pane::new(), Pane::new()],
            active: Side::Remote,
            split: 0.5,
            drag_rows: Default::default(),
            enqueue_paused: [false, false],
            if_exists: [IfExists::Ask, IfExists::Ask],
            auto_refresh: true,
            show_hidden: true,
            compare: false,
            cache_folders: true,
            follow: true,
            queue_sel: None,
            deferred_transfer_conflicts: HashSet::new(),
            log: Vec::new(),
            seen_finished: HashSet::new(),
            dialog: None,
            clip: None,
            action: WindowAction::None,
            smb_discovery: None,
            open_copies: Arc::new(Mutex::new(Vec::new())),
        };
        tab.refresh_local();
        tab
    }

    pub fn is_webdav(&self) -> bool { self.protocol == "WebDAV" }

    pub fn protocol(&self) -> &'static str { self.protocol }

    pub(super) fn note(&mut self, text: impl Into<String>) {
        let time = chrono::Local::now().format("%H:%M:%S").to_string();
        self.log.push(format!("{time}  {}", text.into()));
        if self.log.len() > 2000 {
            self.log.remove(0);
        }
    }

    pub(super) fn refresh_local(&mut self) {
        match audit::observe(
            list_local(&self.local_dir),
            "sftp",
            "refresh_local",
            file!(),
            line!(),
        ) {
            Ok(v) => {
                self.local = v;
                self.local_error = None;
            }
            Err(e) => self.local_error = Some(e),
        }
        let dir = self.local_dir.display().to_string();
        self.panes[0].path_input = dir.clone();
        self.panes[0].remember(&dir);
    }

    pub(super) fn go_local(&mut self, dir: PathBuf, history: bool) {
        if history {
            let here = self.local_dir.display().to_string();
            self.panes[0].back.push(here);
            self.panes[0].forward.clear();
        }
        self.local_dir = dir;
        self.panes[0].selected = None;
        self.refresh_local();
        self.persist_display_preferences();
    }

    pub(super) fn persist_display_preferences(&mut self) {
        if self.webdav { return; }
        let local = self.local_dir.display().to_string();
        let widths = self.file_column_widths;
        if self.persisted_display == (local.clone(), widths) {
            return;
        }
        if let Ok((revision, mut preferences)) =
            self.core.get_profile_preferences(&self.profile_name)
        {
            preferences.sftp.local_directory = local.clone();
            preferences.sftp.file_column_widths = widths;
            if self
                .core
                .save_profile_preferences(&self.profile_name, revision, &preferences)
                .is_ok()
            {
                self.persisted_display = (local, widths);
            }
        }
    }

    pub(super) fn remote_op<F, Fut>(&self, dir: Option<String>, op: F)
    where
        F: FnOnce(Arc<RemoteFilesystem>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        let (shared, ctx) = (self.shared.clone(), self.ctx.clone());
        let Some(client) = lock(&shared).client.clone() else {
            return;
        };
        let dir = dir.unwrap_or_else(|| lock(&shared).remote_dir.clone());
        let stop = lock(&shared).begin_listing();
        let cache = self.cache_folders;
        let cancellation_safe = self.protocol != "FTPS";
        self.rt.spawn(async move {

            let r = op(client.clone()).await;
            let listed = if cancellation_safe {
                tokio::select! { biased; _ = stop.cancelled() => None, listed = client.list_dir(&dir) => Some(listed) }
            } else {
                let listed = client.list_dir(&dir).await;
                if stop.is_cancelled() { None } else { Some(listed) }
            };
            let mut s = lock(&shared);
            let Some(listed) = listed else {
                if let Err(e) = audit::observe(r, "sftp", "remote_op", file!(), line!()) {
                    s.error = Some(e);
                }
                ctx.request_repaint();
                return;
            };
            s.loading = false;
            s.error = r.err();
            match audit::observe(listed, "sftp", "remote_op", file!(), line!()) {
                Ok(v) => {
                    if cache {
                        s.cache.insert(dir.clone(), v.clone());
                    }
                    s.remote = v;
                    s.remote_dir = dir;
                }
                Err(e) => s.error = Some(e.to_string()),
            }
            ctx.request_repaint();
        });
    }

    pub(super) fn remote_change<F, Fut>(&self, op: F)
    where
        F: FnOnce(Arc<RemoteFilesystem>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        lock(&self.shared).cache.clear();
        self.remote_op(None, op);
    }

    pub(super) fn core_remote_op(&self, command: Command) {
        if self.webdav || matches!(&command, Command::SftpRemoveFile { .. } | Command::SftpRemoveDir { .. }) {
            let safe_rename = self.protocol != "FTPS";
            self.remote_change(move |fs| async move {
                match command {
                    Command::SftpRename { .. } if !safe_rename => return Err("FTPS cannot guarantee that rename will not overwrite an existing file".into()),
                    Command::SftpRename { from_path, to_path, .. } => fs.rename(&from_path, &to_path).await,
                    Command::SftpCopy { from_path, to_path, .. } => fs.copy(&from_path, &to_path).await,
                    Command::SftpRemoveFile { path, .. } => fs.remove_file(&path).await,
                    Command::SftpRemoveDir { path, .. } => fs.remove_dir(&path).await,
                    _ => return Err("This operation is not supported by this server".into()),
                }.map_err(|e| e.to_string())
            });
            return;
        }
        let core = self.core.clone();
        self.remote_change(move |_| async move {
            let reply = audit::observe(
                core.execute(command).await,
                "sftp",
                "core_remote_op",
                file!(),
                line!(),
            )?;
            if let Some(detail) = reply.detail {
                core.info(detail);
            }
            Ok(())
        });
    }

    pub(super) fn go_remote(&mut self, dir: String, history: bool) {
        if history {
            let here = lock(&self.shared).remote_dir.clone();
            self.panes[1].back.push(here);
            self.panes[1].forward.clear();
        }
        self.panes[1].selected = None;
        if self.cache_folders {
            let mut s = lock(&self.shared);
            if let Some(v) = s.cache.get(&dir).cloned() {
                s.remote = v;
                s.remote_dir = dir;
                s.error = None;
                return;
            }
        }
        self.remote_op(Some(dir), |_| async { Ok(()) });
    }

    pub(super) fn set_cache_folders(&mut self, on: bool) {
        self.cache_folders = on;
        if !on {
            lock(&self.shared).cache.clear();
        }
    }

    pub(super) fn back(&mut self, side: Side) {
        let Some(dir) = self.panes[side.index()].back.pop() else {
            return;
        };
        match side {
            Side::Local => {
                let here = self.local_dir.display().to_string();
                self.panes[0].forward.push(here);
                self.go_local(PathBuf::from(dir), false);
            }
            Side::Remote => {
                let here = lock(&self.shared).remote_dir.clone();
                self.panes[1].forward.push(here);
                self.go_remote(dir, false);
            }
        }
    }

    pub(super) fn forward(&mut self, side: Side) {
        let Some(dir) = self.panes[side.index()].forward.pop() else {
            return;
        };
        match side {
            Side::Local => {
                let here = self.local_dir.display().to_string();
                self.panes[0].back.push(here);
                self.go_local(PathBuf::from(dir), false);
            }
            Side::Remote => {
                let here = lock(&self.shared).remote_dir.clone();
                self.panes[1].back.push(here);
                self.go_remote(dir, false);
            }
        }
    }

    pub(super) fn up(&mut self, side: Side) {
        match side {
            Side::Local => {
                if let Some(p) = self.local_dir.parent().map(Path::to_path_buf) {
                    self.go_local(p, true);
                }
            }
            Side::Remote => {
                let dir = lock(&self.shared).remote_dir.clone();
                self.go_remote(parent_remote(&dir), true);
            }
        }
    }

    pub(super) fn home(&mut self, side: Side) {
        match side {
            Side::Local => {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/"));
                self.go_local(home, true);
            }
            Side::Remote => {
                let (shared, ctx) = (self.shared.clone(), self.ctx.clone());
                let Some(client) = lock(&shared).client.clone() else {
                    return;
                };
                let here = lock(&shared).remote_dir.clone();
                self.panes[1].back.push(here);
                self.panes[1].selected = None;
                let stop = lock(&shared).begin_listing();
                let cancellation_safe = self.protocol != "FTPS";
                self.rt.spawn(async move {
                    let r = async {
                        let home = audit::observe(
                            client.canonicalize(".").await,
                            "sftp",
                            "home",
                            file!(),
                            line!(),
                        )?;
                        let list = audit::observe(
                            client.list_dir(&home).await,
                            "sftp",
                            "home",
                            file!(),
                            line!(),
                        )?;
                        Ok::<_, ssh_transport::TransportError>((home, list))
                    };
                    let result = if cancellation_safe {
                        tokio::select! { biased; _ = stop.cancelled() => None, result = r => Some(result) }
                    } else {
                        let result = r.await;
                        if stop.is_cancelled() { None } else { Some(result) }
                    };
                    let Some(r) = result else {
                        return;
                    };
                    let mut s = lock(&shared);
                    s.loading = false;
                    match audit::observe(r, "sftp", "home", file!(), line!()) {
                        Ok((home, list)) => {
                            s.remote_dir = home;
                            s.remote = list;
                            s.error = None;
                        }
                        Err(e) => s.error = Some(e.to_string()),
                    }
                    ctx.request_repaint();
                });
            }
        }
    }

    pub(super) fn refresh(&mut self, side: Side) {
        match side {
            Side::Local => self.refresh_local(),
            Side::Remote => self.remote_op(None, |_| async { Ok(()) }),
        }
    }

    pub(super) fn rows(&self, side: Side) -> Vec<Row> {
        let pane = &self.panes[side.index()];
        let filter = pane.filter.trim().to_lowercase();
        let mut rows: Vec<Row> = match side {
            Side::Local => self
                .local
                .iter()
                .map(|e| Row {
                    name: e.name.clone(),
                    path: e.path.display().to_string(),
                    is_dir: e.is_dir,
                    size: e.size,
                    modified: e.modified,
                    stat: None,
                    diff: None,
                })
                .collect(),
            Side::Remote => lock(&self.shared)
                .remote
                .iter()
                .map(|e| Row {
                    name: e.name.clone(),
                    path: e.path.clone(),
                    is_dir: e.stat.is_dir(),
                    size: e.stat.size,
                    modified: e.stat.modified.map(u64::from),
                    stat: Some(e.stat.clone()),
                    diff: None,
                })
                .collect(),
        };
        rows.retain(|r| filter.is_empty() || r.name.to_lowercase().contains(&filter));
        if !self.show_hidden {
            rows.retain(|r| !r.name.starts_with('.'));
        }
        if let Some(cmp) = self.comparison() {
            for r in &mut rows {
                r.diff = cmp.status(side, &r.name);
            }
        }
        let (key, asc) = pane.sort;
        rows.sort_by(|a, b| {
            let o = match key {
                SortKey::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                SortKey::Size => a.size.cmp(&b.size),
                SortKey::Type => type_label(&a.name, a.is_dir).cmp(&type_label(&b.name, b.is_dir)),
                SortKey::Modified => a.modified.cmp(&b.modified),
            };

            b.is_dir
                .cmp(&a.is_dir)
                .then(if asc { o } else { o.reverse() })
        });
        rows
    }

    pub(super) fn comparison(&self) -> Option<DirComparison> {
        if !self.compare {
            return None;
        }
        let keep = |name: &str| self.show_hidden || !name.starts_with('.');
        let local = self
            .local
            .iter()
            .filter(|e| keep(&e.name))
            .map(|e| (e.name.clone(), if e.is_dir { 0 } else { e.size }))
            .collect();
        let remote = lock(&self.shared)
            .remote
            .iter()
            .filter(|e| keep(&e.name))
            .map(|e| (e.name.clone(), if e.stat.is_dir() { 0 } else { e.stat.size }))
            .collect();
        audit::observe(
            Some(compare_listings(&local, &remote)),
            "sftp",
            "comparison",
            file!(),
            line!(),
        )
    }

    pub(super) fn selected_row(&self, side: Side) -> Option<Row> {
        let name = audit::observe(
            self.panes[side.index()].selected.clone(),
            "sftp",
            "selected_row",
            file!(),
            line!(),
        )?;
        self.rows(side).into_iter().find(|r| r.name == name)
    }

    pub(super) fn transfer_selected(&mut self, side: Side) {
        let Some(row) = self.selected_row(side).filter(|r| !r.is_dir || (side == Side::Remote && self.protocol == "SMB")) else {
            return;
        };
        self.transfer_row(side, row, None);
    }

    pub(super) fn set_split(&mut self, split: f32) {
        self.split = split.clamp(0.2, 0.8);
    }

    pub(super) fn begin_drag(&mut self, side: Side, row: Row) -> String {
        self.drag_rows.clear();
        static NEXT_DRAG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = format!(
            "sftp-{}-{}",
            self.session_id,
            NEXT_DRAG.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        self.drag_rows.insert(id.clone(), (side, row));
        id
    }

    pub(super) fn drop_drag(&mut self, id: &str, target: Side, folder: Option<String>) {
        if let Some((source, row)) = self.drag_rows.remove(id) {
            if source != target {
                self.transfer_row(source, row, folder);
            }
        }
    }

    pub(super) fn transfer_row(&mut self, side: Side, row: Row, folder: Option<String>) {
        let remote_dir = lock(&self.shared).remote_dir.clone();
        let (direction, local, remote) = match side {
            Side::Local => (
                Direction::Upload,
                PathBuf::from(&row.path),
                join_remote(folder.as_deref().unwrap_or(&remote_dir), &row.name),
            ),
            Side::Remote => (
                Direction::Download,
                folder
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.local_dir.clone())
                    .join(&row.name),
                row.path.clone(),
            ),
        };
        #[cfg(feature = "smb")]
        if self.protocol == "SMB" && side == Side::Remote && row.is_dir {
            if !crate::smb_folder::safe_name(&row.name) {
                self.note("Cannot download a folder with an unsafe name.");
                return;
            }
            let Some(fs) = lock(&self.shared).client.clone() else { return; };
            let remote = join_remote(&remote_dir, &row.name);
            let queue = self.queue.clone();
            let weak = Arc::downgrade(&self.shared);
            let session_id = self.session_id;
            let policy = self.if_exists[1];
            let paused = self.enqueue_paused[1];
            let core = self.core.clone();
            self.note(format!("Preparing folder download: {}.", row.name));
            self.rt.spawn(async move {
                let alive = Arc::new(move || weak.upgrade().is_some_and(|shared| !lock(&shared).closed));
                let result = crate::smb_folder::download(fs, queue, session_id, remote, local, policy, paused, alive).await;
                let (text, error) = match result {
                    Ok((files, skipped)) => (format!("Queued {files} files; skipped {skipped} links or special entries"), false),
                    Err(error) => (format!("Folder download: {error}"), true),
                };
                core.notify(UiEvent::Notice { text, error });
            });
            return;
        }
        if self.webdav && self.protocol != "SMB" {
            if row.is_dir { self.note("Directory transfers are not supported by this server yet."); return; }
            let policy = self.if_exists[if direction == Direction::Upload { 0 } else { 1 }];
            let Some(fs) = lock(&self.shared).client.clone() else { return; };
            let (shared, ctx) = (self.shared.clone(), self.ctx.clone());
            self.note(format!("Transferring {}.", row.name));
            self.rt.spawn(async move {
                let result: Result<(), String> = async {
                    match direction {
                        Direction::Upload => {
                            let input = tokio::fs::File::open(&local).await.map_err(|e| e.to_string())?;
                            fs.upload_from(&remote, input, policy == IfExists::Overwrite).await.map_err(|e| e.to_string())?;
                        }
                        Direction::Download => {
                            let mut options = tokio::fs::OpenOptions::new();
                            options.write(true);
                            if policy == IfExists::Overwrite { options.create(true).truncate(true); }
                            else { options.create_new(true); }
                            let mut output = options.open(&local).await.map_err(|e| e.to_string())?;
                            if let Err(e) = fs.download_to(&remote, &mut output).await {
                                drop(output);
                                let _ = tokio::fs::remove_file(&local).await;
                                return Err(e.to_string());
                            }
                        }
                    }
                    Ok(())
                }.await;
                let mut state = lock(&shared);
                match result {
                    Ok(()) => { state.local_stale = true; state.remote_stale = true; }
                    Err(e) => state.error = Some(e),
                }
                ctx.request_repaint();
            });
            return;
        }
        if row.is_dir {


            self.dialog = Some(Dialog::Mirror {
                direction: if side == Side::Local {
                    TransferDirection::Upload
                } else {
                    TransferDirection::Download
                },
                local: local.display().to_string(),
                remote,
                delete_extra: false,
                result: None,
            });
            return;
        }
        let d = match direction {
            Direction::Upload => 0,
            Direction::Download => 1,
        };
        self.queue.enqueue(
            self.session_id,
            direction,
            local,
            remote,
            self.if_exists[d],
            self.enqueue_paused[d],
        );
        let verb = if direction == Direction::Upload {
            "upload"
        } else {
            "download"
        };
        self.note(format!("Queued {verb} of {}.", row.name));
    }

    pub(super) fn watch_queue(&mut self) {
        let jobs = self.queue_jobs();
        let mut refresh = [false, false];
        for j in &jobs {
            if j.state.finished() && self.seen_finished.insert(j.id) {
                let name = j.destination_name();
                let line = match (&j.state, j.direction) {
                    (JobState::Done, Direction::Upload) => {
                        format!("Uploaded {name}.")
                    }
                    (JobState::Done, Direction::Download) => {
                        format!("Downloaded {name}.")
                    }
                    (JobState::Failed(e), Direction::Upload) => {
                        format!("Upload of {name} failed: {e}")
                    }
                    (JobState::Failed(e), Direction::Download) => {
                        format!("Download of {name} failed: {e}")
                    }
                    _ => continue,
                };
                self.note(line);
                if j.state == JobState::Done {
                    refresh[if j.direction == Direction::Upload {
                        1
                    } else {
                        0
                    }] = true;
                }
            }
        }
        if self.auto_refresh {
            if refresh[0] {
                self.refresh_local();
            }
            if refresh[1] {
                self.remote_op(None, |_| async { Ok(()) });
            }
        }
        if self.follow {
            if let Some(j) = jobs.iter().find(|j| j.state == JobState::Running) {
                self.queue_sel = Some(j.id);
            }
        }
    }

    pub(super) fn stop_listing(&mut self) {
        let mut s = lock(&self.shared);
        if !s.loading || s.client.is_none() {
            return;
        }
        if let Some(stop) = s.stop.take() {
            stop.cancel();
        }
        s.loading = false;
        s.error = Some(format!("Listing stopped. Still showing {}.", s.remote_dir));
        drop(s);

        self.panes[1].back.pop();
        self.ctx.request_repaint();
    }

    pub(super) fn listing_stoppable(&self) -> bool {
        let s = lock(&self.shared);
        self.protocol != "FTPS" && s.loading && s.client.is_some() && s.stop.is_some()
    }

    pub(super) fn connected(&self) -> bool {
        lock(&self.shared).client.is_some()
    }

    pub(super) fn erase_dialog(&mut self, side: Side) {
        if side == Side::Remote && !self.connected() {
            return;
        }
        let Some(r) = self.selected_row(side) else {
            return;
        };
        let items = r.is_dir.then(|| {
            let count: ItemCount = Arc::new(Mutex::new(None));
            match side {
                Side::Local => {
                    *lock(&count) = Some(audit::observe(
                        std::fs::read_dir(&r.path)
                            .map(|d| d.count())
                            .map_err(|e| e.to_string()),
                        "sftp",
                        "erase_dialog",
                        file!(),
                        line!(),
                    ));
                }
                Side::Remote => {
                    let client = lock(&self.shared).client.clone();
                    let (slot, ctx, path) = (count.clone(), self.ctx.clone(), r.path.clone());
                    self.rt.spawn(async move {
                        let n = match client {
                            Some(c) => audit::observe(
                                c.list_dir(&path)
                                    .await
                                    .map(|v| v.len())
                                    .map_err(|e| e.to_string()),
                                "sftp",
                                "erase_dialog",
                                file!(),
                                line!(),
                            ),
                            None => audit::observe(
                                Err("not connected".into()),
                                "sftp",
                                "erase_dialog",
                                file!(),
                                line!(),
                            ),
                        };
                        *lock(&slot) = Some(n);
                        ctx.request_repaint();
                    });
                }
            }
            count
        });
        self.dialog = Some(Dialog::Erase {
            side,
            path: r.path,
            is_dir: r.is_dir,
            items,
            focus: true,
        });
    }

    pub(super) fn rename_dialog(&mut self, side: Side) {
        if side == Side::Remote && !self.connected() {
            return;
        }
        if let Some(r) = self.selected_row(side) {
            self.dialog = Some(Dialog::Rename {
                side,
                from: r.path,
                to: r.name,
                focus: true,
            });
        }
    }

    pub(super) fn properties_dialog(&mut self) {
        if !self.connected() {
            return;
        }
        if let Some(row) = self.selected_row(Side::Remote) {
            self.dialog = Some(Dialog::Properties { row });
        }
    }

    pub(super) fn current_folder_properties_dialog(&mut self, side: Side) {
        let row = match side {
            Side::Local => {
                let dir = self.local_dir.clone();
                let name = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| dir.display().to_string());
                let modified = std::fs::metadata(&dir)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                Row {
                    name,
                    path: dir.display().to_string(),
                    is_dir: true,
                    size: 0,
                    modified,
                    stat: None,
                    diff: None,
                }
            }
            Side::Remote => {
                let dir = lock(&self.shared).remote_dir.clone();
                let name = dir
                    .rsplit('/')
                    .find(|s| !s.is_empty())
                    .unwrap_or(&dir)
                    .to_string();
                Row {
                    name,
                    path: dir,
                    is_dir: true,
                    size: 0,
                    modified: None,
                    stat: None,
                    diff: None,
                }
            }
        };
        self.dialog = Some(Dialog::Properties { row });
    }

    pub(super) fn create_link_dialog(&mut self, side: Side, selected: Option<&Row>) {
        let (link_path, target_path) = match (side, selected) {
            (Side::Local, Some(row)) => (format!("{}.link", row.path), row.path.clone()),
            (Side::Remote, Some(row)) => (format!("{}.link", row.path), row.path.clone()),
            (Side::Local, None) => (
                self.local_dir.join("link").display().to_string(),
                String::new(),
            ),
            (Side::Remote, None) => (
                join_remote(&lock(&self.shared).remote_dir, "link"),
                String::new(),
            ),
        };
        self.dialog = Some(Dialog::CreateLink {
            side,
            link_path,
            target_path,
        });
    }

    pub(super) fn submit_create_link(&self, side: Side, link_path: String, target_path: String) {
        let command = Command::SftpCreateLink {
            profile: self.profile_name.clone(),
            location: match side {
                Side::Local => SftpLinkLocation::Local,
                Side::Remote => SftpLinkLocation::Remote,
            },
            link_path: link_path.clone(),
            target_path,
        };
        if side == Side::Remote {
            return self.core_remote_op(command);
        }
        let (core, shared, ctx) = (self.core.clone(), self.shared.clone(), self.ctx.clone());
        self.rt.spawn(async move {
            match audit::observe(
                core.execute(command).await,
                "sftp",
                "submit_create_link",
                file!(),
                line!(),
            ) {
                Ok(reply) => core.info(
                    reply
                        .detail
                        .unwrap_or_else(|| format!("created link {link_path}")),
                ),
                Err(error) => core.error(format!("could not create link {link_path}: {error}")),
            }
            lock(&shared).local_stale = true;
            ctx.request_repaint();
        });
    }

    pub(super) fn open_remote(&mut self, edit: bool, choose_application: bool) {
        if self.protocol == "SMB" && !edit {
            let Some(row) = self.selected_row(Side::Remote).filter(|r| !r.is_dir) else { return; };
            let Some(client) = lock(&self.shared).client.clone() else { return; };
            let copies = Arc::downgrade(&self.open_copies);
            let (core, ctx) = (self.core.clone(), self.ctx.clone());
            self.note(format!("Opening {}.", row.name));
            self.rt.spawn(async move {
                let result: Result<(), String> = async {
                    let name = Path::new(&row.name).file_name()
                        .filter(|name| *name != "." && *name != "..")
                        .ok_or("Invalid remote file name")?;
                    let dir = tempfile::Builder::new().prefix("brossh-smb-open-").tempdir()
                        .map_err(|e| e.to_string())?;
                    let path = dir.path().join(name);
                    let mut options = std::fs::OpenOptions::new();
                    options.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    let output = options.open(&path).map_err(|e| e.to_string())?;
                    let mut output = tokio::fs::File::from_std(output);
                    client.download_to(&row.path, &mut output).await.map_err(|e| e.to_string())?;
                    drop(output);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))
                            .map_err(|e| e.to_string())?;
                    }
                    let copies = copies.upgrade().ok_or("The SMB tab was closed")?;
                    if choose_application {
                        crate::portal::open_with(&path, false).await?;
                    } else {
                        core.open_local_path(&path.to_string_lossy())?;
                    }
                    lock(&copies).push(dir);
                    Ok(())
                }.await;
                if let Err(error) = result {
                    core.error(format!("Could not open {}: {error}", row.path));
                }
                ctx.request_repaint();
            });
            return;
        }
        if self.webdav { self.note("This operation is not supported by this server."); return; }
        let Some(row) = self.selected_row(Side::Remote).filter(|r| !r.is_dir) else {
            return;
        };
        let core = self.core.clone();
        let command = Command::SftpOpen {
            profile: self.profile_name.clone(),
            path: row.path.clone(),
            edit,
            choose_application,
        };
        self.note(format!(
            "{} {}.",
            if edit { "Editing" } else { "Opening" },
            row.name
        ));
        self.rt.spawn(async move {
            if let Err(e) = audit::observe(
                core.execute(command).await,
                "sftp",
                "open_remote",
                file!(),
                line!(),
            ) {
                core.error(format!("Could not open {}: {e}", row.path));
            }
        });
    }

    pub(super) fn hash_dialog(&mut self, path: String, algorithm: SftpHashAlgorithm) {
        if self.webdav { self.note("This operation is not supported by this server."); return; }
        let result = Arc::new(Mutex::new(None));
        let (core, ctx, slot) = (self.core.clone(), self.ctx.clone(), result.clone());
        let command = Command::SftpHash {
            profile: self.profile_name.clone(),
            path: path.clone(),
            algorithm,
        };
        self.rt.spawn(async move {
            let answer = core.execute(command).await.and_then(|reply| {
                audit::observe(
                    serde_json::from_value::<brossh_control::api::SftpHashInfo>(
                        reply.data.unwrap_or_default(),
                    )
                    .map(|info| info.hex)
                    .map_err(|e| e.to_string()),
                    "sftp",
                    "hash_dialog",
                    file!(),
                    line!(),
                )
            });
            *lock(&slot) = Some(answer);
            ctx.request_repaint();
        });
        self.dialog = Some(Dialog::Hash {
            path,
            algorithm,
            result,
        });
    }

    pub(super) fn mirror_dialog(&mut self, direction: TransferDirection) {
        if self.webdav { self.note("This operation is not supported by this server."); return; }
        let remote_dir = lock(&self.shared).remote_dir.clone();
        let local_dir = self.local_dir.display().to_string();
        let (local, remote) = match direction {
            TransferDirection::Upload => {
                match self.selected_row(Side::Local).filter(|r| r.is_dir) {
                    Some(r) => (r.path, join_remote(&remote_dir, &r.name)),
                    None => (local_dir, remote_dir),
                }
            }
            TransferDirection::Download => {
                match self.selected_row(Side::Remote).filter(|r| r.is_dir) {
                    Some(r) => (self.local_dir.join(&r.name).display().to_string(), r.path),
                    None => (local_dir, remote_dir),
                }
            }
        };
        self.dialog = Some(Dialog::Mirror {
            direction,
            local,
            remote,
            delete_extra: false,
            result: None,
        });
    }

    pub(super) fn run_mirror(
        &mut self,
        direction: TransferDirection,
        local: String,
        remote: String,
        delete_extra: bool,
        dry_run: bool,
    ) {
        let slot = Arc::new(Mutex::new(None));
        let (core, ctx, shared, out) = (
            self.core.clone(),
            self.ctx.clone(),
            self.shared.clone(),
            slot.clone(),
        );
        let command = Command::SftpMirror {
            profile: self.profile_name.clone(),
            direction,
            local_path: local.clone(),
            remote_path: remote.clone(),
            delete_extra,
            dry_run,
        };
        self.rt.spawn(async move {
            let answer = core.execute(command).await.and_then(|reply| {
                audit::observe(
                    serde_json::from_value::<SftpMirrorInfo>(reply.data.unwrap_or_default())
                        .map_err(|e| e.to_string()),
                    "sftp",
                    "run_mirror",
                    file!(),
                    line!(),
                )
            });
            if !dry_run {
                let mut s = lock(&shared);
                s.local_stale = true;
                s.remote_stale = true;
            }
            *lock(&out) = Some(answer);
            ctx.request_repaint();
        });
        self.dialog = Some(Dialog::Mirror {
            direction,
            local,
            remote,
            delete_extra,
            result: Some(slot),
        });
    }

    pub(super) fn clip_selected(&mut self, side: Side, cut: bool) {
        if let Some(r) = self.selected_row(side).filter(|r| cut || !r.is_dir) {
            self.note(format!(
                "{} {}.",
                if cut { "Cut" } else { "Copied" },
                r.name
            ));


            self.ctx.copy_text(r.path.clone());
            self.clip = Some(Clip {
                cut,
                side,
                path: r.path,
                name: r.name,
            });
        }
    }

    pub(super) fn paste(&mut self, side: Side) {
        let Some(clip) = self.clip.clone() else {
            return;
        };
        if clip.side != side {
            return self.note(
                "Copy/cut across panes — drag the file instead (or use the transfer buttons).",
            );
        }
        let to_dir = match side {
            Side::Local => self.local_dir.display().to_string(),
            Side::Remote => lock(&self.shared).remote_dir.clone(),
        };
        let to_path = match side {
            Side::Local => PathBuf::from(&to_dir).join(&clip.name).display().to_string(),
            Side::Remote => join_remote(&to_dir, &clip.name),
        };
        if to_path == clip.path {
            return self.note(format!("{} is already in this folder.", clip.name));
        }
        match side {
            Side::Remote => {
                let (profile, from_path) = (self.profile_name.clone(), clip.path.clone());
                let command = if clip.cut {
                    self.clip = None;
                    Command::SftpRename {
                        profile,
                        from_path,
                        to_path,
                    }
                } else {
                    Command::SftpCopy {
                        profile,
                        from_path,
                        to_path,
                    }
                };
                self.core_remote_op(command);
            }
            Side::Local => {
                let from = PathBuf::from(&clip.path);
                let to = PathBuf::from(&to_path);
                let res = if clip.cut {
                    super::ffi::rename_no_replace(&from, &to)
                } else {
                    copy_no_replace(&from, &to)
                };
                match res {
                    Ok(_) => {
                        self.note(format!(
                            "{} {}.",
                            if clip.cut { "Moved" } else { "Copied" },
                            clip.name
                        ));
                        if clip.cut {
                            self.clip = None;
                        }
                        self.refresh_local();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        self.note(format!("Could not paste: destination {} already exists.", to.display()));
                    }
                    Err(e) => self.note(format!("Could not paste: {e}")),
                }
            }
        }
    }

    pub(super) fn move_dialog(&mut self) {
        if let Some(r) = self.selected_row(Side::Remote) {
            self.dialog = Some(Dialog::MoveTo {
                from: r.path,
                folder: lock(&self.shared).remote_dir.clone(),
                error: None,
            });
        }
    }

    pub(super) fn open_local_path(&mut self, path: &Path) {
        if let Err(e) = audit::observe(
            self.core.open_local_path(&path.to_string_lossy()),
            "sftp",
            "open_local_path",
            file!(),
            line!(),
        ) {
            self.note(format!("Could not open {}: {e}", path.display()));
        }
    }

    pub(super) fn open_local_with(&mut self) {
        let Some(r) = self.selected_row(Side::Local).filter(|r| !r.is_dir) else {
            return;
        };
        let path = PathBuf::from(&r.path);
        let (ctx, core) = (self.ctx.clone(), self.core.clone());
        self.note(format!("Opening {} with…", r.name));
        self.rt.spawn(async move {
            if let Err(e) = crate::portal::open_with(&path, false).await {
                core.error(format!("Could not open {}: {e}", path.display()));
            }
            ctx.request_repaint();
        });
    }
}

#[cfg(test)]
mod local_paste_tests {
    use super::*;

    #[test]
    fn copy_does_not_replace_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        std::fs::write(&source, b"source").unwrap();
        std::fs::write(&destination, b"destination").unwrap();
        let error = copy_no_replace(&source, &destination).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&source).unwrap(), b"source");
        assert_eq!(std::fs::read(&destination).unwrap(), b"destination");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cut_does_not_replace_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let destination = dir.path().join("destination");
        std::fs::write(&source, b"source").unwrap();
        std::fs::write(&destination, b"destination").unwrap();
        let error = super::super::ffi::rename_no_replace(&source, &destination).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&source).unwrap(), b"source");
        assert_eq!(std::fs::read(&destination).unwrap(), b"destination");
    }
}

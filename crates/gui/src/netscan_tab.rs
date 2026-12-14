use crate::core::UiEvent;
use crate::settings::{NetworkColumn, NetworkMethod, NetworkPreset, NetworkSettings, NetworkSort};
use egui::{self, Ui};
use egui_extras::{Column, TableBuilder};
use netscan::{Host, ScanConfig, ScanEvent, Scanner};
use std::{collections::HashSet, net::IpAddr, time::Duration};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub struct NetscanTab {
    core: std::sync::Arc<crate::core::Core>,
    #[cfg(feature = "smb")]
    smb: SmbState,
    runtime: tokio::runtime::Handle,
    settings: NetworkSettings,
    settings_changed_at: Option<std::time::Instant>,
    address: String,
    address_to: String,
    rows: Vec<Host>,
    selection: crate::server_park::ParkSelection,
    targets: Vec<IpAddr>,
    discovered: HashSet<IpAddr>,
    scan_display_inactive: bool,
    options: Option<OptionsDialog>,
    properties: Option<Host>,
    removed: HashSet<IpAddr>,
    connection_prompt: Option<ConnectionPrompt>,
    export_picker: crate::file_pick::Picker,
    export_format: Option<ExportFormat>,
    receiver: Option<mpsc::Receiver<ScanEvent>>,
    rescan: Option<Rescan>,
    cancel: Option<CancellationToken>,
    smb_discovery: bool,
    running: bool,
    scanned: usize,
    total: usize,
    alive: usize,
    activity: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    message: String,
}

impl NetscanTab {
    pub fn new(core: std::sync::Arc<crate::core::Core>) -> Self {
        let runtime = core.runtime().clone();
        let mut settings = core.app_settings().network_scanner;
        settings.sanitize();
        Self {
            core,
            #[cfg(feature = "smb")]
            smb: SmbState::new(&settings),
            runtime,
            settings,
            settings_changed_at: None,
            address: String::new(),
            address_to: String::new(),
            rows: Vec::new(),
            selection: Default::default(),
            targets: Vec::new(),
            discovered: HashSet::new(),
            scan_display_inactive: false,
            options: None,
            properties: None,
            removed: HashSet::new(),
            connection_prompt: None,
            export_picker: Default::default(),
            export_format: None,
            receiver: None,
            rescan: None,
            cancel: None,
            smb_discovery: false,
            running: false,
            scanned: 0,
            total: 0,
            alive: 0,
            activity: Default::default(),
            message: String::new(),
        }
    }

    #[cfg(feature = "smb")]
    pub fn for_smb(
        core: std::sync::Arc<crate::core::Core>,
        address: String,
        username: String,
        password: zeroize::Zeroizing<String>,
        workgroup: String,
    ) -> Self {
        let mut tab = Self::new(core);
        tab.smb_discovery = true;
        tab.smb.username = username;
        tab.smb.password = password;
        if !workgroup.is_empty() {
            tab.smb.workgroup = workgroup;
        }
        if address.is_empty() {
            tab.detect();
        } else {
            tab.address = address;
        }
        if should_autostart_smb(&tab.address, !tab.smb.username.is_empty() || !tab.smb.password.is_empty()) {
            tab.start();
        } else if !tab.address.is_empty() {
            tab.message = "Review the detected range and press Start to send the selected credentials.".into();
        }
        tab
    }

    pub fn is_smb_discovery(&self) -> bool {
        self.smb_discovery
    }

    pub(crate) fn settings_snapshot(&self) -> NetworkSettings {
        self.settings.clone()
    }

    fn detect(&mut self) {
        match netscan::detect_local_ranges() {
            Ok(ranges) if !ranges.is_empty() => {
                self.address = ranges.join(", ");
                self.address_to.clear();
                self.message.clear();
            }
            Ok(_) => self.message = "No active local IPv4 interface found.".into(),
            Err(error) => self.message = format!("Could not detect network: {error}"),
        }
    }

    fn start(&mut self) {
        let range = address_range(&self.address, &self.address_to);
        let targets = match netscan::parse_ranges(&range) {
            Ok(targets) if !targets.is_empty() => targets,
            Ok(_) => {
                self.message = "Enter at least one IPv4 address or range.".into();
                return;
            }
            Err(error) => {
                self.message = error;
                return;
            }
        };
        let mut config = match self.settings.scan_config(targets) {
            Ok(config) => config,
            Err(error) => {
                self.message = error;
                return;
            }
        };
        if self.smb_discovery || cfg!(feature = "smb") && (self.settings.scan_shares || self.settings.only_shares) {
            config.preset = netscan::Preset::Shares;
            if self.smb_discovery { config.always_probe |= config.targets.len() == 1; }
        }
        self.stop();
        self.rows.clear();
        self.selection = Default::default();
        self.discovered.clear();
        self.targets.clone_from(&config.targets);
        self.scan_display_inactive = self.settings.display_inactive;
        self.removed.clear();
        #[cfg(feature = "smb")]
        {
            self.smb.clear_results();
            self.smb.auto_enabled = self.smb_discovery || self.settings.preset == NetworkPreset::Shares || self.settings.scan_shares || self.smb.only_shares;
            self.smb.scan_all_hosts = self.settings.scan_shares;
            self.smb.enumerate_folders = self.settings.enumerate_folders;
            self.smb.enumerate_printers = self.settings.enumerate_printers;
            self.smb.enumerate_other = self.settings.enumerate_other_shares;
        }
        self.scanned = 0;
        self.total = config.targets.len();
        self.alive = 0;
        self.message.clear();
        let (tx, rx) = mpsc::channel(256);
        let cancel = CancellationToken::new();
        self.activity = Default::default();
        self.runtime
            .spawn(Scanner::start_with_activity(config, tx, cancel.clone(), self.activity.clone()));
        self.receiver = Some(rx);
        self.cancel = Some(cancel);
        self.running = true;
    }

    fn rescan(&mut self, ip: IpAddr) {
        if self.running {
            self.message = "Stop the current scan before rescanning a host.".into();
            return;
        }
        #[cfg(feature = "smb")]
        if !self.smb.pending.is_empty() {
            self.message = "Wait for share searches or stop them before rescanning a host.".into();
            return;
        }
        let mut config = match self.settings.scan_config(vec![ip]) {
            Ok(config) => config,
            Err(error) => {
                self.message = error;
                return;
            }
        };
        if self.smb_discovery || cfg!(feature = "smb") && (self.settings.scan_shares || self.settings.only_shares) {
            config.preset = netscan::Preset::Shares;
        }
        #[cfg(feature = "smb")]
        if let IpAddr::V4(host) = ip {
            self.smb.results.remove(&host);
            self.smb.auto_enabled = self.smb_discovery || self.settings.preset == NetworkPreset::Shares || self.settings.scan_shares || self.smb.only_shares;
            self.smb.scan_all_hosts = self.settings.scan_shares;
            self.smb.enumerate_folders = self.settings.enumerate_folders;
            self.smb.enumerate_printers = self.settings.enumerate_printers;
            self.smb.enumerate_other = self.settings.enumerate_other_shares;
        }
        let (tx, rx) = mpsc::channel(256);
        let cancel = CancellationToken::new();
        self.activity = Default::default();
        self.runtime
            .spawn(Scanner::start_with_activity(config, tx, cancel.clone(), self.activity.clone()));
        self.receiver = Some(rx);
        self.cancel = Some(cancel);
        let previously_discovered = self.discovered.remove(&ip);
        self.rescan = Some(Rescan {
            ip,
            found: false,
            warning: false,
            previously_discovered,
            display_inactive: self.settings.display_inactive,
        });
        self.running = true;
        self.scanned = 0;
        self.total = 1;
        self.alive = 0;
        self.message.clear();
    }

    fn stop(&mut self) {
        #[cfg(feature = "smb")]
        self.smb.cancel_tasks();
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        self.receiver = None;
        if let Some(rescan) = self.rescan.take() {
            if rescan.previously_discovered && !rescan.found {
                self.discovered.insert(rescan.ip);
            }
        }
        self.running = false;
    }

    fn drain(&mut self) {
        let Some(receiver) = &mut self.receiver else {
            return;
        };
        let first = match receiver.try_recv() {
            Ok(event) => event,
            Err(mpsc::error::TryRecvError::Empty) => return,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                self.worker_disconnected();
                return;
            }
        };
        let mut indices: std::collections::HashMap<IpAddr, usize> = self.rows.iter().enumerate().map(|(index, host)| (host.ip, index)).collect();
        let mut next = Some(first);
        let mut disconnected = false;
        while let Some(event) = next {
            next = match receiver.try_recv() {
                Ok(event) => Some(event),
                Err(mpsc::error::TryRecvError::Empty) => None,
                Err(mpsc::error::TryRecvError::Disconnected) => { disconnected = true; None }
            };
            match event {
                ScanEvent::Started { total } => self.total = total,
                ScanEvent::HostFound(host) => {
                    self.discovered.insert(host.ip);
                    if let Some(rescan) = &mut self.rescan {
                        if rescan.ip == host.ip {
                            rescan.found = true;
                        }
                    }
                    if self.removed.contains(&host.ip) {
                        continue;
                    }
                    #[cfg(feature = "smb")]
                    self.smb.enqueue_host(&host);
                    match indices.get(&host.ip).copied() {
                        Some(index) => self.rows[index] = host,
                        None => {
                            indices.insert(host.ip, self.rows.len());
                            self.rows.push(host);
                        }
                    }
                }
                ScanEvent::HostUpdated {
                    ip,
                    rtt,
                    mac,
                    vendor,
                    ports,
                } => {
                    if self.removed.contains(&ip) {
                        continue;
                    }
                    if let Some(index) = indices.get(&ip).copied() {
                        let host = &mut self.rows[index];
                        if rtt.is_some() {
                            host.rtt = rtt;
                        }
                        if mac.is_some() {
                            if host.mac != mac { host.vendor = None; }
                            host.mac = mac;
                        }
                        if vendor.is_some() {
                            host.vendor = vendor;
                        }
                        if let Some(ports) = ports {
                            host.ports = ports;
                        }
                        #[cfg(feature = "smb")]
                        self.smb.enqueue_host(host);
                    }
                }
                ScanEvent::HostNamed { ip, name } => {
                    if !self.removed.contains(&ip) {
                        if let Some(index) = indices.get(&ip).copied() {
                            self.rows[index].name = Some(name);
                        }
                    }
                }
                ScanEvent::Warning(warning) => {
                    if let Some(rescan) = &mut self.rescan {
                        rescan.warning = true;
                    }
                    self.message = warning;
                }
                ScanEvent::Progress {
                    scanned,
                    total,
                    alive,
                } => {
                    self.scanned = scanned;
                    self.total = total;
                    self.alive = alive;
                }
                ScanEvent::Error(error) => {
                    self.message = error;
                    if let Some(rescan) = self.rescan.take() {
                        if rescan.previously_discovered && !rescan.found { self.discovered.insert(rescan.ip); }
                    }
                    self.running = false;
                }
                ScanEvent::Finished {
                    scanned,
                    alive,
                    cancelled,
                    elapsed,
                } => {
                    self.scanned = scanned;
                    self.alive = alive;
                    if self.scan_display_inactive && !cancelled && self.rescan.is_none() {
                        self.rows.extend(self.targets.iter().filter(|ip| !self.discovered.contains(ip) && !self.removed.contains(ip)).map(|&ip| Host {
                            ip, rtt: None, name: None, mac: None, vendor: None, ports: Vec::new(),
                        }));
                    }
                    if let Some(rescan) = self.rescan.take() {
                        if rescan.remove_row(cancelled) {
                            if rescan.display_inactive {
                                if let Some(index) = indices.get(&rescan.ip).copied() {
                                    self.rows[index] = Host { ip: rescan.ip, rtt: None, name: None, mac: None, vendor: None, ports: Vec::new() };
                                }
                            } else {
                                self.rows.retain(|host| host.ip != rescan.ip);
                            }
                        } else if !rescan.found && rescan.previously_discovered {
                            self.discovered.insert(rescan.ip);
                        }
                    }
                    self.running = false;
                    self.cancel = None;
                    let outcome = format!(
                        "{} in {:.1}s",
                        if cancelled { "Stopped" } else { "Finished" },
                        elapsed.as_secs_f64()
                    );
                    self.message = if self.message.is_empty() {
                        outcome
                    } else {
                        format!("{outcome} · {}", self.message)
                    };
                }
            }
        }
        self.rows.sort_by_key(|host| host.ip);
        if disconnected { self.worker_disconnected(); }
    }

    fn worker_disconnected(&mut self) {
        self.receiver = None;
        if self.running {
            if let Some(rescan) = self.rescan.take() {
                if rescan.previously_discovered && !rescan.found { self.discovered.insert(rescan.ip); }
            }
            self.running = false;
            self.cancel = None;
            self.message = "Scanner stopped unexpectedly before reporting completion.".into();
        }
    }

    pub fn background(&mut self, ctx: &egui::Context) {
        self.drain();
        #[cfg(feature = "smb")]
        {
            self.smb.drain();
            self.schedule_smb();
            if !self.smb.pending.is_empty() {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        if self.running {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    #[cfg(feature = "smb")]
    fn schedule_smb(&mut self) {
        if self.smb.auto_enabled && self.smb.credentials_error.is_none() {
            if self.smb.queue_dirty {
                self.smb.queue_dirty = false;
                for host in &self.rows {
                    if self.discovered.contains(&host.ip) && !self.removed.contains(&host.ip) {
                        self.smb.enqueue_host(host);
                    }
                }
            }
            while self.smb.pending.len() < 2 {
                let Some(ip) = self.smb.queue.pop_front() else { break };
                self.smb.queued.remove(&ip);
                let eligible = self.rows.binary_search_by_key(&IpAddr::V4(ip), |host| host.ip)
                    .ok().is_some_and(|index| self.rows[index].ports.contains(&445)
                        || self.smb.only_shares || self.smb.scan_all_hosts);
                if self.discovered.contains(&IpAddr::V4(ip)) && !self.removed.contains(&IpAddr::V4(ip))
                    && eligible && !self.smb.results.contains_key(&ip) && !self.smb.pending.contains(&ip)
                {
                    self.smb.scan_host(ip, &self.runtime);
                }
            }
        }
    }

    pub fn ui(&mut self, ui: &mut Ui) {
        self.background(ui.ctx());
        self.collect_export(ui.ctx());
        #[cfg(feature = "smb")]
        let can_stop = self.running || !self.smb.pending.is_empty();
        #[cfg(not(feature = "smb"))]
        let can_stop = self.running;
        let filter_id = ui.make_persistent_id("scanner-filter");
        if self.options.is_none() && self.connection_prompt.is_none() {
            use egui::{Key, KeyboardShortcut, Modifiers};
            let hit = |key| ui.input_mut(|input| input.consume_shortcut(&KeyboardShortcut::new(Modifiers::NONE, key)));
            if hit(Key::F5) && !self.running { self.start(); }
            if hit(Key::F6) && can_stop { self.stop(); self.message = "Stopped".into(); }
            if hit(Key::F7) { self.detect(); }
            if ui.input_mut(|input| input.consume_shortcut(&KeyboardShortcut::new(Modifiers::CTRL, Key::F))) {
                ui.memory_mut(|memory| memory.request_focus(filter_id));
            }
        }
        ui.allocate_ui_with_layout(ui.available_size(), egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.horizontal(|ui| {
                let state = if self.running { "Scanning…" } else if self.message.is_empty() { "Ready" } else { &self.message };
                ui.label(state);
                ui.separator();
                ui.label(format!("Threads {}", self.activity.load(std::sync::atomic::Ordering::Relaxed)));
                ui.separator();
                ui.label(format!("Devices {} / {}", self.alive, self.total));
                if !self.selection.selected.is_empty() {
                    ui.separator();
                    ui.label(format!("Selected {}", self.selection.selected.len()));
                }
            });
            ui.separator();
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                let before = self.settings.clone();
                ui.horizontal_wrapped(|ui| {
                    use crate::{icons, theme::icon_button};
                    if icon_button(ui, icons::ROTATE, "Detect", "Detect local network ranges", true).clicked() {
                        self.detect();
                    }
                    ui.label("IPv4 From");
                    ui.add(egui::TextEdit::singleline(&mut self.address)
                        .hint_text("192.168.1.0/24 or 192.168.1.1-254")
                        .desired_width(220.0));
                    ui.label("To");
                    ui.add(egui::TextEdit::singleline(&mut self.address_to)
                        .hint_text("optional").desired_width(105.0));
                    if icon_button(ui, icons::PLUG_CIRCLE_CHECK, "Start", "Start scanning", !self.running).clicked() {
                        self.start();
                    }
                    if icon_button(ui, icons::STOP, "Stop", "Stop scanning", can_stop).clicked() {
                        self.stop();
                        self.message = "Stopped".into();
                    }
                    crate::buttons::Button::icon(icons::EXPORT, "Export scan results").menu(ui, |ui| {
                        for (label, format) in [("Export CSV…", ExportFormat::Csv), ("Export JSON…", ExportFormat::Json)] {
                            if ui.add_enabled(!self.export_picker.busy(), crate::buttons::Button::new(crate::icons::EXPORT, label)).clicked() {
                                self.export_format = Some(format);
                                let (filter, ext, name) = match format {
                                    ExportFormat::Csv => ("CSV", "csv", "network-scan.csv"),
                                    ExportFormat::Json => ("JSON", "json", "network-scan.json"),
                                };
                                self.export_picker.start(ui.ctx(), crate::file_pick::PickKind::Save,
                                    "Export network scan", (filter, &[ext]), name);
                                ui.close();
                            }
                        }
                    }).response.on_hover_text("Export scan results");
                    if self.export_picker.busy() { ui.spinner(); }
                    ui.label(egui::RichText::new(icons::MAGNIFYING_GLASS)
                        .family(egui::FontFamily::Name(icons::FAMILY.into()))).on_hover_text("Filter results");
                    if ui.add(egui::TextEdit::singleline(&mut self.settings.filter).id(filter_id).hint_text("Filter").desired_width(130.0)).changed() {
                        self.settings_changed_at = Some(std::time::Instant::now());
                    }
                    if icon_button(ui, icons::GEAR, "Options", "Scanner options", true).clicked() {
                        let mut dialog = OptionsDialog::new(&self.settings);
                        #[cfg(feature = "smb")]
                        { dialog.auth = Some(SmbAuthDraft::from_state(&self.smb)); }
                        self.options = Some(dialog);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label("Preset");
                    ui.selectable_value(&mut self.settings.preset, NetworkPreset::Quick, "Quick");
                    ui.selectable_value(&mut self.settings.preset, NetworkPreset::Ports, "Ports");
                    #[cfg(feature = "smb")]
                    ui.selectable_value(&mut self.settings.preset, NetworkPreset::Shares, "Shares");
                });
                #[cfg(feature = "smb")]
                let smb_mode = (self.smb.auto_enabled, self.smb.scan_all_hosts, self.smb.only_shares);
                self.options_dialog_ui(ui.ctx());
                let columns_changed = before.columns != self.settings.columns;
                if self.settings != before {
                    self.settings_changed_at = Some(std::time::Instant::now());
                }
        ui.separator();
        #[cfg(feature = "smb")]
        {
            self.smb.credentials_ui(ui, &self.core);
            if smb_mode != (self.smb.auto_enabled, self.smb.scan_all_hosts, self.smb.only_shares)
                && self.smb.auto_enabled
            {
                self.smb.queue_dirty = true;
                ui.ctx().request_repaint();
            }
            if self.settings.hide_admin_shares != self.smb.hide_admin
                || self.settings.only_shares != self.smb.only_shares
            {
                self.settings.hide_admin_shares = self.smb.hide_admin;
                self.settings.only_shares = self.smb.only_shares;
                self.settings_changed_at = Some(std::time::Instant::now());
            }
        }
        #[cfg(not(feature = "smb"))]
        ui.label("SMB share discovery is unavailable in this build; enable the smb feature.");
        let mut actions = Vec::new();
        let mut clicked_host = None;
        let columns: Vec<_> = self
            .settings
            .columns
            .iter()
            .filter(|entry| {
                entry.visible && (cfg!(feature = "smb") || entry.column != NetworkColumn::Shares)
            })
            .cloned()
            .collect();
        let order: Vec<_> = columns.iter().map(|entry| entry.column).collect();
        let mut observed = Vec::new();
        let filter = self.settings.filter.trim().to_lowercase();
        let mut displayed: Vec<_> = self
            .rows
            .iter()
            .filter(|host| {
                filter.is_empty()
                    || host.ip.to_string().contains(&filter)
                    || host
                        .name
                        .as_ref()
                        .is_some_and(|name| name.to_lowercase().contains(&filter))
                    || host
                        .mac
                        .map(format_mac)
                        .is_some_and(|mac| mac.to_lowercase().contains(&filter))
                    || host
                        .vendor
                        .as_ref()
                        .is_some_and(|vendor| vendor.to_lowercase().contains(&filter))
                    || host
                        .ports
                        .iter()
                        .any(|port| port.to_string().contains(&filter))
            })
            .collect();
        if self.settings.sort != NetworkSort::Address {
        displayed.sort_by(|a, b| {
            #[cfg(feature = "smb")]
            if self.settings.sort == NetworkSort::Shares {
                let count = |host: &Host| match host.ip {
                    IpAddr::V4(ip) => self.smb.results.get(&ip).and_then(|result| result.as_ref().ok())
                        .map(|shares| shares.iter().filter(|share| share_visible(share, self.smb.hide_admin)).count()),
                    _ => None,
                };
                return count(a).cmp(&count(b)).then_with(|| a.ip.cmp(&b.ip));
            }
            compare_hosts(a, b, self.settings.sort)
        });
        }
        if self.settings.descending {
            displayed.reverse();
        }
        #[cfg(feature = "smb")]
        if self.smb.only_shares {
            displayed.retain(|host| matches!(host.ip, IpAddr::V4(ip) if self.smb.results.get(&ip).is_some_and(|result| result.as_ref().is_ok_and(|shares| shares.iter().any(|share| share_visible(share, self.smb.hide_admin))))));
        }
        if self.options.is_none() && !ui.ctx().egui_wants_keyboard_input()
            && ui.input_mut(|input| input.consume_shortcut(&egui::KeyboardShortcut::new(egui::Modifiers::CTRL, egui::Key::A)))
        {
            let visible: Vec<String> = displayed.iter().map(|host| host.ip.to_string()).collect();
            let visible: Vec<&str> = visible.iter().map(String::as_str).collect();
            self.selection.select_all_visible(&visible);
        }
        let heights: Vec<f32> = displayed
            .iter()
            .map(|host| {
                #[cfg(feature = "smb")]
                if !order.is_empty() && self.smb.expanded.contains(&host.ip) {
                    return match host.ip {
                        IpAddr::V4(ip) => match self.smb.results.get(&ip) {
                            Some(Ok(shares)) => {
                                24.0 * (1 + shares
                                    .iter()
                                    .filter(|share| share_visible(share, self.smb.hide_admin))
                                    .count()
                                    .max(1)) as f32
                            }
                            Some(Err(_)) => 48.0,
                            None => 48.0,
                        },
                        _ => 24.0,
                    };
                }
                let _ = host;
                24.0
            })
            .collect();
        egui::ScrollArea::horizontal()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut table = TableBuilder::new(ui)
                    .id_salt(("network-scanner-results", &order))
                    .striped(true)
                    .resizable(true)
                    .auto_shrink([false, false]);

                if columns_changed { table.reset(); }
                for entry in &columns {
                    table = table.column(
                        Column::initial(entry.width as f32)
                            .at_least(40.0)
                            .at_most(1200.0)
                            .clip(true),
                    );
                }
                table
                    .header(22.0, |mut header| {
                        for entry in &columns {
                            header.col(|ui| {
                                observed.push((
                                    entry.column,
                                    ui.max_rect().width().round().clamp(40.0, 1200.0) as u16,
                                ));
                                let sort = column_sort(entry.column);
                                let direction = if self.settings.sort == sort {
                                    if self.settings.descending { " ▼" } else { " ▲" }
                                } else { "" };
                                let label = format!("{}{direction}", entry.column.label());
                                let clicked = if entry.column == NetworkColumn::Rtt {
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.add(crate::buttons::Button::new(crate::icons::SORT, label)).clicked()).inner
                                } else {
                                    ui.add(crate::buttons::Button::new(crate::icons::SORT, label)).clicked()
                                };
                                if clicked {
                                    if self.settings.sort == sort {
                                        self.settings.descending = !self.settings.descending;
                                    } else {
                                        self.settings.sort = sort;
                                        self.settings.descending = false;
                                    }
                                    self.settings_changed_at = Some(std::time::Instant::now());
                                }
                            });
                        }
                    })
                    .body(|body| {
                        body.heterogeneous_rows(heights.iter().copied(), |mut row| {
                            let host = displayed[row.index()];
                            row.set_selected(self.selection.selected.contains(&host.ip.to_string()));
                            for entry in &columns {
                                row.col(|ui| {
                                    let tree_column = order.first() == Some(&entry.column);
                                    ui.horizontal(|ui| {
                                        #[cfg(feature = "smb")]
                                        if tree_column {
                                            if let IpAddr::V4(ip) = host.ip {
                                                let expanded = self.smb.expanded.contains(&host.ip);
                                                if ui.add(crate::buttons::Button::icon(if expanded { crate::icons::CHEVRON_DOWN } else { crate::icons::CHEVRON_RIGHT }, "Show shares")).on_hover_text("Show shares").clicked() {
                                                    if expanded { self.smb.expanded.remove(&host.ip); }
                                                    else {
                                                        self.smb.expanded.insert(host.ip);
                                                        if !self.smb.results.contains_key(&ip) && !self.smb.pending.contains(&ip) {
                                                            self.smb.scan_host(ip, &self.runtime);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        match entry.column {
                                    NetworkColumn::Address => {
                                        let text = egui::RichText::new(host.ip.to_string());
                                        let text = if self.discovered.contains(&host.ip) { text } else { text.weak() };
                                        host_menu(ui.label(text), host, &mut actions, &mut clicked_host, !self.running);
                                    }
                                    NetworkColumn::Name => host_menu(
                                        ui.label(host.name.as_deref().unwrap_or("—")),
                                        host,
                                        &mut actions,
                                        &mut clicked_host,
                                        !self.running,
                                    ),
                                    NetworkColumn::Rtt => {
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            host_menu(
                                                ui.label(host.rtt.map(|rtt| format!("{:.2} ms", rtt.as_secs_f64() * 1000.0)).unwrap_or_else(|| "—".into())),
                                                host, &mut actions, &mut clicked_host, !self.running,
                                            );
                                        });
                                    }
                                    NetworkColumn::Mac => host_menu(
                                        ui.label(
                                            host.mac.map(format_mac).unwrap_or_else(|| "—".into()),
                                        ),
                                        host,
                                        &mut actions,
                                        &mut clicked_host,
                                        !self.running,
                                    ),
                                    NetworkColumn::Vendor => host_menu(
                                        ui.label(host.vendor.as_deref().unwrap_or("—")),
                                        host,
                                        &mut actions,
                                        &mut clicked_host,
                                        !self.running,
                                    ),
                                    NetworkColumn::Ports => host_menu(
                                        ui.label(
                                            host.ports
                                                .iter()
                                                .map(u16::to_string)
                                                .collect::<Vec<_>>()
                                                .join(", "),
                                        ),
                                        host,
                                        &mut actions,
                                        &mut clicked_host,
                                        !self.running,
                                    ),
                                    NetworkColumn::Shares =>
                                    {
                                        #[cfg(feature = "smb")]
                                        if let IpAddr::V4(ip) = host.ip {
                                            match self.smb.results.get(&ip) {
                                                Some(Ok(shares)) => { ui.label(shares.iter().filter(|share| share_visible(share, self.smb.hide_admin)).count().to_string()); }
                                                Some(Err(_)) => { ui.label("Error"); }
                                                None => { ui.label("—"); }
                                            }
                                        } else {
                                            ui.label("IPv4 only");
                                        }
                                    }
                                        }
                                    });
                                    #[cfg(feature = "smb")]
                                    if tree_column && self.smb.expanded.contains(&host.ip) {
                                        if let IpAddr::V4(ip) = host.ip {
                                            self.smb.host_ui(ui, ip, &self.runtime, &self.core);
                                        }
                                    }
                                });
                            }
                        });
                    });
            });
        if let Some((ip, control, shift)) = clicked_host {
            let visible: Vec<String> = displayed.iter().map(|host| host.ip.to_string()).collect();
            let visible: Vec<&str> = visible.iter().map(String::as_str).collect();
            self.selection.click(&ip.to_string(), control, shift, &visible);
        }
        for (column, width) in observed {
            if let Some(entry) = self
                .settings
                .columns
                .iter_mut()
                .find(|entry| entry.column == column)
            {
                if entry.width != width {
                    entry.width = width;
                    self.settings_changed_at = Some(std::time::Instant::now());
                }
            }
        }
        for action in actions {
            self.apply_action(ui.ctx(), action);
        }
        self.connection_prompt_ui(ui.ctx());
        #[cfg(feature = "smb")]
        if let Some((path, comment)) = &self.smb.properties {
            let mut open = true;
            crate::dialogs::Dialog::new("Share properties").open(&mut open).show(ui.ctx(), |ui| {
                ui.label(format!("Path: {path}"));
                ui.label(format!("Description: {comment}"));
                crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
            });
            if !open { self.smb.properties = None; }
        }
        if let Some(host) = &self.properties {
            let mut open = true;
            crate::dialogs::Dialog::new("Host properties").open(&mut open).show(ui.ctx(), |ui| {
                ui.label(format!("IP address: {}", host.ip));
                ui.label(format!("Host name: {}", host.name.as_deref().unwrap_or("—")));
                ui.label(format!("MAC address: {}", host.mac.map(format_mac).unwrap_or_else(|| "—".into())));
                ui.label(format!("Device type: {}", host.vendor.as_deref().unwrap_or("—")));
                ui.label(format!("Open ports: {}", host.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")));
                crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
            });
            if !open { self.properties = None; }
        }
        if let Some(changed_at) = self.settings_changed_at {
            let delay = Duration::from_millis(750);
            if changed_at.elapsed() >= delay {
                self.persist_settings();
            } else {
                ui.ctx()
                    .request_repaint_after(delay.saturating_sub(changed_at.elapsed()));
            }
        }
            });
        });
    }

    fn options_dialog_ui(&mut self, ctx: &egui::Context) {
        #[cfg(feature = "smb")]
        let core = self.core.clone();
        let modal_id = egui::Id::new(("network-scanner-options", self as *const Self as usize));
        let Some(dialog) = &mut self.options else { return };
        let mut accept = false;
        let mut cancel = false;
        let response = crate::dialogs::Dialog::new("Network scanner options").id(modal_id).modal().show(ctx, |ui| {

                ui.horizontal_wrapped(|ui| {
                    for page in OptionsPage::ALL {
                        ui.selectable_value(&mut dialog.page, page, page.label());
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical().max_height((ctx.content_rect().height() - 270.0).clamp(100.0, 420.0)).show(ui, |ui| {
                    for page in OptionsPage::ALL {
                        if dialog.search.trim().is_empty() {
                            if dialog.page != page { continue; }
                        } else if !page.matches(&dialog.search) {
                            continue;
                        }
                        let t = crate::theme::Tokens::get(ui.ctx());
                        crate::widgets::group_box(ui, page.label(), t.card, |ui| {
                        options_page(ui, &mut dialog.draft, page);
                        #[cfg(feature = "smb")]
                        if page == OptionsPage::Shares {
                            if let Some(auth) = &mut dialog.auth { auth.ui(ui, &core); }
                        }
                        });
                    }
                });
                ui.separator();
                ui.add(egui::TextEdit::singleline(&mut dialog.search).hint_text("Find a setting…").desired_width(ui.available_width()));
                crate::dialogs::footer(ui, |ui| {
                    #[cfg(feature = "smb")]
                    let valid = dialog.auth.as_ref().is_none_or(|auth| auth.error.is_none());
                    #[cfg(not(feature = "smb"))]
                    let valid = true;
                    if ui.add_enabled(valid, crate::dialogs::primary(ui, crate::icons::CHECK, "OK")).clicked() { accept = true; }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() { cancel = true; }
                });
            });
        if accept {
            let mut draft = dialog.draft.clone();
            draft.sanitize();
            self.settings = draft;
            #[cfg(feature = "smb")]
            {
                if let Some(auth) = dialog.auth.take() {
                    if self.smb.username != auth.username || *self.smb.password != *auth.password || self.smb.workgroup != auth.workgroup || self.smb.selected_profile != auth.selected_profile {
                        self.smb.clear_results();
                    }
                    self.smb.username = auth.username;
                    self.smb.password = auth.password;
                    self.smb.workgroup = auth.workgroup;
                    self.smb.profiles = auth.profiles;
                    self.smb.selected_profile = auth.selected_profile;
                    self.smb.credentials_error = None;
                }
                self.smb.hide_admin = self.settings.hide_admin_shares;
                self.smb.only_shares = self.settings.only_shares;
                if !self.running {
                    self.smb.enumerate_folders = self.settings.enumerate_folders;
                    self.smb.enumerate_printers = self.settings.enumerate_printers;
                    self.smb.enumerate_other = self.settings.enumerate_other_shares;
                }
                if self.smb.only_shares { self.smb.auto_enabled = true; }
            }
        }
        if accept || cancel || response.should_close() { self.options = None; }
    }

    fn persist_settings(&mut self) {
        if self.settings_changed_at.take().is_some() {
            self.core.notify(UiEvent::NetworkScannerSettingsChanged(
                self.settings.clone(),
            ));
        }
    }

    fn collect_export(&mut self, ctx: &egui::Context) {
        let Some(chosen) = self.export_picker.take() else {
            return;
        };
        let Some(format) = self.export_format.take() else {
            return;
        };
        let Some(path) = chosen else {
            return;
        };
        let hosts: Vec<_> = self
            .rows
            .iter()
            .map(|host| {
                #[cfg(feature = "smb")]
                let (shares, share_error) = match host.ip {
                    IpAddr::V4(ip) => match self.smb.results.get(&ip) {
                        Some(Ok(shares)) => (
                            shares
                                .iter()
                                .map(|share| crate::netscan_export::ExportShare {
                                    name: share.name.clone(),
                                    comment: share.comment.clone(),
                                })
                                .collect(),
                            None,
                        ),
                        Some(Err(error)) => (Vec::new(), Some(error.clone())),
                        None => (Vec::new(), None),
                    },
                    _ => (Vec::new(), None),
                };
                #[cfg(not(feature = "smb"))]
                let (shares, share_error) = (Vec::new(), None);
                crate::netscan_export::ExportHost {
                    ip: host.ip,
                    rtt_ms: host.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
                    mac: host.mac.map(format_mac),
                    name: host.name.clone(),
                    vendor: host.vendor.clone(),
                    ports: host.ports.clone(),
                    shares,
                    share_error,
                }
            })
            .collect();
        let core = self.core.clone();
        let ctx = ctx.clone();
        self.runtime.spawn_blocking(move || {
            use std::io::Write;
            let result = (|| -> Result<(), String> {
                let file = std::fs::File::create(&path).map_err(|e| e.to_string())?;
                let mut writer = std::io::BufWriter::new(file);
                match format {
                    ExportFormat::Csv => crate::netscan_export::write_csv(&mut writer, &hosts)?,
                    ExportFormat::Json => crate::netscan_export::write_json(&mut writer, &hosts)?,
                }
                writer.flush().map_err(|e| e.to_string())
            })();
            let (text, error) = match result {
                Ok(()) => (
                    format!("Network scan exported to {}", path.display()),
                    false,
                ),
                Err(error) => (
                    format!(
                        "Could not export network scan to {}: {error}",
                        path.display()
                    ),
                    true,
                ),
            };
            core.notify(UiEvent::Notice { text, error });
            ctx.request_repaint();
        });
    }

    fn apply_action(&mut self, ctx: &egui::Context, action: HostAction) {
        match action {
            HostAction::Rdp(ip) => self.open_connection_prompt(ip, ConnectionKind::Rdp),
            HostAction::Vnc(ip) => self.open_connection_prompt(ip, ConnectionKind::Vnc),
            HostAction::Ssh(ip, sftp) => self.open_connection_prompt(
                ip,
                if sftp {
                    ConnectionKind::Sftp
                } else {
                    ConnectionKind::Ssh
                },
            ),
            HostAction::Http(ip) => ctx.open_url(egui::OpenUrl::new_tab(format!("http://{ip}"))),
            HostAction::Https(ip) => ctx.open_url(egui::OpenUrl::new_tab(format!("https://{ip}"))),
            HostAction::Properties(ip) => self.properties = self.rows.iter().find(|host| host.ip == ip).cloned(),
            #[cfg(feature = "smb")]
            HostAction::Smb(ip) => self.core.notify(UiEvent::OpenSmbDiscovery {
                address: ip.to_string(), username: self.smb.username.clone(),
                password: self.smb.password.clone(), workgroup: self.smb.workgroup.clone(),
            }),
            HostAction::Copy(ip) => ctx.copy_text(ip.to_string()),
            HostAction::CopySelected => ctx.copy_text(self.selection.selected.iter().cloned().collect::<Vec<_>>().join("\n")),
            HostAction::Rescan(ip) => self.rescan(ip),
            HostAction::Remove(ip) => {
                self.removed.insert(ip);
                self.rows.retain(|host| host.ip != ip);
                let visible: Vec<String> = self.rows.iter().map(|host| host.ip.to_string()).collect();
                let visible: Vec<&str> = visible.iter().map(String::as_str).collect();
                self.selection.retain_visible(&visible);
            }
            HostAction::Wake(mac) => {
                let core = self.core.clone();
                self.runtime.spawn(async move {
                    let result = tokio::task::spawn_blocking(move || {
                        crate::core::send_magic_packet(&format_mac(mac), None)
                    })
                    .await;
                    let (text, error) = match result {
                        Ok(Ok(())) => ("Wake-on-LAN packet sent".to_owned(), false),
                        Ok(Err(error)) => (error, true),
                        Err(error) => (format!("Wake-on-LAN failed: {error}"), true),
                    };
                    core.notify(UiEvent::Notice { text, error });
                });
            }
        }
    }

    fn open_connection_prompt(&mut self, ip: IpAddr, kind: ConnectionKind) {
        let profiles = self
            .core
            .profiles()
            .unwrap_or_default()
            .into_iter()
            .filter(|profile| {
                !matches!(kind, ConnectionKind::Ssh | ConnectionKind::Sftp)
                    || profile.host == ip.to_string()
            })
            .map(|profile| profile.name)
            .collect();
        self.connection_prompt = Some(ConnectionPrompt {
            ip,
            kind,
            username: String::new(),
            password: String::new(),
            profiles,
            selected_profile: None,
        });
    }

    fn connection_prompt_ui(&mut self, ctx: &egui::Context) {
        let Some(prompt) = &mut self.connection_prompt else {
            return;
        };
        let mut proceed = false;
        let mut cancel = false;
        let dialog = crate::dialogs::Dialog::new(format!("Open {}", prompt.kind.label()))
            
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("Connect to {}", prompt.ip));
                egui::ComboBox::from_label("Credentials")
                    .selected_text(
                        prompt
                            .selected_profile
                            .as_deref()
                            .unwrap_or("Enter manually"),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut prompt.selected_profile, None, "Enter manually");
                        for name in &prompt.profiles {
                            ui.selectable_value(
                                &mut prompt.selected_profile,
                                Some(name.clone()),
                                name,
                            );
                        }
                    });
                if prompt.selected_profile.is_none() {
                    if !matches!(prompt.kind, ConnectionKind::Vnc) {
                        ui.horizontal(|ui| {
                            ui.label("Username");
                            ui.text_edit_singleline(&mut prompt.username);
                        });
                    }
                    if matches!(prompt.kind, ConnectionKind::Rdp | ConnectionKind::Vnc) {
                        ui.horizontal(|ui| {
                            ui.label("Password");
                            ui.add(egui::TextEdit::singleline(&mut prompt.password).password(true));
                        });
                    }
                } else if matches!(prompt.kind, ConnectionKind::Rdp | ConnectionKind::Vnc) {
                    ui.label("Selected profile credentials will be sent to this host.");
                }
                crate::dialogs::footer(ui, |ui| {
                    let valid = prompt.selected_profile.is_some()
                        || matches!(prompt.kind, ConnectionKind::Vnc | ConnectionKind::Rdp)
                        || !prompt.username.trim().is_empty();
                    if ui
                        .add_enabled(valid, crate::dialogs::primary(ui, crate::icons::SIGN_IN, "Connect"))
                        .clicked()
                    {
                        proceed = true;
                    }
                    if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                        cancel = true;
                    }
                });
            });
        if dialog.should_close() { cancel = true; proceed = false; }
        if proceed {
            let ip = prompt.ip.to_string();
            if let Some(name) = &prompt.selected_profile {
                let core = self.core.clone();
                let name = name.clone();
                let kind = prompt.kind;
                self.runtime.spawn(async move {
                    let result = match kind {
                        ConnectionKind::Ssh | ConnectionKind::Sftp => {
                            core.open_discovered_ssh_profile(
                                &name,
                                &ip,
                                matches!(kind, ConnectionKind::Sftp),
                            )
                            .await
                        }
                        ConnectionKind::Rdp | ConnectionKind::Vnc => core.open_discovered_desktop(
                            &name,
                            &ip,
                            matches!(kind, ConnectionKind::Rdp),
                        ),
                    };
                    if let Err(error) = result {
                        core.notify(UiEvent::Notice {
                            text: format!("Connection to {ip} failed: {error}"),
                            error: true,
                        });
                    }
                });
            } else {
                match prompt.kind {
                    ConnectionKind::Ssh | ConnectionKind::Sftp => {
                        self.core.notify(UiEvent::OpenNetworkConnection {
                            host: ip,
                            username: prompt.username.trim().to_owned(),
                            sftp: matches!(prompt.kind, ConnectionKind::Sftp),
                        })
                    }
                    ConnectionKind::Rdp => self.core.notify(UiEvent::OpenRdp {
                        host: ip,
                        port: 3389,
                        username: prompt.username.clone(),
                        password: prompt.password.clone(),
                        width: 1280,
                        height: 800,
                    }),
                    ConnectionKind::Vnc => self.core.notify(UiEvent::OpenVnc {
                        host: ip,
                        port: 5900,
                        password: prompt.password.clone(),
                    }),
                }
            }
        }
        if proceed || cancel {
            self.connection_prompt = None;
        }
    }
}

impl NetworkSettings {
    fn scan_config(&self, targets: Vec<IpAddr>) -> Result<ScanConfig, String> {
        let mut settings = self.clone();
        settings.sanitize();
        let ports = if settings.preset == NetworkPreset::Quick {
            Vec::new()
        } else {
            let ports = settings
                .ports
                .split(',')
                .map(|value| {
                    value
                        .trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|port| *port != 0)
                        .ok_or_else(|| format!("Invalid TCP port: {}", value.trim()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if ports.len() > 1024 {
                return Err("At most 1024 TCP ports are allowed".into());
            }
            ports
        };
        Ok(ScanConfig {
            targets,
            max_in_flight: settings.max_in_flight,
            timeout: Duration::from_millis(settings.timeout_ms),
            attempts: settings.attempts,
            method: match settings.method {
                NetworkMethod::Icmp => netscan::DiscoveryMethod::Icmp,
                NetworkMethod::Arp => netscan::DiscoveryMethod::Arp,
                NetworkMethod::Both => netscan::DiscoveryMethod::Both,
            },
            preset: match settings.preset {
                NetworkPreset::Quick => netscan::Preset::Quick,
                NetworkPreset::Ports => netscan::Preset::Ports,
                NetworkPreset::Shares => netscan::Preset::Shares,
            },
            ports,
            port_timeout: Duration::from_millis(settings.port_timeout_ms),
            always_probe: settings.always_probe,
            resolve_names: settings.resolve_names,
            resolve_vendor: settings.resolve_vendor,
            resolve_mdns: settings.resolve_mdns,
            resolve_netbios: settings.resolve_netbios,
            allow_arp_outside_subnet: settings.allow_arp_outside_subnet,
        })
    }
}
fn column_move_target(indices: &[usize], position: usize, up: bool) -> Option<usize> {
    let target = if up { position.checked_sub(1)? } else { position.checked_add(1)? };
    indices.get(target).copied()
}

fn address_range(from: &str, to: &str) -> String {
    if to.trim().is_empty() { from.trim().to_owned() }
    else { format!("{}-{}", from.trim(), to.trim()) }
}

#[cfg(feature = "smb")]
fn should_autostart_smb(address: &str, has_credentials: bool) -> bool {
    !address.is_empty() && (!has_credentials || netscan::parse_ranges(address).is_ok_and(|targets| targets.len() == 1))
}

fn column_sort(column: NetworkColumn) -> NetworkSort {
    match column {
        NetworkColumn::Address => NetworkSort::Address,
        NetworkColumn::Name => NetworkSort::Name,
        NetworkColumn::Rtt => NetworkSort::Rtt,
        NetworkColumn::Mac => NetworkSort::Mac,
        NetworkColumn::Vendor => NetworkSort::Vendor,
        NetworkColumn::Ports => NetworkSort::Ports,
        NetworkColumn::Shares => NetworkSort::Shares,
    }
}

fn compare_hosts(a: &Host, b: &Host, sort: NetworkSort) -> std::cmp::Ordering {
    let ordering = match sort {
        NetworkSort::Address | NetworkSort::Shares => a.ip.cmp(&b.ip),
        NetworkSort::Name => a.name.as_ref().map(|s| s.to_lowercase()).cmp(&b.name.as_ref().map(|s| s.to_lowercase())),
        NetworkSort::Rtt => a.rtt.cmp(&b.rtt),
        NetworkSort::Mac => a.mac.cmp(&b.mac),
        NetworkSort::Vendor => a.vendor.as_ref().map(|s| s.to_lowercase()).cmp(&b.vendor.as_ref().map(|s| s.to_lowercase())),
        NetworkSort::Ports => a.ports.cmp(&b.ports),
    };
    ordering.then_with(|| a.ip.cmp(&b.ip))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionsPage { General, Ports, Shares, View, Shortcuts }
impl OptionsPage {
    const ALL: [Self; 5] = [Self::General, Self::Ports, Self::Shares, Self::View, Self::Shortcuts];
    fn label(self) -> &'static str {
        match self { Self::General => "General", Self::Ports => "Ports", Self::Shares => "Shares", Self::View => "View", Self::Shortcuts => "Shortcuts" }
    }
    fn keywords(self) -> &'static str {
        match self {
            Self::General => "general discovery threads ping timeout ms attempts method icmp arp both always analyse hosts even if ping failed analyze probe display inactive devices after scanning resolve host names system dns resolve names with mdns default interface resolve names with netbios udp 137 resolve hardware vendors allow arp outside local subnet",
            Self::Ports => "ports tcp ports connect timeout ms quick preset skips port checks",
            Self::Shares => "shares scan for shared resources enumerate folders enumerate printers enumerate communications and ipc resources hide administrative shares only show hosts with shares select smb credentials authentication load vault profiles smb user password workgroup manual anonymous filter",
            Self::View => "view descending sort order columns width ip address mac address rtt name vendor open ports shares",
            Self::Shortcuts => "shortcuts f5 start scanning f6 stop scanning f7 detect local ranges ctrl+f focus the results filter ctrl+a select all visible hosts ctrl+w close the current workspace tab",
        }
    }
    fn matches(self, query: &str) -> bool {
        fn normalise(text: &str) -> String {
            text.split(|c: char| !c.is_alphanumeric()).filter(|part| !part.is_empty())
                .map(str::to_lowercase).collect::<Vec<_>>().join(" ")
        }
        normalise(self.keywords()).contains(&normalise(query))
    }
}
struct OptionsDialog { draft: NetworkSettings, page: OptionsPage, search: String, #[cfg(feature = "smb")] auth: Option<SmbAuthDraft> }
impl OptionsDialog {
    fn new(settings: &NetworkSettings) -> Self { Self { draft: settings.clone(), page: OptionsPage::General, search: String::new(), #[cfg(feature = "smb")] auth: None } }
}
fn options_page(ui: &mut Ui, settings: &mut NetworkSettings, page: OptionsPage) {
    match page {
        OptionsPage::General => {
            ui.horizontal_wrapped(|ui| {
                ui.label("Discovery");
                ui.radio_value(&mut settings.method, NetworkMethod::Icmp, "ICMP");
                ui.radio_value(&mut settings.method, NetworkMethod::Arp, "ARP");
                ui.radio_value(&mut settings.method, NetworkMethod::Both, "Both");
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Threads"); ui.add(egui::DragValue::new(&mut settings.max_in_flight).range(1..=1024));
                ui.label("Ping timeout, ms"); ui.add(egui::DragValue::new(&mut settings.timeout_ms).range(10..=60_000));
                ui.label("Attempts"); ui.add(egui::DragValue::new(&mut settings.attempts).range(1..=10));
            });
            ui.checkbox(&mut settings.always_probe, "Always analyse hosts even if ping failed");
            ui.checkbox(&mut settings.display_inactive, "Display inactive devices after scanning");
            ui.checkbox(&mut settings.resolve_names, "Resolve host names (system DNS)");
            ui.checkbox(&mut settings.resolve_mdns, "Resolve names with mDNS (default interface)");
            ui.checkbox(&mut settings.resolve_netbios, "Resolve names with NetBIOS (UDP 137)");
            ui.checkbox(&mut settings.resolve_vendor, "Resolve hardware vendors");
            ui.checkbox(&mut settings.allow_arp_outside_subnet, "Allow ARP outside local subnet");
        }
        OptionsPage::Ports => {
            ui.horizontal(|ui| { ui.label("TCP ports"); ui.text_edit_singleline(&mut settings.ports); });
            ui.horizontal(|ui| { ui.label("Connect timeout, ms"); ui.add(egui::DragValue::new(&mut settings.port_timeout_ms).range(10..=60_000)); });
            ui.label("The Quick preset skips port checks.");
        }
        OptionsPage::Shares => {
            ui.checkbox(&mut settings.scan_shares, "Scan for shared resources");
            ui.checkbox(&mut settings.enumerate_folders, "Enumerate folders");
            ui.checkbox(&mut settings.enumerate_printers, "Enumerate printers");
            ui.checkbox(&mut settings.enumerate_other_shares, "Enumerate communications and IPC resources");
            ui.checkbox(&mut settings.hide_admin_shares, "Hide administrative shares");
            ui.checkbox(&mut settings.only_shares, "Only show hosts with shares");
        }
        OptionsPage::View => {
            ui.checkbox(&mut settings.descending, "Descending sort order");
            let mut move_column = None;
            let shown_indices: Vec<_> = settings.columns.iter().enumerate()
                .filter_map(|(index, entry)| (cfg!(feature = "smb") || entry.column != NetworkColumn::Shares).then_some(index)).collect();
            for (position, &index) in shown_indices.iter().enumerate() {
                let entry = &mut settings.columns[index];
                ui.horizontal(|ui| {
                    ui.checkbox(&mut entry.visible, entry.column.label());
                    if ui.add_enabled(position > 0, crate::buttons::Button::icon(crate::icons::ARROW_UP, "Move column up")).clicked() {
                        move_column = column_move_target(&shown_indices, position, true).map(|target| (index, target));
                    }
                    if ui.add_enabled(position + 1 < shown_indices.len(), crate::buttons::Button::icon(crate::icons::ARROW_DOWN, "Move column down")).clicked() {
                        move_column = column_move_target(&shown_indices, position, false).map(|target| (index, target));
                    }
                });
            }
            if let Some((from, to)) = move_column { settings.columns.swap(from, to); }
        }
        OptionsPage::Shortcuts => {
            ui.label("F5 — start scanning");
            ui.label("F6 — stop scanning");
            ui.label("F7 — detect local ranges");
            ui.label("Ctrl+F — focus the results filter");
            ui.label("Ctrl+A — select all visible hosts");
            ui.label("Ctrl+W — close the current workspace tab");
        }
    }
}

#[derive(Clone, Copy)]
enum ExportFormat {
    Csv,
    Json,
}

#[derive(Clone, Debug)]
enum HostAction {
    Rdp(IpAddr),
    Vnc(IpAddr),
    Ssh(IpAddr, bool),
    Http(IpAddr),
    Https(IpAddr),
    Properties(IpAddr),
    #[cfg(feature = "smb")]
    Smb(IpAddr),
    Copy(IpAddr),
    CopySelected,
    Wake([u8; 6]),
    Remove(IpAddr),
    Rescan(IpAddr),
}

struct Rescan {
    ip: IpAddr,
    found: bool,
    warning: bool,
    previously_discovered: bool,
    display_inactive: bool,
}
impl Rescan {
    fn remove_row(&self, cancelled: bool) -> bool {
        !self.found && !self.warning && !cancelled
    }
}

#[derive(Clone, Copy)]
enum ConnectionKind {
    Ssh,
    Sftp,
    Rdp,
    Vnc,
}
impl ConnectionKind {
    fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Sftp => "SFTP",
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
        }
    }
}
struct ConnectionPrompt {
    ip: IpAddr,
    kind: ConnectionKind,
    username: String,
    password: String,
    profiles: Vec<String>,
    selected_profile: Option<String>,
}
impl Drop for ConnectionPrompt {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn host_menu(
    response: egui::Response,
    host: &Host,
    actions: &mut Vec<HostAction>,
    clicked_host: &mut Option<(IpAddr, bool, bool)>,
    can_rescan: bool,
) {
    let response = response.interact(egui::Sense::click());
    if response.clicked() {
        let modifiers = response.ctx.input(|input| input.modifiers);
        *clicked_host = Some((host.ip, modifiers.command || modifiers.ctrl, modifiers.shift));
    }
    response.context_menu(|ui| {
        if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy selected addresses")).clicked() {
            actions.push(HostAction::CopySelected);
            ui.close();
        }
        #[cfg(feature = "smb")]
        if ui.add(crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Open SMB shares")).clicked() {
            actions.push(HostAction::Smb(host.ip));
            ui.close();
        }
        for (icon, label, action) in [
            (crate::icons::TERMINAL, "Open SSH", HostAction::Ssh(host.ip, false)),
            (crate::icons::FOLDER_OPEN, "Open SFTP", HostAction::Ssh(host.ip, true)),
            (crate::icons::DISPLAY, "Open RDP", HostAction::Rdp(host.ip)),
            (crate::icons::DISPLAY, "Open VNC", HostAction::Vnc(host.ip)),
            (crate::icons::EXTERNAL, "Open HTTP", HostAction::Http(host.ip)),
            (crate::icons::EXTERNAL, "Open HTTPS", HostAction::Https(host.ip)),
            (crate::icons::COPY, "Copy address", HostAction::Copy(host.ip)),
            (crate::icons::GEAR, "Properties", HostAction::Properties(host.ip)),
        ] {
            if ui.add(crate::buttons::Button::new(icon, label)).clicked() {
                actions.push(action);
                ui.close();
            }
        }
        if ui
            .add_enabled(host.mac.is_some(), crate::buttons::Button::new(crate::icons::BOLT, "Wake on LAN"))
            .clicked()
        {
            if let Some(mac) = host.mac {
                actions.push(HostAction::Wake(mac));
            }
            ui.close();
        }
        if ui
            .add_enabled(can_rescan, crate::buttons::Button::new(crate::icons::ROTATE, "Rescan"))
            .clicked()
        {
            actions.push(HostAction::Rescan(host.ip));
            ui.close();
        }
        if ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Remove")).clicked() {
            actions.push(HostAction::Remove(host.ip));
            ui.close();
        }
    });
}
impl Drop for NetscanTab {
    fn drop(&mut self) {
        self.persist_settings();
        self.stop();
    }
}

#[cfg(feature = "smb")]
struct SmbAuthDraft {
    username: String,
    password: zeroize::Zeroizing<String>,
    workgroup: String,
    profiles: Vec<String>,
    selected_profile: Option<String>,
    error: Option<String>,
}

#[cfg(feature = "smb")]
impl SmbAuthDraft {
    fn from_state(state: &SmbState) -> Self {
        Self { username: state.username.clone(), password: state.password.clone(), workgroup: state.workgroup.clone(),
            profiles: state.profiles.clone(), selected_profile: state.selected_profile.clone(), error: state.credentials_error.clone() }
    }

    fn ui(&mut self, ui: &mut Ui, core: &crate::core::Core) {
        ui.separator();
        ui.label("Authentication");
        ui.horizontal(|ui| {
            if ui.add(crate::buttons::Button::new(crate::icons::IMPORT, "Load vault profiles")).clicked() {
                match core.profiles() {
                    Ok(profiles) => { self.profiles = profiles.into_iter().map(|profile| profile.name).collect(); self.error = None; }
                    Err(error) => { self.profiles.clear(); self.error = Some(error); }
                }
            }
            let previous = self.selected_profile.clone();
            egui::ComboBox::from_label("SMB credentials")
                .selected_text(self.selected_profile.as_deref().unwrap_or("Manual / anonymous"))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.selected_profile, None, "Manual / anonymous");
                    for name in &self.profiles { ui.selectable_value(&mut self.selected_profile, Some(name.clone()), name); }
                });
            if self.selected_profile != previous {
                self.username.clear();
                zeroize::Zeroize::zeroize(&mut *self.password);
                self.error = None;
                if let Some(name) = self.selected_profile.as_deref() {
                    match core.smb_profile_credentials(name) {
                        Ok((username, password)) => { self.username = username; self.password = password; }
                        Err(error) => self.error = Some(error),
                    }
                }
            }
        });
        let mut changed = false;
        ui.horizontal(|ui| {
            let label = ui.label("SMB user").id;
            changed |= ui.text_edit_singleline(&mut self.username).labelled_by(label).changed();
            let label = ui.label("Password").id;
            changed |= ui.add(egui::TextEdit::singleline(&mut *self.password).password(true)).labelled_by(label).changed();
            let label = ui.label("Workgroup").id;
            changed |= ui.text_edit_singleline(&mut self.workgroup).labelled_by(label).changed();
        });
        if changed { self.selected_profile = None; self.error = None; }
        if let Some(error) = &self.error { ui.colored_label(ui.visuals().error_fg_color, format!("SMB credentials: {error}")); }
        ui.label("Credentials are sent to hosts during share discovery.");
    }
}

#[cfg(feature = "smb")]
struct SmbState {
    scanner: std::sync::Arc<netscan::smb::ShareScanner>,
    tx: mpsc::Sender<(std::net::Ipv4Addr, Result<Vec<netscan::smb::Share>, String>)>,
    rx: mpsc::Receiver<(std::net::Ipv4Addr, Result<Vec<netscan::smb::Share>, String>)>,
    results:
        std::collections::BTreeMap<std::net::Ipv4Addr, Result<Vec<netscan::smb::Share>, String>>,
    pending: std::collections::BTreeSet<std::net::Ipv4Addr>,
    queue: std::collections::VecDeque<std::net::Ipv4Addr>,
    queued: HashSet<std::net::Ipv4Addr>,
    queue_dirty: bool,
    expanded: HashSet<IpAddr>,
    properties: Option<(String, String)>,
    username: String,
    password: zeroize::Zeroizing<String>,
    workgroup: String,
    profiles: Vec<String>,
    selected_profile: Option<String>,
    credentials_error: Option<String>,
    hide_admin: bool,
    only_shares: bool,
    auto_enabled: bool,
    enumerate_folders: bool,
    enumerate_printers: bool,
    enumerate_other: bool,
    scan_all_hosts: bool,
    cancel: CancellationToken,
}

#[cfg(feature = "smb")]
impl SmbState {
    fn new(settings: &NetworkSettings) -> Self {
        let (tx, rx) = mpsc::channel(128);
        Self {
            scanner: std::sync::Arc::new(netscan::smb::ShareScanner::new(
                2,
                Duration::from_secs(8),
            )),
            tx,
            rx,
            results: Default::default(),
            pending: Default::default(),
            queue: Default::default(),
            queued: Default::default(),
            queue_dirty: false,
            expanded: Default::default(),
            properties: None,
            username: String::new(),
            password: zeroize::Zeroizing::new(String::new()),
            workgroup: "WORKGROUP".into(),
            profiles: Vec::new(),
            selected_profile: None,
            credentials_error: None,
            hide_admin: settings.hide_admin_shares,
            only_shares: settings.only_shares,
            auto_enabled: false,
            enumerate_folders: settings.enumerate_folders,
            enumerate_printers: settings.enumerate_printers,
            enumerate_other: settings.enumerate_other_shares,
            scan_all_hosts: false,
            cancel: CancellationToken::new(),
        }
    }
    fn clear_results(&mut self) {
        self.cancel_tasks();
        self.results.clear();
        self.expanded.clear();
    }
    fn cancel_tasks(&mut self) {
        self.cancel.cancel();
        self.cancel = CancellationToken::new();
        self.auto_enabled = false;
        self.scan_all_hosts = false;
        let (tx, rx) = mpsc::channel(128);
        self.tx = tx;
        self.rx = rx;
        self.pending.clear();
        self.queue.clear();
        self.queued.clear();
        self.queue_dirty = false;
    }
    fn enqueue_host(&mut self, host: &Host) {
        let IpAddr::V4(ip) = host.ip else { return };
        if self.auto_enabled
            && (host.ports.contains(&445) || self.only_shares || self.scan_all_hosts)
            && !self.results.contains_key(&ip)
            && !self.pending.contains(&ip)
            && self.queued.insert(ip)
        {
            self.queue.push_back(ip);
        }
    }
    fn drain(&mut self) {
        while let Ok((host, result)) = self.rx.try_recv() {
            self.pending.remove(&host);
            self.results.insert(host, result);
        }
    }
    fn credentials_ui(&mut self, ui: &mut Ui, core: &crate::core::Core) {
        ui.horizontal(|ui| {
            if ui.add(crate::buttons::Button::new(crate::icons::IMPORT, "Load vault profiles")).clicked() {
                match core.profiles() {
                    Ok(profiles) => {
                        self.profiles = profiles.into_iter().map(|profile| profile.name).collect();
                        if self.selected_profile.is_none() { self.credentials_error = None; }
                    }
                    Err(error) => {
                        self.profiles.clear();
                        self.credentials_error = Some(error);
                    }
                }
            }
            let before = self.selected_profile.clone();
            egui::ComboBox::from_label("SMB credentials")
                .selected_text(
                    self.selected_profile
                        .as_deref()
                        .unwrap_or("Manual / anonymous"),
                )
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.selected_profile, None, "Manual / anonymous");
                    for name in &self.profiles {
                        ui.selectable_value(&mut self.selected_profile, Some(name.clone()), name);
                    }
                });
            if self.selected_profile != before {

                self.clear_results();
                self.username.clear();
                zeroize::Zeroize::zeroize(&mut *self.password);
                self.credentials_error = None;
                if let Some(name) = self.selected_profile.as_deref() {
                    match core.smb_profile_credentials(name) {
                        Ok((username, password)) => {
                            self.username = username;
                            self.password = password;
                        }
                        Err(error) => self.credentials_error = Some(error),
                    }
                }
            }
        });
        ui.label("Search shares sends the selected credentials to discovered hosts.");
        if let Some(error) = &self.credentials_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!("SMB credentials: {error}"),
            );
        }
        let mut changed = false;
        ui.horizontal(|ui| {
            let user = ui.label("SMB user").id;
            changed |= ui
                .add(egui::TextEdit::singleline(&mut self.username).desired_width(110.0))
                .labelled_by(user)
                .changed();
            let password = ui.label("Password").id;
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut *self.password)
                        .password(true)
                        .desired_width(110.0),
                )
                .labelled_by(password)
                .changed();
            let workgroup = ui.label("Workgroup").id;
            changed |= ui
                .add(egui::TextEdit::singleline(&mut self.workgroup).desired_width(100.0))
                .labelled_by(workgroup)
                .changed();
        });
        if changed {
            self.selected_profile = None;
            self.credentials_error = None;
            self.clear_results();
        }
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.hide_admin, "Hide administrative shares");
            if ui.add_enabled(self.credentials_error.is_none(), crate::buttons::Button::new(crate::icons::MAGNIFYING_GLASS, "Search shares")).clicked() {
                self.auto_enabled = true;
                self.scan_all_hosts = true;
            }
            if ui
                .checkbox(&mut self.only_shares, "Only hosts with shares")
                .changed()
                && self.only_shares
            {
                self.auto_enabled = true;
            }
        });
        if self.only_shares {
            let errors = self
                .results
                .values()
                .filter(|result| result.is_err())
                .count();
            if errors > 0 {
                ui.label(format!(
                    "{errors} SMB share lookups failed; disable the filter to see errors."
                ));
            }
        }
        if self.only_shares && !self.pending.is_empty() {
            ui.label(format!(
                "Searching shares ({} in progress)…",
                self.pending.len()
            ));
        }
        if !self.pending.is_empty() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
    }
    fn scan_host(&mut self, host: std::net::Ipv4Addr, runtime: &tokio::runtime::Handle) {
        if self.credentials_error.is_some() {
            return;
        }
        if !self.pending.insert(host) {
            return;
        }
        let scanner = self.scanner.clone();
        let credentials = netscan::smb::Credentials {
            username: self.username.clone(),
            password: self.password.clone(),
            workgroup: self.workgroup.clone(),
        };
        let tx = self.tx.clone();
        let cancel = self.cancel.child_token();
        let printers = self.enumerate_printers;
        let other = self.enumerate_other;
        let folders = self.enumerate_folders;
        runtime.spawn(async move {
            let operation = async {
                match tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::net::TcpStream::connect((host, 445)),
                )
                .await
                {
                    Ok(Ok(_)) => scanner.scan_with_types(host, credentials, false, folders, printers, other).await,
                    _ => Err("SMB port 445 is closed or unreachable".into()),
                }
            };
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                result = operation => result,
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {},
                _ = tx.send((host, result)) => {},
            }
        });
    }
    fn host_ui(
        &mut self,
        ui: &mut Ui,
        host: std::net::Ipv4Addr,
        runtime: &tokio::runtime::Handle,
        core: &std::sync::Arc<crate::core::Core>,
    ) {
        if self.pending.contains(&host) {
            ui.indent(("share-list", host), |ui| { ui.label("Searching…"); });
            return;
        }
        ui.indent(("share-list", host), |ui| {
            match self.results.get(&host) {
                None => { ui.label("Share search unavailable"); }
                Some(Err(error)) => {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
                Some(Ok(shares))
                    if !shares
                        .iter()
                        .any(|share| share_visible(share, self.hide_admin)) =>
                {
                    ui.label("No accessible shares");
                }
                Some(Ok(shares)) => {
                    for share in shares
                        .iter()
                        .filter(|share| share_visible(share, self.hide_admin))
                    {
                        let is_file = share.kind == netscan::smb::ShareKind::File;
                        let label = match share.kind {
                            netscan::smb::ShareKind::File => share.name.clone(),
                            netscan::smb::ShareKind::Printer => format!("{} (printer)", share.name),
                            netscan::smb::ShareKind::Communications => format!("{} (communications)", share.name),
                            netscan::smb::ShareKind::Ipc => format!("{} (IPC)", share.name),
                        };
                        let response = ui.selectable_label(false, label);
                        let mut explore = is_file && response.double_clicked();
                        let uri = smb_uri(host, &share.name);
                        response.context_menu(|ui| {
                            if ui.add_enabled(is_file, crate::buttons::Button::new(crate::icons::FOLDER_OPEN, "Explore")).clicked() { explore = true; ui.close(); }
                            if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy path")).clicked() { ui.ctx().copy_text(uri.clone()); ui.close(); }
                            if ui.add(crate::buttons::Button::new(crate::icons::GEAR, "Properties")).clicked() {
                                self.properties = Some((uri.clone(), share.comment.clone()));
                                ui.close();
                            }
                            for (label, command) in [("Map", "mount"), ("Disk space", "info")] {
                                if ui.add_enabled(is_file, crate::buttons::Button::new(if command == "mount" { crate::icons::PLUG } else { crate::icons::HARD_DRIVE }, label)).clicked() {
                                    let uri = uri.clone();
                                    let core = core.clone();
                                    let username = self.username.clone();
                                    let password = self.password.clone();
                                    let workgroup = self.workgroup.clone();
                                    let share_name = share.name.clone();
                                    runtime.spawn(async move {
                                        if command == "info" {
                                            let result = crate::smb_atomic::disk_space(&host.to_string(), &share_name, &username, &password, &workgroup).await;
                                            let (text, error) = match result {
                                                Ok((free, total)) => (format!("{uri}: {free} bytes free of {total} bytes"), false),
                                                Err(error) => (format!("Could not read disk space for {uri}: {error}"), true),
                                            };
                                            core.notify(UiEvent::Notice { text, error });
                                            return;
                                        }
                                        #[cfg(target_os = "linux")]
                                        {
                                            let result = crate::smb_fuse::mount(host.to_string(), share_name, username, password, workgroup).await;
                                            let (text, error) = match result {
                                                Ok(path) => (format!("Mounted {uri} at {}", path.display()), false),
                                                Err(error) => (format!("Could not mount {uri}: {error}"), true),
                                            };
                                            core.notify(UiEvent::Notice { text, error });
                                            return;
                                        }
                                        #[cfg(not(target_os = "linux"))]
                                        {
                                        let mut cmd = tokio::process::Command::new("gio");
                                        cmd.arg(command);
                                        if command == "info" { cmd.args(["--filesystem", "-a", "filesystem::size,filesystem::free"]); }
                                        let result = tokio::time::timeout(Duration::from_secs(30), cmd.arg(&uri).stdin(std::process::Stdio::null()).kill_on_drop(true).output()).await;
                                        let (text, error) = match result {
                                            Ok(Ok(output)) if output.status.success() => (format!("{uri}: {}", String::from_utf8_lossy(&output.stdout).trim()), false),
                                            Ok(Ok(output)) => (format!("{uri}: {}", String::from_utf8_lossy(&output.stderr).trim()), true),
                                            Ok(Err(error)) => (format!("Could not start gio: {error}"), true),
                                            Err(_) => (format!("{uri}: operation timed out"), true),
                                        };
                                        core.notify(UiEvent::Notice { text, error });
                                        }
                                    });
                                    ui.close();
                                }
                            }
                        });
                        if explore {
                            core.notify(crate::core::UiEvent::OpenSmbShare {
                                host,
                                share: share.name.clone(),
                                username: self.username.clone(),
                                password: self.password.clone(),
                                workgroup: self.workgroup.clone(),
                            });
                        }
                    }
                }
            }
        });
    }
}

#[cfg(feature = "smb")]
pub(crate) fn smb_uri(host: std::net::Ipv4Addr, share: &str) -> String {
    use std::fmt::Write;
    let mut uri = format!("smb://{host}/");
    for byte in share.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

#[cfg(feature = "smb")]
fn share_visible(share: &netscan::smb::Share, hide_admin: bool) -> bool {
    !hide_admin || !share.name.ends_with('$')
}

#[cfg(all(test, feature = "smb"))]
mod smb_tests {
    use super::*;
    #[test]
    fn smb_candidate_queue_deduplicates_and_reacts_to_ports_and_modes() {
        let mut state = SmbState::new(&NetworkSettings::default());
        state.auto_enabled = true;
        let ip: std::net::Ipv4Addr = "192.0.2.10".parse().unwrap();
        let mut host = Host { ip: IpAddr::V4(ip), rtt: None, name: None, mac: None, vendor: None, ports: vec![] };
        state.enqueue_host(&host);
        assert!(state.queue.is_empty());
        host.ports.push(445);
        state.enqueue_host(&host);
        state.enqueue_host(&host);
        assert_eq!(state.queue.iter().copied().collect::<Vec<_>>(), vec![ip]);
        state.cancel_tasks();
        assert!(state.queue.is_empty());
        assert!(state.queued.is_empty());
        state.auto_enabled = true;
        state.scan_all_hosts = true;
        host.ports.clear();
        state.enqueue_host(&host);
        assert_eq!(state.queue.pop_front(), Some(ip));
    }
    #[test]
    fn credentialed_ranges_require_explicit_start() {
        assert!(!should_autostart_smb("192.0.2.0/24", true));
        assert!(!should_autostart_smb("192.0.2.1-10", true));
        assert!(!should_autostart_smb("bad range", true));
        assert!(should_autostart_smb("192.0.2.1", true));
        assert!(should_autostart_smb("192.0.2.0/24", false));
    }
    #[test]
    fn share_uri_escapes_reserved_and_non_ascii_characters() {
        assert_eq!(smb_uri("192.0.2.1".parse().unwrap(), "Team #1"), "smb://192.0.2.1/Team%20%231");
        assert_eq!(smb_uri("192.0.2.1".parse().unwrap(), "é"), "smb://192.0.2.1/%C3%A9");
    }
    #[test]
    fn administrative_filter_changes_without_requery() {
        let share = netscan::smb::Share {
            name: "C$".into(),
            comment: String::new(),
            kind: netscan::smb::ShareKind::File,
        };
        assert!(!share_visible(&share, true));
        assert!(share_visible(&share, false));
    }
    #[test]
    fn cancel_invalidates_old_generation() {
        let mut state = SmbState::new(&NetworkSettings::default());
        let old_tx = state.tx.clone();
        let old_token = state.cancel.clone();
        state.pending.insert(std::net::Ipv4Addr::LOCALHOST);
        state.cancel_tasks();
        assert!(old_token.is_cancelled());
        assert!(!state.cancel.is_cancelled());
        assert!(state.pending.is_empty());
        assert!(old_tx
            .try_send((std::net::Ipv4Addr::LOCALHOST, Ok(vec![])))
            .is_err());
    }
}

#[cfg(test)]
mod rescan_tests {
    use super::*;
    #[test]
    fn closed_worker_channel_stops_scan_and_reports_failure() {
        let (mut tab, _rt, _dir) = tab();
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        tab.receiver = Some(rx);
        tab.running = true;
        tab.drain();
        assert!(!tab.running);
        assert!(tab.receiver.is_none());
        assert!(tab.message.contains("unexpectedly"));
    }
    fn tab() -> (NetscanTab, tokio::runtime::Runtime, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let (events, _receiver) = std::sync::mpsc::channel();
        let core = crate::core::Core::new(crate::paths::Paths::under(dir.path()), rt.handle().clone(), events).unwrap();
        (NetscanTab::new(core), rt, dir)
    }

    #[test]
    fn rescan_miss_keeps_inactive_row_and_stop_restores_previous_status() {
        let (mut tab, _rt, _dir) = tab();
        let ip: IpAddr = "192.0.2.8".parse().unwrap();
        tab.rows.push(Host { ip, rtt: Some(Duration::from_millis(2)), name: Some("old".into()), mac: None, vendor: None, ports: vec![445] });
        tab.rescan = Some(Rescan { ip, found: false, warning: false, previously_discovered: true, display_inactive: true });
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(ScanEvent::Finished { scanned: 1, alive: 0, cancelled: false, elapsed: Duration::ZERO }).unwrap();
        tab.receiver = Some(rx);
        tab.drain();
        assert_eq!(tab.rows.len(), 1);
        assert_eq!(tab.rows[0].name, None);
        assert!(!tab.discovered.contains(&ip));
        tab.rescan = Some(Rescan { ip, found: false, warning: false, previously_discovered: true, display_inactive: true });
        tab.stop();
        assert!(tab.discovered.contains(&ip));
    }

    #[test]
    fn batched_events_update_new_hosts_and_keep_address_order() {
        let (mut tab, _rt, _dir) = tab();
        let high: IpAddr = "192.0.2.9".parse().unwrap();
        let low: IpAddr = "192.0.2.1".parse().unwrap();
        let (tx, rx) = mpsc::channel(3);
        for ip in [high, low] {
            tx.try_send(ScanEvent::HostFound(Host { ip, rtt: None, name: None, mac: None, vendor: None, ports: vec![] })).unwrap();
        }
        tx.try_send(ScanEvent::HostNamed { ip: high, name: "host".into() }).unwrap();
        tab.receiver = Some(rx);
        tab.drain();
        assert_eq!(tab.rows.iter().map(|h| h.ip).collect::<Vec<_>>(), vec![low, high]);
        assert_eq!(tab.rows[1].name.as_deref(), Some("host"));
    }
    #[test]
    fn background_drains_scanner_and_requests_another_frame() {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let (events, _receiver) = std::sync::mpsc::channel();
        let core = crate::core::Core::new(crate::paths::Paths::under(dir.path()), rt.handle().clone(), events).unwrap();
        let mut tab = NetscanTab::new(core);
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(ScanEvent::Started { total: 42 }).unwrap();
        tab.receiver = Some(rx);
        tab.running = true;
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| tab.background(ui.ctx()));
        assert_eq!(tab.total, 42);
        assert!(output.viewport_output[&egui::ViewportId::ROOT].repaint_delay <= Duration::from_millis(100));
        output.textures_delta.clear();
    }
    #[test]
    fn only_complete_clean_miss_removes_old_result() {
        let mut rescan = Rescan {
            ip: "127.0.0.1".parse().unwrap(),
            found: false,
            warning: false,
            previously_discovered: true,
            display_inactive: false,
        };
        assert!(rescan.remove_row(false));
        assert!(!rescan.remove_row(true));
        rescan.warning = true;
        assert!(!rescan.remove_row(false));
        rescan.warning = false;
        rescan.found = true;
        assert!(!rescan.remove_row(false));
    }
}

#[cfg(test)]
mod column_move_tests {
    use super::column_move_target;
    #[test]
    fn moves_skip_hidden_smb_and_stop_at_visible_edges() {
        let indices = [0, 1, 3, 4];
        assert_eq!(column_move_target(&indices, 1, false), Some(3));
        assert_eq!(column_move_target(&indices, 2, true), Some(1));
        assert_eq!(column_move_target(&indices, 0, true), None);
        assert_eq!(column_move_target(&indices, 3, false), None);
    }
}

#[cfg(test)]
mod sorting_tests {
    use super::*;

    #[test]
    fn host_fields_sort_by_value_with_ip_tiebreaker() {
        let mut a = Host { ip: "192.0.2.10".parse().unwrap(), rtt: Some(Duration::from_millis(9)), name: Some("zulu".into()), mac: Some([2, 0, 0, 0, 0, 0]), vendor: Some("vendor-z".into()), ports: vec![443] };
        let mut b = Host { ip: "192.0.2.2".parse().unwrap(), rtt: Some(Duration::from_millis(1)), name: Some("Alpha".into()), mac: Some([1, 0, 0, 0, 0, 0]), vendor: Some("vendor-a".into()), ports: vec![22] };
        for column in [NetworkSort::Address, NetworkSort::Name, NetworkSort::Rtt, NetworkSort::Mac, NetworkSort::Vendor, NetworkSort::Ports] {
            assert!(compare_hosts(&a, &b, column).is_gt(), "{column:?}");
        }
        a.name = Some("same".into());
        b.name = Some("SAME".into());
        assert!(compare_hosts(&a, &b, NetworkSort::Name).is_gt());
    }

    #[test]
    fn defaults_match_scanner_columns_and_old_settings_enable_folders() {
        let settings: NetworkSettings = serde_json::from_str("{}").unwrap();
        let order: Vec<_> = settings.columns.iter().map(|entry| entry.column).collect();
        assert_eq!(order, [NetworkColumn::Address, NetworkColumn::Mac, NetworkColumn::Rtt, NetworkColumn::Name, NetworkColumn::Vendor, NetworkColumn::Ports, NetworkColumn::Shares]);
        assert!(settings.enumerate_folders);
    }

    #[test]
    fn search_matches_visible_options_case_insensitively() {
        for text in ["Enumerate printers", "Enumerate folders", "Scan for shared resources", "Hide administrative shares"] {
            assert!(OptionsPage::Shares.matches(text), "{text}");
        }
        assert!(OptionsPage::General.matches("Always analyse hosts even if ping failed"));
        assert!(OptionsPage::General.matches("Resolve host names (system DNS)"));
        assert!(OptionsPage::Shares.matches("Workgroup"));
        assert!(OptionsPage::Ports.matches("Connect timeout"));
        assert!(OptionsPage::General.matches("Ping timeout, ms"));
        assert!(OptionsPage::Ports.matches("Connect timeout, ms"));
        assert!(OptionsPage::General.matches("Resolve names with mDNS (default interface)"));
        assert!(OptionsPage::General.matches("Resolve names with NetBIOS (UDP 137)"));
    }

    #[test]
    fn from_to_and_cidr_form_valid_ranges() {
        assert_eq!(netscan::parse_ranges(&address_range("192.0.2.1", "192.0.2.3")).unwrap().len(), 3);
        assert_eq!(netscan::parse_ranges(&address_range("192.0.2.0/30", "")).unwrap().len(), 2);
        assert!(netscan::parse_ranges(&address_range("192.0.2.0/30", "192.0.2.3")).is_err());
    }

    #[test]
    fn selection_range_follows_visible_sorted_order() {
        let mut selection = crate::server_park::ParkSelection::default();
        let visible = ["192.0.2.9", "192.0.2.2", "192.0.2.1"];
        selection.click(visible[0], false, false, &visible);
        selection.click(visible[2], false, true, &visible);
        assert_eq!(selection.selected.len(), 3);
        selection.click(visible[1], true, false, &visible);
        assert!(!selection.selected.contains(visible[1]));
        selection.select_all_visible(&visible[..2]);
        assert_eq!(selection.selected.len(), 2);
        assert!(!selection.selected.contains(visible[2]));
    }

    #[test]
    fn options_draft_does_not_modify_saved_settings() {
        let settings = NetworkSettings::default();
        let mut dialog = OptionsDialog::new(&settings);
        dialog.draft.always_probe = true;
        assert!(!settings.always_probe);
        assert!(dialog.draft.always_probe);
    }
}

#[cfg(test)]
mod column_egui_tests {
    use egui_extras::{Column, TableBuilder};
    fn frame(ctx: &egui::Context, order: u8, initial: f32, reset: bool) -> f32 {
        let mut observed = 0.0;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let table = TableBuilder::new(ui).id_salt(("results", order)).resizable(true)
                    .column(Column::initial(initial).at_least(40.0).at_most(1200.0).clip(true));
                if reset { table.reset(); }
                table.header(22.0, |mut header| {
                    header.col(|ui| { observed = ui.max_rect().width(); ui.label("header"); });
                }).body(|_body| {});
            });
        });
        output.textures_delta.clear();
        observed
    }
    #[test]
    fn resetting_cached_order_uses_latest_width() {
        let ctx = egui::Context::default();
        assert_eq!(frame(&ctx, 0, 100.0, false), 100.0);
        assert_eq!(frame(&ctx, 1, 200.0, false), 200.0);
        assert_eq!(frame(&ctx, 0, 200.0, false), 100.0);
        assert_eq!(frame(&ctx, 0, 200.0, true), 200.0);
    }
}

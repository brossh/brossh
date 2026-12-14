use std::collections::{BTreeMap, VecDeque};

pub const DEFAULT_CAPACITY: usize = 50;
pub const MAX_ENTRY_CHARS: usize = 4096;
pub const PREVIEW_CHARS: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreRule {
    PrivateKey,
    OtpauthUri,
    TotpSecret,
    TooLong,
}

pub const DEFAULT_IGNORE_RULES: [IgnoreRule; 4] = [
    IgnoreRule::PrivateKey,
    IgnoreRule::OtpauthUri,
    IgnoreRule::TotpSecret,
    IgnoreRule::TooLong,
];

impl IgnoreRule {
    pub fn matches(self, text: &str) -> bool {
        match self {
            IgnoreRule::PrivateKey => {
                (text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----"))
                    || text.contains("PuTTY-User-Key-File-")
            }
            IgnoreRule::OtpauthUri => text
                .trim_start()
                .get(..10)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("otpauth://")),
            IgnoreRule::TotpSecret => looks_like_totp_secret(text),
            IgnoreRule::TooLong => text.chars().count() > MAX_ENTRY_CHARS,
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            IgnoreRule::PrivateKey => "private key",
            IgnoreRule::OtpauthUri => "otpauth:// URI",
            IgnoreRule::TotpSecret => "TOTP secret",
            IgnoreRule::TooLong => "longer than 4096 characters",
        }
    }
}

fn looks_like_totp_secret(text: &str) -> bool {
    let trimmed = text.trim();
    let groups: Vec<&str> = trimmed.split(' ').collect();
    let grouped = groups.len() > 1 && groups.iter().all(|g| g.len() == 4);
    let compact: String = groups.concat();
    let body = compact.trim_end_matches('=');
    let base32 = |c: char| c.is_ascii_uppercase() || ('2'..='7').contains(&c);
    let uppercase = body.chars().all(base32);
    let lowercase = body.chars().all(|c| base32(c.to_ascii_uppercase()) && !c.is_ascii_uppercase());
    (16..=128).contains(&body.len())
        && (uppercase || (grouped && lowercase))
        && body.chars().any(|c| c.is_ascii_digit())
        && body.chars().any(|c| c.is_ascii_alphabetic())
}

pub fn preview(text: &str) -> String {
    let flat = text.trim().replace("\r\n", "\n").replace('\n', " ⏎ ");
    if flat.chars().count() > PREVIEW_CHARS {
        let mut cut: String = flat.chars().take(PREVIEW_CHARS).collect();
        cut.push('…');
        cut
    } else {
        flat
    }
}

fn masked(text: &str) -> String {
    "•".repeat(text.chars().count().clamp(1, 12))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: u64,
    pub text: String,
}

#[derive(Debug)]
pub struct ClipboardHistory {
    entries: VecDeque<Entry>,
    capacity: usize,
    next_id: u64,
    pub slots: BTreeMap<String, String>,
    pub ignore: Vec<IgnoreRule>,
    pub paused: bool,
    pub masked: bool,
    pub skipped: usize,
    pub filter: String,
    slot_draft: Option<(u64, String)>,
}

impl Default for ClipboardHistory {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl ClipboardHistory {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            next_id: 0,
            slots: BTreeMap::new(),
            ignore: DEFAULT_IGNORE_RULES.to_vec(),
            paused: false,
            masked: false,
            skipped: 0,
            filter: String::new(),
            slot_draft: None,
        }
    }

    pub fn ignored_by(&self, text: &str) -> Option<IgnoreRule> {
        self.ignore.iter().copied().find(|rule| rule.matches(text))
    }

    pub fn record(&mut self, text: &str) -> bool {
        if self.paused || text.trim().is_empty() {
            return false;
        }
        if self.ignored_by(text).is_some() {
            self.skipped += 1;
            return false;
        }
        self.entries.retain(|entry| entry.text != text);
        self.next_id += 1;
        self.entries.push_front(Entry { id: self.next_id, text: text.to_owned() });
        self.entries.truncate(self.capacity);
        true
    }

    pub fn recent(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.text.as_str())
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn forget(&mut self, id: u64) {
        self.entries.retain(|entry| entry.id != id);
    }

    pub fn save_slot(&mut self, name: &str, text: &str) -> bool {
        let name = name.trim();
        if name.is_empty() {
            return false;
        }
        self.slots.insert(name.to_owned(), text.to_owned());
        true
    }

    pub fn slot(&self, name: &str) -> Option<&str> {
        self.slots.get(name).map(String::as_str)
    }

    pub fn remove_slot(&mut self, name: &str) -> Option<String> {
        self.slots.remove(name)
    }

    pub fn slot_names(&self) -> impl Iterator<Item = &str> {
        self.slots.keys().map(String::as_str)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.skipped = 0;
        self.slot_draft = None;
    }

    fn shown(&self, text: &str) -> String {
        if self.masked { masked(text) } else { preview(text) }
    }

    fn filter_matches(&self, haystack: &[&str]) -> bool {
        let needle = self.filter.trim().to_lowercase();
        needle.is_empty() || haystack.iter().any(|h| h.to_lowercase().contains(&needle))
    }
}

enum Action {
    Copy(String),
    StartSlot(u64),
    SaveSlot,
    CancelSlot,
    Forget(u64),
    DeleteSlot(String),
    Clear,
}

pub fn history_window(ui: &mut egui::Ui, history: &mut ClipboardHistory) {
    let mut actions = Vec::new();
    ui.horizontal(|ui| {
        let label = ui.label("Filter");
        ui.add(egui::TextEdit::singleline(&mut history.filter).hint_text("text or slot name").desired_width(180.0))
            .labelled_by(label.id);
        ui.checkbox(&mut history.paused, "Pause recording");
        ui.checkbox(&mut history.masked, "Mask values");
    });
    if history.paused {
        ui.weak("Recording is paused; copies are not kept.");
    }
    if history.skipped > 0 {
        ui.weak(format!("{} secret-looking copies were not kept.", history.skipped));
    }
    ui.separator();
    ui.strong(format!("Recent ({})", history.len()));
    let mut draft = history.slot_draft.take();
    egui::ScrollArea::vertical().id_salt("clipboard_recent").max_height(320.0).show(ui, |ui| {
        if history.is_empty() {
            ui.weak("Nothing copied yet.");
        }
        for entry in history.entries() {
            if !history.filter_matches(&[&entry.text]) {
                continue;
            }
            ui.horizontal(|ui| {
                if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy")).clicked() {
                    actions.push(Action::Copy(entry.text.clone()));
                }
                if ui.add(crate::buttons::Button::new(crate::icons::SAVE, "Save as slot…")).clicked() {
                    actions.push(Action::StartSlot(entry.id));
                }
                if ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Forget")).clicked() {
                    actions.push(Action::Forget(entry.id));
                }
                ui.add(egui::Label::new(egui::RichText::new(history.shown(&entry.text)).monospace()).truncate())
                    .on_hover_text(if history.masked { "Masked".to_owned() } else { preview(&entry.text) });
            });
            if let Some((id, name)) = draft.as_mut() {
                if *id == entry.id {
                    ui.horizontal(|ui| {
                        let label = ui.label("Slot name");
                        let response = ui
                            .add(egui::TextEdit::singleline(name).hint_text("prod-db").desired_width(160.0))
                            .labelled_by(label.id);
                        let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let verb = if history.slots.contains_key(name.trim()) { "Replace slot" } else { "Save slot" };
                        if ui.add_enabled(!name.trim().is_empty(), crate::buttons::Button::new(crate::icons::SAVE, verb)).clicked() || enter {
                            actions.push(Action::SaveSlot);
                        }
                        if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                            actions.push(Action::CancelSlot);
                        }
                    });
                }
            }
        }
    });
    history.slot_draft = draft;
    if !history.is_empty() && ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Clear history")).clicked() {
        actions.push(Action::Clear);
    }
    ui.separator();
    ui.strong(format!("Slots ({})", history.slots.len()));
    if history.slots.is_empty() {
        ui.weak("Use \"Save as slot…\" to keep a value under a name.");
    }
    for (name, text) in &history.slots {
        if !history.filter_matches(&[name, text]) {
            continue;
        }
        ui.horizontal(|ui| {
            if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy slot")).clicked() {
                actions.push(Action::Copy(text.clone()));
            }
            if ui.add(crate::buttons::Button::new(crate::icons::TRASH, "Delete slot")).clicked() {
                actions.push(Action::DeleteSlot(name.clone()));
            }
            ui.strong(name);
            ui.add(egui::Label::new(egui::RichText::new(history.shown(text)).monospace()).truncate());
        });
    }
    for action in actions {
        match action {
            Action::Copy(text) => {
                ui.ctx().copy_text(text.clone());
                history.record(&text);
            }
            Action::StartSlot(id) => history.slot_draft = Some((id, String::new())),
            Action::SaveSlot => {
                if let Some((id, name)) = history.slot_draft.take() {
                    let text = history.entries.iter().find(|e| e.id == id).map(|e| e.text.clone());
                    match text {
                        Some(text) if history.save_slot(&name, &text) => {}
                        Some(_) => history.slot_draft = Some((id, name)),
                        None => {}
                    }
                }
            }
            Action::CancelSlot => history.slot_draft = None,
            Action::Forget(id) => history.forget(id),
            Action::DeleteSlot(name) => {
                history.remove_slot(&name);
            }
            Action::Clear => history.clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::kittest::Queryable;
    use egui_kittest::Harness;

    const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";

    fn recent(history: &ClipboardHistory) -> Vec<&str> {
        history.recent().collect()
    }

    #[test]
    fn record_dedupes_and_keeps_most_recent_first() {
        let mut history = ClipboardHistory::default();
        assert!(history.record("10.0.0.1"));
        assert!(history.record("ssh root@bastion"));
        assert!(history.record("10.0.0.1"));
        assert_eq!(recent(&history), ["10.0.0.1", "ssh root@bastion"]);
        let ids: Vec<u64> = history.entries().map(|e| e.id).collect();
        assert!(ids[0] > ids[1]);
    }

    #[test]
    fn record_ignores_empty_and_whitespace() {
        let mut history = ClipboardHistory::default();
        assert!(!history.record(""));
        assert!(!history.record("  \n\t "));
        assert!(history.is_empty());
        assert_eq!(history.skipped, 0);
    }

    #[test]
    fn record_is_bounded_by_capacity() {
        let mut history = ClipboardHistory::with_capacity(3);
        for n in 0..5 {
            history.record(&format!("host-{n}"));
        }
        assert_eq!(recent(&history), ["host-4", "host-3", "host-2"]);
        assert_eq!(ClipboardHistory::default().capacity, DEFAULT_CAPACITY);
    }

    #[test]
    fn secret_guard_blocks_private_keys() {
        let mut history = ClipboardHistory::default();
        assert!(!history.record(PEM));
        assert!(!history.record("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"));
        assert!(!history.record("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none"));
        assert_eq!(history.ignored_by(PEM), Some(IgnoreRule::PrivateKey));
        assert!(history.is_empty());
        assert_eq!(history.skipped, 3);
        assert!(history.record("-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----"));
    }

    #[test]
    fn secret_guard_blocks_totp_secrets() {
        let history = ClipboardHistory::default();
        assert_eq!(history.ignored_by("JBSWY3DPEHPK3PXP"), Some(IgnoreRule::TotpSecret));
        assert_eq!(history.ignored_by("  GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ==\n"), Some(IgnoreRule::TotpSecret));
        assert_eq!(history.ignored_by("jbsw y3dp ehpk 3pxp"), Some(IgnoreRule::TotpSecret));
        assert_eq!(
            history.ignored_by("otpauth://totp/acme:me?secret=JBSWY3DPEHPK3PXP&issuer=acme"),
            Some(IgnoreRule::OtpauthUri)
        );
    }

    #[test]
    fn secret_guard_lets_ordinary_values_through() {
        let history = ClipboardHistory::default();
        for text in [
            "Hunter2Hunter2Hunter2",
            "correct horse battery staple",
            "server2prod3backup",
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
            "ssh -J bastion root@10.0.0.5 -p 2222",
            "PASSWORD",
            "a1b2c3d4e5f6a7b8c9d0",
        ] {
            assert_eq!(history.ignored_by(text), None, "{text}");
        }
    }

    #[test]
    fn secret_guard_drops_oversized_values_and_rules_are_configurable() {
        let mut history = ClipboardHistory::default();
        let big = "x".repeat(MAX_ENTRY_CHARS + 1);
        assert!(history.record(&"x".repeat(MAX_ENTRY_CHARS)));
        assert!(!history.record(&big));
        history.ignore.clear();
        assert!(history.record(&big));
        assert!(history.record("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn paused_history_records_nothing() {
        let mut history = ClipboardHistory { paused: true, ..Default::default() };
        assert!(!history.record("10.0.0.1"));
        history.paused = false;
        assert!(history.record("10.0.0.1"));
    }

    #[test]
    fn slots_save_recall_and_remove() {
        let mut history = ClipboardHistory::default();
        assert!(history.save_slot(" prod-db ", "psql -h db01"));
        assert!(history.save_slot("bastion-key", "ssh-ed25519 AAAA"));
        assert!(!history.save_slot("  ", "x"));
        assert_eq!(history.slot("prod-db"), Some("psql -h db01"));
        assert_eq!(history.slot_names().collect::<Vec<_>>(), ["bastion-key", "prod-db"]);
        assert!(history.save_slot("prod-db", "psql -h db02"));
        assert_eq!(history.slot("prod-db"), Some("psql -h db02"));
        assert_eq!(history.remove_slot("prod-db").as_deref(), Some("psql -h db02"));
        assert_eq!(history.slot("prod-db"), None);
    }

    #[test]
    fn clear_empties_history_but_keeps_slots() {
        let mut history = ClipboardHistory::default();
        history.record("one");
        history.record(PEM);
        history.save_slot("keep", "me");
        history.clear();
        assert!(history.is_empty());
        assert_eq!(history.skipped, 0);
        assert_eq!(history.slot("keep"), Some("me"));
    }

    #[test]
    fn forget_removes_a_single_entry() {
        let mut history = ClipboardHistory::default();
        history.record("a");
        history.record("b");
        let id = history.entries().find(|e| e.text == "a").unwrap().id;
        history.forget(id);
        assert_eq!(recent(&history), ["b"]);
    }

    #[test]
    fn preview_truncates_and_flattens_lines() {
        assert_eq!(preview("  ls -la  "), "ls -la");
        assert_eq!(preview("a\r\nb\nc"), "a ⏎ b ⏎ c");
        let long = "y".repeat(200);
        let shown = preview(&long);
        assert_eq!(shown.chars().count(), PREVIEW_CHARS + 1);
        assert!(shown.ends_with('…'));
        assert_eq!(masked("secret"), "••••••");
    }

    fn harness(history: ClipboardHistory) -> Harness<'static, ClipboardHistory> {
        let mut harness = Harness::builder()
            .with_size([720.0, 560.0])
            .build_ui_state(|ui, history: &mut ClipboardHistory| history_window(ui, history), history);
        harness.run();
        harness
    }

    fn copied(harness: &Harness<'_, ClipboardHistory>) -> Vec<String> {
        harness
            .output()
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn window_copy_button_copies_and_moves_entry_to_front() {
        let mut history = ClipboardHistory::default();
        history.record("10.0.0.1");
        history.record("ssh root@bastion");
        let mut harness = harness(history);
        harness.get_all_by_label("Copy").nth(1).expect("second row").click();
        harness.run_steps(1);
        assert_eq!(copied(&harness), ["10.0.0.1"]);
        harness.run();
        assert_eq!(recent(harness.state()), ["10.0.0.1", "ssh root@bastion"]);
    }

    #[test]
    fn window_saves_entry_as_named_slot_and_copies_it() {
        let mut history = ClipboardHistory::default();
        history.record("psql -h db01");
        let mut harness = harness(history);
        harness.get_by_label("Save as slot…").click();
        harness.run();
        harness.get_by_label("Slot name").click();
        harness.run();
        harness.get_by_label("Slot name").type_text("prod-db");
        harness.run();
        harness.get_by_label("Save slot").click();
        harness.run();
        assert_eq!(harness.state().slot("prod-db"), Some("psql -h db01"));
        harness.get_by_label("Copy slot").click();
        harness.run_steps(1);
        assert_eq!(copied(&harness), ["psql -h db01"]);
        harness.get_by_label("Delete slot").click();
        harness.run();
        assert_eq!(harness.state().slot("prod-db"), None);
    }

    #[test]
    fn window_filter_and_clear() {
        let mut history = ClipboardHistory::default();
        history.record("10.0.0.1");
        history.record("ssh root@bastion");
        let mut harness = harness(history);
        harness.get_by_label("Filter").click();
        harness.run();
        harness.get_by_label("Filter").type_text("BASTION");
        harness.run();
        assert_eq!(harness.get_all_by_label("Copy").count(), 1);
        harness.get_by_label("Clear history").click();
        harness.run();
        assert!(harness.state().is_empty());
    }

    #[test]
    fn window_mask_hides_values() {
        let mut history = ClipboardHistory::default();
        history.record("hunter2");
        history.masked = true;
        let harness = harness(history);
        assert!(harness.query_by_label("hunter2").is_none());
        harness.get_by_label("•••••••");
    }
}

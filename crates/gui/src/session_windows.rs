







use egui::{Frame, Margin, ViewportBuilder, ViewportClass, ViewportId};

use crate::rdp_view::RdpTab;
use crate::vnc_view::VncTab;
use crate::serial_view::SerialTab;
use crate::telnet_view::TelnetTab;
use crate::mosh_view::MoshTab;
use crate::sftp_ui::{SftpTab, WindowAction};
use crate::terminal::TerminalTab;
use crate::theme::Tokens;

#[derive(Default)]
pub struct SnippetPopup {
    owner: Option<ViewportId>,
    selected: usize,
}

impl SnippetPopup {
    pub fn show(&mut self, ctx: &egui::Context, snippets: &[crate::settings::Snippet]) -> Option<(String, bool)> {
        let viewport = ctx.viewport_id();
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, egui::Key::S)) {
            self.owner = Some(viewport);
            self.selected = 0;
        }
        if self.owner != Some(viewport) { return None; }
        let (escape, down, up, enter, run) = ctx.input_mut(|i| {
            let escape = i.consume_key(egui::Modifiers::NONE, egui::Key::Escape);
            let down = i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown);
            let up = i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp);
            let run = i.consume_key(egui::Modifiers::SHIFT, egui::Key::Enter);
            let enter = i.consume_key(egui::Modifiers::NONE, egui::Key::Enter);
            (escape, down, up, enter, run)
        });
        if escape { self.owner = None; return None; }
        if !snippets.is_empty() {
            self.selected = self.selected.min(snippets.len() - 1);
            if down { self.selected = (self.selected + 1).min(snippets.len() - 1); }
            if up { self.selected = self.selected.saturating_sub(1); }
        }
        let mut choice = if enter || run { snippets.get(self.selected).map(|s| (s.command.clone(), run)) } else { None };
        let dialog = crate::dialogs::Dialog::new("Command snippets").id(egui::Id::unique("snippet-picker")).modal().show(ctx, |ui| {

            if snippets.is_empty() {
                ui.label("No saved snippets — add them in View → Snippet manager");
            } else {
                ui.label("Enter to insert · Shift+Enter to run");
                egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                    for (index, snippet) in snippets.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.selectable_label(index == self.selected, &snippet.name).clicked() {
                                choice = Some((snippet.command.clone(), false));
                            }
                            if ui.add(crate::buttons::Button::new(crate::icons::PLAY, "Run")).clicked() {
                                choice = Some((snippet.command.clone(), true));
                            }
                        });
                    }
                });
            }
        });
        if dialog.should_close() { self.owner = None; choice = None; }
        ctx.input_mut(|i| i.events.retain(|event| !matches!(event,
            egui::Event::Key { .. } | egui::Event::Text(_) | egui::Event::Paste(_) | egui::Event::Copy | egui::Event::Cut
        )));
        if choice.is_some() { self.owner = None; }
        choice
    }
}

pub enum SessionView {
    Discovery(Box<crate::netscan_tab::NetscanTab>),
    Terminal(Box<TerminalTab>),
    Sftp(Box<SftpTab>),
    System(Box<crate::system_view::SystemTab>),
    Rdp(Box<RdpTab>),
    Vnc(Box<VncTab>),
    Serial(Box<SerialTab>),
    Telnet(Box<TelnetTab>),
    Mosh(Box<MoshTab>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitAxis { Right, Down }

#[derive(Debug)]
enum PaneLayout {
    Pane(u64),
    Split { axis: SplitAxis, a: Box<PaneLayout>, b: Box<PaneLayout> },
}

impl PaneLayout {
    fn split(&mut self, target: u64, new_id: u64, axis: SplitAxis) -> bool {
        match self {
            Self::Pane(id) if *id == target => {
                *self = Self::Split { axis, a: Box::new(Self::Pane(target)), b: Box::new(Self::Pane(new_id)) };
                true
            }
            Self::Pane(_) => false,
            Self::Split { a, b, .. } => a.split(target, new_id, axis) || b.split(target, new_id, axis),
        }
    }

    fn remove(self, target: u64) -> Option<Self> {
        match self {
            Self::Pane(id) => (id != target).then_some(Self::Pane(id)),
            Self::Split { axis, a, b } => match (a.remove(target), b.remove(target)) {
                (Some(a), Some(b)) => Some(Self::Split { axis, a: Box::new(a), b: Box::new(b) }),
                (Some(pane), None) | (None, Some(pane)) => Some(pane),
                (None, None) => None,
            },
        }
    }

    fn replace(&mut self, from: u64, to: u64) {
        match self {
            Self::Pane(id) if *id == from => *id = to,
            Self::Pane(_) => {},
            Self::Split { a, b, .. } => { a.replace(from, to); b.replace(from, to); }
        }
    }

    fn count(&self) -> u16 {
        match self {
            Self::Pane(_) => 1,
            Self::Split { a, b, .. } => a.count() + b.count(),
        }
    }
}

pub struct SessionWindow {
    pub viewport: ViewportId,

    pub endpoint: String,
    pub view: SessionView,
    layout: Option<PaneLayout>,
    panes: std::collections::HashMap<u64, Box<TerminalTab>>,
    next_pane: u64,
    active_pane: u64,
    pub split_request: Option<(u64, SplitAxis)>,

    pub position: Option<egui::Pos2>,


    pub hold: Option<crate::core::SessionHold>,



    pub agent_mark: Option<String>,
    pub detached: bool,
    pub return_to_workspace: bool,
}

impl SessionWindow {
    pub fn new(serial: u64, endpoint: String, view: SessionView) -> Self {
        Self {
            viewport: ViewportId::from_hash_of(("session-window", serial)),
            endpoint,
            layout: matches!(view, SessionView::Terminal(_)).then_some(PaneLayout::Pane(0)),
            view,
            panes: Default::default(),
            next_pane: 1,
            active_pane: 0,
            split_request: None,
            position: None,
            hold: None,
            agent_mark: None,
            detached: false,
            return_to_workspace: false,
        }
    }

    pub fn icon(&self) -> &'static str {
        match &self.view {
            SessionView::Discovery(_) => crate::icons::MAGNIFYING_GLASS,
            SessionView::Terminal(_) | SessionView::Telnet(_) | SessionView::Mosh(_) => crate::icons::TERMINAL,
            SessionView::Sftp(_) => crate::icons::FOLDER_TREE,
            SessionView::System(_) => crate::icons::LAYER_GROUP,
            SessionView::Rdp(_) | SessionView::Vnc(_) => crate::icons::DISPLAY,
            SessionView::Serial(_) => crate::icons::PLUG,
        }
    }

    pub fn tab_label(&self) -> String {
        let kind = match &self.view {
            SessionView::Discovery(tab) if tab.is_smb_discovery() => "SMB shares".to_owned(),
            SessionView::Discovery(_) => return if self.agent_mark.is_some() { "• Network Scanner".into() } else { "Network Scanner".into() },
            SessionView::Terminal(_) => "SSH".to_owned(),
            SessionView::Sftp(tab) => tab.protocol().to_string(),
            SessionView::System(_) => "System".to_owned(),
            SessionView::Rdp(_) => "RDP".to_owned(),
            SessionView::Vnc(_) => "VNC".to_owned(),
            SessionView::Serial(_) => "Serial".to_owned(),
            SessionView::Telnet(_) => "Telnet".to_owned(),
            SessionView::Mosh(_) => "Mosh".to_owned(),
        };
        let mark = if self.agent_mark.is_some() { "• " } else { "" };
        format!("{mark}{} · {kind}", self.endpoint)
    }

    pub fn background(&mut self, ctx: &egui::Context) {
        if let SessionView::Discovery(tab) = &mut self.view { tab.background(ctx); }
    }

    pub fn split(&mut self, target: u64, axis: SplitAxis, tab: TerminalTab) {
        let id = self.next_pane;
        if self.layout.as_mut().is_some_and(|layout| layout.split(target, id, axis)) {
            self.next_pane += 1;
            self.panes.insert(id, Box::new(tab));
        }
    }

    pub fn for_each_terminal(&mut self, mut f: impl FnMut(&mut TerminalTab)) {
        if let SessionView::Terminal(tab) = &mut self.view { f(tab); }
        for tab in self.panes.values_mut() { f(tab); }
    }

    pub fn active_terminal(&mut self) -> Option<&mut TerminalTab> {
        if self.active_pane == 0 {
            match &mut self.view { SessionView::Terminal(tab) => Some(tab), _ => None }
        } else { self.panes.get_mut(&self.active_pane).map(Box::as_mut) }
    }

    fn close_pane(&mut self, id: u64) -> bool {
        let Some(layout) = self.layout.take().and_then(|layout| layout.remove(id)) else { return false; };
        self.layout = Some(layout);
        if id == 0 {
            if let Some((&replacement, _)) = self.panes.iter().next() {
                self.view = SessionView::Terminal(self.panes.remove(&replacement).unwrap());
                self.layout.as_mut().unwrap().replace(replacement, 0);
            }
        } else { self.panes.remove(&id); }
        self.active_pane = 0;
        true
    }

    pub fn pane_count(&self) -> u16 {
        self.layout.as_ref().map(PaneLayout::count).unwrap_or(1)
    }

    pub fn session_id(&self) -> u64 {
        match &self.view {
            SessionView::Discovery(_) => 0,
            SessionView::Terminal(t) => t.session_id,
            SessionView::Sftp(s) => s.session_id,
            SessionView::System(s) => s.session_id,
            SessionView::Rdp(r) => r.session_id,
            SessionView::Vnc(v) => v.session_id,
            SessionView::Serial(s) => s.session_id,
            SessionView::Telnet(t) => t.session_id,
            SessionView::Mosh(m) => m.session_id,
        }
    }


    pub fn title(&self) -> String {
        let base = self.base_title();
        if self.agent_mark.is_some() {
            format!("• {base}")
        } else {
            base
        }
    }

    fn base_title(&self) -> String {
        match &self.view {

            SessionView::Discovery(_) => "Network Scanner - BroSSH".to_owned(),
            SessionView::Terminal(t) => match t.remote_title() {
                Some(remote) => {
                    format!("{} - BroSSH terminal - {remote}", self.endpoint)
                }
                None => format!("{} - BroSSH terminal", self.endpoint),
            },
            SessionView::Sftp(tab) => {
                format!("{} - BroSSH {}", self.endpoint, tab.protocol())
            }
            SessionView::System(_) => format!("{} - BroSSH System Monitor", self.endpoint),
            SessionView::Rdp(_) => {
                format!("{} - BroSSH Remote Desktop", self.endpoint)
            }
            SessionView::Vnc(_) => {
                format!("{} - BroSSH VNC", self.endpoint)
            }
            SessionView::Serial(_) => {
                format!("{} - BroSSH Serial", self.endpoint)
            }
            SessionView::Telnet(_) => {
                format!("{} - BroSSH Telnet", self.endpoint)
            }
            SessionView::Mosh(_) => {
                format!("{} - BroSSH Mosh", self.endpoint)
            }
        }
    }


    pub fn size(&self) -> egui::Vec2 {
        match self.view {
            SessionView::Discovery(_) => egui::vec2(1000.0, 650.0),
            SessionView::Terminal(_) => egui::vec2(820.0, 520.0),
            SessionView::Sftp(_) => egui::vec2(1100.0, 680.0),
            SessionView::System(_) => egui::vec2(820.0, 620.0),
            SessionView::Rdp(_) => egui::vec2(1024.0, 720.0),
            SessionView::Vnc(_) => egui::vec2(1024.0, 720.0),
            SessionView::Serial(_) => egui::vec2(820.0, 520.0),
            SessionView::Telnet(_) => egui::vec2(820.0, 520.0),
            SessionView::Mosh(_) => egui::vec2(820.0, 520.0),
        }
    }

    fn builder(&self) -> ViewportBuilder {
        let size = self.size();
        let builder = ViewportBuilder::default();
        let builder = match self.position {
            Some(p) => builder.with_position(p),
            None => builder,
        };
        builder
            .with_title(self.title())
            .with_app_id(crate::app::APP_ID)
            .with_inner_size(size)
            .with_min_inner_size([360.0, 220.0])
    }



    pub fn body(&mut self, ui: &mut egui::Ui, font: &egui::FontId) -> WindowAction {
        match &mut self.view {
            SessionView::Terminal(term) => {
                let mut action = None;
                render_panes(ui, font, self.layout.as_ref().unwrap(), term, &mut self.panes, &mut self.active_pane, &mut action);
                match action {
                    Some(PaneAction::Split(id, axis)) => { self.split_request = Some((id, axis)); WindowAction::None }
                    Some(PaneAction::Close(id)) => {
                        if self.close_pane(id) { WindowAction::None } else { WindowAction::Close }
                    }
                    Some(PaneAction::Reconnect) => WindowAction::Reconnect,
                    None => WindowAction::None,
                }
            }
            SessionView::Discovery(tab) => { tab.ui(ui); WindowAction::None },
            SessionView::Sftp(sftp) => sftp.ui(ui),
            SessionView::System(system) => { system.ui(ui); WindowAction::None },
            SessionView::Rdp(rdp) => {
                rdp.ui(ui);
                if rdp.wants_close() {
                    WindowAction::Close
                } else {
                    WindowAction::None
                }
            }
            SessionView::Vnc(vnc) => {
                vnc.ui(ui);
                if vnc.wants_close() {
                    WindowAction::Close
                } else {
                    WindowAction::None
                }
            }
            SessionView::Serial(serial) => {
                serial.ui(ui);
                if serial.wants_close() {
                    WindowAction::Close
                } else {
                    WindowAction::None
                }
            }
            SessionView::Telnet(telnet) => {
                telnet.ui(ui);
                if telnet.wants_close() {
                    WindowAction::Close
                } else {
                    WindowAction::None
                }
            }
            SessionView::Mosh(mosh) => {
                mosh.ui(ui);
                if mosh.wants_close() {
                    WindowAction::Close
                } else {
                    WindowAction::None
                }
            }
        }
    }

    #[cfg(test)]
    pub fn show(&mut self, ctx: &egui::Context, font: &egui::FontId) -> WindowAction {
        let mut clipboard = crate::clipboard_history::ClipboardHistory::default();
        self.show_with_snippets(ctx, font, &mut SnippetPopup::default(), &[], &mut None, &mut None, &mut clipboard)
    }

    pub fn show_with_snippets(&mut self, ctx: &egui::Context, font: &egui::FontId, popup: &mut SnippetPopup, snippets: &[crate::settings::Snippet], active: &mut Option<ViewportId>, choice: &mut Option<(String, bool)>, clipboard: &mut crate::clipboard_history::ClipboardHistory) -> WindowAction {
        let builder = self.builder();
        ctx.show_viewport_immediate(self.viewport, builder, |ui, class| {
            if matches!(self.view, SessionView::Terminal(_)) && ui.ctx().input(|i| i.viewport().focused == Some(true)) {
                *active = Some(self.viewport);
            }
            if let Some(selected) = popup.show(ui.ctx(), snippets) { *choice = Some(selected); }
            let t = Tokens::get(ui.ctx());
            if self.agent_mark.is_some() && human_touched(ui.ctx()) {
                self.agent_mark = None;
            }
            let action = egui::CentralPanel::default()
                .frame(Frame::new().fill(t.canvas).inner_margin(Margin::same(4)))
                .show(ui, |ui| {
                    if ui.add(crate::buttons::Button::icon(crate::icons::TABLE_COLUMNS, "Return to tab")).on_hover_text("Move this session back to the main window").clicked() {
                        self.return_to_workspace = true;
                    }
                    self.body(ui, font)
                })
                .inner;

            crate::file_pick::render(ui.ctx());
            let copied: Vec<String> = ui.ctx().output(|o| {
                o.commands
                    .iter()
                    .filter_map(|c| match c {
                        egui::OutputCommand::CopyText(text) => Some(text.clone()),
                        _ => None,
                    })
                    .collect()
            });
            for text in copied {
                clipboard.record(&text);
            }

            if class != ViewportClass::EmbeddedWindow
                && ui.ctx().input(|i| i.viewport().close_requested())
            {
                WindowAction::Close
            } else {
                action
            }
        })
    }
}


enum PaneAction { Split(u64, SplitAxis), Close(u64), Reconnect }

fn render_panes(ui: &mut egui::Ui, font: &egui::FontId, layout: &PaneLayout, primary: &mut TerminalTab, panes: &mut std::collections::HashMap<u64, Box<TerminalTab>>, active: &mut u64, action: &mut Option<PaneAction>) {
    match layout {
        PaneLayout::Pane(id) => {
            let tab = if *id == 0 { primary } else { panes.get_mut(id).unwrap() };
            ui.push_id(*id, |ui| {
                let rect = ui.max_rect();
                if ui.input(|i| i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| rect.contains(p))) { *active = *id; }
                ui.horizontal(|ui| {
                    if ui.add(crate::buttons::Button::icon(crate::icons::TABLE_COLUMNS, "Split right")).clicked() { *action = Some(PaneAction::Split(*id, SplitAxis::Right)); }
                    if ui.add(crate::buttons::Button::icon(crate::icons::SPLIT_DOWN, "Split down")).clicked() { *action = Some(PaneAction::Split(*id, SplitAxis::Down)); }
                    if ui.add(crate::buttons::Button::icon(crate::icons::XMARK, "Close pane")).clicked() { *action = Some(PaneAction::Close(*id)); }
                });
                tab.ui(ui, font);
                if tab.take_reconnect_request() { *action = Some(PaneAction::Reconnect); }
                else if tab.wants_close() { *action = Some(PaneAction::Close(*id)); }
            });
        }
        PaneLayout::Split { axis, a, b } => {
            let rect = ui.available_rect_before_wrap();
            let gap = match axis { SplitAxis::Right => rect.width(), SplitAxis::Down => rect.height() }.min(4.0) / 2.0;
            let (first, second) = match axis {
                SplitAxis::Right => (egui::Rect::from_min_max(rect.min, egui::pos2(rect.center().x - gap, rect.max.y)), egui::Rect::from_min_max(egui::pos2(rect.center().x + gap, rect.min.y), rect.max)),
                SplitAxis::Down => (egui::Rect::from_min_max(rect.min, egui::pos2(rect.max.x, rect.center().y - gap)), egui::Rect::from_min_max(egui::pos2(rect.min.x, rect.center().y + gap), rect.max)),
            };
            ui.scope_builder(egui::UiBuilder::new().max_rect(first), |ui| { ui.set_clip_rect(ui.clip_rect().intersect(first)); render_panes(ui, font, a, primary, panes, active, action); });
            ui.scope_builder(egui::UiBuilder::new().max_rect(second), |ui| { ui.set_clip_rect(ui.clip_rect().intersect(second)); render_panes(ui, font, b, primary, panes, active, action); });
        }
    }
}



pub(crate) fn human_touched(ctx: &egui::Context) -> bool {
    ctx.input(|i| {
        i.pointer.any_pressed()
            || i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key { pressed: true, .. } | egui::Event::Text(_)
                )
            })
    })
}

#[cfg(test)]
mod snippet_popup_tests {
    use super::*;

    #[test]
    fn shortcut_selection_and_escape() {
        let ctx = egui::Context::default();
        let snippets = vec![crate::settings::Snippet { name: "Test".into(), command: "pwd".into() }];
        let mut popup = SnippetPopup::default();
        let mut run_key = |key, modifiers| {
            let mut result = None;
            let input = egui::RawInput { events: vec![egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }], ..Default::default() };
            let mut output = ctx.run_ui(input, |ui| { result = popup.show(ui.ctx(), &snippets); });
            output.textures_delta.clear();
            result
        };
        assert_eq!(run_key(egui::Key::S, egui::Modifiers::COMMAND | egui::Modifiers::SHIFT), None);
        assert_eq!(run_key(egui::Key::Enter, egui::Modifiers::SHIFT), Some(("pwd".into(), true)));
        assert_eq!(run_key(egui::Key::Enter, egui::Modifiers::NONE), None);
        run_key(egui::Key::S, egui::Modifiers::COMMAND | egui::Modifiers::SHIFT);
        run_key(egui::Key::Escape, egui::Modifiers::NONE);
        assert_eq!(run_key(egui::Key::Enter, egui::Modifiers::NONE), None);
    }
}

#[cfg(test)]
mod pane_layout_tests {
    use super::{PaneLayout, SplitAxis};

    #[test]
    fn recursive_split_and_close_collapses_tree() {
        let mut layout = PaneLayout::Pane(0);
        assert!(layout.split(0, 1, SplitAxis::Right));
        assert!(layout.split(1, 2, SplitAxis::Down));
        assert!(!layout.split(9, 3, SplitAxis::Right));
        let layout = layout.remove(1).unwrap();
        match layout {
            PaneLayout::Split { axis: SplitAxis::Right, a, b } => {
                assert!(matches!(*a, PaneLayout::Pane(0)));
                assert!(matches!(*b, PaneLayout::Pane(2)));
            }
            _ => panic!("expected remaining panes"),
        }
    }

    #[test]
    fn count_reflects_total_panes() {
        assert_eq!(PaneLayout::Pane(0).count(), 1);
        let mut layout = PaneLayout::Pane(0);
        layout.split(0, 1, SplitAxis::Right);
        layout.split(1, 2, SplitAxis::Down);
        layout.split(0, 3, SplitAxis::Right);
        assert_eq!(layout.count(), 4);
    }
}

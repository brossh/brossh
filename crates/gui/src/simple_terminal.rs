use egui_term::{RemoteFeed, RemoteIo, TerminalBackend, TerminalView};
use std::sync::Arc;


pub(crate) struct Screen {
    backend: TerminalBackend,
    feed: RemoteFeed,
    _events: std::sync::mpsc::Receiver<(u64, egui_term::PtyEvent)>,
}

impl Screen {
    pub(crate) fn new(id: u64, ctx: egui::Context, io: Arc<dyn RemoteIo>) -> Result<Self, String> {
        let (tx, events) = std::sync::mpsc::channel();
        let (backend, feed) = TerminalBackend::new_remote_with_history(id, ctx, tx, io, 10_000)
            .map_err(|error| format!("Cannot start terminal: {error}"))?;
        Ok(Self {
            backend,
            feed,
            _events: events,
        })
    }
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.feed.feed(bytes);
    }
    pub(crate) fn clear(&mut self) {
        self.backend.clear_screen_and_scrollback();
    }
    pub(crate) fn text(&mut self) -> String {
        self.backend.sync();
        self.backend
            .search_lines(10_000)
            .into_iter()
            .map(|line| line.text.trim_end().to_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub(crate) fn matches(&mut self, query: &str) -> Vec<(i32, String)> {
        if query.is_empty() {
            return Vec::new();
        }
        self.backend.sync();
        self.backend
            .search_lines(10_000)
            .into_iter()
            .filter(|line| line.text.contains(query))
            .map(|line| (line.line, line.text.trim_end().to_owned()))
            .collect()
    }
    pub(crate) fn go_to(&mut self, line: i32) {
        let current = self
            .backend
            .last_content()
            .grid
            .display_offset()
            .min(i32::MAX as usize) as i32;
        let wanted = line.saturating_neg().max(0);
        self.backend
            .process_command(egui_term::BackendCommand::Scroll(
                wanted.saturating_sub(current),
            ));
    }
    pub(crate) fn ui(&mut self, ui: &mut egui::Ui, focus: bool, enabled: bool) -> egui::Response {
        while self._events.try_recv().is_ok() {}
        let size = ui.available_size();
        let view = TerminalView::new(ui, &mut self.backend)
            .set_focus(focus)
            .set_remote_input(enabled)
            .set_size(size);
        ui.add(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Sink;
    impl RemoteIo for Sink {
        fn write(&self, _: Vec<u8>) {}
        fn resize(&self, _: u16, _: u16) {}
    }
    #[test]
    fn vt_sequences_and_split_utf8_are_rendered_by_terminal() {
        let mut screen = Screen::new(1, egui::Context::default(), Arc::new(Sink)).unwrap();
        screen.push(b"first\rRE\x1b[K\r\nabc\x08Z\r\n\x1b[31m");
        screen.push(&[0xd0]);
        screen.push(&[0x96]);
        let text = screen.text();
        assert!(text.contains("RE\n"), "{text:?}");
        assert!(text.contains("abZ\n"), "{text:?}");
        assert!(text.contains('Ж'), "{text:?}");
        assert!(!text.contains("first"));
        assert!(!text.contains('\u{fffd}'));
    }
}

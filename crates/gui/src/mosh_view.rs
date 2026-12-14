use std::sync::Arc;

use crate::core::MoshSession;



pub struct MoshTab {
    pub session_id: u64,
    session: Arc<MoshSession>,
}

fn input_bytes(event: &egui::Event) -> Option<Vec<u8>> {
    match event {
        egui::Event::Text(text) | egui::Event::Paste(text) => {
            Some(text.as_bytes().to_vec())
        }
        egui::Event::Key {
            key,
            pressed: true,
            modifiers,
            ..
        } => {
            if modifiers.ctrl {
                let letter = match key {
                    egui::Key::A => 1,
                    egui::Key::B => 2,
                    egui::Key::C => 3,
                    egui::Key::D => 4,
                    egui::Key::E => 5,
                    egui::Key::F => 6,
                    egui::Key::G => 7,
                    egui::Key::H => 8,
                    egui::Key::I => 9,
                    egui::Key::J => 10,
                    egui::Key::K => 11,
                    egui::Key::L => 12,
                    egui::Key::M => 13,
                    egui::Key::N => 14,
                    egui::Key::O => 15,
                    egui::Key::P => 16,
                    egui::Key::Q => 17,
                    egui::Key::R => 18,
                    egui::Key::S => 19,
                    egui::Key::T => 20,
                    egui::Key::U => 21,
                    egui::Key::V => 22,
                    egui::Key::W => 23,
                    egui::Key::X => 24,
                    egui::Key::Y => 25,
                    egui::Key::Z => 26,
                    _ => return None,
                };
                return Some(vec![letter]);
            }
            let bytes: &[u8] = match key {
                egui::Key::Enter => b"\r",
                egui::Key::Backspace => b"\x7f",
                egui::Key::Tab => b"\t",
                egui::Key::Escape => b"\x1b",
                egui::Key::Delete => b"\x1b[3~",
                egui::Key::ArrowUp => b"\x1b[A",
                egui::Key::ArrowDown => b"\x1b[B",
                egui::Key::ArrowRight => b"\x1b[C",
                egui::Key::ArrowLeft => b"\x1b[D",
                egui::Key::Home => b"\x1b[H",
                egui::Key::End => b"\x1b[F",
                egui::Key::PageUp => b"\x1b[5~",
                egui::Key::PageDown => b"\x1b[6~",
                egui::Key::Insert => b"\x1b[2~",
                _ => return None,
            };
            Some(bytes.to_vec())
        }
        _ => None,
    }
}

impl MoshTab {
    pub fn new(session: Arc<MoshSession>) -> Self {
        Self {
            session_id: session.id,
            session,
        }
    }

    pub fn wants_close(&self) -> bool {
        self.session.client.is_closed()
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let text = self.session.client.screen_text();
        let response = egui::ScrollArea::vertical()
            .id_salt(self.session_id)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                let available = ui.available_size();
                ui.add_sized(
                    available,
                    egui::Label::new(
                        egui::RichText::new(text)
                            .monospace()
                            .color(ui.visuals().text_color()),
                    )
                    .sense(egui::Sense::click()),
                )
            })
            .inner;
        if response.clicked() {
            response.request_focus();
        }
        if response.has_focus() {
            for event in ui.input(|i| i.events.clone()) {
                if let Some(bytes) = input_bytes(&event) {
                    self.session.client.send(&bytes);
                }
            }
        }
    }
}

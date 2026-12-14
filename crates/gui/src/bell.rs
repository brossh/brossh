















use std::time::Instant;

use alacritty_frontend::config::bell::BellConfig;
use alacritty_frontend::display::bell::VisualBell;
use alacritty_frontend::BELL_CMD_COOLDOWN;
use egui_term::TerminalMode;




const BELL_CONFIG: &str = "duration = 150\ncolor = '#ffffff'\nanimation = 'EaseOutExpo'\n";


pub type Beeper = Box<dyn Fn() + Send>;

pub struct Bell {
    enabled: bool,
    visual: VisualBell,
    color: egui::Color32,
    
    prev_beep: Option<Instant>,
    beep: Beeper,
}

impl Bell {
    pub fn new(enabled: bool, beep: Beeper) -> Self {
        let config: BellConfig = toml::from_str(BELL_CONFIG).unwrap_or_default();
        let (r, g, b) = config.color.as_tuple();
        Self {
            enabled,
            visual: VisualBell::from(&config),
            color: egui::Color32::from_rgb(r, g, b),
            prev_beep: None,
            beep,
        }
    }

    
    
    pub fn ring(&mut self, ctx: &egui::Context, focused: bool, mode: TerminalMode) -> bool {
        if !self.enabled {
            return false;
        }
        
        if !focused && mode.contains(TerminalMode::URGENCY_HINTS) {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        
        self.visual.ring();
        ctx.request_repaint();
        
        if self
            .prev_beep
            .is_none_or(|i| i.elapsed() >= BELL_CMD_COOLDOWN)
        {
            (self.beep)();
            self.prev_beep = Some(Instant::now());
        }
        true
    }

    
    pub fn paint(&mut self, ui: &egui::Ui, rect: egui::Rect) {
        if self.visual.completed() {
            return;
        }
        let intensity = self.visual.intensity() as f32;
        ui.painter().rect_filled(
            rect,
            0.0,
            self.color.gamma_multiply(intensity.clamp(0.0, 1.0)),
        );
        ui.ctx().request_repaint();
    }
}



pub fn x11_beep() {
    std::thread::spawn(|| {
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::ConnectionExt;
        if let Ok((conn, _)) = x11rb::connect(None) {
            if conn.bell(0).is_ok() {
                let _ = conn.flush();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    struct Sink;
    impl egui_term::RemoteIo for Sink {
        fn write(&self, _: Vec<u8>) {}
        fn resize(&self, _: u16, _: u16) {}
    }

    
    
    #[test]
    fn a_bel_from_the_server_rings_only_when_beeping_is_enabled() {
        for enabled in [true, false] {
            let (tx, events) = std::sync::mpsc::channel();
            let (_backend, feed) = egui_term::TerminalBackend::new_remote(
                7,
                egui::Context::default(),
                tx,
                Arc::new(Sink),
            )
            .expect("widget");
            let beeps = Arc::new(AtomicUsize::new(0));
            let count = beeps.clone();
            let mut bell = Bell::new(
                enabled,
                Box::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            );
            feed.feed(b"\x07\x07");
            let ctx = egui::Context::default();
            let mut rang = 0;
            while let Ok((_, event)) = events.recv_timeout(std::time::Duration::from_millis(500)) {
                if matches!(event, egui_term::PtyEvent::Bell)
                    && bell.ring(&ctx, true, TerminalMode::empty())
                {
                    rang += 1;
                }
            }
            if enabled {
                assert_eq!(rang, 2, "both BELs reach the bell");
                assert_eq!(
                    beeps.load(Ordering::SeqCst),
                    1,
                    "the cooldown holds the second beep"
                );
                assert!(!bell.visual.completed(), "the visual bell is fading");
            } else {
                assert_eq!((rang, beeps.load(Ordering::SeqCst)), (0, 0));
            }
        }
    }

    #[test]
    fn the_bell_config_parses_through_alacritty_config() {
        let config: BellConfig = toml::from_str(BELL_CONFIG).expect("bell config");
        assert_eq!(config.duration(), std::time::Duration::from_millis(150));
        assert_eq!(config.color.as_tuple(), (255, 255, 255));
    }
}

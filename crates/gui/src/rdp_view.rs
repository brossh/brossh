use std::sync::{Arc, Mutex};

use egui::{
    ColorImage, Color32, Event, EventFilter, Key, Modifiers, MouseWheelUnit, PointerButton, Pos2,
    Rect, Sense, TextureHandle, TextureOptions, Vec2,
};
use rdp_client::RdpClient;


const PTR_FLAGS_MOVE: u16 = 0x0800;
const PTR_FLAGS_DOWN: u16 = 0x8000;
const PTR_FLAGS_BUTTON1: u16 = 0x1000;
const PTR_FLAGS_BUTTON2: u16 = 0x2000;
const PTR_FLAGS_BUTTON3: u16 = 0x4000;
const PTR_FLAGS_WHEEL: u16 = 0x0200;
const PTR_FLAGS_WHEEL_NEGATIVE: u16 = 0x0100;
const WHEEL_ROTATION_UP: u16 = 0x0078;
const WHEEL_ROTATION_DOWN: u16 = 0x0088;
const POINTS_PER_WHEEL_STEP: f32 = 50.0;


const KBD_FLAGS_EXTENDED: u16 = 0x0100;
const KBD_FLAGS_RELEASE: u16 = 0x8000;


type Scancode = (u8, bool);
const SC_LSHIFT: Scancode = (0x2A, false);
const SC_LCTRL: Scancode = (0x1D, false);
const SC_LALT: Scancode = (0x38, false);
const SC_LWIN: Scancode = (0x5B, true);
const SC_C: Scancode = (0x2E, false);
const SC_X: Scancode = (0x2D, false);
const SC_V: Scancode = (0x2F, false);


const CERT_FLAG_CHANGED: u32 = 0x40;
const CERT_FLAG_MISMATCH: u32 = 0x80;

fn cert_needs_confirmation(flags: u32) -> bool {
    flags & (CERT_FLAG_CHANGED | CERT_FLAG_MISMATCH) != 0
}

struct Frame {
    rgba: Vec<u8>,
    width: u32,
    height: u32,
    dirty: Option<(u32, u32, u32, u32)>,
}

struct PendingCert {
    host: String,
    port: u16,
    fingerprint: String,
    flags: u32,
    tx: std::sync::mpsc::Sender<bool>,
}

#[derive(Default)]
struct CertPrompt {
    pending: Option<PendingCert>,
    closed: bool,
}

impl CertPrompt {
    fn request(&mut self, host: &str, port: u16, fingerprint: &str, flags: u32) -> Option<std::sync::mpsc::Receiver<bool>> {
        if self.closed {
            return None;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        self.pending = Some(PendingCert {
            host: host.to_string(), port, fingerprint: fingerprint.to_string(), flags, tx,
        });
        Some(rx)
    }

    fn close(&mut self) {
        self.closed = true;
        self.pending.take();
    }
}

pub struct RdpTab {
    pub session_id: u64,
    client: RdpClient,
    frame: Arc<Mutex<Frame>>,
    texture: Option<TextureHandle>,
    tex_size: [usize; 2],
    clipboard_rx: Arc<Mutex<Option<String>>>,
    last_pushed: Option<String>,
    last_received: Option<String>,
    cert_prompt: Arc<Mutex<CertPrompt>>,
    sent_mods: Modifiers,
    held_keys: Vec<Scancode>,
    buttons_down: u16,
    last_pointer: Option<(u16, u16)>,
    wheel_accum: f32,
}



impl Drop for RdpTab {
    fn drop(&mut self) {
        self.cert_prompt.lock().unwrap_or_else(|e| e.into_inner()).close();
    }
}

impl RdpTab {
    pub fn connect(
        ctx: &egui::Context,
        session_id: u64,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        width: u16,
        height: u16,
    ) -> Result<Self, String> {
        let mut client = RdpClient::new().ok_or_else(|| "failed to allocate RDP client".to_string())?;
        let frame = Arc::new(Mutex::new(Frame {
            rgba: Vec::new(),
            width: 0,
            height: 0,
            dirty: None,
        }));
        let shared = frame.clone();
        let framebuffer_ctx = ctx.clone();
        client.set_framebuffer_callback(move |data, x, y, w, h, full_w, full_h, stride| {
            let mut f = shared.lock().unwrap();
            if f.width != full_w || f.height != full_h {
                f.rgba = [0, 0, 0, 255].repeat((full_w * full_h) as usize);
                f.width = full_w;
                f.height = full_h;
                f.dirty = None;
            }
            blit_bgra_region(&mut f.rgba, data, (x, y, w, h), full_w, stride);
            f.dirty = union_rect(f.dirty, (x, y, w, h));
            framebuffer_ctx.request_repaint();
        });

        let clipboard_rx = Arc::new(Mutex::new(None));
        let clip_shared = clipboard_rx.clone();
        let ctx_clone = ctx.clone();
        client.set_clipboard_callback(move |text| {
            *clip_shared.lock().unwrap() = Some(text);
            ctx_clone.request_repaint();
        });

        let cert_prompt = Arc::new(Mutex::new(CertPrompt::default()));
        let cert_shared = cert_prompt.clone();
        let cert_ctx = ctx.clone();
        client.set_cert_verifier(move |host, port, fp, flags| {
            if !cert_needs_confirmation(flags) {

                return !cert_shared.lock().unwrap_or_else(|e| e.into_inner()).closed;
            }
            let Some(rx) = cert_shared.lock().unwrap_or_else(|e| e.into_inner()).request(host, port, fp, flags) else {
                return false;
            };
            cert_ctx.request_repaint();
            rx.recv().unwrap_or(false)
        });

        client.connect(host, port, username, password, width as u32, height as u32)?;
        Ok(Self {
            session_id,
            client,
            frame,
            texture: None,
            tex_size: [0, 0],
            clipboard_rx,
            last_pushed: None,
            last_received: None,
            cert_prompt,
            sent_mods: Modifiers::NONE,
            held_keys: Vec::new(),
            buttons_down: 0,
            last_pointer: None,
            wheel_accum: 0.0,
        })
    }

    pub fn is_connected(&self) -> bool {
        self.client.is_connected()
    }

    pub fn wants_close(&self) -> bool {
        false
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        self.sync_clipboard(ui);
        self.maybe_show_cert_dialog(ui);

        self.upload_frame(ui.ctx());

        if let Some(texture) = self.texture.clone() {
            let tex_size = egui::vec2(self.tex_size[0] as f32, self.tex_size[1] as f32);
            let avail = ui.available_rect_before_wrap();
            let rect = fit_rect(avail, tex_size);
            ui.allocate_rect(avail, Sense::hover());
            let canvas_id = egui::Id::unique(("rdp-canvas", self.session_id));
            let response = ui.interact(rect, canvas_id, Sense::click_and_drag());
            let uv = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
            ui.painter().image(texture.id(), rect, uv, Color32::WHITE);
            self.handle_input(ui, &response, rect, tex_size);
        } else {
            ui.centered_and_justified(|ui| {
                ui.label("Connecting to remote desktop\u{2026}");
            });
        }
    }

    fn upload_frame(&mut self, ctx: &egui::Context) {
        let update = {
            let mut f = self.frame.lock().unwrap();
            let size = [f.width as usize, f.height as usize];
            if size[0] == 0 || size[1] == 0 {
                return;
            }
            if self.texture.is_none() || self.tex_size != size {
                f.dirty = None;
                Err(ColorImage::from_rgba_unmultiplied(size, &f.rgba))
            } else {
                let Some((x, y, w, h)) = f.dirty.take().and_then(|d| clamp_rect(d, f.width, f.height))
                else {
                    return;
                };
                let region = extract_rgba_region(&f.rgba, f.width, x, y, w, h);
                Ok((
                    [x as usize, y as usize],
                    ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &region),
                ))
            }
        };
        match (update, self.texture.as_mut()) {
            (Ok((pos, image)), Some(tex)) => tex.set_partial(pos, image, TextureOptions::NEAREST),
            (Ok(_), None) => {}
            (Err(full), _) => {
                self.tex_size = full.size;
                self.texture = Some(ctx.load_texture(
                    format!("rdp-{}", self.session_id),
                    full,
                    TextureOptions::NEAREST,
                ));
            }
        }
    }

    fn sync_clipboard(&mut self, ui: &egui::Ui) {

        let copied = ui.ctx().output(|o| {
            o.commands.iter().find_map(|cmd| match cmd {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
        });
        if let Some(text) = copied {
            self.push_clipboard(text);
        }


        let mut rx = self.clipboard_rx.lock().unwrap();
        if let Some(text) = rx.take() {
            self.last_received = Some(text.clone());
            ui.ctx().copy_text(text);
        }
    }

    fn push_clipboard(&mut self, text: String) {
        let is_echo = self.last_received.as_deref() == Some(text.as_str());
        let already_pushed = self.last_pushed.as_deref() == Some(text.as_str());
        if !is_echo && !already_pushed {
            self.client.set_clipboard_text(&text);
            self.last_pushed = Some(text);
        }
    }

    fn maybe_show_cert_dialog(&mut self, ui: &mut egui::Ui) {
        let pending = { self.cert_prompt.lock().unwrap().pending.is_some() };
        if !pending {
            return;
        }

        let mut decision: Option<bool> = None;
        let dialog = crate::dialogs::Dialog::new("Remote certificate warning")
            
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                let (host, port, fp, flags) = {
                    let state = self.cert_prompt.lock().unwrap();
                    let p = state.pending.as_ref().expect("cert prompt present");
                    (p.host.clone(), p.port, p.fingerprint.clone(), p.flags)
                };
                if flags & CERT_FLAG_CHANGED != 0 {
                    ui.label(format!("The RDP server certificate for {host}:{port} does not match the stored one."));
                }
                if flags & CERT_FLAG_MISMATCH != 0 {
                    ui.label(format!("The certificate does not match the server name {host}."));
                }
                ui.label("This could indicate a man-in-the-middle attack. Verify the fingerprint before accepting.");
                ui.separator();
                ui.label("New certificate SHA-256 fingerprint:");
                ui.monospace(&fp);
                ui.separator();
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::danger(ui, crate::icons::SHIELD, "Accept & overwrite")).clicked() {
                        decision = Some(true);
                    }
                    if ui.add(crate::dialogs::secondary("Reject")).clicked() {
                        decision = Some(false);
                    }
                });
            });

        if dialog.should_close() { decision = Some(false); }
        if let Some(decision) = decision {
            let pending = self.cert_prompt.lock().unwrap().pending.take();
            if let Some(p) = pending {
                let _ = p.tx.send(decision);
            }
        }
    }

    fn send_scancode(&self, (code, extended): Scancode, down: bool) {
        let mut flags = if down { 0 } else { KBD_FLAGS_RELEASE };
        if extended {
            flags |= KBD_FLAGS_EXTENDED;
        }
        self.client.send_key(flags, code);
    }

    fn sync_modifiers(&mut self, now: Modifiers) {
        for (sc, down) in modifier_transitions(self.sent_mods, now) {
            self.send_scancode(sc, down);
        }
        self.sent_mods = now;
    }

    fn key_down(&mut self, sc: Scancode) {
        self.send_scancode(sc, true);
        if !self.held_keys.contains(&sc) {
            self.held_keys.push(sc);
        }
    }

    fn key_up(&mut self, sc: Scancode) {
        if let Some(i) = self.held_keys.iter().position(|&k| k == sc) {
            self.held_keys.swap_remove(i);
            self.send_scancode(sc, false);
        }
    }

    fn chord(&mut self, mods: Modifiers, sc: Scancode) {
        self.sync_modifiers(mods);
        self.send_scancode(sc, true);
        self.send_scancode(sc, false);
    }

    fn send_pointer(&mut self, flags: u16, (x, y): (u16, u16)) {
        self.client.send_mouse(flags, x, y);
        self.last_pointer = Some((x, y));
    }

    fn release_all(&mut self) {
        for sc in std::mem::take(&mut self.held_keys) {
            self.send_scancode(sc, false);
        }
        self.sync_modifiers(Modifiers::NONE);
        if let Some(pos) = self.last_pointer {
            for bit in [PTR_FLAGS_BUTTON1, PTR_FLAGS_BUTTON2, PTR_FLAGS_BUTTON3] {
                if self.buttons_down & bit != 0 {
                    self.send_pointer(bit, pos);
                }
            }
        }
        self.buttons_down = 0;
    }

    fn handle_input(
        &mut self,
        ui: &mut egui::Ui,
        response: &egui::Response,
        rect: Rect,
        tex_size: Vec2,
    ) {
        let (events, window_focused, current_mods, hover) =
            ui.input(|i| (i.events.clone(), i.focused, i.modifiers, i.pointer.hover_pos()));

        if !window_focused {
            self.release_all();
            return;
        }

        let to_fb = |p: Pos2| screen_to_fb(p, rect, tex_size);

        for ev in &events {
            match ev {
                Event::PointerMoved(pos) => {
                    if rect.contains(*pos) || self.buttons_down != 0 {
                        let fb = to_fb(*pos);
                        if self.last_pointer != Some(fb) {
                            self.send_pointer(PTR_FLAGS_MOVE, fb);
                        }
                    }
                }
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    modifiers,
                } => {
                    let Some(bit) = pointer_button_flag(*button) else {
                        continue;
                    };
                    if *pressed {
                        if !rect.contains(*pos) {
                            continue;
                        }
                        response.request_focus();
                        self.sync_modifiers(*modifiers);
                        self.buttons_down |= bit;
                        self.send_pointer(PTR_FLAGS_DOWN | bit, to_fb(*pos));
                    } else if self.buttons_down & bit != 0 {
                        self.buttons_down &= !bit;
                        self.send_pointer(bit, to_fb(*pos));
                    }
                }
                Event::PointerGone => {
                    if let Some(pos) = self.last_pointer {
                        for bit in [PTR_FLAGS_BUTTON1, PTR_FLAGS_BUTTON2, PTR_FLAGS_BUTTON3] {
                            if self.buttons_down & bit != 0 {
                                self.send_pointer(bit, pos);
                            }
                        }
                    }
                    self.buttons_down = 0;
                }
                Event::MouseWheel { unit, delta, .. } => {
                    let Some(pos) = hover.filter(|p| rect.contains(*p)) else {
                        continue;
                    };
                    let fb = to_fb(pos);
                    let steps = wheel_steps(&mut self.wheel_accum, delta.y, *unit);
                    for _ in 0..steps.unsigned_abs() {
                        self.send_pointer(wheel_flags(steps > 0), fb);
                    }
                }
                _ => {}
            }
        }

        if !response.has_focus() {
            if !self.held_keys.is_empty() || self.sent_mods != Modifiers::NONE {
                self.release_all();
            }
            return;
        }

        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                response.id,
                EventFilter {
                    tab: true,
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    escape: true,
                },
            )
        });

        for ev in events {
            match ev {



                Event::Text(text) => {
                    self.sync_modifiers(Modifiers::NONE);
                    for unit in text.encode_utf16() {
                        self.client.send_unicode(unit);
                    }
                }
                Event::Key {
                    key,
                    physical_key,
                    pressed,
                    modifiers,
                    ..
                } => {
                    let key = physical_key.unwrap_or(key);
                    let Some(sc) = key_scancode(key) else {
                        continue;
                    };
                    let chord = modifiers.ctrl || modifiers.alt || modifiers.mac_cmd;
                    if pressed && (chord || !is_text_key(key)) {
                        self.sync_modifiers(modifiers);
                        self.key_down(sc);
                    } else if !pressed {
                        self.key_up(sc);
                    }
                }
                Event::Copy => self.chord(current_mods, SC_C),
                Event::Cut => self.chord(current_mods, SC_X),
                Event::Paste(text) => {
                    self.push_clipboard(text);
                    self.chord(current_mods, SC_V);
                }
                _ => {}
            }
        }
    }
}

fn fit_rect(avail: Rect, fb: Vec2) -> Rect {
    if fb.x <= 0.0 || fb.y <= 0.0 || avail.width() <= 0.0 || avail.height() <= 0.0 {
        return Rect::from_min_size(avail.min, Vec2::ZERO);
    }
    let scale = (avail.width() / fb.x).min(avail.height() / fb.y);
    Rect::from_center_size(avail.center(), fb * scale)
}

fn screen_to_fb(pos: Pos2, rect: Rect, fb: Vec2) -> (u16, u16) {
    let axis = |p: f32, min: f32, len: f32, size: f32| -> u16 {
        if len <= 0.0 || size < 1.0 {
            return 0;
        }
        ((p - min) * size / len).floor().clamp(0.0, size - 1.0) as u16
    };
    (
        axis(pos.x, rect.min.x, rect.width(), fb.x),
        axis(pos.y, rect.min.y, rect.height(), fb.y),
    )
}

fn pointer_button_flag(button: PointerButton) -> Option<u16> {
    match button {
        PointerButton::Primary => Some(PTR_FLAGS_BUTTON1),
        PointerButton::Secondary => Some(PTR_FLAGS_BUTTON2),
        PointerButton::Middle => Some(PTR_FLAGS_BUTTON3),
        PointerButton::Extra1 | PointerButton::Extra2 => None,
    }
}

fn wheel_steps(accum: &mut f32, delta: f32, unit: MouseWheelUnit) -> i32 {
    let per_step = match unit {
        MouseWheelUnit::Point => POINTS_PER_WHEEL_STEP,
        MouseWheelUnit::Line => 1.0,
        MouseWheelUnit::Page => 1.0 / 3.0,
    };
    *accum += delta / per_step;
    let steps = accum.trunc();
    *accum -= steps;
    steps as i32
}


fn wheel_flags(up: bool) -> u16 {
    if up {
        PTR_FLAGS_WHEEL | WHEEL_ROTATION_UP
    } else {
        PTR_FLAGS_WHEEL | PTR_FLAGS_WHEEL_NEGATIVE | WHEEL_ROTATION_DOWN
    }
}

fn modifier_transitions(prev: Modifiers, now: Modifiers) -> Vec<(Scancode, bool)> {
    [
        (prev.shift, now.shift, SC_LSHIFT),
        (prev.ctrl, now.ctrl, SC_LCTRL),
        (prev.alt, now.alt, SC_LALT),
        (prev.mac_cmd, now.mac_cmd, SC_LWIN),
    ]
    .into_iter()
    .filter(|(a, b, _)| a != b)
    .map(|(_, b, sc)| (sc, b))
    .collect()
}


fn is_text_key(key: Key) -> bool {
    matches!(
        key_scancode(key),
        Some((0x02..=0x0D | 0x10..=0x1B | 0x1E..=0x29 | 0x2B..=0x35 | 0x39, false))
    )
}

fn key_scancode(key: Key) -> Option<Scancode> {
    let plain = |c: u8| Some((c, false));
    let ext = |c: u8| Some((c, true));
    match key {
        Key::Escape => plain(0x01),
        Key::Num1 => plain(0x02),
        Key::Num2 => plain(0x03),
        Key::Num3 => plain(0x04),
        Key::Num4 => plain(0x05),
        Key::Num5 => plain(0x06),
        Key::Num6 => plain(0x07),
        Key::Num7 => plain(0x08),
        Key::Num8 => plain(0x09),
        Key::Num9 => plain(0x0A),
        Key::Num0 => plain(0x0B),
        Key::Minus => plain(0x0C),
        Key::Equals | Key::Plus => plain(0x0D),
        Key::Backspace => plain(0x0E),
        Key::Tab => plain(0x0F),
        Key::Q => plain(0x10),
        Key::W => plain(0x11),
        Key::E => plain(0x12),
        Key::R => plain(0x13),
        Key::T => plain(0x14),
        Key::Y => plain(0x15),
        Key::U => plain(0x16),
        Key::I => plain(0x17),
        Key::O => plain(0x18),
        Key::P => plain(0x19),
        Key::OpenBracket | Key::OpenCurlyBracket => plain(0x1A),
        Key::CloseBracket | Key::CloseCurlyBracket => plain(0x1B),
        Key::Enter => plain(0x1C),
        Key::A => plain(0x1E),
        Key::S => plain(0x1F),
        Key::D => plain(0x20),
        Key::F => plain(0x21),
        Key::G => plain(0x22),
        Key::H => plain(0x23),
        Key::J => plain(0x24),
        Key::K => plain(0x25),
        Key::L => plain(0x26),
        Key::Semicolon | Key::Colon => plain(0x27),
        Key::Quote => plain(0x28),
        Key::Backtick => plain(0x29),
        Key::Backslash | Key::Pipe => plain(0x2B),
        Key::Z => plain(0x2C),
        Key::X => plain(0x2D),
        Key::C => plain(0x2E),
        Key::V => plain(0x2F),
        Key::B => plain(0x30),
        Key::N => plain(0x31),
        Key::M => plain(0x32),
        Key::Comma => plain(0x33),
        Key::Period => plain(0x34),
        Key::Slash | Key::Questionmark => plain(0x35),
        Key::Space => plain(0x39),
        Key::F1 => plain(0x3B),
        Key::F2 => plain(0x3C),
        Key::F3 => plain(0x3D),
        Key::F4 => plain(0x3E),
        Key::F5 => plain(0x3F),
        Key::F6 => plain(0x40),
        Key::F7 => plain(0x41),
        Key::F8 => plain(0x42),
        Key::F9 => plain(0x43),
        Key::F10 => plain(0x44),
        Key::F11 => plain(0x57),
        Key::F12 => plain(0x58),
        Key::Home => ext(0x47),
        Key::ArrowUp => ext(0x48),
        Key::PageUp => ext(0x49),
        Key::ArrowLeft => ext(0x4B),
        Key::ArrowRight => ext(0x4D),
        Key::End => ext(0x4F),
        Key::ArrowDown => ext(0x50),
        Key::PageDown => ext(0x51),
        Key::Insert => ext(0x52),
        Key::Delete => ext(0x53),
        _ => None,
    }
}

fn blit_bgra_region(
    rgba: &mut [u8],
    data: &[u8],
    (x, y, w, h): (u32, u32, u32, u32),
    full_w: u32,
    stride: u32,
) {
    for yy in 0..h {
        let src_row = (y + yy) as usize * stride as usize + x as usize * 4;
        let dst_row = (y + yy) as usize * full_w as usize * 4 + x as usize * 4;
        for xx in 0..w {
            let src = src_row + xx as usize * 4;
            let dst = dst_row + xx as usize * 4;
            rgba[dst] = data[src + 2];
            rgba[dst + 1] = data[src + 1];
            rgba[dst + 2] = data[src];
            rgba[dst + 3] = 0xFF;
        }
    }
}

fn extract_rgba_region(rgba: &[u8], full_w: u32, x: u32, y: u32, w: u32, h: u32) -> Vec<u8> {
    let mut out = vec![0u8; (w * h * 4) as usize];
    for yy in 0..h {
        let src = ((y + yy) * full_w + x) as usize * 4;
        let dst = (yy * w) as usize * 4;
        out[dst..dst + (w * 4) as usize].copy_from_slice(&rgba[src..src + (w * 4) as usize]);
    }
    out
}

fn clamp_rect(
    (x, y, w, h): (u32, u32, u32, u32),
    full_w: u32,
    full_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    let w = w.min(full_w.saturating_sub(x));
    let h = h.min(full_h.saturating_sub(y));
    (w > 0 && h > 0).then_some((x, y, w, h))
}

fn union_rect(
    a: Option<(u32, u32, u32, u32)>,
    b: (u32, u32, u32, u32),
) -> Option<(u32, u32, u32, u32)> {
    match a {
        None => Some(b),
        Some((ax, ay, aw, ah)) => {
            let x1 = ax.min(b.0);
            let y1 = ay.min(b.1);
            let x2 = (ax + aw).max(b.0 + b.2);
            let y2 = (ay + ah).max(b.1 + b.3);
            Some((x1, y1, x2 - x1, y2 - y1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_mismatch_and_changed_flags_require_confirmation() {
        assert!(!cert_needs_confirmation(0));
        assert!(!cert_needs_confirmation(0x02));
        assert!(cert_needs_confirmation(CERT_FLAG_MISMATCH));
        assert!(cert_needs_confirmation(CERT_FLAG_CHANGED));
        assert!(cert_needs_confirmation(CERT_FLAG_CHANGED | CERT_FLAG_MISMATCH));
    }

    #[test]
    fn closing_cert_prompt_rejects_pending_and_late_requests() {
        let prompt = Arc::new(Mutex::new(CertPrompt::default()));
        let pending = prompt.lock().unwrap().request("host", 3389, "fingerprint", CERT_FLAG_CHANGED).unwrap();
        prompt.lock().unwrap().close();
        assert!(matches!(
            pending.recv_timeout(std::time::Duration::from_secs(1)),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
        let closed = prompt.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let late = closed.lock().unwrap().request("host", 3389, "fingerprint", CERT_FLAG_CHANGED);
            let accepted = late.and_then(|rx| rx.recv().ok()).unwrap_or(false);
            done_tx.send(accepted).unwrap();
        });
        assert!(!done_rx.recv_timeout(std::time::Duration::from_secs(1)).unwrap());
    }

    #[test]
    fn union_rect_accumulates_a_bounding_box() {
        assert_eq!(union_rect(None, (10, 10, 20, 20)), Some((10, 10, 20, 20)));
        assert_eq!(
            union_rect(Some((10, 10, 20, 20)), (40, 50, 5, 5)),
            Some((10, 10, 35, 45))
        );
    }

    #[test]
    fn clamp_rect_trims_stale_dirty_to_frame() {
        assert_eq!(clamp_rect((10, 10, 100, 100), 50, 40), Some((10, 10, 40, 30)));
        assert_eq!(clamp_rect((60, 0, 10, 10), 50, 40), None);
    }

    #[test]
    fn named_keys_use_scancodes_and_text_keys_do_not() {
        assert_eq!(key_scancode(Key::Enter), Some((0x1C, false)));
        assert_eq!(key_scancode(Key::ArrowLeft), Some((0x4B, true)));
        assert_eq!(key_scancode(Key::C), Some(SC_C));
        for key in [Key::A, Key::Num5, Key::Space, Key::Slash, Key::Backtick] {
            assert!(is_text_key(key), "{key:?}");
        }
        for key in [Key::Enter, Key::Backspace, Key::Tab, Key::Escape, Key::Delete, Key::F5] {
            assert!(!is_text_key(key), "{key:?}");
        }
    }

    #[test]
    fn modifier_transitions_emit_only_changes() {
        let ctrl_shift = Modifiers { ctrl: true, shift: true, ..Modifiers::NONE };
        assert_eq!(
            modifier_transitions(Modifiers::NONE, ctrl_shift),
            vec![(SC_LSHIFT, true), (SC_LCTRL, true)]
        );
        assert_eq!(modifier_transitions(ctrl_shift, Modifiers::CTRL), vec![(SC_LSHIFT, false)]);
    }

    #[test]
    fn screen_to_fb_maps_scaled_rect_and_clamps() {
        let rect = Rect::from_min_size(egui::pos2(10.0, 20.0), egui::vec2(640.0, 400.0));
        let fb = egui::vec2(1280.0, 800.0);
        assert_eq!(screen_to_fb(egui::pos2(10.0, 20.0), rect, fb), (0, 0));
        assert_eq!(screen_to_fb(egui::pos2(330.0, 220.0), rect, fb), (640, 400));
        assert_eq!(screen_to_fb(egui::pos2(9999.0, 9999.0), rect, fb), (1279, 799));
    }

    #[test]
    fn wheel_steps_accumulate_fractional_deltas() {
        let mut accum = 0.0;
        assert_eq!(wheel_steps(&mut accum, 30.0, MouseWheelUnit::Point), 0);
        assert_eq!(wheel_steps(&mut accum, 30.0, MouseWheelUnit::Point), 1);
        assert_eq!(wheel_steps(&mut accum, -2.0, MouseWheelUnit::Line), -1);
        assert_eq!(wheel_flags(false), PTR_FLAGS_WHEEL | PTR_FLAGS_WHEEL_NEGATIVE | 0x0088);
    }

    #[test]
    fn blit_bgra_region_swaps_red_and_blue_and_forces_opaque_alpha() {

        let src = [0x00, 0x00, 0xFF, 0x00];
        let mut dst = vec![0u8; 4];
        blit_bgra_region(&mut dst, &src, (0, 0, 1, 1), 1, 4);
        assert_eq!(dst, [0xFF, 0x00, 0x00, 0xFF]);
    }
}

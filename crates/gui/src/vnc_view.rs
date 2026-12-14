use std::sync::{Arc, Mutex};

use egui::{
    Color32, ColorImage, CursorIcon, Event, EventFilter, Key, Modifiers, MouseWheelUnit,
    PointerButton, Pos2, Rect, Sense, TextureHandle, TextureOptions, Vec2,
};
use vnc_client::VncClient;



const BUTTON_LEFT: i32 = 1;
const BUTTON_MIDDLE: i32 = 1 << 1;
const BUTTON_RIGHT: i32 = 1 << 2;
const BUTTON_SCROLL_UP: i32 = 1 << 3;
const BUTTON_SCROLL_DOWN: i32 = 1 << 4;
const BUTTON_SCROLL_LEFT: i32 = 1 << 5;
const BUTTON_SCROLL_RIGHT: i32 = 1 << 6;
const BUTTON_BACK: i32 = 1 << 7;

const XK_SHIFT_L: u32 = 0xFFE1;
const XK_CONTROL_L: u32 = 0xFFE3;
const XK_ALT_L: u32 = 0xFFE9;
const XK_SUPER_L: u32 = 0xFFEB;
const XK_DELETE: u32 = 0xFFFF;

const POINTS_PER_WHEEL_STEP: f32 = 50.0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ScaleMode {
    Fit,
    Native,
}

struct Frame {
    rgba: Vec<u8>,
    width: u32,
    height: u32,
    dirty: Option<(u32, u32, u32, u32)>,
}

pub struct VncTab {
    pub session_id: u64,
    client: VncClient,
    frame: Arc<Mutex<Frame>>,
    texture: Option<TextureHandle>,
    tex_size: [usize; 2],
    clipboard_rx: Arc<Mutex<Option<String>>>,
    last_pushed: Option<String>,
    last_received: Option<String>,
    button_mask: i32,
    last_pointer: Option<(i32, i32)>,
    wheel_accum: Vec2,
    sent_mods: Modifiers,
    held_keys: Vec<u32>,
    scale_mode: ScaleMode,
    disconnected: Arc<Mutex<bool>>,
}

impl VncTab {
    pub fn connect(
        ctx: &egui::Context,
        session_id: u64,
        host: &str,
        port: u16,
        password: &str,
        width: u16,
        height: u16,
    ) -> Result<Self, String> {
        let mut client =
            VncClient::new().ok_or_else(|| "failed to allocate VNC client".to_string())?;
        let frame = Arc::new(Mutex::new(Frame {
            rgba: Vec::new(),
            width: 0,
            height: 0,
            dirty: None,
        }));
        let shared = frame.clone();
        let fb_ctx = ctx.clone();
        client.set_framebuffer_callback(move |data, x, y, w, h, full_w, full_h, stride| {
            let Some((x, y, w, h)) = clip_rect((x, y, w, h), full_w, full_h) else {
                return;
            };
            {
                let mut f = shared.lock().unwrap();
                if f.width != full_w || f.height != full_h {
                    f.rgba = vec![0u8; (full_w * full_h * 4) as usize];
                    f.width = full_w;
                    f.height = full_h;
                }
                blit_rgba_region(&mut f.rgba, data, (x, y, w, h), full_w, stride);
                f.dirty = Some(union_rect(f.dirty, (x, y, w, h)));
            }
            fb_ctx.request_repaint();
        });

        let clipboard_rx = Arc::new(Mutex::new(None));
        let clip_shared = clipboard_rx.clone();
        let ctx_clone = ctx.clone();
        client.set_clipboard_callback(move |text| {
            *clip_shared.lock().unwrap() = Some(text);
            ctx_clone.request_repaint();
        });

        let disconnected = Arc::new(Mutex::new(false));
        let disc_shared = disconnected.clone();
        let disc_ctx = ctx.clone();
        client.set_disconnect_callback(move || {
            *disc_shared.lock().unwrap() = true;
            disc_ctx.request_repaint();
        });

        client.connect(host, port, password, width as u32, height as u32)?;
        Ok(Self {
            session_id,
            client,
            frame,
            texture: None,
            tex_size: [0, 0],
            clipboard_rx,
            last_pushed: None,
            last_received: None,
            button_mask: 0,
            last_pointer: None,
            wheel_accum: Vec2::ZERO,
            sent_mods: Modifiers::NONE,
            held_keys: Vec::new(),
            scale_mode: ScaleMode::Fit,
            disconnected,
        })
    }

    pub fn is_connected(&self) -> bool {
        self.client.is_connected()
    }

    pub fn wants_close(&self) -> bool {
        *self.disconnected.lock().unwrap()
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        self.sync_clipboard(ui);

        let (w, h, upload) = {
            let mut f = self.frame.lock().unwrap();
            let size_ok =
                self.texture.is_some() && self.tex_size == [f.width as usize, f.height as usize];
            let plan = plan_upload(f.dirty.take(), f.width, f.height, size_ok);
            let pixels = match plan {
                UploadPlan::Full => Some(f.rgba.clone()),
                UploadPlan::Partial((x, y, w, h)) => {
                    Some(extract_rgba_region(&f.rgba, f.width, x, y, w, h))
                }
                UploadPlan::None => None,
            };
            (f.width, f.height, pixels.map(|p| (plan, p)))
        };

        match upload {
            Some((UploadPlan::Full, rgba)) => {
                let image = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
                match self.texture.as_mut() {
                    Some(tex) if self.tex_size == [w as usize, h as usize] => {
                        tex.set(image, TextureOptions::NEAREST);
                    }
                    _ => {
                        self.texture = Some(ui.ctx().load_texture(
                            format!("vnc-{}", self.session_id),
                            image,
                            TextureOptions::NEAREST,
                        ));
                        self.tex_size = [w as usize, h as usize];
                    }
                }
            }
            Some((UploadPlan::Partial((x, y, dw, dh)), region)) => {
                if let Some(tex) = self.texture.as_mut() {
                    let image =
                        ColorImage::from_rgba_unmultiplied([dw as usize, dh as usize], &region);
                    tex.set_partial([x as usize, y as usize], image, TextureOptions::NEAREST);
                }
            }
            _ => {}
        }

        let Some(texture) = self.texture.clone() else {
            ui.centered_and_justified(|ui| {
                ui.label("Connecting to remote desktop\u{2026}");
            });
            return;
        };

        let canvas_id = egui::Id::unique(("vnc-canvas", self.session_id));
        self.toolbar(ui, canvas_id);

        let tex_size = egui::vec2(self.tex_size[0] as f32, self.tex_size[1] as f32);
        match self.scale_mode {
            ScaleMode::Fit => {
                let avail = ui.available_rect_before_wrap();
                let rect = fit_rect(avail, tex_size);
                ui.allocate_rect(avail, Sense::hover());
                let response = ui.interact(rect, canvas_id, Sense::click_and_drag());
                self.paint_and_input(ui, &texture, rect, rect, &response, tex_size);
            }
            ScaleMode::Native => {
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .scroll_source(egui::containers::scroll_area::ScrollSource {
                        scroll_bar: true,
                        drag: egui::containers::scroll_area::DragScroll::Never,
                        mouse_wheel: false,
                    })
                    .show(ui, |ui| {
                        let (rect, _) = ui.allocate_exact_size(tex_size, Sense::hover());
                        let response = ui.interact(rect, canvas_id, Sense::click_and_drag());
                        let hit = rect.intersect(ui.clip_rect());
                        self.paint_and_input(ui, &texture, rect, hit, &response, tex_size);
                    });
            }
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, canvas_id: egui::Id) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.scale_mode, ScaleMode::Fit, "Fit");
            ui.selectable_value(&mut self.scale_mode, ScaleMode::Native, "1:1");
            ui.separator();
            if ui.add(crate::buttons::Button::new(crate::icons::BOLT, "Ctrl+Alt+Del")).on_hover_text("Send Ctrl+Alt+Del to the remote desktop")
                .clicked()
            {
                for (ks, down) in ctrl_alt_del_sequence() {
                    self.client.send_key(ks, down);
                }
            }
            ui.separator();
            let captured = ui.memory(|m| m.has_focus(canvas_id));
            let hint = if captured {
                "Keyboard captured"
            } else {
                "Click the desktop to capture keyboard"
            };
            ui.weak(hint);
        });
    }

    fn paint_and_input(
        &mut self,
        ui: &mut egui::Ui,
        texture: &TextureHandle,
        rect: Rect,
        hit: Rect,
        response: &egui::Response,
        tex_size: Vec2,
    ) {
        let uv = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        ui.painter().image(texture.id(), rect, uv, Color32::WHITE);
        self.handle_input(ui, response, rect, hit, tex_size);

        if let Some(pos) = ui.input(|i| i.pointer.hover_pos()) {
            if hit.contains(pos) {
                ui.ctx().set_cursor_icon(CursorIcon::None);
                let painter = ui.painter_at(hit);
                painter.circle_filled(pos, 2.5, Color32::BLACK);
                painter.circle_filled(pos, 1.5, Color32::WHITE);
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

    fn send_pointer(&mut self, x: i32, y: i32) {
        self.client.send_pointer(x, y, self.button_mask);
        self.last_pointer = Some((x, y));
    }

    fn sync_modifiers(&mut self, now: Modifiers) {
        for (ks, down) in modifier_transitions(self.sent_mods, now) {
            self.client.send_key(ks, down);
        }
        self.sent_mods = now;
    }

    fn key_down(&mut self, ks: u32) {
        self.client.send_key(ks, true);
        if !self.held_keys.contains(&ks) {
            self.held_keys.push(ks);
        }
    }

    fn key_up(&mut self, ks: u32) {
        if let Some(i) = self.held_keys.iter().position(|&k| k == ks) {
            self.held_keys.swap_remove(i);
            self.client.send_key(ks, false);
        }
    }

    fn tap_key(&mut self, ks: u32) {
        self.client.send_key(ks, true);
        self.client.send_key(ks, false);
    }

    fn release_all(&mut self) {
        for ks in std::mem::take(&mut self.held_keys) {
            self.client.send_key(ks, false);
        }
        self.sync_modifiers(Modifiers::NONE);
        if self.button_mask != 0 {
            self.button_mask = 0;
            if let Some((x, y)) = self.last_pointer {
                self.send_pointer(x, y);
            }
        }
    }

    fn handle_input(
        &mut self,
        ui: &mut egui::Ui,
        response: &egui::Response,
        rect: Rect,
        hit: Rect,
        tex_size: Vec2,
    ) {
        let (events, window_focused, current_mods) =
            ui.input(|i| (i.events.clone(), i.focused, i.modifiers));

        if !window_focused {
            self.release_all();
            return;
        }

        let to_fb = |p: Pos2| screen_to_fb(p, rect, tex_size);

        for ev in &events {
            match ev {
                Event::PointerMoved(pos) => {
                    if hit.contains(*pos) || self.button_mask != 0 {
                        let (x, y) = to_fb(*pos);
                        if self.last_pointer != Some((x, y)) {
                            self.send_pointer(x, y);
                        }
                    }
                }
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } => {
                    let Some(bit) = pointer_button_bit(*button) else {
                        continue;
                    };
                    if *pressed {
                        if !hit.contains(*pos) {
                            continue;
                        }
                        response.request_focus();
                        self.button_mask |= bit;
                    } else if self.button_mask & bit != 0 {
                        self.button_mask &= !bit;
                    } else {
                        continue;
                    }
                    let (x, y) = to_fb(*pos);
                    self.send_pointer(x, y);
                }
                Event::PointerGone => {
                    if self.button_mask != 0 {
                        self.button_mask = 0;
                        if let Some((x, y)) = self.last_pointer {
                            self.send_pointer(x, y);
                        }
                    }
                }
                Event::MouseWheel { unit, delta, .. } => {
                    let Some(pos) = ui.input(|i| i.pointer.hover_pos()) else {
                        continue;
                    };
                    if !hit.contains(pos) {
                        continue;
                    }
                    let (x, y) = to_fb(pos);
                    let steps = wheel_steps(&mut self.wheel_accum, *delta, *unit);
                    for bit in wheel_buttons(steps) {
                        self.client.send_pointer(x, y, self.button_mask | bit);
                        self.client.send_pointer(x, y, self.button_mask);
                    }
                    self.last_pointer = Some((x, y));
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
                    for c in text.chars() {
                        self.tap_key(char_to_keysym(c));
                    }
                }
                Event::Key {
                    key,
                    pressed,
                    modifiers,
                    ..
                } => {
                    self.sync_modifiers(modifiers);
                    let ks = key_to_keysym(key).or_else(|| {
                        let chord = modifiers.ctrl || modifiers.alt || modifiers.mac_cmd;
                        (chord || !pressed)
                            .then(|| printable_key_keysym(key))
                            .flatten()
                    });
                    match (ks, pressed) {
                        (Some(ks), true) => self.key_down(ks),
                        (Some(ks), false) => self.key_up(ks),
                        _ => {}
                    }
                }
                Event::Copy => {
                    self.sync_modifiers(current_mods);
                    self.tap_key('c' as u32);
                }
                Event::Cut => {
                    self.sync_modifiers(current_mods);
                    self.tap_key('x' as u32);
                }
                Event::Paste(text) => {
                    self.push_clipboard(text);
                    self.sync_modifiers(current_mods);
                    self.tap_key('v' as u32);
                }
                _ => {}
            }
        }

        self.sync_modifiers(current_mods);
    }
}

fn fit_rect(avail: Rect, fb: Vec2) -> Rect {
    if fb.x <= 0.0 || fb.y <= 0.0 || avail.width() <= 0.0 || avail.height() <= 0.0 {
        return Rect::from_min_size(avail.min, Vec2::ZERO);
    }
    let scale = (avail.width() / fb.x).min(avail.height() / fb.y);
    Rect::from_center_size(avail.center(), fb * scale)
}

fn screen_to_fb(pos: Pos2, rect: Rect, fb: Vec2) -> (i32, i32) {
    let axis = |p: f32, min: f32, len: f32, size: f32| -> i32 {
        if len <= 0.0 || size < 1.0 {
            return 0;
        }
        let v = ((p - min) * size / len).floor();
        v.clamp(0.0, size - 1.0) as i32
    };
    (
        axis(pos.x, rect.min.x, rect.width(), fb.x),
        axis(pos.y, rect.min.y, rect.height(), fb.y),
    )
}

fn pointer_button_bit(button: PointerButton) -> Option<i32> {
    match button {
        PointerButton::Primary => Some(BUTTON_LEFT),
        PointerButton::Middle => Some(BUTTON_MIDDLE),
        PointerButton::Secondary => Some(BUTTON_RIGHT),
        PointerButton::Extra1 => Some(BUTTON_BACK),
        PointerButton::Extra2 => None,
    }
}

fn wheel_steps(accum: &mut Vec2, delta: Vec2, unit: MouseWheelUnit) -> (i32, i32) {
    let per_step = match unit {
        MouseWheelUnit::Point => POINTS_PER_WHEEL_STEP,
        MouseWheelUnit::Line => 1.0,
        MouseWheelUnit::Page => 1.0 / 3.0,
    };
    *accum += delta / per_step;
    let sx = accum.x.trunc();
    let sy = accum.y.trunc();
    accum.x -= sx;
    accum.y -= sy;
    (sx as i32, sy as i32)
}


fn wheel_buttons((sx, sy): (i32, i32)) -> Vec<i32> {
    let mut out = Vec::new();
    let vbit = if sy > 0 { BUTTON_SCROLL_UP } else { BUTTON_SCROLL_DOWN };
    out.extend(std::iter::repeat_n(vbit, sy.unsigned_abs() as usize));
    let hbit = if sx > 0 { BUTTON_SCROLL_LEFT } else { BUTTON_SCROLL_RIGHT };
    out.extend(std::iter::repeat_n(hbit, sx.unsigned_abs() as usize));
    out
}

fn modifier_transitions(prev: Modifiers, now: Modifiers) -> Vec<(u32, bool)> {
    [
        (prev.shift, now.shift, XK_SHIFT_L),
        (prev.ctrl, now.ctrl, XK_CONTROL_L),
        (prev.alt, now.alt, XK_ALT_L),
        (prev.mac_cmd, now.mac_cmd, XK_SUPER_L),
    ]
    .into_iter()
    .filter(|(a, b, _)| a != b)
    .map(|(_, b, ks)| (ks, b))
    .collect()
}

fn ctrl_alt_del_sequence() -> [(u32, bool); 6] {
    [
        (XK_CONTROL_L, true),
        (XK_ALT_L, true),
        (XK_DELETE, true),
        (XK_DELETE, false),
        (XK_ALT_L, false),
        (XK_CONTROL_L, false),
    ]
}

fn key_to_keysym(key: Key) -> Option<u32> {
    Some(match key {
        Key::Enter => 0xFF0D,
        Key::Backspace => 0xFF08,
        Key::Tab => 0xFF09,
        Key::Escape => 0xFF1B,
        Key::Delete => XK_DELETE,
        Key::ArrowUp => 0xFF52,
        Key::ArrowDown => 0xFF54,
        Key::ArrowLeft => 0xFF51,
        Key::ArrowRight => 0xFF53,
        Key::Home => 0xFF50,
        Key::End => 0xFF57,
        Key::PageUp => 0xFF55,
        Key::PageDown => 0xFF56,
        Key::Insert => 0xFF63,
        Key::F1 => 0xFFBE,
        Key::F2 => 0xFFBF,
        Key::F3 => 0xFFC0,
        Key::F4 => 0xFFC1,
        Key::F5 => 0xFFC2,
        Key::F6 => 0xFFC3,
        Key::F7 => 0xFFC4,
        Key::F8 => 0xFFC5,
        Key::F9 => 0xFFC6,
        Key::F10 => 0xFFC7,
        Key::F11 => 0xFFC8,
        Key::F12 => 0xFFC9,
        _ => return None,
    })
}



fn printable_key_keysym(key: Key) -> Option<u32> {
    match key {
        Key::Space => return Some(0x20),
        Key::Minus => return Some('-' as u32),
        _ => {}
    }
    let mut chars = key.symbol_or_name().chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_graphic() => Some(c.to_ascii_lowercase() as u32),
        _ => None,
    }
}

fn char_to_keysym(c: char) -> u32 {
    let cp = c as u32;
    match cp {
        0x20..=0x7E | 0xA0..=0xFF => cp,
        _ => 0x0100_0000 | cp,
    }
}

fn union_rect(a: Option<(u32, u32, u32, u32)>, b: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    match a {
        None => b,
        Some((x0, y0, w0, h0)) => {
            let min_x = x0.min(b.0);
            let min_y = y0.min(b.1);
            let max_x = (x0 + w0).max(b.0 + b.2);
            let max_y = (y0 + h0).max(b.1 + b.3);
            (min_x, min_y, max_x - min_x, max_y - min_y)
        }
    }
}

const FULL_UPLOAD_AREA_RATIO: u64 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UploadPlan {
    None,
    Full,
    Partial((u32, u32, u32, u32)),
}

fn plan_upload(
    dirty: Option<(u32, u32, u32, u32)>,
    fb_w: u32,
    fb_h: u32,
    texture_matches: bool,
) -> UploadPlan {
    if fb_w == 0 || fb_h == 0 {
        return UploadPlan::None;
    }
    if !texture_matches {
        return UploadPlan::Full;
    }
    let Some((x, y, w, h)) = dirty.and_then(|r| clip_rect(r, fb_w, fb_h)) else {
        return UploadPlan::None;
    };
    let dirty_area = w as u64 * h as u64;
    let fb_area = fb_w as u64 * fb_h as u64;
    if dirty_area * FULL_UPLOAD_AREA_RATIO > fb_area {
        UploadPlan::Full
    } else {
        UploadPlan::Partial((x, y, w, h))
    }
}

fn clip_rect(
    (x, y, w, h): (u32, u32, u32, u32),
    fb_w: u32,
    fb_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    if x >= fb_w || y >= fb_h || w == 0 || h == 0 {
        return None;
    }
    Some((x, y, w.min(fb_w - x), h.min(fb_h - y)))
}

fn blit_rgba_region(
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
            rgba[dst] = data[src];
            rgba[dst + 1] = data[src + 1];
            rgba[dst + 2] = data[src + 2];
            rgba[dst + 3] = 255;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x0: f32, y0: f32, x1: f32, y1: f32) -> Rect {
        Rect::from_min_max(egui::pos2(x0, y0), egui::pos2(x1, y1))
    }

    #[test]
    fn screen_to_fb_scales_and_offsets() {
        let fb = egui::vec2(1280.0, 800.0);
        let rect = r(100.0, 50.0, 100.0 + 640.0, 50.0 + 400.0);
        assert_eq!(screen_to_fb(egui::pos2(100.0, 50.0), rect, fb), (0, 0));
        assert_eq!(screen_to_fb(egui::pos2(420.0, 250.0), rect, fb), (640, 400));
        assert_eq!(
            screen_to_fb(egui::pos2(739.9, 449.9), rect, fb),
            (1279, 799)
        );
    }

    #[test]
    fn screen_to_fb_identity_at_native_scale() {
        let fb = egui::vec2(1280.0, 800.0);
        let rect = r(10.0, 20.0, 1290.0, 820.0);
        assert_eq!(
            screen_to_fb(egui::pos2(10.0 + 37.0, 20.0 + 512.0), rect, fb),
            (37, 512)
        );
    }

    #[test]
    fn screen_to_fb_clamps_outside_points() {
        let fb = egui::vec2(1280.0, 800.0);
        let rect = r(0.0, 0.0, 640.0, 400.0);
        assert_eq!(screen_to_fb(egui::pos2(-50.0, -1.0), rect, fb), (0, 0));
        assert_eq!(
            screen_to_fb(egui::pos2(5000.0, 5000.0), rect, fb),
            (1279, 799)
        );
    }

    #[test]
    fn screen_to_fb_degenerate_rect() {
        let rect = Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::ZERO);
        assert_eq!(
            screen_to_fb(egui::pos2(3.0, 3.0), rect, egui::vec2(1280.0, 800.0)),
            (0, 0)
        );
    }

    #[test]
    fn fit_rect_letterboxes_and_centers() {
        let fb = egui::vec2(1280.0, 800.0);
        let rect = fit_rect(r(0.0, 0.0, 1000.0, 1000.0), fb);
        assert!((rect.width() - 1000.0).abs() < 1e-3);
        assert!((rect.height() - 625.0).abs() < 1e-3);
        assert!((rect.center().y - 500.0).abs() < 1e-3);
        let rect = fit_rect(r(0.0, 0.0, 2000.0, 400.0), fb);
        assert!((rect.height() - 400.0).abs() < 1e-3);
        assert!((rect.width() - 640.0).abs() < 1e-3);
        assert!((rect.center().x - 1000.0).abs() < 1e-3);
    }

    #[test]
    fn fit_then_map_roundtrip_hits_corners() {
        let fb = egui::vec2(1280.0, 800.0);
        let rect = fit_rect(r(0.0, 30.0, 900.0, 700.0), fb);
        assert_eq!(screen_to_fb(rect.min, rect, fb), (0, 0));
        assert_eq!(screen_to_fb(rect.max, rect, fb), (1279, 799));
        assert_eq!(screen_to_fb(rect.center(), rect, fb), (640, 400));
    }

    #[test]
    fn button_bits_match_rfb() {
        assert_eq!(pointer_button_bit(PointerButton::Primary), Some(1));
        assert_eq!(pointer_button_bit(PointerButton::Middle), Some(2));
        assert_eq!(pointer_button_bit(PointerButton::Secondary), Some(4));
        assert_eq!(pointer_button_bit(PointerButton::Extra1), Some(128));
        assert_eq!(BUTTON_SCROLL_UP, 8);
        assert_eq!(BUTTON_SCROLL_DOWN, 16);
        assert_eq!(BUTTON_SCROLL_LEFT, 32);
        assert_eq!(BUTTON_SCROLL_RIGHT, 64);
    }

    #[test]
    fn wheel_lines_map_to_scroll_buttons() {
        let mut acc = Vec2::ZERO;
        let steps = wheel_steps(&mut acc, egui::vec2(0.0, 1.0), MouseWheelUnit::Line);
        assert_eq!(wheel_buttons(steps), vec![BUTTON_SCROLL_UP]);
        let steps = wheel_steps(&mut acc, egui::vec2(0.0, -2.0), MouseWheelUnit::Line);
        assert_eq!(
            wheel_buttons(steps),
            vec![BUTTON_SCROLL_DOWN, BUTTON_SCROLL_DOWN]
        );
        let steps = wheel_steps(&mut acc, egui::vec2(-1.0, 0.0), MouseWheelUnit::Line);
        assert_eq!(wheel_buttons(steps), vec![BUTTON_SCROLL_RIGHT]);
    }

    #[test]
    fn wheel_points_accumulate() {
        let mut acc = Vec2::ZERO;
        let half = POINTS_PER_WHEEL_STEP / 2.0;
        assert_eq!(
            wheel_steps(&mut acc, egui::vec2(0.0, -half), MouseWheelUnit::Point),
            (0, 0)
        );
        assert_eq!(
            wheel_steps(&mut acc, egui::vec2(0.0, -half), MouseWheelUnit::Point),
            (0, -1)
        );
        assert_eq!(acc, Vec2::ZERO);
    }

    #[test]
    fn modifier_transitions_press_and_release() {
        let ctrl_shift = Modifiers {
            ctrl: true,
            shift: true,
            ..Modifiers::NONE
        };
        let t = modifier_transitions(Modifiers::NONE, ctrl_shift);
        assert_eq!(t, vec![(XK_SHIFT_L, true), (XK_CONTROL_L, true)]);
        let t = modifier_transitions(ctrl_shift, Modifiers::CTRL);
        assert_eq!(t, vec![(XK_SHIFT_L, false)]);
        assert!(modifier_transitions(Modifiers::CTRL, Modifiers::CTRL).is_empty());
    }

    #[test]
    fn ctrl_alt_del_is_balanced() {
        let seq = ctrl_alt_del_sequence();
        for (ks, _) in seq {
            let downs = seq.iter().filter(|(k, d)| *k == ks && *d).count();
            let ups = seq.iter().filter(|(k, d)| *k == ks && !*d).count();
            assert_eq!(downs, ups);
        }
    }

    #[test]
    fn special_keys_map_to_x11_keysyms() {
        assert_eq!(key_to_keysym(Key::Enter), Some(0xFF0D));
        assert_eq!(key_to_keysym(Key::Escape), Some(0xFF1B));
        assert_eq!(key_to_keysym(Key::ArrowLeft), Some(0xFF51));
        assert_eq!(key_to_keysym(Key::F1), Some(0xFFBE));
        assert_eq!(key_to_keysym(Key::F12), Some(0xFFC9));
        assert_eq!(key_to_keysym(Key::A), None);
    }

    #[test]
    fn printable_keys_map_to_lowercase_latin1() {
        assert_eq!(printable_key_keysym(Key::C), Some('c' as u32));
        assert_eq!(printable_key_keysym(Key::Num5), Some('5' as u32));
        assert_eq!(printable_key_keysym(Key::Minus), Some('-' as u32));
        assert_eq!(printable_key_keysym(Key::Space), Some(0x20));
        assert_eq!(printable_key_keysym(Key::Slash), Some('/' as u32));
        assert_eq!(printable_key_keysym(Key::ArrowUp), None);
        assert_eq!(printable_key_keysym(Key::Enter), None);
        assert_eq!(printable_key_keysym(Key::F5), None);
    }

    #[test]
    fn chars_map_to_keysyms() {
        assert_eq!(char_to_keysym('a'), 0x61);
        assert_eq!(char_to_keysym('A'), 0x41);
        assert_eq!(char_to_keysym('é'), 0xE9);
        assert_eq!(char_to_keysym('ж'), 0x0100_0436);
    }

    #[test]
    fn plan_upload_full_when_texture_missing_or_resized() {
        assert_eq!(plan_upload(None, 1280, 800, false), UploadPlan::Full);
        assert_eq!(
            plan_upload(Some((0, 0, 1, 1)), 1280, 800, false),
            UploadPlan::Full
        );
    }

    #[test]
    fn plan_upload_nothing_without_frame_or_dirty() {
        assert_eq!(plan_upload(None, 0, 0, false), UploadPlan::None);
        assert_eq!(plan_upload(None, 1280, 800, true), UploadPlan::None);
        assert_eq!(
            plan_upload(Some((10, 10, 0, 5)), 1280, 800, true),
            UploadPlan::None
        );
    }

    #[test]
    fn plan_upload_partial_for_small_dirty() {
        assert_eq!(
            plan_upload(Some((100, 50, 200, 100)), 1280, 800, true),
            UploadPlan::Partial((100, 50, 200, 100))
        );
    }

    #[test]
    fn plan_upload_full_above_half_screen() {
        assert_eq!(
            plan_upload(Some((0, 0, 1280, 401)), 1280, 800, true),
            UploadPlan::Full
        );
        assert_eq!(
            plan_upload(Some((0, 0, 1280, 400)), 1280, 800, true),
            UploadPlan::Partial((0, 0, 1280, 400))
        );
    }

    #[test]
    fn plan_upload_clips_dirty_to_framebuffer() {
        assert_eq!(
            plan_upload(Some((1200, 780, 200, 100)), 1280, 800, true),
            UploadPlan::Partial((1200, 780, 80, 20))
        );
        assert_eq!(
            plan_upload(Some((1280, 0, 10, 10)), 1280, 800, true),
            UploadPlan::None
        );
    }

    #[test]
    fn partial_upload_roundtrips_blitted_pixels() {
        let (fw, fh) = (16u32, 12u32);
        let mut src = vec![0u8; (fw * fh * 4) as usize];
        for (i, px) in src.chunks_mut(4).enumerate() {
            px.copy_from_slice(&[i as u8, (i * 3) as u8, (i * 7) as u8, 0]);
        }
        let mut fb = vec![0u8; src.len()];
        let mut dirty = None;
        for rect in [(1, 1, 2, 2), (5, 3, 3, 3)] {
            blit_rgba_region(
                &mut fb,
                &src,
                rect,
                fw,
                fw * 4,
            );
            dirty = Some(union_rect(dirty, rect));
        }
        let UploadPlan::Partial((x, y, w, h)) = plan_upload(dirty, fw, fh, true) else {
            panic!("expected partial");
        };
        assert_eq!((x, y, w, h), (1, 1, 7, 5));
        let region = extract_rgba_region(&fb, fw, x, y, w, h);
        let at = |rx: u32, ry: u32| &region[((ry * w + rx) * 4) as usize..][..3];
        let src_at = |sx: u32, sy: u32| &src[((sy * fw + sx) * 4) as usize..][..3];
        assert_eq!(at(0, 0), src_at(1, 1));
        assert_eq!(at(6, 4), src_at(7, 5));
    }

    #[test]
    fn union_rect_accumulates_a_bounding_box() {
        assert_eq!(union_rect(None, (10, 20, 30, 40)), (10, 20, 30, 40));
        assert_eq!(
            union_rect(Some((10, 20, 30, 40)), (50, 60, 5, 5)),
            (10, 20, 45, 45)
        );
        assert_eq!(
            union_rect(Some((50, 60, 5, 5)), (10, 20, 30, 40)),
            (10, 20, 45, 45)
        );

        assert_eq!(
            union_rect(Some((0, 0, 100, 100)), (50, 50, 10, 10)),
            (0, 0, 100, 100)
        );
    }

    #[test]
    fn blit_rgba_region_keeps_rgb_byte_order() {

        let mut src = vec![0u8; 2 * 2 * 4];

        src[0] = 10;
        src[1] = 20;
        src[2] = 30;
        src[3] = 0;
        let mut dst = vec![0u8; 2 * 2 * 4];
        blit_rgba_region(&mut dst, &src, (0, 0, 1, 1), 2, 2 * 4);
        assert_eq!(&dst[0..4], &[10, 20, 30, 255]);
    }
}

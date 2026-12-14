




















use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use egui::{FontFamily, FontId};
use egui_term::{CursorShape as TermCursorShape, CursorStyle};
use vault_core::{CursorShape, TerminalTabPreferences};


pub const DEPTH_NOTE: &str = "Applies on next connection";

pub const PANEL_TITLE: &str = "Terminal settings";


pub trait TerminalPrefsStore: Send + Sync {
    
    
    fn update_terminal(
        &self,
        profile: &str,
        edit: &mut dyn FnMut(&mut TerminalTabPreferences),
    ) -> Result<(u64, TerminalTabPreferences), String>;
}


pub struct CoreStore(pub std::sync::Weak<crate::core::Core>);

impl TerminalPrefsStore for CoreStore {
    fn update_terminal(
        &self,
        profile: &str,
        edit: &mut dyn FnMut(&mut TerminalTabPreferences),
    ) -> Result<(u64, TerminalTabPreferences), String> {
        let core = audit::observe(
            self.0.upgrade().ok_or("the application is closing"),
            "terminal",
            "update_terminal",
            file!(),
            line!(),
        )?;
        core.update_terminal_preferences(profile, edit)
    }
}


pub fn copy_panel_fields(from: &TerminalTabPreferences, to: &mut TerminalTabPreferences) {
    to.paste_confirm_multiline = from.paste_confirm_multiline;
    to.paste_strip_invisible = from.paste_strip_invisible;
    to.osc52_clipboard = from.osc52_clipboard;
    to.cursor = from.cursor;
    to.cursor_blink = from.cursor_blink;
    to.scrollback_lines = from.scrollback_lines;
    to.font_family = from.font_family.clone();
    to.font_size = from.font_size;
}


pub fn cursor_style(p: &TerminalTabPreferences) -> CursorStyle {
    let shape = match p.cursor {
        CursorShape::Block => TermCursorShape::Block,
        CursorShape::Beam => TermCursorShape::Beam,
        CursorShape::Underline => TermCursorShape::Underline,
    };
    CursorStyle {
        shape,
        blinking: p.cursor_blink,
    }
}




#[derive(Clone, Debug, PartialEq)]
pub struct SystemFont {
    
    pub families: Vec<String>,
    pub style: String,
    pub file: PathBuf,
}


#[derive(Clone, Debug, PartialEq)]
pub enum FontResolution {
    
    AppDefault,
    
    Installed { family: String, file: PathBuf },
    
    Fallback { family: String, reason: String },
}

impl FontResolution {
    
    pub fn note(&self) -> String {
        match self {
            Self::AppDefault => "Using the application's terminal font".into(),
            Self::Installed { family, .. } => format!("Using {family}"),
            Self::Fallback { family, reason } => {
                format!("'{family}' {reason}; using the application's terminal font")
            }
        }
    }
}


pub fn system_fonts() -> &'static [SystemFont] {
    static FONTS: OnceLock<Vec<SystemFont>> = OnceLock::new();
    FONTS.get_or_init(|| {
        let output = std::process::Command::new("fc-list")
            .args(["--format", "%{family}\t%{style}\t%{file}\n"])
            .output();
        match audit::observe(output, "terminal", "system_fonts", file!(), line!()) {
            Ok(o) if o.status.success() => parse_fc_list(&String::from_utf8_lossy(&o.stdout)),
            Ok(o) => {
                log::warn!(
                    "fc-list failed ({}); no system fonts for the terminal",
                    o.status
                );
                Vec::new()
            }
            Err(e) => {
                log::warn!("fc-list: {e}; no system fonts for the terminal");
                Vec::new()
            }
        }
    })
}


pub fn parse_fc_list(text: &str) -> Vec<SystemFont> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let (families, style, file) = (
                audit::observe(parts.next(), "terminal", "parse_fc_list", file!(), line!())?,
                audit::observe(parts.next(), "terminal", "parse_fc_list", file!(), line!())?,
                audit::observe(parts.next(), "terminal", "parse_fc_list", file!(), line!())?,
            );
            Some(SystemFont {
                families: families
                    .split(',')
                    .map(|f| f.trim().to_owned())
                    .filter(|f| !f.is_empty())
                    .collect(),
                style: style
                    .split(',')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                file: PathBuf::from(file.trim()),
            })
        })
        .collect()
}



pub fn resolve_font_family_in(family: Option<&str>, fonts: &[SystemFont]) -> FontResolution {
    let Some(family) = family.map(str::trim).filter(|f| !f.is_empty()) else {
        return FontResolution::AppDefault;
    };
    let loadable = |f: &SystemFont| {
        f.file
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ttf") || e.eq_ignore_ascii_case("otf"))
    };
    let named: Vec<&SystemFont> = fonts
        .iter()
        .filter(|f| f.families.iter().any(|n| n.eq_ignore_ascii_case(family)))
        .collect();
    if named.is_empty() {
        return FontResolution::Fallback {
            family: family.to_owned(),
            reason: "is not installed".into(),
        };
    }
    let regular = |f: &SystemFont| {
        ["regular", "book", "normal", "roman"].contains(&f.style.to_ascii_lowercase().as_str())
    };
    let chosen = named
        .iter()
        .find(|f| loadable(f) && regular(f))
        .or_else(|| named.iter().find(|f| loadable(f)));
    match chosen {
        Some(font) => FontResolution::Installed {
            family: font
                .families
                .iter()
                .find(|n| n.eq_ignore_ascii_case(family))
                .cloned()
                .unwrap_or_else(|| family.to_owned()),
            file: font.file.clone(),
        },
        None => FontResolution::Fallback {
            family: family.to_owned(),
            reason: "has no TrueType or OpenType file".into(),
        },
    }
}

pub fn resolve_font_family(family: Option<&str>) -> FontResolution {
    resolve_font_family_in(family, system_fonts())
}




pub fn looks_like_font(bytes: &[u8]) -> bool {
    let be16 = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    };
    let be32 = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    if !matches!(
        bytes.get(..4),
        Some([0, 1, 0, 0]) | Some(b"OTTO") | Some(b"true")
    ) {
        return false;
    }
    let Some(count) = be16(4) else { return false };
    let mut tags = Vec::with_capacity(count);
    for i in 0..count {
        let at = 12 + 16 * i;
        let (Some(tag), Some(offset), Some(len)) =
            (bytes.get(at..at + 4), be32(at + 8), be32(at + 12))
        else {
            return false;
        };
        if offset.checked_add(len).is_none_or(|end| end > bytes.len()) {
            return false;
        }
        tags.push(tag);
    }
    [b"cmap", b"head", b"hhea", b"hmtx", b"maxp"]
        .iter()
        .all(|t| tags.contains(&&t[..]))
}


fn family_key(family: &str) -> FontFamily {
    FontFamily::Name(format!("brossh-terminal:{family}").into())
}



#[derive(Clone, Debug)]
pub struct TerminalFontChoice {
    family: Option<String>,
    pub resolution: FontResolution,
}

impl Default for TerminalFontChoice {
    fn default() -> Self {
        Self {
            family: None,
            resolution: FontResolution::AppDefault,
        }
    }
}

impl TerminalFontChoice {
    
    
    pub fn font_id(
        &mut self,
        ctx: &egui::Context,
        family: Option<&str>,
        default: &FontId,
    ) -> FontId {
        self.font_id_with(ctx, family, default, resolve_font_family)
    }

    pub fn font_id_with(
        &mut self,
        ctx: &egui::Context,
        family: Option<&str>,
        default: &FontId,
        resolve: impl FnOnce(Option<&str>) -> FontResolution,
    ) -> FontId {
        if self.family.as_deref() != family {
            self.family = family.map(str::to_owned);
            self.resolution = resolve(family);
        }
        let FontResolution::Installed { family, file } = &self.resolution else {
            return default.clone();
        };
        let key = family_key(family);
        if ctx.fonts(|f| f.families().contains(&key)) {
            return FontId::new(default.size, key);
        }
        
        
        if let Err(reason) = audit::observe(
            install(ctx, &key, file),
            "terminal",
            "font_id_with",
            file!(),
            line!(),
        ) {
            log::warn!("terminal font {family}: {reason}");
            self.resolution = FontResolution::Fallback {
                family: family.clone(),
                reason,
            };
        }
        default.clone()
    }
}



fn install(ctx: &egui::Context, key: &FontFamily, file: &Path) -> Result<(), String> {
    let bytes = audit::observe(
        audit::observe(
            std::fs::read(file).map_err(|e| format!("could not be read ({e})")),
            "terminal",
            "install",
            file!(),
            line!(),
        ),
        "terminal",
        "install",
        file!(),
        line!(),
    )?;
    if !looks_like_font(&bytes) {
        return audit::observe(
            Err("is not a font egui can read".into()),
            "terminal",
            "install",
            file!(),
            line!(),
        );
    }
    let name = key.to_string();
    let mut fonts = ctx.fonts(|f| f.definitions().clone());
    fonts
        .font_data
        .insert(name.clone(), Arc::new(egui::FontData::from_owned(bytes)));
    let mut stack = vec![name];
    stack.extend(
        fonts
            .families
            .get(&FontFamily::Monospace)
            .cloned()
            .unwrap_or_default(),
    );
    fonts.families.insert(key.clone(), stack);
    ctx.set_fonts(fonts);
    Ok(())
}




#[derive(Default)]
pub struct PanelOutput {
    
    pub edited: Option<TerminalTabPreferences>,
}


pub struct SettingsPanel {
    pub open: bool,
    id: egui::Id,
    
    
    family_text: Option<String>,
    
    pub depth_note: Option<String>,
    pub size_note: Option<String>,
    pub error: Option<String>,
}

impl SettingsPanel {
    pub fn new(id: impl std::hash::Hash + std::fmt::Debug) -> Self {
        Self {
            open: false,
            id: egui::Id::unique(("terminal-settings", id)),
            family_text: None,
            depth_note: None,
            size_note: None,
            error: None,
        }
    }

    
    pub fn saved(&mut self, typed: &TerminalTabPreferences, stored: &TerminalTabPreferences) {
        let (lo, hi) = TerminalTabPreferences::SCROLLBACK_RANGE.into_inner();
        self.depth_note = (typed.scrollback_lines != stored.scrollback_lines).then(|| {
            format!(
                "{} is outside {lo}–{hi}; saved {}",
                typed.scrollback_lines, stored.scrollback_lines
            )
        });
        let (lo, hi) = TerminalTabPreferences::FONT_SIZE_RANGE.into_inner();
        match (typed.font_size, stored.font_size) {
            (Some(t), Some(s)) if t != s => {
                self.size_note = Some(format!("{t} is outside {lo}–{hi}; saved {s}"))
            }
            (Some(t), None) => {
                self.size_note = Some(format!("{t} is not a size; using the app default"))
            }
            _ => self.size_note = None,
        }
        self.error = None;
    }

    
    
    
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        prefs: &TerminalTabPreferences,
        open_depth: usize,
        font: &FontResolution,
        app_font_size: f32,
    ) -> PanelOutput {
        let mut out = PanelOutput::default();
        if !self.open {
            self.family_text = None;
            return out;
        }
        let mut open = true;
        let mut edit = prefs.clone();
        let mut changed = false;
        crate::dialogs::Dialog::new(PANEL_TITLE)
            .id(self.id)
            .open(&mut open)
            
            .resizable(false)
            .show(ctx, |ui| {
                crate::dialogs::form_width(ui);
                crate::dialogs::description(ui, "Changes are saved to this profile as you make them.");
                let t = crate::theme::Tokens::get(ui.ctx());
                egui::ScrollArea::vertical().id_salt(self.id.with("fields"))
                    .max_height((ui.available_height() - 92.0).max(100.0))
                    .show(ui, |ui| {
                crate::widgets::group_box(ui, "Display and history", t.card, |ui| {
                egui::Grid::new(self.id.with("grid")).num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label("Cursor shape");
                    ui.horizontal(|ui| {
                        for (shape, name) in
                            [(CursorShape::Block, "Block"), (CursorShape::Beam, "Beam"), (CursorShape::Underline, "Underline")]
                        {
                            changed |= ui.radio_value(&mut edit.cursor, shape, name).changed();
                        }
                    });
                    ui.end_row();

                    ui.label("");
                    changed |= ui.checkbox(&mut edit.cursor_blink, "Blink cursor").changed();
                    ui.end_row();

                    let (lo, hi) = TerminalTabPreferences::SCROLLBACK_RANGE.into_inner();
                    let l = ui.label("History depth");
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            
                            
                            changed |= ui
                                .add(egui::DragValue::new(&mut edit.scrollback_lines).speed(100.0).suffix(" lines"))
                                .labelled_by(l.id)
                                .changed();
                            ui.weak(format!("{lo}–{hi}"));
                        });
                        let note = if prefs.scrollback_lines == open_depth {
                            DEPTH_NOTE.to_owned()
                        } else {
                            format!("{DEPTH_NOTE}; this window keeps {open_depth} lines")
                        };
                        ui.weak(note);
                        if let Some(n) = &self.depth_note {
                            ui.colored_label(ui.visuals().warn_fg_color, n);
                        }
                    });
                    ui.end_row();

                    let l = ui.label("Font family");
                    ui.vertical(|ui| {
                        let text = self.family_text.get_or_insert_with(|| prefs.font_family.clone().unwrap_or_default());
                        let r = ui
                            .add(egui::TextEdit::singleline(text).hint_text("application default").char_limit(256).desired_width(220.0))
                            .labelled_by(l.id);
                        if r.changed() {
                            let trimmed = text.trim();
                            edit.font_family = (!trimmed.is_empty()).then(|| trimmed.to_owned());
                            changed = true;
                        }
                        if !r.has_focus() && !r.changed() {
                            self.family_text = None;
                        }
                        let color = match font {
                            FontResolution::Fallback { .. } => ui.visuals().warn_fg_color,
                            _ => ui.visuals().weak_text_color(),
                        };
                        ui.colored_label(color, font.note());
                    });
                    ui.end_row();

                    let (lo, hi) = TerminalTabPreferences::FONT_SIZE_RANGE.into_inner();
                    let l = ui.label("Font size");
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            let mut size = edit.font_size.unwrap_or(app_font_size);
                            if ui
                                .add(egui::DragValue::new(&mut size).speed(0.5).max_decimals(1).suffix(" pt"))
                                .labelled_by(l.id)
                                .changed()
                            {
                                edit.font_size = Some(size);
                                changed = true;
                            }
                            ui.weak(format!("{lo}–{hi}"));
                            if edit.font_size.is_some() {
                                if ui.add(crate::buttons::Button::new(crate::icons::UNDO, "Use app default")).clicked() {
                                    edit.font_size = None;
                                    changed = true;
                                }
                            } else {
                                ui.weak("app default");
                            }
                        });
                        if let Some(n) = &self.size_note {
                            ui.colored_label(ui.visuals().warn_fg_color, n);
                        }
                    });
                    ui.end_row();
                });
                });
                ui.add_space(8.0);
                crate::widgets::group_box(ui, "Clipboard", t.card, |ui| {
                changed |= ui.checkbox(&mut edit.paste_confirm_multiline, "Confirm multiline paste").changed();
                changed |= ui.checkbox(&mut edit.paste_strip_invisible, "Strip hidden paste characters automatically").changed();
                changed |= ui.checkbox(&mut edit.osc52_clipboard, "Allow remote OSC 52 clipboard writes").changed();
                });
                ui.add_space(8.0);
                crate::widgets::group_box(ui, "Shell integration", t.card, |ui| {
                ui.weak(
                    "Source this in the remote ~/.bashrc or ~/.zshrc to jump between prompts \
                     (Ctrl+Shift+Up/Down), see exit status in the margin and copy a command's output.",
                );
                if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy snippet")).on_hover_text("Copy the bash and zsh snippets (OSC 133 markers) to the clipboard")
                    .clicked()
                {
                    ui.ctx().copy_text(crate::shell_integration::snippet_text());
                }
                });
                });
                if let Some(e) = &self.error {
                    ui.colored_label(ui.visuals().error_fg_color, format!("Not saved: {e}"));
                }
                crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
            });
        self.open = open;
        if changed {
            out.edited = Some(edit);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_font_family_falls_back_to_default() {
        let ctx = egui::Context::default();
        let default = FontId::monospace(14.0);
        let mut choice = TerminalFontChoice::default();
        let mut output = ctx.run_ui(Default::default(), |ui| {
            let ctx = ui.ctx();
            let font = choice.font_id(ctx, Some("brossh-no-such-family-9137"), &default);
            assert_eq!(font, default);
            assert!(matches!(choice.resolution, FontResolution::Fallback { .. }));
            ctx.fonts_mut(|fonts| {
                assert!(fonts.definitions().families.contains_key(&font.family));
                assert!(!fonts
                    .layout_no_wrap("fallback text".into(), font, egui::Color32::WHITE)
                    .is_empty());
            });
        });
        output.textures_delta.clear();
    }

    fn fonts() -> Vec<SystemFont> {
        parse_fc_list(
            "DejaVu Sans Mono\tBold\t/f/DejaVuSansMono-Bold.ttf\n\
             DejaVu Sans Mono\tBook\t/f/DejaVuSansMono.ttf\n\
             Fixed\tRegular\t/f/fixed.pcf.gz\n\
             Noto Sans CJK JP,Noto Sans CJK\tRegular,Standard\t/f/cjk.otf\n",
        )
    }

    #[test]
    fn families_resolve_case_insensitively_to_the_regular_face() {
        let fonts = fonts();
        assert_eq!(
            resolve_font_family_in(None, &fonts),
            FontResolution::AppDefault
        );
        assert_eq!(
            resolve_font_family_in(Some("  "), &fonts),
            FontResolution::AppDefault
        );
        assert_eq!(
            resolve_font_family_in(Some("dejavu sans mono"), &fonts),
            FontResolution::Installed {
                family: "DejaVu Sans Mono".into(),
                file: "/f/DejaVuSansMono.ttf".into()
            }
        );
        assert!(matches!(
            resolve_font_family_in(Some("Noto Sans CJK"), &fonts),
            FontResolution::Installed { .. }
        ));
        assert!(matches!(
            resolve_font_family_in(Some("Fixed"), &fonts),
            FontResolution::Fallback { reason, .. } if reason.contains("TrueType")
        ));
    }

    #[test]
    fn only_complete_font_files_pass_the_check() {
        assert!(!looks_like_font(b""));
        assert!(!looks_like_font(b"not a font at all, just text"));
        assert!(
            !looks_like_font(&[0, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0]),
            "nine tables, none present"
        );
        let real = std::fs::read("../../third_party/font-awesome/webfonts/fa-solid-900.ttf")
            .expect("bundled font");
        assert!(looks_like_font(&real));
        assert!(
            !looks_like_font(&real[..real.len() / 2]),
            "a truncated file"
        );
    }
}

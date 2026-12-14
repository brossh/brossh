//! Shared action buttons. Native egui handles input; icons are presentation only.
use egui::{Color32, InnerResponse, Response, Ui, Vec2, Widget, WidgetInfo, WidgetText};

pub const HEIGHT: f32 = 24.0;
pub const ICON_WIDTH: f32 = 26.0;

pub struct Button {
    icon: String,
    label: String,
    text: WidgetText,
    icon_only: bool,
    inline: bool,
    selected: Option<bool>,
    icon_color: Option<Color32>,
    hint: Option<String>,
    fill: Option<Color32>,
    min_size: Vec2,
    shortcut: Option<String>,
}

impl Button {
    pub fn new(icon: &str, label: impl Into<WidgetText>) -> Self {
        let text = label.into();
        let label = text.text().to_owned();
        Self {
            icon: icon.into(),
            label,
            text,
            icon_only: false,
            inline: false,
            selected: None,
            icon_color: None,
            hint: None,
            fill: None,
            min_size: egui::vec2(0.0, HEIGHT),
            shortcut: None,
        }
    }

    pub fn icon(icon: &str, label: impl Into<WidgetText>) -> Self {
        let mut button = Self::new(icon, label);
        button.min_size = egui::vec2(ICON_WIDTH, HEIGHT);
        button.icon_only = true;
        button
    }

    /// Small borderless action embedded in a data row, without changing row density.
    pub fn cell(icon: &str, label: impl Into<WidgetText>) -> Self {
        let mut button = Self::icon(icon, label);
        button.inline = true;
        button.min_size = egui::vec2(16.0, 16.0);
        button
    }

    fn spacing(&self, ui: &mut Ui) {
        ui.spacing_mut().button_padding = egui::vec2(
            if self.inline {
                1.0
            } else if self.icon_only {
                4.0
            } else {
                8.0
            },
            if self.inline { 1.0 } else { 4.0 },
        );
        if self.inline {
            ui.spacing_mut().interact_size = egui::vec2(16.0, 16.0);
        }
    }

    pub fn selectable(selected: bool, icon: &str, label: impl Into<WidgetText>) -> Self {
        Self::new(icon, label).selected(selected)
    }

    pub fn fill(mut self, color: Color32) -> Self {
        self.fill = Some(color);
        self
    }
    pub fn min_size(mut self, size: Vec2) -> Self {
        self.min_size = size.max(egui::vec2(0.0, HEIGHT));
        self
    }
    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = Some(selected);
        self
    }
    pub fn shortcut_text(mut self, text: impl Into<String>) -> Self {
        self.shortcut = Some(text.into());
        self
    }
    pub fn icon_color(mut self, color: Color32) -> Self {
        self.icon_color = Some(color);
        self
    }
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    fn native(&self, ui: &Ui) -> egui::Button<'static> {
        let mut atoms = egui::Atoms::default();
        let installed = ui.ctx().fonts(|fonts| {
            fonts
                .definitions()
                .families
                .contains_key(&egui::FontFamily::Name(crate::icons::FAMILY.into()))
        });
        if installed {
            let mut glyph = egui::RichText::new(&self.icon)
                .family(egui::FontFamily::Name(crate::icons::FAMILY.into()))
                .size(ui.text_style_height(&egui::TextStyle::Button));
            if let Some(color) = self.icon_color {
                glyph = glyph.color(color);
            }
            atoms.push_right(glyph);
        }
        // Keep the icon and caption together; left_text inserts an expanding gap.
        // Isolated UI contexts without the app fonts retain a usable text label.
        if !self.icon_only || !installed {
            atoms.push_right(self.text.clone());
        }
        let mut inner = egui::Button::new(atoms)
            .min_size(self.min_size)
            .gap(if self.icon_only { 0.0 } else { 6.0 });
        if self.inline {
            inner = inner.frame(false);
        }
        if let Some(fill) = self.fill {
            inner = inner.fill(fill);
        }
        if let Some(selected) = self.selected {
            inner = inner.selected(selected);
        }
        if let Some(shortcut) = &self.shortcut {
            inner = inner.shortcut_text(shortcut.clone());
        }
        inner
    }

    fn describe(&self, ui: &Ui, response: Response) -> Response {
        response.widget_info(|| match self.selected {
            Some(selected) => {
                WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, &self.label)
            }
            None => WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), &self.label),
        });
        if let Some(hint) = self.hint.as_ref().or(self.icon_only.then_some(&self.label)) {
            response.on_hover_text(hint).on_disabled_hover_text(hint)
        } else {
            response
        }
    }

    pub fn menu<R>(
        self,
        ui: &mut Ui,
        content: impl FnOnce(&mut Ui) -> R,
    ) -> InnerResponse<Option<R>> {
        let padding = ui.spacing().button_padding;
        let interact = ui.spacing().interact_size;
        self.spacing(ui);
        let button = self.native(ui);
        let (response, inner) = if egui::containers::menu::is_in_menu(ui) {
            egui::containers::menu::SubMenuButton::from_button(
                button.right_text(egui::containers::menu::SubMenuButton::arrow_atom(None)),
            )
            .ui(ui, content)
        } else {
            egui::containers::menu::MenuButton::from_button(button).ui(ui, content)
        };
        ui.spacing_mut().button_padding = padding;
        ui.spacing_mut().interact_size = interact;
        InnerResponse::new(inner.map(|r| r.inner), self.describe(ui, response))
    }
}

impl Widget for Button {
    fn ui(self, ui: &mut Ui) -> Response {
        // Keep the native allocation in the parent layout so wrapped toolbars
        // measure the whole button before deciding where to place it.
        let padding = ui.spacing().button_padding;
        let interact = ui.spacing().interact_size;
        self.spacing(ui);
        let response = ui.add(self.native(ui));
        ui.spacing_mut().button_padding = padding;
        ui.spacing_mut().interact_size = interact;
        self.describe(ui, response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn icon_button_keeps_its_label_keyboard_activation_and_compact_size() {
        let mut h = Harness::builder()
            .with_context_setup(crate::theme::install_fonts)
            .build_ui_state(
                |ui, count: &mut usize| {
                    if ui
                        .add(Button::icon(crate::icons::ROTATE, "Refresh"))
                        .clicked()
                    {
                        *count += 1;
                    }
                },
                0,
            );
        h.run_steps(2);
        let button = h.get_by_role_and_label(egui::accesskit::Role::Button, "Refresh");
        assert!(button.rect().width() <= 30.0 && button.rect().height() >= HEIGHT);
        button.focus();
        h.key_press(egui::Key::Space);
        h.run();
        assert_eq!(*h.state(), 1);
    }

    #[test]
    fn disabled_selected_actions_keep_their_semantics() {
        let mut h = Harness::new_ui(|ui| {
            ui.add_enabled(
                false,
                Button::new(crate::icons::GEAR, "Settings").selected(true),
            );
        });
        h.run();
        let button = h.get_by_role_and_label(egui::accesskit::Role::Button, "Settings");
        assert!(button.accesskit_node().is_disabled());
        assert_eq!(
            button.accesskit_node().toggled(),
            Some(egui::accesskit::Toggled::True)
        );
    }
}

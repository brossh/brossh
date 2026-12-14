use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::Point as TerminalGridPoint;
use alacritty_terminal::term::cell;
use alacritty_terminal::term::TermMode;
use alacritty_terminal::vte::ansi::{
    Color, CursorShape, CursorStyle, NamedColor,
};
use egui::epaint::{RectShape, StrokeKind};
use egui::Modifiers;
use egui::MouseWheelUnit;
use egui::Shape;
use egui::Widget;
use egui::{Align2, Color32, Painter, Pos2, Rect, Response, Stroke, Vec2};
use egui::{CornerRadius, Key};
use egui::{Id, PointerButton};

use crate::backend::BackendCommand;
use crate::backend::TerminalBackend;
use crate::backend::{LinkAction, MouseButton, SelectionType};
use crate::bindings::Binding;
use crate::bindings::{BindingAction, BindingsLayout, InputKind};
use crate::font::TerminalFont;
use crate::theme::TerminalTheme;
use crate::types::Size;

const EGUI_TERM_WIDGET_ID_PREFIX: &str = "egui_term::instance::";


pub const CURSOR_BLINK_PERIOD: f64 = 1.0;



pub fn cursor_visible(style: CursorStyle, time: f64) -> bool {
    !style.blinking
        || time.rem_euclid(CURSOR_BLINK_PERIOD) < CURSOR_BLINK_PERIOD / 2.0
}





pub fn cursor_shape(
    style: CursorStyle,
    cell: Rect,
    color: Color32,
) -> Option<Shape> {
    let thickness = |extent: f32| (extent * 0.12).max(1.0);
    let rect = match style.shape {
        CursorShape::Block => cell,
        CursorShape::Beam => Rect::from_min_size(
            cell.min,
            Vec2::new(thickness(cell.width()), cell.height()),
        ),
        CursorShape::Underline => {
            let h = thickness(cell.height());
            Rect::from_min_max(Pos2::new(cell.min.x, cell.max.y - h), cell.max)
        },
        CursorShape::HollowBlock => {
            return Some(Shape::Rect(RectShape::stroke(
                cell.shrink(0.5),
                CornerRadius::ZERO,
                Stroke::new(1.0, color),
                StrokeKind::Inside,
            )))
        },
        CursorShape::Hidden => return None,
    };
    Some(Shape::Rect(RectShape::filled(
        rect,
        CornerRadius::default(),
        color,
    )))
}

#[derive(Debug, Clone)]
enum InputAction {
    BackendCall(BackendCommand),
    WriteToClipboard(String),
    Ignore,
}

#[derive(Clone, Default)]
pub struct TerminalViewState {
    is_dragged: bool,
    scroll_pixels: f32,
    current_mouse_position_on_grid: TerminalGridPoint,
}

pub struct TerminalView<'a> {
    widget_id: Id,
    has_focus: bool,




    remote_input: bool,
    ghost_text: Option<(u64, String)>,
    command_colors: Option<(u64, String, Vec<Color32>)>,
    ghost_allowed: Option<&'a dyn Fn() -> bool>,
    size: Vec2,
    backend: &'a mut TerminalBackend,
    font: TerminalFont,
    theme: TerminalTheme,
    bindings_layout: BindingsLayout,
}

impl Widget for TerminalView<'_> {
    fn ui(self, ui: &mut egui::Ui) -> Response {
        let (layout, painter) =
            ui.allocate_painter(self.size, egui::Sense::click());

        let widget_id = self.widget_id;
        let mut state = ui.memory(|m| {
            m.data
                .get_temp::<TerminalViewState>(widget_id)
                .unwrap_or_default()
        });

        self.focus(&layout)
            .resize(&layout)
            .process_input(&layout, &mut state)
            .show(&mut state, &layout, &painter);

        ui.memory_mut(|m| m.data.insert_temp(widget_id, state));
        layout
    }
}

impl<'a> TerminalView<'a> {
    pub fn new(ui: &mut egui::Ui, backend: &'a mut TerminalBackend) -> Self {
        let widget_id = ui.make_persistent_id(format!(
            "{}{}",
            EGUI_TERM_WIDGET_ID_PREFIX,
            backend.id()
        ));

        Self {
            widget_id,
            has_focus: false,
            remote_input: true,
            ghost_text: None,
            command_colors: None,
            ghost_allowed: None,
            size: ui.available_size(),
            backend,
            font: TerminalFont::default(),
            theme: TerminalTheme::default(),
            bindings_layout: BindingsLayout::new(),
        }
    }

    #[inline]
    pub fn set_theme(mut self, theme: TerminalTheme) -> Self {
        self.theme = theme;
        self
    }

    #[inline]
    pub fn set_font(mut self, font: TerminalFont) -> Self {
        self.font = font;
        self
    }

    #[inline]
    pub fn set_focus(mut self, has_focus: bool) -> Self {
        self.has_focus = has_focus;
        self
    }





    #[inline]
    pub fn set_remote_input(mut self, remote_input: bool) -> Self {
        self.remote_input = remote_input;
        self
    }


    pub fn set_ghost_permission(
        mut self,
        allowed: &'a dyn Fn() -> bool,
    ) -> Self {
        self.ghost_allowed = Some(allowed);
        self
    }


    pub fn set_ghost_text(mut self, ghost: Option<(u64, String)>) -> Self {
        self.ghost_text = ghost;
        self
    }


    pub fn set_command_colors(
        mut self,
        colors: Option<(u64, String, Vec<Color32>)>,
    ) -> Self {
        self.command_colors = colors;
        self
    }

    #[inline]
    pub fn set_size(mut self, size: Vec2) -> Self {
        self.size = size;
        self
    }

    #[inline]
    pub fn add_bindings(
        mut self,
        bindings: Vec<(Binding<InputKind>, BindingAction)>,
    ) -> Self {
        self.bindings_layout.add_bindings(bindings);
        self
    }

    fn focus(self, layout: &Response) -> Self {
        if self.has_focus && self.remote_input {
            layout.request_focus();
            // Terminal applications own navigation keys while this view is focused.
            layout.ctx.memory_mut(|memory| {
                memory.set_focus_lock_filter(
                    layout.id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
        } else {
            layout.surrender_focus();
        }

        self
    }

    fn resize(self, layout: &Response) -> Self {
        self.backend.process_command(BackendCommand::Resize(
            Size::from(layout.rect.size()),
            self.font.font_measure(&layout.ctx),
        ));

        self
    }

    fn process_input(
        self,
        layout: &Response,
        state: &mut TerminalViewState,
    ) -> Self {
        if self.remote_input && !layout.has_focus() {
            return self;
        }
        let pointer_here = layout.contains_pointer();
        let remote_input = self.remote_input;

        let modifiers = layout.ctx.input(|i| i.modifiers);
        let events = layout.ctx.input(|i| i.events.clone());
        for event in events {
            let mut input_actions = vec![];

            match event {
                egui::Event::Text(_)
                | egui::Event::Key { .. }
                | egui::Event::Copy
                | egui::Event::Paste(_)
                    if remote_input =>
                {
                    input_actions.push(process_keyboard_event(
                        event,
                        self.backend,
                        &self.bindings_layout,
                        modifiers,
                    ))
                },
                egui::Event::MouseWheel { unit, delta, .. }
                    if pointer_here && (remote_input
                        || !self
                            .backend
                            .last_content()
                            .terminal_mode
                            .contains(
                                TermMode::ALTERNATE_SCROLL
                                    | TermMode::ALT_SCREEN,
                            )) =>
                {


                    input_actions.push(process_mouse_wheel(
                        state,
                        self.font.font_type().size,
                        unit,
                        delta,
                    ))
                },
                egui::Event::PointerButton {
                    button,
                    pressed,
                    modifiers,
                    pos,
                    ..
                } if pointer_here => input_actions.push(process_button_click(
                    state,
                    layout,
                    self.backend,
                    &self.bindings_layout,
                    button,
                    pos,
                    &modifiers,
                    pressed,
                    remote_input,
                )),
                egui::Event::PointerMoved(pos) if pointer_here => {
                    input_actions = process_mouse_move(
                        state,
                        layout,
                        self.backend,
                        pos,
                        &modifiers,
                        remote_input,
                    )
                },
                _ => {},
            };

            for action in input_actions {
                match action {
                    InputAction::BackendCall(cmd) => {
                        self.backend.process_command(cmd);
                    },
                    InputAction::WriteToClipboard(data) => {
                        layout.ctx.copy_text(data);
                    },
                    InputAction::Ignore => {},
                }
            }
        }

        self
    }

    fn show(
        self,
        state: &mut TerminalViewState,
        layout: &Response,
        painter: &Painter,
    ) {
        let generation = self.backend.current_generation();
        let content = self.backend.sync();
        let command_colors: std::collections::HashMap<_, _> = self
            .command_colors
            .as_ref()
            .filter(|(expected, _, _)| {
                self.remote_input
                    && layout.has_focus()
                    && !content.terminal_mode.contains(TermMode::ALT_SCREEN)
                    && content.selectable_range.is_none()
                    && *expected == generation
                    && self.ghost_allowed.is_none_or(|allowed| allowed())
            })
            .and_then(|(_, text, colors)| {
                echoed_input(&content.grid, text).map(|points| {
                    points
                        .into_iter()
                        .map(|p| (p.line.0, p.column.0))
                        .zip(colors.iter().copied())
                        .collect()
                })
            })
            .unwrap_or_default();
        let layout_min = layout.rect.min;
        let layout_max = layout.rect.max;
        let cell_height = content.terminal_size.cell_height as f32;
        let cell_width = content.terminal_size.cell_width as f32;



        let default_bg =
            self.theme.get_color(Color::Named(NamedColor::Background));
        let global_bg = self.theme.background();


        let cursor_style = content.cursor_style;
        let time = layout.ctx.input(|i| i.time);
        let cursor_on = cursor_visible(cursor_style, time);
        if cursor_style.blinking {
            let half = CURSOR_BLINK_PERIOD / 2.0;
            let wait = half - time.rem_euclid(half);
            layout.ctx.request_repaint_after(
                std::time::Duration::from_secs_f64(wait),
            );
        }

        let mut shapes = vec![Shape::Rect(RectShape::filled(
            Rect::from_min_max(layout_min, layout_max),
            CornerRadius::ZERO,
            global_bg,
        ))];

        for indexed in content.grid.display_iter() {
            let flags = indexed.cell.flags;
            let is_wide_char_spacer =
                flags.contains(cell::Flags::WIDE_CHAR_SPACER);
            if is_wide_char_spacer {
                continue;
            }

            let is_app_cursor_mode =
                content.terminal_mode.contains(TermMode::APP_CURSOR);
            let is_wide_char = flags.contains(cell::Flags::WIDE_CHAR);
            let is_inverse = flags.contains(cell::Flags::INVERSE);
            let is_dim =
                flags.intersects(cell::Flags::DIM | cell::Flags::DIM_BOLD);
            let is_selected = content
                .selectable_range
                .is_some_and(|r| r.contains(indexed.point));



            let is_search_current = content
                .search_current
                .is_some_and(|hit| is_search_hit(hit, indexed.point));
            let is_hovered_hyperling =
                content.hovered_hyperlink.as_ref().is_some_and(|r| {
                    r.contains(&indexed.point)
                        && r.contains(&state.current_mouse_position_on_grid)
                });

            let x = layout_min.x + (cell_width * indexed.point.column.0 as f32);
            let line_num =
                indexed.point.line.0 + content.grid.display_offset() as i32;
            let y = layout_min.y + (cell_height * line_num as f32);

            let mut fg = command_colors
                .get(&(indexed.point.line.0, indexed.point.column.0))
                .copied()
                .unwrap_or_else(|| self.theme.get_color(indexed.fg));
            let mut bg = self.theme.get_color(indexed.bg);
            if bg == default_bg {


                bg = global_bg;
            }
            let cell_width = if is_wide_char {
                cell_width * 2.0
            } else {
                cell_width
            };

            if is_dim {
                fg = fg.linear_multiply(0.7);
            }

            if is_inverse || is_selected || is_search_current {
                std::mem::swap(&mut fg, &mut bg);
            }

            if global_bg != bg {
                shapes.push(Shape::Rect(RectShape::filled(
                    Rect::from_min_size(
                        Pos2::new(x, y),

                        Vec2::new(cell_width + 1., cell_height + 1.),
                    ),
                    CornerRadius::ZERO,
                    bg,
                )));
            }


            if is_hovered_hyperling {
                let underline_height = y + cell_height;
                shapes.push(Shape::LineSegment {
                    points: [
                        Pos2::new(x, underline_height),
                        Pos2::new(x + cell_width, underline_height),
                    ],
                    stroke: Stroke::new(cell_height * 0.15, fg),
                });
            }


            let is_cursor_cell =
                cursor_on && content.grid.cursor.point == indexed.point;
            if is_cursor_cell {
                let cursor_color = self.theme.get_color(content.cursor.fg);
                shapes.extend(cursor_shape(
                    cursor_style,
                    Rect::from_min_size(
                        Pos2::new(x, y),
                        Vec2::new(cell_width, cell_height),
                    ),
                    cursor_color,
                ));
            }


            if indexed.c != ' ' && indexed.c != '\t' {
                if is_cursor_cell
                    && cursor_style.shape == CursorShape::Block
                    && is_app_cursor_mode
                {
                    std::mem::swap(&mut fg, &mut bg);
                }

                shapes.push(painter.fonts_mut(|c| {
                    Shape::text(
                        c,
                        Pos2 {
                            x: x + (cell_width / 2.0),
                            y,
                        },
                        Align2::CENTER_TOP,
                        indexed.c,
                        self.font.font_type(),
                        fg,
                    )
                }));
            }
        }



        let top = -(content.grid.display_offset() as i32);
        let bottom = top + content.grid.screen_lines() as i32 - 1;
        let last_column = content.grid.columns().saturating_sub(1);
        let outline = Stroke::new(2.0, self.theme.search_outline());
        for &(start, end) in content
            .search_highlights
            .iter()
            .chain(content.search_current.iter())
            .filter(|_| content.grid.columns() > 0)
        {
            if end.line.0 < top || start.line.0 > bottom {
                continue;
            }
            for line in start.line.0.max(top)..=end.line.0.min(bottom) {
                let first = if line == start.line.0 {
                    start.column.0
                } else {
                    0
                };
                let last = if line == end.line.0 {
                    end.column.0.min(last_column)
                } else {
                    last_column
                };
                let y = layout_min.y + cell_height * (line - top) as f32;
                let rect = Rect::from_min_max(
                    Pos2::new(layout_min.x + cell_width * first as f32, y),
                    Pos2::new(
                        layout_min.x + cell_width * (last + 1) as f32,
                        y + cell_height,
                    ),
                );
                shapes.push(Shape::Rect(RectShape::stroke(
                    rect,
                    CornerRadius::ZERO,
                    outline,
                    StrokeKind::Inside,
                )));
            }
        }

        painter.extend(shapes);
        if self.remote_input
            && layout.has_focus()
            && content.grid.display_offset() == 0
            && !content.terminal_mode.contains(TermMode::ALT_SCREEN)
        {
            if let Some((expected, text)) = &self.ghost_text {
                if *expected == generation
                    && self.ghost_allowed.is_none_or(|allowed| allowed())
                {
                    let point = content.grid.cursor.point;
                    let at = Pos2::new(
                        layout_min.x + point.column.0 as f32 * cell_width,
                        layout_min.y + point.line.0 as f32 * cell_height,
                    );
                    let clip = Rect::from_min_max(
                        at,
                        Pos2::new(
                            layout_max.x,
                            (at.y + cell_height).min(layout_max.y),
                        ),
                    );
                    painter.with_clip_rect(clip).text(
                        at,
                        Align2::LEFT_TOP,
                        text,
                        self.font.font_type(),
                        Color32::from_gray(130),
                    );
                }
            }
        }
    }
}




pub fn echoed_input(
    grid: &alacritty_terminal::grid::Grid<cell::Cell>,
    text: &str,
) -> Option<Vec<TerminalGridPoint>> {
    use alacritty_terminal::index::{Column, Line};
    if text.is_empty() || text.len() > 4096 || grid.display_offset() != 0 {
        return None;
    }
    let mut point = grid.cursor.point;
    if grid.cursor.input_needs_wrap {
        point.column.0 += 1;
    }
    let mut points = Vec::new();
    for c in text.chars().rev() {
        loop {
            if point.column.0 == 0 {
                if point.line.0 <= grid.topmost_line().0 {
                    return None;
                }
                point.line = Line(point.line.0 - 1);
                point.column = Column(grid.columns());
                if !grid[point.line][Column(grid.columns() - 1)]
                    .flags
                    .contains(cell::Flags::WRAPLINE)
                {
                    return None;
                }
            }
            point.column.0 -= 1;
            let cell = &grid[point];
            if cell.flags.intersects(
                cell::Flags::WIDE_CHAR_SPACER
                    | cell::Flags::LEADING_WIDE_CHAR_SPACER,
            ) {
                continue;
            }
            if cell.c != c || cell.zerowidth().is_some_and(|z| !z.is_empty()) {
                return None;
            }
            break;
        }
        points.push(point);
    }
    points.reverse();
    Some(points)
}




fn is_search_hit(
    (start, end): (TerminalGridPoint, TerminalGridPoint),
    point: TerminalGridPoint,
) -> bool {
    start <= point && point <= end
}

fn process_keyboard_event(
    event: egui::Event,
    backend: &TerminalBackend,
    bindings_layout: &BindingsLayout,
    modifiers: Modifiers,
) -> InputAction {
    match event {
        egui::Event::Text(text) => {
            process_text_event(&text, modifiers, backend, bindings_layout)
        },
        egui::Event::Paste(text) => InputAction::BackendCall(
            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
            if modifiers.contains(Modifiers::COMMAND | Modifiers::SHIFT) {
                BackendCommand::Write(backend.paste_bytes(&text))
            } else {

                BackendCommand::Write([0x16].to_vec())
            },
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                BackendCommand::Write(backend.paste_bytes(&text))
            },
        ),
        egui::Event::Copy => {
            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
            if modifiers.contains(Modifiers::COMMAND | Modifiers::SHIFT) {
                let content = backend.selectable_content();
                InputAction::WriteToClipboard(content)
            } else {

                InputAction::BackendCall(BackendCommand::Write([0x3].to_vec()))
            }
            #[cfg(any(target_os = "ios", target_os = "macos"))]
            {
                let content = backend.selectable_content();
                InputAction::WriteToClipboard(content)
            }
        },
        egui::Event::Key {
            key,
            pressed,
            modifiers,
            ..
        } => process_keyboard_key(
            backend,
            bindings_layout,
            key,
            modifiers,
            pressed,
        ),
        _ => InputAction::Ignore,
    }
}

fn process_text_event(
    text: &str,
    modifiers: Modifiers,
    backend: &TerminalBackend,
    bindings_layout: &BindingsLayout,
) -> InputAction {
    if let Some(key) = Key::from_name(text) {
        if bindings_layout.get_action(
            InputKind::KeyCode(key),
            modifiers,
            backend.last_content().terminal_mode,
        ) == BindingAction::Ignore
        {
            InputAction::BackendCall(BackendCommand::Write(
                text.as_bytes().to_vec(),
            ))
        } else {
            InputAction::Ignore
        }
    } else {
        InputAction::BackendCall(BackendCommand::Write(
            text.as_bytes().to_vec(),
        ))
    }
}

fn process_keyboard_key(
    backend: &TerminalBackend,
    bindings_layout: &BindingsLayout,
    key: Key,
    modifiers: Modifiers,
    pressed: bool,
) -> InputAction {
    if !pressed {
        return InputAction::Ignore;
    }

    let terminal_mode = backend.last_content().terminal_mode;
    let binding_action = bindings_layout.get_action(
        InputKind::KeyCode(key),
        modifiers,
        terminal_mode,
    );

    match binding_action {
        BindingAction::Char(c) => {
            let mut buf = [0, 0, 0, 0];
            let str = c.encode_utf8(&mut buf);
            InputAction::BackendCall(BackendCommand::Write(
                str.as_bytes().to_vec(),
            ))
        },
        BindingAction::Esc(seq) => InputAction::BackendCall(
            BackendCommand::Write(seq.as_bytes().to_vec()),
        ),
        _ => InputAction::Ignore,
    }
}

fn process_mouse_wheel(
    state: &mut TerminalViewState,
    font_size: f32,
    unit: MouseWheelUnit,
    delta: Vec2,
) -> InputAction {
    match unit {
        MouseWheelUnit::Line => {
            let lines = delta.y.signum() * delta.y.abs().ceil();
            InputAction::BackendCall(BackendCommand::Scroll(lines as i32))
        },
        MouseWheelUnit::Point => {
            state.scroll_pixels -= delta.y;
            let lines = (state.scroll_pixels / font_size).trunc();
            state.scroll_pixels %= font_size;
            if lines != 0.0 {
                InputAction::BackendCall(BackendCommand::Scroll(-lines as i32))
            } else {
                InputAction::Ignore
            }
        },
        MouseWheelUnit::Page => InputAction::Ignore,
    }
}

fn process_button_click(
    state: &mut TerminalViewState,
    layout: &Response,
    backend: &TerminalBackend,
    bindings_layout: &BindingsLayout,
    button: PointerButton,
    position: Pos2,
    modifiers: &Modifiers,
    pressed: bool,
    remote_input: bool,
) -> InputAction {
    match button {
        PointerButton::Primary => process_left_button(
            state,
            layout,
            backend,
            bindings_layout,
            position,
            modifiers,
            pressed,
            remote_input,
        ),
        _ => InputAction::Ignore,
    }
}

fn process_left_button(
    state: &mut TerminalViewState,
    layout: &Response,
    backend: &TerminalBackend,
    bindings_layout: &BindingsLayout,
    position: Pos2,
    modifiers: &Modifiers,
    pressed: bool,
    remote_input: bool,
) -> InputAction {
    let terminal_mode = backend.last_content().terminal_mode;

    if remote_input && terminal_mode.intersects(TermMode::MOUSE_MODE) {
        InputAction::BackendCall(BackendCommand::MouseReport(
            MouseButton::LeftButton,
            *modifiers,
            state.current_mouse_position_on_grid,
            pressed,
        ))
    } else if pressed {
        process_left_button_pressed(state, layout, position)
    } else {
        process_left_button_released(
            state,
            layout,
            backend,
            bindings_layout,
            position,
            modifiers,
        )
    }
}

fn process_left_button_pressed(
    state: &mut TerminalViewState,
    layout: &Response,
    position: Pos2,
) -> InputAction {
    state.is_dragged = true;
    InputAction::BackendCall(build_start_select_command(layout, position))
}

fn process_left_button_released(
    state: &mut TerminalViewState,
    layout: &Response,
    backend: &TerminalBackend,
    bindings_layout: &BindingsLayout,
    position: Pos2,
    modifiers: &Modifiers,
) -> InputAction {
    state.is_dragged = false;
    if layout.double_clicked() || layout.triple_clicked() {
        InputAction::BackendCall(build_start_select_command(layout, position))
    } else {
        let terminal_content = backend.last_content();
        let binding_action = bindings_layout.get_action(
            InputKind::Mouse(PointerButton::Primary),
            *modifiers,
            terminal_content.terminal_mode,
        );

        if binding_action == BindingAction::LinkOpen {
            InputAction::BackendCall(BackendCommand::ProcessLink(
                LinkAction::Open,
                state.current_mouse_position_on_grid,
            ))
        } else {
            InputAction::Ignore
        }
    }
}

fn build_start_select_command(
    layout: &Response,
    cursor_position: Pos2,
) -> BackendCommand {
    let selection_type = if layout.double_clicked() {
        SelectionType::Semantic
    } else if layout.triple_clicked() {
        SelectionType::Lines
    } else {
        SelectionType::Simple
    };

    BackendCommand::SelectStart(
        selection_type,
        cursor_position.x - layout.rect.min.x,
        cursor_position.y - layout.rect.min.y,
    )
}

fn process_mouse_move(
    state: &mut TerminalViewState,
    layout: &Response,
    backend: &TerminalBackend,
    position: Pos2,
    modifiers: &Modifiers,
    remote_input: bool,
) -> Vec<InputAction> {
    let terminal_content = backend.last_content();
    let cursor_x = position.x - layout.rect.min.x;
    let cursor_y = position.y - layout.rect.min.y;
    state.current_mouse_position_on_grid = TerminalBackend::selection_point(
        cursor_x,
        cursor_y,
        &terminal_content.terminal_size,
        terminal_content.grid.display_offset(),
    );

    let mut actions = vec![];

    if state.is_dragged {
        let terminal_mode = terminal_content.terminal_mode;
        let cmd = if remote_input
            && terminal_mode.contains(TermMode::MOUSE_MOTION)
            && modifiers.is_none()
        {
            InputAction::BackendCall(BackendCommand::MouseReport(
                MouseButton::LeftMove,
                *modifiers,
                state.current_mouse_position_on_grid,
                true,
            ))
        } else {
            InputAction::BackendCall(BackendCommand::SelectUpdate(
                cursor_x, cursor_y,
            ))
        };

        actions.push(cmd);
    }


    if modifiers.command_only() {
        actions.push(InputAction::BackendCall(BackendCommand::ProcessLink(
            LinkAction::Hover,
            state.current_mouse_position_on_grid,
        )));
    }

    actions
}

#[cfg(test)]
mod tests {
    use super::TerminalView;
    use crate::backend::{BackendCommand, RemoteIo, TerminalBackend};
    use crate::theme::TerminalTheme;
    use alacritty_terminal::index::{Column, Line, Point};
    use alacritty_terminal::vte::ansi::{Color, NamedColor};
    use egui::epaint::{RectShape, Shape};
    use egui::{Color32, Pos2, Rect};
    use std::sync::Arc;

    struct Sink;
    impl RemoteIo for Sink {
        fn write(&self, _: Vec<u8>) {}
        fn resize(&self, _: u16, _: u16) {}
    }

    fn rects(shapes: &[egui::epaint::ClippedShape]) -> Vec<RectShape> {
        shapes
            .iter()
            .filter_map(|c| match &c.shape {
                Shape::Rect(r) => Some(r.clone()),
                _ => None,
            })
            .collect()
    }




    fn context() -> egui::Context {
        let ctx = egui::Context::default();
        let mut fonts = egui::FontDefinitions::empty();
        fonts.font_data.insert(
            "mono".into(),
            Arc::new(egui::FontData::from_static(include_bytes!(
                "../../photocraft/fonts/JetBrainsMono-Regular.ttf"
            ))),
        );
        for family in
            [egui::FontFamily::Monospace, egui::FontFamily::Proportional]
        {
            fonts.families.insert(family, vec!["mono".into()]);
        }
        ctx.set_fonts(fonts);
        ctx
    }

    #[test]
    fn terminal_navigation_keys_keep_focus_and_reach_remote() {
        #[derive(Default)]
        struct RecordingIo(std::sync::Mutex<Vec<u8>>);
        impl RemoteIo for RecordingIo {
            fn write(&self, bytes: Vec<u8>) {
                self.0.lock().unwrap().extend(bytes);
            }
            fn resize(&self, _: u16, _: u16) {}
        }

        for app_cursor in [false, true] {
            let ctx = context();
            let io = Arc::new(RecordingIo::default());
            let (tx, _rx) = std::sync::mpsc::channel();
            let (mut backend, feed) =
                TerminalBackend::new_remote(42, ctx.clone(), tx, io.clone())
                    .unwrap();
            if app_cursor {
                feed.feed(b"\x1b[?1h");
            }
            let mut terminal_id = None;
            let mut render = |events: Vec<egui::Event>| {
                let input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(
                        Pos2::ZERO, egui::vec2(640.0, 480.0),
                    )),
                    events,
                    ..Default::default()
                };
                let mut output = ctx.run_ui(input, |ui| {
                    let _ = ui.button("GUI above terminal");
                    let focused = ctx.memory(|m| m.focused());
                    let owns_focus = focused.is_none() || focused == terminal_id;
                    let view = TerminalView::new(ui, &mut backend)
                        .set_focus(owns_focus)
                        .set_size(egui::vec2(600.0, 240.0));
                    let response = ui.add(view);
                    terminal_id = Some(response.id);
                    let _ = ui.button("GUI below terminal");
                });
                output.textures_delta.clear();
                assert_eq!(ctx.memory(|m| m.focused()), terminal_id);
            };
            render(vec![]);
            render(vec![]);

            for (key, normal, application) in [
                (egui::Key::ArrowDown, "\x1b[B", "\x1bOB"),
                (egui::Key::ArrowUp, "\x1b[A", "\x1bOA"),
                (egui::Key::ArrowLeft, "\x1b[D", "\x1bOD"),
                (egui::Key::ArrowRight, "\x1b[C", "\x1bOC"),
                (egui::Key::Tab, "\t", "\t"),
                (egui::Key::Escape, "\x1b", "\x1b"),
            ] {
                for repeat in [false, true, true] {
                    render(vec![egui::Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat,
                        modifiers: egui::Modifiers::NONE,
                    }]);
                    render(vec![]);
                    let expected = if app_cursor { application } else { normal };
                    assert_eq!(*io.0.lock().unwrap(), expected.as_bytes(), "{key:?}");
                    io.0.lock().unwrap().clear();
                }
            }
        }
    }


    fn frame(
        ctx: &egui::Context,
        backend: &mut TerminalBackend,
    ) -> Vec<egui::epaint::ClippedShape> {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(
                Pos2::ZERO,
                egui::vec2(640.0, 240.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            let view = TerminalView::new(ui, backend).set_focus(false);
            ui.add(view);
        });

        output.textures_delta.clear();
        output.shapes
    }

    #[test]
    fn search_hits_are_drawn_current_inverted_others_outlined_and_selection_kept(
    ) {
        let ctx = context();
        let (tx, _rx) = std::sync::mpsc::channel();
        let (mut backend, feed) =
            TerminalBackend::new_remote(7, ctx.clone(), tx, Arc::new(Sink))
                .unwrap();
        frame(&ctx, &mut backend);
        feed.feed(b"abc def ghi");
        frame(&ctx, &mut backend);
        let p = |c| Point::new(Line(0), Column(c));

        let (cw, ch) = {
            let s = backend.last_content().terminal_size;
            (s.cell_width as f32, s.cell_height as f32)
        };
        backend.process_command(BackendCommand::SelectStart(
            crate::backend::SelectionType::Simple,
            8.0 * cw + 1.0,
            ch / 2.0,
        ));
        backend.process_command(BackendCommand::SelectUpdate(
            10.0 * cw + cw - 1.0,
            ch / 2.0,
        ));
        backend.process_command(BackendCommand::SetSearchHighlights {
            hits: vec![(p(4), p(6))],
            current: Some((p(0), p(2))),
        });
        let shapes = frame(&ctx, &mut backend);
        let content = backend.last_content();
        assert!(
            content.selectable_range.is_some(),
            "the selection survived the search"
        );
        assert_eq!(content.search_current, Some((p(0), p(2))));

        let theme = TerminalTheme::default();
        let fg = theme.get_color(Color::Named(NamedColor::Foreground));
        let bg = theme.get_color(Color::Named(NamedColor::Background));
        let all = rects(&shapes);
        let origin = all
            .iter()
            .find(|r| r.fill == bg)
            .expect("the view's background")
            .rect
            .min;
        let cell = |col: usize| {
            Rect::from_min_size(
                origin + egui::vec2(cw * col as f32, 0.0),
                egui::vec2(cw, ch),
            )
        };
        let filled_at = |col: usize| -> Vec<Color32> {
            all.iter()
                .filter(|r| {
                    r.fill != Color32::TRANSPARENT
                        && r.rect.min == cell(col).min
                })
                .map(|r| r.fill)
                .collect()
        };
        let outlined = |col: usize| {
            all.iter().any(|r| {
                r.stroke.width == 2.0
                    && r.stroke.color == theme.search_outline()
                    && r.rect.contains_rect(cell(col).shrink(0.5))
            })
        };

        assert_eq!(filled_at(1), [fg], "current hit cell inverted");
        assert!(outlined(1));

        assert!(
            filled_at(5).is_empty(),
            "other hits keep their colours: {:?}",
            filled_at(5)
        );
        assert!(outlined(5));

        assert_eq!(filled_at(9), [fg], "selected cell inverted");
        assert!(!outlined(9));

        assert!(filled_at(3).is_empty());
        assert!(!outlined(3));
        assert!(!outlined(12));
    }

    #[test]
    fn search_hits_are_not_drawn_on_a_grid_that_changed_since_they_were_found()
    {
        let ctx = context();
        let (tx, _rx) = std::sync::mpsc::channel();
        let (mut backend, feed) =
            TerminalBackend::new_remote(8, ctx.clone(), tx, Arc::new(Sink))
                .unwrap();
        feed.feed(b"needle");
        frame(&ctx, &mut backend);
        let hit = (
            Point::new(Line(0), Column(0)),
            Point::new(Line(0), Column(5)),
        );
        backend.process_command(BackendCommand::SetSearchHighlights {
            hits: vec![hit],
            current: Some(hit),
        });
        let found_in = backend.snapshot_generation();
        frame(&ctx, &mut backend);
        assert_eq!(
            backend.last_content().search_highlights,
            [hit],
            "same grid: kept"
        );
        assert_eq!(backend.snapshot_generation(), found_in);

        backend.process_command(BackendCommand::Scroll(1));
        frame(&ctx, &mut backend);
        assert_eq!(backend.last_content().search_current, Some(hit));

        feed.feed(b"\r\nmore\r\n");
        frame(&ctx, &mut backend);
        assert_ne!(backend.snapshot_generation(), found_in);
        assert!(backend.last_content().search_highlights.is_empty());
        assert_eq!(backend.last_content().search_current, None);
    }

    #[test]
    fn search_outline_contrast_arithmetic_on_the_default_palette() {
        let theme = TerminalTheme::default();
        let bg = theme.get_color(Color::Named(NamedColor::Background));
        let ratio = TerminalTheme::contrast_ratio(theme.search_outline(), bg);
        assert!(ratio >= 3.0, "{ratio}");
        let white_on_black =
            TerminalTheme::contrast_ratio(Color32::BLACK, Color32::WHITE);
        assert!((white_on_black - 21.0).abs() < 1e-3, "{white_on_black}");
        assert_eq!(TerminalTheme::contrast_ratio(bg, bg), 1.0);
    }
}

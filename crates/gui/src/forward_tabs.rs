



use std::sync::Arc;

use egui::{Align, Align2, FontId, Id, Layout, Rect, RichText, Sense, Stroke, Ui, Vec2};
use vault_core::{ForwardDirection, ForwardRule};

use crate::app::ProfileForm;
use crate::core::Core;
use crate::theme::Tokens;
use crate::tunnels_ui::{rows_to_rules, RuleRow};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    C2s,
    S2c,
}

impl Direction {
    fn rule_direction(self) -> ForwardDirection {
        match self {
            Self::C2s => ForwardDirection::Local,
            Self::S2c => ForwardDirection::Remote,
        }
    }

    fn includes(self, rule: &ForwardRule) -> bool {
        rule.direction == self.rule_direction()
    }

    fn label(self) -> &'static str {
        match self {
            Self::C2s => "C2S",
            Self::S2c => "S2C",
        }
    }

    fn headers(self) -> &'static [&'static str] {
        
        match self {
            Self::C2s => &[
                "Listen interfa...",
                "Port",
                "Destination h...",
                "Port",
                "Comment",
            ],
            Self::S2c => &[
                "Listen interfa...",
                "Port",
                "Destination h...",
                "Port",
                "Connect intf.",
                "Comment",
            ],
        }
    }
}



#[derive(Clone, PartialEq, Eq)]
struct Selection {
    index: usize,
    rule: ForwardRule,
}

impl Selection {
    fn current(&self, rules: &[ForwardRule]) -> bool {
        rules.get(self.index) == Some(&self.rule)
    }
}

#[derive(Clone)]
struct Editor {
    previous: Option<Selection>,
    row: RuleRow,
    error: Option<String>,
}

#[derive(Clone, Default)]
struct TabState {
    selected: Option<Selection>,
    editor: Option<Editor>,
    help: bool,
}

fn state_id(form: &ProfileForm, direction: Direction) -> Id {
    Id::unique(("forward-tab", &form.original, &form.name, direction))
}



fn commit_rule(rules: &mut Vec<ForwardRule>, editor: &Editor) -> Result<Selection, String> {
    let mut candidate = rules.clone();
    let rule = audit::observe(
        rows_to_rules(std::slice::from_ref(&editor.row)),
        "gui",
        "commit_rule",
        file!(),
        line!(),
    )?
    .remove(0);
    let index = match &editor.previous {
        Some(previous) if previous.current(rules) => {
            candidate[previous.index] = rule.clone();
            previous.index
        }
        Some(_) => {
            return audit::observe(
                Err("The selected rule changed. Cancel and select it again.".into()),
                "gui",
                "commit_rule",
                file!(),
                line!(),
            )
        }
        None => {
            candidate.push(rule.clone());
            candidate.len() - 1
        }
    };
    audit::observe(
        audit::observe(
            ssh_transport::validate_rules(&candidate).map_err(|e| e.to_string()),
            "gui",
            "commit_rule",
            file!(),
            line!(),
        ),
        "gui",
        "commit_rule",
        file!(),
        line!(),
    )?;
    *rules = candidate;
    audit::observe(
        Ok(Selection { index, rule }),
        "gui",
        "commit_rule",
        file!(),
        line!(),
    )
}

fn remove_rule(rules: &mut Vec<ForwardRule>, selected: &Selection) -> bool {
    if !selected.current(rules) {
        return false;
    }
    rules.remove(selected.index);
    true
}

fn columns(rule: &ForwardRule, direction: Direction) -> Vec<String> {
    let target = rule
        .target
        .as_deref()
        .and_then(|s| ssh_transport::parse_host_port(s).ok());
    let mut cells = vec![
        rule.bind_address.clone(),
        rule.bind_port.to_string(),
        target.as_ref().map(|t| t.host.clone()).unwrap_or_default(),
        target.map(|t| t.port.to_string()).unwrap_or_default(),
    ];
    if direction == Direction::S2c {
        cells.push(rule.connect_interface.clone().unwrap_or_default());
    }
    cells.push(rule.comment.clone());
    cells
}

fn paint_row(ui: &mut Ui, rect: Rect, cells: &[String], widths: &[f32], t: &Tokens, header: bool) {
    let mut x = rect.left();
    for (cell, width) in cells.iter().zip(widths) {
        let cell_rect =
            Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(*width, rect.height()));
        ui.painter()
            .with_clip_rect(cell_rect.shrink2(Vec2::new(4.0, 0.0)))
            .text(
                egui::pos2(x + 5.0, rect.center().y),
                Align2::LEFT_CENTER,
                cell,
                FontId::proportional(12.0),
                if header { t.text_dim } else { t.text },
            );
        x += width;
        ui.painter()
            .vline(x, rect.y_range(), Stroke::new(1.0, t.separator));
    }
    ui.painter()
        .hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, t.separator));
}

fn grid(
    ui: &mut Ui,
    t: &Tokens,
    core: &Core,
    form: &ProfileForm,
    direction: Direction,
    state: &mut TabState,
) {
    let height = (ui.available_height() - 52.0).max(160.0);
    let visible: Vec<_> = form
        .forwarding
        .iter()
        .enumerate()
        .filter(|(_, rule)| direction.includes(rule))
        .collect();
    let live = form
        .original
        .as_deref()
        .map(|name| core.tunnel_infos(Some(name)))
        .unwrap_or_default();
    let ratios: &[f32] = match direction {
        Direction::C2s => &[0.23, 0.09, 0.23, 0.09, 0.36],
        Direction::S2c => &[0.22, 0.09, 0.22, 0.09, 0.16, 0.22],
    };
    egui::Frame::new().fill(t.field).stroke(Stroke::new(1.0, t.field_border)).show(ui, |ui| {
        egui::ScrollArea::both().id_salt(("forward-grid", direction)).max_height(height).auto_shrink([false, false]).show(ui, |ui| {
            let width = ui.available_width().max(540.0);
            let widths: Vec<_> = ratios.iter().map(|ratio| ratio * width).collect();
            let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 23.0), Sense::hover());
            ui.painter().rect_filled(rect, 0.0, t.chrome);
            let headers: Vec<_> = direction.headers().iter().map(|s| (*s).to_string()).collect();
            paint_row(ui, rect, &headers, &widths, t, true);
            
            let row_height = 20.0;
            let row_count = visible.len().max(((height - 23.0) / row_height).ceil() as usize);
            ui.spacing_mut().item_spacing.y = 0.0;
            for row in 0..row_count {
                let (rect, response) = ui.allocate_exact_size(Vec2::new(width, row_height), Sense::click());
                let Some((index, rule)) = visible.get(row).copied() else {
                    paint_row(ui, rect, &vec![String::new(); widths.len()], &widths, t, false);
                    if response.clicked() { state.selected = None; }
                    continue;
                };
                let selected = state.selected.as_ref().is_some_and(|s| s.index == index);
                if selected || response.hovered() {
                    ui.painter().rect_filled(rect, 0.0, if selected { t.row_selected } else { t.card });
                }
                let cells = columns(rule, direction);
                paint_row(ui, rect, &cells, &widths, t, false);
                response.widget_info(|| egui::WidgetInfo::selected(egui::Role::ListItem, ui.is_enabled(), selected, cells.join(" ")));
                if response.clicked() || response.double_clicked() {
                    state.selected = Some(Selection { index, rule: rule.clone() });
                }
                if response.double_clicked() {
                    state.editor = Some(Editor { previous: state.selected.clone(), row: RuleRow::from_rule(rule), error: None });
                }
                let matches: Vec<_> = live.iter().filter(|info| info.rule == rule.into()).collect();
                let status = if matches.is_empty() {
                    "Configured in this draft. Save profile as to store it; it starts on the next login. Existing connections are unchanged.".to_string()
                } else {
                    matches.iter().map(|info| format!("Session {}: {}", info.session_id, info.status)).collect::<Vec<_>>().join("\n")
                };
                response.on_hover_text(status);
            }
        });
    });
}

pub fn ui(ui: &mut Ui, t: &Tokens, core: &Arc<Core>, form: &mut ProfileForm, direction: Direction) {
    let id = state_id(form, direction);
    let mut state = ui
        .ctx()
        .data_mut(|data| data.get_temp::<TabState>(id))
        .unwrap_or_default();
    if state
        .selected
        .as_ref()
        .is_some_and(|selection| !selection.current(&form.forwarding))
    {
        state.selected = None;
    }
    ui.push_id(id, |ui| {
        grid(ui, t, core, form, direction, &mut state);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.add(crate::buttons::Button::new(crate::icons::PLUS, "Add")).clicked() {
                state.editor = Some(Editor { previous: None, row: RuleRow::new(direction.rule_direction()), error: None });
            }
            let selected = state.selected.as_ref();
            if ui.add_enabled(selected.is_some(), crate::buttons::Button::new(crate::icons::PEN_TO_SQUARE, "Edit"))
                .on_hover_text("Edit the selected rule (or double-click it).")
                .on_disabled_hover_text("Select a rule to edit.")
                .clicked()
            {
                if let Some(selected) = selected {
                    state.editor = Some(Editor { previous: Some(selected.clone()), row: RuleRow::from_rule(&selected.rule), error: None });
                }
            }
            let delete_key = state.editor.is_none()
                && ui.memory(|m| m.focused().is_none())
                && ui.input(|i| i.key_pressed(egui::Key::Delete));
            if ui.add_enabled(selected.is_some(), crate::dialogs::danger(ui, crate::icons::TRASH, "Remove"))
                .on_hover_text("Remove the selected rule (Delete).")
                .on_disabled_hover_text("Select a rule to remove.")
                .clicked()
                || (delete_key && selected.is_some())
            {
                if let Some(selected) = &state.selected { remove_rule(&mut form.forwarding, selected); }
                state.selected = None;
            }
            let mut accept = false;
            ui.add_enabled(false, egui::Checkbox::new(&mut accept, "Accept server-configured forwardings"))
                .on_disabled_hover_text("Refused on purpose: SSH (RFC 4254 §7.1) says a client should not let the server open forwardings, and no published extension for this exists.");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add(crate::buttons::Button::new(crate::icons::HELP, "Help")).clicked() { state.help = !state.help; }
            });
        });
        if state.help {
            ui.label(RichText::new("C2S listens here and connects through the server; S2C listens on the server and connects back here. Changes edit the draft: use Save profile as, then reconnect to apply. Comment is display-only; Connect intf. selects the client-side source IP for S2C.").color(t.text_dim));
        }
    });
    if let Some(mut editor) = state.editor.take() {
        let mut close = false;
        let modal = crate::dialogs::Dialog::new(format!("{} forwarding rule", direction.label())).id(id.with("editor")).modal().show(ui.ctx(), |ui| {
            crate::dialogs::form_width(ui);

            egui::Grid::new(id.with("fields"))
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Listen address");
                    ui.add(egui::TextEdit::singleline(&mut editor.row.bind_address).desired_width(300.0));
                    ui.end_row();
                    ui.label("Listen port");
                    ui.add(egui::TextEdit::singleline(&mut editor.row.bind_port).desired_width(300.0));
                    ui.end_row();
                    ui.label("Destination host:port");
                    ui.add(egui::TextEdit::singleline(&mut editor.row.target).desired_width(300.0));
                    ui.end_row();
                    if direction == Direction::S2c {
                        ui.label("Connect interface (source IP)");
                        ui.add(egui::TextEdit::singleline(&mut editor.row.connect_interface).desired_width(300.0));
                        ui.end_row();
                    }
                    ui.label("Comment");
                    ui.add(egui::TextEdit::singleline(&mut editor.row.comment).desired_width(300.0));
                    ui.end_row();
                });
            if direction == Direction::S2c {
                ui.label("Listen port 0 asks the server to choose a port.");
            }
            if let Some(error) = &editor.error {
                ui.colored_label(t.danger, error);
            }
            let submit = ui.input(|i| i.key_pressed(egui::Key::Enter));
            crate::dialogs::footer(ui, |ui| {
                if ui.add(crate::dialogs::primary(ui, crate::icons::CHECK, "OK")).on_hover_text("Commit the rule (Enter).").clicked() || submit {
                    match audit::observe(
                        commit_rule(&mut form.forwarding, &editor),
                        "gui",
                        "ui",
                        file!(),
                        line!(),
                    ) {
                        Ok(selected) => {
                            state.selected = Some(selected);
                            close = true;
                        }
                        Err(error) => editor.error = Some(error),
                    }
                }
                if ui.add(crate::dialogs::secondary("Cancel")).clicked() {
                    close = true;
                }
            });
        });
        if !close && !modal.should_close() {
            state.editor = Some(editor);
        }
    }
    ui.ctx().data_mut(|data| data.insert_temp(id, state));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        paths::Paths,
        settings::Settings,
        theme::{self, ThemeKind},
    };

    fn rule(direction: ForwardDirection, port: u16) -> ForwardRule {
        ForwardRule {
            target: (direction != ForwardDirection::Dynamic).then(|| "[::1]:22".into()),
            direction,
            bind_address: "127.0.0.1".into(),
            bind_port: port,
            comment: String::new(),
            connect_interface: None,
        }
    }

    #[test]
    fn directional_edits_preserve_other_tabs_and_reject_duplicate_listeners() {
        let mut rules = vec![
            rule(ForwardDirection::Remote, 9000),
            rule(ForwardDirection::Dynamic, 1080),
        ];
        let before = rules.clone();
        let mut local_row = RuleRow::from_rule(&rule(ForwardDirection::Local, 8080));
        local_row.comment = "database tunnel".into();
        let editor = Editor {
            previous: None,
            row: local_row,
            error: None,
        };
        let selected = commit_rule(&mut rules, &editor).expect("add local rule");
        assert_eq!(selected.index, 2);
        assert_eq!(&rules[..2], before.as_slice());
        assert_eq!(
            rules.iter().filter(|r| Direction::C2s.includes(r)).count(),
            1
        );
        assert_eq!(
            rules.iter().filter(|r| Direction::S2c.includes(r)).count(),
            1
        );
        assert_eq!(
            columns(&rules[2], Direction::C2s),
            ["127.0.0.1", "8080", "::1", "22", "database tunnel"]
        );
        let snapshot = rules.clone();
        let conflict = Editor {
            row: RuleRow::from_rule(&rule(ForwardDirection::Local, 1080)),
            ..editor.clone()
        };
        assert!(
            commit_rule(&mut rules, &conflict).is_err(),
            "conflict with a SOCKS listener on another tab"
        );
        assert_eq!(rules, snapshot, "a rejected edit must not mutate the draft");
        let invalid = Editor {
            row: RuleRow {
                bind_port: "bad".into(),
                ..editor.row.clone()
            },
            ..editor.clone()
        };
        assert!(commit_rule(&mut rules, &invalid).is_err());
        assert_eq!(rules, snapshot);
        assert!(remove_rule(&mut rules, &selected));
        assert_eq!(
            rules, before,
            "removal uses the original index, not filtered row number"
        );
    }

    #[test]
    fn stale_selection_and_invalid_edits_cannot_overwrite_another_rule() {
        let mut rules = vec![
            rule(ForwardDirection::Local, 8080),
            rule(ForwardDirection::Local, 8081),
        ];
        let selected = Selection {
            index: 0,
            rule: rules[0].clone(),
        };
        let mut editor = Editor {
            previous: Some(selected.clone()),
            row: RuleRow::from_rule(&rules[0]),
            error: None,
        };
        editor.row.bind_port = "8082".into();
        commit_rule(&mut rules, &editor).expect("replace selected rule");
        assert_eq!(rules[0].bind_port, 8082);
        let snapshot = rules.clone();
        assert!(!remove_rule(&mut rules, &selected));
        assert!(commit_rule(&mut rules, &editor).is_err());
        assert_eq!(rules, snapshot);
        let remote = Editor {
            previous: None,
            row: RuleRow::from_rule(&rule(ForwardDirection::Remote, 0)),
            error: None,
        };
        commit_rule(&mut rules, &remote).expect("remote port zero is valid");
        let local = Editor {
            row: RuleRow::from_rule(&rule(ForwardDirection::Local, 0)),
            ..remote
        };
        assert!(commit_rule(&mut rules, &local).is_err());
    }

    fn text_positions(shapes: &[egui::epaint::ClippedShape]) -> Vec<(String, egui::Pos2)> {
        fn visit(shape: &egui::epaint::Shape, out: &mut Vec<(String, egui::Pos2)>) {
            match shape {
                egui::epaint::Shape::Text(text) => out.push((
                    text.galley.text().to_string(),
                    text.pos + text.galley.size() / 2.0,
                )),
                egui::epaint::Shape::Vec(shapes) => {
                    for shape in shapes {
                        visit(shape, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for shape in shapes {
            visit(&shape.shape, &mut out);
        }
        out
    }

    fn frame(
        ctx: &egui::Context,
        core: &Arc<Core>,
        form: &mut ProfileForm,
        direction: Direction,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(800.0, 420.0),
                )),
                events,
                ..Default::default()
            },
            |root| {
                ui(root, &Tokens::get(root.ctx()), core, form, direction);
            },
        );
        output.textures_delta.clear();
        output
    }

    #[test]
    fn rendered_grids_open_cancel_and_commit_the_provisional_editor_then_persist() {
        let dir = tempfile::tempdir().expect("temporary data");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
        core.unlock(b"test master password").expect("unlock");
        let mut form = ProfileForm::new(&Settings::default());
        form.name = "forward-test".into();
        form.host = "localhost".into();
        form.user = "tester".into();
        form.auth = vault_core::AuthMethod::Agent;
        let mut s2c = rule(ForwardDirection::Remote, 0);
        s2c.connect_interface = Some("127.0.0.2".into());
        form.forwarding.push(s2c);
        assert!(columns(&form.forwarding[0], Direction::S2c)
            .iter()
            .any(|cell| cell == "127.0.0.2"));
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        theme::apply(&ctx, ThemeKind::Studio);
        frame(&ctx, &core, &mut form, Direction::C2s, vec![]);
        let output = frame(&ctx, &core, &mut form, Direction::C2s, vec![]);
        let labels = text_positions(&output.shapes);
        for header in Direction::C2s.headers() {
            assert!(
                labels.iter().any(|(text, _)| text == header),
                "missing {header}"
            );
        }
        assert!(!labels.iter().any(|(text, _)| text == "Connect intf."));
        let add = labels
            .iter()
            .find(|(text, _)| text == "Add")
            .expect("Add button")
            .1;
        let click = |pos, pressed| {
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]
        };
        frame(&ctx, &core, &mut form, Direction::C2s, click(add, true));
        frame(&ctx, &core, &mut form, Direction::C2s, click(add, false));
        let id = state_id(&form, Direction::C2s);
        assert!(ctx
            .data_mut(|data| data.get_temp::<TabState>(id))
            .expect("state")
            .editor
            .is_some());
        frame(
            &ctx,
            &core,
            &mut form,
            Direction::C2s,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(ctx
            .data_mut(|data| data.get_temp::<TabState>(id))
            .expect("state")
            .editor
            .is_none());
        assert_eq!(form.forwarding.len(), 1, "Cancel must not add a rule");
        ctx.data_mut(|data| {
            data.insert_temp(
                id,
                TabState {
                    editor: Some(Editor {
                        previous: None,
                        row: RuleRow::from_rule(&rule(ForwardDirection::Local, 8080)),
                        error: None,
                    }),
                    ..Default::default()
                },
            )
        });
        frame(&ctx, &core, &mut form, Direction::C2s, vec![]);
        let output = frame(&ctx, &core, &mut form, Direction::C2s, vec![]);
        let ok = text_positions(&output.shapes)
            .into_iter()
            .find(|(text, _)| text == "OK")
            .expect("OK button")
            .1;
        frame(&ctx, &core, &mut form, Direction::C2s, click(ok, true));
        frame(&ctx, &core, &mut form, Direction::C2s, click(ok, false));
        assert_eq!(form.forwarding.len(), 2, "OK commits the draft");
        let (profile, pw) = form.to_profile().expect("valid profile");
        core.save_profile(profile, pw.as_deref(), None)
            .expect("existing save handler");
        core.lock_vault();
        core.unlock(b"test master password").expect("reopen vault");
        assert_eq!(
            core.profile("forward-test").expect("saved").forwarding,
            form.forwarding
        );
        assert_eq!(
            core.profile("forward-test").expect("saved").forwarding[0]
                .connect_interface
                .as_deref(),
            Some("127.0.0.2"),
            "S2C source address survives profile persistence"
        );
        for kind in ThemeKind::ALL {
            theme::apply(&ctx, kind);
            let output = frame(&ctx, &core, &mut form, Direction::S2c, vec![]);
            assert!(text_positions(&output.shapes)
                .iter()
                .any(|(text, _)| text == "Connect intf."));
        }
    }
}





use std::sync::Arc;

use egui::{RichText, Ui};
use ssh_transport::validate_rules;
use vault_core::{ForwardDirection, ForwardRule};

use crate::core::{lock, Core, ForwardState};
use crate::theme::Tokens;
use crate::widgets::{caption, card};


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub direction: ForwardDirection,
    pub bind_address: String,
    pub bind_port: String,
    pub target: String,
    pub comment: String,
    pub connect_interface: String,
}

impl RuleRow {
    pub fn from_rule(r: &ForwardRule) -> Self {
        Self {
            direction: r.direction.clone(),
            bind_address: r.bind_address.clone(),
            bind_port: r.bind_port.to_string(),
            target: r.target.clone().unwrap_or_default(),
            comment: r.comment.clone(),
            connect_interface: r.connect_interface.clone().unwrap_or_default(),
        }
    }

    pub fn new(direction: ForwardDirection) -> Self {
        let (addr, port, target) = match direction {
            ForwardDirection::Local => ("127.0.0.1", "8080", "localhost:80"),
            ForwardDirection::Remote => ("127.0.0.1", "0", "localhost:3000"),
            ForwardDirection::Dynamic => ("127.0.0.1", "1080", ""),
        };
        Self {
            direction,
            bind_address: addr.into(),
            bind_port: port.into(),
            target: target.into(),
            comment: String::new(),
            connect_interface: String::new(),
        }
    }
}


pub fn rows_to_rules(rows: &[RuleRow]) -> Result<Vec<ForwardRule>, String> {
    let mut out = Vec::with_capacity(rows.len());
    for (i, r) in rows.iter().enumerate() {
        let port: u16 = audit::observe(
            audit::observe(
                r.bind_port.trim().parse().map_err(|_| {
                    format!(
                        "rule {}: bind port '{}' is not a number 0-65535",
                        i + 1,
                        r.bind_port
                    )
                }),
                "gui",
                "rows_to_rules",
                file!(),
                line!(),
            ),
            "gui",
            "rows_to_rules",
            file!(),
            line!(),
        )?;
        let target = match (&r.direction, r.target.trim()) {
            (ForwardDirection::Dynamic, _) | (_, "") => None,
            (_, t) => Some(t.to_string()),
        };
        out.push(ForwardRule {
            direction: r.direction.clone(),
            bind_address: r.bind_address.trim().to_string(),
            bind_port: port,
            target,
            comment: r.comment.trim().to_string(),
            connect_interface: match r.connect_interface.trim() {
                "" => None,
                value => Some(value.to_string()),
            },
        });
    }
    audit::observe(
        audit::observe(
            validate_rules(&out).map_err(|e| e.to_string()),
            "gui",
            "rows_to_rules",
            file!(),
            line!(),
        ),
        "gui",
        "rows_to_rules",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(out), "gui", "rows_to_rules", file!(), line!())
}

pub fn direction_label(d: &ForwardDirection) -> &'static str {
    match d {
        ForwardDirection::Local => "Local (C2S)",
        ForwardDirection::Remote => "Remote (S2C)",
        ForwardDirection::Dynamic => "Dynamic (SOCKS5)",
    }
}

pub struct TunnelEditor {
    pub profile: String,
    rows: Vec<RuleRow>,
    saved: Vec<RuleRow>,
    message: Option<(String, bool)>,
}

impl TunnelEditor {
    pub fn new(core: &Core, profile: &str) -> Self {
        let rows: Vec<RuleRow> = core
            .profile(profile)
            .map(|p| p.forwarding.iter().map(RuleRow::from_rule).collect())
            .unwrap_or_default();
        Self {
            profile: profile.to_string(),
            saved: rows.clone(),
            rows,
            message: None,
        }
    }

    pub fn dirty(&self) -> bool {
        self.rows != self.saved
    }

    pub fn ui(&mut self, ui: &mut Ui, core: &Arc<Core>) {
        let t = Tokens::get(ui.ctx());
        card(&t).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(format!("Tunnels · {}", self.profile));
                if self.dirty() {
                    ui.label(RichText::new("● unsaved").color(t.warning));
                }
            });
            ui.label(
                RichText::new(
                    "C2S listens on this machine and forwards through the server; S2C asks the server to \
                     listen and forwards back here (port 0 lets the server choose); SOCKS5 forwards each \
                     connection to wherever the client asks.",
                )
                .color(t.text_dim),
            );
            ui.add_space(6.0);
            caption(ui, "Rules");
            let mut remove = None;
            egui::Grid::new("rules").num_columns(5).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(RichText::new("Direction").color(t.text_faint));
                ui.label(RichText::new("Listen address").color(t.text_faint));
                ui.label(RichText::new("Port").color(t.text_faint));
                ui.label(RichText::new("Target host:port").color(t.text_faint));
                ui.label(RichText::new("Comment").color(t.text_faint));
                ui.label("");
                ui.end_row();
                for (i, row) in self.rows.iter_mut().enumerate() {
                    egui::ComboBox::from_id_salt(("dir", i))
                        .selected_text(direction_label(&row.direction))
                        .width(150.0)
                        .show_ui(ui, |ui| {
                            for d in [ForwardDirection::Local, ForwardDirection::Remote, ForwardDirection::Dynamic] {
                                let label = direction_label(&d);
                                ui.selectable_value(&mut row.direction, d, label);
                            }
                        });
                    ui.add(egui::TextEdit::singleline(&mut row.bind_address).desired_width(130.0));
                    ui.add(egui::TextEdit::singleline(&mut row.bind_port).desired_width(60.0));
                    ui.add_enabled(
                        row.direction != ForwardDirection::Dynamic,
                        egui::TextEdit::singleline(&mut row.target).desired_width(200.0),
                    );
                    ui.add(egui::TextEdit::singleline(&mut row.comment).desired_width(140.0));
                    if ui.add(crate::buttons::Button::icon(crate::icons::XMARK, "Remove rule")).on_hover_text("Remove rule").clicked() {
                        remove = Some(i);
                    }
                    ui.end_row();
                }
            });
            if let Some(i) = remove {
                self.rows.remove(i);
            }
            ui.horizontal(|ui| {
                for d in [ForwardDirection::Local, ForwardDirection::Remote, ForwardDirection::Dynamic] {
                    if ui.add(crate::buttons::Button::new(crate::icons::PLUS, direction_label(&d))).clicked() {
                        self.rows.push(RuleRow::new(d));
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let save = ui.add_enabled(
                    self.dirty(),
                    crate::buttons::Button::new(crate::icons::SAVE, RichText::new("Save").color(t.primary_text)).icon_color(t.primary_text).fill(t.primary_bg),
                );
                if save.clicked() {
                    self.message = Some(match audit::observe(self.save(core), "gui", "ui", file!(), line!()) {
                        Ok(()) => ("Saved. Tunnels of a connected session were updated.".into(), false),
                        Err(e) => (e, true),
                    });
                }
                if ui.add_enabled(self.dirty(), crate::buttons::Button::new(crate::icons::UNDO, "Revert")).clicked() {
                    self.rows = self.saved.clone();
                    self.message = None;
                }
                if let Err(e) = audit::observe(rows_to_rules(&self.rows), "gui", "ui", file!(), line!()) {
                    ui.colored_label(t.danger, e);
                } else if let Some((m, err)) = &self.message {
                    ui.colored_label(if *err { t.danger } else { t.text_dim }, m);
                }
            });
        });
        ui.add_space(8.0);
        self.live_ui(ui, core, &t);
    }

    fn save(&mut self, core: &Arc<Core>) -> Result<(), String> {
        let rules = audit::observe(rows_to_rules(&self.rows), "gui", "save", file!(), line!())?;
        let mut p = audit::observe(core.profile(&self.profile), "gui", "save", file!(), line!())?;
        p.forwarding = rules;
        let name = p.name.clone();
        audit::observe(
            core.save_profile(p, None, Some(&name)),
            "gui",
            "save",
            file!(),
            line!(),
        )?;
        self.saved = self.rows.clone();
        let (c, n) = (core.clone(), name);
        core.runtime().spawn(async move {
            if let Err(e) =
                audit::observe(c.sync_forwards(&n).await, "gui", "save", file!(), line!())
            {
                c.error(format!("{n}: {e}"));
            }
        });
        audit::observe(Ok(()), "gui", "save", file!(), line!())
    }

    fn live_ui(&mut self, ui: &mut Ui, core: &Arc<Core>, t: &Tokens) {
        let live: Vec<_> = core
            .sessions()
            .into_iter()
            .filter(|s| s.profile.name == self.profile)
            .collect();
        card(t).show(ui, |ui| {
            caption(ui, "Active tunnels");
            if live.is_empty() {
                ui.label(
                    RichText::new("Not connected. Tunnels start when the profile connects.")
                        .color(t.text_dim),
                );
                return;
            }
            for s in live {
                let closed = s.session.is_closed();
                let rows: Vec<(String, (String, bool), bool)> = lock(&s.forwards)
                    .iter()
                    .map(|f| {
                        (
                            f.rule.to_string(),
                            f.status_text(),
                            matches!(f.state, ForwardState::Running(_)),
                        )
                    })
                    .collect();
                egui::Grid::new(("live", s.id))
                    .num_columns(3)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        for (i, (rule, (status, failed), running)) in rows.into_iter().enumerate() {
                            ui.label(RichText::new(rule).font(crate::theme::mono(12.0)));
                            ui.colored_label(if failed { t.danger } else { t.text_dim }, status);
                            let label = if running { "Stop" } else { "Start" };
                            if ui.add_enabled(!closed, crate::buttons::Button::icon(if running { crate::icons::STOP } else { crate::icons::PLAY }, label)).clicked() {
                                let c = core.clone();
                                let id = s.id;
                                core.runtime().spawn(async move {
                                    if let Err(e) = audit::observe(
                                        c.set_forward(id, i, !running).await,
                                        "gui",
                                        "live_ui",
                                        file!(),
                                        line!(),
                                    ) {
                                        c.error(e);
                                    }
                                });
                            }
                            ui.end_row();
                        }
                    });
                if closed {
                    ui.colored_label(
                        t.danger,
                        format!(
                            "connection lost: {}",
                            s.session.lost_reason().unwrap_or_default()
                        ),
                    );
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_convert_and_validate() {
        let rows = vec![
            RuleRow::new(ForwardDirection::Local),
            RuleRow::new(ForwardDirection::Remote),
            RuleRow::new(ForwardDirection::Dynamic),
        ];
        let rules = rows_to_rules(&rows).expect("valid defaults");
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[2].target, None);
        assert_eq!(rules[0].target.as_deref(), Some("localhost:80"));
        assert_eq!(
            rules.iter().map(RuleRow::from_rule).collect::<Vec<_>>(),
            rows
        );
    }

    #[test]
    fn bad_rows_are_reported_by_number() {
        let mut r = RuleRow::new(ForwardDirection::Local);
        r.bind_port = "eighty".into();
        assert!(rows_to_rules(&[r]).unwrap_err().contains("rule 1"));
        let mut r = RuleRow::new(ForwardDirection::Local);
        r.target.clear();
        assert!(rows_to_rules(&[r]).unwrap_err().contains("target"));
        let a = RuleRow::new(ForwardDirection::Dynamic);
        assert!(
            rows_to_rules(&[a.clone(), a]).is_err(),
            "duplicate listener"
        );
    }
}

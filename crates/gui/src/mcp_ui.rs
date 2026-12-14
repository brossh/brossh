
use crate::{core::Core, mcp::ListenerStatus, theme::Tokens};
use egui::{RichText, Ui};
use std::{net::SocketAddr, sync::Arc};

pub struct McpPanel {
    pub open: bool,
    address: String,
    network: bool,
    reveal: bool,
    profile: String,
    confirm_start: bool,
    confirm_regenerate: bool,
    error: Option<String>,
}
impl Default for McpPanel {
    fn default() -> Self {
        Self {
            open: false,
            address: "127.0.0.1:8765".into(),
            network: false,
            reveal: false,
            profile: String::new(),
            confirm_start: false,
            confirm_regenerate: false,
            error: None,
        }
    }
}
impl McpPanel {
    pub fn open(&mut self, core: &Core) {
        self.address = core
            .mcp_status()
            .address
            .map(|a| a.to_string())
            .or(core.app_settings().mcp_http_addr)
            .unwrap_or_else(|| "127.0.0.1:8765".into());
        self.network = self
            .address
            .parse::<SocketAddr>()
            .is_ok_and(|a| !a.ip().is_loopback());
        self.reveal = false;
        self.error = None;
        self.open = true;
    }
    pub fn show(&mut self, ctx: &egui::Context, t: &Tokens, core: &Arc<Core>) {
        if !self.open {
            return;
        }
        let mut open = self.open;
        crate::dialogs::Dialog::new("AI assistant connection (MCP)")
            .open(&mut open)
            .default_width(580.0)
            .default_height(620.0)
            
            
            .show(ctx, |ui| {
                ui.spacing_mut().text_edit_width = ui.available_width();
                egui::ScrollArea::vertical().id_salt("mcp-fields")
                    .max_height((ui.available_height() - 70.0).max(120.0))
                    .show(ui, |ui| self.contents(ui, t, core));
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::secondary("Close")).clicked() {
                        ui.close_kind(egui::UiKind::Window);
                    }
                });
            });
        self.open = open;
        if !open {
            self.reveal = false;
            self.confirm_start = false;
            self.confirm_regenerate = false;
        }
    }
    fn contents(&mut self, ui: &mut Ui, t: &Tokens, core: &Arc<Core>) {
        let status = core.mcp_status();
        ui.label("MCP lets an AI assistant running on this machine use your saved SSH profiles, terminals and files.");
        ui.label("The assistant needs an MCP connection and your permission to use it. It can perform the same operations as the desktop. Keep BroSSH running and unlock the vault when needed.");
        ui.add_space(12.0);
        let mut toggle = None;
        ui.horizontal(|ui| {
            let response = ui
                .add_enabled_ui(!status.busy, |ui| switch(ui, t, status.address.is_some()))
                .inner;
            if response.clicked() {
                self.error = None;
                if status.address.is_some() {
                    core.change_mcp(None, false);
                } else if self.network {
                    self.confirm_start = true;
                } else {
                    self.start(core);
                }
            }
            toggle = Some(response);
            ui.vertical(|ui| {
                ui.strong("Allow HTTP connections");
                if status.busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Applying change…");
                    });
                } else {
                    let label = ui.label(status_line(&status));
                    ui.ctx().accesskit_node_builder(label.id, |node| {
                        node.set_live(egui::accesskit::Live::Polite)
                    });
                }
            });
        });
        if let Some(response) = toggle {
            let description = self
                .error
                .as_deref()
                .or(status.error.as_deref())
                .unwrap_or("The switch starts or stops the HTTP listener immediately.");
            ui.ctx().accesskit_node_builder(response.id, |node| {
                node.set_description(format!("{}. {description}", status_line(&status)))
            });
        }
        if let Some(error) = self.error.as_ref().or(status.error.as_ref()) {
            ui.colored_label(t.danger, format!("Could not enable MCP: {error}"));
        }
        if status.busy {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
        ui.add_space(8.0);
        crate::widgets::group_box(ui, "Who can connect?", t.card, |ui| {
        ui.add_enabled_ui(!status.busy && status.address.is_none(), |ui| {
            if ui.radio_value(&mut self.network, false, "This application only (recommended)").changed() {
                self.address = "127.0.0.1:8765".into();
                self.confirm_start = false;
            }
            ui.label("An assistant on this machine connects over plain HTTP on 127.0.0.1. A token is required. Other local applications with the token can also connect.");
            if ui.radio_value(&mut self.network, true, "Local network / other machines").changed() {
                self.address.clear();
                self.confirm_start = false;
            }
            ui.label("Choose this machine's network IP address and port explicitly. A token is required.");
            crate::dialogs::field(ui, "Listen address (IP:port)", |ui, label| {
                ui.add(egui::TextEdit::singleline(&mut self.address).hint_text("192.168.1.10:8765")).labelled_by(label)
            });
        });
        if status.address.is_some() {
            ui.weak("Turn off HTTP connections before changing the address or mode.");
        }
        if self.network {
            ui.colored_label(t.warning, "Anyone who can reach this port and has the token gets the same access the desktop has. Plain HTTP does not encrypt the token or traffic. Use only a trusted network or an encrypted tunnel.");
        }
        if self.confirm_start {
            crate::widgets::group_box(ui, "", t.card, |ui| {
                ui.strong(format!("Allow network access on {}?", self.address));
                ui.label(
                    "Anyone who reaches this port and has the token gets desktop-level access.",
                );
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::danger(ui, crate::icons::SHIELD, "Allow network access")).clicked() {
                        self.confirm_start = false;
                        self.start(core);
                    }
                    if ui.add(crate::buttons::Button::new(crate::icons::XMARK, "Cancel network access")).clicked() {
                        self.confirm_start = false;
                    }
                });
            });
        }
        });
        ui.add_space(8.0);
        crate::widgets::group_box(ui, "Connect an assistant", t.card, |ui| {
        ui.label("Local command (stdio): the assistant starts this installed program. This works independently of the HTTP switch and needs no HTTP token. Run it as the same user as BroSSH.");
        let profiles = core.profiles();
        match audit::observe(profiles, "mcp", "contents", file!(), line!()) {
            Ok(profiles) => {
                if !profiles.iter().any(|p| p.name == self.profile) {
                    self.profile = profiles.first().map(|p| p.name.clone()).unwrap_or_default();
                }
                egui::ComboBox::from_label("Profile for command")
                    .selected_text(if self.profile.is_empty() {
                        "No saved profiles"
                    } else {
                        &self.profile
                    })
                    .show_ui(ui, |ui| {
                        for p in profiles {
                            ui.selectable_value(&mut self.profile, p.name.clone(), &p.name);
                        }
                    });
            }
            Err(_) => {
                ui.label("Unlock the vault to choose a saved profile.");
            }
        }
        let profile = if self.profile.is_empty() {
            "<name>"
        } else {
            &self.profile
        };
        let command = format!("brossh-mcp --profile {}", shell_arg(profile));
        copy_detail(ui, "Copy command", &command);
        ui.weak("The profile argument is accepted for compatibility. It does not restrict access; tools choose their profile or session explicitly.");
        ui.add_space(8.0);
        let endpoint = status.address.map(|a| format!("http://{a}/mcp"));
        ui.label("HTTP endpoint: paste this address into an assistant that supports Streamable HTTP, then add the Authorization header below.");
        if let Some(endpoint) = &endpoint {
            copy_detail(ui, "Copy endpoint", endpoint);
        } else {
            ui.label("No HTTP endpoint is listening. Turn on HTTP connections to get its address.");
        }
        ui.label("Bearer token: this secret grants access. In the assistant's HTTP headers use Authorization: Bearer YOUR_TOKEN.");
        match audit::observe(core.mcp_token(), "mcp", "contents", file!(), line!()) {
            Ok(token) => {
                ui.horizontal_wrapped(|ui| {
                    if self.reveal {
                        ui.monospace(token.secret());
                    } else {
                        ui.monospace("••••••••••••••••");
                    }
                    if ui
                        .add(crate::buttons::Button::new(if self.reveal { crate::icons::EYE_SLASH } else { crate::icons::EYE }, if self.reveal {
                            "Hide token"
                        } else {
                            "Reveal token"
                        }))
                        .clicked()
                    {
                        self.reveal = !self.reveal;
                    }
                    if ui.add(crate::buttons::Button::new(crate::icons::COPY, "Copy token")).clicked() {
                        ui.ctx().copy_text(token.secret().to_owned());
                    }
                    if ui
                        .add_enabled(!status.busy, crate::buttons::Button::new(crate::icons::KEY, "Regenerate token"))
                        .clicked()
                    {
                        self.confirm_regenerate = true;
                        self.reveal = false;
                    }
                });
            }
            Err(e) => {
                ui.colored_label(t.danger, format!("Cannot read access token: {e}"));
            }
        }
        if self.confirm_regenerate {
            crate::widgets::group_box(ui, "", t.card, |ui| {
                ui.strong("Replace the access token?");
                ui.label("Existing agents will stop working until you give them the new token. Active HTTP connections will close.");
                crate::dialogs::footer(ui, |ui| {
                    if ui.add(crate::dialogs::danger(ui, crate::icons::SHIELD, "Replace token")).clicked() {
                        self.confirm_regenerate = false;
                        core.change_mcp(status.address.map(|a| a.to_string()), true);
                    }
                    if ui.add(crate::buttons::Button::new(crate::icons::KEY, "Keep token")).clicked() { self.confirm_regenerate = false; }
                });
            });
        }
        ui.collapsing("Example: Claude Desktop local command", |ui| {
            ui.label("In Claude Desktop Settings → Developer → Edit Config, merge this entry into mcpServers. Use the installed binary's absolute path if it is not on PATH. Restart Claude Desktop. This example uses stdio, not HTTP.");
            let config = serde_json::json!({"mcpServers":{"brossh":{"command":"brossh-mcp","args":["--profile",profile]}}});
            copy_detail(ui, "Copy example", &serde_json::to_string_pretty(&config).unwrap_or_default());
            ui.label("For HTTP clients, use the endpoint above and Authorization: Bearer YOUR_TOKEN. Replace YOUR_TOKEN privately; no real token is included in this example.");
        });
        });
        ui.add_space(8.0);
        crate::widgets::group_box(ui, "Listener status", t.card, |ui| {
        ui.label(status_line(&status));
        if let Some(error) = &status.error {
            ui.label(format!("Last listener error: {error}"));
        } else {
            ui.label("Last listener error: none");
        }
        });
    }
    fn start(&mut self, core: &Arc<Core>) {
        match audit::observe(
            self.address.parse::<SocketAddr>(),
            "mcp",
            "start",
            file!(),
            line!(),
        ) {
            Ok(address) if self.network || address.ip().is_loopback() => {
                core.change_mcp(Some(address.to_string()), false)
            }
            Ok(_) => {
                self.error = Some(
                    "Choose local network mode and confirm access to use a non-loopback address."
                        .into(),
                )
            }
            Err(_) => {
                self.error =
                    Some("Enter an IP address and port, for example 127.0.0.1:8765.".into())
            }
        }
    }
}
fn status_line(status: &ListenerStatus) -> String {
    status
        .address
        .map(|a| format!("Running on {a}"))
        .unwrap_or_else(|| "Stopped".into())
}
fn copy_detail(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::Label::new(RichText::new(value).monospace()).wrap());
        if ui.add(crate::buttons::Button::new(crate::icons::COPY, label)).clicked() {
            ui.ctx().copy_text(value.to_owned());
        }
    });
}
fn shell_arg(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn switch(ui: &mut Ui, t: &Tokens, on: bool) -> egui::Response {
    let size = egui::vec2(72.0, crate::dialogs::CONTROL_HEIGHT);
    let (rect, mut response) = ui.allocate_exact_size(size, egui::Sense::click());
    if response.clicked() {
        response.mark_changed();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::Role::CheckBox,
            ui.is_enabled(),
            on,
            "Allow HTTP connections",
        )
    });
    let fill = if on { t.primary_bg } else { t.field };
    let stroke = egui::Stroke::new(
        if response.has_focus() { 3.0 } else { 1.0 },
        if response.has_focus() || response.hovered() {
            t.accent
        } else {
            t.field_border
        },
    );
    ui.painter().rect(
        rect.shrink(2.0),
        12.0,
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );
    let fraction = ui.ctx().animate_bool(response.id, on);
    let x = egui::lerp((rect.left() + 12.0)..=(rect.right() - 12.0), fraction);
    ui.painter().circle_filled(
        egui::pos2(x, rect.center().y),
        8.0,
        if on { t.primary_text } else { t.text },
    );
    let text_x = if on {
        rect.left() + 22.0
    } else {
        rect.right() - 22.0
    };
    ui.painter().text(
        egui::pos2(text_x, rect.center().y),
        egui::Align2::CENTER_CENTER,
        if on { "ON" } else { "OFF" },
        crate::theme::semibold(11.0),
        if on { t.primary_text } else { t.text },
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };
    use std::time::{Duration, Instant};

    fn setup() -> (tempfile::TempDir, tokio::runtime::Runtime, Arc<Core>) {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(
            crate::paths::Paths::under(dir.path()),
            rt.handle().clone(),
            tx,
        )
        .unwrap();
        (dir, rt, core)
    }
    fn harness(core: Arc<Core>, address: String) -> Harness<'static, McpPanel> {
        let mut panel = McpPanel::default();
        panel.open(&core);
        panel.address = address;
        Harness::builder()
            .with_context_setup(crate::theme::install_fonts)
            .with_size([800.0, 1800.0])
            .build_ui_state(
                move |ui, panel: &mut McpPanel| {
                    panel.contents(ui, &Tokens::get(ui.ctx()), &core);
                },
                panel,
            )
    }
    fn settle(h: &mut Harness<'_, McpPanel>, core: &Core) {
        h.run_steps(2);
        let deadline = Instant::now() + Duration::from_secs(5);
        while core.mcp_status().busy {
            assert!(Instant::now() < deadline, "MCP transition did not finish");
            std::thread::sleep(Duration::from_millis(5));
            h.run_steps(1);
        }
        h.run_steps(2);
    }
    fn toggle(h: &Harness<'_, McpPanel>) {
        h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Allow HTTP connections")
            .click();
    }

    #[test]
    fn panel_switch_binds_and_drops_a_real_listener() {
        let (_dir, rt, core) = setup();
        let mut h = harness(core.clone(), "127.0.0.1:0".into());
        h.run_steps(2);
        assert_eq!(h.get_all_by_label("Stopped").count(), 2);
        toggle(&h);
        settle(&mut h, &core);
        let address = core.mcp_status().address.expect("bound listener");
        assert!(std::net::TcpStream::connect(address).is_ok());
        assert!(core.app_settings().mcp_http_addr.is_some());
        
        h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Allow HTTP connections")
            .focus();
        h.key_press(egui::Key::Space);
        settle(&mut h, &core);
        assert!(core.mcp_status().address.is_none());
        assert!(std::net::TcpStream::connect(address).is_err());
        assert!(core.app_settings().mcp_http_addr.is_none());
        rt.block_on(core.stop_mcp());
    }

    #[test]
    fn panel_failed_bind_is_off_and_explains_the_error() {
        let (_dir, _rt, core) = setup();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut h = harness(core.clone(), occupied.local_addr().unwrap().to_string());
        h.run_steps(2);
        toggle(&h);
        settle(&mut h, &core);
        let status = core.mcp_status();
        assert!(status.address.is_none());
        let error = status.error.unwrap();
        h.get_by_label(&format!("Could not enable MCP: {error}"));
        let node =
            h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Allow HTTP connections");
        assert_eq!(
            node.accesskit_node().toggled(),
            Some(egui::accesskit::Toggled::False)
        );
        assert!(node
            .accesskit_node()
            .description()
            .unwrap()
            .contains(&error));
    }

    #[test]
    fn panel_masks_token_and_confirmed_rotation_revokes_old_credentials() {
        let (_dir, rt, core) = setup();
        let mut h = harness(core.clone(), "127.0.0.1:0".into());
        h.run_steps(2);
        let old = core.mcp_token().unwrap();
        assert_eq!(h.query_all_by_label(old.secret()).count(), 0);
        h.get_by_label("••••••••••••••••");
        h.get_by_label("Reveal token").click();
        h.run_steps(2);
        h.get_by_label(old.secret());
        toggle(&h);
        settle(&mut h, &core);
        let address = core.mcp_status().address.unwrap();
        assert!(rt
            .block_on(crate::mcp::tests::request(address, Some(old.secret())))
            .unwrap()
            .starts_with("HTTP/1.1 200"));
        h.get_by_label("Regenerate token").click();
        h.run_steps(2);
        assert_eq!(
            core.mcp_token().unwrap().secret(),
            old.secret(),
            "confirmation must precede replacement"
        );
        assert_eq!(h.query_all_by_label(old.secret()).count(), 0);
        h.get_by_label("Existing agents will stop working until you give them the new token. Active HTTP connections will close.");
        h.get_by_label("Replace token").click();
        settle(&mut h, &core);
        let new = core.mcp_token().unwrap();
        assert_ne!(new.secret(), old.secret());
        assert!(rt
            .block_on(crate::mcp::tests::request(address, Some(old.secret())))
            .unwrap()
            .starts_with("HTTP/1.1 401"));
        assert!(rt
            .block_on(crate::mcp::tests::request(address, Some(new.secret())))
            .unwrap()
            .starts_with("HTTP/1.1 200"));
        assert_eq!(h.query_all_by_label(new.secret()).count(), 0);
        rt.block_on(core.stop_mcp());
    }

    #[test]
    fn network_mode_requires_confirmation_and_local_mode_rejects_non_loopback() {
        let (_dir, _rt, core) = setup();
        let mut h = harness(core.clone(), "0.0.0.0:0".into());
        h.run_steps(2);
        toggle(&h);
        h.run_steps(2);
        assert!(core.mcp_status().address.is_none());
        assert!(h.state().error.is_some());
        h.get_by_label("Local network / other machines").click();
        h.run_steps(2);
        h.state_mut().address = "127.0.0.1:0".into();
        toggle(&h);
        h.run_steps(2);
        h.get_by_label("Allow network access");
        assert!(core.mcp_status().address.is_none());
        h.get_by_label("Cancel network access").click();
        h.run_steps(2);
        assert!(core.mcp_status().address.is_none());
    }
}

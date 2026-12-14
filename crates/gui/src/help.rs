use eframe::egui;


const HELP_ID: &str = "brossh-help-open";



pub fn link(ui: &mut egui::Ui) {
    if ui.add(crate::buttons::Button::new(crate::icons::HELP, "Help")).clicked() {
        ui.ctx().data_mut(|d| d.insert_temp(egui::Id::unique(HELP_ID), true));
    }
}


pub fn render(ctx: &egui::Context) {
    let open = ctx
        .data(|d| d.get_temp::<bool>(egui::Id::unique(HELP_ID)).unwrap_or(false));
    if !open {
        return;
    }
    let mut open = true;
    let win = crate::dialogs::Dialog::new("BroSSH — Help")
        .open(&mut open)
        
        .resizable(true)
        .default_width(560.0)
        
        ;
    win.show(ctx, |ui| {
        section(ui, "Getting started", &[
            "A host you save becomes a profile in the left column. Fill in host, user, port and the\nconnection method (SSH, RDP, VNC, serial, Telnet, Mosh), then press Connect.",
            "Double-click a profile row (or select it and press Enter) to connect instantly.",
            "Use the search box and the filters (Failed / Connected / Favourites) to narrow the list.",
        ]);
        section(ui, "Profiles", &[
            "Profiles are stored in the app vault. You can also export a profile to an encrypted .vssh file\nand import it on another machine, or scan a folder for profiles.",
            "Click the star at the end of a row to favourite it. Right-click a row to reorder (Move up / down),\nreveal the profile file on disk, or edit / duplicate / delete.",
            "The small file glyph next to the star means the profile is linked to a .vssh file on disk.",
        ]);
        section(ui, "File manager", &[
            "The SFTP file manager shows the local folder on the left and the remote folder on the right.",
            "Cut / Copy / Paste work in both panes (Ctrl+X / Ctrl+C / Ctrl+V), including the right-click menu.",
            "Use Open with... to hand a local file to your desktop's default or chosen application.",
        ]);
        section(ui, "Keyboard", &[
            "Up / Down — move the selection in the profile list.",
            "Space — toggle favourite on the selected profile.",
            "Enter — connect to the selected profile.",
            "Esc — clear the search/filters, then clear the selection.",
        ]);
        section(ui, "Paired administration with MCP", &[
            "Agent shell commands use the existing terminal for the SSH session. A new terminal opens only when none is available; commands run one at a time and preserve the shell's directory and variables.",
            "Use for agent selects the terminal for subsequent commands. Switching tabs does not change this selection. Commands and output appear live in that terminal.",
            "Stop agent interrupts its terminal work, cancels queued commands and pauses new agent actions. Resume agent is available only in the GUI. Completed changes are not undone.",
            "run_command requires an idle shell prompt. Use write_terminal to interact with an application such as OpenCode. PTY stdout and stderr are returned together.",
        ]);
        section(ui, "Host keys", &[
            "On first connection a server's host key is trusted automatically (trust-on-first-use).",
            "If a known key changes, the GUI asks for confirmation before re-trusting it.",
        ]);
        section(ui, "Settings", &[
            "Grouping, sorting and density of the profile list live in the View menu.",
            "Per-profile connection details (algorithms, timeouts, forwarding, keep-alive) live in each\nprofile's tabs under the connection form.",
        ]);
        crate::dialogs::footer(ui, |ui| { if ui.add(crate::dialogs::secondary("Close")).clicked() { ui.close_kind(egui::UiKind::Window); } });
    });
    if !open {
        ctx.data_mut(|d| d.remove::<bool>(egui::Id::unique(HELP_ID)));
    }
}

fn section(ui: &mut egui::Ui, title: &str, lines: &[&str]) {
    ui.add_space(6.0);
    ui.label(egui::RichText::new(title).strong().size(15.0));
    ui.add_space(2.0);
    for line in lines {
        ui.label(egui::RichText::new(*line).color(ui.visuals().weak_text_color()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{Harness, kittest::Queryable};

    #[test]
    fn help_opens_from_the_link_and_closes_from_the_header() {
        let mut h = Harness::builder().with_size([900.0, 700.0]).build_ui(|ui| {
            crate::theme::install_fonts(ui.ctx());
            link(ui);
            render(ui.ctx());
        });
        h.get_by_label("Help").click(); h.run();
        h.get_by_role_and_label(egui::accesskit::Role::Window, "BroSSH — Help");
        h.get_by_role_and_label(egui::accesskit::Role::Button, "Close dialog").click(); h.run();
        assert!(h.query_by_label("BroSSH — Help").is_none());
    }
}

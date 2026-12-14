


use brossh_control::ControlTarget;
use egui::{Align, Layout, Ui};
use std::sync::{Arc, Mutex};

use crate::{core::Core, theme::Tokens, widgets::group_box};

const UNCONFIGURED: &str = "This build has no configured project URL or update service.";

pub fn ui(ui: &mut Ui, t: &Tokens) {
    ui_inner(ui, t, None);
}

#[derive(Default)]
pub struct UpdateUiState {
    pub info: Option<brossh_control::api::UpdateCheckInfo>,
    pub busy: bool,
    pub error: Option<String>,
}

pub fn ui_with_updates(
    ui: &mut Ui,
    t: &Tokens,
    core: &Arc<Core>,
    feed_url: &mut String,
    state: &Arc<Mutex<UpdateUiState>>,
) {
    ui_inner(ui, t, Some((core, feed_url, state)));
}

type UpdateContext<'a> = (&'a Arc<Core>, &'a mut String, &'a Arc<Mutex<UpdateUiState>>);

fn ui_inner(
    ui: &mut Ui,
    t: &Tokens,
    update: Option<UpdateContext<'_>>,
) {
    ui.horizontal(|ui| {
        ui.label(format!(
            "BroSSH {} - Copyright (C) 2026 BroSSH contributors.",
            env!("CARGO_PKG_VERSION")
        ));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            disabled_link(
                ui,
                "Installed resources",
                "No installed-resource manifest is available.",
            );
        });
    });
    ui.horizontal(|ui| {
        ui.label("Version status:");
        ui.label(format!("{} (local build)", env!("CARGO_PKG_VERSION")));
    });

    ui.add_space(8.0);
    group_box(ui, "Updates", t.card, |ui| match update {
        None => {
            ui.horizontal(|ui| {
                ui.label("Update status:");
                ui.label("Update checking is not configured for this build.");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    disabled_link(ui, "Release notes", UNCONFIGURED);
                });
            });
            ui.label("Last check for updates: Not checked.");
            disabled_link(ui, "Check for updates", UNCONFIGURED);
        }
        Some((core, feed_url, state)) => {
            let feed_label = ui.label("Update manifest URL:").id;
            let changed = ui
                .text_edit_singleline(feed_url)
                .labelled_by(feed_label)
                .changed();
            ui.label("The feed must use HTTPS and return version, AppImage URL, size, SHA-256 and optional release notes.");
            ui.label("SHA-256 checks file integrity; it does not verify who published the update.");
            let (info, busy, error) = {
                let s = state.lock().unwrap_or_else(|e| e.into_inner());
                (s.info.clone(), s.busy, s.error.clone())
            };
            let configured = !feed_url.trim().is_empty();
            if let Some(error) = error {
                ui.colored_label(t.danger, error);
            }
            let status = if !configured {
                "unconfigured"
            } else {
                info.as_ref()
                    .map(|i| i.status.as_str())
                    .unwrap_or("not_checked")
            };
            match status {
                "available" => {
                    let i = info.as_ref().unwrap();
                    ui.label(format!(
                        "Update available: version {} ({} bytes).",
                        i.latest_version.as_deref().unwrap_or("unknown"),
                        i.size.unwrap_or_default()
                    ));
                }
                "up_to_date" => {
                    ui.label("This build is up to date.");
                }
                "failed" => {
                    ui.colored_label(
                        t.danger,
                        format!(
                            "Update check failed: {}",
                            info.as_ref()
                                .and_then(|i| i.reason.as_deref())
                                .unwrap_or("unknown reason")
                        ),
                    );
                }
                "unconfigured" => {
                    ui.label("Update checking is not configured for this build.");
                }
                _ => {
                    ui.label("No update check has run yet.");
                }
            };
            if configured {
                if let Some(i) = &info {
                    if !i.checked_at.is_empty() {
                        ui.label(format!("Last checked: {}", i.checked_at));
                    }
                    if let Some(path) = &i.staged_path {
                        ui.label(format!("Verified update staged at: {path}. Review it and replace the installed AppImage yourself."));
                    }
                    if let Some(url) = &i.changelog_url {
                        ui.hyperlink_to("Release notes", url);
                    }
                }
            }
            let mut trigger_check = false;
            let mut trigger_download = false;
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        configured && !busy,
                        crate::buttons::Button::new(crate::icons::ROTATE, if busy {
                            "Checking…"
                        } else {
                            "Check for updates"
                        }),
                    )
                    .clicked()
                {
                    trigger_check = true;
                }
                if status == "available"
                    && ui
                        .add_enabled(!busy, crate::buttons::Button::new(crate::icons::SHIELD, "Download and verify"))
                        .clicked()
                {
                    trigger_download = true;
                }
            });
            if changed {
                ui.ctx().request_repaint();
            }
            if trigger_check || trigger_download {
                state.lock().unwrap_or_else(|e| e.into_inner()).busy = true;
                let state = state.clone();
                let ctx = ui.ctx().clone();
                let core = core.clone();
                let runtime = core.runtime().clone();
                let command = if trigger_check {
                    brossh_control::Command::CheckForUpdates
                } else {
                    brossh_control::Command::DownloadUpdate
                };
                runtime.spawn(async move {
                    let result = core.execute(command).await;
                    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                    s.busy = false;
                    match audit::observe(result, "gui", "ui_inner", file!(), line!()) {
                        Ok(reply) if trigger_check => {
                            match reply.data.and_then(|v| serde_json::from_value(v).ok()) {
                                Some(info) => {
                                    s.info = Some(info);
                                    s.error = None;
                                }
                                None => {
                                    s.error =
                                        Some("The core returned no update check result.".into())
                                }
                            }
                        }
                        Ok(reply) => match reply.data.and_then(|v| {
                            serde_json::from_value::<brossh_control::api::UpdateDownloadInfo>(v)
                                .ok()
                        }) {
                            Some(download) => {
                                if let Some(info) = &mut s.info {
                                    info.staged_path = Some(download.staged_path);
                                }
                            }
                            None => {
                                s.error = Some("The core returned no staged update path.".into())
                            }
                        },
                        Err(e) => {
                            s.error = Some(format!("Update request failed: {e}"));
                            if trigger_check {
                                s.info = None;
                            }
                        }
                    }
                    ctx.request_repaint();
                });
            }
        }
    });

    ui.add_space(8.0);
    group_box(ui, "Activation", t.card, |ui| {
        ui.label("No activation is required. BroSSH is free and open source.");
        ui.label("Project license: MIT.");
        disabled_link(
            ui,
            "Enter activation code",
            "BroSSH does not use activation codes.",
        );
    });

    ui.add_space(8.0);
    group_box(ui, "Profile documents", t.card, |ui| {
        ui.label("File type registration runs automatically; an existing default application is preserved.");
        if ui.add(crate::buttons::Button::new(crate::icons::CHECK, "Make BroSSH the default for .vssh files")).clicked()
        {
            crate::profile_association::start(true);
        }
        ui.label("The registration result is written to the application log.");
    });

    ui.add_space(8.0);
    group_box(ui, "Icons", t.card, |ui| {
        
        ui.horizontal(|ui| {
            ui.label("Terminal toolbar icons: Font Awesome Free 6.7.2 by Fonticons, Inc.");
            ui.hyperlink_to("fontawesome.com", "https://fontawesome.com/");
        });
        ui.horizontal(|ui| {
            ui.label("Icons licensed under");
            ui.hyperlink_to("CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/");
        });
    });

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label("For support, visit:");
        ui.label("No project support URL is configured.");
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            crate::help::link(ui);
        });
    });
}

fn disabled_link(ui: &mut Ui, label: &str, reason: &str) {
    ui.add_enabled(false, crate::buttons::Button::new(crate::icons::EXTERNAL, label))
        .on_disabled_hover_text(reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::{
        kittest::{NodeT, Queryable},
        Harness,
    };

    #[test]
    fn about_shows_project_facts_and_disables_unconfigured_actions() {
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 440.0])
            .build_ui(|ui| {
                crate::theme::install_fonts(ui.ctx());
                let theme = Tokens::get(ui.ctx());
                super::ui(ui, &theme);
            });
        harness.run();
        harness.get_by_label("BroSSH 0.1.0 - Copyright (C) 2026 BroSSH contributors.");
        harness.get_by_label("No activation is required. BroSSH is free and open source.");
        harness.get_by_label("Project license: MIT.");
        harness.get_by_label("Terminal toolbar icons: Font Awesome Free 6.7.2 by Fonticons, Inc.");
        harness.get_by_label("fontawesome.com");
        harness.get_by_label("CC BY 4.0");
        for label in [
            "Installed resources",
            "Release notes",
            "Check for updates",
            "Enter activation code",
        ] {
            assert!(
                harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        assert!(!harness.get_by_label("Help").accesskit_node().is_disabled());
    }

    #[test]
    fn configured_update_check_runs_from_about_and_shows_feed_failure() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let core = crate::core::Core::new(
            crate::paths::Paths::under(dir.path()),
            rt.handle().clone(),
            std::sync::mpsc::channel().0,
        )
        .unwrap();
        let mut settings = core.app_settings();
        settings.update_feed_url = "https://127.0.0.1:1/manifest.json".into();
        core.update_app_settings(settings).unwrap();
        let state = Arc::new(Mutex::new(UpdateUiState::default()));
        let feed = "https://127.0.0.1:1/manifest.json".to_string();
        let mut harness = Harness::builder()
            .with_accessibility_check(false)
            .with_size([760.0, 440.0])
            .build_ui_state(
                {
                    let core = core.clone();
                    move |ui, (feed, state): &mut (String, Arc<Mutex<UpdateUiState>>)| {
                        crate::theme::install_fonts(ui.ctx());
                        super::ui_with_updates(ui, &Tokens::get(ui.ctx()), &core, feed, state);
                    }
                },
                (feed, state.clone()),
            );
        harness.run();
        harness.get_by_label("Check for updates").click();
        for _ in 0..40 {
            harness.run();
            if !state.lock().unwrap().busy {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let state = state.lock().unwrap();
        assert_eq!(state.info.as_ref().unwrap().status, "failed");
        assert!(state.info.as_ref().unwrap().reason.is_some());
    }
}

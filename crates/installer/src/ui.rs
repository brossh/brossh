use eframe::egui::{self, Color32, RichText};
use installer::{elevate, perform_install, Plan, Screen, Wizard, SCREENS};

const AMBER: Color32 = Color32::from_rgb(228, 172, 105);
const MUTED: Color32 = Color32::from_rgb(157, 177, 190);
#[derive(Clone, Debug)]
enum InstallState {
    Idle,
    Running,
    Done(Result<(), String>),
}

pub struct InstallerApp {
    wizard: Wizard,
    mug: egui::TextureHandle,
    install: InstallState,
    rx: Option<std::sync::mpsc::Receiver<Result<(), String>>>,
    progress: Option<std::sync::Arc<std::sync::Mutex<f32>>>,
}

impl InstallerApp {
    pub fn new(ctx: &egui::Context) -> Result<Self, image::ImageError> {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(19, 26, 34);
        visuals.window_fill = visuals.panel_fill;
        visuals.selection.bg_fill = Color32::from_rgb(113, 74, 44);
        visuals.selection.stroke.color = AMBER;
        ctx.set_visuals(visuals);
        ctx.global_style_mut(|style| {
            style.spacing.item_spacing = egui::vec2(12.0, 14.0);
            style.spacing.button_padding = egui::vec2(18.0, 10.0);
        });
        let image =
            image::load_from_memory(include_bytes!("../../../assets/brossh-512.png"))?.into_rgba8();
        let pixels = egui::ColorImage::from_rgba_unmultiplied(
            [image.width() as usize, image.height() as usize],
            image.as_raw(),
        );
        Ok(Self {
            wizard: Wizard::default(),
            mug: ctx.load_texture("brossh-mug", pixels, egui::TextureOptions::LINEAR),
            install: InstallState::Idle,
            rx: None,
            progress: None,
        })
    }

    fn start_install(&mut self) {
        let plan = self.wizard.plan.clone();
        let progress = std::sync::Arc::new(std::sync::Mutex::new(0.0f32));
        let progress_worker = progress.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = do_install(&plan, progress_worker);
            let _ = tx.send(result);
        });
        self.rx = Some(rx);
        self.progress = Some(progress);
        self.install = InstallState::Running;
    }

    fn poll_install(&mut self) {
        if let InstallState::Running = self.install {
            if let Some(progress) = &self.progress {
                let p = *progress.lock().unwrap();
                if p > self.wizard.progress {
                    self.wizard.progress = p;
                }
            }
            if let Some(rx) = &self.rx {
                if let Ok(result) = rx.try_recv() {
                    
                    self.wizard.progress = 1.0;
                    self.install = InstallState::Done(result);
                }
            }
        }
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        self.poll_install();
        egui::Panel::left("steps")
            .exact_size(215.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(13, 20, 27))
                    .inner_margin(24.0),
            )
            .show(ui, |ui| {
                ui.add_space(12.0);
                ui.label(RichText::new("BroSSH").size(30.0).strong().color(AMBER));
                ui.label(RichText::new("SETUP").size(11.0).color(MUTED));
                ui.add_space(35.0);
                for (index, screen) in SCREENS.iter().enumerate() {
                    let active = *screen == self.wizard.screen();
                    ui.label(
                        RichText::new(format!("{:02}   {}", index + 1, screen.title()))
                            .size(15.0)
                            .color(if active { AMBER } else { MUTED }),
                    );
                }
            });
        egui::Panel::bottom("navigation")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(13, 20, 27))
                    .inner_margin(18.0),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.wizard.screen() == Screen::Finish {
                            if ui.button("Finish").clicked() {
                                if self.wizard.plan.launch_on_finish {
                                    launch_brossh(&self.wizard.plan);
                                }
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        } else {
                            let label = match self.wizard.screen() {
                                Screen::Elevation => "Install",
                                Screen::Progress => match self.install {
                                    InstallState::Running => "Working...",
                                    _ => "Next >",
                                },
                                _ => "Next >",
                            };
                            if ui
                                .add_enabled(
                                    self.wizard.can_next()
                                        && !matches!(self.install, InstallState::Running),
                                    egui::Button::new(label),
                                )
                                .clicked()
                            {
                                if self.wizard.screen() == Screen::Elevation {
                                    self.start_install();
                                    self.wizard.next();
                                } else {
                                    self.wizard.next();
                                }
                            }
                        }
                        if ui
                            .add_enabled(
                                self.wizard.step() > 0
                                    && !matches!(self.install, InstallState::Running),
                                egui::Button::new("< Back"),
                            )
                            .clicked()
                        {
                            self.wizard.back();
                        }
                    });
                });
            });
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(28.0))
            .show(ui, |ui| {
                ui.heading(self.wizard.screen().title());
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| self.content(ui));
            });
    }

    fn content(&mut self, ui: &mut egui::Ui) {
        match self.wizard.screen() {
            Screen::Welcome => {
                ui.vertical_centered(|ui| {
                    ui.image((self.mug.id(), egui::vec2(200.0, 200.0)));
                    ui.label(RichText::new("BroSSH").size(48.0).strong());
                    ui.label(RichText::new("Your terminal. Your next connection.").color(MUTED));
                    ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
                });
                ui.add_space(18.0);
                ui.label(
                    RichText::new("This installer deploys the BroSSH client suite.")
                        .size(16.0)
                        .strong(),
                );
                ui.label("The BroSSH GUI and CLI are installed on this workstation.");
            }
            Screen::License => {
                egui::ScrollArea::vertical()
                    .id_salt("license")
                    .max_height(295.0)
                    .show(ui, |ui| {
                        ui.label("Review the installation terms before continuing.");
                    });
                ui.separator();
                ui.checkbox(&mut self.wizard.accepted, "I accept the license terms");
            }
            Screen::Location => {
                ui.label("Choose the install directory.");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.wizard.plan.location)
                            .desired_width(360.0),
                    );
                    if ui.button("Browse...").clicked() {
                        if let Some(path) = rfd::FileDialog::new().pick_folder() {
                            self.wizard.plan.location = path.to_string_lossy().into_owned();
                        }
                    }
                });
                if !self.wizard.can_next() {
                    ui.colored_label(AMBER, "Enter an absolute directory path.");
                }
            }
            Screen::Options => {
                ui.label("Setup options.");
                ui.checkbox(
                    &mut self.wizard.plan.desktop_shortcut,
                    "Create a desktop shortcut",
                );
                ui.checkbox(
                    &mut self.wizard.plan.menu_entry,
                    "Add an applications-menu entry",
                );
                ui.checkbox(
                    &mut self.wizard.plan.path_symlink,
                    "Add PATH symlink /usr/local/bin/brossh",
                );
                ui.checkbox(
                    &mut self.wizard.plan.launch_on_finish,
                    "Launch BroSSH on finish",
                );
            }
            Screen::Elevation => {
                ui.label(
                    RichText::new("Administrator rights")
                        .size(24.0)
                        .color(AMBER),
                );
                ui.label(format!("Destination: {}", self.wizard.plan.location));
                if elevate(&self.wizard.plan) {
                    ui.label("You have the rights to write to this destination.");
                } else {
                    ui.label("This destination requires administrator rights.");
                    ui.add_space(6.0);
                    ui.label("Re-run this installer with administrator rights (sudo) to continue.");
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Install copies the client binaries.").color(MUTED));
            }
            Screen::Progress => match &self.install {
                InstallState::Idle => {
                    ui.label("Ready. Click Back then Install to begin.");
                }
                InstallState::Running => {
                    ui.label("Installing BroSSH...");
                    ui.add(
                        egui::ProgressBar::new(self.wizard.progress)
                            .show_percentage()
                            .animate(true),
                    );
                    ui.add(egui::Spinner::new().size(28.0).color(AMBER));
                }
                InstallState::Done(Ok(())) => {
                    ui.label(RichText::new("Install complete").size(22.0).color(AMBER));
                    ui.label("BroSSH was installed successfully.");
                }
                InstallState::Done(Err(e)) => {
                    ui.label(
                        RichText::new("Install failed")
                            .size(22.0)
                            .color(Color32::RED),
                    );
                    ui.label(e);
                }
            },
            Screen::Finish => {
                ui.image((self.mug.id(), egui::vec2(150.0, 150.0)));
                ui.label(RichText::new("Setup complete").size(30.0).color(AMBER));
                match &self.install {
                    InstallState::Done(Ok(())) => {
                        ui.label("BroSSH is ready.");
                    }
                    InstallState::Done(Err(e)) => {
                        ui.colored_label(Color32::RED, format!("Install did not complete: {e}"));
                    }
                    _ => {
                        ui.label("Nothing was installed.");
                    }
                }
                ui.checkbox(&mut self.wizard.plan.launch_on_finish, "Launch BroSSH");
            }
        }
    }
}

fn do_install(plan: &Plan, _progress: std::sync::Arc<std::sync::Mutex<f32>>) -> Result<(), String> {
    perform_install(plan)
}

fn launch_brossh(plan: &Plan) {
    let bin = Path::new(&plan.location).join("bin/brossh-gui");
    let _ = std::process::Command::new(&bin)
        .spawn()
        .map_err(|e| eprintln!("launch {}: {e}", bin.display()));
}

use std::path::Path;

impl eframe::App for InstallerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

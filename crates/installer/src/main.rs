#[cfg(feature = "gui")]
mod ui;

use installer::{dry_run, perform_install, Plan};
use std::process::ExitCode;

const USAGE: &str = "\
usage: brossh-installer [--dry-run | --install [--location PATH]]
  --dry-run     print the install plan and exit
  --install     perform the install (also used headless under sudo)
  --location    absolute install directory (default /opt/brossh)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return run_gui();
    }
    match args[0].as_str() {
        "--dry-run" => {
            print!("{}", dry_run(&Plan::default()));
            ExitCode::SUCCESS
        }
        "--install" => run_install(&args[1..]),
        "-h" | "--help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_install(args: &[String]) -> ExitCode {
    let mut plan = Plan::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--location" => {
                i += 1;
                plan.location = match args.get(i) {
                    Some(loc) => loc.clone(),
                    None => {
                        eprintln!("--location needs a path");
                        return ExitCode::from(2);
                    }
                };
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    match perform_install(&plan) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("install failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_gui() -> ExitCode {
    #[cfg(feature = "gui")]
    {
        let options = eframe::NativeOptions {
            viewport: eframe::egui::ViewportBuilder::default()
                .with_title("BroSSH Installer")
                .with_app_id("io.github.brossh.Installer")
                .with_inner_size([920.0, 640.0])
                .with_min_inner_size([820.0, 600.0]),
            ..Default::default()
        };
        match eframe::run_native(
            "BroSSH Installer",
            options,
            Box::new(|cc| Ok(Box::new(ui::InstallerApp::new(&cc.egui_ctx)?))),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("could not open the installer: {error}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(feature = "gui"))]
    {
        eprintln!("this build has no GUI — use --install or --dry-run");
        ExitCode::FAILURE
    }
}

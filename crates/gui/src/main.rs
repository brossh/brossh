











use std::io::{BufRead, IsTerminal};
use std::process::ExitCode;
use std::sync::Arc;

use brossh_control::{self as control, Command, ControlClient, ControlTarget};
use brossh_gui::app::{product_title, BrosshApp, APP_ID};
use brossh_gui::core::{Core, UiEvent};
use brossh_gui::paths::Paths;

const USAGE: &str = "usage: brossh-gui [FILE.vssh | --headless | --integrate] | ctrl <command> [profile] | ctrl --json '<command>'";

fn main() -> ExitCode {
    #[cfg(all(feature = "smb", target_os = "linux"))]
    if let Err(error) = brossh_gui::samba_modules::configure_appimage() {
        eprintln!("Could not initialize packaged Samba modules: {error}");
        return ExitCode::FAILURE;
    }
    audit::initialize(false);
    let _diagnostics = audit::Shutdown;
    brossh_mcp::transport::init_logging();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("ctrl") => ctrl(&args[1..]),
        Some("--headless") => run(true, Vec::new()),
        Some("--integrate") => match audit::observe(
            brossh_gui::profile_association::integrate(),
            "gui",
            "main",
            file!(),
            line!(),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(reason) => {
                eprintln!("Profile association: {reason}");
                ExitCode::FAILURE
            }
        },
        Some("-h" | "--help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        None => run(false, Vec::new()),
        Some(path) if !path.starts_with('-') => {
            run(false, args.iter().map(std::path::PathBuf::from).collect())
        }
        Some(other) => {
            eprintln!("unknown argument '{other}'\n{USAGE}");
            ExitCode::from(2)
        }
    }
}


fn parse_ctrl(args: &[String]) -> Result<Command, String> {
    audit::observe(
        match args {
            [flag, json] if flag == "--json" => {
                let body = format!(r#"{{"id":0,"command":{json}}}"#);
                audit::observe(
                    control::parse_request(body.as_bytes())
                        .map(|r| r.command)
                        .map_err(|(_, e)| e.to_string()),
                    "gui",
                    "parse_ctrl",
                    file!(),
                    line!(),
                )
            }
            [name, rest @ ..] => {
                let kind = audit::observe(
                    control::kind_from_name(name).ok_or_else(|| {
                        format!(
                            "unknown command '{name}' (one of: {})",
                            control::kinds().join(", ")
                        )
                    }),
                    "gui",
                    "parse_ctrl",
                    file!(),
                    line!(),
                )?;
                let mut obj = serde_json::Map::new();
                obj.insert("kind".into(), kind.into());
                match rest {
                    [] => {}
                    [profile] => {
                        obj.insert("profile".into(), profile.clone().into());
                    }
                    _ => {
                        return audit::observe(
                            Err(format!(
                                "'{name}' takes at most one argument; use --json for others"
                            )),
                            "gui",
                            "parse_ctrl",
                            file!(),
                            line!(),
                        )
                    }
                }
                let body = serde_json::json!({ "id": 0, "command": obj }).to_string();
                audit::observe(
                    control::parse_request(body.as_bytes())
                        .map(|r| r.command)
                        .map_err(|(_, e)| e.to_string()),
                    "gui",
                    "parse_ctrl",
                    file!(),
                    line!(),
                )
            }
            [] => audit::observe(Err(USAGE.into()), "gui", "parse_ctrl", file!(), line!()),
        },
        "gui",
        "parse_ctrl",
        file!(),
        line!(),
    )
}

fn ctrl(args: &[String]) -> ExitCode {
    let command = match audit::observe(parse_ctrl(args), "gui", "ctrl", file!(), line!()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let Some(paths) = Paths::from_env() else {
        eprintln!("neither XDG_RUNTIME_DIR nor HOME is set");
        return ExitCode::FAILURE;
    };
    let rt = match audit::observe(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "gui",
        "ctrl",
        file!(),
        line!(),
    ) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("could not start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let client = ControlClient::new(paths.control_socket).with_application("brossh-gui");
    match audit::observe(
        rt.block_on(client.execute(command)),
        "gui",
        "ctrl",
        file!(),
        line!(),
    ) {
        Ok(reply) => {
            if let Some(d) = reply.detail {
                println!("{d}");
            }
            if let Some(data) = reply.data {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).unwrap_or_default()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(headless: bool, documents: Vec<std::path::PathBuf>) -> ExitCode {
    if !headless {
        brossh_gui::profile_association::start(false);
    }
    let documents: Vec<_> = documents
        .into_iter()
        .map(|p| std::path::absolute(&p).unwrap_or(p))
        .collect();
    let Some(paths) = Paths::from_env() else {
        eprintln!("neither XDG_RUNTIME_DIR nor HOME is set");
        return ExitCode::FAILURE;
    };
    let rt = match audit::observe(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("brossh-core")
            // Large async command frames also need this budget when launched from KDE.
            .thread_stack_size(16 * 1024 * 1024)
            .build(),
        "gui",
        "run",
        file!(),
        line!(),
    ) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("could not start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };


    let listener = match audit::observe(
        rt.block_on(control::bind(&paths.control_socket)),
        "gui",
        "run",
        file!(),
        line!(),
    ) {
        Ok(l) => l,
        Err(control::SocketError::AlreadyRunning(path)) => {
            if headless {
                eprintln!("a brossh core is already running ({})", path.display());
                return ExitCode::FAILURE;
            }
            let r = rt.block_on(async {
                let client = ControlClient::new(&path).with_application("brossh-gui");
                let mut reply = audit::observe(
                    client.execute(Command::OpenControlPanel).await,
                    "gui",
                    "run",
                    file!(),
                    line!(),
                )?;
                for document in &documents {
                    reply = audit::observe(
                        client
                            .execute(Command::OpenProfileFile {
                                path: document.display().to_string(),
                            })
                            .await,
                        "gui",
                        "run",
                        file!(),
                        line!(),
                    )?;
                }
                Ok::<_, String>(reply)
            });
            return match audit::observe(r, "gui", "run", file!(), line!()) {
                Ok(_) => {
                    eprintln!("brossh is already running; raised its window");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("brossh is already running but did not answer: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        Err(e) => {
            eprintln!("control socket: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (tx, rx) = std::sync::mpsc::channel();
    let core = match audit::observe(
        Core::new(paths.clone(), rt.handle().clone(), tx),
        "gui",
        "run",
        file!(),
        line!(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    rt.spawn(control::serve(listener, core.clone()));
    for document in documents {
        if let Err(e) = audit::observe(
            rt.block_on(core.execute(Command::OpenProfileFile {
                path: document.display().to_string(),
            })),
            "gui",
            "run",
            file!(),
            line!(),
        ) {
            core.error(e);
        }
    }
    log::info!("control socket at {}", paths.control_socket.display());


    rt.block_on(core.start_saved_mcp());

    let code = if headless {
        headless_main(&rt, core.clone(), rx)
    } else {
        window_main(core.clone(), rx)
    };
    rt.block_on(core.stop_mcp());
    let _ = std::fs::remove_file(&paths.control_socket);
    code
}

fn headless_main(
    rt: &tokio::runtime::Runtime,
    core: Arc<Core>,
    rx: std::sync::mpsc::Receiver<UiEvent>,
) -> ExitCode {
    if std::io::stdin().is_terminal() {
        eprint!("master password: ");
    }
    let mut line = zeroize::Zeroizing::new(String::new());
    if let Err(e) = audit::observe(
        std::io::stdin().lock().read_line(&mut line),
        "gui",
        "headless_main",
        file!(),
        line!(),
    ) {
        eprintln!("could not read the master password: {e}");
        return ExitCode::FAILURE;
    }
    let master = line.trim_end_matches(['\r', '\n']);
    if let Err(e) = audit::observe(
        core.unlock(master.as_bytes()),
        "gui",
        "headless_main",
        file!(),
        line!(),
    ) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    log::info!("vault unlocked; serving control commands (send `exit` to stop)");

    loop {
        match rx.recv() {
            Ok(UiEvent::Quit) | Err(_) => break,
            Ok(UiEvent::Notice { text, error: true }) => log::warn!("{text}"),
            Ok(UiEvent::Notice { text, .. }) => log::info!("{text}"),
            Ok(other) => log::debug!("(headless) {other:?}"),
        }
    }
    rt.block_on(core.disconnect_all());
    ExitCode::SUCCESS
}

fn window_main(core: Arc<Core>, rx: std::sync::mpsc::Receiver<UiEvent>) -> ExitCode {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(product_title())
            .with_app_id(APP_ID)

            .with_inner_size([800.0, 620.0])
            .with_min_inner_size([760.0, 560.0]),
        ..Default::default()
    };
    let result = eframe::run_native(
        "brossh",
        options,
        Box::new(move |cc| {
            core.attach(cc.egui_ctx.clone());
            Ok(Box::new(BrosshApp::new(core, rx)))
        }),
    );
    match audit::observe(result, "gui", "window_main", file!(), line!()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("could not open the window: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn ctrl_accepts_reference_and_snake_spellings() {
        assert_eq!(
            parse_ctrl(&s(&["newTerminal", "prod-web"])),
            Ok(Command::NewTerminal {
                profile: "prod-web".into()
            })
        );
        assert_eq!(
            parse_ctrl(&s(&["open_control_panel"])),
            Ok(Command::OpenControlPanel)
        );
        assert_eq!(
            parse_ctrl(&s(&["list-profiles"])),
            Ok(Command::ListProfiles)
        );
        assert!(parse_ctrl(&s(&["login"])).is_err(), "login needs a profile");
        assert!(parse_ctrl(&s(&["exit", "x"])).is_err());
        assert!(parse_ctrl(&s(&["reboot"])).is_err());
        assert!(matches!(
            parse_ctrl(&s(&[
                "--json",
                r#"{"kind":"run_command","profile":"p","command":"id"}"#
            ])),
            Ok(Command::RunCommand { .. })
        ));
    }
}

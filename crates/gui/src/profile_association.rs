
use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const ID: &str = "io.github.brossh.BroSSH.desktop";
const MIME: &str = "application/x-brossh-profile";
const DESKTOP: &str = include_str!("../../../packaging/linux/io.github.brossh.BroSSH.desktop");
const XML: &[u8] = include_bytes!("../../../packaging/linux/io.github.brossh.BroSSH.xml");
const ICON: &[u8] = include_bytes!("../../../packaging/linux/io.github.brossh.BroSSH.png");
static TEMPORARY_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Clone)]
struct Location {
    data: PathBuf,
    config: PathBuf,
    executable: PathBuf,
}
impl Location {
    fn from_env() -> Result<Self, String> {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let directory = |variable: &str, fallback: &str| {
            std::env::var_os(variable)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .or_else(|| home.as_ref().map(|home| home.join(fallback)))
                .ok_or_else(|| format!("neither {variable} nor HOME is available"))
        };
        let executable = audit::observe(
            std::env::var_os("APPIMAGE")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute() && path.is_file())
                .or_else(|| std::env::current_exe().ok())
                .ok_or("cannot locate executable"),
            "profile",
            "from_env",
            file!(),
            line!(),
        )?;
        audit::observe(
            Ok(Self {
                data: audit::observe(
                    directory("XDG_DATA_HOME", ".local/share"),
                    "profile",
                    "from_env",
                    file!(),
                    line!(),
                )?,
                config: audit::observe(
                    directory("XDG_CONFIG_HOME", ".config"),
                    "profile",
                    "from_env",
                    file!(),
                    line!(),
                )?,
                executable,
            }),
            "profile",
            "from_env",
            file!(),
            line!(),
        )
    }
}



pub fn start(force_default: bool) {
    if let Err(error) = audit::observe(
        std::thread::Builder::new()
            .name("profile-association".into())
            .spawn(move || {
                run_worker(Location::from_env(), force_default);
            }),
        "profile",
        "start",
        file!(),
        line!(),
    ) {
        log::warn!("Profile association: could not start registration worker: {error}");
    }
}



pub fn integrate() -> Result<(), String> {
    let location = audit::observe(
        Location::from_env(),
        "profile",
        "integrate",
        file!(),
        line!(),
    )?;
    let report = audit::observe(
        register(&location, true, &mut |program, args| {
            desktop_command(&location, program, args)
        }),
        "profile",
        "integrate",
        file!(),
        line!(),
    )?;
    log::info!("Profile association: {}", report.summary);
    audit::observe(
        if report.errors.is_empty() {
            Ok(())
        } else {
            audit::observe(
                Err(report.errors.join("; ")),
                "profile",
                "integrate",
                file!(),
                line!(),
            )
        },
        "profile",
        "integrate",
        file!(),
        line!(),
    )
}

fn run_worker(location: Result<Location, String>, force: bool) {
    let result = location.and_then(|location| {
        let mut runner =
            |program: &str, arguments: &[OsString]| desktop_command(&location, program, arguments);
        register(&location, force, &mut runner)
    });
    match audit::observe(result, "profile", "run_worker", file!(), line!()) {
        Ok(report) if report.errors.is_empty() => {
            log::info!("Profile association: {}", report.summary)
        }
        Ok(report) => log::warn!(
            "Profile association: {}; {}",
            report.summary,
            report.errors.join("; ")
        ),
        Err(reason) => log::warn!("Profile association: registration unavailable: {reason}"),
    }
}

fn desktop_command(
    location: &Location,
    program: &str,
    arguments: &[OsString],
) -> Result<String, String> {
    let mut child = audit::observe(
        audit::observe(
            Command::new(program)
                .args(arguments)
                .env("XDG_DATA_HOME", &location.data)
                .env("XDG_CONFIG_HOME", &location.config)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|error| format!("{program}: {error}")),
            "profile",
            "desktop_command",
            file!(),
            line!(),
        ),
        "profile",
        "desktop_command",
        file!(),
        line!(),
    )?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                    let output = audit::observe(
                        audit::observe(
                            child
                                .wait_with_output()
                                .map_err(|error| format!("{program}: {error}")),
                            "profile",
                            "desktop_command",
                            file!(),
                            line!(),
                        ),
                        "profile",
                        "desktop_command",
                        file!(),
                        line!(),
                    )?;
                    return if status.success() {
                        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
                    } else {
                        audit::observe(
                            Err(format!("{program}: exited {status}")),
                            "profile",
                            "desktop_command",
                            file!(),
                            line!(),
                        )
                    };
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return audit::observe(
                        Err(
                            match audit::observe(
                                result,
                                "profile",
                                "desktop_command",
                                file!(),
                                line!(),
                            ) {
                                Err(error) => format!("{program}: {error}"),
                                _ => format!("{program}: timed out"),
                            },
                        ),
                        "profile",
                        "desktop_command",
                        file!(),
                        line!(),
                    );
                }
            }
        }
    }

struct Report {
    summary: String,
    errors: Vec<String>,
}

fn register(
    location: &Location,
    force: bool,
    run: &mut impl FnMut(&str, &[OsString]) -> Result<String, String>,
) -> Result<Report, String> {
    
    
    let handler = audit::observe(
        run("xdg-mime", &["query".into(), "default".into(), MIME.into()]),
        "profile",
        "register",
        file!(),
        line!(),
    )?;
    let path = audit::observe(
        location
            .executable
            .to_str()
            .ok_or("executable path is not UTF-8"),
        "profile",
        "register",
        file!(),
        line!(),
    )?;
    if path.chars().any(char::is_control) {
        return audit::observe(
            Err("executable path contains control characters".into()),
            "profile",
            "register",
            file!(),
            line!(),
        );
    }
    
    let mut quoted = String::new();
    for character in path.chars() {
        if matches!(character, '"' | '\\' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    
    
    
    let prefix = if path.contains('%') {
        "/usr/bin/env -- "
    } else {
        ""
    };
    let exec = format!(
        "Exec={prefix}\"{}\" %f",
        quoted.replace('\\', "\\\\").replace('%', "%%")
    );
    let desktop = DESKTOP
        .lines()
        .filter(|line| !line.starts_with("TryExec="))
        .map(|line| {
            if line.starts_with("Exec=") {
                exec.as_str()
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let applications = location.data.join("applications");
    let mime = location.data.join("mime");
    let desktop_changed = audit::observe(
        audit::observe(
            write_if_changed(&applications.join(ID), desktop.as_bytes())
                .map_err(|e| format!("desktop entry: {e}")),
            "profile",
            "register",
            file!(),
            line!(),
        ),
        "profile",
        "register",
        file!(),
        line!(),
    )?;
    let mime_changed = audit::observe(
        audit::observe(
            write_if_changed(&mime.join("packages/io.github.brossh.BroSSH.xml"), XML)
                .map_err(|e| format!("MIME definition: {e}")),
            "profile",
            "register",
            file!(),
            line!(),
        ),
        "profile",
        "register",
        file!(),
        line!(),
    )?;
    let icon_changed = audit::observe(
        audit::observe(
            write_if_changed(
                &location
                    .data
                    .join("icons/hicolor/256x256/apps/io.github.brossh.BroSSH.png"),
                ICON,
            )
            .map_err(|e| format!("icon: {e}")),
            "profile",
            "register",
            file!(),
            line!(),
        ),
        "profile",
        "register",
        file!(),
        line!(),
    )?;
    let mut errors = Vec::new();
    if mime_changed {
        if let Err(reason) = audit::observe(
            run("update-mime-database", &[mime.into_os_string()]),
            "profile",
            "register",
            file!(),
            line!(),
        ) {
            errors.push(reason);
        }
    }
    if desktop_changed {
        if let Err(reason) = audit::observe(
            run("update-desktop-database", &[applications.into_os_string()]),
            "profile",
            "register",
            file!(),
            line!(),
        ) {
            errors.push(reason);
        }
    }
    let summary = if handler == ID {
        "BroSSH is already the default".to_owned()
    } else if handler.is_empty() || force {
        audit::observe(
            audit::observe(
                fs::create_dir_all(&location.config)
                    .map_err(|e| format!("association settings: {e}")),
                "profile",
                "register",
                file!(),
                line!(),
            ),
            "profile",
            "register",
            file!(),
            line!(),
        )?;
        match audit::observe(
            run("xdg-mime", &["default".into(), ID.into(), MIME.into()]),
            "profile",
            "register",
            file!(),
            line!(),
        ) {
            Ok(_) => {
                if force {
                    format!(
                        "explicitly selected BroSSH (previous handler: {})",
                        if handler.is_empty() { "none" } else { &handler }
                    )
                } else {
                    "no existing handler; selected BroSSH".into()
                }
            }
            Err(reason) => {
                errors.push(reason);
                "could not select BroSSH as default".into()
            }
        }
    } else {
        format!("preserved existing handler {handler}")
    };
    audit::observe(
        Ok(Report {
            summary: format!(
                "{summary}; {}",
                if desktop_changed || mime_changed || icon_changed {
                    "registered changed files"
                } else {
                    "registration unchanged"
                }
            ),
            errors,
        }),
        "profile",
        "register",
        file!(),
        line!(),
    )
}

fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    match audit::observe(
        fs::read(path),
        "profile",
        "write_if_changed",
        file!(),
        line!(),
    ) {
        Ok(existing) if existing == bytes => return Ok(false),
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => {
            return audit::observe(Err(error), "profile", "write_if_changed", file!(), line!())
        }
    }
    let parent = audit::observe(
        path.parent()
            .ok_or_else(|| io::Error::other("missing parent directory")),
        "profile",
        "write_if_changed",
        file!(),
        line!(),
    )?;
    audit::observe(
        fs::create_dir_all(parent),
        "profile",
        "write_if_changed",
        file!(),
        line!(),
    )?;
    
    
    use std::io::Write;
    let temporary = parent.join(format!(
        ".brossh-{}-{}",
        std::process::id(),
        TEMPORARY_SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = audit::observe(
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary),
            "profile",
            "write_if_changed",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.write_all(bytes),
            "profile",
            "write_if_changed",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.sync_all(),
            "profile",
            "write_if_changed",
            file!(),
            line!(),
        )?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    audit::observe(
        result.map(|_| true),
        "profile",
        "write_if_changed",
        file!(),
        line!(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn location(root: &Path) -> Location {
        Location {
            data: root.join("data"),
            config: root.join("config"),
            executable: root.join("Vault SSH.AppImage"),
        }
    }
    #[test]
    fn second_registration_changes_no_files_or_caches() {
        let root = tempfile::tempdir().unwrap();
        let location = location(root.path());
        let mut handler = String::new();
        let mut calls = Vec::new();
        let mut runner = |program: &str, args: &[OsString]| {
            calls.push((program.to_owned(), args.to_vec()));
            if program == "xdg-mime" && args[0] == "query" {
                return Ok(handler.clone());
            }
            if program == "xdg-mime" {
                handler = ID.into();
            }
            Ok(String::new())
        };
        let first = register(&location, false, &mut runner).unwrap();
        assert!(first.errors.is_empty());
        drop(runner);
        let files = [
            location.data.join("applications").join(ID),
            location
                .data
                .join("mime/packages/io.github.brossh.BroSSH.xml"),
            location
                .data
                .join("icons/hicolor/256x256/apps/io.github.brossh.BroSSH.png"),
        ];
        let before: Vec<_> = files
            .iter()
            .map(|file| {
                let m = fs::metadata(file).unwrap();
                (m.modified().unwrap(), fs::read(file).unwrap())
            })
            .collect();
        assert!(calls
            .iter()
            .any(|(program, _)| program == "update-mime-database"));
        assert!(calls
            .iter()
            .any(|(program, _)| program == "update-desktop-database"));
        calls.clear();
        let second = register(&location, false, &mut |program, args| {
            calls.push((program.to_owned(), args.to_vec()));
            Ok(ID.into())
        })
        .unwrap();
        assert!(second.summary.contains("unchanged"));
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "xdg-mime");
        assert_eq!(calls[0].1[0], "query");
        for (file, (modified, bytes)) in files.iter().zip(before) {
            assert_eq!(fs::metadata(file).unwrap().modified().unwrap(), modified);
            assert_eq!(fs::read(file).unwrap(), bytes);
        }
    }
    #[test]
    fn preserves_other_handler_until_explicitly_forced() {
        let root = tempfile::tempdir().unwrap();
        let location = location(root.path());
        let mut set_default = 0;
        for force in [false, true] {
            let report = register(&location, force, &mut |program, args| {
                if program == "xdg-mime" && args[0] == "query" {
                    return Ok("other.desktop".into());
                }
                if program == "xdg-mime" {
                    set_default += 1;
                }
                Ok(String::new())
            })
            .unwrap();
            assert!(report.summary.contains(if force {
                "explicitly selected"
            } else {
                "preserved existing"
            }));
        }
        assert_eq!(set_default, 1);
    }
    #[test]
    fn registration_failure_is_swallowed_by_startup_worker() {
        let root = tempfile::tempdir().unwrap();
        let mut location = location(root.path());
        fs::write(&location.data, b"not a directory").unwrap();
        assert!(register(&location, false, &mut |_, _| Ok(String::new())).is_err());
        
        
        std::thread::spawn(move || run_worker(Ok(location), false))
            .join()
            .unwrap();
        location = super::tests::location(root.path());
        assert_eq!(fs::read(&location.data).unwrap(), b"not a directory");
    }

    #[test]
    fn real_xdg_tools_register_magic_and_default_in_isolated_directories() {
        let root = tempfile::tempdir().unwrap();
        let location = location(root.path());
        fs::copy("/bin/true", &location.executable).unwrap();
        let mut runner =
            |program: &str, args: &[OsString]| desktop_command(&location, program, args);
        let report = register(&location, true, &mut runner).unwrap();
        
        
        assert!(
            report
                .errors
                .iter()
                .all(|error| error.starts_with("update-desktop-database:")),
            "{:?}",
            report.errors
        );
        assert_eq!(
            runner("xdg-mime", &["query".into(), "default".into(), MIME.into()]).unwrap(),
            ID
        );
        let document = root.path().join("without-extension");
        fs::write(&document, b"VSSHPF\0\0\x01\0payload").unwrap();
        assert_eq!(
            runner(
                "xdg-mime",
                &["query".into(), "filetype".into(), document.into_os_string()]
            )
            .unwrap(),
            MIME
        );
        let second = register(&location, false, &mut runner).unwrap();
        assert!(second.errors.is_empty());
        assert!(second.summary.contains("unchanged"));
    }

    #[test]
    fn missing_cache_utilities_do_not_abort_default_selection() {
        let root = tempfile::tempdir().unwrap();
        let location = location(root.path());
        let mut selected = false;
        let report = register(&location, false, &mut |program, args| {
            if program.starts_with("update-") {
                return Err(format!("{program}: not installed"));
            }
            if args[0] == "default" {
                selected = true;
            }
            Ok(String::new())
        })
        .unwrap();
        assert!(selected);
        assert_eq!(report.errors.len(), 2);
    }

    #[test]
    fn desktop_launch_preserves_document_and_special_executable_path() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let mut location = location(root.path());
        location.executable = root
            .path()
            .join("Vault $SSH % \"quoted\" `name` \\.AppImage");
        fs::write(
            &location.executable,
            b"#!/bin/sh\nprintf '%s\\n' \"$@\" > \"${0}.launched\"\n",
        )
        .unwrap();
        fs::set_permissions(&location.executable, fs::Permissions::from_mode(0o755)).unwrap();
        let mut runner =
            |program: &str, args: &[OsString]| desktop_command(&location, program, args);
        register(&location, true, &mut runner).unwrap();
        let document = root.path().join("copied profile.vssh");
        fs::write(&document, b"VSSHPF\0\0").unwrap();
        runner(
            "gio",
            &[
                "launch".into(),
                location.data.join("applications").join(ID).into_os_string(),
                document.clone().into_os_string(),
            ],
        )
        .unwrap();
        let launched = PathBuf::from(format!("{}.launched", location.executable.display()));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !launched.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            fs::read_to_string(launched).unwrap(),
            format!("{}\n", document.display())
        );
    }
}

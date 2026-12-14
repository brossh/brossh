
use crate::{self as control, Command, ControlClient, ControlTarget};
use std::process::ExitCode;
const USAGE: &str = "usage: brossh-ctrl <command> [profile] | --json '<command object>'\nkey secrets are read from stdin: generate_key NAME ALGORITHM, import_key NAME FORMAT PATH, unlock_key ID, change_key_passphrase ID";


pub fn run_ctrl(args: Vec<String>) -> ExitCode {
    audit::initialize(false);
    let _diagnostics = audit::Shutdown;
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        println!("{USAGE}\ncommands: {}", control::kinds().join(", "));
        return ExitCode::SUCCESS;
    }
    ctrl(&args)
}


fn parse_ctrl(args: &[String]) -> Result<Command, String> {
    audit::observe(
        match args {
            [profiles, dedupe] if profiles == "profiles" && dedupe == "dedupe" => {
                Ok(Command::DedupeProfiles { dry_run: false })
            }
            [profiles, dedupe, flag]
                if profiles == "profiles" && dedupe == "dedupe" && flag == "--dry-run" =>
            {
                Ok(Command::DedupeProfiles { dry_run: true })
            }
            [flag, json] if flag == "--json" => {
                let body = format!(r#"{{"id":0,"command":{json}}}"#);
                audit::observe(
                    control::parse_request(body.as_bytes())
                        .map(|r| r.command)
                        .map_err(|(_, e)| e.to_string()),
                    "control",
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
                    "control",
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
                            "control",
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
                    "control",
                    "parse_ctrl",
                    file!(),
                    line!(),
                )
            }
            [] => audit::observe(Err(USAGE.into()), "control", "parse_ctrl", file!(), line!()),
        },
        "control",
        "parse_ctrl",
        file!(),
        line!(),
    )
}

fn ctrl(args: &[String]) -> ExitCode {
    let command = match audit::observe(parse_secret_ctrl(args), "control", "ctrl", file!(), line!())
    {
        Ok(Some(command)) => command,
        Ok(None) => match audit::observe(parse_ctrl(args), "control", "ctrl", file!(), line!()) {
            Ok(command) => command,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        },
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let Ok(socket) = control::default_socket_path() else {
        eprintln!("neither XDG_RUNTIME_DIR nor HOME is set");
        return ExitCode::FAILURE;
    };
    let rt = match audit::observe(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "control",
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
    let client = ControlClient::new(socket).with_application("brossh-ctrl");
    match audit::observe(
        rt.block_on(client.execute(command)),
        "control",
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


fn parse_secret_ctrl(args: &[String]) -> Result<Option<Command>, String> {
    audit::observe(
        parse_secret_ctrl_from(args, std::io::stdin().lock()),
        "control",
        "parse_secret_ctrl",
        file!(),
        line!(),
    )
}

fn parse_secret_ctrl_from(
    args: &[String],
    mut stdin: impl std::io::BufRead,
) -> Result<Option<Command>, String> {
    use std::io::Read;
    let Some(kind) = args.first().map(String::as_str) else {
        return Ok(None);
    };
    if !matches!(
        kind,
        "generate_key" | "import_key" | "unlock_key" | "change_key_passphrase"
    ) {
        return Ok(None);
    }
    let mut read_secret = || -> Result<String, String> {
        let mut value = String::new();
        audit::observe(
            audit::observe(
                stdin.read_line(&mut value).map_err(|e| e.to_string()),
                "control",
                "parse_secret_ctrl_from",
                file!(),
                line!(),
            ),
            "control",
            "parse_secret_ctrl_from",
            file!(),
            line!(),
        )?;
        while value.ends_with(['\n', '\r']) {
            value.pop();
        }
        Ok(value)
    };
    let secret = control::api::WriteOnlySecret::new;
    let command =
        match (kind, &args[1..]) {
            ("generate_key", [name, algorithm]) => Command::GenerateKey {
                name: name.clone(),
                algorithm: match algorithm.as_str() {
                    "ed25519" => control::KeyAlgorithm::Ed25519,
                    "rsa2048" => control::KeyAlgorithm::Rsa2048,
                    "rsa3072" => control::KeyAlgorithm::Rsa3072,
                    "rsa4096" => control::KeyAlgorithm::Rsa4096,
                    "ecdsa-p256" => control::KeyAlgorithm::EcdsaP256,
                    _ => return audit::observe(
                        Err(
                            "algorithm must be ed25519, rsa2048, rsa3072, rsa4096, or ecdsa-p256"
                                .into(),
                        ),
                        "control",
                        "parse_secret_ctrl_from",
                        file!(),
                        line!(),
                    ),
                },
                comment: None,
                passphrase: Some(secret(audit::observe(
                    read_secret(),
                    "control",
                    "parse_secret_ctrl_from",
                    file!(),
                    line!(),
                )?)),
            },
            ("import_key", [name, format, path]) => {
                let mut private_key = String::new();
                audit::observe(
                    audit::observe(
                        std::fs::File::open(path)
                            .and_then(|f| f.take(1024 * 1024).read_to_string(&mut private_key))
                            .map_err(|e| format!("{path}: {e}")),
                        "control",
                        "parse_secret_ctrl_from",
                        file!(),
                        line!(),
                    ),
                    "control",
                    "parse_secret_ctrl_from",
                    file!(),
                    line!(),
                )?;
                Command::ImportKey {
                    name: name.clone(),
                    format: match format.as_str() {
                        "openssh" => control::PrivateKeyFormat::OpenSsh,
                        "putty" => control::PrivateKeyFormat::Putty,
                        _ => {
                            return audit::observe(
                                Err("format must be openssh or putty".into()),
                                "control",
                                "parse_secret_ctrl_from",
                                file!(),
                                line!(),
                            )
                        }
                    },
                    private_key: secret(std::mem::take(&mut private_key)),
                    passphrase: Some(secret(audit::observe(
                        read_secret(),
                        "control",
                        "parse_secret_ctrl_from",
                        file!(),
                        line!(),
                    )?)),
                }
            }
            ("unlock_key", [id]) => Command::UnlockKey {
                id: id.clone(),
                passphrase: secret(audit::observe(
                    read_secret(),
                    "control",
                    "parse_secret_ctrl_from",
                    file!(),
                    line!(),
                )?),
            },
            ("change_key_passphrase", [id]) => Command::ChangeKeyPassphrase {
                id: id.clone(),
                current_passphrase: Some(secret(audit::observe(
                    read_secret(),
                    "control",
                    "parse_secret_ctrl_from",
                    file!(),
                    line!(),
                )?)),
                new_passphrase: Some(secret(audit::observe(
                    read_secret(),
                    "control",
                    "parse_secret_ctrl_from",
                    file!(),
                    line!(),
                )?)),
            },
            _ => {
                return audit::observe(
                    Err(USAGE.into()),
                    "control",
                    "parse_secret_ctrl_from",
                    file!(),
                    line!(),
                )
            }
        };
    audit::observe(
        Ok(Some(command)),
        "control",
        "parse_secret_ctrl_from",
        file!(),
        line!(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn profile_dedupe_requires_an_explicit_verb_and_supports_dry_run() {
        assert_eq!(
            parse_ctrl(&s(&["profiles", "dedupe", "--dry-run"])),
            Ok(Command::DedupeProfiles { dry_run: true })
        );
        assert_eq!(
            parse_ctrl(&s(&["profiles", "dedupe"])),
            Ok(Command::DedupeProfiles { dry_run: false })
        );
        assert!(parse_ctrl(&s(&["profiles", "dedupe", "--unknown"])).is_err());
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
        assert!(matches!(
            parse_ctrl(&s(&[
                "--json",
                r#"{"kind":"export_private_key","id":"k1","path":"/tmp/key.ppk","format":"putty","passphrase":"not-logged"}"#
            ])),
            Ok(Command::ExportPrivateKey {
                format: control::PrivateKeyFormat::Putty,
                ..
            })
        ));
        assert_eq!(
            parse_ctrl(&s(&[
                "--json",
                r#"{"kind":"clear_profile_password","name":"prod-web"}"#
            ])),
            Ok(Command::ClearProfilePassword {
                name: "prod-web".into()
            })
        );
    }

    #[test]
    fn key_secret_commands_read_from_stdin_and_redact_debug() {
        let command = parse_secret_ctrl_from(
            &s(&["change_key_passphrase", "key:1"]),
            std::io::Cursor::new("old-secret\nnew-secret\n"),
        )
        .expect("parse")
        .expect("key operation");
        assert!(matches!(&command,
            Command::ChangeKeyPassphrase { id, current_passphrase: Some(old), new_passphrase: Some(new) }
            if id == "key:1" && old.expose() == "old-secret" && new.expose() == "new-secret"
        ));
        let debug = format!("{command:?}");
        assert!(!debug.contains("old-secret") && !debug.contains("new-secret"));
    }
}

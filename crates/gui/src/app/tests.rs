    use super::*;
    use crate::paths::Paths;
    use brossh_control::ControlTarget;

    #[test]
    fn cd_command_quotes_remote_paths() {
        assert_eq!(cd_command("/a b/o'ne"), "cd '/a b/o'\\''ne'");
        assert_eq!(cd_command("/"), "cd '/'");
    }

    fn split_serial(text: &str) -> Option<(String, String)> {
        split_serial_paste(text)
    }

    fn pair(device: &str, config: &str) -> Option<(String, String)> {
        Some((device.into(), config.into()))
    }

    #[test]
    fn serial_paste_splits_device_and_config() {
        assert_eq!(split_serial_paste("/dev/ttyUSB0,115200,8,N,1"), pair("/dev/ttyUSB0", "115200,8,N,1"));
        assert_eq!(split_serial_paste(" COM3 , 9600 "), pair("COM3", "9600"));
        assert_eq!(split_serial_paste("/dev/ttyUSB0"), None);
        assert_eq!(split_serial_paste(",9600"), None);
        assert_eq!(split_serial_paste("COM3,"), None);
        assert_eq!(split_serial_paste("hello world, again"), None);
    }

    #[test]
    fn serial_paste_reads_terminal_program_commands() {
        assert_eq!(split_serial("screen /dev/ttyUSB0 115200"), pair("/dev/ttyUSB0", "115200"));
        assert_eq!(split_serial("COM3 115200 8N1"), pair("COM3", "115200,8,N,1"));
        assert_eq!(split_serial("screen /dev/ttyS0 9600,cs8"), pair("/dev/ttyS0", "9600"));
        assert_eq!(split_serial("minicom -D /dev/ttyACM0 -b 57600"), pair("/dev/ttyACM0", "57600"));
        assert_eq!(split_serial("picocom -b 115200 -f h /dev/ttyUSB1"), pair("/dev/ttyUSB1", "115200,8,N,1,hardware"));
        assert_eq!(split_serial("cu -l /dev/cuaU0 -s 38400"), pair("/dev/cuaU0", "38400"));
        assert_eq!(split_serial("plink -serial COM4 -sercfg 115200,8,n,1,N"), pair("COM4", "115200,8,N,1,none"));
        assert_eq!(split_serial("tio -b 115200 /dev/ttyUSB0"), pair("/dev/ttyUSB0", "115200"));
        assert_eq!(split_serial("screen /dev/ttyUSB0"), None);
        assert_eq!(split_serial("deploy 3 servers at 115200 speed"), None);
        assert_eq!(split_serial("COMMIT 115200"), None);
    }

    #[test]
    fn serial_config_is_completed_before_connect() {
        for (typed, want) in [
            ("9600", "9600,8,N,1,none"),
            ("115200,8,N,1", "115200,8,N,1,none"),
            ("115200 7E1", "115200,7,E,1,none"),
            ("19200,8,N,1,hardware", "19200,8,N,1,hardware"),
            ("", ""),
        ] {
            assert_eq!(complete_serial_config(typed), want, "{typed:?}");
            if !want.is_empty() {
                assert!(want.parse::<brossh_serial::Config>().is_ok(), "{want}");
            }
        }
    }

    #[test]
    fn serial_dialog_paste_replaces_the_untouched_default_config() {
        let (_dir, _rt, mut app) = app();
        app.serial_dialog = Some(SerialDialog { path: String::new(), config: SERIAL_DEFAULT_CONFIG.into() });
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.serial_dialog_ui(&ui.ctx().clone()), app);
        harness.run();
        harness.event(egui::Event::Paste("screen /dev/ttyUSB0 115200".into()));
        harness.run();
        let dialog = harness.state().serial_dialog.as_ref().expect("dialog");
        assert_eq!(dialog.path, "/dev/ttyUSB0");
        assert_eq!(dialog.config, "115200");
    }

    #[test]
    fn telnet_dialog_paste_replaces_the_default_port() {
        let (_dir, _rt, mut app) = app();
        app.telnet_dialog = Some(TelnetDialog { host: String::new(), port: "23".into() });
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.telnet_dialog_ui(&ui.ctx().clone()), app);
        harness.run();
        harness.event(egui::Event::Paste("telnet://switch01.lan:2323".into()));
        harness.run();
        let dialog = harness.state().telnet_dialog.as_ref().expect("dialog");
        assert_eq!(dialog.host, "switch01.lan");
        assert_eq!(dialog.port, "2323");
    }

    #[test]
    fn rdp_uri_pasted_on_login_tab_switches_and_fills_rdp() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(
                |ui, app: &mut BrosshApp| {
                    let tokens = Tokens::get(ui.ctx());
                    app.tab_body(ui, &tokens);
                },
                app,
            );
        harness.run();
        harness.event(egui::Event::Paste("rdp://CORP\\alice@desk.lan:3390".into()));
        harness.run();
        assert!(harness.state().form.host.is_empty());
        assert!(harness.query_by_label("That looks like RDP — switch to the RDP tab?").is_some());
        harness.get_by_label("Switch to RDP").click();
        harness.run();
        let state = harness.state();
        assert_eq!(state.tab, EditorTab::Rdp);
        assert_eq!(state.form.preferences.rdp.computer, "desk.lan:3390");
        assert_eq!(state.form.preferences.rdp.username, "alice");
        assert_eq!(state.form.preferences.rdp.domain, "CORP");
        assert!(state.form.paste_switch.is_none());
    }

    #[test]
    fn telnet_uri_pasted_on_login_tab_opens_telnet_dialog() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(
                |ui, app: &mut BrosshApp| {
                    let tokens = Tokens::get(ui.ctx());
                    app.tab_body(ui, &tokens);
                },
                app,
            );
        harness.run();
        harness.event(egui::Event::Paste("telnet://switch01.lan:2323".into()));
        harness.run();
        harness.get_by_label("Switch to Telnet").click();
        harness.run();
        let dialog = harness.state().telnet_dialog.as_ref().expect("dialog");
        assert_eq!(dialog.host, "switch01.lan");
        assert_eq!(dialog.port, "2323");
    }

    fn app() -> (tempfile::TempDir, tokio::runtime::Runtime, BrosshApp) {
        let dir = tempfile::tempdir().expect("tempdir");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("rt");
        let (tx, rx) = std::sync::mpsc::channel();
        let core = Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("core");
        (dir, rt, BrosshApp::new(core, rx))
    }

    #[test]
    fn agent_approval_window_rejects_with_a_reason() {
        use brossh_control::{api, Command};
        use brossh_control::events::{as_client_from, Origin};
        use egui_kittest::{kittest::Queryable, Harness};
        let (_dir, rt, app) = app();
        app.core.unlock(b"approval-ui-test").unwrap();
        let port = rt.block_on(ssh_transport::testing::spawn_server());
        let profile = Profile {
            certificate: None, name: "approval-ui".into(), host: "127.0.0.1".into(), port,
            user: "tester".into(), auth_method: AuthMethod::Password, secret_id: None,
            forwarding: vec![], terminal: Default::default(),
        };
        app.core.save_profile(profile, Some(ssh_transport::testing::PASSWORD), None).unwrap();
        let live = rt.block_on(app.core.login("approval-ui", Some(HostKeyPolicy::TrustOnFirstUse))).unwrap();
        let proposal = Command::ProposeAction { session_id: live.id,
            action: api::AgentAction::RemoveFile { path: "/tmp/reviewed-file".into() },
            reason: "cleanup".into(), rollback: None };
        let reply = rt.block_on(as_client_from("ui-test", Origin::mcp("test"), app.core.execute(proposal))).unwrap().unwrap();
        let proposed: api::AgentActionInfo = serde_json::from_value(reply.data.unwrap()).unwrap();
        let mut h = Harness::builder().with_size([1000.0, 800.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.run();
        h.get_by_label("Reason for rejection (optional)").focus();
        h.run();
        h.get_by_label("Reason for rejection (optional)").type_text("not authorized");
        h.run();
        assert_eq!(h.state().agent_rejection_reason, "not authorized");
        h.get_by_label("Reject").click();
        h.run();
        let request = Command::GetAction { action_id: proposed.action_id, wait_seconds: None };
        let reply = rt.block_on(as_client_from("ui-test", Origin::mcp("test"), h.state().core.execute(request))).unwrap().unwrap();
        let result: api::AgentActionInfo = serde_json::from_value(reply.data.unwrap()).unwrap();
        assert_eq!(result.status, "rejected");
        assert_eq!(result.rejection_reason.as_deref(), Some("not authorized"));
        assert!(result.result.is_none() && result.message.contains("REJECTED") && result.message.contains("not authorized"));
    }

    #[test]
    fn webdav_dialog_is_accessible_and_validates_url() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").unwrap();
        let mut harness = login_harness(app);
        harness.get_by_label("Open remote filesystem").click();
        harness.run_steps(3);
        assert!(harness.state().webdav_dialog.is_some(), "Remote files button did not open the dialog");
        harness.get_by_label("URL").type_text("https://user:password@example.test/");
        harness.run();
        harness.get_by_label("Connect").click();
        harness.run();
        assert!(harness.query_by_label("Enter an HTTP(S) URL without credentials, query or fragment, or a supported FTPS/SMB/S3 URL.").is_some());
        assert!(harness.state().webdav_dialog.is_some());
        harness.get_by_label("Cancel").click();
        harness.run();
        assert!(harness.state().webdav_dialog.is_none());
    }

    #[test]
    fn login_password_keeps_focus_after_first_character() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(
                |ui, app: &mut BrosshApp| {
                    let tokens = Tokens::get(ui.ctx());
                    app.tab_body(ui, &tokens);
                },
                app,
            );
        harness.run();
        harness.get_by_label("Password").click();
        harness.run();
        for ch in ["a", "b", "c"] {
            harness.event(egui::Event::Text(ch.into()));
            harness.run();
        }
        assert_eq!(harness.state().form.password, "abc");
    }

    #[test]
    fn editor_updates_and_rename_keep_id_bump_revision_and_move_owned_data() {
        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        app.form.name = "original".into();
        app.form.host = "127.0.0.1".into();
        app.form.user = "vsshtest".into();
        app.form.password = "first-password".into();
        app.form.preferences.notes = "keep my preferences".into();
        app.commit_form().unwrap();
        let initial = app.core.profile_infos().unwrap()[0].clone();
        let mut revision = initial.revision;
        for change in 0..4 {
            match change {
                0 => app.form.port = "22023".into(),
                1 => app.form.password = "second-password".into(),
                2 => app.form.cols += 1,
                _ => app.form.name = "renamed".into(),
            }
            app.commit_form().unwrap();
            let profiles = app.core.profile_infos().unwrap();
            assert_eq!(profiles.len(), 1);
            assert_eq!(profiles[0].id, initial.id);
            assert!(profiles[0].revision > revision);
            revision = profiles[0].revision;
        }
        assert_eq!(app.form.original.as_deref(), Some("renamed"));
        assert!(app.core.profile("original").is_err());
        assert!(app.core.get_profile_preferences("original").is_err());
        assert_eq!(
            app.core.get_profile_preferences("renamed").unwrap().1.notes,
            "keep my preferences"
        );
        assert!(!app.core.has_stored_password("original"));
        assert!(app.core.has_stored_password("renamed"));
        app.commit_form().unwrap();
        assert_eq!(app.core.profile_infos().unwrap()[0].revision, revision);
    }

    #[test]
    fn fresh_host_alias_updates_one_stable_profile() {
        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        app.form.host = "127.0.0.01".into();
        app.form.user = "vsshtest".into();
        app.form.port = "22022".into();
        let name = app.commit_form().unwrap();
        let before = app.core.profile_infos().unwrap()[0].clone();
        app.form = ProfileForm::new(&app.settings);
        app.form.host = "127.0.0.1".into();
        app.form.user = "vsshtest".into();
        app.form.port = "22022".into();
        assert_eq!(app.commit_form().unwrap(), name);
        app.commit_form().unwrap();
        let profiles = app.core.profile_infos().unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, before.id);
        assert!(profiles[0].revision > before.revision);
    }

    #[test]
    fn fresh_form_reuses_identity_and_reports_name_conflicts() {
        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        app.form.host = "example.test".into();
        app.form.user = "operator".into();
        app.commit_form().unwrap();
        let revision = app.core.get_profile_preferences("example.test").unwrap().0;
        let profile_revision = app.core.profile_infos().unwrap()[0].revision;
        app.form = ProfileForm::new(&app.settings);
        app.form.host = "example.test".into();
        app.form.user = "operator".into();
        app.commit_form().unwrap();
        assert!(
            app.core.profile_infos().unwrap()[0].revision > profile_revision,
            "saving the same identity advances its revision"
        );
        app.form = ProfileForm::new(&app.settings);
        app.form.host = "example.test".into();
        app.form.user = "operator".into();
        app.form.cols += 1;
        assert_eq!(app.stored_name(), "example.test");
        app.commit_form().unwrap();
        app.commit_form().unwrap();
        assert_eq!(app.core.profiles().unwrap().len(), 1);
        assert!(app.core.get_profile_preferences("example.test").unwrap().0 > revision);
        assert!(app.core.profile_infos().unwrap()[0].revision > profile_revision);
        app.form = ProfileForm::new(&app.settings);
        app.form.host = "other.test".into();
        app.form.user = "operator".into();
        app.form.name = "example.test".into();
        assert_eq!(app.stored_name(), "example.test");
        assert!(app
            .login_blocker()
            .unwrap()
            .contains("different host identity"));
        assert!(app.commit_form().is_err());
        assert!(app.form.error.as_deref().unwrap().contains("example.test"));
        assert_eq!(app.core.profiles().unwrap().len(), 1);
        let mut duplicate = app.core.profile("example.test").unwrap();
        duplicate.name = "accidental copy".into();
        let updated = app.core.write_profile(duplicate, None, None).unwrap();
        assert_eq!(updated.id, app.core.profile_infos().unwrap()[0].id);
        assert_eq!(updated.profile.name, "accidental copy");
        app.reload_profiles();
        app.form.name.clear();
        app.form.host = "example.test".into();
        assert_eq!(app.commit_form().unwrap(), "accidental copy");
        assert_eq!(app.core.profiles().unwrap().len(), 1);
    }

    #[test]
    fn log_filters_compose_case_insensitive_and_remain_view_state() {
        let (_dir, _rt, mut state) = app();
        state.log(LogLevel::Info, "Connected to Prod-DB");
        state.log(LogLevel::Warning, "Retrying Prod-DB");
        state.log(LogLevel::Error, "Bad password");
        state.log_filter_text = "prod-db".into();
        state.log_levels = [false, true, true];

        let visible: Vec<_> = state
            .log
            .iter()
            .filter(|entry| state.log_entry_visible(entry))
            .collect();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].text, "Retrying Prod-DB");
        assert_eq!(state.log.len() - visible.len(), 3);


        let (_other_dir, _other_rt, reopened) = app();
        assert!(reopened.log_filter_text.is_empty());
        assert_eq!(reopened.log_levels, [true; 3]);
    }

    #[test]
    fn profile_column_formats_successful_and_failed_attempt_outcomes() {
        assert_eq!(
            profile_attempt_result_label(vault_core::ProfileAttemptOutcome::Connected),
            "Result: connected"
        );
        assert_eq!(
            profile_attempt_result_label(vault_core::ProfileAttemptOutcome::AuthenticationRejected),
            "Result: authentication rejected"
        );
        assert_eq!(
            profile_attempt_result_label(vault_core::ProfileAttemptOutcome::HostKeyRejected),
            "Result: host key rejected"
        );
        assert_eq!(
            profile_attempt_result_label(vault_core::ProfileAttemptOutcome::TransportFailed),
            "Result: connection failed"
        );
        assert_eq!(
            profile_attempt_result_label(vault_core::ProfileAttemptOutcome::Cancelled),
            "Result: cancelled"
        );
    }

    #[test]
    fn park_rows_use_stable_profile_identity_tags_and_operator_order() {
        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        app.core
            .save_profile(
                Profile {
                    certificate: None,
                    name: "production-db".into(),
                    host: "db01.example.test".into(),
                    port: 2222,
                    user: "operator".into(),
                    auth_method: AuthMethod::Agent,
                    secret_id: None,
                    forwarding: vec![],
                    terminal: TerminalPreferences::default(),
                },
                None,
                None,
            )
            .expect("save profile");
        let (revision, mut preferences) =
            app.core.get_profile_preferences("production-db").unwrap();
        preferences.park.tag = Some("production".into());
        app.core
            .save_profile_preferences("production-db", revision, &preferences)
            .unwrap();
        app.reload_profiles();

        let row = app
            .park_rows
            .iter()
            .find(|row| row.profile_name == "production-db")
            .expect("park row");
        assert_eq!(row.host, "db01.example.test");
        assert_eq!(row.port, 2222);
        assert_eq!(row.tag.as_deref(), Some("production"));
        assert!(!row.favourite);
        assert_eq!(row.order, 0);
        assert_eq!(
            app.park_index.matching_ids(
                &app.park_rows,
                &crate::server_park::ParkFilter {
                    text: "OPERATOR".into(),
                    ..Default::default()
                }
            ),
            vec![row.id.as_str()]
        );
    }

    #[test]
    fn flat_park_defaults_to_plain_named_rows_in_operator_order() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        for name in ["zeta", "alpha", "middle"] {
            app.core
                .save_profile(
                    Profile {
                        certificate: None,
                        name: name.into(),
                        host: format!("{name}.test"),
                        port: 22,
                        user: "operator".into(),
                        auth_method: AuthMethod::Agent,
                        secret_id: None,
                        forwarding: vec![],
                        terminal: TerminalPreferences::default(),
                    },
                    None,
                    None,
                )
                .unwrap();
        }
        app.reload_profiles();
        assert_eq!(
            app.settings.server_park.grouping,
            crate::settings::ParkGrouping::Flat
        );
        assert_eq!(
            app.settings.server_park.density,
            crate::settings::ParkDensity::Compact
        );

        for row in &mut app.park_rows {
            row.order = if row.profile_name == "zeta" { 0 } else { 1 };
        }
        app.park_index.rebuild(&app.park_rows);
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(
                |ui, app: &mut BrosshApp| {
                    if !app.fonts_installed {
                        app.apply_theme(ui.ctx());
                        return;
                    }
                    let tokens = Tokens::get(ui.ctx());
                    let ctx = ui.ctx().clone();
                    ui.horizontal(|ui| app.profile_view_menus(ui));
                    app.park_header(ui);
                    app.park_list(ui, &tokens, &ctx);
                },
                app,
            );
        harness.run();
        harness.get_by_label("3 profiles");
        for chrome in [
            "Search hosts, users, tags, profiles",
            "Failed",
            "Connected",
            "Favourites",
            "Select all matching",
        ] {
            assert!(
                harness.query_by_label(chrome).is_none(),
                "unexpected Flat-mode chrome: {chrome}"
            );
        }
        harness.get_by_label("New");
        harness.get_by_label("Import");
        assert!(harness.query_by_label("Showing 3 of 3 hosts").is_none());
        assert!(harness
            .query_by_label("Collapse group Hosts, 3 hosts, Idle")
            .is_none());
        assert!(harness.query_by_label("Add favorite").is_none());
        assert!(harness.query_by_label("Not tried").is_none());
        let y = |name: &str| {
            harness.get_by_label(&format!("Idle: {name}.test operator@{name}.test:22, profile {name}, Not tried, tag untagged, not favorite")).rect().min.y
        };
        assert!(y("zeta") < y("alpha"));
        assert!(y("alpha") < y("middle"));
        harness.key_press(egui::Key::ArrowDown);
        harness.run();
        let zeta_id = harness
            .state()
            .park_rows
            .iter()
            .find(|row| row.profile_name == "zeta")
            .unwrap()
            .id
            .clone();
        assert_eq!(
            harness.state().park_selection.active.as_deref(),
            Some(zeta_id.as_str())
        );
        assert_eq!(harness.state().park_selection.selected.len(), 1);
        let alpha_label =
            "Idle: alpha.test operator@alpha.test:22, profile alpha, Not tried, tag untagged, not favorite";
        let alpha_rect = harness.get_by_label(alpha_label).rect();
        assert!(
            alpha_rect.width() > 500.0,
            "Flat list item spans its row: {alpha_rect:?}"
        );
        assert_eq!(alpha_rect.height(), 26.0);
        let name_cell = harness.get_by_label("alpha").rect();
        let host_cell = harness.get_by_label("alpha.test:22").rect();
        assert!((name_cell.center().y - host_cell.center().y).abs() < 1.0);
        let other_host = harness.get_by_label("middle.test:22").rect();
        assert!((host_cell.left() - other_host.left()).abs() < 1.0);

        let blank_space = egui::pos2(alpha_rect.right() - 4.0, alpha_rect.center().y);
        harness.event(egui::Event::PointerMoved(blank_space));
        for pressed in [true, false] {
            harness.event(egui::Event::PointerButton {
                pos: blank_space,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::default(),
            });
        }
        harness.run();
        let alpha_id = harness
            .state()
            .park_rows
            .iter()
            .find(|row| row.profile_name == "alpha")
            .unwrap()
            .id
            .clone();
        assert_eq!(
            harness.state().park_selection.active.as_deref(),
            Some(alpha_id.as_str()),
            "clicking empty space at the row edge selects the full Flat row"
        );

        let long_host = "long-host-".repeat(40);
        let long_name = "long-profile-".repeat(40);
        let row = harness
            .state_mut()
            .park_rows
            .iter_mut()
            .find(|row| row.id == alpha_id)
            .unwrap();
        row.host = long_host.clone();
        row.profile_name = long_name.clone();
        row.user = "long-user-".repeat(40);
        harness.run();
        let long_cell = harness.get_by_label(&format!("{long_host}:22")).rect();
        let long_title = harness.get_by_label(&long_name).rect();
        assert!(long_cell.height() <= 18.0);
        assert!(long_title.height() <= 18.0);
        assert!(long_title.right() <= long_cell.left() + 1.0);
        assert!(long_cell.right() <= alpha_rect.right());
        assert!((long_cell.center().y - long_title.center().y).abs() < 1.0);
        harness.get_by_label("View").click();
        harness.run();
        harness.get_by_label("Flat");
        harness.get_by_label("Tag");
        harness.get_by_label("Hostname prefix");
    }

    #[test]
    fn park_window_filters_rows_prunes_selection_and_opens_selected_export() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        for (name, host, tag) in [
            ("alpha", "alpha.example.test", "production"),
            ("beta", "beta.example.test", "production"),
            ("gamma", "gamma.example.test", "lab"),
        ] {
            app.core
                .save_profile(
                    Profile {
                        certificate: None,
                        name: name.into(),
                        host: host.into(),
                        port: 22,
                        user: "operator".into(),
                        auth_method: AuthMethod::Agent,
                        secret_id: None,
                        forwarding: vec![],
                        terminal: TerminalPreferences::default(),
                    },
                    None,
                    None,
                )
                .expect("save profile");
            let (revision, mut preferences) = app.core.get_profile_preferences(name).unwrap();
            preferences.park.tag = Some(tag.into());
            app.core
                .save_profile_preferences(name, revision, &preferences)
                .unwrap();
        }
        app.reload_profiles();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        harness.state_mut().settings.server_park.grouping = crate::settings::ParkGrouping::Tag;
        harness.state_mut().settings.server_park.density = crate::settings::ParkDensity::Compact;
        harness.run();
        harness.get_by_label("Showing 3 of 3 hosts");
        harness.get_by_label("Idle: alpha.example.test operator@alpha.example.test:22, profile alpha, Not tried, tag production, not favorite");
        harness
            .get_by_label("Idle: alpha.example.test operator@alpha.example.test:22, profile alpha, Not tried, tag production, not favorite")
            .hover();
        harness.run();

        assert!(harness.query_by_label("Open terminal").is_none());
        assert!(harness.query_by_label("Open SFTP").is_none());

        harness
            .get_by_label("Collapse group production, 2 hosts, Idle")
            .click();
        harness.run();
        assert!(harness
            .query_all_by(|node| node
                .label()
                .or(node.value())
                .is_some_and(|value| value.contains("profile beta")))
            .next()
            .is_none());

        harness.get_by_label("Select all matching").click();
        harness.run();
        assert_eq!(harness.state().park_selection.selected.len(), 3);
        harness
            .get_by_label("Expand group production, 2 hosts, Idle")
            .click();
        harness.run();
        harness.get_by_label("Export selected");
        harness.get_by_label("Export selected").click();
        harness.run();
        match harness
            .state()
            .profile_dialog
            .as_ref()
            .expect("export dialog")
        {
            ProfileDialog::Bundles {
                export_names: Some(names),
                ..
            } => assert_eq!(names.len(), 3),
            _ => panic!("unexpected dialog opened for selected profile export"),
        }
        harness.state_mut().profile_dialog = None;

        harness
            .get_by_label("Search hosts, users, tags, profiles")
            .click();
        harness.run();
        harness
            .get_by_label("Search hosts, users, tags, profiles")
            .type_text("beta");
        harness.run();
        assert_eq!(harness.state().park_selection.selected.len(), 1);
        harness.get_by_label("Showing 1 of 3 hosts");
        assert_eq!(
            harness
                .state()
                .park_selection
                .selected
                .iter()
                .next()
                .unwrap(),
            &harness
                .state()
                .park_rows
                .iter()
                .find(|row| row.profile_name == "beta")
                .unwrap()
                .id
        );
    }

    #[test]
    fn park_bulk_delete_continues_after_one_stale_host_and_reports_it() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        for name in ["stale", "beta", "gamma"] {
            app.core
                .save_profile(
                    Profile {
                        certificate: None,
                        name: name.into(),
                        host: format!("{name}.example.test"),
                        port: 22,
                        user: "operator".into(),
                        auth_method: AuthMethod::Agent,
                        secret_id: None,
                        forwarding: vec![],
                        terminal: TerminalPreferences::default(),
                    },
                    None,
                    None,
                )
                .expect("save profile");
        }
        app.reload_profiles();
        app.settings.server_park.grouping = crate::settings::ParkGrouping::Tag;
        app.save_settings();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();


        harness.state_mut().park_rows[0].profile_name = "stale".into();
        let rows = harness.state().park_rows.clone();
        harness.state_mut().park_index.rebuild(&rows);
        harness.run();
        harness.get_by_label("Select all matching").click();
        harness.run();
        assert_eq!(harness.state().park_selection.selected.len(), 3);
        harness.get_by_label("Delete selected").click();
        harness.run();

        assert!(
            harness.state().core.profile_infos().unwrap().len() < 3,
            "successful deletions continue after the stale row fails"
        );
        assert!(harness
            .state()
            .log
            .iter()
            .any(|entry| entry.level == LogLevel::Error && entry.text.contains("stale:")));
    }

    #[test]
    fn park_bulk_connect_reports_each_host_failure_and_continues() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        for index in 0..3 {
            let name = format!("missing-{index}");
            app.core
                .save_profile(
                    Profile {
                        certificate: None,
                        name: name.clone(),
                        host: format!("{name}.example.test"),
                        port: 22,
                        user: "operator".into(),
                        auth_method: AuthMethod::Password,
                        secret_id: Some(format!("absent-password:{name}")),
                        forwarding: vec![],
                        terminal: TerminalPreferences::default(),
                    },
                    None,
                    None,
                )
                .expect("save profile");
        }
        app.reload_profiles();
        app.settings.server_park.grouping = crate::settings::ParkGrouping::Tag;
        app.save_settings();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([800.0, 620.0])
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        harness.get_by_label("Select all matching").click();
        harness.run();
        assert_eq!(harness.state().park_selection.selected.len(), 3);
        harness.get_by_label("Connect selected").click();
        harness.run();


        for _ in 0..200 {
            if (0..3).all(|index| {
                harness.state().log.iter().any(|entry| {
                    entry.level == LogLevel::Error
                        && entry.text.contains(&format!("missing-{index}:"))
                })
            }) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            harness.run();
        }
        for index in 0..3 {
            assert!(
                harness
                    .state()
                    .log
                    .iter()
                    .any(|entry| entry.level == LogLevel::Error
                        && entry.text.contains(&format!("missing-{index}:"))),
                "missing per-host failure for missing-{index}"
            );
        }
    }

    #[test]
    fn park_disconnect_failure_notice_names_the_profile() {
        let (_dir, _rt, app) = app();
        app.log_out_session(usize::MAX as u64, "offline-db");
        for _ in 0..50 {
            if let Ok(UiEvent::Notice { text, error }) = app.events.try_recv() {
                assert!(error);
                assert!(
                    text.contains("Could not disconnect 'offline-db':"),
                    "{text}"
                );
                assert!(text.contains("no such session"), "{text}");
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("disconnect failure notice was not delivered");
    }

    #[test]
    fn profile_name_conflict_is_resolved_through_the_minimum_size_editor() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        app.form.host = "saved.example.test".into();
        app.form.user = "operator".into();
        app.commit_form().unwrap();
        app.form = ProfileForm::new(&app.settings);
        app.form.host = "different.example.test".into();
        app.form.user = "operator".into();
        app.form.name = "saved.example.test".into();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();

        harness.get_by_label("Log in").click();
        harness.run();
        assert_eq!(harness.state().core.profile_infos().unwrap().len(), 1);
        assert!(harness.state().core.sessions().is_empty());
        let draft_label = "Idle: different.example.test operator@different.example.test:22, profile Unsaved host, Not tried, tag untagged, not favorite";
        harness.get_by_label(draft_label).click_secondary();
        harness.run();
        harness.get_by_label("Save host as profile").click();
        harness.run();
        assert!(harness
            .state()
            .form
            .error
            .as_deref()
            .unwrap()
            .contains("different host identity"));
        assert_eq!(harness.state().core.profile_infos().unwrap().len(), 1);
        harness.get_by_label("Name").click();
        harness.run();
        harness.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::A]);
        harness.get_by_label("Name").type_text("second-host");
        harness.run();
        assert!(harness.state().login_blocker().is_none());
        harness.get_by_label(draft_label).click_secondary();
        harness.run();
        harness.get_by_label("Save host as profile").click();
        harness.run();
        assert_eq!(
            harness.state().form.original.as_deref(),
            Some("second-host")
        );
        assert!(harness.state().form.error.is_none());
        assert_eq!(harness.state().core.profile_infos().unwrap().len(), 2);
        assert_eq!(
            harness
                .state()
                .core
                .profile("saved.example.test")
                .unwrap()
                .host,
            "saved.example.test"
        );
        assert_eq!(
            harness.state().core.profile("second-host").unwrap().host,
            "different.example.test"
        );
    }

    #[test]
    fn park_rename_keeps_one_stable_host_row_at_minimum_size() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        app.form.host = "same.example.test".into();
        app.form.user = "operator".into();
        app.commit_form().unwrap();
        let source_id = app.core.profile_infos().unwrap()[0].id.clone();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        let row_label = |name: &str| {
            format!(
            "Idle: same.example.test operator@same.example.test:22, profile {name}, Not tried, tag untagged, not favorite"
        )
        };
        harness
            .get_by_label(&row_label("same.example.test"))
            .click_secondary();
        harness.run();
        harness.get_by_label("Rename profile").click();
        harness.run();
        harness.run();
        let profiles = harness.state().core.profile_infos().unwrap();
        assert_eq!(profiles.len(), 1);
        let renamed = profiles
            .iter()
            .find(|p| p.name == "same.example.test copy")
            .unwrap();
        assert_eq!(renamed.id, source_id);
        assert!(renamed.revision > 1);
        harness.get_by_label("1 profiles");
        harness
            .get_by_label(&row_label("same.example.test copy"))
            .click_secondary();
        harness.run();
        harness.get_by_label("Edit profile").click();
        harness.run();
        assert_eq!(
            harness.state().form.original.as_deref(),
            Some("same.example.test copy")
        );
        assert!(!harness.state().form.differs_from(&harness.state().baseline));
        assert_eq!(harness.state().core.profile_infos().unwrap().len(), 1);
    }

    #[test]
    fn park_context_menu_exposes_saved_profile_actions_by_name() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        app.core
            .save_profile(
                Profile {
                    certificate: None,
                    name: "context-host".into(),
                    host: "context.example.test".into(),
                    port: 22,
                    user: "operator".into(),
                    auth_method: AuthMethod::Agent,
                    secret_id: None,
                    forwarding: vec![],
                    terminal: TerminalPreferences::default(),
                },
                None,
                None,
            )
            .expect("save profile");
        app.reload_profiles();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        harness.get_by_label("Idle: context.example.test operator@context.example.test:22, profile context-host, Not tried, tag untagged, not favorite").click_secondary();
        harness.run();
        for action in [
            "Connect / reconnect",
            "Edit profile",
            "Rename profile",
            "Delete profile",
            "Copy connection string",
            "Save tag",
            "Open terminal",
            "Open SFTP",
            "Open RDP",
            "Open VNC",
            "Open Mosh",
            "Open System Monitor",
        ] {
            harness.get_by_label(action);
        }
    }

    #[test]
    fn park_keyboard_arrows_and_enter_reach_the_selected_core_profile() {
        use egui_kittest::kittest::Queryable;

        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        app.core
            .save_profile(
                Profile {
                    certificate: None,
                    name: "keyboard-target".into(),
                    host: "keyboard-target.example.test".into(),
                    port: 22,
                    user: "operator".into(),
                    auth_method: AuthMethod::Password,
                    secret_id: Some("absent-password:keyboard-target".into()),
                    forwarding: vec![],
                    terminal: TerminalPreferences::default(),
                },
                None,
                None,
            )
            .expect("save profile");
        app.core
            .save_profile(
                Profile {
                    certificate: None,
                    name: "keyboard-next".into(),
                    host: "keyboard-next.example.test".into(),
                    port: 22,
                    user: "operator".into(),
                    auth_method: AuthMethod::Password,
                    secret_id: Some("absent-password:keyboard-next".into()),
                    forwarding: vec![],
                    terminal: TerminalPreferences::default(),
                },
                None,
                None,
            )
            .expect("save second profile");
        app.reload_profiles();
        app.settings.server_park.grouping = crate::settings::ParkGrouping::Tag;
        app.save_settings();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([800.0, 620.0])
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        harness
            .get_by_label("Search hosts, users, tags, profiles")
            .click();
        harness.run();
        harness.key_press(egui::Key::ArrowDown);
        harness.run();
        assert_eq!(
            harness.state().park_selection.active.as_deref(),
            harness.state().park_rows.first().map(|row| row.id.as_str())
        );

        harness.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::ArrowDown);
        harness.run();
        assert_eq!(
            harness.state().park_selection.selected.len(),
            2,
            "Shift+Arrow selects a range"
        );
        harness.key_press(egui::Key::Space);
        harness.run();
        assert_eq!(
            harness.state().park_selection.selected.len(),
            1,
            "Space toggles the active row"
        );

        harness.key_press(egui::Key::Enter);
        harness.run();
        assert!(
            harness
                .state()
                .pending_connects
                .iter()
                .any(|name| name == "keyboard-target")
                || !harness.state().core.challenges().is_empty()
                || harness
                    .state()
                    .log
                    .iter()
                    .any(|entry| entry.level == LogLevel::Error
                        && entry.text.contains("keyboard-target:")),
            "Enter did not dispatch the active park row through Core"
        );
    }

    #[test]
    fn nonempty_unsaved_host_is_a_row_and_new_host_does_not_replace_it() {
        let (_dir, _rt, mut app) = app();
        app.form.host = "draft.example.test".into();
        app.form.user = "operator".into();
        app.sync_park_draft();
        assert_eq!(app.park_rows.len(), 1);
        assert!(app.park_rows[0].unsaved);
        app.new_profile();
        assert_eq!(app.form.host, "draft.example.test");
        assert!(app.park_rows[0].unsaved);
        app.reset_profile();
        app.sync_park_draft();
        assert!(app.park_rows.is_empty());
    }




    #[test]
    fn profile_file_dialogs_carry_a_body_and_a_typed_path() {
        let saved = crate::profile_ui::SaveAsDraft {
            path: "/tmp/web.vssh".into(),
            password: "file pass".into(),
            confirm: "file pass".into(),
            ..Default::default()
        };
        assert_eq!(saved.path, "/tmp/web.vssh");
        assert!(saved.error.is_none());
        const { assert!(crate::profile_ui::MIN_FILE_PASSWORD >= 4, "a file password is at least four characters") };
        let loaded = crate::profile_ui::LoadDraft {
            path: "/tmp/web.vssh".into(),
            password: "file pass".into(),
            ..Default::default()
        };
        assert!(
            loaded.report.is_none(),
            "nothing is known before the file opens"
        );
        assert_eq!(loaded.password, "file pass");
    }

    #[test]
    fn profile_bundle_window_uses_picker_results_and_core_handlers() {
        use egui_kittest::{kittest::Queryable, Harness};
        let (dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").unwrap();
        let mut form = ProfileForm::new(&app.settings);
        form.name = "bundle-web".into();
        form.host = "web.example".into();
        form.user = "alice".into();
        let (p, _) = form.to_profile().unwrap();
        app.core
            .save_profile(p, Some("must-not-leave-vault"), None)
            .unwrap();
        let (preference_revision, mut portable_preferences) =
            app.core.get_profile_preferences("bundle-web").unwrap();
        portable_preferences.park.tag = Some("production".into());
        app.core
            .save_profile_preferences("bundle-web", preference_revision, &portable_preferences)
            .unwrap();
        let original_id = app
            .core
            .profile_infos()
            .unwrap()
            .into_iter()
            .find(|profile| profile.name == "bundle-web")
            .unwrap()
            .id;
        app.settings.server_park.rows.insert(
            original_id.clone(),
            crate::settings::ParkRowPreferences {
                favourite: true,
                order: 3,
            },
        );
        let path = dir.path().join("profiles.json");
        let mut h = Harness::builder()
            .with_size([800.0, 620.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.run();
        h.get_by_label("Profile").click();
        h.run();
        h.get_by_label("Profile bundles…").click();
        h.run();
        if let Some(ProfileDialog::Bundles { export, .. }) = &mut h.state_mut().profile_dialog {
            export.picker.complete_with(Some(path.clone()));
        }
        h.run();
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("must-not-leave-vault"));
        h.state().core.delete_profile("bundle-web").unwrap();
        if let Some(ProfileDialog::Bundles { import, .. }) = &mut h.state_mut().profile_dialog {
            import.picker.complete_with(Some(path.clone()));
        }
        h.run();
        assert_eq!(
            h.state().core.profile("bundle-web").unwrap().host,
            "web.example"
        );
        assert_eq!(
            h.state()
                .core
                .get_profile_preferences("bundle-web")
                .unwrap()
                .1
                .park
                .tag
                .as_deref(),
            Some("production"),
            "an imported profile carries its host tag"
        );
        let imported_id = h
            .state()
            .core
            .profile_infos()
            .unwrap()
            .into_iter()
            .find(|profile| profile.name == "bundle-web")
            .unwrap()
            .id;
        assert_ne!(imported_id, original_id, "imports receive local stable IDs");
        let park = &mut h.state_mut().settings.server_park;
        let imported_row = *park.ensure_row(imported_id);
        assert_eq!(
            imported_row,
            crate::settings::ParkRowPreferences {
                favourite: false,
                order: 4,
            },
            "the imported profile gets a fresh local arrangement at the end of the operator's ordering"
        );
        assert!(
            !park.rows.contains_key(&original_id),
            "deleting the prior profile removes its local arrangement"
        );
        assert!(!h.state().core.has_stored_password("bundle-web"));
        if let Some(ProfileDialog::Bundles { import, .. }) = &mut h.state_mut().profile_dialog {
            import.picker.complete_with(Some(path));
        }
        h.run();
        if let Some(ProfileDialog::Bundles { import, .. }) = &h.state().profile_dialog {
            assert!(
                import.message.as_ref().unwrap().1,
                "duplicate import is refused"
            );
        }
        assert_eq!(h.state().core.profiles().unwrap().len(), 1);
        h.run();
        h.get_by_label("Close").click();
        h.run();
        assert!(h.state().profile_dialog.is_none());
    }

    fn document_harness(app: BrosshApp) -> egui_kittest::Harness<'static, BrosshApp> {
        egui_kittest::Harness::builder()
            .with_size([850.0, 680.0])
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app)
    }




    fn export_document_window() -> (
        tempfile::TempDir,
        tokio::runtime::Runtime,
        egui_kittest::Harness<'static, BrosshApp>,
        std::path::PathBuf,
        String,
    ) {
        use egui_kittest::kittest::Queryable;
        let (dir, rt, mut source) = app();
        source.core.unlock(b"correct horse").unwrap();
        let key = source
            .core
            .generate_key_with_passphrase(
                keyring::KeyType::Ed25519,
                "travel-key",
                "portable",
                Some("key-passphrase"),
            )
            .unwrap();
        let mut form = ProfileForm::new(&source.settings);
        form.name = "travel-web".into();
        form.host = "127.0.0.1".into();
        form.port = "9".into();
        form.user = "alice".into();
        form.auth = AuthMethod::PublicKey;
        form.key_id = Some(key.id);
        let (profile, _) = form.to_profile().unwrap();
        source.core.save_profile(profile, None, None).unwrap();
        source.core.lock_vault();
        source.core.unlock(b"correct horse").unwrap();
        source.reload_profiles();
        source.load_profile("travel-web");
        let path = dir.path().join("travel.vssh");
        source.profile_pick_kind = Some(crate::file_pick::PickKind::Save);
        source.profile_picker.complete_with(Some(path.clone()));
        let mut h = document_harness(source);
        h.run();
        h.run();
        type_into(&mut h, "File password", "file-password");
        type_into(&mut h, "Repeat", "file-password");
        h.get_by_label("Save").click();
        h.run();
        assert!(path.is_file(), "window wrote a sealed file");
        assert!(
            vault_core::ProfileFile::open(&path, "file-password")
                .unwrap()
                .client_key
                .unwrap()
                .passphrase_protected
        );
        (dir, rt, h, path, key.fingerprint)
    }

    fn load_document_window(
        h: &mut egui_kittest::Harness<'static, BrosshApp>,
        path: &std::path::Path,
        password: &str,
    ) {
        use egui_kittest::kittest::Queryable;
        h.state_mut().queue_profile_document(path.into());
        h.run();
        h.run();
        assert!(
            matches!(&h.state().profile_dialog, Some(ProfileDialog::Load(d)) if d.header.as_ref().is_some_and(|h| h.format == 1))
        );
        type_into(h, "File password", password);
        h.get_by_label("Load").click();
        h.run();
        h.run();
    }

    #[test]
    fn profile_document_window_round_trip_with_locked_key_and_rename() {
        use egui_kittest::kittest::Queryable;
        let (_source_dir, _source_rt, _source_window, path, fingerprint) = export_document_window();
        let (_fresh_data, _rt, target) = app();
        target.core.unlock(b"fresh vault password").unwrap();
        assert!(target.core.keys().is_empty());
        let mut h = document_harness(target);
        load_document_window(&mut h, &path, "file-password");
        assert!(
            matches!(&h.state().profile_dialog, Some(ProfileDialog::Load(d)) if d.report.as_ref().is_some_and(|r| r.key_locked && !r.origin.is_empty()))
        );
        h.get_by_label("Import as").focus();
        h.run();
        h.key_combination_modifiers(egui::Modifiers::COMMAND, &[egui::Key::A]);
        h.get_by_label("Import as").type_text("renamed-web");
        h.run();
        h.run();

        h.query_all_by_label("Import").last().unwrap().click();
        h.run();
        h.run();
        assert_eq!(h.state().form.original.as_deref(), Some("renamed-web"));
        let imported = h.state().core.profile("renamed-web").unwrap();
        let id = imported.secret_id.as_deref().unwrap();
        assert_eq!(h.state().core.keys()[0].fingerprint, fingerprint);
        assert!(h.state().core.key_is_encrypted(id).unwrap());
        assert!(!h.state().core.key_is_unlocked(id));
        assert!(h
            .query_all_by(|n| n
                .label()
                .or(n.value())
                .is_some_and(|l| l.contains("locked. Log in")))
            .next()
            .is_some());
        h.get_by_label("Log in").click();
        h.run();
        assert!(h.query_by_label("Key passphrase").is_some());
        type_into(&mut h, "Key passphrase", "wrong-key-passphrase");
        h.get_by_label("Unlock and log in").click();
        h.run();
        h.run();
        assert!(h.state().key_login.as_ref().unwrap().2.is_some());
        assert!(h.state().core.sessions().is_empty());
        h.get_by_label("Cancel").click();
        h.run();
        let id = h.state().form.key_id.clone().unwrap();
        h.state().core.unlock_key(&id, "key-passphrase").unwrap();
        assert!(h.state().core.key_is_unlocked(&id));
    }

    #[test]
    fn profile_document_window_rejects_bad_password_truncation_and_header_splice() {
        use egui_kittest::kittest::Queryable;
        let (source_dir, _source_rt, _source_window, path, _) = export_document_window();
        let bytes = std::fs::read(&path).unwrap();
        let truncated = source_dir.path().join("truncated.vssh");
        std::fs::write(&truncated, &bytes[..12]).unwrap();
        let alternate = source_dir.path().join("alternate.vssh");
        let portable = vault_core::ProfileFile::open(&path, "file-password").unwrap();
        vault_core::ProfileFile::new(portable)
            .write(&alternate, "file-password")
            .unwrap();
        let mut swapped = bytes.clone();

        swapped[..50].copy_from_slice(&std::fs::read(&alternate).unwrap()[..50]);
        let splice = source_dir.path().join("spliced.vssh");
        std::fs::write(&splice, swapped).unwrap();
        for (file, password, has_header) in [
            (&path, "wrong-password", true),
            (&truncated, "file-password", false),
            (&splice, "file-password", true),
        ] {
            let (_fresh_data, _rt, target) = app();
            target.core.unlock(b"fresh vault password").unwrap();
            let mut h = document_harness(target);
            if has_header {
                load_document_window(&mut h, file, password);
            } else {
                h.state_mut().queue_profile_document(file.into());
                h.run();
                h.run();
                assert!(h.query_by_label("File password").is_none());
            }
            assert!(
                matches!(&h.state().profile_dialog, Some(ProfileDialog::Load(d)) if d.error.is_some() && d.report.is_none())
            );
            assert!(h.state().core.profiles().unwrap().is_empty());
            assert!(h.state().core.keys().is_empty());
            assert!(h.state().form.original.is_none());
            h.get_by_label("Cancel").click();
            h.run();
            h.run();
            assert!(h.state().profile_dialog.is_none());
        }
    }

    #[test]
    fn profile_document_window_missing_credentials_and_extra_file_are_honest() {
        use egui_kittest::kittest::Queryable;
        let (dir, rt, target) = app();
        target.core.unlock(b"fresh vault password").unwrap();
        let mut form = ProfileForm::new(&target.settings);
        form.name = "no-key".into();
        form.host = "127.0.0.1".into();
        form.user = "alice".into();
        form.auth = AuthMethod::PublicKey;
        form.key_id = Some("foreign-vault-id".into());
        let (profile, _) = form.to_profile().unwrap();
        let path = dir.path().join("without-secret.vssh");
        vault_core::ProfileFile::new(vault_core::PortableProfile {
            origin: "other-machine".into(),
            profile,
            preferences: Default::default(),
            password: None,
            rdp_password: None,
            client_key: None,
        })
        .write(&path, "file-password")
        .unwrap();

        rt.block_on(
            target
                .core
                .execute(brossh_control::Command::OpenProfileFile {
                    path: path.display().to_string(),
                }),
        )
        .unwrap();
        rt.block_on(
            target
                .core
                .execute(brossh_control::Command::OpenProfileFile {
                    path: "/ignored-second.vssh".into(),
                }),
        )
        .unwrap();
        let mut h = document_harness(target);
        h.run();
        h.run();
        assert!(h
            .state()
            .log
            .iter()
            .any(|l| l.text.contains("additional file was ignored")));
        type_into(&mut h, "File password", "file-password");
        h.get_by_label("Load").click();
        h.run();
        h.run();

        h.query_all_by_label("Import").last().unwrap().click();
        h.run();
        h.run();
        assert_eq!(h.state().form.original.as_deref(), Some("no-key"));
        assert!(h.state().form.key_id.is_none(), "foreign ID was discarded");
        assert!(h
            .query_all_by(|n| n
                .label()
                .or(n.value())
                .is_some_and(|l| l.contains("Client key is missing")))
            .next()
            .is_some());
        h.get_by_label("Log in").click();
        h.run();
        assert!(h.state().keys_open);
        assert_eq!(
            h.state().core.connecting_count(),
            0,
            "asks for a key before connecting"
        );
    }









    #[test]
    fn minimum_size_editor_remains_usable_with_open_session() {
        use egui_kittest::kittest::{NodeT, Queryable};
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let size = egui::vec2(760.0, 560.0);
        let mut harness = egui_kittest::Harness::builder()
            .with_size(size)
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        let ctx = harness.ctx.clone();
        harness.state_mut().open_network_scanner(&ctx);
        harness.run();
        harness.get_by_label("Profile editor").click();
        harness.run();
        assert_eq!(harness.state().windows.len(), 1);
        assert_eq!(harness.state().workspace_active, None);
        let bounds = egui::Rect::from_min_size(egui::Pos2::ZERO, size).expand(0.5);
        for label in ["Profile editor", "Network Scanner", "Enable obfuscation", "Log in", "Info"] {
            let node = harness.get_by_label(label);
            assert!(!node.accesskit_node().is_disabled(), "{label} should be enabled");
            let rect = node.rect();
            assert!(rect.is_positive() && bounds.contains_rect(rect), "{label} at {rect:?} must fit within {bounds:?}");
        }
    }

    #[test]
    fn acceptance_at_the_minimum_size_live_rows_live_disabled_rows_explained() {
        use egui_kittest::kittest::{by, NodeT, Queryable};
        use egui_kittest::Harness;
        const SIZE: egui::Vec2 = egui::vec2(760.0, 560.0);
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut harness = Harness::builder()
            .with_size(SIZE)
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness
            .ctx
            .all_styles_mut(|s| s.interaction.tooltip_delay = 0.0);
        let window = egui::Rect::from_min_size(egui::Pos2::ZERO, SIZE).expand(0.5);
        let live: &[(EditorTab, &[&str])] = &[
            (
                EditorTab::Login,
                &[
                    "Enable obfuscation",
                    "Store encrypted password in profile",
                    "Password",
                    "Enable password over kbdi fallback",
                ],
            ),
            (
                EditorTab::Terminal,
                &[
                    "X11 Forwarding",
                    "Enable authentication agent forwarding",
                    "Alt. backspace",
                    "App. cursor keys",
                    "Alt. Fn keys",
                    "Alt. Shift+Fn",
                    "Enable beeping",
                    "Auto close window",
                    "Execute Remote Command",
                ],
            ),
            (
                EditorTab::Options,
                &[
                    "Logout when connection activity is over",
                    "Show authentication banner automatically",
                    "Prefer IPv6 resolution",
                    "Connect-from interface",
                ],
            ),
        ];
        let disabled: &[(EditorTab, &str)] = &[
            (EditorTab::Terminal, "Use bvterm if available"),
            (EditorTab::Terminal, "Code page"),
            (EditorTab::Terminal, "MIT-Magic-Cookie-1"),
            (EditorTab::Terminal, "Connect-from interface"),
            (EditorTab::Options, "Use trusted LSP providers only"),
            (EditorTab::Options, "Profile scope"),
        ];


        let named =
            |label: &'static str| by().predicate(move |n| n.label().as_deref() == Some(label));
        let enabled_node = |h: &Harness<'_, BrosshApp>, label: &'static str| {
            h.query_all(named(label))
                .any(|n| !n.accesskit_node().is_disabled())
        };
        let mut failures = Vec::new();



        let mut body_right: Option<f32> = None;
        // Framed icon/text buttons round their two edges independently on the pixel grid.
        let edge_rounding = 1.0 / harness.ctx.pixels_per_point();
        for tab in [EditorTab::Login, EditorTab::Terminal, EditorTab::Options] {
            harness.state_mut().tab = tab;
            harness.run();
            for label in live
                .iter()
                .filter(|(t, _)| *t == tab)
                .flat_map(|(_, l)| l.iter())
            {
                if !enabled_node(&harness, label) {
                    failures.push(format!("{tab:?}: {label} should be live"));
                }
            }
            for (_, label) in disabled.iter().filter(|(t, _)| *t == tab) {
                let nodes: Vec<_> = harness.query_all(named(label)).collect();
                if nodes.is_empty() || nodes.iter().any(|n| !n.accesskit_node().is_disabled()) {
                    failures.push(format!("{tab:?}: {label} should be present and disabled"));
                }
            }
            let help = harness
                .query_all(named("Help"))
                .map(|n| n.rect().max.x)
                .fold(0.0, f32::max);
            match body_right {
                None => body_right = Some(help),
                Some(edge) if help > edge + edge_rounding => failures.push(format!(
                    "{tab:?}: content is {:.1} px wider than the tab body (Help edge {help:.3}, reference {edge:.3}); rightmost controls: {:?}",
                    help - edge,
                    harness.query_all(by().predicate(|n| n.label().is_some()))
                        .filter(|n| n.rect().max.x >= edge - 1.0)
                        .map(|n| (format!("{:?}", n.accesskit_node().label()), n.rect())).collect::<Vec<_>>()
                )),
                Some(_) => {}
            }
            for node in harness.query_all(by().predicate(|n| n.label().is_some())) {
                let r = node.rect();
                if r.is_positive() && !window.contains_rect(r) {
                    failures.push(format!(
                        "{tab:?}: {:?} at {r:?} extends past the window",
                        node.accesskit_node().label()
                    ));
                }
            }
        }

        harness.state_mut().tab = EditorTab::Login;
        harness.run();
        if enabled_node(&harness, "Obfuscation keyword") {
            failures.push("Login: keyword editable while obfuscation is off".into());
        }
        harness.get_by_label("Enable obfuscation").click();
        harness.run();
        if !enabled_node(&harness, "Obfuscation keyword") {
            failures.push("Login: keyword not editable once obfuscation is on".into());
        }
        assert!(
            failures.is_empty(),
            "{} failure(s):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn desktop_notifications_last_as_long_as_popup_settings_say() {
        let duration = crate::settings::PopupDuration::Normal;
        let n = desktop_notification("t", "b", duration);
        assert_eq!(n.summary, "t");
        assert_eq!(
            n.timeout,
            notify_rust::Timeout::Milliseconds((duration.seconds() * 1000.0) as u32)
        );
    }


    fn login_harness(app: BrosshApp) -> egui_kittest::Harness<'static, BrosshApp> {
        let mut harness = egui_kittest::Harness::builder()
            .with_size(egui::vec2(760.0, 560.0))
            .with_max_steps(16)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        harness
    }

    fn type_into(harness: &mut egui_kittest::Harness<'_, BrosshApp>, label: &str, text: &str) {
        use egui_kittest::kittest::Queryable;
        harness.get_by_label(label).click();
        harness.run();
        harness.get_by_label(label).type_text(text);
        harness.run();
    }

    fn log_in_is_live(harness: &egui_kittest::Harness<'_, BrosshApp>) -> bool {
        use egui_kittest::kittest::{NodeT, Queryable};
        !harness
            .get_by_label("Log in")
            .accesskit_node()
            .is_disabled()
    }




    #[test]
    fn log_in_on_a_fresh_profile_stores_it_and_connects() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut harness = login_harness(app);
        type_into(&mut harness, "Host", "127.0.0.1");
        type_into(&mut harness, "Port", "1");
        type_into(&mut harness, "Username", "me");
        type_into(&mut harness, "Password", "pw");
        assert!(
            log_in_is_live(&harness),
            "Log in is grey with host, user and password filled in"
        );
        harness.get_by_label("Log in").click();
        harness.run();
        let app = harness.state();
        let errors: Vec<_> = app
            .log
            .iter()
            .filter(|e| e.text.starts_with("Cannot log in"))
            .map(|e| e.text.as_str())
            .collect();
        assert!(errors.is_empty(), "login refused: {errors:?}");
        assert_eq!(
            app.form.original.as_deref(),
            Some("127.0.0.1"),
            "stored under the host"
        );
        let stored = app.core.profiles().expect("profiles");
        assert!(stored
            .iter()
            .any(|p| p.name == "127.0.0.1" && p.port == 1 && p.user == "me"));
        assert!(
            app.core.has_stored_password("127.0.0.1"),
            "the typed password is kept"
        );
        assert!(
            !app.form.differs_from(&app.baseline),
            "the editor holds the stored copy"
        );
    }



    #[test]
    fn log_in_on_a_loaded_profile_with_a_typed_password_stores_it() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut form = ProfileForm::new(&Settings::default());
        form.name = "web".into();
        form.host = "127.0.0.1".into();
        form.port = "1".into();
        form.user = "me".into();
        let (profile, _) = form.to_profile().expect("valid profile");
        app.core.save_profile(profile, None, None).expect("save");
        app.reload_profiles();
        app.load_profile("web");
        assert!(!app.core.has_stored_password("web"));
        app.form.store_password = true;
        let mut harness = login_harness(app);
        type_into(&mut harness, "Password", "pw");
        assert!(
            log_in_is_live(&harness),
            "Log in is grey once a password is typed"
        );
        harness.get_by_label("Log in").click();
        harness.run();
        let app = harness.state();
        assert!(
            app.core.has_stored_password("web"),
            "the typed password is stored"
        );
        assert_eq!(
            app.core.profiles().expect("profiles").len(),
            1,
            "updated, not copied"
        );
    }


    #[test]
    fn log_in_with_nothing_filled_in_says_what_is_missing() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut harness = login_harness(app);
        assert!(log_in_is_live(&harness));
        harness.get_by_label("Log in").click();
        harness.run();
        let last = harness
            .state()
            .log
            .last()
            .map(|e| e.text.clone())
            .unwrap_or_default();
        assert_eq!(
            last,
            "Cannot log in: The host must be a host name or address."
        );
        type_into(&mut harness, "Host", "example.test");
        harness.get_by_label("Log in").click();
        harness.run();
        let last = harness
            .state()
            .log
            .last()
            .map(|e| e.text.clone())
            .unwrap_or_default();
        assert_eq!(last, "Cannot log in: The profile needs a user name.");
        assert!(
            harness
                .state()
                .core
                .profiles()
                .expect("profiles")
                .is_empty(),
            "nothing stored"
        );
    }

    #[test]
    fn acceptance_every_tab_and_dialog_renders_with_named_controls() {
        use egui_kittest::Harness;
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut harness = Harness::builder()
            .with_size([1100.0, 760.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        let mut failures = Vec::new();
        let mut check = |harness: &mut Harness<'_, BrosshApp>, what: String| {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| harness.run()));
            if let Err(e) = r {
                let msg = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                failures.push(format!(
                    "{what}: {}",
                    msg.lines().take(6).collect::<Vec<_>>().join(" | ")
                ));
            }
        };
        for kind in ThemeKind::ALL {
            harness.state_mut().settings.theme = kind;
            for tab in EditorTab::ALL {
                harness.state_mut().tab = tab;
                check(&mut harness, format!("{kind:?}/{tab:?}"));
            }
        }
        type Open = fn(&mut BrosshApp);
        let dialogs: [(&str, Open); 8] = [
            ("app settings", |a| {
                a.app_settings_draft = Some(a.settings.clone())
            }),
            ("popup settings", |a| {
                a.popup_draft = Some(a.settings.popups.clone())
            }),
            ("proxy settings", |a| {
                a.proxy = Some(crate::proxy_ui::ProxyDialog::open(
                    &a.core,
                    a.form.original.as_deref(),
                    Some(&a.form.preferences),
                ))
            }),
            ("client key manager", |a| a.keys_open = true),
            ("host key manager", |a| a.host_keys_open = true),
            ("load profile", |a| {
                a.profile_dialog = Some(ProfileDialog::Load(crate::profile_ui::LoadDraft {
                    path: "/tmp/web.vssh".into(),
                    ..Default::default()
                }))
            }),
            ("save profile as", |a| {
                a.profile_dialog = Some(ProfileDialog::SaveAs(crate::profile_ui::SaveAsDraft {
                    path: "/tmp/web.vssh".into(),
                    ..Default::default()
                }))
            }),
            ("all closed", |a| {
                a.app_settings_draft = None;
                a.popup_draft = None;
                a.proxy = None;
                a.keys_open = false;
                a.host_keys_open = false;
                a.profile_dialog = None;
            }),
        ];
        harness.state_mut().tab = EditorTab::Login;
        for (name, open) in dialogs {
            open(harness.state_mut());
            check(&mut harness, name.to_string());
            if name != "all closed" {
                let a = harness.state_mut();
                a.app_settings_draft = None;
                a.popup_draft = None;
                a.proxy = None;
                a.keys_open = false;
                a.host_keys_open = false;
                a.profile_dialog = None;
                check(&mut harness, format!("{name} closed"));
            }
        }
        assert!(
            failures.is_empty(),
            "{} failure(s):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }




    #[test]
    fn acceptance_opens_terminal_and_sftp_child_windows() {
        use egui_kittest::{kittest::Queryable, Harness};
        let (_dir, rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let port = rt.block_on(ssh_transport::testing::spawn_server());
        let profile = vault_core::Profile {
            certificate: None,
            name: "child-windows".into(),
            host: "127.0.0.1".into(),
            port,
            user: "tester".into(),
            auth_method: AuthMethod::Password,
            secret_id: None,
            forwarding: vec![],
            terminal: Default::default(),
        };
        app.core
            .save_profile(profile, Some(ssh_transport::testing::PASSWORD), None)
            .expect("save profile");
        let live = rt
            .block_on(
                app.core
                    .login("child-windows", Some(HostKeyPolicy::TrustOnFirstUse)),
            )
            .expect("connect");
        let attached = rt
            .block_on(app.core.login("child-windows", None))
            .expect("attach to existing profile session");
        assert_eq!(
            attached.id, live.id,
            "opening another view reuses the SSH session"
        );
        let mut harness = Harness::builder()
            .with_size([1100.0, 760.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        let ctx = harness.ctx.clone();
        harness.state_mut().open_terminal(&ctx, live.id);
        harness.state_mut().open_sftp(&ctx, live.id);
        harness.run_steps(5);
        assert_eq!(harness.state().windows.len(), 2);
        assert!(harness
            .state()
            .windows
            .iter()
            .any(|w| w.title().contains("terminal")));
        assert!(harness
            .state()
            .windows
            .iter()
            .any(|w| w.title().contains("SFTP")));
        harness.get_by_label("Browse");
        for label in ["Transfers", "Log"] {
            assert!(harness.get_all_by_label(label).count() > 0);
        }
        assert!(harness.query_by_label("Upload queue").is_none());
        assert!(harness.query_by_label("Download queue").is_none());
        harness.get_by_label("Local files");
        harness.get_by_label("Remote files");
        let live = harness
            .state()
            .core
            .sessions()
            .into_iter()
            .find(|s| s.profile.name == "child-windows")
            .expect("session remains open");
        rt.block_on(harness.state().core.close_session(live.id))
            .expect("close session");
        harness.run_steps(2);
        assert!(
            harness.state().windows.is_empty(),
            "logout closes both child windows"
        );
    }



    #[test]
    fn enter_in_the_repeat_field_creates_the_vault() {
        use egui_kittest::{kittest::Queryable, Harness};
        let (_dir, _rt, app) = app();
        assert!(!app.core.is_unlocked());
        let mut h = Harness::builder()
            .with_size([800.0, 620.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.run();
        h.get_by_label("Master password").focus();
        h.run();
        h.get_by_label("Master password").type_text("passwordx");
        h.run();
        h.get_by_label("Repeat master password").focus();
        h.run();
        h.get_by_label("Repeat master password")
            .type_text("passwordx");
        h.run();
        h.key_press(egui::Key::Enter);
        h.run();
        h.run();
        assert!(h.state().core.is_unlocked(), "{:?}", h.state().unlock_error);
    }

    fn frames(ctx: &egui::Context, app: &mut BrosshApp, n: usize) {
        for _ in 0..n {
            ctx.run_ui(Default::default(), |ui| app.draw(ui))
                .textures_delta
                .clear();
        }
    }

    #[test]
    fn profile_form_round_trip_and_validation() {
        let s = Settings::default();
        let mut f = ProfileForm::new(&s);
        f.name = "web".into();
        f.host = "web.example".into();
        f.user = "me".into();
        assert_eq!(f.to_profile().expect("no password: asked at login").1, None);
        f.password = "pw".into();
        let (p, pw) = f.to_profile().expect("valid");
        assert_eq!(
            (p.port, pw.as_deref()),
            (22, Some("pw")),
            "blank port is the default port"
        );
        assert!(f.port.is_empty(), "the form keeps the blank");
        let mut e = ProfileForm::edit(&p);
        assert!(e.password.is_empty(), "the stored password is never shown");
        assert_eq!(e.to_profile().expect("edit keeps password").1, None);
        e.auth = AuthMethod::None;
        let (no_auth, secret) = e.to_profile().expect("none auth profile");
        assert_eq!(no_auth.auth_method, AuthMethod::None);
        assert_eq!(no_auth.secret_id, None);
        assert_eq!(secret, None);
        e.port = "x".into();
        assert!(e.to_profile().is_err());
        e.port = "22".into();
        e.auth = AuthMethod::PublicKey;
        assert!(e.to_profile().is_err(), "public key needs a key");
    }

    #[test]
    fn tab_strip_contains_only_profile_editor_tabs() {
        let labels: Vec<_> = EditorTab::ALL.iter().map(|t| t.label()).collect();
        assert_eq!(
            labels,
            [
                "Login", "Options", "Terminal", "RDP", "VNC", "Telnet", "Serial", "SMB", "Unlock", "SFTP", "C2S", "S2C",
                "SSH", "Notes", "About"
            ]
        );
    }



    #[test]
    fn editor_renders_every_tab_and_theme() {
        let (_d, _rt, mut app) = app();
        let ctx = egui::Context::default();
        frames(&ctx, &mut app, 2);
        assert_eq!(
            Tokens::get(&ctx).kind,
            ThemeKind::Studio,
            "Studio is the default"
        );
        app.core.unlock(b"correct horse").expect("unlock");
        let mut p = ProfileForm::new(&Settings::default());
        p.name = "web".into();
        p.host = "127.0.0.1".into();
        p.port = "1".into();
        p.user = "me".into();
        p.password = "pw".into();
        let (profile, pw) = p.to_profile().expect("profile");
        app.core
            .save_profile(profile, pw.as_deref(), None)
            .expect("save");
        app.reload_profiles();
        app.profile_dialog = Some(ProfileDialog::Load(Default::default()));
        frames(&ctx, &mut app, 1);
        app.profile_dialog = None;
        app.load_profile("web");
        assert_eq!(app.form.original.as_deref(), Some("web"));
        app.form.host = "edited".into();
        assert!(
            app.form.differs_from(&app.baseline),
            "an edit makes the profile dirty"
        );
        app.reset_profile();
        assert!(!app.form.differs_from(&app.baseline));
        assert_eq!(
            app.form.host, "127.0.0.1",
            "Reset returns to the loaded profile"
        );
        app.form.preferences.options.open_terminal_on_login = true;
        assert!(
            app.form.differs_from(&app.baseline),
            "a persisted tab preference makes the profile dirty"
        );
        app.reset_profile();
        assert!(!app.form.differs_from(&app.baseline));
        app.app_settings_draft = Some(app.settings.clone());
        app.popup_draft = Some(app.settings.popups.clone());
        app.keys_open = true;
        app.host_key = Some(HostKeyPrompt {
            profile: "web".into(),
            host: "127.0.0.1:1".into(),
            expected: "SHA256:a".into(),
            presented: "SHA256:b".into(),
        });
        for kind in ThemeKind::ALL {
            app.settings.theme = kind;
            for tab in EditorTab::ALL {
                app.tab = tab;
                frames(&ctx, &mut app, 1);
            }
            app.tab = EditorTab::Login;
            for m in [
                AuthMethod::Password,
                AuthMethod::PublicKey,
                AuthMethod::Agent,
                AuthMethod::KeyboardInteractive,
            ] {
                app.form.auth = m;
                frames(&ctx, &mut app, 1);
            }
            app.form.auth = AuthMethod::Password;
            assert_eq!(
                Tokens::get(&ctx).kind,
                kind,
                "theme switch reaches the tokens"
            );
        }
        assert_eq!(
            app.title,
            product_title(),
            "logged out: the plain product title"
        );
        app.new_profile();
        assert!(app.form.original.is_none());
        frames(&ctx, &mut app, 1);
    }

    #[test]
    fn profile_preferences_survive_closing_and_reopening_the_core() {
        let (dir, rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut form = ProfileForm::new(&Settings::default());
        form.name = "reopen".into();
        form.host = "example.test".into();
        form.user = "alice".into();
        form.auth = AuthMethod::Agent;
        form.preferences.options.reconnect = true;
        form.preferences.options.open_terminal_on_login = true;
        form.preferences.services.sftp_start_directory = "/srv/work".into();
        form.preferences.rdp.computer = "desktop.example:3390".into();
        let (profile, password) = form.to_profile().expect("valid profile");
        app.core
            .save_profile(profile, password.as_deref(), None)
            .expect("save profile");
        app.core
            .save_profile_preferences("reopen", 0, &form.preferences)
            .expect("save preferences");
        drop(app);

        let (tx, _rx) = std::sync::mpsc::channel();
        let reopened =
            Core::new(Paths::under(dir.path()), rt.handle().clone(), tx).expect("reopen core");
        reopened
            .unlock(b"correct horse")
            .expect("unlock reopened vault");
        let (revision, saved) = reopened
            .get_profile_preferences("reopen")
            .expect("load saved settings");
        assert_eq!(revision, 1);
        assert!(saved.options.reconnect);
        assert!(saved.options.open_terminal_on_login);
        assert_eq!(saved.services.sftp_start_directory, "/srv/work");
        assert_eq!(saved.rdp.computer, "desktop.example:3390");
    }



    #[test]
    fn host_key_dialog_answers_through_the_core() {
        use egui_kittest::kittest::Queryable;
        use egui_kittest::Harness;
        use ssh_transport::{HostKeyPrompt, Outcome};
        let (_d, rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let facts = HostKeyFacts {
            host: "203.0.113.5".into(),
            port: 2222,
            algorithm: "RSA".into(),
            bits: Some(2048),
            sha256: "ebwkSa05k1AGYg5kfnR3KaLBT0tuV".into(),
            md5: "b0:af:e4".into(),
            bubblebabble: "xorit-syseb".into(),
        };
        let mut h = Harness::builder()
            .with_size([820.0, 640.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        let ask = |h: &Harness<'_, BrosshApp>| {
            let reg = h.state().core.challenge_registry().clone();
            let prompt = HostKeyPrompt::new(reg.clone(), reg.new_attempt(), "web");
            let facts = facts.clone();
            rt.spawn(async move {
                reg.ask_host_key(&prompt, facts, HostKeyQuestion::Unknown)
                    .await
            })
        };
        let open = |h: &mut Harness<'_, BrosshApp>| {
            for _ in 0..100 {
                h.step();
                if h.query_by_label("Accept for This Connection").is_some() {

                    h.step();
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("the dialog did not open");
        };
        for (button, expected) in [
            ("Accept for This Connection", HostKeyAnswer::AcceptOnce),
            ("Accept and Save", HostKeyAnswer::AcceptAndSave),
            ("Cancel", HostKeyAnswer::Cancel),
        ] {
            let task = ask(&h);
            open(&mut h);
            h.get_by_label("New host key");
            h.get_by_label("Connecting to 203.0.113.5:2222");
            h.get_by_label("Host key algorithm: RSA, size: 2048 bits.");
            h.get_by_label("ebwkSa05k1AGYg5kfnR3KaLBT0tuV");
            h.get_by_label(button).click();
            h.step();
            assert_eq!(
                rt.block_on(task).expect("join"),
                Outcome::Answered(expected),
                "{button}"
            );
            h.step();
            assert!(
                h.query_by_label("Accept for This Connection").is_none(),
                "the dialog closes once answered"
            );
        }
    }




    #[test]
    fn user_authentication_dialog_answers_through_the_core() {
        use egui_kittest::kittest::Queryable;
        use egui_kittest::Harness;
        use ssh_transport::{AuthOutcome, PromptContext};
        let (_d, rt, mut app) = app();
        app.core.unlock(b"correct horse").expect("unlock");

        app.tab = EditorTab::Notes;
        let mut h = Harness::builder()
            .with_size([820.0, 640.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        let ask = |h: &Harness<'_, BrosshApp>, q: AuthQuestion| {
            let reg = h.state().core.challenge_registry().clone();
            let prompt = PromptContext::new(reg.clone(), reg.new_attempt(), "web");
            rt.spawn(async move { reg.ask_auth(&prompt, q).await })
        };
        let open = |h: &mut Harness<'_, BrosshApp>| {
            for _ in 0..100 {
                h.step();
                if h.query_by_label("OK").is_some() {
                    h.step();
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("the dialog did not open");
        };

        let task = ask(
            &h,
            AuthQuestion::Password {
                user: "bvcap".into(),
                retry: true,
                error: Some("The password was not accepted.".into()),
            },
        );
        open(&mut h);
        h.get_by_label("The password was not accepted.");
        h.get_by_label("Change password");
        h.get_by_role_and_label(egui::accesskit::Role::PasswordInput, "Password")
            .type_text("s3cret");
        h.step();

        h.key_press(egui::Key::Enter);
        h.step();
        h.step();
        assert_eq!(
            rt.block_on(task).expect("join"),
            AuthOutcome::Answered(AuthAnswer::Password(zeroize::Zeroizing::new(
                "s3cret".into()
            )))
        );

        let prompts = vec![
            ("Password: ".to_string(), false),
            ("Code: ".to_string(), true),
        ];
        let task = ask(
            &h,
            AuthQuestion::KeyboardInteractive {
                name: "Two questions".into(),
                instruction: "Answer both.".into(),
                prompts,
            },
        );
        open(&mut h);
        h.get_by_label("Answer both.");

        h.get_by_role_and_label(egui::accesskit::Role::PasswordInput, "Password:")
            .focus();
        h.step();
        h.get_by_role_and_label(egui::accesskit::Role::PasswordInput, "Password:")
            .type_text("pw");
        h.step();
        h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Code:")
            .focus();
        h.step();
        h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Code:")
            .type_text("123456");
        h.step();
        h.get_by_label("OK").click();
        h.step();
        let z = |s: &str| zeroize::Zeroizing::new(s.to_string());
        assert_eq!(
            rt.block_on(task).expect("join"),
            AuthOutcome::Answered(AuthAnswer::Responses(vec![z("pw"), z("123456")]))
        );

        let task = ask(
            &h,
            AuthQuestion::Password {
                user: "bvcap".into(),
                retry: false,
                error: None,
            },
        );
        open(&mut h);
        h.get_by_label("Cancel").click();
        h.step();
        assert_eq!(rt.block_on(task).expect("join"), AuthOutcome::Cancelled);
        h.step();
        assert!(
            h.query_by_label("OK").is_none(),
            "the dialog closes once answered"
        );
        assert!(h.state().auth_input.is_none(), "typed values are dropped");
    }



    #[test]
    fn popup_settings_and_warning_popups() {
        use egui_kittest::kittest::{NodeT, Queryable};
        use egui_kittest::Harness;
        let (_d, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut h = Harness::builder()
            .with_size([820.0, 640.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.run_steps(2);
        let ok_enabled =
            |h: &Harness<'_, BrosshApp>| !h.get_by_label("OK").accesskit_node().is_disabled();

        h.get_by_label("Popup settings").click();
        h.run_steps(2);
        assert!(!ok_enabled(&h), "nothing changed yet");
        h.get_by_label("On information logs").click();
        h.run_steps(2);
        assert!(ok_enabled(&h));
        h.get_by_label("OK").click();
        h.run_steps(2);
        assert!(h.state().settings.popups.on_information, "OK applies");
        assert!(
            h.query_by_label("Popup display duration").is_none(),
            "the dialog closed"
        );

        h.get_by_label("Popup settings").click();
        h.run_steps(2);
        h.get_by_label("When reconnecting").click();
        h.run_steps(1);
        h.get_by_label("OK").click();
        h.run_steps(2);
        assert!(h.state().settings.popups.when_reconnecting);

        h.get_by_label("Popup settings").click();
        h.run_steps(2);
        h.get_by_label("On error logs").click();
        h.run_steps(1);
        h.get_by_label("Cancel").click();
        h.run_steps(2);
        assert!(
            h.state().settings.popups.on_error,
            "Cancel drops the change"
        );


        h.state_mut().log(LogLevel::Warning, "Disk nearly full.");
        h.state_mut().log(LogLevel::Info, "Loaded profile 'x'.");
        h.run_steps(2);
        assert_eq!(h.state().popups.len(), 2);
        h.state_mut().settings.popups.on_information = false;
        h.state_mut().popups.clear();
        h.state_mut().log(LogLevel::Info, "Quiet line.");
        assert!(h.state().popups.is_empty(), "information is off by default");
        h.state_mut().log(LogLevel::Error, "Something failed.");
        h.run_steps(2);
        assert_eq!(
            h.get_all_by_label("Something failed.").count(),
            2,
            "in the log and in a popup"
        );
    }

    #[test]
    fn app_settings_opens_the_live_mcp_control_panel() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").unwrap();
        let mut h = egui_kittest::Harness::builder()
            .with_size([900.0, 760.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.run_steps(2);
        h.get_by_label("App settings").click();
        h.run_steps(2);
        h.get_by_label("Configure MCP connection…").scroll_to_me();
        h.run();
        h.get_by_label("Configure MCP connection…").click();
        h.run_steps(3);
        assert!(h.state().mcp_panel.open);
        h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Allow HTTP connections");
    }



    #[test]
    fn app_settings_dialog() {
        use egui_kittest::kittest::{NodeT, Queryable};
        use egui_kittest::Harness;
        let (_d, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let mut h = Harness::builder()
            .with_size([900.0, 760.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.run_steps(2);
        h.get_by_label("App settings").click();
        h.run_steps(2);
        h.get_by_label("Enable diagnostics logging");
        for row in [
            "Closing behavior",
            "Restore from notification area",
            "New child windows",
            "Prevent system sleep",
            "Logout behavior",
            "Detect existing connections",
            "RDP profile signing",
            "Color theme",
        ] {
            h.get_by_label(row);
        }
        for fixed in ["Detect existing connections", "RDP profile signing"] {
            assert!(
                h.get_by_role_and_label(egui::accesskit::Role::ComboBox, fixed)
                    .accesskit_node()
                    .is_disabled(),
                "{fixed} is fixed"
            );
        }
        assert!(
            !h.get_by_role_and_label(egui::accesskit::Role::ComboBox, "Logout behavior")
                .accesskit_node()
                .is_disabled(),
            "logout behavior is selectable"
        );
        assert!(
            !h.get_by_label("Show BroSSH").accesskit_node().is_disabled(),
            "the App settings restore action is available"
        );
        assert!(h.get_by_label("OK").accesskit_node().is_disabled());
        assert!(
            !h.state().settings.keep_running_on_close,
            "Always exit by default"
        );
        h.get_by_label("Enable diagnostics logging").scroll_to_me();
        h.run();
        h.get_by_label("Enable diagnostics logging").click();
        h.run_steps(2);
        h.get_by_role_and_label(egui::accesskit::Role::ComboBox, "Closing behavior")
            .click();
        h.run_steps(2);
        h.get_by_label("Keep running while sessions are open")
            .click();
        h.run_steps(2);
        assert!(!h.get_by_label("OK").accesskit_node().is_disabled());
        assert!(
            !h.state().settings.keep_running_on_close,
            "not applied before OK"
        );
        h.get_by_label("OK").scroll_to_me();
        h.run();
        h.get_by_label("OK").click();
        h.run_steps(2);
        assert!(h.state().settings.keep_running_on_close, "applied on OK");
        let saved = Settings::load(&h.state().core.paths.settings()).expect("saved");
        assert!(saved.keep_running_on_close, "and saved");
        assert!(saved.diagnostics_logging, "diagnostics on persists");

        h.get_by_label("App settings").click();
        h.run_steps(2);
        h.get_by_label("Enable diagnostics logging").scroll_to_me();
        h.run();
        h.get_by_label("Enable diagnostics logging").click();
        h.run_steps(2);
        h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Prevent system sleep").scroll_to_me();
        h.run();
        h.get_by_role_and_label(egui::accesskit::Role::CheckBox, "Prevent system sleep")
            .click();
        h.run_steps(1);
        h.get_by_label("OK").scroll_to_me();
        h.run();
        h.get_by_label("OK").click();
        h.run_steps(2);
        assert!(h.state().settings.prevent_sleep, "sleep preference applies");
        assert!(
            !h.state().settings.diagnostics_logging,
            "diagnostics toggles back off"
        );
        assert!(
            Settings::load(&h.state().core.paths.settings())
                .expect("saved")
                .prevent_sleep,
            "sleep preference persists"
        );
    }





    #[test]
    #[ignore]
    fn host_key_verification_dialog_against_a_real_server() {
        use egui_kittest::kittest::Queryable;
        use egui_kittest::Harness;
        use std::time::Instant;
        let var = |k: &str| std::env::var(k).ok();
        let (Some(host), Some(user), Some(agent)) = (
            var("BROSSH_TEST_HOST"),
            var("BROSSH_TEST_USER"),
            var("BROSSH_TEST_AGENT"),
        ) else {
            eprintln!("skipped: BROSSH_TEST_HOST / _USER / _AGENT not set");
            return;
        };
        let port: u16 = var("BROSSH_TEST_PORT")
            .and_then(|p| p.parse().ok())
            .unwrap_or(22);

        std::env::set_var("SSH_AUTH_SOCK", &agent);

        let (_d, _rt, app) = app();
        app.core.unlock(b"correct horse").expect("unlock");
        let profile = Profile {
            certificate: None,
            name: "live".into(),
            host: host.clone(),
            port,
            user,
            auth_method: AuthMethod::Agent,
            secret_id: None,
            forwarding: Vec::new(),
            terminal: TerminalPreferences {
                terminal_type: "xterm-256color".into(),
                columns: 80,
                rows: 24,
            },
        };
        app.core
            .save_profile(profile, None, None)
            .expect("save profile");
        let known_hosts = app.core.paths.known_hosts();
        let recorded = || {
            ssh_transport::KnownHosts::open(&known_hosts)
                .expect("known_hosts")
                .fingerprints(&host, port)
        };

        let mut h = Harness::builder()
            .with_size([820.0, 640.0])
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        h.state_mut().reload_profiles();
        h.state_mut().load_profile("live");
        h.step();


        fn until(
            h: &mut Harness<'_, BrosshApp>,
            what: &str,
            done: impl Fn(&Harness<'_, BrosshApp>) -> bool,
        ) {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !done(h) {
                if Instant::now() >= deadline {
                    let st = h.state();
                    let log: Vec<_> = st.log.iter().map(|e| e.text.as_str()).collect();
                    panic!(
                        "timed out waiting for {what}: pending={:?} open challenges={} log={log:?}",
                        st.pending_connects,
                        st.core.challenges().len()
                    );
                }
                std::thread::sleep(Duration::from_millis(30));
                h.step();
            }

            h.step();
        }
        let dialog_open =
            |h: &Harness<'_, BrosshApp>| h.query_by_label("Accept for This Connection").is_some();
        let connected = |h: &Harness<'_, BrosshApp>| h.state().live_session().is_some();
        let idle = |h: &Harness<'_, BrosshApp>| {
            !h.state().connecting() && h.state().live_session().is_none()
        };


        h.get_by_label("Log in").click();
        until(&mut h, "the dialog", dialog_open);
        h.step();
        h.get_by_label("New host key");
        h.get_by_label(&format!("Connecting to {host}:{port}"));
        h.get_by_label("Abort");
        let sha = match &h.state().core.challenges()[0].kind {
            ChallengeKind::HostKey { facts, .. } => facts.sha256.clone(),
            other => panic!("expected a host-key question, got {other:?}"),
        };
        h.get_by_label(&sha);
        h.get_by_label("Cancel").click();
        until(&mut h, "the cancelled login to finish", idle);
        assert!(
            h.state()
                .log
                .iter()
                .any(|e| e.text.contains("was not accepted")),
            "the refusal is logged"
        );
        assert!(recorded().is_empty(), "Cancel records nothing");


        h.get_by_label("Log in").click();
        until(&mut h, "the dialog", dialog_open);
        h.step();
        h.get_by_label("Accept for This Connection").click();
        until(&mut h, "the session", connected);
        assert!(recorded().is_empty(), "accept once writes nothing");
        until(&mut h, "the terminal channel", |h| {
            h.state()
                .log
                .iter()
                .any(|e| e.text == "Terminal channel opened.")
        });
        for line in [
            format!("Connecting to {host}:{port}."),
            "Host key accepted for this connection.".to_string(),
            "Attempting publickey authentication.".to_string(),
            "Authentication completed.".to_string(),
        ] {
            assert!(
                h.state().log.iter().any(|e| e.text == line),
                "log has {line:?}"
            );
        }
        assert_eq!(h.state().windows.len(), 1, "the terminal window opened");


        h.get_by_label("Log out").click_accesskit();
        h.get_by_label("Confirm logout");
        h.get_by_label("Cancel").click();
        assert!(connected(&h), "cancel keeps the session open");
        h.get_by_label("Log out").click_accesskit();
        h.get_by_label("Disconnect").click();
        until(&mut h, "log out", idle);
        until(&mut h, "the session's windows to close", |h| {
            h.state().windows.is_empty()
        });


        h.get_by_label("Log in").click_accesskit();
        until(&mut h, "the dialog", dialog_open);
        h.step();
        h.get_by_label("Accept and Save").click();
        until(&mut h, "the session", connected);
        assert_eq!(recorded(), vec![format!("SHA256:{sha}")]);


        h.get_by_label("Log out").click_accesskit();
        h.get_by_label("Disconnect").click();
        until(&mut h, "log out", idle);


        h.get_by_label("Log in").click_accesskit();
        until(&mut h, "the session", connected);
        assert!(h.state().core.challenges().is_empty());
    }

    #[test]
    fn clipboard_hotkey_toggles_history_and_copies_are_recorded() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        let mut harness = egui_kittest::Harness::builder()
            .with_size([760.0, 560.0])
            .build_ui_state(
                |ui, app: &mut BrosshApp| {
                    let ctx = ui.ctx().clone();
                    if ui.button("Copy host").clicked() { ctx.copy_text("10.0.0.7".into()); }
                    if ui.button("Copy key").clicked() {
                        ctx.copy_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----".into());
                    }
                    app.clipboard_window(&ctx);
                    app.record_copies(&ctx);
                },
                app,
            );
        harness.run();
        assert!(harness.query_by_label("Clipboard history").is_none());
        harness.get_by_label("Copy host").click();
        harness.run();
        harness.get_by_label("Copy key").click();
        harness.run();
        assert_eq!(harness.state().clipboard.recent().collect::<Vec<_>>(), ["10.0.0.7"]);
        assert_eq!(harness.state().clipboard.skipped, 1);
        harness.key_press_modifiers(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, egui::Key::V);
        harness.run();
        assert!(harness.state().clipboard_open);
        harness.get_by_label("Clipboard history");
        harness.get_by_label("Save as slot…");
        harness.key_press_modifiers(egui::Modifiers::COMMAND | egui::Modifiers::SHIFT, egui::Key::V);
        harness.run();
        assert!(!harness.state().clipboard_open);
    }

    #[test]
    fn sessions_open_as_workspace_tabs_and_close() {
        use egui_kittest::kittest::Queryable;
        let (_dir, _rt, app) = app();
        app.core.unlock(b"correct horse").unwrap();
        let mut harness = egui_kittest::Harness::builder()
            .with_size(egui::vec2(1000.0, 700.0))
            .with_max_steps(16)
            .with_accessibility_check(false)
            .build_ui_state(|ui, app: &mut BrosshApp| app.draw(ui), app);
        harness.run();
        let ctx = harness.ctx.clone();
        harness.state_mut().open_network_scanner(&ctx);
        harness.run();
        let id = harness.state().windows[0].viewport;
        assert!(!harness.state().windows[0].detached);
        assert_eq!(harness.state().workspace_active, Some(id));
        harness.get_by_label("Network Scanner");
        harness.get_by_label("Profile editor").click();
        harness.run();
        assert_eq!(harness.state().workspace_active, None);
        harness.state_mut().open_network_scanner(&ctx);
        harness.run();
        assert_eq!(harness.state().windows.len(), 1, "the scanner tab is reused");
        assert_eq!(harness.state().workspace_active, Some(id));
        harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::W);
        harness.run();
        assert!(harness.state().windows.is_empty());
        assert_eq!(harness.state().workspace_active, None);
    }

    #[test]
    fn workspace_selection_releases_focus_and_removed_tab_selects_neighbor() {
        let (_dir, _rt, mut app) = app();
        let ctx = egui::Context::default();
        for name in ["first", "middle", "last"] {
            let tab = crate::netscan_tab::NetscanTab::new(app.core.clone());
            app.open_window(&ctx, name.into(), SessionView::Discovery(Box::new(tab)));
        }
        let previous = app.workspace_tabs();
        let field = egui::Id::new("old-text-field");
        ctx.memory_mut(|memory| memory.request_focus(field));
        app.activate_workspace(&ctx, Some(previous[1]));
        assert_eq!(ctx.memory(|memory| memory.focused()), None);
        app.windows.retain(|window| window.viewport != previous[1]);
        app.reconcile_workspace(&ctx, &previous);
        assert_eq!(app.workspace_active, Some(previous[2]));

        let previous = app.workspace_tabs();
        app.windows.retain(|window| window.viewport != previous[1]);
        app.reconcile_workspace(&ctx, &previous);
        assert_eq!(app.workspace_active, Some(previous[0]));
    }

    #[test]
    fn workspace_detach_and_return_preserves_session_and_selects_neighbor() {
        let (_dir, _rt, mut app) = app();
        let ctx = egui::Context::default();
        for name in ["first", "second"] {
            let tab = crate::netscan_tab::NetscanTab::new(app.core.clone());
            app.open_window(&ctx, name.into(), SessionView::Discovery(Box::new(tab)));
        }
        let ids = app.workspace_tabs();
        let active = ids[1];
        let address = match &app.windows[1].view {
            SessionView::Discovery(tab) => &**tab as *const _ as usize,
            _ => unreachable!(),
        };
        app.detach_workspace(&ctx, active);
        assert_eq!(app.workspace_tabs(), vec![ids[0]]);
        assert_eq!(app.workspace_active, Some(ids[0]));
        assert_eq!(app.windows.len(), 2);
        assert!(app.windows[1].detached);
        app.attach_workspace(&ctx, active);
        assert_eq!(app.workspace_tabs(), ids);
        assert_eq!(app.workspace_active, Some(active));
        let returned_address = match &app.windows[1].view {
            SessionView::Discovery(tab) => &**tab as *const _ as usize,
            _ => unreachable!(),
        };
        assert_eq!(address, returned_address);
    }

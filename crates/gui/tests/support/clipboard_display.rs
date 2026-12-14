

use std::io::Write;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const ROLE: &str = "BROSSH_CLIPBOARD_TEST_ROLE";
const COPY: &str = "terminal::tests::copy_through_the_toolbar_reads_back_on_the_clipboard";
const PASTE: &str = "terminal::tests::shift_insert_reads_native_clipboard_into_direct_input";
const SUITE: &str = "terminal::tests::suite_runs_without_a_display";

struct Server(Child, std::path::PathBuf, std::path::PathBuf);
#[cfg(unix)]
fn inode(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}
impl Drop for Server {
    fn drop(&mut self) {
        
        
        let owned = std::fs::read_to_string(&self.2)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            == Some(self.0.id());
        let files: Vec<_> = [&self.1, &self.2]
            .into_iter()
            .filter_map(|p| inode(p).map(|id| (p.clone(), id)))
            .collect();
        let _ = self.0.kill();
        let _ = self.0.wait();
        if owned {
            for (path, id) in files {
                if inode(&path) == Some(id) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

fn checked(output: Output, expected: &[&str]) -> Result<(), String> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    
    if !stderr.is_empty() {
        std::io::stderr()
            .write_all(stderr.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if !output.status.success() {
        return Err(format!(
            "clipboard child {}\n{stdout}\n{stderr}",
            output.status
        ));
    }
    for name in expected {
        if !stdout.contains(&format!("test {name} ... ok")) {
            return Err(format!(
                "clipboard assertion body did not run: {name}\n{stdout}\n{stderr}"
            ));
        }
    }
    Ok(())
}

fn run_native_pair() -> Result<(), String> {
    assert!(
        std::env::var_os("DISPLAY").is_none(),
        "headless supervisor must start without DISPLAY"
    );
    
    
    for number in 90..1090 {
        let socket = format!("/tmp/.X11-unix/X{number}");
        if std::path::Path::new(&socket).exists()
            || std::path::Path::new(&format!("/tmp/.X{number}-lock")).exists()
        {
            continue;
        }
        let display = format!(":{number}");
        let child = Command::new("Xvfb")
            .args([&display, "-screen", "0", "800x600x24", "-nolisten", "tcp"])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn();
        let child = match child {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                
                
                let listing = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                    .args([COPY, PASTE, "--exact", "--ignored", "--list"])
                    .output()
                    .map_err(|e| e.to_string())?;
                assert!(listing.status.success());
                let listing = String::from_utf8_lossy(&listing.stdout);
                for name in [COPY, PASTE] {
                    assert!(listing.contains(&format!("{name}: test")));
                    eprintln!("{name}: ignored — Xvfb missing from PATH: {error}");
                }
                return Ok(());
            }
            Err(error) => return Err(format!("could not start Xvfb: {error}")),
        };
        let mut server = Server(
            child,
            socket.clone().into(),
            format!("/tmp/.X{number}-lock").into(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if server.0.try_wait().map_err(|e| e.to_string())?.is_some() {
                break; 
            }
            if std::path::Path::new(&socket).exists() && x11rb::connect(Some(&display)).is_ok() {
                let output = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                    .args([
                        COPY,
                        PASTE,
                        "--exact",
                        "--ignored",
                        "--test-threads=1",
                        "--nocapture",
                    ])
                    .env(ROLE, "native")
                    .env("DISPLAY", &display)
                    .env_remove("WAYLAND_DISPLAY")
                    .output()
                    .map_err(|e| e.to_string())?;
                
                
                return checked(output, &[COPY, PASTE]);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "Xvfb {display} did not become ready within five seconds"
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    Err("no free Xvfb display in socket range 90..1090".into())
}

pub fn headless_suite() {
    let result = if std::env::var(ROLE).as_deref() == Ok("headless") {
        run_native_pair().and_then(|_| run_native_pair())
    } else {
        Command::new(std::env::current_exe().expect("unit-test executable"))
            .args([SUITE, "--exact", "--nocapture"])
            .env(ROLE, "headless")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .map_err(|e| e.to_string())
            .and_then(|output| checked(output, &[SUITE]))
    };
    if let Err(reason) = result {
        eprintln!("native clipboard prerequisite/execution failed: {reason}");
        panic!("{reason}");
    }
}

#[test]
fn display_guard_twice_does_not_accumulate_files() {
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let lock = dir.path().join("lock");
    for _ in 0..2 {
        let child = Command::new("sleep").arg("10").spawn().unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::write(&lock, child.id().to_string()).unwrap();
        drop(Server(child, socket.clone(), lock.clone()));
        drop(listener);
        assert!(!socket.exists());
        assert!(!lock.exists());
    }
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::write(&lock, "0").unwrap();
    let child = Command::new("sleep").arg("10").spawn().unwrap();
    drop(Server(child, socket.clone(), lock.clone()));
    assert!(
        socket.exists() && lock.exists(),
        "another server's files survive"
    );
    drop(listener);
}

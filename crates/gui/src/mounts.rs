





use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;


const FORBIDDEN: [&str; 7] = [
    "passive",
    "directport",
    "ssh_command",
    "ssh_protocol",
    "sftp_server",
    "slave",
    "proxycommand",
];


pub struct Mount {
    pub mountpoint: PathBuf,
    pub read_only: bool,
    child: tokio::process::Child,
    bridge: tokio::task::JoinHandle<()>,
}


pub fn sshfs_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("BROSSH_SSHFS").map(PathBuf::from) {
        return p.is_file().then_some(p);
    }
    find_on_path("sshfs")
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&audit::observe(
        std::env::var_os("PATH"),
        "gui",
        "find_on_path",
        file!(),
        line!(),
    )?)
    .map(|d| d.join(name))
    .find(|p| p.is_file())
}

fn fusermount() -> Option<PathBuf> {
    find_on_path("fusermount3").or_else(|| find_on_path("fusermount"))
}



pub fn parse_options(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for opt in text
        .split([',', ' ', '\n'])
        .map(str::trim)
        .filter(|o| !o.is_empty())
    {
        let key = opt.split('=').next().unwrap_or(opt).to_ascii_lowercase();
        if FORBIDDEN.contains(&key.as_str()) {
            return audit::observe(
                Err(format!(
                    "sshfs option '{opt}' is not allowed: the mount always uses this session"
                )),
                "gui",
                "parse_options",
                file!(),
                line!(),
            );
        }
        if !opt
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_=./-:".contains(c))
        {
            return audit::observe(
                Err(format!(
                    "sshfs option '{opt}' has characters sshfs options never use"
                )),
                "gui",
                "parse_options",
                file!(),
                line!(),
            );
        }
        out.push(opt.to_string());
    }
    audit::observe(Ok(out), "gui", "parse_options", file!(), line!())
}


pub fn is_mounted(path: &Path) -> bool {
    let Ok(want) = path.canonicalize() else {
        return false;
    };
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    info.lines().any(|l| {
        l.split(' ')
            .nth(4)
            .is_some_and(|m| unescape(m) == want.to_string_lossy())
    })
}


fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let code: String = chars.by_ref().take(3).collect();
            if let Ok(n) = u8::from_str_radix(&code, 8) {
                out.push(n as char);
                continue;
            }
            out.push('\\');
            out.push_str(&code);
        } else {
            out.push(c);
        }
    }
    out
}




pub async fn mount(
    session: &ssh_transport::SshSession,
    label: &str,
    mountpoint: &Path,
    read_only: bool,
    single_threaded: bool,
    options: &str,
) -> Result<Mount, String> {
    let sshfs = audit::observe(
        sshfs_binary()
            .ok_or("sshfs is not installed (install the sshfs package, or set BROSSH_SSHFS)"),
        "gui",
        "mount",
        file!(),
        line!(),
    )?;
    let extra = audit::observe(parse_options(options), "gui", "mount", file!(), line!())?;
    if !mountpoint.is_absolute() {
        return audit::observe(
            Err(format!(
                "{}: the mount point must be an absolute path",
                mountpoint.display()
            )),
            "gui",
            "mount",
            file!(),
            line!(),
        );
    }
    let meta = audit::observe(
        audit::observe(
            std::fs::metadata(mountpoint).map_err(|e| format!("{}: {e}", mountpoint.display())),
            "gui",
            "mount",
            file!(),
            line!(),
        ),
        "gui",
        "mount",
        file!(),
        line!(),
    )?;
    if !meta.is_dir() {
        return audit::observe(
            Err(format!("{}: not a folder", mountpoint.display())),
            "gui",
            "mount",
            file!(),
            line!(),
        );
    }
    if is_mounted(mountpoint) {
        return audit::observe(
            Err(format!(
                "{}: something is already mounted there",
                mountpoint.display()
            )),
            "gui",
            "mount",
            file!(),
            line!(),
        );
    }
    if audit::observe(
        audit::observe(
            std::fs::read_dir(mountpoint).map_err(|e| e.to_string()),
            "gui",
            "mount",
            file!(),
            line!(),
        ),
        "gui",
        "mount",
        file!(),
        line!(),
    )?
    .next()
    .is_some()
    {
        return audit::observe(
            Err(format!("{}: the folder is not empty", mountpoint.display())),
            "gui",
            "mount",
            file!(),
            line!(),
        );
    }
    let stream = audit::observe(
        audit::observe(
            session.sftp_stream().await.map_err(|e| e.to_string()),
            "gui",
            "mount",
            file!(),
            line!(),
        ),
        "gui",
        "mount",
        file!(),
        line!(),
    )?;
    let mut opts = vec![
        "passive".to_string(),
        format!("fsname=brossh:{label}"),
        "subtype=brossh".into(),
    ];
    if read_only {
        opts.push("ro".into());
    }
    opts.extend(extra);
    let mut cmd = tokio::process::Command::new(&sshfs);
    if single_threaded {
        
        cmd.arg("-s");
    }
    let mut child = audit::observe(
        audit::observe(
            cmd.arg("-f")
                .arg("-o")
                .arg(opts.join(","))
                
                
                .arg(format!("{}:", label.replace(':', "_")))
                .arg(mountpoint)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| format!("could not start {}: {e}", sshfs.display())),
            "gui",
            "mount",
            file!(),
            line!(),
        ),
        "gui",
        "mount",
        file!(),
        line!(),
    )?;
    let (mut child_in, mut child_out) = (
        audit::observe(
            child.stdin.take().ok_or("no stdin"),
            "gui",
            "mount",
            file!(),
            line!(),
        )?,
        audit::observe(
            child.stdout.take().ok_or("no stdout"),
            "gui",
            "mount",
            file!(),
            line!(),
        )?,
    );
    let mut stderr = audit::observe(
        child.stderr.take().ok_or("no stderr"),
        "gui",
        "mount",
        file!(),
        line!(),
    )?;
    let bridge = tokio::spawn(async move {
        let (mut rx, mut tx) = tokio::io::split(stream);
        let up = tokio::io::copy(&mut child_out, &mut tx);
        let down = tokio::io::copy(&mut rx, &mut child_in);
        let _ = tokio::join!(up, down);
    });
    
    for _ in 0..200 {
        if is_mounted(mountpoint) {
            return Ok(Mount {
                mountpoint: mountpoint.to_path_buf(),
                read_only,
                child,
                bridge,
            });
        }
        if let Ok(Some(status)) = child.try_wait() {
            let mut err = String::new();
            let _ = stderr.read_to_string(&mut err).await;
            bridge.abort();
            return audit::observe(
                Err(format!("sshfs exited ({status}): {}", err.trim())),
                "gui",
                "mount",
                file!(),
                line!(),
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let _ = child.kill().await;
    bridge.abort();
    audit::observe(
        audit::observe(
            Err(format!(
                "{}: the mount did not appear in time",
                mountpoint.display()
            )),
            "gui",
            "mount",
            file!(),
            line!(),
        ),
        "gui",
        "mount",
        file!(),
        line!(),
    )
}




pub async fn unmount(mut m: Mount) -> Result<(), String> {
    let mp = m.mountpoint.clone();
    let mut result = Ok(());
    if is_mounted(&mp) {
        let fm = audit::observe(
            fusermount().ok_or("fusermount is not installed"),
            "gui",
            "unmount",
            file!(),
            line!(),
        )?;
        let normal = tokio::process::Command::new(&fm)
            .arg("-u")
            .arg(&mp)
            .output()
            .await;
        if !matches!(&normal, Ok(o) if o.status.success()) {
            let lazy = tokio::process::Command::new(&fm)
                .args(["-u", "-z"])
                .arg(&mp)
                .output()
                .await;
            result = match audit::observe(lazy, "gui", "unmount", file!(), line!()) {
                Ok(o) if o.status.success() => Ok(()),
                Ok(o) => audit::observe(
                    Err(format!(
                        "{}: {}",
                        mp.display(),
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    "gui",
                    "unmount",
                    file!(),
                    line!(),
                ),
                Err(e) => audit::observe(
                    Err(format!("{}: {e}", fm.display())),
                    "gui",
                    "unmount",
                    file!(),
                    line!(),
                ),
            };
        }
    }
    
    if tokio::time::timeout(Duration::from_secs(3), m.child.wait())
        .await
        .is_err()
    {
        let _ = m.child.kill().await;
    }
    m.bridge.abort();
    if result.is_ok() && is_mounted(&mp) {
        result = audit::observe(
            Err(format!("{}: still mounted", mp.display())),
            "gui",
            "unmount",
            file!(),
            line!(),
        );
    }
    audit::observe(result, "gui", "unmount", file!(), line!())
}


pub async fn drop_mount(m: Mount) {
    if is_mounted(&m.mountpoint) {
        if let Some(fm) = fusermount() {
            let _ = tokio::process::Command::new(fm)
                .args(["-u", "-z"])
                .arg(&m.mountpoint)
                .output()
                .await;
        }
    }
    let _ = unmount(m).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_that_bypass_the_session_are_refused() {
        assert_eq!(
            parse_options("reconnect, uid=1000 cache=yes").expect("ok"),
            ["reconnect", "uid=1000", "cache=yes"]
        );
        for bad in [
            "passive",
            "directport=22",
            "ssh_command=ssh",
            "SFTP_SERVER=/x",
            "a;b",
            "x=$(id)",
        ] {
            assert!(parse_options(bad).is_err(), "{bad}");
        }
        assert_eq!(unescape(r"/tmp/a\040b"), "/tmp/a b");
    }
}

#[cfg(unix)]
mod ffi;








use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Welcome,
    License,
    Location,
    Options,
    Elevation,
    Progress,
    Finish,
}

pub const SCREENS: [Screen; 7] = [
    Screen::Welcome,
    Screen::License,
    Screen::Location,
    Screen::Options,
    Screen::Elevation,
    Screen::Progress,
    Screen::Finish,
];

impl Screen {
    pub fn title(self) -> &'static str {
        match self {
            Self::Welcome => "Welcome",
            Self::License => "License",
            Self::Location => "Install location",
            Self::Options => "Options",
            Self::Elevation => "Elevation",
            Self::Progress => "Progress",
            Self::Finish => "Finish",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub location: String,
    pub desktop_shortcut: bool,
    pub menu_entry: bool,
    pub path_symlink: bool,
    pub launch_on_finish: bool,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            location: "/opt/brossh".into(),
            desktop_shortcut: true,
            menu_entry: true,
            path_symlink: false,
            launch_on_finish: true,
        }
    }
}

#[derive(Default)]
pub struct Wizard {
    step: usize,
    pub plan: Plan,
    pub accepted: bool,
    pub progress: f32,
}

impl Wizard {
    pub fn screen(&self) -> Screen {
        SCREENS[self.step]
    }

    pub fn step(&self) -> usize {
        self.step
    }

    pub fn can_next(&self) -> bool {
        match self.screen() {
            Screen::License => self.accepted,
            Screen::Location => {
                !self.plan.location.trim().is_empty()
                    && !self.plan.location.contains('\0')
                    && std::path::Path::new(&self.plan.location).is_absolute()
            }
            Screen::Elevation => elevate(&self.plan),
            Screen::Progress => self.progress >= 1.0,
            Screen::Finish => false,
            _ => true,
        }
    }

    pub fn next(&mut self) {
        if self.can_next() {
            self.step += 1;
            if self.screen() == Screen::Progress {
                self.progress = 0.0;
            }
        }
    }

    pub fn back(&mut self) {
        self.step = self.step.saturating_sub(1);
    }

    
    pub fn advance_preview(&mut self, delta: f32) {
        if self.screen() == Screen::Progress && delta.is_finite() && delta > 0.0 {
            self.progress = (self.progress + delta).min(1.0);
        }
    }
}


fn payload_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "installer has no parent directory".to_string())?;
    let payload = dir.join("payload");
    if !payload.is_dir() {
        return Err(format!(
            "payload directory not found: {}",
            payload.display()
        ));
    }
    Ok(payload)
}

fn copy_payload(src_name: &str, dest: &Path) -> Result<(), String> {
    let src = payload_dir()?.join(src_name);
    let bytes = fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(dest, &bytes).map_err(|e| format!("write {}: {e}", dest.display()))?;
    Ok(())
}


pub fn install_client(plan: &Plan) -> Result<(), String> {
    let bindir = Path::new(&plan.location).join("bin");
    fs::create_dir_all(&bindir).map_err(|e| format!("mkdir {}: {e}", bindir.display()))?;
    
    
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(Path::new(&plan.location), fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", plan.location))?;
        fs::set_permissions(&bindir, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", bindir.display()))?;
    }
    for bin in ["brossh-gui", "brossh"] {
        let dest = bindir.join(bin);
        copy_payload(bin, &dest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perm = fs::metadata(&dest)
                .map_err(|e| format!("stat {}: {e}", dest.display()))?
                .permissions();
            perm.set_mode(0o755);
            fs::set_permissions(&dest, perm)
                .map_err(|e| format!("chmod {}: {e}", dest.display()))?;
        }
    }
    
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink("brossh", bindir.join("brossh-ctrl"));
        let _ = std::os::unix::fs::symlink("brossh", bindir.join("brossh-mcp"));
    }
    if plan.path_symlink {
        let target = bindir.join("brossh");
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&target, "/usr/local/bin/brossh");
        }
        #[cfg(not(unix))]
        {
            let _ = target;
        }
    }
    if plan.desktop_shortcut || plan.menu_entry {
        write_desktop_entry(plan)?;
        install_icon()?;
    }
    Ok(())
}



fn install_icon() -> Result<(), String> {
    let sizes: &[(u32, &[u8])] = &[
        (16, include_bytes!("../../../assets/brossh-16.png")),
        (24, include_bytes!("../../../assets/brossh-24.png")),
        (32, include_bytes!("../../../assets/brossh-32.png")),
        (48, include_bytes!("../../../assets/brossh-48.png")),
        (64, include_bytes!("../../../assets/brossh-64.png")),
        (128, include_bytes!("../../../assets/brossh-128.png")),
        (256, include_bytes!("../../../assets/brossh-256.png")),
        (512, include_bytes!("../../../assets/brossh-512.png")),
    ];
    for (size, bytes) in sizes {
        let dir = Path::new("/usr/share/icons/hicolor")
            .join(format!("{size}x{size}"))
            .join("apps");
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        fs::write(dir.join("io.github.brossh.BroSSH.png"), *bytes)
            .map_err(|e| format!("write icon: {e}"))?;
    }
    Ok(())
}

fn write_desktop_entry(plan: &Plan) -> Result<(), String> {
    let entry = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=BroSSH\n\
         Comment=Your terminal. Your next connection.\n\
         Exec={}/bin/brossh-gui\n\
         Icon=io.github.brossh.BroSSH\n\
         Terminal=false\n\
         Categories=Network;TerminalEmulator;\n",
        plan.location
    );
    if plan.desktop_shortcut {
        if let Some(home) = std::env::var_os("HOME") {
            let desktop = Path::new(&home).join("Desktop/io.github.brossh.BroSSH.desktop");
            fs::create_dir_all(desktop.parent().unwrap()).map_err(|e| format!("mkdir: {e}"))?;
            fs::write(&desktop, entry.as_bytes()).map_err(|e| format!("write desktop: {e}"))?;
        }
    }
    if plan.menu_entry {
        let dir = Path::new("/usr/share/applications");
        if dir.is_dir() {
            fs::write(
                dir.join("io.github.brossh.BroSSH.desktop"),
                entry.as_bytes(),
            )
            .map_err(|e| format!("write menu entry: {e}"))?;
        }
    }
    Ok(())
}


pub fn elevate(plan: &Plan) -> bool {
    #[cfg(unix)]
    {
        if ffi::effective_user_is_root() {
            return true;
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if Path::new(&plan.location).starts_with(Path::new(&home)) {
            return true;
        }
    }
    false
}


pub fn perform_install(plan: &Plan) -> Result<(), String> {
    install_client(plan)
}


pub fn dry_run(plan: &Plan) -> String {
    let mut text = format!("BroSSH {} — install plan\n\n", env!("CARGO_PKG_VERSION"),);
    for (index, screen) in SCREENS.iter().enumerate() {
        writeln!(text, "{}. {}\n", index + 1, screen.title()).unwrap();
    }
    writeln!(text, "Location: {}", plan.location).unwrap();
    writeln!(text, "Desktop shortcut: {}", plan.desktop_shortcut).unwrap();
    writeln!(text, "Applications-menu entry: {}", plan.menu_entry).unwrap();
    writeln!(
        text,
        "PATH symlink /usr/local/bin/brossh: {}",
        plan.path_symlink
    )
    .unwrap();
    writeln!(text, "Launch on finish: {}", plan.launch_on_finish).unwrap();
    writeln!(text, "Deploy: client suite").unwrap();
    text.push_str("\nRun with --install to perform these operations.\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_gates_license_location_and_elevation() {
        let mut wizard = Wizard::default();
        assert_eq!(wizard.screen(), Screen::Welcome);
        wizard.next();
        assert_eq!(wizard.screen(), Screen::License);
        wizard.next();
        assert_eq!(wizard.screen(), Screen::License);
        wizard.accepted = true;
        wizard.next();
        wizard.plan.location = "relative/path".into();
        assert!(!wizard.can_next());
        wizard.plan.location = "/opt/brossh".into();
        wizard.next();
        wizard.next();
        assert_eq!(wizard.screen(), Screen::Elevation);
    }

    #[test]
    fn progress_screen_advances_only_when_complete() {
        let mut wizard = Wizard::default();
        wizard.step = SCREENS.iter().position(|s| *s == Screen::Progress).unwrap();
        wizard.progress = 0.0;
        wizard.advance_preview(0.5);
        assert!(!wizard.can_next());
        wizard.advance_preview(0.5);
        wizard.next();
        assert_eq!(wizard.screen(), Screen::Finish);
        wizard.back();
        assert_eq!(wizard.screen(), Screen::Progress);
    }

    #[test]
    fn elevation_requires_rights_when_destination_needs_root() {
        let mut wizard = Wizard::default();
        wizard.plan.location = "/opt/brossh".into();
        wizard.step = SCREENS
            .iter()
            .position(|s| *s == Screen::Elevation)
            .unwrap();
        
        assert!(!wizard.can_next());
    }

    #[test]
    fn dry_run_lists_all_screens_and_plan() {
        let plan = Plan::default();
        let output = dry_run(&plan);
        for screen in SCREENS {
            assert!(output.contains(screen.title()));
        }
        assert!(output.contains("/opt/brossh"));
        assert!(!output.contains("model"));
    }
}



use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    
    pub data_dir: PathBuf,
    
    pub config_dir: PathBuf,
    pub control_socket: PathBuf,
}

impl Paths {
    pub fn from_vars(
        xdg_data: Option<&str>,
        xdg_config: Option<&str>,
        xdg_runtime: Option<&str>,
        home: Option<&str>,
    ) -> Option<Self> {
        let nonempty = |s: Option<&str>| s.filter(|v| !v.is_empty()).map(PathBuf::from);
        let home_dir = nonempty(home);
        let data = audit::observe(
            nonempty(xdg_data).or_else(|| home_dir.as_ref().map(|h| h.join(".local/share"))),
            "gui",
            "from_vars",
            file!(),
            line!(),
        )?;
        let config = audit::observe(
            nonempty(xdg_config).or_else(|| home_dir.as_ref().map(|h| h.join(".config"))),
            "gui",
            "from_vars",
            file!(),
            line!(),
        )?;
        let control_socket = audit::observe(
            brossh_control::socket_path_from(xdg_runtime, home),
            "gui",
            "from_vars",
            file!(),
            line!(),
        )?;
        Some(Self {
            data_dir: data.join("brossh"),
            config_dir: config.join("brossh"),
            control_socket,
        })
    }

    pub fn from_env() -> Option<Self> {
        let v = |k| std::env::var(k).ok();
        let (d, c, r, h) = (
            v("XDG_DATA_HOME"),
            v("XDG_CONFIG_HOME"),
            v("XDG_RUNTIME_DIR"),
            v("HOME"),
        );
        Self::from_vars(d.as_deref(), c.as_deref(), r.as_deref(), h.as_deref())
    }

    
    pub fn under(root: &Path) -> Self {
        Self {
            data_dir: root.join("data"),
            config_dir: root.join("config"),
            control_socket: root.join("run").join("control.sock"),
        }
    }

    pub fn vault(&self) -> PathBuf {
        self.data_dir.join("vault.db")
    }
    pub fn known_hosts(&self) -> PathBuf {
        self.data_dir.join("known_hosts")
    }
    pub fn key_index(&self) -> PathBuf {
        self.data_dir.join("keys.json")
    }
    pub fn settings(&self) -> PathBuf {
        self.config_dir.join("gui.json")
    }
    pub fn mcp_token(&self) -> PathBuf {
        self.data_dir.join("mcp-token")
    }
    pub fn update_cache(&self) -> PathBuf {
        self.config_dir.join("updates.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_variables_win_over_home() {
        let p = Paths::from_vars(Some("/d"), Some("/c"), Some("/r"), Some("/h")).expect("paths");
        assert_eq!(p.vault(), PathBuf::from("/d/brossh/vault.db"));
        assert_eq!(p.settings(), PathBuf::from("/c/brossh/gui.json"));
        assert_eq!(p.control_socket, PathBuf::from("/r/brossh/control.sock"));
    }

    #[test]
    fn home_fallbacks() {
        let p = Paths::from_vars(None, Some(""), None, Some("/h")).expect("paths");
        assert_eq!(
            p.known_hosts(),
            PathBuf::from("/h/.local/share/brossh/known_hosts")
        );
        assert_eq!(p.settings(), PathBuf::from("/h/.config/brossh/gui.json"));
        assert_eq!(p.control_socket, PathBuf::from("/h/.brossh/control.sock"));
        assert!(Paths::from_vars(None, None, None, None).is_none());
    }
}

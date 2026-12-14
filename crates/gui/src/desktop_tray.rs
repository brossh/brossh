



use std::sync::{Arc, Mutex};

#[cfg(not(test))]
use ksni::TrayMethods;
use ksni::{
    menu::{MenuItem, StandardItem, SubMenu},
    Tray,
};

use crate::core::{Core, UiEvent};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Snapshot {
    state: ConnectionState,
    sessions: usize,
    connecting: usize,
}

impl Snapshot {
    fn from_counts(sessions: usize, connecting: usize) -> Self {
        Self {
            sessions,
            connecting,
            state: if sessions > 0 {
                ConnectionState::Connected
            } else if connecting > 0 {
                ConnectionState::Connecting
            } else {
                ConnectionState::Disconnected
            },
        }
    }
}

pub struct TrayController {
    snapshot: Arc<Mutex<Snapshot>>,
    handle: Arc<tokio::sync::Mutex<Option<ksni::Handle<TrayIcon>>>>,
    rt: tokio::runtime::Handle,
}

impl TrayController {
    pub fn start(core: Arc<Core>) -> Self {
        let snapshot = Arc::new(Mutex::new(Snapshot::default()));
        let handle = Arc::new(tokio::sync::Mutex::new(None));
        let rt = core.runtime().clone();
        let controller = Self {
            snapshot: snapshot.clone(),
            handle: handle.clone(),
            rt: rt.clone(),
        };
        
        
        #[cfg(test)]
        return controller;

        #[cfg(not(test))]
        {
            let tray = TrayIcon {
                core: core.clone(),
                snapshot: snapshot.clone(),
            };
            let tray_handle = handle.clone();
            rt.spawn(async move {
                match audit::observe(
                    tray.disable_dbus_name(false)
                        .assume_sni_available(true)
                        .spawn()
                        .await,
                    "gui",
                    "start",
                    file!(),
                    line!(),
                ) {
                    Ok(handle) => *tray_handle.lock().await = Some(handle),
                    Err(error) => core.error(format!("System tray unavailable: {error}")),
                }
            });
            controller
        }
    }

    
    
    pub fn refresh(&self, sessions: usize, connecting: usize) {
        let next = Snapshot::from_counts(sessions, connecting);
        let changed = {
            let mut current = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
            if *current == next {
                false
            } else {
                *current = next;
                true
            }
        };
        if changed {
            let handle = self.handle.clone();
            self.rt.spawn(async move {
                if let Some(handle) = handle.lock().await.as_ref() {
                    let _ = handle.update(|_| {}).await;
                }
            });
        }
    }
}

struct TrayIcon {
    core: Arc<Core>,
    snapshot: Arc<Mutex<Snapshot>>,
}

impl Tray for TrayIcon {
    fn id(&self) -> String {
        "brossh".into()
    }

    fn title(&self) -> String {
        let state = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
        match state.state {
            ConnectionState::Connected => format!("BroSSH — connected ({})", state.sessions),
            ConnectionState::Connecting => format!("BroSSH — connecting ({})", state.connecting),
            ConnectionState::Disconnected => "BroSSH — disconnected".into(),
        }
    }

    fn icon_name(&self) -> String {
        let state = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
        match state.state {
            ConnectionState::Connected => "network-transmit-receive",
            ConnectionState::Connecting => "network-connect",
            ConnectionState::Disconnected => "network-offline",
        }
        .into()
    }

    fn watcher_offline(&self, reason: ksni::OfflineReason) -> bool {
        log::warn!(
            "StatusNotifier tray host is unavailable: {reason:?}; application remains usable"
        );
        true
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let core = self.core.clone();
        let mut items = vec![action("Show BroSSH", move |_| {
            core.notify(UiEvent::ShowWindow)
        })];
        let sessions: Vec<_> = self
            .core
            .sessions()
            .into_iter()
            .filter(|session| !session.session.is_closed())
            .collect();

        let mut terminals = Vec::new();
        let mut sftp = Vec::new();
        let mut logout = Vec::new();
        for session in sessions {
            let label = session.label();
            let core = self.core.clone();
            let id = session.id;
            terminals.push(action(label.to_string(), move |_| {
                core.notify(UiEvent::OpenTerminal { session_id: id })
            }));

            let core = self.core.clone();
            sftp.push(action(label.to_string(), move |_| {
                core.notify(UiEvent::OpenSftp { session_id: id })
            }));

            let core = self.core.clone();
            let rt = core.runtime().clone();
            logout.push(action(label.to_string(), move |_| {
                let core = core.clone();
                rt.spawn(async move {
                    if let Err(error) = audit::observe(
                        core.close_session(id).await,
                        "gui",
                        "menu",
                        file!(),
                        line!(),
                    ) {
                        core.error(format!("Could not log out: {error}"));
                    }
                });
            }));
        }

        items.push(MenuItem::Separator);
        items.push(submenu("Open terminal", terminals));
        items.push(submenu("Open SFTP", sftp));
        items.push(submenu("Log out", logout));
        items.push(MenuItem::Separator);
        let core = self.core.clone();
        items.push(action("Exit", move |_| core.notify(UiEvent::Quit)));
        items
    }
}

fn action<T: 'static>(
    label: impl Into<String>,
    activate: impl Fn(&mut T) + Send + 'static,
) -> MenuItem<T> {
    StandardItem {
        label: label.into(),
        activate: Box::new(activate),
        ..Default::default()
    }
    .into()
}

fn submenu<T>(label: &str, submenu: Vec<MenuItem<T>>) -> MenuItem<T> {
    SubMenu {
        label: label.into(),
        enabled: !submenu.is_empty(),
        submenu,
        ..Default::default()
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_state_prefers_live_sessions_then_connecting_attempts() {
        assert_eq!(
            Snapshot::from_counts(0, 0).state,
            ConnectionState::Disconnected
        );
        assert_eq!(
            Snapshot::from_counts(0, 1).state,
            ConnectionState::Connecting
        );
        assert_eq!(
            Snapshot::from_counts(2, 1).state,
            ConnectionState::Connected
        );
    }
}

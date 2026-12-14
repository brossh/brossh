
use crate::{core::Core, settings::Settings};
use brossh_mcp::{backend::TargetBackend, server::BroSshMcp, transport, HttpToken};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_util::sync::CancellationToken;

pub struct HttpServer {
    address: SocketAddr,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl HttpServer {
    
    pub async fn start(core: Arc<Core>, settings: &Settings) -> Result<Option<Self>, String> {
        let Some(address) = settings.mcp_http_addr.as_deref() else {
            return Ok(None);
        };
        let address: SocketAddr = audit::observe(
            audit::observe(
                address
                    .parse()
                    .map_err(|_| "MCP address must be an IP address and port".to_owned()),
                "gui",
                "start",
                file!(),
                line!(),
            ),
            "gui",
            "start",
            file!(),
            line!(),
        )?;
        let token_path = core.paths.mcp_token();
        let token = audit::observe(
            audit::observe(
                HttpToken::load_or_create(&token_path)
                    .map_err(|error| format!("MCP token {}: {error}", token_path.display())),
                "gui",
                "start",
                file!(),
                line!(),
            ),
            "gui",
            "start",
            file!(),
            line!(),
        )?;
        let listener = audit::observe(
            audit::observe(
                TcpListener::bind(address)
                    .await
                    .map_err(|error| format!("MCP listener {address}: {error}")),
                "gui",
                "start",
                file!(),
                line!(),
            ),
            "gui",
            "start",
            file!(),
            line!(),
        )?;
        let address = audit::observe(
            audit::observe(
                listener.local_addr().map_err(|error| error.to_string()),
                "gui",
                "start",
                file!(),
                line!(),
            ),
            "gui",
            "start",
            file!(),
            line!(),
        )?;
        let server = BroSshMcp::new(Arc::new(TargetBackend::from_target(core.clone())));
        let cancel = CancellationToken::new();
        let shutdown = cancel.clone();
        let task = tokio::spawn(async move {
            if let Err(error) = audit::observe(
                transport::serve_http(server, listener, token, shutdown).await,
                "gui",
                "start",
                file!(),
                line!(),
            ) {
                core.error(format!("MCP HTTP server stopped: {error}"));
            }
        });
        log::info!(
            "MCP HTTP listening at {address}/mcp; token file: {}",
            token_path.display()
        );
        audit::observe(
            Ok(Some(Self {
                address,
                cancel,
                task,
            })),
            "gui",
            "start",
            file!(),
            line!(),
        )
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(&mut self) {
        self.cancel.cancel();
        if tokio::time::timeout(Duration::from_secs(5), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
            let _ = (&mut self.task).await;
        }
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}


#[derive(Clone, Default)]
pub struct ListenerStatus {
    pub busy: bool,
    pub address: Option<SocketAddr>,
    pub error: Option<String>,
}
#[derive(Default)]
pub struct ListenerControl {
    state: std::sync::Mutex<ListenerStatus>,
    server: tokio::sync::Mutex<Option<HttpServer>>,
}
impl ListenerControl {
    pub fn begin(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.busy {
            return false;
        }
        state.busy = true;
        true
    }
}
impl Core {
    pub fn mcp_status(&self) -> ListenerStatus {
        let mut state = self.mcp.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(server) = self.mcp.server.try_lock() {
            if server.as_ref().is_some_and(|s| s.task.is_finished()) {
                state.address = None;
                state.error.get_or_insert_with(|| {
                    "The MCP listener stopped unexpectedly. Turn it on to retry.".into()
                });
            }
        }
        state.clone()
    }
    pub async fn start_saved_mcp(self: &Arc<Self>) {
        if self.mcp.begin() {
            self.transition_mcp(self.app_settings().mcp_http_addr, false, false)
                .await;
        }
    }
    pub async fn stop_mcp(&self) {
        let mut server = self.mcp.server.lock().await;
        if let Some(mut running) = server.take() {
            running.shutdown().await;
        }
        self.mcp
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .address = None;
    }
    pub fn mcp_token(&self) -> Result<HttpToken, String> {
        audit::observe(
            audit::observe(
                HttpToken::load_or_create(&self.paths.mcp_token()).map_err(|e| e.to_string()),
                "gui",
                "mcp_token",
                file!(),
                line!(),
            ),
            "gui",
            "mcp_token",
            file!(),
            line!(),
        )
    }
    pub(crate) async fn apply_mcp(self: &Arc<Self>, address: Option<String>, regenerate: bool) {
        self.transition_mcp(address, regenerate, true).await;
    }
    async fn transition_mcp(
        self: &Arc<Self>,
        address: Option<String>,
        regenerate: bool,
        persist: bool,
    ) {
        let mut slot = self.mcp.server.lock().await;
        if let Some(mut running) = slot.take() {
            running.shutdown().await;
        }
        let result = async {
            if regenerate {
                audit::observe(
                    audit::observe(
                        HttpToken::regenerate(&self.paths.mcp_token())
                            .map_err(|e| format!("Could not replace the access token: {e}")),
                        "gui",
                        "transition_mcp",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "transition_mcp",
                    file!(),
                    line!(),
                )?;
            }
            let settings = Settings {
                mcp_http_addr: address.clone(),
                ..self.app_settings()
            };
            let mut server = audit::observe(
                HttpServer::start(self.clone(), &settings).await,
                "gui",
                "transition_mcp",
                file!(),
                line!(),
            )?;
            if persist {
                if let Err(e) = audit::observe(
                    self.update_app_settings(settings),
                    "gui",
                    "transition_mcp",
                    file!(),
                    line!(),
                ) {
                    if let Some(s) = &mut server {
                        s.shutdown().await;
                    }
                    return audit::observe(
                        Err(format!("Could not save MCP settings: {e}")),
                        "gui",
                        "transition_mcp",
                        file!(),
                        line!(),
                    );
                }
            }
            Ok(server)
        }
        .await;
        let mut state = self.mcp.state.lock().unwrap_or_else(|e| e.into_inner());
        state.busy = false;
        match audit::observe(result, "gui", "transition_mcp", file!(), line!()) {
            Ok(server) => {
                state.address = server.as_ref().map(HttpServer::address);
                state.error = None;
                *slot = server;
            }
            Err(error) => {
                state.address = None;
                state.error = Some(error);
            }
        }
        drop(state);
        drop(slot);
        self.notify(crate::core::UiEvent::Changed);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::paths::Paths;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    pub(crate) async fn request(address: SocketAddr, token: Option<&str>) -> TestResultBody {
        let body = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "list_profiles", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }}
        })
        .to_string();
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMCP-Method: tools/call\r\nMCP-Name: list_profiles\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        stream.write_all(wire.as_bytes()).await?;
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
            .await??;
        Ok(response)
    }
    type TestResultBody = Result<String, Box<dyn std::error::Error + Send + Sync>>;

    #[tokio::test]
    async fn saved_setting_serves_the_existing_core_and_stops_on_shutdown() -> TestResult {
        let dir = tempfile::tempdir()?;
        let paths = Paths::under(dir.path());
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(paths.clone(), tokio::runtime::Handle::current(), tx)?;
        assert!(HttpServer::start(core.clone(), &Settings::default())
            .await?
            .is_none());
        assert!(!paths.mcp_token().exists());
        core.unlock(b"test master")?;
        
        core.save_profile(
            vault_core::Profile {
                certificate: None,
                name: "gui-profile".into(),
                host: "host.example".into(),
                port: 22,
                user: "operator".into(),
                auth_method: vault_core::AuthMethod::Agent,
                secret_id: None,
                forwarding: vec![],
                terminal: Default::default(),
            },
            None,
            None,
        )?;
        Settings {
            mcp_http_addr: Some("127.0.0.1:0".into()),
            ..Settings::default()
        }
        .save(&paths.settings())?;
        let settings = Settings::load(&paths.settings())?;
        let mut server = HttpServer::start(core, &settings)
            .await?
            .ok_or("server disabled")?;
        let address = server.address();
        let token = std::fs::read_to_string(paths.mcp_token())?;
        assert!(request(address, None).await?.starts_with("HTTP/1.1 401"));
        let response = request(address, Some(&token)).await?;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("gui-profile"), "{response}");
        assert!(response.contains("host.example"));
        server.shutdown().await;
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        let listener = TcpListener::bind(address).await?;
        drop(listener);
        Ok(())
    }

    #[tokio::test]
    async fn startup_does_not_rewrite_unreadable_settings() -> TestResult {
        let dir = tempfile::tempdir()?;
        let paths = Paths::under(dir.path());
        std::fs::create_dir_all(paths.settings().parent().ok_or("settings parent")?)?;
        std::fs::write(paths.settings(), "unreadable settings")?;
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(paths.clone(), tokio::runtime::Handle::current(), tx)?;
        assert!(core.settings_error().is_some());
        core.start_saved_mcp().await;
        assert!(core.mcp_status().address.is_none());
        assert_eq!(
            std::fs::read_to_string(paths.settings())?,
            "unreadable settings"
        );
        Ok(())
    }

    #[tokio::test]
    async fn core_startup_reflects_the_saved_listener_and_failure() -> TestResult {
        let dir = tempfile::tempdir()?;
        let paths = Paths::under(dir.path());
        Settings {
            mcp_http_addr: Some("127.0.0.1:0".into()),
            ..Settings::default()
        }
        .save(&paths.settings())?;
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(paths, tokio::runtime::Handle::current(), tx)?;
        core.start_saved_mcp().await;
        let address = core.mcp_status().address.ok_or("startup did not bind")?;
        assert!(tokio::net::TcpStream::connect(address).await.is_ok());
        core.stop_mcp().await;
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        let mut settings = core.app_settings();
        settings.mcp_http_addr = Some("bad address".into());
        core.update_app_settings(settings)?;
        core.start_saved_mcp().await;
        let state = core.mcp_status();
        assert!(state.address.is_none());
        assert!(state.error.unwrap().contains("IP address and port"));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_address_and_occupied_port_fail_during_startup() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (tx, _rx) = std::sync::mpsc::channel();
        let core = Core::new(
            Paths::under(dir.path()),
            tokio::runtime::Handle::current(),
            tx,
        )?;
        let mut settings = Settings {
            mcp_http_addr: Some("invalid".into()),
            ..Settings::default()
        };
        assert!(HttpServer::start(core.clone(), &settings).await.is_err());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        settings.mcp_http_addr = Some(listener.local_addr()?.to_string());
        assert!(HttpServer::start(core, &settings).await.is_err());
        Ok(())
    }
}

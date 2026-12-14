
use crate::server::BroSshMcp;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    Router,
};
use rand::{rngs::SysRng, TryCryptoRng};
use rmcp::{
    transport::{
        stdio,
        streamable_http_server::{
            session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
        },
    },
    ServiceExt,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("file or listener operation failed")]
    Io(#[from] std::io::Error),
    #[error("token must contain exactly 64 hexadecimal characters")]
    InvalidToken,
    #[error("token file must be an owner-only regular file owned by this user")]
    InsecureToken,
    #[error("MCP service failed")]
    Service,
}

fn fill_random<R: TryCryptoRng>(rng: &mut R, bytes: &mut [u8]) -> Result<(), Error>
where
    R::Error: std::fmt::Display,
{
    rng.try_fill_bytes(bytes).map_err(|error| {
        Error::Io(std::io::Error::other(format!("OS random source failed: {error}")))
    })
}

#[derive(Clone)]
pub struct HttpToken(Zeroizing<String>);
impl std::fmt::Debug for HttpToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        audit::observe(
            f.write_str("HttpToken([REDACTED])"),
            "mcp",
            "fmt",
            file!(),
            line!(),
        )
    }
}
impl HttpToken {
    pub fn parse(token: String) -> Result<Self, Error> {
        let token = Zeroizing::new(token);
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return audit::observe(Err(Error::InvalidToken), "mcp", "parse", file!(), line!());
        }
        audit::observe(Ok(Self(token)), "mcp", "parse", file!(), line!())
    }
    
    pub fn load_or_create(path: &Path) -> Result<Self, Error> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let uid = audit::observe(
            std::fs::metadata("/proc/self"),
            "mcp",
            "load_or_create",
            file!(),
            line!(),
        )?
        .uid();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            use std::os::unix::fs::DirBuilderExt;
            audit::observe(
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent),
                "mcp",
                "load_or_create",
                file!(),
                line!(),
            )?;
        }
        let load = || -> Result<Self, Error> {
            let file = audit::observe(
                std::fs::OpenOptions::new()
                    .read(true)
                    
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(path),
                "mcp",
                "load_or_create",
                file!(),
                line!(),
            )?;
            let meta = audit::observe(file.metadata(), "mcp", "load_or_create", file!(), line!())?;
            if !meta.is_file()
                || meta.uid() != uid
                || meta.mode() & 0o077 != 0
                || meta.nlink() != 1
                || meta.len() > 128
            {
                return audit::observe(
                    Err(Error::InsecureToken),
                    "mcp",
                    "load_or_create",
                    file!(),
                    line!(),
                );
            }
            let mut text = Zeroizing::new(String::new());
            audit::observe(
                file.take(129).read_to_string(&mut text),
                "mcp",
                "load_or_create",
                file!(),
                line!(),
            )?;
            Self::parse(text.trim_end_matches(['\r', '\n']).to_owned())
        };
        audit::observe(
            match audit::observe(load(), "mcp", "load_or_create", file!(), line!()) {
                Ok(token) => Ok(token),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    let mut bytes = Zeroizing::new([0u8; 32]);
                    fill_random(&mut SysRng, bytes.as_mut())?;
                    let mut text = Zeroizing::new(String::with_capacity(64));
                    use std::fmt::Write as _;
                    for byte in bytes.iter() {
                        audit::observe(
                            audit::observe(
                                write!(&mut *text, "{byte:02x}").map_err(|_| Error::InvalidToken),
                                "mcp",
                                "load_or_create",
                                file!(),
                                line!(),
                            ),
                            "mcp",
                            "load_or_create",
                            file!(),
                            line!(),
                        )?;
                    }
                    let parent = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    let mut file = audit::observe(
                        tempfile::NamedTempFile::new_in(parent),
                        "mcp",
                        "load_or_create",
                        file!(),
                        line!(),
                    )?;
                    audit::observe(
                        file.write_all(text.as_bytes()),
                        "mcp",
                        "load_or_create",
                        file!(),
                        line!(),
                    )?;
                    audit::observe(
                        file.as_file().sync_all(),
                        "mcp",
                        "load_or_create",
                        file!(),
                        line!(),
                    )?;
                    match audit::observe(
                        file.persist_noclobber(path),
                        "mcp",
                        "load_or_create",
                        file!(),
                        line!(),
                    ) {
                        Ok(_) => {
                            audit::observe(
                                audit::observe(
                                    std::fs::File::open(parent),
                                    "mcp",
                                    "load_or_create",
                                    file!(),
                                    line!(),
                                )?
                                .sync_all(),
                                "mcp",
                                "load_or_create",
                                file!(),
                                line!(),
                            )?;
                            Ok(Self(text))
                        }
                        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                            load()
                        }
                        Err(error) => audit::observe(
                            Err(Error::Io(error.error)),
                            "mcp",
                            "load_or_create",
                            file!(),
                            line!(),
                        ),
                    }
                }
                Err(error) => audit::observe(Err(error), "mcp", "load_or_create", file!(), line!()),
            },
            "mcp",
            "load_or_create",
            file!(),
            line!(),
        )
    }

    
    pub fn secret(&self) -> &str {
        &self.0
    }

    
    
    pub fn regenerate(path: &Path) -> Result<Self, Error> {
        let _existing = audit::observe(
            Self::load_or_create(path),
            "mcp",
            "regenerate",
            file!(),
            line!(),
        )?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        fill_random(&mut SysRng, bytes.as_mut())?;
        let mut text = Zeroizing::new(String::with_capacity(64));
        use std::fmt::Write as _;
        for byte in bytes.iter() {
            audit::observe(
                audit::observe(
                    write!(&mut *text, "{byte:02x}").map_err(|_| Error::InvalidToken),
                    "mcp",
                    "regenerate",
                    file!(),
                    line!(),
                ),
                "mcp",
                "regenerate",
                file!(),
                line!(),
            )?;
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = audit::observe(
            tempfile::NamedTempFile::new_in(parent),
            "mcp",
            "regenerate",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.write_all(text.as_bytes()),
            "mcp",
            "regenerate",
            file!(),
            line!(),
        )?;
        audit::observe(
            file.as_file().sync_all(),
            "mcp",
            "regenerate",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                file.persist(path).map_err(|e| Error::Io(e.error)),
                "mcp",
                "regenerate",
                file!(),
                line!(),
            ),
            "mcp",
            "regenerate",
            file!(),
            line!(),
        )?;
        audit::observe(
            audit::observe(
                std::fs::File::open(parent),
                "mcp",
                "regenerate",
                file!(),
                line!(),
            )?
            .sync_all(),
            "mcp",
            "regenerate",
            file!(),
            line!(),
        )?;
        audit::observe(Ok(Self(text)), "mcp", "regenerate", file!(), line!())
    }

    fn matches(&self, value: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(value.as_bytes()))
    }
}
#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub address: SocketAddr,
}
impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765),
        }
    }
}
async fn authorize(
    State(token): State<Arc<HttpToken>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let provided = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));
    if !provided.is_some_and(|value| token.matches(value)) {
        return audit::observe(
            Err(StatusCode::UNAUTHORIZED),
            "mcp",
            "authorize",
            file!(),
            line!(),
        );
    }
    audit::observe(
        Ok(next.run(request).await),
        "mcp",
        "authorize",
        file!(),
        line!(),
    )
}
pub fn http_router(
    server: BroSshMcp,
    token: HttpToken,
    config: &HttpConfig,
    cancel: CancellationToken,
) -> Router {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .enforce_origin_validation()
        .with_allowed_origins([
            format!("http://localhost:{}", config.address.port()),
            format!("http://127.0.0.1:{}", config.address.port()),
            format!("http://[::1]:{}", config.address.port()),
            format!("http://{}", config.address),
        ])
        .with_allowed_hosts([
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "[::1]".to_owned(),
            config.address.ip().to_string(),
        ])
        .with_cancellation_token(cancel);
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        config,
    );
    Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(Arc::new(token), authorize))
}
pub async fn run_stdio(server: BroSshMcp) -> Result<(), Error> {
    let service = audit::observe(
        audit::observe(
            server.serve(stdio()).await.map_err(|_| Error::Service),
            "mcp",
            "run_stdio",
            file!(),
            line!(),
        ),
        "mcp",
        "run_stdio",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            service.waiting().await.map_err(|_| Error::Service),
            "mcp",
            "run_stdio",
            file!(),
            line!(),
        ),
        "mcp",
        "run_stdio",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "mcp", "run_stdio", file!(), line!())
}
pub async fn run_http(server: BroSshMcp, addr: SocketAddr, token: HttpToken) -> Result<(), Error> {
    let cancel = CancellationToken::new();
    let listener = audit::observe(
        tokio::net::TcpListener::bind(addr).await,
        "mcp",
        "run_http",
        file!(),
        line!(),
    )?;
    let serving = serve_http(server, listener, token, cancel.clone());
    tokio::pin!(serving);
    tokio::select! {
        result = &mut serving => result,
        _ = tokio::signal::ctrl_c() => {
            cancel.cancel();
            serving.await
        }
    }
}


pub async fn serve_http(
    server: BroSshMcp,
    listener: tokio::net::TcpListener,
    token: HttpToken,
    cancel: CancellationToken,
) -> Result<(), Error> {
    let addr = audit::observe(listener.local_addr(), "mcp", "serve_http", file!(), line!())?;
    let config = HttpConfig { address: addr };
    if !addr.ip().is_loopback() {
        tracing::warn!(address=%addr,"MCP is explicitly exposed beyond loopback; bearer token required");
    }
    let shutdown = cancel.clone();
    audit::observe(
        axum::serve(listener, http_router(server, token, &config, cancel))
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await,
        "mcp",
        "serve_http",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(()), "mcp", "serve_http", file!(), line!())
}

pub fn init_logging() {
    use tracing_subscriber::prelude::*;
    let mut filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| {
            std::env::var("BROSSH_LOG_LEVEL")
                .unwrap_or_else(|_| "info".into())
                .into()
        });
    if let Ok(directive) = "rmcp=warn".parse() {
        filter = filter.add_directive(directive);
    }
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(crate::audit_layer::AuditLayer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false),
        )
        .try_init();
}

#[cfg(test)]
mod random_tests {
    use super::*;

    #[test]
    fn os_random_failure_is_returned() {
        struct FailingRng;
        impl rand::TryRng for FailingRng {
            type Error = std::io::Error;
            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                Err(std::io::Error::other("unavailable"))
            }
            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                Err(std::io::Error::other("unavailable"))
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> std::result::Result<(), Self::Error> {
                Err(std::io::Error::other("unavailable"))
            }
        }
        impl rand::TryCryptoRng for FailingRng {}
        let error = fill_random(&mut FailingRng, &mut [0; 32]).unwrap_err();
        let Error::Io(error) = error else {
            panic!("expected IO error")
        };
        assert!(error.to_string().contains("unavailable"));
    }
}

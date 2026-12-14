use crate::{backend::UnixControl, server::BroSshMcp, transport::HttpToken};
use clap::Args;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

#[derive(Args)]
#[command(after_help = "License: BroSSH is AGPL-3.0-or-later. Companies and organizations wanting to use it without the AGPL obligations can obtain a commercial license from denislartev@gmail.com; please notify the author when it is used in a company.")]
pub struct McpArgs {
    
    #[arg(long = "profile")]
    profile: Option<String>,
    
    #[arg(long, conflicts_with = "http")]
    stdio: bool,
    
    #[arg(long,num_args=0..=1,default_missing_value="127.0.0.1:8765",conflicts_with="stdio")]
    http: Option<SocketAddr>,
    
    #[arg(long)]
    socket: Option<PathBuf>,
    
    #[arg(long)]
    token_file: Option<PathBuf>,
}
impl McpArgs {
    pub async fn run(self) -> Result<(), Box<dyn std::error::Error>> {
        let args = self;
        let socket = audit::observe(
            args.socket
                .map(Ok)
                .unwrap_or_else(UnixControl::default_path),
            "mcp",
            "run",
            file!(),
            line!(),
        )?;
        let server = BroSshMcp::new(Arc::new(UnixControl::new(socket.clone())))
            .with_default_profile(args.profile);
        if let Some(address) = args.http {
            let path = args
                .token_file
                .unwrap_or_else(|| socket.with_file_name("mcp.token"));
            let token = audit::observe(
                HttpToken::load_or_create(&path),
                "mcp",
                "run",
                file!(),
                line!(),
            )?;
            tracing::info!(token_file=%path.display(),address=%address,"Starting authenticated MCP HTTP server");
            audit::observe(
                crate::run_http(server, address, token).await,
                "mcp",
                "run",
                file!(),
                line!(),
            )?;
        } else {
            audit::observe(
                crate::run_stdio(server).await,
                "mcp",
                "run",
                file!(),
                line!(),
            )?;
        }
        audit::observe(Ok(()), "mcp", "run", file!(), line!())
    }
}

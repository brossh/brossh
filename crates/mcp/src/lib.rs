


pub mod backend;
pub mod cli;
pub mod help;
pub mod server;
pub mod transport;
pub mod types;
pub use transport::{run_http, run_stdio, HttpConfig, HttpToken};

mod audit_layer;


pub fn run_mcp() -> std::process::ExitCode {
    use clap::Parser;
    use std::process::ExitCode;

    #[derive(Parser)]
    #[command(
        name = "brossh-mcp",
        about = "MCP front door to the running brossh core",
        after_help = "License: BroSSH is AGPL-3.0-or-later. Companies and organizations wanting to use it without the AGPL obligations can obtain a commercial license from denislartev@gmail.com; please notify the author when it is used in a company."
    )]
    struct Args {
        #[command(flatten)]
        mcp: crate::cli::McpArgs,
    }

    audit::initialize(false);
    let _diagnostics = audit::Shutdown;
    crate::transport::init_logging();
    let args = Args::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("could not start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match audit::observe(rt.block_on(args.mcp.run()), "mcp", "run", file!(), line!()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

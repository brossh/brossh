
use std::process::ExitCode;

fn main() -> ExitCode {
    brossh_control::cli::run_ctrl(std::env::args().skip(1).collect())
}

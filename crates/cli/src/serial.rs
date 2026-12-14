use clap::Subcommand;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Subcommand)]
pub enum SerialCommand {

    List,

    Open {
        port: String,
        #[arg(long, default_value_t = 9600)]
        baud: u32,
        #[arg(long, default_value_t = 8)]
        data_bits: u8,
        #[arg(long, default_value = "none")]
        parity: String,
        #[arg(long, default_value_t = 1)]
        stop_bits: u8,
        #[arg(long, default_value = "none")]
        flow_control: String,
    },
}

pub async fn run(action: SerialCommand) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        SerialCommand::List => {
            for port in brossh_serial::available_ports()? {
                println!("{}", port.port_name);
            }
            Ok(())
        }
        SerialCommand::Open {
            port,
            baud,
            data_bits,
            parity,
            stop_bits,
            flow_control,
        } => {
            let config = format!("{baud},{data_bits},{parity},{stop_bits},{flow_control}")
                .parse::<brossh_serial::Config>()
                .map_err(brossh_serial::invalid_config)?;
            let mut port = brossh_serial::open(&port, &config)?;
            let input = Input::new()?;
            if input.terminal {
                eprintln!("Serial connected. Press Ctrl-] to disconnect.");
            }
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let mut output = tokio::io::stdout();
            let mut incoming = [0u8; 8192];
            let mut outgoing = [0u8; 8192];
            let mut input_open = true;
            loop {
                tokio::select! {
                    result = port.read(&mut incoming) => {
                        let n = result?;
                        if n == 0 { break; }
                        output.write_all(&incoming[..n]).await?;
                        output.flush().await?;
                    }
                    result = input.read(&mut outgoing), if input_open => {
                        let n = result?;
                        if n == 0 { input_open = false; continue; }
                        let end = if input.terminal { outgoing[..n].iter().position(|b| *b == 0x1d) } else { None };
                        port.write_all(&outgoing[..end.unwrap_or(n)]).await?;
                        if end.is_some() { break; }
                    }
                    result = tokio::signal::ctrl_c() => { result?; break; }
                    _ = terminate.recv() => { break; }
                }
            }
            Ok(())
        }
    }
}

#[cfg(unix)]
mod ffi;
#[cfg(unix)]
pub(crate) use ffi::Input;

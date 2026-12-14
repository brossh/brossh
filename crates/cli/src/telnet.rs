use tokio::io::AsyncWriteExt;

pub async fn run(host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = telnet_client::TelnetClient::connect(host, port).await?;
    let input = crate::serial::Input::new()?;
    if input.terminal {
        eprintln!("Telnet connected. Press Ctrl-] to disconnect.");
    }
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut stdout = tokio::io::stdout();
    let mut outgoing = [0u8; 8192];
    let mut input_open = true;
    loop {
        tokio::select! {
            result = client.readable() => {
                result?;
                match client.receive().await? {
                    Some(data) => { stdout.write_all(&data).await?; stdout.flush().await?; }
                    None => break,
                }
            }
            result = input.read(&mut outgoing), if input_open => {
                let n = result?;
                if n == 0 { input_open = false; continue; }
                let end = if input.terminal { outgoing[..n].iter().position(|b| *b == 0x1d) } else { None };
                let data = &mut outgoing[..end.unwrap_or(n)];
                if input.terminal {
                    for byte in data.iter_mut() { if *byte == b'\r' { *byte = b'\n'; } }
                    client.send_text(data).await?;
                } else {
                    client.send(data).await?;
                }
                if end.is_some() { break; }
            }
            result = tokio::signal::ctrl_c() => { result?; break; }
            _ = terminate.recv() => break,
        }
    }
    Ok(())
}

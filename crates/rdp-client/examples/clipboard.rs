use std::sync::mpsc;
use std::time::{Duration, Instant};

use rdp_client::RdpClient;

fn main() {
    let host = std::env::var("RDP_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("RDP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(13389);
    let user = std::env::var("RDP_USER").unwrap_or_else(|_| "tester".into());
    let pass = std::env::var("RDP_PASS").unwrap_or_default();
    let clip_text =
        std::env::var("RDP_CLIP_TEXT").unwrap_or_else(|_| "BROSSH-CLIPBOARD-TEST-123".into());
    let stay: u64 = std::env::var("RDP_STAY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);

    let mut client = RdpClient::new().expect("RdpClient::new");
    let expected = std::env::var("RDP_CERT_SHA256")
        .expect("set RDP_CERT_SHA256 to the server certificate fingerprint")
        .replace(':', "")
        .to_ascii_lowercase();
    client.set_cert_verifier(move |host, port, fp, _flags| {
        eprintln!("[cert] {host}:{port} sha256={fp}");
        fp == expected
    });

    let (tx, rx) = mpsc::channel::<String>();
    client.set_clipboard_callback(move |text| {
        eprintln!("[clipboard] received from server: {text:?}");
        let _ = tx.send(text);
    });

    match client.connect(&host, port, &user, &pass, 1280, 800) {
        Ok(()) => eprintln!("connect() returned Ok"),
        Err(e) => {
            eprintln!("connect() failed: {e}");
            std::process::exit(1);
        }
    }


    std::thread::sleep(Duration::from_secs(2));
    let ok = client.set_clipboard_text(&clip_text);
    eprintln!("set_clipboard_text({clip_text:?}) -> {ok}");

    let deadline = Instant::now() + Duration::from_secs(stay);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    eprintln!("connected={}", client.is_connected());
    client.disconnect();
    eprintln!("done");
}

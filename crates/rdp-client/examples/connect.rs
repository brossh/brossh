use std::io::Write;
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
    let width: u32 = std::env::var("RDP_WIDTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1280);
    let height: u32 = std::env::var("RDP_HEIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(800);

    let mut client = RdpClient::new().expect("RdpClient::new");

    let expected = std::env::var("RDP_CERT_SHA256")
        .expect("set RDP_CERT_SHA256 to the server certificate fingerprint")
        .replace(':', "")
        .to_ascii_lowercase();
    client.set_cert_verifier(move |host, port, fp, flags| {
        eprintln!("[cert] {host}:{port} sha256={fp} flags=0x{flags:02x}");
        fp == expected
    });

    let (tx, rx) = mpsc::channel::<(Vec<u8>, u32, u32, u32)>();
    let mut sent = 0usize;
    client.set_framebuffer_callback(move |data, _x, _y, _w, _h, full_w, full_h, stride| {
        sent += 1;
        if sent <= 3 {
            let len = (stride * full_h) as usize;
            let mut buf = vec![0u8; len];
            buf.copy_from_slice(&data[..len]);
            let _ = tx.send((buf, full_w, full_h, stride));
        }
    });

    match client.connect(&host, port, &user, &pass, width, height) {
        Ok(()) => eprintln!("connect() returned Ok"),
        Err(e) => {
            eprintln!("connect() failed: {e}");
            std::process::exit(1);
        }
    }

    let deadline = Instant::now() + Duration::from_secs(25);
    let mut got = 0usize;
    while Instant::now() < deadline && got < 3 {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok((buf, w, h, stride)) => {
                got += 1;
                let path = format!("/tmp/rdp-frame-{got}.ppm");
                save_ppm(&path, &buf, w, h, stride);
                let (distinct, min, max) = stats(&buf);
                eprintln!(
                    "frame {got}: {w}x{h} stride={stride} bytes={} distinct={distinct} min={min} max={max}",
                    buf.len()
                );
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                eprintln!("channel disconnected");
                break;
            }
        }
    }

    eprintln!("connected={}", client.is_connected());
    client.disconnect();

    if got == 0 {
        eprintln!("FAIL: no frames received");
        std::process::exit(2);
    }
    eprintln!("OK: received {got} frames");
}

fn stats(buf: &[u8]) -> (usize, u8, u8) {
    let mut distinct = std::collections::HashSet::new();
    let mut min = 255u8;
    let mut max = 0u8;
    for &b in buf {
        distinct.insert(b);
        min = min.min(b);
        max = max.max(b);
    }
    (distinct.len(), min, max)
}

fn save_ppm(path: &str, data: &[u8], w: u32, h: u32, stride: u32) {
    let mut out = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        let row = &data[(y * stride) as usize..(y * stride + w * 4) as usize];
        for x in 0..w {
            let off = (x * 4) as usize;
            out.push(row[off + 2]);
            out.push(row[off + 1]);
            out.push(row[off]);
        }
    }
    let mut f = std::fs::File::create(path).unwrap();
    write!(f, "P6\n{w} {h}\n255\n").unwrap();
    f.write_all(&out).unwrap();
}

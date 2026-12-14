use crate::ffi::ShimClient;

pub struct VncClient {
    inner: ShimClient,
}

impl VncClient {
    pub fn new() -> Option<Self> {
        Some(Self {
            inner: ShimClient::new()?,
        })
    }

    pub fn connect(
        &self,
        host: &str,
        port: u16,
        password: &str,
        width: u32,
        height: u32,
    ) -> Result<(), String> {
        self.inner.connect(host, port, password, width, height)
    }

    pub fn disconnect(&self) -> bool {
        self.inner.disconnect()
    }
    pub fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }
    pub fn send_pointer(&self, x: i32, y: i32, button_mask: i32) -> bool {
        self.inner.send_pointer(x, y, button_mask)
    }
    pub fn send_key(&self, keysym: u32, down: bool) -> bool {
        self.inner.send_key(keysym, down)
    }
    pub fn set_clipboard_text(&self, text: &str) -> bool {
        self.inner.set_clipboard_text(text)
    }
    pub fn set_logging(&self, enable: bool) {
        self.inner.set_logging(enable)
    }
    pub fn set_framebuffer_callback<F>(&mut self, cb: F)
    where
        F: FnMut(&[u8], u32, u32, u32, u32, u32, u32, u32) + Send + 'static,
    {
        self.inner.set_framebuffer_callback(cb)
    }
    pub fn set_clipboard_callback<F>(&mut self, cb: F)
    where
        F: FnMut(String) + Send + 'static,
    {
        self.inner.set_clipboard_callback(cb)
    }
    pub fn set_disconnect_callback<F>(&mut self, cb: F)
    where
        F: FnMut() + Send + 'static,
    {
        self.inner.set_disconnect_callback(cb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_destroy_client() {
        let client = VncClient::new().expect("client allocation");
        assert!(!client.is_connected());
        drop(client);
    }

    #[test]
    fn logging_can_be_toggled_without_writing_the_library_flag() {
        const CHILD: &str = "BROSSH_VNC_LOGGING_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let client = VncClient::new().unwrap();
            client.set_logging(false);
            eprintln!("VNC_LOG_OFF_BEGIN");
            assert!(client.connect("127.0.0.1", 0, "", 0, 0).is_err());
            eprintln!("VNC_LOG_OFF_END");
            client.set_logging(true);
            let _other_client = VncClient::new().unwrap();
            eprintln!("VNC_LOG_ON_BEGIN");
            assert!(client.connect("127.0.0.1", 0, "", 0, 0).is_err());
            eprintln!("VNC_LOG_ON_END");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "client::tests::logging_can_be_toggled_without_writing_the_library_flag",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let off = stderr
            .split("VNC_LOG_OFF_BEGIN\n")
            .nth(1)
            .unwrap()
            .split("VNC_LOG_OFF_END")
            .next()
            .unwrap();
        let on = stderr
            .split("VNC_LOG_ON_BEGIN\n")
            .nth(1)
            .unwrap()
            .split("VNC_LOG_ON_END")
            .next()
            .unwrap();
        assert!(off.is_empty(), "logging disabled: {off}");
        assert!(!on.is_empty(), "logging enabled produced no output");
    }

    #[test]
    fn disconnect_interrupts_an_incomplete_server_message() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sent_tx, sent_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; 20];
            stream.write_all(b"RFB 003.008\n").unwrap();
            stream.read_exact(&mut buf[..12]).unwrap();
            stream.write_all(&[1, 1]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[
                0, 1, 0, 1, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0,
            ]).unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream.read_exact(&mut buf[..4]).unwrap();
            let mut encodings = vec![0; u16::from_be_bytes([buf[2], buf[3]]) as usize * 4];
            stream.read_exact(&mut encodings).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();
            stream.write_all(&[0]).unwrap();
            sent_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        let client = VncClient::new().unwrap();
        client.connect("127.0.0.1", port, "", 0, 0).unwrap();
        sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let (input_tx, input_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = input_tx.send(client.send_key(0x61, true));
            let _ = done_tx.send(client.disconnect());
        });
        let input_result = input_rx.recv_timeout(Duration::from_secs(2));
        let result = done_rx.recv_timeout(Duration::from_secs(2));
        let _ = release_tx.send(());
        server.join().unwrap();
        worker.join().unwrap();
        assert_eq!(input_result, Ok(true), "input must not wait for the partial read");
        assert_eq!(result, Ok(true), "disconnect must interrupt the partial read");
    }

    #[test]
    fn rejects_copyrect_source_outside_framebuffer() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; 20];
            stream.write_all(b"RFB 003.008\n").unwrap();
            stream.read_exact(&mut buf[..12]).unwrap();
            stream.write_all(&[1, 1]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[
                0, 2, 0, 4, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0,
            ]).unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream.read_exact(&mut buf[..4]).unwrap();
            let mut encodings = vec![0; u16::from_be_bytes([buf[2], buf[3]]) as usize * 4];
            stream.read_exact(&mut encodings).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();
            stream.write_all(&[0, 0, 0, 1]).unwrap();
            stream.write_all(&[0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1]).unwrap();
            stream.write_all(&[255, 255, 255, 255]).unwrap();

            while stream.read(&mut buf).unwrap_or(0) != 0 {}
        });
        let (tx, rx) = mpsc::channel();
        let mut client = VncClient::new().unwrap();
        client.set_disconnect_callback(move || { let _ = tx.send(()); });
        client.connect("127.0.0.1", port, "", 0, 0).unwrap();
        rx.recv_timeout(Duration::from_secs(5)).expect("invalid CopyRect must disconnect");
        server.join().unwrap();
    }

    #[test]
    fn rejects_oversized_server_framebuffer() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; 12];
            stream.write_all(b"RFB 003.008\n").unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&[1, 1]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[
                255, 255, 255, 255, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0,
            ]).unwrap();
        });
        let client = VncClient::new().unwrap();
        assert!(client.connect("127.0.0.1", port, "", 0, 0).is_err());
        server.join().unwrap();
    }

    #[test]
    fn copyrect_preserves_overlapping_rows_and_notifies_once() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 20];
            stream.write_all(b"RFB 003.008\n").unwrap();
            stream.read_exact(&mut buf[..12]).unwrap();
            stream.write_all(&[1, 1]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream
                .write_all(&[
                    0, 2, 0, 4, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0,
                ])
                .unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream.read_exact(&mut buf[..4]).unwrap();
            let mut encodings = vec![0; u16::from_be_bytes([buf[2], buf[3]]) as usize * 4];
            stream.read_exact(&mut encodings).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();

            stream.write_all(&[0, 0, 0, 2]).unwrap();
            stream
                .write_all(&[0, 0, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0])
                .unwrap();
            for row in 1..=4u8 {
                stream.write_all(&[row, 0, 0, 0, row, 0, 0, 0]).unwrap();
            }
            stream
                .write_all(&[0, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0, 1])
                .unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let mut client = VncClient::new().unwrap();
        client.set_framebuffer_callback(move |data, _, _, _, _, _, _, _| {
            tx.send(data.to_vec()).unwrap();
        });
        client.connect("127.0.0.1", port, "", 0, 0).unwrap();
        let initial = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let copied = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            [initial[0], initial[8], initial[16], initial[24]],
            [1, 2, 3, 4]
        );
        assert_eq!([copied[0], copied[8], copied[16], copied[24]], [1, 1, 2, 3]);
        server.join().unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn disconnect_callback_can_replace_itself_and_drop_the_client() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{mpsc, Arc, Mutex};
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (close_tx, close_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 20];
            stream.write_all(b"RFB 003.008\n").unwrap();
            stream.read_exact(&mut buf[..12]).unwrap();
            stream.write_all(&[1, 1]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream
                .write_all(&[
                    0, 1, 0, 1, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0,
                ])
                .unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream.read_exact(&mut buf[..4]).unwrap();
            let mut encodings = vec![0; u16::from_be_bytes([buf[2], buf[3]]) as usize * 4];
            stream.read_exact(&mut encodings).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();
            close_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        struct Dropped(mpsc::Sender<()>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let client = Arc::new(Mutex::new(VncClient::new().unwrap()));
        let weak = Arc::downgrade(&client);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        client.lock().unwrap().set_disconnect_callback(move || {
            if let Some(client) = weak.upgrade() {
                let marker = Dropped(dropped_tx.clone());
                client.lock().unwrap().set_disconnect_callback(move || {
                    let _ = &marker;
                });
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
        });
        client
            .lock()
            .unwrap()
            .connect("127.0.0.1", port, "", 0, 0)
            .unwrap();
        close_tx.send(()).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(client);
        release_tx.send(()).unwrap();
        dropped_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn sends_input_and_requests_full_incremental_updates() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 20];
            stream.write_all(b"RFB 003.008\n").unwrap();
            stream.read_exact(&mut buf[..12]).unwrap();
            stream.write_all(&[1, 1]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..1]).unwrap();

            stream
                .write_all(&[
                    0, 100, 0, 80, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0,
                    0, 0,
                ])
                .unwrap();
            stream.read_exact(&mut buf).unwrap();
            stream.read_exact(&mut buf[..4]).unwrap();
            let count = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let mut encodings = vec![0; count * 4];
            stream.read_exact(&mut encodings).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();
            assert_eq!(&buf[..10], &[3, 0, 0, 0, 0, 0, 0, 100, 0, 80]);
            stream.write_all(&[0, 0, 0, 0]).unwrap();
            stream.read_exact(&mut buf[..10]).unwrap();
            assert_eq!(&buf[..10], &[3, 1, 0, 0, 0, 0, 0, 100, 0, 80]);
            ready_tx.send(()).unwrap();
            stream.read_exact(&mut buf[..6]).unwrap();
            assert_eq!(&buf[..6], &[5, 1, 0, 12, 0, 34]);
            stream.read_exact(&mut buf[..8]).unwrap();
            assert_eq!(&buf[..8], &[4, 1, 0, 0, 0, 0, 0, 65]);
        });
        let client = VncClient::new().unwrap();
        assert!(!client.send_pointer(0, 0, 0));
        assert!(!client.send_key(65, true));
        client.connect("127.0.0.1", port, "", 0, 0).unwrap();
        assert!(client.is_connected());

        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(client.send_pointer(12, 34, 1));
        assert!(client.send_key(65, true));
        server.join().unwrap();
    }
}

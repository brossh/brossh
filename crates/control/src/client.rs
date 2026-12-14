use std::path::PathBuf;
use std::time::Duration;

use tarpc::client::RpcError;

use crate::events::ClientLabel;
use crate::protocol::{Command, ControlTarget, FrameError, Reply};

#[derive(Debug)]
pub struct ControlClient {
    path: PathBuf,
    application: String,
    timeout: Duration,
}

impl ControlClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            application: "brossh-cli".into(),
            timeout: Duration::from_secs(120),
        }
    }

    pub fn with_application(mut self, application: &str) -> Self {
        self.application = application.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

pub fn describe_send_error(path: &std::path::Path, e: &FrameError) -> String {
    match e {
        FrameError::Io(io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            format!(
                "the brossh core is not running (no listener on {}); start brossh-gui",
                path.display()
            )
        }
        other => format!("control socket {}: {other}", path.display()),
    }
}

impl ControlTarget for ControlClient {
    async fn execute(&self, command: Command) -> Result<Reply, String> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let timed_out = || {
            format!(
                "control socket {}: request timed out after {} ms",
                self.path.display(),
                self.timeout.as_millis()
            )
        };
        let client = audit::observe(
            ClientLabel::current(&self.application)
                .map_err(|e| format!("control socket {}: {e}", self.path.display())),
            "control",
            "execute",
            file!(),
            line!(),
        )?;
        let rpc = audit::observe(
            tokio::time::timeout_at(deadline, crate::rpc::connect(&self.path))
                .await
                .map_err(|_| timed_out())?
                .map_err(|e| describe_send_error(&self.path, &FrameError::Io(e))),
            "control",
            "execute",
            file!(),
            line!(),
        )?;
        let mut ctx = tarpc::context::current();
        ctx.deadline = deadline.into_std();
        audit::observe(
            match tokio::time::timeout_at(
                deadline,
                crate::rpc::call(&rpc, ctx, Some(client), command),
            )
            .await
            {
                Err(_) | Ok(Err(RpcError::DeadlineExceeded)) => Err(timed_out()),
                Ok(Err(e)) => Err(format!("control socket {}: {e}", self.path.display())),
                Ok(Ok(result)) => result,
            },
            "control",
            "execute",
            file!(),
            line!(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{bind, serve};
    use std::sync::Arc;

    struct Echo;
    impl ControlTarget for Echo {
        async fn execute(&self, command: Command) -> Result<Reply, String> {
            match command {
                Command::Logout { .. } => Err("no open session".into()),
                Command::ListProfiles => Reply::data(&vec![crate::api::ProfileInfo {
                    id: "profile-id".into(),
                    revision: 1,
                    name: "web".into(),
                    host: "h".into(),
                    port: 22,
                    user: "u".into(),
                    auth_method: "password".into(),
                    key_name: None,
                    key_id: None,
                    tunnels: vec![],
                    terminal_type: "xterm".into(),
                    columns: 80,
                    rows: 24,
                }]),
                other => Ok(Reply::text(other.kind())),
            }
        }
    }

    #[tokio::test]
    async fn client_maps_status_and_data() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("s").join("control.sock");
        let listener = bind(&path).await.expect("bind");
        tokio::spawn(serve(listener, Arc::new(Echo)));
        let c = ControlClient::new(&path);
        assert_eq!(c.execute(Command::Exit).await, Ok(Reply::text("exit")));
        assert_eq!(
            c.execute(Command::Logout {
                profile: "x".into()
            })
            .await,
            Err("no open session".into())
        );
        let r = c.execute(Command::ListProfiles).await.expect("ok");
        let v: Vec<crate::api::ProfileInfo> =
            serde_json::from_value(r.data.expect("data")).expect("decode");
        assert_eq!(v[0].name, "web");
    }

    #[tokio::test]
    async fn same_client_recovers_after_core_socket_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let client = ControlClient::new(&path);
        assert!(client.execute(Command::Exit).await.is_err());

        let listener = bind(&path).await.expect("first bind");
        let first_server = tokio::spawn(serve(listener, Arc::new(Echo)));
        assert_eq!(client.execute(Command::Exit).await, Ok(Reply::text("exit")));
        first_server.abort();
        let _ = first_server.await;

        let listener = bind(&path).await.expect("rebind after stale socket");
        let second_server = tokio::spawn(serve(listener, Arc::new(Echo)));
        assert_eq!(client.execute(Command::Exit).await, Ok(Reply::text("exit")));
        second_server.abort();
        let _ = second_server.await;
    }

    #[tokio::test]
    async fn same_client_recovers_after_in_flight_socket_drop() {
        use crate::protocol::read_frame;
        use tokio::io::AsyncReadExt;
        use tokio::sync::oneshot;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let listener = bind(&path).await.expect("first bind");
        let (received_tx, received_rx) = oneshot::channel();
        let first_server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept request");
            let mut preface = [0u8; 4];
            stream.read_exact(&mut preface).await.expect("read preface");
            assert_eq!(preface, crate::rpc::RPC_PREFACE);
            assert!(read_frame(&mut stream)
                .await
                .expect("read request frame")
                .is_some());
            let _ = received_tx.send(());

            drop(stream);
        });

        let client = Arc::new(ControlClient::new(&path).with_timeout(Duration::from_secs(2)));
        let request_client = client.clone();
        let request = tokio::spawn(async move { request_client.execute(Command::Exit).await });
        received_rx.await.expect("request reached server");
        assert!(request
            .await
            .expect("client task")
            .expect_err("a dropped in-flight request must fail")
            .contains("control socket"));
        first_server.await.expect("drop server task");

        let listener = bind(&path).await.expect("rebind after request drop");
        let second_server = tokio::spawn(serve(listener, Arc::new(Echo)));
        assert_eq!(client.execute(Command::Exit).await, Ok(Reply::text("exit")));
        second_server.abort();
        let _ = second_server.await;
    }

    #[tokio::test]
    async fn concurrent_calls_keep_their_response_ids_and_results_separate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let listener = bind(&path).await.expect("bind");
        tokio::spawn(serve(listener, Arc::new(Echo)));
        let client = ControlClient::new(&path);

        let (exit, logout) = tokio::join!(
            client.execute(Command::Exit),
            client.execute(Command::Logout {
                profile: "parallel-profile".into(),
            }),
        );

        assert_eq!(exit, Ok(Reply::text("exit")));
        assert_eq!(logout, Err("no open session".into()));
    }

    #[tokio::test]
    async fn client_reassembles_a_large_control_response() {
        struct Large;
        impl ControlTarget for Large {
            async fn execute(&self, command: Command) -> Result<Reply, String> {
                if matches!(command, Command::ExportKnownHosts { .. }) {
                    Reply::data(&crate::api::TextExport {
                        text: "host key λ\n".repeat(10_000),
                    })
                } else {
                    Ok(Reply::none())
                }
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let listener = bind(&path).await.expect("bind");
        tokio::spawn(serve(listener, Arc::new(Large)));
        let reply = ControlClient::new(&path)
            .execute(Command::ExportKnownHosts { ids: vec![] })
            .await
            .expect("large response");
        let exported: crate::api::TextExport =
            serde_json::from_value(reply.data.expect("data")).expect("decode text");
        assert_eq!(exported.text, "host key λ\n".repeat(10_000));
    }

    #[tokio::test]
    async fn rpc_carries_identity_and_rejects_empty_profiles() {
        struct Who;
        impl ControlTarget for Who {
            async fn execute(&self, _: Command) -> Result<Reply, String> {
                let identity = crate::events::request_identity().ok_or("no identity")?;
                let application = identity.client.map(|c| c.application).unwrap_or_default();
                Ok(Reply::text(format!("{}/{application}", identity.origin)))
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        tokio::spawn(serve(bind(&path).await.expect("bind"), Arc::new(Who)));
        let client = ControlClient::new(&path).with_application("rpc-test");
        assert_eq!(
            client.execute(Command::ListSessions).await,
            Ok(Reply::text("control/rpc-test"))
        );
        let error = client
            .execute(Command::Login {
                profile: "  ".into(),
            })
            .await
            .expect_err("empty profile");
        assert!(error.contains("profile name is empty"), "{error}");
    }

    #[tokio::test]
    async fn missing_core_is_explained() {
        let dir = tempfile::tempdir().expect("tempdir");
        let c = ControlClient::new(dir.path().join("none.sock"));
        let e = c
            .execute(Command::OpenControlPanel)
            .await
            .expect_err("no core");
        assert!(e.contains("not running"), "{e}");
    }

    #[tokio::test]
    async fn client_rejects_a_peer_that_does_not_speak_tarpc() {
        use crate::protocol::{write_frame, Response};
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let listener = bind(&path).await.expect("bind");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut preface = [0u8; 4];
            stream.read_exact(&mut preface).await.expect("preface");
            let response = Response::error(Some(1), "wrong protocol");
            write_frame(
                &mut stream,
                &serde_json::to_vec(&response).expect("encode response"),
            )
            .await
            .expect("write response");
        });

        let error = ControlClient::new(&path)
            .with_timeout(Duration::from_secs(2))
            .execute(Command::Exit)
            .await
            .expect_err("a non-tarpc reply must fail");
        assert!(error.contains("control socket"), "{error}");
    }

    #[tokio::test]
    async fn client_deadline_bounds_a_slow_core_response() {
        struct Slow;
        impl ControlTarget for Slow {
            async fn execute(&self, _command: Command) -> Result<Reply, String> {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(Reply::none())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let listener = bind(&path).await.expect("bind");
        tokio::spawn(serve(listener, Arc::new(Slow)));
        let error = ControlClient::new(&path)
            .with_timeout(Duration::from_millis(10))
            .execute(Command::Exit)
            .await
            .expect_err("deadline must fail");
        assert!(error.contains("request timed out"), "{error}");
    }

    #[tokio::test]
    async fn client_deadline_cancels_dispatch_and_same_client_recovers() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::oneshot;

        struct FirstCallWaits {
            first: AtomicBool,
            started: std::sync::Mutex<Option<oneshot::Sender<()>>>,
            cancelled: Arc<AtomicBool>,
        }
        impl ControlTarget for FirstCallWaits {
            async fn execute(&self, _command: Command) -> Result<Reply, String> {
                if self.first.swap(false, Ordering::SeqCst) {
                    struct MarkCancelled(Arc<AtomicBool>);
                    impl Drop for MarkCancelled {
                        fn drop(&mut self) {
                            self.0.store(true, Ordering::SeqCst);
                        }
                    }
                    let _guard = MarkCancelled(self.cancelled.clone());
                    if let Some(started) = self.started.lock().expect("lock").take() {
                        let _ = started.send(());
                    }
                    std::future::pending().await
                } else {
                    Ok(Reply::none())
                }
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("control.sock");
        let listener = bind(&path).await.expect("bind");
        let (started_tx, started_rx) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let target = Arc::new(FirstCallWaits {
            first: AtomicBool::new(true),
            started: std::sync::Mutex::new(Some(started_tx)),
            cancelled: cancelled.clone(),
        });
        tokio::spawn(serve(listener, target));
        let client = ControlClient::new(&path).with_timeout(Duration::from_millis(25));

        let first = tokio::spawn({
            let client = Arc::new(client);
            let cloned = client.clone();
            async move {
                let timed_out = cloned.execute(Command::Exit).await;
                (client, timed_out)
            }
        });
        started_rx.await.expect("Core dispatch started");
        let (client, timed_out) = first.await.expect("client task");
        assert!(timed_out
            .expect_err("deadline must expire")
            .contains("timed out"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !cancelled.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed-out request cancellation reaches Core");

        assert_eq!(
            client.execute(Command::OpenControlPanel).await,
            Ok(Reply::none()),
            "same client remains usable after its deadline"
        );
    }
}

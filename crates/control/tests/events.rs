use brossh_control::{self as control, Command, ControlTarget, Reply};
use control::events::{self, ClientLabel, EventStream, Lifecycle, LifecycleKind as K, StreamError};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

struct Core(Arc<Lifecycle>);
impl ControlTarget for Core {
    fn subscribe_events(&self) -> Option<EventStream> {
        Some(self.0.subscribe())
    }
    async fn execute(&self, _: Command) -> Result<Reply, String> {
        self.0.publish(K::VaultUnlocked, None, None)?;
        Ok(Reply::none())
    }
}

#[tokio::test]
async fn socket_and_local_subscribers_share_order_and_verified_attribution() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("control.sock");
    let bus = Lifecycle::new()?;
    let mut local = bus.subscribe();
    let listener = control::bind(&path).await?;
    let server = tokio::spawn(control::serve(listener, Arc::new(Core(bus.clone()))));
    let mut socket = events::subscribe(&path, ClientLabel::current("observer")?).await?;
    for application in ["brossh-cli", "brossh-mcp"] {
        let response = control::send_as(&path, 10, Command::OpenControlPanel, application).await?;
        assert_eq!(response.status, control::Status::Ok);
        let remote =
            tokio::time::timeout(std::time::Duration::from_secs(2), socket.next()).await??;
        assert_eq!(remote, local.next().await?);
        let actor = remote.actor.expect("request identity");
        assert_eq!(actor.client, Some(ClientLabel::current(application)?));
        assert_eq!(actor.uid, control::current_uid()?);
        assert_eq!(actor.pid, Some(std::process::id()));
    }
    
    let response = control::dispatch(
        &Core(bus.clone()),
        br#"{"id":11,"command":{"kind":"exit"}}"#,
    )
    .await;
    assert_eq!(response.status, control::Status::Ok);
    assert_eq!(
        local.next().await?.actor.expect("local identity").client,
        None
    );
    bus.close()?;
    assert!(matches!(local.next().await, Err(StreamError::Closed)));
    
    socket.next().await?;
    assert!(matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), socket.next()).await?,
        Err(StreamError::Closed)
    ));
    server.abort();
    Ok(())
}

#[tokio::test]
async fn slow_subscribers_get_a_gap_and_resume_from_the_same_bus() -> TestResult {
    let bus = Lifecycle::new()?;
    let mut slow = bus.subscribe();
    for _ in 0..300 {
        bus.publish(K::VaultLocked, None, None)?;
    }
    assert!(matches!(slow.next().await, Err(StreamError::Lagged(44))));
    let first = slow.next().await?;
    assert_eq!(first.seq, 44);
    assert_eq!(first.kind, K::VaultLocked);
    assert_eq!(slow.next().await?.seq, 45);
    Ok(())
}

#[test]
fn client_labels_are_optional_and_cannot_claim_kernel_credentials() -> TestResult {
    let legacy = control::parse_request(br#"{"id":1,"command":{"kind":"subscribe_events"}}"#)
        .expect("legacy request");
    assert_eq!(legacy.client, None);
    assert_eq!(legacy.command, Command::SubscribeEvents);
    let body = serde_json::json!({"id":2,"command":{"kind":"exit"},"client":{"id":"claimed","application":"cli","uid":0}});
    assert!(control::parse_request(&serde_json::to_vec(&body)?).is_err());
    assert_ne!(
        ClientLabel::current("brossh-cli")?.id,
        ClientLabel::current("brossh-mcp")?.id
    );
    Ok(())
}

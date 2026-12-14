use brossh_control::{
    events::{EventStream, Lifecycle, LifecycleKind as K},
    Command, ControlTarget, Reply,
};
use brossh_mcp::{backend::TargetBackend, server::BroSshMcp};
use rmcp::{
    model::{ProtocolVersion, ServerNotification, SubscriptionFilter},
    ClientServiceExt, ServiceExt,
};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
struct Core(Arc<Lifecycle>);
impl ControlTarget for Core {
    fn subscribe_events(&self) -> Option<EventStream> {
        Some(self.0.subscribe())
    }
    async fn execute(&self, _: Command) -> Result<Reply, String> {
        Ok(Reply::none())
    }
}

#[tokio::test]
async fn mcp_resource_subscription_uses_core_events_and_filters_unrelated_changes() -> TestResult {
    let bus = Lifecycle::new()?;
    let server = BroSshMcp::new(Arc::new(TargetBackend::from_target(Arc::new(Core(
        bus.clone(),
    )))));
    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
    let task = tokio::spawn(async move {
        let service = server.serve(server_io).await?;
        service.waiting().await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });
    let client = ()
        .serve_with_lifecycle(
            client_io,
            rmcp::ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await?;
    let mut subscription = client
        .listen(
            SubscriptionFilter::builder()
                .resource_subscription("brossh://sessions")
                .build(),
        )
        .await?;
    
    assert!(subscription.next().await?.is_some());
    bus.publish(K::VaultLocked, None, None)?;
    bus.publish(K::SessionOpened, Some(42), Some("work".into()))?;
    let notification = tokio::time::timeout(std::time::Duration::from_secs(2), subscription.next())
        .await??
        .expect("resource update");
    let ServerNotification::ResourceUpdatedNotification(update) = notification else {
        panic!("expected resource update")
    };
    assert_eq!(update.params.uri, "brossh://sessions");
    bus.close()?;
    assert!(subscription.next().await?.is_none());
    client.cancel().await?;
    task.await??;
    Ok(())
}



use std::{
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const MAX_BLOCKING_LOOKUPS: usize = 16;
static LOOKUP_LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(crate) fn lookup_limit() -> Arc<Semaphore> {
    LOOKUP_LIMIT
        .get_or_init(|| Arc::new(Semaphore::new(MAX_BLOCKING_LOOKUPS)))
        .clone()
}

pub async fn reverse_name(
    ip: IpAddr,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    let limit = lookup_limit();
    reverse_name_with(ip, timeout, cancel, limit, move || {
        dns_lookup::lookup_addr(&ip).ok()
    })
    .await
}

async fn reverse_name_with<F>(
    ip: IpAddr,
    timeout: Duration,
    cancel: &CancellationToken,
    limit: Arc<Semaphore>,
    lookup: F,
) -> Option<String>
where
    F: FnOnce() -> Option<String> + Send + 'static,
{
    let work = async {
        let permit = limit.acquire_owned().await.ok()?;


        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            lookup()
        });
        let name = task.await.ok()??;
        let name = name.trim().trim_end_matches('.');
        if name.is_empty() || name.parse::<IpAddr>().ok() == Some(ip) {
            None
        } else {
            Some(name.to_owned())
        }
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        result = tokio::time::timeout(timeout, work) => result.ok().flatten(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn lookup_is_normalized_and_numeric_answers_are_ignored() {
        let ip = "127.0.0.1".parse().unwrap();
        let limit = Arc::new(Semaphore::new(1));
        let cancel = CancellationToken::new();
        let name = reverse_name_with(ip, Duration::from_secs(1), &cancel, limit.clone(), || {
            Some(" host.local. ".into())
        })
        .await;
        assert_eq!(name.as_deref(), Some("host.local"));
        let name = reverse_name_with(ip, Duration::from_secs(1), &cancel, limit, || {
            Some("127.0.0.1".into())
        })
        .await;
        assert!(name.is_none());
    }
    #[tokio::test]
    async fn timeout_and_cancel_do_not_release_a_running_blocking_lookup() {
        let limit = Arc::new(Semaphore::new(1));
        let cancel = CancellationToken::new();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let lookup_limit = limit.clone();
        let task = tokio::spawn(async move {
            reverse_name_with(
                "127.0.0.1".parse().unwrap(),
                Duration::from_millis(100),
                &cancel,
                lookup_limit,
                move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Some("localhost".into())
                },
            )
            .await
        });
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        assert_eq!(task.await.unwrap(), None);
        assert_eq!(limit.available_permits(), 0);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let waiting = reverse_name_with(
            "127.0.0.1".parse().unwrap(),
            Duration::from_secs(5),
            &cancelled,
            limit.clone(),
            || panic!("cancelled lookup started"),
        )
        .await;
        assert!(waiting.is_none());
        release_tx.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(1), limit.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
    }
}


pub async fn resolve_name(
    ip: IpAddr,
    rdns: bool,
    mdns: bool,
    netbios: bool,
    cancel: &CancellationToken,
) -> Option<String> {
    let duration = Duration::from_secs(2);
    if rdns {
        if let Some(name) = reverse_name(ip, duration, cancel).await {
            return Some(name);
        }
    }
    let IpAddr::V4(ip) = ip else { return None };
    if mdns {
        if let Some(name) = limited_protocol(
            duration,
            cancel,
            crate::name_protocols::mdns_name(ip, duration, cancel),
        )
        .await
        {
            return Some(name);
        }
    }
    if netbios {
        if let Some(name) = limited_protocol(
            duration,
            cancel,
            crate::name_protocols::netbios_name(ip, duration, cancel),
        )
        .await
        {
            return Some(name);
        }
    }
    None
}

async fn limited_protocol<F>(
    duration: Duration,
    cancel: &CancellationToken,
    work: F,
) -> Option<String>
where
    F: std::future::Future<Output = Option<String>>,
{
    limited_protocol_with(duration, cancel, lookup_limit(), work).await
}

async fn limited_protocol_with<F>(
    duration: Duration,
    cancel: &CancellationToken,
    limit: Arc<Semaphore>,
    work: F,
) -> Option<String>
where
    F: std::future::Future<Output = Option<String>>,
{
    let task = async {
        let _permit = limit.acquire_owned().await.ok()?;
        work.await
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        result = tokio::time::timeout(duration, task) => result.ok().flatten(),
    }
}

#[cfg(test)]
mod protocol_limit_tests {
    use super::*;
    #[tokio::test]
    async fn protocol_uses_shared_limit_and_cancels_while_waiting() {
        let limit = Arc::new(Semaphore::new(1));
        let permit = limit.clone().acquire_owned().await.unwrap();
        let cancel = CancellationToken::new();
        let child = cancel.clone();
        let wait_limit = limit.clone();
        let wait = tokio::spawn(async move {
            limited_protocol_with(Duration::from_secs(10), &child, wait_limit, async {
                panic!("must not start while the permit is held")
            })
            .await
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        assert!(wait.await.unwrap().is_none());
        assert_eq!(limit.available_permits(), 0);
        drop(permit);
        assert_eq!(limit.available_permits(), 1);
    }
}

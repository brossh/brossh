use crate::enrichment::{discover_arp, probe_ports_limited, vendor_for_mac, ArpHost, QUICK_PORTS};
use futures::{stream, stream::FuturesUnordered, StreamExt};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, atomic::{AtomicUsize, Ordering}},
    time::{Duration, Instant},
};
use surge_ping::{Client, Config, IcmpPacket, PingIdentifier, PingSequence};
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct Host {
    pub ip: IpAddr,
    pub rtt: Option<Duration>,
    pub name: Option<String>,
    pub mac: Option<[u8; 6]>,
    pub vendor: Option<String>,
    pub ports: Vec<u16>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DiscoveryMethod {
    Icmp,
    Arp,
    #[default]
    Both,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Preset {
    Quick,
    #[default]
    Ports,
    Shares,
}
#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub targets: Vec<IpAddr>,
    pub max_in_flight: usize,
    pub timeout: Duration,
    pub attempts: u8,
    pub method: DiscoveryMethod,
    pub preset: Preset,
    pub ports: Vec<u16>,
    pub port_timeout: Duration,
    pub always_probe: bool,
    pub resolve_names: bool,
    pub resolve_vendor: bool,
    pub resolve_mdns: bool,
    pub resolve_netbios: bool,
    pub allow_arp_outside_subnet: bool,
}
impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            max_in_flight: 128,
            timeout: Duration::from_secs(1),
            attempts: 1,
            method: DiscoveryMethod::Both,
            preset: Preset::Ports,
            ports: QUICK_PORTS.to_vec(),
            port_timeout: Duration::from_secs(1),
            always_probe: false,
            resolve_names: true,
            resolve_vendor: true,
            resolve_mdns: false,
            resolve_netbios: false,
            allow_arp_outside_subnet: false,
        }
    }
}
impl ScanConfig {
    fn effective_ports(&self) -> Vec<u16> {
        if self.preset == Preset::Quick {
            return Vec::new();
        }
        let mut ports = self.ports.clone();
        if self.preset == Preset::Shares {
            ports.push(445);
        }
        ports.retain(|p| *p != 0);
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}
#[derive(Debug)]
pub enum ScanEvent {
    Started {
        total: usize,
    },
    HostFound(Host),
    HostNamed {
        ip: IpAddr,
        name: String,
    },
    HostUpdated {
        ip: IpAddr,
        rtt: Option<Duration>,
        mac: Option<[u8; 6]>,
        vendor: Option<String>,
        ports: Option<Vec<u16>>,
    },
    Progress {
        scanned: usize,
        total: usize,
        alive: usize,
    },
    Warning(String),
    Error(String),
    Finished {
        scanned: usize,
        alive: usize,
        cancelled: bool,
        elapsed: Duration,
    },
}
pub struct Scanner;

struct ActiveTask(Arc<AtomicUsize>);
impl ActiveTask {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}
impl Drop for ActiveTask {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn send(tx: &mpsc::Sender<ScanEvent>, cancel: &CancellationToken, event: ScanEvent) -> bool {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        result = tx.send(event) => match result {
            Ok(()) => true,
            Err(_) => { cancel.cancel(); false }
        }
    }
}
fn accept_host(
    known: &mut HashMap<IpAddr, Host>,
    queued: &mut VecDeque<IpAddr>,
    ip: IpAddr,
    rtt: Option<Duration>,
    mac: Option<[u8; 6]>,
) -> ScanEvent {
    if let Some(host) = known.get_mut(&ip) {
        if rtt.is_some() {
            host.rtt = rtt;
        }
        if mac.is_some() {
            if host.mac != mac { host.vendor = None; }
            host.mac = mac;
        }
        ScanEvent::HostUpdated {
            ip,
            rtt,
            mac,
            vendor: None,
            ports: None,
        }
    } else {
        let host = Host {
            ip,
            rtt,
            name: None,
            mac,
            vendor: None,
            ports: Vec::new(),
        };
        known.insert(ip, host.clone());
        queued.push_back(ip);
        ScanEvent::HostFound(host)
    }
}
fn enqueue_name(event: &ScanEvent, enabled: bool, queue: &mut VecDeque<IpAddr>) {
    if enabled {
        if let ScanEvent::HostFound(host) = event {
            queue.push_back(host.ip);
        }
    }
}

fn finish_arp_progress(
    icmp_available: bool,
    scanned: &mut usize,
    total: usize,
    alive: usize,
) -> Option<ScanEvent> {
    if icmp_available {
        return None;
    }
    *scanned = total;
    Some(ScanEvent::Progress {
        scanned: *scanned,
        total,
        alive,
    })
}
impl Scanner {
    pub async fn start(config: ScanConfig, tx: mpsc::Sender<ScanEvent>, cancel: CancellationToken) {
        Self::start_with_activity(config, tx, cancel, Arc::new(AtomicUsize::new(0))).await;
    }


    pub async fn start_with_activity(config: ScanConfig, tx: mpsc::Sender<ScanEvent>, cancel: CancellationToken, activity: Arc<AtomicUsize>) {
        let started = Instant::now();
        let total = config.targets.len();
        if !send(&tx, &cancel, ScanEvent::Started { total }).await {
            return;
        }
        if config.ports.len() > 1024 {
            let _ = send(
                &tx,
                &cancel,
                ScanEvent::Error("At most 1024 TCP ports are allowed".into()),
            )
            .await;
            return;
        }
        if total > crate::MAX_TARGETS || config.targets.iter().any(|ip| !ip.is_ipv4()) {
            let _ = send(
                &tx,
                &cancel,
                ScanEvent::Error("Invalid or oversized IPv4 target list".into()),
            )
            .await;
            return;
        }
        let (arp_tx, mut arp_rx) = mpsc::channel::<ArpHost>(128);
        let arp_targets: Vec<Ipv4Addr> = config
            .targets
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(ip) => Some(*ip),
                _ => None,
            })
            .collect();
        let cache_targets = arp_targets.clone();
        let arp_enabled = config.method != DiscoveryMethod::Icmp;
        let icmp_enabled = config.method != DiscoveryMethod::Arp;
        let timeout = config.timeout;
        let arp_task = if arp_enabled {
            let arp_cancel = cancel.child_token();
            let outside = config.allow_arp_outside_subnet;
            let activity = Arc::clone(&activity);
            Some(tokio::spawn(async move {
                let _active = ActiveTask::new(activity);
                discover_arp(arp_targets, timeout, outside, arp_tx, arp_cancel).await
            }))
        } else {
            drop(arp_tx);
            None
        };
        let client = if icmp_enabled {
            match Client::new(&Config::default()) {
                Ok(client) => Some(Arc::new(client)),
                Err(e) => {
                    let fallback = if arp_enabled { "; using ARP only" } else { "" };
                    if !send(
                        &tx,
                        &cancel,
                        ScanEvent::Warning(format!("ICMP unavailable: {e}{fallback}")),
                    )
                    .await
                    {
                        cancel.cancel();
                        return;
                    }
                    None
                }
            }
        } else {
            None
        };
        if icmp_enabled
            && !arp_enabled
            && client.is_none()
            && (!config.always_probe || config.effective_ports().is_empty())
        {
            let _ = send(
                &tx,
                &cancel,
                ScanEvent::Error("No discovery method is available".into()),
            )
            .await;
            return;
        }
        let icmp_available = client.is_some();
        let attempts = config.attempts.max(1);
        let limit = config.max_in_flight.clamp(1, 1024);
        let selected_ports = Arc::new(config.effective_ports());
        let port_timeout = config.port_timeout;
        let mut queued: VecDeque<IpAddr> = if config.always_probe && !selected_ports.is_empty() {
            config.targets.iter().copied().collect()
        } else {
            VecDeque::new()
        };
        let mut pending = stream::iter(config.targets.into_iter().enumerate().filter_map(
            |(index, ip)| {
                client.as_ref().map(|client| {
                    let client = Arc::clone(client);
                    let activity = Arc::clone(&activity);
                    async move {
                        let _active = ActiveTask::new(activity);
                        let mut pinger = client.pinger(ip, PingIdentifier(index as u16)).await;
                        pinger.timeout(timeout);
                        for seq in 0..attempts {
                            if let Ok((IcmpPacket::V4(packet), rtt)) =
                                pinger.ping(PingSequence(u16::from(seq)), &[0; 32]).await
                            {
                                if packet.get_icmp_type().0 == 0
                                    && IpAddr::V4(packet.get_source()) == ip
                                {
                                    return (ip, Some(rtt));
                                }
                            }
                        }
                        (ip, None)
                    }
                })
            },
        ))
        .buffer_unordered(limit);
        let port_limit = Arc::new(Semaphore::new(limit));
        let mut jobs = FuturesUnordered::new();
        let mut vendor_jobs = FuturesUnordered::new();
        let mut vendor_queue = VecDeque::new();
        let mut name_queue = VecDeque::new();
        let mut name_jobs = FuturesUnordered::new();
        let mut started_ports = HashSet::new();
        let mut known = HashMap::new();
        let (mut icmp_done, mut arp_done, mut scanned) = (false, false, 0usize);
        let mut cache_refreshed = !arp_enabled;
        loop {
            while jobs.len() < limit {
                let Some(ip) = queued.pop_front() else { break };
                if selected_ports.is_empty() || !started_ports.insert(ip) {
                    continue;
                }
                let token = cancel.child_token();
                let port_limit = Arc::clone(&port_limit);
                let selected_ports = Arc::clone(&selected_ports);
                let activity = Arc::clone(&activity);
                jobs.push(async move {
                    let _active = ActiveTask::new(activity);
                    let ports = probe_ports_limited(
                        ip,
                        &selected_ports,
                        port_timeout,
                        selected_ports.len().min(10),
                        port_limit,
                        token,
                    )
                    .await;
                    (ip, ports)
                });
            }
            while name_jobs.len() < 16 {
                let Some(ip) = name_queue.pop_front() else {
                    break;
                };
                let token = cancel.child_token();
                let (rdns, mdns, netbios) = (
                    config.resolve_names,
                    config.resolve_mdns,
                    config.resolve_netbios,
                );
                let activity = Arc::clone(&activity);
                name_jobs.push(async move {
                    let _active = ActiveTask::new(activity);
                    (
                        ip,
                        crate::names::resolve_name(ip, rdns, mdns, netbios, &token).await,
                    )
                });
            }
            if vendor_jobs.is_empty() {
                if let Some((ip, mac)) = vendor_queue.pop_front() {
                    let activity = Arc::clone(&activity);
                    vendor_jobs.push(async move {
                        let _active = ActiveTask::new(activity);
                        (
                            ip,
                            mac,
                            tokio::task::spawn_blocking(move || vendor_for_mac(mac))
                                .await
                                .ok()
                                .flatten(),
                        )
                    });
                }
            }
            if !cache_refreshed && icmp_done && arp_done && jobs.is_empty() && queued.is_empty() {
                cache_refreshed = true;
                arp_done = false;
                let (refresh_tx, refresh_rx) = mpsc::channel(128);
                arp_rx = refresh_rx;
                let token = cancel.child_token();
                let targets = cache_targets.clone();
                let outside = config.allow_arp_outside_subnet;
                let activity = Arc::clone(&activity);
                tokio::spawn(async move {
                    let _active = ActiveTask::new(activity);
                    crate::enrichment::refresh_neighbor_cache(targets, outside, refresh_tx, token).await
                });
            }
            if icmp_done
                && arp_done
                && jobs.is_empty()
                && queued.is_empty()
                && vendor_jobs.is_empty()
                && vendor_queue.is_empty()
                && name_jobs.is_empty()
                && name_queue.is_empty()
            {
                break;
            }
            tokio::select! { biased;
                _ = cancel.cancelled() => break,
                item = pending.next(), if !icmp_done => match item {
                    Some((ip, rtt)) => { scanned += 1; if let Some(rtt) = rtt { let event = accept_host(&mut known, &mut queued, ip, Some(rtt), None); enqueue_name(&event, config.resolve_names || config.resolve_mdns || config.resolve_netbios, &mut name_queue); if !send(&tx, &cancel, event).await { break; } }
                        if !send(&tx, &cancel, ScanEvent::Progress { scanned, total, alive: known.len() }).await { break; }
                    }, None => icmp_done = true,
                },
                item = arp_rx.recv(), if !arp_done => match item {
                    Some(host) => { let ip = IpAddr::V4(host.ip); let mac = host.mac; let event = accept_host(&mut known, &mut queued, ip, None, Some(mac)); enqueue_name(&event, config.resolve_names || config.resolve_mdns || config.resolve_netbios, &mut name_queue); if !send(&tx, &cancel, event).await { break; }
                        if config.resolve_vendor { vendor_queue.push_back((ip, mac)); }
                    }, None => {
                        arp_done = true;
                        if let Some(event) = if arp_enabled { finish_arp_progress(icmp_available, &mut scanned, total, known.len()) } else { None } {
                            if !send(&tx, &cancel, event).await { break; }
                        }
                    },
                },
                Some((ip, name)) = name_jobs.next(), if !name_jobs.is_empty() => {
                    if let Some(name) = name {
                        if let Some(host) = known.get_mut(&ip) { host.name = Some(name.clone()); }
                        if !send(&tx, &cancel, ScanEvent::HostNamed { ip, name }).await { break; }
                    }
                },
                Some((ip, mac, vendor)) = vendor_jobs.next(), if !vendor_jobs.is_empty() => {
                    if let Some(vendor) = vendor {
                        if known.get(&ip).is_some_and(|host| host.mac == Some(mac)) {
                            if let Some(host) = known.get_mut(&ip) { host.vendor = Some(vendor.clone()); }
                            if !send(&tx, &cancel, ScanEvent::HostUpdated { ip, rtt: None, mac: None, vendor: Some(vendor), ports: None }).await { break; }
                        }
                    }
                },
                Some((ip, ports)) = jobs.next(), if !jobs.is_empty() => {
                    if !icmp_available && !arp_enabled {
                        scanned += 1;
                        if !send(&tx, &cancel, ScanEvent::Progress { scanned, total, alive: known.len() }).await { break; }
                    }
                    if !known.contains_key(&ip) && !ports.is_empty() {
                        let event = accept_host(&mut known, &mut queued, ip, None, None); enqueue_name(&event, config.resolve_names || config.resolve_mdns || config.resolve_netbios, &mut name_queue);
                        if !send(&tx, &cancel, event).await { break; }
                        if !send(&tx, &cancel, ScanEvent::Progress { scanned, total, alive: known.len() }).await { break; }
                    }
                    if let Some(host) = known.get_mut(&ip) {
                        host.ports.clone_from(&ports);
                        if !send(&tx, &cancel, ScanEvent::HostUpdated { ip, rtt: None, mac: None, vendor: None, ports: Some(ports) }).await { break; }
                    }
                },
            }
        }
        drop(arp_rx);
        if !cancel.is_cancelled() {
            if let Some(arp_task) = arp_task {
                match arp_task.await {
                    Ok(Ok(report)) if !report.errors.is_empty() => {
                        let _ = send(&tx, &cancel, ScanEvent::Warning(format!("ARP unavailable on some interfaces: {}; neighbor cache provided {} entries", report.errors.join("; "), report.cache_entries))).await;
                    }
                    Ok(Err(error)) => {
                        let _ = send(
                            &tx,
                            &cancel,
                            ScanEvent::Warning(format!("ARP scan failed: {error}")),
                        )
                        .await;
                    }
                    Err(error) => {
                        let _ = send(
                            &tx,
                            &cancel,
                            ScanEvent::Warning(format!("ARP worker failed: {error}")),
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        }
        let event = ScanEvent::Finished {
            scanned,
            alive: known.len(),
            cancelled: cancel.is_cancelled(),
            elapsed: started.elapsed(),
        };
        if cancel.is_cancelled() {
            let _ = tx.try_send(event);
        } else {
            let _ = send(&tx, &cancel, event).await;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn activity_counts_only_live_tasks_and_drops_on_cancellation() {
        let count = Arc::new(AtomicUsize::new(0));
        let first = ActiveTask::new(count.clone());
        {
            let _second = ActiveTask::new(count.clone());
            assert_eq!(count.load(Ordering::Relaxed), 2);
        }
        assert_eq!(count.load(Ordering::Relaxed), 1);
        drop(first);
        assert_eq!(count.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn reverse_lookup_is_scheduled_once_per_discovered_host() {
        let mut known = HashMap::new();
        let mut ports = VecDeque::new();
        let mut names = VecDeque::new();
        let ip = "192.0.2.4".parse().unwrap();
        let first = accept_host(&mut known, &mut ports, ip, None, None);
        enqueue_name(&first, false, &mut names);
        assert!(names.is_empty());
        enqueue_name(&first, true, &mut names);
        let update = accept_host(&mut known, &mut ports, ip, None, Some([0; 6]));
        enqueue_name(&update, true, &mut names);
        assert_eq!(names.into_iter().collect::<Vec<_>>(), vec![ip]);
    }
    #[test]
    fn arp_only_host_is_found_and_later_ping_is_update() {
        let mut known = HashMap::new();
        let mut queued = VecDeque::new();
        let ip = "192.168.1.20".parse().unwrap();
        let mac = [0, 1, 2, 3, 4, 5];
        match accept_host(&mut known, &mut queued, ip, None, Some(mac)) {
            ScanEvent::HostFound(host) => {
                assert_eq!(host.mac, Some(mac));
                assert_eq!(host.rtt, None);
            }
            _ => panic!("expected host"),
        }
        assert!(matches!(
            accept_host(
                &mut known,
                &mut queued,
                ip,
                Some(Duration::from_millis(5)),
                None
            ),
            ScanEvent::HostUpdated { .. }
        ));
        assert_eq!(known.len(), 1);
        assert_eq!(queued.len(), 1);
    }
    #[test]
    fn arp_only_completion_reports_progress() {
        let mut scanned = 0;
        assert!(matches!(
            finish_arp_progress(false, &mut scanned, 256, 3),
            Some(ScanEvent::Progress {
                scanned: 256,
                total: 256,
                alive: 3
            })
        ));
        assert_eq!(scanned, 256);
        let mut scanned = 5;
        assert!(finish_arp_progress(true, &mut scanned, 256, 3).is_none());
        assert_eq!(scanned, 5);
    }
    #[test]
    fn presets_select_real_probe_ports() {
        let mut config = ScanConfig {
            ports: vec![1234, 1234, 0],
            ..Default::default()
        };
        assert_eq!(config.effective_ports(), vec![1234]);
        config.preset = Preset::Quick;
        assert!(config.effective_ports().is_empty());
        config.preset = Preset::Shares;
        assert_eq!(config.effective_ports(), vec![445, 1234]);
    }
    #[tokio::test]
    async fn always_probe_finds_tcp_only_host_with_custom_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = mpsc::channel(32);
        let config = ScanConfig {
            targets: vec!["127.0.0.1".parse().unwrap()],
            method: DiscoveryMethod::Arp,
            preset: Preset::Ports,
            ports: vec![port],
            always_probe: true,
            timeout: Duration::from_millis(50),
            port_timeout: Duration::from_millis(200),
            ..Default::default()
        };
        let task = tokio::spawn(Scanner::start(config, tx, CancellationToken::new()));
        let mut found = false;
        let mut open = false;
        while let Some(event) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
        {
            match event {
                ScanEvent::HostFound(host) => {
                    found = host.ip.is_loopback() && host.rtt.is_none() && host.mac.is_none();
                }
                ScanEvent::HostUpdated {
                    ports: Some(ports), ..
                } => {
                    open = ports == vec![port];
                }
                _ => {}
            }
        }
        task.await.unwrap();
        assert!(found && open);
    }
    #[tokio::test]
    async fn quick_preset_does_not_probe_ports() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = mpsc::channel(32);
        let config = ScanConfig {
            targets: vec!["127.0.0.1".parse().unwrap()],
            method: DiscoveryMethod::Arp,
            preset: Preset::Quick,
            ports: vec![listener.local_addr().unwrap().port()],
            always_probe: true,
            timeout: Duration::from_millis(50),
            ..Default::default()
        };
        let task = tokio::spawn(Scanner::start(config, tx, CancellationToken::new()));
        while let Some(event) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
        {
            assert!(!matches!(
                event,
                ScanEvent::HostFound(_) | ScanEvent::HostUpdated { .. }
            ));
        }
        task.await.unwrap();
    }
    #[tokio::test]
    async fn closed_receiver_cancels_background_work() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let cancel = CancellationToken::new();
        assert!(!send(&tx, &cancel, ScanEvent::Started { total: 0 }).await);
        assert!(cancel.is_cancelled());
    }
    #[tokio::test]
    async fn cancellation_unblocks_final_event_delivery() {
        let (tx, _rx) = mpsc::channel(1);
        tx.send(ScanEvent::Started { total: 1 }).await.unwrap();
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let task = tokio::spawn(async move {
            send(
                &tx,
                &token,
                ScanEvent::Finished {
                    scanned: 1,
                    alive: 0,
                    cancelled: false,
                    elapsed: Duration::ZERO,
                },
            )
            .await
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        assert!(!tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap());
    }
    #[tokio::test]
    async fn cancellation_interrupts_active_scan() {
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(Scanner::start(
            ScanConfig {
                targets: vec!["192.0.2.1".parse().unwrap()],
                max_in_flight: 1,
                timeout: Duration::from_secs(60),
                attempts: 1,
                ..Default::default()
            },
            tx,
            cancel.clone(),
        ));
        assert!(matches!(rx.recv().await, Some(ScanEvent::Started { .. })));
        tokio::task::yield_now().await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
    #[tokio::test]
    async fn cancellation_does_not_block_on_a_full_channel() {
        let (tx, _rx) = mpsc::channel(1);
        tx.send(ScanEvent::Started { total: 1 }).await.unwrap();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(Scanner::start(
            ScanConfig {
                targets: vec!["127.0.0.1".parse().unwrap()],
                max_in_flight: 1,
                timeout: Duration::from_secs(60),
                attempts: 1,
                ..Default::default()
            },
            tx,
            cancel.clone(),
        ));
        tokio::task::yield_now().await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
}

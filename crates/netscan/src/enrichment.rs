use futures::{stream, StreamExt};
use pnet::{
    datalink::{self, Channel, NetworkInterface},
    packet::{
        arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket},
        ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket},
        Packet,
    },
    util::MacAddr,
};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, Semaphore},
};
use tokio_util::sync::CancellationToken;

pub const QUICK_PORTS: &[u16] = &[22, 80, 443, 445, 3389, 5900, 139, 21, 23, 8080];
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArpHost {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
}

pub fn vendor_for_mac(mac: [u8; 6]) -> Option<String> {
    static DB: OnceLock<Option<mac_oui::Oui>> = OnceLock::new();
    let db = DB.get_or_init(|| mac_oui::Oui::default().ok()).as_ref()?;
    let mac = MacAddr::new(mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    db.lookup_by_mac(&mac.to_string())
        .ok()
        .flatten()
        .map(|entry| entry.company_name.clone())
}

pub async fn probe_ports(
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    cancel: CancellationToken,
) -> Vec<u16> {
    let limit = concurrency.clamp(1, 1024);
    probe_ports_limited(
        ip,
        ports,
        timeout,
        limit,
        Arc::new(Semaphore::new(limit)),
        cancel,
    )
    .await
}

pub(crate) async fn probe_ports_limited(
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    semaphore: Arc<Semaphore>,
    cancel: CancellationToken,
) -> Vec<u16> {
    let mut pending = stream::iter(ports.iter().copied().filter(|p| *p != 0).map(|port| {
        let semaphore = Arc::clone(&semaphore);
        async move {
            let Ok(_permit) = semaphore.acquire().await else {
                return (port, false);
            };
            let result =
                tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::new(ip, port))).await;
            (port, matches!(result, Ok(Ok(_))))
        }
    }))
    .buffer_unordered(concurrency.clamp(1, 1024));
    let mut open = Vec::new();
    loop {
        let result = tokio::select! { biased; _ = cancel.cancelled() => break, result = pending.next() => result };
        match result {
            Some((port, true)) => open.push(port),
            Some(_) => {}
            None => break,
        }
    }
    open.sort_unstable();
    open.dedup();
    open
}

fn eligible(iface: &NetworkInterface, ip: Ipv4Addr, outside: bool) -> Option<Ipv4Addr> {
    if !iface.is_up() || iface.is_loopback() || iface.mac.is_none() {
        return None;
    }
    iface.ips.iter().find_map(|net| match net.ip() {
        IpAddr::V4(source) if (outside || net.contains(IpAddr::V4(ip))) && source != ip => {
            Some(source)
        }
        _ => None,
    })
}

fn decode_reply(
    frame: &[u8],
    source: Ipv4Addr,
    our_mac: MacAddr,
    expected: &HashSet<Ipv4Addr>,
) -> Option<ArpHost> {
    let eth = EthernetPacket::new(frame)?;
    if eth.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    let arp = ArpPacket::new(eth.payload())?;
    if arp.get_hardware_type() != ArpHardwareTypes::Ethernet
        || arp.get_protocol_type() != EtherTypes::Ipv4
        || arp.get_hw_addr_len() != 6
        || arp.get_proto_addr_len() != 4
        || arp.get_operation() != ArpOperations::Reply
        || arp.get_target_proto_addr() != source
        || arp.get_target_hw_addr() != our_mac
    {
        return None;
    }
    let ip = arp.get_sender_proto_addr();
    let mac = arp.get_sender_hw_addr();
    if !expected.contains(&ip)
        || mac == MacAddr::zero()
        || mac == MacAddr::broadcast()
        || mac != eth.get_source()
    {
        return None;
    }
    Some(ArpHost {
        ip,
        mac: mac.octets(),
    })
}

fn send_host(tx: &mpsc::Sender<ArpHost>, mut host: ArpHost, cancel: &CancellationToken) -> bool {
    loop {
        if cancel.is_cancelled() {
            return false;
        }
        match tx.try_send(host) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
            Err(mpsc::error::TrySendError::Full(value)) => {
                host = value;
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct ArpScanReport {
    pub eligible_interfaces: usize,
    pub raw_interfaces: usize,
    pub cache_entries: usize,
    pub errors: Vec<String>,
}

fn read_neighbor_cache(
    targets: &HashSet<Ipv4Addr>,
    outside: bool,
    tx: &mpsc::Sender<ArpHost>,
    cancel: &CancellationToken,
    found: &mut HashSet<Ipv4Addr>,
    report: &mut ArpScanReport,
) {
    #[cfg(target_os = "linux")]
    if let Ok(cache) = std::fs::read_to_string("/proc/net/arp") {
        read_neighbor_cache_contents(
            &cache,
            &datalink::interfaces(),
            targets,
            outside,
            tx,
            cancel,
            found,
            report,
        );
    }
}

#[cfg(target_os = "linux")]
fn read_neighbor_cache_contents(
    cache: &str,
    interfaces: &[NetworkInterface],
    targets: &HashSet<Ipv4Addr>,
    outside: bool,
    tx: &mpsc::Sender<ArpHost>,
    cancel: &CancellationToken,
    found: &mut HashSet<Ipv4Addr>,
    report: &mut ArpScanReport,
) {
    for line in cache.lines().skip(1) {
        if cancel.is_cancelled() {
            return;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6 || !u32::from_str_radix(fields[2].trim_start_matches("0x"), 16).is_ok_and(|flags| flags & 0x2 != 0) {
            continue;
        }
        if let (Ok(ip), Ok(mac)) = (fields[0].parse::<Ipv4Addr>(), fields[3].parse::<MacAddr>()) {
            if targets.contains(&ip)
                && interfaces
                    .iter()
                    .any(|iface| iface.name == fields[5] && eligible(iface, ip, outside).is_some())
                && mac != MacAddr::zero()
                && found.insert(ip)
            {
                report.cache_entries += 1;
                if !send_host(
                    tx,
                    ArpHost {
                        ip,
                        mac: mac.octets(),
                    },
                    cancel,
                ) {
                    return;
                }
            }
        }
    }
}

pub(crate) async fn refresh_neighbor_cache(
    targets: Vec<Ipv4Addr>,
    outside: bool,
    tx: mpsc::Sender<ArpHost>,
    cancel: CancellationToken,
) {
    let _ = tokio::task::spawn_blocking(move || {
        let targets = targets.into_iter().collect();
        read_neighbor_cache(
            &targets,
            outside,
            &tx,
            &cancel,
            &mut HashSet::new(),
            &mut ArpScanReport::default(),
        );
    })
    .await;
}

fn arp_scan(
    targets: Vec<Ipv4Addr>,
    timeout: Duration,
    outside: bool,
    tx: mpsc::Sender<ArpHost>,
    cancel: CancellationToken,
) -> ArpScanReport {
    let mut report = ArpScanReport::default();
    let target_set: HashSet<_> = targets.iter().copied().collect();
    let mut found = HashSet::new();
    read_neighbor_cache(&target_set, outside, &tx, &cancel, &mut found, &mut report);
    if cancel.is_cancelled() {
        return report;
    }
    'interfaces: for iface in datalink::interfaces() {
        if cancel.is_cancelled() {
            return report;
        }
        let Some(mac) = iface.mac else { continue };
        let mut by_source: HashMap<Ipv4Addr, Vec<Ipv4Addr>> = HashMap::new();
        for &ip in &targets {
            if let Some(source) = eligible(&iface, ip, outside) {
                by_source.entry(source).or_default().push(ip);
            }
        }
        if by_source.is_empty() {
            continue;
        }
        report.eligible_interfaces += 1;
        let cfg = datalink::Config {
            read_timeout: Some(Duration::from_millis(25)),
            write_timeout: Some(Duration::from_millis(25)),
            ..Default::default()
        };
        let (mut sender, mut receiver) = match datalink::channel(&iface, cfg) {
            Ok(Channel::Ethernet(sender, receiver)) => {
                report.raw_interfaces += 1;
                (sender, receiver)
            }
            Ok(_) => {
                report
                    .errors
                    .push(format!("{}: unsupported data link", iface.name));
                continue;
            }
            Err(error) => {
                report.errors.push(format!("{}: {error}", iface.name));
                continue;
            }
        };
        for (source, ips) in by_source {
            for chunk in ips.chunks(64) {
                if cancel.is_cancelled() {
                    return report;
                }
                for &ip in chunk {
                    if cancel.is_cancelled() {
                        return report;
                    }
                    let mut bytes = [0u8; 42];
                    if let Some(mut eth) = MutableEthernetPacket::new(&mut bytes) {
                        eth.set_destination(MacAddr::broadcast());
                        eth.set_source(mac);
                        eth.set_ethertype(EtherTypes::Arp);
                    }
                    if let Some(mut arp) = MutableArpPacket::new(&mut bytes[14..]) {
                        arp.set_hardware_type(ArpHardwareTypes::Ethernet);
                        arp.set_protocol_type(EtherTypes::Ipv4);
                        arp.set_hw_addr_len(6);
                        arp.set_proto_addr_len(4);
                        arp.set_operation(ArpOperations::Request);
                        arp.set_sender_hw_addr(mac);
                        arp.set_sender_proto_addr(source);
                        arp.set_target_hw_addr(MacAddr::zero());
                        arp.set_target_proto_addr(ip);
                    }
                    match sender.send_to(&bytes, None) {
                        Some(Ok(())) => {}
                        Some(Err(error)) => {
                            report
                                .errors
                                .push(format!("{}: ARP send failed: {error}", iface.name));
                            continue 'interfaces;
                        }
                        None => {
                            report
                                .errors
                                .push(format!("{}: ARP send unavailable", iface.name));
                            continue 'interfaces;
                        }
                    }
                }
                let started = Instant::now();
                while started.elapsed() < timeout.max(Duration::from_millis(25))
                    && !cancel.is_cancelled()
                {
                    match receiver.next() {
                        Ok(frame) => {
                            if let Some(host) = decode_reply(frame, source, mac, &target_set) {
                                if found.insert(host.ip) && !send_host(&tx, host, &cancel) {
                                    return report;
                                }
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(error) => {
                            report
                                .errors
                                .push(format!("{}: ARP receive failed: {error}", iface.name));
                            continue 'interfaces;
                        }
                    }
                }
            }
        }
    }
    report
}

pub async fn discover_arp(
    targets: Vec<Ipv4Addr>,
    timeout: Duration,
    allow_outside_subnet: bool,
    tx: mpsc::Sender<ArpHost>,
    cancel: CancellationToken,
) -> Result<ArpScanReport, String> {
    if targets.len() > crate::MAX_TARGETS {
        return Err("ARP target list too large".into());
    }
    tokio::task::spawn_blocking(move || {
        arp_scan(targets, timeout, allow_outside_subnet, tx, cancel)
    })
    .await
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn refreshed_neighbor_cache_finds_new_entry_and_honors_cancel() {
        let interface = NetworkInterface {
            name: "eth0".into(),
            description: String::new(),
            index: 1,
            mac: Some(MacAddr::new(0, 1, 2, 3, 4, 5)),
            ips: vec!["192.168.1.7/24".parse().unwrap()],
            flags: 1,
        };
        let targets = ["192.168.1.8".parse().unwrap()].into_iter().collect();
        let initial = "IP address HW type Flags HW address Mask Device\n";
        let later = "IP address HW type Flags HW address Mask Device\n192.168.1.8 0x1 0x2 00:11:22:33:44:55 * eth0\n";
        let (tx, mut rx) = mpsc::channel(2);
        let cancel = CancellationToken::new();
        let mut found = HashSet::new();
        let mut report = ArpScanReport::default();
        read_neighbor_cache_contents(
            initial,
            &[interface.clone()],
            &targets,
            false,
            &tx,
            &cancel,
            &mut found,
            &mut report,
        );
        assert!(rx.try_recv().is_err());
        read_neighbor_cache_contents(
            later,
            &[interface.clone()],
            &targets,
            false,
            &tx,
            &cancel,
            &mut found,
            &mut report,
        );
        assert_eq!(
            rx.try_recv().unwrap().ip,
            "192.168.1.8".parse::<Ipv4Addr>().unwrap()
        );
        found.clear();
        cancel.cancel();
        read_neighbor_cache_contents(
            later,
            &[interface],
            &targets,
            false,
            &tx,
            &cancel,
            &mut found,
            &mut report,
        );
        assert!(rx.try_recv().is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn accepts_complete_permanent_neighbor_cache_entry() {
        let interface = NetworkInterface { name: "eth0".into(), description: String::new(), index: 1,
            mac: Some(MacAddr::new(0,1,2,3,4,5)), ips: vec!["192.168.1.7/24".parse().unwrap()], flags: 1 };
        let targets = ["192.168.1.8".parse().unwrap()].into_iter().collect();
        let cache = "IP address HW type Flags HW address Mask Device\n192.168.1.8 0x1 0x6 00:11:22:33:44:55 * eth0\n";
        let (tx, mut rx) = mpsc::channel(2);
        read_neighbor_cache_contents(cache, &[interface], &targets, false, &tx, &CancellationToken::new(), &mut HashSet::new(), &mut ArpScanReport::default());
        assert_eq!(rx.try_recv().unwrap().ip, "192.168.1.8".parse::<Ipv4Addr>().unwrap());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn subnet_guard_excludes_remote_destinations() {
        let interface = NetworkInterface {
            name: "test".into(),
            description: String::new(),
            index: 1,
            mac: Some(MacAddr::new(0, 1, 2, 3, 4, 5)),
            ips: vec!["192.168.1.7/24".parse().unwrap()],
            flags: 1,
        };
        assert!(eligible(&interface, Ipv4Addr::new(192, 168, 1, 8), false).is_some());
        assert!(eligible(&interface, Ipv4Addr::new(10, 0, 0, 8), false).is_none());
        assert!(eligible(&interface, Ipv4Addr::new(10, 0, 0, 8), true).is_some());
    }
    #[test]
    fn bundled_oui_database_resolves_vendor() {
        assert_eq!(
            vendor_for_mac([0, 1, 0xa5, 0, 0, 1]).as_deref(),
            Some("Nextcomm, Inc")
        );
    }
    #[test]
    fn bounded_arp_delivery_stops_when_cancelled() {
        let (tx, _rx) = mpsc::channel(1);
        tx.try_send(ArpHost {
            ip: Ipv4Addr::LOCALHOST,
            mac: [0; 6],
        })
        .unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(!send_host(
            &tx,
            ArpHost {
                ip: Ipv4Addr::LOCALHOST,
                mac: [1; 6]
            },
            &cancel
        ));
    }
    #[tokio::test]
    async fn shared_limit_gates_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.acquire().await.unwrap();
        let worker_limit = Arc::clone(&semaphore);
        let mut task = tokio::spawn(async move {
            probe_ports_limited(
                "127.0.0.1".parse().unwrap(),
                &[port],
                Duration::from_secs(1),
                1,
                worker_limit,
                CancellationToken::new(),
            )
            .await
        });
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut task)
            .await
            .is_err());
        drop(permit);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap(),
            vec![port]
        );
    }
    #[tokio::test]
    async fn ports_detect_listener_and_cancel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip = "127.0.0.1".parse().unwrap();
        assert_eq!(
            probe_ports(
                ip,
                &[port, port],
                Duration::from_secs(1),
                2,
                CancellationToken::new()
            )
            .await,
            vec![port]
        );
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(probe_ports(ip, &[port], Duration::from_secs(1), 1, cancel)
            .await
            .is_empty());
    }
    #[test]
    fn rejects_reply_for_wrong_target() {
        let mac = MacAddr::new(0, 1, 2, 3, 4, 5);
        let mut bytes = [0u8; 42];
        {
            let mut eth = MutableEthernetPacket::new(&mut bytes).unwrap();
            eth.set_ethertype(EtherTypes::Arp);
            eth.set_source(mac);
        }
        {
            let mut arp = MutableArpPacket::new(&mut bytes[14..]).unwrap();
            arp.set_hardware_type(ArpHardwareTypes::Ethernet);
            arp.set_protocol_type(EtherTypes::Ipv4);
            arp.set_hw_addr_len(6);
            arp.set_proto_addr_len(4);
            arp.set_operation(ArpOperations::Reply);
            arp.set_sender_hw_addr(mac);
            arp.set_sender_proto_addr(Ipv4Addr::new(192, 168, 1, 2));
            arp.set_target_hw_addr(mac);
            arp.set_target_proto_addr(Ipv4Addr::new(192, 168, 1, 1));
        }
        let source = Ipv4Addr::new(192, 168, 1, 1);
        assert!(decode_reply(&bytes, source, mac, &HashSet::new()).is_none());
        assert!(decode_reply(
            &bytes,
            source,
            mac,
            &HashSet::from([Ipv4Addr::new(192, 168, 1, 2)])
        )
        .is_some());
    }
}

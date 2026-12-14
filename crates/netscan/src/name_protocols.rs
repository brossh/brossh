use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};
use tokio_util::sync::CancellationToken;

static NEXT_ID: AtomicU16 = AtomicU16::new(1);



pub async fn netbios_name(
    ip: Ipv4Addr,
    limit: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    netbios_name_at(SocketAddrV4::new(ip, 137), limit, cancel).await
}

async fn netbios_name_at(
    target: SocketAddrV4,
    limit: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    let operation = async {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
        socket.connect(target).await.ok()?;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let mut request = Vec::with_capacity(50);
        request.extend_from_slice(&id.to_be_bytes());
        request.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

        request.extend_from_slice(b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0\0\x21\0\x01");
        socket.send(&request).await.ok()?;
        let mut buffer = [0u8; 4096];
        loop {
            let n = socket.recv(&mut buffer).await.ok()?;
            if let Some(name) = parse_nbstat(&buffer[..n], id) {
                return Some(name);
            }
        }
    };
    tokio::select! { _ = cancel.cancelled() => None, result = timeout(limit, operation) => result.ok().flatten() }
}

fn word(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]))
}

fn skip_name(b: &[u8], mut p: usize) -> Option<usize> {
    let start = p;
    loop {
        let n = *b.get(p)?;
        p += 1;
        if n == 0 {
            return Some(p);
        }
        if n & 0xc0 == 0xc0 {
            b.get(p)?;
            return Some(p + 1);
        }
        if n & 0xc0 != 0 || n > 63 {
            return None;
        }
        p = p.checked_add(n as usize)?;
        if p > b.len() || p.checked_sub(start)? > 255 {
            return None;
        }
    }
}
fn parse_nbstat(b: &[u8], id: u16) -> Option<String> {
    if b.len() < 12 || word(b, 0)? != id {
        return None;
    }
    let flags = word(b, 2)?;
    if flags & 0x800f != 0x8000 || word(b, 6)? == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..word(b, 4)? {
        pos = skip_name(b, pos)?.checked_add(4)?;
        if pos > b.len() {
            return None;
        }
    }
    for _ in 0..word(b, 6)? {
        pos = skip_name(b, pos)?;
        let ty = word(b, pos)?;
        let class = word(b, pos + 2)?;
        let len = word(b, pos + 8)? as usize;
        let start = pos.checked_add(10)?;
        let end = start.checked_add(len)?;
        let data = b.get(start..end)?;
        if ty == 0x21 && class == 1 {
            let count = *data.first()? as usize;
            let names = data.get(1..1usize.checked_add(count.checked_mul(18)?)?)?;
            let mut fallback = None;
            for entry in names.as_chunks::<18>().0.iter() {
                let suffix = entry[15];
                let flags = u16::from_be_bytes([entry[16], entry[17]]);
                if flags & 0x8000 != 0 || (suffix != 0 && suffix != 0x20) {
                    continue;
                }
                let Ok(name) = std::str::from_utf8(&entry[..15]) else {
                    continue;
                };
                let name = name.trim_end_matches([' ', '\0']);
                if name.is_empty() || name.chars().any(char::is_control) {
                    continue;
                }
                if suffix == 0 {
                    return Some(name.to_owned());
                }
                fallback = Some(name.to_owned());
            }
            return fallback;
        }
        pos = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(id: u16) -> Vec<u8> {
        let mut b = vec![
            (id >> 8) as u8,
            id as u8,
            0x84,
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0x21,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            19,
            1,
        ];
        b.extend_from_slice(b"HOST           \0\0\0");
        b
    }
    #[test]
    fn parse_valid_and_malformed() {
        let b = response(42);
        assert_eq!(parse_nbstat(&b, 42).as_deref(), Some("HOST"));
        assert_eq!(parse_nbstat(&b, 43), None);
        for end in 0..b.len() {
            assert_eq!(parse_nbstat(&b[..end], 42), None);
        }
        let mut group = b;
        let n = group.len();
        group[n - 2] = 0x80;
        assert_eq!(parse_nbstat(&group, 42), None);
    }
    #[tokio::test]
    async fn real_udp_and_cancel() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = match server.local_addr().unwrap() {
            std::net::SocketAddr::V4(v) => v,
            _ => unreachable!(),
        };
        let task = tokio::spawn(async move {
            let mut b = [0u8; 128];
            let (_, p) = server.recv_from(&mut b).await.unwrap();
            let id = u16::from_be_bytes([b[0], b[1]]);
            server.send_to(&response(id), p).await.unwrap();
        });
        assert_eq!(
            netbios_name_at(target, Duration::from_secs(1), &CancellationToken::new())
                .await
                .as_deref(),
            Some("HOST")
        );
        task.await.unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert_eq!(
            netbios_name_at(target, Duration::from_secs(30), &cancel).await,
            None
        );
    }
}




pub async fn mdns_name(
    ip: Ipv4Addr,
    limit: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    mdns_name_at(
        ip,
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353),
        limit,
        cancel,
    )
    .await
}
async fn mdns_name_at(
    ip: Ipv4Addr,
    target: SocketAddrV4,
    limit: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    use simple_dns::{Name, Packet, Question, CLASS, TYPE};
    let operation = async {


        let route = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        route.connect(target).ok()?;
        let std::net::SocketAddr::V4(local) = route.local_addr().ok()? else { return None };
        let local = *local.ip();
        let netmask = if_addrs::get_if_addrs().ok()?.into_iter().find_map(|iface| match iface.addr {
            if_addrs::IfAddr::V4(addr) if addr.ip == local => Some(addr.netmask),
            _ => None,
        })?;
        let socket = UdpSocket::bind((local, 0)).await.ok()?;
        if target.ip().is_multicast() {
            socket2::SockRef::from(&socket).set_multicast_if_v4(&local).ok()?;
        }
        let oct = ip.octets();
        let query = format!("{}.{}.{}.{}.in-addr.arpa", oct[3], oct[2], oct[1], oct[0]);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let mut packet = Packet::new_query(id);
        packet.questions.push(Question::new(
            Name::new(&query).ok()?,
            TYPE::PTR.into(),
            CLASS::IN.into(),
            true,
        ));
        socket
            .send_to(&packet.build_bytes_vec().ok()?, target)
            .await
            .ok()?;
        let mut bytes = [0u8; 9000];
        loop {
            let (n, peer) = socket.recv_from(&mut bytes).await.ok()?;
            let std::net::SocketAddr::V4(peer) = peer else { continue };
            if !mdns_on_link(local, netmask, *peer.ip()) { continue; }
            if let Some(name) = parse_mdns(&bytes[..n], id, &query) {
                return Some(name);
            }
        }
    };
    tokio::select! { _ = cancel.cancelled() => None, result = timeout(limit, operation) => result.ok().flatten() }
}
fn mdns_on_link(local: Ipv4Addr, netmask: Ipv4Addr, peer: Ipv4Addr) -> bool {
    (u32::from(local) & u32::from(netmask)) == (u32::from(peer) & u32::from(netmask))
}
fn parse_mdns(bytes: &[u8], id: u16, query: &str) -> Option<String> {
    use simple_dns::{rdata::RData, Packet, PacketFlag, CLASS};
    let packet = Packet::parse(bytes).ok()?;
    if packet.id() != id || !packet.has_flags(PacketFlag::RESPONSE) {
        return None;
    }
    packet
        .answers
        .iter()
        .chain(&packet.additional_records)
        .find_map(|r| {
            if r.class != CLASS::IN
                || !r
                    .name
                    .to_string()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(query)
            {
                return None;
            }
            let RData::PTR(name) = &r.rdata else {
                return None;
            };
            let name = name.to_string().trim_end_matches('.').to_owned();
            if name.is_empty() || name.chars().any(char::is_control) {
                None
            } else {
                Some(name)
            }
        })
}

#[cfg(test)]
mod mdns_tests {
    use super::*;
    #[test]
    fn checks_responder_against_selected_interface_subnet() {
        let local = Ipv4Addr::new(192, 168, 50, 3);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        assert!(mdns_on_link(local, mask, Ipv4Addr::new(192, 168, 50, 200)));
        assert!(!mdns_on_link(local, mask, Ipv4Addr::new(192, 168, 51, 200)));
        assert!(!mdns_on_link(local, mask, Ipv4Addr::new(8, 8, 8, 8)));
    }
    use simple_dns::{rdata::RData, Name, Packet, ResourceRecord, CLASS};
    #[tokio::test]
    async fn reverse_ptr_udp_and_cancel() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = match server.local_addr().unwrap() {
            std::net::SocketAddr::V4(v) => v,
            _ => unreachable!(),
        };
        let task = tokio::spawn(async move {
            let mut b = [0u8; 512];
            let (n, source) = server.recv_from(&mut b).await.unwrap();
            let q = Packet::parse(&b[..n]).unwrap();
            assert_eq!(q.questions[0].qname.to_string(), "4.3.2.1.in-addr.arpa");
            let mut response = Packet::new_reply(q.id());
            response.answers.push(ResourceRecord::new(
                Name::new("4.3.2.1.in-addr.arpa").unwrap(),
                CLASS::IN,
                60,
                RData::PTR(Name::new("myhost.local").unwrap().into()),
            ));
            server
                .send_to(&response.build_bytes_vec().unwrap(), source)
                .await
                .unwrap();
        });
        let c = CancellationToken::new();
        assert_eq!(
            mdns_name_at(
                Ipv4Addr::new(1, 2, 3, 4),
                target,
                Duration::from_secs(1),
                &c
            )
            .await
            .as_deref(),
            Some("myhost.local")
        );
        task.await.unwrap();
        c.cancel();
        assert_eq!(
            mdns_name_at(
                Ipv4Addr::new(1, 2, 3, 4),
                target,
                Duration::from_secs(1),
                &c
            )
            .await,
            None
        );
    }
}

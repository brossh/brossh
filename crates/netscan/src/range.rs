use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr};

pub const MAX_TARGETS: usize = 65_536;

pub fn detect_local_ranges() -> Result<Vec<String>, String> {
    let interfaces = if_addrs::get_if_addrs().map_err(|error| error.to_string())?;
    let mut addresses = Vec::new();
    for interface in interfaces {
        if !interface.is_oper_up() || interface.is_loopback() || interface.is_link_local() {
            continue;
        }
        if let if_addrs::IfAddr::V4(address) = interface.addr {
            addresses.push((address.ip, address.netmask));
        }
    }
    detected_ranges(addresses)
}

fn detected_ranges(addresses: impl IntoIterator<Item = (Ipv4Addr, Ipv4Addr)>) -> Result<Vec<String>, String> {
    let mut networks: Vec<Ipv4Net> = Vec::new();
    for (ip, mask) in addresses {
        let network = Ipv4Net::with_netmask(ip, mask)
            .map_err(|_| format!("Invalid network mask {mask} for {ip}"))?
            .trunc();
        if network.prefix_len() < 16 {
            return Err(format!("Local network {network} exceeds the 65536-address limit; enter a smaller range manually"));
        }
        if networks.iter().any(|existing| existing.prefix_len() <= network.prefix_len() && existing.contains(&network.network())) {
            continue;
        }
        networks.retain(|existing| !(network.prefix_len() <= existing.prefix_len() && network.contains(&existing.network())));
        networks.push(network);
    }
    let ranges: Vec<String> = networks.iter().map(ToString::to_string).collect();
    if !ranges.is_empty() && parse_ranges(&ranges.join(", ")).is_err() {
        return Err("Detected networks exceed the 65536-address limit; enter smaller ranges manually".into());
    }
    Ok(ranges)
}

pub fn parse_ranges(spec: &str) -> Result<Vec<IpAddr>, String> {
    let mut result = Vec::new();
    for item in spec.split(',').map(str::trim) {
        if item.is_empty() {
            return Err("Empty address or range".into());
        }
        if item.contains('/') {
            let network: Ipv4Net = item
                .parse()
                .map_err(|_| format!("Invalid subnet: {item}"))?;
            if network.prefix_len() < 16 {
                return Err("A scan may contain at most 65536 addresses".into());
            }
            for ip in network.hosts() {
                result.push(IpAddr::V4(ip));
            }
        } else if let Some((start, end)) = item.split_once('-') {
            let start: Ipv4Addr = start
                .trim()
                .parse()
                .map_err(|_| format!("Invalid range: {item}"))?;
            let end = end.trim();
            let end: Ipv4Addr = if let Ok(last) = end.parse::<u8>() {
                let [a, b, c, _] = start.octets();
                Ipv4Addr::new(a, b, c, last)
            } else {
                end.parse().map_err(|_| format!("Invalid range: {item}"))?
            };
            let (a, b) = (
                u32::from(start).min(u32::from(end)),
                u32::from(start).max(u32::from(end)),
            );
            if u64::from(b) - u64::from(a) + 1 > MAX_TARGETS as u64 {
                return Err("A scan may contain at most 65536 addresses".into());
            }
            result.extend((a..=b).map(|value| IpAddr::V4(Ipv4Addr::from(value))));
        } else {
            result.push(
                item.parse::<Ipv4Addr>()
                    .map(IpAddr::V4)
                    .map_err(|_| format!("Invalid IPv4 address: {item}"))?,
            );
        }
        if result.len() > MAX_TARGETS {
            return Err("A scan may contain at most 65536 addresses".into());
        }
    }
    result.sort_unstable();
    result.dedup();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detect_uses_real_netmask_and_enforces_the_combined_limit() {
        let make = |ip: &str, mask: &str| (ip.parse().unwrap(), mask.parse().unwrap());
        assert_eq!(detected_ranges([make("192.168.3.50", "255.255.254.0")]).unwrap(), ["192.168.2.0/23"]);
        assert_eq!(detected_ranges([make("192.168.3.50", "255.255.255.0")]).unwrap(), ["192.168.3.0/24"]);
        assert_eq!(detected_ranges([make("192.168.3.150", "255.255.255.128")]).unwrap(), ["192.168.3.128/25"]);
        assert!(detected_ranges([make("10.0.0.1", "255.0.0.0")]).is_err());
        assert!(detected_ranges([make("10.0.0.1", "255.255.255.1")]).is_err());
        assert!(detected_ranges([make("10.0.0.1", "255.255.0.0"), make("10.1.0.1", "255.255.255.0")]).is_err());
        assert_eq!(detected_ranges([make("10.0.0.1", "255.255.0.0"), make("10.0.0.2", "255.255.255.0")]).unwrap(), ["10.0.0.0/16"]);
    }
    #[test]
    fn addresses_ranges_and_networks_are_bounded_and_deduplicated() {
        let result = parse_ranges("192.0.2.1-3, 192.0.2.2, 198.51.100.0/30").unwrap();
        assert_eq!(result.len(), 5);
        assert!(result.contains(&"198.51.100.1".parse().unwrap()));
        assert!(parse_ranges("0.0.0.0/0").is_err());
        assert!(parse_ranges("192.0.2.1,").is_err());
    }
}

//! The tunnel's settings: the headers of the gateway's answer to CONNECT.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use anyhow::Context;
use ipnet::Ipv4Net;
use vpn_core::{DnsSettings, TunnelSettings, valid_domain};
use vpn_tls::http::Header;

use crate::dtls::{SUITES, Suite};
use crate::{Ignored, udp};

/// Entries kept per list: far more than the daemon accepts (it refuses the
/// configuration then), and a bound on the duplicate checks.
const MAX_ITEMS: usize = 1024;
const MAX_DNS_SERVERS: usize = 4;
/// When the gateway gives none.
const DEFAULT_MTU: u16 = 1300;
/// What any IPv4 host must accept (RFC 791); less from a gateway is a mistake.
const MIN_MTU: u16 = 576;
/// A larger packet would take two TCP segments of the usual size.
const MAX_MTU: u16 = 1400;
/// Bounds on the gateway's timers: neither busy loops nor none at all.
const MIN_TIMER: u64 = 5;
const MIN_REKEY: u64 = 10;
const MAX_TIMER: u64 = 7 * 86_400;

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub address: Ipv4Addr,
    pub mtu: u16,
    /// Without networks to include (even unusable ones), everything goes
    /// through the tunnel.
    pub split: bool,
    pub routes: Vec<Ipv4Net>,
    pub excluded_routes: Vec<Ipv4Net>,
    pub dns: Vec<Ipv4Addr>,
    pub search_domains: Vec<String>,
    pub split_domains: Vec<String>,
    /// Every name goes to these DNS servers, even with split routes.
    pub all_dns: bool,
    pub timers: Timers,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Timers {
    /// Probe the gateway after this silence.
    pub dpd: Option<Duration>,
    pub keepalive: Option<Duration>,
    pub rekey: Option<(Duration, RekeyMethod)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RekeyMethod {
    /// New keys in the same TLS connection.
    Tls,
    /// A new TLS connection for the same session.
    NewTunnel,
}

/// The DTLS session the gateway offers for the packets.
pub struct DtlsOffer {
    pub port: u16,
    pub suite: Suite,
    pub session_id: [u8; 32],
    pub mtu: Option<u16>,
    pub timers: udp::Timers,
}

/// `None` when it offers none, or none we can use.
pub fn dtls(headers: &[Header]) -> Option<DtlsOffer> {
    let one = |name: &str| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str().trim());
    let chosen = one("X-DTLS12-CipherSuite").or(one("X-DTLS-CipherSuite"))?;
    let mut session_id = [0; 32];
    hex::decode_to_slice(one("X-DTLS-Session-ID")?, &mut session_id).ok()?;
    Some(DtlsOffer {
        port: one("X-DTLS-Port")?.parse().ok().filter(|p| *p != 0)?,
        suite: SUITES.into_iter().find(|s| s.name == chosen)?,
        session_id,
        mtu: one("X-DTLS-MTU").and_then(|v| v.parse().ok()),
        timers: udp::Timers {
            dpd: seconds(one("X-DTLS-DPD"), MIN_TIMER),
            keepalive: seconds(one("X-DTLS-Keepalive"), MIN_TIMER),
            rekey: seconds(one("X-DTLS-Rekey-Time"), MIN_REKEY),
        },
    })
}

pub fn parse(headers: &[Header]) -> anyhow::Result<Config> {
    let all =
        |name: &'static str| headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
    let one = |name| all(name).next();
    let address = all("X-CSTP-Address").find_map(|v| v.parse().ok()).context("the gateway assigned no IPv4 address")?;
    let mut dns = Vec::new();
    for server in all("X-CSTP-DNS").filter_map(|v| v.parse().ok()) {
        if dns.len() < MAX_DNS_SERVERS && !dns.contains(&server) {
            dns.push(server);
        }
    }
    let rekey = seconds(one("X-CSTP-Rekey-Time"), MIN_REKEY).and_then(|time| {
        let method = match one("X-CSTP-Rekey-Method")?.to_ascii_lowercase().as_str() {
            "none" => return None,
            "ssl" => RekeyMethod::Tls,
            _ => RekeyMethod::NewTunnel,
        };
        Some((time, method))
    });
    Ok(Config {
        address,
        mtu: one("X-CSTP-MTU").and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_MTU).clamp(MIN_MTU, MAX_MTU),
        split: one("X-CSTP-Split-Include").is_some(),
        routes: networks(all("X-CSTP-Split-Include")),
        excluded_routes: networks(all("X-CSTP-Split-Exclude")),
        dns,
        search_domains: domains(all("X-CSTP-Default-Domain")),
        split_domains: domains(all("X-CSTP-Split-DNS")),
        all_dns: one("X-CSTP-Tunnel-All-DNS").is_some_and(|v| v.eq_ignore_ascii_case("true")),
        timers: Timers {
            dpd: seconds(one("X-CSTP-DPD"), MIN_TIMER),
            keepalive: seconds(one("X-CSTP-Keepalive"), MIN_TIMER),
            rekey,
        },
    })
}

impl Config {
    /// What a DTLS packet can hold, when that is less.
    pub fn limit_mtu(&mut self, mtu: u16) {
        self.mtu = self.mtu.min(mtu).max(MIN_MTU);
    }

    /// Whether routes and DNS are those of `other`, in any order. Not the
    /// MTU, which the gateway works out again for each connection.
    pub fn same_network(&self, other: &Self) -> bool {
        fn same<T: PartialEq>(a: &[T], b: &[T]) -> bool {
            a.len() == b.len() && a.iter().all(|x| b.contains(x))
        }
        (self.split, self.all_dns) == (other.split, other.all_dns)
            && same(&self.routes, &other.routes)
            && same(&self.excluded_routes, &other.excluded_routes)
            && self.dns == other.dns
            && self.search_domains == other.search_domains
            && same(&self.split_domains, &other.split_domains)
    }

    pub fn settings(&self, gateway: IpAddr) -> TunnelSettings {
        let full_tunnel = !self.split || self.routes.iter().any(|r| r.prefix_len() == 0);
        let mut match_domains = Vec::new();
        if !full_tunnel {
            for domain in self.split_domains.iter().chain(&self.search_domains) {
                if !match_domains.contains(domain) {
                    match_domains.push(domain.clone());
                }
            }
        }
        TunnelSettings {
            domain_rules: Default::default(),
            address: self.address,
            mtu: self.mtu,
            routes: if full_tunnel { Vec::new() } else { self.routes.clone() },
            excluded_routes: self.excluded_routes.clone(),
            full_tunnel,
            dns: DnsSettings {
                servers: self.dns.iter().copied().map(Into::into).collect(),
                search_domains: self.search_domains.clone(),
                match_domains,
                all_names: self.all_dns,
            },
            gateway,
        }
    }
}

/// A timer in seconds; 0 turns it off.
fn seconds(value: Option<&str>, least: u64) -> Option<Duration> {
    let n = value?.trim().parse::<u64>().ok().filter(|n| *n > 0)?;
    Some(Duration::from_secs(n.clamp(least, MAX_TIMER)))
}

fn networks<'a>(values: impl Iterator<Item = &'a str>) -> Vec<Ipv4Net> {
    let (mut list, mut ignored) = (Vec::new(), Ignored::default());
    for value in values {
        match network(value) {
            Some(net) if list.contains(&net) => {}
            Some(net) if list.len() < MAX_ITEMS => list.push(net),
            None if value.contains(':') => {} // IPv6
            _ => ignored.add(value),
        }
    }
    ignored.log("network");
    list
}

/// `10.0.0.0/255.0.0.0`, or a prefix length.
fn network(value: &str) -> Option<Ipv4Net> {
    let (ip, mask) = value.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let net = match mask.parse::<u8>() {
        Ok(length) => Ipv4Net::new(ip, length).ok()?,
        Err(_) => Ipv4Net::with_netmask(ip, mask.parse().ok()?).ok()?,
    };
    Some(net.trunc())
}

fn domains<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    let (mut list, mut ignored) = (Vec::<String>::new(), Ignored::default());
    for domain in values.flat_map(|v| v.split([' ', ',', ';'])).filter(|d| !d.is_empty()) {
        if list.iter().any(|d| d == domain) {
            continue;
        }
        if valid_domain(domain) && list.len() < MAX_ITEMS {
            list.push(domain.to_owned());
        } else {
            ignored.add(domain);
        }
    }
    ignored.log("DNS domain");
    list
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng};

    use super::*;

    #[test]
    fn dtls_offers() {
        let id = "AB".repeat(32);
        let offer = |change: (&str, &str)| {
            let list = [
                ("X-DTLS-Session-ID", id.as_str()),
                ("X-DTLS-Port", "4443"),
                ("X-DTLS-DPD", "30"),
                ("X-DTLS-MTU", "1390"),
                ("X-DTLS12-CipherSuite", "ECDHE-RSA-AES256-GCM-SHA384"),
            ];
            let value =
                |(k, v): (&str, &str)| (k.to_owned(), if k == change.0 { change.1 } else { v }.to_owned().into());
            dtls(&list.map(value))
        };
        let found = offer(("", "")).unwrap();
        assert_eq!((found.port, found.session_id, found.mtu), (4443, [0xab; 32], Some(1390)));
        assert_eq!((found.suite, found.timers.dpd), (SUITES[0], Some(Duration::from_secs(30))));
        for bad in [
            ("X-DTLS-Session-ID", "AB"),
            ("X-DTLS-Port", "0"),
            ("X-DTLS-Port", "x"),
            ("X-DTLS12-CipherSuite", "AES256-SHA"),
        ] {
            assert!(offer(bad).is_none(), "{bad:?}");
        }
        assert!(dtls(&[]).is_none());
    }

    /// Odd values are refused or left out, never a panic, and the MTU stays
    /// within bounds.
    #[test]
    fn odd_headers_do_not_panic() {
        let names = [
            "MTU",
            "Base-MTU",
            "DNS",
            "Split-Include",
            "Split-Exclude",
            "Split-DNS",
            "Default-Domain",
            "DPD",
            "Keepalive",
            "Rekey-Time",
            "Rekey-Method",
            "Netmask",
            "Address",
            "Lease-Duration",
            "Session-Timeout",
        ];
        let values = [
            "",
            "0",
            "-1",
            "65535",
            "99999999999999999999",
            "10.0.0.0/255.0.255.0",
            "0.0.0.0/0",
            "0.0.0.0/0.0.0.0",
            "10.1.2.3/33",
            "10.1.2.3/",
            "/",
            "::/0",
            "a..b",
            "é",
            "ssl",
            "new-tunnel",
            "255.255.255.255",
            "\u{0}",
            "example.com",
        ];
        let mut rng = rand::rngs::StdRng::seed_from_u64(66);
        for _ in 0..20_000 {
            let mut headers = headers("X-CSTP-Address: 10.0.0.2");
            for _ in 0..rng.random_range(0..10) {
                let name = names[rng.random_range(0..names.len())];
                headers.push((format!("X-CSTP-{name}"), values[rng.random_range(0..values.len())].to_owned().into()));
            }
            if let Ok(config) = parse(&headers) {
                assert!((MIN_MTU..=MAX_MTU).contains(&config.mtu), "{headers:?}: {}", config.mtu);
            }
        }
    }

    fn headers(lines: &str) -> Vec<Header> {
        let pairs = lines.lines().filter_map(|l| l.split_once(": "));
        pairs.map(|(k, v)| (k.trim().into(), v.trim().to_owned().into())).collect()
    }

    #[test]
    fn split_tunnel() {
        let config = parse(&headers(
            "X-CSTP-Address: 10.9.6.50
            X-CSTP-Netmask: 255.255.255.0
            X-CSTP-DNS: 10.9.6.53
            X-CSTP-DNS: 10.9.6.54
            X-CSTP-DNS: 2001:db8::53
            X-CSTP-Default-Domain: omnitun.test
            X-CSTP-Split-DNS: omnitun.test
            X-CSTP-Split-DNS: corp.example,bad_name!
            X-CSTP-Split-Include: 10.99.0.0/255.255.0.0
            X-CSTP-Split-Include: 10.98.7.0/24
            X-CSTP-Split-Include: 2001:db8::/32
            X-CSTP-Split-Include: 10.0.0.0/255.0.255.0
            X-CSTP-Split-Exclude: 10.99.200.0/255.255.255.0
            X-CSTP-Keepalive: 30
            X-CSTP-DPD: 1
            X-CSTP-Rekey-Time: 86400
            X-CSTP-Rekey-Method: new-tunnel
            X-CSTP-MTU: 1234",
        ))
        .unwrap();
        assert_eq!(config.timers.dpd, Some(Duration::from_secs(5)), "bounded");
        assert_eq!(config.timers.keepalive, Some(Duration::from_secs(30)));
        assert_eq!(config.timers.rekey, Some((Duration::from_secs(86400), RekeyMethod::NewTunnel)));
        let s = config.settings("192.0.2.1".parse().unwrap());
        assert_eq!((s.address, s.mtu, s.full_tunnel), (Ipv4Addr::new(10, 9, 6, 50), 1234, false));
        assert_eq!(s.routes, ["10.99.0.0/16".parse().unwrap(), "10.98.7.0/24".parse().unwrap()]);
        assert_eq!(s.excluded_routes, ["10.99.200.0/24".parse().unwrap()]);
        assert_eq!(s.dns.servers.len(), 2);
        assert_eq!(s.dns.search_domains, ["omnitun.test"]);
        assert_eq!(s.dns.match_domains, ["omnitun.test", "corp.example"]);
    }

    #[test]
    fn full_tunnel() {
        let config = parse(&headers("x-cstp-address: 10.9.1.50\nX-CSTP-Default-Domain: a.example b.example")).unwrap();
        assert_eq!((config.mtu, config.timers), (DEFAULT_MTU, Timers::default()));
        let s = config.settings("192.0.2.1".parse().unwrap());
        assert!(s.full_tunnel && s.routes.is_empty() && s.dns.match_domains.is_empty());
        assert_eq!(s.dns.search_domains, ["a.example", "b.example"]);
        let all = parse(&headers("X-CSTP-Address: 10.9.1.50\nX-CSTP-Split-Include: 0.0.0.0/0.0.0.0")).unwrap();
        assert!(all.settings("192.0.2.1".parse().unwrap()).full_tunnel);
        let v6 = parse(&headers("X-CSTP-Address: 10.9.1.50\nX-CSTP-Split-Include: 2001:db8::/32")).unwrap();
        assert!(!v6.settings("192.0.2.1".parse().unwrap()).full_tunnel, "split, though for IPv6 only");
    }

    #[test]
    fn all_dns_is_noted() {
        let all = |line: &str| {
            let config = parse(&headers(&format!("X-CSTP-Address: 10.0.0.1\n{line}"))).unwrap();
            config.settings("192.0.2.1".parse().unwrap()).dns.all_names
        };
        assert!(all("X-CSTP-Tunnel-All-DNS: true"));
        assert!(!all("X-CSTP-Tunnel-All-DNS: false") && !all("X-CSTP-MTU: 1400"));
    }

    #[test]
    fn network_changes() {
        let config = |lines: &str| parse(&headers(&format!("X-CSTP-Address: 10.0.0.1\n{lines}"))).unwrap();
        let a = config("X-CSTP-Split-Include: 10.1.0.0/16\nX-CSTP-Split-Include: 10.2.0.0/16\nX-CSTP-DNS: 10.1.0.1");
        let moved = "X-CSTP-Split-Include: 10.2.0.0/16\nX-CSTP-Split-Include: 10.1.0.0/16\nX-CSTP-DNS: 10.1.0.1";
        assert!(a.same_network(&config(&format!("{moved}\nX-CSTP-MTU: 1200\nX-CSTP-DPD: 9"))));
        for other in [
            "X-CSTP-DNS: 10.1.0.1",
            "X-CSTP-Split-Include: 10.1.0.0/16\nX-CSTP-DNS: 10.1.0.1",
            &moved.replace("10.1.0.1", "10.1.0.2"),
            &format!("{moved}\nX-CSTP-Split-Exclude: 10.1.9.0/24"),
            &format!("{moved}\nX-CSTP-Split-DNS: corp.example"),
            &format!("{moved}\nX-CSTP-Default-Domain: corp.example"),
            &format!("{moved}\nX-CSTP-Tunnel-All-DNS: true"),
        ] {
            assert!(!a.same_network(&config(other)), "{other}");
        }
    }

    #[test]
    fn rekey_methods() {
        let rekey = |lines: &str| parse(&headers(&format!("X-CSTP-Address: 10.0.0.1\n{lines}"))).unwrap().timers.rekey;
        let ten = Duration::from_secs(10);
        assert_eq!(rekey("X-CSTP-Rekey-Time: 1\nX-CSTP-Rekey-Method: ssl"), Some((ten, RekeyMethod::Tls)));
        assert_eq!(rekey("X-CSTP-Rekey-Time: 0\nX-CSTP-Rekey-Method: ssl"), None);
        assert_eq!(rekey("X-CSTP-Rekey-Time: 30\nX-CSTP-Rekey-Method: none"), None);
        assert_eq!(rekey("X-CSTP-Rekey-Time: 30"), None);
    }

    #[test]
    fn an_ipv4_address_is_needed() {
        assert!(parse(&headers("X-CSTP-Address: 2001:db8::5\nX-CSTP-MTU: 1400")).is_err());
        assert!(parse(&[]).is_err());
    }
}

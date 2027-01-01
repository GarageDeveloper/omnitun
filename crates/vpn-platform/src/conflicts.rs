//! Bookkeeping that lets several tunnels coexist: each session declares
//! the routes and DNS domains it will install, and a new session is refused
//! when it would silently hijack another one's traffic.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use vpn_core::User;

#[derive(Debug, Clone)]
pub struct Claims {
    /// The session's name, for messages (sessions are keyed by id).
    pub name: String,
    /// The user who started it. A session's flags never let it take
    /// traffic from another user's session, unless an administrator
    /// started it.
    pub owner: User,
    pub routes: Vec<Ipv4Net>,
    /// Networks forced onto the physical uplink.
    pub excluded_routes: Vec<Ipv4Net>,
    pub full_tunnel: bool,
    pub dns_domains: Vec<String>,
    /// Domains whose names are routed as they resolve: the system sends
    /// them to this session's DNS proxy, whatever other session has them.
    pub routed_domains: Vec<String>,
    /// Accept routes that overlap another session's (the more specific
    /// route wins; for identical routes the first session keeps them).
    pub allow_overlap: bool,
    /// The gateway, reached through the physical uplink by a host route.
    pub gateway: Option<Ipv4Addr>,
    /// Sessions this one is chained through: overlapping their routes, and
    /// having its gateway inside them, is expected.
    pub related: Vec<String>,
    /// Addresses routed by domain (see [`crate::dynamic`]): through the
    /// tunnel, or for a full tunnel through the uplink.
    pub dynamic: BTreeSet<Ipv4Addr>,
}

impl Claims {
    /// What the session sends into its tunnel: everything for a full tunnel.
    fn tunneled(&self) -> Vec<Ipv4Net> {
        if self.full_tunnel { vec![Ipv4Net::default()] } else { self.routes.clone() }
    }

    /// The domain of this session whose names `routed`, a domain another
    /// session routes by name, would take.
    fn taken_by(&self, routed: &str) -> Option<String> {
        let routed = normalize(routed);
        let mut ours = self.dns_domains.iter().chain(&self.routed_domains).map(|d| normalize(d));
        ours.find(|d| *d == routed || is_subdomain(&routed, d))
    }
}

/// A blocking clash with another session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub with: String,
    pub message: String,
}

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Conflict {}

#[derive(Debug, Default)]
pub struct Registry {
    active: BTreeMap<String, Claims>,
}

impl Registry {
    /// Validates `claims` against the active sessions. Returns warnings for
    /// tolerable overlaps, or an error describing the blocking conflict.
    pub fn check(&self, name: &str, claims: &Claims) -> Result<Vec<String>, Conflict> {
        let mut warnings = Vec::new();
        for (key, theirs) in self.active.iter().filter(|(n, _)| n.as_str() != name) {
            let conflict = |message: String| Conflict { with: key.clone(), message };
            // The routing table and the resolver are shared by all users:
            // overlap and chaining are accepted only between sessions of one
            // user (or an administrator's).
            let trusted = claims.owner.may_act_for(&theirs.owner.id);
            let chained = trusted && (claims.related.contains(key) || theirs.related.iter().any(|r| r == name));
            let allow_overlap = trusted && claims.allow_overlap;
            let other = if theirs.name.is_empty() { key } else { &theirs.name };
            if claims.full_tunnel && theirs.full_tunnel {
                return Err(conflict(format!(
                    "{other} is already a full tunnel; only one session can carry the default route"
                )));
            }
            // A route as specific as, or more specific than, one of another
            // session (a full tunnel claims everything) would pull that
            // session's traffic into this tunnel. A wider route takes
            // nothing from it: the more specific one wins.
            let (our_routes, their_routes) = (claims.tunneled(), theirs.tunneled());
            for ours in &our_routes {
                for route in &their_routes {
                    if route.contains(ours) {
                        if !allow_overlap && !chained {
                            return Err(conflict(if trusted {
                                format!("route {ours} overlaps {route} of {other} (set allow_route_overlap to accept)")
                            } else {
                                format!("route {ours} overlaps {route} of another user's VPN")
                            }));
                        }
                        warnings.push(if ours == route {
                            format!("route {ours} is shared with {other}; {other} keeps it")
                        } else {
                            format!("route {ours} takes {other}'s traffic for {ours} out of {route}")
                        });
                    } else if ours.contains(route) {
                        warnings.push(format!("route {ours} overlaps {route} of {other}; {other} keeps {route}"));
                    }
                }
            }
            // An exclusion overlapping another session's routes would send
            // that traffic out in clear on the physical interface.
            let leaks = |excluded: &[Ipv4Net], routes: &[Ipv4Net]| {
                excluded.iter().find_map(|x| routes.iter().find(|r| x.contains(*r) || r.contains(x)).map(|r| (*x, *r)))
            };
            if let Some((x, r)) = leaks(&claims.excluded_routes, &their_routes) {
                return Err(conflict(format!("excluded route {x} would bypass {other}'s tunnel for {r}")));
            }
            if let Some((x, r)) = leaks(&theirs.excluded_routes, &our_routes) {
                return Err(conflict(format!("{other} excludes {x}, which would bypass this tunnel for {r}")));
            }
            // So would the host route to this session's gateway, unless the
            // other session is a full tunnel (every gateway lies inside it).
            if let Some(gateway) = claims.gateway
                && let Some(route) = theirs.routes.iter().find(|r| r.contains(&gateway))
                && !theirs.full_tunnel
                && !chained
            {
                return Err(conflict(format!("the gateway {gateway} is inside {route}, routed through {other}")));
            }
            // Their routes by domain are host routes: more specific than ours.
            for address in &theirs.dynamic {
                let Some(route) = our_routes.iter().find(|r| r.contains(address)) else { continue };
                if theirs.full_tunnel {
                    return Err(conflict(format!(
                        "{other} keeps {address} outside its tunnel (a domain it excludes), inside {route} of this one"
                    )));
                }
                warnings.push(format!("{other} routes {address} (a domain) through its tunnel; {other} keeps it"));
            }
            // Nor may one user's rules take names of another user's VPN.
            let taken = claims.routed_domains.iter().find_map(|d| Some((d, theirs.taken_by(d)?)));
            let takes = theirs.routed_domains.iter().find_map(|d| Some((d, claims.taken_by(d)?)));
            let ours = taken.is_some();
            if let Some((routed, domain)) = taken.or(takes) {
                if !trusted {
                    return Err(conflict(format!("the rule for {routed} takes names of {domain}, another user's VPN")));
                }
                warnings.push(match ours {
                    true => format!("the rule for the domain {routed} takes names of {domain} from {other}"),
                    false => format!("{other}'s rule for the domain {routed} takes names of {domain}"),
                });
            }
            for ours in &claims.dns_domains {
                for domain in &theirs.dns_domains {
                    let (a, b) = (normalize(ours), normalize(domain));
                    if a == b {
                        return Err(conflict(format!("DNS domain {a} is already resolved through {other}")));
                    }
                    if (is_subdomain(&a, &b) || is_subdomain(&b, &a)) && !trusted {
                        return Err(conflict(format!("DNS domain {a} overlaps {b} of another user's VPN")));
                    }
                    if is_subdomain(&a, &b) || is_subdomain(&b, &a) {
                        warnings.push(format!("DNS domain {a} overlaps {b} of {other}; the more specific one wins"));
                    }
                }
            }
        }
        Ok(warnings)
    }

    /// The other session, and its domain, whose names `routed` would take
    /// if session `name` routed it.
    pub fn domain_owner(&self, name: &str, routed: &str) -> Option<(String, String)> {
        self.active.iter().filter(|(key, _)| key.as_str() != name).find_map(|(key, theirs)| {
            let domain = theirs.taken_by(routed)?;
            Some((if theirs.name.is_empty() { key.clone() } else { theirs.name.clone() }, domain))
        })
    }

    /// Records `address`, routed by domain for session `name`, unless it
    /// would take another session's traffic, its gateway's included, or
    /// send that traffic out in clear (a full tunnel's excluded domains).
    pub fn claim_dynamic(&mut self, name: &str, address: Ipv4Addr) -> Result<(), Conflict> {
        let Some(ours) = self.active.get(name) else {
            return Err(Conflict { with: String::new(), message: format!("{name} is not connected") });
        };
        if let Some(conflict) = self.dynamic_conflict(name, ours, address, true) {
            return Err(conflict);
        }
        self.active.get_mut(name).expect("checked above").dynamic.insert(address);
        Ok(())
    }

    /// The addresses routed by domain for `name` that a session connected
    /// since routes itself: its network, or its gateway, wins. A full
    /// tunnel connected since takes none of them.
    pub fn lost_dynamic(&self, name: &str) -> Vec<(Ipv4Addr, Conflict)> {
        let Some(ours) = self.active.get(name) else { return Vec::new() };
        ours.dynamic
            .iter()
            .filter_map(|&address| self.dynamic_conflict(name, ours, address, false).map(|c| (address, c)))
            .collect()
    }

    /// Why `ours` may not route `address` by domain; `full`: whether full
    /// tunnels count.
    fn dynamic_conflict(&self, name: &str, ours: &Claims, address: Ipv4Addr, full: bool) -> Option<Conflict> {
        for (key, theirs) in self.active.iter().filter(|(n, _)| n.as_str() != name) {
            let conflict = |message: String| Some(Conflict { with: key.clone(), message });
            let trusted = ours.owner.may_act_for(&theirs.owner.id);
            // Only a VPN this one goes through: an address inside the
            // network of a VPN chained through this one is that VPN's, and
            // a host route here would take its traffic.
            let through = trusted && ours.related.contains(key);
            let other = if theirs.name.is_empty() { key } else { &theirs.name };
            if theirs.dynamic.contains(&address) {
                return conflict(format!("{address} is already routed by domain for {other}"));
            }
            if theirs.gateway == Some(address) {
                return conflict(format!("{address} is the gateway of {other}"));
            }
            if theirs.full_tunnel && !full {
                continue;
            }
            if let Some(route) = theirs.tunneled().into_iter().find(|r| r.contains(&address)) {
                if ours.full_tunnel {
                    return conflict(format!("{address} is inside {route}, routed through {other}"));
                }
                if !(trusted && (ours.allow_overlap || through)) {
                    return conflict(format!("{address} is inside {route} of {other}"));
                }
            }
        }
        None
    }

    /// Whether session `name` has `net` itself among its routes.
    pub fn has_route(&self, name: &str, net: Ipv4Net) -> bool {
        self.active.get(name).is_some_and(|claims| claims.routes.contains(&net))
    }

    /// Forgets an address no longer routed by domain.
    pub fn release_dynamic(&mut self, name: &str, address: Ipv4Addr) {
        if let Some(claims) = self.active.get_mut(name) {
            claims.dynamic.remove(&address);
        }
    }

    pub fn insert(&mut self, name: &str, claims: Claims) {
        self.active.insert(name.to_owned(), claims);
    }

    pub fn remove(&mut self, name: &str) {
        self.active.remove(name);
    }
}

fn normalize(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len() && child.ends_with(parent) && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(routes: &[&str], full: bool, domains: &[&str]) -> Claims {
        Claims {
            name: String::new(),
            owner: User::uid(501),
            routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
            excluded_routes: Vec::new(),
            full_tunnel: full,
            routed_domains: Vec::new(),
            dns_domains: domains.iter().map(|d| d.to_string()).collect(),
            allow_overlap: false,
            related: Vec::new(),
            gateway: None,
            dynamic: BTreeSet::new(),
        }
    }

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    /// An included domain resolving inside another tunnel would take that
    /// tunnel's traffic; an excluded one would send it out in clear.
    #[test]
    fn routes_by_domain_take_nothing_from_others() {
        let mut reg = Registry::default();
        let mut corp = claims(&["10.0.0.0/8"], false, &[]);
        corp.gateway = Some(ip("198.51.100.1"));
        reg.insert("corp", corp);
        reg.insert("saas", claims(&["192.168.50.0/24"], false, &[]));
        assert!(reg.claim_dynamic("saas", ip("203.0.113.7")).is_ok());
        assert!(reg.claim_dynamic("saas", ip("10.1.2.3")).is_err(), "inside corp");
        assert!(reg.claim_dynamic("saas", ip("198.51.100.1")).is_err(), "corp's gateway");
        reg.insert("other", claims(&["172.16.0.0/12"], false, &[]));
        assert!(reg.claim_dynamic("other", ip("203.0.113.7")).is_err(), "already saas's");
        reg.release_dynamic("saas", ip("203.0.113.7"));
        assert!(reg.claim_dynamic("other", ip("203.0.113.7")).is_ok(), "released");
        assert!(reg.claim_dynamic("gone", ip("203.0.113.8")).is_err(), "not connected");

        // The same user may overlap on request, as with routes.
        let mut overlap = claims(&["192.168.60.0/24"], false, &[]);
        overlap.allow_overlap = true;
        reg.insert("overlap", overlap);
        assert!(reg.claim_dynamic("overlap", ip("10.9.9.9")).is_ok());
        let mut stranger = claims(&["192.168.61.0/24"], false, &[]);
        (stranger.owner, stranger.allow_overlap) = (User::uid(502), true);
        reg.insert("stranger", stranger);
        assert!(reg.claim_dynamic("stranger", ip("10.9.9.10")).is_err(), "not another user's");

        // A full tunnel excludes only what no other tunnel routes, on request or not.
        let mut reg = Registry::default();
        reg.insert("corp", claims(&["10.0.0.0/8"], false, &[]));
        let mut full = claims(&[], true, &[]);
        full.allow_overlap = true;
        reg.insert("full", full);
        assert!(reg.claim_dynamic("full", ip("10.1.2.3")).is_err());
        assert!(reg.claim_dynamic("full", ip("203.0.113.7")).is_ok());
    }

    /// A VPN chained through another: the first one's routes by domain
    /// never take the second one's networks, whichever connected first.
    #[test]
    fn routes_by_domain_leave_a_chained_vpn_its_networks() {
        let mut reg = Registry::default();
        reg.insert("hub", claims(&["198.51.100.20/32"], false, &[]));
        let mut inner = claims(&["10.77.0.0/16"], false, &[]);
        inner.related = vec!["hub".into()];
        reg.insert("inner", inner);
        let err = reg.claim_dynamic("hub", ip("10.77.1.30")).unwrap_err();
        assert!(err.message.contains("inside 10.77.0.0/16"), "{err}");
        assert!(reg.claim_dynamic("hub", ip("203.0.113.7")).is_ok());
        assert!(reg.claim_dynamic("inner", ip("198.51.100.20")).is_ok(), "inside the VPN it goes through");

        // Routed before the chained VPN connected: lost to it.
        let mut reg = Registry::default();
        reg.insert("hub", claims(&["198.51.100.20/32"], false, &[]));
        reg.claim_dynamic("hub", ip("10.77.1.30")).unwrap();
        reg.claim_dynamic("hub", ip("203.0.113.7")).unwrap();
        assert!(reg.lost_dynamic("hub").is_empty());
        let mut inner = claims(&["10.77.0.0/16"], false, &[]);
        inner.related = vec!["hub".into()];
        reg.insert("inner", inner);
        let lost: Vec<_> = reg.lost_dynamic("hub").into_iter().map(|(address, _)| address).collect();
        assert_eq!(lost, vec![ip("10.77.1.30")]);
        assert!(reg.lost_dynamic("inner").is_empty());
    }

    /// A VPN chained through another whose routes hold its gateway: that
    /// host route is the other one's.
    #[test]
    fn the_route_to_a_chained_gateway_may_be_the_other_vpns() {
        let mut reg = Registry::default();
        reg.insert("hub", claims(&["198.51.100.20/32", "10.0.0.0/8"], false, &[]));
        assert!(reg.has_route("hub", "198.51.100.20/32".parse().unwrap()));
        assert!(!reg.has_route("hub", "10.1.2.3/32".parse().unwrap()), "covered is not the same route");
        assert!(!reg.has_route("gone", "198.51.100.20/32".parse().unwrap()));
    }

    /// A full tunnel connected since takes no route by domain away: the
    /// split tunnel's own routes stay more specific too.
    #[test]
    fn a_later_full_tunnel_takes_no_route_by_domain() {
        let mut reg = Registry::default();
        reg.insert("split", claims(&["192.168.50.0/24"], false, &[]));
        reg.claim_dynamic("split", ip("203.0.113.7")).unwrap();
        reg.insert("full", claims(&[], true, &[]));
        assert!(reg.lost_dynamic("split").is_empty());
        let mut corp = claims(&["10.0.0.0/8"], false, &[]);
        corp.gateway = Some(ip("203.0.113.7"));
        reg.insert("corp", corp);
        assert_eq!(reg.lost_dynamic("split").len(), 1, "its gateway");
    }

    /// A session connecting after: an exclusion of a full tunnel inside its
    /// routes would leak them; a route by domain of a split tunnel is kept.
    #[test]
    fn later_sessions_see_routes_by_domain() {
        let mut reg = Registry::default();
        reg.insert("full", claims(&[], true, &[]));
        reg.claim_dynamic("full", ip("203.0.113.7")).unwrap();
        assert!(reg.check("b", &claims(&["192.168.50.0/24"], false, &[])).is_err(), "inside the full tunnel anyway");
        let mut b = claims(&["203.0.113.0/24"], false, &[]);
        b.allow_overlap = true;
        let err = reg.check("b", &b).unwrap_err();
        assert!(err.message.contains("outside its tunnel"), "{err}");

        let mut reg = Registry::default();
        reg.insert("split", claims(&["192.168.50.0/24"], false, &[]));
        reg.claim_dynamic("split", ip("203.0.113.7")).unwrap();
        let warnings = reg.check("b", &claims(&["203.0.113.0/24"], false, &[])).unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[test]
    fn disjoint_sessions_coexist() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.0.0.0/8"], false, &["corp.example"]));
        let warnings = reg.check("b", &claims(&["192.168.50.0/24"], false, &["lab.example"])).unwrap();
        assert!(warnings.is_empty());
    }

    /// A VPN chained through a full tunnel: its routes, and its gateway,
    /// are inside the other one, as expected.
    #[test]
    fn chained_sessions_may_overlap() {
        let mut r = Registry::default();
        r.insert("acme-eu", claims(&[], true, &[]));
        let mut common = claims(&["10.20.0.0/16"], false, &[]);
        common.gateway = Some("198.51.100.1".parse().unwrap());
        assert!(r.check("common", &common).is_err(), "not chained: refused");
        common.related = vec!["acme-us".into(), "acme-eu".into()];
        assert_eq!(r.check("common", &common).unwrap().len(), 1, "a warning");
        let mut split = Registry::default();
        split.insert("eu", claims(&["198.51.100.0/24"], false, &[]));
        common.related = vec!["eu".into()];
        assert!(split.check("common", &common).is_ok(), "the gateway inside the chained VPN");
    }

    /// Another user's flags never let them take this user's traffic.
    #[test]
    fn other_users_may_not_overlap() {
        let mut r = Registry::default();
        r.insert("a", claims(&["10.0.0.0/8"], false, &["corp.example"]));
        let mut b = claims(&["10.1.0.0/16"], false, &[]);
        b.owner = User::uid(502);
        b.allow_overlap = true;
        b.related = vec!["a".into()];
        assert!(r.check("b", &b).is_err(), "overlap and chain refused");
        let mut dns = claims(&[], false, &["intranet.corp.example"]);
        dns.owner = User::uid(502);
        assert!(r.check("d", &dns).is_err(), "a subdomain refused");
        b.owner = User::uid(0);
        assert!(r.check("b", &b).is_ok(), "root may");
        let mut own = claims(&["10.1.0.0/16"], false, &["intranet.corp.example"]);
        own.allow_overlap = true;
        assert!(r.check("o", &own).is_ok(), "the same user may");
    }

    #[test]
    fn second_full_tunnel_is_refused() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&[], true, &[]));
        assert!(reg.check("b", &claims(&[], true, &[])).is_err());
    }

    /// A full tunnel claims everything: more specific routes or exclusions
    /// of another session would take its traffic away.
    #[test]
    fn a_full_tunnel_is_protected() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&[], true, &[]));
        let mut b = claims(&["0.0.0.0/2", "64.0.0.0/2"], false, &[]);
        assert!(reg.check("b", &b).is_err(), "routes stealing the full tunnel's traffic");
        b.allow_overlap = true;
        assert_eq!(reg.check("b", &b).unwrap().len(), 2, "accepted only on request");
        let mut c = claims(&["192.168.50.0/24"], false, &[]);
        c.allow_overlap = true;
        c.excluded_routes = vec!["0.0.0.0/2".parse().unwrap()];
        assert!(reg.check("c", &c).is_err(), "exclusions leaking the full tunnel's traffic");
    }

    /// A split tunnel next to an existing one loses nothing to a later full
    /// tunnel: its routes are more specific.
    #[test]
    fn a_wider_route_takes_nothing() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.1.0.0/16"], false, &[]));
        assert_eq!(reg.check("b", &claims(&[], true, &[])).unwrap().len(), 1);
        assert_eq!(reg.check("b", &claims(&["10.0.0.0/8"], false, &[])).unwrap().len(), 1);
    }

    /// The host route to a gateway inside another session's routes would
    /// send that session's traffic for this address out in clear.
    #[test]
    fn a_gateway_cannot_sit_in_another_tunnel() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.0.0.0/8"], false, &[]));
        let mut b = claims(&["192.168.50.0/24"], false, &[]);
        b.gateway = Some("10.1.2.3".parse().unwrap());
        assert!(reg.check("b", &b).is_err());
        b.gateway = Some("203.0.113.9".parse().unwrap());
        assert!(reg.check("b", &b).is_ok());
        let mut reg = Registry::default();
        reg.insert("a", claims(&[], true, &[]));
        let mut c = claims(&[], false, &[]);
        c.allow_overlap = true;
        c.gateway = Some("10.1.2.3".parse().unwrap());
        assert!(reg.check("c", &c).is_ok(), "every gateway is inside a full tunnel");
    }

    #[test]
    fn identical_route_needs_opt_in() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.0.0.0/8"], false, &[]));
        let mut b = claims(&["10.0.0.0/8"], false, &[]);
        assert!(reg.check("b", &b).is_err());
        b.allow_overlap = true;
        assert_eq!(reg.check("b", &b).unwrap().len(), 1);
    }

    #[test]
    fn nested_route_needs_opt_in() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.0.0.0/8"], false, &[]));
        let mut b = claims(&["10.20.0.0/16"], false, &[]);
        assert!(reg.check("b", &b).is_err());
        b.allow_overlap = true;
        assert_eq!(reg.check("b", &b).unwrap().len(), 1);
    }

    #[test]
    fn exclusions_cannot_bypass_another_tunnel() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.0.0.0/8"], false, &[]));
        let mut b = claims(&["192.168.0.0/16"], false, &[]);
        b.excluded_routes = vec!["10.0.0.0/9".parse().unwrap()];
        assert!(reg.check("b", &b).is_err());

        let mut reg = Registry::default();
        reg.insert("b", b);
        assert!(reg.check("a", &claims(&["10.1.0.0/16"], false, &[])).is_err());
    }

    #[test]
    fn dns_domains() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&[], false, &["Corp.Example."]));
        assert!(reg.check("b", &claims(&[], false, &["corp.example"])).is_err());
        assert_eq!(reg.check("b", &claims(&[], false, &["eu.corp.example"])).unwrap().len(), 1);
        assert!(reg.check("b", &claims(&[], false, &["notcorp.example"])).unwrap().is_empty());
    }

    #[test]
    fn reconnecting_session_does_not_conflict_with_itself() {
        let mut reg = Registry::default();
        reg.insert("a", claims(&["10.0.0.0/8"], true, &["corp.example"]));
        assert!(reg.check("a", &claims(&["10.0.0.0/8"], true, &["corp.example"])).is_ok());
    }

    /// A rule by domain does not silently take another VPN's names.
    #[test]
    fn rules_by_domain_and_other_sessions_names() {
        let mut reg = Registry::default();
        reg.insert("b", claims(&["10.0.0.0/8"], false, &["corp.example"]));
        for (rule, taken) in [
            ("corp.example", true),
            ("HR.corp.example.", true),
            ("example", false),
            ("notcorp.example", false),
            ("zoom.us", false),
        ] {
            assert_eq!(reg.domain_owner("a", rule).is_some(), taken, "{rule}");
            assert!(reg.domain_owner("b", rule).is_none(), "its own");
            let mut a = claims(&[], true, &[]);
            a.routed_domains = vec![rule.into()];
            let warned = |w: Vec<String>| w.iter().any(|w| w.contains("rule for the domain"));
            assert_eq!(warned(reg.check("a", &a).unwrap()), taken, "{rule}");
            // The other way round: connected first.
            let mut other = Registry::default();
            other.insert("a", a.clone());
            let mut b = claims(&["10.0.0.0/8"], false, &["corp.example"]);
            b.allow_overlap = true;
            assert_eq!(warned(other.check("b", &b).unwrap()), taken, "{rule}, first");
            a.owner = User::uid(502);
            assert_eq!(reg.check("a", &a).is_err(), taken, "{rule}, another user's");
        }
    }
}

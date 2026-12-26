//! Decides when tunnels with auto-connect are started, so they return after a network change but not after a manual disconnect

use std::collections::BTreeSet;
use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, Instant};

const FIRST_RETRY_SECS: u64 = 10;
const MAX_RETRY_SECS: u64 = 300;

/// What the tunnel menu saw during one poll
pub struct Observation<'a> {
    /// Profiles that have auto-connect switched on
    pub wanted: &'a BTreeSet<String>,
    pub active: &'a BTreeSet<String>,
    pub launching: &'a BTreeSet<String>,
    /// Profiles the helper stopped on its own since the last poll
    pub dropped: &'a BTreeSet<String>,
    /// Address the host uses for internet traffic, `None` while offline
    pub address: Option<IpAddr>,
}

/// Auto-connect state kept between polls
#[derive(Debug, Default)]
pub struct AutoConnect {
    active: BTreeSet<String>,
    dropped: BTreeSet<String>,
    paused: BTreeSet<String>,
    address: Option<IpAddr>,
    tries: u32,
    next_try: Option<Instant>,
}

impl AutoConnect {
    /// Forgets the running tunnels while the helper is away, because their end was not the user's choice
    pub fn helper_unavailable(&mut self) {
        self.active.clear();
    }

    /// Returns the profiles to start now
    pub fn due(&mut self, now: Instant, seen: &Observation<'_>) -> Vec<String> {
        for name in seen.active.difference(&self.active) {
            self.dropped.remove(name);
            self.tries = 0;
            self.next_try = None;
        }
        // A notice can arrive one poll before or after its tunnel leaves the list
        self.dropped.extend(seen.dropped.iter().cloned());
        self.paused.retain(|name| !seen.active.contains(name) && !seen.dropped.contains(name));
        for name in self.active.difference(seen.active) {
            if !seen.launching.contains(name) && !self.dropped.remove(name) {
                log::info!("tunnel was disconnected by the user, auto-connect paused, profile={name}");
                self.paused.insert(name.clone());
            }
        }
        self.active.clone_from(seen.active);

        if self.address != seen.address {
            self.address = seen.address;
            self.tries = 0;
            self.next_try = None;
        }
        if self.address.is_none() || self.next_try.is_some_and(|at| now < at) {
            return Vec::new();
        }

        let idle = |name: &&String| !seen.active.contains(*name) && !seen.launching.contains(*name) && !self.paused.contains(*name);
        let due: Vec<String> = seen.wanted.iter().filter(idle).cloned().collect();
        if !due.is_empty() {
            let delay = FIRST_RETRY_SECS.saturating_mul(3u64.saturating_pow(self.tries)).min(MAX_RETRY_SECS);
            self.tries = self.tries.saturating_add(1);
            self.next_try = Some(now + Duration::from_secs(delay));
        }
        due
    }
}

/// Returns the source address for internet traffic; connecting a UDP socket only picks a route and sends nothing
pub fn internet_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:53").ok()?;
    Some(socket.local_addr().ok()?.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5)));
    const CAFE: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 5)));

    /// Polls with the tunnel "vpn" wanted, returning whether it should be started
    fn poll(auto: &mut AutoConnect, now: Instant, active: bool, dropped: bool, address: Option<IpAddr>) -> bool {
        let vpn = BTreeSet::from([String::from("vpn")]);
        let none = BTreeSet::new();
        let seen = Observation {
            wanted: &vpn,
            active: if active { &vpn } else { &none },
            launching: &none,
            dropped: if dropped { &vpn } else { &none },
            address,
        };
        !auto.due(now, &seen).is_empty()
    }

    #[test]
    fn test_retries_slow_down_until_the_network_changes() {
        let (mut auto, start) = (AutoConnect::default(), Instant::now());
        let at = |secs| start + Duration::from_secs(secs);
        assert!(!poll(&mut auto, at(0), false, false, None));
        assert!(poll(&mut auto, at(0), false, false, HOME));
        assert!(!poll(&mut auto, at(9), false, false, HOME));
        assert!(poll(&mut auto, at(10), false, false, HOME));
        assert!(!poll(&mut auto, at(39), false, false, HOME));
        assert!(poll(&mut auto, at(40), false, false, CAFE));
    }

    #[test]
    fn test_manual_disconnect_pauses_until_connected_again() {
        let (mut auto, now) = (AutoConnect::default(), Instant::now());
        assert!(!poll(&mut auto, now, true, false, HOME));
        assert!(!poll(&mut auto, now, false, false, HOME));
        assert!(!poll(&mut auto, now, false, false, CAFE));
        assert!(!poll(&mut auto, now, true, false, CAFE));
        assert!(poll(&mut auto, now, false, true, CAFE));
    }

    #[test]
    fn test_dropped_tunnel_returns_whenever_its_notice_arrives() {
        let now = Instant::now();
        let mut early = AutoConnect::default();
        assert!(!poll(&mut early, now, true, true, HOME));
        assert!(poll(&mut early, now, false, false, HOME));

        let mut late = AutoConnect::default();
        assert!(!poll(&mut late, now, true, false, HOME));
        assert!(!poll(&mut late, now, false, false, HOME));
        assert!(poll(&mut late, now, false, true, HOME));

        let mut helper_restart = AutoConnect::default();
        assert!(!poll(&mut helper_restart, now, true, false, HOME));
        helper_restart.helper_unavailable();
        assert!(poll(&mut helper_restart, now, false, false, HOME));
    }
}

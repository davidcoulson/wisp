//! Decides when tunnels with auto-connect are started, so they return after a network change but not after a manual disconnect

use std::collections::{BTreeMap, BTreeSet};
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
    /// Address the host uses for internet traffic, `None` while offline
    pub address: Option<IpAddr>,
}

/// Auto-connect state kept between polls
#[derive(Debug, Default)]
pub struct AutoConnect {
    active: BTreeSet<String>,
    paused: BTreeSet<String>,
    address: Option<IpAddr>,
    /// Tries so far and the time of the next one, per profile
    retries: BTreeMap<String, (u32, Instant)>,
}

impl AutoConnect {
    /// Leaves tunnels alone that the user disconnected, until they are connected again
    pub fn pause<'a>(&mut self, names: impl IntoIterator<Item = &'a String>) {
        self.paused.extend(names.into_iter().cloned());
    }

    /// Returns the profiles to start now
    pub fn due(&mut self, now: Instant, seen: &Observation<'_>) -> Vec<String> {
        for name in seen.active.difference(&self.active) {
            self.paused.remove(name);
            self.retries.remove(name);
        }
        self.active.clone_from(seen.active);

        if self.address != seen.address {
            self.address = seen.address;
            self.retries.clear();
        }
        if self.address.is_none() {
            return Vec::new();
        }

        let mut due = Vec::new();
        for name in seen.wanted {
            if seen.active.contains(name) || seen.launching.contains(name) || self.paused.contains(name) {
                continue;
            }
            let (tries, next_try) = self.retries.get(name).copied().unwrap_or((0, now));
            if now < next_try {
                continue;
            }
            let delay = FIRST_RETRY_SECS.saturating_mul(3u64.saturating_pow(tries)).min(MAX_RETRY_SECS);
            self.retries.insert(name.clone(), (tries.saturating_add(1), now + Duration::from_secs(delay)));
            due.push(name.clone());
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
    fn poll(auto: &mut AutoConnect, now: Instant, active: bool, address: Option<IpAddr>) -> bool {
        let vpn = BTreeSet::from([String::from("vpn")]);
        let none = BTreeSet::new();
        let seen = Observation {
            wanted: &vpn,
            active: if active { &vpn } else { &none },
            launching: &none,
            address,
        };
        !auto.due(now, &seen).is_empty()
    }

    #[test]
    fn test_retries_slow_down_until_the_network_changes() {
        let (mut auto, start) = (AutoConnect::default(), Instant::now());
        let at = |secs| start + Duration::from_secs(secs);
        assert!(!poll(&mut auto, at(0), false, None));
        assert!(poll(&mut auto, at(0), false, HOME));
        assert!(!poll(&mut auto, at(9), false, HOME));
        assert!(poll(&mut auto, at(10), false, HOME));
        assert!(!poll(&mut auto, at(39), false, HOME));
        assert!(poll(&mut auto, at(40), false, CAFE));
    }

    #[test]
    fn test_only_a_manual_disconnect_pauses() {
        let (mut auto, now) = (AutoConnect::default(), Instant::now());
        assert!(!poll(&mut auto, now, true, HOME));
        assert!(poll(&mut auto, now, false, HOME));

        assert!(!poll(&mut auto, now, true, HOME));
        auto.pause([&String::from("vpn")]);
        // The list may still show the tunnel for a moment
        assert!(!poll(&mut auto, now, true, HOME));
        assert!(!poll(&mut auto, now, false, HOME));
        assert!(!poll(&mut auto, now, false, CAFE));
        assert!(!poll(&mut auto, now, true, CAFE));
        assert!(poll(&mut auto, now, false, CAFE));
    }

    #[test]
    fn test_each_tunnel_has_its_own_retry_time() {
        let (mut auto, now) = (AutoConnect::default(), Instant::now());
        assert!(poll(&mut auto, now, false, HOME));
        let (both, none) = (BTreeSet::from([String::from("other"), String::from("vpn")]), BTreeSet::new());
        let seen = Observation {
            wanted: &both,
            active: &none,
            launching: &none,
            address: HOME,
        };
        assert_eq!(auto.due(now, &seen), ["other"]);
    }
}

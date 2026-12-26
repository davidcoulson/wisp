//! Finds out in the background which tunnels are not needed on the current network

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use wisp_helper_ctl::InternalHost;

#[derive(Default)]
struct Shared {
    running: bool,
    home: BTreeSet<String>,
}

#[derive(Default)]
pub struct HomeCheck {
    address: Option<IpAddr>,
    shared: Arc<Mutex<Shared>>,
}

impl HomeCheck {
    /// Returns the tunnels whose internal network this is, as last seen; a new `address` or `recheck` starts another look, which calls `done` when it ends
    pub fn update(
        &mut self,
        address: Option<IpAddr>,
        recheck: bool,
        tunnels: Vec<(String, Vec<InternalHost>)>,
        detect: impl Fn(Vec<InternalHost>) -> bool + Send + 'static,
        done: impl FnOnce() + Send + 'static,
    ) -> BTreeSet<String> {
        let Ok(mut shared) = self.shared.lock() else {
            return BTreeSet::new();
        };
        let moved = self.address != address;
        if moved {
            shared.home.clear();
        }
        if shared.running || !(moved || recheck) {
            return shared.home.clone();
        }
        self.address = address;
        shared.running = true;
        let result = Arc::clone(&self.shared);
        std::thread::spawn(move || {
            // Tunnels usually share the same network, and each look takes a while
            let mut seen: Vec<(Vec<InternalHost>, bool)> = Vec::new();
            let mut home = BTreeSet::new();
            for (name, hosts) in tunnels.into_iter().filter(|(_, hosts)| !hosts.is_empty()) {
                let known = seen.iter().find(|(other, _)| *other == hosts).map(|(_, internal)| *internal);
                let internal = known.unwrap_or_else(|| {
                    let internal = detect(hosts.clone());
                    seen.push((hosts, internal));
                    internal
                });
                if internal {
                    home.insert(name);
                }
            }
            if let Ok(mut shared) = result.lock() {
                *shared = Shared { running: false, home };
            }
            done();
        });
        shared.home.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn test_looks_once_per_network_and_forgets_the_old_one() {
        let host = |ip: &str| InternalHost {
            ip: ip.parse().unwrap(),
            name: String::from("dns.example.com"),
        };
        let looks = Arc::new(AtomicUsize::new(0));
        let mut check = HomeCheck::default();
        let mut update = |address: &str, recheck| {
            let (done, wait) = mpsc::channel();
            let tunnels = vec![
                (String::from("a"), vec![host("10.0.0.1")]),
                (String::from("b"), vec![host("10.0.0.1")]),
                (String::from("other"), vec![host("10.9.0.1")]),
                (String::from("anywhere"), Vec::new()),
            ];
            let counter = Arc::clone(&looks);
            let detect = move |hosts: Vec<InternalHost>| {
                counter.fetch_add(1, Ordering::SeqCst);
                hosts[0].ip.octets()[1] == 0
            };
            let home = check.update(address.parse().ok(), recheck, tunnels, detect, move || {
                let _ = done.send(());
            });
            // Fails at once when no look was started
            let _ = wait.recv();
            home.into_iter().collect::<Vec<_>>()
        };

        assert!(update("10.0.0.5", false).is_empty());
        assert_eq!(update("10.0.0.5", false), ["a", "b"]);
        assert_eq!(looks.load(Ordering::SeqCst), 2);
        assert_eq!(update("10.0.0.5", true), ["a", "b"]);
        assert_eq!(looks.load(Ordering::SeqCst), 4);
        assert!(update("192.168.1.5", false).is_empty());
    }
}

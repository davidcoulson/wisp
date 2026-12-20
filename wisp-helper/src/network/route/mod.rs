#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use anyhow::{Result, anyhow};

use crate::network::{HostInterfaceAddr, InterfaceId, Ipv4Cidr};

#[cfg(target_os = "linux")]
pub(crate) use self::linux::HostRouteTable;
#[cfg(target_os = "macos")]
pub(crate) use self::macos::HostRouteTable;
#[cfg(target_os = "windows")]
pub(crate) use self::windows::HostRouteTable;

const FULL_TUNNEL_LOWER: Ipv4Cidr = Ipv4Cidr::from_raw(Ipv4Addr::new(0, 0, 0, 0), 1);
const FULL_TUNNEL_UPPER: Ipv4Cidr = Ipv4Cidr::from_raw(Ipv4Addr::new(128, 0, 0, 0), 1);

/// Platform-independent routing plan derived from tunnel `allowed_ips` and outer server address
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    bypass_host: Option<Ipv4Addr>,
    tunnel_routes: Vec<Ipv4Cidr>,
}

/// Error returned by a [`RouteTable`] implementation when mutating host routes
#[derive(Debug)]
pub(crate) enum RouteError {
    /// Target route already exists in the host routing table
    AlreadyExists,
    /// Underlying OS command or API failed
    System(anyhow::Error),
}

/// Host routing table port owned by [`TunnelRoutes`]
pub(crate) trait RouteTable: Send {
    type Gateway;
    type Entry: Send;

    fn default_gateway(&self) -> Option<Self::Gateway>;
    fn gateway_key(gateway: &Self::Gateway) -> String;
    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError>;
    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &InterfaceId) -> Result<Self::Entry, RouteError>;
    fn remove_route(&self, entry: &Self::Entry) -> Result<()>;
}

/// Active host routes installed for a tunnel session; removes owned entries in reverse order on [`Drop`]
pub(crate) struct TunnelRoutes<R: RouteTable = HostRouteTable> {
    table: R,
    installed: Vec<R::Entry>,
}

impl TunnelRoutes<HostRouteTable> {
    /// Installs `plan` onto the host routing table targeting `iface`
    pub(crate) fn install(iface: &InterfaceId, plan: &RoutePlan) -> Result<Self> {
        Self::install_with(HostRouteTable::new(), iface, plan)
    }
}

impl<R: RouteTable> TunnelRoutes<R> {
    /// Installs `plan` through `table`, skipping pre-existing routes without taking ownership and rolling back on system errors
    pub(crate) fn install_with(table: R, iface: &InterfaceId, plan: &RoutePlan) -> Result<Self> {
        let mut routes = Self { table, installed: Vec::new() };

        if let Some(host) = plan.bypass_host() {
            let gw = routes
                .table
                .default_gateway()
                .ok_or_else(|| anyhow!("default gateway unavailable for outer server bypass: {host}"))?;
            match routes.table.add_bypass(host, &gw) {
                Ok(entry) => {
                    routes.installed.push(entry);
                    log::info!("added bypass route for outer server, host={host}");
                }
                Err(RouteError::AlreadyExists) => {
                    log::warn!("bypass route already exists, skipping ownership, host={host}");
                }
                Err(RouteError::System(err)) => return Err(err),
            }
        }

        for &cidr in plan.tunnel_routes() {
            match routes.table.add_tunnel_route(cidr, iface) {
                Ok(entry) => routes.installed.push(entry),
                Err(RouteError::AlreadyExists) => {
                    log::warn!("tunnel route already exists, skipping ownership, cidr={cidr}, iface={}", iface.name());
                }
                Err(RouteError::System(err)) => return Err(err),
            }
        }

        log::info!("tunnel routes ready, iface={}, installed={}", iface.name(), routes.installed.len());
        Ok(routes)
    }
}

impl<R: RouteTable> Drop for TunnelRoutes<R> {
    fn drop(&mut self) {
        let count = self.installed.len();
        for entry in self.installed.iter().rev() {
            if let Err(err) = self.table.remove_route(entry) {
                log::warn!("failed to remove tunnel route on cleanup: {err:#}");
            }
        }
        if count > 0 {
            log::info!("cleaned up tunnel routes, removed={count}");
        }
    }
}

impl RoutePlan {
    /// Rejects non-default `allowed_ips` prefixes that overlap any interface subnet in `host_addrs`
    pub(crate) fn check_allowed_ips_against_addrs(allowed_ips: &[String], host_addrs: &[HostInterfaceAddr]) -> Result<()> {
        for raw in allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cidr = Ipv4Cidr::from_str(trimmed)?;
            if cidr.is_default_route() {
                continue;
            }

            if let Some(conflict) = host_addrs.iter().find(|addr| addr.overlaps(cidr)) {
                return Err(anyhow!(
                    "AllowedIPs {cidr} overlaps local interface {} ({}, {})",
                    conflict.name(),
                    conflict.ip(),
                    conflict.subnet()
                ));
            }
        }
        Ok(())
    }

    /// Returns the first overlapping `(existing_cidr, incoming_cidr)` pair between two `allowed_ips` lists, if any
    pub(crate) fn find_allowed_ips_overlap(existing: &[String], incoming: &[String]) -> Option<(String, String)> {
        let existing_cidrs: Vec<Ipv4Cidr> = existing.iter().filter_map(|raw| Ipv4Cidr::from_str(raw.trim()).ok()).collect();
        for raw in incoming {
            let Ok(inc) = Ipv4Cidr::from_str(raw.trim()) else {
                continue;
            };
            if let Some(ex) = existing_cidrs.iter().find(|ex| ex.overlaps(&inc)) {
                return Some((ex.to_string(), inc.to_string()));
            }
        }
        None
    }

    /// Expands `0.0.0.0/0` into two `/1` prefixes, deduplicates routes, and determines the outer server bypass host
    pub(crate) fn from_allowed_ips(allowed_ips: &[String], outer_server_ip: Option<IpAddr>) -> Result<Self> {
        let mut tunnel_routes = Vec::new();
        let mut has_full_tunnel = false;

        for raw in allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cidr = Ipv4Cidr::from_str(trimmed)?;
            if cidr.is_default_route() {
                has_full_tunnel = true;
                push_unique(&mut tunnel_routes, FULL_TUNNEL_LOWER);
                push_unique(&mut tunnel_routes, FULL_TUNNEL_UPPER);
                continue;
            }

            if is_full_tunnel_half(cidr) {
                has_full_tunnel = true;
            }
            push_unique(&mut tunnel_routes, cidr);
        }

        let bypass_host = match (has_full_tunnel, outer_server_ip) {
            (true, None) => return Err(anyhow!("full-tunnel routes require an outer server address for bypass")),
            (true, Some(IpAddr::V4(ip))) if !ip.is_loopback() => Some(ip),
            _ => None,
        };

        Ok(Self { bypass_host, tunnel_routes })
    }

    pub(super) fn bypass_host(&self) -> Option<Ipv4Addr> {
        self.bypass_host
    }

    pub(super) fn tunnel_routes(&self) -> &[Ipv4Cidr] {
        &self.tunnel_routes
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("route already exists"),
            Self::System(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for RouteError {}

/// Returns a stable identifier for the current host IPv4 default gateway, if any
pub(crate) fn default_gateway_key() -> Option<String> {
    let table = HostRouteTable::new();
    table.default_gateway().map(|gw| HostRouteTable::gateway_key(&gw))
}

fn is_full_tunnel_half(cidr: Ipv4Cidr) -> bool {
    cidr == FULL_TUNNEL_LOWER || cidr == FULL_TUNNEL_UPPER
}

fn push_unique(routes: &mut Vec<Ipv4Cidr>, cidr: Ipv4Cidr) {
    if !routes.contains(&cidr) {
        routes.push(cidr);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Op {
        AddBypass(Ipv4Addr, Ipv4Addr),
        AddTunnel(Ipv4Cidr, String),
        Remove(MockEntry),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum MockEntry {
        Bypass(Ipv4Addr),
        Tunnel(Ipv4Cidr),
    }

    struct MockRouteTable {
        gateway: Option<Ipv4Addr>,
        ops: Arc<Mutex<Vec<Op>>>,
        already_exists: Vec<Ipv4Cidr>,
        fail_on: Option<Ipv4Cidr>,
    }

    impl RouteTable for MockRouteTable {
        type Gateway = Ipv4Addr;
        type Entry = MockEntry;

        fn default_gateway(&self) -> Option<Self::Gateway> {
            self.gateway
        }

        fn gateway_key(gateway: &Self::Gateway) -> String {
            gateway.to_string()
        }

        fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
            self.ops.lock().unwrap().push(Op::AddBypass(host, *gateway));
            Ok(MockEntry::Bypass(host))
        }

        fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &InterfaceId) -> Result<Self::Entry, RouteError> {
            self.ops.lock().unwrap().push(Op::AddTunnel(cidr, iface.name().to_string()));
            if self.already_exists.contains(&cidr) {
                return Err(RouteError::AlreadyExists);
            }
            if self.fail_on == Some(cidr) {
                return Err(RouteError::System(anyhow!("route injection failed")));
            }
            Ok(MockEntry::Tunnel(cidr))
        }

        fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
            self.ops.lock().unwrap().push(Op::Remove(entry.clone()));
            Ok(())
        }
    }

    #[test]
    fn test_route_plan_expands_full_tunnel_and_selects_bypass() {
        let plan = RoutePlan::from_allowed_ips(
            &[String::from("0.0.0.0/0"), String::from("10.0.0.0/24"), String::from("0.0.0.0/1")],
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        )
        .unwrap();

        assert_eq!(plan.bypass_host(), Some(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(plan.tunnel_routes(), &[FULL_TUNNEL_LOWER, FULL_TUNNEL_UPPER, Ipv4Cidr::from_str("10.0.0.0/24").unwrap()]);

        // Loopback outer server must not install a bypass route
        let loopback = RoutePlan::from_allowed_ips(&[String::from("0.0.0.0/0")], Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).unwrap();
        assert_eq!(loopback.bypass_host(), None);

        // Split tunnel must not install a bypass route
        let split = RoutePlan::from_allowed_ips(&[String::from("10.0.0.0/24")], Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))).unwrap();
        assert_eq!(split.bypass_host(), None);
        assert_eq!(split.tunnel_routes(), &[Ipv4Cidr::from_str("10.0.0.0/24").unwrap()]);
    }

    #[test]
    fn test_route_plan_rejects_full_tunnel_without_outer_server_ip() {
        for cidr in ["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"] {
            assert!(RoutePlan::from_allowed_ips(&[String::from(cidr)], None).is_err());
        }

        // IPv6 outer server does not traverse IPv4 full-tunnel routes and needs no IPv4 bypass
        let ipv6_outer = RoutePlan::from_allowed_ips(&[String::from("0.0.0.0/0")], Some(IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))).unwrap();
        assert_eq!(ipv6_outer.bypass_host(), None);

        // Split tunnel remains valid without an outer server address
        let split = RoutePlan::from_allowed_ips(&[String::from("10.0.0.0/24")], None).unwrap();
        assert_eq!(split.bypass_host(), None);
    }

    #[test]
    fn test_tunnel_routes_fails_when_bypass_has_no_default_gateway() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: None,
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: None,
        };
        let iface = InterfaceId::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&[String::from("0.0.0.0/0")], Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))).unwrap();

        assert!(TunnelRoutes::install_with(table, &iface, &plan).is_err());
        assert!(ops.lock().unwrap().is_empty());
    }

    #[test]
    fn test_tunnel_routes_install_order_and_reverse_drop() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: None,
        };
        let iface = InterfaceId::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&[String::from("0.0.0.0/0")], Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))).unwrap();

        {
            let _routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        }

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddBypass(Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(192, 168, 1, 1)),
                Op::AddTunnel(FULL_TUNNEL_LOWER, String::from("utun9")),
                Op::AddTunnel(FULL_TUNNEL_UPPER, String::from("utun9")),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_UPPER)),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_LOWER)),
                Op::Remove(MockEntry::Bypass(Ipv4Addr::new(198, 51, 100, 7))),
            ]
        );
    }

    #[test]
    fn test_tunnel_routes_skips_already_exists_without_owning_it() {
        let existing = Ipv4Cidr::from_str("10.0.0.0/24").unwrap();
        let added = Ipv4Cidr::from_str("172.16.0.0/16").unwrap();
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: None,
            ops: ops.clone(),
            already_exists: vec![existing],
            fail_on: None,
        };
        let iface = InterfaceId::new(String::from("tun0"), 1);
        let plan = RoutePlan::from_allowed_ips(&[String::from("10.0.0.0/24"), String::from("172.16.0.0/16")], None).unwrap();

        {
            let _routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        }

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddTunnel(existing, String::from("tun0")),
                Op::AddTunnel(added, String::from("tun0")),
                Op::Remove(MockEntry::Tunnel(added)),
            ]
        );
    }

    #[test]
    fn test_tunnel_routes_rolls_back_on_system_error() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: Some(FULL_TUNNEL_UPPER),
        };
        let iface = InterfaceId::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&[String::from("0.0.0.0/0")], Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))).unwrap();

        assert!(TunnelRoutes::install_with(table, &iface, &plan).is_err());

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddBypass(Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(192, 168, 1, 1)),
                Op::AddTunnel(FULL_TUNNEL_LOWER, String::from("utun9")),
                Op::AddTunnel(FULL_TUNNEL_UPPER, String::from("utun9")),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_LOWER)),
                Op::Remove(MockEntry::Bypass(Ipv4Addr::new(198, 51, 100, 7))),
            ]
        );
    }

    #[test]
    fn test_check_allowed_ips_exempts_default_route_and_rejects_overlap() {
        let host_addrs = vec![HostInterfaceAddr::new(
            Ipv4Addr::new(10, 100, 0, 52),
            String::from("eth0"),
            1,
            Ipv4Cidr::from_netmask(Ipv4Addr::new(10, 100, 0, 52), Ipv4Addr::new(255, 255, 255, 0)),
        )];

        // Default route 0.0.0.0/0 is exempted
        assert!(RoutePlan::check_allowed_ips_against_addrs(&[String::from("0.0.0.0/0")], &host_addrs).is_ok());

        // Non-overlapping subnet succeeds
        assert!(RoutePlan::check_allowed_ips_against_addrs(&[String::from("10.200.0.0/24")], &host_addrs).is_ok());

        // Overlapping subnet or exact host /32 fails with interface details
        let err = RoutePlan::check_allowed_ips_against_addrs(&[String::from("10.100.0.0/24")], &host_addrs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("10.100.0.0/24"), "unexpected error: {msg}");
        assert!(msg.contains("eth0"), "unexpected error: {msg}");
        assert!(msg.contains("10.100.0.52"), "unexpected error: {msg}");

        // Narrower AllowedIPs inside the wider host subnet must also be rejected
        assert!(RoutePlan::check_allowed_ips_against_addrs(&[String::from("10.100.0.10/32")], &host_addrs).is_err());
        assert!(RoutePlan::check_allowed_ips_against_addrs(&[String::from("10.100.0.52/32")], &host_addrs).is_err());
    }
}

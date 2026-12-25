#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod watcher;
#[cfg(target_os = "windows")]
mod windows;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

use super::tun::TunInterface;

#[cfg(target_os = "linux")]
pub(super) use self::linux::LinuxRouteTable as PlatformRouteTable;
#[cfg(target_os = "macos")]
pub(super) use self::macos::MacosRouteTable as PlatformRouteTable;
#[cfg(target_os = "macos")]
pub(crate) use self::macos::remove_stale;
pub(super) use self::watcher::HostAddrWatcher;
#[cfg(target_os = "windows")]
pub(super) use self::windows::WindowsRouteTable as PlatformRouteTable;

const FULL_TUNNEL_LOWER: Ipv4Cidr = Ipv4Cidr {
    network: Ipv4Addr::new(0, 0, 0, 0),
    prefix_len: 1,
};
const FULL_TUNNEL_UPPER: Ipv4Cidr = Ipv4Cidr {
    network: Ipv4Addr::new(128, 0, 0, 0),
    prefix_len: 1,
};

/// Canonical IPv4 CIDR prefix with host bits masked to zero
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

/// IPv4 address bound to a local host network interface
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct HostInterfaceAddr {
    ip: Ipv4Addr,
    name: String,
}

/// Platform-independent routing plan derived from tunnel `allowed_ips` and outer server address
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutePlan {
    bypass_hosts: Vec<Ipv4Addr>,
    tunnel_routes: Vec<Ipv4Cidr>,
    block_ipv6: bool,
}

/// Error returned by a [`RouteTable`] implementation when mutating host routes
#[derive(Debug)]
pub(super) enum RouteError {
    /// Target route already exists in the host routing table
    AlreadyExists,
    /// Underlying OS command or API failed
    System(anyhow::Error),
}

/// Host routing table port owned by [`TunnelRoutes`]
pub(super) trait RouteTable: Send {
    type Gateway: PartialEq + Send;
    type Entry: Send;

    fn default_gateway(&self) -> Option<Self::Gateway>;
    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError>;
    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError>;
    fn remove_route(&self, entry: &Self::Entry) -> Result<()>;

    /// Returns whether the existing route for `cidr` already points at `iface` (some systems add the interface subnet route themselves)
    fn route_uses_iface(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> bool;

    /// Returns whether the bypass route is still in place, since the OS drops routes when an interface goes down
    fn bypass_present(&self, _host: Ipv4Addr, _gateway: &Self::Gateway) -> bool {
        true
    }

    /// Rejects IPv6 internet traffic so it cannot leave outside an IPv4-only full tunnel
    fn block_ipv6(&self) -> Result<Vec<Self::Entry>, RouteError> {
        log::warn!("IPv6 blocking is not implemented on this platform, IPv6 traffic bypasses the tunnel");
        Ok(Vec::new())
    }
}

/// Active host routes installed for a tunnel session; removes owned entries in reverse order on [`Drop`]
pub(super) struct TunnelRoutes<R: RouteTable = PlatformRouteTable> {
    table: R,
    installed: Vec<R::Entry>,
    bypass_hosts: Vec<Ipv4Addr>,
    bypasses: Vec<R::Entry>,
    gateway: Option<R::Gateway>,
}

impl TunnelRoutes<PlatformRouteTable> {
    /// Installs `plan` onto the host routing table targeting `iface`
    pub(super) fn install(iface: &TunInterface, plan: &RoutePlan) -> Result<Self> {
        Self::install_with(PlatformRouteTable::new(), iface, plan)
    }
}

impl<R: RouteTable> TunnelRoutes<R> {
    /// Installs `plan` through `table`, rolling back when any route cannot be installed
    pub(super) fn install_with(table: R, iface: &TunInterface, plan: &RoutePlan) -> Result<Self> {
        let gateway = table.default_gateway();
        let mut routes = Self {
            table,
            gateway,
            installed: Vec::new(),
            bypass_hosts: plan.bypass_hosts().to_vec(),
            bypasses: Vec::new(),
        };

        if let Some(host) = routes.bypass_hosts.first() {
            anyhow::ensure!(routes.gateway.is_some(), "no default IPv4 gateway, cannot route VPN server {host} outside the tunnel");
            routes.install_bypass()?;
        }

        for &cidr in plan.tunnel_routes() {
            match routes.table.add_tunnel_route(cidr, iface) {
                Ok(entry) => routes.installed.push(entry),
                Err(RouteError::AlreadyExists) if routes.table.route_uses_iface(cidr, iface) => {}
                Err(RouteError::AlreadyExists) => return Err(anyhow!("a route for {cidr} already exists on another interface, is another VPN connected?")),
                Err(RouteError::System(err)) => return Err(err),
            }
        }

        if plan.block_ipv6 {
            match routes.table.block_ipv6() {
                Ok(entries) => routes.installed.extend(entries),
                Err(err) => log::warn!("failed to block IPv6, IPv6 traffic bypasses the tunnel: {err}"),
            }
        }

        log::info!("tunnel routes ready, iface={}, installed={}", iface.name(), routes.installed.len());
        Ok(routes)
    }

    /// Re-reads the default gateway after a host network change and moves the bypass route to it, returning whether anything changed
    ///
    /// `force` reinstalls the bypass even for an unchanged gateway, because the OS drops routes when an interface goes down
    pub(super) fn refresh(&mut self, force: bool) -> Result<bool> {
        if force {
            self.gateway = None;
        }
        let Some(gateway) = self.table.default_gateway() else {
            // Offline: forget the old gateway so the bypass is reinstalled once one appears
            self.gateway = None;
            return Ok(false);
        };
        let intact = self.bypass_hosts.iter().all(|&host| self.table.bypass_present(host, &gateway));
        if intact && self.gateway.as_ref() == Some(&gateway) {
            return Ok(false);
        }
        self.gateway = Some(gateway);
        if let Err(err) = self.install_bypass() {
            self.gateway = None;
            return Err(err);
        }
        Ok(true)
    }

    /// Makes the next [`Self::refresh`] report a change once a gateway is available
    pub(super) fn forget_gateway(&mut self) {
        self.gateway = None;
    }

    fn install_bypass(&mut self) -> Result<()> {
        let Some(gateway) = &self.gateway else {
            return Ok(());
        };
        for old in self.bypasses.drain(..) {
            if let Err(err) = self.table.remove_route(&old) {
                log::debug!("previous bypass route was already gone: {err:#}");
            }
        }
        for &host in &self.bypass_hosts {
            match self.table.add_bypass(host, gateway) {
                Ok(entry) => {
                    self.bypasses.push(entry);
                    log::info!("added bypass route for outer server, host={host}");
                }
                Err(RouteError::AlreadyExists) => log::warn!("bypass route already exists, skipping ownership, host={host}"),
                Err(RouteError::System(err)) => return Err(err),
            }
        }
        Ok(())
    }
}

impl<R: RouteTable> Drop for TunnelRoutes<R> {
    fn drop(&mut self) {
        let count = self.installed.len() + self.bypasses.len();
        for entry in self.installed.iter().rev().chain(&self.bypasses) {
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
    /// Rejects non-default `allowed_ips` prefixes that overlap any non-loopback local host IPv4 interface address
    pub(crate) fn check_allowed_ips_against_host(allowed_ips: &[String]) -> Result<()> {
        let host_addrs = list_host_ipv4_addrs()?;
        Self::reject_host_ip_conflicts(allowed_ips, &host_addrs)
    }

    /// Captures a sorted snapshot of local non-loopback IPv4 interface addresses, excluding `exclude_ip` (typically the active TUN address)
    pub(super) fn snapshot_host_ipv4_addrs(exclude_ip: Option<Ipv4Addr>) -> Result<Vec<HostInterfaceAddr>> {
        let mut addrs = list_host_ipv4_addrs()?;
        if let Some(excluded) = exclude_ip {
            addrs.retain(|addr| addr.ip != excluded);
        }
        addrs.sort();
        addrs.dedup();
        Ok(addrs)
    }

    /// Rejects non-default `allowed_ips` prefixes that overlap any address in `host_addrs`
    pub(super) fn check_allowed_ips_against_addrs(allowed_ips: &[String], host_addrs: &[HostInterfaceAddr]) -> Result<()> {
        Self::reject_host_ip_conflicts(allowed_ips, host_addrs)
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

    /// Expands `0.0.0.0/0` into two `/1` prefixes, deduplicates routes, and determines the outer server bypass hosts
    pub(super) fn from_allowed_ips(allowed_ips: &[String], outer_server_ips: &[IpAddr]) -> Result<Self> {
        let mut tunnel_routes = Vec::new();

        for raw in allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cidr = Ipv4Cidr::from_str(trimmed)?;
            if cidr.is_default_route() {
                push_unique(&mut tunnel_routes, FULL_TUNNEL_LOWER);
                push_unique(&mut tunnel_routes, FULL_TUNNEL_UPPER);
                continue;
            }

            push_unique(&mut tunnel_routes, cidr);
        }

        // Any tunnel route covering the server would send the encrypted traffic back into the tunnel, not only a full tunnel
        let mut bypass_hosts = Vec::new();
        for ip in outer_server_ips {
            if let IpAddr::V4(ip) = *ip
                && !ip.is_loopback()
                && !bypass_hosts.contains(&ip)
                && tunnel_routes.iter().any(|cidr| cidr.contains(ip))
            {
                bypass_hosts.push(ip);
            }
        }
        let full_tunnel = tunnel_routes.contains(&FULL_TUNNEL_LOWER) && tunnel_routes.contains(&FULL_TUNNEL_UPPER);

        // An IPv6 server would be cut off as well
        let ipv6_server = outer_server_ips.iter().any(|ip| ip.is_ipv6() && !ip.is_loopback());
        if full_tunnel && ipv6_server {
            log::warn!("the VPN server is reached over IPv6, so other IPv6 traffic bypasses the tunnel");
        }

        Ok(Self {
            block_ipv6: full_tunnel && !ipv6_server,
            bypass_hosts,
            tunnel_routes,
        })
    }

    pub(super) fn bypass_hosts(&self) -> &[Ipv4Addr] {
        &self.bypass_hosts
    }

    /// Returns whether the peer may send packets from `source`, which WireGuard ties to the same allowed_ips as outgoing routes
    pub(super) fn allows_source(&self, source: Ipv4Addr) -> bool {
        self.tunnel_routes.iter().any(|cidr| cidr.contains(source))
    }

    pub(super) fn tunnel_routes(&self) -> &[Ipv4Cidr] {
        &self.tunnel_routes
    }

    fn reject_host_ip_conflicts(allowed_ips: &[String], host_addrs: &[HostInterfaceAddr]) -> Result<()> {
        for raw in allowed_ips {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }

            let cidr = Ipv4Cidr::from_str(trimmed)?;
            if cidr.is_default_route() {
                continue;
            }

            if let Some(conflict) = host_addrs.iter().find(|addr| cidr.contains(addr.ip)) {
                return Err(anyhow!("AllowedIPs {cidr} overlaps local interface {} ({})", conflict.name, conflict.ip));
            }
        }
        Ok(())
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

impl Ipv4Cidr {
    pub(super) fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        anyhow::ensure!(prefix_len <= 32, "IPv4 CIDR prefix out of range (0..=32): {ip}/{prefix_len}");
        let mask = if prefix_len == 0 { 0 } else { !0u32 << (32 - prefix_len) };
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self { network, prefix_len })
    }

    #[cfg(target_os = "windows")]
    pub(super) fn network(&self) -> Ipv4Addr {
        self.network
    }

    #[cfg(target_os = "windows")]
    pub(super) fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub(super) fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix_len == 0 { 0 } else { !0u32 << (32 - self.prefix_len) };
        (u32::from(ip) & mask) == u32::from(self.network)
    }

    pub(super) fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    fn is_default_route(&self) -> bool {
        self.prefix_len == 0
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (ip_str, prefix_str) = s.split_once('/').ok_or_else(|| anyhow!("invalid IPv4 CIDR route (missing prefix): {s}"))?;
        let ip: Ipv4Addr = ip_str.parse().with_context(|| format!("invalid IPv4 address in CIDR route: {s}"))?;
        let prefix_len: u8 = prefix_str.parse().with_context(|| format!("invalid prefix length in CIDR route: {s}"))?;
        Self::new(ip, prefix_len)
    }
}

fn push_unique(routes: &mut Vec<Ipv4Cidr>, cidr: Ipv4Cidr) {
    if !routes.contains(&cidr) {
        routes.push(cidr);
    }
}

#[cfg(unix)]
fn list_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
    use std::ffi::CStr;
    use std::ptr;

    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `getifaddrs` writes a heap-allocated linked list pointer to `head` on success
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(anyhow!("getifaddrs failed: {}", std::io::Error::last_os_error()));
    }

    let mut addrs = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the linked list returned by `getifaddrs`
        let ifa = unsafe { &*cur };
        // An interface that is down routes nothing; GlobalProtect leaves its address on one after disconnecting
        let up = ifa.ifa_flags & libc::IFF_UP as libc::c_uint != 0;
        if up && !ifa.ifa_addr.is_null() && i32::from(unsafe { (*ifa.ifa_addr).sa_family }) == libc::AF_INET {
            // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`
            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            if !ip.is_loopback() && !ip.is_unspecified() {
                let name = if ifa.ifa_name.is_null() {
                    String::from("unknown")
                } else {
                    // SAFETY: `ifa_name` is a NUL-terminated C string owned by `getifaddrs`
                    unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned()
                };
                addrs.push(HostInterfaceAddr { ip, name });
            }
        }
        cur = ifa.ifa_next;
    }

    // SAFETY: `head` was allocated by `getifaddrs`
    unsafe { libc::freeifaddrs(head) };
    Ok(addrs)
}

#[cfg(windows)]
fn list_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRROW_XP, MIB_IPADDRTABLE};

    let mut size: u32 = 0;
    // SAFETY: passing null buffer queries the required byte size
    let probe = unsafe { GetIpAddrTable(ptr::null_mut(), &mut size, 0) };
    if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
        return Err(anyhow!("GetIpAddrTable size query failed with code {probe}"));
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; size as usize];
    let table_ptr = buf.as_mut_ptr().cast::<MIB_IPADDRTABLE>();
    // SAFETY: `buf` holds at least `size` writable bytes for `GetIpAddrTable`
    let status = unsafe { GetIpAddrTable(table_ptr, &mut size, 0) };
    if status != NO_ERROR {
        return Err(anyhow!("GetIpAddrTable failed with code {status}"));
    }

    let mut addrs = Vec::new();
    // SAFETY: `GetIpAddrTable` succeeded and initialized `dwNumEntries` rows in `table`
    let count = unsafe { (*table_ptr).dwNumEntries } as usize;
    let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).table).cast::<MIB_IPADDRROW_XP>() };
    for idx in 0..count {
        // SAFETY: `idx < count` stays within the entries written by `GetIpAddrTable`
        let row = unsafe { &*rows_ptr.add(idx) };
        let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
        if !ip.is_loopback() && !ip.is_unspecified() {
            addrs.push(HostInterfaceAddr {
                ip,
                name: format!("if{}", row.dwIndex),
            });
        }
    }

    Ok(addrs)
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
        gateway: Arc<Mutex<Option<Ipv4Addr>>>,
        own_iface_route: bool,
        ops: Arc<Mutex<Vec<Op>>>,
        already_exists: Vec<Ipv4Cidr>,
        fail_on: Option<Ipv4Cidr>,
    }

    impl RouteTable for MockRouteTable {
        type Gateway = Ipv4Addr;
        type Entry = MockEntry;

        fn default_gateway(&self) -> Option<Self::Gateway> {
            *self.gateway.lock().unwrap()
        }

        fn route_uses_iface(&self, _cidr: Ipv4Cidr, _iface: &TunInterface) -> bool {
            self.own_iface_route
        }

        fn block_ipv6(&self) -> Result<Vec<Self::Entry>, RouteError> {
            Ok(Vec::new())
        }

        fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
            self.ops.lock().unwrap().push(Op::AddBypass(host, *gateway));
            Ok(MockEntry::Bypass(host))
        }

        fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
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
    fn test_ipv4_cidr_normalization_and_validation() {
        let masked = Ipv4Cidr::from_str("192.168.1.42/24").unwrap();
        assert_eq!(masked, Ipv4Cidr::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap());
        assert_eq!(masked.to_string(), "192.168.1.0/24");

        let default = Ipv4Cidr::from_str("10.1.2.3/0").unwrap();
        assert_eq!(default.to_string(), "0.0.0.0/0");

        let host = Ipv4Cidr::from_str("8.8.8.8/32").unwrap();
        assert_eq!(host.to_string(), "8.8.8.8/32");

        assert!(Ipv4Cidr::from_str("10.0.0.0/33").is_err());
        assert!(Ipv4Cidr::from_str("10.0.0.1").is_err());
    }

    #[test]
    fn test_route_plan_expands_full_tunnel_and_selects_bypass() {
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into(), "10.0.0.0/24".into(), "0.0.0.0/1".into()], &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))])
            .unwrap();

        assert_eq!(plan.bypass_hosts(), [Ipv4Addr::new(203, 0, 113, 10)]);
        assert_eq!(plan.tunnel_routes(), &[FULL_TUNNEL_LOWER, FULL_TUNNEL_UPPER, Ipv4Cidr::from_str("10.0.0.0/24").unwrap()]);

        // Loopback outer server must not install a bypass route
        let loopback = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &[IpAddr::V4(Ipv4Addr::LOCALHOST)]).unwrap();
        assert!(loopback.bypass_hosts().is_empty());
        assert!(loopback.block_ipv6);
        assert!(!RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &["2001:db8::1".parse().unwrap()]).unwrap().block_ipv6);

        // With failover both servers need one, unless they are the same
        let (direct, proxy) = (Ipv4Addr::new(203, 0, 113, 10), Ipv4Addr::new(198, 51, 100, 7));
        let failover = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &[direct.into(), proxy.into(), direct.into()]).unwrap();
        assert_eq!(failover.bypass_hosts(), [direct, proxy]);

        // Split tunnel must not install a bypass route
        let split = RoutePlan::from_allowed_ips(&["10.0.0.0/24".into()], &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]).unwrap();
        assert!(split.bypass_hosts().is_empty());
        assert_eq!(split.tunnel_routes(), &[Ipv4Cidr::from_str("10.0.0.0/24").unwrap()]);
        assert!(plan.block_ipv6 && !split.block_ipv6);
        assert!(plan.allows_source(Ipv4Addr::new(8, 8, 8, 8)) && plan.allows_source(Ipv4Addr::new(200, 1, 1, 1)));
        assert!(split.allows_source(Ipv4Addr::new(10, 0, 0, 7)) && !split.allows_source(Ipv4Addr::new(192, 168, 1, 1)));

        // Split tunnel whose routes cover the server still needs the bypass
        let covering = RoutePlan::from_allowed_ips(&["203.0.113.0/24".into()], &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]).unwrap();
        assert_eq!(covering.bypass_hosts(), [Ipv4Addr::new(203, 0, 113, 10)]);
    }

    #[test]
    fn test_route_owned_by_another_interface_fails_and_rolls_back() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let added = Ipv4Cidr::from_str("10.0.0.0/24").unwrap();
        let taken = Ipv4Cidr::from_str("172.16.0.0/16").unwrap();
        let table = MockRouteTable {
            gateway: Arc::new(Mutex::new(None)),
            own_iface_route: false,
            ops: ops.clone(),
            already_exists: vec![taken],
            fail_on: None,
        };
        let iface = TunInterface::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&["10.0.0.0/24".into(), "172.16.0.0/16".into()], &[]).unwrap();

        assert!(TunnelRoutes::install_with(table, &iface, &plan).is_err());
        assert_eq!(ops.lock().unwrap().last(), Some(&Op::Remove(MockEntry::Tunnel(added))));
    }

    #[test]
    fn test_refresh_moves_bypass_to_new_gateway() {
        let server = Ipv4Addr::new(198, 51, 100, 7);
        let (home, cafe) = (Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(172, 20, 0, 1));
        let ops = Arc::new(Mutex::new(Vec::new()));
        let gateway = Arc::new(Mutex::new(Some(home)));
        let table = MockRouteTable {
            gateway: gateway.clone(),
            own_iface_route: true,
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: None,
        };
        let iface = TunInterface::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &[IpAddr::V4(server)]).unwrap();
        let mut routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        ops.lock().unwrap().clear();

        assert!(!routes.refresh(false).unwrap());
        *gateway.lock().unwrap() = None;
        assert!(!routes.refresh(true).unwrap());
        assert!(ops.lock().unwrap().is_empty());

        *gateway.lock().unwrap() = Some(cafe);
        assert!(routes.refresh(false).unwrap());
        // Same gateway after sleep: the OS may have dropped the route, so a forced refresh reinstalls it
        assert!(routes.refresh(true).unwrap());
        let moved = [Op::Remove(MockEntry::Bypass(server)), Op::AddBypass(server, cafe)];
        assert_eq!(*ops.lock().unwrap(), [moved.clone(), moved].concat());
    }

    #[test]
    fn test_full_tunnel_without_gateway_fails() {
        let table = MockRouteTable {
            gateway: Arc::new(Mutex::new(None)),
            own_iface_route: true,
            ops: Arc::default(),
            already_exists: Vec::new(),
            fail_on: None,
        };
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]).unwrap();
        assert!(TunnelRoutes::install_with(table, &TunInterface::new(String::from("utun9"), 9), &plan).is_err());
    }

    #[test]
    fn test_tunnel_routes_install_order_and_reverse_drop() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: Arc::new(Mutex::new(Some(Ipv4Addr::new(192, 168, 1, 1)))),
            own_iface_route: true,
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: None,
        };
        let iface = TunInterface::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]).unwrap();

        {
            let _routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        }

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddBypass(Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(192, 168, 1, 1)),
                Op::AddTunnel(FULL_TUNNEL_LOWER, "utun9".into()),
                Op::AddTunnel(FULL_TUNNEL_UPPER, "utun9".into()),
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
            gateway: Arc::new(Mutex::new(None)),
            own_iface_route: true,
            ops: ops.clone(),
            already_exists: vec![existing],
            fail_on: None,
        };
        let iface = TunInterface::new(String::from("tun0"), 1);
        let plan = RoutePlan::from_allowed_ips(&["10.0.0.0/24".into(), "172.16.0.0/16".into()], &[]).unwrap();

        {
            let _routes = TunnelRoutes::install_with(table, &iface, &plan).unwrap();
        }

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddTunnel(existing, "tun0".into()),
                Op::AddTunnel(added, "tun0".into()),
                Op::Remove(MockEntry::Tunnel(added)),
            ]
        );
    }

    #[test]
    fn test_tunnel_routes_rolls_back_on_system_error() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let table = MockRouteTable {
            gateway: Arc::new(Mutex::new(Some(Ipv4Addr::new(192, 168, 1, 1)))),
            own_iface_route: true,
            ops: ops.clone(),
            already_exists: Vec::new(),
            fail_on: Some(FULL_TUNNEL_UPPER),
        };
        let iface = TunInterface::new(String::from("utun9"), 9);
        let plan = RoutePlan::from_allowed_ips(&["0.0.0.0/0".into()], &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]).unwrap();

        assert!(TunnelRoutes::install_with(table, &iface, &plan).is_err());

        assert_eq!(
            *ops.lock().unwrap(),
            vec![
                Op::AddBypass(Ipv4Addr::new(198, 51, 100, 7), Ipv4Addr::new(192, 168, 1, 1)),
                Op::AddTunnel(FULL_TUNNEL_LOWER, "utun9".into()),
                Op::AddTunnel(FULL_TUNNEL_UPPER, "utun9".into()),
                Op::Remove(MockEntry::Tunnel(FULL_TUNNEL_LOWER)),
                Op::Remove(MockEntry::Bypass(Ipv4Addr::new(198, 51, 100, 7))),
            ]
        );
    }

    #[test]
    fn test_reject_host_ip_conflicts_exempts_default_route_and_rejects_overlap() {
        let host_addrs = vec![HostInterfaceAddr {
            ip: Ipv4Addr::new(10, 100, 0, 52),
            name: String::from("eth0"),
        }];

        // Default route 0.0.0.0/0 is exempted
        assert!(RoutePlan::reject_host_ip_conflicts(&["0.0.0.0/0".into()], &host_addrs).is_ok());

        // Non-overlapping subnet succeeds
        assert!(RoutePlan::reject_host_ip_conflicts(&["10.200.0.0/24".into()], &host_addrs).is_ok());

        // Overlapping subnet or exact host /32 fails with interface details
        let err = RoutePlan::reject_host_ip_conflicts(&["10.100.0.0/24".into()], &host_addrs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("10.100.0.0/24"), "unexpected error: {msg}");
        assert!(msg.contains("eth0"), "unexpected error: {msg}");
        assert!(msg.contains("10.100.0.52"), "unexpected error: {msg}");

        assert!(RoutePlan::reject_host_ip_conflicts(&["10.100.0.52/32".into()], &host_addrs).is_err());
    }
}

mod interface;
mod route;
mod tun;
mod watcher;

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};

pub(crate) use self::interface::{HostInterfaceAddr, list_host_ipv4_addrs};
pub(crate) use self::route::{RoutePlan, TunnelRoutes, default_gateway_key};
pub(crate) use self::tun::{TunConfig, TunCoordinator, TunDevice};
pub(crate) use self::watcher::HostNetworkWatcher;

/// Host network reachability derived from default gateway presence
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostNetwork {
    Offline,
    Online,
}

/// Immutable OS identifier of a network interface
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InterfaceId {
    name: String,
    index: u32,
}

/// Canonical IPv4 CIDR prefix with host bits masked to zero
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl HostNetwork {
    /// Maps default gateway presence to [`HostNetwork`]
    pub(crate) fn from_gateway(has_gateway: bool) -> Self {
        if has_gateway { Self::Online } else { Self::Offline }
    }
}

impl InterfaceId {
    /// Creates an OS interface identifier from its name and numeric index
    pub(crate) fn new(name: String, index: u32) -> Self {
        Self { name, index }
    }

    /// Returns the OS interface name
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Returns the OS network interface index
    pub(crate) fn index(&self) -> u32 {
        self.index
    }
}

impl Ipv4Cidr {
    pub(crate) const fn from_raw(network: Ipv4Addr, prefix_len: u8) -> Self {
        Self { network, prefix_len }
    }

    pub(crate) fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self> {
        anyhow::ensure!(prefix_len <= 32, "IPv4 CIDR prefix out of range (0..=32): {ip}/{prefix_len}");
        let network = Ipv4Addr::from(u32::from(ip) & Self::prefix_mask(prefix_len));
        Ok(Self { network, prefix_len })
    }

    pub(crate) fn from_netmask(ip: Ipv4Addr, netmask: Ipv4Addr) -> Self {
        let bits = u32::from(netmask);
        let prefix_len = bits.leading_ones() as u8;
        if prefix_len == 0 || bits != Self::prefix_mask(prefix_len) {
            return Self { network: ip, prefix_len: 32 };
        }
        let network = Ipv4Addr::from(u32::from(ip) & bits);
        Self { network, prefix_len }
    }

    pub(crate) fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub(crate) fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(Self::prefix_mask(self.prefix_len))
    }

    pub(crate) fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & Self::prefix_mask(self.prefix_len)) == u32::from(self.network)
    }

    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    pub(crate) fn is_default_route(&self) -> bool {
        self.prefix_len == 0
    }

    fn prefix_mask(prefix_len: u8) -> u32 {
        if prefix_len == 0 { 0 } else { !0u32 << (32 - prefix_len) }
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_ipv4_cidr_from_netmask() {
        let subnet = Ipv4Cidr::from_netmask(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(subnet.to_string(), "192.168.1.0/24");

        let invalid_mask = Ipv4Cidr::from_netmask(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(invalid_mask.to_string(), "192.168.1.42/32");

        let non_contiguous = Ipv4Cidr::from_netmask(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(255, 0, 255, 0));
        assert_eq!(non_contiguous.to_string(), "192.168.1.42/32");
    }
}

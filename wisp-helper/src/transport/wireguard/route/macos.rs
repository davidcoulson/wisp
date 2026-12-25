use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow};

use super::{Ipv4Cidr, RouteError, RouteTable};
use crate::transport::wireguard::tun::TunInterface;

const ROUTE: &str = "/sbin/route";

pub(in crate::transport::wireguard) enum MacosRoute {
    Host { ip: Ipv4Addr, gateway: Ipv4Addr },
    Net { cidr: Ipv4Cidr, iface: String },
    BlockedV6(&'static str),
}

pub(in crate::transport::wireguard) struct MacosRouteTable;

impl MacosRouteTable {
    pub(super) fn new() -> Self {
        Self
    }
}

impl RouteTable for MacosRouteTable {
    type Gateway = Ipv4Addr;
    type Entry = MacosRoute;

    fn default_gateway(&self) -> Option<Self::Gateway> {
        // `route get default` answers with the tunnel's own 0/1 route while a full tunnel is up, so read the table instead
        parse_default_gateway(&read_route_table())
    }

    // Reads the table because `route get` posts an event that would wake the network watcher again
    fn bypass_present(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> bool {
        has_host_route(&read_route_table(), host, *gateway)
    }

    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
        let entry = MacosRoute::Host { ip: host, gateway: *gateway };
        match add_marked(&entry, &["-n", "add", "-host", &host.to_string(), &gateway.to_string()]) {
            Ok(()) => Ok(entry),
            Err(RouteError::AlreadyExists) if !self.bypass_present(host, gateway) => {
                Err(RouteError::System(anyhow!("another route to VPN server {host} already exists, is another VPN connected?")))
            }
            Err(err) => Err(err),
        }
    }

    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
        let cidr_str = cidr.to_string();
        run_route(&["-n", "add", "-net", &cidr_str, "-interface", iface.name()])?;
        Ok(MacosRoute::Net {
            cidr,
            iface: iface.name().to_string(),
        })
    }

    fn route_uses_iface(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> bool {
        Command::new(ROUTE)
            .args(["-n", "get", "-net", &cidr.to_string()])
            .output()
            .is_ok_and(|out| parse_route_interface(&String::from_utf8_lossy(&out.stdout)) == Some(iface.name()))
    }

    fn block_ipv6(&self) -> Result<Vec<Self::Entry>, RouteError> {
        let mut added = Vec::new();
        for half in ["::/1", "8000::/1"] {
            let entry = MacosRoute::BlockedV6(half);
            match add_marked(&entry, &["-n", "add", "-inet6", half, "::1", "-reject"]) {
                Ok(()) => added.push(entry),
                Err(err) => {
                    for entry in &added {
                        let _ = self.remove_route(entry);
                    }
                    return Err(err);
                }
            }
        }
        Ok(added)
    }

    fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
        let removed = match entry {
            MacosRoute::Host { ip, gateway } => run_route(&["-n", "delete", "-host", &ip.to_string(), &gateway.to_string()]),
            MacosRoute::Net { cidr, iface } => run_route(&["-n", "delete", "-net", &cidr.to_string(), "-interface", iface]),
            MacosRoute::BlockedV6(half) => run_route(&["-n", "delete", "-inet6", half, "::1"]),
        };
        if let Some(marker) = marker_path(entry) {
            let _ = fs::remove_file(marker);
        }
        Ok(removed?)
    }
}

/// Lists routes that outlive the tunnel interface, so a restarted helper can remove those of a killed one; a reboot clears both
const MARKER_DIR: &str = "/var/run/wisp-routes";
const V6_HALVES: [(&str, &str); 2] = [("ipv6-low", "::/1"), ("ipv6-high", "8000::/1")];

fn marker_path(entry: &MacosRoute) -> Option<PathBuf> {
    let name = match entry {
        MacosRoute::Host { ip, .. } => ip.to_string(),
        MacosRoute::Net { .. } => return None,
        MacosRoute::BlockedV6(half) => V6_HALVES.iter().find(|(_, route)| route == half)?.0.to_string(),
    };
    Some(Path::new(MARKER_DIR).join(name))
}

/// Adds a route and records it as ours; the record is written first so that a kill in between cannot leave an unknown route
fn add_marked(entry: &MacosRoute, args: &[&str]) -> Result<(), RouteError> {
    let marker = marker_path(entry);
    if let Some(marker) = &marker
        && let Err(err) = fs::create_dir_all(MARKER_DIR).and_then(|()| fs::write(marker, ""))
    {
        log::warn!("failed to record a route for cleanup: {err}");
    }
    run_route(args).inspect_err(|_| {
        if let Some(marker) = &marker {
            let _ = fs::remove_file(marker);
        }
    })
}

/// Removes routes left behind by a helper that was killed; call before any session starts
pub(crate) fn remove_stale() {
    let Ok(markers) = fs::read_dir(MARKER_DIR) else {
        return;
    };
    for marker in markers.flatten() {
        let name = marker.file_name().to_string_lossy().into_owned();
        let removed = if let Some((_, half)) = V6_HALVES.iter().find(|(key, _)| *key == name) {
            run_route(&["-n", "delete", "-inet6", half, "::1"])
        } else if name.parse::<Ipv4Addr>().is_ok() {
            run_route(&["-n", "delete", "-host", &name])
        } else {
            continue;
        };
        log::info!("removed a route left by an earlier run, route={name}, ok={}", removed.is_ok());
        let _ = fs::remove_file(marker.path());
    }
}

fn run_route(args: &[&str]) -> Result<(), RouteError> {
    let output = Command::new(ROUTE).args(args).output().context("failed to execute macOS route").map_err(RouteError::System)?;
    check_route_output(output.status.success(), &String::from_utf8_lossy(&output.stderr)).map_err(|err| match err {
        RouteError::System(err) => RouteError::System(err.context(format!("macOS route {args:?} failed ({})", output.status))),
        exists => exists,
    })
}

/// `route` exits 0 even when the kernel refuses the change, and only reports it on stderr
fn check_route_output(success: bool, stderr: &str) -> Result<(), RouteError> {
    let stderr = stderr.trim();
    if success && stderr.is_empty() {
        Ok(())
    } else if stderr.contains("File exists") {
        Err(RouteError::AlreadyExists)
    } else {
        Err(RouteError::System(anyhow!("{stderr}")))
    }
}

fn read_route_table() -> String {
    let output = Command::new("/usr/sbin/netstat").args(["-nr", "-f", "inet"]).output();
    output.map(|out| String::from_utf8_lossy(&out.stdout).into_owned()).unwrap_or_default()
}

fn has_host_route(table: &str, host: Ipv4Addr, gateway: Ipv4Addr) -> bool {
    table.lines().any(|line| {
        let mut columns = line.split_whitespace();
        let destination = columns.next().map(|dest| dest.trim_end_matches("/32"));
        destination.and_then(|dest| dest.parse().ok()) == Some(host) && columns.next().and_then(|gw| gw.parse().ok()) == Some(gateway)
    })
}

/// Reads the primary (first listed) default route from `netstat -nr -f inet`
fn parse_default_gateway(stdout: &str) -> Option<Ipv4Addr> {
    let line = stdout.lines().find(|line| line.starts_with("default "))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn parse_route_interface(stdout: &str) -> Option<&str> {
    stdout.lines().find_map(|line| line.trim().strip_prefix("interface:")).map(str::trim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_macos_default_gateway() {
        let sample = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun9              UScg                utun9
default            10.2.3.1           UGScg                 en7
default            10.9.9.1           UGScIg                en1
";
        assert_eq!(parse_default_gateway(sample), Some(Ipv4Addr::new(10, 2, 3, 1)));
        assert_eq!(parse_default_gateway("default            link#6             UCSg    en0\n"), None);
        assert_eq!(parse_default_gateway(""), None);
    }

    #[test]
    fn test_parse_route_interface() {
        assert_eq!(parse_route_interface("   route to: 10.0.0.0\n  interface: utun9\n      flags: <UP>\n"), Some("utun9"));
        assert_eq!(parse_route_interface(""), None);
    }

    #[test]
    fn test_route_failure_with_exit_code_zero_is_an_error() {
        assert!(check_route_output(true, "").is_ok());
        assert!(matches!(check_route_output(true, "route: writing to routing socket: File exists\n"), Err(RouteError::AlreadyExists)));
        assert!(matches!(check_route_output(true, "route: writing to routing socket: not in table\n"), Err(RouteError::System(_))));
        assert!(matches!(check_route_output(false, ""), Err(RouteError::System(_))));
    }

    #[test]
    fn test_has_host_route() {
        let table = "default 10.2.3.1 UGScg en7\n203.0.113.9 10.2.3.1 UGHS en7\n203.0.113.10/32 10.2.3.1 UGSc en7\n";
        let gateway = Ipv4Addr::new(10, 2, 3, 1);
        assert!(has_host_route(table, Ipv4Addr::new(203, 0, 113, 9), gateway));
        assert!(has_host_route(table, Ipv4Addr::new(203, 0, 113, 10), gateway));
        assert!(!has_host_route(table, Ipv4Addr::new(203, 0, 113, 9), Ipv4Addr::new(10, 2, 3, 2)));
        assert!(!has_host_route(table, Ipv4Addr::new(203, 0, 113, 1), gateway));
    }
}

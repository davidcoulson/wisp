//! Applies the `DNS =` setting of a profile while its tunnel is up

use std::net::Ipv4Addr;

use anyhow::Result;
#[cfg(any(target_os = "macos", test))]
use wisp_helper_ctl::DnsSettings;

/// DNS override owned by a tunnel session, removed on [`Drop`]
pub(super) struct TunnelDns {
    #[cfg(target_os = "macos")]
    service: String,
}

impl TunnelDns {
    /// Makes `dns` the resolver for all names, or only for the domains in it that are marked with `~`
    #[cfg(target_os = "macos")]
    pub(super) fn apply(iface: &str, address: Ipv4Addr, dns: &[String]) -> Result<Option<Self>> {
        let service = format!("{SERVICE_PREFIX}{iface}");
        let Some(script) = build_script(&service, iface, address, dns)? else {
            return Ok(None);
        };
        // Built first so a half-applied override is removed as well
        let applied = Self { service };
        scutil(&script)?;
        log::info!("tunnel DNS applied, iface={iface}");
        Ok(Some(applied))
    }

    // shortcut: DNS is only applied on macOS, add resolvectl/netsh when the other platforms are used
    #[cfg(not(target_os = "macos"))]
    pub(super) fn apply(_iface: &str, _address: Ipv4Addr, dns: &[String]) -> Result<Option<Self>> {
        if !dns.is_empty() {
            log::warn!("the DNS setting of this profile is not applied on this platform");
        }
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
impl Drop for TunnelDns {
    fn drop(&mut self) {
        let service = &self.service;
        if let Err(err) = scutil(&format!("remove State:/Network/Service/{service}/DNS\nremove State:/Network/Service/{service}/IPv4\nquit\n")) {
            log::warn!("failed to remove tunnel DNS: {err:#}");
        }
    }
}

#[cfg(any(target_os = "macos", test))]
const SERVICE_PREFIX: &str = "wisp-";

/// Removes DNS overrides left behind by a helper that was killed; call before any session starts
#[cfg(target_os = "macos")]
pub(crate) fn remove_stale() {
    let result = scutil(&format!("list State:/Network/Service/{SERVICE_PREFIX}.*\nquit\n")).and_then(|listing| {
        let removals: String = parse_keys(&listing).map(|key| format!("remove {key}\n")).collect();
        if removals.is_empty() {
            Ok(String::new())
        } else {
            scutil(&format!("{removals}quit\n"))
        }
    });
    if let Err(err) = result {
        log::warn!("failed to remove stale tunnel DNS: {err:#}");
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn scutil(script: &str) -> Result<String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    use anyhow::Context as _;

    let mut child = Command::new("/usr/sbin/scutil").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().context("failed to run scutil")?;
    child.stdin.take().context("scutil stdin unavailable")?.write_all(script.as_bytes()).context("failed to write to scutil")?;
    let output = child.wait_with_output().context("failed to wait for scutil")?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    // scutil exits 0 even when a `set` is refused, and only prints the reason
    anyhow::ensure!(output.status.success() && !stdout.contains("Permission denied"), "scutil failed ({}): {}", output.status, stdout.trim());
    Ok(stdout)
}

#[cfg(any(target_os = "macos", test))]
fn parse_keys(listing: &str) -> impl Iterator<Item = &str> {
    listing.lines().filter_map(|line| line.split_once(" = ")).map(|(_, key)| key.trim()).filter(|key| key.starts_with("State:/Network/Service/wisp-"))
}

/// Builds the scutil commands, or `None` when there is no usable server
#[cfg(any(target_os = "macos", test))]
fn build_script(service: &str, iface: &str, address: Ipv4Addr, dns: &[String]) -> Result<Option<String>> {
    let DnsSettings { servers, search, only } = DnsSettings::parse(dns)?;
    if servers.is_empty() {
        return Ok(None);
    }

    let servers = servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
    let search = if search.is_empty() {
        String::new()
    } else {
        format!("d.add SearchDomains * {}\n", search.join(" "))
    };
    // Without NoSearch, macOS would also append the match domains to short names
    let matches = if only.is_empty() {
        String::from("d.add SupplementalMatchDomains * \"\"\n")
    } else {
        format!("d.add SupplementalMatchDomains * {}\nd.add SupplementalMatchDomainsNoSearch # 1\n", only.join(" "))
    };
    // The empty match domain makes this resolver apply to every name, and configd needs the IPv4 entry to accept the service
    Ok(Some(format!(
        "d.init\nd.add Addresses * {address}\nd.add SubnetMasks * 255.255.255.255\nd.add InterfaceName {iface}\nset State:/Network/Service/{service}/IPv4\n\
         d.init\nd.add ServerAddresses * {servers}\n{search}{matches}set State:/Network/Service/{service}/DNS\nquit\n"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_script() {
        let build = |dns: &[&str]| {
            let dns: Vec<String> = dns.iter().map(|s| s.to_string()).collect();
            build_script(&format!("{SERVICE_PREFIX}utun9"), "utun9", Ipv4Addr::new(10, 0, 0, 2), &dns)
        };

        let script = build(&["10.0.0.1", "1.1.1.1", "home.example", "fd00::1"]).unwrap().unwrap();
        assert!(script.contains("d.add ServerAddresses * 10.0.0.1 1.1.1.1\n"));
        assert!(script.contains("d.add SearchDomains * home.example\n"));
        assert!(script.contains("set State:/Network/Service/wisp-utun9/DNS\n"));
        assert!(script.contains("d.add SupplementalMatchDomains * \"\"\n"));
        assert!(!script.contains("fd00"));

        let split = build(&["10.0.0.1", "~home.example", "~lab.example"]).unwrap().unwrap();
        assert!(split.contains("d.add SupplementalMatchDomains * home.example lab.example\nd.add SupplementalMatchDomainsNoSearch # 1\nset "));
        assert!(!split.contains("SearchDomains *") && !split.contains("\"\""));

        assert!(build(&[]).unwrap().is_none());
        assert!(build(&["home.example"]).unwrap().is_none());
        assert!(build(&["1.1.1.1", "x\nremove State:/Network/Global/IPv4"]).is_err());
    }

    #[test]
    fn test_parse_keys_only_returns_own_services() {
        let listing = "  subKey [0] = State:/Network/Service/wisp-utun9/DNS\n  subKey [1] = State:/Network/Service/other/DNS\n";
        assert_eq!(parse_keys(listing).collect::<Vec<_>>(), ["State:/Network/Service/wisp-utun9/DNS"]);
    }
}

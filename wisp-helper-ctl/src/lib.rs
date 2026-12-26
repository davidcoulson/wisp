//! Control plane for the Wisp privileged helper daemon
//!
//! Encapsulates platform IPC transport, JSON-lines framing, and host background service deployment inside private modules;
//! default features build the lightweight synchronous [`Client`] and [`Daemon`], while the `server` feature exposes the async [`Server`] and [`SessionHandler`]

mod client;
mod daemon;
mod owner;
mod protocol;
#[cfg(feature = "server")]
mod server;
mod service;
mod transport;

use std::collections::BTreeMap;
#[cfg(feature = "server")]
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

pub use self::client::Client;
pub use self::daemon::{ApprovalNeeded, Cancelled, Daemon, DaemonStatus, open_approval_settings};
pub use self::owner::OwnerPrincipal;
#[cfg(feature = "server")]
pub use self::server::{Server, SessionHandler};

/// Subsystem component identifier within an active tunnel session
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TunnelComponent {
    /// WireGuard data-plane engine
    WireGuard,
    /// Embedded WebSocket tunnel forwarder
    Wstunnel,
}

/// Lifecycle state of a tunnel subsystem component
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ComponentStatus {
    /// Component is initializing
    Starting,
    /// Component is active
    Running,
    /// Component is disabled in the current mode
    Disabled,
    /// Component exited with a fatal error message
    Failed(String),
    /// Component stopped cleanly
    Stopped,
}

/// Real-time tunnel transfer rates in bytes per second
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSpeed {
    /// Upload rate in bytes per second
    pub tx_bps: u64,
    /// Download rate in bytes per second
    pub rx_bps: u64,
}

/// Point-in-time operational status of an active tunnel session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatus {
    /// Local tunnel interface IPv4 address
    pub tunnel_ip: String,
    /// Active WireGuard profile name
    pub profile_name: String,
    /// Human-readable outer transport endpoint summary
    pub endpoint_display: String,
    /// Whether WebSocket tunneling is enabled for this session
    pub wstunnel_enabled: bool,

    /// Current upload and download transfer rates
    #[serde(default)]
    pub speed: TrafficSpeed,
    /// Cumulative encrypted bytes transmitted
    pub tx_bytes: u64,
    /// Cumulative encrypted bytes received
    pub rx_bytes: u64,
    /// Elapsed seconds since the most recent completed WireGuard handshake
    pub last_handshake_secs: Option<u64>,

    /// Per-component lifecycle status map
    pub components: BTreeMap<TunnelComponent, ComponentStatus>,
}

/// One-shot notice emitted when a tunnel session ends on its own, after a failure or a host network change
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNotice {
    /// Name of the profile that was auto-disconnected
    pub profile_name: String,
    /// Diagnostic reason explaining why the session stopped
    pub reason: String,
}

/// Runtime WireGuard interface and peer specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardSpec {
    /// Display name of the active profile
    pub profile_name: String,

    /// Base64-encoded client private key
    pub private_key: String,
    /// Optional Base64-encoded pre-shared key
    pub preshared_key: Option<String>,
    /// Base64-encoded peer public key
    pub peer_public_key: String,

    /// Remote WireGuard UDP endpoint (`host:port`) for direct mode
    pub endpoint: Option<String>,

    /// Interface MTU in bytes
    pub mtu: u16,
    /// Local tunnel interface IPv4 address
    pub address: String,
    /// Local tunnel interface IPv4 subnet mask
    pub netmask: String,

    /// Optional DNS server addresses
    pub dns: Vec<String>,
    /// IPv4 CIDR routes routed through the tunnel
    pub allowed_ips: Vec<String>,
    /// Optional persistent keepalive interval in seconds
    pub persistent_keepalive: Option<u16>,
}

/// Runtime WebSocket tunnel parameters for embedded `wstunnel`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WstunnelSpec {
    /// Remote wstunnel server URL (`wss://` or `ws://`)
    pub server_url: String,
    /// HTTP Upgrade path prefix
    pub path_prefix: String,
    /// Remote WireGuard forward target (`host:port` or bare port)
    pub remote_wg_addr: String,

    /// WebSocket ping keepalive interval in seconds
    pub ping_frequency_sec: u64,
    /// Whether to strictly verify the remote server TLS certificate
    pub tls_verify_certificate: bool,
    /// Extra HTTP headers for the upgrade request, each as `Name: Value`
    #[serde(default)]
    pub http_headers: Vec<String>,
    /// Whether to use the direct WireGuard endpoint first and this tunnel only while it does not answer
    #[serde(default)]
    pub direct_first: bool,
}

/// Parsed `DNS =` setting: which servers to use, and for which names
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DnsSettings {
    pub servers: Vec<Ipv4Addr>,
    /// Domains appended to short names
    pub search: Vec<String>,
    /// The only domains sent to `servers`; empty means all names
    pub only: Vec<String>,
}

impl DnsSettings {
    /// Parses servers, search domains and `~domain` entries, which limit the servers to the listed domains
    pub fn parse(entries: &[String]) -> Result<Self> {
        let mut settings = Self::default();
        let mut split = false;
        for entry in entries.iter().map(|entry| entry.trim()).filter(|entry| !entry.is_empty()) {
            match entry.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => settings.servers.push(ip),
                // The tunnel is IPv4 only
                Ok(IpAddr::V6(_)) => {}
                // The helper writes these to the stdin of a root process, so nothing but plain host names may pass
                Err(_) => {
                    let domain = entry.strip_prefix('~').unwrap_or(entry).trim_matches('.');
                    anyhow::ensure!(
                        domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') && domain.bytes().any(|b| b.is_ascii_alphabetic()),
                        "invalid DNS entry: {entry:?}"
                    );
                    if entry.starts_with('~') {
                        split = true;
                    } else {
                        settings.search.push(domain.to_string());
                    }
                    settings.only.push(domain.to_string());
                }
            }
        }
        if !split {
            settings.only.clear();
        }
        anyhow::ensure!(!split || !settings.servers.is_empty(), "DNS for single domains needs an IPv4 DNS server");
        Ok(settings)
    }
}

/// Address whose reverse DNS name is only known inside the home or office network, where no tunnel is needed
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalHost {
    /// Address to look up
    pub ip: Ipv4Addr,
    /// Host name that the internal DNS server returns for it
    pub name: String,
}

/// Runtime launch specification for a single tunnel session, decoupled from persisted UI preferences
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSpec {
    /// WireGuard interface and peer parameters
    pub wireguard: WireGuardSpec,
    /// Optional WebSocket tunnel parameters; `None` selects direct UDP mode
    pub wstunnel: Option<WstunnelSpec>,
    /// Internal network detection; no tunnel connection is made while any of these match
    #[serde(default)]
    pub internal_hosts: Vec<InternalHost>,
}

impl Client {
    /// Creates a control client bound to the host platform IPC transport
    pub fn new() -> Self {
        Self::with_transport(transport::default_client())
    }
}

#[cfg(feature = "server")]
impl Server {
    /// Binds the host platform control transport and dispatches client requests until `shutdown` resolves
    pub async fn serve<H, F>(self, handler: H, shutdown: F) -> Result<()>
    where
        H: SessionHandler,
        F: Future<Output = ()> + Send,
    {
        let transport = transport::bind_server(self.allowed_owner())?;
        self.serve_with(transport, handler, shutdown).await
    }
}

impl SessionSpec {
    /// Validates required parameters for the selected transport mode
    pub fn validate(&self) -> Result<()> {
        self.wireguard.validate(self.wstunnel.as_ref().is_none_or(|ws| ws.direct_first))?;
        if let Some(ws) = &self.wstunnel {
            ws.validate()?;
        }
        Ok(())
    }
}

impl WireGuardSpec {
    /// Validates key presence, IPv4 addressing, CIDR routes, and direct-mode endpoint requirements
    pub fn validate(&self, direct_mode: bool) -> Result<()> {
        if self.private_key.trim().is_empty() || self.private_key.contains("REPLACE_WITH_") {
            return Err(anyhow!("missing valid wireguard client private_key"));
        }
        if self.peer_public_key.trim().is_empty() || self.peer_public_key.contains("REPLACE_WITH_") {
            return Err(anyhow!("missing valid wireguard peer_public_key"));
        }

        self.address.trim().parse::<Ipv4Addr>().with_context(|| format!("invalid wireguard tunnel IPv4 address: {}", self.address))?;
        self.netmask.trim().parse::<Ipv4Addr>().with_context(|| format!("invalid wireguard netmask: {}", self.netmask))?;

        anyhow::ensure!((576..=9000).contains(&self.mtu), "wireguard mtu out of range (576..=9000): {}", self.mtu);
        anyhow::ensure!(self.allowed_ips.iter().any(|cidr| !cidr.trim().is_empty()), "wireguard allowed_ips has no IPv4 route");

        for cidr in &self.allowed_ips {
            let trimmed = cidr.trim();
            if trimmed.is_empty() {
                continue;
            }
            Self::validate_ipv4_cidr(trimmed)?;
        }

        if direct_mode {
            let ep = self.endpoint.as_deref().map(str::trim).unwrap_or("");
            if ep.is_empty() {
                return Err(anyhow!("missing wireguard endpoint in direct UDP mode"));
            }
        }
        Ok(())
    }

    /// Validates one `address/prefix` route
    pub fn validate_ipv4_cidr(cidr: &str) -> Result<()> {
        let (ip_str, prefix_str) = cidr.split_once('/').ok_or_else(|| anyhow!("invalid IPv4 CIDR route (missing prefix): {cidr}"))?;
        ip_str.parse::<Ipv4Addr>().with_context(|| format!("invalid IPv4 address in CIDR route: {cidr}"))?;
        let prefix: u8 = prefix_str.parse().with_context(|| format!("invalid prefix length in CIDR route: {cidr}"))?;
        anyhow::ensure!(prefix <= 32, "IPv4 CIDR prefix out of range (0..=32): {cidr}");
        Ok(())
    }
}

impl WstunnelSpec {
    /// Validates server URL syntax and remote forward target format
    pub fn validate(&self) -> Result<()> {
        if self.server_url.trim().is_empty() {
            return Err(anyhow!("wstunnel enabled but server_url is empty"));
        }
        let url = Url::parse(self.server_url.trim()).with_context(|| format!("invalid wstunnel server_url: {}", self.server_url))?;
        // wstunnel panics on any other scheme
        anyhow::ensure!(matches!(url.scheme(), "ws" | "wss" | "http" | "https" | "wts"), "unsupported wstunnel server_url scheme: {}", url.scheme());
        anyhow::ensure!(url.host_str().is_some_and(|host| !host.is_empty()), "wstunnel server_url has no host");
        self.parse_remote_target()?;
        let headers = self.parse_http_headers()?;
        anyhow::ensure!(headers.is_empty() || !matches!(url.scheme(), "ws" | "http"), "custom HTTP headers need an encrypted server_url (wss:// or https://)");
        anyhow::ensure!(
            headers.is_empty() || self.tls_verify_certificate,
            "custom HTTP headers need TLS certificate verification, or anyone in between could read them"
        );
        Ok(())
    }

    /// Splits `http_headers` into name and value pairs; errors never contain the value, which is usually a secret
    pub fn parse_http_headers(&self) -> Result<Vec<(&str, &str)>> {
        self.http_headers
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                let (name, value) = raw.split_once(':').ok_or_else(|| anyhow!("HTTP header {} is not in the form Name: Value", index + 1))?;
                let (name, value) = (name.trim(), value.trim());
                let valid_name = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`~".contains(&b));
                anyhow::ensure!(valid_name, "HTTP header {} has an invalid name", index + 1);
                anyhow::ensure!(!value.is_empty() && value.bytes().all(|b| (b' '..=b'~').contains(&b)), "HTTP header {name} has an empty or invalid value");
                Ok((name, value))
            })
            .collect()
    }

    /// Parses `remote_wg_addr` into a host and port tuple, expanding bare ports to `127.0.0.1`
    pub fn parse_remote_target(&self) -> Result<(Host<String>, u16)> {
        let raw = self.remote_wg_addr.trim();
        if raw.is_empty() {
            return Ok((Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), 51820));
        }
        if let Ok(port_only) = raw.parse::<u16>() {
            return Ok((Host::Ipv4(Ipv4Addr::new(127, 0, 0, 1)), port_only));
        }

        let (host_part, port_str) = raw.rsplit_once(':').ok_or_else(|| anyhow!("invalid remote_wg_addr format (expected host:port): {raw}"))?;
        let port: u16 = port_str.trim().parse().with_context(|| format!("invalid remote_wg_addr port: {port_str}"))?;
        let host = Host::parse(host_part.trim()).with_context(|| format!("invalid remote_wg_addr host: {host_part}"))?;
        Ok((host, port))
    }
}

impl FromStr for InternalHost {
    type Err = anyhow::Error;

    /// Parses `<IPv4 address> <host name>`
    fn from_str(raw: &str) -> Result<Self> {
        let (ip, name) =
            raw.trim().split_once(char::is_whitespace).ok_or_else(|| anyhow!("internal host is not in the form <IPv4 address> <host name>: {raw}"))?;
        let ip = ip.parse().with_context(|| format!("invalid internal host IPv4 address: {ip}"))?;
        let name = name.trim().trim_end_matches('.');
        let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
        anyhow::ensure!(valid, "invalid internal host name: {name}");
        Ok(Self { ip, name: name.to_string() })
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wstunnel_validate_scheme_and_headers() {
        let spec = |url: &str, headers: &[&str]| WstunnelSpec {
            server_url: url.into(),
            path_prefix: "v1".into(),
            remote_wg_addr: "51820".into(),
            ping_frequency_sec: 20,
            tls_verify_certificate: true,
            http_headers: headers.iter().map(|h| h.to_string()).collect(),
            direct_first: false,
        };
        let good = spec("wss://vpn.example.com", &["CF-Access-Client-Id: abc.access", "X-Url: https://a:1"]);
        good.validate().unwrap();
        let unverified = WstunnelSpec {
            tls_verify_certificate: false,
            ..good.clone()
        };
        assert!(unverified.validate().is_err());
        assert_eq!(good.parse_http_headers().unwrap(), [("CF-Access-Client-Id", "abc.access"), ("X-Url", "https://a:1")]);

        assert!(spec("ftp://vpn.example.com", &[]).validate().is_err());
        assert!(spec("ws://vpn.example.com", &[]).validate().is_ok());
        assert!(spec("ws://vpn.example.com", &["X-Token: hunter2"]).validate().is_err());
        for bad in ["hunter2", "X Token: hunter2", "X-Token: hunter2\r\nX-Other: 1", "X-Token:"] {
            let err = format!("{:#}", spec("wss://vpn.example.com", &[bad]).validate().unwrap_err());
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    fn sample_wg_spec() -> WireGuardSpec {
        WireGuardSpec {
            profile_name: String::from("test"),
            private_key: String::from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            preshared_key: None,
            peer_public_key: String::from("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="),
            endpoint: Some(String::from("example.com:51820")),
            mtu: 1280,
            address: String::from("10.0.0.2"),
            netmask: String::from("255.255.255.0"),
            dns: Vec::new(),
            allowed_ips: vec![String::from("0.0.0.0/0"), String::from("192.168.1.0/24")],
            persistent_keepalive: Some(25),
        }
    }

    #[test]
    fn test_internal_host_parsing() {
        let host: InternalHost = " 10.2.0.1  gw.example.com. ".parse().unwrap();
        assert_eq!((host.ip, host.name.as_str()), (Ipv4Addr::new(10, 2, 0, 1), "gw.example.com"));
        for bad in ["10.2.0.1", "gw.example.com 10.2.0.1", "10.2.0.1 a b", "10.2.0.1 ."] {
            assert!(bad.parse::<InternalHost>().is_err(), "{bad}");
        }
    }

    #[test]
    fn test_wireguard_spec_validation() {
        assert!(sample_wg_spec().validate(true).is_ok());

        let mut bad_ip = sample_wg_spec();
        bad_ip.address = String::from("not-an-ip");
        assert!(bad_ip.validate(true).is_err());

        let mut bad_cidr = sample_wg_spec();
        bad_cidr.allowed_ips = vec![String::from("-host")];
        assert!(bad_cidr.validate(true).is_err());

        let mut bad_prefix = sample_wg_spec();
        bad_prefix.allowed_ips = vec![String::from("10.0.0.0/33")];
        assert!(bad_prefix.validate(true).is_err());
    }

    #[test]
    fn test_dns_settings() {
        let parse = |list: &[&str]| DnsSettings::parse(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>());

        let all = parse(&["10.0.0.1", "home.example", "fd00::1"]).unwrap();
        assert_eq!(all.servers, [Ipv4Addr::new(10, 0, 0, 1)]);
        assert_eq!(all.search, ["home.example"]);
        assert!(all.only.is_empty());

        let split = parse(&["10.0.0.1", "~home.example", "lab.example", "~2.10.in-addr.arpa."]).unwrap();
        assert_eq!(split.search, ["lab.example"]);
        assert_eq!(split.only, ["home.example", "lab.example", "2.10.in-addr.arpa"]);

        for bad in [
            &["~home.example"][..],
            &["10.0.0.1", "~"],
            &["10.0.0"],
            &["10.0.0.1", "~a b"],
            &["10.0.0.1", "x\nremove State:/Network/Global/IPv4"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}

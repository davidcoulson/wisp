//! Pure desktop configuration domain models, `.conf` parsing, validation, and runtime spec conversion

use std::net::Ipv4Addr;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use wisp_helper_ctl::{DnsSettings, InternalHost, SessionSpec, WireGuardSpec, WstunnelSpec};

const DEFAULT_MTU: u16 = 1280;
const DEFAULT_PING_FREQ_SECS: u64 = 20;
const DEFAULT_KEEPALIVE_SECS: u16 = 25;

/// Strategy when importing a tunnel profile whose name already exists
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportConflictPolicy {
    /// Return a conflict outcome without modifying existing profiles
    Reject,
    /// Overwrite the existing profile on disk
    Overwrite,
    /// Keep both by appending `-2`, `-3`, ... until unique
    Rename,
}

/// User interface language preference
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Language {
    /// Follow host operating system locale
    #[default]
    Auto,
    /// Simplified Chinese
    ZhCn,
    /// English
    En,
}

/// Persisted WireGuard profile settings retaining TOML defaults for backward compatibility
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    /// Profile display name
    #[serde(default = "default_profile_name")]
    pub name: String,

    /// Base64-encoded client private key
    pub private_key: String,
    /// Optional Base64-encoded pre-shared key
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// Base64-encoded peer public key
    pub peer_public_key: String,

    /// Remote WireGuard UDP endpoint (`host:port`) for direct mode
    #[serde(default)]
    pub endpoint: Option<String>,

    /// Interface MTU in bytes
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Local TUN IPv4 address
    pub address: String,
    /// Local TUN IPv4 subnet mask
    #[serde(default = "default_netmask")]
    pub netmask: String,

    /// Optional DNS server addresses
    #[serde(default)]
    pub dns: Vec<String>,
    /// IPv4 CIDR routes routed through the tunnel
    pub allowed_ips: Vec<String>,
    /// Optional persistent keepalive interval in seconds
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: Option<u16>,
}

/// Persisted WebSocket tunnel settings stored independently from runtime launch specs
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WstunnelConfig {
    /// Whether WebSocket tunneling is enabled
    #[serde(default)]
    pub enabled: bool,

    /// Remote wstunnel server URL (`wss://` or `ws://`)
    #[serde(default = "default_server_url")]
    pub server_url: String,
    /// HTTP Upgrade path prefix
    #[serde(default = "default_path_prefix")]
    pub path_prefix: String,
    /// Remote WireGuard forward target (`host:port` or bare port)
    #[serde(default = "default_remote_wg_addr")]
    pub remote_wg_addr: String,

    /// WebSocket ping keepalive interval in seconds
    #[serde(default = "default_ping_freq")]
    pub ping_frequency_sec: u64,
    /// Whether to strictly verify the remote server TLS certificate
    #[serde(default = "default_tls_verify")]
    pub tls_verify_certificate: bool,
    /// Extra HTTP headers for the upgrade request, each as `Name: Value`
    #[serde(default)]
    pub http_headers: Vec<String>,
    /// Whether to use the direct endpoint first and this tunnel only while it does not answer
    #[serde(default)]
    pub direct_first: bool,
}

/// Unvalidated tunnel form input awaiting normalization and validation
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDraft {
    pub name: String,
    pub private_key: String,
    pub peer_public_key: String,
    /// Empty for none
    pub preshared_key: String,
    /// `host:port`, empty for none
    pub endpoint: String,
    /// Interface address with its prefix, such as `10.0.0.2/32`
    pub address: String,
    pub mtu: String,
    /// Seconds, `0` for off
    pub keepalive: String,
    /// Seconds between WebSocket pings, empty keeps the saved value
    pub ping_frequency: String,
    /// Address and expected reverse DNS name of each internal network check
    pub internal_hosts: Vec<(String, String)>,
    /// IPv4 CIDR routes separated by commas or spaces
    pub allowed_ips: String,
    /// DNS servers, search domains and `~domain` entries separated by commas or spaces
    pub dns: String,
    pub auto_connect: bool,

    pub enabled: bool,

    pub server_url: String,
    pub path_prefix: String,
    pub remote_wg_addr: String,
    /// `Name: Value` pairs separated by `|`
    pub http_headers: String,

    pub tls_verify_certificate: bool,
    pub direct_first: bool,
}

/// Application-wide preferences persisted in `config.toml`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// User interface language preference
    #[serde(default)]
    pub language: Language,
    /// Whether live transfer speeds are shown next to the status bar icon
    #[serde(default = "default_show_speed_in_bar")]
    pub show_speed_in_bar: bool,
    /// Tunnel the user connected last
    #[serde(default)]
    pub last_tunnel: Option<String>,
    /// Whether a newer release is looked for once a day
    #[serde(default = "default_check_for_updates")]
    pub check_for_updates: bool,
    /// Release the user said no to, which the daily check does not mention again
    #[serde(default)]
    pub declined_update: Option<String>,
    /// Tunnels that ran when an update restarted the app, to connect again once the helper is ready
    #[serde(default)]
    pub reconnect: Vec<String>,
}

/// Single tunnel profile binding one WireGuard interface to its paired WebSocket tunnel
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelProfile {
    /// Paired WebSocket tunnel settings for this profile
    #[serde(default)]
    pub wstunnel: WstunnelConfig,
    /// WireGuard interface and peer settings
    pub wireguard: WireGuardConfig,
    /// Internal network detection; the tunnel stays off while any of these match
    #[serde(default)]
    pub internal_hosts: Vec<InternalHost>,
    /// Whether the app keeps this tunnel connected on its own
    #[serde(default)]
    pub auto_connect: bool,
}

/// Result of attempting to import a tunnel profile file
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    /// Profile was imported and persisted
    Imported(Box<TunnelProfile>),
    /// A profile with `existing_name` already exists; `suggested_name` is the next available suffixed name
    Conflict { existing_name: String, suggested_name: String },
}

impl TunnelProfile {
    /// Returns the profile display name
    pub fn name(&self) -> &str {
        &self.wireguard.name
    }

    /// Returns whether both WireGuard keys are populated with non-placeholder values
    pub fn has_valid_keys(&self) -> bool {
        !self.wireguard.private_key.trim().is_empty()
            && !self.wireguard.private_key.contains("REPLACE_WITH_")
            && !self.wireguard.peer_public_key.trim().is_empty()
            && !self.wireguard.peer_public_key.contains("REPLACE_WITH_")
    }

    /// Validates `draft` and applies it to this profile, which stays unchanged on an error
    pub fn apply_draft(&mut self, draft: ProfileDraft) -> Result<()> {
        let split = |list: &str| -> Vec<String> { list.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect() };
        let allowed_ips = split(&draft.allowed_ips);
        anyhow::ensure!(!allowed_ips.is_empty(), "AllowedIPs needs at least one IPv4 route");
        for cidr in &allowed_ips {
            WireGuardSpec::validate_ipv4_cidr(cidr)?;
        }
        let dns = split(&draft.dns);
        DnsSettings::parse(&dns)?;
        let auto_connect = draft.auto_connect;

        let name = draft.name.trim().to_owned();
        anyhow::ensure!(!name.is_empty(), "a tunnel needs a name");
        for (what, key, required) in [
            ("private", &draft.private_key, true),
            ("public", &draft.peer_public_key, true),
            ("preshared", &draft.preshared_key, false),
        ] {
            anyhow::ensure!(is_wireguard_key(key.trim()) || (!required && key.trim().is_empty()), "the {what} key is not a WireGuard key");
        }
        let (mut address, mut netmask) = (String::new(), String::new());
        if draft.address.contains('/') {
            parse_interface_address(&draft.address, &mut address, &mut netmask)?;
        }
        anyhow::ensure!(!address.is_empty(), "the address needs an IPv4 address with a prefix, like 10.0.0.2/32");
        let endpoint = Some(draft.endpoint.trim().to_owned()).filter(|endpoint| !endpoint.is_empty());
        if let Some(endpoint) = &endpoint {
            let port = endpoint.rsplit_once(':').and_then(|(host, port)| port.parse::<u16>().ok().filter(|_| !host.is_empty()));
            anyhow::ensure!(port.is_some(), "the endpoint needs a port, like vpn.example.com:51820");
        }
        anyhow::ensure!(endpoint.is_some() || draft.enabled, "an endpoint is needed while WebSocket is off");
        let mtu = draft.mtu.trim().parse::<u16>().ok().filter(|mtu| (576..=9000).contains(mtu)).context("the MTU is a number from 576 to 9000")?;
        let keepalive = draft.keepalive.trim().parse::<u16>().ok().context("the keepalive is a number of seconds, or 0 for off")?;
        let internal_hosts =
            draft.internal_hosts.iter().map(|(ip, name)| format!("{} {}", ip.trim(), name.trim()).parse()).collect::<Result<Vec<InternalHost>>>()?;

        let (private_key, peer_public_key, preshared_key) =
            (draft.private_key.trim().to_owned(), draft.peer_public_key.trim().to_owned(), draft.preshared_key.trim().to_owned());
        // Without an endpoint there is no direct connection to try first, and the helper would refuse the tunnel
        let direct_first = draft.direct_first && endpoint.is_some();
        self.wstunnel.apply_draft(ProfileDraft { direct_first, ..draft })?;
        self.wireguard.name = name;
        self.wireguard.private_key = private_key;
        self.wireguard.peer_public_key = peer_public_key;
        self.wireguard.preshared_key = Some(preshared_key).filter(|key| !key.is_empty());
        self.wireguard.endpoint = endpoint;
        self.wireguard.address = address;
        self.wireguard.netmask = netmask;
        self.wireguard.mtu = mtu;
        // An explicit 0 is kept, because a missing value loads as the default
        self.wireguard.persistent_keepalive = Some(keepalive);
        self.internal_hosts = internal_hosts;
        self.wireguard.allowed_ips = allowed_ips;
        self.wireguard.dns = dns;
        self.auto_connect = auto_connect;
        Ok(())
    }

    /// Writes the tunnel as standard WireGuard `.conf` text, with the WebSocket settings as the comments that [`Self::from_wg_conf`] reads
    pub fn to_wg_conf(&self) -> Result<String> {
        use std::fmt::Write as _;
        let (wg, ws) = (&self.wireguard, &self.wstunnel);
        // A line break inside a value, as an imported TOML file may hold, would add lines of its own to the file
        let texts = [
            &wg.private_key,
            &wg.peer_public_key,
            &wg.address,
            &wg.netmask,
            &ws.server_url,
            &ws.path_prefix,
            &ws.remote_wg_addr,
        ];
        let options = wg.preshared_key.iter().chain(&wg.endpoint);
        let lists = wg.dns.iter().chain(&wg.allowed_ips).chain(&ws.http_headers).chain(self.internal_hosts.iter().map(|host| &host.name));
        for text in texts.into_iter().chain(options).chain(lists) {
            anyhow::ensure!(!text.chars().any(char::is_control), "a setting of this tunnel contains a line break or control character");
        }
        let prefix = wg.netmask.parse::<Ipv4Addr>().map_or(32, |mask| u32::from(mask).count_ones());
        let mut conf = format!("[Interface]\nPrivateKey = {}\nAddress = {}/{prefix}\n", wg.private_key, wg.address);
        if !wg.dns.is_empty() {
            let _ = writeln!(conf, "DNS = {}", wg.dns.join(", "));
        }
        let _ = writeln!(conf, "MTU = {}", wg.mtu);
        for host in &self.internal_hosts {
            let _ = writeln!(conf, "# internal_host = {} {}", host.ip, host.name);
        }
        if ws.enabled || !ws.server_url.is_empty() {
            let _ =
                writeln!(conf, "# wstunnel_url = {}\n# wstunnel_prefix = {}\n# wstunnel_remote_addr = {}", ws.server_url, ws.path_prefix, ws.remote_wg_addr);
            let _ = writeln!(
                conf,
                "# wstunnel_enabled = {}\n# wstunnel_tls_verify = {}\n# wstunnel_failover = {}",
                ws.enabled, ws.tls_verify_certificate, ws.direct_first
            );
            let _ = writeln!(conf, "# wstunnel_ping = {}", ws.ping_frequency_sec);
            for header in &ws.http_headers {
                let _ = writeln!(conf, "# wstunnel_header = {header}");
            }
        }
        let _ = writeln!(conf, "\n[Peer]\nPublicKey = {}", wg.peer_public_key);
        if let Some(key) = &wg.preshared_key {
            let _ = writeln!(conf, "PresharedKey = {key}");
        }
        if let Some(endpoint) = &wg.endpoint {
            let _ = writeln!(conf, "Endpoint = {endpoint}");
        }
        let _ = writeln!(conf, "AllowedIPs = {}\nPersistentKeepalive = {}", wg.allowed_ips.join(", "), wg.persistent_keepalive.unwrap_or_default());
        Ok(conf)
    }

    /// Parses standard WireGuard `.conf` text (plus optional `# wstunnel_*` comments) into a [`TunnelProfile`]
    pub fn from_wg_conf(conf_text: &str, profile_name: &str, existing_ws: Option<WstunnelConfig>) -> Result<Self> {
        let mut section = "";
        let mut private_key = String::new();
        let mut peer_public_key = String::new();
        let mut preshared_key: Option<String> = None;
        let mut endpoint: Option<String> = None;
        let mut address = String::new();
        let mut netmask = default_netmask();
        let mut mtu = DEFAULT_MTU;
        let mut persistent_keepalive = default_keepalive();
        let mut allowed_ips: Vec<String> = Vec::new();
        let mut dns: Vec<String> = Vec::new();
        let mut ws = existing_ws.unwrap_or_default();
        let mut remote_addr_set = false;
        let mut internal_hosts = Vec::new();
        let mut peers = 0;

        for raw_line in conf_text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(comment) = trimmed.strip_prefix('#').or_else(|| trimmed.strip_prefix(';')) {
                remote_addr_set |= apply_ws_comment(&mut ws, comment);
                if let Some((key, value)) = comment.split_once('=')
                    && key.trim().eq_ignore_ascii_case("internal_host")
                {
                    internal_hosts.push(value.parse()?);
                }
                continue;
            }

            let line = trimmed.split('#').next().unwrap_or(trimmed).trim();
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                peers += usize::from(section.eq_ignore_ascii_case("Peer"));
                anyhow::ensure!(peers <= 1, "wireguard configs with more than one [Peer] are not supported");
                continue;
            }

            let Some((raw_k, raw_v)) = line.split_once('=') else {
                continue;
            };
            let k = raw_k.trim().to_ascii_lowercase();
            let v = raw_v.trim();

            if section.eq_ignore_ascii_case("Interface") {
                match k.as_str() {
                    "privatekey" => private_key = v.to_string(),
                    "address" => parse_interface_address(v, &mut address, &mut netmask)?,
                    "mtu" => mtu = v.parse().with_context(|| format!("invalid MTU: {v}"))?,
                    "dns" => dns.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
                    _ => {}
                }
                continue;
            }

            if section.eq_ignore_ascii_case("Peer") {
                match k.as_str() {
                    "publickey" => peer_public_key = v.to_string(),
                    "presharedkey" if !v.is_empty() => preshared_key = Some(v.to_string()),
                    "endpoint" if !v.is_empty() => {
                        endpoint = Some(v.to_string());
                        if let Some((_, port_str)) = v.rsplit_once(':')
                            && let Ok(port) = port_str.parse::<u16>()
                            && !remote_addr_set
                            && ws.remote_wg_addr.starts_with("127.0.0.1:")
                        {
                            ws.remote_wg_addr = format!("127.0.0.1:{port}");
                        }
                    }
                    "allowedips" => {
                        for cidr in v.split(',') {
                            let cidr = cidr.trim();
                            if !cidr.is_empty() && !cidr.contains(':') {
                                allowed_ips.push(cidr.to_string());
                            }
                        }
                    }
                    "persistentkeepalive" => {
                        // An explicit 0 is kept, because a missing value loads as the default
                        persistent_keepalive = Some(if v.eq_ignore_ascii_case("off") {
                            0
                        } else {
                            v.parse().with_context(|| format!("invalid PersistentKeepalive: {v}"))?
                        });
                    }
                    _ => {}
                }
            }
        }

        if private_key.is_empty() {
            return Err(anyhow!("missing [Interface] PrivateKey in wireguard config"));
        }
        if peer_public_key.is_empty() {
            return Err(anyhow!("missing [Peer] PublicKey in wireguard config"));
        }
        if address.is_empty() {
            return Err(anyhow!("missing IPv4 [Interface] Address in wireguard config"));
        }
        if allowed_ips.is_empty() {
            return Err(anyhow!("missing IPv4 [Peer] AllowedIPs in wireguard config"));
        }

        Ok(Self {
            internal_hosts,
            auto_connect: false,
            wstunnel: ws,
            wireguard: WireGuardConfig {
                mtu,
                dns,
                address,
                netmask,
                endpoint,
                allowed_ips,
                private_key,
                preshared_key,
                peer_public_key,
                persistent_keepalive,
                name: profile_name.to_string(),
            },
        })
    }
}

impl WstunnelConfig {
    /// Normalizes and validates `draft`, preserving `ping_frequency_sec`; only validates remote URL when `enabled`
    pub fn apply_draft(&mut self, draft: ProfileDraft) -> Result<()> {
        let server_url = draft.server_url.trim().to_string();
        if draft.enabled && server_url.is_empty() {
            return Err(anyhow!("wstunnel server_url cannot be empty"));
        }

        let trimmed_prefix = draft.path_prefix.trim();
        let path_prefix = if trimmed_prefix.is_empty() {
            self.path_prefix.clone()
        } else {
            trimmed_prefix.to_string()
        };

        let trimmed_remote = draft.remote_wg_addr.trim();
        let remote_wg_addr = if trimmed_remote.is_empty() {
            self.remote_wg_addr.clone()
        } else if let Ok(port_only) = trimmed_remote.parse::<u16>() {
            format!("127.0.0.1:{port_only}")
        } else {
            trimmed_remote.to_string()
        };

        let ping_frequency_sec = match draft.ping_frequency.trim() {
            "" => self.ping_frequency_sec,
            raw => raw.parse().ok().context("the ping interval is a number of seconds")?,
        };

        let candidate = Self {
            server_url,
            path_prefix,
            remote_wg_addr,
            enabled: draft.enabled,
            ping_frequency_sec: ping_frequency_sec.max(1),
            tls_verify_certificate: draft.tls_verify_certificate,
            direct_first: draft.direct_first,
            http_headers: draft.http_headers.split('|').map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).collect(),
        };

        if candidate.enabled {
            WstunnelSpec::from(&candidate).validate()?;
        }
        *self = candidate;
        Ok(())
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: Language::default(),
            show_speed_in_bar: default_show_speed_in_bar(),
            last_tunnel: None,
            check_for_updates: default_check_for_updates(),
            declined_update: None,
            reconnect: Vec::new(),
        }
    }
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            name: default_profile_name(),
            private_key: String::new(),
            preshared_key: None,
            peer_public_key: String::new(),
            endpoint: Some(String::from("your.ddns.com:51820")),
            mtu: default_mtu(),
            address: String::from("10.0.0.2"),
            netmask: default_netmask(),
            dns: Vec::new(),
            allowed_ips: vec![String::from("10.0.0.0/24")],
            persistent_keepalive: default_keepalive(),
        }
    }
}

impl Default for WstunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_url: default_server_url(),
            path_prefix: default_path_prefix(),
            remote_wg_addr: default_remote_wg_addr(),
            ping_frequency_sec: default_ping_freq(),
            tls_verify_certificate: default_tls_verify(),
            http_headers: Vec::new(),
            direct_first: false,
        }
    }
}

impl ProfileDraft {
    /// Returns the form of a tunnel that does not exist yet, with the usual defaults and no server
    pub fn new_tunnel(name: String) -> Self {
        Self {
            name,
            mtu: DEFAULT_MTU.to_string(),
            keepalive: DEFAULT_KEEPALIVE_SECS.to_string(),
            ping_frequency: DEFAULT_PING_FREQ_SECS.to_string(),
            path_prefix: default_path_prefix(),
            remote_wg_addr: default_remote_wg_addr(),
            tls_verify_certificate: true,
            ..Self::default()
        }
    }
}

/// Returns the public key that belongs to the WireGuard private key `private_key`, or `None` if that is no key
pub fn public_key_of(private_key: &str) -> Option<String> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    let secret: [u8; 32] = engine.decode(private_key.trim()).ok()?.try_into().ok()?;
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
    Some(engine.encode(public.as_bytes()))
}

/// Makes a new WireGuard private key
pub fn new_private_key() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(x25519_dalek::StaticSecret::random().as_bytes())
}

/// Returns whether `key` has the form of a WireGuard key: 32 bytes in Base64
pub fn is_wireguard_key(key: &str) -> bool {
    use base64::Engine as _;
    // The same strict decoding as the helper, so that a key it would refuse cannot replace a working one
    key.len() == 44 && base64::engine::general_purpose::STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 32)
}

impl From<&TunnelProfile> for ProfileDraft {
    fn from(profile: &TunnelProfile) -> Self {
        let cfg = &profile.wstunnel;
        let wg = &profile.wireguard;
        let prefix = wg.netmask.parse::<Ipv4Addr>().map_or(32, |mask| u32::from(mask).count_ones());
        Self {
            name: wg.name.clone(),
            private_key: wg.private_key.clone(),
            peer_public_key: wg.peer_public_key.clone(),
            preshared_key: wg.preshared_key.clone().unwrap_or_default(),
            endpoint: wg.endpoint.clone().unwrap_or_default(),
            address: format!("{}/{prefix}", wg.address),
            mtu: wg.mtu.to_string(),
            keepalive: wg.persistent_keepalive.unwrap_or_default().to_string(),
            ping_frequency: cfg.ping_frequency_sec.to_string(),
            internal_hosts: profile.internal_hosts.iter().map(|host| (host.ip.to_string(), host.name.clone())).collect(),
            allowed_ips: profile.wireguard.allowed_ips.join(", "),
            dns: profile.wireguard.dns.join(", "),
            auto_connect: profile.auto_connect,
            enabled: cfg.enabled,
            server_url: cfg.server_url.clone(),
            path_prefix: cfg.path_prefix.clone(),
            remote_wg_addr: cfg.remote_wg_addr.clone(),
            tls_verify_certificate: cfg.tls_verify_certificate,
            direct_first: cfg.direct_first,
            http_headers: cfg.http_headers.join(" | "),
        }
    }
}

impl From<&WstunnelConfig> for WstunnelSpec {
    fn from(cfg: &WstunnelConfig) -> Self {
        Self {
            server_url: cfg.server_url.clone(),
            path_prefix: cfg.path_prefix.clone(),
            remote_wg_addr: cfg.remote_wg_addr.clone(),
            ping_frequency_sec: cfg.ping_frequency_sec,
            tls_verify_certificate: cfg.tls_verify_certificate,
            direct_first: cfg.direct_first,
            http_headers: cfg.http_headers.clone(),
        }
    }
}

impl TryFrom<&TunnelProfile> for SessionSpec {
    type Error = anyhow::Error;

    fn try_from(profile: &TunnelProfile) -> Result<Self> {
        let spec = Self {
            wireguard: WireGuardSpec {
                mtu: profile.wireguard.mtu,
                dns: profile.wireguard.dns.clone(),
                address: profile.wireguard.address.clone(),
                netmask: profile.wireguard.netmask.clone(),
                endpoint: profile.wireguard.endpoint.clone(),
                allowed_ips: profile.wireguard.allowed_ips.clone(),
                private_key: profile.wireguard.private_key.clone(),
                profile_name: profile.wireguard.name.clone(),
                preshared_key: profile.wireguard.preshared_key.clone(),
                peer_public_key: profile.wireguard.peer_public_key.clone(),
                persistent_keepalive: profile.wireguard.persistent_keepalive,
            },
            wstunnel: profile.wstunnel.enabled.then(|| WstunnelSpec::from(&profile.wstunnel)),
            internal_hosts: profile.internal_hosts.clone(),
        };
        spec.validate()?;
        Ok(spec)
    }
}

fn default_profile_name() -> String {
    String::from("default")
}

fn default_netmask() -> String {
    String::from("255.255.255.0")
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

fn default_keepalive() -> Option<u16> {
    Some(DEFAULT_KEEPALIVE_SECS)
}

fn default_remote_wg_addr() -> String {
    String::from("127.0.0.1:51820")
}

/// A made-up address that older versions wrote into every new profile
pub(crate) fn default_server_url() -> String {
    String::from("wss://your.ddns.com:8443")
}

fn default_path_prefix() -> String {
    String::from("v1")
}

fn default_ping_freq() -> u64 {
    DEFAULT_PING_FREQ_SECS
}

fn default_tls_verify() -> bool {
    true
}

fn default_check_for_updates() -> bool {
    true
}

fn default_show_speed_in_bar() -> bool {
    true
}

/// Applies one `# wstunnel_*` comment, returning whether it set the remote WireGuard address
fn apply_ws_comment(ws: &mut WstunnelConfig, comment: &str) -> bool {
    let Some((k, v)) = comment.split_once('=') else {
        return false;
    };
    let key = k.trim().to_ascii_lowercase();
    let val = v.trim().trim_matches('"');
    match key.as_str() {
        "wstunnel_url" | "wisp.wstunnel_url" => ws.server_url = val.to_string(),
        "wstunnel_prefix" | "wisp.path_prefix" => ws.path_prefix = val.to_string(),
        "wstunnel_enabled" | "wisp.wstunnel_enabled" => {
            ws.enabled = matches!(val, "true" | "1" | "yes" | "on");
        }
        "wstunnel_tls_verify" | "wisp.tls_verify_certificate" => {
            // Only an explicit "off" may disable verification, not a typo
            ws.tls_verify_certificate = !matches!(val, "false" | "0" | "no" | "off");
        }
        "wstunnel_failover" | "wisp.wstunnel_failover" => {
            ws.direct_first = matches!(val, "true" | "1" | "yes" | "on");
        }
        "wstunnel_ping" | "wisp.ping_frequency_sec" => {
            if let Ok(secs) = val.parse::<u64>() {
                ws.ping_frequency_sec = secs.max(1);
            }
        }
        "wstunnel_header" | "wisp.http_header" => {
            let name = |header: &str| header.split(':').next().unwrap_or_default().trim().to_ascii_lowercase();
            ws.http_headers.retain(|header| name(header) != name(val));
            ws.http_headers.push(val.to_string());
        }
        "wstunnel_remote_addr" | "wisp.remote_wg_addr" => {
            ws.remote_wg_addr = val.to_string();
            return true;
        }
        "wstunnel_remote_port" | "wisp.remote_wg_port" => {
            if let Ok(port) = val.parse::<u16>() {
                ws.remote_wg_addr = format!("127.0.0.1:{port}");
                return true;
            }
        }
        _ => {}
    }
    false
}

fn parse_interface_address(raw: &str, address: &mut String, netmask: &mut String) -> Result<()> {
    for part in raw.split(',') {
        let part = part.trim();
        if let Some((ip_str, prefix_str)) = part.split_once('/') {
            if ip_str.parse::<Ipv4Addr>().is_ok() {
                let prefix = prefix_str.parse::<u8>().ok().filter(|prefix| *prefix <= 32).with_context(|| format!("invalid interface address: {part}"))?;
                *address = ip_str.to_string();
                *netmask = prefix_to_netmask(prefix).to_string();
                return Ok(());
            }
        } else if part.parse::<Ipv4Addr>().is_ok() {
            *address = part.to_string();
            return Ok(());
        }
    }
    Ok(())
}

fn prefix_to_netmask(prefix: u8) -> Ipv4Addr {
    let p = prefix.min(32);
    let mask: u32 = if p == 0 { 0 } else { !0u32 << (32 - p) };
    Ipv4Addr::from(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_key_and_conf_export() {
        // RFC 7748, section 6.1
        assert_eq!(public_key_of("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=").as_deref(), Some("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="));
        assert_eq!(public_key_of("short"), None);
        let made = new_private_key();
        assert!(is_wireguard_key(&made) && public_key_of(&made).is_some() && made != new_private_key());

        let key = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
        let draft = ProfileDraft {
            private_key: key.into(),
            peer_public_key: key.into(),
            preshared_key: key.into(),
            endpoint: "vpn.example.com:51820".into(),
            address: "10.0.0.2/24".into(),
            allowed_ips: "10.0.0.0/24, 192.168.1.0/24".into(),
            dns: "10.0.0.1, ~example.com".into(),
            internal_hosts: vec![("10.0.0.1".into(), "dns.example.com".into())],
            enabled: true,
            direct_first: true,
            server_url: "wss://vpn.example.com".into(),
            http_headers: "X-One: 1 | X-Two: a:b".into(),
            keepalive: "0".into(),
            mtu: "1400".into(),
            ..ProfileDraft::new_tunnel("Home".into())
        };
        let mut profile = TunnelProfile::default();
        profile.apply_draft(draft).unwrap();
        profile.wstunnel.ping_frequency_sec = 60;
        assert_eq!(TunnelProfile::from_wg_conf(&profile.to_wg_conf().unwrap(), "Home", None).unwrap(), profile);
        assert!(profile.wstunnel.direct_first);
        let mut broken = profile.clone();
        broken.wstunnel.path_prefix = "v1\nPostUp = touch /tmp/x".into();
        assert!(broken.to_wg_conf().is_err());
        // A key of the right shape that is not valid Base64 for 32 bytes
        assert!(is_wireguard_key(key) && !is_wireguard_key(&format!("{}=", "B".repeat(43))));
        // Without WebSocket nothing about it is written
        profile.wstunnel = WstunnelConfig::default();
        profile.wstunnel.server_url.clear();
        assert!(!profile.to_wg_conf().unwrap().contains("wstunnel"));
    }

    #[test]
    fn test_from_wg_conf_standard_and_extensions() {
        let sample = r#"
# wstunnel_url = wss://tunnel.example.com:8443
# wstunnel_prefix = SecretPath99
# wstunnel_enabled = true

[Interface]
PrivateKey = Y2xpZW50X3ByaXZhdGVfa2V5XzMyX2J5dGVzX2Jhc2U2NA==
Address = 10.8.0.2/24, fd00::2/64
MTU = 1380
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = c2VydmVyX3B1YmxpY19rZXlfMzJfYnl0ZXNfYmFzZTY0
Endpoint = vpn.example.com:51820
AllowedIPs = 10.8.0.0/24, 192.168.50.0/24
PersistentKeepalive = 20
"#;
        let profile = TunnelProfile::from_wg_conf(sample, "office", None).unwrap();
        assert_eq!(profile.wireguard.name, "office");
        assert_eq!(profile.wireguard.address, "10.8.0.2");
        assert_eq!(profile.wireguard.netmask, "255.255.255.0");
        assert_eq!(profile.wireguard.mtu, 1380);
        assert_eq!(profile.wireguard.endpoint.as_deref(), Some("vpn.example.com:51820"));
        assert_eq!(profile.wireguard.allowed_ips, vec!["10.8.0.0/24", "192.168.50.0/24"]);
        assert_eq!(profile.wireguard.persistent_keepalive, Some(20));
        assert!(profile.wstunnel.enabled);
        assert_eq!(profile.wstunnel.server_url, "wss://tunnel.example.com:8443");
        assert_eq!(profile.wstunnel.path_prefix, "SecretPath99");
        assert_eq!(profile.wstunnel.remote_wg_addr, "127.0.0.1:51820");
    }

    #[test]
    fn test_from_wg_conf_rejects_what_it_cannot_represent() {
        let parse = |interface: &str, peer: &str| {
            TunnelProfile::from_wg_conf(&format!("[Interface]\nPrivateKey = k\n{interface}\n[Peer]\nPublicKey = p\n{peer}"), "t", None)
        };
        let ok = parse(
            "Address = 10.0.0.2/32\nDNS = 10.0.0.1\nDNS = home.example",
            "# wstunnel_remote_addr = 127.0.0.1:51822\n# wstunnel_tls_verify = flase\n# wstunnel_header = X-Token: a\n# wstunnel_header = x-token: b=c\nEndpoint = a.example:51820\nAllowedIPs = 10.0.0.0/24\nPersistentKeepalive = 0",
        )
        .unwrap();
        assert_eq!(ok.wireguard.dns, ["10.0.0.1", "home.example"]);
        assert_eq!(ok.wireguard.persistent_keepalive, Some(0));
        assert_eq!(ok.wstunnel.remote_wg_addr, "127.0.0.1:51822");
        assert_eq!(ok.wstunnel.http_headers, ["x-token: b=c"]);
        assert!(ok.wstunnel.tls_verify_certificate);

        assert!(!ok.wstunnel.direct_first && ok.internal_hosts.is_empty());

        let failover = parse(
            "Address = 10.0.0.2/32",
            "# internal_host = 10.0.0.1 gw.example\n# internal_host = 10.0.0.3 nas.example\n# wstunnel_failover = true\nAllowedIPs = 10.0.0.0/24",
        )
        .unwrap();
        assert!(failover.wstunnel.direct_first);
        assert_eq!(failover.internal_hosts.iter().map(|host| host.name.as_str()).collect::<Vec<_>>(), ["gw.example", "nas.example"]);
        assert!(parse("Address = 10.0.0.2/32", "# internal_host = gw.example\nAllowedIPs = 10.0.0.0/24").is_err());

        assert!(parse("Address = 10.0.0.2/32", "AllowedIPs = ::/0").is_err());
        assert!(parse("Address = 10.0.0.2/40", "AllowedIPs = 10.0.0.0/24").is_err());
        assert!(parse("Address = fd00::2/64", "AllowedIPs = 10.0.0.0/24").is_err());
        assert!(parse("Address = 10.0.0.2/32", "AllowedIPs = 10.0.0.0/24\n[Peer]\nPublicKey = q").is_err());
    }

    #[test]
    fn test_tunnel_profile_to_session_spec_conversion() {
        let sample = r#"
[Interface]
PrivateKey = Y2xpZW50X3ByaXZhdGVfa2V5XzMyX2J5dGVzX2Jhc2U2NA==
Address = 10.0.0.2/24

[Peer]
PublicKey = c2VydmVyX3B1YmxpY19rZXlfMzJfYnl0ZXNfYmFzZTY0
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
"#;
        let mut profile = TunnelProfile::from_wg_conf(sample, "home", None).unwrap();
        let direct_spec = SessionSpec::try_from(&profile).unwrap();
        assert!(direct_spec.wstunnel.is_none());
        assert_eq!(direct_spec.wireguard.profile_name, "home");

        profile.wstunnel.enabled = true;
        profile.wstunnel.server_url = String::from("wss://tunnel.example.com:443");
        let ws_spec = SessionSpec::try_from(&profile).unwrap();
        let ws = ws_spec.wstunnel.expect("expected wstunnel spec when enabled");
        assert_eq!(ws.server_url, "wss://tunnel.example.com:443");

        // Failover needs the direct endpoint as well
        profile.wstunnel.direct_first = true;
        assert!(SessionSpec::try_from(&profile).unwrap().wstunnel.unwrap().direct_first);
        profile.wireguard.endpoint = None;
        assert!(SessionSpec::try_from(&profile).is_err());
    }

    #[test]
    fn test_wstunnel_apply_draft_normalizes_bare_port_and_validates() {
        let mut ws = WstunnelConfig {
            enabled: true,
            ping_frequency_sec: 30,
            ..WstunnelConfig::default()
        };

        ws.apply_draft(ProfileDraft {
            allowed_ips: String::from("10.0.0.0/8"),
            dns: String::new(),
            auto_connect: false,
            enabled: true,
            server_url: String::from("  wss://vpn.example.com:443  "),
            path_prefix: String::from("  secret  "),
            remote_wg_addr: String::from(" 51821 "),
            http_headers: String::from(" CF-Access-Client-Id: abc | X-Two: 2 |"),
            tls_verify_certificate: true,
            direct_first: false,
            ..ProfileDraft::default()
        })
        .unwrap();

        assert!(ws.enabled);
        assert_eq!(ws.ping_frequency_sec, 30);
        assert_eq!(ws.server_url, "wss://vpn.example.com:443");
        assert_eq!(ws.path_prefix, "secret");
        assert_eq!(ws.remote_wg_addr, "127.0.0.1:51821");
        assert!(ws.tls_verify_certificate);
        assert_eq!(ws.http_headers, ["CF-Access-Client-Id: abc", "X-Two: 2"]);

        assert!(
            ws.apply_draft(ProfileDraft {
                allowed_ips: String::from("10.0.0.0/8"),
                dns: String::new(),
                auto_connect: false,
                enabled: true,
                server_url: String::from("not a url"),
                path_prefix: String::from("v1"),
                remote_wg_addr: String::from("127.0.0.1:51820"),
                http_headers: String::new(),
                tls_verify_certificate: false,
                direct_first: false,
                ..ProfileDraft::default()
            })
            .is_err()
        );
    }
}

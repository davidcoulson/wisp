//! Detects the internal network the way GlobalProtect does: only its DNS server knows the name of an internal address

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime};

use anyhow::{Result, anyhow};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use wisp_helper_ctl::InternalHost;

const ATTEMPTS: usize = 2;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
const TYPE_PTR: u16 = 12;

/// Returns whether a DNS server of the current network returns the expected name of any of `hosts`; no answer means an external network
pub(crate) async fn detect(hosts: &[InternalHost]) -> bool {
    if hosts.is_empty() {
        return false;
    }
    let (interface, servers) = system_dns_servers().unwrap_or_else(|err| {
        log::warn!("cannot read the DNS servers of this network, treating it as external: {err:#}");
        (None, Vec::new())
    });
    let servers: Vec<_> = servers.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
    let internal = any_server_matches(interface.as_deref(), &servers, hosts).await;
    log::info!("internal network check, interface={interface:?}, servers={servers:?}, internal={internal}");
    internal
}

async fn any_server_matches(interface: Option<&str>, servers: &[SocketAddr], hosts: &[InternalHost]) -> bool {
    let mut lookups = JoinSet::new();
    for &server in servers {
        for host in hosts.iter().cloned() {
            let interface = interface.map(str::to_owned);
            lookups.spawn(async move {
                reverse_lookup(interface.as_deref(), server, host.ip).await.map(|names| names.iter().any(|name| name.eq_ignore_ascii_case(&host.name)))
            });
        }
    }
    while let Some(result) = lookups.join_next().await {
        match result {
            Ok(Ok(true)) => return true,
            Ok(Err(err)) => log::debug!("reverse lookup failed: {err:#}"),
            _ => {}
        }
    }
    false
}

async fn reverse_lookup(interface: Option<&str>, server: SocketAddr, ip: Ipv4Addr) -> Result<Vec<String>> {
    let bind_ip: IpAddr = if server.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((bind_ip, 0)).await?;
    if let Some(interface) = interface {
        bind_to_interface(&socket, interface, server.is_ipv4())?;
    }
    socket.connect(server).await?;
    let id = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.subsec_nanos() as u16;
    let query = build_query(id, ip);
    let mut buf = [0u8; 1500];
    for _ in 0..ATTEMPTS {
        socket.send(&query).await?;
        let answer = tokio::time::timeout(ATTEMPT_TIMEOUT, async {
            loop {
                let n = socket.recv(&mut buf).await?;
                if let Some(names) = parse_answer(&buf[..n], id) {
                    return Ok::<_, std::io::Error>(names);
                }
            }
        });
        if let Ok(names) = answer.await {
            return Ok(names?);
        }
    }
    Err(anyhow!("no answer from {server}"))
}

/// Keeps the lookup on the physical network, since a tunnel route may cover the address of its DNS server
#[cfg(target_os = "macos")]
fn bind_to_interface(socket: &UdpSocket, interface: &str, ipv4: bool) -> Result<()> {
    use std::os::fd::AsRawFd;

    let name = std::ffi::CString::new(interface)?;
    // SAFETY: `name` is a valid C string for the whole call
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    anyhow::ensure!(index != 0, "network interface {interface} not found");
    let (level, option) = if ipv4 {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    // SAFETY: the option takes a c_uint, and `index` outlives the call
    let status = unsafe { libc::setsockopt(socket.as_raw_fd(), level, option, (&raw const index).cast(), size_of_val(&index) as libc::socklen_t) };
    anyhow::ensure!(status == 0, "failed to bind to {interface}: {}", std::io::Error::last_os_error());
    Ok(())
}

// shortcut: the other platforms do not report an interface, use SO_BINDTODEVICE or IP_UNICAST_IF when they are used
#[cfg(not(target_os = "macos"))]
fn bind_to_interface(_socket: &UdpSocket, _interface: &str, _ipv4: bool) -> Result<()> {
    Ok(())
}

fn build_query(id: u16, ip: Ipv4Addr) -> Vec<u8> {
    let mut msg = id.to_be_bytes().to_vec();
    // Recursion desired, one question
    msg.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let octets = ip.octets().into_iter().rev().map(|octet| octet.to_string());
    for label in octets.chain(["in-addr".into(), "arpa".into()]) {
        msg.push(label.len() as u8);
        msg.extend(label.as_bytes());
    }
    // End of name, type PTR, class IN
    msg.extend([0, 0, TYPE_PTR as u8, 0, 1]);
    msg
}

/// Returns the names in the answer to query `id`, none for an error such as NXDOMAIN, or `None` when `msg` is something else
fn parse_answer(msg: &[u8], id: u16) -> Option<Vec<String>> {
    if read_u16(msg, 0)? != id || msg.get(2)? & 0x80 == 0 {
        return None;
    }
    let mut names = Vec::new();
    if msg.get(3)? & 0x0f != 0 {
        return Some(names);
    }
    let mut pos = 12;
    for _ in 0..read_u16(msg, 4)? {
        pos = read_name(msg, pos)?.1 + 4;
    }
    for _ in 0..read_u16(msg, 6)? {
        pos = read_name(msg, pos)?.1;
        let data = pos + 10;
        if read_u16(msg, pos)? == TYPE_PTR {
            names.push(read_name(msg, data)?.0);
        }
        pos = data + usize::from(read_u16(msg, pos + 8)?);
    }
    Some(names)
}

fn read_u16(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
}

/// Reads the name at `pos`, following compression pointers, and returns it with the position after it
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    // A name has at most 127 labels, so more steps mean a pointer loop
    for _ in 0..255 {
        let len = usize::from(*msg.get(pos)?);
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(pos + 1)));
        }
        if len >= 0xc0 {
            end.get_or_insert(pos + 2);
            pos = usize::from(read_u16(msg, pos)? & 0x3fff);
        } else {
            labels.push(String::from_utf8_lossy(msg.get(pos + 1..pos + 1 + len)?).into_owned());
            pos += 1 + len;
        }
    }
    None
}

/// Returns the interface and the DNS servers of the primary network service, which leaves out the ones this tunnel sets
#[cfg(target_os = "macos")]
fn system_dns_servers() -> Result<(Option<String>, Vec<IpAddr>)> {
    use crate::transport::wireguard::scutil;

    let global = scutil("show State:/Network/Global/IPv4\nquit\n")?;
    let Some(service) = parse_primary_service(&global) else {
        return Ok((None, Vec::new()));
    };
    let interface = parse_value(&global, "PrimaryInterface").map(str::to_owned);
    // `Setup:` has the servers entered by hand in System Settings
    let dns = scutil(&format!("show State:/Network/Service/{service}/DNS\nshow Setup:/Network/Service/{service}/DNS\nquit\n"))?;
    Ok((interface, parse_servers(&dns)))
}

// shortcut: reads resolv.conf only, use the resolvectl link servers if Linux is used with systemd-resolved
#[cfg(target_os = "linux")]
fn system_dns_servers() -> Result<(Option<String>, Vec<IpAddr>)> {
    let conf = std::fs::read_to_string("/etc/resolv.conf")?;
    Ok((None, conf.lines().filter_map(|line| line.trim().strip_prefix("nameserver")?.trim().parse().ok()).collect()))
}

// shortcut: not implemented on Windows, use GetAdaptersAddresses when it is needed
#[cfg(target_os = "windows")]
fn system_dns_servers() -> Result<(Option<String>, Vec<IpAddr>)> {
    Err(anyhow!("internal network detection is not implemented on Windows"))
}

#[cfg(any(target_os = "macos", test))]
fn parse_primary_service(shown: &str) -> Option<&str> {
    let service = parse_value(shown, "PrimaryService")?;
    // The DNS server behind this tunnel would always report the internal network
    (!service.starts_with("wisp-")).then_some(service)
}

#[cfg(any(target_os = "macos", test))]
fn parse_value<'a>(shown: &'a str, key: &str) -> Option<&'a str> {
    shown.lines().find_map(|line| line.trim().strip_prefix(key)?.strip_prefix(" : "))
}

#[cfg(any(target_os = "macos", test))]
fn parse_servers(shown: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    let mut in_servers = false;
    for line in shown.lines().map(str::trim) {
        if line.starts_with("ServerAddresses :") {
            in_servers = true;
        } else if line == "}" {
            in_servers = false;
        } else if in_servers
            && let Some((_, value)) = line.split_once(" : ")
            && let Ok(ip) = value.parse()
            && !servers.contains(&ip)
        {
            servers.push(ip);
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);

    /// Answers `query` with a PTR record for `labels`, or NXDOMAIN when there are none
    fn answer(query: &[u8], labels: &[&str]) -> Vec<u8> {
        let mut msg = query.to_vec();
        msg[2] |= 0x80;
        if labels.is_empty() {
            msg[3] = 3;
            return msg;
        }
        msg[7] = 1;
        let mut name: Vec<u8> = labels.iter().flat_map(|label| [&[label.len() as u8], label.as_bytes()].concat()).collect();
        name.push(0);
        // Name as a pointer to the question, type PTR, class IN, TTL
        msg.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, name.len() as u8]);
        msg.extend(name);
        msg
    }

    #[test]
    fn test_query_and_answer_parsing() {
        let query = build_query(0x1234, HOST_IP);
        assert_eq!(read_name(&query, 12).unwrap().0, "1.0.2.10.in-addr.arpa");

        let good = answer(&query, &["gw", "example"]);
        assert_eq!(parse_answer(&good, 0x1234).unwrap(), ["gw.example"]);
        assert_eq!(parse_answer(&answer(&query, &[]), 0x1234).unwrap(), Vec::<String>::new());
        assert!(parse_answer(&good, 0x1235).is_none());
        assert!(parse_answer(&query, 0x1234).is_none());
        // Cut-off and looping messages must neither panic nor hang
        for len in 0..good.len() {
            assert!(parse_answer(&good[..len], 0x1234).is_none());
        }
        let mut looping = good;
        looping[12..14].copy_from_slice(&[0xc0, 12]);
        assert!(parse_answer(&looping, 0x1234).is_none());
    }

    #[tokio::test]
    async fn test_only_the_expected_name_counts_as_internal() {
        let server = |labels: &'static [&'static str]| async move {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let _ = socket.send_to(&answer(&buf[..n], labels), from).await;
                }
            });
            addr
        };
        let internal = server(&["GW", "example"]).await;
        let public = server(&[]).await;
        let other = server(&["router", "example"]).await;
        let hosts = ["nas.example", "gw.example"].map(|name| InternalHost {
            ip: HOST_IP,
            name: name.into(),
        });
        assert!(any_server_matches(None, &[public, internal], &hosts).await);
        let loopback = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
        assert!(any_server_matches(Some(loopback), &[internal], &hosts).await);
        #[cfg(target_os = "macos")]
        assert!(!any_server_matches(Some("no-such-interface"), &[internal], &hosts).await);
        assert!(!any_server_matches(None, &[public, internal], &hosts[..1]).await);
        assert!(!any_server_matches(None, &[public, other], &hosts).await);
        assert!(!any_server_matches(None, &[], &hosts).await);
    }

    #[test]
    fn test_scutil_parsing() {
        let global = "<dictionary> {\n  PrimaryInterface : en0\n  PrimaryService : gpd.pan\n  Router : 192.168.65.1\n}\n";
        assert_eq!(parse_primary_service(global), Some("gpd.pan"));
        assert_eq!(parse_value(global, "PrimaryInterface"), Some("en0"));
        assert_eq!(parse_primary_service("  PrimaryService : wisp-utun4\n"), None);
        assert_eq!(parse_primary_service("  No such key\n"), None);

        let dns = "<dictionary> {\n  SearchDomains : <array> {\n    0 : example.com\n  }\n  ServerAddresses : <array> {\n    0 : 10.2.3.1\n    1 : fe80::1%en0\n    2 : fd00::1\n  }\n  SearchOrder : 1\n}\n  No such key\n";
        assert_eq!(parse_servers(dns), ["10.2.3.1".parse::<IpAddr>().unwrap(), "fd00::1".parse().unwrap()]);
    }
}

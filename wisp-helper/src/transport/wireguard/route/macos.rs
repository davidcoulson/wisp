use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};

use anyhow::{Context, Result, anyhow};

use super::{Ipv4Cidr, RouteError, RouteTable};
use crate::transport::wireguard::tun::TunInterface;

const SOCKET_RECV_TIMEOUT_SECS: libc::time_t = 5;
const RT_MSG_BUFFER_SIZE: usize = 2048;
const SA_ALIGNMENT: usize = mem::size_of::<u32>();
const MAX_RTAX: u32 = 8;

static NEXT_SEQ: AtomicI32 = AtomicI32::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::transport::wireguard) enum Gateway {
    Ip { ip: Ipv4Addr, ifindex: u16 },
    Link { ifindex: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::transport::wireguard) struct RouteEntry {
    cidr: Ipv4Cidr,
    target: Gateway,
}

struct RouteSocket {
    fd: OwnedFd,
}

pub(in crate::transport::wireguard) struct HostRouteTable;

impl HostRouteTable {
    pub(super) fn new() -> Self {
        Self
    }
}

impl RouteTable for HostRouteTable {
    type Gateway = Gateway;
    type Entry = RouteEntry;

    fn default_gateway(&self) -> Option<Self::Gateway> {
        let sock = RouteSocket::open(true).ok()?;
        sock.get_default_gateway().ok().flatten()
    }

    fn gateway_key(gateway: &Self::Gateway) -> String {
        gateway.key()
    }

    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
        let cidr = Ipv4Cidr::new(host, 32).map_err(RouteError::System)?;
        let entry = RouteEntry { cidr, target: *gateway };
        let sock = RouteSocket::open(false).map_err(RouteError::System)?;
        sock.mutate_route(libc::RTM_ADD as u8, &entry)?;
        Ok(entry)
    }

    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
        let ifindex =
            u16::try_from(iface.index()).with_context(|| format!("macOS interface index out of u16 range: {}", iface.index())).map_err(RouteError::System)?;
        let entry = RouteEntry {
            cidr,
            target: Gateway::Link { ifindex },
        };
        let sock = RouteSocket::open(false).map_err(RouteError::System)?;
        sock.mutate_route(libc::RTM_ADD as u8, &entry)?;
        Ok(entry)
    }

    fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
        let sock = RouteSocket::open(false)?;
        sock.mutate_route(libc::RTM_DELETE as u8, entry).map_err(anyhow::Error::from)
    }
}

impl RouteSocket {
    fn open(loopback: bool) -> Result<Self> {
        // SAFETY: creating a BSD PF_ROUTE raw socket scoped to AF_INET routing messages
        let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
        if raw_fd < 0 {
            return Err(anyhow!("failed to open PF_ROUTE socket: {}", io::Error::last_os_error()));
        }

        // SAFETY: `raw_fd` is a newly created valid file descriptor owned exclusively here
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: setting FD_CLOEXEC on an exclusively owned socket descriptor
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(anyhow!("failed to set FD_CLOEXEC on PF_ROUTE socket: {}", io::Error::last_os_error()));
        }

        let timeout = libc::timeval {
            tv_sec: SOCKET_RECV_TIMEOUT_SECS,
            tv_usec: 0,
        };
        // SAFETY: `timeout` is a valid `timeval` passed to `setsockopt(SO_RCVTIMEO)`
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(anyhow!("failed to set SO_RCVTIMEO on PF_ROUTE socket: {}", io::Error::last_os_error()));
        }

        if !loopback {
            let disable: libc::c_int = 0;
            // SAFETY: `disable` is a valid `c_int` passed to `setsockopt(SO_USELOOPBACK)`
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_USELOOPBACK,
                    (&raw const disable).cast(),
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(anyhow!("failed to disable SO_USELOOPBACK on PF_ROUTE socket: {}", io::Error::last_os_error()));
            }
        }

        Ok(Self { fd })
    }

    fn get_default_gateway(&self) -> Result<Option<Gateway>> {
        // SAFETY: `getpid` is always safe to call
        let pid = unsafe { libc::getpid() };
        let seq = next_seq();
        let req = encode_default_get_message(pid, seq);

        if let Err(err) = self.write_message(&req) {
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(None);
            }
            return Err(anyhow!("PF_ROUTE RTM_GET write failed: {err}"));
        }

        let mut buf = [0u8; RT_MSG_BUFFER_SIZE];
        loop {
            let n = self.read_message(&mut buf)?;
            if let Some(gateway) = parse_get_gateway_reply(&buf[..n], pid, seq) {
                return Ok(gateway);
            }
        }
    }

    fn mutate_route(&self, msg_type: u8, entry: &RouteEntry) -> Result<(), RouteError> {
        // SAFETY: `getpid` is always safe to call
        let pid = unsafe { libc::getpid() };
        let seq = next_seq();
        let msg = entry.encode_message(msg_type, pid, seq);

        match self.write_message(&msg) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Err(RouteError::AlreadyExists),
            Err(err) => Err(RouteError::System(anyhow!("PF_ROUTE message (type={msg_type}) for {} failed: {err}", entry.cidr))),
        }
    }

    fn write_message(&self, msg: &[u8]) -> io::Result<()> {
        loop {
            // SAFETY: `fd` is a valid open PF_ROUTE socket and `msg` is readable for `msg.len()` bytes
            let n = unsafe { libc::write(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
            if n >= 0 {
                if (n as usize) != msg.len() {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short write on PF_ROUTE socket"));
                }
                return Ok(());
            }

            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn read_message(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            // SAFETY: `fd` is a valid open PF_ROUTE socket and `buf` is writable for `buf.len()` bytes
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == 0 {
                return Err(anyhow!("unexpected EOF on PF_ROUTE socket"));
            }

            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("PF_ROUTE read failed: {err}"));
        }
    }
}

impl RouteEntry {
    fn encode_message(&self, msg_type: u8, pid: libc::pid_t, seq: i32) -> Vec<u8> {
        let is_host = self.cidr.prefix_len() == 32;

        let mut flags = libc::RTF_UP | libc::RTF_STATIC;
        if is_host {
            flags |= libc::RTF_HOST;
        }
        if matches!(self.target, Gateway::Ip { .. }) {
            flags |= libc::RTF_GATEWAY;
        }

        let mut addrs = libc::RTA_DST | libc::RTA_GATEWAY;
        if !is_host {
            addrs |= libc::RTA_NETMASK;
        }

        let mut payload = Vec::with_capacity(64);
        append_ipv4_sockaddr(&mut payload, self.cidr.network());
        self.target.append_sockaddr(&mut payload);
        if !is_host {
            append_ipv4_sockaddr(&mut payload, self.cidr.netmask());
        }

        encode_rt_message(msg_type, flags, addrs, pid, seq, &payload)
    }
}

impl Gateway {
    fn key(&self) -> String {
        match *self {
            Self::Ip { ip, ifindex } => format!("{ifindex}:{ip}"),
            Self::Link { ifindex } => ifindex.to_string(),
        }
    }

    fn append_sockaddr(&self, buf: &mut Vec<u8>) {
        match *self {
            Self::Ip { ip, .. } => append_ipv4_sockaddr(buf, ip),
            Self::Link { ifindex } => append_link_sockaddr(buf, ifindex),
        }
    }
}

fn next_seq() -> i32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn encode_default_get_message(pid: libc::pid_t, seq: i32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32);
    append_ipv4_sockaddr(&mut payload, Ipv4Addr::UNSPECIFIED);
    append_ipv4_sockaddr(&mut payload, Ipv4Addr::UNSPECIFIED);

    encode_rt_message(libc::RTM_GET as u8, 0, libc::RTA_DST | libc::RTA_NETMASK, pid, seq, &payload)
}

fn encode_rt_message(msg_type: u8, flags: libc::c_int, addrs: libc::c_int, pid: libc::pid_t, seq: i32, payload: &[u8]) -> Vec<u8> {
    let hdr_len = mem::size_of::<libc::rt_msghdr>();
    let total_len = hdr_len + payload.len();

    // SAFETY: `rt_msghdr` is a plain C struct zero-initialized before setting fields
    let mut hdr: libc::rt_msghdr = unsafe { mem::zeroed() };
    hdr.rtm_msglen = total_len as u16;
    hdr.rtm_version = libc::RTM_VERSION as u8;
    hdr.rtm_type = msg_type;
    hdr.rtm_flags = flags;
    hdr.rtm_addrs = addrs;
    hdr.rtm_pid = pid;
    hdr.rtm_seq = seq;

    let mut buf = Vec::with_capacity(total_len);
    // SAFETY: `hdr` is fully initialized with no padding invariants violated for raw byte serialization
    let hdr_bytes = unsafe { std::slice::from_raw_parts((&raw const hdr).cast::<u8>(), hdr_len) };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(payload);
    buf
}

fn parse_get_gateway_reply(buf: &[u8], expected_pid: libc::pid_t, expected_seq: i32) -> Option<Option<Gateway>> {
    let hdr_len = mem::size_of::<libc::rt_msghdr>();
    if buf.len() < hdr_len {
        return None;
    }

    // SAFETY: `buf.len() >= size_of::<rt_msghdr>()`, unaligned read handles arbitrary buffer alignment
    let hdr = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<libc::rt_msghdr>()) };
    if hdr.rtm_version != libc::RTM_VERSION as u8 || hdr.rtm_type != libc::RTM_GET as u8 {
        return None;
    }
    if hdr.rtm_pid != expected_pid || hdr.rtm_seq != expected_seq {
        return None;
    }
    if hdr.rtm_errno != 0 {
        return Some(None);
    }

    let msg_len = usize::from(hdr.rtm_msglen).min(buf.len());
    if msg_len < hdr_len {
        return Some(None);
    }

    Some(extract_gateway_from_addrs(hdr.rtm_addrs, &buf[hdr_len..msg_len], hdr.rtm_index))
}

fn extract_gateway_from_addrs(addrs: libc::c_int, payload: &[u8], rtm_index: u16) -> Option<Gateway> {
    let mut offset = 0usize;

    for bit_idx in 0..MAX_RTAX {
        let mask = 1 << bit_idx;
        if (addrs & mask) == 0 {
            continue;
        }
        if offset + 2 > payload.len() {
            return None;
        }

        let sa_len = usize::from(payload[offset]);
        let sa_family = libc::c_int::from(payload[offset + 1]);
        let step = roundup_sa_len(sa_len);
        if offset + step > payload.len() {
            return None;
        }

        if mask == libc::RTA_GATEWAY {
            return parse_gateway_sockaddr(&payload[offset..offset + step], sa_family, rtm_index);
        }

        offset += step;
    }

    None
}

fn parse_gateway_sockaddr(raw: &[u8], sa_family: libc::c_int, rtm_index: u16) -> Option<Gateway> {
    if sa_family == libc::AF_INET {
        if raw.len() < mem::size_of::<libc::sockaddr_in>() {
            return None;
        }
        // SAFETY: `raw.len() >= size_of::<sockaddr_in>()`, unaligned read avoids alignment UB
        let sin = unsafe { ptr::read_unaligned(raw.as_ptr().cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        return Some(Gateway::Ip { ip, ifindex: rtm_index });
    }

    if sa_family == libc::AF_LINK {
        // `sockaddr_dl`: [0] sdl_len, [1] sdl_family, [2..4] sdl_index (u16 in native byte order)
        let sdl_index = if raw.len() >= 4 { u16::from_ne_bytes([raw[2], raw[3]]) } else { 0 };
        let ifindex = if sdl_index != 0 { sdl_index } else { rtm_index };
        if ifindex == 0 {
            return None;
        }
        return Some(Gateway::Link { ifindex });
    }

    None
}

fn append_ipv4_sockaddr(buf: &mut Vec<u8>, ip: Ipv4Addr) {
    // SAFETY: `sockaddr_in` is a plain C struct zero-initialized before setting fields
    let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
    sin.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());

    // SAFETY: `sin` is initialized and serialized as raw bytes
    let raw = unsafe { std::slice::from_raw_parts((&raw const sin).cast::<u8>(), mem::size_of::<libc::sockaddr_in>()) };
    append_padded(buf, raw);
}

fn append_link_sockaddr(buf: &mut Vec<u8>, ifindex: u16) {
    // SAFETY: `sockaddr_dl` is a plain C struct zero-initialized before setting fields
    let mut sdl: libc::sockaddr_dl = unsafe { mem::zeroed() };
    sdl.sdl_len = mem::size_of::<libc::sockaddr_dl>() as u8;
    sdl.sdl_family = libc::AF_LINK as u8;
    sdl.sdl_index = ifindex;

    // SAFETY: `sdl` is initialized and serialized as raw bytes
    let raw = unsafe { std::slice::from_raw_parts((&raw const sdl).cast::<u8>(), mem::size_of::<libc::sockaddr_dl>()) };
    append_padded(buf, raw);
}

fn append_padded(buf: &mut Vec<u8>, raw: &[u8]) {
    let aligned = roundup_sa_len(raw.len());
    buf.extend_from_slice(raw);
    buf.resize(buf.len() + (aligned - raw.len()), 0);
}

fn roundup_sa_len(sa_len: usize) -> usize {
    if sa_len == 0 {
        return SA_ALIGNMENT;
    }
    (sa_len + SA_ALIGNMENT - 1) & !(SA_ALIGNMENT - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundup_sa_len_matches_xnu_u32_alignment() {
        assert_eq!(roundup_sa_len(0), 4);
        assert_eq!(roundup_sa_len(1), 4);
        assert_eq!(roundup_sa_len(4), 4);
        assert_eq!(roundup_sa_len(5), 8);
        assert_eq!(roundup_sa_len(16), 16);
        assert_eq!(roundup_sa_len(20), 20);
    }

    #[test]
    fn test_encode_host_bypass_and_network_tunnel_messages() {
        let bypass = RouteEntry {
            cidr: Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 7), 32).unwrap(),
            target: Gateway::Ip {
                ip: Ipv4Addr::new(192, 168, 1, 1),
                ifindex: 5,
            },
        };
        let raw_bypass = bypass.encode_message(libc::RTM_ADD as u8, 42, 7);
        let hdr_len = mem::size_of::<libc::rt_msghdr>();
        let hdr = unsafe { ptr::read_unaligned(raw_bypass.as_ptr().cast::<libc::rt_msghdr>()) };

        assert_eq!(usize::from(hdr.rtm_msglen), raw_bypass.len());
        assert_eq!(hdr.rtm_type, libc::RTM_ADD as u8);
        assert_eq!(hdr.rtm_flags, libc::RTF_UP | libc::RTF_STATIC | libc::RTF_HOST | libc::RTF_GATEWAY);
        assert_eq!(hdr.rtm_addrs, libc::RTA_DST | libc::RTA_GATEWAY);
        assert_eq!(raw_bypass.len(), hdr_len + 2 * mem::size_of::<libc::sockaddr_in>());

        let tunnel_net = RouteEntry {
            cidr: Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 1).unwrap(),
            target: Gateway::Link { ifindex: 12 },
        };
        let raw_tunnel = tunnel_net.encode_message(libc::RTM_ADD as u8, 42, 8);
        let hdr_tunnel = unsafe { ptr::read_unaligned(raw_tunnel.as_ptr().cast::<libc::rt_msghdr>()) };

        assert_eq!(usize::from(hdr_tunnel.rtm_msglen), raw_tunnel.len());
        assert_eq!(hdr_tunnel.rtm_flags, libc::RTF_UP | libc::RTF_STATIC);
        assert_eq!(hdr_tunnel.rtm_addrs, libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK);
        assert_eq!(raw_tunnel.len(), hdr_len + 2 * mem::size_of::<libc::sockaddr_in>() + mem::size_of::<libc::sockaddr_dl>());
    }

    #[test]
    fn test_parse_get_gateway_reply_ip_link_and_filtering() {
        let mut ip_payload = Vec::new();
        append_ipv4_sockaddr(&mut ip_payload, Ipv4Addr::UNSPECIFIED);
        append_ipv4_sockaddr(&mut ip_payload, Ipv4Addr::new(192, 168, 1, 1));
        append_ipv4_sockaddr(&mut ip_payload, Ipv4Addr::UNSPECIFIED);
        let mut ip_reply = encode_rt_message(
            libc::RTM_GET as u8,
            libc::RTF_UP | libc::RTF_GATEWAY,
            libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK,
            100,
            9,
            &ip_payload,
        );
        // Patch rtm_index = 6
        let mut hdr = unsafe { ptr::read_unaligned(ip_reply.as_ptr().cast::<libc::rt_msghdr>()) };
        hdr.rtm_index = 6;
        unsafe { ptr::write_unaligned(ip_reply.as_mut_ptr().cast::<libc::rt_msghdr>(), hdr) };

        assert_eq!(
            parse_get_gateway_reply(&ip_reply, 100, 9),
            Some(Some(Gateway::Ip {
                ip: Ipv4Addr::new(192, 168, 1, 1),
                ifindex: 6,
            }))
        );
        // Unrelated pid/seq is ignored
        assert_eq!(parse_get_gateway_reply(&ip_reply, 100, 10), None);
        assert_eq!(parse_get_gateway_reply(&ip_reply, 101, 9), None);

        let mut link_payload = Vec::new();
        append_ipv4_sockaddr(&mut link_payload, Ipv4Addr::UNSPECIFIED);
        append_link_sockaddr(&mut link_payload, 14);
        let link_reply = encode_rt_message(libc::RTM_GET as u8, libc::RTF_UP, libc::RTA_DST | libc::RTA_GATEWAY, 100, 11, &link_payload);

        assert_eq!(parse_get_gateway_reply(&link_reply, 100, 11), Some(Some(Gateway::Link { ifindex: 14 })));

        assert_eq!(
            Gateway::Ip {
                ip: Ipv4Addr::new(192, 168, 1, 1),
                ifindex: 6
            }
            .key(),
            "6:192.168.1.1"
        );
        assert_eq!(Gateway::Link { ifindex: 14 }.key(), "14");
    }

    #[test]
    fn test_live_default_gateway_query_succeeds() {
        let sock = RouteSocket::open(true).expect("PF_ROUTE socket should open");
        let _ = sock.get_default_gateway().expect("RTM_GET default query should succeed");
    }
}

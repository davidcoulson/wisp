use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Result, anyhow};

use super::{Ipv4Cidr, RouteError, RouteTable};
use crate::transport::wireguard::tun::TunInterface;

const SOCKET_RECV_TIMEOUT_SECS: libc::time_t = 5;
const NETLINK_BUFFER_SIZE: usize = 8192;
const NL_ALIGNMENT: usize = 4;
const RTA_TYPE_MASK: u16 = 0x3fff;

static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);

/// Linux `uapi/linux/rtnetlink.h` `struct rtmsg`
#[repr(C)]
#[derive(Clone, Copy)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::transport::wireguard) struct Gateway {
    via: Option<Ipv4Addr>,
    ifindex: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::transport::wireguard) struct RouteEntry {
    cidr: Ipv4Cidr,
    gateway: Option<Ipv4Addr>,
    ifindex: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DefaultRouteCandidate {
    metric: u32,
    gateway: Gateway,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DumpStatus {
    Continue,
    Done,
}

struct RouteSocket {
    fd: OwnedFd,
    port_id: u32,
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
        let sock = RouteSocket::open().ok()?;
        sock.get_default_gateway().ok().flatten()
    }

    fn gateway_key(gateway: &Self::Gateway) -> String {
        gateway.key()
    }

    fn add_bypass(&self, host: Ipv4Addr, gateway: &Self::Gateway) -> Result<Self::Entry, RouteError> {
        let cidr = Ipv4Cidr::new(host, 32).map_err(RouteError::System)?;
        let entry = RouteEntry {
            cidr,
            gateway: gateway.via,
            ifindex: gateway.ifindex,
        };
        let sock = RouteSocket::open().map_err(RouteError::System)?;
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        sock.mutate_route(libc::RTM_NEWROUTE, flags, &entry)?;
        Ok(entry)
    }

    fn add_tunnel_route(&self, cidr: Ipv4Cidr, iface: &TunInterface) -> Result<Self::Entry, RouteError> {
        let entry = RouteEntry {
            cidr,
            gateway: None,
            ifindex: iface.index(),
        };
        let sock = RouteSocket::open().map_err(RouteError::System)?;
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        sock.mutate_route(libc::RTM_NEWROUTE, flags, &entry)?;
        Ok(entry)
    }

    fn remove_route(&self, entry: &Self::Entry) -> Result<()> {
        let sock = RouteSocket::open()?;
        let flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
        sock.mutate_route(libc::RTM_DELROUTE, flags, entry).map_err(anyhow::Error::from)
    }
}

impl RouteSocket {
    fn open() -> Result<Self> {
        // SAFETY: creating a synchronous AF_NETLINK NETLINK_ROUTE socket with close-on-exec
        let raw_fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if raw_fd < 0 {
            return Err(anyhow!("failed to open AF_NETLINK socket: {}", io::Error::last_os_error()));
        }

        // SAFETY: `raw_fd` is a newly created valid file descriptor owned exclusively here
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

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
            return Err(anyhow!("failed to set SO_RCVTIMEO on AF_NETLINK socket: {}", io::Error::last_os_error()));
        }

        // SAFETY: `sockaddr_nl` is a plain C struct zero-initialized before setting fields
        let mut local: libc::sockaddr_nl = unsafe { mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: binding `fd` to `local` lets the kernel assign a unique `nl_pid`
        let rc = unsafe { libc::bind(fd.as_raw_fd(), (&raw const local).cast::<libc::sockaddr>(), mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) };
        if rc != 0 {
            return Err(anyhow!("failed to bind AF_NETLINK socket: {}", io::Error::last_os_error()));
        }

        let mut addr_len = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: `local` has size `addr_len` and receives the kernel-assigned port ID
        let rc = unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut local).cast::<libc::sockaddr>(), &mut addr_len) };
        if rc != 0 {
            return Err(anyhow!("failed to read AF_NETLINK port id: {}", io::Error::last_os_error()));
        }

        Ok(Self { fd, port_id: local.nl_pid })
    }

    fn get_default_gateway(&self) -> Result<Option<Gateway>> {
        let seq = next_seq();
        let req = encode_dump_request(seq, self.port_id);
        self.send_to_kernel(&req)?;

        let mut buf = [0u8; NETLINK_BUFFER_SIZE];
        let mut candidates = Vec::new();
        loop {
            let n = self.recv_datagram(&mut buf)?;
            if parse_dump_datagram(&buf[..n], seq, self.port_id, &mut candidates)? == DumpStatus::Done {
                return Ok(candidates.into_iter().min_by_key(|c| c.metric).map(|c| c.gateway));
            }
        }
    }

    fn mutate_route(&self, msg_type: u16, flags: u16, entry: &RouteEntry) -> Result<(), RouteError> {
        let seq = next_seq();
        let req = entry.encode_message(msg_type, flags, seq, self.port_id);
        self.send_to_kernel(&req).map_err(RouteError::System)?;

        let mut buf = [0u8; NETLINK_BUFFER_SIZE];
        loop {
            let n = self.recv_datagram(&mut buf).map_err(RouteError::System)?;
            if let Some(result) = parse_ack_datagram(&buf[..n], seq, self.port_id, msg_type, entry.cidr) {
                return result;
            }
        }
    }

    fn send_to_kernel(&self, msg: &[u8]) -> Result<()> {
        // SAFETY: `sockaddr_nl` with `nl_pid = 0` targets the Linux kernel
        let mut kernel: libc::sockaddr_nl = unsafe { mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        loop {
            // SAFETY: `fd` is a valid open netlink socket and `msg`/`kernel` are valid for the call duration
            let n = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    msg.as_ptr().cast(),
                    msg.len(),
                    0,
                    (&raw const kernel).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if n >= 0 {
                if (n as usize) != msg.len() {
                    return Err(anyhow!("short send on AF_NETLINK socket"));
                }
                return Ok(());
            }

            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("AF_NETLINK sendto failed: {err}"));
        }
    }

    fn recv_datagram(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            // SAFETY: `fd` is a valid open netlink socket and `buf` is writable for `buf.len()` bytes
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n > 0 {
                return Ok(n as usize);
            }
            if n == 0 {
                return Err(anyhow!("unexpected EOF on AF_NETLINK socket"));
            }

            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("AF_NETLINK recv failed: {err}"));
        }
    }
}

impl RouteEntry {
    fn encode_message(&self, msg_type: u16, flags: u16, seq: u32, port_id: u32) -> Vec<u8> {
        let is_delete = msg_type == libc::RTM_DELROUTE;
        let rtm = RtMsg {
            rtm_family: libc::AF_INET as u8,
            rtm_dst_len: self.cidr.prefix_len(),
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: libc::RT_TABLE_MAIN,
            rtm_protocol: if is_delete { libc::RTPROT_UNSPEC } else { libc::RTPROT_BOOT },
            rtm_scope: if is_delete {
                libc::RT_SCOPE_NOWHERE
            } else if self.gateway.is_some() {
                libc::RT_SCOPE_UNIVERSE
            } else {
                libc::RT_SCOPE_LINK
            },
            rtm_type: if is_delete { libc::RTN_UNSPEC } else { libc::RTN_UNICAST },
            rtm_flags: 0,
        };

        let mut attrs = Vec::with_capacity(32);
        if self.cidr.prefix_len() > 0 {
            append_rtattr(&mut attrs, libc::RTA_DST, &self.cidr.network().octets());
        }
        if let Some(gw) = self.gateway {
            append_rtattr(&mut attrs, libc::RTA_GATEWAY, &gw.octets());
        }
        append_rtattr(&mut attrs, libc::RTA_OIF, &self.ifindex.to_ne_bytes());

        encode_netlink_message(msg_type, flags, seq, port_id, &rtm, &attrs)
    }
}

impl Gateway {
    fn key(&self) -> String {
        match self.via {
            Some(via) => format!("{}:{via}", self.ifindex),
            None => self.ifindex.to_string(),
        }
    }
}

fn next_seq() -> u32 {
    NEXT_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn encode_dump_request(seq: u32, port_id: u32) -> Vec<u8> {
    let rtm = RtMsg {
        rtm_family: libc::AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: libc::RT_TABLE_MAIN,
        rtm_protocol: libc::RTPROT_UNSPEC,
        rtm_scope: libc::RT_SCOPE_UNIVERSE,
        rtm_type: libc::RTN_UNSPEC,
        rtm_flags: 0,
    };

    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    encode_netlink_message(libc::RTM_GETROUTE, flags, seq, port_id, &rtm, &[])
}

fn encode_netlink_message(msg_type: u16, flags: u16, seq: u32, port_id: u32, rtm: &RtMsg, attrs: &[u8]) -> Vec<u8> {
    let hdr_len = nl_align(mem::size_of::<libc::nlmsghdr>());
    let rtm_len = nl_align(mem::size_of::<RtMsg>());
    let total_len = hdr_len + rtm_len + attrs.len();

    let hdr = libc::nlmsghdr {
        nlmsg_len: total_len as u32,
        nlmsg_type: msg_type,
        nlmsg_flags: flags,
        nlmsg_seq: seq,
        nlmsg_pid: port_id,
    };

    let mut buf = Vec::with_capacity(total_len);
    // SAFETY: `hdr` and `rtm` are plain C structs initialized with no uninitialized padding bytes
    let hdr_bytes = unsafe { std::slice::from_raw_parts((&raw const hdr).cast::<u8>(), mem::size_of::<libc::nlmsghdr>()) };
    let rtm_bytes = unsafe { std::slice::from_raw_parts((&raw const *rtm).cast::<u8>(), mem::size_of::<RtMsg>()) };
    buf.extend_from_slice(hdr_bytes);
    buf.resize(hdr_len, 0);
    buf.extend_from_slice(rtm_bytes);
    buf.resize(hdr_len + rtm_len, 0);
    buf.extend_from_slice(attrs);
    buf
}

fn append_rtattr(buf: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    let attr_len = mem::size_of::<libc::rtattr>() + value.len();
    let aligned_len = nl_align(attr_len);
    let hdr = libc::rtattr {
        rta_len: attr_len as u16,
        rta_type: attr_type,
    };

    // SAFETY: `rtattr` consists of two `u16` fields with no padding
    let hdr_bytes = unsafe { std::slice::from_raw_parts((&raw const hdr).cast::<u8>(), mem::size_of::<libc::rtattr>()) };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(value);
    buf.resize(buf.len() + (aligned_len - attr_len), 0);
}

fn parse_dump_datagram(buf: &[u8], expected_seq: u32, expected_port: u32, out: &mut Vec<DefaultRouteCandidate>) -> Result<DumpStatus> {
    let hdr_len = mem::size_of::<libc::nlmsghdr>();
    let mut offset = 0usize;

    while offset + hdr_len <= buf.len() {
        // SAFETY: `offset + hdr_len <= buf.len()` guarantees readable header bytes
        let hdr = unsafe { ptr::read_unaligned(buf[offset..].as_ptr().cast::<libc::nlmsghdr>()) };
        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < hdr_len || offset + msg_len > buf.len() {
            return Err(anyhow!("malformed netlink message length: {msg_len}"));
        }

        let payload = &buf[offset + hdr_len..offset + msg_len];
        offset += nl_align(msg_len);

        if hdr.nlmsg_seq != expected_seq || (hdr.nlmsg_pid != 0 && hdr.nlmsg_pid != expected_port) {
            continue;
        }

        if hdr.nlmsg_type == libc::NLMSG_NOOP as u16 {
            continue;
        }
        if hdr.nlmsg_type == libc::NLMSG_DONE as u16 {
            return Ok(DumpStatus::Done);
        }
        if hdr.nlmsg_type == libc::NLMSG_ERROR as u16 {
            let code = read_nlmsg_error_code(payload)?;
            if code != 0 {
                return Err(anyhow!("netlink RTM_GETROUTE failed: {}", io::Error::from_raw_os_error(-code)));
            }
            continue;
        }
        if hdr.nlmsg_type == libc::RTM_NEWROUTE {
            if let Some(candidate) = parse_default_route_payload(payload) {
                out.push(candidate);
            }
        }
    }

    Ok(DumpStatus::Continue)
}

fn parse_ack_datagram(buf: &[u8], expected_seq: u32, expected_port: u32, msg_type: u16, cidr: Ipv4Cidr) -> Option<Result<(), RouteError>> {
    let hdr_len = mem::size_of::<libc::nlmsghdr>();
    let mut offset = 0usize;

    while offset + hdr_len <= buf.len() {
        // SAFETY: `offset + hdr_len <= buf.len()` guarantees readable header bytes
        let hdr = unsafe { ptr::read_unaligned(buf[offset..].as_ptr().cast::<libc::nlmsghdr>()) };
        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < hdr_len || offset + msg_len > buf.len() {
            return Some(Err(RouteError::System(anyhow!("malformed netlink ACK length: {msg_len}"))));
        }

        let payload = &buf[offset + hdr_len..offset + msg_len];
        offset += nl_align(msg_len);

        if hdr.nlmsg_seq != expected_seq || (hdr.nlmsg_pid != 0 && hdr.nlmsg_pid != expected_port) {
            continue;
        }
        if hdr.nlmsg_type != libc::NLMSG_ERROR as u16 {
            continue;
        }

        let code = match read_nlmsg_error_code(payload) {
            Ok(code) => code,
            Err(err) => return Some(Err(RouteError::System(err))),
        };
        if code == 0 {
            return Some(Ok(()));
        }
        if code == -libc::EEXIST {
            return Some(Err(RouteError::AlreadyExists));
        }
        return Some(Err(RouteError::System(anyhow!("netlink route op (type={msg_type}) for {cidr} failed: {}", io::Error::from_raw_os_error(-code)))));
    }

    None
}

fn read_nlmsg_error_code(payload: &[u8]) -> Result<libc::c_int> {
    if payload.len() < mem::size_of::<libc::c_int>() {
        return Err(anyhow!("truncated NLMSG_ERROR payload ({} bytes)", payload.len()));
    }
    // SAFETY: `payload.len() >= size_of::<c_int>()` guarantees readable error field at start of `nlmsgerr`
    Ok(unsafe { ptr::read_unaligned(payload.as_ptr().cast::<libc::c_int>()) })
}

fn parse_default_route_payload(payload: &[u8]) -> Option<DefaultRouteCandidate> {
    let rtm_len = mem::size_of::<RtMsg>();
    if payload.len() < rtm_len {
        return None;
    }

    // SAFETY: `payload.len() >= size_of::<RtMsg>()` guarantees readable `RtMsg` bytes
    let rtm = unsafe { ptr::read_unaligned(payload.as_ptr().cast::<RtMsg>()) };
    if rtm.rtm_family != libc::AF_INET as u8 || rtm.rtm_dst_len != 0 || rtm.rtm_type != libc::RTN_UNICAST {
        return None;
    }

    let mut table = u32::from(rtm.rtm_table);
    let mut metric = 0u32;
    let mut via: Option<Ipv4Addr> = None;
    let mut ifindex: Option<u32> = None;

    let attrs = &payload[nl_align(rtm_len)..];
    let attr_hdr_len = mem::size_of::<libc::rtattr>();
    let mut offset = 0usize;

    while offset + attr_hdr_len <= attrs.len() {
        // SAFETY: `offset + attr_hdr_len <= attrs.len()` guarantees readable `rtattr` header
        let attr = unsafe { ptr::read_unaligned(attrs[offset..].as_ptr().cast::<libc::rtattr>()) };
        let rta_len = usize::from(attr.rta_len);
        if rta_len < attr_hdr_len || offset + rta_len > attrs.len() {
            break;
        }

        let value = &attrs[offset + attr_hdr_len..offset + rta_len];
        offset += nl_align(rta_len);

        match attr.rta_type & RTA_TYPE_MASK {
            libc::RTA_TABLE if value.len() >= 4 => {
                table = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
            }
            libc::RTA_OIF if value.len() >= 4 => {
                ifindex = Some(u32::from_ne_bytes([value[0], value[1], value[2], value[3]]));
            }
            libc::RTA_GATEWAY if value.len() >= 4 => {
                via = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]));
            }
            libc::RTA_PRIORITY if value.len() >= 4 => {
                metric = u32::from_ne_bytes([value[0], value[1], value[2], value[3]]);
            }
            _ => {}
        }
    }

    if table != u32::from(libc::RT_TABLE_MAIN) {
        return None;
    }

    let ifindex = ifindex.filter(|&idx| idx > 0)?;
    Some(DefaultRouteCandidate {
        metric,
        gateway: Gateway { via, ifindex },
    })
}

fn nl_align(len: usize) -> usize {
    (len + NL_ALIGNMENT - 1) & !(NL_ALIGNMENT - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_route_reply(seq: u32, port_id: u32, table: u8, dst_len: u8, ifindex: u32, via: Option<Ipv4Addr>, metric: Option<u32>) -> Vec<u8> {
        let rtm = RtMsg {
            rtm_family: libc::AF_INET as u8,
            rtm_dst_len: dst_len,
            rtm_src_len: 0,
            rtm_tos: 0,
            rtm_table: table,
            rtm_protocol: libc::RTPROT_BOOT,
            rtm_scope: libc::RT_SCOPE_UNIVERSE,
            rtm_type: libc::RTN_UNICAST,
            rtm_flags: 0,
        };
        let mut attrs = Vec::new();
        append_rtattr(&mut attrs, libc::RTA_OIF, &ifindex.to_ne_bytes());
        if let Some(gw) = via {
            append_rtattr(&mut attrs, libc::RTA_GATEWAY, &gw.octets());
        }
        if let Some(m) = metric {
            append_rtattr(&mut attrs, libc::RTA_PRIORITY, &m.to_ne_bytes());
        }
        encode_netlink_message(libc::RTM_NEWROUTE, libc::NLM_F_MULTI as u16, seq, port_id, &rtm, &attrs)
    }

    fn build_nlmsg(msg_type: u16, seq: u32, port_id: u32, payload: &[u8]) -> Vec<u8> {
        let hdr_len = mem::size_of::<libc::nlmsghdr>();
        let total = hdr_len + payload.len();
        let hdr = libc::nlmsghdr {
            nlmsg_len: total as u32,
            nlmsg_type: msg_type,
            nlmsg_flags: 0,
            nlmsg_seq: seq,
            nlmsg_pid: port_id,
        };
        let mut buf = Vec::with_capacity(nl_align(total));
        let hdr_bytes = unsafe { std::slice::from_raw_parts((&raw const hdr).cast::<u8>(), hdr_len) };
        buf.extend_from_slice(hdr_bytes);
        buf.extend_from_slice(payload);
        buf.resize(nl_align(total), 0);
        buf
    }

    #[test]
    fn test_dump_picks_lowest_metric_main_default_route() {
        let mut datagram = Vec::new();
        // Higher metric ethernet default route
        datagram.extend_from_slice(&build_route_reply(7, 99, libc::RT_TABLE_MAIN, 0, 2, Some(Ipv4Addr::new(192, 168, 1, 1)), Some(200)));
        // Non-default /24 route (ignored)
        datagram.extend_from_slice(&build_route_reply(7, 99, libc::RT_TABLE_MAIN, 24, 2, None, Some(10)));
        // Lower metric point-to-point default route without gateway IP
        datagram.extend_from_slice(&build_route_reply(7, 99, libc::RT_TABLE_MAIN, 0, 5, None, Some(50)));
        // Non-main table default route (ignored)
        datagram.extend_from_slice(&build_route_reply(7, 99, 100, 0, 9, Some(Ipv4Addr::new(10, 0, 0, 1)), Some(1)));
        // NLMSG_DONE terminator
        datagram.extend_from_slice(&build_nlmsg(libc::NLMSG_DONE as u16, 7, 99, &[]));

        let mut candidates = Vec::new();
        assert_eq!(parse_dump_datagram(&datagram, 7, 99, &mut candidates).unwrap(), DumpStatus::Done);

        let best = candidates.into_iter().min_by_key(|c| c.metric).map(|c| c.gateway);
        assert_eq!(best, Some(Gateway { via: None, ifindex: 5 }));
        assert_eq!(
            Gateway {
                via: Some(Ipv4Addr::new(192, 168, 1, 1)),
                ifindex: 2
            }
            .key(),
            "2:192.168.1.1"
        );
        assert_eq!(Gateway { via: None, ifindex: 5 }.key(), "5");
    }

    #[test]
    fn test_parse_ack_maps_zero_and_eexist() {
        let ok_ack = build_nlmsg(libc::NLMSG_ERROR as u16, 11, 50, &0i32.to_ne_bytes());
        let cidr = Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap();
        assert!(matches!(parse_ack_datagram(&ok_ack, 11, 50, libc::RTM_NEWROUTE, cidr), Some(Ok(()))));

        let eexist_ack = build_nlmsg(libc::NLMSG_ERROR as u16, 12, 50, &(-libc::EEXIST).to_ne_bytes());
        assert!(matches!(parse_ack_datagram(&eexist_ack, 12, 50, libc::RTM_NEWROUTE, cidr), Some(Err(RouteError::AlreadyExists))));

        // Mismatched sequence number is ignored
        assert!(parse_ack_datagram(&ok_ack, 99, 50, libc::RTM_NEWROUTE, cidr).is_none());
    }

    #[test]
    fn test_encode_route_entry_sets_scope_and_protocol() {
        let bypass = RouteEntry {
            cidr: Ipv4Cidr::new(Ipv4Addr::new(198, 51, 100, 7), 32).unwrap(),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            ifindex: 2,
        };
        let add_flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        let add_msg = bypass.encode_message(libc::RTM_NEWROUTE, add_flags, 1, 10);
        let rtm_add = unsafe { ptr::read_unaligned(add_msg[mem::size_of::<libc::nlmsghdr>()..].as_ptr().cast::<RtMsg>()) };
        assert_eq!(rtm_add.rtm_dst_len, 32);
        assert_eq!(rtm_add.rtm_scope, libc::RT_SCOPE_UNIVERSE);
        assert_eq!(rtm_add.rtm_protocol, libc::RTPROT_BOOT);
        assert_eq!(rtm_add.rtm_type, libc::RTN_UNICAST);

        let del_msg = bypass.encode_message(libc::RTM_DELROUTE, (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16, 2, 10);
        let rtm_del = unsafe { ptr::read_unaligned(del_msg[mem::size_of::<libc::nlmsghdr>()..].as_ptr().cast::<RtMsg>()) };
        assert_eq!(rtm_del.rtm_scope, libc::RT_SCOPE_NOWHERE);
        assert_eq!(rtm_del.rtm_protocol, libc::RTPROT_UNSPEC);
        assert_eq!(rtm_del.rtm_type, libc::RTN_UNSPEC);
    }
}

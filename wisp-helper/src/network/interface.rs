use std::net::Ipv4Addr;

use anyhow::{Result, anyhow};

use super::Ipv4Cidr;

/// IPv4 address and subnet bound to a local host network interface
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HostInterfaceAddr {
    ip: Ipv4Addr,
    name: String,
    index: u32,
    subnet: Ipv4Cidr,
}

impl HostInterfaceAddr {
    #[cfg(test)]
    pub(crate) fn new(ip: Ipv4Addr, name: String, index: u32, subnet: Ipv4Cidr) -> Self {
        Self { ip, name, index, subnet }
    }

    /// Returns the bound IPv4 address
    pub(crate) fn ip(&self) -> Ipv4Addr {
        self.ip
    }

    /// Returns the OS interface name
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Returns the OS network interface index
    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    /// Returns the interface subnet CIDR
    pub(crate) fn subnet(&self) -> Ipv4Cidr {
        self.subnet
    }

    /// Reports whether this interface subnet overlaps `cidr`
    pub(crate) fn overlaps(&self, cidr: Ipv4Cidr) -> bool {
        self.subnet.overlaps(&cidr)
    }
}

/// Returns a sorted, deduplicated list of local non-loopback IPv4 interface addresses
pub(crate) fn list_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
    let mut addrs = query_host_ipv4_addrs()?;
    addrs.sort();
    addrs.dedup();
    Ok(addrs)
}

#[cfg(unix)]
fn query_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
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
        cur = ifa.ifa_next;

        if ifa.ifa_addr.is_null() || i32::from(unsafe { (*ifa.ifa_addr).sa_family }) != libc::AF_INET {
            continue;
        }

        // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`
        let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }

        let subnet = if !ifa.ifa_netmask.is_null() && i32::from(unsafe { (*ifa.ifa_netmask).sa_family }) == libc::AF_INET {
            // SAFETY: `sa_family == AF_INET` guarantees `ifa_netmask` points to a `sockaddr_in`
            let mask_sin = unsafe { &*(ifa.ifa_netmask.cast::<libc::sockaddr_in>()) };
            let mask = Ipv4Addr::from(mask_sin.sin_addr.s_addr.to_ne_bytes());
            Ipv4Cidr::from_netmask(ip, mask)
        } else {
            Ipv4Cidr::from_netmask(ip, Ipv4Addr::BROADCAST)
        };

        let (name, index) = if ifa.ifa_name.is_null() {
            (String::from("unknown"), 0)
        } else {
            // SAFETY: `ifa_name` is a NUL-terminated C string owned by `getifaddrs`
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy().into_owned();
            let index = unsafe { libc::if_nametoindex(ifa.ifa_name) };
            (name, index)
        };

        addrs.push(HostInterfaceAddr { ip, name, index, subnet });
    }

    // SAFETY: `head` was allocated by `getifaddrs`
    unsafe { libc::freeifaddrs(head) };
    Ok(addrs)
}

#[cfg(windows)]
fn query_host_ipv4_addrs() -> Result<Vec<HostInterfaceAddr>> {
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
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let mask = Ipv4Addr::from(row.dwMask.to_ne_bytes());
        let subnet = Ipv4Cidr::from_netmask(ip, mask);
        addrs.push(HostInterfaceAddr {
            ip,
            subnet,
            index: row.dwIndex,
            name: format!("if{}", row.dwIndex),
        });
    }

    Ok(addrs)
}

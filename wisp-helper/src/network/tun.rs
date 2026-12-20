use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use tun::{AbstractDevice, AsyncDevice, Configuration};

use super::InterfaceId;

#[cfg(target_os = "linux")]
const LINUX_MAX_IFACE_NAME_LEN: usize = 15;
#[cfg(target_os = "windows")]
const WINDOWS_MAX_IFACE_NAME_UTF16: usize = 127;

/// Validated layer-3 interface parameters required to open a TUN device
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TunConfig {
    mtu: u16,

    address: Ipv4Addr,
    netmask: Ipv4Addr,
}

/// Coordinates TUN creation across sessions, validates requested names against host interfaces, and tracks active TUN interface indices
pub(crate) struct TunCoordinator {
    active_indices: Mutex<BTreeSet<u32>>,
}

/// Asynchronous TUN network interface owning the OS virtual device handle and unregistering from [`TunCoordinator`] on [`Drop`]
pub(crate) struct TunDevice {
    dev: Option<AsyncDevice>,
    iface: InterfaceId,
    coordinator: Arc<TunCoordinator>,
}

impl TunCoordinator {
    /// Creates an empty TUN coordinator with no tracked interfaces
    pub(crate) fn new() -> Self {
        Self {
            active_indices: Mutex::new(BTreeSet::new()),
        }
    }

    /// Validates `interface_name` against host interfaces when provided, or allocates an unused OS TUN interface, and tracks it until dropped
    pub(crate) fn open(self: &Arc<Self>, cfg: &TunConfig, interface_name: Option<&str>) -> Result<TunDevice> {
        let interface_name = interface_name.map(str::trim);
        if let Some(interface_name) = interface_name {
            validate_tun_name(interface_name)?;
        }

        // Hold the lock across device creation and index registration so concurrent host-address scans never observe an untracked TUN
        let mut active_indices = self.active_indices.lock().map_err(|_| anyhow!("tun coordinator lock poisoned"))?;
        let assigned_name = Self::pick_interface_name(interface_name)?;

        let mut tun_cfg = Configuration::default();
        tun_cfg.address(cfg.address).netmask(cfg.netmask).mtu(cfg.mtu).up();
        configure_platform(&mut tun_cfg, cfg, assigned_name.as_deref())?;

        let dev = tun::create_as_async(&tun_cfg).context("failed to create TUN device (administrator privileges required)")?;
        let iface = read_interface(&dev)?;
        active_indices.insert(iface.index());

        log::info!("tun device ready, iface={}, index={}, ip={}, mtu={}", iface.name(), iface.index(), cfg.address, cfg.mtu);

        Ok(TunDevice {
            iface,
            dev: Some(dev),
            coordinator: Arc::clone(self),
        })
    }

    /// Returns a point-in-time set of active OS interface indices owned by this coordinator
    pub(crate) fn active_indices(&self) -> BTreeSet<u32> {
        self.active_indices.lock().map_or_else(|_| BTreeSet::new(), |indices| indices.clone())
    }

    fn pick_interface_name(interface_name: Option<&str>) -> Result<Option<String>> {
        if let Some(interface_name) = interface_name {
            let existing = list_system_interface_names()?;
            ensure_tun_name_available(interface_name, &existing)?;
            return Ok(Some(String::from(interface_name)));
        }

        #[cfg(target_os = "windows")]
        {
            let existing = list_system_interface_names()?;
            return Ok(Some(allocate_windows_tun_name(&existing)));
        }

        #[cfg(not(target_os = "windows"))]
        Ok(None)
    }

    fn release(&self, index: u32) {
        if let Ok(mut active_indices) = self.active_indices.lock() {
            active_indices.remove(&index);
        }
    }
}

impl TunDevice {
    /// Returns the OS identifier of this TUN interface
    pub(crate) fn interface(&self) -> &InterfaceId {
        &self.iface
    }

    /// Reads a single raw IP packet from the TUN interface
    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.dev.as_ref().expect("tun device is alive until drop").recv(buf).await
    }

    /// Writes a single raw IP packet to the TUN interface
    pub(crate) async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.dev.as_ref().expect("tun device is alive until drop").send(buf).await
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        drop(self.dev.take());
        self.coordinator.release(self.iface.index());
    }
}

impl TunConfig {
    /// Creates a TUN configuration from parsed IPv4 address, netmask, and MTU
    pub(crate) fn new(address: Ipv4Addr, netmask: Ipv4Addr, mtu: u16) -> Self {
        Self { mtu, address, netmask }
    }
}

impl Default for TunCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(target_os = "windows", test))]
fn allocate_windows_tun_name(existing: &BTreeSet<String>) -> String {
    (0u32..)
        .map(|index| format!("Wisp-{index}"))
        .find(|candidate| !existing.iter().any(|name| name.eq_ignore_ascii_case(candidate)))
        .expect("u32 interface sequence exhausted")
}

fn validate_tun_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(anyhow!("TUN interface name cannot be empty"));
    }
    validate_platform_tun_name(name)
}

fn ensure_tun_name_available(name: &str, existing: &BTreeSet<String>) -> Result<()> {
    #[cfg(target_os = "windows")]
    let conflict = existing.iter().any(|ex| ex.eq_ignore_ascii_case(name));
    #[cfg(not(target_os = "windows"))]
    let conflict = existing.contains(name);

    if conflict {
        return Err(anyhow!("TUN interface name already exists on host: {name}"));
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_platform_tun_name(name: &str) -> Result<()> {
    let Some(suffix) = name.strip_prefix("utun") else {
        return Err(anyhow!("macOS TUN interface name must match utun<number>: {name}"));
    };
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) || suffix.parse::<u32>().is_err() {
        return Err(anyhow!("macOS TUN interface name must match utun<number>: {name}"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_platform_tun_name(name: &str) -> Result<()> {
    if name.len() > LINUX_MAX_IFACE_NAME_LEN {
        return Err(anyhow!("Linux TUN interface name exceeds {LINUX_MAX_IFACE_NAME_LEN} bytes: {name}"));
    }
    if name.contains('/') || name.chars().any(char::is_whitespace) {
        return Err(anyhow!("Linux TUN interface name contains illegal characters: {name}"));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn validate_platform_tun_name(name: &str) -> Result<()> {
    if name.encode_utf16().count() > WINDOWS_MAX_IFACE_NAME_UTF16 {
        return Err(anyhow!("Windows TUN interface name exceeds {WINDOWS_MAX_IFACE_NAME_UTF16} UTF-16 code units: {name}"));
    }
    if name.contains('\0') {
        return Err(anyhow!("Windows TUN interface name contains NUL byte: {name}"));
    }
    Ok(())
}

#[cfg(unix)]
fn list_system_interface_names() -> Result<BTreeSet<String>> {
    use std::ffi::CStr;

    // SAFETY: `if_nameindex` returns a heap-allocated array terminated by an entry with `if_index == 0`
    let head = unsafe { libc::if_nameindex() };
    if head.is_null() {
        return Err(anyhow!("if_nameindex failed: {}", io::Error::last_os_error()));
    }

    let mut names = BTreeSet::new();
    let mut cur = head;
    loop {
        // SAFETY: `cur` points within the terminated array returned by `if_nameindex`
        let entry = unsafe { &*cur };
        if entry.if_index == 0 && entry.if_name.is_null() {
            break;
        }
        if !entry.if_name.is_null() {
            // SAFETY: `if_name` is a NUL-terminated C string owned by `if_nameindex`
            let name = unsafe { CStr::from_ptr(entry.if_name) }.to_string_lossy().into_owned();
            names.insert(name);
        }
        // SAFETY: advancing to the next element before the sentinel
        cur = unsafe { cur.add(1) };
    }

    // SAFETY: `head` was allocated by `if_nameindex`
    unsafe { libc::if_freenameindex(head) };
    Ok(names)
}

#[cfg(windows)]
fn list_system_interface_names() -> Result<BTreeSet<String>> {
    use std::ptr;

    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2};

    let mut table_ptr: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: `GetIfTable2` allocates a `MIB_IF_TABLE2` and writes its pointer to `table_ptr`
    let status = unsafe { GetIfTable2(&mut table_ptr) };
    if status != NO_ERROR || table_ptr.is_null() {
        return Err(anyhow!("GetIfTable2 failed with code {status}"));
    }

    let mut names = BTreeSet::new();
    // SAFETY: `GetIfTable2` succeeded and initialized `NumEntries` rows in `Table`
    let count = unsafe { (*table_ptr).NumEntries } as usize;
    let rows_ptr = unsafe { ptr::addr_of!((*table_ptr).Table).cast::<MIB_IF_ROW2>() };
    for idx in 0..count {
        // SAFETY: `idx < count` stays within the entries populated by `GetIfTable2`
        let row = unsafe { &*rows_ptr.add(idx) };
        let len = row.Alias.iter().position(|&ch| ch == 0).unwrap_or(row.Alias.len());
        let alias = String::from_utf16_lossy(&row.Alias[..len]);
        if !alias.is_empty() {
            names.insert(alias);
        }
    }

    // SAFETY: `table_ptr` was allocated by `GetIfTable2`
    unsafe { FreeMibTable(table_ptr.cast()) };
    Ok(names)
}

#[cfg(target_os = "macos")]
fn configure_platform(tun_cfg: &mut Configuration, cfg: &TunConfig, name: Option<&str>) -> Result<()> {
    if let Some(name) = name {
        tun_cfg.tun_name(name);
    }
    tun_cfg.destination(cfg.address).platform_config(|p| {
        // macOS utun prepends a 4-byte protocol information header on every read/write; let `tun` strip and prepend it
        p.packet_information(true);
        // Disable `tun`'s built-in subnet route so TunnelRoutes controls all system routes explicitly
        p.enable_routing(false);
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn configure_platform(tun_cfg: &mut Configuration, _cfg: &TunConfig, name: Option<&str>) -> Result<()> {
    if let Some(name) = name {
        tun_cfg.tun_name(name);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn configure_platform(tun_cfg: &mut Configuration, _cfg: &TunConfig, name: Option<&str>) -> Result<()> {
    let exe = std::env::current_exe().context("failed to resolve helper executable path for wintun.dll")?;
    let wintun_path = exe.with_file_name("wintun.dll");

    // Do not set `destination` on Windows: `tun` 0.7 treats `destination` as an adapter default gateway
    tun_cfg.tun_name(name.unwrap_or("Wisp")).platform_config(|p| {
        p.wintun_file(wintun_path);
    });
    Ok(())
}

fn read_interface(dev: &AsyncDevice) -> Result<InterfaceId> {
    let name = dev.tun_name().context("failed to read TUN interface name")?;
    let raw_index = dev.tun_index().context("failed to read TUN interface index")?;
    let index = u32::try_from(raw_index).with_context(|| format!("invalid TUN interface index: {raw_index}"))?;

    Ok(InterfaceId::new(name, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_tun_name_and_availability() {
        let existing = BTreeSet::from([String::from("utun4"), String::from("Wisp-home")]);

        assert!(validate_tun_name("").is_err());

        #[cfg(target_os = "macos")]
        {
            assert!(validate_tun_name("utun5").is_ok());
            assert!(validate_tun_name("wisp0").is_err());
            assert!(validate_tun_name("utun").is_err());
            assert!(ensure_tun_name_available("utun5", &existing).is_ok());
            assert!(ensure_tun_name_available("utun4", &existing).is_err());
        }

        #[cfg(target_os = "windows")]
        {
            assert!(validate_tun_name("Wisp-work").is_ok());
            assert!(ensure_tun_name_available("Wisp-work", &existing).is_ok());
            assert!(ensure_tun_name_available("wisp-home", &existing).is_err());
        }
    }

    #[test]
    fn test_allocate_windows_tun_name() {
        assert_eq!(allocate_windows_tun_name(&BTreeSet::new()), "Wisp-0");

        let occupied = BTreeSet::from([String::from("Wisp-0"), String::from("wisp-1"), String::from("Ethernet")]);
        assert_eq!(allocate_windows_tun_name(&occupied), "Wisp-2");

        let with_gap = BTreeSet::from([String::from("Wisp-1")]);
        assert_eq!(allocate_windows_tun_name(&with_gap), "Wisp-0");
    }
}

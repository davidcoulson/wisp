#[cfg(unix)]
mod unix_impl {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::{Context, Result, anyhow};
    use tokio::io::unix::AsyncFd;

    /// Kernel-driven watcher notified when host IPv4 interface addresses change
    pub(crate) struct HostAddrWatcher {
        fd: AsyncFd<OwnedFd>,
    }

    impl HostAddrWatcher {
        /// Opens a non-blocking OS routing/netlink socket subscribed to IPv4 interface address changes
        pub(crate) fn open() -> Result<Self> {
            let owned = open_event_socket()?;
            // SAFETY: `owned` is an exclusively owned, non-blocking OS socket valid for the lifetime of `AsyncFd`
            let fd = unsafe { AsyncFd::register(owned) }.context("failed to register host address watcher with tokio reactor")?;
            Ok(Self { fd })
        }

        /// Suspends until the kernel reports a network change, returning whether a host address changed and not only a route
        pub(crate) async fn wait_change(&self) -> Result<bool> {
            loop {
                let mut guard = self.fd.readable().await.context("host address watcher wait failed")?;
                match drain_socket(self.fd.as_raw_fd()) {
                    Ok(Some(address_changed)) => return Ok(address_changed),
                    Ok(None) => guard.clear_ready(),
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    use libc::RTM_GET;
    #[cfg(target_os = "linux")]
    use libc::RTM_GETROUTE as RTM_GET;

    #[cfg(target_os = "linux")]
    fn open_event_socket() -> Result<OwnedFd> {
        // SAFETY: creating a netlink route socket with valid domain/type/protocol constants
        let raw_fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
        if raw_fd < 0 {
            return Err(anyhow!("failed to open AF_NETLINK socket: {}", io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is a newly created valid file descriptor owned exclusively here
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `sockaddr_nl` is a plain C struct zero-initialized before setting fields
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = (libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE) as u32;

        // SAFETY: binding `owned` to a properly initialized `sockaddr_nl`
        let rc =
            unsafe { libc::bind(owned.as_raw_fd(), (&raw const addr).cast::<libc::sockaddr>(), std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) };
        if rc != 0 {
            return Err(anyhow!("failed to bind AF_NETLINK socket: {}", io::Error::last_os_error()));
        }

        Ok(owned)
    }

    #[cfg(target_os = "macos")]
    fn open_event_socket() -> Result<OwnedFd> {
        // SAFETY: creating a BSD PF_ROUTE raw socket scoped to AF_INET routing/address messages
        let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
        if raw_fd < 0 {
            return Err(anyhow!("failed to open PF_ROUTE socket: {}", io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is a newly created valid file descriptor owned exclusively here
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: querying and setting O_NONBLOCK and FD_CLOEXEC on `owned`
        let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(anyhow!("failed to set O_NONBLOCK on PF_ROUTE socket: {}", io::Error::last_os_error()));
        }
        // SAFETY: setting FD_CLOEXEC on `owned`
        if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(anyhow!("failed to set FD_CLOEXEC on PF_ROUTE socket: {}", io::Error::last_os_error()));
        }

        Ok(owned)
    }

    /// Returns whether `msg` is about a host address, or `None` when it reports no change at all
    fn address_change(msg: &[u8]) -> Option<bool> {
        #[cfg(target_os = "macos")]
        let kind = i32::from(*msg.get(3)?);
        #[cfg(target_os = "linux")]
        let kind = u16::from_ne_bytes([*msg.get(4)?, *msg.get(5)?]);
        // The answer to a route lookup reaches every listener, so our own checks would trigger the next one
        (kind != RTM_GET).then_some(kind == libc::RTM_NEWADDR || kind == libc::RTM_DELADDR)
    }

    /// Reads all waiting messages, returning `None` when none of them reports a change
    fn drain_socket(raw_fd: i32) -> io::Result<Option<bool>> {
        let mut buf = [0u8; 4096];
        let mut change = None;
        loop {
            // SAFETY: `raw_fd` is a valid non-blocking socket and `buf` is writable for `buf.len()` bytes
            let n = unsafe { libc::recv(raw_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n > 0 {
                // `Some(true)` is the largest value, so an address change wins
                change = change.max(address_change(&buf[..n as usize]));
                continue;
            }
            if n == 0 {
                return Ok(change);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(change);
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_only_real_changes_are_reported() {
            let msg = |kind: u8| {
                if cfg!(target_os = "macos") {
                    [0, 0, 5, kind, 0, 0]
                } else {
                    [0, 0, 0, 0, kind, 0]
                }
            };
            assert_eq!(address_change(&msg(RTM_GET as u8)), None);
            assert_eq!(address_change(&msg(libc::RTM_NEWADDR as u8)), Some(true));
            assert_eq!(address_change(&msg(libc::RTM_DELADDR as u8)), Some(true));
            assert_eq!(address_change(&msg(2)), Some(false));
            assert_eq!(address_change(&[]), None);
        }

        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn test_route_lookup_is_not_a_change() {
            let watcher = HostAddrWatcher::open().unwrap();
            let status = std::process::Command::new("/sbin/route").args(["-n", "get", "127.0.0.1"]).output().unwrap().status;
            assert!(status.success());
            assert!(tokio::time::timeout(std::time::Duration::from_millis(200), watcher.wait_change()).await.is_err());
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;

    use anyhow::{Result, anyhow};
    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    /// Kernel-driven watcher notified when host IPv4 unicast addresses change
    pub(crate) struct HostAddrWatcher {
        handle: HANDLE,
        notify: Arc<Notify>,
        ctx_ptr: *const Notify,
    }

    // SAFETY: `handle` is only cancelled on `Drop` and `ctx_ptr` points to a `Sync` `Notify` owned by `Arc`
    unsafe impl Send for HostAddrWatcher {}
    // SAFETY: `wait_change` only touches `Arc<Notify>` which is `Sync`
    unsafe impl Sync for HostAddrWatcher {}

    impl HostAddrWatcher {
        /// Registers a Windows IP Helper unicast IPv4 address change notification callback
        pub(crate) fn open() -> Result<Self> {
            let notify = Arc::new(Notify::new());
            let ctx_ptr = Arc::into_raw(Arc::clone(&notify));
            let mut handle: HANDLE = ptr::null_mut();

            // SAFETY: `ctx_ptr` stays valid until after `CancelMibChangeNotify2` completes in `Drop`
            let status = unsafe { NotifyUnicastIpAddressChange(AF_INET, Some(on_unicast_ip_change), ctx_ptr.cast(), 0, &mut handle) };
            if status != NO_ERROR {
                // SAFETY: registration failed, reclaim the leaked Arc reference immediately
                unsafe { drop(Arc::from_raw(ctx_ptr)) };
                return Err(anyhow!("NotifyUnicastIpAddressChange failed with code {status}"));
            }

            Ok(Self { handle, notify, ctx_ptr })
        }

        /// Suspends until Windows delivers a host IPv4 address change callback
        pub(crate) async fn wait_change(&self) -> Result<bool> {
            self.notify.notified().await;
            Ok(true)
        }
    }

    impl Drop for HostAddrWatcher {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: cancels callback registration and waits for any in-flight callback to finish
                unsafe { CancelMibChangeNotify2(self.handle) };
            }
            // SAFETY: no callbacks can run after `CancelMibChangeNotify2` returns
            unsafe { drop(Arc::from_raw(self.ctx_ptr)) };
        }
    }

    unsafe extern "system" fn on_unicast_ip_change(
        caller_context: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if caller_context.is_null() {
            return;
        }
        // SAFETY: `caller_context` was created via `Arc::into_raw` on `Notify` and stays alive until `CancelMibChangeNotify2` completes
        let notify = unsafe { &*caller_context.cast::<Notify>() };
        notify.notify_one();
    }
}

#[cfg(unix)]
pub(crate) use self::unix_impl::HostAddrWatcher;
#[cfg(target_os = "windows")]
pub(crate) use self::windows_impl::HostAddrWatcher;

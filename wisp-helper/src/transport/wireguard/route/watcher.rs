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

        /// Suspends until the kernel delivers a host network address change event
        pub(crate) async fn wait_change(&self) -> Result<()> {
            loop {
                let mut guard = self.fd.readable().await.context("host address watcher wait failed")?;
                let received = drain_socket(self.fd.as_raw_fd())?;
                guard.clear_ready();
                if received {
                    return Ok(());
                }
            }
        }
    }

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
        addr.nl_groups = (libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_LINK) as u32;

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

    fn drain_socket(raw_fd: i32) -> io::Result<bool> {
        let mut buf = [0u8; 4096];
        let mut received_any = false;
        loop {
            // SAFETY: `raw_fd` is a valid non-blocking socket and `buf` is writable for `buf.len()` bytes
            let n = unsafe { libc::recv(raw_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n > 0 {
                received_any = true;
                continue;
            }
            if n == 0 {
                return Ok(received_any);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(received_any);
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ENOBUFS) {
                log::warn!("host network watcher socket buffer overflow (ENOBUFS), refreshing snapshot");
                return Ok(true);
            }
            return Err(err);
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
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    /// Kernel-driven watcher notified when host IPv4 unicast addresses or routes change
    pub(crate) struct HostAddrWatcher {
        notify: Arc<Notify>,
        ctx_ptr: *const Notify,

        addr_handle: HANDLE,
        route_handle: HANDLE,
    }

    // SAFETY: notification handles are only cancelled on `Drop` and `ctx_ptr` points to a `Sync` `Notify` owned by `Arc`
    unsafe impl Send for HostAddrWatcher {}
    // SAFETY: `wait_change` only touches `Arc<Notify>` which is `Sync`
    unsafe impl Sync for HostAddrWatcher {}

    impl HostAddrWatcher {
        /// Registers Windows IP Helper unicast IPv4 address and route change notification callbacks
        pub(crate) fn open() -> Result<Self> {
            let notify = Arc::new(Notify::new());
            let ctx_ptr = Arc::into_raw(Arc::clone(&notify));
            let mut addr_handle: HANDLE = ptr::null_mut();
            let mut route_handle: HANDLE = ptr::null_mut();

            // SAFETY: `ctx_ptr` stays valid until after both `CancelMibChangeNotify2` calls complete in `Drop`
            let addr_status = unsafe { NotifyUnicastIpAddressChange(AF_INET, Some(on_unicast_ip_change), ctx_ptr.cast(), 0, &mut addr_handle) };
            if addr_status != NO_ERROR {
                // SAFETY: registration failed, reclaim the leaked Arc reference immediately
                unsafe { drop(Arc::from_raw(ctx_ptr)) };
                return Err(anyhow!("NotifyUnicastIpAddressChange failed with code {addr_status}"));
            }

            // SAFETY: `ctx_ptr` stays valid until after both `CancelMibChangeNotify2` calls complete in `Drop`
            let route_status = unsafe { NotifyRouteChange2(AF_INET, Some(on_route_change), ctx_ptr.cast(), 0, &mut route_handle) };
            if route_status != NO_ERROR {
                if !addr_handle.is_null() {
                    // SAFETY: cancels the first registration and waits for any in-flight callback before reclaiming `ctx_ptr`
                    unsafe { CancelMibChangeNotify2(addr_handle) };
                }
                // SAFETY: no callbacks can run after `CancelMibChangeNotify2` returns
                unsafe { drop(Arc::from_raw(ctx_ptr)) };
                return Err(anyhow!("NotifyRouteChange2 failed with code {route_status}"));
            }

            Ok(Self {
                notify,
                ctx_ptr,
                addr_handle,
                route_handle,
            })
        }

        /// Suspends until Windows delivers a host IPv4 address or route change callback
        pub(crate) async fn wait_change(&self) -> Result<()> {
            self.notify.notified().await;
            Ok(())
        }
    }

    impl Drop for HostAddrWatcher {
        fn drop(&mut self) {
            if !self.addr_handle.is_null() {
                // SAFETY: cancels address callback registration and waits for any in-flight callback to finish
                unsafe { CancelMibChangeNotify2(self.addr_handle) };
            }
            if !self.route_handle.is_null() {
                // SAFETY: cancels route callback registration and waits for any in-flight callback to finish
                unsafe { CancelMibChangeNotify2(self.route_handle) };
            }
            // SAFETY: no callbacks can run after both `CancelMibChangeNotify2` calls return
            unsafe { drop(Arc::from_raw(self.ctx_ptr)) };
        }
    }

    unsafe extern "system" fn on_unicast_ip_change(
        caller_context: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: `caller_context` was created via `Arc::into_raw` on `Notify` and stays alive until `CancelMibChangeNotify2` completes
        unsafe { notify_from_context(caller_context) };
    }

    unsafe extern "system" fn on_route_change(caller_context: *const c_void, _row: *const MIB_IPFORWARD_ROW2, _notification_type: MIB_NOTIFICATION_TYPE) {
        // SAFETY: `caller_context` was created via `Arc::into_raw` on `Notify` and stays alive until `CancelMibChangeNotify2` completes
        unsafe { notify_from_context(caller_context) };
    }

    /// Signals the `Notify` stored behind `caller_context` if non-null
    ///
    /// # Safety
    /// `caller_context` must be either null or a valid pointer produced by `Arc::into_raw` on a `Notify` that outlives this call.
    unsafe fn notify_from_context(caller_context: *const c_void) {
        if caller_context.is_null() {
            return;
        }
        // SAFETY: guaranteed by caller contract
        let notify = unsafe { &*caller_context.cast::<Notify>() };
        notify.notify_one();
    }
}

#[cfg(unix)]
pub(crate) use self::unix_impl::HostAddrWatcher;
#[cfg(target_os = "windows")]
pub(crate) use self::windows_impl::HostAddrWatcher;

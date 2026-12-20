#[cfg(unix)]
mod unix_impl {
    use std::io;
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    use anyhow::{Context, Result, anyhow};
    use tokio::io::unix::AsyncFd;

    const WATCHER_RECV_BUF_BYTES: libc::c_int = 256 * 1024;
    const INITIAL_REOPEN_BACKOFF: Duration = Duration::from_millis(100);
    const MAX_REOPEN_BACKOFF: Duration = Duration::from_secs(30);

    /// Kernel-driven watcher notified when host IPv4 addresses or routes change
    pub(crate) struct HostNetworkWatcher {
        fd: Option<AsyncFd<OwnedFd>>,
        reopen_backoff: Duration,
    }

    impl HostNetworkWatcher {
        /// Opens a non-blocking OS routing/netlink socket subscribed to IPv4 address and route changes
        pub(crate) fn open() -> Result<Self> {
            let fd = register_event_socket()?;
            Ok(Self {
                fd: Some(fd),
                reopen_backoff: INITIAL_REOPEN_BACKOFF,
            })
        }

        /// Suspends until the kernel delivers a host network change event, recreating the socket with backoff on read errors
        pub(crate) async fn wait_change(&mut self) {
            loop {
                if self.fd.is_none() {
                    self.reopen_with_backoff().await;
                    return;
                }

                let fd = self.fd.as_ref().expect("watcher fd checked above");
                let Ok(mut guard) = fd.readable().await else {
                    log::warn!("host network watcher readiness wait failed, recreating socket");
                    self.fd = None;
                    continue;
                };

                match drain_socket(fd.as_raw_fd()) {
                    Ok(received) => {
                        guard.clear_ready();
                        self.reopen_backoff = INITIAL_REOPEN_BACKOFF;
                        if received {
                            return;
                        }
                    }
                    Err(err) => {
                        log::warn!("host network watcher read failed, recreating socket: {err}");
                        drop(guard);
                        self.fd = None;
                    }
                }
            }
        }

        async fn reopen_with_backoff(&mut self) {
            loop {
                tokio::time::sleep(self.reopen_backoff).await;
                match register_event_socket() {
                    Ok(fd) => {
                        self.fd = Some(fd);
                        self.reopen_backoff = INITIAL_REOPEN_BACKOFF;
                        log::info!("host network watcher socket recreated");
                        return;
                    }
                    Err(err) => {
                        log::warn!("failed to recreate host network watcher socket: {err:#}");
                        self.reopen_backoff = (self.reopen_backoff * 2).min(MAX_REOPEN_BACKOFF);
                    }
                }
            }
        }
    }

    fn register_event_socket() -> Result<AsyncFd<OwnedFd>> {
        let owned = open_event_socket()?;
        // SAFETY: `owned` is an exclusively owned, non-blocking OS socket valid for the lifetime of `AsyncFd`
        unsafe { AsyncFd::register(owned) }.context("failed to register host network watcher with tokio reactor")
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
        try_enlarge_recv_buf(&owned);

        // SAFETY: `sockaddr_nl` is a plain C struct zero-initialized before setting fields
        let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = (libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_LINK) as u32;

        // SAFETY: binding `owned` to a properly initialized `sockaddr_nl`
        let rc = unsafe { libc::bind(owned.as_raw_fd(), (&raw const addr).cast::<libc::sockaddr>(), mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t) };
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
        try_enlarge_recv_buf(&owned);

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

    fn try_enlarge_recv_buf(fd: &OwnedFd) {
        let size = WATCHER_RECV_BUF_BYTES;
        // SAFETY: `size` is a valid `c_int` passed to `setsockopt(SO_RCVBUF)`
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const size).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            log::debug!("failed to enlarge host network watcher SO_RCVBUF: {}", io::Error::last_os_error());
        }
    }

    /// Drains queued kernel events until `WouldBlock` so edge-triggered readiness can be cleared safely.
    ///
    /// Returns `Ok(true)` if at least one datagram or `ENOBUFS` overflow was observed, or `Ok(false)` on a spurious wakeup.
    fn drain_socket(raw_fd: i32) -> io::Result<bool> {
        let mut buf = [0u8; 4096];
        // Distinguishes actual kernel events (or ENOBUFS overflow) from spurious AsyncFd::readable wakeups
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
                log::warn!("host network watcher socket buffer overflow (ENOBUFS), draining remaining events");
                received_any = true;
                continue;
            }
            return Err(err);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_drain_socket_reads_all_queued_datagrams_until_would_block() {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: creating a local AF_UNIX SOCK_DGRAM socketpair for drain verification
            assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) }, 0);
            let writer = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let reader = unsafe { OwnedFd::from_raw_fd(fds[1]) };

            let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }, 0);

            // Empty socket returns false without blocking
            assert!(!drain_socket(reader.as_raw_fd()).unwrap());

            let payload = [1u8; 32];
            for _ in 0..8 {
                let sent = unsafe { libc::send(writer.as_raw_fd(), payload.as_ptr().cast(), payload.len(), 0) };
                assert_eq!(sent as usize, payload.len());
            }

            // First drain consumes all queued datagrams; second drain sees empty socket
            assert!(drain_socket(reader.as_raw_fd()).unwrap());
            assert!(!drain_socket(reader.as_raw_fd()).unwrap());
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
    pub(crate) struct HostNetworkWatcher {
        notify: Arc<Notify>,
        ctx_ptr: *const Notify,

        addr_handle: HANDLE,
        route_handle: HANDLE,
    }

    // SAFETY: notification handles are only cancelled on `Drop` and `ctx_ptr` points to a `Sync` `Notify` owned by `Arc`
    unsafe impl Send for HostNetworkWatcher {}
    // SAFETY: `wait_change` only touches `Arc<Notify>` which is `Sync`
    unsafe impl Sync for HostNetworkWatcher {}

    impl HostNetworkWatcher {
        /// Registers Windows IP Helper unicast IPv4 address and route change notification callbacks
        pub(crate) fn open() -> Result<Self> {
            let notify = Arc::new(Notify::new());
            let ctx_ptr = Arc::into_raw(Arc::clone(&notify));
            let mut addr_handle: HANDLE = ptr::null_mut();
            let mut route_handle: HANDLE = ptr::null_mut();

            // SAFETY: `ctx_ptr` stays valid until after both `CancelMibChangeNotify2` calls succeed in `Drop`
            let addr_status = unsafe { NotifyUnicastIpAddressChange(AF_INET, Some(on_unicast_ip_change), ctx_ptr.cast(), 0, &mut addr_handle) };
            if addr_status != NO_ERROR {
                // SAFETY: registration failed, reclaim the leaked Arc reference immediately
                unsafe { drop(Arc::from_raw(ctx_ptr)) };
                return Err(anyhow!("NotifyUnicastIpAddressChange failed with code {addr_status}"));
            }

            // SAFETY: `ctx_ptr` stays valid until after both `CancelMibChangeNotify2` calls succeed in `Drop`
            let route_status = unsafe { NotifyRouteChange2(AF_INET, Some(on_route_change), ctx_ptr.cast(), 0, &mut route_handle) };
            if route_status != NO_ERROR {
                let mut cancelled = true;
                if !addr_handle.is_null() {
                    // SAFETY: cancels the first registration and waits for any in-flight callback before reclaiming `ctx_ptr`
                    let status = unsafe { CancelMibChangeNotify2(addr_handle) };
                    cancelled = status == NO_ERROR;
                }
                if cancelled {
                    // SAFETY: no callbacks can run after `CancelMibChangeNotify2` succeeds
                    unsafe { drop(Arc::from_raw(ctx_ptr)) };
                } else {
                    log::warn!("CancelMibChangeNotify2 failed during rollback; leaking watcher notify context to prevent UAF");
                }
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
        pub(crate) async fn wait_change(&mut self) {
            self.notify.notified().await;
        }
    }

    impl Drop for HostNetworkWatcher {
        fn drop(&mut self) {
            let addr_cancelled = if self.addr_handle.is_null() {
                true
            } else {
                // SAFETY: cancels address callback registration and waits for any in-flight callback to finish
                let status = unsafe { CancelMibChangeNotify2(self.addr_handle) };
                status == NO_ERROR
            };
            let route_cancelled = if self.route_handle.is_null() {
                true
            } else {
                // SAFETY: cancels route callback registration and waits for any in-flight callback to finish
                let status = unsafe { CancelMibChangeNotify2(self.route_handle) };
                status == NO_ERROR
            };

            if addr_cancelled && route_cancelled {
                // SAFETY: no callbacks can run after both `CancelMibChangeNotify2` calls succeed
                unsafe { drop(Arc::from_raw(self.ctx_ptr)) };
            } else {
                log::warn!("CancelMibChangeNotify2 failed on drop; retaining watcher notify context to prevent UAF");
            }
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
pub(crate) use self::unix_impl::HostNetworkWatcher;
#[cfg(target_os = "windows")]
pub(crate) use self::windows_impl::HostNetworkWatcher;

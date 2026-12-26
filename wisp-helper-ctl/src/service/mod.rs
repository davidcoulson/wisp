#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use self::linux::{default_log_path, install, name, probe, uninstall};
#[cfg(target_os = "macos")]
pub(crate) use self::macos::{awaits_approval, default_log_path, install, name, open_approval_settings, probe, uninstall};
#[cfg(target_os = "windows")]
pub(crate) use self::windows::{default_log_path, install, name, probe, uninstall};

/// Only macOS has helpers that wait to be allowed in the system settings
#[cfg(not(target_os = "macos"))]
pub(crate) const fn awaits_approval() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub(crate) const fn open_approval_settings() {}

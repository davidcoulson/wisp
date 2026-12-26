//! Host OS infrastructure adapters implementing outbound `ui/` ports and runtime helpers

mod instance_lock;
mod logging;
pub mod login_item;
mod memory;
mod notifier;
mod settings_launcher;
#[cfg(unix)]
pub mod update;

pub use self::instance_lock::InstanceLock;
pub use self::logging::{AppLogger, LogFiles, default_app_log_path};
pub use self::memory::trim_memory;
pub use self::notifier::SystemNotifier;
pub use self::settings_launcher::{CHECK_UPDATE_REQUEST, EXIT_CODE_CANCELLED, EXIT_CODE_SAVED, SAVED_NOTICE, SubprocessSettingsLauncher};

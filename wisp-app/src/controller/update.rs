//! Runs looks for releases and downloads off the main thread and reports them to the event loop

use std::sync::{Arc, Mutex};

use anyhow::Result;
use winit::event_loop::EventLoopProxy;

use crate::controller::AppKernel;
use crate::system::update;
use crate::ui::AppEvent;
use crate::ui::menu::UpdateController;

/// Update domain controller implementing [`UpdateController`]
pub struct AppUpdateController {
    kernel: Arc<Mutex<AppKernel>>,
    waker: EventLoopProxy<AppEvent>,
}

impl AppUpdateController {
    /// Creates an update controller that reads the preference from `kernel` and reports through `waker`
    pub const fn new(kernel: Arc<Mutex<AppKernel>>, waker: EventLoopProxy<AppEvent>) -> Self {
        Self { kernel, waker }
    }

    fn spawn(&self, work: impl FnOnce() -> AppEvent + Send + 'static) {
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let _ = waker.send_event(work());
        });
    }
}

impl UpdateController for AppUpdateController {
    fn daily_check_enabled(&self) -> bool {
        self.kernel.lock().is_ok_and(|k| k.settings().check_for_updates)
    }

    fn declined(&self) -> Option<String> {
        self.kernel.lock().ok().and_then(|k| k.settings().declined_update)
    }

    fn decline(&self, version: &str) {
        if let Ok(mut kernel) = self.kernel.lock() {
            kernel.remember(|settings| settings.declined_update = Some(version.to_owned()));
        }
    }

    fn check(&self, manual: bool) {
        self.spawn(move || AppEvent::UpdateChecked {
            manual,
            newer: update::newer_release().map_err(|err| format!("{err:#}")),
        });
    }

    fn stage(&self, version: String) {
        log::info!("downloading update, version={version}");
        self.spawn(move || AppEvent::UpdateStaged(update::stage(&version).map_err(|err| format!("{err:#}"))));
    }

    fn install(&self) -> Result<()> {
        log::info!("installing update");
        update::install_and_relaunch()
    }
}

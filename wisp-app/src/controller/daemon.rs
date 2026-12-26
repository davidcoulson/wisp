use std::sync::{Arc, Mutex};

use winit::event_loop::EventLoopProxy;
use wisp_helper_ctl::DaemonStatus;

use crate::controller::AppKernel;
use crate::ui::AppEvent;
use crate::ui::menu::DaemonController;

/// Daemon deployment domain controller implementing [`DaemonController`] against [`AppKernel`]
pub struct AppDaemonController {
    kernel: Arc<Mutex<AppKernel>>,
    waker: EventLoopProxy<AppEvent>,
}

impl AppDaemonController {
    /// Creates a daemon deployment controller backed by `kernel` that reports through `waker`
    pub const fn new(kernel: Arc<Mutex<AppKernel>>, waker: EventLoopProxy<AppEvent>) -> Self {
        Self { kernel, waker }
    }
}

impl DaemonController for AppDaemonController {
    fn service_name(&self) -> &'static str {
        self.kernel.lock().map_or("wisp-helper", |k| k.daemon().service_name())
    }

    fn status(&self) -> DaemonStatus {
        self.kernel.lock().map_or(DaemonStatus::NotInstalled, |k| k.daemon().status(k.tunnel().client()))
    }

    fn change(&self, install: bool) {
        // The kernel stays unlocked meanwhile, since the menu reads it to draw itself
        let parts = self.kernel.lock().map(|k| (k.daemon().clone(), k.tunnel().client().clone()));
        let waker = self.waker.clone();
        let parts = parts.map_err(|_| anyhow::anyhow!("application state lock poisoned"));
        std::thread::spawn(move || {
            let action = if install { "install" } else { "uninstall" };
            log::info!("helper daemon {action} started");
            let result = parts.and_then(|(daemon, client)| if install { daemon.install(&client) } else { daemon.uninstall(&client) });
            match &result {
                Ok(()) => log::info!("helper daemon {action} done"),
                Err(err) => log::error!("helper daemon {action} failed: {err:#}"),
            }
            let _ = waker.send_event(AppEvent::HelperChanged {
                install,
                result: result.map_err(Arc::new),
            });
        });
    }
}

use std::io::{BufRead as _, BufReader, Write as _};
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use winit::event_loop::EventLoopProxy;

use crate::ui::menu::SettingsWindowOpener;
use crate::ui::{AppEvent, SettingsPage, WindowRequest};

/// Exit code emitted by the `--settings` subprocess when changes are saved
pub const EXIT_CODE_SAVED: i32 = 0;
/// Exit code emitted by the `--settings` subprocess when closed without saving
pub const EXIT_CODE_CANCELLED: i32 = 2;

/// Line the `--settings` subprocess prints to ask for a look for a newer release
pub const CHECK_UPDATE_REQUEST: &str = "check-for-updates";
/// Line the `--settings` subprocess prints each time it saved something
pub const SAVED_NOTICE: &str = "saved";

const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(80);

/// Launches a single `--settings` child window and notifies the event loop when saved
pub struct SubprocessSettingsLauncher {
    child: Arc<Mutex<Option<Child>>>,
    waker: EventLoopProxy<AppEvent>,
}

impl SubprocessSettingsLauncher {
    /// Creates a subprocess launcher bound to `waker`
    pub fn new(waker: EventLoopProxy<AppEvent>) -> Self {
        Self {
            waker,
            child: Arc::new(Mutex::new(None)),
        }
    }
}

fn send(child: &mut Child, request: &WindowRequest) -> Result<()> {
    let input = child.stdin.as_mut().context("settings window takes no requests")?;
    writeln!(input, "{}", request.to_line()).context("failed to reach the settings window")
}

impl SettingsWindowOpener for SubprocessSettingsLauncher {
    fn open_settings(&self, page: SettingsPage, tunnel: Option<&(String, bool)>) -> Result<()> {
        let request = WindowRequest::Show { page, tunnel: tunnel.cloned() };
        let mut guard = self.child.lock().map_err(|_| anyhow!("settings window lock poisoned"))?;
        // A window that is open keeps its unsaved edits and comes to the front
        if let Some(existing) = guard.as_mut()
            && existing.try_wait().ok().flatten().is_none()
        {
            // A window on another desktop does not redraw, so it would not see the request until it is active
            #[cfg(target_os = "macos")]
            if let Some(app) = objc2_app_kit::NSRunningApplication::runningApplicationWithProcessIdentifier(existing.id().cast_signed()) {
                app.activateWithOptions(objc2_app_kit::NSApplicationActivationOptions::ActivateAllWindows);
            }
            return send(existing, &request);
        }

        let exe = std::env::current_exe().context("failed to resolve current executable path")?;
        let mut cmd = Command::new(exe);
        match page {
            SettingsPage::Tunnels => cmd.arg("--settings=tunnels"),
            SettingsPage::General => cmd.arg("--settings=general"),
            SettingsPage::Advanced => cmd.arg("--settings=advanced"),
        };
        #[cfg(target_os = "linux")]
        if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
            // Prefer XWayland/X11 native compositor frames over winit Wayland CSD (sctk-adwaita)
            cmd.env_remove("WAYLAND_DISPLAY");
        }
        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut spawned = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().context("failed to launch settings window subprocess")?;
        if let Some(output) = spawned.stdout.take() {
            let waker = self.waker.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(output).lines().map_while(std::io::Result::ok) {
                    if line == CHECK_UPDATE_REQUEST {
                        let _ = waker.send_event(AppEvent::CheckForUpdates);
                    } else if line == SAVED_NOTICE {
                        let _ = waker.send_event(AppEvent::SettingsSaved);
                    }
                }
            });
        }
        if tunnel.is_some() {
            send(&mut spawned, &request)?;
        }
        *guard = Some(spawned);
        drop(guard);

        let slot = Arc::clone(&self.child);
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let exit_code = loop {
                std::thread::sleep(CHILD_POLL_INTERVAL);
                let Ok(mut guard) = slot.lock() else {
                    return;
                };
                let Some(child) = guard.as_mut() else {
                    return;
                };
                match child.try_wait() {
                    Ok(Some(status)) => {
                        *guard = None;
                        break status.code();
                    }
                    Ok(None) => {}
                    Err(_) => {
                        *guard = None;
                        return;
                    }
                }
            };

            if exit_code == Some(EXIT_CODE_SAVED) {
                let _ = waker.send_event(AppEvent::SettingsSaved);
            } else {
                let _ = waker.send_event(AppEvent::SettingsClosed);
            }
        });

        Ok(())
    }

    fn update_checked(&self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(child) = guard.as_mut()
            && let Err(err) = send(child, &WindowRequest::UpdateChecked)
        {
            log::warn!("{err:#}");
        }
    }

    fn close(&self) {
        let Ok(mut guard) = self.child.lock() else {
            return;
        };
        // Asked, not killed: a window with unsaved edits stays to ask about them, and closes on its own
        if let Some(mut child) = guard.take()
            && let Err(err) = send(&mut child, &WindowRequest::Close)
        {
            log::warn!("{err:#}");
        }
    }
}

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject};
use objc2_foundation::{NSError, NSString};

use crate::daemon::InstalledState;
use crate::owner::OwnerPrincipal;

const SERVICE_NAME: &str = "io.coulson.wisp.helper";
const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/io.coulson.wisp.helper";
const HELPER_PLIST: &str = "/Library/LaunchDaemons/io.coulson.wisp.helper.plist";
const CONTROL_SOCKET: &str = "/var/run/wisp.sock";
/// Launch daemon description inside the app bundle, for macOS 13 and later
const LOGIN_ITEM_PLIST: &str = "io.coulson.wisp.daemon.plist";
const REGISTER_RETRIES: usize = 20;
const REGISTER_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);
const STATUS_ENABLED: isize = 1;
const STATUS_REQUIRES_APPROVAL: isize = 2;

// SMAppService is looked up at run time, as it is missing on macOS 12
#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

/// Helper registered as a background item, which the user allows in System Settings in place of typing a password
struct LoginItem(Retained<AnyObject>);

impl LoginItem {
    /// Returns the item when this app bundle carries it and macOS knows the API
    fn find() -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let exe = std::env::current_exe().ok()?;
        // The bundled helper obeys the owner of the app; for an app installed by someone else, only the password route works
        // SAFETY: `getuid` takes no arguments and cannot fail
        if exe.metadata().ok()?.uid() != unsafe { libc::getuid() } {
            return None;
        }
        let contents = exe.parent()?.parent()?.to_path_buf();
        if !contents.join("Library/LaunchDaemons").join(LOGIN_ITEM_PLIST).exists() {
            return None;
        }
        let class = AnyClass::get(c"SMAppService")?;
        // SAFETY: the class method takes an NSString and returns an object
        let service: Option<Retained<AnyObject>> = unsafe { msg_send![class, daemonServiceWithPlistName: &*NSString::from_str(LOGIN_ITEM_PLIST)] };
        service.map(Self)
    }

    fn status(&self) -> isize {
        // SAFETY: `status` returns an NSInteger enum
        unsafe { msg_send![&*self.0, status] }
    }

    fn register(&self) -> Result<()> {
        // SAFETY: the method returns a BOOL and an NSError
        let done: std::result::Result<(), Retained<NSError>> = unsafe { msg_send![&*self.0, registerAndReturnError: _] };
        // Checked first, as a registration may succeed and still wait for the user
        if self.status() == STATUS_REQUIRES_APPROVAL {
            return Err(crate::ApprovalNeeded.into());
        }
        if done.is_ok() || self.status() == STATUS_ENABLED {
            return Ok(());
        }
        let reason = done.err().map(|err| err.localizedDescription().to_string()).unwrap_or_default();
        Err(anyhow::anyhow!("failed to register the helper (status {}): {reason}", self.status()))
    }

    fn unregister(&self) -> Result<()> {
        // SAFETY: the method returns a BOOL and an NSError
        let done: std::result::Result<(), Retained<NSError>> = unsafe { msg_send![&*self.0, unregisterAndReturnError: _] };
        done.map_err(|err| anyhow::anyhow!("failed to unregister the helper: {}", err.localizedDescription()))
    }
}

/// Whether a helper installed with the password, by this or an older version, is still there
fn has_classic_install() -> bool {
    Path::new(HELPER_BIN).exists() || Path::new(HELPER_PLIST).exists()
}

pub(crate) fn name() -> &'static str {
    SERVICE_NAME
}

pub(crate) fn default_log_path() -> PathBuf {
    // launchd opens this as root, so it must not sit in a directory the user can swap for a symlink
    PathBuf::from("/var/log/wisp-tunnel.log")
}

pub(crate) fn probe(log_path: &Path, owner: &OwnerPrincipal) -> InstalledState {
    if let Some(item) = LoginItem::find() {
        // Both helpers would claim the same socket, so the classic one has to go first
        if has_classic_install() {
            return InstalledState::ConfigOutdated;
        }
        return match item.status() {
            STATUS_ENABLED => InstalledState::ConfigCurrent,
            STATUS_REQUIRES_APPROVAL => InstalledState::NeedsApproval,
            _ => InstalledState::Missing,
        };
    }

    let bin_exists = Path::new(HELPER_BIN).exists();
    let plist_exists = Path::new(HELPER_PLIST).exists();
    if !bin_exists && !plist_exists {
        return InstalledState::Missing;
    }

    if !bin_exists || !plist_exists {
        return InstalledState::ConfigOutdated;
    }

    let expected_plist = render_plist(log_path, owner);
    if fs::read_to_string(HELPER_PLIST).ok().as_deref() == Some(expected_plist.as_str()) {
        InstalledState::ConfigCurrent
    } else {
        InstalledState::ConfigOutdated
    }
}

pub(crate) fn install(helper_bin: &Path, log_path: &Path, owner: &OwnerPrincipal) -> Result<()> {
    if let Some(item) = LoginItem::find() {
        if has_classic_install() {
            uninstall_classic()?;
        }
        // An enabled item still runs the helper of the previous app version
        if item.status() == STATUS_ENABLED {
            item.unregister()?;
        }
        // macOS takes a few seconds to finish an unregistration, and until then refuses the new one as "not permitted"
        let mut result = item.register();
        for _ in 0..REGISTER_RETRIES {
            if result.as_ref().map_or_else(|err| err.is::<crate::ApprovalNeeded>(), |()| true) {
                break;
            }
            std::thread::sleep(REGISTER_RETRY_INTERVAL);
            result = item.register();
        }
        return result;
    }

    let plist = render_plist(log_path, owner);
    let cmd = build_install_command(helper_bin, &plist, log_path, owner);
    run_admin_shell(&cmd, "Wisp needs your password to install its helper service.")
}

/// Whether the helper waits for the user to allow it
pub(crate) fn awaits_approval() -> bool {
    LoginItem::find().is_some_and(|item| item.status() == STATUS_REQUIRES_APPROVAL)
}

/// Opens the Login Items page of System Settings, where the helper is allowed
pub(crate) fn open_approval_settings() {
    if let Some(class) = AnyClass::get(c"SMAppService") {
        // SAFETY: a class method without arguments
        let _: () = unsafe { msg_send![class, openSystemSettingsLoginItems] };
    }
}

pub(crate) fn uninstall() -> Result<()> {
    if let Some(item) = LoginItem::find() {
        if item.status() == STATUS_ENABLED || item.status() == STATUS_REQUIRES_APPROVAL {
            item.unregister()?;
        }
        if !has_classic_install() {
            return Ok(());
        }
    }
    uninstall_classic()
}

fn uninstall_classic() -> Result<()> {
    let cmd = format!(
        "(launchctl bootout system/{SERVICE_NAME} 2>/dev/null || true) && rm -f {} {} {}",
        shell_quote(HELPER_PLIST),
        shell_quote(HELPER_BIN),
        shell_quote(CONTROL_SOCKET)
    );
    run_admin_shell(&cmd, "Wisp needs your password to remove its old helper service.")
}

fn render_plist(log_path: &Path, owner: &OwnerPrincipal) -> String {
    let log_file = escape_xml(&log_path.to_string_lossy());
    let owner_arg = escape_xml(&owner.as_cli_arg());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{SERVICE_NAME}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{HELPER_BIN}</string>
        <string>--owner</string>
        <string>{owner_arg}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_file}</string>
    <key>StandardErrorPath</key>
    <string>{log_file}</string>
</dict>
</plist>
"#
    )
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn shell_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn build_install_command(bundled_helper: &Path, plist: &str, log_path: &Path, owner: &OwnerPrincipal) -> String {
    let log_file = shell_quote(&log_path.to_string_lossy());
    let log_owner = shell_quote(&owner.as_cli_arg());
    let helper_src = shell_quote(&bundled_helper.to_string_lossy());
    let helper_dst = shell_quote(HELPER_BIN);
    let plist_dst = shell_quote(HELPER_PLIST);
    let plist_stage = shell_quote(&format!("{HELPER_PLIST}.new"));
    let plist_args = plist.lines().map(shell_quote).collect::<Vec<_>>().join(" ");

    format!(
        "mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons && \
         install -o root -g wheel -m 755 {helper_src} {helper_dst} && \
         printf '%s\\n' {plist_args} > {plist_stage} && \
         chown root:wheel {plist_stage} && \
         chmod 644 {plist_stage} && \
         mv -f {plist_stage} {plist_dst} && \
         touch {log_file} && chown {log_owner} {log_file} && chmod 644 {log_file} && \
         (launchctl bootout system/{SERVICE_NAME} 2>/dev/null || true) && \
         launchctl bootstrap system {plist_dst}"
    )
}

/// Runs `cmd` as root after the password prompt, which shows `reason`
fn run_admin_shell(cmd: &str, reason: &str) -> Result<()> {
    let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with prompt \"{reason}\" with administrator privileges");
    let output = Command::new("osascript").arg("-e").arg(script).output().context("failed to invoke osascript for administrator privileges")?;
    if output.status.success() {
        return Ok(());
    }
    admin_shell_error(String::from_utf8_lossy(&output.stderr).trim())
}

/// Tells a cancelled password prompt, AppleScript error -128, from a real failure, whose text is kept
fn admin_shell_error(stderr: &str) -> Result<()> {
    if stderr.contains("(-128)") {
        return Err(crate::Cancelled.into());
    }
    Err(anyhow::anyhow!("failed to run with administrator privileges: {stderr}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Copy the test program into `Wisp.app/Contents/MacOS` and run it there with `--ignored`; it registers nothing
    #[test]
    #[ignore = "must run from inside a built Wisp.app"]
    fn test_login_item_is_known_to_macos() {
        let item = LoginItem::find().expect("the bundle carries the launch daemon description");
        println!("login item status={}", item.status());
        // An item that was never registered reports 3, not found
        assert!((0..=3).contains(&item.status()));
    }

    #[test]
    fn test_cancelled_password_prompt_is_not_a_failure() {
        let cancelled = admin_shell_error("0:71: execution error: User canceled. (-128)").unwrap_err();
        assert!(cancelled.is::<crate::Cancelled>());
        let failed = admin_shell_error("0:71: execution error: install: no such file (1)").unwrap_err();
        assert!(!failed.is::<crate::Cancelled>() && failed.to_string().contains("no such file"));
    }

    #[test]
    fn test_shell_quote() {
        assert_eq!(shell_quote("/Applications/Wisp.app"), "'/Applications/Wisp.app'");
        assert_eq!(shell_quote("/Users/o'neil/Wisp.app"), "'/Users/o'\\''neil/Wisp.app'");
    }

    #[test]
    fn test_render_plist_and_install_command() {
        let owner = OwnerPrincipal::parse("501").unwrap();
        let plist = render_plist(Path::new("/Users/a&b'c/Library/Logs/Wisp/tunnel.log"), &owner);
        assert!(plist.contains("<string>--owner</string>"));
        assert!(plist.contains("<string>501</string>"));
        assert!(plist.contains("/Users/a&amp;b&apos;c/Library/Logs/Wisp/tunnel.log"));

        let cmd = build_install_command(Path::new("/Users/o'neil/Wisp.app/Contents/MacOS/wisp-helper"), &plist, Path::new("/var/log/wisp-tunnel.log"), &owner);
        assert!(!cmd.contains("/tmp/"));
        assert!(!cmd.contains('\n'));
        assert!(cmd.contains("'/Users/o'\\''neil/Wisp.app/Contents/MacOS/wisp-helper'"));
        assert!(cmd.contains("install -o root -g wheel -m 755"));
        assert!(cmd.contains("chown '501' '/var/log/wisp-tunnel.log'"));
    }
}

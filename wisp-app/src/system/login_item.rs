//! Starts Wisp when the user logs in, through a per-user LaunchAgent

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

const LABEL: &str = "io.coulson.wisp.login";
const OLD_LABEL: &str = "io.github.zen1f.wisp.login";

/// Returns whether this platform can start Wisp at login
// shortcut: macOS only, add an autostart .desktop file or a Run registry key when the other platforms are used
pub const fn is_supported() -> bool {
    cfg!(target_os = "macos")
}

/// Returns whether Wisp starts at login
pub fn is_enabled() -> bool {
    is_supported() && agent_path().is_ok_and(|path| path.exists())
}

/// Switches starting at login on or off; it takes effect at the next login
pub fn set_enabled(enabled: bool) -> Result<()> {
    if !is_supported() {
        return Ok(());
    }
    let path = agent_path()?;
    if !enabled {
        return match fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err).with_context(|| format!("failed to remove {}", path.display())),
            _ => Ok(()),
        };
    }

    let agent = agent_plist(&env::current_exe().context("failed to find the Wisp app")?)?;
    fs::create_dir_all(path.parent().unwrap_or(&path)).context("failed to create the LaunchAgents folder")?;
    fs::write(&path, agent).with_context(|| format!("failed to write {}", path.display()))
}

/// Points the login item at the running app, in case it was moved since
pub fn refresh() {
    // The agent written before the app was renamed is replaced by one with the new name
    let old = agent_path().map(|path| path.with_file_name(format!("{OLD_LABEL}.plist")));
    let had_old = old.is_ok_and(|old| fs::remove_file(old).is_ok());
    if (had_old || is_enabled())
        && let Err(err) = set_enabled(true)
    {
        log::warn!("failed to update the login item: {err:#}");
    }
}

fn agent_path() -> Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow!("home folder not found"))?;
    Ok(home.join("Library/LaunchAgents").join(format!("{LABEL}.plist")))
}

fn agent_plist(exe: &Path) -> Result<String> {
    let bundle = exe.ancestors().find(|dir| dir.extension().is_some_and(|ext| ext == "app"));
    let bundle = bundle.and_then(Path::to_str).ok_or_else(|| anyhow!("Wisp is not running from Wisp.app"))?;
    // Both paths are gone after the disk image is ejected or the Mac restarts
    anyhow::ensure!(
        !bundle.starts_with("/Volumes/") && !bundle.contains("/AppTranslocation/"),
        "move Wisp to the Applications folder first, then open it from there"
    );
    let bundle = bundle.replace('&', "&amp;").replace('<', "&lt;");
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>AssociatedBundleIdentifiers</key>
    <string>io.coulson.wisp</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/open</string>
        <string>{bundle}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_agent_opens_the_installed_app_only() {
        let plist = agent_plist(Path::new("/Applications/A & B/Wisp.app/Contents/MacOS/Wisp")).unwrap();
        assert!(plist.contains("<string>/Applications/A &amp; B/Wisp.app</string>"));
        assert!(agent_plist(Path::new("/Volumes/Wisp/Wisp.app/Contents/MacOS/Wisp")).is_err());
        assert!(agent_plist(Path::new("/usr/bin/wisp-app")).is_err());
    }
}

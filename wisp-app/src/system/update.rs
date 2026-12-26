//! Self-update from the fork's GitHub releases; a download is only installed with a valid signature of the release key

use std::fs;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, UnparsedPublicKey};

const RELEASES: &str = "https://github.com/davidcoulson/wisp/releases";
/// Public half of the key the release workflow signs with, which also checks that the two still match
const PUBLIC_KEY: &str = "la9DNqrR536/FxMpbje8xlOR/ZfwZ+/yDJZ2YoQWaU8=";
const APP: &str = "/Applications/Wisp.app";
/// Next to the app, so that the swap is a rename on one volume
const STAGED: &str = "/Applications/.Wisp-update.app";
const OLD: &str = "/Applications/.Wisp-old.app";
const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// Returns the version of the latest release if it is newer than this app
pub fn newer_release() -> Result<Option<String>> {
    // GitHub redirects `latest` to the page of its tag, which needs no API and has no rate limit
    let target = run(Command::new("/usr/bin/curl").args(CURL).args(["-o", "/dev/null", "-w", "%{redirect_url}", &format!("{RELEASES}/latest")]))?;
    let latest = target.strip_prefix(&format!("{RELEASES}/tag/"));
    Ok(latest.filter(|version| is_newer(version, CURRENT)).map(str::to_owned))
}

/// Downloads `version`, verifies it and puts it next to the installed app, which stays as it is
pub fn stage(version: &str) -> Result<()> {
    ensure!(is_newer(version, CURRENT), "{version} is not newer than {CURRENT}");
    let exe = std::env::current_exe().context("failed to find the Wisp app")?;
    ensure!(exe.starts_with(APP), "only a Wisp that runs from {APP} can update itself");
    ensure!(is_writable(APP) && is_writable("/Applications"), "{APP} cannot be changed by this user");

    let work = dirs::cache_dir().ok_or_else(|| anyhow!("cache folder not found"))?.join("io.github.zen1f.wisp/update");
    remove_dir(&work)?;
    fs::create_dir_all(&work).with_context(|| format!("failed to create {}", work.display()))?;
    let result = stage_in(version, &work);
    let _ = fs::remove_dir_all(&work);
    if result.is_err() {
        let _ = fs::remove_dir_all(STAGED);
    }
    result
}

fn stage_in(version: &str, work: &Path) -> Result<()> {
    let name = format!("Wisp-v{version}-macos-arm64.dmg");
    let dmg = work.join(&name);
    let signature = work.join("signature");
    for (asset, path) in [(name.clone(), &dmg), (format!("{name}.sig"), &signature)] {
        let url = format!("{RELEASES}/download/{version}/{asset}");
        run(Command::new("/usr/bin/curl").args(CURL).args(["-L", "--max-filesize", "200000000", "-o"]).arg(path).arg(url))?;
    }
    let key = STANDARD.decode(PUBLIC_KEY).context("bad built-in public key")?;
    ensure!(is_signed(&key, &fs::read(&dmg)?, &fs::read(&signature)?), "the signature of the download does not match, so it was not installed");

    let mount = work.join("mount");
    run(Command::new("/usr/bin/hdiutil").args(["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint"]).arg(&mount).arg(&dmg))?;
    let copied = remove_dir(Path::new(STAGED)).and_then(|()| run(Command::new("/usr/bin/ditto").arg(mount.join("Wisp.app")).arg(STAGED)));
    let _ = run(Command::new("/usr/bin/hdiutil").arg("detach").arg(&mount).arg("-force"));
    copied?;

    run(Command::new("/usr/bin/codesign").args(["--verify", "--deep", "--strict", STAGED]))?;
    // The signature covers the file, not its name: this keeps an old release from passing as a new one
    let plist = format!("{STAGED}/Contents/Info.plist");
    let staged = run(Command::new("/usr/bin/plutil").args(["-extract", "CFBundleShortVersionString", "raw", "-o", "-", &plist]))?;
    ensure!(staged == version, "the download contains version {staged}, not {version}");
    Ok(())
}

/// Replaces the installed app with the staged one and starts it once this process has ended
pub fn install_and_relaunch() -> Result<()> {
    swap(Path::new(APP), Path::new(STAGED), Path::new(OLD))?;
    // Its own process group, or launchd ends it together with an app that was started at login
    Command::new("/bin/sh")
        .args(["-c", r#"while kill -0 "$0" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open "$1""#])
        .arg(std::process::id().to_string())
        .arg(APP)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .context("the update is installed, but Wisp could not be restarted")?;
    Ok(())
}

fn swap(app: &Path, staged: &Path, old: &Path) -> Result<()> {
    remove_dir(old)?;
    fs::rename(app, old).with_context(|| format!("failed to move {} away", app.display()))?;
    if let Err(err) = fs::rename(staged, app) {
        fs::rename(old, app).with_context(|| format!("failed to restore the app, it is now {}", old.display()))?;
        return Err(err).context("failed to move the new app into place");
    }
    if let Err(err) = fs::remove_dir_all(old) {
        log::warn!("failed to remove the previous app: {err}");
    }
    Ok(())
}

const CURL: [&str; 7] = ["-fsS", "--proto", "=https", "--proto-redir", "=https", "--max-time", "300"];

/// Runs `command` and returns its trimmed output, or what it wrote when it failed
fn run(command: &mut Command) -> Result<String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command.output().with_context(|| format!("failed to run {program}"))?;
    ensure!(output.status.success(), "{program} failed: {}", String::from_utf8_lossy(&output.stderr).trim());
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn remove_dir(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err).with_context(|| format!("failed to remove {}", path.display())),
        _ => Ok(()),
    }
}

fn is_writable(path: &str) -> bool {
    let path = std::ffi::CString::new(PathBuf::from(path).into_os_string().into_encoded_bytes());
    // SAFETY: `path` is a NUL-terminated string that lives through the call
    path.is_ok_and(|path| unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0)
}

/// Reads `major.minor.patch`; anything else, which would also go into a URL, is no version
fn parse_version(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.').map(|part| part.parse().ok().filter(|_| part.bytes().all(|b| b.is_ascii_digit())));
    let parsed = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(parsed)
}

fn is_newer(candidate: &str, current: &str) -> bool {
    parse_version(candidate).zip(parse_version(current)).is_some_and(|(candidate, current)| candidate > current)
}

fn is_signed(public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public_key).verify(data, signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_comparison() {
        assert!(is_newer("1.7.1", "1.7.0"));
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(is_newer("2.0.0", "1.99.99"));
        assert!(!is_newer("1.7.0", "1.7.0"));
        assert!(!is_newer("1.6.9", "1.7.0"));
        for bad in ["", "v1.8.0", "1.8", "1.8.0.1", "1.8.0-rc1", "1.8.+1", "1.8.0/../x"] {
            assert!(!is_newer(bad, "1.7.0"), "{bad}");
        }
    }

    #[test]
    fn test_signature_verification() {
        // Made with `openssl pkeyutl -sign -rawin`, as the release workflow does, over the four bytes `wisp`
        let key = STANDARD.decode("zvnaAmxLsbZR014MGob6j4eU9/EEC7qAzf2VFlqTC/0=").unwrap();
        let signature = STANDARD.decode("M797p+P0aNqzbvJBX23THdLf1jA4eAv02cTzE+Njg/C/z/Sk+iyJ29URQU+A8XB68Wh5PrXg9ftBiBF70xk1CA==").unwrap();
        assert!(is_signed(&key, b"wisp", &signature));
        assert!(!is_signed(&key, b"wisq", &signature));
        assert!(!is_signed(&key, b"wisp", &signature[1..]));
        assert!(!is_signed(&key, b"wisp", &[]));
        assert!(!is_signed(&STANDARD.decode(PUBLIC_KEY).unwrap(), b"wisp", &signature));
        assert_eq!(STANDARD.decode(PUBLIC_KEY).unwrap().len(), 32);
    }

    #[test]
    fn test_swap_keeps_the_app_when_the_new_one_is_missing() {
        let dir = std::env::temp_dir().join(format!("wisp-swap-{}", std::process::id()));
        let (app, staged, old) = (dir.join("app"), dir.join("staged"), dir.join("old"));
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("version"), "1").unwrap();

        assert!(swap(&app, &staged, &old).is_err());
        assert_eq!(fs::read_to_string(app.join("version")).unwrap(), "1");

        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("version"), "2").unwrap();
        swap(&app, &staged, &old).unwrap();
        assert_eq!(fs::read_to_string(app.join("version")).unwrap(), "2");
        assert!(!old.exists() && !staged.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}

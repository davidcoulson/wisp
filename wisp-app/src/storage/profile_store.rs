use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};

use super::keychain::{self, Secrets};
use crate::config::{AppSettings, ImportConflictPolicy, ImportOutcome, ProfileDraft, TunnelProfile, WireGuardConfig, WstunnelConfig};

/// Legacy single-profile layout inside `config.toml` used solely for one-time migration into `profiles/`
#[derive(Deserialize)]
struct LegacyEmbeddedProfile {
    #[serde(default)]
    wstunnel: WstunnelConfig,
    wireguard: Option<WireGuardConfig>,
}

/// Persistent repository for application settings (`config.toml`) and tunnel profiles (`profiles/*.toml`)
pub struct ProfileStore {
    profiles_dir: PathBuf,
    settings_path: PathBuf,
    /// Whether secrets live in the macOS login keychain instead of the profile files
    keychain: bool,

    profiles: BTreeMap<String, TunnelProfile>,
}

impl ProfileStore {
    /// Opens or initializes the host platform standard Wisp configuration directory
    pub fn open() -> Result<Self> {
        Self::open_with(default_config_dir(), cfg!(target_os = "macos"))
    }

    /// Opens or initializes the repository inside `base_dir`, keeping secrets in its files
    pub fn open_in(base_dir: PathBuf) -> Result<Self> {
        Self::open_with(base_dir, false)
    }

    fn open_with(base_dir: PathBuf, keychain: bool) -> Result<Self> {
        let profiles_dir = base_dir.join("profiles");
        let settings_path = base_dir.join("config.toml");
        fs::create_dir_all(&profiles_dir).context("failed to create profiles directory")?;
        // Also covers profiles written by earlier versions, which other users could read
        #[cfg(unix)]
        if let Err(err) = fs::set_permissions(&base_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)) {
            log::warn!("failed to restrict access to {}: {err}", base_dir.display());
        }

        if !settings_path.exists() {
            write_toml(&AppSettings::default(), &settings_path)?;
        }

        let mut store = Self {
            profiles_dir,
            settings_path,
            keychain,
            profiles: BTreeMap::new(),
        };
        store.reload()?;
        Ok(store)
    }

    /// Rescans `profiles/` on disk and migrates any legacy embedded profile in `config.toml`
    pub fn reload(&mut self) -> Result<()> {
        self.profiles.clear();

        if let Ok(entries) = fs::read_dir(&self.profiles_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                    continue;
                }
                let Ok(mut profile) = load_profile_file(&path) else {
                    continue;
                };
                // Every write goes to `<name>.toml`, so another name inside the file would lead to a different profile
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    profile.wireguard.name = stem.to_string();
                }
                if ensure_file_name(profile.name()).is_err() {
                    log::warn!("skipped profile with an invalid name: {}", path.display());
                    continue;
                }
                if self.keychain {
                    self.sync_keychain(&mut profile);
                }
                self.profiles.insert(profile.wireguard.name.clone(), profile);
            }
        }

        self.migrate_legacy_profile();
        Ok(())
    }

    /// Returns the path of `config.toml`
    pub fn settings_path(&self) -> &Path {
        &self.settings_path
    }

    /// Returns the root configuration directory containing `config.toml` and `profiles/`
    pub fn config_dir(&self) -> PathBuf {
        self.settings_path.parent().map(Path::to_path_buf).unwrap_or_else(|| self.settings_path.clone())
    }

    /// Returns the on-disk TOML file path for `name` if the profile exists
    pub fn profile_path(&self, name: &str) -> Option<PathBuf> {
        if !self.profiles.contains_key(name) {
            return None;
        }
        Some(self.profiles_dir.join(format!("{name}.toml")))
    }

    /// Returns whether the profile file still asks for auto-connect; an open settings window may have changed or deleted it
    pub fn auto_connect_on_disk(&self, name: &str) -> bool {
        self.profile_path(name).is_some_and(|path| load_profile_file(&path).is_ok_and(|profile| profile.auto_connect))
    }

    /// Loads application-wide preferences from `config.toml`
    pub fn load_settings(&self) -> AppSettings {
        load_settings_file(&self.settings_path).unwrap_or_default()
    }

    /// Persists application-wide preferences to `config.toml`
    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        write_toml(settings, &self.settings_path)
    }

    /// Validates and persists the edited settings of the tunnel `original`, under the name in `draft`; without `original` it creates a tunnel
    pub fn save_profile_draft(&mut self, original: Option<&str>, draft: &ProfileDraft) -> Result<()> {
        let mut candidate = match original {
            Some(name) => self.profiles.get(name).ok_or_else(|| anyhow!("profile not found: {name}"))?.clone(),
            None => TunnelProfile::default(),
        };
        // Its preshared key and tokens are unknown too, and a save would replace them with nothing
        anyhow::ensure!(original.is_none() || !candidate.wireguard.private_key.is_empty(), "the keys of this tunnel could not be read from the Keychain");
        candidate.apply_draft(draft.clone()).with_context(|| format!("invalid settings for profile '{}'", draft.name.trim()))?;

        let name = candidate.name().to_owned();
        let renamed = original != Some(name.as_str());
        if renamed {
            ensure_file_name(&name)?;
            // Also refuses a change of case only, which would be the same file on macOS
            // The file is checked as well, since another Wisp process may have added a tunnel since the last reload
            let taken = self.existing_name(&name).is_some() || self.profiles_dir.join(format!("{name}.toml")).exists();
            anyhow::ensure!(!taken, "another tunnel already has the name '{name}'");
        }
        self.write_profile(&candidate)?;
        self.profiles.insert(name, candidate);
        // The tunnel is saved under its new name by now, so a leftover of the old one must not fail the save
        if let Some(old) = original.filter(|_| renamed)
            && let Err(err) = self.delete_profile(old)
        {
            log::warn!("failed to remove the old tunnel '{old}' after its rename: {err:#}");
        }
        Ok(())
    }

    /// Imports a `.conf` or `.toml` tunnel profile from `path` according to `policy`
    pub fn import_file(&mut self, path: &Path, existing_ws: Option<WstunnelConfig>, policy: ImportConflictPolicy) -> Result<ImportOutcome> {
        let content = fs::read_to_string(path).with_context(|| format!("failed to read file: {}", path.display()))?;
        let raw_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported");
        let stem = raw_stem.strip_suffix(".conf").unwrap_or(raw_stem);

        let mut profile = if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            let mut parsed: TunnelProfile = toml::from_str(&content).context("failed to parse TOML profile")?;
            if parsed.wireguard.name.is_empty() || parsed.wireguard.name == "default" {
                parsed.wireguard.name = stem.to_string();
            }
            parsed
        } else {
            TunnelProfile::from_wg_conf(&content, stem, existing_ws)?
        };

        ensure_file_name(profile.name())?;
        // macOS and Windows treat names that differ only in case as the same file
        if let Some(existing_name) = self.existing_name(profile.name()) {
            match policy {
                ImportConflictPolicy::Reject => {
                    let suggested_name = self.next_available_name(profile.name());
                    return Ok(ImportOutcome::Conflict { existing_name, suggested_name });
                }
                ImportConflictPolicy::Rename => {
                    profile.wireguard.name = self.next_available_name(profile.name());
                }
                ImportConflictPolicy::Overwrite => {
                    // A .conf file cannot carry this setting
                    profile.auto_connect |= self.profiles.get(&existing_name).is_some_and(|existing| existing.auto_connect);
                    profile.wireguard.name = existing_name;
                }
            }
        }

        self.write_profile(&profile)?;
        self.profiles.insert(profile.wireguard.name.clone(), profile.clone());
        Ok(ImportOutcome::Imported(Box::new(profile)))
    }

    /// Deletes a saved tunnel profile from disk and memory
    pub fn delete_profile(&mut self, profile_name: &str) -> Result<()> {
        if self.profiles.remove(profile_name).is_none() {
            return Err(anyhow!("profile not found: {profile_name}"));
        }

        let target = self.profiles_dir.join(format!("{profile_name}.toml"));
        if target.exists() {
            fs::remove_file(&target).with_context(|| format!("failed to remove profile file: {}", target.display()))?;
        }
        if self.keychain {
            keychain::delete(profile_name)?;
        }
        Ok(())
    }

    /// Writes the tunnel `profile_name` as a WireGuard `.conf` file that only the user can read, as it holds the private key
    pub fn export_profile(&self, profile_name: &str, path: &Path) -> Result<()> {
        let profile = self.find(profile_name).ok_or_else(|| anyhow!("profile not found: {profile_name}"))?;
        anyhow::ensure!(!profile.wireguard.private_key.is_empty(), "the keys of '{profile_name}' could not be read from the Keychain");
        let conf = profile.to_wg_conf()?;
        // Written beside the target first, so that a failure leaves an earlier export as it was
        let staged = path.with_extension("conf.part");
        write_private(&staged, &conf).and_then(|()| fs::rename(&staged, path)).with_context(|| format!("failed to write {}", path.display())).inspect_err(
            |_| {
                let _ = fs::remove_file(&staged);
            },
        )
    }

    /// Looks up a saved tunnel profile by name
    pub fn find(&self, profile_name: &str) -> Option<&TunnelProfile> {
        self.profiles.get(profile_name)
    }

    /// Returns all saved tunnel profiles sorted by profile name
    pub fn all(&self) -> &BTreeMap<String, TunnelProfile> {
        &self.profiles
    }

    /// Fills in the secrets of a loaded profile, or moves them to the keychain when its file still holds them
    fn sync_keychain(&self, profile: &mut TunnelProfile) {
        let name = profile.name().to_owned();
        if profile.wireguard.private_key.is_empty() {
            match keychain::load(&name) {
                Ok(secrets) => secrets.restore(profile),
                Err(err) => log::warn!("failed to load the keys of profile '{name}': {err:#}"),
            }
        } else if let Err(err) = self.write_profile(profile) {
            log::warn!("the keys of profile '{name}' stay in its file: {err:#}");
        }
    }

    fn write_profile(&self, profile: &TunnelProfile) -> Result<()> {
        let target = self.profiles_dir.join(format!("{}.toml", profile.name()));
        if !self.keychain {
            return write_toml(profile, &target);
        }
        // Saving a profile whose keys could not be read would replace them with nothing
        anyhow::ensure!(!profile.wireguard.private_key.is_empty(), "the keys of '{}' could not be read from the Keychain", profile.name());
        let mut public = profile.clone();
        let secrets = Secrets::take(&mut public);
        let previous = keychain::load(profile.name()).ok();
        keychain::save(profile.name(), &secrets)?;
        write_toml(&public, &target).inspect_err(|_| {
            // The old file stays, so it needs its old keys
            if let Some(Err(err)) = previous.map(|old| keychain::save(profile.name(), &old)) {
                log::warn!("failed to restore the keys of '{}': {err:#}", profile.name());
            }
        })
    }

    fn existing_name(&self, name: &str) -> Option<String> {
        let name = name.to_lowercase();
        self.profiles.keys().find(|key| key.to_lowercase() == name).cloned()
    }

    fn next_available_name(&self, base: &str) -> String {
        let mut suffix = 2u32;
        loop {
            let candidate = format!("{base}-{suffix}");
            if self.existing_name(&candidate).is_none() {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }

    fn migrate_legacy_profile(&mut self) {
        let Ok(content) = fs::read_to_string(&self.settings_path) else {
            return;
        };
        let Ok(legacy) = toml::from_str::<LegacyEmbeddedProfile>(&content) else {
            return;
        };
        let Some(wireguard) = legacy.wireguard else {
            return;
        };

        let profile = TunnelProfile {
            wireguard,
            wstunnel: legacy.wstunnel,
            internal_hosts: Vec::new(),
            auto_connect: false,
        };
        if !profile.has_valid_keys() || ensure_file_name(profile.name()).is_err() {
            return;
        }

        if self.existing_name(profile.name()).is_none() {
            let written = self.write_profile(&profile).or_else(|err| {
                // Saving the settings later drops the embedded copy, so the keys must be in some file
                log::warn!("the keys of profile '{}' stay in its file: {err:#}", profile.name());
                write_toml(&profile, &self.profiles_dir.join(format!("{}.toml", profile.name())))
            });
            self.profiles.insert(profile.wireguard.name.clone(), profile);
            if let Err(err) = written {
                log::warn!("failed to migrate the profile in config.toml: {err:#}");
                return;
            }
        }
        // Rewriting the settings drops the embedded copy, so a deleted profile does not come back
        if let Err(err) = self.save_settings(&self.load_settings()) {
            log::warn!("failed to remove the migrated profile from config.toml: {err:#}");
        }
    }
}

fn default_config_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir().map(|home| home.join("Library").join("Application Support").join("Wisp")).unwrap_or_else(|| env::temp_dir().join("wisp-config"))
    }

    #[cfg(target_os = "windows")]
    {
        dirs::config_dir().map(|dir| dir.join("Wisp")).unwrap_or_else(|| env::temp_dir().join("wisp-config"))
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        dirs::config_dir()
            .or_else(|| dirs::home_dir().map(|home| home.join(".config")))
            .map(|dir| dir.join("wisp"))
            .unwrap_or_else(|| env::temp_dir().join("wisp-config"))
    }
}

fn load_settings_file(path: &Path) -> Result<AppSettings> {
    let content = fs::read_to_string(path).with_context(|| format!("failed to read settings file: {}", path.display()))?;
    toml::from_str(&content).context("failed to parse TOML settings")
}

fn load_profile_file(path: &Path) -> Result<TunnelProfile> {
    let content = fs::read_to_string(path).with_context(|| format!("failed to read profile file: {}", path.display()))?;
    if path.extension().and_then(|s| s.to_str()) == Some("conf") {
        let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported");
        return TunnelProfile::from_wg_conf(&content, name, None);
    }
    toml::from_str(&content).context("failed to parse TOML profile")
}

/// Rejects names that would put the profile file outside `profiles/`
fn ensure_file_name(name: &str) -> Result<()> {
    let valid = !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\\', ':']) && !name.chars().any(char::is_control);
    anyhow::ensure!(valid, "invalid profile name: {name:?}");
    Ok(())
}

/// Writes a new file readable only by the current user, since profiles hold private keys
fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    let _ = fs::remove_file(path);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

fn write_toml<T: Serialize>(value: &T, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).context("failed to create config directory")?;
    }
    let content = toml::to_string_pretty(value).context("failed to serialize TOML")?;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("config.toml");
    let stage = path.with_file_name(format!(".{file_name}.{}.stage", std::process::id()));
    write_private(&stage, &content).with_context(|| format!("failed to stage file: {}", stage.display()))?;
    fs::rename(&stage, path).with_context(|| format!("failed to replace file: {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::Language;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        env::temp_dir().join(format!("wisp-store-{tag}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn test_profile_store_per_profile_wstunnel_and_delete() {
        let dir = unique_temp_dir("per-profile");
        let mut store = ProfileStore::open_in(dir.clone()).unwrap();

        let conf_home = dir.join("home.conf");
        let conf_office = dir.join("office.conf");
        fs::write(
            &conf_home,
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.1/24\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=\nEndpoint = home.example.com:51820\nAllowedIPs = 192.168.1.0/24\n",
        )
        .unwrap();
        fs::write(
            &conf_office,
            "[Interface]\nPrivateKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=\nAddress = 10.20.0.2/24\n[Peer]\nPublicKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA=\nEndpoint = office.example.com:51820\nAllowedIPs = 10.20.0.0/16\n",
        )
        .unwrap();

        assert!(matches!(store.import_file(&conf_home, None, ImportConflictPolicy::Reject).unwrap(), ImportOutcome::Imported(_)));
        assert!(matches!(store.import_file(&conf_office, None, ImportConflictPolicy::Reject).unwrap(), ImportOutcome::Imported(_)));

        let conflict = store.import_file(&conf_home, None, ImportConflictPolicy::Reject).unwrap();
        assert_eq!(
            conflict,
            ImportOutcome::Conflict {
                existing_name: String::from("home"),
                suggested_name: String::from("home-2"),
            }
        );

        let renamed = store.import_file(&conf_home, None, ImportConflictPolicy::Rename).unwrap();
        match renamed {
            ImportOutcome::Imported(p) => assert_eq!(p.name(), "home-2"),
            ImportOutcome::Conflict { .. } => panic!("expected rename import to succeed"),
        }
        store.delete_profile("home-2").unwrap();

        let (home_base, office_base) = (ProfileDraft::from(store.find("home").unwrap()), ProfileDraft::from(store.find("office").unwrap()));
        store
            .save_profile_draft(
                Some("home"),
                &ProfileDraft {
                    allowed_ips: String::from("10.2.0.0/15, 192.168.1.0/24"),
                    dns: String::from("10.2.7.1, ~home.example"),
                    auto_connect: true,
                    enabled: true,
                    server_url: String::from("wss://home.example.com:8443"),
                    path_prefix: String::from("v2"),
                    remote_wg_addr: String::from("51822"),
                    http_headers: String::new(),
                    tls_verify_certificate: true,
                    direct_first: false,
                    ..home_base
                },
            )
            .unwrap();
        store
            .save_profile_draft(
                Some("office"),
                &ProfileDraft {
                    allowed_ips: String::from("10.20.0.0/16"),
                    dns: String::new(),
                    auto_connect: false,
                    enabled: false,
                    server_url: String::new(),
                    path_prefix: String::from("v1"),
                    remote_wg_addr: String::from("127.0.0.1:51820"),
                    http_headers: String::new(),
                    tls_verify_certificate: false,
                    direct_first: false,
                    ..office_base
                },
            )
            .unwrap();

        let settings = AppSettings {
            language: Language::En,
            show_speed_in_bar: false,
            last_tunnel: Some(String::from("home")),
            check_for_updates: false,
            declined_update: Some(String::from("1.9.0")),
            reconnect: vec![String::from("home")],
        };
        store.save_settings(&settings).unwrap();
        assert_eq!(store.load_settings(), settings);

        let home = store.find("home").unwrap();
        assert!(home.wstunnel.enabled);
        assert_eq!(home.wstunnel.server_url, "wss://home.example.com:8443");
        assert_eq!(home.wstunnel.remote_wg_addr, "127.0.0.1:51822");
        assert_eq!(home.wireguard.allowed_ips, ["10.2.0.0/15", "192.168.1.0/24"]);
        assert_eq!(home.wireguard.dns, ["10.2.7.1", "~home.example"]);
        let draft = ProfileDraft::from(home);
        let bad = ProfileDraft {
            dns: "~home.example".into(),
            ..draft.clone()
        };
        assert!(store.save_profile_draft(Some("home"), &bad).is_err());
        for allowed_ips in ["", "10.2.0.0", "10.2.0.0/33", "fd00::/8"] {
            let bad = ProfileDraft {
                allowed_ips: allowed_ips.into(),
                ..draft.clone()
            };
            assert!(store.save_profile_draft(Some("home"), &bad).is_err(), "{allowed_ips:?}");
        }
        store.import_file(&conf_home, None, ImportConflictPolicy::Overwrite).unwrap();
        assert!(store.find("home").unwrap().auto_connect);

        let office = store.find("office").unwrap();
        assert!(!office.wstunnel.enabled);

        let loaded_settings = store.load_settings();
        assert_eq!(loaded_settings.language, Language::En);
        assert!(!loaded_settings.show_speed_in_bar);

        // Every field can be edited, a rename moves the tunnel, and no name is taken twice
        let mut work = ProfileDraft::from(store.find("office").unwrap());
        work.name = "work".into();
        work.mtu = "1400".into();
        work.keepalive = "0".into();
        work.internal_hosts = vec![("10.0.0.1".into(), "dns.example.com".into())];
        store.save_profile_draft(Some("office"), &work).unwrap();
        assert!(store.find("office").is_none() && store.profile_path("office").is_none());
        let saved = store.find("work").unwrap();
        assert_eq!((saved.wireguard.mtu, saved.wireguard.persistent_keepalive, saved.internal_hosts.len()), (1400, Some(0), 1));
        assert_eq!(ProfileDraft::from(saved), work);
        work.name = "HOME".into();
        assert!(store.save_profile_draft(Some("work"), &work).is_err());
        work.name = "work copy".into();
        store.save_profile_draft(None, &work).unwrap();
        assert!(store.find("work").is_some() && store.find("work copy").is_some());
        for (field, value) in [("mtu", "90000"), ("address", "10.0.0.2"), ("endpoint", "vpn.example.com"), ("key", "short")] {
            let mut bad = work.clone();
            match field {
                "mtu" => bad.mtu = value.into(),
                "address" => bad.address = value.into(),
                "endpoint" => bad.endpoint = value.into(),
                _ => bad.peer_public_key = value.into(),
            }
            assert!(store.save_profile_draft(Some("work copy"), &bad).is_err(), "{field}");
        }
        store.delete_profile("work copy").unwrap();
        work.name = "office".into();
        store.save_profile_draft(Some("work"), &work).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(store.profile_path("home").unwrap()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let upper = dir.join("other").join("HOME.conf");
        fs::create_dir_all(upper.parent().unwrap()).unwrap();
        fs::copy(&conf_home, &upper).unwrap();
        assert!(
            matches!(store.import_file(&upper, None, ImportConflictPolicy::Reject).unwrap(), ImportOutcome::Conflict { existing_name, .. } if existing_name == "home")
        );

        let evil = dir.join("evil.toml");
        fs::write(&evil, "[wireguard]\nname = \"../../evil\"\nprivate_key = \"k\"\npeer_public_key = \"p\"\naddress = \"10.0.0.2\"\nallowed_ips = []\n")
            .unwrap();
        assert!(store.import_file(&evil, None, ImportConflictPolicy::Overwrite).is_err());

        store.delete_profile("office").unwrap();
        assert!(store.find("office").is_none());
        assert!(!dir.join("profiles").join("office.toml").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    /// Uses the default keychain, so run it only with a temporary one: `cargo test -- --ignored keychain`
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes to the default keychain"]
    fn test_keychain_migration_keeps_every_secret() {
        let dir = unique_temp_dir("keychain");
        let mut store = ProfileStore::open_in(dir.clone()).unwrap();
        let conf = dir.join("kctest.conf");
        let text = "[Interface]\nPrivateKey = AAAA-private\nAddress = 10.9.0.1/24\n[Peer]\nPublicKey = BBBB\nPresharedKey = CCCC-shared\nAllowedIPs = 10.0.0.0/8\n# wstunnel_header = X-Token: DDDD-token\n";
        fs::write(&conf, text).unwrap();
        store.import_file(&conf, None, ImportConflictPolicy::Reject).unwrap();
        let before = store.find("kctest").unwrap().clone();
        let file = store.profile_path("kctest").unwrap();
        assert!(fs::read_to_string(&file).unwrap().contains("AAAA-private"));

        let mut store = ProfileStore::open_with(dir.clone(), true).unwrap();
        let on_disk = fs::read_to_string(&file).unwrap();
        for secret in ["AAAA-private", "CCCC-shared", "DDDD-token"] {
            assert!(!on_disk.contains(secret));
        }
        store.reload().unwrap();
        assert!(*store.find("kctest").unwrap() == before);

        // A folder in the way makes the file write fail, which must leave the old keys in place
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        let mut changed = before.clone();
        changed.wireguard.preshared_key = None;
        assert!(store.write_profile(&changed).is_err());
        let mut kept = before.clone();
        Secrets::take(&mut kept);
        keychain::load("kctest").unwrap().restore(&mut kept);
        assert!(kept == before);
        fs::remove_dir(&file).unwrap();
        fs::write(&file, on_disk).unwrap();

        keychain::delete("kctest").unwrap();
        store.reload().unwrap();
        assert!(store.save_profile_draft(Some("kctest"), &ProfileDraft::from(&before)).is_err());
        store.delete_profile("kctest").unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_file_name_is_the_profile_name() {
        let dir = unique_temp_dir("name");
        let profiles = dir.join("profiles");
        fs::create_dir_all(&profiles).unwrap();
        fs::write(
            profiles.join("home.toml"),
            "auto_connect = true\n[wireguard]\nname = \"office\"\nprivate_key = \"k\"\npeer_public_key = \"p\"\naddress = \"10.0.0.2\"\nallowed_ips = []\n",
        )
        .unwrap();
        let store = ProfileStore::open_in(dir.clone()).unwrap();
        assert!(store.find("office").is_none());
        assert_eq!(store.find("home").unwrap().name(), "home");
        assert!(store.auto_connect_on_disk("home"));
        fs::remove_file(profiles.join("home.toml")).unwrap();
        assert!(!store.auto_connect_on_disk("home"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_deleted_legacy_profile_does_not_return() {
        let dir = env::temp_dir().join(format!("wisp-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("profiles")).unwrap();
        let profile = "[wireguard]\nname = \"old\"\nprivate_key = \"k\"\npeer_public_key = \"p\"\naddress = \"10.0.0.2\"\nallowed_ips = []\n";
        // Earlier versions copied the profile but left it in config.toml too
        fs::write(dir.join("config.toml"), profile).unwrap();
        fs::write(dir.join("profiles").join("old.toml"), profile).unwrap();

        let mut store = ProfileStore::open_in(dir.clone()).unwrap();
        store.delete_profile("old").unwrap();
        store.reload().unwrap();
        assert!(store.profile_path("old").is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}

//! Keeps the secrets of tunnel profiles in the macOS login keychain, one item per profile

use serde::{Deserialize, Serialize};

use crate::config::TunnelProfile;

/// Secret part of a [`TunnelProfile`]; has no `Debug` so it cannot end up in a log
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Secrets {
    private_key: String,
    #[serde(default)]
    preshared_key: Option<String>,
    /// Usually an access token
    #[serde(default)]
    http_headers: Vec<String>,
}

impl Secrets {
    /// Moves the secrets out of `profile`
    pub(super) fn take(profile: &mut TunnelProfile) -> Self {
        Self {
            private_key: std::mem::take(&mut profile.wireguard.private_key),
            preshared_key: profile.wireguard.preshared_key.take(),
            http_headers: std::mem::take(&mut profile.wstunnel.http_headers),
        }
    }

    /// Puts the secrets back into `profile`
    pub(super) fn restore(self, profile: &mut TunnelProfile) {
        profile.wireguard.private_key = self.private_key;
        profile.wireguard.preshared_key = self.preshared_key;
        profile.wstunnel.http_headers = self.http_headers;
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use anyhow::{Context as _, Result};
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

    use super::Secrets;

    const SERVICE: &str = "io.coulson.wisp";
    const OLD_SERVICE: &str = "io.github.zen1f.wisp";
    const ITEM_NOT_FOUND: i32 = -25300;

    pub(in crate::storage) fn load(name: &str) -> Result<Secrets> {
        let data = match get_generic_password(SERVICE, name) {
            // Keys saved before the app was renamed move to the new service on first use
            Err(err) if err.code() == ITEM_NOT_FOUND => {
                let data = get_generic_password(OLD_SERVICE, name).context("failed to read the Keychain")?;
                set_generic_password(SERVICE, name, &data).context("failed to write to the Keychain")?;
                let _ = delete_generic_password(OLD_SERVICE, name);
                data
            }
            other => other.context("failed to read the Keychain")?,
        };
        // The parser's own message would quote the secret
        std::str::from_utf8(&data).ok().and_then(|text| toml::from_str(text).ok()).context("the Keychain item of this tunnel is damaged")
    }

    /// Saves `secrets` and reads them back, because the caller removes its own copy afterwards
    pub(in crate::storage) fn save(name: &str, secrets: &Secrets) -> Result<()> {
        let text = toml::to_string(secrets).context("failed to serialize the tunnel keys")?;
        set_generic_password(SERVICE, name, text.as_bytes()).context("failed to write to the Keychain")?;
        anyhow::ensure!(load(name)? == *secrets, "the Keychain returned different keys");
        Ok(())
    }

    pub(in crate::storage) fn delete(name: &str) -> Result<()> {
        let _ = delete_generic_password(OLD_SERVICE, name);
        match delete_generic_password(SERVICE, name) {
            Err(err) if err.code() != ITEM_NOT_FOUND => Err(err).context("failed to delete from the Keychain"),
            _ => Ok(()),
        }
    }
}

// shortcut: other platforms keep the keys in the private profile file, add Secret Service or DPAPI when they are used
#[cfg(not(target_os = "macos"))]
mod platform {
    use anyhow::Result;

    use super::Secrets;

    pub(in crate::storage) fn load(_name: &str) -> Result<Secrets> {
        Err(anyhow::anyhow!("no keychain on this platform"))
    }

    pub(in crate::storage) fn save(_name: &str, _secrets: &Secrets) -> Result<()> {
        Err(anyhow::anyhow!("no keychain on this platform"))
    }

    pub(in crate::storage) fn delete(_name: &str) -> Result<()> {
        Ok(())
    }
}

pub(super) use platform::{delete, load, save};

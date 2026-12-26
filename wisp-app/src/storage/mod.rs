//! Persistent disk storage adapters for Wisp configuration and WireGuard profiles

mod keychain;
mod profile_store;

pub use self::profile_store::ProfileStore;

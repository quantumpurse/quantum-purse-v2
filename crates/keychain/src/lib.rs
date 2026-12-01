//! Multi-platform credential storage.
//!
//! Stores and retrieves a 32-byte AES-256 encryption key using
//! the platform's native credential store:
//! - macOS: Data Protection Keychain with Touch ID biometric gating.
//! - Windows: TPM seal/unseal via the Platform Crypto Provider, PIN-gated.
//! - Linux: TPM seal/unseal via `tss-esapi`, PIN-gated.
//!
//! Optionally provides FIDO2 hardware key authentication via
//! the `fido2` feature flag.

// Only the macOS backend namespaces its items by service and account;
// both TPM backends locate their sealed blob by file path instead.
#[cfg(target_os = "macos")]
pub(crate) const SERVICE: &str = "quantumpurse";
#[cfg(target_os = "macos")]
pub(crate) fn account_name(wallet_id: u32) -> String {
    format!("vault-encryption-key-{}", wallet_id)
}
pub(crate) const KEY_LEN: usize = 32;

pub mod hw_backed;
#[cfg(test)]
mod tests;
#[cfg(feature = "fido2")]
pub use hw_backed::fido2;
pub use hw_backed::{delete_key, key_exists, retrieve_key};

/// Stores the encryption key of a wallet that is about to be created. It
/// never replaces a key.
///
/// A wallet's seed can only be decrypted with the key the wallet was created
/// with, and every backend would replace whatever key the number had. So
/// when a key is already stored under this number, storing is refused and
/// nothing is touched, even with no wallet on disk. That wallet's folder may
/// only have been moved, or may come back from a backup, and its key is then
/// the only way to open it.
///
/// A new wallet avoids that by taking a number that has no key: the apps ask
/// [`key_exists`] when they choose the number. Whether a wallet already
/// exists under the number is not checked here: the core refuses to create
/// or import over one.
pub fn store_key(wallet_id: u32, key: &[u8]) -> Result<(), String> {
    if key_exists(wallet_id)? {
        return Err(format!(
            "A key is already stored for wallet number {wallet_id}, and was kept. A new wallet \
             must take another number."
        ));
    }
    hw_backed::store_key(wallet_id, key)
}

pub fn display_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Apple Touch ID (Keychain)"
    }
    #[cfg(target_os = "windows")]
    {
        "TPM"
    }
    #[cfg(target_os = "linux")]
    {
        "TPM"
    }
}

pub fn short_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Touch ID"
    }
    #[cfg(target_os = "windows")]
    {
        "TPM"
    }
    #[cfg(target_os = "linux")]
    {
        "TPM"
    }
}

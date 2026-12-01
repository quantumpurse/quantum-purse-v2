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
#[cfg(feature = "fido2")]
pub use hw_backed::fido2;
pub use hw_backed::{delete_key, retrieve_key};

/// Stores the encryption key of a wallet that is about to be created.
///
/// Refused when a wallet with this number already exists. Every backend
/// replaces whatever key the number had, and a wallet's seed can only be
/// decrypted with the key it was created with, so storing over an existing
/// wallet's key would lock that wallet for good. The existing key is not
/// touched.
///
/// A key left under the number of a wallet that no longer exists belongs to
/// no wallet, and is replaced. That is why the check is on the wallet and
/// not on a key being present: a leftover would otherwise block every new
/// wallet that gets its number.
///
/// Also refused when the wallet's stored data cannot be read. Whether a
/// wallet is there is then unknown, and damaged is not the same as absent.
pub fn store_key(wallet_id: u32, key: &[u8]) -> Result<(), String> {
    match qpv2_core::KeyVault::has_master_seed(wallet_id) {
        Ok(false) => hw_backed::store_key(wallet_id, key),
        Ok(true) => Err(format!(
            "Wallet {wallet_id} already exists. Its key was kept, and no new key was stored for it."
        )),
        Err(e) => Err(format!(
            "Could not tell whether wallet {wallet_id} already exists, so no key was stored for it: {e}"
        )),
    }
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

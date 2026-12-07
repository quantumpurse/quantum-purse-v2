//! The master seed, loaded for key derivation.

use crate::types::{AuthKey, SpxVariant};
use crate::{db, utilities, KeyVault, SecureVec};

/// A wallet's master seed, decrypted, with the wallet's passphrase mixed in
/// and verified. Only [`MasterSeed::load`] makes one, and keys are derived
/// from nothing else, so no key can come from a seed that skipped a step.
/// The seed bytes never leave this type.
pub(crate) struct MasterSeed {
    entropy: SecureVec,
    /// The wallet's SPHINCS+ parameter set, which every key is derived with.
    variant: SpxVariant,
}

impl MasterSeed {
    /// Loads the wallet's master seed for key derivation. A passphrase that
    /// disagrees with the wallet's `is_passphrase` is refused before the seed
    /// is decrypted, and a wrong one is refused after it is mixed in.
    ///
    /// **Parameters**:
    /// - `vault: &KeyVault` - The wallet whose master seed is loaded.
    /// - `auth: &AuthKey` - The authentication key used to decrypt the master seed.
    /// - `passphrase: Option<&str>` - The wallet's passphrase, or `None` for a wallet without one.
    ///
    /// **Returns**:
    /// - `Result<MasterSeed, String>` - The loaded master seed on success, or an error message on failure.
    pub(crate) fn load(
        vault: &KeyVault,
        auth: &AuthKey,
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        Self::check_passphrase_compatibility(vault, passphrase)?;

        let payload = db::get_encrypted_seed(vault.wallet_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                tracing::error!("Master seed not found");
                "Master seed not found".to_string()
            })?;
        let mut entropy = utilities::decrypt(auth, payload)?;
        qp_crypto::apply_passphrase(&mut entropy, passphrase)?;

        let seed = MasterSeed {
            entropy,
            variant: vault.variant,
        };
        seed.verify_passphrase(vault, passphrase)?;
        Ok(seed)
    }

    /// To derive SPHINCS+ key pair. One master seed can derive multiple child index-based SPHINCS+ key pairs on demand.
    /// The master seed MUST carry at least N*3 bytes of entropy or this panics.
    ///
    /// **Parameters**:
    /// - `index: u32` - The index of the child sphincs+ key to be derived.
    ///
    /// **Returns**:
    /// - `Result<(SecureVec, SecureVec), String>` - The SPHINCS+ key pair on success, or an error message on failure.
    pub(crate) fn derive_spx_keys(&self, index: u32) -> Result<(SecureVec, SecureVec), String> {
        // Derivation lives in `qp-crypto`; the seed never leaves this type.
        qp_crypto::derive_spx_keys(self.variant, &self.entropy, index)
    }

    /// Refuses a passphrase that disagrees with how the wallet was created: a
    /// passphrase wallet given none, or a plain wallet given one. Either would
    /// derive the keys of a different, empty wallet without any error.
    ///
    /// **Parameters**:
    /// - `vault: &KeyVault` - The wallet whose recorded `is_passphrase` is checked.
    /// - `passphrase: Option<&str>` - The passphrase about to be applied, or `None`.
    ///
    /// **Returns**:
    /// - `Result<(), String>` - Nothing when the two agree, or an error message when they do not.
    fn check_passphrase_compatibility(
        vault: &KeyVault,
        passphrase: Option<&str>,
    ) -> Result<(), String> {
        let wallet_info = KeyVault::get_meta(vault.wallet_id)?;
        match (wallet_info.is_passphrase, passphrase.is_some()) {
            (true, false) => Err("This wallet uses a passphrase, but none was given.".to_string()),
            (false, true) => {
                Err("This wallet does not use a passphrase, but one was given.".to_string())
            }
            _ => Ok(()),
        }
    }

    /// Refuses a wrong passphrase. Nothing is encrypted with the passphrase,
    /// so a wrong one still gives a seed, just one that derives other keys.
    /// The first stored account's key is derived again from this seed and
    /// compared with the stored one. A wallet with no account yet has
    /// nothing to compare with, so it passes. Without a passphrase there is
    /// nothing to verify, because AES-GCM already refuses a wrong password
    /// or key.
    ///
    /// **Parameters**:
    /// - `vault: &KeyVault` - The wallet whose stored accounts are compared.
    /// - `passphrase: Option<&str>` - The passphrase that was applied, or `None`.
    ///
    /// **Returns**:
    /// - `Result<(), String>` - Nothing when the passphrase is right or can't be checked yet, or an error message when it is wrong.
    fn verify_passphrase(&self, vault: &KeyVault, passphrase: Option<&str>) -> Result<(), String> {
        if passphrase.is_none() {
            return Ok(());
        }
        let accounts = KeyVault::get_singlesig_accounts(vault.wallet_id)?;
        let Some(first) = accounts.first() else {
            return Ok(());
        };
        let (pub_key, _) = self.derive_spx_keys(first.index())?;
        if pub_key.as_ref() != first.config().signers()[0].pubkey() {
            let msg = "Wrong passphrase. It produced an account this wallet doesn't have.";
            tracing::error!("{} (wallet_id={})", msg, vault.wallet_id);
            return Err(msg.to_string());
        }
        Ok(())
    }
}

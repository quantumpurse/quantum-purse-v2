//! The wallet's data types. The wallet-level ones live here; the multisig
//! file (with its signing request), the master seed and the transaction
//! summary live in their own modules beside this one, and the account and
//! key types in `qr-lock-kit` and `qp-keys`. All are re-exported here, so
//! everything is still reached as `types::Name`.

use serde::{Deserialize, Serialize};

// The cryptography's own types live in `qp-keys`; re-exported so they are
// still reached as `types::Name`.
pub use qp_keys::{AuthKey, CipherPayload, ScryptParam, SpxVariant};

// Accounts and lock configs live in `qr-lock-kit`; re-exported so they are
// still reached as `types::Name`.
pub use crate::bip174::*;
pub use qr_lock_kit::{
    LocalSigner, MsigSignature, MultisigConfig, Signer, SingleSigConvention, SphincsPlusAccount,
};
// The master seed stays inside this crate, so the apps can never hold one.
pub(crate) use crate::master_seed::MasterSeed;
pub use crate::tx_summary::*;

/// Authentication method used to protect the vault.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
#[serde(tag = "type")]
pub enum AuthMethod {
    /// Password-based authentication using scrypt key derivation.
    #[default]
    Password,
    /// Platform credential store (macOS Keychain, Windows TPM, Linux TPM).
    Keychain,
    /// FIDO2 hardware key with hmac-secret extension.
    Fido2 { credential_id: String },
    /// Watch-only wallet backed by a Trezor hardware device. The private key
    /// never leaves the device; there is no vault seed, and signing is done by
    /// streaming the transaction to the device. `model` is a display label
    /// (e.g. "Trezor Safe 7").
    Trezor { model: String },
}

/// Lightweight wallet listing entry derived from scanning the filesystem.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WalletEntry {
    pub id: u32,
    /// The wallet's name, or `None` when its details can't be read.
    pub name: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WalletInfo {
    pub name: String,
    pub spx_variant: SpxVariant,
    pub auth_method: AuthMethod,
    /// Single-sig header convention for every account in this wallet.
    pub single_sig_convention: SingleSigConvention,
    /// Whether every key of this wallet is derived with a passphrase mixed
    /// into the master seed. Missing in records saved by RC7, which had no
    /// passphrase feature, so a missing field means `false`.
    #[serde(default)]
    pub is_passphrase: bool,
}

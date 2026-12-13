//! The types the cryptography works with: the SPHINCS+ parameter set, the
//! key that unlocks an encrypted seed, and the encrypted payload itself.

use crate::containers::{SecureString, SecureVec};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::{Shl, Shr};

/// Settings for scrypt.
pub struct ScryptParam {
    /// The cost: N = 2^log_n.
    pub log_n: u8,
    /// The block size.
    pub r: u32,
    /// The parallelism.
    pub p: u32,
    /// The output length in bytes.
    pub len: usize,
}

/// An encrypted seed as stored: salt, nonce and ciphertext, all in hex.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CipherPayload {
    /// The salt scrypt used to stretch a password into a key.
    pub salt: String,
    /// The AES-GCM nonce.
    pub iv: String,
    /// The encrypted data, from AES-256-GCM.
    pub cipher_text: String,
}

/// Authentication key used to encrypt/decrypt the vault.
/// Unifies password-based and crypto key paths so that all core functions
/// accept a single parameter regardless of how the key was obtained.
pub enum AuthKey {
    /// Password to be hashed with Scrypt before use as AES-256 key.
    Password(SecureString),
    /// Pre-derived 32-byte AES-256 key (e.g. from passkey PRF + HKDF).
    CryptoKey(SecureVec),
}

/// The 12 SPHINCS+ (SLH-DSA, FIPS 205) parameter sets. Their numbers, 48 to
/// 59, are the parameter IDs of CKB's quantum-resistant lock script
/// (<https://github.com/cryptape/quantum-resistant-lock-script/pull/14>).
///
/// "f" sets sign faster with larger signatures; "s" sets make smaller
/// signatures more slowly.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpxVariant {
    /// SLH-DSA-SHA2-128f.
    Sha2128F = 48,
    /// SLH-DSA-SHA2-128s.
    Sha2128S,
    /// SLH-DSA-SHA2-192f.
    Sha2192F,
    /// SLH-DSA-SHA2-192s.
    Sha2192S,
    /// SLH-DSA-SHA2-256f.
    Sha2256F,
    /// SLH-DSA-SHA2-256s.
    Sha2256S,
    /// SLH-DSA-SHAKE-128f.
    Shake128F,
    /// SLH-DSA-SHAKE-128s.
    Shake128S,
    /// SLH-DSA-SHAKE-192f.
    Shake192F,
    /// SLH-DSA-SHAKE-192s.
    Shake192S,
    /// SLH-DSA-SHAKE-256f.
    Shake256F,
    /// SLH-DSA-SHAKE-256s.
    Shake256S,
}

impl SpxVariant {
    /// Bytes in each of the three seeds a key is made from (`sk_seed`,
    /// `sk_prf`, `pk_seed`): 16, 24 or 32.
    pub fn required_entropy_size_component(&self) -> usize {
        match self {
            Self::Sha2128F | Self::Sha2128S | Self::Shake128F | Self::Shake128S => 16,
            Self::Sha2192F | Self::Sha2192S | Self::Shake192F | Self::Shake192S => 24,
            _ => 32,
        }
    }

    /// Bytes in the whole seed: the three seeds together.
    pub fn required_entropy_size_total(&self) -> usize {
        self.required_entropy_size_component() * 3
    }

    /// Words in the BIP39 phrase for each of the three seeds: 12, 18 or 24.
    pub fn required_bip39_size_in_word_component(&self) -> usize {
        match self {
            Self::Sha2128F | Self::Sha2128S | Self::Shake128F | Self::Shake128S => 12,
            Self::Sha2192F | Self::Sha2192S | Self::Shake192F | Self::Shake192S => 18,
            _ => 24,
        }
    }

    /// Words in the whole seed phrase: 36, 54 or 72.
    pub fn required_bip39_size_in_word_total(&self) -> usize {
        self.required_bip39_size_in_word_component() * 3
    }
}

impl fmt::Display for SpxVariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            SpxVariant::Sha2128F => "Sha2128F",
            SpxVariant::Sha2128S => "Sha2128S",
            SpxVariant::Sha2192F => "Sha2192F",
            SpxVariant::Sha2192S => "Sha2192S",
            SpxVariant::Sha2256F => "Sha2256F",
            SpxVariant::Sha2256S => "Sha2256S",
            SpxVariant::Shake128F => "Shake128F",
            SpxVariant::Shake128S => "Shake128S",
            SpxVariant::Shake192F => "Shake192F",
            SpxVariant::Shake192S => "Shake192S",
            SpxVariant::Shake256F => "Shake256F",
            SpxVariant::Shake256S => "Shake256S",
        };
        write!(f, "{}", s)
    }
}

impl Shr<u8> for SpxVariant {
    type Output = u8;
    fn shr(self, rhs: u8) -> u8 {
        (self as u8) >> rhs
    }
}

impl Shl<u8> for SpxVariant {
    type Output = u8;
    fn shl(self, rhs: u8) -> u8 {
        (self as u8) << rhs
    }
}

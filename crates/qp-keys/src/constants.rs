//! The settings of the seed's encryption at rest, the passphrase step and
//! key derivation.

use crate::types::ScryptParam;

/// Bytes of random salt in each encrypted payload (128 bits).
pub const SALT_LENGTH: usize = 16;
/// Bytes of the AES-GCM nonce in each encrypted payload (96 bits).
pub const IV_LENGTH: usize = 12;
/// Bytes in an AES-256 key (256 bits): the key that encrypts the seed at
/// rest, whether stretched from a password or derived from a security key.
pub const AES_256_KEY_LENGTH: usize = 32;
/// Start of the HKDF info string for account keys; the account number
/// follows it, e.g. `ckb/quantum-purse/sphincs-plus/0` for account 0.
pub const KDF_PATH_PREFIX: &str = "ckb/quantum-purse/sphincs-plus/";

/// Given NIST new security post-quantum standards categorized as:
/// 1) Key search on a block cipher with a 128-bit key (e.g. AES128)
/// 3) Key search on a block cipher with a 192-bit key (e.g. AES192)
/// 5) Key search on a block cipher with a 256-bit key (e.g. AES 256)
///
/// First protection layer: For a symetrical encryption practice, the first protection effort SHOULD be the responsibitlity of
/// the higher layer impelementation (Quantum Purse Wallet or any other system using this library) to ensure that the encrypted data
/// is never exposed. It is also the responsibility of the end-users to always lock their device carefully.
///
/// Second protection layer: Should the first protection layer fall in any situation, the encryption itself stands as the last resistance
/// against quantum attacks. It should be strong enough, so that breaking it requires comparable resouce to break the NIST category level 1), 3) and 5).
///
/// This library is aiming for level 1) minimum and let users decide if they want to go beyond that with longer passwords because
/// longer passwords are hard to manage. Letting users choose a pass phrase (similar to bip39 but has clearer patterns) is a good practice
/// but then if the passphrase is too long, it is unclear if we shouldlet users authenticate with the mnemonic seed directly.
///
/// For a reference setup:
///  - Minimum required 20-character passwords alone put us at ~128-bit of security in theory (less in reality because of human factors).
///  - Scrypt with param {log_n = 17, r = 8, p = 1, len 32} make each effort to guess a password even harder for the attacker.
///
/// The theoretical security for this setup, thus starts at level 1) and is not upper limited.
///
pub const ENC_SCRYPT: ScryptParam = ScryptParam {
    log_n: 17,
    r: 8,
    p: 1,
    len: AES_256_KEY_LENGTH,
};

/// HKDF info string for deriving AES-256 key from passkey PRF output.
/// Domain separation ensures this key is distinct from any other HKDF derivation in the system.
pub const VAULT_ENC_KEY_HKDF_INFO: &[u8] = b"quantum-purse-v2/vault-encryption/aes-256-gcm-key/v1";

/// Scrypt cost for mixing a passphrase into the master seed. It is kept apart
/// from `ENC_SCRYPT` because it decides the addresses: the password cost can
/// be raised by re-encrypting the wallet file, but changing this one moves
/// every passphrase wallet to different addresses.
///
/// `len` is not the output length here. The new seed is as long as the old
/// one, up to 96 bytes, and the scrypt library accepts no `len` above 64, so
/// this only has to be a value it accepts.
pub const PASSPHRASE_SCRYPT: ScryptParam = ScryptParam {
    log_n: 17,
    r: 8,
    p: 1,
    len: 32,
};

/// Leads the scrypt salt when a passphrase is mixed into the master seed, so
/// this use of scrypt can never produce the same bytes as another one.
/// Changing it moves every passphrase wallet to different addresses.
pub const PASSPHRASE_SALT_PREFIX: &[u8] = b"quantum-purse-v2/passphrase/v1";

/// The label every message signature carries, as its SPHINCS+ context: the
/// scheme mixes it into what is signed (see `sign_message`). A transaction is
/// signed with no context, so a message signature can never authorise one.
/// Changing it makes every message signature made before fail its check.
pub const SIGNED_MESSAGE_CONTEXT: &[u8] = b"quantum-purse-v2/signed-message/v1";

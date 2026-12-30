// Constants. The encryption ones live in `qp-keys`; re-exported so they
// are still reached as `constants::NAME`.
pub use qp_keys::constants::{
    ENC_SCRYPT, IV_LENGTH, KDF_PATH_PREFIX, PASSPHRASE_SALT_PREFIX, PASSPHRASE_SCRYPT, SALT_LENGTH,
    VAULT_ENC_KEY_HKDF_INFO,
};

// The lock script's deployment and header byte live in `qr-lock-kit`, with the
// accounts built on it; re-exported so they are still reached here.
pub use qr_lock_kit::constants::{
    CKB_MAINNET_CELL_DEP_INDEX, CKB_MAINNET_CELL_DEP_TX_HASH, CKB_MAINNET_CODE_HASH,
    CKB_MAINNET_HASH_TYPE, CKB_MAINNET_TYPE_ID_ARGS, CKB_TESTNET_CELL_DEP_INDEX,
    CKB_TESTNET_CELL_DEP_TX_HASH, CKB_TESTNET_CODE_HASH, CKB_TESTNET_HASH_TYPE,
    MULTISIG_RESERVED_FIELD_VALUE,
};

/// The SPHINCS+ context of a message signed without one of its own. It says
/// the signature is for a message, where a transaction's has an empty context.
/// Changing it makes every message signature made with it before fail its
/// check.
pub const SIGNED_MESSAGE_CONTEXT: &[u8] = b"quantum-purse-v2/signed-message/v1";

// Constants. The encryption ones live in `qp-crypto`; re-exported so they
// are still reached as `constants::NAME`.
pub use qp_crypto::constants::{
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

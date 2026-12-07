//! The quantum-resistant lock script's deployment on each network, and the
//! reserved byte that opens every lock header.

use ckb_types::core::ScriptHashType;

// Deployment info from https://github.com/cryptape/quantum-resistant-lock-script

/// The lock script's code hash on mainnet. With [`CKB_MAINNET_HASH_TYPE`] and
/// an account's lock args, it makes the account's lock script and address.
pub const CKB_MAINNET_CODE_HASH: &str =
    "0x302d35982f865ebcbedb9a9360e40530ed32adb8e10b42fbbe70d8312ff7cedf";
/// How [`CKB_MAINNET_CODE_HASH`] is matched: by the code cell's type script.
pub const CKB_MAINNET_HASH_TYPE: ScriptHashType = ScriptHashType::Type;

/// The lock script's code hash on testnet. With [`CKB_TESTNET_HASH_TYPE`] and
/// an account's lock args, it makes the account's lock script and address.
pub const CKB_TESTNET_CODE_HASH: &str =
    "0x147ecbb5c5127d982ee1362d2c2bb4267803da2eb006d150e88af6caaa0a7eaf";
/// How [`CKB_TESTNET_CODE_HASH`] is matched: by the code cell's data.
pub const CKB_TESTNET_HASH_TYPE: ScriptHashType = ScriptHashType::Data2;

/// Fallback code cell when the Type ID lookup fails; update it whenever the lock is upgraded.
pub const CKB_MAINNET_CELL_DEP_TX_HASH: &str =
    "0x4598d00df2f3dc8bc40eee38689a539c94f6cc3720b7a2a6746736daa60f500a";
/// The code cell's output index in [`CKB_MAINNET_CELL_DEP_TX_HASH`].
pub const CKB_MAINNET_CELL_DEP_INDEX: u32 = 0;

/// The Type ID of the mainnet lock script's code cell: the args of that
/// cell's type script, whose hash is `CKB_MAINNET_CODE_HASH`. It stays the
/// same across upgrades of the lock, so the live code cell is found by it.
/// Read from the type script of output 0 of `CKB_MAINNET_CELL_DEP_TX_HASH`.
pub const CKB_MAINNET_TYPE_ID_ARGS: &str =
    "0xf75c922a8abc94895eecf172b9efcea049f4a9f666f9be3c9f6494fa71c7c25b";

/// The transaction holding the testnet code cell, to include as a cell dep.
pub const CKB_TESTNET_CELL_DEP_TX_HASH: &str =
    "0x631d9a6049fb1fc3790e89d9daf35abe535b5e754cd8c3404319319710f0b106";
/// The code cell's output index in [`CKB_TESTNET_CELL_DEP_TX_HASH`].
pub const CKB_TESTNET_CELL_DEP_INDEX: u32 = 0;

/// Reserved field value for the quantum-resistant lock script's all-in-one multisig header.
/// Always 0x80, chosen to differ from the secp256k1 multisig lock in CKB's genesis block.
pub const MULTISIG_RESERVED_FIELD_VALUE: u8 = 0x80;

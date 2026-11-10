//! Shared utility functions.

use ckb_types::prelude::Entity;
use qpv2_core::constants::{
    CKB_MAINNET_CODE_HASH, CKB_MAINNET_HASH_TYPE, CKB_TESTNET_CODE_HASH, CKB_TESTNET_HASH_TYPE,
};

/// Converts a hex-encoded wallet lock_args to a CKB address.
///
/// Assumes the wallet's quantum-resistant lock script code_hash / hash_type.
/// Use `qpv2_core::utilities::address_of` for arbitrary external locks instead.
pub(crate) fn lock_args_to_address(
    lock_args: &str,
    is_mainnet: bool,
) -> Result<ckb_sdk::Address, String> {
    use ckb_sdk::{Address, AddressPayload, NetworkType};
    use ckb_types::bytes::Bytes;

    let (code_hash_hex, script_hash_type, network) = if is_mainnet {
        (
            CKB_MAINNET_CODE_HASH,
            CKB_MAINNET_HASH_TYPE,
            NetworkType::Mainnet,
        )
    } else {
        (
            CKB_TESTNET_CODE_HASH,
            CKB_TESTNET_HASH_TYPE,
            NetworkType::Testnet,
        )
    };

    let code_hash_bytes = hex::decode(code_hash_hex.trim_start_matches("0x"))
        .map_err(|e| format!("Failed to decode code_hash: {:?}", e))?;
    let mut code_hash_array = [0u8; 32];
    code_hash_array.copy_from_slice(&code_hash_bytes);

    let args_bytes =
        hex::decode(lock_args).map_err(|e| format!("Failed to decode lock_args: {:?}", e))?;

    let payload = AddressPayload::new_full(
        script_hash_type,
        code_hash_array.into(),
        Bytes::from(args_bytes),
    );
    Ok(Address::new(network, payload, true))
}

/// Format shannons as a numeric CKB string without the unit suffix.
/// Shows up to `decimals` decimal places, trailing zeros trimmed.
pub(crate) fn format_ckb_with_decimals(shannons: u64, decimals: usize) -> String {
    use super::types::CKB_DECIMAL_PLACES;
    let whole = shannons / CKB_DECIMAL_PLACES;
    let frac = shannons % CKB_DECIMAL_PLACES;
    if frac == 0 {
        format!("{}", whole)
    } else {
        let frac_str = format!("{:08}", frac);
        let end = decimals.min(8);
        let trimmed = frac_str[..end].trim_end_matches('0');
        format!("{}.{}", whole, trimmed)
    }
}

/// Format shannons as a numeric CKB string, up to 2 decimal places.
pub(crate) fn format_ckb(shannons: u64) -> String {
    format_ckb_with_decimals(shannons, 2)
}

/// Format a number with thousands separators (e.g. `9999` -> `"9,999"`).
pub(crate) fn format_with_commas(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(ch);
    }
    result
}

/// Format a balance in shannons to a human-readable CKB string.
/// 1 CKB = 100,000,000 shannons.
pub(crate) fn format_ckb_balance(shannons: u64) -> String {
    use super::types::CKB_DECIMAL_PLACES;
    let whole = shannons / CKB_DECIMAL_PLACES;
    let frac = shannons % CKB_DECIMAL_PLACES;
    if frac == 0 {
        format!("{} CKB", format_with_commas(whole))
    } else {
        let frac_str = format!("{:08}", frac);
        format!("{}.{} CKB", format_with_commas(whole), &frac_str[..2])
    }
}

/// A file the user should keep, such as a signed transaction or a binding
/// receipt, held until they choose where it goes. The app never picks the
/// location itself.
pub(crate) struct UnsavedFile {
    /// Suggested file name for the Save dialog.
    pub(crate) name: String,
    pub(crate) bytes: Vec<u8>,
}

impl UnsavedFile {
    /// A signed transaction, as the JSON the node's `send_transaction` takes,
    /// so any CKB node can broadcast it. The suggested name says what it is
    /// and starts with its hash.
    pub(crate) fn from_signed_tx(
        kind: crate::types::TransactionKind,
        tx: &ckb_types::core::TransactionView,
    ) -> Result<Self, String> {
        let json: ckb_jsonrpc_types::Transaction = tx.data().into();
        let bytes = serde_json::to_vec_pretty(&json)
            .map_err(|e| format!("Failed to write the transaction as JSON: {}.", e))?;
        let hash = hex::encode(tx.hash().as_slice());
        Ok(UnsavedFile {
            name: format!(
                "signed-{}-{}.json",
                kind.label().to_lowercase().replace(' ', "-"),
                &hash[..8]
            ),
            bytes,
        })
    }

    /// A multisig transaction as the file its signers pass around, suggested
    /// under `name`.
    pub(crate) fn from_multisig_tx(
        tx: &qpv2_core::types::PartiallySignedTx,
        name: &str,
    ) -> Result<Self, String> {
        let bytes = serde_json::to_vec_pretty(tx)
            .map_err(|e| format!("Failed to write the transaction as JSON: {}.", e))?;
        Ok(UnsavedFile {
            name: name.to_string(),
            bytes,
        })
    }
}

/// Asks the user where to save `file` with the system's Save dialog, then
/// writes it there. `Ok(None)` means the user cancelled. Blocks while the
/// dialog is open, so call it from the UI thread on a user action.
pub(crate) fn save_with_dialog(file: &UnsavedFile) -> Result<Option<std::path::PathBuf>, String> {
    let Some(path) = rfd::FileDialog::new().set_file_name(&file.name).save_file() else {
        return Ok(None);
    };
    write_file(&path, &file.bytes)?;
    Ok(Some(path))
}

/// Writes `bytes` to `path` whole or not at all. They go to a new file beside
/// it first, which is renamed over `path` once complete, so a failed write
/// never leaves a half-written file at `path`, nor spoils a file the user
/// chose to replace. That new file must not exist yet, so nothing else is
/// ever overwritten.
pub(crate) fn write_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| format!("{} is not a file name.", path.display()))?
        .to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| {
            format!(
                "Failed to write {}: could not create {}: {}.",
                path.display(),
                tmp.display(),
                e
            )
        })?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    // Closed before the rename, which Windows refuses for an open file.
    drop(file);
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed to write {}: {}.", path.display(), e));
    }
    Ok(())
}

/// Current Unix time in whole seconds (0 if the clock is pre-epoch).
pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a Unix timestamp as relative time ("3h ago", "1d ago").
pub(crate) fn format_relative_time(timestamp_secs: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let diff = now.saturating_sub(timestamp_secs);

    if diff < 60 {
        "just now".to_string()
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new, empty folder under the system's temporary folder, so a test
    /// never writes near the user's files.
    fn scratch_dir(test: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "qpv2-gui-{}-{}-{}",
            test,
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A saved file holds exactly the bytes given, at the path chosen.
    #[test]
    fn saved_file_holds_exactly_the_bytes_given() {
        let dir = scratch_dir("save-new");
        let path = dir.join("signed.json");

        write_file(&path, b"{\"version\":\"0x0\"}").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"{\"version\":\"0x0\"}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Saving over a file the user chose to replace replaces it whole.
    #[test]
    fn saving_over_a_file_replaces_it_whole() {
        let dir = scratch_dir("save-over");
        let path = dir.join("signed.json");
        std::fs::write(&path, b"an older and much longer file").unwrap();

        write_file(&path, b"new").unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A save that fails leaves the file it would have replaced as it was,
    /// and touches nothing else. Here it fails because the name it writes to
    /// first is taken.
    #[test]
    fn failed_save_leaves_existing_files_as_they_were() {
        let dir = scratch_dir("save-fail");
        let path = dir.join("signed.json");
        std::fs::write(&path, b"kept").unwrap();
        let taken = dir.join("signed.json.tmp");
        std::fs::write(&taken, b"someone else's").unwrap();

        assert!(write_file(&path, b"new").is_err());

        assert_eq!(std::fs::read(&path).unwrap(), b"kept");
        assert_eq!(std::fs::read(&taken).unwrap(), b"someone else's");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A downloaded transaction reads back, in the node's JSON, as exactly the
    /// transaction that was signed, witness included, under a name that says
    /// what it is and starts with its hash.
    #[test]
    fn downloaded_transaction_reads_back_as_the_signed_one() {
        use ckb_types::bytes::Bytes;
        use ckb_types::core::{Capacity, TransactionBuilder};
        use ckb_types::packed;
        use ckb_types::prelude::*;

        let tx = TransactionBuilder::default()
            .input(packed::CellInput::new(
                packed::OutPoint::new([7u8; 32].pack(), 1),
                0,
            ))
            .output(
                packed::CellOutput::new_builder()
                    .capacity(Capacity::shannons(6_100_000_000).pack())
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .witness(Bytes::from(vec![1u8, 2, 3]).pack())
            .build();

        let file =
            UnsavedFile::from_signed_tx(crate::types::TransactionKind::DaoPrepare, &tx).unwrap();

        let json: ckb_jsonrpc_types::Transaction = serde_json::from_slice(&file.bytes).unwrap();
        let read_back: packed::Transaction = json.into();
        assert_eq!(read_back.as_slice(), tx.data().as_slice());
        let hash = hex::encode(tx.hash().as_slice());
        assert_eq!(
            file.name,
            format!("signed-dao-withdrawal-request-{}.json", &hash[..8])
        );
    }
}

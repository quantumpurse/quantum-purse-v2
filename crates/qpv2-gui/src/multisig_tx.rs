//! Multisig transaction files: the file a multisig's signers pass around
//! (`PartiallySignedTx`), in the standard pattern of BIP 174. These pick one,
//! read one, take in the signatures another holds, and write one, for the
//! review panel (`review.rs`, `btn_handlers.rs`). Files are the same as the
//! CLI's (`qp multisig`), so signers can use either.

use std::path::{Path, PathBuf};

use qpv2_core::types::PartiallySignedTx;

use crate::utils::{write_file, UnsavedFile};

/// The name the Save dialog suggests for a new multisig transaction: the
/// CLI's default, so a file reads the same in both.
pub(crate) const DEFAULT_FILE_NAME: &str = "multisig_tx.json";

/// The signers `after` holds signatures from and `before` doesn't, as S
/// labels: "S1, S3".
pub(crate) fn new_signers(before: &PartiallySignedTx, after: &PartiallySignedTx) -> String {
    after
        .request()
        .multisig_config()
        .signers()
        .iter()
        .map(|signer| usize::from(signer.index()))
        .filter(|&i| after.has_signed(i) && !before.has_signed(i))
        .map(|i| format!("S{}", i + 1))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Opens the system's Open window to choose a file; `None` if cancelled.
/// Call only on a click, as it holds the window until closed.
pub(crate) fn pick_multisig_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("Multisig transaction", &["json"])
        .pick_file()
}

pub(crate) fn network_name(is_mainnet: bool) -> &'static str {
    if is_mainnet {
        "mainnet"
    } else {
        "testnet"
    }
}

/// Reads the multisig transaction in the file at `path`, with every check
/// reading one makes.
pub(crate) fn read_multisig_file(path: &Path) -> Result<PartiallySignedTx, String> {
    let json = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}.", path.display(), e))?;
    serde_json::from_str(&json).map_err(|e| {
        // The other file the app saves, which is easily taken for this one.
        if serde_json::from_str::<ckb_jsonrpc_types::Transaction>(&json).is_ok() {
            return format!(
                "{} is a finished transaction, not a multisig transaction file. It can only be \
                 sent with a CKB node.",
                path.display()
            );
        }
        format!("{} refused: {}", path.display(), e)
    })
}

/// Writes `tx` to its file at `path`, whole or not at all.
///
/// The file may have changed since it was opened: in a shared folder, another
/// signer can sign it meanwhile. So its signatures are merged into `tx`
/// first, and writing never drops one. A file that now holds another
/// transaction, or can't be read, is refused, so it is never overwritten.
pub(crate) fn write_multisig_file(tx: &mut PartiallySignedTx, path: &Path) -> Result<(), String> {
    if path.exists() {
        let on_disk = read_multisig_file(path)?;
        tx.merge(&on_disk)
            .map_err(|e| format!("{} changed since it was opened: {}", path.display(), e))?;
    }
    let file = UnsavedFile::from_multisig_tx(tx, DEFAULT_FILE_NAME)?;
    write_file(path, &file.bytes)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ckb_mock_tx_types::MockInput;
    use ckb_types::{
        bytes::Bytes,
        core::TransactionBuilder,
        packed::{CellInput, CellOutput, OutPoint, WitnessArgs},
        prelude::*,
    };
    pub(crate) use qpv2_core::db::test::TestStore;
    use qpv2_core::types::{
        AuthKey, AuthMethod, MultisigConfig, Signer, SigningMetadata, SigningRequest,
        SphincsPlusAccount, SpxVariant,
    };
    use qpv2_core::{KeyVault, SecureVec};

    const CKB: u64 = 100_000_000;

    /// A wallet in the test's store with one account, made the way the app's
    /// Touch ID flow makes one. Tests sign with it as the app does, through
    /// the wallet, so nothing here handles a private key.
    pub(crate) struct TestWallet {
        vault: KeyVault,
        key: SecureVec,
        account: SphincsPlusAccount,
    }

    impl TestWallet {
        pub(crate) fn new(name: &str) -> Self {
            let key = qpv2_core::utilities::get_random_bytes(32).unwrap();
            let id = qpv2_core::db::wallets::next_wallet_id().unwrap();
            let vault = KeyVault::new(SpxVariant::Sha2128F, id);
            vault
                .generate_master_seed(self::unlock(&key), AuthMethod::Keychain, name, false)
                .unwrap();
            let account = vault.gen_singlesig_account(unlock(&key), None).unwrap();
            TestWallet {
                vault,
                key,
                account,
            }
        }

        pub(crate) fn id(&self) -> u32 {
            self.vault.wallet_id
        }

        /// `tx` with this wallet's signatures added.
        pub(crate) fn sign(&self, tx: &PartiallySignedTx) -> PartiallySignedTx {
            let mut signed = tx.clone();
            signed
                .sign(&self.vault, None, |_| Ok(unlock(&self.key)))
                .unwrap();
            signed
        }
    }

    /// `key` as the unlock a key-based wallet takes.
    fn unlock(key: &SecureVec) -> AuthKey {
        AuthKey::CryptoKey(key.clone())
    }

    /// Three wallets, each holding one key: S1, S2 and S3 of `multisig_tx`.
    pub(crate) fn three_wallets() -> Vec<TestWallet> {
        ["S1", "S2", "S3"].map(TestWallet::new).into()
    }

    /// An unsigned testnet transaction sending `send_ckb` from the multisig
    /// of the wallets' keys, in their order, where `threshold` must sign.
    pub(crate) fn multisig_tx(
        wallets: &[TestWallet],
        threshold: u8,
        send_ckb: u64,
    ) -> PartiallySignedTx {
        let signers = wallets
            .iter()
            .zip(0u8..)
            .map(|(wallet, index)| {
                let own = &wallet.account.config().signers()[0];
                Signer::new(index, own.variant(), own.pubkey().to_vec()).unwrap()
            })
            .collect();
        let config = MultisigConfig::new_multisig(0, threshold, signers).unwrap();
        tx_sending_from(&config, send_ckb)
    }

    /// An unsigned testnet transaction sending 100 CKB from `wallet`'s own
    /// single-sig account.
    pub(crate) fn single_sig_tx(wallet: &TestWallet) -> PartiallySignedTx {
        tx_sending_from(wallet.account.config(), 100)
    }

    /// An unsigned testnet transaction sending `send_ckb` out of a 200 CKB
    /// cell the account of `config` holds.
    fn tx_sending_from(config: &MultisigConfig, send_ckb: u64) -> PartiallySignedTx {
        let placeholder = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; 16])).pack())
            .build();
        let tx = TransactionBuilder::default()
            .input(CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0))
            .output(CellOutput::new_builder().capacity(send_ckb * CKB).build())
            .output_data(Bytes::new().pack())
            .witness(placeholder.as_bytes().pack())
            .build();
        let spent = MockInput {
            input: tx.inputs().get(0).unwrap(),
            output: CellOutput::new_builder()
                .capacity(200 * CKB)
                .lock(config.lock_script(false))
                .build(),
            data: Bytes::new(),
            header: None,
        };
        let metadata = SigningMetadata {
            from_address: String::new(),
            to_address: None,
            amount_ckb: None,
            tx_type: "TRANSFER".to_string(),
        };
        let request = SigningRequest::new(&tx, &[spent], config, 0, false, metadata, &[]).unwrap();
        PartiallySignedTx::new(request)
    }

    /// A finished transaction, which the app saves for a single-sig account,
    /// is refused by saying what it is, not by naming a field in it.
    #[test]
    fn finished_transaction_is_refused_by_name() {
        let _store = TestStore::new();
        let dir = crate::utils::tests::scratch_dir("finished");
        let path = dir.join("signed.json");
        let wallet = TestWallet::new("Mine");
        let finished = wallet.sign(&single_sig_tx(&wallet)).finish().unwrap();
        let file = UnsavedFile::from_signed_tx(crate::types::TransactionFlow::Transfer, &finished)
            .unwrap();
        std::fs::write(&path, &file.bytes).unwrap();

        let err = read_multisig_file(&path).unwrap_err();

        assert!(err.contains("is a finished transaction"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The message after signing names only who signed just now.
    #[test]
    fn new_signers_are_those_who_signed_since() {
        let _store = TestStore::new();
        let wallets = three_wallets();
        let before = wallets[0].sign(&multisig_tx(&wallets, 3, 100));
        let after = wallets[2].sign(&wallets[1].sign(&before));

        assert_eq!(new_signers(&before, &after), "S2, S3");
    }
}

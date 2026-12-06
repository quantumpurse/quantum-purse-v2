//! The multisig transaction open on the Multisig tab: the file its signers
//! pass around (`PartiallySignedTx`), in the standard pattern of BIP 174.
//! Any signer opens it, signs it, merges in copies others signed, saves it,
//! and once it has enough signatures, sends it. Files are the same as the
//! CLI's (`qp multisig`), so signers can use either. The screen that drives
//! this is in `ui/cosigner.rs`.

use std::path::{Path, PathBuf};

use qpv2_core::types::{AuthMethod, PartiallySignedTx};
use qpv2_core::KeyVault;

use crate::types::{OpenMultisigTx, Status, SubmissionResult, TransactionKind, TransactionStatus};
use crate::utils::{save_with_dialog, write_file, UnsavedFile};
use crate::wallet::{get_fido2_dek, spawn_fido2_job};
use crate::App;

/// The name the Save dialog suggests for a new multisig transaction: the
/// CLI's default, so a file reads the same in both.
const DEFAULT_FILE_NAME: &str = "multisig_tx.json";

/// The signers `tx` holds signatures from, by index (S1 is 0), in order.
pub(crate) fn signed_signers(tx: &PartiallySignedTx) -> Vec<usize> {
    tx.request()
        .multisig_config()
        .signers()
        .iter()
        .map(|signer| usize::from(signer.index()))
        .filter(|&i| tx.has_signed(i))
        .collect()
}

/// `indices` as S labels: `[0, 2]` reads "S1, S3".
pub(crate) fn labels(indices: &[usize]) -> String {
    indices
        .iter()
        .map(|i| format!("S{}", i + 1))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Opens the system's Open window to choose a file; `None` if cancelled.
/// Call only on a click, as it holds the window until closed.
fn pick_multisig_file() -> Option<PathBuf> {
    rfd::FileDialog::new()
        .add_filter("Multisig transaction", &["json"])
        .pick_file()
}

impl App {
    /// Whether a multisig transaction is open that isn't saved to its file:
    /// one just created, or one whose last write back failed. Replacing it
    /// would lose it.
    pub(crate) fn has_unsaved_multisig_tx(&self) -> bool {
        self.open_multisig_tx
            .as_ref()
            .is_some_and(|open| open.unsaved)
    }

    /// Refuses `tx` unless it's for the network the app is on now. The file
    /// is checked when it's opened, but the app's network can change while
    /// it's open, by hand or on its own when a node of the other network
    /// takes the port; a signature or a send moves the coins of the network
    /// the file names.
    fn check_multisig_network(&self, tx: &PartiallySignedTx) -> Result<(), String> {
        let network = |is_mainnet: bool| if is_mainnet { "mainnet" } else { "testnet" };
        if tx.request().is_mainnet() != self.qp_client.is_mainnet() {
            return Err(format!(
                "This transaction is for {}, but the app is on {}.",
                network(tx.request().is_mainnet()),
                network(self.qp_client.is_mainnet())
            ));
        }
        Ok(())
    }

    /// Reads the multisig transaction in the file at `path`, with every check
    /// reading one makes, and refuses one for the other network: a signature
    /// or a send moves the coins of the network the file names.
    fn inspect_multisig_file(&self, path: &Path) -> Result<PartiallySignedTx, String> {
        let json = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read {}: {}.", path.display(), e))?;
        let tx: PartiallySignedTx = serde_json::from_str(&json)
            .map_err(|e| format!("{} refused: {}", path.display(), e))?;
        let network = |is_mainnet: bool| if is_mainnet { "mainnet" } else { "testnet" };
        if tx.request().is_mainnet() != self.qp_client.is_mainnet() {
            return Err(format!(
                "{} is for {}, but the app is on {}.",
                path.display(),
                network(tx.request().is_mainnet()),
                network(self.qp_client.is_mainnet())
            ));
        }
        Ok(tx)
    }

    /// Opens a multisig transaction file, picked with the Open dialog. Refused
    /// while the one open isn't saved.
    pub(crate) fn handler_open_multisig_file(&mut self) {
        if self.has_unsaved_multisig_tx() {
            self.status = Status::Error(
                "Save the open multisig transaction first, or discard it.".to_string(),
            );
            return;
        }
        let Some(path) = pick_multisig_file() else {
            return;
        };
        match self.inspect_multisig_file(&path) {
            Ok(tx) => {
                let can_sign = tx.can_sign(self.wallet_id);
                self.status = Status::Info(format!("Opened {}.", path.display()));
                self.open_multisig_tx = Some(OpenMultisigTx {
                    tx,
                    path: Some(path),
                    unsaved: false,
                    can_sign,
                });
            }
            Err(e) => self.status = Status::Error(e),
        }
    }

    /// Makes `tx` the open transaction, and writes it back into its file, as
    /// signing and merging do in the CLI. A transaction with no file yet, or
    /// whose write fails, is marked unsaved for the user to save. Returns
    /// whether it's saved.
    ///
    /// The file may have changed since it was opened: in a shared folder,
    /// another signer can sign it meanwhile. So it's read again first, and
    /// its signatures merged in, so writing never drops one. A file that now
    /// holds another transaction, or can't be read, isn't overwritten.
    fn update_open_multisig_tx(&mut self, mut tx: PartiallySignedTx) -> Result<bool, String> {
        let path = match &self.open_multisig_tx {
            Some(open) => open.path.clone(),
            None => return Ok(false),
        };
        let merged = match &path {
            Some(path) if path.exists() => self.inspect_multisig_file(path).and_then(|on_disk| {
                tx.merge(&on_disk)
                    .map_err(|e| format!("{} changed since it was opened: {}", path.display(), e))
            }),
            _ => Ok(0),
        };
        let can_sign = tx.can_sign(self.wallet_id);
        let Some(open) = self.open_multisig_tx.as_mut() else {
            return Ok(false);
        };
        open.tx = tx;
        open.can_sign = can_sign;
        let Some(path) = path else {
            open.unsaved = true;
            return Ok(false);
        };
        let saved = merged
            .and_then(|_| {
                serde_json::to_vec_pretty(&open.tx)
                    .map_err(|e| format!("Failed to write the transaction as JSON: {}.", e))
            })
            .and_then(|bytes| write_file(&path, &bytes));
        open.unsaved = saved.is_err();
        saved.map(|()| true)
    }

    /// Sign: signs the open transaction with the keys of this wallet it still
    /// needs, then writes it back into its file. On a security key the
    /// signing runs in the background, and `poll_fido2_sign_open_multisig` finishes it.
    pub(crate) fn handler_sign_open_multisig_tx(&mut self) {
        let Some(open) = &self.open_multisig_tx else {
            return;
        };
        if let Err(e) = self.check_multisig_network(&open.tx) {
            self.status = Status::Error(e);
            return;
        }
        let mut tx = open.tx.clone();
        let vault = match KeyVault::get_spx_variant(self.wallet_id) {
            Ok(variant) => KeyVault::new(variant, self.wallet_id),
            Err(e) => {
                self.status = Status::Error(format!("Failed to read variant: {}", e));
                return;
            }
        };

        match &self.auth_method {
            // The firmware only signs a transaction locked by its own
            // single-sig lock.
            Some(AuthMethod::Trezor { .. }) => {
                self.status = Status::Error(
                    "Signing a multisig transaction on a Trezor is not supported yet.".to_string(),
                );
            }
            Some(AuthMethod::Fido2 { .. }) => {
                let credential_id = match self.get_fido2_credential() {
                    Ok(c) => c,
                    Err(e) => {
                        self.status = Status::Error(e);
                        return;
                    }
                };
                let job = move || {
                    tx.sign(&vault, None, |purpose| {
                        get_fido2_dek(&credential_id, purpose)
                            .map_err(|e| format!("Auth failed: {}", e))
                    })
                    .map(|_| tx)
                };
                match spawn_fido2_job(job) {
                    Ok(rx) => self.fido2_sign_open_multisig_rx = Some(rx),
                    Err(e) => self.status = Status::Error(e),
                }
            }
            _ => {
                let signed = tx.sign(&vault, None, |purpose| {
                    self.resolve_auth_key(purpose)
                        .map_err(|e| format!("Auth failed: {}", e))
                });
                match signed {
                    Ok(_) => self.finish_signing_open_multisig_tx(tx),
                    Err(e) => self.status = Status::Error(e),
                }
            }
        }
    }

    /// Takes the open transaction back with this wallet's signatures added,
    /// writes it into its file, and says what changed.
    pub(crate) fn finish_signing_open_multisig_tx(&mut self, tx: PartiallySignedTx) {
        let before = match &self.open_multisig_tx {
            Some(open) => signed_signers(&open.tx),
            // Closed while the security key was signing: nothing to add to.
            None => return,
        };
        let added: Vec<usize> = signed_signers(&tx)
            .into_iter()
            .filter(|i| !before.contains(i))
            .collect();
        let signed = format!("Signed as {}.", labels(&added));
        self.status = match self.update_open_multisig_tx(tx) {
            Ok(true) => Status::Info(format!("{} Saved to its file; send it on.", signed)),
            Ok(false) => Status::Info(format!("{} Save it, then send it on.", signed)),
            Err(e) => Status::Error(format!("{} But it isn't saved: {}", signed, e)),
        };
    }

    /// Merge: adds the signatures of a copy someone else signed, picked with
    /// the Open dialog, then writes the open transaction back into its file.
    /// A copy of another transaction, or for the other network, is refused.
    pub(crate) fn handler_merge_multisig_file(&mut self) {
        let Some(open) = &self.open_multisig_tx else {
            return;
        };
        if let Err(e) = self.check_multisig_network(&open.tx) {
            self.status = Status::Error(e);
            return;
        }
        let mut tx = open.tx.clone();
        let Some(path) = pick_multisig_file() else {
            return;
        };
        let added = self
            .inspect_multisig_file(&path)
            .and_then(|copy| tx.merge(&copy));
        let added = match added {
            Ok(added) => added,
            Err(e) => {
                self.status = Status::Error(format!("{} not merged: {}", path.display(), e));
                return;
            }
        };
        let taken = format!("Took {} signature(s) from {}.", added, path.display());
        self.status = match self.update_open_multisig_tx(tx) {
            Ok(true) => Status::Info(format!("{} Saved to its file.", taken)),
            Ok(false) => Status::Info(format!("{} Save it to keep them.", taken)),
            Err(e) => Status::Error(format!("{} But it isn't saved: {}", taken, e)),
        };
    }

    /// Save As: writes the open transaction to a file the user picks with the
    /// Save dialog, which signing and merging then write back into.
    pub(crate) fn handler_save_multisig_file_as(&mut self) {
        let Some(open) = self.open_multisig_tx.as_mut() else {
            return;
        };
        let name = open
            .path
            .as_ref()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| DEFAULT_FILE_NAME.to_string());
        let bytes = match serde_json::to_vec_pretty(&open.tx) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.status =
                    Status::Error(format!("Failed to write the transaction as JSON: {}.", e));
                return;
            }
        };
        match save_with_dialog(&UnsavedFile { name, bytes }) {
            Ok(Some(path)) => {
                self.status = Status::Info(format!(
                    "Saved to {}. Send this file to the signers still needed.",
                    path.display()
                ));
                open.path = Some(path);
                open.unsaved = false;
            }
            Ok(None) => {}
            Err(e) => self.status = Status::Error(e),
        }
    }

    /// Closes the open transaction. Its file, if saved, is kept as it is.
    pub(crate) fn handler_close_multisig_tx(&mut self) {
        self.open_multisig_tx = None;
    }

    /// Finish and send: builds the signed transaction from the open one and
    /// sends it. One without enough signatures is refused before anything
    /// leaves the machine.
    pub(crate) fn handler_send_open_multisig_tx(&mut self) {
        let Some(open) = &self.open_multisig_tx else {
            return;
        };
        if !matches!(self.tx_status, TransactionStatus::Idle) {
            self.status = Status::Error(
                "Another transaction is in progress. Try again once it's done.".into(),
            );
            return;
        }
        // The file's network against the app's, then the app's against the
        // node's, as every send checks.
        let mismatch = self
            .check_multisig_network(&open.tx)
            .err()
            .or_else(|| self.node_network_mismatch());
        if let Some(e) = mismatch {
            self.status = Status::Error(e);
            return;
        }
        let signed_tx = match open.tx.finish() {
            Ok(tx) => tx,
            Err(e) => {
                self.status = Status::Error(format!("Can't send yet: {}", e));
                return;
            }
        };

        tracing::info!("Multisig transaction finished, sending to network.");
        let kind = TransactionKind::Multisig;
        self.active_tx_kind = Some(kind);
        self.tx_status = TransactionStatus::Sending;
        let qp_client = self.qp_client.clone();
        let (tx_send, rx_send) = std::sync::mpsc::channel();
        self.transaction_submission_rx = Some(rx_send);
        std::thread::spawn(move || {
            let outcome = ckb_node::tx_builder::send_transaction(&qp_client, &signed_tx);
            let _ = tx_send.send((kind, SubmissionResult::new(outcome, signed_tx)));
        });
    }
}

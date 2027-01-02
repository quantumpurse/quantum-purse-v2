//! What the transaction buttons do: the ones that start building a
//! transaction, and the ones of the review panel (`ui/tx_review.rs`). The
//! checks and the signing they use are in `transactor.rs`.

use crate::gui_tx::{HoldButton, ReviewTx};
use crate::multisig_tx::{pick_multisig_file, read_multisig_file, DEFAULT_FILE_NAME};
use crate::types::{Status, SubmissionResult, TransactionFlow, TransactionStatus};
use crate::utils::{save_with_dialog, UnsavedFile};
use crate::App;
use ckb_node::{NodeType, QpClient};
use std::sync::mpsc;

/// Pre-flight check before building any tx that uses the QR-lock-script
/// cell dep. The light client only stores cells whose lock matches a
/// registered filter script, so the dep cell isn't auto-indexed —
/// `rpc::fetch_qr_lock_dep` is what pulls it. This wrapper gates the
/// build path on whether the dep has finished fetching.
///
/// `Ok(())` for non-LightClient backends (full nodes / public RPC have
/// every cell); `Ok(())` for LightClient when the dep is already in the
/// store. Otherwise returns a user-facing message ready for `App.status`.
///
/// Called on the build worker, never the UI thread: on mainnet it may
/// first ask the public RPC where the lock's code cell sits now. The
/// builder that follows names the same cell, so this must run right before
/// every build.
fn check_qr_lock_dep_ready(qp_client: &QpClient) -> Result<(), String> {
    if qp_client.config().node_type != NodeType::LightClient {
        return Ok(());
    }
    match ckb_node::lc::fetch_qr_lock_dep(qp_client) {
        Ok(true) => Ok(()),
        Ok(false) => Err(
            "Light client hasn't fetched the lock-script cell dep yet. Try again in a moment."
                .to_string(),
        ),
        Err(e) => Err(format!("Failed to check lock-script cell dep: {}", e)),
    }
}

impl App {
    /// Kick off a transfer: validate inputs, then build the unsigned tx in a background thread.
    pub(crate) fn transfer_async(&mut self) {
        // Claim the tx slot for this screen BEFORE any validation:
        // pre-flight errors must display under the flow that caused
        // them, and the status log is gated on this flow.
        self.active_tx_flow = Some(TransactionFlow::Transfer);

        if let Err(msg) = self.check_node_network() {
            tracing::error!("{}", msg);
            self.tx_status = TransactionStatus::Error(msg);
            return;
        }

        // Validate inputs
        if self.accounts.is_empty() {
            tracing::error!("No accounts available.");
            self.tx_status = TransactionStatus::Error("No accounts available.".to_string());
            return;
        }

        // validate from account
        let from_idx = self.transfer_from_account.min(self.accounts.len() - 1);
        let lock_args = self.accounts[from_idx].lock_args().to_string();

        let is_mainnet = self.qp_client.is_mainnet();
        let from_address = match crate::utils::lock_args_to_address(&lock_args, is_mainnet) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("Invalid sender address: {}", e);
                tracing::error!("{}", msg);
                self.tx_status = TransactionStatus::Error(msg);
                return;
            }
        };
        let from_addr_str = from_address.to_string();

        // validate recipient address
        let to_addr_str = self.transfer_recipient.trim().to_string();
        if to_addr_str.is_empty() {
            tracing::error!("Recipient address is empty.");
            self.tx_status = TransactionStatus::Error("Recipient address is empty.".to_string());
            return;
        }

        // check if sender and receiver share the same network prefix.
        if !to_addr_str.starts_with(&from_addr_str[..3]) {
            let from_net = if is_mainnet { "mainnet" } else { "testnet" };
            let to_net = if to_addr_str.starts_with("ckb") {
                "mainnet"
            } else {
                "testnet"
            };
            self.tx_status = TransactionStatus::Error(format!(
                "Network mismatch: sending from {} to a {} address.",
                from_net, to_net
            ));
            return;
        }

        // check if recipient address is valid
        let to_address: ckb_sdk::Address = match to_addr_str.parse() {
            Ok(a) => a,
            Err(e) => {
                self.tx_status =
                    TransactionStatus::Error(format!("Invalid recipient address: {}", e));
                return;
            }
        };
        let expected_net = if is_mainnet {
            ckb_sdk::NetworkType::Mainnet
        } else {
            ckb_sdk::NetworkType::Testnet
        };
        if to_address.network() != expected_net {
            self.tx_status =
                TransactionStatus::Error("Recipient address is for the wrong network.".to_string());
            return;
        }

        let fee_rate: u64 = match self.transfer_fee_rate.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                tracing::error!("Invalid fee rate.");
                self.tx_status = TransactionStatus::Error("Invalid fee rate.".to_string());
                return;
            }
        };

        let account = &self.accounts[from_idx];
        let max_witness_lock_size = account.config().max_witness_lock_size();

        let send_all = self.transfer_all;

        // Parse amount only when not sending all. Integer parsing —
        // f64 mis-converts amounts by a shannon (see BACKLOG.md).
        let capacity_sh = if send_all {
            0 // Unused; build_unsigned_transfer_all computes the amount internally.
        } else {
            match qpv2_core::utilities::parse_ckb_to_shannons(&self.transfer_amount) {
                Ok(sh) if sh > 0 => sh,
                Ok(_) => {
                    self.tx_status =
                        TransactionStatus::Error("Amount must be greater than zero.".to_string());
                    return;
                }
                Err(e) => {
                    tracing::error!("Invalid amount: {}", e);
                    self.tx_status = TransactionStatus::Error(e);
                    return;
                }
            }
        };

        tracing::info!(
            "Transfer started: to={}, amount={}, send_all={}, wallet_id={}",
            &to_addr_str.get(..8).unwrap_or(&to_addr_str),
            if send_all {
                "all".to_string()
            } else {
                self.transfer_amount.clone()
            },
            send_all,
            self.wallet_id
        );
        self.tx_status = TransactionStatus::Building;
        let qp_client = self.qp_client.clone();

        let (tx, rx) = mpsc::channel();
        self.transaction_build_rx = Some(rx);

        std::thread::spawn(move || {
            let result = (|| -> Result<_, String> {
                check_qr_lock_dep_ready(&qp_client)?;

                let builder = ckb_node::tx_builder::QpTransferBuilder::new(&qp_client)
                    .with_placeholder_lock_size(max_witness_lock_size);

                let unsigned_tx = if send_all {
                    let (tx, _) = builder
                        .build_unsigned_transfer_all(&from_address, &to_address, fee_rate, None)
                        .map_err(|e| format!("Failed to build transaction: {}", e))?;
                    tx
                } else {
                    builder
                        .build_unsigned_transfer(
                            &from_address,
                            &to_address,
                            capacity_sh,
                            fee_rate,
                            None,
                        )
                        .map_err(|e| format!("Failed to build transaction: {}", e))?
                };

                // Fetch input cells for CKB_TX_MESSAGE_ALL
                let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
                    .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

                Ok((
                    TransactionFlow::Transfer,
                    unsigned_tx,
                    input_cells,
                    // Only completing a DAO withdrawal needs headers.
                    Vec::new(),
                    lock_args,
                    fee_rate,
                ))
            })();

            let _ = tx.send(result);
        });
    }

    /// Start building a DAO deposit transaction in a background thread.
    pub(crate) fn dao_deposit_async(&mut self) {
        // Claim the tx slot for this screen BEFORE any validation:
        // pre-flight errors must display under the flow that caused
        // them, and the status log is gated on this flow.
        self.active_tx_flow = Some(TransactionFlow::DaoDeposit);

        if let Err(msg) = self.check_node_network() {
            tracing::error!("{}", msg);
            self.tx_status = TransactionStatus::Error(msg);
            return;
        }

        if self.accounts.is_empty() {
            tracing::error!("No accounts available.");
            self.tx_status = TransactionStatus::Error("No accounts available.".to_string());
            return;
        }

        let from_idx = self.dao_deposit_from_account.min(self.accounts.len() - 1);
        let lock_args = self.accounts[from_idx].lock_args().to_string();

        let is_mainnet = self.qp_client.is_mainnet();
        let from_address = match crate::utils::lock_args_to_address(&lock_args, is_mainnet) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("Invalid sender address: {}", e);
                tracing::error!("{}", msg);
                self.tx_status = TransactionStatus::Error(msg);
                return;
            }
        };

        let fee_rate: u64 = match self.dao_deposit_fee_rate.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                tracing::error!("Invalid fee rate.");
                self.tx_status = TransactionStatus::Error("Invalid fee rate.".to_string());
                return;
            }
        };

        let account = &self.accounts[from_idx];
        let max_witness_lock_size = account.config().max_witness_lock_size();

        let deposit_all = self.dao_deposit_all;

        // Parse amount only when not depositing all. Integer parsing —
        // f64 mis-converts amounts by a shannon (see BACKLOG.md).
        let capacity_sh = if deposit_all {
            0 // Unused; build_unsigned_deposit_all computes the amount internally.
        } else {
            match qpv2_core::utilities::parse_ckb_to_shannons(&self.dao_deposit_amount) {
                Ok(sh) if sh > 0 => sh,
                Ok(_) => {
                    self.tx_status =
                        TransactionStatus::Error("Amount must be greater than zero.".to_string());
                    return;
                }
                Err(e) => {
                    tracing::error!("Invalid amount: {}", e);
                    self.tx_status = TransactionStatus::Error(e);
                    return;
                }
            }
        };

        tracing::info!(
            "DAO deposit started: deposit_all={}, wallet_id={}",
            deposit_all,
            self.wallet_id
        );
        self.tx_status = TransactionStatus::Building;
        let qp_client = self.qp_client.clone();

        let (tx, rx) = mpsc::channel();
        self.transaction_build_rx = Some(rx);

        std::thread::spawn(move || {
            let result = (|| -> Result<_, String> {
                check_qr_lock_dep_ready(&qp_client)?;

                let builder = ckb_node::tx_builder::QpDaoDepositBuilder::new(&qp_client)
                    .with_placeholder_lock_size(max_witness_lock_size);

                let unsigned_tx = if deposit_all {
                    let (tx, _) = builder
                        .build_unsigned_deposit_all(&from_address, fee_rate)
                        .map_err(|e| format!("Failed to build DAO deposit: {}", e))?;
                    tx
                } else {
                    builder
                        .build_unsigned_deposit(&from_address, capacity_sh, fee_rate)
                        .map_err(|e| format!("Failed to build DAO deposit: {}", e))?
                };

                let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
                    .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

                Ok((
                    TransactionFlow::DaoDeposit,
                    unsigned_tx,
                    input_cells,
                    // Only completing a DAO withdrawal needs headers.
                    Vec::new(),
                    lock_args,
                    fee_rate,
                ))
            })();

            let _ = tx.send(result);
        });
    }

    /// Start building a DAO prepare transaction in a background thread.
    pub(crate) fn dao_withdraw_request_async(
        &mut self,
        deposit_out_point: ckb_types::packed::OutPoint,
        lock_args: String,
    ) {
        // Claim the tx slot for this screen BEFORE any validation:
        // pre-flight errors must display under the flow that caused
        // them, and the status log is gated on this flow.
        self.active_tx_flow = Some(TransactionFlow::DaoPrepare);

        if let Err(msg) = self.check_node_network() {
            tracing::error!("{}", msg);
            self.tx_status = TransactionStatus::Error(msg);
            return;
        }

        let is_mainnet = self.qp_client.is_mainnet();
        let from_address = match crate::utils::lock_args_to_address(&lock_args, is_mainnet) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("Invalid sender address: {}", e);
                tracing::error!("{}", msg);
                self.tx_status = TransactionStatus::Error(msg);
                return;
            }
        };

        let fee_rate: u64 = self.dao_deposit_fee_rate.trim().parse().unwrap_or(1000);

        let account = match self.accounts.iter().find(|a| a.lock_args() == lock_args) {
            Some(a) => a,
            None => {
                self.tx_status = TransactionStatus::Error("Account not found.".to_string());
                return;
            }
        };
        let max_witness_lock_size = account.config().max_witness_lock_size();

        tracing::info!("DAO prepare started: wallet_id={}", self.wallet_id);
        self.tx_status = TransactionStatus::Building;
        let qp_client = self.qp_client.clone();

        let (tx, rx) = mpsc::channel();
        self.transaction_build_rx = Some(rx);

        std::thread::spawn(move || {
            let result = (|| -> Result<_, String> {
                check_qr_lock_dep_ready(&qp_client)?;

                let unsigned_tx = ckb_node::tx_builder::QpDaoPrepareBuilder::new(&qp_client)
                    .with_placeholder_lock_size(max_witness_lock_size)
                    .build_unsigned_dao_request_withdraw(
                        &from_address,
                        vec![deposit_out_point],
                        fee_rate,
                    )
                    .map_err(|e| format!("Failed to build DAO prepare: {}", e))?;

                let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
                    .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

                Ok((
                    TransactionFlow::DaoPrepare,
                    unsigned_tx,
                    input_cells,
                    // Only completing a DAO withdrawal needs headers.
                    Vec::new(),
                    lock_args,
                    fee_rate,
                ))
            })();

            let _ = tx.send(result);
        });
    }

    /// Start building a DAO withdraw transaction in a background thread.
    pub(crate) fn dao_withdraw_async(
        &mut self,
        prepared_out_point: ckb_types::packed::OutPoint,
        lock_args: String,
    ) {
        // Claim the tx slot for this screen BEFORE any validation:
        // pre-flight errors must display under the flow that caused
        // them, and the status log is gated on this flow.
        self.active_tx_flow = Some(TransactionFlow::DaoWithdraw);

        if let Err(msg) = self.check_node_network() {
            tracing::error!("{}", msg);
            self.tx_status = TransactionStatus::Error(msg);
            return;
        }

        let is_mainnet = self.qp_client.is_mainnet();
        let from_address = match crate::utils::lock_args_to_address(&lock_args, is_mainnet) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("Invalid sender address: {}", e);
                tracing::error!("{}", msg);
                self.tx_status = TransactionStatus::Error(msg);
                return;
            }
        };

        let fee_rate: u64 = self.dao_deposit_fee_rate.trim().parse().unwrap_or(1000);

        let account = match self.accounts.iter().find(|a| a.lock_args() == lock_args) {
            Some(a) => a,
            None => {
                self.tx_status = TransactionStatus::Error("Account not found.".to_string());
                return;
            }
        };
        let max_witness_lock_size = account.config().max_witness_lock_size();

        tracing::info!("DAO withdraw started: wallet_id={}", self.wallet_id);
        self.tx_status = TransactionStatus::Building;
        let qp_client = self.qp_client.clone();

        let (tx, rx) = mpsc::channel();
        self.transaction_build_rx = Some(rx);

        std::thread::spawn(move || {
            let result = (|| -> Result<_, String> {
                check_qr_lock_dep_ready(&qp_client)?;

                let unsigned_tx = ckb_node::tx_builder::QpDaoWithdrawBuilder::new(&qp_client)
                    .with_placeholder_lock_size(max_witness_lock_size)
                    .build_unsigned_dao_withdraw(&from_address, vec![prepared_out_point], fee_rate)
                    .map_err(|e| format!("Failed to build DAO withdraw: {}", e))?;

                let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
                    .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

                let headers = ckb_node::tx_builder::fetch_header_deps(&qp_client, &unsigned_tx)
                    .map_err(|e| format!("Failed to fetch header dependencies: {}", e))?;

                Ok((
                    TransactionFlow::DaoWithdraw,
                    unsigned_tx,
                    input_cells,
                    headers,
                    lock_args,
                    fee_rate,
                ))
            })();

            let _ = tx.send(result);
        });
    }

    /// Open File: opens a multisig transaction file, picked with the Open
    /// dialog, in the review panel.
    pub(crate) fn handler_open_multisig_file(&mut self) {
        if !matches!(self.tx_status, TransactionStatus::Idle) {
            self.status = Status::Error(
                "Another transaction is in progress. Try again once it's done.".to_string(),
            );
            return;
        }
        let Some(path) = pick_multisig_file() else {
            return;
        };
        // Claimed before anything can fail, so a failure shows under the
        // Multisig tab, the way a failed build shows under its own.
        let flow = TransactionFlow::Multisig;
        self.active_tx_flow = Some(flow);
        let review_tx = read_multisig_file(&path)
            .and_then(|tx| self.check_tx_network(&tx).map(|()| tx))
            .and_then(|tx| ReviewTx::new(tx, Some(path), self.wallet_id, self.is_trezor_wallet()));
        self.tx_status = match review_tx {
            Ok(review_tx) => TransactionStatus::InReview {
                flow,
                tx: Box::new(review_tx),
            },
            Err(e) => {
                tracing::error!("{}", e);
                TransactionStatus::Error(e)
            }
        };
    }

    /// Merge Signatures: adds the signatures in a file someone else signed,
    /// picked with the Open dialog, then writes the transaction back to its
    /// file. A file of another transaction, or for the other network, is
    /// refused.
    pub(crate) fn handler_merge_signatures(&mut self) {
        let TransactionStatus::InReview {
            flow,
            tx: mut review_tx,
        } = self.tx_status.clone()
        else {
            return;
        };
        let Some(signed_file) = pick_multisig_file() else {
            return;
        };
        // The app must still be on the transaction's network, as for signing.
        let merged = self
            .check_tx_network(review_tx.tx())
            .and_then(|()| review_tx.merge_signatures_from(&signed_file));
        match merged {
            Ok(added) => {
                self.status = Status::Info(format!(
                    "Took {} signature(s) from {}. Saved to its file.",
                    added,
                    signed_file.display()
                ));
            }
            Err(e) => review_tx.set_problem(e),
        }
        self.tx_status = TransactionStatus::InReview {
            flow,
            tx: review_tx,
        };
    }

    /// Save File: saves a transaction whose file couldn't be written back, to
    /// a file the user picks with the Save dialog, which becomes its file.
    pub(crate) fn handler_save_unsaved_review(&mut self) {
        let TransactionStatus::InReview {
            flow,
            tx: mut review_tx,
        } = self.tx_status.clone()
        else {
            return;
        };
        let name = review_tx
            .file()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| DEFAULT_FILE_NAME.to_string());
        let saved = UnsavedFile::from_multisig_tx(review_tx.tx(), &name)
            .and_then(|file| save_with_dialog(&file));
        match saved {
            Ok(Some(path)) => {
                self.status = Status::Info(format!("Saved to {}.", path.display()));
                review_tx.set_saved_to(path);
            }
            Ok(None) => {}
            Err(e) => review_tx.set_problem(e),
        }
        self.tx_status = TransactionStatus::InReview {
            flow,
            tx: review_tx,
        };
    }

    /// One of the review panel's hold buttons was held: does what that button
    /// says. Each has its own function, right below. If one can't go on, the
    /// reason shows in the panel and the transaction stays there, to try
    /// again.
    pub(crate) fn handler_hold_button(&mut self, button: HoldButton) {
        let (flow, review_tx) = match &self.tx_status {
            TransactionStatus::InReview { flow, tx } => (*flow, tx.clone()),
            _ => return,
        };
        let done = match button {
            HoldButton::Submit => self.submit_reviewed_tx(flow, review_tx),
            HoldButton::Download => self.download_reviewed_tx(flow, review_tx),
            HoldButton::SignIntoItsFile => self.sign_reviewed_tx_into_its_file(flow, review_tx),
        };
        if let Err(e) = done {
            if let TransactionStatus::InReview { tx, .. } = &mut self.tx_status {
                tx.set_problem(e);
            }
        }
    }

    /// SUBMIT, or SIGN & SUBMIT: sends the transaction to the network.
    fn submit_reviewed_tx(
        &mut self,
        flow: TransactionFlow,
        review_tx: Box<ReviewTx>,
    ) -> Result<(), String> {
        self.check_tx_network(review_tx.tx())?;
        self.check_node_network()?;
        if review_tx.needs_our_signature() {
            // Once it is signed, `finish_signing` runs this function again.
            self.start_signing(flow, review_tx, HoldButton::Submit);
            return Ok(());
        }
        let signed_tx = review_tx
            .tx()
            .finish()
            .map_err(|e| format!("It can't be submitted: {}", e))?;

        tracing::info!("Sending the signed transaction to the network.");
        self.tx_status = TransactionStatus::Sending;
        let qp_client = self.qp_client.clone();
        let (tx_send, rx_send) = mpsc::channel();
        self.transaction_submission_rx = Some(rx_send);
        std::thread::spawn(move || {
            // A crash in the send says nothing about whether the node got the
            // transaction. It counts as no usable answer, never as a failure:
            // reported as failed, the user could send it again and pay twice.
            // `AssertUnwindSafe`: after a crash, only the transaction and the
            // client's settings are read, and the send changes neither.
            let send = || ckb_node::tx_builder::send_transaction(&qp_client, &signed_tx);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(send))
                .unwrap_or_else(|_| {
                    ckb_node::tx_builder::SendOutcome::Uncertain("The send crashed.".to_string())
                });
            let network = qp_client.config().network;
            let _ = tx_send.send((flow, SubmissionResult::new(outcome, signed_tx, network)));
        });
        Ok(())
    }

    /// DOWNLOAD, or SIGN & DOWNLOAD: saves the transaction where the user
    /// chooses, without sending it.
    ///
    /// A single-sig is saved as a plain signed transaction, which any CKB node
    /// can broadcast later. A multisig is saved as the file its signers pass
    /// around, even once it has every signature: that file can be opened
    /// again, shows what it does, and can be submitted.
    fn download_reviewed_tx(
        &mut self,
        flow: TransactionFlow,
        review_tx: Box<ReviewTx>,
    ) -> Result<(), String> {
        self.check_tx_network(review_tx.tx())?;
        if review_tx.needs_our_signature() {
            // Once it is signed, `finish_signing` runs this function again.
            self.start_signing(flow, review_tx, HoldButton::Download);
            return Ok(());
        }
        let file = if review_tx.is_single_sig() {
            UnsavedFile::from_signed_tx(flow, &review_tx.tx().finish()?)?
        } else {
            UnsavedFile::from_multisig_tx(review_tx.tx(), DEFAULT_FILE_NAME)?
        };
        let path = save_with_dialog(&file)?.ok_or("Not saved: the Save window was closed.")?;

        let next = if review_tx.is_single_sig() {
            "It was not sent. Until it is, a new transaction may spend the same coins, and only \
             the first to reach the network goes through."
        } else if review_tx.tx().is_complete() {
            "It has every signature, but was not sent: open it on the Multisig tab to submit it."
        } else {
            "Send it to the other signers; when their signatures come back, open it on the \
             Multisig tab."
        };
        tracing::info!("Transaction saved to {}, not sent.", path.display());
        self.leave_review(flow);
        self.status = Status::Info(format!("Saved to {}. {}", path.display(), next));
        Ok(())
    }

    /// SIGN & UPDATE FILE: signs the transaction into the file it was opened
    /// from, with no Save dialog.
    fn sign_reviewed_tx_into_its_file(
        &mut self,
        flow: TransactionFlow,
        review_tx: Box<ReviewTx>,
    ) -> Result<(), String> {
        self.check_tx_network(review_tx.tx())?;
        if review_tx.needs_our_signature() {
            // Once it is signed, `finish_signing` runs this function again.
            self.start_signing(flow, review_tx, HoldButton::SignIntoItsFile);
            return Ok(());
        }
        // Signing wrote it to its file already: only say so.
        let next = if review_tx.tx().is_complete() {
            "It now has every signature: open it again to submit it."
        } else {
            "Send it on to the other signers."
        };
        let signed_as = review_tx.signed_as().unwrap_or_default();
        self.leave_review(flow);
        self.status = Status::Info(format!(
            "Signed as {}. Saved to its file. {}",
            signed_as, next
        ));
        Ok(())
    }

    /// Gives up on a transaction whose send got no usable answer, when the
    /// user chooses to or the network has changed: sending is allowed again,
    /// and the hash is reported so the user can look the transaction up first.
    pub(crate) fn stop_checking_submission(&mut self) {
        let TransactionStatus::Uncertain { hash, .. } = &self.tx_status else {
            return;
        };
        let msg = format!(
            "Stopped checking transaction 0x{}. It may still have been sent: look it up before sending again.",
            hash
        );
        tracing::warn!("{}", msg);
        // A lookup still running belongs to the abandoned check.
        self.transaction_submission_rx = None;
        self.tx_status = TransactionStatus::Error(msg);
    }
}

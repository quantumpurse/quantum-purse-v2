//! Transaction building, signing, and sending.

use crate::multisig_tx::DEFAULT_FILE_NAME;
use crate::types::{
    DaoView, ReviewTx, SignedTx, Status, SubmissionResult, TransactionKind, TransactionStatus,
};
use crate::utils::{save_with_dialog, UnsavedFile};
use crate::wallet::{get_fido2_dek, spawn_fido2_job};
use crate::App;
use ckb_node::{NodeType, QpClient};
use ckb_types::core::{HeaderView, TransactionView};
use qpv2_core::types::{AuthKey, PartiallySignedTx, SphincsPlusAccount, SummaryLine};
use qpv2_core::KeyVault;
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

/// What a single-sig transaction does, decoded from the transaction itself,
/// in the words a co-signer reads, with the account called "this account".
///
/// The multisig path doesn't need this: the file it produces contains the summary in itself.
fn single_sig_summary(
    tx: &TransactionView,
    input_cells: &[ckb_mock_tx_types::MockInput],
    headers: &[HeaderView],
    account: &SphincsPlusAccount,
    is_mainnet: bool,
) -> Result<Vec<SummaryLine>, String> {
    qpv2_core::types::summarize_transaction(
        tx,
        input_cells,
        headers,
        &account.config().lock_script(is_mainnet),
        is_mainnet,
    )
    .map(|summary| summary.lines_for("this account"))
    .map_err(|e| {
        format!(
            "The transaction was signed, but what it does can't be shown, so it won't be sent: {}",
            e
        )
    })
}

/// Signs `unsigned_tx` for `account`, unlocking the wallet with `unlock` for
/// each signature. A single-sig transaction comes back with what it does, for
/// the user to read before sending it; a multisig one comes back as the file
/// its signers pass around, with this wallet's signatures in it. Touches no
/// UI state, so it can run on a worker.
#[allow(clippy::too_many_arguments)]
fn sign_transaction(
    vault: &KeyVault,
    mut unlock: impl FnMut(&str) -> Result<AuthKey, String>,
    account: &SphincsPlusAccount,
    kind: TransactionKind,
    unsigned_tx: ckb_types::core::TransactionView,
    input_cells: &[ckb_mock_tx_types::MockInput],
    headers: &[ckb_types::core::HeaderView],
    is_mainnet: bool,
) -> Result<SignedTx, String> {
    tracing::info!(
        "Signing initiated: variant={:?}, wallet_id={}",
        vault.variant,
        vault.wallet_id
    );

    if account.config().is_single_sig() {
        // ── Single-sig: sign and fill the witness ──
        let message = qpv2_core::utilities::compute_signing_message(&unsigned_tx, input_cells, 0)
            .map_err(|e| format!("Failed to compute tx message: {}", e))?;
        let auth = unlock("sign the TX")?;
        let signature = vault
            .ckb_sign(
                auth,
                None,
                account.lock_args().to_string(),
                message.as_bytes().to_vec(),
            )
            .map_err(|e| format!("Signing failed: {}", e))?;
        let tx = ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signature)
            .map_err(|e| format!("Failed to fill witness: {}", e))?;
        let summary = single_sig_summary(&tx, input_cells, headers, account, is_mainnet)?;
        return Ok(SignedTx::SingleSig { tx, summary });
    }

    // ── Multisig: the transaction goes into the file its signers pass
    // around, checked before anything is signed, then signed with the keys
    // of this wallet it needs. When it needs none of them, as when every
    // place this wallet could fill is another signer's, it goes out unsigned
    // for the others. ──
    let from_addr = crate::utils::lock_args_to_address(account.lock_args(), is_mainnet)
        .map(|a| a.to_string())
        .unwrap_or_else(|_| format!("0x{}", account.lock_args()));
    let request = qpv2_core::types::SigningRequest::new(
        &unsigned_tx,
        input_cells,
        account.config(),
        0,
        is_mainnet,
        qpv2_core::types::SigningMetadata {
            from_address: from_addr,
            to_address: None,
            amount_ckb: None,
            tx_type: kind.label().to_string(),
        },
        headers,
    )
    .map_err(|e| format!("Failed to build signing request: {}", e))?;

    let mut tx = PartiallySignedTx::new(request);
    if tx.can_sign(vault.wallet_id)? {
        tx.sign(vault, None, &mut unlock)?;
    }
    tracing::info!(
        "Multisig: this wallet made {} of {} signatures.",
        tx.signatures().len(),
        account.config().threshold()
    );
    Ok(SignedTx::Multisig(Box::new(tx)))
}

impl App {
    /// The error to show instead of building a transaction while the node is
    /// on another chain than the wallet is set to. Building there would look
    /// for the account's cells on the wrong chain and fail with a balance
    /// error that hides the real cause. `None` when the networks agree.
    pub(crate) fn node_network_mismatch(&self) -> Option<String> {
        let detected = self.node_status.mismatched_network.as_ref()?;
        Some(format!(
            "Network mismatch: the wallet is set to {} but the node is on {}.",
            self.qp_client.config().network,
            detected
        ))
    }

    /// Kick off a transfer: validate inputs, then build the unsigned tx in a background thread.
    pub(crate) fn transfer_async(&mut self) {
        // Claim the tx slot for this screen BEFORE any validation:
        // pre-flight errors must display under the flow that caused
        // them, and the status log is gated on this kind.
        self.active_tx_kind = Some(TransactionKind::Transfer);

        if let Some(msg) = self.node_network_mismatch() {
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
                    TransactionKind::Transfer,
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
        // them, and the status log is gated on this kind.
        self.active_tx_kind = Some(TransactionKind::DaoDeposit);

        if let Some(msg) = self.node_network_mismatch() {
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
                    TransactionKind::DaoDeposit,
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
        // them, and the status log is gated on this kind.
        self.active_tx_kind = Some(TransactionKind::DaoPrepare);

        if let Some(msg) = self.node_network_mismatch() {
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
                    TransactionKind::DaoPrepare,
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
        // them, and the status log is gated on this kind.
        self.active_tx_kind = Some(TransactionKind::DaoWithdraw);

        if let Some(msg) = self.node_network_mismatch() {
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
                    TransactionKind::DaoWithdraw,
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

    /// Asks the Trezor to sign the transaction; `poll_trezor_sign` acts on the
    /// signed one.
    ///
    /// Unlike the software paths, the device recomputes the signing message
    /// itself; the full previous transactions are streamed to it for its
    /// trustless capacity check. `input_cells` and `headers` only decode what
    /// the signed transaction does, for the user to read. The round-trip
    /// (fetch previous txs, on-device confirmation and signing) runs on a
    /// worker thread so the UI stays responsive while the user confirms on the
    /// device. This handles single-sig accounts only, since the firmware
    /// cannot co-sign a multisig group.
    pub(crate) fn sign_with_trezor(
        &mut self,
        kind: TransactionKind,
        unsigned_tx: ckb_types::core::TransactionView,
        input_cells: Vec<ckb_mock_tx_types::MockInput>,
        headers: Vec<HeaderView>,
        lock_args: String,
    ) {
        let account = match self.accounts.iter().find(|a| a.lock_args() == lock_args) {
            Some(a) => a.clone(),
            None => {
                self.tx_status = TransactionStatus::Error("Account not found.".to_string());
                return;
            }
        };

        if !account.config().is_single_sig() {
            self.tx_status = TransactionStatus::Error(
                "Signing a multisig transaction on a Trezor is not supported yet.".to_string(),
            );
            return;
        }

        let variant = account.config().signers()[0].variant();
        let account_index = account.index();
        let signing_lock_size = account.config().max_witness_lock_size();
        let is_mainnet = self.qp_client.is_mainnet();
        let qp_client = self.qp_client.clone();

        tracing::info!(
            "Trezor signing initiated: account_index={}, variant={:?}",
            account_index,
            variant
        );

        // Poller set AwaitingSignature; the worker does fetch → sign and
        // reports the signed transaction to `poll_trezor_sign`.
        let (tx_sign, rx_sign) = mpsc::channel();
        self.trezor_sign_rx = Some(rx_sign);

        std::thread::spawn(move || {
            let signed = (|| -> Result<SignedTx, String> {
                let sign_group: Vec<u32> = (0..unsigned_tx.inputs().len() as u32).collect();

                let signing_context =
                    ckb_node::tx_builder::fetch_hardware_signing_context(&qp_client, &unsigned_tx)
                        .map_err(|e| format!("Failed to fetch Trezor signing context: {}", e))?;

                let mut device = trezor_connect::open(&mut trezor_connect::PinentryPairing)
                    .map_err(|e| format!("Could not connect to Trezor: {}", e))?;

                let signed = device
                    .sign_tx_with_context(
                        account_index,
                        variant,
                        is_mainnet,
                        &unsigned_tx,
                        signing_lock_size,
                        &signing_context.prev_txs,
                        &signing_context.prev_tx_block_hashes,
                        &signing_context.headers,
                        &sign_group,
                    )
                    .map_err(|e| format!("Trezor signing failed: {}", e))?;

                let tx = ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signed.witness_lock)
                    .map_err(|e| format!("Failed to fill witness: {}", e))?;
                let summary =
                    single_sig_summary(&tx, &input_cells, &headers, &account, is_mainnet)?;
                Ok(SignedTx::SingleSig { tx, summary })
            })();
            let _ = tx_sign.send((kind, signed));
        });
    }

    /// Signs a transaction on a password or Touch ID wallet: asks for the key
    /// as it signs, once per signature, then acts on the signed transaction.
    pub(crate) fn sign_with_password_or_keychain(
        &mut self,
        kind: TransactionKind,
        unsigned_tx: ckb_types::core::TransactionView,
        input_cells: Vec<ckb_mock_tx_types::MockInput>,
        headers: Vec<ckb_types::core::HeaderView>,
        lock_args: String,
    ) {
        let (account, vault) = match self.find_signing_account(&lock_args) {
            Ok(found) => found,
            Err(e) => {
                tracing::error!("{}", e);
                self.tx_status = TransactionStatus::Error(e);
                return;
            }
        };
        let is_mainnet = self.qp_client.is_mainnet();
        let signed = sign_transaction(
            &vault,
            |purpose| self.resolve_auth_key(purpose),
            &account,
            kind,
            unsigned_tx,
            &input_cells,
            &headers,
            is_mainnet,
        );
        match signed {
            Ok(signed) => self.forward_signed_tx(kind, signed),
            Err(e) => {
                tracing::error!("{}", e);
                self.tx_status = TransactionStatus::Error(e);
            }
        }
    }

    /// Signs a transaction on a FIDO2 wallet. The security key and the signing
    /// run in the background, so the window stays live while the key waits for
    /// a touch; `poll_fido2_sign` acts on the signed transaction. Failures show
    /// in the transaction log, as Trezor signing's do.
    pub(crate) fn sign_with_fido2(
        &mut self,
        kind: TransactionKind,
        unsigned_tx: ckb_types::core::TransactionView,
        input_cells: Vec<ckb_mock_tx_types::MockInput>,
        headers: Vec<ckb_types::core::HeaderView>,
        lock_args: String,
    ) {
        let credential_id = match self.get_fido2_credential() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("{}", e);
                self.tx_status = TransactionStatus::Error(e);
                return;
            }
        };
        let (account, vault) = match self.find_signing_account(&lock_args) {
            Ok(found) => found,
            Err(e) => {
                tracing::error!("{}", e);
                self.tx_status = TransactionStatus::Error(e);
                return;
            }
        };
        let is_mainnet = self.qp_client.is_mainnet();
        let job = move || {
            let signed = sign_transaction(
                &vault,
                |purpose| get_fido2_dek(&credential_id, purpose),
                &account,
                kind,
                unsigned_tx,
                &input_cells,
                &headers,
                is_mainnet,
            );
            (kind, signed)
        };
        match spawn_fido2_job(job) {
            Ok(rx) => self.fido2_sign_rx = Some(rx),
            Err(e) => {
                tracing::error!("{}", e);
                self.tx_status = TransactionStatus::Error(e);
            }
        }
    }

    /// The account that owns `lock_args`, and the wallet's vault to sign with.
    fn find_signing_account(
        &self,
        lock_args: &str,
    ) -> Result<(SphincsPlusAccount, KeyVault), String> {
        let account = self
            .accounts
            .iter()
            .find(|a| a.lock_args() == lock_args)
            .cloned()
            .ok_or_else(|| "Account not found.".to_string())?;
        let variant = KeyVault::get_spx_variant(self.wallet_id)
            .map_err(|e| format!("Failed to read variant: {}", e))?;
        Ok((account, KeyVault::new(variant, self.wallet_id)))
    }

    /// Holds a signed transaction in the review dialog, on the screen it was
    /// made on, until the user decides what to do with it. A multisig one
    /// this wallet's keys completed is ready to send like any other; one
    /// still missing signatures waits to be saved for the other signers.
    pub(crate) fn forward_signed_tx(&mut self, kind: TransactionKind, signed: SignedTx) {
        let (tx, summary) = match signed {
            SignedTx::SingleSig { tx, summary } => (ReviewTx::Ready(Box::new(tx)), summary),
            SignedTx::Multisig(tx) => {
                let summary = tx.request().summary().lines_for("this multisig");
                if !tx.is_complete() {
                    (ReviewTx::NeedsSignatures(tx), summary)
                } else {
                    match tx.finish() {
                        Ok(done) => (ReviewTx::Ready(Box::new(done)), summary),
                        // Kept as a file to save, so the signatures just made
                        // aren't lost with it.
                        Err(e) => {
                            let msg = format!(
                                "Failed to finish the multisig transaction: {}. Save it as a \
                                 file instead.",
                                e
                            );
                            tracing::error!("{}", msg);
                            self.status = Status::Error(msg);
                            (ReviewTx::NeedsSignatures(tx), summary)
                        }
                    }
                }
            }
        };
        tracing::info!("Transaction signed, waiting for the user to decide what to do with it.");
        self.tx_status = TransactionStatus::Signed {
            kind,
            tx,
            summary,
            since: std::time::Instant::now(),
        };
    }

    /// Sends the signed transaction, once the user chooses to broadcast it.
    pub(crate) fn broadcast_signed(&mut self) {
        let TransactionStatus::Signed {
            kind,
            tx: ReviewTx::Ready(signed_tx),
            ..
        } = &self.tx_status
        else {
            return;
        };
        let (kind, signed_tx) = (*kind, signed_tx.as_ref().clone());
        self.tx_status = TransactionStatus::Sending;

        tracing::info!("Sending the signed transaction to the network.");
        let qp_client = self.qp_client.clone();
        let (tx_send, rx_send) = mpsc::channel();
        self.transaction_submission_rx = Some(rx_send);

        std::thread::spawn(move || {
            let outcome = ckb_node::tx_builder::send_transaction(&qp_client, &signed_tx);
            let _ = tx_send.send((kind, SubmissionResult::new(outcome, signed_tx)));
        });
    }

    /// Saves the signed transaction where the user chooses, without sending
    /// it. A cancelled Save dialog or a failed save keeps it signed and
    /// waiting, so the user can try again or broadcast it instead.
    pub(crate) fn download_signed_for_broadcast(&mut self) {
        let TransactionStatus::Signed {
            kind,
            tx: ReviewTx::Ready(tx),
            ..
        } = &self.tx_status
        else {
            return;
        };
        let kind = *kind;
        let saved = UnsavedFile::from_signed_tx(kind, tx).and_then(|file| save_with_dialog(&file));
        match saved {
            Ok(Some(path)) => {
                tracing::info!("Signed transaction saved to {}, not sent.", path.display());
                self.finish_review(kind);
                self.status = Status::Info(format!(
                    "Signed transaction saved to {}. It was not sent. Until it is, a new \
                     transaction may spend the same coins, and only the first to reach the \
                     network goes through.",
                    path.display()
                ));
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("{}", e);
                self.status = Status::Error(e);
            }
        }
    }

    /// Saves a multisig transaction that still needs other signers as the
    /// file they pass around, where the user chooses. A cancelled Save dialog
    /// or a failed save keeps it waiting, so the user can try again.
    ///
    /// not neccesaraly fully signed.
    pub(crate) fn download_multisigned_step(&mut self) {
        let TransactionStatus::Signed {
            kind,
            tx: ReviewTx::NeedsSignatures(tx),
            ..
        } = &self.tx_status
        else {
            return;
        };
        let kind = *kind;
        let saved = UnsavedFile::from_multisig_tx(tx, DEFAULT_FILE_NAME)
            .and_then(|file| save_with_dialog(&file));
        match saved {
            Ok(Some(path)) => {
                tracing::info!("Multisig transaction saved to {}.", path.display());
                self.finish_review(kind);
                self.status = Status::Info(format!(
                    "Saved to {}. Send it to the other signers; when their signatures come \
                     back, open it on the Multisig tab.",
                    path.display()
                ));
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("{}", e);
                self.status = Status::Error(e);
            }
        }
    }

    /// Drops the signed transaction without sending or saving it. The form
    /// it came from stays filled in, to change and sign again.
    pub(crate) fn discard_signed(&mut self) {
        if matches!(self.tx_status, TransactionStatus::Signed { .. }) {
            tracing::info!("Signed transaction discarded, not sent.");
            self.tx_status = TransactionStatus::Idle;
            self.status = Status::Info("Transaction discarded. Nothing was sent.".to_string());
        }
    }

    /// Closes the review once the transaction has left it, downloaded or
    /// saved: done with, as after a send, so the same payment isn't made
    /// again by accident.
    fn finish_review(&mut self, kind: TransactionKind) {
        self.tx_status = TransactionStatus::Idle;
        self.clear_form(kind);
        if self.dao_view == DaoView::Deposit {
            self.dao_view = DaoView::Overview;
        }
    }

    /// Clears the form a finished transaction came from: sent, or saved to
    /// send later.
    pub(crate) fn clear_form(&mut self, kind: TransactionKind) {
        match kind {
            TransactionKind::Transfer => {
                self.transfer_recipient.clear();
                self.transfer_amount.clear();
                self.transfer_all = false;
            }
            TransactionKind::DaoDeposit
            | TransactionKind::DaoPrepare
            | TransactionKind::DaoWithdraw => {
                self.dao_deposit_amount.clear();
                self.dao_deposit_all = false;
            }
            // The Multisig panel is this transaction's form: done with once
            // it's sent or downloaded. Its file on disk is kept.
            TransactionKind::Multisig => self.open_multisig_tx = None,
        }
    }

    /// Looks up again a transaction whose send got no usable answer, once
    /// its wait is over, and sends it again when the node doesn't have it.
    /// The result comes back on the send channel, like a send's.
    pub(crate) fn submit_uncertain(&mut self) {
        let (kind, tx, retry_at) = match &self.tx_status {
            TransactionStatus::Uncertain {
                kind, tx, retry_at, ..
            } => (*kind, tx, *retry_at),
            _ => return,
        };
        if self.transaction_submission_rx.is_some() || std::time::Instant::now() < retry_at {
            return;
        }

        let signed_tx = (**tx).clone();
        let qp_client = self.qp_client.clone();
        let (tx_send, rx_send) = mpsc::channel();
        self.transaction_submission_rx = Some(rx_send);

        std::thread::spawn(move || {
            let outcome = ckb_node::tx_builder::resubmit(&qp_client, &signed_tx);
            let _ = tx_send.send((kind, SubmissionResult::new(outcome, signed_tx)));
        });
    }

    /// Gives up on a transaction whose send got no usable answer, when the
    /// user chooses to: sending is allowed again, and the hash is reported so
    /// the user can look the transaction up first.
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

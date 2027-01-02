//! What a transaction goes through between its buttons: the checks, getting
//! ready for review, signing, and following up a send that got no answer.
//! The buttons themselves are in `btn_handlers.rs`.

use crate::gui_tx::{HoldButton, ReviewTx};
use crate::multisig_tx::network_name;
use crate::types::{
    DaoView, DeviceSignResult, SigningJob, SubmissionResult, TransactionFlow, TransactionStatus,
};
use crate::wallet::{get_fido2_dek, spawn_fido2_job};
use crate::App;
use ckb_types::core::{HeaderView, TransactionView};
use qpv2_core::types::{AuthMethod, PartiallySignedTx};
use qpv2_core::KeyVault;
use std::sync::mpsc;

/// Shown for a multisig transaction on a Trezor wallet: the firmware only
/// signs a transaction locked by its own single-sig lock.
const TREZOR_MULTISIG_UNSUPPORTED_MSG: &str =
    "Signing a multisig transaction on a Trezor is not supported yet.";

impl App {
    /// Refuses to go on unless the node was checked to be on the network the
    /// wallet is set to. Building a transaction on another chain would look
    /// for the account's cells there and fail with a balance error that hides
    /// the real cause.
    pub(crate) fn check_node_network(&self) -> Result<(), String> {
        if let Some(detected) = &self.node_status.mismatched_network {
            return Err(format!(
                "Network mismatch: the wallet is set to {} but the node is on {}.",
                self.qp_client.config().network,
                detected
            ));
        }
        // Not checked is not the same as matching: the node may be offline or
        // still starting, or the check itself may be failing.
        if !self.node_status.network_verified {
            return Err(
                "The node's network isn't confirmed yet: it may be offline or still starting. \
                 Try again in a moment."
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Refuses `tx` unless it is for the network the app is on now. That can
    /// change while it's in the review panel, and a signature or a send moves
    /// the coins of the network the transaction is for.
    pub(crate) fn check_tx_network(&self, tx: &PartiallySignedTx) -> Result<(), String> {
        let tx_is_mainnet = tx.request().is_mainnet();
        let app_is_mainnet = self.qp_client.is_mainnet();
        if tx_is_mainnet != app_is_mainnet {
            return Err(format!(
                "This transaction is for {}, but the app is on {}.",
                network_name(tx_is_mainnet),
                network_name(app_is_mainnet)
            ));
        }
        Ok(())
    }

    /// Checks a built transaction and makes it ready for the review panel.
    /// Nothing is signed or unlocked.
    pub(crate) fn prepare_tx_for_review(
        &self,
        flow: TransactionFlow,
        unsigned_tx: &TransactionView,
        input_cells: &[ckb_mock_tx_types::MockInput],
        headers: &[HeaderView],
        lock_args: &str,
        fee_rate: u64,
    ) -> Result<ReviewTx, String> {
        let account = self
            .accounts
            .iter()
            .find(|a| a.lock_args() == lock_args)
            .ok_or_else(|| "Account not found.".to_string())?;
        if !account.config().is_single_sig() && self.is_trezor_wallet() {
            return Err(TREZOR_MULTISIG_UNSUPPORTED_MSG.to_string());
        }
        let is_mainnet = self.qp_client.is_mainnet();
        let sender_lock = account.config().lock_script(is_mainnet);
        let request = qpv2_core::types::SigningRequest::new(
            unsigned_tx,
            input_cells,
            account.config(),
            0,
            is_mainnet,
            qpv2_core::types::SigningMetadata {
                from_address: qpv2_core::utilities::address_of(&sender_lock, is_mainnet),
                to_address: None,
                amount_ckb: None,
                tx_type: flow.label().to_string(),
            },
            headers,
        )
        .map_err(|e| format!("The built transaction was refused: {}", e))?;
        // A node that lied about the coins while it was built can make it pay
        // a huge fee or spend a token as plain CKB (see `pre_sign_check`).
        qpv2_core::types::pre_sign_check(
            unsigned_tx,
            input_cells,
            &sender_lock,
            request.summary(),
            fee_rate,
        )?;
        ReviewTx::new(
            PartiallySignedTx::new(request),
            None,
            self.wallet_id,
            self.is_trezor_wallet(),
        )
    }

    pub(crate) fn is_trezor_wallet(&self) -> bool {
        matches!(self.auth_method, Some(AuthMethod::Trezor { .. }))
    }

    /// Signs the transaction with whatever unlocks this wallet, for the hold
    /// button `button`.
    ///
    /// A password or Touch ID signs right here, and `finish_signing` follows
    /// at once. A Trezor or a security key signs in the background: it takes
    /// the job with it and hands it back with its answer, which the poller
    /// passes to `finish_signing`.
    pub(crate) fn start_signing(
        &mut self,
        flow: TransactionFlow,
        review_tx: Box<ReviewTx>,
        button: HoldButton,
    ) {
        let job = SigningJob {
            flow,
            review_tx,
            button,
        };
        let started = match &self.auth_method {
            Some(AuthMethod::Password) | Some(AuthMethod::Keychain) => {
                let signed = self.sign_with_password_or_keychain(job.review_tx.tx().clone());
                self.finish_signing(job, signed);
                return;
            }
            Some(AuthMethod::Fido2 { .. }) => self
                .sign_with_fido2(&job)
                .map(|rx| self.fido2_sign_rx = Some(rx)),
            Some(AuthMethod::Trezor { .. }) => self
                .sign_with_trezor(&job)
                .map(|rx| self.trezor_sign_rx = Some(rx)),
            None => Err("No authentication method set.".to_string()),
        };
        match started {
            Ok(()) => self.tx_status = TransactionStatus::AwaitingSignature,
            // The device was never asked, so the job is still in hand.
            Err(e) => self.finish_signing(job, Err(e)),
        }
    }

    /// Takes the job back from signing, with the signed transaction or the
    /// reason there is none. Either way the transaction returns to the review
    /// panel: after a failure, such as a mistyped password, with the reason;
    /// after a signature, with it added, and written to its file if it has
    /// one.
    ///
    /// Once it is signed, the button's function runs again. This time there
    /// is nothing left to sign, so it goes on to submit or save.
    pub(crate) fn finish_signing(
        &mut self,
        job: SigningJob,
        signed: Result<PartiallySignedTx, String>,
    ) {
        let SigningJob {
            flow,
            mut review_tx,
            button,
        } = job;
        let signed = signed.and_then(|signed| review_tx.add_our_signatures(signed));
        if let Err(e) = &signed {
            review_tx.set_problem(e.clone());
        }
        self.tx_status = TransactionStatus::InReview {
            flow,
            tx: review_tx,
        };
        if signed.is_ok() {
            self.handler_hold_button(button);
        }
    }

    /// Signs on a password or Touch ID wallet: asks for the key as it signs,
    /// once per signature.
    fn sign_with_password_or_keychain(
        &self,
        mut tx: PartiallySignedTx,
    ) -> Result<PartiallySignedTx, String> {
        let vault = self.signing_vault()?;
        tx.sign(&vault, None, |purpose| self.resolve_auth_key(purpose))?;
        Ok(tx)
    }

    /// Signs on a FIDO2 wallet. The security key and the signing run in the
    /// background, so the window stays live while the key waits for a touch;
    /// `poll_fido2_sign` picks up the job and its result.
    fn sign_with_fido2(
        &self,
        job: &SigningJob,
    ) -> Result<mpsc::Receiver<DeviceSignResult>, String> {
        let credential_id = self.get_fido2_credential()?;
        let vault = self.signing_vault()?;
        let job = job.clone();
        spawn_fido2_job(move || {
            let mut tx = job.review_tx.tx().clone();
            let signed = tx
                .sign(&vault, None, |purpose| {
                    get_fido2_dek(&credential_id, purpose)
                })
                .map(|_| tx);
            (job, signed)
        })
    }

    /// Asks the Trezor to sign; `poll_trezor_sign` picks up the job and its
    /// result.
    ///
    /// Unlike the software paths, the device recomputes the signing message
    /// itself; the full previous transactions are streamed to it for its
    /// trustless capacity check. The round-trip (fetch previous txs, on-device
    /// confirmation and signing) runs on a worker thread so the UI stays
    /// responsive while the user confirms on the device. This handles
    /// single-sig accounts only, since the firmware cannot co-sign a multisig
    /// group.
    fn sign_with_trezor(
        &self,
        job: &SigningJob,
    ) -> Result<mpsc::Receiver<DeviceSignResult>, String> {
        // Still answering for a transaction that was dropped meanwhile.
        if self.trezor_sign_rx.is_some() {
            return Err(
                "The Trezor is still busy with another transaction. Confirm or cancel it on the \
                 device first."
                    .to_string(),
            );
        }
        let mut tx = job.review_tx.tx().clone();
        let config = tx.request().multisig_config().clone();
        if !config.is_single_sig() {
            return Err(TREZOR_MULTISIG_UNSUPPORTED_MSG.to_string());
        }
        let account_index = self
            .accounts
            .iter()
            .find(|a| *a.config() == config)
            .ok_or_else(|| "Account not found.".to_string())?
            .index();
        let variant = config.signers()[0].variant();
        let signing_lock_size = config.max_witness_lock_size();
        let is_mainnet = tx.request().is_mainnet();
        let unsigned_tx = tx.request().unsigned_tx().clone();
        let qp_client = self.qp_client.clone();

        tracing::info!(
            "Trezor signing initiated: account_index={}, variant={:?}",
            account_index,
            variant
        );

        let job = job.clone();
        let (tx_sign, rx_sign) = mpsc::channel();
        std::thread::spawn(move || {
            let signed = (|| -> Result<PartiallySignedTx, String> {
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

                tx.add_signature_from_witness_lock(&signed.witness_lock)
                    .map_err(|e| format!("The Trezor's signature was refused: {}", e))?;
                Ok(tx)
            })();
            let _ = tx_sign.send((job, signed));
        });
        Ok(rx_sign)
    }

    /// The open wallet's vault, to sign with.
    fn signing_vault(&self) -> Result<KeyVault, String> {
        let variant = KeyVault::get_spx_variant(self.wallet_id)
            .map_err(|e| format!("Failed to read variant: {}", e))?;
        Ok(KeyVault::new(variant, self.wallet_id))
    }

    /// Closes the review once the transaction has left it, downloaded or
    /// saved: done with, as after a send, so the same payment isn't made
    /// again by accident.
    pub(crate) fn leave_review(&mut self, flow: TransactionFlow) {
        self.tx_status = TransactionStatus::Idle;
        self.clear_form(flow);
        if self.dao_view == DaoView::Deposit {
            self.dao_view = DaoView::Overview;
        }
    }

    /// Clears the form a finished transaction came from: sent, or saved to
    /// send later.
    pub(crate) fn clear_form(&mut self, flow: TransactionFlow) {
        match flow {
            TransactionFlow::Transfer => {
                self.transfer_recipient.clear();
                self.transfer_amount.clear();
                self.transfer_all = false;
            }
            TransactionFlow::DaoDeposit
            | TransactionFlow::DaoPrepare
            | TransactionFlow::DaoWithdraw => {
                self.dao_deposit_amount.clear();
                self.dao_deposit_all = false;
            }
            // It came from a file, not a form.
            TransactionFlow::Multisig => {}
        }
    }

    /// Looks up again a transaction whose send got no usable answer, once
    /// its wait is over, and sends it again when the node doesn't have it.
    /// The result comes back on the send channel, like a send's.
    pub(crate) fn submit_uncertain(&mut self) {
        let (flow, tx, retry_at) = match &self.tx_status {
            TransactionStatus::Uncertain {
                flow, tx, retry_at, ..
            } => (*flow, tx, *retry_at),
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
            let network = qp_client.config().network;
            let _ = tx_send.send((flow, SubmissionResult::new(outcome, signed_tx, network)));
        });
    }
}

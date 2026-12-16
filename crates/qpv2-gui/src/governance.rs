//! DAO v2 address binding. The DAO site's Bind page pairs with this wallet
//! over Khie, reads its addresses, and asks it to sign a lock proof for
//! each address the user binds there. The page does the rest: the bind
//! event, the passkey, the receipt.
//!
//! The pairing and the page's requests are the `khie` crate's; what a lock
//! proof is, and what is signed for one, `qpv2_core::lock_proof`'s. This
//! file joins the two to the wallet and its user. The screens are in
//! `ui/governance.rs`.

use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use ckb_node::QpClient;
use ckb_types::packed::{self, CellDep, Script};
use ckb_types::{core::TransactionView, prelude::*};
use futures::channel::oneshot;
use khie::{code, Outcome, PageLink, RpcError};
use qpv2_core::lock_proof::LockProof;
use qpv2_core::types::{AuthKey, AuthMethod};
use qpv2_core::KeyVault;
use serde_json::Value;

use crate::types::Status;
use crate::utils::lock_args_to_address;
use crate::wallet::{get_fido2_dek, spawn_fido2_job};
use crate::App;

/// How long quitting waits for a paired page to be told goodbye. One
/// exchange through the relay takes about half a second.
const EXIT_GOODBYE_WAIT: Duration = Duration::from_secs(2);

/// What signing proofs asks the user to authenticate for.
const AUTH_PURPOSE: &str = "prove you control your addresses";

/// Binding state on `App`.
pub(crate) struct Governance {
    /// Edit buffer for the page's pairing link.
    pub(crate) link: String,
    /// The pairing with a page, from the Pair click until either side ends
    /// it. It belongs to the wallet and network it was started in.
    pub(crate) pairing: Option<PagePairing>,
    /// Approved proofs being signed. Kept apart from the pairing so that it
    /// lasts until the worker is done, even when the page leaves first: a
    /// security key that is still working must stay marked as busy.
    signing: Option<Signing>,
}

pub(crate) struct PagePairing {
    /// The connection to the page. Dropping it ends the pairing and tells
    /// the page.
    node: khie::Pairing,
    events: Receiver<Event>,
    /// Whether the page has accepted the pairing.
    pub(crate) paired: bool,
    /// Whether the user has approved the page's request to connect.
    pub(crate) connected: bool,
    /// Whether the paired page can be reached now. A page that was closed
    /// or reloaded without saying goodbye stays unreachable.
    pub(crate) reachable: bool,
    /// What the page calls itself. Nothing vouches for it.
    pub(crate) page_name: Option<String>,
    /// The page's request to connect, until the user answers it.
    connect: Option<oneshot::Sender<bool>>,
    /// The proofs the page asks for, until the user answers them. Proofs
    /// that arrive together are approved and signed together.
    pub(crate) proofs: Vec<ProofRequest>,
}

/// One proof a page asks this wallet to sign.
pub(crate) struct ProofRequest {
    pub(crate) proof: LockProof,
    /// The address the proof is for.
    pub(crate) address: String,
    lock_args: String,
    /// Takes the signed witness lock, or why there is none.
    answer: oneshot::Sender<Result<Vec<u8>, RpcError>>,
}

/// A batch of approved proofs being signed on a worker.
struct Signing {
    requests: Vec<ProofRequest>,
    /// One witness lock per request, in order.
    result: Receiver<Result<Vec<Vec<u8>>, String>>,
    uses_fido2: bool,
}

impl Signing {
    /// Once the worker is done, answers the page's requests and empties
    /// `signing`: gives how many requests were still open to take their
    /// signed proof, or why none were signed. Until then the batch stays
    /// where it is, because a request that is dropped tells the page the
    /// user rejected it.
    fn finish(signing: &mut Option<Self>) -> Option<Result<usize, String>> {
        let result = match signing.as_ref()?.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("The signing thread stopped unexpectedly.".to_string())
            }
        };
        let signing = signing.take()?;
        Some(match result {
            Ok(witness_locks) => {
                // The requests of a pairing that ended meanwhile are gone.
                let taken = signing
                    .requests
                    .into_iter()
                    .zip(witness_locks)
                    .map(|(request, witness_lock)| request.answer.send(Ok(witness_lock)))
                    .filter(Result::is_ok)
                    .count();
                Ok(taken)
            }
            Err(e) => {
                refuse(
                    signing.requests,
                    RpcError::new(code::SERVER_ERROR, e.clone()),
                );
                Err(e)
            }
        })
    }
}

/// What the pairing's thread sends the UI thread.
enum Event {
    Status(khie::Status),
    Connect(oneshot::Sender<bool>),
    Proof(Box<ProofRequest>),
}

impl Governance {
    pub(crate) fn new() -> Self {
        Self {
            link: String::new(),
            pairing: None,
            signing: None,
        }
    }

    /// Ends any pairing: its addresses are those of the wallet and network
    /// it was started in. A signature in progress is left to finish.
    pub(crate) fn reset(&mut self) {
        self.link.clear();
        self.pairing = None;
    }

    /// Ends any pairing before the app exits, and waits a moment for the
    /// page to be told: left on its own, the pairing's thread would die
    /// with the app, and the page would count the wallet as connected.
    pub(crate) fn end_for_exit(&mut self) {
        if let Some(pairing) = self.pairing.take() {
            pairing.node.end(EXIT_GOODBYE_WAIT);
        }
    }

    /// True while a pairing is open or proofs are being signed: what they
    /// send arrives on channels that only `poll_governance` checks.
    pub(crate) fn busy(&self) -> bool {
        self.pairing.is_some() || self.signing.is_some()
    }

    /// Whether approved proofs are being signed, and whether that waits on
    /// a security key.
    pub(crate) fn signing(&self) -> Option<bool> {
        self.signing.as_ref().map(|s| s.uses_fido2)
    }

    /// Whether a proof signature waits on a security key.
    pub(crate) fn signing_on_fido2(&self) -> bool {
        self.signing() == Some(true)
    }
}

impl PagePairing {
    pub(crate) fn connect_requested(&self) -> bool {
        self.connect.is_some()
    }
}

/// An address the page is offered.
#[derive(Clone)]
struct OfferedAddress {
    address: String,
    lock_args: String,
    lock: Script,
}

/// The wallet as a paired page reaches it. It lives on the pairing's
/// thread, so anything that needs the user goes to the UI thread as an
/// [`Event`] and waits there for the answer.
struct PageWallet {
    events: Sender<Event>,
    is_mainnet: bool,
    addresses: Vec<OfferedAddress>,
    qp_client: QpClient,
}

impl PageWallet {
    fn network_id(&self) -> &'static str {
        if self.is_mainnet {
            "ckb-mainnet"
        } else {
            "ckb-testnet"
        }
    }

    fn ask_user(&self, event: Event) -> Result<(), RpcError> {
        self.events
            .send(event)
            .map_err(|_| RpcError::new(code::SERVER_ERROR, "The wallet has closed the pairing."))
    }

    /// Reads a page's transaction as a lock proof for one of the offered
    /// addresses, with the lock's code cell added. Anything else is
    /// refused: a page gets no other transaction signed or prepared.
    async fn read_proof(&self, tx: Value) -> Result<(LockProof, OfferedAddress), RpcError> {
        let invalid = |why: String| RpcError::new(code::INVALID_PARAMS, why);
        let tx: ckb_jsonrpc_types::Transaction = serde_json::from_value(tx)
            .map_err(|e| invalid(format!("Invalid signer transaction: {}", e)))?;
        let tx = packed::Transaction::from(tx).into_view();
        let not_a_proof = || {
            invalid(
                "Quantum Purse signs only lock proofs for its own addresses over Khie.".to_string(),
            )
        };
        let lock = tx.outputs().get(0).ok_or_else(not_a_proof)?.lock();
        let address = self
            .addresses
            .iter()
            .find(|a| a.lock.as_slice() == lock.as_slice())
            .ok_or_else(not_a_proof)?;
        let proof = LockProof::new(&tx, &address.lock).ok_or_else(not_a_proof)?;
        if !proof.is_on(self.is_mainnet) {
            return Err(invalid(format!(
                "The proof names another chain; the wallet is on {}.",
                self.network_id()
            )));
        }
        let code_cell = self.lock_code_cell().await?;
        Ok((proof.with_lock_code(code_cell), address.clone()))
    }

    /// Where the lock's code sits now. Looked up on a thread of its own,
    /// because it may ask a node and this thread must keep serving the page.
    async fn lock_code_cell(&self) -> Result<CellDep, RpcError> {
        let failed = |why: String| {
            RpcError::new(
                code::SERVER_ERROR,
                format!("Could not find the lock's code cell: {}", why),
            )
        };
        let (found, finding) = oneshot::channel();
        let qp_client = self.qp_client.clone();
        std::thread::Builder::new()
            .name("khie-lock-dep".to_string())
            .spawn(move || {
                let _ = found.send(ckb_node::tx_builder::utils::qr_lock_cell_dep(&qp_client));
            })
            .map_err(|e| failed(e.to_string()))?;
        finding
            .await
            .map_err(|_| failed("the lookup stopped".to_string()))?
            .map_err(|e| failed(e.to_string()))
    }
}

/// A transaction in the node's JSON form, as the page reads it.
fn tx_json(tx: &TransactionView) -> Outcome {
    serde_json::to_value(ckb_jsonrpc_types::Transaction::from(tx.data()))
        .map_err(|e| RpcError::new(code::SERVER_ERROR, e.to_string()))
}

impl khie::Wallet for PageWallet {
    fn name(&self) -> String {
        "Quantum Purse".to_string()
    }

    async fn connect(&self, network_id: String) -> Result<(), RpcError> {
        // Checked before the user is asked: approving could not help.
        if network_id != self.network_id() {
            return Err(RpcError::new(
                code::NETWORK_MISMATCH,
                format!("Signer uses {}, expected {}", self.network_id(), network_id),
            ));
        }
        let (answer, answered) = oneshot::channel();
        self.ask_user(Event::Connect(answer))?;
        match answered.await {
            Ok(true) => Ok(()),
            _ => Err(RpcError::user_rejected()),
        }
    }

    fn scripts(&self) -> Result<Vec<Value>, RpcError> {
        self.addresses
            .iter()
            .map(|a| {
                serde_json::to_value(ckb_jsonrpc_types::Script::from(a.lock.clone()))
                    .map_err(|e| RpcError::new(code::SERVER_ERROR, e.to_string()))
            })
            .collect()
    }

    fn native_address(&self) -> Result<String, RpcError> {
        self.addresses
            .first()
            .map(|a| a.address.clone())
            .ok_or_else(|| RpcError::new(code::SERVER_ERROR, "No signer is connected"))
    }

    fn identity(&self) -> Result<String, RpcError> {
        self.native_address()
    }

    async fn prepare_transaction(&self, tx: Value) -> Outcome {
        let (proof, _) = self.read_proof(tx).await?;
        tx_json(proof.tx())
    }

    async fn sign_transaction(&self, tx: Value) -> Outcome {
        let (proof, address) = self.read_proof(tx).await?;
        let (answer, answered) = oneshot::channel();
        self.ask_user(Event::Proof(Box::new(ProofRequest {
            proof: proof.clone(),
            address: address.address,
            lock_args: address.lock_args,
            answer,
        })))?;
        // A dropped request is one the user never approved.
        let witness_lock = answered.await.map_err(|_| RpcError::user_rejected())??;
        tx_json(&proof.signed(witness_lock))
    }
}

/// Answers every request in `requests` with the same refusal.
fn refuse(requests: Vec<ProofRequest>, error: RpcError) {
    for request in requests {
        let _ = request.answer.send(Err(error.clone()));
    }
}

impl App {
    /// Why this wallet cannot bind, if it cannot.
    pub(crate) fn governance_blocker(&self) -> Option<String> {
        matches!(self.auth_method, Some(AuthMethod::Trezor { .. }))
            .then(|| "Binding from a Trezor wallet is not supported yet.".to_string())
    }

    /// Pair: read the pasted link and reach the page.
    pub(crate) fn start_governance_pairing(&mut self) {
        let link = match PageLink::parse(&self.governance.link) {
            Ok(link) => link,
            Err(e) => {
                self.status = Status::Error(e);
                return;
            }
        };
        let accounts = match KeyVault::get_singlesig_accounts(self.wallet_id) {
            Ok(accounts) => accounts,
            Err(e) => {
                self.status = Status::Error(format!("Failed to load accounts: {}", e));
                return;
            }
        };
        let is_mainnet = self.qp_client.is_mainnet();
        let mut addresses = Vec::new();
        for account in accounts {
            match lock_args_to_address(account.lock_args(), is_mainnet) {
                Ok(address) => addresses.push(OfferedAddress {
                    address: address.to_string(),
                    lock_args: account.lock_args().to_string(),
                    lock: account.config().lock_script(is_mainnet),
                }),
                Err(e) => tracing::error!("Skipping account {}: {}", account.lock_args(), e),
            }
        }
        if addresses.is_empty() {
            self.status = Status::Error("This wallet has no address to bind.".to_string());
            return;
        }

        let (to_ui, events) = mpsc::channel();
        let wallet = PageWallet {
            events: to_ui.clone(),
            is_mainnet,
            addresses,
            qp_client: self.qp_client.clone(),
        };
        let pairing = khie::pair(link, wallet, move |status| {
            let _ = to_ui.send(Event::Status(status));
        });
        match pairing {
            Ok(node) => {
                self.governance.link.clear();
                self.governance.pairing = Some(PagePairing {
                    node,
                    events,
                    paired: false,
                    connected: false,
                    reachable: true,
                    page_name: None,
                    connect: None,
                    proofs: Vec::new(),
                });
            }
            Err(e) => self.status = Status::Error(e),
        }
    }

    /// Disconnect, or Cancel while pairing.
    pub(crate) fn end_governance_pairing(&mut self) {
        self.governance.pairing = None;
        self.status = Status::Info("Disconnected from the page.".to_string());
    }

    /// Connect, or Reject. Rejecting ends the pairing: a site the user
    /// turned away has nothing left to ask.
    pub(crate) fn answer_governance_connect(&mut self, approve: bool) {
        let Some(pairing) = &mut self.governance.pairing else {
            return;
        };
        let Some(answer) = pairing.connect.take() else {
            return;
        };
        let _ = answer.send(approve);
        if approve {
            pairing.connected = true;
        } else {
            self.governance.pairing = None;
            self.status = Status::Info("Connection rejected.".to_string());
        }
    }

    pub(crate) fn reject_governance_proofs(&mut self) {
        if let Some(pairing) = &mut self.governance.pairing {
            refuse(
                std::mem::take(&mut pairing.proofs),
                RpcError::user_rejected(),
            );
        }
    }

    /// Approve: authenticate once, then sign every proof asked for so far
    /// on a worker. The page's bind event allows about 20 seconds from its
    /// creation, so the proofs are not signed one approval at a time.
    pub(crate) fn approve_governance_proofs(&mut self) {
        if self.governance.signing.is_some() {
            return;
        }
        let Some(pairing) = &mut self.governance.pairing else {
            return;
        };
        let requests = std::mem::take(&mut pairing.proofs);
        if requests.is_empty() {
            return;
        }
        let failed = |app: &mut Self, requests: Vec<ProofRequest>, error: String| {
            refuse(requests, RpcError::new(code::SERVER_ERROR, error.clone()));
            app.status = Status::Error(error);
        };

        let mut to_sign = Vec::new();
        for request in &requests {
            match request.proof.signing_message() {
                Ok(message) => {
                    to_sign.push((request.lock_args.clone(), message.as_bytes().to_vec()))
                }
                Err(e) => return failed(self, requests, e),
            }
        }
        let variant = match KeyVault::get_spx_variant(self.wallet_id) {
            Ok(variant) => variant,
            Err(e) => {
                return failed(
                    self,
                    requests,
                    format!("Failed to read the key variant: {}", e),
                )
            }
        };
        let vault = KeyVault::new(variant, self.wallet_id);
        let job = move |auth: AuthKey| vault.ckb_sign_batch(auth, None, to_sign);

        let uses_fido2 = matches!(self.auth_method, Some(AuthMethod::Fido2 { .. }));
        let started = if uses_fido2 {
            self.get_fido2_credential().and_then(|credential_id| {
                spawn_fido2_job(move || {
                    let auth = get_fido2_dek(&credential_id, AUTH_PURPOSE)
                        .map_err(|e| format!("Auth failed: {}", e))?;
                    job(auth)
                })
            })
        } else {
            self.resolve_auth_key(AUTH_PURPOSE)
                .map_err(|e| format!("Auth failed: {}", e))
                .and_then(|auth| {
                    let (done, result) = mpsc::channel();
                    std::thread::Builder::new()
                        .name("khie-sign".to_string())
                        .spawn(move || {
                            let _ = done.send(job(auth));
                        })
                        .map(|_| result)
                        .map_err(|e| format!("Failed to start signing: {}", e))
                })
        };
        match started {
            Ok(result) => {
                self.governance.signing = Some(Signing {
                    requests,
                    result,
                    uses_fido2,
                });
            }
            Err(e) => failed(self, requests, e),
        }
    }

    /// Picks up what the signing worker and the pairing's thread sent.
    pub(crate) fn poll_governance(&mut self) {
        match Signing::finish(&mut self.governance.signing) {
            // The pairing ended while its proofs were being signed.
            Some(Ok(0)) => {}
            Some(Ok(count)) => {
                let reachable = self
                    .governance
                    .pairing
                    .as_ref()
                    .is_some_and(|p| p.reachable);
                // An unreachable page collects them if it comes back.
                let next = if reachable {
                    "Go back to the page and confirm with your passkey."
                } else {
                    "The page is not reachable right now."
                };
                self.status = Status::Info(format!("Signed {} address proof(s). {}", count, next));
            }
            Some(Err(e)) => {
                tracing::error!("{}", e);
                self.status = Status::Error(e);
            }
            None => {}
        }

        let Some(pairing) = &mut self.governance.pairing else {
            return;
        };
        // Set when the pairing is over, with what to tell the user.
        let mut ended = None;
        loop {
            match pairing.events.try_recv() {
                Ok(Event::Status(khie::Status::Paired { page_name })) => {
                    pairing.paired = true;
                    pairing.page_name = page_name;
                }
                Ok(Event::Status(khie::Status::Unreachable)) => pairing.reachable = false,
                Ok(Event::Status(khie::Status::Reachable)) => pairing.reachable = true,
                Ok(Event::Status(khie::Status::PageLeft)) => {
                    ended = Some(Status::Info("The page disconnected.".to_string()));
                }
                Ok(Event::Status(khie::Status::Failed(e))) => {
                    tracing::error!("{}", e);
                    ended = Some(Status::Error(e));
                }
                // A new request to connect withdraws the last approval.
                Ok(Event::Connect(answer)) => {
                    pairing.connected = false;
                    pairing.connect = Some(answer);
                }
                Ok(Event::Proof(request)) => pairing.proofs.push(*request),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    ended = Some(Status::Error(
                        "The pairing stopped unexpectedly.".to_string(),
                    ));
                }
            }
            if ended.is_some() {
                break;
            }
        }
        if let Some(status) = ended {
            self.governance.pairing = None;
            self.status = status;
        }
    }
}

#[cfg(test)]
mod tests {
    use ckb_types::packed::WitnessArgs;
    use futures::executor::block_on;
    use khie::Wallet;
    use serde_json::json;

    use super::*;

    /// A proof the real lock accepted on testnet (see `qpv2_core::lock_proof`).
    const VECTOR: &str = include_str!("../../qpv2-core/src/lock_proof_vectors/form1.json");

    struct Paired {
        wallet: PageWallet,
        events: Receiver<Event>,
        /// The vector's proof as a page sends it: unsigned, with no cell
        /// deps, and with no `type` key on its output.
        proof: Value,
    }

    /// A wallet on `is_mainnet`, offering the vector's address to a page.
    fn paired(is_mainnet: bool) -> Paired {
        let vector: Value = serde_json::from_str(VECTOR).unwrap();
        let lock: ckb_jsonrpc_types::Script =
            serde_json::from_value(vector["lock"].clone()).unwrap();
        let mut proof = vector["tx"].clone();
        proof["cell_deps"] = json!([]);
        proof["witnesses"] = json!([]);
        proof["outputs"][0].as_object_mut().unwrap().remove("type");

        let network = if is_mainnet {
            ckb_node::NetworkType::Mainnet
        } else {
            ckb_node::NetworkType::Testnet
        };
        let (to_ui, events) = mpsc::channel();
        let wallet = PageWallet {
            events: to_ui,
            is_mainnet,
            addresses: vec![OfferedAddress {
                address: "ckt1vector".to_string(),
                lock_args: "vector".to_string(),
                lock: lock.into(),
            }],
            // Never called: testnet's code cell is a constant, and nothing
            // here gets as far as the lookup on mainnet.
            qp_client: QpClient::new(ckb_node::NodeConfig {
                node_type: ckb_node::NodeType::PublicRpc,
                network,
                data_dir: std::path::PathBuf::new(),
                rpc_url: "http://127.0.0.1:1".to_string(),
            }),
        };
        Paired {
            wallet,
            events,
            proof,
        }
    }

    fn nobody_was_asked(page: &Paired) -> bool {
        matches!(page.events.try_recv(), Err(mpsc::TryRecvError::Empty))
    }

    #[test]
    fn a_proof_is_prepared_with_the_lock_code_cell() {
        let page = paired(false);

        let prepared = block_on(page.wallet.prepare_transaction(page.proof.clone())).unwrap();

        assert_eq!(
            prepared["cell_deps"],
            json!([{
                "out_point": {
                    "tx_hash": qpv2_core::constants::CKB_TESTNET_CELL_DEP_TX_HASH,
                    "index": "0x0",
                },
                "dep_type": "code",
            }])
        );
        assert!(nobody_was_asked(&page), "preparing needs no approval");
    }

    #[test]
    fn a_signed_proof_carries_the_signature_the_user_approved() {
        let page = paired(false);
        let Paired {
            wallet,
            events,
            proof,
        } = page;
        let user = std::thread::spawn(move || match events.recv().unwrap() {
            Event::Proof(request) => {
                assert_eq!(request.address, "ckt1vector");
                assert_eq!(request.proof.message().domain, "dao.example");
                request.answer.send(Ok(vec![1, 2, 3])).unwrap();
            }
            _ => panic!("expected a proof request"),
        });

        let signed = block_on(wallet.sign_transaction(proof)).unwrap();
        user.join().unwrap();

        let witness = hex::decode(&signed["witnesses"][0].as_str().unwrap()[2..]).unwrap();
        let witness = WitnessArgs::from_slice(&witness).unwrap();
        assert_eq!(witness.lock().to_opt().unwrap().raw_data(), vec![1, 2, 3]);
        assert_eq!(signed["cell_deps"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_proof_the_user_rejects_is_reported_as_rejected() {
        let page = paired(false);
        let Paired {
            wallet,
            events,
            proof,
        } = page;
        let user = std::thread::spawn(move || {
            if let Event::Proof(request) = events.recv().unwrap() {
                request.answer.send(Err(RpcError::user_rejected())).unwrap();
            }
        });

        let outcome = block_on(wallet.sign_transaction(proof));
        user.join().unwrap();

        assert_eq!(outcome.unwrap_err().code, code::USER_REJECTED);
    }

    /// What a page would send to move funds: the same output, spending a
    /// cell that could exist.
    #[test]
    fn a_transaction_that_is_not_a_proof_is_refused_without_asking_the_user() {
        let page = paired(false);
        let mut spend = page.proof.clone();
        spend["inputs"][0]["previous_output"] = json!({
            "tx_hash": format!("0x{}", "09".repeat(32)),
            "index": "0x0",
        });

        let prepared = block_on(page.wallet.prepare_transaction(spend.clone()));
        let signed = block_on(page.wallet.sign_transaction(spend));

        assert_eq!(prepared.unwrap_err().code, code::INVALID_PARAMS);
        assert_eq!(signed.unwrap_err().code, code::INVALID_PARAMS);
        assert!(nobody_was_asked(&page));
    }

    #[test]
    fn a_proof_for_an_address_not_offered_is_refused() {
        let mut page = paired(false);
        page.wallet.addresses[0].lock = Script::default();

        let outcome = block_on(page.wallet.sign_transaction(page.proof.clone()));

        assert_eq!(outcome.unwrap_err().code, code::INVALID_PARAMS);
        assert!(nobody_was_asked(&page));
    }

    /// The vector's message names testnet. A wallet on mainnet refuses it,
    /// even for a lock it offers.
    #[test]
    fn a_proof_naming_another_chain_is_refused() {
        let page = paired(true);

        let error = block_on(page.wallet.sign_transaction(page.proof.clone())).unwrap_err();

        assert_eq!(error.code, code::INVALID_PARAMS);
        assert!(error.message.contains("another chain"), "{}", error.message);
        assert!(nobody_was_asked(&page));
    }

    #[test]
    fn a_page_on_another_network_is_refused_without_asking_the_user() {
        let page = paired(false);

        let error = block_on(page.wallet.connect("ckb-mainnet".to_string())).unwrap_err();

        assert_eq!(error.code, code::NETWORK_MISMATCH);
        assert!(nobody_was_asked(&page));
    }

    /// The signature takes seconds, and the UI looks for it on every frame.
    #[test]
    fn a_batch_still_being_signed_is_kept_then_answered() {
        let page = paired(false);
        let (proof, address) = block_on(page.wallet.read_proof(page.proof.clone())).unwrap();
        let (answer, mut answered) = oneshot::channel();
        let (done, result) = mpsc::channel();
        let mut signing = Some(Signing {
            requests: vec![ProofRequest {
                proof,
                address: address.address,
                lock_args: address.lock_args,
                answer,
            }],
            result,
            uses_fido2: false,
        });

        assert_eq!(Signing::finish(&mut signing), None);
        assert_eq!(
            answered.try_recv(),
            Ok(None),
            "the page is not answered before the signature exists"
        );

        done.send(Ok(vec![vec![1, 2, 3]])).unwrap();
        assert_eq!(Signing::finish(&mut signing), Some(Ok(1)));
        assert_eq!(answered.try_recv(), Ok(Some(Ok(vec![1, 2, 3]))));
        assert!(signing.is_none());
    }

    /// The status line speaks of the proofs counted here, and a pairing
    /// that has ended has nobody left to take one.
    #[test]
    fn a_proof_signed_after_the_pairing_ended_is_not_counted() {
        let page = paired(false);
        let (proof, address) = block_on(page.wallet.read_proof(page.proof.clone())).unwrap();
        let (answer, answered) = oneshot::channel();
        let (done, result) = mpsc::channel();
        let mut signing = Some(Signing {
            requests: vec![ProofRequest {
                proof,
                address: address.address,
                lock_args: address.lock_args,
                answer,
            }],
            result,
            uses_fido2: false,
        });
        drop(answered);

        done.send(Ok(vec![vec![1, 2, 3]])).unwrap();

        assert_eq!(Signing::finish(&mut signing), Some(Ok(0)));
    }

    #[test]
    fn connecting_waits_for_the_users_answer() {
        for (approve, expected) in [(true, Ok(())), (false, Err(code::USER_REJECTED))] {
            let Paired { wallet, events, .. } = paired(false);
            let user = std::thread::spawn(move || {
                if let Event::Connect(answer) = events.recv().unwrap() {
                    answer.send(approve).unwrap();
                }
            });

            let outcome = block_on(wallet.connect("ckb-testnet".to_string()));
            user.join().unwrap();

            assert_eq!(outcome.map_err(|e| e.code), expected);
        }
    }
}

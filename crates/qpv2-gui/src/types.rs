//! Shared types, constants, and utility functions for the GUI.

use eframe::egui;
use serde::{Deserialize, Serialize};

/// Result of a single account balance fetch from a background thread.
/// Tuple fields: (lock_args, total_balance, spendable_capacity).
///
/// Total and spendable are independent RPC calls, so each carries its own
/// `Result`: a transient failure on one must not discard the other's value,
/// nor overwrite the last good cached value with a fake zero.
pub(crate) type BalanceResult = (String, Result<u64, String>, Result<u64, String>);

/// One point in a chart time series: `(unix_secs, value_shannons)`.
pub(crate) type SeriesPoint = (u64, u64);

/// A chart time series: chronological `(timestamp, value)` points, as
/// consumed by the dashboard balance chart and the QR-adoption (TVL) chart.
pub(crate) type Series = Vec<SeriesPoint>;

/// Result of the QR-adoption background fetch streamed back to the UI.
pub(crate) type QrAdoptionUpdate = Result<Series, String>;

/// Memoized dashboard balance chart: `((tx_count, live_total, 10s_bucket),
/// line_points)`. Rebuilding from the whole tape every frame is
/// wasted work, so the result is cached under the key tuple.
pub(crate) type BalanceChartCache = ((usize, u64, u64), Series);

/// Identifies which transaction flow owns a shared background operation,
/// down to the specific DAO operation so mid-flight UI can say what is
/// being signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransactionKind {
    Transfer,
    DaoDeposit,
    DaoPrepare,
    DaoWithdraw,
    /// A multisig transaction file sent from the Multisig tab. It may come
    /// from any signer, so it belongs to no form on the Transfer or DAO
    /// screens, and sending it clears neither.
    Multisig,
}

impl TransactionKind {
    /// True for any Nervos DAO operation.
    pub(crate) fn is_dao(self) -> bool {
        matches!(
            self,
            TransactionKind::DaoDeposit
                | TransactionKind::DaoPrepare
                | TransactionKind::DaoWithdraw
        )
    }

    /// Human-readable operation name for signing requests and logs.
    pub(crate) fn label(self) -> &'static str {
        match self {
            TransactionKind::Transfer => "TRANSFER",
            TransactionKind::DaoDeposit => "DAO DEPOSIT",
            TransactionKind::DaoPrepare => "DAO WITHDRAWAL REQUEST",
            TransactionKind::DaoWithdraw => "DAO WITHDRAW",
            TransactionKind::Multisig => "MULTISIG TRANSACTION",
        }
    }
}

/// Result type for transaction building (unsigned tx, input cells, the
/// headers a DAO withdrawal needs or none, lock_args, and the fee rate it was
/// built with, which the transaction is checked against before signing).
pub(crate) type TxBuildResult = Result<
    (
        TransactionKind,
        ckb_types::core::TransactionView,
        Vec<ckb_mock_tx_types::MockInput>,
        Vec<ckb_types::core::HeaderView>,
        String,
        u64,
    ),
    String,
>;

/// Result of sending a signed transaction, from a background thread.
pub(crate) enum SubmissionResult {
    /// The node has the transaction; holds its hash without the `0x`.
    Sent(String),
    /// Nothing was sent, or the node refused the transaction.
    Failed(String),
    /// No usable answer: the node may or may not have the transaction.
    /// The transaction comes back so it can be looked up and sent again.
    Uncertain {
        tx: Box<ckb_types::core::TransactionView>,
        /// The hash without the `0x`.
        hash: String,
        reason: String,
    },
}

impl SubmissionResult {
    /// Turns what a send says about `tx` into the result the poller reads.
    pub(crate) fn new(
        outcome: ckb_node::tx_builder::SendOutcome,
        tx: ckb_types::core::TransactionView,
    ) -> Self {
        use ckb_node::tx_builder::SendOutcome;
        use ckb_types::prelude::Unpack;

        let hash: ckb_types::H256 = tx.hash().unpack();
        match outcome {
            SendOutcome::Accepted => Self::Sent(format!("{:x}", hash)),
            SendOutcome::Rejected(e) => Self::Failed(format!("Failed to send transaction: {}", e)),
            SendOutcome::Uncertain(reason) => Self::Uncertain {
                tx: Box::new(tx),
                hash: format!("{:x}", hash),
                reason,
            },
        }
    }
}

/// Result type for sending a signed transaction.
pub(crate) type TransactionSendResult = (TransactionKind, SubmissionResult);

/// Result type for DAO cell queries across all accounts.
pub(crate) type DaoQueryResult = Result<DaoQueryEvent, String>;

/// Streaming DAO query event from background thread.
pub(crate) enum DaoQueryEvent {
    Deposited(String, ckb_node::queries::DepositedCell),
    Prepared(String, ckb_node::queries::PreparedCell),
    Done,
}

/// Classification of a transaction from the wallet's perspective.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(crate) enum TxKind {
    Incoming,
    Outgoing,
    /// Capacity moved strictly between this wallet's accounts.
    SelfTransfer,
    DaoDeposit,
    DaoPrepare,
    DaoWithdraw,
}

/// Blocks that must bury a transaction before its record is final.
/// CKB reorgs deeper than this are considered impossible. Records at
/// or past this depth are persisted and never re-checked; younger
/// records live in memory only and are re-verified against the chain
/// on every history sync, so a reorg can still move or remove them.
pub(crate) const CONFIRMATION_DEPTH: u64 = 24;

/// Parameter set the create / import form starts on: at launch, and each
/// time the New Wallet dialog opens.
pub(crate) const DEFAULT_SPX_VARIANT: qpv2_core::types::SpxVariant =
    qpv2_core::types::SpxVariant::Sha2128F;

/// A resolved transaction record for display on the dashboard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TxRecord {
    pub tx_hash: String,
    pub tx_kind: TxKind,
    /// Net amount in shannons (always positive).
    pub amount: u64,
    pub block_number: u64,
    /// Unix timestamp in seconds, resolved from block header.
    pub timestamp: u64,
    pub is_pending: bool,
    /// Lock args of the wallet account that owns this transaction.
    pub owner_lock_args: String,
    /// The other wallet account involved, when there is one: the
    /// receiver of a `SelfTransfer`, the in-wallet leg of a mixed
    /// payment, or the sending sibling account of an `Incoming`.
    pub internal_counterparty_lock_args: Option<String>,
    /// For Outgoing to external addresses: the first external recipient's full
    /// bech32m address. Used to build the Address Book in the Transfer tab.
    pub external_recipient_address: Option<String>,
}

impl TxRecord {
    /// Blocks on top of and including this record's block at `tip`;
    /// 0 while pending or when the tip is unknown or behind.
    pub fn confirmations(&self, tip: u64) -> u64 {
        if self.is_pending || self.block_number == 0 || tip < self.block_number {
            return 0;
        }
        tip - self.block_number + 1
    }

    /// Buried at least [`CONFIRMATION_DEPTH`] blocks deep — no reorg
    /// can move it, so the record is final.
    pub fn is_confirmed(&self, tip: u64) -> bool {
        self.confirmations(tip) >= CONFIRMATION_DEPTH
    }
}

/// Streaming event from the transaction history background thread.
pub(crate) enum TxHistoryEvent {
    Record(TxRecord),
    /// Emitted when the sync thread has no more records to stream.
    Done,
    /// Emitted when the sync gives up because a lookup stayed
    /// unavailable past its retry budget. The records streamed so far
    /// must be discarded: the watermark derived from a partial batch
    /// would skip the transactions that were never emitted.
    Aborted,
}

/// Where the light client's warm-up of the lock script's code cell stands.
/// The poller moves it along on each status tick while the light client is
/// online, and a backend switch puts it back to `Idle`.
pub(crate) enum QrLockDepWarmup {
    /// No attempt is running: the next tick starts one.
    Idle,
    /// An attempt is running on a worker; its result arrives here.
    Running(std::sync::mpsc::Receiver<Result<bool, String>>),
    /// The last attempt failed or is still pending: the next one starts at
    /// this time, not on the next frame, so a failing public RPC isn't
    /// asked again many times a second.
    RetryAt(std::time::Instant),
    /// The light client has the cell in its store: nothing more to do.
    Done,
}

/// Pre-fetched wallet metadata so rendering never hits the filesystem.
pub(crate) struct CurrentWallet {
    pub id: u32,
    pub name: String,
    pub spx_variant: qpv2_core::types::SpxVariant,
    pub auth_method: qpv2_core::types::AuthMethod,
    pub single_sig_convention: qpv2_core::types::SingleSigConvention,
    /// Whether the wallet's keys are derived with a passphrase: restoring
    /// it takes the passphrase as well as the seed phrase.
    pub is_passphrase: bool,
    pub account_count: usize,
    pub path: String,
}

/// A wallet whose data can't be read. It is listed on the Wallets screen,
/// and on the welcome screen when no wallet can be opened, rather than left
/// out, so it doesn't look deleted: its seed may still be recoverable from
/// its folder.
pub(crate) struct UnreadableWallet {
    pub id: u32,
    pub path: String,
}

/// Navigation modules listed in the left rail. Order here is the rail
/// order and the 1–7 keyboard shortcut order.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Tab {
    Dashboard,
    Transfer,
    DaoOperations,
    Accounts,
    Multisig,
    Wallets,
    Settings,
}

impl Tab {
    /// All modules in rail / shortcut order.
    pub(crate) const ALL: [Tab; 7] = [
        Tab::Dashboard,
        Tab::Transfer,
        Tab::DaoOperations,
        Tab::Accounts,
        Tab::Multisig,
        Tab::Wallets,
        Tab::Settings,
    ];

    /// Full module name shown under its icon in the rail.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard",
            Tab::Transfer => "Transfer",
            Tab::DaoOperations => "Nervos DAO",
            Tab::Accounts => "Accounts",
            Tab::Multisig => "Multisig",
            Tab::Wallets => "Wallets",
            Tab::Settings => "Settings",
        }
    }
}

/// Snapshot of the currently-active backend's live status, cached on `App`
/// and refreshed periodically by `fetch_node_status`. Fields are `Option`
/// so the UI can show "—" for metrics that haven't landed yet or aren't
/// applicable to the active backend (e.g. peer count for PublicRpc).
#[derive(Debug, Clone, Default)]
pub(crate) struct NodeStatus {
    /// Full tip header from `get_tip_header`. Contains DAO AR data
    /// needed for estimating deposited-cell interest at render time.
    pub tip_header: Option<ckb_types::core::HeaderView>,
    /// Header from ~7 days ago, used with `tip_header` to compute APC.
    pub apc_baseline_header: Option<ckb_types::core::HeaderView>,
    /// Full peer list from `get_peers`.
    pub peers: Vec<ckb_jsonrpc_types::RemoteNode>,
    /// RPC port parsed from `config.rpc_url`.
    pub rpc_port: Option<u16>,
    /// Min synced block across all registered scripts (light client only).
    /// `None` for PublicRpc/FullNode and when no scripts are registered.
    pub synced_block: Option<u64>,
    /// Full node IBD state — phase (header sync / block download /
    /// verifying / synced) and the network's best-known tip, also from a
    /// remote node that answers the query. `None` for the light client.
    pub sync_state: Option<ckb_jsonrpc_types::SyncState>,
    /// Chain-level metadata (chain name, difficulty, IBD flag, median time).
    /// `None` for light client (RPC not available).
    /// Wrapped in `Arc` because `ChainInfo` does not implement `Clone`.
    pub blockchain_info: Option<std::sync::Arc<ckb_jsonrpc_types::ChainInfo>>,
    /// Transaction pool snapshot. `None` for light client.
    pub tx_pool_info: Option<ckb_jsonrpc_types::TxPoolInfo>,
    /// Local node identity (version, node ID, connections, protocols).
    /// `None` for public RPC (no local process).
    pub local_node_info: Option<ckb_jsonrpc_types::LocalNode>,
    /// True when the most recent poll reached the node and the node is on
    /// the configured network.
    pub online: bool,
    /// The chain the node reports when it is not the configured network,
    /// e.g. a process that took the port qp's node wanted, or a remote
    /// RPC on another chain. `online` stays false while this is set.
    pub mismatched_network: Option<String>,
    /// Caching network verification. True once the genesis check passed on
    /// this connection; the next poll skips the check while it holds.
    pub network_verified: bool,
    /// Per-script sync status from the LC's `get_scripts`. Each entry is
    /// `(lock_args_hex, block_number)`. Empty for non-LC backends.
    pub tracked_scripts: Vec<(String, u64)>,
}

impl NodeStatus {
    /// Tip block number derived from the cached header.
    pub fn tip_block(&self) -> Option<u64> {
        self.tip_header.as_ref().map(|h| h.number())
    }
}

/// Result type for the node-status background poll.
pub(crate) type NodeStatusUpdate = Result<NodeStatus, String>;

/// Result of a background Trezor connect + account import: the device model,
/// the parameter set the accounts were derived under, and the accounts
/// themselves. The variant travels with the result so the Welcome screen can
/// change selection while the device is still being confirmed.
pub(crate) type TrezorConnectUpdate = Result<
    (
        String,
        qpv2_core::types::SpxVariant,
        Vec<qpv2_core::types::SphincsPlusAccount>,
    ),
    String,
>;

/// What the security-key steps of a background FIDO2 wallet create or
/// import produced, for the UI thread to write the wallet with.
pub(crate) struct Fido2WalletSetup {
    /// Settled at the click, not at the end: the key stores it at
    /// registration, so the wallet must keep this exact name.
    pub(crate) wallet_name: String,
    pub(crate) variant: qpv2_core::types::SpxVariant,
    /// Hex-encoded, as stored in `meta.json`.
    pub(crate) credential_id: String,
    /// The vault encryption key derived from the key's hmac-secret output.
    pub(crate) key: qpv2_core::SecureVec,
}

/// Which button a background FIDO2 setup came from, so the poller hands the
/// result to the matching finish step. Import also carries the seed phrase
/// and the address convention it was entered for.
pub(crate) enum Fido2WalletFlow {
    Create(Fido2WalletSetup),
    Import(
        Fido2WalletSetup,
        qpv2_core::SecureString,
        qpv2_core::types::SingleSigConvention,
    ),
}

pub(crate) type Fido2WalletUpdate = Result<Fido2WalletFlow, String>;

/// Result of a background Trezor account import: the next account, read from
/// the device, for the UI thread to store.
pub(crate) type TrezorAccountCreate = Result<qpv2_core::types::SphincsPlusAccount, String>;

/// Result of the security-key step of a background new account: the vault key
/// derived from the key's hmac-secret output, for the UI thread to derive and
/// store the account with.
pub(crate) type Fido2AccountCreate = Result<qpv2_core::types::AuthKey, String>;

/// A transaction signed with the wallet key, for `forward_signed_tx`.
pub(crate) enum SignedTx {
    /// A single-sig transaction, ready to broadcast once the user says so.
    SingleSig {
        tx: ckb_types::core::TransactionView,
        /// What it does, decoded from the transaction itself, for the user
        /// to read before it goes anywhere.
        summary: Vec<qpv2_core::types::SummaryLine>,
    },
    /// A multisig transaction carrying this wallet's signatures, as the file
    /// the other signers sign next.
    Multisig(Box<qpv2_core::types::PartiallySignedTx>),
}

/// What the review dialog holds for the user to decide on. Both boxed, so a
/// `TransactionStatus` stays small whichever it holds.
#[derive(Debug, Clone)]
pub(crate) enum ReviewTx {
    /// Fully signed: broadcast it, or download it to send later.
    Ready(Box<ckb_types::core::TransactionView>),
    /// A multisig transaction other signers still have to sign: saved as the
    /// file they pass around.
    NeedsSignatures(Box<qpv2_core::types::PartiallySignedTx>),
}

/// An extention of PartiallySignedTx with more states
pub(crate) struct OpenMultisigTx {
    pub(crate) tx: qpv2_core::types::PartiallySignedTx,
    /// Storeing the path when user opens, just so later gui can overwrite
    /// the same file in updating the signature.
    pub(crate) path: std::path::PathBuf,
    /// When the data in memory differs from the file on disk.
    pub(crate) unsaved: bool,
    /// Caching of pub fn can_sign(&self, wallet_id: u32) -> Result<bool, String>
    pub(crate) can_sign: Result<bool, String>,
}

/// Result of signing a transaction in the background, on a security key or a
/// Trezor: the transaction's kind, and the signed transaction or why it isn't.
pub(crate) type SignResult = (TransactionKind, Result<SignedTx, String>);

/// Application state machine.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Screen {
    /// No wallet exists yet — user chooses variant and creates one.
    Welcome,
    /// Wallet open but hidden behind the cover; a hold shows it.
    Locked,
    /// Wallet unlocked — show wallet info.
    Unlocked,
}

/// Status messages shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Status {
    None,
    Info(String),
    /// A transaction was sent; holds its hash without the `0x`.
    Sent(String),
    Error(String),
}

/// Tracks the state of an in-progress transfer transaction.
#[derive(Debug, Clone)]
pub(crate) enum TransactionStatus {
    /// Nothing in progress.
    Idle,
    /// Building the unsigned transaction.
    Building,
    /// Waiting for Touch ID to sign.
    AwaitingSignature,
    /// Signed by this wallet and not sent. Every transaction stops here, in
    /// the review dialog, so the user reads what it does and then broadcasts
    /// it, downloads it or drops it, or, for a multisig one still missing
    /// signatures, saves it for the other signers: a slip of the hand can't
    /// send coins on its own.
    Signed {
        kind: TransactionKind,
        tx: ReviewTx,
        /// What it does, decoded from the transaction itself.
        summary: Vec<qpv2_core::types::SummaryLine>,
        /// When it was signed. BROADCAST waits a moment after this, so the
        /// second click of a double-click can't send it.
        since: std::time::Instant,
    },
    /// Sending the signed transaction.
    Sending,
    /// The send got no usable answer, so the node may or may not have the
    /// transaction. It is looked up by hash, and sent again when the node
    /// doesn't have it, until the outcome is known. Meanwhile no other
    /// transaction can start, so a lost answer can't lead to paying twice.
    Uncertain {
        kind: TransactionKind,
        tx: Box<ckb_types::core::TransactionView>,
        /// The hash without the `0x`, shown so the user can look it up.
        hash: String,
        /// When the next lookup may start.
        retry_at: std::time::Instant,
    },
    /// Transaction sent successfully.
    Success(String),
    /// An error occurred.
    Error(String),
}

/// Which wallet modal is currently open, if any.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum WalletModal {
    None,
    Create,
    Import,
}

/// How a new wallet will be unlocked: the pick on the first step of the
/// create / import form, which the second step then carries out.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum AuthChoice {
    Keychain,
    Fido2,
    Password,
    Trezor,
}

/// What the create / import form has collected so far. Kept together so
/// that starting the form over is one assignment that can't miss a field.
#[derive(Debug, Clone)]
pub(crate) struct NewWalletForm {
    /// How the wallet will unlock. Unset while the form shows its first
    /// step, the choice; set while it shows the second, the details.
    pub(crate) auth: Option<AuthChoice>,
    /// The name typed; one is made up when it is left empty.
    pub(crate) name: String,
    /// The SPHINCS+ parameter set the wallet's keys and signatures will use.
    pub(crate) variant: qpv2_core::types::SpxVariant,
    /// Whether the mnemonic being imported comes from the Quantum Purse
    /// v1 web wallet, which used a different single-sig address convention.
    pub(crate) import_from_v1: bool,
}

impl Default for NewWalletForm {
    fn default() -> Self {
        Self {
            auth: None,
            name: String::new(),
            variant: DEFAULT_SPX_VARIANT,
            import_from_v1: false,
        }
    }
}

/// Sub-view within the DAO tab.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum DaoView {
    /// Show overview with stats, action cards, and positions table.
    Overview,
    /// Deposit form.
    Deposit,
}

/// Which section the DAO tab shows below its position summary.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum DaoSection {
    /// The action row and the positions table.
    Positions,
    /// DAO v2 address binding.
    Governance,
}

/// CKB uses 8 decimal places: 1 CKB = 100,000,000 shannons.
pub(crate) const CKB_DECIMAL_PLACES: u64 = 100_000_000;

/// "Flight Deck" color scheme: the wallet styled as a precision
/// instrument. Cool near-black canvas, neutral hairline separators,
/// one dominant cryo-cyan signal color, and green/red reserved for
/// strictly semantic meaning (online/positive vs offline/negative).
/// Cyan was chosen over amber, which reads as a caution color. These are the
/// factory colors; users can change them on the Settings page (`palette`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct AppColors {
    /// Main canvas — cool near-black.
    pub(crate) bg: egui::Color32,
    /// Panel fill, one step above the canvas.
    pub(crate) surface: egui::Color32,
    /// Elevated fill for hover states and input fields.
    pub(crate) surface2: egui::Color32,
    /// 1px hairline separator. Solid (not alpha) so anti-aliasing
    /// doesn't brighten it against the dark bg.
    pub(crate) border: egui::Color32,
    /// Stronger hairline for hovered/active outlines.
    pub(crate) border2: egui::Color32,
    /// Cryo cyan — the single signal color for everything
    /// interactive or important.
    pub(crate) accent: egui::Color32,
    /// Semantic green: online, confirmed, incoming.
    pub(crate) accent2: egui::Color32,
    /// Dimmed cyan for secondary emphasis (inactive accents).
    pub(crate) accent3: egui::Color32,
    /// Low-alpha cyan fill for active rows and selected items.
    pub(crate) accent_tint: egui::Color32,
    /// Low-alpha warn fill used for pill/badge backgrounds.
    pub(crate) warn_tint: egui::Color32,
    /// Semantic red: offline, errors, outgoing warnings.
    pub(crate) danger: egui::Color32,
    /// Caution yellow.
    pub(crate) warn: egui::Color32,
    /// Primary text — cool off-white, phosphor-adjacent.
    pub(crate) text: egui::Color32,
    /// Secondary text — cool gray.
    pub(crate) text_muted: egui::Color32,
    /// Purple for figures from outside the wallet: the network's QR lock
    /// adoption on the dashboard. No other color means "not yours", so it
    /// can't be read as the wallet's own chart.
    pub(crate) signal: egui::Color32,
    /// The colors of the ways to unlock a wallet, which tell the options on
    /// the New Wallet form apart at a glance. Like the panel shades they
    /// follow the background (`palette`) and are not set by users. Blue: the
    /// platform keychain.
    pub(crate) auth_keychain: egui::Color32,
    /// Violet: a security key.
    pub(crate) auth_fido2: egui::Color32,
    /// Amber: a password.
    pub(crate) auth_password: egui::Color32,
    /// Teal: a Trezor.
    pub(crate) auth_trezor: egui::Color32,
}

impl Default for AppColors {
    fn default() -> Self {
        Self {
            bg: egui::Color32::from_rgb(10, 12, 13),        // #0a0c0d
            surface: egui::Color32::from_rgb(15, 18, 20),   // #0f1214
            surface2: egui::Color32::from_rgb(22, 27, 30),  // #161b1e
            border: egui::Color32::from_rgb(35, 42, 45),    // #232a2d
            border2: egui::Color32::from_rgb(60, 71, 76),   // #3c474c
            accent: egui::Color32::from_rgb(34, 211, 238),  // #22d3ee
            accent2: egui::Color32::from_rgb(61, 214, 124), // #3dd67c
            accent3: egui::Color32::from_rgb(14, 116, 144), // #0e7490
            accent_tint: egui::Color32::from_rgba_unmultiplied(34, 211, 238, 22),
            warn_tint: egui::Color32::from_rgba_unmultiplied(255, 209, 102, 26),
            danger: egui::Color32::from_rgb(255, 84, 62), // #ff543e
            warn: egui::Color32::from_rgb(255, 209, 102), // #ffd166
            text: egui::Color32::from_rgb(221, 232, 234), // #dde8ea
            text_muted: egui::Color32::from_rgb(109, 125, 130), // #6d7d82
            signal: egui::Color32::from_rgb(192, 132, 252), // #c084fc
            auth_keychain: egui::Color32::from_rgb(96, 165, 250), // #60a5fa
            auth_fido2: egui::Color32::from_rgb(167, 139, 250), // #a78bfa
            auth_password: egui::Color32::from_rgb(242, 183, 89), // #f2b759
            auth_trezor: egui::Color32::from_rgb(45, 212, 191), // #2dd4bf
        }
    }
}

impl AppColors {
    /// The light theme the Settings page offers next to the factory one: a
    /// pale gray canvas, near-black text and a navy accent. The two
    /// see-through fills keep the factory's opacity.
    pub(crate) fn light() -> Self {
        Self {
            bg: egui::Color32::from_rgb(227, 227, 227),      // #e3e3e3
            surface: egui::Color32::from_rgb(236, 236, 236), // #ececec
            surface2: egui::Color32::from_rgb(249, 249, 249), // #f9f9f9
            border: egui::Color32::from_rgb(255, 255, 255),  // #ffffff
            border2: egui::Color32::from_rgb(255, 255, 255), // #ffffff
            accent: egui::Color32::from_rgb(0, 38, 86),      // #002656
            accent2: egui::Color32::from_rgb(61, 146, 214),  // #3d92d6
            accent3: egui::Color32::from_rgb(0, 0, 0),       // #000000
            accent_tint: egui::Color32::from_rgba_unmultiplied(0, 38, 86, 22),
            warn_tint: egui::Color32::from_rgba_unmultiplied(220, 165, 0, 26),
            danger: egui::Color32::from_rgb(255, 84, 62), // #ff543e
            warn: egui::Color32::from_rgb(220, 165, 0),   // #dca500
            text: egui::Color32::from_rgb(27, 27, 27),    // #1b1b1b
            text_muted: egui::Color32::from_rgb(109, 125, 130), // #6d7d82
            signal: egui::Color32::from_rgb(158, 90, 218), // #9e5ada
            auth_keychain: egui::Color32::from_rgb(29, 100, 216), // #1d64d8
            auth_fido2: egui::Color32::from_rgb(109, 63, 209), // #6d3fd1
            auth_password: egui::Color32::from_rgb(180, 83, 9), // #b45309
            auth_trezor: egui::Color32::from_rgb(15, 118, 110), // #0f766e
        }
    }

    /// The color of `choice`, a way to unlock a wallet.
    pub(crate) fn auth(&self, choice: AuthChoice) -> egui::Color32 {
        match choice {
            AuthChoice::Keychain => self.auth_keychain,
            AuthChoice::Fido2 => self.auth_fido2,
            AuthChoice::Password => self.auth_password,
            AuthChoice::Trezor => self.auth_trezor,
        }
    }

    /// [`Self::auth`] at about 12% opacity: the disc behind the option's
    /// icon, faint enough that the icon, in the full color, stands out on it.
    pub(crate) fn auth_tint(&self, choice: AuthChoice) -> egui::Color32 {
        let c = self.auth(choice);
        egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 31)
    }
}

/// Font for big display numerals and screen titles (Martian Mono
/// Condensed Bold).
pub(crate) fn display_font(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("display".into()))
}

/// Font for tiny uppercase labels, badges, and module codes (Martian
/// Mono Condensed Regular).
pub(crate) fn label_font(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("label".into()))
}

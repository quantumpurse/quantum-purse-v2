//! GUI for SPHINCS+ key vault with Passkey PRF / Touch ID support.

// Release builds on Windows run without a console; debug builds keep it for `cargo run` output.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod fetcher;
mod governance;
mod multisig_tx;
mod palette;
mod poller;
mod qr_adoption;
mod transactor;
mod tx_history;
mod types;
mod ui;
mod utils;
mod wallet;

use ckb_node::{LocalNodeProcess, NodeConfig, QpClient};
use eframe::egui;
use std::collections::HashMap;
use std::sync::mpsc;
use std::time::Duration;

use wallet::{load_last_wallet_id, save_last_wallet_id};

/// Interval between periodic data refreshes (balances, tx history, DAO cells).
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// How long a non-None status banner stays visible before auto-clearing.
const STATUS_DURATION: Duration = Duration::from_secs(30);

/// Cadence for rebuilding the QR-lock adoption series — it pages every
/// live QR cell, so refresh sparingly; the data is weekly-grained.
pub(crate) const QR_ADOPTION_INTERVAL: Duration = Duration::from_secs(1800);
/// Retry delay after a failed adoption fetch (transient RPC errors
/// shouldn't strand the UI in "Querying..." for the full interval).
pub(crate) const QR_ADOPTION_RETRY: Duration = Duration::from_secs(300);

/// Wait between two attempts of the light client's lock-script cell-dep
/// warmup. The poller runs every frame, so without it a failing attempt
/// would be repeated at the frame rate.
pub(crate) const QR_LOCK_DEP_WARMUP_RETRY: Duration = Duration::from_secs(5);

use types::{
    AppColors, BalanceChartCache, BalanceResult, DaoQueryResult, DaoSection, DaoView,
    Fido2AccountCreate, Fido2WalletUpdate, NodeStatus, NodeStatusUpdate, QrAdoptionUpdate,
    QrLockDepWarmup, Screen, Series, SignResult, Status, Tab, TransactionKind,
    TransactionSendResult, TransactionStatus, TrezorAccountCreate, TrezorConnectUpdate,
    TxBuildResult, TxHistoryEvent, TxRecord,
};

pub(crate) struct App {
    pub(crate) screen: Screen,
    pub(crate) status: Status,
    pub(crate) colors: AppColors,
    // The colors follow the system's light or dark mode, live.
    pub(crate) follow_system: bool,
    // The colors last saved to `colors.json`, so a change is saved once it
    // settles rather than on every frame of a drag.
    pub(crate) saved_colors: AppColors,

    // Active wallet identity.
    pub(crate) wallet_id: u32,
    pub(crate) wallet_name: String,

    // Cached wallet registry — populated on startup, refreshed on
    // create/delete/switch so rendering never hits the filesystem.
    pub(crate) openable_wallets: Vec<types::CurrentWallet>,
    /// Wallets whose data can't be read, refreshed with `openable_wallets`.
    pub(crate) unopenable_wallets: Vec<types::UnreadableWallet>,

    // Wallet selector popup state.
    pub(crate) wallet_selector_open: bool,
    pub(crate) wallet_selector_rect: Option<egui::Rect>,
    // The create / import form's inputs, shared by the Welcome screen and
    // the New Wallet dialog.
    pub(crate) new_wallet: types::NewWalletForm,

    // Wallet create/import modal state.
    pub(crate) wallet_modal: types::WalletModal,

    // Welcome screen state: whether its wallet form is in import mode.
    pub(crate) is_import_mode: bool,

    // Unlocked screen state.
    pub(crate) active_tab: Tab,
    pub(crate) accounts: Vec<qpv2_core::types::SphincsPlusAccount>,
    pub(crate) rename_wallet_id: Option<u32>,
    pub(crate) rename_wallet_buf: String,
    // The wallet whose DELETE hold completed. It is deleted only once the
    // user confirms, in the dialog this keeps open, that they have its backup.
    pub(crate) pending_wallet_delete: Option<u32>,

    // Balance cache: lock_args -> balance in shannons (None = not yet fetched).
    pub(crate) balances: HashMap<String, Option<u64>>,
    // Spendable balance cache: lock_args -> spendable shannons (None = not yet fetched).
    pub(crate) spendable_balances: HashMap<String, Option<u64>>,

    /// Single-owner slot for the local CKB node child process.
    /// Not `Clone` and not shared — its `Drop` is what stops the child
    /// (SIGTERM → grace → SIGKILL), so background-thread aliases are
    /// disallowed by construction.
    pub(crate) local_node: LocalNodeProcess,
    /// Cloneable handle to the active backend — rpc client plus the
    /// `NodeConfig` snapshot it was built from. Background threads
    /// take a clone of this single field instead of capturing the rpc
    /// and a fistful of config scalars separately.
    pub(crate) qp_client: QpClient,

    // Receives balance results from background thread.
    pub(crate) balance_receiver: Option<mpsc::Receiver<BalanceResult>>,

    // Transaction state shared by both transfer and DAO flows.
    pub(crate) tx_status: TransactionStatus,
    /// Which flow owns the in-flight `tx_status`. Most status variants
    /// don't record their kind, so screens use this to avoid claiming
    /// the other flow's transaction as their own. Only meaningful while
    /// `tx_status` is non-Idle.
    pub(crate) active_tx_kind: Option<TransactionKind>,
    pub(crate) transaction_submission_rx: Option<mpsc::Receiver<TransactionSendResult>>,
    pub(crate) transaction_build_rx: Option<mpsc::Receiver<TxBuildResult>>,

    // Transfer form state.
    pub(crate) transfer_recipient: String,
    pub(crate) transfer_amount: String,
    pub(crate) transfer_fee_rate: String,
    pub(crate) transfer_from_account: usize,
    pub(crate) transfer_all: bool,

    // DAO state.
    // Each cell is stored with the lock_args of the account that owns it.
    pub(crate) dao_view: DaoView,
    pub(crate) dao_section: DaoSection,
    pub(crate) dao_deposited_cells: Vec<(String, ckb_node::queries::DepositedCell)>,
    pub(crate) dao_prepared_cells: Vec<(String, ckb_node::queries::PreparedCell)>,
    // Staging vectors: accumulated during polling, swapped into display on Done.
    pub(crate) dao_deposited_staging: Vec<(String, ckb_node::queries::DepositedCell)>,
    pub(crate) dao_prepared_staging: Vec<(String, ckb_node::queries::PreparedCell)>,
    pub(crate) dao_cells_query_rx: Option<mpsc::Receiver<DaoQueryResult>>,
    // Immutable deposit block headers for DAO interest estimation.
    // Keyed by block number; fetched once per deposit, never expires.
    pub(crate) deposit_headers: HashMap<u64, ckb_types::core::HeaderView>,
    pub(crate) deposit_headers_rx:
        Option<mpsc::Receiver<HashMap<u64, ckb_types::core::HeaderView>>>,
    pub(crate) dao_deposit_amount: String,
    pub(crate) dao_deposit_fee_rate: String,
    pub(crate) dao_deposit_from_account: usize,
    pub(crate) dao_deposit_all: bool,

    // Recent transaction history for the dashboard.
    // The incremental-sync floor is derived from this vector on demand —
    // see `App::tx_history_watermark()`.
    pub(crate) tx_history: Vec<TxRecord>,
    pub(crate) tx_history_rx: Option<mpsc::Receiver<Result<TxHistoryEvent, String>>>,
    /// Temporary buffer for records arriving from the current sync.
    /// Consumed on completion to reconcile against the chain — any
    /// record not in the batch was reorged away and gets dropped.
    pub(crate) unconfirmed_tx_records: Vec<TxRecord>,
    /// Highest block ever persisted to the active network's history
    /// file. Advances only after a successful save, so unsaved
    /// records are always re-fetched.
    pub(crate) confirmed_watermark: u64,

    // ── QR-lock adoption (dashboard side panel) ──
    // Weekly series of CKB locked under the Quantum Resistant lock script,
    // reconstructed from live cells' creation blocks via a public RPC
    // indexer (the light client can only see its registered scripts).
    pub(crate) qr_adoption_series: Series,
    pub(crate) qr_adoption_rx: Option<mpsc::Receiver<QrAdoptionUpdate>>,
    /// When the next series rebuild is due; None = due now.
    pub(crate) qr_adoption_next_fetch: Option<std::time::Instant>,

    /// Memoized dashboard balance chart; see [`BalanceChartCache`].
    pub(crate) balance_chart_cache: Option<BalanceChartCache>,

    // Node Manager tab — latest cached snapshot + in-flight refresh.
    pub(crate) node_status: NodeStatus,
    pub(crate) node_status_rx: Option<mpsc::Receiver<NodeStatusUpdate>>,
    pub(crate) node_status_reconnected_at: Option<std::time::Instant>,

    // Manual "set scan from block" input on the Light Client card.
    // Transient UI state; not persisted across sessions.
    pub(crate) set_block_input: String,
    pub(crate) set_block_editing: bool,
    // In-flight async lookup for the "Auto" button — uses a one-shot
    // FullNodeClient against a public endpoint to discover the earliest
    // funding block across all accounts. Some(_) means a detection is
    // running; the poller swaps the result into `set_block_input`.
    pub(crate) earliest_funding_block_rx: Option<mpsc::Receiver<Result<Option<u64>, String>>>,

    // `Done` once `fetch_qr_lock_dep` has confirmed the QR-lock-script
    // cell dep is in the LC's local store. The poller retries the warmup
    // every `QR_LOCK_DEP_WARMUP_RETRY` until then while the LC is
    // reachable, so the post-spawn race against RPC readiness is
    // invisible to the user.
    // Reset to `Idle` on backend switch.
    pub(crate) lc_qr_dep_warmup: QrLockDepWarmup,

    // `true` while LC script registration needs re-evaluation — set at
    // startup, on wallet switch, and on node config apply; cleared by
    // `reeval_lc_script_registration` once registration succeeds. The
    // poller retries while set, since triggers often fire before the
    // LC child's RPC is up.
    pub(crate) lc_script_registration_reeval: bool,

    // ── Auth state ──
    // The auth method recorded in `meta.json`, populated at
    // startup and after wallet creation. Drives Locked-screen rendering
    // (Touch ID button vs none) and per-op routing (Touch ID async
    // flow vs synchronous pinentry prompt).
    pub(crate) auth_method: Option<qpv2_core::types::AuthMethod>,
    // In-flight Trezor connect + account import kicked off from the Welcome
    // screen. Some(_) means the device is being talked to — the connect
    // button waits and tells the user to look at the device, since a locked
    // Trezor holds the handshake open until its PIN is entered.
    pub(crate) trezor_connect_rx: Option<mpsc::Receiver<TrezorConnectUpdate>>,
    // In-flight FIDO2 wallet create or import, the security-key counterpart
    // of `trezor_connect_rx`. Some(_) while the PIN or seed-phrase dialog is
    // open or the key waits for a touch or an on-device confirm.
    pub(crate) fido2_connect_rx: Option<mpsc::Receiver<Fido2WalletUpdate>>,
    // In-flight import of the next account from a Trezor, started by NEW
    // ACCOUNT. Some(_) while the device is being talked to; the button waits
    // and the accounts panel tells the user to look at the device.
    pub(crate) trezor_new_account_rx: Option<mpsc::Receiver<TrezorAccountCreate>>,
    // In-flight Trezor signing of a transaction. Some(_) while the previous
    // transactions stream to the device and it waits for the user's confirm.
    pub(crate) trezor_sign_rx: Option<mpsc::Receiver<SignResult>>,
    // The security-key counterpart of `trezor_new_account_rx`: Some(_) while the
    // PIN dialog is open or the key waits for a touch or an on-device confirm.
    pub(crate) fido2_new_account_rx: Option<mpsc::Receiver<Fido2AccountCreate>>,
    // In-flight security-key jobs: each asks the key in the background, then
    // signs, co-signs or decrypts the seed phrase. Some(_) while the PIN dialog
    // is open or the key waits for a touch or an on-device confirm.
    pub(crate) fido2_sign_rx: Option<mpsc::Receiver<SignResult>>,
    pub(crate) fido2_sign_open_multisig_rx:
        Option<mpsc::Receiver<Result<qpv2_core::types::PartiallySignedTx, String>>>,
    pub(crate) fido2_export_rx: Option<mpsc::Receiver<Result<qpv2_core::SecureString, String>>>,
    // How the seed-export thread tells the main UI thread it is done. Some while
    // that thread owns the pinentry dialog; the overlay locks the wallet meanwhile.
    pub(crate) seed_export_dialog_done_rx: Option<mpsc::Receiver<Result<(), String>>>,
    // ── DAO v2 address binding (Nervos DAO tab, Governance section) ──
    pub(crate) governance: governance::Governance,
    // ── Trezor link status (device-backed wallets only) ──
    // What the last probe saw. Never a live connection: the host opens a THP
    // session per operation, so this is polled presence, not a held link.
    pub(crate) device_status: trezor_connect::DeviceStatus,
    pub(crate) device_status_rx: Option<mpsc::Receiver<trezor_connect::DeviceStatus>>,
    /// When the last probe was dispatched; paces the poll. To control periodic probing
    /// with Trezor device.
    pub(crate) device_status_probed_at: Option<std::time::Instant>,
    /// Consecutive probes reporting trouble. A single miss is not evidence —
    /// see `poll_device_status`.
    pub(crate) device_status_strikes: u8,
    pub(crate) device_status_pending: Option<trezor_connect::DeviceStatus>,
    /// In-flight user-initiated reconnect.
    pub(crate) trezor_reconnect_rx: Option<mpsc::Receiver<Result<String, String>>>,
    // Trezor status dropdown, anchored under the telemetry segment. Holds the
    // reconnect control, so opening a session is always a deliberate choice.
    pub(crate) device_popup_open: bool,
    pub(crate) device_popup_rect: Option<egui::Rect>,
    // True when App::new put us into `Screen::Unlocked` directly
    // (password-mode wallet at startup) and the first frame still
    // needs to run the same fetches `unlock_with_passkey_finish` does. Cleared
    // on the first `update()` after consumption.
    pub(crate) needs_initial_fetch: bool,

    // ── Multisig account creation modal ──
    pub(crate) new_multisig_modal_open: bool,
    pub(crate) multisig_threshold: u8,
    pub(crate) multisig_required_first_n: u8,
    pub(crate) multisig_signers: Vec<(String, qpv2_core::types::SpxVariant)>,

    // ── The multisig transaction open on the Multisig tab ──
    pub(crate) open_multisig_tx: Option<types::OpenMultisigTx>,

    // Periodic polling timer for balances, tx history, and DAO cells.
    pub(crate) last_poll_time: std::time::Instant,

    // Snapshot of the last-observed status + when it became non-None. Used by
    // tick_status() to detect writes via PartialEq and auto-clear after STATUS_DURATION
    pub(crate) status_seen: Status,
    pub(crate) status_set_at: Option<std::time::Instant>,
}

/// Flight Deck visuals from `colors`: dark instrument panel, sharp corners,
/// the accent as the signal color. Run at startup, and again whenever the
/// colors change, since egui's own widgets read these.
pub(crate) fn apply_visuals(ctx: &egui::Context, colors: &AppColors) {
    let mut visuals = egui::Visuals::dark();

    visuals.override_text_color = Some(colors.text);
    visuals.panel_fill = colors.bg;
    visuals.window_fill = colors.surface;
    visuals.window_stroke = egui::Stroke::new(1.0, colors.border2);
    visuals.faint_bg_color = colors.surface;
    visuals.extreme_bg_color = colors.bg;
    visuals.selection.bg_fill = colors.accent_tint;
    visuals.selection.stroke = egui::Stroke::new(1.0, colors.accent);
    visuals.hyperlink_color = colors.accent;

    // Sharp corners everywhere — an instrument has no soft edges.
    visuals.window_corner_radius = egui::CornerRadius::ZERO;
    visuals.menu_corner_radius = egui::CornerRadius::ZERO;
    for w in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        w.corner_radius = egui::CornerRadius::ZERO;
        w.bg_fill = colors.surface2;
    }
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, colors.border);
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, colors.border);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, colors.border2);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, colors.accent);
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0, colors.border2);

    // The rest of egui's colors that reach the screen. Its stock ones are
    // grays tuned for its own theme, and the dropdowns showed them.
    // A dropdown at rest is filled like a text field, lighter when
    // hovered or open.
    visuals.widgets.inactive.weak_bg_fill = colors.bg;
    visuals.widgets.hovered.weak_bg_fill = colors.surface2;
    visuals.widgets.active.weak_bg_fill = colors.surface2;
    visuals.widgets.open.weak_bg_fill = colors.surface2;
    // Disabled widgets and hint text fade toward this.
    visuals.widgets.noninteractive.weak_bg_fill = colors.surface;
    // Dropdown arrows, checkmarks and the collapsing triangle: muted at
    // rest, full text color under the pointer.
    visuals.widgets.noninteractive.fg_stroke.color = colors.text;
    visuals.widgets.inactive.fg_stroke.color = colors.text_muted;
    visuals.widgets.hovered.fg_stroke.color = colors.text;
    visuals.widgets.active.fg_stroke.color = colors.text;
    visuals.widgets.open.fg_stroke.color = colors.text;
    visuals.text_cursor.stroke.color = colors.accent;
    // Anything clickable shows the pointing hand. This covers every egui
    // Button, the hold buttons and dropdown items included; a disabled one
    // keeps the arrow. Dropdowns, collapsing headers, checkboxes and the
    // painted widgets don't read it, so each sets the hand where it's drawn.
    visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);

    ctx.set_visuals(visuals);
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (colors, follow_system) = palette::load_colors();

        // egui's own theme stays dark: the wallet lays its own colors, light
        // ones included, over egui's dark visuals, and follows the system's
        // mode itself. Without this pin, egui swaps in its stock white
        // widget visuals (combo boxes, text fields, dropdown popups)
        // whenever the system is in light mode.
        cc.egui_ctx.set_theme(egui::ThemePreference::Dark);
        apply_visuals(&cc.egui_ctx, &colors);

        // Register custom fonts. All text is monospace: IBM Plex Mono
        // carries body and data, Martian Mono Condensed carries display
        // numerals and tiny labels.
        let mut fonts = egui::FontDefinitions::default();

        fonts.font_data.insert(
            "plex_mono".to_owned(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../../../assets/fonts/IBMPlexMono-Regular.ttf"
            ))),
        );
        fonts.font_data.insert(
            "martian_bold".to_owned(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../../../assets/fonts/MartianMono-CnBd.ttf"
            ))),
        );
        fonts.font_data.insert(
            "martian_reg".to_owned(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../../../assets/fonts/MartianMono-CnRg.ttf"
            ))),
        );
        // Noto Sans Symbols for arrows and basic symbol glyphs (U+2190–U+21FF, etc.).
        fonts.font_data.insert(
            "noto_symbols".to_owned(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../../../assets/fonts/NotoSansSymbols-Regular.ttf"
            ))),
        );
        // Noto Sans Symbols 2 for geometric shapes and extended symbol glyphs.
        fonts.font_data.insert(
            "noto_symbols2".to_owned(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../../../assets/fonts/NotoSansSymbols2-Regular.ttf"
            ))),
        );

        let fallbacks = ["noto_symbols".to_owned(), "noto_symbols2".to_owned()];

        // Plex Mono becomes the default for BOTH families so every
        // existing `FontId::proportional` call renders mono.
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            let list = fonts.families.entry(family).or_default();
            list.insert(0, "plex_mono".to_owned());
            list.extend(fallbacks.clone());
        }
        fonts.families.insert(
            egui::FontFamily::Name("display".into()),
            std::iter::once("martian_bold".to_owned())
                .chain(fallbacks.clone())
                .collect(),
        );
        fonts.families.insert(
            egui::FontFamily::Name("label".into()),
            std::iter::once("martian_reg".to_owned())
                .chain(fallbacks.clone())
                .collect(),
        );

        cc.egui_ctx.set_fonts(fonts);

        // Background timer thread: wakes the UI every POLL_INTERVAL so the
        // periodic refresh logic in update() gets a chance to run.
        let repaint_ctx = cc.egui_ctx.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(POLL_INTERVAL);
            repaint_ctx.request_repaint();
        });

        // Discover existing wallets and pick the active one.
        // Last-used wallet is remembered; falls back to the first in the
        // list. If no wallet can be opened, go straight to Welcome.
        // Wallets that can't be listed at all must say so rather than look
        // absent: the reason becomes the first status message, below.
        let (openable_wallets, unopenable_wallets, wallet_list_error) =
            match Self::current_wallet_cache() {
                Ok((readable, unreadable)) => (readable, unreadable, None),
                Err(msg) => {
                    tracing::error!("{}", msg);
                    (Vec::new(), Vec::new(), Some(msg))
                }
            };
        // A wallet whose files can't be read must say so rather than open
        // looking empty: the error becomes the first status message.
        let mut load_wallet_error = None;
        let (screen, wallet_id, wallet_name, auth_method, accounts, needs_initial_fetch) =
            if openable_wallets.is_empty() {
                (Screen::Welcome, 0, String::new(), None, Vec::new(), false)
            } else {
                let last_id = load_last_wallet_id();
                let entry = openable_wallets
                    .iter()
                    .find(|w| Some(w.id) == last_id)
                    .unwrap_or(&openable_wallets[0]);
                let wid = entry.id;
                let wname = entry.name.clone();
                save_last_wallet_id(wid);

                // Every wallet type starts behind the cover (see
                // `show_locked`), with its accounts loaded and the first
                // fetch running behind it, so showing it is instant.
                let (am, accs) = match Self::load_wallet(wid) {
                    Ok((auth_method, accounts)) => (Some(auth_method), accounts),
                    Err(e) => {
                        load_wallet_error = Some(e);
                        (None, Vec::new())
                    }
                };
                (Screen::Locked, wid, wname, am, accs, true)
            };

        // Restore the last-known node configuration (network + backend +
        // RPC URL) so reopening the app preserves the user's previous
        // choice. For local backends (Light Client and Full Node), the
        // spawn below also restarts the child process so the wallet
        // doesn't come up silently OFFLINE.
        let node_config = NodeConfig::load_or_default().unwrap_or_default();
        let mut local_node = LocalNodeProcess::new(node_config.clone());
        let qp_client = QpClient::new(node_config.clone());

        let mut startup_status = match local_node.spawn() {
            // The cover's NODING boot line says it; errors still show here.
            Ok(()) if screen == Screen::Locked => Status::None,
            Ok(()) => {
                if local_node.has_local_process() {
                    Status::Info("Local blockchain node started.".to_string())
                } else {
                    Status::Info(format!(
                        "Connected to {} ({}).",
                        node_config.network, node_config.node_type,
                    ))
                }
            }
            Err(e) => {
                let msg = format!("Failed to auto-start node: {}", e);
                tracing::error!("{}", msg);
                Status::Error(msg)
            }
        };
        // A wallet that can't be read matters more than the node's status.
        if let Some(e) = load_wallet_error {
            let msg = format!("Can't open wallet '{}': {}", wallet_name, e);
            tracing::error!("{}", msg);
            startup_status = Status::Error(msg);
        }
        // So do wallets that can't be listed at all.
        if let Some(msg) = wallet_list_error {
            startup_status = Status::Error(msg);
        }

        Self {
            screen,
            status: startup_status,
            colors,
            follow_system,
            saved_colors: colors,
            wallet_id,
            wallet_name,
            openable_wallets,
            unopenable_wallets,
            wallet_selector_open: false,
            wallet_selector_rect: None,
            new_wallet: types::NewWalletForm::default(),
            wallet_modal: types::WalletModal::None,
            is_import_mode: false,
            active_tab: Tab::Dashboard,
            accounts,
            rename_wallet_id: None,
            rename_wallet_buf: String::new(),
            pending_wallet_delete: None,
            balances: HashMap::new(),
            spendable_balances: HashMap::new(),
            local_node,
            qp_client,
            balance_receiver: None,
            transfer_recipient: String::new(),
            transfer_amount: String::new(),
            transfer_fee_rate: "1000".to_string(),
            transfer_from_account: 0,
            transfer_all: false,
            tx_status: TransactionStatus::Idle,
            active_tx_kind: None,
            transaction_build_rx: None,
            transaction_submission_rx: None,
            dao_view: DaoView::Overview,
            dao_section: DaoSection::Positions,
            dao_deposited_cells: Vec::new(),
            dao_prepared_cells: Vec::new(),
            dao_deposited_staging: Vec::new(),
            dao_prepared_staging: Vec::new(),
            dao_cells_query_rx: None,
            deposit_headers: HashMap::new(),
            deposit_headers_rx: None,
            dao_deposit_amount: String::new(),
            dao_deposit_fee_rate: "1000".to_string(),
            dao_deposit_from_account: 0,
            dao_deposit_all: false,
            tx_history: Vec::new(),
            unconfirmed_tx_records: Vec::new(),
            confirmed_watermark: 0,
            tx_history_rx: None,
            qr_adoption_series: qr_adoption::load_series(node_config.network.tag()),
            qr_adoption_rx: None,
            qr_adoption_next_fetch: None,
            balance_chart_cache: None,
            node_status: NodeStatus {
                online: true,
                ..NodeStatus::default()
            },
            node_status_rx: None,
            node_status_reconnected_at: None,
            set_block_input: String::new(),
            set_block_editing: false,
            earliest_funding_block_rx: None,
            lc_qr_dep_warmup: QrLockDepWarmup::Idle,
            lc_script_registration_reeval: false,
            // Auth method is read from meta.json on demand by
            // each flow that needs it; cached `None` here. Welcome screen
            // doesn't need it; Locked screen reads it before rendering.
            auth_method,
            trezor_connect_rx: None,
            fido2_connect_rx: None,
            trezor_new_account_rx: None,
            trezor_sign_rx: None,
            fido2_new_account_rx: None,
            fido2_sign_rx: None,
            fido2_sign_open_multisig_rx: None,
            fido2_export_rx: None,
            seed_export_dialog_done_rx: None,
            governance: governance::Governance::new(),
            device_status: trezor_connect::DeviceStatus::Working,
            device_status_rx: None,
            device_status_probed_at: None,
            device_status_strikes: 0,
            device_status_pending: None,
            trezor_reconnect_rx: None,
            device_popup_open: false,
            device_popup_rect: None,
            needs_initial_fetch,
            new_multisig_modal_open: false,
            multisig_threshold: 1,
            multisig_required_first_n: 0,
            multisig_signers: vec![],
            open_multisig_tx: None,
            last_poll_time: std::time::Instant::now(),
            status_seen: Status::None,
            status_set_at: None,
        }
    }

    /// Auto-clear the status banner after STATUS_DURATION.
    fn tick_status(&mut self, ctx: &egui::Context) {
        if self.status != self.status_seen {
            self.status_seen = self.status.clone();
            self.status_set_at = match self.status {
                Status::None => None,
                _ => Some(std::time::Instant::now()),
            };
            if self.status_set_at.is_some() {
                // Force a repaint at the expiry boundary so the banner
                // disappears without waiting for the next 10s poll tick.
                ctx.request_repaint_after(STATUS_DURATION);
            }
        }
        if let Some(t) = self.status_set_at {
            if t.elapsed() >= STATUS_DURATION {
                self.status = Status::None;
                self.status_seen = Status::None;
                self.status_set_at = None;
            }
        }
    }

    /// Moves a finished transaction's result to the status bar and clears it
    /// from the flow, so the form or dialog it came from shows no result. The
    /// DAO deposit dialog closes on success, since its result now shows
    /// outside it. On any failure, such as a cancelled unlock, a wrong
    /// password or a bad amount, it stays open, so the deposit can be tried
    /// again without typing it in again. Called at the end of each frame,
    /// after whatever finished it: a poll or a click that failed validation.
    fn report_finished_tx_status(&mut self, ctx: &egui::Context) {
        let succeeded = matches!(self.tx_status, TransactionStatus::Success(_));
        self.status = match &self.tx_status {
            TransactionStatus::Success(hash) => Status::Sent(hash.clone()),
            TransactionStatus::Error(e) => Status::Error(e.clone()),
            _ => return,
        };
        self.tx_status = TransactionStatus::Idle;
        if succeeded && self.dao_view == DaoView::Deposit {
            self.dao_view = DaoView::Overview;
        }
        // The bar was already drawn this frame.
        ctx.request_repaint();
    }
}

impl eframe::App for App {
    /// Runs before every frame, and also while the window is covered or
    /// minimised, when `ui` does not run. After approving proofs the user
    /// goes back to the browser, which may cover this window, and the page
    /// must still get its signatures.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_governance();
        if self.governance.signing().is_some() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn on_exit(&mut self) {
        self.governance.end_for_exit();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // egui repaints when the system's mode changes, so the swap is live.
        if self.follow_system {
            let colors = palette::system_colors(&ctx);
            if colors != self.colors {
                self.colors = colors;
                apply_visuals(&ctx, &colors);
            }
        }
        // First fetch for a wallet just opened: the one App::new starts on,
        // behind the cover, or one switched to. Runs on any screen, so the
        // data is ready by the time the cover is lifted.
        if self.needs_initial_fetch {
            self.needs_initial_fetch = false;
            self.last_poll_time = std::time::Instant::now();
            self.load_tx_history_from_disk();
            self.fetch_all_balances();
            self.fetch_tx_history(true);
            self.fetch_dao_cells();
            self.fetch_node_status();
        }

        self.tick_status(&ctx);

        // Not gated on the screen: these can start on Welcome and are what
        // move us off it (they can also start from the New Wallet dialog).
        self.poll_trezor_wallet_setup();
        self.poll_fido2_wallet_setup();
        // Also not gated: a new account, signature, co-signature or seed
        // export finishes as soon as the device answers. A security key's
        // answer is a secret, which must not wait in the channel.
        self.poll_trezor_new_account();
        self.poll_fido2_new_account();
        self.poll_trezor_sign();
        self.poll_fido2_sign();
        self.poll_fido2_sign_open_multisig();
        self.poll_fido2_export();

        // Device link: probed on its own cadence, polled everywhere. Both are
        // no-ops unless the open wallet is device-backed.
        self.probe_device_link();
        self.poll_device_status();
        self.poll_trezor_reconnect();

        // The node is spawned in `App::new`, before any wallet is open,
        // so a child that dies on startup is reported here.
        self.poll_local_node_liveness();

        if self.screen == Screen::Unlocked {
            self.poll_all_balances();
            self.poll_transaction_build();
            self.poll_transaction_submission();
            self.poll_dao_cells();
            self.poll_deposit_headers();
            self.poll_tx_history();
            self.poll_node_status();
            self.poll_earliest_funding_block();
            self.poll_qr_adoption();
            self.poll_is_seed_export_dialog_up();
        }

        // Periodic refresh of balances, transaction history, DAO cells,
        // and node status.
        if self.screen == Screen::Unlocked && self.last_poll_time.elapsed() >= POLL_INTERVAL {
            self.last_poll_time = std::time::Instant::now();
            self.fetch_all_balances();
            self.fetch_tx_history(true);
            self.fetch_dao_cells();
            self.fetch_node_status();
            self.submit_uncertain();

            // Adoption series rebuild, on its own schedule. Every RPC
            // call is bounded by ckb-node's `RPC_TIMEOUT`, so an
            // in-flight fetch always finishes on its own;
            // `fetch_qr_adoption`'s guard lets a scan that overruns
            // the schedule run to completion instead of restarting it.
            if self
                .qr_adoption_next_fetch
                .is_none_or(|t| std::time::Instant::now() >= t)
            {
                self.fetch_qr_adoption();
            }
        }

        // Show popups / modals if open.
        self.show_device_popup(&ctx);
        self.show_wallet_selector_popup(&ctx);
        self.show_wallet_modal(&ctx);
        self.show_new_multisig_modal(&ctx);
        self.show_dao_deposit_modal(&ctx);
        self.show_governance_modal(&ctx);
        self.show_tx_review(&ctx);
        self.show_seed_export_blocking_overlay(&ctx);

        // The seed phrase pinentry dialog is a separate process with its own copy of
        // the phrase. If the app exits now, the dialog outlives it with
        // nothing left to lock it. Refuse to close until the user is done.
        if self.seed_export_dialog_done_rx.is_some()
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        // Polling main stages of the wallet.
        match self.screen.clone() {
            Screen::Welcome => {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(self.colors.bg))
                    .show(ui, |ui| {
                        self.draw_gradient_bg(ui, false);
                        self.show_welcome(ui);
                    });
            }
            Screen::Locked => {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(self.colors.bg))
                    .show(ui, |ui| {
                        self.draw_gradient_bg(ui, true);
                        self.show_locked(ui);
                    });
            }
            Screen::Unlocked => {
                // Sidebar + content layout handled by show_unlocked.
                self.show_unlocked(ui);
            }
        }

        // After drawing, so it also catches a transaction that a click just
        // failed (e.g. an empty recipient), not only one a poll finished. Only
        // while unlocked: the cover keeps the status line empty (`hide_wallet`),
        // so a result that arrives behind it waits until the wallet shows.
        if self.screen == Screen::Unlocked {
            self.report_finished_tx_status(&ctx);
        }

        // Request repaint while an async operation is pending so we poll promptly.
        let async_pending = self.balance_receiver.is_some()
            || self.transaction_build_rx.is_some()
            || self.transaction_submission_rx.is_some()
            || self.dao_cells_query_rx.is_some()
            || self.deposit_headers_rx.is_some()
            || self.tx_history_rx.is_some();

        if async_pending {
            ctx.request_repaint();
        } else if self.trezor_connect_rx.is_some()
            || self.fido2_connect_rx.is_some()
            || self.trezor_new_account_rx.is_some()
            || self.trezor_sign_rx.is_some()
            || self.fido2_new_account_rx.is_some()
            || self.fido2_sign_rx.is_some()
            || self.fido2_sign_open_multisig_rx.is_some()
            || self.fido2_export_rx.is_some()
            || self.seed_export_dialog_done_rx.is_some()
            || self.governance.busy()
        {
            // A frame is what checks the channel, so the repaint rate is the
            // poll rate. These waits are human-paced — someone typing a PIN on
            // the device, touching a security key, or reading a seed phrase in
            // the secure dialog — so
            // checking 20 times a second instead of every
            // frame loses nothing and saves the CPU/GPU of rendering
            // thousands of identical frames over several minutes. The other
            // async operations above are network calls that finish in
            // seconds, where full-rate repaint costs nothing worth a special
            // case.
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}

fn main() -> eframe::Result {
    if let Ok(data_dir) = qpv2_core::db::get_data_dir() {
        let log_path = data_dir.join("qpv2.log");
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(file)
                .with_ansi(false)
                .with_target(true)
                .with_file(true)
                .with_line_number(true)
                // Which thread did what, e.g. a FIDO2 worker versus main.
                .with_thread_names(true)
                .with_max_level(tracing::Level::INFO)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        }
    }

    // A Rust panic otherwise reaches only stderr, which is lost when the app
    // is opened from Finder. Log it first, then print it as before.
    let default_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!("Panic: {}", info);
        default_panic_hook(info);
    }));

    // Before any FIDO2 worker can run; see `init_usb_on_main_thread`.
    #[cfg(target_os = "macos")]
    tracing::info!("FIDO2: making the first USB scan on the main thread");

    keychain::fido2::init_usb_on_main_thread();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 680.0])
            .with_min_inner_size([1100.0, 680.0])
            .with_title("Quantum Purse")
            // Wayland resolves the launcher icon by matching this to the
            // installed .desktop file; keep it equal to the bundle id and
            // the .desktop basename (org.quantumpurse.wallet.desktop).
            .with_app_id("org.quantumpurse.wallet")
            // Live-window icon: the taskbar / Alt-Tab icon on Windows and
            // X11. The macOS Dock uses the bundle's AppIcon.icns instead,
            // and Wayland uses the app_id above — both ignore this.
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../../../assets/icon/icon-256.png"
                ))
                .expect("bundled app icon is a valid PNG"),
            ),
        ..Default::default()
    };

    eframe::run_native(
        "qpv2",
        native_options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

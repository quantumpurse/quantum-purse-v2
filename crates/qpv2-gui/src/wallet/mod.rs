//! Wallet lifecycle: create, unlock, lock, new account, config.

use qpv2_core::types::{AuthKey, AuthMethod, SphincsPlusAccount};
use qpv2_core::{KeyVault, SecureString};

use crate::tx_history::TxHistoryStore;
use crate::types::{
    AuthChoice, CurrentWallet, Screen, Status, TransactionStatus, UnreadableWallet,
};
use crate::App;

mod with_fido2;
mod with_keychain;
mod with_password;
mod with_trezor;

pub(crate) use with_fido2::{get_fido2_dek, spawn_fido2_job};

/// Where light-client registration starts scanning for new scripts.
pub(crate) enum StartingBlock {
    /// Freshly generated key — no history can exist, scan from the tip.
    Tip,
    /// Imported key (mnemonic or device) — history unknown, ask a public
    /// indexer where funding started; fall back to genesis if unreachable.
    Detect,
}

impl App {
    /// Build the wallet caches from disk: the wallets that can be opened,
    /// and those whose data can't be read. An error means the wallets
    /// couldn't be listed at all, and says why. Called as an associated
    /// function during `App::new` (before `self` exists) and as a method
    /// thereafter.
    pub(crate) fn current_wallet_cache(
    ) -> Result<(Vec<CurrentWallet>, Vec<UnreadableWallet>), String> {
        let entries =
            KeyVault::list_wallets().map_err(|e| format!("Wallets can't be listed: {}", e))?;
        let mut readable = Vec::new();
        let mut unreadable = Vec::new();
        for entry in entries {
            let path = qpv2_core::db::get_wallet_dir(entry.id)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            match (entry.name, KeyVault::get_meta(entry.id)) {
                (Some(name), Ok(info)) => {
                    let account_count = KeyVault::get_all_lock_args(entry.id)
                        .map(|a| a.len())
                        .unwrap_or(0);
                    readable.push(CurrentWallet {
                        id: entry.id,
                        name,
                        spx_variant: info.spx_variant,
                        auth_method: info.auth_method,
                        single_sig_convention: info.single_sig_convention,
                        is_passphrase: info.is_passphrase,
                        account_count,
                        path,
                    });
                }
                _ => unreadable.push(UnreadableWallet { id: entry.id, path }),
            }
        }
        Ok((readable, unreadable))
    }

    /// Refresh the in-memory wallet caches from disk. When the wallets can't
    /// be listed, the caches are emptied and the status says why, rather
    /// than the app looking as if there were no wallets.
    pub(crate) fn refresh_wallet_cache(&mut self) {
        match Self::current_wallet_cache() {
            Ok((readable, unreadable)) => {
                self.openable_wallets = readable;
                self.unopenable_wallets = unreadable;
            }
            Err(msg) => {
                tracing::error!("{}", msg);
                self.openable_wallets.clear();
                self.unopenable_wallets.clear();
                self.status = Status::Error(msg);
            }
        }
    }

    /// Reads what opening a wallet needs: its auth method and accounts. The
    /// first file that can't be read names the failure, so callers can say
    /// why instead of showing an empty wallet with a zero balance and no auth
    /// method.
    pub(crate) fn load_wallet(
        wallet_id: u32,
    ) -> Result<(AuthMethod, Vec<SphincsPlusAccount>), String> {
        let info = KeyVault::get_meta(wallet_id)
            .map_err(|e| format!("Failed to read wallet info: {}", e))?;
        let accounts = KeyVault::get_all_accounts(wallet_id)
            .map_err(|e| format!("Failed to read accounts: {}", e))?;
        Ok((info.auth_method, accounts))
    }

    /// Tells the running light client to start indexing the given
    /// accounts from the block `anchor` resolves to, in a single
    /// `set_scripts` RPC call. No-op when the backend isn't LightClient,
    /// no local process is running, or the input is empty — full nodes /
    /// public RPC index everything by default, and a stopped light
    /// client has nothing to register against.
    pub(crate) fn register_lock_scripts_with_light_client(
        &mut self,
        lock_args_list: &[String],
        start: StartingBlock,
    ) {
        if self.qp_client.config().node_type != ckb_node::NodeType::LightClient
            || !self.local_node.has_local_process()
            || lock_args_list.is_empty()
        {
            return;
        }
        let tip = match self.qp_client.get_tip_header() {
            Ok(h) => h.inner.number.value(),
            Err(e) => {
                let msg = format!("Failed to get tip header: {}", e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
                return;
            }
        };
        let start_block = match start {
            StartingBlock::Tip => tip,
            StartingBlock::Detect => {
                let network = self.qp_client.config().network;
                let url = ckb_node::NodeConfig::default_rpc_url_for(
                    ckb_node::NodeType::PublicRpc,
                    network,
                );
                let client = ckb_node::client::FullNodeClient::new(url);
                match client.find_earliest_funding_block(lock_args_list, network) {
                    Ok(Some(earliest)) => earliest.saturating_sub(1),
                    Ok(None) => tip,
                    Err(e) => {
                        tracing::error!("earliest-funding detection failed: {}", e);
                        self.status = Status::Info(
                            "Could not detect funding history; scanning from genesis.".to_string(),
                        );
                        0
                    }
                }
            }
        };
        if let Err(e) =
            ckb_node::lc::register_lock_scripts(&self.qp_client, lock_args_list, start_block)
        {
            let msg = format!("Failed to register scripts: {}", e);
            tracing::error!("{}", msg);
            self.status = Status::Error(msg);
        }
    }

    /// Common transition from Welcome to Unlocked after successful wallet
    /// creation or import. Loads accounts, registers LC scripts, sets
    /// the screen, and kicks off all background fetches.
    fn finalize_wallet_setup(
        &mut self,
        auth_method: AuthMethod,
        success_msg: &str,
        wallet_id: u32,
        wallet_name: String,
        start: StartingBlock,
    ) {
        // Same wipe as `switch_wallet`: creating or importing switches
        // the active wallet too, and the previous wallet's runtime state
        // (balance maps, DAO caches, in-flight receivers) would
        // otherwise bleed into the new wallet's dashboard.
        self.clear_wallet_state();
        self.wallet_id = wallet_id;
        self.wallet_name = wallet_name;
        match KeyVault::get_all_accounts(self.wallet_id) {
            Ok(accounts) => {
                self.accounts = accounts;
                self.auth_method = Some(auth_method);
                let lock_args: Vec<String> = self
                    .accounts
                    .iter()
                    .map(|a| a.lock_args().to_string())
                    .collect();
                self.screen = Screen::Unlocked;
                self.status = Status::Info(success_msg.to_string());
                self.register_lock_scripts_with_light_client(&lock_args, start);
                self.last_poll_time = std::time::Instant::now();
                self.wallet_selector_open = false;
                save_last_wallet_id(self.wallet_id);
                self.refresh_wallet_cache();
                self.load_tx_history_from_disk();
                self.fetch_all_balances();
                self.fetch_tx_history(true);
                self.fetch_dao_cells();
                self.fetch_node_status();
                tracing::info!("Wallet setup finalized (wallet_id={})", self.wallet_id);
            }
            Err(e) => {
                let msg = format!("Failed to read accounts: {}", e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
                self.auth_method = Some(auth_method);
            }
        }
    }

    /// Kicks off a background detection of the earliest funding block
    /// across all accounts via an ad-hoc `FullNodeClient` against the
    /// public RPC endpoint for the active network. Result lands in
    /// `earliest_funding_block_rx`; the poller writes it into
    /// `set_block_input`. No-op when accounts is empty or another
    /// detection is already in flight.
    pub(crate) fn detect_earliest_funding_block_async(&mut self) {
        if self.earliest_funding_block_rx.is_some() || self.accounts.is_empty() {
            return;
        }

        let network = self.qp_client.config().network;
        // Always use the network's public RPC — even if the active
        // backend is already PublicRpc, building a fresh client keeps
        // this a self-contained one-shot.
        let public_rpc_url =
            ckb_node::NodeConfig::default_rpc_url_for(ckb_node::NodeType::PublicRpc, network)
                .to_string();
        let lock_args: Vec<String> = self
            .accounts
            .iter()
            .map(|a| a.lock_args().to_string())
            .collect();

        let (tx, rx) = std::sync::mpsc::channel();
        self.earliest_funding_block_rx = Some(rx);

        std::thread::spawn(move || {
            let pub_rpc_client = ckb_node::client::FullNodeClient::new(&public_rpc_url);
            let result = pub_rpc_client
                .find_earliest_funding_block(&lock_args, network)
                .map_err(|e| e.to_string());
            let _ = tx.send(result);
        });
    }

    /// Manual override: force the running light client to start scanning
    /// every account from `start_block`. Bypasses the cursor-preservation
    /// filter — use only from a UI control where the user explicitly
    /// asked for it. No-op outside LightClient or with no local process.
    pub(crate) fn set_all_accounts_lock_script_block(&mut self, start_block: u64) {
        if self.qp_client.config().node_type != ckb_node::NodeType::LightClient
            || !self.local_node.has_local_process()
            || self.accounts.is_empty()
        {
            return;
        }
        let lock_args: Vec<String> = self
            .accounts
            .iter()
            .map(|a| a.lock_args().to_string())
            .collect();
        if let Err(e) =
            ckb_node::lc::register_all_lock_scripts(&self.qp_client, &lock_args, start_block)
        {
            let msg = format!("Failed to set scan block: {}", e);
            tracing::error!("{}", msg);
            self.status = Status::Error(msg);
        } else {
            // Reflect the new value in the Synced cell immediately.
            self.node_status.synced_block = Some(start_block);
            self.status = Status::Info(format!("Rescan from block {} requested.", start_block));
        }
    }

    /// Highest confirmed block persisted to the history file. Records
    /// at or below it are final; everything above is provisional and
    /// re-fetched on every sync.
    pub(crate) fn tx_history_watermark(&self) -> u64 {
        self.confirmed_watermark
    }

    /// Wipe all wallet-specific runtime state: accounts, balances,
    /// in-flight receivers, form inputs, and DAO caches. Does NOT
    /// change `screen` or `status` — callers decide what transition
    /// follows.
    fn clear_wallet_state(&mut self) {
        self.accounts.clear();
        self.balances.clear();
        self.spendable_balances.clear();
        self.rename_wallet_id = None;
        self.rename_wallet_buf.clear();
        self.is_import_mode = false;
        self.new_wallet = Default::default();
        self.wallet_modal = crate::types::WalletModal::None;
        self.set_block_editing = false;
        self.set_block_input.clear();

        // Drop all in-flight receivers so background threads from the
        // previous wallet can't land stale results into the new one.
        self.tx_history_rx = None;
        self.balance_receiver = None;
        self.transaction_build_rx = None;
        self.transaction_submission_rx = None;
        self.node_status_rx = None;
        self.earliest_funding_block_rx = None;
        // Also cancels a pending Trezor import when the user creates or
        // switches to another wallet instead of finishing it — otherwise its
        // late result would create a second wallet and yank the user into it.
        self.trezor_connect_rx = None;
        // Same for a pending FIDO2 create or import.
        self.fido2_connect_rx = None;
        // And a pending new account: it belongs to the wallet being left.
        self.trezor_new_account_rx = None;
        self.fido2_new_account_rx = None;
        // And a pending signature or seed export.
        self.trezor_sign_rx = None;
        self.fido2_sign_rx = None;
        self.fido2_export_rx = None;
        // Link status belongs to the wallet being left; a late probe result
        // would otherwise describe the old wallet's device.
        self.device_status_rx = None;
        self.device_status_probed_at = None;
        self.device_status_strikes = 0;
        self.device_status_pending = None;
        self.device_status = trezor_connect::DeviceStatus::Checking;
        self.trezor_reconnect_rx = None;
        self.device_popup_open = false;

        self.tx_history.clear();
        self.unconfirmed_tx_records.clear();
        self.confirmed_watermark = 0;

        self.transfer_recipient.clear();
        self.transfer_amount.clear();
        self.transfer_all = false;
        self.transfer_from_account = 0;
        self.dao_deposit_amount.clear();
        self.dao_deposit_all = false;
        self.dao_deposit_from_account = 0;
        self.tx_status = TransactionStatus::Idle;

        self.dao_deposited_cells.clear();
        self.dao_prepared_cells.clear();
        self.dao_deposited_staging.clear();
        self.dao_prepared_staging.clear();
        self.dao_cells_query_rx = None;
        self.deposit_headers.clear();
        self.deposit_headers_rx = None;
    }

    /// Lock the wallet: clear state and return to the Locked screen.
    pub(crate) fn lock_wallet(&mut self) {
        self.clear_wallet_state();
        self.screen = Screen::Locked;
        self.status = Status::None;
        tracing::info!("Wallet locked (wallet_id={})", self.wallet_id);
    }

    /// Cover the open wallet. Nothing is cleared: balances, history and any
    /// work in flight (a Trezor signature, a broadcast) stay, so showing it
    /// again is instant and loses nothing. Popups close so none draws over
    /// the cover, and the status line clears so it reveals nothing.
    pub(crate) fn hide_wallet(&mut self) {
        self.wallet_selector_open = false;
        self.device_popup_open = false;
        self.screen = Screen::Locked;
        self.status = Status::None;
        tracing::info!("Wallet hidden (wallet_id={})", self.wallet_id);
    }

    /// Uncover the wallet: the one `hide_wallet` covered, or the one the app
    /// started on, whose accounts and first fetch were loaded behind the cover.
    pub(crate) fn show_wallet(&mut self) {
        self.screen = Screen::Unlocked;
        tracing::info!("Wallet shown (wallet_id={})", self.wallet_id);
    }

    /// Trim the wallet name, check it is free, and claim the next wallet ID.
    /// Called before any prompt, so a duplicate name fails early.
    pub(crate) fn prepare_new_wallet(&self) -> Result<(u32, String), String> {
        let trimmed = self.new_wallet.name.trim();
        let name = if trimmed.is_empty() {
            names::Generator::default()
                .next()
                .unwrap_or_else(|| "wallet".to_string())
        } else {
            trimmed.to_string()
        };
        qpv2_core::db::wallets::validate_wallet_name(&name, None).map_err(|e| e.to_string())?;
        let wallet_id = Self::new_wallet_id()?;
        Ok((wallet_id, name))
    }

    /// The number a new wallet takes: the core's next number, passing over
    /// any number the keychain still holds a key for.
    ///
    /// Such a key belongs to a wallet whose folder is no longer here. A
    /// stored key is never replaced, so taking its number would make the new
    /// wallet's key be refused. Leaving the number free also lets the old
    /// folder be put back where its key expects it.
    ///
    /// The core knows the wallets on disk and the keychain knows the keys,
    /// and neither knows the other, so the two are combined here. The CLI
    /// does the same.
    pub(crate) fn new_wallet_id() -> Result<u32, String> {
        // Far more than the keys any user could have left behind, and few
        // enough that a keychain answering "a key is stored" for every
        // number, as a misbehaving one might, is reported at once instead of
        // being searched without end.
        const MAX_WALLETS: u32 = 1024;

        let first = qpv2_core::db::wallets::next_wallet_id().map_err(|e| e.to_string())?;
        for id in first..first.saturating_add(MAX_WALLETS) {
            if !keychain::key_exists(id)? {
                return Ok(id);
            }
        }
        Err(format!(
            "Could not create the wallet, because no free wallet number was found. A key is \
             already stored for each of the next {MAX_WALLETS} numbers, starting at {first}. \
             Please try again, and report this if it keeps happening."
        ))
    }

    /// Switch the active wallet. Clears previous wallet state, loads
    /// the new wallet's metadata, and transitions directly to Unlocked.
    ///
    /// A wallet whose files can't be read is not opened: the error goes to
    /// the status line and the current wallet stays.
    pub(crate) fn switch_wallet(&mut self, wallet_id: u32, wallet_name: &str) {
        tracing::info!(
            "Switching wallet (wallet_id={}, name={})",
            wallet_id,
            wallet_name
        );
        let (auth_method, accounts) = match Self::load_wallet(wallet_id) {
            Ok(loaded) => loaded,
            Err(e) => {
                let msg = format!("Can't open wallet '{}': {}", wallet_name, e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
                self.wallet_selector_open = false;
                return;
            }
        };

        self.clear_wallet_state();
        self.wallet_id = wallet_id;
        self.wallet_name = wallet_name.to_string();
        save_last_wallet_id(wallet_id);
        self.auth_method = Some(auth_method);
        self.lc_script_registration_reeval = false;
        self.accounts = accounts;
        self.screen = Screen::Unlocked;
        self.needs_initial_fetch = true;
        self.wallet_selector_open = false;
        self.refresh_wallet_cache();
    }

    /// Switches the wallet to `node_type` on `network`: stops its own node,
    /// applies the new config and starts the node that config needs. Does
    /// nothing when both already match the active config.
    pub(crate) fn switch_node(
        &mut self,
        node_type: ckb_node::NodeType,
        network: ckb_node::NetworkType,
    ) {
        let cfg = self.qp_client.config();
        if cfg.node_type == node_type && cfg.network == network {
            return;
        }

        self.local_node.stop();
        self.apply_node_config(node_type, network);
        if let Err(e) = self.local_node.spawn() {
            let msg = format!("Failed to start local node: {}", e);
            tracing::error!("{}", msg);
            self.status = Status::Error(msg);
        }
        if !matches!(self.status, Status::Error(_)) {
            self.status = Status::Info("Connecting...".to_string());
        }
    }

    /// Make `node_type` on `network` the active node config:
    ///
    /// 1. Build the new `NodeConfig` on top of the current
    ///    `qp_client.config()` snapshot. There is no separate mutable
    ///    `node_config` on `App`, so this is the only place where a
    ///    choice becomes committed state.
    /// 2. Persist the config to disk.
    /// 3. Replace `qp_client` and `local_node` with fresh instances
    ///    bound to it.
    /// 4. Wipe cached metrics (`node_status`) and drop any in-flight
    ///    poll receiver from the previous backend so its result can't
    ///    land after the swap and resurrect stale values.
    /// 5. Kick off fresh balance + node-status fetches.
    pub(crate) fn apply_node_config(
        &mut self,
        node_type: ckb_node::NodeType,
        network: ckb_node::NetworkType,
    ) {
        let mut new_cfg = self.qp_client.config().clone();
        new_cfg.rpc_url = ckb_node::NodeConfig::default_rpc_url_for(node_type, network).to_string();
        new_cfg.node_type = node_type;
        new_cfg.network = network;

        if let Err(e) = new_cfg.save() {
            let msg = format!("Failed to save config: {}", e);
            tracing::error!("{}", msg);
            self.status = Status::Error(msg);
            return;
        }

        // A send whose result is uncertain belongs to the old network. The
        // new one would refuse it and report a failure for a transaction
        // that may have gone through, so the check ends here instead.
        if self.qp_client.config().network != network {
            self.stop_checking_submission();
            // So does a transaction being built, reviewed or signed: sent to
            // the new network, it could only fail. A device asked to sign it
            // still waits for the user, so its receiver is kept, which keeps
            // the device marked busy; `finish_device_signing` ignores the answer. The
            // message goes through `tx_status`, because `status` is
            // overwritten below.
            let drop = match &self.tx_status {
                // Signatures its file doesn't have would be lost with it. It
                // can only be saved there.
                TransactionStatus::InReview { tx: review_tx, .. } => {
                    review_tx.needs() != crate::gui_tx::Needs::Saving
                }
                TransactionStatus::Building | TransactionStatus::AwaitingSignature => true,
                _ => false,
            };
            if drop {
                self.transaction_build_rx = None;
                self.tx_status = TransactionStatus::Error(
                    "The network changed, so the transaction was dropped. Nothing was sent."
                        .to_string(),
                );
            }
        }

        // Replace the manager + client with fresh ones bound to the
        // newly-saved config. The old LocalNodeProcess's drop stops its
        // child cleanly via the inner *Process::drop; the old
        // QpClient lives on inside any in-flight thread until that
        // thread finishes its unit of work.
        self.qp_client = ckb_node::QpClient::new(new_cfg.clone());
        self.local_node = ckb_node::LocalNodeProcess::new(new_cfg);

        // Cached node-status metrics — tip block, peer count, RPC
        // port, DB size, synced block — are all backend-specific and
        // instantly stale on switch. Drop any in-flight poll from the
        // previous backend at the same time so its result can't land
        // *after* the reset and resurrect old values.
        self.node_status = crate::types::NodeStatus::default();
        self.node_status_rx = None;
        self.deposit_headers.clear();
        self.deposit_headers_rx = None;

        // Both LC latches are per-instance. Reset so the poller
        // re-warms the cell dep and re-registers lock scripts against
        // the new backend (and skips both for FullNode / PublicRpc).
        // A warmup still running belongs to the old backend: this also
        // drops its result so it can't mark the new one done.
        self.lc_qr_dep_warmup = crate::types::QrLockDepWarmup::Idle;
        self.lc_script_registration_reeval = false;

        // The adoption series is per-network: drop any in-flight
        // fetch, show the new network's cached series immediately, and
        // rebuild against the chain on the next tick.
        self.qr_adoption_rx = None;
        self.qr_adoption_next_fetch = None;
        self.qr_adoption_series =
            crate::qr_adoption::load_series(self.qp_client.config().network.tag());

        // Balances, tx history, and DAO cells are network-scoped but
        // keyed by lock args alone — left in place they keep rendering
        // the previous network's numbers (and the balance chart would
        // replay the previous network's tape against the new total)
        // until a successful fetch overwrites them, which a slow-to-
        // boot local node can delay indefinitely. Drop them together
        // with their in-flight receivers; the per-network tx history
        // reloads from disk and the poller refetches the rest.
        self.balances.clear();
        self.spendable_balances.clear();
        self.balance_receiver = None;
        self.dao_deposited_cells.clear();
        self.dao_prepared_cells.clear();
        self.dao_deposited_staging.clear();
        self.dao_prepared_staging.clear();
        self.dao_cells_query_rx = None;
        self.tx_history.clear();
        self.unconfirmed_tx_records.clear();
        self.tx_history_rx = None;
        self.balance_chart_cache = None;
        self.load_tx_history_from_disk();

        self.status = Status::Info("Configuration saved. RPC reconnected.".to_string());
        tracing::info!(
            "Node config applied (node_type={:?}, network={:?})",
            node_type,
            network
        );

        // Refresh balances + node status against the new connection so
        // the card repopulates promptly instead of waiting for the
        // next ~10s tick.
        self.fetch_all_balances();
        self.fetch_node_status();
    }

    /// When a node the wallet did not start answers on its port and is on
    /// the other network, switches the wallet to that node's network, so the
    /// wallet is never set to one network while reading from a node on the
    /// other. No node of its own is started: the foreign one holds the port.
    /// A node on a chain the wallet doesn't know is left alone, and sending
    /// stays blocked for it (`check_node_network`).
    pub(crate) fn follow_foreign_node_network(&mut self) {
        let Some((_, detected)) = self.foreign_node() else {
            return;
        };
        let cfg = self.qp_client.config();
        let Some(network) = [
            ckb_node::NetworkType::Mainnet,
            ckb_node::NetworkType::Testnet,
        ]
        .into_iter()
        .find(|n| *n != cfg.network && n.to_string() == detected) else {
            return;
        };

        let node_type = cfg.node_type;
        self.apply_node_config(node_type, network);
        let msg = format!(
            "A {} node is already running on this port, so the wallet switched to {}.",
            network, network
        );
        tracing::info!("{}", msg);
        self.status = Status::Info(msg);
    }

    /// Seeds `tx_history` from the active network's on-disk cache so the
    /// dashboard renders instantly on unlock instead of waiting for the
    /// first sync tick. The incremental-sync floor (`tx_history_watermark`)
    /// is derived from the loaded records. Silent on absence (fresh wallet
    /// or first time on this network) or read failure (corrupted file →
    /// surfaces as a status warning; next sync rebuilds from scratch).
    pub(crate) fn load_tx_history_from_disk(&mut self) {
        match TxHistoryStore::load(self.wallet_id, self.qp_client.config().network.tag()) {
            Ok(Some(store)) => {
                // The file holds only confirmed records, so its highest
                // block is the sync floor.
                self.confirmed_watermark = store
                    .records
                    .iter()
                    .map(|r| r.block_number)
                    .max()
                    .unwrap_or(0);
                self.tx_history = store.records;
            }
            Ok(None) => {
                self.tx_history.clear();
                self.confirmed_watermark = 0;
            }
            Err(e) => {
                self.tx_history.clear();
                self.confirmed_watermark = 0;
                let msg = format!("Failed to read cached tx history: {}", e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
            }
        }
    }

    /// Resolve the authentication key based on the current auth method.
    /// Synchronous: blocks the egui update loop while the password dialog or
    /// Touch ID prompt is open. A security key is never asked here: it waits
    /// for a touch with nothing on screen, so `get_fido2_dek` asks it on a
    /// worker.
    pub(crate) fn resolve_auth_key(&self, purpose: &str) -> Result<AuthKey, String> {
        match &self.auth_method {
            Some(AuthMethod::Password) => qpv2_core::pinentry::prompt_password(
                &format!("Enter your wallet password to {}.", purpose),
                "Password:",
            )
            .map(AuthKey::Password),
            Some(AuthMethod::Keychain) => {
                keychain::retrieve_key(self.wallet_id, purpose).map(AuthKey::CryptoKey)
            }
            Some(AuthMethod::Fido2 { .. }) => Err("FIDO2 key Not available.".to_string()),
            Some(AuthMethod::Trezor { .. }) => Err("Trezor key not available".to_string()),
            None => Err("No authentication method set.".to_string()),
        }
    }

    pub(crate) fn create_singlesig_account(&mut self) {
        match &self.auth_method {
            Some(AuthMethod::Trezor { .. }) => {
                self.start_create_hw_wallet_account();
                return;
            }
            // A security key waits for a touch, so it runs on a worker; the
            // password and Touch ID dialogs stay inline, as in wallet creation.
            Some(AuthMethod::Fido2 { credential_id }) => {
                let credential_id = credential_id.clone();
                self.start_create_fido2_wallet_account(credential_id);
                return;
            }
            _ => {}
        }

        let auth = match self.resolve_auth_key("create a new account") {
            Ok(a) => a,
            Err(e) => {
                tracing::error!("{}", e);
                self.status = Status::Error(e);
                return;
            }
        };

        let variant = match KeyVault::get_spx_variant(self.wallet_id) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("Failed to read wallet variant: {}", e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
                return;
            }
        };
        let vault = KeyVault::new(variant, self.wallet_id);
        match vault.gen_singlesig_account(auth, None) {
            Ok(account) => {
                tracing::info!(
                    "Account created (wallet_id={}, lock_args={}...)",
                    self.wallet_id,
                    &account.lock_args()[..8.min(account.lock_args().len())]
                );
                self.balances
                    .insert(account.lock_args().to_string(), Some(0));
                self.spendable_balances
                    .insert(account.lock_args().to_string(), Some(0));
                // A wallet's first account may hold history: an import whose
                // first account failed opens empty, and this makes it.
                let start = if self.accounts.is_empty() {
                    StartingBlock::Detect
                } else {
                    StartingBlock::Tip
                };
                self.register_lock_scripts_with_light_client(
                    &[account.lock_args().to_string()],
                    start,
                );
                self.accounts.push(account);
                self.refresh_wallet_cache();
                self.status = Status::Info("New account created!".to_string());
            }
            Err(e) => {
                let msg = format!("Failed to create account: {}", e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
            }
        }
    }

    /// Shows the seed phrase on a password or Touch ID wallet: asks for the
    /// key now, decrypts the phrase, then opens the secure dialog.
    pub(crate) fn export_seed_phrase(&mut self) {
        if self.seed_export_dialog_done_rx.is_some() {
            return;
        }
        let auth = match self.resolve_auth_key("export the seed phrase") {
            Ok(a) => a,
            Err(e) => {
                tracing::error!("{}", e);
                self.status = Status::Error(e);
                return;
            }
        };
        match get_exported_seed_phrase(self.wallet_id, auth) {
            Ok(phrase) => self.show_seed_phrase_dialog(phrase),
            Err(e) => {
                tracing::error!("{}", e);
                self.status = Status::Error(e);
            }
        }
    }

    /// Opens the secure dialog showing `phrase`.
    pub(crate) fn show_seed_phrase_dialog(&mut self, phrase: SecureString) {
        let wallet_id = self.wallet_id;
        let (tx, rx) = std::sync::mpsc::channel();
        self.seed_export_dialog_done_rx = Some(rx);

        // `phrase` moves into the thread, one owner throughout, and is wiped
        // there when the dialog closes. Only the outcome comes back.
        std::thread::spawn(move || {
            let result = qpv2_core::pinentry::show_seed_phrase(&phrase);
            if result.is_ok() {
                tracing::info!("Seed phrase exported (wallet_id={})", wallet_id);
            }
            let _ = tx.send(result);
        });
    }

    /// Why `choice` can't be used for a new wallet now, when it needs a
    /// device that isn't plugged in. The create / import form asks this when
    /// the user picks how the wallet unlocks. The device is only used once
    /// the form's last button is pressed, so without the check a missing one
    /// would be reported after the user had filled in the form for nothing.
    ///
    /// Each device's crate says whether it is there, by a check and not a
    /// connect: a connect would start the pairing or the touch the create is
    /// for. A device that is there but busy passes, and is left for the
    /// create itself to report.
    pub(crate) fn missing_device(choice: AuthChoice) -> Option<String> {
        match choice {
            // The message a failed connect gives; see `with_trezor`.
            AuthChoice::Trezor => trezor_connect::ensure_connected()
                .err()
                .map(|e| format!("Could not connect to Trezor: {}", e)),
            AuthChoice::Fido2 => keychain::fido2::ensure_connected().err(),
            AuthChoice::Keychain | AuthChoice::Password => None,
        }
    }

    /// True while a Trezor connect or a security-key setup started from the
    /// create / import form waits on its device. The form stays open and
    /// locked meanwhile.
    pub(crate) fn external_wallet_setup_in_flight(&self) -> bool {
        self.trezor_connect_rx.is_some() || self.fido2_connect_rx.is_some()
    }

    /// True while a Trezor or security-key task runs in the background and
    /// the user has to act on the device. The user stays where they are
    /// meanwhile: LOCK, tab switching, wallet switching and New Wallet are
    /// blocked. Leaving would hide the line saying what to do on the device,
    /// and switching or deleting the open wallet would drop the task while
    /// its worker still holds the device.
    ///
    /// A device wallet's transaction goes to the device from the review panel,
    /// which opens the moment its build ends (`poll_transaction_build`), so the
    /// build counts too. A move made during the build would otherwise be locked
    /// in when the device starts waiting, away from the screen that started the
    /// transaction.
    pub(crate) fn device_task_in_flight(&self) -> bool {
        let non_blocking_signer = matches!(
            self.auth_method,
            Some(AuthMethod::Trezor { .. } | AuthMethod::Fido2 { .. })
        );
        self.trezor_operation_in_flight()
            || self.fido2_operation_in_flight()
            || (non_blocking_signer && self.transaction_build_rx.is_some())
    }

    /// Create a multisig account from the modal form state.
    pub(crate) fn create_multisig_account(&mut self) {
        // The row order is the signers' order.
        let signers: Vec<qpv2_core::types::Signer> = match self
            .multisig_signers
            .iter()
            .enumerate()
            .map(|(i, (hex, variant))| {
                u8::try_from(i)
                    .map_err(|_| "A multisig takes at most 255 signers.".to_string())
                    .and_then(|index| {
                        hex::decode(hex.trim())
                            .map_err(|e| format!("Invalid pubkey hex: {}", e))
                            .and_then(|pubkey| {
                                qpv2_core::types::Signer::new(index, *variant, pubkey)
                            })
                    })
                    // Numbered as the dialog's rows are.
                    .map_err(|e| format!("S{}: {}", i + 1, e))
            })
            .collect::<Result<Vec<_>, String>>()
        {
            Ok(v) => v,
            Err(e) => {
                self.status = Status::Error(e);
                return;
            }
        };

        match KeyVault::gen_multisig_account(
            self.wallet_id,
            signers,
            self.multisig_threshold,
            self.multisig_required_first_n,
        ) {
            Ok(account) => {
                tracing::info!(
                    "Multisig account created (wallet_id={}, lock_args={}...)",
                    self.wallet_id,
                    &account.lock_args()[..8.min(account.lock_args().len())]
                );
                self.balances
                    .insert(account.lock_args().to_string(), Some(0));
                self.spendable_balances
                    .insert(account.lock_args().to_string(), Some(0));
                self.register_lock_scripts_with_light_client(
                    &[account.lock_args().to_string()],
                    StartingBlock::Tip,
                );
                self.accounts.push(account);
                self.refresh_wallet_cache();
                self.status = Status::Info("Multisig account created!".to_string());
            }
            Err(e) => {
                let msg = format!("Failed to create multisig account: {}", e);
                tracing::error!("{}", msg);
                self.status = Status::Error(msg);
            }
        }
    }
}

/// Decrypts the wallet's seed phrase with the wallet key `auth`. Touches no
/// UI state, so it can run on a worker.
fn get_exported_seed_phrase(wallet_id: u32, auth: AuthKey) -> Result<SecureString, String> {
    let variant = KeyVault::get_spx_variant(wallet_id)
        .map_err(|e| format!("Failed to read wallet variant: {}", e))?;
    KeyVault::new(variant, wallet_id)
        .export_seed_phrase(auth)
        .map_err(|e| format!("Failed to export seed phrase: {}", e))
}

// ── Last-wallet persistence ──

const LAST_WALLET_FILE: &str = "last_wallet.json";

pub(crate) fn save_last_wallet_id(wallet_id: u32) {
    if let Ok(dir) = qpv2_core::db::get_data_dir() {
        let path = dir.join(LAST_WALLET_FILE);
        let json = format!("{{\"wallet_id\":{}}}", wallet_id);
        let _ = std::fs::write(path, json);
    }
}

pub(crate) fn load_last_wallet_id() -> Option<u32> {
    let dir = qpv2_core::db::get_data_dir().ok()?;
    let path = dir.join(LAST_WALLET_FILE);
    let data = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&data).ok()?;
    v.get("wallet_id")?.as_u64().map(|id| id as u32)
}

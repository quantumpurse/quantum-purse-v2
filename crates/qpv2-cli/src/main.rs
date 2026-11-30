use clap::{Parser, Subcommand};
use qpv2_core::types::{AuthKey, AuthMethod, SingleSigConvention, SpxVariant};
use qpv2_core::KeyVault;
use qpv2_core::SecureString;
use rpassword::read_password;
use std::fs;
use std::io::{self, IsTerminal};

#[derive(Parser)]
#[command(name = "qp", version)]
#[command(about = "A SPHINCS+-based key management CLI with integrated CKB blockchain address resolution.", long_about = None)]
#[command(
    after_help = "When the output is piped or redirected, a result is printed as its bare value, without its label."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// The `--wallet` argument: the wallet a command works in. Every command
/// outside the `wallet` group takes it; the `wallet` commands act on a
/// wallet itself, so they take its name as a plain argument instead.
#[derive(clap::Args)]
struct WalletArg {
    /// Wallet to use, by name. Optional when only one wallet exists
    #[arg(long = "wallet", global = true)]
    name: Option<String>,
}

/// The `--account` argument: the account a command acts on. One definition,
/// so every command names and describes it the same way.
#[derive(clap::Args)]
struct AccountArg {
    /// Account to use, by its lock args (from `account list`)
    #[arg(long = "account", value_name = "ACCOUNT")]
    lock_args: String,
}

#[derive(Subcommand)]
enum Commands {
    /// Wallet operations (create/import/export/delete/list/rename)
    Wallet {
        #[command(subcommand)]
        command: WalletCommands,
    },
    /// Account operations (new/new-multisig/list/preview)
    Account {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(subcommand)]
        command: AccountCommands,
    },
    /// Send CKB from an account (single-sig or 1-of-1 multisig)
    Transfer {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(flatten)]
        account: AccountArg,
        /// Recipient CKB address (bech32m)
        #[arg(short, long)]
        to: String,
        /// Amount in CKB (decimal, e.g. 100.5)
        #[arg(short, long)]
        amount: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
        /// Network: mainnet or testnet
        #[arg(long, default_value = "testnet")]
        network: String,
        /// CKB RPC URL (overrides the default for the chosen network)
        #[arg(long)]
        rpc_url: Option<String>,
    },
    /// NervosDAO operations (single-sig)
    Dao {
        #[command(flatten)]
        wallet: WalletArg,
        /// Network: mainnet or testnet
        #[arg(long, default_value = "testnet")]
        network: String,
        /// CKB RPC URL (overrides the default for the chosen network)
        #[arg(long)]
        rpc_url: Option<String>,
        #[command(subcommand)]
        command: DaoCommands,
    },
    /// Multisig transaction operations (build, sign, submit)
    #[command(visible_alias = "msig")]
    Multisig {
        #[command(flatten)]
        wallet: WalletArg,
        /// Network: mainnet or testnet
        #[arg(long, default_value = "testnet")]
        network: String,
        /// CKB RPC URL (overrides the default for the chosen network)
        #[arg(long)]
        rpc_url: Option<String>,
        #[command(subcommand)]
        command: MsigCommands,
    },
    /// Developer tools: raw signing and verifying, and CKB transaction messages
    Util {
        #[command(subcommand)]
        command: UtilCommands,
    },
}

#[derive(Subcommand)]
enum WalletCommands {
    /// Create a new wallet by generating a seed
    Create {
        /// Name for the new wallet. Without it, a name is generated
        name: Option<String>,
        /// SPHINCS+ variant (Sha2128F, Sha2128S, Sha2192F, Sha2192S, Sha2256F, Sha2256S, Shake128F, Shake128S, Shake192F, Shake192S, Shake256F, Shake256S)
        #[arg(short, long)]
        variant: String,
        /// Use platform credential store (Touch ID on macOS, TPM + PIN on Windows and Linux)
        #[arg(long)]
        keychain: bool,
        /// Use a FIDO2 security key with hmac-secret extension
        #[arg(long)]
        fido2: bool,
        /// Use a Trezor: the device keeps the seed, and `account new` adds
        /// accounts from it
        #[arg(long)]
        trezor: bool,
    },
    /// Create a wallet from an existing seed phrase
    Import {
        /// Name for the new wallet. Without it, a name is generated
        name: Option<String>,

        /// SPHINCS+ variant
        #[arg(short, long)]
        variant: String,

        /// File holding the seed phrase. Without it, the phrase is asked for
        #[arg(short, long)]
        seed_file: Option<String>,

        /// Use platform credential store (Touch ID on macOS, TPM + PIN on Windows and Linux)
        #[arg(long)]
        keychain: bool,

        /// Use a FIDO2 security key with hmac-secret extension
        #[arg(long)]
        fido2: bool,

        /// Import from the Quantum Purse v1 wallet (uses its legacy address format)
        #[arg(long)]
        v1: bool,
    },
    /// Show a wallet's seed phrase, or save it to a file
    Export {
        /// The wallet to export. Optional when only one wallet exists
        name: Option<String>,
        /// File to save the seed phrase to. Without it, the phrase is printed
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Delete a wallet and all its data
    Delete {
        /// The wallet to delete
        name: String,
    },
    /// List all wallets
    List,
    /// Rename a wallet
    Rename {
        /// The wallet to rename
        name: String,
        /// Its new name
        new_name: String,
    },
}

#[derive(Subcommand)]
enum AccountCommands {
    /// Generate a new SPHINCS+ account
    New {
        /// Network: mainnet or testnet. Used only by a Trezor wallet, whose
        /// device shows the new account's address on its screen
        #[arg(long, default_value = "testnet")]
        network: String,
    },
    /// Create a multisig account from its signers, your own key included
    NewMultisig {
        /// Threshold: minimum signatures required (M in M-of-N)
        #[arg(short = 'm', long)]
        threshold: u8,
        /// Required first N signers that must always sign (0 = no mandatory signers)
        #[arg(short = 'r', long, default_value = "0")]
        required_first_n: u8,
        /// One signer as "variant:hex_pubkey" (e.g. "Sha2256S:abcd..."), your own key
        /// included as `account list` prints it. Repeat the flag for each signer; the
        /// order of the flags is the signers' order, and the first R of them must always sign
        #[arg(short, long)]
        signer: Vec<String>,
    },
    /// List all SPHINCS+ accounts
    List,
    /// Show the accounts at the given positions, without creating them (for discovery)
    Preview {
        /// Start index
        #[arg(short, long)]
        start: u32,
        /// Count
        #[arg(short, long)]
        count: u32,
    },
}

#[derive(Subcommand)]
enum UtilCommands {
    /// Sign any message with an account's key: a raw SPHINCS+ signature, for use outside CKB
    ///
    /// Prints the signature, then the public key, one per line.
    Sign {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(flatten)]
        account: AccountArg,
        /// Message to sign (hex-encoded)
        #[arg(short, long)]
        message: String,
    },
    /// Verify raw SPHINCS+ signature
    Verify {
        /// SPHINCS+ variant (Sha2128F, Sha2128S, Sha2192F, Sha2192S, Sha2256F, Sha2256S, Shake128F, Shake128S, Shake192F, Shake192S, Shake256F, Shake256S)
        #[arg(short, long)]
        variant: String,
        /// Public key (hex-encoded)
        #[arg(short, long)]
        public_key: String,
        /// Message to verify (hex-encoded)
        #[arg(short, long)]
        message: String,
        /// Signature to verify (hex-encoded)
        #[arg(short, long)]
        signature: String,
    },
    /// Sign a CKB transaction message: a signature in the form the CKB lock script expects
    CkbSign {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(flatten)]
        account: AccountArg,
        /// Message to sign (hex-encoded)
        #[arg(short, long)]
        message: String,
    },
    /// Get the CKB transaction message hash of a mock transaction
    TxMessage {
        /// Path to the serialized mock transaction file
        file: String,
    },
}

#[derive(Subcommand)]
enum DaoCommands {
    /// List deposited and prepared DAO cells
    List {
        /// Account to list, by its lock args (from `account list`). Without it, lists for all accounts
        #[arg(long = "account", value_name = "ACCOUNT")]
        lock_args: Option<String>,
    },
    /// Deposit CKB into NervosDAO
    Deposit {
        #[command(flatten)]
        account: AccountArg,
        /// Amount in CKB (decimal, e.g. 100.5)
        #[arg(short, long)]
        amount: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
    },
    /// Prepare a DAO withdrawal (phase 1)
    Prepare {
        #[command(flatten)]
        account: AccountArg,
        /// The deposit cell, as `dao list` prints it: <tx-hash>:<index>
        #[arg(long)]
        cell: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
    },
    /// Complete a DAO withdrawal (phase 2)
    Withdraw {
        #[command(flatten)]
        account: AccountArg,
        /// The prepared cell, as `dao list` prints it: <tx-hash>:<index>
        #[arg(long)]
        cell: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
    },
}

#[derive(Subcommand)]
enum MsigCommands {
    /// Build an unsigned transfer and output a signing request
    BuildTransfer {
        #[command(flatten)]
        account: AccountArg,
        /// Recipient CKB address (bech32m)
        #[arg(short, long)]
        to: String,
        /// Amount in CKB (decimal, e.g. 100.5)
        #[arg(short, long)]
        amount: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
        /// Output file for the signing request JSON
        #[arg(short, long, default_value = "signing_request.json")]
        output: String,
    },
    /// Build an unsigned DAO deposit and output a signing request
    BuildDeposit {
        #[command(flatten)]
        account: AccountArg,
        /// Amount in CKB (decimal, e.g. 100.5)
        #[arg(short, long)]
        amount: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
        /// Output file for the signing request JSON
        #[arg(short, long, default_value = "signing_request.json")]
        output: String,
    },
    /// Build an unsigned DAO prepare (phase 1) and output a signing request
    BuildPrepare {
        #[command(flatten)]
        account: AccountArg,
        /// The deposit cell, as `dao list` prints it: <tx-hash>:<index>
        #[arg(long)]
        cell: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
        /// Output file for the signing request JSON
        #[arg(short, long, default_value = "signing_request.json")]
        output: String,
    },
    /// Build an unsigned DAO withdraw (phase 2) and output a signing request
    BuildWithdraw {
        #[command(flatten)]
        account: AccountArg,
        /// The prepared cell, as `dao list` prints it: <tx-hash>:<index>
        #[arg(long)]
        cell: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(short, long, default_value = "1000")]
        fee_rate: u64,
        /// Output file for the signing request JSON
        #[arg(short, long, default_value = "signing_request.json")]
        output: String,
    },
    /// Co-sign a signing request file with this wallet's keys
    Sign {
        /// Path to the signing request JSON file
        #[arg(short, long)]
        request: String,
        /// Output file for the signing response JSON. A wallet holding several
        /// of the request's keys signs with each; all the signatures go in
        /// this one file
        #[arg(short, long, default_value = "signing_response.json")]
        output: String,
    },
    /// Assemble co-signer responses and submit the signed transaction
    Submit {
        /// Path to the signing request JSON file
        #[arg(short = 'q', long)]
        request: String,
        /// Path to one signing response JSON file. Repeat the flag for each response
        #[arg(short, long)]
        response: Vec<String>,
    },
}

fn parse_variant(variant_str: &str) -> Result<SpxVariant, String> {
    match variant_str.to_lowercase().as_str() {
        "sha2128f" => Ok(SpxVariant::Sha2128F),
        "sha2128s" => Ok(SpxVariant::Sha2128S),
        "sha2192f" => Ok(SpxVariant::Sha2192F),
        "sha2192s" => Ok(SpxVariant::Sha2192S),
        "sha2256f" => Ok(SpxVariant::Sha2256F),
        "sha2256s" => Ok(SpxVariant::Sha2256S),
        "shake128f" => Ok(SpxVariant::Shake128F),
        "shake128s" => Ok(SpxVariant::Shake128S),
        "shake192f" => Ok(SpxVariant::Shake192F),
        "shake192s" => Ok(SpxVariant::Shake192S),
        "shake256f" => Ok(SpxVariant::Shake256F),
        "shake256s" => Ok(SpxVariant::Shake256S),
        _ => Err(format!("Invalid variant: {}", variant_str)),
    }
}

/// Asks on standard error, so the prompt stays on screen when the output is
/// redirected; standard error isn't buffered, so it shows before the read.
fn prompt_for_input(prompt: &str) -> Result<SecureString, String> {
    eprint!("{}", prompt);
    let input = read_password().map_err(|e| e.to_string())?;
    let result = SecureString::from_utf8(input.into_bytes())?;
    Ok(result)
}

fn resolve_auth_key(wallet_id: u32, purpose: &str) -> Result<AuthKey, String> {
    let wallet_info = KeyVault::get_meta(wallet_id)?;
    match wallet_info.auth_method {
        AuthMethod::Password => {
            let password =
                prompt_for_input(&format!("Enter your wallet password to {}: ", purpose))?;
            Ok(AuthKey::Password(password))
        }
        AuthMethod::Keychain => {
            eprintln!("Authenticate with {}...", keychain::short_name());
            let key = keychain::retrieve_key(wallet_id, purpose)?;
            Ok(AuthKey::CryptoKey(key))
        }
        AuthMethod::Fido2 { ref credential_id } => {
            let cred_bytes =
                hex::decode(credential_id).map_err(|e| format!("Invalid credential ID: {}", e))?;
            let verification = fido2_verification(purpose)?;
            fido2_cue(&verification, "Unlocking the wallet");
            let hmac_output = keychain::fido2::authenticate(&cred_bytes, &verification)?;
            let key = qpv2_core::utilities::derive_vault_enc_key(&hmac_output)?;
            Ok(AuthKey::CryptoKey(key))
        }
        AuthMethod::Trezor { .. } => Err("Trezor key not available.".to_string()),
    }
}

/// Creates the wallet's first account right after its seed is stored, as the
/// app does, and prints it. The wallet already exists if this fails, so the
/// error says how to retry.
fn create_first_account(vault: &KeyVault, auth: AuthKey) -> Result<(), String> {
    let account = vault.gen_singlesig_account(auth, None).map_err(|e| {
        format!(
            "The wallet was created, but its first account failed: {}. Run 'account new' to retry.",
            e.trim_end_matches('.')
        )
    })?;
    eprintln!("✓ First account created");
    print_result(
        "Identifier(CKB quantum lock script args)",
        &account.lock_args,
    );
    Ok(())
}

/// Returns the key the seed was encrypted with, for the first account.
fn init_with_keychain(vault: &KeyVault, name: &str) -> Result<AuthKey, String> {
    let key = qpv2_core::utilities::get_random_bytes(32)
        .map_err(|e| format!("Failed to generate key: {}", e))?;
    keychain::store_key(vault.wallet_id, &key)?;
    if let Err(e) = vault.generate_master_seed(
        AuthKey::CryptoKey(key.clone()),
        AuthMethod::Keychain,
        name,
        false,
    ) {
        let _ = keychain::delete_key(vault.wallet_id);
        return Err(e);
    }
    Ok(AuthKey::CryptoKey(key))
}

// All wallets are imported as single-sig wallet by default.
/// Returns the key the seed was encrypted with, for the first account.
fn import_with_keychain(
    vault: &KeyVault,
    seed_phrase: SecureString,
    name: &str,
    single_sig_convention: SingleSigConvention,
) -> Result<AuthKey, String> {
    let key = qpv2_core::utilities::get_random_bytes(32)
        .map_err(|e| format!("Failed to generate key: {}", e))?;
    keychain::store_key(vault.wallet_id, &key)?;
    if let Err(e) = vault.import_seed_phrase(
        seed_phrase,
        AuthKey::CryptoKey(key.clone()),
        AuthMethod::Keychain,
        name,
        single_sig_convention,
        false,
    ) {
        let _ = keychain::delete_key(vault.wallet_id);
        return Err(e);
    }
    Ok(AuthKey::CryptoKey(key))
}

/// Asks the connected security key how it verifies its user, and prompts for
/// the key's PIN only when the key wants one from this host.
fn fido2_verification(purpose: &str) -> Result<keychain::fido2::Verification, String> {
    if !keychain::fido2::needs_host_pin()? {
        return Ok(keychain::fido2::Verification::OnDevice);
    }
    let pin = prompt_for_input(&format!("Enter your security key PIN to {}: ", purpose))?;
    Ok(keychain::fido2::Verification::OnHost(pin))
}

/// Printed before each request to the key: every one needs its own touch or
/// on-device confirm, and creating a wallet makes two.
fn fido2_cue(verification: &keychain::fido2::Verification, step: &str) {
    match verification {
        keychain::fido2::Verification::OnDevice => {
            device_cue(&format!("{} — confirm on your security key...", step))
        }
        keychain::fido2::Verification::OnHost(_) => {
            device_cue(&format!("{} — touch your security key...", step))
        }
    }
}

/// Prints a line asking the user to act on a device (a security key or a
/// Trezor), in yellow so it stands out from the progress lines around it.
/// Plain when standard error is not a terminal or `NO_COLOR` is set, and on
/// Windows, whose classic console prints the colour codes as text unless a
/// program switches them on.
fn device_cue(text: &str) {
    if cfg!(not(windows)) && io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        eprintln!("\x1b[33m{}\x1b[0m", text);
    } else {
        eprintln!("{}", text);
    }
}

/// Prints one result of a command. On a terminal it carries its label, for
/// the person reading it. Piped or redirected it is the bare value, so a
/// script can use it as it is.
///
/// The label is not sent to standard error instead: with the output piped,
/// it would be left on screen with nothing after it.
fn print_result(label: &str, value: impl std::fmt::Display) {
    if io::stdout().is_terminal() {
        println!("{}: {}", label, value);
    } else {
        println!("{}", value);
    }
}

/// Returns the key the seed was encrypted with, for the first account.
fn init_with_fido2(vault: &KeyVault, name: &str) -> Result<AuthKey, String> {
    let verification = fido2_verification("register a new credential")?;
    fido2_cue(&verification, "Registering credential");
    let credential = keychain::fido2::register(&verification, name)?;
    let credential_id = hex::encode(&credential.credential_id);

    fido2_cue(&verification, "Deriving encryption key");
    let hmac_output = keychain::fido2::authenticate(&credential.credential_id, &verification)?;
    let key = qpv2_core::utilities::derive_vault_enc_key(&hmac_output)?;

    let auth_method = AuthMethod::Fido2 { credential_id };
    vault.generate_master_seed(AuthKey::CryptoKey(key.clone()), auth_method, name, false)?;
    Ok(AuthKey::CryptoKey(key))
}

/// Creates a Trezor wallet. The device keeps the seed, so only the wallet
/// record is written, with no account yet, unlike the other `init`s:
/// `account new` adds the first one from the device.
/// Connecting first names the device's model and pairs it if needed.
fn init_with_trezor(wallet_id: u32, name: &str, variant: SpxVariant) -> Result<(), String> {
    // Connecting can wait on the device: its PIN, a "Connect?" confirm, or a
    // pairing code to type here. Say where to look, as the app does.
    device_cue("Follow the instructions on your Trezor's screen...");
    let device = trezor_connect::open(&mut trezor_connect::StdinPairing)
        .map_err(|e| format!("Could not connect to Trezor: {}", e))?;
    KeyVault::add_hw_watch_only_wallet(
        wallet_id,
        name,
        variant,
        &device.model(),
        trezor_connect::TREZOR_CONVENTION,
        Vec::new(),
    )
}

// All wallets are imported as single-sig wallet by default.
/// Returns the key the seed was encrypted with, for the first account.
fn import_with_fido2(
    vault: &KeyVault,
    seed_phrase: SecureString,
    name: &str,
    single_sig_convention: SingleSigConvention,
) -> Result<AuthKey, String> {
    let verification = fido2_verification("register a new credential")?;
    fido2_cue(&verification, "Registering credential");
    let credential = keychain::fido2::register(&verification, name)?;
    let credential_id = hex::encode(&credential.credential_id);

    fido2_cue(&verification, "Deriving encryption key");
    let hmac_output = keychain::fido2::authenticate(&credential.credential_id, &verification)?;
    let key = qpv2_core::utilities::derive_vault_enc_key(&hmac_output)?;

    let auth_method = AuthMethod::Fido2 { credential_id };
    vault.import_seed_phrase(
        seed_phrase,
        AuthKey::CryptoKey(key.clone()),
        auth_method,
        name,
        single_sig_convention,
        false,
    )?;
    Ok(AuthKey::CryptoKey(key))
}

/// Finds an existing wallet by name. Auto-selects if only one wallet exists.
fn find_wallet(wallet_name: &Option<String>) -> Result<(u32, String), String> {
    let wallets = KeyVault::list_wallets()?;
    if let Some(name) = wallet_name {
        let entry = wallets
            .into_iter()
            .find(|w| w.name == *name)
            .ok_or_else(|| format!("Wallet '{}' not found.", name))?;
        Ok((entry.id, entry.name))
    } else if wallets.len() == 1 {
        let entry = wallets.into_iter().next().unwrap();
        Ok((entry.id, entry.name))
    } else if wallets.is_empty() {
        Err("No wallet found. Run 'wallet create' first.".to_string())
    } else {
        Err(
            "Multiple wallets exist. Name the one to use: --wallet <name>, or the name itself in a wallet command. Run 'wallet list' to see all wallets."
                .to_string(),
        )
    }
}

/// The message of a refused wallet name. The core reports it as a database
/// error, but the fault is in the name the user gave, so its "Database
/// error" prefix is left out.
fn name_error(e: qpv2_core::db::errors::KeyVaultDBError) -> String {
    match e {
        qpv2_core::db::errors::KeyVaultDBError::DatabaseError(message) => message,
        other => other.to_string(),
    }
}

/// Validates a wallet name for creation and returns the next available ID.
fn prepare_new_wallet(wallet_name: &Option<String>) -> Result<(u32, String), String> {
    let name = match wallet_name {
        Some(n) => n.clone(),
        None => names::Generator::default()
            .next()
            .unwrap_or_else(|| "wallet".to_string()),
    };
    qpv2_core::db::wallets::validate_wallet_name(&name, None).map_err(name_error)?;
    let id = qpv2_core::db::wallets::next_wallet_id().map_err(|e| e.to_string())?;
    Ok((id, name))
}

fn lock_args_to_address(lock_args: &str, is_mainnet: bool) -> Result<ckb_sdk::Address, String> {
    use ckb_sdk::{Address, AddressPayload, NetworkType};
    use ckb_types::bytes::Bytes;
    use qpv2_core::constants::{
        CKB_MAINNET_CODE_HASH, CKB_MAINNET_HASH_TYPE, CKB_TESTNET_CODE_HASH, CKB_TESTNET_HASH_TYPE,
    };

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

fn make_qp_client(network: &str, rpc_url: &Option<String>) -> Result<ckb_node::QpClient, String> {
    let net = match network {
        "mainnet" => ckb_node::NetworkType::Mainnet,
        "testnet" => ckb_node::NetworkType::Testnet,
        _ => {
            return Err(format!(
                "Invalid network '{}'. Use 'mainnet' or 'testnet'.",
                network
            ))
        }
    };

    let url = match rpc_url {
        Some(u) => u.clone(),
        None => ckb_node::NodeConfig::default_rpc_url_for(ckb_node::NodeType::PublicRpc, net)
            .to_string(),
    };

    let config = ckb_node::NodeConfig {
        node_type: ckb_node::NodeType::PublicRpc,
        network: net,
        binary_path: None,
        rpc_url: url,
        data_dir: qpv2_core::db::get_data_dir()
            .map_err(|e| e.to_string())?
            .join("node"),
    };

    Ok(ckb_node::QpClient::new(config))
}

/// Splits a cell reference written as `dao list` prints it,
/// `<tx-hash>:<index>`, so it can be pasted from there.
fn parse_cell(cell: &str) -> Result<(&str, u32), String> {
    let (tx_hash, index) = cell.rsplit_once(':').ok_or_else(|| {
        format!(
            "Invalid cell '{}'. Expected <tx-hash>:<index>, as `dao list` prints it.",
            cell
        )
    })?;
    let index = index.parse::<u32>().map_err(|_| {
        format!(
            "Invalid cell '{}'. Its index '{}' is not a number.",
            cell, index
        )
    })?;
    Ok((tx_hash, index))
}

fn parse_out_point(tx_hash: &str, index: u32) -> Result<ckb_types::packed::OutPoint, String> {
    use std::str::FromStr;
    let hash = ckb_types::H256::from_str(tx_hash.trim_start_matches("0x"))
        .map_err(|e| format!("Invalid tx hash: {}", e))?;
    let json_out_point = ckb_jsonrpc_types::OutPoint {
        tx_hash: hash,
        index: ckb_jsonrpc_types::Uint32::from(index),
    };
    Ok(json_out_point.into())
}

fn handle_dao_list(
    wallet_id: u32,
    lock_args: &Option<String>,
    network: &str,
    rpc_url: &Option<String>,
) -> Result<(), String> {
    let qp_client = make_qp_client(network, rpc_url)?;
    let is_mainnet = qp_client.is_mainnet();

    let accounts: Vec<qpv2_core::types::SphincsPlusAccount> = if let Some(la) = lock_args {
        let acct = KeyVault::get_account(wallet_id, la)?
            .ok_or_else(|| format!("Account with lock_args '{}' not found.", la))?;
        vec![acct]
    } else {
        KeyVault::get_all_accounts(wallet_id)?
    };

    let mut found_any = false;
    for account in &accounts {
        let address = lock_args_to_address(&account.lock_args, is_mainnet)?;
        let (deposited, prepared) = ckb_node::queries::categorize_dao_cells(&qp_client, &address)
            .map_err(|e| format!("Failed to query DAO cells: {}", e))?;

        if deposited.is_empty() && prepared.is_empty() {
            continue;
        }
        found_any = true;

        println!("Account: {}", account.lock_args);
        if !deposited.is_empty() {
            println!("  Deposited:");
            for cell in &deposited {
                use ckb_types::prelude::*;
                let tx_hash: ckb_types::H256 = cell.out_point.tx_hash().unpack();
                let idx: u32 = cell.out_point.index().unpack();
                println!(
                    "    {:#x}:{} — {} CKB (block #{})",
                    tx_hash,
                    idx,
                    cell.capacity as f64 / 1e8,
                    cell.block_number
                );
            }
        }
        if !prepared.is_empty() {
            println!("  Prepared (ready to withdraw):");
            for cell in &prepared {
                use ckb_types::prelude::*;
                let tx_hash: ckb_types::H256 = cell.out_point.tx_hash().unpack();
                let idx: u32 = cell.out_point.index().unpack();
                println!(
                    "    {:#x}:{} — {} CKB (max withdraw: {} CKB)",
                    tx_hash,
                    idx,
                    cell.capacity as f64 / 1e8,
                    cell.maximum_withdraw as f64 / 1e8
                );
            }
        }
    }

    if !found_any {
        eprintln!("No DAO cells found.");
    }

    Ok(())
}

/// How many times a send that got no answer is checked before giving up.
const SUBMIT_ATTEMPTS: u32 = 3;

/// Sends `signed_tx` and returns its hash. A send that gets no answer may
/// still have reached the node, so it is looked up by hash and sent again a
/// few times. If it stays uncertain, the result is reported as uncertain
/// with the hash, never as a failure, so the user looks it up instead of
/// paying a second time.
fn submit_transaction(
    qp_client: &ckb_node::QpClient,
    signed_tx: &ckb_types::core::TransactionView,
) -> Result<ckb_types::H256, String> {
    use ckb_node::tx_builder::SendOutcome;
    use ckb_types::prelude::*;

    let hash: ckb_types::H256 = signed_tx.hash().unpack();
    let mut outcome = ckb_node::tx_builder::send_transaction(qp_client, signed_tx);
    for _ in 0..SUBMIT_ATTEMPTS {
        let SendOutcome::Uncertain(e) = &outcome else {
            break;
        };
        eprintln!(
            "No answer from the node ({}). Checking transaction {:#x}...",
            e, hash
        );
        std::thread::sleep(ckb_node::tx_builder::SUBMIT_WAIT);
        outcome = ckb_node::tx_builder::resubmit(qp_client, signed_tx);
    }
    match outcome {
        SendOutcome::Accepted => Ok(hash),
        SendOutcome::Rejected(e) => Err(format!("Failed to send transaction: {}", e)),
        SendOutcome::Uncertain(e) => Err(format!(
            "The send result is uncertain: {}. Look up transaction {:#x} before sending again.",
            e, hash
        )),
    }
}

fn handle_dao_deposit(
    wallet_id: u32,
    lock_args: &str,
    amount: &str,
    fee_rate: u64,
    network: &str,
    rpc_url: &Option<String>,
) -> Result<(), String> {
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account with lock_args '{}' not found.", lock_args))?;
    if !account.config.is_single_sig() {
        return Err(
            "This account requires multiple signatures. Use `multisig build-deposit` instead."
                .to_string(),
        );
    }
    // Integer parsing — f64 mis-converts amounts by a shannon
    // (see BACKLOG.md).
    let capacity_sh = qpv2_core::utilities::parse_ckb_to_shannons(amount)?;
    if capacity_sh == 0 {
        return Err("Amount must be greater than zero.".to_string());
    }

    let max_witness_lock_size = account.config.max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let from_address = lock_args_to_address(lock_args, qp_client.is_mainnet())?;

    eprintln!("Building DAO deposit...");
    let unsigned_tx = ckb_node::tx_builder::QpDaoDepositBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size)
        .build_unsigned_deposit(&from_address, capacity_sh, fee_rate)
        .map_err(|e| format!("Failed to build DAO deposit: {}", e))?;

    let signed_tx = if KeyVault::is_hardware_wallet(wallet_id) {
        sign_with_trezor(&account, &qp_client, unsigned_tx)?
    } else {
        eprintln!("Fetching input cells...");
        let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
            .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

        eprintln!("Computing signing message...");
        let message = qpv2_core::utilities::compute_signing_message(&unsigned_tx, &input_cells, 0)
            .map_err(|e| format!("Failed to compute tx message: {}", e))?;

        let auth = resolve_auth_key(wallet_id, "deposit into Nervos DAO")?;
        let variant = KeyVault::get_spx_variant(wallet_id)?;
        let vault = KeyVault::new(variant, wallet_id);
        let signature_bytes = vault.ckb_sign(
            auth,
            None,
            lock_args.to_string(),
            message.as_bytes().to_vec(),
        )?;

        ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signature_bytes)
            .map_err(|e| format!("Failed to fill witness: {}", e))?
    };

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;
    print_result("DAO deposit submitted", format!("{:#x}", tx_hash));
    Ok(())
}

fn handle_dao_prepare(
    wallet_id: u32,
    lock_args: &str,
    tx_hash: &str,
    index: u32,
    fee_rate: u64,
    network: &str,
    rpc_url: &Option<String>,
) -> Result<(), String> {
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account with lock_args '{}' not found.", lock_args))?;
    if !account.config.is_single_sig() {
        return Err(
            "This account requires multiple signatures. Use `multisig build-prepare` instead."
                .to_string(),
        );
    }

    let max_witness_lock_size = account.config.max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let from_address = lock_args_to_address(lock_args, qp_client.is_mainnet())?;
    let out_point = parse_out_point(tx_hash, index)?;

    eprintln!("Building DAO prepare...");
    let unsigned_tx = ckb_node::tx_builder::QpDaoPrepareBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size)
        .build_unsigned_dao_request_withdraw(&from_address, vec![out_point], fee_rate)
        .map_err(|e| format!("Failed to build DAO prepare: {}", e))?;

    let signed_tx = if KeyVault::is_hardware_wallet(wallet_id) {
        sign_with_trezor(&account, &qp_client, unsigned_tx)?
    } else {
        eprintln!("Fetching input cells...");
        let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
            .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

        eprintln!("Computing signing message...");
        let message = qpv2_core::utilities::compute_signing_message(&unsigned_tx, &input_cells, 0)
            .map_err(|e| format!("Failed to compute tx message: {}", e))?;

        let auth = resolve_auth_key(wallet_id, "request a DAO withdrawal")?;
        let variant = KeyVault::get_spx_variant(wallet_id)?;
        let vault = KeyVault::new(variant, wallet_id);
        let signature_bytes = vault.ckb_sign(
            auth,
            None,
            lock_args.to_string(),
            message.as_bytes().to_vec(),
        )?;

        ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signature_bytes)
            .map_err(|e| format!("Failed to fill witness: {}", e))?
    };

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;
    print_result("DAO prepare submitted", format!("{:#x}", tx_hash));
    Ok(())
}

fn handle_dao_withdraw(
    wallet_id: u32,
    lock_args: &str,
    tx_hash: &str,
    index: u32,
    fee_rate: u64,
    network: &str,
    rpc_url: &Option<String>,
) -> Result<(), String> {
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account with lock_args '{}' not found.", lock_args))?;
    if !account.config.is_single_sig() {
        return Err(
            "This account requires multiple signatures. Use `multisig build-withdraw` instead."
                .to_string(),
        );
    }

    let max_witness_lock_size = account.config.max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let from_address = lock_args_to_address(lock_args, qp_client.is_mainnet())?;
    let out_point = parse_out_point(tx_hash, index)?;

    eprintln!("Building DAO withdraw...");
    let unsigned_tx = ckb_node::tx_builder::QpDaoWithdrawBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size)
        .build_unsigned_dao_withdraw(&from_address, vec![out_point], fee_rate)
        .map_err(|e| format!("Failed to build DAO withdraw: {}", e))?;

    let signed_tx = if KeyVault::is_hardware_wallet(wallet_id) {
        sign_with_trezor(&account, &qp_client, unsigned_tx)?
    } else {
        eprintln!("Fetching input cells...");
        let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
            .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

        eprintln!("Computing signing message...");
        let message = qpv2_core::utilities::compute_signing_message(&unsigned_tx, &input_cells, 0)
            .map_err(|e| format!("Failed to compute tx message: {}", e))?;

        let auth = resolve_auth_key(wallet_id, "complete the DAO withdrawal")?;
        let variant = KeyVault::get_spx_variant(wallet_id)?;
        let vault = KeyVault::new(variant, wallet_id);
        let signature_bytes = vault.ckb_sign(
            auth,
            None,
            lock_args.to_string(),
            message.as_bytes().to_vec(),
        )?;

        ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signature_bytes)
            .map_err(|e| format!("Failed to fill witness: {}", e))?
    };

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;
    print_result("DAO withdraw submitted", format!("{:#x}", tx_hash));
    Ok(())
}

fn handle_transfer(
    wallet_id: u32,
    lock_args: &str,
    to: &str,
    amount: &str,
    fee_rate: u64,
    network: &str,
    rpc_url: &Option<String>,
) -> Result<(), String> {
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account with lock_args '{}' not found.", lock_args))?;

    if !account.config.is_single_sig() {
        return Err(
            "This account requires multiple signatures. Use `multisig build-transfer` instead."
                .to_string(),
        );
    }

    // Integer parsing — f64 mis-converts amounts by a shannon
    // (see BACKLOG.md).
    let capacity_sh = qpv2_core::utilities::parse_ckb_to_shannons(amount)?;
    if capacity_sh == 0 {
        return Err("Amount must be greater than zero.".to_string());
    }

    let max_witness_lock_size = account.config.max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let is_mainnet = qp_client.is_mainnet();

    let from_address = lock_args_to_address(lock_args, is_mainnet)?;
    let to_address: ckb_sdk::Address = to
        .parse()
        .map_err(|e| format!("Invalid recipient address: {}", e))?;
    let expected_net = if is_mainnet {
        ckb_sdk::NetworkType::Mainnet
    } else {
        ckb_sdk::NetworkType::Testnet
    };
    if to_address.network() != expected_net {
        return Err("Recipient address is for the wrong network.".to_string());
    }

    eprintln!("Building transaction...");
    let builder = ckb_node::tx_builder::QpTransferBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size);
    let unsigned_tx = builder
        .build_unsigned_transfer(&from_address, &to_address, capacity_sh, fee_rate, None)
        .map_err(|e| format!("Failed to build transaction: {}", e))?;

    let signed_tx = if KeyVault::is_hardware_wallet(wallet_id) {
        sign_with_trezor(&account, &qp_client, unsigned_tx)?
    } else {
        eprintln!("Fetching input cells...");
        let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
            .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

        eprintln!("Computing signing message...");
        let message = qpv2_core::utilities::compute_signing_message(&unsigned_tx, &input_cells, 0)
            .map_err(|e| format!("Failed to compute tx message: {}", e))?;

        let auth = resolve_auth_key(wallet_id, "sign and send the transfer")?;
        let variant = KeyVault::get_spx_variant(wallet_id)?;
        let vault = KeyVault::new(variant, wallet_id);
        let signature_bytes = vault.ckb_sign(
            auth,
            None,
            lock_args.to_string(),
            message.as_bytes().to_vec(),
        )?;
        ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signature_bytes)
            .map_err(|e| format!("Failed to fill witness: {}", e))?
    };

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;

    print_result("Transaction submitted", format!("{:#x}", tx_hash));
    Ok(())
}

/// Sign a single-sig transaction (a transfer or any DAO step) with a Trezor
/// device: stream it, with its previous transactions and the chain context
/// the device checks a DAO step against, and fill the returned witness lock.
/// The same steps as the app's `delegate_trezor_sign_and_send`.
fn sign_with_trezor(
    account: &qpv2_core::types::SphincsPlusAccount,
    qp_client: &ckb_node::QpClient,
    unsigned_tx: ckb_types::core::TransactionView,
) -> Result<ckb_types::core::TransactionView, String> {
    eprintln!("Fetching previous transactions for the device...");
    let context = ckb_node::tx_builder::fetch_hardware_signing_context(qp_client, &unsigned_tx)
        .map_err(|e| format!("Failed to fetch Trezor signing context: {}", e))?;

    let variant = account.config.signers()[0].variant();
    let sign_group: Vec<u32> = (0..unsigned_tx.inputs().len() as u32).collect();

    device_cue("Confirm the transaction on your Trezor...");
    let mut device = trezor_connect::open(&mut trezor_connect::StdinPairing)
        .map_err(|e| format!("Could not connect to Trezor: {}", e))?;
    let signed = device
        .sign_tx_with_context(
            account.index,
            variant,
            qp_client.is_mainnet(),
            &unsigned_tx,
            account.config.max_witness_lock_size(),
            &context.prev_txs,
            &context.prev_tx_block_hashes,
            &context.headers,
            &sign_group,
        )
        .map_err(|e| format!("Trezor signing failed: {}", e))?;

    ckb_node::tx_builder::fill_witness(unsigned_tx, 0, signed.witness_lock)
        .map_err(|e| format!("Failed to fill witness: {}", e))
}

/// Imports a Trezor wallet's next account from the device, which derives it
/// and shows its address for confirmation. Only the public part is stored, as
/// in the app's NEW ACCOUNT.
///
/// Single-sig accounts are numbered from 0 with no gaps, so the next index is
/// their count. Multisig accounts are stored apart and don't count.
fn add_new_trezor_account(
    wallet_id: u32,
    network: &str,
) -> Result<qpv2_core::types::SphincsPlusAccount, String> {
    let is_mainnet = match network {
        "mainnet" => true,
        "testnet" => false,
        _ => {
            return Err(format!(
                "Invalid network '{}'. Use 'mainnet' or 'testnet'.",
                network
            ))
        }
    };
    let variant = KeyVault::get_spx_variant(wallet_id)?;
    let index = KeyVault::get_singlesig_lock_args(wallet_id)?.len() as u32;

    device_cue(&format!(
        "Confirm the address of account {} on your Trezor...",
        index
    ));
    let mut device = trezor_connect::open(&mut trezor_connect::StdinPairing)
        .map_err(|e| format!("Could not connect to Trezor: {}", e))?;
    let account = device
        .get_account(index, variant, is_mainnet)
        .map_err(|e| format!("Failed to import account {} from Trezor: {}", index, e))?;
    KeyVault::add_hw_watch_only_account(wallet_id, account.clone())
        .map_err(|e| format!("Failed to store account: {}", e))?;
    Ok(account)
}

/// Shared context for the multisig `build-*` CLI handlers: the wallet,
/// account selector, fee, output path, and network that every variant
/// needs. Grouping them keeps each handler's own parameter list short.
struct MsigBuildCtx<'a> {
    wallet_id: u32,
    lock_args: &'a str,
    fee_rate: u64,
    output: &'a str,
    network: &'a str,
    rpc_url: &'a Option<String>,
}

fn handle_msig_build_dao(
    ctx: &MsigBuildCtx,
    op: &str,
    amount: &str,
    tx_hash: Option<&str>,
    index: u32,
) -> Result<(), String> {
    let &MsigBuildCtx {
        wallet_id,
        lock_args,
        fee_rate,
        output,
        network,
        rpc_url,
    } = ctx;
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account with lock_args '{}' not found.", lock_args))?;

    if account.config.is_single_sig() {
        return Err(format!(
            "This is a single-sig account. Use `dao {}` instead.",
            op
        ));
    }

    let max_witness_lock_size = account.config.max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let is_mainnet = qp_client.is_mainnet();
    let from_address = lock_args_to_address(lock_args, is_mainnet)?;

    eprintln!("Building unsigned DAO {} transaction...", op);
    let unsigned_tx = match op {
        "deposit" => {
            // Integer parsing — f64 mis-converts amounts by a
            // shannon (see BACKLOG.md).
            let capacity_sh = qpv2_core::utilities::parse_ckb_to_shannons(amount)?;
            if capacity_sh == 0 {
                return Err("Amount must be greater than zero.".to_string());
            }
            ckb_node::tx_builder::QpDaoDepositBuilder::new(&qp_client)
                .with_placeholder_lock_size(max_witness_lock_size)
                .build_unsigned_deposit(&from_address, capacity_sh, fee_rate)
                .map_err(|e| format!("Failed to build DAO deposit: {}", e))?
        }
        "prepare" => {
            let out_point = parse_out_point(tx_hash.ok_or("tx_hash required for prepare")?, index)?;
            ckb_node::tx_builder::QpDaoPrepareBuilder::new(&qp_client)
                .with_placeholder_lock_size(max_witness_lock_size)
                .build_unsigned_dao_request_withdraw(&from_address, vec![out_point], fee_rate)
                .map_err(|e| format!("Failed to build DAO prepare: {}", e))?
        }
        "withdraw" => {
            let out_point =
                parse_out_point(tx_hash.ok_or("tx_hash required for withdraw")?, index)?;
            ckb_node::tx_builder::QpDaoWithdrawBuilder::new(&qp_client)
                .with_placeholder_lock_size(max_witness_lock_size)
                .build_unsigned_dao_withdraw(&from_address, vec![out_point], fee_rate)
                .map_err(|e| format!("Failed to build DAO withdraw: {}", e))?
        }
        _ => return Err(format!("Unknown DAO operation: {}", op)),
    };

    eprintln!("Fetching input cells...");
    let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
        .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

    // Only completing a DAO withdrawal needs headers.
    let headers = if op == "withdraw" {
        eprintln!("Fetching header dependencies...");
        ckb_node::tx_builder::fetch_header_deps(&qp_client, &unsigned_tx)
            .map_err(|e| format!("Failed to fetch header dependencies: {}", e))?
    } else {
        Vec::new()
    };

    let metadata = qpv2_core::types::SigningMetadata {
        from_address: from_address.to_string(),
        to_address: None,
        amount_ckb: if op == "deposit" {
            Some(amount.to_string())
        } else {
            None
        },
        tx_type: format!("DAO {}", op),
    };

    eprintln!("Computing signing message...");
    let request = qpv2_core::types::SigningRequest::new(
        &unsigned_tx,
        &input_cells,
        &account.config,
        0,
        is_mainnet,
        metadata,
        &headers,
    )
    .map_err(|e| format!("Failed to build signing request: {}", e))?;

    let json = serde_json::to_string_pretty(&request)
        .map_err(|e| format!("JSON serialization failed: {}", e))?;
    fs::write(output, &json).map_err(|e| format!("Failed to write file: {}", e))?;

    eprintln!("Signing request written to: {}", output);
    eprintln!("Message: {}", request.signing_message());
    eprintln!(
        "Requires {} of {} signatures.",
        account.config.threshold(),
        account.config.signers().len()
    );
    Ok(())
}

fn handle_msig_build_transfer(ctx: &MsigBuildCtx, to: &str, amount: &str) -> Result<(), String> {
    let &MsigBuildCtx {
        wallet_id,
        lock_args,
        fee_rate,
        output,
        network,
        rpc_url,
    } = ctx;
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account with lock_args '{}' not found.", lock_args))?;

    if account.config.is_single_sig() {
        return Err("This is a single-sig account. Use `transfer` instead.".to_string());
    }

    let max_witness_lock_size = account.config.max_witness_lock_size();

    let qp_client = make_qp_client(network, rpc_url)?;
    let is_mainnet = qp_client.is_mainnet();

    let from_address = lock_args_to_address(lock_args, is_mainnet)?;
    let to_address: ckb_sdk::Address = to
        .parse()
        .map_err(|e| format!("Invalid recipient address: {}", e))?;
    let expected_net = if is_mainnet {
        ckb_sdk::NetworkType::Mainnet
    } else {
        ckb_sdk::NetworkType::Testnet
    };
    if to_address.network() != expected_net {
        return Err("Recipient address is for the wrong network.".to_string());
    }

    // Integer parsing — f64 mis-converts amounts by a shannon
    // (see BACKLOG.md).
    let capacity_sh = qpv2_core::utilities::parse_ckb_to_shannons(amount)?;
    if capacity_sh == 0 {
        return Err("Amount must be greater than zero.".to_string());
    }

    let builder = ckb_node::tx_builder::QpTransferBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size);

    eprintln!("Building unsigned transaction...");
    let unsigned_tx = builder
        .build_unsigned_transfer(&from_address, &to_address, capacity_sh, fee_rate, None)
        .map_err(|e| format!("Failed to build transaction: {}", e))?;

    eprintln!("Fetching input cells...");
    let input_cells = ckb_node::tx_builder::fetch_input_cells(&qp_client, &unsigned_tx)
        .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

    let metadata = qpv2_core::types::SigningMetadata {
        from_address: from_address.to_string(),
        to_address: Some(to.to_string()),
        amount_ckb: Some(amount.to_string()),
        tx_type: "Transfer".to_string(),
    };

    eprintln!("Computing signing message...");
    let request = qpv2_core::types::SigningRequest::new(
        &unsigned_tx,
        &input_cells,
        &account.config,
        0,
        is_mainnet,
        metadata,
        // Only completing a DAO withdrawal needs headers.
        &[],
    )
    .map_err(|e| format!("Failed to build signing request: {}", e))?;

    let json = serde_json::to_string_pretty(&request)
        .map_err(|e| format!("JSON serialization failed: {}", e))?;
    fs::write(output, &json).map_err(|e| format!("Failed to write file: {}", e))?;

    eprintln!("Signing request written to: {}", output);
    eprintln!("Message: {}", request.signing_message());
    eprintln!(
        "Requires {} of {} signatures.",
        account.config.threshold(),
        account.config.signers().len()
    );
    Ok(())
}

fn handle_msig_sign(
    wallet_id: u32,
    request_path: &str,
    output: &str,
    network: &str,
) -> Result<(), String> {
    let is_mainnet = match network {
        "mainnet" => true,
        "testnet" => false,
        _ => {
            return Err(format!(
                "Invalid network '{}'. Use 'mainnet' or 'testnet'.",
                network
            ))
        }
    };

    let json = fs::read_to_string(request_path)
        .map_err(|e| format!("Failed to read request file: {}", e))?;
    let request: qpv2_core::types::SigningRequest =
        serde_json::from_str(&json).map_err(|e| format!("Signing request refused: {}", e))?;

    // The co-signer must know which network's coins the signature moves.
    if request.is_mainnet() != is_mainnet {
        return Err(format!(
            "Signing request refused: it is for {}, but --network is {}.",
            if request.is_mainnet() {
                "mainnet"
            } else {
                "testnet"
            },
            network
        ));
    }

    // What the transaction does, built from the transaction itself rather
    // than taken from the requester's description.
    for line in request.summary().lines() {
        eprintln!("{}: {}", line.label, line.value);
    }
    eprintln!(
        "Threshold: {}-of-{}",
        request.multisig_config().threshold(),
        request.multisig_config().signers().len()
    );

    let variant = KeyVault::get_spx_variant(wallet_id)?;
    let local_signers = KeyVault::find_local_signers(wallet_id, request.multisig_config())?;

    let message_bytes = request.signing_message().as_bytes().to_vec();
    let vault = KeyVault::new(variant, wallet_id);

    // One unlock per key this wallet holds in the request, so every
    // signature is approved on its own; all of them go in one response.
    let total = local_signers.len();
    let mut signed = Vec::with_capacity(total);
    for (i, local_signer) in local_signers.into_iter().enumerate() {
        let signer_index = usize::from(local_signer.signer.index());
        let key = if total == 1 {
            String::new()
        } else {
            format!(" (key {} of {})", i + 1, total)
        };
        eprintln!("Matched local account as S{}{}.", signer_index + 1, key);

        let auth = resolve_auth_key(wallet_id, &format!("co-sign a multisig transaction{}", key))?;
        let (signature, _pubkey) =
            vault.raw_sign(auth, None, local_signer.lock_args, message_bytes.clone())?;
        signed.push(qpv2_core::types::MsigSignature {
            signer_index,
            signature,
        });
    }

    let response = qpv2_core::types::SigningResponse {
        version: request.version(),
        signed,
        signing_message: request.signing_message().to_string(),
    };

    let response_json = serde_json::to_string_pretty(&response)
        .map_err(|e| format!("JSON serialization failed: {}", e))?;
    fs::write(output, &response_json).map_err(|e| format!("Failed to write {}: {}", output, e))?;

    eprintln!("Signing response written to: {}", output);
    Ok(())
}

fn handle_msig_submit(
    request_path: &str,
    response_paths: &[String],
    network: &str,
    rpc_url: &Option<String>,
) -> Result<(), String> {
    let req_json = fs::read_to_string(request_path)
        .map_err(|e| format!("Failed to read request file: {}", e))?;
    let request: qpv2_core::types::SigningRequest = serde_json::from_str(&req_json)
        .map_err(|e| format!("Invalid signing request JSON: {}", e))?;

    if (network == "mainnet") != request.is_mainnet() {
        return Err("Network mismatch: request was built for a different network.".to_string());
    }

    let mut signatures: Vec<qpv2_core::types::MsigSignature> = Vec::new();

    for path in response_paths {
        let resp_json = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read response file '{}': {}", path, e))?;
        let response: qpv2_core::types::SigningResponse = serde_json::from_str(&resp_json)
            .map_err(|e| format!("Invalid signing response JSON in '{}': {}", path, e))?;

        response
            .validate(&request, &signatures)
            .map_err(|e| format!("Response from '{}' refused: {}", path, e))?;

        // A response carries one signature per key its wallet holds.
        signatures.extend(response.signed);
    }

    // The core picks the M the witness uses, required signers first.
    eprintln!(
        "Assembling witness from {} collected signatures...",
        signatures.len()
    );
    let witness_lock = request
        .multisig_config()
        .assemble_multisig_witness(&signatures)
        .map_err(|e| format!("Failed to assemble witness: {}", e))?;

    let unsigned_tx = request.unsigned_tx().clone();

    let signed_tx =
        ckb_node::tx_builder::fill_witness(unsigned_tx, request.script_group_index(), witness_lock)
            .map_err(|e| format!("Failed to fill witness: {}", e))?;

    let qp_client = make_qp_client(network, rpc_url)?;

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;

    print_result("Transaction submitted", format!("{:#x}", tx_hash));
    Ok(())
}

/// Prints a failure as plain text and exits with code 1. Returning the error
/// from `main` would print it in its debug form, in quotes.
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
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
                .with_max_level(tracing::Level::INFO)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        }
    }

    let cli = Cli::parse();

    match cli.command {
        Commands::Wallet { command } => match command {
            WalletCommands::Create {
                name,
                variant,
                keychain,
                fido2,
                trezor,
            } => {
                let variant = parse_variant(&variant)?;
                if trezor && (keychain || fido2) {
                    return Err("Cannot use --trezor with --keychain or --fido2.".to_string());
                }
                let (wallet_id, name) = prepare_new_wallet(&name)?;

                // A Trezor wallet keeps no seed here, so it skips the seed steps.
                if trezor {
                    eprintln!(
                        "Initializing Trezor wallet '{}' with variant: {}",
                        name, variant
                    );
                    init_with_trezor(wallet_id, &name, variant)?;
                    eprintln!("✓ Trezor wallet created");
                    eprintln!("Run 'account new' to add its first account from the device");
                    return Ok(());
                }

                let vault = KeyVault::new(variant, wallet_id);

                eprintln!("Initializing wallet '{}' with variant: {}", name, variant);
                eprintln!(
                    "Required mnemonic words: {}",
                    variant.required_bip39_size_in_word_total()
                );

                let auth = if keychain && fido2 {
                    return Err("Cannot use both --keychain and --fido2.".to_string());
                } else if fido2 {
                    init_with_fido2(&vault, &name)?
                } else if keychain {
                    init_with_keychain(&vault, &name)?
                } else {
                    let password = prompt_for_input("Enter password: ")?;
                    let confirm = prompt_for_input("Confirm password: ")?;
                    if password != confirm {
                        return Err("Passwords do not match".to_string());
                    }

                    match qpv2_core::utilities::validate_password(&password) {
                        Ok(strength) => eprintln!("Password strength: {} bits", strength),
                        Err(e) => {
                            return Err(format!("Password validation failed: {}", e));
                        }
                    }

                    vault.generate_master_seed(
                        AuthKey::Password(password.clone()),
                        AuthMethod::Password,
                        &name,
                        false,
                    )?;
                    AuthKey::Password(password)
                };
                eprintln!("✓ Master seed generated successfully");
                eprintln!(
                    "⚠️  Make sure to backup your seed phrase using the 'wallet export' command"
                );
                create_first_account(&vault, auth)?;
            }

            WalletCommands::Import {
                name,
                variant,
                seed_file,
                keychain,
                fido2,
                v1,
            } => {
                let variant = parse_variant(&variant)?;
                let (wallet_id, name) = prepare_new_wallet(&name)?;
                let vault = KeyVault::new(variant, wallet_id);
                let single_sig_convention = SingleSigConvention::new(v1);

                let seed_phrase = if let Some(file_path) = seed_file {
                    SecureString::from_string(
                        fs::read_to_string(file_path).map_err(|e| e.to_string())?,
                    )
                } else {
                    prompt_for_input("Enter seed phrase: ")?
                };

                let auth = if keychain && fido2 {
                    return Err("Cannot use both --keychain and --fido2.".to_string());
                } else if fido2 {
                    import_with_fido2(&vault, seed_phrase, &name, single_sig_convention)?
                } else if keychain {
                    import_with_keychain(&vault, seed_phrase, &name, single_sig_convention)?
                } else {
                    let password = prompt_for_input("Enter password: ")?;
                    let confirm = prompt_for_input("Confirm password: ")?;
                    if password != confirm {
                        return Err("Passwords do not match".to_string());
                    }

                    match qpv2_core::utilities::validate_password(&password) {
                        Ok(strength) => eprintln!("Password strength: {} bits", strength),
                        Err(e) => {
                            return Err(format!("Password validation failed: {}", e));
                        }
                    }

                    vault.import_seed_phrase(
                        seed_phrase,
                        AuthKey::Password(password.clone()),
                        AuthMethod::Password,
                        &name,
                        single_sig_convention,
                        false,
                    )?;
                    AuthKey::Password(password)
                };
                eprintln!("✓ Seed phrase imported successfully");
                create_first_account(&vault, auth)?;
            }

            WalletCommands::Export { name, output } => {
                let (wallet_id, _) = find_wallet(&name)?;
                let variant = KeyVault::get_spx_variant(wallet_id)?;
                let vault = KeyVault::new(variant, wallet_id);

                let auth = resolve_auth_key(wallet_id, "export the seed phrase")?;
                let seed_phrase = vault.export_seed_phrase(auth)?;

                if let Some(output_path) = output {
                    fs::write(&output_path, &*seed_phrase).map_err(|e| e.to_string())?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&output_path, fs::Permissions::from_mode(0o600))
                            .map_err(|e| e.to_string())?;
                    }
                    eprintln!("✓ Seed phrase exported to file");
                } else {
                    // The heading is for a person at a terminal; piped or
                    // redirected, only the phrase is written.
                    if io::stdout().is_terminal() {
                        println!("Seed phrase:");
                    }
                    println!("{}", &*seed_phrase);
                }
            }

            WalletCommands::Delete { name } => {
                let (wallet_id, name) = find_wallet(&Some(name))?;
                eprint!(
                    "Are you sure you want to remove wallet '{}' and all its data? (yes/no): ",
                    name
                );

                let mut confirmation = String::new();
                io::stdin()
                    .read_line(&mut confirmation)
                    .map_err(|e| e.to_string())?;

                if confirmation.trim().to_lowercase() == "yes" {
                    let _ = keychain::delete_key(wallet_id);
                    KeyVault::remove_wallet(wallet_id)?;
                    eprintln!("✓ Wallet '{}' removed", name);
                } else {
                    eprintln!("Operation cancelled");
                }
            }

            WalletCommands::List => {
                let wallets = KeyVault::list_wallets()?;
                if wallets.is_empty() {
                    eprintln!("No wallets found. Run 'wallet create' to create one.");
                } else {
                    println!("Wallets ({}):\n", wallets.len());
                    for entry in &wallets {
                        let wallet_info = KeyVault::get_meta(entry.id)?;
                        let accounts = KeyVault::get_all_lock_args(entry.id)?;
                        let data_path =
                            qpv2_core::db::get_wallet_dir(entry.id).map_err(|e| e.to_string())?;

                        let auth_method_display = match wallet_info.auth_method {
                            AuthMethod::Password => "Password".to_string(),
                            AuthMethod::Keychain => keychain::display_name().to_string(),
                            AuthMethod::Fido2 { .. } => "FIDO2".to_string(),
                            // The model already names the device, e.g.
                            // "Trezor Safe 7".
                            AuthMethod::Trezor { ref model } => model.clone(),
                        };

                        println!("  [{}] {}", entry.id, entry.name);
                        println!("      Variant               : {}", wallet_info.spx_variant);
                        println!("      Authentication        : {}", auth_method_display);
                        println!(
                            "      Single-sig convention : {}",
                            wallet_info.single_sig_convention
                        );
                        println!("      Accounts              : {}", accounts.len());
                        println!("      Path                  : {}", data_path.display());
                        println!();
                    }
                }
            }

            WalletCommands::Rename { name, new_name } => {
                let (wallet_id, old_name) = find_wallet(&Some(name))?;
                // The core accepts a wallet's own name, so the app can save
                // an unchanged one; here it can only be a mistake.
                if new_name == old_name {
                    return Err(format!("Wallet '{}' already has that name.", old_name));
                }
                qpv2_core::db::wallets::rename_wallet(wallet_id, &new_name).map_err(name_error)?;
                eprintln!("✓ Wallet renamed from '{}' to '{}'", old_name, new_name);
            }
        },

        Commands::Account { wallet, command } => {
            let (wallet_id, _) = find_wallet(&wallet.name)?;

            match command {
                AccountCommands::New { network } => {
                    // A Trezor gives this computer no key, so the device
                    // derives the account instead, as the app's NEW ACCOUNT does.
                    let account = if KeyVault::is_hardware_wallet(wallet_id) {
                        add_new_trezor_account(wallet_id, &network)?
                    } else {
                        let variant = KeyVault::get_spx_variant(wallet_id)?;
                        let vault = KeyVault::new(variant, wallet_id);

                        let auth = resolve_auth_key(wallet_id, "create a new account")?;
                        vault.gen_singlesig_account(auth, None)?
                    };
                    eprintln!("✓ New account created");
                    print_result(
                        "Identifier(CKB quantum lock script args)",
                        &account.lock_args,
                    );
                }

                AccountCommands::NewMultisig {
                    threshold,
                    required_first_n,
                    signer,
                } => {
                    // The flags' order is the signers' order.
                    let signers: Vec<qpv2_core::types::Signer> = signer
                        .iter()
                        .enumerate()
                        .map(|(k, s)| {
                            let index = u8::try_from(k)
                                .map_err(|_| "A multisig takes at most 255 signers.".to_string())?;
                            let (var_str, hex) = s.split_once(':').ok_or_else(|| {
                                format!(
                                    "Invalid signer format '{}'. Expected 'Variant:hex_pubkey'.",
                                    s
                                )
                            })?;
                            let v = parse_variant(var_str)?;
                            let pubkey = hex::decode(hex)
                                .map_err(|e| format!("Invalid pubkey hex '{}': {}", hex, e))?;
                            qpv2_core::types::Signer::new(index, v, pubkey)
                        })
                        .collect::<Result<Vec<_>, String>>()?;

                    let account = KeyVault::gen_multisig_account(
                        wallet_id,
                        signers,
                        threshold,
                        required_first_n,
                    )?;
                    eprintln!(
                        "✓ Multisig account created ({}-of-{})",
                        account.config.threshold(),
                        account.config.signers().len()
                    );
                    print_result(
                        "Identifier(CKB quantum lock script args)",
                        &account.lock_args,
                    );
                }

                AccountCommands::List => {
                    let single = KeyVault::get_singlesig_accounts(wallet_id)?;
                    let multisig = KeyVault::get_multisig_accounts(wallet_id)?;

                    if single.is_empty() && multisig.is_empty() {
                        eprintln!(
                            "No accounts found. Run `qp account new` to generate a new SPHINCS+ account"
                        );
                    } else {
                        if !single.is_empty() {
                            println!("Single-sig ({}):", single.len());
                            println!("  Index  Account Identifier (CKB Quantum Lock Args)");
                            println!("  ─────────────────────────────────────────────────────────────────────");
                            for (idx, account) in single.iter().enumerate() {
                                let signer = &account.config.signers()[0];
                                println!("  [{}]    {}", idx, account.lock_args);
                                println!(
                                    "         Pubkey:  {}:{}",
                                    signer.variant(),
                                    hex::encode(signer.pubkey())
                                );
                            }
                        }

                        if !multisig.is_empty() {
                            println!();
                            println!("Multisig ({}):", multisig.len());
                            println!(
                                "  Index  Type       Account Identifier (CKB Quantum Lock Args)"
                            );
                            println!("  ─────────────────────────────────────────────────────────────────────");
                            for (idx, account) in multisig.iter().enumerate() {
                                let n = account.config.signers().len();
                                println!(
                                    "  [{}]    {}-of-{:<4}  {}",
                                    idx,
                                    account.config.threshold(),
                                    n,
                                    account.lock_args
                                );
                            }
                        }
                    }
                }

                AccountCommands::Preview { start, count } => {
                    let variant = KeyVault::get_spx_variant(wallet_id)?;
                    let vault = KeyVault::new(variant, wallet_id);

                    let auth = resolve_auth_key(wallet_id, "derive an account batch")?;
                    let accounts = vault.try_gen_account_batch(auth, None, start, count)?;

                    println!("Generated {} accounts:", accounts.len());
                    for (idx, lock_args) in accounts.iter().enumerate() {
                        println!("  [{}] {}", start + idx as u32, lock_args);
                    }
                }
            }
        }

        Commands::Util { command } => match command {
            UtilCommands::Sign {
                wallet,
                account: AccountArg { lock_args },
                message,
            } => {
                let (wallet_id, _) = find_wallet(&wallet.name)?;
                let variant = KeyVault::get_spx_variant(wallet_id)?;
                let vault = KeyVault::new(variant, wallet_id);

                let message_bytes = hex::decode(&message).map_err(|e| e.to_string())?;
                let auth = resolve_auth_key(wallet_id, "sign the message")?;

                let (signature, pub_key) = vault.raw_sign(auth, None, lock_args, message_bytes)?;
                print_result("Signature", hex::encode(signature));
                print_result("Public Key", hex::encode(pub_key));
            }

            UtilCommands::Verify {
                variant,
                public_key,
                message,
                signature,
            } => {
                let variant = parse_variant(&variant)?;
                let message_bytes = hex::decode(&message).map_err(|e| e.to_string())?;
                let public_key_bytes = hex::decode(&public_key).map_err(|e| e.to_string())?;
                let signature_bytes = hex::decode(&signature).map_err(|e| e.to_string())?;

                let is_valid = KeyVault::raw_verify(
                    variant,
                    &public_key_bytes,
                    &message_bytes,
                    &signature_bytes,
                )?;
                // An invalid signature is a failure, not a result: scripts check
                // the exit code, and a zero would let them carry on.
                if !is_valid {
                    return Err("The signature is invalid.".to_string());
                }
                eprintln!("✓ Signature is valid");
            }

            UtilCommands::CkbSign {
                wallet,
                account: AccountArg { lock_args },
                message,
            } => {
                let (wallet_id, _) = find_wallet(&wallet.name)?;
                let variant = KeyVault::get_spx_variant(wallet_id)?;
                let vault = KeyVault::new(variant, wallet_id);

                let message_bytes = hex::decode(&message).map_err(|e| e.to_string())?;
                let auth = resolve_auth_key(wallet_id, "sign the CKB message")?;

                let signature = vault.ckb_sign(auth, None, lock_args, message_bytes)?;
                print_result("Signature", hex::encode(signature));
            }

            UtilCommands::TxMessage { file } => {
                let tx_data = fs::read(file).map_err(|e| e.to_string())?;
                let message = qpv2_core::utilities::get_ckb_tx_message_all(tx_data)?;
                print_result("CKB Tx message hash", hex::encode(message));
            }
        },

        Commands::Transfer {
            wallet,
            account: AccountArg { lock_args },
            to,
            amount,
            fee_rate,
            network,
            rpc_url,
        } => {
            let (wallet_id, _) = find_wallet(&wallet.name)?;
            handle_transfer(
                wallet_id, &lock_args, &to, &amount, fee_rate, &network, &rpc_url,
            )?;
        }

        Commands::Dao {
            wallet,
            network,
            rpc_url,
            command,
        } => {
            let (wallet_id, _) = find_wallet(&wallet.name)?;

            match command {
                DaoCommands::List { lock_args } => {
                    handle_dao_list(wallet_id, &lock_args, &network, &rpc_url)?;
                }
                DaoCommands::Deposit {
                    account: AccountArg { lock_args },
                    amount,
                    fee_rate,
                } => {
                    handle_dao_deposit(
                        wallet_id, &lock_args, &amount, fee_rate, &network, &rpc_url,
                    )?;
                }
                DaoCommands::Prepare {
                    account: AccountArg { lock_args },
                    cell,
                    fee_rate,
                } => {
                    let (tx_hash, index) = parse_cell(&cell)?;
                    handle_dao_prepare(
                        wallet_id, &lock_args, tx_hash, index, fee_rate, &network, &rpc_url,
                    )?;
                }
                DaoCommands::Withdraw {
                    account: AccountArg { lock_args },
                    cell,
                    fee_rate,
                } => {
                    let (tx_hash, index) = parse_cell(&cell)?;
                    handle_dao_withdraw(
                        wallet_id, &lock_args, tx_hash, index, fee_rate, &network, &rpc_url,
                    )?;
                }
            }
        }

        Commands::Multisig {
            wallet,
            network,
            rpc_url,
            command,
        } => {
            let (wallet_id, _) = find_wallet(&wallet.name)?;

            match command {
                MsigCommands::BuildTransfer {
                    account: AccountArg { lock_args },
                    to,
                    amount,
                    fee_rate,
                    output,
                } => {
                    handle_msig_build_transfer(
                        &MsigBuildCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            output: &output,
                            network: &network,
                            rpc_url: &rpc_url,
                        },
                        &to,
                        &amount,
                    )?;
                }
                MsigCommands::BuildDeposit {
                    account: AccountArg { lock_args },
                    amount,
                    fee_rate,
                    output,
                } => {
                    handle_msig_build_dao(
                        &MsigBuildCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            output: &output,
                            network: &network,
                            rpc_url: &rpc_url,
                        },
                        "deposit",
                        &amount,
                        None,
                        0,
                    )?;
                }
                MsigCommands::BuildPrepare {
                    account: AccountArg { lock_args },
                    cell,
                    fee_rate,
                    output,
                } => {
                    let (tx_hash, index) = parse_cell(&cell)?;
                    handle_msig_build_dao(
                        &MsigBuildCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            output: &output,
                            network: &network,
                            rpc_url: &rpc_url,
                        },
                        "prepare",
                        "0", // Unused: only the deposit op takes an amount.
                        Some(tx_hash),
                        index,
                    )?;
                }
                MsigCommands::BuildWithdraw {
                    account: AccountArg { lock_args },
                    cell,
                    fee_rate,
                    output,
                } => {
                    let (tx_hash, index) = parse_cell(&cell)?;
                    handle_msig_build_dao(
                        &MsigBuildCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            output: &output,
                            network: &network,
                            rpc_url: &rpc_url,
                        },
                        "withdraw",
                        "0", // Unused: only the deposit op takes an amount.
                        Some(tx_hash),
                        index,
                    )?;
                }
                MsigCommands::Sign { request, output } => {
                    handle_msig_sign(wallet_id, &request, &output, &network)?;
                }
                MsigCommands::Submit { request, response } => {
                    handle_msig_submit(&request, &response, &network, &rpc_url)?;
                }
            }
        }
    }

    Ok(())
}

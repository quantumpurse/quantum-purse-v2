use clap::{Parser, Subcommand};
use qpv2_core::types::{AuthKey, AuthMethod, SingleSigConvention, SpxVariant};
use qpv2_core::KeyVault;
use qpv2_core::SecureString;
use std::fs;
use std::io::{self, IsTerminal};

#[cfg(test)]
mod tests;

// The keyboard and the screen. A test build swaps them for stand-ins, so a
// test can type a command's answers and read what it printed (see `tests/`).
// The program itself uses the real ones.
#[cfg(test)]
use tests::{
    macros::{eprint, eprintln, println},
    stand_ins::{read_password, stdin},
};
#[cfg(not(test))]
use {rpassword::read_password, std::io::stdin};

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

/// The `--network` and `--rpc-url` arguments: the chain a command talks to.
/// One definition, so they can be written anywhere after the command's
/// group, before or after its sub-command.
#[derive(clap::Args)]
struct NetworkArg {
    /// Network: mainnet or testnet
    #[arg(long, global = true, default_value = "testnet")]
    network: String,
    /// CKB RPC URL (overrides the default for the chosen network)
    #[arg(long, global = true)]
    rpc_url: Option<String>,
}

/// The `--variant` argument: a SPHINCS+ parameter set. clap checks the name
/// while it reads the command, so a wrong one is refused at once, before any
/// password or device prompt.
#[derive(clap::Args)]
struct VariantArg {
    /// SPHINCS+ variant: Sha2128F, Sha2128S, Sha2192F, Sha2192S, Sha2256F, Sha2256S, Shake128F, Shake128S, Shake192F, Shake192S, Shake256F or Shake256S
    #[arg(long, value_parser = parse_variant)]
    variant: SpxVariant,
}

/// The `--context` argument: what a message signature is for. One definition,
/// so signing and verifying describe it the same way.
#[derive(clap::Args)]
struct ContextArg {
    /// SPHINCS+ context as plain text, not hex, 1 to 255 bytes: what the signature is for. It is not stored in the signature, so verifying needs the same one. Without it, `quantum-purse-v2/signed-message/v1`
    #[arg(long)]
    context: Option<String>,
}

/// The file a multisig transaction goes to when no `--output` names one. The
/// help text of `--output` below repeats the name, as a help text can't
/// read a constant: change both together.
const DEFAULT_REQUEST_FILE: &str = "multisig_tx.json";

/// The `--output` and `--force` arguments of the commands that send. They
/// apply to a multisig account only: its transaction can't be sent by one
/// signer, so it is written to a multisig transaction file that the signers
/// pass around and sign.
#[derive(clap::Args)]
struct RequestFileArg {
    /// File for the transaction of a multisig account [default: multisig_tx.json]
    #[arg(short, long)]
    output: Option<String>,
    /// Replace the multisig transaction file if it already exists
    #[arg(long)]
    force: bool,
}

impl RequestFileArg {
    /// The file `account`'s multisig transaction goes to, or `None` for a
    /// single-sig account, whose transaction is sent instead.
    ///
    /// Checked before any work is done: a single-sig account refuses the
    /// two arguments, which mean nothing for it, and a multisig account
    /// refuses a file that already exists.
    fn path_for(
        &self,
        account: &qpv2_core::types::SphincsPlusAccount,
    ) -> Result<Option<&str>, String> {
        if account.config().is_single_sig() {
            if self.output.is_some() || self.force {
                return Err(
                    "--output and --force apply only to a multisig account, whose transaction is written to a multisig transaction file. This account is single-sig, so its transaction is sent."
                        .to_string(),
                );
            }
            return Ok(None);
        }
        let path = self.output.as_deref().unwrap_or(DEFAULT_REQUEST_FILE);
        refuse_overwrite(path, self.force)?;
        Ok(Some(path))
    }
}

/// Refuses to write `path` when it exists, unless `force` is set. A multisig
/// transaction file that signers already hold is work to redo once replaced.
fn refuse_overwrite(path: &str, force: bool) -> Result<(), String> {
    if !force && std::path::Path::new(path).exists() {
        return Err(format!(
            "'{}' already exists. Use --force to replace it, or --output to write another file.",
            path
        ));
    }
    Ok(())
}

/// Saves `seed_phrase` to a new file at `path`, readable by its owner only.
///
/// A file already at `path` may be another wallet's only backup, so it is
/// never replaced, and there is no `--force`. The file gets its owner-only
/// permissions as it is created, so the phrase is never readable by other
/// users, not even for a moment.
fn write_seed_phrase_to_new_file(path: &str, seed_phrase: &str) -> Result<(), String> {
    use std::io::Write;

    let mut file = create_owner_only_file(path).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => format!(
            "'{}' already exists, and was left as it is. Choose a new file name.",
            path
        ),
        _ => format!("Failed to create '{}': {}", path, e),
    })?;
    // Synced to the disk before success is reported, so a crash right after
    // can't leave an empty backup the user believes is saved.
    if let Err(e) = file
        .write_all(seed_phrase.as_bytes())
        .and_then(|()| file.sync_all())
    {
        // A file cut short is not a backup, so it is not left behind.
        let _ = fs::remove_file(path);
        return Err(format!("Failed to write '{}': {}", path, e));
    }
    Ok(())
}

/// A new file at `path`, open for writing, that only its owner can open.
/// Fails if a file is already there.
#[cfg(unix)]
fn create_owner_only_file(path: &str) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// A new file at `path`, open for writing, that only its owner can open.
/// Fails if a file is already there.
///
/// Windows has no file mode. A new file takes its folder's access list, and
/// in a folder other accounts can read, such as `C:\backup`, that lets them
/// read the file. So the file is created with an access list of its own,
/// holding one entry: the account running this program. `OpenOptions` can't
/// pass an access list, hence the direct Windows calls.
///
/// The entry names the account, not "the file's owner": a file made from an
/// administrator terminal is owned by the Administrators group, and an entry
/// for its owner would refuse the user's own programs that aren't elevated.
#[cfg(windows)]
fn create_owner_only_file(path: &str) -> io::Result<fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    // Windows reads a path up to its first NUL, so one inside the path would
    // create a file under a shorter name than the one asked for.
    if path.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path contains a NUL character",
        ));
    }
    let wide = |text: &str| -> Vec<u16> {
        std::ffi::OsStr::new(text)
            .encode_wide()
            .chain(Some(0))
            .collect()
    };

    // The access list, in Windows' text form. "D:P" makes it the file's own,
    // taking nothing from the folder. "(A;;FA;;;<id>)" is its one entry: full
    // access for the account with that id.
    let access_list = wide(&format!("D:P(A;;FA;;;{})", current_account_id()?));
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `access_list` is NUL-terminated and outlives the call, and
    // `descriptor` is a valid place for the result.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            access_list.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    // Without the access list the file is not created at all.
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }

    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide_path = wide(path);
    // The access and sharing `OpenOptions::new().write(true).create_new(true)`
    // asks for, so the file behaves like one opened that way.
    // SAFETY: `wide_path` is NUL-terminated, and `attributes` with the
    // descriptor it points to are valid for the whole call.
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    // The error is read before `LocalFree`, which may replace it.
    let created = if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(handle)
    };
    // SAFETY: the conversion above allocated `descriptor`, and nothing uses
    // it after this.
    unsafe { LocalFree(descriptor) };
    // SAFETY: `handle` is an open file handle that nothing else owns.
    created.map(|handle| unsafe { fs::File::from_raw_handle(handle) })
}

/// The id (SID) of the Windows account running this program, as text.
#[cfg(windows)]
fn current_account_id() -> io::Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the current process's handle is always valid, and `token` is a
    // valid place for the result.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Room for the account's entry and the longest id Windows allows (68
    // bytes), aligned the way the entry needs.
    let mut buffer = [0u64; 16];
    let mut written = 0u32;
    // SAFETY: `token` is open, and `buffer` is writable for the size given.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut written,
        )
    };
    let id = if read == 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: Windows wrote a `TOKEN_USER` at the start of `buffer`, and
        // its id points into `buffer`, which is still alive.
        unsafe { sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
    };
    // SAFETY: `token` was opened above and isn't used again.
    unsafe { CloseHandle(token) };
    id
}

/// A Windows account id (SID) as text, such as "S-1-5-21-…".
///
/// # Safety
/// `sid` must point to a valid account id.
#[cfg(windows)]
unsafe fn sid_text(sid: windows_sys::Win32::Security::PSID) -> io::Result<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: the caller gives a valid `sid`, and `text` is a valid place
    // for the result.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Windows wrote NUL-terminated text at `text`, which stays
    // allocated until the `LocalFree` below.
    let id = unsafe {
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    };
    // SAFETY: Windows allocated `text`, and nothing uses it after this.
    unsafe { LocalFree(text.cast()) };
    Ok(id)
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
    /// Send CKB from an account
    ///
    /// A single-sig account signs and sends. A multisig account gets an
    /// unsigned multisig transaction file for its signers instead: see
    /// `qp multisig`.
    Transfer {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(flatten)]
        account: AccountArg,
        /// Recipient CKB address (bech32m)
        #[arg(long)]
        to: String,
        /// Amount in CKB (decimal, e.g. 100.5)
        #[arg(long)]
        amount: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(long, default_value = "1000")]
        fee_rate: u64,
        #[command(flatten)]
        network: NetworkArg,
        #[command(flatten)]
        request_file: RequestFileArg,
    },
    /// NervosDAO operations (list/deposit/prepare/withdraw)
    ///
    /// A single-sig account signs and sends. A multisig account gets an
    /// unsigned multisig transaction file for its signers instead: see
    /// `qp multisig`.
    Dao {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(flatten)]
        network: NetworkArg,
        #[command(subcommand)]
        command: DaoCommands,
    },
    /// Sign and send a multisig account's transactions (show/sign/merge/submit)
    ///
    /// `transfer` and the `dao` commands write a multisig transaction file
    /// for a multisig account. Signers add their signatures to it with
    /// `sign`, either passing one file from signer to signer, or each signing
    /// their own copy and combining the copies with `merge`. Once it has
    /// enough signatures, anyone holding it sends it with `submit`.
    #[command(visible_alias = "msig")]
    Multisig {
        #[command(flatten)]
        network: NetworkArg,
        #[command(subcommand)]
        command: MsigCommands,
    },
    /// Developer tools: message signing and verifying, and CKB transaction messages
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
        #[command(flatten)]
        variant: VariantArg,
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

        #[command(flatten)]
        variant: VariantArg,

        /// File holding the seed phrase. Without it, the phrase is asked for
        #[arg(long)]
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
        #[arg(long)]
        threshold: u8,
        /// Required first N signers that must always sign (0 = no mandatory signers)
        #[arg(long, default_value = "0")]
        required_first_n: u8,
        /// One signer as "variant:hex_pubkey" (e.g. "Sha2256S:abcd..."), your own key
        /// included as `account list` prints it. Repeat the flag for each signer; the
        /// order of the flags is the signers' order, and the first R of them must always sign
        #[arg(long)]
        signer: Vec<String>,
    },
    /// List all SPHINCS+ accounts
    List,
    /// Show the accounts at the given positions, without creating them (for discovery)
    Preview {
        /// Start index
        #[arg(long)]
        start: u32,
        /// Count
        #[arg(long)]
        count: u32,
    },
}

#[derive(Subcommand)]
enum UtilCommands {
    /// Sign a message, not a transaction, with an account's key
    ///
    /// For use outside CKB. Transactions are signed by `transfer`, `dao` and
    /// `multisig sign`.
    ///
    /// The signature is a SPHINCS+ one that always carries a context. A
    /// transaction's signature has none, so this one can never authorise a
    /// transaction. Check it with `util verify`, or elsewhere, by giving the
    /// same context.
    ///
    /// The message is signed as given. Nothing checks that it is what the context
    /// says, so read it before you sign with a context someone gave you.
    ///
    /// Prints the signature, then the public key, one per line.
    Sign {
        #[command(flatten)]
        wallet: WalletArg,
        #[command(flatten)]
        account: AccountArg,
        /// Message to sign (hex-encoded)
        #[arg(long)]
        message: String,
        #[command(flatten)]
        context: ContextArg,
    },
    /// Verify a message signature made by `util sign`, not a transaction's
    ///
    /// A transaction's signature always fails here, as it has no context.
    /// `multisig show` checks those on a multisig transaction.
    Verify {
        #[command(flatten)]
        variant: VariantArg,
        /// Public key (hex-encoded)
        #[arg(long)]
        public_key: String,
        /// Message to verify (hex-encoded)
        #[arg(long)]
        message: String,
        /// Signature to verify (hex-encoded)
        #[arg(long)]
        signature: String,
        #[command(flatten)]
        context: ContextArg,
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
        #[arg(long)]
        amount: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(long, default_value = "1000")]
        fee_rate: u64,
        #[command(flatten)]
        request_file: RequestFileArg,
    },
    /// Prepare a DAO withdrawal (phase 1)
    Prepare {
        #[command(flatten)]
        account: AccountArg,
        /// The deposit cell, as `dao list` prints it: <tx-hash>:<index>
        #[arg(long)]
        cell: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(long, default_value = "1000")]
        fee_rate: u64,
        #[command(flatten)]
        request_file: RequestFileArg,
    },
    /// Complete a DAO withdrawal (phase 2)
    Withdraw {
        #[command(flatten)]
        account: AccountArg,
        /// The prepared cell, as `dao list` prints it: <tx-hash>:<index>
        #[arg(long)]
        cell: String,
        /// Fee rate (shannons per 1000 bytes)
        #[arg(long, default_value = "1000")]
        fee_rate: u64,
        #[command(flatten)]
        request_file: RequestFileArg,
    },
}

#[derive(Subcommand)]
enum MsigCommands {
    /// Show what a multisig transaction does and who has signed it
    Show {
        /// The multisig transaction file
        file: String,
    },
    /// Sign a multisig transaction with this wallet's keys, in the file
    /// itself, then pass the file on
    Sign {
        #[command(flatten)]
        wallet: WalletArg,
        /// The multisig transaction file
        file: String,
    },
    /// Add the signatures of other copies of the same transaction to a file
    Merge {
        /// The file the signatures are added to
        file: String,
        /// The other copies, which are left as they are
        #[arg(required = true)]
        others: Vec<String>,
    },
    /// Send a multisig transaction that has enough signatures
    Submit {
        /// The multisig transaction file
        file: String,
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
    print_result("Account", account.lock_args());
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
fn device_cue(text: &str) {
    eprintln!("{}", yellow(text, io::stderr().is_terminal()));
}

/// `text` in yellow, the colour of the lines the user must not miss: a
/// device waiting on them, and warnings. `on_terminal` says whether the
/// stream it is printed to is a terminal. Plain when it isn't, so a script
/// reading the output never gets colour codes, when `NO_COLOR` is set, and
/// on Windows, whose classic console prints the colour codes as text unless
/// a program switches them on.
/// `text` in bold red on a terminal that shows colour, for warnings that must
/// not be missed; plain text otherwise.
fn red(text: &str, on_terminal: bool) -> String {
    if cfg!(not(windows)) && on_terminal && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[1;31m{}\x1b[0m", text)
    } else {
        text.to_string()
    }
}

fn yellow(text: &str, on_terminal: bool) -> String {
    if cfg!(not(windows)) && on_terminal && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[33m{}\x1b[0m", text)
    } else {
        text.to_string()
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

/// Asks `question` and reads one line: true only for "yes", in any case.
/// Anything else, including an empty line or the end of input, is a no.
fn yes_no(question: &str) -> Result<bool, String> {
    eprint!("{} (yes/no): ", question);
    let mut answer = String::new();
    stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
    Ok(answer.trim().to_lowercase() == "yes")
}

/// Finds an existing wallet by name. Auto-selects if only one wallet exists.
fn find_wallet(wallet_name: &Option<String>) -> Result<(u32, String), String> {
    let wallets = KeyVault::list_wallets()?;
    if let Some(name) = wallet_name {
        let entry = wallets
            .into_iter()
            .find(|w| w.name.as_deref() == Some(name.as_str()))
            .ok_or_else(|| format!("Wallet '{}' not found.", name))?;
        Ok((entry.id, name.clone()))
    } else if wallets.len() == 1 {
        let entry = wallets.into_iter().next().unwrap();
        let name = entry.name.ok_or_else(|| {
            format!(
                "Wallet {}'s data cannot be read, so it can't be used. See `qp wallet list`.",
                entry.id
            )
        })?;
        Ok((entry.id, name))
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
    let id = new_wallet_id()?;
    Ok((id, name))
}

/// Picks the number for a new wallet.
///
/// It starts from the core's next number and skips any number that still has
/// a key in the keychain. Such a key is left from a wallet whose folder is
/// gone. Skipping it keeps that key, so the wallet can be opened again if its
/// folder is put back.
fn new_wallet_id() -> Result<u32, String> {
    // Far more than the keys any user could have left behind, and few enough
    // that a keychain answering "a key is stored" for every number, as a
    // misbehaving one might, is reported at once instead of being searched
    // without end.
    const MAX_WALLETS: u32 = 1024;

    let first = qpv2_core::db::wallets::next_wallet_id().map_err(|e| e.to_string())?;
    for id in first..first.saturating_add(MAX_WALLETS) {
        if !keychain::key_exists(id)? {
            return Ok(id);
        }
    }
    Err(format!(
        "Could not create the wallet, because no free wallet number was found. A key is already \
         stored for each of the next {MAX_WALLETS} numbers, starting at {first}. Please try \
         again, and report this if it keeps happening."
    ))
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
            .ok_or_else(|| format!("Account '{}' not found.", la))?;
        vec![acct]
    } else {
        KeyVault::get_all_accounts(wallet_id)?
    };

    let mut found_any = false;
    for account in &accounts {
        let address = lock_args_to_address(account.lock_args(), is_mainnet)?;
        let (deposited, prepared) = ckb_node::queries::categorize_dao_cells(&qp_client, &address)
            .map_err(|e| format!("Failed to query DAO cells: {}", e))?;

        if deposited.is_empty() && prepared.is_empty() {
            continue;
        }
        found_any = true;

        println!("Account: {}", account.lock_args());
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
            "{}",
            yellow(
                &format!(
                    "No answer from the node ({}). Checking transaction {:#x}...",
                    e, hash
                ),
                io::stderr().is_terminal(),
            )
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

/// What every sending command needs: the wallet and account, the fee, the
/// chain, and where a multisig account's transaction file goes. Grouping
/// them keeps each handler's own parameter list short.
struct SendCtx<'a> {
    wallet_id: u32,
    lock_args: &'a str,
    fee_rate: u64,
    network: &'a str,
    rpc_url: &'a Option<String>,
    request_file: &'a RequestFileArg,
}

/// The multisig half of a sending command. One signer can't send a multisig
/// account's transaction, so the built transaction is written, unsigned, to
/// a multisig transaction file for the signers, with what to do next.
/// Nothing is sent.
fn write_signing_request(
    qp_client: &ckb_node::QpClient,
    unsigned_tx: &ckb_types::core::TransactionView,
    account: &qpv2_core::types::SphincsPlusAccount,
    metadata: qpv2_core::types::SigningMetadata,
    needs_headers: bool,
    fee_rate: u64,
    path: &str,
) -> Result<(), String> {
    eprintln!("Fetching input cells...");
    let input_cells = ckb_node::tx_builder::fetch_input_cells(qp_client, unsigned_tx)
        .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

    // Only completing a DAO withdrawal needs headers.
    let headers = if needs_headers {
        eprintln!("Fetching header dependencies...");
        ckb_node::tx_builder::fetch_header_deps(qp_client, unsigned_tx)
            .map_err(|e| format!("Failed to fetch header dependencies: {}", e))?
    } else {
        Vec::new()
    };

    eprintln!("Computing signing message...");
    let request = qpv2_core::types::SigningRequest::new(
        unsigned_tx,
        &input_cells,
        account.config(),
        0,
        qp_client.is_mainnet(),
        metadata,
        &headers,
    )
    .map_err(|e| format!("Failed to build signing request: {}", e))?;
    // The co-signers don't know the fee rate it was built with, so this is
    // the one place the fee can be held to it.
    qpv2_core::types::pre_sign_check(
        unsigned_tx,
        &input_cells,
        &account.config().lock_script(qp_client.is_mainnet()),
        request.summary(),
        fee_rate,
    )?;

    let message = request.signing_message().to_string();
    save_multisig_tx(path, &qpv2_core::types::PartiallySignedTx::new(request))?;

    eprintln!(
        "This is a {}-of-{} multisig account, so nothing was sent.",
        account.config().threshold(),
        account.config().signers().len()
    );
    eprintln!("Message: {}", message);
    eprintln!(
        "Next: each signer runs `qp multisig sign {}` and passes the file on, or signs a copy \
         for `qp multisig merge`. Once it has enough signatures: `qp multisig submit {}`.",
        path, path
    );
    print_result("Multisig transaction written to", path);
    Ok(())
}

/// The single-sig half of a sending command: shows what the transaction
/// does, asks whether to go on, and only after a "yes" signs it with the
/// wallet's key or on its Trezor. The summary is decoded from the
/// transaction itself. `purpose` ends the unlock prompt, such as "sign and
/// send the transfer".
///
/// A single-sig account is a 1-of-1, so its transaction is checked and signed
/// the way a multisig's is, and the way the app does it.
fn confirm_and_sign(
    wallet_id: u32,
    account: &qpv2_core::types::SphincsPlusAccount,
    qp_client: &ckb_node::QpClient,
    unsigned_tx: ckb_types::core::TransactionView,
    needs_headers: bool,
    fee_rate: u64,
    purpose: &str,
) -> Result<ckb_types::core::TransactionView, String> {
    eprintln!("Fetching input cells...");
    let input_cells = ckb_node::tx_builder::fetch_input_cells(qp_client, &unsigned_tx)
        .map_err(|e| format!("Failed to fetch input cells: {}", e))?;

    // Only completing a DAO withdrawal needs headers.
    let headers = if needs_headers {
        eprintln!("Fetching header dependencies...");
        ckb_node::tx_builder::fetch_header_deps(qp_client, &unsigned_tx)
            .map_err(|e| format!("Failed to fetch header dependencies: {}", e))?
    } else {
        Vec::new()
    };

    let is_mainnet = qp_client.is_mainnet();
    let sender_lock = account.config().lock_script(is_mainnet);
    let request = qpv2_core::types::SigningRequest::new(
        &unsigned_tx,
        &input_cells,
        account.config(),
        0,
        is_mainnet,
        // Nothing reads this for a single-sig account: its request is signed
        // here and never written to a file.
        qpv2_core::types::SigningMetadata {
            from_address: qpv2_core::utilities::address_of(&sender_lock, is_mainnet),
            to_address: None,
            amount_ckb: None,
            tx_type: String::new(),
        },
        &headers,
    )
    .map_err(|e| {
        format!(
            "What the transaction does can't be shown, so it was not signed: {}",
            e
        )
    })?;
    let summary = request.summary();
    qpv2_core::types::pre_sign_check(&unsigned_tx, &input_cells, &sender_lock, summary, fee_rate)?;
    print_tx_summary(is_mainnet, &summary.lines_for("this account"));
    // Asked before the unlock, which may be a fingerprint prompt that opens
    // at once: a finger already on the sensor would approve the transaction
    // before a line of it was read.
    if !yes_no("Sign and send this transaction?")? {
        return Err("Cancelled. Nothing was signed or sent.".to_string());
    }

    let mut tx = qpv2_core::types::PartiallySignedTx::new(request);
    if KeyVault::is_hardware_wallet(wallet_id) {
        let witness_lock = sign_with_trezor(account, qp_client, &unsigned_tx)?;
        // Checked here, so a signature the device got wrong is never sent.
        tx.add_signature_from_witness_lock(&witness_lock)
            .map_err(|e| format!("The Trezor's signature was refused: {}", e))?;
    } else {
        let variant = KeyVault::get_spx_variant(wallet_id)?;
        let vault = KeyVault::new(variant, wallet_id);
        tx.sign(&vault, None, |_| resolve_auth_key(wallet_id, purpose))?;
    }
    tx.finish()
}

/// Writes `tx` to `path` whole or not at all. It goes to a new file beside
/// `path` first, renamed over it once complete: the file holds signatures
/// other people gave, so a crash or a full disk midway must not leave it
/// half-written. That new file must not exist yet, so nothing else is ever
/// overwritten.
fn save_multisig_tx(path: &str, tx: &qpv2_core::types::PartiallySignedTx) -> Result<(), String> {
    use std::io::Write;

    let json = serde_json::to_string_pretty(tx)
        .map_err(|e| format!("Failed to write the transaction as JSON: {}.", e))?;
    let tmp = format!("{path}.tmp");
    let mut file = create_temp_file(path, &tmp)?;
    let written = file
        .write_all(json.as_bytes())
        .and_then(|()| file.sync_all());
    // Closed before the rename, which Windows refuses for an open file.
    drop(file);
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed to write {}: {}.", path, e));
    }
    Ok(())
}

/// Creates `tmp`, the file `path` is saved through. It must not exist yet.
fn create_temp_file(path: &str, tmp: &str) -> Result<fs::File, String> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                format!(
                    "Failed to write {}: {} already exists. Unless another command is saving {} \
                     right now, it was left by a save that was interrupted, and can be deleted.",
                    path, tmp, path
                )
            } else {
                format!("Failed to write {}: could not create {}: {}.", path, tmp, e)
            }
        })
}

/// Checks that `path` can be saved, before work that would be lost if it
/// couldn't, such as the signer unlocking their wallet to sign. It makes the
/// file `path` is saved through, then removes it.
fn ensure_savable(path: &str) -> Result<(), String> {
    // The same name `save_multisig_tx` saves through.
    let tmp = format!("{path}.tmp");
    drop(create_temp_file(path, &tmp)?);
    let _ = fs::remove_file(&tmp);
    Ok(())
}

/// Takes into `tx` the signatures the file at `path` gained since `tx` was
/// read from it, so saving `tx` over it never drops one. In a shared folder,
/// another signer can sign the same file while this one waits on an unlock.
/// Refuses when the file now holds another transaction, leaving it as it is.
fn refresh_signatures_from_file(
    path: &str,
    tx: &mut qpv2_core::types::PartiallySignedTx,
) -> Result<(), String> {
    let on_disk = read_multisig_tx(path)?;
    tx.merge(&on_disk)
        .map(|_| ())
        .map_err(|e| format!("{} changed meanwhile, and wasn't overwritten: {}", path, e))
}

/// The multisig transaction in the file at `path`, with every check reading
/// one makes: the transaction against its message, and every signature
/// against its signer's key.
fn read_multisig_tx(path: &str) -> Result<qpv2_core::types::PartiallySignedTx, String> {
    let json = fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {}.", path, e))?;
    serde_json::from_str(&json).map_err(|e| format!("{} refused: {}", path, e))
}

/// Refuses `tx` unless it is for `network`: a signature or a send moves the
/// coins of the network the file names, which must be the one the user means.
fn check_multisig_network(
    tx: &qpv2_core::types::PartiallySignedTx,
    network: &str,
) -> Result<(), String> {
    let wanted = match network {
        "mainnet" => true,
        "testnet" => false,
        _ => {
            return Err(format!(
                "Invalid network '{}'. Use 'mainnet' or 'testnet'.",
                network
            ))
        }
    };
    if tx.request().is_mainnet() != wanted {
        return Err(format!(
            "This transaction is for {}, but --network is {}.",
            network_name(tx.request().is_mainnet()),
            network
        ));
    }
    Ok(())
}

fn network_name(is_mainnet: bool) -> &'static str {
    if is_mainnet {
        "mainnet"
    } else {
        "testnet"
    }
}

/// Prints who has signed `tx`, and what it still needs or what to do next.
fn print_signing_status(tx: &qpv2_core::types::PartiallySignedTx, path: &str) {
    let config = tx.request().multisig_config();
    let signers = config.signers().len();
    let required = usize::from(config.required_first_n());
    let threshold = usize::from(config.threshold());

    let label = |i: usize| format!("S{}", i + 1);
    let signed: Vec<String> = (0..signers)
        .filter(|&i| tx.has_signed(i))
        .map(label)
        .collect();
    eprintln!(
        "Signed: {} of {} needed{}.",
        signed.len(),
        threshold,
        if signed.is_empty() {
            String::new()
        } else {
            format!(" ({})", signed.join(", "))
        }
    );

    if tx.is_complete() {
        eprintln!("Complete. Next: `qp multisig submit {}`.", path);
        return;
    }
    let mut missing: Vec<String> = (0..required)
        .filter(|&i| !tx.has_signed(i))
        .map(label)
        .collect();
    let others_signed = (required..signers).filter(|&i| tx.has_signed(i)).count();
    let others_missing = threshold
        .saturating_sub(required)
        .saturating_sub(others_signed);
    if others_missing > 0 {
        // Only those who haven't signed: someone who has can't help again.
        let not_yet_signed: Vec<String> = (required..signers)
            .filter(|&i| !tx.has_signed(i))
            .map(label)
            .collect();
        missing.push(format!(
            "{} more of {}",
            others_missing,
            not_yet_signed.join(", ")
        ));
    }
    eprintln!("Still needed: {}.", missing.join(", and "));
}

/// Prints the network a transaction is for and what it does, one line for
/// each thing, as decoded from the transaction itself. The sending commands
/// and `multisig show` and `multisig sign` all print through this, so the
/// user reads the same words whichever of them signs.
fn print_tx_summary(is_mainnet: bool, lines: &[qpv2_core::types::SummaryLine]) {
    eprintln!("Network: {}", network_name(is_mainnet));
    for line in lines {
        let text = format!("{}: {}", line.label, line.value);
        if line.is_warning {
            eprintln!("{}", red(&text, io::stderr().is_terminal()));
        } else {
            eprintln!("{}", text);
        }
    }
}

/// Prints what `tx` does, as decoded from the transaction itself, and its
/// signing rules.
fn print_multisig_summary(tx: &qpv2_core::types::PartiallySignedTx) {
    let request = tx.request();
    let config = request.multisig_config();
    // Built from the transaction itself rather than taken from the
    // requester's description.
    print_tx_summary(
        request.is_mainnet(),
        &request.summary().lines_for("this multisig"),
    );
    eprintln!(
        "Threshold: {}-of-{}",
        config.threshold(),
        config.signers().len()
    );
    if config.required_first_n() > 0 {
        let required: Vec<String> = (1..=usize::from(config.required_first_n()))
            .map(|i| format!("S{}", i))
            .collect();
        eprintln!("Must always sign: {}", required.join(", "));
    }
}

fn handle_dao_deposit(ctx: &SendCtx, amount: &str) -> Result<(), String> {
    let &SendCtx {
        wallet_id,
        lock_args,
        fee_rate,
        network,
        rpc_url,
        request_file,
    } = ctx;
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account '{}' not found.", lock_args))?;
    let request_path = request_file.path_for(&account)?;
    // Integer parsing — f64 mis-converts amounts by a shannon
    // (see BACKLOG.md).
    let capacity_sh = qpv2_core::utilities::parse_ckb_to_shannons(amount)?;
    if capacity_sh == 0 {
        return Err("Amount must be greater than zero.".to_string());
    }

    let max_witness_lock_size = account.config().max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let from_address = lock_args_to_address(lock_args, qp_client.is_mainnet())?;

    eprintln!("Building DAO deposit...");
    let unsigned_tx = ckb_node::tx_builder::QpDaoDepositBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size)
        .build_unsigned_deposit(&from_address, capacity_sh, fee_rate)
        .map_err(|e| format!("Failed to build DAO deposit: {}", e))?;

    if let Some(path) = request_path {
        let metadata = qpv2_core::types::SigningMetadata {
            from_address: from_address.to_string(),
            to_address: None,
            amount_ckb: Some(amount.to_string()),
            tx_type: "DAO deposit".to_string(),
        };
        return write_signing_request(
            &qp_client,
            &unsigned_tx,
            &account,
            metadata,
            false,
            fee_rate,
            path,
        );
    }

    let signed_tx = confirm_and_sign(
        wallet_id,
        &account,
        &qp_client,
        unsigned_tx,
        false,
        fee_rate,
        "deposit into Nervos DAO",
    )?;

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;
    print_result("DAO deposit submitted", format!("{:#x}", tx_hash));
    Ok(())
}

fn handle_dao_prepare(ctx: &SendCtx, tx_hash: &str, index: u32) -> Result<(), String> {
    let &SendCtx {
        wallet_id,
        lock_args,
        fee_rate,
        network,
        rpc_url,
        request_file,
    } = ctx;
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account '{}' not found.", lock_args))?;
    let request_path = request_file.path_for(&account)?;

    let max_witness_lock_size = account.config().max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let from_address = lock_args_to_address(lock_args, qp_client.is_mainnet())?;
    let out_point = parse_out_point(tx_hash, index)?;

    eprintln!("Building DAO prepare...");
    let unsigned_tx = ckb_node::tx_builder::QpDaoPrepareBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size)
        .build_unsigned_dao_request_withdraw(&from_address, vec![out_point], fee_rate)
        .map_err(|e| format!("Failed to build DAO prepare: {}", e))?;

    if let Some(path) = request_path {
        let metadata = qpv2_core::types::SigningMetadata {
            from_address: from_address.to_string(),
            to_address: None,
            amount_ckb: None,
            tx_type: "DAO prepare".to_string(),
        };
        return write_signing_request(
            &qp_client,
            &unsigned_tx,
            &account,
            metadata,
            false,
            fee_rate,
            path,
        );
    }

    let signed_tx = confirm_and_sign(
        wallet_id,
        &account,
        &qp_client,
        unsigned_tx,
        false,
        fee_rate,
        "request a DAO withdrawal",
    )?;

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;
    print_result("DAO prepare submitted", format!("{:#x}", tx_hash));
    Ok(())
}

fn handle_dao_withdraw(ctx: &SendCtx, tx_hash: &str, index: u32) -> Result<(), String> {
    let &SendCtx {
        wallet_id,
        lock_args,
        fee_rate,
        network,
        rpc_url,
        request_file,
    } = ctx;
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account '{}' not found.", lock_args))?;
    let request_path = request_file.path_for(&account)?;

    let max_witness_lock_size = account.config().max_witness_lock_size();
    let qp_client = make_qp_client(network, rpc_url)?;
    let from_address = lock_args_to_address(lock_args, qp_client.is_mainnet())?;
    let out_point = parse_out_point(tx_hash, index)?;

    eprintln!("Building DAO withdraw...");
    let unsigned_tx = ckb_node::tx_builder::QpDaoWithdrawBuilder::new(&qp_client)
        .with_placeholder_lock_size(max_witness_lock_size)
        .build_unsigned_dao_withdraw(&from_address, vec![out_point], fee_rate)
        .map_err(|e| format!("Failed to build DAO withdraw: {}", e))?;

    if let Some(path) = request_path {
        let metadata = qpv2_core::types::SigningMetadata {
            from_address: from_address.to_string(),
            to_address: None,
            amount_ckb: None,
            tx_type: "DAO withdraw".to_string(),
        };
        return write_signing_request(
            &qp_client,
            &unsigned_tx,
            &account,
            metadata,
            true,
            fee_rate,
            path,
        );
    }

    // The interest a withdrawal pays out comes from its two headers.
    let signed_tx = confirm_and_sign(
        wallet_id,
        &account,
        &qp_client,
        unsigned_tx,
        true,
        fee_rate,
        "complete the DAO withdrawal",
    )?;

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;
    print_result("DAO withdraw submitted", format!("{:#x}", tx_hash));
    Ok(())
}

fn handle_transfer(ctx: &SendCtx, to: &str, amount: &str) -> Result<(), String> {
    let &SendCtx {
        wallet_id,
        lock_args,
        fee_rate,
        network,
        rpc_url,
        request_file,
    } = ctx;
    let account = KeyVault::get_account(wallet_id, lock_args)?
        .ok_or_else(|| format!("Account '{}' not found.", lock_args))?;
    let request_path = request_file.path_for(&account)?;

    // Integer parsing — f64 mis-converts amounts by a shannon
    // (see BACKLOG.md).
    let capacity_sh = qpv2_core::utilities::parse_ckb_to_shannons(amount)?;
    if capacity_sh == 0 {
        return Err("Amount must be greater than zero.".to_string());
    }

    let max_witness_lock_size = account.config().max_witness_lock_size();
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

    if let Some(path) = request_path {
        let metadata = qpv2_core::types::SigningMetadata {
            from_address: from_address.to_string(),
            to_address: Some(to.to_string()),
            amount_ckb: Some(amount.to_string()),
            tx_type: "Transfer".to_string(),
        };
        return write_signing_request(
            &qp_client,
            &unsigned_tx,
            &account,
            metadata,
            false,
            fee_rate,
            path,
        );
    }

    let signed_tx = confirm_and_sign(
        wallet_id,
        &account,
        &qp_client,
        unsigned_tx,
        false,
        fee_rate,
        "sign and send the transfer",
    )?;

    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;

    print_result("Transaction submitted", format!("{:#x}", tx_hash));
    Ok(())
}

/// Sign a single-sig transaction (a transfer or any DAO step) with a Trezor
/// device: stream it, with its previous transactions and the chain context
/// the device checks a DAO step against. Returns the witness lock the device
/// made, unchecked. The same steps as the app's `sign_with_trezor`.
fn sign_with_trezor(
    account: &qpv2_core::types::SphincsPlusAccount,
    qp_client: &ckb_node::QpClient,
    unsigned_tx: &ckb_types::core::TransactionView,
) -> Result<Vec<u8>, String> {
    eprintln!("Fetching previous transactions for the device...");
    let context = ckb_node::tx_builder::fetch_hardware_signing_context(qp_client, unsigned_tx)
        .map_err(|e| format!("Failed to fetch Trezor signing context: {}", e))?;

    let variant = account.config().signers()[0].variant();
    let sign_group: Vec<u32> = (0..unsigned_tx.inputs().len() as u32).collect();

    device_cue("Confirm the transaction on your Trezor...");
    let mut device = trezor_connect::open(&mut trezor_connect::StdinPairing)
        .map_err(|e| format!("Could not connect to Trezor: {}", e))?;
    let signed = device
        .sign_tx_with_context(
            account.index(),
            variant,
            qp_client.is_mainnet(),
            unsigned_tx,
            account.config().max_witness_lock_size(),
            &context.prev_txs,
            &context.prev_tx_block_hashes,
            &context.headers,
            &sign_group,
        )
        .map_err(|e| format!("Trezor signing failed: {}", e))?;
    Ok(signed.witness_lock)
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
    let existing = KeyVault::get_singlesig_accounts(wallet_id)?;
    let index = existing.len() as u32;

    device_cue(&format!(
        "Confirm the address of account {} on your Trezor...",
        index
    ));
    let mut device = trezor_connect::open(&mut trezor_connect::StdinPairing)
        .map_err(|e| format!("Could not connect to Trezor: {}", e))?;
    // The first account also tells the wallet's Trezor from another: the
    // device must derive the same one before its next account is taken.
    let account = device
        .get_account(existing.first(), index, variant, is_mainnet)
        .map_err(|e| format!("Failed to import account {} from Trezor: {}", index, e))?;
    KeyVault::add_hw_watch_only_account(wallet_id, account.clone())
        .map_err(|e| format!("Failed to store account: {}", e))?;
    Ok(account)
}

/// `multisig show`: what the transaction does and who has signed it. Reads
/// the file only.
fn handle_msig_show(path: &str) -> Result<(), String> {
    let tx = read_multisig_tx(path)?;
    print_multisig_summary(&tx);
    print_signing_status(&tx, path);
    Ok(())
}

/// `multisig sign`: signs with this wallet's keys that the transaction still
/// needs, and saves the file in place, for the signer to pass on.
fn handle_msig_sign(wallet_id: u32, path: &str, network: &str) -> Result<(), String> {
    let mut tx = read_multisig_tx(path)?;
    // The signer must know which network's coins the signature moves.
    check_multisig_network(&tx, network)?;
    print_multisig_summary(&tx);

    let before: Vec<usize> = (0..tx.request().multisig_config().signers().len())
        .filter(|&i| tx.has_signed(i))
        .collect();
    // Before the unlock, so a signer isn't asked to sign for a file that
    // then can't be saved.
    ensure_savable(path)?;
    // Asked before the unlock too, for the reason given in
    // `confirm_and_sign`.
    if !yes_no("Sign this transaction?")? {
        return Err("Cancelled. Nothing was signed.".to_string());
    }
    let variant = KeyVault::get_spx_variant(wallet_id)?;
    let vault = KeyVault::new(variant, wallet_id);
    tx.sign(&vault, None, |purpose| resolve_auth_key(wallet_id, purpose))?;
    refresh_signatures_from_file(path, &mut tx)?;
    save_multisig_tx(path, &tx)?;

    let added: Vec<String> = (0..tx.request().multisig_config().signers().len())
        .filter(|&i| tx.has_signed(i) && !before.contains(&i))
        .map(|i| format!("S{}", i + 1))
        .collect();
    eprintln!("Signed as {}.", added.join(", "));
    print_signing_status(&tx, path);
    print_result("Multisig transaction saved to", path);
    Ok(())
}

/// `multisig merge`: adds the signatures of `others`, copies of the same
/// transaction, to the file at `path`. The file is written only once every
/// copy has merged, so a copy that's refused leaves it as it was; the copies
/// themselves are never written.
fn handle_msig_merge(path: &str, others: &[String]) -> Result<(), String> {
    let mut tx = read_multisig_tx(path)?;
    let mut taken = Vec::with_capacity(others.len());
    for other in others {
        let copy = read_multisig_tx(other)?;
        let added = tx
            .merge(&copy)
            .map_err(|e| format!("{} not merged: {}", other, e))?;
        taken.push((other, added));
    }
    refresh_signatures_from_file(path, &mut tx)?;
    save_multisig_tx(path, &tx)?;
    // Only once saved: before that, nothing was taken.
    for (other, added) in taken {
        eprintln!("Took {} signature(s) from {}.", added, other);
    }
    print_signing_status(&tx, path);
    print_result("Multisig transaction saved to", path);
    Ok(())
}

/// `multisig submit`: builds the signed transaction and sends it. A file
/// without enough signatures is refused before anything leaves the machine.
fn handle_msig_submit(path: &str, network: &str, rpc_url: &Option<String>) -> Result<(), String> {
    let tx = read_multisig_tx(path)?;
    check_multisig_network(&tx, network)?;
    let signed_tx = tx
        .finish()
        .map_err(|e| format!("Can't submit yet: {}", e))?;

    let qp_client = make_qp_client(network, rpc_url)?;
    eprintln!("Submitting transaction...");
    let tx_hash = submit_transaction(&qp_client, &signed_tx)?;

    print_result("Transaction submitted", format!("{:#x}", tx_hash));
    Ok(())
}

/// Refuses, with the error clap gives for a usage error, a command line that
/// writes `--wallet`, `--network` or `--rpc-url` more than once.
///
/// clap refuses this itself when both are in the same place. But these three
/// can be written before or after a sub-command, and across those two places
/// clap takes the later one silently. A command that names two networks or
/// two wallets should stop, not pick one. Arguments meant to be repeated,
/// such as `--signer`, are not checked.
fn refuse_repeated_arguments(args: &[String]) -> Result<(), clap::Error> {
    use clap::CommandFactory;
    for name in ["--wallet", "--network", "--rpc-url"] {
        let with_value = format!("{}=", name);
        let count = args
            .iter()
            // Everything after a bare `--` is a value, never an argument.
            .take_while(|arg| arg.as_str() != "--")
            .filter(|arg| arg.as_str() == name || arg.starts_with(&with_value))
            .count();
        if count > 1 {
            return Err(Cli::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                format!("the argument '{}' cannot be used multiple times", name),
            ));
        }
    }
    Ok(())
}

/// Reads a command line into a command, as the program does when it starts.
///
/// It is apart from `run` so that a command line typed in a test passes the
/// same checks as the program's own.
fn parse_command(args: &[String]) -> Result<Cli, clap::Error> {
    refuse_repeated_arguments(args)?;
    Cli::try_parse_from(args)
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

    let args: Vec<String> = std::env::args().collect();
    // A refused command line, `--help` and `--version` all end the program
    // here, with the message and exit code clap gives each.
    let cli = parse_command(&args).unwrap_or_else(|e| e.exit());
    run_command(cli)
}

/// Runs one command.
///
/// It is apart from `run` so that a test can run a command as typed, without
/// being the program's own command line.
fn run_command(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Wallet { command } => match command {
            WalletCommands::Create {
                name,
                variant: VariantArg { variant },
                keychain,
                fido2,
                trezor,
            } => {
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
                    "{}",
                    yellow(
                        "Make sure to backup your seed phrase using the 'wallet export' command",
                        io::stderr().is_terminal(),
                    )
                );
                create_first_account(&vault, auth)?;
            }

            WalletCommands::Import {
                name,
                variant: VariantArg { variant },
                seed_file,
                keychain,
                fido2,
                v1,
            } => {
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
                    write_seed_phrase_to_new_file(&output_path, &seed_phrase)?;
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
                // Two questions, as the GUI's hold and dialog: deleting is
                // final, and afterwards only the seed phrase can bring the
                // funds back. The second is asked only after a yes.
                let confirmed = yes_no(&format!(
                    "Are you sure you want to remove wallet '{}' and all its data?",
                    name
                ))? && {
                    yes_no(&yellow(
                        "After the removal, its funds can only be recovered from its seed phrase. Do you have its seed phrase backed up?",
                        io::stderr().is_terminal(),
                    ))?
                };

                if confirmed {
                    let _ = keychain::delete_key(wallet_id);
                    KeyVault::remove_wallet(wallet_id)?;
                    eprintln!("✓ Wallet '{}' removed", name);
                } else {
                    // A failure, as for a cancelled transaction: whatever
                    // runs after this command must not take the wallet for
                    // removed.
                    return Err("Cancelled. Nothing was removed.".to_string());
                }
            }

            WalletCommands::List => {
                let wallets = KeyVault::list_wallets()?;
                if wallets.is_empty() {
                    eprintln!("No wallets found. Run 'wallet create' to create one.");
                } else {
                    println!("Wallets ({}):\n", wallets.len());
                    for entry in &wallets {
                        let data_path =
                            qpv2_core::db::get_wallet_dir(entry.id).map_err(|e| e.to_string())?;
                        // A wallet whose data can't be read is listed, with
                        // the reason, so it doesn't look deleted: its seed
                        // may still be recoverable from its folder.
                        let details = KeyVault::get_meta(entry.id)
                            .and_then(|info| Ok((info, KeyVault::get_all_lock_args(entry.id)?)));
                        let (name, wallet_info, accounts) = match (&entry.name, details) {
                            (Some(name), Ok((info, accounts))) => (name, info, accounts),
                            (_, details) => {
                                let reason = details
                                    .err()
                                    .unwrap_or_else(|| "its details can't be read".to_string());
                                println!(
                                    "  [{}] {}",
                                    entry.id,
                                    yellow(
                                        &format!("(data cannot be read: {})", reason),
                                        io::stdout().is_terminal(),
                                    )
                                );
                                println!("      Path                  : {}", data_path.display());
                                println!();
                                continue;
                            }
                        };

                        let auth_method_display = match wallet_info.auth_method {
                            AuthMethod::Password => "Password".to_string(),
                            AuthMethod::Keychain => keychain::display_name().to_string(),
                            AuthMethod::Fido2 { .. } => "FIDO2".to_string(),
                            // The model already names the device, e.g.
                            // "Trezor Safe 7".
                            AuthMethod::Trezor { ref model } => model.clone(),
                        };

                        println!("  [{}] {}", entry.id, name);
                        println!("      Variant               : {}", wallet_info.spx_variant);
                        println!("      Authentication        : {}", auth_method_display);
                        println!(
                            "      Passphrase            : {}",
                            if wallet_info.is_passphrase {
                                "yes"
                            } else {
                                "no"
                            }
                        );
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
                    print_result("Account", account.lock_args());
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
                        account.config().threshold(),
                        account.config().signers().len()
                    );
                    print_result("Account", account.lock_args());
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
                            println!("  Index  Account (lock args)");
                            println!("  ─────────────────────────────────────────────────────────────────────");
                            for (idx, account) in single.iter().enumerate() {
                                let signer = &account.config().signers()[0];
                                println!("  [{}]    {}", idx, account.lock_args());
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
                            println!("  Index  Type       Account (lock args)");
                            println!("  ─────────────────────────────────────────────────────────────────────");
                            for (idx, account) in multisig.iter().enumerate() {
                                let n = account.config().signers().len();
                                println!(
                                    "  [{}]    {}-of-{:<4}  {}",
                                    idx,
                                    account.config().threshold(),
                                    n,
                                    account.lock_args()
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
                context: ContextArg { context },
            } => {
                let (wallet_id, _) = find_wallet(&wallet.name)?;
                let variant = KeyVault::get_spx_variant(wallet_id)?;
                let vault = KeyVault::new(variant, wallet_id);

                let message_bytes = hex::decode(&message).map_err(|e| e.to_string())?;
                let auth = resolve_auth_key(wallet_id, "sign the message")?;

                let (signature, pub_key) =
                    vault.sign_message(auth, None, lock_args, message_bytes, context.as_deref())?;
                print_result("Signature", hex::encode(signature));
                print_result("Public Key", hex::encode(pub_key));
            }

            UtilCommands::Verify {
                variant: VariantArg { variant },
                public_key,
                message,
                signature,
                context: ContextArg { context },
            } => {
                let message_bytes = hex::decode(&message).map_err(|e| e.to_string())?;
                let public_key_bytes = hex::decode(&public_key).map_err(|e| e.to_string())?;
                let signature_bytes = hex::decode(&signature).map_err(|e| e.to_string())?;

                let is_valid = KeyVault::verify_message(
                    variant,
                    &public_key_bytes,
                    &message_bytes,
                    &signature_bytes,
                    context.as_deref(),
                )?;
                // An invalid signature is a failure, not a result: scripts check
                // the exit code, and a zero would let them carry on.
                if !is_valid {
                    return Err("The signature is invalid.".to_string());
                }
                eprintln!("✓ Signature is valid");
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
            network: NetworkArg { network, rpc_url },
            request_file,
        } => {
            let (wallet_id, _) = find_wallet(&wallet.name)?;
            handle_transfer(
                &SendCtx {
                    wallet_id,
                    lock_args: &lock_args,
                    fee_rate,
                    network: &network,
                    rpc_url: &rpc_url,
                    request_file: &request_file,
                },
                &to,
                &amount,
            )?;
        }

        Commands::Dao {
            wallet,
            network: NetworkArg { network, rpc_url },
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
                    request_file,
                } => {
                    handle_dao_deposit(
                        &SendCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            network: &network,
                            rpc_url: &rpc_url,
                            request_file: &request_file,
                        },
                        &amount,
                    )?;
                }
                DaoCommands::Prepare {
                    account: AccountArg { lock_args },
                    cell,
                    fee_rate,
                    request_file,
                } => {
                    let (tx_hash, index) = parse_cell(&cell)?;
                    handle_dao_prepare(
                        &SendCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            network: &network,
                            rpc_url: &rpc_url,
                            request_file: &request_file,
                        },
                        tx_hash,
                        index,
                    )?;
                }
                DaoCommands::Withdraw {
                    account: AccountArg { lock_args },
                    cell,
                    fee_rate,
                    request_file,
                } => {
                    let (tx_hash, index) = parse_cell(&cell)?;
                    handle_dao_withdraw(
                        &SendCtx {
                            wallet_id,
                            lock_args: &lock_args,
                            fee_rate,
                            network: &network,
                            rpc_url: &rpc_url,
                            request_file: &request_file,
                        },
                        tx_hash,
                        index,
                    )?;
                }
            }
        }

        Commands::Multisig {
            network: NetworkArg { network, rpc_url },
            command,
        } => match command {
            // Showing, merging and submitting use no wallet, so they take
            // none: anyone holding the file can do them.
            MsigCommands::Show { file } => handle_msig_show(&file)?,
            MsigCommands::Sign { wallet, file } => {
                let (wallet_id, _) = find_wallet(&wallet.name)?;
                handle_msig_sign(wallet_id, &file, &network)?;
            }
            MsigCommands::Merge { file, others } => handle_msig_merge(&file, &others)?,
            MsigCommands::Submit { file } => handle_msig_submit(&file, &network, &rpc_url)?,
        },
    }

    Ok(())
}

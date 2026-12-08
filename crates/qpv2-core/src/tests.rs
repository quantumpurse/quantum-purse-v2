//! Behaviour tests for the wallet functions the app and the CLI call.
//!
//! Each test that touches wallet storage opens its own throwaway store
//! (`TestStore`), so it never sees another test's wallets or the user's real
//! ones.

use crate::db::test::TestStore;
use crate::types::{
    AuthKey, AuthMethod, MultisigConfig, Signer, SingleSigConvention, SphincsPlusAccount,
    SpxVariant,
};
use crate::{KeyVault, SecureString, SecureVec};

/// Every SPHINCS+ parameter set a wallet can use.
const ALL_VARIANTS: [SpxVariant; 12] = [
    SpxVariant::Sha2128F,
    SpxVariant::Sha2128S,
    SpxVariant::Sha2192F,
    SpxVariant::Sha2192S,
    SpxVariant::Sha2256F,
    SpxVariant::Sha2256S,
    SpxVariant::Shake128F,
    SpxVariant::Shake128S,
    SpxVariant::Shake192F,
    SpxVariant::Shake192S,
    SpxVariant::Shake256F,
    SpxVariant::Shake256S,
];

/// A random 32-byte key, as Touch ID, a TPM or a security key gives one.
fn new_key() -> SecureVec {
    crate::utilities::get_random_bytes(32).unwrap()
}

/// `key` as the unlock a key-based wallet takes.
fn auth(key: &SecureVec) -> AuthKey {
    AuthKey::CryptoKey(key.clone())
}

/// A new key-based wallet with the usual settings, with its id and key.
fn key_wallet(name: &str) -> (KeyVault, u32, SecureVec) {
    key_wallet_with(name, SpxVariant::Sha2128F, false)
}

/// A new key-based wallet, made the way the app's Touch ID flow makes one,
/// with its id and key.
fn key_wallet_with(
    name: &str,
    variant: SpxVariant,
    is_passphrase: bool,
) -> (KeyVault, u32, SecureVec) {
    let key = new_key();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(variant, id);
    wallet
        .generate_master_seed(auth(&key), AuthMethod::Keychain, name, is_passphrase)
        .unwrap();
    (wallet, id, key)
}

/// A new key-based wallet imported from `seed_phrase`, with its id and key.
fn imported_wallet(
    seed_phrase: SecureString,
    name: &str,
    variant: SpxVariant,
    convention: SingleSigConvention,
    is_passphrase: bool,
) -> (KeyVault, u32, SecureVec) {
    let key = new_key();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(variant, id);
    wallet
        .import_seed_phrase(
            seed_phrase,
            auth(&key),
            AuthMethod::Keychain,
            name,
            convention,
            is_passphrase,
        )
        .unwrap();
    (wallet, id, key)
}

/// The addresses of `count` new accounts made on `wallet`.
fn new_accounts(
    wallet: &KeyVault,
    key: &SecureVec,
    passphrase: Option<&str>,
    count: u32,
) -> Vec<String> {
    (0..count)
        .map(|_| {
            wallet
                .gen_singlesig_account(auth(key), passphrase)
                .unwrap()
                .lock_args()
                .to_string()
        })
        .collect()
}

/// `account`'s key as the signer at `index` of a multisig.
fn signer_at(index: u8, account: &SphincsPlusAccount) -> Signer {
    let own = &account.config().signers()[0];
    Signer::new(index, own.variant(), own.pubkey().to_vec()).unwrap()
}

/// The public key `wallet` signs with for the account at `lock_args`, as
/// signing returns it.
fn signing_key(wallet: &KeyVault, key: &SecureVec, lock_args: &str) -> Vec<u8> {
    wallet
        .raw_sign(auth(key), None, lock_args.to_string(), vec![0u8; 32])
        .unwrap()
        .1
}

/// The address data the lock script makes for a single-sig account: its
/// five-byte config hashed with its public key, as hex. The hash is the
/// lock's rule, written out here on its own: 32-byte blake2b with the label
/// `ckb-sphincs+-sct`. It doesn't reuse the wallet's code, so a wrong label
/// there would make the two disagree.
fn lock_script_args(config: [u8; 5], public_key: &[u8]) -> String {
    let mut hasher = ckb_hash::Blake2bBuilder::new(32)
        .personal(b"ckb-sphincs+-sct")
        .build();
    hasher.update(&config);
    hasher.update(public_key);
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);
    hex::encode(hash)
}

/// The flag byte the lock script puts before a Sha2-128f public key: the
/// parameter set's number, 48, shifted left, with the lowest bit set when a
/// signature follows. Written out from the lock's rules, not from the
/// wallet's code.
const SHA2_128F_FLAG: u8 = 48 << 1;
const SHA2_128F_FLAG_SIGNED: u8 = (48 << 1) | 1;

/// Every file under `dir`, at any depth.
fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// A Trezor watch-only wallet holding `accounts`, with its id. The accounts
/// come from a software wallet, which stands in for the device.
fn hardware_wallet(name: &str, accounts: Vec<SphincsPlusAccount>) -> u32 {
    let id = crate::db::wallets::next_wallet_id().unwrap();
    KeyVault::add_hw_watch_only_wallet(
        id,
        name,
        SpxVariant::Sha2128F,
        "Trezor Safe 7",
        SingleSigConvention::Standard,
        accounts,
    )
    .unwrap();
    id
}

/// Wallet list should be empty when no wallet has been created.
#[test]
fn wallet_list_should_be_empty_when_no_wallet_has_been_created() {
    let _store = TestStore::new();
    assert!(KeyVault::list_wallets().unwrap().is_empty());
}

/// Wallet list should include a wallet, by its name, when it has been created.
#[test]
fn wallet_list_should_include_a_wallet_by_its_name_when_it_has_been_created() {
    let _store = TestStore::new();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let key = crate::utilities::get_random_bytes(32).unwrap();
    KeyVault::new(SpxVariant::Sha2128F, id)
        .generate_master_seed(
            AuthKey::CryptoKey(key),
            AuthMethod::Keychain,
            "Savings",
            false,
        )
        .unwrap();

    let wallets = KeyVault::list_wallets().unwrap();
    assert_eq!(wallets.len(), 1);
    assert_eq!(
        (wallets[0].id, wallets[0].name.as_deref()),
        (id, Some("Savings"))
    );
}

/// A wallet should give the same accounts as the original when it is
/// imported from the original's seed phrase.
///
/// Three accounts, so a mix-up in later accounts shows too, not only the
/// first. The copy is locked with a different key, because the user's key
/// on a new device is never the old one.
#[test]
fn wallet_should_give_the_original_accounts_when_imported_from_its_seed_phrase() {
    let _store = TestStore::new();

    let original_key = crate::utilities::get_random_bytes(32).unwrap();
    let original_id = crate::db::wallets::next_wallet_id().unwrap();
    let original = KeyVault::new(SpxVariant::Sha2128F, original_id);
    original
        .generate_master_seed(
            AuthKey::CryptoKey(original_key.clone()),
            AuthMethod::Keychain,
            "Original",
            false,
        )
        .unwrap();
    let original_accounts: Vec<String> = (0..3)
        .map(|_| {
            original
                .gen_singlesig_account(AuthKey::CryptoKey(original_key.clone()), None)
                .unwrap()
                .lock_args()
                .to_string()
        })
        .collect();
    let seed_phrase = original
        .export_seed_phrase(AuthKey::CryptoKey(original_key))
        .unwrap();

    let copy_key = crate::utilities::get_random_bytes(32).unwrap();
    let copy_id = crate::db::wallets::next_wallet_id().unwrap();
    let copy = KeyVault::new(SpxVariant::Sha2128F, copy_id);
    copy.import_seed_phrase(
        seed_phrase,
        AuthKey::CryptoKey(copy_key.clone()),
        AuthMethod::Keychain,
        "Copy",
        SingleSigConvention::Standard,
        false,
    )
    .unwrap();
    let copy_accounts: Vec<String> = (0..3)
        .map(|_| {
            copy.gen_singlesig_account(AuthKey::CryptoKey(copy_key.clone()), None)
                .unwrap()
                .lock_args()
                .to_string()
        })
        .collect();

    assert_eq!(copy_accounts, original_accounts);
}

/// A wallet should refuse to reveal its seed phrase when given a wrong
/// password.
///
/// The wrong password differs from the right one by a single character, the
/// closest a mistyped or guessed password gets.
#[test]
fn wallet_should_refuse_its_seed_phrase_when_given_a_wrong_password() {
    let _store = TestStore::new();
    let password = SecureString::from_string("correct horse battery staple 2026".into());
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    wallet
        .generate_master_seed(
            AuthKey::Password(password),
            AuthMethod::Password,
            "Savings",
            false,
        )
        .unwrap();

    let wrong = SecureString::from_string("correct horse battery staple 2027".into());
    assert!(wallet.export_seed_phrase(AuthKey::Password(wrong)).is_err());
}

/// A wallet should refuse to add an account, and leave its accounts as they
/// were, when given a key other than its own.
///
/// A key rather than a password: this covers wallets unlocked by Touch ID, a
/// TPM or a security key, where the test above covers password wallets.
#[test]
fn wallet_should_refuse_a_new_account_when_given_another_key() {
    let _store = TestStore::new();
    let key = crate::utilities::get_random_bytes(32).unwrap();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    wallet
        .generate_master_seed(
            AuthKey::CryptoKey(key.clone()),
            AuthMethod::Keychain,
            "Savings",
            false,
        )
        .unwrap();
    wallet
        .gen_singlesig_account(AuthKey::CryptoKey(key), None)
        .unwrap();
    let accounts_before = KeyVault::get_all_lock_args(id).unwrap();

    let other_key = crate::utilities::get_random_bytes(32).unwrap();
    assert!(wallet
        .gen_singlesig_account(AuthKey::CryptoKey(other_key), None)
        .is_err());
    assert_eq!(KeyVault::get_all_lock_args(id).unwrap(), accounts_before);
}

/// A wallet should refuse to sign when given a key other than its own.
///
/// It first signs the same message for the same account with its own key,
/// so the refusal can only come from the key, not from anything else in the
/// request.
#[test]
fn wallet_should_refuse_to_sign_when_given_another_key() {
    let _store = TestStore::new();
    let key = crate::utilities::get_random_bytes(32).unwrap();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    wallet
        .generate_master_seed(
            AuthKey::CryptoKey(key.clone()),
            AuthMethod::Keychain,
            "Savings",
            false,
        )
        .unwrap();
    let account = wallet
        .gen_singlesig_account(AuthKey::CryptoKey(key.clone()), None)
        .unwrap();
    let message = vec![7u8; 32];

    wallet
        .ckb_sign(
            AuthKey::CryptoKey(key),
            None,
            account.lock_args().to_string(),
            message.clone(),
        )
        .unwrap();

    let other_key = crate::utilities::get_random_bytes(32).unwrap();
    assert!(wallet
        .ckb_sign(
            AuthKey::CryptoKey(other_key),
            None,
            account.lock_args().to_string(),
            message
        )
        .is_err());
}

/// A wallet should refuse to open when given another wallet's key.
///
/// Both wallets are real and in the same store, which a random wrong key
/// would not test: if one wallet ever read the other's seed, the other's
/// key would open it. The wallet first opens with its own key, so the
/// refusal can only come from the key.
#[test]
fn wallet_should_refuse_to_open_when_given_another_wallets_key() {
    let _store = TestStore::new();

    let key_a = crate::utilities::get_random_bytes(32).unwrap();
    let id_a = crate::db::wallets::next_wallet_id().unwrap();
    let wallet_a = KeyVault::new(SpxVariant::Sha2128F, id_a);
    wallet_a
        .generate_master_seed(
            AuthKey::CryptoKey(key_a.clone()),
            AuthMethod::Keychain,
            "Wallet A",
            false,
        )
        .unwrap();

    let key_b = crate::utilities::get_random_bytes(32).unwrap();
    let id_b = crate::db::wallets::next_wallet_id().unwrap();
    let wallet_b = KeyVault::new(SpxVariant::Sha2128F, id_b);
    wallet_b
        .generate_master_seed(
            AuthKey::CryptoKey(key_b.clone()),
            AuthMethod::Keychain,
            "Wallet B",
            false,
        )
        .unwrap();

    wallet_b
        .export_seed_phrase(AuthKey::CryptoKey(key_b))
        .unwrap();
    assert!(wallet_b
        .export_seed_phrase(AuthKey::CryptoKey(key_a))
        .is_err());
}

/// A wallet should not open, even with its own key, when it has been
/// removed.
///
/// It opens with its key before it is removed, so the refusal afterwards
/// can only come from the removal.
#[test]
fn wallet_should_not_open_when_it_has_been_removed() {
    let _store = TestStore::new();
    let key = crate::utilities::get_random_bytes(32).unwrap();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    wallet
        .generate_master_seed(
            AuthKey::CryptoKey(key.clone()),
            AuthMethod::Keychain,
            "Savings",
            false,
        )
        .unwrap();
    wallet
        .export_seed_phrase(AuthKey::CryptoKey(key.clone()))
        .unwrap();

    KeyVault::remove_wallet(id).unwrap();

    assert!(wallet.export_seed_phrase(AuthKey::CryptoKey(key)).is_err());
}

/// A signature should verify with the account that made it, and not with
/// another account of the same wallet.
///
/// Each account's public key is read from the account as the wallet stores
/// it, not from what signing returns, so the signature is checked against
/// the account the user sees. The second account catches accounts that
/// wrongly share one key.
#[test]
fn signature_should_verify_only_with_the_account_that_made_it() {
    let _store = TestStore::new();
    let key = crate::utilities::get_random_bytes(32).unwrap();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    wallet
        .generate_master_seed(
            AuthKey::CryptoKey(key.clone()),
            AuthMethod::Keychain,
            "Savings",
            false,
        )
        .unwrap();
    let signer = wallet
        .gen_singlesig_account(AuthKey::CryptoKey(key.clone()), None)
        .unwrap();
    let other = wallet
        .gen_singlesig_account(AuthKey::CryptoKey(key.clone()), None)
        .unwrap();
    let message = vec![7u8; 32];

    let (signature, _) = wallet
        .raw_sign(
            AuthKey::CryptoKey(key),
            None,
            signer.lock_args().to_string(),
            message.clone(),
        )
        .unwrap();

    let verifies_with = |account: &SphincsPlusAccount| {
        matches!(
            KeyVault::raw_verify(
                SpxVariant::Sha2128F,
                account.config().signers()[0].pubkey(),
                &message,
                &signature,
            ),
            Ok(true)
        )
    };
    assert!(verifies_with(&signer));
    assert!(!verifies_with(&other));
}

/// A passphrase wallet should refuse to add an account, and leave its
/// accounts as they were, when given a wrong passphrase.
///
/// The right key is used both times, so the refusal can only come from the
/// passphrase. The wrong passphrase differs from the right one by a single
/// character. The first account is made with the right passphrase, as a
/// wallet's first account is what a later passphrase is checked against.
#[test]
fn passphrase_wallet_should_refuse_a_new_account_when_given_a_wrong_passphrase() {
    let _store = TestStore::new();
    let key = crate::utilities::get_random_bytes(32).unwrap();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    wallet
        .generate_master_seed(
            AuthKey::CryptoKey(key.clone()),
            AuthMethod::Keychain,
            "Savings",
            true,
        )
        .unwrap();
    wallet
        .gen_singlesig_account(AuthKey::CryptoKey(key.clone()), Some("orange river 42"))
        .unwrap();
    let accounts_before = KeyVault::get_all_lock_args(id).unwrap();

    assert!(wallet
        .gen_singlesig_account(AuthKey::CryptoKey(key), Some("orange river 43"))
        .is_err());
    assert_eq!(KeyVault::get_all_lock_args(id).unwrap(), accounts_before);
}

/// A passphrase wallet's account should not be reachable from its seed
/// phrase alone.
///
/// The seed phrase is imported into a wallet without a passphrase, as
/// someone who found the written-down phrase would, and its first account
/// must differ from the passphrase wallet's first account.
#[test]
fn passphrase_wallet_account_should_not_be_reachable_from_its_seed_phrase_alone() {
    let _store = TestStore::new();

    let key = crate::utilities::get_random_bytes(32).unwrap();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let protected = KeyVault::new(SpxVariant::Sha2128F, id);
    protected
        .generate_master_seed(
            AuthKey::CryptoKey(key.clone()),
            AuthMethod::Keychain,
            "Protected",
            true,
        )
        .unwrap();
    let protected_account = protected
        .gen_singlesig_account(AuthKey::CryptoKey(key.clone()), Some("orange river 42"))
        .unwrap()
        .lock_args()
        .to_string();
    let seed_phrase = protected
        .export_seed_phrase(AuthKey::CryptoKey(key))
        .unwrap();

    let finder_key = crate::utilities::get_random_bytes(32).unwrap();
    let finder_id = crate::db::wallets::next_wallet_id().unwrap();
    let finder = KeyVault::new(SpxVariant::Sha2128F, finder_id);
    finder
        .import_seed_phrase(
            seed_phrase,
            AuthKey::CryptoKey(finder_key.clone()),
            AuthMethod::Keychain,
            "Found phrase",
            SingleSigConvention::Standard,
            false,
        )
        .unwrap();
    let finder_account = finder
        .gen_singlesig_account(AuthKey::CryptoKey(finder_key), None)
        .unwrap()
        .lock_args()
        .to_string();
    assert_ne!(finder_account, protected_account);
}

// ── Security ───────────────────────────────────────────────────────────────

/// A wallet should accept only the unlock method it was created with.
///
/// A Touch ID or TPM wallet checked as a password wallet must be refused,
/// so it can never be opened through a path meant for another kind.
#[test]
fn wallet_should_accept_only_the_unlock_method_it_was_created_with() {
    let _store = TestStore::new();
    let (_wallet, id, _key) = key_wallet("Savings");

    assert!(KeyVault::check_auth_compatibility(id, &AuthMethod::Keychain).is_ok());
    assert!(KeyVault::check_auth_compatibility(id, &AuthMethod::Password).is_err());
}

/// A wallet should refuse to sign for an account it does not hold.
///
/// It first signs for its own account, so the refusal can only come from
/// the account being someone else's.
#[test]
fn wallet_should_refuse_to_sign_for_an_account_it_does_not_hold() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Mine");
    let own = new_accounts(&wallet, &key, None, 1).remove(0);
    let (other, _, other_key) = key_wallet("Someone else's");
    let foreign = new_accounts(&other, &other_key, None, 1).remove(0);
    let message = vec![7u8; 32];

    wallet
        .raw_sign(auth(&key), None, own, message.clone())
        .unwrap();
    assert!(wallet.raw_sign(auth(&key), None, foreign, message).is_err());
}

/// A wallet should refuse to sign for a saved account its seed didn't make.
///
/// Someone who can rewrite the account file can put another seed's account in
/// it, at the wallet's next number. The wallet first signs for its own
/// account, so the refusal can only come from the planted account's key not
/// being the one the seed derives at that number.
#[test]
fn wallet_should_refuse_to_sign_for_a_saved_account_its_seed_did_not_make() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    let (other, _, other_key) = key_wallet("Someone else's");
    let planted = other.gen_singlesig_account(auth(&other_key), None).unwrap();
    crate::db::add_singlesig_account(id, planted.clone()).unwrap();
    let own = new_accounts(&wallet, &key, None, 1).remove(0);
    let planted = planted.lock_args().to_string();
    let message = vec![7u8; 32];

    wallet
        .raw_sign(auth(&key), None, own, message.clone())
        .unwrap();
    assert!(wallet
        .ckb_sign(auth(&key), None, planted.clone(), message.clone())
        .is_err());
    assert!(wallet.raw_sign(auth(&key), None, planted, message).is_err());
}

/// A wallet should refuse to sign as one of its multisig accounts.
///
/// A multisig is signed by its signers' own accounts. Its number is only its
/// place in the wallet's list, not a key, so signing as the multisig would
/// use whichever key shares that number. The wallet first signs as its own
/// account, so the refusal can only come from the account being a multisig.
#[test]
fn wallet_should_refuse_to_sign_as_a_multisig_account() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    let own = wallet.gen_singlesig_account(auth(&key), None).unwrap();
    let (other, _, other_key) = key_wallet("Co-signer");
    let theirs = other.gen_singlesig_account(auth(&other_key), None).unwrap();
    let multisig =
        KeyVault::gen_multisig_account(id, vec![signer_at(0, &own), signer_at(1, &theirs)], 2, 0)
            .unwrap();
    let message = vec![7u8; 32];

    wallet
        .ckb_sign(
            auth(&key),
            None,
            own.lock_args().to_string(),
            message.clone(),
        )
        .unwrap();
    let multisig = multisig.lock_args().to_string();
    assert!(wallet
        .ckb_sign(auth(&key), None, multisig.clone(), message.clone())
        .is_err());
    assert!(wallet
        .raw_sign(auth(&key), None, multisig, message)
        .is_err());
}

/// Creating a wallet should refuse to replace an existing wallet's seed.
///
/// Replacing it would lose the old seed, and with it the funds, for good.
/// The old wallet must still open with its own key and give the same seed
/// phrase afterwards.
#[test]
fn creating_a_wallet_should_refuse_to_replace_an_existing_wallets_seed() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    let phrase_before = wallet.export_seed_phrase(auth(&key)).unwrap();

    let again = KeyVault::new(SpxVariant::Sha2128F, id).generate_master_seed(
        auth(&new_key()),
        AuthMethod::Keychain,
        "Another",
        false,
    );

    assert!(again.is_err());
    let phrase_after = wallet.export_seed_phrase(auth(&key)).unwrap();
    assert!(phrase_after == phrase_before);
}

/// Importing a wallet should refuse to replace an existing wallet's seed.
///
/// Replacing it would lose the old seed, and with it the funds, for good.
/// The old wallet must still open with its own key and give the same seed
/// phrase afterwards.
#[test]
fn importing_a_wallet_should_refuse_to_replace_an_existing_wallets_seed() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    let phrase_before = wallet.export_seed_phrase(auth(&key)).unwrap();
    let (other, _, other_key) = key_wallet("Other");
    let other_phrase = other.export_seed_phrase(auth(&other_key)).unwrap();

    let again = KeyVault::new(SpxVariant::Sha2128F, id).import_seed_phrase(
        other_phrase,
        auth(&new_key()),
        AuthMethod::Keychain,
        "Another",
        SingleSigConvention::Standard,
        false,
    );

    assert!(again.is_err());
    let phrase_after = wallet.export_seed_phrase(auth(&key)).unwrap();
    assert!(phrase_after == phrase_before);
}

/// Removing a wallet should leave the other wallets listed and openable.
#[test]
fn removing_a_wallet_should_leave_the_other_wallets_listed_and_openable() {
    let _store = TestStore::new();
    let (_a, id_a, _) = key_wallet("Wallet A");
    let (b, id_b, key_b) = key_wallet("Wallet B");

    KeyVault::remove_wallet(id_a).unwrap();

    let listed: Vec<u32> = KeyVault::list_wallets()
        .unwrap()
        .iter()
        .map(|w| w.id)
        .collect();
    assert_eq!(listed, vec![id_b]);
    assert!(b.export_seed_phrase(auth(&key_b)).is_ok());
}

/// A hardware wallet should hold no seed and have no seed phrase to give
/// out.
///
/// Its keys live on the device; a seed here would be a copy of them.
#[test]
fn hardware_wallet_should_hold_no_seed_and_give_out_no_seed_phrase() {
    let _store = TestStore::new();
    let (device, _, device_key) = key_wallet("Device");
    let account = device
        .gen_singlesig_account(auth(&device_key), None)
        .unwrap();
    let id = hardware_wallet("Trezor", vec![account]);

    assert!(KeyVault::is_hardware_wallet(id));
    assert!(!KeyVault::has_master_seed(id).unwrap());
    assert!(KeyVault::new(SpxVariant::Sha2128F, id)
        .export_seed_phrase(auth(&new_key()))
        .is_err());
}

/// `password` checked against the password rule the app and the CLI apply
/// before creating or importing a password wallet. The vault itself doesn't
/// apply it.
fn check_password(password: &str) -> Result<u32, String> {
    crate::utilities::validate_password(&SecureString::from_string(password.into()))
}

/// The password rule should refuse a password shorter than 20 characters,
/// and accept one of 20.
///
/// Both passwords have an uppercase letter, a lowercase letter, a digit and
/// a symbol, so length is the only difference.
#[test]
fn password_rule_should_refuse_a_password_shorter_than_20_characters() {
    assert!(check_password("Orange-River-42-abc").is_err());
    assert!(check_password("Orange-River-42-abcd").is_ok());
}

/// The password rule should refuse a password of 20 characters that lacks
/// an uppercase letter, a lowercase letter, a digit or a symbol.
///
/// Each password lacks exactly one kind, so each refusal can only come from
/// that kind.
#[test]
fn password_rule_should_refuse_a_password_missing_a_kind_of_character() {
    for password in [
        "orange-river-42-abcd", // no uppercase letter
        "ORANGE-RIVER-42-ABCD", // no lowercase letter
        "Orange-River-xy-abcd", // no digit
        "Orange River 42 abcd", // no symbol: a space doesn't count as one
    ] {
        assert!(check_password(password).is_err(), "{password}");
    }
}

/// The password rule should refuse a password of fewer than 20 characters
/// when its characters take more than one byte each.
///
/// The rule is about how much there is to guess, which is a matter of
/// characters. This password has 12: an uppercase letter, a lowercase
/// letter, a digit, a symbol and eight accented letters. Counted in bytes it
/// is 20 long.
#[test]
fn password_rule_should_count_characters_not_bytes() {
    assert!(check_password("Aa1!éééééééé").is_err());
}

/// The strength reported for a password should not depend on how many bytes
/// its characters take.
///
/// The strength tells the user how much there is to guess, which is a
/// matter of characters. Both passwords have 20: the same four, then 16 of
/// one non-ASCII character. That character takes two bytes in the first and
/// three in the second, and nothing else differs.
#[test]
fn password_strength_should_count_characters_not_bytes() {
    let two_byte = format!("Aa1!{}", "é".repeat(16));
    let three_byte = format!("Aa1!{}", "漢".repeat(16));

    let strength = check_password(&two_byte).unwrap();

    assert_eq!(check_password(&three_byte).unwrap(), strength);
}

/// Whether `error` gives away `seed_phrase`: all of it, or any three of its
/// words in a row. Single words are not counted, as a word such as "seed"
/// or "word" can be part of an honest message.
fn reveals_seed_phrase(error: &str, seed_phrase: &str) -> bool {
    let words: Vec<&str> = seed_phrase.split_whitespace().collect();
    words.windows(3).any(|run| error.contains(&run.join(" ")))
}

/// An error should not contain the password, key, passphrase or seed phrase
/// when an unlock or import fails.
///
/// Errors are shown on screen, written to the log file and pasted into bug
/// reports. A secret inside one would be copied to all of those. Each
/// failure below uses secrets that can be recognised in a message: both the
/// one that was tried and the right one.
#[test]
fn error_should_not_contain_a_secret_when_an_unlock_or_import_fails() {
    let _store = TestStore::new();

    // A wrong password.
    let password = "correct horse battery staple 2026";
    let wrong_password = "correct horse battery staple 2027";
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let password_wallet = KeyVault::new(SpxVariant::Sha2128F, id);
    password_wallet
        .generate_master_seed(
            AuthKey::Password(SecureString::from_string(password.into())),
            AuthMethod::Password,
            "Password wallet",
            false,
        )
        .unwrap();
    let error = password_wallet
        .export_seed_phrase(AuthKey::Password(SecureString::from_string(
            wrong_password.into(),
        )))
        .err()
        .unwrap();
    assert!(!error.contains(password), "{error}");
    assert!(!error.contains(wrong_password), "{error}");

    // A wrong key.
    let (key_based, _, key) = key_wallet("Key wallet");
    let wrong_key = new_key();
    let error = key_based
        .export_seed_phrase(auth(&wrong_key))
        .err()
        .unwrap();
    for secret in [&key, &wrong_key] {
        assert!(!error.contains(&hex::encode(&**secret)), "{error}");
        assert!(!error.contains(&hex::encode_upper(&**secret)), "{error}");
    }

    // A wrong passphrase.
    let (passphrase_wallet, _, passphrase_key) =
        key_wallet_with("Passphrase wallet", SpxVariant::Sha2128F, true);
    new_accounts(
        &passphrase_wallet,
        &passphrase_key,
        Some("orange river 42"),
        1,
    );
    let error = passphrase_wallet
        .gen_singlesig_account(auth(&passphrase_key), Some("orange river 43"))
        .err()
        .unwrap();
    assert!(!error.contains("orange river 42"), "{error}");
    assert!(!error.contains("orange river 43"), "{error}");

    // A seed phrase that cannot be imported: one word is not a word at all.
    let seed_phrase = key_based.export_seed_phrase(auth(&key)).unwrap();
    let mut words: Vec<&str> = seed_phrase.split_whitespace().collect();
    words[0] = "notaword";
    let misspelt = words.join(" ");
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let error = KeyVault::new(SpxVariant::Sha2128F, id)
        .import_seed_phrase(
            SecureString::from_string(misspelt.clone()),
            auth(&new_key()),
            AuthMethod::Keychain,
            "Misspelt",
            SingleSigConvention::Standard,
            false,
        )
        .err()
        .unwrap();
    assert!(!reveals_seed_phrase(&error, &misspelt), "{error}");

    // A seed phrase for another strength.
    let id = crate::db::wallets::next_wallet_id().unwrap();
    let error = KeyVault::new(SpxVariant::Sha2256F, id)
        .import_seed_phrase(
            SecureString::from_string(seed_phrase.to_string()),
            auth(&new_key()),
            AuthMethod::Keychain,
            "Other strength",
            SingleSigConvention::Standard,
            false,
        )
        .err()
        .unwrap();
    assert!(!reveals_seed_phrase(&error, &seed_phrase), "{error}");
}

/// Many newly created wallets should all have different seed phrases, and
/// none should be made of one repeated value.
///
/// This is a tripwire for a random source that is stuck or returns a
/// constant: such a seed gives a phrase of one or two words repeated. It
/// cannot show that the source is truly random, as a weak generator's output
/// looks just as varied. With an honest source, the chance of this test
/// failing is far below one in a billion billion.
#[test]
fn new_wallets_should_all_have_different_seed_phrases() {
    let _store = TestStore::new();
    let mut seen = std::collections::HashSet::new();

    for n in 0..32 {
        let (wallet, _, key) = key_wallet(&format!("Wallet {n}"));
        let seed_phrase = wallet.export_seed_phrase(auth(&key)).unwrap();
        let words: Vec<&str> = seed_phrase.split_whitespace().collect();
        let different_words: std::collections::HashSet<&str> = words.iter().copied().collect();

        assert!(different_words.len() >= words.len() / 2, "wallet {n}");
        assert!(seen.insert(words.join(" ")), "wallet {n}");
    }
}

// ── Recovery and passphrase ────────────────────────────────────────────────

/// A passphrase wallet should give the same accounts when imported from its
/// seed phrase with its passphrase.
#[test]
fn passphrase_wallet_should_give_the_same_accounts_when_imported_with_its_passphrase() {
    let _store = TestStore::new();
    let (original, _, key) = key_wallet_with("Original", SpxVariant::Sha2128F, true);
    let original_accounts = new_accounts(&original, &key, Some("orange river 42"), 2);
    let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();

    let (copy, _, copy_key) = imported_wallet(
        seed_phrase,
        "Copy",
        SpxVariant::Sha2128F,
        SingleSigConvention::Standard,
        true,
    );

    assert_eq!(
        new_accounts(&copy, &copy_key, Some("orange river 42"), 2),
        original_accounts
    );
}

/// A wallet should give the same accounts when imported from its seed
/// phrase
///
/// The parameter sets differ in seed size, hash or speed, so each is a
/// separate way recovery could break.
#[test]
fn wallet_should_recover_its_accounts_for_every_parameter_set() {
    let _store = TestStore::new();
    for variant in ALL_VARIANTS {
        let (original, _, key) = key_wallet_with(&format!("Original {variant}"), variant, false);
        let original_accounts = new_accounts(&original, &key, None, 1);
        let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();

        let (copy, _, copy_key) = imported_wallet(
            seed_phrase,
            &format!("Copy {variant}"),
            variant,
            SingleSigConvention::Standard,
            false,
        );

        assert_eq!(
            new_accounts(&copy, &copy_key, None, 1),
            original_accounts,
            "{variant}"
        );
    }
}

/// Importing should refuse a seed phrase made for a parameter set of
/// another strength.
///
/// A 128-bit wallet's phrase is shorter than a 256-bit wallet needs;
/// accepting it would show a wallet whose addresses are not the user's.
#[test]
fn import_should_refuse_a_seed_phrase_made_for_another_strength() {
    let _store = TestStore::new();
    let (original, _, key) = key_wallet("Original");
    let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();

    let id = crate::db::wallets::next_wallet_id().unwrap();
    let result = KeyVault::new(SpxVariant::Sha2256F, id).import_seed_phrase(
        seed_phrase,
        auth(&new_key()),
        AuthMethod::Keychain,
        "Copy",
        SingleSigConvention::Standard,
        false,
    );

    assert!(result.is_err());
}

/// A wallet imported with the v1 address format should remember that
/// format.
///
/// The format decides every address the wallet makes later; forgetting it
/// would hide the funds on the user's v1 addresses.
#[test]
fn wallet_imported_with_the_v1_format_should_remember_it() {
    let _store = TestStore::new();
    let (original, _, key) = key_wallet("Original");
    let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();

    let (_copy, copy_id, _) = imported_wallet(
        seed_phrase,
        "From v1",
        SpxVariant::Sha2128F,
        SingleSigConvention::V1,
        false,
    );

    assert_eq!(
        KeyVault::get_single_sig_convention(copy_id).unwrap(),
        SingleSigConvention::V1
    );
}

/// A wallet imported with the v1 address format should give the address the
/// lock script makes for the v1 config.
///
/// The v1 config is `80 00 01 01`: the standard `80 01 01 01` with no signer
/// required first. The expected address is hashed by the test itself, from
/// the lock script's rules and the key the wallet signs with. A wrong address
/// would hide the funds on the user's v1 addresses.
#[test]
fn v1_account_address_should_be_the_lock_scripts_address_for_the_v1_config() {
    let _store = TestStore::new();
    let (original, _, key) = key_wallet("Original");
    let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();
    let (v1, _, v1_key) = imported_wallet(
        seed_phrase,
        "From v1",
        SpxVariant::Sha2128F,
        SingleSigConvention::V1,
        false,
    );
    let account = new_accounts(&v1, &v1_key, None, 1).remove(0);
    let public_key = signing_key(&v1, &v1_key, &account);

    let expected = lock_script_args([0x80, 0x00, 0x01, 0x01, SHA2_128F_FLAG], &public_key);

    assert_eq!(account.trim_start_matches("0x"), expected);
}

/// Import should refuse a seed phrase when one of its words has been
/// replaced and the phrase's built-in check no longer matches.
///
/// A typo must not open a different, empty wallet. A seed phrase is standard
/// 18-word phrases in a row, each with its own check. That check doesn't
/// catch every replacement: for an 18-word phrase, about one in 64 still
/// makes a valid one. So the test picks a replacement the check does catch,
/// as judged by the seed-phrase library on its own, not by the wallet's
/// code.
#[test]
fn import_should_refuse_a_seed_phrase_when_a_word_has_been_replaced() {
    /// The length of each standard phrase a seed phrase is made of.
    const WORDS_PER_PHRASE: usize = 18;

    let _store = TestStore::new();
    let (original, _, key) = key_wallet("Original");
    let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();
    let mut words: Vec<&str> = seed_phrase.split_whitespace().collect();
    let replacement = bip39::Language::English
        .word_list()
        .iter()
        .copied()
        .find(|candidate| {
            let mut first_phrase = words[..WORDS_PER_PHRASE].to_vec();
            first_phrase[0] = *candidate;
            *candidate != words[0]
                && bip39::Mnemonic::parse_in_normalized(
                    bip39::Language::English,
                    &first_phrase.join(" "),
                )
                .is_err()
        })
        .unwrap();
    words[0] = replacement;

    let id = crate::db::wallets::next_wallet_id().unwrap();
    let result = KeyVault::new(SpxVariant::Sha2128F, id).import_seed_phrase(
        SecureString::from_string(words.join(" ")),
        auth(&new_key()),
        AuthMethod::Keychain,
        "With a typo",
        SingleSigConvention::Standard,
        false,
    );

    assert!(result.is_err());
}

/// A wallet should refuse a new account when it is given a passphrase but
/// was created without one.
///
/// A passphrase changes every address. Accepting one here would show the
/// user an empty wallet where their funds should be. The same call without
/// a passphrase is accepted, so the refusal can only come from it.
#[test]
fn wallet_made_without_a_passphrase_should_refuse_a_new_account_when_given_one() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Savings");

    let result = wallet.gen_singlesig_account(auth(&key), Some("orange river 42"));

    assert!(result.is_err());
    assert!(wallet.gen_singlesig_account(auth(&key), None).is_ok());
}

// ── Lock script rules ──────────────────────────────────────────────────────

/// An account's address should be the one the lock script makes from the
/// key the wallet signs with.
///
/// The expected address is hashed by the test itself from the lock script's
/// rules, the way the Trezor firmware builds it too: the config `80 01 01 01`
/// and the parameter set's flag, then the public key. A different address
/// would hold funds this wallet's signatures can never unlock.
#[test]
fn account_address_should_be_the_lock_scripts_address_for_its_signing_key() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Savings");
    let account = new_accounts(&wallet, &key, None, 1).remove(0);
    let public_key = signing_key(&wallet, &key, &account);

    let expected = lock_script_args([0x80, 0x01, 0x01, 0x01, SHA2_128F_FLAG], &public_key);

    assert_eq!(account.trim_start_matches("0x"), expected);
}

/// A transfer signature should be one the lock script accepts: the
/// account's config with the signed flag, its public key, then a signature
/// that verifies over the transaction's message.
///
/// The layout is written out from the lock script's rules, and the
/// signature is checked with the SPHINCS+ library directly, as the lock
/// script does; the Trezor firmware builds the same layout independently. A
/// rejected signature would leave the funds unable to move.
#[test]
fn transfer_signature_should_be_accepted_by_the_lock_script() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Savings");
    let account = new_accounts(&wallet, &key, None, 1).remove(0);
    let public_key = signing_key(&wallet, &key, &account);
    use fips205::slh_dsa_sha2_128f::{PublicKey, PK_LEN, SIG_LEN};
    use fips205::traits::{SerDes, Verifier};
    let message = vec![7u8; 32];

    let lock = wallet
        .ckb_sign(auth(&key), None, account, message.clone())
        .unwrap();

    assert_eq!(lock.len(), 5 + PK_LEN + SIG_LEN);
    assert_eq!(lock[..5], [0x80, 0x01, 0x01, 0x01, SHA2_128F_FLAG_SIGNED]);
    assert_eq!(lock[5..5 + PK_LEN], public_key[..]);
    let public_key = PublicKey::try_from_bytes(&public_key.try_into().unwrap()).unwrap();
    let signature: &[u8; SIG_LEN] = lock[5 + PK_LEN..].try_into().unwrap();
    assert!(public_key.verify(&message, signature, &[]));
}

/// A wallet's seed should never be stored in readable form.
///
/// Every file under the test's own store is searched, byte by byte, for the
/// seed phrase as text and for the seed itself, raw and as hex. The search
/// doesn't depend on file names or formats, so it keeps working if the
/// storage changes. Encrypted data looks random to it, so it can't judge
/// how strong the encryption is; the encryption tests cover that.
#[test]
fn wallet_seed_should_never_be_stored_in_readable_form() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Savings");
    new_accounts(&wallet, &key, None, 2);
    let seed_phrase = wallet.export_seed_phrase(auth(&key)).unwrap();
    let seed =
        crate::utilities::seed_phrase_to_entropy(SpxVariant::Sha2128F, &seed_phrase).unwrap();
    let leaks = [
        seed_phrase.as_bytes().to_vec(),
        seed.to_vec(),
        hex::encode(&*seed).into_bytes(),
        hex::encode_upper(&*seed).into_bytes(),
    ];

    let files = files_under(&crate::db::get_data_dir().unwrap());

    // Nothing written would make the search pass without looking at anything.
    assert!(!files.is_empty());
    for file in files {
        let contents = std::fs::read(&file).unwrap();
        for leak in &leaks {
            assert!(
                !contents
                    .windows(leak.len())
                    .any(|part| part == leak.as_slice()),
                "{}",
                file.display()
            );
        }
    }
}

// ── Accounts ───────────────────────────────────────────────────────────────

/// A wallet's accounts should be numbered from 0 in the order they are
/// created.
///
/// The number is the account's derivation index, the one recovery and a
/// device use to find the same key again.
#[test]
fn accounts_should_be_numbered_from_0_in_the_order_they_are_created() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Savings");

    let numbers: Vec<u32> = (0..3)
        .map(|_| {
            wallet
                .gen_singlesig_account(auth(&key), None)
                .unwrap()
                .index()
        })
        .collect();

    assert_eq!(numbers, vec![0, 1, 2]);
}

/// Storage should refuse an account whose number isn't the next one, and
/// save nothing.
///
/// Accounts are numbered in the order they're saved, and a single-sig
/// account's number is also the key it signs with, so an account saved under
/// another number would sign with a key that doesn't match its address. The
/// same accounts are accepted at the next number, so the refusal can only
/// come from the number.
#[test]
fn storage_should_refuse_an_account_that_is_not_next_in_number() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    new_accounts(&wallet, &key, None, 1);
    let single = MultisigConfig::new_singlesig(
        SpxVariant::Sha2128F,
        vec![1; 32],
        SingleSigConvention::Standard,
    );
    let multisig = MultisigConfig::new_multisig(
        0,
        2,
        vec![
            Signer::new(0, SpxVariant::Sha2128F, vec![1; 32]).unwrap(),
            Signer::new(1, SpxVariant::Sha2128F, vec![2; 32]).unwrap(),
        ],
    )
    .unwrap();

    assert!(
        crate::db::add_singlesig_account(id, SphincsPlusAccount::new(5, single.clone())).is_err()
    );
    assert!(
        crate::db::add_multisig_account(id, SphincsPlusAccount::new(5, multisig.clone())).is_err()
    );
    assert_eq!(KeyVault::get_singlesig_accounts(id).unwrap().len(), 1);
    assert!(KeyVault::get_multisig_accounts(id).unwrap().is_empty());

    assert!(crate::db::add_singlesig_account(id, SphincsPlusAccount::new(1, single)).is_ok());
    assert!(crate::db::add_multisig_account(id, SphincsPlusAccount::new(0, multisig)).is_ok());
}

/// Recovering accounts should create the same accounts as making them one
/// by one.
#[test]
fn recovering_accounts_should_create_the_accounts_made_one_by_one() {
    let _store = TestStore::new();
    let (original, _, key) = key_wallet("Original");
    let original_accounts = new_accounts(&original, &key, None, 3);
    let seed_phrase = original.export_seed_phrase(auth(&key)).unwrap();
    let (copy, copy_id, copy_key) = imported_wallet(
        seed_phrase,
        "Copy",
        SpxVariant::Sha2128F,
        SingleSigConvention::Standard,
        false,
    );

    let recovered = copy.recover_accounts(auth(&copy_key), None, 3).unwrap();

    assert_eq!(recovered, original_accounts);
    assert_eq!(
        KeyVault::get_singlesig_lock_args(copy_id).unwrap(),
        original_accounts
    );
}

/// A batch of derived addresses should match the accounts made one by one,
/// from any starting number.
#[test]
fn account_batch_should_match_the_accounts_made_one_by_one_from_any_start() {
    let _store = TestStore::new();
    let (wallet, _, key) = key_wallet("Savings");
    let made = new_accounts(&wallet, &key, None, 3);

    assert_eq!(
        wallet
            .try_gen_account_batch(auth(&key), None, 0, 3)
            .unwrap(),
        made
    );
    assert_eq!(
        wallet
            .try_gen_account_batch(auth(&key), None, 1, 2)
            .unwrap(),
        made[1..].to_vec()
    );
}

/// A batch of derived addresses should not create accounts in the wallet.
///
/// The batch helps recovery look ahead; creating accounts from it would
/// fill the wallet with accounts the user never asked for.
#[test]
fn account_batch_should_not_create_accounts() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");

    wallet
        .try_gen_account_batch(auth(&key), None, 0, 3)
        .unwrap();

    assert!(KeyVault::get_all_lock_args(id).unwrap().is_empty());
}

/// Looking up an account by its address should find that account.
#[test]
fn account_lookup_should_find_an_account_by_its_address() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    let addresses = new_accounts(&wallet, &key, None, 2);

    let found = KeyVault::get_account(id, &addresses[1]).unwrap().unwrap();

    assert_eq!(
        (found.index(), found.lock_args()),
        (1, addresses[1].as_str())
    );
}

/// Looking up another wallet's address should find nothing.
#[test]
fn account_lookup_should_find_nothing_for_another_wallets_address() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    new_accounts(&wallet, &key, None, 1);
    let (other, _, other_key) = key_wallet("Someone else's");
    let foreign = new_accounts(&other, &other_key, None, 1).remove(0);

    assert!(KeyVault::get_account(id, &foreign).unwrap().is_none());
}

/// A multisig account should be created when at least one of its signers is
/// the wallet's own key, even though the others are not.
#[test]
fn multisig_account_should_be_created_when_a_signer_is_the_wallets_own_key() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    let own = wallet.gen_singlesig_account(auth(&key), None).unwrap();
    let (other, _, other_key) = key_wallet("Co-signer");
    let theirs = other.gen_singlesig_account(auth(&other_key), None).unwrap();

    let multisig =
        KeyVault::gen_multisig_account(id, vec![signer_at(0, &own), signer_at(1, &theirs)], 2, 0)
            .unwrap();

    let stored: Vec<String> = KeyVault::get_multisig_accounts(id)
        .unwrap()
        .into_iter()
        .map(|account| account.lock_args().to_string())
        .collect();
    assert_eq!(stored, vec![multisig.lock_args().to_string()]);
    assert!(KeyVault::get_all_lock_args(id)
        .unwrap()
        .contains(&multisig.lock_args().to_string()));
}

/// Multisig accounts should be numbered from 0 in the order they are
/// created, and each should come back with the number it was saved under.
///
/// The account a caller gets back is the one the wallet stores; a different
/// number on either side would make the two disagree about the account.
#[test]
fn multisig_accounts_should_be_numbered_in_order_and_returned_as_saved() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    let own = wallet.gen_singlesig_account(auth(&key), None).unwrap();
    let (other, _, other_key) = key_wallet("Co-signer");
    let theirs = other.gen_singlesig_account(auth(&other_key), None).unwrap();

    let returned: Vec<(String, u32)> = [2, 1]
        .into_iter()
        .map(|threshold| {
            let multisig = KeyVault::gen_multisig_account(
                id,
                vec![signer_at(0, &own), signer_at(1, &theirs)],
                threshold,
                0,
            )
            .unwrap();
            (multisig.lock_args().to_string(), multisig.index())
        })
        .collect();
    let stored: Vec<(String, u32)> = KeyVault::get_multisig_accounts(id)
        .unwrap()
        .into_iter()
        .map(|account| (account.lock_args().to_string(), account.index()))
        .collect();

    let numbers: Vec<u32> = returned.iter().map(|(_, number)| *number).collect();
    assert_eq!(numbers, vec![0, 1]);
    assert_eq!(stored, returned);
}

/// A multisig account creation should be refused when none of its signers is the
/// wallet's own key.
///
/// The wallet could never sign for it. The wallet has an account of its
/// own, so the refusal can only come from the signers.
#[test]
fn multisig_account_should_be_refused_when_no_signer_is_the_wallets_own_key() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    new_accounts(&wallet, &key, None, 1);
    let (a, _, a_key) = key_wallet("Co-signer A");
    let first = a.gen_singlesig_account(auth(&a_key), None).unwrap();
    let (b, _, b_key) = key_wallet("Co-signer B");
    let second = b.gen_singlesig_account(auth(&b_key), None).unwrap();

    let result =
        KeyVault::gen_multisig_account(id, vec![signer_at(0, &first), signer_at(1, &second)], 2, 0);

    assert!(result.is_err());
}

/// A wallet's id and one account of its own, followed by one account from
/// each of `others` other wallets: the parties of a multisig.
fn multisig_parties(others: usize) -> (u32, Vec<SphincsPlusAccount>) {
    let (wallet, id, key) = key_wallet("Mine");
    let mut accounts = vec![wallet.gen_singlesig_account(auth(&key), None).unwrap()];
    for n in 0..others {
        let (other, _, other_key) = key_wallet(&format!("Co-signer {n}"));
        accounts.push(other.gen_singlesig_account(auth(&other_key), None).unwrap());
    }
    (id, accounts)
}

/// A multisig account should be refused when its threshold is zero.
///
/// A threshold of zero asks for no signature at all. Funds sent to such an
/// account could be taken by anyone, or by no one, depending on how the
/// lock script reads it. The same signers with a threshold of one are
/// accepted, so the refusal can only come from the zero.
#[test]
fn multisig_account_should_be_refused_when_its_threshold_is_zero() {
    let _store = TestStore::new();
    let (id, parties) = multisig_parties(1);
    let signers = || vec![signer_at(0, &parties[0]), signer_at(1, &parties[1])];

    assert!(KeyVault::gen_multisig_account(id, signers(), 0, 0).is_err());
    assert!(KeyVault::gen_multisig_account(id, signers(), 1, 0).is_ok());
}

/// A multisig account should be refused when more of its signers are
/// required than its threshold allows.
///
/// With a threshold of one, exactly one signature unlocks the account. If
/// the first two signers must both sign, no set of signatures can ever
/// satisfy both rules, and funds sent there are locked for good. The same
/// signers with one required signer are accepted, so the refusal can only
/// come from the two.
#[test]
fn multisig_account_should_be_refused_when_it_requires_more_signers_than_its_threshold() {
    let _store = TestStore::new();
    let (id, parties) = multisig_parties(2);
    let signers = || {
        vec![
            signer_at(0, &parties[0]),
            signer_at(1, &parties[1]),
            signer_at(2, &parties[2]),
        ]
    };

    assert!(KeyVault::gen_multisig_account(id, signers(), 1, 2).is_err());
    assert!(KeyVault::gen_multisig_account(id, signers(), 1, 1).is_ok());
}

/// A multisig account should be refused when two of its signers have the
/// same key.
///
/// The holder of that key could give both signatures and meet a threshold
/// of two alone, so the account would be weaker than it looks. With another
/// party's key in the second place the account is accepted, so the refusal
/// can only come from the repeated key.
#[test]
fn multisig_account_should_be_refused_when_two_signers_have_the_same_key() {
    let _store = TestStore::new();
    let (id, parties) = multisig_parties(1);
    let with_second = |second: &SphincsPlusAccount| {
        KeyVault::gen_multisig_account(
            id,
            vec![signer_at(0, &parties[0]), signer_at(1, second)],
            2,
            0,
        )
    };

    assert!(with_second(&parties[0]).is_err());
    assert!(with_second(&parties[1]).is_ok());
}

/// A multisig account creation should be refused on a hardware wallet.
///
/// The device only signs for its own single-sig accounts, so funds sent to
/// such a multisig could never be spent from this wallet.
#[test]
fn multisig_account_should_be_refused_on_a_hardware_wallet() {
    let _store = TestStore::new();
    let (device, _, device_key) = key_wallet("Device");
    let device_account = device
        .gen_singlesig_account(auth(&device_key), None)
        .unwrap();
    let id = hardware_wallet("Trezor", vec![device_account.clone()]);
    let (other, _, other_key) = key_wallet("Co-signer");
    let theirs = other.gen_singlesig_account(auth(&other_key), None).unwrap();

    let result = KeyVault::gen_multisig_account(
        id,
        vec![signer_at(0, &device_account), signer_at(1, &theirs)],
        2,
        0,
    );

    assert!(result.is_err());
}

/// The wallet's own signers in a multisig should be found at their places,
/// with their accounts' addresses.
///
/// The wallet's key is the second signer, so a wrong place shows.
#[test]
fn local_signers_should_be_the_wallets_own_keys_at_their_places() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    let own = wallet.gen_singlesig_account(auth(&key), None).unwrap();
    let (other, _, other_key) = key_wallet("Co-signer");
    let theirs = other.gen_singlesig_account(auth(&other_key), None).unwrap();
    let config =
        MultisigConfig::new_multisig(0, 2, vec![signer_at(0, &theirs), signer_at(1, &own)])
            .unwrap();

    let local = KeyVault::find_local_signers(id, &config).unwrap();

    assert_eq!(local.len(), 1);
    assert_eq!(
        (local[0].signer.index(), local[0].lock_args.as_str()),
        (1, own.lock_args())
    );
}

/// A co-signing request for a multisig with none of the wallet's keys
/// should be refused, as there is nothing for the wallet to sign.
#[test]
fn cosigning_should_be_refused_when_the_multisig_has_none_of_the_wallets_keys() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Mine");
    new_accounts(&wallet, &key, None, 1);
    let (a, _, a_key) = key_wallet("Co-signer A");
    let first = a.gen_singlesig_account(auth(&a_key), None).unwrap();
    let (b, _, b_key) = key_wallet("Co-signer B");
    let second = b.gen_singlesig_account(auth(&b_key), None).unwrap();
    let config =
        MultisigConfig::new_multisig(0, 2, vec![signer_at(0, &first), signer_at(1, &second)])
            .unwrap();

    assert!(KeyVault::find_local_signers(id, &config).is_err());
}

/// A hardware wallet should store a new account whose number is the next
/// one.
#[test]
fn hardware_wallet_should_store_a_new_account_that_is_next_in_number() {
    let _store = TestStore::new();
    let (device, _, device_key) = key_wallet("Device");
    let accounts: Vec<SphincsPlusAccount> = (0..2)
        .map(|_| {
            device
                .gen_singlesig_account(auth(&device_key), None)
                .unwrap()
        })
        .collect();
    let id = hardware_wallet("Trezor", vec![accounts[0].clone()]);

    KeyVault::add_hw_watch_only_account(id, accounts[1].clone()).unwrap();

    assert_eq!(
        KeyVault::get_singlesig_lock_args(id).unwrap(),
        vec![
            accounts[0].lock_args().to_string(),
            accounts[1].lock_args().to_string()
        ]
    );
}

/// A hardware wallet should refuse a new account whose number is not the
/// next one, and keep its accounts as they were.
///
/// Signing asks the device for the key at the account's number, so an
/// account stored under the wrong number would sign with the wrong key.
#[test]
fn hardware_wallet_should_refuse_a_new_account_that_is_not_next_in_number() {
    let _store = TestStore::new();
    let (device, _, device_key) = key_wallet("Device");
    let accounts: Vec<SphincsPlusAccount> = (0..3)
        .map(|_| {
            device
                .gen_singlesig_account(auth(&device_key), None)
                .unwrap()
        })
        .collect();
    let id = hardware_wallet("Trezor", vec![accounts[0].clone()]);

    assert!(KeyVault::add_hw_watch_only_account(id, accounts[2].clone()).is_err());
    assert_eq!(
        KeyVault::get_singlesig_lock_args(id).unwrap(),
        vec![accounts[0].lock_args().to_string()]
    );
}

// ── Storage integrity ──────────────────────────────────────────────────────

/// A wallet opened again should keep its accounts and continue their
/// numbering.
#[test]
fn wallet_opened_again_should_keep_its_accounts_and_continue_their_numbering() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    let earlier = new_accounts(&wallet, &key, None, 2);

    let reopened = KeyVault::new(SpxVariant::Sha2128F, id);
    let next = reopened.gen_singlesig_account(auth(&key), None).unwrap();

    assert_eq!(next.index(), 2);
    let stored = KeyVault::get_singlesig_lock_args(id).unwrap();
    assert_eq!(stored[..2], earlier[..]);
    assert_eq!(stored[2], next.lock_args());
}

/// A wallet should remember the parameter set it was created with.
///
/// A parameter set other than the usual one, so a fallback to the usual one
/// shows.
#[test]
fn wallet_should_remember_its_parameter_set() {
    let _store = TestStore::new();
    let (_wallet, id, _key) = key_wallet_with("Savings", SpxVariant::Shake192S, false);

    assert_eq!(
        KeyVault::get_spx_variant(id).unwrap(),
        SpxVariant::Shake192S
    );
}

/// A wallet should remember its name, unlock method and settings.
#[test]
fn wallet_should_remember_its_name_unlock_method_and_settings() {
    let _store = TestStore::new();
    let (_wallet, id, _key) = key_wallet_with("Savings", SpxVariant::Shake192S, true);

    let meta = KeyVault::get_meta(id).unwrap();

    assert_eq!(meta.name, "Savings");
    assert_eq!(meta.spx_variant, SpxVariant::Shake192S);
    assert!(matches!(meta.auth_method, AuthMethod::Keychain));
    assert_eq!(meta.single_sig_convention, SingleSigConvention::Standard);
    assert!(meta.is_passphrase);
}

/// A software wallet should hold a seed and not count as a hardware wallet.
#[test]
fn software_wallet_should_hold_a_seed_and_not_count_as_a_hardware_wallet() {
    let _store = TestStore::new();
    let (_wallet, id, _key) = key_wallet("Savings");

    assert!(KeyVault::has_master_seed(id).unwrap());
    assert!(!KeyVault::is_hardware_wallet(id));
}

/// A wallet should exist once created, and not before.
#[test]
fn wallet_should_exist_once_created_and_not_before() {
    let _store = TestStore::new();
    let id = crate::db::wallets::next_wallet_id().unwrap();
    assert!(!KeyVault::wallet_exists(id));

    KeyVault::new(SpxVariant::Sha2128F, id)
        .generate_master_seed(auth(&new_key()), AuthMethod::Keychain, "Savings", false)
        .unwrap();

    assert!(KeyVault::wallet_exists(id));
}

/// The store should report a wallet once one is created, and none before.
#[test]
fn store_should_report_a_wallet_once_one_is_created_and_none_before() {
    let _store = TestStore::new();
    assert!(!KeyVault::any_wallet_exists().unwrap());

    key_wallet("Savings");

    assert!(KeyVault::any_wallet_exists().unwrap());
}

/// A new wallet number should never be one an existing wallet has.
///
/// A reused number would write the new wallet over an existing one.
#[test]
fn new_wallet_number_should_never_be_an_existing_wallets() {
    let _store = TestStore::new();
    let (_a, id_a, _) = key_wallet("Wallet A");
    let (_b, id_b, _) = key_wallet("Wallet B");

    let next = crate::db::wallets::next_wallet_id().unwrap();

    assert!(next != id_a && next != id_b);
}

/// A new wallet number should never be one an existing wallet has, when a
/// wallet in the middle has been removed.
///
/// Counting the wallets would give the number of the last one here: three
/// wallets less one leaves two, and the last wallet's number is 2. The new
/// wallet would then be written over it.
#[test]
fn new_wallet_number_should_never_be_an_existing_wallets_after_one_is_removed() {
    let _store = TestStore::new();
    let (_first, id_first, _) = key_wallet("First");
    let (_second, id_second, _) = key_wallet("Second");
    let (_third, id_third, _) = key_wallet("Third");
    KeyVault::remove_wallet(id_second).unwrap();

    let next = crate::db::wallets::next_wallet_id().unwrap();

    assert!(next != id_first && next != id_third);
}

/// Creating a wallet should refuse a name another wallet already has.
///
/// Two wallets of one name could be mixed up when choosing which to open or
/// remove.
#[test]
fn creating_a_wallet_should_refuse_a_name_another_wallet_has() {
    let _store = TestStore::new();
    key_wallet("Savings");

    let id = crate::db::wallets::next_wallet_id().unwrap();
    let result = KeyVault::new(SpxVariant::Sha2128F, id).generate_master_seed(
        auth(&new_key()),
        AuthMethod::Keychain,
        "Savings",
        false,
    );

    assert!(result.is_err());
    assert_eq!(KeyVault::list_wallets().unwrap().len(), 1);
}

/// Renaming a wallet should show the new name in the wallet list.
#[test]
fn renaming_a_wallet_should_show_the_new_name_in_the_list() {
    let _store = TestStore::new();
    let (_wallet, id, _key) = key_wallet("Savings");

    crate::db::wallets::rename_wallet(id, "Holiday fund").unwrap();

    assert_eq!(
        KeyVault::list_wallets().unwrap()[0].name.as_deref(),
        Some("Holiday fund")
    );
}

/// Renaming a wallet should refuse a name another wallet has, and keep the
/// old name.
#[test]
fn renaming_a_wallet_should_refuse_a_name_another_wallet_has() {
    let _store = TestStore::new();
    key_wallet("Savings");
    let (_wallet, id, _key) = key_wallet("Holiday fund");

    assert!(crate::db::wallets::rename_wallet(id, "Savings").is_err());
    assert_eq!(KeyVault::get_meta(id).unwrap().name, "Holiday fund");
}

/// Renaming a wallet should refuse an empty name, and keep the old name.
#[test]
fn renaming_a_wallet_should_refuse_an_empty_name() {
    let _store = TestStore::new();
    let (_wallet, id, _key) = key_wallet("Savings");

    assert!(crate::db::wallets::rename_wallet(id, "").is_err());
    assert_eq!(KeyVault::get_meta(id).unwrap().name, "Savings");
}

/// A wallet should never be written over when its stored data cannot be
/// read.
///
/// Damaged is not the same as absent: the seed may still be recoverable.
/// Each of the wallet's files is damaged in turn, on its own, as a failing
/// disk would do it. Whichever file it is, a new wallet must get another
/// number, creating a wallet at the damaged one's number must be refused,
/// and that attempt must leave every one of the wallet's files as it was.
/// A refusal alone would not show that: an attempt can fail after it has
/// already written.
///
/// The test reaches into the store's files to damage them, so it will need
/// rewriting when the storage changes.
#[test]
fn wallet_should_never_be_written_over_when_its_stored_data_cannot_be_read() {
    let _store = TestStore::new();
    let (wallet, id, key) = key_wallet("Savings");
    new_accounts(&wallet, &key, None, 1);
    let wallet_dir = crate::db::get_wallet_dir(id).unwrap();
    // Every file of the wallet with its bytes, in a fixed order.
    let stored = || {
        let mut files: Vec<_> = files_under(&wallet_dir)
            .into_iter()
            .map(|file| {
                let bytes = std::fs::read(&file).unwrap();
                (file, bytes)
            })
            .collect();
        files.sort();
        files
    };
    let files = files_under(&wallet_dir);
    // No file would make the loop pass without damaging anything.
    assert!(!files.is_empty());

    for file in files {
        let intact = std::fs::read(&file).unwrap();
        std::fs::write(&file, b"\x00damaged\xff").unwrap();
        let before = stored();

        let next = crate::db::wallets::next_wallet_id().unwrap();
        let written_over = KeyVault::new(SpxVariant::Sha2128F, id).generate_master_seed(
            auth(&new_key()),
            AuthMethod::Keychain,
            "Replacement",
            false,
        );

        assert_ne!(next, id, "{}", file.display());
        assert!(written_over.is_err(), "{}", file.display());
        assert!(stored() == before, "{}", file.display());
        std::fs::write(&file, &intact).unwrap();
    }
}

// ── Display ────────────────────────────────────────────────────────────────

/// Wallets should be listed in the order they were created.
#[test]
fn wallets_should_be_listed_in_the_order_they_were_created() {
    let _store = TestStore::new();
    for name in ["First", "Second", "Third"] {
        key_wallet(name);
    }

    let names: Vec<Option<String>> = KeyVault::list_wallets()
        .unwrap()
        .into_iter()
        .map(|w| w.name)
        .collect();

    let expected = ["First", "Second", "Third"].map(|name| Some(name.to_string()));
    assert_eq!(names, expected);
}

// ── Upgrading from RC7 ─────────────────────────────────────────────────────

/// A wallet record saved by RC7 should still read, as a wallet without a
/// passphrase.
///
/// RC7 saved no `is_passphrase` field, because it had no passphrase feature,
/// so every wallet it made has none. The record below is the one RC7 writes
/// for a password wallet, field for field.
#[test]
fn wallet_record_from_rc7_should_read_as_having_no_passphrase() {
    let rc7 = r#"{
        "name": "RC7-QA",
        "spx_variant": "Sha2128F",
        "auth_method": { "type": "Password" },
        "single_sig_convention": "Standard"
    }"#;

    let info: crate::types::WalletInfo = serde_json::from_str(rc7).unwrap();

    assert_eq!(info.name, "RC7-QA");
    assert!(!info.is_passphrase);
}

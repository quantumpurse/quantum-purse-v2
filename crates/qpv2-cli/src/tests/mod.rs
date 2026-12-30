//! Behaviour tests for the CLI.
//!
//! A test that touches wallet storage makes a throwaway store first. The
//! core refuses storage without one, so no test can reach the user's real
//! wallets.
//!
//! The same holds for keys: a test that reaches the keychain makes a mock
//! keychain first, and the keychain crate refuses a call without one, so no
//! test can reach the system keychain.
//!
//! A test runs a command as a user types it, through `qp`, and then looks at
//! the result through the core's public functions or the files the command
//! wrote.

pub(crate) mod macros;
pub(crate) mod stand_ins;

use super::*;
use keychain::hw_backed::mock::MockKeychain;
use qpv2_core::db::test::TestStore;
use stand_ins::{prepare_answers, printed, TestFile};

/// A password that passes the password rule.
const GOOD_PASSWORD: &str = "Orange-River-42-abcd";

/// A password that breaks the password rule: it is far too short.
const WEAK_PASSWORD: &str = "Aa1!aaaa";

/// `args` as a command line, with the program's name in front.
fn command_line(args: &[&str]) -> Vec<String> {
    std::iter::once("qp")
        .chain(args.iter().copied())
        .map(String::from)
        .collect()
}

/// Runs `qp` with `args`, as typed after the program's name, and gives it
/// `typed` as the answers to its questions, one line for each.
fn qp(args: &[&str], typed: &[&str]) -> Result<(), String> {
    let cli = parse_command(&command_line(args)).map_err(|e| e.to_string())?;
    prepare_answers(typed);
    run_command(cli)
}

/// The names of all wallets, in the order they are listed.
fn wallet_names() -> Vec<String> {
    KeyVault::list_wallets()
        .unwrap()
        .into_iter()
        .map(|wallet| wallet.name.expect("A wallet's data cannot be read."))
        .collect()
}

/// The number of the wallet called `name`.
fn wallet_id(name: &str) -> u32 {
    KeyVault::list_wallets()
        .unwrap()
        .into_iter()
        .find(|wallet| wallet.name.as_deref() == Some(name))
        .map(|wallet| wallet.id)
        .expect("No wallet has that name.")
}

/// Creates a wallet called `name` with `qp wallet create`, unlocked through
/// the mock keychain, and gives its number.
fn keychain_wallet(name: &str) -> u32 {
    let create = [
        "wallet",
        "create",
        name,
        "--variant",
        "Sha2128F",
        "--keychain",
    ];
    qp(&create, &[]).unwrap();
    wallet_id(name)
}

/// The key of the wallet with number `id`, as the mock keychain holds it.
fn key_of(id: u32) -> AuthKey {
    AuthKey::CryptoKey(keychain::retrieve_key(id, "use the wallet in a test").unwrap())
}

/// Whether the wallet with number `id` still opens with its own key.
fn opens_with_its_key(id: u32) -> bool {
    let Ok(key) = keychain::retrieve_key(id, "open the wallet in a test") else {
        return false;
    };
    KeyVault::new(SpxVariant::Sha2128F, id)
        .export_seed_phrase(AuthKey::CryptoKey(key))
        .is_ok()
}

/// The seed phrase of the wallet with number `id`, as the core gives it for
/// the wallet's own key.
fn seed_phrase_of(id: u32) -> SecureString {
    KeyVault::new(SpxVariant::Sha2128F, id)
        .export_seed_phrase(key_of(id))
        .unwrap()
}

/// The accounts of the wallet with number `id`, each by its lock args, in a
/// fixed order.
fn accounts_of(id: u32) -> Vec<String> {
    let mut accounts = KeyVault::get_all_lock_args(id).unwrap();
    accounts.sort();
    accounts
}

/// The public key of the first account of the wallet with number `id`.
fn public_key_of(id: u32) -> Vec<u8> {
    let accounts = KeyVault::get_all_accounts(id).unwrap();
    accounts[0].config().signers()[0].pubkey().to_vec()
}

/// A raw signature of `message` by the first account of the wallet with
/// number `id`, as a multisig transaction takes it from a signer, and that
/// account's public key.
fn signature_by(id: u32, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let account = KeyVault::get_all_accounts(id).unwrap().remove(0);
    KeyVault::new(SpxVariant::Sha2128F, id)
        .raw_sign(
            key_of(id),
            None,
            account.lock_args().to_string(),
            message.to_vec(),
        )
        .unwrap()
}

/// A message signature of `message` by the first account of the wallet with
/// number `id`, as `util sign` makes it, and that account's public key.
fn message_signature_by(id: u32, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let account = KeyVault::get_all_accounts(id).unwrap().remove(0);
    KeyVault::new(SpxVariant::Sha2128F, id)
        .sign_message(
            key_of(id),
            None,
            account.lock_args().to_string(),
            message.to_vec(),
            None,
        )
        .unwrap()
}

/// Whether `text` gives away `seed_phrase`: all of it, or any three of its
/// words in a row. Single words are not counted, as a word such as "seed"
/// can be part of an honest message.
fn reveals_seed_phrase(text: &str, seed_phrase: &str) -> bool {
    let words: Vec<&str> = seed_phrase.split_whitespace().collect();
    words.windows(3).any(|run| text.contains(&run.join(" ")))
}

/// Every file under `dir`, in its subfolders too.
fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// Should stop a CLI test when it touches wallet storage without a store of
/// its own, so it can never read or change the user's real wallets.
///
/// The core has the same test for itself, but it doesn't cover this crate:
/// the guard reaches the CLI's tests only through a feature this crate's
/// manifest turns on, and this test fails if that is ever dropped.
#[test]
#[should_panic(expected = "without a TestStore")]
fn a_cli_test_should_fail_when_it_touches_wallet_storage_without_a_test_store() {
    let _ = find_wallet(&None);
}

/// A CLI test should fail when it reaches the keychain without the mock.
///
/// A test's wallet numbers are the numbers of real wallets too. A CLI test
/// that reached the system keychain could read, replace or delete the key of
/// the user's own wallet with that number.
///
/// Choosing a new wallet's number asks the keychain whether a key is stored,
/// so it stands here for every command that reaches the keychain. The
/// keychain crate has the same test for itself, but the mock reaches the
/// CLI's tests only through a feature this crate's manifest turns on, and
/// this test fails if that is ever dropped.
#[test]
#[should_panic(expected = "without a MockKeychain")]
fn a_cli_test_should_fail_when_it_reaches_the_keychain_without_the_mock() {
    let _store = TestStore::new();
    let _ = new_wallet_id();
}

/// `wallet delete` should remove the named wallet and its key, and leave
/// every other wallet and its key.
///
/// Deleting is final. Removing another wallet, or another wallet's key, would
/// destroy funds the user never meant to touch. The wallet deleted here is
/// the middle one of three, so neither "the first" nor "the last" can pass
/// for "the named one".
#[test]
fn wallet_delete_should_remove_the_named_wallet_and_its_key_and_leave_the_others() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let first = keychain_wallet("first");
    let second = keychain_wallet("second");
    let third = keychain_wallet("third");

    qp(&["wallet", "delete", "second"], &["yes", "yes"]).unwrap();

    assert_eq!(wallet_names(), ["first", "third"]);
    assert!(!keychain::key_exists(second).unwrap());
    assert!(opens_with_its_key(first));
    assert!(opens_with_its_key(third));
}

/// `wallet export` should give the named wallet's seed phrase, not another
/// wallet's.
///
/// The seed phrase is the user's backup. A phrase taken from another wallet
/// would be written down as this wallet's backup, and would restore the wrong
/// funds on the day it is needed. The wallet exported here is the middle one
/// of three.
#[test]
fn wallet_export_should_give_the_named_wallets_seed_phrase() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("first");
    let second = keychain_wallet("second");
    keychain_wallet("third");
    let saved = TestFile::new("export-named");

    qp(&["wallet", "export", "second", "-o", saved.path()], &[]).unwrap();

    let phrase = fs::read_to_string(saved.path()).unwrap();
    assert!(phrase.trim() == &*seed_phrase_of(second));
}

/// `account new` should add the account to the named wallet and to no other.
///
/// An account added to another wallet has an address the user takes for this
/// wallet's. Coins sent to it are covered by the other wallet's backup, not
/// by the one the user believes protects them.
#[test]
fn account_new_should_add_the_account_to_the_named_wallet_and_to_no_other() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let first = keychain_wallet("first");
    let second = keychain_wallet("second");
    let third = keychain_wallet("third");
    let first_before = accounts_of(first);
    let second_before = accounts_of(second);
    let third_before = accounts_of(third);

    qp(&["account", "new", "--wallet", "second"], &[]).unwrap();

    assert_eq!(accounts_of(second).len(), second_before.len() + 1);
    assert_eq!(accounts_of(first), first_before);
    assert_eq!(accounts_of(third), third_before);
}

/// `wallet rename` should rename the named wallet and no other.
///
/// A name put on the wrong wallet misleads every later command given by
/// name: the user then deletes, exports or pays from a wallet they did not
/// mean.
#[test]
fn wallet_rename_should_rename_the_named_wallet_and_no_other() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let first = keychain_wallet("first");
    let second = keychain_wallet("second");
    let third = keychain_wallet("third");

    qp(&["wallet", "rename", "second", "renamed"], &[]).unwrap();

    assert_eq!(wallet_names(), ["first", "renamed", "third"]);
    assert_eq!(wallet_id("first"), first);
    assert_eq!(wallet_id("renamed"), second);
    assert_eq!(wallet_id("third"), third);
}

/// A command should be refused when no wallet is named and more than one
/// exists.
///
/// Picking one for the user would show a seed phrase, or add an account, for
/// a wallet they did not choose.
#[test]
fn command_should_be_refused_when_no_wallet_is_named_and_more_than_one_exists() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let first = keychain_wallet("first");
    let second = keychain_wallet("second");
    let first_before = accounts_of(first);
    let second_before = accounts_of(second);
    let saved = TestFile::new("export-unnamed");

    let export = qp(&["wallet", "export", "-o", saved.path()], &[]);
    let new_account = qp(&["account", "new"], &[]);

    assert!(export.is_err());
    assert!(!saved.exists());
    assert!(new_account.is_err());
    assert_eq!(accounts_of(first), first_before);
    assert_eq!(accounts_of(second), second_before);
}

/// A command should be refused when the named wallet does not exist.
///
/// Falling back to another wallet would act on one the user did not name,
/// after a mere slip in typing.
#[test]
fn command_should_be_refused_when_the_named_wallet_does_not_exist() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let real = keychain_wallet("real");
    let real_before = accounts_of(real);
    let saved = TestFile::new("export-ghost");

    let export = qp(&["wallet", "export", "ghost", "-o", saved.path()], &[]);
    let new_account = qp(&["account", "new", "--wallet", "ghost"], &[]);
    let delete = qp(&["wallet", "delete", "ghost"], &["yes"]);

    assert!(export.is_err());
    assert!(!saved.exists());
    assert!(new_account.is_err());
    assert_eq!(accounts_of(real), real_before);
    assert!(delete.is_err());
    assert_eq!(wallet_names(), ["real"]);
    assert!(opens_with_its_key(real));
}

/// A command should use the only wallet when none is named and exactly one
/// exists.
///
/// This is the other side of the two refusals above: with one wallet there
/// is nothing to choose between.
#[test]
fn command_should_use_the_only_wallet_when_none_is_named() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let only = keychain_wallet("only");
    let before = accounts_of(only).len();
    let saved = TestFile::new("export-only");

    qp(&["account", "new"], &[]).unwrap();
    qp(&["wallet", "export", "-o", saved.path()], &[]).unwrap();

    assert_eq!(accounts_of(only).len(), before + 1);
    let phrase = fs::read_to_string(saved.path()).unwrap();
    assert!(phrase.trim() == &*seed_phrase_of(only));
}

/// `wallet delete` should remove nothing when the answer is not "yes".
///
/// The question is the only thing between a slip and a wallet lost for good.
/// "no", an empty line and no answer at all must each leave the wallet and
/// its key as they were.
#[test]
fn wallet_delete_should_remove_nothing_when_the_answer_is_not_yes() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let kept = keychain_wallet("kept");
    let not_yes: [&[&str]; 3] = [&["no"], &[""], &[]];

    for typed in not_yes {
        let _ = qp(&["wallet", "delete", "kept"], typed);

        assert_eq!(wallet_names(), ["kept"]);
        assert!(opens_with_its_key(kept));
    }
}

/// `wallet delete` should remove nothing unless the user also confirms that
/// the seed phrase is backed up.
///
/// Once the wallet is gone, its funds can be recovered only from its seed
/// phrase. A "yes" to the first question, then "no", an empty line or no
/// answer to the second, must leave the wallet and its key as they were.
#[test]
fn wallet_delete_should_remove_nothing_unless_the_seed_phrase_backup_is_confirmed() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let kept = keychain_wallet("kept");
    let not_backed_up: [&[&str]; 3] = [&["yes", "no"], &["yes", ""], &["yes"]];

    for typed in not_backed_up {
        let _ = qp(&["wallet", "delete", "kept"], typed);

        assert_eq!(wallet_names(), ["kept"]);
        assert!(opens_with_its_key(kept));
    }
}

/// `wallet export` should refuse to write over an existing file.
///
/// The file already there may be the only backup of another wallet. Writing
/// over it would lose that wallet's seed phrase without a word.
#[test]
fn wallet_export_should_refuse_to_write_over_an_existing_file() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("mine");
    let saved = TestFile::new("export-existing");
    fs::write(saved.path(), "another wallet's backup").unwrap();

    let export = qp(&["wallet", "export", "mine", "-o", saved.path()], &[]);

    assert!(export.is_err());
    let content = fs::read_to_string(saved.path()).unwrap();
    assert_eq!(content, "another wallet's backup");
}

/// A new wallet should take a number that has no stored key.
///
/// A key can outlive its wallet's folder, as when the folder is removed by
/// hand. That key is the only way to open the wallet if its folder is found
/// again, so a new wallet must not take its number and must leave it as it
/// was.
#[test]
fn new_wallet_should_take_a_number_that_has_no_stored_key() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("stays");
    let lost = keychain_wallet("lost");
    let lost_key = keychain::retrieve_key(lost, "note the key in a test").unwrap();
    // The folder goes and the key stays: the core removes a wallet's data
    // and knows nothing of the keychain.
    KeyVault::remove_wallet(lost).unwrap();

    let new = keychain_wallet("new");

    assert_ne!(new, lost);
    let kept_key = keychain::retrieve_key(lost, "check the key in a test").unwrap();
    assert!(kept_key.as_ref() == lost_key.as_ref());
    assert!(opens_with_its_key(new));
}

/// `wallet create` should be refused when two unlock methods are asked for,
/// and create nothing.
///
/// Choosing one of the two for the user would leave them believing the
/// wallet is protected in a way it is not.
#[test]
fn wallet_create_should_be_refused_when_two_unlock_methods_are_asked_for() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let pairs = [
        ["--keychain", "--fido2"],
        ["--keychain", "--trezor"],
        ["--fido2", "--trezor"],
    ];

    for [one, other] in pairs {
        let create = [
            "wallet",
            "create",
            "both",
            "--variant",
            "Sha2128F",
            one,
            other,
        ];
        let outcome = qp(&create, &[]);

        assert!(outcome.is_err(), "accepted: {one} {other}");
        assert!(wallet_names().is_empty());
        // 0 is the number the first wallet would have taken.
        assert!(!keychain::key_exists(0).unwrap());
    }
}

/// A seed phrase saved to a file should be readable by its owner only.
///
/// Whoever reads the file owns the wallet. On a shared computer, a file
/// other users can read gives them the funds.
#[cfg(unix)]
#[test]
fn seed_phrase_saved_to_a_file_should_be_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("mine");
    let saved = TestFile::new("export-mode");

    qp(&["wallet", "export", "mine", "-o", saved.path()], &[]).unwrap();

    let mode = fs::metadata(saved.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0, "the file's mode is {:o}", mode & 0o777);
}

/// A seed phrase saved to a file should be readable only by the account
/// that saved it, on Windows too.
///
/// Windows has no file mode: a new file takes its folder's access list, and
/// in a folder other accounts can read, that gives them the funds. So the
/// file must carry its own access list, with one entry, for the account
/// that ran the export.
#[cfg(windows)]
#[test]
fn seed_phrase_saved_to_a_file_should_be_readable_by_its_owner_only() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("mine");
    let saved = TestFile::new("export-mode");

    qp(&["wallet", "export", "mine", "-o", saved.path()], &[]).unwrap();

    let access_list = access_list_of(saved.path());
    assert!(
        access_list.takes_nothing_from_folder,
        "the file takes its folder's access list"
    );
    assert_eq!(access_list.allowed, vec![account_id_from_whoami()]);
    assert_eq!(access_list.other_entries, 0);
}

/// The id (SID) of the account running the tests, as Windows' own `whoami`
/// reports it: a second opinion, independent of the wallet's code.
#[cfg(windows)]
fn account_id_from_whoami() -> String {
    // One line: "computer\name","S-1-5-21-…"
    let output = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("whoami didn't run");
    let line = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let id = line.rsplit(',').next().unwrap().trim_matches('"');
    assert!(id.starts_with("S-1-"), "unexpected whoami output: {line}");
    id.to_string()
}

/// What a file's access list holds.
#[cfg(windows)]
struct AccessList {
    /// The list is the file's own: no entry comes from its folder.
    takes_nothing_from_folder: bool,
    /// The id (SID) of each account an entry allows access to.
    allowed: Vec<String>,
    /// Entries of any other kind.
    other_entries: usize,
}

/// The access list of the file at `path`.
#[cfg(windows)]
fn access_list_of(path: &str) -> AccessList {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetAce, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    };

    // The kind of entry that allows access (ACCESS_ALLOWED_ACE_TYPE).
    const ALLOWS_ACCESS: u8 = 0;

    let wide_path: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut entries: *mut ACL = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide_path` is NUL-terminated, and `entries` and `descriptor`
    // are valid places for the results.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut entries,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, ERROR_SUCCESS, "reading the access list failed");
    assert!(!entries.is_null(), "the file has no access list");

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `descriptor` came from the call above, and the other two are
    // valid places for the results.
    let read = unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    assert_ne!(read, 0, "reading the access list's flags failed");

    let mut access_list = AccessList {
        takes_nothing_from_folder: control & SE_DACL_PROTECTED != 0,
        allowed: Vec::new(),
        other_entries: 0,
    };
    // SAFETY: `entries` points into `descriptor`, which is freed only below.
    let count = unsafe { (*entries).AceCount };
    for index in 0..u32::from(count) {
        let mut entry: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `entries` is valid, and `index` is below its count.
        assert_ne!(unsafe { GetAce(entries, index, &mut entry) }, 0);
        // SAFETY: every entry starts with a header.
        let kind = unsafe { (*entry.cast::<ACE_HEADER>()).AceType };
        if kind == ALLOWS_ACCESS {
            // SAFETY: an entry of this kind is an `ACCESS_ALLOWED_ACE`, whose
            // account id starts at `SidStart`.
            let id = unsafe {
                let sid = std::ptr::addr_of_mut!((*entry.cast::<ACCESS_ALLOWED_ACE>()).SidStart);
                crate::sid_text(sid.cast())
            };
            access_list.allowed.push(id.unwrap());
        } else {
            access_list.other_entries += 1;
        }
    }
    // SAFETY: Windows allocated `descriptor`, and nothing uses it or
    // `entries` after this.
    unsafe { LocalFree(descriptor) };
    access_list
}

/// A wallet exported to a file should come back with the same accounts when
/// imported from that file.
///
/// The saved file is the backup. If it did not restore the same accounts,
/// the user would learn it on the day the original is gone.
#[test]
fn wallet_exported_to_a_file_should_come_back_with_the_same_accounts() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let original = keychain_wallet("original");
    qp(&["account", "new", "--wallet", "original"], &[]).unwrap();
    qp(&["account", "new", "--wallet", "original"], &[]).unwrap();
    let saved = TestFile::new("export-import");
    qp(&["wallet", "export", "original", "-o", saved.path()], &[]).unwrap();

    let import = [
        "wallet",
        "import",
        "restored",
        "--variant",
        "Sha2128F",
        "--seed-file",
        saved.path(),
        "--keychain",
    ];
    qp(&import, &[]).unwrap();
    let restored = wallet_id("restored");
    let still_missing = accounts_of(original)
        .len()
        .saturating_sub(accounts_of(restored).len());
    for _ in 0..still_missing {
        qp(&["account", "new", "--wallet", "restored"], &[]).unwrap();
    }

    assert_eq!(accounts_of(restored), accounts_of(original));
}

/// `wallet create` should be refused when the two typed passwords differ,
/// and create nothing.
///
/// The password is typed unseen. Without the second entry agreeing, one slip
/// would lock the wallet behind a password nobody knows.
#[test]
fn wallet_create_should_be_refused_when_the_two_typed_passwords_differ() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let create = ["wallet", "create", "mine", "--variant", "Sha2128F"];

    let outcome = qp(&create, &[GOOD_PASSWORD, "Orange-River-42-abce"]);

    assert!(outcome.is_err());
    assert!(wallet_names().is_empty());
    // The same command is accepted once the two entries agree, so the
    // refusal above was for their difference.
    qp(&create, &[GOOD_PASSWORD, GOOD_PASSWORD]).unwrap();
    assert_eq!(wallet_names(), ["mine"]);
}

/// `wallet create` should refuse a password that breaks the password rule,
/// and create nothing.
///
/// The password is all that stands between a copy of the wallet's files and
/// its seed. The core holds the rule; this checks the command applies it.
#[test]
fn wallet_create_should_refuse_a_password_that_breaks_the_password_rule() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let create = ["wallet", "create", "mine", "--variant", "Sha2128F"];

    let outcome = qp(&create, &[WEAK_PASSWORD, WEAK_PASSWORD]);

    assert!(outcome.is_err());
    assert!(wallet_names().is_empty());
    // The same command is accepted with a password that keeps the rule, so
    // the refusal above was for the password.
    qp(&create, &[GOOD_PASSWORD, GOOD_PASSWORD]).unwrap();
    assert_eq!(wallet_names(), ["mine"]);
}

/// `wallet import` should refuse a password that breaks the password rule,
/// and create nothing.
///
/// An imported wallet holds the same seed as a created one, so it needs the
/// same protection.
#[test]
fn wallet_import_should_refuse_a_password_that_breaks_the_password_rule() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("source");
    let saved = TestFile::new("import-weak");
    qp(&["wallet", "export", "source", "-o", saved.path()], &[]).unwrap();
    let import = [
        "wallet",
        "import",
        "mine",
        "--variant",
        "Sha2128F",
        "--seed-file",
        saved.path(),
    ];

    let outcome = qp(&import, &[WEAK_PASSWORD, WEAK_PASSWORD]);

    assert!(outcome.is_err());
    assert_eq!(wallet_names(), ["source"]);
    // The same command is accepted with a password that keeps the rule, so
    // the refusal above was for the password.
    qp(&import, &[GOOD_PASSWORD, GOOD_PASSWORD]).unwrap();
    assert_eq!(wallet_names(), ["source", "mine"]);
}

/// A command should be refused when an option that takes one value is given
/// twice.
///
/// Taking one of the two silently could pay an address, or act on a wallet,
/// other than the one the user had in mind. The command lines are only read
/// here, never run: a line that was wrongly accepted must not go on to pay.
///
/// `--wallet`, `--network` and `--rpc-url` can be given before and after a
/// sub-command. Given once in each place, the argument parser alone would
/// take the later one silently, so the first three lines are the ones that
/// show the command refusing.
///
/// Each line is first shown to be accepted with the option given once, so
/// its refusal can only be for the option given again.
#[test]
fn command_should_be_refused_when_an_option_that_takes_one_value_is_given_twice() {
    let transfer = ["transfer", "--account", "aa", "--to", "x", "--amount", "1"];
    let transfer_on_testnet = [
        "transfer",
        "--network",
        "testnet",
        "--account",
        "aa",
        "--to",
        "x",
        "--amount",
        "1",
    ];
    // Each command line with an option given once, and that option given
    // again at the end of the line.
    let cases: [(&[&str], [&str; 2]); 9] = [
        (&["account", "--wallet", "a", "new"], ["--wallet", "b"]),
        (
            &["dao", "--network", "testnet", "list"],
            ["--network", "mainnet"],
        ),
        (
            &["dao", "--rpc-url", "http://a", "list"],
            ["--rpc-url", "http://b"],
        ),
        (&["account", "new", "--wallet", "a"], ["--wallet", "b"]),
        (&transfer, ["--to", "y"]),
        (&transfer, ["--account", "bb"]),
        (&transfer, ["--amount", "2"]),
        (&transfer_on_testnet, ["--network", "mainnet"]),
        (
            &["wallet", "create", "a", "--variant", "Sha2128F"],
            ["--variant", "Sha2256S"],
        ),
    ];

    for (once, again) in cases {
        let twice: Vec<&str> = once.iter().copied().chain(again).collect();

        let accepted = parse_command(&command_line(once));
        let refused = parse_command(&command_line(&twice));

        assert!(accepted.is_ok(), "refused: {}", once.join(" "));
        assert!(refused.is_err(), "accepted: {}", twice.join(" "));
    }
}

/// A multisig account should get the threshold, the required count and the
/// signer order given on the command line.
///
/// These three decide who can spend from the account. An account made with
/// other values than the user typed is controlled by other people, or by
/// fewer of them, than the user agreed to. Their own key is given in the
/// middle here, so an account that put it first would be caught.
#[test]
fn multisig_account_should_get_the_rules_given_on_the_command_line() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let partner_a = keychain_wallet("partner-a");
    let partner_b = keychain_wallet("partner-b");
    let signer = |id: u32| format!("Sha2128F:{}", hex::encode(public_key_of(id)));
    let (first, second, third) = (signer(partner_a), signer(mine), signer(partner_b));

    let new_multisig = [
        "account",
        "new-multisig",
        "--wallet",
        "mine",
        "--threshold",
        "2",
        "--required-first-n",
        "1",
        "--signer",
        &first,
        "--signer",
        &second,
        "--signer",
        &third,
    ];
    qp(&new_multisig, &[]).unwrap();

    let accounts = KeyVault::get_multisig_accounts(mine).unwrap();
    assert_eq!(accounts.len(), 1);
    let config = &accounts[0].config();
    assert_eq!(config.threshold(), 2);
    assert_eq!(config.required_first_n(), 1);
    let order: Vec<Vec<u8>> = config
        .signers()
        .iter()
        .map(|signer| signer.pubkey().to_vec())
        .collect();
    let given = [
        public_key_of(partner_a),
        public_key_of(mine),
        public_key_of(partner_b),
    ];
    assert_eq!(order, given);
}

/// `util verify` should fail when the message, the key or the signature was
/// changed.
///
/// A script trusts this command's result. A changed message that still
/// passed would let a forged payment or statement through.
#[test]
fn util_verify_should_fail_when_the_message_the_key_or_the_signature_was_changed() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let other = keychain_wallet("other");
    let message = vec![7u8; 32];
    let (signature, public_key) = message_signature_by(mine, &message);
    let verify = |public_key: &[u8], message: &[u8], signature: &[u8]| {
        let verify = [
            "util",
            "verify",
            "--variant",
            "Sha2128F",
            "--public-key",
            &hex::encode(public_key),
            "--message",
            &hex::encode(message),
            "--signature",
            &hex::encode(signature),
        ];
        qp(&verify, &[])
    };
    let mut changed_message = message.clone();
    changed_message[0] ^= 1;
    let mut changed_signature = signature.clone();
    changed_signature[0] ^= 1;
    let other_key = public_key_of(other);

    // The signature passes as it was made, so each failure below is for the
    // one thing that was changed.
    assert!(verify(&public_key, &message, &signature).is_ok());
    assert!(verify(&public_key, &changed_message, &signature).is_err());
    assert!(verify(&other_key, &message, &signature).is_err());
    assert!(verify(&public_key, &message, &changed_signature).is_err());
}

/// `wallet export` to a file should not print the seed phrase.
///
/// Asking for a file is asking for the phrase to stay off the screen, where
/// it can be read over a shoulder, kept in the terminal's scrollback, or
/// caught in a screen recording. The same export without a file does print
/// it, so a pass here cannot come from output that was never seen.
#[test]
fn wallet_export_to_a_file_should_not_print_the_seed_phrase() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let phrase = seed_phrase_of(mine);
    let saved = TestFile::new("export-quiet");
    printed::take();

    qp(&["wallet", "export", "mine", "-o", saved.path()], &[]).unwrap();

    let (out, err) = printed::take();
    assert!(!reveals_seed_phrase(&out, &phrase));
    assert!(!reveals_seed_phrase(&err, &phrase));
    qp(&["wallet", "export", "mine"], &[]).unwrap();
    let (out, _) = printed::take();
    assert!(reveals_seed_phrase(&out, &phrase));
}

/// What `util sign` prints should verify with `util verify`.
///
/// A script takes the signature and the public key from the two lines this
/// command prints. Lines in the wrong order, cut short or mixed with other
/// text would give whoever receives them a signature that does not check.
/// Each line is read with or without the label a terminal gets.
#[test]
fn what_util_sign_prints_should_verify_with_util_verify() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let account = KeyVault::get_all_lock_args(mine).unwrap().remove(0);
    let message = hex::encode([7u8; 32]);
    printed::take();

    let sign = ["util", "sign", "--account", &account, "--message", &message];
    qp(&sign, &[]).unwrap();

    let (out, _) = printed::take();
    let values: Vec<&str> = out
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .collect();
    assert_eq!(values.len(), 2, "util sign printed:\n{out}");
    let verify = [
        "util",
        "verify",
        "--variant",
        "Sha2128F",
        "--public-key",
        values[1],
        "--message",
        &message,
        "--signature",
        values[0],
    ];
    assert!(qp(&verify, &[]).is_ok());
}

/// A message signed with `--context` should verify with that context only.
///
/// The context says what a signature is for, such as confirming a multisig's
/// setup. If either command ignored it, a signature made for one purpose
/// would pass for another, and one made elsewhere with the context would fail.
#[test]
fn a_message_signed_with_a_context_should_verify_with_that_context_only() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let account = KeyVault::get_all_lock_args(mine).unwrap().remove(0);
    let message = hex::encode(b"a message");
    let context = ["--context", "ckb-multisig-setup/v1"];
    printed::take();

    let sign = ["util", "sign", "--account", &account, "--message", &message];
    qp(&[&sign[..], &context].concat(), &[]).unwrap();

    let (out, _) = printed::take();
    let values: Vec<&str> = out
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .collect();
    assert_eq!(values.len(), 2, "util sign printed:\n{out}");
    let verify = [
        "util",
        "verify",
        "--variant",
        "Sha2128F",
        "--public-key",
        values[1],
        "--message",
        &message,
        "--signature",
        values[0],
    ];
    assert!(qp(&[&verify[..], &context].concat(), &[]).is_ok());
    assert!(qp(&[&verify[..], &["--context", "another/v1"]].concat(), &[]).is_err());
    assert!(qp(&verify, &[]).is_err());
}

/// `util sign` should refuse an empty context and print no signature.
///
/// A transaction is signed with an empty context. Someone could hand a user a
/// transaction's hash as the message and ask for an empty context, and the
/// signature would then move the user's coins.
#[test]
fn util_sign_should_refuse_an_empty_context() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let account = KeyVault::get_all_lock_args(mine).unwrap().remove(0);
    let message = hex::encode([7u8; 32]);
    let sign = ["util", "sign", "--account", &account, "--message", &message];
    printed::take();

    assert!(qp(&[&sign[..], &["--context", ""]].concat(), &[]).is_err());

    assert_eq!(printed::take().0, "");
    // The same command without the context works, so the refusal is for it.
    assert!(qp(&sign, &[]).is_ok());
}

/// What `util sign` prints should not pass as a transaction's signature.
///
/// A transaction is approved by a signature over its 32-byte hash. Someone
/// can hand a user that hash and call it a message to sign, to log in or to
/// prove an address is theirs. If the result passed the check the chain
/// makes, it would move the user's coins. Here the message is 32 bytes, as a
/// transaction's hash is, and the check is the plain one a transaction's
/// signature gets. The same signature does pass as a message, so a pass here
/// cannot come from output that was misread.
#[test]
fn what_util_sign_prints_should_not_pass_as_a_transactions_signature() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let mine = keychain_wallet("mine");
    let account = KeyVault::get_all_lock_args(mine).unwrap().remove(0);
    let message = [7u8; 32];
    printed::take();

    let sign = [
        "util",
        "sign",
        "--account",
        &account,
        "--message",
        &hex::encode(message),
    ];
    qp(&sign, &[]).unwrap();

    let (out, _) = printed::take();
    let values: Vec<Vec<u8>> = out
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .map(|value| hex::decode(value).unwrap())
        .collect();
    assert_eq!(values.len(), 2, "util sign printed:\n{out}");
    let (signature, public_key) = (&values[0], &values[1]);
    let variant = SpxVariant::Sha2128F;
    assert_eq!(
        KeyVault::verify_message(variant, public_key, &message, signature, None),
        Ok(true)
    );
    // The context used when none is given, written out: with another one,
    // signatures made by earlier versions would no longer verify.
    let default_context = Some("quantum-purse-v2/signed-message/v1");
    assert_eq!(
        KeyVault::verify_message(variant, public_key, &message, signature, default_context),
        Ok(true)
    );
    assert_eq!(
        KeyVault::raw_verify(variant, public_key, &message, signature),
        Ok(false)
    );
}

/// `wallet list` should report a wallet whose data cannot be read, not hide
/// it.
///
/// A wallet missing from the list looks deleted. The user may give up on it,
/// or remove its folder, while its seed could still be recovered. Its name
/// may be unreadable along with the rest, so it counts as reported when the
/// list names it, shows its number as the list does, or shows its folder.
/// Failing with an error also counts.
///
/// The test reaches into the store's files to damage them, so it will need
/// rewriting when the storage changes.
#[test]
fn wallet_list_should_report_a_wallet_whose_data_cannot_be_read() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    keychain_wallet("first");
    let damaged = keychain_wallet("savings");
    keychain_wallet("third");
    let folder = qpv2_core::db::get_wallet_dir(damaged).unwrap();
    let files = files_under(&folder);
    // No file would make the test pass without damaging anything.
    assert!(!files.is_empty());
    for file in files {
        fs::write(&file, b"\x00not-json\xff").unwrap();
    }
    printed::take();

    let outcome = qp(&["wallet", "list"], &[]);

    let (out, err) = printed::take();
    let shown = format!("{out}{err}");
    let reported = outcome.is_err()
        || shown.contains("savings")
        || shown.contains(&format!("[{damaged}]"))
        || shown.contains(&folder.display().to_string());
    assert!(reported, "wallet list showed:\n{shown}");
}

// ── Multisig transaction files ──────────────────────────────────────────

/// A multisig of the first accounts of the wallets numbered `ids`, as S1,
/// S2, … in that order, where the first `required` must always sign and
/// `threshold` must sign in all.
fn multisig_of(ids: &[u32], required: u8, threshold: u8) -> qpv2_core::types::MultisigConfig {
    let signers = ids
        .iter()
        .enumerate()
        .map(|(i, &id)| {
            qpv2_core::types::Signer::new(i as u8, SpxVariant::Sha2128F, public_key_of(id)).unwrap()
        })
        .collect();
    qpv2_core::types::MultisigConfig::new_multisig(required, threshold, signers).unwrap()
}

/// A transaction of the multisig `config`, on mainnet or testnet, sending 100
/// CKB out of a 200 CKB cell it holds, with no signatures yet. Built by hand,
/// as a sending command would build it from the node's cells.
fn unsigned_multisig_tx(
    config: &qpv2_core::types::MultisigConfig,
    is_mainnet: bool,
) -> qpv2_core::types::PartiallySignedTx {
    use ckb_types::bytes::Bytes;
    use ckb_types::core::TransactionBuilder;
    use ckb_types::packed::{CellInput, CellOutput, OutPoint, WitnessArgs};
    use ckb_types::prelude::*;

    let spent = CellOutput::new_builder()
        .capacity(200 * 100_000_000u64)
        .lock(config.lock_script(is_mainnet))
        .build();
    let sent = CellOutput::new_builder()
        .capacity(100 * 100_000_000u64)
        .build();
    let placeholder = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 16])).pack())
        .build();
    let tx = TransactionBuilder::default()
        .input(CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0))
        .output(sent)
        .output_data(Bytes::new().pack())
        .witness(placeholder.as_bytes().pack())
        .build();
    let input_cells = vec![ckb_mock_tx_types::MockInput {
        input: tx.inputs().get(0).unwrap(),
        output: spent,
        data: Bytes::new(),
        header: None,
    }];
    let metadata = qpv2_core::types::SigningMetadata {
        from_address: String::new(),
        to_address: None,
        amount_ckb: None,
        tx_type: "Transfer".to_string(),
    };
    let request = qpv2_core::types::SigningRequest::new(
        &tx,
        &input_cells,
        config,
        0,
        is_mainnet,
        metadata,
        &[],
    )
    .unwrap();
    qpv2_core::types::PartiallySignedTx::new(request)
}

/// Writes `tx` to `file`, as one signer passes it to the next.
fn write_multisig_tx(tx: &qpv2_core::types::PartiallySignedTx, file: &TestFile) {
    fs::write(file.path(), serde_json::to_string_pretty(tx).unwrap()).unwrap();
}

/// The multisig transaction in `file`, read with every check a signer's
/// wallet makes.
fn read_multisig_tx(file: &TestFile) -> qpv2_core::types::PartiallySignedTx {
    serde_json::from_str(&fs::read_to_string(file.path()).unwrap()).unwrap()
}

/// `file`'s JSON without its signatures: everything a signer reads and
/// approves.
fn without_signatures(file: &TestFile) -> serde_json::Value {
    let mut json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(file.path()).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("signatures");
    json
}

/// `multisig sign` should add this wallet's signatures to the file and
/// change nothing else.
///
/// The file is what every signer reads, approves and passes on. A wallet that
/// changed anything but its own signatures would hand the next signer another
/// transaction than the one the earlier signers approved, or drop a signature
/// someone already gave. Here S1 has signed already, and the wallet holding
/// S2 signs next.
#[test]
fn multisig_sign_should_add_this_wallets_signatures_and_change_nothing_else() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let s1 = keychain_wallet("s1");
    let s2 = keychain_wallet("s2");
    let s3 = keychain_wallet("s3");
    let config = multisig_of(&[s1, s2, s3], 0, 3);
    let mut tx = unsigned_multisig_tx(&config, false);
    let (s1_signature, _) = signature_by(s1, tx.request().signing_message().as_bytes());
    tx.add_signature(qpv2_core::types::MsigSignature {
        signer_index: 0,
        signature: s1_signature.clone(),
    })
    .unwrap();
    let file = TestFile::new("multisig-sign");
    write_multisig_tx(&tx, &file);
    let approved = without_signatures(&file);

    qp(
        &["multisig", "sign", file.path(), "--wallet", "s2"],
        &["yes"],
    )
    .unwrap();

    let signed = read_multisig_tx(&file);
    assert_eq!(signed.signatures().len(), 2);
    assert_eq!(signed.signatures()[0].signature, s1_signature);
    assert!(signed.has_signed(1), "S2 has not signed");
    assert!(!signed.has_signed(2), "S3 has signed");
    assert_eq!(without_signatures(&file), approved);
}

/// `multisig sign` should refuse a file for the other network.
///
/// A signature moves the coins of the network the file names. A signer
/// working on testnet, where coins have no value, must not be led to sign a
/// mainnet transaction that spends real ones. Here the file is for mainnet
/// and the command runs on testnet, its default.
#[test]
fn multisig_sign_should_refuse_a_file_for_the_other_network() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let s1 = keychain_wallet("s1");
    let s2 = keychain_wallet("s2");
    let config = multisig_of(&[s1, s2], 0, 2);
    let file = TestFile::new("multisig-sign-network");
    write_multisig_tx(&unsigned_multisig_tx(&config, true), &file);
    let received = fs::read(file.path()).unwrap();

    let signed = qp(
        &["multisig", "sign", file.path(), "--wallet", "s2"],
        &["yes"],
    );

    assert!(signed.is_err(), "a mainnet file was signed on testnet");
    assert_eq!(fs::read(file.path()).unwrap(), received);
}

/// `multisig sign` should sign nothing when the answer to its question is
/// not "yes".
///
/// The question comes after the summary and before the unlock, so the signer
/// can read what the transaction does and stop. A wallet that signed after
/// any other answer would approve a transaction the signer turned down. "no",
/// an empty line and no answer at all must each leave the file as it was.
#[test]
fn multisig_sign_should_sign_nothing_when_the_answer_is_not_yes() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let s1 = keychain_wallet("s1");
    let s2 = keychain_wallet("s2");
    let config = multisig_of(&[s1, s2], 0, 2);
    let file = TestFile::new("multisig-sign-not-yes");
    write_multisig_tx(&unsigned_multisig_tx(&config, false), &file);
    let received = fs::read(file.path()).unwrap();
    let not_yes: [&[&str]; 3] = [&["no"], &[""], &[]];

    for typed in not_yes {
        let signed = qp(&["multisig", "sign", file.path(), "--wallet", "s2"], typed);

        assert!(signed.is_err(), "signed after the answer {typed:?}");
        assert_eq!(fs::read(file.path()).unwrap(), received);
    }
}

/// `tx` with the signature of the wallet numbered `id` added, as the signer
/// at `signer_index`.
fn signed_by(
    tx: &qpv2_core::types::PartiallySignedTx,
    signer_index: usize,
    id: u32,
) -> qpv2_core::types::PartiallySignedTx {
    let (signature, _) = signature_by(id, tx.request().signing_message().as_bytes());
    let mut signed = tx.clone();
    signed
        .add_signature(qpv2_core::types::MsigSignature {
            signer_index,
            signature,
        })
        .unwrap();
    signed
}

/// `multisig merge` should combine copies signed by different wallets into
/// one with all their signatures.
///
/// Signers who sign at the same time each sign their own copy, and someone
/// gathers the copies. A merge that dropped one would send the transaction
/// back to that signer, or leave it unsendable. Here each of three signers of
/// a 3-of-3 has signed their own copy, and the copies are merged into the
/// first; the other two are left as they were.
#[test]
fn multisig_merge_should_combine_copies_signed_by_different_wallets() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let s1 = keychain_wallet("s1");
    let s2 = keychain_wallet("s2");
    let s3 = keychain_wallet("s3");
    let unsigned = unsigned_multisig_tx(&multisig_of(&[s1, s2, s3], 0, 3), false);
    let copies = [
        TestFile::new("multisig-merge-1"),
        TestFile::new("multisig-merge-2"),
        TestFile::new("multisig-merge-3"),
    ];
    for (i, (file, id)) in copies.iter().zip([s1, s2, s3]).enumerate() {
        write_multisig_tx(&signed_by(&unsigned, i, id), file);
    }
    let approved = without_signatures(&copies[0]);
    let others = [
        fs::read(copies[1].path()).unwrap(),
        fs::read(copies[2].path()).unwrap(),
    ];

    qp(
        &[
            "multisig",
            "merge",
            copies[0].path(),
            copies[1].path(),
            copies[2].path(),
        ],
        &[],
    )
    .unwrap();

    let merged = read_multisig_tx(&copies[0]);
    assert_eq!(merged.signatures().len(), 3);
    assert!((0..3).all(|i| merged.has_signed(i)));
    assert!(merged.is_complete());
    assert_eq!(without_signatures(&copies[0]), approved);
    assert_eq!(fs::read(copies[1].path()).unwrap(), others[0]);
    assert_eq!(fs::read(copies[2].path()).unwrap(), others[1]);
}

/// Every multisig command should refuse a file holding a field this wallet
/// doesn't know, in any object the wallet defines, and name the field.
///
/// A wallet that skips a field it doesn't know shows a signer less than the
/// file says, and a wallet that does know the field may show something else:
/// two signers would approve one file while reading it differently. A merge
/// that skipped it would also write the file back without it. Here a file
/// with S1's signature gets one unknown field in each of its objects in turn:
/// the top level, the request, the description, the multisig, a signer and a
/// signature. Each command that reads a file is then given it: `show`,
/// `sign`, `merge` (as the file merged into and as a copy merged from) and
/// `submit`. The transaction, a spent cell and a header are left out: those
/// are CKB's own types, and the wallet reads them as CKB does.
#[test]
fn multisig_commands_should_refuse_a_file_with_a_field_they_do_not_know() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let s1 = keychain_wallet("s1");
    let s2 = keychain_wallet("s2");
    let unsigned = unsigned_multisig_tx(&multisig_of(&[s1, s2], 0, 2), false);
    let changed = TestFile::new("multisig-unknown-field");
    let other = TestFile::new("multisig-unknown-field-other");
    write_multisig_tx(&signed_by(&unsigned, 0, s1), &changed);
    let as_written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(changed.path()).unwrap()).unwrap();
    let others_copy = signed_by(&unsigned, 1, s2);
    // The file as written is shown, so a refusal below comes from the added
    // field.
    qp(&["multisig", "show", changed.path()], &[]).unwrap();
    let places = [
        ("the top level", ""),
        ("the request", "/request"),
        ("the description", "/request/metadata"),
        ("the multisig", "/request/multisig_config"),
        ("a signer", "/request/multisig_config/signers/0"),
        ("a signature", "/signatures/0"),
    ];
    let mut accepted = Vec::new();

    for (place, pointer) in places {
        let mut json = as_written.clone();
        json.pointer_mut(pointer)
            .and_then(|object| object.as_object_mut())
            .unwrap()
            .insert("unknown_field".to_string(), 1.into());
        let with_unknown_field = serde_json::to_string_pretty(&json).unwrap();
        let commands: [(&str, Vec<&str>); 5] = [
            ("show", vec!["multisig", "show", changed.path()]),
            (
                "sign",
                vec!["multisig", "sign", changed.path(), "--wallet", "s2"],
            ),
            (
                "merge into it",
                vec!["multisig", "merge", changed.path(), other.path()],
            ),
            (
                "merge from it",
                vec!["multisig", "merge", other.path(), changed.path()],
            ),
            // The node address is one where nothing listens, should the
            // command get as far as the network.
            (
                "submit",
                vec![
                    "multisig",
                    "submit",
                    changed.path(),
                    "--rpc-url",
                    "http://127.0.0.1:1",
                ],
            ),
        ];
        for (command, args) in commands {
            // Written again for each command: a merge that accepted the file
            // saves over it.
            fs::write(changed.path(), &with_unknown_field).unwrap();
            write_multisig_tx(&others_copy, &other);
            // "no" answers `sign`'s question, should it get that far.
            let refused = match qp(&args, &["no"]) {
                Err(e) => e.contains("unknown_field"),
                Ok(()) => false,
            };
            if !refused {
                accepted.push(format!("{command}: {place}"));
            }
        }
    }

    assert!(
        accepted.is_empty(),
        "an unknown field was accepted by:\n{}",
        accepted.join("\n")
    );
}

/// `multisig submit` should refuse a file without enough signatures, before
/// reaching the network.
///
/// A transaction short of signatures can't be sent, so the user should hear
/// which signatures are missing, not a node's error after a round trip, and
/// nothing should leave the machine. Here a 2-of-2 holds only S1's signature,
/// and the node address given is one where nothing listens: a command that
/// got as far as the network would fail on the connection instead.
#[test]
fn multisig_submit_should_refuse_a_file_without_enough_signatures() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let s1 = keychain_wallet("s1");
    let s2 = keychain_wallet("s2");
    let unsigned = unsigned_multisig_tx(&multisig_of(&[s1, s2], 0, 2), false);
    let file = TestFile::new("multisig-submit-short");
    write_multisig_tx(&signed_by(&unsigned, 0, s1), &file);

    let submitted = qp(
        &[
            "multisig",
            "submit",
            file.path(),
            "--rpc-url",
            "http://127.0.0.1:1",
        ],
        &[],
    );

    let err = submitted.unwrap_err();
    assert!(err.contains("signatures are needed"), "{err}");
}

/// Signing in turn and signing copies then merging should give files that
/// submit the same transaction.
///
/// Signers choose either way, or a mix, by how they pass the file around. If
/// the way changed what is sent, the same signers approving the same payment
/// would send different payments depending on how they talked to each other.
/// Signatures here are made with fresh randomness each time, so the two files
/// hold different signature bytes; "the same transaction" is what the chain
/// means by it: the same hash, which leaves the signatures out, and a witness
/// the chain's lock accepts, read the way the lock reads it: each signer's
/// signature beside that signer's own key, and checking out against it.
#[test]
fn signing_in_turn_or_in_parallel_should_submit_the_same_transaction() {
    let _store = TestStore::new();
    let _keychain = MockKeychain::new();
    let wallets = ["s1", "s2", "s3"];
    let ids: Vec<u32> = wallets.iter().map(|name| keychain_wallet(name)).collect();
    let unsigned = unsigned_multisig_tx(&multisig_of(&ids, 0, 3), false);

    // In turn: one file, signed by each and passed on.
    let in_turn = TestFile::new("multisig-in-turn");
    write_multisig_tx(&unsigned, &in_turn);
    for name in wallets {
        qp(
            &["multisig", "sign", in_turn.path(), "--wallet", name],
            &["yes"],
        )
        .unwrap();
    }

    // In parallel: a copy each, then merged into the first.
    let copies = [
        TestFile::new("multisig-parallel-1"),
        TestFile::new("multisig-parallel-2"),
        TestFile::new("multisig-parallel-3"),
    ];
    for (file, name) in copies.iter().zip(wallets) {
        write_multisig_tx(&unsigned, file);
        qp(
            &["multisig", "sign", file.path(), "--wallet", name],
            &["yes"],
        )
        .unwrap();
    }
    let merge = [
        "multisig",
        "merge",
        copies[0].path(),
        copies[1].path(),
        copies[2].path(),
    ];
    qp(&merge, &[]).unwrap();

    let sent_in_turn = read_multisig_tx(&in_turn).finish().unwrap();
    let sent_in_parallel = read_multisig_tx(&copies[0]).finish().unwrap();
    assert_eq!(sent_in_turn.hash(), sent_in_parallel.hash());
    // Every signer here uses the same parameter set, so every signature is
    // as long as any one of them.
    let signature_len = read_multisig_tx(&in_turn).signatures()[0].signature.len();
    for sent in [&sent_in_turn, &sent_in_parallel] {
        assert_eq!(
            verified_signers_in_witness_order(sent, &unsigned, signature_len),
            [0, 1, 2]
        );
    }
}

/// The signers whose signatures `sent`'s witness holds, read the way the
/// chain's lock reads them: the multisig's header, then each signer in turn,
/// with its flag, its key, and its signature when the flag's lowest bit says
/// it has one, `signature_len` bytes long. Each signature must check out
/// against the key beside it and `unsigned`'s message, and each key must be
/// that signer's own.
fn verified_signers_in_witness_order(
    sent: &ckb_types::core::TransactionView,
    unsigned: &qpv2_core::types::PartiallySignedTx,
    signature_len: usize,
) -> Vec<usize> {
    use ckb_types::packed::WitnessArgs;
    use ckb_types::prelude::*;

    let config = unsigned.request().multisig_config();
    let message = unsigned.request().signing_message().as_bytes();
    let witness = sent.witnesses().get(0).unwrap().raw_data();
    let lock = WitnessArgs::from_slice(&witness)
        .unwrap()
        .lock()
        .to_opt()
        .unwrap()
        .raw_data();
    assert_eq!(&lock[..4], config.header_bytes().as_slice());

    let mut at = 4;
    let mut signed = Vec::new();
    for (i, signer) in config.signers().iter().enumerate() {
        let flag = lock[at];
        at += 1;
        let key = &lock[at..at + signer.pubkey().len()];
        assert_eq!(key, signer.pubkey(), "S{}'s place holds another key", i + 1);
        at += key.len();
        if flag & 1 == 1 {
            let signature = &lock[at..at + signature_len];
            at += signature.len();
            let verified = KeyVault::raw_verify(signer.variant(), key, message, signature);
            assert!(
                verified.unwrap(),
                "S{}'s signature doesn't check out",
                i + 1
            );
            signed.push(i);
        }
    }
    assert_eq!(at, lock.len(), "the lock holds more than its signers");
    signed
}

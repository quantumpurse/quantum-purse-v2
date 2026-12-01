//! Behaviour tests of this crate's own rules. They run on the mock keychain,
//! so none can reach the system keychain.
//!
//! What the real platform does cannot be shown here. On macOS it is checked
//! by a person, with `examples/macos_keychain_probe.rs`.

use crate::hw_backed::mock::MockKeychain;
use crate::{key_exists, retrieve_key, store_key};

/// Storing a key should be refused when one is already stored for that
/// wallet, and the stored key should be kept.
///
/// A wallet's seed can only be decrypted with the key the wallet was created
/// with. Replacing that key would lock the wallet, and its funds, for good.
#[test]
fn storing_a_key_should_be_refused_when_one_is_already_stored_for_that_wallet() {
    let _keychain = MockKeychain::new();
    let first_key = [1u8; 32];
    store_key(7, &first_key).unwrap();

    let again = store_key(7, &[2u8; 32]);

    assert!(again.is_err());
    let kept = retrieve_key(7, "check the kept key").unwrap();
    assert!(kept.as_ref() == first_key.as_slice());
}

/// A test should fail when it reaches the keychain without the mock.
///
/// A test's wallet numbers are the numbers of real wallets too. A test that
/// reached the system keychain could read, replace or delete the key of the
/// user's own wallet with that number.
#[test]
#[should_panic(expected = "without a MockKeychain")]
fn a_test_should_fail_when_it_reaches_the_keychain_without_the_mock() {
    let _ = key_exists(0);
}

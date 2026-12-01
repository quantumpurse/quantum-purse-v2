//! A mock of the system keychain, for tests only.
//!
//! It keeps each test's keys in memory and never reaches the platform's
//! keychain, so a test can neither read nor destroy a real wallet's key, and
//! needs no fingerprint or PIN.
//!
//! This crate's own tests always use it. Another crate's tests get it by
//! turning on the `test-keychain` feature in a dev-dependency.
//!
//! Like the real backends, its `store_key` replaces a key that is already
//! there. Refusing that is the job of `keychain::store_key`, and a mock that
//! refused by itself would hide a missing check there.

use crate::KEY_LEN;
use qpv2_core::SecureVec;
use std::cell::RefCell;
use std::collections::HashMap;
use std::marker::PhantomData;

thread_local! {
    /// The keys of the test running on this thread, by wallet number, or
    /// `None` when the test has not made a [`MockKeychain`].
    static KEYS: RefCell<Option<HashMap<u32, SecureVec>>> = const { RefCell::new(None) };
}

/// The mock keychain of one test. While it lives, every keychain call made
/// on its thread uses it. Dropping it discards its keys.
///
/// It belongs to the thread that made it, as the core's `TestStore` does.
pub struct MockKeychain {
    /// Keeps the keychain on its thread, whose calls it serves.
    _on_its_thread: PhantomData<*const ()>,
}

impl Default for MockKeychain {
    fn default() -> Self {
        Self::new()
    }
}

impl MockKeychain {
    pub fn new() -> Self {
        KEYS.with(|keys| *keys.borrow_mut() = Some(HashMap::new()));
        Self {
            _on_its_thread: PhantomData,
        }
    }
}

impl Drop for MockKeychain {
    fn drop(&mut self) {
        KEYS.with(|keys| *keys.borrow_mut() = None);
    }
}

/// Runs `action` on this thread's keys.
///
/// Panics when the test made no [`MockKeychain`]. Without the mock in its
/// place, such a call would have reached the real system keychain, where a
/// test's wallet numbers are the numbers of the user's own wallets.
fn with_keys<T>(action: impl FnOnce(&mut HashMap<u32, SecureVec>) -> T) -> T {
    KEYS.with(|keys| {
        let mut keys = keys.borrow_mut();
        let keys = keys
            .as_mut()
            .expect("The keychain was used in a test without a MockKeychain.");
        action(keys)
    })
}

pub fn store_key(wallet_id: u32, key: &[u8]) -> Result<(), String> {
    if key.len() != KEY_LEN {
        return Err(format!("Expected {KEY_LEN}-byte key, got {}.", key.len()));
    }
    with_keys(|keys| keys.insert(wallet_id, SecureVec::from_vec(key.to_vec())));
    Ok(())
}

/// `purpose` is what a real backend shows in its prompt. The mock has none.
pub fn retrieve_key(wallet_id: u32, _purpose: &str) -> Result<SecureVec, String> {
    with_keys(|keys| keys.get(&wallet_id).cloned())
        .ok_or_else(|| "Keychain key not found.".to_string())
}

pub fn key_exists(wallet_id: u32) -> Result<bool, String> {
    Ok(with_keys(|keys| keys.contains_key(&wallet_id)))
}

pub fn delete_key(wallet_id: u32) -> Result<(), String> {
    with_keys(|keys| keys.remove(&wallet_id));
    Ok(())
}

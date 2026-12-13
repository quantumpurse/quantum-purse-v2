//! Storage for tests: each test that touches wallet data gets a throwaway
//! store of its own, and none can reach the user's real wallets.
//!
//! This crate's own tests always have it. Another crate's tests get it by
//! turning on the `test-store` feature in a dev-dependency.
//!
//! Tests reach storage only through the public storage and wallet
//! functions, never through this store's folder, so they keep working when
//! the storage behind those functions changes.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

thread_local! {
    /// The store of the test running on this thread, if it made one.
    static ACTIVE_STORE_DIR: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Numbers the stores of one test run, so no two share a folder.
static STORE_COUNTER: AtomicU32 = AtomicU32::new(0);

/// A throwaway wallet store for one test. While it lives, every storage
/// call made on its thread uses it. Dropping it deletes it and puts back the
/// store that was current before, if any.
///
/// It belongs to the thread that made it: a worker thread a test spawns has
/// no store until it makes its own.
pub struct TestStore {
    dir: PathBuf,
    previous: Option<PathBuf>,
    /// Keeps the store on its thread, whose storage calls it redirects.
    _on_its_thread: PhantomData<*const ()>,
}

impl Default for TestStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TestStore {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "qpv2-test-{}-{}",
            std::process::id(),
            STORE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        // A run that crashed under the same process id may have left this
        // folder behind; its wallets must not show up in this test.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("Failed to create the test store.");
        let previous = ACTIVE_STORE_DIR.with(|active| active.replace(Some(dir.clone())));
        Self {
            dir,
            previous,
            _on_its_thread: PhantomData,
        }
    }
}

impl Drop for TestStore {
    fn drop(&mut self) {
        ACTIVE_STORE_DIR.with(|active| *active.borrow_mut() = self.previous.take());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Where the running test's wallet data lives.
///
/// Panics when the test has no [`TestStore`]. It panics rather than returns
/// an error because callers turn storage errors into answers such as "no
/// wallet", which would let the test carry on, and it does so before any
/// folder is looked up or created, so the real one is never touched.
pub(crate) fn current_dir() -> PathBuf {
    ACTIVE_STORE_DIR
        .with(|active| active.borrow().clone())
        .expect("This test touched wallet storage without a TestStore. Make one first.")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Should stop a test when it touches wallet storage without a store of
    /// its own, so it can never read or change the user's real wallets. A
    /// store the test has already dropped does not count.
    #[test]
    #[should_panic(expected = "without a TestStore")]
    fn a_test_should_fail_when_it_touches_wallet_storage_without_a_test_store() {
        drop(TestStore::new());
        let _ = crate::db::wallets::list_wallets();
    }
}

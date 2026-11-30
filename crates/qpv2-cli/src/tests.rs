//! Behaviour tests for the CLI.
//!
//! A test that touches wallet storage makes a throwaway store first. The
//! core refuses storage without one, so no test can reach the user's real
//! wallets.

use super::*;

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

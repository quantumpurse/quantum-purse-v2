#[cfg(feature = "fido2")]
pub mod fido2;

// Shared by the two TPM backends. `test` keeps its unit tests running on
// every platform, macOS included.
#[cfg(any(target_os = "windows", target_os = "linux", test))]
mod utils;

// Under test, the mock stands in for the platform's keychain, so no test can
// reach the real one. This crate's own tests always get it. Another crate's
// tests get it through the `test-keychain` feature.
//
// The platform's backend is still compiled then, so its code is checked in
// both builds. It is only not the one exported, which is why it is allowed to
// be unused.
#[cfg(any(test, feature = "test-keychain"))]
pub mod mock;
#[cfg(any(test, feature = "test-keychain"))]
pub use mock::{delete_key, key_exists, retrieve_key, store_key};

#[cfg(target_os = "macos")]
#[cfg_attr(any(test, feature = "test-keychain"), allow(dead_code))]
mod secure_enclave;
#[cfg(all(target_os = "macos", not(any(test, feature = "test-keychain"))))]
pub use secure_enclave::{delete_key, key_exists, retrieve_key, store_key};

#[cfg(target_os = "windows")]
mod tpm_lockout_windows;
#[cfg(target_os = "windows")]
#[cfg_attr(any(test, feature = "test-keychain"), allow(dead_code))]
mod tpm_windows;
#[cfg(all(target_os = "windows", not(any(test, feature = "test-keychain"))))]
pub use tpm_windows::{delete_key, key_exists, retrieve_key, store_key};

#[cfg(target_os = "linux")]
#[cfg_attr(any(test, feature = "test-keychain"), allow(dead_code))]
mod tpm_linux;
#[cfg(all(target_os = "linux", not(any(test, feature = "test-keychain"))))]
pub use tpm_linux::{delete_key, key_exists, retrieve_key, store_key};

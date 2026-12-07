//! Build-time guard for the wallet's random source.
//!
//! Every secret the wallet makes (seeds, keys, salts) comes from this
//! crate's `get_random_bytes`, which calls the `getrandom` crate. That
//! crate's README says what it does by default:
//!
//! > `getrandom` is a Rust library for retrieving random data from
//! > (operating) system sources. It is assumed that the system always
//! > provides high-quality, cryptographically secure random data, ideally
//! > backed by hardware entropy sources.
//!
//! and what its `getrandom_backend` build setting does:
//!
//! > Enabling an opt-in backend will replace the backend used by default.
//! > [...] Be extremely careful while using opt-in backends, as incorrect
//! > configuration may result in vulnerable applications or applications
//! > that always panic.
//!
//! So the configuration that uses the machine's own random source is known:
//! no `getrandom_backend` setting at all. This script rejects any desktop
//! build that goes against it. Without it, a build with that setting would
//! succeed and nothing at run time would notice, because bytes from another
//! source still look random.
//!
//! The check is on the setting being present with any value, not on a list
//! of known bad values, so a value a later `getrandom` adds is caught too.

fn main() {
    // The setting reaches this script through the compiler flags, and cargo
    // runs the script again whenever those change.
    println!("cargo::rerun-if-changed=build.rs");

    let Ok(backend) = std::env::var("CARGO_CFG_GETRANDOM_BACKEND") else {
        return;
    };
    // A web build has no operating system to ask, so it needs the setting.
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        return;
    }
    panic!(
        "The build setting getrandom_backend=\"{backend}\" replaces the operating system's \
         random source, which every wallet secret comes from. Remove it from RUSTFLAGS and \
         from any .cargo/config.toml, then build again."
    );
}

//! Checks, on a real Mac, what the mock keychain cannot show: how the macOS
//! backend behaves with the system Keychain and Touch ID.
//!
//! **macOS only, and only from a signed build.** An unsigned build cannot
//! reach the protected Keychain at all. Build it, sign it the way `build.sh`
//! signs `qp` (the same identity and entitlements), then run it:
//!
//!     cargo build -p keychain --example macos_keychain_probe
//!     codesign -s "<SIGN_IDENTITY from build.sh>" \
//!         --entitlements crates/qpv2-gui/entitlements.plist \
//!         --force target/debug/examples/macos_keychain_probe
//!     ./target/debug/examples/macos_keychain_probe
//!
//! It never touches a real wallet's key. It uses the wallet numbers
//! 4294967295 and 4294967294, which no wallet gets, and deletes what it
//! stored before it ends, also when a check fails.
//!
//! It checks four things. It waits for Enter before each step and asks the
//! person running it about each one, because only a person can see whether a
//! fingerprint prompt appeared, and at which step:
//!
//! 1. A stored key should be given back unchanged, and no longer after it is
//!    deleted.
//! 2. Keys are stored with the Touch ID requirement: reading one asks for the
//!    fingerprint.
//! 3. Checking whether a key is stored should never ask the user to
//!    authenticate.
//! 4. Deleting one wallet's key should leave another wallet's key.
//!
//! A fifth check runs in a mode of its own, because it asks the person to
//! change a system setting:
//!
//!     ./target/debug/examples/macos_keychain_probe fingerprint-change
//!
//! 5. A key should survive when a fingerprint is added or removed.
//!
//! Changing the fingerprints destroys the key of any Touch ID wallet created
//! by a version that bound keys to the fingerprints enrolled at the time. Run
//! this mode only when no such wallet matters.

#[cfg(target_os = "macos")]
const WALLET_A: u32 = u32::MAX;
#[cfg(target_os = "macos")]
const WALLET_B: u32 = u32::MAX - 1;

/// Names the backend that would have been probed, so the refusal reads as a
/// deliberate guard and not as a build that went wrong.
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!(
        "REFUSED: macos_keychain_probe runs on macOS only; this is {}. Here it would exercise \
         {}, not the macOS Keychain.",
        std::env::consts::OS,
        keychain::display_name()
    );
    std::process::exit(2);
}

#[cfg(target_os = "macos")]
fn main() {
    // A run that was interrupted may have left its keys behind.
    clean();
    let outcome = match std::env::args().nth(1).as_deref() {
        None => run_checks(),
        Some("fingerprint-change") => run_fingerprint_change_check(),
        Some(other) => Err(format!(
            "Unknown mode '{other}'. Run it with no argument, or with `fingerprint-change`."
        )),
    };
    clean();
    match outcome {
        Ok(()) => println!("\nALL CHECKS PASSED."),
        Err(e) => {
            eprintln!("\nFAILED: {e}");
            std::process::exit(1);
        }
    }
}

/// Checks that a key survives a change of the enrolled fingerprints.
#[cfg(target_os = "macos")]
fn run_fingerprint_change_check() -> Result<(), String> {
    let key: Vec<u8> = (0u8..32).collect();

    pause("Press Enter to store a key.")?;
    keychain::store_key(WALLET_A, &key)?;

    pause(
        "\nNow add or remove a fingerprint in System Settings > Touch ID & Password.\n\
         Then come back here and press Enter.",
    )?;
    if !keychain::key_exists(WALLET_A)? {
        return Err("The key was lost when the fingerprints changed.".to_string());
    }

    pause("\nPress Enter to read the key back. A fingerprint prompt should appear: approve it.")?;
    let read_back = keychain::retrieve_key(WALLET_A, "check the key after the change")?;
    if read_back.as_ref() != key.as_slice() {
        return Err("The key that came back is not the key that was stored.".to_string());
    }
    println!("ok: the key survived the change of fingerprints.");
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_checks() -> Result<(), String> {
    let key_a: Vec<u8> = (0u8..32).collect();
    let key_b: Vec<u8> = (100u8..132).collect();

    // Each step waits for Enter and is asked about by itself, so that a
    // prompt can be told apart from the step before or after it.
    pause("Press Enter to store two keys.")?;
    keychain::store_key(WALLET_A, &key_a)?;
    keychain::store_key(WALLET_B, &key_b)?;
    // Not one of the checks: whether macOS asks when a key is added is its
    // own choice. It is asked only so it is not mistaken for the next step.
    let asked_on_store = ask("Did a fingerprint prompt appear while the keys were stored?")?;
    let outcome = if asked_on_store {
        "asked"
    } else {
        "did not ask"
    };
    println!("noted: storing a key {outcome} for a fingerprint.");

    pause("\nPress Enter to check whether the keys are stored. No prompt should appear.")?;
    if !keychain::key_exists(WALLET_A)? || !keychain::key_exists(WALLET_B)? {
        return Err("A key that was just stored is reported as not stored.".to_string());
    }
    if ask("Did a fingerprint prompt appear during that check?")? {
        return Err("Checking whether a key is stored asked the user to authenticate.".to_string());
    }
    println!("ok: checking for a key asked for no fingerprint.");

    pause("\nPress Enter to read a key back. A fingerprint prompt should appear: approve it.")?;
    let read_back = keychain::retrieve_key(WALLET_A, "check the stored key")?;
    if read_back.as_ref() != key_a.as_slice() {
        return Err("The key that came back is not the key that was stored.".to_string());
    }
    if !ask("Did a fingerprint prompt appear before the key was read?")? {
        return Err(
            "A key was read without a fingerprint: it is stored without the Touch ID requirement."
                .to_string(),
        );
    }
    println!("ok: the stored key came back unchanged, after a fingerprint.");

    pause("\nPress Enter to delete the first key.")?;
    keychain::delete_key(WALLET_A)?;
    if keychain::key_exists(WALLET_A)? {
        return Err("A deleted key is still reported as stored.".to_string());
    }
    if keychain::retrieve_key(WALLET_A, "check the deleted key").is_ok() {
        return Err("A deleted key was still given out.".to_string());
    }
    println!("ok: the deleted key is no longer given out.");
    if !keychain::key_exists(WALLET_B)? {
        return Err("Deleting one wallet's key removed another wallet's key.".to_string());
    }
    println!("ok: the other wallet's key is still stored.");
    Ok(())
}

/// Shows `message` and waits for the person running the probe to press
/// Enter.
#[cfg(target_os = "macos")]
fn pause(message: &str) -> Result<(), String> {
    println!("{message}");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Asks the person running the probe a yes-or-no question.
#[cfg(target_os = "macos")]
fn ask(question: &str) -> Result<bool, String> {
    use std::io::Write;

    print!("{question} (y/n): ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    match answer.trim().to_lowercase().as_str() {
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        other => Err(format!("Expected y or n, got '{other}'.")),
    }
}

/// Deletes the probe's two keys, and says so when one could not be removed.
#[cfg(target_os = "macos")]
fn clean() {
    for wallet in [WALLET_A, WALLET_B] {
        // Deleting a key that is not there is an error on macOS, and is the
        // usual case here, so only what is left afterwards is reported.
        let _ = keychain::delete_key(wallet);
        if keychain::key_exists(wallet).unwrap_or(false) {
            eprintln!("WARNING: the probe's key for wallet number {wallet} could not be removed.");
        }
    }
}

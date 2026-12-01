use crate::{account_name, KEY_LEN, SERVICE};
use core_foundation::base::TCFType;
use core_foundation::string::{CFString, CFStringRef};
use qpv2_core::SecureVec;
use security_framework::passwords::{
    delete_generic_password_options, generic_password, set_generic_password_options,
    AccessControlOptions, PasswordOptions,
};
use security_framework_sys::item::kSecUseAuthenticationUI;

#[link(name = "Security", kind = "framework")]
extern "C" {
    /// The value of the Keychain's `kSecUseAuthenticationUI` option that
    /// means "fail, do not show a prompt". `security-framework-sys` declares
    /// the option but not this value, so it is declared here under the name
    /// the system gives it.
    ///
    /// Apple's SDK marks this value as deprecated since macOS 11, in favour
    /// of an authentication context that forbids interaction. macOS still
    /// honours it, and it needs no further framework. Should a later macOS
    /// drop it, `key_exists` would ask for Touch ID again, which creating a
    /// wallet on a signed build shows at once.
    #[allow(non_upper_case_globals)]
    static kSecUseAuthenticationUIFail: CFStringRef;
}

fn protected_opts(wallet_id: u32) -> PasswordOptions {
    let account = account_name(wallet_id);
    let mut opts = PasswordOptions::new_generic_password(SERVICE, &account);
    opts.use_protected_keychain();
    opts.set_access_synchronized(Some(false));
    opts
}

fn map_err(e: security_framework::base::Error) -> String {
    match e.code() {
        -128 => "Cancelled.".to_string(),
        // macOS gives this code for any failed authentication, so the message
        // cannot name the cause. The lockout after too many failed fingerprint
        // attempts is one cause, and the advice for it is given as an "if".
        -25293 => "Touch ID authentication failed. If you tried your fingerprint too many \
             times, Touch ID is locked: lock your Mac, log in with your password, then try again."
            .to_string(),
        -25300 => "Keychain key not found.".to_string(),
        -25308 => "Keychain interaction not allowed.".to_string(),
        -34018 => "Touch ID is unavailable in this build: its entitlements are not authorised \
             by a provisioning profile (-34018). Use an official release, or build \
             locally with --profile."
            .to_string(),
        code => format!("Keychain error ({}): {}", code, e),
    }
}

pub fn store_key(wallet_id: u32, key: &[u8]) -> Result<(), String> {
    if key.len() != KEY_LEN {
        return Err(format!("Expected {KEY_LEN}-byte key, got {}", key.len()));
    }
    if let Err(e) = delete_generic_password_options(protected_opts(wallet_id)) {
        if e.code() != -25300 {
            return Err(map_err(e));
        }
    }
    let mut opts = protected_opts(wallet_id);
    // when users add a new user by adding their fingerprint, they can access the wallet too.
    opts.set_access_control_options(AccessControlOptions::BIOMETRY_ANY);
    set_generic_password_options(key, opts).map_err(map_err)
}

/// `purpose` is unused but specified for a unified api.
pub fn retrieve_key(wallet_id: u32, purpose: &str) -> Result<SecureVec, String> {
    let _ = purpose;
    let bytes = generic_password(protected_opts(wallet_id)).map_err(map_err)?;
    let secure = SecureVec::from_vec(bytes);
    if secure.len() != KEY_LEN {
        return Err(format!(
            "Keychain returned {}-byte key, expected {KEY_LEN}",
            secure.len()
        ));
    }
    Ok(secure)
}

/// Whether the Keychain holds a key for this wallet.
///
/// It must never ask for Touch ID: it is called for one wallet number after
/// another, and for wallets the user is not opening. Any lookup of a key
/// kept behind Touch ID asks for it, even one that reads only the item's
/// description. So the lookup is told to fail where it would show a prompt,
/// and that failure is itself the answer: the key is there.
///
/// It addresses the item exactly as [`store_key`] and [`retrieve_key`] do,
/// through [`protected_opts`].
pub fn key_exists(wallet_id: u32) -> Result<bool, String> {
    let mut opts = protected_opts(wallet_id);
    // SAFETY: both are constant strings that the Security framework owns for
    // the life of the process, so wrapping them without taking ownership is
    // sound.
    let (option, fail) = unsafe {
        (
            CFString::wrap_under_get_rule(kSecUseAuthenticationUI),
            CFString::wrap_under_get_rule(kSecUseAuthenticationUIFail),
        )
    };
    // The library has setters for the other options but none for this one,
    // so it goes in through the field those setters fill.
    #[allow(deprecated)]
    opts.query.push((option, fail.into_CFType()));
    match generic_password(opts) {
        // The keychain gave the key back without a prompt, which it does only
        // for a key stored without Touch ID. QuantumPurse's `store_key` always
        // uses Touch ID, so this is not expected, but the key exists either way.
        // Its bytes are not needed here, so they are wiped at once.
        Ok(bytes) => {
            drop(SecureVec::from_vec(bytes));
            Ok(true)
        }
        // -25308: the item is there, and showing it would need the prompt
        // this lookup refused.
        Err(e) if e.code() == -25308 => Ok(true),
        // -25300: no such item.
        Err(e) if e.code() == -25300 => Ok(false),
        // -34018: this build has no access to the protected Keychain at all,
        // as an unsigned development build. It can neither use a key there
        // nor replace one, so for this build there is none.
        Err(e) if e.code() == -34018 => Ok(false),
        Err(e) => Err(map_err(e)),
    }
}

/// Delete the encryption key from the Keychain.
pub fn delete_key(wallet_id: u32) -> Result<(), String> {
    delete_generic_password_options(protected_opts(wallet_id)).map_err(map_err)
}

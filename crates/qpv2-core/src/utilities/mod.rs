//! The core's helpers. The cryptography lives in `qp-keys`, and the message
//! the lock signs in `qr-lock-kit`; both are re-exported here, so callers still
//! reach them as `utilities::name`.

pub use qp_keys::{
    decrypt, decrypt_with_key, decrypt_with_password, derive_hkdf_key, derive_scrypt_key,
    derive_vault_enc_key, encrypt, encrypt_with_key, encrypt_with_password, get_random_bytes,
};
pub(crate) use qp_keys::{entropy_to_seed_phrase, seed_phrase_to_entropy};
pub use qr_lock_kit::{compute_signing_message, get_ckb_tx_message_all};

use crate::SecureString;
use ckb_sdk::{constants::DAO_TYPE_HASH, Address, AddressPayload, NetworkType};
use ckb_types::{
    core::{HeaderView, ScriptHashType},
    packed::{CellOutput, Script},
    prelude::*,
};
#[cfg(test)]
mod tests;

/// A header's Nervos DAO accumulated rate: bytes 8 to 16 of its 32-byte DAO
/// field.
pub fn accumulated_rate(header: &HeaderView) -> u64 {
    let dao: [u8; 32] = header.dao().unpack();
    let mut rate = [0u8; 8];
    rate.copy_from_slice(&dao[8..16]);
    u64::from_le_bytes(rate)
}

/// Whether a cell is plain (no type script, no data) or a Nervos DAO cell
/// (the DAO's type script and 8 bytes of data): the only kinds this wallet
/// spends or creates.
pub(crate) fn is_plain_or_dao(output: &CellOutput, data: &[u8]) -> bool {
    match output.type_().to_opt() {
        None => data.is_empty(),
        Some(type_script) => {
            let dao = Script::new_builder()
                .code_hash(DAO_TYPE_HASH.pack())
                .hash_type(ScriptHashType::Type)
                .build();
            type_script == dao && data.len() == 8
        }
    }
}

/// A lock script as its full CKB address.
///
/// `AddressPayload::from` panics on a hash type CKB doesn't know. Scripts
/// read through CKB's JSON, from the chain or from a signing request, only
/// ever carry the known ones.
pub fn address_of(lock: &Script, is_mainnet: bool) -> String {
    let network = if is_mainnet {
        NetworkType::Mainnet
    } else {
        NetworkType::Testnet
    };
    Address::new(network, AddressPayload::from(lock.clone()), true).to_string()
}

/// Check strength of a password.
/// There is no official weighting system to calculate the strength of a password.
/// This is just a simple implementation for ASCII passwords. Feel free to use your own password checker.
/// By default will require at least 20 characters.
///
/// **Parameters**:
/// - `password: SecureString` - the password.
///
/// **Returns**:
/// - `Result<u32, String>` - The strength of the password measured in bit on success, or an error on failure.
pub fn validate_password(password: &SecureString) -> Result<u32, String> {
    if password.is_empty() || password.is_uninitialized() {
        return Err("Password cannot be empty or uninitialized".to_string());
    }

    let mut has_space = false;
    let mut has_lowercase = false;
    let mut has_uppercase = false;
    let mut has_digit = false;
    let mut has_punctuation = false;
    let mut has_other = false;

    for c in password.chars() {
        if c == ' ' {
            has_space = true;
        } else if c.is_ascii_lowercase() {
            has_lowercase = true;
        } else if c.is_ascii_uppercase() {
            has_uppercase = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if c.is_ascii_punctuation() {
            has_punctuation = true;
        } else {
            has_other = true;
        }
    }

    if !has_uppercase {
        return Err("Password must contain at least one uppercase letter!".to_string());
    }
    if !has_lowercase {
        return Err("Password must contain at least one lowercase letter!".to_string());
    }
    if !has_digit {
        return Err("Password must contain at least one digit!".to_string());
    }
    if !has_punctuation {
        return Err("Password must contain at least one symbol!".to_string());
    }
    // Counted in characters, not bytes: what someone has to guess is
    // characters, and `len()` would count an accented letter as two.
    let length = password.chars().count();
    if length < 20 {
        return Err("Password must contain at least 20 characters!".to_string());
    }

    let character_set_size = if has_other {
        256 // Entire characters space in ASCII
    } else {
        let mut size = 0;
        if has_space {
            size += 1;
        } // Space character
        if has_lowercase {
            size += 26;
        } // a-z
        if has_uppercase {
            size += 26;
        } // A-Z
        if has_digit {
            size += 10;
        } // 0-9
        if has_punctuation {
            size += 32;
        } // ASCII punctuation
        size
    };

    let entropy = (length as f64) * (character_set_size as f64).log2();
    let rounded_entropy = entropy.round() as u32;
    Ok(rounded_entropy)
}

/// Parses a decimal CKB amount string into shannons (1 CKB = 10^8
/// shannons) using pure integer arithmetic.
///
/// f64 must never touch money: binary floats mis-convert a large share
/// of valid 8-decimal amounts by one shannon in either direction (e.g.
/// `"0.00000003" as f64 * 1e8` truncates to 2). A CKB amount IS an
/// integer of shannons — the decimal string denotes it exactly, so the
/// translation can and must be exact.
///
/// Accepts forms like `"12"`, `"12."`, `".5"`, `"0.00000003"`
/// (surrounding whitespace ignored). Rejects signs, exponents, more
/// than 8 fraction digits, and amounts overflowing u64.
pub fn parse_ckb_to_shannons(input: &str) -> Result<u64, String> {
    const SHANNONS_PER_CKB: u64 = 100_000_000;

    let s = input.trim();
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (s, ""),
    };

    if int_part.is_empty() && frac_part.is_empty() {
        return Err("Amount is empty.".to_string());
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("Amount must be a plain decimal number.".to_string());
    }
    if frac_part.len() > 8 {
        return Err("CKB supports at most 8 decimal places.".to_string());
    }

    let int_shannons = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(SHANNONS_PER_CKB))
            .ok_or_else(|| "Amount too large.".to_string())?
    };

    // Pad the fraction to exactly 8 digits: "5" means 0.5 CKB, i.e.
    // 50_000_000 shannons. An 8-digit number always fits u64.
    let frac_shannons = if frac_part.is_empty() {
        0
    } else {
        frac_part.parse::<u64>().expect("all-digit, <=8 chars")
            * 10u64.pow(8 - frac_part.len() as u32)
    };

    int_shannons
        .checked_add(frac_shannons)
        .ok_or_else(|| "Amount too large.".to_string())
}

/// Fewest characters a hardware-backed PIN may have. Six is enough because
/// the TPM throttles guesses in hardware; the floor exists so that throttling
/// has something to protect. Compare `validate_password`, which guards a file
/// an attacker can brute-force offline and therefore demands far more.
pub const MIN_PIN_CHARS: usize = 6;

/// Checks a newly chosen PIN against the rule the creation dialog states.
/// Counts characters rather than bytes so a multibyte PIN is measured the way
/// the user sees it. Any character is allowed; letters only make a PIN stronger.
/// Reads the secret in place and never copies it.
pub fn validate_pin(pin: &SecureString) -> Result<(), String> {
    if pin.chars().count() < MIN_PIN_CHARS {
        return Err(format!(
            "PIN must be at least {} characters.",
            MIN_PIN_CHARS
        ));
    }
    Ok(())
}

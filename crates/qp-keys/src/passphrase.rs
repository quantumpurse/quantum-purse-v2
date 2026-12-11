//! The passphrase step: an optional passphrase mixed into the master seed,
//! which turns it into the seed keys are derived from.

use crate::constants::{PASSPHRASE_SALT_PREFIX, PASSPHRASE_SCRYPT};
use crate::SecureVec;
use scrypt::{scrypt, Params};

/// Mixes an optional passphrase into the master seed in place, turning it
/// into the seed that keys are derived from.
///
/// The recipe, which can never change once a passphrase wallet holds funds:
///
/// ```text
/// new seed = scrypt(password = seed,
///                   salt     = PASSPHRASE_SALT_PREFIX || passphrase,
///                   cost     = PASSPHRASE_SCRYPT (log_n, r, p),
///                   output length = seed length)
/// ```
///
/// - No passphrase (`None`) leaves the seed unchanged, so a wallet without
///   one keeps its keys.
/// - An empty passphrase (`Some("")`) is refused, so "no passphrase" has
///   one spelling, `None`, and a caller has to choose it on purpose.
/// - The whole seed is replaced, not only its two secret parts. The third
///   part becomes the public half of every key, so leaving it alone would
///   link a passphrase wallet to the plain one on-chain.
/// - Scrypt makes each passphrase guess slow for someone who holds the seed.
/// - Only printable ASCII is accepted. Other characters can be typed as
///   different bytes on different systems, which would open a different,
///   empty wallet.
///
/// **Parameters**:
/// - `seed: &mut [u8]` - The master seed, overwritten with the new seed of the same length.
/// - `passphrase: Option<&str>` - The passphrase, or `None` for a wallet without one.
///
/// **Returns**:
/// - `Result<(), String>` - Nothing on success, or an error message on failure, in which case the seed is untouched.
///
/// Warning: Proper zeroization of the inputs is the responsibility of the caller.
pub fn apply_passphrase(seed: &mut [u8], passphrase: Option<&str>) -> Result<(), String> {
    if seed.is_empty() {
        return Err("The master seed is empty.".to_string());
    }
    let Some(passphrase) = passphrase else {
        return Ok(());
    };
    if passphrase.is_empty() {
        return Err("The passphrase is empty.".to_string());
    }
    // Every character must be printable ASCII, space to '~'. The error does
    // not name the one that isn't, because it is part of a secret.
    if !passphrase.chars().all(|c| matches!(c, ' '..='~')) {
        return Err(
            "The passphrase may only use English letters, digits, spaces and common symbols."
                .to_string(),
        );
    }

    let mut salt = SecureVec::from_vec(PASSPHRASE_SALT_PREFIX.to_vec());
    salt.extend(SecureVec::from_vec(passphrase.as_bytes().to_vec()));

    // Scrypt fills the whole buffer it is given, so the output length is the
    // seed's and not `PASSPHRASE_SCRYPT.len`.
    let scrypt_param = Params::new(
        PASSPHRASE_SCRYPT.log_n,
        PASSPHRASE_SCRYPT.r,
        PASSPHRASE_SCRYPT.p,
        PASSPHRASE_SCRYPT.len,
    )
    .map_err(|e| format!("Scrypt params error: {:?}", e))?;
    let mut new_seed = SecureVec::new_with_length(seed.len());
    scrypt(seed, &salt, &scrypt_param, &mut new_seed)
        .map_err(|e| format!("Scrypt error: {:?}", e))?;
    seed.copy_from_slice(&new_seed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_passphrase_keeps_the_seed() {
        let mut seed: Vec<u8> = (0..96).collect();
        apply_passphrase(&mut seed, None).unwrap();
        assert_eq!(seed, (0..96).collect::<Vec<u8>>());
    }

    #[test]
    fn test_empty_passphrase_is_rejected() {
        let mut seed: Vec<u8> = (0..96).collect();
        assert_eq!(
            apply_passphrase(&mut seed, Some("")),
            Err("The passphrase is empty.".to_string())
        );
    }

    #[test]
    fn test_passphrase_rejects_an_empty_seed() {
        for passphrase in [None, Some("correct horse battery staple")] {
            assert_eq!(
                apply_passphrase(&mut [], passphrase),
                Err("The master seed is empty.".to_string())
            );
        }
    }

    /// A passphrase should give the pinned seed for each seed size.
    ///
    /// Pins the recipe: a change to the salt prefix, the scrypt cost, or what
    /// goes in as password and salt moves every passphrase wallet's addresses.
    /// Each case is a seed and what the passphrase turns it into, one for each
    /// seed size: 48, 72 and 96 bytes of 0, 1, 2… The 96-byte seed is the
    /// longest one, past the 64 bytes scrypt's own parameter check allows.
    #[test]
    fn test_passphrase_recipe_is_pinned() {
        let pinned = [
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                 202122232425262728292a2b2c2d2e2f",
                "6782e28c323799a2fd3fcb9cad768f423174ce5571fd6f7e9593b4cec7fbe051\
                 2a501f5f93bcc736cda51303cf9c464b",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
                 4041424344454647",
                "e20c3719770319b3740c0a8b42b5666fbe1ad7ebe3143a0f16a3298b3da38abb\
                 9beedbdfefd643a8709a103b1468fe858999ccf299e0e3c5f33c9b32e5e59093\
                 03583b87f60b1bc3",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
                 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
                "7283cb0dcbfb83e7026a463fb000422ebcd68fab21b35a01471af0a4006a707f\
                 5d652708dd5592b4331aedfe0291428bb838b12ad31cb633b4a1cdd821e42b76\
                 2e29e22db3a257b23688f3ce247d5f5f4c40b8c92b5de4de994877a9828ab314",
            ),
        ];
        for (seed, expected) in pinned {
            let mut seed = hex::decode(seed).unwrap();
            apply_passphrase(&mut seed, Some("correct horse battery staple")).unwrap();
            assert_eq!(hex::encode(&seed), expected, "a {}-byte seed", seed.len());
        }
    }

    #[test]
    fn test_passphrase_rejects_characters_outside_printable_ascii() {
        let mut seed: Vec<u8> = (0..96).collect();
        for typed in ["caf\u{e9}", "tab\there", "line\nbreak"] {
            assert!(
                apply_passphrase(&mut seed, Some(typed)).is_err(),
                "{:?} was accepted",
                typed
            );
        }
    }
}

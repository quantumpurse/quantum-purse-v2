//! SPHINCS+ (FIPS 205) operations on keys and signatures, for every
//! parameter set the wallet supports.

use crate::constants::{KDF_PATH_PREFIX, SIGNED_MESSAGE_CONTEXT};
use crate::{SecureVec, SpxVariant};
use fips205::{
    traits::{KeyGen, SerDes, Signer, Verifier},
    *,
};
use zeroize::Zeroize;

macro_rules! spx_keygen {
    ($kg:ty, $n:expr, $seed:expr, $index:expr) => {{
        const N: usize = $n;
        let path = format!("{}{}", KDF_PATH_PREFIX, $index);

        // Spliting the master seed into three length-equal parts.
        let sk_seed: &[u8; N] = $seed[0..N].try_into().expect("Invalid sk seed length");
        let sk_prf: &[u8; N] = $seed[N..2 * N].try_into().expect("Invalid sk prf length");
        let pk_seed: &[u8; N] = $seed[2 * N..3 * N]
            .try_into()
            .expect("Invalid pk seed length");

        let sk_seed_kd: SecureVec = crate::derive_hkdf_key(sk_seed, path.as_bytes(), N)?;
        let sk_prf_kd: SecureVec = crate::derive_hkdf_key(sk_prf, path.as_bytes(), N)?;
        let pk_seed_kd: SecureVec = crate::derive_hkdf_key(pk_seed, path.as_bytes(), N)?;

        let sk_seed_kd_ref: &[u8; N] = sk_seed_kd
            .as_ref()
            .try_into()
            .map_err(|_| "Invalid sk seed length")?;
        let sk_prf_kd_ref: &[u8; N] = sk_prf_kd
            .as_ref()
            .try_into()
            .map_err(|_| "Invalid sk prf length")?;
        let pk_seed_kd_ref: &[u8; N] = pk_seed_kd
            .as_ref()
            .try_into()
            .map_err(|_| "Invalid pk seed length")?;

        let (pub_key, pri_key) =
            <$kg>::keygen_from_seed(sk_seed_kd_ref, sk_prf_kd_ref, pk_seed_kd_ref);

        let mut pub_bytes = pub_key.into_bytes();
        let mut pri_bytes = pri_key.into_bytes();

        let result = Ok((
            SecureVec::from_vec(pub_bytes.to_vec()),
            SecureVec::from_vec(pri_bytes.to_vec()),
        ));

        pub_bytes.zeroize();
        pri_bytes.zeroize();

        result
    }};
}

macro_rules! raw_spx_sign {
    ($module:ident, $pri_key:expr, $message_vec:expr, $variant:expr, $context:expr) => {{
        let pri_key_ref: &[u8; $module::SK_LEN] = $pri_key
            .as_ref()
            .try_into()
            .map_err(|_| "Invalid private key length".to_string())?;

        let signing_key = $module::PrivateKey::try_from_bytes(*pri_key_ref)
            .map_err(|e| format!("Unable to construct private key: {:?}", e))?;
        let signature = signing_key
            .try_sign($message_vec, $context, true)
            .map_err(|e| format!("Signing error: {:?}", e))?;

        // The sphincs+ public key is the second half of the private key
        // [sk_seed][sk_prf] [pk_seed][pk_root]
        let pub_key_slice: &[u8] = &pri_key_ref[$module::PK_LEN..$module::SK_LEN];

        Ok((signature.as_slice().to_vec(), pub_key_slice.to_vec()))
    }};
}

macro_rules! raw_spx_verify {
    ($module:ident, $public_key:expr, $message:expr, $signature:expr, $context:expr) => {{
        use $module::{PublicKey, PK_LEN, SIG_LEN};
        if $public_key.len() != PK_LEN {
            return Err(format!(
                "Invalid public key length: expected {}, got {}",
                PK_LEN,
                $public_key.len()
            ));
        }
        if $signature.len() != SIG_LEN {
            return Err(format!(
                "Invalid signature length: expected {}, got {}",
                SIG_LEN,
                $signature.len()
            ));
        }
        let pk_array: &[u8; PK_LEN] = $public_key.try_into().unwrap();
        let sig_array: &[u8; SIG_LEN] = $signature.try_into().unwrap();

        let pk = PublicKey::try_from_bytes(*pk_array)
            .map_err(|e| format!("Failed to deserialize public key: {:?}", e))?;

        let is_valid = pk.verify($message, sig_array, $context);
        Ok(is_valid)
    }};
}

impl SpxVariant {
    /// The size in bytes of a public key of this parameter set.
    pub fn public_key_len(&self) -> usize {
        match self {
            SpxVariant::Sha2128S => slh_dsa_sha2_128s::PK_LEN,
            SpxVariant::Sha2128F => slh_dsa_sha2_128f::PK_LEN,
            SpxVariant::Sha2192S => slh_dsa_sha2_192s::PK_LEN,
            SpxVariant::Sha2192F => slh_dsa_sha2_192f::PK_LEN,
            SpxVariant::Sha2256S => slh_dsa_sha2_256s::PK_LEN,
            SpxVariant::Sha2256F => slh_dsa_sha2_256f::PK_LEN,
            SpxVariant::Shake128S => slh_dsa_shake_128s::PK_LEN,
            SpxVariant::Shake128F => slh_dsa_shake_128f::PK_LEN,
            SpxVariant::Shake192S => slh_dsa_shake_192s::PK_LEN,
            SpxVariant::Shake192F => slh_dsa_shake_192f::PK_LEN,
            SpxVariant::Shake256S => slh_dsa_shake_256s::PK_LEN,
            SpxVariant::Shake256F => slh_dsa_shake_256f::PK_LEN,
        }
    }

    /// The size in bytes of one signature made with this parameter set.
    pub fn signature_len(&self) -> usize {
        match self {
            SpxVariant::Sha2128S => slh_dsa_sha2_128s::SIG_LEN,
            SpxVariant::Sha2128F => slh_dsa_sha2_128f::SIG_LEN,
            SpxVariant::Sha2192S => slh_dsa_sha2_192s::SIG_LEN,
            SpxVariant::Sha2192F => slh_dsa_sha2_192f::SIG_LEN,
            SpxVariant::Sha2256S => slh_dsa_sha2_256s::SIG_LEN,
            SpxVariant::Sha2256F => slh_dsa_sha2_256f::SIG_LEN,
            SpxVariant::Shake128S => slh_dsa_shake_128s::SIG_LEN,
            SpxVariant::Shake128F => slh_dsa_shake_128f::SIG_LEN,
            SpxVariant::Shake192S => slh_dsa_shake_192s::SIG_LEN,
            SpxVariant::Shake192F => slh_dsa_shake_192f::SIG_LEN,
            SpxVariant::Shake256S => slh_dsa_shake_256s::SIG_LEN,
            SpxVariant::Shake256F => slh_dsa_shake_256f::SIG_LEN,
        }
    }
}

/// Raw SPHINCS+ verify
/// **Parameters**:
/// - `variant: SpxVariant` - The parameter set the key and signature belong to.
/// - `public_key: &[u8]` - SPHINCS+ public key associated with the signature.
/// - `message: &[u8]` - The message from which the signature was created.
/// - `signature: &[u8]` - The SPHINCS+ signature to verify.
///
/// **Returns**:
/// - `Result<bool, String>` - `true` if the signature is valid for the message and key, `false` if not, or an error when the key or signature has the wrong length for `variant`.
pub fn verify(
    variant: SpxVariant,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    verify_with_context(variant, public_key, message, signature, &[])
}

/// Checks a signature made by [`sign_message`]: `true` if it is valid for
/// `message` and `public_key`, `false` if not, or an error when the key or
/// signature has the wrong length for `variant`. A raw signature, such as a
/// transaction's, is not valid here.
pub fn verify_message(
    variant: SpxVariant,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, String> {
    verify_with_context(
        variant,
        public_key,
        message,
        signature,
        SIGNED_MESSAGE_CONTEXT,
    )
}

/// Verifies with `context`, the label the signature was made with: none for
/// a raw signature.
fn verify_with_context(
    variant: SpxVariant,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<bool, String> {
    match variant {
        SpxVariant::Sha2128S => {
            raw_spx_verify!(slh_dsa_sha2_128s, public_key, message, signature, context)
        }
        SpxVariant::Sha2128F => {
            raw_spx_verify!(slh_dsa_sha2_128f, public_key, message, signature, context)
        }
        SpxVariant::Shake128S => {
            raw_spx_verify!(slh_dsa_shake_128s, public_key, message, signature, context)
        }
        SpxVariant::Shake128F => {
            raw_spx_verify!(slh_dsa_shake_128f, public_key, message, signature, context)
        }
        SpxVariant::Sha2192S => {
            raw_spx_verify!(slh_dsa_sha2_192s, public_key, message, signature, context)
        }
        SpxVariant::Sha2192F => {
            raw_spx_verify!(slh_dsa_sha2_192f, public_key, message, signature, context)
        }
        SpxVariant::Shake192S => {
            raw_spx_verify!(slh_dsa_shake_192s, public_key, message, signature, context)
        }
        SpxVariant::Shake192F => {
            raw_spx_verify!(slh_dsa_shake_192f, public_key, message, signature, context)
        }
        SpxVariant::Sha2256S => {
            raw_spx_verify!(slh_dsa_sha2_256s, public_key, message, signature, context)
        }
        SpxVariant::Sha2256F => {
            raw_spx_verify!(slh_dsa_sha2_256f, public_key, message, signature, context)
        }
        SpxVariant::Shake256S => {
            raw_spx_verify!(slh_dsa_shake_256s, public_key, message, signature, context)
        }
        SpxVariant::Shake256F => {
            raw_spx_verify!(slh_dsa_shake_256f, public_key, message, signature, context)
        }
    }
}

/// Sign and produce a valid signature for the CKB Blockchain Quantum Resistant Lock Script:
/// the whole witness lock of a single-sig account, `header` (the lock's
/// `[S, R, M, N]` bytes), the parameter id with the signed flag, the public
/// key, then the signature.
#[deprecated(
    since = "1.1.0",
    note = "sign with `sign`, then build the witness lock with qr-lock-kit's \
            `MultisigConfig::assemble_multisig_witness`"
)]
pub fn ckb_sign(
    variant: SpxVariant,
    private_key: &[u8],
    message: &[u8],
    header: [u8; 4],
) -> Result<Vec<u8>, String> {
    let (signature, public_key) = sign(variant, private_key, message)?;
    let param_id_and_sign_flag: u8 = (variant << 1) | 1;
    Ok([
        &header[..],
        &[param_id_and_sign_flag],
        &public_key[..],
        &signature[..],
    ]
    .concat())
}

/// Raw SPHINCS+ sign: the bare signature of `message` and the public key, as
/// a multisig witness takes them from each of its signers.
pub fn sign(
    variant: SpxVariant,
    private_key: &[u8],
    message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    sign_with_context(variant, private_key, message, &[])
}

/// Signs any message for use outside CKB: the signature and the public key.
/// The signature carries the label [`SIGNED_MESSAGE_CONTEXT`] as its SPHINCS+
/// context, which a transaction's signature never does, so the lock script
/// refuses it: nobody can have a transaction signed by passing its hash off
/// as a message. Check it with [`verify_message`], or anywhere else by
/// verifying with the same context.
pub fn sign_message(
    variant: SpxVariant,
    private_key: &[u8],
    message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    sign_with_context(variant, private_key, message, SIGNED_MESSAGE_CONTEXT)
}

/// Signs with `context`, the label mixed into what is signed: none for a raw
/// signature.
fn sign_with_context(
    variant: SpxVariant,
    private_key: &[u8],
    message: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    match variant {
        SpxVariant::Sha2128S => {
            raw_spx_sign!(slh_dsa_sha2_128s, private_key, message, variant, context)
        }
        SpxVariant::Sha2128F => {
            raw_spx_sign!(slh_dsa_sha2_128f, private_key, message, variant, context)
        }
        SpxVariant::Shake128S => {
            raw_spx_sign!(slh_dsa_shake_128s, private_key, message, variant, context)
        }
        SpxVariant::Shake128F => {
            raw_spx_sign!(slh_dsa_shake_128f, private_key, message, variant, context)
        }
        SpxVariant::Sha2192S => {
            raw_spx_sign!(slh_dsa_sha2_192s, private_key, message, variant, context)
        }
        SpxVariant::Sha2192F => {
            raw_spx_sign!(slh_dsa_sha2_192f, private_key, message, variant, context)
        }
        SpxVariant::Shake192S => {
            raw_spx_sign!(slh_dsa_shake_192s, private_key, message, variant, context)
        }
        SpxVariant::Shake192F => {
            raw_spx_sign!(slh_dsa_shake_192f, private_key, message, variant, context)
        }
        SpxVariant::Sha2256S => {
            raw_spx_sign!(slh_dsa_sha2_256s, private_key, message, variant, context)
        }
        SpxVariant::Sha2256F => {
            raw_spx_sign!(slh_dsa_sha2_256f, private_key, message, variant, context)
        }
        SpxVariant::Shake256S => {
            raw_spx_sign!(slh_dsa_shake_256s, private_key, message, variant, context)
        }
        SpxVariant::Shake256F => {
            raw_spx_sign!(slh_dsa_shake_256f, private_key, message, variant, context)
        }
    }
}

/// To derive SPHINCS+ key pair. One master seed can derive multiple child index-based SPHINCS+ key pairs on demand.
/// The seed must be exactly the parameter set's size
/// ([`SpxVariant::required_entropy_size_total`]); any other length is refused.
///
/// **Parameters**:
/// - `variant: SpxVariant` - The wallet's SPHINCS+ parameter set.
/// - `seed: &[u8]` - The master seed, with the wallet's passphrase already applied.
/// - `index: u32` - The index of the child sphincs+ key to be derived.
///
/// **Returns**:
/// - `Result<(SecureVec, SecureVec), String>` - The SPHINCS+ key pair on success, or an error message on failure.
pub fn derive_spx_keys(
    variant: SpxVariant,
    seed: &[u8],
    index: u32,
) -> Result<(SecureVec, SecureVec), String> {
    // A shorter seed can't make a key, and a longer one most likely belongs to
    // another parameter set, whose keys would come out silently wrong.
    let expected = variant.required_entropy_size_total();
    if seed.len() != expected {
        return Err(format!(
            "A {} seed is {} bytes, got {}.",
            variant,
            expected,
            seed.len()
        ));
    }
    match variant {
        SpxVariant::Sha2128S => {
            spx_keygen!(slh_dsa_sha2_128s::KG, slh_dsa_sha2_128s::N, seed, index)
        }
        SpxVariant::Sha2128F => {
            spx_keygen!(slh_dsa_sha2_128f::KG, slh_dsa_sha2_128f::N, seed, index)
        }
        SpxVariant::Sha2192S => {
            spx_keygen!(slh_dsa_sha2_192s::KG, slh_dsa_sha2_192s::N, seed, index)
        }
        SpxVariant::Sha2192F => {
            spx_keygen!(slh_dsa_sha2_192f::KG, slh_dsa_sha2_192f::N, seed, index)
        }
        SpxVariant::Sha2256S => {
            spx_keygen!(slh_dsa_sha2_256s::KG, slh_dsa_sha2_256s::N, seed, index)
        }
        SpxVariant::Sha2256F => {
            spx_keygen!(slh_dsa_sha2_256f::KG, slh_dsa_sha2_256f::N, seed, index)
        }
        SpxVariant::Shake128S => {
            spx_keygen!(slh_dsa_shake_128s::KG, slh_dsa_shake_128s::N, seed, index)
        }
        SpxVariant::Shake128F => {
            spx_keygen!(slh_dsa_shake_128f::KG, slh_dsa_shake_128f::N, seed, index)
        }
        SpxVariant::Shake192S => {
            spx_keygen!(slh_dsa_shake_192s::KG, slh_dsa_shake_192s::N, seed, index)
        }
        SpxVariant::Shake192F => {
            spx_keygen!(slh_dsa_shake_192f::KG, slh_dsa_shake_192f::N, seed, index)
        }
        SpxVariant::Shake256S => {
            spx_keygen!(slh_dsa_shake_256s::KG, slh_dsa_shake_256s::N, seed, index)
        }
        SpxVariant::Shake256F => {
            spx_keygen!(slh_dsa_shake_256f::KG, slh_dsa_shake_256f::N, seed, index)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seeds the pinned keys below come from, one for each strength: the
    /// bytes 0, 1, 2… for 48, 72 and 96 bytes.
    const SEED_128: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                            202122232425262728292a2b2c2d2e2f";
    const SEED_192: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                            202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
                            4041424344454647";
    const SEED_256: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                            202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
                            404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";

    /// The private key of account `index`, as hex, derived from `seed`,
    /// given as hex, with no passphrase.
    fn private_key(variant: SpxVariant, seed: &str, index: u32) -> String {
        let seed = hex::decode(seed).unwrap();
        let (_, private_key) = derive_spx_keys(variant, &seed, index).unwrap();
        hex::encode(&*private_key)
    }

    /// Every parameter set should derive today's key from a fixed seed.
    ///
    /// Pins the derivation recipe for all 12 sets: how the seed is split into
    /// three parts, the HKDF path `ckb/quantum-purse/sphincs-plus/{index}`,
    /// and each set's keygen. A change to any of them moves every account of
    /// that set to another address, out of reach of the wallet that holds its
    /// coins. Each case is a parameter set, a seed, an account number, and
    /// the private key they give; the private key ends with the public key,
    /// so this pins both. The last two cases use an account past 0.
    ///
    /// Sets of the same strength share the first three quarters of the key.
    /// The recipe doesn't mix the parameter set in, so they get the same
    /// three seeds; only the last quarter, the public root, differs.
    #[test]
    fn test_key_derivation_recipe_is_pinned() {
        let pinned = [
            (
                SpxVariant::Sha2128F,
                SEED_128,
                0,
                "afc7fbefa17d997bc763db2094f9783f6249861c533b036bb873d890369bbbea\
                 6fb15b3fb9b2e557c67df4f57471059469f8fdf41934b7ed1760619bfa8b4108",
            ),
            (
                SpxVariant::Sha2128S,
                SEED_128,
                0,
                "afc7fbefa17d997bc763db2094f9783f6249861c533b036bb873d890369bbbea\
                 6fb15b3fb9b2e557c67df4f5747105947662aeb33259d3a7e4b45d15989b1af5",
            ),
            (
                SpxVariant::Sha2192F,
                SEED_192,
                0,
                "dd62527f0317aabdf0163caf5cd4b1ffa30d94cc4f2a7bbe9a274f7b70e00f25\
                 ca57a9f30944e78621b5d5e5c5b4a5f59d0caaa59f35eaf6af5980c458e8d064\
                 1bf050dc2f23439a4476391ff83777d8141a83fc02a2e03ccca69421ef3012e2",
            ),
            (
                SpxVariant::Sha2192S,
                SEED_192,
                0,
                "dd62527f0317aabdf0163caf5cd4b1ffa30d94cc4f2a7bbe9a274f7b70e00f25\
                 ca57a9f30944e78621b5d5e5c5b4a5f59d0caaa59f35eaf6af5980c458e8d064\
                 1bf050dc2f23439a2b7764c6ef4d96f6495177144ac608de6f3bf3f7a6c1b1de",
            ),
            (
                SpxVariant::Sha2256F,
                SEED_256,
                0,
                "63c08df16c144e71c6a204df075afa6bc3a88b7766b423b40c3c6bf38a54b52d\
                 d614ddccd80110044f442faf80dd2e9d239f078edf183383b93ebd79bae59d00\
                 d4143eb13d84e516ce547fd5093c311977ba4ab2640b229b8d231f28e1a34dc4\
                 ee99ec685e03562f367f418364fd5a8b0df95d09b67656aa6561e7c2c27faa1a",
            ),
            (
                SpxVariant::Sha2256S,
                SEED_256,
                0,
                "63c08df16c144e71c6a204df075afa6bc3a88b7766b423b40c3c6bf38a54b52d\
                 d614ddccd80110044f442faf80dd2e9d239f078edf183383b93ebd79bae59d00\
                 d4143eb13d84e516ce547fd5093c311977ba4ab2640b229b8d231f28e1a34dc4\
                 3a1eac0412585ee792b7d91bae95fab4067933967f673b0c68c2df976bcf194d",
            ),
            (
                SpxVariant::Shake128F,
                SEED_128,
                0,
                "afc7fbefa17d997bc763db2094f9783f6249861c533b036bb873d890369bbbea\
                 6fb15b3fb9b2e557c67df4f5747105949f29d1779ef6723a085974efd3d15dcd",
            ),
            (
                SpxVariant::Shake128S,
                SEED_128,
                0,
                "afc7fbefa17d997bc763db2094f9783f6249861c533b036bb873d890369bbbea\
                 6fb15b3fb9b2e557c67df4f574710594d99c5fd0dad06fc93ed49f4106c652c4",
            ),
            (
                SpxVariant::Shake192F,
                SEED_192,
                0,
                "dd62527f0317aabdf0163caf5cd4b1ffa30d94cc4f2a7bbe9a274f7b70e00f25\
                 ca57a9f30944e78621b5d5e5c5b4a5f59d0caaa59f35eaf6af5980c458e8d064\
                 1bf050dc2f23439a2632b6d67de295b23dacc5178eb67d3bc930bff6cbb02a1d",
            ),
            (
                SpxVariant::Shake192S,
                SEED_192,
                0,
                "dd62527f0317aabdf0163caf5cd4b1ffa30d94cc4f2a7bbe9a274f7b70e00f25\
                 ca57a9f30944e78621b5d5e5c5b4a5f59d0caaa59f35eaf6af5980c458e8d064\
                 1bf050dc2f23439a0d3a3c5c619699bb76b65c6eed87e192d52efb18140c19e0",
            ),
            (
                SpxVariant::Shake256F,
                SEED_256,
                0,
                "63c08df16c144e71c6a204df075afa6bc3a88b7766b423b40c3c6bf38a54b52d\
                 d614ddccd80110044f442faf80dd2e9d239f078edf183383b93ebd79bae59d00\
                 d4143eb13d84e516ce547fd5093c311977ba4ab2640b229b8d231f28e1a34dc4\
                 356aec5f40908e73d73a3f7a6a96f6988ca478ce1996b0e52222261dc412ce66",
            ),
            (
                SpxVariant::Shake256S,
                SEED_256,
                0,
                "63c08df16c144e71c6a204df075afa6bc3a88b7766b423b40c3c6bf38a54b52d\
                 d614ddccd80110044f442faf80dd2e9d239f078edf183383b93ebd79bae59d00\
                 d4143eb13d84e516ce547fd5093c311977ba4ab2640b229b8d231f28e1a34dc4\
                 98961e6f10f2b1d14b934a1e264ce994470e71fdbee6a9eda1c4e2ad077eb0df",
            ),
            (
                SpxVariant::Shake192F,
                SEED_192,
                1,
                "5f6cdc9e261cb9c6f6cf06725f66c3499f169bf60283592c4921cdca065ce8e0\
                 34b3ec407998dc2719bf94813b8d4a50322dd27d95cda1cef1c451c3071c68a9\
                 8b9bb89cdca4fab8d207a881a2bb9a121d9e4babb62e651224834b4006ae65a0",
            ),
            (
                SpxVariant::Sha2256F,
                SEED_256,
                2,
                "a4a23425f02e4147cb631e99e72a7206e8976b5223314db736c5b3add325ca03\
                 b4e99a03e7a1e94d82d80cfc5ff6da8d403c403c1c9168e473f951f6d7d6ad10\
                 33aca78d5877339a79d232c5b557990347e6e19402317aecd132504365511717\
                 a77f5336ff464e17f3262e823d9aa8c87725907dd8aea998279ee64de9ca7265",
            ),
        ];
        for (variant, seed, index, expected) in pinned {
            assert_eq!(
                private_key(variant, seed, index),
                expected,
                "{variant} account {index}"
            );
        }
    }
}

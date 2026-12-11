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

macro_rules! ckb_spx_sign {
    ($module:ident, $pri_key:expr, $message_vec:expr, $variant:expr, $header:expr) => {{
        let pri_key_ref: &[u8; $module::SK_LEN] = $pri_key
            .as_ref()
            .try_into()
            .map_err(|_| "Invalid private key length".to_string())?;

        let signing_key = $module::PrivateKey::try_from_bytes(*pri_key_ref)
            .map_err(|e| format!("Unable to construct private key: {:?}", e))?;
        let signature = signing_key
            .try_sign($message_vec, &[], true)
            .map_err(|e| format!("Signing error: {:?}", e))?;

        let param_id_and_sign_flag: u8 = ($variant << 1) | 1;

        // The sphincs+ public key is the second half of the private key
        // [sk_seed][sk_prf] [pk_seed][pk_root]
        let pub_key_slice: &[u8] = &pri_key_ref[$module::PK_LEN..$module::SK_LEN];
        let ckb_qr_full_signature = [
            &$header[..],
            &[param_id_and_sign_flag],
            &pub_key_slice[..],
            signature.as_slice(),
        ]
        .concat();

        Ok(ckb_qr_full_signature)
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
pub fn ckb_sign(
    variant: SpxVariant,
    private_key: &[u8],
    message: &[u8],
    header: [u8; 4],
) -> Result<Vec<u8>, String> {
    match variant {
        SpxVariant::Sha2128S => {
            ckb_spx_sign!(slh_dsa_sha2_128s, private_key, message, variant, header)
        }
        SpxVariant::Sha2128F => {
            ckb_spx_sign!(slh_dsa_sha2_128f, private_key, message, variant, header)
        }
        SpxVariant::Shake128S => {
            ckb_spx_sign!(slh_dsa_shake_128s, private_key, message, variant, header)
        }
        SpxVariant::Shake128F => {
            ckb_spx_sign!(slh_dsa_shake_128f, private_key, message, variant, header)
        }
        SpxVariant::Sha2192S => {
            ckb_spx_sign!(slh_dsa_sha2_192s, private_key, message, variant, header)
        }
        SpxVariant::Sha2192F => {
            ckb_spx_sign!(slh_dsa_sha2_192f, private_key, message, variant, header)
        }
        SpxVariant::Shake192S => {
            ckb_spx_sign!(slh_dsa_shake_192s, private_key, message, variant, header)
        }
        SpxVariant::Shake192F => {
            ckb_spx_sign!(slh_dsa_shake_192f, private_key, message, variant, header)
        }
        SpxVariant::Sha2256S => {
            ckb_spx_sign!(slh_dsa_sha2_256s, private_key, message, variant, header)
        }
        SpxVariant::Sha2256F => {
            ckb_spx_sign!(slh_dsa_sha2_256f, private_key, message, variant, header)
        }
        SpxVariant::Shake256S => {
            ckb_spx_sign!(slh_dsa_shake_256s, private_key, message, variant, header)
        }
        SpxVariant::Shake256F => {
            ckb_spx_sign!(slh_dsa_shake_256f, private_key, message, variant, header)
        }
    }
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

    /// The key pair for account `index`, derived from a seed of the bytes
    /// 0, 1, 2… as long as `variant` needs, with no passphrase.
    fn private_key(variant: SpxVariant, index: u32) -> String {
        let size = variant.required_entropy_size_total();
        let seed: Vec<u8> = (0..size as u8).collect();
        let (_, private_key) = derive_spx_keys(variant, &seed, index).unwrap();
        hex::encode(&*private_key)
    }

    /// Pins the derivation recipe: how the seed is split into three parts,
    /// the HKDF path `ckb/quantum-purse/sphincs-plus/{index}`, and the keygen.
    /// A change to any of them moves every account to another address. The
    /// private key ends with the public key, so this pins both. The cases
    /// cover both hash families, all three strengths, and an index past 0.
    #[test]
    fn test_key_derivation_recipe_is_pinned() {
        let derived = [
            private_key(SpxVariant::Sha2128S, 0),
            private_key(SpxVariant::Shake192F, 1),
            private_key(SpxVariant::Sha2256F, 2),
        ];
        assert_eq!(
            derived,
            [
                "afc7fbefa17d997bc763db2094f9783f6249861c533b036bb873d890369bbbea\
                 6fb15b3fb9b2e557c67df4f5747105947662aeb33259d3a7e4b45d15989b1af5",
                "5f6cdc9e261cb9c6f6cf06725f66c3499f169bf60283592c4921cdca065ce8e0\
                 34b3ec407998dc2719bf94813b8d4a50322dd27d95cda1cef1c451c3071c68a9\
                 8b9bb89cdca4fab8d207a881a2bb9a121d9e4babb62e651224834b4006ae65a0",
                "a4a23425f02e4147cb631e99e72a7206e8976b5223314db736c5b3add325ca03\
                 b4e99a03e7a1e94d82d80cfc5ff6da8d403c403c1c9168e473f951f6d7d6ad10\
                 33aca78d5877339a79d232c5b557990347e6e19402317aecd132504365511717\
                 a77f5336ff464e17f3262e823d9aa8c87725907dd8aea998279ee64de9ca7265",
            ]
        );
    }
}

// The crate's front page is its README, so docs.rs and crates.io show the same
// text, and the README's examples run as tests.
#![doc = include_str!("../README.md")]

pub mod constants;
mod containers;
mod passphrase;
mod spx;
mod types;

pub use containers::{SecureString, SecureVec};
pub use passphrase::apply_passphrase;
pub use spx::{derive_spx_keys, sign, sign_message, verify, verify_message};
// Deprecated, and still published for the wallets that call it.
#[allow(deprecated)]
pub use spx::ckb_sign;
pub use types::{AuthKey, CipherPayload, ScryptParam, SpxVariant};

use aes_gcm::{
    aead::{Aead, KeyInit},
    AeadInPlace, Aes256Gcm, Key, Nonce,
};
use bip39::{Language, Mnemonic};
use constants::{AES_256_KEY_LENGTH, ENC_SCRYPT, IV_LENGTH, SALT_LENGTH, VAULT_ENC_KEY_HKDF_INFO};
use hex::{decode, encode};
use hkdf::Hkdf;
use scrypt::{scrypt, Params};
use sha2::Sha256;
#[cfg(test)]
mod tests;

/// Parses a QPV2 seed phrase into master-seed entropy.
///
/// The phrase is the concatenation of `required_bip39_size_in_word_total / 18`
/// standard BIP39 mnemonics, one per seed component. Each 18-word chunk
/// carries its own checksum, so a phrase cut at a chunk boundary still
/// parses chunk by chunk — the total word count is the only check that
/// catches it, which is why it runs first.
pub fn seed_phrase_to_entropy(variant: SpxVariant, seed_phrase: &str) -> Result<SecureVec, String> {
    let words: Vec<&str> = seed_phrase.split_whitespace().collect();
    let word_count = words.len();

    if word_count != variant.required_bip39_size_in_word_total() {
        let msg = format!(
            "Mismatch: The chosen SPHINCS+ parameter set {} requires {} words whereas the input mnemonic has {} words.",
            variant,
            variant.required_bip39_size_in_word_total(),
            word_count
        );
        return Err(msg);
    }

    let mut combined_entropy = SecureVec::new_with_length(0);
    let size = variant.required_bip39_size_in_word_component();
    for (index, chunk) in (0_u8..).zip(words.chunks(size)) {
        let chunk_str = SecureString::from_string(chunk.join(" "));
        let mnemonic = Mnemonic::parse_in(Language::English, &*chunk_str)
            .map_err(|e| format!("Invalid mnemonic: Chunk{} index {}: {}", size, index, e))?;
        combined_entropy.extend(SecureVec::from_vec(mnemonic.to_entropy()));
    }

    // The components become sk_seed, sk_prf, and pk_seed, and the last is
    // part of the public key, so a phrase that repeats a sub-phrase puts a
    // secret seed on-chain. Each chunk passes its own checksum, so nothing
    // else catches this.
    let component = variant.required_entropy_size_component();
    let (part_1, rest) = combined_entropy.split_at(component);
    let (part_2, part_3) = rest.split_at(component);
    if part_1 == part_2 || part_1 == part_3 || part_2 == part_3 {
        let msg = "Unsafe seed phrase: the three component mnemonics must all differ.".to_string();
        return Err(msg);
    }
    Ok(combined_entropy)
}

/// Inverse of [`seed_phrase_to_entropy`]: renders master-seed entropy as
/// the space-joined words of its per-component BIP39 mnemonics. Entropy that
/// isn't exactly the parameter set's size is refused.
pub fn entropy_to_seed_phrase(variant: SpxVariant, entropy: &[u8]) -> Result<SecureString, String> {
    // Each part becomes its own BIP39 phrase, so one, two or four parts would
    // still give words: a backup with the wrong word count, which
    // `seed_phrase_to_entropy` refuses to take back.
    let expected = variant.required_entropy_size_total();
    if entropy.len() != expected {
        return Err(format!(
            "Invalid entropy: a {} seed must be {} bytes, but this one is {}.",
            variant,
            expected,
            entropy.len()
        ));
    }
    let size = variant.required_entropy_size_component();
    let mut combined_mnemonic = SecureString::new();
    for chunk in entropy.chunks(size) {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, chunk)
            .map_err(|e| format!("Export seed error: {}", e))?;
        for word in mnemonic.words() {
            combined_mnemonic.extend(word); //TODO: Pre-allocate SecureString capacity to prevent push_str reallocation from leaking unzeroized copies of the mnemonic in freed heap memory.
        }
    }
    Ok(combined_mnemonic)
}

/// Generates random bytes for cryptographic use.
///
/// **Parameters**:
/// - `length: usize` - The number of random bytes to generate.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - A Secure vector of random bytes on success, or an error message on failure.
pub fn get_random_bytes(length: usize) -> Result<SecureVec, getrandom::Error> {
    let mut buffer = SecureVec::new_with_length(length);
    getrandom::fill(&mut buffer)?;
    Ok(buffer)
}

/// This function is used for password hashing.
///
/// **Parameters**:
/// - `input: &[u8]` - The input from which the scrypt key is derived.
/// - `salt: &Vec<u8>` - Salt.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - Scrypt key on success, or an error message on failure.
///
/// Warning: Proper zeroization of the input is the responsibility of the caller.
pub fn derive_scrypt_key(
    input: &[u8],
    salt: &[u8],
    param: &ScryptParam,
) -> Result<SecureVec, String> {
    let mut scrypt_key = SecureVec::new_with_length(param.len);
    let scrypt_param = Params::new(param.log_n, param.r, param.p, param.len)
        .map_err(|e| format!("Scrypt params error: {:?}", e))?;
    scrypt(input, salt, &scrypt_param, &mut scrypt_key)
        .map_err(|e| format!("Scrypt error: {:?}", e))?;
    Ok(scrypt_key)
}

/// Derives a key using HKDF-SHA256.
///
/// **Parameters**:
/// - `ikm: &[u8]` - Input key material.
/// - `info: &[u8]` - Optional context and application specific information.
/// - `output_len: usize` - Desired output length in bytes.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - Derived key on success, or an error message on failure.
pub fn derive_hkdf_key(ikm: &[u8], info: &[u8], output_len: usize) -> Result<SecureVec, String> {
    let hkdf = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = SecureVec::new_with_length(output_len);
    hkdf.expand(info, &mut okm)
        .map_err(|e| format!("HKDF expansion error: {:?}", e))?;
    Ok(okm)
}

/// `key` as an AES-256 key, refused unless it's exactly 32 bytes. The
/// library's own conversion panics on any other length.
fn aes_key(key: &[u8]) -> Result<&Key<Aes256Gcm>, String> {
    if key.len() != AES_256_KEY_LENGTH {
        return Err(format!(
            "An encryption key must be {} bytes, got {}.",
            AES_256_KEY_LENGTH,
            key.len()
        ));
    }
    Ok(Key::<Aes256Gcm>::from_slice(key))
}

/// Encrypts data using AES-256-GCM with a pre-derived key.
///
/// **Parameters**:
/// - `key: &[u8]` - The 32-byte AES-256 encryption crypto key; any other length is refused.
/// - `input: &[u8]` - The plaintext data to encrypt.
///
/// **Returns**:
/// - `Result<CipherPayload, String>` - A `CipherPayload` containing the encrypted data, salt (empty), and IV on success, or an error message on failure.
///
/// Warning: Proper zeroization of the key and input is the responsibility of the caller.
pub fn encrypt_with_key(key: &[u8], input: &[u8]) -> Result<CipherPayload, String> {
    let iv_bytes = get_random_bytes(IV_LENGTH).map_err(|e| e.to_string())?;

    let aes_key = aes_key(key)?;
    let cipher = Aes256Gcm::new(aes_key);
    let nonce = Nonce::from_slice(&iv_bytes);
    let cipher_text = cipher
        .encrypt(nonce, input)
        .map_err(|e| format!("Encryption error: {:?}", e))?;

    Ok(CipherPayload {
        salt: String::new(),
        iv: encode(&*iv_bytes),
        cipher_text: encode(cipher_text),
    })
}

/// Decrypts data using AES-256-GCM with a pre-derived key.
///
/// **Parameters**:
/// - `key: &[u8]` - The 32-byte AES-256 decryption key; any other length is refused.
/// - `payload: CipherPayload` - The encrypted data payload containing IV and ciphertext.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - The decrypted plaintext on success, or an error message on failure.
///
/// Warning: Proper zeroization of the key is the responsibility of the caller.
pub fn decrypt_with_key(key: &[u8], payload: CipherPayload) -> Result<SecureVec, String> {
    let iv = decode(payload.iv).map_err(|e| format!("IV decode error: {:?}", e))?;
    let cipher_text =
        decode(payload.cipher_text).map_err(|e| format!("Ciphertext decode error: {:?}", e))?;
    if iv.len() != IV_LENGTH {
        return Err(format!(
            "The stored nonce is {} bytes; it should be {}.",
            iv.len(),
            IV_LENGTH
        ));
    }

    let aes_key = aes_key(key)?;
    let cipher = Aes256Gcm::new(aes_key);
    let nonce = Nonce::from_slice(&iv);

    let mut secure_decipher = SecureVec::from_vec(cipher_text);
    cipher
        .decrypt_in_place(nonce, b"", &mut secure_decipher)
        .map_err(|_| "Incorrect key or corrupted data".to_string())?;
    Ok(secure_decipher)
}

/// Encrypts data using AES-GCM with a password-derived key (scrypt).
///
/// **Parameters**:
/// - `password: &[u8]` - The password used to derive the encryption key.
/// - `input: &[u8]` - The plaintext data to encrypt.
///
/// **Returns**:
/// - `Result<CipherPayload, String>` - A `CipherPayload` containing the encrypted data, salt, and IV on success, or an error message on failure.
///
/// Warning: Proper zeroization of the password and input is the responsibility of the caller.
pub fn encrypt_with_password(password: &[u8], input: &[u8]) -> Result<CipherPayload, String> {
    let mut salt = vec![0u8; SALT_LENGTH];
    let mut iv = vec![0u8; IV_LENGTH];
    let random_bytes = get_random_bytes(SALT_LENGTH + IV_LENGTH).map_err(|e| e.to_string())?;
    salt.copy_from_slice(&random_bytes[0..SALT_LENGTH]);
    iv.copy_from_slice(&random_bytes[SALT_LENGTH..]);

    let hashed_password = derive_scrypt_key(password, &salt, &ENC_SCRYPT)?;
    let aes_key = aes_key(&hashed_password)?;
    let cipher = Aes256Gcm::new(aes_key);
    let nonce = Nonce::from_slice(&iv);
    let cipher_text = cipher
        .encrypt(nonce, input)
        .map_err(|e| format!("Encryption error: {:?}", e))?;

    Ok(CipherPayload {
        salt: encode(salt),
        iv: encode(iv),
        cipher_text: encode(cipher_text),
    })
}

/// Decrypts data using AES-GCM with a password-derived key (scrypt).
///
/// **Parameters**:
/// - `password: &[u8]` - The password used to derive the decryption key.
/// - `payload: CipherPayload` - The encrypted data payload containing salt, IV, and ciphertext.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - The decrypted plaintext on success, or an error message on failure.
///
/// Warning: Proper zeroization of the password and input is the responsibility of the caller.
pub fn decrypt_with_password(password: &[u8], payload: CipherPayload) -> Result<SecureVec, String> {
    let salt = decode(payload.salt).map_err(|e| format!("Salt decode error: {:?}", e))?;
    let iv = decode(payload.iv).map_err(|e| format!("IV decode error: {:?}", e))?;
    let cipher_text =
        decode(payload.cipher_text).map_err(|e| format!("Ciphertext decode error: {:?}", e))?;
    if iv.len() != IV_LENGTH {
        return Err(format!(
            "The stored nonce is {} bytes; it should be {}.",
            iv.len(),
            IV_LENGTH
        ));
    }

    let hashed_password = derive_scrypt_key(password, &salt, &ENC_SCRYPT)?;
    let aes_key = aes_key(&hashed_password)?;
    let cipher = Aes256Gcm::new(aes_key);
    let nonce = Nonce::from_slice(&iv);

    let mut secure_decipher = SecureVec::from_vec(cipher_text);
    cipher
        .decrypt_in_place(nonce, b"", &mut secure_decipher)
        .map_err(|_| "Incorrect password or corrupted data".to_string())?;
    Ok(secure_decipher)
}

/// Derives an AES-256 key from PRF output using HKDF-SHA256.
///
/// **Parameters**:
/// - `prf_output: &[u8]` - The 32-byte PRF output from passkey assertion.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - The derived 32-byte AES key on success, or an error on failure.
pub fn derive_vault_enc_key(prf_output: &[u8]) -> Result<SecureVec, String> {
    derive_hkdf_key(prf_output, VAULT_ENC_KEY_HKDF_INFO, AES_256_KEY_LENGTH)
}

/// Encrypts data using the appropriate method based on the authentication key.
///
/// **Parameters**:
/// - `auth: &AuthKey` - The authentication key (password or pre-derived key).
/// - `input: &[u8]` - The plaintext data to encrypt.
///
/// **Returns**:
/// - `Result<CipherPayload, String>` - The encrypted payload on success, or an error on failure.
pub fn encrypt(auth: &AuthKey, input: &[u8]) -> Result<CipherPayload, String> {
    match auth {
        AuthKey::Password(password) => encrypt_with_password(password.as_ref(), input),
        AuthKey::CryptoKey(key) => encrypt_with_key(key.as_ref(), input),
    }
}

/// Decrypts data using the appropriate method based on the authentication key.
///
/// **Parameters**:
/// - `auth: &AuthKey` - The authentication key (password or pre-derived key).
/// - `payload: CipherPayload` - The encrypted data payload.
///
/// **Returns**:
/// - `Result<SecureVec, String>` - The decrypted plaintext on success, or an error on failure.
pub fn decrypt(auth: &AuthKey, payload: CipherPayload) -> Result<SecureVec, String> {
    match auth {
        AuthKey::Password(password) => decrypt_with_password(password.as_ref(), payload),
        AuthKey::CryptoKey(key) => decrypt_with_key(key.as_ref(), payload),
    }
}

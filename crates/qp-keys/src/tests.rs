use super::*;
use std::sync::atomic::Ordering;

#[test]
fn test_pass_encrypt_decrypt() {
    let password = vec![1, 2, 3];
    let data = b"test";
    let payload = encrypt_with_password(&password, data).unwrap();
    let decrypted = decrypt_with_password(&password, payload).unwrap();
    assert_eq!(decrypted.as_ref(), data);
}

#[test]
fn test_fail_encrypt_decrypt() {
    let password = vec![1, 2, 3];
    let data = b"test";
    let payload = encrypt_with_password(&password, data).unwrap();
    let password1 = vec![2, 2, 3];
    let result = decrypt_with_password(&password1, payload);
    assert!(result.is_err());
}

#[test]
fn test_zeroize_on_drop_decrypt_output() {
    use crate::containers::ZEROIZED;
    ZEROIZED.store(false, Ordering::SeqCst);
    let password = vec![1, 2, 3];
    let data = b"test";
    let payload = encrypt_with_password(&password, data).unwrap();
    {
        let _decrypted = decrypt_with_password(&password, payload).unwrap();
    } // decrypted is dropped here
    assert!(ZEROIZED.load(Ordering::SeqCst));
}

#[test]
fn test_encrypt_decrypt_with_key() {
    let prf_output = vec![0x42u8; 32]; // Simulated 32-byte PRF output
    let key = derive_vault_enc_key(&prf_output).unwrap();
    let data = b"test key-based encryption";
    let payload = encrypt_with_key(&key, data).unwrap();
    assert!(
        payload.salt.is_empty(),
        "Salt should be empty for key-based encryption"
    );
    let decrypted = decrypt_with_key(&key, payload).unwrap();
    assert_eq!(decrypted.as_ref(), data);
}

#[test]
fn test_fail_decrypt_with_wrong_key() {
    let prf_output_1 = vec![0x42u8; 32];
    let prf_output_2 = vec![0x43u8; 32];
    let key_1 = derive_vault_enc_key(&prf_output_1).unwrap();
    let key_2 = derive_vault_enc_key(&prf_output_2).unwrap();
    let data = b"test";
    let payload = encrypt_with_key(&key_1, data).unwrap();
    let result = decrypt_with_key(&key_2, payload);
    assert!(result.is_err());
}

#[test]
fn test_derive_key_from_prf_deterministic() {
    let prf_output = vec![0xABu8; 32];
    let key_1 = derive_vault_enc_key(&prf_output).unwrap();
    let key_2 = derive_vault_enc_key(&prf_output).unwrap();
    assert_eq!(
        key_1.as_ref(),
        key_2.as_ref(),
        "Same PRF output should derive same key"
    );
}

// ── Seed phrase codec ──

// 36 words — the 128-bit parameter sets.
const SHAKE128F_PHRASE: &str =
    "scene frog possible vapor cliff accident short effort rookie way harbor absorb \
    simple this over fancy party stone enjoy dignity long blast soda crash member truly mosquito \
    sister swarm evolve toast pupil buyer clock quote uncover";

// 54 words — the 192-bit parameter sets.
const SHAKE192F_PHRASE: &str =
    "grid walk tube belt clever spread melt nose move mango banner biology mansion \
    diagram glad exile guess canoe lesson river night copper admit danger limit suit april shadow \
    modify cup glass urban rubber picture toddler guess angry cube sword minor spirit indoor chair \
    empower together secret gauge grape raven cereal issue note recycle crop";

// 72 words — the 256-bit parameter sets.
const SHA2256S_PHRASE: &str = "famous knife noble voice auto blouse occur knee cat convince cabin where sea make \
    hockey oak reduce doctor fabric reduce large bomb plastic faculty pretty sadness latin fade helmet \
    suffer east hub laundry sphere kiwi chief enter damage amused cute breeze post order orchard \
    amount suffer stuff shadow select rate egg lunar logic tank apology spice matrix federal report \
    pig table slim observe shoulder tonight inmate arrow surge hungry plunge coconut region";

fn words(phrase: &str) -> Vec<&str> {
    phrase.split_whitespace().collect()
}

/// phrase → entropy → phrase must reproduce the exact word sequence, and
/// the entropy must be the full master-seed size for the variant.
fn assert_seed_phrase_roundtrip(variant: crate::types::SpxVariant, phrase: &str) {
    let entropy = seed_phrase_to_entropy(variant, phrase).expect("phrase parses");
    assert_eq!(entropy.len(), variant.required_entropy_size_total());
    let back = entropy_to_seed_phrase(variant, &entropy).expect("entropy renders");
    assert_eq!(words(&back), words(phrase));
}

#[test]
fn test_seed_phrase_roundtrip_36_words() {
    assert_seed_phrase_roundtrip(crate::types::SpxVariant::Shake128F, SHAKE128F_PHRASE);
}

#[test]
fn test_seed_phrase_roundtrip_54_words() {
    assert_seed_phrase_roundtrip(crate::types::SpxVariant::Shake192F, SHAKE192F_PHRASE);
}

#[test]
fn test_seed_phrase_roundtrip_72_words() {
    assert_seed_phrase_roundtrip(crate::types::SpxVariant::Sha2256S, SHA2256S_PHRASE);
}

/// Random entropy must survive the reverse trip too, so the two
/// functions are inverses in both directions.
#[test]
fn test_entropy_roundtrip_random() {
    let variant = crate::types::SpxVariant::Sha2128S;
    let entropy = get_random_bytes(variant.required_entropy_size_total()).unwrap();
    let phrase = entropy_to_seed_phrase(variant, &entropy).expect("entropy renders");
    assert_eq!(
        words(&phrase).len(),
        variant.required_bip39_size_in_word_total()
    );
    let back = seed_phrase_to_entropy(variant, &phrase).expect("phrase parses");
    assert_eq!(back.as_ref(), entropy.as_ref());
}

/// A phrase cut at an 18-word chunk boundary still parses as valid BIP39
/// chunks, so only the total word-count check can reject it. Without
/// that check a 54-word import into a 72-word wallet would succeed with
/// a seed that matches no backup.
#[test]
fn test_seed_phrase_rejects_chunk_boundary_truncation() {
    let truncated = words(SHA2256S_PHRASE)[..54].join(" ");
    // `.err()` rather than `expect_err`: the Ok type is a SecureVec,
    // which deliberately has no Debug impl.
    let err = seed_phrase_to_entropy(crate::types::SpxVariant::Sha2256S, &truncated)
        .err()
        .expect("54 words must not parse for a 72-word variant");
    assert!(err.contains("requires 72 words"), "unexpected error: {err}");
}

/// Off-boundary truncation fails too, from the same check, with the
/// same message — never from a chunk parse.
#[test]
fn test_seed_phrase_rejects_missing_word() {
    let short = words(SHAKE128F_PHRASE)[..35].join(" ");
    let err = seed_phrase_to_entropy(crate::types::SpxVariant::Shake128F, &short)
        .err()
        .expect("35 words must not parse for a 36-word variant");
    assert!(err.contains("requires 36 words"), "unexpected error: {err}");
}

/// A 36-word phrase assembled from the three 12-word sub-phrases of the
/// Shake128F test phrase, picked by index, so a test can repeat one.
fn shake128f_phrase_from_parts(parts: [usize; 3]) -> String {
    let all = words(SHAKE128F_PHRASE);
    parts
        .iter()
        .flat_map(|&p| all[p * 12..(p + 1) * 12].iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

fn assert_import_rejects_repeated_parts(parts: [usize; 3]) {
    let phrase = shake128f_phrase_from_parts(parts);
    let err = seed_phrase_to_entropy(crate::types::SpxVariant::Shake128F, &phrase)
        .err()
        .expect("a phrase with a repeated sub-phrase must not import");
    assert!(err.contains("must all differ"), "unexpected error: {err}");
}

/// Each chunk of a repeated phrase is valid BIP39 on its own, so only the
/// component comparison can reject it. One case per pair it compares,
/// plus the all-equal case.
#[test]
fn test_import_rejects_all_three_sub_phrases_equal() {
    assert_import_rejects_repeated_parts([0, 0, 0]);
}

#[test]
fn test_import_rejects_first_two_sub_phrases_equal() {
    assert_import_rejects_repeated_parts([0, 0, 2]);
}

#[test]
fn test_import_rejects_last_two_sub_phrases_equal() {
    assert_import_rejects_repeated_parts([0, 2, 2]);
}

#[test]
fn test_import_rejects_outer_sub_phrases_equal() {
    assert_import_rejects_repeated_parts([0, 1, 0]);
}

/// The same three sub-phrases in another order are still all different,
/// so they import; the check is on equality, not on position.
#[test]
fn test_import_accepts_distinct_sub_phrases_reordered() {
    let phrase = shake128f_phrase_from_parts([2, 0, 1]);
    assert!(seed_phrase_to_entropy(crate::types::SpxVariant::Shake128F, &phrase).is_ok());
}

/// Encrypting or decrypting with a key that isn't 32 bytes should be refused
/// with an error, not crash the caller.
#[test]
fn test_key_of_wrong_size_is_refused() {
    let payload = encrypt_with_key(&[1u8; 32], b"seed").unwrap();
    for len in [0, 31, 33] {
        let key = vec![1u8; len];
        assert!(encrypt_with_key(&key, b"seed").is_err());
        assert!(decrypt_with_key(&key, payload.clone()).is_err());
    }
}

/// Decrypting a stored payload whose nonce isn't 12 bytes should be refused
/// with an error, not crash: the file may be corrupted or tampered with.
#[test]
fn test_payload_with_nonce_of_wrong_size_is_refused() {
    let key = [1u8; 32];
    let mut by_key = encrypt_with_key(&key, b"seed").unwrap();
    by_key.iv = hex::encode([0u8; 11]);
    assert!(decrypt_with_key(&key, by_key).is_err());

    let by_password = CipherPayload {
        salt: hex::encode([0u8; SALT_LENGTH]),
        iv: hex::encode([0u8; 11]),
        cipher_text: hex::encode([0u8; 32]),
    };
    assert!(decrypt_with_password(b"password", by_password).is_err());
}

/// Deriving keys from a seed that isn't exactly the parameter set's size
/// should be refused. A shorter seed can't make a key, and a longer one most
/// likely belongs to another parameter set, whose keys this would silently
/// get wrong. The exact size still works.
#[test]
fn test_seed_of_wrong_size_is_refused() {
    let variant = SpxVariant::Sha2128F;
    let size = variant.required_entropy_size_total();
    assert!(derive_spx_keys(variant, &vec![1u8; size - 1], 0).is_err());
    assert!(derive_spx_keys(variant, &vec![1u8; size + 1], 0).is_err());
    assert!(derive_spx_keys(variant, &vec![1u8; size], 0).is_ok());
}

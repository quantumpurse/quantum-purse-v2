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

/// The key derived from a security key's output should not change.
///
/// A wallet unlocked with a security key keeps its seed encrypted under this
/// key. If the way it is derived changed, the same security key would give
/// another key, and every such wallet would stop opening.
#[test]
fn test_key_from_a_security_keys_output_is_pinned() {
    let key = derive_vault_enc_key(&[0xABu8; 32]).unwrap();
    assert_eq!(
        hex::encode(&*key),
        "1025ab338c6ec45938ab2721f629b08a0d2c3aae18b9bb1344492c62d6725cc3"
    );
}

/// A seed encrypted with a password by an earlier version should still
/// decrypt.
///
/// The stored seed below was encrypted on 2026-12-11 with the password in the
/// test. A change to how a password is stretched, to the cipher or to how the
/// three fields are written would leave every password wallet unable to open
/// its own seed.
#[test]
fn test_seed_encrypted_earlier_still_decrypts() {
    let stored = CipherPayload {
        salt: "6b8cd7753106f5e3708eb9f4d2ed3bb8".to_string(),
        iv: "08c4872faf4279eb64e98bde".to_string(),
        cipher_text: "9b62540fee0d9eb47a1e90f8dfaf88bcb5c655412835d902faee76b845da3ee6\
                      0b3878578143d13806e8d9bfe00ff9e0d3089d91d7ebdd3ef8c8625716491de0"
            .to_string(),
    };
    let seed = decrypt_with_password(b"correct horse battery staple", stored).unwrap();
    let expected: Vec<u8> = (0..48).collect();
    assert_eq!(&seed[..], &expected[..]);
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

/// One fixed phrase of each length, with a parameter set that uses it.
const FIXED_PHRASES: [(SpxVariant, &str); 3] = [
    (SpxVariant::Shake128F, SHAKE128F_PHRASE),
    (SpxVariant::Shake192F, SHAKE192F_PHRASE),
    (SpxVariant::Sha2256S, SHA2256S_PHRASE),
];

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

/// A fixed seed phrase should give a fixed seed, for each phrase length.
///
/// Every key comes from the seed. The round trips above would still pass if
/// the words were read another way that happens to undo itself, so the seed's
/// bytes are pinned here: a change would restore a backup to other addresses.
#[test]
fn test_seed_phrase_gives_the_pinned_seed() {
    let pinned = [
        (
            SpxVariant::Shake128F,
            SHAKE128F_PHRASE,
            "c08ba6a278b2ae02f1b235bbdf01a400c91c1a77a97a09ac92a9f083c2ef3899\
             8add2e4064cdb69c78c56f1f656ec076",
        ),
        (
            SpxVariant::Shake192F,
            SHAKE192F_PHRASE,
            "667ed3a80a72a9a622acb390d0e4490b387479d8a27d676480775a5617f03a6e\
             e07ec80af89a3a9ad62fdeaf3522e36c08e6af71469d20e6097248e3b8518232\
             eb264b1dacb5b3e6",
        ),
        (
            SpxVariant::Sha2256S,
            SHA2256S_PHRASE,
            "52af7656fab0f8306633dc23c5f07f7d2c1f0d1b1cbeb4080945da07d2326982\
             aa37bdf5a8e6afb1516b747dba2ded93e4b66e0209b51b951670ce0081b175e6\
             c356451b428839bb429e8c892a8edbd24dcf97a61e37e48e8832ed26f54dcb3d",
        ),
    ];
    for (variant, phrase, expected) in pinned {
        let seed = seed_phrase_to_entropy(variant, phrase).expect("phrase parses");
        assert_eq!(hex::encode(&*seed), expected, "{variant}");
    }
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

/// A seed phrase should be refused when a word is replaced and its checksum
/// no longer holds.
///
/// A mistyped or misremembered word must not open another, empty wallet. Each
/// of a phrase's three parts carries its own checksum, which is what catches
/// it. A replacement that happens to keep the checksum is a different valid
/// phrase, and for a 12-word part that is 1 word in 16, so the word used here
/// is one the BIP39 library itself refuses in that part. One case for each
/// phrase length.
#[test]
fn test_seed_phrase_with_a_replaced_word_is_refused() {
    for (variant, phrase) in FIXED_PHRASES {
        let mut typed = words(phrase);
        let part = typed.len() / 3;
        let replacement = Language::English
            .word_list()
            .iter()
            .copied()
            .find(|candidate| {
                let mut first_part = typed[..part].to_vec();
                first_part[0] = *candidate;
                *candidate != typed[0]
                    && Mnemonic::parse_in_normalized(Language::English, &first_part.join(" "))
                        .is_err()
            })
            .unwrap();
        typed[0] = replacement;

        let seed = seed_phrase_to_entropy(variant, &typed.join(" "));

        assert!(seed.is_err(), "{variant}: {replacement} was accepted");
    }
}

/// A seed phrase should be refused when it has a word outside the word list.
///
/// A word that is not one of the 2048 can only be a mistake, and there is no
/// seed it stands for. One case for each phrase length.
#[test]
fn test_seed_phrase_with_an_unknown_word_is_refused() {
    for (variant, phrase) in FIXED_PHRASES {
        let mut typed = words(phrase);
        typed[0] = "quantumpurse";

        let seed = seed_phrase_to_entropy(variant, &typed.join(" "));

        assert!(seed.is_err(), "{variant}");
    }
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

/// A seed of the wrong length should be refused when turned into a phrase.
///
/// The phrase is the user's only backup. One made from a seed that is not the
/// parameter set's size has the wrong number of words for it, so the wallet
/// that wrote it down could never take it back. For every set: a byte short,
/// a byte long, and one whole part short or long, which still divides into
/// pieces BIP39 accepts.
#[test]
fn test_seed_of_wrong_size_gives_no_phrase() {
    for variant in ALL_VARIANTS {
        let size = variant.required_entropy_size_total();
        let part = variant.required_entropy_size_component();
        for len in [size - 1, size + 1, size - part, size + part] {
            assert!(
                entropy_to_seed_phrase(variant, &vec![1u8; len]).is_err(),
                "{variant}: a {len}-byte seed gave a phrase"
            );
        }
    }
}

// ── Signing ──

const ALL_VARIANTS: [SpxVariant; 12] = [
    SpxVariant::Sha2128F,
    SpxVariant::Sha2128S,
    SpxVariant::Sha2192F,
    SpxVariant::Sha2192S,
    SpxVariant::Sha2256F,
    SpxVariant::Sha2256S,
    SpxVariant::Shake128F,
    SpxVariant::Shake128S,
    SpxVariant::Shake192F,
    SpxVariant::Shake192S,
    SpxVariant::Shake256F,
    SpxVariant::Shake256S,
];

/// A seed of the size `variant` needs: the bytes 0, 1, 2…
fn fixed_seed(variant: SpxVariant) -> Vec<u8> {
    (0..variant.required_entropy_size_total() as u8).collect()
}

/// What every set signs in the tests below: 32 bytes, as a transaction's hash
/// is.
const SIGNED_BYTES: [u8; 32] = [7u8; 32];

/// The context every set signs `SIGNED_BYTES` with as a message.
const CONTEXT: &[u8] = b"context/v1";

/// What one parameter set makes of `SIGNED_BYTES` with each signing function.
struct Signed {
    variant: SpxVariant,
    public_key: Vec<u8>,
    /// From `raw_sign`.
    raw_signature: Vec<u8>,
    /// From `sign_message`.
    message_signature: Vec<u8>,
}

/// The stack each signing thread gets: what a program's main thread has.
/// Signing in a test build needs more than the 2 MiB a new thread starts with,
/// because unoptimised code keeps every local value on the stack.
const SIGNING_STACK_BYTES: usize = 8 * 1024 * 1024;

fn signed_by(variant: SpxVariant) -> Signed {
    let (public_key, private_key) = derive_spx_keys(variant, &fixed_seed(variant), 0).unwrap();
    let (raw_signature, raw_signer) = raw_sign(variant, &private_key, &SIGNED_BYTES).unwrap();
    let (message_signature, message_signer) =
        sign_message(variant, &private_key, &SIGNED_BYTES, CONTEXT).unwrap();
    // The key given back with a signature must be the account's: whoever
    // checks the signature is handed that one.
    assert_eq!(raw_signer[..], public_key[..], "{variant}: raw_sign");
    assert_eq!(
        message_signer[..],
        public_key[..],
        "{variant}: sign_message"
    );
    Signed {
        variant,
        public_key: public_key.to_vec(),
        raw_signature,
        message_signature,
    }
}

/// Every parameter set's signatures, in the order of `ALL_VARIANTS`. They are
/// made once and shared by the tests that read them: in a test build one
/// signature takes from a second to two and a half minutes, depending on the
/// set.
fn signed_by_every_set() -> &'static [Signed] {
    static SIGNED: std::sync::OnceLock<Vec<Signed>> = std::sync::OnceLock::new();
    SIGNED.get_or_init(|| {
        // One thread for each set, so the slow sets don't wait for one another.
        std::thread::scope(|scope| {
            let threads: Vec<_> = ALL_VARIANTS
                .into_iter()
                .map(|variant| {
                    std::thread::Builder::new()
                        .stack_size(SIGNING_STACK_BYTES)
                        .spawn_scoped(scope, move || signed_by(variant))
                        .unwrap()
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect()
        })
    })
}

/// A message signature should not pass as a transaction signature, nor a
/// transaction's as a message signature, for every parameter set.
///
/// A signature over a transaction's hash is what moves coins. If a
/// message signature passed as one, anybody could get a transaction signed by
/// calling its hash a message. The other way round, a signature taken from a
/// transaction must not be shown as the account's word on something else.
#[test]
fn test_message_and_raw_signatures_do_not_pass_as_each_other() {
    for signed in signed_by_every_set() {
        let Signed {
            variant,
            public_key,
            raw_signature,
            message_signature,
            ..
        } = signed;
        assert_eq!(
            raw_verify(*variant, public_key, &SIGNED_BYTES, message_signature),
            Ok(false),
            "{variant}: a message signature passed as a transaction's"
        );
        assert_eq!(
            verify_message(*variant, public_key, &SIGNED_BYTES, raw_signature, CONTEXT),
            Ok(false),
            "{variant}: a transaction signature passed as a message signature"
        );
    }
}

/// What `raw_sign` makes should pass `raw_verify`, and what `sign_message` makes
/// should pass `verify_message`, for every parameter set.
///
/// Each set has its own code path for signing and for checking. One that
/// signed as another set, or checked as another, would give signatures nothing
/// accepts: a multisig signer whose share is refused, a message nobody can
/// confirm.
#[test]
fn test_what_each_signing_function_makes_passes_its_own_check() {
    for signed in signed_by_every_set() {
        let Signed {
            variant,
            public_key,
            raw_signature,
            message_signature,
            ..
        } = signed;
        assert_eq!(
            raw_verify(*variant, public_key, &SIGNED_BYTES, raw_signature),
            Ok(true),
            "{variant}: raw_sign"
        );
        assert_eq!(
            verify_message(
                *variant,
                public_key,
                &SIGNED_BYTES,
                message_signature,
                CONTEXT
            ),
            Ok(true),
            "{variant}: sign_message"
        );
    }
}

/// A message signed with a context of the caller's should verify with that
/// context only.
///
/// The context says what a signature is for. If it were dropped on the way, a
/// signature made for one purpose would pass for another, or as a
/// transaction's. If it were changed on the way, other apps' signatures would
/// fail here and ours there, so it is also checked as an outsider does: with
/// the library directly.
#[test]
fn test_message_signature_verifies_with_its_own_context_only() {
    use fips205::slh_dsa_sha2_128f::{PublicKey, PK_LEN, SIG_LEN};
    use fips205::traits::{SerDes, Verifier};
    let variant = SpxVariant::Sha2128F;
    let (_, private_key) = derive_spx_keys(variant, &fixed_seed(variant), 0).unwrap();
    let message = b"a message";

    let (signature, public_key) =
        sign_message(variant, &private_key, message, b"context/v1").unwrap();

    let with_context = |context| verify_message(variant, &public_key, message, &signature, context);
    assert_eq!(with_context(b"context/v1"), Ok(true));
    assert_eq!(with_context(b"context/v2"), Ok(false));
    assert_eq!(
        raw_verify(variant, &public_key, message, &signature),
        Ok(false)
    );

    let public_key: [u8; PK_LEN] = public_key[..].try_into().unwrap();
    let signature: [u8; SIG_LEN] = signature[..].try_into().unwrap();
    let public_key = PublicKey::try_from_bytes(public_key).unwrap();
    assert!(public_key.verify(message, &signature, b"context/v1"));
}

/// A message should be neither signed nor checked with an empty context, or
/// with one above 255 bytes.
///
/// A transaction is signed with an empty context. Someone could pass its hash
/// off as a message, and a signature with an empty context would then
/// authorise it. The shortest and the longest context that can be used should
/// work for both.
#[test]
fn test_message_contexts_that_cannot_be_used_are_refused() {
    let variant = SpxVariant::Sha2128F;
    let (_, private_key) = derive_spx_keys(variant, &fixed_seed(variant), 0).unwrap();
    let message = [7u8; 32];
    let (raw_signature, public_key) = raw_sign(variant, &private_key, &message).unwrap();

    assert!(sign_message(variant, &private_key, &message, b"").is_err());
    // Signing with a longer context is left out: the library refuses that by
    // itself, so it would not show that ours does.
    for context in [vec![], vec![b'a'; 256]] {
        let len = context.len();
        assert!(
            verify_message(variant, &public_key, &message, &raw_signature, &context).is_err(),
            "checked with a {len}-byte context"
        );
    }
    for context in [vec![b'a'; 1], vec![b'a'; 255]] {
        let len = context.len();
        let (signature, _) = sign_message(variant, &private_key, &message, &context).unwrap();
        assert_eq!(
            verify_message(variant, &public_key, &message, &signature, &context),
            Ok(true),
            "a {len}-byte context"
        );
    }
}

/// `raw_sign` should refuse a private key of the wrong length,
/// with an error and not a crash.
///
/// A key cut short in storage, or one that belongs to another parameter set,
/// must stop the signing with a message the wallet can show. For every set: no
/// key at all, a byte short and a byte long.
#[test]
fn test_signing_refuses_a_private_key_of_the_wrong_length() {
    for variant in ALL_VARIANTS {
        // A private key is four values of the set's size: 64, 96 or 128 bytes.
        let size = 4 * variant.required_entropy_size_component();
        for len in [0, size - 1, size + 1] {
            let key = vec![1u8; len];
            assert!(
                raw_sign(variant, &key, b"a message").is_err(),
                "{variant}: raw_sign took a {len}-byte key"
            );
        }
    }
}

/// `raw_verify` should refuse a public key or signature of the wrong length, with
/// an error and not a crash.
///
/// What is checked comes from outside: a file, a co-signer, another program.
/// Something of the wrong size is not a signature that failed, it is not a
/// signature of this parameter set at all, and the caller should be told so.
/// For every set: nothing, a byte short and a byte long, for each of the two.
#[test]
fn test_verify_refuses_a_key_or_signature_of_the_wrong_length() {
    for variant in ALL_VARIANTS {
        let key_len = variant.public_key_len();
        let signature_len = variant.signature_len();
        for len in [0, key_len - 1, key_len + 1] {
            assert!(
                raw_verify(
                    variant,
                    &vec![1u8; len],
                    b"a message",
                    &vec![1u8; signature_len]
                )
                .is_err(),
                "{variant}: raw_verify took a {len}-byte key"
            );
        }
        for len in [0, signature_len - 1, signature_len + 1] {
            assert!(
                raw_verify(variant, &vec![1u8; key_len], b"a message", &vec![1u8; len]).is_err(),
                "{variant}: raw_verify took a {len}-byte signature"
            );
        }
    }
}

# qp-keys

Quantum Purse's rules for SPHINCS+ (SLH-DSA, FIPS 205) keys: turn a seed
phrase into a seed, a seed into the keys of each account, and keys into
signatures. A wallet using it derives the same keys as
[Quantum Purse](https://github.com/quantumpurse/quantum-purse-v2) from the same
seed phrase.

Its sibling crate, `qr-lock-kit`, turns those keys into CKB addresses and
witnesses for the quantum-resistant lock script.

## Install

```toml
[dependencies]
qp-keys = "1"
```

Pure Rust, with no CKB dependencies. Randomness comes from the operating
system, on desktop, Android and iOS alike.

## API

| Item | What it does |
|---|---|
| `get_random_bytes` | Random bytes from the operating system, e.g. a new seed - use your own if needed |
| `entropy_to_seed_phrase`, `seed_phrase_to_entropy` | Seed to seed phrase and back |
| `apply_passphrase` | Mixes an optional passphrase into the seed, before keys are derived |
| `derive_spx_keys` | Account N's public and private key, from the seed |
| `sign`, `verify` | A raw SPHINCS+ signature, and its check |
| `sign_message`, `verify_message` | A signature over any message, and its check. It carries the label `constants::SIGNED_MESSAGE_CONTEXT` as its SPHINCS+ context, so it can never authorise a transaction |
| `ckb_sign` | Deprecated: sign with `sign`, then build the witness lock with `qr-lock-kit`'s `MultisigConfig::assemble_multisig_witness` |
| `SpxVariant` | The 12 parameter sets, with their seed, seed phrase, key and signature sizes |
| `SecureVec`, `SecureString` | Bytes and text that are wiped from memory when dropped |
| `encrypt`, `decrypt` | Encrypts a seed for storage under a password or a key (AES-256-GCM) |
| `AuthKey`, `CipherPayload` | What `encrypt` and `decrypt` take and return |
| `derive_scrypt_key`, `*_with_password`, `*_with_key` | The steps `encrypt` and `decrypt` are built from |
| `derive_hkdf_key` | HKDF-SHA256, the step that derives each account's keys from the seed |
| `derive_vault_enc_key` | Turns a security key's output (a passkey's PRF) into a 32-byte key for `AuthKey::CryptoKey` |
| `constants` | Fixed settings: the derivation path, scrypt costs, salt and nonce sizes |

## Examples

### A new wallet and its first account

```rust
use qp_keys::{
    derive_spx_keys, entropy_to_seed_phrase, get_random_bytes, seed_phrase_to_entropy, SpxVariant,
};

let variant = SpxVariant::Sha2128F;

// A new seed, and the seed phrase the user writes down: 36 words here.
let seed = get_random_bytes(variant.required_entropy_size_total()).unwrap();
let seed_phrase = entropy_to_seed_phrase(variant, &seed).unwrap();
assert_eq!(
    seed_phrase.split_whitespace().count(),
    variant.required_bip39_size_in_word_total()
);

// Restoring from the seed phrase gives the same seed, and so the same keys.
let seed = seed_phrase_to_entropy(variant, &seed_phrase).unwrap();
let (public_key, private_key) = derive_spx_keys(variant, &seed, 0).unwrap();
```

### A wallet with a passphrase

```rust
use qp_keys::{apply_passphrase, derive_spx_keys, get_random_bytes, SpxVariant};

let variant = SpxVariant::Sha2128F;
let mut seed = get_random_bytes(variant.required_entropy_size_total()).unwrap();

// The passphrase changes the seed in place; derive keys after it.
apply_passphrase(&mut seed, Some("orange river 42")).unwrap();
let (public_key, private_key) = derive_spx_keys(variant, &seed, 0).unwrap();
```

### Signing and verifying

Signing in an unoptimised (debug) build needs more stack than Windows gives a
program's main thread, which is 1 MiB. On Windows, sign on a thread with a
larger stack, such as 8 MiB, or raise the main thread's stack when linking.
For the same reason, this example is compiled but not run as a test.

```rust,no_run
use qp_keys::{derive_spx_keys, get_random_bytes, sign, verify, SpxVariant};

let variant = SpxVariant::Sha2128F;
let seed = get_random_bytes(variant.required_entropy_size_total()).unwrap();
let (public_key, private_key) = derive_spx_keys(variant, &seed, 0).unwrap();

let message = [7u8; 32];
let (signature, signer) = sign(variant, &private_key, &message).unwrap();
assert_eq!(&signer[..], &public_key[..]);
assert!(verify(variant, &public_key, &message, &signature).unwrap());
```

### Encrypting a seed for storage

```rust
use qp_keys::{decrypt, encrypt, get_random_bytes, AuthKey};

let seed = get_random_bytes(48).unwrap();

// A key of exactly 32 bytes, e.g. from the phone's key store; other
// lengths are refused. `AuthKey::Password` takes a password instead and
// stretches it with scrypt.
let key = AuthKey::CryptoKey(get_random_bytes(32).unwrap());
let stored = encrypt(&key, &seed).unwrap(); // safe to save as JSON
let opened = decrypt(&key, stored).unwrap();
assert_eq!(&opened[..], &seed[..]);
```

## Matching Quantum Purse

The same seed phrase gives the same keys only with the same choices:

- **The parameter set** (`SpxVariant`). A seed phrase's length narrows it to
  four of the twelve sets but doesn't say which.
- **The passphrase**, if the wallet has one.
- **Account numbers**: account N uses key N, counting from 0.

The seed phrase is three standard BIP39 phrases in a row (36, 54 or 72
words), one for each of the three seeds SPHINCS+ keys are made from. Standard
BIP39 wallets can't import it, since a BIP39 phrase has at most 24 words.

## License

MIT

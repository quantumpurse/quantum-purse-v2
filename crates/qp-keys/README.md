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
qp-keys = "2"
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
| `raw_sign`, `raw_verify` | A raw SPHINCS+ signature, with an empty context, and its check. Transactions are signed this way, so it can move the account's coins: use `sign_message` for anything else |
| `sign_message`, `verify_message` | A signature over any message, and its check, with a SPHINCS+ context you choose, 1 to 255 bytes. An empty one is refused, because transactions are signed with an empty context, so the signature could be used to spend the account's coins |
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
use qp_keys::{
    derive_spx_keys, get_random_bytes, raw_sign, raw_verify, sign_message, verify_message,
    SpxVariant,
};

let variant = SpxVariant::Sha2128F;
let seed = get_random_bytes(variant.required_entropy_size_total()).unwrap();
let (public_key, private_key) = derive_spx_keys(variant, &seed, 0).unwrap();

// A transaction: sign the 32 bytes `qr-lock-kit`'s `compute_signing_message`
// gives for it, not the transaction's own hash, which the lock script refuses.
let signing_message = [7u8; 32];
let (signature, signer) = raw_sign(variant, &private_key, &signing_message).unwrap();
assert_eq!(&signer[..], &public_key[..]);
assert!(raw_verify(variant, &public_key, &signing_message, &signature).unwrap());

// Anything else is a message, with a context that says what it is for.
let text = b"I own this address.";
let context = b"my-app/address-proof/v1";
let (signature, _) = sign_message(variant, &private_key, text, context).unwrap();
assert!(verify_message(variant, &public_key, text, &signature, context).unwrap());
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

## Upgrading from 1.x

Keys and signatures don't change, only the calls:

| 1.x | 2.0 |
|---|---|
| `sign`, `verify` | `raw_sign`, `raw_verify` |
| `sign_message`, `verify_message` | The same, with a context as the last argument: `b"quantum-purse-v2/signed-message/v1"` for the signatures 1.x makes |
| `ckb_sign` | `raw_sign`, then `qr-lock-kit`'s `MultisigConfig::assemble_multisig_witness` |

## Matching Quantum Purse

The same seed phrase gives the same keys only with the same choices:

- **The parameter set** (`SpxVariant`). A seed phrase's length narrows it to
  four of the twelve sets but doesn't say which.
- **The passphrase**, if the wallet has one.
- **Account numbers**: account N uses key N, counting from 0.

The seed phrase is three standard BIP39 phrases in a row (36, 54 or 72
words), one for each of the three seeds SPHINCS+ keys are made from. Standard
BIP39 wallets can't import it, since a BIP39 phrase has at most 24 words.

A message signed in Quantum Purse has the context
`quantum-purse-v2/signed-message/v1`, unless its user gave another. Pass the
same one to `verify_message`.

## License

MIT

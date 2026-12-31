# qr-lock-kit

Build what CKB's quantum-resistant lock script checks, off chain: account
addresses (lock args and lock script), single-sig and multisig configs, the
message a transaction is signed over, and the witness lock that carries the
signatures.

It is the lock-script half of [Quantum Purse](https://github.com/quantumpurse/quantum-purse-v2).
Keys and signing come from its sibling crate, `qp-keys`. A wallet built on
the two computes the same addresses and signing messages as Quantum Purse, and
signatures its lock accepts.

## Install

```toml
[dependencies]
qr-lock-kit = "3"
qp-keys = "2"
# CKB's own types, which the API takes and returns. Any 1.x release works,
# but every CKB crate in your project must come from the same one: Cargo
# allows a 1.0 and 1.1 mix, which doesn't compile. Your lockfile keeps them
# together.
ckb-types = "1"
ckb-mock-tx-types = "1"
```

If your project uses `ckb-types` 1.0.x, also add `ckb-mock-tx-types = "=1.0.0"`.
Otherwise Cargo picks `ckb-mock-tx-types` 1.1, which forces `ckb-types` up to 1.1.

## API

| Item | What it does |
|---|---|
| `MultisigConfig::new_singlesig` | A single-sig account's config: one key, one signature |
| `MultisigConfig::new_multisig` | A multisig config: its signers, how many must sign, and how many of the first must |
| `MultisigConfig::lock_script_args` | The 32-byte hash an address encodes |
| `MultisigConfig::lock_script` | The full lock script, on mainnet or testnet |
| `MultisigConfig::header_bytes` | The 4-byte header that starts every witness lock |
| `MultisigConfig::max_witness_lock_size` | The largest witness lock, for estimating fees |
| `MultisigConfig::can_submit` | Whether the collected signatures are enough |
| `MultisigConfig::assemble_multisig_witness` | The witness lock, from the collected signatures: a multisig's, or a single-sig account's from its one signature |
| `Signer`, `MsigSignature` | A multisig signer, and one signer's signature |
| `SingleSigConvention` | Which of the two single-sig address formats an account uses |
| `SphincsPlusAccount` | An account to store: its number, config, and lock args |
| `compute_signing_message` | The message to sign, from a transaction and the cells it spends |
| `get_ckb_tx_message_all` | The same, from a mock transaction in JSON |
| `constants` | Where the lock script is deployed on mainnet and testnet |

## Examples

### An account's address

```rust
use qp_keys::{
    derive_spx_keys, entropy_to_seed_phrase, get_random_bytes, seed_phrase_to_entropy, SpxVariant,
};
use qr_lock_kit::{MultisigConfig, SingleSigConvention};

let variant = SpxVariant::Sha2128F;

// A new wallet's seed, and the seed phrase the user writes down.
let seed = get_random_bytes(variant.required_entropy_size_total()).unwrap();
let seed_phrase = entropy_to_seed_phrase(variant, &seed).unwrap();
// Restoring from the seed phrase gives the same seed back.
let seed = seed_phrase_to_entropy(variant, &seed_phrase).unwrap();

// Account 0: its keys, and the lock the chain knows it by.
let (public_key, _private_key) = derive_spx_keys(variant, &seed, 0).unwrap();
let account = MultisigConfig::new_singlesig(
    variant,
    public_key.to_vec(),
    SingleSigConvention::Standard,
)
.unwrap();
let lock_args = account.lock_script_args(); // the 32 bytes an address encodes
let lock = account.lock_script(false); // `true` for mainnet
```

### Signing a transaction

```rust
use ckb_mock_tx_types::MockInput;
use ckb_types::core::TransactionView;
use qp_keys::{raw_sign, SpxVariant};
use qr_lock_kit::{compute_signing_message, MsigSignature, MultisigConfig};

/// The witness lock for `tx`, which spends cells of the single-sig `account`.
fn witness_lock(
    tx: &TransactionView,
    input_cells: &[MockInput], // the cells `tx` spends, one per input, in order
    account: &MultisigConfig,
    variant: SpxVariant,
    private_key: &[u8],
) -> Result<Vec<u8>, String> {
    // `0` is the position of an input locked by `account`; this example
    // assumes it's the first input.
    let message = compute_signing_message(tx, input_cells, 0)?;
    let (signature, _) = raw_sign(variant, private_key, message.as_bytes())?;
    account.assemble_multisig_witness(&[MsigSignature { signer_index: 0, signature }])
}
```

Before computing the message, the transaction needs:

- **The lock script's cell dep** (see `constants`). Nothing here checks for it,
  but the chain refuses the transaction without it, and adding it after
  signing makes the signature invalid.
- **A `WitnessArgs` at the account's first input**, or
  `compute_signing_message` fails. Its `lock` can be empty: the message doesn't
  cover it. Then put the result in that `lock` field.

### Multisig

```rust
use qp_keys::SpxVariant;
use qr_lock_kit::{MsigSignature, MultisigConfig, Signer};

// 2-of-3, where signer 0 must always sign. The keys are the signers'
// public keys (32 bytes for Sha2-128f).
let signers = vec![
    Signer::new(0, SpxVariant::Sha2128F, vec![1; 32]).unwrap(),
    Signer::new(1, SpxVariant::Sha2128F, vec![2; 32]).unwrap(),
    Signer::new(2, SpxVariant::Sha2128F, vec![3; 32]).unwrap(),
];
let multisig = MultisigConfig::new_multisig(1, 2, signers).unwrap();

// Each signer signs the message from `compute_signing_message` with
// `qp_keys::raw_sign`; collect each signature with the signer's
// place.
let collected: Vec<MsigSignature> = Vec::new();
if multisig.can_submit(&collected) {
    let witness_lock = multisig.assemble_multisig_witness(&collected).unwrap();
}
```

## Matching Quantum Purse

The same seed phrase gives the same accounts only with the same choices:

- **The parameter set** (`SpxVariant`). A seed phrase's length narrows it to
  four of the twelve sets but doesn't say which.
- **The address format** (`SingleSigConvention`): `Standard`, or `V1` for
  wallets imported from Quantum Purse v1.
- **The passphrase**, if the wallet has one, applied to the seed before
  deriving keys (`qp_keys::apply_passphrase`).
- **Account numbers**: account N uses key N, counting from 0.

## Changelog

What changed in each version, and how to upgrade: [CHANGELOG.md](https://github.com/quantumpurse/quantum-purse-v2/blob/main/crates/qr-lock-kit/CHANGELOG.md).

## License

MIT

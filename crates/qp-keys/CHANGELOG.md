# Changelog
All notable changes to `qp-keys` are listed here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-30

### Upgrading from 1.x
Keys and signatures don't change, only the calls:

| 1.x | 2.0 |
|---|---|
| `sign`, `verify` | `raw_sign`, `raw_verify` |
| `sign_message`, `verify_message` | The same, with a context as the last argument: `b"quantum-purse-v2/signed-message/v1"` for the signatures 1.x makes |
| `ckb_sign` | `raw_sign`, then `qr-lock-kit`'s `MultisigConfig::assemble_multisig_witness` |

### Changed
- `sign_message` and `verify_message` take the SPHINCS+ context, 1 to 255 bytes. An empty one is refused: transactions are signed with an empty context, so the signature could be used to spend the account's coins.
- `sign` and `verify` are renamed to `raw_sign` and `raw_verify`.

### Removed
- `ckb_sign`, deprecated since 1.1.0.
- `constants::SIGNED_MESSAGE_CONTEXT`: the caller now chooses the context.

## [1.1.0] - 2026-12-12

### Added
- `sign_message` and `verify_message`, for signatures over any message that can never authorise a transaction.

### Changed
- `entropy_to_seed_phrase` refuses entropy that isn't exactly the parameter set's size.
- The crate no longer logs; errors are only returned.

### Deprecated
- `ckb_sign`: sign with `sign`, then build the witness lock with `qr-lock-kit`.

## [1.0.1] - 2026-12-08

### Changed
- `fips205` is upgraded to 0.5.0.

## [1.0.0] - 2026-12-08

First release.

# Changelog
All notable changes to `qr-lock-kit` are listed here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.0] - 2026-12-31

### Changed
- `MultisigConfig::new_singlesig` returns a `Result` and refuses a public key of the wrong length, like `Signer::new`. It used to accept any key, and no signature could unlock an address built from a key of the wrong length.
- Reading a `MultisigConfig`, a `Signer` or an `MsigSignature` from JSON refuses a field the crate doesn't know. It used to read past it, so two programs could take one JSON differently, and writing it back dropped the field.

## [2.0.0] - 2026-12-30

### Changed
- The crate uses `qp-keys` 2, whose `SpxVariant` is part of this crate's API, so upgrade both together. Nothing else in the API changed; `qp-keys`' changelog lists its own changed calls.

## [1.0.1] - 2026-12-14

### Changed
- `ckb-hash` is used with its default features instead of `ckb-contract`.

## [1.0.0] - 2026-12-08

First release.

//! The lock script's own hashing and flag rules, copied from `lib.rs` of the
//! `ckb-fips205-utils` crate in the quantum-resistant-lock-script project
//! (<https://github.com/nervosnetwork/quantum-resistant-lock-script>). They must
//! stay byte for byte what the lock script computes on chain; the pinned
//! lock-args and signing-message tests catch any drift.

use ckb_hash::{Blake2b, Blake2bBuilder};
use qp_crypto::SpxVariant;
use std::io;

pub(crate) struct Hasher(Blake2b);

impl Hasher {
    pub(crate) fn hash(self) -> [u8; 32] {
        let mut result = [0u8; 32];
        self.0.finalize(&mut result);
        result
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub(crate) fn script_args_hasher() -> Self {
        Hasher(
            Blake2bBuilder::new(32)
                .personal(b"ckb-sphincs+-sct")
                .build(),
        )
    }

    pub(crate) fn message_hasher() -> Self {
        Hasher(
            Blake2bBuilder::new(32)
                .personal(b"ckb-sphincs+-msg")
                .build(),
        )
    }
}

impl io::Write for Hasher {
    fn write(&mut self, data: &[u8]) -> Result<usize, io::Error> {
        self.0.update(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<(), io::Error> {
        Ok(())
    }
}

/// The byte before each public key in a witness: the parameter set's number
/// shifted left, with the lowest bit set when a signature follows. Upstream
/// takes its own `ParamId`, which shares `SpxVariant`'s numbers.
pub(crate) fn construct_flag(variant: SpxVariant, has_signature: bool) -> u8 {
    let value: u8 = variant as u8;
    (value << 1) | if has_signature { 1 } else { 0 }
}

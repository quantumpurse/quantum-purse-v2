//! A transaction on its way to being fully signed: the signing request every
//! signer reads, plus the signatures collected so far. For a multisig it is
//! one file that travels between the signers. A single-sig account is a
//! 1-of-1: its transaction is signed the same way, but never leaves the
//! wallet as such a file, and one in a file is refused.
//!
//! It follows the pattern BIP 174 (PSBT) describes for Bitcoin. Every signer
//! signs the same message and no signature depends on another, so the
//! signatures can be gathered in any order, in either of two ways or any mix
//! of them:
//!
//! - in turn: each signer adds theirs to the file and passes it on;
//! - in parallel: each signer signs their own copy, and someone merges the
//!   copies.
//!
//! Whoever holds a copy with enough signatures finishes it into the
//! transaction to broadcast: the creator, the last signer, or anyone else.
//!
//! The file's unsigned half, the signing request, is in `request.rs`.

mod request;

pub use request::*;

use crate::types::{AuthKey, LocalSigner, MsigSignature};
use crate::KeyVault;
use ckb_types::{bytes::Bytes, core::TransactionView, packed::WitnessArgs, prelude::*};
use serde::{Deserialize, Serialize};

/// A transaction with the signatures collected so far, a multisig's or, as a
/// 1-of-1, a single-sig account's.
///
/// The fields are private, so every value comes from [`Self::new`] or from
/// its JSON, and every signature gets in through [`Self::add_signature`].
/// So each signature held has been checked against its signer's key and the
/// request's message, and there is at most one per signer.
///
/// Its JSON has two parts: `request`, the signing request, and
/// `signatures`, the list collected so far.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "ReprPartiallySignedTx", into = "ReprPartiallySignedTx")]
pub struct PartiallySignedTx {
    request: SigningRequest,
    signatures: Vec<MsigSignature>,
}

/// The JSON form of a [`PartiallySignedTx`]. Reading one goes through the
/// `TryFrom` below, which checks every signature it carries.
///
/// Reading refuses a field this wallet doesn't know, here and in the
/// wallet's own types below, so two wallets never read one file
/// differently. CKB's types in the file are read as CKB reads them (see
/// `ReprSigningRequest`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReprPartiallySignedTx {
    request: SigningRequest,
    signatures: Vec<MsigSignature>,
}

impl TryFrom<ReprPartiallySignedTx> for PartiallySignedTx {
    type Error = String;

    /// Refuses a file from a newer version, a file with a signature that
    /// doesn't check out, or one with two signatures from one signer, the
    /// same or different: nothing this wallet writes holds either.
    fn try_from(repr: ReprPartiallySignedTx) -> Result<Self, String> {
        // A newer wallet may have added something that matters. Reading the
        // file without it, then signing and writing it back, would pass the
        // file on with that part silently gone. The newest version this
        // wallet reads is the one it makes requests with.
        let version = repr.request.version();
        if version > REQUEST_VERSION {
            return Err(format!(
                "This file is version {}, newer than this wallet reads (up to version {}). \
                 Update the wallet to open it.",
                version, REQUEST_VERSION
            ));
        }
        let mut tx = PartiallySignedTx::new(repr.request);
        for signature in repr.signatures {
            let signer_index = signature.signer_index;
            if !tx.add_signature(signature)? {
                return Err(format!(
                    "The file lists two signatures from S{}.",
                    signer_index + 1
                ));
            }
        }
        Ok(tx)
    }
}

impl From<PartiallySignedTx> for ReprPartiallySignedTx {
    fn from(tx: PartiallySignedTx) -> Self {
        ReprPartiallySignedTx {
            request: tx.request,
            signatures: tx.signatures,
        }
    }
}

impl PartiallySignedTx {
    /// A transaction with no signatures yet, as its creator starts it.
    pub fn new(request: SigningRequest) -> Self {
        PartiallySignedTx {
            request,
            signatures: Vec::new(),
        }
    }

    /// The request: the transaction, the cells it spends, the message every
    /// signer signs, the multisig, and the summary of what it does.
    pub fn request(&self) -> &SigningRequest {
        &self.request
    }

    /// The signatures collected so far, in the order they arrived.
    pub fn signatures(&self) -> &[MsigSignature] {
        &self.signatures
    }

    /// Whether the signer at `signer_index` (S1 is 0) has signed.
    pub fn has_signed(&self, signer_index: usize) -> bool {
        self.signatures
            .iter()
            .any(|s| s.signer_index == signer_index)
    }

    /// Whether it has enough signatures to finish: every required signer,
    /// and M in all.
    pub fn is_complete(&self) -> bool {
        self.request.multisig_config().can_submit(&self.signatures)
    }

    /// Adds one signature, once it checks out against its signer's key and
    /// the request's message. `Ok(false)` when that signer has already
    /// signed: the signature already held is kept, and either would do.
    pub fn add_signature(&mut self, signature: MsigSignature) -> Result<bool, String> {
        // The signers are numbered S1 to SN with no gaps (`MultisigConfig`
        // refuses any other numbering), so an index is its signer's place.
        let signers = self.request.multisig_config().signers();
        let Some(signer) = signers.get(signature.signer_index) else {
            // The index comes from outside, so an absurd one can't overflow.
            return Err(format!(
                "The signature is from S{}, but this multisig has only {} signers.",
                signature.signer_index.saturating_add(1),
                signers.len()
            ));
        };
        if self.has_signed(signature.signer_index) {
            return Ok(false);
        }
        let label = signature.signer_index + 1;
        match KeyVault::raw_verify(
            signer.variant(),
            signer.pubkey(),
            self.request.signing_message().as_bytes(),
            &signature.signature,
        ) {
            Ok(true) => {}
            Ok(false) => return Err(format!("S{}'s signature doesn't match its key.", label)),
            Err(e) => {
                return Err(format!(
                    "S{}'s signature is invalid: {}.",
                    label,
                    e.trim_end_matches('.')
                ))
            }
        }
        self.signatures.push(signature);
        Ok(true)
    }

    /// Which of this wallet's keys should sign now: not signed yet, and the
    /// finished transaction will use their signature. `local_signers` is not
    /// trusted to hold only the multisig's signers: a key that isn't the
    /// signer at the place it claims is left out.
    fn keys_to_sign_with(&self, local_signers: Vec<LocalSigner>) -> Vec<LocalSigner> {
        let config = self.request.multisig_config();
        let required = usize::from(config.required_first_n());
        let others_held = self
            .signatures
            .iter()
            .filter(|s| s.signer_index >= required)
            .count();
        let mut others_wanted = usize::from(config.threshold())
            .saturating_sub(required)
            .saturating_sub(others_held);
        local_signers
            .into_iter()
            .filter(|key| {
                let index = usize::from(key.signer.index());
                config.signers().get(index) == Some(&key.signer)
            })
            .filter(|key| {
                let index = usize::from(key.signer.index());
                if self.has_signed(index) {
                    false
                } else if index < required {
                    true
                } else if others_wanted > 0 {
                    others_wanted -= 1;
                    true
                } else {
                    false
                }
            })
            .collect()
    }

    /// Whether the wallet `wallet_id` holds a key the transaction still
    /// needs, so `sign` would add a signature. For a screen to offer Sign
    /// only when it would do something, and for a transaction's creator,
    /// whose own keys may not be among those it needs.
    /// A wallet holding none of the multisig's keys can't sign: `Ok(false)`.
    /// Only a failure to read the wallet's accounts is an error.
    pub fn can_sign(&self, wallet_id: u32) -> Result<bool, String> {
        let local_signers = KeyVault::local_signers(wallet_id, self.request.multisig_config())?;
        Ok(!self.keys_to_sign_with(local_signers).is_empty())
    }

    /// Whether `sign` with the wallet `wallet_id` would leave the transaction
    /// complete, so it can be sent without waiting for another signer. For a
    /// screen to offer sending right after signing only when that would work.
    /// Only a failure to read the wallet's accounts is an error.
    pub fn can_complete(&self, wallet_id: u32) -> Result<bool, String> {
        let local_signers = KeyVault::local_signers(wallet_id, self.request.multisig_config())?;
        Ok(self.can_complete_with(local_signers))
    }

    /// given a set of signer, check if they can complete.
    fn can_complete_with(&self, local_signers: Vec<LocalSigner>) -> bool {
        // Mock the signatures and call can_submit.
        let mut signatures = self.signatures.clone();
        signatures.extend(
            self.keys_to_sign_with(local_signers)
                .into_iter()
                .map(|key| MsigSignature {
                    signer_index: usize::from(key.signer.index()),
                    signature: Vec::new(),
                }),
        );
        self.request.multisig_config().can_submit(&signatures)
    }

    /// Sign: signs with the keys of `vault`'s wallet that the transaction
    /// still needs (see `keys_to_sign_with`), unlocking the wallet with
    /// `unlock` once per key. All or nothing: if any unlock or signature
    /// fails, none of this call's signatures are added. Returns how many it
    /// added. Refuses when the transaction is complete already, or when the
    /// wallet holds none of the keys still needed.
    pub fn sign(
        &mut self,
        vault: &KeyVault,
        passphrase: Option<&str>,
        mut unlock: impl FnMut(&str) -> Result<AuthKey, String>,
    ) -> Result<usize, String> {
        if self.is_complete() {
            return Err("The transaction already has enough signatures to finish.".to_string());
        }
        let local_signers =
            KeyVault::find_local_signers(vault.wallet_id, self.request.multisig_config())?;
        // Told apart from keys that aren't needed, so a signer who runs this
        // twice isn't left thinking they have the wrong wallet or file.
        let already_signed: Vec<String> = local_signers
            .iter()
            .map(|key| usize::from(key.signer.index()))
            .filter(|&index| self.has_signed(index))
            .map(|index| format!("S{}", index + 1))
            .collect();
        let all_signed = !local_signers.is_empty() && already_signed.len() == local_signers.len();
        let keys_to_sign_with = self.keys_to_sign_with(local_signers);
        if keys_to_sign_with.is_empty() {
            if all_signed {
                return Err(format!(
                    "This wallet has already signed as {}.",
                    already_signed.join(", ")
                ));
            }
            return Err(
                "This wallet holds none of the keys needed to complete the transaction."
                    .to_string(),
            );
        }

        // Signed on a copy, which replaces this one only once every key has
        // signed. A cancelled unlock or failed signature then leaves this one as
        // it was, so an error never comes with a changed file.
        let mut signed = self.clone();
        let message = self.request.signing_message().as_bytes().to_vec();
        let total = keys_to_sign_with.len();
        for (i, key) in keys_to_sign_with.into_iter().enumerate() {
            // The unlock dialog names the key, so a second one isn't a
            // surprise.
            let purpose = if self.request.multisig_config().is_single_sig() {
                "sign the TX".to_string()
            } else if total == 1 {
                "sign a multisig transaction".to_string()
            } else {
                format!("sign a multisig transaction (key {} of {})", i + 1, total)
            };
            let auth = unlock(&purpose)?;
            let (signature, _public_key) = vault
                .raw_sign(auth, passphrase, key.lock_args, message.clone())
                .map_err(|e| format!("Signing failed: {}.", e.trim_end_matches('.')))?;
            signed.add_signature(MsigSignature {
                signer_index: usize::from(key.signer.index()),
                signature,
            })?;
        }
        let added = signed.signatures.len() - self.signatures.len();
        *self = signed;
        Ok(added)
    }

    /// Adds the signature inside a finished witness lock, which is what a
    /// Trezor gives back for its single-sig account. The signature is checked
    /// like any other, and the lock must be exactly the one this account's
    /// config makes from it, so nothing the device got wrong is sent.
    pub fn add_signature_from_witness_lock(&mut self, witness_lock: &[u8]) -> Result<(), String> {
        let config = self.request.multisig_config();
        if !config.is_single_sig() {
            return Err("A finished witness lock is only for a single-sig account.".to_string());
        }
        // A single-sig account's lock always has this exact length.
        let expected_len = config.max_witness_lock_size();
        if witness_lock.len() != expected_len {
            return Err(format!(
                "The witness lock has {} bytes, but this account's has {}.",
                witness_lock.len(),
                expected_len
            ));
        }
        // The signature is the last part of the lock.
        let signature_start = expected_len - config.signers()[0].variant().signature_len();
        let signature = MsigSignature {
            signer_index: 0,
            signature: witness_lock[signature_start..].to_vec(),
        };
        if config.assemble_multisig_witness(std::slice::from_ref(&signature))? != witness_lock {
            return Err("The witness lock isn't this account's.".to_string());
        }
        self.add_signature(signature)?;
        Ok(())
    }

    /// Merge: takes the signatures of `other`, another copy of the same
    /// transaction, that this copy lacks. Returns how many it added. For a
    /// signer both copies hold, the signature already here is kept. Refuses
    /// a copy for another network or of a different transaction, adding
    /// nothing.
    pub fn merge(&mut self, other: &PartiallySignedTx) -> Result<usize, String> {
        // Checked on its own: the message tells the networks apart only while
        // their locks differ, and a lock deployed the same way on both would
        // not.
        if other.request.is_mainnet() != self.request.is_mainnet() {
            return Err("The other copy is for a different network.".to_string());
        }
        // The message hashes the transaction and every cell it spends, and
        // the cells carry the multisig's lock; each copy was checked against
        // its message when it was made. The transaction's own hash is
        // compared as well, as a plain second check.
        if other.request.signing_message() != self.request.signing_message()
            || other.request.unsigned_tx().hash() != self.request.unsigned_tx().hash()
        {
            return Err("The other copy is of a different transaction.".to_string());
        }
        let mut added = 0;
        for signature in &other.signatures {
            if self.add_signature(signature.clone())? {
                added += 1;
            }
        }
        Ok(added)
    }

    /// Finish: the transaction to broadcast, with the multisig's signatures
    /// in its witness. Refuses until the transaction is complete.
    ///
    /// Fills the witness as `ckb-node`'s `fill_witness` does; this crate
    /// sits below `ckb-node`, so it can't call it.
    pub fn finish(&self) -> Result<TransactionView, String> {
        let lock = self
            .request
            .multisig_config()
            .assemble_multisig_witness(&self.signatures)?;

        let tx = self.request.unsigned_tx();
        let index = self.request.script_group_index();
        let mut witnesses: Vec<ckb_types::packed::Bytes> = tx.witnesses().into_iter().collect();
        let placeholder = witnesses
            .get(index)
            .ok_or_else(|| format!("The transaction has no witness {} to sign in.", index))?;
        let args = if placeholder.raw_data().is_empty() {
            WitnessArgs::default()
        } else {
            WitnessArgs::from_slice(placeholder.raw_data().as_ref())
                .map_err(|e| format!("Witness {} is not a WitnessArgs: {}.", index, e))?
        };
        witnesses[index] = args
            .as_builder()
            .lock(Some(Bytes::from(lock)).pack())
            .build()
            .as_bytes()
            .pack();
        Ok(tx.as_advanced_builder().set_witnesses(witnesses).build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{MultisigConfig, Signer, SigningMetadata, SingleSigConvention, SpxVariant};
    use ckb_mock_tx_types::MockInput;
    use ckb_types::{
        core::TransactionBuilder,
        packed::{CellInput, CellOutput, OutPoint},
    };
    use fips205::slh_dsa_sha2_128f;
    use fips205::traits::{KeyGen, SerDes, Signer as _};

    const CKB: u64 = 100_000_000;

    /// Three signers, S1 to S3, each with a real key.
    fn signers() -> Vec<(Signer, slh_dsa_sha2_128f::PrivateKey)> {
        (0u8..3)
            .map(|i| {
                let (public_key, private_key) = slh_dsa_sha2_128f::KG::keygen_from_seed(
                    &[i + 1; 16],
                    &[i + 11; 16],
                    &[i + 21; 16],
                );
                let signer =
                    Signer::new(i, SpxVariant::Sha2128F, public_key.into_bytes().to_vec()).unwrap();
                (signer, private_key)
            })
            .collect()
    }

    /// A multisig of the three signers, where the first `required` must
    /// always sign and `threshold` must sign in all.
    fn multisig(
        signers: &[(Signer, slh_dsa_sha2_128f::PrivateKey)],
        required: u8,
        threshold: u8,
    ) -> MultisigConfig {
        let keys = signers.iter().map(|(signer, _)| signer.clone()).collect();
        MultisigConfig::new_multisig(required, threshold, keys).unwrap()
    }

    /// A testnet request to send `send_ckb` out of a 200 CKB cell the
    /// multisig holds.
    fn send_request(config: &MultisigConfig, send_ckb: u64) -> SigningRequest {
        send_request_on(config, send_ckb, false)
    }

    /// The same request, on mainnet or testnet.
    fn send_request_on(config: &MultisigConfig, send_ckb: u64, is_mainnet: bool) -> SigningRequest {
        let spent = CellOutput::new_builder()
            .capacity(200 * CKB)
            .lock(config.lock_script(is_mainnet))
            .build();
        let sent = CellOutput::new_builder().capacity(send_ckb * CKB).build();
        let placeholder = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; 16])).pack())
            .build();
        let tx = TransactionBuilder::default()
            .input(CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0))
            .output(sent)
            .output_data(Bytes::new().pack())
            .witness(placeholder.as_bytes().pack())
            .build();
        let input_cells = vec![MockInput {
            input: tx.inputs().get(0).unwrap(),
            output: spent,
            data: Bytes::new(),
            header: None,
        }];
        let metadata = SigningMetadata {
            from_address: String::new(),
            to_address: None,
            amount_ckb: None,
            tx_type: "Transfer".to_string(),
        };
        SigningRequest::new(&tx, &input_cells, config, 0, is_mainnet, metadata, &[]).unwrap()
    }

    /// The signature of the signer at `index` on the request's message.
    fn sign_as(
        request: &SigningRequest,
        signers: &[(Signer, slh_dsa_sha2_128f::PrivateKey)],
        index: usize,
    ) -> MsigSignature {
        let signature = signers[index]
            .1
            .try_sign(request.signing_message().as_bytes(), &[], true)
            .unwrap()
            .to_vec();
        MsigSignature {
            signer_index: index,
            signature,
        }
    }

    /// The file as the next signer receives it: written out and read back.
    fn pass_on(tx: &PartiallySignedTx) -> PartiallySignedTx {
        serde_json::from_str(&serde_json::to_string(tx).unwrap()).unwrap()
    }

    /// Signed in turn, signed as copies in parallel and merged, or a mix of
    /// the two, the same signatures finish into the same transaction.
    #[test]
    fn signing_in_turn_in_parallel_or_mixed_finishes_the_same() {
        let signers = signers();
        let config = multisig(&signers, 0, 3);
        let request = send_request(&config, 100);
        let signatures: Vec<MsigSignature> =
            (0..3).map(|i| sign_as(&request, &signers, i)).collect();

        // In turn: each signer adds theirs and passes the file on.
        let mut in_turn = PartiallySignedTx::new(request.clone());
        for signature in &signatures {
            in_turn = pass_on(&in_turn);
            assert!(!in_turn.is_complete());
            assert!(in_turn.add_signature(signature.clone()).unwrap());
        }

        // In parallel: each signer signs a copy, and one merges the others.
        let copies: Vec<PartiallySignedTx> = signatures
            .iter()
            .map(|signature| {
                let mut copy = PartiallySignedTx::new(request.clone());
                copy.add_signature(signature.clone()).unwrap();
                pass_on(&copy)
            })
            .collect();
        let mut parallel = copies[2].clone();
        assert_eq!(parallel.merge(&copies[0]).unwrap(), 1);
        assert_eq!(parallel.merge(&copies[1]).unwrap(), 1);

        // Mixed: S1 and S2 sign in turn, then S3 signs a copy of that,
        // which merges back into the other copy.
        let mut mixed = PartiallySignedTx::new(request.clone());
        mixed.add_signature(signatures[0].clone()).unwrap();
        mixed = pass_on(&mixed);
        mixed.add_signature(signatures[1].clone()).unwrap();
        let mut copy = pass_on(&mixed);
        copy.add_signature(signatures[2].clone()).unwrap();
        assert_eq!(mixed.merge(&copy).unwrap(), 1);

        let finished = in_turn.finish().unwrap();
        assert!(in_turn.is_complete() && parallel.is_complete() && mixed.is_complete());
        assert_ne!(
            finished.witnesses().as_slice(),
            request.unsigned_tx().witnesses().as_slice()
        );
        assert_eq!(
            parallel.finish().unwrap().data().as_slice(),
            finished.data().as_slice()
        );
        assert_eq!(
            mixed.finish().unwrap().data().as_slice(),
            finished.data().as_slice()
        );
    }

    /// A wallet signs only with the keys the transaction still needs: every
    /// required signer's it holds, and only as many others as M lacks.
    #[test]
    fn a_wallet_signs_only_with_the_keys_still_needed() {
        let signers = signers();
        // 2-of-3, and S1 must always sign.
        let config = multisig(&signers, 1, 2);
        let request = send_request(&config, 100);
        let held = |indices: &[usize]| -> Vec<LocalSigner> {
            indices
                .iter()
                .map(|&i| LocalSigner {
                    signer: signers[i].0.clone(),
                    lock_args: format!("account-{}", i),
                })
                .collect()
        };
        let indices =
            |keys: Vec<LocalSigner>| -> Vec<u8> { keys.iter().map(|k| k.signer.index()).collect() };

        let mut tx = PartiallySignedTx::new(request.clone());
        // Holding every key: S1, plus one other for M.
        assert_eq!(indices(tx.keys_to_sign_with(held(&[0, 1, 2]))), [0, 1]);
        // S1 is someone else's: one other is still all M needs.
        assert_eq!(indices(tx.keys_to_sign_with(held(&[1, 2]))), [1]);

        // With S2 in, nothing but S1 is needed.
        tx.add_signature(sign_as(&request, &signers, 1)).unwrap();
        assert_eq!(indices(tx.keys_to_sign_with(held(&[0, 2]))), [0]);
        assert!(tx.keys_to_sign_with(held(&[2])).is_empty());
    }

    /// A wallet is told its keys complete a transaction exactly when signing
    /// with them does: every required signer is in, and M in all.
    #[test]
    fn a_wallets_keys_complete_a_transaction_exactly_when_signing_with_them_does() {
        let signers = signers();
        // 2-of-3, and S1 must always sign.
        let config = multisig(&signers, 1, 2);
        let request = send_request(&config, 100);
        let held = |indices: &[usize]| -> Vec<LocalSigner> {
            indices
                .iter()
                .map(|&i| LocalSigner {
                    signer: signers[i].0.clone(),
                    lock_args: format!("account-{}", i),
                })
                .collect()
        };
        // The transaction after a wallet holding `keys` has signed it.
        let signed_by = |tx: &PartiallySignedTx, keys: &[usize]| -> PartiallySignedTx {
            let mut signed = tx.clone();
            for key in tx.keys_to_sign_with(held(keys)) {
                let index = usize::from(key.signer.index());
                signed
                    .add_signature(sign_as(&request, &signers, index))
                    .unwrap();
            }
            signed
        };

        let mut tx = PartiallySignedTx::new(request.clone());
        // S1 and one other are enough; S1 alone lacks one; two others lack S1.
        for (keys, completes) in [(&[0, 1][..], true), (&[0][..], false), (&[1, 2][..], false)] {
            assert_eq!(tx.can_complete_with(held(keys)), completes, "{keys:?}");
            assert_eq!(signed_by(&tx, keys).is_complete(), completes, "{keys:?}");
        }

        // With S2 in, S1 alone is enough, and S3 still isn't.
        tx.add_signature(sign_as(&request, &signers, 1)).unwrap();
        for (keys, completes) in [(&[0][..], true), (&[2][..], false)] {
            assert_eq!(tx.can_complete_with(held(keys)), completes, "{keys:?}");
            assert_eq!(signed_by(&tx, keys).is_complete(), completes, "{keys:?}");
        }
    }

    /// A key that isn't one of the multisig's signers is never signed with,
    /// and never counts towards completing the transaction, whatever signer's
    /// place it claims.
    #[test]
    fn key_that_is_not_one_of_the_multisigs_signers_is_never_signed_with() {
        let signers = signers();
        // 2-of-3, nobody required, nobody signed yet.
        let config = multisig(&signers, 0, 2);
        let tx = PartiallySignedTx::new(send_request(&config, 100));
        let own = || LocalSigner {
            signer: signers[0].0.clone(),
            lock_args: "own".to_string(),
        };
        // Another key, claiming S2's place.
        let (public_key, _) =
            slh_dsa_sha2_128f::KG::keygen_from_seed(&[9; 16], &[19; 16], &[29; 16]);
        let outsider = || LocalSigner {
            signer: Signer::new(
                1,
                SpxVariant::Sha2128F,
                public_key.clone().into_bytes().to_vec(),
            )
            .unwrap(),
            lock_args: "outsider".to_string(),
        };

        let keys = tx.keys_to_sign_with(vec![own(), outsider()]);

        let accounts: Vec<&str> = keys.iter().map(|k| k.lock_args.as_str()).collect();
        assert_eq!(accounts, ["own"]);
        assert!(!tx.can_complete_with(vec![own(), outsider()]));
    }

    /// A single-sig account of the signer at `index`.
    fn single_sig(
        signers: &[(Signer, slh_dsa_sha2_128f::PrivateKey)],
        index: usize,
        convention: SingleSigConvention,
    ) -> MultisigConfig {
        let signer = &signers[index].0;
        MultisigConfig::new_singlesig(signer.variant(), signer.pubkey().to_vec(), convention)
            .unwrap()
    }

    /// A single-sig transaction goes the same way as a multisig's: its one
    /// key is asked for, and its one signature completes it. Both kinds of
    /// single-sig address, since only one of them lists its key as required.
    #[test]
    fn single_sig_transaction_is_complete_with_its_one_signature() {
        let signers = signers();
        for convention in [SingleSigConvention::Standard, SingleSigConvention::V1] {
            let config = single_sig(&signers, 0, convention);
            let request = send_request(&config, 100);
            let own = || {
                vec![LocalSigner {
                    signer: config.signers()[0].clone(),
                    lock_args: "own".to_string(),
                }]
            };
            let mut tx = PartiallySignedTx::new(request.clone());
            assert_eq!(tx.keys_to_sign_with(own()).len(), 1, "{convention}");
            assert!(!tx.is_complete(), "{convention}");

            tx.add_signature(sign_as(&request, &signers, 0)).unwrap();

            assert!(tx.keys_to_sign_with(own()).is_empty(), "{convention}");
            assert!(tx.is_complete(), "{convention}");
            assert!(tx.finish().is_ok(), "{convention}");
        }
    }

    /// The finished lock a Trezor gives back completes its account's
    /// transaction; another account's lock, a lock for another transaction,
    /// one with the wrong header and one of the wrong length are all refused,
    /// and add nothing.
    #[test]
    fn witness_lock_from_a_device_is_taken_only_if_it_is_the_accounts_own() {
        let signers = signers();
        let config = single_sig(&signers, 0, SingleSigConvention::Standard);
        let request = send_request(&config, 100);
        let lock = |config: &MultisigConfig, request: &SigningRequest, index: usize| {
            let signature = MsigSignature {
                signer_index: 0,
                ..sign_as(request, &signers, index)
            };
            config.assemble_multisig_witness(&[signature]).unwrap()
        };
        let good = lock(&config, &request, 0);

        let other_account = single_sig(&signers, 1, SingleSigConvention::Standard);
        let mut wrong_header = good.clone();
        wrong_header[1] = 0;
        let refused = [
            ("another account's", lock(&other_account, &request, 1)),
            (
                "another transaction's",
                lock(&config, &send_request(&config, 99), 0),
            ),
            ("wrong header", wrong_header),
            ("cut short", good[..good.len() - 1].to_vec()),
            ("one byte too long", [&good[..], &[0]].concat()),
            ("empty", Vec::new()),
        ];
        for (what, bad) in refused {
            let mut tx = PartiallySignedTx::new(request.clone());
            assert!(tx.add_signature_from_witness_lock(&bad).is_err(), "{what}");
            assert!(tx.signatures().is_empty(), "{what}");
        }

        let mut tx = PartiallySignedTx::new(request.clone());
        tx.add_signature_from_witness_lock(&good).unwrap();
        assert!(tx.is_complete());
    }

    /// A transaction can't finish until every required signer has signed,
    /// however many others have.
    #[test]
    fn finishing_waits_for_every_required_signer() {
        let signers = signers();
        let config = multisig(&signers, 1, 2);
        let request = send_request(&config, 100);
        let mut tx = PartiallySignedTx::new(request.clone());
        tx.add_signature(sign_as(&request, &signers, 1)).unwrap();
        tx.add_signature(sign_as(&request, &signers, 2)).unwrap();

        assert!(!tx.is_complete());
        let err = tx.finish().unwrap_err();
        assert!(err.contains("S1 is required"), "{err}");

        tx.add_signature(sign_as(&request, &signers, 0)).unwrap();
        assert!(tx.is_complete());
        assert!(tx.finish().is_ok());
    }

    /// A signature gets in only if it's its signer's own, on this
    /// transaction's message; a refused one adds nothing.
    #[test]
    fn only_a_signers_own_signature_gets_in() {
        let signers = signers();
        let config = multisig(&signers, 0, 2);
        let request = send_request(&config, 100);
        let mut tx = PartiallySignedTx::new(request.clone());

        // S1's signature labelled as S2's.
        let mut misnamed = sign_as(&request, &signers, 0);
        misnamed.signer_index = 1;
        let err = tx.add_signature(misnamed).unwrap_err();
        assert!(
            err.contains("S2's signature doesn't match its key"),
            "{err}"
        );

        // S1's signature on another transaction's message.
        let other = send_request(&config, 90);
        let err = tx.add_signature(sign_as(&other, &signers, 0)).unwrap_err();
        assert!(
            err.contains("S1's signature doesn't match its key"),
            "{err}"
        );

        let mut out_of_range = sign_as(&request, &signers, 0);
        out_of_range.signer_index = 3;
        let err = tx.add_signature(out_of_range).unwrap_err();
        assert!(
            err.contains("is from S4, but this multisig has only 3 signers"),
            "{err}"
        );

        assert!(tx.signatures().is_empty());
    }

    /// A file is read only if every signature it carries checks out, with no
    /// signer listed twice.
    #[test]
    fn file_is_read_only_if_its_signatures_check_out() {
        let signers = signers();
        let config = multisig(&signers, 0, 2);
        let request = send_request(&config, 100);
        let mut tx = PartiallySignedTx::new(request.clone());
        tx.add_signature(sign_as(&request, &signers, 0)).unwrap();
        let json = serde_json::to_value(&tx).unwrap();

        let read = |json: serde_json::Value| {
            serde_json::from_value::<PartiallySignedTx>(json).map_err(|e| e.to_string())
        };
        let read_back = read(json.clone()).unwrap();
        assert_eq!(read_back.signatures().len(), 1);
        assert_eq!(
            read_back.signatures()[0].signature,
            tx.signatures()[0].signature
        );

        let mut forged = json.clone();
        let hex = forged["signatures"][0]["signature"].as_str().unwrap();
        let flipped = if hex.starts_with('0') { "1" } else { "0" };
        forged["signatures"][0]["signature"] = format!("{}{}", flipped, &hex[1..]).into();
        let err = read(forged).unwrap_err();
        assert!(
            err.contains("S1's signature doesn't match its key"),
            "{err}"
        );

        let mut twice = json;
        let entry = twice["signatures"][0].clone();
        twice["signatures"].as_array_mut().unwrap().push(entry);
        let err = read(twice).unwrap_err();
        assert!(err.contains("lists two signatures from S1"), "{err}");
    }

    /// Merging keeps one signature per signer: a signer both copies hold
    /// keeps the one already there.
    #[test]
    fn merging_keeps_one_signature_per_signer() {
        let signers = signers();
        let config = multisig(&signers, 0, 3);
        let request = send_request(&config, 100);

        // S1 signed both copies, each time afresh.
        let mut ours = PartiallySignedTx::new(request.clone());
        ours.add_signature(sign_as(&request, &signers, 0)).unwrap();
        let mut theirs = PartiallySignedTx::new(request.clone());
        theirs
            .add_signature(sign_as(&request, &signers, 0))
            .unwrap();
        theirs
            .add_signature(sign_as(&request, &signers, 1))
            .unwrap();
        let s1_ours = ours.signatures()[0].signature.clone();

        assert_eq!(ours.merge(&theirs).unwrap(), 1);
        assert_eq!(ours.signatures().len(), 2);
        assert!(ours.has_signed(0) && ours.has_signed(1) && !ours.has_signed(2));
        assert_eq!(ours.signatures()[0].signature, s1_ours);
    }

    /// A copy of a different transaction is refused, and adds nothing.
    #[test]
    fn merging_a_copy_of_another_transaction_is_refused() {
        let signers = signers();
        let config = multisig(&signers, 0, 2);
        let ours = send_request(&config, 100);
        let other = send_request(&config, 90);

        let mut tx = PartiallySignedTx::new(ours);
        let mut copy = PartiallySignedTx::new(other.clone());
        copy.add_signature(sign_as(&other, &signers, 0)).unwrap();

        let err = tx.merge(&copy).unwrap_err();
        assert!(err.contains("different transaction"), "{err}");
        assert!(tx.signatures().is_empty());
    }

    /// A copy for the other network is refused as such, and adds nothing,
    /// whether or not the two networks' locks differ.
    #[test]
    fn merging_a_copy_for_another_network_is_refused() {
        let signers = signers();
        let config = multisig(&signers, 0, 2);
        let testnet = send_request_on(&config, 100, false);
        let mainnet = send_request_on(&config, 100, true);

        let mut tx = PartiallySignedTx::new(testnet);
        let mut copy = PartiallySignedTx::new(mainnet.clone());
        copy.add_signature(sign_as(&mainnet, &signers, 0)).unwrap();

        let err = tx.merge(&copy).unwrap_err();
        assert!(err.contains("different network"), "{err}");
        assert!(tx.signatures().is_empty());
    }

    /// A file from a newer wallet version should be refused, not read with
    /// its new parts dropped.
    ///
    /// A newer wallet may add something to the file that matters, and a
    /// wallet that read it without that part, signed, and wrote it back would
    /// pass on a file with the part silently gone. Refusing tells the signer
    /// to update instead. Here a signed file is marked one version newer.
    #[test]
    fn file_from_a_newer_version_is_refused() {
        let signers = signers();
        let config = multisig(&signers, 0, 2);
        let request = send_request(&config, 100);
        let mut tx = PartiallySignedTx::new(request.clone());
        tx.add_signature(sign_as(&request, &signers, 0)).unwrap();
        let mut json = serde_json::to_value(&tx).unwrap();
        let newer = json["request"]["version"].as_u64().unwrap() + 1;
        json["request"]["version"] = newer.into();

        let err = serde_json::from_value::<PartiallySignedTx>(json)
            .unwrap_err()
            .to_string();

        assert!(err.contains(&format!("version {}", newer)), "{err}");
        assert!(err.contains("newer"), "{err}");
    }
}

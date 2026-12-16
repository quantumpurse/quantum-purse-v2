//! Lock proofs: how a site learns that this wallet controls an address,
//! without a transaction on chain.
//!
//! A lock proof is a transaction that can never be sent. Its one input
//! names a cell that cannot exist, and its one output holds a short message
//! saying which site asks, for which of its accounts, and for which lock.
//! The wallet signs it like any transaction, and the site runs the lock's
//! own code on it. The format is ckb-ward's (LusoCryptoLabs/ckb-ward,
//! docs/SPEC.md sections 3 and 4), and ckb-ward reads it here.
//!
//! This is the only kind of transaction a paired web page may have signed,
//! so [`LockProof::new`] is what stands between a page and the wallet's
//! funds: it accepts a transaction only when its input, its output and the
//! output's data are what the format dictates. The cell deps, header deps
//! and `since` stay the page's choice; with an input that cannot exist,
//! none of them makes the transaction sendable.

use ckb_mock_tx_types::MockInput;
use ckb_types::{
    core::TransactionView,
    packed::{CellDep, Script, WitnessArgs},
    prelude::*,
    H256,
};
pub use ckb_ward::MessageFields as ProofMessage;

use crate::utilities::compute_signing_message;

/// A transaction read as a lock proof for one lock.
#[derive(Debug, Clone)]
pub struct LockProof {
    tx: TransactionView,
    lock: Script,
    message: ProofMessage,
}

impl LockProof {
    /// Reads `tx` as a proof for `lock`. Gives nothing unless `tx` is
    /// exactly the proof transaction for that lock and the message in its
    /// output, and the message itself names that lock.
    pub fn new(tx: &TransactionView, lock: &Script) -> Option<Self> {
        let message = ckb_ward::read_proof(&tx.data(), lock)?;
        // The witnesses are the wallet's to write, whatever the page sent.
        // One witness with nothing in it yet: the lock's message covers
        // the witness's other fields, so it must exist before signing, and
        // `signed` then puts the signature in it.
        let unsigned = WitnessArgs::default().as_bytes().pack();
        Some(Self {
            tx: tx
                .as_advanced_builder()
                .set_witnesses(vec![unsigned])
                .build(),
            lock: lock.clone(),
            message,
        })
    }

    pub fn message(&self) -> &ProofMessage {
        &self.message
    }

    pub fn tx(&self) -> &TransactionView {
        &self.tx
    }

    /// Whether the message's "Chain" line names the network given.
    pub fn is_on(&self, is_mainnet: bool) -> bool {
        let genesis = if is_mainnet {
            ckb_ward::MAINNET_GENESIS
        } else {
            ckb_ward::TESTNET_GENESIS
        };
        self.message.chain == genesis
    }

    /// The proof with the lock's code cell among its cell deps, which
    /// whoever checks the proof needs to run the lock. The format leaves
    /// the cell deps to the wallet, and they are part of what is signed.
    pub fn with_lock_code(mut self, code_cell: CellDep) -> Self {
        let listed = self.tx.cell_deps().into_iter().any(|dep| dep == code_cell);
        if !listed {
            self.tx = self.tx.as_advanced_builder().cell_dep(code_cell).build();
        }
        self
    }

    /// The 32-byte message the account's key signs.
    pub fn signing_message(&self) -> Result<H256, String> {
        let input = self
            .tx
            .inputs()
            .get(0)
            .ok_or("A lock proof has one input.")?;
        // The lock signs over the cells a transaction spends. This one's
        // cell exists nowhere, so the format says what it counts as.
        let (output, data) = ckb_ward::proof_input(&self.lock);
        let spent = MockInput {
            input,
            output,
            data,
            header: None,
        };
        compute_signing_message(&self.tx, &[spent], 0)
    }

    /// The signed proof. `witness_lock` is what `KeyVault::ckb_sign` gives
    /// for [`Self::signing_message`].
    pub fn signed(&self, witness_lock: Vec<u8>) -> TransactionView {
        let witness = WitnessArgs::new_builder()
            .lock(Some(ckb_types::bytes::Bytes::from(witness_lock)).pack())
            .build();
        self.tx
            .as_advanced_builder()
            .set_witnesses(vec![witness.as_bytes().pack()])
            .build()
    }
}

#[cfg(test)]
mod tests {
    use ckb_types::packed;
    use qp_keys::SpxVariant;

    use super::*;

    /// A proof the real lock accepted on testnet, from ckb-ward's test
    /// vectors: one SLH-DSA-SHA2-128s key, made for the vector.
    struct Vector {
        lock: Script,
        tx: TransactionView,
    }

    fn vector(json: &str) -> Vector {
        let json: serde_json::Value = serde_json::from_str(json).unwrap();
        let lock: ckb_jsonrpc_types::Script = serde_json::from_value(json["lock"].clone()).unwrap();
        let tx: ckb_jsonrpc_types::Transaction =
            serde_json::from_value(json["tx"].clone()).unwrap();
        Vector {
            lock: lock.into(),
            tx: packed::Transaction::from(tx).into_view(),
        }
    }

    fn form_1() -> Vector {
        vector(include_str!("lock_proof_vectors/form1.json"))
    }

    fn form_2() -> Vector {
        vector(include_str!("lock_proof_vectors/form2.json"))
    }

    /// The public key and signature in a single-sig witness lock:
    /// 4 bytes of header, 1 of flags, then the two.
    fn key_and_signature(tx: &TransactionView) -> (Vec<u8>, Vec<u8>) {
        let witness = WitnessArgs::from_slice(&tx.witnesses().get(0).unwrap().raw_data()).unwrap();
        let lock = witness.lock().to_opt().unwrap().raw_data();
        let key_len = SpxVariant::Sha2128S.public_key_len();
        (lock[5..5 + key_len].to_vec(), lock[5 + key_len..].to_vec())
    }

    #[test]
    fn a_proof_in_either_form_is_read_with_its_message() {
        for vector in [form_1(), form_2()] {
            let proof = LockProof::new(&vector.tx, &vector.lock).unwrap();

            assert_eq!(proof.message().domain, "dao.example");
            assert_eq!(proof.message().account, "user-pq");
            assert_eq!(proof.message().nonce, "n-pq");
            assert!(proof.is_on(false), "the vectors are testnet's");
            assert!(!proof.is_on(true));
        }
    }

    /// The real lock accepted the vector's signature, so the message it
    /// checked is the one that signature verifies against. If ours is that
    /// message, a proof this wallet signs is accepted too.
    #[test]
    fn the_message_signed_is_the_one_the_lock_checks() {
        for vector in [form_1(), form_2()] {
            let (public_key, signature) = key_and_signature(&vector.tx);
            // As a page sends it: nothing signed yet, so no witness.
            let unsigned = vector
                .tx
                .as_advanced_builder()
                .set_witnesses(Vec::new())
                .build();
            let proof = LockProof::new(&unsigned, &vector.lock).unwrap();

            let message = proof.signing_message().unwrap();

            let accepted = qp_keys::verify(
                SpxVariant::Sha2128S,
                &public_key,
                message.as_bytes(),
                &signature,
            )
            .unwrap();
            assert!(accepted);
        }
    }

    #[test]
    fn the_lock_code_cell_is_listed_once() {
        let vector = form_1();
        let code_cell = vector.tx.cell_deps().get(0).unwrap();
        let bare = vector
            .tx
            .as_advanced_builder()
            .set_cell_deps(Vec::new())
            .build();
        let proof = LockProof::new(&bare, &vector.lock).unwrap();

        let once = proof.with_lock_code(code_cell.clone());
        let twice = once.clone().with_lock_code(code_cell);

        assert_eq!(once.tx().hash(), vector.tx.hash());
        assert_eq!(twice.tx().hash(), vector.tx.hash());
    }

    #[test]
    fn the_signature_goes_in_the_first_witness_as_the_lock_reads_it() {
        let vector = form_1();
        let proof = LockProof::new(&vector.tx, &vector.lock).unwrap();
        let witness_lock = vec![1u8, 2, 3];

        let signed = proof.signed(witness_lock.clone());

        assert_eq!(signed.witnesses().len(), 1);
        let witness =
            WitnessArgs::from_slice(&signed.witnesses().get(0).unwrap().raw_data()).unwrap();
        assert_eq!(witness.lock().to_opt().unwrap().raw_data(), witness_lock);
        assert_eq!(
            signed.hash(),
            vector.tx.hash(),
            "signing leaves the hash alone"
        );
    }
}

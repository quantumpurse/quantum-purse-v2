//! The message the quantum-resistant lock signs: CKB_TX_MESSAGE_ALL over the
//! transaction and the cells it spends.

use crate::ckb_tx_message_all::{
    generate_ckb_tx_message_all, generate_ckb_tx_message_all_from_mock_tx, ScriptOrIndex,
};
use crate::utils::Hasher;
use ckb_mock_tx_types::{MockInput, MockTransaction, ReprMockTransaction};
use ckb_types::{core::TransactionView, prelude::*, H256};

/// Generates CKB transaction message all hash.
/// https://github.com/xxuejie/rfcs/blob/cighash-all/rfcs/0000-ckb-tx-message-all/0000-ckb-tx-message-all.md.
///
/// **Parameters**:
/// - `serialized_mock_tx: Vec<u8>` - serialized CKB mock transaction.
///
/// **Returns**:
/// - `Result<Vec<u8>, String>` - The CKB transaction message all hash digest on success, or an error on failure.
pub fn get_ckb_tx_message_all(serialized_mock_tx: Vec<u8>) -> Result<Vec<u8>, String> {
    let repr_mock_tx: ReprMockTransaction = serde_json::from_slice(&serialized_mock_tx)
        .map_err(|e| format!("Deserialization error: {}", e))?;
    let mock_tx: MockTransaction = repr_mock_tx.into();
    let mut message_hasher = Hasher::message_hasher();
    generate_ckb_tx_message_all_from_mock_tx(
        &mock_tx,
        ScriptOrIndex::Index(0),
        &mut message_hasher,
    )
    .map_err(|e| format!("CKB_TX_MESSAGE_ALL error: {:?}", e))?;
    let message = message_hasher.hash();
    Ok(message.to_vec())
}

/// Computes the 32-byte CKB_TX_MESSAGE_ALL hash for a given unsigned transaction.
///
/// This is the message that each signer signs with their SPHINCS+ key.
/// Handles the `ckb_types` → `ckb_gen_types` conversion internally.
pub fn compute_signing_message(
    tx: &TransactionView,
    input_cells: &[MockInput], // mock data for the input outpoints in tx
    script_group_index: usize,
) -> Result<H256, String> {
    // Verify the mock input data length matches the number of inputs in the transaction.
    let inputs_num = tx.inputs().len();
    if input_cells.len() != inputs_num {
        return Err(format!(
            "Expected one input cell per transaction input ({}), got {}.",
            inputs_num,
            input_cells.len()
        ));
    }
    // The hash pairs cells with inputs by position, so each cell must be for
    // the input at its own position.
    for (i, (tx_input, mock_input)) in tx.inputs().into_iter().zip(input_cells).enumerate() {
        if tx_input != mock_input.input {
            return Err(format!(
                "Input cell {} does not name the transaction's input {}.",
                i, i
            ));
        }
    }

    let packed_tx = tx.data();
    let gen_tx = ckb_gen_types::packed::Transaction::from_slice(packed_tx.as_slice())
        .map_err(|e| format!("Invalid Transaction: {}", e))?;

    let gen_inputs: Vec<(
        ckb_gen_types::packed::CellOutput,
        ckb_gen_types::bytes::Bytes,
    )> = input_cells
        .iter()
        .map(|mock_input| {
            let gen_output =
                ckb_gen_types::packed::CellOutput::from_slice(mock_input.output.as_slice())
                    .expect("valid CellOutput");
            (
                gen_output,
                ckb_gen_types::bytes::Bytes::copy_from_slice(&mock_input.data),
            )
        })
        .collect();

    let mut hasher = Hasher::message_hasher();
    generate_ckb_tx_message_all(
        &gen_tx,
        &gen_inputs,
        ScriptOrIndex::Index(script_group_index),
        &mut hasher,
    )
    .map_err(|e| format!("Failed to compute tx message: {:?}", e))?;

    Ok(H256(hasher.hash()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckb_mock_tx_types::MockInfo;
    use ckb_types::{
        bytes::Bytes,
        core::{ScriptHashType, TransactionBuilder},
        packed::{CellInput, CellOutput, OutPoint, Script, WitnessArgs},
    };

    /// Pins the message the lock signs: CKB_TX_MESSAGE_ALL over a transfer
    /// with a second witness, computed both from the transaction and from
    /// the same transaction written as a mock transaction. A change to either
    /// moves every signature onto a message the lock won't accept.
    #[test]
    fn signing_message_is_pinned() {
        let lock = Script::new_builder()
            .code_hash([2u8; 32].pack())
            .hash_type(ScriptHashType::Type)
            .args(Bytes::from(vec![3u8; 32]).pack())
            .build();
        let input = CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0);
        let spent = CellOutput::new_builder()
            .capacity(200u64 * 100_000_000)
            .lock(lock)
            .build();
        let witness = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; 8])).pack())
            .build();
        let tx = TransactionBuilder::default()
            .input(input.clone())
            .output(
                CellOutput::new_builder()
                    .capacity(100u64 * 100_000_000)
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .witness(witness.as_bytes().pack())
            .witness(Bytes::from(vec![9u8, 9]).pack())
            .build();
        let cell = MockInput {
            input,
            output: spent,
            data: Bytes::new(),
            header: None,
        };

        let from_tx = compute_signing_message(&tx, std::slice::from_ref(&cell), 0).unwrap();
        let mock_tx = MockTransaction {
            mock_info: MockInfo {
                inputs: vec![cell],
                ..Default::default()
            },
            tx: tx.data(),
        };
        let json = serde_json::to_vec(&ReprMockTransaction::from(mock_tx)).unwrap();
        let from_mock_tx = get_ckb_tx_message_all(json).unwrap();

        let expected = "00200975ae1edb7b72f2f1297acb6c645a723dc94cd2bd58ff03417ad6d2b519";
        assert_eq!(from_tx.to_string(), expected);
        assert_eq!(hex::encode(from_mock_tx), expected);
    }
}

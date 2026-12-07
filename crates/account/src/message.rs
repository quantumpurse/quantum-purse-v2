//! The message the quantum-resistant lock signs: CKB_TX_MESSAGE_ALL over the
//! transaction and the cells it spends.

use ckb_fips205_utils::{
    ckb_tx_message_all_from_mock_tx::{
        generate_ckb_tx_message_all, generate_ckb_tx_message_all_from_mock_tx, ScriptOrIndex,
    },
    Hasher,
};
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

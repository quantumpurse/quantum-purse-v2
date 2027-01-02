//! The unsigned half of a transaction on its way to being signed: the signing
//! request with its checks. With the signatures it is `PartiallySignedTx` (in
//! `mod.rs`), which wraps the request, and which a multisig's signers pass
//! around as a file. What the transaction does, as signers read it, is in
//! `tx_summary.rs`.

use crate::types::{summarize_transaction, MultisigConfig, Signer, TxSummary};
use crate::utilities::{compute_signing_message, is_plain_or_dao};
use ckb_mock_tx_types::{MockInput, ReprMockInput};
use ckb_types::{
    core::{HeaderView, TransactionView},
    packed::Byte32,
    prelude::*,
    H256,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The file format version a request is made with. A reader refuses a file
/// with a higher one (see `PartiallySignedTx`), so a wallet never reads a
/// file without the parts a newer wallet added to it.
pub(crate) const REQUEST_VERSION: u8 = 1;

/// The requester's own description of a transaction, which nothing checks.
/// Co-signers see the summary built from the transaction instead. Reading
/// one refuses a field this wallet doesn't know.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct SigningMetadata {
    /// Sender address (bech32m).
    pub from_address: String,
    /// Recipient address, if applicable.
    pub to_address: Option<String>,
    /// Amount in CKB, if applicable.
    pub amount_ckb: Option<String>,
    /// Transaction type description (e.g. "Transfer", "DAO Deposit").
    pub tx_type: String,
}

/// A request to sign a transaction, for this wallet or for co-signers.
///
/// Contains the unsigned transaction, pre-computed signing message,
/// and enough context for a signer to independently verify and sign.
///
/// The fields are private so that a request can only come from
/// [`Self::new`] or from its JSON, and is never changed afterwards. Both
/// ways run the same checks (`Self::check`), so every request in
/// memory has passed them.
///
/// A request this wallet builds may be for a single-sig account, which is a
/// 1-of-1. One read from JSON never is: a 1-of-1 sent by someone else would
/// ask its reader to sign away their own account's coins.
///
/// It holds native CKB types; its JSON form is [`ReprSigningRequest`], the
/// way `MockInput` pairs with `ReprMockInput`.
#[derive(Serialize, Deserialize, Clone)]
#[serde(try_from = "ReprSigningRequest", into = "ReprSigningRequest")]
pub struct SigningRequest {
    version: u8,
    /// The unsigned CKB transaction.
    unsigned_tx: TransactionView,
    /// The cells the transaction spends, for CKB_TX_MESSAGE_ALL: one per
    /// input, in input order, each naming the input that spends it.
    input_cells: Vec<MockInput>,
    /// The 32-byte signing message (blake2b hash).
    signing_message: H256,
    /// Full multisig configuration for the sending account.
    multisig_config: MultisigConfig,
    /// Which witness the signatures go in: that of the first input of the
    /// multisig's script group. Always 0 here: every input must be the
    /// multisig's own cell (see `TryFrom`), so its group starts at input 0,
    /// and reading refuses any other value. Kept in the file because older
    /// wallets need it to read a request.
    script_group_index: usize,
    /// Whether this targets mainnet or testnet.
    is_mainnet: bool,
    /// The requester's own description, which nothing checks. Co-signers see
    /// `summary` instead.
    metadata: SigningMetadata,
    /// The full header of every header dependency, in order, or none. A DAO
    /// withdrawal needs them: its interest comes from two of them.
    headers: Vec<HeaderView>,
    /// What the transaction does, decoded from the transaction itself. Not
    /// part of the JSON: it is worked out again whenever a request is read.
    summary: TxSummary,
}

// By hand: the input cells' type, `MockInput`, has no `Debug`.
impl fmt::Debug for SigningRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningRequest")
            .field("version", &self.version)
            .field("unsigned_tx", &self.unsigned_tx)
            .field(
                "input_cells",
                &format_args!("{} cells", self.input_cells.len()),
            )
            .field("signing_message", &format_args!("{}", self.signing_message))
            .field("multisig_config", &self.multisig_config)
            .field("script_group_index", &self.script_group_index)
            .field("is_mainnet", &self.is_mainnet)
            .field("metadata", &self.metadata)
            .field("headers", &format_args!("{} headers", self.headers.len()))
            .field("summary", &self.summary)
            .finish()
    }
}

/// The JSON form of a [`SigningRequest`]. Reading turns it into a request
/// through the checks in the `TryFrom` below; writing turns a request back
/// with the `From`. Never use it as a request anywhere else.
///
/// Reading refuses a field this wallet doesn't know, here and in the
/// wallet's own types below it, so two wallets never read one file
/// differently. The rest are CKB's types, read as CKB reads them: those
/// inside the transaction refuse such a field too, while an input cell and
/// a header read past it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReprSigningRequest {
    version: u8,
    unsigned_tx: ckb_jsonrpc_types::Transaction,
    input_cells: Vec<ReprMockInput>,
    /// Hex-encoded.
    signing_message: String,
    multisig_config: MultisigConfig,
    script_group_index: usize,
    is_mainnet: bool,
    metadata: SigningMetadata,
    headers: Vec<ckb_jsonrpc_types::HeaderView>,
}

impl TryFrom<ReprSigningRequest> for SigningRequest {
    type Error = String;

    /// Reads a request from its JSON, which anyone may have written. Besides
    /// `SigningRequest::check`, its multisig must be a valid one with at least
    /// two signers, and the message it asks to sign its transaction's own.
    fn try_from(repr: ReprSigningRequest) -> Result<Self, String> {
        // Rebuilted and referified config from the request.
        let given = &repr.multisig_config;
        let multisig_config = given
            .signers()
            .iter()
            .map(|s| Signer::new(s.index(), s.variant(), s.pubkey().to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .and_then(|signers| {
                MultisigConfig::new_multisig(given.required_first_n(), given.threshold(), signers)
            })
            .map_err(|e| format!("The request's multisig is invalid: {}", e))?;
        let unsigned_tx = ckb_types::packed::Transaction::from(repr.unsigned_tx).into_view();
        let input_cells: Vec<MockInput> =
            repr.input_cells.into_iter().map(MockInput::from).collect();
        let headers: Vec<HeaderView> = repr.headers.into_iter().map(HeaderView::from).collect();

        Self::check(
            &unsigned_tx,
            &input_cells,
            &headers,
            &multisig_config,
            repr.script_group_index,
            repr.is_mainnet,
        )?;

        let signing_message =
            compute_signing_message(&unsigned_tx, &input_cells, repr.script_group_index)?;
        let stated = hex::decode(&repr.signing_message)
            .map_err(|e| format!("The request's signing message is not hex: {}.", e))?;
        if stated.as_slice() != signing_message.as_bytes() {
            return Err(
                "The request's signing message does not match its transaction.".to_string(),
            );
        }
        let summary = summarize_transaction(
            &unsigned_tx,
            &input_cells,
            &headers,
            &multisig_config.lock_script(repr.is_mainnet),
            repr.is_mainnet,
        )?;

        Ok(SigningRequest {
            version: repr.version,
            unsigned_tx,
            input_cells,
            signing_message,
            multisig_config,
            script_group_index: repr.script_group_index,
            is_mainnet: repr.is_mainnet,
            metadata: repr.metadata,
            headers,
            summary,
        })
    }
}

impl From<SigningRequest> for ReprSigningRequest {
    fn from(request: SigningRequest) -> Self {
        ReprSigningRequest {
            version: request.version,
            unsigned_tx: request.unsigned_tx.data().into(),
            input_cells: request
                .input_cells
                .into_iter()
                .map(ReprMockInput::from)
                .collect(),
            signing_message: request.signing_message.to_string(),
            multisig_config: request.multisig_config,
            script_group_index: request.script_group_index,
            is_mainnet: request.is_mainnet,
            metadata: request.metadata,
            headers: request.headers.into_iter().map(Into::into).collect(),
        }
    }
}

impl SigningRequest {
    /// Builds a `SigningRequest` from an unsigned transaction and its context.
    ///
    /// Computes the CKB_TX_MESSAGE_ALL signing message and packages everything
    /// a signer needs to verify and sign the transaction. It runs the same
    /// `check` as a request read from JSON, so what this wallet builds for a
    /// multisig is always what a co-signer can read. `config` may also be a
    /// single-sig account's: such a request is signed here and never read back
    /// from a file.
    ///
    /// `headers` are the full headers of the transaction's header
    /// dependencies, in order, or none. Completing a DAO withdrawal needs
    /// them, so the co-signer can see its interest and fee.
    pub fn new(
        tx: &TransactionView,
        input_cells: &[MockInput],
        config: &MultisigConfig,
        script_group_index: usize,
        is_mainnet: bool,
        metadata: SigningMetadata,
        headers: &[HeaderView],
    ) -> Result<Self, String> {
        Self::check(
            tx,
            input_cells,
            headers,
            config,
            script_group_index,
            is_mainnet,
        )?;

        let signing_message = compute_signing_message(tx, input_cells, script_group_index)?;
        let summary = summarize_transaction(
            tx,
            input_cells,
            headers,
            &config.lock_script(is_mainnet),
            is_mainnet,
        )?;

        Ok(SigningRequest {
            version: REQUEST_VERSION,
            unsigned_tx: tx.clone(),
            input_cells: input_cells.to_vec(),
            signing_message,
            multisig_config: config.clone(),
            script_group_index,
            is_mainnet,
            metadata,
            headers: headers.to_vec(),
            summary,
        })
    }

    /// Refuses a transaction this wallet wouldn't sign: every input must be
    /// locked by `multisig_config`, every cell plain or a Nervos DAO cell, and
    /// the headers the transaction's own. Both constructors run it.
    ///
    /// The input cells come from the requester too, and that is safe: a
    /// request that lies about a cell hashes differently from what the chain
    /// computes, so a signature made for it cannot unlock anything.
    fn check(
        unsigned_tx: &TransactionView,
        input_cells: &[MockInput],
        headers: &[HeaderView],
        multisig_config: &MultisigConfig,
        script_group_index: usize,
        is_mainnet: bool,
    ) -> Result<(), String> {
        // Every input is locked by the multisig (checked below), so its
        // script group starts at input 0, and the lock reads its signatures
        // from witness 0. Signatures put anywhere else would leave the lock
        // unsigned, and the chain would refuse the transaction.
        if script_group_index != 0 {
            return Err(format!(
                "The request puts its signatures in witness {}, but this multisig reads them \
                 from witness 0.",
                script_group_index
            ));
        }

        // The summary walks outputs and their data in pairs, so an output
        // without data would be left off it and out of the fee. The chain
        // refuses such a transaction too (CKB's `OutputsDataVerifier`).
        let outputs = unsigned_tx.outputs().len();
        let outputs_data = unsigned_tx.outputs_data().len();
        if outputs != outputs_data {
            return Err(format!(
                "The request's transaction has {} outputs but {} output data entries.",
                outputs, outputs_data
            ));
        }

        // Each header must hash to the header dependency at its position, so
        // the requester can't change what a header says. The hash is worked
        // out from the header's contents, never taken from what came with it.
        // Whether the block is really on the chain, the chain checks.
        if !headers.is_empty() {
            let deps: Vec<Byte32> = unsigned_tx.header_deps().into_iter().collect();
            if headers.len() != deps.len() {
                return Err(format!(
                    "The request carries {} headers for {} header dependencies.",
                    headers.len(),
                    deps.len()
                ));
            }
            if let Some(i) = headers
                .iter()
                .zip(&deps)
                .position(|(header, dep)| header.data().calc_header_hash() != *dep)
            {
                return Err(format!(
                    "Header {} does not match the transaction's header dependency {}.",
                    i, i
                ));
            }
        }

        // Every input must be locked by this multisig, on the request's
        // network. The signed hash doesn't name the lock, so this signature
        // could also unlock another input under a lock holding the same key,
        // such as one of the co-signer's own single-sig cells.
        let msig_lock = multisig_config.lock_script(is_mainnet);
        if let Some(i) = input_cells
            .iter()
            .position(|mock_input| mock_input.output.lock() != msig_lock)
        {
            return Err(format!(
                "Input cell {} is not locked by the request's multisig.",
                i
            ));
        }

        // Every cell is plain or a Nervos DAO cell, the only kinds this
        // wallet builds. Any other may carry an asset the co-signer can't
        // see, such as a token spent along with its CKB, or a type script
        // that never lets the cell be spent again.
        if let Some(i) = input_cells
            .iter()
            .position(|mock_input| !is_plain_or_dao(&mock_input.output, &mock_input.data))
        {
            return Err(format!(
                "Input cell {} is neither plain nor a Nervos DAO cell.",
                i
            ));
        }
        for (i, (output, data)) in unsigned_tx.outputs_with_data_iter().enumerate() {
            if !is_plain_or_dao(&output, &data) {
                return Err(format!(
                    "Output {} is neither plain nor a Nervos DAO cell.",
                    i
                ));
            }
        }
        Ok(())
    }

    /// Format version of the request.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The unsigned CKB transaction.
    pub fn unsigned_tx(&self) -> &TransactionView {
        &self.unsigned_tx
    }

    /// The 32-byte signing message (blake2b hash).
    pub fn signing_message(&self) -> &H256 {
        &self.signing_message
    }

    /// Full multisig configuration for the sending account.
    pub fn multisig_config(&self) -> &MultisigConfig {
        &self.multisig_config
    }

    /// Which witness the signatures go in. Always 0: see the field.
    pub fn script_group_index(&self) -> usize {
        self.script_group_index
    }

    /// Whether this targets mainnet or testnet.
    pub fn is_mainnet(&self) -> bool {
        self.is_mainnet
    }

    /// Human-readable summary for co-signer verification.
    pub fn metadata(&self) -> &SigningMetadata {
        &self.metadata
    }

    /// What the transaction does, decoded from the transaction itself.
    pub fn summary(&self) -> &TxSummary {
        &self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signer at `index` whose public key is `fill` repeated, a SPHINCS+-128
    /// key of 32 bytes (the same helper as `qr-lock-kit`'s tests).
    fn key(index: u8, fill: u8) -> Signer {
        Signer::new(index, crate::types::SpxVariant::Sha2128S, vec![fill; 32]).unwrap()
    }
    use crate::types::{CellKind, CreatedCell, Recipient, SingleSigConvention, SummaryLine};
    use crate::utilities::address_of;

    mod signing_request {
        use super::*;
        use crate::constants::{CKB_TESTNET_CODE_HASH, CKB_TESTNET_HASH_TYPE};
        use ckb_sdk::constants::DAO_TYPE_HASH;
        use ckb_types::{
            bytes::Bytes,
            core::{EpochNumberWithFraction, HeaderBuilder, ScriptHashType, TransactionBuilder},
            packed::{CellInput, CellOutput, OutPoint, Script, WitnessArgs},
        };

        const CKB: u64 = 100_000_000;

        fn multisig() -> MultisigConfig {
            MultisigConfig::new_multisig(0, 1, vec![key(0, 1), key(1, 2)]).unwrap()
        }

        /// The multisig's lock on testnet.
        fn lock_of(config: &MultisigConfig) -> Script {
            let code_hash: H256 = CKB_TESTNET_CODE_HASH
                .trim_start_matches("0x")
                .parse()
                .unwrap();
            Script::new_builder()
                .code_hash(code_hash.pack())
                .hash_type(CKB_TESTNET_HASH_TYPE)
                .args(Bytes::from(config.lock_script_args().as_bytes().to_vec()).pack())
                .build()
        }

        fn cell(capacity_ckb: u64, lock: Script) -> CellOutput {
            CellOutput::new_builder()
                .capacity(capacity_ckb * CKB)
                .lock(lock)
                .build()
        }

        /// A cell with no type script and no data.
        fn plain_cell(capacity_ckb: u64, lock: Script) -> (CellOutput, Bytes) {
            (cell(capacity_ckb, lock), Bytes::new())
        }

        /// A Nervos DAO cell: a deposit when `block` is 0, otherwise a
        /// withdrawal request for the deposit made in that block.
        fn dao_cell(capacity_ckb: u64, lock: Script, block: u64) -> (CellOutput, Bytes) {
            let dao_type = Script::new_builder()
                .code_hash(DAO_TYPE_HASH.pack())
                .hash_type(ScriptHashType::Type)
                .build();
            let output = cell(capacity_ckb, lock)
                .as_builder()
                .type_(Some(dao_type).pack())
                .build();
            (output, Bytes::from(block.to_le_bytes().to_vec()))
        }

        /// A token cell: some other type script, with the token amount as data.
        fn token_cell(capacity_ckb: u64, lock: Script) -> (CellOutput, Bytes) {
            let token_type = Script::new_builder()
                .code_hash([7u8; 32].pack())
                .hash_type(ScriptHashType::Type)
                .build();
            let output = cell(capacity_ckb, lock)
                .as_builder()
                .type_(Some(token_type).pack())
                .build();
            (output, Bytes::from(1_000_000u128.to_le_bytes().to_vec()))
        }

        /// A transaction spending `inputs` cells into `outputs`.
        fn transaction(inputs: u32, outputs: Vec<(CellOutput, Bytes)>) -> TransactionView {
            let mut builder = TransactionBuilder::default();
            for index in 0..inputs {
                builder = builder.input(CellInput::new(OutPoint::new([1u8; 32].pack(), index), 0));
            }
            for (output, data) in outputs {
                builder = builder.output(output).output_data(data.pack());
            }
            builder
                .witness(
                    WitnessArgs::new_builder()
                        .lock(Some(Bytes::from(vec![0u8; 16])).pack())
                        .build()
                        .as_bytes()
                        .pack(),
                )
                .build()
        }

        /// A testnet request from `config`, spending `inputs` into `outputs`.
        fn request(
            inputs: Vec<(CellOutput, Bytes)>,
            outputs: Vec<(CellOutput, Bytes)>,
            config: &MultisigConfig,
        ) -> Result<SigningRequest, String> {
            let tx = transaction(inputs.len() as u32, outputs);
            let input_cells: Vec<MockInput> = tx
                .inputs()
                .into_iter()
                .zip(inputs)
                .map(|(input, (output, data))| MockInput {
                    input,
                    output,
                    data,
                    header: None,
                })
                .collect();
            let metadata = SigningMetadata {
                from_address: String::new(),
                to_address: None,
                amount_ckb: None,
                tx_type: "Transfer".to_string(),
            };
            SigningRequest::new(&tx, &input_cells, config, 0, false, metadata, &[])
        }

        /// A request to send 100 CKB to someone out of plain `cells`.
        fn spend(
            cells: Vec<CellOutput>,
            config: &MultisigConfig,
        ) -> Result<SigningRequest, String> {
            let inputs = cells.into_iter().map(|c| (c, Bytes::new())).collect();
            request(inputs, vec![plain_cell(100, Script::default())], config)
        }

        /// A request to send 100 CKB out of a 200 CKB cell held by the
        /// multisig, as JSON so a test can tamper with it.
        fn request_json() -> serde_json::Value {
            let config = multisig();
            let request = spend(vec![cell(200, lock_of(&config))], &config).unwrap();
            serde_json::to_value(request).unwrap()
        }

        fn read(json: serde_json::Value) -> Result<SigningRequest, String> {
            serde_json::from_value(json).map_err(|e| e.to_string())
        }

        #[test]
        fn request_written_to_json_reads_back_unchanged() {
            let json = request_json();
            let request = read(json.clone()).unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), json);
        }

        #[test]
        fn request_missing_an_input_cell_is_refused() {
            let mut json = request_json();
            json["input_cells"].as_array_mut().unwrap().pop();
            let err = read(json).unwrap_err();
            assert!(
                err.contains("Expected one input cell per transaction input (1), got 0"),
                "{err}"
            );
        }

        #[test]
        fn request_with_a_cell_naming_another_input_is_refused() {
            let mut json = request_json();
            json["input_cells"][0]["input"]["previous_output"]["index"] = "0x1".into();
            let err = read(json).unwrap_err();
            assert!(
                err.contains("Input cell 0 does not name the transaction's input 0"),
                "{err}"
            );
        }

        #[test]
        fn request_whose_transaction_was_swapped_is_refused() {
            // Same message, but the transaction now sends 150 CKB.
            let mut json = request_json();
            let swapped: ckb_jsonrpc_types::Transaction =
                transaction(1, vec![plain_cell(150, Script::default())])
                    .data()
                    .into();
            json["unsigned_tx"] = serde_json::to_value(swapped).unwrap();
            let err = read(json).unwrap_err();
            assert!(err.contains("does not match its transaction"), "{err}");
        }

        /// A request that would put the signatures in any witness but the
        /// first is refused: the lock reads them only from there, so the
        /// chain would refuse the finished transaction.
        #[test]
        fn request_putting_signatures_outside_witness_0_is_refused() {
            let mut json = request_json();
            json["script_group_index"] = 1.into();
            let err = read(json).unwrap_err();
            assert!(err.contains("in witness 1"), "{err}");
        }

        /// The drain attack: one input from the multisig, one from the
        /// co-signer's own single-sig account. The hash is honest, but it
        /// doesn't name the lock, so the signature could also unlock the
        /// co-signer's own cell.
        #[test]
        fn request_spending_a_cell_outside_its_multisig_is_refused() {
            let config = multisig();
            let own_key = config.signers()[0].clone();
            let own_account = MultisigConfig::new_singlesig(
                own_key.variant(),
                own_key.pubkey().to_vec(),
                Default::default(),
            )
            .unwrap();
            let cells = vec![
                cell(100, lock_of(&config)),
                cell(100_000, lock_of(&own_account)),
            ];
            let err = spend(cells, &config).unwrap_err();
            assert!(
                err.contains("Input cell 1 is not locked by the request's multisig"),
                "{err}"
            );
        }

        /// A 1-of-1 "multisig" is the co-signer's own single-sig lock, so its
        /// coins would pass the lock check. This wallet may build one, to
        /// sign for its own account; the very same request in a file, which
        /// anyone could have sent, is refused.
        #[test]
        fn file_whose_multisig_is_a_single_sig_is_refused() {
            let own_key = multisig().signers()[0].clone();
            let own_account = MultisigConfig::new_singlesig(
                own_key.variant(),
                own_key.pubkey().to_vec(),
                Default::default(),
            )
            .unwrap();
            let built = spend(vec![cell(200, lock_of(&own_account))], &own_account).unwrap();
            let err = read(serde_json::to_value(built).unwrap()).unwrap_err();
            assert!(
                err.contains("The request's multisig is invalid: A multisig account needs 2..=255"),
                "{err}"
            );
        }

        /// A token cell the multisig holds, spent along with its CKB: the
        /// co-signer would see only the CKB.
        #[test]
        fn request_spending_a_token_cell_is_refused() {
            let config = multisig();
            let err = request(
                vec![token_cell(200, lock_of(&config))],
                vec![plain_cell(100, Script::default())],
                &config,
            )
            .unwrap_err();
            assert!(
                err.contains("Input cell 0 is neither plain nor a Nervos DAO cell"),
                "{err}"
            );
        }

        /// The multisig's ordinary transfers pass: plain cells in, plain
        /// cells out.
        #[test]
        fn request_spending_plain_cells_passes() {
            let config = multisig();
            let result = request(
                vec![plain_cell(200, lock_of(&config))],
                vec![
                    plain_cell(100, Script::default()),
                    plain_cell(99, lock_of(&config)),
                ],
                &config,
            );
            assert!(result.is_ok(), "{:?}", result.err());
        }

        /// The multisig's own DAO steps still pass: a withdrawal request
        /// spends a deposit, with a plain cell paying the fee.
        #[test]
        fn request_for_a_dao_withdrawal_request_passes() {
            let config = multisig();
            let result = request(
                vec![
                    dao_cell(200, lock_of(&config), 0),
                    plain_cell(100, lock_of(&config)),
                ],
                vec![
                    dao_cell(200, lock_of(&config), 12_345),
                    plain_cell(99, lock_of(&config)),
                ],
                &config,
            );
            assert!(result.is_ok(), "{:?}", result.err());
        }

        /// A friend's single-sig lock, for outputs that leave the multisig.
        fn friend() -> Script {
            let key = key(0, 3);
            lock_of(
                &MultisigConfig::new_singlesig(
                    key.variant(),
                    key.pubkey().to_vec(),
                    SingleSigConvention::Standard,
                )
                .unwrap(),
            )
        }

        fn address(lock: &Script) -> String {
            address_of(lock, false)
        }

        #[test]
        fn transfer_reads_as_a_send_with_change_and_fee() {
            let config = multisig();
            let summary = request(
                vec![plain_cell(200, lock_of(&config))],
                vec![plain_cell(100, friend()), plain_cell(99, lock_of(&config))],
                &config,
            )
            .unwrap()
            .summary()
            .clone();
            assert_eq!(
                summary,
                TxSummary {
                    from: address(&lock_of(&config)),
                    to: vec![
                        CreatedCell {
                            kind: CellKind::Plain,
                            recipient: Recipient::Other(address(&friend())),
                            shannons: 100 * CKB,
                        },
                        CreatedCell {
                            kind: CellKind::Plain,
                            recipient: Recipient::Sender,
                            shannons: 99 * CKB,
                        },
                    ],
                    fee: CKB,
                    interest: 0,
                }
            );
        }

        /// SigningRequest construction validation should compare the whole lock
        #[test]
        fn summarize_compares_the_whole_lock() {
            let config = multisig();
            let lookalike = lock_of(&config)
                .as_builder()
                .code_hash([9u8; 32].pack())
                .build();
            let summary = request(
                vec![plain_cell(200, lock_of(&config))],
                vec![plain_cell(199, lookalike.clone())],
                &config,
            )
            .unwrap()
            .summary()
            .clone();
            assert_eq!(
                summary.to[0].recipient,
                Recipient::Other(address(&lookalike))
            );
        }

        #[test]
        fn dao_deposit_for_a_friend_names_the_friend() {
            let config = multisig();
            let summary = request(
                vec![plain_cell(200, lock_of(&config))],
                vec![dao_cell(199, friend(), 0)],
                &config,
            )
            .unwrap()
            .summary()
            .clone();
            assert_eq!(
                summary.to[0],
                CreatedCell {
                    kind: CellKind::DaoDeposit,
                    recipient: Recipient::Other(address(&friend())),
                    shannons: 199 * CKB,
                }
            );
        }

        /// A header at block `number` whose accumulated rate is `rate`. The
        /// builder also wants a difficulty and a well-formed epoch.
        fn header(number: u64, rate: u64) -> HeaderView {
            let mut dao = [0u8; 32];
            dao[8..16].copy_from_slice(&rate.to_le_bytes());
            HeaderBuilder::default()
                .number(number)
                .dao(dao.pack())
                .compact_target(1u32)
                .epoch(EpochNumberWithFraction::new(1, 0, 1).full_value())
                .build()
        }

        /// The deposit's header (block 1,000, rate 1.0) and its withdrawal
        /// request's (block 2,000, rate 1.0001), in that order.
        fn withdrawal_headers() -> Vec<HeaderView> {
            vec![
                header(1_000, 10_000_000_000_000_000),
                header(2_000, 10_001_000_000_000_000),
            ]
        }

        /// A request completing the withdrawal of a 200 CKB deposit made in
        /// block 1,000, paying `payout` shannons back to the multisig.
        fn withdrawal(payout: u64, headers: &[HeaderView]) -> Result<SigningRequest, String> {
            let config = multisig();
            let (request_cell, data) = dao_cell(200, lock_of(&config), 1_000);
            let mut builder = TransactionBuilder::default()
                .input(CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0))
                .output(
                    CellOutput::new_builder()
                        .capacity(payout)
                        .lock(lock_of(&config))
                        .build(),
                )
                .output_data(Bytes::new().pack());
            for header in headers {
                builder = builder.header_dep(header.hash());
            }
            // The witness points at the deposit header: header dependency 0.
            let tx = builder
                .witness(
                    WitnessArgs::new_builder()
                        .lock(Some(Bytes::from(vec![0u8; 16])).pack())
                        .input_type(Some(Bytes::from(0u64.to_le_bytes().to_vec())).pack())
                        .build()
                        .as_bytes()
                        .pack(),
                )
                .build();
            let input_cells = vec![MockInput {
                input: tx.inputs().get(0).unwrap(),
                output: request_cell,
                data,
                header: None,
            }];
            let metadata = SigningMetadata {
                from_address: String::new(),
                to_address: None,
                amount_ckb: None,
                tx_type: "DAO Withdraw".to_string(),
            };
            SigningRequest::new(&tx, &input_cells, &config, 0, false, metadata, headers)
        }

        /// The 200 CKB cell occupies 114 CKB, so 86 CKB earn interest: at a
        /// rate going from 1.0 to 1.0001 that's 0.0086 CKB. Paying out
        /// 200.005 CKB leaves 0.0036 CKB as the fee.
        #[test]
        fn dao_withdrawal_interest_and_fee_come_from_its_two_headers() {
            let summary = withdrawal(20_000_500_000, &withdrawal_headers())
                .unwrap()
                .summary()
                .clone();
            assert_eq!((summary.interest, summary.fee), (860_000, 360_000));
        }

        /// A requester who swaps in a header with a lower rate would make
        /// the fee look smaller than it is. That header no longer hashes to
        /// the transaction's header dependency.
        #[test]
        fn dao_withdrawal_with_a_doctored_header_is_refused() {
            let request = withdrawal(20_000_500_000, &withdrawal_headers()).unwrap();
            let mut json = serde_json::to_value(request).unwrap();
            let doctored = header(2_000, 10_000_500_000_000_000);
            json["headers"][1] =
                serde_json::to_value(ckb_jsonrpc_types::HeaderView::from(doctored)).unwrap();
            let err = read(json).unwrap_err();
            assert!(
                err.contains("Header 1 does not match the transaction's header dependency 1"),
                "{err}"
            );
        }

        /// The co-signer reads amounts exact to the shannon, so a small fee
        /// or interest is never rounded away.
        #[test]
        fn dao_withdrawal_lines_show_exact_amounts() {
            let request = withdrawal(20_000_500_000, &withdrawal_headers()).unwrap();
            let line = |label: &str, value: &str| SummaryLine {
                label: label.to_string(),
                value: value.to_string(),
                is_warning: false,
            };
            assert_eq!(
                request.summary().lines_for("this multisig"),
                vec![
                    line("From", &address(&lock_of(&multisig()))),
                    line("Change 200.005 CKB to", "this multisig"),
                    line("Interest", "0.0086 CKB"),
                    line("Fee", "0.0036 CKB"),
                ]
            );
        }

        /// A deposit for someone else says so, so the co-signer can't take
        /// it for the multisig's own.
        #[test]
        fn dao_deposit_for_a_friend_reads_as_not_this_multisig() {
            let config = multisig();
            let request = request(
                vec![plain_cell(200, lock_of(&config))],
                vec![dao_cell(199, friend(), 0)],
                &config,
            )
            .unwrap();
            assert_eq!(
                request.summary().lines_for("this multisig")[1],
                SummaryLine {
                    label: "DAO deposit 199 CKB for".to_string(),
                    value: format!("{} (not this multisig)", address(&friend())),
                    is_warning: false,
                }
            );
        }
    }
}

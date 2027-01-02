//! What a transaction does, in plain words: decoded from the transaction
//! itself, never from what its maker says about it. The app and the CLI
//! show it for every transaction they build or open, single-sig or
//! multisig, before the user approves it.

use crate::utilities::{accumulated_rate, address_of, is_plain_or_dao};
use ckb_mock_tx_types::MockInput;
use ckb_types::{
    core::{Capacity, HeaderView, TransactionView},
    packed::{Script, WitnessArgs},
    prelude::*,
};

/// What a transaction does, decoded from the transaction itself, for the
/// user to read before approving it. It comes with a signing request:
/// `SigningRequest::summary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxSummary {
    /// The account the coins leave, as a full address.
    pub from: String,
    /// One line per output, in output order.
    pub to: Vec<CreatedCell>,
    /// What goes in minus what comes out, in shannons. A withdrawal request
    /// being completed counts with its interest, as the chain counts it.
    pub fee: u64,
    /// What completing a DAO withdrawal earns on top of the deposit, in
    /// shannons; 0 for any other transaction.
    pub interest: u64,
}

/// One output of a signing request's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedCell {
    pub kind: CellKind,
    /// Who receives the cell: whoever can spend it next.
    pub recipient: Recipient,
    pub shannons: u64,
}

/// The kinds of cell a signing request may create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellKind {
    /// No type script and no data: plain CKB.
    Plain,
    /// A new Nervos DAO deposit.
    DaoDeposit,
    /// A Nervos DAO deposit moved on to its withdrawal request.
    DaoWithdrawalRequest,
}

/// Who receives a created cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipient {
    /// Receiver of the change.
    Sender,
    /// Anyone else, as a full address.
    Other(String),
}

/// A fee above this, in shannons (0.5 CKB), is flagged in the summary. This
/// wallet's transactions normally pay a small fraction of 1 CKB, even with
/// the largest signatures, so a fee this high is almost always a mistake or
/// an attack.
pub const FEE_ABNORMALLY_HIGH: u64 = 50_000_000;

/// One line of a summary, as a co-signer reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryLine {
    pub label: String,
    pub value: String,
    pub is_warning: bool,
}

impl TxSummary {
    /// The lines a signer reads before signing or sending: where the coins
    /// come from, each created cell in output order, then the interest and
    /// the fee. The account the coins leave is called `sender`, such as
    /// "this multisig" or "this account". The CLI and the app both show
    /// these, so a signer reads the same words in either.
    pub fn lines_for(&self, sender: &str) -> Vec<SummaryLine> {
        // A DAO cell names its owner either way: a deposit for someone else
        // is easy to mistake for one's own.
        let owner = |recipient: &Recipient| match recipient {
            Recipient::Sender => sender.to_string(),
            Recipient::Other(address) => format!("{} (not {})", address, sender),
        };

        let mut lines = vec![SummaryLine {
            label: "From".to_string(),
            value: self.from.clone(),
            is_warning: false,
        }];
        for cell in &self.to {
            let amount = ckb_amount(cell.shannons);
            let (label, value) = match (cell.kind, &cell.recipient) {
                (CellKind::Plain, Recipient::Sender) => {
                    (format!("Change {} to", amount), owner(&cell.recipient))
                }
                (CellKind::Plain, Recipient::Other(address)) => {
                    (format!("Send {} to", amount), address.clone())
                }
                (CellKind::DaoDeposit, recipient) => {
                    (format!("DAO deposit {} for", amount), owner(recipient))
                }
                (CellKind::DaoWithdrawalRequest, recipient) => (
                    format!("DAO withdrawal request {} for", amount),
                    owner(recipient),
                ),
            };
            lines.push(SummaryLine {
                label,
                value,
                is_warning: false,
            });
        }
        if self.interest > 0 {
            lines.push(SummaryLine {
                label: "Interest".to_string(),
                value: ckb_amount(self.interest),
                is_warning: false,
            });
        }
        let fee_is_abnormal = self.fee > FEE_ABNORMALLY_HIGH;
        lines.push(SummaryLine {
            label: "Fee".to_string(),
            value: if fee_is_abnormal {
                format!(
                    "{}. Abnormally high. A normal fee is far below that. A fee this high \
                    is almost always a mistake or an attack. Stop and report this on \
                    https://github.com/quantumpurse/quantum-purse-v2.",
                    ckb_amount(self.fee)
                )
            } else {
                ckb_amount(self.fee)
            },
            is_warning: fee_is_abnormal,
        });
        lines
    }
}

/// An amount in CKB, exact to the shannon, so a co-signer never sees a fee
/// rounded away: 1 shannon reads "0.00000001 CKB".
fn ckb_amount(shannons: u64) -> String {
    const SHANNONS_PER_CKB: u64 = 100_000_000;
    let whole = shannons / SHANNONS_PER_CKB;
    let fraction = shannons % SHANNONS_PER_CKB;
    if fraction == 0 {
        format!("{} CKB", whole)
    } else {
        let digits = format!("{:08}", fraction);
        format!("{}.{} CKB", whole, digits.trim_end_matches('0'))
    }
}

/// Decodes what `tx` does from the transaction itself. `msig_lock` is the
/// lock of the account the coins leave, a multisig or a single-sig one,
/// which every input carries. `input_cells` are the cells it spends and
/// `headers` its header dependencies' headers. The wallet builds only plain
/// and Nervos DAO cells, and a signing request is checked for that before
/// this runs.
///
/// Private to this crate: only a signing request calls it, once its checks
/// have passed, so a summary outside this crate always comes from a checked
/// request (`SigningRequest::summary`).
pub(crate) fn summarize_transaction(
    tx: &TransactionView,
    input_cells: &[MockInput],
    headers: &[HeaderView],
    msig_lock: &Script,
    is_mainnet: bool,
) -> Result<TxSummary, String> {
    let mut to = Vec::new();
    let mut output_capacity: u64 = 0;
    for (output, data) in tx.outputs_with_data_iter() {
        let shannons: u64 = output.capacity().unpack();
        output_capacity = output_capacity
            .checked_add(shannons)
            .ok_or_else(|| "The request's outputs add up to more CKB than exists.".to_string())?;
        // Only plain and DAO cells.
        let kind = if output.type_().to_opt().is_none() {
            CellKind::Plain
        } else if data.iter().all(|byte| *byte == 0) {
            CellKind::DaoDeposit
        } else {
            CellKind::DaoWithdrawalRequest
        };
        let recipient = if output.lock() == *msig_lock {
            Recipient::Sender
        } else {
            Recipient::Other(address_of(&output.lock(), is_mainnet))
        };
        to.push(CreatedCell {
            kind,
            recipient,
            shannons,
        });
    }

    let mut input_capacity: u64 = 0;
    let mut withdrawal_requests = Vec::new();
    for (i, mock_input) in input_cells.iter().enumerate() {
        let shannons: u64 = mock_input.output.capacity().unpack();
        input_capacity = input_capacity
            .checked_add(shannons)
            .ok_or_else(|| "The request's inputs add up to more CKB than exists.".to_string())?;
        // before this function is executed, try_from() implemetnation has already filtered only
        // plain cell and DAO cell. So if the input is not a plain cell, it must be a DAO cell.
        let is_dao = mock_input.output.type_().to_opt().is_some();
        if is_dao && mock_input.data.iter().any(|byte| *byte != 0) {
            withdrawal_requests.push(i);
        }
    }

    // A withdrawal request being completed is worth its deposit plus the
    // interest, which the chain adds to what the transaction may pay out.
    let interest = match withdrawal_requests.as_slice() {
        [] => 0,
        [i] => withdrawal_interest(tx, *i, &input_cells[*i], headers)?,
        _ => {
            return Err(
                "This wallet only supports completing one DAO withdrawal request per \
                 transaction."
                    .to_string(),
            )
        }
    };
    let fee = input_capacity
        .checked_add(interest)
        .and_then(|available| available.checked_sub(output_capacity))
        .ok_or_else(|| "The request's outputs hold more CKB than its inputs.".to_string())?;

    Ok(TxSummary {
        from: address_of(msig_lock, is_mainnet),
        to,
        fee,
        interest,
    })
}

/// The interest a withdrawal request earns when the transaction completes
/// it, worked out as CKB does (`DaoCalculator::calculate_maximum_withdraw`).
///
/// `headers` must be exactly two: the deposit's block, which the input's
/// witness names, and the withdrawal request's block, the other one. With
/// more, nothing tells which is the withdrawal request's. The arithmetic is
/// checked: a header only has to match its hash, so its numbers may be made
/// up.
fn withdrawal_interest(
    tx: &TransactionView,
    input: usize,
    withdrawal_request: &MockInput,
    headers: &[HeaderView],
) -> Result<u64, String> {
    if headers.len() != 2 {
        return Err(
            "This wallet only supports completing a DAO withdrawal when the signing \
             request carries exactly two headers: the deposit's and the withdrawal \
             request's."
                .to_string(),
        );
    }

    // The witness names the deposit header by its position.
    let deposit_index = tx
        .witnesses()
        .get(input)
        .and_then(|witness| WitnessArgs::from_slice(&witness.raw_data()).ok())
        .and_then(|witness| witness.input_type().to_opt())
        .and_then(|index| <[u8; 8]>::try_from(index.raw_data().as_ref()).ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| "The withdrawal's witness doesn't name its deposit header.".to_string())?;
    let (deposit, request) = match deposit_index {
        0 => (&headers[0], &headers[1]),
        1 => (&headers[1], &headers[0]),
        _ => return Err("The withdrawal's witness names a header it doesn't carry.".to_string()),
    };

    // The data is the deposit's block number, 8 bytes. A signing request
    // has already checked that, but a single-sig transaction comes here
    // unchecked, so a wrong length is refused rather than trusted.
    let deposit_block = <[u8; 8]>::try_from(withdrawal_request.data.as_ref())
        .map_err(|_| "The withdrawal request's data is not an 8-byte block number.".to_string())?;
    if deposit.number() != u64::from_le_bytes(deposit_block) {
        return Err("The deposit header isn't from the block the deposit was made in.".to_string());
    }
    if deposit.number() >= request.number() {
        return Err("The withdrawal request's header is not after the deposit's.".to_string());
    }

    let deposit_rate = accumulated_rate(deposit);
    let request_rate = accumulated_rate(request);
    if deposit_rate == 0 {
        return Err("The deposit header has no accumulated rate.".to_string());
    }

    let invalid = || "The withdrawal request's capacity is invalid.".to_string();
    let capacity: u64 = withdrawal_request.output.capacity().unpack();
    let data_capacity = Capacity::bytes(withdrawal_request.data.len()).map_err(|_| invalid())?;
    let occupied = withdrawal_request
        .output
        .occupied_capacity(data_capacity)
        .map_err(|_| invalid())?
        .as_u64();
    let counted = capacity.checked_sub(occupied).ok_or_else(invalid)?;
    let earned = u128::from(counted) * u128::from(request_rate) / u128::from(deposit_rate);
    let maximum = u64::try_from(earned)
        .ok()
        .and_then(|earned| earned.checked_add(occupied))
        .ok_or_else(invalid)?;
    maximum.checked_sub(capacity).ok_or_else(|| {
        "The withdrawal request's header has a lower rate than the deposit's.".to_string()
    })
}

/// A node might lie to the wallet about how much its coins hold, raising the
/// fee, hide a token or data on them, or name another owner for a DAO
/// deposit. Using `input_cells`, which must be
/// the coins fetched for signing, it refuses the transaction when:
///
/// - an input isn't `sender_lock`'s plain or Nervos DAO coin,
/// - a DAO withdrawal request it creates isn't `sender_lock`'s, or
/// - input capacity + DAO interest − output capacity is more than the fee
///   rate × the transaction's size ÷ 1000, rounded up.
pub fn pre_sign_check(
    tx: &TransactionView,
    input_cells: &[MockInput],
    sender_lock: &Script,
    summary: &TxSummary,
    fee_rate: u64,
) -> Result<(), String> {
    for (i, mock_input) in input_cells.iter().enumerate() {
        if mock_input.output.lock() != *sender_lock {
            return Err(format!(
                "Input {} isn't this account's coin, so the transaction was refused. The node \
                 may have reported it wrongly.",
                i
            ));
        }
        if !is_plain_or_dao(&mock_input.output, &mock_input.data) {
            return Err(format!(
                "Input {} carries a token or data, which this wallet never spends, so the \
                 transaction was refused. The node may have reported it as plain CKB.",
                i
            ));
        }
    }

    // Whoever owns the request collects the whole deposit, and this wallet
    // only makes one for the account that made the deposit.
    for cell in &summary.to {
        if let (CellKind::DaoWithdrawalRequest, Recipient::Other(address)) =
            (cell.kind, &cell.recipient)
        {
            return Err(format!(
                "The DAO withdrawal request of {} would belong to {}, not this account, so the \
                 transaction was refused. The node may have reported the deposit's owner wrongly.",
                ckb_amount(cell.shannons),
                address
            ));
        }
    }

    let size = tx.data().as_reader().serialized_size_in_block() as u64;
    let expected = fee_rate.saturating_mul(size).div_ceil(1000);
    if summary.fee > expected {
        return Err(format!(
            "Contradicting fee info: expected {} at {} shannons per 1000 bytes, but the \
             transaction gives {}. Refused: the node may have reported your coins' \
             amounts wrongly.",
            ckb_amount(expected),
            fee_rate,
            ckb_amount(summary.fee)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A summary paying `fee` shannons, sending 100 CKB to someone else.
    fn paying(fee: u64) -> TxSummary {
        TxSummary {
            from: "ckt1sender".to_string(),
            to: vec![CreatedCell {
                kind: CellKind::Plain,
                recipient: Recipient::Other("ckt1bob".to_string()),
                shannons: 100 * 100_000_000,
            }],
            fee,
            interest: 0,
        }
    }

    fn warnings(summary: &TxSummary) -> Vec<SummaryLine> {
        summary
            .lines_for("this account")
            .into_iter()
            .filter(|line| line.is_warning)
            .collect()
    }

    /// The summary should warn when the fee is more than 0.5 CKB, and not at
    /// 0.5 CKB or less.
    ///
    /// A fee is paid to miners and never comes back. A fee above 0.5 CKB is
    /// almost always a mistake, or a node that gave the wallet wrong amounts
    /// while the transaction was built, so the user must be told before going
    /// on. The warning names the fee, so it can't be read as a general one.
    #[test]
    fn summary_warns_when_the_fee_is_more_than_half_a_ckb() {
        assert!(warnings(&paying(50_000_000)).is_empty());

        let warned = warnings(&paying(50_000_001));

        assert_eq!(warned.len(), 1);
        assert!(
            warned[0].value.contains("0.50000001 CKB"),
            "{}",
            warned[0].value
        );
    }

    // ── pre_sign_check ──

    use ckb_sdk::constants::DAO_TYPE_HASH;
    use ckb_types::{
        bytes::Bytes,
        core::{ScriptHashType, TransactionBuilder},
        packed::{CellInput, CellOutput, OutPoint},
    };

    /// A lock script made of `fill`, standing for one account.
    fn lock(fill: u8) -> Script {
        Script::new_builder()
            .code_hash([fill; 32].pack())
            .hash_type(ScriptHashType::Type)
            .args(Bytes::from(vec![fill; 32]).pack())
            .build()
    }

    /// A 300 CKB coin of `owner`, with `type_script` and `data`.
    fn coin(owner: Script, type_script: Option<Script>, data: Vec<u8>) -> (CellOutput, Vec<u8>) {
        let output = CellOutput::new_builder()
            .capacity(300 * 100_000_000u64)
            .lock(owner)
            .type_(type_script.pack())
            .build();
        (output, data)
    }

    /// A transaction spending `coin`, sending 100 CKB to someone else with
    /// change back, and that coin as fetched for signing.
    fn spending(coin: (CellOutput, Vec<u8>)) -> (TransactionView, Vec<MockInput>) {
        let (output, data) = coin;
        let input = CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0);
        let tx = TransactionBuilder::default()
            .input(input.clone())
            .output(
                CellOutput::new_builder()
                    .capacity(100 * 100_000_000u64)
                    .lock(lock(2))
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .output(
                CellOutput::new_builder()
                    .capacity(199 * 100_000_000u64)
                    .lock(lock(1))
                    .build(),
            )
            .output_data(Bytes::new().pack())
            .witness(Bytes::from(vec![0u8; 100]).pack())
            .build();
        let input_cells = vec![MockInput {
            input,
            output,
            data: Bytes::from(data),
            header: None,
        }];
        (tx, input_cells)
    }

    /// The Nervos DAO's type script.
    fn dao() -> Script {
        Script::new_builder()
            .code_hash(DAO_TYPE_HASH.pack())
            .hash_type(ScriptHashType::Type)
            .build()
    }

    /// A built transaction should be refused when its fee is more than its
    /// fee rate gives for its size, and pass at exactly that.
    ///
    /// A node that lies about the coins while the wallet builds can leave the
    /// outputs too small, and the difference becomes fee: the transaction is
    /// still valid and the chain takes it. The fee rate is the user's own, so
    /// the fee it gives is the most they agreed to pay. 1234 shannons per
    /// 1000 bytes makes the rounding matter: the most allowed is rounded up.
    #[test]
    fn built_transaction_is_refused_when_its_fee_is_more_than_its_rate_gives() {
        let account = lock(1);
        let (tx, input_cells) = spending(coin(account.clone(), None, vec![]));
        let size = tx.data().as_reader().serialized_size_in_block() as u64;
        let most = (1234 * size).div_ceil(1000);
        let fee = |fee| TxSummary { fee, ..paying(0) };

        let at_most = pre_sign_check(&tx, &input_cells, &account, &fee(most), 1234);
        let over = pre_sign_check(&tx, &input_cells, &account, &fee(most + 1), 1234);

        assert_eq!(at_most, Ok(()));
        assert!(over.is_err());
    }

    /// A built transaction should be refused when it spends a coin that isn't
    /// the account's, or that carries a token or data; the account's plain
    /// and Nervos DAO coins pass.
    ///
    /// A node that hides a coin's token or data gets it spent as plain CKB,
    /// and the token or data is gone, with a normal fee. Only the coins
    /// fetched for signing, the ones the signature covers, show what is really
    /// spent.
    #[test]
    fn built_transaction_is_refused_when_it_spends_a_coin_it_should_not() {
        let account = lock(1);
        let token = Script::new_builder()
            .code_hash([9u8; 32].pack())
            .hash_type(ScriptHashType::Type)
            .build();
        let check = |coin| {
            let (tx, input_cells) = spending(coin);
            pre_sign_check(&tx, &input_cells, &account, &paying(0), 1000)
        };

        assert_eq!(check(coin(account.clone(), None, vec![])), Ok(()));
        assert_eq!(
            check(coin(account.clone(), Some(dao()), vec![0; 8])),
            Ok(())
        );
        assert!(
            check(coin(lock(3), None, vec![])).is_err(),
            "someone else's coin"
        );
        assert!(
            check(coin(account.clone(), Some(token), vec![1; 16])).is_err(),
            "a token"
        );
        assert!(
            check(coin(account.clone(), None, vec![1; 4])).is_err(),
            "data"
        );
    }

    /// A built transaction should be refused when it hands a DAO withdrawal
    /// request to someone else, and pass when the account keeps it.
    ///
    /// Whoever owns the request collects the whole deposit later. The wallet
    /// only ever moves a deposit on for the account that holds it, so another
    /// owner means the node lied while the transaction was built.
    #[test]
    fn built_transaction_is_refused_when_its_withdrawal_request_is_not_the_accounts() {
        let account = lock(1);
        let check = |owner: Script| {
            let (output, data) = coin(account.clone(), Some(dao()), vec![0; 8]);
            let input = CellInput::new(OutPoint::new([1u8; 32].pack(), 0), 0);
            let tx = TransactionBuilder::default()
                .input(input.clone())
                .output(output.clone().as_builder().lock(owner).build())
                .output_data(Bytes::from(7u64.to_le_bytes().to_vec()).pack())
                .build();
            let input_cells = vec![MockInput {
                input,
                output,
                data: Bytes::from(data),
                header: None,
            }];
            let summary = summarize_transaction(&tx, &input_cells, &[], &account, false).unwrap();
            pre_sign_check(&tx, &input_cells, &account, &summary, 1000)
        };

        assert_eq!(check(account.clone()), Ok(()));
        let err = check(lock(2)).unwrap_err();
        assert!(err.contains("withdrawal request"), "{err}");
    }
}

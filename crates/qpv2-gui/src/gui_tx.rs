//! The transaction in the review panel, and what comes next for it. The panel
//! (`ui/tx_review.rs`) and the code that signs and sends (`btn_handlers.rs`)
//! both ask it what comes next and what can be done, so they can't disagree.

use std::path::{Path, PathBuf};

use qpv2_core::types::PartiallySignedTx;

use crate::multisig_tx::{new_signers, read_multisig_file, write_multisig_file};

/// The buttons of the review panel that must be held: the ones that sign,
/// send or save the transaction. Each shows with "SIGN &" in front when this
/// wallet still has to sign first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldButton {
    /// Send it to the network.
    Submit,
    /// Save it where the user chooses.
    Download,
    /// Sign it into the file it was opened from, with no Save dialog.
    SignIntoItsFile,
}

/// What the transaction in the review panel still needs before it can be
/// sent. It decides which hold buttons the panel offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needs {
    /// This wallet's signature, which completes it: sign, then submit or
    /// save.
    OurSignature,
    /// This wallet's signature and other signers': sign, then pass it on.
    OurSignatureAndOthers,
    /// Nothing: it has all its signatures. Submit it, or download it if it
    /// has no file.
    Nothing,
    /// Only other signers' signatures: pass it on.
    OthersSignatures,
    /// Saving: it has signatures its file doesn't, because writing it back
    /// failed. Save it before anything else, or they are lost.
    Saving,
}

/// The transaction in the review panel, single-sig or multisig, just built or
/// opened from a file. A single-sig one is a 1-of-1, so all of them are
/// handled the same way.
#[derive(Debug, Clone)]
pub(crate) struct ReviewTx {
    /// The transaction, what it does, and the signatures it has so far.
    tx: PartiallySignedTx,
    /// The wallet to sign it with, or `None` if this wallet can't sign this
    /// kind of transaction at all.
    signing_wallet: Option<u32>,
    /// What it needs, saving aside. Kept, because finding out reads the
    /// wallet's accounts.
    needs: Needs,
    /// The file it was opened from, which signing and merging write back to.
    /// `None` for one just built.
    file: Option<PathBuf>,
    /// Whether it has signatures its file doesn't.
    unsaved: bool,
    /// Which signers this wallet just signed as: "S1, S3".
    signed_as: Option<String>,
    /// Why the last thing tried in the panel failed, shown there.
    problem: Option<String>,
}

impl ReviewTx {
    /// `file` is the one `tx` was opened from, or `None` for one just built.
    /// `wallet_id` is the open wallet, which signs on a Trezor if `on_trezor`.
    pub(crate) fn new(
        tx: PartiallySignedTx,
        file: Option<PathBuf>,
        wallet_id: u32,
        on_trezor: bool,
    ) -> Result<Self, String> {
        // A Trezor signs for its own single-sig accounts only.
        let can_sign_this_kind = tx.request().multisig_config().is_single_sig() || !on_trezor;
        let signing_wallet = can_sign_this_kind.then_some(wallet_id);
        let needs = needs_of(&tx, signing_wallet)?;
        Ok(ReviewTx {
            tx,
            signing_wallet,
            needs,
            file,
            unsaved: false,
            signed_as: None,
            problem: None,
        })
    }

    pub(crate) fn tx(&self) -> &PartiallySignedTx {
        &self.tx
    }

    pub(crate) fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    pub(crate) fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    pub(crate) fn signed_as(&self) -> Option<&str> {
        self.signed_as.as_deref()
    }

    pub(crate) fn is_single_sig(&self) -> bool {
        self.tx.request().multisig_config().is_single_sig()
    }

    pub(crate) fn needs(&self) -> Needs {
        if self.unsaved {
            Needs::Saving
        } else {
            self.needs
        }
    }

    pub(crate) fn needs_our_signature(&self) -> bool {
        matches!(
            self.needs(),
            Needs::OurSignature | Needs::OurSignatureAndOthers
        )
    }

    /// The hold buttons the panel offers for it now, first choice first. Where
    /// it needs this wallet's signature, each signs first.
    ///
    /// One opened from a file lives in that file: it is updated there, and
    /// never downloaded again. One just built has no file yet, so it can
    /// always be downloaded. Only one that has, or will then have, all its
    /// signatures can be submitted.
    pub(crate) fn hold_buttons(&self) -> &'static [HoldButton] {
        use HoldButton::{Download, SignIntoItsFile, Submit};
        let opened = self.file.is_some();
        match self.needs() {
            Needs::OurSignature if opened => &[Submit, SignIntoItsFile],
            Needs::OurSignature => &[Submit, Download],
            Needs::OurSignatureAndOthers if opened => &[SignIntoItsFile],
            Needs::OurSignatureAndOthers => &[Download],
            Needs::Nothing if opened => &[Submit],
            Needs::Nothing => &[Submit, Download],
            Needs::OthersSignatures if opened => &[],
            Needs::OthersSignatures => &[Download],
            // Saving comes first, with a button of its own.
            Needs::Saving => &[],
        }
    }

    /// Whether its file holds everything it has, so closing it loses nothing.
    pub(crate) fn is_safe_in_its_file(&self) -> bool {
        self.file.is_some() && !self.unsaved
    }

    /// Whether signatures from a file someone else signed can be added: it
    /// came from a file itself, and still lacks some.
    pub(crate) fn can_merge(&self) -> bool {
        self.is_safe_in_its_file() && !self.tx.is_complete()
    }

    /// Notes why the last thing tried failed, for the panel to show.
    pub(crate) fn set_problem(&mut self, problem: String) {
        tracing::error!("{}", problem);
        self.problem = Some(problem);
    }

    /// Takes this wallet's signatures from `signed`, the same transaction once
    /// signed, and brings its file up to date, if it has one. A different
    /// transaction is refused and changes nothing. If only the writing fails,
    /// the signatures are kept here, and it has to be saved first:
    /// `Needs::Saving`.
    pub(crate) fn add_our_signatures(&mut self, signed: PartiallySignedTx) -> Result<(), String> {
        let signed_as = new_signers(&self.tx, &signed);
        self.tx.merge(&signed)?;
        self.signed_as = Some(signed_as.clone());
        let updated = match &self.file {
            Some(file) => write_multisig_file(&mut self.tx, file),
            None => Ok(()),
        };
        self.unsaved = updated.is_err();
        // This wallet has now signed with every key of its that was needed,
        // so what comes next no longer depends on its keys.
        self.needs = needs_without_us(&self.tx);
        updated.map_err(|e| format!("Signed as {}, but it isn't saved: {}", signed_as, e))
    }

    /// Merge Signatures: adds the signatures in `signed_file`, the same
    /// transaction as someone else signed it, and writes it back to its own
    /// file. Returns how many it added. A file that is refused changes
    /// nothing; if only the writing fails, it has to be saved first:
    /// `Needs::Saving`.
    pub(crate) fn merge_signatures_from(&mut self, signed_file: &Path) -> Result<usize, String> {
        let not_merged = |e: String| format!("{} not merged: {}", signed_file.display(), e);
        let mut merged = self.tx.clone();
        let added = read_multisig_file(signed_file)
            .and_then(|other| merged.merge(&other))
            .map_err(not_merged)?;
        let written = match &self.file {
            Some(file) => write_multisig_file(&mut merged, file),
            None => Ok(()),
        };
        // After the write, which also takes in what others added to the file
        // meanwhile: those signatures count for what comes next too.
        self.needs = needs_of(&merged, self.signing_wallet)
            .map_err(|e| format!("This wallet's keys can't be read: {}", e))?;
        self.tx = merged;
        self.unsaved = written.is_err();
        written.map_err(|e| {
            format!(
                "Took {} signature(s) from {}. But it isn't saved: {}",
                added,
                signed_file.display(),
                e
            )
        })?;
        self.problem = None;
        Ok(added)
    }

    /// Notes that it was saved whole to `file`, which is its file from now on.
    pub(crate) fn set_saved_to(&mut self, file: PathBuf) {
        self.file = Some(file);
        self.unsaved = false;
        self.problem = None;
    }
}

/// What `tx` needs when this wallet signs with `signing_wallet`.
fn needs_of(tx: &PartiallySignedTx, signing_wallet: Option<u32>) -> Result<Needs, String> {
    let Some(wallet_id) = signing_wallet else {
        return Ok(needs_without_us(tx));
    };
    if !tx.can_sign(wallet_id)? {
        return Ok(needs_without_us(tx));
    }
    Ok(if tx.can_complete(wallet_id)? {
        Needs::OurSignature
    } else {
        Needs::OurSignatureAndOthers
    })
}

/// What `tx` needs when this wallet has nothing to sign.
fn needs_without_us(tx: &PartiallySignedTx) -> Needs {
    if tx.is_complete() {
        Needs::Nothing
    } else {
        Needs::OthersSignatures
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multisig_tx::tests::{
        multisig_tx, single_sig_tx, three_wallets, TestStore, TestWallet,
    };
    use crate::utils::tests::scratch_dir;

    /// Writes `tx` to a file called `name` in `dir`.
    fn write_tx(dir: &Path, name: &str, tx: &PartiallySignedTx) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, serde_json::to_vec(tx).unwrap()).unwrap();
        path
    }

    /// `tx` in the panel of `wallet`, a software wallet: just built, or
    /// opened from `file`.
    fn in_panel(tx: &PartiallySignedTx, file: Option<PathBuf>, wallet: &TestWallet) -> ReviewTx {
        ReviewTx::new(tx.clone(), file, wallet.id(), false).unwrap()
    }

    /// A wallet signs first exactly when one of its keys is still needed, and
    /// finishes the transaction exactly when its keys are enough.
    #[test]
    fn wallet_signs_first_exactly_when_its_key_is_still_needed() {
        let _store = TestStore::new();
        let wallets = three_wallets();
        let (s1, s2, s3) = (&wallets[0], &wallets[1], &wallets[2]);
        let outsider = TestWallet::new("Not a signer");
        let needs = |tx: &PartiallySignedTx, wallet| in_panel(tx, None, wallet).needs();

        // Any one key is enough.
        assert_eq!(
            needs(&multisig_tx(&wallets, 1, 100), s1),
            Needs::OurSignature
        );

        // Two are needed.
        let unsigned = multisig_tx(&wallets, 2, 100);
        assert_eq!(needs(&unsigned, s1), Needs::OurSignatureAndOthers);
        assert_eq!(needs(&unsigned, &outsider), Needs::OthersSignatures);
        let by_s2 = s2.sign(&unsigned);
        assert_eq!(needs(&by_s2, s1), Needs::OurSignature);
        // Its own signature is in already.
        assert_eq!(needs(&by_s2, s2), Needs::OthersSignatures);
        let complete = s3.sign(&by_s2);
        assert_eq!(needs(&complete, s1), Needs::Nothing);

        // A single-sig account's transaction is a 1-of-1.
        assert_eq!(needs(&single_sig_tx(s1), s1), Needs::OurSignature);
    }

    /// A Trezor signs for its own single-sig account, and never a multisig.
    #[test]
    fn trezor_wallet_signs_only_its_single_sig_transactions() {
        let _store = TestStore::new();
        let wallets = three_wallets();
        let on_trezor =
            |tx: PartiallySignedTx| ReviewTx::new(tx, None, wallets[0].id(), true).unwrap();

        let multisig = on_trezor(multisig_tx(&wallets, 1, 100));
        let single_sig = on_trezor(single_sig_tx(&wallets[0]));

        assert_eq!(multisig.needs(), Needs::OthersSignatures);
        assert_eq!(single_sig.needs(), Needs::OurSignature);
    }

    /// Each need offers only what fits it. Submitting takes every signature,
    /// now or once this wallet signs. One opened from a file is updated in
    /// that file and never downloaded again; one just built can always be
    /// downloaded.
    #[test]
    fn each_need_offers_only_what_fits_it() {
        let _store = TestStore::new();
        let wallets = three_wallets();
        let s1 = &wallets[0];
        let complete = s1.sign(&multisig_tx(&wallets, 1, 100));
        // The transaction, what it needs for S1, whether it can be submitted, and
        // whether S1 signs first.
        let cases = [
            (
                multisig_tx(&wallets, 1, 100),
                Needs::OurSignature,
                true,
                true,
            ),
            (
                multisig_tx(&wallets, 2, 100),
                Needs::OurSignatureAndOthers,
                false,
                true,
            ),
            (complete, Needs::Nothing, true, false),
            (
                s1.sign(&multisig_tx(&wallets, 2, 100)),
                Needs::OthersSignatures,
                false,
                false,
            ),
        ];
        for (tx, needs, submits, signs) in &cases {
            for opened in [true, false] {
                let file = opened.then(|| PathBuf::from("tx.json"));
                let review_tx = in_panel(tx, file, s1);
                assert_eq!(review_tx.needs(), *needs);
                let offers = |button| review_tx.hold_buttons().contains(&button);

                assert_eq!(offers(HoldButton::Submit), *submits, "{needs:?}");
                assert_eq!(
                    offers(HoldButton::SignIntoItsFile),
                    *signs && opened,
                    "{needs:?}"
                );
                assert_eq!(offers(HoldButton::Download), !opened, "{needs:?}");
                assert_eq!(review_tx.needs_our_signature(), *signs, "{needs:?}");
            }
        }
    }

    /// Once this wallet has signed, the transaction can be submitted if it
    /// has every signature, and otherwise waits for the others. One just
    /// built keeps its signature although it has no file yet.
    #[test]
    fn signing_moves_the_transaction_on() {
        let _store = TestStore::new();
        let wallets = three_wallets();
        let s1 = &wallets[0];
        // What S1 signs, and whether its signature completes it.
        let cases = [
            (multisig_tx(&wallets, 2, 100), false),
            (multisig_tx(&wallets, 1, 100), true),
            (single_sig_tx(s1), true),
        ];
        for (tx, completes) in &cases {
            let mut review_tx = in_panel(tx, None, s1);

            review_tx.add_our_signatures(s1.sign(tx)).unwrap();

            assert_eq!(review_tx.signed_as(), Some("S1"));
            assert!(review_tx.tx().has_signed(0));
            assert!(!review_tx.is_safe_in_its_file());
            let expected = if *completes {
                Needs::Nothing
            } else {
                Needs::OthersSignatures
            };
            assert_eq!(review_tx.needs(), expected);
            assert_eq!(review_tx.tx().finish().is_ok(), *completes);
        }
    }

    /// A signing answer for another transaction than the one on screen is
    /// refused, and changes nothing.
    #[test]
    fn answer_for_another_transaction_is_refused() {
        let _store = TestStore::new();
        let wallets = three_wallets();
        let s1 = &wallets[0];
        let mut review_tx = in_panel(&multisig_tx(&wallets, 2, 100), None, s1);
        let other = s1.sign(&multisig_tx(&wallets, 2, 200));

        assert!(review_tx.add_our_signatures(other).is_err());

        assert!(!review_tx.tx().has_signed(0));
        assert_eq!(review_tx.signed_as(), None);
        assert_eq!(review_tx.needs(), Needs::OurSignatureAndOthers);
    }

    /// Signatures merged from a file someone else signed count for what this
    /// wallet still has to do, and the transaction can be sent once it has them all.
    #[test]
    fn merged_signatures_move_the_transaction_on() {
        let _store = TestStore::new();
        let dir = scratch_dir("merged");
        let wallets = three_wallets();
        let (s1, s2, s3) = (&wallets[0], &wallets[1], &wallets[2]);
        let tx = multisig_tx(&wallets, 2, 100);
        let file = write_tx(&dir, "tx.json", &tx);
        let by_s2 = write_tx(&dir, "by-s2.json", &s2.sign(&tx));
        let by_s3 = write_tx(&dir, "by-s3.json", &s3.sign(&tx));
        let mut review_tx = in_panel(&tx, Some(file.clone()), s1);
        assert_eq!(review_tx.needs(), Needs::OurSignatureAndOthers);

        assert_eq!(review_tx.merge_signatures_from(&by_s2), Ok(1));
        assert_eq!(review_tx.needs(), Needs::OurSignature);

        assert_eq!(review_tx.merge_signatures_from(&by_s3), Ok(1));
        assert_eq!(review_tx.needs(), Needs::Nothing);
        assert!(read_multisig_file(&file).unwrap().is_complete());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Someone may sign the file while it is open here. Merging another
    /// signer's signatures takes theirs in too, and what comes next counts
    /// both: this wallet isn't asked to sign what is complete by then.
    #[test]
    fn merging_counts_what_others_added_to_the_file_meanwhile() {
        let _store = TestStore::new();
        let dir = scratch_dir("meanwhile");
        let wallets = three_wallets();
        let (s1, s2, s3) = (&wallets[0], &wallets[1], &wallets[2]);
        let tx = multisig_tx(&wallets, 2, 100);
        let file = write_tx(&dir, "tx.json", &tx);
        let by_s2 = write_tx(&dir, "by-s2.json", &s2.sign(&tx));
        let mut review_tx = in_panel(&tx, Some(file.clone()), s1);
        write_tx(&dir, "tx.json", &s3.sign(&tx));

        review_tx.merge_signatures_from(&by_s2).unwrap();

        assert_eq!(review_tx.needs(), Needs::Nothing);
        let on_disk = read_multisig_file(&file).unwrap();
        assert!(on_disk.has_signed(1) && on_disk.has_signed(2));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// When its file can't be written, the transaction must be saved before
    /// anything else, and closing it isn't safe. Saved elsewhere, it goes on
    /// from where it was. Both after merging signatures and after signing.
    #[test]
    fn transaction_whose_file_cannot_be_written_must_be_saved_first() {
        let _store = TestStore::new();
        let dir = scratch_dir("save-first");
        let wallets = three_wallets();
        let (s1, s2) = (&wallets[0], &wallets[1]);
        let tx = multisig_tx(&wallets, 3, 100);
        let by_s2 = write_tx(&dir, "by-s2.json", &s2.sign(&tx));
        // A folder that isn't there, so the write fails.
        let gone = dir.join("gone").join("tx.json");
        let opened = in_panel(&tx, Some(gone), s1);
        assert!(opened.is_safe_in_its_file());

        let mut merged = opened.clone();
        assert!(merged.merge_signatures_from(&by_s2).is_err());
        let mut signed = opened;
        assert!(signed.add_our_signatures(s1.sign(&tx)).is_err());

        // Who signed, and what comes next once it is saved.
        let cases = [
            (merged, 1, Needs::OurSignatureAndOthers),
            (signed, 0, Needs::OthersSignatures),
        ];
        for (mut review_tx, signer, then) in cases {
            assert_eq!(review_tx.needs(), Needs::Saving);
            assert!(review_tx.hold_buttons().is_empty());
            assert!(!review_tx.is_safe_in_its_file());
            assert!(!review_tx.can_merge());
            assert!(review_tx.tx().has_signed(signer));

            review_tx.set_saved_to(dir.join("tx.json"));
            assert_eq!(review_tx.needs(), then);
            assert!(review_tx.is_safe_in_its_file());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Signing an opened file writes the signature into it, and says who
    /// signed. Another signer may sign the same file, in a shared folder,
    /// while it is open here: their signature is kept, in the file and in the
    /// transaction on screen, which moves on with it.
    #[test]
    fn signing_writes_into_the_file_and_keeps_what_is_new_there() {
        let _store = TestStore::new();
        let dir = scratch_dir("sign-into");
        let wallets = three_wallets();
        let (s1, s3) = (&wallets[0], &wallets[2]);
        let tx = multisig_tx(&wallets, 2, 100);
        let file = write_tx(&dir, "tx.json", &tx);
        let mut review_tx = in_panel(&tx, Some(file.clone()), s3);
        write_tx(&dir, "tx.json", &s1.sign(&tx));

        review_tx.add_our_signatures(s3.sign(&tx)).unwrap();

        assert_eq!(review_tx.signed_as(), Some("S3"));
        assert_eq!(review_tx.needs(), Needs::Nothing);
        assert!(review_tx.tx().has_signed(0));
        let on_disk = read_multisig_file(&file).unwrap();
        assert!(on_disk.has_signed(0) && on_disk.has_signed(2));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file that now holds another transaction, or something that isn't
    /// one, is never overwritten: it is left exactly as it is, and the
    /// signature just made or merged stays with the transaction on screen, to
    /// be saved elsewhere.
    #[test]
    fn file_that_became_something_else_is_never_overwritten() {
        let _store = TestStore::new();
        let dir = scratch_dir("became-else");
        let wallets = three_wallets();
        let (s1, s2) = (&wallets[0], &wallets[1]);
        let tx = multisig_tx(&wallets, 2, 100);
        let by_s2 = write_tx(&dir, "by-s2.json", &s2.sign(&tx));
        let another = serde_json::to_vec(&multisig_tx(&wallets, 2, 99)).unwrap();

        for content in [another, b"not a transaction".to_vec()] {
            let file = dir.join("tx.json");
            std::fs::write(&file, &content).unwrap();
            let opened = in_panel(&tx, Some(file.clone()), s1);

            let mut merged = opened.clone();
            assert!(merged.merge_signatures_from(&by_s2).is_err());
            assert!(merged.tx().has_signed(1));
            assert_eq!(merged.needs(), Needs::Saving);

            let mut signed = opened;
            assert!(signed.add_our_signatures(s1.sign(&tx)).is_err());
            assert!(signed.tx().has_signed(0));
            assert_eq!(signed.needs(), Needs::Saving);

            assert_eq!(std::fs::read(&file).unwrap(), content);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file deleted while it was open is written again, with the signature.
    #[test]
    fn file_that_is_gone_is_written_again() {
        let _store = TestStore::new();
        let dir = scratch_dir("gone");
        let wallets = three_wallets();
        let s1 = &wallets[0];
        let tx = multisig_tx(&wallets, 2, 100);
        let file = dir.join("tx.json");
        let mut review_tx = in_panel(&tx, Some(file.clone()), s1);

        review_tx.add_our_signatures(s1.sign(&tx)).unwrap();

        assert!(read_multisig_file(&file).unwrap().has_signed(0));
        assert!(review_tx.is_safe_in_its_file());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

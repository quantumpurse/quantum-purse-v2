//! The review panel: every transaction stops here before it is signed, and
//! before it is sent, single-sig or multisig, just built or opened from a
//! file. It shows what the transaction does, read from the transaction itself,
//! and the buttons that fit it. The wallet unlocks only once the user chooses
//! to sign here, so nothing is signed unread. The logic is in `btn_handlers.rs`.

use eframe::egui;
use qpv2_core::types::PartiallySignedTx;

use super::utils::{
    accent_button, detail_field, ghost_button, hold_styled_button, paint_hold_fill,
};
use crate::gui_tx::{HoldButton, Needs, ReviewTx};
use crate::multisig_tx::network_name;
use crate::types::{display_font, Screen, Status, TransactionStatus};
use crate::App;

/// How long the hold buttons must be held, so a click meant for something
/// else, such as the second click of a double-click, can't set one off.
const REVIEW_HOLD_SECS: f64 = 1.0;

/// Who has signed, as "2 of 3 needed (S1, S3)", and what's still needed, as
/// "S1, and 1 more of S3, S4", or `None` once it's complete. The same words
/// as `qp multisig show`.
fn signing_status(tx: &PartiallySignedTx) -> (String, Option<String>) {
    let config = tx.request().multisig_config();
    let threshold = usize::from(config.threshold());
    let required = usize::from(config.required_first_n());
    let signers = config.signers().len();
    let label = |i: usize| format!("S{}", i + 1);
    let signed: Vec<String> = (0..signers)
        .filter(|&i| tx.has_signed(i))
        .map(label)
        .collect();
    let have = if signed.is_empty() {
        format!("0 of {} needed", threshold)
    } else {
        format!(
            "{} of {} needed ({})",
            signed.len(),
            threshold,
            signed.join(", ")
        )
    };
    if tx.is_complete() {
        return (have, None);
    }

    let mut missing: Vec<String> = (0..required)
        .filter(|&i| !tx.has_signed(i))
        .map(label)
        .collect();
    let others_signed = (required..signers).filter(|&i| tx.has_signed(i)).count();
    let others_missing = threshold
        .saturating_sub(required)
        .saturating_sub(others_signed);
    if others_missing > 0 {
        // Only those who haven't signed: someone who has can't help again.
        let not_yet_signed: Vec<String> = (required..signers)
            .filter(|&i| !tx.has_signed(i))
            .map(label)
            .collect();
        missing.push(format!(
            "{} more of {}",
            others_missing,
            not_yet_signed.join(", ")
        ));
    }
    (have, Some(missing.join(", and ")))
}

/// What to tell the user above the details. Signing an opened file changes
/// that file, so it is named.
fn intro(review_tx: &ReviewTx) -> String {
    let file = review_tx
        .file()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy());
    match (review_tx.needs(), file) {
        (Needs::OurSignature, Some(file)) => format!(
            "Check what it does. This wallet can complete it: sign it and submit it to the \
             network now, or only add your signature to {}, the file you opened.",
            file
        ),
        (Needs::OurSignature, None) => {
            "Check what it does, then sign it and submit it to the network now, or sign and \
             download it to send later."
                .to_string()
        }
        (Needs::OurSignatureAndOthers, Some(file)) => format!(
            "Check what it does. Signing adds your signature to {}, the file you opened. Then \
             send it on to the other signers.",
            file
        ),
        (Needs::OurSignatureAndOthers, None) => {
            "Check what it does, then sign it with this wallet's keys and download the file for \
             the other signers."
                .to_string()
        }
        (Needs::Nothing, None) => {
            "It is signed, not sent. Submit it to the network now, or download it to send later."
                .to_string()
        }
        (Needs::Nothing, Some(_)) => {
            "It has all its signatures. Check what it does, then submit it to the network."
                .to_string()
        }
        (Needs::OthersSignatures, Some(_)) => {
            "Nothing for this wallet to sign. Send the file to the other signers. If they send \
             back a signed file, use Merge Signatures to add theirs."
                .to_string()
        }
        (Needs::OthersSignatures, None) => {
            "This wallet has nothing to sign here; other signers still have to. Check what it \
             does, then download the file and send it to them."
                .to_string()
        }
        (Needs::Saving, _) => {
            "It has signatures its file doesn't. Save it before anything else, or they are lost."
                .to_string()
        }
    }
}

/// The label of `button`. It says so when the wallet signs first.
fn button_label(button: HoldButton, signs_first: bool) -> &'static str {
    match (button, signs_first) {
        (HoldButton::Submit, true) => "SIGN & SUBMIT",
        (HoldButton::Submit, false) => "SUBMIT",
        (HoldButton::Download, true) => "SIGN & DOWNLOAD",
        (HoldButton::Download, false) => "DOWNLOAD",
        (HoldButton::SignIntoItsFile, _) => "SIGN & UPDATE FILE",
    }
}

/// What the user did in the panel this frame, done once it's drawn.
enum Choice {
    Hold(HoldButton),
    Merge,
    SaveFile,
    Close,
}

impl App {
    /// Shows the review panel while a transaction waits for the user. Only on
    /// the open wallet: behind the cover it waits, unseen.
    pub(crate) fn show_tx_review(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Unlocked {
            return;
        }
        let TransactionStatus::InReview {
            flow,
            tx: review_tx,
        } = &self.tx_status
        else {
            return;
        };
        let title = format!("REVIEW {}", flow.label());
        let colors = self.colors;
        let save_first = review_tx.needs() == Needs::Saving;
        let safe_in_its_file = review_tx.is_safe_in_its_file();
        let mut choice = None;
        let mut released_early = false;

        // A click outside the panel, or Escape, closes it: nothing is sent.
        // Not while it has signatures its file doesn't, which closing loses.
        let screen_rect = ctx.input(|i| i.viewport_rect());
        let backdrop = egui::Area::new(egui::Id::new("tx_review_backdrop"))
            .fixed_pos(screen_rect.min)
            .order(egui::Order::Middle);
        // Keeps the keyboard in the dialog, as egui's `Modal` does: Tab would
        // otherwise reach the controls behind it, and Enter press them unseen.
        ctx.memory_mut(|mem| mem.set_modal_layer(backdrop.layer()));
        let backdrop_clicked = backdrop
            .show(ctx, |ui| {
                // `CLICK`, not `click()`: the backdrop takes mouse clicks but
                // never keyboard focus, so Enter can't press it unseen.
                let (rect, response) =
                    ui.allocate_exact_size(screen_rect.size(), egui::Sense::CLICK);
                ui.painter().rect_filled(
                    rect,
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, 180),
                );
                response.clicked()
            })
            .inner;
        let left = backdrop_clicked || ctx.input(|i| i.key_pressed(egui::Key::Escape));
        if left && !save_first {
            choice = Some(Choice::Close);
        }

        let modal_width = 520.0;
        let modal_pos = egui::pos2(
            (screen_rect.width() - modal_width) / 2.0,
            screen_rect.height() * 0.12,
        );
        egui::Area::new(egui::Id::new("tx_review_area"))
            .fixed_pos(modal_pos)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(colors.surface)
                    .stroke(egui::Stroke::new(1.0, colors.border2))
                    .inner_margin(egui::Margin::symmetric(24, 20))
                    .show(ui, |ui| {
                        ui.set_width(modal_width);

                        ui.label(
                            egui::RichText::new(title)
                                .font(display_font(16.0))
                                .color(colors.text),
                        );
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(intro(review_tx))
                                .size(11.0)
                                .color(colors.text_muted),
                        );
                        ui.add_space(14.0);

                        egui::Frame::new()
                            .stroke(egui::Stroke::new(1.0, colors.border))
                            .inner_margin(10.0)
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                // Scrolls, so a transaction with many outputs
                                // can't push the buttons off the window.
                                egui::ScrollArea::vertical()
                                    .max_height(screen_rect.height() * 0.45)
                                    .show(ui, |ui| self.draw_review_details(ui, review_tx));
                            });
                        self.draw_review_status(ui, review_tx);
                        ui.add_space(16.0);

                        let size = egui::vec2(120.0, 30.0);
                        ui.horizontal(|ui| {
                            // Says so when closing loses something.
                            let close = if safe_in_its_file { "Close" } else { "Discard" };
                            if ui.add(ghost_button(&colors, close, size)).clicked() {
                                choice = Some(Choice::Close);
                            }
                            if review_tx.can_merge() {
                                let merge = ghost_button(&colors, "Merge Signatures", size);
                                if ui.add(merge).clicked() {
                                    choice = Some(Choice::Merge);
                                }
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if save_first
                                        && ui
                                            .add(accent_button(&colors, "SAVE FILE", size))
                                            .clicked()
                                    {
                                        choice = Some(Choice::SaveFile);
                                    }
                                    // From the right.
                                    let signs_first = review_tx.needs_our_signature();
                                    for button in review_tx.hold_buttons() {
                                        let label = button_label(*button, signs_first);
                                        let hold = hold_styled_button(
                                            ui,
                                            egui::Id::new(("tx-review-hold", label)),
                                            accent_button(&colors, label, size),
                                            REVIEW_HOLD_SECS,
                                            None,
                                        );
                                        // The button is solid, so its progress
                                        // shows in the background's color.
                                        paint_hold_fill(ui, &hold, colors.bg);
                                        if hold.fired {
                                            choice = Some(Choice::Hold(*button));
                                        }
                                        released_early |= hold.released_early;
                                    }
                                },
                            );
                        });
                    });
            });

        match choice {
            Some(Choice::Hold(button)) => self.handler_hold_button(button),
            Some(Choice::Merge) => self.handler_merge_signatures(),
            Some(Choice::SaveFile) => self.handler_save_unsaved_review(),
            // The form it came from stays filled in, to change and try again.
            Some(Choice::Close) => {
                let msg = if safe_in_its_file {
                    "Closed. Nothing was sent."
                } else {
                    "Transaction discarded. Nothing was sent."
                };
                tracing::info!("{}", msg);
                self.tx_status = TransactionStatus::Idle;
                self.status = Status::Info(msg.to_string());
            }
            None => {}
        }
        // Nothing else says these buttons have to be held, so someone who
        // only clicked one is told.
        if released_early {
            self.status = Status::Info("Hold the button to confirm.".to_string());
        }
    }

    /// What the transaction does, decoded from the transaction itself, and for
    /// a multisig, its rules and its file.
    fn draw_review_details(&self, ui: &mut egui::Ui, review_tx: &ReviewTx) {
        let request = review_tx.tx().request();
        let config = request.multisig_config();
        let single_sig = config.is_single_sig();
        let account = if single_sig {
            "this account"
        } else {
            "this multisig"
        };
        for line in &request.summary().lines_for(account) {
            detail_field(
                ui,
                &self.colors,
                &line.label.to_uppercase(),
                &line.value,
                line.is_warning,
            );
        }
        if single_sig {
            return;
        }
        let threshold = format!("{}-of-{}", config.threshold(), config.signers().len());
        detail_field(ui, &self.colors, "THRESHOLD", &threshold, false);
        if config.required_first_n() > 0 {
            let required: Vec<String> = (1..=config.required_first_n())
                .map(|i| format!("S{}", i))
                .collect();
            detail_field(
                ui,
                &self.colors,
                "MUST ALWAYS SIGN",
                &required.join(", "),
                false,
            );
        }
        if let Some(file) = review_tx.file() {
            let network = network_name(request.is_mainnet());
            detail_field(ui, &self.colors, "NETWORK", network, false);
            let file = file.display().to_string();
            let unsaved = review_tx.needs() == Needs::Saving;
            detail_field(ui, &self.colors, "FILE", &file, unsaved);
        }
    }

    /// Who has signed a multisig still missing signatures, and why the last
    /// thing tried here failed.
    fn draw_review_status(&self, ui: &mut egui::Ui, review_tx: &ReviewTx) {
        let line = |ui: &mut egui::Ui, text: String, color: egui::Color32| {
            ui.label(egui::RichText::new(text).size(11.5).color(color));
        };
        if !review_tx.is_single_sig() && !review_tx.tx().is_complete() {
            ui.add_space(10.0);
            let (have, missing) = signing_status(review_tx.tx());
            line(ui, format!("Signed: {}.", have), self.colors.text);
            if let Some(missing) = missing {
                line(
                    ui,
                    format!("Still needed: {}.", missing),
                    self.colors.text_muted,
                );
            }
            if self.is_trezor_wallet() {
                line(
                    ui,
                    "A Trezor can't sign a multisig transaction yet; sign with another wallet."
                        .to_string(),
                    self.colors.text_muted,
                );
            }
        }
        if let Some(problem) = review_tx.problem() {
            ui.add_space(10.0);
            line(ui, problem.to_string(), self.colors.danger);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A button says it signs exactly when holding it will unlock the wallet
    /// and sign.
    #[test]
    fn button_says_sign_exactly_when_the_wallet_signs_first() {
        for button in [HoldButton::Submit, HoldButton::Download] {
            assert!(button_label(button, true).starts_with("SIGN"));
            assert!(!button_label(button, false).starts_with("SIGN"));
        }
        // Only offered for a transaction this wallet still has to sign.
        assert!(button_label(HoldButton::SignIntoItsFile, true).starts_with("SIGN"));
    }
}

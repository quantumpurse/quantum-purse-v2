//! The review dialog every signed transaction stops at, on the screen it was
//! made on: what it does, read from the transaction itself, then what to do
//! with it. A transaction ready to send offers BROADCAST, DOWNLOAD or
//! DISCARD; a multisig one other signers still have to sign offers SAVE FILE
//! or DISCARD. Signing never sends on its own, so a slip of the hand can't
//! move coins.

use std::time::Duration;

use eframe::egui;

use super::multisig_tx_review::{detail_field, signing_status};
use super::utils::{accent_button, ghost_button};
use crate::types::{display_font, label_font, ReviewTx, Screen, TransactionStatus};
use crate::App;

/// How long BROADCAST stays disabled once the dialog opens, so a click meant
/// for something else, such as the second click of a double-click, can't
/// land on it.
const BROADCAST_ARM_DELAY: Duration = Duration::from_secs(1);

/// What the user chose in the dialog this frame.
enum Choice {
    Broadcast,
    Download,
    SaveFile,
    Discard,
}

impl App {
    /// Shows the review dialog while a signed transaction waits for the user.
    /// Only on the open wallet: behind the cover it waits, unseen.
    pub(crate) fn show_tx_review(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Unlocked {
            return;
        }
        // For a multisig transaction other signers still have to sign:
        // whether this wallet signed it at all (its keys may not be needed),
        // then who has signed and who's still needed.
        let (kind, summary, since, needs_signatures) = match &self.tx_status {
            TransactionStatus::Signed {
                kind,
                tx,
                summary,
                since,
            } => {
                let needs_signatures = match tx {
                    ReviewTx::Ready(_) => None,
                    ReviewTx::NeedsSignatures(tx) => {
                        Some((!tx.signatures().is_empty(), signing_status(tx)))
                    }
                };
                (*kind, summary.clone(), *since, needs_signatures)
            }
            _ => return,
        };
        let colors = self.colors;
        let mut choice = None;

        // A click outside the dialog, or Escape, drops the transaction:
        // nothing is sent.
        let screen_rect = ctx.input(|i| i.viewport_rect());
        let backdrop_clicked = egui::Area::new(egui::Id::new("signed_tx_backdrop"))
            .fixed_pos(screen_rect.min)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let (rect, response) =
                    ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, 180),
                );
                response.clicked()
            })
            .inner;
        if backdrop_clicked || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            choice = Some(Choice::Discard);
        }

        let waited = since.elapsed();
        let armed = waited >= BROADCAST_ARM_DELAY;
        if !armed && needs_signatures.is_none() {
            ctx.request_repaint_after(BROADCAST_ARM_DELAY - waited);
        }

        let (title, intro) = match &needs_signatures {
            None => (
                format!("CONFIRM {}", kind.label()),
                "Signed, not sent. Check what it does, then broadcast it to the network now, \
                 or download it to send later.",
            ),
            Some((true, _)) => (
                format!("REVIEW {}", kind.label()),
                "Signed with this wallet's keys, not sent: other signers still need to sign. \
                 Check what it does, then save the file and send it to them.",
            ),
            Some((false, _)) => (
                format!("REVIEW {}", kind.label()),
                "Not signed: this wallet's keys aren't needed, so the other signers sign it. \
                 Check what it does, then save the file and send it to them.",
            ),
        };

        let modal_width = 520.0;
        let modal_pos = egui::pos2(
            (screen_rect.width() - modal_width) / 2.0,
            screen_rect.height() * 0.12,
        );
        egui::Area::new(egui::Id::new("signed_tx_area"))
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
                            egui::RichText::new(intro)
                                .size(11.0)
                                .color(colors.text_muted),
                        );
                        ui.add_space(14.0);

                        egui::Frame::new()
                            .stroke(egui::Stroke::new(1.0, colors.border))
                            .inner_margin(10.0)
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new("TRANSACTION DETAILS")
                                        .font(label_font(9.5))
                                        .color(colors.text_muted),
                                );
                                ui.add_space(8.0);
                                // Scrolls, so a transaction with many outputs
                                // can't push the buttons off the window.
                                egui::ScrollArea::vertical()
                                    .max_height(screen_rect.height() * 0.45)
                                    .show(ui, |ui| {
                                        // Decoded from the signed transaction
                                        // itself, not taken from the form it
                                        // was made from.
                                        for line in &summary {
                                            detail_field(
                                                ui,
                                                &colors,
                                                &line.label.to_uppercase(),
                                                &line.value,
                                                line.is_warning,
                                            );
                                        }
                                    });
                            });

                        if let Some((_, (have, missing))) = &needs_signatures {
                            ui.add_space(10.0);
                            ui.label(
                                egui::RichText::new(format!("Signed: {}.", have))
                                    .size(11.5)
                                    .color(colors.text),
                            );
                            if let Some(missing) = missing {
                                ui.label(
                                    egui::RichText::new(format!("Still needed: {}.", missing))
                                        .size(11.5)
                                        .color(colors.text_muted),
                                );
                            }
                        }
                        ui.add_space(16.0);

                        let size = egui::vec2(120.0, 30.0);
                        ui.horizontal(|ui| {
                            if ui.add(ghost_button(&colors, "Discard", size)).clicked() {
                                choice = Some(Choice::Discard);
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| match needs_signatures {
                                    None => {
                                        if ui
                                            .add_enabled(
                                                armed,
                                                accent_button(&colors, "Broadcast", size),
                                            )
                                            .clicked()
                                        {
                                            choice = Some(Choice::Broadcast);
                                        }
                                        if ui.add(ghost_button(&colors, "Download", size)).clicked()
                                        {
                                            choice = Some(Choice::Download);
                                        }
                                    }
                                    Some(_) => {
                                        if ui
                                            .add(accent_button(&colors, "Save File", size))
                                            .clicked()
                                        {
                                            choice = Some(Choice::SaveFile);
                                        }
                                    }
                                },
                            );
                        });
                    });
            });

        match choice {
            Some(Choice::Broadcast) => self.broadcast_signed(),
            Some(Choice::Download) => self.download_signed_for_broadcast(),
            Some(Choice::SaveFile) => self.download_multisigned_step(),
            Some(Choice::Discard) => self.discard_signed(),
            None => {}
        }
    }
}

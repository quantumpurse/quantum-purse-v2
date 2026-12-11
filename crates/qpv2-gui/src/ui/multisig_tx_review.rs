//! The Multisig tab's panel for a multisig transaction file: the file its
//! signers pass around, which any of them opens, reads, signs, merges, saves
//! and, once it has enough signatures, finishes into the review dialog to
//! send. The logic is in `multisig_tx.rs`.

use eframe::egui;
use qpv2_core::types::{AuthMethod, PartiallySignedTx, SummaryLine};

use crate::types::{label_font, AppColors, TransactionKind, TransactionStatus};
use crate::ui::utils::{
    fido2_waiting_line, ghost_button, panel_frame, section_header, SectionCounter,
};
use crate::App;

/// Tiny uppercase label above a wrapped mono value — used for long
/// addresses that don't fit a label/value row. A warning is drawn in red.
pub(super) fn detail_field(
    ui: &mut egui::Ui,
    colors: &AppColors,
    label: &str,
    value: &str,
    is_warning: bool,
) {
    let (label_color, value_color) = if is_warning {
        (colors.danger, colors.danger)
    } else {
        (colors.text_muted, colors.text)
    };
    ui.label(
        egui::RichText::new(label)
            .font(label_font(9.0))
            .color(label_color),
    );
    ui.label(egui::RichText::new(value).size(11.0).color(value_color));
    ui.add_space(6.0);
}

/// What the user chose in the panel this frame, done once it's drawn.
enum Action {
    Open,
    Sign,
    Merge,
    SaveAs,
    Send,
    Close,
}

/// What the panel shows of the open transaction, taken before drawing so
/// the drawing doesn't hold it borrowed.
struct Shown {
    summary: Vec<SummaryLine>,
    threshold: usize,
    signers: usize,
    required: usize,
    /// Who has signed, and what's still needed: see `signing_status`.
    status: (String, Option<String>),
    complete: bool,
    /// Whether this wallet holds a key still needed, or why that couldn't be
    /// checked.
    can_sign: Result<bool, String>,
    unsaved: bool,
    file: String,
    /// The file's network, and whether it's the one the app is on now.
    network: &'static str,
    on_app_network: bool,
}

/// Who has signed, as "2 of 3 needed (S1, S3)", and what's still needed, as
/// "S1, and 1 more of S3, S4", or `None` once it's complete. The same words
/// as `qp multisig show`, here and in the review dialog.
pub(super) fn signing_status(tx: &PartiallySignedTx) -> (String, Option<String>) {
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

impl App {
    /// The multisig transaction panel: with nothing open, a way to open a
    /// file; with a transaction open, what it does, who has signed, and what
    /// can be done with it next.
    pub(crate) fn show_multisig_tx_review(&mut self, ui: &mut egui::Ui, sec: &mut SectionCounter) {
        ui.add_space(16.0);
        let code = sec.next_code();
        // While a security key signs, the open transaction mustn't change
        // under it.
        let device_busy = self.fido2_operation_in_flight();
        let sending = self.active_tx_kind == Some(TransactionKind::Multisig)
            && !matches!(
                self.tx_status,
                TransactionStatus::Idle
                    | TransactionStatus::Success(_)
                    | TransactionStatus::Error(_)
            );
        let idle = matches!(self.tx_status, TransactionStatus::Idle);
        let on_trezor = matches!(self.auth_method, Some(AuthMethod::Trezor { .. }));
        let app_is_mainnet = self.qp_client.is_mainnet();
        let shown = self.open_multisig_tx.as_ref().map(|open| {
            let is_mainnet = open.tx.request().is_mainnet();
            let config = open.tx.request().multisig_config();
            let signers = config.signers().len();
            Shown {
                summary: open.tx.request().summary().lines_for("this multisig"),
                threshold: usize::from(config.threshold()),
                signers,
                required: usize::from(config.required_first_n()),
                status: signing_status(&open.tx),
                complete: open.tx.is_complete(),
                can_sign: open.can_sign.clone(),
                unsaved: open.unsaved,
                file: open.path.display().to_string(),
                network: if is_mainnet { "mainnet" } else { "testnet" },
                on_app_network: is_mainnet == app_is_mainnet,
            }
        });
        let mut action = None;

        panel_frame(&self.colors).show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_header(ui, &self.colors, &code, "Multisig Transaction");
            ui.add_space(4.0);

            let Some(shown) = shown else {
                ui.label(
                    egui::RichText::new(
                        "Open a multisig transaction file, one you saved or one someone sent \
                         you, to read it, sign it, merge in others' signatures, or send it.",
                    )
                    .size(11.0)
                    .color(self.colors.text_muted),
                );
                ui.add_space(8.0);
                let open = ghost_button(&self.colors, "Open File", egui::vec2(130.0, 26.0));
                if ui.add_enabled(!device_busy, open).clicked() {
                    action = Some(Action::Open);
                }
                return;
            };

            // ── The file ──
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("FILE")
                        .font(label_font(9.5))
                        .color(self.colors.text_muted),
                );
                let (file, color) = if shown.unsaved {
                    (
                        format!("{} (has signatures not saved to it)", shown.file),
                        self.colors.warn,
                    )
                } else {
                    (shown.file.clone(), self.colors.text)
                };
                ui.label(egui::RichText::new(file).size(11.5).color(color));
            });
            // The app's network can change while the file is open, so it's
            // shown, and nothing that moves coins is offered off it.
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("NETWORK")
                        .font(label_font(9.5))
                        .color(self.colors.text_muted),
                );
                let (network, color) = if shown.on_app_network {
                    (shown.network.to_string(), self.colors.text)
                } else {
                    (
                        format!(
                            "{} (the app is on another network: switch it back to sign or send)",
                            shown.network
                        ),
                        self.colors.danger,
                    )
                };
                ui.label(egui::RichText::new(network).size(11.5).color(color));
            });
            ui.add_space(10.0);

            // ── What it does, decoded from the transaction itself, and its
            // signing rules ──
            egui::Frame::new()
                .stroke(egui::Stroke::new(1.0, self.colors.border))
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("TRANSACTION DETAILS")
                            .font(label_font(9.5))
                            .color(self.colors.text_muted),
                    );
                    ui.add_space(8.0);
                    for line in &shown.summary {
                        detail_field(
                            ui,
                            &self.colors,
                            &line.label.to_uppercase(),
                            &line.value,
                            line.is_warning,
                        );
                    }
                    detail_field(
                        ui,
                        &self.colors,
                        "THRESHOLD",
                        &format!("{}-of-{}", shown.threshold, shown.signers),
                        false,
                    );
                    if shown.required > 0 {
                        let required: Vec<String> =
                            (1..=shown.required).map(|i| format!("S{}", i)).collect();
                        detail_field(
                            ui,
                            &self.colors,
                            "MUST ALWAYS SIGN",
                            &required.join(", "),
                            false,
                        );
                    }
                });
            ui.add_space(10.0);

            // ── Who has signed, and what's still needed ──
            let (have, missing) = shown.status.clone();
            ui.label(
                egui::RichText::new(format!("Signed: {}.", have))
                    .size(11.5)
                    .color(self.colors.text),
            );
            match missing {
                Some(missing) => ui.label(
                    egui::RichText::new(format!("Still needed: {}.", missing))
                        .size(11.5)
                        .color(self.colors.text_muted),
                ),
                None => ui.label(
                    egui::RichText::new("Complete: ready to send.")
                        .size(11.5)
                        .color(self.colors.accent2),
                ),
            };
            ui.add_space(10.0);

            // ── What can be done next ──
            let size = egui::vec2(120.0, 28.0);
            ui.horizontal_wrapped(|ui| {
                let sign = ghost_button(&self.colors, "Sign", size);
                let sign_enabled = shown.can_sign == Ok(true)
                    && shown.on_app_network
                    && !shown.complete
                    && !device_busy
                    && !sending
                    && !on_trezor;
                if ui.add_enabled(sign_enabled, sign).clicked() {
                    action = Some(Action::Sign);
                }
                let merge = ghost_button(&self.colors, "Merge a Copy", size);
                let can_merge = shown.on_app_network && !device_busy && !sending;
                if ui.add_enabled(can_merge, merge).clicked() {
                    action = Some(Action::Merge);
                }
                let save = ghost_button(&self.colors, "Save As…", size);
                if ui.add_enabled(!device_busy, save).clicked() {
                    action = Some(Action::SaveAs);
                }
                let send = ghost_button(&self.colors, "Finish & Send", size);
                let can_send = shown.complete && shown.on_app_network && idle && !device_busy;
                if ui.add_enabled(can_send, send).clicked() {
                    action = Some(Action::Send);
                }
                // Says what's lost when the transaction holds signatures its
                // file doesn't.
                let close = if shown.unsaved { "Discard" } else { "Close" };
                let close = ghost_button(&self.colors, close, size);
                if ui.add_enabled(!device_busy && !sending, close).clicked() {
                    action = Some(Action::Close);
                }
            });
            if self.fido2_sign_open_multisig_rx.is_some() {
                ui.add_space(8.0);
                fido2_waiting_line(ui, &self.colors);
            }
            if let Err(e) = &shown.can_sign {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!("Can't check this wallet's keys: {}", e))
                        .size(11.0)
                        .color(self.colors.danger),
                );
            }
            if on_trezor && shown.can_sign == Ok(true) && !shown.complete {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "A Trezor can't sign a multisig transaction yet; sign with another wallet.",
                    )
                    .size(11.0)
                    .color(self.colors.text_muted),
                );
            }
            // Its sending, once Finish & Send is clicked.
            self.draw_tx_status_log(ui, |kind| kind == TransactionKind::Multisig);
        });

        match action {
            Some(Action::Open) => self.handler_open_multisig_file(),
            Some(Action::Sign) => self.handler_sign_open_multisig_tx(),
            Some(Action::Merge) => self.handler_merge_multisig_file(),
            Some(Action::SaveAs) => self.handler_save_multisig_file_as(),
            Some(Action::Send) => self.handler_send_open_multisig_tx(),
            Some(Action::Close) => self.handler_close_multisig_tx(),
            None => {}
        }
    }
}

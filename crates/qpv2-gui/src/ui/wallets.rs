//! Wallets tab rendering — wallet registry: create, import, export,
//! rename, switch, and delete wallets.

use eframe::egui;
use qpv2_core::types::{AuthMethod, SingleSigConvention};
use qpv2_core::KeyVault;

use super::accounts::{header_cell, table_rule};
use super::utils::truncate_middle_to;
use super::utils::{
    auth_badge_label, badge, breathing_dot, fido2_waiting_line, ghost_button, hold_button,
    paint_hold_fill, panel_frame, row_hover, section_header,
};
use crate::types::{display_font, label_font, Status, TransactionStatus};
use crate::App;

const COL_NAME: f32 = 210.0;
const COL_VAR: f32 = 110.0;
const COL_AUTH: f32 = 100.0;
const COL_PASS: f32 = 84.0;
const COL_ACCT: f32 = 56.0;
const ROW_H: f32 = 32.0;
/// Width reserved for the right-aligned SWITCH / DELETE actions.
const ACTIONS_W: f32 = 160.0;

/// How many characters of a wallet's path fit in a PATH cell `width` wide,
/// at about 6.5 points a character (10.5-point monospace, as the Settings
/// tables measure it), less a 12-point margin in case the font runs wider.
/// The path is cut in the middle to fit, so it never runs under the SWITCH
/// and DELETE buttons; the hover shows it whole.
fn path_chars(width: f32) -> usize {
    ((width - 12.0) / 6.5) as usize
}

/// Hold duration on DELETE before the backup question opens — destructive,
/// so a plain click must never be enough.
const HOLD_SECS: f64 = 5.0;

impl App {
    pub(crate) fn show_wallets_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(24.0);
            ui.vertical(|ui| {
                ui.set_width(ui.available_width() - 24.0);

                ui.label(
                    egui::RichText::new("WALLETS")
                        .font(display_font(16.0))
                        .color(self.colors.text),
                );
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(
                        "Create, import, rename, switch, and remove local wallets.",
                    )
                    .size(11.0)
                    .color(self.colors.text_muted),
                );
                ui.add_space(14.0);

                // Targets are collected during the loop and applied after
                // it: the handlers mutate `openable_wallets` (the Vec being
                // iterated) via `refresh_wallet_cache` / `switch_wallet`.
                let mut delete_target: Option<u32> = None;
                let mut rename_target: Option<(u32, String)> = None;
                let mut switch_target: Option<(u32, String)> = None;

                panel_frame(&self.colors).show(ui, |ui| {
                    ui.set_width(ui.available_width());

                    ui.horizontal(|ui| {
                        // Wallet actions share the same ghost-button treatment.
                        let btns_w = 120.0 + 110.0 + 2.0 * 8.0;
                        let header_w = (ui.available_width() - btns_w).max(0.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2(header_w, 24.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                section_header(
                                    ui,
                                    &self.colors,
                                    "01",
                                    &format!(
                                        "Wallet Registry // {}",
                                        self.openable_wallets.len() + self.unopenable_wallets.len()
                                    ),
                                );
                            },
                        );
                        let export =
                            ghost_button(&self.colors, "EXPORT SEED", egui::vec2(110.0, 24.0));
                        if ui
                            .add_enabled(!self.fido2_operation_in_flight(), export)
                            .on_hover_text("Reveal the active wallet's seed phrase")
                            .clicked()
                        {
                            if matches!(self.auth_method, Some(AuthMethod::Fido2 { .. })) {
                                self.export_seed_phrase_with_fido2();
                            } else {
                                self.export_seed_phrase();
                            }
                        }
                        let create =
                            ghost_button(&self.colors, "NEW WALLET", egui::vec2(120.0, 24.0));
                        // Off during a device task, as the wallet switcher's is:
                        // the dialog's backdrop stops the mouse but not the
                        // keyboard, and opening the form again would empty it
                        // under a create that is still waiting on the device.
                        // See `device_task_in_flight`.
                        if ui
                            .add_enabled(!self.device_task_in_flight(), create)
                            .on_hover_text(
                                "Create a wallet, import a seed phrase, or connect a Trezor",
                            )
                            .clicked()
                        {
                            self.open_wallet_modal();
                        }
                    });
                    if self.fido2_export_rx.is_some() {
                        ui.add_space(8.0);
                        fido2_waiting_line(ui, &self.colors);
                    }
                    ui.add_space(10.0);

                    if self.openable_wallets.is_empty() && self.unopenable_wallets.is_empty() {
                        ui.label(
                            egui::RichText::new("NO WALLETS REGISTERED — CREATE ONE TO BEGIN.")
                                .font(label_font(9.5))
                                .color(self.colors.text_muted),
                        );
                    } else {
                        self.wallets_table(
                            ui,
                            &mut delete_target,
                            &mut rename_target,
                            &mut switch_target,
                        );
                    }
                });

                // A completed hold only opens the backup question; the
                // wallet is deleted once the user answers yes.
                if let Some(id) = delete_target {
                    self.pending_wallet_delete = Some(id);
                }
                if let Some(id) = self.confirm_delete_dialog(ui.ctx()) {
                    let _ = keychain::delete_key(id);
                    let lock_args = KeyVault::get_all_lock_args(id).unwrap_or_default();
                    let _ = ckb_node::lc::clear_wallet_scripts(&self.qp_client, &lock_args);

                    match KeyVault::remove_wallet(id) {
                        Ok(()) => {
                            if id == self.wallet_id {
                                self.lock_wallet();
                                self.refresh_wallet_cache();
                                if let Some(first) = self.openable_wallets.first() {
                                    let fid = first.id;
                                    let fname = first.name.clone();
                                    self.switch_wallet(fid, &fname);
                                } else {
                                    self.wallet_id = 0;
                                    self.wallet_name.clear();
                                    self.screen = crate::types::Screen::Welcome;
                                }
                            } else {
                                self.refresh_wallet_cache();
                            }
                            self.status = Status::Info("Wallet removed successfully.".to_string());
                        }
                        Err(e) => {
                            let msg = format!("Failed to remove wallet: {}", e);
                            tracing::error!("{}", msg);
                            self.status = Status::Error(msg);
                        }
                    }
                }

                if let Some((id, new_name)) = rename_target {
                    let trimmed = new_name.trim();
                    match qpv2_core::db::wallets::rename_wallet(id, trimmed) {
                        Ok(()) => {
                            if id == self.wallet_id {
                                self.wallet_name = trimmed.to_string();
                            }
                            self.refresh_wallet_cache();
                            self.status = Status::Info(format!("Wallet renamed to '{}'.", trimmed));
                        }
                        Err(e) => {
                            let msg = format!("Failed to rename wallet: {}", e);
                            tracing::error!("{}", msg);
                            self.status = Status::Error(msg);
                        }
                    }
                    self.rename_wallet_id = None;
                    self.rename_wallet_buf.clear();
                }

                if let Some((id, name)) = switch_target {
                    self.switch_wallet(id, &name);
                }

                ui.add_space(20.0);
            });
        });
    }

    fn wallets_table(
        &mut self,
        ui: &mut egui::Ui,
        delete_target: &mut Option<u32>,
        rename_target: &mut Option<(u32, String)>,
        switch_target: &mut Option<(u32, String)>,
    ) {
        ui.scope(|ui| {
            // Rows must sit flush against their hairlines.
            ui.spacing_mut().item_spacing.y = 0.0;

            ui.horizontal(|ui| {
                ui.add_space(6.0);
                header_cell(ui, &self.colors, COL_NAME, "NAME", false);
                header_cell(ui, &self.colors, COL_VAR, "VARIANT", false);
                header_cell(ui, &self.colors, COL_AUTH, "AUTH", false);
                header_cell(ui, &self.colors, COL_PASS, "PASSPHRASE", false);
                header_cell(ui, &self.colors, COL_ACCT, "ACCTS", false);
                header_cell(ui, &self.colors, 120.0, "PATH", false);
            });
            ui.add_space(4.0);
            table_rule(ui, &self.colors);

            for i in 0..self.openable_wallets.len() {
                // Snapshot the row fields so the cell closures don't hold a
                // borrow of `openable_wallets` while mutating rename state.
                let cw = &self.openable_wallets[i];
                let cw_id = cw.id;
                let cw_name = cw.name.clone();
                let cw_variant = format!("{}", cw.spx_variant);
                let auth_label = auth_badge_label(&cw.auth_method);
                let cw_is_v1 = cw.single_sig_convention == SingleSigConvention::V1;
                let cw_is_passphrase = cw.is_passphrase;
                let fixed_name = matches!(cw.auth_method, AuthMethod::Fido2 { .. });
                let cw_acct_count = cw.account_count;
                let cw_path = cw.path.clone();
                let is_active = cw_id == self.wallet_id;

                let full_w = ui.available_width();
                let rect = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(full_w, ROW_H));
                if is_active {
                    // Persistent variant of the hover treatment: tint
                    // fill plus a 2px accent left tick.
                    ui.painter().rect_filled(rect, 0.0, self.colors.accent_tint);
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(rect.left_top(), egui::vec2(2.0, rect.height())),
                        0.0,
                        self.colors.accent,
                    );
                } else if ui.rect_contains_pointer(rect) {
                    row_hover(ui.painter(), rect, &self.colors);
                }

                ui.allocate_ui_with_layout(
                    egui::vec2(full_w, ROW_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        // Keep content clear of the 2px tick.
                        ui.add_space(6.0);

                        ui.allocate_ui_with_layout(
                            egui::vec2(COL_NAME, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                // Pin to the column width (see header_cell).
                                ui.set_min_width(COL_NAME);
                                if self.rename_wallet_id == Some(cw_id) {
                                    let field =
                                        egui::TextEdit::singleline(&mut self.rename_wallet_buf)
                                            .desired_width(118.0)
                                            .font(egui::FontId::monospace(11.0));
                                    let response = ui.add(field);
                                    if response.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                    {
                                        *rename_target =
                                            Some((cw_id, self.rename_wallet_buf.clone()));
                                    }
                                    let ok =
                                        ghost_button(&self.colors, "OK", egui::vec2(30.0, 18.0));
                                    if ui.add(ok).clicked() {
                                        *rename_target =
                                            Some((cw_id, self.rename_wallet_buf.clone()));
                                    }
                                    let cancel = egui::Button::new(
                                        egui::RichText::new("X")
                                            .font(label_font(9.0))
                                            .color(self.colors.text_muted),
                                    )
                                    .fill(egui::Color32::TRANSPARENT)
                                    .stroke(egui::Stroke::new(1.0, self.colors.border))
                                    .corner_radius(0.0)
                                    .min_size(egui::vec2(22.0, 18.0));
                                    if ui.add(cancel).clicked() {
                                        self.rename_wallet_id = None;
                                        self.rename_wallet_buf.clear();
                                    }
                                } else if fixed_name {
                                    // Not a rename target; see FIDO2_RENAME_ERROR.
                                    ui.add(egui::Label::new(
                                        egui::RichText::new(&cw_name)
                                            .size(11.5)
                                            .color(self.colors.text),
                                    ))
                                    .on_hover_text(qpv2_core::db::wallets::FIDO2_RENAME_ERROR);
                                } else {
                                    let label = egui::Label::new(
                                        egui::RichText::new(&cw_name)
                                            .size(11.5)
                                            .color(self.colors.text),
                                    )
                                    .sense(egui::Sense::click());
                                    let resp = ui
                                        .add(label)
                                        .on_hover_text("Click to rename")
                                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                                    if resp.clicked() {
                                        self.rename_wallet_id = Some(cw_id);
                                        self.rename_wallet_buf = cw_name.clone();
                                    }
                                }
                            },
                        );

                        ui.allocate_ui_with_layout(
                            egui::vec2(COL_VAR, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(COL_VAR);
                                badge(ui, &cw_variant, self.colors.accent3);
                                // Wallets imported from the v1 web wallet use
                                // the v1 single-sig address format; flag them
                                // so a wrong import choice is diagnosable.
                                if cw_is_v1 {
                                    ui.add_space(4.0);
                                    badge(ui, "V1", self.colors.warn);
                                }
                            },
                        );

                        ui.allocate_ui_with_layout(
                            egui::vec2(COL_AUTH, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(COL_AUTH);
                                badge(ui, auth_label, self.colors.text_muted);
                            },
                        );

                        ui.allocate_ui_with_layout(
                            egui::vec2(COL_PASS, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(COL_PASS);
                                if cw_is_passphrase {
                                    ui.label(
                                        egui::RichText::new("YES")
                                            .size(11.5)
                                            .color(self.colors.warn),
                                    )
                                    .on_hover_text(
                                        "This wallet's keys also come from a passphrase. \
                                         Restoring it takes the seed phrase and the passphrase.",
                                    );
                                } else {
                                    ui.label(
                                        egui::RichText::new("NO")
                                            .size(11.5)
                                            .color(self.colors.text_muted),
                                    );
                                }
                            },
                        );

                        ui.allocate_ui_with_layout(
                            egui::vec2(COL_ACCT, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(COL_ACCT);
                                ui.label(
                                    egui::RichText::new(format!("{}", cw_acct_count))
                                        .size(11.5)
                                        .color(self.colors.text),
                                );
                            },
                        );

                        let path_w = (ui.available_width() - ACTIONS_W).max(60.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2(path_w, ROW_H),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.set_min_width(path_w);
                                let label = egui::Label::new(
                                    egui::RichText::new(truncate_middle_to(
                                        &cw_path,
                                        path_chars(path_w),
                                    ))
                                    .size(10.5)
                                    .color(self.colors.text_muted),
                                )
                                .sense(egui::Sense::click());
                                let resp = ui
                                    .add(label)
                                    .on_hover_text(&cw_path)
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if resp.clicked() {
                                    ui.ctx().copy_text(cw_path.clone());
                                    self.status = Status::Info("Path copied!".to_string());
                                }
                            },
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            // Paused while a device task waits on the user:
                            // both would drop that task. Deleting another
                            // wallet leaves it alone. See `device_task_in_flight`.
                            let paused = self.device_task_in_flight();
                            ui.add_space(6.0);
                            ui.add_enabled_ui(!(paused && is_active), |ui| {
                                self.delete_hold_button(ui, cw_id, delete_target);
                            });
                            ui.add_space(4.0);
                            if is_active {
                                // Solid accent marker in the SWITCH slot:
                                // unmistakably "this one is live", and the
                                // action column stays on one grid.
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(64.0, 20.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().rect_filled(rect, 0.0, self.colors.accent);
                                ui.painter().text(
                                    rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    "ACTIVE",
                                    label_font(9.0),
                                    self.colors.bg,
                                );
                            } else {
                                let sw =
                                    ghost_button(&self.colors, "SWITCH", egui::vec2(64.0, 20.0));
                                if ui.add_enabled(!paused, sw).clicked() {
                                    *switch_target = Some((cw_id, cw_name.clone()));
                                }
                            }
                        });
                    },
                );

                table_rule(ui, &self.colors);
            }

            for i in 0..self.unopenable_wallets.len() {
                let id = self.unopenable_wallets[i].id;
                let path = self.unopenable_wallets[i].path.clone();
                self.unreadable_wallet_row(ui, id, &path, delete_target, switch_target);
                table_rule(ui, &self.colors);
            }
        });
    }

    /// A wallet whose data can't be read, listed so it doesn't look deleted:
    /// its seed may still be recoverable from its folder. It has no name or
    /// details to show. SWITCH tries to open it, which says why it can't be.
    fn unreadable_wallet_row(
        &mut self,
        ui: &mut egui::Ui,
        id: u32,
        path: &str,
        delete_target: &mut Option<u32>,
        switch_target: &mut Option<(u32, String)>,
    ) {
        let full_w = ui.available_width();
        let rect = egui::Rect::from_min_size(ui.cursor().min, egui::vec2(full_w, ROW_H));
        if ui.rect_contains_pointer(rect) {
            row_hover(ui.painter(), rect, &self.colors);
        }
        ui.allocate_ui_with_layout(
            egui::vec2(full_w, ROW_H),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.add_space(6.0);
                // Spans the name and detail columns, which it has no data for.
                let details_w = COL_NAME + COL_VAR + COL_AUTH + COL_PASS + COL_ACCT;
                ui.allocate_ui_with_layout(
                    egui::vec2(details_w, ROW_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_min_width(details_w);
                        ui.add(egui::Label::new(
                            egui::RichText::new("(data cannot be read)")
                                .size(11.5)
                                .color(self.colors.warn),
                        ))
                        .on_hover_text(
                            "This wallet's data can't be read, so it can't be opened. Its seed \
                             may still be recoverable from its folder.",
                        );
                    },
                );

                let path_w = (ui.available_width() - ACTIONS_W).max(60.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(path_w, ROW_H),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_min_width(path_w);
                        // Copyable here most of all: this folder may be what
                        // the wallet's seed is recovered from.
                        let label = egui::Label::new(
                            egui::RichText::new(truncate_middle_to(path, path_chars(path_w)))
                                .size(10.5)
                                .color(self.colors.text_muted),
                        )
                        .sense(egui::Sense::click());
                        let resp = ui
                            .add(label)
                            .on_hover_text(path)
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if resp.clicked() {
                            ui.ctx().copy_text(path.to_string());
                            self.status = Status::Info("Path copied!".to_string());
                        }
                    },
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // As for other rows: a device task waiting on the user
                    // would be dropped by a switch. See `device_task_in_flight`.
                    let paused = self.device_task_in_flight();
                    ui.add_space(6.0);
                    self.delete_hold_button(ui, id, delete_target);
                    ui.add_space(4.0);
                    let sw = ghost_button(&self.colors, "SWITCH", egui::vec2(64.0, 20.0));
                    if ui
                        .add_enabled(!paused, sw)
                        .on_hover_text("Show why it can't be opened")
                        .clicked()
                    {
                        *switch_target = Some((id, format!("#{}", id)));
                    }
                });
            },
        );
    }

    /// Ghost-style DELETE in semantic red that must be held for
    /// `HOLD_SECS` — a flat progress fill sweeps across while held, so
    /// the confirmation gesture is visible at all times.
    fn delete_hold_button(
        &self,
        ui: &mut egui::Ui,
        wallet_id: u32,
        delete_target: &mut Option<u32>,
    ) {
        let del_id = ui.id().with(("wallet-del-hold", wallet_id));
        // Off while the backup question or the review panel is open:
        // `hold_button` reads the pointer and keys directly, past their
        // backdrop, so a hold there could otherwise swap the wallet the
        // question asks about, or open the question over the review.
        let enabled = self.pending_wallet_delete.is_none()
            && !matches!(self.tx_status, TransactionStatus::InReview { .. });
        let hold = ui
            .add_enabled_ui(enabled, |ui| {
                hold_button(
                    ui,
                    del_id,
                    "DELETE",
                    self.colors.danger,
                    egui::vec2(64.0, 20.0),
                    HOLD_SECS,
                    Some("Hold to delete"),
                )
            })
            .inner;
        paint_hold_fill(ui, &hold, self.colors.danger);
        if hold.fired {
            *delete_target = Some(wallet_id);
        }
    }
}

/// Width of the notice shown while a seed export is in flight.
const SEED_EXPORT_NOTICE_W: f32 = 420.0;
/// Width of the dialog that asks about the backup before a delete.
const DELETE_CONFIRM_W: f32 = 420.0;

impl App {
    /// The last step before a wallet is deleted: while `pending_wallet_delete` is
    /// set, ask whether the user has the wallet's seed phrase backed up.
    /// Returns the wallet to delete once they answer yes. CANCEL, Escape or
    /// a click outside closes the dialog without deleting.
    fn confirm_delete_dialog(&mut self, ctx: &egui::Context) -> Option<u32> {
        let id = self.pending_wallet_delete?;
        let name = self
            .openable_wallets
            .iter()
            .find(|w| w.id == id)
            .map(|w| w.name.clone());
        let unreadable = self.unopenable_wallets.iter().any(|w| w.id == id);
        // Gone from both lists since the hold: nothing left to ask about.
        if name.is_none() && !unreadable {
            self.pending_wallet_delete = None;
            return None;
        }
        let title = match &name {
            Some(name) => format!("DELETE WALLET '{}'?", name),
            None => format!("DELETE WALLET #{}?", id),
        };

        let mut answer = None;
        let modal = egui::Modal::new(egui::Id::new("wallet_delete_confirm"))
            .backdrop_color(egui::Color32::from_rgba_unmultiplied(0, 0, 0, 180))
            .frame(
                egui::Frame::new()
                    .fill(self.colors.surface)
                    .stroke(egui::Stroke::new(1.0, self.colors.border2))
                    .inner_margin(egui::Margin::symmetric(20, 18)),
            )
            .show(ctx, |ui| {
                ui.set_width(DELETE_CONFIRM_W);
                ui.label(
                    egui::RichText::new(title)
                        .font(label_font(12.0))
                        .color(self.colors.danger),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "This removes the wallet from this computer. After that, its funds \
                         can be recovered only from its seed phrase.",
                    )
                    .size(12.0)
                    .color(self.colors.text_muted),
                );
                if unreadable {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "Its data can't be read. Deleting also removes the folder its \
                             seed may still be recovered from.",
                        )
                        .size(12.0)
                        .color(self.colors.warn),
                    );
                }
                ui.add_space(10.0);
                ui.label(
                    egui::RichText::new("Do you have its seed phrase backed up?")
                        .size(12.0)
                        .color(self.colors.text),
                );
                ui.add_space(14.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // Laid out right to left: YES, DELETE sits rightmost.
                    let yes = egui::Button::new(
                        egui::RichText::new("YES, DELETE")
                            .font(label_font(11.0))
                            .color(self.colors.danger),
                    )
                    .fill(egui::Color32::TRANSPARENT)
                    .stroke(egui::Stroke::new(1.0, self.colors.danger))
                    .corner_radius(0.0)
                    .min_size(egui::vec2(110.0, 24.0));
                    if ui.add(yes).clicked() {
                        answer = Some(true);
                    }
                    ui.add_space(8.0);
                    let cancel = ghost_button(&self.colors, "CANCEL", egui::vec2(90.0, 24.0));
                    if ui.add(cancel).clicked() {
                        answer = Some(false);
                    }
                });
            });
        if answer.is_none() && modal.should_close() {
            answer = Some(false);
        }

        match answer {
            Some(true) => self.pending_wallet_delete.take(),
            Some(false) => {
                self.pending_wallet_delete = None;
                None
            }
            None => None,
        }
    }

    /// Drawn while a seed export pinentry dialog is in flight.
    pub(crate) fn show_seed_export_blocking_overlay(&self, ctx: &egui::Context) {
        if self.seed_export_dialog_done_rx.is_none() {
            return;
        }

        // Using egui modal for the overlay.
        egui::Modal::new(egui::Id::new("seed_export_blocking_overlay"))
            .backdrop_color(egui::Color32::from_rgba_unmultiplied(0, 0, 0, 180))
            .frame(
                egui::Frame::new()
                    .fill(self.colors.surface)
                    .stroke(egui::Stroke::new(1.0, self.colors.border2))
                    .inner_margin(egui::Margin::symmetric(20, 18)),
            )
            .show(ctx, |ui| {
                ui.set_width(SEED_EXPORT_NOTICE_W);
                ui.horizontal(|ui| {
                    let t = ui.input(|i| i.time) as f32;
                    let (dot, _) =
                        ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    breathing_dot(ui.painter(), dot.center(), self.colors.warn, t, true);
                    ui.label(
                        egui::RichText::new("SEED PHRASE OPEN IN THE SECURE DIALOG")
                            .font(label_font(12.0))
                            .color(self.colors.warn),
                    );
                });
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Read it there. Close that dialog to return to the wallet.",
                    )
                    .size(12.0)
                    .color(self.colors.text_muted),
                );
            });
    }
}

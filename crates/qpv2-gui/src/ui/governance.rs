//! Governance section of the Nervos DAO tab, shown from its section choice:
//! pair this wallet with the DAO site's Bind page, and the dialogs that
//! answer what the paired page asks.

use eframe::egui;

use super::utils::{
    accent_button, data_row, device_waiting_line, fido2_waiting_line, ghost_button, panel_frame,
    section_header, truncate_middle,
};
use crate::governance::ProofRequest;
use crate::types::{display_font, label_font, AppColors, Screen};
use crate::App;

impl App {
    /// The Nervos DAO tab's governance section. It lives on that tab, not
    /// on one of its own, because the voting power it binds is the tab's
    /// deposits.
    pub(crate) fn draw_governance_section(&mut self, ui: &mut egui::Ui) {
        panel_frame(&self.colors).show(ui, |ui| {
            ui.set_width(ui.available_width());
            section_header(ui, &self.colors, "02", "Address Binding");
            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(
                    "Bind this wallet's addresses to your DAO v2 account, so their Nervos \
                     DAO deposits count as your voting power.",
                )
                .size(11.0)
                .color(self.colors.text_muted),
            );
            ui.add_space(12.0);
            if let Some(reason) = self.governance_blocker() {
                ui.label(
                    egui::RichText::new(reason)
                        .size(11.5)
                        .color(self.colors.danger),
                );
            } else if self.governance.pairing.is_some() {
                self.draw_pairing(ui);
            } else {
                self.draw_pairing_form(ui);
            }
        });
    }

    /// Where the page's pairing code, a link, is pasted.
    fn draw_pairing_form(&mut self, ui: &mut egui::Ui) {
        field_label(ui, &self.colors.text_muted, "PAIRING CODE");
        ui.add(
            egui::TextEdit::singleline(&mut self.governance.link)
                .hint_text("https://app.ckbccc.com/#khie?…")
                .desired_width(ui.available_width())
                .font(egui::FontId::monospace(11.5)),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(
                "On the DAO site, open Bind, choose Khie as the wallet, and copy the \
                 pairing code it shows. A code works once.",
            )
            .size(11.0)
            .color(self.colors.text_muted),
        );
        ui.add_space(12.0);
        let can_pair = !self.governance.link.trim().is_empty();
        if ui
            .add_enabled(
                can_pair,
                accent_button(&self.colors, "Pair", egui::vec2(140.0, 30.0)),
            )
            .clicked()
        {
            self.start_governance_pairing();
        }
    }

    /// The open pairing: who it is with, and the way out.
    fn draw_pairing(&mut self, ui: &mut egui::Ui) {
        let Some(pairing) = &self.governance.pairing else {
            return;
        };
        let network = if self.qp_client.is_mainnet() {
            "Mainnet"
        } else {
            "Testnet"
        };
        let leave = if pairing.paired {
            data_row(ui, &self.colors, "Page", &page_label(&pairing.page_name));
            data_row(ui, &self.colors, "Network", network);
            ui.add_space(4.0);
            if pairing.reachable {
                ui.label(
                    egui::RichText::new(
                        "Paired. Carry on in the page: what it asks for opens here to approve.",
                    )
                    .size(11.0)
                    .color(self.colors.text_muted),
                );
            } else {
                device_waiting_line(ui, &self.colors, "The page is not reachable. Trying again…");
                ui.label(
                    egui::RichText::new(
                        "If you closed or reloaded the page, disconnect and pair with its new \
                         code.",
                    )
                    .size(11.0)
                    .color(self.colors.text_muted),
                );
            }
            "Disconnect"
        } else {
            device_waiting_line(ui, &self.colors, "Reaching the page…");
            "Cancel"
        };
        ui.add_space(12.0);
        if ui
            .add(ghost_button(&self.colors, leave, egui::vec2(140.0, 30.0)))
            .clicked()
        {
            self.end_governance_pairing();
        }
    }

    /// What the paired page asks, drawn over everything so it is seen from
    /// any tab: its request to connect, or the proofs it wants signed.
    /// Only on the open wallet: behind the cover it waits, unseen.
    pub(crate) fn show_governance_modal(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Unlocked {
            return;
        }
        let pairing = self.governance.pairing.as_ref();
        let signing = self.governance.signing();
        let asks_connect = pairing.is_some_and(|p| p.connect_requested());
        let page_name = pairing.and_then(|p| p.page_name.clone());
        let reachable = pairing.is_none_or(|p| p.reachable);
        let proofs: &[ProofRequest] = pairing.map_or(&[], |p| &p.proofs);
        if !asks_connect && proofs.is_empty() && signing.is_none() {
            return;
        }

        let screen_rect = ctx.input(|i| i.viewport_rect());
        // The backdrop takes the clicks but closes nothing: each request
        // needs an answer, not a stray click.
        egui::Area::new(egui::Id::new("governance_backdrop"))
            .fixed_pos(screen_rect.min)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, 180),
                );
            });

        let modal_width = 520.0;
        let modal_pos = egui::pos2(
            (screen_rect.width() - modal_width) / 2.0,
            screen_rect.height() * 0.12,
        );
        let network = if self.qp_client.is_mainnet() {
            "Mainnet"
        } else {
            "Testnet"
        };

        let mut answer = None;
        egui::Area::new(egui::Id::new("governance_area"))
            .fixed_pos(modal_pos)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(self.colors.surface)
                    .stroke(egui::Stroke::new(1.0, self.colors.border2))
                    .inner_margin(egui::Margin::symmetric(24, 20))
                    .show(ui, |ui| {
                        ui.set_width(modal_width);
                        let colors = &self.colors;
                        let proofs_title = |ui: &mut egui::Ui| {
                            modal_title(
                                ui,
                                colors,
                                "PROVE YOU CONTROL YOUR ADDRESSES",
                                "You sign a statement for a site, not a payment: nothing leaves \
                                 this wallet.",
                            );
                        };
                        // The batch being signed comes first and alone: what
                        // the page asks meanwhile waits for it to finish.
                        if let Some(uses_fido2) = signing {
                            proofs_title(ui);
                            if uses_fido2 {
                                fido2_waiting_line(ui, colors);
                            } else {
                                device_waiting_line(ui, colors, "Signing…");
                            }
                            return;
                        }
                        if asks_connect {
                            modal_title(
                                ui,
                                colors,
                                "CONNECT TO A WEB PAGE",
                                "The page will see this wallet's addresses and can ask you to \
                                 prove you control them. It cannot move funds.",
                            );
                            data_row(ui, colors, "Page", &page_label(&page_name));
                            data_row(ui, colors, "Network", network);
                            ui.add_space(14.0);
                            answer = answer_buttons(ui, colors, "Connect");
                            return;
                        }
                        let Some(first) = proofs.first() else {
                            return;
                        };

                        proofs_title(ui);
                        let message = first.proof.message();
                        data_row(ui, colors, "Site", &message.domain);
                        data_row(
                            ui,
                            colors,
                            "Account",
                            &truncate_middle(&message.account, 20, 12),
                        );
                        data_row(ui, colors, "Network", network);
                        ui.add_space(12.0);
                        field_label(
                            ui,
                            &colors.text_muted,
                            &format!("ADDRESSES ({})", proofs.len()),
                        );
                        ui.add_space(6.0);
                        // Scrolls, so a page that asks for many addresses
                        // can't push the buttons off the window.
                        egui::ScrollArea::vertical()
                            .max_height(screen_rect.height() * 0.45)
                            .show(ui, |ui| {
                                for request in proofs {
                                    let other = request.proof.message();
                                    // One bind asks for one site and account.
                                    // A proof for another is shown as such,
                                    // so it cannot ride along unseen.
                                    let same_request = other.domain == message.domain
                                        && other.account == message.account;
                                    let address = truncate_middle(&request.address, 16, 10);
                                    let line = if same_request {
                                        address
                                    } else {
                                        format!(
                                            "{}  for {} · {}",
                                            address,
                                            other.domain,
                                            truncate_middle(&other.account, 10, 6)
                                        )
                                    };
                                    ui.label(egui::RichText::new(line).size(11.5).color(
                                        if same_request {
                                            colors.text
                                        } else {
                                            colors.warn
                                        },
                                    ))
                                    .on_hover_text(&request.address);
                                }
                            });
                        ui.add_space(14.0);
                        if !reachable {
                            ui.label(
                                egui::RichText::new(
                                    "The page is not reachable right now. It gets what you \
                                     sign only if it comes back.",
                                )
                                .size(11.0)
                                .color(colors.warn),
                            );
                            ui.add_space(8.0);
                        }
                        let label = format!("Sign ({})", proofs.len());
                        answer = answer_buttons(ui, colors, &label);
                    });
            });

        // No answer is taken while a batch is being signed, so the buttons
        // clicked are those of the connect request if there is one.
        match (answer, asks_connect) {
            (Some(approve), true) => self.answer_governance_connect(approve),
            (Some(true), false) => self.approve_governance_proofs(),
            (Some(false), false) => self.reject_governance_proofs(),
            (None, _) => {}
        }
    }
}

/// The page's own name for itself, marked as its claim.
fn page_label(page_name: &Option<String>) -> String {
    match page_name {
        Some(name) => format!("calls itself \"{}\"", name),
        None => "gave no name".to_string(),
    }
}

fn modal_title(ui: &mut egui::Ui, colors: &AppColors, title: &str, note: &str) {
    ui.label(
        egui::RichText::new(title)
            .font(display_font(16.0))
            .color(colors.text),
    );
    ui.add_space(2.0);
    ui.label(
        egui::RichText::new(note)
            .size(11.0)
            .color(colors.text_muted),
    );
    ui.add_space(14.0);
}

/// Reject and an approving button. Returns the one clicked: `true` for
/// approval.
fn answer_buttons(ui: &mut egui::Ui, colors: &AppColors, approve_label: &str) -> Option<bool> {
    let mut answer = None;
    ui.horizontal(|ui| {
        if ui
            .add(ghost_button(colors, "Reject", egui::vec2(100.0, 30.0)))
            .clicked()
        {
            answer = Some(false);
        }
        if ui
            .add(accent_button(
                colors,
                approve_label,
                egui::vec2(200.0, 30.0),
            ))
            .clicked()
        {
            answer = Some(true);
        }
    });
    answer
}

fn field_label(ui: &mut egui::Ui, color: &egui::Color32, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .font(label_font(9.5))
            .color(*color),
    );
}

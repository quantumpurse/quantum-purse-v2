//! Centered modal for Create Wallet / Import Wallet flows, on a sharp
//! hairline-framed surface.
//! Seed phrase entry/reveal happens in the external pinentry prompt,
//! so the modal only collects how the wallet unlocks, its name, and its
//! parameter set. Its form, `create_import_wallet_form`, is also the Welcome
//! screen's, which shows it straight on the stage, without a panel.

use eframe::egui;
use qpv2_core::types::{SingleSigConvention, SpxVariant};

use crate::types::{AppColors, AuthChoice, Status, WalletModal};
use crate::ui::utils::{
    device_waiting_line, fido2_waiting_line, pin_popup_above_modal, v1_import_checkbox,
    TREZOR_WAITING_TEXT,
};
use crate::App;

/// Width of the create / import form, shared by the New Wallet dialog and
/// the Welcome screen.
pub(crate) const WALLET_FORM_W: f32 = 440.0;

/// Width of one option on the form's first step, and the space between two
/// options. All four fit in one row of the form's width.
const CHOICE_W: f32 = 100.0;
const CHOICE_GAP: f32 = 12.0;
/// Diameter of the disc behind an option's icon, on both steps, and the size
/// of the icon on it.
const CHOICE_DISC: f32 = 58.0;
const CHOICE_ICON: f32 = 24.0;

/// Space between the words and links on one of the form's lines of links.
const LINK_GAP: f32 = 6.0;

/// Width of the line the name is typed on, on the second step.
const NAME_W: f32 = 280.0;

/// The parameter-set picker: the width of the name before each row of
/// chips, a chip's height, and the space between chips.
const CHIP_LABEL_W: f32 = 64.0;
const CHIP_H: f32 = 30.0;
const CHIP_GAP: f32 = 6.0;

impl App {
    pub(crate) fn show_wallet_modal(&mut self, ctx: &egui::Context) {
        if self.wallet_modal == WalletModal::None {
            return;
        }

        let is_import = self.wallet_modal == WalletModal::Import;

        // Semi-transparent backdrop that consumes clicks.
        let screen_rect = ctx.input(|i| i.viewport_rect());
        let backdrop = egui::Area::new(egui::Id::new("wallet_modal_backdrop"))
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

        let frame = egui::Frame::new()
            .fill(self.colors.surface)
            .stroke(egui::Stroke::new(1.0, self.colors.border2))
            .inner_margin(egui::Margin::symmetric(20, 18));
        // Centred by the panel's whole width: the form, its padding and its
        // border.
        let dialog_w = WALLET_FORM_W + frame.total_margin().sum().x;
        let modal_pos = egui::pos2(
            (screen_rect.width() - dialog_w) / 2.0,
            screen_rect.height() * 0.1,
        );

        egui::Area::new(egui::Id::new("wallet_modal_area"))
            .fixed_pos(modal_pos)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                frame.show(ui, |ui| {
                    ui.set_width(WALLET_FORM_W);
                    if let Some(import) = self.create_import_wallet_form(ui, is_import, true) {
                        self.wallet_modal = if import {
                            WalletModal::Import
                        } else {
                            WalletModal::Create
                        };
                    }
                    // An error shows under the form, as on the Welcome screen:
                    // the status bar is dimmed behind the dialog, where an
                    // error would go unseen and the click that caused it
                    // would seem to have done nothing.
                    if matches!(self.status, Status::Error(_)) {
                        ui.add_space(18.0);
                        self.show_status(ui, false);
                    }
                });
            });

        // A device setup keeps the dialog open; see `make_wallet`.
        if backdrop_clicked && !self.external_wallet_setup_in_flight() {
            self.close_wallet_modal();
        }
    }

    /// Opens the New Wallet dialog on an empty form. The dialog shows the
    /// status line's error as its own, so one left from before is cleared.
    pub(crate) fn open_wallet_modal(&mut self) {
        self.wallet_modal = WalletModal::Create;
        self.new_wallet = Default::default();
        self.clear_error();
    }

    /// Closes the New Wallet dialog and empties its form for next time.
    fn close_wallet_modal(&mut self) {
        self.wallet_modal = WalletModal::None;
        self.new_wallet = Default::default();
    }

    /// Drops the status line's error, if it shows one: the step of the form
    /// it was about is over.
    fn clear_error(&mut self) {
        if matches!(self.status, Status::Error(_)) {
            self.status = Status::None;
        }
    }

    /// The create / import form, shared by the New Wallet dialog and the Welcome
    /// screen. Returns the mode picked on its switch; each caller stores it.
    /// `in_dialog` adds the dialog's Cancel, which the Welcome screen has no use
    /// for.
    ///
    /// It has two steps: first how the wallet unlocks, alone, so the choice
    /// that matters most to the user is the first thing they see; then the
    /// name and parameter set, and the button that makes the wallet.
    pub(crate) fn create_import_wallet_form(
        &mut self,
        ui: &mut egui::Ui,
        is_import: bool,
        in_dialog: bool,
    ) -> Option<bool> {
        match self.new_wallet.auth {
            None => self.wallet_auth_step(ui, is_import, in_dialog),
            Some(choice) => {
                self.wallet_details_step(ui, is_import, in_dialog, choice);
                None
            }
        }
    }

    /// The dialog's Cancel, at the end of a line of the form's links: quiet,
    /// after a dot, so it doesn't compete with them. It stays where the
    /// user's eye already is on each step, rather than under the form.
    fn cancel_link(&mut self, ui: &mut egui::Ui, font: &egui::FontId, enabled: bool) {
        ui.label(
            egui::RichText::new("·")
                .font(font.clone())
                .color(self.colors.text_muted),
        );
        // Underlined in its text, like the form's other links. Left to egui,
        // a link is underlined only on hover, along the bottom of its
        // letters' ink, which for a word with no descenders such as this
        // one runs along the letters themselves.
        let cancel = egui::Link::new(
            egui::RichText::new("Cancel")
                .font(font.clone())
                .color(self.colors.text_muted)
                .underline(),
        );
        if ui.add_enabled(enabled, cancel).clicked() {
            self.close_wallet_modal();
        }
    }

    /// The first step: a row of round buttons, one for each way the wallet
    /// can unlock, and below them a line that switches between creating and
    /// importing. Returns the mode picked on that line.
    ///
    /// Most people are creating a wallet, so importing is a quiet link under
    /// the buttons rather than a toggle above them that weighs as much.
    fn wallet_auth_step(
        &mut self,
        ui: &mut egui::Ui,
        is_import: bool,
        in_dialog: bool,
    ) -> Option<bool> {
        let mut picked = None;
        // A Trezor connect or security-key setup started from this form locks
        // its inputs until it ends.
        let connecting = self.external_wallet_setup_in_flight();

        // A Trezor holds its own seed, so it has nothing to restore from a
        // phrase and is offered only when creating. The switch lives on this
        // step only, so no Trezor pick can carry over into an import.
        let mut choices = vec![
            AuthChoice::Keychain,
            AuthChoice::Fido2,
            AuthChoice::Password,
        ];
        if !is_import {
            choices.push(AuthChoice::Trezor);
        }

        let mut chosen = None;
        // Centred, so the shorter row on import (no Trezor) is too.
        ui.add_enabled_ui(!connecting, |ui| {
            centred_line(ui, "auth_choices", |ui| {
                ui.spacing_mut().item_spacing.x = CHOICE_GAP;
                for &choice in &choices {
                    if auth_choice_button(ui, &self.colors, choice).clicked() {
                        chosen = Some(choice);
                    }
                }
            });
        });
        if let Some(choice) = chosen {
            match Self::missing_device(choice) {
                Some(e) => {
                    tracing::error!("{}", e);
                    self.status = Status::Error(e);
                }
                None => {
                    // An error from an earlier pick, such as a device that
                    // was missing then, no longer applies.
                    self.clear_error();
                    self.new_wallet.auth = Some(choice);
                }
            }
        }

        // ── Create / import switch: a lead-in and a link, centred, and in
        // the dialog its Cancel ──
        let (lead, action) = if is_import {
            ("Starting fresh?", "Create a new wallet")
        } else {
            ("Have a seed phrase?", "Import it instead")
        };
        let font = egui::FontId::proportional(12.0);
        ui.add_space(30.0);
        centred_line(ui, "mode_switch", |ui| {
            ui.spacing_mut().item_spacing.x = LINK_GAP;
            ui.label(
                egui::RichText::new(lead)
                    .font(font.clone())
                    .color(self.colors.text_muted),
            );
            let link = egui::Link::new(
                egui::RichText::new(action)
                    .font(font.clone())
                    .color(self.colors.accent)
                    .underline(),
            );
            if ui.add_enabled(!connecting, link).clicked() {
                picked = Some(!is_import);
            }
            if in_dialog {
                self.cancel_link(ui, &font, !connecting);
            }
        });
        ui.add_space(8.0);

        picked
    }

    /// The second step: the chosen way to unlock, the name, the parameter set
    /// and, on import, the v1 source; then the button that makes the wallet.
    ///
    /// It keeps the first step's look: one centred column, the chosen
    /// option's colour, and links rather than boxes. The parameter set is a
    /// choice few people change, so it is one line that opens a picker, not a
    /// field as heavy as the name's.
    fn wallet_details_step(
        &mut self,
        ui: &mut egui::Ui,
        is_import: bool,
        in_dialog: bool,
        choice: AuthChoice,
    ) {
        // A Trezor connect or security-key setup started here locks the
        // inputs, and the way back to the first step, until it ends.
        let connecting = self.external_wallet_setup_in_flight();
        let own = self.colors.auth(choice);
        let mut back = false;

        ui.vertical_centered(|ui| {
            // ── The chosen way to unlock, as it looked on the first step,
            // with the way back to it ──
            let (rect, _) =
                ui.allocate_exact_size(egui::vec2(CHOICE_DISC, CHOICE_DISC), egui::Sense::hover());
            paint_choice_disc(
                ui.painter(),
                &self.colors,
                choice,
                rect.center(),
                own,
                false,
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(auth_choice_name(choice))
                    .size(13.0)
                    .color(self.colors.text),
            );
            ui.add_space(2.0);
            // The way back, and in the dialog its Cancel, on one line.
            let font = egui::FontId::proportional(11.5);
            centred_line(ui, "change_line", |ui| {
                ui.spacing_mut().item_spacing.x = LINK_GAP;
                let change = egui::Link::new(
                    egui::RichText::new("Change")
                        .font(font.clone())
                        .color(self.colors.accent)
                        .underline(),
                );
                if ui.add_enabled(!connecting, change).clicked() {
                    back = true;
                }
                if in_dialog {
                    self.cancel_link(ui, &font, !connecting);
                }
            });
            ui.add_space(30.0);

            // ── Name: centred text on a line, which turns the option's
            // colour while typing ──
            let font = egui::FontId::proportional(15.0);
            let name = ui.add_enabled(
                !connecting,
                egui::TextEdit::singleline(&mut self.new_wallet.name)
                    .desired_width(NAME_W)
                    .horizontal_align(egui::Align::Center)
                    .font(font.clone())
                    .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 8))),
            );
            // egui draws a hint at the left only, so a centred one is
            // painted here instead.
            if self.new_wallet.name.is_empty() {
                ui.painter().text(
                    name.rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Name it (optional)",
                    font,
                    self.colors.text_muted,
                );
            }
            let line = if name.has_focus() {
                own
            } else {
                self.colors.border2
            };
            ui.painter().hline(
                name.rect.x_range(),
                name.rect.bottom(),
                egui::Stroke::new(1.0, line),
            );
            ui.add_space(18.0);

            // ── Parameter set ──
            ui.add_enabled_ui(!connecting, |ui| self.variant_picker(ui, choice));

            // ── Source (import only) ──
            // v1 web-wallet mnemonics derive the same keys but need the v1
            // single-sig address convention for existing funds to stay
            // visible.
            if is_import {
                ui.add_space(18.0);
                ui.add_enabled_ui(!connecting, |ui| {
                    v1_import_checkbox(ui, &self.colors, &mut self.new_wallet.import_from_v1)
                })
                .inner
                .on_hover_text(
                    "v1 used a different address format. Check this so the funds on your v1 \
                     addresses stay visible.",
                );
            }
            ui.add_space(30.0);

            // Any of our Trezor operations also disables the button, including
            // a reconnect or a signing for the open wallet: creating a wallet
            // switches to it and would drop that operation the same way, and
            // a second connect would only fail as busy. A security-key request
            // for a new account does the same, for the same reasons.
            let device_busy =
                connecting || self.trezor_operation_in_flight() || self.fido2_operation_in_flight();
            let label = if is_import {
                "Import wallet →"
            } else {
                "Create wallet →"
            };
            let made = ui
                .add_enabled_ui(!device_busy, |ui| {
                    choice_pill_button(ui, &self.colors, choice, label)
                })
                .inner;
            if made.clicked() {
                self.make_wallet(choice, is_import);
            }
        });

        // Outside the disabled button so it isn't greyed out with it, and
        // centred under it like the rest of the step.
        if self.trezor_connect_rx.is_some() {
            ui.add_space(8.0);
            centred_line(ui, "waiting_line", |ui| {
                device_waiting_line(ui, &self.colors, TREZOR_WAITING_TEXT);
            });
        } else if self.fido2_connect_rx.is_some() {
            ui.add_space(8.0);
            centred_line(ui, "waiting_line", |ui| {
                fido2_waiting_line(ui, &self.colors);
            });
        }

        // Going back starts the form over, as opening it does: the next pick
        // leads to an empty step, not one filled in for the last, and an
        // error from this step's button no longer applies.
        if back {
            self.new_wallet = Default::default();
            self.clear_error();
        }
    }

    /// The parameter set as one centred line, "Signs with SPHINCS+ SHA2-128f",
    /// whose name opens the chips that pick it.
    fn variant_picker(&mut self, ui: &mut egui::Ui, choice: AuthChoice) {
        let font = egui::FontId::proportional(11.5);
        let muted = self.colors.text_muted;
        let text = self.colors.text;
        let name = format!("SPHINCS+ {}", variant_name(self.new_wallet.variant));
        let chevron_w = 8.0;
        let enabled = ui.is_enabled();

        let trigger = centred_line(ui, "variant_line", |ui| {
            ui.spacing_mut().item_spacing.x = LINK_GAP;
            ui.label(
                egui::RichText::new("Signs with")
                    .font(font.clone())
                    .color(muted),
            );
            // Laid out without a colour, which is picked below once the
            // trigger's state is known.
            let galley =
                ui.painter()
                    .layout_no_wrap(name.clone(), font.clone(), egui::Color32::PLACEHOLDER);
            let name_size = galley.size();
            let (rect, response) = ui.allocate_exact_size(
                egui::vec2(name_size.x + LINK_GAP + chevron_w, name_size.y + 4.0),
                egui::Sense::click(),
            );
            let enabled = ui.is_enabled();
            response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::ComboBox, enabled, &name)
            });
            let lit = enabled && (response.hovered() || response.has_focus());
            let open =
                egui::Popup::is_id_open(ui.ctx(), egui::Popup::default_response_id(&response));
            let (name_color, mark) = match (enabled, lit) {
                (false, _) => (muted, muted),
                (true, true) => (text, text),
                (true, false) => (text, muted),
            };

            let painter = ui.painter();
            painter.galley(
                rect.left_center() - egui::vec2(0.0, name_size.y / 2.0),
                galley,
                name_color,
            );
            // Dotted under the name, as a hint that it opens something;
            // solid when hovered.
            let y = rect.center().y + name_size.y / 2.0 + 1.0;
            let under = [
                egui::pos2(rect.left(), y),
                egui::pos2(rect.left() + name_size.x, y),
            ];
            if lit {
                painter.line_segment(under, egui::Stroke::new(1.0, mark));
            } else {
                painter.extend(egui::Shape::dashed_line(
                    &under,
                    egui::Stroke::new(1.0, mark),
                    2.0,
                    2.0,
                ));
            }
            // A chevron, pointing up while the chips are open.
            let c = egui::pos2(rect.right() - chevron_w / 2.0, rect.center().y);
            let (tip, arms) = if open { (-2.0, 1.5) } else { (2.0, -1.5) };
            painter.add(egui::Shape::line(
                vec![
                    c + egui::vec2(-3.5, arms),
                    c + egui::vec2(0.0, tip),
                    c + egui::vec2(3.5, arms),
                ],
                egui::Stroke::new(1.3, mark),
            ));

            if enabled {
                response.on_hover_cursor(egui::CursorIcon::PointingHand)
            } else {
                response
            }
        });

        let frame = egui::Frame::popup(ui.style())
            .fill(self.colors.surface2)
            .stroke(egui::Stroke::new(1.0, self.colors.border2))
            .corner_radius(12.0)
            .inner_margin(egui::Margin::same(12));
        egui::Popup::from_toggle_button_response(&trigger)
            .align(egui::RectAlign::BOTTOM)
            .gap(6.0)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .frame(frame)
            .show(|popup| {
                // The popup is a layer of its own, so it doesn't inherit
                // this step's lock during a device setup. Without it the
                // chips could still change the set, by keyboard, after the
                // setup had started with the one shown.
                if !enabled {
                    popup.disable();
                }
                self.variant_chips(popup, choice);
            });
        pin_popup_above_modal(ui, &trigger);
    }

    /// The picker: a row of chips for each part of a parameter set, its
    /// strength, whether it favours fast signing or small signatures, and its
    /// hash, so twelve sets become three small choices. Below them, the set
    /// they make and the size of its signatures, the difference a user can
    /// weigh: larger signatures make larger transactions, which cost more to
    /// send. A pick doesn't close it, since a set can take three.
    fn variant_chips(&mut self, ui: &mut egui::Ui, choice: AuthChoice) {
        let mut parts = variant_parts(self.new_wallet.variant);
        ui.spacing_mut().item_spacing.y = CHIP_GAP + 2.0;
        chip_row(
            ui,
            &self.colors,
            choice,
            "Strength",
            &[(128, "128-bit"), (192, "192-bit"), (256, "256-bit")],
            &mut parts.bits,
        );
        chip_row(
            ui,
            &self.colors,
            choice,
            "Favour",
            &[(true, "Fast signing"), (false, "Small signatures")],
            &mut parts.fast,
        );
        chip_row(
            ui,
            &self.colors,
            choice,
            "Hash",
            &[(false, "SHA2"), (true, "SHAKE")],
            &mut parts.shake,
        );
        self.new_wallet.variant = variant_with(parts);

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.label(
                egui::RichText::new(format!(
                    "SPHINCS+ {}",
                    variant_name(self.new_wallet.variant)
                ))
                .size(10.5)
                .color(self.colors.text),
            );
            ui.label(
                egui::RichText::new(format!(
                    " · {:.1} KB per signature",
                    signature_len(self.new_wallet.variant) as f32 / 1000.0
                ))
                .size(10.5)
                .color(self.colors.text_muted),
            );
        });
    }

    /// Creates or imports the wallet the form describes, unlocked by `choice`.
    ///
    /// The form's inputs are left alone here. Success empties them, through
    /// the wipe in `finalize_wallet_setup`; after a failure the Welcome screen
    /// stays on this step, and a retry has to find them as the user set
    /// them, the v1 choice above all: importing without it would hide the
    /// funds on the v1 addresses.
    fn make_wallet(&mut self, choice: AuthChoice, is_import: bool) {
        let v = self.new_wallet.variant;
        let single_sig_convention = SingleSigConvention::new(self.new_wallet.import_from_v1);
        match choice {
            AuthChoice::Keychain => {
                if is_import {
                    self.import_seed_phrase_with_keychain(v, single_sig_convention);
                } else {
                    self.create_wallet_with_keychain(v);
                }
                self.wallet_modal = WalletModal::None;
            }
            // Unlike the keychain and the password, this and the Trezor
            // leave the dialog open while the device works: success closes
            // it by switching to the new wallet, while a failure leaves it
            // open with the inputs kept for a retry, and reports the error
            // in the status line.
            AuthChoice::Fido2 => {
                if is_import {
                    self.start_import_seed_phrase_with_fido2(v, single_sig_convention);
                } else {
                    self.start_create_wallet_with_fido2(v);
                }
            }
            AuthChoice::Password => {
                if is_import {
                    self.import_seed_phrase_with_password(v, single_sig_convention);
                } else {
                    self.create_wallet_with_password(v);
                }
                self.wallet_modal = WalletModal::None;
            }
            // Offered only when creating (see `wallet_auth_step`). The device
            // checks the chosen parameter set against its seed and names the
            // ones that fit if it doesn't.
            AuthChoice::Trezor => self.start_create_trezor_watch_only_wallet(v, 1),
        }
    }
}

fn auth_choice_name(choice: AuthChoice) -> &'static str {
    match choice {
        AuthChoice::Keychain => keychain::short_name(),
        AuthChoice::Fido2 => "Security key",
        AuthChoice::Password => "Password",
        AuthChoice::Trezor => "Trezor",
    }
}

/// The parts a parameter set is made of: its hash (SHAKE rather than SHA2),
/// its strength in bits, and whether it favours fast signing ("f") over
/// small signatures ("s").
#[derive(Clone, Copy, PartialEq)]
struct VariantParts {
    shake: bool,
    bits: u16,
    fast: bool,
}

/// Every parameter set with its parts. The picker sets each part on its own
/// and finds here the set that has them; one table serves both directions
/// so they can't disagree.
#[rustfmt::skip]
const VARIANT_PARTS: [(SpxVariant, VariantParts); 12] = [
    (SpxVariant::Sha2128F, VariantParts { shake: false, bits: 128, fast: true }),
    (SpxVariant::Sha2128S, VariantParts { shake: false, bits: 128, fast: false }),
    (SpxVariant::Sha2192F, VariantParts { shake: false, bits: 192, fast: true }),
    (SpxVariant::Sha2192S, VariantParts { shake: false, bits: 192, fast: false }),
    (SpxVariant::Sha2256F, VariantParts { shake: false, bits: 256, fast: true }),
    (SpxVariant::Sha2256S, VariantParts { shake: false, bits: 256, fast: false }),
    (SpxVariant::Shake128F, VariantParts { shake: true, bits: 128, fast: true }),
    (SpxVariant::Shake128S, VariantParts { shake: true, bits: 128, fast: false }),
    (SpxVariant::Shake192F, VariantParts { shake: true, bits: 192, fast: true }),
    (SpxVariant::Shake192S, VariantParts { shake: true, bits: 192, fast: false }),
    (SpxVariant::Shake256F, VariantParts { shake: true, bits: 256, fast: true }),
    (SpxVariant::Shake256S, VariantParts { shake: true, bits: 256, fast: false }),
];

fn variant_parts(variant: SpxVariant) -> VariantParts {
    VARIANT_PARTS
        .iter()
        .find(|(v, _)| *v == variant)
        .map(|&(_, parts)| parts)
        .expect("every parameter set is in VARIANT_PARTS")
}

/// The parameter set made of `parts`. The picker's chips offer every
/// strength, speed and hash, and each of the twelve mixes is a set.
fn variant_with(parts: VariantParts) -> SpxVariant {
    VARIANT_PARTS
        .iter()
        .find(|(_, p)| *p == parts)
        .map(|&(variant, _)| variant)
        .expect("every mix of a strength, a speed and a hash is a parameter set")
}

/// Lays out `add` left to right, centred in `ui`, and returns what it
/// returns. `id_salt` tells the form's lines apart.
///
/// egui places each widget as it comes, so a line's width is only known
/// once it is laid out. Rather than measure every word first, each line is
/// centred by the width it had on the last frame, which also holds when
/// words are added to a line later. When that width changes, as on a change
/// of step or of the words, the frame is thrown away and laid out again
/// before it is shown, as the Welcome screen does with the form's height.
fn centred_line<R>(
    ui: &mut egui::Ui,
    id_salt: impl egui::AsIdSalt,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let id = ui.id().with(id_salt);
    let last_w: f32 = ui.ctx().data(|d| d.get_temp(id)).unwrap_or(0.0);
    ui.horizontal(|ui| {
        ui.add_space(((ui.available_width() - last_w) / 2.0).max(0.0));
        let left = ui.cursor().left();
        let inner = add(ui);
        let w = ui.min_rect().right() - left;
        if (w - last_w).abs() > 0.5 {
            ui.ctx().data_mut(|d| d.insert_temp(id, w));
            // egui allows only so many redone passes a frame and may refuse
            // this one; the repaint then corrects it on the next frame.
            ui.ctx().request_discard("centred line changed width");
            ui.ctx().request_repaint();
        }
        inner
    })
    .inner
}

/// A parameter set's name as FIPS 205 writes it, such as "SHA2-128f".
fn variant_name(variant: SpxVariant) -> String {
    let parts = variant_parts(variant);
    format!(
        "{}-{}{}",
        if parts.shake { "SHAKE" } else { "SHA2" },
        parts.bits,
        if parts.fast { "f" } else { "s" }
    )
}

/// One row of the parameter-set picker: its name, then a chip for each of
/// `options`, the one matching `value` lit in the chosen option's colour.
/// A click sets `value`.
fn chip_row<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    colors: &AppColors,
    choice: AuthChoice,
    label: &str,
    options: &[(T, &str)],
    value: &mut T,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = CHIP_GAP;
        let (name, _) =
            ui.allocate_exact_size(egui::vec2(CHIP_LABEL_W, CHIP_H), egui::Sense::hover());
        ui.painter().text(
            name.left_center(),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(11.0),
            colors.text_muted,
        );
        for &(option, text) in options {
            if chip(ui, colors, choice, text, *value == option).clicked() {
                *value = option;
            }
        }
    });
}

/// A rounded chip: tinted and ringed in the chosen option's colour when
/// `selected`, as the button below it is; outlined in grey otherwise.
fn chip(
    ui: &mut egui::Ui,
    colors: &AppColors,
    choice: AuthChoice,
    text: &str,
    selected: bool,
) -> egui::Response {
    let font = egui::FontId::proportional(12.0);
    let text_w = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), colors.text)
        .size()
        .x;
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(text_w + 28.0, CHIP_H), egui::Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::RadioButton, enabled, selected, text)
    });

    let own = colors.auth(choice);
    let (fill, stroke, color) = if selected {
        (colors.auth_tint(choice), own, own)
    } else if enabled && (response.hovered() || response.has_focus()) {
        (egui::Color32::TRANSPARENT, colors.border2, colors.text)
    } else {
        (egui::Color32::TRANSPARENT, colors.border, colors.text_muted)
    };
    let painter = ui.painter();
    painter.rect(
        rect,
        CHIP_H / 2.0,
        fill,
        egui::Stroke::new(1.0, stroke),
        egui::StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        font,
        color,
    );

    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// The size in bytes of one signature made with `variant`.
fn signature_len(variant: SpxVariant) -> usize {
    variant.signature_len()
}

/// The second step's button: a pill in a faint tint of the chosen option's
/// colour and ringed in the colour itself, the way that option's disc looks
/// on the first step when hovered, so the two steps read as one form.
fn choice_pill_button(
    ui: &mut egui::Ui,
    colors: &AppColors,
    choice: AuthChoice,
    label: &str,
) -> egui::Response {
    let font = egui::FontId::proportional(12.5);
    let label_w = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), colors.text)
        .size()
        .x;
    let size = egui::vec2(label_w + 2.0 * 34.0, 42.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));

    let own = colors.auth(choice);
    let (fill, ring, text) = if !enabled {
        (
            egui::Color32::TRANSPARENT,
            colors.border2,
            colors.text_muted,
        )
    } else if response.hovered() || response.has_focus() {
        (own.gamma_multiply(0.2), own, own)
    } else {
        (colors.auth_tint(choice), own, own)
    };
    let painter = ui.painter();
    painter.rect(
        rect,
        rect.height() / 2.0,
        fill,
        egui::Stroke::new(1.5, ring),
        egui::StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        font,
        text,
    );

    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// One option on the form's first step: its icon on a disc, its name below.
/// A ring in the option's color shows when it is hovered or focused.
fn auth_choice_button(ui: &mut egui::Ui, colors: &AppColors, choice: AuthChoice) -> egui::Response {
    let name_gap = 10.0;
    let name_h = 16.0;
    let size = egui::vec2(CHOICE_W, CHOICE_DISC + name_gap + name_h);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let enabled = ui.is_enabled();
    let name = auth_choice_name(choice);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, name));

    let lit = enabled && (response.hovered() || response.has_focus());
    let (icon_color, name_color) = if enabled {
        (colors.auth(choice), colors.text)
    } else {
        (colors.text_muted, colors.text_muted)
    };

    let painter = ui.painter();
    let centre = egui::pos2(rect.center().x, rect.top() + CHOICE_DISC / 2.0);
    paint_choice_disc(painter, colors, choice, centre, icon_color, lit);
    painter.text(
        egui::pos2(rect.center().x, rect.top() + CHOICE_DISC + name_gap),
        egui::Align2::CENTER_TOP,
        name,
        egui::FontId::proportional(12.5),
        name_color,
    );

    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// An option's disc, in a faint tint of its color, with its icon on it in
/// `icon_color` and, when `ring`, a ring in the option's color.
fn paint_choice_disc(
    painter: &egui::Painter,
    colors: &AppColors,
    choice: AuthChoice,
    centre: egui::Pos2,
    icon_color: egui::Color32,
    ring: bool,
) {
    let radius = CHOICE_DISC / 2.0;
    painter.circle_filled(centre, radius, colors.auth_tint(choice));
    if ring {
        // Inside the disc, so the ring doesn't widen it.
        let ring_w = 1.5;
        painter.circle_stroke(
            centre,
            radius - ring_w / 2.0,
            egui::Stroke::new(ring_w, colors.auth(choice)),
        );
    }
    let icon = egui::Rect::from_center_size(centre, egui::vec2(CHOICE_ICON, CHOICE_ICON));
    paint_auth_icon(painter, choice, icon, icon_color);
}

/// Paints `choice`'s icon into `rect` in `color`, on the rail icons' 24-unit
/// grid: lines, outlined boxes and circles only, so it needs no image support
/// and takes its color the way text does. The keychain's icon follows the
/// platform: a fingerprint where it is Touch ID, a chip where it is a TPM.
fn paint_auth_icon(
    painter: &egui::Painter,
    choice: AuthChoice,
    rect: egui::Rect,
    color: egui::Color32,
) {
    let scale = rect.width() / 24.0;
    let at = |x: f32, y: f32| rect.min + egui::vec2(x, y) * scale;
    let stroke = egui::Stroke::new(1.5 * scale, color);
    let line = |points: &[(f32, f32)]| {
        let points = points.iter().map(|&(x, y)| at(x, y)).collect();
        painter.add(egui::Shape::line(points, stroke));
    };
    let frame = |x: f32, y: f32, w: f32, h: f32, corner: f32| {
        let rect = egui::Rect::from_min_size(at(x, y), egui::vec2(w, h) * scale);
        painter.rect_stroke(rect, corner * scale, stroke, egui::StrokeKind::Middle);
    };
    // Points along a circle, from one angle to the other in degrees, with
    // 0° to the right and 90° straight down.
    let arc = |x: f32, y: f32, r: f32, from: f32, to: f32| -> Vec<(f32, f32)> {
        (0..=24)
            .map(|i| {
                let a = (from + (to - from) * i as f32 / 24.0).to_radians();
                (x + r * a.cos(), y + r * a.sin())
            })
            .collect()
    };
    // An arch over (12, 12): legs of their own lengths, joined by the top
    // half of a circle, drawn as one stroke so the joins stay smooth.
    let arch = |r: f32, left_foot: f32, right_foot: f32| {
        let mut points = vec![(12.0 - r, left_foot)];
        points.extend(arc(12.0, 12.0, r, 180.0, 360.0));
        points.push((12.0 + r, right_foot));
        line(&points);
    };

    match choice {
        AuthChoice::Keychain if cfg!(target_os = "macos") => {
            // A fingerprint: nested ridges, open at the bottom.
            line(&arc(12.0, 12.0, 9.5, 200.0, 340.0));
            arch(6.5, 17.0, 15.0);
            arch(3.5, 20.0, 18.5);
            line(&[(12.0, 11.5), (12.0, 21.0)]);
        }
        AuthChoice::Keychain => {
            // A chip: a die in its package, three pins a side.
            frame(6.0, 6.0, 12.0, 12.0, 1.5);
            frame(9.5, 9.5, 5.0, 5.0, 0.5);
            for p in [9.0, 12.0, 15.0] {
                line(&[(p, 3.0), (p, 6.0)]);
                line(&[(p, 18.0), (p, 21.0)]);
                line(&[(3.0, p), (6.0, p)]);
                line(&[(18.0, p), (21.0, p)]);
            }
        }
        AuthChoice::Fido2 => {
            // A security key: the body with its touch pad, and the plug.
            frame(7.0, 2.0, 10.0, 13.0, 2.5);
            painter.circle_stroke(at(12.0, 7.5), 2.0 * scale, stroke);
            frame(9.5, 15.0, 5.0, 6.0, 0.5);
            line(&[(11.0, 17.5), (11.0, 19.0)]);
            line(&[(13.0, 17.5), (13.0, 19.0)]);
        }
        AuthChoice::Password => {
            // A padlock with a typed password's dots on its body.
            frame(3.5, 10.5, 17.0, 11.0, 2.0);
            let mut shackle = vec![(7.5, 10.5)];
            shackle.extend(arc(12.0, 7.0, 4.5, 180.0, 360.0));
            shackle.push((16.5, 10.5));
            line(&shackle);
            for x in [8.5, 12.0, 15.5] {
                painter.circle_filled(at(x, 16.0), 1.1 * scale, color);
            }
        }
        AuthChoice::Trezor => {
            // A hardware wallet: the body, its screen and two buttons.
            frame(6.0, 2.0, 12.0, 20.0, 3.0);
            frame(8.5, 5.0, 7.0, 8.0, 1.0);
            line(&[(9.5, 17.0), (11.0, 17.0)]);
            line(&[(13.0, 17.0), (14.5, 17.0)]);
        }
    }
}

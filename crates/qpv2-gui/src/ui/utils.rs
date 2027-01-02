//! Shared UI helpers for the Flight Deck design language: hairline
//! panels, data rows, instrument backgrounds, and micro-animations.

use eframe::egui;
use qpv2_core::types::AuthMethod;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::gui_tx::Needs;
use crate::types::{label_font, AppColors, Status, TransactionFlow, TransactionStatus};
use crate::App;

/// Middle-truncate a long identifier so table rows stay one line, keeping
/// `head` leading and `tail` trailing characters. Char-based so multi-byte
/// text (e.g. filesystem paths) can't split a code point.
///
/// Use this for values whose two ends both carry meaning — addresses,
/// public keys, node IDs, outpoints. Use [`truncate_tail`] for text that is
/// front-loaded instead.
pub(crate) fn truncate_middle(s: &str, head: usize, tail: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= head + tail + 1 {
        return s.to_string();
    }
    let head_s: String = chars[..head].iter().collect();
    let tail_s: String = chars[chars.len() - tail..].iter().collect();
    format!("{}…{}", head_s, tail_s)
}

/// Middle-truncate to a total width rather than an explicit head and tail,
/// splitting the budget evenly. A budget under 8 characters leaves too
/// little either side to identify anything, so the value is left whole and
/// the caller's column overflows visibly instead of silently misleading.
pub(crate) fn truncate_middle_to(s: &str, max_chars: usize) -> String {
    if max_chars < 8 {
        return s.to_string();
    }
    let keep = (max_chars - 1) / 2;
    truncate_middle(s, keep, keep)
}

/// Tail-truncate front-loaded text, where the end carries no information —
/// a version string like `0.209.0 (d166e28 2026-07-29)` is identified by
/// its number, not its build hash.
pub(crate) fn truncate_tail(s: &str, max_chars: usize) -> String {
    let n = s.chars().count();
    if n <= max_chars {
        return s.to_string();
    }
    let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", head)
}

impl App {
    pub(crate) fn compute_dao_apc(&self) -> String {
        let tip = match &self.node_status.tip_header {
            Some(h) => h,
            None => return "--".to_string(),
        };
        let prev = match &self.node_status.apc_baseline_header {
            Some(h) => h,
            None => return "--".to_string(),
        };
        match compute_apc(prev, tip) {
            Some(apc) => format!("{:.2}%", apc * 100.0),
            None => "--".to_string(),
        }
    }

    /// Instrument background for the unlocked screen: solid canvas plus
    /// a faint graph-paper grid and a very slow accent sweep band that
    /// crosses the screen — the "ambient" layer of the motion budget.
    pub(crate) fn draw_unlocked_bg(&self, ui: &mut egui::Ui) {
        draw_instrument_bg(ui, &self.colors, true);
    }

    /// Background for the Welcome / Locked terminal screens: same grid,
    /// stronger sweep, plus HUD corner brackets framing the viewport.
    pub(crate) fn draw_gradient_bg(&self, ui: &mut egui::Ui, _animate: bool) {
        draw_instrument_bg(ui, &self.colors, true);
        let rect = ui.clip_rect().shrink(18.0);
        draw_frame_brackets(ui.painter(), rect, 26.0, self.colors.accent3);
    }

    /// Render the current status as a single mono log line:
    /// `[ OK ] message` / `[ERR ] message`. An error and a sent transaction
    /// end in a copy icon for the full error or hash.
    ///
    /// `one_line` is for the bottom bar, which has room for one line: a long
    /// message is cut with "…" and shown whole on hover. Otherwise it wraps
    /// at the caller's width (e.g. the Welcome screen).
    pub(crate) fn show_status(&self, ui: &mut egui::Ui, one_line: bool) {
        let c = &self.colors;
        let (tag, tag_color, msg, msg_color, copy) = match &self.status {
            Status::None => return,
            Status::Info(msg) => ("[ OK ]", c.accent2, msg.clone(), c.text, None),
            Status::Sent(hash) => (
                "[ OK ]",
                c.accent2,
                format!("Transaction sent 0x{}", truncate_middle(hash, 8, 8)),
                c.text,
                Some(format!("0x{}", hash)),
            ),
            Status::Error(msg) => ("[ERR ]", c.danger, msg.clone(), c.danger, Some(msg.clone())),
        };
        let row = |ui: &mut egui::Ui| {
            ui.label(
                egui::RichText::new(tag)
                    .font(label_font(10.0))
                    .color(tag_color),
            );
            let text = egui::RichText::new(msg).size(12.0).color(msg_color);
            if one_line {
                // Leaves room for the copy icon and the bar's clock.
                let max_w = (ui.available_width() - STATUS_BAR_RESERVED_W).max(0.0);
                ui.scope(|ui| {
                    ui.set_max_width(max_w);
                    ui.add(egui::Label::new(text).truncate());
                });
            } else {
                ui.add(egui::Label::new(text).wrap());
            }
            if let Some(copy) = &copy {
                copy_icon(ui, c, copy);
            }
        };
        if one_line {
            ui.horizontal(row);
        } else {
            // Plain `horizontal` would let the label run past the caller's
            // width instead of wrapping at it.
            ui.horizontal_wrapped(row);
        }
    }

    /// Clear a finished transaction status when navigating between tabs.
    pub(crate) fn reset_finished_tx_status(&mut self) {
        if matches!(
            self.tx_status,
            TransactionStatus::Success(_) | TransactionStatus::Error(_)
        ) {
            self.tx_status = TransactionStatus::Idle;
        }
    }

    /// TransactionStatus progression rendered as terminal log lines.
    /// `owns` scopes the log to the calling screen's own flows — the status
    /// slot is shared, and a DAO transaction's progress must not read as a
    /// transfer's, nor a multisig file's as either. A finished transaction's
    /// result shows in the status bar instead (`report_finished_tx_status`).
    pub(crate) fn draw_tx_status_log(
        &mut self,
        ui: &mut egui::Ui,
        owns: fn(TransactionFlow) -> bool,
    ) {
        let owns = self.active_tx_flow.is_some_and(owns);
        let finished = matches!(
            self.tx_status,
            TransactionStatus::Idle | TransactionStatus::Success(_) | TransactionStatus::Error(_)
        );
        if finished || !owns {
            return;
        }
        let c = &self.colors;
        ui.add_space(10.0);
        let mut stop_checking = false;

        match &self.tx_status {
            TransactionStatus::Idle
            | TransactionStatus::Success(_)
            | TransactionStatus::Error(_) => {}
            TransactionStatus::Building => log_line(
                ui,
                "[BUILD]",
                c.text_muted,
                "Building transaction...",
                c.text_muted,
                false,
            ),
            TransactionStatus::AwaitingSignature => {
                log_line(
                    ui,
                    "[SIGN ]",
                    c.accent,
                    "Awaiting signature authorization...",
                    c.text,
                    true,
                );
                // A Trezor signs on its own screen and a security key waits
                // for a touch, so say where to look. Indented to start under
                // the message, so the tag column holds only tags.
                let indent = log_line_dot_indent(ui, "[SIGN ]");
                if matches!(
                    self.auth_method,
                    Some(qpv2_core::types::AuthMethod::Trezor { .. })
                ) {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add_space(indent);
                        device_waiting_line(ui, c, TREZOR_WAITING_TEXT);
                    });
                } else if matches!(
                    self.auth_method,
                    Some(qpv2_core::types::AuthMethod::Fido2 { .. })
                ) {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add_space(indent);
                        fido2_waiting_line(ui, c);
                    });
                }
            }
            TransactionStatus::InReview { tx: review_tx, .. } => log_line(
                ui,
                "[CHECK]",
                c.accent,
                match review_tx.needs() {
                    Needs::OurSignature | Needs::OurSignatureAndOthers => {
                        "Not signed yet. Check what it does, then sign it."
                    }
                    Needs::Nothing => "It has all its signatures. Not sent yet.",
                    Needs::OthersSignatures => "Other signers still have to sign it.",
                    Needs::Saving => "It has signatures its file doesn't. Save it.",
                },
                c.text,
                // Waiting on the user, for as long as they like: not work in
                // progress, so no animation to keep redrawing.
                false,
            ),
            TransactionStatus::Sending => log_line(
                ui,
                "[SEND ]",
                c.accent,
                "Submitting transaction...",
                c.text,
                true,
            ),
            TransactionStatus::Uncertain { hash, .. } => {
                let message = format!("Send result uncertain. Checking 0x{}...", hash);
                stop_checking = log_line_with_stop(ui, c, "[SEND ]", c.warn, &message, "Stop");
            }
        }

        if stop_checking {
            self.stop_checking_submission();
        }
    }
}

/// Width the bottom bar keeps free to the right of a one-line status: its
/// copy icon and the clock.
const STATUS_BAR_RESERVED_W: f32 = 160.0;

/// How long the copy icon shows a check mark after a click, in seconds.
const COPIED_FLASH_SECS: f64 = 1.5;

/// A small copy icon for `text`: two overlapping sheets, muted until
/// hovered. A click turns it into a check mark for a moment, and the line it
/// sits on stays as it was.
pub(crate) fn copy_icon(ui: &mut egui::Ui, colors: &AppColors, text: &str) {
    // Keyed by the text, so a different message starts out unchecked.
    let id = egui::Id::new(("copy_icon", text));
    let now = ui.input(|i| i.time);
    let copied_at = ui
        .data(|d| d.get_temp::<f64>(id))
        .filter(|t| now - t < COPIED_FLASH_SECS);

    let (rect, response) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::click());
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text("Copy");
    if response.clicked() {
        ui.ctx().copy_text(text.to_string());
        ui.data_mut(|d| d.insert_temp(id, now));
    }

    // A 12 px glyph centred in the 16 px hit area.
    let origin = rect.center() - egui::vec2(6.0, 6.0);
    let at = |x: f32, y: f32| origin + egui::vec2(x, y);
    let painter = ui.painter();
    if let Some(t) = copied_at {
        let check = egui::Stroke::new(1.4, colors.accent2);
        painter.add(egui::Shape::line(
            vec![at(1.5, 6.5), at(4.5, 9.5), at(10.5, 3.0)],
            check,
        ));
        // Repaint when the flash ends, so the icon turns back on its own.
        ui.ctx()
            .request_repaint_after(Duration::from_secs_f64(COPIED_FLASH_SECS - (now - t)));
    } else {
        let color = if response.hovered() {
            colors.accent
        } else {
            colors.text_muted
        };
        let stroke = egui::Stroke::new(1.2, color);
        // The back sheet: only the edges the front one leaves showing.
        painter.add(egui::Shape::line(
            vec![
                at(4.0, 8.0),
                at(0.5, 8.0),
                at(0.5, 0.5),
                at(8.0, 0.5),
                at(8.0, 4.0),
            ],
            stroke,
        ));
        painter.rect_stroke(
            egui::Rect::from_min_max(at(4.0, 4.0), at(11.5, 11.5)),
            0.0,
            stroke,
            egui::StrokeKind::Inside,
        );
    }
}

/// Extract the DAO accumulated rate (AR) from a block header.
/// AR is stored as a u64 at bytes 8..16 of the `dao` field, scaled by 10^16.
pub(crate) fn extract_ar(header: &ckb_types::core::HeaderView) -> f64 {
    let dao_data = header.dao().raw_data();
    let ar = u64::from_le_bytes(dao_data[8..16].try_into().unwrap());
    ar as f64 / 1e16
}

/// Compute the annualized percentage compensation from two headers.
/// Returns `None` if the time span is too short (< 1 second).
pub(crate) fn compute_apc(
    deposit_header: &ckb_types::core::HeaderView,
    tip_header: &ckb_types::core::HeaderView,
) -> Option<f64> {
    let ar_deposit = extract_ar(deposit_header);
    let ar_tip = extract_ar(tip_header);
    if ar_deposit <= 0.0 {
        return None;
    }

    let deposit_ts = deposit_header.timestamp();
    let tip_ts = tip_header.timestamp();
    let elapsed_ms = tip_ts.saturating_sub(deposit_ts) as f64;

    const YEAR_MS: f64 = 365.25 * 24.0 * 3_600_000.0;
    // Reject if headers are identical or too close (< 1 second).
    if elapsed_ms < 1_000.0 {
        return None;
    }

    let growth = ar_tip / ar_deposit;
    let apc = growth.powf(YEAR_MS / elapsed_ms) - 1.0;
    Some(apc)
}

pub(crate) fn format_duration_ms(ms: u64, verbose: bool) -> String {
    let secs = ms / 1000;
    let mins = secs / 60;
    let hours = mins / 60;
    let days = hours / 24;

    if verbose {
        format!("{}d {}h {}m {}s", days, hours % 24, mins % 60, secs % 60)
    } else if days > 0 {
        format!("{}d {}h", days, hours % 24)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins % 60)
    } else {
        format!("{}m", mins)
    }
}

/// Split a shannon amount into a thousands-separated integer part and
/// an 8-digit fractional part ("12,480", "32000000"). Callers render
/// the fraction dimmer so full precision is visible without shouting.
pub(crate) fn ckb_split(shannons: u64) -> (String, String) {
    let int = shannons / crate::types::CKB_DECIMAL_PLACES;
    let frac = shannons % crate::types::CKB_DECIMAL_PLACES;
    (group_thousands(int), format!("{:08}", frac))
}

/// Format an integer with comma thousands separators.
pub(crate) fn group_thousands(mut n: u64) -> String {
    let mut parts = Vec::new();
    loop {
        let chunk = n % 1000;
        n /= 1000;
        if n == 0 {
            parts.push(format!("{}", chunk));
            break;
        }
        parts.push(format!("{:03}", chunk));
    }
    parts.reverse();
    parts.join(",")
}

/// Solid canvas + faint graph-paper grid + slow ambient accent sweep.
pub(crate) fn draw_instrument_bg(ui: &mut egui::Ui, colors: &AppColors, sweep: bool) {
    let rect = ui.clip_rect();
    let painter = ui.painter();

    painter.rect_filled(rect, 0.0, colors.bg);

    // Graph-paper grid: 1px hairlines every 48px, barely above the bg.
    let grid = egui::Color32::from_rgba_unmultiplied(100, 125, 135, 9);
    let spacing = 48.0;
    let mut gx = rect.left() + spacing;
    while gx < rect.right() {
        painter.vline(gx, rect.y_range(), egui::Stroke::new(1.0, grid));
        gx += spacing;
    }
    let mut gy = rect.top() + spacing;
    while gy < rect.bottom() {
        painter.hline(rect.x_range(), gy, egui::Stroke::new(1.0, grid));
        gy += spacing;
    }

    // Ambient sweep: a soft vertical band of accent drifting across the
    // canvas once every ~16 seconds. Trailing gradient, sharp leading
    // edge — like a radar refresh.
    if sweep {
        let t = ui.input(|i| i.time) as f32;
        let period = 16.0;
        let phase = (t % period) / period;
        let band_w = rect.width() * 0.22;
        let head_x = rect.left() + phase * (rect.width() + band_w);

        let mut mesh = egui::Mesh::default();
        let a = colors.accent;
        let head = egui::Color32::from_rgba_unmultiplied(a.r(), a.g(), a.b(), 7);
        let tail = egui::Color32::TRANSPARENT;
        let x0 = head_x - band_w;
        let x1 = head_x;
        mesh.colored_vertex(egui::pos2(x0, rect.top()), tail);
        mesh.colored_vertex(egui::pos2(x1, rect.top()), head);
        mesh.colored_vertex(egui::pos2(x1, rect.bottom()), head);
        mesh.colored_vertex(egui::pos2(x0, rect.bottom()), tail);
        mesh.add_triangle(0, 1, 2);
        mesh.add_triangle(0, 2, 3);
        painter.add(egui::Shape::mesh(mesh));

        // ~20fps is plenty for a slow ambient drift and far cheaper
        // than a per-frame repaint.
        ui.ctx().request_repaint_after(Duration::from_millis(50));
    }
}

/// HUD-style corner brackets framing `rect`.
pub(crate) fn draw_frame_brackets(
    painter: &egui::Painter,
    rect: egui::Rect,
    arm: f32,
    color: egui::Color32,
) {
    let s = egui::Stroke::new(1.0, color);
    let r = rect;
    // Top-left.
    painter.line_segment([r.left_top(), r.left_top() + egui::vec2(arm, 0.0)], s);
    painter.line_segment([r.left_top(), r.left_top() + egui::vec2(0.0, arm)], s);
    // Top-right.
    painter.line_segment([r.right_top(), r.right_top() + egui::vec2(-arm, 0.0)], s);
    painter.line_segment([r.right_top(), r.right_top() + egui::vec2(0.0, arm)], s);
    // Bottom-left.
    painter.line_segment([r.left_bottom(), r.left_bottom() + egui::vec2(arm, 0.0)], s);
    painter.line_segment(
        [r.left_bottom(), r.left_bottom() + egui::vec2(0.0, -arm)],
        s,
    );
    // Bottom-right.
    painter.line_segment(
        [r.right_bottom(), r.right_bottom() + egui::vec2(-arm, 0.0)],
        s,
    );
    painter.line_segment(
        [r.right_bottom(), r.right_bottom() + egui::vec2(0.0, -arm)],
        s,
    );
}

/// The standard panel frame: surface fill, 1px hairline, sharp
/// corners, 14px padding. Every content block sits in one of these.
pub(crate) fn panel_frame(colors: &AppColors) -> egui::Frame {
    egui::Frame::new()
        .fill(colors.surface)
        .stroke(egui::Stroke::new(1.0, colors.border))
        .inner_margin(14.0)
}

/// Pin a popup above the modal panel it was opened from: a
/// [`egui::ComboBox`]'s option list, or any [`egui::Popup`] made from the
/// response of the widget that opens it. `combo` is that widget's response.
///
/// Fixing https://github.com/quantumpurse/quantum-purse-v2/issues/7
///
/// Reopening a modal lifts its panel above the layer the popup left
/// behind in an earlier session, and a click whose press and release land
/// in the same pass — a trackpad tap — leaves it there, so the list opens
/// behind the opaque panel. The sublayer re-pins it above the panel every
/// pass. Both layers must sit at `Order::Foreground`, which is where egui
/// puts ComboBox popups.
pub(crate) fn pin_popup_above_modal(ui: &egui::Ui, combo: &egui::Response) {
    // Only dialogs need this. On the Welcome screen the form sits on the background layer,
    // and egui forbids linking that to the dropdown's foreground layer (debug builds abort).
    if ui.layer_id().order != egui::Order::Foreground {
        return;
    }
    ui.ctx().set_sublayer(
        ui.layer_id(),
        egui::LayerId::new(
            egui::Order::Foreground,
            egui::Popup::default_response_id(combo),
        ),
    );
}

/// Sequential section codes ("01", "02", ...) handed out in render
/// order, so a conditionally skipped section never leaves a gap in a
/// screen's numbering.
#[derive(Default)]
pub(crate) struct SectionCounter(u8);

impl SectionCounter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The next two-digit section code.
    pub(crate) fn next_code(&mut self) -> String {
        self.0 += 1;
        format!("{:02}", self.0)
    }
}

/// Section header: `CODE // TITLE` in tiny uppercase label type with a
/// hairline rule filling the remaining width.
pub(crate) fn section_header(ui: &mut egui::Ui, colors: &AppColors, code: &str, title: &str) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(code)
                .font(label_font(10.0))
                .color(colors.accent),
        );
        ui.label(
            egui::RichText::new(title.to_uppercase())
                .font(label_font(10.0))
                .color(colors.text_muted),
        );
        let remaining = ui.available_width();
        if remaining > 8.0 {
            let (rule, _) =
                ui.allocate_exact_size(egui::vec2(remaining, 10.0), egui::Sense::hover());
            ui.painter().hline(
                egui::Rangef::new(rule.left() + 6.0, rule.right()),
                rule.center().y,
                egui::Stroke::new(1.0, colors.border),
            );
        }
    });
}

/// Label-left / value-right row inside a panel. Label renders in tiny
/// uppercase, value in body mono.
pub(crate) fn data_row(ui: &mut egui::Ui, colors: &AppColors, label: &str, value: &str) {
    data_row_colored(ui, colors, label, value, colors.text);
}

pub(crate) fn data_row_colored(
    ui: &mut egui::Ui,
    colors: &AppColors,
    label: &str,
    value: &str,
    value_color: egui::Color32,
) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(label.to_uppercase())
                .font(label_font(9.5))
                .color(colors.text_muted),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(value).size(12.5).color(value_color));
        });
    });
}

/// Checkbox marking a mnemonic import as coming from the Quantum Purse
/// v1 web wallet, which used a different single-sig address format.
/// Turns amber when checked, since it changes which addresses the wallet
/// derives. Shown on the second step of the create / import form.
pub(crate) fn v1_import_checkbox(
    ui: &mut egui::Ui,
    colors: &AppColors,
    checked: &mut bool,
) -> egui::Response {
    let label = if *checked { colors.warn } else { colors.text };
    ui.scope(|ui| {
        if *checked {
            // Tint the checkmark to match; egui draws it with the
            // interact-state fg_stroke.
            let v = ui.visuals_mut();
            v.widgets.inactive.fg_stroke.color = colors.warn;
            v.widgets.hovered.fg_stroke.color = colors.warn;
            v.widgets.active.fg_stroke.color = colors.warn;
        }
        ui.checkbox(
            checked,
            egui::RichText::new("I'm coming from Quantum Purse v1")
                .size(11.5)
                .color(label),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
    })
    .inner
}

/// A wallet's type as its badges show it: the AUTH column on the Wallets
/// and Accounts pages, and the wallet switcher.
pub(crate) fn auth_badge_label(auth_method: &AuthMethod) -> &'static str {
    match auth_method {
        AuthMethod::Password => "PASSWORD",
        AuthMethod::Keychain => keychain::short_name(),
        AuthMethod::Fido2 { .. } => "FIDO2",
        AuthMethod::Trezor { .. } => "TREZOR",
    }
}

/// Tiny uppercase badge in a tinted, hairline-stroked box.
pub(crate) fn badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    let tint = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 24);
    egui::Frame::new()
        .fill(tint)
        .stroke(egui::Stroke::new(
            1.0,
            egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90),
        ))
        .inner_margin(egui::Margin::symmetric(5, 2))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(text.to_uppercase())
                    .font(label_font(8.5))
                    .color(color),
            );
        });
}

/// One QR module (square), in points: 3 pixels on a Retina screen. A CKB
/// address (116 characters) makes a 45-module code, 53 modules with its
/// border, so the code is about an 80-point square.
const QR_MODULE: f32 = 1.5;
/// The fewest screen pixels a module may take: below 2, a phone camera
/// struggles to tell one module from the next.
const QR_MODULE_MIN_PX: f32 = 2.0;
/// Light modules around the code, the margin the QR standard asks for so a
/// scanner can find its edges.
const QR_BORDER: i32 = 4;

/// The largest side of an address's QR thumbnail, in points: small enough
/// for a 30-point table row, where it replaces a COPY button.
const QR_THUMB_MAX: f32 = 24.0;

/// A small copy of the address's QR code, for the end of a table row. It's
/// drawn in the theme's colours, since a white square on every row would
/// glare in the dark theme, so it isn't meant for scanning: hovering it shows
/// the full-size code. The caller acts on a click.
pub(crate) fn address_qr_thumb(
    ui: &mut egui::Ui,
    colors: &AppColors,
    address: &str,
) -> egui::Response {
    use egui::emath::GuiRounding;

    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(QR_THUMB_MAX, QR_THUMB_MAX), egui::Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    // A code that can't be made leaves the square empty, and hovering it
    // says why (see `show_address_qr`).
    if let Ok(qr) = cached_qr(ui.ctx(), address) {
        // A module is a whole number of screen pixels where that fits, so
        // the code stays sharp: one pixel each on a Retina screen, where a
        // 45-module address code is 22.5 points. On a non-Retina screen a
        // pixel each doesn't fit, so a module shrinks under a pixel and blurs.
        let ppp = ui.ctx().pixels_per_point();
        let n = qr.size() as f32;
        let px = (QR_THUMB_MAX * ppp / n).floor();
        let module = if px >= 1.0 {
            px / ppp
        } else {
            QR_THUMB_MAX / n
        };
        let side = n * module;
        let origin = (rect.center() - egui::vec2(side, side) / 2.0).round_to_pixels(ppp);
        let color = if response.hovered() {
            colors.text
        } else {
            colors.text_muted
        };
        paint_qr_modules(ui.painter(), &qr, origin, module, color);
    }
    show_address_qr(&response, colors, address);
    response
}

/// Shows the address's QR code while `response`, its thumbnail, is hovered.
/// It opens above the thumbnail, not below where tooltips go: the pointer's
/// arrow or hand hangs below its tip, so a code shown below would sit partly
/// under the pointer. Its right edge lines up with the thumbnail's, which
/// ends a row, so the code never runs off the window. The code is black on
/// white whatever the theme, since scanners read dark on light most reliably.
fn show_address_qr(response: &egui::Response, colors: &AppColors, address: &str) {
    use egui::emath::GuiRounding;

    egui::Popup::from_response(response)
        .kind(egui::PopupKind::Tooltip)
        .open(response.hovered())
        .align(egui::RectAlign::TOP_END)
        .gap(6.0)
        .sense(egui::Sense::hover())
        .show(|ui| {
            let qr = match cached_qr(ui.ctx(), address) {
                Ok(qr) => qr,
                Err(e) => {
                    ui.label(egui::RichText::new(format!("No QR code: {e}")).color(colors.danger));
                    return;
                }
            };
            // A module is a whole number of screen pixels, at least two, and
            // the code starts on a pixel edge. Otherwise module edges blur
            // into grey on displays scaled by, say, 1.5, which a code this
            // small can't afford.
            let ppp = ui.ctx().pixels_per_point();
            let module = (QR_MODULE * ppp).round().max(QR_MODULE_MIN_PX) / ppp;
            let n = qr.size();
            let side = (n + 2 * QR_BORDER) as f32 * module;
            let (rect, _) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::hover());
            let origin = rect.min.round_to_pixels(ppp);
            let painter = ui.painter();
            painter.rect_filled(
                egui::Rect::from_min_size(origin, rect.size()),
                0.0,
                egui::Color32::WHITE,
            );
            let border = QR_BORDER as f32 * module;
            paint_qr_modules(
                painter,
                &qr,
                origin + egui::vec2(border, border),
                module,
                egui::Color32::BLACK,
            );
        });
}

/// Paints `qr`'s dark modules, `module` points each, from `origin`. Each
/// row's dark modules are painted as runs, one rectangle per run, so
/// neighbouring squares meet without hairline seams between them.
fn paint_qr_modules(
    painter: &egui::Painter,
    qr: &qrcodegen::QrCode,
    origin: egui::Pos2,
    module: f32,
    color: egui::Color32,
) {
    let n = qr.size();
    for y in 0..n {
        let mut x = 0;
        while x < n {
            if !qr.get_module(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < n && qr.get_module(x, y) {
                x += 1;
            }
            let min = origin + egui::vec2(start as f32 * module, y as f32 * module);
            let size = egui::vec2((x - start) as f32 * module, module);
            painter.rect_filled(egui::Rect::from_min_size(min, size), 0.0, color);
        }
    }
}

/// An address's QR code, or why it couldn't be made into one.
type QrResult = Result<Arc<qrcodegen::QrCode>, String>;

/// Each address's QR code, filed under the address itself: a lookup compares
/// the whole address, so a code is only ever found for the address it was
/// made from. The type is private, so only `cached_qr` can put a code in.
#[derive(Clone, Default)]
struct QrCodes(HashMap<String, QrResult>);

/// `address` as a QR code, encoded the first time it's asked for and kept in
/// memory for the session, never saved. Every row paints its thumbnail every
/// frame, and one encoding takes about 0.4 ms in a release build, 3 ms in a
/// debug one, too slow to repeat for every row. A code takes about 2 KB.
fn cached_qr(ctx: &egui::Context, address: &str) -> QrResult {
    ctx.data_mut(|d| {
        let codes = &mut d
            .get_temp_mut_or_default::<QrCodes>(egui::Id::new("address-qr-codes"))
            .0;
        if let Some(qr) = codes.get(address) {
            return qr.clone();
        }
        let qr = qrcodegen::QrCode::encode_text(address, qrcodegen::QrCodeEcc::Medium)
            .map(Arc::new)
            .map_err(|e| e.to_string());
        codes.insert(address.to_owned(), qr.clone());
        qr
    })
}

/// What a hold button did this frame.
pub(crate) struct Hold {
    /// How far through the hold the press is, 0 to 1; 0 when not held.
    pub(crate) progress: f32,
    /// True on the frame the hold completes.
    pub(crate) fired: bool,
    /// True on the frame a press ends before the hold completes: the user
    /// clicked, and may not know the button has to be held.
    pub(crate) released_early: bool,
    /// The button, for a caller that paints its own label over it.
    pub(crate) rect: egui::Rect,
}

/// A hold in progress on one hold button.
#[derive(Clone, Copy)]
struct HoldInProgress {
    /// When the press began.
    since: f64,
    /// The last frame the button was drawn with the press still on it.
    seen_frame: u64,
}

/// Ghost button in `color` that fires only after being held for
/// `hold_secs`, by a pointer press that begins on it, or by Space or Enter
/// while it has keyboard focus. It doesn't show the progress itself: the
/// caller does, so the gesture is visible at all times, with
/// `paint_hold_fill` or a drawing of its own over `Hold::rect`. `id` keys
/// the press timer and must be unique per button.
pub(crate) fn hold_button(
    ui: &mut egui::Ui,
    id: egui::Id,
    label: &str,
    color: egui::Color32,
    size: egui::Vec2,
    hold_secs: f64,
    hover: Option<&str>,
) -> Hold {
    let btn = egui::Button::new(
        egui::RichText::new(label)
            .font(label_font(11.0))
            .color(color),
    )
    .fill(egui::Color32::TRANSPARENT)
    .stroke(egui::Stroke::new(
        1.0,
        egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90),
    ))
    .corner_radius(0.0)
    .min_size(size);
    hold_styled_button(ui, id, btn, hold_secs, hover)
}

/// `hold_button` for a button the caller styles.
pub(crate) fn hold_styled_button(
    ui: &mut egui::Ui,
    id: egui::Id,
    btn: egui::Button<'_>,
    hold_secs: f64,
    hover: Option<&str>,
) -> Hold {
    // A hold left behind by a button that vanished half-way through, as when
    // its dialog is closed with Escape, must not finish a later press. So one
    // counts only if the button was drawn with it on the frame before.
    let frame = ui.ctx().cumulative_frame_nr();
    let stored: Option<HoldInProgress> = ui.ctx().memory(|m| m.data.get_temp(id));
    let held_last_frame = stored.filter(|hold| hold.seen_frame + 1 >= frame);
    let resp = ui.add(btn);
    let resp = match hover {
        Some(text) => resp.on_hover_text(text),
        None => resp,
    };

    // Once a hold fires, that physical press is spent: after a deleted row
    // disappears, the next row shifts under the still-held pointer and would
    // otherwise start charging immediately — cascading into the wrong
    // wallet. Latched until release, and shared by every hold button since
    // there is one pointer.
    let consumed_id = egui::Id::new("hold-button-press-consumed");
    let mut consumed: bool = ui
        .ctx()
        .memory(|m| m.data.get_temp(consumed_id).unwrap_or(false));
    let pointer_down = ui.input(|i| i.pointer.primary_down());
    let key_down = ui.input(|i| i.key_down(egui::Key::Space) || i.key_down(egui::Key::Enter));
    // A new press ends it too, and counts from this frame: a window the hold
    // opened, such as a Save dialog, can take the release, which then never
    // shows here.
    let pressed_now = ui.input(|i| i.pointer.primary_pressed());
    if consumed && (pressed_now || (!pointer_down && !key_down)) {
        ui.ctx().memory_mut(|m| m.data.remove::<bool>(consumed_id));
        consumed = false;
    }

    // Read the pointer directly instead of is_pointer_button_down_on():
    // egui drops that flag once a press outlives its max click duration
    // (~0.8s), which silently cancelled long holds. The press must start on
    // the button AND stay over it — dragging off cancels, like a regular
    // button. A key hold counts only while the button has keyboard focus.
    let pointer_on = pointer_down
        && ui.input(|i| {
            i.pointer
                .press_origin()
                .is_some_and(|p| resp.rect.contains(p))
                && i.pointer
                    .latest_pos()
                    .is_some_and(|p| resp.rect.contains(p))
        });
    // The press must also begin while the button is drawn: one that was
    // already down when the button appeared under it never counts.
    let pointer_held = pointer_on && (pressed_now || held_last_frame.is_some());
    // Reading input directly bypasses egui's disabled state, so a disabled
    // button is ruled out here.
    let held = ui.is_enabled() && !consumed && (pointer_held || (key_down && resp.has_focus()));

    let mut hold = Hold {
        progress: 0.0,
        fired: false,
        released_early: false,
        rect: resp.rect,
    };
    if held {
        let now = ui.input(|i| i.time);
        let since = held_last_frame.map_or(now, |hold| hold.since);
        hold.progress = ((now - since) / hold_secs).clamp(0.0, 1.0) as f32;
        if hold.progress >= 1.0 {
            hold.fired = true;
            ui.ctx().memory_mut(|m| {
                m.data.remove::<HoldInProgress>(id);
                m.data.insert_temp(consumed_id, true);
            });
        } else {
            let seen = HoldInProgress {
                since,
                seen_frame: frame,
            };
            ui.ctx().memory_mut(|m| m.data.insert_temp(id, seen));
        }
        ui.ctx().request_repaint();
    } else if stored.is_some() {
        // Released early, or left behind: disarm so the next press starts
        // from zero. Only a press that was on the button the frame before
        // was let go; one left behind ended while the button was gone.
        hold.released_early = held_last_frame.is_some();
        ui.ctx().memory_mut(|m| m.data.remove::<HoldInProgress>(id));
    }
    hold
}

/// A hold button's flat progress fill: `hold.progress` of the button from
/// the left, in `color`. Paint it right after `hold_button`.
pub(crate) fn paint_hold_fill(ui: &egui::Ui, hold: &Hold, color: egui::Color32) {
    if hold.progress <= 0.0 {
        return;
    }
    let r = hold.rect;
    ui.painter().rect_filled(
        egui::Rect::from_min_size(r.min, egui::vec2(r.width() * hold.progress, r.height())),
        0.0,
        egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 60),
    );
}

/// Primary action button: solid accent fill, near-black uppercase
/// label, sharp corners.
pub(crate) fn accent_button(
    colors: &AppColors,
    text: &str,
    size: egui::Vec2,
) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(text.to_uppercase())
            .font(label_font(11.0))
            .color(colors.bg),
    )
    .fill(colors.accent)
    .stroke(egui::Stroke::NONE)
    .corner_radius(0.0)
    .min_size(size)
}

/// Secondary action button: transparent fill, hairline border, accent
/// uppercase label.
pub(crate) fn ghost_button(
    colors: &AppColors,
    text: &str,
    size: egui::Vec2,
) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(text.to_uppercase())
            .font(label_font(11.0))
            .color(colors.accent),
    )
    .fill(egui::Color32::TRANSPARENT)
    .stroke(egui::Stroke::new(1.0, colors.border2))
    .corner_radius(0.0)
    .min_size(size)
}

/// Tiny uppercase label above a wrapped mono value — used for long
/// addresses that don't fit a label/value row. A warning is drawn in red.
pub(crate) fn detail_field(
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

const SYNC_CELL_W: f32 = 6.0;
const SYNC_CELL_GAP: f32 = 2.0;

/// Width of a sync meter of `cells` cells.
pub(crate) fn sync_meter_width(cells: usize) -> f32 {
    cells as f32 * (SYNC_CELL_W + SYNC_CELL_GAP) - SYNC_CELL_GAP
}

/// Segmented sync meter (htop idiom) filling `rect`, `cells` cells wide: the
/// share `pct` of them lit in `fill`, the rest in `off`.
pub(crate) fn paint_sync_meter(
    painter: &egui::Painter,
    rect: egui::Rect,
    cells: usize,
    pct: f32,
    fill: egui::Color32,
    off: egui::Color32,
) {
    let lit = ((pct * cells as f32).round() as usize).min(cells);
    for cell in 0..cells {
        let x = rect.left() + cell as f32 * (SYNC_CELL_W + SYNC_CELL_GAP);
        let cell_rect = egui::Rect::from_min_size(
            egui::pos2(x, rect.top()),
            egui::vec2(SYNC_CELL_W, rect.height()),
        );
        painter.rect_filled(cell_rect, 0.0, if cell < lit { fill } else { off });
    }
}

/// Breathing status dot: alpha oscillates slowly around full strength.
/// Pass `urgent` to double the breathing rate (e.g. offline/red).
pub(crate) fn breathing_dot(
    painter: &egui::Painter,
    center: egui::Pos2,
    color: egui::Color32,
    t: f32,
    urgent: bool,
) {
    let rate = if urgent { 4.0 } else { 1.6 };
    let breath = 0.55 + 0.45 * (t * rate).sin();
    let alpha = (255.0 * (0.35 + 0.65 * breath)) as u8;
    let c = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha);
    painter.circle_filled(center, 3.0, c);
    // Faint halo.
    let halo = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha / 5);
    painter.circle_filled(center, 5.5, halo);
}

/// What a pending Trezor connect, new account or signature asks of the user.
/// Shared by wallet setup, the accounts panel and the transaction log so the
/// wording can't drift apart.
pub(crate) const TREZOR_WAITING_TEXT: &str = "Follow the instructions on your Trezor's screen.";

/// What a pending security-key setup or new account asks of the user. Shared
/// by wallet setup and the accounts panel.
pub(crate) const FIDO2_WAITING_TEXT: &str = "Touch your blinking FIDO2 key, or follow its screen.";

/// The line shown under the create buttons while a Trezor connect or a
/// security-key setup waits on the device, which is where the user has to
/// act; `text` says what to do there. Used by the Welcome screen and the New
/// Wallet dialog, by the accounts panel while a new account waits, and by
/// the transaction log while a Trezor signature is pending.
pub(crate) fn device_waiting_line(ui: &mut egui::Ui, colors: &AppColors, text: &str) {
    ui.horizontal(|ui| {
        let t = ui.input(|i| i.time) as f32;
        // Amber, and pulsing at the urgent rate: everything else around it
        // is cyan chrome or muted body text, so the one line that is
        // waiting on the user has the only warm colour. Accent cyan would
        // have read as decoration.
        let attention = colors.warn;
        let (dot, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
        breathing_dot(ui.painter(), dot.center(), attention, t, true);
        ui.label(
            egui::RichText::new(text)
                .font(label_font(10.0))
                .color(attention),
        );
    });
}

/// The waiting line for a security-key request, ending in a small red ✕
/// that stops the key's wait. It appears only while the key itself waits;
/// the PIN dialog before that has its own. A key has no screen to decline
/// on, so without this the only ways out would be the key's own timeout or
/// unplugging it.
pub(crate) fn fido2_waiting_line(ui: &mut egui::Ui, colors: &AppColors) {
    ui.horizontal(|ui| {
        device_waiting_line(ui, colors, FIDO2_WAITING_TEXT);
        if !keychain::fido2::cancellable() {
            return;
        }
        ui.add_space(4.0);
        if stop_cross(ui, colors, "Cancel") {
            if let Err(e) = keychain::fido2::cancel() {
                tracing::error!("{}", e);
            }
        }
    });
}

/// A small red ✕ for a line's stop action, with `hover` as its tooltip.
/// Returns whether it was clicked.
///
/// A hairline glyph in a 16 px hit area, like the copy icon, rather than a
/// framed button, which read as a second main action beside the panel's
/// own. Always red: it is the line's stop action. A faint red square behind
/// it on hover says it can be clicked.
pub(crate) fn stop_cross(ui: &mut egui::Ui, colors: &AppColors, hover: &str) -> bool {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::click());
    let red = colors.danger;
    if response.hovered() {
        ui.painter().rect_filled(
            rect,
            0.0,
            egui::Color32::from_rgba_unmultiplied(red.r(), red.g(), red.b(), 32),
        );
    }
    let stroke = egui::Stroke::new(1.4, red);
    let centre = rect.center();
    let arm = 4.0;
    ui.painter().line_segment(
        [
            centre + egui::vec2(-arm, -arm),
            centre + egui::vec2(arm, arm),
        ],
        stroke,
    );
    ui.painter().line_segment(
        [
            centre + egui::vec2(-arm, arm),
            centre + egui::vec2(arm, -arm),
        ],
        stroke,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(hover)
        .clicked()
}

/// Bloomberg-style change flash: remembers `value` under `id` and
/// returns a 0..=1 intensity for ~0.9s after it changes. Callers paint
/// an accent overlay scaled by the returned intensity.
pub(crate) fn value_flash(ui: &egui::Ui, id: egui::Id, value: u64) -> f32 {
    #[derive(Clone, Copy)]
    struct Seen {
        value: u64,
        at: f64,
    }
    let now = ui.input(|i| i.time);
    let seen = ui.ctx().memory_mut(|m| {
        let entry = m.data.get_temp::<Seen>(id);
        match entry {
            None => {
                // First observation: register without flashing.
                m.data.insert_temp(
                    id,
                    Seen {
                        value,
                        at: f64::MIN,
                    },
                );
                Seen {
                    value,
                    at: f64::MIN,
                }
            }
            Some(s) if s.value != value => {
                let s = Seen { value, at: now };
                m.data.insert_temp(id, s);
                s
            }
            Some(s) => s,
        }
    });
    let elapsed = (now - seen.at) as f32;
    let intensity = (1.0 - elapsed / 0.9).clamp(0.0, 1.0);
    if intensity > 0.0 {
        ui.ctx().request_repaint();
    }
    intensity
}

/// Paint a left-edge accent tick + tint over `rect` when a row is
/// hovered — the standard row hover treatment.
pub(crate) fn row_hover(painter: &egui::Painter, rect: egui::Rect, colors: &AppColors) {
    painter.rect_filled(rect, 0.0, colors.accent_tint);
    painter.rect_filled(
        egui::Rect::from_min_size(rect.left_top(), egui::vec2(2.0, rect.height())),
        0.0,
        colors.accent,
    );
}

/// Linearly interpolates between two RGBA colours at fraction `t`
/// (clamped to `[0, 1]`). Used by the node-manager sync-bar gradient.
pub(crate) fn lerp_color(a: egui::Color32, b: egui::Color32, t: f32) -> egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 * (1.0 - t) + y as f32 * t).round() as u8;
    egui::Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

/// How far to indent a `device_waiting_line` so its dot sits under the live
/// dot of a `log_line` tagged `tag`: the tag's width and the gap after it,
/// plus 1 px because the log line's dot box is 12 px wide and the waiting
/// line's is 10.
fn log_line_dot_indent(ui: &egui::Ui, tag: &str) -> f32 {
    let tag_w = ui
        .painter()
        .layout_no_wrap(
            tag.to_string(),
            label_font(10.0),
            egui::Color32::PLACEHOLDER,
        )
        .size()
        .x;
    tag_w + ui.spacing().item_spacing.x + 1.0
}

/// One terminal log line: `[TAG ] message`, with an optional breathing
/// dot for in-flight states.
fn log_line(
    ui: &mut egui::Ui,
    tag: &str,
    tag_color: egui::Color32,
    msg: &str,
    msg_color: egui::Color32,
    live: bool,
) {
    // Top-aligned so the tag hugs the first line when a long message
    // (e.g. a node rejection) wraps onto several lines.
    ui.horizontal_top(|ui| {
        log_line_tag(ui, tag, tag_color, live);
        // Wrap instead of running off-screen: the user must be able to
        // read the entire error.
        ui.add(egui::Label::new(egui::RichText::new(msg).size(11.5).color(msg_color)).wrap());
    });
}

/// A live `log_line` on one line, never wrapped, with a red ✕
/// (`stop_cross`) right after its message, `hover` as the ✕'s tooltip.
/// Returns whether the ✕ was clicked. For a message that must stay in one
/// piece, such as a full transaction hash, and is short enough to fit the
/// window's minimum width.
fn log_line_with_stop(
    ui: &mut egui::Ui,
    colors: &AppColors,
    tag: &str,
    tag_color: egui::Color32,
    msg: &str,
    hover: &str,
) -> bool {
    ui.horizontal_top(|ui| {
        log_line_tag(ui, tag, tag_color, true);
        ui.add(egui::Label::new(egui::RichText::new(msg).size(11.5).color(colors.text)).extend());
        stop_cross(ui, colors, hover)
    })
    .inner
}

/// The `[TAG ]` that starts a log line, followed by a breathing dot when
/// `live`.
fn log_line_tag(ui: &mut egui::Ui, tag: &str, tag_color: egui::Color32, live: bool) {
    ui.label(
        egui::RichText::new(tag)
            .font(label_font(10.0))
            .color(tag_color),
    );
    if live {
        let t = ui.input(|i| i.time) as f32;
        let (r, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
        breathing_dot(ui.painter(), r.center(), tag_color, t, false);
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(50));
    }
}

/// `text` part-way between noise and legible, for the dashboard's decode
/// switch: `decode_progress` runs from 0 (all noise) to 1 (plain text), and
/// each character reads once it passes its own point between 0.1 and 0.9.
/// Until then it is a noise glyph that changes with `tick`. Spaces stay, and
/// the fonts are monospace, so the text keeps its width throughout.
pub(crate) fn decode_text(text: &str, decode_progress: f32, tick: u64) -> String {
    use std::hash::{Hash, Hasher};
    const NOISE: &[u8] = b"~!@#$%^&*_+,.<>?;':";
    if decode_progress >= 1.0 {
        return text.to_string();
    }
    // A fixed 0-to-1 value per character, the same every frame.
    let unit = |i: usize, salt: u64| {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (text, i, salt).hash(&mut h);
        (h.finish() % 10_000) as f32 / 10_000.0
    };
    text.chars()
        .enumerate()
        .map(|(i, ch)| {
            if ch == ' ' || decode_progress > 0.1 + 0.8 * unit(i, 0) {
                ch
            } else {
                NOISE[(unit(i, tick + 1) * NOISE.len() as f32) as usize % NOISE.len()] as char
            }
        })
        .collect()
}

/// A compact trend chart: a single gradient area line coloured by its
/// net trend — green when the series rises over its window, red when
/// it falls, cyan when flat — so the chart itself answers "which way is
/// this going?" before a number is read. A headline callout states the
/// change (signed CKB delta, percent, and the window's start date) and a
/// clean endpoint dot marks the latest value. No axes, gridlines, or
/// per-point markers; the trend and the one callout sentence carry the
/// whole story. Shared by the dashboard's balance history and its
/// QR-adoption (TVL) chart.
#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_trend_chart(
    ui: &mut egui::Ui,
    colors: &AppColors,
    series: &[(u64, u64)],
    height: f32,
    placeholder: &str,
    hover: &str,
    // The dashboard's switch animation: 0 is all noise with the chart blank,
    // 1 is plain. In between, the plot is drawn that much of its width from
    // the left, and its text settles out of noise tinted toward the signal
    // color (see `decode_text`). 1.0 when nothing is switching.
    decode_progress: f32,
    // Paints the whole chart this one color in place of the trend's green,
    // red or cyan, which None keeps. The arrow and sign still give the
    // direction.
    color_override: Option<egui::Color32>,
) {
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        egui::Sense::hover(),
    );
    resp.on_hover_text(hover);
    // New noise glyphs every 45 ms rather than every frame.
    let tick = (ui.input(|i| i.time) / 0.045) as u64;
    // Text in noise drifts toward the signal color, as if taken over.
    let noise_tint = |c: egui::Color32| lerp_color(c, colors.signal, 1.0 - decode_progress);

    if series.len() < 2 {
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            decode_text(placeholder, decode_progress, tick),
            label_font(8.5),
            noise_tint(colors.text_muted),
        );
        return;
    }

    let t = ui.input(|i| i.time) as f32;
    let painter = ui.painter();
    // The plot is cut off at `decode_progress` of its width; the callout
    // isn't.
    let plot_painter = painter.with_clip_rect(egui::Rect::from_min_max(
        rect.left_top() - egui::vec2(8.0, 8.0),
        egui::pos2(
            rect.left() - 8.0 + (rect.width() + 16.0) * decode_progress,
            rect.bottom() + 8.0,
        ),
    ));

    // The callout claims a header band; the trace takes the rest. The
    // right inset reserves room for the endpoint dot's halo so it never
    // clips the panel edge.
    let callout_h = 18.0;
    let plot = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 1.0, rect.top() + callout_h + 2.0),
        egui::pos2(rect.right() - 8.0, rect.bottom() - 3.0),
    );

    // ── Geometry. Fractions clamp so a point beyond the series' own range
    // (e.g. a block timestamp ahead of the clock) pins to the plot edge. ──
    let (t0, _) = series[0];
    let (t1, _) = series[series.len() - 1];
    let t_span = (t1.saturating_sub(t0)).max(1) as f32;
    let v_min = series.iter().map(|&(_, v)| v).min().unwrap_or(0);
    let v_max = series.iter().map(|&(_, v)| v).max().unwrap_or(1);
    let pad = ((v_max - v_min) / 10).max(v_max / 100).max(1);
    let lo = v_min.saturating_sub(pad) as f64;
    let hi = (v_max + pad) as f64;
    let to_pos = |&(t, v): &(u64, u64)| {
        let fx = ((t.saturating_sub(t0)) as f32 / t_span).clamp(0.0, 1.0);
        let fy = (((v as f64 - lo) / (hi - lo)) as f32).clamp(0.0, 1.0);
        egui::pos2(
            plot.left() + fx * plot.width(),
            plot.bottom() - fy * plot.height(),
        )
    };
    let points: Vec<egui::Pos2> = series.iter().map(to_pos).collect();
    let last_point = *points.last().expect("series.len() >= 2 checked above");

    // ── Net trend over the window picks the card's colour and sign. ──
    let first_v = series[0].1;
    let curr_v = series[series.len() - 1].1;
    let (dir, sign, up) = match curr_v.cmp(&first_v) {
        std::cmp::Ordering::Greater => (colors.accent2, "+", true),
        std::cmp::Ordering::Less => (colors.danger, "\u{2212}", false),
        std::cmp::Ordering::Equal => (colors.accent, "", true),
    };
    let dir = color_override.unwrap_or(dir);
    let delta = curr_v.abs_diff(first_v);
    let tint = |alpha: u8| egui::Color32::from_rgba_unmultiplied(dir.r(), dir.g(), dir.b(), alpha);

    // ── Area fill: a vertical gradient in the trend colour, brighter at
    // the trace and fading to nothing at the baseline. ──
    let fill_top = tint(44);
    let fill_bot = egui::Color32::TRANSPARENT;
    let mut mesh = egui::Mesh::default();
    for pair in points.windows(2) {
        let i = mesh.vertices.len() as u32;
        mesh.colored_vertex(pair[0], fill_top);
        mesh.colored_vertex(pair[1], fill_top);
        mesh.colored_vertex(egui::pos2(pair[1].x, plot.bottom()), fill_bot);
        mesh.colored_vertex(egui::pos2(pair[0].x, plot.bottom()), fill_bot);
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i, i + 2, i + 3);
    }
    plot_painter.add(egui::Shape::mesh(mesh));
    // Baseline hairline grounds the fill.
    plot_painter.hline(
        plot.x_range(),
        plot.bottom(),
        egui::Stroke::new(1.0, colors.border),
    );

    // ── Trace: a soft bloom beneath a crisp stroke. ──
    plot_painter.add(egui::Shape::line(
        points.clone(),
        egui::Stroke::new(4.0, tint(22)),
    ));
    plot_painter.add(egui::Shape::line(points, egui::Stroke::new(1.0, dir)));

    // ── Endpoint: a clean dot with a gently breathing halo at "now". ──
    let breath = 0.6 + 0.4 * (t * 1.4).sin();
    plot_painter.circle_filled(last_point, 6.5, tint((70.0 * breath / 3.0) as u8));
    plot_painter.circle_filled(last_point, 3.0, dir);
    ui.ctx().request_repaint_after(Duration::from_millis(50));

    // ── Callout: a painted ▲/▼ (font-independent), the signed CKB delta
    // and percent in the trend colour, then "SINCE <date>" — one
    // self-contained sentence telling the whole change story. ──
    let start_label = chrono::DateTime::from_timestamp(t0 as i64, 0)
        .map(|d| d.format("%b %d").to_string().to_uppercase())
        .unwrap_or_default();
    let ccy = rect.top() + callout_h / 2.0;
    let mut x = rect.left() + 1.0;
    if curr_v != first_v {
        let tri = if up {
            vec![
                egui::pos2(x + 4.0, ccy - 4.0),
                egui::pos2(x, ccy + 3.0),
                egui::pos2(x + 8.0, ccy + 3.0),
            ]
        } else {
            vec![
                egui::pos2(x + 4.0, ccy + 4.0),
                egui::pos2(x, ccy - 3.0),
                egui::pos2(x + 8.0, ccy - 3.0),
            ]
        };
        painter.add(egui::Shape::convex_polygon(
            tri,
            noise_tint(dir),
            egui::Stroke::NONE,
        ));
        x += 13.0;
    }
    let (d_int, d_frac) = ckb_split(delta);
    let r = painter.text(
        egui::pos2(x, ccy),
        egui::Align2::LEFT_CENTER,
        decode_text(
            &format!("{}{}.{} CKB", sign, d_int, &d_frac[..1]),
            decode_progress,
            tick,
        ),
        label_font(10.5),
        noise_tint(dir),
    );
    x = r.right() + 10.0;
    // Percent, when the baseline is non-zero and the figure stays sane.
    if first_v > 0 {
        let pct = delta as f64 / first_v as f64 * 100.0;
        if pct < 1000.0 {
            let r = painter.text(
                egui::pos2(x, ccy),
                egui::Align2::LEFT_CENTER,
                decode_text(&format!("{}{:.1}%", sign, pct), decode_progress, tick),
                label_font(10.5),
                // Tinted before fading: `lerp_color` takes opaque colors.
                noise_tint(dir).gamma_multiply(0.85),
            );
            x = r.right() + 10.0;
        }
    }
    // "SINCE <date>" only when it fits — at the minimum chart width the
    // delta and percent take priority over the date.
    let since = format!("SINCE {}", start_label);
    let since_w = painter
        .layout_no_wrap(since.clone(), label_font(8.5), colors.text_muted)
        .size()
        .x;
    if x + since_w <= rect.right() {
        painter.text(
            egui::pos2(x, ccy),
            egui::Align2::LEFT_CENTER,
            decode_text(&since, decode_progress, tick),
            label_font(8.5),
            noise_tint(colors.text_muted),
        );
    }
}

/// Radius of each ∞ ring, in stroke widths.
pub(crate) const QP_RING_RADIUS: f32 = 1.5 * std::f32::consts::SQRT_2;
/// Gap between the q and p stems, in stroke widths.
pub(crate) const QP_STEM_GAP: f32 = 0.39;
/// Where the stems end below the crossing, in stroke widths.
pub(crate) const QP_STEM_BOTTOM: f32 = 4.0;

/// Where the qp∞ mark sits inside a square `rect`. Placement matches
/// icon.svg: 60-unit strokes on its 848-unit tile, with the crossing at
/// y = 470.64 so the mark's bounding box is centred. Shared by the drawn
/// logo and the cover's assembly animation, so grains land on the real mark.
pub(crate) struct QpMarkLayout {
    /// The crossing of the ∞.
    pub(crate) centre: egui::Pos2,
    /// One stroke width, in points.
    pub(crate) unit: f32,
}

impl QpMarkLayout {
    pub(crate) fn new(rect: egui::Rect) -> Self {
        let s = rect.width().min(rect.height());
        Self {
            centre: rect.left_top() + egui::vec2(0.5 * s, (470.64 - 88.0) / 848.0 * s),
            unit: s * 60.0 / 848.0,
        }
    }

    /// A point given in stroke widths from the crossing.
    pub(crate) fn point(&self, x: f32, y: f32) -> egui::Pos2 {
        self.centre + egui::vec2(x, y) * self.unit
    }
}

/// The ∞ as one closed path, in stroke widths from the crossing: two 270°
/// rings centred at x = ±3, joined by the diagonals of a 3×3 square, which
/// touch both rings tangentially. The left ring, the "/" diagonal, the right
/// ring, then back along "\". Angles are in screen space (y down): the left
/// ring runs from its upper-right touch point round the left to its
/// lower-right one.
pub(crate) fn qp_infinity_points() -> Vec<(f32, f32)> {
    let mut path = Vec::with_capacity(66);
    for (cx, from, to) in [(-3.0, -45.0_f32, -315.0_f32), (3.0, -135.0, 135.0)] {
        for i in 0..=32 {
            let a = (from + (to - from) * i as f32 / 32.0).to_radians();
            path.push((cx + QP_RING_RADIUS * a.cos(), QP_RING_RADIUS * a.sin()));
        }
    }
    path
}

/// The mark's straight-edged parts, in stroke widths from the crossing, as
/// clockwise quads.
pub(crate) struct QpMarkParts {
    /// The q and p stems, from the ring tops down past the rings. Each is
    /// split at the crossing, and both halves end hidden inside a diagonal:
    /// upper q, upper p, lower q, lower p.
    pub(crate) stems: [[(f32, f32); 4]; 4],
    /// The weave: a gap beside the "\" diagonal through what passes under it
    /// (the "/" diagonal, the upper p stem and the lower q stem). The gap
    /// below "\" is the one above it turned half a turn about the crossing.
    pub(crate) gaps: [[(f32, f32); 4]; 2],
}

/// The stems and weave gaps for a mark drawn `unit` points per stroke width.
/// The gap between the stems is `QP_STEM_GAP` stroke widths, kept to at
/// least one physical pixel so the stems stay apart on the 22px chip on a 1x
/// screen; the weave gaps are as wide, measured horizontally.
pub(crate) fn qp_mark_parts(unit: f32, pixels_per_point: f32) -> QpMarkParts {
    use std::f32::consts::FRAC_1_SQRT_2;

    let g = (QP_STEM_GAP * unit).max(1.0 / pixels_per_point) / unit;
    let (inner, outer) = (g / 2.0, g / 2.0 + 1.0);
    let (top, split, bottom) = (-(QP_RING_RADIUS + 0.5), g / 2.0 + 0.5, QP_STEM_BOTTOM);
    let stem = |l: f32, r: f32, y0: f32, y1: f32| [(l, y0), (r, y0), (r, y1), (l, y1)];
    let h = FRAC_1_SQRT_2;
    let above = [
        (0.0, -h - g),
        (outer, outer - h - g),
        (outer, outer - h),
        (0.0, -h),
    ];
    QpMarkParts {
        stems: [
            stem(-outer, -inner, top, -split),
            stem(inner, outer, top, -split),
            stem(-outer, -inner, split, bottom),
            stem(inner, outer, split, bottom),
        ],
        gaps: [above, above.map(|(x, y)| (-x, -y))],
    }
}

/// The Quantum Purse logo
pub(crate) fn draw_qp_logo(
    painter: &egui::Painter,
    rect: egui::Rect,
    mark: egui::Color32,
    chip: egui::Color32,
) {
    let layout = QpMarkLayout::new(rect);
    let unit = layout.unit;
    let p = |x: f32, y: f32| layout.point(x, y);
    let stroke = egui::Stroke::new(unit, mark);
    // Clockwise quads. Stems are polygons rather than rects so egui does not
    // snap their edges to whole pixels and shift them against the rings.
    let quad = |corners: [(f32, f32); 4], color: egui::Color32| {
        painter.add(egui::Shape::convex_polygon(
            corners.map(|(x, y)| p(x, y)).to_vec(),
            color,
            egui::Stroke::NONE,
        ));
    };

    // Infinity: one closed path; see `qp_infinity_points`.
    let path = qp_infinity_points()
        .into_iter()
        .map(|(x, y)| p(x, y))
        .collect();
    painter.add(egui::Shape::closed_line(path, stroke));

    let parts = qp_mark_parts(unit, painter.pixels_per_point());
    for stem in parts.stems {
        quad(stem, mark);
    }
    // Cut the weave in the background colour, then redraw "\" over it so
    // its edges stay crisp.
    for gap in parts.gaps {
        quad(gap, chip);
    }
    painter.line_segment([p(-1.5, -1.5), p(1.5, 1.5)], stroke);
}

/// The app chip: solid accent rounded square with the qp∞ mark knocked
/// out in the canvas color, mirroring `assets/icon/icon.svg`. The icon's
/// gradient fill is rendered as a flat accent here — egui has no gradient
/// fill primitive and the difference is imperceptible at chip size.
pub(crate) fn draw_qp_logo_chip(
    painter: &egui::Painter,
    rect: egui::Rect,
    chip: egui::Color32,
    mark: egui::Color32,
) {
    let s = rect.width().min(rect.height());
    painter.rect_filled(rect, s * 0.222, chip);
    draw_qp_logo(painter, rect, mark, chip);
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLD_SECS: f64 = 1.0;

    /// A window holding one hold button, driven a frame at a time with no
    /// screen: each frame is given the time and what the pointer did.
    struct Stage {
        ctx: egui::Context,
        /// Where the button is drawn.
        button: egui::Rect,
    }

    impl Stage {
        fn new() -> Self {
            let mut stage = Stage {
                ctx: egui::Context::default(),
                button: egui::Rect::NOTHING,
            };
            // One frame to learn where the button is.
            stage.button = stage.frame(0.0, Vec::new(), true).unwrap().rect;
            stage
        }

        /// One frame at `time`, after `events`. Draws the button when
        /// `shown`, and gives back what it did.
        fn frame(&self, time: f64, events: Vec<egui::Event>, shown: bool) -> Option<Hold> {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 300.0),
                )),
                time: Some(time),
                events,
                ..Default::default()
            };
            let mut hold = None;
            let _ = self.ctx.run_ui(input, |ui| {
                if shown {
                    hold = Some(hold_styled_button(
                        ui,
                        egui::Id::new("test-hold"),
                        egui::Button::new("HOLD"),
                        HOLD_SECS,
                        None,
                    ));
                }
            });
            hold
        }

        /// Whether the button fires on a frame at `time` where it is drawn
        /// and nothing new happens.
        fn fires_at(&self, time: f64) -> bool {
            self.frame(time, Vec::new(), true).unwrap().fired
        }

        /// The pointer going down, or coming up, on the button's spot.
        fn pointer(&self, pressed: bool) -> Vec<egui::Event> {
            let pos = self.button.center();
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::default(),
                },
            ]
        }
    }

    /// A hold fires once the press has lasted the full time, not before.
    #[test]
    fn hold_fires_only_once_the_press_has_lasted_the_full_time() {
        let stage = Stage::new();

        let pressed = stage.frame(10.0, stage.pointer(true), true).unwrap();

        assert!(!pressed.fired);
        assert!(!stage.fires_at(10.9));
        assert!(stage.fires_at(11.05));
    }

    /// A press spent by a hold does nothing more while it stays down.
    #[test]
    fn press_that_fired_a_hold_does_not_fire_again_while_still_down() {
        let stage = Stage::new();
        stage.frame(10.0, stage.pointer(true), true);
        assert!(stage.fires_at(11.05));

        for time in [11.5, 12.5, 14.0] {
            assert!(!stage.fires_at(time), "fired again at {time}");
        }
    }

    /// A press that was already down when the button appeared under it is
    /// not a hold on the button, however long it lasts.
    #[test]
    fn press_begun_before_the_button_was_shown_never_fires() {
        let stage = Stage::new();
        stage.frame(10.0, stage.pointer(true), false);

        for time in [10.1, 11.5, 13.0] {
            assert!(!stage.fires_at(time), "fired at {time}");
        }
    }

    /// A hold cut short because its button vanished, as when a dialog is
    /// closed half-way through, must not finish a later press: that press
    /// has to last the full time itself.
    #[test]
    fn hold_cut_short_when_the_button_vanished_does_not_finish_a_later_press() {
        let stage = Stage::new();
        stage.frame(10.0, stage.pointer(true), true);
        assert!(!stage.fires_at(10.5));
        // The button is gone before the hold completes.
        stage.frame(10.6, stage.pointer(false), false);

        // Much later it is back, on the very frame a new press begins.
        let pressed = stage.frame(30.0, stage.pointer(true), true).unwrap();

        assert!(!pressed.fired);
        assert!(stage.fires_at(31.05));
    }

    /// A hold can open a window that takes the pointer's release, such as a
    /// Save dialog, so the app never sees it. The next press must still
    /// count as a hold of its own.
    #[test]
    fn new_press_counts_when_the_last_ones_release_was_never_seen() {
        let stage = Stage::new();
        stage.frame(10.0, stage.pointer(true), true);
        assert!(stage.fires_at(11.05));

        let pressed = stage.frame(20.0, stage.pointer(true), true).unwrap();

        assert!(!pressed.fired);
        assert!(stage.fires_at(21.05));
    }

    /// A press let go before the hold completes should be reported, once, so
    /// the caller can tell the user that the button has to be held.
    ///
    /// A press still down isn't one, and neither is letting go after the
    /// hold completed.
    #[test]
    fn press_let_go_before_the_hold_completes_should_be_reported_once() {
        let stage = Stage::new();
        let released_early = |time, events| stage.frame(time, events, true).unwrap().released_early;

        assert!(!released_early(10.0, stage.pointer(true)));
        assert!(!released_early(10.2, Vec::new()));
        assert!(released_early(10.3, stage.pointer(false)));
        assert!(!released_early(10.4, Vec::new()));

        stage.frame(20.0, stage.pointer(true), true);
        assert!(stage.fires_at(21.05));
        assert!(!released_early(21.1, stage.pointer(false)));
    }
}

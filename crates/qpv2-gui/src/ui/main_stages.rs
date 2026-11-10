//! App chrome (telemetry strip, module rail, status line) and the
//! Welcome and cover screens.

use crate::palette;
use crate::types::{label_font, Status, Tab, TransactionStatus};
use crate::ui::cover::{draw_cover, letters_bottom, reserve_stage, restart_cover};
use crate::ui::utils::{
    breathing_dot, draw_qp_logo_chip, ghost_button, hold_button, paint_sync_meter, panel_frame,
    sync_meter_width, value_flash,
};
use crate::ui::wallet_modal::WALLET_FORM_W;
use crate::App;
use ckb_node::NodeType;
use eframe::egui;

/// Height of the top telemetry strip.
const TELEMETRY_H: f32 = 38.0;
/// Height of the bottom status line.
const STATUSLINE_H: f32 = 26.0;
/// Width of the left module rail.
const RAIL_W: f32 = 138.0;
/// Side of a module's icon in the rail.
const RAIL_ICON: f32 = 18.0;
/// Width of a telemetry segment's dropdown caret, glyph plus its 2px offset.
/// The carets are decoration only — the segment beside each one is the click
/// target — but the wallet's sits in a right-to-left layout with nothing to its
/// right to paint into, so it has to reserve this width to hold its place.
const ARROW_W: f32 = 12.0;
/// How long HOLD TO UNLOCK must be held. Short: the wallet is shown often, and
/// the hold only guards against showing it by accident.
const SHOW_HOLD_SECS: f64 = 1.0;
/// Gap between the cover's stage and its panel.
const PANEL_GAP: f32 = 12.0;

impl App {
    // ────────────────────────────────────────────────────────────────
    // Unlocked chrome
    // ────────────────────────────────────────────────────────────────

    pub(crate) fn show_unlocked(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx();
        self.handle_module_shortcuts(ctx);

        // ── Top telemetry strip ──
        egui::Panel::top("telemetry")
            .exact_size(TELEMETRY_H)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(self.colors.surface))
            .show(ui, |ui| {
                self.draw_telemetry_strip(ui);
                let r = ui.clip_rect();
                ui.painter().hline(
                    r.x_range(),
                    r.bottom() - 0.5,
                    egui::Stroke::new(1.0, self.colors.border),
                );
            });

        // ── Bottom status line ──
        egui::Panel::bottom("statusline")
            .exact_size(STATUSLINE_H)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(self.colors.surface))
            .show(ui, |ui| {
                self.draw_status_line(ui);
                let r = ui.clip_rect();
                ui.painter().hline(
                    r.x_range(),
                    r.top() + 0.5,
                    egui::Stroke::new(1.0, self.colors.border),
                );
            });

        // ── Left module rail ──
        egui::Panel::left("rail")
            .resizable(false)
            .show_separator_line(false)
            .exact_size(RAIL_W)
            .frame(egui::Frame::new().fill(self.colors.surface))
            .show(ui, |ui| {
                self.draw_module_rail(ui);
                let r = ui.clip_rect();
                ui.painter().vline(
                    r.right() - 0.5,
                    r.y_range(),
                    egui::Stroke::new(1.0, self.colors.border),
                );
            });

        // ── Main content area ──
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(self.colors.bg))
            .show(ui, |ui| {
                self.draw_unlocked_bg(ui);

                egui::ScrollArea::vertical()
                    .scroll_source(egui::containers::scroll_area::ScrollSource::ALL)
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        ui.add_space(18.0);

                        match self.active_tab {
                            Tab::Dashboard => self.show_dashboard_tab(ui),
                            Tab::Transfer => self.show_transfer_tab(ui),
                            Tab::DaoOperations => self.show_dao_tab(ui),
                            Tab::Accounts => self.show_accounts_tab(ui),
                            Tab::Multisig => self.show_multisig_tab(ui),
                            Tab::Wallets => self.show_wallets_tab(ui),
                            Tab::Settings => self.show_settings_tab(ui),
                            Tab::Governance => self.show_governance_tab(ui),
                        }
                    });
            });
    }

    /// Number keys 1–8 switch modules when no text field is focused, no
    /// device task is waiting on the user (see `device_task_in_flight`), and
    /// no signed transaction waits in the review dialog, which stays on the
    /// screen it was made on.
    fn handle_module_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.memory(|m| m.focused().is_some())
            || self.device_task_in_flight()
            || matches!(self.tx_status, TransactionStatus::Signed { .. })
        {
            return;
        }
        const KEYS: [egui::Key; 8] = [
            egui::Key::Num1,
            egui::Key::Num2,
            egui::Key::Num3,
            egui::Key::Num4,
            egui::Key::Num5,
            egui::Key::Num6,
            egui::Key::Num7,
            egui::Key::Num8,
        ];
        for (key, tab) in KEYS.iter().zip(Tab::ALL) {
            if ctx.input(|i| i.key_pressed(*key)) && self.active_tab != tab {
                self.reset_finished_tx_status();
                self.active_tab = tab;
            }
        }
    }

    /// Full-width strip: ident, node telemetry, tip block, network,
    /// then wallet identity and lock on the right.
    ///
    /// Each block is its own `draw_*` below. A block that can disappear owns
    /// its leading divider so the two vanish together; the rest are free-
    /// standing here, which is what makes the run's order readable in one view.
    fn draw_telemetry_strip(&mut self, ui: &mut egui::Ui) {
        let t = ui.input(|i| i.time) as f32;

        ui.horizontal_centered(|ui| {
            ui.add_space(12.0);

            self.draw_ident_block(ui);
            self.strip_divider(ui);
            self.draw_sync_segment(ui, t);
            self.strip_divider(ui);
            self.draw_tip_block(ui);
            // Draws its own leading divider, and only when peers are reported.
            self.draw_peers_block(ui);
            // Draws its own leading divider, and only for device wallets.
            self.draw_device_segment(ui, t);
            self.strip_divider(ui);
            self.draw_wallet_group(ui, t);
        });
    }

    /// Ident block: the qp∞ mark knocked out of the accent chip.
    fn draw_ident_block(&self, ui: &mut egui::Ui) {
        let (logo, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
        draw_qp_logo_chip(ui.painter(), logo, self.colors.accent, self.colors.bg);
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(concat!("V", env!("CARGO_PKG_VERSION")).to_uppercase())
                .font(label_font(9.0))
                .color(self.colors.text_muted),
        );
    }

    /// Sync segment: the node's status dot, a compact sync meter with its
    /// percentage, and the network. A click opens the Settings tab, where the
    /// node and the network are chosen.
    fn draw_sync_segment(&mut self, ui: &mut egui::Ui, t: f32) {
        /// Half the Settings page's meter.
        const CELLS: usize = 10;

        // A foreign node on the port is named as what it is: the network
        // shown is the one the wallet is reading from. See `foreign_node`.
        let foreign_node = self.foreign_node();
        let online = self.node_status.online;
        let dot_color = if foreign_node.is_some() {
            self.colors.warn
        } else if online {
            self.colors.accent2
        } else {
            self.colors.danger
        };
        let network_text = match &foreign_node {
            Some((backend, network)) => {
                let backend = match backend {
                    NodeType::LightClient => "LIGHT",
                    NodeType::FullNode => "FULL",
                    NodeType::PublicRpc => "REMOTE",
                };
                let network = match network.as_str() {
                    "Mainnet" => "MAIN",
                    "Testnet" => "TEST",
                    other => other,
                };
                format!("FOREIGN {} {}", backend, network)
            }
            None => match self.qp_client.config().network {
                ckb_node::NetworkType::Mainnet => "MAIN".to_string(),
                ckb_node::NetworkType::Testnet => "TEST".to_string(),
            },
        };
        // No meter while offline, or for a remote node that doesn't answer
        // the sync query. Green once fully synced, accent while catching up.
        let node_type = self.qp_client.config().node_type;
        let known = node_type != NodeType::PublicRpc || self.node_status.sync_state.is_some();
        let sync = (online && known).then(|| {
            let pct = self.sync_pct(node_type);
            let color = if pct >= 0.999 {
                self.colors.accent2
            } else {
                self.colors.accent
            };
            (pct, format!("{:.1}%", pct * 100.0), color)
        });

        const LABEL_W: f32 = 24.0;
        const DOT_W: f32 = 12.0;
        const GAP: f32 = 6.0;
        let text_w = |text: &str| text.len() as f32 * 7.2;
        let meter_w = sync_meter_width(CELLS);
        let sync_w = sync.as_ref().map_or(0.0, |(_, pct_text, _)| {
            meter_w + GAP + text_w(pct_text) + GAP
        });
        let w = LABEL_W + 4.0 + DOT_W + sync_w + text_w(&network_text) + 10.0;
        // A click opens Settings, but not while a device task waits on the
        // user (see `device_task_in_flight`), so it doesn't look clickable then.
        let locked = self.device_task_in_flight();
        let (rect, seg) =
            ui.allocate_exact_size(egui::vec2(w, TELEMETRY_H - 10.0), egui::Sense::click());
        let painter = ui.painter();
        if seg.hovered() && !locked {
            painter.rect_filled(rect, 0.0, self.colors.accent_tint);
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }

        let y = rect.center().y;
        let mut x = rect.left() + 2.0;
        painter.text(
            egui::pos2(x, y),
            egui::Align2::LEFT_CENTER,
            "SYNC",
            label_font(9.0),
            self.colors.text_muted,
        );
        x += LABEL_W + 4.0;
        let urgent = !online && foreign_node.is_none();
        breathing_dot(painter, egui::pos2(x + 3.0, y), dot_color, t, urgent);
        x += DOT_W;
        if let Some((pct, pct_text, color)) = &sync {
            let meter = egui::Rect::from_min_size(egui::pos2(x, y - 4.5), egui::vec2(meter_w, 9.0));
            paint_sync_meter(painter, meter, CELLS, *pct, *color, self.colors.border);
            x += meter_w + GAP;
            painter.text(
                egui::pos2(x, y),
                egui::Align2::LEFT_CENTER,
                pct_text,
                egui::FontId::proportional(11.5),
                *color,
            );
            x += text_w(pct_text) + GAP;
        }
        painter.text(
            egui::pos2(x, y),
            egui::Align2::LEFT_CENTER,
            &network_text,
            egui::FontId::proportional(11.5),
            self.colors.text,
        );

        if seg.clicked() && !locked {
            self.active_tab = Tab::Settings;
        }
        seg.on_hover_text(if foreign_node.is_some() {
            "Another process holds this node's port, so QPV2 is reading that node \
             instead of running its own. Click to open the Settings tab."
        } else {
            "Click to open the Settings tab, where the node and the network are chosen."
        });
        // Repaint while offline so the dot breathes.
        if !online {
            ui.ctx().request_repaint();
        }
    }

    /// Tip block, flashing bright on each new block.
    fn draw_tip_block(&self, ui: &mut egui::Ui) {
        let c_muted = self.colors.text_muted;
        let tip = self.node_status.tip_block();
        let tip_text = tip
            .map(crate::ui::utils::group_thousands)
            .unwrap_or_else(|| "------".into());
        ui.label(
            egui::RichText::new("TIP")
                .font(label_font(9.0))
                .color(c_muted),
        );
        ui.add_space(2.0);
        // Tip lives in the accent; a new block flashes it bright.
        let flash = value_flash(ui, egui::Id::new("tip-flash"), tip.unwrap_or(0));
        let tip_color = crate::ui::utils::lerp_color(self.colors.accent, self.colors.text, flash);
        ui.label(egui::RichText::new(tip_text).size(11.5).color(tip_color));
    }

    /// Peer count, when the backend reports peers.
    ///
    /// Draws its own leading divider: the block is conditional, so the divider
    /// has to disappear with it rather than leave a stray line behind.
    fn draw_peers_block(&self, ui: &mut egui::Ui) {
        if self.node_status.peers.is_empty() {
            return;
        }
        self.strip_divider(ui);
        ui.label(
            egui::RichText::new("PEERS")
                .font(label_font(9.0))
                .color(self.colors.text_muted),
        );
        ui.add_space(2.0);
        // Green: peers present means healthy connectivity (the
        // segment is hidden entirely at zero peers).
        ui.label(
            egui::RichText::new(format!("{}", self.node_status.peers.len()))
                .size(11.5)
                .color(self.colors.accent2),
        );
    }

    /// Right side: lock + wallet, right-aligned against the strip's edge.
    fn draw_wallet_group(&mut self, ui: &mut egui::Ui, t: f32) {
        let c_muted = self.colors.text_muted;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_space(12.0);

            // Every wallet type can be hidden behind the cover; see
            // `show_locked` for why showing it again needs only a hold. Not
            // while a device task waits on the user: see
            // `device_task_in_flight`.
            let locked = self.device_task_in_flight();
            let hide = ghost_button(&self.colors, "LOCK", egui::vec2(56.0, 22.0));
            if ui.add_enabled(!locked, hide).clicked() {
                self.hide_wallet();
            }
            self.draw_theme_toggle(ui);
            ui.add_space(10.0);

            let wallet_text = self.wallet_name.to_uppercase();
            // Dropdown arrow, mirroring the device segment's. RTL
            // flow: allocated before the segment so it renders to
            // the segment's right, clear of the LOCK button.
            //
            // Unlike the device's this arrow is a real allocation, because
            // RTL leaves no room to its right to paint into. That means
            // egui's 8px item spacing lands between it and the label, which
            // is what made this gap the wider of the two. Scoped to zero
            // so the caret sits the same 2px off the label as the other,
            // without disturbing the LOCK gap or the right margin outside.
            let seg = ui
                .scope(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let (arrow, _) = ui.allocate_exact_size(
                        egui::vec2(ARROW_W, TELEMETRY_H - 10.0),
                        egui::Sense::hover(),
                    );
                    ui.painter().text(
                        arrow.left_center() + egui::vec2(2.0, 2.0),
                        egui::Align2::LEFT_CENTER,
                        "▾",
                        egui::FontId::proportional(16.0),
                        c_muted,
                    );
                    self.strip_segment(ui, "WALLET", &wallet_text, None, t)
                })
                .inner;
            self.wallet_selector_rect = Some(seg.rect);
            if seg.clicked() {
                self.wallet_selector_open = !self.wallet_selector_open;
                self.device_popup_open = false;
            }
        });
    }

    /// Square button that steps through the palette options Settings offers,
    /// LIGHT, DARK and SYSTEM, and shows the one in use: a sun, a moon, or a
    /// half-filled circle. Hand-picked colors are none of them: they show a
    /// sun or a moon by their background, and a click goes to SYSTEM, the
    /// default.
    fn draw_theme_toggle(&mut self, ui: &mut egui::Ui) {
        let chosen = palette::chosen_palette(&self.colors, self.follow_system);
        let (icon, hover) = match chosen {
            Some(0) => (ThemeIcon::Sun, "Light theme. Click for dark."),
            Some(1) => (ThemeIcon::Moon, "Dark theme. Click for system."),
            Some(_) => (ThemeIcon::System, "System theme. Click for light."),
            None => {
                let bg = self.colors.bg;
                let light = palette::contrast(bg, egui::Color32::BLACK)
                    > palette::contrast(bg, egui::Color32::WHITE);
                let icon = if light {
                    ThemeIcon::Sun
                } else {
                    ThemeIcon::Moon
                };
                (icon, "Custom colors. Click for system.")
            }
        };
        let button = ui
            .add(ghost_button(&self.colors, "", egui::vec2(22.0, 22.0)))
            .on_hover_text(hover);
        let icon_rect = egui::Rect::from_center_size(button.rect.center(), egui::vec2(14.0, 14.0));
        paint_theme_icon(ui.painter(), icon_rect, self.colors.accent, icon);
        if button.clicked() {
            let next = palette::next_palette(chosen);
            let (colors, follow_system) = palette::palette_option(ui.ctx(), next);
            self.colors = colors;
            self.follow_system = follow_system;
            crate::apply_visuals(ui.ctx(), &colors);
            self.save_colors();
        }
    }

    /// Trezor link segment — only for device-backed wallets.
    ///
    /// Speaks the same grammar as the sync segment beside it: breathing dot,
    /// condensed label, clickable. It reports *availability*, not readiness —
    /// whether the device is unlocked cannot be known without starting a
    /// handshake, which would prompt the user and so cannot be polled.
    fn draw_device_segment(&mut self, ui: &mut egui::Ui, t: f32) {
        use qpv2_core::types::AuthMethod;
        use trezor_connect::DeviceStatus;

        if !matches!(self.auth_method, Some(AuthMethod::Trezor { .. })) {
            return;
        }
        self.strip_divider(ui);

        // Any device operation in flight outranks the probe. Probe results
        // arrive through a channel, so one can be dispatched while the device
        // is free and consumed after a session has taken it — displaying
        // LINKED over a device that is mid-signature. Live state is authoritative
        // for "busy"; the probe only answers what we cannot observe directly.
        let connecting = self.trezor_reconnect_rx.is_some();
        let link = if self.trezor_operation_in_flight() {
            DeviceStatus::Working
        } else {
            self.device_status
        };

        let (value, dot_color, urgent) = match link {
            DeviceStatus::Linked => ("LINKED", self.colors.accent2, false),
            DeviceStatus::Emulator => ("EMULATOR", self.colors.accent2, false),
            DeviceStatus::Busy => ("IN USE", self.colors.warn, true),
            DeviceStatus::Absent => ("OFFLINE", self.colors.danger, true),
            DeviceStatus::Working => (
                if connecting { "CONNECTING" } else { "WORKING" },
                self.colors.accent,
                false,
            ),
        };

        let seg = self.strip_segment(ui, "TREZOR", value, Some((dot_color, urgent)), t);
        ui.painter().text(
            seg.rect.right_center() + egui::vec2(2.0, 2.0),
            egui::Align2::LEFT_CENTER,
            "▾",
            egui::FontId::proportional(16.0),
            self.colors.text_muted,
        );
        ui.add_space(10.0);

        // Opens the detail dropdown; reconnecting is a deliberate choice made
        // in there, never a side effect of clicking the strip.
        self.device_popup_rect = Some(seg.rect);
        if seg.clicked() {
            self.device_popup_open = !self.device_popup_open;
            self.wallet_selector_open = false;
        }
        if urgent || connecting {
            ui.ctx().request_repaint();
        }
    }

    /// One clickable label/value segment in the telemetry strip.
    /// `dot` paints a breathing status dot before the value:
    /// `(color, urgent)`.
    fn strip_segment(
        &self,
        ui: &mut egui::Ui,
        label: &str,
        value: &str,
        dot: Option<(egui::Color32, bool)>,
        t: f32,
    ) -> egui::Response {
        let label_w = label.len() as f32 * 6.0;
        let value_w = value.len() as f32 * 7.2;
        let dot_w = if dot.is_some() { 12.0 } else { 0.0 };
        let w = label_w + dot_w + value_w + 10.0;
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(w, TELEMETRY_H - 10.0), egui::Sense::click());
        let painter = ui.painter();

        if response.hovered() {
            painter.rect_filled(rect, 0.0, self.colors.accent_tint);
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }

        let mut x = rect.left() + 2.0;
        painter.text(
            egui::pos2(x, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            label_font(9.0),
            self.colors.text_muted,
        );
        x += label_w + 4.0;
        if let Some((color, urgent)) = dot {
            breathing_dot(
                painter,
                egui::pos2(x + 3.0, rect.center().y),
                color,
                t,
                urgent,
            );
            x += dot_w;
        }
        painter.text(
            egui::pos2(x, rect.center().y),
            egui::Align2::LEFT_CENTER,
            value,
            egui::FontId::proportional(11.5),
            self.colors.text,
        );

        response
    }

    fn strip_divider(&self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        let (rect, _) =
            ui.allocate_exact_size(egui::vec2(1.0, TELEMETRY_H - 14.0), egui::Sense::hover());
        ui.painter().vline(
            rect.center().x,
            rect.y_range(),
            egui::Stroke::new(1.0, self.colors.border),
        );
        ui.add_space(12.0);
    }

    /// Persistent one-line event log and UTC clock.
    fn draw_status_line(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_centered(|ui| {
            ui.add_space(12.0);
            match &self.status {
                Status::None => {
                    ui.label(
                        egui::RichText::new("STATUS")
                            .font(label_font(9.5))
                            .color(self.colors.text_muted),
                    );
                }
                _ => self.show_status(ui, true),
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(12.0);
                ui.label(
                    egui::RichText::new(chrono::Utc::now().format("%H:%M:%S UTC").to_string())
                        .font(label_font(9.5))
                        .color(self.colors.text_muted),
                );
            });
        });
    }

    /// Slim left rail: numbered module icons with their names. The active
    /// one is tinted, barred on the left, and its icon drawn in the accent.
    fn draw_module_rail(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        // The user stays on this module while a device task waits on them:
        // see `device_task_in_flight`.
        let locked = self.device_task_in_flight();

        for (i, tab) in Tab::ALL.into_iter().enumerate() {
            let is_active = self.active_tab == tab;
            let response =
                ui.allocate_response(egui::vec2(ui.available_width(), 40.0), egui::Sense::click());
            let hovered = response.hovered() && !locked;
            if response.clicked() && !locked && self.active_tab != tab {
                self.reset_finished_tx_status();
                self.active_tab = tab;
            }

            let rect = response.rect;
            let painter = ui.painter();

            if is_active {
                painter.rect_filled(rect, 0.0, self.colors.accent_tint);
                painter.rect_filled(
                    egui::Rect::from_min_size(rect.left_top(), egui::vec2(2.0, rect.height())),
                    0.0,
                    self.colors.accent,
                );
            } else if hovered {
                painter.rect_filled(rect, 0.0, self.colors.surface2);
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }

            let icon_color = if is_active {
                self.colors.accent
            } else if hovered {
                self.colors.text
            } else {
                self.colors.text_muted
            };

            // Index number.
            painter.text(
                egui::pos2(rect.left() + 14.0, rect.top() + 13.0),
                egui::Align2::LEFT_CENTER,
                format!("{:02}", i + 1),
                label_font(8.0),
                self.colors.text_muted,
            );
            // Module icon, on the line above the name.
            let icon = egui::Rect::from_min_size(
                egui::pos2(rect.left() + 34.0, rect.top() + 13.0 - RAIL_ICON / 2.0),
                egui::vec2(RAIL_ICON, RAIL_ICON),
            );
            paint_tab_icon(painter, tab, icon, icon_color);
            // Module name.
            painter.text(
                egui::pos2(rect.left() + 34.0, rect.top() + 28.0),
                egui::Align2::LEFT_CENTER,
                tab.name(),
                egui::FontId::proportional(9.5),
                if is_active {
                    self.colors.text
                } else {
                    self.colors.text_muted
                },
            );
        }
    }

    // ────────────────────────────────────────────────────────────────
    // Welcome — wallet bootstrap terminal
    // ────────────────────────────────────────────────────────────────

    pub(crate) fn show_welcome(&mut self, ui: &mut egui::Ui) {
        // The New Wallet dialog's form, minus its panel and Cancel, centred
        // on the stage both ways. Its height is only known once it is laid
        // out, so each frame centres it by the height it had on the last.
        // When that height changes, as on a change of step, this frame is
        // laid out at the old height, so it is thrown away and laid out again
        // at once, before it is shown; see below.
        let height_id = ui.id().with("welcome_form_height");
        let last_h: f32 = ui.ctx().data(|d| d.get_temp(height_id)).unwrap_or(0.0);
        ui.add_space(((ui.available_height() - last_h) / 2.0).max(0.0));
        let top = ui.cursor().top();
        let mut form_bottom = top;

        ui.vertical_centered(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(WALLET_FORM_W, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(WALLET_FORM_W);
                    if let Some(is_import) =
                        self.create_import_wallet_form(ui, self.is_import_mode, false)
                    {
                        self.is_import_mode = is_import;
                    }
                    form_bottom = ui.min_rect().bottom();
                    // Only an error shows here: it is the one thing the user
                    // has to act on before trying again. It hangs below the
                    // form and is left out of the height the form is centred
                    // by, so the form stays put when an error comes or goes.
                    if matches!(self.status, Status::Error(_)) {
                        ui.add_space(18.0);
                        self.show_status(ui, false);
                    }
                    // With no wallet to open, the app lands exactly  here (Only here).
                    // We can show users some info to let them know about what happened.
                    if !self.unopenable_wallets.is_empty() {
                        ui.add_space(18.0);
                        ui.label(
                            egui::RichText::new("WALLETS THAT CAN'T BE READ")
                                .font(label_font(9.5))
                                .color(self.colors.warn),
                        );
                        ui.add_space(4.0);
                        for wallet in &self.unopenable_wallets {
                            ui.label(
                                egui::RichText::new(&wallet.path)
                                    .size(10.5)
                                    .color(self.colors.text_muted),
                            );
                        }
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "Each wallet's seed may still be recoverable from its folder, \
                                 so keep the folder.",
                            )
                            .size(11.0)
                            .color(self.colors.text_muted),
                        );
                    }
                },
            );
        });

        let h = form_bottom - top;
        if (h - last_h).abs() > 0.5 {
            ui.ctx().data_mut(|d| d.insert_temp(height_id, h));
            // Shown, this frame would put the new step at the old step's
            // height for a frame. egui allows only so many redone passes a
            // frame and may refuse this one; the repaint then corrects it on
            // the next frame instead.
            ui.ctx().request_discard("welcome form changed height");
            ui.ctx().request_repaint();
        }
    }

    // ────────────────────────────────────────────────────────────────
    // Hidden — the cover over the open wallet
    // ────────────────────────────────────────────────────────────────

    /// The cover: the qp∞ mark assembling out of dust, the wallet's name, and
    /// a hold to show it. Privacy, not security: every action that spends or
    /// reveals a secret asks for authentication on its own, so the hold only
    /// guards against showing the wallet by accident.
    pub(crate) fn show_locked(&mut self, ui: &mut egui::Ui) {
        let panel_w = 520.0;

        let variant = self
            .openable_wallets
            .iter()
            .find(|w| w.id == self.wallet_id)
            .map(|cw| format!("SPHINCS+ {}", cw.spx_variant))
            .unwrap_or_else(|| "SPHINCS+".to_string());

        // Every stop of a local node is followed by a fresh start, except the
        // watchdog's after a crash, so a local backend with no process is one
        // that failed to start (`poll_local_node_liveness`).
        let node_name = match self.qp_client.config().node_type {
            NodeType::LightClient => "LIGHT CLIENT",
            NodeType::FullNode => "FULL NODE",
            NodeType::PublicRpc => "REMOTE RPC",
        };
        let noding = if self.qp_client.config().node_type == NodeType::PublicRpc {
            format!("USING {}", node_name)
        } else if self.local_node.has_local_process() {
            format!("STARTED {}", node_name)
        } else {
            format!("FAILED TO START {}", node_name)
        };

        ui.vertical_centered(|ui| {
            // Centre the mark and panel vertically, using the height they took
            // last frame; the status line hangs below and is left out, so a
            // message appearing doesn't shift them.
            let height_id = egui::Id::new("cover-group-height");
            let last_height = ui
                .ctx()
                .memory(|m| m.data.get_temp::<f32>(height_id))
                .unwrap_or(0.0);
            ui.add_space(((ui.available_height() - last_height) / 2.0).max(24.0));
            let top = ui.cursor().min.y;

            // The stage is painted after the panel, once the hold button has
            // said how far through the hold this frame is.
            let stage = reserve_stage(ui);

            // The screen reads as a face: q and p are the eyes, the headline
            // the nose, the boot lines the mustache. The nose sits halfway
            // between the letters and the boot lines, so it reads as its own
            // feature rather than part of either.
            let boot_top = stage.bottom()
                + ui.spacing().item_spacing.y
                + PANEL_GAP
                + panel_frame(&self.colors).total_margin().top;
            ui.painter().text(
                egui::pos2(stage.center().x, (letters_bottom(stage) + boot_top) / 2.0),
                egui::Align2::CENTER_CENTER,
                "POST QUANTUM HARDENED, POWERED BY CKB",
                label_font(10.0),
                self.colors.text_muted,
            );
            ui.add_space(PANEL_GAP);

            let hold = ui
                .allocate_ui_with_layout(
                    egui::vec2(panel_w, 0.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        panel_frame(&self.colors)
                            .show(ui, |ui| {
                                ui.set_width(panel_w - 30.0);

                                // Centred as one block, its lines still left
                                // aligned.
                                ui.vertical_centered(|ui| {
                                    boot_lines(
                                        ui,
                                        "locked-boot",
                                        &format!(
                                            "> WALLET ......... {}\n\
                                             > SCHEME ......... {}\n\
                                             > STATUS ......... LOCKED\n\
                                             > NODING ......... {}",
                                            self.wallet_name.to_uppercase(),
                                            variant,
                                            noding,
                                        ),
                                        90.0,
                                        11.5,
                                        self.colors.text_muted,
                                    );
                                });

                                ui.add_space(18.0);

                                // Unlabelled and unfilled: the label is painted
                                // below, once the letters' pull is known, and
                                // its moving letters show the progress.
                                hold_button(
                                    ui,
                                    egui::Id::new("cover-hold-to-show"),
                                    "",
                                    self.colors.accent,
                                    egui::vec2(panel_w - 30.0, 42.0),
                                    SHOW_HOLD_SECS,
                                    None,
                                )
                            })
                            .inner
                    },
                )
                .inner;
            let cover = draw_cover(ui, stage, &self.colors, &hold);
            // HOLD TO UNLOCK rides the letters' pull rather than the hold's
            // own progress: the same while held, but it eases back with them
            // on an early release, and stays right while the logo forms,
            // where the hold's progress has already reset.
            hold_label(ui, hold.rect, cover.pull, self.colors.accent);
            if cover.done {
                restart_cover(ui.ctx());
                self.show_wallet();
            }
            let height = ui.cursor().min.y - top;
            ui.ctx()
                .memory_mut(|m| m.data.insert_temp(height_id, height));

            ui.add_space(16.0);
            // Same centered block width as the panel above, so the
            // status line's left edge aligns with the panel's.
            ui.allocate_ui_with_layout(
                egui::vec2(panel_w, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| self.show_status(ui, false),
            );
        });
    }
}

/// Paints HOLD TO UNLOCK over `button`, its letters carried from its left
/// padding to its right as `along` goes from 0 to 1. The last letter sets off
/// first and the first one last, so the letters spread apart on the way and
/// close up again, all reaching the right edge together at 1. Each speeds up
/// as it goes, so they hit the edge rather than settle against it.
fn hold_label(ui: &egui::Ui, button: egui::Rect, along: f32, color: egui::Color32) {
    /// The share of the travel over which the letters set off, last to first.
    const STAGGER: f32 = 0.5;
    let font = label_font(11.0);
    let galley = ui
        .painter()
        .layout_no_wrap("HOLD TO UNLOCK".to_string(), font.clone(), color);
    let Some(row) = galley.rows.first() else {
        return;
    };
    let pad = ui.spacing().button_padding.x;
    let room = (button.width() - 2.0 * pad - galley.size().x).max(0.0);
    let top = button.center().y - galley.size().y / 2.0;
    let last = row.row.glyphs.len().saturating_sub(1).max(1) as f32;
    for (i, glyph) in row.row.glyphs.iter().enumerate() {
        // 0 for the last letter, which sets off first; 1 for the first.
        let wait = STAGGER * (1.0 - i as f32 / last);
        let own = ((along - wait) / (1.0 - wait)).clamp(0.0, 1.0);
        let x = button.left() + pad + row.pos.x + glyph.pos.x + room * own * own;
        ui.painter().text(
            egui::pos2(x, top),
            egui::Align2::LEFT_TOP,
            glyph.chr,
            font.clone(),
            color,
        );
    }
}

/// Type-on boot lines in a fixed-size slot: the full text is measured
/// up front and its rect allocated immediately, so the reveal animation
/// never reflows the content below it.
fn boot_lines(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    text: &str,
    cps: f64,
    size: f32,
    color: egui::Color32,
) {
    let typed = type_on(ui, id, text, cps);
    let font = egui::FontId::proportional(size);
    let full = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), color);
    let (rect, _) = ui.allocate_exact_size(full.size(), egui::Sense::hover());
    ui.painter()
        .text(rect.left_top(), egui::Align2::LEFT_TOP, typed, font, color);
}

/// Reveal `text` progressively at `cps` characters per second from the
/// first frame this id is seen — the terminal type-on effect.
fn type_on(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    text: &str,
    cps: f64,
) -> String {
    let id = egui::Id::new(id);
    let now = ui.input(|i| i.time);
    let start = ui
        .ctx()
        .memory_mut(|m| *m.data.get_temp_mut_or_insert_with(id, || now));
    let shown = ((now - start) * cps).max(0.0) as usize;
    if shown < text.chars().count() {
        ui.ctx().request_repaint();
        text.chars().take(shown).collect()
    } else {
        text.to_string()
    }
}

/// The drawing on the theme button: the palette option in use.
#[derive(Clone, Copy)]
enum ThemeIcon {
    Sun,
    Moon,
    System,
}

/// The theme toggle's icon on the rail icons' 24-unit grid: a sun, a
/// crescent moon, or for SYSTEM a circle with its left half filled, the
/// usual mark for "follows the system". The crescent is a 9-radius circle
/// with a 7-radius one bitten out of its top right; the two meet at 5° and
/// 265° on the first.
fn paint_theme_icon(
    painter: &egui::Painter,
    rect: egui::Rect,
    color: egui::Color32,
    icon: ThemeIcon,
) {
    let scale = rect.width() / 24.0;
    let at = |x: f32, y: f32| rect.min + egui::vec2(x, y) * scale;
    let stroke = egui::Stroke::new(1.5 * scale, color);
    // Points along a circle, from one angle to the other in degrees.
    let arc = |x: f32, y: f32, r: f32, from: f32, to: f32| {
        (0..=24).map(move |i| {
            let a = (from + (to - from) * i as f32 / 24.0).to_radians();
            at(x + r * a.cos(), y + r * a.sin())
        })
    };

    match icon {
        ThemeIcon::Moon => {
            // Two open curves, not one closed outline: egui joins a closed
            // outline's corners with a miter, and at the crescent's thin tips
            // that miter shoots out as a long spike.
            let outer = arc(12.0, 12.0, 9.0, 5.0, 265.0).collect();
            let inner = arc(16.85, 7.15, 7.0, 216.0, 54.0).collect();
            painter.add(egui::Shape::line(outer, stroke));
            painter.add(egui::Shape::line(inner, stroke));
        }
        ThemeIcon::Sun => {
            painter.circle_stroke(at(12.0, 12.0), 4.5 * scale, stroke);
            for ray in 0..8 {
                let a = (ray as f32 * 45.0).to_radians();
                let (dx, dy) = (a.cos(), a.sin());
                let points = vec![
                    at(12.0 + 7.5 * dx, 12.0 + 7.5 * dy),
                    at(12.0 + 10.5 * dx, 12.0 + 10.5 * dy),
                ];
                painter.add(egui::Shape::line(points, stroke));
            }
        }
        ThemeIcon::System => {
            // The left half, from the bottom (90°) round to the top (270°).
            let half = arc(12.0, 12.0, 9.0, 90.0, 270.0).collect();
            painter.add(egui::Shape::convex_polygon(half, color, egui::Stroke::NONE));
            painter.circle_stroke(at(12.0, 12.0), 9.0 * scale, stroke);
        }
    }
}

/// Paints `tab`'s rail icon into `rect` in `color`: a hairline drawing on a
/// 24-unit grid, scaled to fit. It's only lines, outlined boxes and circles,
/// so it needs no image support and takes its color the way text does.
fn paint_tab_icon(painter: &egui::Painter, tab: Tab, rect: egui::Rect, color: egui::Color32) {
    let scale = rect.width() / 24.0;
    let at = |x: f32, y: f32| rect.min + egui::vec2(x, y) * scale;
    let stroke = egui::Stroke::new(1.5 * scale, color);
    let line = |points: &[(f32, f32)]| {
        let points = points.iter().map(|&(x, y)| at(x, y)).collect();
        painter.add(egui::Shape::line(points, stroke));
    };
    let frame = |x: f32, y: f32, w: f32, h: f32| {
        let rect = egui::Rect::from_min_size(at(x, y), egui::vec2(w, h) * scale);
        painter.rect_stroke(rect, 0.0, stroke, egui::StrokeKind::Middle);
    };
    let ring = |x: f32, y: f32, r: f32| {
        painter.circle_stroke(at(x, y), r * scale, stroke);
    };

    match tab {
        // A bar chart.
        Tab::Dashboard => {
            frame(4.0, 12.0, 4.0, 8.0);
            frame(10.0, 8.0, 4.0, 12.0);
            frame(16.0, 4.0, 4.0, 16.0);
        }
        // Two arrows, out and back.
        Tab::Transfer => {
            line(&[(4.0, 8.0), (19.0, 8.0)]);
            line(&[(15.0, 4.0), (19.0, 8.0), (15.0, 12.0)]);
            line(&[(20.0, 16.0), (5.0, 16.0)]);
            line(&[(9.0, 12.0), (5.0, 16.0), (9.0, 20.0)]);
        }
        // A vault with its dial.
        Tab::DaoOperations => {
            frame(4.0, 4.0, 16.0, 15.0);
            ring(12.0, 11.5, 3.5);
            line(&[(7.0, 19.0), (7.0, 21.0)]);
            line(&[(17.0, 19.0), (17.0, 21.0)]);
        }
        // A key.
        Tab::Accounts => {
            ring(8.0, 12.0, 4.0);
            line(&[(12.0, 12.0), (21.0, 12.0)]);
            line(&[(17.0, 12.0), (17.0, 15.0)]);
            line(&[(20.0, 12.0), (20.0, 15.0)]);
        }
        // Two signers joining one lock.
        Tab::Multisig => {
            ring(6.0, 6.0, 2.5);
            ring(18.0, 6.0, 2.5);
            ring(12.0, 18.0, 2.5);
            line(&[(7.1, 8.2), (10.9, 15.8)]);
            line(&[(16.9, 8.2), (13.1, 15.8)]);
        }
        // A wallet with its flap and clasp.
        Tab::Wallets => {
            frame(3.0, 7.0, 18.0, 13.0);
            line(&[(5.0, 7.0), (16.0, 3.0), (17.3, 7.0)]);
            frame(14.0, 11.5, 7.0, 4.0);
        }
        // Three sliders.
        Tab::Settings => {
            line(&[(3.0, 6.0), (13.0, 6.0)]);
            line(&[(17.0, 6.0), (21.0, 6.0)]);
            line(&[(3.0, 12.0), (7.0, 12.0)]);
            line(&[(11.0, 12.0), (21.0, 12.0)]);
            line(&[(3.0, 18.0), (15.0, 18.0)]);
            line(&[(19.0, 18.0), (21.0, 18.0)]);
            frame(13.0, 4.0, 4.0, 4.0);
            frame(7.0, 10.0, 4.0, 4.0);
            frame(15.0, 16.0, 4.0, 4.0);
        }
        // A ballot dropping into its box.
        Tab::Governance => {
            frame(4.0, 12.0, 16.0, 8.0);
            line(&[(9.0, 12.0), (9.0, 4.0), (15.0, 4.0), (15.0, 12.0)]);
            line(&[(10.5, 8.0), (11.7, 9.3), (13.6, 6.6)]);
        }
    }
}

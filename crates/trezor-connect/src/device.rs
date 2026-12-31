//! Device discovery, connection, and the `get_address` round-trip with the
//! account built from it.
//!
//! The device is driven over THP (see [`crate::thp`]); this module holds the
//! public handle and the shared address/convention types.

use std::net::SocketAddr;

use qpv2_core::types::{MultisigConfig, SingleSigConvention, SphincsPlusAccount, SpxVariant};

use crate::link::{acquire_session_guard, emulator_listening, emulator_requested};
use crate::thp::pairing::{NoInteraction, PairingUx};
use crate::thp::transport::{
    scan_usb, Transport, UdpTransport, UsbLocation, UsbTransport, EMULATOR_PORT,
};
use crate::thp::ThpSession;
use crate::TrezorSignerError;

/// The single-sig convention a Trezor account uses. The firmware hard-codes the
/// config header `[0x80, 0x01, 0x01, 0x01, flag]` (`required_first_n = 1`), which
/// is QuantumPurse's [`SingleSigConvention::Standard`]. Using `V1`
/// (`required_first_n = 0`) here would derive a different lock script and address,
/// and `get_address`'s parity check would reject every account.
pub const TREZOR_CONVENTION: SingleSigConvention = SingleSigConvention::Standard;

/// Where a discovered device lives — determines the transport used to reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceLocation {
    /// The local firmware emulator, over UDP loopback.
    Emulator {
        /// Emulator UDP port (default 21324).
        port: u16,
    },
    /// A physical device on the USB bus.
    Usb {
        /// libusb bus number.
        bus: u8,
        /// libusb device address on that bus.
        address: u8,
    },
}

/// A device visible to the host.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    /// Human-readable description.
    pub label: String,
    /// Model name.
    pub model: String,
    /// How to reach the device; pass to [`open_device`].
    pub location: DeviceLocation,
}

/// A SPHINCS+ address exported from the device.
#[derive(Debug, Clone)]
pub struct DeviceAddress {
    /// Bech32m CKB address.
    pub address: String,
    /// 32-byte blake2b lock script args.
    pub lock_args: Vec<u8>,
    /// SPHINCS+ public key bytes.
    pub pubkey: Vec<u8>,
    /// SPHINCS+ variant id (48..=59) the device used.
    pub variant: u32,
}

/// An open THP connection to a Trezor device.
///
/// Holds the device guard for its whole lifetime, so the status probe stands
/// aside instead of competing for the USB interface — a probe's momentary claim
/// landing mid-operation would otherwise fail the operation with "in use by
/// another application", blaming Trezor Suite for our own status indicator.
pub struct TrezorSession {
    pub(crate) session: ThpSession,
    /// Released on drop; never read.
    _guard: std::sync::MutexGuard<'static, ()>,
}

/// The network string the firmware expects.
pub(crate) fn network_name(is_mainnet: bool) -> &'static str {
    if is_mainnet {
        "Mainnet"
    } else {
        "Testnet"
    }
}

/// The devices the host can reach: every Trezor enumerated on the USB bus,
/// plus the local emulator endpoint (which is advertised unconditionally —
/// probing it would cost a full THP connect).
pub fn list_devices() -> Vec<DeviceInfo> {
    let mut devices: Vec<DeviceInfo> = scan_usb()
        .into_iter()
        .map(|loc| DeviceInfo {
            label: format!("Trezor (USB bus {} addr {})", loc.bus, loc.address),
            model: "Trezor".to_string(),
            location: DeviceLocation::Usb {
                bus: loc.bus,
                address: loc.address,
            },
        })
        .collect();
    devices.push(DeviceInfo {
        label: format!("Trezor emulator (UDP 127.0.0.1:{EMULATOR_PORT})"),
        model: "Trezor".to_string(),
        location: DeviceLocation::Emulator {
            port: EMULATOR_PORT,
        },
    });
    devices
}

/// Open the device: the physical Trezor on the USB bus. More than one Trezor
/// on the bus is an error, and so is none ([`TrezorSignerError::NoDevice`]).
///
/// With `QPV2_TREZOR_EMULATOR` set, the local firmware emulator is opened
/// instead and USB is not looked at. The emulator is a developer's tool and
/// is never chosen without that: anything on this computer can listen on its
/// port, so falling back to it when no Trezor is found would let another
/// program stand in for the user's device.
///
/// A first-time connection to production firmware runs code-entry pairing;
/// `ux` supplies the 6-digit code the device displays. Paired devices skip
/// the code entry via the stored credential, but still show a "Connect?"
/// confirmation on the device each session (the credential is not the
/// autoconnect kind).
pub fn open(ux: &mut dyn PairingUx) -> Result<TrezorSession, TrezorSignerError> {
    // Before the transport, which claims the USB interface.
    let guard = acquire_session_guard().ok_or_else(session_busy)?;
    let emulator = emulator_requested();
    let on_usb = if emulator { Vec::new() } else { scan_usb() };
    match choose_device(emulator, on_usb)? {
        Chosen::Usb(loc) => open_transport(Box::new(UsbTransport::connect(loc)?), ux, guard),
        Chosen::Emulator => {
            // With nothing bound to its port there is no device at all, so
            // say that. Left to the session, its first packet would go
            // unanswered and be reported as a device that is there but
            // silent, asking the user to unlock a Trezor that isn't plugged
            // in. The guard is held, as the ping requires.
            if !emulator_listening() {
                return Err(TrezorSignerError::NoDevice);
            }
            open_transport(emulator_transport(EMULATOR_PORT)?, ux, guard)
        }
    }
}

/// The device [`open`] connects to.
#[derive(Debug)]
enum Chosen {
    Usb(UsbLocation),
    Emulator,
}

/// Which device to connect to, given whether the emulator was asked for and
/// the Trezors found on USB.
///
/// The emulator is chosen only when asked for. No Trezor on USB is "no
/// device", never a reason to try the emulator's port.
fn choose_device(
    emulator_requested: bool,
    mut on_usb: Vec<UsbLocation>,
) -> Result<Chosen, TrezorSignerError> {
    if emulator_requested {
        return Ok(Chosen::Emulator);
    }
    // Nothing says which Trezor is the wallet's, so refuse rather than use
    // whichever one the bus lists first.
    if on_usb.len() > 1 {
        return Err(TrezorSignerError::MultipleDevices);
    }
    on_usb
        .pop()
        .map(Chosen::Usb)
        .ok_or(TrezorSignerError::NoDevice)
}

/// Another session of ours already owns the device. Distinct from the USB
/// `Busy` message, which blames a different application.
fn session_busy() -> TrezorSignerError {
    TrezorSignerError::Client(
        "the Trezor is busy with another operation — wait for it to finish and try again"
            .to_string(),
    )
}

/// Open a specific device previously returned by [`list_devices`].
pub fn open_device(
    info: &DeviceInfo,
    ux: &mut dyn PairingUx,
) -> Result<TrezorSession, TrezorSignerError> {
    let guard = acquire_session_guard().ok_or_else(session_busy)?;
    let transport: Box<dyn Transport> = match info.location {
        DeviceLocation::Usb { bus, address } => {
            Box::new(UsbTransport::connect(UsbLocation { bus, address })?)
        }
        DeviceLocation::Emulator { port } => emulator_transport(port)?,
    };
    open_transport(transport, ux, guard)
}

/// Open the local firmware emulator on the default port, without a pairing UX.
///
/// Requires an emulator this host has already paired with: pairing takes the
/// device's preferred method, which is code entry, and [`NoInteraction`] turns
/// that into a clear error rather than blocking. Pair once by hand (the GUI, or
/// the `thp_get_address` example) and the stored credential keeps every later
/// call here unattended.
pub fn open_emulator() -> Result<TrezorSession, TrezorSignerError> {
    let guard = acquire_session_guard().ok_or_else(session_busy)?;
    open_transport(
        emulator_transport(EMULATOR_PORT)?,
        &mut NoInteraction,
        guard,
    )
}

fn emulator_transport(port: u16) -> Result<Box<dyn Transport>, TrezorSignerError> {
    Ok(Box::new(UdpTransport::connect(SocketAddr::from((
        [127, 0, 0, 1],
        port,
    )))?))
}

fn open_transport(
    transport: Box<dyn Transport>,
    ux: &mut dyn PairingUx,
    guard: std::sync::MutexGuard<'static, ()>,
) -> Result<TrezorSession, TrezorSignerError> {
    Ok(TrezorSession {
        session: ThpSession::connect(transport, ux)?,
        _guard: guard,
    })
}

impl TrezorSession {
    /// Display label for the connected device: its product name, looked up
    /// from the internal model code it reports when the channel opens. The
    /// names are the firmware's own (`MODEL_FULL_NAME` in
    /// `vendor/trezor-firmware/core/embed/models/*/model_*.h`); a code not
    /// listed shows as itself rather than as a guessed name.
    pub fn model(&self) -> String {
        match self.session.internal_model().as_deref() {
            Some("T2B1" | "T3B1") => "Trezor Safe 3".to_string(),
            Some("T3T1") => "Trezor Safe 5".to_string(),
            Some("T3W1") => "Trezor Safe 7".to_string(),
            Some("T2T1") => "Trezor Model T".to_string(),
            Some("D001") => "Trezor DIY 1".to_string(),
            Some("D002") => "Trezor DIY 2".to_string(),
            Some(code) => format!("Trezor {}", code),
            None => "Trezor".to_string(),
        }
    }

    /// Export a SPHINCS+ address for `account_index` under `variant`. The
    /// returned `lock_args` are cross-checked against the wallet's own
    /// derivation inside the THP session.
    pub fn get_address(
        &mut self,
        account_index: u32,
        variant: SpxVariant,
        is_mainnet: bool,
        show_display: bool,
    ) -> Result<DeviceAddress, TrezorSignerError> {
        self.session
            .get_address(account_index, variant, is_mainnet, show_display)
    }

    /// The single-sig account at `account_index`, ready to store. The device
    /// derives it and shows its address for confirmation; `is_mainnet` only
    /// sets that address's prefix, as the account is the same on either
    /// network.
    ///
    /// `must_derive` is an account the wallet already has saved on this
    /// computer, or `None` when it has none yet, as for a wallet being created.
    ///
    /// A wallet's accounts must all come from one seed, and nothing else says
    /// which Trezor is the wallet's. So the device is first asked, without a
    /// prompt, for the account the wallet already holds. A device that
    /// derives a different one has a different seed and is refused
    /// ([`TrezorSignerError::DifferentSeed`]); adding its account would put a
    /// second seed's address in the wallet, one the wallet's own Trezor
    /// can't spend from.
    ///
    /// This catches a different genuine Trezor. A device built to lie could
    /// repeat the saved account, which is public; only a signature would
    /// catch that, and the firmware signs nothing but transactions.
    pub fn get_account(
        &mut self,
        must_derive: Option<&SphincsPlusAccount>,
        account_index: u32,
        variant: SpxVariant,
        is_mainnet: bool,
    ) -> Result<SphincsPlusAccount, TrezorSignerError> {
        // inspecting if this is the same device by checking the derived account.
        if let Some(must_derive) = must_derive {
            let on_device = self.read_account(must_derive.index(), variant, is_mainnet, false)?;
            // Same number, so a different account means a different seed.
            if *must_derive != on_device {
                return Err(TrezorSignerError::DifferentSeed);
            }
        }
        self.read_account(account_index, variant, is_mainnet, true)
    }

    /// The single-sig account at `account_index`, shown on the device for
    /// confirmation when `show_display` is set.
    fn read_account(
        &mut self,
        account_index: u32,
        variant: SpxVariant,
        is_mainnet: bool,
        show_display: bool,
    ) -> Result<SphincsPlusAccount, TrezorSignerError> {
        let addr = self.get_address(account_index, variant, is_mainnet, show_display)?;
        let config = MultisigConfig::new_singlesig(variant, addr.pubkey, TREZOR_CONVENTION)
            .map_err(TrezorSignerError::Parity)?;
        // The session has already checked the device's lock args against this
        // public key, so the account built from it has the same lock args.
        Ok(SphincsPlusAccount::new(account_index, config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usb(address: u8) -> UsbLocation {
        UsbLocation { bus: 1, address }
    }

    /// With no Trezor on USB there should be no device, whatever is
    /// listening on the emulator's port.
    ///
    /// Any program on the computer can listen there. If the wallet fell back
    /// to it, another account's program could pass as the user's Trezor and
    /// hand over its own addresses.
    #[test]
    fn no_trezor_on_usb_should_be_no_device_not_the_emulator() {
        assert!(matches!(
            choose_device(false, vec![]),
            Err(TrezorSignerError::NoDevice)
        ));
    }

    /// The emulator should be used only when the developer asked for it, and
    /// then in place of any Trezor on USB.
    #[test]
    fn emulator_should_be_chosen_only_when_asked_for() {
        assert!(matches!(choose_device(true, vec![]), Ok(Chosen::Emulator)));
        assert!(matches!(
            choose_device(false, vec![usb(4)]),
            Ok(Chosen::Usb(UsbLocation { address: 4, .. }))
        ));
    }

    /// Nothing says which of two Trezors is the wallet's, so neither is
    /// picked.
    #[test]
    fn two_trezors_on_usb_should_be_refused() {
        assert!(matches!(
            choose_device(false, vec![usb(4), usb(5)]),
            Err(TrezorSignerError::MultipleDevices)
        ));
    }
}

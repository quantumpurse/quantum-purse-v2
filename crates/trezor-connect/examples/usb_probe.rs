//! Real-device bring-up probe: enumerate transports, then run the THP
//! bring-up (channel allocation → Noise handshake → pairing) against the
//! device `open()` picks: the Trezor on USB, or the emulator when
//! `QPV2_TREZOR_EMULATOR=1` is set. No address export, no signing; it only
//! proves the encrypted session comes up.
//!
//!   RUST_LOG=debug cargo run -p trezor-connect --example usb_probe

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("debug")).init();

    println!("visible devices:");
    for info in trezor_connect::list_devices() {
        println!("  - {} ({:?})", info.label, info.location);
    }

    println!("opening THP session...");
    match trezor_connect::open(&mut trezor_connect::StdinPairing) {
        Ok(device) => println!("OK: THP session established with {}", device.model()),
        Err(e) => {
            println!("FAILED: {e}");
            std::process::exit(1);
        }
    }
}

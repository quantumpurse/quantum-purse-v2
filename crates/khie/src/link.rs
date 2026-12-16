//! The pairing link a page shows: where the page can be reached, and the
//! one-time secret that lets one wallet pair with it.

use std::io::Read;

use base64::Engine;
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};

/// Most addresses a link may carry.
const MAX_ADDRESSES: usize = 16;
/// Most bytes the address list may take once decompressed. The list is
/// compressed, so without a cap a short link could expand without end.
const MAX_ADDRESS_BYTES: usize = 16384;

/// A page's pairing link, read.
#[derive(Debug, Clone, PartialEq)]
pub struct PageLink {
    /// The page's libp2p identity. Every address ends in it.
    pub peer: PeerId,
    /// How to reach the page through its relay. Only the addresses this
    /// wallet can dial: a link also lists browser-to-browser (WebRTC) ones.
    pub addresses: Vec<Multiaddr>,
    /// The one-time pairing secret, as the link writes it.
    pub secret: String,
}

impl PageLink {
    /// Reads a link pasted from a page. The link's parameters sit after a
    /// `?` inside the URL's fragment; nothing before the fragment is read.
    pub fn parse(link: &str) -> Result<Self, String> {
        let not_a_link = "This is not a Khie pairing link.";
        let (_, fragment) = link.trim().split_once('#').ok_or(not_a_link)?;
        let (_, query) = fragment.split_once('?').ok_or(not_a_link)?;

        let mut role = None;
        let mut addresses = None;
        let mut secret = None;
        for (key, value) in form_urlencoded::parse(query.as_bytes()) {
            let value = value.trim().to_string();
            match key.as_ref() {
                "role" => role = Some(value),
                "addresses" => addresses = Some(value),
                "secret" => secret = Some(value),
                _ => {}
            }
        }

        // A wallet's own link has the same shape; pairing with it would
        // connect two wallets.
        match role.as_deref() {
            Some("connector") => {}
            Some("provider") => {
                return Err(
                    "This link is from a wallet. Paste the link the web page shows.".to_string(),
                )
            }
            _ => return Err(not_a_link.to_string()),
        }
        let (Some(addresses), Some(secret)) = (
            addresses.filter(|a| !a.is_empty()),
            secret.filter(|s| !s.is_empty()),
        ) else {
            return Err("The pairing link is incomplete.".to_string());
        };

        let listed = decode_addresses(&addresses)
            .map_err(|e| format!("The pairing link's addresses cannot be read: {}", e))?;
        let reachable: Vec<(PeerId, Multiaddr)> =
            listed.into_iter().filter_map(relayed_address).collect();
        let Some((peer, _)) = reachable.first() else {
            return Err(
                "The pairing link has no address this wallet can reach: it needs one through a relay."
                    .to_string(),
            );
        };
        let peer = *peer;
        if reachable.iter().any(|(p, _)| *p != peer) {
            return Err("The pairing link names more than one page.".to_string());
        }
        Ok(Self {
            peer,
            addresses: reachable.into_iter().map(|(_, a)| a).collect(),
            secret,
        })
    }
}

/// The link's address list: base64url of a zlib stream of multiaddrs, each
/// in its binary form after its length.
fn decode_addresses(text: &str) -> Result<Vec<Multiaddr>, String> {
    let compressed = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|e| format!("not base64url: {}", e))?;
    let mut bytes = Vec::new();
    // One byte over the cap is read, to tell "at the cap" from "past it".
    flate2::read::ZlibDecoder::new(compressed.as_slice())
        .take(MAX_ADDRESS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("not a zlib stream: {}", e))?;
    if bytes.len() > MAX_ADDRESS_BYTES {
        return Err("too large".to_string());
    }

    let mut addresses = Vec::new();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let (length, after) =
            unsigned_varint::decode::usize(rest).map_err(|e| format!("bad length: {}", e))?;
        if length > after.len() {
            return Err("an address is cut short".to_string());
        }
        let (address, after) = after.split_at(length);
        rest = after;
        if addresses.len() == MAX_ADDRESSES {
            return Err("too many addresses".to_string());
        }
        // An address this build cannot read is skipped, not fatal: a newer
        // page may list a transport this wallet has never heard of.
        if let Ok(address) = Multiaddr::try_from(address.to_vec()) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// `address` with the peer it ends in, if this wallet can dial it: through a
/// relay, and not WebRTC, which only browsers speak.
fn relayed_address(address: Multiaddr) -> Option<(PeerId, Multiaddr)> {
    let Some(Protocol::P2p(peer)) = address.iter().last() else {
        return None;
    };
    let through_relay = address.iter().any(|p| p == Protocol::P2pCircuit);
    let webrtc = address.iter().any(|p| p == Protocol::WebRTC);
    (through_relay && !webrtc).then_some((peer, address))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link made by CCC's own encoder: one WebRTC
    /// address and one plain relayed address for the same page.
    const ADDRESSES: &str = "eJzLNRMoSs1JrNRLzk5KTk7WS87PZWPcfY95KbMagwoHo5DCgxU_C5c8TjCzcLS2Y_F3WTeFX0XOYWZtSuB9tw2TbhXKLmKayQRX3Ph4bX3sjCO1Jxe2PK-41rjh1OKmkCfVz67pzG4MbCpldsim3Dai7QIAyVRYBA";
    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODw";

    fn link(base: &str, role: &str) -> String {
        format!("{base}?role={role}&addresses={ADDRESSES}&secret={SECRET}")
    }

    #[test]
    fn a_page_link_gives_the_relayed_address_and_the_secret() {
        let page = PageLink::parse(&link("https://app.ckbccc.com/#khie", "connector")).unwrap();

        assert_eq!(page.secret, SECRET);
        assert_eq!(page.addresses.len(), 1, "the WebRTC address is left out");
        let address = page.addresses[0].to_string();
        assert!(
            address.starts_with("/dns4/relay.ckbccc.com/tcp/443/wss/p2p/"),
            "{address}"
        );
        assert!(
            address.ends_with(&format!("/p2p-circuit/p2p/{}", page.peer)),
            "{address}"
        );
    }

    #[test]
    fn the_link_scheme_that_opens_a_wallet_reads_the_same() {
        let from_web = PageLink::parse(&link("https://app.ckbccc.com/#khie", "connector")).unwrap();
        let from_app = PageLink::parse(&link("khie-wallet://app/connect#", "connector")).unwrap();

        assert_eq!(from_app, from_web);
    }

    #[test]
    fn a_wallets_own_link_is_refused() {
        let error = PageLink::parse(&link("https://app.ckbccc.com/khie#", "provider")).unwrap_err();

        assert!(error.contains("from a wallet"), "{error}");
    }

    #[test]
    fn parameters_outside_the_fragment_are_not_read() {
        let in_query = format!(
            "https://app.ckbccc.com/?role=connector&addresses={ADDRESSES}&secret={SECRET}#khie"
        );

        assert!(PageLink::parse(&in_query).is_err());
    }

    #[test]
    fn a_link_missing_its_secret_is_refused() {
        let no_secret =
            format!("https://app.ckbccc.com/#khie?role=connector&addresses={ADDRESSES}");

        let error = PageLink::parse(&no_secret).unwrap_err();

        assert!(error.contains("incomplete"), "{error}");
    }

    #[test]
    fn an_address_list_that_expands_past_the_cap_is_refused() {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&vec![0u8; MAX_ADDRESS_BYTES + 1])
            .unwrap();
        let bomb =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(encoder.finish().unwrap());

        assert_eq!(decode_addresses(&bomb).unwrap_err(), "too large");
    }
}

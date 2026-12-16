//! The libp2p node of one pairing: it reaches the page through the page's
//! relay, pairs with the link's secret, then answers the page's requests
//! until either side leaves.
//!
//! The node runs on its own thread. A wallet has no browser-to-browser
//! (WebRTC) transport, so everything stays on the relay.

use std::time::Duration;

use futures::{AsyncWriteExt, StreamExt};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{DialError, SwarmEvent};
use libp2p::{
    identify, noise, relay, tcp, yamux, Multiaddr, PeerId, Stream, StreamProtocol, Swarm,
};
use libp2p_stream::Control;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, Instant};

use crate::frame::{read_frame, write_frame};
use crate::link::PageLink;
use crate::session::{code, RpcError, Session, Wallet};

const PAIRING_PROTOCOL: StreamProtocol = StreamProtocol::new("/nervos-ckb/khie/pairing/0.0.1");
const RPC_PROTOCOL: StreamProtocol = StreamProtocol::new("/nervos-ckb/khie/json-rpc/0.0.1");
const MAX_PAIRING_MESSAGE: usize = 1024;
const MAX_RPC_MESSAGE: usize = 1 << 20;

/// How long reaching the page and pairing with it may take in all.
const PAIRING_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one pairing or unpairing exchange may take.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a stream the page opened may stay open, from its first byte to
/// the last of the answer. A page gives up on a stream after 10 seconds and
/// asks again, so a longer wait holds a stream nobody reads; the request
/// itself carries on in the session.
const STREAM_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a lost connection to the page or the relay is tried again.
const RETRY_EVERY: Duration = Duration::from_secs(5);
/// A paired page that stays unreachable this long is dropped, as the page
/// drops a wallet.
const UNREACHABLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What happens to a pairing, as the app is told.
#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    /// The page accepted the pairing; its requests follow. `page_name` is
    /// what the page calls itself, which nothing vouches for.
    Paired { page_name: Option<String> },
    /// The connection to the paired page is lost. The node keeps trying to
    /// reach it: a page that is only offline comes back, and one that was
    /// closed or reloaded never does, which looks the same from here.
    Unreachable,
    /// The paired page is reached again.
    Reachable,
    /// The page ended the pairing.
    PageLeft,
    /// The pairing could not be made or kept. The text is for the user.
    Failed(String),
}

/// A pairing in progress or made. Dropping it ends the pairing and tells
/// the page, on the node's thread, after the drop has returned.
pub struct Pairing {
    stop: Option<oneshot::Sender<()>>,
    /// Disconnects when the node's thread has ended.
    ended: std::sync::mpsc::Receiver<()>,
}

impl Pairing {
    /// Ends the pairing and waits, at most `wait`, until the page has been
    /// told. For an app about to exit, which would otherwise end before the
    /// node's thread has said goodbye.
    pub fn end(mut self, wait: Duration) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = self.ended.recv_timeout(wait);
    }
}

impl Drop for Pairing {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Pairs with the page behind `link` and serves its requests with
/// `wallet`. `on_status` is called from the node's thread. Nothing is
/// reported after `PageLeft` or `Failed`. A status may still arrive while a
/// dropped `Pairing` says goodbye to the page.
pub fn pair<W: Wallet>(
    link: PageLink,
    wallet: W,
    on_status: impl Fn(Status) + Send + 'static,
) -> Result<Pairing, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to start the Khie runtime: {}", e))?;
    let (stop, stopped) = oneshot::channel();
    let (running, ended) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("khie".to_string())
        .spawn(move || {
            // Dropped when the thread ends, which is what `end` waits for.
            let _running = running;
            if let Some(end) = runtime.block_on(run(link, wallet, &on_status, stopped)) {
                on_status(end);
            }
        })
        .map_err(|e| format!("Failed to start the Khie thread: {}", e))?;
    Ok(Pairing {
        stop: Some(stop),
        ended,
    })
}

use behaviour::{Behaviour, BehaviourEvent};

/// In a module of its own for the `allow`: `libp2p_stream` never emits an
/// event, so the code the derive writes to pass one on can never run, and
/// the compiler says so.
mod behaviour {
    #![allow(unreachable_code)]

    use libp2p::swarm::NetworkBehaviour;
    use libp2p::{identify, relay};

    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) relay: relay::client::Behaviour,
        pub(super) identify: identify::Behaviour,
        pub(super) stream: libp2p_stream::Behaviour,
    }
}

async fn build_swarm() -> Result<Swarm<Behaviour>, String> {
    let failed = |e: &dyn std::fmt::Display| format!("Failed to start Khie networking: {}", e);
    // A new identity per pairing, as the page uses: nothing links two
    // pairings of the same wallet.
    Ok(libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| failed(&e))?
        .with_dns()
        .map_err(|e| failed(&e))?
        .with_websocket(noise::Config::new, yamux::Config::default)
        .await
        .map_err(|e| failed(&e))?
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .map_err(|e| failed(&e))?
        .with_behaviour(|key, relay| Behaviour {
            relay,
            // Identify tells the page this node's relayed address, which
            // the page needs to reach the wallet again after a drop.
            identify: identify::Behaviour::new(
                identify::Config::new("ipfs/0.1.0".to_string(), key.public())
                    .with_agent_version(format!("khie-rs/{}", env!("CARGO_PKG_VERSION")))
                    .with_push_listen_addr_updates(true),
            ),
            stream: libp2p_stream::Behaviour::new(),
        })
        .map_err(|e| failed(&e))?
        // The connection to the page carries a stream only while a request
        // runs; it must stay open between requests.
        .with_swarm_config(|config| config.with_idle_connection_timeout(UNREACHABLE_TIMEOUT))
        .build())
}

/// The address to listen on for a slot on the relay `page_address` goes
/// through: everything up to and including `/p2p-circuit`.
fn relay_slot(page_address: &Multiaddr) -> Option<Multiaddr> {
    let mut slot = Multiaddr::empty();
    for part in page_address.iter() {
        let is_circuit = part == Protocol::P2pCircuit;
        slot.push(part);
        if is_circuit {
            return Some(slot);
        }
    }
    None
}

/// Runs one pairing to its end. Returns what to tell the app, or nothing
/// when the app itself stopped it.
async fn run<W: Wallet>(
    link: PageLink,
    wallet: W,
    on_status: &impl Fn(Status),
    mut stopped: oneshot::Receiver<()>,
) -> Option<Status> {
    let name = wallet.name();
    let session = Session::open(wallet);
    let page = link.peer;
    let mut swarm = match build_swarm().await {
        Ok(swarm) => swarm,
        Err(e) => return Some(Status::Failed(e)),
    };
    let mut control = swarm.behaviour().stream.new_control();
    let mut rpc_streams = control
        .accept(RPC_PROTOCOL)
        .expect("each protocol is registered once");
    let mut pairing_streams = control
        .accept(PAIRING_PROTOCOL)
        .expect("each protocol is registered once");

    let relay_slots: Vec<Multiaddr> = link.addresses.iter().filter_map(relay_slot).collect();
    let mut holds_slot = false;
    let dial_page = || {
        DialOpts::peer_id(page)
            .addresses(link.addresses.clone())
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .build()
    };
    if let Err(e) = swarm.dial(dial_page()) {
        return Some(Status::Failed(format!("Could not reach the page: {}", e)));
    }

    let (pairing_done, mut pairing_outcome) =
        mpsc::unbounded_channel::<Result<Option<String>, String>>();
    let (page_left, mut page_has_left) = mpsc::unbounded_channel::<()>();
    let (unpair_done, mut unpaired) = mpsc::unbounded_channel::<()>();
    let started = Instant::now();
    let mut pairing_started = false;
    let mut paired = false;
    let mut stopping = false;
    let mut unreachable_since: Option<Instant> = None;
    let mut retry = tokio::time::interval(RETRY_EVERY);

    let end = loop {
        tokio::select! {
            _ = &mut stopped, if !stopping => {
                if !paired {
                    break None;
                }
                // The swarm must keep running for the goodbye to be sent,
                // so it goes out on a task and the loop ends when it is done.
                stopping = true;
                let control = control.clone();
                let unpair_done = unpair_done.clone();
                tokio::spawn(async move {
                    if let Err(e) = unpair(control, page).await {
                        tracing::warn!("Khie: could not tell the page goodbye: {}", e);
                    }
                    let _ = unpair_done.send(());
                });
            }
            Some(()) = unpaired.recv() => break None,
            Some(()) = page_has_left.recv() => break Some(Status::PageLeft),
            Some(outcome) = pairing_outcome.recv() => match outcome {
                Ok(page_name) => {
                    paired = true;
                    on_status(Status::Paired { page_name });
                    // The connection can be gone by the time the page's
                    // answer is read.
                    if unreachable_since.is_some() {
                        on_status(Status::Unreachable);
                    }
                }
                Err(e) => break Some(Status::Failed(e)),
            },
            Some((peer, stream)) = rpc_streams.next() => {
                let session = session.clone();
                tokio::spawn(async move {
                    // Out of time, the stream is dropped unanswered. The
                    // page left it long ago and collects the outcome with
                    // `get_result`.
                    let _ = timeout(STREAM_TIMEOUT, serve_rpc(session, peer == page, stream)).await;
                });
            }
            Some((peer, stream)) = pairing_streams.next() => {
                let page_left = (peer == page).then(|| page_left.clone());
                tokio::spawn(async move {
                    let _ = timeout(STREAM_TIMEOUT, serve_pairing(stream, page_left)).await;
                });
            }
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == page => {
                    let was_unreachable = unreachable_since.take().is_some();
                    if paired && was_unreachable {
                        on_status(Status::Reachable);
                    }
                    if !pairing_started {
                        pairing_started = true;
                        let control = control.clone();
                        let secret = link.secret.clone();
                        let name = name.clone();
                        let pairing_done = pairing_done.clone();
                        tokio::spawn(async move {
                            let _ = pairing_done.send(pair_with(control, page, &secret, &name).await);
                        });
                    }
                }
                SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } if peer_id == page => {
                    unreachable_since = Some(Instant::now());
                    if paired && !stopping {
                        on_status(Status::Unreachable);
                    }
                }
                SwarmEvent::OutgoingConnectionError { peer_id: Some(peer), error, .. } if peer == page => {
                    if !paired {
                        break Some(Status::Failed(format!("Could not reach the page: {}", error)));
                    }
                    tracing::warn!("Khie: could not reach the page again: {}", error);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Relay(
                    relay::client::Event::ReservationReqAccepted { .. },
                )) => {
                    tracing::debug!("Khie: the relay gave this wallet a slot");
                    holds_slot = true;
                }
                SwarmEvent::ListenerClosed { .. } => holds_slot = false,
                _ => {}
            },
            _ = retry.tick() => {
                if !paired && started.elapsed() > PAIRING_TIMEOUT {
                    break Some(Status::Failed(
                        "The page did not answer. Check that its pairing window is still open, then try again."
                            .to_string(),
                    ));
                }
                if unreachable_since.is_some_and(|since| since.elapsed() > UNREACHABLE_TIMEOUT) {
                    break Some(Status::Failed(
                        "The page has been unreachable for 30 minutes.".to_string(),
                    ));
                }
                // A slot on the relay lets the page reach the wallet too.
                // Asked for only once a connection through the relay shows
                // the relay is the page's own.
                if !holds_slot && swarm.is_connected(&page) {
                    for slot in &relay_slots {
                        if let Err(e) = swarm.listen_on(slot.clone()) {
                            tracing::warn!("Khie: could not ask the relay for a slot: {}", e);
                        }
                    }
                    // Counted as held until the listener closes, so the
                    // request is not repeated while the relay answers.
                    holds_slot = true;
                }
                if paired && !swarm.is_connected(&page) {
                    match swarm.dial(dial_page()) {
                        Ok(()) | Err(DialError::DialPeerConditionFalse(_)) => {}
                        Err(e) => tracing::warn!("Khie: could not dial the page again: {}", e),
                    }
                }
            }
        }
    };
    session.close();
    end
}

/// Asks the page to pair, with the secret from its link. Gives the name
/// the page answers with.
async fn pair_with(
    mut control: Control,
    page: PeerId,
    secret: &str,
    name: &str,
) -> Result<Option<String>, String> {
    let request = json!({ "type": "pair", "secret": secret, "name": name });
    let reply = timeout(EXCHANGE_TIMEOUT, exchange(&mut control, page, &request))
        .await
        .map_err(|_| "The page did not answer the pairing request.".to_string())?
        .map_err(|e| format!("Pairing failed: {}", e))?;
    if reply["ok"] == true {
        return Ok(reply["name"].as_str().map(str::to_string));
    }
    // The secret works once. A link already used, or one from a pairing
    // window that was closed and reopened, is refused here.
    Err(format!(
        "The page refused the pairing ({}). Copy a fresh link from the page and try again.",
        reply["error"].as_str().unwrap_or("no reason given")
    ))
}

/// Tells the page this wallet is leaving.
async fn unpair(mut control: Control, page: PeerId) -> Result<(), String> {
    timeout(
        EXCHANGE_TIMEOUT,
        exchange(&mut control, page, &json!({ "type": "unpair" })),
    )
    .await
    .map_err(|_| "no answer".to_string())?
    .map(|_| ())
}

/// One pairing-protocol exchange as the asking side: a stream, the request,
/// the write side closed, then the reply.
async fn exchange(control: &mut Control, page: PeerId, request: &Value) -> Result<Value, String> {
    let mut stream = control
        .open_stream(page, PAIRING_PROTOCOL)
        .await
        .map_err(|e| e.to_string())?;
    write_frame(&mut stream, request.to_string().as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.close().await.map_err(|e| e.to_string())?;
    let reply = read_frame(&mut stream, MAX_PAIRING_MESSAGE)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&reply).map_err(|e| format!("unreadable reply: {}", e))
}

/// Answers one pairing-protocol stream. `page_left` is set when the stream
/// is the paired page's: its goodbye ends the pairing.
async fn serve_pairing(mut stream: Stream, page_left: Option<mpsc::UnboundedSender<()>>) {
    let Ok(request) = read_frame(&mut stream, MAX_PAIRING_MESSAGE).await else {
        return;
    };
    let Ok(request) = serde_json::from_slice::<Value>(&request) else {
        return;
    };
    let leaving = request["type"] == "unpair";
    let reply = if leaving {
        json!({ "ok": true })
    } else if request["type"] == "pair" && request["secret"].as_str().is_some_and(|s| !s.is_empty())
    {
        // This wallet pairs by reading a page's link. It hands out no
        // secret of its own, so no pair request can be right.
        json!({ "ok": false, "error": "Pairing rejected" })
    } else {
        return;
    };
    if write_frame(&mut stream, reply.to_string().as_bytes())
        .await
        .is_ok()
    {
        let _ = stream.close().await;
    }
    if let (true, Some(page_left)) = (leaving, page_left) {
        let _ = page_left.send(());
    }
}

/// Answers one JSON-RPC stream: one request in, one response out. Only the
/// page this wallet paired with is served.
async fn serve_rpc<W: Wallet>(session: Session<W>, from_page: bool, mut stream: Stream) {
    let Ok(request) = read_frame(&mut stream, MAX_RPC_MESSAGE).await else {
        return;
    };
    // A request that is not JSON-RPC 2.0 gets no response, as from CCC's
    // own provider: there is no id to answer under.
    let Ok(request) = serde_json::from_slice::<Value>(&request) else {
        return;
    };
    let id = &request["id"];
    let Some(method) = request["method"].as_str() else {
        return;
    };
    if request["jsonrpc"] != "2.0" || !(id.is_number() || id.is_string()) {
        return;
    }

    let outcome = if from_page {
        session.handle(method, &request["params"]).await
    } else {
        Err(RpcError::new(
            code::SERVER_ERROR,
            "Peer is not paired for Khie access",
        ))
    };
    let response = match outcome {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(error) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": error.code, "message": error.message },
        }),
    };
    if write_frame(&mut stream, response.to_string().as_bytes())
        .await
        .is_ok()
    {
        let _ = stream.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_slot_is_the_page_address_up_to_the_circuit() {
        let page: Multiaddr = "/dns4/relay.ckbccc.com/tcp/443/wss/p2p/12D3KooWNus7APspZcz3mAhaJYqhyGSkZxGBjzhfqN9NC7j4Q66f/p2p-circuit/p2p/12D3KooWGzBpiHhK7GLbFbSBgFiDBEqq9pEPE6dKZUDrgA2ihFJZ"
            .parse()
            .unwrap();

        let slot = relay_slot(&page).unwrap();

        assert_eq!(
            slot.to_string(),
            "/dns4/relay.ckbccc.com/tcp/443/wss/p2p/12D3KooWNus7APspZcz3mAhaJYqhyGSkZxGBjzhfqN9NC7j4Q66f/p2p-circuit"
        );
    }
}

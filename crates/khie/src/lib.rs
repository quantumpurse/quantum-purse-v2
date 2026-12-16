//! The wallet side of Khie, CCC's link between a web page and a wallet app.
//! CCC defines the protocol only in its TypeScript source (ckb-devrel/ccc,
//! `packages/libp2p` and `packages/core/src/signer/jsonRpc`).
//!
//! The app reads the link a page shows ([`PageLink`]), pairs with it
//! ([`pair`]), and answers the page's requests through its [`Wallet`]. This
//! crate knows nothing about keys or CKB: scripts and transactions pass
//! through as JSON.

mod frame;
mod link;
mod node;
mod session;

pub use link::PageLink;
pub use node::{pair, Pairing, Status};
pub use session::{code, Outcome, RpcError, Wallet};

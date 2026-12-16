//! The signer JSON-RPC a paired page calls.
//!
//! A page gives up on a stream after 10 seconds, but a person approving in
//! the wallet takes longer. So a request runs on its own, apart from the
//! stream that carried it: its outcome is kept under the page's
//! `request_id`, a repeat of that id is refused, and the page then collects
//! the outcome with `get_result`.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rand::RngCore;
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::Instant;

/// How long `get_result` waits for a running request before it answers
/// "pending". The page asks again, so this works as a long poll.
const GET_RESULT_WAIT: Duration = Duration::from_secs(10);
/// A finished request is always kept this long, so a page that lost the
/// response can still collect it.
const KEEP_FINISHED: Duration = Duration::from_secs(120);
/// Most finished requests kept beyond `KEEP_FINISHED`.
const MAX_OLD_RECORDS: usize = 128;

/// The error codes a page understands.
pub mod code {
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const SERVER_ERROR: i64 = -32000;
    /// A request that needs an approved `connect` first.
    pub const INVALID_STATE: i64 = -32001;
    pub const NETWORK_MISMATCH: i64 = -32002;
    pub const USER_REJECTED: i64 = -32003;
    /// Makes the page drop the wallet.
    pub const INVALID_SESSION: i64 = -32004;
    /// Makes the page collect the outcome with `get_result`.
    pub const DUPLICATE_REQUEST_ID: i64 = -32005;
}

/// A JSON-RPC error, as the page receives it.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn user_rejected() -> Self {
        Self::new(code::USER_REJECTED, "User rejected request")
    }

    fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(code::INVALID_PARAMS, message)
    }

    fn invalid_session() -> Self {
        Self::new(code::INVALID_SESSION, "Invalid or expired session")
    }
}

/// What a request ends in: its JSON result, or the error the page gets.
pub type Outcome = Result<Value, RpcError>;

/// What the wallet app does for a paired page. Scripts and transactions
/// are in the CKB node's JSON form.
pub trait Wallet: Send + Sync + 'static {
    /// The name the page shows for this wallet.
    fn name(&self) -> String;

    /// The page asks to use this wallet on `network_id` ("ckb-mainnet" or
    /// "ckb-testnet"). Resolves when the user has answered. A wallet on
    /// another network answers `code::NETWORK_MISMATCH`.
    fn connect(&self, network_id: String) -> impl Future<Output = Result<(), RpcError>> + Send;

    /// The lock scripts of the addresses offered to the page.
    fn scripts(&self) -> Result<Vec<Value>, RpcError>;

    /// The address the page shows as this wallet's own.
    fn native_address(&self) -> Result<String, RpcError>;

    /// What tells this wallet apart from another, for the page's own use.
    fn identity(&self) -> Result<String, RpcError>;

    /// Makes a transaction ready to sign, without asking the user.
    fn prepare_transaction(&self, tx: Value) -> impl Future<Output = Outcome> + Send;

    /// Signs a transaction. Resolves when the user has answered.
    fn sign_transaction(&self, tx: Value) -> impl Future<Output = Outcome> + Send;
}

/// One page's use of the wallet, from pairing until either side leaves.
pub(crate) struct Session<W> {
    inner: Arc<Inner<W>>,
}

/// Every stream of the page works on the same session.
impl<W> Clone for Session<W> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

struct Inner<W> {
    /// Handed to the page by `get_info`; every later request must carry it,
    /// so a request meant for an earlier pairing cannot land in this one.
    id: String,
    wallet: W,
    /// Whether the user has approved `connect`.
    connected: AtomicBool,
    closed: AtomicBool,
    /// Every request seen and not yet forgotten, oldest first.
    records: Mutex<Vec<Record>>,
}

struct Record {
    request_id: String,
    finished: watch::Receiver<Option<Finished>>,
    /// Whether the page has collected the outcome with `get_result`.
    collected: bool,
    task: AbortHandle,
}

#[derive(Clone)]
struct Finished {
    outcome: Outcome,
    at: Instant,
}

impl<W: Wallet> Session<W> {
    pub(crate) fn open(wallet: W) -> Self {
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        Self {
            inner: Arc::new(Inner {
                id: format!("0x{}", hex::encode(id)),
                wallet,
                connected: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                records: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Ends the session: requests still waiting on the user are dropped,
    /// and anything the page sends afterwards is refused.
    pub(crate) fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        self.inner.connected.store(false, Ordering::SeqCst);
        for record in self.inner.records().drain(..) {
            record.task.abort();
        }
    }

    /// Answers one request. `params` is the request's `params` field: the
    /// request's metadata first, then the method's own arguments.
    pub(crate) async fn handle(&self, method: &str, params: &Value) -> Outcome {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(RpcError::invalid_session());
        }
        let Some(params) = params.as_array() else {
            return Err(RpcError::invalid_params(format!(
                "{} expects positional parameters",
                method
            )));
        };
        let metadata = Metadata::parse(params.first())?;
        let arguments = params.get(1..).unwrap_or_default();

        if method == "get_result" {
            require_count(method, params, 2)?;
            let target = non_empty_request_id(arguments.first().and_then(Value::as_str))?;
            return self.get_result(target).await;
        }

        let request_id = non_empty_request_id(metadata.request_id.as_deref())?.to_string();
        let finished = self.start(request_id, method, metadata.session_id, arguments)?;
        wait_for(finished).await
    }

    /// Starts a request on its own task and records it. The task outlives
    /// the caller, which may stop waiting at any time.
    fn start(
        &self,
        request_id: String,
        method: &str,
        session_id: Option<String>,
        arguments: &[Value],
    ) -> Result<watch::Receiver<Option<Finished>>, RpcError> {
        let mut records = self.inner.records();
        if records.iter().any(|r| r.request_id == request_id) {
            return Err(RpcError::new(
                code::DUPLICATE_REQUEST_ID,
                "Request ID already exists",
            ));
        }

        let (done, finished) = watch::channel(None);
        let inner = self.inner.clone();
        let method = method.to_string();
        let arguments = arguments.to_vec();
        let task = tokio::spawn(async move {
            let outcome = inner.execute(&method, session_id, arguments).await;
            done.send_replace(Some(Finished {
                outcome,
                at: Instant::now(),
            }));
        });
        records.push(Record {
            request_id,
            finished: finished.clone(),
            collected: false,
            task: task.abort_handle(),
        });
        forget_old_records(&mut records);
        Ok(finished)
    }

    /// The outcome of an earlier request, for a page whose response was
    /// lost. A request that failed gives its error again.
    async fn get_result(&self, request_id: &str) -> Outcome {
        let finished = {
            let records = self.inner.records();
            records
                .iter()
                .find(|r| r.request_id == request_id)
                .map(|r| r.finished.clone())
        };
        let Some(finished) = finished else {
            return Ok(json!({ "status": "not_found" }));
        };
        let Ok(outcome) = tokio::time::timeout(GET_RESULT_WAIT, wait_for(finished)).await else {
            return Ok(json!({ "status": "pending" }));
        };
        if let Some(record) = self
            .inner
            .records()
            .iter_mut()
            .find(|r| r.request_id == request_id)
        {
            record.collected = true;
        }
        // The page looks for the `result` key, so it is written even when
        // the result is null.
        outcome.map(|result| json!({ "status": "completed", "result": result }))
    }
}

impl<W: Wallet> Inner<W> {
    fn records(&self) -> MutexGuard<'_, Vec<Record>> {
        self.records.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs one request. The checks are in the order CCC's own provider
    /// makes them, so a page gets the same error from this wallet.
    async fn execute(
        &self,
        method: &str,
        session_id: Option<String>,
        arguments: Vec<Value>,
    ) -> Outcome {
        if method == "get_info" {
            if session_id.is_some() {
                return Err(RpcError::invalid_params(
                    "get_info does not accept a session ID",
                ));
            }
        } else if session_id.as_deref() != Some(self.id.as_str()) {
            return Err(RpcError::invalid_session());
        }

        let argument_count = match method {
            "get_info" | "get_scripts" | "get_native_address" | "get_identity" => 0,
            "connect" | "prepare_transaction" | "sign_transaction" => 1,
            _ => {
                return Err(RpcError::new(
                    code::METHOD_NOT_FOUND,
                    format!("Unsupported method: {}", method),
                ))
            }
        };
        if arguments.len() != argument_count {
            // The page counts the metadata as a parameter too.
            let expected = argument_count + 1;
            return Err(RpcError::invalid_params(format!(
                "{} expects {} parameter{}",
                method,
                expected,
                if expected == 1 { "" } else { "s" }
            )));
        }
        let needs_connect = !matches!(method, "get_info" | "connect");
        if needs_connect && !self.connected.load(Ordering::SeqCst) {
            return Err(RpcError::new(
                code::INVALID_STATE,
                "Connect must be approved before this request",
            ));
        }

        let mut arguments = arguments.into_iter();
        match method {
            "get_info" => Ok(json!({
                "session_id": self.id,
                // CCC has no SPHINCS+ signature type, and naming another
                // would make a page verify with the wrong algorithm.
                "type": "CKB",
                "sign_type": "Unknown",
                "name": self.wallet.name(),
            })),
            "connect" => {
                // A new connect request withdraws the last approval.
                self.connected.store(false, Ordering::SeqCst);
                let network_id = match arguments.next() {
                    Some(Value::String(id)) if !id.is_empty() => id,
                    _ => return Err(RpcError::invalid_params("Invalid network ID")),
                };
                self.wallet.connect(network_id).await?;
                self.connected.store(true, Ordering::SeqCst);
                Ok(Value::Null)
            }
            "get_scripts" => self.wallet.scripts().map(Value::Array),
            "get_native_address" => self.wallet.native_address().map(Value::String),
            "get_identity" => self.wallet.identity().map(Value::String),
            "prepare_transaction" => {
                let tx = arguments.next().unwrap_or(Value::Null);
                self.wallet.prepare_transaction(tx).await
            }
            "sign_transaction" => {
                let tx = arguments.next().unwrap_or(Value::Null);
                self.wallet.sign_transaction(tx).await
            }
            _ => unreachable!("methods are matched above"),
        }
    }
}

/// The first parameter of every request.
struct Metadata {
    request_id: Option<String>,
    session_id: Option<String>,
}

impl Metadata {
    fn parse(value: Option<&Value>) -> Result<Self, RpcError> {
        let invalid = || RpcError::invalid_params("Invalid request metadata");
        let object = value.and_then(Value::as_object).ok_or_else(invalid)?;
        let text = |key: &str| match object.get(key) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(invalid()),
        };
        Ok(Self {
            request_id: text("request_id")?,
            session_id: text("session_id")?,
        })
    }
}

fn require_count(method: &str, params: &[Value], count: usize) -> Result<(), RpcError> {
    if params.len() == count {
        return Ok(());
    }
    Err(RpcError::invalid_params(format!(
        "{} expects {} parameter{}",
        method,
        count,
        if count == 1 { "" } else { "s" }
    )))
}

fn non_empty_request_id(value: Option<&str>) -> Result<&str, RpcError> {
    value
        .filter(|id| !id.is_empty())
        .ok_or_else(|| RpcError::invalid_params("Invalid request ID"))
}

/// Waits for a request to finish. A request dropped by `close` never
/// finishes; its waiters get the error that makes the page drop the wallet.
async fn wait_for(mut finished: watch::Receiver<Option<Finished>>) -> Outcome {
    match finished.wait_for(Option::is_some).await {
        Ok(done) => done.clone().expect("waited for Some").outcome,
        Err(_) => Err(RpcError::invalid_session()),
    }
}

/// Keeps the list bounded: of the requests that finished more than
/// `KEEP_FINISHED` ago, at most `MAX_OLD_RECORDS` stay. Ones the page has
/// already collected go first, then the oldest.
fn forget_old_records(records: &mut Vec<Record>) {
    let now = Instant::now();
    let is_old = |record: &Record| {
        record
            .finished
            .borrow()
            .as_ref()
            .is_some_and(|f| now.duration_since(f.at) > KEEP_FINISHED)
    };
    loop {
        let old: Vec<usize> = (0..records.len())
            .filter(|&i| is_old(&records[i]))
            .collect();
        if old.len() <= MAX_OLD_RECORDS {
            return;
        }
        let collected = old.iter().copied().find(|&i| records[i].collected);
        records.remove(collected.unwrap_or(old[0]));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::sync::Notify;

    use super::*;

    /// A wallet whose user answers when the test says so.
    #[derive(Default)]
    struct TestWallet {
        /// Released once per approval the test gives.
        approvals: Notify,
        signed: AtomicUsize,
    }

    impl Wallet for Arc<TestWallet> {
        fn name(&self) -> String {
            "Test Wallet".to_string()
        }

        async fn connect(&self, network_id: String) -> Result<(), RpcError> {
            if network_id != "ckb-testnet" {
                return Err(RpcError::new(
                    code::NETWORK_MISMATCH,
                    format!("Signer uses ckb-testnet, expected {}", network_id),
                ));
            }
            Ok(())
        }

        fn scripts(&self) -> Result<Vec<Value>, RpcError> {
            Ok(vec![
                json!({ "code_hash": "0x01", "hash_type": "type", "args": "0x02" }),
            ])
        }

        fn native_address(&self) -> Result<String, RpcError> {
            Ok("ckt1address".to_string())
        }

        fn identity(&self) -> Result<String, RpcError> {
            Ok("identity".to_string())
        }

        async fn prepare_transaction(&self, tx: Value) -> Outcome {
            Ok(tx)
        }

        async fn sign_transaction(&self, tx: Value) -> Outcome {
            self.approvals.notified().await;
            self.signed.fetch_add(1, Ordering::SeqCst);
            Ok(json!({ "signed": tx }))
        }
    }

    struct Page {
        session: Session<Arc<TestWallet>>,
        wallet: Arc<TestWallet>,
        session_id: String,
    }

    impl Page {
        /// A page that has read `get_info`, as every page does first.
        async fn paired() -> Self {
            let wallet = Arc::new(TestWallet::default());
            let session = Session::open(wallet.clone());
            let info = session
                .handle("get_info", &json!([{ "request_id": "0xinfo" }]))
                .await
                .unwrap();
            let session_id = info["session_id"].as_str().unwrap().to_string();
            Self {
                session,
                wallet,
                session_id,
            }
        }

        async fn connected() -> Self {
            let page = Self::paired().await;
            page.call("0xconnect", "connect", json!(["ckb-testnet"]))
                .await
                .unwrap();
            page
        }

        async fn call(&self, request_id: &str, method: &str, arguments: Value) -> Outcome {
            let mut params =
                vec![json!({ "request_id": request_id, "session_id": self.session_id })];
            params.extend(arguments.as_array().unwrap().iter().cloned());
            self.session.handle(method, &Value::Array(params)).await
        }

        async fn get_result(&self, request_id: &str) -> Outcome {
            self.session
                .handle("get_result", &json!([{}, request_id]))
                .await
        }
    }

    fn error_code(outcome: Outcome) -> i64 {
        outcome.unwrap_err().code
    }

    #[tokio::test]
    async fn get_info_names_the_wallet_and_hands_out_the_session_id() {
        let wallet = Arc::new(TestWallet::default());
        let session = Session::open(wallet);

        let info = session
            .handle("get_info", &json!([{ "request_id": "0x01" }]))
            .await
            .unwrap();

        assert_eq!(info["type"], "CKB");
        assert_eq!(info["sign_type"], "Unknown");
        assert_eq!(info["name"], "Test Wallet");
        let id = info["session_id"].as_str().unwrap();
        assert!(id.starts_with("0x") && id.len() == 34, "{id}");
    }

    #[tokio::test]
    async fn a_request_with_another_session_id_is_refused() {
        let mut page = Page::connected().await;
        page.session_id = "0xanother".to_string();

        let outcome = page.call("0x02", "get_scripts", json!([])).await;

        assert_eq!(error_code(outcome), code::INVALID_SESSION);
    }

    #[tokio::test]
    async fn nothing_but_connect_works_before_connect_is_approved() {
        let page = Page::paired().await;

        let outcome = page.call("0x02", "get_scripts", json!([])).await;

        assert_eq!(error_code(outcome), code::INVALID_STATE);
    }

    #[tokio::test]
    async fn a_refused_connect_withdraws_an_earlier_approval() {
        let page = Page::connected().await;
        let refused = page.call("0x02", "connect", json!(["ckb-mainnet"])).await;
        assert_eq!(error_code(refused), code::NETWORK_MISMATCH);

        let outcome = page.call("0x03", "get_scripts", json!([])).await;

        assert_eq!(error_code(outcome), code::INVALID_STATE);
    }

    #[tokio::test]
    async fn signing_messages_is_not_offered() {
        let page = Page::connected().await;

        let outcome = page
            .call(
                "0x02",
                "sign_message",
                json!([{ "type": "string", "value": "hi" }]),
            )
            .await;

        assert_eq!(error_code(outcome), code::METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn a_wrong_number_of_arguments_is_refused() {
        let page = Page::connected().await;

        let outcome = page.call("0x02", "sign_transaction", json!([])).await;

        let error = outcome.unwrap_err();
        assert_eq!(error.code, code::INVALID_PARAMS);
        assert_eq!(error.message, "sign_transaction expects 2 parameters");
    }

    #[tokio::test]
    async fn a_request_without_an_id_is_refused() {
        let page = Page::connected().await;

        let outcome = page
            .session
            .handle("get_scripts", &json!([{ "session_id": page.session_id }]))
            .await;

        assert_eq!(error_code(outcome), code::INVALID_PARAMS);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_the_page_stopped_waiting_for_still_finishes_and_is_collected() {
        let page = Page::connected().await;
        // The page's stream times out: the call is dropped before the user answers.
        let first = page.call("0xsign", "sign_transaction", json!(["tx"]));
        assert!(tokio::time::timeout(Duration::from_secs(10), first)
            .await
            .is_err());

        // The retry carries the same id and is refused, not run twice.
        let retry = page.call("0xsign", "sign_transaction", json!(["tx"])).await;
        assert_eq!(error_code(retry), code::DUPLICATE_REQUEST_ID);

        // Still waiting on the user: the long poll comes back empty-handed.
        assert_eq!(
            page.get_result("0xsign").await.unwrap(),
            json!({ "status": "pending" })
        );

        page.wallet.approvals.notify_one();
        assert_eq!(
            page.get_result("0xsign").await.unwrap(),
            json!({ "status": "completed", "result": { "signed": "tx" } })
        );
        assert_eq!(page.wallet.signed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_null_result_is_still_written_out() {
        let page = Page::connected().await;

        let collected = page.get_result("0xconnect").await.unwrap();

        assert_eq!(collected, json!({ "status": "completed", "result": null }));
    }

    #[tokio::test]
    async fn a_failed_request_gives_its_error_again_when_collected() {
        let page = Page::connected().await;
        let failed = page.call("0x02", "connect", json!(["ckb-mainnet"])).await;

        let collected = page.get_result("0x02").await;

        assert_eq!(collected, failed);
        assert_eq!(error_code(collected), code::NETWORK_MISMATCH);
    }

    #[tokio::test]
    async fn an_unknown_request_id_is_not_found() {
        let page = Page::connected().await;

        let collected = page.get_result("0xnever").await.unwrap();

        assert_eq!(collected, json!({ "status": "not_found" }));
    }

    #[tokio::test(start_paused = true)]
    async fn old_outcomes_are_forgotten_past_the_cap_and_fresh_ones_never() {
        let page = Page::connected().await;
        for i in 0..MAX_OLD_RECORDS + 5 {
            page.call(&format!("0xold{i}"), "get_scripts", json!([]))
                .await
                .unwrap();
        }
        tokio::time::advance(KEEP_FINISHED + Duration::from_secs(1)).await;

        // Forgetting happens as a new request is recorded.
        page.call("0xfresh", "get_scripts", json!([]))
            .await
            .unwrap();

        // `get_info` and `connect` are among the old ones, and go first.
        let not_found = json!({ "status": "not_found" });
        assert_eq!(page.get_result("0xinfo").await.unwrap(), not_found);
        assert_eq!(page.get_result("0xold4").await.unwrap(), not_found);
        assert_ne!(page.get_result("0xold5").await.unwrap(), not_found);
        assert_ne!(page.get_result("0xfresh").await.unwrap(), not_found);
    }

    #[tokio::test]
    async fn closing_drops_a_request_still_waiting_on_the_user() {
        let page = Page::connected().await;
        let waiting = page.call("0xsign", "sign_transaction", json!(["tx"]));
        tokio::pin!(waiting);
        // Let the request start and reach the approval.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut waiting)
                .await
                .is_err()
        );

        page.session.close();

        assert_eq!(error_code(waiting.await), code::INVALID_SESSION);
        let after = page.call("0x03", "get_scripts", json!([])).await;
        assert_eq!(error_code(after), code::INVALID_SESSION);
        assert_eq!(page.wallet.signed.load(Ordering::SeqCst), 0);
    }
}

//! X21 / ADR oracle v2 section 5 and consumer C7: every price read the
//! gateway makes fails closed on a stale or unset oracle price.
//!
//! `HttpChainQueries::estimate_cost` is the only production price read
//! (x402 challenge via `TokenBasedPricing`, the API-key debit quote and the
//! chat / batch quote in `chat::quote_chat_request_cost` all call it). These
//! tests drive it against an in-process JSON-RPC server that answers the
//! v1 `ComputePricingOracle` per-track update blocks, the block timestamps
//! and `estimateJobCost`, and check that a stale or unset track yields
//! `PricingUnavailable` and that the price itself is never read.
//!
//! The bound is a time bound (seconds since the block that last finalised
//! each track), never a block count. Default 900 s (owner, 2026-11-30).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::Json as JsonExtractor;
use axum::routing::post;
use axum::Json as JsonResp;
use ethereum_types::{H256, U256};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use tokio::net::TcpListener;

use citrate_gateway::config::ContractAddresses;
use citrate_gateway::pricing::TokenBasedPricing;
use citrate_gateway::queries::{ChainQueries, HttpChainQueries};
use citrate_gateway::GatewayError;
use x402_axum::{PricingError, PricingStrategy};

const COMPUTE_BLOCK: u64 = 1_000;
const SALT_BLOCK: u64 = 1_005;
const QUOTED_WEI: u64 = 42;

fn selector_hex(sig: &str) -> String {
    let mut h = Keccak256::new();
    h.update(sig.as_bytes());
    hex::encode(&h.finalize()[..4])
}

fn word(v: u64) -> String {
    format!("0x{v:064x}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

/// What the mock oracle reports.
#[derive(Clone)]
struct Oracle {
    /// `lastComputeUpdateBlock()`; `None` makes the call revert.
    compute_block: Option<u64>,
    /// `lastSaltUpdateBlock()`; `None` makes the call revert.
    salt_block: Option<u64>,
    /// Block number -> block timestamp (seconds).
    timestamps: HashMap<u64, u64>,
}

impl Oracle {
    /// Both tracks finalised `compute_age` / `salt_age` seconds ago.
    fn aged(compute_age: u64, salt_age: u64) -> Self {
        let now = now_secs();
        let mut timestamps = HashMap::new();
        timestamps.insert(COMPUTE_BLOCK, now - compute_age);
        timestamps.insert(SALT_BLOCK, now - salt_age);
        Self {
            compute_block: Some(COMPUTE_BLOCK),
            salt_block: Some(SALT_BLOCK),
            timestamps,
        }
    }
}

/// Spawn the mock RPC. Returns its URL and a counter of `estimateJobCost`
/// calls, so a test can prove the price was never read.
async fn spawn_oracle_rpc(oracle: Oracle) -> (String, Arc<AtomicUsize>) {
    let price_reads = Arc::new(AtomicUsize::new(0));
    let reads = price_reads.clone();
    let compute_sel = selector_hex("lastComputeUpdateBlock()");
    let salt_sel = selector_hex("lastSaltUpdateBlock()");
    let estimate_sel = selector_hex("estimateJobCost(bytes32,uint256,uint256,uint8)");

    let app = axum::Router::new().route(
        "/",
        post(move |JsonExtractor(req): JsonExtractor<Value>| {
            let oracle = oracle.clone();
            let reads = reads.clone();
            let (compute_sel, salt_sel, estimate_sel) =
                (compute_sel.clone(), salt_sel.clone(), estimate_sel.clone());
            async move {
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let revert = || {
                    JsonResp(json!({
                        "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32000, "message": "execution reverted" }
                    }))
                };
                let ok = |result: Value| {
                    JsonResp(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                };
                match req["method"].as_str() {
                    Some("eth_call") => {
                        let data = req["params"][0]["data"]
                            .as_str()
                            .unwrap_or_default()
                            .trim_start_matches("0x")
                            .to_string();
                        let sel = &data[..8.min(data.len())];
                        if sel == compute_sel {
                            oracle
                                .compute_block
                                .map(|b| ok(json!(word(b))))
                                .unwrap_or_else(revert)
                        } else if sel == salt_sel {
                            oracle
                                .salt_block
                                .map(|b| ok(json!(word(b))))
                                .unwrap_or_else(revert)
                        } else if sel == estimate_sel {
                            reads.fetch_add(1, Ordering::SeqCst);
                            ok(json!(word(QUOTED_WEI)))
                        } else {
                            revert()
                        }
                    }
                    Some("eth_getBlockByNumber") => {
                        let n = req["params"][0]
                            .as_str()
                            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                        match n.and_then(|n| oracle.timestamps.get(&n).map(|t| (n, *t))) {
                            Some((n, ts)) => ok(json!({
                                "number": format!("0x{n:x}"),
                                "timestamp": format!("0x{ts:x}"),
                            })),
                            None => ok(Value::Null),
                        }
                    }
                    _ => revert(),
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind rpc");
    let addr: SocketAddr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("rpc serve");
    });
    (format!("http://{addr}"), price_reads)
}

fn queries(url: String) -> HttpChainQueries {
    // A fixture oracle address for the mock RPC: the live network's address
    // book has no pricing oracle, and these tests are about freshness.
    let contracts = ContractAddresses {
        pricing_oracle: Some("0x00000000000000000000000000000000000c0de1".to_string()),
        ..ContractAddresses::default()
    };
    HttpChainQueries::new(url, contracts)
}

async fn quote(url: String) -> Result<U256, GatewayError> {
    queries(url)
        .estimate_cost(H256::from([0xab; 32]), 100, 200, 0)
        .await
}

fn assert_refused(result: Result<U256, GatewayError>, what: &str) {
    match result {
        Err(GatewayError::PricingUnavailable(msg)) => {
            assert!(!msg.is_empty(), "{what}: refusal must say why");
        }
        other => panic!("{what}: expected PricingUnavailable, got {other:?}"),
    }
}

#[tokio::test]
async fn fresh_tracks_are_quoted() {
    let (url, reads) = spawn_oracle_rpc(Oracle::aged(60, 30)).await;
    let cost = quote(url).await.expect("fresh price quotes");
    assert_eq!(cost, U256::from(QUOTED_WEI));
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stale_compute_track_refuses_the_quote() {
    // SALT track fresh, compute track 2000 s old: estimateJobCost reads
    // both prices, so one stale track is enough to refuse.
    let (url, reads) = spawn_oracle_rpc(Oracle::aged(2_000, 30)).await;
    assert_refused(quote(url).await, "stale compute track");
    assert_eq!(reads.load(Ordering::SeqCst), 0, "price must not be read");
}

#[tokio::test]
async fn stale_salt_track_refuses_the_quote() {
    // The v1 shared lastUpdateBlock would look fresh here (the compute
    // track was just updated); the per-track check must not.
    let (url, reads) = spawn_oracle_rpc(Oracle::aged(30, 2_000)).await;
    assert_refused(quote(url).await, "stale SALT track");
    assert_eq!(reads.load(Ordering::SeqCst), 0, "price must not be read");
}

#[tokio::test]
async fn unset_track_refuses_the_quote() {
    // lastComputeUpdateBlock == 0: no committee round ever finalised the
    // compute price; the constructor value is not a posted price.
    let mut oracle = Oracle::aged(30, 30);
    oracle.compute_block = Some(0);
    let (url, reads) = spawn_oracle_rpc(oracle).await;
    assert_refused(quote(url).await, "unset compute track");
    assert_eq!(reads.load(Ordering::SeqCst), 0, "price must not be read");
}

#[tokio::test]
async fn unreadable_freshness_refuses_the_quote() {
    // An oracle that cannot report its update block (older bytecode, wrong
    // address) is treated as stale: no fallback to the unchecked price.
    let mut oracle = Oracle::aged(30, 30);
    oracle.salt_block = None;
    let (url, reads) = spawn_oracle_rpc(oracle).await;
    let result = quote(url).await;
    assert!(
        result.is_err(),
        "unreadable freshness must refuse: {result:?}"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0, "price must not be read");
}

#[tokio::test]
async fn missing_block_timestamp_refuses_the_quote() {
    let mut oracle = Oracle::aged(30, 30);
    oracle.timestamps.clear();
    let (url, reads) = spawn_oracle_rpc(oracle).await;
    assert!(quote(url).await.is_err(), "no timestamp, no quote");
    assert_eq!(reads.load(Ordering::SeqCst), 0, "price must not be read");
}

#[tokio::test]
async fn x402_pricing_issues_no_challenge_on_a_stale_price() {
    // TokenBasedPricing drives the x402 challenge amount and the API-key
    // debit amount. A stale oracle must produce no amount at all.
    let (url, reads) = spawn_oracle_rpc(Oracle::aged(2_000, 2_000)).await;
    let model = format!("0x{}", "ab".repeat(32));
    let pricing = TokenBasedPricing::new(Arc::new(queries(url)), model.clone());
    let body = json!({ "model": model, "messages": [{ "role": "user", "content": "hi" }] });
    let request = http::Request::builder()
        .uri("/v1/chat/completions")
        .body(axum::body::Bytes::from(body.to_string()))
        .expect("request");
    let err = pricing.price_for(&request).await.expect_err("no quote");
    assert!(matches!(err, PricingError::OracleUnavailable(_)), "{err:?}");
    assert_eq!(reads.load(Ordering::SeqCst), 0, "price must not be read");
}

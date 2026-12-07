//! Local-proxy mode (WP-1 + WP-4 of 2026-06-04 planset).
//!
//! Wraps an existing OpenAI-shaped HTTP server (in production: the resident
//! `llama-server` on `127.0.0.1:8081`) behind a `cgk_` bearer-key gate.
//! Distinct from [`crate::build_router`] and [`crate::build_router_with_auth`]:
//! no chain RPC, no x402 settlement, no marketplace dispatch — just an
//! authenticated, rate-limited, SSE-preserving passthrough.
//!
//! # Endpoints
//!
//! - `GET /health` — open; returns `{"ok": true}`.
//! - Anything under `/v1/*` — requires a valid `cgk_` bearer; proxied
//!   verbatim to `CITRATE_GATEWAY_UPSTREAM_URL`. SSE responses stream
//!   through chunk-by-chunk (no buffering).
//! - `POST /v1/audio/transcriptions` — same `cgk_` bearer gate; the
//!   multipart body (OpenAI Whisper shape: `file` + optional `model` /
//!   `language` / `response_format`) is forwarded verbatim to a dedicated
//!   Whisper backend (`CITRATE_GATEWAY_STT_URL`, subpath overridable via
//!   `CITRATE_GATEWAY_STT_SUBPATH`). Unlike embeddings this does NOT fall
//!   back to the chat upstreams; when unconfigured the route returns 503.
//! - `POST /auth/member-key` — self-serve `cgk_` issuance for accounts
//!   signed in at the IdP (GW-AUTOKEY; see [`crate::member_keys`]). Takes
//!   an IdP access token, not a `cgk_` key, and charges no key's quota.
//!   **404** unless enabled with [`LocalProxyState::with_member_keys`].
//!
//! # Outcomes
//!
//! - A path outside the upstream allowlist ([`ALLOWED_UPSTREAM_PATHS`]) →
//!   **404**; a path carrying `\`, a percent-encoded `.`, `/` or `\`, or a dot
//!   segment → **400** (PBA-L3b-004). Both are refused before the key is
//!   charged or anything is forwarded.
//! - More than `max_concurrent_per_key` requests in flight on one key →
//!   **429** + `Retry-After: 1` (PBA-L3b-003).
//! - Upstream capacity exhausted for [`UPSTREAM_QUEUE_WAIT`] → **503**.
//! - Missing / malformed `Authorization` → **401**.
//! - Unknown or revoked key → **401**.
//! - Per-second rate exceeded → **429** + `Retry-After: 1`.
//! - Daily quota exceeded → **429** + `Retry-After: <seconds-until-UTC-midnight>`.
//! - `POST /v1/audio/transcriptions` with `CITRATE_GATEWAY_STT_URL` unset
//!   → **503** `{"error":{"message":"STT not configured","type":"stt_unavailable"}}`.
//! - Upstream unreachable / 5xx → **502**.
//! - Otherwise → upstream's status + body forwarded.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::Router;
use futures_util::{StreamExt, TryStreamExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_http::cors::{Any as CorsAny, CorsLayer};
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::trace::TraceLayer;

use crate::keystore::{ConsumeError, PersistentKeyStore, MEMBER_LABEL_PREFIX};
use crate::member_keys::{member_key_handler, MemberKeyConfig, MemberKeys};

/// Hop-by-hop headers per RFC 7230 §6.1 — strip in both directions so we
/// don't accidentally forward them between the client connection and the
/// upstream connection.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Cap on request bodies the proxy will accept. 8 MiB is generous for chat
/// completions (system + user messages plus a few JSON-shape fields) and
/// stops a malformed client from forcing the proxy to buffer megabytes.
const MAX_REQUEST_BODY: usize = 8 * 1024 * 1024;

/// Cap on `POST /v1/audio/transcriptions` bodies. Audio uploads are the one
/// route where the 8 MiB chat cap is too small — OpenAI's own Whisper API
/// accepts files up to 25 MB, so we allow 32 MiB of multipart body. The body
/// is still buffered (not streamed) so the upstream-failover retry loop can
/// re-send it, matching the existing passthrough style.
const MAX_STT_BODY: usize = 32 * 1024 * 1024;

/// Default upstream subpath the STT route forwards to. whisper.cpp's
/// `whisper-server` and faster-whisper's OpenAI-compatible server both serve
/// `/v1/audio/transcriptions`; operators fronting a backend that only exposes
/// `/inference` override this via `CITRATE_GATEWAY_STT_SUBPATH`.
const DEFAULT_STT_SUBPATH: &str = "/v1/audio/transcriptions";

/// The one route (OpenAI Whisper shape) diverted to the STT backend.
const STT_TRANSCRIPTIONS_PATH: &str = "/v1/audio/transcriptions";

/// PBA-L3b-004: the only upstream routes the proxy forwards, matched exactly
/// against the raw request path (query string excluded). Everything else is
/// 404 before the key is charged. An allowlist rather than a blocklist because
/// the upstream (llama-server) also serves `/slots`, `/props`, `/metrics` and
/// friends, which a `cgk_` key must never reach however the path is spelled.
pub const ALLOWED_UPSTREAM_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/models",
    STT_TRANSCRIPTIONS_PATH,
];

/// PBA-L3b-003: default ceiling on tokens one generation may request. A body
/// asking for more (or for "unlimited", llama.cpp's `n_predict: -1`) is clamped
/// to it, and a body that names no limit gets it. Overridable with
/// `CITRATE_GATEWAY_MAX_TOKENS`.
pub const DEFAULT_MAX_TOKENS: u64 = 2048;

/// PBA-L3b-003: default number of requests one key may have in flight. The
/// N+1th gets 429. Overridable with `CITRATE_GATEWAY_MAX_CONCURRENT_PER_KEY`.
pub const DEFAULT_MAX_CONCURRENT_PER_KEY: usize = 4;

/// PBA-L3b-003: default number of requests in flight to the upstreams across
/// all keys. Waiters queue first-come first-served (tokio's semaphore is
/// fair), and because each key can hold at most `max_concurrent_per_key` places
/// in that queue, one key cannot starve the others. Overridable with
/// `CITRATE_GATEWAY_MAX_CONCURRENT_UPSTREAM`.
pub const DEFAULT_MAX_CONCURRENT_UPSTREAM: usize = 32;

/// How long a request waits for upstream capacity before a 503.
pub const UPSTREAM_QUEUE_WAIT: Duration = Duration::from_secs(60);

/// Body fields that set a generation's length (OpenAI, and llama.cpp native).
const GENERATION_LIMIT_FIELDS: &[&str] = &["max_tokens", "max_completion_tokens", "n_predict"];

/// Shared state for the local-proxy router. Cheap to clone (all Arc / Client).
#[derive(Clone)]
pub struct LocalProxyState {
    /// Persistent key/quota store.
    pub store: Arc<PersistentKeyStore>,
    /// One or more OpenAI-compatible upstreams. Tried in order on
    /// connection / 5xx failure (mirrors Caddy's `lb_policy first`); the
    /// first successful response is returned. Singleton is the common
    /// case (`http://127.0.0.1:8181`). On the production droplet this
    /// is `<DGX-tailscale>, <local-CPU>`.
    pub upstreams: Vec<String>,
    /// Optional dedicated upstream(s) for `/v1/embeddings`. The chat
    /// upstreams serve a generative model (Gemma) that does not answer
    /// the embeddings endpoint; embeddings are served by a separate
    /// llama-server (bge-m3) on its own port. When non-empty, embeddings
    /// requests are routed here instead of `upstreams`; when empty they
    /// fall back to `upstreams` (preserving prior behavior).
    pub embed_upstreams: Vec<String>,
    /// Dedicated upstream(s) for `POST /v1/audio/transcriptions`. These speak
    /// the OpenAI Whisper transcription shape (whisper.cpp `whisper-server` /
    /// faster-whisper). Sourced from `CITRATE_GATEWAY_STT_URL`. Unlike
    /// `embed_upstreams`, STT does NOT fall back to the chat upstreams — a
    /// generative Gemma llama-server cannot answer a transcription request —
    /// so when this is empty the STT route returns a clean 503 rather than
    /// forwarding to a backend that would 404/500.
    pub stt_upstreams: Vec<String>,
    /// Upstream subpath STT requests are forwarded to. Defaults to
    /// [`DEFAULT_STT_SUBPATH`]; overridable via `CITRATE_GATEWAY_STT_SUBPATH`.
    pub stt_subpath: String,
    /// HTTP client used to talk to the upstream(s).
    pub http: reqwest::Client,
    /// PBA-L3b-003: generation-length ceiling (see [`DEFAULT_MAX_TOKENS`]).
    pub max_tokens: u64,
    /// PBA-L3b-003: in-flight requests allowed per key.
    pub max_concurrent_per_key: usize,
    /// PBA-L3b-003: one semaphore per key hash, created on the key's first
    /// authenticated request (so only valid keys ever get an entry).
    per_key_slots: Arc<parking_lot::Mutex<HashMap<String, Arc<Semaphore>>>>,
    /// PBA-L3b-003: shared, fair upstream capacity.
    upstream_slots: Arc<Semaphore>,
    /// GW-AUTOKEY: self-serve member-key issuance. `None` = feature off
    /// (`POST /auth/member-key` is 404 and no member pool is enforced).
    pub(crate) member_keys: Option<Arc<MemberKeys>>,
}

impl LocalProxyState {
    /// Construct from the env-driven values main.rs assembles.
    /// `upstreams` must be non-empty.
    pub fn new(store: Arc<PersistentKeyStore>, upstreams: Vec<String>) -> Self {
        assert!(
            !upstreams.is_empty(),
            "LocalProxyState requires at least one upstream"
        );
        let http = crate::pq_tls::client_builder()
            // Long enough to cover an uncached system prompt on the CPU
            // box (~70s cold) plus generation; mirrors the chatbot
            // route's 300s maxDuration from TLS_Handoff.md §2.
            .timeout(Duration::from_secs(300))
            .build()
            .expect("reqwest::Client builds with rustls defaults");
        Self {
            store,
            upstreams,
            embed_upstreams: Vec::new(),
            stt_upstreams: Vec::new(),
            stt_subpath: DEFAULT_STT_SUBPATH.to_string(),
            http,
            max_tokens: DEFAULT_MAX_TOKENS,
            max_concurrent_per_key: DEFAULT_MAX_CONCURRENT_PER_KEY,
            per_key_slots: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            upstream_slots: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_UPSTREAM)),
            member_keys: None,
        }
    }

    /// GW-AUTOKEY: enable `POST /auth/member-key` with `cfg`, and arm the
    /// store's shared member pool with `cfg.pool_daily`. Without this call
    /// the route is 404 and the store's pool stays at its default of off.
    pub fn with_member_keys(mut self, cfg: MemberKeyConfig) -> Self {
        self.store.set_member_pool_daily(cfg.pool_daily);
        self.member_keys = Some(Arc::new(MemberKeys::new(cfg)));
        self
    }

    /// Test hook: replace the member-key issuance clock (unix seconds) so
    /// tests can step past the per-account window without sleeping.
    #[cfg(test)]
    pub(crate) fn with_member_key_clock(mut self, clock: crate::member_keys::Clock) -> Self {
        if let Some(mk) = self.member_keys.take() {
            let mut inner = MemberKeys::new(mk.cfg.clone());
            inner.clock = clock;
            self.member_keys = Some(Arc::new(inner));
        }
        self
    }

    /// PBA-L3b-003: set the generation ceiling and the concurrency limits.
    /// Zero values are raised to 1 (a limit of zero would refuse everything).
    pub fn with_limits(
        mut self,
        max_tokens: u64,
        max_concurrent_per_key: usize,
        max_concurrent_upstream: usize,
    ) -> Self {
        self.max_tokens = max_tokens.max(1);
        self.max_concurrent_per_key = max_concurrent_per_key.max(1);
        self.upstream_slots = Arc::new(Semaphore::new(max_concurrent_upstream.max(1)));
        self
    }

    /// Take one of this key's in-flight slots, or `None` if all are in use.
    fn try_key_slot(&self, key_hash: &str, label: &str) -> Option<OwnedSemaphorePermit> {
        let limit = self.concurrency_limit_for(label);
        let sem = self
            .per_key_slots
            .lock()
            .entry(key_hash.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(limit)))
            .clone();
        sem.try_acquire_owned().ok()
    }

    /// In-flight limit for a key. Member keys (GW-AUTOKEY) get the member
    /// config's limit, never more than the proxy-wide one; every other key —
    /// and every key when the feature is off — keeps `max_concurrent_per_key`.
    fn concurrency_limit_for(&self, label: &str) -> usize {
        match &self.member_keys {
            Some(mk) if label.starts_with(MEMBER_LABEL_PREFIX) => {
                mk.cfg.max_concurrent.clamp(1, self.max_concurrent_per_key)
            }
            _ => self.max_concurrent_per_key,
        }
    }

    /// Set dedicated `/v1/embeddings` upstream(s). Empty is a no-op
    /// (embeddings keep falling back to the chat upstreams).
    pub fn with_embed_upstreams(mut self, embed_upstreams: Vec<String>) -> Self {
        self.embed_upstreams = embed_upstreams;
        self
    }

    /// Set dedicated `POST /v1/audio/transcriptions` upstream(s) and,
    /// optionally, the upstream subpath to forward to. Empty `stt_upstreams`
    /// leaves the STT route returning 503 (unconfigured — it does NOT fall
    /// back to the chat upstreams). An empty/whitespace `stt_subpath` keeps
    /// the [`DEFAULT_STT_SUBPATH`] default.
    pub fn with_stt(mut self, stt_upstreams: Vec<String>, stt_subpath: Option<String>) -> Self {
        self.stt_upstreams = stt_upstreams;
        if let Some(sub) = stt_subpath.filter(|s| !s.trim().is_empty()) {
            self.stt_subpath = sub;
        }
        self
    }
}

/// Assemble the axum router for local-proxy mode. The TraceLayer goes
/// **after** the redaction layer so `Authorization` is already marked
/// sensitive before spans are recorded.
pub fn build_local_proxy_router(state: LocalProxyState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(CorsAny)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(CorsAny);

    let redact = SetSensitiveRequestHeadersLayer::new([header::AUTHORIZATION]);

    Router::new()
        .route("/health", get(health_handler))
        // Outside /v1/ on purpose: never matched by the passthrough, never
        // metered against a cgk_ key (it authenticates with an IdP token).
        .route("/auth/member-key", post(member_key_handler))
        .route("/v1/*rest", any(proxy_handler))
        .layer(cors)
        .layer(redact)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health_handler() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "ok": true }))
}

/// Authenticates + meters the request, then forwards to upstream
/// preserving the response stream.
async fn proxy_handler(
    State(state): State<LocalProxyState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let key_id = match extract_bearer(&headers) {
        Some(k) => k,
        None => return json_error(StatusCode::UNAUTHORIZED, "missing api key"),
    };

    // The proxy is mounted under /v1/, but the outbound URL builder and
    // upstream HTTP stack may normalize dot segments — and reqwest treats `\`
    // as a separator, so `/v1/..\slots` reached the upstream as `/slots`
    // (PBA-L3b-004). Reject every traversal spelling at this boundary, then
    // forward only allowlisted routes, before quota consumption or forwarding.
    if path_is_unsafe(uri.path()) {
        return json_error(StatusCode::BAD_REQUEST, "path is not allowed");
    }
    if !ALLOWED_UPSTREAM_PATHS.contains(&uri.path()) {
        return json_error(StatusCode::NOT_FOUND, "unknown route");
    }

    let consumed = match state.store.try_consume(&key_id) {
        Ok(c) => c,
        Err(ConsumeError::Unknown) => {
            return json_error(StatusCode::UNAUTHORIZED, "unknown api key")
        }
        Err(ConsumeError::Revoked) => {
            return json_error(StatusCode::UNAUTHORIZED, "api key revoked")
        }
        Err(ConsumeError::RateLimited { retry_after_secs }) => {
            return rate_limited(retry_after_secs, "rate limit exceeded");
        }
        Err(ConsumeError::DailyQuotaExceeded { retry_after_secs }) => {
            return rate_limited(retry_after_secs, "daily quota exceeded");
        }
        Err(ConsumeError::Store(e)) => {
            tracing::error!(error = %e, "keystore unavailable");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        }
        // ENCRYPT-S1: an undecryptable record is a store-integrity problem
        // (wrong key / tampering), never an auth verdict — 500, not 401.
        Err(ConsumeError::Crypt(e)) => {
            tracing::error!(error = %e, "keystore crypto failure");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        }
    };

    // PBA-L3b-003: bound this key's in-flight requests. Held until the
    // response body has been fully streamed (or dropped).
    let key_slot = match state.try_key_slot(&consumed.hash, &consumed.label) {
        Some(p) => p,
        None => return rate_limited(1, "too many concurrent requests for this api key"),
    };

    tracing::info!(
        key_label = %consumed.label,
        key_hash_prefix = %&consumed.hash[..16.min(consumed.hash.len())],
        %method,
        path = %uri.path(),
        "proxy"
    );

    // Build the request shape once; we'll retry it across upstreams on
    // failure. `uri.path_and_query` includes `?…` if present
    // (e.g. `/v1/models?limit=100`).
    let path_q = uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or_else(|| uri.path());

    // Strip hop-by-hop + our bearer before forwarding. The bearer is OURS;
    // the upstream llama-server doesn't need it (and shouldn't see it).
    let mut forward = headers.clone();
    forward.remove(header::AUTHORIZATION);
    forward.remove(header::HOST);
    // The body may be rewritten below (generation clamp); let reqwest set the
    // length from the bytes actually sent.
    forward.remove(header::CONTENT_LENGTH);
    strip_hop_by_hop(&mut forward);

    // STT (`POST /v1/audio/transcriptions`) carries an audio upload, so it
    // gets the larger MAX_STT_BODY cap; every other route keeps the 8 MiB chat
    // cap. Detected here so the cap is chosen before the body is buffered.
    let is_stt = is_stt_transcriptions(&method, uri.path());
    let max_body = if is_stt {
        MAX_STT_BODY
    } else {
        MAX_REQUEST_BODY
    };
    let body_bytes = match axum::body::to_bytes(body, max_body).await {
        Ok(b) => b,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, &format!("body read: {e}")),
    };
    // PBA-L3b-003: a key is metered per request, so a request must not be able
    // to ask for an unbounded generation.
    // Fail closed: a body this proxy cannot parse and clamp is refused, never
    // forwarded as-is (llama-server's parser accepts JSON that serde_json
    // rejects, e.g. nesting deeper than 128 or `1e400`).
    let body_bytes = if is_generation(&method, uri.path()) {
        match clamp_generation_budget(&body_bytes, state.max_tokens) {
            Ok(b) => b,
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        body_bytes
    };

    // PBA-L3b-003: wait (fairly, FIFO) for shared upstream capacity.
    let upstream_slot = match tokio::time::timeout(
        UPSTREAM_QUEUE_WAIT,
        state.upstream_slots.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => return json_error(StatusCode::SERVICE_UNAVAILABLE, "upstream busy"),
    };

    let reqw_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::POST);

    // Try each upstream in order. Connection-level failure or a 5xx
    // status falls over to the next. 2xx/3xx/4xx from an upstream is
    // authoritative — return immediately.
    // Route embeddings to the dedicated bge-m3 upstream when configured;
    // the chat upstreams (Gemma) don't answer /v1/embeddings. Everything
    // else (chat completions, /v1/models) uses the chat upstreams. Match
    // the path segment, not a substring, so only the embeddings route is
    // diverted.
    // STT is routed to its own Whisper backend and, unlike embeddings, never
    // falls back to the chat upstreams (Gemma can't transcribe audio) — an
    // unconfigured STT backend is a clean 503, not a forward that would
    // 404/500. STT also forwards to a fixed (overridable) subpath rather than
    // echoing the request path, so a whisper-server exposing `/inference`
    // instead of `/v1/audio/transcriptions` is reachable via config alone.
    let is_embeddings = uri.path().rsplit('/').next() == Some("embeddings");
    let (selected_upstreams, forward_subpath): (&Vec<String>, Option<&str>) = if is_stt {
        if state.stt_upstreams.is_empty() {
            return stt_unavailable();
        }
        (&state.stt_upstreams, Some(state.stt_subpath.as_str()))
    } else if is_embeddings && !state.embed_upstreams.is_empty() {
        (&state.embed_upstreams, None)
    } else {
        (&state.upstreams, None)
    };

    let mut last_err: Option<String> = None;
    let mut upstream_resp = None;
    for upstream in selected_upstreams {
        // STT forwards to the configured subpath; every other route echoes the
        // client path (+ query). `path_and_query` for STT is ignored because
        // Whisper params travel as multipart form fields, not query string.
        let url = match forward_subpath {
            Some(subpath) => format!("{}{}", upstream.trim_end_matches('/'), subpath),
            None => format!("{}{}", upstream.trim_end_matches('/'), path_q),
        };
        let attempt = state
            .http
            .request(reqw_method.clone(), &url)
            .headers(forward.clone())
            .body(body_bytes.to_vec())
            .send()
            .await;
        match attempt {
            Ok(r) if r.status().is_server_error() => {
                tracing::warn!(upstream = %url, status = %r.status(), "upstream 5xx, trying next");
                last_err = Some(format!("upstream 5xx: {}", r.status()));
                continue;
            }
            Ok(r) => {
                upstream_resp = Some(r);
                break;
            }
            Err(e) => {
                tracing::warn!(error = %e, upstream = %url, "upstream request failed, trying next");
                last_err = Some(e.to_string());
                continue;
            }
        }
    }
    let upstream_resp = match upstream_resp {
        Some(r) => r,
        None => {
            tracing::error!(error = ?last_err, "all upstreams failed");
            return json_error(StatusCode::BAD_GATEWAY, "upstream unreachable");
        }
    };

    let status = upstream_resp.status();
    let mut resp_headers = upstream_resp.headers().clone();
    strip_hop_by_hop(&mut resp_headers);
    // Let axum recompute content-length when we re-stream the body.
    resp_headers.remove(header::CONTENT_LENGTH);

    // SSE preserved: bytes_stream() yields chunks as they arrive without
    // buffering the whole response. This is the streaming-critical path —
    // never collect() / bytes() / text() the upstream response.
    // The concurrency permits ride along with the stream, so they are released
    // when the client has the whole response or goes away, not when headers
    // arrive (a long SSE generation is exactly what they must account for).
    let permits = (key_slot, upstream_slot);
    let stream = upstream_resp
        .bytes_stream()
        .map_ok(Bytes::from)
        .map_err(std::io::Error::other)
        .map(move |chunk| {
            let _held = &permits;
            chunk
        });
    let body = Body::from_stream(stream);

    let mut out = Response::new(body);
    *out.status_mut() = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::OK);
    *out.headers_mut() = resp_headers;
    out
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// PBA-L3b-004: any spelling of path traversal. A raw `\` (reqwest and many
/// servers treat it as `/`), a percent-encoded `.`, `/` or `\` (no legitimate
/// allowlisted route needs one), or a dot segment after decoding.
fn path_is_unsafe(path: &str) -> bool {
    if path.contains('\\') {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    if ["%2e", "%2f", "%5c"].iter().any(|enc| lower.contains(enc)) {
        return true;
    }
    contains_dot_segment(path)
}

/// POST routes that generate text, and so take a generation limit.
fn is_generation(method: &Method, path: &str) -> bool {
    *method == Method::POST && matches!(path, "/v1/chat/completions" | "/v1/completions")
}

/// PBA-L3b-003: most generations one request may ask for (prompts x `n`).
/// llama-server fans a prompt array (and `n`) out into one task each, so each
/// one multiplies the cost of a single metered request.
pub const MAX_GENERATIONS_PER_REQUEST: u64 = 8;

/// How many generations a body asks for: the number of prompts (a string or a
/// token-id array is one; an array of strings or token arrays is one each)
/// times `n` / `best_of`. `Err` for a shape this proxy will not meter.
fn generation_count(obj: &serde_json::Map<String, serde_json::Value>) -> Result<u64, &'static str> {
    let prompts = match obj.get("prompt") {
        Some(serde_json::Value::Array(items)) if items.iter().all(|i| i.is_number()) => 1,
        Some(serde_json::Value::Array(items)) => items.len() as u64,
        _ => 1,
    };
    let mut per_prompt = 1u64;
    for field in ["n", "best_of"] {
        match obj.get(field) {
            None | Some(serde_json::Value::Null) => {}
            Some(v) => match v.as_u64() {
                Some(k) => per_prompt = per_prompt.max(k),
                None => return Err("n / best_of must be a non-negative integer"),
            },
        }
    }
    Ok(prompts.max(1).saturating_mul(per_prompt.max(1)))
}

/// PBA-L3b-003: bound what one request can generate. The request's total
/// budget is `cap` tokens, split evenly across its generations (see
/// [`generation_count`]); more than [`MAX_GENERATIONS_PER_REQUEST`] is
/// refused. Every generation-length field that is not a non-negative integer
/// within the per-generation budget (including llama.cpp's `-1` = "unlimited",
/// and non-numbers) is set to it, and a body naming none gets `max_tokens`.
///
/// Fails closed: a body that is not a JSON object serde_json can parse is an
/// `Err` (the caller answers 400), never forwarded unclamped.
fn clamp_generation_budget(body: &Bytes, cap: u64) -> Result<Bytes, &'static str> {
    let Ok(serde_json::Value::Object(mut obj)) = serde_json::from_slice::<serde_json::Value>(body)
    else {
        return Err("request body must be a JSON object");
    };
    let generations = generation_count(&obj)?;
    if generations > MAX_GENERATIONS_PER_REQUEST {
        return Err("too many generations in one request (prompts x n)");
    }
    let per = (cap / generations).max(1);
    let mut named = false;
    for field in GENERATION_LIMIT_FIELDS {
        if let Some(v) = obj.get_mut(*field) {
            named = true;
            if !matches!(v.as_u64(), Some(n) if n <= per) {
                *v = serde_json::Value::from(per);
            }
        }
    }
    if !named {
        obj.insert("max_tokens".to_string(), serde_json::Value::from(per));
    }
    serde_json::to_vec(&serde_json::Value::Object(obj))
        .map(Bytes::from)
        .map_err(|_| "request body could not be re-encoded")
}

fn contains_dot_segment(path: &str) -> bool {
    let decoded = percent_decode_path(path);
    decoded
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
}

fn percent_decode_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                decoded.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn strip_hop_by_hop(h: &mut HeaderMap) {
    for name in HOP_BY_HOP {
        if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
            h.remove(hn);
        }
    }
}

fn json_error(code: StatusCode, msg: &str) -> Response<Body> {
    let body = serde_json::json!({ "error": { "message": msg } }).to_string();
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = code;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/json".parse().expect("static"),
    );
    r
}

fn rate_limited(retry_after_secs: u64, msg: &str) -> Response<Body> {
    let mut r = json_error(StatusCode::TOO_MANY_REQUESTS, msg);
    if let Ok(v) = retry_after_secs.to_string().parse() {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

/// True for the one OpenAI Whisper route we divert to the STT backend:
/// `POST /v1/audio/transcriptions`. GET/other methods on the same path fall
/// through to the normal passthrough (and thus the chat upstreams).
fn is_stt_transcriptions(method: &Method, path: &str) -> bool {
    *method == Method::POST && path == STT_TRANSCRIPTIONS_PATH
}

/// 503 returned when `POST /v1/audio/transcriptions` is requested but no STT
/// backend is configured (`CITRATE_GATEWAY_STT_URL` unset). Carries the
/// documented `type` discriminator so callers can distinguish it from a
/// generic gateway error. Never panics.
fn stt_unavailable() -> Response<Body> {
    let body = serde_json::json!({
        "error": { "message": "STT not configured", "type": "stt_unavailable" }
    })
    .to_string();
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/json".parse().expect("static"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test master key for the at-rest store encryption (ENCRYPT-S1).
    const TEST_MASTER: [u8; 32] = [7u8; 32];
    use axum::http::Request;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tempfile::tempdir;
    use tower::ServiceExt;

    /// Spin up an in-process upstream that mimics llama-server's
    /// `/v1/chat/completions`, with optional SSE.
    async fn spawn_upstream(sse: bool) -> SocketAddr {
        use axum::extract::Query;
        use axum::routing::post;
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct Q {}

        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |Query(_q): Query<Q>, body: Bytes| async move {
                if sse {
                    let mut r = Response::new(Body::from(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n\
                         data: [DONE]\n\n",
                    ));
                    r.headers_mut()
                        .insert(header::CONTENT_TYPE, "text/event-stream".parse().unwrap());
                    r
                } else {
                    let _ = body; // suppress unused
                    let mut r = Response::new(Body::from(
                        r#"{"choices":[{"message":{"role":"assistant","content":"OK"}}]}"#,
                    ));
                    r.headers_mut()
                        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
                    r
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        addr
    }

    async fn spawn_recording_upstream(paths: Arc<Mutex<Vec<String>>>) -> SocketAddr {
        let app = Router::new().fallback(any(move |uri: Uri| {
            let paths = paths.clone();
            async move {
                paths
                    .lock()
                    .expect("paths mutex")
                    .push(uri.path().to_string());
                (StatusCode::OK, "ok")
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind recording upstream");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("recording upstream serve");
        });
        addr
    }

    fn router_with(store: Arc<PersistentKeyStore>, upstream: String) -> Router {
        let state = LocalProxyState::new(store, vec![upstream]);
        build_local_proxy_router(state)
    }

    #[tokio::test]
    async fn health_is_open() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = router_with(store, "http://127.0.0.1:1".into());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn missing_bearer_is_401() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = router_with(store, "http://127.0.0.1:1".into());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unknown_bearer_is_401() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = router_with(store, "http://127.0.0.1:1".into());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(header::AUTHORIZATION, "Bearer cgk_does_not_exist")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revoked_bearer_is_401() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("t", 0, 0).unwrap();
        store.revoke(&id).unwrap();
        let app = router_with(store, "http://127.0.0.1:1".into());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn valid_key_proxies_to_upstream() {
        let upstream_addr = spawn_upstream(false).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("ok", 0, 0).unwrap();
        let app = router_with(store, format!("http://{upstream_addr}"));

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains(r#""content":"OK""#), "got: {s}");
    }

    #[tokio::test]
    async fn sse_response_is_forwarded() {
        let upstream_addr = spawn_upstream(true).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("sse", 0, 0).unwrap();
        let app = router_with(store, format!("http://{upstream_addr}"));

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .map(|v| v.to_str().unwrap()),
            Some("text/event-stream"),
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains("[DONE]"));
    }

    /// First upstream is unreachable / 5xx → gateway transparently
    /// falls over to the second. Mirrors the production deploy's DGX-
    /// primary / CPU-fallback shape.
    #[tokio::test]
    async fn upstream_failover_returns_second_response() {
        // First "upstream" is just a bogus port nothing listens on.
        let dead = "http://127.0.0.1:1";
        let live_addr = spawn_upstream(false).await;
        let live = format!("http://{live_addr}");

        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("failover", 0, 0).unwrap();
        let state = LocalProxyState::new(store, vec![dead.into(), live]);
        let app = build_local_proxy_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains(r#""content":"OK""#), "got: {s}");
    }

    /// `/v1/embeddings` goes to the dedicated embed upstream (bge-m3);
    /// `/v1/chat/completions` stays on the chat upstream (Gemma). Neither
    /// crosses over.
    #[tokio::test]
    async fn embeddings_route_to_embed_upstream() {
        let chat_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let embed_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let chat_addr = spawn_recording_upstream(chat_paths.clone()).await;
        let embed_addr = spawn_recording_upstream(embed_paths.clone()).await;

        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("embed-route", 0, 0).unwrap();
        let state = LocalProxyState::new(store, vec![format!("http://{chat_addr}")])
            .with_embed_upstreams(vec![format!("http://{embed_addr}")]);
        let app = build_local_proxy_router(state);

        for path in ["/v1/embeddings", "/v1/chat/completions"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header(header::AUTHORIZATION, format!("Bearer {id}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        }

        let embed_hits = embed_paths.lock().unwrap().clone();
        let chat_hits = chat_paths.lock().unwrap().clone();
        assert_eq!(
            embed_hits,
            vec!["/v1/embeddings".to_string()],
            "embed upstream"
        );
        assert_eq!(
            chat_hits,
            vec!["/v1/chat/completions".to_string()],
            "chat upstream"
        );
    }

    /// With no embed upstream configured, `/v1/embeddings` falls back to the
    /// chat upstreams (prior behavior — no silent black hole).
    #[tokio::test]
    async fn embeddings_fall_back_to_chat_upstream_when_unset() {
        let chat_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let chat_addr = spawn_recording_upstream(chat_paths.clone()).await;

        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("embed-fallback", 0, 0).unwrap();
        let state = LocalProxyState::new(store, vec![format!("http://{chat_addr}")]);
        let app = build_local_proxy_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/embeddings")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            chat_paths.lock().unwrap().clone(),
            vec!["/v1/embeddings".to_string()]
        );
    }

    #[tokio::test]
    async fn rate_limit_returns_429_with_retry_after() {
        let upstream_addr = spawn_upstream(false).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("rl", 2, 0).unwrap(); // 2 rps
        let upstream = format!("http://{upstream_addr}");

        // First two succeed.
        for _ in 0..2 {
            let app = router_with(store.clone(), upstream.clone());
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/chat/completions")
                        .header(header::AUTHORIZATION, format!("Bearer {id}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        // Third in the same second is 429.
        let app = router_with(store, upstream);
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/chat/completions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get(header::RETRY_AFTER).is_some());
    }

    /// IGW-B-005 RC-8 tripwire: an authenticated local-proxy request must not
    /// use raw or percent-encoded dot segments to escape the `/v1/` prefix.
    #[tokio::test]
    async fn dot_segments_are_rejected_before_upstream() {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let upstream_addr = spawn_recording_upstream(paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("dot-segments", 0, 0).unwrap();

        for path in ["/v1/../x", "/v1/%2e%2e/x", "/v1/a/../../x", "/v1/.%2e/x"] {
            let app = router_with(store.clone(), format!("http://{upstream_addr}"));
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header(header::AUTHORIZATION, format!("Bearer {id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "path: {path}");
        }

        assert!(
            paths.lock().expect("paths mutex").is_empty(),
            "dot-segment requests must never reach the upstream"
        );
    }

    /// `POST /v1/audio/transcriptions` with no STT backend configured returns
    /// a clean 503 (documented `type`) and never forwards to the chat
    /// upstreams — a Gemma llama-server can't transcribe audio.
    #[tokio::test]
    async fn stt_unconfigured_returns_503() {
        let chat_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let chat_addr = spawn_recording_upstream(chat_paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("stt-unset", 0, 0).unwrap();
        // No `.with_stt(...)` — STT is unconfigured.
        let state = LocalProxyState::new(store, vec![format!("http://{chat_addr}")]);
        let app = build_local_proxy_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/audio/transcriptions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "multipart/form-data; boundary=X")
                    .body(Body::from("--X--\r\n"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let s = std::str::from_utf8(&bytes).unwrap();
        assert!(s.contains(r#""type":"stt_unavailable""#), "got: {s}");
        assert!(s.contains("STT not configured"), "got: {s}");
        assert!(
            chat_paths.lock().unwrap().is_empty(),
            "STT must never fall through to the chat upstream"
        );
    }

    /// With an STT backend configured, `POST /v1/audio/transcriptions` is
    /// forwarded to the STT upstream (default subpath), NOT the chat upstream.
    #[tokio::test]
    async fn stt_routes_to_stt_upstream() {
        let chat_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let stt_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let chat_addr = spawn_recording_upstream(chat_paths.clone()).await;
        let stt_addr = spawn_recording_upstream(stt_paths.clone()).await;

        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("stt-route", 0, 0).unwrap();
        let state = LocalProxyState::new(store, vec![format!("http://{chat_addr}")])
            .with_stt(vec![format!("http://{stt_addr}")], None);
        let app = build_local_proxy_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/audio/transcriptions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "multipart/form-data; boundary=X")
                    .body(Body::from("--X--\r\n"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            stt_paths.lock().unwrap().clone(),
            vec!["/v1/audio/transcriptions".to_string()],
            "STT upstream"
        );
        assert!(
            chat_paths.lock().unwrap().is_empty(),
            "chat upstream must not see the STT request"
        );
    }

    /// `CITRATE_GATEWAY_STT_SUBPATH` override: the STT request is forwarded to
    /// the configured subpath (e.g. whisper.cpp's `/inference`) rather than the
    /// default `/v1/audio/transcriptions`.
    #[tokio::test]
    async fn stt_subpath_override_is_respected() {
        let stt_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let stt_addr = spawn_recording_upstream(stt_paths.clone()).await;

        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("stt-subpath", 0, 0).unwrap();
        let state = LocalProxyState::new(store, vec!["http://127.0.0.1:1".into()]).with_stt(
            vec![format!("http://{stt_addr}")],
            Some("/inference".to_string()),
        );
        let app = build_local_proxy_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/audio/transcriptions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .header(header::CONTENT_TYPE, "multipart/form-data; boundary=X")
                    .body(Body::from("--X--\r\n"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            stt_paths.lock().unwrap().clone(),
            vec!["/inference".to_string()]
        );
    }

    /// The STT diversion is POST-only: a `GET /v1/audio/transcriptions` is a
    /// normal passthrough to the chat upstreams, so it is unaffected by STT
    /// config (and 503 gating).
    #[tokio::test]
    async fn stt_diversion_is_post_only() {
        let chat_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let chat_addr = spawn_recording_upstream(chat_paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("stt-get", 0, 0).unwrap();
        // STT unconfigured — a POST would 503, but a GET must pass through.
        let state = LocalProxyState::new(store, vec![format!("http://{chat_addr}")]);
        let app = build_local_proxy_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/audio/transcriptions")
                    .header(header::AUTHORIZATION, format!("Bearer {id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            chat_paths.lock().unwrap().clone(),
            vec!["/v1/audio/transcriptions".to_string()]
        );
    }

    // ── PBA-L3b-004: path traversal past /v1/ ─────────────────────────

    /// Serve `app` on an ephemeral port (a real socket, so the request line
    /// reaches axum byte-for-byte, the way the audit PoC sent it).
    async fn serve_app(app: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        addr
    }

    /// Send a raw `POST <raw_path>` and return the numeric status.
    async fn raw_post_status(gw: SocketAddr, raw_path: &str, bearer: &str) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
        let req = format!(
            "POST {raw_path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {bearer}\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf);
        head.split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    }

    /// The audit PoC, inverted. Before the fix every one of these returned 200
    /// and the upstream saw `/slots` and `/props`.
    #[tokio::test]
    async fn pba_l3b_004_backslash_dot_segment_cannot_escape_v1() {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let upstream_addr = spawn_recording_upstream(paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("bs", 0, 0).unwrap();
        let gw = serve_app(router_with(
            store.clone(),
            format!("http://{upstream_addr}"),
        ))
        .await;
        for raw_path in [
            "/v1/..\\slots",
            "/v1/%2e%2e%5cslots",
            "/v1/x\\..\\..\\props",
            "/v1/..%5Cslots",
        ] {
            assert_eq!(
                raw_post_status(gw, raw_path, &id).await,
                400,
                "{raw_path:?}"
            );
        }
        let seen = paths.lock().unwrap().clone();
        assert!(seen.is_empty(), "nothing may reach the upstream: {seen:?}");
    }

    /// Tripwire: every traversal spelling is refused (400), a route outside the
    /// allowlist is 404, nothing reaches the upstream, and none of it charges
    /// the key (a 1-request daily quota is still available afterwards).
    #[tokio::test]
    async fn pba_l3b_004_traversal_spelling_table() {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let upstream_addr = spawn_recording_upstream(paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("table", 0, 1).unwrap();
        let gw = serve_app(router_with(
            store.clone(),
            format!("http://{upstream_addr}"),
        ))
        .await;
        let table: &[(&str, u16)] = &[
            // backslash, raw and encoded (`..\`, `%5c`)
            ("/v1/..\\slots", 400),
            ("/v1/x\\..\\..\\props", 400),
            ("/v1/chat\\completions", 400),
            ("/v1/chat/completions/..\\..\\slots", 400),
            ("/v1/..%5cslots", 400),
            ("/v1/..%5Cslots", 400),
            ("/v1/%5c..%5cslots", 400),
            // encoded dots (`%2e%2e`) and encoded slash
            ("/v1/%2e%2e/slots", 400),
            ("/v1/%2E%2E/props", 400),
            ("/v1/%2e%2e%5cslots", 400),
            ("/v1/.%2e/slots", 400),
            ("/v1/%2e/chat/completions", 400),
            ("/v1/chat%2fcompletions", 400),
            ("/v1/chat%2Fcompletions", 400),
            // plain dot segments
            ("/v1/../slots", 400),
            ("/v1/chat/completions/../../slots", 400),
            ("/v1/./chat/completions", 400),
            // well-formed but not an allowlisted upstream route
            ("/v1/slots", 404),
            ("/v1/props", 404),
            ("/v1/metrics", 404),
            ("/v1/chat/completions/extra", 404),
            ("/v1/models/../../slots", 400),
        ];
        for (raw_path, want) in table {
            assert_eq!(
                raw_post_status(gw, raw_path, &id).await,
                *want,
                "{raw_path:?}"
            );
        }
        assert!(
            paths.lock().unwrap().is_empty(),
            "no rejected path may be forwarded"
        );
        // The rejections were free: the key's single daily request is intact.
        assert_eq!(raw_post_status(gw, "/v1/chat/completions", &id).await, 200);
        assert_eq!(raw_post_status(gw, "/v1/chat/completions", &id).await, 429);
    }

    #[test]
    fn pba_l3b_004_every_allowlisted_route_passes_the_path_check() {
        for p in ALLOWED_UPSTREAM_PATHS {
            assert!(!path_is_unsafe(p), "{p}");
        }
        assert!(path_is_unsafe("/v1/a\\b"));
        assert!(path_is_unsafe("/v1/%2E"));
        assert!(path_is_unsafe("/v1/%2F"));
        assert!(path_is_unsafe("/v1/%5C"));
        assert!(!path_is_unsafe("/v1/%41"));
    }

    // ── PBA-L3b-003: one key cannot pin the upstream ───────────────────

    /// An upstream that records each chat-completions body it receives.
    async fn spawn_body_recording_upstream(
        bodies: Arc<Mutex<Vec<serde_json::Value>>>,
    ) -> SocketAddr {
        let app = Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(move |body: Bytes| {
                let bodies = bodies.clone();
                async move {
                    bodies
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null));
                    (StatusCode::OK, "{}")
                }
            }),
        );
        serve_app(app).await
    }

    #[tokio::test]
    async fn pba_l3b_003_generation_budget_is_clamped_before_forwarding() {
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let upstream = spawn_body_recording_upstream(bodies.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("clamp", 0, 0).unwrap();
        let cap = 256u64;
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_limits(cap, 4, 8),
        );
        let cases = [
            r#"{"messages":[],"max_tokens":1000000}"#,
            r#"{"messages":[]}"#,
            r#"{"messages":[],"max_tokens":100}"#,
            r#"{"prompt":"x","n_predict":-1}"#,
            r#"{"messages":[],"max_completion_tokens":"lots"}"#,
            r#"{"messages":[],"max_tokens":256}"#,
        ];
        for body in cases {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/chat/completions")
                        .header(header::AUTHORIZATION, format!("Bearer {id}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CONTENT_LENGTH, body.len())
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{body}");
            let _ = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        }
        let seen = bodies.lock().unwrap().clone();
        assert_eq!(seen.len(), cases.len());
        assert_eq!(seen[0]["max_tokens"], cap, "an oversized budget is clamped");
        assert_eq!(seen[1]["max_tokens"], cap, "a missing budget gets the cap");
        assert_eq!(seen[2]["max_tokens"], 100, "a budget under the cap is kept");
        assert_eq!(
            seen[3]["n_predict"], cap,
            "llama.cpp 'unlimited' is clamped"
        );
        assert!(
            seen[3].get("max_tokens").is_none(),
            "no second limit is invented"
        );
        assert_eq!(
            seen[4]["max_completion_tokens"], cap,
            "a non-number is replaced"
        );
        assert_eq!(seen[5]["max_tokens"], cap, "a budget at the cap is kept");
        assert_eq!(
            seen[0]["messages"],
            serde_json::json!([]),
            "other fields untouched"
        );
    }

    /// Fail closed (verifier finding): a generation body the proxy cannot
    /// parse and clamp is refused, including JSON that llama-server would parse
    /// but serde_json will not (nesting deeper than 128, `1e400`).
    #[test]
    fn pba_l3b_003_clamp_refuses_what_it_cannot_parse() {
        let deep = format!(
            r#"{{"max_tokens":999999,"messages":[],"x":{}{}}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        let bodies: Vec<Vec<u8>> = vec![
            b"not json".to_vec(),
            b"[1,2]".to_vec(),
            b"42".to_vec(),
            b"".to_vec(),
            deep.into_bytes(),
            br#"{"n_predict":999999,"temperature":1e400}"#.to_vec(),
        ];
        for raw in bodies {
            assert!(
                clamp_generation_budget(&Bytes::from(raw.clone()), 10).is_err(),
                "{}",
                String::from_utf8_lossy(&raw)
            );
        }
        assert!(is_generation(&Method::POST, "/v1/completions"));
        assert!(is_generation(&Method::POST, "/v1/chat/completions"));
        assert!(!is_generation(&Method::GET, "/v1/chat/completions"));
        assert!(!is_generation(&Method::POST, "/v1/embeddings"));
    }

    /// Verifier PoC `verify_clamp_fail_open_on_unparseable_json`, inverted,
    /// through the router: the upstream receives nothing and the client 400.
    #[tokio::test]
    async fn pba_l3b_003_unparseable_generation_body_is_400_and_not_forwarded() {
        let paths = Arc::new(Mutex::new(Vec::new()));
        let upstream = spawn_recording_upstream(paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("fail-closed", 0, 0).unwrap();
        let app = router_with(store, format!("http://{upstream}"));
        let deep = format!(
            r#"{{"max_tokens":999999,"x":{}{}}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        for body in [
            deep,
            r#"{"n_predict":999999,"temperature":1e400}"#.to_string(),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/completions")
                        .header(header::AUTHORIZATION, format!("Bearer {id}"))
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
        assert!(paths.lock().unwrap().is_empty(), "nothing may be forwarded");
    }

    /// Prompt arrays and `n` multiply one request's cost; the budget is split
    /// across generations and more than MAX_GENERATIONS_PER_REQUEST is refused.
    #[test]
    fn pba_l3b_003_prompt_arrays_and_n_share_one_budget() {
        let clamp = |b: &str| {
            clamp_generation_budget(&Bytes::from(b.to_string()), 800)
                .map(|o| serde_json::from_slice::<serde_json::Value>(&o).unwrap())
        };
        let v = clamp(r#"{"prompt":["a","b","c","d"],"max_tokens":800}"#).unwrap();
        assert_eq!(v["max_tokens"], 200, "4 prompts share 800");
        let v = clamp(r#"{"prompt":["a","b"]}"#).unwrap();
        assert_eq!(v["max_tokens"], 400);
        let v = clamp(r#"{"prompt":[1,2,3,4,5]}"#).unwrap();
        assert_eq!(
            v["max_tokens"], 800,
            "one token-id prompt is one generation"
        );
        let v = clamp(r#"{"prompt":[[1,2],[3]],"n":2}"#).unwrap();
        assert_eq!(v["max_tokens"], 200, "2 prompts x n=2");
        let v = clamp(r#"{"messages":[],"n":4,"max_tokens":100}"#).unwrap();
        assert_eq!(
            v["max_tokens"], 100,
            "under the per-generation budget is kept"
        );
        let v = clamp(r#"{"prompt":"x","best_of":8}"#).unwrap();
        assert_eq!(v["max_tokens"], 100);
        assert!(clamp(r#"{"prompt":["a","b","c","d","e","f","g","h","i"]}"#).is_err());
        assert!(clamp(r#"{"prompt":["a","b"],"n":5}"#).is_err());
        assert!(clamp(r#"{"prompt":"x","n":-1}"#).is_err());
        assert!(clamp(r#"{"prompt":"x","n":"many"}"#).is_err());
        let v = clamp(r#"{"prompt":"x","n":null}"#).unwrap();
        assert_eq!(v["max_tokens"], 800);
        // A tiny cap never rounds a generation down to zero.
        let o = clamp_generation_budget(&Bytes::from(r#"{"prompt":["a","b","c"]}"#), 2).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o).unwrap();
        assert_eq!(v["max_tokens"], 1);
        assert_eq!(generation_count(&serde_json::Map::new()), Ok(1));
    }

    /// Verifier hand-mutant G4 survived: nothing pinned that the concurrency
    /// slot is held until the response body has been streamed, not merely
    /// until the headers arrived. An upstream that sends its headers and a
    /// first chunk, then stalls, must keep the key's only slot busy.
    #[tokio::test]
    async fn pba_l3b_003_slot_is_held_until_the_stream_ends() {
        let gate = Arc::new(Semaphore::new(0));
        let g = gate.clone();
        let upstream = serve_app(Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(move || {
                let g = g.clone();
                async move {
                    let chunks = futures_util::stream::once(async {
                        Ok::<_, std::io::Error>(Bytes::from_static(b"data: first\n\n"))
                    })
                    .chain(futures_util::stream::once(async move {
                        let _p = g.acquire().await;
                        Ok::<_, std::io::Error>(Bytes::from_static(b"data: [DONE]\n\n"))
                    }));
                    Response::new(Body::from_stream(chunks))
                }
            }),
        ))
        .await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let key = store.create_key("stream", 0, 0).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_limits(64, 1, 8),
        );
        // Headers are back, the body is still streaming.
        let first = app.clone().oneshot(chat(&key)).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = tokio::time::timeout(Duration::from_secs(5), app.clone().oneshot(chat(&key)))
            .await
            .expect("the surplus request must be refused at once")
            .unwrap();
        assert_eq!(
            second.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "the slot must stay held while the stream is open"
        );
        gate.add_permits(1);
        let body = axum::body::to_bytes(first.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.ends_with(b"data: [DONE]\n\n"));
        // Stream finished: the slot is free again.
        let third = spawn_chat(&app, &key);
        gate.add_permits(1);
        assert_eq!(third.await.unwrap(), StatusCode::OK);
    }

    /// An upstream whose chat-completions handler blocks until `gate` has a
    /// permit, counting requests in flight.
    async fn spawn_gated_upstream(
        in_flight: Arc<std::sync::atomic::AtomicUsize>,
        gate: Arc<Semaphore>,
    ) -> SocketAddr {
        let app = Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(move || {
                let in_flight = in_flight.clone();
                let gate = gate.clone();
                async move {
                    in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _p = gate.acquire().await;
                    (StatusCode::OK, "{}")
                }
            }),
        );
        serve_app(app).await
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..500 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached within 5s");
    }

    fn chat(key: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header(header::AUTHORIZATION, format!("Bearer {key}"))
            .body(Body::from("{}"))
            .unwrap()
    }

    /// Spawn a request and return its status once the full body is read (the
    /// concurrency permit is held until then).
    fn spawn_chat(app: &Router, key: &str) -> tokio::task::JoinHandle<StatusCode> {
        let app = app.clone();
        let req = chat(key);
        tokio::spawn(async move {
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let _ = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
            status
        })
    }

    /// Tripwire: with a per-key limit of N, the N+1th concurrent request on a
    /// key gets 429 (with Retry-After), another key is unaffected, and the
    /// slots come back once the responses have been read.
    #[tokio::test]
    async fn pba_l3b_003_n_plus_first_concurrent_request_on_a_key_is_429() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let in_flight = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let upstream = spawn_gated_upstream(in_flight.clone(), gate.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let a = store.create_key("a", 0, 0).unwrap();
        let b = store.create_key("b", 0, 0).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_limits(64, 2, 32),
        );

        let a1 = spawn_chat(&app, &a);
        let a2 = spawn_chat(&app, &a);
        wait_until(|| in_flight.load(Ordering::SeqCst) == 2).await;

        let resp = tokio::time::timeout(Duration::from_secs(5), app.clone().oneshot(chat(&a)))
            .await
            .expect("the surplus request must be refused at once, not queued")
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "N+1th on key a"
        );
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "1");

        // Key b has its own slots.
        let b1 = spawn_chat(&app, &b);
        wait_until(|| in_flight.load(Ordering::SeqCst) == 3).await;

        gate.add_permits(100);
        for h in [a1, a2, b1] {
            assert_eq!(h.await.unwrap(), StatusCode::OK);
        }
        // Slots were released with the bodies: key a may go again.
        let again = spawn_chat(&app, &a);
        assert_eq!(again.await.unwrap(), StatusCode::OK);
    }

    /// Fairness across keys: with the upstream full, one key's surplus is
    /// refused (429) rather than queued, while another key's request waits in
    /// line and is served as soon as capacity frees.
    #[tokio::test]
    async fn pba_l3b_003_upstream_capacity_is_shared_fairly_across_keys() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let in_flight = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let upstream = spawn_gated_upstream(in_flight.clone(), gate.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let a = store.create_key("a", 0, 0).unwrap();
        let b = store.create_key("b", 0, 0).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_limits(64, 2, 2),
        );

        let a1 = spawn_chat(&app, &a);
        let a2 = spawn_chat(&app, &a);
        wait_until(|| in_flight.load(Ordering::SeqCst) == 2).await;
        let resp = tokio::time::timeout(Duration::from_secs(5), app.clone().oneshot(chat(&a)))
            .await
            .expect("the surplus request must be refused at once, not queued")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // b queues for the shared upstream instead of being refused.
        let b1 = spawn_chat(&app, &b);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(in_flight.load(Ordering::SeqCst), 2, "b waits for capacity");
        assert!(!b1.is_finished());

        gate.add_permits(100);
        assert_eq!(b1.await.unwrap(), StatusCode::OK);
        for h in [a1, a2] {
            assert_eq!(h.await.unwrap(), StatusCode::OK);
        }
    }

    /// When the shared upstream capacity stays exhausted for the whole queue
    /// wait, the request is answered 503 and never forwarded. Time is paused
    /// once the slot is held, so the 60 s wait elapses instantly.
    #[tokio::test]
    async fn upstream_queue_wait_expiry_is_503_and_not_forwarded() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let in_flight = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let upstream = spawn_gated_upstream(in_flight.clone(), gate.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let a = store.create_key("a", 0, 0).unwrap();
        let b = store.create_key("b", 0, 0).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_limits(64, 2, 1),
        );

        let holder = spawn_chat(&app, &a);
        wait_until(|| in_flight.load(Ordering::SeqCst) == 1).await;

        tokio::time::pause();
        let resp = app.clone().oneshot(chat(&b)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            in_flight.load(Ordering::SeqCst),
            1,
            "the timed-out request must not reach the upstream"
        );
        tokio::time::resume();

        gate.add_permits(100);
        assert_eq!(holder.await.unwrap(), StatusCode::OK);
    }

    #[test]
    fn pba_l3b_003_limits_are_never_zero() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let st =
            LocalProxyState::new(store, vec!["http://127.0.0.1:1".into()]).with_limits(0, 0, 0);
        assert_eq!(st.max_tokens, 1);
        assert_eq!(st.max_concurrent_per_key, 1);
        assert_eq!(st.upstream_slots.available_permits(), 1);
        let dir2 = tempdir().unwrap();
        let d = LocalProxyState::new(
            PersistentKeyStore::open(dir2.path(), TEST_MASTER).unwrap(),
            vec!["http://127.0.0.1:1".into()],
        );
        assert_eq!(d.max_tokens, DEFAULT_MAX_TOKENS);
        assert_eq!(d.max_concurrent_per_key, DEFAULT_MAX_CONCURRENT_PER_KEY);
        assert_eq!(
            d.upstream_slots.available_permits(),
            DEFAULT_MAX_CONCURRENT_UPSTREAM
        );
    }

    /// An upstream 5xx falls over to the next upstream (kills the cargo-mutants
    /// survivor on the failover guard found while mutating PBA-L3b-003/-004).
    #[tokio::test]
    async fn upstream_5xx_falls_over_to_the_next_upstream() {
        let failing = serve_app(Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        ))
        .await;
        let good = spawn_upstream(false).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let id = store.create_key("5xx", 0, 0).unwrap();
        let app = build_local_proxy_router(LocalProxyState::new(
            store,
            vec![format!("http://{failing}"), format!("http://{good}")],
        ));
        let resp = app.oneshot(chat(&id)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let b = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&b).contains(r#""content":"OK""#));
    }

    // ── GW-AUTOKEY / WP-1: POST /auth/member-key ──────────────────────

    /// Fake IdP userinfo: `good` → alice, `good2` → bob, `bad` → 401,
    /// `boom` → 500, `nosub` → 200 without `sub`.
    async fn spawn_fake_idp() -> SocketAddr {
        serve_app(Router::new().route(
            "/me",
            get(|headers: HeaderMap| async move {
                let token = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                match token {
                    "Bearer good" => (StatusCode::OK, r#"{"sub":"alice","email":"a@x"}"#),
                    "Bearer good2" => (StatusCode::OK, r#"{"sub":"bob"}"#),
                    "Bearer nosub" => (StatusCode::OK, r#"{"email":"a@x"}"#),
                    "Bearer boom" => (StatusCode::INTERNAL_SERVER_ERROR, "boom"),
                    _ => (StatusCode::UNAUTHORIZED, "no"),
                }
            }),
        ))
        .await
    }

    fn member_cfg(idp: SocketAddr) -> MemberKeyConfig {
        MemberKeyConfig {
            userinfo_url: format!("http://{idp}/me"),
            ..MemberKeyConfig::default()
        }
    }

    fn issue(token: Option<&str>) -> Request<Body> {
        let mut b = Request::builder().method("POST").uri("/auth/member-key");
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    }

    async fn json_body(resp: Response<Body>) -> serde_json::Value {
        let b = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    /// Settable clock for the issuance limiter.
    fn test_clock(start: u64) -> (Arc<std::sync::atomic::AtomicU64>, crate::member_keys::Clock) {
        let t = Arc::new(std::sync::atomic::AtomicU64::new(start));
        let r = t.clone();
        (
            t,
            Arc::new(move || r.load(std::sync::atomic::Ordering::SeqCst)),
        )
    }

    /// Happy path: a valid IdP token yields a working `member:` key with the
    /// documented body + `no-store`, and the key's 1 rps limit applies.
    #[tokio::test]
    async fn member_key_good_token_issues_working_rate_limited_key() {
        let idp = spawn_fake_idp().await;
        let upstream = spawn_upstream(false).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store.clone(), vec![format!("http://{upstream}")])
                .with_member_keys(member_cfg(idp)),
        );

        let resp = app.clone().oneshot(issue(Some("good"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let v = json_body(resp).await;
        let key = v["key"].as_str().unwrap().to_string();
        assert!(key.starts_with("cgk_"));
        assert_eq!(v["base_url"], "https://infer.citrate.ai/v1");
        assert_eq!(v["model"], "citrate-gemma");
        assert_eq!(v["quota_rps"], 1);
        assert_eq!(v["daily_requests"], 300);

        let rec = store.get_record(&key).unwrap().unwrap();
        assert_eq!(
            rec.label,
            format!("member:{}", crate::member_keys::subject_hash("alice"))
        );

        let first = app.clone().oneshot(chat(&key)).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        // 1 rps: back-to-back requests must hit 429. The window is the wall
        // second, so one pair may straddle a boundary under a loaded test
        // run; two consecutive boundaries between immediate requests can't
        // happen, so three tries are deterministic.
        let mut limited = None;
        for _ in 0..3 {
            let r = app.clone().oneshot(chat(&key)).await.unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                limited = Some(r);
                break;
            }
            assert_eq!(r.status(), StatusCode::OK);
        }
        let limited = limited.expect("a 1 rps member key must be rate limited");
        assert_eq!(limited.headers().get(header::RETRY_AFTER).unwrap(), "1");
    }

    /// One issuance per 60 s per account; once the window passes, a new
    /// issuance revokes the previous key (one live key per account).
    #[tokio::test]
    async fn member_key_reissue_is_spaced_and_revokes_previous_key() {
        let idp = spawn_fake_idp().await;
        let upstream = spawn_upstream(false).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let (now, clock) = test_clock(1_000_000);
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")])
                .with_member_keys(member_cfg(idp))
                .with_member_key_clock(clock),
        );

        let k1 = json_body(app.clone().oneshot(issue(Some("good"))).await.unwrap()).await["key"]
            .as_str()
            .unwrap()
            .to_string();

        now.fetch_add(5, std::sync::atomic::Ordering::SeqCst);
        let again = app.clone().oneshot(issue(Some("good"))).await.unwrap();
        assert_eq!(again.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(again.headers().get(header::RETRY_AFTER).unwrap(), "55");
        // Refused re-issuance did not touch the live key.
        assert_eq!(
            app.clone().oneshot(chat(&k1)).await.unwrap().status(),
            StatusCode::OK
        );

        now.fetch_add(60, std::sync::atomic::Ordering::SeqCst);
        let resp = app.clone().oneshot(issue(Some("good"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let k2 = json_body(resp).await["key"].as_str().unwrap().to_string();
        assert_ne!(k1, k2);

        assert_eq!(
            app.clone().oneshot(chat(&k1)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED,
            "the previous key is revoked"
        );
        assert_eq!(
            app.clone().oneshot(chat(&k2)).await.unwrap().status(),
            StatusCode::OK
        );
    }

    /// IdP verdicts map to 401 / 503 and never mint; a missing bearer is 401.
    #[tokio::test]
    async fn member_key_idp_failures_never_mint() {
        let idp = spawn_fake_idp().await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store.clone(), vec!["http://127.0.0.1:1".into()])
                .with_member_keys(member_cfg(idp)),
        );
        for (token, want) in [
            (Some("bad"), StatusCode::UNAUTHORIZED),
            (Some("boom"), StatusCode::SERVICE_UNAVAILABLE),
            (Some("nosub"), StatusCode::SERVICE_UNAVAILABLE),
            (None, StatusCode::UNAUTHORIZED),
        ] {
            let resp = app.clone().oneshot(issue(token)).await.unwrap();
            assert_eq!(resp.status(), want, "{token:?}");
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
        }
        assert!(store.list().unwrap().is_empty(), "nothing may be minted");
    }

    /// An unreachable IdP is a 503, never a mint.
    #[tokio::test]
    async fn member_key_unreachable_idp_is_503() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store.clone(), vec!["http://127.0.0.1:1".into()])
                .with_member_keys(MemberKeyConfig {
                    userinfo_url: "http://127.0.0.1:1/me".into(),
                    ..MemberKeyConfig::default()
                }),
        );
        let resp = app.oneshot(issue(Some("good"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(store.list().unwrap().is_empty());
    }

    /// Feature off (no MemberKeyConfig): the route is 404 and the store's
    /// member pool stays disabled.
    #[tokio::test]
    async fn member_key_route_is_404_when_feature_off() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = router_with(store.clone(), "http://127.0.0.1:1".into());
        let resp = app.oneshot(issue(Some("good"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(store.member_pool_daily(), 0);
    }

    /// The issuance route consumes no key's quota and is not swallowed by
    /// the `/v1/*` passthrough: a 1-request-per-day operator key is intact
    /// after issuances, and nothing reaches the upstream.
    #[tokio::test]
    async fn member_key_route_charges_no_key_and_never_forwards() {
        let idp = spawn_fake_idp().await;
        let paths = Arc::new(Mutex::new(Vec::new()));
        let upstream = spawn_recording_upstream(paths.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let op = store.create_key("op", 0, 1).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")])
                .with_member_keys(member_cfg(idp)),
        );
        // Even sent with a cgk_ key as the bearer, it goes to the IdP (401).
        let resp = app.clone().oneshot(issue(Some(&op))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(paths.lock().unwrap().is_empty());
        assert_eq!(
            app.clone().oneshot(chat(&op)).await.unwrap().status(),
            StatusCode::OK
        );
    }

    /// Shared pool: with pool=2, two members' first requests succeed, the
    /// third member request (either key) is 429 until UTC midnight, and an
    /// operator key is unaffected.
    #[tokio::test]
    async fn member_pool_cap_blocks_members_but_not_operator_keys() {
        let idp = spawn_fake_idp().await;
        let upstream = spawn_upstream(false).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let op = store.create_key("chatbot-prod", 0, 0).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_member_keys(
                MemberKeyConfig {
                    pool_daily: 2,
                    // Lift the per-key rps so only the pool can refuse.
                    quota_rps: 100,
                    ..member_cfg(idp)
                },
            ),
        );
        let mut keys = Vec::new();
        for t in ["good", "good2"] {
            let resp = app.clone().oneshot(issue(Some(t))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{t}");
            keys.push(json_body(resp).await["key"].as_str().unwrap().to_string());
        }
        for k in &keys {
            assert_eq!(
                app.clone().oneshot(chat(k)).await.unwrap().status(),
                StatusCode::OK
            );
        }
        let third = app.clone().oneshot(chat(&keys[0])).await.unwrap();
        assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry: u64 = third
            .headers()
            .get(header::RETRY_AFTER)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(retry <= 86_400);
        assert!(json_body(third).await["error"]["message"]
            .as_str()
            .unwrap()
            .contains("daily quota"));
        for _ in 0..3 {
            assert_eq!(
                app.clone().oneshot(chat(&op)).await.unwrap().status(),
                StatusCode::OK
            );
        }
    }

    /// Member keys get the member in-flight limit (2) while operator keys
    /// keep the proxy-wide one (4); without the feature nothing changes.
    #[tokio::test]
    async fn member_keys_get_their_own_concurrency_limit() {
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let off = LocalProxyState::new(store.clone(), vec!["http://127.0.0.1:1".into()]);
        assert_eq!(
            off.concurrency_limit_for("member:abcd"),
            DEFAULT_MAX_CONCURRENT_PER_KEY
        );
        let on = off.clone().with_member_keys(MemberKeyConfig::default());
        assert_eq!(on.concurrency_limit_for("member:abcd"), 2);
        assert_eq!(
            on.concurrency_limit_for("chatbot-prod"),
            DEFAULT_MAX_CONCURRENT_PER_KEY
        );
        // Never above the proxy-wide limit.
        let tight = on.with_limits(64, 1, 8);
        assert_eq!(tight.concurrency_limit_for("member:abcd"), 1);
    }

    /// End to end: the third concurrent request on a member key is 429.
    #[tokio::test]
    async fn member_key_third_concurrent_request_is_429() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let idp = spawn_fake_idp().await;
        let in_flight = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let upstream = spawn_gated_upstream(in_flight.clone(), gate.clone()).await;
        let dir = tempdir().unwrap();
        let store = PersistentKeyStore::open(dir.path(), TEST_MASTER).unwrap();
        let app = build_local_proxy_router(
            LocalProxyState::new(store, vec![format!("http://{upstream}")]).with_member_keys(
                MemberKeyConfig {
                    quota_rps: 100,
                    ..member_cfg(idp)
                },
            ),
        );
        let key = json_body(app.clone().oneshot(issue(Some("good"))).await.unwrap()).await["key"]
            .as_str()
            .unwrap()
            .to_string();
        let a1 = spawn_chat(&app, &key);
        let a2 = spawn_chat(&app, &key);
        wait_until(|| in_flight.load(Ordering::SeqCst) == 2).await;
        let resp = app.clone().oneshot(chat(&key)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        gate.add_permits(100);
        for h in [a1, a2] {
            assert_eq!(h.await.unwrap(), StatusCode::OK);
        }
    }
}

//! Citrate Inference Gateway — binary entry point.
//!
//! Picks one of two router builds at boot based on `CITRATE_GATEWAY_MODE`:
//!
//! - **`local-proxy`** (WP-5 of 2026-06-04 planset): the lean
//!   `cgk_`-gated OpenAI passthrough that fronts a resident llama-server.
//!   Reads `CITRATE_GATEWAY_UPSTREAM_URL` + `CITRATE_GATEWAY_KEYSTORE_PATH`.
//!   No chain RPC, no x402. Optionally serves `POST /auth/member-key`
//!   (GW-AUTOKEY self-serve keys) when `CITRATE_GATEWAY_MEMBER_KEYS=1`.
//! - **`marketplace`** (default — pre-existing behavior): the on-chain
//!   marketplace gateway with `ModelRegistry` / `InferenceRouter` dispatch.
//!   Reads `CITRATE_GATEWAY_RPC_URL` + contract addresses.
//!
//! Defaulting to the existing marketplace mode keeps `gateway.citrate.ai`
//! unchanged while letting `infer.citrate.ai` flip to the local-proxy
//! build independently. (See PLANSET.md §"Target topology".)
//!
//! ## What this binary does NOT serve (PBA-L3b-I03)
//!
//! Neither mode mounts the paid-request routes. The x402 payment router
//! (`citrate_gateway::build_router_with`, backed by the `x402-axum` crate) and
//! the API-key debit / refund router (`citrate_gateway::build_router_with_auth`)
//! exist in the library and are exercised by tests, but `main` builds only:
//!
//! - marketplace: [`build_router`], i.e. `/health`, `/v1/models`, `/metrics`,
//!   plus the unpaid open-chat pilot routes only under the dev profile on a
//!   loopback bind (FUA-GATEWAY-01); no payment is taken or settled;
//! - local-proxy: `cgk_` bearer keys with request-count metering; no payment.
//!
//! Findings against the x402 and API-key-debit code are therefore latent-code
//! findings, not live exposure, until a release wires those routers here.
//! Wiring them is a product decision and was deliberately left out of the
//! pre-bounty remediation; the bounty scope should say the same.

use std::env;
use std::sync::Arc;

use citrate_gateway::keystore::PersistentKeyStore;
use citrate_gateway::local_proxy::{build_local_proxy_router, LocalProxyState};
use citrate_gateway::member_keys::MemberKeyConfig;
use citrate_gateway::{build_router, GatewayConfig};
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // P-TLS: the post-quantum TLS provider, before any client exists (pq_tls.rs).
    citrate_gateway::pq_tls::install_or_exit("citrate-inference-gateway");
    // Structured logging — JSON in production via LOG_FORMAT=json,
    // pretty otherwise.
    let format = env::var("LOG_FORMAT").unwrap_or_else(|_| "pretty".to_string());
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,citrate_gateway=debug"));
    if format == "json" {
        fmt().with_env_filter(filter).json().init();
    } else {
        fmt().with_env_filter(filter).init();
    }

    let mode = env::var("CITRATE_GATEWAY_MODE").unwrap_or_else(|_| "marketplace".to_string());
    match mode.as_str() {
        "local-proxy" => run_local_proxy().await,
        "marketplace" | "" => run_marketplace().await,
        other => Err(format!(
            "unknown CITRATE_GATEWAY_MODE={other:?}; expected 'local-proxy' or 'marketplace'"
        )
        .into()),
    }
}

async fn run_local_proxy() -> Result<(), Box<dyn std::error::Error>> {
    // Comma-separated list — tried in order on connection / 5xx failure.
    // Mirrors Caddy's `lb_policy first` so cutover preserves the existing
    // "DGX primary, local-CPU fallback" availability profile.
    let upstream_raw = env::var("CITRATE_GATEWAY_UPSTREAM_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8181".to_string());
    let upstreams: Vec<String> = upstream_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if upstreams.is_empty() {
        return Err("CITRATE_GATEWAY_UPSTREAM_URL must list at least one upstream".into());
    }
    // Optional dedicated upstream(s) for /v1/embeddings. The chat upstreams
    // serve a generative model (Gemma) that does not answer the embeddings
    // endpoint; bge-m3 runs on its own llama-server. Unset → embeddings fall
    // back to the chat upstreams (prior behavior).
    let embed_upstreams: Vec<String> = env::var("CITRATE_GATEWAY_EMBED_UPSTREAM_URL")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    // Optional dedicated Whisper backend(s) for POST /v1/audio/transcriptions.
    // These speak the OpenAI transcription shape (whisper.cpp whisper-server /
    // faster-whisper). Unlike embeddings, STT does NOT fall back to the chat
    // upstreams — unset → the STT route returns a clean 503. The upstream
    // subpath defaults to /v1/audio/transcriptions and is overridable via
    // CITRATE_GATEWAY_STT_SUBPATH for backends that only expose /inference.
    let stt_upstreams: Vec<String> = env::var("CITRATE_GATEWAY_STT_URL")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let stt_subpath = env::var("CITRATE_GATEWAY_STT_SUBPATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let keystore_path = env::var("CITRATE_GATEWAY_KEYSTORE_PATH")
        .unwrap_or_else(|_| "/var/lib/citrate-gateway/keystore".to_string());
    // Default to loopback in local-proxy mode — Caddy terminates TLS and
    // forwards in over loopback. Binding 0.0.0.0 would re-expose the open
    // path we're trying to close.
    let listen_addr =
        env::var("CITRATE_GATEWAY_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:9800".to_string());

    // ENCRYPT-S1 / WP-2: encrypted at rest; master key via the keyvault
    // sourcing chain (GATEWAY_STORE_KEY env → key file → generate).
    let (store, key_source): (Arc<PersistentKeyStore>, _) =
        citrate_gateway::keyvault::open_store(&keystore_path)?;
    tracing::info!(key_source = %key_source, "money-store master key sourced");
    // PBA-L3b-003: generation ceiling and concurrency limits.
    let max_tokens = env_number(
        "CITRATE_GATEWAY_MAX_TOKENS",
        citrate_gateway::local_proxy::DEFAULT_MAX_TOKENS,
    )?;
    let max_per_key = env_number(
        "CITRATE_GATEWAY_MAX_CONCURRENT_PER_KEY",
        citrate_gateway::local_proxy::DEFAULT_MAX_CONCURRENT_PER_KEY as u64,
    )? as usize;
    let max_upstream = env_number(
        "CITRATE_GATEWAY_MAX_CONCURRENT_UPSTREAM",
        citrate_gateway::local_proxy::DEFAULT_MAX_CONCURRENT_UPSTREAM as u64,
    )? as usize;
    let mut state = LocalProxyState::new(store, upstreams.clone())
        .with_embed_upstreams(embed_upstreams.clone())
        .with_stt(stt_upstreams.clone(), stt_subpath.clone())
        .with_limits(max_tokens, max_per_key, max_upstream);
    // GW-AUTOKEY: self-serve member keys. Off unless explicitly enabled, so
    // an existing deployment's routes and keys are untouched by this build.
    if env_flag("CITRATE_GATEWAY_MEMBER_KEYS")? {
        let cfg = member_key_config_from_env()?;
        tracing::info!(
            userinfo_url = %cfg.userinfo_url,
            quota_rps = cfg.quota_rps,
            daily_quota = cfg.daily_quota,
            pool_daily = cfg.pool_daily,
            max_concurrent = cfg.max_concurrent,
            trust_forwarded_for = cfg.trust_forwarded_for,
            "member-key issuance enabled (POST /auth/member-key)"
        );
        state = state.with_member_keys(cfg);
    }
    let app = build_local_proxy_router(state);

    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    // SECREM-01 SVC-5 (pre-audit 2026-06-09): same non-loopback warning as
    // marketplace mode — local-proxy enforces cgk_ bearer auth, but a public
    // bind still widens the attack surface beyond the loopback default.
    warn_if_non_loopback(&listener);
    tracing::info!(
        addr = %listener.local_addr()?,
        upstreams = ?upstreams,
        embed_upstreams = ?embed_upstreams,
        stt_upstreams = ?stt_upstreams,
        stt_subpath = %stt_subpath.as_deref().unwrap_or("/v1/audio/transcriptions"),
        keystore = %keystore_path,
        max_tokens,
        max_concurrent_per_key = max_per_key,
        max_concurrent_upstream = max_upstream,
        mode = "local-proxy",
        "gateway listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}

/// A positive integer from the environment, or `default` when unset. A value
/// that does not parse, or is zero, fails the boot rather than silently
/// removing a limit.
fn env_number(name: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    match env::var(name) {
        Err(_) => Ok(default),
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("{name}={raw:?} must be a positive integer").into()),
        },
    }
}

/// GW-AUTOKEY: build the member-key config from `CITRATE_GATEWAY_MEMBER_*`,
/// falling back to [`MemberKeyConfig::default`] per field.
fn member_key_config_from_env() -> Result<MemberKeyConfig, Box<dyn std::error::Error>> {
    let d = MemberKeyConfig::default();
    let text = |name: &str, default: String| {
        env::var(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
    };
    let quota_rps = env_number("CITRATE_GATEWAY_MEMBER_RPS", u64::from(d.quota_rps))?;
    Ok(MemberKeyConfig {
        userinfo_url: text(
            "CITRATE_GATEWAY_MEMBER_USERINFO_URL",
            d.userinfo_url.clone(),
        ),
        quota_rps: u32::try_from(quota_rps)
            .map_err(|_| "CITRATE_GATEWAY_MEMBER_RPS is out of range")?,
        daily_quota: env_number("CITRATE_GATEWAY_MEMBER_DAILY", d.daily_quota)?,
        // 0 is meaningful here (no pool), unlike the per-key limits.
        pool_daily: env_number_or_zero("CITRATE_GATEWAY_MEMBER_DAILY_POOL", d.pool_daily)?,
        max_concurrent: env_number(
            "CITRATE_GATEWAY_MEMBER_MAX_CONCURRENT",
            d.max_concurrent as u64,
        )? as usize,
        base_url: text("CITRATE_GATEWAY_MEMBER_BASE_URL", d.base_url.clone()),
        model: text("CITRATE_GATEWAY_MEMBER_MODEL", d.model.clone()),
        trust_forwarded_for: env_flag("CITRATE_GATEWAY_MEMBER_TRUST_XFF")?,
        ..d
    })
}

/// A boolean switch from the environment: unset/empty/`0`/`false` → off,
/// `1`/`true` → on. Anything else fails the boot rather than guessing.
fn env_flag(name: &str) -> Result<bool, Box<dyn std::error::Error>> {
    match env::var(name) {
        Err(_) => Ok(false),
        Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" | "off" => Ok(false),
            "1" | "true" | "yes" | "on" => Ok(true),
            _ => Err(format!("{name}={raw:?} must be 1/0 or true/false").into()),
        },
    }
}

/// Like [`env_number`] but `0` is allowed (for limits where 0 means "off").
fn env_number_or_zero(name: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    match env::var(name) {
        Err(_) => Ok(default),
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{name}={raw:?} must be a non-negative integer").into()),
    }
}

/// The three contract-address overrides from the process environment, checked against the
/// vendored address book for the environment `citrate_env` names.
fn read_contract_addresses(
    citrate_env: Option<&str>,
) -> Result<
    (
        citrate_gateway::config::ContractAddresses,
        Vec<citrate_gateway::config::AddressOverride>,
    ),
    citrate_gateway::config::AddressOverrideError,
> {
    use citrate_gateway::config::{
        contracts_from_overrides, override_text, ENV_INFERENCE_ROUTER, ENV_MODEL_REGISTRY,
        ENV_PRICING_ORACLE,
    };
    let model_registry = override_text(ENV_MODEL_REGISTRY, env::var_os(ENV_MODEL_REGISTRY))?;
    let pricing_oracle = override_text(ENV_PRICING_ORACLE, env::var_os(ENV_PRICING_ORACLE))?;
    let inference_router = override_text(ENV_INFERENCE_ROUTER, env::var_os(ENV_INFERENCE_ROUTER))?;
    contracts_from_overrides(
        model_registry.as_deref(),
        pricing_oracle.as_deref(),
        inference_router.as_deref(),
        citrate_env,
    )
}

async fn run_marketplace() -> Result<(), Box<dyn std::error::Error>> {
    // Contract addresses: the vendored address book. An override must be a well-formed,
    // non-zero address, and one that is not the book's entry refuses the boot unless
    // CITRATE_ENV names development or test.
    let citrate_env = env::var(citrate_gateway::config::ENV_ENVIRONMENT).ok();
    let (contracts, address_overrides) = read_contract_addresses(citrate_env.as_deref())
        .map_err(|e| {
            tracing::error!(error = %e, "REFUSING TO START: a contract-address override is not usable");
            e
        })?;

    let config = GatewayConfig {
        chain_id: env::var("CITRATE_GATEWAY_CHAIN_ID")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(40204),
        rpc_url: env::var("CITRATE_GATEWAY_RPC_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8545".to_string()),
        // SECREM-01 SVC-5 (pre-audit 2026-06-09): default to loopback.
        // Marketplace mode's only request gate is x402 payment on /v1/*;
        // /models + /healthz are unauthenticated. In production this runs
        // behind Caddy over loopback (see packaging/*.service), so the
        // safe default is 127.0.0.1. Operators who genuinely need a remote
        // bind (e.g. a container) set CITRATE_GATEWAY_LISTEN_ADDR=0.0.0.0:9800
        // explicitly; that path logs a warning below.
        listen_addr: env::var("CITRATE_GATEWAY_LISTEN_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:9800".to_string()),
        contracts,
        // X21: oracle staleness bound in seconds (default 900). env_number
        // refuses 0 and non-integers at boot.
        oracle_staleness_seconds: env_number(
            "CITRATE_GATEWAY_ORACLE_STALENESS_SECONDS",
            citrate_gateway::freshness::DEFAULT_ORACLE_STALENESS_SECONDS,
        )?,
    };

    tracing::info!(
        chain_id = config.chain_id,
        rpc_url = %config.rpc_url,
        listen_addr = %config.listen_addr,
        oracle_staleness_seconds = config.oracle_staleness_seconds,
        mode = "marketplace",
        "citrate-inference-gateway starting"
    );

    if citrate_gateway::config::overrides_allowed(citrate_env.as_deref()) {
        tracing::warn!(
            citrate_env = citrate_env.as_deref().unwrap_or(""),
            overrides_in_effect = address_overrides.len(),
            "contract-address overrides are ALLOWED because CITRATE_ENV names a development or \
             test environment; a production host must not set it to either"
        );
    }
    for o in &address_overrides {
        tracing::warn!(
            variable = o.var,
            address = %o.value,
            book = o.book.as_deref().unwrap_or("none"),
            "contract-address override in effect: this is not the address book's entry"
        );
    }

    if config.contracts.pricing_oracle.is_none() {
        tracing::warn!(
            reason = citrate_gateway::config::PRICING_ORACLE_NOT_ON_NETWORK,
            "no pricing oracle in the address book: every priced request is refused (503) until one exists"
        );
    }

    let listen_addr = config.listen_addr.clone();
    let app = build_router(config).await;
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;

    // FUA-GATEWAY-01 (bind half): when the open-chat dev profile is active
    // (OPEN_CHAT=1 + DEV_MODE=1), the gateway refuses to start on anything
    // but loopback — an unauthenticated, unpaid inference surface must never
    // be remotely reachable, dev profile or not.
    let open_chat_active = citrate_gateway::resolve_open_chat(
        env::var("CITRATE_GATEWAY_OPEN_CHAT").ok().as_deref(),
        env::var("CITRATE_GATEWAY_DEV_MODE").ok().as_deref(),
    ) == citrate_gateway::OpenChatDecision::On;
    if open_chat_active {
        let bound = listener.local_addr()?;
        if !citrate_gateway::open_chat_bind_allowed(&bound) {
            tracing::error!(
                addr = %bound,
                "REFUSING TO START: open-chat dev profile is active on a \
                 non-loopback bind. Bind to 127.0.0.1, or drop \
                 CITRATE_GATEWAY_OPEN_CHAT/CITRATE_GATEWAY_DEV_MODE. (FUA-GATEWAY-01)"
            );
            return Err("open-chat dev profile on non-loopback bind (FUA-GATEWAY-01)".into());
        }
    }

    // SECREM-01 SVC-5 (pre-audit 2026-06-09): warn loudly if the operator
    // intentionally exposed the gateway off loopback. Marketplace mode has
    // no bearer auth (x402 gates /v1/* only; /models + /healthz are open),
    // so a non-loopback bind without a fronting reverse proxy is a public
    // unauthenticated surface.
    warn_if_non_loopback(&listener);

    tracing::info!(addr = %listener.local_addr()?, "gateway listening");
    axum::serve(listener, app).await?;
    Ok(())
}

/// SECREM-01 SVC-5 (pre-audit 2026-06-09): emit a warning when the gateway
/// is bound to a non-loopback address. Loopback binds (127.0.0.0/8, ::1)
/// are silent — that's the safe default and the production topology (Caddy
/// forwards over loopback). A `0.0.0.0` / public bind means the operator
/// opted into a remotely reachable, only-payment-gated surface; surface it.
fn warn_if_non_loopback(listener: &tokio::net::TcpListener) {
    if let Ok(addr) = listener.local_addr() {
        if !addr.ip().is_loopback() {
            tracing::warn!(
                addr = %addr,
                "gateway bound to a NON-LOOPBACK address: this exposes /models \
                 and /healthz unauthenticated and /v1/* behind x402 payment only. \
                 Ensure a fronting reverse proxy / firewall is in place, or set \
                 CITRATE_GATEWAY_LISTEN_ADDR to a loopback address."
            );
        }
    }
}

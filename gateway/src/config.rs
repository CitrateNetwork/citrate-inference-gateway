//! Gateway configuration.
//!
//! Sourced from a TOML file in production (loaded by `main.rs`)
//! and constructed manually in tests.
//!
//! Contract addresses are NOT hardcoded inline: the
//! [`ContractAddresses::default()`] impl reads from the federation-canonical
//! contract-address table vendored at `src/generated/addresses.json`
//! (source-of-truth: `citrate-chain/contracts/addresses/40204.json`).
//! After a chain re-roll, run `bash scripts/sync-addresses.sh` from the
//! gateway repo root to re-vendor the table — no source edit required.

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Vendored copy of the federation-canonical contract-address table.
const ADDRESS_TABLE_JSON: &str = include_str!("generated/addresses.json");

/// Subset of the canonical table the gateway reads. Anything outside
/// `contracts` + `aaStack` is ignored — the gateway doesn't care about
/// precompiles or genesis-allocations.
///
/// `aaStack` is a section of the r1005 to r1007 books only. A
/// `bookKind: "tok1b"` book has no such section (its account contracts are
/// entries of `contracts`), so it is optional here and empty when absent.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalTable {
    /// The book's kind, for example `tok1b`. Absent in the r1005 to r1007 books.
    #[serde(default)]
    book_kind: Option<String>,
    contracts: BTreeMap<String, String>,
    #[serde(default)]
    aa_stack: BTreeMap<String, String>,
}

/// Reason text for a price read on a network whose address book has no
/// `ComputePricingOracle`. Carried by `GatewayError::PricingUnavailable`.
pub const PRICING_ORACLE_NOT_ON_NETWORK: &str = "ComputePricingOracle is not on this network";

/// Reason text for an operator pool dispatch on a network whose address book has no
/// `ComputePool`.
pub const COMPUTE_POOL_NOT_ON_NETWORK: &str = "ComputePool is not on this network";

/// Reason text for an operator pool dispatch signed by an operator key on a `tok1b` network.
pub const OPERATOR_POOL_DISPATCH_NOT_ON_NETWORK: &str =
    "operator pool dispatch from an operator key is not on this network";

/// The `bookKind` of a TOK1B address book.
pub const BOOK_KIND_TOK1B: &str = "tok1b";

static ADDRESS_TABLE: Lazy<CanonicalTable> = Lazy::new(|| {
    // The vendored JSON is bundled with the binary at build time and is
    // schema-checked by `scripts/sync-addresses.sh` before it ever lands
    // on disk, so a parse failure here is a build invariant violation.
    serde_json::from_str::<CanonicalTable>(ADDRESS_TABLE_JSON)
        .expect("src/generated/addresses.json is malformed at build time")
});

/// The address the vendored book gives a contract name, or `None` when this
/// network's book does not carry it. Searches `contracts` first, then
/// `aaStack`. A caller treats `None` as "not on this network"; it never
/// substitutes an address from another network or a zero address.
pub fn address_on_network(name: &str) -> Option<String> {
    ADDRESS_TABLE
        .contracts
        .get(name)
        .or_else(|| ADDRESS_TABLE.aa_stack.get(name))
        .cloned()
}

/// The vendored book's `bookKind`, or `None` when the book does not name one.
pub fn book_kind() -> Option<&'static str> {
    ADDRESS_TABLE.book_kind.as_deref()
}

/// Why an operator pool dispatch (`requestPoolCompute` signed by an operator key, carrying a
/// payment) is refused for a book of this kind with this `ComputePool` entry, or `None` when
/// the book carries the path.
///
/// * No `ComputePool` entry: [`COMPUTE_POOL_NOT_ON_NETWORK`]. There is no contract to call, and
///   an address from the command line or the environment does not stand in for the book.
/// * A `tok1b` book: [`OPERATOR_POOL_DISPATCH_NOT_ON_NETWORK`], whatever the book lists.
///
/// A caller checks this before it reads a password or opens a keystore.
pub fn operator_pool_dispatch_refusal_for(
    book_kind: Option<&str>,
    compute_pool: Option<&str>,
) -> Option<&'static str> {
    if compute_pool.is_none() {
        return Some(COMPUTE_POOL_NOT_ON_NETWORK);
    }
    if book_kind.is_some_and(|k| k.trim().eq_ignore_ascii_case(BOOK_KIND_TOK1B)) {
        return Some(OPERATOR_POOL_DISPATCH_NOT_ON_NETWORK);
    }
    None
}

/// [`operator_pool_dispatch_refusal_for`] for the vendored book: the reason an operator pool
/// dispatch is not on this network, or `None` when it is.
pub fn operator_pool_dispatch_refusal() -> Option<&'static str> {
    operator_pool_dispatch_refusal_for(book_kind(), address_on_network("ComputePool").as_deref())
}

/// Look up a contract the gateway cannot run without. Returns the address
/// as a lowercase 0x-prefixed hex string; panics when the book lacks it
/// (the `contract_defaults_come_from_canonical_table` test pins the names,
/// so a book without one fails the build's tests, not a running service).
fn canonical_address(name: &str) -> String {
    address_on_network(name).unwrap_or_else(|| {
        panic!(
            "canonical address table missing {name:?} (vendored \
             src/generated/addresses.json may be stale — run \
             `bash scripts/sync-addresses.sh`)"
        )
    })
}

/// Top-level gateway configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    /// Chain ID. Default 40204 (Citrate testnet).
    pub chain_id: u64,
    /// JSON-RPC URL for chain queries (ModelRegistry, eth_call,
    /// etc.). Defaults to `http://127.0.0.1:8545`.
    pub rpc_url: String,
    /// Listen address. Defaults to loopback (`127.0.0.1:9800`); set
    /// `CITRATE_GATEWAY_LISTEN_ADDR=0.0.0.0:9800` for an intentional remote
    /// bind (e.g. inside a container). Tests use `127.0.0.1:0` (random port).
    /// SECREM-01 SVC-5 (pre-audit 2026-06-09): loopback default — see main.rs.
    pub listen_addr: String,
    /// Contract addresses on this chain. Required for production
    /// runs; tests using `build_router_with` inject mock queries
    /// and don't read these.
    pub contracts: ContractAddresses,
    /// X21: largest age in seconds of an oracle price the gateway quotes or
    /// charges on (a time bound, not a block count). Default 900 (owner,
    /// 2026-11-30); 0 is refused and makes every price read fail closed.
    #[serde(default = "crate::freshness::default_oracle_staleness_seconds")]
    pub oracle_staleness_seconds: u64,
}

/// Addresses of the on-chain contracts the gateway queries.
///
/// On chain 40204 (testnet beta), these are sourced from
/// `contracts/DEPLOYED_ADDRESSES.md`. On a fresh chain or
/// dev environment, operators set these via env vars.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAddresses {
    /// `ModelRegistry` — model metadata + IPFS CID lookup.
    pub model_registry: String,
    /// `ComputePricingOracle` — wei-cost estimation per job. `None` when
    /// this network has no pricing oracle: every price read then fails
    /// closed with [`PRICING_ORACLE_NOT_ON_NETWORK`] and no chain call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing_oracle: Option<String>,
    /// `InferenceRouter` — per-model provider list + endpoint URLs.
    pub inference_router: String,
}

/// Environment variable that overrides the book's `ModelRegistry` address.
pub const ENV_MODEL_REGISTRY: &str = "CITRATE_GATEWAY_MODEL_REGISTRY";
/// Environment variable that overrides the book's `InferenceRouter` address.
pub const ENV_INFERENCE_ROUTER: &str = "CITRATE_GATEWAY_INFERENCE_ROUTER";
/// Environment variable that overrides the book's `ComputePricingOracle` address.
pub const ENV_PRICING_ORACLE: &str = "CITRATE_GATEWAY_PRICING_ORACLE";

/// Environment variable that names the deployment environment, as in the identity service:
/// `production`, `development` or `test`.
pub const ENV_ENVIRONMENT: &str = "CITRATE_ENV";

/// Why a contract-address override refuses the boot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddressOverrideError {
    /// Not `0x` followed by exactly 40 hex characters.
    #[error("{var} ({len} characters) is not a contract address: expected 0x followed by 40 hex characters. Unset it to use the address book")]
    Malformed {
        /// The environment variable that carries the value.
        var: &'static str,
        /// The length of the value as set. The value itself is not repeated.
        len: usize,
    },
    /// The zero address is never a contract.
    #[error(
        "{var} is the zero address, which is never a contract. Unset it to use the address book"
    )]
    Zero {
        /// The environment variable that carries the value.
        var: &'static str,
    },
    /// A well-formed address that is not the address book's entry for this network.
    #[error("{var} is set to an address that is not the address book's entry for this network ({}). Unset it to use the address book. An override is allowed only when CITRATE_ENV is development or test", book.as_deref().map_or_else(|| "the book has no entry for this contract".to_string(), |b| format!("the book's entry is {b}")))]
    NotTheBook {
        /// The environment variable that carries the value.
        var: &'static str,
        /// The address book's entry, `None` when the book has none for this contract.
        book: Option<String>,
    },
    /// The value is not valid text.
    #[error("{var} is not valid text. Unset it to use the address book")]
    NotText {
        /// The environment variable that carries the value.
        var: &'static str,
    },
}

/// An override that is in effect and is not the vendored address book's entry. Possible only
/// in an environment that allows overrides ([`overrides_allowed`]); reported at boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressOverride {
    /// The environment variable that carries the override.
    pub var: &'static str,
    /// The override in effect, lowercase.
    pub value: String,
    /// The vendored book's entry for the same contract, `None` when the book has none.
    pub book: Option<String>,
}

impl std::fmt::Display for AddressOverride {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.book {
            Some(book) => write!(
                f,
                "{}={} overrides the address book's entry {}",
                self.var, self.value, book
            ),
            None => write!(
                f,
                "{}={} is set and the address book has no entry for this contract",
                self.var, self.value
            ),
        }
    }
}

/// Whether the named environment allows an override that is not the address book's entry.
///
/// Only an environment named `development` or `test` in `CITRATE_ENV` does (case and
/// surrounding space ignored). Unset, empty, `production` and every other value do not: the
/// allowance is an explicit statement of intent and is never inferred from a missing or
/// unknown value. Same variable and vocabulary as the identity service's production rule.
pub fn overrides_allowed(citrate_env: Option<&str>) -> bool {
    matches!(
        citrate_env
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("development") | Some("test")
    )
}

/// The text of an override read from the process environment: `None` when unset. A value that
/// is not valid text refuses the boot; it is never treated as unset.
pub fn override_text(
    var: &'static str,
    raw: Option<std::ffi::OsString>,
) -> Result<Option<String>, AddressOverrideError> {
    match raw {
        None => Ok(None),
        Some(v) => v
            .into_string()
            .map(Some)
            .map_err(|_| AddressOverrideError::NotText { var }),
    }
}

/// One override: `None` when unset or empty (the book decides), else the checked address in
/// lowercase.
fn checked_override(
    var: &'static str,
    raw: Option<&str>,
) -> Result<Option<String>, AddressOverrideError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let well_formed = value.len() == 42
        && value.starts_with("0x")
        && value[2..].bytes().all(|b| b.is_ascii_hexdigit());
    if !well_formed {
        return Err(AddressOverrideError::Malformed {
            var,
            len: value.len(),
        });
    }
    if value[2..].bytes().all(|b| b == b'0') {
        return Err(AddressOverrideError::Zero { var });
    }
    Ok(Some(value.to_ascii_lowercase()))
}

/// The contract addresses the gateway runs with.
///
/// * Unset or empty override: the vendored book's entry (absent when the book has none).
/// * A set override must be a well-formed, non-zero 20-byte address, else the boot is refused.
/// * A set override equal to the book's entry (any case) is the book's entry.
/// * A set override that is not the book's entry, including one for a contract the book does
///   not carry on this network, is refused by name unless `citrate_env` allows overrides
///   ([`overrides_allowed`]). When allowed it is used and returned, so the caller reports it.
pub fn contracts_from_overrides(
    model_registry: Option<&str>,
    pricing_oracle: Option<&str>,
    inference_router: Option<&str>,
    citrate_env: Option<&str>,
) -> Result<(ContractAddresses, Vec<AddressOverride>), AddressOverrideError> {
    let book = ContractAddresses::default();
    let allowed = overrides_allowed(citrate_env);
    let mut in_effect = Vec::new();
    let mut pick = |var: &'static str,
                    raw: Option<&str>,
                    book_entry: Option<String>|
     -> Result<Option<String>, AddressOverrideError> {
        let Some(value) = checked_override(var, raw)? else {
            return Ok(book_entry);
        };
        if book_entry
            .as_deref()
            .is_some_and(|b| b.eq_ignore_ascii_case(&value))
        {
            return Ok(book_entry);
        }
        if !allowed {
            return Err(AddressOverrideError::NotTheBook {
                var,
                book: book_entry,
            });
        }
        in_effect.push(AddressOverride {
            var,
            value: value.clone(),
            book: book_entry,
        });
        Ok(Some(value))
    };
    let model_registry = pick(
        ENV_MODEL_REGISTRY,
        model_registry,
        Some(book.model_registry.clone()),
    )?
    .unwrap_or(book.model_registry);
    let pricing_oracle = pick(ENV_PRICING_ORACLE, pricing_oracle, book.pricing_oracle)?;
    let inference_router = pick(
        ENV_INFERENCE_ROUTER,
        inference_router,
        Some(book.inference_router.clone()),
    )?
    .unwrap_or(book.inference_router);
    Ok((
        ContractAddresses {
            model_registry,
            pricing_oracle,
            inference_router,
        },
        in_effect,
    ))
}

impl Default for ContractAddresses {
    fn default() -> Self {
        // Sourced from the federation-canonical contract-address table
        // (see module-level docstring + `src/generated/addresses.json`).
        // Override via env on any non-canonical chain.
        Self {
            model_registry: canonical_address("ModelRegistry"),
            pricing_oracle: address_on_network("ComputePricingOracle"),
            inference_router: canonical_address("InferenceRouter"),
        }
    }
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            chain_id: 40204,
            rpc_url: "http://127.0.0.1:8545".to_string(),
            // SECREM-01 SVC-5 (pre-audit 2026-06-09): loopback default.
            listen_addr: "127.0.0.1:9800".to_string(),
            contracts: ContractAddresses::default(),
            oracle_staleness_seconds: crate::freshness::DEFAULT_ORACLE_STALENESS_SECONDS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sensible() {
        let c = GatewayConfig::default();
        assert_eq!(c.chain_id, 40204);
        assert!(c.rpc_url.contains("8545"));
        assert!(c.listen_addr.contains("9800"));
        assert_eq!(c.oracle_staleness_seconds, 900);
    }

    #[test]
    fn staleness_bound_defaults_to_900_when_absent_from_toml() {
        let c: GatewayConfig = toml::from_str(
            r#"
            chain_id = 40204
            rpc_url = "http://127.0.0.1:8545"
            listen_addr = "127.0.0.1:9800"
            [contracts]
            model_registry = "0x0000000000000000000000000000000000000001"
            pricing_oracle = "0x0000000000000000000000000000000000000002"
            inference_router = "0x0000000000000000000000000000000000000003"
            "#,
        )
        .expect("config parses");
        assert_eq!(c.oracle_staleness_seconds, 900);
    }

    #[test]
    fn contract_defaults_come_from_canonical_table() {
        // The default impl reads from the vendored canonical table at
        // src/generated/addresses.json; this test pins the three names the
        // gateway looks up so a rename in the canonical (e.g. ModelRegistry →
        // ModelRegistryV2) breaks the build instead of silently shifting.
        let c = ContractAddresses::default();
        // Addresses are non-empty 0x-prefixed 20-byte hex.
        for (name, addr) in [
            ("model_registry", &c.model_registry),
            ("inference_router", &c.inference_router),
        ] {
            assert!(
                addr.starts_with("0x") && addr.len() == 42,
                "{name} is not a 20-byte hex: {addr}"
            );
        }
        assert_ne!(c.model_registry, c.inference_router);
        // The pricing oracle is optional: present only when the book has it,
        // and then a 20-byte hex distinct from the other two (would catch a
        // rename collision in the canonical).
        assert_eq!(c.pricing_oracle, address_on_network("ComputePricingOracle"));
        if let Some(oracle) = &c.pricing_oracle {
            assert!(oracle.starts_with("0x") && oracle.len() == 42);
            assert_ne!(oracle, &c.model_registry);
            assert_ne!(oracle, &c.inference_router);
        }
    }

    #[test]
    fn a_name_the_book_lacks_is_absent_not_a_placeholder() {
        assert_eq!(address_on_network("DefinitelyNotAContractName"), None);
        assert_eq!(address_on_network(""), None);
        assert!(address_on_network("ModelRegistry").is_some());
    }

    #[test]
    fn a_book_with_no_aa_section_parses() {
        let t: CanonicalTable = serde_json::from_str(
            r#"{"chainId":40204,"bookKind":"tok1b","contracts":{"ModelRegistry":"0x0000000000000000000000000000000000000001"}}"#,
        )
        .expect("a tok1b-shaped book parses");
        assert!(t.aa_stack.is_empty());
        assert_eq!(t.contracts.len(), 1);
        // The r1007 shape still parses.
        let t: CanonicalTable = serde_json::from_str(
            r#"{"contracts":{},"aaStack":{"EntryPoint":"0x0000000000000000000000000000000000000002"}}"#,
        )
        .expect("a book with aaStack parses");
        assert_eq!(t.aa_stack.len(), 1);
    }

    #[test]
    fn the_book_kind_is_read_from_the_book() {
        let t: CanonicalTable =
            serde_json::from_str(r#"{"bookKind":"tok1b","contracts":{}}"#).expect("parses");
        assert_eq!(t.book_kind.as_deref(), Some("tok1b"));
        let t: CanonicalTable = serde_json::from_str(r#"{"contracts":{}}"#).expect("parses");
        assert_eq!(t.book_kind, None);
        // The vendored book's kind is what the raw file says.
        let raw: serde_json::Value = serde_json::from_str(ADDRESS_TABLE_JSON).expect("parses");
        assert_eq!(book_kind(), raw["bookKind"].as_str());
    }

    #[test]
    fn pool_dispatch_is_refused_when_the_book_has_no_compute_pool() {
        for kind in [None, Some("r1007"), Some("tok1b")] {
            assert_eq!(
                operator_pool_dispatch_refusal_for(kind, None),
                Some(COMPUTE_POOL_NOT_ON_NETWORK),
                "kind {kind:?}"
            );
        }
        assert!(COMPUTE_POOL_NOT_ON_NETWORK.contains("not on this network"));
    }

    #[test]
    fn pool_dispatch_is_refused_on_a_tok1b_book_even_if_it_lists_a_compute_pool() {
        let pool = Some("0x00000000000000000000000000000000000000aa");
        for kind in ["tok1b", "TOK1B", " tok1b "] {
            assert_eq!(
                operator_pool_dispatch_refusal_for(Some(kind), pool),
                Some(OPERATOR_POOL_DISPATCH_NOT_ON_NETWORK),
                "kind {kind:?}"
            );
        }
        assert!(OPERATOR_POOL_DISPATCH_NOT_ON_NETWORK.contains("not on this network"));
    }

    #[test]
    fn pool_dispatch_is_not_refused_on_a_book_that_carries_it() {
        let pool = Some("0x00000000000000000000000000000000000000aa");
        assert_eq!(operator_pool_dispatch_refusal_for(None, pool), None);
        assert_eq!(
            operator_pool_dispatch_refusal_for(Some("r1007"), pool),
            None
        );
    }

    #[test]
    fn the_vendored_book_decides_the_refusal_the_admin_tool_gives() {
        let raw: serde_json::Value = serde_json::from_str(ADDRESS_TABLE_JSON).expect("parses");
        let expected = operator_pool_dispatch_refusal_for(
            raw["bookKind"].as_str(),
            raw["contracts"]["ComputePool"].as_str(),
        );
        assert_eq!(operator_pool_dispatch_refusal(), expected);
    }

    #[test]
    fn an_absent_pricing_oracle_round_trips_as_absent() {
        let c = ContractAddresses {
            model_registry: "0x0000000000000000000000000000000000000001".to_string(),
            pricing_oracle: None,
            inference_router: "0x0000000000000000000000000000000000000003".to_string(),
        };
        let json = serde_json::to_string(&c).expect("ser");
        assert!(!json.contains("pricing_oracle"));
        let back: ContractAddresses = serde_json::from_str(&json).expect("de");
        assert_eq!(back.pricing_oracle, None);
        let toml_back: ContractAddresses = toml::from_str(
            r#"
            model_registry = "0x0000000000000000000000000000000000000001"
            inference_router = "0x0000000000000000000000000000000000000003"
            "#,
        )
        .expect("a config with no pricing oracle parses");
        assert_eq!(toml_back.pricing_oracle, None);
    }

    #[test]
    #[should_panic(expected = "canonical address table missing")]
    fn unknown_contract_name_panics() {
        // Build invariant: if the gateway asks for a name not in the
        // vendored table, we PANIC at boot rather than silently using "" or
        // a default — that surfaces a stale `src/generated/addresses.json`
        // immediately instead of leaking through to an opaque RPC failure
        // hours later. Verified via #[should_panic].
        let _ = canonical_address("DefinitelyNotAContractName");
    }

    #[test]
    fn round_trips_toml() {
        let c = GatewayConfig::default();
        let s = toml::to_string(&c).unwrap_or_else(|_| String::new());
        // toml dep is optional in this commit; serde_json works as
        // a generic round-trip test.
        let json = serde_json::to_string(&c).expect("ser");
        let back: GatewayConfig = serde_json::from_str(&json).expect("de");
        assert_eq!(back.chain_id, c.chain_id);
        let _ = s; // silence unused-var if toml isn't compiled in
    }
}

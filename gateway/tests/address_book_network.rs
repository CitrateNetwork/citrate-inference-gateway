//! The vendored address book (`gateway/src/generated/addresses.json`) is the live chain 40204
//! network's book, and the gateway's contract defaults load from it without a panic.
//!
//! Data source: the vendored book, a normalized copy of citrate-chain
//! `contracts/addresses/40204.json` written by `scripts/sync-addresses.sh`.

use citrate_gateway::config::ContractAddresses;

const BOOK: &str = include_str!("../src/generated/addresses.json");

fn book() -> serde_json::Value {
    serde_json::from_str(BOOK).expect("vendored book parses")
}

#[test]
fn vendored_book_names_its_network() {
    let b = book();
    assert_eq!(b["chainId"].as_u64(), Some(40204));
    let genesis = b["genesisHash"].as_str().expect("genesisHash");
    assert_eq!(genesis.len(), 66);
    assert!(genesis.starts_with("0x"));
    assert_ne!(b["placeholder"].as_bool(), Some(true));
}

#[test]
fn contract_defaults_load_from_a_book_with_no_aa_section() {
    // A `bookKind: "tok1b"` book has no `aaStack` section. Loading the defaults must not panic.
    let b = book();
    if b["bookKind"].as_str() == Some("tok1b") {
        assert!(b.get("aaStack").is_none());
    }
    let c = ContractAddresses::default();
    assert_eq!(
        Some(c.model_registry.as_str()),
        b["contracts"]["ModelRegistry"].as_str()
    );
    assert_eq!(
        Some(c.inference_router.as_str()),
        b["contracts"]["InferenceRouter"].as_str()
    );
}

#[test]
fn a_contract_the_book_lacks_has_no_default_address() {
    // The pricing oracle default is the book's entry or nothing: never an address from
    // another network, never a zero address.
    let b = book();
    let c = ContractAddresses::default();
    assert_eq!(
        c.pricing_oracle.as_deref(),
        b["contracts"]["ComputePricingOracle"].as_str()
    );
    assert_eq!(
        citrate_gateway::config::address_on_network("ComputePricingOracle").as_deref(),
        b["contracts"]["ComputePricingOracle"].as_str()
    );
}

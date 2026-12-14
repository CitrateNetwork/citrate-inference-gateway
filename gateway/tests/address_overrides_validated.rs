//! The three contract-address overrides (`CITRATE_GATEWAY_MODEL_REGISTRY`,
//! `CITRATE_GATEWAY_INFERENCE_ROUTER`, `CITRATE_GATEWAY_PRICING_ORACLE`) are checked before the
//! gateway starts: a set value is a well-formed, non-zero 20-byte address or the boot is refused
//! by name, and an override that differs from the vendored address book is reported, never
//! preferred silently.
//!
//! Data source: the vendored book (`gateway/src/generated/addresses.json`) through
//! `ContractAddresses::default()`. The override values below are synthetic test inputs.

use citrate_gateway::config::{
    contracts_from_overrides, AddressOverrideError, ContractAddresses, ENV_INFERENCE_ROUTER,
    ENV_MODEL_REGISTRY, ENV_PRICING_ORACLE,
};

const OTHER_A: &str = "0x00000000000000000000000000000000000000a1";
const OTHER_B: &str = "0x00000000000000000000000000000000000000B2";
const ZERO: &str = "0x0000000000000000000000000000000000000000";

#[test]
fn the_variable_names_are_the_documented_ones() {
    assert_eq!(ENV_MODEL_REGISTRY, "CITRATE_GATEWAY_MODEL_REGISTRY");
    assert_eq!(ENV_INFERENCE_ROUTER, "CITRATE_GATEWAY_INFERENCE_ROUTER");
    assert_eq!(ENV_PRICING_ORACLE, "CITRATE_GATEWAY_PRICING_ORACLE");
}

#[test]
fn unset_and_empty_values_mean_the_book() {
    let book = ContractAddresses::default();
    for (mr, po, ir) in [(None, None, None), (Some(""), Some("  "), Some(""))] {
        let (c, notices) = contracts_from_overrides(mr, po, ir).expect("the book loads");
        assert_eq!(c.model_registry, book.model_registry);
        assert_eq!(c.inference_router, book.inference_router);
        assert_eq!(c.pricing_oracle, book.pricing_oracle);
        assert!(notices.is_empty(), "nothing overridden, nothing to report");
    }
}

#[test]
fn a_malformed_value_refuses_the_boot_and_names_the_variable() {
    let bad = [
        "0x12",
        "not-an-address",
        "00000000000000000000000000000000000000a1",
        "0x00000000000000000000000000000000000000zz",
        "0x00000000000000000000000000000000000000a1ff",
    ];
    for value in bad {
        let err = contracts_from_overrides(Some(value), None, None).expect_err(value);
        assert!(
            matches!(err, AddressOverrideError::Malformed { .. }),
            "{err}"
        );
        assert!(err.to_string().contains(ENV_MODEL_REGISTRY), "{err}");
        let err = contracts_from_overrides(None, Some(value), None).expect_err(value);
        assert!(err.to_string().contains(ENV_PRICING_ORACLE), "{err}");
        let err = contracts_from_overrides(None, None, Some(value)).expect_err(value);
        assert!(err.to_string().contains(ENV_INFERENCE_ROUTER), "{err}");
    }
}

#[test]
fn the_zero_address_refuses_the_boot() {
    for (mr, po, ir, var) in [
        (Some(ZERO), None, None, ENV_MODEL_REGISTRY),
        (None, Some(ZERO), None, ENV_PRICING_ORACLE),
        (None, None, Some(ZERO), ENV_INFERENCE_ROUTER),
    ] {
        let err = contracts_from_overrides(mr, po, ir).expect_err("zero address");
        assert_eq!(err, AddressOverrideError::Zero { var });
        assert!(err.to_string().contains(var), "{err}");
    }
}

#[test]
fn an_override_that_differs_from_the_book_is_used_and_reported() {
    let book = ContractAddresses::default();
    let (c, notices) =
        contracts_from_overrides(Some(OTHER_A), Some(OTHER_B), None).expect("well formed");
    assert_eq!(c.model_registry, OTHER_A);
    // Normalized to lowercase, like the book's entries.
    assert_eq!(
        c.pricing_oracle.as_deref(),
        Some(OTHER_B.to_lowercase().as_str())
    );
    assert_eq!(c.inference_router, book.inference_router);

    assert_eq!(notices.len(), 2);
    let mr = notices
        .iter()
        .find(|n| n.var == ENV_MODEL_REGISTRY)
        .expect("registry notice");
    assert_eq!(mr.value, OTHER_A);
    assert_eq!(mr.book.as_deref(), Some(book.model_registry.as_str()));
    let po = notices
        .iter()
        .find(|n| n.var == ENV_PRICING_ORACLE)
        .expect("oracle notice");
    assert_eq!(
        po.book, book.pricing_oracle,
        "the book's entry, absent when it has none"
    );
    let text = mr.to_string();
    assert!(
        text.contains(ENV_MODEL_REGISTRY) && text.contains(OTHER_A),
        "{text}"
    );
    assert!(text.contains(&book.model_registry), "{text}");
}

#[test]
fn an_override_equal_to_the_book_is_not_reported() {
    let book = ContractAddresses::default();
    let upper = format!("0x{}", book.model_registry[2..].to_uppercase());
    let (c, notices) =
        contracts_from_overrides(Some(&upper), None, Some(&book.inference_router)).expect("ok");
    assert_eq!(c.model_registry, book.model_registry);
    assert!(notices.is_empty());
}

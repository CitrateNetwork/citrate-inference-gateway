//! The three contract-address overrides (`CITRATE_GATEWAY_MODEL_REGISTRY`,
//! `CITRATE_GATEWAY_INFERENCE_ROUTER`, `CITRATE_GATEWAY_PRICING_ORACLE`) are checked before the
//! gateway starts.
//!
//! * A set value is a well-formed, non-zero 20-byte address, or the boot is refused by name.
//! * A value that is not the vendored address book's entry is refused by name, unless the
//!   deployment environment is named `development` or `test` in `CITRATE_ENV`. The allowance is
//!   never inferred from a missing or unknown value.
//! * A contract the book does not carry on this network (the pricing oracle) has no book entry
//!   to equal, so any value for it is refused outside `development` and `test`.
//!
//! Data source: the vendored book (`gateway/src/generated/addresses.json`) through
//! `ContractAddresses::default()`. The override values below are synthetic test inputs.

use citrate_gateway::config::{
    contracts_from_overrides, overrides_allowed, AddressOverrideError, ContractAddresses,
    ENV_ENVIRONMENT, ENV_INFERENCE_ROUTER, ENV_MODEL_REGISTRY, ENV_PRICING_ORACLE,
};

const OTHER_A: &str = "0x00000000000000000000000000000000000000a1";
const OTHER_B: &str = "0x00000000000000000000000000000000000000B2";
const ZERO: &str = "0x0000000000000000000000000000000000000000";

/// Every environment value that does not allow an override.
const NOT_ALLOWING: [Option<&str>; 8] = [
    None,
    Some(""),
    Some("production"),
    Some("prod"),
    Some("staging"),
    Some("dev"),
    Some("1"),
    Some("true"),
];
const ALLOWING: [&str; 4] = ["development", "test", " Development ", "TEST"];

#[test]
fn the_variable_names_are_the_documented_ones() {
    assert_eq!(ENV_MODEL_REGISTRY, "CITRATE_GATEWAY_MODEL_REGISTRY");
    assert_eq!(ENV_INFERENCE_ROUTER, "CITRATE_GATEWAY_INFERENCE_ROUTER");
    assert_eq!(ENV_PRICING_ORACLE, "CITRATE_GATEWAY_PRICING_ORACLE");
    assert_eq!(ENV_ENVIRONMENT, "CITRATE_ENV");
}

#[test]
fn only_a_named_development_or_test_environment_allows_overrides() {
    for env in NOT_ALLOWING {
        assert!(!overrides_allowed(env), "{env:?} must not allow overrides");
    }
    for env in ALLOWING {
        assert!(overrides_allowed(Some(env)), "{env:?} allows overrides");
    }
}

#[test]
fn unset_and_empty_values_mean_the_book_in_every_environment() {
    let book = ContractAddresses::default();
    for env in NOT_ALLOWING.into_iter().chain(ALLOWING.map(Some)) {
        for (mr, po, ir) in [(None, None, None), (Some(""), Some("  "), Some(""))] {
            let (c, in_effect) = contracts_from_overrides(mr, po, ir, env).expect("the book loads");
            assert_eq!(c.model_registry, book.model_registry);
            assert_eq!(c.inference_router, book.inference_router);
            assert_eq!(c.pricing_oracle, book.pricing_oracle);
            assert!(
                in_effect.is_empty(),
                "nothing overridden, nothing to report"
            );
        }
    }
}

#[test]
fn a_malformed_value_refuses_the_boot_names_the_variable_and_does_not_repeat_the_value() {
    let bad = [
        "0x12",
        "not-an-address",
        "00000000000000000000000000000000000000a1",
        "0X00000000000000000000000000000000000000a1",
        "0x00000000000000000000000000000000000000zz",
        "0x00000000000000000000000000000000000000a1ff",
    ];
    for env in [None, Some("production"), Some("development")] {
        for value in bad {
            for (mr, po, ir, var) in [
                (Some(value), None, None, ENV_MODEL_REGISTRY),
                (None, Some(value), None, ENV_PRICING_ORACLE),
                (None, None, Some(value), ENV_INFERENCE_ROUTER),
            ] {
                let err = contracts_from_overrides(mr, po, ir, env).expect_err(value);
                assert_eq!(
                    err,
                    AddressOverrideError::Malformed {
                        var,
                        len: value.len()
                    }
                );
                let text = err.to_string();
                assert!(text.contains(var), "{text}");
                assert!(!text.contains(value), "the value is not repeated: {text}");
            }
        }
    }
}

#[test]
fn the_zero_address_refuses_the_boot_in_every_environment() {
    for env in [None, Some("production"), Some("development"), Some("test")] {
        for (mr, po, ir, var) in [
            (Some(ZERO), None, None, ENV_MODEL_REGISTRY),
            (None, Some(ZERO), None, ENV_PRICING_ORACLE),
            (None, None, Some(ZERO), ENV_INFERENCE_ROUTER),
        ] {
            let err = contracts_from_overrides(mr, po, ir, env).expect_err("zero address");
            assert_eq!(err, AddressOverrideError::Zero { var });
            assert!(err.to_string().contains(var), "{err}");
        }
    }
}

#[test]
fn an_override_that_is_not_the_books_entry_refuses_the_boot_by_name() {
    let book = ContractAddresses::default();
    for env in NOT_ALLOWING {
        for (mr, ir, var, entry) in [
            (
                Some(OTHER_A),
                None,
                ENV_MODEL_REGISTRY,
                &book.model_registry,
            ),
            (
                None,
                Some(OTHER_A),
                ENV_INFERENCE_ROUTER,
                &book.inference_router,
            ),
        ] {
            let err = contracts_from_overrides(mr, None, ir, env).expect_err("not the book");
            assert_eq!(
                err,
                AddressOverrideError::NotTheBook {
                    var,
                    book: Some(entry.clone())
                },
                "environment {env:?}"
            );
            let text = err.to_string();
            assert!(text.contains(var), "{text}");
            assert!(
                text.contains(ENV_ENVIRONMENT),
                "says how it is allowed: {text}"
            );
            assert!(!text.contains(OTHER_A), "the value is not repeated: {text}");
        }
    }
}

#[test]
fn an_override_for_a_contract_the_book_lacks_is_refused_outside_development_and_test() {
    // The live network's book has no pricing oracle. A value for it cannot equal a book entry,
    // so it is refused unless the environment allows overrides. On a book that does carry an
    // oracle the same value is refused as "not the book's entry".
    let book = ContractAddresses::default();
    for env in NOT_ALLOWING {
        let err = contracts_from_overrides(None, Some(OTHER_B), None, env).expect_err("oracle");
        assert_eq!(
            err,
            AddressOverrideError::NotTheBook {
                var: ENV_PRICING_ORACLE,
                book: book.pricing_oracle.clone()
            },
            "environment {env:?}"
        );
        if book.pricing_oracle.is_none() {
            assert!(err.to_string().contains("no entry"), "{err}");
        }
    }
}

#[test]
fn a_development_or_test_environment_uses_the_override_and_reports_it() {
    let book = ContractAddresses::default();
    for env in ALLOWING {
        let (c, in_effect) =
            contracts_from_overrides(Some(OTHER_A), Some(OTHER_B), None, Some(env))
                .expect("allowed");
        assert_eq!(c.model_registry, OTHER_A);
        // Normalized to lowercase, like the book's entries.
        assert_eq!(
            c.pricing_oracle.as_deref(),
            Some(OTHER_B.to_lowercase().as_str())
        );
        assert_eq!(c.inference_router, book.inference_router);

        assert_eq!(in_effect.len(), 2);
        let mr = in_effect
            .iter()
            .find(|n| n.var == ENV_MODEL_REGISTRY)
            .expect("registry override");
        assert_eq!(mr.value, OTHER_A);
        assert_eq!(mr.book.as_deref(), Some(book.model_registry.as_str()));
        let po = in_effect
            .iter()
            .find(|n| n.var == ENV_PRICING_ORACLE)
            .expect("oracle override");
        assert_eq!(po.book, book.pricing_oracle);
        let text = mr.to_string();
        assert!(
            text.contains(ENV_MODEL_REGISTRY) && text.contains(OTHER_A),
            "{text}"
        );
        assert!(text.contains(&book.model_registry), "{text}");
    }
}

#[test]
fn an_override_equal_to_the_book_is_accepted_everywhere_and_not_reported() {
    let book = ContractAddresses::default();
    let upper = format!("0x{}", book.model_registry[2..].to_uppercase());
    for env in NOT_ALLOWING.into_iter().chain(ALLOWING.map(Some)) {
        let (c, in_effect) =
            contracts_from_overrides(Some(&upper), None, Some(&book.inference_router), env)
                .expect("equal to the book");
        assert_eq!(c.model_registry, book.model_registry);
        assert!(in_effect.is_empty());
    }
}

#[test]
fn a_value_that_is_not_valid_text_refuses_the_boot() {
    use citrate_gateway::config::override_text;
    use std::ffi::OsString;
    assert_eq!(override_text(ENV_MODEL_REGISTRY, None), Ok(None));
    assert_eq!(
        override_text(ENV_MODEL_REGISTRY, Some(OsString::from(OTHER_A))),
        Ok(Some(OTHER_A.to_string()))
    );
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let not_text = OsString::from_vec(vec![0x30, 0x78, 0xff, 0xfe]);
        assert_eq!(
            override_text(ENV_PRICING_ORACLE, Some(not_text)),
            Err(AddressOverrideError::NotText {
                var: ENV_PRICING_ORACLE
            })
        );
    }
}

//! `citrate-gateway-admin operator-dispatch` on a network where pool dispatch is not available.
//!
//! When the vendored address book has no `ComputePool`, or the book is a `tok1b` book, the
//! command refuses by name ("not on this network") before it reads a password, opens the
//! operator keystore, signs or dials the RPC endpoint. `--pool`, `CITRATE_GATEWAY_COMPUTE_POOL`
//! and `CITRATE_ENV` do not lift the refusal. `operator-keygen` does not tell the operator to
//! fund the printed address on such a network.
//!
//! Data source: the vendored book (`gateway/src/generated/addresses.json`), the same file the
//! binary compiles in. These tests run the built admin binary; nothing is sent anywhere (the
//! RPC URL is a closed loopback port).

use std::path::Path;
use std::process::{Command, Output};

const BOOK: &str = include_str!("../src/generated/addresses.json");
const ADMIN: &str = env!("CARGO_BIN_EXE_citrate-gateway-admin");
/// A closed loopback port: a dial fails at once and reaches nothing.
const CLOSED_RPC: &str = "http://127.0.0.1:1";
const SOME_POOL: &str = "0x00000000000000000000000000000000000000aa";

/// Whether the vendored book is one on which operator pool dispatch is refused.
fn dispatch_refused_on_this_book() -> bool {
    let b: serde_json::Value = serde_json::from_str(BOOK).expect("vendored book parses");
    b["bookKind"].as_str() == Some("tok1b") || b["contracts"]["ComputePool"].as_str().is_none()
}

/// The admin binary with every variable it reads removed, so the host environment cannot
/// supply a pool, a keystore or a password.
fn admin() -> Command {
    let mut c = Command::new(ADMIN);
    for var in [
        "CITRATE_GATEWAY_RPC_URL",
        "CITRATE_GATEWAY_CHAIN_ID",
        "CITRATE_GATEWAY_COMPUTE_POOL",
        "CITRATE_GATEWAY_OPERATOR_KEYSTORE",
        "CITRATE_GATEWAY_OPERATOR_KEYSTORE_PASSWORD",
        "CITRATE_GATEWAY_KEYSTORE_PATH",
        "CITRATE_ENV",
    ] {
        c.env_remove(var);
    }
    c
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn dispatch(keystore: &Path, password_args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut c = admin();
    c.args([
        "operator-dispatch",
        "--rpc",
        CLOSED_RPC,
        "--pool",
        SOME_POOL,
    ])
    .arg("--keystore")
    .arg(keystore)
    .args(password_args)
    .args(["--pool-id", "1"]);
    for (k, v) in extra_env {
        c.env(k, v);
    }
    c.output().expect("run citrate-gateway-admin")
}

/// Assert the named refusal: non-zero exit, the reason on stderr, nothing on stdout, and no
/// sign that a password or keystore was read or that a dispatch was attempted.
fn assert_named_refusal(out: &Output) {
    let stderr = text(&out.stderr);
    assert!(
        !out.status.success(),
        "the command must not succeed: {stderr}"
    );
    assert!(
        stderr.contains("not on this network"),
        "stderr must name the reason: {stderr}"
    );
    assert!(
        stderr.contains("ComputePool") || stderr.contains("pool dispatch"),
        "stderr must name what is not on this network: {stderr}"
    );
    for forbidden in [
        "password-file",
        "provide --password",
        "error loading keystore",
        "operator: 0x",
        "dispatch:",
        "dispatch failed",
    ] {
        assert!(
            !stderr.contains(forbidden),
            "the refusal must come before {forbidden:?}: {stderr}"
        );
    }
    assert!(
        out.stdout.is_empty(),
        "nothing is printed on stdout: {}",
        text(&out.stdout)
    );
}

#[test]
fn dispatch_refuses_by_name_before_reading_a_password_or_keystore() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = dir.path().join("absent.keystore.json");
    let password_file = dir.path().join("absent.password");
    let out = dispatch(
        &keystore,
        &["--password-file", password_file.to_str().expect("utf-8")],
        &[],
    );
    if dispatch_refused_on_this_book() {
        assert_named_refusal(&out);
    } else {
        // A book that carries pool dispatch: the command goes on to read the password file.
        assert!(text(&out.stderr).contains("password-file"));
    }
}

#[test]
fn dispatch_refuses_without_any_password_argument() {
    // With no password given the old answer was "provide --password or --password-file",
    // which sends the operator to fetch key material for a call this network does not accept.
    let dir = tempfile::tempdir().expect("tempdir");
    let out = dispatch(&dir.path().join("absent.keystore.json"), &[], &[]);
    if dispatch_refused_on_this_book() {
        assert_named_refusal(&out);
    } else {
        assert!(text(&out.stderr).contains("provide --password"));
    }
}

#[test]
fn dispatch_with_a_usable_keystore_does_not_open_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = dir.path().join("operator.keystore.json");
    let made = admin()
        .args(["operator-keygen", "--password", "test-only-password"])
        .arg("--out")
        .arg(&keystore)
        .output()
        .expect("run operator-keygen");
    assert!(
        made.status.success(),
        "keygen failed: {}",
        text(&made.stderr)
    );
    assert!(keystore.exists());

    let out = dispatch(&keystore, &["--password", "test-only-password"], &[]);
    if dispatch_refused_on_this_book() {
        // Before the refusal existed the command printed "operator: 0x…" (the keystore was
        // decrypted) and then tried to dispatch.
        assert_named_refusal(&out);
    } else {
        assert!(text(&out.stderr).contains("operator: 0x"));
    }
}

#[test]
fn a_pool_override_or_a_development_environment_does_not_lift_the_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = dir.path().join("absent.keystore.json");
    for env in [
        vec![("CITRATE_GATEWAY_COMPUTE_POOL", SOME_POOL)],
        vec![("CITRATE_ENV", "development")],
        vec![
            ("CITRATE_ENV", "test"),
            ("CITRATE_GATEWAY_COMPUTE_POOL", SOME_POOL),
            (
                "CITRATE_GATEWAY_OPERATOR_KEYSTORE_PASSWORD",
                "test-only-password",
            ),
        ],
    ] {
        let out = dispatch(&keystore, &[], &env);
        if dispatch_refused_on_this_book() {
            assert_named_refusal(&out);
        }
    }
}

#[test]
fn keygen_does_not_say_to_fund_the_address_where_dispatch_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keystore = dir.path().join("operator.keystore.json");
    let out = admin()
        .args(["operator-keygen", "--password", "test-only-password"])
        .arg("--out")
        .arg(&keystore)
        .output()
        .expect("run operator-keygen");
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "keygen failed: {stderr}");
    // The address is still printed on stdout, one line.
    let stdout = text(&out.stdout);
    assert!(stdout.trim().starts_with("0x") && stdout.trim().len() == 42);
    if dispatch_refused_on_this_book() {
        assert!(
            !stderr.contains("fund this"),
            "keygen must not say to fund the address: {stderr}"
        );
        assert!(
            stderr.contains("not on this network"),
            "keygen must say funding is not on this network: {stderr}"
        );
    } else {
        assert!(stderr.contains("fund this"));
    }
}

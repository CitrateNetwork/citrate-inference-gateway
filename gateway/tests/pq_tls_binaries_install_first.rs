//! Every gateway binary that can open an outbound TLS connection installs the
//! post-quantum provider as the first statement of `main`, before any client exists. A new binary
//! that dials out joins this list.
use std::path::{Path, PathBuf};

const MAINS: &[(&str, &str)] = &[
    ("src/main.rs", "citrate-inference-gateway"),
    ("src/bin/citrate-gateway-admin.rs", "citrate-gateway-admin"),
];

/// The first code line inside `fn main`.
fn first_statement(src: &str) -> Option<String> {
    let start = src.find("fn main(")?;
    let body = &src[start..];
    let open = body.find('{')?;
    body[open + 1..]
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("//"))
        .map(str::to_string)
}

#[test]
fn every_dialing_binary_installs_the_provider_first() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (file, program) in MAINS {
        let src = std::fs::read_to_string(root.join(file)).expect(file);
        let first = first_statement(&src).unwrap_or_default();
        assert_eq!(
            first,
            format!("citrate_gateway::pq_tls::install_or_exit(\"{program}\");"),
            "{file}: the first statement of main must install the post-quantum TLS provider"
        );
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read_dir").flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// citrate-wallet-core turns on reqwest's default features, so a plain `reqwest::Client::new()` or
/// `reqwest::Client::builder()` here selects native-tls (the host OpenSSL, classical on the
/// deploy hosts). Every client starts from `pq_tls::client_builder` (rustls backend); x402-axum,
/// which cannot depend on the gateway, selects `use_rustls_tls` at its one construction.
#[test]
fn every_http_client_uses_the_rustls_backend() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&manifest.join("src"), &mut files);
    rust_files(&manifest.join("../crates/x402-axum/src"), &mut files);
    let mut bad = Vec::new();
    for f in files {
        if f.ends_with("pq_tls.rs") {
            continue;
        }
        let src = std::fs::read_to_string(&f).expect("read");
        for (i, line) in src.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let plain_new = code.contains("reqwest::Client::new()");
            let plain_builder =
                code.contains("reqwest::Client::builder()") && !code.contains(".use_rustls_tls()");
            if plain_new || plain_builder {
                bad.push(format!("{}:{}: {}", f.display(), i + 1, code));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "HTTP clients outside the rustls backend:\n{}",
        bad.join("\n")
    );
}

//! With the provider installed (as both gateway binaries' `main` do first), reqwest negotiates the
//! hybrid post-quantum group X25519MLKEM768, still reaches a classical-only server over X25519
//! (ADR X-TLS-FALLBACK), and never speaks TLS 1.2.
mod pq_tls_common;

use pq_tls_common::*;
use rustls::{NamedGroup, ProtocolVersion};

fn installed() {
    citrate_gateway::pq_tls::install().expect("no foreign provider in this test binary");
}

#[test]
fn reqwest_negotiates_x25519mlkem768_with_a_hybrid_only_server() {
    installed();
    let (port, cert, seen) = serve_once(vec![hybrid()], TLS13_ONLY);
    assert_eq!(reqwest_get(port, &cert).as_deref(), Ok("ok"));
    let s = seen.recv().expect("server saw the connection");
    assert!(s.completed);
    assert_eq!(s.group, Some(NamedGroup::X25519MLKEM768), "{s:?}");
    assert_eq!(s.version, Some(ProtocolVersion::TLSv1_3));
}

#[test]
fn reqwest_prefers_hybrid_when_the_server_offers_both() {
    installed();
    let (port, cert, seen) = serve_once(vec![hybrid(), x25519()], TLS13_ONLY);
    assert_eq!(reqwest_get(port, &cert).as_deref(), Ok("ok"));
    let s = seen.recv().expect("server saw the connection");
    assert_eq!(s.group, Some(NamedGroup::X25519MLKEM768), "{s:?}");
}

#[test]
fn classical_fallback_still_works() {
    installed();
    let (port, cert, seen) = serve_once(vec![x25519()], TLS13_ONLY);
    assert_eq!(reqwest_get(port, &cert).as_deref(), Ok("ok"));
    let s = seen.recv().expect("server saw the connection");
    assert_eq!(s.group, Some(NamedGroup::X25519), "{s:?}");
}

#[test]
fn tls12_refused() {
    installed();
    let (port, cert, seen) = serve_once(vec![x25519()], TLS12_ONLY);
    assert!(
        reqwest_get(port, &cert).is_err(),
        "a TLS 1.2-only server was reached"
    );
    let s = seen.recv().expect("server saw the connection");
    assert!(!s.completed, "{s:?}");
}

#[test]
fn install_is_idempotent() {
    installed();
    assert_eq!(citrate_gateway::pq_tls::install(), Ok(()));
    let p = rustls::crypto::CryptoProvider::get_default().expect("installed");
    assert_eq!(
        p.kx_groups.first().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}

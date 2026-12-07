//! The provider's shape: hybrid first then classical fallback, TLS 1.3 AES-GCM suites only, and
//! the diagnostic switch that drops only the post-quantum groups.
use citrate_gateway::pq_tls::{classical_only_from, is_post_quantum, provider_for};
use rustls::{CipherSuite, NamedGroup, ProtocolVersion};

#[test]
fn provider_offers_hybrid_first_then_classical_fallback() {
    let names: Vec<NamedGroup> = provider_for(false)
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        names,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
}

#[test]
fn provider_is_tls13_only_with_aes_gcm() {
    let p = provider_for(false);
    assert!(p
        .cipher_suites
        .iter()
        .all(|s| s.version().version == ProtocolVersion::TLSv1_3));
    let suites: Vec<CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(
        suites,
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256
        ]
    );
}

#[test]
fn classical_only_switch_is_exact_and_drops_only_pq_groups() {
    assert!(classical_only_from(Some("1")));
    assert!(classical_only_from(Some(" 1 ")));
    for off in [
        None,
        Some(""),
        Some("0"),
        Some("true"),
        Some("yes"),
        Some("11"),
    ] {
        assert!(!classical_only_from(off), "{off:?}");
    }
    let p = provider_for(true);
    assert!(p.kx_groups.iter().all(|g| !is_post_quantum(g.name())));
    assert_eq!(p.kx_groups.len(), 3);
}

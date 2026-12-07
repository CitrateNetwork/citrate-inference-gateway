//! A one-connection TLS server on loopback (rustls, aws-lc-rs, a throwaway self-signed
//! certificate minted per test with rcgen) that offers only the groups and versions a test
//! names, and a reqwest 0.12 client built the way the gateway builds its clients (no provider
//! on the client, so the process default decides). The negotiated group is read on the server.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ProtocolVersion, ServerConfig, ServerConnection};

pub static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
pub static TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// What the server saw on its one connection.
#[derive(Debug)]
pub struct Seen {
    pub completed: bool,
    pub group: Option<NamedGroup>,
    pub version: Option<ProtocolVersion>,
}

fn cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    (
        c.cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pair.serialize_der())),
    )
}

/// Serve one HTTPS connection offering only `groups` and `versions`; answer `200 ok`.
pub fn serve_once(
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
) -> (u16, CertificateDer<'static>, mpsc::Receiver<Seen>) {
    let (c, k) = cert();
    let mut base = aws_lc_rs::default_provider();
    if versions
        .iter()
        .any(|v| v.version == ProtocolVersion::TLSv1_2)
    {
        // The aws-lc-rs default provider carries the TLS 1.2 suites only with rustls's `tls12`
        // feature; the server side of this test needs them to stand up a TLS 1.2-only peer.
        base.cipher_suites
            .retain(|s| s.version().version == ProtocolVersion::TLSv1_2);
    }
    let provider = CryptoProvider {
        kx_groups: groups,
        ..base
    };
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(vec![c.clone()], k)
        .expect("server cert");
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let Ok((mut tcp, _)) = listener.accept() else {
            return;
        };
        let mut conn = ServerConnection::new(cfg).expect("server conn");
        let mut ok = true;
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                ok = false;
                break;
            }
        }
        let _ = tx.send(Seen {
            completed: ok,
            group: conn.negotiated_key_exchange_group().map(|g| g.name()),
            version: conn.protocol_version(),
        });
        if !ok {
            return;
        }
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let _ =
            tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        let _ = tls.flush();
        conn.send_close_notify();
        let _ = conn.complete_io(&mut tcp);
    });
    (port, c, rx)
}

/// A reqwest 0.12 client as the gateway builds them (`pq_tls::client_builder`: the rustls backend,
/// no provider on the client), trusting only `cert`.
pub fn reqwest_get(port: u16, cert: &CertificateDer<'static>) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let client = citrate_gateway::pq_tls::client_builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(
                reqwest::Certificate::from_der(cert.as_ref()).map_err(|e| e.to_string())?,
            )
            .build()
            .map_err(|e| e.to_string())?;
        client
            .get(format!("https://localhost:{port}/"))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .text()
            .await
            .map_err(|e| e.to_string())
    })
}

pub fn hybrid() -> &'static dyn SupportedKxGroup {
    aws_lc_rs::kx_group::X25519MLKEM768
}

pub fn x25519() -> &'static dyn SupportedKxGroup {
    aws_lc_rs::kx_group::X25519
}

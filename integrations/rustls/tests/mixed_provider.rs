//! The two ways of combining this crate with another provider (here: *ring*, a
//! dev-dependency of this package only):
//!
//! 1. key exchange, record protection, key schedule and randomness from libnewciphers,
//!    classical (ECDSA) certificate verification and signing from ring;
//! 2. the hybrid key-exchange groups of this crate inside the otherwise unchanged ring
//!    provider.

// rustls 0.23.49 marks ring::default_provider() as deprecated ("no support for post-quantum
// algorithms"); it is used here exactly to add them.
#![allow(deprecated)]

mod common;

use std::sync::Arc;

use common::*;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, HandshakeKind, NamedGroup, ServerConfig, SignatureScheme};

/// The recipe of the crate documentation.
fn mixed() -> CryptoProvider {
    let classical = rustls::crypto::ring::default_provider();
    CryptoProvider {
        signature_verification_algorithms: nc_rustls::verify::extend(classical.signature_verification_algorithms),
        key_provider: classical.key_provider,
        ..nc_rustls::provider()
    }
}

fn configs(client: CryptoProvider, server: CryptoProvider, ca: &str, leaf: &str) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    (
        Arc::new(client_config(Arc::new(client), ca)),
        Arc::new(server_config(Arc::new(server), &format!("{leaf}.pem"), &format!("{leaf}.key"))),
    )
}

/// Our key exchange and record protection, an ECDSA P-256 certificate chain verified (and
/// the handshake signed) by ring.
#[test]
fn our_kx_and_records_with_classical_certificates() {
    let p = mixed();
    // everything but signatures is from this crate
    assert_eq!(p.cipher_suites.len(), 3);
    assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert!(format!("{:?}", p.kx_groups[0]).contains("nc_rustls"));
    let schemes = p.signature_verification_algorithms.supported_schemes();
    assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
    assert!(schemes.contains(&SignatureScheme::RSA_PSS_SHA256));
    assert!(schemes.contains(&SignatureScheme::ML_DSA_65));

    let (cc, sc) = configs(mixed(), mixed(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.handshake_kind(), Some(kind));
        assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
        assert!(format!("{:?}", c.negotiated_key_exchange_group().unwrap()).contains("nc_rustls"));
        assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
        exchange(&mut c, &mut s);
    }

    // the same mixed client still verifies ML-DSA certificates (the server is pure nc_rustls)
    let (cc, sc) = configs(mixed(), nc_rustls::provider(), "ca-mldsa65.pem", "server-mldsa65");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    exchange(&mut c, &mut s);
    // ... and certificates below an SLH-DSA root
    let (cc, sc) = configs(mixed(), nc_rustls::provider(), "ca-slhdsa-sha2-128s.pem", "server-mldsa65-by-slhdsa");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    exchange(&mut c, &mut s);
}

/// Interoperability of the two providers: a pure ring peer against the mixed provider, in
/// both roles and for every cipher suite, over the groups both sides have (X25519, P-256,
/// P-384). This checks our key schedule, record protection and classical groups against an
/// independent implementation.
#[test]
fn against_ring() {
    let groups = [
        (nc_rustls::kx::X25519, rustls::crypto::ring::kx_group::X25519),
        (nc_rustls::kx::SECP256R1, rustls::crypto::ring::kx_group::SECP256R1),
        (nc_rustls::kx::SECP384R1, rustls::crypto::ring::kx_group::SECP384R1),
    ];
    let suites = [
        (nc_rustls::cipher_suite::TLS13_AES_256_GCM_SHA384, rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384),
        (nc_rustls::cipher_suite::TLS13_AES_128_GCM_SHA256, rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256),
        (
            nc_rustls::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ),
    ];
    let mut count = 0;
    for (our_group, ring_group) in groups {
        for (our_suite, ring_suite) in suites {
            let ours = || CryptoProvider { cipher_suites: vec![our_suite], kx_groups: vec![our_group], ..mixed() };
            let ring =
                || CryptoProvider { cipher_suites: vec![ring_suite], kx_groups: vec![ring_group], ..rustls::crypto::ring::default_provider() };
            for (client, server) in [(ours(), ring()), (ring(), ours())] {
                let (cc, sc) = configs(client, server, "ca-ecdsa-p256.pem", "server-ecdsa-p256");
                for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
                    let (mut c, mut s) = connect(&cc, &sc);
                    handshake(&mut c, &mut s).unwrap();
                    assert_eq!(c.handshake_kind(), Some(kind));
                    assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), our_suite.suite());
                    assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), our_group.name());
                    exchange(&mut c, &mut s);
                    c.refresh_traffic_keys().unwrap();
                    s.refresh_traffic_keys().unwrap();
                    exchange(&mut c, &mut s);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 36);
}

/// The other direction: the ring provider with the hybrid groups of this crate in front, as
/// `rustls-post-quantum` is used.
#[test]
fn hybrid_groups_inside_the_ring_provider() {
    let ring_with_hybrids = || {
        use rustls::crypto::ring::kx_group;
        let mut p = rustls::crypto::ring::default_provider();
        // X25519MLKEM768 first; ring's X25519 as the first classical group, so that rustls
        // offers it as the hybrid component at no extra cost (ring's own default order
        // starts with secp384r1)
        p.kx_groups = vec![
            nc_rustls::kx::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
            nc_rustls::kx::SECP256R1MLKEM768,
            nc_rustls::kx::SECP384R1MLKEM1024,
        ];
        p
    };
    let (cc, sc) = configs(ring_with_hybrids(), ring_with_hybrids(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);

    // against a server that only has ring's X25519: our hybrid's X25519 component is
    // completed by ring on the server, without a HelloRetryRequest. (A rustls server that
    // also has secp384r1 prefers that group by its own ranking and asks for it.)
    let x25519_only =
        CryptoProvider { kx_groups: vec![rustls::crypto::ring::kx_group::X25519], ..rustls::crypto::ring::default_provider() };
    let (cc, sc) = configs(ring_with_hybrids(), x25519_only, "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519);
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);
    let (cc, sc) = configs(ring_with_hybrids(), rustls::crypto::ring::default_provider(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::secp384r1);
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::FullWithHelloRetryRequest));
    exchange(&mut c, &mut s);

    // each hybrid group alone inside the ring provider, both sides
    for group in nc_rustls::kx::HYBRID_KX_GROUPS {
        let only = || CryptoProvider { kx_groups: vec![*group], ..rustls::crypto::ring::default_provider() };
        let (cc, sc) = configs(only(), only(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), group.name());
        exchange(&mut c, &mut s);
    }
}

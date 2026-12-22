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
        signature_verification_algorithms: nc_rustls::verify::extend(
            classical.signature_verification_algorithms,
        ),
        key_provider: classical.key_provider,
        ..nc_rustls::provider()
    }
}

fn configs(
    client: CryptoProvider,
    server: CryptoProvider,
    ca: &str,
    leaf: &str,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    (
        Arc::new(client_config(Arc::new(client), ca)),
        Arc::new(server_config(
            Arc::new(server),
            &format!("{leaf}.pem"),
            &format!("{leaf}.key"),
        )),
    )
}

/// Our key exchange and record protection, an ECDSA P-256 certificate chain verified (and
/// the handshake signed) by ring.
#[test]
fn our_kx_and_records_with_classical_certificates() {
    let p = mixed();
    // everything but signatures is from this crate, with its defaults: the three hybrid
    // groups, strongest first, and the two 256-bit cipher suites
    let suites: Vec<u16> = p
        .cipher_suites
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(suites, [0x1302, 0x1303]);
    let groups: Vec<u16> = p.kx_groups.iter().map(|g| u16::from(g.name())).collect();
    assert_eq!(groups, [0x11ed, 0x11ec, 0x11eb]);
    assert!(p
        .kx_groups
        .iter()
        .all(|g| format!("{g:?}").contains("nc_rustls")));
    let schemes = p.signature_verification_algorithms.supported_schemes();
    assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
    assert!(schemes.contains(&SignatureScheme::RSA_PSS_SHA256));
    assert!(schemes.contains(&SignatureScheme::ML_DSA_65));

    let (cc, sc) = configs(mixed(), mixed(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.handshake_kind(), Some(kind));
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp384r1MLKEM1024
        );
        assert!(format!("{:?}", c.negotiated_key_exchange_group().unwrap()).contains("nc_rustls"));
        assert_eq!(
            c.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        exchange(&mut c, &mut s);
    }

    // the same mixed client still verifies ML-DSA certificates (the server is pure nc_rustls)
    let (cc, sc) = configs(
        mixed(),
        nc_rustls::provider(),
        "ca-mldsa65.pem",
        "server-mldsa65",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    exchange(&mut c, &mut s);
    // ... and certificates below an SLH-DSA root
    let (cc, sc) = configs(
        mixed(),
        nc_rustls::provider(),
        "ca-slhdsa-sha2-128s.pem",
        "server-mldsa65-by-slhdsa",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    exchange(&mut c, &mut s);
}

/// Fail-closed: the mixed recipe takes classical *certificates* from ring, not classical key
/// exchange. Against the unmodified ring provider (no hybrid group) the handshake fails in
/// both roles; with the classical groups opted in explicitly it succeeds.
#[test]
fn mixed_recipe_keeps_hybrid_only_key_exchange() {
    use rustls::{AlertDescription, Error, PeerIncompatible};
    let ring = rustls::crypto::ring::default_provider;
    for (client, server) in [(mixed(), ring()), (ring(), mixed())] {
        let (cc, sc) = configs(client, server, "ca-ecdsa-p256.pem", "server-ecdsa-p256");
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!(
            (side, e),
            (
                Side::Server,
                Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon)
            )
        );
        assert_eq!(
            deliver_alert(&mut s, &mut c),
            Error::AlertReceived(AlertDescription::HandshakeFailure)
        );
    }

    let opt_in = || CryptoProvider {
        kx_groups: nc_rustls::ALL_KX_GROUPS.to_vec(),
        ..mixed()
    };
    // our client: no classical key share in the first ClientHello, and a rustls server ranks
    // secp384r1 above X25519 and secp256r1
    let (cc, sc) = configs(opt_in(), ring(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1
    );
    assert_eq!(
        c.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    exchange(&mut c, &mut s);
    // our server with the opt-in list, ring's client (rustls' ranking again: secp384r1)
    let (cc, sc) = configs(ring(), opt_in(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1
    );
    assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);
}

/// Interoperability of the two providers: a pure ring peer against the mixed provider, in
/// both roles and for every cipher suite, over the groups both sides have (X25519, P-256,
/// P-384), each opted in explicitly. This checks our key schedule, record protection and
/// classical groups against an independent implementation.
#[test]
fn against_ring() {
    let groups = [
        (
            nc_rustls::kx::X25519,
            rustls::crypto::ring::kx_group::X25519,
        ),
        (
            nc_rustls::kx::SECP256R1,
            rustls::crypto::ring::kx_group::SECP256R1,
        ),
        (
            nc_rustls::kx::SECP384R1,
            rustls::crypto::ring::kx_group::SECP384R1,
        ),
    ];
    let suites = [
        (
            nc_rustls::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        ),
        (
            nc_rustls::cipher_suite::TLS13_AES_128_GCM_SHA256,
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ),
        (
            nc_rustls::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ),
    ];
    let mut count = 0;
    for (our_group, ring_group) in groups {
        for (our_suite, ring_suite) in suites {
            let ours = || CryptoProvider {
                cipher_suites: vec![our_suite],
                kx_groups: vec![our_group],
                ..mixed()
            };
            let ring = || CryptoProvider {
                cipher_suites: vec![ring_suite],
                kx_groups: vec![ring_group],
                ..rustls::crypto::ring::default_provider()
            };
            for (client, server) in [(ours(), ring()), (ring(), ours())] {
                let (cc, sc) = configs(client, server, "ca-ecdsa-p256.pem", "server-ecdsa-p256");
                for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
                    let (mut c, mut s) = connect(&cc, &sc);
                    handshake(&mut c, &mut s).unwrap();
                    assert_eq!(c.handshake_kind(), Some(kind));
                    assert_eq!(
                        c.negotiated_cipher_suite().unwrap().suite(),
                        our_suite.suite()
                    );
                    assert_eq!(
                        c.negotiated_key_exchange_group().unwrap().name(),
                        our_group.name()
                    );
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
    use rustls::crypto::ring::kx_group;
    // The recipe of the README: this crate's default list inside the ring provider. Hybrids
    // only: SecP384r1MLKEM1024 between two such providers, no connection to plain ring.
    let hybrids_only = || CryptoProvider {
        kx_groups: nc_rustls::DEFAULT_KX_GROUPS.to_vec(),
        ..rustls::crypto::ring::default_provider()
    };
    let (cc, sc) = configs(
        hybrids_only(),
        hybrids_only(),
        "ca-ecdsa-p256.pem",
        "server-ecdsa-p256",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1MLKEM1024
    );
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);
    for (client, server) in [
        (hybrids_only(), rustls::crypto::ring::default_provider()),
        (rustls::crypto::ring::default_provider(), hybrids_only()),
    ] {
        let (cc, sc) = configs(client, server, "ca-ecdsa-p256.pem", "server-ecdsa-p256");
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!(
            (side, e),
            (
                Side::Server,
                rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
            )
        );
    }

    // The interoperability variant of the README: the hybrids strongest first, then ring's
    // classical groups (an explicit choice of the application: classical-only key exchange
    // stays possible).
    let ring_with_hybrids = || {
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![
            nc_rustls::kx::SECP384R1MLKEM1024,
            nc_rustls::kx::X25519MLKEM768,
            nc_rustls::kx::SECP256R1MLKEM768,
            kx_group::SECP384R1,
            kx_group::X25519,
            kx_group::SECP256R1,
        ];
        p
    };
    let (cc, sc) = configs(
        ring_with_hybrids(),
        ring_with_hybrids(),
        "ca-ecdsa-p256.pem",
        "server-ecdsa-p256",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1MLKEM1024
    );
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);
    // against the unmodified ring provider: classical, after a HelloRetryRequest (the first
    // ClientHello carries two hybrid shares and no classical one)
    let (cc, sc) = configs(
        ring_with_hybrids(),
        rustls::crypto::ring::default_provider(),
        "ca-ecdsa-p256.pem",
        "server-ecdsa-p256",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1
    );
    assert_eq!(
        c.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    exchange(&mut c, &mut s);

    // The interoperability order: X25519MLKEM768 first and ring's X25519 as the first
    // classical group, so that rustls offers it as the hybrid component at no extra cost
    // (ring's own default order starts with secp384r1).
    let x25519_component = || {
        let mut p = rustls::crypto::ring::default_provider();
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
    let (cc, sc) = configs(
        x25519_component(),
        x25519_component(),
        "ca-ecdsa-p256.pem",
        "server-ecdsa-p256",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);

    // against a server that only has ring's X25519: our hybrid's X25519 component is
    // completed by ring on the server, without a HelloRetryRequest. (A rustls server that
    // also has secp384r1 prefers that group by its own ranking and asks for it.)
    let x25519_only = CryptoProvider {
        kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
        ..rustls::crypto::ring::default_provider()
    };
    let (cc, sc) = configs(
        x25519_component(),
        x25519_only,
        "ca-ecdsa-p256.pem",
        "server-ecdsa-p256",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519
    );
    assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
    exchange(&mut c, &mut s);
    let (cc, sc) = configs(
        x25519_component(),
        rustls::crypto::ring::default_provider(),
        "ca-ecdsa-p256.pem",
        "server-ecdsa-p256",
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        c.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1
    );
    assert_eq!(
        c.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    exchange(&mut c, &mut s);

    // each hybrid group alone inside the ring provider, both sides
    for group in nc_rustls::kx::HYBRID_KX_GROUPS {
        let only = || CryptoProvider {
            kx_groups: vec![*group],
            ..rustls::crypto::ring::default_provider()
        };
        let (cc, sc) = configs(only(), only(), "ca-ecdsa-p256.pem", "server-ecdsa-p256");
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().unwrap().name(),
            group.name()
        );
        exchange(&mut c, &mut s);
    }
}

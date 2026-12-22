//! In-process TLS 1.3 handshakes between a rustls client and a rustls server that both use
//! `nc_rustls::provider()`, over memory buffers. Certificates: `tests/data` (ML-DSA and
//! SLH-DSA, made with OpenSSL, see `tests/data/README.md`).

mod common;

use std::sync::Arc;

use common::*;
use nc_common::{set_randombytes_try_hook, NcError};
use nc_rustls::{cipher_suite, kx};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, Error, HandshakeKind, NamedGroup,
    PeerIncompatible, PeerMisbehaved, ProtocolVersion, ServerConfig, SignatureScheme,
    SupportedCipherSuite,
};

const SUITES: [SupportedCipherSuite; 3] = [
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_AES_128_GCM_SHA256,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

fn default_pair() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let p = Arc::new(nc_rustls::provider());
    (
        Arc::new(client_config(p.clone(), "ca-mldsa65.pem")),
        Arc::new(server_config(p, "server-mldsa65.pem", "server-mldsa65.key")),
    )
}

fn pair_with(
    client: Arc<CryptoProvider>,
    server: Arc<CryptoProvider>,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    (
        Arc::new(client_config(client, "ca-mldsa65.pem")),
        Arc::new(server_config(
            server,
            "server-mldsa65.pem",
            "server-mldsa65.key",
        )),
    )
}

fn only_groups(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..nc_rustls::provider()
    })
}

// ---------------------------------------------------------------------------------------------
// positive tests
// ---------------------------------------------------------------------------------------------

/// Every key-exchange group with every cipher suite: handshake, application data in both
/// directions, key update in both directions.
#[test]
fn every_group_with_every_suite() {
    let mut count = 0;
    for group in kx::ALL_KX_GROUPS {
        for suite in SUITES {
            let p = provider_with(suite, *group);
            let (cc, sc) = pair_with(p.clone(), p);
            let (mut c, mut s) = connect(&cc, &sc);
            handshake(&mut c, &mut s)
                .unwrap_or_else(|e| panic!("{:?} {:?}: {e:?}", group.name(), suite.suite()));

            for (suite_seen, group_seen, version, kind) in [
                (
                    c.negotiated_cipher_suite(),
                    c.negotiated_key_exchange_group(),
                    c.protocol_version(),
                    c.handshake_kind(),
                ),
                (
                    s.negotiated_cipher_suite(),
                    s.negotiated_key_exchange_group(),
                    s.protocol_version(),
                    s.handshake_kind(),
                ),
            ] {
                assert_eq!(suite_seen.unwrap().suite(), suite.suite());
                assert_eq!(group_seen.unwrap().name(), group.name());
                assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
                assert_eq!(kind, Some(HandshakeKind::Full));
            }
            assert_eq!(
                c.peer_certificates().unwrap(),
                &certs("server-mldsa65.pem")[..]
            );

            exchange(&mut c, &mut s);
            // KeyUpdate (RFC 8446 section 4.6.3) from the client, then from the server
            c.refresh_traffic_keys().unwrap();
            exchange(&mut c, &mut s);
            s.refresh_traffic_keys().unwrap();
            exchange(&mut c, &mut s);
            c.refresh_traffic_keys().unwrap();
            s.refresh_traffic_keys().unwrap();
            exchange(&mut c, &mut s);

            // orderly shutdown
            c.send_close_notify();
            pump(&mut c, &mut s).unwrap();
            s.send_close_notify();
            pump(&mut s, &mut c).unwrap();
            count += 1;
        }
    }
    assert_eq!(count, 18);
}

/// The provider as it comes: hybrid groups only, strongest first; 256-bit cipher suites only;
/// ML-DSA only. Two default configurations negotiate SecP384r1MLKEM1024 (0x11ED) and
/// AES-256-GCM in one round trip.
#[test]
fn default_provider_is_strongest_first() {
    let p = nc_rustls::provider();
    assert!(!p.fips());
    let suites: Vec<u16> = p
        .cipher_suites
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(
        suites,
        [0x1302, 0x1303],
        "TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256; no 128-bit suite"
    );
    let order: Vec<u16> = p.kx_groups.iter().map(|g| u16::from(g.name())).collect();
    assert_eq!(
        order,
        [0x11ed, 0x11ec, 0x11eb],
        "hybrids only, strongest first; no classical group"
    );
    assert_eq!(codes(nc_rustls::DEFAULT_KX_GROUPS), order);
    assert_eq!(codes(kx::HYBRID_KX_GROUPS), order);
    assert_eq!(
        codes(nc_rustls::ALL_KX_GROUPS),
        [0x11ed, 0x11ec, 0x11eb, 0x0018, 0x001d, 0x0017]
    );
    let all: Vec<u16> = nc_rustls::ALL_CIPHER_SUITES
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(all, [0x1302, 0x1303, 0x1301]);
    let default: Vec<u16> = nc_rustls::DEFAULT_CIPHER_SUITES
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(default, suites);
    assert!(p.cipher_suites.iter().all(|s| s.tls13().is_some()));
    assert!(p
        .cipher_suites
        .iter()
        .all(|s| s.tls13().unwrap().quic.is_none()));
    let mut schemes = p.signature_verification_algorithms.supported_schemes();
    schemes.sort_by_key(|s| u16::from(*s));
    assert_eq!(
        schemes,
        [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87
        ]
    );
    assert_eq!(u16::from(SignatureScheme::ML_DSA_44), 0x0904);
    assert_eq!(u16::from(SignatureScheme::ML_DSA_65), 0x0905);
    assert_eq!(u16::from(SignatureScheme::ML_DSA_87), 0x0906);

    let (cc, sc) = default_pair();
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    for (group, suite, version, kind) in [
        (
            c.negotiated_key_exchange_group(),
            c.negotiated_cipher_suite(),
            c.protocol_version(),
            c.handshake_kind(),
        ),
        (
            s.negotiated_key_exchange_group(),
            s.negotiated_cipher_suite(),
            s.protocol_version(),
            s.handshake_kind(),
        ),
    ] {
        assert_eq!(group.unwrap().name(), NamedGroup::secp384r1MLKEM1024);
        assert_eq!(u16::from(group.unwrap().name()), 0x11ed);
        assert_eq!(
            suite.unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(kind, Some(HandshakeKind::Full));
    }
    exchange(&mut c, &mut s);
}

fn codes(groups: &[&'static dyn SupportedKxGroup]) -> Vec<u16> {
    groups.iter().map(|g| u16::from(g.name())).collect()
}

/// What a ClientHello offers, read from the bytes on the wire.
#[derive(Debug)]
struct Hello {
    /// Length of the whole first flight (one record: 5 bytes header and the ClientHello).
    wire_len: usize,
    suites: Vec<u16>,
    groups: Vec<u16>,
    /// (group, length of the key share)
    shares: Vec<(u16, usize)>,
    versions: Vec<u16>,
    sig_schemes: Vec<u16>,
    offers_psk: bool,
}

/// The first flight of a new connection with `config`, parsed (RFC 8446 section 4.1.2).
fn client_hello(config: &Arc<ClientConfig>) -> Hello {
    fn u16s(v: &[u8]) -> Vec<u16> {
        assert_eq!(v.len() % 2, 0);
        v.chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }
    fn take<'a>(v: &mut &'a [u8], n: usize) -> &'a [u8] {
        let (a, b) = v.split_at(n);
        *v = b;
        a
    }
    fn len16(v: &mut &[u8]) -> usize {
        let l = take(v, 2);
        usize::from(u16::from_be_bytes([l[0], l[1]]))
    }

    let mut c =
        rustls::ClientConnection::new(config.clone(), "localhost".try_into().unwrap()).unwrap();
    let mut wire = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut wire).unwrap();
    }
    let wire_len = wire.len();
    let mut v = &wire[..];
    // TLSPlaintext: handshake(22), legacy version, length; exactly one record
    assert_eq!(take(&mut v, 1), [22]);
    take(&mut v, 2);
    assert_eq!(len16(&mut v), v.len());
    // Handshake: client_hello(1), 24-bit length
    assert_eq!(take(&mut v, 2), [1, 0]);
    assert_eq!(len16(&mut v), v.len());
    assert_eq!(take(&mut v, 2), [3, 3], "legacy_version");
    take(&mut v, 32);
    let n = usize::from(take(&mut v, 1)[0]);
    take(&mut v, n);
    let n = len16(&mut v);
    let suites = u16s(take(&mut v, n));
    assert_eq!(take(&mut v, 2), [1, 0], "legacy_compression_methods");
    assert_eq!(len16(&mut v), v.len());

    let mut hello = Hello {
        wire_len,
        suites,
        groups: vec![],
        shares: vec![],
        versions: vec![],
        sig_schemes: vec![],
        offers_psk: false,
    };
    while !v.is_empty() {
        let typ = len16(&mut v);
        let n = len16(&mut v);
        let mut body = take(&mut v, n);
        match typ {
            10 => {
                assert_eq!(len16(&mut body), body.len());
                hello.groups = u16s(body);
            }
            13 => {
                assert_eq!(len16(&mut body), body.len());
                hello.sig_schemes = u16s(body);
            }
            41 => hello.offers_psk = true,
            43 => {
                assert_eq!(usize::from(take(&mut body, 1)[0]), body.len());
                hello.versions = u16s(body);
            }
            51 => {
                assert_eq!(len16(&mut body), body.len());
                while !body.is_empty() {
                    let group = len16(&mut body) as u16;
                    let n = len16(&mut body);
                    take(&mut body, n);
                    hello.shares.push((group, n));
                }
            }
            _ => {}
        }
    }
    hello
}

/// A key-share selector that sends a share for the most preferred group only.
#[derive(Debug)]
struct FirstOnly;

impl rustls::client::KeyShareSelector for FirstOnly {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        rustls::client::KeyShareSelection::new().with(hint.unwrap_or(0))
    }
}

/// Length of the first flight of a default client for the name "localhost" (measured).
const DEFAULT_CLIENT_HELLO_LEN: usize = 3055;

/// The ClientHello of the default provider, byte by byte: what is offered and what it costs.
#[test]
fn default_client_hello() {
    let (cc, sc) = default_pair();
    let h = client_hello(&cc);
    println!("default ClientHello: {h:?}");
    // nothing weaker is offered: no 128-bit suite (0x1301), no classical group, TLS 1.3
    // only, ML-DSA only
    assert_eq!(h.suites, [0x1302, 0x1303]);
    assert_eq!(h.groups, [0x11ed, 0x11ec, 0x11eb]);
    assert_eq!(h.versions, [0x0304]);
    let mut schemes = h.sig_schemes.clone();
    schemes.sort();
    assert_eq!(schemes, [0x0904, 0x0905, 0x0906]);
    // rustls' default selector (PostQuantumAndClassical) sends the first group that
    // NamedGroup::post_quantum_secure() lists (X25519MLKEM768) and the first one it does not
    // list (SecP384r1MLKEM1024, an omission in rustls 0.23.49): two hybrid shares
    assert!(!NamedGroup::secp384r1MLKEM1024.post_quantum_secure());
    assert!(NamedGroup::X25519MLKEM768.post_quantum_secure());
    assert_eq!(h.shares, [(0x11ed, 1665), (0x11ec, 1216)]);
    assert!(!h.offers_psk);
    assert_eq!(h.wire_len, DEFAULT_CLIENT_HELLO_LEN);

    // the opt-in list with the classical groups sends the same shares (no classical one)
    let all = Arc::new(client_config(
        only_groups(kx::ALL_KX_GROUPS),
        "ca-mldsa65.pem",
    ));
    let h = client_hello(&all);
    assert_eq!(h.groups, [0x11ed, 0x11ec, 0x11eb, 0x0018, 0x001d, 0x0017]);
    assert_eq!(h.shares, [(0x11ed, 1665), (0x11ec, 1216)]);

    // one share only, through ClientConfig::kx_selector: a smaller ClientHello, the same
    // group between two default configurations; a server with only X25519MLKEM768 then
    // needs a HelloRetryRequest
    let mut first_only = client_config(Arc::new(nc_rustls::provider()), "ca-mldsa65.pem");
    first_only.kx_selector = &FirstOnly;
    let first_only = Arc::new(first_only);
    let h = client_hello(&first_only);
    println!("one share ClientHello: {h:?}");
    assert_eq!(h.groups, [0x11ed, 0x11ec, 0x11eb]);
    assert_eq!(h.shares, [(0x11ed, 1665)]);
    assert_eq!(h.wire_len, DEFAULT_CLIENT_HELLO_LEN - 1216 - 4);
    let (mut c, mut s) = connect(&first_only, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::secp384r1MLKEM1024
    );
    assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));
    let (_, only768) = pair_with(
        only_groups(&[kx::X25519MLKEM768]),
        only_groups(&[kx::X25519MLKEM768]),
    );
    let (mut c, mut s) = connect(&first_only, &only768);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        s.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );

    // after a connection the session store remembers the group the server chose: the next
    // ClientHello carries that share only (and offers resumption)
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    let h = client_hello(&cc);
    println!("second ClientHello: {h:?}");
    assert_eq!(h.groups, [0x11ed, 0x11ec, 0x11eb]);
    assert_eq!(h.shares, [(0x11ed, 1665)]);
    assert!(h.offers_psk);
}

/// The default client against servers that have one hybrid group only.
#[test]
fn default_client_against_single_hybrid_servers() {
    let client = Arc::new(nc_rustls::provider());
    for (server_group, kind) in [
        // a share for this group is in the first ClientHello
        (kx::SECP384R1MLKEM1024, HandshakeKind::Full),
        // ... and for this one (the second share): no HelloRetryRequest
        (kx::X25519MLKEM768, HandshakeKind::Full),
        // offered without a share: one more round trip
        (
            kx::SECP256R1MLKEM768,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
    ] {
        let (cc, sc) = pair_with(client.clone(), only_groups(&[server_group]));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        for (seen, seen_kind) in [
            (c.negotiated_key_exchange_group(), c.handshake_kind()),
            (s.negotiated_key_exchange_group(), s.handshake_kind()),
        ] {
            assert_eq!(seen.unwrap().name(), server_group.name());
            assert_eq!(seen_kind, Some(kind), "{:?}", server_group.name());
        }
        assert_eq!(
            c.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        exchange(&mut c, &mut s);
    }
}

/// Fail-closed: the default provider has no classical-only key exchange. Against a peer
/// that has classical groups only, the handshake fails in both roles; a provider that opts
/// in to the classical groups explicitly connects.
#[test]
fn default_refuses_classical_key_exchange() {
    let default = Arc::new(nc_rustls::provider());
    let opt_in = only_groups(kx::ALL_KX_GROUPS);
    let no_common_group = Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon);
    for classical in [kx::SECP384R1, kx::X25519, kx::SECP256R1] {
        // default client, classical-only server
        let (cc, sc) = pair_with(default.clone(), only_groups(&[classical]));
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!(
            (side, e),
            (Side::Server, no_common_group.clone()),
            "{:?}",
            classical.name()
        );
        assert_eq!(
            deliver_alert(&mut s, &mut c),
            Error::AlertReceived(AlertDescription::HandshakeFailure)
        );
        assert!(
            c.negotiated_key_exchange_group().is_none()
                && s.negotiated_key_exchange_group().is_none()
        );

        // classical-only client, default server
        let (cc, sc) = pair_with(only_groups(&[classical]), default.clone());
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!(
            (side, e),
            (Side::Server, no_common_group.clone()),
            "{:?}",
            classical.name()
        );
        assert_eq!(
            deliver_alert(&mut s, &mut c),
            Error::AlertReceived(AlertDescription::HandshakeFailure)
        );
        assert!(
            c.negotiated_key_exchange_group().is_none()
                && s.negotiated_key_exchange_group().is_none()
        );

        // explicit opt-in on the client: connects, with a HelloRetryRequest (the opt-in
        // list sends hybrid shares only)
        let (cc, sc) = pair_with(opt_in.clone(), only_groups(&[classical]));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            classical.name()
        );
        assert_eq!(
            c.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        exchange(&mut c, &mut s);

        // explicit opt-in on the server: a classical-only client connects
        let (cc, sc) = pair_with(only_groups(&[classical]), opt_in.clone());
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().unwrap().name(),
            classical.name()
        );
        assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));
        exchange(&mut c, &mut s);
    }

    // opting in does not weaken connections between peers that have hybrids: both sides
    // with all six groups, and opt-in against default in both roles, still use 0x11ED
    for (client, server) in [
        (opt_in.clone(), opt_in.clone()),
        (opt_in.clone(), default.clone()),
        (default.clone(), opt_in.clone()),
    ] {
        let (cc, sc) = pair_with(client, server);
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp384r1MLKEM1024
        );
        assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));
    }
}

/// Fail-closed: the default provider does not offer TLS_AES_128_GCM_SHA256. Against a peer
/// that has only that suite the handshake fails in both roles; with the explicit opt-in
/// list it succeeds.
#[test]
fn default_refuses_aes128() {
    let default = Arc::new(nc_rustls::provider());
    let aes128_only = Arc::new(CryptoProvider {
        cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
        ..nc_rustls::provider()
    });
    let opt_in = Arc::new(CryptoProvider {
        cipher_suites: nc_rustls::ALL_CIPHER_SUITES.to_vec(),
        ..nc_rustls::provider()
    });
    let no_common_suite = Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon);

    for (client, server) in [
        (default.clone(), aes128_only.clone()),
        (aes128_only.clone(), default.clone()),
    ] {
        let (cc, sc) = pair_with(client, server);
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!((side, e), (Side::Server, no_common_suite.clone()));
        assert_eq!(
            deliver_alert(&mut s, &mut c),
            Error::AlertReceived(AlertDescription::HandshakeFailure)
        );
        assert!(c.negotiated_cipher_suite().is_none() && s.negotiated_cipher_suite().is_none());
    }

    for (client, server) in [
        (opt_in.clone(), aes128_only.clone()),
        (aes128_only, opt_in.clone()),
    ] {
        let (cc, sc) = pair_with(client, server);
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            s.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        );
        assert_eq!(
            s.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp384r1MLKEM1024
        );
        exchange(&mut c, &mut s);
    }

    // the opt-in list keeps the 128-bit suite last: with a peer that has the 256-bit suites
    // it is not chosen, whichever side opted in
    assert_eq!(
        client_hello(&Arc::new(client_config(opt_in.clone(), "ca-mldsa65.pem"))).suites,
        [0x1302, 0x1303, 0x1301]
    );
    for (client, server) in [
        (opt_in.clone(), opt_in.clone()),
        (opt_in.clone(), default.clone()),
        (default, opt_in),
    ] {
        let (cc, sc) = pair_with(client, server);
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(
            s.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
    }
}

/// How a rustls 0.23.49 server with the default provider chooses the group: all three
/// hybrids have the same rank, and among them the *client's* order decides, not the order
/// of the server's list. A server that wants SecP384r1MLKEM1024 whenever the client offers
/// it can choose its configuration per ClientHello with `rustls::server::Acceptor`.
#[test]
fn default_server_group_choice() {
    let default = Arc::new(nc_rustls::provider());
    let (_, default_server) = pair_with(default.clone(), default.clone());

    // a client that lists X25519MLKEM768 first (as OpenSSL 3.5 does by default) gets it,
    // although the server lists SecP384r1MLKEM1024 first
    let weaker_first = Arc::new(client_config(
        only_groups(&[kx::X25519MLKEM768, kx::SECP384R1MLKEM1024]),
        "ca-mldsa65.pem",
    ));
    assert_eq!(
        client_hello(&weaker_first).shares,
        [(0x11ec, 1216), (0x11ed, 1665)]
    );
    let (mut c, mut s) = connect(&weaker_first, &default_server);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));

    // the client's cipher-suite order decides as well, unless ignore_client_order is set
    let chacha_first = Arc::new(CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            cipher_suite::TLS13_AES_256_GCM_SHA384,
        ],
        ..nc_rustls::provider()
    });
    let chacha_client = Arc::new(client_config(chacha_first, "ca-mldsa65.pem"));
    let (mut c, mut s) = connect(&chacha_client, &default_server);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
    let mut strict = server_config(default.clone(), "server-mldsa65.pem", "server-mldsa65.key");
    strict.ignore_client_order = true;
    let strict = Arc::new(strict);
    let (mut c, mut s) = connect(&chacha_client, &strict);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
    // ... which does not change the choice of the group
    let (mut c, mut s) = connect(&weaker_first, &strict);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );

    // The supported way to make the server's preference count: look at the ClientHello
    // (Acceptor) and use a configuration with SecP384r1MLKEM1024 alone when it is offered.
    let (_, strongest_only) = pair_with(default.clone(), only_groups(&[kx::SECP384R1MLKEM1024]));
    let accept = |client: &Arc<ClientConfig>| {
        let mut c =
            rustls::ClientConnection::new(client.clone(), "localhost".try_into().unwrap()).unwrap();
        let mut wire = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut wire).unwrap();
        }
        let mut acceptor = rustls::server::Acceptor::default();
        let mut rest = &wire[..];
        let accepted = loop {
            acceptor.read_tls(&mut rest).unwrap();
            if let Some(accepted) = acceptor.accept().map_err(|(e, _)| e).unwrap() {
                break accepted;
            }
        };
        let offered = accepted
            .client_hello()
            .named_groups()
            .unwrap_or(&[])
            .to_vec();
        let config = if offered.contains(&NamedGroup::secp384r1MLKEM1024) {
            strongest_only.clone()
        } else {
            default_server.clone()
        };
        let mut s = accepted
            .into_connection(config)
            .map_err(|(e, _)| e)
            .unwrap();
        handshake(&mut c, &mut s).unwrap();
        exchange(&mut c, &mut s);
        (
            s.negotiated_key_exchange_group().unwrap().name(),
            s.handshake_kind().unwrap(),
        )
    };
    let fresh = Arc::new(client_config(
        only_groups(&[kx::X25519MLKEM768, kx::SECP384R1MLKEM1024]),
        "ca-mldsa65.pem",
    ));
    assert_eq!(
        accept(&fresh),
        (NamedGroup::secp384r1MLKEM1024, HandshakeKind::Full)
    );
    // a client that offers it without a key share is asked for one. That is also the case
    // for `weaker_first`, whose session store remembers X25519MLKEM768 for this server name
    // from the connections above and sends that share only.
    assert_eq!(client_hello(&weaker_first).shares, [(0x11ec, 1216)]);
    assert_eq!(
        accept(&weaker_first),
        (
            NamedGroup::secp384r1MLKEM1024,
            HandshakeKind::FullWithHelloRetryRequest
        )
    );
    let mut no_share = client_config(
        only_groups(&[kx::X25519MLKEM768, kx::SECP384R1MLKEM1024]),
        "ca-mldsa65.pem",
    );
    no_share.kx_selector = &FirstOnly;
    assert_eq!(
        accept(&Arc::new(no_share)),
        (
            NamedGroup::secp384r1MLKEM1024,
            HandshakeKind::FullWithHelloRetryRequest
        )
    );
    // a client without that group is still served
    let only768 = Arc::new(client_config(
        only_groups(&[kx::X25519MLKEM768]),
        "ca-mldsa65.pem",
    ));
    assert_eq!(
        accept(&only768),
        (NamedGroup::X25519MLKEM768, HandshakeKind::Full)
    );
}

/// ML-DSA-44, -65 and -87 certificates and keys (CertificateVerify with each scheme).
#[test]
fn mldsa_parameter_sets() {
    let p = Arc::new(nc_rustls::provider());
    for n in ["44", "65", "87"] {
        let cc = Arc::new(client_config(p.clone(), &format!("ca-mldsa{n}.pem")));
        let sc = Arc::new(server_config(
            p.clone(),
            &format!("server-mldsa{n}.pem"),
            &format!("server-mldsa{n}.key"),
        ));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("ML-DSA-{n}: {e:?}"));
        exchange(&mut c, &mut s);
    }
}

/// The three private-key forms of RFC 9881 (seed, expanded key, both) give the same key.
#[test]
fn private_key_forms() {
    let p = Arc::new(nc_rustls::provider());
    let cc = Arc::new(client_config(p.clone(), "ca-mldsa65.pem"));
    let mut spki = Vec::new();
    for file in [
        "server-mldsa65.key",
        "server-mldsa65.seed.key",
        "server-mldsa65.expanded.key",
    ] {
        let k = p.key_provider.load_private_key(key(file)).unwrap();
        assert_eq!(k.algorithm(), rustls::SignatureAlgorithm::Unknown(0));
        assert!(k
            .choose_scheme(&[SignatureScheme::ML_DSA_44, SignatureScheme::ML_DSA_87])
            .is_none());
        let signer = k
            .choose_scheme(&[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ML_DSA_65,
            ])
            .unwrap();
        assert_eq!(signer.scheme(), SignatureScheme::ML_DSA_65);
        assert_eq!(signer.sign(b"message").unwrap().len(), 3309);
        assert!(!format!("{k:?} {signer:?}").contains("sk"));
        spki.push(k.public_key().unwrap().as_ref().to_vec());

        let sc = Arc::new(server_config(p.clone(), "server-mldsa65.pem", file));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("{file}: {e:?}"));
        exchange(&mut c, &mut s);
    }
    assert_eq!(spki[0], spki[1]);
    assert_eq!(spki[0], spki[2]);
}

/// Client authentication with an ML-DSA client certificate.
#[test]
fn client_authentication() {
    let p = Arc::new(nc_rustls::provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots("ca-mldsa65.pem")), p.clone())
            .build()
            .unwrap();
    let sc = Arc::new(
        ServerConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs("server-mldsa65.pem"), key("server-mldsa65.key"))
            .unwrap(),
    );
    let cc = Arc::new(
        ClientConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots("ca-mldsa65.pem"))
            .with_client_auth_cert(certs("client-mldsa65.pem"), key("client-mldsa65.key"))
            .unwrap(),
    );
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.peer_certificates().unwrap(),
        &certs("client-mldsa65.pem")[..]
    );
    exchange(&mut c, &mut s);

    // a client without a certificate is refused
    let (anonymous, _) = default_pair();
    let (mut c, mut s) = connect(&anonymous, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!((side, e), (Side::Server, Error::NoCertificatesPresented));
    assert_eq!(
        deliver_alert(&mut s, &mut c),
        Error::AlertReceived(AlertDescription::CertificateRequired)
    );
}

/// An SLH-DSA root CA above an ML-DSA end-entity certificate (certificate signature by
/// SLH-DSA, handshake signature by ML-DSA).
#[test]
fn slhdsa_certificate_chain() {
    let p = Arc::new(nc_rustls::provider());
    for (ca, leaf) in [
        ("ca-slhdsa-sha2-128s.pem", "server-mldsa65-by-slhdsa"),
        ("ca-slhdsa-shake-128f.pem", "server-mldsa44-by-slhdsa-shake"),
    ] {
        let cc = Arc::new(client_config(p.clone(), ca));
        let sc = Arc::new(server_config(
            p.clone(),
            &format!("{leaf}.pem"),
            &format!("{leaf}.key"),
        ));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("{ca}: {e:?}"));
        exchange(&mut c, &mut s);

        // a changed certificate signature is detected
        let mut chain = certs(&format!("{leaf}.pem"));
        let mut der = chain[0].as_ref().to_vec();
        let last = der.len() - 1;
        der[last] ^= 1;
        chain[0] = der.into();
        let resolver = SingleCertAndKey::from(CertifiedKey::new(
            chain,
            p.key_provider
                .load_private_key(key(&format!("{leaf}.key")))
                .unwrap(),
        ));
        let sc = Arc::new(
            ServerConfig::builder_with_provider(p.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver)),
        );
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!(
            (side, e),
            (
                Side::Client,
                Error::InvalidCertificate(CertificateError::BadSignature)
            )
        );
    }
}

/// Session resumption (PSK with (EC)DHE, RFC 8446 section 2.2) with the server-side session
/// cache, for every cipher suite and a hybrid, a classical and a second hybrid group.
#[test]
fn resumption() {
    for suite in SUITES {
        for group in [kx::X25519MLKEM768, kx::SECP384R1MLKEM1024, kx::SECP256R1] {
            let p = provider_with(suite, group);
            let (cc, sc) = pair_with(p.clone(), p);
            let (mut c, mut s) = connect(&cc, &sc);
            handshake(&mut c, &mut s).unwrap();
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
            exchange(&mut c, &mut s);

            for _ in 0..2 {
                let (mut c, mut s) = connect(&cc, &sc);
                handshake(&mut c, &mut s).unwrap();
                assert_eq!(
                    c.handshake_kind(),
                    Some(HandshakeKind::Resumed),
                    "{:?}",
                    suite.suite()
                );
                assert_eq!(s.handshake_kind(), Some(HandshakeKind::Resumed));
                assert_eq!(
                    c.negotiated_key_exchange_group().unwrap().name(),
                    group.name()
                );
                exchange(&mut c, &mut s);
            }
        }
    }
}

/// Interoperability with classical peers, through an explicit opt-in list (the default
/// provider has no classical group, see `default_refuses_classical_key_exchange`).
///
/// A client that prefers a hybrid group against a server that only has the classical group
/// inside it: rustls sends both shares (the "hybrid component"), so there is no
/// HelloRetryRequest. With an unrelated classical group there is one.
#[test]
fn hybrid_client_classical_server() {
    // X25519MLKEM768 first and X25519 as the first group that rustls 0.23.49 does not
    // classify as post-quantum: the ClientHello carries X25519MLKEM768 and, as its
    // component, X25519
    let client = only_groups(&[
        kx::X25519MLKEM768,
        kx::SECP256R1MLKEM768,
        kx::X25519,
        kx::SECP384R1MLKEM1024,
        kx::SECP256R1,
        kx::SECP384R1,
    ]);
    assert_eq!(
        client_hello(&Arc::new(client_config(client.clone(), "ca-mldsa65.pem"))).shares,
        [(0x11ec, 1216), (0x001d, 32)]
    );
    for (server_group, kind) in [
        (kx::X25519, HandshakeKind::Full),
        (kx::SECP384R1, HandshakeKind::FullWithHelloRetryRequest),
        (
            kx::SECP256R1MLKEM768,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
    ] {
        let (cc, sc) = pair_with(client.clone(), only_groups(&[server_group]));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.handshake_kind(), Some(kind), "{:?}", server_group.name());
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            server_group.name()
        );
        exchange(&mut c, &mut s);
    }
    // The P-curve hybrids carry their classical share the same way. For SecP384r1MLKEM1024
    // the default key-share selector of rustls 0.23.49 does not offer the component (it does
    // not classify that group as post-quantum, see kx::DEFAULT_KX_GROUPS, and therefore
    // sends its share as the "classical" one and none for secp384r1), so a selector that
    // names both groups is used as well.
    #[derive(Debug)]
    struct FirstTwo;
    impl rustls::client::KeyShareSelector for FirstTwo {
        fn select_key_shares(
            &self,
            _hint: Option<usize>,
            _supported: &[&'static dyn SupportedKxGroup],
        ) -> rustls::client::KeyShareSelection {
            rustls::client::KeyShareSelection::new().with(0).with(1)
        }
    }
    for (hybrid, classical, default_kind) in [
        (kx::SECP256R1MLKEM768, kx::SECP256R1, HandshakeKind::Full),
        (
            kx::SECP384R1MLKEM1024,
            kx::SECP384R1,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
        (kx::X25519MLKEM768, kx::X25519, HandshakeKind::Full),
    ] {
        for (selector, kind) in [(false, default_kind), (true, HandshakeKind::Full)] {
            let mut cc = client_config(only_groups(&[hybrid, classical]), "ca-mldsa65.pem");
            if selector {
                cc.kx_selector = &FirstTwo;
            }
            let (_, sc) = pair_with(only_groups(&[classical]), only_groups(&[classical]));
            let (mut c, mut s) = connect(&Arc::new(cc), &sc);
            handshake(&mut c, &mut s).unwrap();
            assert_eq!(c.handshake_kind(), Some(kind), "{:?}", hybrid.name());
            assert_eq!(
                s.negotiated_key_exchange_group().unwrap().name(),
                classical.name()
            );
            exchange(&mut c, &mut s);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// negative tests
// ---------------------------------------------------------------------------------------------

#[test]
fn unknown_issuer() {
    let p = Arc::new(nc_rustls::provider());
    let cc = Arc::new(client_config(p.clone(), "ca-other-mldsa65.pem"));
    let (_, sc) = default_pair();
    let (mut c, mut s) = connect(&cc, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!(
        (side, e),
        (
            Side::Client,
            Error::InvalidCertificate(CertificateError::UnknownIssuer)
        )
    );
    assert_eq!(
        deliver_alert(&mut c, &mut s),
        Error::AlertReceived(AlertDescription::UnknownCA)
    );
}

#[test]
fn wrong_server_name() {
    let (cc, sc) = default_pair();
    let (mut c, mut s) = connect_to(&cc, &sc, "example.com");
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!(side, Side::Client);
    assert!(
        matches!(
            e,
            Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
        ),
        "{e:?}"
    );
    assert_eq!(
        deliver_alert(&mut c, &mut s),
        Error::AlertReceived(AlertDescription::BadCertificate)
    );
}

/// The server signs the handshake with a key that does not belong to its certificate.
#[test]
fn wrong_private_key() {
    let p = Arc::new(nc_rustls::provider());
    // with_single_cert notices the mismatch
    let e = ServerConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs("server-mldsa65.pem"), key("client-mldsa65.key"))
        .unwrap_err();
    assert_eq!(
        e,
        Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)
    );

    // a resolver does not check: the client must reject the CertificateVerify signature
    let wrong = p
        .key_provider
        .load_private_key(key("client-mldsa65.key"))
        .unwrap();
    let resolver = SingleCertAndKey::from(CertifiedKey::new(certs("server-mldsa65.pem"), wrong));
    let sc = Arc::new(
        ServerConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver)),
    );
    let (cc, _) = default_pair();
    let (mut c, mut s) = connect(&cc, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!(
        (side, e),
        (
            Side::Client,
            Error::InvalidCertificate(CertificateError::BadSignature)
        )
    );
    assert_eq!(
        deliver_alert(&mut c, &mut s),
        Error::AlertReceived(AlertDescription::DecryptError)
    );
}

/// This provider alone cannot use classical certificates or keys.
#[test]
fn classical_certificates_are_refused() {
    let p = Arc::new(nc_rustls::provider());
    let e = p
        .key_provider
        .load_private_key(key("server-ecdsa-p256.key"))
        .unwrap_err();
    assert!(
        matches!(&e, Error::General(m) if m.contains("only ML-DSA")),
        "{e:?}"
    );
    let garbage = rustls::pki_types::PrivatePkcs8KeyDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let e = p.key_provider.load_private_key(garbage.into()).unwrap_err();
    assert!(
        matches!(&e, Error::General(m) if m.contains("malformed")),
        "{e:?}"
    );
    let sec1 = rustls::pki_types::PrivateSec1KeyDer::from(vec![0x30, 0x00]);
    assert!(p.key_provider.load_private_key(sec1.into()).is_err());

    // an ECDSA chain presented by a server (signed here by an ML-DSA key so that the server
    // side can be built at all): the client cannot verify it
    let resolver = SingleCertAndKey::from(CertifiedKey::new(
        certs("server-ecdsa-p256.pem"),
        p.key_provider
            .load_private_key(key("server-mldsa65.key"))
            .unwrap(),
    ));
    let sc = Arc::new(
        ServerConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver)),
    );
    let cc = Arc::new(client_config(p.clone(), "ca-ecdsa-p256.pem"));
    let (mut c, mut s) = connect(&cc, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!(side, Side::Client);
    assert!(
        matches!(
            e,
            Error::InvalidCertificate(
                CertificateError::UnsupportedSignatureAlgorithmContext { .. }
            )
        ),
        "{e:?}"
    );
}

/// A changed byte in a protected record: `bad_record_mac`, in both directions and for every
/// cipher suite; nothing of the record is delivered.
#[test]
fn corrupted_record() {
    use std::io::{Read, Write};
    for suite in SUITES {
        for position in [5usize, 20, usize::MAX] {
            let p = provider_with(suite, kx::X25519MLKEM768);
            let (cc, sc) = pair_with(p.clone(), p);

            // client -> server
            let (mut c, mut s) = connect(&cc, &sc);
            handshake(&mut c, &mut s).unwrap();
            c.writer()
                .write_all(b"sixteen byte msg plus some more!")
                .unwrap();
            let e = pump_with(&mut c, &mut s, &mut |wire| {
                let i = position.min(wire.len() - 1);
                wire[i] ^= 0x40;
            })
            .unwrap_err();
            assert_eq!(e, Error::DecryptError);
            let mut buf = [0u8; 8];
            assert!(s.reader().read(&mut buf).is_err());
            assert_eq!(
                deliver_alert(&mut s, &mut c),
                Error::AlertReceived(AlertDescription::BadRecordMac)
            );

            // server -> client
            let (mut c, mut s) = connect(&cc, &sc);
            handshake(&mut c, &mut s).unwrap();
            s.writer()
                .write_all(b"sixteen byte msg plus some more!")
                .unwrap();
            let e = pump_with(&mut s, &mut c, &mut |wire| {
                let i = position.min(wire.len() - 1);
                wire[i] ^= 0x40;
            })
            .unwrap_err();
            assert_eq!(e, Error::DecryptError);
            assert_eq!(
                deliver_alert(&mut c, &mut s),
                Error::AlertReceived(AlertDescription::BadRecordMac)
            );
        }
    }
}

/// A changed byte in the server's encrypted handshake flight.
#[test]
fn corrupted_handshake_record() {
    let (cc, sc) = default_pair();
    let (mut c, mut s) = connect(&cc, &sc);
    pump(&mut c, &mut s).unwrap();
    let e = pump_with(&mut s, &mut c, &mut |wire| {
        let last = wire.len() - 1;
        wire[last] ^= 1;
    })
    .unwrap_err();
    assert_eq!(e, Error::DecryptError);
    assert_eq!(
        deliver_alert(&mut c, &mut s),
        Error::AlertReceived(AlertDescription::BadRecordMac)
    );
}

/// What a wrapper does to the share it sends.
#[derive(Clone, Copy, Debug)]
enum Damage {
    Fill(usize, usize, u8),
    Flip(usize),
    Truncate,
}

impl Damage {
    fn apply(self, share: &mut Vec<u8>) {
        match self {
            Damage::Fill(start, len, v) => share[start..start + len].fill(v),
            Damage::Flip(i) => share[i] ^= 1,
            Damage::Truncate => {
                share.pop();
            }
        }
    }
}

/// A key-exchange group that sends a damaged key share (the client share, the server share
/// or both) and otherwise behaves like the real one.
#[derive(Debug)]
struct Evil {
    inner: &'static dyn SupportedKxGroup,
    client: Option<Damage>,
    server: Option<Damage>,
}

struct EvilActive {
    inner: Box<dyn ActiveKeyExchange>,
    share: Vec<u8>,
}

impl SupportedKxGroup for Evil {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let inner = self.inner.start()?;
        let mut share = inner.pub_key().to_vec();
        if let Some(d) = self.client {
            d.apply(&mut share);
        }
        Ok(Box::new(EvilActive { inner, share }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let mut done = self.inner.start_and_complete(peer)?;
        if let Some(d) = self.server {
            d.apply(&mut done.pub_key);
        }
        Ok(done)
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }
}

impl ActiveKeyExchange for EvilActive {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.inner.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

fn evil(
    inner: &'static dyn SupportedKxGroup,
    client: Option<Damage>,
    server: Option<Damage>,
) -> Arc<CryptoProvider> {
    let group: &'static Evil = Box::leak(Box::new(Evil {
        inner,
        client,
        server,
    }));
    only_groups(&[group])
}

/// Key shares that the receiver must reject: the handshake ends with `illegal_parameter`.
#[test]
fn tampered_key_share() {
    const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
    // (group, damage to the client share, damage to the server share), each rejected by a
    // public check or by the all-zero check of X25519
    let cases: Vec<(&'static dyn SupportedKxGroup, Vec<Damage>, Vec<Damage>)> = vec![
        // X25519MLKEM768: ML-KEM (1184 / 1088) || X25519 (32)
        (
            kx::X25519MLKEM768,
            vec![
                Damage::Fill(1184, 32, 0),
                Damage::Fill(0, 3, 0xff),
                Damage::Truncate,
            ],
            vec![Damage::Fill(1088, 32, 0), Damage::Truncate],
        ),
        // SecP256r1MLKEM768: P-256 point (65) || ML-KEM
        (
            kx::SECP256R1MLKEM768,
            vec![
                Damage::Flip(64),
                Damage::Fill(0, 1, 2),
                Damage::Fill(65, 3, 0xff),
                Damage::Truncate,
            ],
            vec![Damage::Flip(64), Damage::Truncate],
        ),
        // SecP384r1MLKEM1024: P-384 point (97) || ML-KEM
        (
            kx::SECP384R1MLKEM1024,
            vec![
                Damage::Flip(96),
                Damage::Fill(97, 3, 0xff),
                Damage::Truncate,
            ],
            vec![Damage::Flip(96), Damage::Truncate],
        ),
        (
            kx::X25519,
            vec![Damage::Fill(0, 32, 0), Damage::Truncate],
            vec![Damage::Fill(0, 32, 0), Damage::Truncate],
        ),
        (
            kx::SECP256R1,
            vec![Damage::Flip(64), Damage::Truncate],
            vec![Damage::Flip(33), Damage::Truncate],
        ),
        (
            kx::SECP384R1,
            vec![Damage::Flip(96), Damage::Truncate],
            vec![Damage::Flip(50), Damage::Truncate],
        ),
    ];
    for (group, client_damage, server_damage) in cases {
        for d in client_damage {
            let (cc, sc) = pair_with(evil(group, Some(d), None), only_groups(&[group]));
            let (mut c, mut s) = connect(&cc, &sc);
            let (side, e) = handshake(&mut c, &mut s).unwrap_err();
            assert_eq!(
                (side, e),
                (Side::Server, INVALID),
                "{:?} client share {d:?}",
                group.name()
            );
            assert_eq!(
                deliver_alert(&mut s, &mut c),
                Error::AlertReceived(AlertDescription::IllegalParameter)
            );
        }
        for d in server_damage {
            let (cc, sc) = pair_with(only_groups(&[group]), evil(group, None, Some(d)));
            let (mut c, mut s) = connect(&cc, &sc);
            let (side, e) = handshake(&mut c, &mut s).unwrap_err();
            assert_eq!(
                (side, e),
                (Side::Client, INVALID),
                "{:?} server share {d:?}",
                group.name()
            );
            assert_eq!(
                deliver_alert(&mut c, &mut s),
                Error::AlertReceived(AlertDescription::IllegalParameter)
            );
        }
    }

    // A changed ML-KEM ciphertext is not detectable as such (implicit rejection, FIPS 203):
    // the client derives other keys and cannot decrypt the server's flight.
    for (group, at) in [
        (kx::X25519MLKEM768, 7),
        (kx::SECP256R1MLKEM768, 65 + 7),
        (kx::SECP384R1MLKEM1024, 97 + 7),
    ] {
        let (cc, sc) = pair_with(
            only_groups(&[group]),
            evil(group, None, Some(Damage::Flip(at))),
        );
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!(
            (side, e),
            (Side::Client, Error::DecryptError),
            "{:?}",
            group.name()
        );
        // the client's bad_record_mac alert is protected with the client's (different)
        // handshake keys, so the server cannot read it either
        assert_eq!(deliver_alert(&mut c, &mut s), Error::DecryptError);
    }
}

#[test]
fn nothing_in_common() {
    // no common group
    let (cc, sc) = pair_with(
        only_groups(&[kx::X25519MLKEM768]),
        only_groups(&[kx::SECP384R1MLKEM1024]),
    );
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

    // no common cipher suite
    let (cc, sc) = pair_with(
        provider_with(SUITES[0], kx::X25519),
        provider_with(SUITES[2], kx::X25519),
    );
    let (mut c, mut s) = connect(&cc, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!(
        (side, e),
        (
            Side::Server,
            Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon)
        )
    );
    assert_eq!(
        deliver_alert(&mut s, &mut c),
        Error::AlertReceived(AlertDescription::HandshakeFailure)
    );
}

/// The random number generator fails at the n-th request, for every n until a whole
/// connection succeeds: each failure surfaces as `FailedToGetRandomBytes` (never a panic,
/// never a handshake that continues with bad randomness).
#[test]
fn rng_failure() {
    let (cc, sc) = default_pair();
    let mut failures = 0;
    let mut n = 0usize;
    loop {
        let mut calls = 0usize;
        let mut filler = 0x5au8;
        set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
            calls += 1;
            if calls > n {
                return Err(NcError::Rng);
            }
            // not random, but different for every request (test only)
            for b in buf.iter_mut() {
                filler = filler
                    .wrapping_mul(31)
                    .wrapping_add(calls as u8)
                    .wrapping_add(7);
                *b = filler;
            }
            Ok(())
        })));
        let result = (|| -> Result<(), Error> {
            let mut c = rustls::ClientConnection::new(cc.clone(), "localhost".try_into().unwrap())?;
            let mut s = rustls::ServerConnection::new(sc.clone())?;
            handshake(&mut c, &mut s).map_err(|(_, e)| e)?;
            c.refresh_traffic_keys()?;
            exchange(&mut c, &mut s);
            Ok(())
        })();
        set_randombytes_try_hook(None);
        match result {
            Ok(()) => break,
            Err(e) => {
                assert_eq!(
                    e,
                    Error::FailedToGetRandomBytes,
                    "RNG failing at request {n}"
                );
                failures += 1;
            }
        }
        n += 1;
        assert!(n < 64, "the handshake never succeeded");
    }
    // ClientHello random and session id, key generation on both sides, ServerHello random,
    // the hedged ML-DSA signature, ticket data: several distinct requests
    assert!(failures >= 5, "only {failures} RNG requests were seen");
}

//! In-process TLS 1.3 handshakes between a rustls client and a rustls server that both use
//! `nc_rustls::provider()`, over memory buffers. Certificates: `tests/data` (ML-DSA and
//! SLH-DSA, made with OpenSSL, see `tests/data/README.md`).

mod common;

use std::sync::Arc;

use common::*;
use nc_common::{set_randombytes_try_hook, NcError};
use nc_rustls::{cipher_suite, kx};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, Error, HandshakeKind, NamedGroup, PeerIncompatible, PeerMisbehaved,
    ProtocolVersion, ServerConfig, SignatureScheme, SupportedCipherSuite,
};

const SUITES: [SupportedCipherSuite; 3] =
    [cipher_suite::TLS13_AES_256_GCM_SHA384, cipher_suite::TLS13_AES_128_GCM_SHA256, cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];

fn default_pair() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let p = Arc::new(nc_rustls::provider());
    (Arc::new(client_config(p.clone(), "ca-mldsa65.pem")), Arc::new(server_config(p, "server-mldsa65.pem", "server-mldsa65.key")))
}

fn pair_with(client: Arc<CryptoProvider>, server: Arc<CryptoProvider>) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    (
        Arc::new(client_config(client, "ca-mldsa65.pem")),
        Arc::new(server_config(server, "server-mldsa65.pem", "server-mldsa65.key")),
    )
}

fn only_groups(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups.to_vec(), ..nc_rustls::provider() })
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
            handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("{:?} {:?}: {e:?}", group.name(), suite.suite()));

            for (suite_seen, group_seen, version, kind) in [
                (c.negotiated_cipher_suite(), c.negotiated_key_exchange_group(), c.protocol_version(), c.handshake_kind()),
                (s.negotiated_cipher_suite(), s.negotiated_key_exchange_group(), s.protocol_version(), s.handshake_kind()),
            ] {
                assert_eq!(suite_seen.unwrap().suite(), suite.suite());
                assert_eq!(group_seen.unwrap().name(), group.name());
                assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
                assert_eq!(kind, Some(HandshakeKind::Full));
            }
            assert_eq!(c.peer_certificates().unwrap(), &certs("server-mldsa65.pem")[..]);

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

/// The provider as it comes: the first hybrid group and AES-256-GCM are negotiated.
#[test]
fn default_provider_prefers_hybrid() {
    let p = nc_rustls::provider();
    assert!(!p.fips());
    assert_eq!(p.cipher_suites.len(), 3);
    assert_eq!(p.kx_groups.len(), 6);
    let order: Vec<u16> = p.kx_groups.iter().map(|g| u16::from(g.name())).collect();
    assert_eq!(order, [0x11ec, 0x11eb, 0x001d, 0x11ed, 0x0017, 0x0018]);
    assert!(p.cipher_suites.iter().all(|s| s.tls13().is_some()));
    assert!(p.cipher_suites.iter().all(|s| s.tls13().unwrap().quic.is_none()));
    let mut schemes = p.signature_verification_algorithms.supported_schemes();
    schemes.sort_by_key(|s| u16::from(*s));
    assert_eq!(schemes, [SignatureScheme::ML_DSA_44, SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87]);
    assert_eq!(u16::from(SignatureScheme::ML_DSA_44), 0x0904);
    assert_eq!(u16::from(SignatureScheme::ML_DSA_65), 0x0905);
    assert_eq!(u16::from(SignatureScheme::ML_DSA_87), 0x0906);

    let (cc, sc) = default_pair();
    let (mut c, mut s) = connect(&cc, &sc);
    handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519MLKEM768);
    assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    exchange(&mut c, &mut s);
}

/// ML-DSA-44, -65 and -87 certificates and keys (CertificateVerify with each scheme).
#[test]
fn mldsa_parameter_sets() {
    let p = Arc::new(nc_rustls::provider());
    for n in ["44", "65", "87"] {
        let cc = Arc::new(client_config(p.clone(), &format!("ca-mldsa{n}.pem")));
        let sc = Arc::new(server_config(p.clone(), &format!("server-mldsa{n}.pem"), &format!("server-mldsa{n}.key")));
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
    for file in ["server-mldsa65.key", "server-mldsa65.seed.key", "server-mldsa65.expanded.key"] {
        let k = p.key_provider.load_private_key(key(file)).unwrap();
        assert_eq!(k.algorithm(), rustls::SignatureAlgorithm::Unknown(0));
        assert!(k.choose_scheme(&[SignatureScheme::ML_DSA_44, SignatureScheme::ML_DSA_87]).is_none());
        let signer = k.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ML_DSA_65]).unwrap();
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
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots("ca-mldsa65.pem")), p.clone()).build().unwrap();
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
    assert_eq!(s.peer_certificates().unwrap(), &certs("client-mldsa65.pem")[..]);
    exchange(&mut c, &mut s);

    // a client without a certificate is refused
    let (anonymous, _) = default_pair();
    let (mut c, mut s) = connect(&anonymous, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!((side, e), (Side::Server, Error::NoCertificatesPresented));
    assert_eq!(deliver_alert(&mut s, &mut c), Error::AlertReceived(AlertDescription::CertificateRequired));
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
        let sc = Arc::new(server_config(p.clone(), &format!("{leaf}.pem"), &format!("{leaf}.key")));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap_or_else(|e| panic!("{ca}: {e:?}"));
        exchange(&mut c, &mut s);

        // a changed certificate signature is detected
        let mut chain = certs(&format!("{leaf}.pem"));
        let mut der = chain[0].as_ref().to_vec();
        let last = der.len() - 1;
        der[last] ^= 1;
        chain[0] = der.into();
        let resolver = SingleCertAndKey::from(CertifiedKey::new(chain, p.key_provider.load_private_key(key(&format!("{leaf}.key"))).unwrap()));
        let sc = Arc::new(
            ServerConfig::builder_with_provider(p.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver)),
        );
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!((side, e), (Side::Client, Error::InvalidCertificate(CertificateError::BadSignature)));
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
                assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed), "{:?}", suite.suite());
                assert_eq!(s.handshake_kind(), Some(HandshakeKind::Resumed));
                assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), group.name());
                exchange(&mut c, &mut s);
            }
        }
    }
}

/// A client that prefers a hybrid group against a server that only has the classical group
/// inside it: rustls sends both shares (the "hybrid component"), so there is no
/// HelloRetryRequest. With an unrelated classical group there is one.
#[test]
fn hybrid_client_classical_server() {
    let client = Arc::new(nc_rustls::provider());
    for (server_group, kind) in [
        (kx::X25519, HandshakeKind::Full),
        (kx::SECP384R1, HandshakeKind::FullWithHelloRetryRequest),
        (kx::SECP256R1MLKEM768, HandshakeKind::FullWithHelloRetryRequest),
    ] {
        let (cc, sc) = pair_with(client.clone(), only_groups(&[server_group]));
        let (mut c, mut s) = connect(&cc, &sc);
        handshake(&mut c, &mut s).unwrap();
        assert_eq!(c.handshake_kind(), Some(kind), "{:?}", server_group.name());
        assert_eq!(c.negotiated_key_exchange_group().unwrap().name(), server_group.name());
        exchange(&mut c, &mut s);
    }
    // The P-curve hybrids carry their classical share the same way. For SecP384r1MLKEM1024
    // the default key-share selector of rustls 0.23.49 does not offer the component (it does
    // not classify that group as post-quantum, see kx::DEFAULT_KX_GROUPS), so a selector
    // that names both groups is used as well.
    #[derive(Debug)]
    struct FirstTwo;
    impl rustls::client::KeyShareSelector for FirstTwo {
        fn select_key_shares(&self, _hint: Option<usize>, _supported: &[&'static dyn SupportedKxGroup]) -> rustls::client::KeyShareSelection {
            rustls::client::KeyShareSelection::new().with(0).with(1)
        }
    }
    for (hybrid, classical, default_kind) in [
        (kx::SECP256R1MLKEM768, kx::SECP256R1, HandshakeKind::Full),
        (kx::SECP384R1MLKEM1024, kx::SECP384R1, HandshakeKind::FullWithHelloRetryRequest),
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
            assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), classical.name());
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
    assert_eq!((side, e), (Side::Client, Error::InvalidCertificate(CertificateError::UnknownIssuer)));
    assert_eq!(deliver_alert(&mut c, &mut s), Error::AlertReceived(AlertDescription::UnknownCA));
}

#[test]
fn wrong_server_name() {
    let (cc, sc) = default_pair();
    let (mut c, mut s) = connect_to(&cc, &sc, "example.com");
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!(side, Side::Client);
    assert!(matches!(e, Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })), "{e:?}");
    assert_eq!(deliver_alert(&mut c, &mut s), Error::AlertReceived(AlertDescription::BadCertificate));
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
    assert_eq!(e, Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch));

    // a resolver does not check: the client must reject the CertificateVerify signature
    let wrong = p.key_provider.load_private_key(key("client-mldsa65.key")).unwrap();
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
    assert_eq!((side, e), (Side::Client, Error::InvalidCertificate(CertificateError::BadSignature)));
    assert_eq!(deliver_alert(&mut c, &mut s), Error::AlertReceived(AlertDescription::DecryptError));
}

/// This provider alone cannot use classical certificates or keys.
#[test]
fn classical_certificates_are_refused() {
    let p = Arc::new(nc_rustls::provider());
    let e = p.key_provider.load_private_key(key("server-ecdsa-p256.key")).unwrap_err();
    assert!(matches!(&e, Error::General(m) if m.contains("only ML-DSA")), "{e:?}");
    let garbage = rustls::pki_types::PrivatePkcs8KeyDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let e = p.key_provider.load_private_key(garbage.into()).unwrap_err();
    assert!(matches!(&e, Error::General(m) if m.contains("malformed")), "{e:?}");
    let sec1 = rustls::pki_types::PrivateSec1KeyDer::from(vec![0x30, 0x00]);
    assert!(p.key_provider.load_private_key(sec1.into()).is_err());

    // an ECDSA chain presented by a server (signed here by an ML-DSA key so that the server
    // side can be built at all): the client cannot verify it
    let resolver = SingleCertAndKey::from(CertifiedKey::new(
        certs("server-ecdsa-p256.pem"),
        p.key_provider.load_private_key(key("server-mldsa65.key")).unwrap(),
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
        matches!(e, Error::InvalidCertificate(CertificateError::UnsupportedSignatureAlgorithmContext { .. })),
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
            c.writer().write_all(b"sixteen byte msg plus some more!").unwrap();
            let e = pump_with(&mut c, &mut s, &mut |wire| {
                let i = position.min(wire.len() - 1);
                wire[i] ^= 0x40;
            })
            .unwrap_err();
            assert_eq!(e, Error::DecryptError);
            let mut buf = [0u8; 8];
            assert!(s.reader().read(&mut buf).is_err());
            assert_eq!(deliver_alert(&mut s, &mut c), Error::AlertReceived(AlertDescription::BadRecordMac));

            // server -> client
            let (mut c, mut s) = connect(&cc, &sc);
            handshake(&mut c, &mut s).unwrap();
            s.writer().write_all(b"sixteen byte msg plus some more!").unwrap();
            let e = pump_with(&mut s, &mut c, &mut |wire| {
                let i = position.min(wire.len() - 1);
                wire[i] ^= 0x40;
            })
            .unwrap_err();
            assert_eq!(e, Error::DecryptError);
            assert_eq!(deliver_alert(&mut c, &mut s), Error::AlertReceived(AlertDescription::BadRecordMac));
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
    assert_eq!(deliver_alert(&mut c, &mut s), Error::AlertReceived(AlertDescription::BadRecordMac));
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

fn evil(inner: &'static dyn SupportedKxGroup, client: Option<Damage>, server: Option<Damage>) -> Arc<CryptoProvider> {
    let group: &'static Evil = Box::leak(Box::new(Evil { inner, client, server }));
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
            vec![Damage::Fill(1184, 32, 0), Damage::Fill(0, 3, 0xff), Damage::Truncate],
            vec![Damage::Fill(1088, 32, 0), Damage::Truncate],
        ),
        // SecP256r1MLKEM768: P-256 point (65) || ML-KEM
        (
            kx::SECP256R1MLKEM768,
            vec![Damage::Flip(64), Damage::Fill(0, 1, 2), Damage::Fill(65, 3, 0xff), Damage::Truncate],
            vec![Damage::Flip(64), Damage::Truncate],
        ),
        // SecP384r1MLKEM1024: P-384 point (97) || ML-KEM
        (
            kx::SECP384R1MLKEM1024,
            vec![Damage::Flip(96), Damage::Fill(97, 3, 0xff), Damage::Truncate],
            vec![Damage::Flip(96), Damage::Truncate],
        ),
        (kx::X25519, vec![Damage::Fill(0, 32, 0), Damage::Truncate], vec![Damage::Fill(0, 32, 0), Damage::Truncate]),
        (kx::SECP256R1, vec![Damage::Flip(64), Damage::Truncate], vec![Damage::Flip(33), Damage::Truncate]),
        (kx::SECP384R1, vec![Damage::Flip(96), Damage::Truncate], vec![Damage::Flip(50), Damage::Truncate]),
    ];
    for (group, client_damage, server_damage) in cases {
        for d in client_damage {
            let (cc, sc) = pair_with(evil(group, Some(d), None), only_groups(&[group]));
            let (mut c, mut s) = connect(&cc, &sc);
            let (side, e) = handshake(&mut c, &mut s).unwrap_err();
            assert_eq!((side, e), (Side::Server, INVALID), "{:?} client share {d:?}", group.name());
            assert_eq!(deliver_alert(&mut s, &mut c), Error::AlertReceived(AlertDescription::IllegalParameter));
        }
        for d in server_damage {
            let (cc, sc) = pair_with(only_groups(&[group]), evil(group, None, Some(d)));
            let (mut c, mut s) = connect(&cc, &sc);
            let (side, e) = handshake(&mut c, &mut s).unwrap_err();
            assert_eq!((side, e), (Side::Client, INVALID), "{:?} server share {d:?}", group.name());
            assert_eq!(deliver_alert(&mut c, &mut s), Error::AlertReceived(AlertDescription::IllegalParameter));
        }
    }

    // A changed ML-KEM ciphertext is not detectable as such (implicit rejection, FIPS 203):
    // the client derives other keys and cannot decrypt the server's flight.
    for (group, at) in [(kx::X25519MLKEM768, 7), (kx::SECP256R1MLKEM768, 65 + 7), (kx::SECP384R1MLKEM1024, 97 + 7)] {
        let (cc, sc) = pair_with(only_groups(&[group]), evil(group, None, Some(Damage::Flip(at))));
        let (mut c, mut s) = connect(&cc, &sc);
        let (side, e) = handshake(&mut c, &mut s).unwrap_err();
        assert_eq!((side, e), (Side::Client, Error::DecryptError), "{:?}", group.name());
        // the client's bad_record_mac alert is protected with the client's (different)
        // handshake keys, so the server cannot read it either
        assert_eq!(deliver_alert(&mut c, &mut s), Error::DecryptError);
    }
}

#[test]
fn nothing_in_common() {
    // no common group
    let (cc, sc) = pair_with(only_groups(&[kx::X25519MLKEM768]), only_groups(&[kx::SECP384R1MLKEM1024]));
    let (mut c, mut s) = connect(&cc, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!((side, e), (Side::Server, Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon)));
    assert_eq!(deliver_alert(&mut s, &mut c), Error::AlertReceived(AlertDescription::HandshakeFailure));

    // no common cipher suite
    let (cc, sc) = pair_with(provider_with(SUITES[0], kx::X25519), provider_with(SUITES[2], kx::X25519));
    let (mut c, mut s) = connect(&cc, &sc);
    let (side, e) = handshake(&mut c, &mut s).unwrap_err();
    assert_eq!((side, e), (Side::Server, Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon)));
    assert_eq!(deliver_alert(&mut s, &mut c), Error::AlertReceived(AlertDescription::HandshakeFailure));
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
                filler = filler.wrapping_mul(31).wrapping_add(calls as u8).wrapping_add(7);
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
                assert_eq!(e, Error::FailedToGetRandomBytes, "RNG failing at request {n}");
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

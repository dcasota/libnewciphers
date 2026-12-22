//! The key-exchange groups on their own (level 1): code points, sizes, agreement in both
//! roles, the hybrid-component mechanism, rejected peer values, RNG failure.

use nc_common::{set_randombytes_try_hook, NcError};
use nc_rustls::kx;
use rustls::crypto::SupportedKxGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

struct Info {
    group: &'static dyn SupportedKxGroup,
    code: u16,
    client_share: usize,
    server_share: usize,
    secret: usize,
    /// Offset and length of the classical share inside the hybrid client share, and the
    /// classical group.
    component: Option<(usize, usize, &'static dyn SupportedKxGroup)>,
}

fn groups() -> Vec<Info> {
    vec![
        Info {
            group: kx::X25519MLKEM768,
            code: nc_hybrid::x25519mlkem768::GROUP,
            client_share: 1216,
            server_share: 1120,
            secret: 64,
            component: Some((1184, 32, kx::X25519)),
        },
        Info {
            group: kx::SECP256R1MLKEM768,
            code: nc_hybrid::secp256r1mlkem768::GROUP,
            client_share: 1249,
            server_share: 1153,
            secret: 64,
            component: Some((0, 65, kx::SECP256R1)),
        },
        Info {
            group: kx::SECP384R1MLKEM1024,
            code: nc_hybrid::secp384r1mlkem1024::GROUP,
            client_share: 1665,
            server_share: 1665,
            secret: 80,
            component: Some((0, 97, kx::SECP384R1)),
        },
        Info {
            group: kx::X25519,
            code: 0x001d,
            client_share: 32,
            server_share: 32,
            secret: 32,
            component: None,
        },
        Info {
            group: kx::SECP256R1,
            code: 0x0017,
            client_share: 65,
            server_share: 65,
            secret: 32,
            component: None,
        },
        Info {
            group: kx::SECP384R1,
            code: 0x0018,
            client_share: 97,
            server_share: 97,
            secret: 48,
            component: None,
        },
    ]
}

fn err<T>(r: Result<T, Error>) -> Error {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

#[test]
fn code_points_and_names() {
    let expect = [0x11ecu16, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018];
    let names = [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];
    for ((g, code), name) in groups().iter().zip(expect).zip(names) {
        assert_eq!(g.code, code);
        assert_eq!(u16::from(g.group.name()), code);
        assert_eq!(g.group.name(), name);
        assert!(!g.group.fips());
        assert!(g.group.usable_for_version(ProtocolVersion::TLSv1_3));
        // hybrids are TLS 1.3 only
        assert_eq!(
            g.group.usable_for_version(ProtocolVersion::TLSv1_2),
            g.component.is_none()
        );
        assert!(format!("{:?}", g.group).contains("nc_rustls::kx::"));
    }
    // The lists: the default is the three hybrids, strongest first, and nothing else; the
    // opt-in list adds the classical groups behind them, strongest first.
    let codes = |list: &[&'static dyn SupportedKxGroup]| {
        list.iter().map(|g| u16::from(g.name())).collect::<Vec<_>>()
    };
    assert_eq!(codes(kx::DEFAULT_KX_GROUPS), [0x11ed, 0x11ec, 0x11eb]);
    assert_eq!(codes(kx::HYBRID_KX_GROUPS), [0x11ed, 0x11ec, 0x11eb]);
    assert_eq!(
        codes(kx::ALL_KX_GROUPS),
        [0x11ed, 0x11ec, 0x11eb, 0x0018, 0x001d, 0x0017]
    );
    assert_eq!(
        codes(&nc_rustls::provider().kx_groups),
        codes(kx::DEFAULT_KX_GROUPS)
    );
    // every group of the table above is in the opt-in list, and the default list holds
    // exactly the groups with an ML-KEM part
    let mut all = codes(kx::ALL_KX_GROUPS);
    all.sort();
    let mut table: Vec<u16> = groups().iter().map(|g| g.code).collect();
    table.sort();
    assert_eq!(all, table);
    let mut hybrids: Vec<u16> = groups()
        .iter()
        .filter(|g| g.component.is_some())
        .map(|g| g.code)
        .collect();
    hybrids.sort();
    let mut default = codes(kx::DEFAULT_KX_GROUPS);
    default.sort();
    assert_eq!(default, hybrids);
}

#[test]
fn agreement_and_sizes() {
    for g in groups() {
        for _ in 0..3 {
            let client = g.group.start().unwrap();
            assert_eq!(client.group(), g.group.name());
            assert_eq!(client.pub_key().len(), g.client_share);
            let server = g.group.start_and_complete(client.pub_key()).unwrap();
            assert_eq!(server.group, g.group.name());
            assert_eq!(server.pub_key.len(), g.server_share);
            let secret = client.complete(&server.pub_key).unwrap();
            assert_eq!(secret.secret_bytes().len(), g.secret);
            assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
            assert!(secret.secret_bytes().iter().any(|b| *b != 0));
        }
        // two runs give different shares and secrets
        let a = g.group.start().unwrap();
        let b = g.group.start().unwrap();
        assert_ne!(a.pub_key(), b.pub_key());
    }
}

/// The share and the secret are what `nc_hybrid` defines: the server side of this crate
/// against the library's client functions and the other way round.
#[test]
fn hybrids_match_the_library() {
    type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
    type Two = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
    type Encaps = fn(&[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;
    let lib: [(Keypair, Encaps, Two); 3] = [
        (
            nc_hybrid::x25519mlkem768::keypair,
            nc_hybrid::x25519mlkem768::encaps,
            nc_hybrid::x25519mlkem768::decaps,
        ),
        (
            nc_hybrid::secp256r1mlkem768::keypair,
            nc_hybrid::secp256r1mlkem768::encaps,
            nc_hybrid::secp256r1mlkem768::decaps,
        ),
        (
            nc_hybrid::secp384r1mlkem1024::keypair,
            nc_hybrid::secp384r1mlkem1024::encaps,
            nc_hybrid::secp384r1mlkem1024::decaps,
        ),
    ];
    for (g, (keypair, encaps, decaps)) in groups().iter().zip(lib) {
        let (share, state) = keypair().unwrap();
        let server = g.group.start_and_complete(&share).unwrap();
        assert_eq!(
            decaps(&server.pub_key, &state).unwrap(),
            server.secret.secret_bytes()
        );

        let client = g.group.start().unwrap();
        let (server_share, ss) = encaps(client.pub_key()).unwrap();
        assert_eq!(client.complete(&server_share).unwrap().secret_bytes(), ss);
    }
}

/// rustls' hybrid-component mechanism: the classical share inside the hybrid share can be
/// offered and completed on its own.
#[test]
fn hybrid_component() {
    for g in groups() {
        let client = g.group.start().unwrap();
        let Some((offset, len, classical)) = g.component else {
            assert!(client.hybrid_component().is_none());
            continue;
        };
        let (name, share) = client.hybrid_component().unwrap();
        assert_eq!(name, classical.name());
        assert_eq!(share, &client.pub_key()[offset..offset + len]);
        let share = share.to_vec();

        // a server that only knows the classical group
        let server = classical.start_and_complete(&share).unwrap();
        let secret = client.complete_hybrid_component(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());

        // wrong length and invalid value of the classical server share
        let client = g.group.start().unwrap();
        assert_eq!(
            err(client.complete_hybrid_component(&server.pub_key[1..])),
            INVALID
        );
        let client = g.group.start().unwrap();
        let bad = if len == 32 {
            vec![0u8; 32]
        } else {
            off_curve(&server.pub_key)
        };
        assert_eq!(err(client.complete_hybrid_component(&bad)), INVALID);
    }
}

/// A point with a changed Y coordinate is not on the curve.
fn off_curve(point: &[u8]) -> Vec<u8> {
    let mut p = point.to_vec();
    let last = p.len() - 1;
    p[last] ^= 1;
    p
}

#[test]
fn wrong_share_lengths() {
    for g in groups() {
        let client = g.group.start().unwrap();
        let good_client = client.pub_key().to_vec();
        let good_server = g.group.start_and_complete(&good_client).unwrap().pub_key;
        drop(client);

        for bad in [
            vec![],
            good_client[1..].to_vec(),
            [&good_client[..], &[0u8]].concat(),
            vec![0u8; 31],
            vec![4u8; 66],
        ] {
            if bad.len() == g.client_share {
                continue;
            }
            assert_eq!(
                err(g.group.start_and_complete(&bad)),
                INVALID,
                "{:?}",
                g.group.name()
            );
        }
        for bad in [
            vec![],
            good_server[1..].to_vec(),
            [&good_server[..], &[0u8]].concat(),
            vec![0u8; 33],
            vec![4u8; 64],
        ] {
            if bad.len() == g.server_share {
                continue;
            }
            let client = g.group.start().unwrap();
            assert_eq!(err(client.complete(&bad)), INVALID, "{:?}", g.group.name());
        }
        // the client share is not a valid server share and the other way round, where the
        // lengths differ
        if g.client_share != g.server_share {
            assert_eq!(err(g.group.start_and_complete(&good_server)), INVALID);
            assert_eq!(
                err(g.group.start().unwrap().complete(&good_client)),
                INVALID
            );
        }
    }
}

#[test]
fn rejected_classical_values() {
    // X25519: low-order points give the all-zero secret (RFC 7748 section 6.1)
    let mut one = [0u8; 32];
    one[0] = 1;
    for low in [[0u8; 32], one] {
        assert_eq!(err(kx::X25519.start_and_complete(&low)), INVALID);
        assert_eq!(err(kx::X25519.start().unwrap().complete(&low)), INVALID);
    }

    for g in [kx::SECP256R1, kx::SECP384R1] {
        let good = g.start().unwrap().pub_key().to_vec();
        let mut compressed = good.clone();
        compressed[0] = 0x02;
        let mut infinity = vec![0u8; good.len()];
        infinity[0] = 0x04;
        for bad in [
            off_curve(&good),
            compressed,
            infinity,
            vec![0xffu8; good.len()],
        ] {
            assert_eq!(err(g.start_and_complete(&bad)), INVALID);
            assert_eq!(err(g.start().unwrap().complete(&bad)), INVALID);
        }
    }
}

#[test]
fn rejected_hybrid_values() {
    for g in groups() {
        let Some((offset, len, _)) = g.component else {
            continue;
        };
        let client = g.group.start().unwrap();
        let share = client.pub_key().to_vec();
        let server_share = g.group.start_and_complete(&share).unwrap().pub_key;

        // --- client share, classical part
        let mut bad = share.clone();
        if len == 32 {
            bad[offset..offset + len].fill(0); // low-order point
        } else {
            bad[offset + len - 1] ^= 1; // not on the curve
        }
        assert_eq!(
            err(g.group.start_and_complete(&bad)),
            INVALID,
            "{:?}",
            g.group.name()
        );

        // --- client share, ML-KEM encapsulation key: a coefficient >= q fails the modulus
        // check of FIPS 203 section 7.2
        let kem_start = if offset == 0 { len } else { 0 };
        let mut bad = share.clone();
        bad[kem_start..kem_start + 3].fill(0xff);
        assert_eq!(
            err(g.group.start_and_complete(&bad)),
            INVALID,
            "{:?}",
            g.group.name()
        );

        // --- server share, classical part
        let ec_start = if offset == 0 {
            0
        } else {
            server_share.len() - len
        };
        let mut bad = server_share.clone();
        if len == 32 {
            bad[ec_start..ec_start + len].fill(0);
        } else {
            bad[ec_start + len - 1] ^= 1;
        }
        assert_eq!(
            err(g.group.start().unwrap().complete(&bad)),
            INVALID,
            "{:?}",
            g.group.name()
        );

        // --- server share, ML-KEM ciphertext: implicit rejection, i.e. no error but a
        // different secret (the handshake then fails at the first protected record)
        let ct_start = if offset == 0 { len } else { 0 };
        let mut bad = server_share.clone();
        bad[ct_start + 5] ^= 0x10;
        let good_secret = g.group.start_and_complete(&share).unwrap();
        let wrong = client.complete(&bad).unwrap();
        assert_eq!(wrong.secret_bytes().len(), g.secret);
        assert_ne!(wrong.secret_bytes(), good_secret.secret.secret_bytes());
    }
}

/// The RNG fails at the n-th request, for every n: each operation reports
/// `FailedToGetRandomBytes` and nothing panics.
#[test]
fn rng_failure() {
    fn fail_at(n: usize) {
        let mut calls = 0usize;
        set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
            calls += 1;
            if calls > n {
                return Err(NcError::Rng);
            }
            getrandom_fill(buf);
            Ok(())
        })));
    }
    for g in groups() {
        // client key generation
        let mut failures = 0;
        for n in 0..4 {
            fail_at(n);
            match g.group.start() {
                Ok(_) => {}
                Err(e) => {
                    assert_eq!(e, Error::FailedToGetRandomBytes);
                    failures += 1;
                }
            }
        }
        assert!(
            failures >= 1,
            "{:?}: the first request must fail",
            g.group.name()
        );

        // server side
        set_randombytes_try_hook(None);
        let client = g.group.start().unwrap();
        let mut failures = 0;
        for n in 0..4 {
            fail_at(n);
            match g.group.start_and_complete(client.pub_key()) {
                Ok(_) => {}
                Err(e) => {
                    assert_eq!(e, Error::FailedToGetRandomBytes);
                    failures += 1;
                }
            }
        }
        assert!(failures >= 1);

        // the client's completion needs no randomness
        set_randombytes_try_hook(None);
        let server = g.group.start_and_complete(client.pub_key()).unwrap();
        fail_at(0);
        assert!(client.complete(&server.pub_key).is_ok());
        set_randombytes_try_hook(None);
    }
}

/// Test-only byte source for the hook above (a hook must not call `randombytes` itself).
fn getrandom_fill(buf: &mut [u8]) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    for (i, chunk) in buf.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i as u64);
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}

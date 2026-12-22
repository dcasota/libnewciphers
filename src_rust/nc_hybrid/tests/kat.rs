//! Tests of nc_hybrid (counterpart of ../../tests/test_hybrid.c), on the vector files in
//! ../../tests/kat/hybrid/:
//!   xwing_draft11.txt     the three test vectors of draft-connolly-cfrg-xwing-kem-11, Appendix C
//!   openssl_interop.txt   36 interoperability samples for the TLS groups of RFC 10024, created
//!                         with OpenSSL 3.5.8 and 3.5.9 (the RFC has no test vectors)
//! plus: every construction rebuilt from the component crates, the randomised functions against
//! the derandomised ones, tampering with each half, invalid peer values, damaged private state,
//! wrong lengths, RNG failure on every draw, and a run on a small stack.

use nc_common::{hex, NcError};
use nc_hybrid::{secp256r1mlkem768, secp384r1mlkem1024, x25519mlkem768, xwing};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const KAT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/hybrid/");

type Pair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Secret = Result<Vec<u8>, NcError>;

/// One construction behind a common shape.
struct Set {
    name: &'static str,
    pk: usize,
    sk: usize,
    ct: usize,
    ss: usize,
    kcoins: usize,
    ecoins: usize,
    keypair: fn() -> Pair,
    keypair_derand: fn(&[u8]) -> Pair,
    encaps: fn(&[u8]) -> Pair,
    encaps_derand: fn(&[u8], &[u8]) -> Pair,
    decaps: fn(&[u8], &[u8]) -> Secret,
    tls: Option<Tls>,
}

/// Components of a TLS group.
struct Tls {
    ec_pk: usize,
    ec_sk: usize,
    ec_ss: usize,
    kem_pk: usize,
    kem_sk: usize,
    kem_ct: usize,
    ec_first: bool,
    is_x25519: bool,
    ec_public: fn(&[u8]) -> Vec<u8>,
    ec_shared: fn(&[u8], &[u8]) -> Vec<u8>,
    kem_keypair_derand: fn(&[u8; 64]) -> Pair,
    kem_encaps_derand: fn(&[u8], &[u8; 32]) -> Pair,
    kem_decaps: fn(&[u8], &[u8]) -> Secret,
}

macro_rules! set {
    ($name:literal, $m:ident, $tls:expr) => {
        Set {
            name: $name,
            pk: $m::PUBLICKEYBYTES,
            sk: $m::SECRETKEYBYTES,
            ct: $m::CIPHERTEXTBYTES,
            ss: $m::BYTES,
            kcoins: $m::KEYPAIR_SEEDBYTES,
            ecoins: $m::ENCAPS_SEEDBYTES,
            keypair: $m::keypair,
            keypair_derand: $m::keypair_derand,
            encaps: $m::encaps,
            encaps_derand: $m::encaps_derand,
            decaps: $m::decaps,
            tls: $tls,
        }
    };
}

fn sets() -> Vec<Set> {
    use nc_mlkem::{mlkem_1024, mlkem_768};
    vec![
        set!("X-Wing", xwing, None),
        set!(
            "X25519MLKEM768",
            x25519mlkem768,
            Some(Tls {
                ec_pk: 32,
                ec_sk: 32,
                ec_ss: 32,
                kem_pk: 1184,
                kem_sk: 2400,
                kem_ct: 1088,
                ec_first: false,
                is_x25519: true,
                ec_public: |sk| nc_x25519::public_from_private(sk).unwrap().to_vec(),
                ec_shared: |sk, pk| nc_x25519::shared_secret(sk, pk).unwrap().to_vec(),
                kem_keypair_derand: mlkem_768::keypair_derand,
                kem_encaps_derand: mlkem_768::encaps_derand,
                kem_decaps: mlkem_768::decaps,
            })
        ),
        set!(
            "SecP256r1MLKEM768",
            secp256r1mlkem768,
            Some(Tls {
                ec_pk: 65,
                ec_sk: 32,
                ec_ss: 32,
                kem_pk: 1184,
                kem_sk: 2400,
                kem_ct: 1088,
                ec_first: true,
                is_x25519: false,
                ec_public: |sk| nc_ecdh::p256::public_from_private(sk).unwrap(),
                ec_shared: |sk, pk| nc_ecdh::p256::shared_secret(sk, pk).unwrap(),
                kem_keypair_derand: mlkem_768::keypair_derand,
                kem_encaps_derand: mlkem_768::encaps_derand,
                kem_decaps: mlkem_768::decaps,
            })
        ),
        set!(
            "SecP384r1MLKEM1024",
            secp384r1mlkem1024,
            Some(Tls {
                ec_pk: 97,
                ec_sk: 48,
                ec_ss: 48,
                kem_pk: 1568,
                kem_sk: 3168,
                kem_ct: 1568,
                ec_first: true,
                is_x25519: false,
                ec_public: |sk| nc_ecdh::p384::public_from_private(sk).unwrap(),
                ec_shared: |sk, pk| nc_ecdh::p384::shared_secret(sk, pk).unwrap(),
                kem_keypair_derand: mlkem_1024::keypair_derand,
                kem_encaps_derand: mlkem_1024::encaps_derand,
                kem_decaps: mlkem_1024::decaps,
            })
        ),
    ]
}

impl Tls {
    /// Offsets (ecdh, kem) inside a concatenation with parts of these lengths.
    fn off(&self, ec_len: usize, kem_len: usize) -> (usize, usize) {
        if self.ec_first {
            (0, ec_len)
        } else {
            (kem_len, 0)
        }
    }
}

/// Records of "key = value" lines; a record ends with the line whose key is `last`.
fn records(name: &str, last: &str) -> Vec<HashMap<String, String>> {
    let text = std::fs::read_to_string(format!("{KAT_DIR}{name}"))
        .unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut out = Vec::new();
    let mut cur = HashMap::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            cur.insert(k.to_string(), v.trim().to_string());
            if k == last {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    out
}

/// Deterministic test RNG with a log of the draws; `fail_at` makes one draw fail.
fn logging_hook(seed: u64, fail_at: Option<usize>) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    let mut s = seed;
    let mut n = 0usize;
    nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        let this = n;
        n += 1;
        if Some(this) == fail_at {
            buf.fill(0x5A);
            return Err(NcError::Rng);
        }
        for b in buf.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s >> 24) as u8;
        }
        log2.lock().unwrap().push(buf.to_vec());
        Ok(())
    })));
    log
}

fn bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

/// Coins whose ECDH scalar is certainly below the group order.
fn coins(set: &Set, seed: u64, keypair: bool) -> Vec<u8> {
    let (n, at) = if keypair {
        (set.kcoins, 64)
    } else {
        (set.ecoins, 32)
    };
    let mut c = bytes(seed, n);
    if matches!(&set.tls, Some(t) if !t.is_x25519) {
        c[at] &= 0x7f;
    }
    c
}

fn be_increment(v: &mut [u8]) {
    for b in v.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

const X25519_LOW: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn constants() {
    assert_eq!(
        (
            xwing::PUBLICKEYBYTES,
            xwing::SECRETKEYBYTES,
            xwing::CIPHERTEXTBYTES,
            xwing::BYTES
        ),
        (1216, 32, 1120, 32)
    );
    assert_eq!((xwing::HPKE_KEM_ID, xwing::TLS_GROUP), (25722, 25722));
    assert_eq!(xwing::LABEL, *b"\\.//^\\");
    assert_eq!(
        (
            x25519mlkem768::GROUP,
            secp256r1mlkem768::GROUP,
            secp384r1mlkem1024::GROUP
        ),
        (4588, 4587, 4589)
    );
    use x25519mlkem768 as a;
    assert_eq!(
        (
            a::CLIENTSHAREBYTES,
            a::SERVERSHAREBYTES,
            a::BYTES,
            a::SECRETKEYBYTES
        ),
        (1216, 1120, 64, 2432)
    );
    use secp256r1mlkem768 as b;
    assert_eq!(
        (
            b::CLIENTSHAREBYTES,
            b::SERVERSHAREBYTES,
            b::BYTES,
            b::SECRETKEYBYTES
        ),
        (1249, 1153, 64, 2432)
    );
    use secp384r1mlkem1024 as c;
    assert_eq!(
        (
            c::CLIENTSHAREBYTES,
            c::SERVERSHAREBYTES,
            c::BYTES,
            c::SECRETKEYBYTES
        ),
        (1665, 1665, 80, 3216)
    );
    assert_eq!(
        (
            a::KEYPAIR_SEEDBYTES,
            b::KEYPAIR_SEEDBYTES,
            c::KEYPAIR_SEEDBYTES
        ),
        (96, 96, 112)
    );
    assert_eq!(
        (
            a::ENCAPS_SEEDBYTES,
            b::ENCAPS_SEEDBYTES,
            c::ENCAPS_SEEDBYTES
        ),
        (64, 64, 80)
    );
}

#[test]
fn xwing_draft_vectors() {
    let recs = records("xwing_draft11.txt", "ss");
    assert_eq!(recs.len(), 3);
    for (i, r) in recs.iter().enumerate() {
        let g = |k: &str| hex::decode(&r[k]);
        let (pk, sk) = xwing::keypair_derand(&g("seed")).unwrap();
        assert_eq!(pk, g("pk"), "vector {i}: pk");
        assert_eq!(sk, g("sk"), "vector {i}: sk");
        let (ct, ss) = xwing::encaps_derand(&pk, &g("eseed")).unwrap();
        assert_eq!(ct, g("ct"), "vector {i}: ct");
        assert_eq!(ss, g("ss"), "vector {i}: ss");
        assert_eq!(
            xwing::decaps(&g("ct"), &g("sk")).unwrap(),
            g("ss"),
            "vector {i}: decaps"
        );
    }
}

#[test]
fn openssl_interop() {
    let sets = sets();
    let recs = records("openssl_interop.txt", "ss");
    assert_eq!(recs.len(), 36);
    let (mut n_enc, mut n_dec) = (0, 0);
    let mut per_group: HashMap<&str, usize> = HashMap::new();
    for (i, r) in recs.iter().enumerate() {
        let set = sets
            .iter()
            .find(|s| s.name == r["group"])
            .unwrap_or_else(|| panic!("group {}", r["group"]));
        let g = |k: &str| hex::decode(&r[k]);
        assert!(r["openssl"].starts_with("OpenSSL 3.5."));
        match r["kind"].as_str() {
            "openssl_encaps" => {
                let (share, sk) = (set.keypair_derand)(&g("keypair_coins")).unwrap();
                assert_eq!(share, g("client_share"), "record {i}: client share");
                assert_eq!(
                    (set.decaps)(&g("server_share"), &sk).unwrap(),
                    g("ss"),
                    "record {i}: decaps"
                );
                n_enc += 1;
            }
            "openssl_decaps" => {
                let (share, ss) =
                    (set.encaps_derand)(&g("client_share"), &g("encaps_coins")).unwrap();
                assert_eq!(share, g("server_share"), "record {i}: server share");
                assert_eq!(ss, g("ss"), "record {i}: encaps secret");
                n_dec += 1;
            }
            k => panic!("unknown kind {k}"),
        }
        *per_group.entry(set.name).or_default() += 1;
    }
    assert_eq!((n_enc, n_dec), (18, 18));
    assert!(per_group.len() == 3 && per_group.values().all(|&n| n == 12));
}

#[test]
fn xwing_from_components() {
    for i in 0..5u64 {
        let seed = bytes(100 + i, 32);
        let eseed = bytes(200 + i, 64);
        let (pk, sk) = xwing::keypair_derand(&seed).unwrap();
        assert_eq!(sk, seed);
        let mut exp = [0u8; 96];
        nc_hash::hash_shake256(&mut exp, &seed);
        let (pk_m, sk_m) =
            nc_mlkem::mlkem_768::keypair_derand(exp[..64].try_into().unwrap()).unwrap();
        let pk_x = nc_x25519::public_from_private(&exp[64..]).unwrap();
        assert_eq!(pk, [&pk_m[..], &pk_x[..]].concat());

        let (ct, ss) = xwing::encaps_derand(&pk, &eseed).unwrap();
        let (ct_m, ss_m) =
            nc_mlkem::mlkem_768::encaps_derand(&pk_m, eseed[..32].try_into().unwrap()).unwrap();
        let ct_x = nc_x25519::public_from_private(&eseed[32..]).unwrap();
        let ss_x = nc_x25519::scalarmult(&eseed[32..], &pk_x).unwrap();
        assert_eq!(ct, [&ct_m[..], &ct_x[..]].concat());
        let want = nc_hash::hash_sha3_256(
            &[&ss_m[..], &ss_x[..], &ct_x[..], &pk_x[..], b"\\.//^\\"].concat(),
        );
        assert_eq!(ss, want);

        assert_eq!(xwing::decaps(&ct, &sk).unwrap(), ss);
        let ss_m2 = nc_mlkem::mlkem_768::decaps(&ct_m, &sk_m).unwrap();
        let ss_x2 = nc_x25519::scalarmult(&exp[64..], &ct_x).unwrap();
        assert_eq!((ss_m2, ss_x2), (ss_m, ss_x));
    }
    // HPKE DeriveKeyPair
    let ikm = b"input keying material of any length";
    let mut seed = [0u8; 32];
    nc_hash::hash_shake256(&mut seed, ikm);
    assert_eq!(
        xwing::derive_keypair(ikm).unwrap(),
        xwing::keypair_derand(&seed).unwrap()
    );
    // ikm has at least 32 bytes: a hardening of this library, the draft states no length
    for n in [0, 1, 31] {
        assert_eq!(
            xwing::derive_keypair(&ikm[..n]).err(),
            Some(NcError::InvalidLength),
            "{n} bytes"
        );
    }
    for n in [32, 33] {
        nc_hash::hash_shake256(&mut seed, &ikm[..n]);
        assert_eq!(
            xwing::derive_keypair(&ikm[..n]).unwrap().1,
            seed,
            "{n} bytes"
        );
    }
}

#[test]
fn tls_groups_from_components() {
    for set in sets().iter().filter(|s| s.tls.is_some()) {
        let t = set.tls.as_ref().unwrap();
        assert_eq!(
            (set.pk, set.sk, set.ct, set.ss, set.kcoins, set.ecoins),
            (
                t.ec_pk + t.kem_pk,
                t.ec_sk + t.kem_sk,
                t.ec_pk + t.kem_ct,
                t.ec_ss + 32,
                64 + t.ec_sk,
                32 + t.ec_sk
            )
        );
        let (eo_pk, ko_pk) = t.off(t.ec_pk, t.kem_pk);
        let (eo_sk, ko_sk) = t.off(t.ec_sk, t.kem_sk);
        let (eo_ct, ko_ct) = t.off(t.ec_pk, t.kem_ct);
        let (eo_ss, ko_ss) = t.off(t.ec_ss, 32);
        for i in 0..5u64 {
            let kc = coins(set, 300 + i, true);
            let ec = coins(set, 400 + i, false);
            let (share, sk) = (set.keypair_derand)(&kc).unwrap();
            let (ek, dk) = (t.kem_keypair_derand)(kc[..64].try_into().unwrap()).unwrap();
            let client_pk = (t.ec_public)(&kc[64..]);
            assert_eq!(
                &share[ko_pk..ko_pk + t.kem_pk],
                &ek[..],
                "{}: share, ML-KEM part",
                set.name
            );
            assert_eq!(
                &share[eo_pk..eo_pk + t.ec_pk],
                &client_pk[..],
                "{}: share, ECDH part",
                set.name
            );
            assert_eq!(
                &sk[ko_sk..ko_sk + t.kem_sk],
                &dk[..],
                "{}: state, ML-KEM part",
                set.name
            );
            assert_eq!(
                &sk[eo_sk..eo_sk + t.ec_sk],
                &kc[64..],
                "{}: state, ECDH part",
                set.name
            );

            let (ct, ss) = (set.encaps_derand)(&share, &ec).unwrap();
            let (kct, kss) = (t.kem_encaps_derand)(&ek, ec[..32].try_into().unwrap()).unwrap();
            assert_eq!(
                &ct[ko_ct..ko_ct + t.kem_ct],
                &kct[..],
                "{}: server share, ML-KEM part",
                set.name
            );
            assert_eq!(
                &ct[eo_ct..eo_ct + t.ec_pk],
                &(t.ec_public)(&ec[32..])[..],
                "{}: server share, ECDH part",
                set.name
            );
            assert_eq!(
                &ss[ko_ss..ko_ss + 32],
                &kss[..],
                "{}: secret, ML-KEM part",
                set.name
            );
            assert_eq!(
                &ss[eo_ss..eo_ss + t.ec_ss],
                &(t.ec_shared)(&ec[32..], &client_pk)[..],
                "{}: secret, ECDH part",
                set.name
            );

            let ss2 = (set.decaps)(&ct, &sk).unwrap();
            assert_eq!(ss2, ss, "{}: decaps", set.name);
            assert_eq!(
                &ss2[ko_ss..ko_ss + 32],
                &(t.kem_decaps)(&kct, &dk).unwrap()[..]
            );
            assert_eq!(
                &ss2[eo_ss..eo_ss + t.ec_ss],
                &(t.ec_shared)(&kc[64..], &ct[eo_ct..eo_ct + t.ec_pk])[..]
            );
        }
    }
}

#[test]
fn randomised_against_derandomised_and_rng_failure() {
    for (si, set) in sets().iter().enumerate() {
        let p_curve = matches!(&set.tls, Some(t) if !t.is_x25519);
        let ec_sk = set.tls.as_ref().map(|t| t.ec_sk);
        for i in 0..5u64 {
            let log = logging_hook(1000 + 10 * si as u64 + i, None);
            let (pk, sk) = (set.keypair)().unwrap();
            let draws: Vec<usize> = log.lock().unwrap().iter().map(|d| d.len()).collect();
            match ec_sk {
                None => assert_eq!(draws, [32], "{}: keypair draws", set.name),
                Some(n) => assert_eq!(draws, [64, n], "{}: keypair draws", set.name),
            }
            let mut c = log.lock().unwrap().concat();
            if p_curve {
                be_increment(&mut c[64..]); // d = c + 1
            }
            assert_eq!(
                (set.keypair_derand)(&c).unwrap(),
                (pk.clone(), sk.clone()),
                "{}: keypair",
                set.name
            );

            log.lock().unwrap().clear();
            let (ct, ss) = (set.encaps)(&pk).unwrap();
            let draws: Vec<usize> = log.lock().unwrap().iter().map(|d| d.len()).collect();
            match ec_sk {
                None => assert_eq!(draws, [64], "{}: encaps draws", set.name),
                Some(n) => assert_eq!(draws, [32, n], "{}: encaps draws", set.name),
            }
            let mut c = log.lock().unwrap().concat();
            if p_curve {
                be_increment(&mut c[32..]);
            }
            assert_eq!(
                (set.encaps_derand)(&pk, &c).unwrap(),
                (ct.clone(), ss.clone()),
                "{}: encaps",
                set.name
            );
            assert_eq!(
                (set.decaps)(&ct, &sk).unwrap(),
                ss,
                "{}: round trip",
                set.name
            );
            assert_eq!(
                (pk.len(), sk.len(), ct.len(), ss.len()),
                (set.pk, set.sk, set.ct, set.ss)
            );
            assert!(ss.iter().any(|&b| b != 0));
        }
        // RNG failure on every draw
        nc_common::set_randombytes_try_hook(None);
        let (pk, _) = (set.keypair)().unwrap();
        let draws = if set.tls.is_some() { 2 } else { 1 };
        for d in 0..draws {
            logging_hook(7, Some(d));
            assert_eq!(
                (set.keypair)(),
                Err(NcError::Rng),
                "{}: keypair, draw {d}",
                set.name
            );
            logging_hook(7, Some(d));
            assert_eq!(
                (set.encaps)(&pk),
                Err(NcError::Rng),
                "{}: encaps, draw {d}",
                set.name
            );
        }
        nc_common::set_randombytes_try_hook(None);
        // the system RNG works too
        let (pk, sk) = (set.keypair)().unwrap();
        let (ct, ss) = (set.encaps)(&pk).unwrap();
        assert_eq!((set.decaps)(&ct, &sk).unwrap(), ss);
    }
}

#[test]
fn wrong_lengths() {
    for set in sets() {
        let (pk, sk) = (set.keypair)().unwrap();
        let (ct, _) = (set.encaps)(&pk).unwrap();
        let kc = coins(&set, 1, true);
        let ec = coins(&set, 2, false);
        let shorter = |v: &[u8]| v[..v.len() - 1].to_vec();
        let longer = |v: &[u8]| [v, &[0u8][..]].concat();
        for f in [
            &shorter as &dyn Fn(&[u8]) -> Vec<u8>,
            &longer,
            &|_: &[u8]| Vec::new(),
        ] {
            assert_eq!(
                (set.keypair_derand)(&f(&kc)),
                Err(NcError::InvalidLength),
                "{}",
                set.name
            );
            assert_eq!(
                (set.encaps)(&f(&pk)),
                Err(NcError::InvalidLength),
                "{}",
                set.name
            );
            assert_eq!(
                (set.encaps_derand)(&f(&pk), &ec),
                Err(NcError::InvalidLength),
                "{}",
                set.name
            );
            assert_eq!(
                (set.encaps_derand)(&pk, &f(&ec)),
                Err(NcError::InvalidLength),
                "{}",
                set.name
            );
            assert_eq!(
                (set.decaps)(&f(&ct), &sk),
                Err(NcError::InvalidLength),
                "{}",
                set.name
            );
            assert_eq!(
                (set.decaps)(&ct, &f(&sk)),
                Err(NcError::InvalidLength),
                "{}",
                set.name
            );
        }
    }
}

#[test]
fn xwing_tamper() {
    let eseed = bytes(5, 64);
    let (pk, sk) = xwing::keypair().unwrap();
    let (ct, ss) = xwing::encaps_derand(&pk, &eseed).unwrap();
    // one bit in many positions of both halves: different secret, never an error
    for i in (0..ct.len()).step_by(7) {
        let mut c = ct.clone();
        c[i] ^= 1 << (i & 7);
        let s = xwing::decaps(&c, &sk).unwrap();
        assert_ne!(s, ss, "ct[{i}]");
    }
    let mut c = ct.clone();
    c[100] ^= 1; // ML-KEM half: implicit rejection
    let s_m = xwing::decaps(&c, &sk).unwrap();
    let mut c = ct.clone();
    c[1088 + 5] ^= 1; // X25519 half
    let s_x = xwing::decaps(&c, &sk).unwrap();
    assert!(s_m != ss && s_x != ss && s_m != s_x);
    let mut k = sk.clone();
    k[0] ^= 1;
    assert_ne!(xwing::decaps(&ct, &k).unwrap(), ss);

    // encapsulation key
    let mut p = pk.clone();
    p[1184 + 3] ^= 1;
    assert_ne!(xwing::encaps_derand(&p, &eseed).unwrap().1, ss);
    let mut p = pk.clone();
    p[1183] ^= 1; // rho: still a valid key
    assert_ne!(xwing::encaps_derand(&p, &eseed).unwrap().1, ss);
    let mut p = pk.clone();
    p[0] = 0xff;
    p[1] |= 0x0f; // coefficient >= q: FIPS 203 Sec. 7.2
    assert_eq!(xwing::encaps_derand(&p, &eseed), Err(NcError::InvalidInput));
    let log = logging_hook(3, None);
    assert_eq!(xwing::encaps(&p), Err(NcError::InvalidInput));
    assert!(
        log.lock().unwrap().is_empty(),
        "no randomness drawn for a rejected key"
    );
    nc_common::set_randombytes_try_hook(None);

    // low-order X25519 values are NOT rejected by X-Wing (the draft has no all-zero check)
    for low in X25519_LOW {
        let low = hex::decode(low);
        let mut p = pk.clone();
        p[1184..].copy_from_slice(&low);
        assert!(xwing::encaps_derand(&p, &eseed).is_ok());
        let mut c = ct.clone();
        c[1088..].copy_from_slice(&low);
        assert_ne!(xwing::decaps(&c, &sk).unwrap(), ss);
    }
}

#[test]
fn tls_tamper() {
    for set in sets().iter().filter(|s| s.tls.is_some()) {
        let t = set.tls.as_ref().unwrap();
        let n = set.name;
        let (eo_pk, ko_pk) = t.off(t.ec_pk, t.kem_pk);
        let (eo_sk, ko_sk) = t.off(t.ec_sk, t.kem_sk);
        let (eo_ct, ko_ct) = t.off(t.ec_pk, t.kem_ct);
        let (eo_ss, ko_ss) = t.off(t.ec_ss, 32);
        let kc = coins(set, 11, true);
        let ec = coins(set, 12, false);
        let (share, sk) = (set.keypair_derand)(&kc).unwrap();
        let (ct, ss) = (set.encaps_derand)(&share, &ec).unwrap();
        let kem_part = |s: &[u8]| s[ko_ss..ko_ss + 32].to_vec();
        let ec_part = |s: &[u8]| s[eo_ss..eo_ss + t.ec_ss].to_vec();

        // server share, ML-KEM half: implicit rejection
        for i in (0..t.kem_ct).step_by(97) {
            let mut c = ct.clone();
            c[ko_ct + i] ^= 1 << (i & 7);
            let s = (set.decaps)(&c, &sk).unwrap();
            assert_ne!(kem_part(&s), kem_part(&ss), "{n}: ML-KEM part must differ");
            assert_eq!(ec_part(&s), ec_part(&ss), "{n}: ECDH part unchanged");
        }
        // server / client share, ECDH half
        if t.is_x25519 {
            let mut c = ct.clone();
            c[eo_ct + 7] ^= 1;
            let s = (set.decaps)(&c, &sk).unwrap();
            assert!(ec_part(&s) != ec_part(&ss) && kem_part(&s) == kem_part(&ss));
            for low in X25519_LOW {
                let low = hex::decode(low);
                let mut c = ct.clone();
                c[eo_ct..eo_ct + 32].copy_from_slice(&low);
                assert_eq!(
                    (set.decaps)(&c, &sk),
                    Err(NcError::InvalidInput),
                    "{n}: decaps, low-order point"
                );
                let mut p = share.clone();
                p[eo_pk..eo_pk + 32].copy_from_slice(&low);
                assert_eq!(
                    (set.encaps_derand)(&p, &ec),
                    Err(NcError::InvalidInput),
                    "{n}: encaps, low-order point"
                );
                assert_eq!(
                    (set.encaps)(&p),
                    Err(NcError::InvalidInput),
                    "{n}: encaps, low-order point"
                );
            }
        } else {
            for pos in [0, 1, 40, t.ec_pk - 1] {
                let mut c = ct.clone();
                c[eo_ct + pos] ^= 1;
                assert_eq!(
                    (set.decaps)(&c, &sk),
                    Err(NcError::InvalidInput),
                    "{n}: decaps, invalid point"
                );
                let mut p = share.clone();
                p[eo_pk + pos] ^= 1;
                assert_eq!(
                    (set.encaps_derand)(&p, &ec),
                    Err(NcError::InvalidInput),
                    "{n}: encaps, invalid point"
                );
                let log = logging_hook(9, None);
                assert_eq!((set.encaps)(&p), Err(NcError::InvalidInput));
                assert!(log.lock().unwrap().is_empty());
                nc_common::set_randombytes_try_hook(None);
            }
            let mut c = ct.clone();
            c[eo_ct] = 0x02;
            assert_eq!(
                (set.decaps)(&c, &sk),
                Err(NcError::InvalidInput),
                "{n}: compressed point"
            );
            let mut c = ct.clone();
            c[eo_ct..eo_ct + t.ec_pk].fill(0);
            assert_eq!(
                (set.decaps)(&c, &sk),
                Err(NcError::InvalidInput),
                "{n}: zero point"
            );
            let mut c = ct.clone();
            c[eo_ct..eo_ct + t.ec_pk].copy_from_slice(&share[eo_pk..eo_pk + t.ec_pk]);
            let s = (set.decaps)(&c, &sk).unwrap();
            assert!(
                ec_part(&s) != ec_part(&ss) && kem_part(&s) == kem_part(&ss),
                "{n}: other valid point"
            );
        }
        // client share, ML-KEM half
        let mut p = share.clone();
        p[ko_pk] = 0xff;
        p[ko_pk + 1] |= 0x0f;
        assert_eq!(
            (set.encaps_derand)(&p, &ec),
            Err(NcError::InvalidInput),
            "{n}: invalid ML-KEM key"
        );
        let log = logging_hook(9, None);
        assert_eq!((set.encaps)(&p), Err(NcError::InvalidInput));
        assert!(
            log.lock().unwrap().is_empty(),
            "{n}: nothing drawn for a rejected share"
        );
        nc_common::set_randombytes_try_hook(None);
        let mut p = share.clone();
        p[ko_pk + t.kem_pk - 1] ^= 1;
        assert_ne!(
            kem_part(&(set.encaps_derand)(&p, &ec).unwrap().1),
            kem_part(&ss)
        );

        // damaged private state
        let mut k = sk.clone();
        k[ko_sk + t.kem_sk - 65] ^= 1; // last byte of the embedded ek: hash check fails
        assert_eq!(
            (set.decaps)(&ct, &k),
            Err(NcError::Internal),
            "{n}: damaged dk"
        );
        let mut k = sk.clone();
        k[ko_sk + 10] ^= 1;
        assert_ne!(kem_part(&(set.decaps)(&ct, &k).unwrap()), kem_part(&ss));
        if !t.is_x25519 {
            for fill in [0x00u8, 0xff] {
                let mut k = sk.clone();
                k[eo_sk..eo_sk + t.ec_sk].fill(fill);
                assert_eq!(
                    (set.decaps)(&ct, &k),
                    Err(NcError::Internal),
                    "{n}: invalid scalar in state"
                );
                let mut c = kc.clone();
                c[64..].fill(fill);
                assert_eq!(
                    (set.keypair_derand)(&c),
                    Err(NcError::Internal),
                    "{n}: invalid scalar in coins"
                );
                let mut c = ec.clone();
                c[32..].fill(fill);
                assert_eq!(
                    (set.encaps_derand)(&share, &c),
                    Err(NcError::Internal),
                    "{n}: invalid scalar in coins"
                );
            }
        }
    }
}

/// All four constructions on a 256 KiB stack (ML-KEM-1024 state; the Rust port keeps its
/// polynomial vectors on the stack).
#[test]
fn small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            for set in sets() {
                let (pk, sk) = (set.keypair)().unwrap();
                let (mut ct, ss) = (set.encaps)(&pk).unwrap();
                assert_eq!((set.decaps)(&ct, &sk).unwrap(), ss);
                let i = if set.name == "X-Wing" || set.name == "X25519MLKEM768" {
                    5
                } else {
                    ct.len() - 5
                };
                ct[i] ^= 1; // inside the ML-KEM ciphertext
                assert_ne!((set.decaps)(&ct, &sk).unwrap(), ss);
            }
        })
        .expect("spawn");
    handle.join().expect("nc_hybrid failed on a 256 KiB stack");
}

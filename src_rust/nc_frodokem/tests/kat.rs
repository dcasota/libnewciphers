//! FrodoKEM tests, mirroring `tests/test_frodokem.c`:
//! 1. KAT: regenerates the upstream files `FrodoKEM/KAT/PQCkemKAT_<sk>[_shake].rsp`
//!    (PQCrypto-LWEKE v1.1) with the NIST AES-256 CTR_DRBG:
//!    - every record of the trimmed files `tests/kat/frodokem/PQCkemKAT_<sk>[_shake].rsp` (the
//!      first 2 vectors) is compared field by field, and
//!    - all 100 vectors are compared through the SHA-256 of the regenerated `.rsp` text with
//!      the SHA-256 of the full upstream file. That reference digest is not copied into this
//!      file: it is read from `tests/test_frodokem.c` at test time.
//! 2. Round trips; implicit rejection: a tampered ciphertext (also in the salt) gives exactly
//!    F(ct || s), a wrong secret matrix a different key; length checks; the randomness requests;
//!    RNG failure; all sets on a thread with a small stack.

use nc_common::keccak::{shake128, shake256};
use nc_common::sha2::Sha256;
use nc_common::{hex, NcError, NistCtrDrbg};
use nc_frodokem::{
    frodokem_1344_aes, frodokem_1344_shake, frodokem_640_aes, frodokem_640_shake, frodokem_976_aes,
    frodokem_976_shake,
};

type KeypairFn = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type EncapsFn = fn(&[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;
type DecapsFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;

struct Set {
    name: &'static str,
    rsp: &'static str,
    pklen: usize,
    sklen: usize,
    ctlen: usize,
    sslen: usize,
    /// bytes of the two RNG requests: keypair (s || seed_SE || z), encaps (mu || salt)
    requests: [usize; 2],
    shake256: bool,
    keypair: KeypairFn,
    encaps: EncapsFn,
    decaps: DecapsFn,
}

macro_rules! set {
    ($name:literal, $rsp:literal, $m:ident, $mu:literal, $s256:literal) => {
        Set {
            name: $name,
            rsp: $rsp,
            pklen: $m::PUBLICKEYBYTES,
            sklen: $m::SECRETKEYBYTES,
            ctlen: $m::CIPHERTEXTBYTES,
            sslen: $m::BYTES,
            requests: [3 * $m::BYTES + 16, $mu + 2 * $m::BYTES],
            shake256: $s256,
            keypair: $m::keypair,
            encaps: $m::encaps,
            decaps: $m::decaps,
        }
    };
}

const SETS: [Set; 6] = [
    set!(
        "FrodoKEM-640-AES",
        "PQCkemKAT_19888.rsp",
        frodokem_640_aes,
        16,
        false
    ),
    set!(
        "FrodoKEM-640-SHAKE",
        "PQCkemKAT_19888_shake.rsp",
        frodokem_640_shake,
        16,
        false
    ),
    set!(
        "FrodoKEM-976-AES",
        "PQCkemKAT_31296.rsp",
        frodokem_976_aes,
        24,
        true
    ),
    set!(
        "FrodoKEM-976-SHAKE",
        "PQCkemKAT_31296_shake.rsp",
        frodokem_976_shake,
        24,
        true
    ),
    set!(
        "FrodoKEM-1344-AES",
        "PQCkemKAT_43088.rsp",
        frodokem_1344_aes,
        32,
        true
    ),
    set!(
        "FrodoKEM-1344-SHAKE",
        "PQCkemKAT_43088_shake.rsp",
        frodokem_1344_shake,
        32,
        true
    ),
];

fn repo_file(rel: &str) -> String {
    let path = format!("{}/../../{}", env!("CARGO_MANIFEST_DIR"), rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"))
}

/// The SHA-256 of the full upstream `.rsp` (100 vectors, LF line endings) as recorded in the C
/// test `tests/test_frodokem.c` next to the name of the trimmed file.
fn upstream_digest(rsp: &str) -> String {
    let c = repo_file("tests/test_frodokem.c");
    let at = c
        .find(&format!("\"{rsp}\""))
        .expect("rsp name in test_frodokem.c");
    c[at + rsp.len() + 2..]
        .split('"')
        .find(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("SHA-256 in test_frodokem.c")
        .to_string()
}

/// One record of a `.rsp` file.
#[derive(Default)]
struct Record {
    count: usize,
    seed: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

fn parse_rsp(text: &str) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        if k == "count" {
            out.push(Record {
                count: v.trim().parse().unwrap(),
                ..Default::default()
            });
            continue;
        }
        let r = out.last_mut().expect("count first");
        match k {
            "seed" => r.seed = hex::decode(v),
            "pk" => r.pk = hex::decode(v),
            "sk" => r.sk = hex::decode(v),
            "ct" => r.ct = hex::decode(v),
            "ss" => r.ss = hex::decode(v),
            _ => panic!("unknown field {k}"),
        }
    }
    out
}

fn kat(p: &Set) {
    let records = parse_rsp(&repo_file(&format!("tests/kat/frodokem/{}", p.rsp)));
    assert_eq!(
        records.len(),
        2,
        "{}: the trimmed KAT file has 2 vectors",
        p.name
    );

    // the 100 seeds of PQCgenKAT_kem: DRBG seeded with 00 01 .. 2F
    let entropy: [u8; 48] = std::array::from_fn(|i| i as u8);
    let mut drbg = NistCtrDrbg::new(&entropy);
    let seeds: Vec<[u8; 48]> = (0..100)
        .map(|_| {
            let mut s = [0u8; 48];
            drbg.fill(&mut s);
            s
        })
        .collect();

    let mut h = Sha256::new();
    h.update(format!("# {}\n\n", p.name).as_bytes());
    let mut nfield = 0;
    for (i, seed) in seeds.iter().enumerate() {
        nc_common::set_randombytes_nist_drbg(seed);
        let (pk, sk) = (p.keypair)().unwrap();
        let (ct, ss) = (p.encaps)(&pk).unwrap();
        let ss2 = (p.decaps)(&ct, &sk).unwrap();
        assert_eq!(ss, ss2, "{} KAT {i} decaps", p.name);
        assert_eq!(
            (pk.len(), sk.len(), ct.len(), ss.len()),
            (p.pklen, p.sklen, p.ctlen, p.sslen)
        );

        h.update(format!("count = {i}\n").as_bytes());
        for (label, value) in [
            ("seed", &seed[..]),
            ("pk", &pk[..]),
            ("sk", &sk[..]),
            ("ct", &ct[..]),
            ("ss", &ss[..]),
        ] {
            h.update(format!("{label} = {}\n", hex::encode_upper(value)).as_bytes());
        }
        h.update(b"\n");

        if let Some(r) = records.get(i) {
            assert_eq!(r.count, i);
            assert_eq!(r.seed, seed, "{} KAT {i} seed mismatch", p.name);
            assert_eq!(r.pk, pk, "{} KAT {i} pk mismatch", p.name);
            assert_eq!(r.sk, sk, "{} KAT {i} sk mismatch", p.name);
            assert_eq!(r.ct, ct, "{} KAT {i} ct mismatch", p.name);
            assert_eq!(r.ss, ss, "{} KAT {i} ss mismatch", p.name);
            // decapsulating the ciphertext of the file with the key of the file
            assert_eq!(
                (p.decaps)(&r.ct, &r.sk).unwrap(),
                r.ss,
                "{} KAT {i} decaps of the file's ct",
                p.name
            );
            nfield += 1;
        }
    }
    nc_common::set_randombytes_hook(None);
    assert_eq!(nfield, 2);
    let digest = hex::encode(&h.finalize());
    assert_eq!(
        digest,
        upstream_digest(p.rsp),
        "{} KAT: SHA-256 of the regenerated rsp != upstream",
        p.name
    );
    println!(
        "{} KAT: {nfield} vectors field-compared, 100 vectors digest-compared",
        p.name
    );
}

#[test]
fn kat_frodokem_640_aes() {
    kat(&SETS[0]);
}

#[test]
fn kat_frodokem_640_shake() {
    kat(&SETS[1]);
}

#[test]
fn kat_frodokem_976_aes() {
    kat(&SETS[2]);
}

#[test]
fn kat_frodokem_976_shake() {
    kat(&SETS[3]);
}

#[test]
fn kat_frodokem_1344_aes() {
    kat(&SETS[4]);
}

#[test]
fn kat_frodokem_1344_shake() {
    kat(&SETS[5]);
}

/// F(ct || s): the shared secret of an implicitly rejected ciphertext.
fn reject_key(p: &Set, ct: &[u8], sk: &[u8]) -> Vec<u8> {
    let input = [ct, &sk[..p.sslen]].concat();
    let mut out = vec![0u8; p.sslen];
    if p.shake256 {
        shake256(&input, &mut out);
    } else {
        shake128(&input, &mut out);
    }
    out
}

#[test]
fn roundtrip_and_implicit_rejection() {
    for p in &SETS {
        for i in 0..2usize {
            let (pk, mut sk) = (p.keypair)().unwrap();
            assert_eq!(
                &sk[p.sslen..p.sslen + p.pklen],
                &pk[..],
                "{}: sk holds pk",
                p.name
            );
            let (mut ct, ss) = (p.encaps)(&pk).unwrap();
            assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss, "{} round trip", p.name);
            // tampered ciphertext in c1, c2 and the salt -> F(ct' || s)
            for at in [(i * 997 + 13) % p.ctlen, p.ctlen - 40, p.ctlen - 1] {
                ct[at] ^= 0x04;
                let rejected = (p.decaps)(&ct, &sk).unwrap();
                assert_ne!(rejected, ss, "{} tampered byte {at}", p.name);
                assert_eq!(rejected, reject_key(p, &ct, &sk), "{} F(ct || s)", p.name);
                ct[at] ^= 0x04;
            }
            assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss);
            // wrong secret matrix S
            let at = p.sslen + p.pklen + i;
            sk[at] ^= 0x01;
            assert_ne!((p.decaps)(&ct, &sk).unwrap(), ss, "{} wrong S", p.name);
            sk[at] ^= 0x01;
            assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss);
        }
        // two encapsulations for one key differ
        let (pk, sk) = (p.keypair)().unwrap();
        let (ct1, ss1) = (p.encaps)(&pk).unwrap();
        let (ct2, ss2) = (p.encaps)(&pk).unwrap();
        assert!(ct1 != ct2 && ss1 != ss2);
        // wrong lengths are errors
        let e = NcError::InvalidLength;
        assert_eq!((p.encaps)(&pk[..p.pklen - 1]).unwrap_err(), e);
        assert_eq!((p.encaps)(&[pk.clone(), vec![0]].concat()).unwrap_err(), e);
        assert_eq!((p.encaps)(&[]).unwrap_err(), e);
        assert_eq!((p.decaps)(&ct1[..p.ctlen - 1], &sk).unwrap_err(), e);
        assert_eq!(
            (p.decaps)(&[ct1.clone(), vec![0]].concat(), &sk).unwrap_err(),
            e
        );
        assert_eq!((p.decaps)(&ct1, &sk[..p.sklen - 1]).unwrap_err(), e);
        assert_eq!(
            (p.decaps)(&ct1, &[sk.clone(), vec![0]].concat()).unwrap_err(),
            e
        );
    }
}

/// `keypair` asks once for s || seed_SE || z, `encaps` once for mu || salt, as the C code
/// (the split matters for the DRBG of the KAT files); `decaps` uses no randomness.
#[test]
fn randomness_requests() {
    use std::sync::{Arc, Mutex};
    for p in &SETS {
        let log = Arc::new(Mutex::new(Vec::<usize>::new()));
        let l2 = log.clone();
        nc_common::set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
            l2.lock().unwrap().push(buf.len());
            buf.fill(0x42);
        })));
        let (pk, sk) = (p.keypair)().unwrap();
        let (ct, ss) = (p.encaps)(&pk).unwrap();
        assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss);
        nc_common::set_randombytes_hook(None);
        assert_eq!(*log.lock().unwrap(), p.requests.to_vec(), "{}", p.name);
        assert_eq!(
            &sk[..p.sslen],
            &vec![0x42; p.sslen][..],
            "s is the first part"
        );
    }
}

/// A failing random number generator makes `keypair` and `encaps` fail; nothing is returned.
#[test]
fn rng_failure() {
    for p in &SETS {
        let (pk, _) = (p.keypair)().unwrap();
        nc_common::set_randombytes_try_hook(Some(Box::new(|_buf: &mut [u8]| Err(NcError::Rng))));
        let kp = (p.keypair)();
        let enc = (p.encaps)(&pk);
        nc_common::set_randombytes_hook(None);
        assert_eq!(kp.unwrap_err(), NcError::Rng, "{}", p.name);
        assert_eq!(enc.unwrap_err(), NcError::Rng, "{}", p.name);
    }
}

/// All sets on a thread with a 128 KiB stack: the port keeps its matrices on the heap.
#[test]
fn small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            for p in &SETS {
                let (pk, sk) = (p.keypair)().unwrap();
                let (mut ct, ss) = (p.encaps)(&pk).unwrap();
                assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss);
                ct[5] ^= 1;
                assert_ne!((p.decaps)(&ct, &sk).unwrap(), ss);
            }
        })
        .expect("spawn");
    handle.join().expect("FrodoKEM failed on a 128 KiB stack");
}

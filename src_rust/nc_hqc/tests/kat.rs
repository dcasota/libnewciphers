//! HQC tests, mirroring `tests/test_hqc.c`:
//! 1. KAT: regenerates the upstream `PQCkemKAT_32.rsp` (HQC v5.1.1, kats/ref/hqc-{1,3,5}) with
//!    the NIST AES-256 CTR_DRBG:
//!    - every record of the trimmed files `tests/kat/hqc/PQCkemKAT_32_hqc-<n>.rsp` (the first
//!      5 vectors) is compared field by field, and
//!    - all 100 vectors are compared through the SHA-256 of the regenerated `.rsp` text with
//!      the SHA-256 of the full upstream file. That reference digest is not copied into this
//!      file: it is read from `tests/test_hqc.c` at test time.
//! 2. Round trips, implicit rejection for tampered ciphertexts and wrong keys, length checks.
//! 3. Internals: the computed constant tables against the C headers, GF(2^8), the
//!    Reed-Solomon and concatenated decoders with injected errors, GF(2)[X] multiplication
//!    against a bit-by-bit model.

use nc_common::sha2::Sha256;
use nc_common::{hex, NcError, NistCtrDrbg};
use nc_hqc::{hqc_1, hqc_3, hqc_5, testing};

type KeypairFn = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type EncapsFn = fn(&[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;
type DecapsFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;

struct Set {
    name: &'static str,
    level: u8,
    rsp: &'static str,
    pklen: usize,
    sklen: usize,
    ctlen: usize,
    sslen: usize,
    keypair: KeypairFn,
    encaps: EncapsFn,
    decaps: DecapsFn,
}

macro_rules! set {
    ($name:literal, $level:literal, $m:ident) => {
        Set {
            name: $name,
            level: $level,
            rsp: concat!("PQCkemKAT_32_hqc-", $level, ".rsp"),
            pklen: $m::PUBLICKEYBYTES,
            sklen: $m::SECRETKEYBYTES,
            ctlen: $m::CIPHERTEXTBYTES,
            sslen: $m::BYTES,
            keypair: $m::keypair,
            encaps: $m::encaps,
            decaps: $m::decaps,
        }
    };
}

const HQC1: Set = set!("HQC-1", 1, hqc_1);
const HQC3: Set = set!("HQC-3", 3, hqc_3);
const HQC5: Set = set!("HQC-5", 5, hqc_5);

fn repo_file(rel: &str) -> String {
    let path = format!("{}/../../{}", env!("CARGO_MANIFEST_DIR"), rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"))
}

/// The SHA-256 of the full upstream `.rsp` (100 vectors, LF line endings) as recorded in the C
/// test `tests/test_hqc.c` next to the name of the trimmed file.
fn upstream_digest(rsp: &str) -> String {
    let c = repo_file("tests/test_hqc.c");
    let at = c
        .find(&format!("\"{rsp}\""))
        .expect("rsp name in test_hqc.c");
    c[at + rsp.len() + 2..]
        .split('"')
        .find(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("SHA-256 in test_hqc.c")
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
    let records = parse_rsp(&repo_file(&format!("tests/kat/hqc/{}", p.rsp)));
    assert_eq!(
        records.len(),
        5,
        "{}: the trimmed KAT file has 5 vectors",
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
    assert_eq!(nfield, 5);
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
fn kat_hqc_1() {
    kat(&HQC1);
}

#[test]
fn kat_hqc_3() {
    kat(&HQC3);
}

#[test]
fn kat_hqc_5() {
    kat(&HQC5);
}

fn roundtrip(p: &Set, iters: usize) {
    for i in 0..iters {
        let (pk, mut sk) = (p.keypair)().unwrap();
        let (mut ct, ss) = (p.encaps)(&pk).unwrap();
        assert_eq!(
            (p.decaps)(&ct, &sk).unwrap(),
            ss,
            "{} round-trip shared secret mismatch",
            p.name
        );
        // tampered ciphertext -> implicit rejection: a different (pseudorandom) ss, no error;
        // one position in each of u, v and the salt
        let pos = [(i * 997) % p.ctlen, p.ctlen / 2 + 3 * i, p.ctlen - 1 - i];
        for &at in &pos {
            ct[at] ^= 0x04;
            let rejected = (p.decaps)(&ct, &sk).unwrap();
            assert_ne!(
                rejected, ss,
                "{} tampered ciphertext (byte {at}) gave the same ss",
                p.name
            );
            // the rejection key is deterministic
            assert_eq!((p.decaps)(&ct, &sk).unwrap(), rejected);
            ct[at] ^= 0x04;
        }
        assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss);
        // wrong secret key
        sk[i % p.sklen] ^= 0x01;
        assert_ne!(
            (p.decaps)(&ct, &sk).unwrap(),
            ss,
            "{} wrong sk gave the same ss",
            p.name
        );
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
    assert_eq!((p.decaps)(&ct1, &sk[..31]).unwrap_err(), e);
    assert_eq!(
        (p.decaps)(&ct1, &[sk.clone(), vec![0]].concat()).unwrap_err(),
        e
    );
}

#[test]
fn roundtrip_hqc_1() {
    roundtrip(&HQC1, 5);
}

#[test]
fn roundtrip_hqc_3() {
    roundtrip(&HQC3, 5);
}

#[test]
fn roundtrip_hqc_5() {
    roundtrip(&HQC5, 5);
}

/// `keypair` asks for 32 random bytes once; `encaps` asks for k bytes and then for 16 bytes
/// (the split matters for the DRBG of the KAT files); `decaps` uses no randomness.
#[test]
fn randomness_requests() {
    use std::sync::{Arc, Mutex};
    for p in [&HQC1, &HQC3, &HQC5] {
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
        let k = testing::code_params(p.level).1;
        assert_eq!(*log.lock().unwrap(), vec![32, k, 16], "{}", p.name);
        assert_eq!(sk, vec![0x42; 32], "the secret key is the master seed");
    }
}

/// A failing random number generator makes `keypair` and `encaps` fail (first and second
/// request); no key, ciphertext or shared secret is returned.
#[test]
fn rng_failure() {
    for p in [&HQC1, &HQC3, &HQC5] {
        let (pk, _) = (p.keypair)().unwrap();
        for good_calls in 0..2usize {
            let mut left = good_calls;
            nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
                if left == 0 {
                    return Err(NcError::Rng);
                }
                left -= 1;
                buf.fill(0x42);
                Ok(())
            })));
            let kp = (p.keypair)();
            let enc = (p.encaps)(&pk);
            nc_common::set_randombytes_hook(None);
            if good_calls == 0 {
                assert_eq!(kp.unwrap_err(), NcError::Rng, "{}", p.name);
            } else {
                assert!(kp.is_ok(), "{}: keypair needs one request only", p.name);
            }
            // the hook state was used up by keypair when good_calls == 1: encaps fails on its
            // first request then, and on its first request for good_calls == 0 as well
            assert_eq!(enc.unwrap_err(), NcError::Rng, "{}", p.name);
        }
        // encaps: the second request (the salt) fails
        let mut left = 1usize;
        nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
            if left == 0 {
                return Err(NcError::Rng);
            }
            left -= 1;
            buf.fill(0x42);
            Ok(())
        })));
        let enc = (p.encaps)(&pk);
        nc_common::set_randombytes_hook(None);
        assert_eq!(enc.unwrap_err(), NcError::Rng, "{}", p.name);
    }
}

/// HQC-5 (the largest set) on a thread with a 128 KiB stack: the port keeps its vectors on the
/// heap (a Windows thread has 1 MiB by default; the C reference code needs about 200 KiB).
#[test]
fn small_stack() {
    let handle = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            for p in [&HQC1, &HQC3, &HQC5] {
                let (pk, sk) = (p.keypair)().unwrap();
                let (mut ct, ss) = (p.encaps)(&pk).unwrap();
                assert_eq!((p.decaps)(&ct, &sk).unwrap(), ss);
                ct[5] ^= 1;
                assert_ne!((p.decaps)(&ct, &sk).unwrap(), ss);
            }
        })
        .expect("spawn");
    handle.join().expect("HQC failed on a 128 KiB stack");
}

// ---------------- internals ----------------

/// Strips C comments and returns every integer literal between the first `{` after `start`
/// and the matching `};`.
fn c_array(text: &str, start: &str) -> Vec<u64> {
    let at = text
        .find(start)
        .unwrap_or_else(|| panic!("{start} not found"));
    let body = &text[at..];
    let body = &body[body.find('{').unwrap()..body.find("};").unwrap()];
    numbers(body)
}

fn numbers(body: &str) -> Vec<u64> {
    // remove /* ... */ and // ... comments
    let mut clean = String::new();
    let mut rest = body;
    while let Some(i) = rest.find("/*") {
        clean.push_str(&rest[..i]);
        rest = &rest[i + rest[i..].find("*/").expect("comment end") + 2..];
    }
    clean.push_str(rest);
    let clean: String = clean
        .lines()
        .map(|l| l.split("//").next().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    clean
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| match t.strip_prefix("0x") {
            Some(hx) => u64::from_str_radix(hx, 16).unwrap(),
            None => t.parse().unwrap_or_else(|_| panic!("not a number: {t}")),
        })
        .collect()
}

#[test]
fn constant_tables_match_the_c_headers() {
    let gf_h = repo_file("src/hqc/upstream/ref/gf.h");
    let gf_exp = c_array(&gf_h, "gf_exp[258] =");
    assert_eq!(gf_exp.len(), 258);
    for level in [1u8, 3, 5] {
        let (n1, k, t, _) = testing::code_params(level);
        assert_eq!(
            testing::gf_exp(level)
                .iter()
                .map(|&x| x as u64)
                .collect::<Vec<_>>(),
            gf_exp
        );

        let params_h = repo_file(&format!("src/hqc/upstream/ref/hqc-{level}/parameters.h"));
        let at = params_h.find("#define RS_POLY_COEFS").unwrap();
        let mut def = String::new();
        for line in params_h[at..].lines() {
            def.push_str(line.split("///").next().unwrap().trim_end_matches('\\'));
            def.push(' ');
            if !line.trim_end().ends_with('\\') {
                break;
            }
        }
        let coefs = numbers(def.trim_start_matches("#define RS_POLY_COEFS"));
        assert_eq!(
            coefs.len(),
            2 * t + 1,
            "HQC-{level} generator polynomial length"
        );
        assert_eq!(
            testing::rs_generator(level)
                .iter()
                .map(|&x| x as u64)
                .collect::<Vec<_>>(),
            coefs,
            "HQC-{level} RS_POLY_COEFS"
        );

        let rs_h = repo_file(&format!("src/hqc/upstream/ref/hqc-{level}/reed_solomon.h"));
        let alpha = c_array(&rs_h, "alpha_ij_pow[");
        assert_eq!(alpha.len(), 2 * t * (n1 - 1));
        assert_eq!(
            testing::alpha_ij_pow(level)
                .iter()
                .map(|&x| x as u64)
                .collect::<Vec<_>>(),
            alpha,
            "HQC-{level} alpha_ij_pow"
        );
        let eval = c_array(&rs_h, "eval_alpha_pow[PARAM_K][PARAM_T] =");
        assert_eq!(eval.len(), k * t);
        assert_eq!(
            testing::eval_alpha_pow(level)
                .iter()
                .map(|&x| x as u64)
                .collect::<Vec<_>>(),
            eval,
            "HQC-{level} eval_alpha_pow"
        );
    }
}

/// Bit-by-bit multiplication in GF(2^8) mod x^8 + x^4 + x^3 + x + 1.
fn gf_mul_model(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut r) = (a as u16, b, 0u16);
    while b != 0 {
        if b & 1 == 1 {
            r ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= 0x11B;
        }
        b >>= 1;
    }
    r as u8
}

#[test]
fn gf256_arithmetic() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            assert_eq!(testing::gf_mul(a, b), gf_mul_model(a, b), "{a} * {b}");
        }
        let inv = testing::gf_inverse(a);
        assert_eq!(testing::gf_mul(a, inv), (a != 0) as u8, "inverse of {a}");
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 11) % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

#[test]
fn reed_solomon_corrects_up_to_t_errors() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for level in [1u8, 3, 5] {
        let (n1, k, t, _) = testing::code_params(level);
        for it in 0..60 {
            let msg = rng.bytes(k);
            let cdw = testing::rs_encode(level, &msg);
            assert_eq!(cdw.len(), n1);
            assert_eq!(&cdw[n1 - k..], &msg[..], "systematic code");
            assert_eq!(testing::rs_decode(level, &cdw), msg, "no errors");
            // nerr distinct error positions, anywhere in the codeword
            let nerr = it % (t + 1);
            let mut bad = cdw.clone();
            let mut positions: Vec<usize> = Vec::new();
            while positions.len() < nerr {
                let pos = rng.below(n1);
                if !positions.contains(&pos) {
                    positions.push(pos);
                    bad[pos] ^= 1 + rng.below(255) as u8;
                }
            }
            assert_eq!(
                testing::rs_decode(level, &bad),
                msg,
                "HQC-{level}: {nerr} errors at {positions:?}"
            );
        }
    }
}

#[test]
fn concatenated_code_decodes_noisy_codewords() {
    let mut rng = Rng(0x0fed_cba9_8765_4321);
    for level in [1u8, 3, 5] {
        let (n1, k, t, mult) = testing::code_params(level);
        let n2 = 128 * mult;
        for _ in 0..10 {
            let msg = rng.bytes(k);
            let em = testing::code_encode(level, &msg);
            assert_eq!(em.len() * 64, n1 * n2);
            assert_eq!(testing::code_decode(level, &em), msg);
            // light noise everywhere (well inside the Reed-Muller decoding radius) ...
            let mut noisy = em.clone();
            for block in 0..n1 {
                for _ in 0..n2 / 8 {
                    let bit = block * n2 + rng.below(n2);
                    noisy[bit / 64] ^= 1 << (bit % 64);
                }
            }
            // ... and t blocks destroyed completely (left to the Reed-Solomon decoder)
            let first = rng.below(n1 - t);
            for block in first..first + t {
                for w in noisy[block * n2 / 64..(block + 1) * n2 / 64].iter_mut() {
                    *w = rng.next();
                }
            }
            assert_eq!(testing::code_decode(level, &noisy), msg, "HQC-{level}");
        }
    }
}

/// Bit-by-bit multiplication modulo X^n - 1.
fn vect_mul_model(n: usize, a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut o = vec![0u64; n.div_ceil(64)];
    let bits = |v: &[u64]| -> Vec<usize> {
        (0..n)
            .filter(|&i| (v[i / 64] >> (i % 64)) & 1 == 1)
            .collect()
    };
    let (sa, sb) = (bits(a), bits(b));
    for &i in &sa {
        for &j in &sb {
            let k = (i + j) % n;
            o[k / 64] ^= 1 << (k % 64);
        }
    }
    o
}

#[test]
fn gf2x_multiplication_matches_the_model() {
    let mut rng = Rng(0x0bad_cafe_dead_beef);
    for level in [1u8, 3, 5] {
        let n = testing::n(level);
        let words = n.div_ceil(64);
        let last_mask = (1u64 << (n % 64)) - 1;
        // sparse * dense and sparse * sparse, as in the scheme
        let dense: Vec<u64> = (0..words)
            .map(|i| {
                if i + 1 == words {
                    rng.next() & last_mask
                } else {
                    rng.next()
                }
            })
            .collect();
        let mut sparse = vec![0u64; words];
        for _ in 0..70 {
            let bit = rng.below(n);
            sparse[bit / 64] |= 1 << (bit % 64);
        }
        // include the highest and lowest coefficient
        sparse[0] |= 1;
        sparse[(n - 1) / 64] |= 1 << ((n - 1) % 64);
        let expected = vect_mul_model(n, &sparse, &dense);
        assert_eq!(
            testing::vect_mul(level, &sparse, &dense),
            expected,
            "HQC-{level} sparse * dense"
        );
        assert_eq!(
            testing::vect_mul(level, &dense, &sparse),
            expected,
            "HQC-{level} dense * sparse"
        );
        let sq = vect_mul_model(n, &sparse, &sparse);
        assert_eq!(
            testing::vect_mul(level, &sparse, &sparse),
            sq,
            "HQC-{level} sparse * sparse"
        );
    }
}

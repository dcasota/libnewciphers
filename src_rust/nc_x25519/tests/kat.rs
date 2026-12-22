//! Tests of nc_x25519 (counterpart of ../../tests/test_x25519.c), on the vector files in
//! ../../tests/kat/x25519/:
//!   rfc7748.txt                    RFC 7748 Sec. 5.2 and 6.1
//!   wycheproof_x25519_test.json    Project Wycheproof, all 518 cases
//!   crosscheck_selfgenerated.txt   self-generated C / Rust / Python agreement data (NOT standard)
//! Every vector runs through the public API and through both field implementations
//! (5 x 51-bit and 10 x 25.5-bit limbs). The 1,000,000-iteration test of RFC 7748 needs
//! NC_FULL_KAT=1 in the environment.

use nc_common::{hex, NcError};
use nc_x25519::test_backends::{scalarmult_fe32, scalarmult_fe64};
use nc_x25519::*;

const KAT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/x25519/");

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{KAT_DIR}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn h32(s: &str) -> [u8; 32] {
    let v = hex::decode(s);
    v.as_slice()
        .try_into()
        .unwrap_or_else(|_| panic!("not 32 bytes: {s}"))
}

/// X25519(k, u) through the public function and both field implementations, which must agree.
fn x(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let r = scalarmult(k, u).unwrap();
    assert_eq!(
        scalarmult_fe64(k, u),
        r,
        "fe64 differs from the public function"
    );
    assert_eq!(
        scalarmult_fe32(k, u),
        r,
        "fe32 differs from the public function"
    );
    r
}

#[test]
fn rfc7748() {
    let full = std::env::var("NC_FULL_KAT")
        .map(|v| v == "1")
        .unwrap_or(false);
    let (mut n_sm, mut n_it, mut n_skipped, mut n_dh) = (0, 0, 0, 0);
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    let mut done = 0u64;
    for line in read("rfc7748.txt").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.first().copied() {
            Some("scalarmult") => {
                assert_eq!(f.len(), 4);
                let (sk, su, want) = (h32(f[1]), h32(f[2]), h32(f[3]));
                assert_eq!(x(&sk, &su), want, "RFC 7748 5.2 vector");
                assert_eq!(shared_secret(&sk, &su).unwrap(), want);
                assert_eq!(shared_secret_raw(&sk, &su).unwrap(), want);
                n_sm += 1;
            }
            Some("iterate") => {
                assert_eq!(f.len(), 3);
                let count: u64 = f[1].parse().unwrap();
                assert!(count >= done, "iterate lines must ascend");
                if count > 1000 && !full {
                    n_skipped += 1;
                    continue;
                }
                while done < count {
                    // alternate the two field implementations along the chain
                    let r = if done % 2 == 0 {
                        scalarmult_fe64(&k, &u)
                    } else {
                        scalarmult_fe32(&k, &u)
                    };
                    u = k;
                    k = r;
                    done += 1;
                }
                assert_eq!(
                    k,
                    h32(f[2]),
                    "RFC 7748 5.2 iterated test, {count} iterations"
                );
                n_it += 1;
            }
            Some("dh") => {
                assert_eq!(f.len(), 6);
                let (a, pa, b, pb, kk) = (h32(f[1]), h32(f[2]), h32(f[3]), h32(f[4]), h32(f[5]));
                assert_eq!(public_from_private(&a).unwrap(), pa);
                assert_eq!(public_from_private(&b).unwrap(), pb);
                assert_eq!(shared_secret(&a, &pb).unwrap(), kk);
                assert_eq!(shared_secret(&b, &pa).unwrap(), kk);
                assert_eq!(shared_secret_raw(&a, &pb).unwrap(), kk);
                assert_eq!(shared_secret_raw(&b, &pa).unwrap(), kk);
                assert_eq!(x(&a, &pb), kk);
                n_dh += 1;
            }
            _ => {}
        }
    }
    assert_eq!((n_sm, n_dh), (2, 1));
    assert_eq!(n_it + n_skipped, 3);
    assert!(n_it >= 2);
    if full {
        assert_eq!(done, 1_000_000);
    }
}

#[derive(Default)]
struct WpCase {
    tcid: i64,
    public: Option<[u8; 32]>,
    private: Option<[u8; 32]>,
    shared: Option<[u8; 32]>,
    result_ok: bool,
    flags: Vec<String>,
}

#[derive(Default)]
struct WpStats {
    total: usize,
    zero: usize,
    low_order: usize,
    non_canonical: usize,
    twist: usize,
}

fn wp_run(c: &WpCase, st: &mut WpStats) {
    let id = c.tcid;
    let (pk, sk, want) = (
        c.public.unwrap_or_else(|| panic!("tcId {id}: no public")),
        c.private.unwrap_or_else(|| panic!("tcId {id}: no private")),
        c.shared.unwrap_or_else(|| panic!("tcId {id}: no shared")),
    );
    let has = |f: &str| c.flags.iter().any(|x| x == f);
    let zero = want == [0u8; 32];
    st.total += 1;
    st.zero += has("ZeroSharedSecret") as usize;
    st.low_order += has("LowOrderPublic") as usize;
    st.non_canonical += has("NonCanonicalPublic") as usize;
    st.twist += has("Twist") as usize;
    // every case has a defined result (RFC 7748 defines the output for every input); the
    // flag says whether it is the all-zero value
    assert!(c.result_ok, "tcId {id}: unexpected result class");
    assert_eq!(
        zero,
        has("ZeroSharedSecret"),
        "tcId {id}: flag and expected value disagree"
    );

    assert_eq!(
        shared_secret_raw(&sk, &pk).unwrap(),
        want,
        "tcId {id}: shared_secret_raw"
    );
    assert_eq!(x(&sk, &pk), want, "tcId {id}: scalarmult");
    assert_eq!(check_nonzero(&want), !zero, "tcId {id}: check_nonzero");
    let checked = shared_secret(&sk, &pk);
    if zero {
        assert_eq!(
            checked,
            Err(NcError::InvalidInput),
            "tcId {id}: all-zero result must be rejected"
        );
    } else {
        assert_eq!(checked, Ok(want), "tcId {id}: shared_secret");
    }
}

/// The upstream JSON is kept byte-identical and has one key per line; this scanner relies on
/// that and checks the number of cases and flags, so a format change is noticed.
#[test]
fn wycheproof() {
    fn value(line: &str, key: &str) -> Option<String> {
        let rest = &line[line.find(key)? + key.len()..];
        let start = rest.find('"')? + 1;
        let end = start + rest[start..].find('"')?;
        Some(rest[start..end].to_string())
    }
    let mut st = WpStats::default();
    let mut cur: Option<WpCase> = None;
    let mut in_flags = false;
    let mut declared = 0usize;
    for line in read("wycheproof_x25519_test.json").lines() {
        if let Some(p) = line.find("\"numberOfTests\"") {
            let digits: String = line[p..].chars().filter(|c| c.is_ascii_digit()).collect();
            declared = digits.parse().unwrap();
        } else if let Some(p) = line.find("\"tcId\"") {
            if let Some(c) = cur.take() {
                wp_run(&c, &mut st);
            }
            let digits: String = line[p..].chars().filter(|c| c.is_ascii_digit()).collect();
            cur = Some(WpCase {
                tcid: digits.parse().unwrap(),
                ..Default::default()
            });
            in_flags = false;
        } else if let Some(c) = cur.as_mut() {
            if let Some(v) = value(line, "\"public\":") {
                c.public = Some(h32(&v));
            } else if let Some(v) = value(line, "\"private\":") {
                c.private = Some(h32(&v));
            } else if let Some(v) = value(line, "\"shared\":") {
                c.shared = Some(h32(&v));
            } else if let Some(v) = value(line, "\"result\":") {
                c.result_ok = v == "valid" || v == "acceptable";
            } else if line.contains("\"flags\"") {
                in_flags = !line.contains(']');
            } else if in_flags {
                if let Some(v) = value(line, "") {
                    c.flags.push(v);
                }
                if line.contains(']') {
                    in_flags = false;
                }
            }
        }
    }
    if let Some(c) = cur.take() {
        wp_run(&c, &mut st);
    }
    assert_eq!(declared, 518);
    assert_eq!(st.total, declared);
    // counts of the pinned upstream file
    assert_eq!(
        (st.zero, st.low_order, st.non_canonical, st.twist),
        (31, 31, 19, 221)
    );
}

#[test]
fn crosscheck_selfgenerated() {
    let (mut n, mut nzero) = (0, 0);
    for line in read("crosscheck_selfgenerated.txt").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first().copied() != Some("xc") {
            continue;
        }
        assert_eq!(f.len(), 5);
        let (k, u, want) = (h32(f[2]), h32(f[3]), h32(f[4]));
        n += 1;
        assert_eq!(x(&k, &u), want, "crosscheck case {n} ({})", f[1]);
        if want == [0u8; 32] {
            nzero += 1;
            assert_eq!(
                shared_secret(&k, &u),
                Err(NcError::InvalidInput),
                "case {n}"
            );
        } else {
            assert_eq!(shared_secret(&k, &u), Ok(want), "case {n}");
        }
    }
    assert_eq!(n, 924);
    assert_eq!(nzero, 32);
}

fn xorshift_hook(seed: u64) {
    let mut s = seed;
    nc_common::set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s >> 24) as u8;
        }
    })));
}

#[test]
fn api_and_round_trip() {
    assert_eq!(
        (PUBLICKEYBYTES, SECRETKEYBYTES, BYTES, SCALARBYTES),
        (32, 32, 32, 32)
    );

    // wrong lengths
    let good = [7u8; 32];
    for bad in [&[][..], &[1u8; 31][..], &[1u8; 33][..], &[1u8; 64][..]] {
        assert_eq!(public_from_private(bad), Err(NcError::InvalidLength));
        assert_eq!(shared_secret(bad, &good), Err(NcError::InvalidLength));
        assert_eq!(shared_secret(&good, bad), Err(NcError::InvalidLength));
        assert_eq!(shared_secret_raw(bad, &good), Err(NcError::InvalidLength));
        assert_eq!(shared_secret_raw(&good, bad), Err(NcError::InvalidLength));
        assert_eq!(scalarmult(bad, &good), Err(NcError::InvalidLength));
        assert_eq!(scalarmult(&good, bad), Err(NcError::InvalidLength));
        assert!(!check_nonzero(bad));
    }

    // check_nonzero: all zero, every single bit, all ones
    assert!(!check_nonzero(&[0u8; 32]));
    for i in 0..256 {
        let mut t = [0u8; 32];
        t[i >> 3] = 1 << (i & 7);
        assert!(check_nonzero(&t), "bit {i}");
    }
    assert!(check_nonzero(&[0xFF; 32]));

    // the private key is the RNG output, unclamped
    nc_common::set_randombytes_hook(Some(Box::new(|buf: &mut [u8]| buf.fill(0xFF))));
    let (_, sk) = keypair().unwrap();
    assert_eq!(sk, [0xFF; 32]);

    xorshift_hook(0x243F_6A88_85A3_08D3);
    let mut base = [0u8; 32];
    base[0] = 9;
    for i in 0..32usize {
        let (pk, sk) = keypair().unwrap();
        let (pk2, sk2) = keypair().unwrap();
        assert_ne!(sk, sk2);
        assert_eq!(public_from_private(&sk).unwrap(), pk);
        assert_eq!(x(&sk, &base), pk);
        let s1 = shared_secret(&sk, &pk2).unwrap();
        assert_eq!(shared_secret(&sk2, &pk).unwrap(), s1, "DH round trip {i}");
        assert_ne!(s1, [0u8; 32]);
        assert_eq!(shared_secret_raw(&sk, &pk2).unwrap(), s1);
        // modified private key / peer key: different secret
        let mut skc = sk;
        skc[(i * 5) % 32] ^= 0x10;
        assert_ne!(shared_secret(&skc, &pk2).unwrap(), s1);
        let mut pkc = pk2;
        pkc[(i * 7) % 31] ^= 0x04;
        assert_ne!(shared_secret_raw(&sk, &pkc).unwrap(), s1);
        // clamped scalar bits and bit 255 of u are ignored (RFC 7748 Sec. 5)
        let mut skc = sk;
        skc[0] ^= 0x07;
        skc[31] ^= 0x80;
        assert_eq!(shared_secret(&skc, &pk2).unwrap(), s1);
        skc[31] ^= 0x40;
        assert_eq!(shared_secret(&skc, &pk2).unwrap(), s1);
        let mut pkc = pk2;
        pkc[31] ^= 0x80;
        assert_eq!(shared_secret(&sk, &pkc).unwrap(), s1);
    }

    // non-canonical u: u and u + p agree for u = 0..18, with and without bit 255
    let mut p = [0xFFu8; 32];
    p[0] = 0xED;
    p[31] = 0x7F;
    let k = [0x42u8; 32];
    for i in 0..19u8 {
        let mut u = [0u8; 32];
        u[0] = i;
        let want = x(&k, &u);
        let mut t = p;
        t[0] = 0xED + i;
        assert_eq!(x(&k, &t), want, "u = p + {i}");
        t[31] |= 0x80;
        assert_eq!(x(&k, &t), want, "u = p + {i} + 2^255");
        assert_eq!(want[31] & 0x80, 0, "output must be canonical");
    }

    // low-order inputs 0, 1, p-1, p, p+1: checked function rejects, raw returns zeros
    for j in 0..5u8 {
        let mut u = [0u8; 32];
        if j == 1 {
            u[0] = 1;
        }
        if j >= 2 {
            u = p;
            u[0] = 0xEC + (j - 2);
        }
        assert_eq!(
            shared_secret(&k, &u),
            Err(NcError::InvalidInput),
            "low-order point {j}"
        );
        assert_eq!(shared_secret_raw(&k, &u), Ok([0u8; 32]));
        assert_eq!(scalarmult(&k, &u), Ok([0u8; 32]));
    }
    nc_common::set_randombytes_hook(None);

    // system RNG
    let (pk, sk) = keypair().unwrap();
    let (pk2, sk2) = keypair().unwrap();
    assert_ne!(sk, sk2);
    assert_eq!(
        shared_secret(&sk, &pk2).unwrap(),
        shared_secret(&sk2, &pk).unwrap()
    );
}

#[test]
fn rng_failure_is_propagated() {
    nc_common::set_randombytes_try_hook(Some(Box::new(|buf: &mut [u8]| {
        buf.fill(0x5A);
        Err(NcError::Rng)
    })));
    assert_eq!(keypair(), Err(NcError::Rng));
    nc_common::set_randombytes_try_hook(None);
    assert!(keypair().is_ok());
}

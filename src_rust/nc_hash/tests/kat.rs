//! nc_hash tests, mirroring `tests/test_hash.c`: the NIST CAVP byte-oriented response files in
//! `tests/kat/hash/` (ShortMsg, LongMsg, Monte Carlo for the nine hash functions; ShortMsg,
//! LongMsg, VariableOut, Monte Carlo for SHAKE128/256), one million 'a', incremental against
//! one-shot around the block boundaries, and state/argument checks.

use nc_common::hex;
use nc_hash::*;

const HASHES: [(&str, HashId); 9] = [
    ("SHA224", HashId::Sha224),
    ("SHA256", HashId::Sha256),
    ("SHA384", HashId::Sha384),
    ("SHA512", HashId::Sha512),
    ("SHA512_256", HashId::Sha512_256),
    ("SHA3_224", HashId::Sha3_224),
    ("SHA3_256", HashId::Sha3_256),
    ("SHA3_384", HashId::Sha3_384),
    ("SHA3_512", HashId::Sha3_512),
];
const DIGEST: [usize; 9] = [28, 32, 48, 64, 32, 28, 32, 48, 64];
const BLOCK: [usize; 9] = [64, 64, 128, 128, 128, 144, 136, 104, 72];
const XOFS: [(&str, HashId); 2] = [
    ("SHAKE128", HashId::Shake128),
    ("SHAKE256", HashId::Shake256),
];

/// The typed one-shot function of each identifier (so that both API levels are exercised).
fn typed(id: HashId, m: &[u8]) -> Vec<u8> {
    match id {
        HashId::Sha224 => hash_sha224(m).to_vec(),
        HashId::Sha256 => hash_sha256(m).to_vec(),
        HashId::Sha384 => hash_sha384(m).to_vec(),
        HashId::Sha512 => hash_sha512(m).to_vec(),
        HashId::Sha512_256 => hash_sha512_256(m).to_vec(),
        HashId::Sha3_224 => hash_sha3_224(m).to_vec(),
        HashId::Sha3_256 => hash_sha3_256(m).to_vec(),
        HashId::Sha3_384 => hash_sha3_384(m).to_vec(),
        HashId::Sha3_512 => hash_sha3_512(m).to_vec(),
        _ => panic!("not a hash"),
    }
}

fn typed_xof(id: HashId, outlen: usize, m: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; outlen];
    match id {
        HashId::Shake128 => hash_shake128(&mut out, m),
        HashId::Shake256 => hash_shake256(&mut out, m),
        _ => panic!("not an XOF"),
    }
    out
}

/// "Name = value" lines of a CAVP file; bracketed headers "[Name = value]" are returned the
/// same way. Comments, blank lines and headers without '=' are skipped.
fn fields(name: &str) -> Vec<(String, String)> {
    let path = format!(
        "{}/../../tests/kat/hash/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let mut out = Vec::new();
    for line in text.lines() {
        let mut s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if s.starts_with('[') {
            s = s.trim_start_matches('[').trim_end_matches(']');
        }
        if let Some((k, v)) = s.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn inc_hash(id: HashId, m: &[u8], step: usize) -> Vec<u8> {
    let mut h = Hash::new(id);
    let mut off = 0;
    while off < m.len() {
        let n = if step == 0 {
            1 + (off * 7 + 3) % 61
        } else {
            step
        }
        .min(m.len() - off);
        h.update(&m[off..off + n]).unwrap();
        off += n;
    }
    h.finalize().unwrap()
}

fn inc_xof(id: HashId, outlen: usize, m: &[u8], step: usize) -> Vec<u8> {
    let mut h = Hash::new(id);
    let mut off = 0;
    while off < m.len() {
        let n = (1 + (off * 5 + step) % 97).min(m.len() - off);
        h.update(&m[off..off + n]).unwrap();
        off += n;
    }
    let mut out = vec![0u8; outlen];
    off = 0;
    while off < outlen {
        let n = (1 + (off * 3 + step) % 41).min(outlen - off);
        h.squeeze(&mut out[off..off + n]).unwrap();
        off += n;
    }
    out
}

fn run_msg_file(name: &str, id: HashId, dlen: usize, expect: usize) {
    let mut msg = Vec::new();
    let mut lenbits = 0usize;
    let mut n = 0;
    for (k, v) in fields(name) {
        match k.as_str() {
            "Len" => lenbits = v.parse().unwrap(),
            "Msg" => {
                msg = hex::decode(&v);
                if lenbits == 0 {
                    msg.clear(); // CAVP writes the empty message as "00" with Len = 0
                }
                assert_eq!(msg.len() * 8, lenbits, "{name}: Len");
            }
            "MD" => {
                n += 1;
                let md = hex::decode(&v);
                assert_eq!(md.len(), dlen, "{name}: digest length");
                assert_eq!(typed(id, &msg), md, "{name} vector {n}: typed one-shot");
                assert_eq!(
                    hash_digest(id, &msg).unwrap(),
                    md,
                    "{name} vector {n}: by id"
                );
                let mut buf = [0u8; HASH_MAX_BYTES];
                assert_eq!(hash_digest_into(id, &mut buf, &msg).unwrap(), dlen);
                assert_eq!(&buf[..dlen], &md[..], "{name} vector {n}: into");
                assert_eq!(inc_hash(id, &msg, 0), md, "{name} vector {n}: incremental");
                assert_eq!(
                    inc_hash(id, &msg, 1 + n % 200),
                    md,
                    "{name} vector {n}: incremental"
                );
            }
            _ => {}
        }
    }
    assert_eq!(n, expect, "{name}: number of vectors");
}

#[test]
fn cavp_short_and_long_messages() {
    const SHORT: [usize; 9] = [65, 65, 129, 129, 129, 145, 137, 105, 73];
    const LONG: [usize; 9] = [17, 17, 33, 33, 33, 26, 26, 26, 26];
    for (i, (name, id)) in HASHES.iter().enumerate() {
        run_msg_file(&format!("{name}ShortMsg.rsp"), *id, DIGEST[i], SHORT[i]);
        run_msg_file(&format!("{name}LongMsg.rsp"), *id, DIGEST[i], LONG[i]);
    }
}

/// Monte Carlo tests: SHAVS section 6.4 (SHA-2) and SHA3VS section 6.2.3 (SHA-3).
#[test]
fn cavp_monte_carlo() {
    for (i, (name, id)) in HASHES.iter().enumerate() {
        let file = format!("{name}Monte.rsp");
        let mut seed = Vec::new();
        let mut n = 0;
        for (k, v) in fields(&file) {
            if k == "Seed" {
                seed = hex::decode(&v);
                assert_eq!(seed.len(), DIGEST[i]);
            } else if k == "MD" {
                assert!(!seed.is_empty(), "{file}: no seed");
                if i >= 5 {
                    for _ in 0..1000 {
                        seed = typed(*id, &seed);
                    }
                } else {
                    let mut md = [seed.clone(), seed.clone(), seed.clone()];
                    for _ in 0..1000 {
                        let m = [&md[0][..], &md[1][..], &md[2][..]].concat();
                        let d = typed(*id, &m);
                        md.rotate_left(1);
                        md[2] = d;
                    }
                    seed = md[2].clone();
                }
                assert_eq!(seed, hex::decode(&v), "{file}: checkpoint {n}");
                n += 1;
            }
        }
        assert_eq!(n, 100, "{file}: number of checkpoints");
    }
}

fn run_shake_file(name: &str, id: HashId, expect: usize) {
    let mut msg = Vec::new();
    let (mut lenbits, mut outbits, mut have_len) = (0usize, 0usize, false);
    let mut n = 0;
    for (k, v) in fields(name) {
        match k.as_str() {
            "Outputlen" => outbits = v.parse().unwrap(),
            "Input Length" => lenbits = v.parse().unwrap(),
            "Len" => {
                lenbits = v.parse().unwrap();
                have_len = true;
            }
            "Msg" => {
                msg = hex::decode(&v);
                if have_len && lenbits == 0 {
                    msg.clear();
                }
                assert_eq!(msg.len() * 8, lenbits, "{name}: Len");
            }
            "Output" => {
                n += 1;
                let want = hex::decode(&v);
                assert_eq!(want.len() * 8, outbits, "{name}: Outputlen");
                assert_eq!(
                    typed_xof(id, want.len(), &msg),
                    want,
                    "{name} vector {n}: typed"
                );
                assert_eq!(
                    hash_xof(id, want.len(), &msg).unwrap(),
                    want,
                    "{name} vector {n}: by id"
                );
                assert_eq!(
                    inc_xof(id, want.len(), &msg, n),
                    want,
                    "{name} vector {n}: incremental"
                );
            }
            _ => {}
        }
    }
    assert_eq!(n, expect, "{name}: number of vectors");
}

#[test]
fn cavp_shake() {
    run_shake_file("SHAKE128ShortMsg.rsp", HashId::Shake128, 337);
    run_shake_file("SHAKE128LongMsg.rsp", HashId::Shake128, 26);
    run_shake_file("SHAKE128VariableOut.rsp", HashId::Shake128, 1126);
    run_shake_file("SHAKE256ShortMsg.rsp", HashId::Shake256, 273);
    run_shake_file("SHAKE256LongMsg.rsp", HashId::Shake256, 26);
    run_shake_file("SHAKE256VariableOut.rsp", HashId::Shake256, 1246);
}

/// SHAKE Monte Carlo test (SHA3VS section 6.3.3): each message is the leftmost 128 bits of the
/// previous output (zero-padded if shorter); the next output length comes from the rightmost
/// 16 bits of the output.
#[test]
fn cavp_shake_monte_carlo() {
    for (name, id) in XOFS {
        let file = format!("{name}Monte.rsp");
        let (mut minb, mut maxb, mut outlen, mut wantlen) = (0usize, 0usize, 0usize, 0usize);
        let mut m = [0u8; 16];
        let mut started = false;
        let mut n = 0;
        for (k, v) in fields(&file) {
            match k.as_str() {
                "Minimum Output Length (bits)" => minb = v.parse::<usize>().unwrap() / 8,
                "Maximum Output Length (bits)" => maxb = v.parse::<usize>().unwrap() / 8,
                "Msg" => {
                    m.copy_from_slice(&hex::decode(&v));
                    assert!(minb > 0 && maxb >= minb);
                    outlen = maxb;
                    started = true;
                }
                "Outputlen" => wantlen = v.parse::<usize>().unwrap() / 8,
                "Output" => {
                    assert!(started, "{file}: header not understood");
                    let range = maxb - minb + 1;
                    let mut out = Vec::new();
                    for _ in 0..1000 {
                        out = typed_xof(id, outlen, &m);
                        m = [0u8; 16];
                        let c = out.len().min(16);
                        m[..c].copy_from_slice(&out[..c]);
                        let r = (out[out.len() - 2] as usize) << 8 | out[out.len() - 1] as usize;
                        outlen = minb + r % range;
                    }
                    assert_eq!(out.len(), wantlen, "{file}: checkpoint {n} length");
                    assert_eq!(out, hex::decode(&v), "{file}: checkpoint {n}");
                    n += 1;
                }
                _ => {}
            }
        }
        assert_eq!(n, 100, "{file}: number of checkpoints");
    }
}

#[test]
fn million_a() {
    let big = vec![b'a'; 1_000_000];
    let mut alg = String::new();
    let mut n = 0;
    for (k, v) in fields("million_a.rsp") {
        if k == "Alg" {
            alg = v;
        } else if k == "MD" {
            let (i, (_, id)) = HASHES
                .iter()
                .enumerate()
                .find(|(_, (name, _))| *name == alg)
                .expect("known name");
            let want = hex::decode(&v);
            assert_eq!(want.len(), DIGEST[i]);
            assert_eq!(typed(*id, &big), want, "million a: {alg} one-shot");
            assert_eq!(inc_hash(*id, &big, 0), want, "million a: {alg} incremental");
            assert_eq!(
                inc_hash(*id, &big, 1000),
                want,
                "million a: {alg} incremental (1000)"
            );
            n += 1;
        }
    }
    assert_eq!(n, 8);
}

#[test]
fn incremental_equals_one_shot_at_block_boundaries() {
    const STEPS: [usize; 34] = [
        1, 2, 3, 5, 7, 8, 9, 16, 31, 32, 33, 63, 64, 65, 71, 72, 73, 103, 104, 105, 127, 128, 129,
        135, 136, 137, 143, 144, 145, 167, 168, 169, 200, 257,
    ];
    let big: Vec<u8> = (0..600usize)
        .map(|i| (i * 131 + (i >> 8) * 7 + 5) as u8)
        .collect();
    for (i, (name, id)) in HASHES.iter().enumerate() {
        let blk = BLOCK[i];
        for n in 0..=3usize {
            for len in (n * blk).saturating_sub(20)..=n * blk + 20 {
                let a = typed(*id, &big[..len]);
                for s in STEPS {
                    assert_eq!(
                        inc_hash(*id, &big[..len], s),
                        a,
                        "{name} len {len} step {s}"
                    );
                }
            }
        }
    }
    for (name, id) in XOFS {
        let blk = id.block_len();
        for n in 0..=3usize {
            for len in (n * blk).saturating_sub(9)..=n * blk + 9 {
                let a = typed_xof(id, 700, &big[..len]);
                for s in 0..40 {
                    assert_eq!(
                        inc_xof(id, 700, &big[..len], s),
                        a,
                        "{name} len {len} step {s}"
                    );
                }
                assert_eq!(
                    typed_xof(id, blk + 1, &big[..len]),
                    a[..blk + 1],
                    "{name}: prefix"
                );
            }
        }
    }
}

#[test]
fn lookups_and_identifiers() {
    for (i, (_, id)) in HASHES.iter().enumerate() {
        assert_eq!(hash_digest_len(*id), DIGEST[i]);
        assert_eq!(hash_block_len(*id), BLOCK[i]);
        assert_eq!(id.digest_len(), DIGEST[i]);
        assert!(!id.is_xof());
        assert!(DIGEST[i] <= HASH_MAX_BYTES && BLOCK[i] <= HASH_MAX_BLOCKBYTES);
        assert_eq!(HashId::from_u32(i as u32 + 1), Some(*id));
        assert_eq!(*id as u32, i as u32 + 1);
    }
    assert_eq!(
        (HashId::Shake128.digest_len(), HashId::Shake128.block_len()),
        (0, 168)
    );
    assert_eq!(
        (HashId::Shake256.digest_len(), HashId::Shake256.block_len()),
        (0, 136)
    );
    assert!(HashId::Shake128.is_xof() && HashId::Shake256.is_xof());
    assert_eq!(HashId::from_u32(10), Some(HashId::Shake128));
    assert_eq!(HashId::from_u32(11), Some(HashId::Shake256));
    assert_eq!(HashId::from_u32(0), None);
    assert_eq!(HashId::from_u32(12), None);
    assert_eq!(HashId::ALL.len(), 11);
    assert_eq!(
        (
            HASH_SHA224_BYTES,
            HASH_SHA256_BYTES,
            HASH_SHA384_BYTES,
            HASH_SHA512_BYTES,
            HASH_SHA512_256_BYTES
        ),
        (28, 32, 48, 64, 32)
    );
    assert_eq!(
        (
            HASH_SHA3_224_BYTES,
            HASH_SHA3_256_BYTES,
            HASH_SHA3_384_BYTES,
            HASH_SHA3_512_BYTES
        ),
        (28, 32, 48, 64)
    );
}

#[test]
fn state_machine_and_errors() {
    let buf: Vec<u8> = (0..300usize).map(|i| (i + 1) as u8).collect();

    // wrong kind of identifier
    assert_eq!(
        hash_digest(HashId::Shake128, &buf),
        Err(NcError::Unsupported)
    );
    assert_eq!(
        hash_xof(HashId::Sha256, 32, &buf),
        Err(NcError::Unsupported)
    );
    let mut small = [0u8; 31];
    assert_eq!(
        hash_digest_into(HashId::Sha256, &mut small, &buf),
        Err(NcError::InvalidLength)
    );
    assert_eq!(
        hash_xof(HashId::Shake256, 0, &buf).unwrap(),
        Vec::<u8>::new()
    );
    assert_eq!(hash_digest(HashId::Sha256, &[]).unwrap(), hash_sha256(&[]));

    // hash: update / final, then the state is unusable
    let mut h = Hash::new(HashId::Sha256);
    assert_eq!(h.id(), HashId::Sha256);
    h.update(&[]).unwrap();
    let mut x = [0u8; 4];
    assert_eq!(h.squeeze(&mut x), Err(NcError::Unsupported));
    h.update(&buf[..100]).unwrap();
    assert_eq!(h.finalize().unwrap(), hash_sha256(&buf[..100]));
    assert_eq!(h.update(&buf[..1]), Err(NcError::InvalidInput));
    assert_eq!(h.finalize(), Err(NcError::InvalidInput));
    assert_eq!(h.squeeze(&mut x), Err(NcError::InvalidInput));

    // too short an output buffer: error, and the state is gone
    let mut h = Hash::new(HashId::Sha512);
    h.update(&buf).unwrap();
    assert_eq!(h.finalize_into(&mut [0u8; 63]), Err(NcError::InvalidLength));
    assert_eq!(h.finalize(), Err(NcError::InvalidInput));

    // XOF: final refused (state stays usable), absorb refused after the first squeeze
    let mut s = Hash::new(HashId::Shake256);
    assert_eq!(s.finalize(), Err(NcError::Unsupported));
    s.update(&buf[..50]).unwrap();
    assert_eq!(s.finalize(), Err(NcError::Unsupported));
    s.squeeze(&mut []).unwrap();
    assert_eq!(s.update(&buf[..1]), Err(NcError::InvalidInput));
    let mut o = [0u8; 100];
    s.squeeze(&mut o[..30]).unwrap();
    s.squeeze(&mut o[30..]).unwrap();
    assert_eq!(
        o.to_vec(),
        hash_xof(HashId::Shake256, 100, &buf[..50]).unwrap()
    );
    s.clear();
    assert_eq!(s.squeeze(&mut o), Err(NcError::InvalidInput));
    assert_eq!(s.update(&buf), Err(NcError::InvalidInput));
    assert_eq!(s.finalize(), Err(NcError::InvalidInput));
}

#[test]
fn clone_copies_the_state() {
    let buf: Vec<u8> = (0..300usize).map(|i| (i + 1) as u8).collect();
    for (name, id) in HASHES {
        let mut c = Hash::new(id);
        c.update(&buf[..150]).unwrap();
        let mut d = c.clone();
        c.update(&buf[150..]).unwrap();
        assert_eq!(c.finalize().unwrap(), typed(id, &buf), "{name}: original");
        d.update(&buf[..7]).unwrap();
        let m = [&buf[..150], &buf[..7]].concat();
        assert_eq!(d.finalize().unwrap(), typed(id, &m), "{name}: clone");
    }
    // XOF, cloned in the middle of squeezing
    let mut c = Hash::new(HashId::Shake128);
    c.update(&buf[..200]).unwrap();
    let mut x = [0u8; 100];
    let mut y = [0u8; 100];
    c.squeeze(&mut x[..10]).unwrap();
    let mut d = c.clone();
    c.squeeze(&mut x[10..]).unwrap();
    d.squeeze(&mut y[10..]).unwrap();
    assert_eq!(x[10..], y[10..]);
    assert_eq!(x.to_vec(), typed_xof(HashId::Shake128, 100, &buf[..200]));
}

#[test]
fn typed_incremental_types_are_exported() {
    let m = b"The quick brown fox jumps over the lazy dog";
    let mut a = Sha512_256::new();
    a.update(&m[..10]);
    a.update(&m[10..]);
    assert_eq!(a.finalize(), hash_sha512_256(m));
    let mut b = Sha3_224::new();
    b.update(&m[..10]);
    b.update(&m[10..]);
    assert_eq!(b.finalize(), hash_sha3_224(m));
    let mut c = Sha256::new();
    c.update(m);
    assert_eq!(c.finalize(), hash_sha256(m));
    let mut d = Shake256::new();
    d.absorb(m);
    let mut o = [0u8; 50];
    d.squeeze(&mut o);
    assert_eq!(o.to_vec(), hash_xof(HashId::Shake256, 50, m).unwrap());
    assert_eq!(
        (Sha512_256::BLOCK_BYTES, Sha512_256::OUTPUT_BYTES),
        (128, 32)
    );
}

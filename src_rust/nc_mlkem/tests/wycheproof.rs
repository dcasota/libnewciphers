//! Project Wycheproof vectors for ML-KEM: the twelve files `tests/kat/mlkem/wycheproof_*.txt`
//! (1725 tests; source, commit and hashes in `tests/kat/mlkem/README.md`).
//!
//! * `mlkem_*_keygen_seed_test`: ML-KEM.KeyGen_internal(d, z).
//! * `mlkem_*_encaps_test`: ML-KEM.Encaps_internal(ek, m); encapsulation keys that fail the
//!   modulus check or have a wrong length.
//! * `mlkem_*_test`: key pair from the seed, then ML-KEM.Decaps, including modified ciphertexts
//!   (implicit rejection) and ciphertexts of a wrong length.
//! * `mlkem_*_semi_expanded_decaps_test`: ML-KEM.Decaps with a given decapsulation key;
//!   decapsulation keys that fail the hash check or have a wrong length.
//!
//! Every test of a file is either run or counted as not applicable, and the two counts must
//! add up to `numberOfTests` of the file. Not applicable in Rust are only the 20 tests per
//! `mlkem_*_test` file whose seed has a wrong length: `keypair_derand` takes `&[u8; 64]`, so
//! such a seed cannot be passed. (The Python tests run them.)

use nc_common::{hex, NcError};
use std::collections::BTreeMap;

type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;
type Secret = Result<Vec<u8>, NcError>;

struct Ps {
    name: &'static str,
    tag: &'static str,
    pklen: usize,
    sklen: usize,
    ctlen: usize,
    keypair_derand: fn(&[u8; 64]) -> KeyPair,
    encaps: fn(&[u8]) -> KeyPair,
    encaps_derand: fn(&[u8], &[u8; 32]) -> KeyPair,
    decaps: fn(&[u8], &[u8]) -> Secret,
    check_pk: fn(&[u8]) -> Result<(), NcError>,
    check_sk: fn(&[u8]) -> Result<(), NcError>,
}

macro_rules! ps {
    ($m:ident, $name:literal, $tag:literal) => {
        Ps {
            name: $name,
            tag: $tag,
            pklen: nc_mlkem::$m::PUBLICKEYBYTES,
            sklen: nc_mlkem::$m::SECRETKEYBYTES,
            ctlen: nc_mlkem::$m::CIPHERTEXTBYTES,
            keypair_derand: nc_mlkem::$m::keypair_derand,
            encaps: nc_mlkem::$m::encaps,
            encaps_derand: nc_mlkem::$m::encaps_derand,
            decaps: nc_mlkem::$m::decaps,
            check_pk: nc_mlkem::$m::check_pk,
            check_sk: nc_mlkem::$m::check_sk,
        }
    };
}

fn sets() -> [Ps; 3] {
    [
        ps!(mlkem_512, "ML-KEM-512", "512"),
        ps!(mlkem_768, "ML-KEM-768", "768"),
        ps!(mlkem_1024, "ML-KEM-1024", "1024"),
    ]
}

/// Every flag that occurs in the twelve files; a test with another flag stops the run.
const FLAGS: [&str; 6] = [
    "ModulusOverflow",
    "Strcmp",
    "MalleableCiphertext",
    "IncorrectCiphertextLength",
    "IncorrectDecapsulationKeyLength",
    "InvalidDecapsulationKey",
];
const TEST_HEX: [&str; 6] = ["seed", "ek", "dk", "m", "c", "K"];

/// The `key = value` lines of the file header, of one group or of one test.
type Fields = BTreeMap<String, String>;

struct Group {
    fields: Fields,
    tests: Vec<Fields>,
}

struct File {
    head: Fields,
    groups: Vec<Group>,
}

fn put(map: &mut Fields, key: &str, value: &str, wh: &str) {
    assert!(
        map.insert(key.to_string(), value.to_string()).is_none(),
        "{wh}: repeated key {key}"
    );
}

/// Reads a record file written by `tools/wycheproof/convert_mlkem_mldsa.py`. A key that has
/// no line is absent from the map; an empty value is an empty string. Anything unexpected
/// (unknown key, test outside a group, count that does not match) is a panic.
fn read_file(name: &str, group_keys: &[&str], test_hex: &[&str]) -> File {
    let path = format!(
        "{}/../../tests/kat/mlkem/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let mut file = File {
        head: Fields::new(),
        groups: Vec::new(),
    };
    let mut test: Option<Fields> = None;
    for (i, line) in text.split('\n').enumerate() {
        let wh = format!("{name} line {}", i + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            let t = test
                .take()
                .unwrap_or_else(|| panic!("{wh}: 'end' outside a test"));
            file.groups.last_mut().unwrap().tests.push(t);
            continue;
        }
        let (key, value) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("{wh}: not a 'key = value' line"));
        if key == "group" {
            assert!(
                test.is_none() && value == (file.groups.len() + 1).to_string(),
                "{wh}: unexpected group line"
            );
            file.groups.push(Group {
                fields: Fields::new(),
                tests: Vec::new(),
            });
        } else if key == "tcId" {
            assert!(
                test.is_none() && !file.groups.is_empty(),
                "{wh}: unexpected tcId line"
            );
            let mut t = Fields::new();
            put(&mut t, key, value, &wh);
            test = Some(t);
        } else if let Some(t) = test.as_mut() {
            let known = ["comment", "flags", "result"].contains(&key) || test_hex.contains(&key);
            assert!(known, "{wh}: unknown test key {key}");
            put(t, key, value, &wh);
        } else if let Some(g) = file.groups.last_mut() {
            let known = ["type", "source", "parameterSet", "tests"].contains(&key)
                || group_keys.contains(&key);
            assert!(known, "{wh}: unknown group key {key}");
            put(&mut g.fields, key, value, &wh);
        } else if key == "note" {
            // one line per flag description; not used by the test
        } else {
            assert!(
                ["algorithm", "schema", "numberOfTests", "groups"].contains(&key),
                "{wh}: unknown file key {key}"
            );
            put(&mut file.head, key, value, &wh);
        }
    }
    assert!(test.is_none(), "{name}: the last test has no 'end'");
    assert_eq!(
        file.head["groups"],
        file.groups.len().to_string(),
        "{name}: 'groups'"
    );
    for g in &file.groups {
        assert!(
            !g.tests.is_empty() && g.fields["tests"] == g.tests.len().to_string(),
            "{name}: 'tests' of a group"
        );
    }
    file
}

/// The decoded hex value of `key`, `None` if the test has no such line.
fn bytes(t: &Fields, key: &str) -> Option<Vec<u8>> {
    t.get(key).map(|v| hex::decode(v))
}

fn need(t: &Fields, key: &str, wh: &str) -> Vec<u8> {
    bytes(t, key).unwrap_or_else(|| panic!("{wh}: no {key}"))
}

/// What happened to one test.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Outcome {
    Valid,
    BadEkModulus,
    BadEkLength,
    BadCtLength,
    BadDkLength,
    BadDkHash,
    /// Not applicable: the seed has a wrong length and `keypair_derand` takes `&[u8; 64]`.
    NaSeedLength,
}
use Outcome::*;

type Run = fn(&Ps, &Fields, bool, &str) -> Outcome;

/// Runs every test of one file and returns how many tests had which outcome.
fn run_file(p: &Ps, part: &str, kind: &str, total: usize, run: Run) -> BTreeMap<Outcome, usize> {
    let name = format!("wycheproof_mlkem_{}_{}test.txt", p.tag, part);
    let file = read_file(&name, &[], &TEST_HEX);
    assert_eq!(file.head["algorithm"], "ML-KEM", "{name}");
    assert_eq!(file.head["numberOfTests"], total.to_string(), "{name}");
    let mut seen = std::collections::BTreeSet::new();
    let mut counts = BTreeMap::new();
    for g in &file.groups {
        assert_eq!(g.fields["type"], kind, "{name}");
        assert_eq!(g.fields["parameterSet"], p.name, "{name}");
        for t in &g.tests {
            let wh = format!("{name} tcId {}", t["tcId"]);
            assert!(
                seen.insert(t["tcId"].parse::<u32>().expect("tcId")),
                "{wh}: repeated tcId"
            );
            for flag in t["flags"].split(',').filter(|f| !f.is_empty()) {
                assert!(FLAGS.contains(&flag), "{wh}: unknown flag {flag}");
            }
            let valid = match t["result"].as_str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("{wh}: unknown result {other}"),
            };
            *counts.entry(run(p, t, valid, &wh)).or_insert(0) += 1;
        }
    }
    // the accounting: run + not applicable = tests in the file = the number expected here
    let na = counts.get(&NaSeedLength).copied().unwrap_or(0);
    let all: usize = counts.values().sum();
    assert_eq!(all, total, "{name}: tests run + not applicable");
    println!(
        "Wycheproof {name}: {total} tests, {} run, {na} not applicable {counts:?}",
        all - na
    );
    counts
}

fn expect(counts: BTreeMap<Outcome, usize>, want: &[(Outcome, usize)]) {
    assert_eq!(counts, want.iter().copied().collect::<BTreeMap<_, _>>());
}

/// `mlkem_*_keygen_seed_test`: ML-KEM.KeyGen_internal(d, z).
fn keygen(p: &Ps, t: &Fields, valid: bool, wh: &str) -> Outcome {
    assert!(
        valid && t.len() == 3 + 3 + usize::from(t.contains_key("comment")),
        "{wh}: unexpected fields"
    );
    let seed: [u8; 64] = need(t, "seed", wh)
        .try_into()
        .unwrap_or_else(|_| panic!("{wh}: seed length"));
    let (pk, sk) = (p.keypair_derand)(&seed).unwrap();
    assert_eq!(pk, need(t, "ek", wh), "{wh}: ek mismatch");
    assert_eq!(sk, need(t, "dk", wh), "{wh}: dk mismatch");
    assert!(
        (p.check_pk)(&pk).is_ok() && (p.check_sk)(&sk).is_ok(),
        "{wh}"
    );
    Valid
}

/// `mlkem_*_encaps_test`: ML-KEM.Encaps_internal(ek, m) and the checks on ek.
fn encaps(p: &Ps, t: &Fields, valid: bool, wh: &str) -> Outcome {
    let (ek, c, k) = (need(t, "ek", wh), need(t, "c", wh), need(t, "K", wh));
    let m: [u8; 32] = need(t, "m", wh)
        .try_into()
        .unwrap_or_else(|_| panic!("{wh}: m length"));
    if valid {
        assert!((p.check_pk)(&ek).is_ok(), "{wh}: check_pk");
        let (ct, ss) =
            (p.encaps_derand)(&ek, &m).unwrap_or_else(|e| panic!("{wh}: encaps_derand: {e:?}"));
        assert_eq!(ct, c, "{wh}: c mismatch");
        assert_eq!(ss, k, "{wh}: K mismatch");
        return Valid;
    }
    assert!(
        c.is_empty() && k.is_empty(),
        "{wh}: invalid test with an expected output"
    );
    // a wrong length is the FIPS 203 7.2 type check, a coefficient that is not reduced the
    // modulus check
    let (err, outcome) = if ek.len() != p.pklen {
        (NcError::InvalidLength, BadEkLength)
    } else {
        (NcError::InvalidInput, BadEkModulus)
    };
    assert_eq!((p.check_pk)(&ek), Err(err), "{wh}: check_pk");
    assert_eq!(
        (p.encaps_derand)(&ek, &m).err(),
        Some(err),
        "{wh}: encaps_derand"
    );
    assert_eq!((p.encaps)(&ek).err(), Some(err), "{wh}: encaps");
    outcome
}

/// `mlkem_*_test`: key pair from the seed, then ML-KEM.Decaps.
fn decaps(p: &Ps, t: &Fields, valid: bool, wh: &str) -> Outcome {
    let (seed, c, k) = (need(t, "seed", wh), need(t, "c", wh), need(t, "K", wh));
    if !valid {
        assert!(k.is_empty(), "{wh}: invalid test with an expected output");
    }
    let Ok(seed) = <[u8; 64]>::try_from(seed) else {
        assert!(
            !valid && c.len() == p.ctlen,
            "{wh}: seed length in a test that is not marked so"
        );
        return NaSeedLength;
    };
    let (pk, sk) = (p.keypair_derand)(&seed).unwrap();
    assert_eq!(pk, need(t, "ek", wh), "{wh}: ek mismatch");
    if valid {
        // also for a modified ciphertext: the expected K is then the implicit-rejection key
        assert_eq!((p.decaps)(&c, &sk).as_ref(), Ok(&k), "{wh}: K mismatch");
        return Valid;
    }
    assert_ne!(c.len(), p.ctlen, "{wh}: invalid for an unknown reason");
    assert_eq!(
        (p.decaps)(&c, &sk),
        Err(NcError::InvalidLength),
        "{wh}: decaps"
    );
    BadCtLength
}

/// `mlkem_*_semi_expanded_decaps_test`: ML-KEM.Decaps with a given dk and the checks on it.
fn semi_expanded(p: &Ps, t: &Fields, valid: bool, wh: &str) -> Outcome {
    let (dk, c, ek) = (need(t, "dk", wh), need(t, "c", wh), need(t, "ek", wh));
    assert_eq!(ek.len(), p.pklen, "{wh}: ek length");
    if valid {
        assert!((p.check_sk)(&dk).is_ok(), "{wh}: check_sk");
        assert_eq!(
            &dk[p.sklen - 64 - p.pklen..p.sklen - 64],
            &ek[..],
            "{wh}: dk does not embed ek"
        );
        assert_eq!(
            (p.decaps)(&c, &dk),
            Ok(need(t, "K", wh)),
            "{wh}: K mismatch"
        );
        return Valid;
    }
    assert!(
        !t.contains_key("K"),
        "{wh}: invalid test with an expected output"
    );
    let flags = t["flags"].as_str();
    if dk.len() != p.sklen {
        assert_eq!(flags, "IncorrectDecapsulationKeyLength", "{wh}");
        assert_eq!(
            (p.check_sk)(&dk),
            Err(NcError::InvalidLength),
            "{wh}: check_sk"
        );
        assert_eq!(
            (p.decaps)(&c, &dk),
            Err(NcError::InvalidLength),
            "{wh}: decaps"
        );
        return BadDkLength;
    }
    if c.len() != p.ctlen {
        assert_eq!(flags, "IncorrectCiphertextLength", "{wh}");
        assert!((p.check_sk)(&dk).is_ok(), "{wh}: check_sk");
        assert_eq!(
            (p.decaps)(&c, &dk),
            Err(NcError::InvalidLength),
            "{wh}: decaps"
        );
        return BadCtLength;
    }
    // H(ek) does not match the embedded ek: the FIPS 203 7.3 hash check
    assert_eq!(flags, "InvalidDecapsulationKey", "{wh}");
    assert_eq!(
        (p.check_sk)(&dk),
        Err(NcError::InvalidInput),
        "{wh}: check_sk"
    );
    assert_eq!(
        (p.decaps)(&c, &dk),
        Err(NcError::InvalidInput),
        "{wh}: decaps"
    );
    BadDkHash
}

#[test]
fn wycheproof_keygen_seed() {
    for p in sets().iter() {
        expect(
            run_file(p, "keygen_seed_", "MLKEMKeyGen", 100, keygen),
            &[(Valid, 100)],
        );
    }
}

#[test]
fn wycheproof_encaps() {
    for (p, (total, modulus)) in sets().iter().zip([(261, 108), (265, 112), (269, 116)]) {
        expect(
            run_file(p, "encaps_", "MLKEMEncapsTest", total, encaps),
            &[(Valid, 133), (BadEkModulus, modulus), (BadEkLength, 20)],
        );
    }
}

#[test]
fn wycheproof_decaps() {
    for (p, total) in sets().iter().zip([200, 201, 202]) {
        expect(
            run_file(p, "", "MLKEMTest", total, decaps),
            &[(Valid, total - 40), (BadCtLength, 20), (NaSeedLength, 20)],
        );
    }
}

#[test]
fn wycheproof_semi_expanded_decaps() {
    for p in sets().iter() {
        expect(
            run_file(
                p,
                "semi_expanded_decaps_",
                "MLKEMDecapsValidationTest",
                9,
                semi_expanded,
            ),
            &[
                (Valid, 3),
                (BadCtLength, 2),
                (BadDkLength, 2),
                (BadDkHash, 2),
            ],
        );
    }
}

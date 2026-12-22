//! nc_hybrid against the NIST ACVP X-Wing keyGen vector set `tests/kat/hybrid/acvp_xwing_keygen.txt`
//! (converted by `tools/acvp/convert_xwing_ascon.py`; README.md there), mirroring
//! `test_xwing_acvp` of `tests/test_hybrid.c`: all 25 tests, `keypair_derand(seed)` gives pk and
//! sk = dk. The encapDecap set of the same ACVP commit is not used: its data contradict FIPS 203
//! and the draft (README.md).

use std::rc::Rc;

use nc_common::hex;
use nc_hybrid::xwing;

type Kv = Vec<(String, String)>;

struct Test {
    group: Rc<Kv>,
    f: Kv,
}

fn get<'a>(kv: &'a Kv, k: &str) -> Option<&'a str> {
    kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

/// The record format of the converter: file fields, `group = n` and its fields, then tests from
/// `tcId = n` to `end`. Stops at the first malformed line.
fn records(name: &str) -> (Kv, Vec<Test>) {
    let path = format!(
        "{}/../../tests/kat/hybrid/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let (mut file, mut tests) = (Kv::new(), Vec::new());
    let mut group: Option<Kv> = None;
    let mut shared: Option<Rc<Kv>> = None;
    let mut test: Option<Kv> = None;
    for (n, line) in text.split('\n').enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            let f = test
                .take()
                .unwrap_or_else(|| panic!("{name} line {}: 'end' outside a test", n + 1));
            if shared.is_none() {
                shared = Some(Rc::new(group.take().unwrap()));
            }
            tests.push(Test {
                group: shared.clone().unwrap(),
                f,
            });
            continue;
        }
        let (k, v) = line
            .split_once(" =")
            .unwrap_or_else(|| panic!("{name} line {}: not 'key = value'", n + 1));
        let v = v.strip_prefix(' ').unwrap_or(v);
        let kv = (k.to_string(), v.to_string());
        if k == "group" {
            assert!(test.is_none(), "{name} line {}: group inside a test", n + 1);
            group = Some(vec![kv]);
            shared = None;
        } else if k == "tcId" {
            assert!(
                test.is_none() && (group.is_some() || shared.is_some()),
                "{name} line {}: unexpected tcId",
                n + 1
            );
            test = Some(vec![kv]);
        } else if let Some(t) = test.as_mut() {
            t.push(kv);
        } else if let Some(g) = group.as_mut() {
            g.push(kv);
        } else {
            assert!(
                shared.is_none(),
                "{name} line {}: field between groups",
                n + 1
            );
            file.push(kv);
        }
    }
    assert!(test.is_none(), "{name}: last test has no 'end'");
    (file, tests)
}

#[test]
fn acvp_xwing_keygen() {
    let name = "acvp_xwing_keygen.txt";
    let (file, tests) = records(name);
    assert_eq!(get(&file, "numberOfTests"), Some("25"));
    for t in &tests {
        let id = format!("{name} tcId {}", get(&t.f, "tcId").unwrap());
        let h = |k: &str| hex::decode(get(&t.f, k).unwrap_or_else(|| panic!("{id}: no {k}")));
        let (pk, sk) = xwing::keypair_derand(&h("seed")).unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!(pk, h("pk"), "{id}: pk");
        assert_eq!(sk, h("dk"), "{id}: dk");
        assert_eq!(get(&t.group, "testType"), Some("AFT"), "{id}");
    }
    assert_eq!(tests.len(), 25);
    println!("ACVP {name}: 25 tests run, 0 not applicable");
}

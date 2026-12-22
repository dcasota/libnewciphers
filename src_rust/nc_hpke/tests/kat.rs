//! nc_hpke tests, mirroring `tests/test_hpke.c`; vector files in `tests/kat/hpke/`:
//! the official RFC 9180 vectors (`rfc9180_cfrg.txt`), the vectors of draft-ietf-hpke-pq-05
//! (`hpke_pq_05.txt`), the TurboSHAKE vectors of RFC 9861; plus round trips of every suite and
//! mode, tampering, cross-suite confusion, PSK rules, limits, invalid keys, roles, failed
//! open, RNG failure.

use std::collections::HashMap;

use nc_common::hex;
use nc_hpke::*;

fn read(name: &str) -> String {
    let path = format!(
        "{}/../../tests/kat/hpke/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"))
}

/// One encryption of a test vector: sequence number, aad, nonce, pt, ct.
type Encryption = (u64, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

#[derive(Default)]
struct Vector {
    f: HashMap<String, String>,
    enc: Vec<Encryption>,
    exp: Vec<(Vec<u8>, usize, Vec<u8>)>,
}

impl Vector {
    fn num(&self, k: &str) -> u64 {
        self.f[k].parse().unwrap()
    }
    fn hex(&self, k: &str) -> Vec<u8> {
        self.f.get(k).map(|v| hex::decode(v)).unwrap_or_default()
    }
    fn has(&self, k: &str) -> bool {
        self.f.contains_key(k)
    }
}

fn vectors(name: &str) -> Vec<Vector> {
    let mut out: Vec<Vector> = Vec::new();
    let (mut seq, mut aad, mut nonce, mut pt, mut ectx, mut l) =
        (0u64, vec![], vec![], vec![], vec![], 0usize);
    for line in read(name).lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let (k, v) = s.split_once(" =").unwrap_or_else(|| panic!("bad line {s}"));
        let v = v.trim();
        if k == "count" {
            out.push(Vector::default());
            continue;
        }
        let cur = out.last_mut().unwrap();
        match k {
            "seq" => seq = v.parse().unwrap(),
            "aad" => aad = hex::decode(v),
            "nonce" => nonce = hex::decode(v),
            "pt" => pt = hex::decode(v),
            "ct" => cur
                .enc
                .push((seq, aad.clone(), nonce.clone(), pt.clone(), hex::decode(v))),
            "exporter_context" => ectx = hex::decode(v),
            "L" => l = v.parse().unwrap(),
            "exported_value" => cur.exp.push((ectx.clone(), l, hex::decode(v))),
            _ => {
                cur.f.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}

fn run_vector(v: &Vector, id: &str) {
    let suite = Suite::new(
        v.num("kem_id") as u16,
        v.num("kdf_id") as u16,
        v.num("aead_id") as u16,
    );
    let mode = v.num("mode") as u8;
    assert!(suite.is_supported(), "{id}");
    let kem = suite.kem;
    let (info, ikm_e, ikm_r) = (v.hex("info"), v.hex("ikmE"), v.hex("ikmR"));
    let (pk_r, sk_r, enc, ss) = (
        v.hex("pkRm"),
        v.hex("skRm"),
        v.hex("enc"),
        v.hex("shared_secret"),
    );
    let (psk, psk_id) = (v.hex("psk"), v.hex("psk_id"));
    let sk_s_v = v.hex("skSm");
    let pk_s_v = v.hex("pkSm");
    let sk_s = v.has("skSm").then_some(&sk_s_v[..]);
    let pk_s = v.has("pkSm").then_some(&pk_s_v[..]);

    // DeriveKeyPair
    assert_eq!(
        derive_key_pair(kem, &ikm_r).unwrap(),
        (pk_r.clone(), sk_r.clone()),
        "DeriveKeyPair(ikmR) {id}"
    );
    assert_eq!(
        public_from_private(kem, &sk_r).unwrap(),
        pk_r,
        "pk(skR) {id}"
    );
    if v.has("skEm") {
        assert_eq!(
            derive_key_pair(kem, &ikm_e).unwrap(),
            (v.hex("pkEm"), v.hex("skEm")),
            "DeriveKeyPair(ikmE) {id}"
        );
    }
    if v.has("ikmS") {
        assert_eq!(
            derive_key_pair(kem, &v.hex("ikmS")).unwrap(),
            (pk_s_v.clone(), sk_s_v.clone()),
            "DeriveKeyPair(ikmS) {id}"
        );
    }
    assert_eq!(deserialize_public_key(kem, &pk_r).unwrap(), pk_r, "{id}");

    // KEM
    assert_eq!(
        kem_encap_derand(kem, &pk_r, sk_s, &ikm_e).unwrap(),
        (ss.clone(), enc.clone()),
        "Encap {id}"
    );
    assert_eq!(kem_decap(kem, &enc, &sk_r, pk_s).unwrap(), ss, "Decap {id}");

    // key schedule from the shared secret of the vector
    let mut tr = KatTrace::default();
    let c3 = key_schedule(
        &suite,
        Role::Sender,
        mode,
        &ss,
        &info,
        &psk,
        &psk_id,
        Some(&mut tr),
    )
    .unwrap();
    if v.has("key_schedule_context") {
        assert_eq!(
            tr.key_schedule_context,
            v.hex("key_schedule_context"),
            "key_schedule_context {id}"
        );
        assert_eq!(tr.secret, v.hex("secret"), "secret {id}");
    } else if kdf_is_one_stage(suite.kdf) {
        assert!(tr.secret.is_empty() && tr.key_schedule_context.is_empty());
    }
    if v.has("suite_id") {
        let mut sid = b"HPKE".to_vec();
        for x in [suite.kem, suite.kdf, suite.aead] {
            sid.extend_from_slice(&x.to_be_bytes());
        }
        assert_eq!(sid, v.hex("suite_id"), "suite_id {id}");
    }
    let want = (v.hex("key"), v.hex("base_nonce"), v.hex("exporter_secret"));
    assert_eq!(
        c3.kat_secrets(),
        want,
        "key / base_nonce / exporter_secret {id}"
    );

    // the public way
    let (enc2, mut cs) =
        setup_sender_derand(&suite, mode, &pk_r, &info, &psk, &psk_id, sk_s, &ikm_e).unwrap();
    assert_eq!(enc2, enc, "SetupS {id}");
    let mut cr = setup_receiver(&suite, mode, &enc, &sk_r, &info, &psk, &psk_id, pk_s).unwrap();
    assert_eq!(cs.kat_secrets(), want, "sender context {id}");
    assert_eq!(cr.kat_secrets(), want, "receiver context {id}");
    assert!(cs.role() == Some(Role::Sender) && cr.role() == Some(Role::Receiver));

    let mut seq = 0u64;
    for (eseq, aad, nonce, pt, ct) in &v.enc {
        // messages the file does not list: advance both contexts with a real message
        while seq < *eseq {
            let c = cs.seal(b"", b"fill").unwrap();
            assert_eq!(cr.open(b"", &c).unwrap(), b"fill");
            seq += 1;
        }
        let mut n = want.1.clone();
        for (i, b) in eseq.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        assert_eq!(&n, nonce, "nonce of seq {eseq} {id}");
        assert_eq!(&cs.seal(aad, pt).unwrap(), ct, "ct of seq {eseq} {id}");
        assert_eq!(&cr.open(aad, ct).unwrap(), pt, "pt of seq {eseq} {id}");
        seq += 1;
        assert!(cs.seq() == seq && cr.seq() == seq);
        if *eseq == 0 {
            let got = match mode {
                MODE_BASE => open(&suite, &enc, &sk_r, &info, aad, ct),
                MODE_PSK => open_psk(&suite, &enc, &sk_r, &info, aad, ct, &psk, &psk_id),
                MODE_AUTH => open_auth(&suite, &enc, &sk_r, &info, aad, ct, &pk_s_v),
                _ => open_auth_psk(&suite, &enc, &sk_r, &info, aad, ct, &psk, &psk_id, &pk_s_v),
            };
            assert_eq!(&got.unwrap(), pt, "single-shot open {id}");
        }
    }
    if suite.aead == AEAD_EXPORT_ONLY {
        assert!(v.enc.is_empty());
        assert_eq!(cs.seal(b"", b"x"), Err(HpkeError::Unsupported));
        assert_eq!(cr.open(b"", &[0u8; 17]), Err(HpkeError::Unsupported));
    }
    for (ectx, l, val) in &v.exp {
        assert_eq!(&cs.export(ectx, *l).unwrap(), val, "export (sender) {id}");
        assert_eq!(&cr.export(ectx, *l).unwrap(), val, "export (receiver) {id}");
    }
}

fn run_file(name: &str) -> (usize, usize, usize) {
    let vs = vectors(name);
    let (mut ne, mut nx) = (0, 0);
    for (i, v) in vs.iter().enumerate() {
        let id = format!(
            "{name} #{i} (kem {} kdf {} aead {} mode {})",
            v.f["kem_id"], v.f["kdf_id"], v.f["aead_id"], v.f["mode"]
        );
        run_vector(v, &id);
        ne += v.enc.len();
        nx += v.exp.len();
    }
    (vs.len(), ne, nx)
}

#[test]
fn rfc9180_vectors() {
    assert_eq!(run_file("rfc9180_cfrg.txt"), (64, 48 * 6, 64 * 3));
}

#[test]
fn hpke_pq_05_vectors() {
    assert_eq!(run_file("hpke_pq_05.txt"), (12, 120, 60));
}

#[test]
fn turboshake_rfc9861() {
    let mut n = 0;
    let (mut kdf, mut msglen, mut outlen) = (0u16, 0usize, 0usize);
    for line in read("rfc9861_turboshake.txt").lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let (k, v) = s.split_once(" = ").unwrap();
        match k {
            "kdf" => kdf = v.parse().unwrap(),
            "msglen" => msglen = v.parse().unwrap(),
            "outlen" => outlen = v.parse().unwrap(),
            "tail" => {
                let tail = hex::decode(v);
                let msg: Vec<u8> = (0..msglen).map(|i| (i % 251) as u8).collect();
                let out = kdf_derive(kdf, outlen, &msg).unwrap();
                assert_eq!(
                    &out[outlen - tail.len()..],
                    &tail[..],
                    "TurboSHAKE vector {n}"
                );
                n += 1;
            }
            _ => {}
        }
    }
    assert_eq!(n, 19);
    assert_eq!(
        kdf_derive(KDF_SHAKE128, 8, b"").unwrap(),
        hex::decode("7f9c2ba4e88f827d")
    );
    assert_eq!(
        kdf_derive(KDF_SHAKE256, 8, b"").unwrap(),
        hex::decode("46b9dd2b0ba88d13")
    );
    assert_eq!(
        kdf_derive(KDF_HKDF_SHA256, 8, b""),
        Err(HpkeError::Unsupported)
    );
}

const KEMS: [u16; 9] = [
    0x0010, 0x0011, 0x0020, 0x0040, 0x0041, 0x0042, 0x0050, 0x0051, 0x647a,
];
const KDFS: [u16; 7] = [1, 2, 3, 0x10, 0x11, 0x12, 0x13];
const AEADS: [u16; 4] = [1, 2, 3, 0xFFFF];
const PSK: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const PSK_ID: &[u8] = b"psk-id1";
const INFO: &[u8] = b"test info";
const AAD: &[u8] = b"aad";

struct Keys {
    pk: Vec<u8>,
    sk: Vec<u8>,
    pk_s: Vec<u8>,
    sk_s: Vec<u8>,
}

fn keys(kem: u16) -> Keys {
    let (pk, sk) = generate_key_pair(kem).unwrap();
    let (pk_s, sk_s) = generate_key_pair(kem).unwrap();
    assert_ne!(sk, sk_s);
    assert_eq!(pk.len(), kem_npk(kem));
    assert_eq!(sk.len(), kem_nsk(kem));
    assert_eq!(public_from_private(kem, &sk).unwrap(), pk);
    assert_eq!(deserialize_public_key(kem, &pk).unwrap(), pk);
    assert_eq!(deserialize_private_key(kem, &sk).unwrap(), sk);
    assert_eq!(deserialize_public_key(kem, &pk[1..]), Err(HpkeError::Key));
    assert_eq!(deserialize_private_key(kem, &sk[1..]), Err(HpkeError::Key));
    Keys { pk, sk, pk_s, sk_s }
}

fn seal_mode(su: &Suite, mode: u8, k: &Keys, pt: &[u8]) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    match mode {
        0 => seal(su, &k.pk, INFO, AAD, pt),
        1 => seal_psk(su, &k.pk, INFO, AAD, pt, PSK, PSK_ID),
        2 => seal_auth(su, &k.pk, INFO, AAD, pt, &k.sk_s),
        _ => seal_auth_psk(su, &k.pk, INFO, AAD, pt, PSK, PSK_ID, &k.sk_s),
    }
}

fn open_mode(su: &Suite, mode: u8, k: &Keys, enc: &[u8], ct: &[u8]) -> Result<Vec<u8>, HpkeError> {
    match mode {
        0 => open(su, enc, &k.sk, INFO, AAD, ct),
        1 => open_psk(su, enc, &k.sk, INFO, AAD, ct, PSK, PSK_ID),
        2 => open_auth(su, enc, &k.sk, INFO, AAD, ct, &k.pk_s),
        _ => open_auth_psk(su, enc, &k.sk, INFO, AAD, ct, PSK, PSK_ID, &k.pk_s),
    }
}

#[test]
fn roundtrips_all_suites_and_modes() {
    let msg: Vec<u8> = (0..300usize).map(|i| (i * 7 + 1) as u8).collect();
    let lens = [0usize, 1, 15, 16, 17, 300];
    let mut n = 0;
    for (ki, &kem) in KEMS.iter().enumerate() {
        let k = keys(kem);
        for (di, &kdf) in KDFS.iter().enumerate() {
            for (ai, &aead) in AEADS.iter().enumerate() {
                for mode in 0..4u8 {
                    let su = Suite::new(kem, kdf, aead);
                    let (psk, psk_id): (&[u8], &[u8]) = if mode & 1 == 1 {
                        (PSK, PSK_ID)
                    } else {
                        (b"", b"")
                    };
                    if mode >= 2 && !kem_has_auth(kem) {
                        assert_eq!(
                            seal_mode(&su, mode, &k, b"hello").err(),
                            Some(HpkeError::Unsupported)
                        );
                        let enc = vec![0u8; kem_nenc(kem)];
                        assert_eq!(
                            setup_receiver(&su, mode, &enc, &k.sk, b"", psk, psk_id, Some(&k.pk_s))
                                .err(),
                            Some(HpkeError::Unsupported)
                        );
                        continue;
                    }
                    n += 1;
                    let id = format!("kem {kem:04x} kdf {kdf:04x} aead {aead:04x} mode {mode}");
                    if aead == AEAD_EXPORT_ONLY {
                        assert_eq!(
                            seal_mode(&su, mode, &k, b"hello").err(),
                            Some(HpkeError::Unsupported),
                            "{id}"
                        );
                    } else {
                        let len = lens[(ki + di + ai + mode as usize) % lens.len()];
                        let (enc, ct) = seal_mode(&su, mode, &k, &msg[..len])
                            .unwrap_or_else(|e| panic!("seal {id}: {e}"));
                        assert_eq!(enc.len(), kem_nenc(kem));
                        assert_eq!(ct.len(), len + NT);
                        assert_eq!(
                            open_mode(&su, mode, &k, &enc, &ct)
                                .unwrap_or_else(|e| panic!("open {id}: {e}")),
                            &msg[..len],
                            "{id}"
                        );
                    }
                    let sk_s = (mode >= 2).then_some(&k.sk_s[..]);
                    let pk_s = (mode >= 2).then_some(&k.pk_s[..]);
                    let (enc, mut cs) =
                        setup_sender(&su, mode, &k.pk, INFO, psk, psk_id, sk_s).unwrap();
                    let mut cr =
                        setup_receiver(&su, mode, &enc, &k.sk, INFO, psk, psk_id, pk_s).unwrap();
                    if aead != AEAD_EXPORT_ONLY {
                        for i in 0..3usize {
                            let ct = cs.seal(&AAD[..i], &msg[..40 + i]).unwrap();
                            assert_eq!(cr.open(&AAD[..i], &ct).unwrap(), &msg[..40 + i], "{id}");
                            assert!(cs.seq() == i as u64 + 1 && cr.seq() == i as u64 + 1);
                        }
                    }
                    let e1 = cs.export(b"ctx", 32).unwrap();
                    assert_eq!(e1, cr.export(b"ctx", 32).unwrap(), "{id}");
                    assert_ne!(e1, cr.export(b"ctx2", 32).unwrap(), "{id}");
                }
            }
        }
    }
    assert_eq!(n, 3 * 7 * 4 * 4 + 6 * 7 * 4 * 2); // 3 DHKEMs with 4 modes, 6 KEMs with 2
}

#[test]
fn tampering_and_confusion() {
    let msg = b"attack at dawn, 24 bytes";
    for (ki, &kem) in KEMS.iter().enumerate() {
        let k = keys(kem);
        let su = Suite::new(
            kem,
            if ki % 2 == 1 {
                KDF_HKDF_SHA256
            } else {
                KDF_SHAKE256
            },
            if ki % 3 == 0 {
                AEAD_CHACHA20_POLY1305
            } else {
                AEAD_AES_256_GCM
            },
        );
        let (enc, mut ct) = seal(&su, &k.pk, INFO, AAD, msg).unwrap();
        assert_eq!(open(&su, &enc, &k.sk, INFO, AAD, &ct).unwrap(), msg);
        for i in 0..ct.len() {
            ct[i] ^= 1 << (i % 8);
            assert_eq!(
                open(&su, &enc, &k.sk, INFO, AAD, &ct),
                Err(HpkeError::Open),
                "ct byte {i}, kem {kem:04x}"
            );
            ct[i] ^= 1 << (i % 8);
        }
        assert_eq!(
            open(&su, &enc, &k.sk, INFO, b"aa", &ct),
            Err(HpkeError::Open)
        );
        assert_eq!(
            open(&su, &enc, &k.sk, b"test inf", AAD, &ct),
            Err(HpkeError::Open)
        );
        assert_eq!(
            open(&su, &enc, &k.sk, INFO, AAD, &ct[..39]),
            Err(HpkeError::Open)
        );
        assert_eq!(
            open(&su, &enc, &k.sk, INFO, AAD, &ct[..15]),
            Err(HpkeError::Open)
        );
        assert_eq!(open(&su, &enc, &k.sk, INFO, AAD, b""), Err(HpkeError::Open));
        assert_eq!(
            open(&su, &enc[1..], &k.sk, INFO, AAD, &ct),
            Err(HpkeError::Key)
        );
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(open(&su, &long, &k.sk, INFO, AAD, &ct), Err(HpkeError::Key));
        let step = if enc.len() > 200 { 97 } else { 1 };
        for i in (0..enc.len()).step_by(step) {
            let mut bad = enc.clone();
            bad[i] ^= 0x04;
            let r = open(&su, &bad, &k.sk, INFO, AAD, &ct);
            assert!(
                r == Err(HpkeError::Open) || r == Err(HpkeError::Key),
                "enc byte {i}, kem {kem:04x}"
            );
        }
        assert_eq!(
            open(&su, &enc, &k.sk_s, INFO, AAD, &ct),
            Err(HpkeError::Open),
            "wrong key"
        );
        assert_eq!(
            open_psk(&su, &enc, &k.sk, INFO, AAD, &ct, PSK, PSK_ID),
            Err(HpkeError::Open),
            "wrong mode"
        );
        // cross-suite confusion
        let mut su2 = su;
        su2.kdf = if su.kdf == KDF_HKDF_SHA256 {
            KDF_HKDF_SHA512
        } else {
            KDF_SHAKE128
        };
        assert_eq!(
            open(&su2, &enc, &k.sk, INFO, AAD, &ct),
            Err(HpkeError::Open),
            "other KDF"
        );
        su2 = su;
        su2.aead = if su.aead == AEAD_AES_256_GCM {
            AEAD_CHACHA20_POLY1305
        } else {
            AEAD_AES_256_GCM
        };
        assert_eq!(
            open(&su2, &enc, &k.sk, INFO, AAD, &ct),
            Err(HpkeError::Open),
            "other AEAD"
        );
        su2.aead = AEAD_AES_128_GCM;
        assert_eq!(
            open(&su2, &enc, &k.sk, INFO, AAD, &ct),
            Err(HpkeError::Open),
            "AES-128-GCM"
        );
        if kem == 0x0020 {
            let p = keys(0x0010);
            assert_eq!(
                open(
                    &Suite::new(0x0010, su.kdf, su.aead),
                    &enc,
                    &p.sk,
                    INFO,
                    AAD,
                    &ct
                ),
                Err(HpkeError::Key),
                "other KEM"
            );
        }
    }
    // auth: wrong sender key; auth vs base
    let su = Suite::new(0x0010, 1, 2);
    let k = keys(0x0010);
    let (enc, ct) = seal_auth(&su, &k.pk, INFO, AAD, msg, &k.sk_s).unwrap();
    assert_eq!(
        open_auth(&su, &enc, &k.sk, INFO, AAD, &ct, &k.pk_s).unwrap(),
        msg
    );
    assert_eq!(
        open_auth(&su, &enc, &k.sk, INFO, AAD, &ct, &k.pk),
        Err(HpkeError::Open)
    );
    assert_eq!(open(&su, &enc, &k.sk, INFO, AAD, &ct), Err(HpkeError::Open));
    assert_eq!(
        open_auth(&su, &enc, &k.sk, INFO, AAD, &ct, &k.pk_s[1..]),
        Err(HpkeError::Key)
    );
    let mut bad = k.pk_s.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        open_auth(&su, &enc, &k.sk, INFO, AAD, &ct, &bad),
        Err(HpkeError::Key)
    );
    assert_eq!(
        seal_auth(&su, &k.pk, INFO, AAD, msg, &k.sk_s[1..]).err(),
        Some(HpkeError::Key)
    );
    // PSK: wrong psk, wrong psk_id
    let su = Suite::new(0x0041, 0x11, 3);
    let k = keys(0x0041);
    let (enc, ct) = seal_psk(&su, &k.pk, INFO, AAD, msg, PSK, PSK_ID).unwrap();
    assert_eq!(
        open_psk(&su, &enc, &k.sk, INFO, AAD, &ct, PSK, PSK_ID).unwrap(),
        msg
    );
    let mut psk2 = *PSK;
    psk2[31] ^= 1;
    assert_eq!(
        open_psk(&su, &enc, &k.sk, INFO, AAD, &ct, &psk2, PSK_ID),
        Err(HpkeError::Open)
    );
    assert_eq!(
        open_psk(&su, &enc, &k.sk, INFO, AAD, &ct, PSK, b"psk-id"),
        Err(HpkeError::Open)
    );
    assert_eq!(open(&su, &enc, &k.sk, INFO, AAD, &ct), Err(HpkeError::Open));
}

#[test]
fn arguments_psk_rules_limits_roles() {
    // sizes (RFC 9180 tables 2, 3, 5; draft-ietf-hpke-pq-05 tables 1 - 3)
    let t = [
        (0x0010u16, 32, 65, 65, 32, 32),
        (0x0011, 48, 97, 97, 48, 48),
        (0x0020, 32, 32, 32, 32, 32),
        (0x0040, 32, 768, 800, 64, 32),
        (0x0041, 32, 1088, 1184, 64, 32),
        (0x0042, 32, 1568, 1568, 64, 32),
        (0x0050, 32, 1153, 1249, 32, 160),
        (0x0051, 32, 1665, 1665, 32, 80),
        (0x647a, 32, 1120, 1216, 32, 64),
    ];
    for (kem, nsecret, nenc, npk, nsk, nrandom) in t {
        assert_eq!(
            (
                kem_nsecret(kem),
                kem_nenc(kem),
                kem_npk(kem),
                kem_nsk(kem),
                kem_nrandom(kem)
            ),
            (nsecret, nenc, npk, nsk, nrandom)
        );
        assert_eq!(kem_has_auth(kem), kem < 0x0040);
    }
    assert_eq!(
        [1u16, 2, 3, 0x10, 0x11, 0x12, 0x13].map(kdf_nh),
        [32, 48, 64, 32, 64, 32, 64]
    );
    assert!(!kdf_is_one_stage(3) && kdf_is_one_stage(0x10) && kdf_is_one_stage(0x13));
    assert_eq!(
        [1u16, 2, 3, 0xFFFF, 0, 4].map(aead_nk),
        [16, 32, 32, 0, 0, 0]
    );
    assert!(aead_nn(1) == 12 && aead_nt(3) == 16 && aead_nn(0xFFFF) == 0);
    assert!(kem_npk(0x0021) == 0 && kdf_nh(4) == 0 && !kem_has_auth(0x0021));
    // DHKEM(P-521) of RFC 9180 is not in the library
    assert_eq!(
        (
            kem_nsecret(0x0012),
            kem_nenc(0x0012),
            kem_npk(0x0012),
            kem_nsk(0x0012),
            kem_nrandom(0x0012)
        ),
        (0, 0, 0, 0, 0)
    );
    assert!(
        !kem_has_auth(0x0012)
            && !Suite::new(0x0012, 1, 1).is_supported()
            && !Suite::new(0x0012, 1, 1).is_provisional()
    );
    assert_eq!(
        (MAX_NSECRET, MAX_NSK, MAX_NPK, MAX_NENC),
        (48, 64, 1665, 1665)
    );
    let su = Suite::new(0x0020, 1, 1);
    assert!(su.is_supported() && !su.is_provisional());
    assert!(
        !Suite::new(0x0021, 1, 1).is_supported()
            && !Suite::new(0x0020, 4, 1).is_supported()
            && !Suite::new(0x0020, 1, 0).is_supported()
    );
    assert!(
        Suite::new(0x0020, 0x11, 1).is_provisional() && Suite::new(0x0041, 1, 1).is_provisional()
    );

    let k = keys(0x0020);
    let msg = b"8 bytes.";
    assert_eq!(
        seal(&Suite::new(0x0021, 1, 1), &k.pk, b"", b"", msg).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        seal(&Suite::new(0x0020, 4, 1), &k.pk, b"", b"", msg).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        seal(&Suite::new(0x0020, 1, 0), &k.pk, b"", b"", msg).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        generate_key_pair(0x0021).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        seal(&Suite::new(0x0012, 3, 1), &[4u8; 133], b"", b"", msg).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        generate_key_pair(0x0012).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        derive_key_pair(0x0012, msg).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        derive_key_pair(0x0021, msg).err(),
        Some(HpkeError::Unsupported)
    );
    assert_eq!(
        seal(&su, &k.pk[1..], b"", b"", msg).err(),
        Some(HpkeError::Key)
    );
    let (enc, ct) = seal(&su, &k.pk, b"", b"", msg).unwrap();
    assert_eq!(
        open(&su, &enc, &k.sk[1..], b"", b"", &ct),
        Err(HpkeError::Key)
    );

    // PSK rules in every mode
    for mode in 0..4u8 {
        let want = mode & 1 == 1;
        let sk_s = (mode >= 2).then_some(&k.sk_s[..]);
        let pk_s = (mode >= 2).then_some(&k.pk_s[..]);
        assert_eq!(
            setup_sender(&su, mode, &k.pk, b"", PSK, PSK_ID, sk_s).is_ok(),
            want,
            "mode {mode}"
        );
        assert_eq!(
            setup_sender(&su, mode, &k.pk, b"", b"", b"", sk_s).is_ok(),
            !want,
            "mode {mode}"
        );
        assert_eq!(
            setup_sender(&su, mode, &k.pk, b"", PSK, b"", sk_s).err(),
            Some(HpkeError::Fail)
        );
        assert_eq!(
            setup_sender(&su, mode, &k.pk, b"", b"", PSK_ID, sk_s).err(),
            Some(HpkeError::Fail)
        );
        assert_eq!(
            setup_receiver(&su, mode, &enc, &k.sk, b"", PSK, b"", pk_s).err(),
            Some(HpkeError::Fail)
        );
    }
    assert_eq!(
        setup_sender(&su, 1, &k.pk, b"", &PSK[..31], PSK_ID, None).err(),
        Some(HpkeError::Fail),
        "short PSK"
    );
    assert_eq!(
        setup_sender(&su, 4, &k.pk, b"", b"", b"", None).err(),
        Some(HpkeError::Fail),
        "mode 4"
    );
    assert_eq!(
        setup_sender(&su, 0, &k.pk, b"", b"", b"", Some(&k.sk_s)).err(),
        Some(HpkeError::Fail),
        "skS in base mode"
    );
    assert_eq!(
        setup_sender(&su, 2, &k.pk, b"", b"", b"", None).err(),
        Some(HpkeError::Fail),
        "auth without skS"
    );
    assert_eq!(
        setup_receiver(&su, 0, &enc, &k.sk, b"", b"", b"", Some(&k.pk_s)).err(),
        Some(HpkeError::Fail)
    );

    // one-stage KDF: 65535-byte limits
    let big = vec![0u8; 70000];
    let one = Suite::new(0x0020, KDF_SHAKE128, 1);
    let (_, cs) = setup_sender(&one, 0, &k.pk, &big[..65535], b"", b"", None).unwrap();
    assert_eq!(cs.export(b"", 65535).unwrap().len(), 65535);
    assert_eq!(cs.export(b"", 65536), Err(HpkeError::Fail));
    assert!(cs.export(&big, 8).is_ok());
    assert_eq!(
        setup_sender(&one, 0, &k.pk, &big[..65536], b"", b"", None).err(),
        Some(HpkeError::Fail)
    );
    assert_eq!(
        setup_sender(&one, 1, &k.pk, b"", &big[..65536], PSK_ID, None).err(),
        Some(HpkeError::Fail)
    );
    assert_eq!(
        setup_sender(&one, 1, &k.pk, b"", PSK, &big[..65536], None).err(),
        Some(HpkeError::Fail)
    );
    assert!(setup_sender(&one, 1, &k.pk, b"", &big[..65535], &big[..65535], None).is_ok());
    // HKDF: long info, export up to 255 * Nh
    let (enc, mut cs) = setup_sender(&su, 0, &k.pk, &big, b"", b"", None).unwrap();
    let mut cr = setup_receiver(&su, 0, &enc, &k.sk, &big, b"", b"", None).unwrap();
    assert_eq!(
        cs.export(b"", 255 * 32).unwrap(),
        cr.export(b"", 255 * 32).unwrap()
    );
    assert_eq!(cs.export(b"", 255 * 32 + 1), Err(HpkeError::Fail));
    assert_eq!(cs.export(b"", 0).unwrap(), b"");

    // roles
    assert_eq!(cr.seal(b"", msg), Err(HpkeError::Fail));
    let mut ct = cs.seal(b"", msg).unwrap();
    assert_eq!(cs.open(b"", &ct), Err(HpkeError::Fail));
    assert!(cs.seq() == 1 && cr.seq() == 0);
    // failed open: sequence number unchanged, context still usable
    ct[3] ^= 1;
    assert_eq!(cr.open(b"", &ct), Err(HpkeError::Open));
    assert_eq!(cr.seq(), 0);
    ct[3] ^= 1;
    assert_eq!(cr.open(b"", &ct).unwrap(), msg);
    assert_eq!(cr.open(b"", &ct), Err(HpkeError::Open), "replay");
    let c2 = cs.seal(b"", msg).unwrap();
    let c3 = cs.seal(b"", msg).unwrap();
    assert_ne!(c2, c3);
    assert_eq!(cr.open(b"", &c3), Err(HpkeError::Open), "skipped message");
    assert!(cr.open(b"", &c2).is_ok() && cr.open(b"", &c3).is_ok());
    cs.clear();
    assert!(cs.role().is_none());
    assert_eq!(cs.seal(b"", msg), Err(HpkeError::Fail));
    assert_eq!(cs.export(b"", 8), Err(HpkeError::Fail));

    // building blocks
    assert_eq!(
        key_schedule(&su, Role::Sender, 0, &PSK[..31], b"", b"", b"", None).err(),
        Some(HpkeError::Fail)
    );
    assert_eq!(
        key_schedule(
            &Suite::new(0x0041, 1, 1),
            Role::Sender,
            2,
            PSK,
            b"",
            b"",
            b"",
            None
        )
        .err(),
        Some(HpkeError::Unsupported)
    );
    let m = keys(0x0041);
    assert_eq!(
        setup_sender_derand(
            &Suite::new(0x0041, 1, 1),
            0,
            &m.pk,
            b"",
            b"",
            b"",
            None,
            &PSK[..31]
        )
        .err(),
        Some(HpkeError::Fail)
    );
    let x = keys(0x647a);
    assert_eq!(
        setup_sender_derand(
            &Suite::new(0x647a, 1, 1),
            0,
            &x.pk,
            b"",
            b"",
            b"",
            None,
            &big[..65]
        )
        .err(),
        Some(HpkeError::Fail)
    );
    assert_eq!(HpkeError::Open.code(), -3);
    assert_eq!(
        nc_common::NcError::from(HpkeError::Open),
        nc_common::NcError::VerificationFailed
    );
}

#[test]
fn invalid_keys_and_enc() {
    let msg = b"abc";
    // X25519: low-order points (RFC 9180 section 7.1.4)
    let su = Suite::new(0x0020, 1, 2);
    let k = keys(0x0020);
    let zero = [0u8; 32];
    let mut low1 = [0u8; 32];
    low1[0] = 1;
    let low2 = hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    for p in [&zero[..], &low1[..], &low2[..]] {
        assert_eq!(seal(&su, p, b"", b"", msg).err(), Some(HpkeError::Key));
        assert_eq!(
            open(&su, p, &k.sk, b"", b"", &[0u8; 20]),
            Err(HpkeError::Key)
        );
    }
    let (enc, ct) = seal_auth(&su, &k.pk, b"", b"", msg, &k.sk_s).unwrap();
    assert_eq!(
        open_auth(&su, &enc, &k.sk, b"", b"", &ct, &low1),
        Err(HpkeError::Key)
    );
    // NIST curves
    for kem in [0x0010u16, 0x0011] {
        let su = Suite::new(kem, 1, 2);
        let k = keys(kem);
        let mut pk = k.pk.clone();
        *pk.last_mut().unwrap() ^= 1;
        assert_eq!(deserialize_public_key(kem, &pk), Err(HpkeError::Key));
        assert_eq!(seal(&su, &pk, b"", b"", msg).err(), Some(HpkeError::Key));
        assert_eq!(
            open(&su, &pk, &k.sk, b"", b"", &[0u8; 20]),
            Err(HpkeError::Key)
        );
        let mut pk = k.pk.clone();
        pk[0] = 0x02;
        assert_eq!(seal(&su, &pk, b"", b"", msg).err(), Some(HpkeError::Key));
        let mut pk = vec![0xFFu8; k.pk.len()];
        pk[0] = 0x04;
        assert_eq!(seal(&su, &pk, b"", b"", msg).err(), Some(HpkeError::Key));
        assert_eq!(
            seal(&su, &vec![0u8; k.pk.len()], b"", b"", msg).err(),
            Some(HpkeError::Key)
        );
        let n = k.sk.len();
        assert_eq!(public_from_private(kem, &vec![0u8; n]), Err(HpkeError::Key));
        assert_eq!(
            deserialize_private_key(kem, &vec![0u8; n]),
            Err(HpkeError::Key)
        );
        assert_eq!(
            public_from_private(kem, &vec![0xFFu8; n]),
            Err(HpkeError::Key)
        );
        let (enc, ct) = seal(&su, &k.pk, b"", b"", msg).unwrap();
        assert_eq!(
            open(&su, &enc, &vec![0xFFu8; n], b"", b"", &ct),
            Err(HpkeError::Key)
        );
    }
    // ML-KEM and hybrids: FIPS 203 encapsulation-key check
    for kem in [0x0040u16, 0x0041, 0x0042, 0x0050, 0x0051, 0x647a] {
        let su = Suite::new(kem, 1, 2);
        let k = keys(kem);
        let mut pk = k.pk.clone();
        pk[..16].fill(0xFF);
        assert_eq!(deserialize_public_key(kem, &pk), Err(HpkeError::Key));
        assert_eq!(seal(&su, &pk, b"", b"", msg).err(), Some(HpkeError::Key));
        assert_eq!(
            seal(&su, &k.pk[1..], b"", b"", msg).err(),
            Some(HpkeError::Key)
        );
        if kem == 0x0050 || kem == 0x0051 {
            let mut pk = k.pk.clone();
            *pk.last_mut().unwrap() ^= 1;
            assert_eq!(seal(&su, &pk, b"", b"", msg).err(), Some(HpkeError::Key));
            let (mut enc, ct) = seal(&su, &k.pk, b"", b"", msg).unwrap();
            *enc.last_mut().unwrap() ^= 1;
            assert_eq!(
                open(&su, &enc, &k.sk, b"", b"", &ct),
                Err(HpkeError::Key),
                "off-curve ct_T is an explicit error"
            );
        }
    }
}

#[test]
fn rng_use_and_failure() {
    use std::sync::{Arc, Mutex};
    for kem in KEMS {
        let k = keys(kem);
        let su = Suite::new(kem, 1, 1);
        // one draw of Nrandom bytes; the randomised setup equals the deterministic one
        let calls = Arc::new(Mutex::new(Vec::<usize>::new()));
        let c2 = calls.clone();
        nc_common::set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
            c2.lock().unwrap().push(buf.len());
            for (i, b) in buf.iter_mut().enumerate() {
                *b = 0xA5 ^ i as u8;
            }
        })));
        let (enc, cs) = setup_sender(&su, 0, &k.pk, b"", b"", b"", None).unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            vec![kem_nrandom(kem)],
            "kem {kem:04x}"
        );
        let rnd: Vec<u8> = (0..kem_nrandom(kem)).map(|i| 0xA5 ^ i as u8).collect();
        let (enc2, cs2) = setup_sender_derand(&su, 0, &k.pk, b"", b"", b"", None, &rnd).unwrap();
        assert!(
            enc == enc2 && cs.kat_secrets() == cs2.kat_secrets(),
            "kem {kem:04x}"
        );
        calls.lock().unwrap().clear();
        generate_key_pair(kem).unwrap();
        assert_eq!(*calls.lock().unwrap(), vec![kem_nsk(kem)]);
        // failure
        nc_common::set_randombytes_try_hook(Some(Box::new(|_buf: &mut [u8]| {
            Err(nc_common::NcError::Rng)
        })));
        assert_eq!(
            seal(&su, &k.pk, b"", b"", b"abc").err(),
            Some(HpkeError::Rng)
        );
        assert_eq!(
            setup_sender(&su, 0, &k.pk, b"", b"", b"", None).err(),
            Some(HpkeError::Rng)
        );
        assert_eq!(generate_key_pair(kem).err(), Some(HpkeError::Rng));
        nc_common::set_randombytes_try_hook(None);
    }
}

/// The KEM 0x647a (MLKEM768-X25519 of draft-irtf-cfrg-concrete-hybrid-kems-04, built here
/// with the generic hybrid framework) is the X-Wing of nc_hybrid: same keys, ciphertexts and
/// shared secrets from the same seeds. Only the HPKE DeriveKeyPair differs between the two
/// drafts (see README).
#[test]
fn mlkem768_x25519_is_xwing_of_nc_hybrid() {
    for t in 0..4u8 {
        let seed: Vec<u8> = (0..32).map(|i| i as u8 ^ (t * 37)).collect();
        let eseed: Vec<u8> = (0..64)
            .map(|i| (i as u8).wrapping_mul(3) ^ (t * 91))
            .collect();
        let (xpk, xsk) = nc_hybrid::xwing::keypair_derand(&seed).unwrap();
        assert_eq!(xsk, seed);
        assert_eq!(public_from_private(KEM_XWING, &seed).unwrap(), xpk);
        let (xct, xss) = nc_hybrid::xwing::encaps_derand(&xpk, &eseed).unwrap();
        let (ss, enc) = kem_encap_derand(KEM_XWING, &xpk, None, &eseed).unwrap();
        assert!(ss == xss && enc == xct);
        assert_eq!(kem_decap(KEM_XWING, &xct, &seed, None).unwrap(), xss);
        assert_eq!(nc_hybrid::xwing::decaps(&enc, &seed).unwrap(), ss);
        // DeriveKeyPair: draft-ietf-hpke-pq-05 labels the derivation, the X-Wing draft does not
        let (dpk, dsk) = derive_key_pair(KEM_XWING, &seed).unwrap();
        let (xdpk, xdsk) = nc_hybrid::xwing::derive_keypair(&seed).unwrap();
        assert!(dsk != xdsk && dpk != xdpk);
    }
}

/// RFC 9180 section 7.1.3: "the ikm parameter given to DeriveKeyPair() SHOULD have length at
/// least Nsk". The library enforces it for every KEM in DeriveKeyPair, and for the DHKEMs also
/// in the deterministic encapsulation (`ikm_e` is the `ikm` of the ephemeral key pair; the
/// other KEMs take exactly Nrandom bytes there).
#[test]
fn ikm_length() {
    let ikm: Vec<u8> = (0..256usize).map(|i| (i * 11 + 5) as u8).collect();
    let mut ndh = 0;
    for kem in KEMS {
        let k = keys(kem);
        let (nsk, nrand) = (kem_nsk(kem), kem_nrandom(kem));
        let su = Suite::new(kem, 1, 1);
        if matches!(kem, 0x0010 | 0x0011 | 0x0020) {
            ndh += 1;
            assert_eq!(
                (nsk, nrand),
                if kem == 0x0011 { (48, 48) } else { (32, 32) }
            );
            for n in [0, 1, nsk - 1] {
                let id = format!("kem {kem:04x}, {n} bytes");
                assert_eq!(
                    derive_key_pair(kem, &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "{id}"
                );
                assert_eq!(
                    kem_encap_derand(kem, &k.pk, None, &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "{id}"
                );
                assert_eq!(
                    kem_encap_derand(kem, &k.pk, Some(&k.sk_s), &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "{id}"
                );
                assert_eq!(
                    setup_sender_derand(&su, 0, &k.pk, b"", b"", b"", None, &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "{id}"
                );
            }
            // Nsk and longer are accepted, and every length gives another key
            let mut last = Vec::new();
            for n in [nsk, nsk + 1, 2 * nsk + 1] {
                let id = format!("kem {kem:04x}, {n} bytes");
                let (pk, sk) =
                    derive_key_pair(kem, &ikm[..n]).unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(public_from_private(kem, &sk).unwrap(), pk, "{id}");
                assert_ne!(sk, last, "{id}");
                let (_ss, enc) = kem_encap_derand(kem, &k.pk, None, &ikm[..n]).unwrap();
                assert_eq!(enc, pk, "enc = pk(DeriveKeyPair(ikmE)), {id}");
                assert!(
                    setup_sender_derand(&su, 0, &k.pk, b"", b"", b"", None, &ikm[..n]).is_ok(),
                    "{id}"
                );
                last = sk;
            }
        } else {
            // ML-KEM (Nsk = 64) and hybrid KEMs (Nsk = 32). DeriveKeyPair: the same minimum.
            // Encapsulation: ikmE has exactly Nrandom bytes.
            assert_eq!(
                nsk,
                if (0x0040..=0x0042).contains(&kem) {
                    64
                } else {
                    32
                }
            );
            for n in [0, 1, nsk - 1] {
                assert_eq!(
                    derive_key_pair(kem, &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "kem {kem:04x}, {n} bytes"
                );
            }
            let mut last = Vec::new();
            for n in [nsk, nsk + 1, 2 * nsk + 1] {
                let id = format!("kem {kem:04x}, {n} bytes");
                let (pk, sk) =
                    derive_key_pair(kem, &ikm[..n]).unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(public_from_private(kem, &sk).unwrap(), pk, "{id}");
                assert_ne!(sk, last, "{id}");
                last = sk;
            }
            assert!(kem_encap_derand(kem, &k.pk, None, &ikm[..nrand]).is_ok());
            for n in [0, nrand - 1, nrand + 1] {
                let id = format!("kem {kem:04x}, {n} bytes");
                assert_eq!(
                    kem_encap_derand(kem, &k.pk, None, &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "{id}"
                );
                assert_eq!(
                    setup_sender_derand(&su, 0, &k.pk, b"", b"", b"", None, &ikm[..n]).err(),
                    Some(HpkeError::Fail),
                    "{id}"
                );
            }
        }
    }
    assert_eq!(ndh, 3);
}

/// Parity: the same table is in `tests/test_hpke.c` (test_ikm_length) and in
/// `src_python/tests/test_hpke.py` (IKM_PARITY). `ikm[i] = 11 * i + 5 mod 256`; DeriveKeyPair
/// with the first n bytes gives these private keys in every language, and 0 and Nsk - 1 bytes
/// give the error code -1 (`NC_HPKE_ERR_FAIL`).
#[test]
fn ikm_length_parity() {
    let ikm: Vec<u8> = (0..256usize).map(|i| (i * 11 + 5) as u8).collect();
    let table: [(u16, usize, &str); 12] = [
        (0x0010, 32, "5651747b7a092a1e7d643afee8a2937a613a2513bf68840875d013b46baf8d3e"),
        (0x0010, 33, "3d06f7813667fe3afda150d1c5fb3d90438ccae4039a71343cde0a1b6dd90df6"),
        (0x0011, 48, "988acb285cc68b9421db361c1be1888439173f9b964f5f1d73ba748f679438e92023d75d5fff75505a18d61163042331"),
        (0x0011, 49, "2486babe299cb08ecebdf1e2c0cf09601c89a2f22ea6265563fe042643755c7ada51fd5ff55c560d85e79679fc9f3dbd"),
        (0x0020, 32, "ab9bfbcfe9d0f218e4c5f8c62d565a4c0e774b02d04f8a60d97e56ab398e65ca"),
        (0x0020, 33, "5fea43537c411cd8452d22ddff948938284abc328e63528d54d9da41c36384a4"),
        (0x0040, 64, "713a313fe021a6694344a07833eeee11826abeb5098a89f609296277c22eb64417f06cdcfb08e3621605ac054a1b21f7d38a79fc81c07915e74de4d1d614e506"),
        (0x0041, 64, "fb0e48e4d790a750487a3ceff7d6945f20aa771d1e9999a46670f48989f4d690d124531e2b743eab9a3ae59901682c7b2308f3d693ecf080db70cdb56ab08e4a"),
        (0x0042, 64, "3afe7e4285aa61bab008ec8ec26a4091a71c317b5802d7ddc752e182395f44e6040a0e4144357b94b056a6edec6dd5e14c587297b8a5bfaf2510e511bd06521a"),
        (0x0050, 32, "88e0e7706780c757fb2e384134ac396c53bb70c277ecaff2837728fbf4a47ca2"),
        (0x0051, 32, "5dbc83fc585450e31f1f0aa76c8c0380af03924b62719e923255c0d3d8255389"),
        (0x647a, 32, "500a2fcddc9bb84831d976401247c836dc6625f676cc6d72c6c971c178ffed10"),
    ];
    for (kem, n, sk) in table {
        assert_eq!(
            derive_key_pair(kem, &ikm[..n]).unwrap().1,
            hex::decode(sk),
            "kem {kem:04x}, {n} bytes"
        );
    }
    for kem in KEMS {
        for n in [0, kem_nsk(kem) - 1] {
            assert_eq!(
                derive_key_pair(kem, &ikm[..n]).map_err(|e| e.code()).err(),
                Some(-1),
                "kem {kem:04x}, {n} bytes"
            );
        }
    }
}

/// A plaintext of length zero is a valid message (RFC 9180 section 5.2 has no minimum): the
/// ciphertext is the 16-byte tag, and it authenticates aad, key and sequence number.
#[test]
fn empty_plaintext() {
    let msg = b"8 bytes.";
    let mut n = 0;
    for (ki, &kem) in KEMS.iter().enumerate() {
        let k = keys(kem);
        for (ai, &aead) in AEADS[..3].iter().enumerate() {
            for mode in 0..2u8 {
                for aad in [&b""[..], AAD] {
                    let su = Suite::new(kem, KDFS[(ki + ai) % KDFS.len()], aead);
                    let (psk, psk_id): (&[u8], &[u8]) =
                        if mode == 1 { (PSK, PSK_ID) } else { (b"", b"") };
                    let id = format!(
                        "kem {kem:04x} aead {aead:04x} mode {mode} aad {}",
                        aad.len()
                    );
                    n += 1;
                    // single-shot
                    let sealed = if mode == 0 {
                        seal(&su, &k.pk, INFO, aad, b"")
                    } else {
                        seal_psk(&su, &k.pk, INFO, aad, b"", psk, psk_id)
                    };
                    let (enc, mut ct) = sealed.unwrap_or_else(|e| panic!("seal {id}: {e}"));
                    assert_eq!(ct.len(), NT, "{id}");
                    let opened = if mode == 0 {
                        open(&su, &enc, &k.sk, INFO, aad, &ct)
                    } else {
                        open_psk(&su, &enc, &k.sk, INFO, aad, &ct, psk, psk_id)
                    };
                    assert!(
                        opened
                            .unwrap_or_else(|e| panic!("open {id}: {e}"))
                            .is_empty(),
                        "{id}"
                    );
                    // the tag is checked: other aad, modified tag, truncated tag
                    if mode == 0 {
                        assert_eq!(
                            open(&su, &enc, &k.sk, INFO, b"aa", &ct),
                            Err(HpkeError::Open),
                            "{id}"
                        );
                        ct[15] ^= 1;
                        assert_eq!(
                            open(&su, &enc, &k.sk, INFO, aad, &ct),
                            Err(HpkeError::Open),
                            "{id}"
                        );
                        ct[15] ^= 1;
                        assert_eq!(
                            open(&su, &enc, &k.sk, INFO, aad, &ct[..15]),
                            Err(HpkeError::Open),
                            "{id}"
                        );
                    }
                    // context: empty, empty again (another nonce: another tag), then a message
                    let (enc, mut cs) =
                        setup_sender(&su, mode, &k.pk, INFO, psk, psk_id, None).unwrap();
                    let mut cr =
                        setup_receiver(&su, mode, &enc, &k.sk, INFO, psk, psk_id, None).unwrap();
                    let t1 = cs.seal(aad, b"").unwrap();
                    assert!(t1.len() == NT && cs.seq() == 1, "{id}");
                    assert!(
                        cr.open(aad, &t1).unwrap().is_empty() && cr.seq() == 1,
                        "{id}"
                    );
                    let t2 = cs.seal(aad, b"").unwrap();
                    assert!(t2.len() == NT && t2 != t1 && cs.seq() == 2, "{id}");
                    assert_eq!(cr.open(aad, &t1), Err(HpkeError::Open), "{id}");
                    assert_eq!(cr.seq(), 1, "{id}");
                    assert!(
                        cr.open(aad, &t2).unwrap().is_empty() && cr.seq() == 2,
                        "{id}"
                    );
                    let ct = cs.seal(aad, msg).unwrap();
                    assert_eq!(cr.open(aad, &ct).unwrap(), msg, "{id}");
                    assert_eq!(cr.seq(), 3, "{id}");
                }
            }
        }
    }
    assert_eq!(n, 9 * 3 * 2 * 2);
}

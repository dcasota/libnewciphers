//! Known-answer tests of the verifier: every vector of the level's `.rsp` file (pk, sm = signature ||
//! message) must verify, and modified inputs must be rejected.

use super::*;

struct KatVector {
    count: usize,
    seed: Vec<u8>,
    msg: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sm: Vec<u8>,
}

fn kat_path() -> String {
    let name = match VARIANT {
        "p324_3" => "PQCsignKAT_270_SQIsign_p324_3.rsp",
        "p500_27" => "PQCsignKAT_417_SQIsign_p500_27.rsp",
        "p664_17" => "PQCsignKAT_549_SQIsign_p664_17.rsp",
        other => panic!("unknown variant {other}"),
    };
    format!(
        "{}/../../tests/kat/sqisign/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    )
}

fn parse_rsp(text: &str) -> Vec<KatVector> {
    let mut out = Vec::new();
    let mut cur: Option<KatVector> = None;
    for line in text.lines() {
        let line = line.trim();
        let Some((key, val)) = line.split_once(" = ") else {
            continue;
        };
        let hex = |v: &str| nc_common::hex::decode(v);
        match key {
            "count" => {
                if let Some(v) = cur.take() {
                    out.push(v);
                }
                cur = Some(KatVector {
                    count: val.parse().unwrap(),
                    seed: vec![],
                    msg: vec![],
                    pk: vec![],
                    sk: vec![],
                    sm: vec![],
                });
            }
            "seed" => cur.as_mut().unwrap().seed = hex(val),
            "msg" => cur.as_mut().unwrap().msg = hex(val),
            "pk" => cur.as_mut().unwrap().pk = hex(val),
            "sk" => cur.as_mut().unwrap().sk = hex(val),
            "sm" => cur.as_mut().unwrap().sm = hex(val),
            _ => {}
        }
    }
    if let Some(v) = cur.take() {
        out.push(v);
    }
    out
}

fn load_kats() -> Vec<KatVector> {
    let text = std::fs::read_to_string(kat_path()).expect("KAT file");
    let v = parse_rsp(&text);
    assert!(!v.is_empty());
    v
}

#[test]
fn kat_all_vectors_verify() {
    let kats = load_kats();
    let start = std::time::Instant::now();
    for v in &kats {
        assert_eq!(v.pk.len(), PUBLICKEY_BYTES);
        assert_eq!(v.sk.len(), SECRETKEY_BYTES);
        assert_eq!(v.seed.len(), 48);
        assert_eq!(v.sm.len(), SIGNATURE_BYTES + v.msg.len());
        let (sig, msg) = v.sm.split_at(SIGNATURE_BYTES);
        assert_eq!(msg, &v.msg[..]);
        assert!(
            sqisign_verify(sig, msg, &v.pk),
            "{} KAT {} does not verify",
            VARIANT,
            v.count
        );
        assert_eq!(sqisign_open(&v.sm, &v.pk).as_deref(), Some(&v.msg[..]));
    }
    println!(
        "{}: {} KAT vectors verified in {:?}",
        VARIANT,
        kats.len(),
        start.elapsed()
    );
}

#[test]
fn kat_tampering_is_rejected() {
    let kats = load_kats();
    for (vi, v) in kats.iter().take(3).enumerate() {
        let (sig, msg) = v.sm.split_at(SIGNATURE_BYTES);
        // all byte positions for the first vector, every 8th (with a per-vector offset) for the others
        let step = if vi == 0 { 1 } else { 8 };
        // every byte position of the signature, one flipped bit each (bit index varies with the position).
        // The top byte of each response-matrix entry is skipped here: the C verifier (and this port, see
        // `diff_tests::signature_bit_flips_match_c_verifier`, which compares all of these bits against C) accepts
        // some flips of the top bits of the entries, because they do not change the kernel of the 2-dim isogeny.
        for i in (vi..SIGNATURE_BYTES).step_by(step) {
            let m0 = FP2_ENCODED_BYTES;
            if i >= m0
                && i < m0 + 4 * RESPONSE_BYTES
                && (i - m0) % RESPONSE_BYTES == RESPONSE_BYTES - 1
            {
                continue;
            }
            let mut s = sig.to_vec();
            s[i] ^= 1 << (i % 8);
            assert!(
                !sqisign_verify(&s, msg, &v.pk),
                "{} KAT {}: flipped signature byte {} accepted",
                VARIANT,
                v.count,
                i
            );
        }
        // message
        for i in [0usize, msg.len() / 2, msg.len() - 1] {
            let mut m = msg.to_vec();
            m[i] ^= 0x10;
            assert!(!sqisign_verify(sig, &m, &v.pk));
        }
        assert!(!sqisign_verify(sig, &msg[..msg.len() - 1], &v.pk));
        assert!(!sqisign_verify(sig, &[], &v.pk));
        // public key: a few positions spread over the encoding plus the hint byte
        for i in [
            0usize,
            1,
            PUBLICKEY_BYTES / 3,
            PUBLICKEY_BYTES / 2,
            PUBLICKEY_BYTES - 2,
            PUBLICKEY_BYTES - 1,
        ] {
            let mut p = v.pk.clone();
            p[i] ^= 0x04;
            assert!(
                !sqisign_verify(sig, msg, &p),
                "{} KAT {}: flipped public key byte {} accepted",
                VARIANT,
                v.count,
                i
            );
        }
        // wrong lengths
        assert!(!sqisign_verify(&sig[..SIGNATURE_BYTES - 1], msg, &v.pk));
        let mut long = sig.to_vec();
        long.push(0);
        assert!(!sqisign_verify(&long, msg, &v.pk));
        assert!(!sqisign_verify(&[], msg, &v.pk));
        assert!(!sqisign_verify(sig, msg, &v.pk[..PUBLICKEY_BYTES - 1]));
        let mut longpk = v.pk.clone();
        longpk.push(0);
        assert!(!sqisign_verify(sig, msg, &longpk));
        assert!(!sqisign_verify(sig, msg, &[]));
        assert!(sqisign_open(&v.sm[..SIGNATURE_BYTES - 1], &v.pk).is_none());
        // the unmodified inputs still verify
        assert!(sqisign_verify(sig, msg, &v.pk));
    }
    // cross-vector: signature 0 under public key 1
    let (sig0, msg0) = kats[0].sm.split_at(SIGNATURE_BYTES);
    assert!(!sqisign_verify(sig0, msg0, &kats[1].pk));
}

#[test]
fn encodings_round_trip() {
    let kats = load_kats();
    for v in kats.iter().take(5) {
        let mut pk = PublicKey::default();
        assert_eq!(public_key_from_bytes(&mut pk, &v.pk), PUBLICKEY_BYTES);
        let mut enc = vec![0u8; PUBLICKEY_BYTES];
        assert_eq!(public_key_to_bytes(&mut enc, &pk), PUBLICKEY_BYTES);
        assert_eq!(enc, v.pk);

        let mut sig = Signature::default();
        signature_from_bytes(&mut sig, &v.sm[..SIGNATURE_BYTES]);
        let mut enc = vec![0u8; SIGNATURE_BYTES];
        signature_to_bytes(&mut enc, &sig);
        assert_eq!(&enc[..], &v.sm[..SIGNATURE_BYTES]);
    }
}

/// Strict decoding: a coordinate >= p is reported as non-canonical (the plain decoders replace it by 0),
/// and `sqisign_verify` rejects such encodings.
#[test]
fn non_canonical_encodings_are_rejected() {
    let kats = load_kats();
    let v = &kats[0];
    let (sig, msg) = v.sm.split_at(SIGNATURE_BYTES);
    let mut pk = PublicKey::default();
    let mut s = Signature::default();
    assert!(public_key_from_bytes_checked(&mut pk, &v.pk));
    assert!(signature_from_bytes_checked(&mut s, sig));
    assert!(sqisign_verify(sig, msg, &v.pk));

    for part in 0..2 {
        let range = part * FP_ENCODED_BYTES..(part + 1) * FP_ENCODED_BYTES;
        // public key
        let mut enc = v.pk.clone();
        enc[range.clone()].fill(0xff);
        assert!(!public_key_from_bytes_checked(&mut pk, &enc));
        assert!(!sqisign_verify(sig, msg, &enc));
        // The plain decoder turns the coordinate into 0: the key decodes like the one with a zero coordinate.
        let mut zero = v.pk.clone();
        zero[range.clone()].fill(0);
        let (mut a, mut b) = (PublicKey::default(), PublicKey::default());
        public_key_from_bytes(&mut a, &enc);
        public_key_from_bytes(&mut b, &zero);
        let (mut ea, mut eb) = (vec![0u8; PUBLICKEY_BYTES], vec![0u8; PUBLICKEY_BYTES]);
        public_key_to_bytes(&mut ea, &a);
        public_key_to_bytes(&mut eb, &b);
        assert_eq!(
            ea, eb,
            "the unchecked decoder maps a non-canonical coordinate to 0"
        );
        // signature
        let mut enc = sig.to_vec();
        enc[range].fill(0xff);
        assert!(!signature_from_bytes_checked(&mut s, &enc));
        assert!(!sqisign_verify(&enc, msg, &v.pk));
    }
}

//! Unit tests of the pieces that are not reachable through a handshake.

use rustls::pki_types::{alg_id, SignatureVerificationAlgorithm};
use rustls::SignatureScheme;

use crate::aead::{Alg, RecordKey};
use crate::verify;

/// The hard-coded SLH-DSA AlgorithmIdentifiers are the object identifiers of `nc_keys`
/// (RFC 9909), in DER, without parameters; the ML-DSA ones of rustls-pki-types likewise
/// (RFC 9881).
#[test]
fn algorithm_identifiers() {
    use nc_keys::Alg as K;
    let slh = [
        K::SlhdsaSha2128s,
        K::SlhdsaSha2128f,
        K::SlhdsaSha2192s,
        K::SlhdsaSha2192f,
        K::SlhdsaSha2256s,
        K::SlhdsaSha2256f,
        K::SlhdsaShake128s,
        K::SlhdsaShake128f,
        K::SlhdsaShake192s,
        K::SlhdsaShake192f,
        K::SlhdsaShake256s,
        K::SlhdsaShake256f,
    ];
    let der = |alg: K| -> Vec<u8> {
        let oid = alg.info().oid.unwrap();
        let mut v = vec![0x06, oid.len() as u8];
        v.extend_from_slice(oid);
        v
    };
    assert_eq!(verify::SLH_DSA_ALGS.len(), slh.len());
    for (ours, alg) in verify::SLH_DSA_ALGS.iter().zip(slh) {
        assert_eq!(ours.signature_alg_id().as_ref(), der(alg), "{ours:?}");
        assert_eq!(ours.public_key_alg_id().as_ref(), der(alg));
        let name = format!("{ours:?}")
            .to_lowercase()
            .replace("nc_rustls::verify::slh_dsa_", "slhdsa_");
        assert_eq!(
            name,
            alg.info().name,
            "the verifier belongs to the parameter set of its identifier"
        );
    }
    for (ours, alg, theirs) in [
        (verify::ML_DSA_44, K::Mldsa44, alg_id::ML_DSA_44),
        (verify::ML_DSA_65, K::Mldsa65, alg_id::ML_DSA_65),
        (verify::ML_DSA_87, K::Mldsa87, alg_id::ML_DSA_87),
    ] {
        assert_eq!(ours.signature_alg_id(), theirs);
        assert_eq!(ours.public_key_alg_id(), theirs);
        assert_eq!(theirs.as_ref(), der(alg));
        assert!(!ours.fips());
    }
}

#[test]
fn signature_verification() {
    type Keypair = fn() -> Result<(Vec<u8>, Vec<u8>), nc_common::NcError>;
    type Sign = fn(&[u8], &[u8]) -> Result<Vec<u8>, nc_common::NcError>;
    let cases: [(&dyn SignatureVerificationAlgorithm, Keypair, Sign); 5] = [
        (
            verify::ML_DSA_44,
            nc_mldsa::mldsa_44::keypair,
            nc_mldsa::mldsa_44::sign,
        ),
        (
            verify::ML_DSA_65,
            nc_mldsa::mldsa_65::keypair,
            nc_mldsa::mldsa_65::sign,
        ),
        (
            verify::ML_DSA_87,
            nc_mldsa::mldsa_87::keypair,
            nc_mldsa::mldsa_87::sign,
        ),
        (
            verify::SLH_DSA_SHA2_128F,
            nc_slhdsa::sha2_128f::keypair,
            nc_slhdsa::sha2_128f::sign,
        ),
        (
            verify::SLH_DSA_SHAKE_128F,
            nc_slhdsa::shake_128f::keypair,
            nc_slhdsa::shake_128f::sign,
        ),
    ];
    let mut keys = Vec::new();
    for (alg, keypair, sign) in cases {
        let (pk, sk) = keypair().unwrap();
        let sig = sign(b"message", &sk).unwrap();
        assert!(
            alg.verify_signature(&pk, b"message", &sig).is_ok(),
            "{alg:?}"
        );
        assert!(alg.verify_signature(&pk, b"massage", &sig).is_err());
        assert!(alg.verify_signature(&pk, b"message", &sig[1..]).is_err());
        assert!(alg.verify_signature(&pk[1..], b"message", &sig).is_err());
        assert!(alg.verify_signature(&pk, b"message", &[]).is_err());
        assert!(alg.verify_signature(&[], b"message", &sig).is_err());
        let mut bad = sig.clone();
        bad[sig.len() / 2] ^= 4;
        assert!(alg.verify_signature(&pk, b"message", &bad).is_err());
        keys.push((pk, sig));
    }
    // a signature of one parameter set under the verifier of another
    assert!(verify::ML_DSA_65
        .verify_signature(&keys[0].0, b"message", &keys[0].1)
        .is_err());
    assert!(verify::SLH_DSA_SHA2_128F
        .verify_signature(&keys[4].0, b"message", &keys[4].1)
        .is_err());
}

#[test]
fn supported_algorithms_and_extend() {
    let ours = verify::SUPPORTED_SIG_ALGS;
    assert_eq!(ours.all.len(), 15);
    assert_eq!(ours.mapping.len(), 3);
    assert!(!ours.fips());
    // handshake signatures: ML-DSA only (no SignatureScheme exists for SLH-DSA)
    for (scheme, algs) in ours.mapping {
        assert!(matches!(
            scheme,
            SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87
        ));
        assert_eq!(algs.len(), 1);
    }

    // extending a table that already maps ML-DSA-65 keeps that entry and adds the others
    static BASE_ALL: &[&dyn SignatureVerificationAlgorithm] = &[verify::SLH_DSA_SHA2_128S];
    static BASE_MAPPING: &[(SignatureScheme, &[&dyn SignatureVerificationAlgorithm])] =
        &[(SignatureScheme::ML_DSA_65, &[verify::ML_DSA_87])];
    let both = verify::extend(rustls::crypto::WebPkiSupportedAlgorithms {
        all: BASE_ALL,
        mapping: BASE_MAPPING,
    });
    assert_eq!(both.all.len(), 16);
    assert_eq!(both.mapping.len(), 3);
    assert_eq!(both.mapping[0].0, SignatureScheme::ML_DSA_65);
    assert_eq!(both.mapping[0].1[0].signature_alg_id(), alg_id::ML_DSA_87);
    let schemes = both.supported_schemes();
    assert!(
        schemes.contains(&SignatureScheme::ML_DSA_44)
            && schemes.contains(&SignatureScheme::ML_DSA_87)
    );
}

/// A record key of the wrong length is refused instead of being padded or truncated.
#[test]
fn record_key_lengths() {
    for (alg, len) in [
        (Alg::Aes128Gcm, 16usize),
        (Alg::Aes256Gcm, 32),
        (Alg::Chacha20Poly1305, 32),
    ] {
        for n in [0usize, 15, 16, 24, 31, 32] {
            assert_eq!(RecordKey::new(alg, &vec![7u8; n]).is_some(), n == len);
        }
        let key = RecordKey::new(alg, &vec![7u8; len]).unwrap();
        let nonce = [1u8; 12];
        let mut data = *b"sixteen byte msg";
        let mut tag = [0u8; 16];
        key.seal(&nonce, b"aad", &mut data, &mut tag).unwrap();
        assert_ne!(&data, b"sixteen byte msg");
        let mut wrong = data;
        assert!(key.open(&nonce, b"aae", &mut wrong, &tag).is_err());
        assert_eq!(
            wrong, [0u8; 16],
            "no plaintext after a failed authentication"
        );
        key.open(&nonce, b"aad", &mut data, &tag).unwrap();
        assert_eq!(&data, b"sixteen byte msg");
    }
}

#[test]
fn secure_random() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    crate::SECURE_RANDOM.fill(&mut a).unwrap();
    crate::SECURE_RANDOM.fill(&mut b).unwrap();
    assert_ne!(a, b);
    assert!(!crate::SECURE_RANDOM.fips());

    nc_common::set_randombytes_try_hook(Some(Box::new(|_| Err(nc_common::NcError::Rng))));
    let r = crate::SECURE_RANDOM.fill(&mut a);
    nc_common::set_randombytes_try_hook(None);
    assert!(r.is_err());
    assert!(crate::provider().secure_random.fill(&mut a).is_ok());
}

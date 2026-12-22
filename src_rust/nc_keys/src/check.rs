//! Optional import checks that need the scheme itself (cargo features `mlkem`, `mldsa`,
//! `slhdsa`). Each function takes a decoded private key of its scheme, checks everything that
//! can be checked and returns `(public key, private key in the library's format)`.
//!
//! * `mlkem_import` (RFC 9935 section 8, FIPS 203 section 7.3): seed -> KeyGen_internal;
//!   both -> the same and bytewise equal to expandedKey; expanded only -> hash check, then a
//!   pairwise consistency test (encapsulate, decapsulate, compare; draws randomness).
//! * `mldsa_import` (RFC 9881 section 8.2): seed -> KeyGen_internal; both -> bytewise equal;
//!   expanded only -> `pk_from_sk` (ranges, t0 and tr recomputed).
//! * `slhdsa_import` (FIPS 205): recomputes PK.root from the seeds (a full key generation).
//!
//! A public key in the OneAsymmetricKey must equal the derived one. A failed check is
//! [`NcError::VerificationFailed`].

#[allow(unused_imports)]
use crate::{Alg, Form, PrivateKey, Secret};
use nc_common::ct::ct_eq;
use nc_common::NcError;

#[allow(dead_code)]
fn same(a: &[u8], b: &[u8]) -> Result<(), NcError> {
    // constant-time comparison; the outcome (accept / reject of the imported key) is public
    if a.len() == b.len() && ct_eq(a, b) {
        Ok(())
    } else {
        Err(NcError::VerificationFailed)
    }
}

#[allow(dead_code)]
fn shape<'a>(
    k: &PrivateKey<'a>,
    seed_len: usize,
    sk_len: usize,
    pk_len: usize,
) -> Result<(Option<&'a [u8]>, Option<&'a [u8]>), NcError> {
    let seed = if matches!(k.form, Form::Seed | Form::Both) {
        Some(k.seed.ok_or(NcError::InvalidInput)?)
    } else {
        None
    };
    let key = if k.form != Form::Seed {
        Some(k.key.ok_or(NcError::InvalidInput)?)
    } else {
        None
    };
    if seed.map_or(false, |s| s.len() != seed_len)
        || key.map_or(false, |s| s.len() != sk_len)
        || k.public.map_or(false, |s| s.len() != pk_len)
    {
        return Err(NcError::InvalidLength);
    }
    Ok((seed, key))
}

/// ML-KEM private-key import with consistency checks.
#[cfg(feature = "mlkem")]
pub fn mlkem_import(k: &PrivateKey<'_>) -> Result<(Vec<u8>, Secret), NcError> {
    macro_rules! run {
        ($m:ident) => {{
            use nc_mlkem::$m as m;
            if k.form == Form::Raw {
                return Err(NcError::InvalidInput);
            }
            let (seed, key) = shape(k, 64, m::SECRETKEYBYTES, m::PUBLICKEYBYTES)?;
            let (pk, sk) = if let Some(seed) = seed {
                let mut coins = [0u8; 64];
                coins.copy_from_slice(seed);
                let r = m::keypair_derand(&coins);
                nc_common::ct::memzero(&mut coins);
                let (pk, sk) = r?;
                let sk = Secret::new(sk);
                if let Some(key) = key {
                    same(&sk, key)?; // RFC 9935 section 8: seed consistency check
                }
                (pk, sk)
            } else {
                let key = key.ok_or(NcError::InvalidInput)?;
                m::check_sk(key).map_err(|_| NcError::VerificationFailed)?; // FIPS 203 7.3
                let off = m::SECRETKEYBYTES - 64 - m::PUBLICKEYBYTES;
                let pk = key[off..off + m::PUBLICKEYBYTES].to_vec(); // embedded ek
                // pairwise consistency: the only way to see that dk_PKE and ek belong together
                let (ct, ss1) = m::encaps(&pk).map_err(|e| if e == NcError::Rng { e } else { NcError::VerificationFailed })?;
                let ss1 = Secret::new(ss1);
                let ss2 = Secret::new(m::decaps(&ct, key).map_err(|_| NcError::VerificationFailed)?);
                same(&ss1, &ss2)?;
                (pk, Secret::new(key.to_vec()))
            };
            if let Some(p) = k.public {
                same(&pk, p)?;
            }
            Ok((pk, sk))
        }};
    }
    match k.alg {
        Alg::Mlkem512 => run!(mlkem_512),
        Alg::Mlkem768 => run!(mlkem_768),
        Alg::Mlkem1024 => run!(mlkem_1024),
        _ => Err(NcError::InvalidInput),
    }
}

/// ML-DSA private-key import with consistency checks.
#[cfg(feature = "mldsa")]
pub fn mldsa_import(k: &PrivateKey<'_>) -> Result<(Vec<u8>, Secret), NcError> {
    macro_rules! run {
        ($m:ident) => {{
            use nc_mldsa::$m as m;
            if k.form == Form::Raw {
                return Err(NcError::InvalidInput);
            }
            let (seed, key) = shape(k, 32, m::SECRETKEYBYTES, m::PUBLICKEYBYTES)?;
            let (pk, sk) = if let Some(seed) = seed {
                let mut xi = [0u8; 32];
                xi.copy_from_slice(seed);
                let r = m::keypair_internal(&xi);
                nc_common::ct::memzero(&mut xi);
                let (pk, sk) = r.map_err(|_| NcError::VerificationFailed)?;
                let sk = Secret::new(sk);
                if let Some(key) = key {
                    same(&sk, key)?; // RFC 9881 section 8.2: seed consistency check
                }
                (pk, sk)
            } else {
                let key = key.ok_or(NcError::InvalidInput)?;
                let pk = m::pk_from_sk(key).map_err(|_| NcError::VerificationFailed)?;
                (pk, Secret::new(key.to_vec()))
            };
            if let Some(p) = k.public {
                same(&pk, p)?;
            }
            Ok((pk, sk))
        }};
    }
    match k.alg {
        Alg::Mldsa44 => run!(mldsa_44),
        Alg::Mldsa65 => run!(mldsa_65),
        Alg::Mldsa87 => run!(mldsa_87),
        _ => Err(NcError::InvalidInput),
    }
}

/// SLH-DSA private-key import with a consistency check (slow for the "s" parameter sets).
#[cfg(feature = "slhdsa")]
pub fn slhdsa_import(k: &PrivateKey<'_>) -> Result<(Vec<u8>, Secret), NcError> {
    macro_rules! run {
        ($m:ident) => {{
            use nc_slhdsa::$m as m;
            if k.form != Form::Raw {
                return Err(NcError::InvalidInput);
            }
            let n = m::SECRETKEYBYTES / 4;
            let (_, key) = shape(k, 0, 4 * n, 2 * n)?;
            let key = key.ok_or(NcError::InvalidInput)?;
            // sk = SK.seed || SK.prf || PK.seed || PK.root; recompute PK.root
            let (pk, sk) = m::keypair_internal(&key[..n], &key[n..2 * n], &key[2 * n..3 * n])
                .map_err(|_| NcError::VerificationFailed)?;
            let sk = Secret::new(sk);
            same(&sk, key)?;
            if let Some(p) = k.public {
                same(&pk, p)?;
            }
            Ok((pk, sk))
        }};
    }
    match k.alg {
        Alg::SlhdsaSha2128s => run!(sha2_128s),
        Alg::SlhdsaSha2128f => run!(sha2_128f),
        Alg::SlhdsaSha2192s => run!(sha2_192s),
        Alg::SlhdsaSha2192f => run!(sha2_192f),
        Alg::SlhdsaSha2256s => run!(sha2_256s),
        Alg::SlhdsaSha2256f => run!(sha2_256f),
        Alg::SlhdsaShake128s => run!(shake_128s),
        Alg::SlhdsaShake128f => run!(shake_128f),
        Alg::SlhdsaShake192s => run!(shake_192s),
        Alg::SlhdsaShake192f => run!(shake_192f),
        Alg::SlhdsaShake256s => run!(shake_256s),
        Alg::SlhdsaShake256f => run!(shake_256f),
        _ => Err(NcError::InvalidInput),
    }
}

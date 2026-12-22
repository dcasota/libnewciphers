//! K-PKE (FIPS 203 section 5) and ML-KEM (sections 6 and 7), for all parameter sets.

use crate::poly::*;
use nc_common::ct::{ct_cmov, ct_eq, ct_eq_bit, memzero, wipe};
use nc_common::keccak::{sha3_256, sha3_512, Shake256};
use nc_common::{randombytes, NcError};

/// The parameters of one ML-KEM parameter set (all public).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Params {
    pub k: usize,
    pub eta1: usize,
    pub eta2: usize,
    pub du: usize,
    pub dv: usize,
}

impl Params {
    pub const fn polyvec_bytes(&self) -> usize {
        self.k * POLYBYTES
    }
    pub const fn pk_bytes(&self) -> usize {
        self.polyvec_bytes() + SYMBYTES
    }
    pub const fn sk_bytes(&self) -> usize {
        2 * self.polyvec_bytes() + 3 * SYMBYTES
    }
    pub const fn ct_bytes(&self) -> usize {
        self.k * self.du * 32 + self.dv * 32
    }
}

fn wipe_vec(v: &mut PolyVec) {
    for p in v.iter_mut() {
        wipe(p);
    }
}

/// Samples the matrix A (or its transpose) from the public seed `rho`.
fn gen_matrix(a: &mut [PolyVec; KMAX], rho: &[u8], transposed: bool, k: usize) {
    for (i, row) in a.iter_mut().enumerate().take(k) {
        for (j, aij) in row.iter_mut().enumerate().take(k) {
            // A[i][j] = SampleNTT(rho || j || i)
            if transposed {
                poly_rej_uniform(aij, rho, i as u8, j as u8);
            } else {
                poly_rej_uniform(aij, rho, j as u8, i as u8);
            }
        }
    }
}

/// K-PKE.KeyGen(d): writes `ek_PKE` to `pk` and `dk_PKE` to `sk[..k*384]`.
fn indcpa_keypair_derand(p: &Params, pk: &mut [u8], sk: &mut [u8], d: &[u8]) {
    let k = p.k;
    let mut g_in = [0u8; SYMBYTES + 1];
    g_in[..SYMBYTES].copy_from_slice(d);
    g_in[SYMBYTES] = k as u8;
    let mut buf = sha3_512(&g_in);
    let (rho, sigma) = buf.split_at(SYMBYTES);

    // public: rho is published as part of ek; A is sampled from it by rejection
    let mut a = [ZERO_VEC; KMAX];
    gen_matrix(&mut a, rho, false, k);

    let mut skpv = ZERO_VEC;
    let mut e = ZERO_VEC;
    let mut pkpv = ZERO_VEC;
    for i in 0..k {
        poly_getnoise(&mut skpv[i], sigma, i as u8, p.eta1);
        poly_getnoise(&mut e[i], sigma, (k + i) as u8, p.eta1);
    }
    for i in 0..k {
        poly_ntt(&mut skpv[i]);
        poly_ntt(&mut e[i]);
    }
    for i in 0..k {
        polyvec_basemul_acc(&mut pkpv[i], &a[i], &skpv, k);
        poly_tomont(&mut pkpv[i]);
        poly_add(&mut pkpv[i], &e[i]);
        poly_reduce(&mut pkpv[i]);
    }
    for i in 0..k {
        poly_tobytes(&mut sk[i * POLYBYTES..(i + 1) * POLYBYTES], &skpv[i]);
        poly_tobytes(&mut pk[i * POLYBYTES..(i + 1) * POLYBYTES], &pkpv[i]);
    }
    pk[k * POLYBYTES..].copy_from_slice(rho);

    wipe_vec(&mut skpv);
    wipe_vec(&mut e);
    memzero(&mut buf);
    memzero(&mut g_in);
}

/// K-PKE.Encrypt(ek, m, r).
fn indcpa_enc(p: &Params, ct: &mut [u8], m: &[u8], pk: &[u8], coins: &[u8]) {
    let k = p.k;
    let mut pkpv = ZERO_VEC;
    for i in 0..k {
        poly_frombytes(&mut pkpv[i], &pk[i * POLYBYTES..(i + 1) * POLYBYTES]);
        poly_reduce(&mut pkpv[i]);
    }
    let rho = &pk[k * POLYBYTES..];
    let mut at = [ZERO_VEC; KMAX];
    gen_matrix(&mut at, rho, true, k);

    let mut sp = ZERO_VEC;
    let mut ep = ZERO_VEC;
    let mut epp = [0i16; N];
    for i in 0..k {
        poly_getnoise(&mut sp[i], coins, i as u8, p.eta1);
        poly_getnoise(&mut ep[i], coins, (k + i) as u8, p.eta2);
    }
    poly_getnoise(&mut epp, coins, (2 * k) as u8, p.eta2);
    for spi in sp.iter_mut().take(k) {
        poly_ntt(spi);
    }

    let mut b = ZERO_VEC;
    let mut v = [0i16; N];
    let mut mu = [0i16; N];
    for i in 0..k {
        polyvec_basemul_acc(&mut b[i], &at[i], &sp, k);
        poly_invntt_tomont(&mut b[i]);
        poly_add(&mut b[i], &ep[i]);
        poly_reduce(&mut b[i]);
    }
    polyvec_basemul_acc(&mut v, &pkpv, &sp, k);
    poly_invntt_tomont(&mut v);
    poly_frommsg(&mut mu, m);
    poly_add(&mut v, &epp);
    poly_add(&mut v, &mu);
    poly_reduce(&mut v);

    let ub = p.du * 32;
    for i in 0..k {
        poly_compress(&mut ct[i * ub..(i + 1) * ub], &b[i], p.du);
    }
    poly_compress(&mut ct[k * ub..], &v, p.dv);

    wipe_vec(&mut sp);
    wipe_vec(&mut ep);
    wipe_vec(&mut b);
    wipe(&mut epp);
    wipe(&mut v);
    wipe(&mut mu);
}

/// K-PKE.Decrypt(dk_PKE, c).
fn indcpa_dec(p: &Params, m: &mut [u8], ct: &[u8], sk: &[u8]) {
    let k = p.k;
    let ub = p.du * 32;
    let mut b = ZERO_VEC;
    let mut v = [0i16; N];
    let mut skpv = ZERO_VEC;
    let mut mp = [0i16; N];
    for i in 0..k {
        poly_decompress(&mut b[i], &ct[i * ub..(i + 1) * ub], p.du);
        poly_ntt(&mut b[i]);
        poly_frombytes(&mut skpv[i], &sk[i * POLYBYTES..(i + 1) * POLYBYTES]);
        poly_reduce(&mut skpv[i]);
    }
    poly_decompress(&mut v, &ct[k * ub..], p.dv);
    polyvec_basemul_acc(&mut mp, &skpv, &b, k);
    poly_invntt_tomont(&mut mp);
    poly_rsub(&mut mp, &v);
    poly_reduce(&mut mp);
    poly_tomsg(m, &mp);
    wipe_vec(&mut skpv);
    wipe(&mut mp);
}

/// FIPS 203 section 7.2 modulus check: `ByteEncode_12(ByteDecode_12(ek)) == ek`.
pub(crate) fn check_pk(p: &Params, pk: &[u8]) -> Result<(), NcError> {
    if pk.len() != p.pk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let n = p.polyvec_bytes();
    let mut re = vec![0u8; n];
    let mut t = [0i16; N];
    for i in 0..p.k {
        poly_frombytes(&mut t, &pk[i * POLYBYTES..(i + 1) * POLYBYTES]);
        poly_reduce(&mut t);
        poly_tobytes(&mut re[i * POLYBYTES..(i + 1) * POLYBYTES], &t);
    }
    // public: the encapsulation key and the result of its check are public
    if ct_eq(&pk[..n], &re) {
        Ok(())
    } else {
        Err(NcError::InvalidInput)
    }
}

/// FIPS 203 section 7.3 hash check: `H(ek)` stored in `dk` matches the embedded `ek`.
pub(crate) fn check_sk(p: &Params, sk: &[u8]) -> Result<(), NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let n = p.polyvec_bytes();
    let h = sha3_256(&sk[n..n + p.pk_bytes()]);
    // public: ek || H(ek) inside dk is public data (declassified upstream as well)
    if ct_eq(&sk[sk.len() - 2 * SYMBYTES..sk.len() - SYMBYTES], &h) {
        Ok(())
    } else {
        Err(NcError::InvalidInput)
    }
}

/// ML-KEM.KeyGen_internal(d, z), `coins = d || z`.
pub(crate) fn keypair_derand(p: &Params, coins: &[u8; 64]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut pk = vec![0u8; p.pk_bytes()];
    let mut sk = vec![0u8; p.sk_bytes()];
    let n = p.polyvec_bytes();
    indcpa_keypair_derand(p, &mut pk, &mut sk[..n], &coins[..SYMBYTES]);
    let pkb = p.pk_bytes();
    sk[n..n + pkb].copy_from_slice(&pk);
    let h = sha3_256(&pk);
    sk[n + pkb..n + pkb + SYMBYTES].copy_from_slice(&h);
    sk[n + pkb + SYMBYTES..].copy_from_slice(&coins[SYMBYTES..]);
    Ok((pk, sk))
}

/// ML-KEM.KeyGen: draws `d || z` with one 64-byte `randombytes` call.
pub(crate) fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut coins = [0u8; 64];
    if let Err(e) = randombytes(&mut coins) {
        // the buffer content is unspecified after a failure: do not leave it behind
        memzero(&mut coins);
        return Err(e);
    }
    let r = keypair_derand(p, &coins);
    memzero(&mut coins);
    r
}

/// ML-KEM.Encaps_internal(ek, m), including the section 7.2 check.
pub(crate) fn encaps_derand(
    p: &Params,
    pk: &[u8],
    m: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    check_pk(p, pk)?;
    let mut buf = [0u8; 2 * SYMBYTES];
    buf[..SYMBYTES].copy_from_slice(m);
    buf[SYMBYTES..].copy_from_slice(&sha3_256(pk));
    let mut kr = sha3_512(&buf);
    let mut ct = vec![0u8; p.ct_bytes()];
    indcpa_enc(p, &mut ct, &buf[..SYMBYTES], pk, &kr[SYMBYTES..]);
    let ss = kr[..SYMBYTES].to_vec();
    memzero(&mut buf);
    memzero(&mut kr);
    Ok((ct, ss))
}

/// ML-KEM.Encaps: draws `m` with one 32-byte `randombytes` call.
pub(crate) fn encaps(p: &Params, pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    if pk.len() != p.pk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut m = [0u8; 32];
    if let Err(e) = randombytes(&mut m) {
        memzero(&mut m);
        return Err(e);
    }
    let r = encaps_derand(p, pk, &m);
    memzero(&mut m);
    r
}

/// ML-KEM.Decaps with the section 7.3 check and implicit rejection.
pub(crate) fn decaps(p: &Params, ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if ct.len() != p.ct_bytes() {
        return Err(NcError::InvalidLength);
    }
    check_sk(p, sk)?;
    let n = p.polyvec_bytes();
    let pk = &sk[n..n + p.pk_bytes()];
    let h = &sk[sk.len() - 2 * SYMBYTES..sk.len() - SYMBYTES];
    let z = &sk[sk.len() - SYMBYTES..];

    let mut buf = [0u8; 2 * SYMBYTES];
    indcpa_dec(p, &mut buf[..SYMBYTES], ct, &sk[..n]);
    buf[SYMBYTES..].copy_from_slice(h);
    let mut kr = sha3_512(&buf);
    let mut tmp = vec![0u8; p.ct_bytes()];
    indcpa_enc(p, &mut tmp, &buf[..SYMBYTES], pk, &kr[SYMBYTES..]);

    // 1 if the re-encryption matches; kept as a secret bit (no branch).
    let ok = ct_eq_bit(ct, &tmp);

    // K-bar = J(z || c), then overwritten by the real key in constant time on success.
    let mut ss = vec![0u8; SYMBYTES];
    let mut j = Shake256::new();
    j.absorb(z);
    j.absorb(ct);
    j.finalize();
    j.squeeze(&mut ss);
    ct_cmov(&mut ss, &kr[..SYMBYTES], ok);

    memzero(&mut buf);
    memzero(&mut kr);
    memzero(&mut tmp);
    Ok(ss)
}

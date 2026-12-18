//! ML-DSA key generation, signing and verification (FIPS 204 Algorithms 1-3 and 6-8).

use crate::poly::*;
use nc_common::ct::{ct_eq, memzero, wipe};
use nc_common::keccak::Shake256;
use nc_common::{randombytes, NcError};

const SEEDBYTES: usize = 32;
const CRHBYTES: usize = 64;
const TRBYTES: usize = 64;
const POLYT1_BYTES: usize = 320;
const POLYT0_BYTES: usize = 416;

/// The parameters of one ML-DSA parameter set (all public).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Params {
    pub k: usize,
    pub l: usize,
    pub eta: u32,
    pub tau: usize,
    pub gamma1_bits: u32,
    /// gamma2 is `(q - 1) / gamma2_div`; `gamma2_div` is 88 or 32.
    pub gamma2_div: i32,
    pub omega: usize,
    pub ctilde: usize,
}

impl Params {
    const fn eta_bytes(&self) -> usize {
        if self.eta == 2 {
            96
        } else {
            128
        }
    }
    const fn z_bytes(&self) -> usize {
        N * (self.gamma1_bits as usize + 1) / 8
    }
    const fn w1_bytes(&self) -> usize {
        if self.gamma2_div == 88 {
            192
        } else {
            128
        }
    }
    const fn gamma2(&self) -> i32 {
        (Q - 1) / self.gamma2_div
    }
    const fn beta(&self) -> i32 {
        (self.tau as i32) * (self.eta as i32)
    }
    pub const fn pk_bytes(&self) -> usize {
        SEEDBYTES + self.k * POLYT1_BYTES
    }
    pub const fn sk_bytes(&self) -> usize {
        2 * SEEDBYTES + TRBYTES + (self.k + self.l) * self.eta_bytes() + self.k * POLYT0_BYTES
    }
    pub const fn sig_bytes(&self) -> usize {
        self.ctilde + self.l * self.z_bytes() + self.omega + self.k
    }
}

/// SHAKE256 of the concatenation of `parts`.
fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::new();
    for p in parts {
        h.absorb(p);
    }
    h.finalize();
    h.squeeze(out);
}

/// ExpandA (Algorithm 32): the public `k x l` matrix in NTT form, row-major.
fn expand_a(p: &Params, rho: &[u8]) -> Vec<Poly> {
    let mut a = vec![ZERO; p.k * p.l];
    for i in 0..p.k {
        for j in 0..p.l {
            poly_uniform(&mut a[i * p.l + j], rho, ((i << 8) + j) as u16);
        }
    }
    a
}

fn pack_eta(out: &mut [u8], a: &Poly, eta: u32) {
    let bits = if eta == 2 { 3 } else { 4 };
    pack_bits(out, a, bits, |c| (eta as i32 - c) as u32);
}

fn unpack_eta(a: &mut Poly, inp: &[u8], eta: u32) {
    let bits = if eta == 2 { 3 } else { 4 };
    unpack_bits(a, inp, bits, |v| eta as i32 - v as i32);
}

/// w1Encode of one polynomial.
fn pack_w1(out: &mut [u8], a: &Poly, p: &Params) {
    let bits = if p.gamma2_div == 88 { 6 } else { 4 };
    pack_bits(out, a, bits, |c| c as u32);
}

/// ML-DSA.KeyGen_internal (Algorithm 6).
pub(crate) fn keypair_internal(p: &Params, xi: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let (k, l) = (p.k, p.l);
    let mut seedbuf = [0u8; 2 * SEEDBYTES + CRHBYTES];
    shake256(&[xi, &[k as u8, l as u8]], &mut seedbuf);
    let (rho, rest) = seedbuf.split_at(SEEDBYTES);
    let (rhoprime, key) = rest.split_at(CRHBYTES);

    // public: rho is the first field of the public key
    let a = expand_a(p, rho);
    let mut s1 = vec![ZERO; l];
    let mut s2 = vec![ZERO; k];
    for (i, s) in s1.iter_mut().enumerate() {
        poly_uniform_eta(s, rhoprime, i as u16, p.eta);
    }
    for (i, s) in s2.iter_mut().enumerate() {
        poly_uniform_eta(s, rhoprime, (l + i) as u16, p.eta);
    }

    let mut pk = vec![0u8; p.pk_bytes()];
    let mut sk = vec![0u8; p.sk_bytes()];
    let eb = p.eta_bytes();
    let off_s1 = 2 * SEEDBYTES + TRBYTES;
    let off_s2 = off_s1 + l * eb;
    let off_t0 = off_s2 + k * eb;
    for i in 0..l {
        pack_eta(&mut sk[off_s1 + i * eb..off_s1 + (i + 1) * eb], &s1[i], p.eta);
    }
    for i in 0..k {
        pack_eta(&mut sk[off_s2 + i * eb..off_s2 + (i + 1) * eb], &s2[i], p.eta);
    }

    // t = NTT^-1(A * NTT(s1)) + s2; (t1, t0) = Power2Round(t)
    let mut s1hat = s1.clone();
    for s in s1hat.iter_mut() {
        poly_ntt(s);
    }
    let mut t = ZERO;
    let mut t1 = ZERO;
    let mut t0 = ZERO;
    for i in 0..k {
        pointwise_acc(&mut t, &a[i * l..(i + 1) * l], &s1hat);
        poly_reduce(&mut t);
        poly_invntt_tomont(&mut t);
        poly_add(&mut t, &s2[i]);
        poly_caddq(&mut t);
        poly_power2round(&mut t1, &mut t0, &t);
        let o1 = SEEDBYTES + i * POLYT1_BYTES;
        pack_bits(&mut pk[o1..o1 + POLYT1_BYTES], &t1, 10, |c| c as u32);
        let o0 = off_t0 + i * POLYT0_BYTES;
        pack_bits(&mut sk[o0..o0 + POLYT0_BYTES], &t0, 13, |c| ((1 << (D - 1)) - c) as u32);
    }
    pk[..SEEDBYTES].copy_from_slice(rho);
    sk[..SEEDBYTES].copy_from_slice(rho);
    sk[SEEDBYTES..2 * SEEDBYTES].copy_from_slice(key);
    shake256(&[&pk], &mut sk[2 * SEEDBYTES..2 * SEEDBYTES + TRBYTES]);

    wipe_vec(&mut s1);
    wipe_vec(&mut s2);
    wipe_vec(&mut s1hat);
    wipe(&mut t);
    wipe(&mut t0);
    memzero(&mut seedbuf);
    Ok((pk, sk))
}

/// ML-DSA.KeyGen (Algorithm 1): xi is 32 bytes from `randombytes`.
pub(crate) fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut xi = [0u8; 32];
    randombytes(&mut xi)?;
    let r = keypair_internal(p, &xi);
    memzero(&mut xi);
    r
}

/// ML-DSA.Sign_internal (Algorithm 7). The message M' is given as a list of parts that are
/// hashed one after the other.
pub(crate) fn sign_internal(
    p: &Params,
    mprime: &[&[u8]],
    rnd: &[u8; 32],
    sk: &[u8],
) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let (k, l) = (p.k, p.l);
    let eb = p.eta_bytes();
    let (gamma1, gamma2, beta) = (1i32 << p.gamma1_bits, p.gamma2(), p.beta());

    // skDecode; s1, s2 and t0 are kept in NTT form
    let rho = &sk[..SEEDBYTES];
    let key = &sk[SEEDBYTES..2 * SEEDBYTES];
    let tr = &sk[2 * SEEDBYTES..2 * SEEDBYTES + TRBYTES];
    let off_s1 = 2 * SEEDBYTES + TRBYTES;
    let off_s2 = off_s1 + l * eb;
    let off_t0 = off_s2 + k * eb;
    let mut s1 = vec![ZERO; l];
    let mut s2 = vec![ZERO; k];
    let mut t0 = vec![ZERO; k];
    for i in 0..l {
        unpack_eta(&mut s1[i], &sk[off_s1 + i * eb..off_s1 + (i + 1) * eb], p.eta);
        poly_ntt(&mut s1[i]);
    }
    for i in 0..k {
        unpack_eta(&mut s2[i], &sk[off_s2 + i * eb..off_s2 + (i + 1) * eb], p.eta);
        poly_ntt(&mut s2[i]);
        let o0 = off_t0 + i * POLYT0_BYTES;
        unpack_bits(&mut t0[i], &sk[o0..o0 + POLYT0_BYTES], 13, |v| (1 << (D - 1)) - v as i32);
        poly_ntt(&mut t0[i]);
    }

    // mu = H(tr || M'), rho'' = H(K || rnd || mu)
    let mut mu = [0u8; CRHBYTES];
    {
        let mut h = Shake256::new();
        h.absorb(tr);
        for part in mprime {
            h.absorb(part);
        }
        h.finalize();
        h.squeeze(&mut mu);
    }
    let mut rhoprime = [0u8; CRHBYTES];
    shake256(&[key, rnd, &mu], &mut rhoprime);

    // public: rho is part of the public key
    let a = expand_a(p, rho);

    let mut y = vec![ZERO; l];
    let mut z = vec![ZERO; l];
    let mut w1 = vec![ZERO; k];
    let mut w0 = vec![ZERO; k];
    let mut h = vec![ZERO; k];
    let mut cp = ZERO;
    let wb = p.w1_bytes();
    let mut w1_packed = vec![0u8; k * wb];
    let mut sig = vec![0u8; p.sig_bytes()];
    let mut kappa: usize = 0;

    let result = loop {
        if kappa + l > u16::MAX as usize + 1 {
            // The 16-bit counter of ExpandMask is exhausted (probability negligible).
            break Err(NcError::Internal);
        }
        // y = ExpandMask(rho'', kappa)
        for i in 0..l {
            poly_uniform_gamma1(&mut y[i], &rhoprime, (kappa + i) as u16, p.gamma1_bits);
            z[i] = y[i];
            poly_ntt(&mut z[i]);
        }
        kappa += l;

        // w = NTT^-1(A * NTT(y)); (w1, w0) = Decompose(w)
        for i in 0..k {
            let w = &mut w1[i];
            pointwise_acc(w, &a[i * l..(i + 1) * l], &z);
            poly_reduce(w);
            poly_invntt_tomont(w);
            poly_caddq(w);
            for j in 0..N {
                let (hi, lo) = decompose(w[j], gamma2);
                w[j] = hi;
                w0[i][j] = lo;
            }
            pack_w1(&mut w1_packed[i * wb..(i + 1) * wb], &w1[i], p);
        }

        // c~ = H(mu || w1Encode(w1)); c = SampleInBall(c~)
        shake256(&[&mu, &w1_packed], &mut sig[..p.ctilde]);
        poly_challenge(&mut cp, &sig[..p.ctilde], p.tau);
        poly_ntt(&mut cp);

        // z = y + c * s1
        let mut reject = 0u32;
        for i in 0..l {
            poly_pointwise(&mut z[i], &cp, &s1[i]);
            poly_invntt_tomont(&mut z[i]);
            poly_add(&mut z[i], &y[i]);
            poly_reduce(&mut z[i]);
            reject |= poly_chknorm(&z[i], gamma1 - beta);
        }
        // public: rejection decision (||z|| check); the rejected z itself stays secret
        if reject != 0 {
            continue;
        }

        // r0 = LowBits(w - c * s2)
        for i in 0..k {
            poly_pointwise(&mut h[i], &cp, &s2[i]);
            poly_invntt_tomont(&mut h[i]);
            poly_sub(&mut w0[i], &h[i]);
            poly_reduce(&mut w0[i]);
            reject |= poly_chknorm(&w0[i], gamma2 - beta);
        }
        // public: rejection decision (||r0|| check), evaluated only after z was accepted
        if reject != 0 {
            continue;
        }

        // c * t0 and the hint
        let mut nhints = 0u32;
        for i in 0..k {
            poly_pointwise(&mut h[i], &cp, &t0[i]);
            poly_invntt_tomont(&mut h[i]);
            poly_reduce(&mut h[i]);
            reject |= poly_chknorm(&h[i], gamma2);
            poly_add(&mut w0[i], &h[i]);
            for j in 0..N {
                // MakeHint without branches: 1 iff a0 > gamma2, a0 < -gamma2, or
                // (a0 == -gamma2 and a1 != 0)
                let (a0, a1) = (w0[i][j], w1[i][j]);
                let gt = ((gamma2 - a0) >> 31) & 1;
                let d = a0 + gamma2;
                let lt = (d >> 31) & 1;
                let eq = 1 ^ (((d | d.wrapping_neg()) >> 31) & 1);
                let nz = ((a1 | a1.wrapping_neg()) >> 31) & 1;
                let bit = gt | lt | (eq & nz);
                h[i][j] = bit;
                nhints += bit as u32;
            }
        }
        // public: rejection decisions (||c*t0|| check and number of hints)
        if reject != 0 || nhints as usize > p.omega {
            continue;
        }

        // sigEncode: c~ || z || h. From here on everything is part of the signature (public).
        let zb = p.z_bytes();
        for i in 0..l {
            let o = p.ctilde + i * zb;
            pack_bits(&mut sig[o..o + zb], &z[i], p.gamma1_bits + 1, |c| (gamma1 - c) as u32);
        }
        let hint = &mut sig[p.ctilde + l * zb..];
        hint.fill(0);
        let mut cnt = 0;
        for i in 0..k {
            for j in 0..N {
                if h[i][j] != 0 {
                    hint[cnt] = j as u8;
                    cnt += 1;
                }
            }
            hint[p.omega + i] = cnt as u8;
        }
        break Ok(());
    };

    wipe_vec(&mut s1);
    wipe_vec(&mut s2);
    wipe_vec(&mut t0);
    wipe_vec(&mut y);
    wipe_vec(&mut z);
    wipe_vec(&mut w0);
    wipe_vec(&mut w1);
    wipe_vec(&mut h);
    wipe(&mut cp);
    memzero(&mut rhoprime);
    memzero(&mut mu);
    memzero(&mut w1_packed);
    match result {
        Ok(()) => Ok(sig),
        Err(e) => {
            memzero(&mut sig);
            Err(e)
        }
    }
}

/// ML-DSA.Sign (Algorithm 2), hedged: rnd is 32 bytes from `randombytes`.
pub(crate) fn sign_ctx(p: &Params, msg: &[u8], ctx: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if ctx.len() > 255 {
        return Err(NcError::InvalidInput);
    }
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut rnd = [0u8; 32];
    randombytes(&mut rnd)?;
    let r = sign_internal(p, &[&[0u8, ctx.len() as u8], ctx, msg], &rnd, sk);
    memzero(&mut rnd);
    r
}

/// ML-DSA.Verify_internal (Algorithm 8). All inputs are public.
pub(crate) fn verify_internal(p: &Params, sig: &[u8], mprime: &[&[u8]], pk: &[u8]) -> bool {
    // FIPS 204 section 3.6.2: reject signatures (and keys) of the wrong length
    if sig.len() != p.sig_bytes() || pk.len() != p.pk_bytes() {
        return false;
    }
    let (k, l) = (p.k, p.l);
    let (gamma1, gamma2, beta) = (1i32 << p.gamma1_bits, p.gamma2(), p.beta());
    let rho = &pk[..SEEDBYTES];
    let ctilde = &sig[..p.ctilde];
    let zb = p.z_bytes();

    // sigDecode
    let mut z = vec![ZERO; l];
    for i in 0..l {
        let o = p.ctilde + i * zb;
        unpack_bits(&mut z[i], &sig[o..o + zb], p.gamma1_bits + 1, |v| gamma1 - v as i32);
        if poly_chknorm(&z[i], gamma1 - beta) != 0 {
            return false;
        }
    }
    let hint = &sig[p.ctilde + l * zb..];
    let mut h = vec![ZERO; k];
    let mut cnt = 0usize;
    for i in 0..k {
        let end = hint[p.omega + i] as usize;
        if end < cnt || end > p.omega {
            return false;
        }
        for j in cnt..end {
            // indices must be strictly increasing (strong unforgeability)
            if j > cnt && hint[j] <= hint[j - 1] {
                return false;
            }
            h[i][hint[j] as usize] = 1;
        }
        cnt = end;
    }
    if hint[cnt..p.omega].iter().any(|&b| b != 0) {
        return false;
    }

    // mu = H(H(pk) || M')
    let mut tr = [0u8; TRBYTES];
    shake256(&[pk], &mut tr);
    let mut mu = [0u8; CRHBYTES];
    {
        let mut hh = Shake256::new();
        hh.absorb(&tr);
        for part in mprime {
            hh.absorb(part);
        }
        hh.finalize();
        hh.squeeze(&mut mu);
    }

    let mut cp = ZERO;
    poly_challenge(&mut cp, ctilde, p.tau);
    poly_ntt(&mut cp);
    let a = expand_a(p, rho);
    for zi in z.iter_mut() {
        poly_ntt(zi);
    }

    // w'1 = UseHint(h, NTT^-1(A * NTT(z) - NTT(c) * NTT(t1 * 2^d)))
    let wb = p.w1_bytes();
    let mut w1_packed = vec![0u8; k * wb];
    let mut w = ZERO;
    let mut t1 = ZERO;
    let mut ct1 = ZERO;
    for i in 0..k {
        pointwise_acc(&mut w, &a[i * l..(i + 1) * l], &z);
        let o1 = SEEDBYTES + i * POLYT1_BYTES;
        unpack_bits(&mut t1, &pk[o1..o1 + POLYT1_BYTES], 10, |v| v as i32);
        poly_shiftl(&mut t1);
        poly_ntt(&mut t1);
        poly_pointwise(&mut ct1, &cp, &t1);
        poly_sub(&mut w, &ct1);
        poly_reduce(&mut w);
        poly_invntt_tomont(&mut w);
        poly_caddq(&mut w);
        for j in 0..N {
            w[j] = use_hint(w[j], h[i][j], gamma2);
        }
        pack_w1(&mut w1_packed[i * wb..(i + 1) * wb], &w, p);
    }
    let mut c2 = vec![0u8; p.ctilde];
    shake256(&[&mu, &w1_packed], &mut c2);
    ct_eq(ctilde, &c2)
}

/// ML-DSA.Verify (Algorithm 3).
pub(crate) fn verify_ctx(p: &Params, sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    verify_internal(p, sig, &[&[0u8, ctx.len() as u8], ctx, msg], pk)
}

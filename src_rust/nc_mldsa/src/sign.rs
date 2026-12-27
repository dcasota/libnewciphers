//! ML-DSA key generation, signing and verification (FIPS 204 Algorithms 1-8), including
//! HashML-DSA on a caller-computed digest, external mu and secret-key validation.

use crate::poly::*;
use nc_common::ct::{ct_eq, ct_eq_bit, memzero, wipe};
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
        pack_eta(
            &mut sk[off_s1 + i * eb..off_s1 + (i + 1) * eb],
            &s1[i],
            p.eta,
        );
    }
    for i in 0..k {
        pack_eta(
            &mut sk[off_s2 + i * eb..off_s2 + (i + 1) * eb],
            &s2[i],
            p.eta,
        );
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
        pack_bits(&mut sk[o0..o0 + POLYT0_BYTES], &t0, 13, |c| {
            ((1 << (D - 1)) - c) as u32
        });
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
    if let Err(e) = randombytes(&mut xi) {
        // the buffer content is unspecified after a failure: do not leave it behind
        memzero(&mut xi);
        return Err(e);
    }
    let r = keypair_internal(p, &xi);
    memzero(&mut xi);
    r
}

/// Range check of s1 and s2 in a secret key of the right length, run by every signing function
/// before anything else (before the RNG is asked, too).
///
/// skEncode stores a coefficient `c` as `eta - c` in 3 bits (eta = 2) or 4 bits (eta = 4), so a
/// stored value above `2 * eta` is a coefficient below `-eta`; the encoding has room for such
/// values. The rejection sampling of ML-DSA.Sign hides the secret key only if the coefficients
/// of s1 and s2 are in `[-eta, eta]`, so a signature made with a key outside that range can
/// leak secret information: signing refuses it with [`NcError::InvalidInput`], the error of
/// [`pk_from_sk`] for the same defect. This is the range check alone; the full consistency
/// check of an imported key is [`pk_from_sk`].
///
/// Every stored value is looked at, without a branch and without an index that depends on
/// the key: `2 * eta - value` wraps to a number with the top bit set exactly for a value that
/// is out of range, and the differences are OR-ed together. Only the final verdict decides.
fn check_sk_range(p: &Params, sk: &[u8]) -> Result<(), NcError> {
    let off = 2 * SEEDBYTES + TRBYTES;
    let s = &sk[off..off + (p.k + p.l) * p.eta_bytes()];
    let mut bad = 0u32;
    if p.eta == 2 {
        // 8 coefficients in 3 bytes, valid values 0..=4
        for ch in s.chunks_exact(3) {
            let v = ch[0] as u32 | (ch[1] as u32) << 8 | (ch[2] as u32) << 16;
            for j in 0..8 {
                bad |= 4u32.wrapping_sub((v >> (3 * j)) & 7);
            }
        }
    } else {
        // 2 coefficients in a byte, valid values 0..=8
        for &b in s {
            bad |= 8u32.wrapping_sub((b & 15) as u32);
            bad |= 8u32.wrapping_sub((b >> 4) as u32);
        }
    }
    // public: the verdict "this secret key is malformed", which is the result of the call
    if bad >> 31 != 0 {
        return Err(NcError::InvalidInput);
    }
    Ok(())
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
    check_sk_range(p, sk)?;
    // mu = H(tr || M') (Algorithm 7 line 6)
    let tr = &sk[2 * SEEDBYTES..2 * SEEDBYTES + TRBYTES];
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
    let r = sign_mu(p, &mu, rnd, sk);
    memzero(&mut mu);
    r
}

/// ML-DSA.Sign_internal from line 7 on: signs the 64-byte message representative `mu`
/// (computed by [`sign_internal`], or supplied by the caller in the external-mu variant).
pub(crate) fn sign_mu(
    p: &Params,
    mu: &[u8; CRHBYTES],
    rnd: &[u8; 32],
    sk: &[u8],
) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    check_sk_range(p, sk)?;
    let (k, l) = (p.k, p.l);
    let eb = p.eta_bytes();
    let (gamma1, gamma2, beta) = (1i32 << p.gamma1_bits, p.gamma2(), p.beta());

    // skDecode; s1, s2 and t0 are kept in NTT form
    let rho = &sk[..SEEDBYTES];
    let key = &sk[SEEDBYTES..2 * SEEDBYTES];
    let off_s1 = 2 * SEEDBYTES + TRBYTES;
    let off_s2 = off_s1 + l * eb;
    let off_t0 = off_s2 + k * eb;
    let mut s1 = vec![ZERO; l];
    let mut s2 = vec![ZERO; k];
    let mut t0 = vec![ZERO; k];
    for i in 0..l {
        unpack_eta(
            &mut s1[i],
            &sk[off_s1 + i * eb..off_s1 + (i + 1) * eb],
            p.eta,
        );
        poly_ntt(&mut s1[i]);
    }
    for i in 0..k {
        unpack_eta(
            &mut s2[i],
            &sk[off_s2 + i * eb..off_s2 + (i + 1) * eb],
            p.eta,
        );
        poly_ntt(&mut s2[i]);
        let o0 = off_t0 + i * POLYT0_BYTES;
        unpack_bits(&mut t0[i], &sk[o0..o0 + POLYT0_BYTES], 13, |v| {
            (1 << (D - 1)) - v as i32
        });
        poly_ntt(&mut t0[i]);
    }

    // rho'' = H(K || rnd || mu)
    let mut rhoprime = [0u8; CRHBYTES];
    shake256(&[key, rnd, mu], &mut rhoprime);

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
            for (wj, w0j) in w.iter_mut().zip(w0[i].iter_mut()) {
                let (hi, lo) = decompose(*wj, gamma2);
                *wj = hi;
                *w0j = lo;
            }
            pack_w1(&mut w1_packed[i * wb..(i + 1) * wb], &w1[i], p);
        }

        // c~ = H(mu || w1Encode(w1)); c = SampleInBall(c~)
        shake256(&[mu, &w1_packed], &mut sig[..p.ctilde]);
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
                // (the masks pass through the value barrier `mask`, see poly.rs)
                let gt = mask(gamma2 - a0) & 1;
                let d = a0 + gamma2;
                let lt = mask(d) & 1;
                let eq = 1 ^ (mask(d | d.wrapping_neg()) & 1);
                let nz = mask(a1 | a1.wrapping_neg()) & 1;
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
        for (i, zi) in z.iter().enumerate().take(l) {
            let o = p.ctilde + i * zb;
            pack_bits(&mut sig[o..o + zb], zi, p.gamma1_bits + 1, |c| {
                (gamma1 - c) as u32
            });
        }
        let hint = &mut sig[p.ctilde + l * zb..];
        hint.fill(0);
        let mut cnt = 0;
        for (i, hrow) in h.iter().enumerate().take(k) {
            for (j, &hij) in hrow.iter().enumerate() {
                if hij != 0 {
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
    memzero(&mut w1_packed);
    match result {
        Ok(()) => Ok(sig),
        Err(e) => {
            memzero(&mut sig);
            Err(e)
        }
    }
}

/// `rnd` of a signing call: 32 fresh bytes from `randombytes` (hedged), or `0^32` for the
/// deterministic variant (FIPS 204 Algorithm 2 line 7), which does not touch the RNG.
fn draw_rnd(hedged: bool) -> Result<[u8; 32], NcError> {
    let mut rnd = [0u8; 32];
    if hedged {
        if let Err(e) = randombytes(&mut rnd) {
            memzero(&mut rnd);
            return Err(e);
        }
    }
    Ok(rnd)
}

/// ML-DSA.Sign (Algorithm 2). Hedged: rnd is 32 bytes from `randombytes`; otherwise the
/// deterministic variant.
pub(crate) fn sign_ctx(
    p: &Params,
    msg: &[u8],
    ctx: &[u8],
    sk: &[u8],
    hedged: bool,
) -> Result<Vec<u8>, NcError> {
    if ctx.len() > 255 {
        return Err(NcError::InvalidInput);
    }
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    check_sk_range(p, sk)?;
    let mut rnd = draw_rnd(hedged)?;
    let r = sign_internal(p, &[&[0u8, ctx.len() as u8], ctx, msg], &rnd, sk);
    memzero(&mut rnd);
    r
}

/// Pre-hash functions of HashML-DSA (FIPS 204 section 5.4). The discriminants equal the
/// `NC_MLDSA_PH_*` values of the C header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(non_camel_case_types)]
pub enum Prehash {
    /// SHA-224 (28-byte digest).
    Sha2_224 = 1,
    /// SHA-256 (32-byte digest).
    Sha2_256 = 2,
    /// SHA-384 (48-byte digest).
    Sha2_384 = 3,
    /// SHA-512 (64-byte digest).
    Sha2_512 = 4,
    /// SHA-512/224 (28-byte digest).
    Sha2_512_224 = 5,
    /// SHA-512/256 (32-byte digest).
    Sha2_512_256 = 6,
    /// SHA3-224 (28-byte digest).
    Sha3_224 = 7,
    /// SHA3-256 (32-byte digest).
    Sha3_256 = 8,
    /// SHA3-384 (48-byte digest).
    Sha3_384 = 9,
    /// SHA3-512 (64-byte digest).
    Sha3_512 = 10,
    /// SHAKE128 with 256 bits of output (32-byte digest).
    Shake128 = 11,
    /// SHAKE256 with 512 bits of output (64-byte digest).
    Shake256 = 12,
}

impl Prehash {
    /// All 12 pre-hash functions, in the order of their identifiers.
    pub const ALL: [Prehash; 12] = [
        Prehash::Sha2_224,
        Prehash::Sha2_256,
        Prehash::Sha2_384,
        Prehash::Sha2_512,
        Prehash::Sha2_512_224,
        Prehash::Sha2_512_256,
        Prehash::Sha3_224,
        Prehash::Sha3_256,
        Prehash::Sha3_384,
        Prehash::Sha3_512,
        Prehash::Shake128,
        Prehash::Shake256,
    ];

    /// Length in bytes of the digest the caller must supply for this function.
    pub const fn digest_len(self) -> usize {
        match self {
            Prehash::Sha2_224 | Prehash::Sha2_512_224 | Prehash::Sha3_224 => 28,
            Prehash::Sha2_256 | Prehash::Sha2_512_256 | Prehash::Sha3_256 | Prehash::Shake128 => 32,
            Prehash::Sha2_384 | Prehash::Sha3_384 => 48,
            Prehash::Sha2_512 | Prehash::Sha3_512 | Prehash::Shake256 => 64,
        }
    }

    /// The DER-encoded OID `2.16.840.1.101.3.4.2.x` of the hash function.
    pub(crate) const fn oid(self) -> [u8; 11] {
        let last = match self {
            Prehash::Sha2_256 => 1,
            Prehash::Sha2_384 => 2,
            Prehash::Sha2_512 => 3,
            Prehash::Sha2_224 => 4,
            Prehash::Sha2_512_224 => 5,
            Prehash::Sha2_512_256 => 6,
            Prehash::Sha3_224 => 7,
            Prehash::Sha3_256 => 8,
            Prehash::Sha3_384 => 9,
            Prehash::Sha3_512 => 10,
            Prehash::Shake128 => 11,
            Prehash::Shake256 => 12,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }
}

/// HashML-DSA.Sign (Algorithm 4) on the caller-computed digest `ph = PH(M)`:
/// `M' = 0x01 || |ctx| || ctx || OID(PH) || ph`.
pub(crate) fn hash_sign_digest(
    p: &Params,
    ph: &[u8],
    ctx: &[u8],
    alg: Prehash,
    sk: &[u8],
    hedged: bool,
) -> Result<Vec<u8>, NcError> {
    if ctx.len() > 255 {
        return Err(NcError::InvalidInput);
    }
    if ph.len() != alg.digest_len() || sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    check_sk_range(p, sk)?;
    let mut rnd = draw_rnd(hedged)?;
    let r = sign_internal(p, &[&[1u8, ctx.len() as u8], ctx, &alg.oid(), ph], &rnd, sk);
    memzero(&mut rnd);
    r
}

/// HashML-DSA.Verify (Algorithm 5) on the caller-computed digest `ph`.
pub(crate) fn hash_verify_digest(
    p: &Params,
    sig: &[u8],
    ph: &[u8],
    ctx: &[u8],
    alg: Prehash,
    pk: &[u8],
) -> bool {
    if ctx.len() > 255 || ph.len() != alg.digest_len() {
        return false;
    }
    verify_internal(p, sig, &[&[1u8, ctx.len() as u8], ctx, &alg.oid(), ph], pk)
}

/// `mu = H(H(pk, 64) || 0x00 || |ctx| || ctx || M, 64)` for pure ML-DSA (public data only).
pub(crate) fn compute_mu(
    p: &Params,
    msg: &[u8],
    ctx: &[u8],
    pk: &[u8],
) -> Result<[u8; CRHBYTES], NcError> {
    if ctx.len() > 255 {
        return Err(NcError::InvalidInput);
    }
    if pk.len() != p.pk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut tr = [0u8; TRBYTES];
    shake256(&[pk], &mut tr);
    let mut mu = [0u8; CRHBYTES];
    shake256(&[&tr, &[0u8, ctx.len() as u8], ctx, msg], &mut mu);
    Ok(mu)
}

/// ML-DSA.Sign_internal on a caller-computed `mu` (external mu), hedged or deterministic.
pub(crate) fn sign_extmu(
    p: &Params,
    mu: &[u8; CRHBYTES],
    sk: &[u8],
    hedged: bool,
) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    check_sk_range(p, sk)?;
    let mut rnd = draw_rnd(hedged)?;
    let r = sign_mu(p, mu, &rnd, sk);
    memzero(&mut rnd);
    r
}

/// Secret-key validation (the counterpart of mldsa-native's `pk_from_sk`): checks that s1 and
/// s2 are in `[-eta, eta]`, recomputes `t = A*s1 + s2`, compares the stored `t0` and
/// `tr = H(pk)`, and returns the public key. The comparisons are accumulated without
/// branching; only the final verdict is revealed.
pub(crate) fn pk_from_sk(p: &Params, sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let (k, l) = (p.k, p.l);
    let eb = p.eta_bytes();
    let rho = &sk[..SEEDBYTES];
    let tr = &sk[2 * SEEDBYTES..2 * SEEDBYTES + TRBYTES];
    let off_s1 = 2 * SEEDBYTES + TRBYTES;
    let off_s2 = off_s1 + l * eb;
    let off_t0 = off_s2 + k * eb;

    let mut bad = 0u32;
    let mut s1hat = vec![ZERO; l];
    let mut s2 = vec![ZERO; k];
    for i in 0..l {
        unpack_eta(
            &mut s1hat[i],
            &sk[off_s1 + i * eb..off_s1 + (i + 1) * eb],
            p.eta,
        );
        bad |= poly_chknorm(&s1hat[i], p.eta as i32 + 1);
        poly_ntt(&mut s1hat[i]);
    }
    for i in 0..k {
        unpack_eta(
            &mut s2[i],
            &sk[off_s2 + i * eb..off_s2 + (i + 1) * eb],
            p.eta,
        );
        bad |= poly_chknorm(&s2[i], p.eta as i32 + 1);
    }

    // public: rho is the first field of the public key
    let a = expand_a(p, rho);
    let mut pk = vec![0u8; p.pk_bytes()];
    let mut t0_packed = vec![0u8; k * POLYT0_BYTES];
    let mut t = ZERO;
    let mut t1 = ZERO;
    let mut t0 = ZERO;
    for i in 0..k {
        pointwise_acc(&mut t, &a[i * l..(i + 1) * l], &s1hat);
        poly_reduce(&mut t);
        poly_invntt_tomont(&mut t);
        poly_add(&mut t, &s2[i]);
        poly_reduce(&mut t);
        poly_caddq(&mut t);
        poly_power2round(&mut t1, &mut t0, &t);
        let o1 = SEEDBYTES + i * POLYT1_BYTES;
        pack_bits(&mut pk[o1..o1 + POLYT1_BYTES], &t1, 10, |c| c as u32);
        pack_bits(
            &mut t0_packed[i * POLYT0_BYTES..(i + 1) * POLYT0_BYTES],
            &t0,
            13,
            |c| ((1 << (D - 1)) - c) as u32,
        );
    }
    pk[..SEEDBYTES].copy_from_slice(rho);
    let mut tr2 = [0u8; TRBYTES];
    shake256(&[&pk], &mut tr2);
    let same = ct_eq_bit(&t0_packed, &sk[off_t0..]) & ct_eq_bit(&tr2, tr);

    wipe_vec(&mut s1hat);
    wipe_vec(&mut s2);
    wipe(&mut t);
    wipe(&mut t0);
    memzero(&mut t0_packed);
    // public: the Boolean result of the key check
    if bad != 0 || same != 1 {
        memzero(&mut pk);
        return Err(NcError::InvalidInput);
    }
    Ok(pk)
}

/// ML-DSA.Verify_internal (Algorithm 8). All inputs are public.
pub(crate) fn verify_internal(p: &Params, sig: &[u8], mprime: &[&[u8]], pk: &[u8]) -> bool {
    if pk.len() != p.pk_bytes() {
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
    verify_mu(p, sig, &mu, pk)
}

/// ML-DSA.Verify_internal for a given message representative `mu` (also the external-mu
/// verification). All inputs are public.
pub(crate) fn verify_mu(p: &Params, sig: &[u8], mu: &[u8; CRHBYTES], pk: &[u8]) -> bool {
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
    for (i, zi) in z.iter_mut().enumerate() {
        let o = p.ctilde + i * zb;
        unpack_bits(zi, &sig[o..o + zb], p.gamma1_bits + 1, |v| {
            gamma1 - v as i32
        });
        if poly_chknorm(zi, gamma1 - beta) != 0 {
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
        for (wj, &hij) in w.iter_mut().zip(h[i].iter()) {
            *wj = use_hint(*wj, hij, gamma2);
        }
        pack_w1(&mut w1_packed[i * wb..(i + 1) * wb], &w, p);
    }
    let mut c2 = vec![0u8; p.ctilde];
    shake256(&[mu, &w1_packed], &mut c2);
    ct_eq(ctilde, &c2)
}

/// ML-DSA.Verify (Algorithm 3).
pub(crate) fn verify_ctx(p: &Params, sig: &[u8], msg: &[u8], ctx: &[u8], pk: &[u8]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    verify_internal(p, sig, &[&[0u8, ctx.len() as u8], ctx, msg], pk)
}

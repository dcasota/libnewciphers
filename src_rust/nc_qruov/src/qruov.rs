//! Key generation, signing and verification (`sign.c`, `qrop.c`, `prg.c`, `qruov_common.c`,
//! `ref/qruov.c` of the C library and its wrapper `nc_qruov_api.c`).

use crate::gf::*;
use crate::linsys::Echelon;
use crate::params::{perm, Params, SEED_PK_LEN, SEED_SK_LEN};
use nc_common::aes::Aes;
use nc_common::ct::memzero;
use nc_common::keccak::{Shake128, Shake256};
use nc_common::{randombytes, NcError};
use std::hint::black_box;

/// Number of vinegar draws the leak-free signer makes before it reports an RNG failure.
const MAX_VINEGAR_ATTEMPTS: usize = 64;

// ---- sampling and packing -----------------------------------------------------------------

/// `1` if the (masked) raw byte equals `q` and must be rejected. Public data only.
#[inline(always)]
fn rejected<P: Params>(b: u8) -> bool {
    // public: this function is only reached with data derived from the public seed or from
    // the message hash (see `rejection_sample`).
    black_box(ct_eq_mask(b as u32, P::Q) & 1) == 1
}

/// Turns `tau` raw bytes into `length` coefficients in `[0, q)`: bytes are masked to
/// `q = 2^k - 1`; a value equal to `q` is replaced by the next accepted byte of the tail
/// `dst[length..tau]` (or by 0 when the tail is exhausted).
///
/// This is the branching algorithm of the specification. It is used on **public** data only
/// (public-key expansion, message hash); everything derived from a secret seed goes through
/// [`rejection_sample_ct`], which gives the same bytes.
pub(crate) fn rejection_sample<P: Params>(dst: &mut [u8], tau: usize, length: usize) {
    for b in dst[..tau].iter_mut() {
        *b &= P::Q as u8;
    }
    let mut aux = length;
    while aux < tau && rejected::<P>(dst[aux]) {
        aux += 1;
    }
    for i in 0..length {
        if rejected::<P>(dst[i]) {
            if aux < tau {
                dst[i] = dst[aux];
                aux += 1;
                while aux < tau && rejected::<P>(dst[aux]) {
                    aux += 1;
                }
            } else {
                dst[i] = 0;
            }
        }
    }
}

/// Constant-time compare-exchange of two words below `2^31`: afterwards `a <= b`.
#[inline(always)]
fn ct_minmax(x: &mut [u32], i: usize, j: usize) {
    let (a, b) = (x[i], x[j]);
    let swap = ct_barrier(0u32.wrapping_sub(b.wrapping_sub(a) >> 31)); // b < a ? !0 : 0
    let t = (a ^ b) & swap;
    x[i] = a ^ t;
    x[j] = b ^ t;
}

/// Constant-time ascending sort of words below `2^31` (Batcher's merge exchange for
/// arbitrary `n`, the comparator sequence of djbsort's portable `int32_sort`). The sequence
/// of compared positions depends only on `x.len()`.
pub(crate) fn ct_sort(x: &mut [u32]) {
    let n = x.len();
    if n < 2 {
        return;
    }
    let mut top = 1;
    while top < n - top {
        top += top;
    }
    let mut p = top;
    while p > 0 {
        for i in 0..n - p {
            if i & p == 0 {
                ct_minmax(x, i, i + p);
            }
        }
        let mut i = 0;
        let mut q = top;
        while q > p {
            while i < n - q {
                if i & p == 0 {
                    // the C code keeps x[i + p] in a register across the inner loop; comparing
                    // in place performs the same exchanges
                    let mut r = q;
                    while r > p {
                        ct_minmax(x, i + p, i + r);
                        r >>= 1;
                    }
                }
                i += 1;
            }
            q >>= 1;
        }
        p >>= 1;
    }
}

/// Constant-time rejection sampling with the output of [`rejection_sample`]; used for
/// everything derived from a secret seed (the secret matrix, the vinegar, the free oil
/// variables). No branch, index or loop count depends on the data.
///
/// Method (`fastop_rejection_sample_ct` of the C library), with words
/// `flag << 30 | position << 8 | value`:
/// 1. spares (`dst[length..tau]`): flag = rejected; a sort moves the accepted spares to the
///    front, in order;
/// 2. outputs: flag = not rejected, value 0 for a rejected byte; a sort moves the holes to
///    the front, in order, so the k-th hole is word k and receives spare k (masked);
/// 3. the flag is cleared and a sort by position restores the order.
pub(crate) fn rejection_sample_ct<P: Params>(dst: &mut [u8], tau: usize, length: usize) {
    debug_assert!(tau < 1 << 22 && length <= tau);
    let aux_n = tau - length;
    let mut work = vec![0u32; tau];
    for b in dst[..tau].iter_mut() {
        *b &= P::Q as u8;
    }
    {
        let (out, aux) = work.split_at_mut(length);
        for (i, a) in aux.iter_mut().enumerate() {
            let v = dst[length + i] as u32;
            let rej = ct_eq_mask(v, P::Q) & 1;
            *a = (rej << 30) | ((i as u32) << 8) | v;
        }
        ct_sort(aux);
        for (i, o) in out.iter_mut().enumerate() {
            let v = dst[i] as u32;
            let rej = ct_eq_mask(v, P::Q); // !0 when rejected
            *o = ((!rej & 1) << 30) | ((i as u32) << 8) | (v & !rej);
        }
        ct_sort(out);
        for (i, o) in out.iter_mut().enumerate() {
            let w = *o;
            let hole = 0u32.wrapping_sub(((w >> 30) & 1) ^ 1); // !0 when word i is a hole
            let mut fill = 0u32;
            if i < aux_n {
                // public bound
                let a = aux[i];
                let ok = 0u32.wrapping_sub(((a >> 30) & 1) ^ 1); // !0 when spare i was accepted
                fill = a & 0xff & ok;
            }
            *o = (w & 0x3fff_ffff) | (fill & ct_barrier(hole));
        }
        ct_sort(out);
        for (i, o) in out.iter().enumerate() {
            dst[i] = *o as u8;
        }
    }
    nc_common::ct::wipe(&mut work);
}

/// Packs coefficients (`q_log` bits each, little-endian bit order).
pub(crate) fn store_fq<P: Params>(dst: &mut [u8], src: &[u8]) {
    let mut out = 0;
    let mut acc = 0u32;
    let mut bits = 0usize;
    for &c in src {
        acc |= (c as u32) << bits;
        bits += P::Q_LOG;
        while bits >= 8 {
            dst[out] = acc as u8;
            out += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        dst[out] = acc as u8;
    }
}

/// Unpacks `dst.len()` coefficients; `false` if unused trailing bits are set or a coefficient
/// equals `q` (non-canonical encoding). Used on public data only.
pub(crate) fn load_fq_checked<P: Params>(dst: &mut [u8], src: &[u8]) -> bool {
    let dst_len = dst.len();
    let used_bits = (P::Q_LOG * dst_len) & 7;
    if used_bits != 0 {
        let src_len = (P::Q_LOG * dst_len + 7) >> 3;
        let mask = ((1u32 << used_bits) - 1) as u8;
        if src[src_len - 1] & !mask != 0 {
            return false;
        }
    }
    let mut inp = 0;
    let mut acc = 0u32;
    let mut bits = 0usize;
    let mask = (1u32 << P::Q_LOG) - 1;
    let mut ok = true;
    for d in dst.iter_mut() {
        while bits < P::Q_LOG {
            acc |= (src[inp] as u32) << bits;
            inp += 1;
            bits += 8;
        }
        *d = (acc & mask) as u8;
        ok &= *d as u32 != P::Q;
        acc >>= P::Q_LOG;
        bits -= P::Q_LOG;
    }
    ok
}

fn shake256_parts(parts: &[&[u8]], out: &mut [u8]) {
    let mut st = Shake256::new();
    for p in parts {
        st.absorb(p);
    }
    st.finalize();
    st.squeeze(out);
}

// ---- the public-seed PRG ------------------------------------------------------------------

/// Expands the public seed: stream `index` is AES-128-CTR with the nonce `0^6 || index` and
/// a 64-bit big-endian block counter, or SHAKE128(seed || index).
struct Prg {
    aes: Option<Aes>,
    seed: [u8; SEED_PK_LEN],
}

impl Prg {
    fn new<P: Params>(seed_pk: &[u8]) -> Self {
        let mut seed = [0u8; SEED_PK_LEN];
        seed.copy_from_slice(&seed_pk[..SEED_PK_LEN]);
        let aes = if P::AES {
            Some(Aes::new(&seed).expect("16-byte key"))
        } else {
            None
        };
        Prg { aes, seed }
    }

    fn fill(&self, out: &mut [u8], index: u16) {
        match &self.aes {
            Some(aes) => {
                let mut ctr = [0u8; 16];
                ctr[6..8].copy_from_slice(&index.to_be_bytes());
                aes.ctr_keystream_be128(&mut ctr, out);
            }
            None => {
                let mut st = Shake128::new();
                st.absorb(&self.seed);
                st.absorb(&index.to_be_bytes());
                st.finalize();
                st.squeeze(out);
            }
        }
    }
}

/// Scratch space and the per-equation public matrices derived from the public seed.
struct PublicExpander<P: Params> {
    prg: Prg,
    raw1: Vec<u8>,
    raw2: Vec<u8>,
    _p: std::marker::PhantomData<P>,
}

impl<P: Params> PublicExpander<P> {
    fn new(seed_pk: &[u8]) -> Self {
        PublicExpander {
            prg: Prg::new::<P>(seed_pk),
            raw1: vec![0u8; P::TAU_N1],
            raw2: vec![0u8; P::TAU_N2],
            _p: std::marker::PhantomData,
        }
    }

    /// `P_{eq,1}` as a symmetric `V x V` ring matrix.
    fn pi1(&mut self, pi1: &mut [u8], eq: usize) {
        self.prg.fill(&mut self.raw1, (2 * eq) as u16);
        rejection_sample::<P>(&mut self.raw1, P::TAU_N1, P::N1);
        unpack_upper_to_symm::<P>(pi1, &self.raw1, P::V);
    }

    /// The coefficients of `P_{eq,2}` (`V x M`, row-major) in `self.raw2[..N2]`.
    fn pi2_coeffs(&mut self, eq: usize) -> &[u8] {
        self.prg.fill(&mut self.raw2, (2 * eq + 1) as u16);
        rejection_sample::<P>(&mut self.raw2, P::TAU_N2, P::N2);
        &self.raw2[..P::N2]
    }

    /// `P_{eq,2}^t` as an `M x V` ring matrix.
    fn pi2t(&mut self, pi2t: &mut [u8], eq: usize) {
        self.pi2_coeffs(eq);
        expand_transposed_matrix_mxv::<P>(pi2t, &self.raw2);
    }
}

/// `mat` (`M x V`) = transpose of the `V x M` matrix stored row-major in `vec`.
fn expand_transposed_matrix_mxv<P: Params>(mat: &mut [u8], vec: &[u8]) {
    let l = P::L;
    let mut off = 0;
    for i in 0..P::V {
        for j in 0..P::M {
            let d = (j * P::V + i) * l;
            mat[d..d + l].copy_from_slice(&vec[off..off + l]);
            off += l;
        }
    }
}

fn unpack_upper_to_symm<P: Params>(dst: &mut [u8], packed_upper: &[u8], dim: usize) {
    let l = P::L;
    let mut off = 0;
    for i in 0..dim {
        for j in i..dim {
            let src = &packed_upper[off..off + l];
            let d = (i * dim + j) * l;
            dst[d..d + l].copy_from_slice(src);
            let d = (j * dim + i) * l;
            dst[d..d + l].copy_from_slice(src);
            off += l;
        }
    }
}

// ---- hashing ------------------------------------------------------------------------------

fn compute_mu(seed_pk: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut mu = [0u8; 64];
    shake256_parts(&[&seed_pk[..SEED_PK_LEN], msg], &mut mu);
    mu
}

/// The target `t` (`m` coefficients) of a message digest `mu` and a salt. Public data.
fn compute_hash<P: Params>(t: &mut [u8], mu: &[u8; 64], sig_r: &[u8]) {
    let mut sampled = vec![0u8; P::TAU_M];
    shake256_parts(&[mu, &sig_r[..P::SALT_LEN]], &mut sampled);
    rejection_sample::<P>(&mut sampled, P::TAU_M, P::MQ);
    t[..P::MQ].copy_from_slice(&sampled[..P::MQ]);
}

/// `seed_pk = SHAKE256(seed_sk || 0x0001)`; public (first bytes of the public key).
fn seed_pk_from_seed(seed_sk: &[u8]) -> [u8; SEED_PK_LEN] {
    let mut seed_pk = [0u8; SEED_PK_LEN];
    shake256_parts(
        &[&seed_sk[..SEED_SK_LEN], &1u16.to_be_bytes()],
        &mut seed_pk,
    );
    seed_pk
}

/// The secret matrix `S'` (`V x M`, row-major); the buffer has `TAU_N2` bytes, of which the
/// first `N2` are the coefficients.
fn sd_from_seed<P: Params>(seed_sk: &[u8]) -> Vec<u8> {
    let mut sd = vec![0u8; P::TAU_N2];
    shake256_parts(&[&seed_sk[..SEED_SK_LEN], &0u16.to_be_bytes()], &mut sd);
    rejection_sample_ct::<P>(&mut sd, P::TAU_N2, P::N2);
    sd
}

/// A seed expanded to `length` coefficients (vinegar, free oil variables).
fn coeffs_from_seed<P: Params>(seed: &[u8], tau: usize, length: usize) -> Vec<u8> {
    let mut buf = vec![0u8; tau];
    shake256_parts(&[&seed[..SEED_SK_LEN]], &mut buf);
    rejection_sample_ct::<P>(&mut buf, tau, length);
    let out = buf[..length].to_vec();
    memzero(&mut buf);
    out
}

// ---- canonical signature vector -----------------------------------------------------------

/// All ones if the first nonzero coefficient is `<= (q-1)/2` (or the vector is zero).
fn canonical_mask<P: Params>(sig_s: &[u8]) -> u32 {
    let (mut done, mut res) = (0u32, !0u32);
    for &c in sig_s {
        let a = c as u32;
        let nz = ct_nonzero_mask(a);
        let take = nz & !done;
        let le = !ct_lt_mask((P::Q - 1) / 2, a);
        res = (res & !take) | (le & take);
        done |= nz;
    }
    res
}

fn canonicalize_s<P: Params>(sig_s: &mut [u8]) {
    let neg = !canonical_mask::<P>(sig_s);
    for c in sig_s.iter_mut() {
        let a = *c as u32;
        let m = neg & ct_nonzero_mask(a);
        *c = (((P::Q - a) & m) | (a & !m)) as u8;
    }
}

// ---- key generation -----------------------------------------------------------------------

/// Generates a key pair `(pk, sk)`: `pk = seed_pk || P3`, `sk = seed_sk`.
pub fn keypair<P: Params>() -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut seed_sk = [0u8; SEED_SK_LEN];
    if let Err(e) = randombytes(&mut seed_sk) {
        // the buffer content is unspecified after a failure: do not leave it behind
        memzero(&mut seed_sk);
        return Err(e);
    }
    let seed_pk = seed_pk_from_seed(&seed_sk);
    let mut pk = vec![0u8; P::PK_LEN];
    pk[..SEED_PK_LEN].copy_from_slice(&seed_pk);
    keygen::<P>(&seed_pk, &seed_sk, &mut pk[SEED_PK_LEN..]);
    let sk = seed_sk.to_vec();
    memzero(&mut seed_sk);
    Ok((pk, sk))
}

fn keygen<P: Params>(seed_pk: &[u8], seed_sk: &[u8], pk_p3: &mut [u8]) {
    let (l, v, m) = (P::L, P::V, P::M);
    let mut sd = sd_from_seed::<P>(seed_sk);
    let mut sdt = vec![0u8; m * v * l];
    expand_transposed_matrix_mxv::<P>(&mut sdt, &sd);
    memzero(&mut sd);

    let mut pi1 = vec![0u8; v * v * l];
    let mut pi2t = vec![0u8; m * v * l];
    let mut sdt_pi1 = vec![0u8; m * v * l];
    let mut sdt_pi2 = vec![0u8; m * m * l];
    let mut pi3 = vec![0u8; m * m * l];
    let mut p3 = vec![0u8; P::P3_COEFF_LEN];
    let mut tmp = [0u8; 16];
    let mut symm = [0u8; 16];
    let zero = [0u8; 16];
    let mut exp = PublicExpander::<P>::new(seed_pk);

    for eq in 0..P::MQ {
        exp.pi1(&mut pi1, eq);
        exp.pi2t(&mut pi2t, eq);
        // sdt_pi1 = S'^t * P1
        for i in 0..m {
            for j in 0..v {
                let d = (i * v + j) * l;
                fql_dot::<P>(
                    &mut sdt_pi1[d..d + l],
                    &sdt[i * v * l..],
                    &pi1[j * v * l..],
                    v,
                );
            }
        }
        // pi3 (upper triangle only) = -(S'^t P1 S') + (S'^t P2) + (S'^t P2)^t
        for i in 0..m {
            for j in i..m {
                fql_dot::<P>(&mut tmp, &sdt_pi1[i * v * l..], &sdt[j * v * l..], v);
                let d = (i * m + j) * l;
                fql_sub::<P>(&mut pi3[d..d + l], &zero, &tmp);
            }
        }
        for i in 0..m {
            for j in 0..m {
                let d = (i * m + j) * l;
                fql_dot::<P>(
                    &mut sdt_pi2[d..d + l],
                    &sdt[i * v * l..],
                    &pi2t[j * v * l..],
                    v,
                );
            }
        }
        let mut off = eq * P::P3_EQ_COEFF_LEN;
        for i in 0..m {
            for j in i..m {
                let a = (i * m + j) * l;
                let b = (j * m + i) * l;
                fql_add::<P>(&mut symm, &sdt_pi2[a..a + l], &sdt_pi2[b..b + l]);
                fql_add::<P>(&mut tmp, &pi3[a..a + l], &symm);
                p3[off..off + l].copy_from_slice(&tmp[..l]);
                off += l;
            }
        }
    }
    // The C code packs P3 in chunks of 8 equations; a chunk is a whole number of bytes, so
    // this is the same as packing all coefficients at once.
    store_fq::<P>(pk_p3, &p3);
    memzero(&mut sdt);
    memzero(&mut sdt_pi1);
    memzero(&mut sdt_pi2);
    memzero(&mut pi3);
}

// ---- signing ------------------------------------------------------------------------------

/// Outcome of one signing attempt with a given vinegar seed.
enum Attempt {
    /// Salt and signature vector.
    Signed(Vec<u8>, Vec<u8>),
    /// Leak-free mode: the oil system is rank-deficient, draw a fresh vinegar.
    ResampleVinegar,
    /// Spec-exact mode: the rank is below `m - delta`.
    Failed,
}

/// Builds the `m x m` oil system `eqn` and the vinegar contribution `u` for the vinegar `y`.
fn sign_build_system<P: Params>(sdt: &[u8], y: &[u8], seed_pk: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (l, v, m, mq) = (P::L, P::V, P::M, P::MQ);
    let mut eqn = vec![0u8; mq * mq];
    let mut u = vec![0u8; mq];
    let mut pi1 = vec![0u8; v * v * l];
    let mut pi2t = vec![0u8; m * v * l];
    let mut pi1_y = vec![0u8; v * l];
    let mut y_pi1_y = [0u8; 16];
    let mut y_pi1_sd = vec![0u8; m * l];
    let mut y_pi2 = vec![0u8; m * l];
    let mut y_fi2 = vec![0u8; m * l];
    let mut exp = PublicExpander::<P>::new(seed_pk);
    for eq in 0..mq {
        exp.pi1(&mut pi1, eq);
        exp.pi2t(&mut pi2t, eq);
        fql_mat_vec::<P>(&mut pi1_y, &pi1, y, v, v);
        fql_dot::<P>(&mut y_pi1_y, y, &pi1_y, v);
        fql_mat_vec::<P>(&mut y_pi1_sd, sdt, &pi1_y, m, v);
        fql_mat_vec::<P>(&mut y_pi2, &pi2t, y, m, v);
        let row = &mut eqn[eq * mq..(eq + 1) * mq];
        for i in 0..m {
            let r = i * l..(i + 1) * l;
            fql_sub::<P>(
                &mut y_fi2[r.clone()],
                &y_pi2[r.clone()],
                &y_pi1_sd[r.clone()],
            );
            for t in 0..l {
                let d = add::<P>(y_fi2[i * l + t], y_fi2[i * l + t]);
                row[i * l + perm::<P>(t)] = d;
            }
        }
        u[eq] = y_pi1_y[P::PERM0];
    }
    memzero(&mut y_fi2);
    memzero(&mut y_pi2);
    memzero(&mut y_pi1_sd);
    memzero(&mut y_pi1_y);
    memzero(&mut pi1_y);
    (eqn, u)
}

/// One run of the signing procedure for the vinegar seed `seed_y`.
#[allow(clippy::too_many_arguments)]
fn sign_once<P: Params>(
    seed_pk: &[u8],
    seed_sk: &[u8],
    seed_y: &[u8],
    seed_r: &[u8],
    seed_sol: &[u8],
    msg: &[u8],
    spec_compat: bool,
) -> Attempt {
    let (l, v, m, mq) = (P::L, P::V, P::M, P::MQ);
    let mut sd = sd_from_seed::<P>(seed_sk);
    let mut sdt = vec![0u8; m * v * l];
    expand_transposed_matrix_mxv::<P>(&mut sdt, &sd);
    let mut y = coeffs_from_seed::<P>(seed_y, P::TAU_V, P::VQ); // vinegar
    let (eqn, mut u) = sign_build_system::<P>(&sdt, &y, seed_pk);
    memzero(&mut sdt);

    // --- solve for the oil variables ---
    let mut mu = compute_mu(seed_pk, msg);
    let mut free_oil = coeffs_from_seed::<P>(seed_sol, P::TAU_M, mq);
    let mut t = vec![0u8; mq];
    let mut rhs = vec![0u8; mq];
    let mut consistency_rhs = vec![0u8; mq];
    let mut oil = vec![0u8; mq];
    let mut salt = vec![0u8; P::SALT_LEN];
    let mut echelon = Echelon::<P>::lu_decompose(eqn);

    let outcome = 'solve: {
        if !spec_compat {
            // Leak-free mode (deviation from the round-3 signing procedure, as in the C
            // library): a rank-deficient system is never used.
            let full = black_box(echelon.full_rank_bit());
            // public: only the bit "rank == m" is declassified (the rank itself stays
            // secret). On 0 the vinegar is discarded, never output, and a fresh one is drawn.
            if full == 0 {
                break 'solve Attempt::ResampleVinegar;
            }
            echelon.rank = mq; // now public: equal to the constant m
        }
        // public: the rank. In the spec-exact mode it is observable anyway through the number
        // of salts tried (about q^(m - rank)); in the default mode it is the constant m.
        let rank = black_box(echelon.rank);
        if rank < mq - P::DELTA {
            break 'solve Attempt::Failed;
        }
        if rank < mq {
            echelon.prepare_consistency(&u, &mut consistency_rhs);
        }
        let mut r_stream = Shake256::new();
        r_stream.absorb(&seed_r[..SEED_SK_LEN]);
        r_stream.finalize();
        loop {
            r_stream.squeeze(&mut salt);
            compute_hash::<P>(&mut t, &mu, &salt);
            // public: the per-salt consistency verdict of a rank-deficient system (spec-exact
            // mode only). Each salt is accepted with probability exactly q^-(m - rank),
            // independently of the secret; rejected salts are never output.
            if rank == mq
                || black_box(echelon.check_prepared_consistency(&consistency_rhs, &t)) == 1
            {
                for i in 0..mq {
                    rhs[i] = sub::<P>(t[i], u[i]);
                }
                echelon.sample_solution(&rhs, &free_oil, &mut oil);
                break;
            }
        }
        // sig_s = (y - S' * oil) || oil, in canonical form
        let mut sig_s = vec![0u8; P::SIG_S_COEFF_LEN];
        let mut sd_o = vec![0u8; v * l];
        fql_mat_vec::<P>(&mut sd_o, &sd, &oil, v, m);
        for i in 0..v * l {
            sig_s[i] = sub::<P>(y[i], sd_o[i]);
        }
        sig_s[v * l..].copy_from_slice(&oil[..m * l]);
        canonicalize_s::<P>(&mut sig_s);
        memzero(&mut sd_o);
        Attempt::Signed(salt, sig_s)
    };

    drop(echelon);
    memzero(&mut consistency_rhs);
    memzero(&mut rhs);
    memzero(&mut t);
    memzero(&mut free_oil);
    memzero(&mut mu);
    memzero(&mut oil);
    memzero(&mut y);
    memzero(&mut u);
    memzero(&mut sd);
    outcome
}

fn sign_impl<P: Params>(msg: &[u8], sk: &[u8], spec_compat: bool) -> Result<Vec<u8>, NcError> {
    if sk.len() != P::SK_LEN {
        return Err(NcError::InvalidLength);
    }
    let seed_pk = seed_pk_from_seed(sk);
    let mut seed_y = [0u8; SEED_SK_LEN];
    let mut seed_r = [0u8; SEED_SK_LEN];
    let mut seed_sol = [0u8; SEED_SK_LEN];
    let result = (|| {
        randombytes(&mut seed_y)?;
        randombytes(&mut seed_r)?;
        randombytes(&mut seed_sol)?;
        let mut attempt = 0;
        loop {
            match sign_once::<P>(&seed_pk, sk, &seed_y, &seed_r, &seed_sol, msg, spec_compat) {
                Attempt::Signed(salt, mut sig_s) => {
                    let mut sig = vec![0u8; P::SIG_LEN];
                    sig[..P::SALT_LEN].copy_from_slice(&salt);
                    store_fq::<P>(&mut sig[P::SALT_LEN..], &sig_s);
                    memzero(&mut sig_s);
                    return Ok(sig);
                }
                Attempt::ResampleVinegar => {
                    // About 1/q per attempt; 64 consecutive rank-deficient draws (<= 7^-64)
                    // are treated as an RNG failure.
                    attempt += 1;
                    if attempt >= MAX_VINEGAR_ATTEMPTS {
                        return Err(NcError::Internal);
                    }
                    randombytes(&mut seed_y)?;
                }
                Attempt::Failed => return Err(NcError::Internal),
            }
        }
    })();
    memzero(&mut seed_y);
    memzero(&mut seed_r);
    memzero(&mut seed_sol);
    result
}

/// Leak-free signing (the default of the C library): a rank-deficient oil system is never
/// used; the vinegar is resampled and only the bit "rank == m" becomes public.
pub fn sign_leak_free<P: Params>(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    sign_impl::<P>(msg, sk, false)
}

/// The exact QR-UOV round-3 signing procedure (`NC_QRUOV_SPEC_COMPAT` in the C library).
/// It reproduces the official KAT signatures, but the rank of the oil system and the number
/// of salts tried leak through timing.
pub fn sign_spec_compat<P: Params>(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    sign_impl::<P>(msg, sk, true)
}

// ---- verification -------------------------------------------------------------------------

/// Verifies a detached signature. Everything handled here is public.
pub fn verify<P: Params>(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if sig.len() != P::SIG_LEN || pk.len() != P::PK_LEN {
        return false;
    }
    let (l, v, m, mq) = (P::L, P::V, P::M, P::MQ);
    let seed_pk = &pk[..SEED_PK_LEN];
    let sig_r = &sig[..P::SALT_LEN];
    let mut sig_s = vec![0u8; P::SIG_S_COEFF_LEN];
    if !load_fq_checked::<P>(&mut sig_s, &sig[P::SALT_LEN..]) {
        return false;
    }
    if canonical_mask::<P>(&sig_s) & 1 == 0 {
        return false;
    }
    let (vinegar, oil) = sig_s.split_at(v * l);

    let mu = compute_mu(seed_pk, msg);
    let mut t = vec![0u8; mq];
    compute_hash::<P>(&mut t, &mu, sig_r);

    // The C code unpacks P3 in chunks of 8 equations and keeps evaluating (to a failing
    // result) when a chunk is malformed; unpacking everything first gives the same verdict.
    let mut p3 = vec![0u8; P::P3_COEFF_LEN];
    if !load_fq_checked::<P>(&mut p3, &pk[SEED_PK_LEN..]) {
        return false;
    }

    let mut exp = PublicExpander::<P>::new(seed_pk);
    let mut pi1 = vec![0u8; v * v * l];
    let mut pi3 = vec![0u8; m * m * l];
    let mut pi1_v = vec![0u8; v * l];
    let mut pi2_o = vec![0u8; v * l];
    let mut pi3_o = vec![0u8; m * l];
    let (mut v_pi1_v, mut v_pi2_o, mut o_pi3_o) = ([0u8; 16], [0u8; 16], [0u8; 16]);
    let mut ok = true;
    for eq in 0..mq {
        exp.pi1(&mut pi1, eq);
        fql_mat_vec::<P>(&mut pi1_v, &pi1, vinegar, v, v);
        fql_dot::<P>(&mut v_pi1_v, vinegar, &pi1_v, v);
        let pi2 = exp.pi2_coeffs(eq);
        fql_mat_vec::<P>(&mut pi2_o, pi2, oil, v, m);
        fql_dot::<P>(&mut v_pi2_o, vinegar, &pi2_o, v);
        unpack_upper_to_symm::<P>(
            &mut pi3,
            &p3[eq * P::P3_EQ_COEFF_LEN..(eq + 1) * P::P3_EQ_COEFF_LEN],
            m,
        );
        fql_mat_vec::<P>(&mut pi3_o, &pi3, oil, m, m);
        fql_dot::<P>(&mut o_pi3_o, oil, &pi3_o, m);
        let p0 = P::PERM0;
        let lhs = add::<P>(
            add::<P>(add::<P>(v_pi1_v[p0], v_pi2_o[p0]), v_pi2_o[p0]),
            o_pi3_o[p0],
        );
        ok &= lhs == t[eq];
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{Q127L3Aes, Q31L3Aes, Q7L10Aes};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u32 {
            // xorshift64*, test data only
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545f4914f6cdd1d) >> 32) as u32
        }
    }

    #[test]
    fn sorting_network_sorts() {
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let sizes: Vec<usize> = (0..100).chain([127, 128, 129, 1000, 2916, 4097]).collect();
        for (k, &n) in sizes.iter().enumerate() {
            let mut a: Vec<u32> = (0..n)
                .map(|_| {
                    if k & 1 == 1 {
                        rng.next() & 0x7fff_ffff
                    } else {
                        rng.next() % 7
                    }
                })
                .collect();
            let mut b = a.clone();
            ct_sort(&mut a);
            b.sort_unstable();
            assert_eq!(a, b, "n = {}", n);
        }
    }

    fn fill<P: Params>(rng: &mut Rng, n: usize, rate: u32) -> Vec<u8> {
        (0..n)
            .map(|_| {
                let r = rng.next();
                let mut v = (r >> 8) as u8;
                if r & 0xff < rate {
                    v |= P::Q as u8;
                } else if v & P::Q as u8 == P::Q as u8 {
                    v &= !1;
                }
                v
            })
            .collect()
    }

    /// The constant-time sampler gives exactly the bytes of the reference sampler, for
    /// rejection rates from 0 to 1 (including "spares exhausted") and every small shape.
    fn sampler_matches<P: Params>() {
        let mut rng = Rng(0x0123456789abcdef ^ P::Q as u64);
        for rate in [0u32, 2, 8, 32, 128, 230, 256] {
            let mut shapes: Vec<(usize, usize)> = Vec::new();
            for tau in 0..=64 {
                for length in 0..=tau {
                    shapes.push((tau, length));
                }
            }
            for _ in 0..5 {
                shapes.push((P::TAU_N2, P::N2));
                shapes.push((P::TAU_V, P::VQ));
                shapes.push((P::TAU_M, P::MQ));
            }
            for (tau, length) in shapes {
                let mut a = fill::<P>(&mut rng, tau, rate);
                let mut b = a.clone();
                rejection_sample::<P>(&mut a, tau, length);
                rejection_sample_ct::<P>(&mut b, tau, length);
                assert_eq!(
                    a,
                    b,
                    "q = {}, tau = {}, length = {}, rate = {}/256",
                    P::Q,
                    tau,
                    length,
                    rate
                );
            }
        }
    }

    #[test]
    fn ct_sampler_matches_reference_q7() {
        sampler_matches::<Q7L10Aes>();
    }
    #[test]
    fn ct_sampler_matches_reference_q31() {
        sampler_matches::<Q31L3Aes>();
    }
    #[test]
    fn ct_sampler_matches_reference_q127() {
        sampler_matches::<Q127L3Aes>();
    }
}

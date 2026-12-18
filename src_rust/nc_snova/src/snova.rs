//! SNOVA key generation, signing and verification (`snova_opt.c`, `symmetric.c` and the
//! wrapper `nc_snova_api.c` of the C library).
//!
//! The C code is a heavily optimized implementation (16-multiple tables indexed by public
//! values, bitsliced Karatsuba products for secret operands). This port computes the same
//! field operations with plain dense matrices over GF(16) and one branch-free, table-free
//! multiplication for every product, so no table is ever indexed and both operands of a
//! product may be secret. The results are identical bit for bit.
//!
//! Notation (all matrices over GF(16), "element level"): with `l = 4`, a block is an `l x l`
//! matrix; `P11` is `vl x vl`, `P12` and `T12` are `vl x ol`, `P21` is `ol x vl`, `P22` is
//! `ol x ol` (one each per `mi < m1`). A signature is `n` blocks of `l x r` elements.

use crate::gf16::{inv, mul, row_madd, row_scale, zero_mask, Mat};
use nc_common::ct::memzero;
use nc_common::keccak::{shake256, Shake128, Shake256};
use nc_common::{randombytes, NcError};
use std::hint::black_box;

/// Rank of the ring (`l`); the blocks are `l x l`.
pub const L: usize = 4;
const L2: usize = L * L;
/// Number of public matrices (`m1`).
pub const M1: usize = 5;
/// Bytes of the public seed.
pub const SEED_LENGTH_PUBLIC: usize = 16;
/// Bytes of the private seed.
pub const SEED_LENGTH_PRIVATE: usize = 32;
/// Bytes of the salt.
pub const BYTES_SALT: usize = 16;
/// Bytes of the message digest.
pub const BYTES_DIGEST: usize = 64;
/// Bytes of the public-key hash stored in the secret key.
pub const BYTES_PK_HASH: usize = 48;

/// The powers `S^0 .. S^3` of the symmetric matrix `S` (`gf_S` of the C code).
#[rustfmt::skip]
static GF_S: [u8; L * L2] = [
    0x1, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0, 0x0, 0x0, 0x0, 0x1,
    0x8, 0x7, 0x6, 0x5, 0x7, 0x6, 0x5, 0x4, 0x6, 0x5, 0x4, 0x3, 0x5, 0x4, 0x3, 0x2,
    0xf, 0x6, 0x9, 0x1, 0x6, 0x0, 0x7, 0x4, 0x9, 0x7, 0x3, 0x0, 0x1, 0x4, 0x0, 0x0,
    0x6, 0x3, 0x8, 0x7, 0x3, 0xa, 0x4, 0xc, 0x8, 0x4, 0x7, 0x1, 0x7, 0xc, 0x1, 0x6,
];

/// A SNOVA parameter set (`q = 16`, `l = 4`, `m1 = 5`). All fields are public constants.
pub struct Params {
    /// Name of the set.
    pub name: &'static str,
    /// Number of vinegar blocks.
    pub v: usize,
    /// Number of oil blocks.
    pub o: usize,
    /// Number of columns of a signature block.
    pub r: usize,
    pub(crate) am: &'static [u8],
    pub(crate) bm: &'static [u8],
    pub(crate) q1: &'static [u8],
    pub(crate) q2: &'static [u8],
}

impl Params {
    const fn n(&self) -> usize {
        self.v + self.o
    }
    const fn lr(&self) -> usize {
        L * self.r
    }
    const fn alpha(&self) -> usize {
        L * self.r + 2 * self.r
    }
    const fn vl(&self) -> usize {
        self.v * L
    }
    const fn ol(&self) -> usize {
        self.o * L
    }
    const fn olr(&self) -> usize {
        self.o * L * self.r
    }
    const fn numgf_pk(&self) -> usize {
        M1 * self.o * self.o * L2
    }
    const fn numgf_sig(&self) -> usize {
        self.n() * self.lr()
    }
    /// Public-key size in bytes.
    pub const fn pk_bytes(&self) -> usize {
        self.numgf_pk().div_ceil(2) + SEED_LENGTH_PUBLIC
    }
    /// Secret-key size in bytes.
    pub const fn sk_bytes(&self) -> usize {
        SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE + BYTES_PK_HASH
    }
    /// Signature size in bytes.
    pub const fn sig_bytes(&self) -> usize {
        self.numgf_sig().div_ceil(2) + BYTES_SALT
    }
    const fn num_gen_pub_gf(&self) -> usize {
        M1 * (self.v * self.v + 2 * self.v * self.o) * L2
    }
}

// ---- packing ------------------------------------------------------------------------------

/// Unpacks `num` field elements (low nibble first).
fn bytes_to_gf(bytes: &[u8], num: usize) -> Vec<u8> {
    let mut gf = vec![0u8; num];
    for (i, g) in gf.iter_mut().enumerate() {
        *g = (bytes[i / 2] >> (4 * (i & 1))) & 0xf;
    }
    gf
}

/// Packs field elements, two per byte (low nibble first).
fn compress_gf(out: &mut [u8], gf: &[u8]) {
    for (i, pair) in gf.chunks(2).enumerate() {
        out[i] = pair[0] ^ (pair.get(1).copied().unwrap_or(0) << 4);
    }
}

/// The SNOVA-SHAKE public expander: block `b` of the stream is the first 168 bytes of
/// SHAKE128(seed || b as 64-bit little-endian).
fn pk_expand(out: &mut [u8], seed: &[u8]) {
    for (block, chunk) in out.chunks_mut(168).enumerate() {
        let mut st = Shake128::new();
        st.absorb(&seed[..SEED_LENGTH_PUBLIC]);
        st.absorb(&(block as u64).to_le_bytes());
        st.finalize();
        st.squeeze(chunk);
    }
}

/// Converts `rows_b x cols_b` blocks (each `l x l`, row-major) into an element-level matrix.
fn blocks_to_mat(src: &[u8], rows_b: usize, cols_b: usize) -> Mat {
    let mut m = Mat::zero(rows_b * L, cols_b * L);
    for ni in 0..rows_b {
        for nj in 0..cols_b {
            let blk = &src[(ni * cols_b + nj) * L2..(ni * cols_b + nj + 1) * L2];
            for i1 in 0..L {
                let d = (ni * L + i1) * m.cols + nj * L;
                m.d[d..d + L].copy_from_slice(&blk[i1 * L..(i1 + 1) * L]);
            }
        }
    }
    m
}

/// The public matrices expanded from the public seed (public data).
struct PublicMatrices {
    p11: Vec<Mat>,
    p12: Vec<Mat>,
    p21: Vec<Mat>,
}

fn expand_public(p: &Params, seed: &[u8]) -> PublicMatrices {
    let num = p.num_gen_pub_gf();
    let mut bytes = vec![0u8; num.div_ceil(2)];
    pk_expand(&mut bytes, seed);
    let gf = bytes_to_gf(&bytes, num);
    let (v, o) = (p.v, p.o);
    let off12 = M1 * v * v * L2;
    let off21 = M1 * v * p.n() * L2;
    let mut pm = PublicMatrices { p11: Vec::new(), p12: Vec::new(), p21: Vec::new() };
    for mi in 0..M1 {
        pm.p11.push(blocks_to_mat(&gf[mi * v * v * L2..], v, v));
        pm.p12.push(blocks_to_mat(&gf[off12 + mi * v * o * L2..], v, o));
        pm.p21.push(blocks_to_mat(&gf[off21 + mi * o * v * L2..], o, v));
    }
    pm
}

/// The secret matrix `T12` (`vl x ol`): block `(ni, nj)` is `sum_j c_j S^j` with the
/// coefficients `c` drawn from SHAKE256(private seed).
fn expand_t12(p: &Params, sk_seed: &[u8]) -> Mat {
    let (v, o) = (p.v, p.o);
    let ncoef = o * v * L;
    let mut data = vec![0u8; ncoef.div_ceil(2)];
    shake256(&sk_seed[..SEED_LENGTH_PRIVATE], &mut data);
    let mut coef = bytes_to_gf(&data, ncoef);
    let mut t12 = Mat::zero(v * L, o * L);
    for ni in 0..v {
        for nj in 0..o {
            let c = &coef[(ni * o + nj) * L..(ni * o + nj + 1) * L];
            for i1 in 0..L {
                for j1 in 0..L {
                    let mut e = 0u8;
                    for (j, &cj) in c.iter().enumerate() {
                        e ^= mul(cj, GF_S[j * L2 + i1 * L + j1]);
                    }
                    t12.d[(ni * L + i1) * t12.cols + nj * L + j1] = e;
                }
            }
        }
    }
    memzero(&mut data);
    memzero(&mut coef);
    t12
}

// ---- key generation -----------------------------------------------------------------------

/// Derives the key pair from the 48-byte seed (`genkeys` of the C code).
fn genkeys(p: &Params, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (o, ol) = (p.o, p.ol());
    let t12 = expand_t12(p, &seed[SEED_LENGTH_PUBLIC..]);
    // public: the first 16 bytes of the seed are copied verbatim into the public key
    let pm = expand_public(p, seed);

    // P22 = T12^t * (P11 * T12 + P12) + P21 * T12
    let mut p22 = vec![0u8; p.numgf_pk()];
    for mi in 0..M1 {
        let mut f12 = pm.p11[mi].mul(&t12);
        f12.add_assign(&pm.p12[mi]);
        let mut m = t12.tr_mul(&f12);
        m.add_assign(&pm.p21[mi].mul(&t12));
        for nk in 0..o {
            for ni in 0..o {
                for i1 in 0..L {
                    for j1 in 0..L {
                        p22[((mi * o + nk) * o + ni) * L2 + i1 * L + j1] = m.d[(nk * L + i1) * ol + ni * L + j1];
                    }
                }
            }
        }
    }

    let mut pk = vec![0u8; p.pk_bytes()];
    pk[..SEED_LENGTH_PUBLIC].copy_from_slice(&seed[..SEED_LENGTH_PUBLIC]);
    compress_gf(&mut pk[SEED_LENGTH_PUBLIC..], &p22);
    let mut sk = vec![0u8; p.sk_bytes()];
    sk[..SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE].copy_from_slice(&seed[..SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE]);
    shake256(&pk, &mut sk[SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE..]);
    (pk, sk)
}

/// Generates a key pair `(pk, sk)`.
pub fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mut seed = [0u8; SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE];
    randombytes(&mut seed)?;
    let keys = genkeys(p, &seed);
    memzero(&mut seed);
    Ok(keys)
}

// ---- shared pieces of signing and verification --------------------------------------------

/// The hash that a signature must reproduce: `o*l*r` field elements.
fn hash_combined(p: &Params, pk_hash: &[u8], digest: &[u8], salt: &[u8]) -> Vec<u8> {
    let num = p.olr();
    let mut bytes = vec![0u8; num.div_ceil(2)];
    let mut st = Shake256::new();
    st.absorb(&pk_hash[..BYTES_PK_HASH]);
    st.absorb(digest);
    st.absorb(&salt[..BYTES_SALT]);
    st.finalize();
    st.squeeze(&mut bytes);
    bytes_to_gf(&bytes, num)
}

/// Whips `num` signature blocks: row `(ni, i1)` of the result holds the `l` matrices
/// `S^ab * X_ni` (row `i1`) side by side, `ab = 0 .. l-1`.
fn whip_signature(p: &Params, sig: &[u8], num: usize) -> Mat {
    let (r, lr) = (p.r, p.lr());
    let mut w = Mat::zero(num * L, lr);
    for ni in 0..num {
        for i1 in 0..L {
            let row = &mut w.d[(ni * L + i1) * lr..(ni * L + i1 + 1) * lr];
            for ab in 0..L {
                for k1 in 0..L {
                    let s = GF_S[ab * L2 + i1 * L + k1]; // public
                    let x = &sig[ni * lr + k1 * r..ni * lr + (k1 + 1) * r];
                    row_madd(&mut row[ab * r..(ab + 1) * r], x, s);
                }
            }
        }
    }
    w
}

/// `q12[idx][a*l + b] = q1[idx][a] * q2[idx][b]` (public).
fn q12_table(p: &Params) -> Vec<u8> {
    let n = p.o * p.alpha();
    let mut t = vec![0u8; n * L2];
    for idx in 0..n {
        for a in 0..L {
            for b in 0..L {
                t[idx * L2 + a * L + b] = mul(p.q1[idx * L + a], p.q2[idx * L + b]);
            }
        }
    }
    t
}

/// Applies `A`, `B`, `q1`, `q2` (the "E matrix") to the whipped central-map values:
/// `res[mi] = sum_alpha A * (sum_{a,b} q12[a][b] * T[i'][a][b]) * B`, an `r x l` matrix per
/// equation block, where `T[mp][a][b]` is the `r x r` block `(a, b)` of `sum_t1[mp]`.
fn apply_e(p: &Params, sum_t1: &[Mat], q12: &[u8]) -> Vec<u8> {
    let (r, lr, alpha) = (p.r, p.lr(), p.alpha());
    let mut res = vec![0u8; p.olr()];
    let mut mat = Mat::zero(r, r);
    let mut z = Mat::zero(r, L);
    for mi in 0..p.o {
        let mut sum = Mat::zero(r, L);
        for al in 0..alpha {
            let idx = mi * alpha + al;
            let t = &sum_t1[(al + mi) % M1];
            mat.d.iter_mut().for_each(|x| *x = 0);
            for a in 0..L {
                for b in 0..L {
                    let q = q12[idx * L2 + a * L + b];
                    for i1 in 0..r {
                        row_madd(mat.row_mut(i1), &t.row(a * r + i1)[b * r..(b + 1) * r], q);
                    }
                }
            }
            // z = mat * B
            z.d.iter_mut().for_each(|x| *x = 0);
            let bm = &p.bm[idx * lr..(idx + 1) * lr];
            for i1 in 0..r {
                for k1 in 0..r {
                    row_madd(z.row_mut(i1), &bm[k1 * L..(k1 + 1) * L], mat.get(i1, k1));
                }
            }
            // sum += A * z
            let am = &p.am[idx * r * r..(idx + 1) * r * r];
            for i1 in 0..r {
                for k1 in 0..r {
                    row_madd(sum.row_mut(i1), z.row(k1), am[i1 * r + k1]);
                }
            }
        }
        res[mi * lr..(mi + 1) * lr].copy_from_slice(&sum.d);
    }
    res
}

// ---- signing ------------------------------------------------------------------------------

/// `vec` is `o` blocks of `l` elements; multiplies every block by `S^ab`.
fn mul_s(out: &mut [u8], vec: &[u8], ab: usize) {
    out.iter_mut().for_each(|x| *x = 0);
    for (ob, vb) in out.chunks_exact_mut(L).zip(vec.chunks_exact(L)) {
        for i1 in 0..L {
            let mut e = 0u8;
            for k1 in 0..L {
                e ^= mul(vb[k1], GF_S[ab * L2 + i1 * L + k1]);
            }
            ob[i1] = e;
        }
    }
}

/// Builds the linear system in the oil variables. Column `c * ol + y` is the variable
/// `O[y][c]` (row `y` of the oil part, column `c < r`); row `mi*lr + ti1*l + ti2` is the
/// equation for entry `(ti1, ti2)` of hash block `mi`.
/// `g12[mp]` is `W^t F12` and `g21[mp]` is `(F21 W)^t`, both `lr x ol`.
fn gen_gauss(p: &Params, gauss: &mut Mat, g12: &[Mat], g21: &[Mat], q12: &[u8]) {
    let (r, lr, ol, alpha) = (p.r, p.lr(), p.ol(), p.alpha());
    let mut k12 = Mat::zero(r, ol);
    let mut k21 = Mat::zero(r, ol);
    let mut ak12 = Mat::zero(r, ol);
    let mut bk21 = Mat::zero(L, ol);
    let mut tmp = vec![0u8; ol];
    for mi in 0..p.o {
        for al in 0..alpha {
            let idx = mi * alpha + al;
            let mp = (al + mi) % M1;
            // K12[i] = sum_{a,b} q12[a][b] * S^b * G12[mp][(a, i)]
            // K21[j] = sum_{a,b} q12[a][b] * S^a * G21[mp][(b, j)]
            k12.d.iter_mut().for_each(|x| *x = 0);
            k21.d.iter_mut().for_each(|x| *x = 0);
            for a in 0..L {
                for b in 0..L {
                    let q = q12[idx * L2 + a * L + b];
                    for i in 0..r {
                        mul_s(&mut tmp, g12[mp].row(a * r + i), b);
                        row_madd(k12.row_mut(i), &tmp, q);
                        mul_s(&mut tmp, g21[mp].row(b * r + i), a);
                        row_madd(k21.row_mut(i), &tmp, q);
                    }
                }
            }
            let am = &p.am[idx * r * r..(idx + 1) * r * r];
            let bm = &p.bm[idx * lr..(idx + 1) * lr];
            // AK12[ti1] = sum_i A[ti1][i] * K12[i];  BK21[ti2] = sum_j B[j][ti2] * K21[j]
            ak12.d.iter_mut().for_each(|x| *x = 0);
            bk21.d.iter_mut().for_each(|x| *x = 0);
            for ti1 in 0..r {
                for i in 0..r {
                    row_madd(ak12.row_mut(ti1), k12.row(i), am[ti1 * r + i]);
                }
            }
            for ti2 in 0..L {
                for j in 0..r {
                    row_madd(bk21.row_mut(ti2), k21.row(j), bm[j * L + ti2]);
                }
            }
            for ti1 in 0..r {
                for ti2 in 0..L {
                    let row = gauss.row_mut(mi * lr + ti1 * L + ti2);
                    for c in 0..r {
                        let seg = &mut row[c * ol..(c + 1) * ol];
                        row_madd(seg, ak12.row(ti1), bm[c * L + ti2]);
                        row_madd(seg, bk21.row(ti2), am[ti1 * r + c]);
                    }
                }
            }
        }
    }
    memzero(&mut tmp);
}

/// Gaussian elimination in constant time on the `n x (n+1)` augmented matrix. Returns the
/// solution and a flag that is 1 if the matrix is singular.
fn solve_gauss(gauss: &mut Mat, n: usize) -> (Vec<u8>, u8) {
    let w = n + 1;
    let mut flag_redo = 0u8;
    for i in 0..n {
        let (head, tail) = gauss.d.split_at_mut((i + 1) * w);
        let gi = &mut head[i * w..];
        // add rows until the pivot is not zero
        for j in i + 1..n {
            let mask = zero_mask(gi[i]);
            let gj = &tail[(j - i - 1) * w..(j - i) * w];
            for (x, y) in gi.iter_mut().zip(gj.iter()) {
                *x ^= mask & *y;
            }
        }
        let pivot = gi[i];
        flag_redo |= zero_mask(pivot);
        row_scale(gi, inv(pivot));
        for j in i + 1..n {
            let gj = &mut tail[(j - i - 1) * w..(j - i) * w];
            let e = gj[i];
            row_madd(gj, gi, e);
        }
    }
    // back substitution on the unit upper triangular system
    let mut solution = vec![0u8; n];
    for i in (0..n).rev() {
        let row = gauss.row(i);
        let mut sum = row[n];
        for c in i + 1..n {
            sum ^= mul(row[c], solution[c]);
        }
        solution[i] = sum;
    }
    (solution, flag_redo & 1)
}

/// Signs the 64-byte digest with the given salt (`sk_expand` + `sign` of the C code).
fn sign_digest(p: &Params, sk: &[u8], digest: &[u8], salt: &[u8]) -> Result<Vec<u8>, NcError> {
    let (v, r, lr, vl, ol, olr) = (p.v, p.r, p.lr(), p.vl(), p.ol(), p.olr());
    let pk_seed = &sk[..SEED_LENGTH_PUBLIC];
    let sk_seed = &sk[SEED_LENGTH_PUBLIC..SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE];
    let pk_hash = &sk[SEED_LENGTH_PUBLIC + SEED_LENGTH_PRIVATE..];

    // expand the secret key: T12, F12 = P11 * T12 + P12, F21 = P21 + T12^t * P11
    let t12 = expand_t12(p, sk_seed);
    // public: pk_seed is the first part of the public key
    let pm = expand_public(p, pk_seed);
    let mut f12 = Vec::with_capacity(M1);
    let mut f21t = Vec::with_capacity(M1); // F21 transposed: vl x ol
    for mi in 0..M1 {
        let mut a = pm.p11[mi].mul(&t12);
        a.add_assign(&pm.p12[mi]);
        f12.push(a);
        let mut b = pm.p11[mi].transpose().mul(&t12);
        b.add_assign(&pm.p21[mi].transpose());
        f21t.push(b);
    }

    let q12 = q12_table(p);
    let hash = hash_combined(p, pk_hash, digest, salt);

    let mut vinegar_bytes = vec![0u8; (v * lr).div_ceil(2)];
    let mut sig_gf = vec![0u8; p.numgf_sig()];
    let mut found = false;

    // Probability of reaching num_sign == 255 is about q^-254
    for num_sign in 1..255u8 {
        // generate the vinegar values
        let mut st = Shake256::new();
        st.absorb(sk_seed);
        st.absorb(digest);
        st.absorb(&salt[..BYTES_SALT]);
        st.absorb(&[num_sign]);
        st.finalize();
        st.squeeze(&mut vinegar_bytes);
        let mut vin = bytes_to_gf(&vinegar_bytes, v * lr);
        sig_gf[..v * lr].copy_from_slice(&vin);
        memzero(&mut vin);

        let w = whip_signature(p, &sig_gf, v); // vl x lr

        // evaluate the whipped central map on the vinegar part
        let mut sum_t1 = Vec::with_capacity(M1);
        let mut g12 = Vec::with_capacity(M1);
        let mut g21 = Vec::with_capacity(M1);
        for mi in 0..M1 {
            let pw = pm.p11[mi].mul(&w);
            sum_t1.push(w.tr_mul(&pw)); // W^t P11 W
            g12.push(w.tr_mul(&f12[mi])); // W^t F12
            g21.push(w.tr_mul(&f21t[mi])); // (F21 W)^t
        }
        let mut fvv = apply_e(p, &sum_t1, &q12);

        // solve for the oil variables
        let mut gauss = Mat::zero(olr, olr + 1);
        gen_gauss(p, &mut gauss, &g12, &g21, &q12);
        for i in 0..olr {
            gauss.d[i * (olr + 1) + olr] = hash[i] ^ fvv[i];
        }
        memzero(&mut fvv);
        let (mut solution, redo) = solve_gauss(&mut gauss, olr);
        // public: the 1-bit "linear system singular, retry with the next vinegar counter"
        // flag. It only says that a discarded vinegar choice was unusable (probability about
        // 1/16 per attempt, standard UOV-family rejection sampling).
        if black_box(redo) != 0 {
            memzero(&mut solution);
            continue;
        }

        // establish the signature using T12: oil part, then vinegar += T12 * oil
        for y in 0..ol {
            for j1 in 0..r {
                sig_gf[v * lr + y * r + j1] = solution[j1 * ol + y];
            }
        }
        memzero(&mut solution);
        let (vin_part, oil_part) = sig_gf.split_at_mut(v * lr);
        for x in 0..vl {
            let t_row = t12.row(x);
            for (y, &t) in t_row.iter().enumerate() {
                row_madd(&mut vin_part[x * r..(x + 1) * r], &oil_part[y * r..(y + 1) * r], t);
            }
        }
        found = true;
        break;
    }
    memzero(&mut vinegar_bytes);

    if !found {
        memzero(&mut sig_gf);
        return Err(NcError::Internal);
    }
    let mut sig = vec![0u8; p.sig_bytes()];
    compress_gf(&mut sig, &sig_gf);
    let n = sig.len();
    sig[n - BYTES_SALT..].copy_from_slice(&salt[..BYTES_SALT]);
    memzero(&mut sig_gf);
    Ok(sig)
}

/// Signs `msg` with the secret key; returns the detached signature.
pub fn sign(p: &Params, msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    if sk.len() != p.sk_bytes() {
        return Err(NcError::InvalidLength);
    }
    let mut salt = [0u8; BYTES_SALT];
    randombytes(&mut salt)?;
    // public: the salt is appended verbatim to the signature
    let mut digest = [0u8; BYTES_DIGEST];
    shake256(msg, &mut digest);
    sign_digest(p, sk, &digest, &salt)
}

// ---- verification -------------------------------------------------------------------------

/// Verifies a detached signature. All data is public.
pub fn verify(p: &Params, sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if sig.len() != p.sig_bytes() || pk.len() != p.pk_bytes() {
        return false;
    }
    let (o, n) = (p.o, p.n());
    let (vl, nl) = (p.vl(), n * L);
    let mut pk_hash = [0u8; BYTES_PK_HASH];
    shake256(pk, &mut pk_hash);
    let mut digest = [0u8; BYTES_DIGEST];
    shake256(msg, &mut digest);

    let p22_gf = bytes_to_gf(&pk[SEED_LENGTH_PUBLIC..], p.numgf_pk());
    let pm = expand_public(p, pk);

    let sig_gf = bytes_to_gf(sig, p.numgf_sig());
    let w = whip_signature(p, &sig_gf, n); // nl x lr

    let mut sum_t1 = Vec::with_capacity(M1);
    for mi in 0..M1 {
        // P = [[P11, P12], [P21, P22]]
        let p22 = blocks_to_mat(&p22_gf[mi * o * o * L2..], o, o);
        let mut full = Mat::zero(nl, nl);
        for x in 0..vl {
            full.row_mut(x)[..vl].copy_from_slice(pm.p11[mi].row(x));
            full.row_mut(x)[vl..].copy_from_slice(pm.p12[mi].row(x));
        }
        for x in 0..o * L {
            full.row_mut(vl + x)[..vl].copy_from_slice(pm.p21[mi].row(x));
            full.row_mut(vl + x)[vl..].copy_from_slice(p22.row(x));
        }
        let pw = full.mul(&w);
        sum_t1.push(w.tr_mul(&pw));
    }
    let q12 = q12_table(p);
    let computed = apply_e(p, &sum_t1, &q12);
    let salt = &sig[p.sig_bytes() - BYTES_SALT..];
    let expected = hash_combined(p, &pk_hash, &digest, salt);
    computed == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s_powers() {
        // S is symmetric and GF_S holds S^0 .. S^3
        let s = |k: usize| Mat { rows: L, cols: L, d: GF_S[k * L2..(k + 1) * L2].to_vec() };
        for k in 0..L {
            assert_eq!(s(k).d, s(k).transpose().d);
        }
        assert_eq!(s(1).mul(&s(1)).d, s(2).d);
        assert_eq!(s(2).mul(&s(1)).d, s(3).d);
    }
}

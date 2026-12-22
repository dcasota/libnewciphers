//! Key generation, signing and verification (`ov_keypair.c`, `ov_keypair_computation.c`,
//! `ov.c`, `ov_publicmap.c`, `sign.c` and the reference matrix code of the C library).
//!
//! Layouts (as in the C code): matrices over the field are column-major packed vectors; the
//! "batched" matrices `P1` (upper triangular, `v x v`), `P2`/`S` (`v x o`) and `P3` (upper
//! triangular, `o x o`) are stored row-major with one packed vector of `m` elements per entry.

use crate::field::{vec_add, vec_conditional_add, Field};
use nc_common::aes::Aes;
use nc_common::ct::memzero;
use nc_common::keccak::Shake256;
use nc_common::{randombytes, NcError};
use std::hint::black_box;
use std::marker::PhantomData;

/// Length of the public seed in bytes.
pub const LEN_PKSEED: usize = 16;
/// Length of the secret seed in bytes.
pub const LEN_SKSEED: usize = 32;
/// Length of the salt in bytes.
pub const SALT_BYTE: usize = 16;
const MAX_ATTEMPT_VINEGAR: usize = 256;

/// Key format of a parameter set.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Variant {
    /// Expanded public and secret key.
    Classic,
    /// Compressed public key, expanded secret key.
    Pkc,
    /// Compressed public key, 32-byte secret seed.
    PkcSkc,
}

pub(crate) const fn tri(n: usize) -> usize {
    n * (n + 1) / 2
}

/// The sizes of a parameter set; all public.
#[derive(Clone, Copy, Debug)]
pub struct Sizes {
    /// Number of variables.
    pub n: usize,
    /// Number of equations (= oil variables).
    pub o: usize,
    /// Number of vinegar variables.
    pub v: usize,
    /// Bytes of a packed vector of `v` elements.
    pub v_byte: usize,
    /// Bytes of a packed vector of `o` elements.
    pub o_byte: usize,
    /// Bytes of a packed vector of `n` elements.
    pub n_byte: usize,
    /// Bytes of `P1`.
    pub p1_byte: usize,
    /// Bytes of `P2` (and of `S`).
    pub p2_byte: usize,
    /// Bytes of `P3`.
    pub p3_byte: usize,
}

impl Sizes {
    /// Sizes for `n` variables and `m` equations over GF(16) (`gf16`) or GF(256).
    pub const fn new(gf16: bool, n: usize, m: usize) -> Sizes {
        let o = m;
        let v = n - m;
        let (v_byte, o_byte, n_byte) = if gf16 {
            (v / 2, o / 2, n / 2)
        } else {
            (v, o, n)
        };
        Sizes {
            n,
            o,
            v,
            v_byte,
            o_byte,
            n_byte,
            p1_byte: o_byte * tri(v),
            p2_byte: o_byte * v * o,
            p3_byte: o_byte * tri(o),
        }
    }
    /// Signature size.
    pub const fn sig_bytes(&self) -> usize {
        self.n_byte + SALT_BYTE
    }
    /// Size of the expanded secret key.
    pub const fn sk_uncompressed(&self) -> usize {
        LEN_SKSEED + self.v_byte * self.o + self.p1_byte + self.p2_byte
    }
    /// Size of the expanded public key.
    pub const fn pk_uncompressed(&self) -> usize {
        self.p1_byte + self.p2_byte + self.p3_byte
    }
    /// Size of the compressed public key.
    pub const fn pk_compressed(&self) -> usize {
        LEN_PKSEED + self.p3_byte
    }
    /// Public-key size of a variant.
    pub const fn pk_bytes(&self, variant: Variant) -> usize {
        match variant {
            Variant::Classic => self.pk_uncompressed(),
            _ => self.pk_compressed(),
        }
    }
    /// Secret-key size of a variant.
    pub const fn sk_bytes(&self, variant: Variant) -> usize {
        match variant {
            Variant::PkcSkc => LEN_SKSEED,
            _ => self.sk_uncompressed(),
        }
    }
}

/// A UOV instance: the field `F` and the sizes.
pub struct Uov<F: Field> {
    /// The sizes of the parameter set.
    pub s: Sizes,
    _f: PhantomData<F>,
}

/// The public-seed PRNG: AES-128-CTR with a zero nonce and a 32-bit big-endian counter.
fn prng_public(pk_seed: &[u8], out: &mut [u8]) {
    let aes = Aes::new(&pk_seed[..LEN_PKSEED]).expect("16-byte key");
    let mut ctr = [0u8; 16];
    aes.ctr_keystream_be32(&mut ctr, out);
}

impl<F: Field> Uov<F> {
    /// Creates the instance with `n` variables and `m` equations.
    pub const fn new(n: usize, m: usize) -> Self {
        Uov {
            s: Sizes::new(F::GF16, n, m),
            _f: PhantomData,
        }
    }

    /// Element `(k, j)` of the `v x o` matrix `O` (column-major).
    #[inline(always)]
    fn o_ele(&self, o: &[u8], k: usize, j: usize) -> u8 {
        F::get(&o[j * self.s.v_byte..(j + 1) * self.s.v_byte], k)
    }

    /// `c = A * b` for a column-major matrix with columns of `col_bytes` bytes.
    fn mat_prod(c: &mut [u8], a: &[u8], col_bytes: usize, width: usize, b: &[u8]) {
        c[..col_bytes].iter_mut().for_each(|x| *x = 0);
        for i in 0..width {
            F::madd(
                &mut c[..col_bytes],
                &a[i * col_bytes..(i + 1) * col_bytes],
                F::get(b, i),
            );
        }
    }

    /// `C += P1 * O` (`P1` upper triangular).
    fn trimat_madd(&self, c: &mut [u8], p1: &[u8], o: &[u8]) {
        let (v, no, ob) = (self.s.v, self.s.o, self.s.o_byte);
        let mut idx = 0;
        for i in 0..v {
            for k in i..v {
                let a = &p1[idx * ob..(idx + 1) * ob];
                for j in 0..no {
                    let d = (i * no + j) * ob;
                    F::madd(&mut c[d..d + ob], a, self.o_ele(o, k, j));
                }
                idx += 1;
            }
        }
    }

    /// `C += P1^t * O`.
    fn trimat_tr_madd(&self, c: &mut [u8], p1: &[u8], o: &[u8]) {
        let (v, no, ob) = (self.s.v, self.s.o, self.s.o_byte);
        let mut idx = 0;
        for k in 0..v {
            for i in k..v {
                let a = &p1[idx * ob..(idx + 1) * ob];
                for j in 0..no {
                    let d = (i * no + j) * ob;
                    F::madd(&mut c[d..d + ob], a, self.o_ele(o, k, j));
                }
                idx += 1;
            }
        }
    }

    /// `P3 = Upper(O^t * S)`.
    fn upper_mat_tr_x_mat(&self, p3: &mut [u8], o: &[u8], s: &[u8]) {
        let (v, no, ob) = (self.s.v, self.s.o, self.s.o_byte);
        let mut row = vec![0u8; no * ob];
        p3.iter_mut().for_each(|x| *x = 0);
        for i in 0..no {
            // row = sum_k S[k][*] * O[k][i]
            Self::mat_prod(
                &mut row,
                s,
                no * ob,
                v,
                &o[i * self.s.v_byte..(i + 1) * self.s.v_byte],
            );
            for j in 0..no {
                let (r, c) = if j < i { (j, i) } else { (i, j) };
                // index of (r, c) in the triangular layout
                let t = r * no - r * (r + 1) / 2 + c;
                vec_add(&mut p3[t * ob..(t + 1) * ob], &row[j * ob..(j + 1) * ob]);
            }
        }
        memzero(&mut row);
    }

    /// `y = sum_{i<=j} A[i][j] x_i x_j` for the batched triangular matrix `A` of dimension `dim`.
    fn quad_trimat_eval(&self, y: &mut [u8], trimat: &[u8], x: &[u8], dim: usize) {
        let ob = self.s.o_byte;
        let mut tmp = vec![0u8; ob];
        y[..ob].iter_mut().for_each(|b| *b = 0);
        let mut idx = 0;
        for i in 0..dim {
            tmp.iter_mut().for_each(|b| *b = 0);
            for j in i..dim {
                F::madd(&mut tmp, &trimat[idx * ob..(idx + 1) * ob], F::get(x, j));
                idx += 1;
            }
            F::madd(&mut y[..ob], &tmp, F::get(x, i));
        }
        memzero(&mut tmp);
    }

    /// Derives `pk_seed || O` from the secret seed.
    fn derive_seed_and_o(&self, sk_seed: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; LEN_PKSEED + self.s.v_byte * self.s.o];
        let mut h = Shake256::new();
        h.absorb(&sk_seed[..LEN_SKSEED]);
        h.finalize();
        h.squeeze(&mut buf);
        buf
    }

    /// Generates a key pair in the format of `variant`.
    pub fn keypair(&self, variant: Variant) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        let s = &self.s;
        let mut sk_seed = [0u8; LEN_SKSEED];
        if let Err(e) = randombytes(&mut sk_seed) {
            // the buffer content is unspecified after a failure: do not leave it behind
            memzero(&mut sk_seed);
            return Err(e);
        }

        let mut buf = self.derive_seed_and_o(&sk_seed);
        // public: pk_seed is part of the (compressed) public key
        let (pk_seed, o) = buf.split_at(LEN_PKSEED);

        let mut p1p2 = vec![0u8; s.p1_byte + s.p2_byte];
        prng_public(pk_seed, &mut p1p2);
        let (p1, p2) = p1p2.split_at(s.p1_byte);

        // S = (P1 + P1^t) * O + P2,  P3 = Upper(O^t * (P1 * O + P2))
        let mut big_s = p2.to_vec();
        let mut p3 = vec![0u8; s.p3_byte];
        self.trimat_madd(&mut big_s, p1, o);
        self.upper_mat_tr_x_mat(&mut p3, o, &big_s);
        self.trimat_tr_madd(&mut big_s, p1, o);

        let pk = match variant {
            Variant::Classic => {
                let mut pk = Vec::with_capacity(s.pk_uncompressed());
                pk.extend_from_slice(&p1p2);
                pk.extend_from_slice(&p3);
                pk
            }
            _ => {
                let mut pk = Vec::with_capacity(s.pk_compressed());
                pk.extend_from_slice(pk_seed);
                pk.extend_from_slice(&p3);
                pk
            }
        };
        let sk = match variant {
            Variant::PkcSkc => sk_seed.to_vec(),
            _ => {
                let mut sk = Vec::with_capacity(s.sk_uncompressed());
                sk.extend_from_slice(&sk_seed);
                sk.extend_from_slice(o);
                sk.extend_from_slice(p1);
                sk.extend_from_slice(&big_s);
                sk
            }
        };
        memzero(&mut big_s);
        memzero(&mut buf);
        memzero(&mut sk_seed);
        Ok((pk, sk))
    }

    /// Constant-time Gaussian elimination of the `o x (o+1)` augmented system held in packed
    /// rows of `rb` bytes; brings it to upper triangular form with unit diagonal. Returns 1 if
    /// the matrix is nonsingular, 0 otherwise.
    fn gauss_elim(mat: &mut [u8], h: usize, rb: usize) -> u8 {
        let mut r8 = 1u8;
        for i in 0..h {
            let (head, tail) = mat.split_at_mut((i + 1) * rb);
            let ai = &mut head[i * rb..];
            for j in i + 1..h {
                let aj = &tail[(j - i - 1) * rb..(j - i) * rb];
                let pivot_zero = 1 ^ F::is_nonzero(F::get(ai, i));
                vec_conditional_add(ai, pivot_zero, aj);
            }
            let pivot = F::get(ai, i);
            r8 &= F::is_nonzero(pivot);
            F::mul_scalar(ai, F::inv(pivot));
            for j in i + 1..h {
                let aj = &mut tail[(j - i - 1) * rb..(j - i) * rb];
                let e = F::get(aj, i);
                F::madd(aj, ai, e);
            }
        }
        r8
    }

    /// The signing core. `s_or_p2` is `S` (explicit) or `P2` (`implicit`, the pkc-skc path
    /// where `S = (P1 + P1^t) O + P2` is never materialized).
    fn sign_core(
        &self,
        sk_seed: &[u8],
        o: &[u8],
        p1: &[u8],
        s_or_p2: &[u8],
        implicit: bool,
        message: &[u8],
    ) -> Result<Vec<u8>, NcError> {
        let sz = &self.s;
        let (v, no, ob, vb) = (sz.v, sz.o, sz.o_byte, sz.v_byte);

        let mut salt = [0u8; SALT_BYTE];
        randombytes(&mut salt)?;

        let mut mat_l1 = vec![0u8; no * ob];
        let mut vinegar = vec![0u8; vb];
        let mut r_l1 = vec![0u8; ob];
        let mut y = vec![0u8; sz.n_byte.max(ob)];
        let mut x_o1 = vec![0u8; ob];

        // H(M || salt) -> y ; H(M || salt || sk_seed || ctr) -> vinegar
        let mut h_m_salt = Shake256::new();
        h_m_salt.absorb(message);
        h_m_salt.absorb(&salt);
        let mut h_vinegar_base = h_m_salt.clone();
        h_m_salt.finalize();
        h_m_salt.squeeze(&mut y[..ob]);
        h_vinegar_base.absorb(&sk_seed[..LEN_SKSEED]);

        let rb = F::vec_bytes(no + 1);
        let mut aug = vec![0u8; no * rb];
        let mut p1v = if implicit {
            vec![0u8; v * ob]
        } else {
            Vec::new()
        };
        let mut found = false;

        for attempt in 0..MAX_ATTEMPT_VINEGAR {
            let ctr = [(attempt & 0xff) as u8];
            let mut h = h_vinegar_base.clone();
            h.absorb(&ctr);
            h.finalize();
            h.squeeze(&mut vinegar);

            // matrix of the linear system: mat_l1 = v^t * S (o columns of o_byte bytes)
            Self::mat_prod(&mut mat_l1, s_or_p2, no * ob, v, &vinegar);
            if implicit {
                // p1v[j] = sum_{k != j} (P1 + P1^t)[j][k] * v_k
                p1v.iter_mut().for_each(|b| *b = 0);
                let mut idx = 0;
                for i in 0..v {
                    idx += 1; // the diagonal cancels in characteristic two
                    for k in i + 1..v {
                        let a = &p1[idx * ob..(idx + 1) * ob];
                        F::madd(&mut p1v[i * ob..(i + 1) * ob], a, F::get(&vinegar, k));
                        F::madd(&mut p1v[k * ob..(k + 1) * ob], a, F::get(&vinegar, i));
                        idx += 1;
                    }
                }
                for i in 0..no {
                    for j in 0..v {
                        F::madd(
                            &mut mat_l1[i * ob..(i + 1) * ob],
                            &p1v[j * ob..(j + 1) * ob],
                            self.o_ele(o, j, i),
                        );
                    }
                }
            }
            // constant term: y - P1(vinegar)
            self.quad_trimat_eval(&mut r_l1, p1, &vinegar, v);
            vec_add(&mut r_l1, &y[..ob]);

            // augmented rows: row i = equation i, column j = coefficient of oil variable j
            aug.iter_mut().for_each(|b| *b = 0);
            for i in 0..no {
                let row = &mut aug[i * rb..(i + 1) * rb];
                for j in 0..no {
                    F::set(row, j, F::get(&mat_l1[j * ob..(j + 1) * ob], i));
                }
                F::set(row, no, F::get(&r_l1, i));
            }
            let l1_succ = black_box(Self::gauss_elim(&mut aug, no, rb));
            // public: "vinegar system singular -> retry". A rejected vinegar is discarded and
            // never output, the accepted one is independent of the rejected attempts, so the
            // flag only reveals the number of attempts.
            if l1_succ == 0 {
                continue;
            }
            // back substitution (constant time)
            for i in 0..no {
                F::set(&mut x_o1, i, F::get(&aug[i * rb..(i + 1) * rb], no));
            }
            for i in (1..no).rev() {
                let xi = F::get(&x_o1, i);
                for j in 0..i {
                    let t = F::get(&x_o1, j) ^ F::mul(F::get(&aug[j * rb..(j + 1) * rb], i), xi);
                    F::set(&mut x_o1, j, t);
                }
            }
            found = true;
            break;
        }

        let result = if found {
            // w = T^-1 * x :  w = (vinegar + O * x_o1) || x_o1 ; signature = w || salt
            let mut sig = vec![0u8; sz.sig_bytes()];
            sig[..vb].copy_from_slice(&vinegar);
            sig[vb..vb + ob].copy_from_slice(&x_o1);
            Self::mat_prod(&mut y, o, vb, no, &x_o1);
            vec_add(&mut sig[..vb], &y[..vb]);
            sig[sz.n_byte..].copy_from_slice(&salt);
            Ok(sig)
        } else {
            Err(NcError::Internal)
        };

        memzero(&mut mat_l1);
        memzero(&mut vinegar);
        memzero(&mut r_l1);
        memzero(&mut y);
        memzero(&mut x_o1);
        memzero(&mut aug);
        memzero(&mut p1v);
        result
    }

    /// Signs `message` with a secret key in the format of `variant`.
    pub fn sign(&self, variant: Variant, message: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
        let s = &self.s;
        if sk.len() != s.sk_bytes(variant) {
            return Err(NcError::InvalidLength);
        }
        match variant {
            Variant::PkcSkc => {
                // expand O, P1 and P2 from the seed; S stays implicit
                let mut buf = self.derive_seed_and_o(sk);
                let (pk_seed, o) = buf.split_at(LEN_PKSEED);
                let mut p1p2 = vec![0u8; s.p1_byte + s.p2_byte];
                // public: pk_seed is part of the public key
                prng_public(pk_seed, &mut p1p2);
                let (p1, p2) = p1p2.split_at(s.p1_byte);
                let r = self.sign_core(sk, o, p1, p2, true, message);
                memzero(&mut buf);
                r
            }
            _ => {
                let (sk_seed, rest) = sk.split_at(LEN_SKSEED);
                let (o, rest) = rest.split_at(s.v_byte * s.o);
                let (p1, big_s) = rest.split_at(s.p1_byte);
                self.sign_core(sk_seed, o, p1, big_s, false, message)
            }
        }
    }

    /// Evaluates the public map at the signature vector `x` (public data).
    fn public_map(&self, y: &mut [u8], p1: &[u8], p2: &[u8], p3: &[u8], x: &[u8]) {
        let (v, no, ob) = (self.s.v, self.s.o, self.s.o_byte);
        let mut tmp = vec![0u8; ob];
        y[..ob].iter_mut().for_each(|b| *b = 0);
        let mut idx = 0;
        for i in 0..v {
            tmp.iter_mut().for_each(|b| *b = 0);
            for j in i..v {
                F::madd(&mut tmp, &p1[idx * ob..(idx + 1) * ob], F::get(x, j));
                idx += 1;
            }
            for j in 0..no {
                let s = (i * no + j) * ob;
                F::madd(&mut tmp, &p2[s..s + ob], F::get(x, v + j));
            }
            F::madd(&mut y[..ob], &tmp, F::get(x, i));
        }
        idx = 0;
        for i in 0..no {
            tmp.iter_mut().for_each(|b| *b = 0);
            for j in i..no {
                F::madd(&mut tmp, &p3[idx * ob..(idx + 1) * ob], F::get(x, v + j));
                idx += 1;
            }
            F::madd(&mut y[..ob], &tmp, F::get(x, v + i));
        }
    }

    /// Verifies a signature against a public key in the format of `variant`.
    pub fn verify(&self, variant: Variant, sig: &[u8], message: &[u8], pk: &[u8]) -> bool {
        let s = &self.s;
        if sig.len() != s.sig_bytes() || pk.len() != s.pk_bytes(variant) {
            return false;
        }
        let ob = s.o_byte;
        let mut digest_ck = vec![0u8; ob];
        match variant {
            Variant::Classic => {
                let (p1, rest) = pk.split_at(s.p1_byte);
                let (p2, p3) = rest.split_at(s.p2_byte);
                self.public_map(&mut digest_ck, p1, p2, p3, sig);
            }
            _ => {
                let (pk_seed, p3) = pk.split_at(LEN_PKSEED);
                let mut p1p2 = vec![0u8; s.p1_byte + s.p2_byte];
                prng_public(pk_seed, &mut p1p2);
                let (p1, p2) = p1p2.split_at(s.p1_byte);
                self.public_map(&mut digest_ck, p1, p2, p3, sig);
            }
        }
        let mut correct = vec![0u8; ob];
        let mut h = Shake256::new();
        h.absorb(message);
        h.absorb(&sig[s.n_byte..]);
        h.finalize();
        h.squeeze(&mut correct);
        let mut cc = 0u8;
        for (a, b) in digest_ck.iter().zip(correct.iter()) {
            cc |= a ^ b;
        }
        cc == 0
    }
}

//! Regular syndrome decoding instance: key generation, public matrix PRG, solution encoding
//! (port of `rsd.c`, `ct_utils.c` and the matrix / keygen PRGs of `sdith_prng.c`).

use crate::field::Fe;
use crate::params::Ext;
use nc_common::ct::{memzero, value_barrier_u64, wipe};

/// All-ones iff `a < b`, without a comparison on the (secret) operands.
#[inline]
pub(crate) fn mask_lt(a: u64, b: u64) -> u64 {
    // borrow out of a - b (Hacker's Delight 2-13)
    let d = a.wrapping_sub(b);
    let borrow = ((!a & b) | ((!a | b) & d)) >> 63;
    value_barrier_u64(borrow.wrapping_neg())
}

/// All-ones iff `a == b`, without a comparison on the (secret) operands.
#[inline]
pub(crate) fn mask_eq(a: u64, b: u64) -> u64 {
    let t = value_barrier_u64(a ^ b);
    let nonzero = (t | t.wrapping_neg()) >> 63;
    value_barrier_u64(nonzero.wrapping_sub(1))
}

/// Restoring division of a secret 32-bit dividend by a public divisor, branch free.
pub(crate) fn div_rem_u32(secret_n: u32, public_d: u32) -> (u32, u32) {
    assert!(public_d != 0);
    let mut rem: u64 = 0;
    let mut quo: u32 = 0;
    for i in (0..32).rev() {
        rem = (rem << 1) | ((secret_n >> i) & 1) as u64;
        // rem < 2^33, so the sign bit of rem - d is exactly the borrow
        let diff = rem.wrapping_sub(public_d as u64);
        let ge = value_barrier_u64((diff >> 63) ^ 1); // 1 iff rem >= d
        let m = ge.wrapping_neg();
        rem = (rem & !m) | (diff & m);
        quo |= (ge as u32) << i;
    }
    (quo, rem as u32)
}

/// Row-wise PRG of the public matrix H (`matrix_rng_*` in C): row `i` is the no-carry CTR
/// keystream of blocks `i * bpr ..`, truncated to `rsd_codim` bits.
pub(crate) struct MatrixRng {
    rk: Vec<u8>,
    bpr: usize,
}

impl MatrixRng {
    pub fn new(e: &Ext, seed: &[u8]) -> Self {
        let key = e.pad_block(seed);
        let mut rk = vec![0u8; e.cipher.rk_bytes()];
        e.cipher.key_schedule_many(&mut rk, &key[..e.cipher.block], 1);
        MatrixRng { rk, bpr: e.rsd_codim_slice / e.cipher.block }
    }

    /// Writes rows `first .. first + nrows` into `out` (`rsd_codim_slice` bytes per row).
    /// `first` may be secret: it only enters the cipher input.
    pub fn get_rows(&self, e: &Ext, out: &mut [u8], first: u64, nrows: usize) {
        let slice = e.rsd_codim_slice;
        let out = &mut out[..nrows * slice];
        let mut ctr = [0u8; 32];
        ctr[..8].copy_from_slice(&first.wrapping_mul(self.bpr as u64).to_le_bytes());
        e.cipher.ctr_nocarry(out, &self.rk, &ctr[..e.cipher.block]);
        // bits beyond rsd_codim are masked off (rsd_codim is a multiple of 8)
        for row in out.chunks_exact_mut(slice) {
            row[e.rsd_codim_bytes..].fill(0);
        }
    }
}

impl Drop for MatrixRng {
    fn drop(&mut self) {
        memzero(&mut self.rk);
    }
}

/// Generates the secret solution (one position in `[0, n/w)` per block) from `sk_seed` and the
/// syndrome `y = H x` (returned on `rsd_codim_bytes` bytes).
pub(crate) fn generate_instance(e: &Ext, sk_seed: &[u8], pk_seed: &[u8]) -> (Vec<u8>, Vec<u32>) {
    let c = &e.cipher;
    let bl = c.block;
    let npw = e.rsd_npw as u32;

    // keygen PRG: CTR keystream of the secret-key seed, read as little-endian u32
    let mut key = e.pad_block(sk_seed);
    let mut rk = vec![0u8; c.rk_bytes()];
    c.key_schedule_many(&mut rk, &key[..bl], 1);
    memzero(&mut key);
    let mut buf = vec![0u8; 4 * bl];
    let mut off = buf.len();
    let mut next_block: u64 = 0;

    let npw_max = u32::MAX - (u32::MAX % npw);
    let mut solution = vec![0u32; e.rsd_w];
    for s in solution.iter_mut() {
        let pos = loop {
            if off == buf.len() {
                let mut ctr = [0u8; 32];
                ctr[..8].copy_from_slice(&next_block.to_le_bytes());
                c.ctr_nocarry(&mut buf, &rk, &ctr[..bl]);
                next_block += 4;
                off = 0;
            }
            let pos = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            off += 4;
            // The rejection flag is computed branch free, then only that bit is declassified.
            let reject = !mask_lt(pos as u64, npw_max as u64) & 1;
            // public: whether a draw is rejected is independent of the accepted value
            // (rejection sampling); the number of retries reveals nothing about the solution.
            if reject == 0 {
                break pos;
            }
        };
        let (_quo, rem) = div_rem_u32(pos, npw);
        *s = rem;
    }
    memzero(&mut buf);
    memzero(&mut rk);

    // y = H x with H = (I | R): both arms are evaluated for every block and a mask keeps
    // the one that counts (the position is secret).
    let pk_rng = MatrixRng::new(e, pk_seed);
    let col_bytes = e.rsd_codim_bytes;
    let mut y = vec![0u8; col_bytes];
    let mut h_row = vec![0u8; e.rsd_codim_slice];
    for (i, &si) in solution.iter().enumerate() {
        let real_index = (i as u64) * (npw as u64) + si as u64;
        let in_id = mask_lt(real_index, e.rsd_codim as u64); // ~0 on the identity block
        let in_rnd = !in_id; // ~0 on the random block
        pk_rng.get_rows(e, &mut h_row, real_index.wrapping_sub(e.rsd_codim as u64) & in_rnd, 1);
        let m8 = in_rnd as u8;
        for (yb, hb) in y.iter_mut().zip(h_row.iter()) {
            *yb ^= *hb & m8;
        }
        // flip bit real_index at a secret position: every byte is touched
        let bitpos = real_index & in_id;
        let target_byte = bitpos >> 3;
        let bit = 1u8 << (bitpos & 7);
        for (j, yb) in y.iter_mut().enumerate() {
            *yb ^= bit & (mask_eq(j as u64, target_byte) as u8) & (in_id as u8);
        }
    }
    memzero(&mut h_row);
    (y, solution)
}

/// Unary (one-hot per mux level) encoding of the solution; constant time in the solution.
pub(crate) fn encode_solution(e: &Ext, solution: &[u32]) -> Vec<u8> {
    let nbytes = (e.rsd_w * e.mux_inputs).div_ceil(8);
    let mut sol = vec![0u8; nbytes];
    let mut bitpos = 0usize;
    for &s in solution.iter() {
        let mut si = s;
        for &arj in e.p.mux_arities.iter() {
            assert!((2..32).contains(&arj));
            let (q, sij) = div_rem_u32(si, arj as u32);
            si = q;
            // (sij == 0) ? 0 : 1 << (sij - 1), with no test
            let one_hot = (1u32 << sij) >> 1;
            // xor the arj-1 bit field at its public offset
            let nbits = arj - 1;
            let first_byte = bitpos >> 3;
            let shift = bitpos & 7;
            let nb = (shift + nbits + 7) >> 3;
            let field_mask = (1u32 << nbits) - 1;
            let shifted = ((one_hot & field_mask) as u64) << shift;
            for k in 0..nb {
                sol[first_byte + k] ^= (shifted >> (8 * k)) as u8;
            }
            bitpos += nbits;
        }
    }
    sol
}

/// Expands the public key and multiplies it by the challenge: returns the `rsd_n` elements
/// `chall_a * H` (column by column) and `<y, chall_a>`. Public data only.
pub(crate) fn public_key_times_challenge(e: &Ext, chall_a: &[u8], pk_seed: &[u8], y: &[u8]) -> (Vec<u8>, Fe) {
    let f = &e.field;
    let lb = e.lb;
    let limbs = e.rsd_codim_limbs;
    const TWO: Fe = [2, 0, 0, 0];

    let mut y_full = vec![0u8; limbs * lb];
    y_full[..e.rsd_codim_bytes].copy_from_slice(&y[..e.rsd_codim_bytes]);
    let chall_a_y = f.dot(&y_full, chall_a, limbs);

    let mut out = vec![0u8; e.rsd_n * lb];
    // identity block of H: chall_a[i] * X^j
    let mut pos = 0usize;
    let mut s = e.rsd_codim;
    for i in 0..limbs {
        let block_s = e.lambda.min(s);
        let mut cur = f.load(&chall_a[i * lb..]);
        f.store(&mut out[pos * lb..], &cur);
        pos += 1;
        for _ in 1..block_s {
            cur = f.mul(&cur, &TWO);
            f.store(&mut out[pos * lb..], &cur);
            pos += 1;
        }
        s -= block_s;
    }
    debug_assert_eq!(pos, e.rsd_codim);
    // random block of H: each row (rsd_codim bits, read as rsd_codim_limbs field elements)
    // times the challenge
    let n_minus_k = e.rsd_n - e.rsd_codim;
    let rng = MatrixRng::new(e, pk_seed);
    let slice = e.rsd_codim_slice;
    const CHUNK: usize = 256;
    let mut rows = vec![0u8; CHUNK * slice];
    let mut i = 0;
    while i < n_minus_k {
        let m = (n_minus_k - i).min(CHUNK);
        rng.get_rows(e, &mut rows, i as u64, m);
        for r in 0..m {
            let acc = f.dot(&rows[r * slice..], chall_a, limbs);
            f.store(&mut out[(e.rsd_codim + i + r) * lb..], &acc);
        }
        i += m;
    }
    (out, chall_a_y)
}

/// Wipes a vector of secret words.
pub(crate) fn wipe_u32(v: &mut [u32]) {
    wipe(v);
}

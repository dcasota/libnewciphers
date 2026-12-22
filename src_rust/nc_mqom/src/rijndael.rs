//! Constant-time Rijndael-256 (256-bit block, 256-bit key) for the category 3 and 5 sets.
//!
//! This is the bitsliced implementation of `nc_sdith::cipher` (itself a port of
//! `src/sdith/ct/ct_rijndael.c`), copied because that module is private to its crate: the
//! state of 64 bytes (2 blocks) is kept in byte form; SubBytes transposes it into 8 bit
//! planes (BearSSL `ortho`) and evaluates the Boyar-Peralta S-box circuit; ShiftRows is a
//! fixed public byte permutation; MixColumns uses a branch-free SWAR `xtime`. There is no
//! table indexed by secret data and no secret-dependent branch. It is several times faster
//! than the general-purpose `nc_rijndael256` crate, which matters because the one-tree
//! parameter sets run one key schedule per GGM node. Round keys use the standard byte layout
//! (round key `r` = bytes `32 * r .. 32 * r + 32`). The unit test checks it against
//! `nc_rijndael256`.

use nc_common::ct::memzero;

/// Boyar-Peralta bitsliced AES S-box (BearSSL `br_aes_ct64_bitslice_Sbox`).
#[allow(clippy::many_single_char_names)]
fn sbox_bitsliced(q: &mut [u64; 8]) {
    let x0 = q[7];
    let x1 = q[6];
    let x2 = q[5];
    let x3 = q[4];
    let x4 = q[3];
    let x5 = q[2];
    let x6 = q[1];
    let x7 = q[0];
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;
    q[7] = s0;
    q[6] = s1;
    q[5] = s2;
    q[4] = s3;
    q[3] = s4;
    q[2] = s5;
    q[1] = s6;
    q[0] = s7;
}

#[inline(always)]
fn swapn(cl: u64, ch: u64, s: u32, x: &mut u64, y: &mut u64) {
    let a = *x;
    let b = *y;
    *x = (a & cl) | ((b & cl) << s);
    *y = ((a & ch) >> s) | (b & ch);
}

/// BearSSL `br_aes_ct64_ortho`: an involution that turns 8 words of 8 bytes into 8 bit planes.
fn ortho(q: &mut [u64; 8]) {
    macro_rules! sw {
        ($cl:expr, $ch:expr, $s:expr, $i:expr, $j:expr) => {{
            let (mut a, mut b) = (q[$i], q[$j]);
            swapn($cl, $ch, $s, &mut a, &mut b);
            q[$i] = a;
            q[$j] = b;
        }};
    }
    sw!(0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 1, 0, 1);
    sw!(0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 1, 2, 3);
    sw!(0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 1, 4, 5);
    sw!(0x5555555555555555, 0xAAAAAAAAAAAAAAAA, 1, 6, 7);
    sw!(0x3333333333333333, 0xCCCCCCCCCCCCCCCC, 2, 0, 2);
    sw!(0x3333333333333333, 0xCCCCCCCCCCCCCCCC, 2, 1, 3);
    sw!(0x3333333333333333, 0xCCCCCCCCCCCCCCCC, 2, 4, 6);
    sw!(0x3333333333333333, 0xCCCCCCCCCCCCCCCC, 2, 5, 7);
    sw!(0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0, 4, 0, 4);
    sw!(0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0, 4, 1, 5);
    sw!(0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0, 4, 2, 6);
    sw!(0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0, 4, 3, 7);
}

/// AES S-box applied to all 64 bytes of `st`, constant time.
fn subbytes64(st: &mut [u8; 64]) {
    let mut q = [0u64; 8];
    for (i, w) in q.iter_mut().enumerate() {
        *w = u64::from_le_bytes(st[8 * i..8 * i + 8].try_into().unwrap());
    }
    ortho(&mut q);
    sbox_bitsliced(&mut q);
    ortho(&mut q);
    for (i, w) in q.iter().enumerate() {
        st[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    nc_common::ct::wipe(&mut q);
}

/// MixColumns on one column word (byte i = row i), branch-free xtime.
#[inline(always)]
fn mix_column(x: u32) -> u32 {
    let r1 = x.rotate_right(8);
    let r2 = x.rotate_right(16);
    let r3 = x.rotate_right(24);
    let t = x ^ r1;
    let xt = ((t & 0x7f7f7f7f) << 1) ^ (((t >> 7) & 0x01010101).wrapping_mul(0x1b));
    xt ^ r1 ^ r2 ^ r3
}

const RCON: [u8; 14] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d,
];

/// Rijndael-256-256 (`block == 32`, 14 rounds): public description of the cipher (no key).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Cipher {
    /// Block size and key size in bytes (16 or 32).
    pub block: usize,
    rounds: usize,
    /// ShiftRows as a public permutation of the 64 state bytes.
    perm: [u8; 64],
}

impl Cipher {
    pub fn rijndael256() -> Self {
        const SHIFT: [usize; 4] = [0, 1, 3, 4]; // Nb = 8: C1 = 1, C2 = 3, C3 = 4
        let mut perm = [0u8; 64];
        for b in 0..2 {
            for c in 0..8 {
                for i in 0..4 {
                    perm[32 * b + 4 * c + i] = (32 * b + 4 * ((c + SHIFT[i]) & 7) + i) as u8;
                }
            }
        }
        Cipher {
            block: 32,
            rounds: 14,
            perm,
        }
    }

    /// Size of an expanded key in bytes (176 or 480).
    pub fn rk_bytes(&self) -> usize {
        self.block * (self.rounds + 1)
    }

    /// Number of blocks of one bitsliced batch (4 or 2).
    fn per_batch(&self) -> usize {
        64 / self.block
    }

    /// Expands `n` independent keys (`keys` = n * block bytes) into `n` round-key buffers
    /// (`out` = n * rk_bytes). The SubWord steps of up to 16 keys share one bitsliced S-box
    /// evaluation; the result is the standard key schedule of each key.
    pub fn key_schedule_many(&self, out: &mut [u8], keys: &[u8], n: usize) {
        let nk = self.block / 4;
        let total = nk * (self.rounds + 1);
        let rkb = self.rk_bytes();
        debug_assert!(keys.len() >= n * self.block && out.len() >= n * rkb);
        let mut done = 0;
        while done < n {
            let m = (n - done).min(16);
            let out = &mut out[done * rkb..(done + m) * rkb];
            let keys = &keys[done * self.block..(done + m) * self.block];
            for k in 0..m {
                out[k * rkb..k * rkb + self.block]
                    .copy_from_slice(&keys[k * self.block..(k + 1) * self.block]);
            }
            let mut st = [0u8; 64];
            let mut i = nk;
            while i < total {
                // i is public. Words i (rot + sub + rcon) and, for Nk = 8, i + 4 (sub).
                let phases: &[usize] = if nk == 8 { &[0, 4] } else { &[0] };
                for &ph in phases {
                    // words i+ph .. need SubWord of word (i + ph - 1)
                    for k in 0..m {
                        let p = k * rkb + 4 * (i + ph - 1);
                        let mut t = u32::from_le_bytes(out[p..p + 4].try_into().unwrap());
                        if ph == 0 {
                            t = t.rotate_right(8);
                        }
                        st[4 * k..4 * k + 4].copy_from_slice(&t.to_le_bytes());
                    }
                    subbytes64(&mut st);
                    for k in 0..m {
                        let mut t = u32::from_le_bytes(st[4 * k..4 * k + 4].try_into().unwrap());
                        if ph == 0 {
                            t ^= RCON[i / nk - 1] as u32;
                        }
                        // w[j] = w[j - nk] ^ t, then the following words chain with plain xors
                        let lim = if nk == 8 { 4 } else { nk };
                        for d in 0..lim {
                            let j = i + ph + d;
                            let p = k * rkb + 4 * j;
                            let prev = u32::from_le_bytes(
                                out[p - 4 * nk..p - 4 * nk + 4].try_into().unwrap(),
                            );
                            let cur = if d == 0 {
                                prev ^ t
                            } else {
                                prev ^ u32::from_le_bytes(out[p - 4..p].try_into().unwrap())
                            };
                            out[p..p + 4].copy_from_slice(&cur.to_le_bytes());
                        }
                    }
                }
                i += nk;
            }
            memzero(&mut st);
            done += m;
        }
    }

    /// Encrypts `n <= per_batch` blocks held in `st` (block b at `st[b * block ..]`), block b
    /// under the round keys `rk_for(b)`.
    fn enc_batch<'a>(
        &self,
        st: &mut [u8; 64],
        n: usize,
        base: usize,
        rk_for: &impl Fn(usize) -> &'a [u8],
    ) {
        let bl = self.block;
        let mut tmp = [0u8; 64];
        for r in 0..=self.rounds {
            if r > 0 {
                subbytes64(st);
                for (t, &p) in tmp.iter_mut().zip(self.perm.iter()) {
                    *t = st[p as usize]; // public permutation (ShiftRows)
                }
                if r < self.rounds {
                    for k in 0..16 {
                        let w = u32::from_le_bytes(tmp[4 * k..4 * k + 4].try_into().unwrap());
                        st[4 * k..4 * k + 4].copy_from_slice(&mix_column(w).to_le_bytes());
                    }
                } else {
                    st.copy_from_slice(&tmp);
                }
            }
            for b in 0..n {
                let rk = &rk_for(base + b)[bl * r..bl * r + bl];
                for (s, k) in st[bl * b..bl * b + bl].iter_mut().zip(rk.iter()) {
                    *s ^= *k;
                }
            }
        }
        memzero(&mut tmp);
    }

    /// Encrypts every block of `data` in place (ECB); block `b` uses the round keys `rk_for(b)`.
    pub fn encrypt_many<'a>(&self, data: &mut [u8], rk_for: impl Fn(usize) -> &'a [u8]) {
        let bl = self.block;
        debug_assert!(data.len() % bl == 0);
        let nblocks = data.len() / bl;
        let pb = self.per_batch();
        let mut st = [0u8; 64];
        let mut i = 0;
        while i < nblocks {
            let n = (nblocks - i).min(pb);
            st.fill(0);
            st[..n * bl].copy_from_slice(&data[i * bl..(i + n) * bl]);
            self.enc_batch(&mut st, n, i, &rk_for);
            data[i * bl..(i + n) * bl].copy_from_slice(&st[..n * bl]);
            i += n;
        }
        memzero(&mut st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_nc_rijndael256() {
        let c = Cipher::rijndael256();
        // several keys, several blocks per key (odd counts exercise partial batches)
        let keys: Vec<u8> = (0..32 * 5).map(|i| (i * 7 + 3) as u8).collect();
        let mut rks = vec![0u8; 5 * c.rk_bytes()];
        c.key_schedule_many(&mut rks, &keys, 5);
        let rkb = c.rk_bytes();
        for k in 0..5 {
            let mut data: Vec<u8> = (0..32 * 3).map(|i| (i * 13 + k) as u8).collect();
            let mut expected = data.clone();
            c.encrypt_many(&mut data, |_| &rks[k * rkb..(k + 1) * rkb]);
            let reference = nc_rijndael256::Rijndael256::new(&keys[32 * k..32 * k + 32]).unwrap();
            reference.encrypt_blocks(&mut expected);
            assert_eq!(data, expected, "key {k}");
        }
        // one block per key (the multi-key path of the GGM tree)
        let mut data: Vec<u8> = (0..32 * 5).map(|i| (i * 31 + 9) as u8).collect();
        let mut expected = data.clone();
        c.encrypt_many(&mut data, |b| &rks[b * rkb..(b + 1) * rkb]);
        for k in 0..5 {
            let reference = nc_rijndael256::Rijndael256::new(&keys[32 * k..32 * k + 32]).unwrap();
            reference.encrypt_blocks(&mut expected[32 * k..32 * k + 32]);
        }
        assert_eq!(data, expected);
    }
}

//! Key generation, signing and verification (`mayo.c` of the C library).

use crate::arith::*;
use crate::params::Params;
use nc_common::aes::Aes;
use nc_common::ct::{memzero, wipe};
use nc_common::keccak::shake256;
use nc_common::{randombytes, NcError};

/// Bytes of the lambda seed taken from the SHAKE stream that also produces `t`.
const LAMBDA_SEED_BYTES: usize = 32;
const F_TAIL_LEN: usize = 4;

fn decode(m: &[u8], mdec: &mut [u8], mdeclen: usize) {
    for i in 0..mdeclen / 2 {
        mdec[2 * i] = m[i] & 0xf;
        mdec[2 * i + 1] = m[i] >> 4;
    }
    if mdeclen % 2 == 1 {
        mdec[mdeclen - 1] = m[mdeclen / 2] & 0x0f;
    }
}

fn encode(m: &[u8], menc: &mut [u8], mlen: usize) {
    for i in 0..mlen / 2 {
        menc[i] = m[2 * i] | (m[2 * i + 1] << 4);
    }
    if mlen % 2 == 1 {
        menc[mlen / 2] = m[mlen - 1];
    }
}

/// Spreads `vecs` packed m-vectors (`m/2` bytes each) into limbs (little-endian).
fn unpack_m_vecs(input: &[u8], out: &mut [u64], vecs: usize, m: usize) {
    let mvl = m.div_ceil(16);
    let mut buf = [0u8; 8];
    for i in 0..vecs {
        let src = &input[i * m / 2..i * m / 2 + m / 2];
        for (l, chunk) in src.chunks(8).enumerate() {
            buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            out[i * mvl + l] = u64::from_le_bytes(buf);
        }
        for l in (m / 2).div_ceil(8)..mvl {
            out[i * mvl + l] = 0;
        }
    }
    memzero(&mut buf);
}

fn pack_m_vecs(input: &[u64], out: &mut [u8], vecs: usize, m: usize) {
    let mvl = m.div_ceil(16);
    for i in 0..vecs {
        let dst = &mut out[i * m / 2..i * m / 2 + m / 2];
        for (l, chunk) in dst.chunks_mut(8).enumerate() {
            chunk.copy_from_slice(&input[i * mvl + l].to_le_bytes()[..chunk.len()]);
        }
    }
}

/// Expands `P1 || P2` from the public seed with AES-128-CTR into `p` (limbs).
fn expand_p1_p2(p: &Params, out: &mut [u64], seed_pk: &[u8]) {
    let nbytes = p.p1_bytes + p.p2_bytes;
    let mut ks = vec![0u8; nbytes];
    let aes = Aes::new(&seed_pk[..p.pk_seed_bytes]).expect("16-byte seed");
    let mut ctr = [0u8; 16];
    aes.ctr_keystream_be32(&mut ctr, &mut ks);
    unpack_m_vecs(&ks, out, (p.p1_limbs() + p.p2_limbs()) / p.m_vec_limbs, p.m);
}

/// The hash-derived linear term: `n` m-vectors from AES-128 keyed with the first half of the
/// seed, block `j` being `AES(key, IV xor j)` with `j` big-endian in the last four IV bytes.
/// Everything here is public (derived from the message digest and the salt).
fn derive_lambda(p: &Params, seed: &[u8]) -> Vec<u64> {
    let nbytes = p.n * p.m / 2;
    let nblocks = nbytes.div_ceil(16);
    let iv = &seed[16..32];
    let iv_ctr = u32::from_be_bytes([iv[12], iv[13], iv[14], iv[15]]);
    let mut ks = vec![0u8; nblocks * 16];
    for (b, block) in ks.chunks_exact_mut(16).enumerate() {
        block[..12].copy_from_slice(&iv[..12]);
        block[12..].copy_from_slice(&(iv_ctr ^ (b as u32)).to_be_bytes());
    }
    let aes = Aes::new(&seed[..16]).expect("16-byte key");
    aes.encrypt_blocks(&mut ks);
    let mut lambda = vec![0u64; p.n * p.m_vec_limbs];
    unpack_m_vecs(&ks, &mut lambda, p.n, p.m);
    lambda
}

/// `y = t - (the whipped sum of vPv)`, with `t` nibble-packed.
fn compute_rhs(p: &Params, vpv: &[u64], t: &[u8], y: &mut [u8]) {
    let (m, k, mvl) = (p.m, p.k, p.m_vec_limbs);
    let top_pos = ((m - 1) % 16) * 4;
    let mut temp = vec![0u64; mvl];
    let mut ftail = [0u64; 1];
    for (jj, &ft) in p.f_tail[..F_TAIL_LEN].iter().enumerate() {
        ftail[0] |= (ft as u64) << (4 * jj);
    }
    for l in (0..k * (k + 1) / 2).rev() {
        let row = p.whip_pos[2 * l] as usize;
        let col = p.whip_pos[2 * l + 1] as usize;
        // multiply by z (shift up one nibble)
        let top = ((temp[mvl - 1] >> top_pos) % 16) as u8;
        temp[mvl - 1] <<= 4;
        for kk in (0..mvl - 1).rev() {
            temp[kk + 1] ^= temp[kk] >> 60;
            temp[kk] <<= 4;
        }
        // reduce mod f(z)
        vec_mul_add(&ftail, top, &mut temp[..1]);

        // public: row and col come from the fixed schedule
        let s = (row * k + col) * mvl;
        vec_add(&vpv[s..s + mvl], &mut temp);
        if row != col {
            let s = (col * k + row) * mvl;
            vec_add(&vpv[s..s + mvl], &mut temp);
        }
    }
    for i in (0..m).step_by(2) {
        let tb = (temp[(i / 2) / 8] >> (8 * ((i / 2) % 8))) as u8;
        let b = t[i / 2] ^ tb;
        y[i] = b & 0xF;
        y[i + 1] = b >> 4;
    }
    wipe(&mut temp);
}

/// Builds the matrix `A` of the linear system from the whipped `M_i` (`vtl`, k*o m-vectors).
fn compute_a(p: &Params, vtl: &mut [u64], a_out: &mut [u8]) {
    let (m, k, o, mvl, a_cols) = (p.m, p.k, p.o, p.m_vec_limbs, p.a_cols());
    let a_width = (o * k).div_ceil(16) * 16;
    let labels = k * (k + 1) / 2;
    let limb_rows = (m + labels).div_ceil(16) + 1;
    let mut a = vec![0u64; a_width * limb_rows];

    if m % 16 != 0 {
        let mask = (1u64 << ((m % 16) * 4)) - 1;
        for i in 0..o * k {
            vtl[i * mvl + mvl - 1] &= mask;
        }
    }

    // label l puts its pair at row offset l: l/16 limb-rows plus 4*(l%16) bits
    for l in 0..labels {
        let row = p.whip_pos[2 * l] as usize;
        let col = p.whip_pos[2 * l + 1] as usize;
        let uses = if row != col { 2 } else { 1 };
        for e in 0..uses {
            let (j, at) = if e == 1 { (row, col) } else { (col, row) };
            let row0 = l / 16;
            let acol = o * at;
            let bits = 4 * (l % 16);
            let mj = &vtl[j * mvl * o..(j + 1) * mvl * o];
            for c in 0..o {
                for limb in 0..mvl {
                    let v = mj[c * mvl + limb];
                    a[(row0 + limb) * a_width + acol + c] ^= v << bits;
                    if bits > 0 {
                        a[(row0 + limb + 1) * a_width + acol + c] ^= v >> (64 - bits);
                    }
                }
            }
        }
    }

    let nblocks = a_width * (m + labels).div_ceil(16) / 16;
    for b in 0..nblocks {
        transpose_16x16_nibbles(&mut a[16 * b..16 * b + 16]);
    }

    // fold the tail rows m.. into the rows below them, one GF(16) multiply per tap
    let ft_blocks = |n: usize| n.div_ceil(16) * 16;
    let src_off = m % 16;
    let src_block = m / 16;
    let src_words = ft_blocks(src_off + labels);
    let dst_words = ft_blocks(labels + F_TAIL_LEN - 1);
    let mut ft_src = vec![0u64; src_words];
    let mut ft_dst = vec![0u64; dst_words];
    for c in (0..a_width).step_by(16) {
        for b in (0..src_words).step_by(16) {
            let s = (src_block + b / 16) * a_width + c;
            ft_src[b..b + 16].copy_from_slice(&a[s..s + 16]);
        }
        ft_dst.iter_mut().for_each(|x| *x = 0);
        for t in 0..F_TAIL_LEN {
            // public: a zero tap adds nothing
            if p.f_tail[t] != 0 {
                gf16_mulc_xor(
                    &mut ft_dst[t..t + labels],
                    &ft_src[src_off..src_off + labels],
                    p.f_tail[t],
                );
            }
        }
        for b in (0..dst_words).step_by(16) {
            for i in 0..16 {
                a[(b / 16) * a_width + c + i] ^= ft_dst[b + i];
            }
        }
    }
    wipe(&mut ft_src);
    wipe(&mut ft_dst);

    for row in 0..m {
        let base = (row & !15) * a_width / 16 + (row & 15);
        for c in 0..a_cols - 1 {
            let w = a[base + (c & !15)];
            a_out[a_cols * row + c] = ((w >> (4 * (c & 15))) & 0xF) as u8;
        }
    }
    wipe(&mut a);
}

/// The expanded secret key used by one signature (implicit `L`).
struct ExpandedSk {
    p: Vec<u64>, // P1 || P2
    o: Vec<u8>,
    seed: Vec<u8>,
}

impl Drop for ExpandedSk {
    fn drop(&mut self) {
        memzero(&mut self.o);
        memzero(&mut self.seed);
    }
}

fn expand_sk(p: &Params, csk: &[u8]) -> ExpandedSk {
    let mut s = vec![0u8; p.pk_seed_bytes + p.o_bytes];
    shake256(&csk[..p.sk_seed_bytes], &mut s);
    let mut o = vec![0u8; p.v * p.o];
    decode(&s[p.pk_seed_bytes..], &mut o, p.v * p.o);
    let mut pp = vec![0u64; p.p1_limbs() + p.p2_limbs()];
    // public: seed_pk is part of the public key
    expand_p1_p2(p, &mut pp, &s[..p.pk_seed_bytes]);
    memzero(&mut s);
    ExpandedSk {
        p: pp,
        o,
        seed: csk[..p.sk_seed_bytes].to_vec(),
    }
}

/// Generates a key pair: `(compact public key, compact secret key)`.
pub fn keypair(p: &Params) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let mvl = p.m_vec_limbs;
    let mut csk = vec![0u8; p.csk_bytes];
    if let Err(e) = randombytes(&mut csk[..p.sk_seed_bytes]) {
        // the buffer content is unspecified after a failure: do not leave it behind
        memzero(&mut csk);
        return Err(e);
    }

    let mut s = vec![0u8; p.pk_seed_bytes + p.o_bytes];
    shake256(&csk[..p.sk_seed_bytes], &mut s);
    let mut o = vec![0u8; p.v * p.o];
    decode(&s[p.pk_seed_bytes..], &mut o, p.v * p.o);

    let mut pp = vec![0u64; p.p1_limbs() + p.p2_limbs()];
    // public: seed_pk is part of the public key
    expand_p1_p2(p, &mut pp, &s[..p.pk_seed_bytes]);
    let (p1, p2) = pp.split_at_mut(p.p1_limbs());

    let mut p3 = vec![0u64; p.o * p.o * mvl];
    compute_p3(p, p1, p2, &o, &mut p3);

    let mut cpk = vec![0u8; p.cpk_bytes];
    cpk[..p.pk_seed_bytes].copy_from_slice(&s[..p.pk_seed_bytes]);
    let mut p3_upper = vec![0u64; p.p3_limbs()];
    m_upper(p, &p3, &mut p3_upper, p.o);
    pack_m_vecs(
        &p3_upper,
        &mut cpk[p.pk_seed_bytes..],
        p.p3_limbs() / mvl,
        p.m,
    );

    memzero(&mut s);
    memzero(&mut o);
    wipe(p2);
    wipe(&mut p3);
    Ok((cpk, csk))
}

/// Signs `msg` with the compact secret key; returns the detached signature.
pub fn sign(p: &Params, msg: &[u8], csk: &[u8]) -> Result<Vec<u8>, NcError> {
    if csk.len() != p.csk_bytes {
        return Err(NcError::InvalidLength);
    }
    let sk = expand_sk(p, csk);
    let (n, o, k, v, mvl, a_cols) = (p.n, p.o, p.k, p.v, p.m_vec_limbs, p.a_cols());
    let (p1, p2) = sk.p.split_at(p.p1_limbs());

    let dsb = p.digest_bytes + p.salt_bytes;
    let mut tmp = vec![0u8; dsb + p.sk_seed_bytes + 1];
    shake256(msg, &mut tmp[..p.digest_bytes]);

    // choose the randomizer
    if let Err(e) = randombytes(&mut tmp[p.digest_bytes..dsb]) {
        memzero(&mut tmp);
        return Err(e);
    }

    // hashing to salt
    tmp[dsb..dsb + p.sk_seed_bytes].copy_from_slice(&sk.seed);
    let mut salt = vec![0u8; p.salt_bytes];
    shake256(&tmp[..dsb + p.sk_seed_bytes], &mut salt);
    // public: the salt is copied into the signature

    // hashing to t (and the lambda seed)
    tmp[p.digest_bytes..dsb].copy_from_slice(&salt);
    let mut tenc = vec![0u8; p.m_bytes + LAMBDA_SEED_BYTES];
    shake256(&tmp[..dsb], &mut tenc);
    let lambda = derive_lambda(p, &tenc[p.m_bytes..]);

    let mut vbuf = vec![0u8; k * p.v_bytes + p.r_bytes];
    let mut vdec = vec![0u8; v * k];
    let mut a = vec![0u8; (p.m.div_ceil(8) * 8) * a_cols + 32];
    let mut vpv = vec![0u64; k * k * mvl];
    let mut mtmp = vec![0u64; k * o * mvl];
    let mut y = vec![0u8; p.m];
    let mut r = vec![0u8; k * o + 1];
    let mut x = vec![0u8; k * n];
    let mut sol_found = false;

    for ctr in 0..=255u8 {
        tmp[dsb + p.sk_seed_bytes] = ctr;
        shake256(&tmp, &mut vbuf);

        for i in 0..k {
            decode(&vbuf[i * p.v_bytes..], &mut vdec[i * v..(i + 1) * v], v);
        }

        calculate_m_and_vpv(p, p1, p2, &sk.o, &vdec, &lambda, &mut mtmp, &mut vpv);
        compute_rhs(p, &vpv, &tenc, &mut y);
        compute_a(p, &mut mtmp, &mut a);

        decode(&vbuf[k * p.v_bytes..], &mut r, k * o);

        if sample_solution(p, &mut a, &y, &r, &mut x) {
            sol_found = true;
            break;
        }
        mtmp.iter_mut().for_each(|w| *w = 0);
        vpv.iter_mut().for_each(|w| *w = 0);
        a.iter_mut().for_each(|w| *w = 0);
    }

    let result = if sol_found {
        // s_i = [ v_i + O x_i | x_i ]
        let mut s = vec![0u8; k * n];
        let mut ox = vec![0u8; v];
        for i in 0..k {
            mat_vec_mul(&sk.o, &x[i * o..(i + 1) * o], &mut ox, o, v);
            for j in 0..v {
                s[i * n + j] = vdec[i * v + j] ^ ox[j];
            }
            s[i * n + v..(i + 1) * n].copy_from_slice(&x[i * o..(i + 1) * o]);
        }
        memzero(&mut ox);
        let mut sig = vec![0u8; p.sig_bytes];
        encode(&s, &mut sig, n * k);
        sig[p.sig_bytes - p.salt_bytes..].copy_from_slice(&salt);
        Ok(sig)
    } else {
        Err(NcError::Internal)
    };

    memzero(&mut vbuf);
    memzero(&mut vdec);
    memzero(&mut a);
    memzero(&mut r);
    memzero(&mut tmp);
    wipe(&mut mtmp);
    wipe(&mut vpv);
    memzero(&mut y);
    memzero(&mut x);
    result
}

/// Verifies a detached signature. Everything handled here is public.
pub fn verify(p: &Params, sig: &[u8], msg: &[u8], cpk: &[u8]) -> bool {
    if sig.len() != p.sig_bytes || cpk.len() != p.cpk_bytes {
        return false;
    }
    let (n, k, mvl) = (p.n, p.k, p.m_vec_limbs);

    // expand the public key
    let mut epk = vec![0u64; p.p1_limbs() + p.p2_limbs() + p.p3_limbs()];
    expand_p1_p2(p, &mut epk, cpk);
    let (p12, p3) = epk.split_at_mut(p.p1_limbs() + p.p2_limbs());
    unpack_m_vecs(&cpk[p.pk_seed_bytes..], p3, p.p3_limbs() / mvl, p.m);
    let (p1, p2) = p12.split_at(p.p1_limbs());

    let dsb = p.digest_bytes + p.salt_bytes;
    let mut tmp = vec![0u8; dsb];
    shake256(msg, &mut tmp[..p.digest_bytes]);
    tmp[p.digest_bytes..].copy_from_slice(&sig[p.sig_bytes - p.salt_bytes..]);
    let mut tenc = vec![0u8; p.m_bytes + LAMBDA_SEED_BYTES];
    shake256(&tmp, &mut tenc);
    let lambda = derive_lambda(p, &tenc[p.m_bytes..]);

    let mut s = vec![0u8; k * n];
    decode(sig, &mut s, k * n);

    let mut sps = vec![0u64; k * k * mvl];
    calculate_ps_sps(p, p1, p2, p3, &s, &lambda, &mut sps);
    let mut y = vec![0u8; p.m];
    compute_rhs(p, &sps, &tenc, &mut y);

    let mut diff = 0u8;
    for b in y.iter() {
        diff |= *b;
    }
    diff == 0
}

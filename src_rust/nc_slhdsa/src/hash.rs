//! The hash-function instantiations of FIPS 205 section 11 (SHAKE and SHA-2), the ADRS
//! structure, and the pre-hash functions of HashSLH-DSA.
//!
//! None of these functions branches on secret data: SHA-2 and Keccak are branch-free, and the
//! only choices made here depend on the (public) parameter set.

use nc_common::ct::memzero;
use nc_common::keccak::{Sha3, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
use nc_common::sha2::{Sha224, Sha256, Sha384, Sha512};

/// Largest security parameter `n` in bytes.
pub(crate) const MAX_N: usize = 32;
/// Largest message-digest length `m` in bytes.
pub(crate) const MAX_M: usize = 49;

/// The parameters of one SLH-DSA parameter set (FIPS 205 Table 2; `lg_w = 4` everywhere).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Params {
    pub n: usize,
    pub h: u32,
    pub d: u32,
    pub hp: u32,
    pub a: u32,
    pub k: u32,
    pub m: usize,
    /// `true` for the SHA-2 instantiation, `false` for SHAKE.
    pub sha2: bool,
}

impl Params {
    /// Number of WOTS+ chains: `len1 + len2 = 2n + 3` for `lg_w = 4`.
    pub const fn len(&self) -> usize {
        2 * self.n + 3
    }
    pub const fn pk_bytes(&self) -> usize {
        2 * self.n
    }
    pub const fn sk_bytes(&self) -> usize {
        4 * self.n
    }
    pub const fn fors_bytes(&self) -> usize {
        (self.k * (1 + self.a)) as usize * self.n
    }
    pub const fn xmss_bytes(&self) -> usize {
        (self.hp as usize + self.len()) * self.n
    }
    pub const fn sig_bytes(&self) -> usize {
        self.n + self.fors_bytes() + self.d as usize * self.xmss_bytes()
    }
}

// Address types (FIPS 205 section 4.2).
pub(crate) const WOTS_HASH: u32 = 0;
pub(crate) const WOTS_PK: u32 = 1;
pub(crate) const TREE: u32 = 2;
pub(crate) const FORS_TREE: u32 = 3;
pub(crate) const FORS_ROOTS: u32 = 4;
pub(crate) const WOTS_PRF: u32 = 5;
pub(crate) const FORS_PRF: u32 = 6;

/// The 32-byte address ADRS: layer (4) || tree (12) || type (4) || three type-specific words.
#[derive(Clone, Copy)]
pub(crate) struct Adrs(pub [u8; 32]);

impl Adrs {
    pub fn new() -> Self {
        Adrs([0u8; 32])
    }
    pub fn set_layer(&mut self, x: u32) {
        self.0[0..4].copy_from_slice(&x.to_be_bytes());
    }
    pub fn set_tree(&mut self, x: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&x.to_be_bytes());
    }
    /// Sets the type and clears the three words after it.
    pub fn set_type_and_clear(&mut self, t: u32) {
        self.0[16..20].copy_from_slice(&t.to_be_bytes());
        self.0[20..32].fill(0);
    }
    /// Sets the type, keeps the key-pair address and clears the last two words.
    pub fn set_type_keep_keypair(&mut self, t: u32) {
        self.0[16..20].copy_from_slice(&t.to_be_bytes());
        self.0[24..32].fill(0);
    }
    pub fn set_keypair(&mut self, x: u32) {
        self.0[20..24].copy_from_slice(&x.to_be_bytes());
    }
    /// Chain address (WOTS+) or tree height (XMSS / FORS): the same word.
    pub fn set_chain_or_height(&mut self, x: u32) {
        self.0[24..28].copy_from_slice(&x.to_be_bytes());
    }
    /// Hash address (WOTS+) or tree index (XMSS / FORS): the same word.
    pub fn set_hash_or_index(&mut self, x: u32) {
        self.0[28..32].copy_from_slice(&x.to_be_bytes());
    }
    /// The 22-byte compressed address ADRSc used by the SHA-2 instantiation.
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}

/// Keys and precomputed hash states of one keygen / sign / verify call.
pub(crate) struct Ctx<'a> {
    pub p: &'a Params,
    pub pk_seed: &'a [u8],
    /// Empty during key generation.
    pub pk_root: &'a [u8],
    /// Empty during verification.
    pub sk_seed: &'a [u8],
    /// Empty during key generation and verification.
    pub sk_prf: &'a [u8],
    /// SHA-256 state after absorbing `PK.seed || toByte(0, 64 - n)`.
    s256: Option<Sha256>,
    /// SHA-512 state after absorbing `PK.seed || toByte(0, 128 - n)`.
    s512: Option<Sha512>,
}

impl<'a> Ctx<'a> {
    pub fn new(
        p: &'a Params,
        sk_seed: &'a [u8],
        sk_prf: &'a [u8],
        pk_seed: &'a [u8],
        pk_root: &'a [u8],
    ) -> Self {
        let (mut s256, mut s512) = (None, None);
        if p.sha2 {
            let zeros = [0u8; 128];
            let mut h = Sha256::new();
            h.update(pk_seed);
            h.update(&zeros[..64 - p.n]);
            s256 = Some(h);
            let mut h = Sha512::new();
            h.update(pk_seed);
            h.update(&zeros[..128 - p.n]);
            s512 = Some(h);
        }
        Ctx {
            p,
            pk_seed,
            pk_root,
            sk_seed,
            sk_prf,
            s256,
            s512,
        }
    }

    /// The tweakable hash: F, H, T_l and PRF all have the form
    /// `Hash(PK.seed, ADRS, input)` truncated to `n` bytes. `wide` selects SHA-512 for the
    /// SHA-2 parameter sets of categories 3 and 5 (used by H and T_l).
    fn thash(&self, adrs: &Adrs, parts: &[&[u8]], wide: bool, out: &mut [u8]) {
        let n = self.p.n;
        if let (Some(s256), Some(s512)) = (&self.s256, &self.s512) {
            if wide && n > 16 {
                let mut h = s512.clone();
                h.update(&adrs.compressed());
                for p in parts {
                    h.update(p);
                }
                let mut d = h.finalize();
                out[..n].copy_from_slice(&d[..n]);
                memzero(&mut d);
            } else {
                let mut h = s256.clone();
                h.update(&adrs.compressed());
                for p in parts {
                    h.update(p);
                }
                let mut d = h.finalize();
                out[..n].copy_from_slice(&d[..n]);
                memzero(&mut d);
            }
        } else {
            let mut h = Shake256::new();
            h.absorb(self.pk_seed);
            h.absorb(&adrs.0);
            for p in parts {
                h.absorb(p);
            }
            h.finalize();
            h.squeeze(&mut out[..n]);
        }
    }

    /// `PRF(PK.seed, SK.seed, ADRS)`.
    pub fn prf(&self, adrs: &Adrs, out: &mut [u8]) {
        self.thash(adrs, &[self.sk_seed], false, out);
    }

    /// `F(PK.seed, ADRS, M1)`.
    pub fn f(&self, adrs: &Adrs, m1: &[u8], out: &mut [u8]) {
        self.thash(adrs, &[m1], false, out);
    }

    /// `H(PK.seed, ADRS, left || right)`.
    pub fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8], out: &mut [u8]) {
        self.thash(adrs, &[left, right], true, out);
    }

    /// `T_l(PK.seed, ADRS, M)`.
    pub fn t(&self, adrs: &Adrs, m: &[u8], out: &mut [u8]) {
        self.thash(adrs, &[m], true, out);
    }

    /// `PRF_msg(SK.prf, opt_rand, M)`; the message is given in parts.
    pub fn prf_msg(&self, opt_rand: &[u8], msg: &[&[u8]], out: &mut [u8]) {
        let n = self.p.n;
        if !self.p.sha2 {
            let mut h = Shake256::new();
            h.absorb(self.sk_prf);
            h.absorb(opt_rand);
            for p in msg {
                h.absorb(p);
            }
            h.finalize();
            h.squeeze(&mut out[..n]);
        } else if n == 16 {
            // HMAC-SHA-256
            let mut pad = [0x36u8; 64];
            for (x, k) in pad.iter_mut().zip(self.sk_prf.iter()) {
                *x ^= k;
            }
            let mut h = Sha256::new();
            h.update(&pad);
            h.update(opt_rand);
            for p in msg {
                h.update(p);
            }
            let mut inner = h.finalize();
            for x in pad.iter_mut() {
                *x ^= 0x36 ^ 0x5c;
            }
            let mut h = Sha256::new();
            h.update(&pad);
            h.update(&inner);
            let mut d = h.finalize();
            out[..n].copy_from_slice(&d[..n]);
            memzero(&mut pad);
            memzero(&mut inner);
            memzero(&mut d);
        } else {
            // HMAC-SHA-512
            let mut pad = [0x36u8; 128];
            for (x, k) in pad.iter_mut().zip(self.sk_prf.iter()) {
                *x ^= k;
            }
            let mut h = Sha512::new();
            h.update(&pad);
            h.update(opt_rand);
            for p in msg {
                h.update(p);
            }
            let mut inner = h.finalize();
            for x in pad.iter_mut() {
                *x ^= 0x36 ^ 0x5c;
            }
            let mut h = Sha512::new();
            h.update(&pad);
            h.update(&inner);
            let mut d = h.finalize();
            out[..n].copy_from_slice(&d[..n]);
            memzero(&mut pad);
            memzero(&mut inner);
            memzero(&mut d);
        }
    }

    /// `H_msg(R, PK.seed, PK.root, M)`: `m` bytes of digest. All inputs are public.
    pub fn h_msg(&self, r: &[u8], msg: &[&[u8]], out: &mut [u8]) {
        let (n, m) = (self.p.n, self.p.m);
        if !self.p.sha2 {
            let mut h = Shake256::new();
            h.absorb(r);
            h.absorb(self.pk_seed);
            h.absorb(self.pk_root);
            for p in msg {
                h.absorb(p);
            }
            h.finalize();
            h.squeeze(&mut out[..m]);
        } else if n == 16 {
            // MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
            let mut h = Sha256::new();
            h.update(r);
            h.update(self.pk_seed);
            h.update(self.pk_root);
            for p in msg {
                h.update(p);
            }
            let inner = h.finalize();
            for (c, chunk) in out[..m].chunks_mut(32).enumerate() {
                let mut h = Sha256::new();
                h.update(r);
                h.update(self.pk_seed);
                h.update(&inner);
                h.update(&(c as u32).to_be_bytes());
                chunk.copy_from_slice(&h.finalize()[..chunk.len()]);
            }
        } else {
            let mut h = Sha512::new();
            h.update(r);
            h.update(self.pk_seed);
            h.update(self.pk_root);
            for p in msg {
                h.update(p);
            }
            let inner = h.finalize();
            for (c, chunk) in out[..m].chunks_mut(64).enumerate() {
                let mut h = Sha512::new();
                h.update(r);
                h.update(self.pk_seed);
                h.update(&inner);
                h.update(&(c as u32).to_be_bytes());
                chunk.copy_from_slice(&h.finalize()[..chunk.len()]);
            }
        }
    }
}

/// Pre-hash functions of HashSLH-DSA (FIPS 205 section 10.2.2; OIDs from the NIST CSOR).
///
/// A pre-hash with fewer than `8n` bits of collision strength (FIPS 202 Table 4) is refused by
/// `hash_sign`, `hash_sign_deterministic` (`Err(NcError::InvalidInput)`) and `hash_verify`
/// (`false`), as FIPS 205 section 10.2 asks for at least `8n` bits:
///
/// | pre-hash | collision strength | 128s/128f | 192s/192f | 256s/256f |
/// |---|---|---|---|---|
/// | `Sha2_224`, `Sha2_512_224`, `Sha3_224` | 112 bits | refused | refused | refused |
/// | `Sha2_256`, `Sha2_512_256`, `Sha3_256`, `Shake128` | 128 bits | accepted | refused | refused |
/// | `Sha2_384`, `Sha3_384` | 192 bits | accepted | accepted | refused |
/// | `Sha2_512`, `Sha3_512`, `Shake256` | 256 bits | accepted | accepted | accepted |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prehash {
    /// SHA-224.
    Sha2_224,
    /// SHA-256.
    Sha2_256,
    /// SHA-384.
    Sha2_384,
    /// SHA-512.
    Sha2_512,
    /// SHA-512/224.
    Sha2_512_224,
    /// SHA-512/256.
    Sha2_512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128 with 256 bits of output.
    Shake128,
    /// SHAKE256 with 512 bits of output.
    Shake256,
}

impl Prehash {
    /// Classical security strength in bits against collision attacks (FIPS 202 Table 4; SHAKE128
    /// and SHAKE256 with the 256 / 512 output bits of FIPS 205 Algorithm 23).
    pub(crate) fn collision_bits(self) -> usize {
        match self {
            Prehash::Sha2_224 | Prehash::Sha2_512_224 | Prehash::Sha3_224 => 112,
            Prehash::Sha2_256 | Prehash::Sha2_512_256 | Prehash::Sha3_256 | Prehash::Shake128 => {
                128
            }
            Prehash::Sha2_384 | Prehash::Sha3_384 => 192,
            Prehash::Sha2_512 | Prehash::Sha3_512 | Prehash::Shake256 => 256,
        }
    }

    /// FIPS 205 section 10.2: the digest "needs to be generated using an approved hash function
    /// or XOF ... that provides at least 8n bits of classical security strength against both
    /// collision and second preimage attacks". For these 12 functions the second-preimage
    /// strength is never below the collision strength, so the collision strength decides; it is
    /// the same rule as "digest at least `2n` bytes" (footnote 18). `n` in bytes.
    pub(crate) fn strong_enough(self, n: usize) -> bool {
        self.collision_bits() >= 8 * n
    }

    /// The DER-encoded OID `2.16.840.1.101.3.4.2.x`.
    pub(crate) fn oid(self) -> [u8; 11] {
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

    /// Hashes the message: `PH(M)`.
    pub(crate) fn digest(self, m: &[u8]) -> Vec<u8> {
        fn sha2<const O: usize>(d: [u8; O]) -> Vec<u8> {
            d.to_vec()
        }
        match self {
            Prehash::Sha2_224 => {
                let mut h = Sha224::new();
                h.update(m);
                sha2(h.finalize())
            }
            Prehash::Sha2_256 => sha2(nc_common::sha2::sha256(m)),
            Prehash::Sha2_384 => {
                let mut h = Sha384::new();
                h.update(m);
                sha2(h.finalize())
            }
            Prehash::Sha2_512 => sha2(nc_common::sha2::sha512(m)),
            Prehash::Sha2_512_224 => crate::sha512t::sha512_t(m, 224),
            Prehash::Sha2_512_256 => crate::sha512t::sha512_t(m, 256),
            Prehash::Sha3_224 => {
                let mut h = Sha3::<144, 28>::new();
                h.update(m);
                sha2(h.finalize())
            }
            Prehash::Sha3_256 => {
                let mut h = Sha3_256::new();
                h.update(m);
                sha2(h.finalize())
            }
            Prehash::Sha3_384 => {
                let mut h = Sha3_384::new();
                h.update(m);
                sha2(h.finalize())
            }
            Prehash::Sha3_512 => {
                let mut h = Sha3_512::new();
                h.update(m);
                sha2(h.finalize())
            }
            Prehash::Shake128 => {
                let mut out = vec![0u8; 32];
                let mut h = Shake128::new();
                h.absorb(m);
                h.finalize();
                h.squeeze(&mut out);
                out
            }
            Prehash::Shake256 => {
                let mut out = vec![0u8; 64];
                let mut h = Shake256::new();
                h.absorb(m);
                h.finalize();
                h.squeeze(&mut out);
                out
            }
        }
    }
}

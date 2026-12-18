//! The seed-expansion PRG (`prg`, `prg_2_lambda`, `prg_4_lambda` of `aes.c`): AES-CTR keyed
//! with the seed. The 32-bit tweak is added to the last little-endian word of the IV; the
//! block counter is the first little-endian word.
//!
//! Uses the bitsliced, table-free AES of `nc_common`.

use crate::params::IV_SIZE;
use nc_common::aes::Aes;
use nc_common::ct::memzero;

/// Fills `out` with the PRG output for (`key`, `iv`, `tweak`); `key` has lambda / 8 bytes.
pub(crate) fn prg(key: &[u8], iv: &[u8], tweak: u32, out: &mut [u8]) {
    let iv0 = u32::from_le_bytes(iv[0..4].try_into().expect("4 bytes"));
    let iv3 = u32::from_le_bytes(iv[12..16].try_into().expect("4 bytes")).wrapping_add(tweak);
    let aes = Aes::new(key).expect("PRG key length is 16, 24 or 32");
    const CHUNK_BLOCKS: usize = 64;
    let mut buf = [0u8; CHUNK_BLOCKS * IV_SIZE];
    let mut ctr = iv0;
    for chunk in out.chunks_mut(CHUNK_BLOCKS * IV_SIZE) {
        let blocks = chunk.len().div_ceil(IV_SIZE);
        for b in buf.chunks_exact_mut(IV_SIZE).take(blocks) {
            b[0..4].copy_from_slice(&ctr.to_le_bytes());
            b[4..12].copy_from_slice(&iv[4..12]);
            b[12..16].copy_from_slice(&iv3.to_le_bytes());
            ctr = ctr.wrapping_add(1);
        }
        aes.encrypt_blocks(&mut buf[..blocks * IV_SIZE]);
        chunk.copy_from_slice(&buf[..chunk.len()]);
    }
    memzero(&mut buf);
}

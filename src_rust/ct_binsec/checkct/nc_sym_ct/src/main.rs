//! BINSEC drivers of the symmetric crates (cargo-checkct): nc_aead (ChaCha20-Poly1305,
//! AES-256-GCM), nc_ascon (Ascon-AEAD128), nc_kdf (HMAC, HKDF) and nc_rijndael256. Each
//! `probe!` is one entry point that BINSEC analyses on the compiled machine code for
//! secret-dependent branches, memory addresses and divisions, for all values of the inputs
//! marked secret (`PrivateRng`) and public (`PublicRng`). Run by
//! .github/workflows/ct-binsec.yml; docs/CT_EVIDENCE.md, section 15.
//!
//! Every probe calls the crate's public API. Encryption, MAC and key derivation are expected
//! SECURE. Decryption is expected to end INSECURE at the branch on the tag verdict, which is
//! the documented result of the function (accept or reject; the comparison itself is
//! constant-time): for BINSEC the verdict depends on the secret key, and the analysis stops at
//! the first such branch, so everything before it (key schedule, keystream, MAC, comparison) is
//! covered.
//!
//! The program itself does nothing: BINSEC starts at the probes, not at `main`.

// The hooks, entry-point descriptors and allocator that every driver of this workspace shares.
#[path = "../../common/harness.rs"]
mod harness;

use core::hint::black_box;
use harness::{probe, PrivateRng, PublicRng};

/// Plaintext length of the AEAD probes: one full 64-byte ChaCha20 block, four AES blocks, eight
/// Ascon blocks, and a partial block after them.
const PT: usize = 72;
/// Associated-data length: one partial block.
const AD: usize = 13;

// ---- ChaCha20-Poly1305 (RFC 8439) ----------------------------------------------------------
// Key and plaintext secret, nonce and associated data public.

probe!(aead_chacha20poly1305_seal, {
    let key: [u8; 32] = PrivateRng.bytes();
    let nonce: [u8; 12] = PublicRng.bytes();
    let aad: [u8; AD] = PublicRng.bytes();
    let pt: [u8; PT] = PrivateRng.bytes();
    let _ = black_box(nc_aead::aead_chacha20_poly1305_seal(
        &key, &nonce, &aad, &pt,
    ));
});
// Key secret, ciphertext and tag public. Expected first finding: the tag verdict in
// `aead_chacha20_poly1305_decrypt_in_place`.
probe!(aead_chacha20poly1305_open, {
    let key: [u8; 32] = PrivateRng.bytes();
    let nonce: [u8; 12] = PublicRng.bytes();
    let aad: [u8; AD] = PublicRng.bytes();
    let input: [u8; PT + 16] = PublicRng.bytes();
    let _ = black_box(nc_aead::aead_chacha20_poly1305_open(
        &key, &nonce, &aad, &input,
    ));
});

// ---- AES-256-GCM (SP 800-38D; bitsliced AES of nc_common) ---------------------------------

probe!(aead_aes256gcm_seal, {
    let key: [u8; 32] = PrivateRng.bytes();
    let nonce: [u8; 12] = PublicRng.bytes();
    let aad: [u8; AD] = PublicRng.bytes();
    let pt: [u8; PT] = PrivateRng.bytes();
    let _ = black_box(nc_aead::aead_aes_gcm_seal(&key, &nonce, &aad, &pt));
});
// Expected first finding: the tag verdict in `gcm::core`.
probe!(aead_aes256gcm_open, {
    let key: [u8; 32] = PrivateRng.bytes();
    let nonce: [u8; 12] = PublicRng.bytes();
    let aad: [u8; AD] = PublicRng.bytes();
    let input: [u8; PT + 16] = PublicRng.bytes();
    let _ = black_box(nc_aead::aead_aes_gcm_open(&key, &nonce, &aad, &input));
});

// ---- Ascon-AEAD128 (SP 800-232) -------------------------------------------------------------

probe!(ascon_aead128_encrypt, {
    let key: [u8; 16] = PrivateRng.bytes();
    let nonce: [u8; 16] = PublicRng.bytes();
    let ad: [u8; AD] = PublicRng.bytes();
    let pt: [u8; PT] = PrivateRng.bytes();
    let _ = black_box(nc_ascon::ascon_aead128_encrypt(&pt, &ad, &nonce, &key));
});
// Expected first finding: the tag verdict in `ascon_aead128_decrypt_ex`.
probe!(ascon_aead128_decrypt, {
    let key: [u8; 16] = PrivateRng.bytes();
    let nonce: [u8; 16] = PublicRng.bytes();
    let ad: [u8; AD] = PublicRng.bytes();
    let c: [u8; PT + 16] = PublicRng.bytes();
    let _ = black_box(nc_ascon::ascon_aead128_decrypt(&c, &ad, &nonce, &key));
});

// ---- HMAC and HKDF (RFC 2104, RFC 5869) -------------------------------------------------------
// Key / input keying material secret; message, salt and info public.

probe!(kdf_hmac_sha256, {
    let key: [u8; 32] = PrivateRng.bytes();
    let msg: [u8; 80] = PublicRng.bytes();
    let _ = black_box(nc_kdf::kdf_hmac(nc_kdf::HashId::Sha256, &key, &msg));
});
probe!(kdf_hmac_sha3_256, {
    let key: [u8; 32] = PrivateRng.bytes();
    let msg: [u8; 80] = PublicRng.bytes();
    let _ = black_box(nc_kdf::kdf_hmac(nc_kdf::HashId::Sha3_256, &key, &msg));
});
probe!(kdf_hkdf_sha256, {
    let salt: [u8; 32] = PublicRng.bytes();
    let ikm: [u8; 32] = PrivateRng.bytes();
    let info: [u8; 16] = PublicRng.bytes();
    let _ = black_box(nc_kdf::kdf_hkdf(
        nc_kdf::HashId::Sha256,
        64,
        &salt,
        &ikm,
        &info,
    ));
});
probe!(kdf_hkdf_sha512, {
    let salt: [u8; 32] = PublicRng.bytes();
    let ikm: [u8; 64] = PrivateRng.bytes();
    let info: [u8; 16] = PublicRng.bytes();
    let _ = black_box(nc_kdf::kdf_hkdf(
        nc_kdf::HashId::Sha512,
        64,
        &salt,
        &ikm,
        &info,
    ));
});

// ---- Rijndael-256 (256-bit block and key) ----------------------------------------------------
// Key and block secret: key schedule and one block each way.

probe!(rijndael256_encrypt, {
    let key: [u8; 32] = PrivateRng.bytes();
    let mut block: [u8; 32] = PrivateRng.bytes();
    if let Ok(ctx) = nc_rijndael256::Rijndael256::new(&key) {
        ctx.encrypt_block(&mut block);
    }
    black_box(&block);
});
probe!(rijndael256_decrypt, {
    let key: [u8; 32] = PrivateRng.bytes();
    let mut block: [u8; 32] = PrivateRng.bytes();
    if let Ok(ctx) = nc_rijndael256::Rijndael256::new(&key) {
        ctx.decrypt_block(&mut block);
    }
    black_box(&block);
});

fn main() {
    eprintln!(
        "nc_sym_ct is analysed by BINSEC (cargo-checkct run --dir src_rust/ct_binsec), not run."
    );
    std::process::exit(2);
}

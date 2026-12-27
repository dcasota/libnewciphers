//! BINSEC drivers of the key-exchange crates (cargo-checkct): nc_x25519, X-Wing of nc_hybrid
//! (ML-KEM-768 + X25519) and the HPKE key schedule and context of nc_hpke. Each `probe!` is
//! one entry point that BINSEC analyses on the compiled machine code for secret-dependent
//! branches, memory addresses and divisions, for all values of the inputs marked secret
//! (`PrivateRng`) and public (`PublicRng`). Run by .github/workflows/ct-binsec.yml;
//! docs/CT_EVIDENCE.md, section 15.
//!
//! Every probe calls the crate's public API. Not probed: the functions that end in the
//! all-zero check of the X25519 result (`nc_x25519::shared_secret`, the DHKEMs of HPKE). The
//! verdict of that check is public (it is the documented result), and it does not depend on
//! the scalar at all (only low-order points give zero, for every clamped scalar), so the
//! solver would have to prove that through the whole ladder, which does not finish; the
//! ladder itself is covered by `x25519_scalarmult`.
//!
//! The program itself does nothing: BINSEC starts at the probes, not at `main`.

// The hooks, entry-point descriptors and allocator that every driver of this workspace shares.
#[path = "../../common/harness.rs"]
mod harness;

use core::hint::black_box;
use harness::{probe, PrivateRng, PublicRng};
use nc_hybrid::xwing;

// ---- X25519 (RFC 7748) ---------------------------------------------------------------------
// The scalar secret, the u-coordinate public (any value). The Montgomery ladder with the
// 64-bit field arithmetic (fiat-crypto) that the 64-bit targets use, and the 32-bit one
// (`test_backends`, used on 32-bit targets). Expected: SECURE.

probe!(x25519_scalarmult, {
    let k: [u8; 32] = PrivateRng.bytes();
    let u: [u8; 32] = PublicRng.bytes();
    let _ = black_box(nc_x25519::scalarmult(&k, &u));
});
probe!(x25519_public_from_private, {
    let k: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(nc_x25519::public_from_private(&k));
});
probe!(x25519_scalarmult_fe32, {
    let k: [u8; 32] = PrivateRng.bytes();
    let u: [u8; 32] = PublicRng.bytes();
    black_box(nc_x25519::test_backends::scalarmult_fe32(&k, &u));
});

// ---- X-Wing (draft-connolly-cfrg-xwing-kem) -------------------------------------------------

static XWING_PK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xwing_pk.bin"));

// The encapsulation seed (ML-KEM m || X25519 ephemeral scalar) secret, the public key
// concrete (build.rs). ML-KEM-768 encapsulation with its modulus check, two X25519 ladders,
// the SHA3-256 combiner. Expected: SECURE.
probe!(xwing_encaps, {
    let eseed: [u8; xwing::ENCAPS_SEEDBYTES] = PrivateRng.bytes();
    let _ = black_box(xwing::encaps_derand(XWING_PK, &eseed));
});
// The decapsulation key (the 32-byte seed) secret, the ciphertext public (any value). The
// seed is expanded into the ML-KEM-768 key pair on every call. Expected first finding:
// SampleNTT (`poly_rej_uniform`) on rho, as in mlkem_whole_keygen_768.
probe!(xwing_decaps, {
    let sk: [u8; xwing::SECRETKEYBYTES] = PrivateRng.bytes();
    let ct: [u8; xwing::CIPHERTEXTBYTES] = PublicRng.bytes();
    let _ = black_box(xwing::decaps(&ct, &sk));
});

// ---- HPKE key schedule and sealing (RFC 9180) -----------------------------------------------
// The shared secret of the KEM secret, info and associated data public, the plaintext secret.
// KeySchedule (LabeledExtract / LabeledExpand with HKDF-SHA256) in base mode, then one
// Context.Seal with ChaCha20-Poly1305 resp. AES-256-GCM. The suite's KEM only fixes the length
// of the shared secret (32 bytes for X-Wing). Expected: SECURE.

fn hpke_seal(aead: u16) {
    let suite = nc_hpke::Suite {
        kem: nc_hpke::KEM_XWING,
        kdf: nc_hpke::KDF_HKDF_SHA256,
        aead,
    };
    let ss: [u8; 32] = PrivateRng.bytes();
    let info: [u8; 16] = PublicRng.bytes();
    let aad: [u8; 13] = PublicRng.bytes();
    let pt: [u8; 40] = PrivateRng.bytes();
    if let Ok(mut ctx) = nc_hpke::key_schedule(
        &suite,
        nc_hpke::Role::Sender,
        nc_hpke::MODE_BASE,
        &ss,
        &info,
        &[],
        &[],
        None,
    ) {
        let _ = black_box(ctx.seal(&aad, &pt));
    }
}

probe!(hpke_seal_chacha20poly1305, {
    hpke_seal(nc_hpke::AEAD_CHACHA20_POLY1305)
});
probe!(hpke_seal_aes256gcm, {
    hpke_seal(nc_hpke::AEAD_AES_256_GCM)
});

fn main() {
    eprintln!(
        "nc_kex_ct is analysed by BINSEC (cargo-checkct run --dir src_rust/ct_binsec), not run."
    );
    std::process::exit(2);
}

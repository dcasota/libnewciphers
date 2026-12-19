//! `nc_aead`: classical authenticated encryption and key wrapping. Native Rust port of
//! `src/aead` of libnewciphers (C API: `include/nc_aead.h`).
//!
//! * **AES-GCM**, NIST SP 800-38D (November 2007), AES-128 / AES-192 / AES-256. The default is
//!   AES-256-GCM (32-byte key), a 96-bit nonce and a 128-bit tag.
//! * **ChaCha20-Poly1305**, RFC 8439 (June 2018): 256-bit key, 96-bit nonce, 128-bit tag; plus
//!   the raw ChaCha20 stream and the Poly1305 one-time MAC (read their warnings).
//! * **AES Key Wrap** KW (SP 800-38F, RFC 3394) and KWP (RFC 5649).
//! * A **nonce helper**: counter-based and random 96-bit nonce generators with per-key limits.
//!
//! Not implemented: AES-GCM-SIV (RFC 8452), XChaCha20-Poly1305, incremental interfaces.
//!
//! # Nonce reuse is catastrophic
//! For AES-GCM and for ChaCha20-Poly1305, two messages encrypted under the same key with the
//! same nonce reveal the XOR of the plaintexts and allow forgeries. The encrypt functions are
//! stateless and cannot detect reuse: nonce uniqueness per key is the caller's responsibility
//! unless a [`NonceGen`] is used (one generator per key).
//!
//! # Limits
//! * AES-GCM, one message: plaintext at most 2^36 - 32 bytes, AAD and IV at most 2^61 - 1 bytes,
//!   IV at least 1 byte (enforced). Random 96-bit nonces, or IVs of another length: at most
//!   2^32 messages per key (SP 800-38D section 8.3; enforced only by [`NonceGen`]).
//! * ChaCha20-Poly1305, one message: plaintext at most (2^32 - 1) * 64 bytes (enforced).
//! * AES-GCM tags: 12 to 16 bytes, 16 by default. ChaCha20-Poly1305 tags: always 16 bytes.
//!
//! # Failure behaviour
//! Decryption verifies the tag in constant time before any plaintext is produced; on failure
//! the output buffer is zeroed and [`NcError::VerificationFailed`] is returned. Wrong lengths
//! give [`NcError::InvalidLength`].
//!
//! # Constant time
//! AES is the table-free bitsliced `nc_common::aes`; GHASH is a carry-less multiplication built
//! from integer multiplications (assumption: the CPU's multiplier is constant-time, as on x86-64
//! and ARMv8-A; the cargo feature `ghash-bitwise` selects a masked 128-step shift-and-add
//! instead); there is no hardware backend (intrinsics need `unsafe`); ChaCha20 is add/rotate/xor; Poly1305 uses 26-bit limbs and a branch-free
//! final reduction; comparisons use `nc_common::ct`. Secret: keys, plaintexts, wrapped key
//! data. Public: nonces, AAD, lengths, ciphertexts, tags, the accept/reject verdict. The Rust
//! port has NOT been checked with Valgrind or dudect.

#![forbid(unsafe_code)]

mod chacha;
mod gcm;
mod kw;
mod nonce;

pub use chacha::*;
pub use gcm::*;
pub use kw::*;
pub use nonce::*;

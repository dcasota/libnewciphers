//! `nc_sdith`: native Rust port of SDitH (Syndrome Decoding in the Head), round-3 "v3"
//! (VOLE-in-the-head) signature scheme, as integrated in libnewciphers (`src/sdith`,
//! upstream tag v3.0.0, portable reference path with the library's constant-time changes).
//!
//! All twelve parameter sets of `include/nc_sdith.h` are provided, one module each:
//! `cat{1,3,5}_{short,fast}` (proof of work over SHAKE) and
//! `cat{1,3,5}_{short,fast}_cipherpow` (proof of work over the block cipher).
//! Every module offers `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk)` and the size
//! constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. Signatures are detached and of
//! fixed length.
//!
//! The port is bit compatible with the C library: for the same `randombytes` output it
//! produces the same keys and signatures (see `tests/kat.rs`).
//!
//! # Block ciphers
//! Category 1 uses AES-128; categories 3 and 5 use Rijndael with a 256-bit block and a
//! 256-bit key (category 3 pads its 192-bit seeds with zeros). Both are implemented in this
//! crate, table free and bitsliced (module `cipher`), because GGM seeds are used as cipher
//! keys and SDitH needs a multi-key batched interface.
//!
//! # Constant time
//! The structure of the C code is kept: secret-dependent selections use masks, the secret
//! solution is reduced with a branch-free division, and only the values the C code marks are
//! treated as public (each commented `// public: ...`). This port has **not** been checked with
//! Valgrind or dudect. Verification handles public data only and is not constant time.

#![forbid(unsafe_code)]

mod cipher;
mod field;
mod params;
mod piop;
mod rsd;
mod sign;
mod vole;

use nc_common::ct::memzero;
use nc_common::{randombytes, NcError};
use params::{Ext, Params};

fn do_keypair(
    p: &Params,
    pkb: usize,
    skb: usize,
    sigb: usize,
) -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let e = Ext::new(p);
    if e.pk_bytes != pkb || e.sk_bytes != skb || e.sig_bytes != sigb {
        return Err(NcError::Internal);
    }
    let mut entropy = vec![0u8; 2 * e.lb];
    if let Err(e) = randombytes(&mut entropy) {
        // the buffer content is unspecified after a failure: do not leave it behind
        memzero(&mut entropy);
        return Err(e);
    }
    let keys = sign::keygen(&e, &entropy);
    memzero(&mut entropy);
    Ok(keys)
}

fn do_sign(p: &Params, skb: usize, sigb: usize, msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
    let e = Ext::new(p);
    if e.sig_bytes != sigb {
        return Err(NcError::Internal);
    }
    if sk.len() != skb {
        return Err(NcError::InvalidLength);
    }
    let mut entropy = vec![0u8; 2 * e.lb];
    if let Err(e) = randombytes(&mut entropy) {
        memzero(&mut entropy);
        return Err(e);
    }
    let sig = sign::sign(&e, msg, sk, &entropy);
    memzero(&mut entropy);
    sig.ok_or(NcError::Internal)
}

fn do_verify(p: &Params, pkb: usize, sigb: usize, sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    if sig.len() != sigb || pk.len() != pkb {
        return false;
    }
    let e = Ext::new(p);
    if e.sig_bytes != sigb {
        return false;
    }
    sign::verify(&e, sig, msg, pk)
}

macro_rules! sdith_param_set {
    ($(#[$doc:meta])* $name:ident, $params:ident, $pk:expr, $sk:expr, $sig:expr) => {
        $(#[$doc])*
        pub mod $name {
            use nc_common::NcError;

            /// Size of a public key in bytes.
            pub const PUBLICKEYBYTES: usize = $pk;
            /// Size of a secret key in bytes (public key followed by the secret part).
            pub const SECRETKEYBYTES: usize = $sk;
            /// Size of a (detached, fixed-length) signature in bytes.
            pub const BYTES: usize = $sig;

            /// Generates a key pair `(pk, sk)`. Draws `2 * lambda / 8` bytes from
            /// `nc_common::randombytes` in one call.
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                crate::do_keypair(&crate::params::$params, PUBLICKEYBYTES, SECRETKEYBYTES, BYTES)
            }

            /// Signs `msg` with the secret key `sk`; returns the detached signature (`BYTES`
            /// bytes). Draws `2 * lambda / 8` bytes from `nc_common::randombytes` in one call.
            /// Returns `NcError::InvalidLength` if `sk` has the wrong length.
            pub fn sign(msg: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                crate::do_sign(&crate::params::$params, SECRETKEYBYTES, BYTES, msg, sk)
            }

            /// Returns `true` iff `sig` is a valid signature of `msg` under `pk`
            /// (wrong lengths give `false`).
            pub fn verify(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
                crate::do_verify(&crate::params::$params, PUBLICKEYBYTES, BYTES, sig, msg, pk)
            }
        }
    };
}

sdith_param_set!(
    /// SDitH category 1, short signatures, SHAKE proof of work.
    cat1_short,
    CAT1_SHORT,
    70,
    147,
    3721
);
sdith_param_set!(
    /// SDitH category 1, fast, SHAKE proof of work.
    cat1_fast,
    CAT1_FAST,
    70,
    147,
    4914
);
sdith_param_set!(
    /// SDitH category 1, short signatures, block-cipher proof of work.
    cat1_short_cipherpow,
    CAT1_SHORT_CIPHERPOW,
    70,
    147,
    3721
);
sdith_param_set!(
    /// SDitH category 1, fast, block-cipher proof of work.
    cat1_fast_cipherpow,
    CAT1_FAST_CIPHERPOW,
    70,
    147,
    4643
);
sdith_param_set!(
    /// SDitH category 3, short signatures, SHAKE proof of work.
    cat3_short,
    CAT3_SHORT,
    98,
    208,
    8484
);
sdith_param_set!(
    /// SDitH category 3, fast, SHAKE proof of work.
    cat3_fast,
    CAT3_FAST,
    98,
    208,
    10852
);
sdith_param_set!(
    /// SDitH category 3, short signatures, block-cipher proof of work.
    cat3_short_cipherpow,
    CAT3_SHORT_CIPHERPOW,
    98,
    208,
    8484
);
sdith_param_set!(
    /// SDitH category 3, fast, block-cipher proof of work.
    cat3_fast_cipherpow,
    CAT3_FAST_CIPHERPOW,
    98,
    208,
    10452
);
sdith_param_set!(
    /// SDitH category 5, short signatures, SHAKE proof of work.
    cat5_short,
    CAT5_SHORT,
    132,
    275,
    15147
);
sdith_param_set!(
    /// SDitH category 5, fast, SHAKE proof of work.
    cat5_fast,
    CAT5_FAST,
    132,
    275,
    19144
);
sdith_param_set!(
    /// SDitH category 5, short signatures, block-cipher proof of work.
    cat5_short_cipherpow,
    CAT5_SHORT_CIPHERPOW,
    132,
    275,
    15147
);
sdith_param_set!(
    /// SDitH category 5, fast, block-cipher proof of work.
    cat5_fast_cipherpow,
    CAT5_FAST_CIPHERPOW,
    132,
    275,
    19144
);

//! The two parameter sets of the probes, with the values of `src_rust/nc_slhdsa/src/lib.rs`
//! (FIPS 205 Table 2): the "fast" sets of category 1, whose hypertree layers have the fewest
//! leaves (h' = 3), for the SHA-2 and the SHAKE instantiation.

use crate::hash::Params;

pub const SHA2_128F: Params = Params {
    n: 16,
    h: 66,
    d: 22,
    hp: 3,
    a: 6,
    k: 33,
    m: 34,
    sha2: true,
};
pub const SHAKE_128F: Params = Params {
    n: 16,
    h: 66,
    d: 22,
    hp: 3,
    a: 6,
    k: 33,
    m: 34,
    sha2: false,
};

// The sizes must be those of the library.
const _: () = {
    assert!(SHA2_128F.sig_bytes() == nc_slhdsa::sha2_128f::BYTES);
    assert!(SHA2_128F.sk_bytes() == nc_slhdsa::sha2_128f::SECRETKEYBYTES);
    assert!(SHAKE_128F.sig_bytes() == nc_slhdsa::shake_128f::BYTES);
    assert!(SHAKE_128F.sk_bytes() == nc_slhdsa::shake_128f::SECRETKEYBYTES);
};

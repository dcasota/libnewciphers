//! Probes of whole public functions of nc_mldsa, called through the crate's API as an
//! application calls them.
//!
//! BINSEC has no declassification: a value the library treats as public after a check (the
//! rejection pattern of the samplers, c~ before SampleInBall, the rejection decisions) stays
//! secret for it, and a branch on such a value is a finding. The analysis of a path stops at
//! the first finding. The key generation and signing probes are therefore expected to end
//! INSECURE at a documented declassification point (src_rust/ct_binsec/expected.txt names
//! the function, src_rust/ct_binsec/binsec_results.py checks it): everything the function executes
//! before that point is proven free of secret-dependent branches, memory addresses and
//! divisions, and a finding anywhere before it fails the job. components.rs covers what lies
//! after it.

use crate::harness::{probe, PrivateRng, PublicRng};
use crate::params::{P44, P65, P87};
use crate::secrets::secret_key;
use core::hint::black_box;
use nc_mldsa::{mldsa_44, mldsa_65, mldsa_87};

// ---- key generation from the seed (ML-DSA.KeyGen_internal) -------------------------------
// xi secret. Expected first finding: RejNTTPoly (`poly_uniform`) on rho, which is SHAKE256
// output of xi for BINSEC and the public first field of the key for the library.

probe!(whole_keygen_44, {
    let xi: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mldsa_44::keypair_internal(&xi));
});
probe!(whole_keygen_65, {
    let xi: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mldsa_65::keypair_internal(&xi));
});
// No ML-DSA-87 probe: up to its first finding the code is that of the two above with other
// constants (the bytes k and l hashed with xi), and the solver did not decide the branch
// within the time limit (first run: "unknown" after 900 s; 456 s and 722 s for 44 and 65).

// ---- deterministic signing (ML-DSA.Sign with rnd = 0^32) ----------------------------------
// Secret key secret (except rho and tr, which are public, see secrets::secret_key), message
// public. Expected first finding: SampleInBall (`poly_challenge`) on c~, which the library
// declassifies (it is published in the signature, or discarded with a rejected attempt).

probe!(whole_sign_det_44, {
    let sk = secret_key(&P44);
    let msg: [u8; 32] = PublicRng.bytes();
    let _ = black_box(mldsa_44::sign_ctx_deterministic(&msg, &[], &sk));
});
probe!(whole_sign_det_65, {
    let sk = secret_key(&P65);
    let msg: [u8; 32] = PublicRng.bytes();
    let _ = black_box(mldsa_65::sign_ctx_deterministic(&msg, &[], &sk));
});
probe!(whole_sign_det_87, {
    let sk = secret_key(&P87);
    let msg: [u8; 32] = PublicRng.bytes();
    let _ = black_box(mldsa_87::sign_ctx_deterministic(&msg, &[], &sk));
});

// ---- signing with rnd (ML-DSA.Sign_internal, the hedged variant's core) -------------------
// As above, with a secret rnd. The hedged functions of the API (`sign`, `sign_ctx`) draw rnd
// from the operating system, which cannot run under BINSEC; `sign_internal` is what they call
// with it. Expected first finding: as for deterministic signing.

probe!(whole_sign_rnd_44, {
    let sk = secret_key(&P44);
    let mprime: [u8; 34] = PublicRng.bytes();
    let rnd: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mldsa_44::sign_internal(&mprime, &rnd, &sk));
});
probe!(whole_sign_rnd_65, {
    let sk = secret_key(&P65);
    let mprime: [u8; 34] = PublicRng.bytes();
    let rnd: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mldsa_65::sign_internal(&mprime, &rnd, &sk));
});
probe!(whole_sign_rnd_87, {
    let sk = secret_key(&P87);
    let mprime: [u8; 34] = PublicRng.bytes();
    let rnd: [u8; 32] = PrivateRng.bytes();
    let _ = black_box(mldsa_87::sign_internal(&mprime, &rnd, &sk));
});

// ---- control: verification, all inputs public --------------------------------------------
// Public key and signature made by build.rs (concrete), M' public and symbolic. Nothing is
// secret, so the expected result is SECURE: a finding here would be a false positive of the
// set-up. The signature is not symbolic: verification branches on it (norm check, hint
// decoding), and every such public branch doubles the number of paths BINSEC explores.

static CONTROL_PK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/control_44_pk.bin"));
static CONTROL_SIG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/control_44_sig.bin"));

probe!(verify_control_44, {
    let mprime: [u8; 34] = PublicRng.bytes();
    black_box(mldsa_44::verify_internal(CONTROL_SIG, &mprime, CONTROL_PK));
});

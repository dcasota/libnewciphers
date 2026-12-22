//! Hybrid (post-quantum / traditional) key establishment. Native Rust port of
//! `../../src/hybrid` (C API: `include/nc_hybrid.h`), built from `nc_mlkem`, `nc_x25519`,
//! `nc_ecdh` and `nc_hash`.
//!
//! Two different kinds of construction:
//!
//! * [`xwing`] - **PROVISIONAL**: X-Wing as in draft-connolly-cfrg-xwing-kem-11 (23 September
//!   2026), an Internet-Draft that may change before publication. A general-purpose KEM:
//!   X25519 + ML-KEM-768, combined with `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`.
//! * [`x25519mlkem768`], [`secp256r1mlkem768`], [`secp384r1mlkem1024`] - the TLS 1.3 hybrid
//!   groups of RFC 10024 (August 2026). **Key-agreement building blocks for a TLS stack, not
//!   general KEMs**: the result is the plain concatenation of the two component secrets (64 or
//!   80 bytes). It must only be fed into the TLS 1.3 key schedule (or another KDF) and never
//!   be used as a key directly. For any other use take X-Wing or HPKE.
//!
//! Every module has the same shape: `keypair`, `keypair_derand`, `encaps`, `encaps_derand`,
//! `decaps` and the size constants. For the TLS groups `pk` is the client key share, `sk` the
//! client's private state, `ct` the server key share.
//!
//! # Errors
//!
//! | Error | Meaning |
//! |---|---|
//! | `NcError::InvalidLength` | an input has the wrong length (for a received key share: TLS `illegal_parameter`) |
//! | `NcError::InvalidInput` | the **peer's** value was rejected: ML-KEM encapsulation key fails the FIPS 203 Sec. 7.2 check, ECDH point not valid, all-zero X25519 result (TLS `illegal_parameter`) |
//! | `NcError::Internal` | invalid private state or coins (TLS `internal_error`) |
//! | `NcError::Rng` | the random number generator failed |
//!
//! No function returns a partial result.
//!
//! # Constant time
//!
//! Same structure as the C code: the checks of the peer's public values come first; after
//! that both component operations always run, and only then are their results looked at.
//! Secret temporaries are wiped with `nc_common::ct::memzero` (best effort: Rust may leave
//! moved copies behind). The Rust port has NOT been checked with Valgrind or dudect.

#![forbid(unsafe_code)]

use nc_common::ct::memzero;
use nc_common::{randombytes, NcError};

/// Draws `N` random bytes; on failure the buffer is wiped and the error returned.
fn random<const N: usize>() -> Result<[u8; N], NcError> {
    let mut b = [0u8; N];
    if let Err(e) = randombytes(&mut b) {
        memzero(&mut b);
        return Err(e);
    }
    Ok(b)
}

/// X-Wing (**PROVISIONAL**: draft-connolly-cfrg-xwing-kem-11): X25519 + ML-KEM-768.
pub mod xwing {
    use super::{memzero, random, NcError};
    use nc_mlkem::mlkem_768 as kem;

    /// Encapsulation key: ML-KEM-768 encapsulation key (1184) || X25519 public key (32).
    pub const PUBLICKEYBYTES: usize = 1216;
    /// Decapsulation key: the 32-byte seed (expanded with SHAKE256 when used).
    pub const SECRETKEYBYTES: usize = 32;
    /// Ciphertext: ML-KEM-768 ciphertext (1088) || X25519 ephemeral public key (32).
    pub const CIPHERTEXTBYTES: usize = 1120;
    /// Shared secret.
    pub const BYTES: usize = 32;
    /// Input of [`keypair_derand`].
    pub const KEYPAIR_SEEDBYTES: usize = 32;
    /// Input of [`encaps_derand`]: ML-KEM `m` (32) || X25519 ephemeral private key (32).
    pub const ENCAPS_SEEDBYTES: usize = 64;
    /// HPKE KEM identifier requested by the draft (Sec. 7). Provisional.
    pub const HPKE_KEM_ID: u16 = 0x647a;
    /// TLS supported-group code point requested by the draft (Sec. 7). Provisional.
    pub const TLS_GROUP: u16 = 0x647a;
    /// `XWingLabel` (draft Sec. 5.3): the six ASCII characters `\./` `/^\`.
    pub const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

    const PKM: usize = kem::PUBLICKEYBYTES;
    const CTM: usize = kem::CIPHERTEXTBYTES;

    /// `(sk_M, sk_X, pk_M || pk_X)`, the output of [`expand`].
    type Expanded = (Vec<u8>, [u8; 32], Vec<u8>);

    /// `expandDecapsulationKey` (draft Sec. 5.2): `(sk_M, sk_X, pk_M || pk_X)`.
    fn expand(seed: &[u8]) -> Result<Expanded, NcError> {
        let mut expanded = [0u8; 96];
        nc_hash::hash_shake256(&mut expanded, seed);
        let mut coins = [0u8; 64];
        coins.copy_from_slice(&expanded[..64]);
        let mut sk_x = [0u8; 32];
        sk_x.copy_from_slice(&expanded[64..]);
        let r = kem::keypair_derand(&coins);
        memzero(&mut coins);
        memzero(&mut expanded);
        let (mut pk, sk_m) = match r {
            Ok(v) => v,
            Err(_) => {
                memzero(&mut sk_x);
                return Err(NcError::Internal);
            }
        };
        let pk_x = nc_x25519::public_from_private(&sk_x)?;
        pk.extend_from_slice(&pk_x);
        Ok((sk_m, sk_x, pk))
    }

    /// Combiner (draft Sec. 5.3): `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`.
    fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Vec<u8> {
        let mut buf = [0u8; 134];
        buf[..32].copy_from_slice(ss_m);
        buf[32..64].copy_from_slice(ss_x);
        buf[64..96].copy_from_slice(ct_x);
        buf[96..128].copy_from_slice(pk_x);
        buf[128..].copy_from_slice(&LABEL);
        let ss = nc_hash::hash_sha3_256(&buf);
        memzero(&mut buf);
        ss.to_vec()
    }

    /// `GenerateKeyPairDerand` (draft Sec. 5.2.1): returns `(pk, sk)` with `sk == seed`.
    /// Also the way to recompute the encapsulation key of a stored decapsulation key.
    pub fn keypair_derand(seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        if seed.len() != KEYPAIR_SEEDBYTES {
            return Err(NcError::InvalidLength);
        }
        let (mut sk_m, mut sk_x, pk) = expand(seed)?;
        memzero(&mut sk_m);
        memzero(&mut sk_x);
        Ok((pk, seed.to_vec()))
    }

    /// `GenerateKeyPair` (draft Sec. 5.2): one draw of 32 random bytes, the decapsulation key.
    pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
        let mut seed = random::<KEYPAIR_SEEDBYTES>()?;
        let r = keypair_derand(&seed);
        memzero(&mut seed);
        r
    }

    /// HPKE `DeriveKeyPair` (draft Sec. 5.6): `sk = SHAKE256(ikm, 32 bytes)`.
    ///
    /// `ikm` has at least 32 bytes (the length of the private key) and should have 32 bytes of
    /// entropy; shorter is `NcError::InvalidLength`. The minimum is a hardening of this library
    /// beyond draft-connolly-cfrg-xwing-kem-11, which states no length for `ikm`: an empty or
    /// short `ikm` would give a key pair that anyone can compute.
    pub fn derive_keypair(ikm: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        if ikm.len() < SECRETKEYBYTES {
            return Err(NcError::InvalidLength);
        }
        let mut seed = [0u8; KEYPAIR_SEEDBYTES];
        nc_hash::hash_shake256(&mut seed, ikm);
        let r = keypair_derand(&seed);
        memzero(&mut seed);
        r
    }

    /// `EncapsulateDerand` (draft Sec. 5.4.1): returns `(ct, ss)`. `eseed[0..32]` is the
    /// ML-KEM randomness `m`, `eseed[32..64]` the X25519 ephemeral private key.
    ///
    /// `NcError::InvalidInput` if the ML-KEM part of `pk` fails the FIPS 203 Sec. 7.2 check.
    /// As the draft specifies, the X25519 result is not checked for the all-zero value.
    pub fn encaps_derand(pk: &[u8], eseed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        if pk.len() != PUBLICKEYBYTES || eseed.len() != ENCAPS_SEEDBYTES {
            return Err(NcError::InvalidLength);
        }
        let (pk_m, pk_x) = pk.split_at(PKM);
        // public: the check of the peer's encapsulation key
        kem::check_pk(pk_m).map_err(|_| NcError::InvalidInput)?;
        let ek_x = &eseed[32..];
        let ct_x = nc_x25519::public_from_private(ek_x)?;
        let mut ss_x = nc_x25519::shared_secret_raw(ek_x, pk_x)?;
        let mut m = [0u8; 32];
        m.copy_from_slice(&eseed[..32]);
        let r = kem::encaps_derand(pk_m, &m);
        memzero(&mut m);
        let (mut ct, mut ss_m) = match r {
            Ok(v) => v,
            Err(_) => {
                memzero(&mut ss_x);
                return Err(NcError::Internal);
            }
        };
        let ss = combine(&ss_m, &ss_x, &ct_x, pk_x);
        memzero(&mut ss_m);
        memzero(&mut ss_x);
        ct.extend_from_slice(&ct_x);
        Ok((ct, ss))
    }

    /// `Encapsulate` (draft Sec. 5.4) as `EncapsulateDerand(pk, random(64))`: one draw of 64
    /// bytes, none if `pk` is rejected.
    pub fn encaps(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        if pk.len() != PUBLICKEYBYTES {
            return Err(NcError::InvalidLength);
        }
        kem::check_pk(&pk[..PKM]).map_err(|_| NcError::InvalidInput)?;
        let mut eseed = random::<ENCAPS_SEEDBYTES>()?;
        let r = encaps_derand(pk, &eseed);
        memzero(&mut eseed);
        r
    }

    /// `Decapsulate` (draft Sec. 5.5): returns the 32-byte shared secret. For inputs of the
    /// right length it does not fail: a modified ciphertext gives a different secret (ML-KEM
    /// implicit rejection; X25519 without the all-zero check).
    pub fn decaps(ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
        if ct.len() != CIPHERTEXTBYTES || sk.len() != SECRETKEYBYTES {
            return Err(NcError::InvalidLength);
        }
        let (mut sk_m, mut sk_x, pk) = expand(sk)?;
        let (ct_m, ct_x) = ct.split_at(CTM);
        let r_m = kem::decaps(ct_m, &sk_m);
        let r_x = nc_x25519::shared_secret_raw(&sk_x, ct_x);
        memzero(&mut sk_m);
        memzero(&mut sk_x);
        match (r_m, r_x) {
            (Ok(mut ss_m), Ok(mut ss_x)) => {
                let ss = combine(&ss_m, &ss_x, ct_x, &pk[PKM..]);
                memzero(&mut ss_m);
                memzero(&mut ss_x);
                Ok(ss)
            }
            (a, b) => {
                if let Ok(mut v) = a {
                    memzero(&mut v);
                }
                if let Ok(mut v) = b {
                    memzero(&mut v);
                }
                Err(NcError::Internal)
            }
        }
    }
}

/// A byte string or an error, the result of most component functions of [`Group`].
type BytesResult = Result<Vec<u8>, NcError>;
/// Two byte strings (a key pair, or a ciphertext and a shared secret) or an error.
type PairResult = Result<(Vec<u8>, Vec<u8>), NcError>;

/// The description of one TLS group (RFC 10024): sizes, order, component functions.
struct Group {
    ec_pk: usize,
    ec_sk: usize,
    ec_ss: usize,
    kem_pk: usize,
    kem_sk: usize,
    kem_ct: usize,
    /// ECDH part first in shares, private state and shared secret.
    ec_first: bool,
    ec_keypair: fn() -> PairResult,
    ec_public: fn(&[u8]) -> BytesResult,
    ec_shared: fn(&[u8], &[u8]) -> BytesResult,
    /// `None`: no public validation exists (X25519; the all-zero check follows the computation).
    ec_validate: Option<fn(&[u8]) -> bool>,
    kem_keypair_derand: fn(&[u8; 64]) -> PairResult,
    kem_encaps_derand: fn(&[u8], &[u8; 32]) -> PairResult,
    kem_decaps: fn(&[u8], &[u8]) -> BytesResult,
    kem_check_pk: fn(&[u8]) -> Result<(), NcError>,
}

fn x_keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let (pk, mut sk) = nc_x25519::keypair()?;
    let r = (pk.to_vec(), sk.to_vec());
    memzero(&mut sk);
    Ok(r)
}
fn x_public(sk: &[u8]) -> Result<Vec<u8>, NcError> {
    Ok(nc_x25519::public_from_private(sk)?.to_vec())
}
/// X25519 as RFC 8446 / RFC 9846 Sec. 7.4.2 uses it: WITH the all-zero check.
fn x_shared(sk: &[u8], peer: &[u8]) -> Result<Vec<u8>, NcError> {
    let mut ss = nc_x25519::shared_secret(sk, peer)?;
    let v = ss.to_vec();
    memzero(&mut ss);
    Ok(v)
}

impl Group {
    fn join(&self, ec: &[u8], kem: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(ec.len() + kem.len());
        if self.ec_first {
            v.extend_from_slice(ec);
            v.extend_from_slice(kem);
        } else {
            v.extend_from_slice(kem);
            v.extend_from_slice(ec);
        }
        v
    }

    /// `(ecdh part, kem part)` of a concatenation whose ML-KEM part is `kem_len` long.
    fn split<'a>(&self, v: &'a [u8], kem_len: usize) -> (&'a [u8], &'a [u8]) {
        if self.ec_first {
            v.split_at(v.len() - kem_len)
        } else {
            let (kem, ec) = v.split_at(kem_len);
            (ec, kem)
        }
    }

    fn keypair_from(
        &self,
        kem_coins: &[u8; 64],
        ec_pk: &[u8],
        ec_sk: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        let (ek, mut dk) = (self.kem_keypair_derand)(kem_coins).map_err(|_| NcError::Internal)?;
        let out = (self.join(ec_pk, &ek), self.join(ec_sk, &dk));
        memzero(&mut dk);
        Ok(out)
    }

    fn keypair_derand(&self, coins: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        if coins.len() != 64 + self.ec_sk {
            return Err(NcError::InvalidLength);
        }
        let ec_sk = &coins[64..];
        // fails for a P-curve scalar outside [1, n-1]: our own input, not the peer's
        let ec_pk = (self.ec_public)(ec_sk).map_err(|_| NcError::Internal)?;
        let mut kc = [0u8; 64];
        kc.copy_from_slice(&coins[..64]);
        let r = self.keypair_from(&kc, &ec_pk, ec_sk);
        memzero(&mut kc);
        r
    }

    fn keypair(&self) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        let mut kc = random::<64>()?;
        let (ec_pk, mut ec_sk) = match (self.ec_keypair)() {
            Ok(v) => v,
            Err(_) => {
                memzero(&mut kc);
                return Err(NcError::Rng);
            }
        };
        let r = self.keypair_from(&kc, &ec_pk, &ec_sk);
        memzero(&mut kc);
        memzero(&mut ec_sk);
        r
    }

    /// The public checks of the client's share (RFC 10024 Sec. 4.2): length, FIPS 203
    /// Sec. 7.2, validation of the curve point.
    fn check_client_share<'a>(&self, share: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), NcError> {
        if share.len() != self.ec_pk + self.kem_pk {
            return Err(NcError::InvalidLength);
        }
        let (peer_ec, ek) = self.split(share, self.kem_pk);
        (self.kem_check_pk)(ek).map_err(|_| NcError::InvalidInput)?;
        if let Some(validate) = self.ec_validate {
            if !validate(peer_ec) {
                return Err(NcError::InvalidInput);
            }
        }
        Ok((peer_ec, ek))
    }

    /// Combines the two component results. Both have been computed before this is called.
    fn finish(
        &self,
        ec_part: Vec<u8>,
        kem_ct: Option<Vec<u8>>,
        r_kem: Result<Vec<u8>, NcError>,
        r_ec: Result<Vec<u8>, NcError>,
    ) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        match (r_kem, r_ec) {
            (Ok(mut ss_kem), Ok(mut ss_ec)) => {
                let ss = self.join(&ss_ec, &ss_kem);
                memzero(&mut ss_kem);
                memzero(&mut ss_ec);
                let share = match kem_ct {
                    Some(ct) => self.join(&ec_part, &ct),
                    None => Vec::new(),
                };
                Ok((share, ss))
            }
            (r_kem, r_ec) => {
                let kem_failed = r_kem.is_err();
                let ec_failed = r_ec.is_err();
                if let Ok(mut v) = r_kem {
                    memzero(&mut v);
                }
                if let Ok(mut v) = r_ec {
                    memzero(&mut v);
                }
                // The peer's values passed the public checks. What can still fail:
                //  X25519: the all-zero result, caused by the peer's low-order point.
                //  P-256 / P-384 and ML-KEM: only our own scalar / private state.
                if !kem_failed && ec_failed && self.ec_validate.is_none() {
                    Err(NcError::InvalidInput)
                } else {
                    Err(NcError::Internal)
                }
            }
        }
    }

    fn encaps_from(
        &self,
        peer_ec: &[u8],
        ek: &[u8],
        m: &[u8; 32],
        ec_pk: Vec<u8>,
        ec_sk: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        let r_kem = (self.kem_encaps_derand)(ek, m);
        let r_ec = (self.ec_shared)(ec_sk, peer_ec);
        match r_kem {
            Ok((ct, ss_kem)) => self.finish(ec_pk, Some(ct), Ok(ss_kem), r_ec),
            Err(e) => self.finish(ec_pk, None, Err(e), r_ec),
        }
    }

    fn encaps_derand(
        &self,
        client_share: &[u8],
        coins: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        if coins.len() != 32 + self.ec_sk {
            return Err(NcError::InvalidLength);
        }
        let (peer_ec, ek) = self.check_client_share(client_share)?;
        let ec_sk = &coins[32..];
        let ec_pk = (self.ec_public)(ec_sk).map_err(|_| NcError::Internal)?;
        let mut m = [0u8; 32];
        m.copy_from_slice(&coins[..32]);
        let r = self.encaps_from(peer_ec, ek, &m, ec_pk, ec_sk);
        memzero(&mut m);
        r
    }

    fn encaps(&self, client_share: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
        let (peer_ec, ek) = self.check_client_share(client_share)?;
        let mut m = random::<32>()?;
        let (ec_pk, mut ec_sk) = match (self.ec_keypair)() {
            Ok(v) => v,
            Err(_) => {
                memzero(&mut m);
                return Err(NcError::Rng);
            }
        };
        let r = self.encaps_from(peer_ec, ek, &m, ec_pk, &ec_sk);
        memzero(&mut m);
        memzero(&mut ec_sk);
        r
    }

    fn decaps(&self, server_share: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
        if server_share.len() != self.ec_pk + self.kem_ct || sk.len() != self.ec_sk + self.kem_sk {
            return Err(NcError::InvalidLength);
        }
        let (peer_ec, ct) = self.split(server_share, self.kem_ct);
        let (ec_sk, dk) = self.split(sk, self.kem_sk);
        // public: validation of the server's point
        if let Some(validate) = self.ec_validate {
            if !validate(peer_ec) {
                return Err(NcError::InvalidInput);
            }
        }
        let r_kem = (self.kem_decaps)(ct, dk);
        let r_ec = (self.ec_shared)(ec_sk, peer_ec);
        self.finish(Vec::new(), None, r_kem, r_ec).map(|(_, ss)| ss)
    }

    const fn ss_len(&self) -> usize {
        self.ec_ss + 32
    }
}

const G_X25519MLKEM768: Group = Group {
    ec_pk: 32,
    ec_sk: 32,
    ec_ss: 32,
    kem_pk: nc_mlkem::mlkem_768::PUBLICKEYBYTES,
    kem_sk: nc_mlkem::mlkem_768::SECRETKEYBYTES,
    kem_ct: nc_mlkem::mlkem_768::CIPHERTEXTBYTES,
    ec_first: false,
    ec_keypair: x_keypair,
    ec_public: x_public,
    ec_shared: x_shared,
    ec_validate: None,
    kem_keypair_derand: nc_mlkem::mlkem_768::keypair_derand,
    kem_encaps_derand: nc_mlkem::mlkem_768::encaps_derand,
    kem_decaps: nc_mlkem::mlkem_768::decaps,
    kem_check_pk: nc_mlkem::mlkem_768::check_pk,
};

const G_SECP256R1MLKEM768: Group = Group {
    ec_pk: nc_ecdh::p256::PUBLICKEYBYTES,
    ec_sk: nc_ecdh::p256::SECRETKEYBYTES,
    ec_ss: nc_ecdh::p256::BYTES,
    kem_pk: nc_mlkem::mlkem_768::PUBLICKEYBYTES,
    kem_sk: nc_mlkem::mlkem_768::SECRETKEYBYTES,
    kem_ct: nc_mlkem::mlkem_768::CIPHERTEXTBYTES,
    ec_first: true,
    ec_keypair: nc_ecdh::p256::keypair,
    ec_public: nc_ecdh::p256::public_from_private,
    ec_shared: nc_ecdh::p256::shared_secret,
    ec_validate: Some(nc_ecdh::p256::validate_public),
    kem_keypair_derand: nc_mlkem::mlkem_768::keypair_derand,
    kem_encaps_derand: nc_mlkem::mlkem_768::encaps_derand,
    kem_decaps: nc_mlkem::mlkem_768::decaps,
    kem_check_pk: nc_mlkem::mlkem_768::check_pk,
};

const G_SECP384R1MLKEM1024: Group = Group {
    ec_pk: nc_ecdh::p384::PUBLICKEYBYTES,
    ec_sk: nc_ecdh::p384::SECRETKEYBYTES,
    ec_ss: nc_ecdh::p384::BYTES,
    kem_pk: nc_mlkem::mlkem_1024::PUBLICKEYBYTES,
    kem_sk: nc_mlkem::mlkem_1024::SECRETKEYBYTES,
    kem_ct: nc_mlkem::mlkem_1024::CIPHERTEXTBYTES,
    ec_first: true,
    ec_keypair: nc_ecdh::p384::keypair,
    ec_public: nc_ecdh::p384::public_from_private,
    ec_shared: nc_ecdh::p384::shared_secret,
    ec_validate: Some(nc_ecdh::p384::validate_public),
    kem_keypair_derand: nc_mlkem::mlkem_1024::keypair_derand,
    kem_encaps_derand: nc_mlkem::mlkem_1024::encaps_derand,
    kem_decaps: nc_mlkem::mlkem_1024::decaps,
    kem_check_pk: nc_mlkem::mlkem_1024::check_pk,
};

macro_rules! tls_group_module {
    ($name:ident, $g:ident, $code:expr, $doc:literal) => {
        #[doc = $doc]
        ///
        /// TLS 1.3 key-agreement building block (RFC 10024). The shared secret is the plain
        /// concatenation of the component secrets: feed it only into the TLS 1.3 key schedule
        /// (or another KDF), never use it as a key.
        pub mod $name {
            use super::$g as G;
            use nc_common::NcError;

            /// TLS "Supported Groups" code point (RFC 10024 Sec. 7).
            pub const GROUP: u16 = $code;
            /// Length of the client key share.
            pub const PUBLICKEYBYTES: usize = G.ec_pk + G.kem_pk;
            /// Length of the client's private state.
            pub const SECRETKEYBYTES: usize = G.ec_sk + G.kem_sk;
            /// Length of the server key share.
            pub const CIPHERTEXTBYTES: usize = G.ec_pk + G.kem_ct;
            /// Length of the concatenated shared secret (KDF input only).
            pub const BYTES: usize = G.ss_len();
            /// Same as [`PUBLICKEYBYTES`].
            pub const CLIENTSHAREBYTES: usize = PUBLICKEYBYTES;
            /// Same as [`CIPHERTEXTBYTES`].
            pub const SERVERSHAREBYTES: usize = CIPHERTEXTBYTES;
            /// Coins of [`keypair_derand`]: ML-KEM `d || z` (64) || ECDH private key.
            pub const KEYPAIR_SEEDBYTES: usize = 64 + G.ec_sk;
            /// Coins of [`encaps_derand`]: ML-KEM `m` (32) || ECDH ephemeral private key.
            pub const ENCAPS_SEEDBYTES: usize = 32 + G.ec_sk;

            /// Client: returns `(client_share, sk)`. Draws 64 bytes for ML-KEM, then generates
            /// the ECDH key pair. `sk` is the ephemeral private state for [`decaps`].
            pub fn keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
                G.keypair()
            }

            /// Client, from caller-supplied coins (see [`KEYPAIR_SEEDBYTES`]). For the P-curve
            /// groups the ECDH private key must be a big-endian scalar in `[1, n-1]`
            /// (`NcError::Internal` otherwise).
            pub fn keypair_derand(coins: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                G.keypair_derand(coins)
            }

            /// Server: returns `(server_share, ss)`. Validates the client share first
            /// (`NcError::InvalidLength` / `NcError::InvalidInput`), then draws 32 bytes for
            /// ML-KEM and generates the ECDH key pair.
            pub fn encaps(client_share: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                G.encaps(client_share)
            }

            /// Server, from caller-supplied coins (see [`ENCAPS_SEEDBYTES`]).
            pub fn encaps_derand(
                client_share: &[u8],
                coins: &[u8],
            ) -> Result<(Vec<u8>, Vec<u8>), NcError> {
                G.encaps_derand(client_share, coins)
            }

            /// Client: returns the concatenated shared secret. `NcError::InvalidInput` if the
            /// ECDH part of the server share is rejected (invalid point, all-zero X25519
            /// result); a modified ML-KEM ciphertext gives a different secret, not an error.
            pub fn decaps(server_share: &[u8], sk: &[u8]) -> Result<Vec<u8>, NcError> {
                G.decaps(server_share, sk)
            }
        }
    };
}

tls_group_module!(
    x25519mlkem768,
    G_X25519MLKEM768,
    0x11EC,
    "X25519MLKEM768: shares `ML-KEM-768 || X25519`, secret `ML-KEM (32) || X25519 (32)`."
);
tls_group_module!(
    secp256r1mlkem768,
    G_SECP256R1MLKEM768,
    0x11EB,
    "SecP256r1MLKEM768: shares `P-256 || ML-KEM-768`, secret `ECDH (32) || ML-KEM (32)`."
);
tls_group_module!(
    secp384r1mlkem1024,
    G_SECP384R1MLKEM1024,
    0x11ED,
    "SecP384r1MLKEM1024: shares `P-384 || ML-KEM-1024`, secret `ECDH (48) || ML-KEM (32)`."
);

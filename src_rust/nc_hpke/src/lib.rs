//! Rust counterpart of `nc_hpke` (`include/nc_hpke.h`, `src/hpke`): Hybrid Public Key Encryption.
//!
//! 1. **RFC 9180** (February 2022), stable: modes Base, PSK, Auth, AuthPSK; DHKEM(P-256,
//!    HKDF-SHA256) `0x0010`, DHKEM(P-384, HKDF-SHA384) `0x0011`,
//!    DHKEM(X25519, HKDF-SHA256) `0x0020`; HKDF-SHA256/384/512; AES-128-GCM,
//!    AES-256-GCM, ChaCha20Poly1305, export-only. DHKEM(P-521) `0x0012` and DHKEM(X448)
//!    `0x0021` are not implemented (`HpkeError::Unsupported`).
//! 2. **PROVISIONAL**, after the Internet-Draft `draft-ietf-hpke-pq-05` (6 July 2026) with
//!    `draft-ietf-hpke-hpke-05` (one-stage KDFs), `draft-irtf-cfrg-hybrid-kems-12`,
//!    `draft-irtf-cfrg-concrete-hybrid-kems-04` and RFC 9861 (TurboSHAKE): the KEMs ML-KEM-512
//!    `0x0040`, ML-KEM-768 `0x0041`, ML-KEM-1024 `0x0042`, MLKEM768-P256 `0x0050`,
//!    MLKEM1024-P384 `0x0051`, MLKEM768-X25519 (X-Wing) `0x647a`, and the one-stage KDFs
//!    SHAKE128 `0x0010`, SHAKE256 `0x0011`, TurboSHAKE128 `0x0012`, TurboSHAKE256 `0x0013`.
//!    Drafts change: names, code points and encodings of this part are not final. These KEMs
//!    have no Auth / AuthPSK mode (`HpkeError::Unsupported`).
//!
//! Keys, encapsulated keys and ciphertexts are the byte strings of the specifications; the
//! formats, the rules and the limits are those of the C header. The context keeps the
//! sequence number: a nonce cannot repeat, and a context cannot be cloned.
//!
//! HPKE gives no sender authentication in Base mode, no forward secrecy against a compromise
//! of the recipient key, no replay protection and does not hide the plaintext length
//! (RFC 9180 section 9).
//!
//! Secret-dependent work is done by the constant-time code of the component crates; this
//! crate branches only on identifiers, lengths, the mode and their public verdicts. Secret
//! temporaries are wiped. Returned `Vec`s with secrets (private keys, plaintexts, exported
//! values) belong to the caller. Not checked with Valgrind or dudect.

#![forbid(unsafe_code)]

use nc_common::ct::memzero;
use nc_common::{randombytes, NcError};
use nc_hash::{Hash, HashId};
use nc_kdf::Hmac;

/// Errors, with the meaning and the numeric code of the C library (`NC_HPKE_ERR_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HpkeError {
    /// Bad length of an input other than a key, inconsistent PSK inputs, wrong role.
    Fail,
    /// Invalid public key, private key or `enc` (wrong length, failed validation,
    /// encapsulation or decapsulation error, DeriveKeyPair error).
    Key,
    /// Authentication of a ciphertext failed.
    Open,
    /// Sequence number exhausted.
    Limit,
    /// The random number generator failed.
    Rng,
    /// Unknown algorithm, Auth mode with a KEM that has none, seal/open on an export-only
    /// context.
    Unsupported,
}

impl HpkeError {
    /// The return value of the C function in the same situation.
    pub const fn code(self) -> i32 {
        match self {
            HpkeError::Fail => -1,
            HpkeError::Key => -2,
            HpkeError::Open => -3,
            HpkeError::Limit => -4,
            HpkeError::Rng => -5,
            HpkeError::Unsupported => -6,
        }
    }
}

impl core::fmt::Display for HpkeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            HpkeError::Fail => "HPKE: invalid argument",
            HpkeError::Key => "HPKE: invalid key or encapsulated key",
            HpkeError::Open => "HPKE: ciphertext authentication failed",
            HpkeError::Limit => "HPKE: message limit of the context reached",
            HpkeError::Rng => "HPKE: random number generator failed",
            HpkeError::Unsupported => "HPKE: algorithm or mode not supported",
        })
    }
}

impl std::error::Error for HpkeError {}

impl From<HpkeError> for NcError {
    fn from(e: HpkeError) -> NcError {
        match e {
            HpkeError::Fail | HpkeError::Key => NcError::InvalidInput,
            HpkeError::Open => NcError::VerificationFailed,
            HpkeError::Limit => NcError::Internal,
            HpkeError::Rng => NcError::Rng,
            HpkeError::Unsupported => NcError::Unsupported,
        }
    }
}

type Res<T> = Result<T, HpkeError>;

// ---- identifiers -------------------------------------------------------------------------

pub const MODE_BASE: u8 = 0x00;
pub const MODE_PSK: u8 = 0x01;
pub const MODE_AUTH: u8 = 0x02;
pub const MODE_AUTH_PSK: u8 = 0x03;

pub const KEM_DHKEM_P256_HKDF_SHA256: u16 = 0x0010;
pub const KEM_DHKEM_P384_HKDF_SHA384: u16 = 0x0011;
pub const KEM_DHKEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// PROVISIONAL (draft-ietf-hpke-pq-05).
pub const KEM_MLKEM_512: u16 = 0x0040;
/// PROVISIONAL (draft-ietf-hpke-pq-05).
pub const KEM_MLKEM_768: u16 = 0x0041;
/// PROVISIONAL (draft-ietf-hpke-pq-05).
pub const KEM_MLKEM_1024: u16 = 0x0042;
/// PROVISIONAL (draft-ietf-hpke-pq-05).
pub const KEM_MLKEM768_P256: u16 = 0x0050;
/// PROVISIONAL (draft-ietf-hpke-pq-05).
pub const KEM_MLKEM1024_P384: u16 = 0x0051;
/// PROVISIONAL (draft-ietf-hpke-pq-05); the X-Wing construction.
pub const KEM_MLKEM768_X25519: u16 = 0x647a;
/// PROVISIONAL: another name of [`KEM_MLKEM768_X25519`].
pub const KEM_XWING: u16 = KEM_MLKEM768_X25519;

pub const KDF_HKDF_SHA256: u16 = 0x0001;
pub const KDF_HKDF_SHA384: u16 = 0x0002;
pub const KDF_HKDF_SHA512: u16 = 0x0003;
/// PROVISIONAL one-stage KDF (draft-ietf-hpke-pq-05).
pub const KDF_SHAKE128: u16 = 0x0010;
/// PROVISIONAL one-stage KDF (draft-ietf-hpke-pq-05).
pub const KDF_SHAKE256: u16 = 0x0011;
/// PROVISIONAL one-stage KDF (draft-ietf-hpke-pq-05).
pub const KDF_TURBOSHAKE128: u16 = 0x0012;
/// PROVISIONAL one-stage KDF (draft-ietf-hpke-pq-05).
pub const KDF_TURBOSHAKE256: u16 = 0x0013;

pub const AEAD_AES_128_GCM: u16 = 0x0001;
pub const AEAD_AES_256_GCM: u16 = 0x0002;
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;
pub const AEAD_EXPORT_ONLY: u16 = 0xFFFF;

pub const MAX_NSECRET: usize = 48;
pub const MAX_NENC: usize = 1665;
pub const MAX_NPK: usize = 1665;
pub const MAX_NSK: usize = 64;
pub const MAX_NH: usize = 64;
pub const MAX_NK: usize = 32;
/// Nonce length of the three AEADs.
pub const NN: usize = 12;
/// Tag length of the three AEADs.
pub const NT: usize = 16;
pub const MAX_IKME: usize = 160;
/// A PSK must have at least 32 bytes of entropy (RFC 9180 sections 5.1.2 and 9.5); shorter
/// ones are refused. RFC 9180 section 9.5 continues: the PSK "SHOULD be of length Nh bytes or
/// longer. Using a PSK longer than 32 bytes but shorter than Nh bytes is permitted."
/// Decision: the minimum is 32 bytes for every KDF, not Nh. 32 bytes of entropy (256 bits)
/// meet the security level of every suite of this library, and the RFC's own test vectors use
/// 32-byte PSKs with HKDF-SHA512 (Nh = 64), which a minimum of Nh would refuse. Callers that
/// can should use Nh bytes (`kdf_nh`). A password is not a PSK.
pub const MIN_PSKBYTES: usize = 32;
/// One-stage KDFs: longest psk, psk_id, info and exported value.
pub const ONESTAGE_MAX_INPUT: usize = 65535;

/// Role of a context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Sender,
    Receiver,
}

/// A ciphersuite (KEM, KDF, AEAD identifiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Suite {
    pub kem: u16,
    pub kdf: u16,
    pub aead: u16,
}

impl Suite {
    pub const fn new(kem: u16, kdf: u16, aead: u16) -> Self {
        Suite { kem, kdf, aead }
    }

    /// All three identifiers are known (export-only counts as known).
    pub fn is_supported(&self) -> bool {
        kem_find(self.kem).is_some()
            && kdf_find(self.kdf).is_some()
            && aead_nk_opt(self.aead).is_some()
    }

    /// An identifier belongs to the PROVISIONAL (Internet-Draft) part.
    pub fn is_provisional(&self) -> bool {
        kem_find(self.kem).is_some_and(|k| k.kind != Kind::Dh)
            || kdf_find(self.kdf).is_some_and(|d| d.xof != Xof::None)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dh,
    MlKem,
    Hybrid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Grp {
    None,
    P256,
    P384,
    X25519,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ml {
    None,
    L512,
    L768,
    L1024,
}

struct KemDesc {
    id: u16,
    nsecret: usize,
    nenc: usize,
    npk: usize,
    nsk: usize,
    nrandom: usize,
    kind: Kind,
    grp: Grp,
    ml: Ml,
    hash: HashId,
    label: &'static [u8],
}

#[allow(clippy::too_many_arguments)] // one positional row of the KDF table
const fn kd(
    id: u16,
    nsecret: usize,
    nenc: usize,
    npk: usize,
    nsk: usize,
    nrandom: usize,
    kind: Kind,
    grp: Grp,
    ml: Ml,
    hash: HashId,
    label: &'static [u8],
) -> KemDesc {
    KemDesc {
        id,
        nsecret,
        nenc,
        npk,
        nsk,
        nrandom,
        kind,
        grp,
        ml,
        hash,
        label,
    }
}

static KEMS: [KemDesc; 9] = [
    kd(
        0x0010,
        32,
        65,
        65,
        32,
        32,
        Kind::Dh,
        Grp::P256,
        Ml::None,
        HashId::Sha256,
        b"",
    ),
    kd(
        0x0011,
        48,
        97,
        97,
        48,
        48,
        Kind::Dh,
        Grp::P384,
        Ml::None,
        HashId::Sha384,
        b"",
    ),
    kd(
        0x0020,
        32,
        32,
        32,
        32,
        32,
        Kind::Dh,
        Grp::X25519,
        Ml::None,
        HashId::Sha256,
        b"",
    ),
    kd(
        0x0040,
        32,
        768,
        800,
        64,
        32,
        Kind::MlKem,
        Grp::None,
        Ml::L512,
        HashId::Sha256,
        b"",
    ),
    kd(
        0x0041,
        32,
        1088,
        1184,
        64,
        32,
        Kind::MlKem,
        Grp::None,
        Ml::L768,
        HashId::Sha256,
        b"",
    ),
    kd(
        0x0042,
        32,
        1568,
        1568,
        64,
        32,
        Kind::MlKem,
        Grp::None,
        Ml::L1024,
        HashId::Sha256,
        b"",
    ),
    // draft-irtf-cfrg-concrete-hybrid-kems-04 section 4; nrandom = 32 + Nseed of the group
    kd(
        0x0050,
        32,
        1153,
        1249,
        32,
        32 + 128,
        Kind::Hybrid,
        Grp::P256,
        Ml::L768,
        HashId::Sha256,
        b"MLKEM768-P256",
    ),
    kd(
        0x0051,
        32,
        1665,
        1665,
        32,
        32 + 48,
        Kind::Hybrid,
        Grp::P384,
        Ml::L1024,
        HashId::Sha256,
        b"MLKEM1024-P384",
    ),
    kd(
        0x647a,
        32,
        1120,
        1216,
        32,
        32 + 32,
        Kind::Hybrid,
        Grp::X25519,
        Ml::L768,
        HashId::Sha256,
        b"\\.//^\\",
    ),
];

fn kem_find(id: u16) -> Option<&'static KemDesc> {
    KEMS.iter().find(|k| k.id == id)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Xof {
    None,
    Shake128,
    Shake256,
    Turbo128,
    Turbo256,
}

struct KdfDesc {
    id: u16,
    nh: usize,
    hash: HashId,
    xof: Xof,
}

static KDFS: [KdfDesc; 7] = [
    KdfDesc {
        id: 0x0001,
        nh: 32,
        hash: HashId::Sha256,
        xof: Xof::None,
    },
    KdfDesc {
        id: 0x0002,
        nh: 48,
        hash: HashId::Sha384,
        xof: Xof::None,
    },
    KdfDesc {
        id: 0x0003,
        nh: 64,
        hash: HashId::Sha512,
        xof: Xof::None,
    },
    KdfDesc {
        id: 0x0010,
        nh: 32,
        hash: HashId::Shake128,
        xof: Xof::Shake128,
    },
    KdfDesc {
        id: 0x0011,
        nh: 64,
        hash: HashId::Shake256,
        xof: Xof::Shake256,
    },
    KdfDesc {
        id: 0x0012,
        nh: 32,
        hash: HashId::Shake128,
        xof: Xof::Turbo128,
    },
    KdfDesc {
        id: 0x0013,
        nh: 64,
        hash: HashId::Shake256,
        xof: Xof::Turbo256,
    },
];

fn kdf_find(id: u16) -> Option<&'static KdfDesc> {
    KDFS.iter().find(|k| k.id == id)
}

/// Key length; `Some(0)` for export-only; `None` for an unknown identifier.
fn aead_nk_opt(id: u16) -> Option<usize> {
    match id {
        AEAD_AES_128_GCM => Some(16),
        AEAD_AES_256_GCM | AEAD_CHACHA20_POLY1305 => Some(32),
        AEAD_EXPORT_ONLY => Some(0),
        _ => None,
    }
}

/// Nsecret of a KEM; 0 for an unknown identifier (as all the lookups below).
pub fn kem_nsecret(kem: u16) -> usize {
    kem_find(kem).map_or(0, |k| k.nsecret)
}
pub fn kem_nenc(kem: u16) -> usize {
    kem_find(kem).map_or(0, |k| k.nenc)
}
pub fn kem_npk(kem: u16) -> usize {
    kem_find(kem).map_or(0, |k| k.npk)
}
pub fn kem_nsk(kem: u16) -> usize {
    kem_find(kem).map_or(0, |k| k.nsk)
}
/// Length of `ikm_e` for [`setup_sender_derand`]; for a DHKEM (any length allowed) Nsk.
pub fn kem_nrandom(kem: u16) -> usize {
    kem_find(kem).map_or(0, |k| k.nrandom)
}
/// The KEM offers the Auth and AuthPSK modes.
pub fn kem_has_auth(kem: u16) -> bool {
    kem_find(kem).is_some_and(|k| k.kind == Kind::Dh)
}
pub fn kdf_nh(kdf: u16) -> usize {
    kdf_find(kdf).map_or(0, |d| d.nh)
}
pub fn kdf_is_one_stage(kdf: u16) -> bool {
    kdf_find(kdf).is_some_and(|d| d.xof != Xof::None)
}
pub fn aead_nk(aead: u16) -> usize {
    aead_nk_opt(aead).unwrap_or(0)
}
pub fn aead_nn(aead: u16) -> usize {
    if aead_nk(aead) != 0 {
        NN
    } else {
        0
    }
}
pub fn aead_nt(aead: u16) -> usize {
    if aead_nk(aead) != 0 {
        NT
    } else {
        0
    }
}

// ---- helpers -----------------------------------------------------------------------------

const HPKE_V1: &[u8; 7] = b"HPKE-v1";

fn i2osp2(v: usize) -> [u8; 2] {
    [(v >> 8) as u8, v as u8]
}

fn kem_suite_id(kem: u16) -> [u8; 5] {
    [b'K', b'E', b'M', (kem >> 8) as u8, kem as u8]
}

fn hpke_suite_id(s: &Suite) -> [u8; 10] {
    [
        b'H',
        b'P',
        b'K',
        b'E',
        (s.kem >> 8) as u8,
        s.kem as u8,
        (s.kdf >> 8) as u8,
        s.kdf as u8,
        (s.aead >> 8) as u8,
        s.aead as u8,
    ]
}

// RFC 9180 section 7.2.1, table 4, for HKDF-SHA256 (the SHA-384/512 limits exceed any usize).
const SHA256_MAX_PSK: u64 = (1u64 << 61) - 88;
const SHA256_MAX_PSK_ID: u64 = (1u64 << 61) - 93;
const SHA256_MAX_INFO: u64 = (1u64 << 61) - 91;
const SHA256_MAX_EXPCTX: u64 = (1u64 << 61) - 120;
const SHA256_MAX_IKM: u64 = (1u64 << 61) - 84;

/// The `ikm` limit of table 4 applies to the DHKEMs with HKDF-SHA256 only: the ML-KEM and
/// hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05 sections 3 and 4), which has no
/// input limit, and their `hash` field is not used. Checked in `dhkem_derive`, before `ikm` is
/// read, as in C and Python.
fn ikm_too_long(k: &KemDesc, len: u64) -> bool {
    k.kind == Kind::Dh && k.hash == HashId::Sha256 && len > SHA256_MAX_IKM
}

// ---- two-stage KDF (RFC 9180 section 4) ----------------------------------------------------

/// LabeledExtract(salt, label, ikm) = HMAC(salt, "HPKE-v1" || suite_id || label || ikm).
fn labeled_extract(
    h: HashId,
    prk: &mut [u8],
    salt: &[u8],
    sid: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Res<()> {
    let mut m = Hmac::new(h, salt).map_err(|_| HpkeError::Fail)?;
    let r = (|| {
        m.update(HPKE_V1)?;
        m.update(sid)?;
        m.update(label)?;
        m.update(ikm)?;
        m.finalize_into(prk)
    })();
    m.clear();
    r.map(|_| ()).map_err(|_| HpkeError::Fail)
}

/// LabeledExpand(prk, label, info, L) = HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id
/// || label || info, L), on the incremental HMAC so that `info` needs no copy.
fn labeled_expand(
    h: HashId,
    out: &mut [u8],
    prk: &[u8],
    sid: &[u8],
    label: &[u8],
    info: &[&[u8]],
) -> Res<()> {
    let nh = h.digest_len();
    let l = out.len();
    if nh == 0 || l > 255 * nh {
        return Err(HpkeError::Fail);
    }
    let l2 = i2osp2(l);
    let mut base = Hmac::new(h, prk).map_err(|_| HpkeError::Fail)?;
    let mut t = [0u8; 64];
    let mut done = 0usize;
    let mut block = 0u8;
    let mut res: Result<(), NcError> = Ok(());
    while done < l {
        block += 1;
        let mut c = base.clone();
        res = (|| {
            if block > 1 {
                c.update(&t[..nh])?;
            }
            c.update(&l2)?;
            c.update(HPKE_V1)?;
            c.update(sid)?;
            c.update(label)?;
            for p in info {
                c.update(p)?;
            }
            c.update(&[block])?;
            c.finalize_into(&mut t[..nh]).map(|_| ())
        })();
        c.clear();
        if res.is_err() {
            break;
        }
        let take = core::cmp::min(l - done, nh);
        out[done..done + take].copy_from_slice(&t[..take]);
        done += take;
    }
    base.clear();
    memzero(&mut t);
    if res.is_err() {
        memzero(out);
        return Err(HpkeError::Fail);
    }
    Ok(())
}

// ---- one-stage KDF: SHAKE (nc_hash) and TurboSHAKE (RFC 9861) --------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Keccak-p[1600, 12 rounds]: the last 12 rounds of Keccak-f[1600] (RFC 9861 section 2.2).
fn keccak_p1600_12(s: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for rc in &KECCAK_RC[12..] {
        for i in 0..5 {
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                s[j + i] ^= t;
            }
        }
        let mut t = s[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = s[j];
            s[j] = t.rotate_left(KECCAK_ROT[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&s[j..j + 5]);
            for i in 0..5 {
                s[j + i] ^= !bc[(i + 1) % 5] & bc[(i + 2) % 5];
            }
        }
        s[0] ^= *rc;
    }
    nc_common::ct::wipe(&mut bc);
}

enum XofState {
    Shake(Hash),
    Turbo {
        st: [u64; 25],
        pos: usize,
        rate: usize,
    },
}

impl XofState {
    fn new(x: Xof) -> Res<XofState> {
        Ok(match x {
            Xof::Shake128 => XofState::Shake(Hash::new(HashId::Shake128)),
            Xof::Shake256 => XofState::Shake(Hash::new(HashId::Shake256)),
            Xof::Turbo128 => XofState::Turbo {
                st: [0; 25],
                pos: 0,
                rate: 168,
            },
            Xof::Turbo256 => XofState::Turbo {
                st: [0; 25],
                pos: 0,
                rate: 136,
            },
            Xof::None => return Err(HpkeError::Unsupported),
        })
    }

    fn absorb(&mut self, data: &[u8]) -> Res<()> {
        match self {
            XofState::Shake(h) => h.update(data).map_err(|_| HpkeError::Fail),
            XofState::Turbo { st, pos, rate } => {
                for &b in data {
                    st[*pos / 8] ^= (b as u64) << (8 * (*pos % 8));
                    *pos += 1;
                    if *pos == *rate {
                        keccak_p1600_12(st);
                        *pos = 0;
                    }
                }
                Ok(())
            }
        }
    }

    /// Ends the input and writes the output (called once).
    fn squeeze(&mut self, out: &mut [u8]) -> Res<()> {
        match self {
            XofState::Shake(h) => h.squeeze(out).map_err(|_| HpkeError::Fail),
            XofState::Turbo { st, pos, rate } => {
                st[*pos / 8] ^= 0x1Fu64 << (8 * (*pos % 8));
                st[(*rate - 1) / 8] ^= 0x80u64 << (8 * ((*rate - 1) % 8));
                keccak_p1600_12(st);
                *pos = 0;
                for o in out.iter_mut() {
                    if *pos == *rate {
                        keccak_p1600_12(st);
                        *pos = 0;
                    }
                    *o = (st[*pos / 8] >> (8 * (*pos % 8))) as u8;
                    *pos += 1;
                }
                Ok(())
            }
        }
    }

    fn clear(&mut self) {
        match self {
            XofState::Shake(h) => h.clear(),
            XofState::Turbo { st, .. } => nc_common::ct::wipe(st),
        }
    }
}

/// LabeledDerive(ikm, label, context, L) = Derive(ikm || "HPKE-v1" || suite_id ||
/// lengthPrefixed(label) || I2OSP(L, 2) || context, L) (draft-ietf-hpke-hpke-05 section 4.4).
fn labeled_derive(
    x: Xof,
    out: &mut [u8],
    ikm: &[&[u8]],
    sid: &[u8],
    label: &[u8],
    context: &[&[u8]],
) -> Res<()> {
    if out.len() > ONESTAGE_MAX_INPUT {
        return Err(HpkeError::Fail);
    }
    let mut st = XofState::new(x)?;
    let outlen = out.len();
    let r = (|| {
        for p in ikm {
            st.absorb(p)?;
        }
        st.absorb(HPKE_V1)?;
        st.absorb(sid)?;
        st.absorb(&i2osp2(label.len()))?;
        st.absorb(label)?;
        st.absorb(&i2osp2(outlen))?;
        for p in context {
            st.absorb(p)?;
        }
        st.squeeze(out)
    })();
    st.clear();
    if r.is_err() {
        memzero(out);
    }
    r
}

/// PROVISIONAL. `Derive(ikm, L)` of a one-stage KDF (draft-ietf-hpke-pq-05 section 5):
/// SHAKE128/256 or TurboSHAKE128/256 with D = 0x1F (RFC 9861). `Unsupported` for HKDF.
pub fn kdf_derive(kdf: u16, outlen: usize, ikm: &[u8]) -> Res<Vec<u8>> {
    let d = kdf_find(kdf).ok_or(HpkeError::Unsupported)?;
    let mut st = XofState::new(d.xof)?;
    let mut out = vec![0u8; outlen];
    let r = st.absorb(ikm).and_then(|_| st.squeeze(&mut out));
    st.clear();
    r.map(|_| out)
}

// ---- groups ------------------------------------------------------------------------------

fn grp_nsk(g: Grp) -> usize {
    match g {
        Grp::P256 | Grp::X25519 => 32,
        Grp::P384 => 48,
        Grp::None => 0,
    }
}

/// pk = sk * G; `Key` if sk is not a valid private key (NIST curves: outside [1, n-1]; the
/// component crate checks that in constant time and reveals only the verdict).
fn grp_pk(g: Grp, sk: &[u8]) -> Res<Vec<u8>> {
    match g {
        Grp::P256 => nc_ecdh::p256::public_from_private(sk),
        Grp::P384 => nc_ecdh::p384::public_from_private(sk),
        Grp::X25519 => nc_x25519::public_from_private(sk).map(|a| a.to_vec()),
        Grp::None => Err(NcError::Unsupported),
    }
    .map_err(|_| HpkeError::Key)
}

/// Public-key validation of RFC 9180 section 7.1.4 (public data).
fn grp_validate(g: Grp, pk: &[u8]) -> bool {
    match g {
        Grp::P256 => nc_ecdh::p256::validate_public(pk),
        Grp::P384 => nc_ecdh::p384::validate_public(pk),
        Grp::X25519 => pk.len() == 32,
        Grp::None => false,
    }
}

/// DH(sk, pk). NIST curves: full validation of pk, point at infinity refused. X25519: with
/// `check_zero` the all-zero result is refused (RFC 9180 section 7.1.4); without, the bare
/// function of RFC 7748, as the hybrid KEM specifies.
fn grp_dh(g: Grp, sk: &[u8], pk: &[u8], check_zero: bool) -> Res<Vec<u8>> {
    match g {
        Grp::P256 => nc_ecdh::p256::shared_secret(sk, pk),
        Grp::P384 => nc_ecdh::p384::shared_secret(sk, pk),
        Grp::X25519 => {
            if check_zero {
                nc_x25519::shared_secret(sk, pk).map(|a| a.to_vec())
            } else {
                nc_x25519::shared_secret_raw(sk, pk).map(|a| a.to_vec())
            }
        }
        Grp::None => Err(NcError::Unsupported),
    }
    .map_err(|_| HpkeError::Key)
}

// ---- ML-KEM by level -----------------------------------------------------------------------

fn mlkem_npk(m: Ml) -> usize {
    match m {
        Ml::L512 => 800,
        Ml::L768 => 1184,
        _ => 1568,
    }
}

fn mlkem_nct(m: Ml) -> usize {
    match m {
        Ml::L512 => 768,
        Ml::L768 => 1088,
        _ => 1568,
    }
}

/// (ek, dk) = ML-KEM.KeyGen_internal(d, z)
fn mlkem_keypair_derand(m: Ml, coins: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let mut c = [0u8; 64];
    if coins.len() != 64 {
        return Err(HpkeError::Key);
    }
    c.copy_from_slice(coins);
    let r = match m {
        Ml::L512 => nc_mlkem::mlkem_512::keypair_derand(&c),
        Ml::L768 => nc_mlkem::mlkem_768::keypair_derand(&c),
        Ml::L1024 => nc_mlkem::mlkem_1024::keypair_derand(&c),
        Ml::None => Err(NcError::Unsupported),
    };
    memzero(&mut c);
    r.map_err(|_| HpkeError::Key)
}

/// (ct, ss) = ML-KEM.Encaps_internal(ek, m), with the FIPS 203 section 7.2 key check
fn mlkem_encaps_derand(m: Ml, pk: &[u8], coins: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let mut c = [0u8; 32];
    if coins.len() != 32 {
        return Err(HpkeError::Fail);
    }
    c.copy_from_slice(coins);
    let r = match m {
        Ml::L512 => nc_mlkem::mlkem_512::encaps_derand(pk, &c),
        Ml::L768 => nc_mlkem::mlkem_768::encaps_derand(pk, &c),
        Ml::L1024 => nc_mlkem::mlkem_1024::encaps_derand(pk, &c),
        Ml::None => Err(NcError::Unsupported),
    };
    memzero(&mut c);
    r.map_err(|_| HpkeError::Key)
}

fn mlkem_decaps(m: Ml, ct: &[u8], dk: &[u8]) -> Res<Vec<u8>> {
    match m {
        Ml::L512 => nc_mlkem::mlkem_512::decaps(ct, dk),
        Ml::L768 => nc_mlkem::mlkem_768::decaps(ct, dk),
        Ml::L1024 => nc_mlkem::mlkem_1024::decaps(ct, dk),
        Ml::None => Err(NcError::Unsupported),
    }
    .map_err(|_| HpkeError::Key)
}

fn mlkem_check_pk(m: Ml, pk: &[u8]) -> bool {
    match m {
        Ml::L512 => nc_mlkem::mlkem_512::check_pk(pk),
        Ml::L768 => nc_mlkem::mlkem_768::check_pk(pk),
        Ml::L1024 => nc_mlkem::mlkem_1024::check_pk(pk),
        Ml::None => Err(NcError::Unsupported),
    }
    .is_ok()
}

// ---- DHKEM (RFC 9180 section 4.1) ------------------------------------------------------------

/// DeriveKeyPair of RFC 9180 section 7.1.3 -> (pk, sk)
///
/// RFC 9180 section 7.1.3: "For a given KEM, the ikm parameter given to DeriveKeyPair() SHOULD
/// have length at least Nsk, and SHOULD have at least Nsk bytes of entropy." This library makes
/// the length part a requirement for the DHKEMs: `ikm` shorter than Nsk is `HpkeError::Fail`
/// (an empty `ikm` would give a fixed key pair that anyone can compute). The entropy cannot be
/// checked. The upper limit of RFC 9180 table 4 (`ikm_too_long`) is checked here too. Every
/// DHKEM derivation comes through here, so both rules hold on every path: `derive_key_pair`,
/// `generate_key_pair` (always Nsk random bytes), `kem_encap_derand` and the setup functions,
/// whose `ikm_e` is the `ikm` of the ephemeral key pair.
fn dhkem_derive(k: &KemDesc, ikm: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    if ikm.len() < k.nsk || ikm_too_long(k, ikm.len() as u64) {
        return Err(HpkeError::Fail);
    }
    let sid = kem_suite_id(k.id);
    let nh = k.hash.digest_len();
    let mut prk = [0u8; 64];
    let mut sk = vec![0u8; k.nsk];
    let r = (|| {
        labeled_extract(k.hash, &mut prk[..nh], &[], &sid, b"dkp_prk", ikm)?;
        if k.grp == Grp::X25519 {
            labeled_expand(k.hash, &mut sk, &prk[..nh], &sid, b"sk", &[])?;
            return grp_pk(k.grp, &sk);
        }
        // rejection sampling: the first candidate in [1, n-1] is the key
        for counter in 0..=255u8 {
            labeled_expand(
                k.hash,
                &mut sk,
                &prk[..nh],
                &sid,
                b"candidate",
                &[&[counter]],
            )?;
            // the bitmask of RFC 9180 section 7.1.3 is 0xFF for P-256 and P-384: nothing to clear
            if let Ok(pk) = grp_pk(k.grp, &sk) {
                return Ok(pk);
            }
        }
        Err(HpkeError::Key)
    })();
    memzero(&mut prk);
    match r {
        Ok(pk) => Ok((pk, sk)),
        Err(e) => {
            memzero(&mut sk);
            Err(e)
        }
    }
}

/// ExtractAndExpand(dh, kem_context) with kem_context = enc || pkRm [|| pkSm]
fn dhkem_extract_and_expand(
    k: &KemDesc,
    dh: &[u8],
    enc: &[u8],
    pk_r: &[u8],
    pk_s: Option<&[u8]>,
) -> Res<Vec<u8>> {
    let sid = kem_suite_id(k.id);
    let nh = k.hash.digest_len();
    let mut prk = [0u8; 64];
    let mut ss = vec![0u8; k.nsecret];
    let r =
        labeled_extract(k.hash, &mut prk[..nh], &[], &sid, b"eae_prk", dh).and_then(
            |_| match pk_s {
                Some(s) => labeled_expand(
                    k.hash,
                    &mut ss,
                    &prk[..nh],
                    &sid,
                    b"shared_secret",
                    &[enc, pk_r, s],
                ),
                None => labeled_expand(
                    k.hash,
                    &mut ss,
                    &prk[..nh],
                    &sid,
                    b"shared_secret",
                    &[enc, pk_r],
                ),
            },
        );
    memzero(&mut prk);
    r.map(|_| ss)
}

fn dhkem_encap(
    k: &KemDesc,
    pk_r: &[u8],
    sk_s: Option<&[u8]>,
    ikm_e: &[u8],
) -> Res<(Vec<u8>, Vec<u8>)> {
    let (enc, mut sk_e) = dhkem_derive(k, ikm_e)?;
    let mut dh = Vec::with_capacity(2 * 48);
    let r = (|| {
        let mut d = grp_dh(k.grp, &sk_e, pk_r, true)?;
        dh.extend_from_slice(&d);
        memzero(&mut d);
        let mut pk_s = None;
        if let Some(s) = sk_s {
            let mut d = grp_dh(k.grp, s, pk_r, true)?;
            dh.extend_from_slice(&d);
            memzero(&mut d);
            pk_s = Some(grp_pk(k.grp, s)?);
        }
        dhkem_extract_and_expand(k, &dh, &enc, pk_r, pk_s.as_deref())
    })();
    memzero(&mut sk_e);
    memzero(&mut dh);
    r.map(|ss| (ss, enc))
}

fn dhkem_decap(k: &KemDesc, enc: &[u8], sk_r: &[u8], pk_s: Option<&[u8]>) -> Res<Vec<u8>> {
    let mut dh = Vec::with_capacity(2 * 48);
    let r = (|| {
        let mut d = grp_dh(k.grp, sk_r, enc, true)?;
        dh.extend_from_slice(&d);
        memzero(&mut d);
        let pk_r = grp_pk(k.grp, sk_r)?;
        if let Some(s) = pk_s {
            let mut d = grp_dh(k.grp, sk_r, s, true)?;
            dh.extend_from_slice(&d);
            memzero(&mut d);
        }
        dhkem_extract_and_expand(k, &dh, enc, &pk_r, pk_s)
    })();
    memzero(&mut dh);
    r
}

// ---- ML-KEM and hybrid KEMs (PROVISIONAL) -----------------------------------------------------

/// SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", L) with suite_id = "KEM" || kem_id
///
/// `ikm` shorter than Nsk (64 bytes for ML-KEM, 32 for the hybrid KEMs) is `HpkeError::Fail`,
/// as for the DHKEMs (see `dhkem_derive`): the SHOULD of RFC 9180 section 7.1.3 holds for
/// every KEM, and draft-ietf-hpke-pq-05 section 4 says of the hybrid KEMs: "The input to this
/// function SHOULD be at least 32 bytes long." Its section 3 (ML-KEM) states no length; the
/// library applies Nsk there too. A hardening choice of this library, not a MUST of a draft.
fn pq_derive_seed(k: &KemDesc, ikm: &[u8]) -> Res<Vec<u8>> {
    if ikm.len() < k.nsk {
        return Err(HpkeError::Fail);
    }
    let mut seed = vec![0u8; k.nsk];
    labeled_derive(
        Xof::Shake256,
        &mut seed,
        &[ikm],
        &kem_suite_id(k.id),
        b"DeriveKeyPair",
        &[],
    )?;
    Ok(seed)
}

fn hyb_group_nseed(g: Grp) -> usize {
    match g {
        Grp::P256 => 128,
        Grp::P384 => 48,
        _ => 32,
    }
}

/// RandomScalar(seed) with its group element -> (sk, pk). X25519: identity. P-256 / P-384:
/// rejection sampling over consecutive candidates (concrete-hybrid-kems section 3.1.1).
fn hyb_random_scalar(g: Grp, seed: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let nsk = grp_nsk(g);
    for cand in seed.chunks_exact(nsk) {
        if let Ok(pk) = grp_pk(g, cand) {
            return Ok((cand.to_vec(), pk));
        }
    }
    Err(HpkeError::Key)
}

struct HybKey {
    ek: Vec<u8>,
    dk_pq: Vec<u8>,
    dk_t: Vec<u8>,
}

impl Drop for HybKey {
    fn drop(&mut self) {
        memzero(&mut self.dk_pq);
        memzero(&mut self.dk_t);
    }
}

/// expandDecapsKeyG (draft-irtf-cfrg-hybrid-kems-12 section 5.1.1)
fn hyb_expand(k: &KemDesc, seed: &[u8]) -> Res<HybKey> {
    let nfull = 64 + hyb_group_nseed(k.grp);
    let mut full = [0u8; 64 + 128];
    nc_hash::hash_shake256(&mut full[..nfull], seed);
    let r = (|| -> Res<HybKey> {
        let (mut ek, dk_pq) = mlkem_keypair_derand(k.ml, &full[..64])?;
        let mut key = HybKey {
            ek: Vec::new(),
            dk_pq,
            dk_t: Vec::new(),
        };
        let (dk_t, ek_t) = hyb_random_scalar(k.grp, &full[64..nfull])?;
        key.dk_t = dk_t;
        ek.extend_from_slice(&ek_t);
        key.ek = ek;
        Ok(key)
    })();
    memzero(&mut full);
    r
}

/// C2PRICombiner: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)
fn hyb_combine(k: &KemDesc, ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Res<Vec<u8>> {
    let mut h = Hash::new(HashId::Sha3_256);
    let r = (|| {
        h.update(ss_pq)?;
        h.update(ss_t)?;
        h.update(ct_t)?;
        h.update(ek_t)?;
        h.update(k.label)?;
        h.finalize()
    })();
    h.clear();
    r.map_err(|_| HpkeError::Fail)
}

fn hyb_encap(k: &KemDesc, pk_r: &[u8], rnd: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let nek = mlkem_npk(k.ml);
    let (ek_pq, ek_t) = pk_r.split_at(nek);
    let (mut enc, mut ss_pq) = mlkem_encaps_derand(k.ml, ek_pq, &rnd[..32])?;
    let r = (|| {
        let (mut sk_e, ct_t) = hyb_random_scalar(k.grp, &rnd[32..])?;
        let dh = grp_dh(k.grp, &sk_e, ek_t, false);
        memzero(&mut sk_e);
        let mut ss_t = dh?;
        let ss = hyb_combine(k, &ss_pq, &ss_t, &ct_t, ek_t);
        memzero(&mut ss_t);
        enc.extend_from_slice(&ct_t);
        ss
    })();
    memzero(&mut ss_pq);
    r.map(|ss| (ss, enc))
}

fn hyb_decap(k: &KemDesc, enc: &[u8], seed: &[u8]) -> Res<Vec<u8>> {
    let key = hyb_expand(k, seed)?;
    let (ct_pq, ct_t) = enc.split_at(mlkem_nct(k.ml));
    let mut ss_pq = mlkem_decaps(k.ml, ct_pq, &key.dk_pq)?;
    let r = grp_dh(k.grp, &key.dk_t, ct_t, false).and_then(|mut ss_t| {
        let ss = hyb_combine(k, &ss_pq, &ss_t, ct_t, &key.ek[mlkem_npk(k.ml)..]);
        memzero(&mut ss_t);
        ss
    });
    memzero(&mut ss_pq);
    r
}

// ---- KEM dispatch and the key functions --------------------------------------------------------

fn kem_public_from_private(k: &KemDesc, sk: &[u8]) -> Res<Vec<u8>> {
    match k.kind {
        Kind::Dh => grp_pk(k.grp, sk),
        Kind::MlKem => {
            let (ek, mut dk) = mlkem_keypair_derand(k.ml, sk)?;
            memzero(&mut dk);
            Ok(ek)
        }
        Kind::Hybrid => hyb_expand(k, sk).map(|key| key.ek.clone()),
    }
}

fn kem_validate_public(k: &KemDesc, pk: &[u8]) -> bool {
    if pk.len() != k.npk {
        return false;
    }
    match k.kind {
        Kind::Dh => grp_validate(k.grp, pk),
        Kind::MlKem => mlkem_check_pk(k.ml, pk),
        Kind::Hybrid => {
            let (a, b) = pk.split_at(mlkem_npk(k.ml));
            mlkem_check_pk(k.ml, a) && grp_validate(k.grp, b)
        }
    }
}

/// `pk(sk)`: the public key of a private key. `Key` if `sk` is not a valid private key.
pub fn public_from_private(kem: u16, sk: &[u8]) -> Res<Vec<u8>> {
    let k = kem_find(kem).ok_or(HpkeError::Unsupported)?;
    if sk.len() != k.nsk {
        return Err(HpkeError::Key);
    }
    kem_public_from_private(k, sk)
}

/// DeserializePublicKey with the validation of RFC 9180 section 7.1.4; returns the key.
/// (SerializePublicKey is the identity for every KEM here.)
pub fn deserialize_public_key(kem: u16, input: &[u8]) -> Res<Vec<u8>> {
    let k = kem_find(kem).ok_or(HpkeError::Unsupported)?;
    if !kem_validate_public(k, input) {
        return Err(HpkeError::Key);
    }
    Ok(input.to_vec())
}

/// DeserializePrivateKey: checks length and range, returns the key.
pub fn deserialize_private_key(kem: u16, input: &[u8]) -> Res<Vec<u8>> {
    public_from_private(kem, input)?;
    Ok(input.to_vec())
}

/// DeriveKeyPair(ikm) -> `(pk, sk)` (RFC 9180 section 7.1.3; draft-ietf-hpke-pq-05 sections 3, 4).
/// `ikm` is secret and should have at least Nsk bytes of entropy. The length is enforced for
/// every KEM, as a hardening: `ikm.len() < kem_nsk(kem)` is `HpkeError::Fail` (Nsk = 32 for
/// P-256, X25519 and the hybrid KEMs, 48 for P-384, 64 for ML-KEM; RFC 9180 section 7.1.3:
/// "the ikm parameter given to DeriveKeyPair() SHOULD have length at least Nsk").
/// The caller's duty, RFC 9180 section 9.2.3: "An ikm input to DeriveKeyPair() (Section 7.1.3)
/// MUST NOT be reused elsewhere, in particular not with DeriveKeyPair() of a different KEM."
/// Use an `ikm` for one key pair of one KEM only.
pub fn derive_key_pair(kem: u16, ikm: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let k = kem_find(kem).ok_or(HpkeError::Unsupported)?;
    if k.kind == Kind::Dh {
        return dhkem_derive(k, ikm);
    }
    let mut sk = pq_derive_seed(k, ikm)?;
    match kem_public_from_private(k, &sk) {
        Ok(pk) => Ok((pk, sk)),
        Err(e) => {
            memzero(&mut sk);
            Err(e)
        }
    }
}

/// GenerateKeyPair() -> `(pk, sk)`. DHKEM: DeriveKeyPair(random(Nsk)); ML-KEM: sk = random(64);
/// hybrid KEMs: sk = random(32). One call of `randombytes`.
pub fn generate_key_pair(kem: u16) -> Res<(Vec<u8>, Vec<u8>)> {
    let k = kem_find(kem).ok_or(HpkeError::Unsupported)?;
    let mut rnd = vec![0u8; k.nsk];
    randombytes(&mut rnd).map_err(|_| HpkeError::Rng)?;
    if k.kind == Kind::Dh {
        let r = dhkem_derive(k, &rnd);
        memzero(&mut rnd);
        return r;
    }
    match kem_public_from_private(k, &rnd) {
        Ok(pk) => Ok((pk, rnd)),
        Err(e) => {
            memzero(&mut rnd);
            Err(e)
        }
    }
}

/// Encap / AuthEncap with caller-supplied randomness -> `(shared_secret, enc)`. See
/// [`setup_sender_derand`] for `ikm_e`.
pub fn kem_encap_derand(
    kem: u16,
    pk_r: &[u8],
    sk_s: Option<&[u8]>,
    ikm_e: &[u8],
) -> Res<(Vec<u8>, Vec<u8>)> {
    let k = kem_find(kem).ok_or(HpkeError::Unsupported)?;
    if sk_s.is_some() && k.kind != Kind::Dh {
        return Err(HpkeError::Unsupported);
    }
    if pk_r.len() != k.npk || sk_s.is_some_and(|s| s.len() != k.nsk) {
        return Err(HpkeError::Key);
    }
    if k.kind != Kind::Dh && ikm_e.len() != k.nrandom {
        return Err(HpkeError::Fail);
    }
    match k.kind {
        Kind::Dh => dhkem_encap(k, pk_r, sk_s, ikm_e),
        Kind::MlKem => mlkem_encaps_derand(k.ml, pk_r, ikm_e).map(|(ct, ss)| (ss, ct)),
        Kind::Hybrid => hyb_encap(k, pk_r, ikm_e),
    }
}

/// Decap / AuthDecap -> shared secret.
pub fn kem_decap(kem: u16, enc: &[u8], sk_r: &[u8], pk_s: Option<&[u8]>) -> Res<Vec<u8>> {
    let k = kem_find(kem).ok_or(HpkeError::Unsupported)?;
    if pk_s.is_some() && k.kind != Kind::Dh {
        return Err(HpkeError::Unsupported);
    }
    if enc.len() != k.nenc || sk_r.len() != k.nsk || pk_s.is_some_and(|s| s.len() != k.npk) {
        return Err(HpkeError::Key);
    }
    match k.kind {
        Kind::Dh => dhkem_decap(k, enc, sk_r, pk_s),
        Kind::MlKem => {
            let (_ek, mut dk) = mlkem_keypair_derand(k.ml, sk_r)?;
            let r = mlkem_decaps(k.ml, enc, &dk);
            memzero(&mut dk);
            r
        }
        Kind::Hybrid => hyb_decap(k, enc, sk_r),
    }
}

// ---- key schedule and context --------------------------------------------------------------------

fn mode_has_psk(mode: u8) -> bool {
    mode == MODE_PSK || mode == MODE_AUTH_PSK
}

fn mode_has_auth(mode: u8) -> bool {
    mode == MODE_AUTH || mode == MODE_AUTH_PSK
}

/// VerifyPSKInputs and the length limits (public data; the PSK bytes are not looked at).
fn check_schedule_inputs(d: &KdfDesc, mode: u8, info: &[u8], psk: &[u8], psk_id: &[u8]) -> Res<()> {
    if mode > MODE_AUTH_PSK {
        return Err(HpkeError::Fail);
    }
    if psk.is_empty() != psk_id.is_empty() || psk.is_empty() == mode_has_psk(mode) {
        return Err(HpkeError::Fail);
    }
    if !psk.is_empty() && psk.len() < MIN_PSKBYTES {
        return Err(HpkeError::Fail);
    }
    if d.xof != Xof::None {
        if psk.len() > ONESTAGE_MAX_INPUT
            || psk_id.len() > ONESTAGE_MAX_INPUT
            || info.len() > ONESTAGE_MAX_INPUT
        {
            return Err(HpkeError::Fail);
        }
    } else if d.hash == HashId::Sha256
        && (psk.len() as u64 > SHA256_MAX_PSK
            || psk_id.len() as u64 > SHA256_MAX_PSK_ID
            || info.len() as u64 > SHA256_MAX_INFO)
    {
        return Err(HpkeError::Fail);
    }
    Ok(())
}

/// Intermediate values of the two-stage key schedule, which the test vectors list. `secret`
/// is SECRET. Both are empty for a one-stage KDF.
#[derive(Default)]
pub struct KatTrace {
    pub key_schedule_context: Vec<u8>,
    pub secret: Vec<u8>,
}

/// An encryption context (RFC 9180 section 5.2). Holds the key; wiped on drop. Deliberately
/// not `Clone`: two copies of a sender context would reuse nonces.
pub struct Context {
    key: [u8; MAX_NK],
    base_nonce: [u8; NN],
    exporter_secret: [u8; MAX_NH],
    seq: u64,
    suite: Suite,
    role: Option<Role>,
}

impl Drop for Context {
    fn drop(&mut self) {
        self.clear();
    }
}

impl core::fmt::Debug for Context {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Context {{ suite: {:?}, role: {:?}, seq: {} }}",
            self.suite, self.role, self.seq
        )
    }
}

/// KeySchedule<ROLE>(mode, shared_secret, info, psk, psk_id) (RFC 9180 section 5.1; one-stage
/// form of draft-ietf-hpke-hpke-05 section 5.1). A building block: [`setup_sender`] and
/// [`setup_receiver`] call it.
#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 KeySchedule plus the suite
pub fn key_schedule(
    suite: &Suite,
    role: Role,
    mode: u8,
    shared_secret: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    trace: Option<&mut KatTrace>,
) -> Res<Context> {
    let k = kem_find(suite.kem).ok_or(HpkeError::Unsupported)?;
    let d = kdf_find(suite.kdf).ok_or(HpkeError::Unsupported)?;
    let nk = aead_nk_opt(suite.aead).ok_or(HpkeError::Unsupported)?;
    if shared_secret.len() != k.nsecret {
        return Err(HpkeError::Fail);
    }
    check_schedule_inputs(d, mode, info, psk, psk_id)?;
    if mode_has_auth(mode) && k.kind != Kind::Dh {
        return Err(HpkeError::Unsupported);
    }
    let nn = if nk != 0 { NN } else { 0 };
    let nh = d.nh;
    let sid = hpke_suite_id(suite);
    let mut ctx = Context {
        key: [0; MAX_NK],
        base_nonce: [0; NN],
        exporter_secret: [0; MAX_NH],
        seq: 0,
        suite: *suite,
        role: Some(role),
    };
    let mut secret = [0u8; MAX_NK + NN + MAX_NH];
    let r = if d.xof == Xof::None {
        let mut ksc = [0u8; 1 + 2 * MAX_NH];
        ksc[0] = mode;
        let ksclen = 1 + 2 * nh;
        (|| -> Res<()> {
            labeled_extract(
                d.hash,
                &mut ksc[1..1 + nh],
                &[],
                &sid,
                b"psk_id_hash",
                psk_id,
            )?;
            labeled_extract(
                d.hash,
                &mut ksc[1 + nh..ksclen],
                &[],
                &sid,
                b"info_hash",
                info,
            )?;
            labeled_extract(
                d.hash,
                &mut secret[..nh],
                shared_secret,
                &sid,
                b"secret",
                psk,
            )?;
            if nk != 0 {
                labeled_expand(
                    d.hash,
                    &mut ctx.key[..nk],
                    &secret[..nh],
                    &sid,
                    b"key",
                    &[&ksc[..ksclen]],
                )?;
                labeled_expand(
                    d.hash,
                    &mut ctx.base_nonce[..nn],
                    &secret[..nh],
                    &sid,
                    b"base_nonce",
                    &[&ksc[..ksclen]],
                )?;
            }
            labeled_expand(
                d.hash,
                &mut ctx.exporter_secret[..nh],
                &secret[..nh],
                &sid,
                b"exp",
                &[&ksc[..ksclen]],
            )?;
            if let Some(t) = trace {
                t.key_schedule_context = ksc[..ksclen].to_vec();
                t.secret = secret[..nh].to_vec();
            }
            Ok(())
        })()
    } else {
        if let Some(t) = trace {
            t.key_schedule_context.clear();
            t.secret.clear();
        }
        let total = nk + nn + nh;
        let r = labeled_derive(
            d.xof,
            &mut secret[..total],
            &[
                &i2osp2(psk.len()),
                psk,
                &i2osp2(shared_secret.len()),
                shared_secret,
            ],
            &sid,
            b"secret",
            &[
                &[mode],
                &i2osp2(psk_id.len()),
                psk_id,
                &i2osp2(info.len()),
                info,
            ],
        );
        if r.is_ok() {
            ctx.key[..nk].copy_from_slice(&secret[..nk]);
            ctx.base_nonce[..nn].copy_from_slice(&secret[nk..nk + nn]);
            ctx.exporter_secret[..nh].copy_from_slice(&secret[nk + nn..total]);
        }
        r
    };
    memzero(&mut secret);
    r.map(|_| ctx)
}

impl Context {
    /// The role, or `None` after [`clear`](Self::clear).
    pub fn role(&self) -> Option<Role> {
        self.role
    }

    /// Number of messages processed = next sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// FOR KNOWN-ANSWER TESTS: `(key, base_nonce, exporter_secret)` of the context. All three
    /// are secret.
    #[doc(hidden)]
    pub fn kat_secrets(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let nk = aead_nk(self.suite.aead);
        (
            self.key[..nk].to_vec(),
            self.base_nonce[..aead_nn(self.suite.aead)].to_vec(),
            self.exporter_secret[..kdf_nh(self.suite.kdf)].to_vec(),
        )
    }

    fn nonce(&self) -> [u8; NN] {
        let mut n = self.base_nonce;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            n[NN - 8 + i] ^= b;
        }
        n
    }

    /// ContextS.Seal: returns `ciphertext || tag`. The sequence number advances only on
    /// success. `Limit` once 2^64 - 1 messages were sealed. The caller's duty, RFC 9180
    /// section 9.7.1: "Whatever information is used to determine the ordering of
    /// HPKE-encrypted messages SHOULD be included in the associated data passed to
    /// ContextS.Seal() and ContextR.Open()." Put the message number into `aad`, on both sides.
    pub fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Res<Vec<u8>> {
        if self.role != Some(Role::Sender) {
            return Err(HpkeError::Fail);
        }
        if self.suite.aead == AEAD_EXPORT_ONLY {
            return Err(HpkeError::Unsupported);
        }
        if self.seq == u64::MAX {
            return Err(HpkeError::Limit);
        }
        let nk = aead_nk(self.suite.aead);
        let mut nonce = self.nonce();
        let r = if self.suite.aead == AEAD_CHACHA20_POLY1305 {
            nc_aead::aead_chacha20_poly1305_seal(&self.key[..nk], &nonce, aad, pt)
        } else {
            nc_aead::aead_aes_gcm_seal(&self.key[..nk], &nonce, aad, pt)
        };
        memzero(&mut nonce);
        let ct = r.map_err(|_| HpkeError::Fail)?;
        self.seq += 1;
        Ok(ct)
    }

    /// ContextR.Open: verifies, then decrypts. On `Open` nothing is released, the sequence
    /// number is unchanged and the context stays usable (the same message number is expected
    /// again).
    pub fn open(&mut self, aad: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
        if self.role != Some(Role::Receiver) {
            return Err(HpkeError::Fail);
        }
        if self.suite.aead == AEAD_EXPORT_ONLY {
            return Err(HpkeError::Unsupported);
        }
        if self.seq == u64::MAX {
            return Err(HpkeError::Limit);
        }
        if ct.len() < NT {
            return Err(HpkeError::Open);
        }
        let nk = aead_nk(self.suite.aead);
        let mut nonce = self.nonce();
        let r = if self.suite.aead == AEAD_CHACHA20_POLY1305 {
            nc_aead::aead_chacha20_poly1305_open(&self.key[..nk], &nonce, aad, ct)
        } else {
            nc_aead::aead_aes_gcm_open(&self.key[..nk], &nonce, aad, ct)
        };
        memzero(&mut nonce);
        let pt = r.map_err(|_| HpkeError::Open)?;
        self.seq += 1;
        Ok(pt)
    }

    /// Context.Export: `outlen` secret bytes; `outlen <= 255 * Nh` (HKDF) or `<= 65535`
    /// (one-stage KDF). Not replay protected.
    pub fn export(&self, exporter_context: &[u8], outlen: usize) -> Res<Vec<u8>> {
        if self.role.is_none() {
            return Err(HpkeError::Fail);
        }
        let d = kdf_find(self.suite.kdf).ok_or(HpkeError::Fail)?;
        let sid = hpke_suite_id(&self.suite);
        if d.xof == Xof::None {
            if outlen > 255 * d.nh
                || (d.hash == HashId::Sha256 && exporter_context.len() as u64 > SHA256_MAX_EXPCTX)
            {
                return Err(HpkeError::Fail);
            }
            let mut out = vec![0u8; outlen];
            labeled_expand(
                d.hash,
                &mut out,
                &self.exporter_secret[..d.nh],
                &sid,
                b"sec",
                &[exporter_context],
            )?;
            Ok(out)
        } else {
            if outlen > ONESTAGE_MAX_INPUT {
                return Err(HpkeError::Fail);
            }
            let mut out = vec![0u8; outlen];
            labeled_derive(
                d.xof,
                &mut out,
                &[&self.exporter_secret[..d.nh]],
                &sid,
                b"sec",
                &[exporter_context],
            )?;
            Ok(out)
        }
    }

    /// Wipes the context; every later call fails. Dropping does the same.
    pub fn clear(&mut self) {
        memzero(&mut self.key);
        memzero(&mut self.base_nonce);
        memzero(&mut self.exporter_secret);
        self.seq = 0;
        self.role = None;
    }
}

fn setup_checks(
    suite: &Suite,
    mode: u8,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    auth_key: Option<&[u8]>,
) -> Res<&'static KemDesc> {
    let k = kem_find(suite.kem).ok_or(HpkeError::Unsupported)?;
    let d = kdf_find(suite.kdf).ok_or(HpkeError::Unsupported)?;
    aead_nk_opt(suite.aead).ok_or(HpkeError::Unsupported)?;
    check_schedule_inputs(d, mode, info, psk, psk_id)?;
    if mode_has_auth(mode) {
        if k.kind != Kind::Dh {
            return Err(HpkeError::Unsupported);
        }
        if auth_key.is_none() {
            return Err(HpkeError::Fail);
        }
    } else if auth_key.is_some() {
        return Err(HpkeError::Fail);
    }
    Ok(k)
}

#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 SetupS plus the suite and randomness
fn setup_sender_inner(
    suite: &Suite,
    mode: u8,
    pk_r: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sk_s: Option<&[u8]>,
    ikm_e: Option<&[u8]>,
) -> Res<(Vec<u8>, Context)> {
    let k = setup_checks(suite, mode, info, psk, psk_id, sk_s)?;
    let mut rnd = [0u8; MAX_IKME];
    let ikm: &[u8] = match ikm_e {
        Some(i) => i,
        None => {
            // validate the recipient key before randomness is drawn
            if !kem_validate_public(k, pk_r) {
                return Err(HpkeError::Key);
            }
            randombytes(&mut rnd[..k.nrandom]).map_err(|_| HpkeError::Rng)?;
            &rnd[..k.nrandom]
        }
    };
    let r = kem_encap_derand(suite.kem, pk_r, sk_s, ikm);
    memzero(&mut rnd);
    let (mut ss, enc) = r?;
    let ctx = key_schedule(suite, Role::Sender, mode, &ss, info, psk, psk_id, None);
    memzero(&mut ss);
    ctx.map(|c| (enc, c))
}

/// Setup<MODE>S (RFC 9180 section 5.1): returns `(enc, sender context)`. `psk` and `psk_id`
/// are both empty (Base, Auth) or both non-empty (PSK, AuthPSK; `psk.len() >= 32`); `sk_s` is
/// `Some` exactly in the Auth and AuthPSK modes. One call of `randombytes`.
///
/// Lengths: `psk`, `psk_id` and `info` are accepted up to the limits of RFC 9180 table 4
/// (HKDF-SHA256: about 2^61 bytes; one-stage KDFs: `ONESTAGE_MAX_INPUT`). RFC 9180 section
/// 7.2.1: "The RECOMMENDED limit for these values is 64 bytes. This would enable
/// interoperability with implementations that statically allocate memory for these inputs to
/// avoid memory allocations." This library does not impose 64 bytes, so that it can talk to
/// every peer that uses longer values; a caller that must interoperate with such
/// implementations keeps `psk`, `psk_id`, `info` and the exporter context within 64 bytes.
pub fn setup_sender(
    suite: &Suite,
    mode: u8,
    pk_r: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sk_s: Option<&[u8]>,
) -> Res<(Vec<u8>, Context)> {
    setup_sender_inner(suite, mode, pk_r, info, psk, psk_id, sk_s, None)
}

/// The same with caller-supplied encapsulation randomness. FOR KNOWN-ANSWER TESTS and callers
/// with their own approved RBG: `ikm_e` must be fresh, uniform and secret for every call.
/// DHKEM: `(skE, pkE) = DeriveKeyPair(ikm_e)`, at least Nsk bytes (shorter: `HpkeError::Fail`);
/// other KEMs: exactly `kem_nrandom(kem)` bytes.
#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 SetupS plus the suite and randomness
pub fn setup_sender_derand(
    suite: &Suite,
    mode: u8,
    pk_r: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sk_s: Option<&[u8]>,
    ikm_e: &[u8],
) -> Res<(Vec<u8>, Context)> {
    setup_sender_inner(suite, mode, pk_r, info, psk, psk_id, sk_s, Some(ikm_e))
}

/// Setup<MODE>R: the receiver context. `pk_s` is `Some` exactly in the Auth and AuthPSK
/// modes. A wrong but well-formed `enc`, key, info, PSK or `pk_s` is not detected here: the
/// first [`Context::open`] fails.
#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 SetupR plus the suite
pub fn setup_receiver(
    suite: &Suite,
    mode: u8,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    pk_s: Option<&[u8]>,
) -> Res<Context> {
    setup_checks(suite, mode, info, psk, psk_id, pk_s)?;
    let mut ss = kem_decap(suite.kem, enc, sk_r, pk_s)?;
    let ctx = key_schedule(suite, Role::Receiver, mode, &ss, info, psk, psk_id, None);
    memzero(&mut ss);
    ctx
}

// ---- single-shot (RFC 9180 section 6.1) -------------------------------------------------------------

#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 Seal<MODE> plus the suite
fn seal_any(
    suite: &Suite,
    mode: u8,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sk_s: Option<&[u8]>,
) -> Res<(Vec<u8>, Vec<u8>)> {
    if suite.aead == AEAD_EXPORT_ONLY {
        return Err(HpkeError::Unsupported);
    }
    let (enc, mut ctx) = setup_sender(suite, mode, pk_r, info, psk, psk_id, sk_s)?;
    let ct = ctx.seal(aad, pt)?;
    Ok((enc, ct))
}

#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 Open<MODE> plus the suite
fn open_any(
    suite: &Suite,
    mode: u8,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    pk_s: Option<&[u8]>,
) -> Res<Vec<u8>> {
    if suite.aead == AEAD_EXPORT_ONLY {
        return Err(HpkeError::Unsupported);
    }
    let mut ctx = setup_receiver(suite, mode, enc, sk_r, info, psk, psk_id, pk_s)?;
    ctx.open(aad, ct)
}

/// Base mode: encrypt one message to `pk_r`. Returns `(enc, ciphertext || tag)`.
pub fn seal(
    suite: &Suite,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Res<(Vec<u8>, Vec<u8>)> {
    seal_any(suite, MODE_BASE, pk_r, info, aad, pt, &[], &[], None)
}

/// Base mode: decrypt one message.
pub fn open(
    suite: &Suite,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Res<Vec<u8>> {
    open_any(suite, MODE_BASE, enc, sk_r, info, aad, ct, &[], &[], None)
}

pub fn seal_psk(
    suite: &Suite,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Res<(Vec<u8>, Vec<u8>)> {
    seal_any(suite, MODE_PSK, pk_r, info, aad, pt, psk, psk_id, None)
}

#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 OpenPSK plus the suite
pub fn open_psk(
    suite: &Suite,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Res<Vec<u8>> {
    open_any(suite, MODE_PSK, enc, sk_r, info, aad, ct, psk, psk_id, None)
}

/// Auth mode (DHKEMs only). Subject to key-compromise impersonation (RFC 9180 section 9.1.1).
pub fn seal_auth(
    suite: &Suite,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    sk_s: &[u8],
) -> Res<(Vec<u8>, Vec<u8>)> {
    seal_any(suite, MODE_AUTH, pk_r, info, aad, pt, &[], &[], Some(sk_s))
}

pub fn open_auth(
    suite: &Suite,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
    pk_s: &[u8],
) -> Res<Vec<u8>> {
    open_any(
        suite,
        MODE_AUTH,
        enc,
        sk_r,
        info,
        aad,
        ct,
        &[],
        &[],
        Some(pk_s),
    )
}

#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 SealAuthPSK plus the suite
pub fn seal_auth_psk(
    suite: &Suite,
    pk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sk_s: &[u8],
) -> Res<(Vec<u8>, Vec<u8>)> {
    seal_any(
        suite,
        MODE_AUTH_PSK,
        pk_r,
        info,
        aad,
        pt,
        psk,
        psk_id,
        Some(sk_s),
    )
}

#[allow(clippy::too_many_arguments)] // the inputs of RFC 9180 OpenAuthPSK plus the suite
pub fn open_auth_psk(
    suite: &Suite,
    enc: &[u8],
    sk_r: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    pk_s: &[u8],
) -> Res<Vec<u8>> {
    open_any(
        suite,
        MODE_AUTH_PSK,
        enc,
        sk_r,
        info,
        aad,
        ct,
        psk,
        psk_id,
        Some(pk_s),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ikm` limit of RFC 9180 table 4 (2^61 - 84 bytes) holds for the DHKEMs with
    /// HKDF-SHA256 only; the ML-KEM and hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05
    /// sections 3 and 4) and have no limit, as in C and Python. (A slice of 2^61 bytes cannot be
    /// made, so the predicate is tested; `dhkem_derive` is the only place that uses it.)
    #[test]
    fn ikm_limit_only_for_sha256_dhkems() {
        let mut limited = Vec::new();
        for k in KEMS.iter() {
            assert!(
                !ikm_too_long(k, SHA256_MAX_IKM),
                "kem {:04x} at the limit",
                k.id
            );
            if ikm_too_long(k, SHA256_MAX_IKM + 1) {
                limited.push(k.id);
            }
            assert!(
                !ikm_too_long(k, u64::MAX) || k.kind == Kind::Dh,
                "kem {:04x}",
                k.id
            );
        }
        assert_eq!(
            limited,
            [KEM_DHKEM_P256_HKDF_SHA256, KEM_DHKEM_X25519_HKDF_SHA256]
        );
    }

    /// Sequence-number limit and nonce computation (needs the private fields).
    #[test]
    fn sequence_limit() {
        let suite = Suite::new(
            KEM_DHKEM_X25519_HKDF_SHA256,
            KDF_HKDF_SHA256,
            AEAD_AES_128_GCM,
        );
        let (pk, sk) = generate_key_pair(suite.kem).unwrap();
        let (enc, mut cs) = setup_sender(&suite, MODE_BASE, &pk, b"", b"", b"", None).unwrap();
        let mut cr = setup_receiver(&suite, MODE_BASE, &enc, &sk, b"", b"", b"", None).unwrap();
        cs.seq = u64::MAX - 1;
        cr.seq = u64::MAX - 1;
        let mut n = cs.base_nonce;
        n[11] ^= 0xFE;
        for b in &mut n[4..11] {
            *b ^= 0xFF;
        }
        assert_eq!(cs.nonce(), n);
        let ct = cs.seal(b"", b"last").unwrap();
        assert_eq!(cs.seq(), u64::MAX);
        assert_eq!(cr.open(b"", &ct).unwrap(), b"last");
        assert_eq!(cs.seal(b"", b"x"), Err(HpkeError::Limit));
        assert_eq!(cs.seal(b"", b"x"), Err(HpkeError::Limit));
        assert_eq!(cr.open(b"", &ct), Err(HpkeError::Limit));
        assert!(cs.export(b"", 16).is_ok());
        cs.clear();
        assert!(
            cs.key.iter().all(|&b| b == 0)
                && cs.exporter_secret.iter().all(|&b| b == 0)
                && cs.base_nonce == [0; 12]
        );
        assert_eq!(cs.seal(b"", b"x"), Err(HpkeError::Fail));
        assert_eq!(cs.export(b"", 16), Err(HpkeError::Fail));
    }
}

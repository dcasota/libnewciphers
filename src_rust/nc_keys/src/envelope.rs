//! Envelope encryption of keys: the wrapped-key container of libnewciphers (Rust port of
//! `src/keys/nc_keys_envelope.c`; cargo feature `envelope`).
//!
//! A key (a private key in its PKCS#8 form, a private key in the library's raw container, or
//! an opaque symmetric key) is wrapped either under a 256-bit key-encryption key (AES-256-KWP,
//! SP 800-38F / RFC 5649) or to a recipient's KEM public key (HPKE, RFC 9180, Base or PSK
//! mode). The result is a self-describing binary container (integers big endian):
//!
//! ```text
//! "NCWK" | version 1 | method | kem (2) | kdf (2) | aead (2) | key_alg (2) | key_form | 0 |
//! len(key_id) | len(kek_id) | len(enc) (2) | len(ct) (4) | key_id | kek_id | enc | ct
//! ```
//!
//! `header` = everything before `enc`. It is authenticated in both methods: HPKE uses
//! `info = aad = header`; for KWP, which has no associated data, the KWP plaintext is
//! `SHA-384(header) || key` and the 48 octets are compared after unwrapping.
//!
//! **This is a format of this library; no independent implementation reads it.** The HPKE
//! suites with ML-KEM or a hybrid KEM follow Internet-Drafts and are **PROVISIONAL**.
//!
//! Errors: `VerificationFailed` = wrong key, modified container, or a container whose method
//! does not fit the keys supplied; `InvalidInput` = malformed container or bad argument;
//! `Unsupported` = unknown version, suite or algorithm; `InvalidLength`; `Rng`.

use crate::alg::{Alg, SkFormat};
use crate::{pkcs8_decode, raw_decode, Secret};
use nc_common::ct::{ct_eq, memzero};
use nc_common::NcError;
use nc_hpke::HpkeError;

/// First four octets of a container.
pub const MAGIC: &[u8; 4] = b"NCWK";
/// Format version written and accepted.
pub const VERSION: u8 = 1;
/// Fixed part of the header.
pub const FIXED_HEADERBYTES: usize = 24;
/// `SHA-384(header)` inside a KWP container.
pub const BINDBYTES: usize = 48;
/// Length of a key-encryption key (AES-256).
pub const KEKBYTES: usize = 32;
/// Largest key a container carries.
pub const MAX_KEYBYTES: usize = 1 << 24;
/// Largest key identifier / recipient identifier.
pub const MAX_IDBYTES: usize = 255;
/// PEM label of a container (NOT a standard label).
pub const PEM_WRAPPED: &str = "NEWCIPHERS WRAPPED KEY";

/// Method: AES-256-KWP under a key-encryption key.
pub const METHOD_KWP: u8 = 1;
/// Method: HPKE Base mode.
pub const METHOD_HPKE_BASE: u8 = 2;
/// Method: HPKE PSK mode.
pub const METHOD_HPKE_PSK: u8 = 3;

/// Key form: any octets (a symmetric key); algorithm 0.
pub const FORM_OPAQUE: u8 = 0;
/// Key form: OneAsymmetricKey DER of `pkcs8_encode`.
pub const FORM_PKCS8: u8 = 1;
/// Key form: raw container of `raw_encode` holding a private key.
pub const FORM_RAW: u8 = 2;

/// An HPKE ciphersuite (identifiers of `nc_hpke` / RFC 9180).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    /// KEM identifier.
    pub kem: u16,
    /// KDF identifier.
    pub kdf: u16,
    /// AEAD identifier.
    pub aead: u16,
}

/// Strongest hybrid: MLKEM1024-P384 (0x0051) + HKDF-SHA384 + AES-256-GCM. Secure if either
/// ML-KEM-1024 or ECDH over P-384 holds. PROVISIONAL: the KEM follows Internet-Drafts; the
/// container records the suite identifiers but not the draft revision.
///
/// For long-lived data where both sides can hold a shared 256-bit key, prefer the KWP method
/// ([`Kek`]): it is the only wrapping method here that is both a final standard and
/// quantum-safe.
pub const SUITE_MLKEM1024_P384: Suite = Suite {
    kem: 0x0051,
    kdf: 0x0002,
    aead: 0x0002,
};
/// Hybrid MLKEM768-X25519 (X-Wing, 0x647a) + HKDF-SHA384 + AES-256-GCM. PROVISIONAL. The
/// default of earlier revisions of this library.
pub const SUITE_XWING: Suite = Suite {
    kem: 0x647a,
    kdf: 0x0002,
    aead: 0x0002,
};
/// Pure post-quantum: ML-KEM-1024 (0x0042) + HKDF-SHA384 + AES-256-GCM. PROVISIONAL.
pub const SUITE_MLKEM1024: Suite = Suite {
    kem: 0x0042,
    kdf: 0x0002,
    aead: 0x0002,
};
/// The default: the strongest suite, at present [`SUITE_MLKEM1024_P384`]. It may name another
/// suite in a later revision; a stored configuration that must not move with it names its
/// suite explicitly. Earlier revisions used [`SUITE_XWING`]: containers written then still
/// unwrap (the suite is stored and authenticated in the header), but wrapping with the default
/// to an X-Wing recipient key is now an error (wrong public key length); name `SUITE_XWING`.
pub const SUITE_DEFAULT: Suite = SUITE_MLKEM1024_P384;
/// Final standards only (RFC 9180), NOT post-quantum: DHKEM(P-384) + HKDF-SHA384 + AES-256-GCM.
pub const SUITE_CLASSICAL_P384: Suite = Suite {
    kem: 0x0011,
    kdf: 0x0002,
    aead: 0x0002,
};
/// Final standards only (RFC 9180), NOT post-quantum: DHKEM(X25519) + HKDF-SHA256 + AES-256-GCM.
pub const SUITE_CLASSICAL_X25519: Suite = Suite {
    kem: 0x0020,
    kdf: 0x0001,
    aead: 0x0002,
};

const AEAD_EXPORT_ONLY: u16 = 0xffff;
const TAG: usize = 16;
const FORMAT: NcError = NcError::InvalidInput;
const AUTH: NcError = NcError::VerificationFailed;

/// Where a key is wrapped to.
#[derive(Clone, Copy)]
pub enum WrapTo<'a> {
    /// AES-256-KWP under the 32-byte key-encryption key `kek`; `kek_id` names it (stored).
    Kek {
        /// The key-encryption key (SECRET).
        kek: &'a [u8],
        /// Optional name of the KEK.
        kek_id: &'a [u8],
    },
    /// HPKE to the public key `pk` (format of `nc_hpke` for the KEM of the suite). With `psk`
    /// = `(psk, psk_id)` the PSK mode is used, otherwise the Base mode.
    Recipient {
        /// The suite.
        suite: Suite,
        /// Recipient public key.
        pk: &'a [u8],
        /// `(psk, psk_id)` for the PSK mode; the PSK needs 32 octets of full entropy.
        psk: Option<(&'a [u8], &'a [u8])>,
        /// Optional name of the recipient key (stored).
        kek_id: &'a [u8],
    },
}

/// The secrets for unwrapping: `kek` for a KWP container; `sk` (HPKE private key; for ML-KEM
/// the 64-byte seed) for an HPKE container, and `psk` = `(psk, psk_id)` in addition for the PSK
/// mode. A container whose method does not fit what is set is rejected.
#[derive(Clone, Copy, Default)]
pub struct UnwrapWith<'a> {
    /// Key-encryption key.
    pub kek: Option<&'a [u8]>,
    /// HPKE private key.
    pub sk: Option<&'a [u8]>,
    /// `(psk, psk_id)`.
    pub psk: Option<(&'a [u8], &'a [u8])>,
}

/// What is wrapped.
#[derive(Debug, Clone, Copy, Default)]
pub struct Meta<'a> {
    /// Algorithm number (`Alg::id()`), 0 for an opaque key.
    pub key_alg: u16,
    /// `FORM_OPAQUE`, `FORM_PKCS8` or `FORM_RAW`.
    pub key_form: u8,
    /// Optional name of the wrapped key (stored, authenticated, not encrypted).
    pub key_id: &'a [u8],
}

/// A parsed container. Nothing in it is secret, and nothing in it is authenticated until
/// [`unwrap`] has succeeded on the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrappedInfo<'a> {
    /// Format version.
    pub version: u8,
    /// `METHOD_*`.
    pub method: u8,
    /// The HPKE suite; `None` for KWP.
    pub suite: Option<Suite>,
    /// Algorithm number of the wrapped key, 0 = opaque.
    pub key_alg: u16,
    /// `FORM_*`.
    pub key_form: u8,
    /// Name of the wrapped key.
    pub key_id: &'a [u8],
    /// Name of the KEK / recipient key.
    pub kek_id: &'a [u8],
    /// HPKE encapsulated key (empty for KWP).
    pub enc: &'a [u8],
    /// Ciphertext.
    pub ct: &'a [u8],
    /// The authenticated prefix of the container.
    pub header: &'a [u8],
}

fn hpke_suite(s: Suite) -> Result<nc_hpke::Suite, NcError> {
    let hs = nc_hpke::Suite::new(s.kem, s.kdf, s.aead);
    if !hs.is_supported() || s.aead == AEAD_EXPORT_ONLY {
        return Err(NcError::Unsupported);
    }
    Ok(hs)
}

/// The wrapped octets must be what the header says they are (tags and lengths only).
fn check_payload(key_alg: u16, key_form: u8, key: &[u8]) -> Result<(), NcError> {
    if key_form == FORM_OPAQUE {
        return if key_alg == 0 {
            Ok(())
        } else {
            Err(NcError::InvalidInput)
        };
    }
    let alg = Alg::from_id(key_alg).ok_or(NcError::Unsupported)?;
    match key_form {
        FORM_PKCS8 => {
            if alg.info().sk_format == SkFormat::None {
                return Err(NcError::Unsupported);
            }
            if pkcs8_decode(key)?.alg != alg {
                return Err(FORMAT);
            }
            Ok(())
        }
        FORM_RAW => {
            let (a, is_private, _) = raw_decode(key)?;
            if a != alg || !is_private {
                return Err(FORMAT);
            }
            Ok(())
        }
        _ => Err(NcError::InvalidInput),
    }
}

fn be16(p: &[u8]) -> u16 {
    u16::from_be_bytes([p[0], p[1]])
}

/// Strict parser for untrusted input: structure only, no secrets needed.
pub fn wrapped_parse(data: &[u8]) -> Result<WrappedInfo<'_>, NcError> {
    if data.len() < FIXED_HEADERBYTES || &data[..4] != MAGIC {
        return Err(FORMAT);
    }
    if data[4] != VERSION {
        return Err(NcError::Unsupported);
    }
    let (method, key_form) = (data[5], data[14]);
    let s = Suite {
        kem: be16(&data[6..]),
        kdf: be16(&data[8..]),
        aead: be16(&data[10..]),
    };
    let key_alg = be16(&data[12..]);
    let (kid_len, kek_len) = (data[16] as usize, data[17] as usize);
    let enc_len = be16(&data[18..]) as usize;
    let ct_len = u32::from_be_bytes([data[20], data[21], data[22], data[23]]) as u64;
    if !(METHOD_KWP..=METHOD_HPKE_PSK).contains(&method) || data[15] != 0 || key_form > FORM_RAW {
        return Err(FORMAT);
    }
    if (key_form == FORM_OPAQUE) != (key_alg == 0) {
        return Err(FORMAT);
    }
    let hlen = FIXED_HEADERBYTES + kid_len + kek_len;
    // all terms are bounded: compare in 64 bits
    if data.len() as u64 != hlen as u64 + enc_len as u64 + ct_len {
        return Err(FORMAT); // truncated or trailing data
    }
    let ct_len = ct_len as usize;
    let suite = if method == METHOD_KWP {
        if s.kem != 0 || s.kdf != 0 || s.aead != 0 || enc_len != 0 {
            return Err(FORMAT);
        }
        if ct_len % 8 != 0 || ct_len < BINDBYTES + 16 || ct_len > BINDBYTES + MAX_KEYBYTES + 16 {
            return Err(FORMAT);
        }
        None
    } else {
        hpke_suite(s)?;
        if enc_len != nc_hpke::kem_nenc(s.kem) || ct_len < TAG + 1 || ct_len > MAX_KEYBYTES + TAG {
            return Err(FORMAT);
        }
        Some(s)
    };
    if key_alg != 0 {
        let alg = Alg::from_id(key_alg).ok_or(NcError::Unsupported)?;
        if key_form == FORM_PKCS8 && alg.info().sk_format == SkFormat::None {
            return Err(NcError::Unsupported);
        }
    }
    let kid_end = FIXED_HEADERBYTES + kid_len;
    Ok(WrappedInfo {
        version: VERSION,
        method,
        suite,
        key_alg,
        key_form,
        key_id: &data[FIXED_HEADERBYTES..kid_end],
        kek_id: &data[kid_end..hlen],
        enc: &data[hlen..hlen + enc_len],
        ct: &data[hlen + enc_len..],
        header: &data[..hlen],
    })
}

fn kwp_ct_len(n: usize) -> usize {
    (n + 7) / 8 * 8 + 8
}

/// Wraps `key` (1 .. `MAX_KEYBYTES` octets) and returns the container. The octets must be what
/// `meta` says: for `FORM_PKCS8` a OneAsymmetricKey of `meta.key_alg`, for `FORM_RAW` a raw
/// container with a private key of that algorithm. HPKE draws its randomness with one call of
/// `nc_common::randombytes`.
pub fn wrap(to: &WrapTo<'_>, meta: &Meta<'_>, key: &[u8]) -> Result<Vec<u8>, NcError> {
    if key.is_empty() || key.len() > MAX_KEYBYTES || meta.key_id.len() > MAX_IDBYTES {
        return Err(NcError::InvalidLength);
    }
    let (method, suite, kek_id, enc_len, ct_len) = match *to {
        WrapTo::Kek { kek, kek_id } => {
            if kek.len() != KEKBYTES {
                return Err(NcError::InvalidLength);
            }
            (
                METHOD_KWP,
                Suite {
                    kem: 0,
                    kdf: 0,
                    aead: 0,
                },
                kek_id,
                0,
                kwp_ct_len(BINDBYTES + key.len()),
            )
        }
        WrapTo::Recipient {
            suite, psk, kek_id, ..
        } => {
            hpke_suite(suite)?;
            let m = if psk.is_some() {
                METHOD_HPKE_PSK
            } else {
                METHOD_HPKE_BASE
            };
            (
                m,
                suite,
                kek_id,
                nc_hpke::kem_nenc(suite.kem),
                key.len() + TAG,
            )
        }
    };
    if kek_id.len() > MAX_IDBYTES {
        return Err(NcError::InvalidLength);
    }
    check_payload(meta.key_alg, meta.key_form, key)?;
    let hlen = FIXED_HEADERBYTES + meta.key_id.len() + kek_id.len();
    let mut out = Vec::with_capacity(hlen + enc_len + ct_len);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(method);
    out.extend_from_slice(&suite.kem.to_be_bytes());
    out.extend_from_slice(&suite.kdf.to_be_bytes());
    out.extend_from_slice(&suite.aead.to_be_bytes());
    out.extend_from_slice(&meta.key_alg.to_be_bytes());
    out.extend_from_slice(&[
        meta.key_form,
        0,
        meta.key_id.len() as u8,
        kek_id.len() as u8,
    ]);
    out.extend_from_slice(&(enc_len as u16).to_be_bytes());
    out.extend_from_slice(&(ct_len as u32).to_be_bytes());
    out.extend_from_slice(meta.key_id);
    out.extend_from_slice(kek_id);
    debug_assert_eq!(out.len(), hlen);
    match *to {
        WrapTo::Kek { kek, .. } => {
            // plaintext = SHA-384(header) || key
            let mut pt = Vec::with_capacity(BINDBYTES + key.len());
            pt.extend_from_slice(&nc_hash::hash_sha384(&out));
            pt.extend_from_slice(key);
            let r = nc_aead::aead_aes_kwp_wrap(kek, &pt);
            memzero(&mut pt);
            out.extend_from_slice(&r?);
        }
        WrapTo::Recipient { suite, pk, psk, .. } => {
            let hs = hpke_suite(suite)?;
            let header = out.clone();
            let r = match psk {
                Some((psk, psk_id)) => {
                    nc_hpke::seal_psk(&hs, pk, &header, &header, key, psk, psk_id)
                }
                None => nc_hpke::seal(&hs, pk, &header, &header, key),
            };
            let (enc, ct) = r.map_err(|e| match e {
                HpkeError::Rng => NcError::Rng,
                HpkeError::Unsupported => NcError::Unsupported,
                _ => NcError::InvalidInput, // invalid recipient key, PSK too short, ...
            })?;
            out.extend_from_slice(&enc);
            out.extend_from_slice(&ct);
        }
    }
    if out.len() != hlen + enc_len + ct_len {
        return Err(NcError::Internal);
    }
    Ok(out)
}

/// Unwraps a container: `(key, info)`. `VerificationFailed` if the key is wrong or any octet
/// of the container was changed; nothing is released in that case.
pub fn unwrap<'a>(
    with: &UnwrapWith<'_>,
    data: &'a [u8],
) -> Result<(Secret, WrappedInfo<'a>), NcError> {
    let info = wrapped_parse(data)?;
    let key = if info.method == METHOD_KWP {
        // the container must be of the kind the caller holds keys for
        let kek = match (with.kek, with.sk, with.psk) {
            (Some(kek), None, None) => kek,
            _ => return Err(AUTH),
        };
        if kek.len() != KEKBYTES {
            return Err(NcError::InvalidLength);
        }
        let pt = Secret::new(nc_aead::aead_aes_kwp_unwrap(kek, info.ct).map_err(|_| AUTH)?);
        if pt.len() <= BINDBYTES || !ct_eq(&pt[..BINDBYTES], &nc_hash::hash_sha384(info.header)) {
            return Err(AUTH); // the header was changed
        }
        Secret::new(pt[BINDBYTES..].to_vec())
    } else {
        let want_psk = info.method == METHOD_HPKE_PSK;
        let sk = match (with.kek, with.sk) {
            (None, Some(sk)) if with.psk.is_some() == want_psk => sk,
            _ => return Err(AUTH),
        };
        let s = info.suite.ok_or(FORMAT)?;
        let hs = hpke_suite(s)?;
        let r = match with.psk {
            Some((psk, psk_id)) => nc_hpke::open_psk(
                &hs,
                info.enc,
                sk,
                info.header,
                info.header,
                info.ct,
                psk,
                psk_id,
            ),
            None => nc_hpke::open(&hs, info.enc, sk, info.header, info.header, info.ct),
        };
        Secret::new(r.map_err(|_| AUTH)?) // wrong key, invalid enc, modified container
    };
    if key.is_empty() || key.len() > MAX_KEYBYTES {
        return Err(AUTH);
    }
    // authenticated from here on; the content must be what the (authenticated) header says
    check_payload(info.key_alg, info.key_form, &key).map_err(|_| FORMAT)?;
    Ok((key, info))
}

/// Re-wrap (rotation): unwraps `data` with `with` and wraps the key again for `to`, without
/// handing the key to the caller. Algorithm, form and key identifier are kept; the recipient
/// identifier is the one of `to`.
pub fn rewrap(with: &UnwrapWith<'_>, to: &WrapTo<'_>, data: &[u8]) -> Result<Vec<u8>, NcError> {
    let (key, info) = unwrap(with, data)?;
    let meta = Meta {
        key_alg: info.key_alg,
        key_form: info.key_form,
        key_id: info.key_id,
    };
    wrap(to, &meta, &key)
}

/// Plain AES-256-KWP (SP 800-38F / RFC 5649) without container and without any bound
/// metadata: the interoperable primitive.
pub fn kwp_wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>, NcError> {
    if kek.len() != KEKBYTES || key.is_empty() || key.len() > MAX_KEYBYTES {
        return Err(NcError::InvalidLength);
    }
    nc_aead::aead_aes_kwp_wrap(kek, key)
}

/// Inverse of [`kwp_wrap`]; `VerificationFailed` if the integrity check fails.
pub fn kwp_unwrap(kek: &[u8], ct: &[u8]) -> Result<Secret, NcError> {
    if kek.len() != KEKBYTES {
        return Err(NcError::InvalidLength);
    }
    if ct.len() < 16 || ct.len() % 8 != 0 || ct.len() > MAX_KEYBYTES + 16 {
        return Err(FORMAT);
    }
    nc_aead::aead_aes_kwp_unwrap(kek, ct)
        .map(Secret::new)
        .map_err(|_| AUTH)
}

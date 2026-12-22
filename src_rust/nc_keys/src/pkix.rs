//! SubjectPublicKeyInfo (RFC 5280), PKCS#8 / OneAsymmetricKey (RFC 5958) with the key formats
//! of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA) and RFC 8410 (X25519), and the
//! library's own raw container. Private-key octets are only copied or borrowed; all decisions
//! are taken on tags, lengths and object identifiers.

use crate::alg::{Alg, AlgInfo, SkFormat};
use crate::der::{self, Reader};
use crate::Secret;
use nc_common::ct::memzero;
use nc_common::NcError;

const FORMAT: NcError = NcError::InvalidInput;

/// A SubjectPublicKeyInfo of any algorithm, structure only.
#[derive(Debug, Clone, Copy)]
pub struct SpkiRaw<'a> {
    /// OID content octets.
    pub oid: &'a [u8],
    /// The complete parameters element (tag, length, content), if present.
    pub params: Option<&'a [u8]>,
    /// Data octets of the BIT STRING.
    pub key: &'a [u8],
    /// Unused bits of the BIT STRING.
    pub unused_bits: u8,
}

/// A OneAsymmetricKey of any algorithm, structure only.
#[derive(Clone, Copy)]
pub struct Pkcs8Raw<'a> {
    /// 0 (v1) or 1 (v2).
    pub version: u32,
    /// OID content octets.
    pub oid: &'a [u8],
    /// The complete parameters element, if present.
    pub params: Option<&'a [u8]>,
    /// Content of the privateKey OCTET STRING (SECRET).
    pub private_key: &'a [u8],
    /// Content of the attributes field `[0]`, if present (well-formed DER, not interpreted).
    pub attributes: Option<&'a [u8]>,
    /// Data octets of the publicKey field `[1]`, if present.
    pub public_key: Option<&'a [u8]>,
}

/// Form of a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Seed only (ML-KEM, ML-DSA: CHOICE `seed [0]`).
    Seed,
    /// Expanded key only (ML-KEM, ML-DSA: CHOICE `expandedKey`).
    Expanded,
    /// Seed and expanded key (ML-KEM, ML-DSA: CHOICE `both`).
    Both,
    /// The algorithm has a single private-key format (SLH-DSA, X25519).
    Raw,
}

/// A private key as a view onto byte strings. `seed` is set for `Seed` and `Both`, `key` for
/// every form but `Seed`. Neither the encoder nor the decoder checks that seed, key and
/// public key belong together: that is the job of the functions in the module `check`.
#[derive(Clone, Copy)]
pub struct PrivateKey<'a> {
    /// Algorithm.
    pub alg: Alg,
    /// Form.
    pub form: Form,
    /// The seed (SECRET).
    pub seed: Option<&'a [u8]>,
    /// The expanded / raw key in the library's format (SECRET).
    pub key: Option<&'a [u8]>,
    /// The optional public key of OneAsymmetricKey v2.
    pub public: Option<&'a [u8]>,
    /// Decode: an attributes field was present (ignored). Encode: must be `false`.
    pub has_attributes: bool,
}

fn std_alg(alg: Alg) -> Option<(&'static AlgInfo, &'static [u8])> {
    let a = alg.info();
    match (a.oid, a.sk_format) {
        (Some(oid), f) if f != SkFormat::None => Some((a, oid)),
        _ => None,
    }
}

fn tlv(n: usize) -> Result<usize, NcError> {
    der::tlv_len(n).ok_or(NcError::InvalidInput)
}

fn algid_len(oid: &[u8]) -> Result<usize, NcError> {
    tlv(tlv(oid.len())?)
}

fn put_algid(out: &mut Vec<u8>, oid: &[u8]) -> Result<(), NcError> {
    der::put_header(out, der::SEQUENCE, tlv(oid.len())?)?;
    der::put_header(out, der::OID, oid.len())?;
    out.extend_from_slice(oid);
    Ok(())
}

/// Content of an AlgorithmIdentifier SEQUENCE -> OID and optional parameters element.
fn parse_algid(val: &[u8]) -> Result<(&[u8], Option<&[u8]>), NcError> {
    let mut r = Reader::new(val);
    let oid = r.expect(der::OID)?;
    der::check_oid(oid)?;
    if r.at_end() {
        return Ok((oid, None));
    }
    let start = r.pos();
    r.read()?;
    if !r.at_end() {
        return Err(FORMAT);
    }
    let params = &val[start..];
    der::check_tree(params)?; // parameters are public
    Ok((oid, Some(params)))
}

/// Parses the structure of a SubjectPublicKeyInfo of any algorithm.
pub fn spki_parse(der_in: &[u8]) -> Result<SpkiRaw<'_>, NcError> {
    let mut top = Reader::new(der_in);
    let seq = top.expect(der::SEQUENCE)?;
    if !top.at_end() {
        return Err(FORMAT); // trailing data
    }
    let mut r = Reader::new(seq);
    let (oid, params) = parse_algid(r.expect(der::SEQUENCE)?)?;
    let (key, unused_bits) = der::get_bits(r.expect(der::BIT_STRING)?)?;
    if !r.at_end() {
        return Err(FORMAT);
    }
    Ok(SpkiRaw {
        oid,
        params,
        key,
        unused_bits,
    })
}

/// Encodes a public key as SubjectPublicKeyInfo (parameters absent, raw key in the BIT STRING).
pub fn spki_encode(alg: Alg, pk: &[u8]) -> Result<Vec<u8>, NcError> {
    let (a, oid) = std_alg(alg).ok_or(NcError::Unsupported)?;
    if pk.len() != a.pk_len {
        return Err(NcError::InvalidLength);
    }
    let body = algid_len(oid)? + tlv(1 + pk.len())?;
    let mut out = Vec::with_capacity(tlv(body)?);
    der::put_header(&mut out, der::SEQUENCE, body)?;
    put_algid(&mut out, oid)?;
    der::put_header(&mut out, der::BIT_STRING, 1 + pk.len())?;
    out.push(0); // no unused bits
    out.extend_from_slice(pk);
    Ok(out)
}

/// Decodes a SubjectPublicKeyInfo of a known algorithm: absent parameters, no unused bits,
/// exact key length. The key itself is not validated.
pub fn spki_decode(der_in: &[u8]) -> Result<(Alg, &[u8]), NcError> {
    let raw = spki_parse(der_in)?;
    let alg = Alg::from_oid(raw.oid).ok_or(NcError::Unsupported)?;
    let (a, _) = std_alg(alg).ok_or(NcError::Unsupported)?;
    if raw.params.is_some() || raw.unused_bits != 0 {
        return Err(FORMAT); // parameters MUST be absent
    }
    if raw.key.len() != a.pk_len {
        return Err(NcError::InvalidLength);
    }
    Ok((alg, raw.key))
}

/// Parses the structure of a OneAsymmetricKey of any algorithm. Enforces: version 0 or 1;
/// version 1 if and only if publicKey is present (RFC 5958 section 2); attributes, if
/// present, are well-formed DER; nothing after the last known field.
pub fn pkcs8_parse(der_in: &[u8]) -> Result<Pkcs8Raw<'_>, NcError> {
    let mut top = Reader::new(der_in);
    let seq = top.expect(der::SEQUENCE)?;
    if !top.at_end() {
        return Err(FORMAT);
    }
    let mut r = Reader::new(seq);
    let version = der::get_uint(r.expect(der::INTEGER)?)?;
    if version > 1 {
        return Err(FORMAT);
    }
    let (oid, params) = parse_algid(r.expect(der::SEQUENCE)?)?;
    let private_key = r.expect(der::OCTET_STRING)?;
    let (mut attributes, mut public_key) = (None, None);
    if !r.at_end() {
        let mut cur = Some(r.read()?);
        if let Some((t, v)) = cur {
            if t == der::ctx_cons(0) {
                der::check_tree(v)?;
                attributes = Some(v);
                cur = if r.at_end() { None } else { Some(r.read()?) };
            }
        }
        if let Some((t, v)) = cur {
            if t == der::ctx(1) {
                let (bits, unused) = der::get_bits(v)?;
                if unused != 0 {
                    return Err(FORMAT);
                }
                public_key = Some(bits);
                cur = None;
            }
        }
        if cur.is_some() || !r.at_end() {
            return Err(FORMAT); // unknown field
        }
    }
    if (version == 1) != public_key.is_some() {
        return Err(FORMAT);
    }
    Ok(Pkcs8Raw {
        version,
        oid,
        params,
        private_key,
        attributes,
        public_key,
    })
}

/// Checks a key description; returns the table row, the OID and the size of the content of
/// the privateKey OCTET STRING.
fn private_shape(k: &PrivateKey<'_>) -> Result<(&'static AlgInfo, &'static [u8], usize), NcError> {
    let (a, oid) = std_alg(k.alg).ok_or(NcError::Unsupported)?;
    let choice = a.sk_format == SkFormat::SeedChoice;
    if choice == (k.form == Form::Raw) {
        return Err(NcError::InvalidInput);
    }
    let need_seed = matches!(k.form, Form::Seed | Form::Both);
    let need_key = k.form != Form::Seed;
    if k.seed.is_some() != need_seed || k.key.is_some() != need_key || k.has_attributes {
        return Err(NcError::InvalidInput);
    }
    if k.seed.map_or(false, |s| s.len() != a.seed_len)
        || k.key.map_or(false, |s| s.len() != a.sk_len)
        || k.public.map_or(false, |s| s.len() != a.pk_len)
    {
        return Err(NcError::InvalidLength);
    }
    let inner = match k.form {
        Form::Seed => tlv(a.seed_len)?,
        Form::Expanded => tlv(a.sk_len)?,
        Form::Both => tlv(tlv(a.seed_len)? + tlv(a.sk_len)?)?,
        Form::Raw if a.sk_format == SkFormat::Curve => tlv(a.sk_len)?,
        Form::Raw => a.sk_len,
    };
    Ok((a, oid, inner))
}

/// Encodes a private key as OneAsymmetricKey: version 0 without public key, version 1 with it.
pub fn pkcs8_encode(k: &PrivateKey<'_>) -> Result<Secret, NcError> {
    let (a, oid, inner) = private_shape(k)?;
    let mut body = 3 + algid_len(oid)? + tlv(inner)?;
    if k.public.is_some() {
        body += tlv(1 + a.pk_len)?;
    }
    let total = tlv(body)?;
    let mut out = Vec::with_capacity(total); // exact: no reallocation leaves copies behind
    let seed = k.seed.unwrap_or(&[]);
    let key = k.key.unwrap_or(&[]);
    let r = (|| -> Result<(), NcError> {
        der::put_header(&mut out, der::SEQUENCE, body)?;
        out.extend_from_slice(&[der::INTEGER, 1, k.public.is_some() as u8]);
        put_algid(&mut out, oid)?;
        der::put_header(&mut out, der::OCTET_STRING, inner)?;
        match k.form {
            Form::Seed => {
                der::put_header(&mut out, der::ctx(0), seed.len())?;
                out.extend_from_slice(seed);
            }
            Form::Expanded => {
                der::put_header(&mut out, der::OCTET_STRING, key.len())?;
                out.extend_from_slice(key);
            }
            Form::Both => {
                der::put_header(&mut out, der::SEQUENCE, tlv(seed.len())? + tlv(key.len())?)?;
                der::put_header(&mut out, der::OCTET_STRING, seed.len())?;
                out.extend_from_slice(seed);
                der::put_header(&mut out, der::OCTET_STRING, key.len())?;
                out.extend_from_slice(key);
            }
            Form::Raw => {
                if a.sk_format == SkFormat::Curve {
                    der::put_header(&mut out, der::OCTET_STRING, key.len())?;
                }
                out.extend_from_slice(key);
            }
        }
        if let Some(p) = k.public {
            der::put_header(&mut out, der::ctx(1), 1 + p.len())?;
            out.push(0);
            out.extend_from_slice(p);
        }
        Ok(())
    })();
    if r.is_err() || out.len() != total {
        memzero(&mut out);
        return Err(r.err().unwrap_or(NcError::Internal));
    }
    Ok(Secret::new(out))
}

/// Decodes a OneAsymmetricKey of a known algorithm: absent parameters and exactly the
/// private-key structure of the RFC for that algorithm (the CHOICE alternative is selected by
/// the tag: 0x80 seed, 0x04 expandedKey, 0x30 both; all lengths exact).
pub fn pkcs8_decode(der_in: &[u8]) -> Result<PrivateKey<'_>, NcError> {
    let raw = pkcs8_parse(der_in)?;
    let alg = Alg::from_oid(raw.oid).ok_or(NcError::Unsupported)?;
    let (a, _) = std_alg(alg).ok_or(NcError::Unsupported)?;
    if raw.params.is_some() {
        return Err(FORMAT); // parameters MUST be absent
    }
    if raw.public_key.map_or(false, |p| p.len() != a.pk_len) {
        return Err(NcError::InvalidLength);
    }
    let mut k = PrivateKey {
        alg,
        form: Form::Raw,
        seed: None,
        key: None,
        public: raw.public_key,
        has_attributes: raw.attributes.is_some(),
    };
    let len = |v: &[u8], n: usize| {
        if v.len() == n {
            Ok(())
        } else {
            Err(NcError::InvalidLength)
        }
    };
    if a.sk_format == SkFormat::Raw {
        len(raw.private_key, a.sk_len)?;
        k.key = Some(raw.private_key);
        return Ok(k);
    }
    // one element, selected by its tag, covering the OCTET STRING exactly
    let mut r = Reader::new(raw.private_key);
    let (tag, v) = r.read()?;
    if !r.at_end() {
        return Err(FORMAT);
    }
    if a.sk_format == SkFormat::Curve {
        if tag != der::OCTET_STRING {
            return Err(FORMAT);
        }
        len(v, a.sk_len)?;
        k.key = Some(v);
    } else if tag == der::ctx(0) {
        len(v, a.seed_len)?;
        k.form = Form::Seed;
        k.seed = Some(v);
    } else if tag == der::OCTET_STRING {
        len(v, a.sk_len)?;
        k.form = Form::Expanded;
        k.key = Some(v);
    } else if tag == der::SEQUENCE {
        let mut s = Reader::new(v);
        let seed = s.expect(der::OCTET_STRING)?;
        let key = s.expect(der::OCTET_STRING)?;
        if !s.at_end() {
            return Err(FORMAT);
        }
        len(seed, a.seed_len)?;
        len(key, a.sk_len)?;
        k.form = Form::Both;
        k.seed = Some(seed);
        k.key = Some(key);
    } else {
        return Err(FORMAT);
    }
    Ok(k)
}

/// Size of the header of the raw container.
pub const RAW_HEADERBYTES: usize = 12;
const RAW_MAGIC: &[u8; 4] = b"NCRK";

fn raw_len_ok(a: &AlgInfo, is_private: bool, n: usize) -> bool {
    if !is_private {
        n == a.pk_len
    } else {
        n == a.sk_len || (a.seed_len != 0 && n == a.seed_len)
    }
}

/// The library's own raw container (NOT a standard; other software does not read it):
/// `"NCRK" | 0x01 | type (1 public, 2 private) | algorithm id (u16 BE) | length (u32 BE) | key`.
/// Usable for every algorithm; private keys of ML-KEM / ML-DSA may be the expanded key or the
/// seed (the length tells which).
pub fn raw_encode(alg: Alg, is_private: bool, key: &[u8]) -> Result<Secret, NcError> {
    if key.is_empty()
        || key.len() as u64 > 0xffff_ffff
        || !raw_len_ok(alg.info(), is_private, key.len())
    {
        return Err(NcError::InvalidLength);
    }
    let mut out = Vec::with_capacity(RAW_HEADERBYTES + key.len());
    out.extend_from_slice(RAW_MAGIC);
    out.push(1);
    out.push(if is_private { 2 } else { 1 });
    out.extend_from_slice(&alg.id().to_be_bytes());
    out.extend_from_slice(&(key.len() as u32).to_be_bytes());
    out.extend_from_slice(key);
    Ok(Secret::new(out))
}

/// Reads a raw container: `(algorithm, is_private, key)`.
pub fn raw_decode(input: &[u8]) -> Result<(Alg, bool, &[u8]), NcError> {
    if input.len() < RAW_HEADERBYTES
        || &input[..4] != RAW_MAGIC
        || input[4] != 1
        || (input[5] != 1 && input[5] != 2)
    {
        return Err(FORMAT);
    }
    let is_private = input[5] == 2;
    let alg = Alg::from_id(u16::from_be_bytes([input[6], input[7]])).ok_or(NcError::Unsupported)?;
    let n = u32::from_be_bytes([input[8], input[9], input[10], input[11]]) as u64;
    let key = &input[RAW_HEADERBYTES..];
    if n != key.len() as u64 {
        return Err(FORMAT); // truncated or trailing data
    }
    if !raw_len_ok(alg.info(), is_private, key.len()) {
        return Err(NcError::InvalidLength);
    }
    Ok((alg, is_private, key))
}

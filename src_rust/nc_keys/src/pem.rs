//! PEM textual encoding (RFC 7468) with constant-time base64.
//!
//! A PEM file with the label `PRIVATE KEY` holds a private key, so the base64 code must not
//! leak the 6-bit values: characters are mapped by range comparisons done with arithmetic and
//! masks, never by a table indexed with secret data and never with a branch on a value. What
//! is public, and what control flow depends on: the lengths, the label and the CLASS of each
//! character (base64 alphabet / white space / `=` / `-` / anything else), i.e. the layout of
//! the file.

use nc_common::ct::memzero;
use nc_common::NcError;

/// Label of a SubjectPublicKeyInfo.
pub const PUBLIC: &str = "PUBLIC KEY";
/// Label of an unencrypted PKCS#8 / OneAsymmetricKey.
pub const PRIVATE: &str = "PRIVATE KEY";
/// Label of the library's own raw container holding a public key (NOT a standard format).
pub const RAW_PUBLIC: &str = "NEWCIPHERS RAW PUBLIC KEY";
/// Label of the library's own raw container holding a private key (NOT a standard format).
pub const RAW_PRIVATE: &str = "NEWCIPHERS RAW PRIVATE KEY";

const LINE: usize = 64;
const MAX_LABEL: usize = 64;
const FORMAT: NcError = NcError::InvalidInput;

/// 0xff if lo <= c <= hi, else 0 (all below 256). No branch.
#[inline]
fn in_range(c: u32, lo: u32, hi: u32) -> u32 {
    !((c.wrapping_sub(lo) | hi.wrapping_sub(c)) >> 8) & 0xff
}

/// 6-bit value -> base64 character.
#[inline]
fn b64_char(v: u32) -> u8 {
    let mut c = v + b'A' as u32;
    c = c.wrapping_add((25u32.wrapping_sub(v) >> 8) & 6);
    c = c.wrapping_sub((51u32.wrapping_sub(v) >> 8) & 75);
    c = c.wrapping_sub((61u32.wrapping_sub(v) >> 8) & 15);
    c = c.wrapping_add((62u32.wrapping_sub(v) >> 8) & 3);
    c as u8
}

/// base64 character -> 6-bit value (0 for a character outside the alphabet).
#[inline]
fn b64_val(c: u32) -> u32 {
    (in_range(c, 65, 90) & c.wrapping_sub(65))
        | (in_range(c, 97, 122) & c.wrapping_sub(97).wrapping_add(26))
        | (in_range(c, 48, 57) & c.wrapping_sub(48).wrapping_add(52))
        | (in_range(c, 43, 43) & 62)
        | (in_range(c, 47, 47) & 63)
}

const CL_OTHER: u32 = 0;
const CL_DATA: u32 = 1;
const CL_SPACE: u32 = 2;
const CL_PAD: u32 = 3;
const CL_DASH: u32 = 4;

/// Class of a character, computed without branches.
/// public: the class describes the layout of the text, not which base64 character it is.
#[inline]
fn char_class(c: u8) -> u32 {
    let c = c as u32;
    let data = in_range(c, 65, 90)
        | in_range(c, 97, 122)
        | in_range(c, 48, 57)
        | in_range(c, 43, 43)
        | in_range(c, 47, 47);
    let space = in_range(c, 32, 32) | in_range(c, 9, 9) | in_range(c, 13, 13) | in_range(c, 10, 10);
    (data & CL_DATA)
        | (space & CL_SPACE)
        | (in_range(c, 61, 61) & CL_PAD)
        | (in_range(c, 45, 45) & CL_DASH)
}

/// RFC 7468 label grammar (the empty label is not accepted here), at most 64 characters.
fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > MAX_LABEL {
        return false;
    }
    let mut sep = true;
    for &c in b {
        if c == b' ' || c == b'-' {
            if sep {
                return false;
            }
            sep = true;
        } else if (0x21..=0x7e).contains(&c) {
            sep = false;
        } else {
            return false;
        }
    }
    !sep
}

/// Length of the PEM text for `derlen` octets; `None` for an invalid label or `derlen == 0`.
pub fn encoded_len(label: &str, derlen: usize) -> Option<usize> {
    if !label_ok(label) || derlen == 0 {
        return None;
    }
    let b64 = derlen.checked_add(2)? / 3 * 4;
    let b64 = if b64 / 4 * 3 < derlen {
        return None;
    } else {
        b64
    };
    let lines = (b64 + LINE - 1) / LINE;
    (32 + 2 * label.len()).checked_add(b64)?.checked_add(lines)
}

/// Encodes `der` in the strict form of RFC 7468 (64-character lines, LF line ends, final LF).
/// Constant time in the content of `der`. The result is ASCII; if `der` is a private key the
/// text is as secret as the key (wrap it in [`crate::Secret`] or wipe it).
pub fn encode(label: &str, der: &[u8]) -> Result<Vec<u8>, NcError> {
    let total = encoded_len(label, der.len()).ok_or(NcError::InvalidInput)?;
    let mut out = Vec::with_capacity(total); // exact: no reallocation leaves copies behind
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    let mut col = 0;
    for chunk in der.chunks(3) {
        let mut v = (chunk[0] as u32) << 16;
        if chunk.len() > 1 {
            v |= (chunk[1] as u32) << 8;
        }
        if chunk.len() > 2 {
            v |= chunk[2] as u32;
        }
        out.push(b64_char((v >> 18) & 63));
        out.push(b64_char((v >> 12) & 63));
        out.push(if chunk.len() > 1 {
            b64_char((v >> 6) & 63)
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            b64_char(v & 63)
        } else {
            b'='
        });
        col += 4;
        if col == LINE {
            out.push(b'\n');
            col = 0;
        }
    }
    if col != 0 {
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

fn is_space(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\r' || c == b'\n'
}

/// Matches `prefix label "-----"` at `p[pos..]`; returns the position behind it.
fn match_boundary(p: &[u8], pos: usize, prefix: &[u8], label: &str) -> Option<usize> {
    let rest = p.get(pos..)?;
    let rest = rest.strip_prefix(prefix)?;
    let rest = rest.strip_prefix(label.as_bytes())?;
    rest.strip_prefix(b"-----")?;
    Some(pos + prefix.len() + label.len() + 5)
}

/// Decodes exactly one PEM block with exactly this label.
///
/// Accepted: white space (SP, HT, CR, LF) before the BEGIN line and after the END line, any
/// line length and any of CRLF / LF / CR in the body, white space between base64 characters.
/// Rejected: any other text outside the block, headers, characters outside the base64
/// alphabet, missing or misplaced padding, non-zero unused bits in the last group, empty
/// content. Constant time in the base64 characters (only their class influences control
/// flow). A partially decoded result is wiped on failure.
pub fn decode(label: &str, pem: &[u8]) -> Result<Vec<u8>, NcError> {
    if !label_ok(label) {
        return Err(NcError::InvalidInput);
    }
    let n = pem.len();
    let mut pos = 0;
    while pos < n && is_space(pem[pos]) {
        pos += 1;
    }
    pos = match_boundary(pem, pos, b"-----BEGIN ", label).ok_or(FORMAT)?;
    while pos < n && (pem[pos] == b' ' || pem[pos] == b'\t') {
        pos += 1;
    }
    if pos >= n || (pem[pos] != b'\r' && pem[pos] != b'\n') {
        return Err(FORMAT);
    }
    let body = pos;
    // pass 1: layout only (classes), no values
    let (mut ndata, mut npad) = (0usize, 0usize);
    loop {
        if pos >= n {
            return Err(FORMAT); // no END line
        }
        let cls = char_class(pem[pos]);
        if cls == CL_DASH {
            break;
        }
        if cls == CL_DATA && npad == 0 {
            ndata += 1;
        } else if cls == CL_PAD && npad < 2 {
            npad += 1;
        } else if cls != CL_SPACE {
            debug_assert!(cls == CL_OTHER || cls == CL_DATA || cls == CL_PAD);
            return Err(FORMAT);
        }
        pos += 1;
    }
    let body_end = pos;
    pos = match_boundary(pem, pos, b"-----END ", label).ok_or(FORMAT)?;
    while pos < n && is_space(pem[pos]) {
        pos += 1;
    }
    if pos != n {
        return Err(FORMAT); // text after the block
    }
    if ndata == 0 || ndata % 4 == 1 || npad != (4 - ndata % 4) % 4 {
        return Err(FORMAT);
    }
    let need = ndata / 4 * 3 + if ndata % 4 == 0 { 0 } else { ndata % 4 - 1 };
    // pass 2: values, by arithmetic only
    let mut out = Vec::with_capacity(need);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in &pem[body..body_end] {
        if char_class(c) != CL_DATA {
            continue;
        }
        acc = (acc << 6) | b64_val(c as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // The unused low bits of the last group must be zero (canonical base64).
    // public: these bits are not part of the data; whether the file is valid is public.
    let tail = acc & ((1u32 << bits) - 1);
    if tail != 0 || out.len() != need {
        memzero(&mut out);
        return Err(FORMAT);
    }
    Ok(out)
}

//! Hexadecimal encoding and decoding, meant for parsing known-answer files.
//!
//! These functions handle public test data and are not constant-time.

use crate::NcError;

/// Encodes `data` as lower-case hexadecimal.
pub fn encode(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Encodes `data` as upper-case hexadecimal (the style of the NIST `.rsp` files).
pub fn encode_upper(data: &[u8]) -> String {
    encode(data).to_ascii_uppercase()
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes a hexadecimal string (upper or lower case).
///
/// Leading and trailing ASCII whitespace is ignored. Returns [`NcError::InvalidInput`] if the
/// string has an odd number of digits or contains a character that is not a hex digit.
pub fn try_decode(s: &str) -> Result<Vec<u8>, NcError> {
    let b = s.trim().as_bytes();
    if b.len() % 2 != 0 {
        return Err(NcError::InvalidInput);
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(hi), Some(lo)) => out.push(hi << 4 | lo),
            _ => return Err(NcError::InvalidInput),
        }
    }
    Ok(out)
}

/// Decodes a hexadecimal string (upper or lower case), ignoring surrounding whitespace.
///
/// # Panics
/// Panics if the string is not valid hexadecimal. This is the convenient form for test code that
/// parses known-answer files; use [`try_decode`] for input that may be malformed.
pub fn decode(s: &str) -> Vec<u8> {
    match try_decode(s) {
        Ok(v) => v,
        Err(_) => panic!("nc_common::hex::decode: invalid hexadecimal string"),
    }
}

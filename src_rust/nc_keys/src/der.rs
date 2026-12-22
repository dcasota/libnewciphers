//! Minimal strict DER reader and writer (ITU-T X.690, DER subset): single-octet tags,
//! definite lengths up to 2^32-1, canonical encoding enforced.
//!
//! The reader handles untrusted input. It never indexes without a preceding length check
//! (so it cannot panic), does not recurse (the tree check keeps an explicit stack of fixed
//! size) and every loop consumes input or has a constant bound. [`Reader::read`] looks only
//! at tag and length octets, which are public also when the content is a private key.

use nc_common::NcError;

/// BOOLEAN
pub const BOOLEAN: u8 = 0x01;
/// INTEGER
pub const INTEGER: u8 = 0x02;
/// BIT STRING
pub const BIT_STRING: u8 = 0x03;
/// OCTET STRING
pub const OCTET_STRING: u8 = 0x04;
/// NULL
pub const NULL: u8 = 0x05;
/// OBJECT IDENTIFIER
pub const OID: u8 = 0x06;
/// SEQUENCE
pub const SEQUENCE: u8 = 0x30;
/// SET
pub const SET: u8 = 0x31;
/// Nesting bound of [`check_tree`].
pub const MAX_DEPTH: usize = 16;

/// Context tag `[n]`, primitive (IMPLICIT tagging of a primitive type).
pub const fn ctx(n: u8) -> u8 {
    0x80 | n
}
/// Context tag `[n]`, constructed.
pub const fn ctx_cons(n: u8) -> u8 {
    0xa0 | n
}

const FORMAT: NcError = NcError::InvalidInput;

/// Reads consecutive DER elements from a byte slice.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    /// Offset of the next element.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// True if the whole input was consumed.
    pub fn at_end(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Reads the next element: tag octet and content. Rejects multi-octet tags, the
    /// indefinite form, non-minimal lengths and lengths beyond the end of the input. The
    /// reader does not advance on failure.
    pub fn read(&mut self) -> Result<(u8, &'a [u8]), NcError> {
        let rest = self.buf.get(self.pos..).ok_or(FORMAT)?;
        if rest.len() < 2 {
            return Err(FORMAT);
        }
        let tag = rest[0];
        if tag & 0x1f == 0x1f {
            return Err(FORMAT); // multi-octet tag: not used here
        }
        let b = rest[1];
        let mut hdr = 2usize;
        let n: usize = if b < 0x80 {
            b as usize
        } else {
            let nlen = (b & 0x7f) as usize;
            // 0x80 = indefinite form (BER only); more than 4 length octets: not supported
            if nlen == 0 || nlen > 4 || rest.len() - 2 < nlen {
                return Err(FORMAT);
            }
            if rest[2] == 0 {
                return Err(FORMAT); // leading zero: not minimal
            }
            let mut v: u64 = 0;
            for &x in &rest[2..2 + nlen] {
                v = (v << 8) | x as u64;
            }
            if v < 0x80 {
                return Err(FORMAT); // long form for a short length: not minimal
            }
            hdr += nlen;
            usize::try_from(v).map_err(|_| FORMAT)?
        };
        if n > rest.len() - hdr {
            return Err(FORMAT); // content beyond the end of the input
        }
        self.pos += hdr + n;
        Ok((tag, &rest[hdr..hdr + n]))
    }

    /// Reads the next element, which must have the tag `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], NcError> {
        let save = self.pos;
        let (t, v) = self.read()?;
        if t != tag {
            self.pos = save;
            return Err(FORMAT);
        }
        Ok(v)
    }
}

/// INTEGER content: minimal two's complement, value 0 .. 2^31-1.
pub fn get_uint(val: &[u8]) -> Result<u32, NcError> {
    if val.is_empty() || val.len() > 4 || val[0] & 0x80 != 0 {
        return Err(FORMAT);
    }
    if val.len() > 1 && val[0] == 0 && val[1] & 0x80 == 0 {
        return Err(FORMAT);
    }
    Ok(val.iter().fold(0u32, |v, &b| (v << 8) | b as u32))
}

/// OBJECT IDENTIFIER content: non-empty, every subidentifier minimal and complete.
pub fn check_oid(val: &[u8]) -> Result<(), NcError> {
    if val.is_empty() {
        return Err(FORMAT);
    }
    let mut start = true;
    for &b in val {
        if start && b == 0x80 {
            return Err(FORMAT);
        }
        start = b & 0x80 == 0;
    }
    if start {
        Ok(())
    } else {
        Err(FORMAT)
    }
}

/// BIT STRING content: returns the data octets and the number of unused bits (0..7, unused
/// bits zero).
pub fn get_bits(val: &[u8]) -> Result<(&[u8], u8), NcError> {
    let (&u, data) = val.split_first().ok_or(FORMAT)?;
    if u > 7 || (data.is_empty() && u != 0) {
        return Err(FORMAT);
    }
    if u != 0 && data[data.len() - 1] & ((1u8 << u) - 1) != 0 {
        return Err(FORMAT);
    }
    Ok((data, u))
}

fn check_primitive(tag: u8, val: &[u8]) -> Result<(), NcError> {
    let (cls, num, cons) = (tag & 0xc0, tag & 0x1f, tag & 0x20 != 0);
    if cls != 0 {
        return Ok(()); // context / application / private: opaque when primitive
    }
    let ok = match num {
        0 => false,               // end-of-contents does not exist in DER
        16 | 17 | 8 | 11 => cons, // SEQUENCE, SET, EXTERNAL, EMBEDDED PDV
        _ if cons => false,       // DER: every other universal type is primitive
        1 => val.len() == 1 && (val[0] == 0x00 || val[0] == 0xff),
        2 | 10 => {
            !val.is_empty()
                && !(val.len() > 1
                    && ((val[0] == 0x00 && val[1] & 0x80 == 0)
                        || (val[0] == 0xff && val[1] & 0x80 != 0)))
        }
        3 => get_bits(val).is_ok(),
        5 => val.is_empty(),
        6 => check_oid(val).is_ok(),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(FORMAT)
    }
}

/// Checks that `buf` is a sequence of well-formed DER elements, descending into constructed
/// ones (iteratively; at most [`MAX_DEPTH`] levels). For public data.
pub fn check_tree(buf: &[u8]) -> Result<(), NcError> {
    let mut end = [0usize; MAX_DEPTH + 1];
    let mut depth = 0usize;
    let mut r = Reader::new(buf);
    end[0] = buf.len();
    loop {
        while depth > 0 && r.pos == end[depth] {
            depth -= 1;
        }
        if depth == 0 && r.at_end() {
            return Ok(());
        }
        let (tag, val) = r.read()?;
        if r.pos > end[depth] {
            return Err(FORMAT); // child longer than its parent
        }
        check_primitive(tag, val)?;
        if tag & 0x20 != 0 {
            if depth == MAX_DEPTH {
                return Err(FORMAT);
            }
            depth += 1;
            end[depth] = r.pos;
            r.pos -= val.len();
        }
    }
}

/// Size of tag + length + content; `None` if the content is longer than 2^32-1.
pub fn tlv_len(content_len: usize) -> Option<usize> {
    if content_len as u64 > 0xffff_ffff {
        return None;
    }
    let h = match content_len {
        0..=0x7f => 2,
        0x80..=0xff => 3,
        0x100..=0xffff => 4,
        0x1_0000..=0xff_ffff => 5,
        _ => 6,
    };
    content_len.checked_add(h)
}

/// Appends tag and length octets.
pub fn put_header(out: &mut Vec<u8>, tag: u8, content_len: usize) -> Result<(), NcError> {
    let total = tlv_len(content_len).ok_or(NcError::InvalidInput)?;
    if tag & 0x1f == 0x1f {
        return Err(NcError::InvalidInput);
    }
    out.push(tag);
    let nlen = total - content_len - 2;
    if nlen == 0 {
        out.push(content_len as u8);
    } else {
        out.push(0x80 | nlen as u8);
        for i in (0..nlen).rev() {
            out.push((content_len as u64 >> (8 * i)) as u8);
        }
    }
    Ok(())
}

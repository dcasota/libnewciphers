//! SHA-256 / SHA-384 (`nc_hash`) and HKDF / HMAC (`nc_kdf`) behind the rustls traits.

use nc_common::ct::memzero;
use nc_kdf::HashId;
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};

const MAX: usize = 64;

macro_rules! hash_impl {
    ($name:ident, $ctx:ident, $inner:ty, $alg:expr, $len:expr) => {
        pub(crate) struct $name;

        struct $ctx($inner);

        impl Hash for $name {
            fn start(&self) -> Box<dyn Context> {
                Box::new($ctx(<$inner>::new()))
            }

            fn hash(&self, data: &[u8]) -> Output {
                let mut h = <$inner>::new();
                h.update(data);
                Output::new(&h.finalize())
            }

            fn output_len(&self) -> usize {
                $len
            }

            fn algorithm(&self) -> HashAlgorithm {
                $alg
            }
        }

        impl Context for $ctx {
            fn fork_finish(&self) -> Output {
                Output::new(&self.0.clone().finalize())
            }

            fn fork(&self) -> Box<dyn Context> {
                Box::new($ctx(self.0.clone()))
            }

            fn finish(self: Box<Self>) -> Output {
                Output::new(&self.0.finalize())
            }

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
        }
    };
}

hash_impl!(
    Sha256,
    Sha256Context,
    nc_hash::Sha256,
    HashAlgorithm::SHA256,
    32
);
hash_impl!(
    Sha384,
    Sha384Context,
    nc_hash::Sha384,
    HashAlgorithm::SHA384,
    48
);

pub(crate) static SHA256: Sha256 = Sha256;
pub(crate) static SHA384: Sha384 = Sha384;

/// HKDF (RFC 5869) over SHA-256 or SHA-384, on `nc_kdf::kdf_hkdf_extract_into` and
/// `nc_kdf::kdf_hkdf_expand_into`.
pub(crate) struct NcHkdf(pub(crate) HashId);

/// A pseudorandom key; wiped on drop.
struct Expander {
    id: HashId,
    prk: [u8; MAX],
    len: usize,
}

impl Drop for Expander {
    fn drop(&mut self) {
        memzero(&mut self.prk);
    }
}

impl NcHkdf {
    fn extract(&self, salt: Option<&[u8]>, ikm: &[u8]) -> Box<dyn HkdfExpander> {
        let mut e = Expander {
            id: self.0,
            prk: [0u8; MAX],
            len: self.0.digest_len(),
        };
        // "no salt" and an empty salt both mean HashLen zero bytes (RFC 5869 section 2.2).
        nc_kdf::kdf_hkdf_extract_into(self.0, &mut e.prk, salt.unwrap_or(&[]), ikm)
            .expect("HKDF-Extract over SHA-2");
        Box::new(e)
    }
}

impl Hkdf for NcHkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zeros = [0u8; MAX];
        self.extract(salt, &zeros[..self.0.digest_len()])
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        self.extract(salt, secret)
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        let okm = okm.as_ref();
        let mut e = Expander {
            id: self.0,
            prk: [0u8; MAX],
            len: okm.len(),
        };
        e.prk[..okm.len()].copy_from_slice(okm);
        Box::new(e)
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        let mut out = [0u8; MAX];
        let n = nc_kdf::kdf_hmac_into(self.0, &mut out, key.as_ref(), message)
            .expect("HMAC over SHA-2");
        let tag = Tag::new(&out[..n]);
        memzero(&mut out);
        tag
    }
}

impl HkdfExpander for Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        // The info pieces of TLS 1.3 (HkdfLabel) are public and short.
        let info = info.concat();
        nc_kdf::kdf_hkdf_expand_into(self.id, output, &self.prk[..self.len], &info)
            .map_err(|_| OutputLengthError)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut out = [0u8; MAX];
        let n = self.id.digest_len();
        self.expand_slice(info, &mut out[..n])
            .expect("HKDF-Expand of one block");
        let block = OkmBlock::new(&out[..n]);
        memzero(&mut out);
        block
    }

    fn hash_len(&self) -> usize {
        self.id.digest_len()
    }
}

pub(crate) static HKDF_SHA256: NcHkdf = NcHkdf(HashId::Sha256);
pub(crate) static HKDF_SHA384: NcHkdf = NcHkdf(HashId::Sha384);

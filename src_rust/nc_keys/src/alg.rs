//! Algorithm identifiers: one stable number per KEM and signature parameter set of the
//! library (the same numbers as `nc_keys_alg` in C), with name, object identifier and key
//! lengths. The table itself is generated (`src/keys/tools/gen_algs.py`).

pub use crate::alg_table::{Alg, ALGS};

/// What kind of algorithm a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Key-encapsulation mechanism.
    Kem,
    /// Signature scheme.
    Sig,
    /// Diffie-Hellman function (X25519).
    Dh,
}

/// How the private key is carried inside the PKCS#8 `privateKey` OCTET STRING.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkFormat {
    /// No standard encoding (raw container only).
    None,
    /// `CHOICE { seed [0], expandedKey, both }` (ML-KEM, ML-DSA).
    SeedChoice,
    /// The key bytes themselves (SLH-DSA).
    Raw,
    /// `CurvePrivateKey`: a nested OCTET STRING (X25519).
    Curve,
}

/// One row of the algorithm table.
#[derive(Debug)]
pub struct AlgInfo {
    /// The identifier.
    pub alg: Alg,
    /// Library name, equal to the C function prefix without `nc_` (`"mlkem_768"`).
    pub name: &'static str,
    /// Name used by the standard (`"ML-KEM-768"`), if there is one.
    pub std_name: Option<&'static str>,
    /// KEM, signature or DH.
    pub kind: Kind,
    /// Private-key format inside PKCS#8.
    pub sk_format: SkFormat,
    /// DER content octets of the object identifier, if a standard one exists.
    pub oid: Option<&'static [u8]>,
    /// The object identifier in dotted decimal.
    pub oid_text: Option<&'static str>,
    /// Public key length.
    pub pk_len: usize,
    /// Private key length in the library's format (ML-KEM / ML-DSA: the expanded key).
    pub sk_len: usize,
    /// Length of the seed form of the private key, 0 if there is none.
    pub seed_len: usize,
}

impl Alg {
    /// The stable numeric identifier.
    pub fn id(self) -> u16 {
        self as u16
    }

    /// The table row of this algorithm.
    pub fn info(self) -> &'static AlgInfo {
        // The table is ordered by identifier and contains every variant.
        let i = ALGS
            .binary_search_by_key(&self.id(), |a| a.alg.id())
            .unwrap_or(0);
        &ALGS[i]
    }

    /// Looks an identifier up.
    pub fn from_id(id: u16) -> Option<Alg> {
        ALGS.binary_search_by_key(&id, |a| a.alg.id())
            .ok()
            .map(|i| ALGS[i].alg)
    }

    /// By library name (`"mlkem_768"`) or standard name (`"ML-KEM-768"`), exact match.
    pub fn from_name(name: &str) -> Option<Alg> {
        ALGS.iter()
            .find(|a| a.name == name || a.std_name == Some(name))
            .map(|a| a.alg)
    }

    /// By the DER content octets of an object identifier (public data).
    pub fn from_oid(oid: &[u8]) -> Option<Alg> {
        if oid.is_empty() {
            return None;
        }
        ALGS.iter().find(|a| a.oid == Some(oid)).map(|a| a.alg)
    }
}

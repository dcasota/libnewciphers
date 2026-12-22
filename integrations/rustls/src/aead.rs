//! TLS 1.3 record protection (RFC 8446 section 5.2) with the AEADs of `nc_aead`, and the three
//! cipher suites.

use nc_common::ct::memzero;
use nc_common::NcError;
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::CipherSuiteCommon;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

use crate::hash;

const TAG_LEN: usize = 16;
const MAX_KEY_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Alg {
    const fn key_len(self) -> usize {
        match self {
            Alg::Aes128Gcm => 16,
            Alg::Aes256Gcm | Alg::Chacha20Poly1305 => 32,
        }
    }
}

/// An AEAD key with its algorithm; wiped on drop.
pub(crate) struct RecordKey {
    alg: Alg,
    key: [u8; MAX_KEY_LEN],
}

impl Drop for RecordKey {
    fn drop(&mut self) {
        memzero(&mut self.key);
    }
}

impl RecordKey {
    /// `key` must be `alg.key_len()` bytes (rustls guarantees it for the trait calls).
    pub(crate) fn new(alg: Alg, key: &[u8]) -> Option<Self> {
        if key.len() != alg.key_len() {
            return None;
        }
        let mut k = RecordKey {
            alg,
            key: [0u8; MAX_KEY_LEN],
        };
        k.key[..key.len()].copy_from_slice(key);
        Some(k)
    }

    fn key(&self) -> &[u8] {
        &self.key[..self.alg.key_len()]
    }

    /// Encrypts `data` in place and writes the 16-byte tag.
    pub(crate) fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), NcError> {
        match self.alg {
            Alg::Aes128Gcm | Alg::Aes256Gcm => {
                nc_aead::aead_aes_gcm_encrypt_in_place(self.key(), nonce, aad, data, tag)
            }
            Alg::Chacha20Poly1305 => {
                nc_aead::aead_chacha20_poly1305_encrypt_in_place(self.key(), nonce, aad, data, tag)
            }
        }
    }

    /// Verifies the tag in constant time, then decrypts `data` in place. On failure `data` is
    /// zeroed by the library and no plaintext is released.
    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), NcError> {
        match self.alg {
            Alg::Aes128Gcm | Alg::Aes256Gcm => {
                nc_aead::aead_aes_gcm_decrypt_in_place(self.key(), nonce, aad, data, tag)
            }
            Alg::Chacha20Poly1305 => {
                nc_aead::aead_chacha20_poly1305_decrypt_in_place(self.key(), nonce, aad, data, tag)
            }
        }
    }
}

struct Tls13Aead(Alg);

impl Tls13AeadAlgorithm for Tls13Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        match RecordKey::new(self.0, key.as_ref()) {
            Some(key) => Box::new(Encrypter { key, iv }),
            // rustls passes a key of `key_len()` bytes; anything else must not encrypt.
            None => Box::new(Unusable),
        }
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        match RecordKey::new(self.0, key.as_ref()) {
            Some(key) => Box::new(Decrypter { key, iv }),
            None => Box::new(Unusable),
        }
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self.0 {
            Alg::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            Alg::Aes256Gcm => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
            Alg::Chacha20Poly1305 => ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
        })
    }
}

struct Unusable;

impl MessageEncrypter for Unusable {
    fn encrypt(
        &mut self,
        _msg: OutboundPlainMessage<'_>,
        _seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        Err(Error::EncryptError)
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Unusable {
    fn decrypt<'a>(
        &mut self,
        _msg: InboundOpaqueMessage<'a>,
        _seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        Err(Error::DecryptError)
    }
}

struct Encrypter {
    key: RecordKey,
    iv: Iv,
}

struct Decrypter {
    key: RecordKey,
    iv: Iv,
}

impl MessageEncrypter for Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        // per-record nonce = IV xor sequence number (RFC 8446 section 5.3); rustls counts the
        // sequence numbers and refuses to wrap them
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        // TLSInnerPlaintext = content || type (no padding), then room for the tag
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&[u8::from(msg.typ)]);
        payload.extend_from_slice(&[0u8; TAG_LEN]);

        let (data, tag) = payload.as_mut().split_at_mut(total_len - TAG_LEN);
        self.key
            .seal(&nonce, &aad, data, tag)
            .map_err(|_| Error::EncryptError)?;

        // All TLS 1.3 records carry the legacy version 0x0303 (RFC 8446 section 5.1).
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        let len = payload.len();
        if len < TAG_LEN {
            return Err(Error::DecryptError);
        }

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(len);
        let (data, tag) = payload.split_at_mut(len - TAG_LEN);
        self.key
            .open(&nonce, &aad, data, tag)
            .map_err(|_| Error::DecryptError)?;

        payload.truncate(len - TAG_LEN);
        msg.into_tls13_unpadded_message()
    }
}

static AES_128_GCM: Tls13Aead = Tls13Aead(Alg::Aes128Gcm);
static AES_256_GCM: Tls13Aead = Tls13Aead(Alg::Aes256Gcm);
static CHACHA20_POLY1305: Tls13Aead = Tls13Aead(Alg::Chacha20Poly1305);

static TLS13_AES_256_GCM_SHA384_SUITE: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        // RFC 8446 section 5.5: 2^24.5 full-size records per key for AES-GCM; rustls sends a
        // KeyUpdate before this number of records is reached.
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &hash::HKDF_SHA384,
    aead_alg: &AES_256_GCM,
    quic: None,
};

static TLS13_AES_128_GCM_SHA256_SUITE: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: 1 << 24,
    },
    hkdf_provider: &hash::HKDF_SHA256,
    aead_alg: &AES_128_GCM,
    quic: None,
};

static TLS13_CHACHA20_POLY1305_SHA256_SUITE: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &hash::SHA256,
        // RFC 8446 section 5.5: no practical limit for ChaCha20-Poly1305.
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &hash::HKDF_SHA256,
    aead_alg: &CHACHA20_POLY1305,
    quic: None,
};

/// TLS_AES_256_GCM_SHA384 (0x1302): AES-256-GCM from `nc_aead`, SHA-384 / HKDF-SHA-384.
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384_SUITE);

/// TLS_AES_128_GCM_SHA256 (0x1301): AES-128-GCM from `nc_aead`, SHA-256 / HKDF-SHA-256.
///
/// **Not offered by [`crate::provider`]** (128-bit key). RFC 8446 section 9.1 makes this
/// suite mandatory to implement: it is implemented and exported here, and an application
/// that needs it adds it explicitly ([`ALL_CIPHER_SUITES`]).
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256_SUITE);

/// TLS_CHACHA20_POLY1305_SHA256 (0x1303): ChaCha20-Poly1305 from `nc_aead`, SHA-256 /
/// HKDF-SHA-256.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256_SUITE);

/// The `cipher_suites` of [`crate::provider`]: the two suites with 256-bit keys,
/// TLS_AES_256_GCM_SHA384 first, then TLS_CHACHA20_POLY1305_SHA256. TLS_AES_128_GCM_SHA256 is
/// not offered: a peer that has only that suite cannot be reached (`handshake_failure`).
///
/// A rustls server takes the first suite of the *client's* list that it has, unless
/// `ServerConfig::ignore_client_order` is set.
pub static DEFAULT_CIPHER_SUITES: &[SupportedCipherSuite] =
    &[TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256];

/// All three TLS 1.3 cipher suites, **opt-in**: [`DEFAULT_CIPHER_SUITES`] followed by
/// TLS_AES_128_GCM_SHA256, for peers that offer nothing else:
///
/// ```
/// let provider = rustls::crypto::CryptoProvider {
///     cipher_suites: nc_rustls::ALL_CIPHER_SUITES.to_vec(),
///     ..nc_rustls::provider()
/// };
/// ```
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_GCM_SHA256,
];

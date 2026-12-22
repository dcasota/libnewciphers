//! Key-exchange groups as `&'static dyn SupportedKxGroup`.
//!
//! These can be used on their own inside any rustls [`CryptoProvider`](rustls::crypto::CryptoProvider)
//! (for example to add the post-quantum hybrid groups to the *ring* provider), exactly as the
//! groups of `rustls-post-quantum` are used:
//!
//! ```
//! # fn other_provider() -> rustls::crypto::CryptoProvider { nc_rustls::provider() }
//! let mut provider = other_provider(); // e.g. rustls::crypto::ring::default_provider()
//! // strongest first; the other provider's classical groups stay behind them
//! provider.kx_groups.insert(0, nc_rustls::kx::SECP384R1MLKEM1024);
//! provider.kx_groups.insert(1, nc_rustls::kx::X25519MLKEM768);
//! ```
//!
//! [`crate::provider`] offers the three hybrid groups only ([`DEFAULT_KX_GROUPS`]); the
//! classical groups below are exported for explicit opt-in ([`ALL_KX_GROUPS`]).
//!
//! | Static | Code point | Client share | Server share | Secret | Specification |
//! |---|---|---|---|---|---|
//! | [`SECP384R1MLKEM1024`] | 0x11ED | 1665 | 1665 | 80 | RFC 10024 |
//! | [`X25519MLKEM768`] | 0x11EC | 1216 | 1120 | 64 | RFC 10024 |
//! | [`SECP256R1MLKEM768`] | 0x11EB | 1249 | 1153 | 64 | RFC 10024 |
//! | [`X25519`] | 0x001D | 32 | 32 | 32 | RFC 7748, RFC 8446 |
//! | [`SECP256R1`] | 0x0017 | 65 | 65 | 32 | SP 800-56A, RFC 8446 |
//! | [`SECP384R1`] | 0x0018 | 97 | 97 | 48 | SP 800-56A, RFC 8446 |
//!
//! Behaviour common to all groups:
//!
//! * The length of the peer's share is checked before the library is called; a share of the
//!   wrong length, an invalid curve point, an ML-KEM encapsulation key that fails the FIPS 203
//!   section 7.2 check and an all-zero X25519 result give
//!   `Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)` (rustls sends `illegal_parameter`).
//! * A failure of the random number generator gives `Error::FailedToGetRandomBytes`.
//! * Private keys are wiped when the key exchange is completed or dropped (best effort, see
//!   the crate documentation); the shared secret is handed to rustls in a
//!   [`SharedSecret`], which rustls zeroizes on drop.
//! * The hybrid groups are for TLS 1.3 only ([`SupportedKxGroup::usable_for_version`]). The
//!   classical groups compute the plain ECDH x-coordinate / X25519 output, which is also what
//!   TLS 1.2 ECDHE uses, so another provider that implements TLS 1.2 can use them there too.
//! * The hybrid groups implement rustls' `hybrid_component` mechanism: when the classical
//!   group of the hybrid is also configured **and the key-share selector selects both**,
//!   rustls sends both shares in one ClientHello while the classical key pair is generated
//!   only once. Nothing of this happens with [`DEFAULT_KX_GROUPS`], which has no classical
//!   group.

use std::fmt;

use nc_common::ct::memzero;
use nc_common::NcError;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

type KeypairFn = fn() -> Result<(Vec<u8>, Vec<u8>), NcError>;
type SharedFn = fn(&[u8], &[u8]) -> Result<Vec<u8>, NcError>;
type EncapsFn = fn(&[u8]) -> Result<(Vec<u8>, Vec<u8>), NcError>;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Maps a library error to a rustls error. Only called after the peer's lengths were checked,
/// so `InvalidLength` / `InvalidInput` can only be about the peer's value.
fn map_err(e: NcError) -> Error {
    match e {
        NcError::Rng => Error::FailedToGetRandomBytes,
        NcError::InvalidLength | NcError::InvalidInput => INVALID_KEY_SHARE,
        _ => Error::General("nc_rustls: key exchange failed".into()),
    }
}

fn x25519_keypair() -> Result<(Vec<u8>, Vec<u8>), NcError> {
    let (pk, mut sk) = nc_x25519::keypair()?;
    let out = (pk.to_vec(), sk.to_vec());
    memzero(&mut sk);
    Ok(out)
}

/// X25519 with the all-zero check of RFC 7748 section 6.1 (required by RFC 8446 section 7.4.2).
fn x25519_shared(sk: &[u8], peer: &[u8]) -> Result<Vec<u8>, NcError> {
    let mut ss = nc_x25519::shared_secret(sk, peer)?;
    let out = ss.to_vec();
    memzero(&mut ss);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Classical groups
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Ecdh {
    name: NamedGroup,
    share_len: usize,
    keypair: KeypairFn,
    shared: SharedFn,
}

impl fmt::Debug for Ecdh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nc_rustls::kx::{:?}", self.name)
    }
}

impl SupportedKxGroup for Ecdh {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (pk, sk) = (self.keypair)().map_err(map_err)?;
        Ok(Box::new(ActiveEcdh {
            group: *self,
            pk,
            sk,
        }))
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

struct ActiveEcdh {
    group: Ecdh,
    pk: Vec<u8>,
    sk: Vec<u8>,
}

impl Drop for ActiveEcdh {
    fn drop(&mut self) {
        memzero(&mut self.sk);
    }
}

impl ActiveKeyExchange for ActiveEcdh {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != self.group.share_len {
            return Err(INVALID_KEY_SHARE);
        }
        let ss = (self.group.shared)(&self.sk, peer_pub_key).map_err(map_err)?;
        Ok(SharedSecret::from(ss))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pk
    }

    fn group(&self) -> NamedGroup {
        self.group.name
    }
}

static X25519_GROUP: Ecdh = Ecdh {
    name: NamedGroup::X25519,
    share_len: nc_x25519::PUBLICKEYBYTES,
    keypair: x25519_keypair,
    shared: x25519_shared,
};

static SECP256R1_GROUP: Ecdh = Ecdh {
    name: NamedGroup::secp256r1,
    share_len: nc_ecdh::p256::PUBLICKEYBYTES,
    keypair: nc_ecdh::p256::keypair,
    shared: nc_ecdh::p256::shared_secret,
};

static SECP384R1_GROUP: Ecdh = Ecdh {
    name: NamedGroup::secp384r1,
    share_len: nc_ecdh::p384::PUBLICKEYBYTES,
    keypair: nc_ecdh::p384::keypair,
    shared: nc_ecdh::p384::shared_secret,
};

/// X25519 (RFC 7748) from `nc_x25519`. A low-order peer point (all-zero result) is rejected.
pub static X25519: &dyn SupportedKxGroup = &X25519_GROUP;

/// ECDH on NIST P-256 from `nc_ecdh` (uncompressed points, full public-key validation).
pub static SECP256R1: &dyn SupportedKxGroup = &SECP256R1_GROUP;

/// ECDH on NIST P-384 from `nc_ecdh` (uncompressed points, full public-key validation).
pub static SECP384R1: &dyn SupportedKxGroup = &SECP384R1_GROUP;

// ---------------------------------------------------------------------------------------------
// Hybrid groups (RFC 10024)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Hybrid {
    name: NamedGroup,
    client_share_len: usize,
    server_share_len: usize,
    /// Length of the private state returned by `keypair` (ECDH private key and ML-KEM
    /// decapsulation key, in the same order as the shares).
    state_len: usize,
    /// The classical group inside, its share length and private-key length.
    classical: NamedGroup,
    ec_share_len: usize,
    ec_sk_len: usize,
    /// ECDH part first in shares and private state (the two P-curve groups); X25519MLKEM768
    /// has the ML-KEM part first.
    ec_first: bool,
    keypair: KeypairFn,
    encaps: EncapsFn,
    /// `decaps(server_share, state)`
    decaps: SharedFn,
    /// `shared(ec_sk, peer_ec_share)` of the classical group alone.
    ec_shared: SharedFn,
}

impl fmt::Debug for Hybrid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nc_rustls::kx::{:?}", self.name)
    }
}

impl Hybrid {
    /// The ECDH part of a share or of the private state (`ec_len` bytes of `v`).
    fn ec_part<'a>(&self, v: &'a [u8], ec_len: usize) -> &'a [u8] {
        if self.ec_first {
            &v[..ec_len]
        } else {
            &v[v.len() - ec_len..]
        }
    }
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let (share, mut state) = (self.keypair)().map_err(map_err)?;
        if share.len() != self.client_share_len || state.len() != self.state_len {
            memzero(&mut state);
            return Err(Error::General("nc_rustls: key exchange failed".into()));
        }
        Ok(Box::new(ActiveHybrid {
            group: *self,
            share,
            state,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != self.client_share_len {
            return Err(INVALID_KEY_SHARE);
        }
        let (server_share, ss) = (self.encaps)(client_share).map_err(map_err)?;
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: server_share,
            secret: SharedSecret::from(ss),
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveHybrid {
    group: Hybrid,
    share: Vec<u8>,
    state: Vec<u8>,
}

impl Drop for ActiveHybrid {
    fn drop(&mut self) {
        memzero(&mut self.state);
    }
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != self.group.server_share_len {
            return Err(INVALID_KEY_SHARE);
        }
        let ss = (self.group.decaps)(peer_pub_key, &self.state).map_err(map_err)?;
        Ok(SharedSecret::from(ss))
    }

    /// The classical share inside the hybrid share, so that rustls can offer the classical
    /// group in the same ClientHello without a second key generation.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((
            self.group.classical,
            self.group.ec_part(&self.share, self.group.ec_share_len),
        ))
    }

    /// The server selected the classical group: plain ECDH with the classical half of the
    /// private state.
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != self.group.ec_share_len {
            return Err(INVALID_KEY_SHARE);
        }
        let ec_sk = self.group.ec_part(&self.state, self.group.ec_sk_len);
        let ss = (self.group.ec_shared)(ec_sk, peer_pub_key).map_err(map_err)?;
        Ok(SharedSecret::from(ss))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.group.name
    }
}

static X25519MLKEM768_GROUP: Hybrid = Hybrid {
    name: NamedGroup::X25519MLKEM768,
    client_share_len: nc_hybrid::x25519mlkem768::CLIENTSHAREBYTES,
    server_share_len: nc_hybrid::x25519mlkem768::SERVERSHAREBYTES,
    state_len: nc_hybrid::x25519mlkem768::SECRETKEYBYTES,
    classical: NamedGroup::X25519,
    ec_share_len: nc_x25519::PUBLICKEYBYTES,
    ec_sk_len: nc_x25519::SECRETKEYBYTES,
    ec_first: false,
    keypair: nc_hybrid::x25519mlkem768::keypair,
    encaps: nc_hybrid::x25519mlkem768::encaps,
    decaps: nc_hybrid::x25519mlkem768::decaps,
    ec_shared: x25519_shared,
};

static SECP256R1MLKEM768_GROUP: Hybrid = Hybrid {
    name: NamedGroup::secp256r1MLKEM768,
    client_share_len: nc_hybrid::secp256r1mlkem768::CLIENTSHAREBYTES,
    server_share_len: nc_hybrid::secp256r1mlkem768::SERVERSHAREBYTES,
    state_len: nc_hybrid::secp256r1mlkem768::SECRETKEYBYTES,
    classical: NamedGroup::secp256r1,
    ec_share_len: nc_ecdh::p256::PUBLICKEYBYTES,
    ec_sk_len: nc_ecdh::p256::SECRETKEYBYTES,
    ec_first: true,
    keypair: nc_hybrid::secp256r1mlkem768::keypair,
    encaps: nc_hybrid::secp256r1mlkem768::encaps,
    decaps: nc_hybrid::secp256r1mlkem768::decaps,
    ec_shared: nc_ecdh::p256::shared_secret,
};

static SECP384R1MLKEM1024_GROUP: Hybrid = Hybrid {
    name: NamedGroup::secp384r1MLKEM1024,
    client_share_len: nc_hybrid::secp384r1mlkem1024::CLIENTSHAREBYTES,
    server_share_len: nc_hybrid::secp384r1mlkem1024::SERVERSHAREBYTES,
    state_len: nc_hybrid::secp384r1mlkem1024::SECRETKEYBYTES,
    classical: NamedGroup::secp384r1,
    ec_share_len: nc_ecdh::p384::PUBLICKEYBYTES,
    ec_sk_len: nc_ecdh::p384::SECRETKEYBYTES,
    ec_first: true,
    keypair: nc_hybrid::secp384r1mlkem1024::keypair,
    encaps: nc_hybrid::secp384r1mlkem1024::encaps,
    decaps: nc_hybrid::secp384r1mlkem1024::decaps,
    ec_shared: nc_ecdh::p384::shared_secret,
};

/// X25519MLKEM768 (RFC 10024, code point 0x11EC): ML-KEM-768 and X25519, shares and secret in
/// the order `ML-KEM || X25519`.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MLKEM768_GROUP;

/// SecP256r1MLKEM768 (RFC 10024, code point 0x11EB): P-256 ECDH and ML-KEM-768, shares and
/// secret in the order `ECDH || ML-KEM`.
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &SECP256R1MLKEM768_GROUP;

/// SecP384r1MLKEM1024 (RFC 10024, code point 0x11ED): P-384 ECDH and ML-KEM-1024, shares and
/// secret in the order `ECDH || ML-KEM`.
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &SECP384R1MLKEM1024_GROUP;

/// The three hybrid groups, strongest first (the same list as [`DEFAULT_KX_GROUPS`]).
pub static HYBRID_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[SECP384R1MLKEM1024, X25519MLKEM768, SECP256R1MLKEM768];

/// The `kx_groups` of [`crate::provider`]: **the hybrid groups only, strongest first**:
/// SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768. There is no classical-only key
/// exchange in the default: a peer without one of the RFC 10024 hybrid groups cannot be
/// reached (the handshake fails with `handshake_failure`). The classical groups stay
/// available for explicit opt-in ([`ALL_KX_GROUPS`], or a list of your own).
///
/// What rustls 0.23.49 does with this list (read in its source, measured by
/// `tests/handshake.rs`, `default_*`):
///
/// * **Client, key shares.** The default `ClientConfig::kx_selector`
///   (`rustls::client::PostQuantumAndClassical`) sends a share for the first group for which
///   `NamedGroup::post_quantum_secure()` is true and for the first group for which it is
///   false. That function does not list SecP384r1MLKEM1024 (an omission in rustls 0.23.49),
///   so with this list the first ClientHello carries **two** shares: SecP384r1MLKEM1024
///   (1665 bytes) and X25519MLKEM768 (1216 bytes), 2881 bytes of key material; the whole
///   first flight is 3055 bytes (measured for the server name `localhost`) and both key
///   pairs are generated. A server with either group answers in one round trip; a server
///   with only SecP256r1MLKEM768 needs a HelloRetryRequest. When the session store
///   remembers the group a server chose before, only that share is sent (1930 bytes with
///   the resumption offer). A `kx_selector` that selects position 0 alone sends the
///   SecP384r1MLKEM1024 share only (1835 bytes); servers without that group then need a
///   HelloRetryRequest.
/// * **Server, choice of the group.** A rustls server does not use the order of its own
///   list. It ranks the groups the client offers (`supported_groups`): groups with a
///   post-quantum part first, all three hybrids equal; among equals **the client's order
///   decides**. Whether the client sent a share for the group plays no role (if it did not,
///   the server sends a HelloRetryRequest). A client with this list therefore gets
///   SecP384r1MLKEM1024 from every rustls server that has it. A server with this list gives a
///   client that lists X25519MLKEM768 first (OpenSSL 3.5 by default) X25519MLKEM768.
///   `ServerConfig::ignore_client_order` is about cipher suites only. A server that must
///   never negotiate less than SecP384r1MLKEM1024 lists that group alone; a server that
///   wants it whenever the client offers it can choose its `ServerConfig` per ClientHello
///   with `rustls::server::Acceptor` (tested in `default_server_group_choice`).
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[SECP384R1MLKEM1024, X25519MLKEM768, SECP256R1MLKEM768];

/// All six groups, **opt-in**: the hybrid groups as in [`DEFAULT_KX_GROUPS`], then the
/// classical ones, strongest first (secp384r1, X25519, secp256r1). Using this list allows a
/// key exchange without any post-quantum part when the peer has no hybrid group:
///
/// ```
/// let provider = rustls::crypto::CryptoProvider {
///     kx_groups: nc_rustls::ALL_KX_GROUPS.to_vec(),
///     ..nc_rustls::provider()
/// };
/// ```
///
/// With the default `ClientConfig::kx_selector` of rustls 0.23.49 a client with this list
/// sends the same two hybrid key shares as with the default list and no classical share, so
/// a classical-only server answers with a HelloRetryRequest (one more round trip). A rustls
/// server never prefers a classical group while the client offers a hybrid one it has.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    SECP384R1MLKEM1024,
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1,
    X25519,
    SECP256R1,
];

//! Helpers shared by the integration tests: test certificates, configurations and an
//! in-memory transport between a client and a server connection.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, Error, RootCertStore, ServerConfig,
    ServerConnection, SupportedCipherSuite,
};

pub const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");

pub fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DATA}/{name}")).unwrap_or_else(|e| panic!("tests/data/{name}: {e}"))
}

pub fn certs(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&read(name))
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

pub fn key(name: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&read(name)).unwrap()
}

pub fn roots(name: &str) -> RootCertStore {
    let mut store = RootCertStore::empty();
    for c in certs(name) {
        store.add(c).unwrap();
    }
    store
}

/// The provider restricted to one cipher suite and one key-exchange group.
pub fn provider_with(
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![suite],
        kx_groups: vec![group],
        ..nc_rustls::provider()
    })
}

pub fn client_config(provider: Arc<CryptoProvider>, ca: &str) -> ClientConfig {
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(ca))
        .with_no_client_auth()
}

pub fn server_config(provider: Arc<CryptoProvider>, cert: &str, key_file: &str) -> ServerConfig {
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs(cert), key(key_file))
        .unwrap()
}

pub fn connect(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (ClientConnection, ServerConnection) {
    connect_to(client, server, "localhost")
}

pub fn connect_to(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    name: &'static str,
) -> (ClientConnection, ServerConnection) {
    let c = ClientConnection::new(client.clone(), ServerName::try_from(name).unwrap()).unwrap();
    let s = ServerConnection::new(server.clone()).unwrap();
    (c, s)
}

/// Moves everything `from` wants to send into `to` and lets `to` process it. `tamper` sees
/// the bytes on the wire and may change them. Returns the number of bytes moved.
pub fn pump_with<A, B>(
    from: &mut ConnectionCommon<A>,
    to: &mut ConnectionCommon<B>,
    tamper: &mut dyn FnMut(&mut Vec<u8>),
) -> Result<usize, Error> {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    tamper(&mut wire);
    let mut rest = &wire[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets()?;
    }
    Ok(wire.len())
}

pub fn pump<A, B>(
    from: &mut ConnectionCommon<A>,
    to: &mut ConnectionCommon<B>,
) -> Result<usize, Error> {
    pump_with(from, to, &mut |_| {})
}

/// Which side reported the error.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Side {
    Client,
    Server,
}

/// Runs the handshake to completion (including the server's post-handshake flight with the
/// session tickets).
pub fn handshake(c: &mut ClientConnection, s: &mut ServerConnection) -> Result<(), (Side, Error)> {
    let mut rounds = 0;
    while c.is_handshaking() || s.is_handshaking() {
        pump(c, s).map_err(|e| (Side::Server, e))?;
        pump(s, c).map_err(|e| (Side::Client, e))?;
        rounds += 1;
        assert!(rounds < 20, "handshake does not terminate");
    }
    pump(c, s).map_err(|e| (Side::Server, e))?;
    pump(s, c).map_err(|e| (Side::Client, e))?;
    Ok(())
}

/// After `failed` reported an error: delivers its alert to the other side and returns what
/// the other side makes of it.
pub fn deliver_alert<A, B>(
    failed: &mut ConnectionCommon<A>,
    other: &mut ConnectionCommon<B>,
) -> Error {
    pump(failed, other).expect_err("the peer must receive a fatal alert")
}

/// Sends `data` from one side and checks that the other side reads exactly that. The
/// receiver's plaintext is drained while the records arrive (its buffer is limited).
pub fn send<A, B>(from: &mut ConnectionCommon<A>, to: &mut ConnectionCommon<B>, data: &[u8]) {
    let mut got = Vec::with_capacity(data.len());
    let mut sent = 0;
    loop {
        // the sender's buffer is limited as well: write what it accepts
        sent += from.writer().write(&data[sent..]).unwrap();
        let mut wire = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut wire).unwrap();
        }
        let mut rest = &wire[..];
        while !rest.is_empty() {
            to.read_tls(&mut rest).unwrap();
            let state = to.process_new_packets().unwrap();
            let start = got.len();
            got.resize(start + state.plaintext_bytes_to_read(), 0);
            to.reader().read_exact(&mut got[start..]).unwrap();
        }
        if sent == data.len() {
            break;
        }
    }
    assert_eq!(got, data);
}

/// Application data in both directions, including a multi-record message.
pub fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    send(c, s, b"hello from the client");
    send(s, c, b"hello from the server");
    let big: Vec<u8> = (0..40_000u32).map(|i| (i * 7 + 3) as u8).collect();
    send(c, s, &big);
    send(s, c, &big);
    send(c, s, b"");
}

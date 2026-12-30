//! A TLS 1.3 client or server with `nc_rustls::provider()` over TCP on 127.0.0.1, for the
//! interoperability job with other TLS implementations (`.github/workflows/interop-openhitls.yml`,
//! docs/CI.md). Test tool only: it is not part of the library and not an example of good
//! application code (one connection, one message each way, then it exits).
//!
//! ```text
//! cargo run --release --example interop_peer -- server <groups> <chain.pem> <key.pem>
//! cargo run --release --example interop_peer -- client <groups> <ca.pem> <port>
//! ```
//!
//! `<groups>`: comma-separated names of key-exchange groups (`X25519MLKEM768`,
//! `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`; the classical `X25519`, `secp256r1`, `secp384r1`
//! exist for experiments only). The key exchange is restricted to them, in that order; the
//! cipher suites and signature schemes are the provider's defaults. TLS 1.3 only, no
//! resumption, no client authentication.
//!
//! The server listens on an ephemeral port of 127.0.0.1 and prints `listening 127.0.0.1:<port>`
//! first, then accepts one connection. The client connects to 127.0.0.1:<port> and verifies the
//! server's chain against `<ca.pem>` for the name `localhost`. After the handshake both print
//! what was negotiated (`nc_rustls: group ...`; `nc_rustls: signature scheme ...` is the scheme
//! of the server's CertificateVerify, as the client verified it or as the server's key chose
//! it). The client sends one line, the server answers with one, each prints what it received
//! (`nc_rustls: received ...`). Exit status 0 if all of that worked, 1 if not (the line
//! `nc_rustls: FAILED: ...` gives the error), 2 for a wrong command line.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, ClientConnection, CommonState, DigitallySignedStruct, Error, RootCertStore,
    ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme, StreamOwned,
};

const TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_LINE: &[u8] = b"C2S hello from nc_rustls\n";
const SERVER_LINE: &[u8] = b"S2C hello from nc_rustls\n";

/// The signature scheme of the server's CertificateVerify, once known.
type Seen = Arc<Mutex<Option<SignatureScheme>>>;

fn group(name: &str) -> Option<&'static dyn SupportedKxGroup> {
    Some(match name {
        "X25519MLKEM768" => nc_rustls::kx::X25519MLKEM768,
        "SecP256r1MLKEM768" => nc_rustls::kx::SECP256R1MLKEM768,
        "SecP384r1MLKEM1024" => nc_rustls::kx::SECP384R1MLKEM1024,
        "X25519" => nc_rustls::kx::X25519,
        "secp256r1" => nc_rustls::kx::SECP256R1,
        "secp384r1" => nc_rustls::kx::SECP384R1,
        _ => return None,
    })
}

fn provider(groups: &str) -> Result<Arc<CryptoProvider>, String> {
    let mut kx_groups = Vec::new();
    for name in groups.split(',') {
        kx_groups.push(group(name).ok_or_else(|| format!("unknown group {name:?}"))?);
    }
    Ok(Arc::new(CryptoProvider {
        kx_groups,
        ..nc_rustls::provider()
    }))
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// Records the scheme of the server's handshake signature, then lets the WebPKI verifier decide.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    seen: Seen,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        *self.seen.lock().unwrap() = Some(dss.scheme);
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Records the scheme the server's key chooses from those the client offered.
#[derive(Debug)]
struct RecordingKey {
    inner: Arc<dyn SigningKey>,
    seen: Seen,
}

impl SigningKey for RecordingKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let signer = self.inner.choose_scheme(offered)?;
        *self.seen.lock().unwrap() = Some(signer.scheme());
        Some(signer)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn hex16(v: u16) -> String {
    format!("0x{v:04x}")
}

fn report(state: &CommonState, seen: &Seen) {
    if let Some(v) = state.protocol_version() {
        println!("nc_rustls: protocol {v:?}");
    }
    if let Some(s) = state.negotiated_cipher_suite() {
        println!(
            "nc_rustls: cipher suite {:?} ({})",
            s.suite(),
            hex16(u16::from(s.suite()))
        );
    }
    if let Some(g) = state.negotiated_key_exchange_group() {
        println!(
            "nc_rustls: group {:?} ({})",
            g.name(),
            hex16(u16::from(g.name()))
        );
    }
    if let Some(k) = state.handshake_kind() {
        println!("nc_rustls: handshake {k:?}");
    }
    if let Some(s) = *seen.lock().unwrap() {
        println!(
            "nc_rustls: signature scheme {s:?} ({})",
            hex16(u16::from(s))
        );
    }
}

/// One read: what the peer sent in its next record(s), up to 16 kB.
fn read_some(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; 16384];
    let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
    if n == 0 {
        return Err("read: the peer closed the connection before sending data".into());
    }
    buf.truncate(n);
    Ok(buf)
}

fn show(data: &[u8]) -> String {
    String::from_utf8_lossy(data).escape_debug().to_string()
}

fn server(groups: &str, chain_file: &str, key_file: &str) -> Result<(), String> {
    let provider = provider(groups)?;
    let chain = CertificateDer::pem_slice_iter(&read_file(chain_file)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{chain_file}: {e:?}"))?;
    let key = PrivateKeyDer::from_pem_slice(&read_file(key_file)?)
        .map_err(|e| format!("{key_file}: {e:?}"))?;
    let key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("{key_file}: {e}"))?;
    let seen: Seen = Arc::default();
    let key: Arc<dyn SigningKey> = Arc::new(RecordingKey {
        inner: key,
        seen: seen.clone(),
    });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCert(Arc::new(CertifiedKey::new(chain, key)))));

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .map_err(|e| format!("bind: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    println!("listening {addr}");
    std::io::stdout().flush().ok();
    let (sock, peer) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    println!("nc_rustls: connection from {peer}");
    sock.set_read_timeout(Some(TIMEOUT)).ok();
    sock.set_write_timeout(Some(TIMEOUT)).ok();
    let conn = ServerConnection::new(Arc::new(config)).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake failed: {e}"))?;
    }
    report(&tls.conn, &seen);
    let got = read_some(&mut tls)?;
    println!("nc_rustls: received {}", show(&got));
    tls.write_all(SERVER_LINE)
        .map_err(|e| format!("write: {e}"))?;
    tls.flush().map_err(|e| format!("write: {e}"))?;
    tls.conn.send_close_notify();
    tls.conn.complete_io(&mut tls.sock).ok();
    Ok(())
}

fn client(groups: &str, ca: &str, port: &str) -> Result<(), String> {
    let provider = provider(groups)?;
    let port: u16 = port.parse().map_err(|_| format!("bad port {port:?}"))?;
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&read_file(ca)?) {
        roots
            .add(c.map_err(|e| format!("{ca}: {e:?}"))?)
            .map_err(|e| format!("{ca}: {e}"))?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let seen: Seen = Arc::default();
    let verifier = Arc::new(RecordingVerifier {
        inner,
        seen: seen.clone(),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();

    let sock = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(TIMEOUT)).ok();
    sock.set_write_timeout(Some(TIMEOUT)).ok();
    let name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("handshake failed: {e}"))?;
    }
    report(&tls.conn, &seen);
    tls.write_all(CLIENT_LINE)
        .map_err(|e| format!("write: {e}"))?;
    tls.flush().map_err(|e| format!("write: {e}"))?;
    let got = read_some(&mut tls)?;
    println!("nc_rustls: received {}", show(&got));
    tls.conn.send_close_notify();
    tls.conn.complete_io(&mut tls.sock).ok();
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("server") if args.len() == 5 => server(&args[2], &args[3], &args[4]),
        Some("client") if args.len() == 5 => client(&args[2], &args[3], &args[4]),
        _ => {
            eprintln!(
                "usage: interop_peer server <groups> <chain.pem> <key.pem>\n       \
                 interop_peer client <groups> <ca.pem> <port>"
            );
            std::process::exit(2);
        }
    };
    std::io::stdout().flush().ok();
    if let Err(e) = result {
        println!("nc_rustls: FAILED: {e}");
        std::process::exit(1);
    }
}

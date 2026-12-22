//! Measures the handshake time and the record throughput of `nc_rustls::provider()`:
//!
//! ```text
//! cargo run --release --example measure
//! ```
//!
//! Client and server run in one thread and exchange their records through memory, so the
//! handshake time is the sum of the CPU time of both sides; there is no network.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, RootCertStore, ServerConfig,
    ServerConnection, SupportedCipherSuite,
};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DATA}/{name}")).unwrap()
}

fn configs(
    provider: CryptoProvider,
    level: &str,
    resumption: bool,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let provider = Arc::new(provider);
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&read(&format!("ca-mldsa{level}.pem"))) {
        roots.add(c.unwrap()).unwrap();
    }
    let chain: Vec<_> = CertificateDer::pem_slice_iter(&read(&format!("server-mldsa{level}.pem")))
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&read(&format!("server-mldsa{level}.key"))).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !resumption {
        client.resumption = rustls::client::Resumption::disabled();
    }
    let server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    (Arc::new(client), Arc::new(server))
}

fn pump<A, B>(from: &mut ConnectionCommon<A>, to: &mut ConnectionCommon<B>, wire: &mut Vec<u8>) {
    wire.clear();
    while from.wants_write() {
        from.write_tls(wire).unwrap();
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
}

fn handshake(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
) -> (ClientConnection, ServerConnection) {
    let mut c = ClientConnection::new(cc.clone(), "localhost".try_into().unwrap()).unwrap();
    let mut s = ServerConnection::new(sc.clone()).unwrap();
    let mut wire = Vec::new();
    while c.is_handshaking() || s.is_handshaking() {
        pump(&mut c, &mut s, &mut wire);
        pump(&mut s, &mut c, &mut wire);
    }
    pump(&mut c, &mut s, &mut wire);
    pump(&mut s, &mut c, &mut wire);
    (c, s)
}

fn time_handshakes(label: &str, cc: &Arc<ClientConfig>, sc: &Arc<ServerConfig>, n: u32) {
    let _ = handshake(cc, sc); // warm-up (and the first, full handshake when resumption is on)
    let start = Instant::now();
    let mut kind = None;
    for _ in 0..n {
        let (c, _) = handshake(cc, sc);
        kind = c.handshake_kind();
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0 / f64::from(n);
    println!("{label:<58} {ms:8.2} ms   ({:?})", kind.unwrap());
}

fn throughput(suite: SupportedCipherSuite) {
    let provider = CryptoProvider {
        cipher_suites: vec![suite],
        ..nc_rustls::provider()
    };
    let (cc, sc) = configs(provider, "65", false);
    let (mut c, mut s) = handshake(&cc, &sc);
    let chunk = vec![0xa5u8; 16384]; // one full record
    let mut sink = vec![0u8; 16384];
    let mut wire = Vec::with_capacity(20000);
    let total = 8usize << 20;
    let (mut enc, mut dec) = (0f64, 0f64);
    let mut done = 0;
    while done < total {
        wire.clear();
        let t = Instant::now();
        c.writer().write_all(&chunk).unwrap(); // encrypts the record
        while c.wants_write() {
            c.write_tls(&mut wire).unwrap();
        }
        enc += t.elapsed().as_secs_f64();
        let mut rest = &wire[..];
        let t = Instant::now();
        while !rest.is_empty() {
            s.read_tls(&mut rest).unwrap();
            s.process_new_packets().unwrap(); // decrypts the record
        }
        dec += t.elapsed().as_secs_f64();
        s.reader().read_exact(&mut sink).unwrap();
        done += chunk.len();
    }
    let mb = total as f64 / 1e6;
    println!(
        "{:<34} send {:7.1} MB/s   receive {:7.1} MB/s",
        format!("{:?}", suite.suite()),
        mb / enc,
        mb / dec
    );
}

fn main() {
    println!(
        "nc_rustls {} on rustls {}, in-memory, single thread",
        env!("CARGO_PKG_VERSION"),
        nc_rustls::RUSTLS_VERSION
    );
    println!();
    println!("Full handshake, client + server, TLS13_AES_256_GCM_SHA384:");
    let groups: [(&str, &'static dyn SupportedKxGroup); 6] = [
        ("X25519MLKEM768", nc_rustls::kx::X25519MLKEM768),
        ("SecP256r1MLKEM768", nc_rustls::kx::SECP256R1MLKEM768),
        ("SecP384r1MLKEM1024", nc_rustls::kx::SECP384R1MLKEM1024),
        ("X25519", nc_rustls::kx::X25519),
        ("secp256r1", nc_rustls::kx::SECP256R1),
        ("secp384r1", nc_rustls::kx::SECP384R1),
    ];
    for (name, group) in groups {
        let provider = CryptoProvider {
            kx_groups: vec![group],
            ..nc_rustls::provider()
        };
        let (cc, sc) = configs(provider, "65", false);
        time_handshakes(
            &format!("  {name}, ML-DSA-65 certificate chain"),
            &cc,
            &sc,
            40,
        );
    }
    let x25519mlkem768 = || CryptoProvider {
        kx_groups: vec![nc_rustls::kx::X25519MLKEM768],
        ..nc_rustls::provider()
    };
    for level in ["44", "87"] {
        let (cc, sc) = configs(x25519mlkem768(), level, false);
        time_handshakes(
            &format!("  X25519MLKEM768, ML-DSA-{level} certificate chain"),
            &cc,
            &sc,
            40,
        );
    }
    let (cc, sc) = configs(x25519mlkem768(), "65", true);
    time_handshakes(
        "  X25519MLKEM768, resumed (PSK with key exchange)",
        &cc,
        &sc,
        40,
    );
    // the provider as it comes: SecP384r1MLKEM1024 is negotiated; in a full handshake the
    // client also generates and sends an X25519MLKEM768 key share (see kx::DEFAULT_KX_GROUPS)
    for level in ["65", "87"] {
        let (cc, sc) = configs(nc_rustls::provider(), level, false);
        time_handshakes(
            &format!("  default provider, ML-DSA-{level} certificate chain"),
            &cc,
            &sc,
            40,
        );
    }
    let (cc, sc) = configs(nc_rustls::provider(), "65", true);
    time_handshakes(
        "  default provider, resumed (PSK with key exchange)",
        &cc,
        &sc,
        40,
    );

    println!();
    println!("Record protection, 16384-byte records, 8 MiB per direction:");
    for suite in nc_rustls::ALL_CIPHER_SUITES {
        throughput(*suite);
    }
}

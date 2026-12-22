//! Interoperability with OpenSSL (>= 3.5, which implements the RFC 10024 hybrid groups and
//! ML-DSA natively): a rustls client with this provider against `openssl s_server`, and a
//! rustls server with this provider against `openssl s_client`, over TCP on 127.0.0.1.
//!
//! Opt-in, because it needs the `openssl` program:
//!
//! ```text
//! cargo test --release --test openssl_interop -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! The program is the file named by the environment variable `NC_RUSTLS_OPENSSL` (the path of
//! the program file, not a bare name) or, if that is not set, `openssl` on the PATH. The test certificates are copied to a temporary directory
//! first (the repository path may contain non-ASCII characters, which `openssl.exe` on
//! Windows does not accept on its command line).
#![allow(deprecated)] // rustls::crypto::ring::default_provider, see tests/mixed_provider.rs

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConnection, ServerConnection, SupportedCipherSuite};

const TIMEOUT: Duration = Duration::from_secs(20);

fn openssl() -> Command {
    match std::env::var_os("NC_RUSTLS_OPENSSL") {
        None => Command::new("openssl"),
        // Only an existing program file is started (directly, with argument lists; no shell).
        Some(p) => {
            let exe =
                std::fs::canonicalize(&p).unwrap_or_else(|e| panic!("NC_RUSTLS_OPENSSL: {e}"));
            if !exe.is_file() {
                panic!("NC_RUSTLS_OPENSSL does not name a program file");
            }
            Command::new(exe)
        }
    }
}

fn openssl_version() -> String {
    let out = openssl()
        .arg("version")
        .output()
        .expect("the openssl program is needed (PATH or NC_RUSTLS_OPENSSL)");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Copies a test file to an ASCII-only temporary directory and returns the new path.
fn tmp(name: &str) -> String {
    // Everything stays inside the system's temporary directory (links and ".." resolved).
    let base: PathBuf = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = base.join(format!("nc_rustls_interop_{}", std::process::id()));
    if !dir.starts_with(&base) {
        panic!("{} is outside the temporary directory", dir.display());
    }
    std::fs::create_dir_all(&dir).unwrap();
    let dir = std::fs::canonicalize(&dir).unwrap();
    if !dir.starts_with(&base) {
        panic!("{} is outside the temporary directory", dir.display());
    }
    let path = dir.join(name);
    if !path.starts_with(&dir) {
        panic!("{name} is not a plain file name");
    }
    std::fs::write(&path, common::read(name)).unwrap();
    // canonicalize gives a verbatim path ("//?/C:/...") on Windows, which openssl.exe does not take
    let text = path.to_str().unwrap().replace('\\', "/");
    text.strip_prefix("//?/").unwrap_or(&text).to_string()
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

type Group = fn() -> &'static dyn SupportedKxGroup;

const GROUPS: [(&str, Group); 6] = [
    ("X25519MLKEM768", || nc_rustls::kx::X25519MLKEM768),
    ("SecP256r1MLKEM768", || nc_rustls::kx::SECP256R1MLKEM768),
    ("SecP384r1MLKEM1024", || nc_rustls::kx::SECP384R1MLKEM1024),
    ("X25519", || nc_rustls::kx::X25519),
    ("P-256", || nc_rustls::kx::SECP256R1),
    ("P-384", || nc_rustls::kx::SECP384R1),
];

fn suites() -> [(&'static str, SupportedCipherSuite); 3] {
    [
        (
            "TLS_AES_256_GCM_SHA384",
            nc_rustls::cipher_suite::TLS13_AES_256_GCM_SHA384,
        ),
        (
            "TLS_AES_128_GCM_SHA256",
            nc_rustls::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ),
        (
            "TLS_CHACHA20_POLY1305_SHA256",
            nc_rustls::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ),
    ]
}

/// Key exchange, record protection and randomness from this crate; ML-DSA from this crate,
/// ECDSA from ring (for the classical test certificate).
fn mixed() -> CryptoProvider {
    let classical = rustls::crypto::ring::default_provider();
    CryptoProvider {
        signature_verification_algorithms: nc_rustls::verify::extend(
            classical.signature_verification_algorithms,
        ),
        ..nc_rustls::provider()
    }
}

fn restrict(
    base: CryptoProvider,
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![suite],
        kx_groups: vec![group],
        ..base
    })
}

fn read_line(r: &mut impl Read) -> String {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while r.read(&mut b).expect("read from the TLS stream") == 1 {
        line.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    String::from_utf8(line).unwrap()
}

/// Our client against `openssl s_server -rev` (which answers every line reversed). An empty
/// `group` or `suite` leaves the choice to OpenSSL's defaults. Returns what was negotiated.
fn client_vs_s_server(
    provider: Arc<CryptoProvider>,
    group: &str,
    suite: &str,
    ca: &str,
    leaf: &str,
) -> (
    rustls::NamedGroup,
    rustls::CipherSuite,
    rustls::HandshakeKind,
) {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut command = openssl();
    command
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-tls1_3",
            "-rev",
            "-naccept",
            "1",
        ])
        .args([
            "-cert",
            &tmp(&format!("{leaf}.pem")),
            "-key",
            &tmp(&format!("{leaf}.key")),
        ]);
    if !group.is_empty() {
        command.args(["-groups", group]);
    }
    if !suite.is_empty() {
        command.args(["-ciphersuites", suite]);
    }
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start openssl s_server");
    let _child = Kill(child);

    let start = Instant::now();
    let mut sock = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) => {
                assert!(
                    start.elapsed() < TIMEOUT,
                    "openssl s_server does not accept connections: {e}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    sock.set_read_timeout(Some(TIMEOUT)).unwrap();
    sock.set_write_timeout(Some(TIMEOUT)).unwrap();

    let config = Arc::new(common::client_config(provider, ca));
    let mut conn = ClientConnection::new(config, "localhost".try_into().unwrap()).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"hello openssl\n")
        .unwrap_or_else(|e| panic!("client vs s_server, {group} {suite} {leaf}: {e}"));
    tls.flush().unwrap();
    assert_eq!(read_line(&mut tls), "lssnepo olleh\n", "{group} {suite}");
    // a longer line: several kilobytes through the record layer in both directions
    let long: String = (0..6000)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    tls.write_all(long.as_bytes()).unwrap();
    tls.write_all(b"\n").unwrap();
    tls.flush().unwrap();
    let back = read_line(&mut tls);
    assert_eq!(back.trim_end(), long.chars().rev().collect::<String>());

    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let negotiated = conn.negotiated_key_exchange_group().unwrap().name();
    let suite_seen = conn.negotiated_cipher_suite().unwrap().suite();
    let kind = conn.handshake_kind().unwrap();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    println!("  client vs s_server: {group:<19} {suite:<29} {leaf:<18} ok ({negotiated:?}, {suite_seen:?}, {kind:?})");
    (negotiated, suite_seen, kind)
}

/// Our server against `openssl s_client`. Returns what s_client printed.
fn server_vs_s_client(
    provider: Arc<CryptoProvider>,
    group: &str,
    suite: &str,
    ca: &str,
    leaf: &str,
    extra: &[&str],
) -> String {
    let config = Arc::new(common::server_config(
        provider,
        &format!("{leaf}.pem"),
        &format!("{leaf}.key"),
    ));
    server_config_vs_s_client(config, group, suite, ca, leaf, extra).0
}

/// The same with a given server configuration (and so a given session cache); also returns
/// the kind of handshake the server saw.
fn server_config_vs_s_client(
    config: Arc<rustls::ServerConfig>,
    group: &str,
    suite: &str,
    ca: &str,
    leaf: &str,
    extra: &[&str],
) -> (String, rustls::HandshakeKind) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let mut child = openssl()
        .args([
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-tls1_3",
            "-servername",
            "localhost",
        ])
        .args([
            "-CAfile",
            &tmp(ca),
            "-verify_return_error",
            "-verify_hostname",
            "localhost",
        ])
        .args(["-groups", group, "-ciphersuites", suite])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start openssl s_client");
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut child = Kill(child);
    // collect s_client's output on a thread so that it never blocks on a full pipe
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(l) => {
                    text.push_str(&l);
                    text.push('\n');
                }
                Err(_) => break,
            }
        }
        text
    });

    let start = Instant::now();
    let mut sock = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(_) => {
                assert!(
                    start.elapsed() < TIMEOUT,
                    "openssl s_client does not connect ({group} {suite})"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    sock.set_nonblocking(false).unwrap();
    sock.set_read_timeout(Some(TIMEOUT)).unwrap();
    sock.set_write_timeout(Some(TIMEOUT)).unwrap();

    let mut conn = ServerConnection::new(config).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)
            .unwrap_or_else(|e| panic!("server vs s_client, {group} {suite} {leaf}: {e}"));
    }
    let kind = conn.handshake_kind().unwrap();
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        expected_group(group)
    );
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    stdin.write_all(b"ping from openssl\n").unwrap();
    stdin.flush().unwrap();
    assert_eq!(
        read_line(&mut tls),
        "ping from openssl\n",
        "{group} {suite}"
    );
    tls.write_all(b"pong from nc_rustls\n").unwrap();
    tls.flush().unwrap();
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);

    drop(stdin);
    let start = Instant::now();
    while child.0.try_wait().unwrap().is_none() {
        assert!(start.elapsed() < TIMEOUT, "openssl s_client does not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    let text = reader.join().unwrap();
    assert!(
        text.contains("pong from nc_rustls"),
        "s_client did not receive our data ({group} {suite}):\n{text}"
    );
    assert!(
        text.contains("Verify return code: 0 (ok)"),
        "s_client did not verify our certificate:\n{text}"
    );
    let seen: Vec<&str> = text
        .lines()
        .filter(|l| {
            l.contains("Negotiated TLS1.3 group")
                || l.contains("Peer signature type")
                || l.starts_with("New, TLSv1.3")
                || l.starts_with("Reused, TLSv1.3")
        })
        .map(str::trim)
        .collect();
    println!("  server vs s_client: {group:<19} {suite:<29} {leaf:<18} ok {kind:?} {seen:?}");
    (text, kind)
}

/// The group a list given to `openssl -groups` puts first.
fn expected_group(openssl_names: &str) -> rustls::NamedGroup {
    let first = openssl_names.split(':').next().unwrap();
    GROUPS.iter().find(|(n, _)| *n == first).unwrap().1().name()
}

/// The three hybrid groups (and the three classical ones) with every cipher suite, ML-DSA-65
/// certificates, both directions: 36 connections.
#[test]
#[ignore = "needs the openssl program (>= 3.5); run with -- --ignored"]
fn groups_and_suites() {
    println!("{}", openssl_version());
    for (group_name, group) in GROUPS {
        for (suite_name, suite) in suites() {
            let p = restrict(nc_rustls::provider(), suite, group());
            client_vs_s_server(
                p.clone(),
                group_name,
                suite_name,
                "ca-mldsa65.pem",
                "server-mldsa65",
            );
            let text = server_vs_s_client(
                p,
                group_name,
                suite_name,
                "ca-mldsa65.pem",
                "server-mldsa65",
                &[],
            );
            assert!(text.contains(suite_name), "{text}");
        }
    }
}

/// ML-DSA-44 and ML-DSA-87 certificates and handshake signatures, and an SLH-DSA root, in
/// both directions.
#[test]
#[ignore = "needs the openssl program (>= 3.5); run with -- --ignored"]
fn certificates() {
    println!("{}", openssl_version());
    let (suite_name, suite) = suites()[0];
    for (ca, leaf) in [
        ("ca-mldsa44.pem", "server-mldsa44"),
        ("ca-mldsa87.pem", "server-mldsa87"),
        ("ca-slhdsa-sha2-128s.pem", "server-mldsa65-by-slhdsa"),
        ("ca-slhdsa-shake-128f.pem", "server-mldsa44-by-slhdsa-shake"),
    ] {
        let p = restrict(nc_rustls::provider(), suite, nc_rustls::kx::X25519MLKEM768);
        client_vs_s_server(p.clone(), "X25519MLKEM768", suite_name, ca, leaf);
        server_vs_s_client(p, "X25519MLKEM768", suite_name, ca, leaf, &[]);
    }
}

/// The mixed provider (our key exchange and record protection, ECDSA from ring) against
/// OpenSSL with a classical certificate, for the three hybrid groups.
#[test]
#[ignore = "needs the openssl program (>= 3.5); run with -- --ignored"]
fn classical_certificate_with_mixed_provider() {
    println!("{}", openssl_version());
    let (suite_name, suite) = suites()[0];
    for (group_name, group) in &GROUPS[..3] {
        // client: verification of the ECDSA chain by ring
        let p = restrict(mixed(), suite, group());
        client_vs_s_server(
            p,
            group_name,
            suite_name,
            "ca-ecdsa-p256.pem",
            "server-ecdsa-p256",
        );
        // server: the ECDSA key is loaded and used by ring
        let p = restrict(
            CryptoProvider {
                key_provider: rustls::crypto::ring::default_provider().key_provider,
                ..mixed()
            },
            suite,
            group(),
        );
        server_vs_s_client(
            p,
            group_name,
            suite_name,
            "ca-ecdsa-p256.pem",
            "server-ecdsa-p256",
            &[],
        );
    }
}

/// Session resumption with OpenSSL as the client (`s_client -sess_out`, then `-sess_in`)
/// against our server and its session cache, for every cipher suite and hybrid group.
#[test]
#[ignore = "needs the openssl program (>= 3.5); run with -- --ignored"]
fn resumption_by_s_client() {
    println!("{}", openssl_version());
    let session = tmp("ca-mldsa65.pem").replace("ca-mldsa65.pem", "session.pem");
    for (suite_name, suite) in suites() {
        for (group_name, group) in &GROUPS[..3] {
            let p = restrict(nc_rustls::provider(), suite, group());
            let config = Arc::new(common::server_config(
                p,
                "server-mldsa65.pem",
                "server-mldsa65.key",
            ));
            let (text, kind) = server_config_vs_s_client(
                config.clone(),
                group_name,
                suite_name,
                "ca-mldsa65.pem",
                "server-mldsa65",
                &["-sess_out", &session],
            );
            assert_eq!(kind, rustls::HandshakeKind::Full);
            assert!(text.contains("New, TLSv1.3"));
            let (text, kind) = server_config_vs_s_client(
                config,
                group_name,
                suite_name,
                "ca-mldsa65.pem",
                "server-mldsa65",
                &["-sess_in", &session],
            );
            assert_eq!(kind, rustls::HandshakeKind::Resumed, "{text}");
            assert!(text.contains("Reused, TLSv1.3"), "{text}");
        }
    }
}

/// The default provider of this crate against OpenSSL without any group or cipher-suite
/// option, and against OpenSSL told to prefer SecP384r1MLKEM1024.
///
/// OpenSSL 3.5 lists X25519MLKEM768 first and does not offer SecP384r1MLKEM1024 unless it
/// is configured to (`Groups` / `-groups`), so OpenSSL's defaults against this crate's
/// defaults give X25519MLKEM768, in one round trip in both directions (our client sends a
/// share for it besides the SecP384r1MLKEM1024 one). SecP384r1MLKEM1024 needs the option on
/// the OpenSSL side.
#[test]
#[ignore = "needs the openssl program (>= 3.5); run with -- --ignored"]
fn defaults() {
    println!("{}", openssl_version());
    let p = Arc::new(nc_rustls::provider());

    // our default server, s_client with its own defaults (no -groups, no -ciphersuites)
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(common::server_config(
        p.clone(),
        "server-mldsa65.pem",
        "server-mldsa65.key",
    ));
    let child = openssl()
        .args([
            "s_client",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-CAfile",
            &tmp("ca-mldsa65.pem"),
            "-verify_return_error",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _child = Kill(child);
    let (mut sock, _) = listener.accept().unwrap();
    sock.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut conn = ServerConnection::new(config).unwrap();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).unwrap();
    }
    println!(
        "  default server vs default s_client: {:?} {:?} {:?}",
        conn.negotiated_key_exchange_group().unwrap().name(),
        conn.negotiated_cipher_suite().unwrap().suite(),
        conn.handshake_kind().unwrap()
    );
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        conn.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
    assert_eq!(conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);

    // our default client, s_server with its own defaults
    let seen = client_vs_s_server(p.clone(), "", "", "ca-mldsa65.pem", "server-mldsa65");
    assert_eq!(
        seen,
        (
            rustls::NamedGroup::X25519MLKEM768,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::HandshakeKind::Full
        )
    );

    // OpenSSL told to prefer the strongest group (the primary example of
    // integrations/openssl-provider/README.md, here with OpenSSL's own implementation of
    // the groups): SecP384r1MLKEM1024 in one round trip, both directions
    let groups = "SecP384r1MLKEM1024:X25519MLKEM768";
    let seen = client_vs_s_server(p.clone(), groups, "", "ca-mldsa87.pem", "server-mldsa87");
    assert_eq!(
        seen,
        (
            rustls::NamedGroup::secp384r1MLKEM1024,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::HandshakeKind::Full
        )
    );
    let config = Arc::new(common::server_config(
        p,
        "server-mldsa87.pem",
        "server-mldsa87.key",
    ));
    let (text, kind) = server_config_vs_s_client(
        config,
        groups,
        "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        "ca-mldsa87.pem",
        "server-mldsa87",
        &[],
    );
    assert_eq!(kind, rustls::HandshakeKind::Full);
    assert!(text.contains("TLS_AES_256_GCM_SHA384"), "{text}");
}

/// Fail-closed against OpenSSL: the default provider of this crate does not connect to an
/// OpenSSL server that has only a classical group or only TLS_AES_128_GCM_SHA256; providers
/// that opt in explicitly do.
#[test]
#[ignore = "needs the openssl program (>= 3.5); run with -- --ignored"]
fn defaults_fail_closed() {
    println!("{}", openssl_version());
    for (group, suite) in [
        ("X25519", ""),
        ("P-384", ""),
        ("", "TLS_AES_128_GCM_SHA256"),
    ] {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut command = openssl();
        command
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-tls1_3",
                "-rev",
                "-naccept",
                "1",
            ])
            .args([
                "-cert",
                &tmp("server-mldsa65.pem"),
                "-key",
                &tmp("server-mldsa65.key"),
            ]);
        if !group.is_empty() {
            command.args(["-groups", group]);
        }
        if !suite.is_empty() {
            command.args(["-ciphersuites", suite]);
        }
        let _child = Kill(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("start openssl s_server"),
        );
        let start = Instant::now();
        let mut sock = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => break s,
                Err(e) => {
                    assert!(
                        start.elapsed() < TIMEOUT,
                        "openssl s_server does not accept connections: {e}"
                    );
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        sock.set_read_timeout(Some(TIMEOUT)).unwrap();
        sock.set_write_timeout(Some(TIMEOUT)).unwrap();
        let config = Arc::new(common::client_config(
            Arc::new(nc_rustls::provider()),
            "ca-mldsa65.pem",
        ));
        let mut conn = ClientConnection::new(config, "localhost".try_into().unwrap()).unwrap();
        let mut result = Ok(());
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                result = Err(e);
                break;
            }
        }
        let e = result.expect_err("the default client must not connect");
        let alert = e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .cloned();
        println!("  default client vs s_server -groups '{group}' -ciphersuites '{suite}': refused ({alert:?})");
        assert_eq!(
            alert,
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
            )),
            "{e}"
        );
        assert!(
            conn.negotiated_key_exchange_group().is_none()
                && conn.negotiated_cipher_suite().is_none()
        );

        // the explicit opt-in connects to the same kind of server
        let opt_in = Arc::new(CryptoProvider {
            kx_groups: nc_rustls::ALL_KX_GROUPS.to_vec(),
            cipher_suites: nc_rustls::ALL_CIPHER_SUITES.to_vec(),
            ..nc_rustls::provider()
        });
        let (group_seen, suite_seen, _) =
            client_vs_s_server(opt_in, group, suite, "ca-mldsa65.pem", "server-mldsa65");
        if !group.is_empty() {
            assert_eq!(group_seen, expected_group(group));
        }
        if !suite.is_empty() {
            assert_eq!(suite_seen, rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        }
    }
}

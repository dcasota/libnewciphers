//! Known-answer tests against RFC 8448 ("Example Handshake Traces for TLS 1.3"), section 3
//! "Simple 1-RTT Handshake" (X25519, TLS_AES_128_GCM_SHA256).
//!
//! The values are read from the RFC text itself: `tests/data/rfc8448-section3.txt` is lines
//! 152..856 of <https://www.rfc-editor.org/rfc/rfc8448.txt>, unchanged. Nothing here is
//! computed by the code under test and then compared with itself.
//!
//! Covered through the public trait objects of the provider: X25519 key generation and
//! agreement, the transcript hash, the whole key schedule (HKDF-Extract / HKDF-Expand-Label
//! outputs for every secret, the traffic keys and IVs, both Finished MACs, the resumption
//! secret) and the protection of all seven encrypted records of the trace, in both
//! directions. RFC 8448 has no trace for TLS_AES_256_GCM_SHA384 or
//! TLS_CHACHA20_POLY1305_SHA256.

mod common;

use nc_common::set_randombytes_hook;
use rustls::crypto::cipher::{InboundOpaqueMessage, OutboundChunks, OutboundPlainMessage};
use rustls::crypto::tls13::{HkdfExpander, OkmBlock};
use rustls::crypto::ActiveKeyExchange;
use rustls::internal::{derive_traffic_iv, derive_traffic_key};
use rustls::{ContentType, Error, ProtocolVersion, Tls13CipherSuite};

struct Item {
    step: String,
    name: String,
    bytes: Vec<u8>,
}

struct Trace(Vec<Item>);

fn parse_hex(s: &str, out: &mut Vec<u8>) {
    for tok in s.split_whitespace() {
        assert_eq!(tok.len(), 2, "unexpected token {tok:?}");
        out.push(u8::from_str_radix(tok, 16).unwrap());
    }
}

impl Trace {
    fn load() -> Trace {
        let text = String::from_utf8(common::read("rfc8448-section3.txt")).unwrap();
        let mut items: Vec<Item> = Vec::new();
        let mut declared: Vec<Option<usize>> = Vec::new();
        let mut step = String::new();
        let mut open = false; // the last item accepts continuation lines
        for line in text.lines() {
            if line.trim().is_empty() || line.starts_with("Thomson") || line.starts_with("RFC 8448")
            {
                continue;
            }
            if line.starts_with("   {") {
                step = line.trim().to_string();
                open = false;
            } else if line.starts_with("         ") && open {
                parse_hex(line, &mut items.last_mut().unwrap().bytes);
            } else if line.starts_with("      ") && line.contains(":  ") {
                let (head, value) = line.trim().split_once(":  ").unwrap();
                let (name, count) = match head.split_once(" (") {
                    Some((n, c)) => (
                        n,
                        Some(c.trim_end_matches(" octets)").parse::<usize>().unwrap()),
                    ),
                    None => (head, None),
                };
                let mut bytes = Vec::new();
                if !value.starts_with('(') && !value.starts_with("0 (all zero") {
                    parse_hex(value, &mut bytes);
                }
                items.push(Item {
                    step: step.clone(),
                    name: name.to_string(),
                    bytes,
                });
                declared.push(count);
                open = true;
            } else {
                open = false; // wrapped step title or prose
            }
        }
        for (item, count) in items.iter().zip(&declared) {
            if let Some(n) = count {
                assert_eq!(item.bytes.len(), *n, "{} / {}", item.step, item.name);
            }
        }
        // 109 = number of "name (n octets):" / "salt:" lines in the section (counted with grep)
        assert_eq!(items.len(), 109, "number of values in RFC 8448 section 3");
        Trace(items)
    }

    /// The value `name` of the `nth` step whose title starts with `step`.
    fn nth(&self, step: &str, nth: usize, name: &str) -> &[u8] {
        // identical titles (e.g. "send handshake record") follow each other only with other
        // steps in between, so count the runs instead
        let mut run = usize::MAX;
        let mut prev: Option<&str> = None;
        for item in &self.0 {
            let matches = item.step.starts_with(step);
            if matches && prev != Some("match") {
                run = run.wrapping_add(1);
            }
            prev = Some(if matches { "match" } else { "other" });
            if matches && run == nth && item.name == name {
                return &item.bytes;
            }
        }
        panic!("RFC 8448: no value {name:?} in step {step:?} #{nth}");
    }

    fn get(&self, step: &str, name: &str) -> &[u8] {
        self.nth(step, 0, name)
    }
}

fn suite() -> &'static Tls13CipherSuite {
    nc_rustls::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
}

fn block(expander: &dyn HkdfExpander, info: &[u8]) -> Vec<u8> {
    // the info in one piece and in three pieces must give the same result
    let one = expander.expand_block(&[info]);
    let (a, rest) = info.split_at(2);
    let (b, c) = rest.split_at(rest.len() / 2);
    let three = expander.expand_block(&[a, b, c]);
    assert_eq!(one.as_ref(), three.as_ref());
    let mut slice = vec![0u8; expander.hash_len()];
    expander.expand_slice(&[info], &mut slice).unwrap();
    assert_eq!(one.as_ref(), slice);
    slice
}

#[test]
fn parser_reads_the_rfc() {
    let t = Trace::load();
    assert_eq!(
        t.get(
            "{client}  create an ephemeral x25519 key pair",
            "private key"
        )[..4],
        [0x49, 0xaf, 0x42, 0xba]
    );
    assert_eq!(
        t.nth("{server}  send handshake record", 1, "payload").len(),
        657
    );
    assert_eq!(
        t.nth("{server}  send handshake record", 2, "complete record")
            .len(),
        227
    );
}

#[test]
fn x25519_key_exchange() {
    let t = Trace::load();
    let c_priv = t
        .get(
            "{client}  create an ephemeral x25519 key pair",
            "private key",
        )
        .to_vec();
    let c_pub = t.get(
        "{client}  create an ephemeral x25519 key pair",
        "public key",
    );
    let s_priv = t
        .get(
            "{server}  create an ephemeral x25519 key pair",
            "private key",
        )
        .to_vec();
    let s_pub = t.get(
        "{server}  create an ephemeral x25519 key pair",
        "public key",
    );
    let shared = t.get("{server}  extract secret \"handshake\"", "IKM");

    // nc_x25519 uses the 32 random bytes as the private key, so the RNG hook fixes the key
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        buf.copy_from_slice(&c_priv)
    })));
    let client = nc_rustls::kx::X25519.start().unwrap();
    assert_eq!(client.pub_key(), c_pub);

    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        buf.copy_from_slice(&s_priv)
    })));
    let server = nc_rustls::kx::X25519.start_and_complete(c_pub).unwrap();
    set_randombytes_hook(None);
    assert_eq!(server.pub_key, s_pub);
    assert_eq!(server.secret.secret_bytes(), shared);
    assert_eq!(client.complete(s_pub).unwrap().secret_bytes(), shared);
}

#[test]
fn transcript_hash() {
    let t = Trace::load();
    let hash = suite().common.hash_provider;
    assert_eq!(hash.output_len(), 32);
    // SHA-256 of the empty string
    assert_eq!(
        hash.hash(b"").as_ref(),
        t.get(
            "{server}  derive secret for handshake \"tls13 derived\"",
            "hash"
        )
    );

    let ch = t.get(
        "{client}  construct a ClientHello handshake message",
        "ClientHello",
    );
    let sh = t.get(
        "{server}  construct a ServerHello handshake message",
        "ServerHello",
    );
    let mut ctx = hash.start();
    ctx.update(ch);
    let fork = ctx.fork();
    ctx.update(sh);
    let want = t.get("{server}  derive secret \"tls13 c hs traffic\"", "hash");
    assert_eq!(ctx.fork_finish().as_ref(), want);
    assert_eq!(hash.hash(&[ch, sh].concat()).as_ref(), want);
    // the fork taken after the ClientHello is independent
    let mut fork = fork;
    fork.update(sh);
    assert_eq!(fork.finish().as_ref(), want);

    for m in [
        "EncryptedExtensions",
        "Certificate",
        "CertificateVerify",
        "Finished",
    ] {
        let article = if m == "EncryptedExtensions" {
            "an"
        } else {
            "a"
        };
        ctx.update(t.get(
            &format!("{{server}}  construct {article} {m} handshake message"),
            m,
        ));
    }
    assert_eq!(
        ctx.finish().as_ref(),
        t.get("{server}  derive secret \"tls13 c ap traffic\"", "hash")
    );
}

#[test]
fn key_schedule() {
    let t = Trace::load();
    let hkdf = suite().hkdf_provider;
    let step = |title: &str, expander: &dyn HkdfExpander| -> Vec<u8> {
        let out = block(expander, t.get(title, "info"));
        assert_eq!(out, t.get(title, "expanded"), "{title}");
        out
    };

    // early secret (no PSK) -> "derived"
    let early = hkdf.extract_from_zero_ikm(None);
    let derived = step(
        "{server}  derive secret for handshake \"tls13 derived\"",
        early.as_ref(),
    );
    assert_eq!(
        derived,
        t.get("{server}  extract secret \"handshake\"", "salt")
    );

    // handshake secret
    let ikm = t.get("{server}  extract secret \"handshake\"", "IKM");
    let handshake = hkdf.extract_from_secret(Some(&derived), ikm);
    let c_hs = step(
        "{server}  derive secret \"tls13 c hs traffic\"",
        handshake.as_ref(),
    );
    let s_hs = step(
        "{server}  derive secret \"tls13 s hs traffic\"",
        handshake.as_ref(),
    );
    let derived = step(
        "{server}  derive secret for master \"tls13 derived\"",
        handshake.as_ref(),
    );

    // the same through the key-exchange entry point rustls uses
    let c_priv = t
        .get(
            "{client}  create an ephemeral x25519 key pair",
            "private key",
        )
        .to_vec();
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        buf.copy_from_slice(&c_priv)
    })));
    let kx: Box<dyn ActiveKeyExchange> = nc_rustls::kx::X25519.start().unwrap();
    set_randombytes_hook(None);
    let salt = t.get("{server}  extract secret \"handshake\"", "salt");
    let s_pub = t.get(
        "{server}  create an ephemeral x25519 key pair",
        "public key",
    );
    let via_kx = hkdf
        .extract_from_kx_shared_secret(Some(salt), kx, s_pub)
        .unwrap();
    step(
        "{server}  derive secret \"tls13 s hs traffic\"",
        via_kx.as_ref(),
    );

    // master secret
    let master = hkdf.extract_from_zero_ikm(Some(&derived));
    let c_ap = step(
        "{server}  derive secret \"tls13 c ap traffic\"",
        master.as_ref(),
    );
    let s_ap = step(
        "{server}  derive secret \"tls13 s ap traffic\"",
        master.as_ref(),
    );
    step(
        "{server}  derive secret \"tls13 exp master\"",
        master.as_ref(),
    );
    let res = step(
        "{client}  derive secret \"tls13 res master\"",
        master.as_ref(),
    );

    // resumption secret
    let title = "{server}  generate resumption secret \"tls13 resumption\"";
    assert_eq!(res, t.get(title, "PRK"));
    step(title, hkdf.expander_for_okm(&OkmBlock::new(&res)).as_ref());

    // traffic keys and IVs
    for (title, secret) in [
        (
            "{server}  derive write traffic keys for handshake data",
            &s_hs,
        ),
        (
            "{server}  derive read traffic keys for handshake data",
            &c_hs,
        ),
        (
            "{server}  derive write traffic keys for application data",
            &s_ap,
        ),
        (
            "{client}  derive write traffic keys for application data",
            &c_ap,
        ),
    ] {
        assert_eq!(secret, t.get(title, "PRK"), "{title}");
        let expander = hkdf.expander_for_okm(&OkmBlock::new(secret));
        let mut key = [0u8; 16];
        expander
            .expand_slice(&[t.get(title, "key info")], &mut key)
            .unwrap();
        assert_eq!(key, t.get(title, "key expanded"));
        let mut iv = [0u8; 12];
        expander
            .expand_slice(&[t.get(title, "iv info")], &mut iv)
            .unwrap();
        assert_eq!(iv, t.get(title, "iv expanded"));
        // and with rustls' own HKDF-Expand-Label on top of our expander
        assert_eq!(
            derive_traffic_key(expander.as_ref(), suite().aead_alg).as_ref(),
            key
        );
        assert_eq!(derive_traffic_iv(expander.as_ref()).as_ref(), iv);
    }

    // Finished: finished_key = HKDF-Expand-Label(secret, "finished"), MAC over the transcript
    let hash = suite().common.hash_provider;
    let mut ctx = hash.start();
    ctx.update(t.get(
        "{client}  construct a ClientHello handshake message",
        "ClientHello",
    ));
    ctx.update(t.get(
        "{server}  construct a ServerHello handshake message",
        "ServerHello",
    ));
    ctx.update(t.get(
        "{server}  construct an EncryptedExtensions handshake message",
        "EncryptedExtensions",
    ));
    ctx.update(t.get(
        "{server}  construct a Certificate handshake message",
        "Certificate",
    ));
    ctx.update(t.get(
        "{server}  construct a CertificateVerify handshake message",
        "CertificateVerify",
    ));
    for (title, secret, message) in [
        (
            "{server}  calculate finished \"tls13 finished\"",
            &s_hs,
            "{server}  construct a Finished handshake message",
        ),
        (
            "{client}  calculate finished \"tls13 finished\":",
            &c_hs,
            "{client}  construct a Finished handshake message",
        ),
    ] {
        assert_eq!(secret, t.get(title, "PRK"));
        let key = step(
            title,
            hkdf.expander_for_okm(&OkmBlock::new(secret)).as_ref(),
        );
        let mac = hkdf.hmac_sign(&OkmBlock::new(&key), ctx.fork_finish().as_ref());
        assert_eq!(mac.as_ref(), t.get(title, "finished"), "{title}");
        let finished = t.get(message, "Finished");
        assert_eq!(&finished[4..], mac.as_ref());
        ctx.update(finished);
    }

    // output length limit of HKDF-Expand
    let mut too_long = vec![0u8; 255 * 32 + 1];
    assert!(master.expand_slice(&[b"x"], &mut too_long).is_err());
    assert!(master
        .expand_slice(&[b"x"], &mut too_long[..255 * 32])
        .is_ok());
}

#[test]
fn record_protection() {
    let t = Trace::load();
    let hkdf = suite().hkdf_provider;
    let aead = suite().aead_alg;
    assert_eq!(aead.key_len(), 16);

    let s_hs = "{server}  derive write traffic keys for handshake data";
    let c_hs = "{server}  derive read traffic keys for handshake data";
    let s_ap = "{server}  derive write traffic keys for application data";
    let c_ap = "{client}  derive write traffic keys for application data";
    // (traffic secret, sequence number, content type, step, index of the step)
    let records = [
        (
            s_hs,
            0u64,
            ContentType::Handshake,
            "{server}  send handshake record",
            1,
        ),
        (
            c_hs,
            0,
            ContentType::Handshake,
            "{client}  send handshake record",
            1,
        ),
        (
            s_ap,
            0,
            ContentType::Handshake,
            "{server}  send handshake record",
            2,
        ),
        (
            c_ap,
            0,
            ContentType::ApplicationData,
            "{client}  send application_data record",
            0,
        ),
        (
            s_ap,
            1,
            ContentType::ApplicationData,
            "{server}  send application_data record",
            0,
        ),
        (
            c_ap,
            1,
            ContentType::Alert,
            "{client}  send alert record",
            0,
        ),
        (
            s_ap,
            2,
            ContentType::Alert,
            "{server}  send alert record",
            0,
        ),
    ];
    for (keys, seq, typ, step, index) in records {
        let secret = t.get(keys, "PRK");
        let expander = hkdf.expander_for_okm(&OkmBlock::new(secret));
        let payload = t.nth(step, index, "payload");
        let record = t.nth(step, index, "complete record");
        assert_eq!(record.len(), 5 + payload.len() + 1 + 16);

        // encrypt: the record of the RFC, byte for byte
        let mut enc = aead.encrypter(
            derive_traffic_key(expander.as_ref(), aead),
            derive_traffic_iv(expander.as_ref()),
        );
        assert_eq!(enc.encrypted_payload_len(payload.len()), record.len() - 5);
        // the payload in one chunk and in several chunks
        let (a, b) = payload.split_at(payload.len() / 3);
        let chunks = [a, b];
        for chunks in [
            OutboundChunks::Single(payload),
            OutboundChunks::Multiple {
                chunks: &chunks,
                start: 0,
                end: payload.len(),
            },
        ] {
            let msg = OutboundPlainMessage {
                typ,
                version: ProtocolVersion::TLSv1_3,
                payload: chunks,
            };
            assert_eq!(
                enc.encrypt(msg, seq).unwrap().encode(),
                record,
                "{step} #{index}"
            );
        }

        // decrypt
        let mut dec = aead.decrypter(
            derive_traffic_key(expander.as_ref(), aead),
            derive_traffic_iv(expander.as_ref()),
        );
        let mut buf = record.to_vec();
        let msg = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut buf[5..],
        );
        let plain = dec.decrypt(msg, seq).unwrap();
        assert_eq!(plain.typ, typ);
        assert_eq!(plain.payload, payload);

        // wrong sequence number
        let mut buf = record.to_vec();
        let msg = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut buf[5..],
        );
        assert_eq!(dec.decrypt(msg, seq + 1).err(), Some(Error::DecryptError));

        // every byte of ciphertext and tag changed (for the long records: every 7th byte)
        let stride = if record.len() > 100 { 7 } else { 1 };
        for i in (5..record.len()).step_by(stride) {
            let mut buf = record.to_vec();
            buf[i] ^= 0x01;
            let msg = InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &mut buf[5..],
            );
            assert_eq!(dec.decrypt(msg, seq).err(), Some(Error::DecryptError));
            // no plaintext is released: the buffer does not contain the payload
            if payload.len() >= 16 {
                assert!(!buf.windows(16).any(|w| w == &payload[..16]));
            }
        }

        // truncated records (the length is part of the additional data), down to nothing
        for len in [record.len() - 1, 5 + 16, 5 + 15, 5 + 1, 5] {
            let mut buf = record[..len].to_vec();
            let msg = InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &mut buf[5..],
            );
            assert_eq!(dec.decrypt(msg, seq).err(), Some(Error::DecryptError));
        }
    }
}

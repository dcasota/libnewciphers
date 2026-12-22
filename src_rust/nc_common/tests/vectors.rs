//! Known-answer and behaviour tests of `nc_common`.
//!
//! Sources of the expected values: FIPS 197 (AES), FIPS 180-4 / FIPS 202 example values and
//! digests cross-checked with an independent implementation (CPython `hashlib`), and the NIST
//! KAT response files in `tests/kat/` for the CTR_DRBG.

use nc_common::aes::Aes;
use nc_common::keccak::{self, Sha3_256, Sha3_512, Shake128, Shake256};
use nc_common::sha2::{self, Sha224, Sha256, Sha384, Sha512};
use nc_common::{ct, hex, randombytes, set_randombytes_hook, NcError, NistCtrDrbg};

const TWO_BLOCK: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const LONG: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

fn block(s: &str) -> [u8; 16] {
    hex::decode(s).try_into().unwrap()
}

// ---------------------------------------------------------------- AES

/// FIPS 197 Appendix C (example vectors) and Appendix B.
#[test]
fn aes_fips197_vectors() {
    let pt = "00112233445566778899aabbccddeeff";
    let cases = [
        (
            "000102030405060708090a0b0c0d0e0f",
            pt,
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            pt,
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            pt,
            "8ea2b7ca516745bfeafc49904b496089",
        ),
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "3243f6a8885a308d313198a2e0370734",
            "3925841d02dc09fbdc118597196a0b32",
        ),
    ];
    for (key, pt, ct) in cases {
        let key = hex::decode(key);
        let aes = Aes::new(&key).unwrap();
        assert_eq!(aes.key_bytes(), key.len());
        let mut b = block(pt);
        aes.encrypt_block(&mut b);
        assert_eq!(hex::encode(&b), ct, "encrypt, {}-byte key", key.len());
        aes.decrypt_block(&mut b);
        assert_eq!(hex::encode(&b), pt, "decrypt, {}-byte key", key.len());
    }
}

/// SP 800-38A F.5.1 / F.5.5: CTR-AES128 and CTR-AES256 keystream (ciphertext xor plaintext).
#[test]
fn aes_sp800_38a_ctr() {
    let pt = hex::decode(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    let cases = [
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff\
             5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
        ),
        (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5\
             2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
        ),
    ];
    for (key, expected) in cases {
        let aes = Aes::new(&hex::decode(key)).unwrap();
        let mut ctr = block("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let mut ks = vec![0u8; pt.len()];
        aes.ctr_keystream_be128(&mut ctr, &mut ks);
        let ct: Vec<u8> = ks.iter().zip(pt.iter()).map(|(k, p)| k ^ p).collect();
        assert_eq!(hex::encode(&ct), expected);
        assert_eq!(hex::encode(&ctr), "f0f1f2f3f4f5f6f7f8f9fafbfcfdff03");
    }
}

#[test]
fn aes_multi_block_matches_single_block() {
    for key_len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..key_len as u8)
            .map(|i| i.wrapping_mul(29) ^ 0xA5)
            .collect();
        let aes = Aes::new(&key).unwrap();
        // 21 blocks: two full groups of eight and a partial group
        let data: Vec<u8> = (0..21 * 16).map(|i| (i * 7 + i / 5) as u8).collect();
        let mut ecb = data.clone();
        aes.encrypt_blocks(&mut ecb);
        for (c, p) in ecb.chunks_exact(16).zip(data.chunks_exact(16)) {
            let mut b: [u8; 16] = p.try_into().unwrap();
            aes.encrypt_block(&mut b);
            assert_eq!(c, b);
        }
        let mut back = ecb.clone();
        aes.decrypt_blocks(&mut back);
        assert_eq!(back, data);

        // CTR, both counter widths, with a carry across the low 32 bits and an odd length
        let start = block("00112233445566778899aabbfffffffa");
        for wide in [true, false] {
            let mut ctr = start;
            let mut ks = vec![0u8; 16 * 11 + 5];
            if wide {
                aes.ctr_keystream_be128(&mut ctr, &mut ks);
            } else {
                aes.ctr_keystream_be32(&mut ctr, &mut ks);
            }
            let mut c = u128::from_be_bytes(start);
            for chunk in ks.chunks(16) {
                let mut b = c.to_be_bytes();
                aes.encrypt_block(&mut b);
                assert_eq!(chunk, &b[..chunk.len()]);
                c = if wide {
                    c.wrapping_add(1)
                } else {
                    (c & !0xFFFF_FFFF) | ((c as u32).wrapping_add(1) as u128)
                };
            }
            assert_eq!(ctr, c.to_be_bytes());
        }
    }
}

#[test]
fn aes_rejects_bad_key_length() {
    for n in [0usize, 15, 17, 31, 33, 64] {
        assert_eq!(Aes::new(&vec![0u8; n]).err(), Some(NcError::InvalidLength));
    }
}

// ---------------------------------------------------------------- SHA-2

#[test]
fn sha2_vectors() {
    let million_a = vec![b'a'; 1_000_000];
    let a3 = [0xA3u8; 200];
    let msgs: [&[u8]; 6] = [b"", b"abc", TWO_BLOCK, LONG, &a3, &million_a];
    let sha224 = [
        "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",
        "c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3",
        "5232de71f65951bcd3d6dd18b73e6f12ebb5702de4c738446222217a",
        "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67",
    ];
    let sha256 = [
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        "8edfea24cad8f0e6da7fb5ebde442300fdf913be8a3bdfce06557e34d8f4efa3",
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    ];
    let sha384 = [
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b",
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        "1607b79bac73da79748a48d9724762c0dd4fde5934eefee2a0d8da0f35ac8b7dca64c63d5ed5fdd5e7d347b074674bc7",
        "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
    ];
    let sha512 = [
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        "520b59722e8c69059942d075f63f0bf43cd470984a3765acda44afccf490ba6b728497e5031b26cd1e4ad395afefd14d2e847cf9e7712ab0b2e19b2d9f0427e1",
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
    ];
    for (i, m) in msgs.iter().enumerate() {
        assert_eq!(hex::encode(&sha2::sha224(m)), sha224[i], "sha224 #{i}");
        assert_eq!(hex::encode(&sha2::sha256(m)), sha256[i], "sha256 #{i}");
        assert_eq!(hex::encode(&sha2::sha384(m)), sha384[i], "sha384 #{i}");
        assert_eq!(hex::encode(&sha2::sha512(m)), sha512[i], "sha512 #{i}");
    }
}

/// The incremental interface gives the one-shot result for every way of splitting the input.
#[test]
fn sha2_incremental() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i * 31 + 7) as u8).collect();
    for len in [
        0usize, 1, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 300, 1000,
    ] {
        let m = &data[..len];
        for step in [1usize, 3, 63, 64, 65, 127, 128, 129, 500] {
            let (mut a, mut b, mut c, mut d) =
                (Sha224::new(), Sha256::new(), Sha384::new(), Sha512::new());
            for piece in m.chunks(step) {
                a.update(piece);
                b.update(piece);
                c.update(piece);
                d.update(piece);
            }
            assert_eq!(a.finalize(), sha2::sha224(m));
            assert_eq!(b.finalize(), sha2::sha256(m));
            assert_eq!(c.finalize(), sha2::sha384(m));
            assert_eq!(d.finalize(), sha2::sha512(m));
        }
    }
}

// ---------------------------------------------------------------- SHA-3 / SHAKE

#[test]
fn sha3_vectors() {
    let million_a = vec![b'a'; 1_000_000];
    let a3 = [0xA3u8; 200]; // the 1600-bit message of the FIPS 202 examples
    let msgs: [&[u8]; 6] = [b"", b"abc", TWO_BLOCK, LONG, &a3, &million_a];
    let h256 = [
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
        "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
        "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787",
        "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
    ];
    let h384 = [
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
        "991c665755eb3a4b6bbdfb75c78a492e8c56a22c5c4d7e429bfdbc32b9d4ad5aa04a1f076e62fea19eef51acd0657c22",
        "79407d3b5916b59c3e30b09822974791c313fb9ecc849e406f23592d04f625dc8c709b98b43b3852b337216179aa7fc7",
        "1881de2ca7e41ef95dc4732b8f5f002b189cc1e42b74168ed1732649ce1dbcdd76197a31fd55ee989f2d7050dd473e8f",
        "eee9e24d78c1855337983451df97c8ad9eedf256c6334f8e948d252d5e0e76847aa0774ddb90a842190d2c558b4b8340",
    ];
    let h512 = [
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636dee691fbe0c985302ba1b0d8dc78c086346b533b49c030d99a27daf1139d6e75e",
        "afebb2ef542e6579c50cad06d2e578f9f8dd6881d7dc824d26360feebf18a4fa73e3261122948efcfd492e74e82e2189ed0fb440d187f382270cb455f21dd185",
        "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00",
        "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87",
    ];
    for (i, m) in msgs.iter().enumerate() {
        assert_eq!(hex::encode(&keccak::sha3_256(m)), h256[i], "sha3-256 #{i}");
        assert_eq!(hex::encode(&keccak::sha3_384(m)), h384[i], "sha3-384 #{i}");
        assert_eq!(hex::encode(&keccak::sha3_512(m)), h512[i], "sha3-512 #{i}");
    }
    // incremental SHA-3, byte by byte and in odd pieces
    for step in [1usize, 7, 71, 72, 73, 135, 136, 137] {
        let (mut a, mut b) = (Sha3_256::new(), Sha3_512::new());
        for piece in a3.chunks(step) {
            a.update(piece);
            b.update(piece);
        }
        assert_eq!(hex::encode(&a.finalize()), h256[4]);
        assert_eq!(hex::encode(&b.finalize()), h512[4]);
    }
}

/// First and last 32 bytes of 512 bytes of SHAKE output (several rate blocks).
#[test]
fn shake_vectors() {
    let a3 = [0xA3u8; 200];
    let msgs: [&[u8]; 3] = [b"", &a3, b"abc"];
    let s128 = [
        (
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "43e41b45a653f2a5c4492c1add544512dda2529833462b71a41a45be97290b6f",
        ),
        (
            "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037",
            "44c9fb359fd56ac0a9a75a743cff6862f17d7259ab075216c0699511643b6439",
        ),
        (
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
            "7085901803ec6f17f0ec650a292198275211a56bf13f0bf7241268b50d3f1ec8",
        ),
    ];
    let s256 = [
        (
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
            "ab0bae316339894304e35877b0c28a9b1fd166c796b9cc258a064a8f57e27f2a",
        ),
        (
            "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d",
            "6a1a9d7846436e4dca5728b6f760eef0ca92bf0be5615e96959d767197a0beeb",
        ),
        (
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
            "9440b99d6088e20203aebafa8e9dffa94ed35ef1f41f5fdf549fbcc5a0f68298",
        ),
    ];
    for (i, m) in msgs.iter().enumerate() {
        let mut out = [0u8; 512];
        keccak::shake128(m, &mut out);
        assert_eq!(hex::encode(&out[..32]), s128[i].0, "shake128 #{i} head");
        assert_eq!(hex::encode(&out[480..]), s128[i].1, "shake128 #{i} tail");
        keccak::shake256(m, &mut out);
        assert_eq!(hex::encode(&out[..32]), s256[i].0, "shake256 #{i} head");
        assert_eq!(hex::encode(&out[480..]), s256[i].1, "shake256 #{i} tail");
    }
}

/// Splitting the input and the output in any way gives the same stream.
#[test]
fn shake_incremental() {
    let data: Vec<u8> = (0..700u32).map(|i| (i * 13 + 5) as u8).collect();
    for len in [0usize, 1, 7, 8, 9, 135, 136, 137, 167, 168, 169, 336, 700] {
        let m = &data[..len];
        let mut ref128 = [0u8; 700];
        let mut ref256 = [0u8; 700];
        keccak::shake128(m, &mut ref128);
        keccak::shake256(m, &mut ref256);
        for (in_step, out_step) in [
            (1usize, 1usize),
            (3, 7),
            (8, 136),
            (135, 137),
            (168, 168),
            (169, 500),
            (700, 700),
        ] {
            let (mut a, mut b) = (Shake128::new(), Shake256::new());
            for piece in m.chunks(in_step) {
                a.absorb(piece);
                b.absorb(piece);
            }
            a.finalize();
            b.finalize();
            b.finalize(); // idempotent
            let mut out128 = [0u8; 700];
            let mut out256 = [0u8; 700];
            for piece in out128.chunks_mut(out_step) {
                a.squeeze(piece);
            }
            for piece in out256.chunks_mut(out_step) {
                b.squeeze(piece);
            }
            assert_eq!(
                out128, ref128,
                "shake128 len {len} steps {in_step}/{out_step}"
            );
            assert_eq!(
                out256, ref256,
                "shake256 len {len} steps {in_step}/{out_step}"
            );
        }
    }
    // a cloned state continues independently
    let mut a = Shake256::new();
    a.absorb(b"abc");
    let mut b = a.clone();
    let (mut x, mut y) = ([0u8; 64], [0u8; 64]);
    a.squeeze(&mut x);
    b.squeeze(&mut y);
    assert_eq!(x, y);
}

/// Keccak-f[1600] on the all-zero state (first lanes of the well-known test vector), and
/// consistency with SHA3-256 of the empty message computed by hand from the permutation.
#[test]
fn keccak_permutation() {
    let mut s = [0u64; 25];
    keccak::keccak_f1600(&mut s);
    assert_eq!(s[0], 0xF1258F7940E1DDE7);
    assert_eq!(s[1], 0x84D5CCF933C0478A);
    assert_eq!(s[24], 0xEAF1FF7B5CECA249);

    let mut s = [0u64; 25];
    s[0] ^= 0x06;
    s[16] ^= 0x80 << 56; // last byte of the 136-byte rate
    keccak::keccak_f1600(&mut s);
    let mut digest = Vec::new();
    for lane in &s[..4] {
        digest.extend_from_slice(&lane.to_le_bytes());
    }
    assert_eq!(digest, keccak::sha3_256(b""));
}

// ---------------------------------------------------------------- CTR_DRBG

fn kat_fields(path: &str, key: &str) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let prefix = format!("{key} = ");
    text.lines()
        .filter_map(|l| l.strip_prefix(prefix.as_str()))
        .map(hex::decode)
        .collect()
}

fn master_drbg() -> NistCtrDrbg {
    // PQCgenKAT seeds its master DRBG with the bytes 0, 1, ..., 47
    let mut entropy = [0u8; 48];
    for (i, b) in entropy.iter_mut().enumerate() {
        *b = i as u8;
    }
    NistCtrDrbg::new(&entropy)
}

/// KEM response files: the seeds are consecutive 48-byte outputs of the master DRBG (see
/// `tests/test_hqc.c`). The repository keeps the first vectors of each file.
#[test]
fn ctr_drbg_reproduces_kem_kat_seeds() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/hqc/PQCkemKAT_32_hqc-1.rsp"
    );
    let seeds = kat_fields(path, "seed");
    assert!(seeds.len() >= 5, "expected at least 5 vectors in {path}");
    let mut drbg = master_drbg();
    for (i, expected) in seeds.iter().enumerate() {
        let mut seed = [0u8; 48];
        drbg.fill(&mut seed);
        assert_eq!(&seed[..], &expected[..], "seed {i}");
    }
}

/// Signature response files (PQCgenKAT_sign): for each count the master DRBG outputs the
/// 48-byte seed and then the message of 33 * (count + 1) bytes. This exercises requests of
/// several lengths that are not multiples of the block size.
#[test]
fn ctr_drbg_reproduces_sign_kat_seeds_and_messages() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/kat/mayo/PQCsignKAT_24_MAYO_1.rsp"
    );
    let seeds = kat_fields(path, "seed");
    let msgs = kat_fields(path, "msg");
    assert!(seeds.len() >= 3, "expected at least 3 vectors in {path}");
    assert_eq!(msgs.len(), seeds.len());
    let mut drbg = master_drbg();
    for i in 0..seeds.len() {
        let mut seed = [0u8; 48];
        drbg.fill(&mut seed);
        assert_eq!(&seed[..], &seeds[i][..], "seed {i}");
        assert_eq!(msgs[i].len(), 33 * (i + 1));
        let mut msg = vec![0u8; msgs[i].len()];
        drbg.fill(&mut msg);
        assert_eq!(msg, msgs[i], "msg {i}");
    }
}

// ---------------------------------------------------------------- randombytes

#[test]
fn randombytes_system_rng() {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    randombytes(&mut a).unwrap();
    randombytes(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
    randombytes(&mut []).unwrap();
}

#[test]
fn randombytes_hook() {
    // a counting hook
    let mut next = 0u8;
    set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            *b = next;
            next = next.wrapping_add(1);
        }
    })));
    let mut a = [0xFFu8; 5];
    randombytes(&mut a).unwrap();
    assert_eq!(a, [0, 1, 2, 3, 4]);
    randombytes(&mut a).unwrap();
    assert_eq!(a, [5, 6, 7, 8, 9]);

    // the hook is thread-local: another thread still gets the system RNG
    let other = std::thread::spawn(|| {
        let mut x = [0u8; 32];
        randombytes(&mut x).unwrap();
        x
    })
    .join()
    .unwrap();
    let counting: Vec<u8> = (0..32).collect();
    assert_ne!(&other[..], &counting[..]);

    // a DRBG as hook gives the DRBG stream, request by request
    let seed = [0x42u8; 48];
    nc_common::set_randombytes_nist_drbg(&seed);
    let mut reference = NistCtrDrbg::new(&seed);
    for len in [48usize, 1, 16, 33, 100] {
        let (mut x, mut y) = (vec![0u8; len], vec![0u8; len]);
        randombytes(&mut x).unwrap();
        reference.fill(&mut y);
        assert_eq!(x, y);
    }

    // removing the hook restores the system RNG
    set_randombytes_hook(None);
    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
    randombytes(&mut x).unwrap();
    reference.fill(&mut y);
    assert_ne!(x, y);
}

// ---------------------------------------------------------------- ct, hex, error

#[test]
fn ct_helpers() {
    assert!(ct::ct_eq(b"", b""));
    assert!(ct::ct_eq(b"same bytes", b"same bytes"));
    assert!(!ct::ct_eq(b"same bytes", b"same bytez"));
    assert!(!ct::ct_eq(b"Same bytes", b"same bytes"));
    assert!(!ct::ct_eq(b"short", b"longer"));
    assert_eq!(ct::ct_eq_bit(&[1, 2, 3], &[1, 2, 3]), 1);
    assert_eq!(ct::ct_eq_bit(&[1, 2, 3], &[1, 2, 0x83]), 0);

    assert_eq!(ct::ct_select_u8(0x11, 0x22, 0), 0x11);
    assert_eq!(ct::ct_select_u8(0x11, 0x22, 1), 0x22);
    assert_eq!(ct::ct_select_u32(0xDEAD_BEEF, 7, 0), 0xDEAD_BEEF);
    assert_eq!(ct::ct_select_u32(0xDEAD_BEEF, 7, 1), 7);
    assert_eq!(ct::ct_select_u64(u64::MAX, 1 << 40, 0), u64::MAX);
    assert_eq!(ct::ct_select_u64(u64::MAX, 1 << 40, 1), 1 << 40);

    assert_eq!((ct::ct_mask_u8(0), ct::ct_mask_u8(1)), (0, 0xFF));
    assert_eq!((ct::ct_mask_u32(0), ct::ct_mask_u32(1)), (0, u32::MAX));
    assert_eq!((ct::ct_mask_u64(0), ct::ct_mask_u64(1)), (0, u64::MAX));
    assert_eq!(ct::ct_is_zero_u64(0), 1);
    for x in [1u64, 2, 0x8000_0000_0000_0000, u64::MAX, 0x1_0000_0000] {
        assert_eq!(ct::ct_is_zero_u64(x), 0);
    }

    let mut dst = [1u8, 2, 3];
    ct::ct_cmov(&mut dst, &[7, 8, 9], 0);
    assert_eq!(dst, [1, 2, 3]);
    ct::ct_cmov(&mut dst, &[7, 8, 9], 1);
    assert_eq!(dst, [7, 8, 9]);

    assert_eq!(ct::value_barrier_u8(0xAB), 0xAB);
    assert_eq!(ct::value_barrier_u32(0xABCD_EF01), 0xABCD_EF01);
    assert_eq!(
        ct::value_barrier_u64(0xABCD_EF01_2345_6789),
        0xABCD_EF01_2345_6789
    );

    let mut secret = [0x5Au8; 100];
    ct::memzero(&mut secret);
    assert_eq!(secret, [0u8; 100]);
    ct::memzero(&mut []);
    let mut words = [u64::MAX; 9];
    ct::wipe(&mut words);
    assert_eq!(words, [0u64; 9]);
}

#[test]
fn hex_and_error() {
    assert_eq!(hex::encode(&[0x00, 0x1F, 0xA0, 0xFF]), "001fa0ff");
    assert_eq!(hex::encode_upper(&[0x00, 0x1F, 0xA0, 0xFF]), "001FA0FF");
    assert_eq!(hex::decode("001fA0Ff"), [0x00, 0x1F, 0xA0, 0xFF]);
    assert_eq!(hex::decode("  0a0B\r\n"), [0x0A, 0x0B]);
    assert_eq!(hex::decode(""), Vec::<u8>::new());
    assert_eq!(hex::try_decode("abc"), Err(NcError::InvalidInput));
    assert_eq!(hex::try_decode("zz"), Err(NcError::InvalidInput));
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(hex::decode(&hex::encode(&all)), all);
    assert!(std::panic::catch_unwind(|| hex::decode("0g")).is_err());

    let e: Box<dyn std::error::Error> = Box::new(NcError::VerificationFailed);
    assert_eq!(e.to_string(), "verification failed");
    assert_ne!(NcError::Rng, NcError::InvalidLength);
}

// ---------------------------------------------------------------- boundary lengths, long inputs

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + n) as u8).collect()
}

/// Every message length from 0 to 600 bytes (all padding cases of every block size and rate:
/// 55/56/64 and 111/112/128 for SHA-2, 72/104/136/168 and their multiples for Keccak). The
/// digests are chained into one SHA-256 value; the expected values were produced with CPython
/// `hashlib` (`hashlib.new(name, msg(n)).digest()` for n in 0..=600, fed to one SHA-256).
#[test]
fn hash_all_lengths_0_to_600() {
    fn chain(f: &dyn Fn(&[u8]) -> Vec<u8>) -> String {
        let mut acc = Sha256::new();
        for n in 0..=600 {
            acc.update(&f(&pattern(n)));
        }
        hex::encode(&acc.finalize())
    }
    assert_eq!(
        chain(&|m| sha2::sha224(m).to_vec()),
        "8150617ab47b4d341991cb3be822bdff26f53a428779f86eca4f496ddc2668cd"
    );
    assert_eq!(
        chain(&|m| sha2::sha256(m).to_vec()),
        "17895e40389edd27ba1f40159357d56e3b850e2d125be2a24d113968b71ceef3"
    );
    assert_eq!(
        chain(&|m| sha2::sha384(m).to_vec()),
        "cce2ed851bd5cd204388969fc4ecfd33104d7a56b249cc4a7827249493e71d6c"
    );
    assert_eq!(
        chain(&|m| sha2::sha512(m).to_vec()),
        "e81d095353ca11f5d028ea422fae11fbebf3fb69f1857a51a319fe375a463e7f"
    );
    assert_eq!(
        chain(&|m| keccak::sha3_256(m).to_vec()),
        "0e8c4b6409214129d0733c7111135038ce27a7b6b4c474ecf65f95e801603d88"
    );
    assert_eq!(
        chain(&|m| keccak::sha3_384(m).to_vec()),
        "5cccd16e765cdfac4553d7d38a03ef4d24ee43f1229f16630aafe9bc70cb9365"
    );
    assert_eq!(
        chain(&|m| keccak::sha3_512(m).to_vec()),
        "ef945d16456676b7863d272a980c2ec64407184b7d74598b73dd280ac1c18c79"
    );
    // SHAKE with an output length that also sweeps the rate boundaries: (3 n mod 400) + 1 bytes
    assert_eq!(
        chain(&|m| {
            let mut out = vec![0u8; (m.len() * 3) % 400 + 1];
            keccak::shake128(m, &mut out);
            out
        }),
        "3b396e8c00d3b6b7e78df9b7d646dcb5e067b07dc2db3eaca0e1e081d6f8708c"
    );
    assert_eq!(
        chain(&|m| {
            let mut out = vec![0u8; (m.len() * 3) % 400 + 1];
            keccak::shake256(m, &mut out);
            out
        }),
        "a66b60df60a6642aa8aecd777641bde1d9bd1a3b94915cafaa37a6680648cd38"
    );
}

/// Messages longer than 2^32 bits: the upper half of the length field of the SHA-2 padding is
/// in use (2^29 + 1 bytes: 512 MiB of zeros and one 0x01 byte), and a 64 MiB input for SHA-3.
/// Expected values from CPython `hashlib`.
#[test]
fn hash_long_messages() {
    let zeros = vec![0u8; 1 << 20];
    let (mut a, mut b) = (Sha256::new(), Sha512::new());
    for _ in 0..512 {
        a.update(&zeros);
        b.update(&zeros);
    }
    a.update(&[1]);
    b.update(&[1]);
    assert_eq!(
        hex::encode(&a.finalize()),
        "bae94e27df354fea71f36769de3a4a563d4e86a285bdec9e94b765c55a20ab95"
    );
    assert_eq!(
        hex::encode(&b.finalize()),
        "98b7c22ca8e4dc5f0f395e496f8de9afa683f22c8e0cdc461aba358c47737b8055794f291d19328e4a6d849ab15a6909527346f33cd43702d87d5f3e37194ab5"
    );
    let mut c = Sha3_256::new();
    for _ in 0..64 {
        c.update(&zeros);
    }
    assert_eq!(
        hex::encode(&c.finalize()),
        "c0d42faa6cbdfa486a2bb7334b1fba414a37a11f13adc468a33f23311229cc80"
    );
}

// ---------------------------------------------------------------- fallible RNG hook

/// A hook that fails makes `randombytes` fail (it is not replaced by the system RNG), and a
/// hook that calls back into `randombytes` gets an error instead of a panic.
#[test]
fn randombytes_try_hook() {
    use nc_common::set_randombytes_try_hook;
    let mut calls = 0u32;
    set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        calls += 1;
        if calls > 2 {
            return Err(NcError::Internal); // any error is reported as NcError::Rng
        }
        buf.fill(0xC3);
        Ok(())
    })));
    let mut a = [0u8; 9];
    assert_eq!(randombytes(&mut a), Ok(()));
    assert_eq!(a, [0xC3; 9]);
    assert_eq!(randombytes(&mut a), Ok(()));
    assert_eq!(randombytes(&mut a), Err(NcError::Rng));
    assert_eq!(randombytes(&mut a), Err(NcError::Rng));

    set_randombytes_try_hook(Some(Box::new(|buf: &mut [u8]| {
        let mut inner = [0u8; 4];
        assert_eq!(randombytes(&mut inner), Err(NcError::Rng)); // re-entrant call
        buf.fill(1);
        Ok(())
    })));
    assert_eq!(randombytes(&mut a), Ok(()));
    assert_eq!(a, [1; 9]);

    set_randombytes_try_hook(None);
    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
    randombytes(&mut x).unwrap();
    randombytes(&mut y).unwrap();
    assert_ne!(x, y);
}

// ---------------------------------------------------------------- AES Monte-Carlo

/// 2000 chained encryptions and decryptions per key size, with a fresh key in every step
/// (key ^= f(outputs)): 6000 different key schedules of AES-128/192/256. The expected final
/// blocks were produced with an independent implementation (OpenSSL through the Python
/// `cryptography` package).
#[test]
fn aes_monte_carlo_all_key_sizes() {
    let expected = [
        (
            16usize,
            "325a61c5acca7fc5b687477b0ce91422",
            "52d6bfa1891e81f5cff3841cdd612496",
        ),
        (
            24,
            "eb54756cba98c2c6d571a486af5329ec",
            "96ced9ee777289eab5728541865e8572",
        ),
        (
            32,
            "a9243d8f3bed8b797cf6ce0c9034c55d",
            "949140b30acdf36762318ab8194694f9",
        ),
    ];
    for (klen, enc, dec) in expected {
        let mut key: Vec<u8> = (0..klen).map(|i| (i * 11 + klen) as u8).collect();
        let mut e: [u8; 16] = core::array::from_fn(|i| i as u8);
        let mut d = e;
        for _ in 0..2000 {
            let aes = Aes::new(&key).unwrap();
            aes.encrypt_block(&mut e);
            aes.decrypt_block(&mut d);
            for (i, k) in key.iter_mut().enumerate() {
                *k ^= e[i % 16] ^ d[(i + 5) % 16];
            }
        }
        assert_eq!(hex::encode(&e), enc, "AES-{} encrypt", 8 * klen);
        assert_eq!(hex::encode(&d), dec, "AES-{} decrypt", 8 * klen);
    }
}

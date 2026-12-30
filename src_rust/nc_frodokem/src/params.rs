//! The parameter sets (`upstream/FrodoKEM/src/frodo{640,976,1344}.c`).

/// Number of columns of the secret matrices (PARAMS_NBAR).
pub(crate) const NBAR: usize = 8;
/// Length of seed_A in bytes (BYTES_SEED_A).
pub(crate) const SEED_A_BYTES: usize = 16;

/// How the public matrix A is generated from seed_A.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gen {
    /// AES-128 with key seed_A (the `-AES` sets).
    Aes,
    /// SHAKE128 over the row index and seed_A (the `-SHAKE` sets).
    Shake,
}

/// One parameter set of standard FrodoKEM.
pub(crate) struct Params {
    /// Dimension n (PARAMS_N).
    pub n: usize,
    /// log2 of the modulus q (PARAMS_LOGQ).
    pub logq: u32,
    /// Bits encoded per matrix entry (PARAMS_EXTRACTED_BITS).
    pub extracted_bits: u32,
    /// The CDF table of the error distribution (CDF_TABLE).
    pub cdf: &'static [u16],
    /// Shared secret length (CRYPTO_BYTES); also the length of s and of H(pk).
    pub ss: usize,
    /// SHAKE256 (976, 1344) or SHAKE128 (640) for the hash and seed functions.
    pub shake256: bool,
    /// Generator of A.
    pub gen: Gen,
}

impl Params {
    /// BYTES_MU: the encoded message.
    pub const fn mu_bytes(&self) -> usize {
        (self.extracted_bits as usize) * NBAR * NBAR / 8
    }
    /// BYTES_SALT = 2 * CRYPTO_BYTES.
    pub const fn salt_bytes(&self) -> usize {
        2 * self.ss
    }
    /// BYTES_SEED_SE = 2 * CRYPTO_BYTES.
    pub const fn seed_se_bytes(&self) -> usize {
        2 * self.ss
    }
    /// Packed n x NBAR matrix: logq * n * NBAR / 8 bytes.
    pub const fn c1_bytes(&self) -> usize {
        (self.logq as usize) * self.n * NBAR / 8
    }
    /// Packed NBAR x NBAR matrix.
    pub const fn c2_bytes(&self) -> usize {
        (self.logq as usize) * NBAR * NBAR / 8
    }
    /// CRYPTO_PUBLICKEYBYTES = seed_A || b.
    pub const fn public_key_bytes(&self) -> usize {
        SEED_A_BYTES + self.c1_bytes()
    }
    /// CRYPTO_SECRETKEYBYTES = s || pk || S || H(pk).
    pub const fn secret_key_bytes(&self) -> usize {
        self.ss + self.public_key_bytes() + 2 * self.n * NBAR + self.ss
    }
    /// CRYPTO_CIPHERTEXTBYTES = c1 || c2 || salt.
    pub const fn ciphertext_bytes(&self) -> usize {
        self.c1_bytes() + self.c2_bytes() + self.salt_bytes()
    }
}

const CDF_640: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
const CDF_976: [u16; 11] = [
    5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767,
];
const CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

macro_rules! params {
    ($name:ident, $n:literal, $logq:literal, $eb:literal, $cdf:ident, $ss:literal, $s256:literal, $gen:ident) => {
        pub(crate) const $name: Params = Params {
            n: $n,
            logq: $logq,
            extracted_bits: $eb,
            cdf: &$cdf,
            ss: $ss,
            shake256: $s256,
            gen: Gen::$gen,
        };
    };
}

params!(FRODO640_AES, 640, 15, 2, CDF_640, 16, false, Aes);
params!(FRODO640_SHAKE, 640, 15, 2, CDF_640, 16, false, Shake);
params!(FRODO976_AES, 976, 16, 3, CDF_976, 24, true, Aes);
params!(FRODO976_SHAKE, 976, 16, 3, CDF_976, 24, true, Shake);
params!(FRODO1344_AES, 1344, 16, 4, CDF_1344, 32, true, Aes);
params!(FRODO1344_SHAKE, 1344, 16, 4, CDF_1344, 32, true, Shake);

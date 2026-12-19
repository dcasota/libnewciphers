/* libnewciphers - nc_keys: key encodings (encoding layer)
 *
 * Standard serialisation of the library's public and private keys:
 *
 *   - a minimal, strict DER reader/writer (ITU-T X.690) for exactly the structures below,
 *   - SubjectPublicKeyInfo (RFC 5280 section 4.1) for public keys,
 *   - PKCS#8 PrivateKeyInfo / OneAsymmetricKey (RFC 5958) for private keys,
 *   - PEM textual encoding (RFC 7468) with the labels "PUBLIC KEY" and "PRIVATE KEY",
 *   - a stable algorithm identifier (nc_keys_alg) for every KEM and signature parameter set of
 *     the library, with name, object identifier and key lengths.
 *
 * Algorithms with a standard encoding (OIDs and key formats taken from the RFC texts):
 *   ML-KEM-512/768/1024      RFC 9935   private key: CHOICE { seed [0], expandedKey, both }
 *   ML-DSA-44/65/87          RFC 9881   private key: CHOICE { seed [0], expandedKey, both }
 *   SLH-DSA (12 sets)        RFC 9909   private key: the 4n-byte key, no further wrapping
 *   X25519                   RFC 8410   private key: CurvePrivateKey ::= OCTET STRING (32 bytes)
 *   Ed25519                  RFC 8410   private key: CurvePrivateKey ::= OCTET STRING (the
 *                                       32-byte seed of RFC 8032, the key of nc_ed25519)
 * HQC and the round-3 signature candidates (FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH,
 * SQIsign) have NO standard object identifier. This library does not invent any: the SPKI and
 * PKCS#8 functions return NC_KEYS_ERR_UNSUPPORTED for them. For these keys there is only the
 * library's own, clearly non-standard raw container (nc_keys_raw_*).
 *
 * This header is the core library libnc_keys: it treats a key as a byte string plus an
 * algorithm identifier, links nothing but nc_common and does no arithmetic. Checks that need
 * the scheme itself (seed -> expanded key, public key <-> private key) are in separate,
 * optional libraries, each linking exactly one scheme:
 *   libnc_keys_mlkem   nc_keys_mlkem_import()    (needs nc_mlkem)
 *   libnc_keys_mldsa   nc_keys_mldsa_import()    (needs nc_mldsa)
 *   libnc_keys_slhdsa  nc_keys_slhdsa_import()   (needs nc_slhdsa)
 * They are declared at the end of this header and are built only when the scheme is built.
 *
 * NOT implemented: BER (indefinite lengths, non-minimal lengths; RFC 5958 asks acceptors to
 * take BER, this decoder takes DER only), X.509 certificates, CMS, JOSE/COSE, encrypted
 * PKCS#8 (EncryptedPrivateKeyInfo, PBES2), the "ENCRYPTED PRIVATE KEY" label, X448 / Ed448,
 * HashML-DSA / HashSLH-DSA identifiers, the Ed25519ph / Ed25519ctx distinction (RFC 8410 has
 * one identifier for an Ed25519 key, whatever it is used for).
 *
 * Decoders return pointers INTO the caller's input buffer (no copy, no allocation); the
 * result is valid as long as that buffer is. The library keeps no state and never allocates.
 *
 * Secrets. Private-key bytes are never used as a branch condition, table index or address:
 * the DER code looks only at tags and lengths (public: they are fixed by the algorithm and
 * the chosen form), and the base64 code for PEM maps characters by arithmetic and masks, not
 * by table lookup. Whether an input is well formed is public. Every function that writes
 * private-key material wipes its output buffer when it fails. The CALLER owns all buffers
 * and must wipe them with nc_memzero() when done: the DER and the PEM form of a private key
 * are as secret as the key.
 *
 * Buffers must not overlap unless stated. All functions return 0 on success and a negative
 * NC_KEYS_ERR_* code on failure.
 */
#ifndef NC_KEYS_H
#define NC_KEYS_H
#include "nc_common.h"
#ifdef __cplusplus
extern "C" {
#endif

/* ---- error codes ---- */
#define NC_KEYS_ERR_ARG         (-1) /* NULL pointer or invalid argument (= NC_ERR) */
#define NC_KEYS_ERR_BUFFER      (-2) /* output buffer too small (*outlen = needed size, where given) */
#define NC_KEYS_ERR_FORMAT      (-3) /* malformed DER / PEM / raw container */
#define NC_KEYS_ERR_UNSUPPORTED (-4) /* unknown OID, or the algorithm has no standard encoding */
#define NC_KEYS_ERR_LENGTH      (-5) /* a key has the wrong length for its algorithm */
#define NC_KEYS_ERR_MISMATCH    (-6) /* consistency check failed (seed / expanded key / public key) */
#define NC_KEYS_ERR_RNG         (-7) /* nc_randombytes() failed (import functions only) */

/* ---- algorithm identifiers ----
 * The numeric values are stable: they are family * 0x100 + index and are never reused or
 * renumbered (later layers store them). 0x05xx..0x0fxx are reserved for further standardised
 * algorithms and hybrids. */
/* BEGIN GENERATED ALGORITHM IDENTIFIERS (src/keys/tools/gen_algs.py) */
typedef enum nc_keys_alg {
    NC_KEYS_ALG_NONE = 0,
    NC_KEYS_ALG_MLKEM_512 = 0x0101,  /* ML-KEM-512 */
    NC_KEYS_ALG_MLKEM_768 = 0x0102,  /* ML-KEM-768 */
    NC_KEYS_ALG_MLKEM_1024 = 0x0103,  /* ML-KEM-1024 */
    NC_KEYS_ALG_MLDSA_44 = 0x0201,  /* ML-DSA-44 */
    NC_KEYS_ALG_MLDSA_65 = 0x0202,  /* ML-DSA-65 */
    NC_KEYS_ALG_MLDSA_87 = 0x0203,  /* ML-DSA-87 */
    NC_KEYS_ALG_SLHDSA_SHA2_128S = 0x0301,  /* SLH-DSA-SHA2-128s */
    NC_KEYS_ALG_SLHDSA_SHA2_128F = 0x0302,  /* SLH-DSA-SHA2-128f */
    NC_KEYS_ALG_SLHDSA_SHA2_192S = 0x0303,  /* SLH-DSA-SHA2-192s */
    NC_KEYS_ALG_SLHDSA_SHA2_192F = 0x0304,  /* SLH-DSA-SHA2-192f */
    NC_KEYS_ALG_SLHDSA_SHA2_256S = 0x0305,  /* SLH-DSA-SHA2-256s */
    NC_KEYS_ALG_SLHDSA_SHA2_256F = 0x0306,  /* SLH-DSA-SHA2-256f */
    NC_KEYS_ALG_SLHDSA_SHAKE_128S = 0x0307,  /* SLH-DSA-SHAKE-128s */
    NC_KEYS_ALG_SLHDSA_SHAKE_128F = 0x0308,  /* SLH-DSA-SHAKE-128f */
    NC_KEYS_ALG_SLHDSA_SHAKE_192S = 0x0309,  /* SLH-DSA-SHAKE-192s */
    NC_KEYS_ALG_SLHDSA_SHAKE_192F = 0x030a,  /* SLH-DSA-SHAKE-192f */
    NC_KEYS_ALG_SLHDSA_SHAKE_256S = 0x030b,  /* SLH-DSA-SHAKE-256s */
    NC_KEYS_ALG_SLHDSA_SHAKE_256F = 0x030c,  /* SLH-DSA-SHAKE-256f */
    NC_KEYS_ALG_X25519 = 0x0401,  /* X25519 */
    NC_KEYS_ALG_ED25519 = 0x0501,  /* Ed25519 */
    NC_KEYS_ALG_HQC_1 = 0x1001,
    NC_KEYS_ALG_HQC_3 = 0x1002,
    NC_KEYS_ALG_HQC_5 = 0x1003,
    NC_KEYS_ALG_FAEST_128S = 0x1101,
    NC_KEYS_ALG_FAEST_128F = 0x1102,
    NC_KEYS_ALG_FAEST_192S = 0x1103,
    NC_KEYS_ALG_FAEST_192F = 0x1104,
    NC_KEYS_ALG_FAEST_256S = 0x1105,
    NC_KEYS_ALG_FAEST_256F = 0x1106,
    NC_KEYS_ALG_FAEST_EM_128S = 0x1107,
    NC_KEYS_ALG_FAEST_EM_128F = 0x1108,
    NC_KEYS_ALG_FAEST_EM_192S = 0x1109,
    NC_KEYS_ALG_FAEST_EM_192F = 0x110a,
    NC_KEYS_ALG_FAEST_EM_256S = 0x110b,
    NC_KEYS_ALG_FAEST_EM_256F = 0x110c,
    NC_KEYS_ALG_MAYO_MAYO_1 = 0x1201,
    NC_KEYS_ALG_MAYO_MAYO_2 = 0x1202,
    NC_KEYS_ALG_MAYO_MAYO_3 = 0x1203,
    NC_KEYS_ALG_MAYO_MAYO_5 = 0x1204,
    NC_KEYS_ALG_UOV_IP = 0x1301,
    NC_KEYS_ALG_UOV_IP_PKC = 0x1302,
    NC_KEYS_ALG_UOV_IP_PKC_SKC = 0x1303,
    NC_KEYS_ALG_UOV_IS = 0x1304,
    NC_KEYS_ALG_UOV_IS_PKC = 0x1305,
    NC_KEYS_ALG_UOV_IS_PKC_SKC = 0x1306,
    NC_KEYS_ALG_UOV_III = 0x1307,
    NC_KEYS_ALG_UOV_III_PKC = 0x1308,
    NC_KEYS_ALG_UOV_III_PKC_SKC = 0x1309,
    NC_KEYS_ALG_UOV_V = 0x130a,
    NC_KEYS_ALG_UOV_V_PKC = 0x130b,
    NC_KEYS_ALG_UOV_V_PKC_SKC = 0x130c,
    NC_KEYS_ALG_QRUOV_1Q127L3_AES = 0x1401,
    NC_KEYS_ALG_QRUOV_1Q127L3_SHAKE = 0x1402,
    NC_KEYS_ALG_QRUOV_1Q127L10_AES = 0x1403,
    NC_KEYS_ALG_QRUOV_1Q127L10_SHAKE = 0x1404,
    NC_KEYS_ALG_QRUOV_1Q31L3_AES = 0x1405,
    NC_KEYS_ALG_QRUOV_1Q31L3_SHAKE = 0x1406,
    NC_KEYS_ALG_QRUOV_1Q31L10_AES = 0x1407,
    NC_KEYS_ALG_QRUOV_1Q31L10_SHAKE = 0x1408,
    NC_KEYS_ALG_QRUOV_1Q7L10_AES = 0x1409,
    NC_KEYS_ALG_QRUOV_1Q7L10_SHAKE = 0x140a,
    NC_KEYS_ALG_QRUOV_3Q127L3_AES = 0x140b,
    NC_KEYS_ALG_QRUOV_3Q127L3_SHAKE = 0x140c,
    NC_KEYS_ALG_QRUOV_3Q127L10_AES = 0x140d,
    NC_KEYS_ALG_QRUOV_3Q127L10_SHAKE = 0x140e,
    NC_KEYS_ALG_QRUOV_3Q31L3_AES = 0x140f,
    NC_KEYS_ALG_QRUOV_3Q31L3_SHAKE = 0x1410,
    NC_KEYS_ALG_QRUOV_3Q31L10_AES = 0x1411,
    NC_KEYS_ALG_QRUOV_3Q31L10_SHAKE = 0x1412,
    NC_KEYS_ALG_QRUOV_3Q7L10_AES = 0x1413,
    NC_KEYS_ALG_QRUOV_3Q7L10_SHAKE = 0x1414,
    NC_KEYS_ALG_QRUOV_5Q127L3_AES = 0x1415,
    NC_KEYS_ALG_QRUOV_5Q127L3_SHAKE = 0x1416,
    NC_KEYS_ALG_QRUOV_5Q127L10_AES = 0x1417,
    NC_KEYS_ALG_QRUOV_5Q127L10_SHAKE = 0x1418,
    NC_KEYS_ALG_QRUOV_5Q31L3_AES = 0x1419,
    NC_KEYS_ALG_QRUOV_5Q31L3_SHAKE = 0x141a,
    NC_KEYS_ALG_QRUOV_5Q31L10_AES = 0x141b,
    NC_KEYS_ALG_QRUOV_5Q31L10_SHAKE = 0x141c,
    NC_KEYS_ALG_QRUOV_5Q7L10_AES = 0x141d,
    NC_KEYS_ALG_QRUOV_5Q7L10_SHAKE = 0x141e,
    NC_KEYS_ALG_SNOVA_I_K = 0x1501,
    NC_KEYS_ALG_SNOVA_I_B = 0x1502,
    NC_KEYS_ALG_SNOVA_I_S = 0x1503,
    NC_KEYS_ALG_SNOVA_III_K = 0x1504,
    NC_KEYS_ALG_SNOVA_III_B = 0x1505,
    NC_KEYS_ALG_SNOVA_III_S = 0x1506,
    NC_KEYS_ALG_SNOVA_V_K = 0x1507,
    NC_KEYS_ALG_SNOVA_V_B = 0x1508,
    NC_KEYS_ALG_SNOVA_V_S = 0x1509,
    NC_KEYS_ALG_MQOM_CAT1_GF16_FAST_CT = 0x1601,
    NC_KEYS_ALG_MQOM_CAT1_GF16_FAST_OT = 0x1602,
    NC_KEYS_ALG_MQOM_CAT1_GF16_SHORT_CT = 0x1603,
    NC_KEYS_ALG_MQOM_CAT1_GF16_SHORT_OT = 0x1604,
    NC_KEYS_ALG_MQOM_CAT1_GF2_SHORTER_CT = 0x1605,
    NC_KEYS_ALG_MQOM_CAT1_GF2_SHORTER_OT = 0x1606,
    NC_KEYS_ALG_MQOM_CAT3_GF16_FAST_CT = 0x1607,
    NC_KEYS_ALG_MQOM_CAT3_GF16_FAST_OT = 0x1608,
    NC_KEYS_ALG_MQOM_CAT3_GF16_SHORT_CT = 0x1609,
    NC_KEYS_ALG_MQOM_CAT3_GF16_SHORT_OT = 0x160a,
    NC_KEYS_ALG_MQOM_CAT3_GF2_SHORTER_CT = 0x160b,
    NC_KEYS_ALG_MQOM_CAT3_GF2_SHORTER_OT = 0x160c,
    NC_KEYS_ALG_MQOM_CAT5_GF16_FAST_CT = 0x160d,
    NC_KEYS_ALG_MQOM_CAT5_GF16_FAST_OT = 0x160e,
    NC_KEYS_ALG_MQOM_CAT5_GF16_SHORT_CT = 0x160f,
    NC_KEYS_ALG_MQOM_CAT5_GF16_SHORT_OT = 0x1610,
    NC_KEYS_ALG_MQOM_CAT5_GF2_SHORTER_CT = 0x1611,
    NC_KEYS_ALG_MQOM_CAT5_GF2_SHORTER_OT = 0x1612,
    NC_KEYS_ALG_SDITH_CAT1_SHORT = 0x1701,
    NC_KEYS_ALG_SDITH_CAT1_FAST = 0x1702,
    NC_KEYS_ALG_SDITH_CAT1_SHORT_CIPHERPOW = 0x1703,
    NC_KEYS_ALG_SDITH_CAT1_FAST_CIPHERPOW = 0x1704,
    NC_KEYS_ALG_SDITH_CAT3_SHORT = 0x1705,
    NC_KEYS_ALG_SDITH_CAT3_FAST = 0x1706,
    NC_KEYS_ALG_SDITH_CAT3_SHORT_CIPHERPOW = 0x1707,
    NC_KEYS_ALG_SDITH_CAT3_FAST_CIPHERPOW = 0x1708,
    NC_KEYS_ALG_SDITH_CAT5_SHORT = 0x1709,
    NC_KEYS_ALG_SDITH_CAT5_FAST = 0x170a,
    NC_KEYS_ALG_SDITH_CAT5_SHORT_CIPHERPOW = 0x170b,
    NC_KEYS_ALG_SDITH_CAT5_FAST_CIPHERPOW = 0x170c,
    NC_KEYS_ALG_SQISIGN_LVL1 = 0x1801,
    NC_KEYS_ALG_SQISIGN_LVL3 = 0x1802,
    NC_KEYS_ALG_SQISIGN_LVL5 = 0x1803
} nc_keys_alg;
#define NC_KEYS_ALG_COUNT 123 /* number of algorithms in the table */
/* END GENERATED ALGORITHM IDENTIFIERS */

#define NC_KEYS_KIND_KEM 1 /* key-encapsulation mechanism */
#define NC_KEYS_KIND_SIG 2 /* signature scheme */
#define NC_KEYS_KIND_DH  3 /* Diffie-Hellman function (X25519) */

/* How the private key is carried inside the PKCS#8 privateKey OCTET STRING. */
#define NC_KEYS_SKFMT_NONE        0 /* no standard encoding (raw container only) */
#define NC_KEYS_SKFMT_SEED_CHOICE 1 /* CHOICE { seed [0], expandedKey, both } (ML-KEM, ML-DSA) */
#define NC_KEYS_SKFMT_RAW         2 /* the key bytes themselves (SLH-DSA) */
#define NC_KEYS_SKFMT_CURVE       3 /* CurvePrivateKey: a nested OCTET STRING (X25519, Ed25519) */

typedef struct nc_keys_alg_info {
    nc_keys_alg id;
    const char *name;      /* library name = C function prefix without "nc_": "mlkem_768" */
    const char *std_name;  /* name used by the standard ("ML-KEM-768"), NULL if none */
    int kind;              /* NC_KEYS_KIND_* */
    int sk_format;         /* NC_KEYS_SKFMT_* */
    const uint8_t *oid;    /* DER content octets of the OID (without tag and length), NULL if none */
    size_t oid_len;
    const char *oid_text;  /* dotted decimal, NULL if none */
    size_t pk_len;         /* public key length (..._PUBLICKEYBYTES) */
    size_t sk_len;         /* private key length in the library's format (..._SECRETKEYBYTES);
                              for ML-KEM / ML-DSA this is the expanded key */
    size_t seed_len;       /* length of the seed form of the private key, 0 if there is none
                              (ML-KEM: 64 = d || z, ML-DSA: 32 = xi) */
} nc_keys_alg_info;

/* Table access. The pointers are to static constant data. */
const nc_keys_alg_info *nc_keys_alg_get(nc_keys_alg alg);          /* NULL if unknown */
const nc_keys_alg_info *nc_keys_alg_at(size_t index);              /* 0 .. NC_KEYS_ALG_COUNT-1, else NULL */
/* By library name ("mlkem_768") or standard name ("ML-KEM-768"), exact match. */
nc_keys_alg nc_keys_alg_from_name(const char *name);               /* NC_KEYS_ALG_NONE if unknown */
/* By OID content octets. */
nc_keys_alg nc_keys_alg_from_oid(const uint8_t *oid, size_t oid_len); /* NC_KEYS_ALG_NONE if unknown */

/* ---- DER (definite lengths, canonical encoding enforced) ----
 * Only single-octet tags (tag number <= 30) and lengths up to 2^32-1 exist here. A decoded
 * length is always checked against the remaining input before it is used. */
#define NC_KEYS_DER_BOOLEAN      0x01
#define NC_KEYS_DER_INTEGER      0x02
#define NC_KEYS_DER_BIT_STRING   0x03
#define NC_KEYS_DER_OCTET_STRING 0x04
#define NC_KEYS_DER_NULL         0x05
#define NC_KEYS_DER_OID          0x06
#define NC_KEYS_DER_SEQUENCE     0x30
#define NC_KEYS_DER_SET          0x31
#define NC_KEYS_DER_CTX(n)       (0x80 | (n)) /* context tag [n], primitive (IMPLICIT of a primitive type) */
#define NC_KEYS_DER_CTX_CONS(n)  (0xA0 | (n)) /* context tag [n], constructed */
#define NC_KEYS_DER_MAX_DEPTH    16           /* nesting bound of nc_keys_der_check_tree */

typedef struct nc_keys_der_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} nc_keys_der_reader;

void nc_keys_der_init(nc_keys_der_reader *r, const uint8_t *buf, size_t len);
/* Read the next element: tag octet, pointer to and length of its content. Rejects multi-octet
 * tags, the indefinite form, non-minimal lengths and lengths beyond the end of the input. Reads
 * only the tag and length octets, never the content. The reader does not advance on failure. */
int nc_keys_der_read(nc_keys_der_reader *r, uint8_t *tag, const uint8_t **val, size_t *vlen);
/* Same, and the tag must be `tag`. */
int nc_keys_der_expect(nc_keys_der_reader *r, uint8_t tag, const uint8_t **val, size_t *vlen);
/* 1 if the whole input was consumed, else 0. */
int nc_keys_der_at_end(const nc_keys_der_reader *r);
/* Content checks for the primitive types this library reads.
 * INTEGER: minimal two's complement, value 0 .. 2^31-1 (anything else is an error). */
int nc_keys_der_get_uint(const uint8_t *val, size_t vlen, uint32_t *out);
/* OBJECT IDENTIFIER: non-empty, every subidentifier minimal and complete. */
int nc_keys_der_check_oid(const uint8_t *val, size_t vlen);
/* BIT STRING: first content octet = number of unused bits (0..7; 0 for an empty string), unused
 * bits of the last octet zero. Returns the data octets. */
int nc_keys_der_get_bits(const uint8_t *val, size_t vlen, const uint8_t **bits, size_t *nbytes,
                         unsigned *unused);
/* Check that buf is a sequence of well-formed DER elements, descending into constructed ones
 * (iteratively; at most NC_KEYS_DER_MAX_DEPTH levels). Checks tag/length structure, the
 * primitive/constructed bit of universal types and the content rules of BOOLEAN, INTEGER,
 * BIT STRING, NULL and OBJECT IDENTIFIER. Does not check the ordering of SET OF. For PUBLIC
 * data (it looks at content octets). */
int nc_keys_der_check_tree(const uint8_t *buf, size_t len);
/* Writer: size of tag + length + content (0 if it would overflow / exceed 2^32-1) ... */
size_t nc_keys_der_tlv_len(size_t content_len);
/* ... append tag and length at out[*pos], advance *pos ... */
int nc_keys_der_put_header(uint8_t *out, size_t outcap, size_t *pos, uint8_t tag, size_t content_len);
/* ... append n octets. */
int nc_keys_der_put_bytes(uint8_t *out, size_t outcap, size_t *pos, const uint8_t *p, size_t n);

/* ---- SubjectPublicKeyInfo (RFC 5280) ----
 *   SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
 * For the algorithms of this library the AlgorithmIdentifier parameters MUST be absent
 * (RFC 9935 s.3, RFC 9881 s.2, RFC 9909 s.3, RFC 8410 s.3) and the BIT STRING holds the raw
 * public key. */
typedef struct nc_keys_spki_raw {
    const uint8_t *oid;    size_t oid_len;    /* OID content octets */
    const uint8_t *params; size_t params_len; /* complete parameters element (tag, length, content), NULL if absent */
    const uint8_t *key;    size_t key_len;    /* BIT STRING data octets */
    unsigned unused_bits;                     /* of the BIT STRING */
} nc_keys_spki_raw;

/* Structure only, any algorithm (also ones this library does not know). */
int nc_keys_spki_parse(const uint8_t *der, size_t derlen, nc_keys_spki_raw *out);
/* Encoded size for alg, 0 if alg is unknown or has no standard encoding. */
size_t nc_keys_spki_len(nc_keys_alg alg);
int nc_keys_spki_encode(nc_keys_alg alg, const uint8_t *pk, size_t pklen,
                        uint8_t *out, size_t outcap, size_t *outlen);
/* Known algorithm, absent parameters, no unused bits, exact public-key length. *pk points
 * into der. The key itself is not validated (for ML-KEM use nc_mlkem_*_check_pk). */
int nc_keys_spki_decode(const uint8_t *der, size_t derlen, nc_keys_alg *alg,
                        const uint8_t **pk, size_t *pklen);

/* ---- PKCS#8 / OneAsymmetricKey (RFC 5958) ----
 *   OneAsymmetricKey ::= SEQUENCE {
 *     version                   INTEGER { v1(0), v2(1) },
 *     privateKeyAlgorithm       AlgorithmIdentifier,
 *     privateKey                OCTET STRING,
 *     attributes            [0] IMPLICIT Attributes OPTIONAL,
 *     publicKey             [1] IMPLICIT BIT STRING OPTIONAL }   -- v2 only
 */
typedef struct nc_keys_pkcs8_raw {
    uint32_t version;                                   /* 0 or 1 */
    const uint8_t *oid;         size_t oid_len;
    const uint8_t *params;      size_t params_len;      /* complete element, NULL if absent */
    const uint8_t *private_key; size_t private_key_len; /* content of the privateKey OCTET STRING (SECRET) */
    const uint8_t *attributes;  size_t attributes_len;  /* content of [0], NULL if absent */
    const uint8_t *public_key;  size_t public_key_len;  /* data octets of [1], NULL if absent */
} nc_keys_pkcs8_raw;

/* Structure only, any algorithm. Enforces: version 0 or 1; version 1 if and only if publicKey
 * is present (RFC 5958 section 2); attributes, if present, are well-formed DER (they are not
 * interpreted); nothing after the last known field. */
int nc_keys_pkcs8_parse(const uint8_t *der, size_t derlen, nc_keys_pkcs8_raw *out);

/* Forms of a private key. */
#define NC_KEYS_FORM_SEED     1 /* seed only           (ML-KEM, ML-DSA: CHOICE seed [0]) */
#define NC_KEYS_FORM_EXPANDED 2 /* expanded key only   (ML-KEM, ML-DSA: CHOICE expandedKey) */
#define NC_KEYS_FORM_BOTH     3 /* seed and expanded   (ML-KEM, ML-DSA: CHOICE both) */
#define NC_KEYS_FORM_RAW      4 /* the algorithm has a single private-key format (SLH-DSA, X25519, Ed25519) */

/* A private key as a view onto byte strings (nothing is copied).
 *   SEED:      seed (seed_len of the algorithm);                 key = NULL
 *   EXPANDED:  key  (sk_len of the algorithm);                   seed = NULL
 *   BOTH:      seed and key
 *   RAW:       key  (sk_len);                                    seed = NULL
 * pub is the optional public key of OneAsymmetricKey v2 (NULL = absent; pk_len otherwise).
 * The encoder does not check that seed, key and pub belong together, and the decoder does
 * not either: that is the job of the nc_keys_<scheme>_import functions. */
typedef struct nc_keys_private {
    nc_keys_alg alg;
    int form;                              /* NC_KEYS_FORM_* */
    const uint8_t *seed; size_t seed_len;  /* SECRET */
    const uint8_t *key;  size_t key_len;   /* SECRET */
    const uint8_t *pub;  size_t pub_len;
    int has_attributes;                    /* decode: 1 if an attributes field was present (ignored);
                                              encode: must be 0 (attributes are never written) */
} nc_keys_private;

/* Encoded size, 0 if the key description is invalid or the algorithm has no standard encoding. */
size_t nc_keys_pkcs8_len(const nc_keys_private *key);
/* Writes version 0 without publicKey, version 1 with it. On failure out[0..outcap) is wiped. */
int nc_keys_pkcs8_encode(const nc_keys_private *key, uint8_t *out, size_t outcap, size_t *outlen);
/* Known algorithm, absent parameters, and exactly the private-key structure of the RFC for
 * that algorithm (the CHOICE alternative is selected by the tag: 0x80 seed, 0x04 expandedKey,
 * 0x30 both; all lengths exact). The pointers in *out point into der. */
int nc_keys_pkcs8_decode(const uint8_t *der, size_t derlen, nc_keys_private *out);

/* ---- PEM (RFC 7468) ---- */
#define NC_KEYS_PEM_PUBLIC  "PUBLIC KEY"   /* SubjectPublicKeyInfo */
#define NC_KEYS_PEM_PRIVATE "PRIVATE KEY"  /* unencrypted PKCS#8 / OneAsymmetricKey */
/* Labels of the library's own raw container (NOT a standard format): */
#define NC_KEYS_PEM_RAW_PUBLIC  "NEWCIPHERS RAW PUBLIC KEY"
#define NC_KEYS_PEM_RAW_PRIVATE "NEWCIPHERS RAW PRIVATE KEY"

/* Length of the PEM text for derlen octets, without the terminating NUL; 0 if the label is
 * invalid (RFC 7468 label grammar, at most 64 characters) or the size overflows. */
size_t nc_keys_pem_len(const char *label, size_t derlen);
/* Upper bound for the number of octets a PEM text of pemlen characters decodes to. */
size_t nc_keys_pem_decoded_max(size_t pemlen);
/* Writes the strict form of RFC 7468 (64-character lines, LF line ends, final LF) followed by
 * a NUL: outcap must be at least nc_keys_pem_len() + 1. *outlen (may be NULL) excludes the NUL.
 * Constant time in the content of der. On failure out[0..outcap) is wiped. */
int nc_keys_pem_encode(const char *label, const uint8_t *der, size_t derlen,
                       char *out, size_t outcap, size_t *outlen);
/* Decodes exactly one PEM block with exactly this label. Accepted: white space (SP, HT, CR, LF)
 * before the BEGIN line and after the END line, any line length and any of CRLF / LF / CR in
 * the body, white space between base64 characters. Rejected: any other text outside the block
 * (explanatory text, a second block), headers, characters outside the base64 alphabet, missing
 * or misplaced padding, non-zero unused bits in the last group, empty content.
 * Constant time in the base64 characters: only their class (alphabet / white space / padding /
 * other), i.e. the layout of the text, influences control flow. On failure out[0..outcap) is
 * wiped. */
int nc_keys_pem_decode(const char *label, const char *pem, size_t pemlen,
                       uint8_t *out, size_t outcap, size_t *outlen);

/* ---- raw container (NOT a standard; for algorithms without one, usable for all) ----
 *   "NCRK" | version 0x01 | type (0x01 public, 0x02 private) | algorithm id (2 octets, big endian)
 *          | key length (4 octets, big endian) | key
 * Private keys of ML-KEM / ML-DSA may be the expanded key (sk_len) or the seed (seed_len); the
 * length tells which. PEM labels: NC_KEYS_PEM_RAW_PUBLIC / NC_KEYS_PEM_RAW_PRIVATE. Other
 * software does not read this format. */
#define NC_KEYS_RAW_HEADERBYTES 12
size_t nc_keys_raw_len(size_t keylen); /* 0 on overflow */
int nc_keys_raw_encode(nc_keys_alg alg, int is_private, const uint8_t *key, size_t keylen,
                       uint8_t *out, size_t outcap, size_t *outlen);
int nc_keys_raw_decode(const uint8_t *in, size_t inlen, nc_keys_alg *alg, int *is_private,
                       const uint8_t **key, size_t *keylen);

/* ---- optional per-scheme import checks (separate libraries, see the top of this file) ----
 * Each takes a decoded private key of its scheme, checks everything that can be checked and
 * writes the public key (pk_len octets) and the private key in the library's format (sk_len
 * octets); pk and/or sk may be NULL. On failure both outputs are wiped.
 *
 * nc_keys_mlkem_import (RFC 9935 section 8, FIPS 203 section 7.3):
 *   seed      -> ML-KEM.KeyGen_internal(d, z)
 *   both      -> the same, and the result must be bytewise equal (constant-time comparison) to
 *                expandedKey, else NC_KEYS_ERR_MISMATCH
 *   expanded  -> the FIPS 203 hash check H(ek) (nc_mlkem_*_check_sk), then a pairwise
 *                consistency test (encapsulate to the embedded ek, decapsulate, compare; this
 *                draws 32 random bytes: NC_KEYS_ERR_RNG if the RNG fails)
 *   publicKey present -> must equal the derived / embedded encapsulation key
 * nc_keys_mldsa_import (RFC 9881 section 8.2):
 *   seed      -> ML-DSA.KeyGen_internal(xi)
 *   both      -> the same, bytewise equal to expandedKey
 *   expanded  -> nc_mldsa_*_pk_from_sk: range of s1/s2, t0 and tr recomputed and compared
 *   publicKey present -> must equal the derived public key
 * nc_keys_slhdsa_import (FIPS 205; RFC 9909 defines no check):
 *   recomputes PK.root from SK.seed and PK.seed (a full key generation: slow for the "s"
 *   sets) and compares it with the stored one; publicKey, if present, must equal
 *   PK.seed || PK.root. */
int nc_keys_mlkem_import(const nc_keys_private *key, uint8_t *pk, uint8_t *sk);
int nc_keys_mldsa_import(const nc_keys_private *key, uint8_t *pk, uint8_t *sk);
int nc_keys_slhdsa_import(const nc_keys_private *key, uint8_t *pk, uint8_t *sk);

/* ==========================================================================================
 * Key management layer: library libnc_keys_envelope (links nc_keys, nc_hpke, nc_aead, nc_kdf,
 * nc_hash). The encoding core above does not depend on it. See src/keys/README.md, part 2.
 *
 * 1. Envelope encryption of keys with a versioned, self-describing wrapped-key container.
 * 2. Key hierarchy: purpose-bound subkeys from a master key with HKDF.
 * 3. Re-wrap: move a wrapped key to a new key-encryption key or recipient.
 *
 * The container is A FORMAT OF THIS LIBRARY; no independent implementation reads it. Public-key
 * wrapping uses HPKE (nc_hpke.h): the suites with ML-KEM or a hybrid KEM follow
 * Internet-Drafts (draft-ietf-hpke-pq) and are PROVISIONAL - a later version of the drafts may
 * make containers written today unreadable. Only the DHKEM suites are final (RFC 9180), and
 * those are not post-quantum. Symmetric wrapping (AES-256-KWP, SP 800-38F) is final.
 *
 * Container, format version 1 (integers big endian):
 *    0  4  magic "NCWK"
 *    4  1  format version = 1
 *    5  1  method: NC_KEYS_WRAP_KWP, NC_KEYS_WRAP_HPKE_BASE, NC_KEYS_WRAP_HPKE_PSK
 *    6  2  HPKE KEM id      (0 for KWP)
 *    8  2  HPKE KDF id      (0 for KWP)
 *   10  2  HPKE AEAD id     (0 for KWP)
 *   12  2  nc_keys_alg of the wrapped key (0 for an opaque key)
 *   14  1  key form: NC_KEYS_KEYFORM_OPAQUE, _PKCS8, _RAW
 *   15  1  reserved = 0
 *   16  1  length of key_id  (0..255)
 *   17  1  length of kek_id  (0..255)
 *   18  2  length of enc     (Nenc of the KEM; 0 for KWP)
 *   20  4  length of ct
 *   24     key_id | kek_id | enc | ct
 * header = octets 0 .. 24 + len(key_id) + len(kek_id). The header is public and is
 * authenticated in both methods:
 *   HPKE  info = header and aad = header (enc is bound by the KEM itself).
 *   KWP   AES-KWP has no associated data. The KWP plaintext is SHA-384(header) || key, wrapped
 *         with plain AES-256-KWP under the KEK itself; after unwrapping, the first 48 octets
 *         are compared in constant time with the hash of the header that was received. So any
 *         change of the header is detected with certainty (collision resistance of SHA-384),
 *         and a modified ciphertext must pass the KWP integrity check AND reproduce a 384-bit
 *         value. KWP is deterministic: the same key, header and KEK give the same container.
 * An HPKE Base container proves nothing about who made it: anybody can wrap a key to a public
 * key. Use the PSK mode, the KWP method, or sign the container if the origin matters.
 *
 * Secret: the wrapped key, the KEK, HPKE private keys, the PSK, the master key and derived
 * keys. Public: the whole container, all identifiers and lengths, the accept / reject
 * verdict. Unwrapping verifies before anything is released; on every failure the output
 * buffers are wiped. */
#define NC_KEYS_ERR_AUTH (-8) /* authentication failed: wrong key, or the container was modified,
                                 or its method does not fit the keys that were supplied */

#define NC_KEYS_WRAP_VERSION        1
#define NC_KEYS_WRAP_FIXEDBYTES     24                /* fixed part of the header */
#define NC_KEYS_WRAP_BINDBYTES      48                /* SHA-384(header) inside a KWP container */
#define NC_KEYS_WRAP_KEKBYTES       32                /* AES-256 */
#define NC_KEYS_WRAP_MAX_KEYBYTES   ((size_t)1 << 24) /* largest key a container carries */
#define NC_KEYS_WRAP_MAX_IDBYTES    255
#define NC_KEYS_PEM_WRAPPED "NEWCIPHERS WRAPPED KEY"  /* PEM label of a container (NOT a standard) */

#define NC_KEYS_WRAP_KWP       1 /* AES-256-KWP under a 256-bit key-encryption key */
#define NC_KEYS_WRAP_HPKE_BASE 2 /* HPKE Base mode to a KEM public key */
#define NC_KEYS_WRAP_HPKE_PSK  3 /* HPKE PSK mode: public key and a pre-shared key */

#define NC_KEYS_KEYFORM_OPAQUE 0 /* any octets (a symmetric key); nc_keys_alg = NC_KEYS_ALG_NONE */
#define NC_KEYS_KEYFORM_PKCS8  1 /* OneAsymmetricKey DER of nc_keys_pkcs8_encode */
#define NC_KEYS_KEYFORM_RAW    2 /* raw container of nc_keys_raw_encode holding a private key */

/* An HPKE ciphersuite (the identifiers of nc_hpke.h / RFC 9180). */
typedef struct nc_keys_suite {
    uint16_t kem, kdf, aead;
} nc_keys_suite;
/* Named suites. For keys that must stay secret for a long time and where both sides can hold
 * a shared 256-bit key, prefer the KWP method (NC_KEYS_WRAP_KWP) over every suite below: it is
 * the only wrapping method here that is both a final standard and quantum-safe.
 *
 * Strongest hybrid: MLKEM1024-P384 (0x0051) + HKDF-SHA384 + AES-256-GCM. Secure if either
 * ML-KEM-1024 (FIPS 203, security category 5) or ECDH over P-384 holds; 256-bit AEAD.
 * PROVISIONAL: the KEM follows Internet-Drafts (see nc_hpke.h for the pinned revisions); the
 * container records the suite identifiers but NOT the draft revision. */
#define NC_KEYS_SUITE_MLKEM1024_P384   {0x0051, 0x0002, 0x0002}
/* Hybrid MLKEM768-X25519 (X-Wing, 0x647a) + HKDF-SHA384 + AES-256-GCM. Secure if either
 * ML-KEM-768 or X25519 holds. PROVISIONAL. The default of earlier revisions of this library. */
#define NC_KEYS_SUITE_XWING            {0x647a, 0x0002, 0x0002}
/* Pure post-quantum: ML-KEM-1024 (0x0042) + HKDF-SHA384 + AES-256-GCM. PROVISIONAL. */
#define NC_KEYS_SUITE_MLKEM1024        {0x0042, 0x0002, 0x0002}
/* The default: the strongest suite above, at present NC_KEYS_SUITE_MLKEM1024_P384. "Default"
 * may name another suite in a later revision; a stored configuration that must not move with
 * it names its suite explicitly. Earlier revisions used NC_KEYS_SUITE_XWING here: containers
 * written then still unwrap (the suite is stored and authenticated in the header), but a
 * caller that wraps with the default to an X-Wing recipient key now gets NC_KEYS_ERR_ARG (the
 * public key has the wrong length) and has to name NC_KEYS_SUITE_XWING. */
#define NC_KEYS_SUITE_DEFAULT          {0x0051, 0x0002, 0x0002}
/* Final standards only (RFC 9180), NOT post-quantum: DHKEM(P-384) + HKDF-SHA384 + AES-256-GCM
 * and DHKEM(X25519) + HKDF-SHA256 + AES-256-GCM. */
#define NC_KEYS_SUITE_CLASSICAL_P384   {0x0011, 0x0002, 0x0002}
#define NC_KEYS_SUITE_CLASSICAL_X25519 {0x0020, 0x0001, 0x0002}
/* Any suite of nc_hpke with a real AEAD is accepted; the container records it. */

/* Where a key is wrapped to. */
typedef struct nc_keys_wrap_to {
    int method;                                 /* NC_KEYS_WRAP_* */
    const uint8_t *kek;                         /* KWP: NC_KEYS_WRAP_KEKBYTES octets (SECRET) */
    nc_keys_suite suite;                        /* HPKE */
    const uint8_t *pk;     size_t pk_len;       /* HPKE: recipient public key, format of nc_hpke */
    const uint8_t *psk;    size_t psk_len;      /* HPKE PSK: >= 32 octets of full entropy (SECRET) */
    const uint8_t *psk_id; size_t psk_id_len;   /* HPKE PSK: its name (not stored in the container) */
    const uint8_t *kek_id; size_t kek_id_len;   /* optional name of the KEK / recipient key (stored) */
} nc_keys_wrap_to;

/* The secrets for unwrapping. Set kek for a KWP container; sk for an HPKE container, and psk
 * and psk_id in addition for the PSK mode. Leave everything else NULL / 0: a container whose
 * method does not fit what is set here is rejected with NC_KEYS_ERR_AUTH (so a recipient that
 * expects PSK containers cannot be given a Base container). */
typedef struct nc_keys_unwrap_with {
    const uint8_t *kek;                         /* NC_KEYS_WRAP_KEKBYTES octets */
    const uint8_t *sk;     size_t sk_len;       /* HPKE private key (ML-KEM: the 64-byte seed
                                                   d || z; hybrid KEMs: the 32-byte seed) */
    const uint8_t *psk;    size_t psk_len;
    const uint8_t *psk_id; size_t psk_id_len;
} nc_keys_unwrap_with;

/* What is wrapped. */
typedef struct nc_keys_wrap_meta {
    nc_keys_alg key_alg;                        /* NC_KEYS_ALG_NONE for NC_KEYS_KEYFORM_OPAQUE */
    int key_form;                               /* NC_KEYS_KEYFORM_* */
    const uint8_t *key_id; size_t key_id_len;   /* optional name of the wrapped key (stored) */
} nc_keys_wrap_meta;

/* A parsed container; the pointers point into the input. NOTHING in it is authenticated until
 * nc_keys_unwrap has succeeded on the same octets. */
typedef struct nc_keys_wrapped_info {
    int version, method;
    nc_keys_suite suite;                        /* zero for KWP */
    unsigned key_alg;                           /* nc_keys_alg number, 0 = opaque */
    int key_form;
    const uint8_t *key_id; size_t key_id_len;
    const uint8_t *kek_id; size_t kek_id_len;
    const uint8_t *enc;    size_t enc_len;
    const uint8_t *ct;     size_t ct_len;
    size_t header_len;                          /* the authenticated prefix */
    size_t key_cap;                             /* buffer nc_keys_unwrap needs for the key
                                                   (the key itself may be up to 55 octets shorter) */
} nc_keys_wrapped_info;

/* Strict parser for untrusted input: structure only, no secrets needed. Rejects unknown
 * versions, methods, suites and algorithms (NC_KEYS_ERR_UNSUPPORTED), inconsistent fields,
 * truncated input and trailing data (NC_KEYS_ERR_FORMAT). */
int nc_keys_wrapped_parse(const uint8_t *in, size_t inlen, nc_keys_wrapped_info *info);

/* Size of the container for a key of keylen octets; 0 if the arguments are invalid. */
size_t nc_keys_wrapped_len(const nc_keys_wrap_to *to, size_t key_id_len, size_t keylen);

/* Wrap key (1 .. NC_KEYS_WRAP_MAX_KEYBYTES octets). The octets must be what meta says: for
 * _PKCS8 a OneAsymmetricKey of meta->key_alg, for _RAW a raw container with a private key of
 * meta->key_alg (checked on tags and lengths only). out needs nc_keys_wrapped_len() octets and
 * must not overlap key. HPKE draws its randomness with one call of nc_randombytes()
 * (NC_KEYS_ERR_RNG). On failure out[0..outcap) is wiped. */
int nc_keys_wrap(const nc_keys_wrap_to *to, const nc_keys_wrap_meta *meta,
                 const uint8_t *key, size_t keylen,
                 uint8_t *out, size_t outcap, size_t *outlen);

/* Unwrap. key needs info->key_cap octets (NC_KEYS_ERR_BUFFER, with *keylen = that size, if
 * keycap is smaller); *keylen receives the real length. info may be NULL. Returns
 * NC_KEYS_ERR_AUTH if the key is wrong or any octet of the container was changed, and
 * NC_KEYS_ERR_FORMAT if the authenticated octets are not what the header says they are. On
 * every failure key[0..keycap) is wiped and nothing is released. key must not overlap in. */
int nc_keys_unwrap(const nc_keys_unwrap_with *with, const uint8_t *in, size_t inlen,
                   uint8_t *key, size_t keycap, size_t *keylen, nc_keys_wrapped_info *info);

/* Re-wrap (rotation): unwrap `in` with `with` and wrap the key again for `to`, without handing
 * the key to the caller. Algorithm, form and key_id are taken over unchanged; kek_id is the
 * one of `to`. Nothing else changes and nothing is counted or bumped. out is also the working
 * buffer: it needs nc_keys_rewrap_bufsize() octets (about twice the container); the key lives
 * only inside it and is wiped before the function returns, whatever the outcome. On failure
 * out[0..outcap) is wiped. out must not overlap in. */
size_t nc_keys_rewrap_bufsize(const nc_keys_wrap_to *to, const uint8_t *in, size_t inlen);
int nc_keys_rewrap(const nc_keys_unwrap_with *with, const nc_keys_wrap_to *to,
                   const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t outcap, size_t *outlen);

/* Plain AES-256-KWP (NIST SP 800-38F, RFC 5649) without container and without any bound
 * metadata: the interoperable primitive (PKCS#11 CKM_AES_KEY_WRAP_KWP, OpenSSL
 * "aes-256-wrap-pad"). key: 1 .. NC_KEYS_WRAP_MAX_KEYBYTES octets; out receives
 * 8 * ceil(keylen / 8) + 8 octets. unwrap: key needs ctlen - 8 octets. */
int nc_keys_kwp_wrap(const uint8_t kek[NC_KEYS_WRAP_KEKBYTES], const uint8_t *key, size_t keylen,
                     uint8_t *out, size_t outcap, size_t *outlen);
int nc_keys_kwp_unwrap(const uint8_t kek[NC_KEYS_WRAP_KEKBYTES], const uint8_t *ct, size_t ctlen,
                       uint8_t *key, size_t keycap, size_t *keylen);

/* ---- key hierarchy ----
 * nc_keys_derive: subkey = HKDF-Hash(salt = none, IKM = master, info, L = outlen)  (RFC 5869;
 * the HMAC option of the two-step key derivation of NIST SP 800-56C Rev. 2) with
 *   info = len(label) (1) | "newciphers key hierarchy" | version 1 (1) | len(purpose) (2) |
 *          purpose | len(key_id) (2) | key_id | epoch (8) | outlen (4)       (big endian)
 * Every variable field is length-prefixed: different (purpose, key_id, epoch, outlen) never
 * give the same info, and a shorter subkey is not a prefix of a longer one.
 *   hash     NC_KEYS_DERIVE_SHA256 / _SHA384 / _SHA512 (the nc_hash identifiers); 0 = SHA-384
 *   master   32 .. 1024 octets of FULL ENTROPY (a random key, the output of a KEM or of another
 *            derive call). This is NOT a password hash: never pass a password or a PIN.
 *   purpose  1 .. 255 octets, what the subkey is for ("aead-key", "kek", ...)
 *   key_id   0 .. 255 octets, which key of that purpose (tenant, device, file, ...)
 *   epoch    generation number, for rotation without changing the names
 *   outlen   1 .. 255 * HashLen octets
 * On failure out[0..outlen) is wiped. out must not overlap the inputs. */
#define NC_KEYS_DERIVE_SHA256 2
#define NC_KEYS_DERIVE_SHA384 3
#define NC_KEYS_DERIVE_SHA512 4
#define NC_KEYS_DERIVE_MIN_MASTERBYTES 32
#define NC_KEYS_DERIVE_MAX_MASTERBYTES 1024
#define NC_KEYS_DERIVE_MAX_PURPOSEBYTES 255
#define NC_KEYS_DERIVE_MAX_KEYIDBYTES 255
#define NC_KEYS_DERIVE_MAX_INFOBYTES (1 + 24 + 1 + 2 + 255 + 2 + 255 + 8 + 4)
int nc_keys_derive(int hash, const uint8_t *master, size_t masterlen,
                   const uint8_t *purpose, size_t purposelen,
                   const uint8_t *key_id, size_t key_idlen, uint64_t epoch,
                   uint8_t *out, size_t outlen);
/* The info octets on their own (public; for documentation, tests and for running the HKDF
 * step inside a device that holds the master key). info needs NC_KEYS_DERIVE_MAX_INFOBYTES. */
int nc_keys_derive_info(const uint8_t *purpose, size_t purposelen,
                        const uint8_t *key_id, size_t key_idlen, uint64_t epoch, size_t outlen,
                        uint8_t *info, size_t infocap, size_t *infolen);

#ifdef __cplusplus
}
#endif
#endif

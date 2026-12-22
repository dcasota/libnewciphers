"""Hand-written rules for the binding generator (``gen_bindings.py``).

The generator derives almost everything from the prototypes in ``include/nc_<scheme>.h``:

* ``const uint8_t *x`` followed by ``size_t xlen``     -> input of any length, length passed along
* ``uint8_t *x`` followed by ``size_t *xlen``          -> output, capacity from a rule, length returned
* ``uint8_t *x`` followed by ``size_t xlen``           -> output whose length the caller chooses
* ``uint8_t x[N]`` / ``const uint8_t x[N]``            -> output / input of exactly N bytes
* for a function of a parameter set (``nc_<scheme>_<ps>_<method>``): the buffers named in
  ``PS_SIZES`` have the size ``NC_<SCHEME>_<PS>_<suffix>``

Everything a prototype cannot say (how long is ``coins``? how large must ``c`` be?) is stated
here. A buffer parameter without a rule STOPS the generator: no function is ever bound without a
known length for every buffer. That is the property that keeps Python-supplied lengths from
overflowing a C buffer, so when a new C function appears, add a rule; do not add a default.

Size expressions:
    123                          a number
    "NC_SOME_MACRO"              an integer macro of the header (its value is read from the
                                 compiled library at load time, not from the header text)
    "@SUFFIX"                    NC_<SCHEME>_<PS>_SUFFIX of the function's parameter set
    ("len", "param")             length of an input buffer
    ("arg", "param")             value of a size_t input argument
    ("add", a, b), ("sub", a, b), ("mul", a, b), ("div", a, b)      (div rounds down)
    ("sub0", a, b)               a - b, or 0 where that would be negative. With "sub" an input
                                 that is too short is refused by the binding (NcError); with
                                 "sub0" the C function is called with an empty output buffer and
                                 reports the short input with its own error code
    ("lookup", "nc_fn", arg)     the size that the library function ``nc_fn`` (one integer
                                 argument, returns size_t) gives for ``arg``: the name of an
                                 integer parameter, or ("field", "struct param", "field.path")
    ("lookup", "nc_fn", arg, "field")   the same for a function that returns a row of a constant
                                 table: that size_t field of the row (0 if there is no row)

A looked-up size is exactly what the header promises ("writes nc_hash_digest_len(id) bytes");
for an identifier the library does not know it is 0, the buffer is then empty and the C function
reports the error itself.

Parameter rules:
    ("fix", size)                input of exactly ``size`` bytes
    ("opt", size)                the same, or None (passed as NULL)
    ("nullable",)                input of any length, or None (passed as NULL with length 0)
    ("cap", size)                output buffer of ``size`` bytes
    ("lenof", "param")           this size_t carries the length of input ``param``
    ("count", "param", unit)     this size_t carries len(param) / unit (must divide exactly)
    ("max", size)                this size_t input must be <= size (checked before the call)
    ("num",)                     this size_t is a plain number (the argument of a size function)
    ("val",)                     this uint8_t* receives ONE value, it is not a buffer
    ("outptr", "lenparam")       this const uint8_t** is set to a place inside an input buffer of
                                 the same call; ``lenparam`` (a size_t*) receives its length.
                                 Without a rule the length is the parameter ``<name>len``.
    ("cursor", "out")            this size_t* is the write position in output ``out``
    ("pin", "struct", "field")   the function stores this input pointer in ``field`` of the
                                 structure parameter: the buffer must live as long as it does

Shapes that need no rule: ``uint8_t *x, size_t xcap, size_t *xlen`` is an output whose capacity
the caller chooses and the C function is told (it cannot overflow: the binding allocates what it
announces); ``const char *x`` without a length is NUL-terminated text; a pointer to one int,
unsigned or enum is a value result.
"""

# Buffer sizes of parameter-set functions, by parameter name.
PS_SIZES = {
    "pk": "@PUBLICKEYBYTES",
    "sk": "@SECRETKEYBYTES",
    "ct": "@CIPHERTEXTBYTES",
    "ss": "@BYTES",
    "sig": "@BYTES",
}

# (scheme, regular expression matched against the whole name after "nc_<scheme>_", rules)
RULES = [
    # ML-KEM: derandomized entry points
    ("mlkem", r".*_keypair_derand", {"coins": ("fix", "NC_MLKEM_KEYPAIR_SEEDBYTES")}),
    ("mlkem", r".*_encaps_derand", {"m": ("fix", "NC_MLKEM_ENCAPS_SEEDBYTES")}),

    # SLH-DSA: n-byte seeds; addrnd may be NULL (deterministic variant)
    ("slhdsa", r".*_keypair_internal",
     {"sk_seed": ("fix", "@N"), "sk_prf": ("fix", "@N"), "pk_seed": ("fix", "@N")}),
    ("slhdsa", r".*_sign_internal", {"addrnd": ("opt", "@N")}),

    # Ascon
    ("ascon", r"aead128_encrypt", {
        "c": ("cap", ("add", ("len", "m"), "NC_ASCON_AEAD128_TAGBYTES")),
        "npub": ("fix", "NC_ASCON_AEAD128_NONCEBYTES"),
        "k": ("fix", "NC_ASCON_AEAD128_KEYBYTES"),
    }),
    ("ascon", r"aead128_decrypt", {
        "m": ("cap", ("sub", ("len", "c"), "NC_ASCON_AEAD128_TAGBYTES")),
        "npub": ("fix", "NC_ASCON_AEAD128_NONCEBYTES"),
        "k": ("fix", "NC_ASCON_AEAD128_KEYBYTES"),
    }),

    # Ascon options: key of 16 or 32 bytes (klen, validated in C), tag truncated to taglen bytes
    ("ascon", r"aead128_encrypt_ex", {
        "c": ("cap", ("add", ("len", "m"), ("arg", "taglen"))),
        "npub": ("fix", "NC_ASCON_AEAD128_NONCEBYTES"),
        "taglen": ("max", "NC_ASCON_AEAD128_TAGBYTES"),
    }),
    ("ascon", r"aead128_decrypt_ex", {
        "m": ("cap", ("sub", ("len", "c"), ("arg", "taglen"))),
        "npub": ("fix", "NC_ASCON_AEAD128_NONCEBYTES"),
        "taglen": ("max", "NC_ASCON_AEAD128_TAGBYTES"),
    }),

    # Accordion: fixed key size per mode, length-preserving
    ("accordion", r"hctr2_aes128_(en|de)crypt", {"key": ("fix", "NC_ACCORDION_HCTR2_AES128_KEYBYTES")}),
    ("accordion", r"hctr2_aes192_(en|de)crypt", {"key": ("fix", "NC_ACCORDION_HCTR2_AES192_KEYBYTES")}),
    ("accordion", r"hctr2_aes256_(en|de)crypt", {"key": ("fix", "NC_ACCORDION_HCTR2_AES256_KEYBYTES")}),
    ("accordion", r"chctr2_aes128_(en|de)crypt", {"key": ("fix", "NC_ACCORDION_CHCTR2_AES128_KEYBYTES")}),
    ("accordion", r"chctr2_aes256_(en|de)crypt", {"key": ("fix", "NC_ACCORDION_CHCTR2_AES256_KEYBYTES")}),
    ("accordion", r"hctr2_r256_(en|de)crypt", {"key": ("fix", "NC_ACCORDION_HCTR2_R256_KEYBYTES")}),
    ("accordion", r".*_(en|de)crypt", {"len": ("lenof", "in"), "out": ("cap", ("len", "in"))}),

    # wGCM: key / nonce / aad / tag carry their own lengths (the C code validates them)
    ("wgcm", r"encrypt(_profile)?", {
        "len": ("lenof", "pt"),
        "ct": ("cap", ("len", "pt")),
        "tag": ("cap", ("arg", "taglen")),
        "taglen": ("max", "NC_WGCM_MAXTAGBYTES"),
    }),
    ("wgcm", r"decrypt(_profile)?", {"len": ("lenof", "ct"), "pt": ("cap", ("len", "ct"))}),
    ("wgcm", r"hash", {"nblocks": ("count", "blocks", "NC_WGCM_BLOCKBYTES")}),

    # Hash: the generic functions write nc_hash_digest_len(id) bytes (nc_hash.h)
    ("hash", r"digest", {"out": ("cap", ("lookup", "nc_hash_digest_len", "id"))}),
    ("hash", r"final", {"out": ("cap", ("lookup", "nc_hash_digest_len", ("field", "ctx", "id")))}),

    # HMAC / HKDF: tag and PRK are nc_hash_digest_len(id) bytes; HKDF output <= 255 * HashLen
    ("kdf", r"hmac", {"tag": ("cap", ("lookup", "nc_hash_digest_len", "id"))}),
    ("kdf", r"hmac_final", {"tag": ("cap", ("lookup", "nc_hash_digest_len", ("field", "ctx", "inner.id")))}),
    ("kdf", r"hkdf_extract", {"prk": ("cap", ("lookup", "nc_hash_digest_len", "id"))}),
    ("kdf", r"hkdf(_expand)?", {"okmlen": ("max", ("mul", "NC_KDF_HKDF_MAX_BLOCKS", "NC_HASH_MAX_BYTES"))}),

    # AEAD (nc_aead.h): ciphertext as long as the plaintext, tag separate or appended
    ("aead", r"aes_gcm_encrypt(_iv)?", {
        "len": ("lenof", "pt"),
        "ct": ("cap", ("len", "pt")),
        "tag": ("cap", ("arg", "taglen")),
        "taglen": ("max", "NC_AEAD_AES_GCM_TAGBYTES"),
    }),
    ("aead", r"aes_gcm_decrypt(_iv)?", {"len": ("lenof", "ct"), "pt": ("cap", ("len", "ct"))}),
    ("aead", r"aes_gcm_seal", {
        "len": ("lenof", "pt"), "out": ("cap", ("add", ("len", "pt"), "NC_AEAD_AES_GCM_TAGBYTES"))}),
    ("aead", r"aes_gcm_open", {"pt": ("cap", ("sub", ("len", "in"), "NC_AEAD_AES_GCM_TAGBYTES"))}),
    ("aead", r"chacha20_poly1305_encrypt", {"len": ("lenof", "pt"), "ct": ("cap", ("len", "pt"))}),
    ("aead", r"chacha20_poly1305_decrypt", {"len": ("lenof", "ct"), "pt": ("cap", ("len", "ct"))}),
    ("aead", r"chacha20_poly1305_seal", {
        "len": ("lenof", "pt"),
        "out": ("cap", ("add", ("len", "pt"), "NC_AEAD_CHACHA20_POLY1305_TAGBYTES"))}),
    ("aead", r"chacha20_poly1305_open", {
        "pt": ("cap", ("sub", ("len", "in"), "NC_AEAD_CHACHA20_POLY1305_TAGBYTES"))}),
    ("aead", r"chacha20_xor", {"len": ("lenof", "in"), "out": ("cap", ("len", "in"))}),
    ("aead", r"poly1305", {"len": ("lenof", "msg")}),
    ("aead", r"aes_kw_wrap", {"ct": ("cap", ("add", ("len", "pt"), "NC_AEAD_AES_KW_OVERHEAD"))}),
    ("aead", r"aes_kw_unwrap", {"pt": ("cap", ("sub", ("len", "ct"), "NC_AEAD_AES_KW_OVERHEAD"))}),
    # NC_AEAD_AES_KWP_CTBYTES(n) = ((n + 7) / 8) * 8 + 8; unwrap: room for ctlen - 8 bytes
    ("aead", r"aes_kwp_wrap", {
        "ct": ("cap", ("add", ("mul", ("div", ("add", ("len", "pt"), 7), 8), 8), "NC_AEAD_AES_KW_OVERHEAD"))}),
    ("aead", r"aes_kwp_unwrap", {"pt": ("cap", ("sub", ("len", "ct"), "NC_AEAD_AES_KW_OVERHEAD"))}),

    # TLS hybrid groups: the key shares are named after their TLS role (nc_hybrid.h)
    ("hybrid", r"\w+mlkem\d+_keypair(_derand)?", {"client_share": ("cap", "@PUBLICKEYBYTES")}),
    ("hybrid", r"\w+mlkem\d+_keypair_derand", {"coins": ("fix", "@KEYPAIR_SEEDBYTES")}),
    ("hybrid", r"\w+mlkem\d+_encaps(_derand)?", {
        "server_share": ("cap", "@CIPHERTEXTBYTES"), "client_share": ("fix", "@PUBLICKEYBYTES")}),
    ("hybrid", r"\w+mlkem\d+_encaps_derand", {"coins": ("fix", "@ENCAPS_SEEDBYTES")}),
    ("hybrid", r"\w+mlkem\d+_decaps", {"server_share": ("fix", "@CIPHERTEXTBYTES")}),

    # HPKE: Npk, Nsk, Nenc, Nsecret of the KEM (nc_hpke.h: "pk receives Npk bytes" ...);
    # a ciphertext is the plaintext plus the 16-byte tag
    ("hpke", r"generate_key_pair|derive_key_pair", {
        "pk": ("cap", ("lookup", "nc_hpke_kem_npk", "kem")), "sk": ("cap", ("lookup", "nc_hpke_kem_nsk", "kem"))}),
    ("hpke", r"public_from_private|deserialize_public_key", {"pk": ("cap", ("lookup", "nc_hpke_kem_npk", "kem"))}),
    ("hpke", r"deserialize_private_key", {"sk": ("cap", ("lookup", "nc_hpke_kem_nsk", "kem"))}),
    ("hpke", r"setup_sender(_derand)?", {
        "enc": ("cap", ("lookup", "nc_hpke_kem_nenc", ("field", "suite", "kem")))}),
    # "skS / pkS: the sender's key in the Auth modes, otherwise NULL, 0"
    ("hpke", r"setup_sender(_derand)?|kem_encap_derand", {"skS": ("nullable",)}),
    ("hpke", r"setup_receiver|kem_decap", {"pkS": ("nullable",)}),
    ("hpke", r"context_seal", {"ct": ("cap", ("add", ("len", "pt"), "NC_HPKE_NT"))}),
    ("hpke", r"context_open", {"pt": ("cap", ("sub0", ("len", "ct"), "NC_HPKE_NT"))}),
    ("hpke", r"context_export", {"outlen": ("max", "NC_HPKE_ONESTAGE_MAX_INPUT")}),
    ("hpke", r"seal(_psk|_auth|_auth_psk)?", {
        "enc": ("cap", ("lookup", "nc_hpke_kem_nenc", ("field", "suite", "kem"))),
        "ct": ("cap", ("add", ("len", "pt"), "NC_HPKE_NT"))}),
    ("hpke", r"open(_psk|_auth|_auth_psk)?", {"pt": ("cap", ("sub0", ("len", "ct"), "NC_HPKE_NT"))}),
    ("hpke", r"kem_encap_derand", {
        "shared_secret": ("cap", ("lookup", "nc_hpke_kem_nsecret", "kem")),
        "enc": ("cap", ("lookup", "nc_hpke_kem_nenc", "kem"))}),
    ("hpke", r"kem_decap", {"shared_secret": ("cap", ("lookup", "nc_hpke_kem_nsecret", "kem"))}),

    # Key encodings (nc_keys.h)
    ("keys", r"alg_at", {"index": ("num",)}),
    ("keys", r"alg_from_oid", {"oid_len": ("lenof", "oid")}),
    ("keys", r"der_init", {"buf": ("pin", "r", "buf"), "len": ("lenof", "buf")}),
    ("keys", r"der_read", {"tag": ("val",), "val": ("outptr", "vlen")}),
    ("keys", r"der_expect", {"val": ("outptr", "vlen")}),
    ("keys", r"der_get_uint|der_check_oid", {"vlen": ("lenof", "val")}),
    ("keys", r"der_get_bits", {"vlen": ("lenof", "val"), "bits": ("outptr", "nbytes")}),
    ("keys", r"der_check_tree", {"len": ("lenof", "buf")}),
    ("keys", r"der_tlv_len", {"content_len": ("num",)}),
    ("keys", r"der_put_header", {"pos": ("cursor", "out"), "content_len": ("num",)}),
    ("keys", r"der_put_bytes", {"pos": ("cursor", "out"), "n": ("lenof", "p")}),
    ("keys", r"pem_len", {"derlen": ("num",)}),
    ("keys", r"pem_decoded_max", {"pemlen": ("num",)}),
    ("keys", r"raw_len", {"keylen": ("num",)}),
    ("keys", r"wrapped_len", {"key_id_len": ("num",), "keylen": ("num",)}),
    # "writes the public key (pk_len octets) and the private key (sk_len octets)" of the
    # algorithm of the key: the lengths are those of its row in the algorithm table
    ("keys", r"(mlkem|mldsa|slhdsa)_import", {
        "pk": ("cap", ("lookup", "nc_keys_alg_get", ("field", "key", "alg"), "pk_len")),
        "sk": ("cap", ("lookup", "nc_keys_alg_get", ("field", "key", "alg"), "sk_len"))}),
    ("keys", r"derive", {"outlen": ("max", ("mul", "NC_KDF_HKDF_MAX_BLOCKS", "NC_HASH_MAX_BYTES"))}),
    ("keys", r"derive_info", {"outlen": ("num",)}),
]

# What the pointer fields of the public structures mean. A pointer field without an entry
# stops the generator.
#   ("buf", "len_field")     bytes with their length in another field. In a structure that the
#                            caller fills: an input buffer. In one that the library fills: a
#                            place inside an input buffer of the same call (never library memory).
#   ("fix", size)            input of exactly ``size`` bytes (no length field)
#   ("cstr",)                NUL-terminated constant text of a table row, or NULL
#   ("static", "len_field")  constant bytes of a table row with their length, or NULL
STRUCT_POINTERS = {
    "nc_keys_alg_info": {"name": ("cstr",), "std_name": ("cstr",), "oid": ("static", "oid_len"),
                         "oid_text": ("cstr",)},
    "nc_keys_der_reader": {"buf": ("buf", "len")},
    "nc_keys_spki_raw": {"oid": ("buf", "oid_len"), "params": ("buf", "params_len"), "key": ("buf", "key_len")},
    "nc_keys_pkcs8_raw": {"oid": ("buf", "oid_len"), "params": ("buf", "params_len"),
                          "private_key": ("buf", "private_key_len"), "attributes": ("buf", "attributes_len"),
                          "public_key": ("buf", "public_key_len")},
    "nc_keys_private": {"seed": ("buf", "seed_len"), "key": ("buf", "key_len"), "pub": ("buf", "pub_len")},
    "nc_keys_wrap_to": {"kek": ("fix", "NC_KEYS_WRAP_KEKBYTES"), "pk": ("buf", "pk_len"),
                        "psk": ("buf", "psk_len"), "psk_id": ("buf", "psk_id_len"),
                        "kek_id": ("buf", "kek_id_len")},
    "nc_keys_unwrap_with": {"kek": ("fix", "NC_KEYS_WRAP_KEKBYTES"), "sk": ("buf", "sk_len"),
                            "psk": ("buf", "psk_len"), "psk_id": ("buf", "psk_id_len")},
    "nc_keys_wrap_meta": {"key_id": ("buf", "key_id_len")},
    "nc_keys_wrapped_info": {"key_id": ("buf", "key_id_len"), "kek_id": ("buf", "kek_id_len"),
                             "enc": ("buf", "enc_len"), "ct": ("buf", "ct_len")},
}

# How the int return value is reported. Matched against the method name (the part after the
# parameter set, or the whole name for functions without one); first match wins.
#   "bool"   0 -> True, anything else -> False   (verification, validity checks)
#   "raise"  0 -> outputs, anything else -> NcError
RESULT_POLICY = [
    (r"(.*_)?verify(_.*)?", "bool"),
    (r"check_.*", "bool"),
    (r"validate_.*", "bool"),
    (r".*", "raise"),
]

# Functions that return int but not an error code: (scheme, regular expression matched against
# the whole name after "nc_<scheme>_", policy).
#   "flag"   the int is a yes/no answer: 0 -> False, anything else -> True
RESULT_VALUES = [
    ("hpke", r"kem_has_auth|kdf_is_one_stage|suite_is_supported|suite_is_provisional", "flag"),
    ("keys", r"der_at_end", "flag"),
]

# Macros that are not integers (text, structure initialisers): they cannot go into the table of
# integer constants. A new non-integer macro that is not listed here fails the C build.
SKIP_MACROS = {
    "NC_KEYS_PEM_PUBLIC", "NC_KEYS_PEM_PRIVATE", "NC_KEYS_PEM_RAW_PUBLIC", "NC_KEYS_PEM_RAW_PRIVATE",
    "NC_KEYS_PEM_WRAPPED",
    "NC_KEYS_SUITE_DEFAULT", "NC_KEYS_SUITE_MLKEM1024_P384", "NC_KEYS_SUITE_XWING",
    "NC_KEYS_SUITE_MLKEM1024", "NC_KEYS_SUITE_CLASSICAL_P384", "NC_KEYS_SUITE_CLASSICAL_X25519",
}

# Functions of nc_common.h: bound by hand in newciphers/_native/_lib.py, not through the table
# of scheme functions.
COMMON_FUNCTIONS = ("nc_randombytes", "nc_randombytes_set_hook", "nc_memzero", "nc_cpu_features")

# Arm DIT (src/common/nc_dit.h): every public function of a scheme header gets an entry wrapper
# that sets PSTATE.DIT. The functions of nc_common.h do not, each for the reason given here.
# gen_bindings.py refuses to run if this table and COMMON_FUNCTIONS name different functions,
# so a new function of nc_common.h needs a decision.
# A wrapper is compiled into the library that DEFINES its function. That is the target of
# EXPORT_TARGETS, except for the functions of src/keys/nc_keys_envelope.c and
# nc_keys_hierarchy.c, which are declared in nc_keys.h and live in nc_keys_envelope (a library
# of its own, so that nc_keys depends on nc_common alone). A function of those two files that
# is missing here gets its wrapper in nc_keys, and a program that links nc_keys without
# nc_keys_envelope then fails to link: tests/test_keys.c is such a program.
DIT_TARGETS = (
    (r"nc_keys_(kwp_wrap|kwp_unwrap|wrap|unwrap|rewrap|rewrap_bufsize|wrapped_len|wrapped_parse|derive|derive_info)",
     "nc_keys_envelope"),
)

DIT_NOT_WRAPPED = {
    "nc_cpu_features": "reports CPU features; handles no secret, and the wrappers themselves ask this module",
    "nc_randombytes_set_hook": "stores a function pointer; handles no secret",
    "nc_randombytes": "asks the operating system for random bytes (a system call) or calls the hook; "
                      "no secret-dependent computation of this library. It is called inside wrapped "
                      "functions, where DIT is already set",
    "nc_memzero": "writes zeros over a buffer of public length; its time does not depend on the old "
                  "content. It is called inside wrapped functions, where DIT is already set",
}

# The export list of the shared library (src/common/nc_exports.txt) names, for every public
# function, the CMake target that must be part of the build for the function to exist: nc_common
# for the functions of nc_common.h, nc_<scheme> for those of nc_<scheme>.h, and the targets
# below for functions that live in a library of their own. The import checks of src/keys are
# built only when their scheme is (src/keys/CMakeLists.txt); a build with -DNC_ONLY or
# -DNC_EXCLUDE leaves the function out of the export list when the target does not exist.
# A wrong entry here cannot hide a function in a full build: every target exists there.
EXPORT_TARGETS = (
    (r"nc_keys_(mlkem|mldsa|slhdsa)_import", r"nc_keys_\1"),
)

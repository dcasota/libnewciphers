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
    ("add", a, b), ("sub", a, b)

Parameter rules:
    ("fix", size)                input of exactly ``size`` bytes
    ("opt", size)                the same, or None (passed as NULL)
    ("cap", size)                output buffer of ``size`` bytes
    ("lenof", "param")           this size_t carries the length of input ``param``
    ("count", "param", unit)     this size_t carries len(param) / unit (must divide exactly)
    ("max", size)                this size_t input must be <= size (checked before the call)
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
]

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

# Integer macros that are not plain numbers for the constants table (none at present).
SKIP_MACROS = set()

# Functions of nc_common.h: bound by hand in newciphers/_native/_lib.py, not through the table
# of scheme functions.
COMMON_FUNCTIONS = ("nc_randombytes", "nc_randombytes_set_hook", "nc_memzero")

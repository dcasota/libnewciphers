"""LMS and HSS signature VERIFICATION (RFC 8554, NIST SP 800-208).

Port of ``src/lms`` (C API: ``include/nc_lms.h``). Verification only: there is no key
generation and no signing, on purpose. LMS is stateful; a signer must never use a one-time
key twice, also after a crash or a restore from a backup, which a software library cannot
guarantee (SP 800-208 Section 8.1 requires the signer in a hardware module). Verification needs
only public data.

- ``lms_verify(sig, msg, pk) -> bool``      one LMS signature (RFC 8554 Section 5.4.2) under an
  LMS public key (u32 LMS type || u32 LM-OTS type || I || T[1])
- ``lms_hss_verify(sig, msg, pk) -> bool``  an HSS signature (Section 6.3) under an HSS public
  key (u32 L || LMS public key)

All 20 LMS and 16 LM-OTS parameter sets of RFC 8554 and SP 800-208 (SHA-256, SHA-256/192,
SHAKE256/256, SHAKE256/192). Parsing is strict: unknown typecodes, wrong or extra bytes,
types of the signature that differ from those of the key, mixed hash functions and HSS levels
outside 1..8 give ``False``. An argument that is not bytes raises ``NcError``. The inputs are
public, so this code need not be constant-time; by default the calls run in the C library like
every operation of the package (``newciphers.backend``).
"""

from .core import (
    BYTES,
    HSS_BYTES,
    HSS_MAX_LEVELS,
    HSS_PUBKEY_MAXBYTES,
    LMOTS_TYPES,
    LMS_TYPES,
    PUBKEY_MAXBYTES,
    lms_hss_verify,
    lms_verify,
)

__all__ = [
    "BYTES",
    "PUBKEY_MAXBYTES",
    "HSS_BYTES",
    "HSS_PUBKEY_MAXBYTES",
    "HSS_MAX_LEVELS",
    "LMS_TYPES",
    "LMOTS_TYPES",
    "lms_verify",
    "lms_hss_verify",
]

# Route the public operations of this package through the selected backend: the C library by
# default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)

"""ML-KEM (FIPS 203), pure Python port of ``../src/mlkem`` (API of ``include/nc_mlkem.h``).

One object per parameter set: ``mlkem_512``, ``mlkem_768``, ``mlkem_1024``. Each offers

- ``keypair() -> (pk, sk)``                  ML-KEM.KeyGen (64 random bytes d || z)
- ``keypair_derand(coins) -> (pk, sk)``      ML-KEM.KeyGen_internal, coins = d || z (testing only)
- ``encaps(pk) -> (ct, ss)``                 ML-KEM.Encaps (32 random bytes m)
- ``encaps_derand(pk, m) -> (ct, ss)``       ML-KEM.Encaps_internal (testing only)
- ``decaps(ct, sk) -> ss``                   ML-KEM.Decaps (implicit rejection)
- ``check_pk(pk) -> bool``, ``check_sk(sk) -> bool``   the FIPS 203 section 7.2 / 7.3 input checks
- ``PUBLICKEYBYTES``, ``SECRETKEYBYTES``, ``CIPHERTEXTBYTES``, ``BYTES``

Not constant-time: for study, testing and interoperability only.
"""

from .mlkem import (
    ENCAPS_SEEDBYTES,
    KEYPAIR_SEEDBYTES,
    MLKEM,
    mlkem_512,
    mlkem_768,
    mlkem_1024,
)

__all__ = [
    "MLKEM",
    "mlkem_512",
    "mlkem_768",
    "mlkem_1024",
    "KEYPAIR_SEEDBYTES",
    "ENCAPS_SEEDBYTES",
]

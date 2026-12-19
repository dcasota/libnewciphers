"""Error type of newciphers.keys."""

from ..common import NcError


class KeysError(NcError):
    """Failure of an encoding or decoding function. ``code`` says why:

    - ``"format"``       malformed DER / PEM / raw container        (C: NC_KEYS_ERR_FORMAT)
    - ``"unsupported"``  unknown OID, or no standard encoding       (C: NC_KEYS_ERR_UNSUPPORTED)
    - ``"length"``       a key has the wrong length for its algorithm (C: NC_KEYS_ERR_LENGTH)
    - ``"mismatch"``     a consistency check failed                 (C: NC_KEYS_ERR_MISMATCH)
    - ``"arg"``          invalid argument                           (C: NC_KEYS_ERR_ARG)
    - ``"auth"``         wrong key or modified wrapped-key container (C: NC_KEYS_ERR_AUTH)
    - ``"rng"``          the random number generator failed         (C: NC_KEYS_ERR_RNG)
    """

    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code

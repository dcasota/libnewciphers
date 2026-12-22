"""FAEST (VOLE-in-the-head signatures from AES), a pure-Python port of ``src/faest``.

The C library wraps the FAEST round-3 reference implementation (specification
v3.0).  One object per parameter set, named like the C functions
(``nc_faest_128s_keypair`` -> ``faest_128s.keypair``)::

    from newciphers.faest import faest_128f
    pk, sk = faest_128f.keypair()
    sig = faest_128f.sign(b"message", sk)
    assert faest_128f.verify(sig, b"message", pk)

Parameter sets: ``faest_128s``, ``faest_128f``, ``faest_192s``, ``faest_192f``,
``faest_256s``, ``faest_256f`` and the Even-Mansour variants ``faest_em_128s``,
``faest_em_128f``, ``faest_em_192s``, ``faest_em_192f``, ``faest_em_256s``,
``faest_em_256f``.  Signatures are detached and have a fixed length.

Pure Python cannot be made constant-time.  This port is for study, testing and
interoperability, not for protecting secrets.
"""

import hmac

from ..common import NcError, randombytes
from . import _core, _owf
from ._params import PARAMS

__all__ = ["FaestParameterSet", "PARAMETER_SETS"] + ["faest_" + n for n in PARAMS]


def _as_bytes(value, what):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NcError("faest: %s must be bytes" % what)
    return bytes(value)


class FaestParameterSet:
    """One FAEST parameter set: ``keypair``, ``sign``, ``sign_with_randomness``, ``verify``,
    ``validate_keypair`` and the size constants."""

    def __init__(self, params):
        self._p = params
        self.name = "faest_" + params.name
        self.PUBLICKEYBYTES = params.pk_size
        self.SECRETKEYBYTES = params.sk_size
        self.BYTES = params.sig_size

    def __repr__(self):
        return "<FAEST parameter set %s>" % self.name

    def keypair(self):
        """Return ``(pk, sk)``.

        ``pk = owf_input || owf_output`` and ``sk = owf_input || owf_key``.  Random bytes
        come from ``newciphers.common.randombytes``: first the OWF key (drawn again while
        its two lowest bits are both 1), then the OWF input.  An RNG failure raises
        ``NcError`` and no key material is returned.
        """
        p = self._p
        while True:
            key = randombytes(p.lb)
            if (key[0] & 3) != 3:
                break
        owf_input = randombytes(p.owf_in)
        return owf_input + _owf.owf(p, key, owf_input), owf_input + key

    def sign_with_randomness(self, msg, sk, rho):
        """Sign with caller-supplied randomness ``rho`` (deterministic for fixed inputs)."""
        p = self._p
        msg = _as_bytes(msg, "the message")
        sk = _as_bytes(sk, "the secret key")
        rho = _as_bytes(rho, "rho")
        if len(sk) != p.sk_size:
            raise NcError("%s: the secret key must be %d bytes" % (self.name, p.sk_size))
        owf_input, key = sk[:p.owf_in], sk[p.owf_in:]
        # A key that breaks the key-generation rule is outside the domain of the scheme: the
        # signature would not verify.  The C library refuses it since faest-ref 3.1.0.
        if (key[0] & 3) == 3:
            raise NcError("%s: the secret key breaks the key-generation rule" % self.name)
        owf_output = _owf.owf(p, key, owf_input)
        witness = _owf.extend_witness(p, key, owf_input)
        return _core.sign(p, msg, key, owf_input, owf_output, witness, rho)

    def sign(self, msg, sk):
        """Return the detached signature (``BYTES`` long) of ``msg``.

        Draws ``lambda/8`` random bytes; an RNG failure raises ``NcError``.
        """
        msg = _as_bytes(msg, "the message")
        sk = _as_bytes(sk, "the secret key")
        if len(sk) != self._p.sk_size:
            raise NcError("%s: the secret key must be %d bytes" % (self.name, self._p.sk_size))
        return self.sign_with_randomness(msg, sk, randombytes(self._p.lb))

    def verify(self, sig, msg, pk):
        """Return ``True`` if ``sig`` is a valid signature of ``msg`` under ``pk``.

        A signature of the wrong length is invalid (``False``), as in the C library;
        a public key of the wrong length raises ``NcError``.
        """
        p = self._p
        sig = _as_bytes(sig, "the signature")
        msg = _as_bytes(msg, "the message")
        pk = _as_bytes(pk, "the public key")
        if len(pk) != p.pk_size:
            raise NcError("%s: the public key must be %d bytes" % (self.name, p.pk_size))
        if len(sig) != p.sig_size:
            return False
        return _core.verify(p, msg, sig, pk[:p.owf_in], pk[p.owf_in:])


    def validate_keypair(self, pk, sk):
        """Return ``True`` if ``sk`` is well formed and ``pk`` belongs to it.

        Checks the key-generation rule (the two lowest bits of the first OWF key byte are
        not both 1) and recomputes the public key from the secret key, like
        ``faest_<ps>_validate_keypair`` of the reference code (``nc_faest_<ps>_validate_keypair``
        in C).  Use it for keys that come from storage or from another party: ``sign`` only
        refuses a key that breaks the key-generation rule, it does not check that the public
        key belongs to the secret key.  Keys of the wrong length are invalid (``False``); a
        non-bytes argument raises ``NcError``.
        """
        p = self._p
        pk = _as_bytes(pk, "the public key")
        sk = _as_bytes(sk, "the secret key")
        if len(pk) != p.pk_size or len(sk) != p.sk_size:
            return False
        owf_input, key = sk[:p.owf_in], sk[p.owf_in:]
        if (key[0] & 3) == 3:
            return False
        return hmac.compare_digest(owf_input + _owf.owf(p, key, owf_input), pk)


PARAMETER_SETS = {"faest_" + n: FaestParameterSet(p) for n, p in PARAMS.items()}

faest_128s = PARAMETER_SETS["faest_128s"]
faest_128f = PARAMETER_SETS["faest_128f"]
faest_192s = PARAMETER_SETS["faest_192s"]
faest_192f = PARAMETER_SETS["faest_192f"]
faest_256s = PARAMETER_SETS["faest_256s"]
faest_256f = PARAMETER_SETS["faest_256f"]
faest_em_128s = PARAMETER_SETS["faest_em_128s"]
faest_em_128f = PARAMETER_SETS["faest_em_128f"]
faest_em_192s = PARAMETER_SETS["faest_em_192s"]
faest_em_192f = PARAMETER_SETS["faest_em_192f"]
faest_em_256s = PARAMETER_SETS["faest_em_256s"]
faest_em_256f = PARAMETER_SETS["faest_em_256f"]

# Route the public operations of this package through the selected backend: the constant-time
# C library by default, this pure-Python code only when it is asked for (see newciphers.backend).
from .. import backend as _backend  # noqa: E402

_backend.wire(__name__)

"""UOV signatures (the six parameter sets of ``include/nc_uov.h``), pure Python.

    from newciphers.uov import uov_ip
    pk, sk = uov_ip.keypair()
    sig = uov_ip.sign(b"message", sk)
    assert uov_ip.verify(sig, b"message", pk)

Names follow the C suffixes: ``ip``, ``ip_pkc``, ``ip_pkc_skc``, ``is``, ``is_pkc``,
``is_pkc_skc``.  Because ``is`` is a Python keyword every set is exported with a ``uov_``
prefix (``uov_ip`` ... ``uov_is_pkc_skc``); the bare names are available as well
(``ip``, ``ip_pkc``, ..., and ``is_`` for ``is``), and ``PARAMETER_SETS`` maps the exact C
suffix to the object.
"""

from ._uov import Uov

uov_ip = Uov("uov-Ip", 256, 119, 45, "classic")
uov_ip_pkc = Uov("uov-Ip-pkc", 256, 119, 45, "pkc")
uov_ip_pkc_skc = Uov("uov-Ip-pkc-skc", 256, 119, 45, "pkc_skc")
uov_is = Uov("uov-Is", 16, 160, 64, "classic")
uov_is_pkc = Uov("uov-Is-pkc", 16, 160, 64, "pkc")
uov_is_pkc_skc = Uov("uov-Is-pkc-skc", 16, 160, 64, "pkc_skc")

ip, ip_pkc, ip_pkc_skc = uov_ip, uov_ip_pkc, uov_ip_pkc_skc
is_, is_pkc, is_pkc_skc = uov_is, uov_is_pkc, uov_is_pkc_skc

PARAMETER_SETS = {
    "ip": uov_ip, "ip_pkc": uov_ip_pkc, "ip_pkc_skc": uov_ip_pkc_skc,
    "is": uov_is, "is_pkc": uov_is_pkc, "is_pkc_skc": uov_is_pkc_skc,
}
globals()["is"] = uov_is     # reachable as getattr(newciphers.uov, "is")

__all__ = ["Uov", "PARAMETER_SETS",
           "uov_ip", "uov_ip_pkc", "uov_ip_pkc_skc", "uov_is", "uov_is_pkc", "uov_is_pkc_skc",
           "ip", "ip_pkc", "ip_pkc_skc", "is_", "is_pkc", "is_pkc_skc"]

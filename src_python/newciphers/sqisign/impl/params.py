"""Constants of the parameter set this instance of the implementation is bound to
(see ``_loader.py``): everything from ``precomp/lvl<N>.py`` is re-exported here."""
import importlib

from . import LEVEL

_c = importlib.import_module("newciphers.sqisign.precomp.lvl%d" % LEVEL)
globals().update({k: v for k, v in vars(_c).items() if not k.startswith("_")})

RADIX = 64
NUM_BITS_LIMB = 64
IBZ_MAX_BITS = IBZ_NLIMBS * NUM_BITS_LIMB  # noqa: F821  (full width of a C ibz_t)

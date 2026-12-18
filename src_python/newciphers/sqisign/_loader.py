"""Per-level instantiation of the SQIsign implementation.

The C library compiles the same sources once per parameter set.  The Python port does the
same thing: the modules in ``impl/`` are imported three times, as the packages
``newciphers.sqisign._lvl1``, ``._lvl3`` and ``._lvl5``.  Each of these synthetic packages has
``impl/`` as its ``__path__`` and carries ``LEVEL``; ``impl/params.py`` then pulls the constants
of that level, and every other module does ``from .params import ...`` and sees them as plain
module globals (fast, and the code reads like the C).
"""
import importlib
import os
import sys
import types

_IMPL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "impl")


def level_package(level):
    """Returns the (lazily created) package ``newciphers.sqisign._lvl<level>``."""
    if level not in (1, 3, 5):
        raise ValueError("SQIsign level must be 1, 3 or 5")
    name = "%s._lvl%d" % (__package__, level)
    pkg = sys.modules.get(name)
    if pkg is None:
        pkg = types.ModuleType(name)
        pkg.__path__ = [_IMPL_DIR]
        pkg.__package__ = name
        pkg.LEVEL = level
        sys.modules[name] = pkg
    return pkg


def load(level, module):
    """Imports ``impl/<module>.py`` instantiated for the given level."""
    return importlib.import_module("%s.%s" % (level_package(level).__name__, module))

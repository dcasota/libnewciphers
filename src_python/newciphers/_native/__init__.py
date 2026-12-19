"""Native backend of ``newciphers``: a ``ctypes`` binding of the libnewciphers C library.

Not a public API; use ``newciphers.backend``. Modules:

- ``_spec``     GENERATED from ``include/nc_*.h`` by ``src_python/native/gen_bindings.py``
- ``_lib``      finds, loads and verifies the shared library ``newciphers_native``
- ``_ffi``      the one place where Python values become C arguments (length checks, wiping)
- ``_rng``      keeps the C library's RNG override in step with ``set_randombytes_hook``
- ``_schemes``  maps the C functions onto the public Python API of each scheme package
- ``lib/``      where ``build.py --install`` puts the shared library (never committed)
"""

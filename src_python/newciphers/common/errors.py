"""The exception type shared by all schemes."""


class NcError(Exception):
    """Failure reported by the library: bad input, wrong length, failed verification,
    failed AEAD tag check or RNG error (the Python counterpart of the C code ``NC_ERR``)."""

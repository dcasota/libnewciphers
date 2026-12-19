#!/usr/bin/env python3
"""dudect-style timing comparison through the Python API: pure backend against native backend.

Method (the one of ``tests/ct/dudect.c``, moved up to the Python level): two classes of secret
inputs, measured in random order,

    class 0: one fixed secret (held in 16 separate copies)
    class 1: a secret drawn from a pool of 16 random ones

Before each measurement the chosen secret is copied into ONE working buffer (untimed), so both
classes use the same objects and addresses and only the VALUE of the secret differs. Welch's t-test
compares the two timing distributions, on all samples and on the samples below several percentile
cut-offs (which removes scheduler noise). As in dudect, |t| > 10 is read as strong evidence of a
timing difference that depends on the secret, |t| < 4.5 as "nothing detected with this many
samples". A small |t| is never a proof of constant time, and on a loaded machine a large |t| can
be noise: repeat before concluding.

Targets:
    mlkem_768.decaps/control one key, one ciphertext, nothing differs between the classes: shows
                             what the harness itself adds
    mlkem_768.decaps/secret  one key and one ciphertext; class 1 replaces only the secret vector s
                             of the key by random valid values (public part of the key unchanged)
    mlkem_768.decaps/path    one key; class 0 a valid ciphertext, class 1 the same with one bit
                             flipped (implicit rejection; both paths must take the same time)
    mldsa_44.sign            fixed message, hedged signing, class 1 = other key pairs. Two public
                             effects add variance or a small real difference here: the rejection
                             loop (its iteration count depends on the per-signature randomness)
                             and the expansion of the public matrix from rho, which differs from
                             key to key. A large |t| on this target needs the C-level tools of
                             docs/CT_EVIDENCE.md to interpret; a small one is merely reassuring.

Do not compare keys with different PUBLIC parts and call the result a leak: the first version of
this script did that for ML-KEM (16 foreign key pairs) and measured the rejection sampling of the
public matrix A (|t| up to 53 on the native backend, about 2 microseconds).

    python native/ct_timing.py --backend native --samples 20000
    python native/ct_timing.py --backend pure --samples 600
"""

import argparse
import math
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

POOL = 16


def _copies(value):
    """POOL separate objects with the same content: the fixed class copies from as many different
    source objects as the random class does (a single source object stays cache-hot and made the
    fixed class about 80 ns faster in the first version of the ML-KEM targets)."""
    return [bytes(bytearray(value)) for _ in range(POOL)]


def welch(a, b):
    na, nb = len(a), len(b)
    if na < 2 or nb < 2:
        return 0.0
    ma, mb = sum(a) / na, sum(b) / nb
    va = sum((x - ma) ** 2 for x in a) / (na - 1)
    vb = sum((x - mb) ** 2 for x in b) / (nb - 1)
    d = math.sqrt(va / na + vb / nb)
    return (ma - mb) / d if d else 0.0


def analyse(samples):
    """samples: list of (class, nanoseconds). Returns rows (label, n0, n1, mean0, mean1, t)."""
    rows = []
    ordered = sorted(t for _, t in samples)
    for label, q in (("all samples", 1.0), ("below p99", 0.99), ("below p90", 0.90), ("below p50", 0.50)):
        cut = ordered[min(len(ordered) - 1, int(q * len(ordered)))] if q < 1.0 else ordered[-1]
        a = [t for c, t in samples if c == 0 and t <= cut]
        b = [t for c, t in samples if c == 1 and t <= cut]
        if a and b:
            rows.append((label, len(a), len(b), sum(a) / len(a), sum(b) / len(b), welch(a, b)))
    return rows


def measure(prepare, operation, samples, warmup):
    rnd = random.Random(0xD0DEC7)
    out = []
    clock = time.perf_counter_ns
    for i in range(warmup + samples):
        cls = rnd.getrandbits(1)
        prepare(rnd.randrange(POOL) + (POOL if cls else 0))
        t0 = clock()
        operation()
        t1 = clock()
        if i >= warmup:
            out.append((cls, t1 - t0))
    return out


def _random_secret_vector(rnd, k):
    """k polynomials of 256 uniformly random coefficients below q = 3329, in the 12-bit packing
    of FIPS 203 ByteEncode_12 (the encoding of the secret vector s at the start of dk)."""
    out = bytearray()
    for _ in range(k * 128):
        a, b = rnd.randrange(3329), rnd.randrange(3329)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out)


def target_mlkem_secret(backend):
    """Only the SECRET differs (variant (c) of tests/ct/dudect.c): one decapsulation key
    dk = s || ek || H(ek) || z and one ciphertext; class 1 replaces only s by random valid values.
    ek (hence the public matrix A and its rejection sampling), H(ek), z and the ciphertext are the
    same in both classes."""
    from newciphers.mlkem import mlkem_768 as k
    with backend.use("native" if backend.native_available() else "pure"):
        pk, sk = k.keypair()
        ct, _ = k.encaps(pk)
    rnd = random.Random(0x5EC2E7)
    n = 384 * 3
    keys = _copies(sk) + [_random_secret_vector(rnd, 3) + sk[n:] for _ in range(POOL)]
    work = bytearray(k.SECRETKEYBYTES)

    def prepare(i):
        work[:] = keys[i]

    return prepare, lambda: k.decaps(ct, work)


def target_mlkem_path(backend):
    """Only the PATH differs (variant (b)): one key; class 0 = its valid ciphertext (success),
    class 1 = the same ciphertext with one byte changed (implicit rejection, FIPS 203 Alg. 18)."""
    from newciphers.mlkem import mlkem_768 as k
    with backend.use("native" if backend.native_available() else "pure"):
        pk, sk = k.keypair()
        ct, _ = k.encaps(pk)
    rnd = random.Random(0xB17F11)
    cts = _copies(ct)
    for _ in range(POOL):
        bad = bytearray(ct)
        bad[rnd.randrange(len(bad))] ^= 1 << rnd.randrange(8)
        cts.append(bytes(bad))
    work = bytearray(k.CIPHERTEXTBYTES)

    def prepare(i):
        work[:] = cts[i]

    return prepare, lambda: k.decaps(work, sk)


def target_mlkem_control(backend):
    """Control: NOTHING differs: both classes use separate copies of the very same key. Whatever
    this target shows is produced by the measurement itself, not by a secret. Read the other
    ML-KEM targets against this one."""
    from newciphers.mlkem import mlkem_768 as k
    with backend.use("native" if backend.native_available() else "pure"):
        pk, sk = k.keypair()
        ct, _ = k.encaps(pk)
    keys = _copies(sk) + _copies(sk)
    work = bytearray(k.SECRETKEYBYTES)

    def prepare(i):
        work[:] = keys[i]

    return prepare, lambda: k.decaps(ct, work)


def target_mldsa(backend):
    from newciphers.mldsa import mldsa_44 as d
    with backend.use("native" if backend.native_available() else "pure"):
        fixed = d.keypair()[1]
        keys = _copies(fixed) + [d.keypair()[1] for _ in range(POOL)]
    work = bytearray(d.SECRETKEYBYTES)
    msg = b"dudect fixed public message...."

    def prepare(i):
        work[:] = keys[i]

    return prepare, lambda: d.sign(msg, work)


TARGETS = {"mlkem_768.decaps/control": target_mlkem_control, "mlkem_768.decaps/secret": target_mlkem_secret, "mlkem_768.decaps/path": target_mlkem_path,
           "mldsa_44.sign": target_mldsa}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backend", required=True, choices=("native", "pure"))
    ap.add_argument("--samples", type=int, default=20000)
    ap.add_argument("--warmup", type=int, default=200)
    ap.add_argument("--target", action="append", choices=sorted(TARGETS), help="default: all")
    a = ap.parse_args(argv)

    from newciphers import backend
    backend.wire("mlkem")
    backend.wire("mldsa")
    backend.select(a.backend)
    print("backend %s, %d samples per target (+%d warm-up), pool of %d random keys"
          % (backend.current(), a.samples, a.warmup, POOL))
    worst = 0.0
    for name in a.target or sorted(TARGETS):
        prepare, operation = TARGETS[name](backend)
        started = time.perf_counter()
        samples = measure(prepare, operation, a.samples, a.warmup)
        print("%s  (%.0f s)" % (name, time.perf_counter() - started))
        for label, n0, n1, m0, m1, t in analyse(samples):
            worst = max(worst, abs(t))
            print("    %-12s n=%6d/%-6d mean fixed %12.0f ns  random %12.0f ns  diff %+9.0f ns  t = %+8.2f"
                  % (label, n0, n1, m0, m1, m0 - m1, t))
    print("max |t| = %.2f   (dudect reading: > 10 leak, < 4.5 nothing detected)" % worst)
    return 0


if __name__ == "__main__":
    sys.exit(main())

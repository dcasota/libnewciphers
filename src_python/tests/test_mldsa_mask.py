"""Tests of the ML-DSA signing mask y; the counterpart of ../tests/test_mldsa_mask.c.

Run from src_python:   python -m unittest tests.test_mldsa_mask

D. J. Bernstein, "Exploiting ML-DSA bugs" (2026), describes two bugs that pass every
sign-then-verify test but give a forgery from two signatures: a mask polynomial with pairs of
equal consecutive coefficients (sections 3 and 4), and a mask used twice (section 6). The tests
follow RustCrypto/signatures pull request 1567:

- the mask is recovered from a signature and the signing key, y = z - c*s1: z and c~ are
  decoded from the signature, c = SampleInBall(c~) (FIPS 204 Algorithm 29, recomputed here with
  hashlib), s1 from the secret key; c*s1 is computed exactly over the integers in
  Z[X]/(X^256 + 1), without the NTT;
- the masks of NMASK different messages under one key and one rnd share no polynomial;
- the masks of one message under NMASK different values of rnd share no polynomial;
- each mask polynomial has fewer than four pairs of equal coefficients at distance 1, fewer
  than four at distance 2 and fewer than four zero coefficients.

"Share no polynomial" is stricter than in #1567: no polynomial of a mask may equal any
polynomial of any mask of the same group, at any position, within one mask too. That also
catches an ExpandMask that reuses its counter, and it does not need two signatures to accept in
the same iteration of the signing loop (a mask that does not depend on the message or on rnd
repeats only between signatures that accept in the same iteration; among 8 signatures two do so
with high probability).

False positives: a coefficient of y is uniform in [-gamma1 + 1, gamma1], so two coefficients are
equal, and a coefficient is 0, with probability p = 1/(2*gamma1) (2^-18 for ML-DSA-44, 2^-20 for
ML-DSA-65 and -87). The pairs at distance d form paths, so 4 of them impose 4 independent
equalities; by the union bound P(>= 4 equal pairs at distance d) <= C(256 - d, 4) * p^4 and
P(>= 4 zeros) <= C(256, 4) * p^4. With C(255,4) = 172061505, C(254,4) = 169362501,
C(256,4) = 174792640 the three together are at most 5.17e8 * p^4: 1.10e-13 per polynomial for
gamma1 = 2^17, 4.3e-16 for gamma1 = 2^19. The condition that the iteration was accepted
(probability 1/4.25, 1/5.1, 1/3.85, FIPS 204 Table 1) raises that at most by its inverse, to at
most 5.6e-13 per polynomial; over the 15 masks of each set below 1e-10 in total. The inputs are
fixed, so a false positive would fail every run, never intermittently.

The tests run on the backend that is selected (NEWCIPHERS_BACKEND): through the C library or on
the pure port. On the pure backend the file takes some 10 to 20 seconds (48 signatures).
"""

import hashlib
import unittest

from newciphers.mldsa import mldsa_44, mldsa_65, mldsa_87

N = 256
NMASK = 8  # signatures per group

# FIPS 204 Table 1: l, eta, tau, log2(gamma1), lambda/4
PARAMS = {
    "ML-DSA-44": (mldsa_44, 4, 2, 39, 17, 32),
    "ML-DSA-65": (mldsa_65, 5, 4, 49, 19, 48),
    "ML-DSA-87": (mldsa_87, 7, 2, 60, 19, 64),
}


def get_bits(data, off, bits):
    """Bits [off, off + bits) of a little-endian bit string (FIPS 204 Algorithms 17 and 19)."""
    v = 0
    for i in range(bits):
        o = off + i
        v |= ((data[o >> 3] >> (o & 7)) & 1) << i
    return v


def sample_in_ball(ctilde, tau):
    """SampleInBall (FIPS 204 Algorithm 29)."""
    stream = hashlib.shake_256(ctilde).digest(8 + 8 * 136)
    signs, pos = stream[:8], 8
    c = [0] * N
    for i in range(N - tau, N):
        while True:
            if pos >= len(stream):  # probability below 2^-200
                raise AssertionError("SampleInBall: the fixed XOF output did not suffice")
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        k = i + tau - N
        c[i] = c[j]
        c[j] = -1 if (signs[k >> 3] >> (k & 7)) & 1 else 1
    return c


def recover_mask(name, sig, sk):
    """y = z - c*s1, exactly over the integers; checks that y is in [-gamma1 + 1, gamma1]."""
    _, l, eta, tau, g1_bits, ctlen = PARAMS[name]
    gamma1 = 1 << g1_bits
    zbits, ebits = g1_bits + 1, 3 if eta == 2 else 4
    c = sample_in_ball(sig[:ctlen], tau)
    nonzero = [(a, ca) for a, ca in enumerate(c) if ca]
    y = []
    for i in range(l):
        zp = sig[ctlen + i * N * zbits // 8:]
        sp = sk[128 + i * N * ebits // 8:]  # rho, K, tr: 32 + 32 + 64 bytes
        s1 = [eta - get_bits(sp, j * ebits, ebits) for j in range(N)]
        cs1 = [0] * N
        for a, ca in nonzero:
            for b, sb in enumerate(s1):  # X^256 = -1
                if a + b < N:
                    cs1[a + b] += ca * sb
                else:
                    cs1[a + b - N] -= ca * sb
        poly = tuple(gamma1 - get_bits(zp, j * zbits, zbits) - cs1[j] for j in range(N))
        if not all(-gamma1 < x <= gamma1 for x in poly):
            raise AssertionError("%s: recovered mask out of range" % name)
        y.append(poly)
    return y


_CACHE = {}


def masks(name):
    """The masks of NMASK messages under rnd = 0^32, and of the first message under NMASK
    values of rnd (the first of them 0^32); computed once per parameter set."""
    if name not in _CACHE:
        ps = PARAMS[name][0]
        pk, sk = ps.keypair_internal(bytes(range(32)))

        def one(mprime, rnd):
            sig = ps.sign_internal(mprime, rnd, sk)
            if not ps.verify_internal(sig, mprime, pk):
                raise AssertionError("%s: signature does not verify" % name)
            return recover_mask(name, sig, sk)

        by_msg = [one(b"message %d" % s, bytes(32)) for s in range(NMASK)]
        by_rnd = [one(b"message 0", bytes([s]) * 32) for s in range(NMASK)]
        _CACHE[name] = (by_msg, by_rnd)
    return _CACHE[name]


def shared_polynomials(group):
    """Pairs of equal polynomials among all polynomials of all masks of a group."""
    seen, shared = {}, []
    for s, mask in enumerate(group):
        for i, poly in enumerate(mask):
            if poly in seen:
                shared.append("polynomial %d of mask %d equals polynomial %d of mask %d"
                              % (seen[poly][1], seen[poly][0], i, s))
            else:
                seen[poly] = (s, i)
    return shared


def coefficient_faults(group, first=0):
    faults = []
    for s, mask in enumerate(group, first):
        for i, y in enumerate(mask):
            r1 = sum(a == b for a, b in zip(y, y[1:]))
            r2 = sum(a == b for a, b in zip(y, y[2:]))
            zeros = y.count(0)
            if r1 >= 4 or r2 >= 4 or zeros >= 4:
                faults.append("mask %d polynomial %d: %d equal pairs at distance 1, %d at "
                              "distance 2, %d zeros" % (s, i, r1, r2, zeros))
    return faults


class TestMldsaMask(unittest.TestCase):
    def test_masks_of_different_messages_share_no_polynomial(self):
        for name in PARAMS:
            with self.subTest(name):
                self.assertEqual(shared_polynomials(masks(name)[0]), [])

    def test_masks_of_different_rnd_share_no_polynomial(self):
        for name in PARAMS:
            with self.subTest(name):
                self.assertEqual(shared_polynomials(masks(name)[1]), [])

    def test_mask_coefficients_do_not_repeat(self):
        for name in PARAMS:
            with self.subTest(name):
                by_msg, by_rnd = masks(name)
                # by_rnd[0] is the mask of by_msg[0] (same message, same rnd)
                self.assertEqual(coefficient_faults(by_msg) + coefficient_faults(by_rnd[1:], 1), [])


if __name__ == "__main__":
    unittest.main()

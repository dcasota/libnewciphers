"""GF(p) and GF(p^2) = GF(p)[i]/(i^2 + 1) arithmetic (C: src/gf).

GF(p) elements are Python ints in [0, p).  GF(p^2) elements are tuples ``(re, im)``.
All functions return new values.  Predicates return Python bools (the C returns masks).
The square roots follow the C exponentiations exactly (``fp_sqrt(a) = a^((p+1)/4)`` whatever
``a`` is), because the choice of root is visible in keys and signatures.
"""
from .params import P, FP_ENCODED_BYTES, FP2_ENCODED_BYTES

p = P
_SQRT_EXP = (p + 1) // 4
_E34 = (p - 3) // 4
_QR_EXP = (p - 1) // 2
_INV_EXP = p - 2
_HALF = (p + 1) // 2
_THIRD = pow(3, -1, p)

FP2_ZERO = (0, 0)
FP2_ONE = (1, 0)


# ---------------------------------------------------------------- GF(p)
def fp_inv(a):
    return pow(a, _INV_EXP, p)


def fp_is_square(a):
    return a == 0 or pow(a, _QR_EXP, p) == 1


def fp_sqrt(a):
    return pow(a, _SQRT_EXP, p)


def fp_exp3div4(a):
    return pow(a, _E34, p)


def fp_half(a):
    return a * _HALF % p


def fp_div3(a):
    return a * _THIRD % p


def fp_encode(a):
    return a.to_bytes(FP_ENCODED_BYTES, "little")


def fp_decode(src):
    """Returns (ok, value); a non-canonical encoding gives (False, 0)."""
    v = int.from_bytes(src[:FP_ENCODED_BYTES], "little")
    if v >= p:
        return False, 0
    return True, v


def fp_decode_reduce(src):
    return int.from_bytes(src, "little") % p


# ---------------------------------------------------------------- GF(p^2)
def fp2_set_small(v):
    return (v % p, 0)


def fp2_mul_small(y, n):
    return (y[0] * n % p, y[1] * n % p)


def fp2_is_zero(a):
    return a[0] == 0 and a[1] == 0


def fp2_is_equal(a, b):
    return a[0] == b[0] and a[1] == b[1]


def fp2_is_one(a):
    return a[0] == 1 and a[1] == 0


def fp2_add(y, z):
    return ((y[0] + z[0]) % p, (y[1] + z[1]) % p)


def fp2_add_one(y):
    return ((y[0] + 1) % p, y[1])


def fp2_sub(y, z):
    return ((y[0] - z[0]) % p, (y[1] - z[1]) % p)


def fp2_neg(y):
    return (-y[0] % p, -y[1] % p)


def fp2_mul(y, z):
    y0, y1 = y
    z0, z1 = z
    return ((y0 * z0 - y1 * z1) % p, (y0 * z1 + y1 * z0) % p)


def fp2_sqr(y):
    y0, y1 = y
    return ((y0 + y1) * (y0 - y1) % p, 2 * y0 * y1 % p)


def fp2_mul_by_i(y, ctl=1):
    """ctl = 1: y * i;  ctl = 0: y * (-i)  (C: fp2_mul_by_i)."""
    if ctl:
        return (-y[1] % p, y[0])
    return (y[1], -y[0] % p)


def fp2_frob(y):
    return (y[0], -y[1] % p)


def fp2_inv(x):
    x0, x1 = x
    t = pow(x0 * x0 + x1 * x1, _INV_EXP, p)
    return (x0 * t % p, -x1 * t % p)


def fp2_is_square(x):
    return fp_is_square((x[0] * x[0] + x[1] * x[1]) % p)


def fp2_sqrt(a):
    a0, a1 = a
    x0 = pow((a0 * a0 + a1 * a1) % p, _SQRT_EXP, p)
    if a1 == 0:
        x0 = a0
    x0 = (x0 + a0) % p
    t0 = 2 * x0 % p
    x1 = pow(t0, _E34, p)
    x0 = x0 * x1 % p
    x1 = x1 * a1 % p
    t1 = 4 * x0 * x0 % p
    if t0 == t1:
        return (x0, x1)
    return (x1, -x0 % p)


def fp2_sqrt_verify(a):
    """Returns (ok, sqrt)."""
    r = fp2_sqrt(a)
    return fp2_sqr(r) == a, r


def fp2_half(y):
    return (y[0] * _HALF % p, y[1] * _HALF % p)


def fp2_batched_inv(xs):
    """Simultaneous inversion (returns a new list).  As in C, one zero input zeroes all outputs."""
    n = len(xs)
    t1 = [xs[0]]
    for i in range(1, n):
        t1.append(fp2_mul(t1[i - 1], xs[i]))
    inverse = fp2_inv(t1[n - 1])
    t2 = [inverse]
    for i in range(1, n):
        t2.append(fp2_mul(t2[i - 1], xs[n - i]))
    out = [t2[n - 1]]
    for i in range(1, n):
        out.append(fp2_mul(t1[i - 1], t2[n - i - 1]))
    return out


def fp2_pow_vartime(x, e):
    out = FP2_ONE
    acc = x
    while e:
        if e & 1:
            out = fp2_mul(out, acc)
        acc = fp2_sqr(acc)
        e >>= 1
    return out


def fp2_encode(a):
    return a[0].to_bytes(FP_ENCODED_BYTES, "little") + a[1].to_bytes(FP_ENCODED_BYTES, "little")


def fp2_decode(src):
    """Returns (ok, value)."""
    ok0, re = fp_decode(src[:FP_ENCODED_BYTES])
    ok1, im = fp_decode(src[FP_ENCODED_BYTES:FP2_ENCODED_BYTES])
    return ok0 and ok1, (re, im)


def fp2_less_than(x1, x2):
    """Order of the little-endian encodings: compare (im, re) lexicographically."""
    return (x1[1], x1[0]) < (x2[1], x2[0])

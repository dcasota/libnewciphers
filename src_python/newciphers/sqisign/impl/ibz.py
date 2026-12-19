"""Signed big integers of SQIsign (port of upstream src/mp/ref: mp.c, primality_test.h, mp_ct.h).

The C type ``ibz_t`` is a fixed-capacity two's complement integer that carries a bit-length
bound ``bitlen`` (``-2^(bitlen-1) < value < 2^(bitlen-1)``).  The bound is not just an
optimisation: it decides how many PRNG bytes ``ibz_rand_interval`` consumes and is read back
with ``ibz_get_bound`` all over the quaternion code, so it has to be reproduced exactly.

Model used here
    ``Ibz(v, b)``: ``b`` is the C ``bitlen``; ``v`` is the integer held by the low
    ``NUM_LIMBS(b)`` limbs read as two's complement (the "container" of ``64*ceil(b/64)`` bits).
    For well-formed values that is simply the mathematical value.  Every function computes
    what the C code leaves in those limbs, including truncation where the C truncates.

Conventions (see the package README)
    * ``Ibz`` objects are immutable; ``ibz_copy`` is the identity.
    * out-parameters become return values (tuples in C parameter order); a C return code comes
      first: ``ok, inv = ibz_invmod(a, m)``.
    * predicates return the C ints (``-1`` for true where C returns ``-1``).
    * functions that work in place in C take the old value and return the new one:
      ``a = ibz_set_bound(a, n)``, ``a = ibz_set_bound_ct(a, n)``,
      ``ok, r1, r2, s1, s2 = ibz_invmat(r1, r2, s1, s2, e)``.
    * digit arrays are plain non-negative Python ints.
    * masks (``digit_t`` all-ones / zero) are ``-1`` / ``0``.
"""
from math import gcd as _gcd, isqrt as _isqrt

from . import prng as _prng
from .params import IBZ_NLIMBS, IBZ_MAX_BITS, NUM_BITS_LIMB

assert NUM_BITS_LIMB == 64

CHECK = False  # debug aid: validate every Ibz on construction

_MAX = IBZ_MAX_BITS
_M64 = (1 << 64) - 1


class Ibz:
    __slots__ = ("v", "b")

    def __init__(self, v, b):
        self.v = v
        self.b = b
        if CHECK:
            assert 1 <= b <= _MAX, b
            assert -(1 << (b - 1)) <= v < (1 << (b - 1)), (v, b)

    def __repr__(self):
        return "Ibz(%#x, %d)" % (self.v, self.b)

    def __int__(self):
        return self.v


def _wb(v, bits):
    """v reduced to a two's complement integer of exactly `bits` bits."""
    v &= (1 << bits) - 1
    if v >> (bits - 1):
        v -= 1 << bits
    return v


def _W(v, b):
    """v as left by the C code in the NUM_LIMBS(b) limbs of a value of bound b."""
    n = (b + 63) & ~63
    t = v >> (n - 1)
    if t == 0 or t == -1:
        return v
    v &= (1 << n) - 1
    if v >> (n - 1):
        v -= 1 << n
    return v


ibz_const_zero = Ibz(0, 1)
ibz_const_one = Ibz(1, 2)
ibz_const_two = Ibz(2, 3)
ibz_const_three = Ibz(3, 3)


# ---------------------------------------------------------------------------------------------
# initialisation, bounds, conversion
# ---------------------------------------------------------------------------------------------

def ibz_init():
    return ibz_const_zero


def ibz_set(x, bitlen):
    """Lowest `bitlen` (1..32) bits of x as a signed integer, bound = bitlen (0 -> 1)."""
    if bitlen == 0:
        bitlen = 1
    if bitlen > 32:
        bitlen = 32
    return Ibz(_wb(x, bitlen), bitlen)


def ibz_copy(a):
    return a


def ibz_swap(a, b):
    return b, a


def ibz_cswap(a, b, cond):
    """Returns (a, b), exchanged iff cond is non-zero (C: all-ones)."""
    if cond:
        return b, a
    return a, b


def ibz_get_bound(x):
    return x.b


def ibz_set_bound(a, bitlen):
    """In place in C: returns `a` with bound `bitlen` (truncating when the bound shrinks)."""
    if bitlen < 0:
        bitlen = 0
    if bitlen > _MAX:
        bitlen = _MAX
    if bitlen >= a.b:
        if bitlen == a.b:
            return a
        return Ibz(a.v, bitlen)
    if bitlen == 0:
        bitlen = 1
    return Ibz(_wb(a.v, bitlen), bitlen)


ibz_set_bound_ct = ibz_set_bound


def ibz_copy_bits(source, bitlen):
    """Non-negative integer made of the low `bitlen` bits of `source`; bound bitlen+1."""
    return Ibz(source & ((1 << bitlen) - 1), bitlen + 1)


def ibz_copy_digits(source, numwords):
    return ibz_copy_bits(source, numwords * 64)


def ibz_copy_digit_array(source, numwords):
    return ibz_copy_bits(source, numwords * 64)


def ibz_to_digits(x):
    """Digits of a non-negative x, as an int."""
    v = x.v
    if v < 0:
        v &= (1 << ((x.b + 63) & ~63)) - 1
    return v


def ibz_to_digits_n(x, nwords):
    return ibz_to_digits(x) & ((1 << (64 * nwords)) - 1)


def ibz_to_digit_array(x, nwords=None):
    if nwords is None:
        return ibz_to_digits(x)
    return ibz_to_digits_n(x, nwords)


def ibz_get(x):
    """int32_t equal to x mod 2^32."""
    return _wb(x.v, 32)


def ibz_convert_to_str(x, base):
    """Returns (ret, str); ret = -1 on success, 0 for an unsupported base."""
    if base not in (10, 16):
        return 0, None
    v = x.v
    s = "-" if v < 0 else ""
    return -1, s + (("%x" if base == 16 else "%d") % abs(v))


def ibz_set_from_str(s, base):
    """Returns (ret, Ibz); ret = -1 on success, 0 on a malformed string."""
    if s is None or base not in (10, 16):
        return 0, ibz_const_zero
    p = s
    neg = False
    if p[:1] == "-":
        neg = True
        p = p[1:]
    elif p[:1] == "+":
        p = p[1:]
    if not p:
        return 0, ibz_const_zero
    digits = "0123456789abcdefABCDEF" if base == 16 else "0123456789"
    acc = ibz_const_zero
    base_ibz = ibz_set(base, 6 if base == 16 else 5)
    for c in p:
        if c not in digits:
            return 0, acc
        d = ibz_set(int(c, 16), 6 if base == 16 else 5)
        acc = ibz_add(ibz_mul(acc, base_ibz), d)
    nb = abs(acc.v).bit_length() + 1
    if nb > _MAX:
        return 0, Ibz(_W(-acc.v if neg else acc.v, _MAX), _MAX)
    v = _W(acc.v, nb)
    if neg:
        v = _W(-v, nb)
    acc = Ibz(v, nb)
    return -1, acc


def ibz_print(x, base):
    ret, s = ibz_convert_to_str(x, base)
    print(s if ret else "?ibz_print:Error", end="")
    return ret


# ---------------------------------------------------------------------------------------------
# basic arithmetic
# ---------------------------------------------------------------------------------------------

def ibz_add(a, b):
    n = a.b if a.b > b.b else b.b
    n += 1
    if n > _MAX:
        n = _MAX
    v = a.v + b.v
    t = v >> (((n + 63) & ~63) - 1)
    if t and t != -1:
        v = _W(v, n)
    return Ibz(v, n)


def ibz_sub(a, b):
    n = a.b if a.b > b.b else b.b
    n += 1
    if n > _MAX:
        n = _MAX
    v = a.v - b.v
    t = v >> (((n + 63) & ~63) - 1)
    if t and t != -1:
        v = _W(v, n)
    return Ibz(v, n)


def ibz_mul(a, b):
    n = a.b + b.b - 1
    if n > _MAX:
        n = _MAX
    v = a.v * b.v
    t = v >> (((n + 63) & ~63) - 1)
    if t and t != -1:
        v = _W(v, n)
    return Ibz(v, n)


def ibz_neg(a):
    return Ibz(_W(-a.v, a.b), a.b)


def ibz_cneg(a, mask):
    """-a if mask is non-zero (C: all-ones), a otherwise."""
    if mask:
        return Ibz(_W(-a.v, a.b), a.b)
    return a


def ibz_abs(a):
    if a.v < 0:
        return Ibz(_W(-a.v, a.b), a.b)
    return a


def ibz_div(a, b):
    """Returns (quotient, remainder), quotient rounded towards zero; bounds: a's and b's."""
    av = a.v
    bv = b.v
    q, r = divmod(abs(av), abs(bv))
    if (av < 0) != (bv < 0):
        q = -q
    if av < 0:
        r = -r
    return Ibz(_W(q, a.b), a.b), Ibz(_W(r, b.b), b.b)


def ibz_div_2exp(a, exp):
    """a >> exp as the C does it: a LOGICAL shift of the limbs, new bound a.b - exp (min 1).
    Equal to floor(a / 2^exp) for a >= 0; negative inputs give what the C gives."""
    if not exp:
        return a
    if exp > _MAX:
        exp = _MAX
    v = a.v
    if v < 0:
        v &= (1 << ((a.b + 63) & ~63)) - 1
    v >>= exp
    nb = a.b - exp if exp < a.b else 1
    return Ibz(_W(v, nb), nb)


def ibz_mul_2exp(a, exp):
    if not exp:
        return a
    if exp > _MAX:
        exp = _MAX
    nb = a.b + exp
    if nb > _MAX:
        nb = _MAX
    return Ibz(_W(a.v << exp, nb), nb)


def ibz_two_adic(x):
    v = x.v
    if v == 0:
        return 0
    return (v & -v).bit_length() - 1


def ibz_sqrt_floor(a):
    v = ibz_to_digits(a)
    if v == 0:
        return Ibz(0, 1)
    return Ibz(_isqrt(v), (v.bit_length() + 1) // 2 + 1)


def ibz_pow(x, e, ebits=0):
    r0 = ibz_const_one
    r1 = x
    while e:
        if e & 1:
            r0 = ibz_mul(r0, r1)
        e >>= 1
        if e:
            r1 = ibz_mul(r1, r1)
    return r0


def ibz_cmp(a, b):
    av = a.v
    bv = b.v
    return (av > bv) - (av < bv)


def ibz_cmp_int32(x, y):
    y = _wb(y, 32)
    v = x.v
    return (v > y) - (v < y)


def ibz_is_zero(x):
    return -1 if x.v == 0 else 0


def ibz_is_one(x):
    return -1 if x.v == 1 else 0


def ibz_is_positive(x):
    """-1 if x >= 0, 0 otherwise."""
    return -1 if x.v >= 0 else 0


def ibz_is_even(x):
    return -((x.v & 1) ^ 1)


def ibz_is_odd(x):
    return -(x.v & 1)


def ibz_bitsize(a):
    return abs(a.v).bit_length()


ibz_bitsize_ct = ibz_bitsize


def _digit_bitlen(x):
    return x.bit_length()


def ibz_size_in_base(a, base):
    if base < 2:
        return 0
    n = abs(a.v).bit_length()
    if n == 0:
        return 0
    k = base.bit_length() - 1
    if base & (base - 1) == 0:
        return (n + k - 1) // k
    return (n + k - 1) // k + 1


def ibz_mul_by_int_and_set_bound(a, b, result_bound):
    return Ibz(_wb(a.v * b, result_bound), result_bound)


def ibz_add_and_set_bound(a, b, result_bound):
    return ibz_set_bound(ibz_add(a, b), result_bound)


def ibz_add_int_and_set_bound(a, b, result_bound):
    return ibz_set_bound(ibz_add(a, Ibz(_wb(b, 32), 32)), result_bound)


def ibz_extract_u64(a, offset):
    return (abs(a.v) >> offset) & _M64


def ibz_extract_i64(a, offset):
    u = (abs(a.v) >> offset) & 0x7FFFFFFFFFFFFFFF
    return -u if a.v < 0 else u


# ---------------------------------------------------------------------------------------------
# modular operations
# ---------------------------------------------------------------------------------------------

def ibz_mod(a, b):
    """a mod |b| in [0, |b|).  Bound: b's, or b's + 1 when a < 0 and the remainder is non-zero
    (the C then adds |b| to a negative remainder with ibz_add / ibz_sub)."""
    av = a.v
    bv = b.v
    r = abs(av) % abs(bv)
    if av < 0:
        r = -r
    rv = _W(r, b.b)
    if rv >= 0:
        return Ibz(rv, b.b)
    r = Ibz(rv, b.b)
    if bv < 0:
        return ibz_sub(r, b)
    return ibz_add(r, b)


def ibz_mod2exp(a, exp):
    return Ibz(a.v & ((1 << exp) - 1), exp + 1)


def ibz_mod_ui(n, d):
    return n.v % d


def ibz_divides(a, b):
    """-1 if b divides a, 0 otherwise."""
    return -1 if a.v % b.v == 0 else 0


def ibz_pow_mod(x, e, p):
    return Ibz(pow(x.v, e.v, p.v), p.b)


def _jacobi(a, n):
    """Jacobi symbol (a/n) for odd n > 0."""
    a %= n
    t = 1
    while a:
        tz = (a & -a).bit_length() - 1
        if tz:
            a >>= tz
            if tz & 1 and (n & 7) in (3, 5):
                t = -t
        if a & 3 == 3 and n & 3 == 3:
            t = -t
        a, n = n % a, a
    return t if n == 1 else 0


def ibz_legendre(a, p):
    """Legendre/Jacobi symbol (a/p) for odd p > 0, a >= 0: -1, 0 or 1.  (When gcd(a, p) > 1 and
    a != 0 the C loop does not terminate; 0 is returned here.)"""
    if a.v == 0:
        return 0
    if p.v <= 0 or not p.v & 1 or a.v < 0:
        raise ValueError("ibz_legendre: unsupported operands")
    return _jacobi(a.v, p.v)


def _modq_numwords(bitlen):
    return (bitlen + 61 + 1) // 61


def ibz_sqrt_m1_mod(p):
    """Square root of -1 modulo a prime p = 1 mod 4 (consumes the default PRNG domain)."""
    P = p.v
    numwords = _modq_numwords(p.b)
    rinv = pow(1 << (61 * numwords), -1, P)
    e = ibz_div_2exp(p, 2).v
    if P <= 0 or P & 3 != 1:
        raise ArithmeticError("ibz_sqrt_m1_mod: modulus outside the domain")
    # Bounded (as in the C library): for a prime p = 1 mod 4 every draw succeeds with probability 1/2, so
    # 256 failures mean that p is not such a prime; fail instead of looping forever.
    for _tries in range(257):
        if _tries == 256:
            raise ArithmeticError("ibz_sqrt_m1_mod: no square root of -1 found")
        _, x = ibz_rand_interval(ibz_const_zero, p)
        # the C feeds x to the Montgomery exponentiation without converting it in
        y = pow(x.v * rinv % P, e, P)
        if (y * y + 1) % P == 0:
            break
    return Ibz(y, p.b)


def _sqrt_mod_p_1mod4(a, p):
    P = p.v
    pm1 = ibz_sub(p, ibz_const_one)
    s = ibz_two_adic(pm1)
    q = ibz_div_2exp(pm1, s)
    qp1o2 = ibz_div_2exp(ibz_add(q, ibz_const_one), 1)
    if P <= 3 or not P & 1 or a.v < 0:
        raise ArithmeticError("ibz_sqrt_mod_p: operands outside the domain")
    # bounded (a prime p has (p-1)/2 non-residues: 256 failures mean that p is not prime)
    for _tries in range(257):
        if _tries == 256:
            raise ArithmeticError("ibz_sqrt_mod_p: no quadratic non-residue found")
        _, z = ibz_rand_interval(ibz_const_one, pm1)
        if ibz_legendre(z, p) == -1:
            break
    av = a.v
    c = pow(z.v, q.v, P)
    t = pow(av, q.v, P)
    R = pow(av, qp1o2.v, P)
    M = s
    while t != 1:
        tmp = t
        i = 0
        while tmp != 1:
            tmp = tmp * tmp % P
            i += 1
            if i >= M:
                return 0, None
        b = c
        for _ in range(M - i - 1):
            b = b * b % P
        R = R * b % P
        bsq = b * b % P
        t = t * bsq % P
        c = bsq
        M = i
    return 1, Ibz(R, p.b)


def _sqrt_mod_p_3mod4(a, p):
    P = p.v
    e = ibz_div_2exp(ibz_add(p, ibz_const_one), 2).v
    s = pow(a.v, e, P)
    ok = -1 if (s * s - a.v) % P == 0 else 0
    return ok, Ibz(s, p.b)


def ibz_sqrt_mod_p(a, p):
    """Returns (ret, sqrt).  ret is non-zero on success (C: -1 for p = 3 mod 4, +1 for
    p = 1 mod 4) and 0 if a is not a square.  For p = 3 mod 4 the candidate a^((p+1)/4) is
    returned even on failure (as written by the C); for p = 1 mod 4 a failure returns None
    (C leaves the destination untouched; note a = 0 is reported as a non-square there).
    The p = 1 mod 4 branch draws a non-residue from the default PRNG domain."""
    r = ibz_get(p) & 3
    if r == 3:
        return _sqrt_mod_p_3mod4(a, p)
    if r == 1:
        return _sqrt_mod_p_1mod4(a, p)
    return 0, None


# ---------------------------------------------------------------------------------------------
# random sampling
# ---------------------------------------------------------------------------------------------

def ibz_rand_interval_with_domain(a, b, domain):
    """Uniform value in [a, b]; returns (-1, rand).  Consumes ceil((b.bound + 64) / 8) bytes."""
    bma = ibz_add(ibz_sub(b, a), ibz_const_one)
    if bma.v <= 0:
        raise ArithmeticError("ibz_rand_interval: empty interval")
    numbits = b.b + 64
    numbytes = (numbits + 7) >> 3
    mask = (1 << numbits) - 1
    while True:
        t = int.from_bytes(domain.random_bytes(numbytes), "little") & mask
        t = ibz_add(Ibz(t, numbits + 1), bma)
        if abs(t.v).bit_length() <= numbits:
            break
    t = ibz_mod(t, bma)
    return -1, ibz_set_bound(ibz_add(a, t), b.b)


def ibz_rand_interval(a, b):
    return ibz_rand_interval_with_domain(a, b, _prng.default_domain())


def ibz_rand_interval_minm_m_with_domain(m, domain):
    """Uniform value in [-m, m] (bound 32); returns (-1, rand)."""
    mm = ibz_set(m, 32)
    ret, r = ibz_rand_interval_with_domain(ibz_const_zero, ibz_add(mm, mm), domain)
    return ret, ibz_set_bound(ibz_sub(r, mm), 32)


def ibz_rand_interval_minm_m(m):
    return ibz_rand_interval_minm_m_with_domain(m, _prng.default_domain())


# ---------------------------------------------------------------------------------------------
# gcd family (the C uses Lehmer's algorithm; its cofactors are those of the plain Euclidean
# remainder sequence, which is what is computed here)
# ---------------------------------------------------------------------------------------------

def ibz_gcd(a, b):
    av = a.v
    bv = b.v
    if av == 0 and bv == 0:
        return Ibz(0, 1)
    n = a.b if a.b > b.b else b.b
    return Ibz(_W(_gcd(av, bv), n), n)


def ibz_xgcd(a, b):
    """Returns (gcd, u, v) with u*a + v*b = gcd; gcd has bound max(a.b, b.b), u and v the
    tight bound bitsize + 1."""
    av = a.v
    bv = b.v
    n = a.b if a.b > b.b else b.b
    x = abs(av)
    y = abs(bv)
    if x >= y:
        ru, rv = x, y
        cua, cub, cva, cvb = 1, 0, 0, 1
    else:
        ru, rv = y, x
        cua, cub, cva, cvb = 0, 1, 1, 0
    while rv:
        q, r = divmod(ru, rv)
        ru, rv = rv, r
        cua, cva = cva, cua - q * cva
        cub, cvb = cvb, cub - q * cvb
    if av < 0:
        cua = -cua
    if bv < 0:
        cub = -cub
    return Ibz(_W(ru, n), n), Ibz(cua, abs(cua).bit_length() + 1), Ibz(cub, abs(cub).bit_length() + 1)


def ibz_invmod(a, mod):
    """Returns (ret, inv): ret = -1 and inv = a^-1 mod `mod` in [0, mod) if it exists, else
    ret = 0 (inv is then the reduced Euclidean cofactor, as in C)."""
    av = a.v
    x = abs(av)
    m = mod.v
    if x >= m:
        u, v = x, m
        cu, cv = 1, 0
    else:
        u, v = m, x
        cu, cv = 0, 1
    while v:
        q, r = divmod(u, v)
        u, v = v, r
        cu, cv = cv, cu - q * cv
    if av < 0:
        cu = -cu
    inv = ibz_mod(Ibz(cu, abs(cu).bit_length() + 1), mod)
    return (-1 if u == 1 else 0), inv


def ibz_invmod_2e(a, e):
    """Returns (ret, inv): inverse of a modulo 2^e by Newton-Hensel lifting, bound e + 1;
    ret = -1 iff a is odd."""
    if e == 0:
        return -1, Ibz(0, 1)
    exists = -(a.v & 1)
    x = ibz_const_one
    prec = 1
    while prec < e:
        nxt = 2 * prec
        if nxt > e:
            nxt = e
        t = ibz_mul(a, x)
        t = ibz_sub(ibz_const_two, t)
        x = ibz_mul(x, t)
        x = ibz_mod2exp(x, nxt)
        prec = nxt
    return exists, ibz_mod2exp(x, e)


def ibz_invmat(r1, r2, s1, s2, e):
    """Inverse of [[r1, r2], [s1, s2]] modulo 2^e; returns (ret, r1, r2, s1, s2)."""
    def clip(x):
        if x.b > e + 1:
            return Ibz(_W(x.v, e + 1), e + 1)
        return x

    a = clip(r1)
    b = clip(r2)
    c = clip(s1)
    d = clip(s2)
    det = ibz_sub(ibz_mul(a, d), ibz_mul(b, c))
    exists = -(det.v & 1)
    _, det = ibz_invmod_2e(det, e)
    n1 = ibz_mod2exp(ibz_mul(d, det), e)
    n2 = ibz_mod2exp(ibz_mul(ibz_neg(b), det), e)
    n3 = ibz_mod2exp(ibz_mul(ibz_neg(c), det), e)
    n4 = ibz_mod2exp(ibz_mul(a, det), e)
    return exists, n1, n2, n3, n4


def ibz_crt(a1, a2, m1, m2):
    """0 <= x < m1*m2 with x = a1 mod m1 and x = a2 mod m2."""
    _, u = ibz_invmod(m1, m2)
    diff = ibz_sub(a2, a1)
    r = ibz_mod(ibz_mul(diff, u), m2)
    x0 = ibz_add(a1, ibz_mul(m1, r))
    return ibz_mod(x0, ibz_mul(m1, m2))


# ---------------------------------------------------------------------------------------------
# primality (BPSW + extra Miller-Rabin rounds, primality_test.h)
# ---------------------------------------------------------------------------------------------

def _odd_primes_upto(n):
    sieve = bytearray([1]) * (n + 1)
    out = []
    for i in range(3, n + 1, 2):
        if sieve[i]:
            out.append(i)
            for j in range(i * i, n + 1, 2 * i):
                sieve[j] = 0
    return out


qlapoty_aggressive_primes = _odd_primes_upto(1021)
qlapoty_jacobi_bases = [2] + _odd_primes_upto(139)

_MODQBITS = IBZ_NLIMBS * 64 - 1
_MODQLIMBS = (_MODQBITS + 61 - 1) // 61
if _MODQBITS < 1200:
    _SIEVE_BOUND = 509
elif _MODQBITS < 1800:
    _SIEVE_BOUND = 1021
else:
    _SIEVE_BOUND = 509
_SIEVE_PRIMES = [q for q in qlapoty_aggressive_primes if q <= _SIEVE_BOUND]
_SIEVE_PRODUCT = 1
for _q in _SIEVE_PRIMES:
    _SIEVE_PRODUCT *= _q


def qlapoty_find_jacobi_minus_one(n):
    """Small prime a with (a/n) = -1 for n = 1 mod 4 (n an Ibz), 0 if none in the fixed list."""
    v = n.v
    for a in qlapoty_jacobi_bases:
        if a == 2:
            if v & 7 == 5:
                return 2
            continue
        r = v % a
        if r == 0:
            continue
        if pow(r, (a - 1) >> 1, a) == a - 1:
            return a
    return 0


def _mr_round(x, n, d, s):
    x = pow(x, d, n)
    if x == 1 or x == n - 1:
        return 1
    for _ in range(1, s):
        x = x * x % n
        if x == n - 1:
            return 1
        if x == 1:
            return 0
    return 0


def _jacobi_u64(a, n):
    if n == 0 or not n & 1:
        return 0
    a %= n
    sign = 1
    while a:
        while not a & 1:
            a >>= 1
            if n & 7 in (3, 5):
                sign = -sign
        a, n = n, a
        if a & 3 == 3 and n & 3 == 3:
            sign = -sign
        a %= n
    return sign if n == 1 else 0


def _strong_lucas(n):
    r = _isqrt(n)
    if r * r == n:
        return 0
    dabs = 5
    while True:
        r = n % dabs
        if r == 0:
            return 0
        j = _jacobi_u64(r, dabs)
        if j == 0:
            return 0
        if j == -1:
            Q = (dabs >> 2) + 1 if dabs & 2 else -(dabs >> 2)
            break
        dabs += 2
        if dabs > 1000001:
            return 0
    np1 = n + 1
    s = (np1 & -np1).bit_length() - 1
    d = np1 >> s
    U = 1
    V = 1
    Qk = Q % n
    Qm = Qk
    m2q = -2 * Q
    for pos in range(d.bit_length() - 2, -1, -1):
        U = U * V % n
        V = (V * V - 2 * Qk) % n
        Qk = Qk * Qk % n
        if (d >> pos) & 1:
            old = U
            U = (U + V) % n
            if U & 1:
                U += n
            U >>= 1
            V = (U + old * m2q) % n
            Qk = Qk * Qm % n
    if U % n == 0:
        return 1
    for r in range(s):
        if V % n == 0:
            return 1
        if r + 1 < s:
            V = (V * V - 2 * Qk) % n
            Qk = Qk * Qk % n
    return 0


def ibz_probab_prime(n, reps):
    """-1 if n is a probable prime, 0 if composite.  BPSW (sieve by the odd primes up to the
    level's bound, Miller-Rabin base 2, strong Lucas-Selfridge) followed by max(reps - 24, 0)
    Miller-Rabin rounds whose witnesses are drawn from the default PRNG domain."""
    v = n.v
    argb = n.b
    if v >= 0:
        tight = v.bit_length() + 1
        if tight < argb:
            argb = tight
    if v < 2:
        return 0
    if v == 2 or v == 3:
        return -1
    if not v & 1:
        return 0
    if v.bit_length() > 32:
        if _gcd(v, _SIEVE_PRODUCT) != 1:
            return 0
    else:
        for q in _SIEVE_PRIMES:
            if v % q == 0 and v != q:
                return 0
        if v <= _SIEVE_BOUND:
            return -1
    numwords = _modq_numwords(argb)
    if numwords <= 0 or numwords >= _MODQLIMBS:
        return 0
    nm1 = v - 1
    s = (nm1 & -nm1).bit_length() - 1
    d = nm1 >> s
    if not _mr_round(2, v, d, s):
        return 0
    if not _strong_lucas(v):
        return 0
    extra = reps - 24 if reps > 24 else 0
    if extra == 0:
        return -1
    arg = Ibz(v, argb)
    n_m2 = ibz_sub(arg, ibz_const_two)
    for _ in range(extra):
        _, a = ibz_rand_interval(ibz_const_two, n_m2)
        if not _mr_round(a.v, v, d, s):
            return 0
    return -1


def ibz_sqrt_m1_mod_verified(n):
    """Returns (ret, res): ret = -1 and res^2 = -1 mod n if a root was found with a single
    exponentiation of a small base of Jacobi symbol -1, else (0, None)."""
    a = qlapoty_find_jacobi_minus_one(n)
    if a == 0:
        return 0, None
    N = n.v
    e = ibz_div_2exp(n, 2).v
    x = pow(a, e, N)
    if (x * x + 1) % N != 0:
        return 0, None
    return -1, Ibz(x, n.b)


# ---------------------------------------------------------------------------------------------
# fixed-point / wide layer used by the lattice reduction (ibz_ct_*)
# ---------------------------------------------------------------------------------------------

def _shift_eff(mag, max_shift):
    """|shift| as the masked word ladder applies it: only the word-shift bits covered by
    max_shift take part."""
    nw = (max_shift >> 6).bit_length()
    return (((mag >> 6) & ((1 << nw) - 1)) << 6) | (mag & 63)


def ibz_ct_shift(a, shift, max_shift, out_bitlen):
    """shift >= 0: a << shift; shift < 0: floor(a / 2^-shift); truncated to out_bitlen bits."""
    if shift >= 0:
        v = a.v << _shift_eff(shift, max_shift)
    else:
        v = a.v >> _shift_eff(-shift, max_shift)
    return Ibz(_wb(v, out_bitlen), out_bitlen)


def ibz_ct_shl(a, shift, max_shift, out_bitlen):
    return Ibz(_wb(a.v << _shift_eff(shift, max_shift), out_bitlen), out_bitlen)


def ibz_ct_highmul_p(a, b, P, out_bitlen):
    """floor(a*b / 2^P), truncated to out_bitlen bits."""
    return Ibz(_wb((a.v * b.v) >> P, out_bitlen), out_bitlen)


def ibz_ct_highmul_s(a, b, shift, max_shift, out_bitlen):
    v = a.v * b.v
    nbits = 64 * (((a.b + 63) >> 6) + ((b.b + 63) >> 6) + 1)
    if shift >= 0:
        v = _wb(v << _shift_eff(shift, max_shift), nbits)
    else:
        v >>= _shift_eff(-shift, max_shift)
    return Ibz(_wb(v, out_bitlen), out_bitlen)


def ibz_ct_lt_mask(a, b):
    """-1 (all-ones) if a < b else 0."""
    return -1 if a.v < b.v else 0


def ibz_ct_nonzero_mask(a):
    """-1 (all-ones) if a != 0 else 0."""
    return -1 if a.v else 0


def ibz_ct_fp_recip(D, P, nrounds):
    """Returns (W, s): W ~= 2^(P+s)/D with s = bitsize(D), by Newton-Raphson from a 64-bit seed
    (bit-exact with the C iteration)."""
    s = abs(D.v).bit_length()
    shift = P - s
    max_shift = P if P > D.b else D.b
    wbits = P + 4
    Dn = ibz_ct_shift(D, shift, max_shift, wbits)
    top64 = ibz_extract_u64(Dn, P - 64)
    q64 = ((1 << 127) - 1) // top64
    w = ibz_copy_digits(q64 & _M64, 1)
    w = ibz_ct_shl(w, P - 63, P - 63, wbits)
    two_scaled = ibz_set_bound(ibz_mul_2exp(ibz_set(1, 2), P + 1), wbits + 2)
    for _ in range(nrounds):
        t = ibz_set_bound(ibz_ct_highmul_p(Dn, w, P, wbits), wbits + 2)
        u = ibz_sub(two_scaled, t)
        w = ibz_ct_highmul_p(w, u, P, wbits)
    return ibz_set_bound(w, wbits), s


def ibz_ct_round_shift_limb(x, P, out_bitlen):
    """round(x / 2^P), ties towards +infinity; P and out_bitlen multiples of 64."""
    xw = ibz_set_bound(x, P + out_bitlen).v
    rb = (xw >> (P - 1)) & 1 if P > 0 else 0
    return Ibz(_wb((xw >> P) + rb, out_bitlen), out_bitlen)


# ---------------------------------------------------------------------------------------------
# machine-word helpers of mp_ct.h used directly by the lattice reduction.  Signed C types are
# Python ints in the signed range, unsigned ones non-negative ints; "mask"/"condition"
# arguments are treated as booleans; in-place swaps return the pair.
# ---------------------------------------------------------------------------------------------

_M32 = (1 << 32) - 1


def _s64(x):
    x &= _M64
    return x - (1 << 64) if x >> 63 else x


def _s32(x):
    x &= _M32
    return x - (1 << 32) if x >> 31 else x


def ct_barrier_u64(x):
    return x


ct_barrier_u32 = ct_barrier_i32 = ct_barrier_digit = ct_barrier_u64


def ct_is_digit_nonzero(x):
    return 1 if x & _M64 else 0


def ct_is_digit_zero(x):
    return 0 if x & _M64 else 1


def ct_is_digit_lessthan(x, y):
    return 1 if (x & _M64) < (y & _M64) else 0


ct_is_u64_lessthan = ct_is_digit_lessthan


def ct_limb_bit_length(x):
    return (x & _M64).bit_length()


def ct_max0(e):
    return e if e > 0 else 0


def ct_mask(condition):
    """All-ones uint64 (0xFFFF_FFFF_FFFF_FFFF) if condition != 0, else 0."""
    return _M64 if condition else 0


def ct_abs64(x):
    """|x| as uint64 (|INT64_MIN| = 2^63)."""
    return abs(x) & _M64


def ct_shr_sat64(x, s):
    return (x >> s) if s < 64 else 0


def ct_negate_mask_i32(mask, x):
    """C ct_negate_mask_i32_inplace: returns -x (int32 wrap) if mask else x."""
    return _s32(-x) if mask else x


def ct_swap_u64(mask, a, b):
    return (b, a) if mask else (a, b)


ct_swap_i32 = ct_swap_i64 = ct_swap_u64


def ct_select32(condition, a, b):
    """a if condition (0/1) else b."""
    return a if condition else b


ct_select_u32 = ct_select_u64 = ct_select32


def ct_max(a, b):
    return a if a > b else b


def ct_min(a, b):
    return a if a < b else b


ct_max_u32 = ct_max_u64 = ct_max
ct_min_u32 = ct_min


def ct_abs_sign_i64(scalar):
    """Returns (abs_val, sign) with sign = 1 iff scalar < 0."""
    return abs(scalar) & _M64, 1 if scalar < 0 else 0


def ct_isqrt_32(n):
    return _isqrt(n & _M32)


def ct_mul_high(a, b):
    """High 64 bits (signed) of the 128-bit product of two int64."""
    return (a * b) >> 64


ct_mul_high_halves = ct_mul_high


def ct_sqr_high(a):
    """High 64 bits of a*a, as uint64."""
    return ((a * a) >> 64) & _M64


ct_sqr_high_halves = ct_sqr_high


def ct_div_unsigned_nonzero(x, y):
    return x // y

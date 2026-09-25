"""
Bit-based (two-subset) division property MILP core for GIFT-128 and BAKSHEESH, for
GIFT-64 (64-bit state, 16 S-boxes, P64; registry entry "gift64"), and for the
DEFAULT-LAYER of DEFAULT (128-bit state, its own S-box, P128; registry entry "default").

Conventions (see report):
  * state bits b_0..b_127, b_0 = LSB; nibble n = bits 4n..4n+3 (b_0..b_63 for GIFT-64).
  * S-box input x=(x3,x2,x1,x0) with x_j = b_{4n+j}; numeric value 8x3+4x2+2x1+x0.
  * P128 direction: bit i is written TO position P128[i]   (b_{P(i)} <- b_i).
  * Model chain (Xiang et al. ASIACRYPT 2016, Sec 5.2; DiFA Sec 2.2):
        a^0 -S-> a^1 -P-> b^1 -S-> a^2 -P-> ... -P-> b^{r-1} -S-> a^r
    the LAST permutation is omitted, so a^r is in PRE-P coordinates
    (= the S-box-layer output of round r).
  * AddRoundKey / AddRoundConstant: identity, no variables, no constraints.
"""
import itertools
from functools import lru_cache

# ----------------------------------------------------------------- S-boxes
GIFT_S = [0x1, 0xa, 0x4, 0xc, 0x6, 0xf, 0x3, 0x9, 0x2, 0xd, 0xb, 0x7, 0x5, 0x0, 0x8, 0xe]
BAK_S = [0x3, 0x0, 0x6, 0xd, 0xb, 0x5, 0x8, 0xe, 0xc, 0xf, 0x9, 0x2, 0x4, 0xa, 0x7, 0x1]
PRESENT_S = [0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2]
RECT_S = [0x6, 0x5, 0xC, 0xA, 0x1, 0xE, 0x7, 0x9, 0xB, 0x0, 0x3, 0xD, 0x8, 0xF, 0x4, 0x2]
# DEFAULT-LAYER S-box, default_layer_sbox[] of the DEFAULT sources
# (DEFAULT/Codes/key_recovery_validation/check_default_properties.c and the attacks).
DEFAULT_S = [0x0, 0x3, 0x7, 0xe, 0xd, 0x4, 0xa, 0x9, 0xc, 0xf, 0x1, 0x8, 0xb, 0x2, 0x6, 0x5]


# ----------------------------------------------------------------- permutation
def perm128(i):
    return 4 * (i // 16) + 32 * ((3 * ((i % 16) // 4) + (i % 4)) % 4) + (i % 4)


P128 = [perm128(i) for i in range(128)]
P128_INV = [0] * 128
for _i in range(128):
    P128_INV[P128[_i]] = _i
assert sorted(P128) == list(range(128))


def perm64(i):
    """GIFT-64 PermBits, the formula of GIFT64/Codes/cipher_ref/gift64_ref.c:perm64."""
    return 4 * (i // 16) + 16 * ((3 * ((i % 16) // 4) + (i % 4)) % 4) + (i % 4)


P64 = [perm64(i) for i in range(64)]
P64_INV = [0] * 64
for _i in range(64):
    P64_INV[P64[_i]] = _i
assert sorted(P64) == list(range(64))

# BAKSHEESH's hard-coded table, from baksheesh_ref.c lines 8-17, for the identity check.
BAK_PERM = [
    0, 33, 66, 99, 96, 1, 34, 67, 64, 97, 2, 35, 32, 65, 98, 3,
    4, 37, 70, 103, 100, 5, 38, 71, 68, 101, 6, 39, 36, 69, 102, 7,
    8, 41, 74, 107, 104, 9, 42, 75, 72, 105, 10, 43, 40, 73, 106, 11,
    12, 45, 78, 111, 108, 13, 46, 79, 76, 109, 14, 47, 44, 77, 110, 15,
    16, 49, 82, 115, 112, 17, 50, 83, 80, 113, 18, 51, 48, 81, 114, 19,
    20, 53, 86, 119, 116, 21, 54, 87, 84, 117, 22, 55, 52, 85, 118, 23,
    24, 57, 90, 123, 120, 25, 58, 91, 88, 121, 26, 59, 56, 89, 122, 27,
    28, 61, 94, 127, 124, 29, 62, 95, 92, 125, 30, 63, 60, 93, 126, 31,
]
assert BAK_PERM == P128, "BAKSHEESH bit_perm must equal GIFT perm128"
# DEFAULT's default_bit_perm[] (the DEFAULT sources, same bit and nibble conventions)
# is this same table, so the "default" registry entry uses P128.


# ----------------------------------------------------------------- ANF / DPT
def anf_of(f, n):
    """Moebius transform. f: truth table of length 2^n; returns set of monomial masks."""
    a = list(f)
    for i in range(n):
        step = 1 << i
        for j in range(1 << n):
            if j & step:
                a[j] ^= a[j ^ step]
    return set(m for m in range(1 << n) if a[m])


def prod_anf(S, n=4):
    """for each u: ANF monomial set of prod_{i in supp(u)} y_i, y = S(x)."""
    out = {}
    for u in range(1 << n):
        f = []
        for x in range(1 << n):
            y = S[x]
            v = 1
            for i in range(n):
                if (u >> i) & 1:
                    v &= (y >> i) & 1
            f.append(v)
        out[u] = anf_of(f, n)
    return out


def dominates(a, b):
    """a >= b componentwise  <=>  supp(b) subset of supp(a)"""
    return (a & b) == b


def dpt(S, n=4, size_reduce=True):
    """Xiang Algorithm 2 (SboxDivisionTrail). Returns {k: sorted list of u}."""
    P = prod_anf(S, n)
    table = {}
    for k in range(1 << n):
        Kbar = [u for u in range(1 << n) if any(dominates(m, k) for m in P[u])]
        if size_reduce:
            K = [u for u in Kbar if not any(v != u and dominates(u, v) for v in Kbar)]
        else:
            K = Kbar
        table[k] = sorted(K)
    return table


def trail_points(S, n=4):
    """Trails as binary points (a_{n-1}..a_0, b_{n-1}..b_0)."""
    T = dpt(S, n)
    pts = set()
    for k, Ks in T.items():
        for u in Ks:
            pts.add(tuple([(k >> i) & 1 for i in range(n - 1, -1, -1)] +
                          [(u >> i) & 1 for i in range(n - 1, -1, -1)]))
    return sorted(pts)


# ----------------------------------------------------------------- inequality sets
# Variable order in every inequality below: (a3, a2, a1, a0, b3, b2, b1, b0, const)
# meaning  sum_i coef_i * var_i + const >= 0.
# These are the greedy-reduced exact sets from the MILP specification; verify_ineqs()
# re-checks them exhaustively over {0,1}^8 before any use.
GIFT_INEQ = [
    (1, 1, 1, 1, -1, -1, -1, -1, 0),
    (-3, -3, -5, -4, 2, 3, 1, 1, 8),
    (-3, -2, 3, -1, -1, -2, -4, 3, 7),
    (-3, -1, -1, -2, 6, 5, 3, 3, 0),
    (0, 0, 0, 3, -1, -2, -1, -1, 2),
    (0, -1, 0, -2, -1, 1, 2, -2, 4),
    (1, 0, 0, -1, 1, -1, -2, -1, 3),
    (-3, -1, -5, -6, 2, 1, 5, 3, 8),
    (0, -3, -2, -1, 2, 3, 2, 1, 2),
    (0, 1, 1, 3, -3, -1, -2, -2, 3),
    (0, 1, 3, 0, -2, -2, -1, -1, 2),
    (-1, -3, -1, -4, 2, -1, 1, 3, 6),
    (-1, 0, -2, -2, -1, 1, 0, 2, 4),
    (0, 1, -1, -1, 1, -1, 1, 0, 2),
]
BAK_INEQ = [
    (1, 1, 1, 1, -1, -1, -1, -1, 0),
    (-2, -1, -1, -1, 2, 2, 2, 2, 0),
    (-1, -2, -3, -3, 2, 1, 1, 1, 4),
    (1, -1, -1, 3, -1, -2, -2, -1, 4),
    (2, -1, 3, -1, -1, -1, -2, -1, 3),
    (1, 2, 0, 0, -2, -1, -1, -1, 2),
    (-2, -3, -2, -3, 1, 1, 2, 1, 5),
    (-1, -3, -3, -2, 1, 2, 2, 1, 4),
]
# DEFAULT-LAYER S-box: 53 size-reduced trails.  The facets of the convex hull of the 53
# trail points (pycddlib), reduced greedily (each step keeps the facet that removes the
# most remaining impossible points); mine_default/ineq_default.py regenerates this list
# and selftest.py checks it is exact over {0,1}^8.
DEFAULT_INEQ = [
    (1, 1, 1, 1, -1, -1, -1, -1, 0),
    (-1, -2, -2, -1, 2, 1, 2, 1, 1),
    (1, 5, -1, 1, -3, -2, -3, -2, 4),
    (1, -1, 5, 1, -3, -2, -3, -2, 4),
    (-1, 0, 0, -1, 1, 1, 1, 1, 0),
    (-1, -1, -1, -1, 0, 1, 0, 1, 2),
    (-1, 0, 0, 1, 0, 1, 1, -1, 1),
    (1, 0, 0, -1, 1, -1, 0, 1, 1),
    (1, 0, 1, 0, -1, 0, -1, -1, 1),
    (-1, 0, 0, 1, -1, -1, -1, 1, 2),
]


def sat(ineq, p):
    return sum(ineq[i] * p[i] for i in range(8)) + ineq[8] >= 0


def verify_ineqs(ineqs, S):
    """Exhaustive check over {0,1}^8: feasible set == trail set."""
    want = set(trail_points(S))
    got = set(p for p in itertools.product([0, 1], repeat=8) if all(sat(l, p) for l in ineqs))
    return got == want, len(want), len(got)


def nogood_cuts(S, size_reduce=True):
    """
    Solver-agnostic exact model: one no-good cut per impossible point,
        sum_{i: p_i=0} z_i - sum_{i: p_i=1} z_i + wt(p) - 1 >= 0.
    With size_reduce=False this encodes the UNREDUCED division trail table, which is
    used only as an independent cross-check of the SizeReduce step.
    """
    T = dpt(S, 4, size_reduce=size_reduce)
    want = set()
    for k, Ks in T.items():
        for u in Ks:
            want.add(tuple([(k >> i) & 1 for i in range(3, -1, -1)] +
                           [(u >> i) & 1 for i in range(3, -1, -1)]))
    cuts = []
    for p in itertools.product([0, 1], repeat=8):
        if p in want:
            continue
        cuts.append(tuple(1 - 2 * p[i] for i in range(8)) + (sum(p) - 1,))
    return cuts


def sizereduce_is_monotone(S, n=4):
    """
    The lemma that makes the size-reduced table safe to use inside a multi-round model:
        k1 >= k2  =>  every u in K(k1) dominates some u' in K(k2).
    Together with '0 in K(k) only for k = 0' it gives, by induction over rounds,
    reachable_full subset upward-closure(reachable_reduced) and
    reachable_reduced subset reachable_full, so any DOWNWARD-CLOSED question
    ("is some reachable vector <= u", "is e_j reachable") has the same answer
    under both tables.
    """
    T = dpt(S, n)
    for k1 in range(1 << n):
        for k2 in range(1 << n):
            if not dominates(k1, k2):
                continue
            for u in T[k1]:
                if not any(dominates(u, up) for up in T[k2]):
                    return False, (k1, k2, u)
    return True, None


# ----------------------------------------------------------------- cipher registry
# n = state size in bits (n // 4 S-boxes per layer); an entry without "n" is 128-bit.
# GIFT-64 uses the GIFT-128 S-box (hence the same trail table and inequalities) on 16
# S-boxes and PermBits P64.  "default" is the DEFAULT-LAYER (the part of DEFAULT the
# FP-9 / FP-10 attacks fault): its S-box on 32 S-boxes and P128.
CIPHERS = {
    "gift128": dict(sbox=GIFT_S, ineq=GIFT_INEQ, perm=P128),
    "baksheesh": dict(sbox=BAK_S, ineq=BAK_INEQ, perm=P128),
    "gift64": dict(sbox=GIFT_S, ineq=GIFT_INEQ, perm=P64, n=64),
    "default": dict(sbox=DEFAULT_S, ineq=DEFAULT_INEQ, perm=P128),
}


# ----------------------------------------------------------------- linear-mask absorption
def lambda_maxmons(S, lam, n=4):
    """
    Maximal monomials of ANF(lambda . S). The set of input division vectors k that
    admit a trail k -> 'lambda.S unknown' is the downward closure generated by these.
    """
    f = []
    for x in range(1 << n):
        y = S[x]
        v = 0
        for i in range(n):
            if (lam >> i) & 1:
                v ^= (y >> i) & 1
        f.append(v)
    mons = anf_of(f, n)
    mons = set(m for m in mons if m != 0)  # constant term is irrelevant for parity over a cube
    maximal = [m for m in mons if not any(v != m and dominates(v, m) for v in mons)]
    return sorted(maximal), sorted(mons)


def lambda_feasible_k(S, lam, n=4):
    """k in F_2^n such that a trail k -> (lambda.S 'unknown') exists."""
    _, mons = lambda_maxmons(S, lam, n)
    return sorted(k for k in range(1 << n) if any(dominates(m, k) for m in mons))

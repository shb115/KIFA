"""Acceptance tests for the S-box layer of the model. Nothing else may run until this passes."""
import itertools
import sys

from dp_core import (GIFT_S, BAK_S, PRESENT_S, RECT_S, DEFAULT_S, GIFT_INEQ, BAK_INEQ,
                     DEFAULT_INEQ, dpt, trail_points, verify_ineqs, P128, P128_INV, P64,
                     P64_INV, anf_of, lambda_maxmons, sizereduce_is_monotone)

ok = True


def check(name, cond, extra=""):
    global ok
    print(("  PASS  " if cond else "  FAIL  ") + name + ("  " + extra if extra else ""))
    if not cond:
        ok = False


print("== 1. division trail tables (Xiang Algorithm 2)")
counts = {}
for nm, S in [("PRESENT", PRESENT_S), ("RECTANGLE", RECT_S), ("GIFT", GIFT_S),
              ("BAKSHEESH", BAK_S), ("DEFAULT", DEFAULT_S)]:
    T = dpt(S)
    counts[nm] = sum(len(v) for v in T.values())
# Xiang et al. report 47 for PRESENT (Table 4) and 49 for RECTANGLE (Table 5).
check("PRESENT has 47 size-reduced trails", counts["PRESENT"] == 47, str(counts["PRESENT"]))
check("RECTANGLE has 49 size-reduced trails", counts["RECTANGLE"] == 49, str(counts["RECTANGLE"]))
check("GIFT has 49 size-reduced trails", counts["GIFT"] == 49, str(counts["GIFT"]))
check("BAKSHEESH has 61 size-reduced trails", counts["BAKSHEESH"] == 61, str(counts["BAKSHEESH"]))
check("DEFAULT-LAYER has 53 size-reduced trails", counts["DEFAULT"] == 53, str(counts["DEFAULT"]))

# Xiang et al. ePrint 2016/857, Appendix B, Table 4 / Table 5, transcribed verbatim.
# Rows are k = (k3,k2,k1,k0); entries are u = (u3,u2,u1,u0), written as hex nibbles.
XIANG_T4_PRESENT = {
    0x0: [0x0],
    0x1: [0x1, 0x2, 0x4, 0x8], 0x2: [0x1, 0x2, 0x4, 0x8],
    0x3: [0x2, 0x4, 0x8],
    0x4: [0x1, 0x2, 0x4, 0x8],
    0x5: [0x2, 0x4, 0x8],
    0x6: [0x1, 0x2, 0x8],
    0x7: [0x2, 0x8],
    0x8: [0x1, 0x2, 0x4, 0x8],
    0x9: [0x2, 0x4, 0x8], 0xA: [0x2, 0x4, 0x8], 0xB: [0x2, 0x4, 0x8],
    0xC: [0x2, 0x4, 0x8], 0xD: [0x2, 0x4, 0x8],
    0xE: [0x5, 0xB, 0xE],
    0xF: [0xF],
}
XIANG_T5_RECTANGLE = {
    0x0: [0x0],
    0x1: [0x1, 0x2, 0x4, 0x8], 0x2: [0x1, 0x2, 0x4, 0x8],
    0x3: [0x1, 0x4, 0xA],
    0x4: [0x1, 0x2, 0x4, 0x8],
    0x5: [0x3, 0x4, 0x8], 0x6: [0x3, 0x4, 0x8],
    0x7: [0x3, 0x4, 0x9],
    0x8: [0x1, 0x2, 0x4, 0x8],
    0x9: [0x3, 0x5, 0x6, 0x8],
    0xA: [0x2, 0x5, 0x8],
    0xB: [0x6, 0xB, 0xD],
    0xC: [0x3, 0x4, 0x8],
    0xD: [0x6, 0xA, 0xD],
    0xE: [0x3, 0x5, 0x8],
    0xF: [0xF],
}
for nm, S, ref in [("PRESENT", PRESENT_S, XIANG_T4_PRESENT),
                   ("RECTANGLE", RECT_S, XIANG_T5_RECTANGLE)]:
    T = dpt(S)
    diff = [k for k in range(16) if sorted(T[k]) != sorted(ref[k])]
    check("%s table matches Xiang's published table row by row" % nm, not diff,
          "" if not diff else "rows differ: " +
          str([(hex(k), [hex(x) for x in T[k]], [hex(x) for x in ref[k]]) for k in diff]))

print("== 2. S-box inequality systems are EXACT over {0,1}^8")
for nm, S, L in [("GIFT", GIFT_S, GIFT_INEQ), ("BAKSHEESH", BAK_S, BAK_INEQ),
                 ("DEFAULT", DEFAULT_S, DEFAULT_INEQ)]:
    exact, nw, ng = verify_ineqs(L, S)
    check("%s: %d inequalities, feasible set == trail set" % (nm, len(L)), exact,
          "want %d got %d" % (nw, ng))

print("== 3. premises of the zero-propagation presolve")
for nm, S in [("GIFT", GIFT_S), ("BAKSHEESH", BAK_S), ("DEFAULT", DEFAULT_S)]:
    T = dpt(S)
    check("%s: K(0) == {0}" % nm, T[0] == [0])
    check("%s: 0 not in K(k) for any k != 0" % nm,
          all(0 not in T[k] for k in range(1, 16)))

# The DEFAULT S-box is new to this model, so the SizeReduce lemma that makes the reduced
# table safe inside a multi-round model (dp_core.sizereduce_is_monotone) is checked too.
mono, cex = sizereduce_is_monotone(DEFAULT_S)
check("DEFAULT: size-reduced table is monotone (k1 >= k2 => K(k1) dominated by K(k2))", mono,
      "" if mono else str(cex))

print("== 4. bit permutation")
check("P128 is a bijection", sorted(P128) == list(range(128)))
check("P128_INV inverts P128", all(P128_INV[P128[i]] == i for i in range(128)))
check("P128 preserves i mod 4", all(P128[i] % 4 == i % 4 for i in range(128)))
check("P64 (GIFT-64) is a bijection", sorted(P64) == list(range(64)))
check("P64_INV inverts P64", all(P64_INV[P64[i]] == i for i in range(64)))
check("P64 preserves i mod 4", all(P64[i] % 4 == i % 4 for i in range(64)))
# (the BAKSHEESH table identity is asserted at import time in dp_core)

print("== 5. linear-mask absorption, BAKSHEESH lambda = 0x7  (y0+y1+y2)")
mx, mons = lambda_maxmons(BAK_S, 0x7)
check("ANF(y0+y1+y2) == x3 exactly", set(mons) == {0x8}, str([hex(m) for m in sorted(mons)]))
mxg, _ = lambda_maxmons(GIFT_S, 0x7)
check("GIFT lambda=0x7 is NOT linear", set(mxg) != {0x1} and set(mxg) != {0x2}
      and set(mxg) != {0x4} and set(mxg) != {0x8}, str([hex(m) for m in mxg]))


print("== 6. DEFAULT-LAYER affine components (the DIFA-Rent extension and the attacks' Stage 1) and linear structures")
inv = [0] * 16
for _x in range(16):
    inv[DEFAULT_S[_x]] = _x


def _deg_le1(S, u):
    f = [bin(u & S[x]).count("1") & 1 for x in range(16)]
    return all(bin(m).count("1") <= 1 for m in anf_of(f, 4))


aff_inv = [u for u in range(16) if _deg_le1(inv, u)]
aff_fwd = [a for a in range(16) if _deg_le1(DEFAULT_S, a)]
check("u.S^-1 has degree <= 1 exactly for u in {0,1,6,7,8,9,e,f}",
      aff_inv == [0x0, 0x1, 0x6, 0x7, 0x8, 0x9, 0xe, 0xf], str([hex(u) for u in aff_inv]))
check("a.S has degree <= 1 exactly for a in {0,1,4,5,a,b,e,f}",
      aff_fwd == [0x0, 0x1, 0x4, 0x5, 0xa, 0xb, 0xe, 0xf], str([hex(a) for a in aff_fwd]))
_, mons_e = lambda_maxmons(DEFAULT_S, 0xe)
check("ANF(y1+y2+y3) == x0 (+ const) exactly", set(mons_e) == {0x1}, str([hex(m) for m in mons_e]))


def _ls_space(S):
    """Linear structures: the a with S(x ^ a) ^ S(x) constant in x."""
    return [a for a in range(16) if len({S[x ^ a] ^ S[x] for x in range(16)}) == 1]


# Paper Section 2.2: LS(S) = {0,6,9,f} and LS(S^-1) = {0,5,a,f}, so d = 2.
check("LS(S) == {0,6,9,f} (d = 2)", _ls_space(DEFAULT_S) == [0x0, 0x6, 0x9, 0xf],
      str([hex(a) for a in _ls_space(DEFAULT_S)]))
check("LS(S^-1) == {0,5,a,f} (d = 2)", _ls_space(inv) == [0x0, 0x5, 0xa, 0xf],
      str([hex(a) for a in _ls_space(inv)]))

print()
print("SELFTEST " + ("PASSED" if ok else "FAILED"))
sys.exit(0 if ok else 1)

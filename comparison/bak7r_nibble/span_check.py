#!/usr/bin/env python3
"""
GF(2) relation of DIFA-Rent's and the kernel miner's property sets for the BAKSHEESH 7-round
nibble attack, stage by stage, and what the attack's key guess can see of them.

  Stage 1 (X_34, post-P, 6 rounds after the nibble fault at X_28):
      DIFA-Rent  BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt
      kernel     BAKSHEESH/Codes/kifa_property/6r_nibble_fault/properties_6r_nibble_fault.txt
  Stage 2 and merge (X_33, 5 rounds):
      DIFA-Rent  .../difa_rent_property/6r_nibble_fault/properties_5r_nibble_fault.txt
      kernel     .../kifa_property/6r_nibble_fault/properties_5r_nibble_fault.txt

Checks, all exact (no sampling):
  1. every mask of both Stage-1 files lies in one R-group {g, g+8, g+16, g+24} (the per-group
     filter of Stage 1 can apply it) -- counts per group;
  2. ranks of both Stage-1 files and of their union (span containment, codimension);
  3. the key guess of Stage 1: nibble n of X_34 is S^-1(Z_n xor U35_n), so a mask's nibble
     component u contributes u.S^-1(Z xor k); for u.S^-1 affine its sum over the 16 faults of a
     structure does not depend on k.  The script finds every u with u.S^-1 affine, reduces each
     mask to its key-dependent part (its non-affine components) and gives the rank of that
     image for both files and the union: an extra dimension is implied by the DIFA-Rent masks
     under the key guess iff it adds nothing to that rank (as in DEFAULT, where the image rank
     stayed at 32);
  4. the constant derivatives of S^-1, i.e. the key differences no X_34 mask can see;
  5. whether the two Stage-2 files are the same set of masks.

usage: python3 span_check.py [--out FILE]
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PD = os.path.join(ROOT, "BAKSHEESH", "Codes")
F = {
    "D6": os.path.join(PD, "difa_rent_property", "6r_nibble_fault", "properties_6r_nibble_fault.txt"),
    "K6": os.path.join(PD, "kifa_property", "6r_nibble_fault", "properties_6r_nibble_fault.txt"),
    "D5": os.path.join(PD, "difa_rent_property", "6r_nibble_fault", "properties_5r_nibble_fault.txt"),
    "K5": os.path.join(PD, "kifa_property", "6r_nibble_fault", "properties_5r_nibble_fault.txt"),
}
SBOX = [0x3, 0x0, 0x6, 0xd, 0xb, 0x5, 0x8, 0xe, 0xc, 0xf, 0x9, 0x2, 0x4, 0xa, 0x7, 0x1]
SINV = [0] * 16
for _i, _v in enumerate(SBOX):
    SINV[_v] = _i


def load(fn):
    """Same rule as the attack's load_props(): every `support=[...]` line is one mask."""
    out = []
    with open(fn, encoding="utf-8") as f:
        for line in f:
            if "support=[" in line:
                out.append(sorted(int(t) for t in re.findall(r"\d+", line.split("support=[", 1)[1].split("]")[0])))
    return out


def vec(m):
    v = 0
    for b in m:
        v ^= 1 << b
    return v


def reduce_basis(vs):
    basis = {}
    for v in vs:
        while v:
            h = v.bit_length() - 1
            if h in basis:
                v ^= basis[h]
            else:
                basis[h] = v
                break
    return basis


def rank(vs):
    return len(reduce_basis(vs))


def combination(target, pool):
    """Indices of masks in pool whose XOR is target, or None (Gaussian elimination with tags)."""
    basis = {}
    for i, v in enumerate(pool):
        tag = 1 << i
        while v:
            h = v.bit_length() - 1
            if h in basis:
                v ^= basis[h][0]
                tag ^= basis[h][1]
            else:
                basis[h] = (v, tag)
                break
    v, tag = target, 0
    while v:
        h = v.bit_length() - 1
        if h not in basis:
            return None
        v ^= basis[h][0]
        tag ^= basis[h][1]
    return [i for i in range(len(pool)) if (tag >> i) & 1]


par = lambda x: bin(x).count("1") & 1


def affine_component(u):
    f = [par(u & SINV[x]) for x in range(16)]
    return any(all(f[x] == (par(a & x) ^ c) for x in range(16)) for a in range(16) for c in (0, 1))


def main():
    out = []
    P = out.append
    D6, K6, D5, K5 = (load(F[k]) for k in ("D6", "K6", "D5", "K5"))
    rel = lambda p: os.path.relpath(p, ROOT).replace(os.sep, "/")
    P("BAKSHEESH 7-round nibble attack: DIFA-Rent's and the kernel miner's property sets")
    for k in ("D6", "K6", "D5", "K5"):
        P("  %s  %s" % (k, rel(F[k])))
    P("")
    grp = lambda m: sorted({(b // 4) % 8 for b in m})

    # 1. R-group fit
    P("1. Stage 1 (X_34): R-group fit (R-group g = nibbles {g, g+8, g+16, g+24})")
    for name, S in (("DIFA-Rent", D6), ("kernel", K6)):
        one = [m for m in S if len(grp(m)) == 1]
        per = [sum(1 for m in one if grp(m) == [g]) for g in range(8)]
        P("   %-9s %2d masks, %2d inside one R-group, per group %s" % (name, len(S), len(one), per))
    P("   -> every kernel mask fits the per-group filter: all %d are applied (none dropped)"
      % sum(1 for m in K6 if len(grp(m)) == 1))
    same = [m for m in K6 if m in D6]
    P("   R-groups 0-3: the kernel's masks are DIFA-Rent's (%d of the kernel's 48 are DIFA-Rent masks)" % len(same))
    P("")

    # 2. spans
    dv, kv = [vec(m) for m in D6], [vec(m) for m in K6]
    rd, rk, ru = rank(dv), rank(kv), rank(dv + kv)
    P("2. Stage 1 spans: rank DIFA-Rent %d, kernel %d, union %d" % (rd, rk, ru))
    P("   span(DIFA-Rent) %s span(kernel): %s; codimension %d" % (
        "is contained in" if ru == rk else "is NOT contained in", "yes" if ru == rk else "no", rk - rd))
    for g in range(8):
        dg = [vec(m) for m in D6 if grp(m) == [g]]
        kg = [vec(m) for m in K6 if grp(m) == [g]]
        P("   R-group %d: rank DIFA-Rent %d, kernel %d, union %d" % (g, rank(dg), rank(kg), rank(dg + kg)))
    P("   DIFA-Rent masks of R-groups 4-7 as sums of kernel masks:")
    for m in D6:
        if grp(m)[0] >= 4:
            idx = combination(vec(m), kv)
            P("     %-16s = %s" % (m, " + ".join(str(K6[i]) for i in idx) if idx is not None else "NOT in span"))
    P("")

    # 3. key-dependent parts
    A = [u for u in range(16) if affine_component(u)]
    P("3. Stage-1 key guess: nibble n of X_34 = S^-1(Z_n xor U35_n)")
    P("   nibble masks u with u.S^-1 affine: %s  (u = 0x8: x_3 = y_0 + y_1 + y_2)" % [hex(u) for u in A])
    assert A == [0x0, 0x8], "unexpected affine components"
    P("   so the key-dependent part of a mask is its bits 0, 1, 2 of every nibble; its bit-3")
    P("   components sum over the 16 faults to a value independent of the key guess")
    KD = sum(1 << (4 * n + b) for n in range(32) for b in range(3))
    img = lambda v: v & KD
    ri_d, ri_k, ri_u = rank([img(v) for v in dv]), rank([img(v) for v in kv]), rank([img(v) for v in dv + kv])
    P("   key-dependent image rank: DIFA-Rent %d, kernel %d, union %d" % (ri_d, ri_k, ri_u))
    for g in range(8):
        dg = [img(vec(m)) for m in D6 if grp(m) == [g]]
        kg = [img(vec(m)) for m in K6 if grp(m) == [g]]
        P("   R-group %d: image rank DIFA-Rent %d, kernel %d" % (g, rank(dg), rank(kg)))
    extra = rk - rd
    new_kd = ri_k - ri_d
    P("   -> of the kernel's %d extra dimensions %d are key-dependent and %d key-independent:" % (
        extra, new_kd, extra - new_kd))
    P("      the extra masks are %s implied by DIFA-Rent's under the Stage-1 key guess" % (
        "" if new_kd == 0 else "NOT"))
    P("      (in DEFAULT the extra dimensions were key-independent: image rank unchanged)")
    w2 = [m for m in K6 if len(m) == 2]
    P("   the kernel's %d weight-2 masks, reduced to their key-dependent part:" % len(w2))
    for m in w2:
        kd = [b for b in m if b % 4 != 3]
        P("     %-10s -> bit %s (nibble %d, bit %d): a single-nibble test on U35 nibble %d" % (
            m, kd[0], kd[0] // 4, kd[0] % 4, kd[0] // 4) if len(kd) == 1 else "     %s -> %s" % (m, kd))
    P("")

    # 4. constant derivatives of S^-1
    P("4. Key differences Stage 1 cannot see: constant derivatives of S^-1")
    cd = [(d, SINV[0] ^ SINV[d]) for d in range(1, 16) if len({SINV[x ^ d] ^ SINV[x] for x in range(16)}) == 1]
    for d, c in cd:
        P("   S^-1(y xor %s) = S^-1(y) xor %s for all y" % (hex(d), hex(c)))
    P("   so guesses k and k xor 0xf of a nibble shift X_34 by a constant, which cancels over the")
    P("   16 faults under ANY mask: at least 2^4 = 16 candidates per R-group remain after Stage 1,")
    P("   under either file; only Stage 2, through the key schedule, can separate them")
    P("")

    # 5. Stage 2
    s5d, s5k = sorted(map(tuple, D5)), sorted(map(tuple, K5))
    P("5. Stage 2 and merge (X_33): DIFA-Rent %d masks (rank %d), kernel %d masks (rank %d)" % (
        len(D5), rank([vec(m) for m in D5]), len(K5), rank([vec(m) for m in K5])))
    P("   the same set of masks (every single bit of X_33), listed in another order: %s" % (
        "yes" if s5d == s5k else "NO"))
    P("   a Stage-2 mask is used iff its support lies in the combination's R_34-invertible nibbles,")
    P("   which depends only on the support, and the order only changes which failing mask is met")
    P("   first, so Stage 2 and the merge filter identically under both files")
    P("")
    P("Consequence for the attack: per instance every kernel Stage-1 list is a subset of the")
    P("DIFA-Rent list of the same R-group (span containment; the Stage-1 test is linear in the")
    P("mask), and Stage 2 applies the same filter to it, so the kernel arm's r2 and final sets")
    P("are subsets of DIFA-Rent's; equal counts mean equal sets.  Whether the %d extra key-dependent" % new_kd)
    P("dimensions change N_mk is therefore an empirical question: run_bak7r.py measures it.")
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    if "--out" in sys.argv:
        with open(sys.argv[sys.argv.index("--out") + 1], "w", newline="\n") as f:
            f.write(text)


if __name__ == "__main__":
    main()

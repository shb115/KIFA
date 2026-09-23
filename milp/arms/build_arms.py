#!/usr/bin/env python3
"""
Rebuild ARM A / ARM B / ARM C with the DIFA-Rent one-round LS extension applied
at BOTH depths.  An earlier version of this artifact applied it only at the 7R stage.

Arm A  = DiFA (ACNS 2023)      : the balanced weight-1 masks (single output bits).
Arm B  = DIFA-Rent (2025/2053) : arm A at depth r, UNION the LS extension of the
                                 balanced bits at depth r-1.
Arm C  = the shipped kernel files, copied unchanged.

Sources, all read-only and all inside this artifact:
  milp/Results/arms/milp_r5_allpos.json  BAKSHEESH 5R byte, all 16 fault positions
  milp/Results/bak/milp_r{6,7}_*         BAKSHEESH 6R / 7R byte mining
  milp/Results/gift/milp_gurobi.json     GIFT-128 5R / 6R byte mining
  <cipher>/Codes/kifa_property/...       the shipped kernel-miner files (arm C)

By default the rebuilt arms are written to milp/Results/arms/rebuilt/ and NOT into
the attack property trees, so a rerun can never overwrite what the paper used.
Run with --check to compare the rebuild against the shipped files instead.
"""
import argparse
import json, os, re, sys, math, shutil
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
from dp_core import P128, P128_INV

ARTI = ROOT                                        # the artifact's own trees
RES  = os.path.join(MILP, "Results")
OUT  = os.path.join(RES, "arms", "rebuilt")        # overridden by --out

#: rebuilt path (relative to OUT) -> the shipped file it should reproduce
SHIPPED = {
    "A-DiFA/BAKSHEESH/7r_byte_fault":      "BAKSHEESH/Codes/difa_property/7r_byte_fault",
    "B-DIFA-Rent/BAKSHEESH/7r_byte_fault": "BAKSHEESH/Codes/difa_rent_property/7r_byte_fault",
    "C-kernel/BAKSHEESH/7r_byte_fault":    "BAKSHEESH/Codes/kifa_property/7r_byte_fault",
    "A-DiFA/GIFT128/6r_byte_fault":        "GIFT128/Codes/difa_property/6r_byte_fault",
    "B-DIFA-Rent/GIFT128/6r_byte_fault":   "GIFT128/Codes/difa_rent_property/6r_byte_fault",
    "C-kernel/GIFT128/6r_byte_fault":      "GIFT128/Codes/kifa_property/6r_byte_fault",
    "negative_control":                    "milp/Results/arms/negative_control",
}

BAK_S  = [0x3,0x0,0x6,0xd,0xb,0x5,0x8,0xe,0xc,0xf,0x9,0x2,0x4,0xa,0x7,0x1]
GIFT_S = [0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe]

log = []
def P(*a):
    s = " ".join(str(x) for x in a)
    print(s, flush=True)
    log.append(s)

def par(v): return bin(v).count("1") & 1

def ls_space(S):
    return [a for a in range(16) if a == 0 or len({S[x] ^ S[x ^ a] for x in range(16)}) == 1]

def affine_components(S):
    res = []
    for b in range(1, 16):
        f = [par(b & S[x]) for x in range(16)]
        for a in range(16):
            for c in (0, 1):
                if all(f[x] == (par(a & x) ^ c) for x in range(16)):
                    res.append((b, a, c))
    return res

# ---------------------------------------------------------------- GF(2)
def reduce_basis(vecs):
    basis = []
    for v in vecs:
        for u in basis:
            v = min(v, v ^ u)
        if v:
            basis.append(v); basis.sort(reverse=True)
    return basis

def rank(vecs): return len(reduce_basis(vecs))
def in_span(bs, t):
    for u in bs:
        t = min(t, t ^ u)
    return t == 0
def vec(sup):
    v = 0
    for b in sup: v |= 1 << b
    return v

def pick_independent(masks):
    """Greedy linearly-independent SUBSET of the ORIGINAL masks.

    Every shipped row therefore stays a genuine balanced mask that brute force can
    verify row by row -- unlike a Gaussian-reduced basis, whose rows are XOR
    combinations nobody mined.
    """
    kept, basis = [], []
    for m in masks:
        v = vec(m)
        t = v
        for u in basis:
            t = min(t, t ^ u)
        if t:
            kept.append(m); basis.append(t); basis.sort(reverse=True)
    return kept

# ---------------------------------------------------------------- parsing
def parse_props(fn):
    out = []
    for line in open(fn, encoding="utf-8"):
        m = re.search(r"support=\[([^\]]*)\]", line)
        if m:
            out.append(sorted(int(x) for x in m.group(1).replace(" ", "").split(",") if x))
    return out

def parse_allmasks(fn):
    d = {}
    for line in open(fn):
        if line.startswith("#") or not line.strip(): continue
        f = line.split()
        d.setdefault(int(f[0]), set()).add((int(f[1]), int(f[2])))
    return d

# ---------------------------------------------------------------- arm builders
LOG2 = {1: 0, 2: 1, 4: 2, 8: 3}

def arm_a_bits(masks):
    """MILP-proved single OUTPUT BIT masks -> POST-P bit indices."""
    return sorted(P128[4 * nb + LOG2[lam]] for (nb, lam) in masks if lam in LOG2)

def ls_extend(postp_bits, Perm=P128):
    """DIFA-Rent one-round LS extension for BAKSHEESH.

    post-P bit j of N^t is input bit j%4 of the round-(t+1) S-box j//4.
    The S-box satisfies 0x7.S(x) = x3, so a balanced bit 4n+3 at N^t makes
    y0+y1+y2 of S-box n balanced at the round-(t+1) S-box output, i.e. the post-P
    mask {P(4n), P(4n+1), P(4n+2)} is balanced at N^(t+1).
    """
    bits = set(postp_bits)
    return [sorted(Perm[4 * n + i] for i in range(3))
            for n in range(32) if (4 * n + 3) in bits]

# ---------------------------------------------------------------- writer
TOKEN = "support" + "=["

def write_file(path, header_lines, props):
    for h in header_lines:
        assert TOKEN not in h, "header would be mis-parsed as a property: " + h
    assert len(props) <= 128, "%s: %d properties exceeds MAX_PROPS=128" % (path, len(props))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        for h in header_lines:
            f.write(("# " + h).rstrip() + "\n")
        f.write("\n")
        for i, s in enumerate(props):
            f.write("[Prop %d] weight=%d\n" % (i, len(s)))
            f.write("    %s%s]\n" % (TOKEN, ", ".join(str(x) for x in s)))
    got = sum(1 for line in open(path) if TOKEN in line)
    assert got == len(props), "%s: loader would see %d, not %d" % (path, got, len(props))
    return path

def wdist(props): return dict(sorted(Counter(len(p) for p in props).items()))

def span_relation(armprops, kernprops):
    a = reduce_basis([vec(p) for p in armprops])
    k = reduce_basis([vec(p) for p in kernprops])
    u = rank([vec(p) for p in armprops] + [vec(p) for p in kernprops])
    ra, rk = len(a), len(k)
    if ra == rk == u:   rel = "equal"
    elif u == rk:       rel = "strict subset of kernel span"
    elif u == ra:       rel = "strict superset of kernel span"
    else:               rel = "incomparable"
    return rel, ra, rk, u

COMMON = ["",
          "Supports are POST-P bit indices, the same coordinate as the kernel-miner",
          "property file this file replaces.  Rows are linearly independent over GF(2)",
          "and every row is a mask that was itself mined/derived -- no Gaussian-reduced",
          "combinations.  Loader contract: MAX_PROPS = 128, one support line per property.",
          "No comment line in this header contains the loader's token."]

SUMMARY = {}
def record(key, setting, arm, props, kernprops, derivation, runnable=True):
    rel, ra, rk, u = span_relation(props, kernprops) if kernprops else ("n/a", rank([vec(p) for p in props]), 0, 0)
    SUMMARY[key] = dict(setting=setting, arm=arm, count=len(props), rank=ra,
                        kernel_rank=rk, union_rank=u, relation=rel,
                        weights=wdist(props), derivation=derivation, runnable=runnable)
    P("  %-34s %-14s n=%3d rank=%3d  weights=%-18s  vs kernel: %s (rank_k=%d, rank_union=%d)"
      % (setting, arm, len(props), ra, wdist(props), rel, rk, u))

# ================================================================== main
def main():
    P("=" * 100)
    P("S-BOX LINEAR-STRUCTURE FACTS (recomputed from the artifact's own tables)")
    P("=" * 100)
    for name, S in (("BAKSHEESH", BAK_S), ("GIFT-128", GIFT_S)):
        lss, ac = ls_space(S), affine_components(S)
        P("  %-10s LS space = %s  => d = %d" % (name, lss, int(math.log2(len(lss)))))
        P("  %-10s exactly-affine output components: %s"
          % (name, ", ".join("b=0x%x -> a=0x%x, c=%d" % t for t in ac) if ac else "NONE"))
    assert ls_space(GIFT_S) == [0] and affine_components(GIFT_S) == []
    assert ls_space(BAK_S) == [0, 8] and [t[0] for t in affine_components(BAK_S)] == [7]
    P("")

    # ------------------------------------------------------- BAKSHEESH data
    r5j = json.load(open(os.path.join(RES, "arms", "milp_r5_allpos.json")))
    r5 = {int(k): {tuple(x) for x in v["proved"]} for k, v in r5j.items()}
    BAK = os.path.join(RES, "bak")
    r6 = parse_allmasks(os.path.join(BAK, "milp_r6_allmasks.txt"))
    r7 = parse_allmasks(os.path.join(BAK, "milp_r7_allmasks.txt"))
    j6 = json.load(open(os.path.join(BAK, "milp_r6_posinv.json")))
    j7 = json.load(open(os.path.join(BAK, "milp_r7_posinv.json")))
    r6_posinv = {(int(k), l) for k, v in j6.items() for l in v}
    r7_posinv = {(int(k), l) for k, v in j7.items() for l in v}
    r5_posinv = set.intersection(*(r5[b] for b in range(16)))
    assert r6_posinv == set.intersection(*(r6[b] for b in range(16)))
    assert r7_posinv == set.intersection(*(r7[b] for b in range(16)))

    P("=" * 100)
    P("STEP 1 RESULT -- BAKSHEESH 5R BYTE (newly mined here; byte fault at N^27, masks at N^32)")
    P("=" * 100)
    for b in range(16):
        assert len(r5[b]) == 480, b
    P("  per-position: %s" % ", ".join("b%d:%d" % (b, len(r5[b])) for b in range(0, 16, 4)) + " ... (all 16 = 480/480)")
    P("  position-invariant intersection: %d of 480 masks, rank %d"
      % (len(r5_posinv), rank([1 << (4 * nb + i) for (nb, lam) in r5_posinv for i in range(4) if lam >> i & 1] or [0])))
    A_bak_5r_b0 = arm_a_bits(r5[0])
    A_bak_5r_pi = arm_a_bits(r5_posinv)
    P("  balanced SINGLE BITS at 5R byte0  : %d of 128" % len(A_bak_5r_b0))
    P("  balanced SINGLE BITS 5R posinv    : %d of 128" % len(A_bak_5r_pi))
    x3_b0 = sorted(n for n in range(32) if (4 * n + 3) in set(A_bak_5r_b0))
    x3_pi = sorted(n for n in range(32) if (4 * n + 3) in set(A_bak_5r_pi))
    P("  LS-extension availability: an extension for S-box n needs post-P bit 4n+3 balanced.")
    P("    available at byte 0          : %d of 32  -> S-boxes %s" % (len(x3_b0), x3_b0 if len(x3_b0) < 32 else "ALL 0..31"))
    P("    available position-invariantly: %d of 32  -> S-boxes %s" % (len(x3_pi), x3_pi if len(x3_pi) < 32 else "ALL 0..31"))
    assert len(x3_b0) == 32 and len(x3_pi) == 32
    P("  => ALL 32 LS extensions are available, at every fault byte position.")
    P("")

    # ------------------------------------------------------- GIFT data
    gm = json.load(open(os.path.join(RES, "gift", "milp_gurobi.json")))
    g5 = {tuple(x) for x in gm["r5_b0"]["mined"]}
    g6 = {tuple(x) for x in gm["r6_b0"]["mined"]}

    # ------------------------------------------------------- arm A sets
    A_bak_6r_b0 = arm_a_bits(r6[0]);   A_bak_6r_pi = arm_a_bits(r6_posinv)
    A_bak_7r_b0 = arm_a_bits(r7[0])
    A_gift_5r   = arm_a_bits(g5);      A_gift_6r   = arm_a_bits(g6)

    # ------------------------------------------------------- kernel files
    KF = {
      "bak7":   os.path.join(ARTI, "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_7r_byte_fault.txt"),
      "bak6":   os.path.join(ARTI, "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_6r_byte_fault.txt"),
      "bak6pi": os.path.join(ARTI, "BAKSHEESH/Codes/kifa_property/7r_byte_fault/properties_6r_posinv.txt"),
      "gift6":  os.path.join(ARTI, "GIFT128/Codes/kifa_property/6r_byte_fault/properties_6r_byte_fault.txt"),
      "gift5":  os.path.join(ARTI, "GIFT128/Codes/kifa_property/6r_byte_fault/properties_5r_byte_fault.txt"),
    }
    kern = {k: parse_props(v) for k, v in KF.items()}

    P("=" * 100)
    P("RE-VERIFICATION of the claims the task says not to trust blindly")
    P("=" * 100)
    for nm, arm, kk in (("BAK 6R byte0", A_bak_6r_b0, "bak6"), ("BAK 6R posinv", A_bak_6r_pi, "bak6pi"),
                        ("BAK 7R byte0", A_bak_7r_b0, "bak7"),
                        ("GIFT 6R byte0", A_gift_6r, "gift6"), ("GIFT 5R byte0", A_gift_5r, "gift5")):
        props = kern[kk]
        bs = reduce_basis([vec(p) for p in props])
        w1 = sorted(p[0] for p in props if len(p) == 1)
        units = sorted(j for j in range(128) if in_span(bs, 1 << j))
        P("  %-14s arm A=%3d | kernel n=%3d rank=%3d w=%-16s | kernel w1 rows=%3d | units in kernel span=%3d | arm A == kernel w1: %s"
          % (nm, len(arm), len(props), len(bs), wdist(props), len(w1), len(units), arm == w1))
        assert arm == w1 == units, nm
    missing6 = sorted(set(range(128)) - set(A_bak_6r_b0))
    P("  bits bit-level MILP cannot state at 6R byte0: %s" % missing6)
    P("  kernel 6R weight-2 rows: %s" % [p for p in kern["bak6"] if len(p) == 2])
    P("")

    # ------------------------------------------------------- LS ground truth
    P("=" * 100)
    P("LS-EXTENSION GROUND-TRUTH TEST (artifact's own difa_rent nibble files)")
    P("=" * 100)
    dr5 = parse_props(os.path.join(ARTI, "BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_5r_nibble_fault.txt"))
    dr6 = parse_props(os.path.join(ARTI, "BAKSHEESH/Codes/difa_rent_property/6r_nibble_fault/properties_6r_nibble_fault.txt"))
    got = ls_extend(sorted(p[0] for p in dr5 if len(p) == 1))
    same = sorted(map(tuple, got)) == sorted(map(tuple, dr6))
    P("  ls_extend(difa_rent 5R nibble, %d bits) -> %d masks;  identical to the artifact's 6R nibble file: %s"
      % (len(dr5), len(got), same))
    assert same
    P("")

    # ------------------------------------------------------- build the arms
    ext7_b0 = ls_extend(A_bak_6r_b0)      # 6R bits -> 7R masks  (as before)
    ext7_pi = ls_extend(A_bak_6r_pi)
    ext6_b0 = ls_extend(A_bak_5r_b0)      # 5R bits -> 6R masks  (THE FIX)
    ext6_pi = ls_extend(A_bak_5r_pi)
    P("  LS extension 6R bits -> 7R masks : byte0 %d, posinv %d  (== kernel 7R file: %s / %s)"
      % (len(ext7_b0), len(ext7_pi),
         sorted(map(tuple, ext7_b0)) == sorted(map(tuple, kern["bak7"])),
         sorted(map(tuple, ext7_pi)) == sorted(map(tuple, kern["bak7"]))))
    P("  LS extension 5R bits -> 6R masks : byte0 %d, posinv %d   <-- the depth the earlier version skipped"
      % (len(ext6_b0), len(ext6_pi)))
    kb6 = reduce_basis([vec(p) for p in kern["bak6"]])
    kb6pi = reduce_basis([vec(p) for p in kern["bak6pi"]])
    ab6 = reduce_basis([vec([b]) for b in A_bak_6r_b0])
    ab6pi = reduce_basis([vec([b]) for b in A_bak_6r_pi])
    P("  of those 32 6R masks: outside span(arm A) byte0 = %d, posinv = %d ; outside span(kernel) byte0 = %d, posinv = %d"
      % (sum(1 for m in ext6_b0 if not in_span(ab6, vec(m))),
         sum(1 for m in ext6_pi if not in_span(ab6pi, vec(m))),
         sum(1 for m in ext6_b0 if not in_span(kb6, vec(m))),
         sum(1 for m in ext6_pi if not in_span(kb6pi, vec(m)))))
    P("")

    B_bak_7r    = pick_independent(ext7_b0)                              # arm A is empty at 7R
    B_bak_6r_b0 = pick_independent([[b] for b in A_bak_6r_b0] + ext6_b0)
    B_bak_6r_pi = pick_independent([[b] for b in A_bak_6r_pi] + ext6_pi)

    P("=" * 100)
    P("STEP 3 -- COUNT / RANK / WEIGHTS / SPAN vs KERNEL")
    P("=" * 100)
    record("A_bak7",  "BAKSHEESH 7R byte (Stage 1)",  "A DiFA", [], kern["bak7"],
           "weight-1 masks MILP proves balanced at 7R: none (all 32 proved masks are weight-3 lambda=0x7)", False)
    record("B_bak7",  "BAKSHEESH 7R byte (Stage 1)",  "B DIFA-Rent", B_bak_7r, kern["bak7"],
           "LS extension of the 32 balanced 6R bits 4n+3")
    record("C_bak7",  "BAKSHEESH 7R byte (Stage 1)",  "C kernel", kern["bak7"], kern["bak7"], "shipped artifact file")

    record("A_bak6",  "BAKSHEESH 6R byte (Stage 2)",  "A DiFA", [[b] for b in A_bak_6r_b0], kern["bak6"],
           "weight-1 masks MILP proves balanced at 6R byte 0")
    record("B_bak6",  "BAKSHEESH 6R byte (Stage 2)",  "B DIFA-Rent", B_bak_6r_b0, kern["bak6"],
           "arm A at 6R UNION LS extension of the 128 balanced 5R bits")
    record("C_bak6",  "BAKSHEESH 6R byte (Stage 2)",  "C kernel", kern["bak6"], kern["bak6"], "shipped artifact file")

    record("A_bak6pi","BAKSHEESH 6R posinv (Stage 2)","A DiFA", [[b] for b in A_bak_6r_pi], kern["bak6pi"],
           "weight-1 masks MILP proves balanced at 6R for all 16 fault bytes")
    record("B_bak6pi","BAKSHEESH 6R posinv (Stage 2)","B DIFA-Rent", B_bak_6r_pi, kern["bak6pi"],
           "arm A posinv UNION LS extension of the 5R position-invariant bits")
    record("C_bak6pi","BAKSHEESH 6R posinv (Stage 2)","C kernel", kern["bak6pi"], kern["bak6pi"], "shipped artifact file")

    record("A_gift6", "GIFT-128 6R byte (Stage 1)",   "A DiFA", [[b] for b in A_gift_6r], kern["gift6"],
           "weight-1 masks MILP proves balanced at 6R")
    record("B_gift6", "GIFT-128 6R byte (Stage 1)",   "B DIFA-Rent", [[b] for b in A_gift_6r], kern["gift6"],
           "S-box is LS-free (d=0), no exactly-affine component: arm B == arm A")
    record("C_gift6", "GIFT-128 6R byte (Stage 1)",   "C kernel", kern["gift6"], kern["gift6"], "shipped artifact file")

    record("A_gift5", "GIFT-128 5R byte (Stage 2)",   "A DiFA", [[b] for b in A_gift_5r], kern["gift5"],
           "weight-1 masks MILP proves balanced at 5R")
    record("B_gift5", "GIFT-128 5R byte (Stage 2)",   "B DIFA-Rent", [[b] for b in A_gift_5r], kern["gift5"],
           "S-box is LS-free (d=0): arm B == arm A")
    record("C_gift5", "GIFT-128 5R byte (Stage 2)",   "C kernel", kern["gift5"], kern["gift5"], "shipped artifact file")
    P("")

    # ================================================================ WRITE
    ab = os.path.join(OUT, "A-DiFA/BAKSHEESH/7r_byte_fault")
    ag = os.path.join(OUT, "A-DiFA/GIFT128/6r_byte_fault")
    bb = os.path.join(OUT, "B-DIFA-Rent/BAKSHEESH/7r_byte_fault")
    bg = os.path.join(OUT, "B-DIFA-Rent/GIFT128/6r_byte_fault")
    cb = os.path.join(OUT, "C-kernel/BAKSHEESH/7r_byte_fault")
    cg = os.path.join(OUT, "C-kernel/GIFT128/6r_byte_fault")

    w = []
    w.append(write_file(ab + "/properties_7r_byte_fault.txt", [
      "ARM A (DiFA, ACNS 2023) -- BAKSHEESH 7R at N^34, byte fault at N^27.  STAGE 1.",
      "",
      "DiFA decides INDIVIDUAL OUTPUT BITS, so its output is the balanced weight-1 masks.",
      "At 7R the MILP proves 32 of 480 single-S-box masks balanced and every one of them is",
      "the weight-3 mask lambda=0x7; not one single output bit of N^34 is proved balanced.",
      "THIS SET IS THEREFORE EMPTY -- arm A cannot supply Stage 1 of this attack.",
      "That is the measurement.  No substitute set from another arm has been placed here.",
    ] + COMMON, []))
    w.append(write_file(ab + "/properties_6r_byte_fault.txt", [
      "ARM A (DiFA, ACNS 2023) -- BAKSHEESH 6R at N^33, byte fault at N^27, byte 0.  STAGE 2.",
      "Balanced single output bits (lambda in {1,2,4,8}) from milp/Results/bak/milp_r6_allmasks.txt.",
      "Listed as post-P bit P(4n + log2 lambda).  Count %d = rank %d, all weight 1."
        % (len(A_bak_6r_b0), len(A_bak_6r_b0)),
    ] + COMMON, [[b] for b in A_bak_6r_b0]))
    w.append(write_file(ab + "/properties_6r_posinv.txt", [
      "ARM A (DiFA, ACNS 2023) -- BAKSHEESH 6R at N^33, POSITION-INVARIANT.  STAGE 2.",
      "Single output bits proved balanced for EVERY one of the 16 fault byte positions.",
      "Count %d = rank %d, all weight 1." % (len(A_bak_6r_pi), len(A_bak_6r_pi)),
    ] + COMMON, [[b] for b in A_bak_6r_pi]))
    w.append(write_file(ag + "/properties_6r_byte_fault.txt", [
      "ARM A (DiFA, ACNS 2023) -- GIFT-128 6R, byte fault at X_32, byte 0.  STAGE 1, applied at X_38.",
      "Balanced single output bits from milp/Results/gift/milp_gurobi.json key r6_b0.",
      "Count %d = rank %d, all weight 1." % (len(A_gift_6r), len(A_gift_6r)),
      "The kernel ships 38 rows; its 2 extra rows are weight-2 ([24,57] and [25,120]).",
    ] + COMMON, [[b] for b in A_gift_6r]))
    w.append(write_file(ag + "/properties_5r_byte_fault.txt", [
      "ARM A (DiFA, ACNS 2023) -- GIFT-128 5R, byte fault at X_32, byte 0.  STAGE 2, applied at X_37.",
      "Balanced single output bits from milp/Results/gift/milp_gurobi.json key r5_b0.",
      "Count %d = rank %d, all weight 1." % (len(A_gift_5r), len(A_gift_5r)),
    ] + COMMON, [[b] for b in A_gift_5r]))

    w.append(write_file(bb + "/properties_7r_byte_fault.txt", [
      "ARM B (DIFA-Rent, ePrint 2025/2053) -- BAKSHEESH 7R at N^34, byte fault at N^27.  STAGE 1.",
      "",
      "Arm A at 7R is empty, so this set is exactly the one-round LS extension of the 6R",
      "balanced bits.  BAKSHEESH's S-box has LS space {0x0,0x8} (d=1) and the unique",
      "exactly-affine output component lambda=0x7, i.e. y0+y1+y2 = x3.  A balanced post-P",
      "bit 4n+3 at N^33 is input bit x3 of round-34 S-box n, so the post-P mask",
      "{P(4n),P(4n+1),P(4n+2)} is balanced at N^34.",
      "All 32 6R bits 4n+3 are balanced (byte 0 and position-invariantly), so all 32",
      "extensions exist.  Count %d = rank %d, all weight 3." % (len(B_bak_7r), len(B_bak_7r)),
    ] + COMMON, B_bak_7r))
    w.append(write_file(bb + "/properties_6r_byte_fault.txt", [
      "ARM B (DIFA-Rent, ePrint 2025/2053) -- BAKSHEESH 6R at N^33, byte fault at N^27, byte 0.  STAGE 2.",
      "",
      "arm A at 6R (%d balanced single bits) UNION the LS extension of the 5R balanced bits." % len(A_bak_6r_b0),
      "BAKSHEESH 5R byte was mined for this build: 480/480 masks balanced at every fault",
      "byte position, so all 128 single bits and hence all 32 LS extensions are available.",
      "Of the 32 extended masks, %d are outside span(arm A); adding them lifts the rank from"
        % sum(1 for m in ext6_b0 if not in_span(ab6, vec(m))),
      "%d to %d, which is exactly the kernel's rank.  The two extra dimensions are the ones"
        % (len(A_bak_6r_b0), len(B_bak_6r_b0)),
      "the kernel states as the weight-2 rows [14,109] and [77,110].",
      "Count %d = rank %d; weights %s." % (len(B_bak_6r_b0), len(B_bak_6r_b0), wdist(B_bak_6r_b0)),
    ] + COMMON, B_bak_6r_b0))
    w.append(write_file(bb + "/properties_6r_posinv.txt", [
      "ARM B (DIFA-Rent, ePrint 2025/2053) -- BAKSHEESH 6R at N^33, POSITION-INVARIANT.  STAGE 2.",
      "",
      "arm A posinv (%d bits) UNION the LS extension of the 5R position-invariant balanced bits." % len(A_bak_6r_pi),
      "The 5R byte mining gives 480/480 at all 16 positions, so the intersection is the full",
      "set and all 32 extensions are available position-invariantly.",
      "Count %d = rank %d; weights %s." % (len(B_bak_6r_pi), len(B_bak_6r_pi), wdist(B_bak_6r_pi)),
    ] + COMMON, B_bak_6r_pi))
    w.append(write_file(bg + "/properties_6r_byte_fault.txt", [
      "ARM B (DIFA-Rent, ePrint 2025/2053) -- GIFT-128 6R, byte fault at X_32, byte 0.  STAGE 1, applied at X_38.",
      "GIFT-128's S-box is LS-free: LS space = {0x0} (d = 0) and it has NO exactly-affine",
      "output component, so the one-round extension has nothing to extend with and arm B",
      "is identical to arm A here.  Count %d = rank %d, all weight 1." % (len(A_gift_6r), len(A_gift_6r)),
    ] + COMMON, [[b] for b in A_gift_6r]))
    w.append(write_file(bg + "/properties_5r_byte_fault.txt", [
      "ARM B (DIFA-Rent, ePrint 2025/2053) -- GIFT-128 5R, byte fault at X_32, byte 0.  STAGE 2, applied at X_37.",
      "LS-free S-box: arm B == arm A.  Count %d = rank %d, all weight 1." % (len(A_gift_5r), len(A_gift_5r)),
    ] + COMMON, [[b] for b in A_gift_5r]))

    for d, k in ((cb + "/properties_7r_byte_fault.txt", "bak7"),
                 (cb + "/properties_6r_byte_fault.txt", "bak6"),
                 (cb + "/properties_6r_posinv.txt", "bak6pi"),
                 (cg + "/properties_6r_byte_fault.txt", "gift6"),
                 (cg + "/properties_5r_byte_fault.txt", "gift5")):
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copyfile(KF[k], d); w.append(d)

    # ---- negative control: same construction with P^-1 in place of P ----
    nc = pick_independent([[b] for b in A_bak_6r_b0] + ls_extend(A_bak_5r_b0, Perm=P128_INV))
    w.append(write_file(os.path.join(OUT, "negative_control",
                                     "properties_6r_byte_fault_PINV.txt"), [
      "NEGATIVE CONTROL -- NOT AN ARM.  Arm B's BAKSHEESH 6R byte set rebuilt with P^-1",
      "substituted for P in the LS extension.  If the coordinate frame matters, brute force",
      "must REJECT the weight-3 rows of this file.  A pass here would mean the validation is blind.",
    ] + COMMON, nc))

    P("=" * 100)
    P("FILES WRITTEN (%d) + 1 negative control" % len(w))
    P("=" * 100)
    for p in w: P("  " + os.path.relpath(p, ROOT).replace(os.sep, "/"))

    json.dump(dict(summary=SUMMARY,
                   bak5r=dict(per_position={str(b): len(r5[b]) for b in range(16)},
                              posinv=len(r5_posinv),
                              bits_byte0=len(A_bak_5r_b0), bits_posinv=len(A_bak_5r_pi),
                              ls_extensions_available_byte0=len(x3_b0),
                              ls_extensions_available_posinv=len(x3_pi))),
              open(os.path.join(OUT, "arms_summary.json"), "w", newline="\n"), indent=1)
    open(os.path.join(OUT, "build.log"), "w", newline="\n").write("\n".join(log) + "\n")
    P("")
    P("summary -> %s"
      % os.path.relpath(os.path.join(OUT, "arms_summary.json"), ROOT).replace(os.sep, "/"))
    return w


def supports(path):
    """The property data of a file, ignoring its header prose."""
    return sorted(tuple(s) for s in parse_props(path))


def check(out):
    """Compare a rebuild under `out` against the files the artifact ships."""
    print("=" * 100)
    print("CHECK -- rebuilt arms vs the files this artifact ships")
    print("=" * 100)
    ok = True
    for rel, shipped in sorted(SHIPPED.items()):
        d = os.path.join(out, rel)
        if not os.path.isdir(d):
            print("  %-40s MISSING in the rebuild" % rel); ok = False; continue
        for fn in sorted(os.listdir(d)):
            a, b = os.path.join(d, fn), os.path.join(ROOT, shipped, fn)
            if not os.path.exists(b):
                print("  %-52s no shipped counterpart" % (rel + "/" + fn)); ok = False; continue
            same_data = supports(a) == supports(b)
            same_text = open(a, "rb").read() == open(b, "rb").read()
            ok &= same_data
            print("  %-52s data identical: %-5s  byte-identical: %s"
                  % (shipped + "/" + fn, same_data, same_text))
    print("")
    print("REBUILD REPRODUCES THE SHIPPED PROPERTY SETS: %s" % ok)
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--out", default=OUT,
                    help="where to write the rebuilt arms "
                         "(default milp/Results/arms/rebuilt)")
    ap.add_argument("--check", action="store_true",
                    help="after rebuilding, diff against the shipped property files")
    args = ap.parse_args()
    OUT = os.path.abspath(args.out)
    main()
    if args.check:
        print("")
        sys.exit(0 if check(OUT) else 1)

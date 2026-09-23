"""Compare the MILP-mined mask sets with the kernel-mined property files.

Frames: MILP mines in the PRE-P frame (S-box-layer output of round r).  The kernel
files are POST-P.  Everything below is compared in the PRE-P frame, obtained from a
kernel file by applying P128^-1 to each support (props.to_pre).  P is a permutation,
so GF(2) ranks are identical in both frames.
"""
import json, os, collections
import sys

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

from dp_core import P128, P128_INV
from props import parse, to_pre, classify_pre, path as prop_path

R = RAW

def kernel_lamsets(fn):
    """{sbox: set(lambda)} spanned by a kernel file, in the PRE-P frame."""
    sups = parse(prop_path(fn))
    per = collections.defaultdict(list)
    for s in to_pre(sups):
        c = classify_pre(s)
        assert c is not None, "%s: support straddles S-boxes -> out of MILP scope" % fn
        per[c[0]].append(c[1])
    # close each generating set into its full subspace so sets are comparable
    full = {}
    for n in range(32):
        sp = {0}
        for l in per.get(n, []):
            sp |= {x ^ l for x in sp}
        full[n] = sp - {0}
    return full, {n: len(per.get(n, [])) for n in range(32)}, len(sups)

def milp_lamsets(r, pos):
    d = json.load(open(os.path.join(R, "milp_r%d_allpos.json" % r)))[str(pos)]
    per = collections.defaultdict(set)
    for nb, lam in d["proved"]:
        per[nb].add(lam)
    return {n: set(per.get(n, set())) for n in range(32)}

def dim(lams):
    b = []
    for l in sorted(lams):
        v = l
        for u in b: v = min(v, v ^ u)
        if v: b.append(v); b.sort(reverse=True)
    return len(b), b

def basis_of(per):
    out = []
    for n in range(32):
        _, b = dim(per[n])
        for l in sorted(b):
            out.append((n, l))
    return out

def rank(per):
    return sum(dim(per[n])[0] for n in range(32))

def union(a, b):
    """span of the union, per S-box (both are single-S-box sets, so no mixing)."""
    out = {}
    for n in range(32):
        sp = {0}
        for l in a[n] | b[n]:
            sp |= {x ^ l for x in sp}
        out[n] = sp - {0}
    return out

def relation(a, b):
    ra, rb, ru = rank(a), rank(b), rank(union(a, b))
    if ra == rb == ru: return "equal", ru
    if ru == rb and ra < rb: return "MILP subset of kernel", ru
    if ru == ra and rb < ra: return "MILP superset of kernel", ru
    return "incomparable", ru

def report(label, milp, kern_fn):
    k, kgen, kn = kernel_lamsets(kern_fn)
    rel, ru = relation(milp, k)
    nm = sum(len(milp[n]) for n in range(32))
    nk = sum(len(k[n]) for n in range(32))
    print("### %s" % label)
    print("  MILP  : %3d of 480 single-S-box masks proved | basis size %3d | rank %3d"
          % (nm, len(basis_of(milp)), rank(milp)))
    print("  kernel: file lists %3d props (spanning %3d of 480 masks)      | rank %3d"
          % (kn, nk, rank(k)))
    print("  union rank %3d  =>  span(MILP) vs span(kernel): %s" % (ru, rel))
    dm = collections.Counter(dim(milp[n])[0] for n in range(32))
    dk = collections.Counter(dim(k[n])[0] for n in range(32))
    print("  per-S-box dim: MILP %s | kernel %s" % (dict(sorted(dm.items())), dict(sorted(dk.items()))))
    diff = [n for n in range(32) if milp[n] != k[n]]
    print("  S-boxes where the two subspaces differ: %s" % (diff if diff else "none (identical per S-box)"))
    print()
    return k

if __name__ == "__main__":
    print("=" * 78)
    print("BAKSHEESH byte fault at N^27 -- MILP miner vs kernel miner")
    print("=" * 78); print()
    for r, fn, lab in ((6, "kernel_properties_6r_byte_fault.txt", "6R, properties at N^33, fault byte 0"),
                       (7, "kernel_properties_7r_byte_fault.txt", "7R, properties at N^34, fault byte 0")):
        report(lab, milp_lamsets(r, 0), fn)

    for r in (6, 7):
        print("--- %dR: per-position MILP counts ---" % r)
        sets = {p: milp_lamsets(r, p) for p in range(16)}
        for p in range(16):
            print("   byte %2d : %3d masks, rank %3d" % (p, sum(len(sets[p][n]) for n in range(32)), rank(sets[p])))
        inter = {n: set.intersection(*[sets[p][n] for p in range(16)]) for n in range(32)}
        print("   POSITION-INVARIANT INTERSECTION: %d masks, rank %d, per-S-box dim %s"
              % (sum(len(inter[n]) for n in range(32)), rank(inter),
                 dict(sorted(collections.Counter(dim(inter[n])[0] for n in range(32)).items()))))
        allsame = all(sets[p] == sets[0] for p in range(16))
        print("   all 16 positions give the identical set: %s" % allsame)
        json.dump({str(n): sorted(inter[n]) for n in range(32)},
                  open(os.path.join(R, "milp_r%d_posinv.json" % r), "w"))
        if r == 6:
            print()
            report("6R position-invariant (random-position model)", inter,
                   "kernel_properties_6r_posinv.txt")
        print()

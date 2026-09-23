"""Write the MILP-mined sets as artifact-format property files.

Coordinate convention: POST-P, i.e. the same frame as the kernel files
(properties_{6r,7r}_byte_fault.txt, properties_6r_posinv.txt).  The miner works in
the PRE-P frame a^r (S-box-layer output of round r); each pre-P bit b is written out
as P128[b].  The attack loader (load_props) has MAX_PROPS=128, so each file lists a
GF(2) BASIS of the mined mask space (one basis per output S-box), exactly as the
kernel files do -- listing all mined masks would exceed 128 and be silently truncated.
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

from dp_core import P128

R = RAW
OUT = os.path.join(MILP, "Results", "bak", "milp_property", "7r_byte_fault")
os.makedirs(OUT, exist_ok=True)

def basis(lams):
    """Canonical (row-reduced, pivot = highest set bit) GF(2) basis of a lambda set."""
    b = []
    for l in sorted(lams, reverse=True):
        v = l
        for u in b: v = min(v, v ^ u)
        if v: b.append(v); b.sort(reverse=True)
    # reduce above pivots
    for i in range(len(b)):
        for j in range(len(b)):
            if i != j and (b[i] ^ b[j]) < b[i]: b[i] ^= b[j]
    return sorted(b)

def supports(per):
    out = []
    for n in range(32):
        for lam in basis(per[n]):
            out.append(sorted(P128[4*n+t] for t in range(4) if (lam>>t)&1))
    return out

def write(path, header, sups):
    with open(path, "w") as f:
        f.write(header)
        for i, s in enumerate(sups):
            f.write("[Prop %d] weight=%d\n    support=[%s]\n" % (i, len(s), ", ".join(map(str,s))))
    print("wrote %s : %d props, weight histogram %s"
          % (os.path.relpath(path, ROOT).replace(os.sep, "/"), len(sups),
             dict(sorted(collections.Counter(len(s) for s in sups).items()))))

def per_of(r, pos):
    d = json.load(open(os.path.join(R,"milp_r%d_allpos.json"%r)))[str(pos)]
    p = collections.defaultdict(set)
    for nb,lam in d["proved"]: p[nb].add(lam)
    return {n:set(p.get(n,set())) for n in range(32)}

COMMON = ("# MILP-MINED set (two-subset bit-based division property, Xiang et al.\n"
          "# ASIACRYPT 2016 model; Gurobi 13.0.3, cross-checked with GLPK).  Produced by\n"
          "# the MILP miner used by prior work (DiFA, DIFA-Rent), NOT by the KIFA kernel miner.\n"
          "# Mined by sweeping all 32 output S-boxes x all 15 nonzero linear masks lambda\n"
          "# (480 solves); INFEASIBLE => balanced.  Supports are POST-P coordinates (GIFT-128\n"
          "# bit_perm applied to the pre-P frame), matching the kernel property files.\n"
          "# Listed props are a GF(2) basis of the mined mask space, one basis per S-box.\n")

if __name__ == "__main__":
    write(os.path.join(OUT,"properties_6r_byte_fault.txt"),
          "# BAKSHEESH 6R balanced properties at N^33 (byte fault at N^27, fault byte 0).\n"
          + COMMON + "# 464 of the 480 single-S-box masks were proved; basis size 126 (GF(2) rank 126).\n\n",
          supports(per_of(6,0)))
    write(os.path.join(OUT,"properties_7r_byte_fault.txt"),
          "# BAKSHEESH 7R balanced properties at N^34 (byte fault at N^27, fault byte 0).\n"
          + COMMON + "# 32 of the 480 single-S-box masks were proved; basis size 32 (GF(2) rank 32).\n"
          "# Stage-1 filter for the 8R attack.\n\n",
          supports(per_of(7,0)))
    inter = {n: set.intersection(*[per_of(6,p)[n] for p in range(16)]) for n in range(32)}
    write(os.path.join(OUT,"properties_6r_posinv.txt"),
          "# BAKSHEESH 6R POSITION-INVARIANT balanced properties at N^33 (byte fault at N^27).\n"
          "# Intersection of the MILP-mined mask spaces over ALL 16 fault byte positions.\n"
          + COMMON + "# 352 of the 480 single-S-box masks survive all 16 positions; basis size 112 (rank 112).\n"
          "# Usable under the random-POSITION byte-fault model.\n\n",
          supports(inter))

"""
MILP MINER for BAKSHEESH byte-width balanced properties.

Miner, not auditor: for each output S-box n in 0..31 and each nonzero linear mask
lambda in 1..15, one two-subset bit-based division-property solve decides whether
  XOR_{i in supp(lambda)} y^{(n)}_i   (pre-P frame, S-box-layer output of round r)
is balanced over the 2^8 byte cube injected at N^27.  480 solves per setting.
INFEASIBLE => balanced (sound).  FEASIBLE => undecided, NOT reported.

Fault model: byte b of the 16-byte state = bits 8b..8b+7 = nibbles 2b and 2b+1,
matching baksheesh_ref.c (bit i lives in s[i/8], position i%8) and the attack
program (s_f[0] = i, FAULT_ROUND 27).
"""
import argparse
import json, os, sys, time
import multiprocessing as mp

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

import gsolve                                   # adds the optional solver="gurobi" backend
from dp_core import P128, P128_INV
from dp_milp import make_model, linear_mask_balanced, DEFAULT_SOLVER

def _show(p):
    """Artifact-relative path for logs; falls back to the path as given."""
    r = os.path.relpath(p, ROOT)
    return r.replace(os.sep, "/") if not r.startswith("..") else p

CIPHER = "baksheesh"
ALL = [(nb, lam) for nb in range(32) for lam in range(1, 16)]
_G = {}

def kin_byte(pos):
    k = [0] * 128
    for j in range(8):
        k[8 * pos + j] = 1
    return k

def _init(r, pos, solver):
    kin = kin_byte(pos)
    _G.update(r=r, k=kin, s=solver,
              pre=make_model(CIPHER, r, kin, skip_round=r - 1))

def _job(a):
    nb, lam = a
    return (nb, lam, linear_mask_balanced(CIPHER, _G["r"], _G["k"], nb, lam,
                                          solver=_G["s"], prebuilt=_G["pre"]))

def sweep(r, pos, procs=None, solver=None):
    solver = solver or DEFAULT_SOLVER
    procs = procs or (os.cpu_count() or 4)
    t0 = time.time()
    with mp.Pool(procs, initializer=_init, initargs=(r, pos, solver)) as p:
        out = p.map(_job, ALL, chunksize=2)
    proved = sorted((nb, lam) for nb, lam, b in out if b)
    return proved, time.time() - t0

def persbox_dims(proved):
    """proved masks, grouped per S-box, with the GF(2) dimension of each group."""
    per = {n: sorted(l for nb, l in proved if nb == n) for n in range(32)}
    dims = {}
    for n, lams in per.items():
        basis = []
        for l in lams:
            v = l
            for u in basis:
                v = min(v, v ^ u)
            if v:
                basis.append(v); basis.sort(reverse=True)
        dims[n] = len(basis)
    return per, dims

def closed_under_xor(per):
    """Structural check: the proved lambda set of each S-box must be a GF(2) subspace."""
    bad = []
    for n, lams in per.items():
        S = set(lams)
        for a in S:
            for b in S:
                if a != b and (a ^ b) != 0 and (a ^ b) not in S:
                    bad.append((n, a, b))
    return bad

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="BAKSHEESH byte-fault MILP miner")
    ap.add_argument("rounds", type=int)
    ap.add_argument("--solver", default=None, choices=("glpk", "cbc", "gurobi"),
                    help="MILP backend; default glpk, or set KIFA_SOLVER in the environment")
    ap.add_argument("--procs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--pos", default="0-15", help="fault byte positions, e.g. 0 or 0-15 or 0,9")
    ap.add_argument("--out", default=None,
                    help="output JSON.  Default: Results/bak/milp_rerun_r<R>.json, so trying the"
                         " miner cannot replace the shipped 16-position dataset.  Pass"
                         " Results/bak/milp_r<R>_allpos.json explicitly to regenerate that.")
    a = ap.parse_args()
    a.solver = a.solver or DEFAULT_SOLVER
    r = a.rounds
    if "-" in a.pos:
        lo, hi = a.pos.split("-"); poss = list(range(int(lo), int(hi) + 1))
    else:
        poss = [int(t) for t in a.pos.split(",")]
    out = {}
    for pos in poss:
        proved, el = sweep(r, pos, a.procs, a.solver)
        per, dims = persbox_dims(proved)
        bad = closed_under_xor(per)
        out[pos] = dict(proved=[list(x) for x in proved],
                        dims=dims, nmask=len(proved), rank=sum(dims.values()),
                        xor_closed=(len(bad) == 0), secs=el)
        print("r=%d byte=%2d : %3d/480 masks proved, rank=%3d, "
              "per-Sbox dim histogram %s, subspace-closed=%s  (%.1fs)"
              % (r, pos, len(proved), sum(dims.values()),
                 {d: sum(1 for v in dims.values() if v == d) for d in sorted(set(dims.values()))},
                 len(bad) == 0, el), flush=True)
    dest = a.out or os.path.join(RAW, "milp_rerun_r%d.json" % r)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "w") as f:
        json.dump(out, f, indent=1)
    print("wrote", _show(dest))

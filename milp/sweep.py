"""
Weight-1 sweep: for a given (cipher, r, k_in) decide every one of the n output bits
(n = 128, or 64 for gift64).

Output frame: PRE-P (the S-box-layer output of round r).  Post-P positions are
obtained by applying the cipher's permutation, P128 or P64
(a^r_j balanced <=> post-P bit P[j] balanced).
"""
import argparse
import json
import os
import multiprocessing as mp
import sys
import time

from dp_core import CIPHERS
from dp_milp import make_model, bit_balanced, DEFAULT_SOLVER

_G = {}


def _init(cipher, r, k_in, solver):
    _G["pre"] = make_model(cipher, r, k_in)
    _G["c"], _G["r"], _G["k"], _G["s"] = cipher, r, k_in, solver


def _job(j):
    t0 = time.time()
    b, _ = bit_balanced(_G["c"], _G["r"], _G["k"], j, solver=_G["s"], prebuilt=_G["pre"])
    return j, b, time.time() - t0


def k_in_bits(spec, n=128):
    """spec like 'nibble:0' or 'byte:0' or 'bits:0,1,2,3'; n = state size in bits"""
    k = [0] * n
    kind, val = spec.split(":")
    if kind == "nibble":
        for j in range(4):
            k[4 * int(val) + j] = 1
    elif kind == "byte":
        for j in range(8):
            k[8 * int(val) + j] = 1
    elif kind == "bits":
        for t in val.split(","):
            k[int(t)] = 1
    else:
        raise ValueError(spec)
    return k


def sweep(cipher, r, k_in, solver=None, procs=None):
    solver = solver or DEFAULT_SOLVER
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(cipher, r, k_in, solver)) as p:
        res = p.map(_job, range(len(k_in)), chunksize=1)
    bal = sorted(j for j, b, _ in res if b)
    times = [t for _, _, t in res]
    return bal, times


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cipher")
    ap.add_argument("rounds", type=int)
    ap.add_argument("kin")
    ap.add_argument("--solver", default=None, choices=("glpk", "cbc", "gurobi"),
                    help="MILP backend; default glpk, or set KIFA_SOLVER in the environment")
    ap.add_argument("--procs", type=int, default=None)  # None -> os.cpu_count()
    ap.add_argument("--json", default=None)
    a = ap.parse_args()
    a.solver = a.solver or DEFAULT_SOLVER
    perm = CIPHERS[a.cipher]["perm"]
    k = k_in_bits(a.kin, len(perm))
    t0 = time.time()
    bal, times = sweep(a.cipher, a.rounds, k, a.solver, a.procs)
    wall = time.time() - t0
    post = sorted(perm[j] for j in bal)
    print("cipher=%s rounds=%d kin=%s solver=%s" % (a.cipher, a.rounds, a.kin, a.solver))
    print("balanced (PRE-P, S-box output of round %d): %d bits" % (a.rounds, len(bal)))
    print("  " + ", ".join(map(str, bal)))
    print("balanced (POST-P): %d bits" % len(post))
    print("  " + ", ".join(map(str, post)))
    print("wall %.1fs ; per-bit min/med/max %.3f / %.3f / %.3f s"
          % (wall, min(times), sorted(times)[len(times) // 2], max(times)))
    if a.json:
        json.dump(dict(cipher=a.cipher, rounds=a.rounds, kin=a.kin, pre=bal, post=post,
                       wall=wall, times=times), open(a.json, "w"))

"""
DiFA's method on GIFT-64: bit-level balanced-bit search with the two-subset bit-based
division property, from a byte fault at X_{R-7} = X_21 (R = 28, X_r = the state
entering round r).

For each depth r (default 3, 4, 5) and each fault byte position (default all 8), one
MILP feasibility solve per output bit j = 0..63 decides whether bit j of the S-box-layer
output of round 21 + r - 1 is balanced (dp_milp.bit_balanced: a^0 = the 8 active bits of
the faulted byte, a^r = e_j; INFEASIBLE proves the bit balanced for every key).  That is
the search DiFA (Kundu et al., ACNS 2023) runs: individual output bits, nothing else.
PRE-P bit j balanced <=> POST-P bit P64[j] of X_{21+r} balanced, so depths 5, 4, 3 give
the balanced bits of X_{R-2} = X_26, X_{R-3} = X_25 and X_{R-4} = X_24, the states the two
7R byte attacks read (Phase 1 at X_26, Phase 2 at X_25 and X_24).

The model is dp_core / dp_milp's (registry entry "gift64": the GIFT-128 S-box, its
trail table and inequalities, on 16 S-boxes and P64); the byte fault at byte p is the
active-bit vector 8p..8p+7, the byte kmine64 and the attacks sweep (s[p]).

Two-subset bit-based division property is SOUND but NOT COMPLETE: what is recorded is
what the method proves, not everything that is balanced.

usage: python3 milp/mine_gift64/mine.py [--rounds 3,4,5] [--pos 0-7]
                                        [--solver glpk|cbc|gurobi] [--procs N] [--out F]
  default --out milp/Results/gift64/milp_rerun.json (git-ignored); the shipped dataset
  is milp/Results/gift64/milp_difa_bits.json.  Settings already in --out are skipped.
"""
import argparse
import json
import multiprocessing as mp
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
RESULTS = os.path.join(MILP, "Results", "gift64")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import dp_milp                                            # noqa: E402
from dp_core import P64                                   # noqa: E402
from dp_milp import make_model, bit_balanced              # noqa: E402

CIPHER = "gift64"
FAULT_STATE = 21                                          # X_{R-7}
_PRE = {}
_SOLVER = {}


def kin_byte(p):
    """Byte fault at state byte p == active bits 8p..8p+7 (s[p] in the reference cipher)."""
    k = [0] * 64
    for j in range(8):
        k[8 * p + j] = 1
    return k


def _init(solver):
    _SOLVER["s"] = solver
    if solver == "gurobi":
        import gsolve                                     # noqa: F401  (adds solver="gurobi")


def _job(a):
    r, pos, j = a
    if (r, pos) not in _PRE:
        _PRE[(r, pos)] = make_model(CIPHER, r, kin_byte(pos))
    t0 = time.time()
    b, _ = bit_balanced(CIPHER, r, kin_byte(pos), j, solver=_SOLVER["s"], prebuilt=_PRE[(r, pos)])
    return r, pos, j, bool(b), time.time() - t0


def parse_list(s):
    if "-" in s:
        lo, hi = s.split("-")
        return list(range(int(lo), int(hi) + 1))
    return [int(t) for t in s.split(",")]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--rounds", default="3,4,5")
    ap.add_argument("--pos", default="0-7")
    ap.add_argument("--solver", default=None, choices=("glpk", "cbc", "gurobi"),
                    help="MILP backend; default glpk, or set KIFA_SOLVER in the environment")
    ap.add_argument("--procs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--out", default=os.path.join(RESULTS, "milp_rerun.json"))
    a = ap.parse_args()
    a.solver = a.solver or dp_milp.DEFAULT_SOLVER
    rounds, poss = parse_list(a.rounds), parse_list(a.pos)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    out = json.load(open(a.out)) if os.path.exists(a.out) else {}
    todo = [(r, p) for r in rounds for p in poss if "r%d_b%d" % (r, p) not in out]
    for r, p in sorted(set((r, p) for r in rounds for p in poss) - set(todo)):
        print("skip r%d_b%d (done)" % (r, p), flush=True)
    if todo:
        t0 = time.time()
        with mp.Pool(a.procs, initializer=_init, initargs=(a.solver,)) as pool:
            res = pool.map(_job, [(r, p, j) for r, p in todo for j in range(64)], chunksize=1)
        wall = time.time() - t0
        for r, p in todo:
            rr = [x for x in res if x[0] == r and x[1] == p]
            pre = sorted(j for _, _, j, b, _ in rr if b)
            ts = sorted(t for *_, t in rr)
            out["r%d_b%d" % (r, p)] = dict(
                rounds=r, pos=p, solver=a.solver, method="bit-level (DiFA)",
                fault_state="X_%d" % FAULT_STATE, state="X_%d" % (FAULT_STATE + r),
                pre=pre, post=sorted(P64[j] for j in pre),
                cpu_sum=sum(ts), t_med=ts[len(ts) // 2], t_max=ts[-1])
            print("r=%d byte%d : %2d / 64 bits of X_%d proved balanced  (med %.3fs, max %.3fs per solve)"
                  % (r, p, len(pre), FAULT_STATE + r, ts[len(ts) // 2], ts[-1]), flush=True)
        out.setdefault("_runs", []).append(dict(settings=["r%d_b%d" % s for s in todo],
                                                solves=len(res), procs=a.procs,
                                                solver=a.solver, wall=round(wall, 1)))
        print("%d solves in %.1fs wall on %d processes (solver %s)" % (len(res), wall, a.procs, a.solver))
        json.dump(out, open(a.out, "w", newline="\n"), indent=1, sort_keys=True)
    try:
        shown = os.path.relpath(a.out, os.path.dirname(MILP)).replace(os.sep, "/")
    except ValueError:                                    # another drive (Windows)
        shown = a.out
    print("-> %s" % shown)

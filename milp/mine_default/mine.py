"""
DiFA's method on DEFAULT: bit-level balanced-bit search with the two-subset bit-based
division property, in the last DEFAULT-LAYER (R = 28 rounds, counted 0..27; X_r = the
state entering round r), for the two fault models of the FP-9 / FP-10 attacks:

  nibble fault at nibble 0 of X_{R-9} = X_19 (active bits 0..3),  depths 6, 7, 8
  byte fault   at byte 0   of X_{R-10} = X_18 (active bits 0..7), depths 7, 8, 9

For each setting, one MILP feasibility solve per output bit j = 0..127 decides whether
bit j of the S-box-layer output of round (fault round + r - 1) is balanced
(dp_milp.bit_balanced: a^0 = the active bits of the fault, a^r = e_j; INFEASIBLE proves
the bit balanced for every key).  That is the search DiFA (Kundu et al., ACNS 2023) runs:
individual output bits, nothing else.  PRE-P bit j balanced <=> POST-P bit P128[j] of
X_{fault round + r} balanced, so the six settings give the balanced bits of X_25, X_26
and X_27 (= X_{R-3}, X_{R-2}, X_{R-1}) under each fault, the states the attacks read.

The model is dp_core / dp_milp's, registry entry "default": the DEFAULT-LAYER S-box,
its 53-trail size-reduced division trail table and exact inequalities (DEFAULT_INEQ),
on 32 S-boxes and P128 (DEFAULT's bit permutation is GIFT-128's).  Round constants and
round keys are XORs and do not enter the model.

Two-subset bit-based division property is SOUND but NOT COMPLETE: what is recorded is
what the method proves, not everything that is balanced.

usage: python3 milp/mine_default/mine.py [--settings r6_n0,...]
                                         [--solver glpk|cbc|gurobi] [--procs N] [--out F]
  default: all six settings r6_n0 r7_n0 r8_n0 r7_b0 r8_b0 r9_b0 (768 solves);
  default --out milp/Results/default/milp_rerun.json (git-ignored); the shipped dataset
  is milp/Results/default/milp_difa_bits.json.  Settings already in --out are skipped.
"""
import argparse
import json
import multiprocessing as mp
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
RESULTS = os.path.join(MILP, "Results", "default")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import dp_milp                                            # noqa: E402
from dp_core import P128                                  # noqa: E402
from dp_milp import make_model, bit_balanced              # noqa: E402

CIPHER = "default"
# setting key -> (rounds, fault kind, fault state index)
SETTINGS = {
    "r6_n0": (6, "nibble", 19), "r7_n0": (7, "nibble", 19), "r8_n0": (8, "nibble", 19),
    "r7_b0": (7, "byte", 18), "r8_b0": (8, "byte", 18), "r9_b0": (9, "byte", 18),
}
_PRE = {}
_SOLVER = {}


def kin(kind):
    """Nibble 0 = active bits 0..3 (the low nibble of s[0]); byte 0 = bits 0..7 (s[0])."""
    w = 4 if kind == "nibble" else 8
    return [1] * w + [0] * (128 - w)


def _init(solver):
    _SOLVER["s"] = solver
    if solver == "gurobi":
        import gsolve                                     # noqa: F401  (adds solver="gurobi")


def _job(a):
    key, j = a
    r, kind, _ = SETTINGS[key]
    if key not in _PRE:
        _PRE[key] = make_model(CIPHER, r, kin(kind))
    t0 = time.time()
    b, _ = bit_balanced(CIPHER, r, kin(kind), j, solver=_SOLVER["s"], prebuilt=_PRE[key])
    return key, j, bool(b), time.time() - t0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--settings", default=",".join(SETTINGS))
    ap.add_argument("--solver", default=None, choices=("glpk", "cbc", "gurobi"),
                    help="MILP backend; default glpk, or set KIFA_SOLVER in the environment")
    ap.add_argument("--procs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--out", default=os.path.join(RESULTS, "milp_rerun.json"))
    a = ap.parse_args()
    a.solver = a.solver or dp_milp.DEFAULT_SOLVER
    keys = [k for k in a.settings.split(",") if k]
    for k in keys:
        if k not in SETTINGS:
            ap.error("unknown setting %s (choose from %s)" % (k, ", ".join(SETTINGS)))
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    out = json.load(open(a.out)) if os.path.exists(a.out) else {}
    todo = [k for k in keys if k not in out]
    for k in keys:
        if k not in todo:
            print("skip %s (done)" % k, flush=True)
    for k in todo:                                        # one setting at a time, timed on its own
        r, kind, fs = SETTINGS[k]
        t0 = time.time()
        with mp.Pool(a.procs, initializer=_init, initargs=(a.solver,)) as pool:
            res = pool.map(_job, [(k, j) for j in range(128)], chunksize=1)
        wall = time.time() - t0
        pre = sorted(j for _, j, b, _ in res if b)
        ts = sorted(t for *_, t in res)
        out[k] = dict(rounds=r, fault="%s 0" % kind, solver=a.solver, method="bit-level (DiFA)",
                      fault_state="X_%d" % fs, state="X_%d" % (fs + r),
                      pre=pre, post=sorted(P128[j] for j in pre),
                      cpu_sum=sum(ts), t_med=ts[len(ts) // 2], t_max=ts[-1],
                      wall=round(wall, 1), procs=a.procs)
        print("%s: %s fault at X_%d, %d rounds: %3d / 128 bits of X_%d proved balanced  "
              "(%.1fs wall, med %.3fs, max %.3fs per solve)"
              % (k, kind, fs, r, len(pre), fs + r, wall, ts[len(ts) // 2], ts[-1]), flush=True)
        json.dump(out, open(a.out, "w", newline="\n"), indent=1, sort_keys=True)
    if todo:
        print("%d solves on %d processes (solver %s)" % (128 * len(todo), a.procs, a.solver))
    try:
        shown = os.path.relpath(a.out, os.path.dirname(MILP)).replace(os.sep, "/")
    except ValueError:                                    # another drive (Windows)
        shown = a.out
    print("-> %s" % shown)

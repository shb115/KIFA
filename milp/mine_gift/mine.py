"""
MILP miner run: GIFT-128, byte fault at byte `pos` of X_32, r rounds.

For every output S-box n in 0..31 and every nonzero lambda in 1..15 one MILP
feasibility solve decides the linear mask lambda on S-box n of the LAST S-box
layer (linear-mask absorption, pre-P coordinates).  480 solves per setting.

Two-subset bit-based division property is SOUND but NOT COMPLETE: infeasible
proves the mask balanced for every key; feasible proves nothing.  What is
recorded here is therefore "what MILP mines", the set a prior-work author
using the same method would obtain.
"""
import argparse
import json
import multiprocessing as mp
import os
import time

import gcommon as G

_S = {}


def _init(r, pos, solver):
    _S.update(r=r, pos=pos, solver=solver, k=G.kin_byte(pos))
    _S["pre"] = G.make_model("gift128", r, _S["k"], skip_round=r - 1)


def _job(a):
    nb, lam = a
    t0 = time.time()
    b = G.linear_mask_balanced("gift128", _S["r"], _S["k"], nb, lam,
                               solver=_S["solver"], prebuilt=_S["pre"])
    return nb, lam, bool(b), time.time() - t0


def sweep(r, pos, solver=None, procs=None):
    solver = solver or G.dp_milp.DEFAULT_SOLVER
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(r, pos, solver)) as p:
        return p.map(_job, G.ALLMASKS, chunksize=2)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, required=True)
    ap.add_argument("--pos", default="0-15")
    ap.add_argument("--solver", default=None, choices=("glpk", "cbc", "gurobi"),
                    help="MILP backend; default glpk, or set KIFA_SOLVER in the environment")
    ap.add_argument("--procs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--out", default=os.path.join(G.RESULTS, "milp_mined.json"))
    a = ap.parse_args()
    a.solver = a.solver or G.dp_milp.DEFAULT_SOLVER
    if "-" in a.pos:
        lo, hi = a.pos.split("-")
        poss = list(range(int(lo), int(hi) + 1))
    else:
        poss = [int(t) for t in a.pos.split(",")]

    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    out = {}
    if os.path.exists(a.out):
        out = json.load(open(a.out))
    for pos in poss:
        key = "r%d_b%d" % (a.rounds, pos)
        if key in out:
            print("skip %s (done)" % key, flush=True)
            continue
        t0 = time.time()
        res = sweep(a.rounds, pos, a.solver, a.procs)
        mined = sorted((nb, lam) for nb, lam, b, _ in res if b)
        ts = sorted(t for _, _, _, t in res)
        out[key] = dict(rounds=a.rounds, pos=pos, solver=a.solver,
                        mined=[list(m) for m in mined],
                        wall=time.time() - t0,
                        t_med=ts[len(ts) // 2], t_max=ts[-1])
        json.dump(out, open(a.out, "w"), indent=1)
        print("r=%d byte%02d : MILP mines %3d / 480 single-S-box masks  "
              "(wall %.1fs, med %.3fs, max %.3fs)"
              % (a.rounds, pos, len(mined), out[key]["wall"],
                 out[key]["t_med"], out[key]["t_max"]), flush=True)

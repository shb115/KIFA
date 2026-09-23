"""
Kernel arm for every (rounds, byte position), with a stabilisation trace.

The null space of the parity-row matrix shrinks as rows are added and then stops;
the reported dimension is the stabilised one.  Rows double as the brute-force
cross-check of the MILP arm: a MILP-mined mask must have even parity in every row.
"""
import json
import multiprocessing as mp
import os
import sys

import kernel as K

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(os.path.dirname(HERE), "Results", "gift")
FSTATE = 32
PREFIX = [1000, 5000, 20000, 50000, 100000, 200000]


def job(a):
    r, pos, trials, seed = a
    rs = K.rows(FSTATE, r, pos, trials, seed)
    trace = [(p, 128 - (128 - len(K.nullspace(rs[:p])))) for p in PREFIX if p <= len(rs)]
    trace = [(p, len(K.nullspace(rs[:p]))) for p in PREFIX if p <= len(rs)]
    basis = K.nullspace(rs)
    return r, pos, [sorted(b for b in range(128) if (v >> b) & 1) for v in basis], trace


if __name__ == "__main__":
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 200000
    seed0 = int(sys.argv[2]) if len(sys.argv) > 2 else 20260918
    tasks = [(r, pos, trials, seed0 + 1000 * r + pos) for r in (5, 6) for pos in range(16)]
    out = {}
    with mp.Pool(16) as p:
        for r, pos, basis, trace in p.imap_unordered(job, tasks):
            out["r%d_b%d" % (r, pos)] = dict(rounds=r, pos=pos, trials=trials,
                                             dim=len(basis), basis_pre=basis, trace=trace)
            print("r=%d byte%02d : kernel dim %3d   trace %s"
                  % (r, pos, len(basis), trace), flush=True)
    json.dump(out, open(os.path.join(RESULTS, "kernel_%d.json" % trials), "w"))

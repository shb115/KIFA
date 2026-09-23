"""
Brute-force cross-check of the MILP arm against the artifact's own reference C code.

Independent sample (fresh seeds, different from the kernel-arm run): every mask MILP
mined must have even parity in every observed byte-fault structure.  A single odd
parity would falsify a MILP verdict.  Also counts how many of the 480 candidate masks
survive brute force, which is the soundness-but-not-completeness gap of the method.
"""
import json
import multiprocessing as mp
import os
import sys

import gcommon as G
import kernel as K

HERE = os.path.dirname(os.path.abspath(__file__))
FSTATE = 32


def job(a):
    r, pos, masks, trials, seed = a
    rows = K.rows(FSTATE, r, pos, trials, seed)
    viol = 0
    for nb, lam in masks:
        v = G.vec_of(G.mask_pre_support(nb, lam))
        if any(bin(row & v).count("1") & 1 for row in rows):
            viol += 1
    surv = 0
    for nb, lam in G.ALLMASKS:
        v = G.vec_of(G.mask_pre_support(nb, lam))
        if not any(bin(row & v).count("1") & 1 for row in rows):
            surv += 1
    return r, pos, len(masks), viol, surv, trials


if __name__ == "__main__":
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    seed0 = int(sys.argv[2]) if len(sys.argv) > 2 else 77001
    milp = json.load(open(os.path.join(G.RESULTS, "milp_gurobi.json")))
    tasks = []
    for r in (5, 6):
        for pos in range(16):
            masks = [tuple(m) for m in milp["r%d_b%d" % (r, pos)]["mined"]]
            tasks.append((r, pos, masks, trials, seed0 + 131 * r + 7 * pos))
    out = []
    with mp.Pool(16) as p:
        for res in p.imap_unordered(job, tasks):
            out.append(res)
            print("r=%d byte%02d : %3d MILP masks, %d falsified by brute force; "
                  "%3d of 480 masks survive %d structures"
                  % (res[0], res[1], res[2], res[3], res[4], res[5]), flush=True)
    tot = sum(x[3] for x in out)
    print("TOTAL soundness violations across all 32 settings: %d" % tot)
    json.dump([list(x) for x in out],
              open(os.path.join(G.RESULTS, "xcheck.json"), "w"))

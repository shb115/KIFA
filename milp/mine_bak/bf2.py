"""High-trial brute force over ALL 16 byte positions, both rounds, 3 seeds."""
import json, os, subprocess, collections
import sys
from multiprocessing import Pool

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

H = os.environ.get("HARNESS", os.path.join(MILP, "cref", "harness"))
R = RAW

def expt(a):
    r, pos, trials, seed = a
    o = subprocess.run([H,"bak","27",str(r),"byte",str(pos),str(trials),str(seed)],
                       capture_output=True, text=True, check=True)
    L = o.stdout.strip().split("\n")
    return a, set(tuple(int(x) for x in t.split(",")) for t in L[1].split(":")[1].split())

if __name__ == "__main__":
    jobs = [(r,p,3000,s) for r in (6,7) for p in range(16) for s in (4242,99991,777777)]
    with Pool(min(24, os.cpu_count() or 4)) as pool:
        res = dict(pool.map(expt, jobs))
    tot_v = tot_m = 0
    for r in (6,7):
        d = json.load(open(os.path.join(R,"milp_r%d_allpos.json"%r)))
        for p in range(16):
            milp = set(tuple(x) for x in d[str(p)]["proved"])
            bf = set.intersection(*[res[(r,p,3000,s)] for s in (4242,99991,777777)])
            v, m = milp-bf, bf-milp
            tot_v += len(v); tot_m += len(m)
            print("r=%d byte=%2d : MILP %3d | BF(3x3000 trials) %3d | violations %d | MILP-missed %d %s"
                  % (r,p,len(milp),len(bf),len(v),len(m), sorted(m) if m else ""), flush=True)
    print()
    print("TOTAL soundness violations over all 32 settings: %d" % tot_v)
    print("TOTAL experimentally-balanced-but-MILP-undecided: %d" % tot_m)

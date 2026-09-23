"""Independent-solver cross-check: re-decide a sample of settings with GLPK."""
import json, os
import sys

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

from mine import sweep
R = RAW
if __name__ == "__main__":
    for r, pos in ((6,0),(6,9),(7,0),(7,3),(7,15)):
        d = json.load(open(os.path.join(R,"milp_r%d_allpos.json"%r)))[str(pos)]
        g = set(tuple(x) for x in d["proved"])
        pr, el = sweep(r, pos, procs=min(40, os.cpu_count() or 4), solver="glpk")
        k = set(pr)
        print("r=%d byte=%2d : gurobi %3d, glpk %3d, IDENTICAL: %s  (glpk %.1fs)"
              % (r,pos,len(g),len(k), g==k, el), flush=True)

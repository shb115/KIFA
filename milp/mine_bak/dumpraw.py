"""Human-readable dump of every mined set: (S-box, lambda) in pre-P, plus post-P supports."""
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

from dp_core import P128
R = RAW
for r in (6,7):
    d=json.load(open(os.path.join(R,"milp_r%d_allpos.json"%r)))
    with open(os.path.join(R,"milp_r%d_allmasks.txt"%r),"w") as f:
        f.write("# MILP-mined single-S-box masks, BAKSHEESH %dR, byte fault at N^27.\n"
                "# columns: fault_byte  sbox  lambda  preP_support  postP_support\n"%r)
        for p in range(16):
            for nb,lam in d[str(p)]["proved"]:
                pre=[4*nb+t for t in range(4) if (lam>>t)&1]
                f.write("%2d %2d %2d %-14s %s\n"%(p,nb,lam,pre,sorted(P128[b] for b in pre)))
    print("wrote", os.path.relpath(os.path.join(R,"milp_r%d_allmasks.txt"%r), ROOT))

"""Where does the mined set actually depend on the fault byte position?"""
import json, os, collections
import sys

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

R = RAW
def per(r,p):
    d=json.load(open(os.path.join(R,"milp_r%d_allpos.json"%r)))[str(p)]
    o=collections.defaultdict(set)
    for nb,lam in d["proved"]: o[nb].add(lam)
    return {n:set(o.get(n,set())) for n in range(32)}
for r in (6,7):
    print("=== r=%d ==="%r)
    for p in range(16):
        q=per(r,p)
        deficient=[n for n in range(32) if len(q[n])<15] if r==6 else None
        if r==6:
            print("  byte %2d : 464 masks; the 2 S-boxes with dim 3 (not 4) are %s"%(p,deficient))
        else:
            print("  byte %2d : 32 masks; lambda per S-box = %s"%(p,sorted(set(tuple(sorted(q[n])) for n in range(32)))))
    if r==6:
        cnt=collections.Counter()
        for p in range(16):
            q=per(r,p)
            for n in range(32):
                if len(q[n])<15: cnt[n]+=1
        print("  S-boxes that are dim-3 for at least one position: %s"%dict(sorted(cnt.items())))
        print("  => 16 S-boxes are full-dim for every position; the other 16 lose one dimension")
        print("     for exactly 2 positions each -> intersection has 16 S-boxes at dim 3.")

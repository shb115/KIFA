import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import json, time
from multiprocessing import Pool
import audit_dp as D
from mybak import model_skiplast, lin_bal, kin_nib
PAIRS=[tuple(x) for x in json.load(open(os.path.join(AUDIT_OUT, "kifa48.json")))]
CS={}
def job(t):
    f,n,l=t
    if 6 not in CS: CS[6]=model_skiplast("baksheesh",6)
    return (f,n,l,lin_bal("baksheesh",6,kin_nib(f),n,l,CS[6]))
if __name__=="__main__":
    t0=time.time()
    with Pool(min(40, os.cpu_count() or 4)) as p: out=p.map(job,[(f,n,l) for f in range(32) for (n,l) in PAIRS],chunksize=4)
    print("(%.1fs)"%(time.time()-t0))
    byf={}
    for f in range(32):
        pr=[(n,l) for (ff,n,l,b) in out if ff==f and b]
        byf[f]=pr
    for f in range(32):
        from collections import Counter
        c=Counter(l for n,l in byf[f])
        print("  fault nibble %2d : proves %2d/48   %s"%(f,len(byf[f]),{hex(k):v for k,v in sorted(c.items())}))
    inv=set(PAIRS)
    for f in range(32): inv &= set(byf[f])
    from collections import Counter
    print("FAULT-INVARIANT (all 32 fault positions): %d/48  %s"%(len(inv),{hex(k):v for k,v in sorted(Counter(l for n,l in inv).items())}))
    f09=[f for f in range(32) if sum(1 for n,l in byf[f] if l==0x9)==16]
    f0e=[f for f in range(32) if sum(1 for n,l in byf[f] if l==0xe)==16]
    print("fault nibbles where ALL 16 lambda=0x9 props hold :",f09)
    print("fault nibbles where ALL 16 lambda=0xe props hold :",f0e)

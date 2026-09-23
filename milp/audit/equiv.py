"""Settle the claimed BLOCKER: does the size-reduced S-box table give the same
answers as the UNREDUCED one?  (a) verify the two lemma premises on my own
tables; (b) run both models head-to-head at round counts where the unreduced
one is tractable."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import time, audit_dp as D
from multiprocessing import Pool

for nm,S in (("GIFT",D.GIFT_S),("BAKSHEESH",D.BAK_S)):
    Kb=D.table(S,reduce=False); K=D.table(S,reduce=True)
    # (i) {k : u in Kbar(k)} is DOWNWARD closed  -- this is the fact the induction needs
    dc=all((u not in Kb[k1]) or (u in Kb[k2])
           for u in range(16) for k1 in range(16) for k2 in range(16) if D.dom(k1,k2))
    # (ii) every u in Kbar(k) dominates some u1 in K(k)
    ex=all(any(D.dom(u,u1) for u1 in K[k]) for k in range(16) for u in Kb[k])
    # (iii) 0 reachable only from 0
    z=[k for k in range(16) if 0 in Kb[k]]
    print("%-10s downward-closed:%s  minimal-dominated:%s  0-in-Kbar(k) only k=%s"%(nm,dc,ex,z))

def mut_model(cip,r,reduce):
    m,a0,layers,ar=D.build(cip,r)
    cs=D.cuts_for(D.SB[cip],reduce)
    for boxes in layers:
        for i4,o4 in boxes:
            order=[i4[3],i4[2],i4[1],i4[0],o4[3],o4[2],o4[1],o4[0]]
            for co,c in cs: m.rows.append(([(order[t],co[t]) for t in range(8) if co[t]!=0],c))
    return m,a0,layers,ar,[b for bx in layers for b in bx]
def job(t):
    cip,r,red,nib,j=t
    pre=mut_model(cip,r,red)
    k=[0]*128
    for q in range(4): k[4*nib+q]=1
    # forward zero-propagation is INVALID for the unreduced table (Kbar(0) != {0})
    return (j, D.bit_bal(cip,r,k,j,pre, forward=red))
if __name__=="__main__":
    for cip in ("gift128","baksheesh"):
        for r in (2,3,4):
            res={}
            for red in (True,False):
                t0=time.time()
                with Pool(min(40, os.cpu_count() or 4)) as p: o=p.map(job,[(cip,r,red,0,j) for j in range(128)])
                res[red]=sorted(j for j,b in o if b); el=time.time()-t0
                print("   %-10s r=%d %-9s -> %3d balanced (%.1fs)"%(cip,r,"reduced" if red else "UNREDUCED",len(res[red]),el))
            print("   ==> identical: %s"%(res[True]==res[False]))

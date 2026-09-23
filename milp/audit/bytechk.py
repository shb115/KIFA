"""WIRING SANITY CHECK ONLY -- not a validated byte-width result.
Mathematical fact: an 8-dim cube is a disjoint union of 4-dim subcubes, so a bit
balanced under the nibble-2b OR nibble-(2b+1) input property must also be balanced
under the byte-b property.  balanced(byte b) MUST be a superset of both.
A byte wiring that were mis-indexed would break this."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import time, audit_dp as D
from multiprocessing import Pool
C={}
def job(t):
    cip,r,kind,pos,j=t
    if (cip,r) not in C: C[(cip,r)]=D.model(cip,r)
    k=[0]*128; n=4 if kind=="nibble" else 8
    for q in range(n): k[n*pos+q]=1
    return (j,D.bit_bal(cip,r,k,j,C[(cip,r)]))
def sweep(cip,r,kind,pos):
    with Pool(min(40, os.cpu_count() or 4)) as p: o=p.map(job,[(cip,r,kind,pos,j) for j in range(128)],chunksize=4)
    return set(j for j,b in o if b)
if __name__=="__main__":
    for cip in ("gift128","baksheesh"):
        for r in (5,6,7):
            t0=time.time(); by=sweep(cip,r,"byte",0); el=time.time()-t0
            n0=sweep(cip,r,"nibble",0); n1=sweep(cip,r,"nibble",1)
            print("%-10s r=%d : nibble0 %3d, nibble1 %3d, byte0 %3d | superset holds: %s  (byte sweep %.1fs)"
                  %(cip,r,len(n0),len(n1),len(by),(n0|n1)<=by,el))

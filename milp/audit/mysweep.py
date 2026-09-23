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
A=[0,1,2,4,5,6,8,9,12,13,16,17,18,20,21,22,24,25,28,29,32,33,34,36,37,38,40,41,44,45,48,49,50,52,53,54,56,57,60,61,64,65,66,68,69,70,72,73,76,77,80,81,82,84,85,86,88,89,92,93,96,97,98,100,101,102,104,105,108,109,112,113,114,116,117,118,120,121,124,125]
B=[0,1,4,5,8,9,10,12,13,14,16,17,20,21,24,25,26,28,29,30,32,33,36,37,40,41,42,44,45,46,48,49,52,53,56,57,58,60,61,62,64,65,68,69,72,73,74,76,77,78,80,81,84,85,88,89,90,92,93,94,96,97,100,101,104,105,106,108,109,110,112,113,116,117,120,121,122,124,125,126]
CACHE={}
def job(t):
    cip,r,nib,j=t
    key=(cip,r)
    if key not in CACHE: CACHE[key]=D.model(cip,r)
    kin=[0]*128
    for q in range(4): kin[4*nib+q]=1
    return (nib,j,D.bit_bal(cip,r,kin,j,CACHE[key]))
if __name__=="__main__":
    for r in (4,5,6):
        tasks=[("gift128",r,n,j) for n in range(32) for j in range(128)]
        t0=time.time()
        with Pool(min(40, os.cpu_count() or 4)) as p: out=p.map(job,tasks,chunksize=16)
        res={n:sorted(j for (nn,j,b) in out if nn==n and b) for n in range(32)}
        el=time.time()-t0
        print("GIFT r=%d  %.1fs  sizes=%s"%(r,el,sorted(set(len(v) for v in res.values()))))
        if r==5:
            print("  == A exactly for nibbles:", [n for n in range(32) if res[n]==A])
            print("  == B exactly for nibbles:", [n for n in range(32) if res[n]==B])
            inter=set(range(128))
            for n in range(32): inter&=set(res[n])
            print("  fault-invariant intersection size", len(inter), "== A cap B:", sorted(inter)==sorted(set(A)&set(B)))
        json.dump({str(k):v for k,v in res.items()}, open(os.path.join(AUDIT_OUT, "my_gift_r%d.json"%r),"w"))

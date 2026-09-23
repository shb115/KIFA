"""Independent BAKSHEESH validations: my own cuts, my own absorption derivation."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import json, time, itertools
from multiprocessing import Pool
import audit_dp as D

def lam_mons(Sb,lam):
    tt=[]
    for x in range(16):
        y=Sb[x]; v=0
        for i in range(4):
            if (lam>>i)&1: v^=(y>>i)&1
        tt.append(v)
    return {m for m in D.moebius(tt,4) if m!=0}
def lam_ok_k(Sb,lam):
    mons=lam_mons(Sb,lam)
    return {k for k in range(16) if any(D.dom(m,k) for m in mons)}

def model_skiplast(cip,r):
    m=D.M(); a0=m.nvar(128); cur=list(a0); layers=[]
    for i in range(1,r+1):
        out=m.nvar(128)
        layers.append([([cur[4*n+j] for j in range(4)],[out[4*n+j] for j in range(4)]) for n in range(32)])
        cur=[out[D.PI[k]] for k in range(128)] if i<r else out
    cs=D.cuts_for(D.SB[cip],True)
    for ri,boxes in enumerate(layers):
        if ri==r-1: continue
        for i4,o4 in boxes:
            order=[i4[3],i4[2],i4[1],i4[0],o4[3],o4[2],o4[1],o4[0]]
            for co,c in cs: m.rows.append(([(order[t],co[t]) for t in range(8) if co[t]!=0],c))
    return m,a0,layers,cur,[b for bx in layers[:r-1] for b in bx]

def lin_bal(cip,r,kin,nib,lam,pre):
    m,a0,layers,ar,boxes=pre
    fx={a0[t]:int(kin[t]) for t in range(128)}
    for nb in range(32):
        if nb!=nib:
            for v in layers[r-1][nb][0]: fx[v]=0
    if not D.zprop(boxes,fx): return True
    in4=layers[r-1][nib][0]; good=lam_ok_k(D.SB[cip],lam); extra=[]
    for k in range(16):
        if k in good: continue
        terms=[]; const=bin(k).count("1")-1; dead=False
        for t in range(4):
            v=in4[t]; b=(k>>t)&1; f=fx.get(v)
            if f is not None:
                if f!=b: dead=True; break
                const+=(1-2*b)*f
            else: terms.append((v,1-2*b))
        if dead: continue
        if not terms: return True
        extra.append((terms,const))
    return not D.solve(D.lp(m.rows,fx,extra))

CB={}; CS={}
def kin_nib(f):
    k=[0]*128
    for q in range(4): k[4*f+q]=1
    return k
def j_bit(t):
    r,f,j=t
    if r not in CB: CB[r]=D.model("baksheesh",r)
    return (f,j,D.bit_bal("baksheesh",r,kin_nib(f),j,CB[r]))
def j_lam(t):
    r,f,nib,lam=t
    if r not in CS: CS[r]=model_skiplast("baksheesh",r)
    return (f,nib,lam,lin_bal("baksheesh",r,kin_nib(f),nib,lam,CS[r]))

if __name__=="__main__":
    print("BAKSHEESH lambda ANF: 0x7 ->",sorted(lam_mons(D.BAK_S,0x7)),
          " 0x9 ->",sorted(lam_mons(D.BAK_S,0x9))," 0xe ->",sorted(lam_mons(D.BAK_S,0xe)))
    # VALIDATION 2 : r=5 single bits, all 32 fault nibbles
    for r in (5,6):
        t0=time.time()
        with Pool(min(40, os.cpu_count() or 4)) as p: out=p.map(j_bit,[(r,f,j) for f in range(32) for j in range(128)],chunksize=16)
        res={f:sorted(j for (ff,j,b) in out if ff==f and b) for f in range(32)}
        print("BAK r=%d single-bit: sizes=%s  (%.1fs)"%(r,sorted(set(len(v) for v in res.values())),time.time()-t0))
    # VALIDATION 3c : weight-2/3 linear masks, 6 rounds
    t0=time.time()
    tasks=[(6,f,n,l) for f in range(32) for n in range(32) for l in (0x7,0x9,0xe)]
    with Pool(min(40, os.cpu_count() or 4)) as p: out=p.map(j_lam,tasks,chunksize=8)
    print("  (%.1fs)"%(time.time()-t0))
    for lam in (0x7,0x9,0xe):
        byf={f:sorted(n for (ff,n,l,b) in out if ff==f and l==lam and b) for f in range(32)}
        full=[f for f in range(32) if len(byf[f])==32]
        print("  lambda=%#x : proved for all 32 output S-boxes at fault nibbles %s"%(lam,full))

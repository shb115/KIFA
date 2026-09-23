"""Adversarial mutation tests: deliberately break the model, confirm the
DiFA match disappears. A model that matched A by accident (or that was
degenerate) would be insensitive to these."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import audit_dp as D
from multiprocessing import Pool
A=[0,1,2,4,5,6,8,9,12,13,16,17,18,20,21,22,24,25,28,29,32,33,34,36,37,38,40,41,44,45,48,49,50,52,53,54,56,57,60,61,64,65,66,68,69,70,72,73,76,77,80,81,82,84,85,86,88,89,92,93,96,97,98,100,101,102,104,105,108,109,112,113,114,116,117,118,120,121,124,125]
MODE=None
def build_mut(r,mode):
    m=D.M(); a0=m.nvar(128); cur=list(a0); layers=[]
    for i in range(1,r+1):
        out=m.nvar(128)
        layers.append([([cur[4*n+j] for j in range(4)],[out[4*n+j] for j in range(4)]) for n in range(32)])
        if i<r:
            if mode=="identity": cur=list(out)
            elif mode=="Pfwd":   cur=[out[D.P[k]] for k in range(128)]   # wrong direction
            else:                cur=[out[D.PI[k]] for k in range(128)]
        else: cur=out
    cs=D.cuts_for(D.GIFT_S,True)
    for ri,boxes in enumerate(layers):
        if mode=="drop2" and ri==2: continue          # omit an S-box layer entirely
        for i4,o4 in boxes:
            order=[i4[3],i4[2],i4[1],i4[0],o4[3],o4[2],o4[1],o4[0]]
            for co,c in cs:
                m.rows.append(([(order[t],co[t]) for t in range(8) if co[t]!=0],c))
    return m,a0,layers,cur,[b for bx in layers for b in bx]
def job(t):
    mode,nib,j=t
    pre=build_mut(5,mode)
    kin=[0]*128
    for q in range(4): kin[4*nib+q]=1
    return (j, D.bit_bal("gift128",5,kin,j,pre, forward=(mode!="drop2")))
if __name__=="__main__":
    for mode in ("baseline","identity","Pfwd","drop2"):
        tasks=[(mode,0,j) for j in range(128)]
        with Pool(min(40, os.cpu_count() or 4)) as p: out=p.map(job,tasks)
        s=sorted(j for j,b in out if b)
        print("%-9s nibble0 r=5 -> %3d balanced   == A: %s" % (mode,len(s),s==A))

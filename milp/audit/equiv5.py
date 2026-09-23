"""Discriminating test: r=5 GIFT, where reduced gives 80 (bits 0,1,2 balanced;
bits 3,7,10 NOT).  Run the UNREDUCED-table model on those 6 bits."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import time, audit_dp as D
from multiprocessing import Pool
from equiv import mut_model
def job(j):
    pre=mut_model("gift128",5,False)
    k=[0]*128
    for q in range(4): k[q]=1
    t=time.time()
    b=D.bit_bal("gift128",5,k,j,pre,forward=False)     # forward rule invalid here
    return (j,b,time.time()-t)
if __name__=="__main__":
    m=mut_model("gift128",5,False)
    print("UNREDUCED model: %d rows, %d vars"%(len(m[0].rows),m[0].nv))
    with Pool(6) as p: out=p.map(job,[0,1,2,3,7,10])
    exp={0:True,1:True,2:True,3:False,7:False,10:False}   # reduced-model answer
    for j,b,dt in out:
        print("  bit %2d : unreduced=%-5s reduced=%-5s  agree=%-5s  (%.1fs)"%(j,b,exp[j],b==exp[j],dt))
    print("ALL AGREE:", all(b==exp[j] for j,b,_ in out))

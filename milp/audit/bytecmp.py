"""Still a READINESS check: does the byte-width weight-1 output match the artifact
file as a SET, or only in cardinality?  (Counts alone can agree by accident.)"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import re, audit_dp as D
from multiprocessing import Pool
from props import parse, to_pre, path as prop_path
import os
C={}
def job(t):
    cip,r,pos,j=t
    if (cip,r) not in C: C[(cip,r)]=D.model(cip,r)
    k=[0]*128
    for q in range(8): k[8*pos+q]=1
    return (j,D.bit_bal(cip,r,k,j,C[(cip,r)]))
def sweep(cip,r,pos):
    with Pool(min(40, os.cpu_count() or 4)) as p: o=p.map(job,[(cip,r,pos,j) for j in range(128)],chunksize=4)
    return sorted(j for j,b in o if b)
if __name__=="__main__":
    for cip,fn,r in (("gift128","GIFT_kifa_5r_byte.txt",5),
                     ("gift128","GIFT_kifa_6r_byte.txt",6),
                     ("baksheesh","BAK_kifa_6r_byte.txt",6)):
        sup=parse(prop_path(fn)); pre=to_pre(sup)
        w1=sorted(s[0] for s in pre if len(s)==1)
        w2=[s for s in pre if len(s)>1]
        m=sweep(cip,r,0)
        print("%-10s r=%d byte0 : file weight-1 =%3d, MILP weight-1 =%3d | SET EQUAL: %s | file has %d higher-weight props"
              %(cip,r,len(w1),len(m),sorted(w1)==m,len(w2)))

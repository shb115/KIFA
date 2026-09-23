import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
AUDIT_OUT = os.path.join(MILP, "Results", "validation", "audit")
if MILP not in sys.path:
    sys.path.insert(0, MILP)

import os, audit_dp as D
from multiprocessing import Pool
from props import parse, to_pre, classify_pre, path as prop_path
from mybak import model_skiplast, lin_bal
C={}
def kin_byte(b):
    k=[0]*128
    for q in range(8): k[8*b+q]=1
    return k
def job(t):
    cip,r,pos,nb,lam=t
    if (cip,r) not in C: C[(cip,r)]=model_skiplast(cip,r)
    return (nb,lam,lin_bal(cip,r,kin_byte(pos),nb,lam,C[(cip,r)]))
if __name__=="__main__":
    for cip,fn,r in (("gift128","GIFT_kifa_6r_byte.txt",6),("baksheesh","BAK_kifa_6r_byte.txt",6),
                     ("baksheesh","BAK_kifa_7r_byte.txt",7)):
        sup=parse(prop_path(fn)); pre=to_pre(sup)
        cls=[classify_pre(s) for s in pre]
        assert all(c is not None for c in cls)
        hi=[c for c,s in zip(cls,pre) if len(s)>1]
        with Pool(min(40, os.cpu_count() or 4)) as p: o=p.map(job,[(cip,r,0,n,l) for (n,l) in cls])
        proved=[(n,l) for (n,l,b) in o if b]
        hip=[c for c in hi if c in proved]
        from collections import Counter
        print("%-10s %-24s r=%d : MILP proves %3d/%3d of the file   %s"
              %(cip,fn,r,len(proved),len(cls),{hex(k):"%d/%d"%(sum(1 for n,l in proved if l==k),v)
                for k,v in sorted(Counter(l for n,l in cls).items())}))
        print("        higher-weight props: %s -> proved %d/%d"%([(n,hex(l)) for n,l in hi],len(hip),len(hi)))

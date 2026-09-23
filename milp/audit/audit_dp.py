"""Fully independent two-subset bit-based division property MILP.
Nothing is imported from milp/dp_core.py or milp/dp_milp.py: the S-box relation is
encoded as no-good cuts derived from this file's own ANF / Algorithm-2 table, not
from any supplied inequality list.  Solver: glpsol.  Used to audit the primary
model by re-deciding the same settings with an independent implementation."""
import itertools, os, subprocess, tempfile, sys

GIFT_S=[0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe]
BAK_S =[0x3,0x0,0x6,0xd,0xb,0x5,0x8,0xe,0xc,0xf,0x9,0x2,0x4,0xa,0x7,0x1]
PRESENT_S=[0xC,0x5,0x6,0xB,0x9,0x0,0xA,0xD,0x3,0xE,0xF,0x8,0x4,0x7,0x1,0x2]
RECT_S=[0x6,0x5,0xC,0xA,0x1,0xE,0x7,0x9,0xB,0x0,0x3,0xD,0x8,0xF,0x4,0x2]
def perm(i): return 4*(i//16)+32*((3*((i%16)//4)+(i%4))%4)+(i%4)
P=[perm(i) for i in range(128)]
PI=[0]*128
for i in range(128): PI[P[i]]=i

def moebius(tt,n=4):
    a=list(tt)
    for i in range(n):
        st=1<<i
        for j in range(1<<n):
            if j&st: a[j]^=a[j^st]
    return {m for m in range(1<<n) if a[m]}
def pi_u_anf(Sb,u,n=4):
    tt=[]
    for x in range(1<<n):
        y=Sb[x]; v=1
        for i in range(n):
            if (u>>i)&1: v&=(y>>i)&1
        tt.append(v)
    return moebius(tt,n)
def dom(a,b): return (a&b)==b          # a >= b
def table(Sb,n=4,reduce=True):
    anf={u:pi_u_anf(Sb,u,n) for u in range(1<<n)}
    T={}
    for k in range(1<<n):
        Kb=[u for u in range(1<<n) if any(dom(m,k) for m in anf[u])]
        T[k]=sorted(u for u in Kb if not any(v!=u and dom(u,v) for v in Kb)) if reduce else sorted(Kb)
    return T
def points(Sb,reduce=True):
    T=table(Sb,4,reduce); pts=set()
    for k,Ks in T.items():
        for u in Ks:
            pts.add(tuple((k>>i)&1 for i in range(3,-1,-1))+tuple((u>>i)&1 for i in range(3,-1,-1)))
    return pts

class M:
    def __init__(s): s.rows=[]; s.nv=0
    def nvar(s,n):
        r=list(range(s.nv,s.nv+n)); s.nv+=n; return r

def build(cipher,r):
    m=M(); a0=m.nvar(128); cur=list(a0); layers=[]
    for i in range(1,r+1):
        out=m.nvar(128)
        layers.append([([cur[4*n+j] for j in range(4)],[out[4*n+j] for j in range(4)]) for n in range(32)])
        cur=[out[PI[k]] for k in range(128)] if i<r else out
    return m,a0,layers,cur

def cuts_for(Sb,reduce=True):
    good=points(Sb,reduce); out=[]
    for p in itertools.product([0,1],repeat=8):
        if p in good: continue
        out.append((tuple(1-2*p[i] for i in range(8)), sum(p)-1))
    return out

def zprop(boxes,fx,forward=True):
    ch=True
    while ch:
        ch=False
        for i4,o4 in boxes:
            zi=all(fx.get(v)==0 for v in i4); zo=all(fx.get(v)==0 for v in o4)
            if zi and zo: continue
            if zi and not forward: continue
            if zi or zo:
                for v in (o4 if zi else i4):
                    if fx.get(v)==1: return False
                    if v not in fx: fx[v]=0; ch=True
    return True

def lp(rows,fx,extra=None):
    out=[];used=set()
    for terms,c in list(rows)+list(extra or []):
        cc=c;t=[]
        for v,co in terms:
            f=fx.get(v)
            if f is None: t.append((v,co))
            elif f==1: cc+=co
        if not t:
            if cc<0: return None
            continue
        used.update(v for v,_ in t); out.append((t,cc))
    if not out: return ""
    L=["Minimize"," obj: 0 x%d"%min(used),"Subject To"]
    for i,(t,c) in enumerate(out):
        L.append(" r%d: %s >= %d"%(i," ".join(("+ %d x%d"%(co,v)) if co>0 else ("- %d x%d"%(-co,v)) for v,co in t),-c))
    L.append("Binary"); su=sorted(used)
    for i in range(0,len(su),20): L.append(" "+" ".join("x%d"%v for v in su[i:i+20]))
    L.append("End"); return "\n".join(L)+"\n"

def solve(txt):
    if txt is None: return False
    if txt=="": return True
    fd,p=tempfile.mkstemp(suffix=".lp"); os.write(fd,txt.encode()); os.close(fd)
    try:
        o=subprocess.run(["glpsol","--lp",p,"--tmlim","3600"],capture_output=True,text=True).stdout
        for pat in ("NO PRIMAL FEASIBLE SOLUTION","NO INTEGER FEASIBLE SOLUTION","NO FEASIBLE SOLUTION","PROBLEM IS INFEASIBLE"):
            if pat in o: return False
        if "INTEGER OPTIMAL" in o or "OPTIMAL SOLUTION FOUND" in o: return True
        raise RuntimeError("glpsol: "+o[-1500:])
    finally: os.unlink(p)

SB={"gift128":GIFT_S,"baksheesh":BAK_S}
def model(cipher,r,reduce=True):
    m,a0,layers,ar=build(cipher,r)
    cs=cuts_for(SB[cipher],reduce)
    for boxes in layers:
        for i4,o4 in boxes:
            order=[i4[3],i4[2],i4[1],i4[0],o4[3],o4[2],o4[1],o4[0]]
            for co,c in cs:
                m.rows.append(([(order[i],co[i]) for i in range(8) if co[i]!=0],c))
    allb=[b for bx in layers for b in bx]
    return m,a0,layers,ar,allb

def bit_bal(cipher,r,kin,j,pre=None,forward=True):
    m,a0,layers,ar,boxes=pre or model(cipher,r)
    fx={a0[t]:int(kin[t]) for t in range(128)}
    for t in range(128): fx[ar[t]]=1 if t==j else 0
    if not zprop(boxes,fx,forward): return True
    return not solve(lp(m.rows,fx))

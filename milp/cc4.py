import os
import multiprocessing as mp, time, sys
from dp_milp import make_model, bit_balanced
from val1_gift import DIFA_A, DIFA_B
_G={}
def _init(cipher,r,m,solver):
    k=[0]*128
    for j in range(4): k[4*m+j]=1
    _G.update(c=cipher,r=r,k=k,s=solver,pre=make_model(cipher,r,k))
def _bit(j):
    return j, bit_balanced(_G["c"],_G["r"],_G["k"],j,solver=_G["s"],prebuilt=_G["pre"])[0]
def sweep(cipher,r,m,solver="glpk",procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs,initializer=_init,initargs=(cipher,r,m,solver)) as p:
        return sorted(j for j,b in p.map(_bit,range(128),chunksize=2) if b)

if __name__ == "__main__":
    print("== CBC (PuLP-bundled) vs GLPK 5.0, full 128-bit sweeps")
    for cipher,r,m,ref in [("gift128",4,0,None),("gift128",5,0,DIFA_A),("gift128",5,20,DIFA_B),
                           ("baksheesh",5,0,None),("baksheesh",5,17,None),("baksheesh",6,3,None)]:
        t=time.time(); g=sweep(cipher,r,m,"glpk"); c=sweep(cipher,r,m,"cbc")
        extra="" if ref is None else " ; == published set : %s"%(g==ref)
        print("   %-10s r=%d nibble %2d : glpk %3d bits, cbc %3d bits, identical : %s%s  (%.1fs)"
              %(cipher,r,m,len(g),len(c),g==c,extra,time.time()-t)); sys.stdout.flush()

    print()
    print("== longest nibble-fault distinguisher (weight-1, per fault position)")
    for cipher,label in (("gift128","GIFT-128"),("baksheesh","BAKSHEESH")):
        for r in (4,5,6,7):
            cnt=[len(sweep(cipher,r,m)) for m in range(0,32,8)]
            print("   %-10s r=%d : balanced bits for nibbles 0,8,16,24 = %s"%(label,r,cnt))
            sys.stdout.flush()

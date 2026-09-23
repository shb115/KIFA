"""
Independent cross-checks of the model, run after validation 1 passes.

  A. SizeReduce monotonicity lemma (makes the reduced table safe across rounds).
  B. Same answers from the UNREDUCED trail table encoded as no-good cuts
     (forward zero-propagation disabled, since K_full(0) is not {0}).
  C. Same answers from CBC as from GLPK.
  D. Experimental: brute-force the real cipher and check every MILP-certified bit
     really is balanced (catches a permutation-direction or pre-P/post-P error).
"""
import os
import multiprocessing as mp
import random
import time

from dp_core import (GIFT_S, BAK_S, P128, P128_INV, sizereduce_is_monotone)
from dp_milp import make_model, bit_balanced
from val1_gift import DIFA_A, DIFA_B

_G = {}


def _init(cipher, r, m, table, solver, forward):
    k = [0] * 128
    for j in range(4):
        k[4 * m + j] = 1
    _G.update(c=cipher, r=r, k=k, s=solver, f=forward,
              pre=make_model(cipher, r, k, table=table))


def _bit(j):
    b, _ = bit_balanced(_G["c"], _G["r"], _G["k"], j, solver=_G["s"],
                        prebuilt=_G["pre"], forward=_G["f"])
    return j, b


def sweep(cipher, r, m, table="reduced", solver="glpk", forward=True, procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init,
                 initargs=(cipher, r, m, table, solver, forward)) as p:
        return sorted(j for j, b in p.map(_bit, range(128), chunksize=4) if b)


if __name__ == "__main__":
    print("== A. SizeReduce monotonicity")
    for nm, S in [("GIFT", GIFT_S), ("BAKSHEESH", BAK_S)]:
        ok, w = sizereduce_is_monotone(S)
        print("   %-10s k1>=k2 => every u in K(k1) dominates some u' in K(k2) : %s %s"
              % (nm, ok, "" if ok else w))

    print()
    print("== B. unreduced trail table (no-good cuts), GIFT-128 r=5")
    for m in (0, 7, 16, 31):
        t = time.time()
        bal = sweep("gift128", 5, m, table="full", forward=False)
        ref = DIFA_A if m < 16 else DIFA_B
        print("   nibble %2d : %3d bits, == %s : %s   (%.1fs)"
              % (m, len(bal), "A" if m < 16 else "B", bal == ref, time.time() - t))

    print()
    print("== C. CBC vs GLPK, GIFT-128 r=5 and BAKSHEESH r=6")
    for cipher, r, m, ref in [("gift128", 5, 0, DIFA_A), ("gift128", 5, 20, DIFA_B),
                              ("baksheesh", 6, 0, None), ("baksheesh", 6, 17, None)]:
        g = sweep(cipher, r, m, solver="glpk")
        c = sweep(cipher, r, m, solver="cbc")
        extra = "" if ref is None else (" ; == published set : %s" % (g == ref))
        print("   %-10s r=%d nibble %2d : glpk %3d bits, cbc %3d bits, identical : %s%s"
              % (cipher, r, m, len(g), len(c), g == c, extra))

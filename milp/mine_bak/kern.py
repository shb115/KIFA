"""Structure of the kernel-mined BAKSHEESH byte-fault property files, in PRE-P frame."""
import os, collections
import sys

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

from dp_core import P128, P128_INV
from props import parse, to_pre, classify_pre, path as prop_path

def load(fn):
    sups = parse(prop_path(fn))
    pre = to_pre(sups)
    return sups, pre

def rank(vecs):
    """GF(2) rank of 128-bit masks given as supports."""
    basis = []
    for s in vecs:
        v = 0
        for b in s: v ^= 1 << b
        for u in basis:
            v = min(v, v ^ u)
        if v: basis.append(v); basis.sort(reverse=True)
    return len(basis)

for fn in ("kernel_properties_6r_byte_fault.txt",
           "kernel_properties_7r_byte_fault.txt",
           "kernel_properties_6r_posinv.txt"):
    sups, pre = load(fn)
    wh = collections.Counter(len(s) for s in sups)
    cls = [classify_pre(s) for s in pre]
    ok = sum(1 for c in cls if c is not None)
    lamh = collections.Counter(c[1] for c in cls if c)
    nbh  = collections.Counter(c[0] for c in cls if c)
    print("%-40s n=%3d  postP-weights=%s" % (fn, len(sups), dict(sorted(wh.items()))))
    print("     single-S-box in pre-P: %d/%d   GF(2) rank=%d" % (ok, len(sups), rank(sups)))
    print("     lambda histogram: %s" % {hex(k):v for k,v in sorted(lamh.items())})
    print("     S-boxes touched : %d  (per-Sbox count histogram %s)"
          % (len(nbh), dict(sorted(collections.Counter(nbh.values()).items()))))
    print()

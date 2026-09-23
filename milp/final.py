"""
Remaining items:
  1. Position-specific comparison against the artifact property files (they were
     mined for the artifact's own fault position, state byte 0 => nibble 0).
  2. Round-by-round tractability and timing.
"""
import collections
import multiprocessing as mp
import os
import subprocess
import time

from dp_core import P128, P128_INV
from dp_milp import make_model, bit_balanced, linear_mask_balanced
from props import parse, to_pre, classify_pre, path as prop_path
from val1_gift import DIFA_A, DIFA_B

HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cref", "harness")
ALLMASKS = [(nb, lam) for nb in range(32) for lam in range(1, 16)]
_G = {}


def _init(cipher, r, kin):
    _G.update(c=cipher, r=r, k=kin,
              pre=make_model(cipher, r, kin),
              pre_abs=make_model(cipher, r, kin, skip_round=r - 1))


def _bit(j):
    return j, bit_balanced(_G["c"], _G["r"], _G["k"], j, prebuilt=_G["pre"])[0]


def _mask(a):
    nb, lam = a
    return (nb, lam), linear_mask_balanced(_G["c"], _G["r"], _G["k"], nb, lam,
                                           prebuilt=_G["pre_abs"])


def kin_of(kind, pos):
    k = [0] * 128
    n = 4 if kind == "nibble" else 8
    for j in range(n):
        k[n * pos + j] = 1
    return k


def milp_bits(cipher, r, kin, procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(cipher, r, kin)) as p:
        return sorted(j for j, b in p.map(_bit, range(128), chunksize=4) if b)


def milp_masks(cipher, r, kin, procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(cipher, r, kin)) as p:
        return dict(p.map(_mask, ALLMASKS, chunksize=2))


def expt(cipher, fstate, r, kind, pos, trials=60, seed=4242):
    o = subprocess.run([HARNESS, cipher, str(fstate), str(r), kind, str(pos),
                        str(trials), str(seed)], capture_output=True, text=True)
    L = o.stdout.strip().split("\n")
    bits = set(int(t) for t in L[0].split(":")[1].split())
    ms = set(tuple(int(x) for x in t.split(",")) for t in L[1].split(":")[1].split())
    return bits, ms


def compare(label, fn, mcipher, ecipher, fstate, r, kind, pos):
    sups = parse(prop_path(fn))
    cls = [classify_pre(s) for s in to_pre(sups)]
    assert all(c is not None for c in cls), "%s: a support straddles S-boxes" % fn
    kin = kin_of(kind, pos)
    mm = milp_masks(mcipher, r, kin)
    eb, em = expt(ecipher, fstate, r, kind, pos)
    hist = collections.Counter(c[1] for c in cls)
    proved = [c for c in cls if mm[c]]
    ph = collections.Counter(c[1] for c in proved)
    viol = [j for j in ALLMASKS if mm[j] and j not in em]
    print("  %s   [%s %s fault at pos %d, %dR]" % (label, ecipher, kind, pos, r))
    print("      file: %d props, pre-P lambda histogram %s"
          % (len(cls), {hex(k): v for k, v in sorted(hist.items())}))
    print("      MILP proves %d / %d of them   %s"
          % (len(proved), len(cls),
             {hex(k): "%d/%d" % (ph.get(k, 0), hist[k]) for k in sorted(hist)}))
    print("      MILP proves %d of the 480 single-S-box masks; experiment finds %d balanced"
          % (sum(1 for j in ALLMASKS if mm[j]), len(em)))
    print("      soundness violations: %d" % len(viol))
    return mm, em, cls


if __name__ == "__main__":
    print("=== 1. artifact property files, at the artifact's own fault position ===")
    compare("GIFT 5R nibble (80 props)", "GIFT_kifa_5r_nibble.txt",
            "gift128", "gift", 33, 5, "nibble", 0)
    # the GIFT 5R file must be exactly P128(A)
    sups = parse(prop_path("GIFT_kifa_5r_nibble.txt"))
    flat = sorted(s[0] for s in sups)
    print("      artifact file, P128^-1 applied == DiFA set A : %s"
          % (sorted(P128_INV[b] for b in flat) == DIFA_A))
    print()
    compare("GIFT 4R nibble (128 props)", "GIFT_kifa_4r_nibble.txt",
            "gift128", "gift", 33, 4, "nibble", 0)
    print()
    compare("DIFA-Rent 6R nibble (32)", "BAK_difarent_6r_nibble.txt",
            "baksheesh", "bak", 28, 6, "nibble", 0)
    print()
    compare("KIFA 6R nibble (48)", "BAK_kifa_6r_nibble.txt",
            "baksheesh", "bak", 28, 6, "nibble", 0)

    print()
    print("=== 2. tractability: one balanced-bit decision, single core ===")
    print("    cipher      r   vars  rows(model)  median s   max s   balanced/128")
    for cipher, kind in (("gift128", "nibble"), ("baksheesh", "nibble")):
        for r in range(4, 13):
            kin = kin_of(kind, 0)
            m, a0, layers, ar, boxes = make_model(cipher, r, kin)
            ts = []
            nb = 0
            for j in range(0, 128, 8):
                t = time.time()
                b, _ = bit_balanced(cipher, r, kin, j, prebuilt=(m, a0, layers, ar, boxes))
                ts.append(time.time() - t)
                nb += b
            ts.sort()
            print("    %-10s %2d  %5d  %7d      %.4f    %.4f   (%d/16 sampled)"
                  % (cipher, r, m.nvar, len(m.rows), ts[len(ts) // 2], ts[-1], nb))

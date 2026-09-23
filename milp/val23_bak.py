"""
VALIDATION 2 and 3.  BAKSHEESH, single nibble active at N^28.

  r = 5  ->  PRE-P = S-box output of R33 ; POST-P = N^33.
             DIFA-Rent / artifact claim: all 128 single bits of N^33 balanced.
  r = 6  ->  PRE-P = S-box output of R34 ; POST-P = N^34.
             DIFA-Rent: 32 weight-3 props, y0+y1+y2 = 0 per S-box (pre-P).
             KIFA kernel miner: 48 props.

N^t = the state after t round functions (artifact C code), so a nibble fault at
N^28 feeds rounds R29..R33 (5 rounds) / R29..R34 (6 rounds).
Key, whitening key and round constants are the identity in the model.
"""
import collections
import json
import multiprocessing as mp
import os
import subprocess
import sys
import time

from dp_core import P128, P128_INV, BAK_S, lambda_maxmons
from dp_milp import make_model, bit_balanced, linear_mask_balanced
from props import parse, to_pre, classify_pre, path as prop_path

VALOUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "Results", "validation")
os.makedirs(VALOUT, exist_ok=True)


HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cref", "harness")
_G = {}


def _init(r, m):
    k = [0] * 128
    for j in range(4):
        k[4 * m + j] = 1
    _G.update(r=r, k=k, pre=make_model("baksheesh", r, k),
              pre_abs=make_model("baksheesh", r, k, skip_round=r - 1))


def _bit(j):
    b, _ = bit_balanced("baksheesh", _G["r"], _G["k"], j, prebuilt=_G["pre"])
    return j, b


def _mask(arg):
    nb, lam = arg
    return (nb, lam), linear_mask_balanced("baksheesh", _G["r"], _G["k"], nb, lam,
                                           prebuilt=_G["pre_abs"])


def sweep_bits(r, m, procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(r, m)) as p:
        return sorted(j for j, b in p.map(_bit, range(128), chunksize=4) if b)


def sweep_masks(r, m, jobs, procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(r, m)) as p:
        return dict(p.map(_mask, jobs, chunksize=2))


def experiment(fstate, r, m, trials=60, seed=777):
    """Ground truth from the artifact's own reference C code."""
    out = subprocess.run([HARNESS, "bak", str(fstate), str(r), "nibble", str(m),
                          str(trials), str(seed)], capture_output=True, text=True)
    lines = out.stdout.strip().split("\n")
    bits = set(int(t) for t in lines[0].split(":")[1].split())
    masks = set()
    for tok in lines[1].split(":")[1].split():
        a, b = tok.split(",")
        masks.add((int(a), int(b)))
    return bits, masks


ALL_JOBS = [(nb, lam) for nb in range(32) for lam in range(1, 16)]

if __name__ == "__main__":
    res = {}

    # ------------------------------------------------------------ VALIDATION 2
    print("=== VALIDATION 2: BAKSHEESH, nibble fault at N^28, 5 rounds ===")
    print("    PRE-P = S-box output of R33 ; POST-P = N^33 (P128 applied)")
    t0 = time.time()
    r5 = {m: sweep_bits(5, m) for m in range(32)}
    bad = [m for m in range(32) if len(r5[m]) != 128]
    for m in range(32):
        e_bits, _ = experiment(28, 5, m, trials=40)
        flag = "" if set(r5[m]) <= e_bits else "  <<< UNSOUND"
        print("  fault nibble %2d : MILP proves %3d / 128 ; experiment finds %3d%s"
              % (m, len(r5[m]), len(e_bits), flag))
    print("  --> all 32 fault positions: all 128 single bits PROVED balanced : %s   (%.1fs)"
          % (not bad, time.time() - t0))
    for m in bad:
        miss = sorted(set(range(128)) - set(r5[m]))
        print("      nibble %2d not proved (PRE-P) : %s" % (m, miss))
        print("      nibble %2d not proved (POST-P): %s" % (m, sorted(P128[j] for j in miss)))
    res["v2"] = r5

    # ------------------------------------------------------------ VALIDATION 3
    print()
    print("=== VALIDATION 3: BAKSHEESH, nibble fault at N^28, 6 rounds ===")
    print("    PRE-P = S-box output of R34 ; POST-P = N^34 (P128 applied)")

    t0 = time.time()
    r6 = {m: sweep_bits(6, m) for m in range(32)}
    r6e = {m: experiment(28, 6, m, trials=60) for m in range(32)}
    print("  (a) weight-1 (single output bit):")
    tot_m = sum(len(r6[m]) for m in range(32))
    tot_e = sum(len(r6e[m][0]) for m in range(32))
    print("      MILP proves      : %s" % {m: len(r6[m]) for m in range(32)})
    print("      experiment finds : %s" % {m: len(r6e[m][0]) for m in range(32)})
    unsound = [m for m in range(32) if not set(r6[m]) <= r6e[m][0]]
    print("      soundness (MILP subset of experiment) violated for: %s" % (unsound or "none"))
    inv_m = set.intersection(*[set(r6[m]) for m in range(32)])
    inv_e = set.intersection(*[r6e[m][0] for m in range(32)])
    print("      fault-invariant: MILP %d bits, experiment %d bits   (%.1fs)"
          % (len(inv_m), len(inv_e), time.time() - t0))
    res["v3_w1"] = r6

    # (b) every single-S-box linear mask, MILP (mask absorbed) vs experiment
    t0 = time.time()
    milp_masks = {m: sweep_masks(6, m, ALL_JOBS) for m in range(32)}
    print()
    print("  (b) all 15 non-zero linear masks lambda on each of the 32 output S-boxes")
    print("      (MILP: mask absorbed into the last S-box layer)")
    print("      lambda | MILP proved (of 32 nibbles) | experiment balanced (of 32)")
    for lam in range(1, 16):
        cm = sum(1 for nb in range(32) if all(milp_masks[m][(nb, lam)] for m in range(32)))
        ce = sum(1 for nb in range(32) if all((nb, lam) in r6e[m][1] for m in range(32)))
        print("       0x%x   | %2d                          | %2d" % (lam, cm, ce))
    # soundness over masks
    viol = [(m, j) for m in range(32) for j in ALL_JOBS
            if milp_masks[m][j] and j not in r6e[m][1]]
    print("      soundness violations over 32*480 mask tests: %d" % len(viol))
    print("      (%.1fs)" % (time.time() - t0))

    # (c) the published / mined sets
    print()
    for label, fn in [("DIFA-Rent 6R (32 props)", "BAK_difarent_6r_nibble.txt"),
                      ("KIFA 6R nibble (48 props)", "BAK_kifa_6r_nibble.txt")]:
        sups = parse(prop_path(fn))
        cls = [classify_pre(s) for s in to_pre(sups)]
        assert all(c is not None for c in cls)
        hist = collections.Counter(c[1] for c in cls)
        cert = [c for c in cls if all(milp_masks[m][c] for m in range(32))]
        ch = collections.Counter(c[1] for c in cert)
        print("  (c) %s" % label)
        print("      pre-P lambda histogram : %s"
              % {hex(k): v for k, v in sorted(hist.items())})
        print("      MILP proves (fault-invariantly): %d / %d   %s"
              % (len(cert), len(cls), {hex(k): "%d/%d" % (ch.get(k, 0), hist[k])
                                       for k in sorted(hist)}))
        naive = [c for c in cls
                 if all(all(4 * c[0] + t in r6[m] for t in range(4) if (c[1] >> t) & 1)
                        for m in range(32))]
        print("      naive per-bit implication would give : %d / %d" % (len(naive), len(cls)))
    res["v3_masks"] = {str(m): [[list(k), v] for k, v in milp_masks[m].items()]
                       for m in range(32)}
    json.dump({"v2": {str(k): v for k, v in r5.items()},
               "v3_w1": {str(k): v for k, v in r6.items()},
               "v3_masks": res["v3_masks"]}, open(os.path.join(VALOUT, "val23_bak.json"), "w"))
    print()
    print("done")

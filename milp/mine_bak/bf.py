"""Brute-force cross-check with the artifact reference C code (cref/harness).

harness stops after the SubCells layer of the last propagated round => PRE-P frame,
the same frame the MILP mines in.  It XORs the full 2^8 byte cube for `trials`
random (key, plaintext) pairs and reports every single-S-box mask that stayed zero.
A mask that FAILS here is definitely not balanced; a mask that survives is an
experimental upper bound.  MILP-proved subset of brute-force survivors is the
soundness check; equality means neither miner is leaving anything on the table.
"""
import json, os, subprocess, sys, collections

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MILP = os.path.dirname(HERE)                       # milp/
ROOT = os.path.dirname(MILP)                       # artifact root
if MILP not in sys.path:
    sys.path.insert(0, MILP)
RAW  = os.path.join(MILP, "Results", "bak")

H = os.environ.get("HARNESS", os.path.join(MILP, "cref", "harness"))
R = RAW

def expt(r, pos, trials, seed):
    o = subprocess.run([H, "bak", "27", str(r), "byte", str(pos), str(trials), str(seed)],
                       capture_output=True, text=True, check=True)
    L = o.stdout.strip().split("\n")
    ms = set(tuple(int(x) for x in t.split(",")) for t in L[1].split(":")[1].split())
    bits = set(int(t) for t in L[0].split(":")[1].split())
    return bits, ms

if __name__ == "__main__":
    for r in (6, 7):
        d = json.load(open(os.path.join(R, "milp_r%d_allpos.json" % r)))
        for pos in [int(x) for x in sys.argv[1:]] or [0, 1, 5, 12, 15]:
            milp = set(tuple(x) for x in d[str(pos)]["proved"])
            for trials, seed in ((60, 4242), (200, 99991)):
                _, em = expt(r, pos, trials, seed)
                viol = sorted(milp - em)
                print("r=%d byte=%2d trials=%3d seed=%5d : MILP %3d | brute-force survivors %3d"
                      " | MILP\BF (soundness violations) %d | BF\MILP (MILP missed) %d"
                      % (r, pos, trials, seed, len(milp), len(em), len(viol), len(em - milp)),
                      flush=True)
                if viol:
                    print("      VIOLATIONS: %s" % viol[:20])
                if em - milp:
                    print("      MILP-undecided but experimentally balanced: %s" % sorted(em - milp)[:20])

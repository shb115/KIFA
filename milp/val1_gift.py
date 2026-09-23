"""
VALIDATION 1.  GIFT-128, one active nibble at the input of R34, 4 and 5 rounds.
Target: DiFA (Kundu et al., ACNS 2023) Table 3 and Appendix A.

DiFA Table 3   : GIFT-128, 4 rounds -> 1 set, 128 balanced bits;
                 5 rounds -> 2 sets, 80 balanced bits each.
                 "bb denotes Balanced bit (excluding the last p-layer)"  => PRE-P frame.
DiFA Appendix A: the sets A (nibbles N0..N15) and B (nibbles N16..N31), and A cap B.
"""
import json
import os
import multiprocessing as mp
import time

from dp_core import P128
from dp_milp import make_model, bit_balanced

VALOUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "Results", "validation")
os.makedirs(VALOUT, exist_ok=True)


# --- DiFA Appendix A, transcribed verbatim from difa.pdf p. 26 -----------------
DIFA_A = [0, 1, 2, 4, 5, 6, 8, 9, 12, 13, 16, 17, 18, 20, 21, 22, 24, 25, 28, 29,
          32, 33, 34, 36, 37, 38, 40, 41, 44, 45, 48, 49, 50, 52, 53, 54, 56, 57,
          60, 61, 64, 65, 66, 68, 69, 70, 72, 73, 76, 77, 80, 81, 82, 84, 85, 86,
          88, 89, 92, 93, 96, 97, 98, 100, 101, 102, 104, 105, 108, 109, 112, 113,
          114, 116, 117, 118, 120, 121, 124, 125]
DIFA_B = [0, 1, 4, 5, 8, 9, 10, 12, 13, 14, 16, 17, 20, 21, 24, 25, 26, 28, 29,
          30, 32, 33, 36, 37, 40, 41, 42, 44, 45, 46, 48, 49, 52, 53, 56, 57, 58,
          60, 61, 62, 64, 65, 68, 69, 72, 73, 74, 76, 77, 78, 80, 81, 84, 85, 88,
          89, 90, 92, 93, 94, 96, 97, 100, 101, 104, 105, 106, 108, 109, 110, 112,
          113, 116, 117, 120, 121, 122, 124, 125, 126]
DIFA_AB = [0, 1, 4, 5, 8, 9, 12, 13, 16, 17, 20, 21, 24, 25, 28, 29, 32, 33,
           36, 37, 40, 41, 44, 45, 48, 49, 52, 53, 56, 57, 60, 61, 64, 65, 68, 69, 72,
           73, 76, 77, 80, 81, 84, 85, 88, 89, 92, 93, 96, 97, 100, 101, 104, 105,
           108, 109, 112, 113, 116, 117, 120, 121, 124, 125]

_G = {}


def _init(r, m):
    _G["r"], _G["m"] = r, m
    k = [0] * 128
    for j in range(4):
        k[4 * m + j] = 1
    _G["k"] = k
    _G["pre"] = make_model("gift128", r, k)


def _job(j):
    b, _ = bit_balanced("gift128", _G["r"], _G["k"], j, prebuilt=_G["pre"])
    return j, b


def sweep(r, m, procs=None):
    procs = procs or (os.cpu_count() or 4)
    with mp.Pool(procs, initializer=_init, initargs=(r, m)) as p:
        res = p.map(_job, range(128), chunksize=4)
    return sorted(j for j, b in res if b)


if __name__ == "__main__":
    out = {}
    t0 = time.time()
    for r in (4, 5):
        out[r] = {}
        print("=== GIFT-128, %d rounds, PRE-P frame (S-box output of R%d) ===" % (r, 33 + r))
        for m in range(32):
            t1 = time.time()
            bal = sweep(r, m)
            out[r][m] = bal
            tag = ""
            if r == 5:
                tag = "== A" if bal == DIFA_A else ("== B" if bal == DIFA_B else "!! NEITHER")
            elif r == 4:
                tag = "== all 128" if len(bal) == 128 else "!! not all 128"
            print("  nibble %2d : %3d balanced  %-14s (%.1fs)" % (m, len(bal), tag, time.time() - t1))
        print()
    # ---- summary
    print("=== VALIDATION 1 SUMMARY ===")
    r4_all = all(len(out[4][m]) == 128 for m in range(32))
    print("4 rounds: every nibble gives 128 balanced bits : %s   (DiFA Table 3: 1 set, 128 bb)"
          % r4_all)
    a_ok = all(out[5][m] == DIFA_A for m in range(0, 16))
    b_ok = all(out[5][m] == DIFA_B for m in range(16, 32))
    print("5 rounds: nibbles  0..15 give exactly DiFA set A : %s" % a_ok)
    print("5 rounds: nibbles 16..31 give exactly DiFA set B : %s" % b_ok)
    inter = set(range(128))
    for m in range(32):
        inter &= set(out[5][m])
    inter = sorted(inter)
    print("intersection over all 32 nibbles: %d elements ; == DiFA A cap B : %s"
          % (len(inter), inter == DIFA_AB))
    print("intersection == {i : i mod 4 in {0,1}} : %s"
          % (inter == sorted(i for i in range(128) if i % 4 in (0, 1))))
    # post-P reading
    postA = sorted(P128[j] for j in out[5][0])
    print("P128(A) (post-P, i.e. at the S-box INPUT of R39) has %d elements" % len(postA))
    print("P128(A cap B) == A cap B (P128 preserves i mod 4) : %s"
          % (sorted(P128[j] for j in inter) == inter))
    json.dump({str(r): {str(m): out[r][m] for m in out[r]} for r in out},
              open(os.path.join(VALOUT, "val1_gift.json"), "w"))
    print("total wall %.1fs" % (time.time() - t0))

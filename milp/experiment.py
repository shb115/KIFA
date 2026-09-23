"""
Cross-check D: brute-force the REAL ciphers and confirm that every bit the MILP
certifies is in fact balanced.  A permutation-direction error or a pre-P/post-P
frame error would show up here immediately.

Independent re-implementation of both ciphers from the artifact reference C code;
KAT-checked below before any use.
"""
import json
import os
import random
import sys

from dp_core import P128, P128_INV, GIFT_S, BAK_S

VALOUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "Results", "validation")
os.makedirs(VALOUT, exist_ok=True)


MASK = (1 << 128) - 1


def nib(v, n):
    return (v >> (4 * n)) & 0xF


def slayer(v, S):
    o = 0
    for n in range(32):
        o |= S[(v >> (4 * n)) & 0xF] << (4 * n)
    return o


def player(v):
    o = 0
    for i in range(128):
        if (v >> i) & 1:
            o |= 1 << P128[i]
    return o


# ---------------------------------------------------------------- GIFT-128
GIFT_RC = [0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B, 0x37, 0x2F, 0x1E, 0x3C,
           0x39, 0x33, 0x27, 0x0E, 0x1D, 0x3A, 0x35, 0x2B, 0x16, 0x2C, 0x18, 0x30,
           0x21, 0x02, 0x05, 0x0B, 0x17, 0x2E, 0x1C, 0x38, 0x31, 0x23, 0x06, 0x0D,
           0x1B, 0x36, 0x2D, 0x1A, 0x34, 0x29, 0x12, 0x24, 0x08, 0x11, 0x22, 0x04]


def gift_ks(mk):
    ks = [(mk >> (16 * i)) & 0xFFFF for i in range(8)]   # k0..k7, k0 = low 16 bits
    rk = []
    for r in range(40):
        V = ks[0] | (ks[1] << 16)
        U = ks[4] | (ks[5] << 16)
        rk.append((U, V))
        k1r = ((ks[1] >> 2) | (ks[1] << 14)) & 0xFFFF
        k0r = ((ks[0] >> 12) | (ks[0] << 4)) & 0xFFFF
        ks = [ks[2], ks[3], ks[4], ks[5], ks[6], ks[7], k1r, k0r]
    return rk


def gift_round(s, rk, r):
    s = slayer(s, GIFT_S)
    s = player(s)
    U, V = rk
    for i in range(32):
        s ^= ((V >> i) & 1) << (4 * i + 1)
        s ^= ((U >> i) & 1) << (4 * i + 2)
    s ^= 1 << 127
    rc = GIFT_RC[r]
    for b, pos in enumerate([3, 7, 11, 15, 19, 23]):
        s ^= ((rc >> b) & 1) << pos
    return s


def gift_enc(p, mk, nrounds=40, start=0, rk=None):
    rk = rk or gift_ks(mk)
    s = p
    for r in range(start, nrounds):
        s = gift_round(s, rk[r], r)
    return s


# ---------------------------------------------------------------- BAKSHEESH
BAK_RC = None


def bak_rc_table():
    # 6-bit constants: (5-bit LFSR << 1) | toggle, as in baksheesh_ref.c
    out = []
    lfsr = 1
    for r in range(36):
        out.append(((lfsr & 0x1F) << 1) | (r & 1))
        fb = ((lfsr >> 4) ^ (lfsr >> 1)) & 1
        lfsr = ((lfsr << 1) | fb) & 0x1F
    return out


BAK_TAPS = [8, 13, 19, 35, 67, 106]


def bak_ks(mk):
    rk = [mk]
    k = mk
    for _ in range(35):
        k = ((k >> 1) | (k << 127)) & MASK
        rk.append(k)
    return rk


def bak_round(s, rk, r, rcs):
    s = slayer(s, BAK_S)
    s = player(s)
    rc = rcs[r - 1]
    for b, pos in enumerate(BAK_TAPS):
        s ^= ((rc >> b) & 1) << pos
    s ^= rk[r]
    return s


def bak_enc(p, mk, nrounds=35, start=0, rk=None, rcs=None):
    rk = rk or bak_ks(mk)
    rcs = rcs if rcs is not None else RCS
    s = p
    if start == 0:
        s ^= rk[0]
    for r in range(start + 1, nrounds + 1):
        s = bak_round(s, rk, r, rcs)
    return s


RCS = bak_rc_table()


# ---------------------------------------------------------------- KATs
def kats():
    ok = True
    # GIFT-128-128 official KATs (artifact gift128_ref.c)
    for p, k, c in [("00000000000000000000000000000000",
                     "00000000000000000000000000000000",
                     "cd0bd738388ad3f668b15a36ceb6ff92"),
                    ("fedcba9876543210fedcba9876543210",
                     "fedcba9876543210fedcba9876543210",
                     "8422241a6dbf5a9346af468409ee0152"),
                    ("e39c141fa57dba43f08a85b6a91f86c1",
                     "d0f5c59a7700d3e799028fa9f90ad837",
                     "13ede67cbdcc3dbf400a62d6977265ea")]:
        got = gift_enc(int(p, 16), int(k, 16))
        r = "%032x" % got
        print("   GIFT  %s -> %s  %s" % (p[:8], r, "OK" if r == c else "MISMATCH " + c))
        ok &= (r == c)
    # BAKSHEESH known-answer vectors
    for p, k, c in [("00000000000000000000000000000000",
                     "00000000000000000000000000000000",
                     "c002be5e64c78a72ab9a3439518352aa"),
                    ("ffffffffffffffffffffffffffffffff",
                     "ffffffffffffffffffffffffffffffff",
                     "6f7d7746eaf0d97a154079f6bd846438")]:
        got = bak_enc(int(p, 16), int(k, 16))
        r = "%032x" % got
        print("   BAK   %s -> %s  %s" % (p[:8], r, "OK" if r == c else "MISMATCH " + c))
        ok &= (r == c)
    return ok


# ---------------------------------------------------------------- experiment
def gift_bal(fault_round, nrounds_prop, nibble, trials, rng):
    """
    Fault a nibble of X_{fault_round}, run nrounds_prop rounds, stop right after the
    S-box layer of the last one (PRE-P frame).  Returns the set of bits balanced in
    every trial.
    """
    alive = set(range(128))
    for _ in range(trials):
        mk = rng.getrandbits(128)
        rk = gift_ks(mk)
        base = gift_enc(rng.getrandbits(128), mk, nrounds=fault_round, rk=rk)
        acc = 0
        for v in range(16):
            s = (base & ~(0xF << (4 * nibble))) | (v << (4 * nibble))
            for r in range(fault_round, fault_round + nrounds_prop - 1):
                s = gift_round(s, rk[r], r)
            s = slayer(s, GIFT_S)          # last round: SubCells only  -> PRE-P
            acc ^= s
        alive &= set(j for j in range(128) if not ((acc >> j) & 1))
        if not alive:
            break
    return alive


def bak_bal(fault_round, nrounds_prop, nibble, trials, rng):
    alive = set(range(128))
    for _ in range(trials):
        mk = rng.getrandbits(128)
        rk = bak_ks(mk)
        base = bak_enc(rng.getrandbits(128), mk, nrounds=fault_round, rk=rk)
        acc = 0
        for v in range(16):
            s = (base & ~(0xF << (4 * nibble))) | (v << (4 * nibble))
            for r in range(fault_round + 1, fault_round + nrounds_prop):
                s = bak_round(s, rk, r, RCS)
            s = slayer(s, BAK_S)
            acc ^= s
        alive &= set(j for j in range(128) if not ((acc >> j) & 1))
        if not alive:
            break
    return alive


if __name__ == "__main__":
    rng = random.Random(20260918)
    print("== KAT check of the independent re-implementations")
    if not kats():
        sys.exit("KAT FAILURE - the re-implementation is wrong, experiment aborted")
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    milp = json.load(open(os.path.join(VALOUT, "val1_gift.json")))
    print()
    print("== GIFT-128, nibble fault at X_34, %d random (key,plaintext) trials" % trials)
    for r in (4, 5):
        for m in (0, 5, 15, 16, 22, 31):
            exp = gift_bal(34, r, m, trials, rng)
            cert = set(milp[str(r)][str(m)])
            print("   r=%d nibble %2d : MILP certifies %3d ; experiment finds %3d ; "
                  "certified subset of experimental : %s"
                  % (r, m, len(cert), len(exp), cert <= exp))
    print()
    print("== BAKSHEESH, nibble fault at N^28, %d trials" % trials)
    try:
        bm = json.load(open(os.path.join(VALOUT, "val23_bak.json")))
    except Exception:
        bm = None
    for r in (5, 6):
        for m in (0, 7, 16, 31):
            exp = bak_bal(28, r, m, trials, rng)
            line = "   r=%d nibble %2d : experiment finds %3d balanced bits (PRE-P)" % (r, m, len(exp))
            key = "v2" if r == 5 else "v3_w1"
            if bm and key in bm:
                cert = set(bm[key][str(m)])
                line += " ; MILP certifies %3d ; certified subset : %s" % (len(cert), cert <= exp)
            print(line)

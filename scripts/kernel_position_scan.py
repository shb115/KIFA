#!/usr/bin/env python3
"""
Kernel-miner position scans for GIFT-64, BAKSHEESH and GIFT-128 (paper Sections 4.3,
4.4 and 4.2).

Produces, per fault position, the same six-file kernel-miner output that
GIFT128/Codes/kifa_property/6r_byte_position_scan/ ships for GIFT-128, in the same
format (64 or 128 state bits):

  GIFT64/Codes/kifa_property/4r_nibble_position_scan/nibble00 .. nibble15/
      4-round properties, nibble fault at X_22 (6R nibble attack's property depth)
  GIFT64/Codes/kifa_property/5r_byte_position_scan/byte00 .. byte07/
      5-round properties, byte fault at X_21 (7R byte attacks' Stage-1 depth)
  GIFT64/Codes/kifa_property/5r_byte_position_scan_x19/byte00 .. byte07/
      5-round properties, byte fault at X_19 (second fault set of the 7R two-set
      byte attacks, properties at X_24)
  BAKSHEESH/Codes/kifa_property/7r_byte_position_scan/byte00 .. byte15/
      7-round properties, byte fault at X_27 (8R byte attacks' Stage-1 depth)
  BAKSHEESH/Codes/kifa_property/6r_byte_position_scan/byte00 .. byte15/
      6-round properties, byte fault at X_27 (8R byte attacks' Stage-2 depth)
  GIFT128/Codes/kifa_property/5r_byte_position_scan/byte00 .. byte15/
      5-round properties, byte fault at X_32 (8R byte attack's Stage-2 depth)
  GIFT128/Codes/kifa_property/5r_nibble_position_scan/nibble00 .. nibble31/
      5-round properties, nibble fault at X_33 (7R nibble attack's Stage-1 depth)
  GIFT128/Codes/kifa_property/4r_nibble_position_scan/nibble00 .. nibble31/
      4-round properties, nibble fault at X_33 (7R nibble attack's Stage-2 depth)
The GIFT-128 6-round byte scan (8R byte attack's Stage-1 depth),
GIFT128/Codes/kifa_property/6r_byte_position_scan/, is not produced by this script;
it is the reference whose pipeline this script follows.

Two further scans back paper statements about faults no KIFA attack uses.  They are
run only when named with --scan (make targets scan-nibble, scan-nibble-check and
scan-nibble-inplace in the cipher's kifa_mining/), so the default runs and the
README.txt of the scans above are unchanged:
  GIFT64/Codes/kifa_property/5r_nibble_position_scan/nibble00 .. nibble15/   (--scan 5r_nibble)
      5-round properties, nibble fault at X_21 = X_{R-7} (properties at X_26 =
      X_{R-2}); Section 4.3, "under a nibble fault the kernel miner returns only
      balanced properties that DiFA already reports" (the DiFA side is
      milp/nibble_difa.py --cipher gift64)
  BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/nibble00 .. nibble31/  (--scan 7r_nibble)
      7-round properties, nibble fault at X_27 = X_{R-8} (properties at X_34 =
      X_{R-1}); Section 4.4, "no 7-round property exists under this fault" (the
      DiFA side is milp/nibble_difa.py --cipher baksheesh)

Method -- the GIFT-128 scan's pipeline.  Run on the shipped GIFT-128 CSVs, steps 1
and 2 below turn each discovery_matrix.csv + validation_constraint_basis_matrix.csv
into exactly the shipped kernel_basis_masks.csv, row for row, at all 16 positions.

  1. Discovery.  The cipher's row emitter (<cipher>/Codes/kifa_mining/kmine*.c,
     which includes the artifact's own reference cipher) prints one parity row
     per fault structure: fresh random master key and random base plaintext per
     structure, fault swept over all 2^w values, XOR-sum of the S-box layer
     output of the last propagated round (observe_state = pre_permbits).
     1000 rows.  Their F2 null space, computed by nullspace() below (a verbatim
     copy of milp/mine_gift/kernel.py:nullspace, the GIFT-128 kernel miner's
     routine and basis convention), is the candidate space (matrix_nullity).
  2. Validation.  1000 fresh random keys x 1000 fresh structures per key.  Each
     validation row is projected onto the candidate basis (its inner product
     with every basis vector).  The F2 row space of the projections is
     validation_constraint_basis_matrix.csv (one column per candidate basis
     vector; reduced echelon form, pivot = highest column, rows by pivot).  The
     validated space is the set of candidate combinations orthogonal to every
     constraint; its basis is kernel_basis_masks.csv.
  3. Every listed mask is re-checked on all 10^6 validation rows:
     validation_failure_weight = number of validation structures on which the
     mask's XOR-sum is 1; passes_validation = (validation_failure_weight == 0).

Seeds are fixed per (scan, position) and recorded in summary.txt, so a rerun
writes byte-identical files.  Each scan's README.txt (written when all positions
of the scan are run) holds the per-position count table, the common subspace of
all positions, and the span comparison with the property files the attacks load.

usage:
  python3 scripts/kernel_position_scan.py --cipher GIFT64            # the three GIFT-64 scans
  python3 scripts/kernel_position_scan.py --cipher BAKSHEESH         # both BAKSHEESH scans
  python3 scripts/kernel_position_scan.py --cipher GIFT128           # the three GIFT-128 scans
  python3 scripts/kernel_position_scan.py --cipher GIFT64 --scan 5r_byte --pos 0
  python3 scripts/kernel_position_scan.py --cipher GIFT64 --scan 5r_nibble     # the GIFT-64 nibble scan
  python3 scripts/kernel_position_scan.py --cipher BAKSHEESH --scan 7r_nibble  # the BAKSHEESH nibble scan
  python3 scripts/kernel_position_scan.py --cipher GIFT64 --out DIR  # write a rerun elsewhere
  make -C GIFT64/Codes/kifa_mining scan          # build, rerun the three GIFT-64 scans with --out
                                                 # into GIFT64/Results/reproduce/position_scan/,
                                                 # diff -r each against the shipped folder
  make -C GIFT64/Codes/kifa_mining scan-inplace  # build, rewrite the shipped GIFT-64 scans
  (BAKSHEESH and GIFT-128: the same targets in BAKSHEESH/Codes/kifa_mining and
  GIFT128/Codes/kifa_mining; `make help` there also lists scan-check, the diff
  step alone.)
--out DIR writes DIR/<scan folder>/<position>/ (the six files) and, when every
position of a scan is run, DIR/<scan folder>/README.txt: the same tree as the
shipped <cipher>/Codes/kifa_property/<scan folder>/.
Needs Python 3.10+, numpy and a C compiler (the emitter is built on first use).
"""
import argparse
import os
import shutil
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))            # scripts/
ROOT = os.path.dirname(HERE)                                 # artifact root

sys.dont_write_bytecode = True                               # never write __pycache__

SEED0 = 20260923000

CIPHERS = {
    "GIFT64": dict(
        name="GIFT-64", nbits=64, section="4.3", claim="Sections 4.2 and 4.3",
        emitter="kmine64", perm_note=None,
        perm="P64", ref="GIFT64/Codes/cipher_ref/gift64_ref.c",
        scans=[
            # The paper's same-count statement for GIFT-64 is about byte positions
            # (Sections 4.2 and 4.3), so this nibble-fault scan makes no claim
            # (claim=None) and reports where the maximum sits, as for GIFT-128.
            dict(key="4r_nibble", width="nibble", rounds=4, fstate=22, npos=16,
                 folder="4r_nibble_position_scan", stage="4-round",
                 depth_desc="the property depth of the KIFA 6R nibble attack",
                 attacks=["6round_attack_kifa_nibble_fault"],
                 fixed="4r_nibble_fault/properties_4r_nibble_fault.txt", common=None,
                 claim=None),
            dict(key="5r_byte", width="byte", rounds=5, fstate=21, npos=8,
                 folder="5r_byte_position_scan", stage="5-round",
                 depth_desc="the Stage-1 property depth of the KIFA 7R byte attacks",
                 attacks=["7round_attack_kifa_byte_fault",
                          "7round_attack_kifa_random_position_byte_fault",
                          "7round_attack_kifa_byte_fault_two_sets",
                          "7round_attack_kifa_random_position_byte_fault_two_sets"],
                 fixed="5r_byte_fault/properties_5r_byte_fault.txt",
                 common="5r_byte_fault/properties_5r_posinv.txt"),
            # The second fault set of the two-set attacks: byte fault at X_19 = X_{R-9},
            # 5-round properties at X_24 = X_{R-4}.  seed_off keeps its seeds apart from
            # the X_21 scan's (same rounds) and from the GIFT-128 scans'.
            dict(key="5r_byte_x19", width="byte", rounds=5, fstate=19, npos=8,
                 folder="5r_byte_position_scan_x19", stage="5-round",
                 depth_desc="the property depth of the second fault set (X_19, "
                            "properties at X_24) of the KIFA 7R two-set byte attacks",
                 attacks=["7round_attack_kifa_byte_fault_two_sets",
                          "7round_attack_kifa_random_position_byte_fault_two_sets"],
                 fixed="5r_byte_fault/properties_5r_byte_fault.txt",
                 common="5r_byte_fault/properties_5r_posinv.txt",
                 seed_off=200000),
            # Extra scan (run only when named with --scan; see the module docstring):
            # nibble fault at X_21 = X_{R-7}, 5-round properties at X_26 = X_{R-2}, the
            # depth a 7R nibble attack would read.  No attack reads it and there is no
            # property file to compare with (fixed = None); the DiFA comparison is
            # milp/nibble_difa.py.  seed_off keeps its seeds apart from the
            # 5r_byte scans' (same rounds).
            dict(key="5r_nibble", width="nibble", rounds=5, fstate=21, npos=16,
                 folder="5r_nibble_position_scan", stage="5-round",
                 depth_desc="X_26 = X_{R-2} after a nibble fault at X_{R-7}, the depth a "
                            "7R nibble attack would read; no attack in the artifact reads "
                            "these properties",
                 attacks=[], fixed=None, common=None, seed_off=300000, extra=True,
                 verdict="difa", difa="milp/nibble_difa.py --cipher gift64",
                 difa_log="milp/Results/gift64/nibble_compare.log",
                 claim_text="Section 4.3 states that under a nibble fault the kernel miner "
                            "returns only balanced properties that DiFA already reports."),
        ]),
    "BAKSHEESH": dict(
        name="BAKSHEESH", nbits=128, section="4.4", claim="Sections 4.2 and 4.4",
        emitter="kmine_bak",
        perm_note="P128 is baksheesh_bit_perm of the reference cipher.",
        perm="P128", ref="BAKSHEESH/Codes/cipher_ref/baksheesh_ref.c",
        scans=[
            dict(key="7r_byte", width="byte", rounds=7, fstate=27, npos=16,
                 folder="7r_byte_position_scan", stage="7-round",
                 depth_desc="the Stage-1 property depth of the KIFA 8R byte attacks",
                 attacks=["8round_attack_kifa_byte_fault",
                          "8round_attack_kifa_random_position_byte_fault"],
                 fixed="7r_byte_fault/properties_7r_byte_fault.txt",
                 common="7r_byte_fault/properties_7r_byte_fault.txt"),
            dict(key="6r_byte", width="byte", rounds=6, fstate=27, npos=16,
                 folder="6r_byte_position_scan", stage="6-round",
                 depth_desc="the Stage-2 property depth of the KIFA 8R byte attacks",
                 attacks=["8round_attack_kifa_byte_fault",
                          "8round_attack_kifa_random_position_byte_fault"],
                 fixed="7r_byte_fault/properties_6r_byte_fault.txt",
                 common="7r_byte_fault/properties_6r_posinv.txt"),
            # Extra scan (run only when named with --scan; see the module docstring):
            # nibble fault at X_27 = X_{R-8}, 7-round properties at X_34 = X_{R-1}, one
            # round deeper than the 6-round properties of the 7R nibble attack (fault at
            # X_28).  No attack reads it (fixed = None).  seed_off keeps its seeds apart
            # from the 7r_byte scan's (same rounds).
            dict(key="7r_nibble", width="nibble", rounds=7, fstate=27, npos=32,
                 folder="7r_nibble_position_scan", stage="7-round",
                 depth_desc="X_34 = X_{R-1} after a nibble fault at X_{R-8}, one round "
                            "deeper than the 6-round properties of "
                            "BAKSHEESH/Codes/key_recovery_attack/"
                            "7round_attack_difa_rent_nibble_fault/ (fault at X_28); no "
                            "attack in the artifact reads these properties",
                 attacks=[], fixed=None, common=None, seed_off=300000, extra=True,
                 verdict="empty", difa="milp/nibble_difa.py --cipher baksheesh",
                 difa_log="milp/Results/bak/nibble7_compare.log"),
        ]),
    # GIFT-128: no same-count claim is checked (claim=None; Section 4.2 says the
    # 6-round byte-fault count depends on the position), so the README
    # reports where the maximum count sits instead.  seed_off keeps the GIFT-128
    # seeds apart from each other (5r_byte and 5r_nibble share rounds = 5) and
    # from the GIFT-64 / BAKSHEESH seeds.  The 6-round byte scan is not listed:
    # its shipped folder is the reference scan and is not rewritten by this script.
    "GIFT128": dict(
        name="GIFT-128", nbits=128, section="4.2", claim=None,
        emitter="kmine_gift128", perm_note=None,
        perm="P128", ref="GIFT128/Codes/cipher_ref/gift128_ref.c",
        fmt_head=["Format notes.  summary.txt ends with four fields that summary.txt in",
                  "../6r_byte_position_scan/ (the GIFT-128 6-round byte scan, not written by",
                  "this script) does not have: fault_state (the state the fault is injected"],
        pos0_lead="Position 0 is the position the attack faults.  Its validated",
        scans=[
            dict(key="5r_byte", width="byte", rounds=5, fstate=32, npos=16,
                 folder="5r_byte_position_scan", stage="5-round",
                 depth_desc="the Stage-2 property depth of the KIFA 8R byte attack",
                 attacks=["8round_attack_kifa_byte_fault"],
                 fixed="6r_byte_fault/properties_5r_byte_fault.txt", common=None,
                 seed_off=100000),
            dict(key="5r_nibble", width="nibble", rounds=5, fstate=33, npos=32,
                 folder="5r_nibble_position_scan", stage="5-round",
                 depth_desc="the Stage-1 property depth of the KIFA 7R nibble attack",
                 attacks=["7round_attack_kifa_nibble_fault"],
                 fixed="5r_nibble_fault/properties_5r_nibble_fault.txt", common=None,
                 seed_off=100500),
            dict(key="4r_nibble", width="nibble", rounds=4, fstate=33, npos=32,
                 folder="4r_nibble_position_scan", stage="4-round",
                 depth_desc="the Stage-2 property depth of the KIFA 7R nibble attack",
                 attacks=["7round_attack_kifa_nibble_fault"],
                 fixed="5r_nibble_fault/properties_4r_nibble_fault.txt", common=None,
                 seed_off=100000),
        ]),
}


def rel(*parts):
    return "/".join(parts)


# ----------------------------------------------------------------- the C row emitter
def emitter_path(cname):
    cf = CIPHERS[cname]
    d = os.path.join(ROOT, cname, "Codes", "kifa_mining")
    for nm in (cf["emitter"], cf["emitter"] + ".exe"):
        p = os.path.join(d, nm)
        if os.path.isfile(p):
            return p
    cc = os.environ.get("CC") or shutil.which("gcc") or shutil.which("cc")
    if not cc:
        sys.exit("%s is not built and no C compiler was found; run `make -C %s`"
                 % (cf["emitter"], rel(cname, "Codes", "kifa_mining")))
    print("building %s: %s -O2 -Wall %s.c -o %s"
          % (cf["emitter"], os.path.basename(cc), cf["emitter"], cf["emitter"]))
    subprocess.run([cc, "-O2", "-Wall", cf["emitter"] + ".c", "-o", cf["emitter"]],
                   cwd=d, check=True)
    return emitter_path(cname)


_LUT = np.full(256, 255, dtype=np.uint8)
for _i, _c in enumerate("0123456789abcdef"):
    _LUT[ord(_c)] = _i


def emit_rows(exe, nbits, sc, pos, keys, spk, seed):
    """Run the emitter; return the parity rows as an (n, nbits/64) uint64 array,
    word j holding state bits 64j .. 64j+63."""
    cmd = [exe, str(sc["fstate"]), str(sc["rounds"]), sc["width"], str(pos),
           str(keys), str(spk), str(seed)]
    buf = subprocess.run(cmd, capture_output=True, check=True).stdout
    n, nh, nw = keys * spk, nbits // 4, nbits // 64
    ll = buf.index(b"\n") + 1                        # nh+1 (LF) or nh+2 (CRLF)
    if ll not in (nh + 1, nh + 2) or len(buf) != ll * n:
        raise RuntimeError("emitter output has unexpected size")
    a = np.frombuffer(buf, dtype=np.uint8).reshape(n, ll)
    out = np.zeros((n, nw), dtype=np.uint64)
    for j in range(nw):                              # hex is most-significant first
        w = np.zeros(n, dtype=np.uint64)
        for k in range((nw - 1 - j) * 16, (nw - j) * 16):
            d = _LUT[a[:, k]]
            if (d == 255).any():
                raise RuntimeError("emitter output is not hex")
            w = (w << np.uint64(4)) | d.astype(np.uint64)
        out[:, j] = w
    return out


def perm(exe):
    return [int(t) for t in subprocess.run([exe, "perm"], capture_output=True,
                                           check=True, text=True).stdout.split()]


# ----------------------------------------------------------------- GF(2) helpers
# Verbatim copy of milp/mine_gift/kernel.py:nullspace (the GIFT-128 kernel miner's
# routine and basis convention), copied so that the scan does not depend on milp/.
def nullspace(rs, n=128):
    """Basis of {m : <row, m> = 0 for every row}, in RREF w.r.t. lowest-set-bit pivots."""
    piv = {}
    for row in rs:
        cur = row
        for c in list(piv):
            if (cur >> c) & 1:
                cur ^= piv[c]
        if cur:
            c = (cur & -cur).bit_length() - 1
            for cc in list(piv):
                if (piv[cc] >> c) & 1:
                    piv[cc] ^= cur
            piv[c] = cur
    pivcols = sorted(piv)
    free = [c for c in range(n) if c not in piv]
    basis = []
    for f in free:
        v = 1 << f
        for c in pivcols:
            if (piv[c] >> f) & 1:
                v |= 1 << c
        basis.append(v)
    return basis


def to_int(row):
    return sum(int(w) << (64 * j) for j, w in enumerate(row))


def words(v, nw):
    return [np.uint64((v >> (64 * j)) & 0xFFFFFFFFFFFFFFFF) for j in range(nw)]


def parity(x):
    for s in (32, 16, 8, 4, 2, 1):
        x = x ^ (x >> np.uint64(s))
    return x & np.uint64(1)


def dot(rows, v):
    """<row, v> for every row, as a 0/1 uint64 vector."""
    acc = np.zeros(rows.shape[0], dtype=np.uint64)
    for j, w in enumerate(words(v, rows.shape[1])):
        if w:
            acc ^= parity(rows[:, j] & w)
    return acc


def echelon_hi(vs):
    """Reduced echelon basis of span(vs): pivot = highest set bit, sorted by pivot."""
    b = {}
    for v in vs:
        v = int(v)
        for h in sorted(b, reverse=True):
            if (v >> h) & 1:
                v ^= b[h]
        if v:
            h = v.bit_length() - 1
            for k in b:
                if (b[k] >> h) & 1:
                    b[k] ^= v
            b[h] = v
    return [b[k] for k in sorted(b)]


def rank(vs):
    return len(echelon_hi(vs))


def bits(v, n):
    return [(v >> i) & 1 for i in range(n)]


def support(v):
    return [i for i in range(v.bit_length()) if (v >> i) & 1]


def relation(a, b):
    ra, rb, ru = rank(a), rank(b), rank(a + b)
    return ra, rb, ru, ("same space" if ra == rb == ru else
                        "first contains second" if ru == ra else
                        "second contains first" if ru == rb else "incomparable")


# ----------------------------------------------------------------- one position
def seeds(sc, pos):
    d = SEED0 + sc.get("seed_off", 0) + 1000 * sc["rounds"] + 10 * pos
    return d, d + 1


def mine_position(exe, nbits, sc, pos, nd, vk, vs):
    t0 = time.time()
    sd, sv = seeds(sc, pos)
    disc = emit_rows(exe, nbits, sc, pos, nd, 1, sd)
    drows = [to_int(r) for r in disc]
    kb = nullspace(drows, n=nbits)                    # candidate basis (GIFT-128 convention)
    mrank = nbits - len(kb)

    val = emit_rows(exe, nbits, sc, pos, vk, vs, sv)
    ncw = max(1, (len(kb) + 63) // 64)
    coef = np.zeros((val.shape[0], ncw), dtype=np.uint64)
    for j, v in enumerate(kb):
        coef[:, j // 64] |= dot(val, v) << np.uint64(j % 64)
    uniq = [to_int(r) for r in np.unique(coef, axis=0)]
    cons = echelon_hi(uniq)                           # validation constraint basis
    cb = nullspace(cons, n=len(kb))                   # validated coefficient space
    W = []
    for c in cb:
        w = 0
        for j in range(len(kb)):
            if (c >> j) & 1:
                w ^= kb[j]
        W.append(w)
    fails = [int(np.count_nonzero(dot(val, w))) for w in W]
    assert all(bin(r & w).count("1") % 2 == 0 for r in drows for w in W), \
        "validated mask unbalanced on a discovery row"
    return dict(pos=pos, disc=drows, rank=mrank, nullity=len(kb), cons=cons,
                W=W, fails=fails, seed_d=sd, seed_v=sv, nd=nd, vk=vk, vs=vs,
                secs=time.time() - t0)


# ----------------------------------------------------------------- writers
def wopen(path):
    return open(path, "w", newline="\n", encoding="ascii")


def tag(sc):
    return sc["width"]


def csv_bytes(nrows, n):
    """Size of an nrows x n bit matrix written in the discovery_matrix.csv layout."""
    hdr = len("row_id,") + len(",".join("col%d" % i for i in range(n))) + 1
    return hdr + sum(len(str(i)) for i in range(nrows)) + nrows * (2 * n + 1)


def write_position(outroot, cname, sc, res):
    n = CIPHERS[cname]["nbits"]
    name = "%s%02d" % (tag(sc), res["pos"])
    d = os.path.join(outroot, sc["folder"], name)
    os.makedirs(d, exist_ok=True)
    colhdr = ",".join("col%d" % i for i in range(n))
    fb = 4 if sc["width"] == "nibble" else 8
    active = list(range(fb * res["pos"], fb * (res["pos"] + 1)))
    hx = "%%0%dx" % (n // 4)

    with wopen(os.path.join(d, "discovery_matrix.csv")) as f:
        f.write("row_id," + colhdr + "\n")
        for i, r in enumerate(res["disc"]):
            f.write("%d,%s\n" % (i, ",".join(map(str, bits(r, n)))))

    with wopen(os.path.join(d, "kernel_basis_matrix.csv")) as f:
        f.write("row_id," + colhdr + "\n")
        for i, w in enumerate(res["W"]):
            f.write("%d,%s\n" % (i, ",".join(map(str, bits(w, n)))))

    with wopen(os.path.join(d, "kernel_basis_masks.csv")) as f:
        f.write("basis_id,weight_in_selected_space,support_selected_space,"
                "mask_hex_be_%d,support_full_%d," % (n, n)
                + ",".join("selbit%d" % i for i in range(n)) + "\n")
        for i, w in enumerate(res["W"]):
            s = " ".join(map(str, support(w)))
            f.write(("%d,%d,%s," + hx + ",%s,%s\n")
                    % (i, len(support(w)), s, w, s, ",".join(map(str, bits(w, n)))))

    with wopen(os.path.join(d, "kernel_basis_validation.csv")) as f:
        f.write("basis_id,passes_validation,validation_failure_weight,"
                "weight_in_selected_space,support_selected_space,mask_hex_be_%d\n" % n)
        for i, (w, fl) in enumerate(zip(res["W"], res["fails"])):
            f.write(("%d,%d,%d,%d,%s," + hx + "\n")
                    % (i, int(fl == 0), fl, len(support(w)),
                       " ".join(map(str, support(w))), w))

    with wopen(os.path.join(d, "validation_constraint_basis_matrix.csv")) as f:
        f.write(",".join(["row_id"] + ["col%d" % j for j in range(res["nullity"])]) + "\n")
        for i, c in enumerate(res["cons"]):
            f.write("%d,%s\n" % (i, ",".join(map(str, bits(c, res["nullity"])))))

    npass = sum(1 for x in res["fails"] if x == 0)
    lines = [
        ("discovery_csv", rel(cname, "Codes", "kifa_property", sc["folder"], name,
                              "discovery_matrix.csv")),
        ("validation_csv", "none (the %d validation rows are not stored; %s "
                           "regenerates them from validation_seed)"
         % (res["vk"] * res["vs"], CIPHERS[cname]["emitter"])),
        ("observe_state", "pre_permbits"),
        ("n_feature_bits", n),
        ("feature_bits", " ".join(map(str, range(n)))),
        ("discovery_rows", len(res["disc"])),
        ("matrix_rank", res["rank"]),
        ("matrix_nullity", res["nullity"]),
        ("kernel_basis_rows", len(res["W"])),
        ("csv_rounds", sc["rounds"]),
        ("csv_num_active_bits", fb),
        ("csv_plaintext_count", 1 << fb),
        ("csv_key_mode", "per_trial"),
        ("csv_base_pt_mode", "random"),
        ("csv_active_bits", " ".join(map(str, active))),
        ("validation_keys", res["vk"]),
        ("validation_structures_per_key", res["vs"]),
        ("validation_rows", res["vk"] * res["vs"]),
        ("validation_constraint_rank", len(res["cons"])),
        ("validated_kernel_dimension", len(res["W"])),
        ("validated_basis_masks", "%d / %d" % (npass, len(res["W"]))),
        ("fault_state", "X_%d" % sc["fstate"]),
        ("discovery_seed", res["seed_d"]),
        ("validation_seed", res["seed_v"]),
        ("generator", "scripts/kernel_position_scan.py"),
    ]
    with wopen(os.path.join(d, "summary.txt")) as f:
        for k, v in lines:
            f.write("%s = %s\n" % (k, v))


def property_pre(cname, relpath, P):
    """An attack property file (POST-P supports) mapped into the PRE-P frame."""
    inv = {P[i]: i for i in range(len(P))}
    vecs = []
    p = os.path.join(ROOT, cname, "Codes", "kifa_property", relpath)
    with open(p, encoding="utf-8") as f:
        for line in f:
            if "support=[" in line:
                body = line.split("support=[")[1].split("]")[0]
                v = 0
                for t in body.replace(",", " ").split():
                    v |= 1 << inv[int(t)]
                vecs.append(v)
    return vecs


def common_subspace(ress, n):
    """Basis of the intersection of the validated spaces of all positions."""
    ann = []                                   # sum of the annihilators ...
    for r in ress:
        ann += nullspace(r["W"], n=n)
    return nullspace(ann, n=n)                 # ... and its annihilator


def span_lines(lead, relpath, nfile, rel4, pinv):
    """lead: the sentence start, as a list of lines; the verdict ends its last line."""
    ra, rb, ru, how = rel4
    verdict = ("spans the same F2 space as" if how == "same space" else
               "is related as '%s' (scan first) to" % how)
    return (lead[:-1] + [lead[-1] + " " + verdict] +
            ["../%s (%d masks, POST-P supports," % (relpath, nfile),
             "mapped to PRE-P by %s^-1): rank(scan) = %d, rank(file) = %d," % (pinv, ra, rb),
             "rank(union) = %d." % ru])


def poslist(ps):
    return ", ".join(map(str, ps))


def verdict_lines(cf, sc, ress, cnt, com):
    """README lines of an extra scan (sc["verdict"]): what the counts, the discovery
    ranks and the bases show, and the paper statement the scan is for.  Every sentence
    is chosen from the results, so a changed result changes the verdict."""
    n, npos = cf["nbits"], sc["npos"]
    obs = sc["fstate"] + sc["rounds"]
    wrap = lambda s: textwrap.wrap(s, 78, break_on_hyphens=False)  # noqa: E731
    L = []
    if len(set(cnt)) == 1:
        L.append("The count is the same at every position (%d)." % cnt[0])
    else:
        L += wrap("The count is position-dependent: it ranges from %d to %d across the "
                  "%d positions." % (min(cnt), max(cnt), npos))
    # The candidate space before validation (matrix_nullity) and what validation removed.
    grp = {}
    for i, r in enumerate(ress):
        grp.setdefault((r["rank"], r["nullity"], len(r["cons"])), []).append(i)
    if len(grp) == 1:
        (rk, nl, nc), = grp
        L += wrap("matrix_rank = %d, matrix_nullity = %d and validation_constraint_rank = "
                  "%d at every position." % (rk, nl, nc))
    else:
        L.append("Discovery and validation per group of positions:")
        for (rk, nl, nc), ps in sorted(grp.items(), key=lambda kv: kv[1][0]):
            L += textwrap.wrap("matrix_rank = %d, matrix_nullity = %d, "
                               "validation_constraint_rank = %d at positions %s."
                               % (rk, nl, nc, poslist(ps)), 78, break_on_hyphens=False,
                               initial_indent="  ", subsequent_indent="  ")
    if sc["verdict"] == "empty":
        full = [i for i, r in enumerate(ress) if r["rank"] == n]
        nonempty = [i for i in range(npos) if cnt[i]]
        if not nonempty and len(full) == npos:
            L += wrap("The %d discovery rows of each position span all of F2^%d, so no "
                      "nonzero mask, of any weight, sums to zero on all of them.  Each "
                      "discovery row is the XOR-sum over one fault structure under a random "
                      "key, and a balanced property sums to zero on every structure, so no "
                      "%s balanced property exists at X_%d under a nibble fault at X_%d, at "
                      "any of the %d nibble positions.  The candidate space is {0}, so "
                      "validation has nothing to test and the three kernel_basis_*.csv "
                      "files and validation_constraint_basis_matrix.csv hold only their "
                      "header." % (ress[0]["nd"], n, sc["stage"], obs, sc["fstate"], npos))
            L.append("")
            L += wrap("This backs the paper's statement (Section %s) that no %s property "
                      "exists under this fault." % (cf["section"], sc["stage"]))
        elif not nonempty:
            L += wrap("The discovery rows do not span F2^%d at positions %s; validation "
                      "removes every candidate there, so the validated kernel is {0} at every "
                      "position.  This backs the paper's statement (Section %s) that no %s "
                      "property exists under this fault, on the validation set rather than "
                      "on the discovery rows alone."
                      % (n, poslist(i for i in range(npos) if i not in full),
                         cf["section"], sc["stage"]))
        else:
            L += wrap("THE VALIDATED KERNEL IS NOT EMPTY at positions %s.  This CONTRADICTS "
                      "the paper's statement (Section %s) that no %s property exists under "
                      "this fault." % (poslist(nonempty), cf["section"], sc["stage"]))
        L.append("")
        L += wrap("%s runs DiFA's bit-level division-property MILP search (single output "
                  "bits) at the same depth and positions; its output is %s."
                  % (sc["difa"], sc["difa_log"]))
    elif sc["verdict"] == "difa":
        multi = [i for i, r in enumerate(ress) if any(len(support(w)) != 1 for w in r["W"])]
        if not multi:
            L += wrap("Every validated basis mask at every position has weight 1, so each "
                      "validated space is spanned by single bits of X_%d (PRE-P bit indices "
                      "in kernel_basis_masks.csv)." % obs)
        else:
            L += wrap("At positions %s some validated basis mask has weight 2 or more: those "
                      "spaces are not spanned by single bits, so a search over individual "
                      "output bits cannot state them." % poslist(multi))
        if len(com) == min(cnt) == max(cnt):
            L += wrap("The validated spaces of all %d positions coincide (common subspace of "
                      "dimension %d)." % (npos, len(com)))
        else:
            L += wrap("The validated spaces differ between positions: they intersect in a "
                      "%d-dimensional common subspace." % len(com))
        if not multi:
            L += wrap("Position 0: PRE-P bits %s."
                      % " ".join(str(support(w)[0]) for w in ress[0]["W"]))
        L.append("")
        L += wrap("%s  %s compares every position's validated space with the single bits "
                  "DiFA's bit-level division-property MILP search proves balanced at the "
                  "same depth and position; its output is %s."
                  % (sc["claim_text"], sc["difa"], sc["difa_log"]))
    return L


def write_readme(outroot, cname, sc, ress, P):
    cf = CIPHERS[cname]
    n = cf["nbits"]
    d = os.path.join(outroot, sc["folder"])
    cnt = [len(r["W"]) for r in ress]
    t, npos = tag(sc), sc["npos"]
    span = "4*NN .. 4*NN+3" if t == "nibble" else "8*NN .. 8*NN+7"
    same = len(set(cnt)) == 1
    com = common_subspace(ress, n)
    # An extra scan (sc["extra"]) has no property file to compare with (fixed = None).
    fixed = property_pre(cname, sc["fixed"], P) if sc["fixed"] else None
    r0 = relation(ress[0]["W"], fixed) if sc["fixed"] else None
    L = ["%s %s balanced-property mining scan across all %d %s-fault positions."
         % (cf["name"], sc["stage"], npos, t), ""]
    L.append("Each %sNN/ folder holds the kernel-miner output for a %s fault" % (t, t))
    L.append("injected at %s position NN (state bits %s) of %s at X_%d,"
             % (t, span, cf["name"], sc["fstate"]))
    L.append("mined for %s balanced properties" % sc["stage"])
    if sc.get("extra"):
        L += textwrap.wrap("(%s; paper Section %s).  Same method, parameters and file format "
                           "as GIFT128/Codes/kifa_property/6r_byte_position_scan/%s"
                           % (sc["depth_desc"], cf["section"],
                              ", with 64 state bits." if n == 64 else "."), 78,
                           break_on_hyphens=False)
    else:
        L.append("(%s," % sc["depth_desc"])
        for a in sc["attacks"]:
            L.append("%s/Codes/key_recovery_attack/%s/," % (cname, a))
        L.append("paper Section %s).  Same method, parameters and file format as"
                 % cf["section"])
        L.append("GIFT128/Codes/kifa_property/6r_byte_position_scan/"
                 + (", with 64 state bits." if n == 64 else "."))
    L += ["", "Files per position:",
          "  summary.txt                            mining parameters + counts",
          "                                         (kernel_basis_rows, validated_basis_masks)",
          "  kernel_basis_masks.csv                 the mined balanced-property masks",
          "  kernel_basis_matrix.csv                kernel basis in matrix form",
          "  kernel_basis_validation.csv            per-mask validation results",
          "  discovery_matrix.csv                   raw parity-observation matrix mined",
          "  validation_constraint_basis_matrix.csv validation constraint basis", ""]
    vrows = ress[0]["vk"] * ress[0]["vs"]
    L += cf.get("fmt_head",
                ["Format notes.  summary.txt ends with four fields the GIFT-128 scan's",
                 "summary.txt does not have: fault_state (the state the fault is injected"])
    L += ["into), discovery_seed and validation_seed (the %s seeds that fix the"
          % cf["emitter"],
          "discovery and validation rows) and generator (the script that wrote the",
          "folder).  The %d validation rows per position are not stored (in the" % vrows,
          "discovery_matrix.csv layout they would take about %d MB per position):"
          % round(csv_bytes(vrows, n) / 1e6),
          "%s regenerates them from validation_seed, so validation_csv holds a"
          % cf["emitter"],
          "sentence saying so instead of a file name.", ""]
    L.append("Validated balanced-property count per %s position (from summary.txt):" % t)
    cw = max(2, len(str(max(cnt))))

    def trow(label, vals):
        # As in the GIFT-128 README: one extra space between positions 7 and 8.
        return "  " + label + "".join(("  " if i and i % 8 == 0 else " ") + "%*d" % (cw, v)
                                      for i, v in enumerate(vals))
    # Up to 16 positions: one pos/cnt pair of lines.  More (the 32 GIFT-128 nibble
    # positions): one pair per block of 16 positions, blocks separated by a blank line.
    for b in range(0, npos, 16):
        if b:
            L.append("")
        L.append(trow("pos", range(b, min(b + 16, npos))))
        L.append(trow("cnt", cnt[b:b + 16]))
    L.append("")
    # A scan may override the cipher's same-count claim (sc["claim"]; None = no claim).
    claim = sc["claim"] if "claim" in sc else cf["claim"]
    if sc.get("verdict"):
        # An extra scan: its own paper statement, not the cipher's same-count one.
        L += verdict_lines(cf, sc, ress, cnt, com)
    elif claim is None:
        # No same-count claim to check (GIFT-128, and the GIFT-64 nibble-fault scan):
        # say where the maximum sits.
        top = [i for i in range(npos) if cnt[i] == max(cnt)]
        if same:
            L.append("The count is the same at every position (%d), so position 0 attains"
                     % cnt[0])
            L.append("the maximum.")
        else:
            L.append("The count is position-dependent: it ranges from %d to %d across the %d"
                     % (min(cnt), max(cnt), npos))
            L.append("positions.")
            if cnt[0] == max(cnt):
                others = [i for i in top if i]
                L += textwrap.wrap("Position 0 attains the maximum (%d)%s."
                                   % (cnt[0], "; so do positions " + ", ".join(map(str, others))
                                      if others else ", and no other position does"), 78)
            else:
                L += textwrap.wrap("Position 0 does NOT attain the maximum: its count is %d, "
                                   "the maximum %d is attained at positions %s."
                                   % (cnt[0], max(cnt), ", ".join(map(str, top))), 78)
    elif same:
        L.append("The count is the same at every position (%d)." % cnt[0])
        L.append("This backs the paper's statement (%s) that for %s"
                 % (claim, cf["name"]))
        L.append("the kernel miner returns the same number of balanced properties at every")
        L.append("fault position.")
    else:
        L.append("THE COUNT IS POSITION-DEPENDENT: it ranges from %d to %d across the %d"
                 % (min(cnt), max(cnt), npos))
        L.append("positions.")
        L.append("This CONTRADICTS the paper's statement (%s) that for %s"
                 % (claim, cf["name"]))
        L.append("the kernel miner returns the same number of balanced properties at every")
        L.append("fault position.")
    if sc.get("verdict"):
        pass                                   # verdict_lines covered rank and subspace
    else:
        if all(r["rank"] == 0 for r in ress):
            L.append("Every discovery row is zero (matrix_rank = 0 at every position): at this")
            L.append("depth all %d PRE-P state bits are balanced, so the kernel is all of F2^%d."
                     % (n, n))
        if len(com) == min(cnt) == max(cnt):
            L.append("The validated spaces of all %d positions coincide (common subspace of"
                     % npos)
            L.append("dimension %d)." % len(com))
        else:
            L.append("The validated spaces differ between positions: they intersect in a")
            L.append("%d-dimensional common subspace." % len(com))
    if sc["fixed"]:
        L.append("")
        L += span_lines([cf.get("pos0_lead", "Position 0 is the position the fixed-position "
                                             "attack faults.  Its validated"),
                         "basis"], sc["fixed"], len(fixed), r0, cf["perm"])
    if sc["common"]:
        cfile = property_pre(cname, sc["common"], P)
        L.append("")
        L += span_lines(["The %d-dimensional common subspace (the masks balanced at every fault"
                         % len(com), "position, which the random-position attack uses)"],
                        sc["common"], len(cfile), relation(com, cfile), cf["perm"])
    L += ["",
          "Frame: masks are in the PRE-P frame (observe_state = pre_permbits: the S-box",
          "layer output of the last propagated round).  The attack property files list",
          "POST-P supports; PRE-P bit i corresponds to POST-P bit %s[i]." % cf["perm"]]
    if cf["perm_note"]:
        L.append(cf["perm_note"])
    L += ["Round keys and round constants are constant over a structure, so balance is",
          "the same in both frames.",
          "",
          "Generated by scripts/kernel_position_scan.py, which drives",
          "%s/Codes/kifa_mining/%s.c, which includes the artifact's"
          % (cname, cf["emitter"]),
          "own reference cipher by relative path:",
          "  %s" % cf["ref"],
          "Seeds are in each summary.txt, so a rerun writes byte-identical files."]
    nstd = len([s for s in cf["scans"] if not s.get("extra")])   # what `make scan` reruns
    if sc.get("extra"):
        L += ["  make -C %s/Codes/kifa_mining scan-nibble" % cname,
              "      reruns this scan into %s/Results/reproduce/position_scan/ and" % cname,
              "      runs diff -r against the shipped folder (prints IDENTICAL or DIFFERS)",
              "  make -C %s/Codes/kifa_mining scan-nibble-inplace" % cname,
              "      rewrites the shipped folder",
              "(`make scan` and `make scan-inplace` do not run this scan.)"]
    else:
        L += ["  make -C %s/Codes/kifa_mining scan" % cname,
              "      reruns %s scans into %s/Results/reproduce/position_scan/ and"
              % ("both" if nstd == 2 else "all %d" % nstd, cname),
              "      runs diff -r against the shipped folders (prints IDENTICAL or DIFFERS)",
              "  make -C %s/Codes/kifa_mining scan-inplace" % cname,
              "      rewrites the shipped folders, this one included"]
    with wopen(os.path.join(d, "README.txt")) as f:
        f.write("\n".join(L) + "\n")
    return cnt, len(com), r0


# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Kernel-miner position scans "
                                 "(GIFT-64, BAKSHEESH, GIFT-128); see the module docstring.")
    ap.add_argument("--cipher", choices=sorted(CIPHERS), required=True)
    ap.add_argument("--scan", nargs="*", help="scan keys (default: all of the cipher's "
                    "scans except the extra ones, 5r_nibble on GIFT64 and 7r_nibble on "
                    "BAKSHEESH, which run only when named)")
    ap.add_argument("--pos", type=int, nargs="*", help="positions (default: all)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--out", help="root to write <scan>/<pos>/ under, plus <scan>/README.txt "
                    "when every position of the scan is run "
                    "(default: <cipher>/Codes/kifa_property)")
    ap.add_argument("--discovery-rows", type=int, default=1000)
    ap.add_argument("--validation-keys", type=int, default=1000)
    ap.add_argument("--validation-spk", type=int, default=1000)
    a = ap.parse_args()

    cname = a.cipher
    cf = CIPHERS[cname]
    out = a.out or os.path.join(ROOT, cname, "Codes", "kifa_property")
    exe = emitter_path(cname)
    P = perm(exe)
    scans = [s for s in cf["scans"]
             if (a.scan is None and not s.get("extra")) or (a.scan and s["key"] in a.scan)]
    if a.scan and len(scans) != len(a.scan):
        sys.exit("unknown scan; choose from %s" % [s["key"] for s in cf["scans"]])
    tasks = []
    for sc in scans:
        for p in (a.pos if a.pos is not None else range(sc["npos"])):
            if not 0 <= p < sc["npos"]:
                sys.exit("position %d out of range for %s" % (p, sc["key"]))
            tasks.append((sc, p))

    t0 = time.time()
    results = {sc["key"]: {} for sc in scans}

    def run(t):
        sc, p = t
        return sc, mine_position(exe, cf["nbits"], sc, p, a.discovery_rows,
                                 a.validation_keys, a.validation_spk)

    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        for sc, r in ex.map(run, tasks):
            results[sc["key"]][r["pos"]] = r
            write_position(out, cname, sc, r)
            print("%-9s %s%02d  rank %3d  nullity %3d  constraints %d  validated %3d  "
                  "pass %d/%d  max_fail %d  (%.1f s)"
                  % (sc["key"], tag(sc), r["pos"], r["rank"], r["nullity"],
                     len(r["cons"]), len(r["W"]),
                     sum(1 for x in r["fails"] if x == 0), len(r["W"]),
                     max(r["fails"]) if r["fails"] else 0, r["secs"]), flush=True)

    for sc in scans:
        res = results[sc["key"]]
        if 0 in res and sc["fixed"]:
            ra, rb, ru, how = relation(res[0]["W"], property_pre(cname, sc["fixed"], P))
            print("%-9s position 0 vs ../%s: rank(scan)=%d rank(file)=%d rank(union)=%d -> %s"
                  % (sc["key"], sc["fixed"], ra, rb, ru, how))
        if len(res) == sc["npos"]:
            ress = [res[p] for p in range(sc["npos"])]
            cnt, dcom, _ = write_readme(out, cname, sc, ress, P)
            line = ("%-9s counts per position: %s  %s  common subspace dim %d"
                    % (sc["key"], " ".join(map(str, cnt)),
                       "CONSTANT" if len(set(cnt)) == 1 else "POSITION-DEPENDENT", dcom))
            if sc["common"]:
                ra, rb, ru, how = relation(common_subspace(ress, cf["nbits"]),
                                           property_pre(cname, sc["common"], P))
                line += ("; vs ../%s: rank %d/%d union %d -> %s"
                         % (sc["common"], ra, rb, ru, how))
            print(line)
    print("total %.1f s" % (time.time() - t0))


if __name__ == "__main__":
    main()

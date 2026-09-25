#!/usr/bin/env python3
"""
DiFA's method under a nibble fault on GIFT-64 and BAKSHEESH, against the kernel miner's
nibble-fault position scans (paper Sections 4.3 and 4.4).

DiFA (Kundu et al., ACNS 2023) searches for balanced individual output bits.  For each
setting below and each output bit j this runs one MILP feasibility solve with the
two-subset bit-based division property (dp_milp.bit_balanced: a^0 = the 4 active bits
of the faulted nibble, a^r = e_j; INFEASIBLE proves bit j of the S-box-layer output of
the last round balanced for every key).  The method is SOUND but NOT COMPLETE: what is
recorded is what it proves, not everything that is balanced.

  --cipher gift64     R = 28; registry entry "gift64" of dp_core (GIFT S-box, P64)
    r5_n<P>  nibble fault at nibble P of X_{R-7} = X_21, 5 rounds: bits of X_{R-2} = X_26
             kernel: GIFT64/Codes/kifa_property/5r_nibble_position_scan/nibble<PP>/
    r4_n<P>  nibble fault at nibble P of X_{R-6} = X_22, 4 rounds: bits of X_26
             kernel: GIFT64/Codes/kifa_property/4r_nibble_position_scan/nibble<PP>/
    P = 0..15: 32 settings, 2,048 solves.  Paper Section 4.3: "Under a nibble fault the
    kernel miner returns only balanced properties that DiFA already reports."
  --cipher baksheesh  R = 35; registry entry "baksheesh" (BAKSHEESH S-box, P128)
    r7_n<P>  nibble fault at nibble P of X_{R-8} = X_27, 7 rounds: bits of X_{R-1} = X_34
             kernel: BAKSHEESH/Codes/kifa_property/7r_nibble_position_scan/nibble<PP>/
    P = 0..31: 32 settings, 4,096 solves.  Paper Section 4.4: "no 7-round property
    exists under this fault".

The model has no key or round-constant variables, so a setting depends only on the
number of rounds and the active bits, not on the state the fault enters.  Nibble P is
state bits 4P..4P+3, the nibble kmine64 / kmine_bak and the scans fault.  Both sides are
in the PRE-P frame (the S-box-layer output of the last round; the scans'
observe_state = pre_permbits).

Two modes:
  --mine  (needs an MILP solver) decide every bit of every setting not yet in --data and
          write --data.  Default --data for --mine: milp_rerun_nibble.json (GIFT-64) or
          milp_rerun_nibble7.json (BAKSHEESH) under milp/Results/{gift64,bak}/, both
          git-ignored.  The shipped datasets are milp/Results/gift64/
          milp_difa_nibble_bits.json and milp/Results/bak/milp_difa_nibble7_bits.json;
          pass one as --data to regenerate it.  Then compares, as below.
  (none)  seconds, no solver: read --data (default: the shipped dataset) and each
          position's kernel_basis_masks.csv and summary.txt, compare per setting, print
          the verdict and write it to a log: milp/Results/gift64/nibble_compare.log or
          milp/Results/bak/nibble7_compare.log for the shipped dataset (rewritten),
          <data without .json>_compare.log for any other --data.  Exit status 0 iff
          the paper statement is reproduced.

Per setting: "DiFA" = the proved single bits; "kernel" = the dimension of the scan's
validated space; "in kernel" = how many proved bits lie in that space (soundness: all
must); "equal" = the kernel space is exactly the span of the proved bits, i.e. DiFA
already reports every balanced property the kernel miner returns.

usage: python3 milp/nibble_difa.py --cipher gift64|baksheesh [--mine] [--settings K,...]
                                   [--solver glpk|cbc|gurobi] [--procs N] [--data F]
"""
import argparse
import csv
import json
import multiprocessing as mp
import os
import sys
import time

sys.dont_write_bytecode = True                     # never write __pycache__
HERE = os.path.dirname(os.path.abspath(__file__))  # milp/
ROOT = os.path.dirname(HERE)                       # artifact root
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import dp_milp                                     # noqa: E402
from dp_core import CIPHERS as DP                  # noqa: E402
from dp_milp import make_model, bit_balanced       # noqa: E402

SETUPS = {
    "gift64": dict(
        name="GIFT-64", cdir="GIFT64", R=28, n=64, npos=16, res="gift64",
        data="milp_difa_nibble_bits.json", rerun="milp_rerun_nibble.json",
        log="nibble_compare.log",
        depths=[(5, 21, "5r_nibble_position_scan"), (4, 22, "4r_nibble_position_scan")],
        section="4.3",
        sentence="Under a nibble fault the kernel miner returns only balanced properties "
                 "that DiFA already reports"),
    "baksheesh": dict(
        name="BAKSHEESH", cdir="BAKSHEESH", R=35, n=128, npos=32, res="bak",
        data="milp_difa_nibble7_bits.json", rerun="milp_rerun_nibble7.json",
        log="nibble7_compare.log",
        depths=[(7, 27, "7r_nibble_position_scan")],
        section="4.4",
        sentence="no 7-round property exists under this fault"),
}

_PRE = {}
_G = {}


def settings_of(cs):
    """setting key -> (rounds, fault state, nibble position, scan folder), in run order"""
    out = {}
    for r, fs, folder in cs["depths"]:
        for p in range(cs["npos"]):
            out["r%d_n%d" % (r, p)] = (r, fs, p, folder)
    return out


def kin(n, p):
    """Nibble p = active bits 4p..4p+3."""
    k = [0] * n
    for j in range(4):
        k[4 * p + j] = 1
    return k


def _init(cipher, solver):
    _G["c"], _G["s"] = cipher, solver
    if solver == "gurobi":
        import gsolve                              # noqa: F401  (adds solver="gurobi")


def _job(a):
    key, r, p, n, j = a
    if key not in _PRE:
        if len(_PRE) >= 4:                         # jobs come setting by setting
            _PRE.clear()
        _PRE[key] = make_model(_G["c"], r, kin(n, p))
    t0 = time.time()
    b, _ = bit_balanced(_G["c"], r, kin(n, p), j, solver=_G["s"], prebuilt=_PRE[key])
    return key, j, bool(b), time.time() - t0


def shown(path):
    try:
        p = os.path.relpath(path, ROOT).replace(os.sep, "/")
    except ValueError:                             # another drive (Windows)
        return os.path.basename(path)
    return os.path.basename(path) if p.startswith("..") else p


def mine(cipher, cs, keys, data, solver, procs):
    S = settings_of(cs)
    n = cs["n"]
    perm = DP[cipher]["perm"]
    os.makedirs(os.path.dirname(os.path.abspath(data)), exist_ok=True)
    out = json.load(open(data, encoding="utf-8")) if os.path.exists(data) else {}
    todo = [k for k in keys if k not in out]
    for k in keys:
        if k not in todo:
            print("skip %s (done)" % k, flush=True)
    if not todo:
        return
    t0 = time.time()
    jobs = [(k, S[k][0], S[k][2], n, j) for k in todo for j in range(n)]
    with mp.Pool(procs, initializer=_init, initargs=(cipher, solver)) as pool:
        res = pool.map(_job, jobs, chunksize=1)
    wall = time.time() - t0
    for k in todo:
        r, fs, p, _ = S[k]
        rr = [x for x in res if x[0] == k]
        pre = sorted(j for _, j, b, _ in rr if b)
        ts = sorted(t for *_, t in rr)
        out[k] = dict(rounds=r, fault="nibble %d" % p, pos=p, solver=solver,
                      method="bit-level (DiFA)", fault_state="X_%d" % fs,
                      state="X_%d" % (fs + r), pre=pre, post=sorted(perm[j] for j in pre),
                      cpu_sum=sum(ts), t_med=ts[len(ts) // 2], t_max=ts[-1])
        print("%s: nibble %2d of X_%d, %d rounds: %3d / %d bits of X_%d proved balanced  "
              "(med %.3fs, max %.3fs per solve)"
              % (k, p, fs, r, len(pre), n, fs + r, ts[len(ts) // 2], ts[-1]), flush=True)
    out.setdefault("_runs", []).append(dict(settings=todo, solves=len(res), procs=procs,
                                            solver=solver, wall=round(wall, 1)))
    print("%d solves in %.1fs wall on %d processes (solver %s)"
          % (len(res), wall, procs, solver), flush=True)
    json.dump(out, open(data, "w", newline="\n"), indent=1, sort_keys=True)
    print("-> %s" % shown(data), flush=True)


def echelon(vs):
    b = {}
    for v in vs:
        for h in sorted(b, reverse=True):
            if (v >> h) & 1:
                v ^= b[h]
        if v:
            b[v.bit_length() - 1] = v
    return b


def rank(vs):
    return len(echelon(vs))


def in_span(v, basis):
    b = echelon(basis)
    for h in sorted(b, reverse=True):
        if (v >> h) & 1:
            v ^= b[h]
    return v == 0


def scan_position(cs, folder, p):
    """(validated basis as ints, matrix_rank, validated_kernel_dimension) of one position"""
    d = os.path.join(ROOT, cs["cdir"], "Codes", "kifa_property", folder, "nibble%02d" % p)
    col = "support_full_%d" % cs["n"]
    W = []
    for row in csv.DictReader(open(os.path.join(d, "kernel_basis_masks.csv"), encoding="utf-8")):
        v = 0
        for t in row[col].split():
            v |= 1 << int(t)
        W.append(v)
    summ = {}
    for line in open(os.path.join(d, "summary.txt"), encoding="utf-8"):
        if " = " in line:
            k, v = line.rstrip("\n").split(" = ", 1)
            summ[k] = v
    assert int(summ["validated_kernel_dimension"]) == len(W), d
    return W, int(summ["matrix_rank"]), len(W)


def weights(W):
    return sorted(set(bin(w).count("1") for w in W))


def compare(cipher, cs, data):
    log = []

    def P(s=""):
        print(s, flush=True)
        log.append(s)

    S = settings_of(cs)
    n = cs["n"]
    d = json.load(open(data, encoding="utf-8"))
    missing = [k for k in S if k not in d]
    if missing:
        sys.exit("%s lacks settings %s; run with --mine" % (shown(data), ", ".join(missing)))
    solvers = sorted(set(d[k]["solver"] for k in S))
    P("=" * 96)
    P("%s -- DiFA's method (bit-level division-property MILP) vs the kernel miner, nibble fault"
      % cs["name"])
    P("R = %d; nibble P = state bits 4P..4P+3; PRE-P bit indices (S-box-layer output of the "
      "last round)" % cs["R"])
    P("data %s (solver %s); kernel = the validated space of each position's "
      "kernel_basis_masks.csv" % (shown(data), ", ".join(solvers)))
    P("=" * 96)
    ok_all, eq_all = True, True
    summary = []
    for r, fs, folder in cs["depths"]:
        obs = fs + r
        P("")
        P("%dR: nibble fault at X_%d = X_{R-%d}, bits of X_%d = X_{R-%d}; kernel %s/Codes/"
          "kifa_property/%s/" % (r, fs, cs["R"] - fs, obs, cs["R"] - obs, cs["cdir"], folder))
        P("  pos  DiFA  kernel  kernel weights  discovery rank  in kernel  equal")
        rows = []
        for p in range(cs["npos"]):
            dbits = d["r%d_n%d" % (r, p)]["pre"]
            W, mrank, kdim = scan_position(cs, folder, p)
            D = [1 << j for j in dbits]
            inside = sum(1 for v in D if in_span(v, W))
            equal = inside == len(D) and rank(D) == kdim
            ok_all &= inside == len(D)
            eq_all &= equal
            rows.append((p, dbits, W, mrank, kdim, inside, equal))
            P("  %3d  %4d  %6d  %-14s  %14d  %5d/%-3d  %s"
              % (p, len(D), kdim, ",".join(map(str, weights(W))) or "-", mrank, inside,
                 len(D), "yes" if equal else "NO"))
            if inside < len(D):
                P("       DiFA bits outside the kernel space (a frame or model bug: the MILP "
                  "is sound): %s" % [j for j in dbits if not in_span(1 << j, W)])
        same_bits = len(set(tuple(x[1]) for x in rows)) == 1
        nd = sorted(set(len(x[1]) for x in rows))
        nk = sorted(set(x[4] for x in rows))
        neq = sum(1 for x in rows if x[6])
        P("  DiFA proves %s bits (the same bits at every position: %s); kernel dimension %s; "
          "equal at %d/%d positions"
          % ("/".join(map(str, nd)), same_bits, "/".join(map(str, nk)), neq, cs["npos"]))
        if rows[0][1]:
            P("  position 0, DiFA bits: %s" % " ".join(map(str, rows[0][1])))
        summary.append((r, fs, obs, nd, nk, neq, rows))
    P("")
    if cipher == "gift64":
        good = eq_all and ok_all
        detail = "; ".join("%dR (X_%d -> X_%d): DiFA %s bits, kernel %s, equal at %d/%d positions"
                           % (r, fs, obs, "/".join(map(str, nd)), "/".join(map(str, nk)),
                              neq, cs["npos"])
                           for r, fs, obs, nd, nk, neq, _ in summary)
        P("At every depth and nibble position the kernel miner's space is exactly the span of")
        P("the bits DiFA's method proves: %s" % good)
        P("  " + detail)
    else:
        (r, fs, obs, nd, nk, neq, rows), = summary
        empty = all(x[4] == 0 for x in rows)
        full = all(x[3] == n for x in rows)
        nodifa = all(not x[1] for x in rows)
        good = empty and ok_all
        P("kernel {0} at all %d positions: %s (discovery rank %d at every position: %s)"
          % (cs["npos"], empty, n, full))
        P("DiFA proves no bit of X_%d at any position: %s" % (obs, nodifa))
        if empty and full:
            P("Every discovery matrix has full rank %d: no nonzero mask of X_%d, of any weight,"
              % (n, obs))
            P("sums to zero on the 1000 fault structures of any position, so no %d-round" % r)
            P("balanced property exists under a nibble fault at X_%d." % fs)
    P("")
    P("PAPER SECTION %s SENTENCE (%s): %s"
      % (cs["section"], cs["sentence"], "REPRODUCED" if good else "NOT REPRODUCED"))
    # The shipped log belongs to the shipped dataset; any other --data gets its own log.
    res = os.path.join(HERE, "Results", cs["res"])
    if os.path.abspath(data) == os.path.abspath(os.path.join(res, cs["data"])):
        logp = os.path.join(res, cs["log"])
    else:
        logp = os.path.splitext(data)[0] + "_compare.log"
    open(logp, "w", newline="\n").write("\n".join(log) + "\n")
    print("log -> %s" % shown(logp))
    return good


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--cipher", choices=sorted(SETUPS), required=True)
    ap.add_argument("--mine", action="store_true",
                    help="run the MILP for the settings not yet in --data (needs a solver)")
    ap.add_argument("--settings", default=None,
                    help="comma-separated setting keys for --mine (default: all)")
    ap.add_argument("--solver", default=None, choices=("glpk", "cbc", "gurobi"),
                    help="MILP backend; default glpk, or set KIFA_SOLVER in the environment")
    ap.add_argument("--procs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--data", default=None,
                    help="JSON dataset (default: the shipped one, or the git-ignored rerun "
                         "file with --mine)")
    a = ap.parse_args()
    cs = SETUPS[a.cipher]
    res = os.path.join(HERE, "Results", cs["res"])
    data = a.data or os.path.join(res, cs["rerun"] if a.mine else cs["data"])
    if a.mine:
        S = settings_of(cs)
        keys = [k for k in (a.settings.split(",") if a.settings else S) if k]
        for k in keys:
            if k not in S:
                ap.error("unknown setting %s" % k)
        mine(a.cipher, cs, keys, data, a.solver or dp_milp.DEFAULT_SOLVER, a.procs)
    sys.exit(0 if compare(a.cipher, cs, data) else 1)

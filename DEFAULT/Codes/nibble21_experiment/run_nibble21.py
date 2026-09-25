#!/usr/bin/env python3
"""
DEFAULT fixed-position experiment: the 9-round nibble attacks with the fault fixed at nibble
21 of X_19 instead of nibble 0, over (NumStr x seed), and the summary of the comparison.

Configurations (the binaries of this directory are built by its Makefile; the two nibble-0
companions come from ../key_recovery_attack/ and are built there if missing):

  s21   simple key schedule, fault at nibble 21, the nibble-21 files (35 / 67 / 99 dims)
  s21o  simple key schedule, fault at nibble 21, the nibble-0 files the paper attacks read
  s0    simple key schedule, fault at nibble 0: 9round_attack_kifa_nibble_fault_simple_ks
  r21, r21o, r0   the same three under the rotating key schedule (Stage 1 + r2 check)

A seed gives the same master key and base plaintexts in all three configurations of a key
schedule (the variants add no rand() call), so the rows pair up per (NumStr, seed).

Writes <out>/attack_evaluation_nibble21.csv (one row per run, sorted) and <out>/summary.txt
(deterministic: no run times).  Default --out is DEFAULT/Results/reproduce/nibble21_experiment/
(git-ignored), so a rerun never overwrites the shipped DEFAULT/Results/paper/nibble21_experiment/;
--compare then checks every row of the rerun (a subset is fine, e.g. --configs r21,r21o,r0) against
the shipped CSV on every column except time_sec.

usage: python3 DEFAULT/Codes/nibble21_experiment/run_nibble21.py [--seeds 30] [--jobs N]
           [--configs s21,s21o,s0,r21,r21o,r0] [--out DIR] [--summarize-only] [--compare]
"""
import argparse
import csv
import math
import os
import re
import subprocess
import sys
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
DEF = os.path.dirname(os.path.dirname(HERE))                    # DEFAULT/
ROOT = os.path.dirname(DEF)
ATT = os.path.join(DEF, "Codes", "key_recovery_attack")
PAPER_OUT = os.path.join(DEF, "Results", "paper", "nibble21_experiment")
RERUN_OUT = os.path.join(DEF, "Results", "reproduce", "nibble21_experiment")
PAPER_CSV = os.path.join(DEF, "Results", "paper", "attack_evaluation_acns.csv")
CSV_NAME = "attack_evaluation_nibble21.csv"

S_NS = [8, 10, 12, 16, 20, 24, 28, 32, 40, 48, 64]
R_NS = [8, 12, 16]
# config -> (binary directory, binary name, key schedule, fault nibble, property files, NumStr grid)
CONFIGS = {
    "s21": (HERE, "DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21", "simple", 21, "nibble21", S_NS),
    "s21o": (HERE, "DEFAULT_9round_attack_kifa_nibble_fault_simple_ks_nibble21_nibble0_files", "simple", 21, "nibble0", S_NS),
    "s0": (os.path.join(ATT, "9round_attack_kifa_nibble_fault_simple_ks"),
           "DEFAULT_9round_attack_kifa_nibble_fault_simple_ks", "simple", 0, "nibble0", S_NS),
    "r21": (HERE, "DEFAULT_9round_attack_kifa_nibble_fault_nibble21", "rotating", 21, "nibble21", R_NS),
    "r21o": (HERE, "DEFAULT_9round_attack_kifa_nibble_fault_nibble21_nibble0_files", "rotating", 21, "nibble0", R_NS),
    "r0": (os.path.join(ATT, "9round_attack_kifa_nibble_fault"),
           "DEFAULT_9round_attack_kifa_nibble_fault", "rotating", 0, "nibble0", R_NS),
}
PAPER_ATTACK = {"s0": "9round_attack_kifa_nibble_fault_simple_ks", "r0": "9round_attack_kifa_nibble_fault"}
FIELDS = ["config", "binary", "key_schedule", "fault_nibble", "prop_files", "num_str", "seed", "exit",
          "mk_raw", "mk_log2", "mk_correct", "trunc", "stage1_at_bound", "ki1_viol", "realkey_viol", "time_sec"]
TWO64 = 1 << 64


def g(rx, text, grp=1):
    m = re.search(rx, text, re.M)
    return m.group(grp).strip() if m else ""


def exe(d, name):
    for n in (name, name + ".exe"):
        if os.path.exists(os.path.join(d, n)):
            return os.path.join(d, n)
    return None


def run(task):
    cfg, ns, seed = task
    d, name, ks, fn, pf, _ = CONFIGS[cfg]
    t0 = time.time()
    p = subprocess.run([exe(d, name), str(ns), str(seed)], cwd=d, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=7200)
    out = p.stdout
    mk_raw = g(r"^mk_keyspace length:\s*(.+)$", out)
    mk_int = int(mk_raw.split()[0]) if mk_raw and mk_raw.split()[0].isdigit() else None
    mkin = g(r"^mk (not )?in mk_keyspace\s*$", out, 0)
    return dict(config=cfg, binary=name, key_schedule=ks, fault_nibble=fn, prop_files=pf, num_str=ns, seed=seed,
                exit=p.returncode, mk_raw=mk_raw,
                mk_log2=("%.4f" % math.log2(mk_int)) if mk_int else "",
                mk_correct=("no" if "not" in mkin else "yes") if mkin else "",
                trunc=g(r"^(OVER_BUDGET: .+)$", out),
                stage1_at_bound=g(r"lower bound \(4 values, one LS coset\): (\d+/32)", out),
                ki1_viol=g(r"Stage-1 key-independent combinations on the data .*: (\d+) violations", out),
                realkey_viol=g(r"^Real round keys: (\d+)", out),
                time_sec="%.2f" % (time.time() - t0))


def build():
    need = [(d, n) for d, n, *_ in CONFIGS.values() if exe(d, n) is None]
    for d in sorted(set(d for d, _ in need)):
        print("building in %s" % os.path.relpath(d, ROOT).replace(os.sep, "/"), flush=True)
        subprocess.run(["make", "-C", d], check=True)


def mk_int(r):
    s = r["mk_raw"].split()
    return int(s[0]) if s and s[0].isdigit() else None


def summarize(rows, seeds):
    L = []
    P = L.append
    by = {}
    for r in rows:
        by.setdefault((r["config"], int(r["num_str"])), {})[int(r["seed"])] = r
    P("DEFAULT 9-round nibble attack, fault fixed at nibble 21 of X_19 vs nibble 0 (%d seeds per cell)" % seeds)
    P("configs: s21 / r21 = nibble-21 fault, nibble-21 files; s21o / r21o = nibble-21 fault, nibble-0 files;")
    P("         s0 / r0 = nibble-0 fault, nibble-0 files (the chosen-position companions); s = simple, r = rotating key schedule")
    P("")
    P("config | NS | trials | N_mk = 1 (rotating: = 2^64) | mean N_mk | correct key kept | exit != 0 | over budget | ki / real-key violations")
    first_all = {}
    for cfg in CONFIGS:
        for ns in CONFIGS[cfg][5]:
            cell = by.get((cfg, ns), {})
            if not cell:
                continue
            vals = [mk_int(r) for r in cell.values()]
            target = 1 if CONFIGS[cfg][2] == "simple" else TWO64
            hit = sum(v == target for v in vals)
            mean = sum(v for v in vals if v is not None) / len(vals)
            kept = sum(r["mk_correct"] == "yes" for r in cell.values())
            bad = sum(str(r["exit"]) != "0" for r in cell.values())
            over = sum(bool(r["trunc"]) for r in cell.values())
            viol = sum(int(r["ki1_viol"] or 0) + int(r["realkey_viol"] or 0) for r in cell.values())
            has_v = any(r["ki1_viol"] != "" for r in cell.values())
            P("%-5s | %2d | %6d | %2d/%-2d | %s | %2d/%-2d | %d | %d | %s"
              % (cfg, ns, len(vals), hit, len(vals), ("%.2f" % mean) if target == 1 else "2^%.3f" % math.log2(mean),
                 kept, len(vals), bad, over, viol if has_v else "-"))
            if hit == len(vals) == seeds and cfg not in first_all:
                first_all[cfg] = ns
    P("")
    P("first NumStr at which all %d trials reach N_mk = 1 (simple) or 2^64 (rotating): %s"
      % (seeds, ", ".join("%s %s" % (c, first_all.get(c, "none in the grid")) for c in CONFIGS if any(k[0] == c for k in by))))
    P("")
    P("paired per (NumStr, seed), the same master key and base plaintexts:")
    for a, b in (("s21", "s21o"), ("r21", "r21o")):
        pairs = [(ns, s) for (c, ns), cell in by.items() if c == a for s in cell if s in by.get((b, ns), {})]
        same = sum(by[(a, ns)][s]["mk_raw"] == by[(b, ns)][s]["mk_raw"] for ns, s in pairs)
        P("  %s vs %s: N_mk identical on %d of %d (NumStr, seed) pairs" % (a, b, same, len(pairs)))
    for a, b in (("s21", "s0"), ("r21", "r0")):
        for ns in CONFIGS[a][5]:
            ca, cb = by.get((a, ns), {}), by.get((b, ns), {})
            ss = sorted(set(ca) & set(cb))
            if not ss:
                continue
            fewer = sum(mk_int(ca[s]) < mk_int(cb[s]) for s in ss)
            more = sum(mk_int(ca[s]) > mk_int(cb[s]) for s in ss)
            P("  %s vs %s NS %2d: fewer candidates on %2d seeds, more on %2d, equal on %2d" % (a, b, ns, fewer, more, len(ss) - fewer - more))
    P("")
    if os.path.exists(PAPER_CSV):
        paper = {}
        for r in csv.DictReader(open(PAPER_CSV, encoding="utf-8")):
            paper[(r["attack"], int(r["num_str"]), int(r["seed"]))] = r["mk_raw"]
        P("the nibble-0 runs vs the paper data (%s, same seeds):" % os.path.relpath(PAPER_CSV, ROOT).replace(os.sep, "/"))
        for cfg, att in PAPER_ATTACK.items():
            for ns in CONFIGS[cfg][5]:
                cell = by.get((cfg, ns), {})
                if not cell:
                    continue
                ks = [s for s in cell if (att, ns, s) in paper]
                if not ks:
                    P("  %s NS %2d: not in the paper CSV" % (cfg, ns))
                    continue
                same = sum(paper[(att, ns, s)] == cell[s]["mk_raw"] for s in ks)
                P("  %s NS %2d: mk_raw identical to %s on %d of %d seeds" % (cfg, ns, att, same, len(ks)))
    return "\n".join(L) + "\n"


def load(fn):
    return list(csv.DictReader(open(fn, encoding="utf-8")))


def sort_rows(rows):
    order = {c: i for i, c in enumerate(CONFIGS)}
    return sorted(rows, key=lambda r: (order[r["config"]], int(r["num_str"]), int(r["seed"])))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--seeds", type=int, default=30)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--out", default=RERUN_OUT)
    ap.add_argument("--summarize-only", action="store_true")
    ap.add_argument("--compare", action="store_true",
                    help="check every row of <out>/%s against the shipped one (all columns but time_sec)" % CSV_NAME)
    a = ap.parse_args()
    cfgs = [c for c in a.configs.split(",") if c]
    os.makedirs(a.out, exist_ok=True)
    fn = os.path.join(a.out, CSV_NAME)
    if not a.summarize_only:
        build()
        rows = load(fn) if os.path.exists(fn) else []
        done = set((r["config"], int(r["num_str"]), int(r["seed"])) for r in rows)
        tasks = [(c, ns, s) for c in cfgs for ns in CONFIGS[c][5] for s in range(1, a.seeds + 1)
                 if (c, ns, s) not in done]
        t0 = time.time()
        with Pool(a.jobs) as pool:
            for i, r in enumerate(pool.imap_unordered(run, tasks), 1):
                rows.append({k: str(v) for k, v in r.items()})
                if i % 100 == 0 or i == len(tasks):
                    print("  %d / %d runs (%.0fs)" % (i, len(tasks), time.time() - t0), flush=True)
        print("%d runs in %.1fs wall on %d processes" % (len(tasks), time.time() - t0, a.jobs))
        with open(fn, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
            w.writeheader()
            for r in sort_rows(rows):
                w.writerow(r)
    rows = load(fn)
    text = summarize(rows, a.seeds)
    open(os.path.join(a.out, "summary.txt"), "w", newline="\n", encoding="utf-8").write(text)
    print(text, end="")
    ok = True
    if a.compare:
        ship = os.path.join(PAPER_OUT, CSV_NAME)
        A = {(r["config"], r["num_str"], r["seed"]): r for r in rows}
        B = {(r["config"], r["num_str"], r["seed"]): r for r in load(ship)}
        diff = [k for k in sorted(A)
                if k not in B or any(A[k][f] != B[k][f] for f in FIELDS if f != "time_sec")]
        ok = not diff
        print("compare with %s: %d rows here, %d shipped; rows here that are missing there or differ"
              " (all columns but time_sec): %d" % (os.path.relpath(ship, ROOT).replace(os.sep, "/"), len(A), len(B), len(diff)))
        for k in diff[:20]:
            print("  differs: %s" % (k,))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

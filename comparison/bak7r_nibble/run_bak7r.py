#!/usr/bin/env python3
"""
Run the BAKSHEESH 7-round nibble attack under both property sets over one paired grid,
and compare the two arms trial by trial.

  arm B-DIFA-Rent  BAKSHEESH_7round_attack_difa_rent_nibble_fault               (shipped source)
  arm C-kernel     BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props  (make_variant.py)

For a given (NumStr, seed) both binaries draw the same master key and the same fault
structures (the variant adds no rand() call), so the only difference between the two runs
is the property files.  Every run gets its own working directory in a temporary tree that
holds copies of ../../BAKSHEESH/Codes/{difa_rent,kifa}_property/6r_nibble_fault/ (checked
byte for byte against the originals), so nothing is written into the artifact's attack
folders.  The child's stdout goes to one log per run.

The attacks use rand(), so a seed selects the same instance only with the same C library:
the shipped BAKSHEESH/Results/paper/attack_evaluation.csv (7round rows, NumStr 3 to 16) is
the Windows / MinGW instance of the shipped attack, attack_evaluation_acns.csv (NumStr 4 to
16, the file the paper quotes) the Linux / glibc one.  --summarize checks arm B against the
CSV of its platform.

usage
  make                                              # build both arms (-O2)
  python3 run_bak7r.py [--jobs 8] [--out CSV]       # 2 arms x NumStr {3,4,6,8,10,12,16} x seeds 1..30
  python3 run_bak7r.py --summarize CSV [CSV ...] [--summary-out FILE]
  python3 run_bak7r.py --pack-logs OUT.tar.gz       # tar the per-run logs of _logs/

The run is resumable: a (platform, arm, num_str, seed) already in --out with status OK is
skipped.  --out defaults to ../Results/bak7r_nibble/runs_rerun.csv (gitignored), so a rerun
never overwrites the shipped runs_bak7r.csv.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
BAK = os.path.join(ROOT, "BAKSHEESH")
RESULTS = os.path.join(os.path.dirname(HERE), "Results", "bak7r_nibble")
LOGS = os.path.join(HERE, "_logs")

ARMS = {
    "B-DIFA-Rent": "BAKSHEESH_7round_attack_difa_rent_nibble_fault",
    "C-kernel": "BAKSHEESH_7round_attack_difa_rent_nibble_fault_kernel_props",
}
PROP_DIRS = ["difa_rent_property", "kifa_property"]
PROP_SUB = "6r_nibble_fault"
PROP_FILES = ["properties_6r_nibble_fault.txt", "properties_5r_nibble_fault.txt"]
NS_GRID = [3, 4, 6, 8, 10, 12, 16]
REF_CSV = {
    "windows-mingw": os.path.join(BAK, "Results", "paper", "attack_evaluation.csv"),
    "linux-glibc": os.path.join(BAK, "Results", "paper", "attack_evaluation_acns.csv"),
}
FIELDS = ["platform", "arm", "num_str", "seed", "stage1_props", "stage2_props",
          "r1_keyspace", "r2_keyspace", "mk_raw", "mk_log2", "mk_in_r1", "mk_in_r2",
          "mk_correct", "trunc", "time_sec", "status"]


def platform_label():
    if sys.platform.startswith("win"):
        return "windows-mingw"
    if sys.platform.startswith("linux"):
        return "linux-glibc"
    return sys.platform


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def binary(arm):
    for name in (ARMS[arm], ARMS[arm] + ".exe"):
        p = os.path.join(HERE, name)
        if os.path.isfile(p):
            return p
    return None


def make_worktree(base):
    """Copy the two property folders into base/, as the attacks expect them at ../../."""
    for d in PROP_DIRS:
        dst = os.path.join(base, d, PROP_SUB)
        os.makedirs(dst, exist_ok=True)
        for fn in PROP_FILES:
            src = os.path.join(BAK, "Codes", d, PROP_SUB, fn)
            shutil.copyfile(src, os.path.join(dst, fn))
            if sha(src) != sha(os.path.join(dst, fn)):
                sys.exit("copy of %s differs from the original" % src)
    os.makedirs(os.path.join(base, "r"), exist_ok=True)


def parse(out):
    g = lambda pat: (re.search(pat, out, re.M) or [None, None])[1]
    row = {}
    row["stage1_props"] = g(r"^Stage1_6R:.*\((\d+) props\)")
    row["stage2_props"] = g(r"^Stage2_5R:.*\((\d+) props\)")
    row["r1_keyspace"] = g(r"^r1_keyspace length:\s*(.*?)\s*$")
    row["r2_keyspace"] = g(r"^r2_keyspace length:\s*(.*?)\s*$")
    row["mk_raw"] = g(r"^mk_keyspace length:\s*(\d+)")
    row["mk_in_r1"] = "yes" if "mk in r1_keyspace" in out else ("no" if "mk not in r1_keyspace" in out else "")
    row["mk_in_r2"] = "yes" if "mk in r2_keyspace" in out else ("no" if "mk not in r2_keyspace" in out else "")
    row["mk_correct"] = "yes" if "mk in mk_keyspace" in out else ("no" if "mk not in mk_keyspace" in out else "")
    row["trunc"] = g(r"^TRUNCATED:\s*(.*?)\s*$") or ""
    row["time_sec"] = g(r"^Time:\s*([\d.]+)s")
    if row["mk_raw"] is not None:
        n = int(row["mk_raw"])
        row["mk_log2"] = "%.1f" % math.log2(n) if n > 0 else ""
    return row


def run_one(job):
    platform, arm, ns, seed, base, timeout, logdir = job
    exe = binary(arm)
    row = {"platform": platform, "arm": arm, "num_str": ns, "seed": seed}
    if exe is None:
        row["status"] = "NO_BINARY"
        return row
    cwd = os.path.join(base, "r", "%s_%d_%d" % (arm[0], ns, seed))
    os.makedirs(cwd, exist_ok=True)
    log = os.path.join(logdir, "%s_n%d_s%d.log" % (arm, ns, seed))
    t0 = time.time()
    try:
        with open(log, "w") as lf:
            p = subprocess.run([exe, str(ns), str(seed)], cwd=cwd, stdout=lf,
                               stderr=subprocess.STDOUT, timeout=timeout)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = None
    wall = time.time() - t0
    with open(log) as lf:
        out = lf.read()
    row.update(parse(out))
    if rc is None:
        row["status"] = "TIMEOUT"
        row["time_sec"] = "%.0f" % wall
    elif rc != 0:
        row["status"] = "EXIT%d" % rc
    elif row.get("mk_raw") is None:
        row["status"] = "PARSE_FAIL"
    else:
        row["status"] = "OK"
    if row["status"] != "OK" and not row.get("time_sec"):
        row["time_sec"] = "%.0f" % wall          # a killed or failed run prints no Time: line
    shutil.rmtree(cwd, ignore_errors=True)
    return row


def read_rows(paths):
    rows = []
    for p in paths:
        if os.path.isfile(p):
            with open(p, newline="") as f:
                rows += list(csv.DictReader(f))
    return rows


def do_run(a):
    platform = a.platform or platform_label()
    seeds = list(range(a.seed_lo, a.seed_hi + 1))
    arms = a.arms.split(",")
    ns_list = [int(x) for x in a.ns.split(",")]
    done = {(r["platform"], r["arm"], int(r["num_str"]), int(r["seed"]))
            for r in read_rows([a.out]) if r["status"] == "OK"}
    # longest first: small NumStr first, arm B (the slower one) before arm C
    jobs = [(platform, arm, ns, s) for ns in sorted(ns_list) for arm in sorted(arms) for s in seeds
            if (platform, arm, ns, s) not in done]
    if not jobs:
        print("nothing to run: every requested run is already OK in %s" % a.out)
        return
    for arm in arms:
        if binary(arm) is None:
            sys.exit("binary for %s not built: run `make` in %s" % (arm, HERE))
    base = a.workdir or tempfile.mkdtemp(prefix="bak7r_")
    make_worktree(base)
    logdir = os.path.join(LOGS, platform)
    os.makedirs(logdir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    # an earlier row of a run about to be redone (not OK) is dropped; every other row is kept
    todo = set(jobs)
    keep = [r for r in read_rows([a.out])
            if r["status"] == "OK" or (r["platform"], r["arm"], int(r["num_str"]), int(r["seed"])) not in todo]
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in keep:
            w.writerow({k: r.get(k, "") for k in FIELDS})
    print("%d runs on %s, %d workers" % (len(jobs), platform, a.jobs), flush=True)
    t0 = time.time()
    with Pool(a.jobs) as pool, open(a.out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        for i, row in enumerate(pool.imap_unordered(
                run_one, [j + (base, a.timeout, logdir) for j in jobs]), 1):
            w.writerow({k: row.get(k, "") for k in FIELDS})
            f.flush()
            print("[%4d/%d %7.0fs] %-12s ns=%-2s seed=%-2s mk=%-8s r1=%-32s %s %ss" % (
                i, len(jobs), time.time() - t0, row["arm"], row["num_str"], row["seed"],
                row.get("mk_raw"), row.get("r1_keyspace"), row["status"], row.get("time_sec")), flush=True)
    if not a.workdir:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------------------- summary
def ints(s):
    return [int(x) for x in s.split()] if s else []


def ref_rows(platform):
    p = REF_CSV.get(platform)
    if not p or not os.path.isfile(p):
        return None, {}
    ref = {}
    for r in read_rows([p]):
        if r["attack"] == "7round_attack_difa_rent_nibble_fault":
            ref.setdefault((int(r["num_str"]), int(r["seed"])), r)   # first occurrence
    return p, ref


def do_summarize(a):
    rows = read_rows(a.summarize)
    out = []
    P = out.append
    by = {}
    for r in rows:
        by[(r["platform"], r["arm"], int(r["num_str"]), int(r["seed"]))] = r
    platforms = sorted({k[0] for k in by})
    P("BAKSHEESH 7-round nibble attack (DIFA-Rent, ePrint 2025/2053, Section 4.1): arm B-DIFA-Rent")
    P("(the shipped source, 32 6-round masks at X_34 + 128 5-round masks at X_33) against arm")
    P("C-kernel (the same source reading the kernel miner's 48 + 128 masks), paired by (NumStr, seed).")
    P("Input: " + ", ".join(os.path.relpath(p, ROOT).replace(os.sep, "/") for p in a.summarize))
    P("")
    all_same = True          # N_mk and correct-key survival equal on every pair
    total_pairs = 0
    tot = {"r1": 0, "r2": 0, "g03": 0, "notsub": 0, "keptB": 0, "keptC": 0, "uB": 0, "uC": 0}
    per_pf = []
    for pf in platforms:
        keys = sorted({(k[2], k[3]) for k in by if k[0] == pf})
        P("=" * 96)
        P("platform %s: %d (NumStr, seed) pairs" % (pf, len(keys)))
        P("=" * 96)
        refp, ref = ref_rows(pf)
        # ---- reproduction of the shipped CSV by arm B
        if refp:
            P("Arm B against %s (7round rows):" % os.path.relpath(refp, ROOT).replace(os.sep, "/"))
            P("  a reference TIMEOUT only says the run exceeded that campaign's limit (its time_sec);")
            P("  such rows are listed with the N_mk and wall time of our run, not counted as equal")
            P("  NumStr  in ref  mk_raw equal  reference TIMEOUT (seed: limit -> ours)  differ (seed: ref -> ours)")
            for ns in sorted({k[0] for k in keys}):
                eq, dif, tmo, nref = 0, [], [], 0
                for (n, s) in keys:
                    if n != ns:
                        continue
                    b = by.get((pf, "B-DIFA-Rent", n, s))
                    rr = ref.get((n, s))
                    if rr is None or b is None:
                        continue
                    nref += 1
                    if b["status"] == "OK" and rr["mk_raw"] == b["mk_raw"]:
                        eq += 1
                    elif rr["status"] == "TIMEOUT":
                        tmo.append("%d: %.0f s -> N_mk %s in %.0f s" % (s, float(rr["time_sec"]),
                                                                        b.get("mk_raw") or b["status"],
                                                                        float(b.get("time_sec") or 0)))
                    else:
                        dif.append("%d: %s -> %s (%s s)" % (s, rr["mk_raw"], b.get("mk_raw") or b["status"],
                                                            b.get("time_sec")))
                P("  %-6d  %-6d  %-12s  %-40s  %s" % (
                    ns, nref, "%d/%d" % (eq, nref) if nref else "-", "; ".join(tmo) if tmo else "-",
                    "; ".join(dif) if dif else ("none" if nref else "no reference rows")))
            P("")
        # ---- arm B vs arm C
        P("Arm B (DIFA-Rent, 32 masks) against arm C (kernel, 48 masks), trial by trial:")
        P("  NumStr  pairs  N_mk=1 B/C   correct key kept B/C   N_mk differ  r2 differ  r1 differ  "
          "r1 groups 4-7 smaller in C  C subset of B  median time B/C")
        for ns in sorted({k[0] for k in keys}):
            pairs = [(by.get((pf, "B-DIFA-Rent", n, s)), by.get((pf, "C-kernel", n, s)))
                     for (n, s) in keys if n == ns]
            pairs = [(b, c) for b, c in pairs if b and c and b["status"] == "OK" and c["status"] == "OK"]
            if not pairs:
                continue
            total_pairs += len(pairs)
            u = lambda r: r["mk_raw"] == "1" and r["mk_correct"] == "yes"
            kept = lambda r: r["mk_correct"] == "yes" and r["mk_in_r1"] == "yes" and r["mk_in_r2"] == "yes"
            d_mk = sum(b["mk_raw"] != c["mk_raw"] for b, c in pairs)
            d_r2 = sum(b["r2_keyspace"] != c["r2_keyspace"] for b, c in pairs)
            d_r1 = sum(b["r1_keyspace"] != c["r1_keyspace"] for b, c in pairs)
            d_r1g = sum(any(y < x for x, y in zip(ints(b["r1_keyspace"])[4:], ints(c["r1_keyspace"])[4:]))
                        for b, c in pairs)
            sub = all(all(y <= x for x, y in zip(ints(b["r1_keyspace"]), ints(c["r1_keyspace"]))) and
                      all(y <= x for x, y in zip(ints(b["r2_keyspace"]), ints(c["r2_keyspace"]))) and
                      int(c["mk_raw"]) <= int(b["mk_raw"]) for b, c in pairs)
            same_g03 = all(ints(b["r1_keyspace"])[:4] == ints(c["r1_keyspace"])[:4] for b, c in pairs)
            tb = statistics.median(float(b["time_sec"]) for b, c in pairs)
            tc = statistics.median(float(c["time_sec"]) for b, c in pairs)
            d_kept = sum(kept(b) != kept(c) for b, c in pairs)
            if d_mk or d_kept:
                all_same = False
            tot["r1"] += d_r1
            tot["r2"] += d_r2
            tot["g03"] += 0 if same_g03 else 1
            tot["notsub"] += 0 if sub else 1
            tot["keptB"] += sum(kept(b) for b, c in pairs)
            tot["keptC"] += sum(kept(c) for b, c in pairs)
            tot["uB"] += sum(u(b) for b, c in pairs)
            tot["uC"] += sum(u(c) for b, c in pairs)
            P("  %-6d  %-5d  %2d/%-2d        %2d/%-2d                  %-11d  %-9d  %-9d  %-26d  %-13s  %.2f / %.2f s%s" % (
                ns, len(pairs), sum(u(b) for b, c in pairs), sum(u(c) for b, c in pairs),
                sum(kept(b) for b, c in pairs), sum(kept(c) for b, c in pairs),
                d_mk, d_r2, d_r1, d_r1g, "yes" if sub else "NO", tb, tc,
                "" if same_g03 else "  (r1 groups 0-3 differ!)"))
        P("")
        skipped = [(k, by.get((pf, "B-DIFA-Rent") + k), by.get((pf, "C-kernel") + k)) for k in keys]
        skipped = [(k, b, c) for k, b, c in skipped
                   if not (b and c and b["status"] == "OK" and c["status"] == "OK")]
        if skipped:
            P("Pairs not compared (a run missing or not OK):")
            evdir = os.path.join(os.path.dirname(os.path.abspath(a.summarize[0])), "evidence")
            for (ns, s), b, c in skipped:
                P("  NumStr %-2d seed %-2d  B %s (%s s)  C %s (%s s)" % (
                    ns, s, b["status"] if b else "missing", b.get("time_sec") if b else "-",
                    c["status"] if c else "missing", c.get("time_sec") if c else "-"))
                # the same binaries rerun under stdbuf -oL, so r1 and r2 reach the log before the merge
                ev = {}
                for arm in ARMS:
                    fn = os.path.join(evdir, "%s_%s_n%d_s%d_to_r2.log" % (pf, arm, ns, s))
                    if os.path.isfile(fn):
                        with open(fn) as f:
                            ev[arm] = parse(f.read())
                if len(ev) == 2 and all(e.get("r2_keyspace") for e in ev.values()):
                    eb, ec = ev["B-DIFA-Rent"], ev["C-kernel"]
                    same = eb["r2_keyspace"] == ec["r2_keyspace"]
                    subs = all(y <= x for x, y in zip(ints(eb["r1_keyspace"]), ints(ec["r1_keyspace"])))
                    P("    evidence/: r1 %s -> %s, r2 %s -> %s, real key in r1 and r2: %s / %s" % (
                        eb["r1_keyspace"], ec["r1_keyspace"], eb["r2_keyspace"], ec["r2_keyspace"],
                        "yes" if eb["mk_in_r1"] == eb["mk_in_r2"] == "yes" else "NO",
                        "yes" if ec["mk_in_r1"] == ec["mk_in_r2"] == "yes" else "NO"))
                    if same and subs:
                        P("    equal r2 counts with C subset of B: the same r2 lists, so the merge (the same")
                        P("    filter on the same input) gives the same final set; its N_mk was not computed")
                        tot["ev_same"] = tot.get("ev_same", 0) + 1
            P("")
        tot["skipped"] = tot.get("skipped", 0) + len(skipped)
        diffs = [(k, by[(pf, "B-DIFA-Rent") + k], by[(pf, "C-kernel") + k]) for k in keys
                 if (pf, "B-DIFA-Rent") + k in by and (pf, "C-kernel") + k in by
                 and by[(pf, "B-DIFA-Rent") + k]["r1_keyspace"] != by[(pf, "C-kernel") + k]["r1_keyspace"]]
        P("Pairs whose Stage-1 counts differ (r1 per R-group 0..7; r2 Combine A, B; N_mk), B -> C:")
        for (ns, s), b, c in diffs:
            P("  NumStr %-2d seed %-2d  r1 %-34s -> %-34s r2 %s -> %s  N_mk %s -> %s" % (
                ns, s, b["r1_keyspace"], c["r1_keyspace"], b["r2_keyspace"], c["r2_keyspace"],
                b["mk_raw"], c["mk_raw"]))
        if not diffs:
            P("  none")
        P("")
    P("Why equal counts mean equal sets: the kernel's 48 masks span a space containing DIFA-Rent's 32")
    P("and the two Stage-2 files are the same 128 masks (span_check.py), so every C survivor set is a")
    P("subset of the B one of the same run; 'C subset of B' above checks this on the counts.")
    P("")
    if total_pairs:
        if tot.get("skipped"):
            P("%d pair(s) not compared, listed above; the figures below cover the others." % tot["skipped"])
        P("Over all %d pairs: N_mk equal in %s; N_mk = 1 with the correct key %d (B) and %d (C); correct key"
          % (total_pairs, "all" if all_same else "NOT all", tot["uB"], tot["uC"]))
        P("kept through r1, r2 and the final set in %d (B) and %d (C); Stage-1 counts differ in %d pairs"
          % (tot["keptB"], tot["keptC"], tot["r1"]))
        P("(always R-groups 4-7 smaller in C, groups 0-3 equal: %s), r2 counts in %d; C subset of B: %s."
          % ("yes" if not tot["g03"] else "NO", tot["r2"], "yes" if not tot["notsub"] else "NO"))
        P("")
    if all_same and total_pairs:
        P("RESULT: the kernel's 48 properties give exactly the same result as DIFA-Rent's 32 on every one of")
        P("the %d paired trials: the same N_mk, hence the same final candidate set, and the correct key kept" % total_pairs)
        P("in both.  Their 16 extra key-dependent dimensions only remove, at Stage 1 (and in %d trial%s at the"
          % (tot["r2"], "" if tot["r2"] == 1 else "s"))
        P("Stage-2 combinations), candidates that the X_33 checks of Stage 2 and the merge remove anyway.")
        if tot.get("skipped"):
            P("%d further pair(s) did not finish; %d of them %s equal Stage-2 lists in the two arms (evidence/)," % (
                tot["skipped"], tot.get("ev_same", 0), "has" if tot.get("ev_same", 0) == 1 else "have"))
            P("hence the same final set, without a computed N_mk.")
    elif total_pairs:
        P("RESULT: the two arms differ in N_mk or in correct-key survival on at least one trial (see above).")
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    if a.summary_out:
        with open(a.summary_out, "w", newline="\n") as f:
            f.write(text)


def do_pack(a):
    def anon(ti):                      # no owner names or ids in the archive
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        return ti
    with tarfile.open(a.pack_logs, "w:gz") as t:
        for pf in sorted(os.listdir(LOGS)):
            for fn in sorted(os.listdir(os.path.join(LOGS, pf))):
                t.add(os.path.join(LOGS, pf, fn), arcname="%s/%s" % (pf, fn), filter=anon)
    print("wrote %s" % a.pack_logs)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arms", default="B-DIFA-Rent,C-kernel")
    ap.add_argument("--ns", default=",".join(map(str, NS_GRID)))
    ap.add_argument("--seed-lo", type=int, default=1)
    ap.add_argument("--seed-hi", type=int, default=30)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=float, default=21600.0, help="per-run wall-clock limit (s)")
    ap.add_argument("--out", default=os.path.join(RESULTS, "runs_rerun.csv"))
    ap.add_argument("--workdir", default=None, help="work tree (default: a fresh temporary directory)")
    ap.add_argument("--platform", default=None, help="label written to the CSV (default: from sys.platform)")
    ap.add_argument("--summarize", nargs="+", default=None, metavar="CSV")
    ap.add_argument("--summary-out", default=None)
    ap.add_argument("--pack-logs", default=None, metavar="OUT.tar.gz")
    a = ap.parse_args()
    if a.summarize:
        do_summarize(a)
    elif a.pack_logs:
        do_pack(a)
    else:
        do_run(a)


if __name__ == "__main__":
    main()

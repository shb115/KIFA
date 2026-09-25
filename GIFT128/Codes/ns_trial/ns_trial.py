#!/usr/bin/env python3
"""NS trial for GIFT-128 2-RKG attacks (sweep behind the Results/baseline/ns_trial CSVs; no paper number comes from it).

Runs kifa_*_fault binaries across a grid of (NS, seed) values, parses the final Nmk
(Stage 2 surviving mk when Stage 2 ran, otherwise mk_keyspace), and writes a
per-attack CSV plus aggregate summary (median Nmk + unique%).

Usage:
  python ns_trial.py 7r_nibble      # 7R nibble trial
  python ns_trial.py 8r_byte        # 8R byte trial
  python ns_trial.py all            # both
"""

import csv
import datetime
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from statistics import median

SCRIPT_DIR  = Path(os.path.abspath(__file__)).parent   # <cipher>/Codes/ns_trial/ (abspath keeps a subst / 8.3 root)
CIPHER_ROOT = SCRIPT_DIR.parent.parent                 # <cipher>/
KRA = CIPHER_ROOT / "Codes" / "key_recovery_attack"

ATTACK_CONFIGS = {
    "7r_nibble": {
        "exe":   KRA / "7round_attack_kifa_nibble_fault" / "GIFT128_7round_attack_kifa_nibble_fault",
        "cwd":   KRA / "7round_attack_kifa_nibble_fault",
        "ns":    [1, 2, 5, 10, 15, 20, 30, 50],
        "label": "GIFT-128 7R nibble (FP=7, fault X_33)",
    },
    "8r_byte": {
        "exe":   KRA / "8round_attack_kifa_byte_fault" / "GIFT128_8round_attack_kifa_byte_fault",
        "cwd":   KRA / "8round_attack_kifa_byte_fault",
        "ns":    [1, 2, 5, 10, 15, 20, 30],
        "label": "GIFT-128 8R byte (FP=8, fault X_32)",
    },
}

N_SEEDS = 30
TIMEOUT_S = 3600  # 1 hour per run (the default of scripts/run_attack_evaluation.py)


def parse_nmk(stdout: str):
    """Extract final Nmk and Stage-2 status from kifa_*_fault stdout.

    Returns (nmk, s2_ran).  nmk can be an int, the sentinel string "> 2^64"
    (mk_keyspace > 2^64 at very low NS), or None if parsing failed entirely.
    """
    s2 = re.search(r"Stage 2 surviving mk:\s*(\d+)", stdout)
    if s2:
        return int(s2.group(1)), True
    if re.search(r"mk_keyspace length:\s*(?:OVERFLOW|> 2\^64)", stdout):
        return "> 2^64", False
    mks = re.search(r"mk_keyspace length:\s*(\d+)", stdout)
    if mks:
        return int(mks.group(1)), False
    return None, False


def run_one(exe: Path, cwd: Path, ns: int, seed: int):
    t0 = time.time()
    try:
        proc = subprocess.run(
            [str(exe), str(ns), str(seed)],
            cwd=str(cwd),
            capture_output=True, text=True,
            timeout=TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return {"ns": ns, "seed": seed, "nmk": None, "s2_ran": False,
                "elapsed": TIMEOUT_S, "timeout": True}
    nmk, s2_ran = parse_nmk(proc.stdout)
    return {"ns": ns, "seed": seed, "nmk": nmk, "s2_ran": s2_ran,
            "elapsed": time.time() - t0, "timeout": False}


def trial(name: str):
    cfg = ATTACK_CONFIGS[name]
    if not cfg["exe"].exists():
        win = Path(str(cfg["exe"]) + ".exe")  # Windows builds carry a .exe suffix; Linux/macOS have none
        if win.exists():
            cfg["exe"] = win
    assert cfg["exe"].exists(), f"binary missing: {cfg['exe']}"
    # Each invocation writes to its own timestamped folder so previous
    # trial results (earlier data shipped under Results/baseline/ns_trial/) are not
    # overwritten.  Override via KIFA_RUN_ID env var to share a tag.
    run_id = os.environ.get("KIFA_RUN_ID") or datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    results_dir = CIPHER_ROOT / "Results" / "reproduce" / "ns_trial" / run_id
    results_dir.mkdir(parents=True, exist_ok=True)
    out_csv = results_dir / f"trial_{name}.csv"
    summary_csv = results_dir / f"summary_{name}.csv"
    print(f"=== {cfg['label']} ===")
    print(f"  NS grid: {cfg['ns']}")
    print(f"  Seeds: 1..{N_SEEDS}")
    print(f"  -> {out_csv.name}, {summary_csv.name}")

    rows = []
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["ns", "seed", "nmk", "s2_ran", "elapsed", "timeout"])
        w.writeheader()
        for ns in cfg["ns"]:
            ns_rows = []
            for seed in range(1, N_SEEDS + 1):
                row = run_one(cfg["exe"], cfg["cwd"], ns, seed)
                w.writerow(row)
                f.flush()
                rows.append(row)
                ns_rows.append(row)
                status = "TIMEOUT" if row["timeout"] else f"nmk={row['nmk']}"
                print(f"    NS={ns:3d} seed={seed:2d} -> {status} ({row['elapsed']:.2f}s)")
            uniq = sum(1 for r in ns_rows if r["nmk"] == 1)
            print(f"  NS={ns}: unique={uniq}/{N_SEEDS} ({100*uniq/N_SEEDS:.1f}%)")

    # Aggregate.
    with open(summary_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["ns", "n_trials", "median_nmk", "unique_count", "unique_pct", "overflow_count", "timeout_count"])
        w.writeheader()
        for ns in cfg["ns"]:
            ns_rows = [r for r in rows if r["ns"] == ns]
            # Median over the full sample: a TIMEOUT or "> 2^64" trial counts as a
            # non-recovery (+inf) so it sits above the median; dropping it would
            # shrink the sample below the 30 trials of the cell.
            overflow_n = sum(1 for r in ns_rows if r["nmk"] == "> 2^64")
            uniq = sum(1 for r in ns_rows if r["nmk"] == 1)
            tos = sum(1 for r in ns_rows if r["timeout"])
            vals = [(float("inf") if (r["timeout"] or not isinstance(r["nmk"], int))
                     else r["nmk"]) for r in ns_rows]
            m = median(vals) if vals else None
            med = "> 2^64" if m == float("inf") else (int(m) if m is not None else None)
            w.writerow({
                "ns": ns, "n_trials": len(ns_rows),
                "median_nmk": med, "unique_count": uniq,
                "unique_pct": round(100 * uniq / len(ns_rows), 1) if ns_rows else 0,
                "overflow_count": overflow_n,
                "timeout_count": tos,
            })
    print(f"  Done: {out_csv}")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    target = sys.argv[1]
    if target in ("-h", "--help"):
        print(__doc__)
        sys.exit(0)
    if target != "all" and target not in ATTACK_CONFIGS:
        print(f"unknown attack {target!r}; known: {', '.join(ATTACK_CONFIGS)}, all", file=sys.stderr)
        print(__doc__)
        sys.exit(1)
    if target == "all":
        trial("7r_nibble")
        trial("8r_byte")
    else:
        trial(target)


if __name__ == "__main__":
    main()

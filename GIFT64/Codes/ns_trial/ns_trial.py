#!/usr/bin/env python3
r"""NS trial for GIFT-64 2-RKG attacks (sweep behind the Results/baseline/ns_trial CSVs; no paper number comes from it).

GIFT-64 attacks split into 4 stages (cascade two 2-RKG joint phases).
Output parsing: Nmk = product(r1_keyspace) * product(r2_keyspace).

Usage:
  python ns_trial.py 6r_nibble
  python ns_trial.py 7r_byte
  python ns_trial.py all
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
    "6r_nibble": {
        "exe":   KRA / "6round_attack_kifa_nibble_fault" / "GIFT64_6round_attack_kifa_nibble_fault",
        "cwd":   KRA / "6round_attack_kifa_nibble_fault",
        "ns":    [1, 4, 16, 64, 128, 256, 512],
        "label": "GIFT-64 6R nibble (FP=6, fault X_22)",
    },
    "7r_byte": {
        "exe":   KRA / "7round_attack_kifa_byte_fault" / "GIFT64_7round_attack_kifa_byte_fault",
        "cwd":   KRA / "7round_attack_kifa_byte_fault",
        "ns":    [1, 4, 8, 16, 32, 64, 128],
        "label": "GIFT-64 7R byte (FP=7, fault X_21)",
    },
}

N_SEEDS = 30
TIMEOUT_S = 3600


def parse_nmk(stdout: str):
    """Extract Nmk = product(r1) * product(r2) from GIFT-64 attack output."""
    r1_m = re.search(r"r1_keyspace length:\s*([\d ]+)", stdout)
    r2_m = re.search(r"r2_keyspace length:\s*([\d ]+)", stdout)
    if not r1_m or not r2_m:
        return None
    r1 = [int(x) for x in r1_m.group(1).split()]
    r2 = [int(x) for x in r2_m.group(1).split()]
    nmk = 1
    for v in r1 + r2:
        nmk *= v
    return nmk


def run_one(exe: Path, cwd: Path, ns: int, seed: int):
    t0 = time.time()
    try:
        proc = subprocess.run(
            [str(exe), str(ns), str(seed)],
            cwd=str(cwd),
            capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=TIMEOUT_S,
        )
    except subprocess.TimeoutExpired:
        return {"ns": ns, "seed": seed, "nmk": None,
                "elapsed": TIMEOUT_S, "timeout": True}
    nmk = parse_nmk(proc.stdout)
    return {"ns": ns, "seed": seed, "nmk": nmk,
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
    print(f"=== {cfg['label']} ===", flush=True)
    print(f"  NS grid: {cfg['ns']}", flush=True)
    print(f"  Seeds: 1..{N_SEEDS}", flush=True)

    rows = []
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["ns", "seed", "nmk", "elapsed", "timeout"])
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
                print(f"    NS={ns:4d} seed={seed:2d} -> {status} ({row['elapsed']:.2f}s)", flush=True)
            uniq = sum(1 for r in ns_rows if r["nmk"] == 1)
            print(f"  NS={ns}: unique={uniq}/{N_SEEDS} ({100*uniq/N_SEEDS:.1f}%)", flush=True)

    # Aggregate.
    with open(summary_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["ns", "n_trials", "median_nmk", "unique_count", "unique_pct", "timeout_count"])
        w.writeheader()
        for ns in cfg["ns"]:
            ns_rows = [r for r in rows if r["ns"] == ns]
            uniq = sum(1 for r in ns_rows if r["nmk"] == 1)
            tos = sum(1 for r in ns_rows if r["timeout"])
            # Median over the full sample: TIMEOUT / non-numeric counts as +inf.
            vals = [(float("inf") if (r["timeout"] or not isinstance(r["nmk"], int))
                     else r["nmk"]) for r in ns_rows]
            m = median(vals) if vals else None
            med = "> 2^64" if m == float("inf") else (int(m) if m is not None else None)
            w.writerow({
                "ns": ns, "n_trials": len(ns_rows),
                "median_nmk": med, "unique_count": uniq,
                "unique_pct": round(100 * uniq / len(ns_rows), 1) if ns_rows else 0,
                "timeout_count": tos,
            })
    print(f"  Done: {out_csv.name}, {summary_csv.name}", flush=True)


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
        trial("6r_nibble")
        trial("7r_byte")
    else:
        trial(target)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
r"""Aggregate effective-mask flags across many seeds for GIFT-64 attacks.

For each attack, runs k_difa_*_fault --measure-eff with N_SAMPLE different seeds,
parses per-prop flag bitmaps, unions them across seeds, and reports the
union count (number of props effective in at least one seed).

Usage:
  python eff_aggregate.py 6r_nibble
  python eff_aggregate.py 7r_byte
  python eff_aggregate.py all
"""

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
KRA = REPO_ROOT / "key_recovery_attack"

ATTACK_CONFIGS = {
    "6r_nibble": {
        "exe":   KRA / "6round_attack_k_difa_nibble_fault" / "k_difa_nibble_fault",
        "cwd":   KRA / "6round_attack_k_difa_nibble_fault",
        "ns":    256,
        "stages": [
            ("4R", "Phase 1 S2", "eff_4r_flags"),
            ("3R", "Phase 2 S1", "eff_3r_flags"),
            ("2R", "Phase 2 S2", "eff_2r_flags"),
        ],
    },
    "7r_byte": {
        "exe":   KRA / "7round_attack_k_difa_byte_fault" / "k_difa_byte_fault",
        "cwd":   KRA / "7round_attack_k_difa_byte_fault",
        "ns":    32,
        "stages": [
            ("5R", "Phase 1 S2", "eff_s1_flags"),
            ("4R", "Phase 2 S1", "eff_s2_flags"),
            ("3R", "Phase 2 S2", "eff_s3_flags"),
        ],
    },
}

N_SAMPLE = 30


def aggregate(name):
    cfg = ATTACK_CONFIGS[name]
    union = {label: None for _, _, label in cfg["stages"]}
    for seed in range(1, N_SAMPLE + 1):
        proc = subprocess.run(
            [str(cfg["exe"]), "--measure-eff", str(cfg["ns"]), str(seed)],
            cwd=str(cfg["cwd"]),
            capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=600,
        )
        for label in union:
            m = re.search(label + r":((?: \d+)+)", proc.stdout)
            if not m:
                continue
            flags = [int(x) for x in m.group(1).split()]
            if union[label] is None:
                union[label] = flags[:]
            else:
                union[label] = [a | b for a, b in zip(union[label], flags)]
        print(f"  seed={seed:2d} processed", flush=True)
    print(f"\n=== {name} aggregated effective masks across {N_SAMPLE} seeds ===")
    for stage_name, stage_role, label in cfg["stages"]:
        flags = union.get(label)
        if flags is None:
            print(f"  {stage_name} ({stage_role}): no flag output found")
            continue
        eff_count = sum(flags)
        total = len(flags)
        print(f"  {stage_name} ({stage_role}): {eff_count} of {total} effective")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    target = sys.argv[1]
    if target == "all":
        aggregate("6r_nibble")
        aggregate("7r_byte")
    else:
        aggregate(target)


if __name__ == "__main__":
    main()

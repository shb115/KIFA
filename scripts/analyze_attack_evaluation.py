#!/usr/bin/env python3
"""K-DIFA paper — concat per-cipher attack_evaluation.csv files and print a
cross-cipher summary table.

Reads each cipher's `<cipher>/Results/paper/attack_evaluation.csv` (original
paper-run data) by default, or `<cipher>/Results/reproduce/attack_evaluation.csv`
with --reproduce, and prints one row per (cipher, attack, num_str) with
n_seeds, success-rate thresholds, median/IQR of log2(mk_keyspace), and
median wall-clock time.

The paper's tables (Table 1 comparison, Table 4.1/4.2/4.3 per-cipher
results) are sourced from the paper-side CSVs; this script is the
canonical way to verify the paper's numbers against the artifact's
provided data."""
from __future__ import annotations
import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent  # scripts/.. -> artifact root
CIPHERS = ('BAKSHEESH', 'DEFAULT', 'GIFT128', 'GIFT64')

def cipher_csv(cipher: str, source: str) -> Path:
    return ROOT / cipher / 'Results' / source / 'attack_evaluation.csv'


def load(source: str) -> pd.DataFrame:
    """Concat all per-cipher attack_evaluation.csv files into one DataFrame."""
    frames = []
    for cipher in CIPHERS:
        path = cipher_csv(cipher, source)
        if not path.exists():
            print(f'[skip] {path.relative_to(ROOT)} not found')
            continue
        sub = pd.read_csv(path)
        print(f'[load] {len(sub):>4} rows from {path.relative_to(ROOT)}')
        frames.append(sub)
    if not frames:
        sys.exit(f'no CSVs found under {source}/ — '
                 f'run run_attack_evaluation.py to produce reproduce-side data')
    df = pd.concat(frames, ignore_index=True)
    # Drop ERROR rows (keep TIMEOUT — informative)
    df = df[df['status'] != 'ERROR']
    df['mk_log2']  = pd.to_numeric(df['mk_log2'],  errors='coerce')
    df['time_sec'] = pd.to_numeric(df['time_sec'], errors='coerce')
    df['num_str']  = pd.to_numeric(df['num_str'],  errors='coerce').astype('Int64')
    return df


def summary(df: pd.DataFrame) -> pd.DataFrame:
    """Per (cipher, attack, num_str) aggregate."""
    rows = []
    for (cipher, attack, num_str), grp in df.groupby(['cipher', 'attack', 'num_str']):
        n   = len(grp)
        lg  = grp['mk_log2'].dropna()
        t   = grp['time_sec'].dropna()
        rows.append({
            'cipher': cipher, 'attack': attack, 'num_str': int(num_str),
            'n_seeds':         n,
            'succ_unique_pct': round(100 * (lg < 0.5).mean(), 1) if n else 0,
            'succ_mk_le_2_pct':round(100 * (lg <= 1.0).mean(), 1) if n else 0,
            'succ_enum_pct':   round(100 * (lg <= 20.0).mean(), 1) if n else 0,
            'log2_mk_median':  round(lg.median(),       2) if len(lg) else None,
            'log2_mk_q1':      round(lg.quantile(0.25), 2) if len(lg) else None,
            'log2_mk_q3':      round(lg.quantile(0.75), 2) if len(lg) else None,
            'time_median_s':   round(t.median(),        3) if len(t)  else None,
        })
    return pd.DataFrame(rows).sort_values(['cipher', 'attack', 'num_str'])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--reproduce', action='store_true',
                    help='read Results/reproduce/attack_evaluation.csv instead of paper/')
    args = ap.parse_args()
    source = 'reproduce' if args.reproduce else 'paper'
    df = load(source)
    s  = summary(df)
    print(s.to_string(index=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())

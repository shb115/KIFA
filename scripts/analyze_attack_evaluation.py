#!/usr/bin/env python3
"""KIFA paper -- concat per-cipher attack_evaluation.csv files and print a
cross-cipher summary table.

Reads each cipher's paper-side CSV by default, or
`<cipher>/Results/reproduce/attack_evaluation.csv` with --reproduce, and prints
one row per (cipher, attack, num_str) with n_seeds, success-rate thresholds,
median/IQR of log2(mk_keyspace), and median wall-clock time.

Which paper-side CSV
--------------------
BAKSHEESH and GIFT-128 ship TWO paper-side CSVs:

    attack_evaluation_acns.csv    the re-measured runs THIS PAPER QUOTES
    attack_evaluation.csv         the earlier baseline, kept for comparison
                                  and measured with an earlier version of
                                  this artifact

This script prefers `attack_evaluation_acns.csv` wherever it exists, so the
default output is the paper's own numbers.  Pass --baseline to read the old
files instead.  GIFT-64 and DEFAULT were not re-measured and have only the one CSV;
their columns are a subset of the new schema, which pandas concatenates with
NaN in the two added columns.  See "Which CSV the paper quotes" in README.md.
"""
from __future__ import annotations
import argparse
import math
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent  # scripts/.. -> artifact root
CIPHERS = ('BAKSHEESH', 'DEFAULT', 'GIFT128', 'GIFT64')
KEY = ['cipher', 'attack', 'num_str', 'seed']


def cipher_csv(cipher: str, source: str, baseline: bool) -> Path:
    d = ROOT / cipher / 'Results' / source
    if source == 'paper' and not baseline:
        acns = d / 'attack_evaluation_acns.csv'
        if acns.exists():
            return acns
    return d / 'attack_evaluation.csv'


def load(source: str, baseline: bool = False) -> pd.DataFrame:
    """Concat all per-cipher attack_evaluation.csv files into one DataFrame."""
    frames = []
    for cipher in CIPHERS:
        path = cipher_csv(cipher, source, baseline)
        if not path.exists():
            print(f'[skip] {path.relative_to(ROOT)} not found')
            continue
        sub = pd.read_csv(path)
        print(f'[load] {len(sub):>4} rows from {path.relative_to(ROOT)}')
        frames.append(sub)
    if not frames:
        sys.exit(f'no CSVs found under {source}/ -- '
                 f'run run_attack_evaluation.py to produce reproduce-side data')
    df = pd.concat(frames, ignore_index=True)
    # A (cipher, attack, num_str, seed) is one trial and must appear once.  The
    # shipped GIFT-128 CSV has three seeds recorded twice in the 8R byte /
    # NumStr=4 cell (seeds 1, 14 and 24, re-run late in the campaign; both
    # copies agree on the result and differ only in wall time).  Left in, that
    # cell reads 33 trials and 75.8% instead of 30 and 73.3%.  Keep the first
    # occurrence and say so, rather than quietly averaging a seed twice.
    dup = df.duplicated(subset=KEY, keep='first')
    if dup.any():
        print(f'[dedup] {int(dup.sum())} duplicate (cipher, attack, num_str, seed) '
              f'row(s) dropped, keeping the first of each:')
        for _, r in df.loc[dup, KEY].iterrows():
            print(f'        {r.cipher} {r.attack} num_str={r.num_str} seed={r.seed}')
        df = df.loc[~dup].reset_index(drop=True)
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
        # Keyspace per trial: a TIMEOUT (mk_log2 is NaN) counts as a non-recovery
        # and is mapped to +inf, so it sits above the median and is included in the
        # denominator.  Dropping it would shrink the sample and disagree with the
        # paper's "median over 30 trials" convention.
        raw = grp['mk_log2'].apply(lambda x: float('inf') if pd.isna(x) else 2.0 ** x)
        t   = grp['time_sec'].dropna()
        med = raw.median()
        def _log2q(q):
            with np.errstate(invalid='ignore'):  # quartile interpolation touches +inf (TIMEOUT) cells
                v = raw.quantile(q)
            return round(math.log2(v), 2) if math.isfinite(v) and v > 0 else None
        rows.append({
            'cipher': cipher, 'attack': attack, 'num_str': int(num_str),
            'n_seeds':         n,
            'succ_unique_pct': round(100 * (raw < 2 ** 0.5).mean(), 1),
            'succ_mk_le_2_pct':round(100 * (raw <= 2 ** 1.0).mean(), 1),
            'succ_enum_pct':   round(100 * (raw <= 2 ** 20.0).mean(), 1),
            'log2_mk_median':  round(math.log2(med), 2) if math.isfinite(med) and med > 0 else None,
            'log2_mk_q1':      _log2q(0.25),
            'log2_mk_q3':      _log2q(0.75),
            'time_median_s':   round(t.median(),        3) if len(t)  else None,
        })
    return pd.DataFrame(rows).sort_values(['cipher', 'attack', 'num_str'])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--reproduce', action='store_true',
                    help='read Results/reproduce/attack_evaluation.csv instead of paper/')
    ap.add_argument('--baseline', action='store_true',
                    help='read the earlier baseline attack_evaluation.csv even '
                         'where a re-measured attack_evaluation_acns.csv exists')
    args = ap.parse_args()
    source = 'reproduce' if args.reproduce else 'paper'
    if args.baseline and args.reproduce:
        sys.exit('--baseline applies to the paper-side CSVs; drop --reproduce')
    if not args.reproduce:
        print('[source] %s'
              % ('the earlier baseline CSVs (--baseline)' if args.baseline
                 else 're-measured CSVs where present (the numbers this paper quotes)'))
    df = load(source, baseline=args.baseline)
    s  = summary(df)
    print(s.to_string(index=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())

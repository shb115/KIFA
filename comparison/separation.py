#!/usr/bin/env python3
"""Paired arm-vs-kernel comparison of the sweep.

Every arm sees the SAME seeds for a given (cipher, attack, NumStr), so the
right comparison is paired, not two independent proportions.  For each cell:

    b = seeds where the KERNEL recovered a unique key and the arm did not
    c = seeds where the ARM recovered a unique key and the kernel did not
    exact McNemar p = 2 * P[Bin(b+c, 1/2) >= max(b, c)],  clipped at 1

and, separately, `seeds_Nmk_differ`: the number of seeds whose FINAL N_mk
differs at all.  That second column is the sharp test.  Two property sets with
the same GF(2) span induce the same filter, so if arm B really spans the
kernel's space then every single seed must agree exactly -- not merely agree
on average.  On BAKSHEESH it is 0 in every cell, which is the evidence behind
the paper's claim that DIFA-Rent and the kernel miner give the same result
there; the ctrl-S2mNN arms in the same table are non-zero, which is what shows
the test can tell the difference.

Usage
-----
    python3 separation.py                       # shipped runs.csv -> stdout
    python3 separation.py --runs runs_rerun.csv --out separation_rerun.csv
"""
from __future__ import annotations

import argparse
import collections
import csv
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / 'Results'

FIELDS = ['cipher', 'attack', 'num_str', 'arm', 'paired_seeds',
          'arm_unique', 'kernel_unique', 'kernel_only', 'arm_only',
          'mcnemar_p', 'seeds_Nmk_differ']


def nmk(r):
    v = r['mk_raw']
    return float(v) if v.isdigit() else float('nan')


def real_ok(r):
    if r['cipher'] == 'GIFT128' and r['s2_real']:
        return r['s2_real'] == 'PASS'
    return r['mk_correct'] == 'yes'


def success(r):
    """A unique recovery: one candidate left, and it is the real key."""
    return (r['status'] == 'OK' and not r['trunc'] and not r['cap_flag']
            and nmk(r) == 1.0 and real_ok(r))


def mcnemar(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = max(b, c)
    tail = sum(math.comb(n, i) for i in range(k, n + 1)) / (2.0 ** n)
    return min(1.0, 2.0 * tail)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--runs', default='runs.csv',
                    help='per-run CSV under Results/ (default: runs.csv)')
    ap.add_argument('--out', default=None,
                    help='CSV to write under Results/ (default: none, stdout only)')
    a = ap.parse_args()

    runs = Path(a.runs)
    if not runs.is_absolute() and not runs.exists():
        runs = RESULTS / runs
    if not runs.exists():
        sys.exit('no such runs CSV: %s' % runs)

    d = {}
    with runs.open(encoding='utf-8') as f:
        for r in csv.DictReader(f):
            d[(r['arm'], r['cipher'], r['attack'],
               int(r['num_str']), int(r['seed']))] = r

    by = collections.defaultdict(dict)
    for (arm, cipher, attack, ns, seed), r in d.items():
        by[(cipher, attack, ns)][(arm, seed)] = r

    rows = []
    for key in sorted(by):
        cipher, attack, ns = key
        cell = by[key]
        arms = sorted({a_ for a_, _ in cell})
        if 'C-kernel' not in arms:
            continue
        kseeds = {s for a_, s in cell if a_ == 'C-kernel'}
        for arm in arms:
            if arm == 'C-kernel':
                continue
            seeds = sorted({s for a_, s in cell if a_ == arm} & kseeds)
            b = c = ndiff = 0
            for s in seeds:
                ra, rk = cell[(arm, s)], cell[('C-kernel', s)]
                sa, sk = success(ra), success(rk)
                if sk and not sa:
                    b += 1
                if sa and not sk:
                    c += 1
                if ra['mk_raw'] != rk['mk_raw']:
                    ndiff += 1
            rows.append(dict(
                cipher=cipher, attack=attack, num_str=ns, arm=arm,
                paired_seeds=len(seeds),
                arm_unique=sum(1 for s in seeds if success(cell[(arm, s)])),
                kernel_unique=sum(1 for s in seeds if success(cell[('C-kernel', s)])),
                kernel_only=b, arm_only=c,
                mcnemar_p='%.4g' % mcnemar(b, c), seeds_Nmk_differ=ndiff))

    if not rows:
        sys.exit('no cells with a C-kernel arm to compare against')

    print('[runs] %s  (%d cells)' % (runs, len(rows)))
    if a.out:
        out = Path(a.out)
        if not out.is_absolute():
            out = RESULTS / out
        # lineterminator='\n' — see the note in analyze_comparison.py.
        with out.open('w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator='\n')
            w.writeheader()
            w.writerows(rows)
        print('[wrote] %s' % out)

    print()
    print('%-9s %-5s %3s %-12s %5s %5s %5s %5s %5s %9s %6s'
          % ('cipher', 'atk', 'ns', 'arm', 'pairs', 'armU', 'kerU',
             'kOnly', 'aOnly', 'McNemarP', 'Ndiff'))
    for r in rows:
        print('%-9s %-5s %3d %-12s %5d %5d %5d %5d %5d %9s %6d'
              % (r['cipher'], 'rand' if 'random' in r['attack'] else 'byte',
                 r['num_str'], r['arm'], r['paired_seeds'], r['arm_unique'],
                 r['kernel_unique'], r['kernel_only'], r['arm_only'],
                 r['mcnemar_p'], r['seeds_Nmk_differ']))
    return 0


if __name__ == '__main__':
    sys.exit(main())

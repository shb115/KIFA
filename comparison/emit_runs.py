#!/usr/bin/env python3
"""Turn cells.csv + separation.csv into one annotated JSON summary.

`Results/runs_structured.json` is the human-readable rendering of the sweep:
one object per cell, with the caveats that apply to it spelled out in a
`flags` string rather than left for the reader to infer from column values.
It is what the paper's prose was written against.

Usage
-----
    python3 emit_runs.py
    python3 emit_runs.py --cells cells_rerun.csv --out runs_structured_rerun.json
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / 'Results'

ATTACK = {
    ('BAKSHEESH', '8round_attack_kifa_byte_fault'):
        'BAKSHEESH 8R KIFA byte fault (fixed position)',
    ('BAKSHEESH', '8round_attack_kifa_random_position_byte_fault'):
        'BAKSHEESH 8R KIFA byte fault (random position)',
    ('GIFT128', '8round_attack_kifa_byte_fault'):
        'GIFT-128 8R KIFA byte fault',
}
ARM = {
    'A-DiFA': 'A (DiFA, ACNS 2023)',
    'B-DIFA-Rent': 'B (DIFA-Rent, ePrint 2025/2053)',
    'C-kernel': 'C (kernel miner)',
    'B-prev': 'ctrl B-prev (arm B as built in an earlier version of this artifact: Stage 2 = arm A)',
    'ctrl-S2m10': 'ctrl kernel minus 10 Stage-2 vectors',
    'ctrl-S2m20': 'ctrl kernel minus 20 Stage-2 vectors',
    'ctrl-S2m40': 'ctrl kernel minus 40 Stage-2 vectors',
}
ORDER = ['C-kernel', 'A-DiFA', 'B-DIFA-Rent', 'B-prev',
         'ctrl-S2m10', 'ctrl-S2m20', 'ctrl-S2m40']


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--cells', default='cells.csv')
    ap.add_argument('--separation', default='separation.csv')
    ap.add_argument('--out', default='runs_structured.json')
    a = ap.parse_args()

    def under(name):
        p = Path(name)
        return p if (p.is_absolute() or p.exists()) else RESULTS / p

    cells, sep_path, out = under(a.cells), under(a.separation), under(a.out)
    if not cells.exists():
        sys.exit('no such cells CSV: %s\nrun analyze_comparison.py --out %s first'
                 % (cells, a.cells))

    sep = {}
    if sep_path.exists():
        with sep_path.open(encoding='utf-8') as f:
            for r in csv.DictReader(f):
                sep[(r['cipher'], r['attack'], int(r['num_str']), r['arm'])] = r

    with cells.open(encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    rows.sort(key=lambda r: (r['cipher'], r['attack'], int(r['num_str']),
                             ORDER.index(r['arm']) if r['arm'] in ORDER else 99))

    out_rows = []
    for r in rows:
        k = (r['cipher'], r['attack'], int(r['num_str']), r['arm'])
        flags = []
        for col, label in (('timeouts', 'TIMEOUT'), ('truncated', 'TRUNCATED'),
                           ('capped', 'CAPPED'), ('false_unique', 'FALSE_UNIQUE')):
            if int(r[col]):
                flags.append('%s x%s' % (label, r[col]))
        if int(r['declined_by_budget']):
            flags.append('declined-by-artifact-budget %s/%s'
                         % (r['declined_by_budget'], r['seeds']))
        if r['audit'] != 'none':
            flags.append('audit=' + r['audit'])

        sd = r['seeds_differing_from_kernel']
        below = (int(r['unique_recovery']) == 0
                 and int(r['declined_by_budget']) == int(r['seeds']))
        if below:
            flags.append(
                'below the transition: every seed declined in this arm AND in the '
                'kernel, so the cell separates nothing; the two arms do differ in '
                'how far they got - median Stage-1 keyspace %s here' % r['median_N_mk'])
            sd = ''
        if sd:
            nd, tot = sd.split('/')
            flags.append(
                'final N_mk IDENTICAL to the kernel on all %s paired seeds' % tot
                if nd == '0' else
                'final N_mk differs from the kernel on %s of %s paired seeds' % (nd, tot))
        s = sep.get(k)
        if s and (int(s['kernel_only']) or int(s['arm_only'])):
            flags.append('paired vs kernel: kernel-only %s, arm-only %s, McNemar p=%s'
                         % (s['kernel_only'], s['arm_only'], s['mcnemar_p']))

        out_rows.append(dict(
            attack=ATTACK[(r['cipher'], r['attack'])],
            arm=ARM[r['arm']],
            numStr=int(r['num_str']),
            uniqueRecovered=int(r['unique_recovery']),
            seeds=int(r['seeds']),
            medianNmk=r['median_N_mk'],
            meanNmkLog2=r.get('mean_N_mk_log2', ''),
            maxTimeSec=float(r['max_wall_sec']),
            flags='; '.join(flags) if flags else 'clean'))

    with out.open('w', newline='\n', encoding='utf-8') as f:
        f.write(json.dumps(out_rows, indent=1))
        f.write('\n')
    print('[wrote] %s  (%d cells)' % (out, len(out_rows)))
    return 0


if __name__ == '__main__':
    sys.exit(main())

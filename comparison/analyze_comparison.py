#!/usr/bin/env python3
"""Roll the per-run comparison CSV into a cell-level summary, and print Table 4.

A "cell" is one (cipher, attack, NumStr, arm) with its 30 seeds.

Two definitions here are worth reading before quoting any number:

`unique_recovery`
    Counts a run only if N_mk == 1 AND the real master key is the survivor.
    A run with N_mk == 1 whose real key was filtered out is a *failure*, and
    is counted separately as `false_unique`.  (Both shipped sweeps have
    false_unique == 0 everywhere; the column exists so that a rerun which
    does not can be spotted.)

`declined_by_budget`
    The run hit one of the ARTIFACT'S OWN search-budget cutoffs and honestly
    reported a non-unique lower bound instead of enumerating:

        GIFT-128    "mk_keyspace > 2^22 ...: skipping enumeration"
        BAKSHEESH   SEARCH_CAP = 10^7 -> "... not converged ..."

    Both cutoffs live in the shipped attack sources, and `gate.sh` proves the
    arm trees differ from those sources only in the two `#define` lines, so
    the cutoff applies identically to every arm.  A declined run is a
    legitimate non-unique outcome, not a truncation and not a wall-clock
    timeout (paper Table 4 and `--table4` count it in the Timeout column), but
    it is the mechanism by which the arms separate, so it is reported.

Deciding `declined_by_budget`, and the real-key verdict for the minority of
runs whose CSV row does not carry one, needs the per-run log.  The shipped
`Results/per_run_logs.tar.gz` (91 KB, all 2520 logs) is read directly, so
this script reproduces the shipped `cells.csv` with nothing unpacked.  After
your own sweep the logs are in `_logs/`, which is preferred when present.

Usage
-----
    python3 analyze_comparison.py                 # shipped runs.csv -> stdout
    python3 analyze_comparison.py --table4        # just paper Table 4 (--table3: same)
    python3 analyze_comparison.py --runs runs_rerun.csv --out cells_rerun.csv
"""
from __future__ import annotations

import argparse
import collections
import csv
import math
import re
import statistics
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / 'Results'
LOGS = HERE / '_logs'
TARBALL = RESULTS / 'per_run_logs.tar.gz'

DECLINE_RE = re.compile(r'not converged|skipping enumeration')
MKIN_MK = re.compile(r'^mk (not )?in mk_keyspace$', re.M)
MKIN_R2 = re.compile(r'^mk (not )?in r2_keyspace$', re.M)
MKIN_R1 = re.compile(r'^mk (not )?in r1_keyspace$', re.M)

# (Stage-1 rows, Stage-2 rows) each arm must load.  A mismatch means the tree
# was built against the wrong property files, and shows up in the audit column.
EXPECT = {
    ('A-DiFA', 'BAKSHEESH', 'byte'): (0, 124),
    ('A-DiFA', 'BAKSHEESH', 'rand'): (0, 96),
    ('A-DiFA', 'GIFT128', 'byte'): (36, 124),
    ('B-DIFA-Rent', 'BAKSHEESH', 'byte'): (32, 126),
    ('B-DIFA-Rent', 'BAKSHEESH', 'rand'): (32, 112),
    ('B-DIFA-Rent', 'GIFT128', 'byte'): (36, 124),
    ('C-kernel', 'BAKSHEESH', 'byte'): (32, 126),
    ('C-kernel', 'BAKSHEESH', 'rand'): (32, 112),
    ('C-kernel', 'GIFT128', 'byte'): (38, 124),
    ('B-prev', 'BAKSHEESH', 'byte'): (32, 124),
    ('B-prev', 'BAKSHEESH', 'rand'): (32, 96),
    ('B-prev', 'GIFT128', 'byte'): (36, 124),
}
for _k in (10, 20, 40):
    EXPECT[('ctrl-S2m%d' % _k, 'BAKSHEESH', 'byte')] = (32, 126 - _k)
    EXPECT[('ctrl-S2m%d' % _k, 'BAKSHEESH', 'rand')] = (32, 112 - _k)
    EXPECT[('ctrl-S2m%d' % _k, 'GIFT128', 'byte')] = (38, 124 - _k)

PDIR = {'A-DiFA': 'armA_property', 'B-DIFA-Rent': 'armB_property',
        'C-kernel': 'armC_property', 'B-prev': 'armBprev_property',
        'ctrl-S2m10': 'ctrl10_property', 'ctrl-S2m20': 'ctrl20_property',
        'ctrl-S2m40': 'ctrl40_property'}

COLUMNS = ['cipher', 'attack', 'num_str', 'arm', 'seeds',
           'unique_recovery', 'false_unique', 'median_N_mk', 'mean_N_mk_log2',
           'real_key_survived', 'declined_by_budget',
           'max_wall_sec', 'median_wall_sec', 'timeouts', 'truncated',
           'capped', 'nonOK', 'seeds_differing_from_kernel',
           'stage1_props', 'stage2_props', 'audit']


class LogStore:
    """Per-run attack logs, from `_logs/` if it exists, else from the tarball."""

    def __init__(self) -> None:
        self._mem = None
        self._source = 'none'
        if LOGS.is_dir():
            self._source = str(LOGS.relative_to(HERE))
        elif TARBALL.exists():
            self._mem = {}
            with tarfile.open(TARBALL, 'r:gz') as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    fh = tf.extractfile(m)
                    if fh is None:
                        continue
                    # keys look like '<arm>/<cipher>/<attack>_nN_sM.log'
                    key = m.name.split('_logs/', 1)[-1].lstrip('./')
                    self._mem[key] = fh.read().decode('utf-8', 'replace')
            self._source = str(TARBALL.relative_to(HERE)) + ' (%d logs)' % len(self._mem)

    @property
    def source(self) -> str:
        return self._source

    def get(self, r) -> str:
        key = '%s/%s/%s_n%s_s%s.log' % (r['arm'], r['cipher'], r['attack'],
                                        r['num_str'], r['seed'])
        if self._mem is not None:
            return self._mem.get(key, '')
        try:
            return (LOGS / key).read_text(encoding='utf-8', errors='replace')
        except OSError:
            return ''


def nmk(r):
    v = r['mk_raw']
    if v.isdigit():
        return float(v)
    if '2^64' in v:
        return float(2 ** 64)
    return float('nan')


def clean(r):
    """A run whose N_mk is a real count: finished, not truncated, not capped."""
    return r['status'] == 'OK' and not r['trunc'] and not r['cap_flag']


def real_ok(r, store):
    """Did the real master key survive as deep as the binary actually went?

    GIFT-128 prints an explicit Stage-2 verdict when it enumerates.  BAKSHEESH
    prints 'mk in mk_keyspace' only on the converged path; when the artifact's
    own SEARCH_CAP declines the merge, the deepest verdict it printed is the r2
    (or r1) one, and that is what we read.  A declined run can never be a
    unique recovery anyway, since its reported N_mk is > 1.
    """
    if r['cipher'] == 'GIFT128' and r['s2_real']:
        return r['s2_real'] == 'PASS'
    if r['mk_correct']:
        return r['mk_correct'] == 'yes'
    t = r.setdefault('_log', store.get(r))
    for rx in (MKIN_MK, MKIN_R2, MKIN_R1):
        m = rx.search(t)
        if m:
            return m.group(1) is None
    return False


def declined(r, store):
    return bool(DECLINE_RE.search(r.setdefault('_log', store.get(r))))


def load(path: Path):
    if not path.exists():
        sys.exit('no such runs CSV: %s' % path)
    with path.open(encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit('empty runs CSV: %s' % path)
    return {(r['arm'], r['cipher'], r['attack'], int(r['num_str']), int(r['seed'])): r
            for r in rows}


def summarise(d, store):
    cells = collections.defaultdict(list)
    for r in d.values():
        r['_declined'] = declined(r, store)
        cells[(r['cipher'], r['attack'], int(r['num_str']), r['arm'])].append(r)

    # for each cell, how many seeds ended at a different N_mk than the kernel
    same = {}
    for k, rs in cells.items():
        cipher, attack, ns, arm = k
        ck = cells.get((cipher, attack, ns, 'C-kernel'))
        if not ck or arm == 'C-kernel':
            same[k] = ''
            continue
        ref = {int(r['seed']): r['mk_raw'] for r in ck}
        shared = [r for r in rs if int(r['seed']) in ref]
        diff = sum(1 for r in shared if r['mk_raw'] != ref[int(r['seed'])])
        same[k] = '%d/%d' % (diff, len(shared))

    out = []
    for k in sorted(cells, key=lambda k: (k[0], k[1], k[2], k[3])):
        rs = cells[k]
        cipher, attack, ns, arm = k
        tag = 'rand' if 'random_position' in attack else 'byte'
        uniq = sum(1 for r in rs if clean(r) and nmk(r) == 1.0 and real_ok(r, store))
        falseu = sum(1 for r in rs if clean(r) and nmk(r) == 1.0 and not real_ok(r, store))
        good = sorted(v for v in (nmk(r) for r in rs) if v == v)
        med = statistics.median(good) if good else float('nan')
        # The paper's "Mean N_mk" column: arithmetic mean of N_mk over the
        # seeds, then log2.  Reported in log2 because it spans 2^0..2^30.
        mean = (sum(good) / len(good)) if good else float('nan')
        surv = sum(1 for r in rs if clean(r) and real_ok(r, store))
        dec = sum(1 for r in rs if r['_declined'])
        walls = [float(r['wall_sec']) for r in rs]
        s1 = sorted({r['stage1_n'] for r in rs if r['stage1_n']})
        s2 = sorted({r['stage2_n'] for r in rs if r['stage2_n']})

        audit = []
        want = EXPECT.get((arm, cipher, tag))
        if want:
            if s1 and [int(x) for x in s1] != [want[0]]:
                audit.append('S1COUNT')
            if s2 and [int(x) for x in s2] != [want[1]]:
                audit.append('S2COUNT')
        if arm in PDIR and not all(PDIR[arm] in r['stage1_path']
                                   for r in rs if r['stage1_path']):
            audit.append('PATH')
        caps = sorted({r['cap_flag'] for r in rs if r['cap_flag']})
        if caps:
            audit.append('+'.join(caps))
        if len(rs) != 30:
            audit.append('SEEDS=%d' % len(rs))

        lab = ('%d' % med) if (med == med and med < 1e15 and med == int(med)) \
            else ('%.4g' % med if med == med else '?')
        out.append([cipher, attack, ns, arm, len(rs), uniq, falseu, lab,
                    ('%.2f' % math.log2(mean)) if (mean == mean and mean > 0) else '',
                    surv, dec,
                    '%.1f' % max(walls), '%.1f' % statistics.median(walls),
                    sum(1 for r in rs if r['status'] == 'TIMEOUT'),
                    sum(1 for r in rs if r['trunc']),
                    sum(1 for r in rs if r['cap_flag']),
                    sum(1 for r in rs if r['status'] != 'OK'),
                    same[k], ','.join(s1), ','.join(s2),
                    ';'.join(audit) if audit else 'none'])
    return out


def print_table4(rows) -> None:
    """Paper Table 4: GIFT-128 8-round byte attack under each miner's properties."""
    idx = {c: i for i, c in enumerate(COLUMNS)}
    cells = {(int(r[idx['num_str']]), r[idx['arm']]): r for r in rows
             if r[idx['cipher']] == 'GIFT128'}
    ns_all = sorted({k[0] for k in cells})
    print()
    print('Paper Table 4 -- KIFA 8-round byte attack on GIFT-128 under each miner')
    print('%-6s %-10s   %-16s   %-16s' % ('', '#Faults', 'DiFA (36 props)', 'KIFA (38 props)'))
    print('%-6s %-10s   %-7s %-8s   %-7s %-8s' %
          ('NumStr', '(CCP)', 'Nmk=1', 'Timeout', 'Nmk=1', 'Timeout'))
    print('-' * 62)
    for ns in ns_all:
        a = cells.get((ns, 'A-DiFA'))
        c = cells.get((ns, 'C-kernel'))
        if not (a and c):
            continue

        # Timeout: the Stage-1 candidate space exceeded 2^22, the Stage-2
        # budget of the simulation, so Stage 2 was not run (declined_by_budget).
        # Every trial either leaves a single candidate or times out.
        def fmt(r):
            return ('%s/%s' % (r[idx['unique_recovery']], r[idx['seeds']]),
                    '%s/%s' % (r[idx['declined_by_budget']], r[idx['seeds']]))
        au, am = fmt(a)
        cu, cm = fmt(c)
        # 1,567 faults per byte fault structure: the coupon-collector count
        # |C| * H_{|C|-1} of paper Section 2.4 with |C| = 256
        print('%-6d %-10s   %-7s %-8s   %-7s %-8s'
              % (ns, '{:,}'.format(1567 * ns), au, am, cu, cm))
    b = [r for r in rows if r[idx['cipher']] == 'GIFT128'
         and r[idx['arm']] == 'B-DIFA-Rent']
    if b:
        agree = all(cells[(int(r[idx['num_str']]), 'A-DiFA')][idx['unique_recovery']]
                    == r[idx['unique_recovery']] for r in b
                    if (int(r[idx['num_str']]), 'A-DiFA') in cells)
        print('-' * 62)
        print('arm B (DIFA-Rent) matches arm A on every NumStr: %s'
              % ('yes' if agree else 'NO -- investigate'))
        print('  GIFT-128\'s S-box is LS-free, so DIFA-Rent\'s one-round extension')
        print('  has nothing to extend and returns exactly DiFA\'s 36 properties.')


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--runs', default='runs.csv',
                    help='per-run CSV under Results/ (default: runs.csv)')
    ap.add_argument('--out', default=None,
                    help='cell CSV to write under Results/ (default: none, stdout only)')
    # --table3 is kept as an alias: the miner comparison was Table 3 in an earlier
    # version of the paper.
    ap.add_argument('--table4', '--table3', dest='table4', action='store_true',
                    help='print paper Table 4 instead of the full cell table '
                         '(--table3 is an alias)')
    a = ap.parse_args()

    runs = Path(a.runs)
    if not runs.is_absolute() and not runs.exists():
        runs = RESULTS / runs
    store = LogStore()
    rows = summarise(load(runs), store)

    print('[runs] %s' % runs)
    print('[logs] %s' % store.source)
    if store.source == 'none':
        print('[warn] no per-run logs found; declined_by_budget will read 0 '
              'and some real-key verdicts may be wrong')

    if a.out:
        out = Path(a.out)
        if not out.is_absolute():
            out = RESULTS / out
        # lineterminator='\n': the csv module defaults to CRLF, but .gitattributes
        # stores every .csv with LF, so the default would make a rerun differ from
        # the shipped file on every line while the data is identical.
        with out.open('w', newline='', encoding='utf-8') as f:
            w = csv.writer(f, lineterminator='\n')
            w.writerow(COLUMNS)
            w.writerows(rows)
        print('[wrote] %s  (%d cells)' % (out, len(rows)))

    if a.table4:
        print_table4(rows)
    else:
        print()
        print(','.join(COLUMNS))
        for r in rows:
            print(','.join(str(x) for x in r))
    return 0


if __name__ == '__main__':
    sys.exit(main())

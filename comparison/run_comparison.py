#!/usr/bin/env python3
"""Run the built arm trees over a (arm x cipher x attack x NumStr x seed) grid.

Every arm sees the SAME seeds, so every comparison downstream is paired: for a
given (attack, NumStr, seed) the master key and the fault structures are
identical across arms and only the mined property set differs.  That is what
lets `separation.py` use a paired test instead of two independent proportions.

Differences from `scripts/run_attack_evaluation.py`, which drives the
single-arm paper tables:

  * the child's stdout goes STRAIGHT to its per-run log file, so a run killed
    on timeout still leaves on disk the phase it reached.
  * one global worker pool over an explicit job list, longest-expected-first,
    so no arm is starved behind another.
  * resumable: a (arm, cipher, attack, num_str, seed) already in the output
    CSV with status OK, or TIMEOUT after at least the current --timeout, is
    skipped, so an interrupted sweep is restarted by rerunning the same
    command.  A run recorded as NO_BINARY, ERROR, PARSE_FAIL, EXIT<n> or a
    shorter TIMEOUT is run again, and its old row is removed first.

Usage
-----
    python3 build_arm_trees.py                    # first: build the trees
    bash gate.sh                                  # then: compile + check them

    python3 run_comparison.py --grid smoke        # ~1 minute, 8 runs
    python3 run_comparison.py --grid table4       # paper Table 4, see README (table3: same grid)
    python3 run_comparison.py --grid full         # the full 2520-run sweep

Output CSV defaults to `Results/runs_rerun.csv` so that a rerun never silently
overwrites the shipped `Results/runs.csv`.  Point `--out` at whatever you like.
"""
from __future__ import annotations

import argparse
import csv
import math
import os
import re
import subprocess
import sys
import time
from multiprocessing import Pool
from pathlib import Path

# os.path.abspath, not Path.resolve(): on Windows resolve() expands a subst drive or
# an 8.3 short root back to the long physical path (see README.md "Dependencies").
HERE = Path(os.path.abspath(__file__)).parent
TREES = HERE / '_trees'
LOGS = HERE / '_logs'
RESULTS = HERE / 'Results'

BB = '8round_attack_kifa_byte_fault'
BR = '8round_attack_kifa_random_position_byte_fault'

EXE = {
    ('BAKSHEESH', BB): 'BAKSHEESH_8round_attack_kifa_byte_fault',
    ('BAKSHEESH', BR): 'BAKSHEESH_8round_attack_kifa_random_position_byte_fault',
    ('GIFT128', BB): 'GIFT128_8round_attack_kifa_byte_fault',
}

# --------------------------------------------------------------------------
# grids
# --------------------------------------------------------------------------
# `full` is exactly the grid behind the shipped Results/runs.csv (2520 runs).
#
# Note two deliberate absences, both of which are findings rather than gaps:
#   * arm A-DiFA does not appear on BAKSHEESH.  Its Stage-1 set is EMPTY at
#     7 rounds under a byte fault, so the 8-round attack cannot be built from
#     it at all.  Results/evidence/ARM-A_emptyStage1_*.log shows the binary
#     loading 0 Stage-1 properties and admitting every key candidate.
#   * BAKSHEESH NumStr = 3 is absent.  At three structures the Stage-2 search
#     does not converge within a practical time budget, in every arm.
GRIDS = {
    'full': dict(
        gift_arms=['C-kernel', 'A-DiFA', 'B-DIFA-Rent'],
        gift_ns=[3, 4, 5, 6, 7, 8, 9, 10],
        bak_arms=['C-kernel', 'B-DIFA-Rent', 'B-prev',
                  'ctrl-S2m10', 'ctrl-S2m20', 'ctrl-S2m40'],
        bak_ns=[4, 5, 6, 7, 8],
        seeds=list(range(1, 31)),
        note='the full sweep behind Results/runs.csv (2520 runs)'),
    # Paper Table 4: GIFT-128, three arms, NumStr 4..7, 30 seeds  (360 runs).
    'table4': dict(
        gift_arms=['C-kernel', 'A-DiFA', 'B-DIFA-Rent'],
        gift_ns=[4, 5, 6, 7],
        bak_arms=[], bak_ns=[],
        seeds=list(range(1, 31)),
        note='paper Table 4 (GIFT-128 miner comparison), 360 runs'),
    # BAKSHEESH arm comparison, both attacks  (1800 runs).  Not a paper table:
    # it backs the Section 4.4 statement that DIFA-Rent's set gives the same
    # attack result as the kernel's (see README.md).
    'baksheesh': dict(
        gift_arms=[], gift_ns=[],
        bak_arms=['C-kernel', 'B-DIFA-Rent', 'B-prev',
                  'ctrl-S2m10', 'ctrl-S2m20', 'ctrl-S2m40'],
        bak_ns=[4, 5, 6, 7, 8],
        seeds=list(range(1, 31)),
        note='BAKSHEESH arms, both attacks, 1800 runs'),
    # A cheap end-to-end check that the harness works from this directory.
    'smoke': dict(
        gift_arms=[], gift_ns=[],
        bak_arms=['C-kernel', 'B-DIFA-Rent'],
        bak_ns=[8],
        seeds=[1, 2],
        note='smoke test: 8 BAKSHEESH runs at NumStr=8, ~1 minute'),
}
# `table3` is kept as an alias of `table4`: the miner comparison was Table 3 in an
# earlier version of the paper.
GRIDS['table3'] = GRIDS['table4']

CSV_FIELDS = ['arm', 'cipher', 'attack', 'num_str', 'seed', 'mk_raw', 'mk_log2',
              'time_sec', 'wall_sec', 'status', 'mk_correct', 'trunc', 's2_real',
              'cap_flag', 'stage1_path', 'stage1_n', 'stage2_path', 'stage2_n',
              'source_csv']

MK_RE = re.compile(r'mk_keyspace length:\s*(.+)')
STAGE2_RE = re.compile(r'Stage 2 surviving mk:\s*(\d+)')
S2REAL_RE = re.compile(r'Stage 2 surviving mk:\s*\d+\s*\(real mk (PASS|FAIL)\)')
LOG2_RE = re.compile(r'~\s*2\^([\d.]+)')
LEAD_RE = re.compile(r'(\d+)')
TIME_RE = re.compile(r'Time:\s*([\d.]+)\s*s', re.M)
MKIN_RE = re.compile(r'^mk (not )?in mk_keyspace\s*$', re.M)
TRUNC_RE = re.compile(r'^TRUNCATED: (.+)$', re.M)
S1_RE = re.compile(r'^(?:Stage1_n34|Props \(6R, Stage 1\)): (\S+) \((\d+) props\)', re.M)
S2_RE = re.compile(r'^(?:Stage2_n33|Props \(5R, Stage 2\)): (\S+) \((\d+) props\)', re.M)
GRP_RE = re.compile(r'^  group \d+: (\d+) survivors', re.M)
TRI_RE = re.compile(r'^joint \(g1, g3, g7\) triples: (\d+)', re.M)
R1_RE = re.compile(r'^r1_keyspace length:(.*)$', re.M)

CAP = 65536      # MAX_CAND in the attack sources


def parse_mk(text):
    s2 = STAGE2_RE.search(text)
    if s2:
        n = int(s2.group(1))
        return (str(n), math.log2(n) if n >= 1 else 0.0)
    m = MK_RE.search(text)
    if not m:
        return ('?', None)
    val = m.group(1).split('\n')[0].strip()
    if '> 2^64' in val or 'OVERFLOW' in val:
        return (val, 64.5)
    m2 = LOG2_RE.match(val)
    if m2:
        return (val, float(m2.group(1)))
    m3 = LEAD_RE.match(val)
    if m3:
        n = int(m3.group(1))
        return (val, math.log2(n) if n >= 1 else 0.0)
    return (val, None)


def cap_flags(cipher, text):
    """Did any candidate set reach MAX_CAND, i.e. was the run's count a floor?"""
    f = []
    if cipher == 'GIFT128':
        if any(int(x) >= CAP for x in GRP_RE.findall(text)):
            f.append('CAP_SURV')
        mt = TRI_RE.search(text)
        if mt and int(mt.group(1)) >= CAP:
            f.append('CAP_TRIPLES')
    else:
        m = R1_RE.search(text)
        if m and any(int(x) >= CAP for x in m.group(1).split()):
            f.append('CAP_R1')
    return '+'.join(f)


def find_exe(bin_dir: Path, stem: str) -> Path:
    """The built binary; tolerate a .exe suffix so this runs on Windows too."""
    for cand in (bin_dir / stem, bin_dir / (stem + '.exe')):
        if cand.exists():
            return cand
    return bin_dir / stem


def run_task(task):
    arm, cipher, attack, num_str, seed, timeout, tag, trees = task
    bin_dir = Path(trees) / arm / cipher / attack
    exe = find_exe(bin_dir, EXE[(cipher, attack)])
    log = LOGS / arm / cipher / ('%s_n%d_s%d.log' % (attack, num_str, seed))
    log.parent.mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    status = 'OK'
    if not exe.exists():
        log.write_text('NO_BINARY: %s\nrun `bash gate.sh` (or `make -C %s`) first\n'
                       % (exe.name, bin_dir), encoding='utf-8')
        status = 'NO_BINARY'
    else:
        with open(log, 'w', encoding='utf-8') as fh:
            p = None
            try:
                p = subprocess.Popen([str(exe), str(num_str), str(seed)],
                                     cwd=str(bin_dir), stdout=fh,
                                     stderr=subprocess.STDOUT)
                rc = p.wait(timeout=timeout)
                if rc != 0:
                    status = 'EXIT%d' % rc
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                status = 'TIMEOUT'
            except OSError as e:
                fh.write('ERROR: %s\n' % e)
                status = 'ERROR'
    wall = time.time() - t0

    text = log.read_text(encoding='utf-8', errors='replace')
    mk_raw, mk_log2 = parse_mk(text)
    if status in ('TIMEOUT', 'NO_BINARY', 'ERROR'):
        mk_raw, mk_log2 = status, None
    mt = TRUNC_RE.search(text)
    mi = MKIN_RE.search(text)
    ms = S2REAL_RE.search(text)
    tm = TIME_RE.search(text)
    if status == 'OK' and mk_raw == '?':
        status = 'PARSE_FAIL'
    m1, m2 = S1_RE.search(text), S2_RE.search(text)
    return dict(
        arm=arm, cipher=cipher, attack=attack, num_str=num_str, seed=seed,
        mk_raw=mk_raw, mk_log2=('' if mk_log2 is None else mk_log2),
        time_sec='%.4f' % (float(tm.group(1)) if tm else wall),
        wall_sec='%.4f' % wall, status=status,
        mk_correct=('' if not mi else ('no' if mi.group(1) else 'yes')),
        trunc=(mt.group(1).strip() if mt else ''),
        s2_real=(ms.group(1) if ms else ''),
        cap_flag=cap_flags(cipher, text),
        stage1_path=(m1.group(1) if m1 else ''), stage1_n=(m1.group(2) if m1 else ''),
        stage2_path=(m2.group(1) if m2 else ''), stage2_n=(m2.group(2) if m2 else ''),
        source_csv=tag)


def build_jobs(grid, arms_filter, ns_filter, seeds_filter, cipher_filter, attack_filter):
    seeds = seeds_filter if seeds_filter else grid['seeds']
    jobs = []
    for ns in grid['gift_ns']:
        for arm in grid['gift_arms']:
            for s in seeds:
                jobs.append((arm, 'GIFT128', BB, ns, s))
    for ns in grid['bak_ns']:
        for arm in grid['bak_arms']:
            for s in seeds:
                jobs.append((arm, 'BAKSHEESH', BR, ns, s))
                jobs.append((arm, 'BAKSHEESH', BB, ns, s))
    if cipher_filter:
        jobs = [j for j in jobs if j[1] == cipher_filter]
    if attack_filter:
        jobs = [j for j in jobs if j[2] == attack_filter]
    if arms_filter:
        jobs = [j for j in jobs if j[0] in arms_filter]
    if ns_filter:
        jobs = [j for j in jobs if j[3] in ns_filter]
    # low NumStr is the slowest, so start it first and let the pool drain evenly
    jobs.sort(key=lambda j: (j[3], j[1] != 'GIFT128'))
    return jobs


def row_key(r):
    try:
        return (r['arm'], r['cipher'], r['attack'], int(r['num_str']), int(r['seed']))
    except (KeyError, TypeError, ValueError):
        return None


def row_is_done(r, timeout):
    """A recorded run a resume keeps: OK, or a TIMEOUT that already ran for at
    least `timeout` seconds.  NO_BINARY, ERROR, PARSE_FAIL, EXIT<n> and a
    TIMEOUT under a shorter --timeout are run again."""
    if r.get('status') == 'OK':
        return True
    if r.get('status') == 'TIMEOUT':
        try:
            return float(r.get('wall_sec') or r.get('time_sec') or 0.0) >= timeout
        except ValueError:
            return False
    return False


def load_done(path: Path, timeout):
    done = set()
    if path.exists():
        with path.open(newline='', encoding='utf-8') as f:
            for r in csv.DictReader(f):
                k = row_key(r)
                if k is not None and row_is_done(r, timeout):
                    done.add(k)
    return done


def drop_superseded(path: Path, retry, timeout):
    """Rewrite the output CSV without the failed rows of the runs about to be run
    again (analyze_comparison.py would otherwise count a key twice).  Every
    other row is written back unchanged.  Returns the number of rows removed."""
    if not path.exists():
        return 0
    with path.open(newline='', encoding='utf-8') as f:
        rows = list(csv.reader(f))
    if not rows:
        return 0
    header, keep, dropped = rows[0], [rows[0]], 0
    for r in rows[1:]:
        d = dict(zip(header, r))
        if row_key(d) in retry and not row_is_done(d, timeout):
            dropped += 1
            continue
        keep.append(r)
    if dropped:
        tmp = path.with_name(path.name + '.tmp')
        with tmp.open('w', newline='', encoding='utf-8') as f:
            csv.writer(f, lineterminator='\n').writerows(keep)
        os.replace(tmp, path)
    return dropped


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--grid', default='smoke', choices=sorted(GRIDS),
                    help='which grid to run (default: smoke)')
    ap.add_argument('--out', default=None,
                    help='output CSV (default: Results/runs_rerun.csv)')
    ap.add_argument('--jobs', type=int, default=None,
                    help='worker processes (default: all cores)')
    ap.add_argument('--timeout', type=int, default=21600,
                    help='per-run timeout in seconds (default: 21600 = 6 h)')
    ap.add_argument('--only', default=None, help='restrict to one cipher')
    ap.add_argument('--attack', default=None, help='restrict to one attack directory name')
    ap.add_argument('--arms', default=None, help='comma list of arms')
    ap.add_argument('--ns', default=None, help='comma list of NumStr values')
    ap.add_argument('--seeds', default=None, help='comma list of seeds')
    ap.add_argument('--trees', default=None,
                    help='arm-tree root (default: comparison/_trees); must match '
                         'whatever was passed to build_arm_trees.py --out')
    ap.add_argument('--dry', action='store_true', help='print the job plan and exit')
    a = ap.parse_args()

    trees = Path(os.path.abspath(a.trees)) if a.trees else TREES
    grid = GRIDS[a.grid]
    out = Path(a.out) if a.out else RESULTS / 'runs_rerun.csv'
    if not out.is_absolute():
        out = Path(os.path.abspath(out))
    jobs_n = a.jobs or os.cpu_count() or 4

    jobs = build_jobs(
        grid,
        {x.strip() for x in a.arms.split(',')} if a.arms else None,
        {int(x) for x in a.ns.split(',')} if a.ns else None,
        [int(x) for x in a.seeds.split(',')] if a.seeds else None,
        a.only, a.attack)

    done = load_done(out, a.timeout)
    todo = [j for j in jobs if j not in done]
    print('[grid] %s -- %s' % (a.grid, grid['note']))
    print('[trees] %s' % trees)
    print('[plan] %d run(s) to do, %d already in %s, %d worker(s), timeout %ds'
          % (len(todo), len(jobs) - len(todo), out.name, jobs_n, a.timeout), flush=True)
    if a.dry:
        import collections
        for k, v in sorted(collections.Counter(
                (j[1], j[2], j[3]) for j in todo).items()):
            print('   %-9s %-46s n=%-3d  %d runs' % (k[0], k[1], k[2], v))
        return 0
    if not todo:
        print('[done] nothing to do')
        return 0

    out.parent.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    n_drop = drop_superseded(out, set(todo), a.timeout)
    if n_drop:
        print('[retry] %d failed row(s) removed from %s, to be run again'
              % (n_drop, out.name), flush=True)
    tag = out.name
    tasks = [j + (a.timeout, tag, str(trees)) for j in todo]
    write_header = not out.exists()
    t_start = time.time()
    # lineterminator='\n' — see the note in analyze_comparison.py.
    with out.open('a', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction='ignore',
                           lineterminator='\n')
        if write_header:
            w.writeheader()
            f.flush()
        with Pool(jobs_n) as pool:
            for i, row in enumerate(pool.imap_unordered(run_task, tasks), 1):
                w.writerow(row)
                f.flush()
                el = time.time() - t_start
                eta = (len(tasks) - i) * el / max(i, 1)
                print('[%4d/%d] %-12s %-9s %-46s n=%-3d s=%-3d mk=%-12s %8.1fs %-10s %s  eta %.0fs'
                      % (i, len(tasks), row['arm'], row['cipher'], row['attack'],
                         row['num_str'], row['seed'], str(row['mk_raw'])[:12],
                         float(row['wall_sec']), row['status'], row['cap_flag'], eta),
                      flush=True)
    print('[done] %s' % out)
    print('next: python3 analyze_comparison.py --runs %s' % out.name)
    return 0


if __name__ == '__main__':
    sys.exit(main())

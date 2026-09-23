#!/usr/bin/env python3
"""KIFA paper -- runs each attack across (NUM_STR x seed) and records every run.

For every (cipher, attack, num_str, seed) combination, runs the attack
binary, parses the resulting `mk_keyspace length:` line, and appends one
row to `<cipher>/Results/reproduce/attack_evaluation.csv`.

The data the paper quotes lives under `<cipher>/Results/paper/`: in
`attack_evaluation_acns.csv` for BAKSHEESH and GIFT-128 (their
`attack_evaluation.csv` is the earlier baseline), and in
`attack_evaluation.csv` for DEFAULT and GIFT-64.  Those files are read-only --
do not overwrite them; re-running this script writes new measurements under
`<cipher>/Results/reproduce/` so the paper data stays intact.

Resumable (skips rows already present in the reproduce CSV) and parallel.

Usage:
  python scripts/run_attack_evaluation.py --quick                # 5 seeds, 1 num_str/attack
  python scripts/run_attack_evaluation.py                         # default: 30 seeds, full table
  python scripts/run_attack_evaluation.py --seeds 100 --jobs 8    # heavier trial
  python scripts/run_attack_evaluation.py --cipher BAKSHEESH      # restrict to one cipher
  python scripts/run_attack_evaluation.py --attack 8round_attack_kifa_byte_fault
  python scripts/run_attack_evaluation.py --build                 # compile binaries first

CSV schema:
  cipher, attack, num_str, seed, mk_raw, mk_log2, time_sec, status, mk_correct, trunc
where mk_log2 is the log2 of mk_keyspace (64.5 marks a keyspace > 2^64),
mk_correct is yes/no/empty for whether the real master key survived (empty ==
the run did not converge far enough for the binary to report membership), and
trunc is the text of the binary's `TRUNCATED:` line, empty when no candidate
set hit its capacity (only the BAKSHEESH attacks print that line; when it is
set, a missing real key is a capacity artefact, not an attack failure).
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

ROOT = Path(__file__).resolve().parent.parent  # scripts/.. -> artifact root
CIPHERS = ('BAKSHEESH', 'DEFAULT', 'GIFT128', 'GIFT64')

def cipher_csv(cipher: str) -> Path:
    """Per-cipher trial CSV (this script's output goes under reproduce/)."""
    return ROOT / cipher / 'Results' / 'reproduce' / 'attack_evaluation.csv'

# Per-attack NUM_STR values: (cipher, attack-dir, exe-name) -> list of NUM_STR.
# Values were chosen around each attack's paper / reproduce.sh default to
# show the success-rate vs num_str transition.
TRIALS: dict[tuple[str, str, str], list[int]] = {
    # BAKSHEESH — num_str=3 is dropped: at three structures the Stage-1 filter is too
    # weak, so the Stage-2 search does not converge within any practical time
    # (7200 s was not enough for some seeds) and the runs carry no information.
    # Stage-1+2 paper-style attacks blow up at very low num_str
    # because the per-group keyspace can't be filtered (search becomes 2^32+ leaves).
    # Start the trial at num_str=4 to avoid uniform timeouts at num_str=2.
    ('BAKSHEESH', '7round_attack_difa_rent_nibble_fault', 'BAKSHEESH_7round_attack_difa_rent_nibble_fault'): [4, 6, 8, 10, 12, 16],
    ('BAKSHEESH', '8round_attack_kifa_byte_fault',      'BAKSHEESH_8round_attack_kifa_byte_fault'):      [4, 6, 8, 10, 12, 16],
    ('BAKSHEESH', '8round_attack_kifa_random_position_byte_fault', 'BAKSHEESH_8round_attack_kifa_random_position_byte_fault'): [4, 6],
    # DEFAULT (DIFA-Rent baseline + KIFA chained-search variant)
    ('DEFAULT',   '8round_attack_difa_rent_nibble_fault', 'DEFAULT_8round_attack_difa_rent_nibble_fault'):   [4, 6, 8, 10, 12, 16],
    ('DEFAULT',   '8round_attack_kifa_nibble_fault',    'DEFAULT_8round_attack_kifa_nibble_fault'):      [4, 8, 16, 32],
    # GIFT-128 (KIFA 2-RKG)
    ('GIFT128',   '7round_attack_kifa_nibble_fault',    'GIFT128_7round_attack_kifa_nibble_fault'):      [1, 2, 5, 6, 7, 8, 9, 10, 15, 20, 30, 50],
    ('GIFT128',   '8round_attack_kifa_byte_fault',      'GIFT128_8round_attack_kifa_byte_fault'):        [1, 2, 3, 4, 5, 6, 7, 8, 10, 15, 20, 30],
    # GIFT-64 (KIFA 2-RKG)
    ('GIFT64',    '6round_attack_kifa_nibble_fault',    'GIFT64_6round_attack_kifa_nibble_fault'):       [1, 4, 16, 64, 128, 256, 512],
    ('GIFT64',    '7round_attack_kifa_byte_fault',      'GIFT64_7round_attack_kifa_byte_fault'):         [1, 4, 8, 16, 32, 64, 128],
}

CSV_FIELDS = ['cipher', 'attack', 'num_str', 'seed',
              'mk_raw', 'mk_log2', 'time_sec', 'status', 'mk_correct', 'trunc']

# GIFT-64's full key-candidate count is Combine-A (Phase 1) x Combine-B
# (Phase 2 = Stage 3+4).  Run Stage 3+4 so the reported mk_keyspace is the full
# count (the paper reports no GIFT-64 numbers); the count at which the 7R byte
# attack bottoms out (2^32) is set in Combine-B.
# Set GIFT_SKIP_STAGE34=1 to skip it and characterize Phase 1 (Combine-A) alone.
ATTACK_ENV = os.environ.copy()
ATTACK_ENV['GIFT_SKIP_STAGE34'] = '0'

PER_RUN_TIMEOUT = 3600   # seconds (1 hour) — generous for low-NumStr trials that need long Stage 2 search

MK_RE   = re.compile(r'mk_keyspace length:\s*(.+)')
STAGE2_RE = re.compile(r'Stage 2 surviving mk:\s*(\d+)')   # GIFT-128: Stage-2-verified final count
LOG2_RE = re.compile(r'~\s*2\^([\d.]+)')
LEAD_RE = re.compile(r'(\d+)')
TIME_RE = re.compile(r'Time:\s*([\d.]+)\s*s', re.M)
# Whether the real master key survived into the FINAL mk_keyspace.  Every attack
# binary prints exactly one of these lines; the r1_/r2_keyspace lines are earlier
# stages and must not match.
MKIN_RE = re.compile(r'^mk (not )?in mk_keyspace\s*$', re.M)
# Candidate-set truncation: when set, a missing real key is a capacity artefact,
# not an attack failure.
TRUNC_RE = re.compile(r'^TRUNCATED: (.+)$', re.M)


# ---------------------------------------------------------------- parsing
def parse_mk(text: str) -> tuple[str, float | None]:
    """Returns (raw_string, log2_value).  log2=64.5 marks a keyspace > 2^64.

    For GIFT-128, the Stage-2-verified 'Stage 2 surviving mk' count is the true
    final keyspace; prefer it over the pre-verification 'mk_keyspace length'
    (Stage-1 / Combine-A product) when present, matching ns_trial.py.
    """
    s2 = STAGE2_RE.search(text)
    if s2:
        n = int(s2.group(1))
        return (str(n), math.log2(n) if n >= 1 else 0.0)
    m = MK_RE.search(text)
    if not m:
        return ('?', None)
    val = m.group(1).split('\n')[0].strip()

    if '> 2^64' in val or 'OVERFLOW' in val:  # 'OVERFLOW' kept for legacy CSVs
        return (val, 64.5)

    m2 = LOG2_RE.match(val)
    if m2:
        return (val, float(m2.group(1)))

    m3 = LEAD_RE.match(val)
    if m3:
        n = int(m3.group(1))
        return (val, math.log2(n) if n >= 1 else 0.0)

    return (val, None)


def parse_time(text: str) -> float | None:
    m = TIME_RE.search(text)
    return float(m.group(1)) if m else None


def parse_correct(text: str) -> str:
    '''Did the real master key survive into the final candidate set?

    Returns 'yes'/'no', or '' when the binary took a non-converged branch
    (Stage-2 search skipped, or merge cap exceeded) and printed no membership
    line -- in that case success is genuinely unknown, not a failure.
    '''
    m = MKIN_RE.search(text)
    if not m:
        return ''
    return 'no' if m.group(1) else 'yes'


# ------------------------------------------------------------ task runner
def run_task(task: tuple[str, str, str, int, int]) -> tuple:
    cipher, attack, exe, num_str, seed = task
    bin_dir = ROOT / cipher / 'Codes' / 'key_recovery_attack' / attack
    bin_path = bin_dir / exe
    if not bin_path.exists():
        # Windows builds carry a .exe suffix; Linux/macOS binaries have none.
        win = bin_dir / (exe + '.exe')
        if win.exists():
            bin_path = win
        else:
            return (cipher, attack, num_str, seed, 'NO_BINARY', None, 0.0, 'NO_BINARY', '', '')

    cmd = [str(bin_path), str(num_str), str(seed)]
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, cwd=str(bin_dir), env=ATTACK_ENV,
                              capture_output=True, text=True,
                              encoding='utf-8', errors='replace',
                              timeout=PER_RUN_TIMEOUT)
        dt = time.time() - t0
        out = proc.stdout
        mk_raw, mk_log2 = parse_mk(out)
        mk_correct = parse_correct(out)
        mt = TRUNC_RE.search(out)
        trunc = mt.group(1).strip() if mt else ''
        # Prefer the binary's own internal Time: line; fall back to wall-clock.
        time_sec = parse_time(out)
        if time_sec is None:
            time_sec = dt
        status = 'OK' if proc.returncode == 0 else f'EXIT{proc.returncode}'
        if mk_raw == '?':
            status = 'PARSE_FAIL'
        return (cipher, attack, num_str, seed, mk_raw, mk_log2, time_sec, status, mk_correct, trunc)
    except subprocess.TimeoutExpired:
        return (cipher, attack, num_str, seed, 'TIMEOUT', None,
                float(PER_RUN_TIMEOUT), 'TIMEOUT', '', '')
    except Exception as e:
        return (cipher, attack, num_str, seed, f'ERR:{type(e).__name__}',
                None, time.time() - t0, 'ERROR', '', '')


# --------------------------------------------------------------- resume IO
def load_done() -> set[tuple[str, str, int, int]]:
    """Union of already-completed (cipher, attack, num_str, seed) across all per-cipher CSVs."""
    done: set[tuple[str, str, int, int]] = set()
    for cipher in CIPHERS:
        csv_path = cipher_csv(cipher)
        if not csv_path.exists():
            continue
        with csv_path.open() as f:
            for row in csv.DictReader(f):
                try:
                    done.add((row['cipher'], row['attack'],
                              int(row['num_str']), int(row['seed'])))
                except (KeyError, ValueError):
                    continue
    return done


# ---------------------------------------------------------------- driver
def main() -> int:
    ap = argparse.ArgumentParser(formatter_class=argparse.RawDescriptionHelpFormatter,
                                  description=__doc__)
    ap.add_argument('--seeds', type=int, default=30,
                    help='number of seeds per (attack, num_str) cell (default 30)')
    ap.add_argument('--jobs',  type=int, default=4,
                    help='parallel processes (default 4)')
    ap.add_argument('--cipher', type=str, default=None,
                    help='restrict to one cipher (BAKSHEESH/DEFAULT/GIFT128/GIFT64)')
    ap.add_argument('--attack', type=str, default=None,
                    help='restrict to one attack name (e.g. 8round_attack_kifa_byte_fault)')
    ap.add_argument('--quick',  action='store_true',
                    help='5 seeds x largest num_str per attack -- smoke test')
    ap.add_argument('--timeout', type=int, default=PER_RUN_TIMEOUT,
                    help=f'per-run timeout in seconds (default {PER_RUN_TIMEOUT})')
    ap.add_argument('--build',  action='store_true',
                    help='build all binaries via reproduce.sh --no-run first')
    args = ap.parse_args()

    globals()['PER_RUN_TIMEOUT'] = args.timeout

    if args.build:
        print('[build] reproduce.sh --no-run --jobs', args.jobs)
        subprocess.run(['bash', './reproduce.sh', '--no-run', '--jobs', str(args.jobs)],
                       cwd=str(ROOT), check=True)

    done = load_done()
    print(f'[resume] {len(done)} runs already in <cipher>/Results/reproduce/attack_evaluation.csv')

    n_seeds = 5 if args.quick else args.seeds
    seeds = list(range(1, n_seeds + 1))

    tasks = []
    for (cipher, attack, exe), num_str_list in TRIALS.items():
        if args.cipher and cipher != args.cipher:
            continue
        if args.attack and attack != args.attack:
            continue
        sub_values = num_str_list[-1:] if args.quick else num_str_list
        for n in sub_values:
            for s in seeds:
                key = (cipher, attack, n, s)
                if key in done:
                    continue
                tasks.append((cipher, attack, exe, n, s))

    print(f'[plan] {len(tasks)} new runs, {args.jobs} workers, '
          f'per-run timeout {PER_RUN_TIMEOUT}s')
    if not tasks:
        print('[done] all trial rows already present')
        return 0

    # Open per-cipher CSVs (append mode); write header on first creation.
    # Only touch ciphers that actually have new runs, so a filtered invocation
    # (e.g. --cipher BAKSHEESH) does not create empty header-only CSVs for the
    # other ciphers.
    ciphers_with_tasks = {t[0] for t in tasks}
    csv_handles: dict[str, tuple] = {}  # cipher -> (file, writer)
    for cipher in CIPHERS:
        if cipher not in ciphers_with_tasks:
            continue
        csv_path = cipher_csv(cipher)
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        write_header = not csv_path.exists()
        f = csv_path.open('a', newline='')
        w = csv.writer(f)
        if write_header:
            w.writerow(CSV_FIELDS)
            f.flush()
        csv_handles[cipher] = (f, w)

    t_start = time.time()
    try:
        with Pool(args.jobs) as pool:
            for i, row in enumerate(pool.imap_unordered(run_task, tasks), start=1):
                cipher = row[0]
                f, w = csv_handles[cipher]
                w.writerow(row)
                f.flush()
                if i % 10 == 0 or i == len(tasks):
                    elapsed = time.time() - t_start
                    rate = i / max(elapsed, 0.001)
                    eta = (len(tasks) - i) / max(rate, 0.001)
                    log2 = f'{row[5]:.1f}' if row[5] is not None else '?'
                    print(f'[{i:>4}/{len(tasks)}] {row[0]:<9} {row[1]:<22} '
                          f'n={row[2]:<5} s={row[3]:<3} log2(mk)={log2:<5} '
                          f't={row[6]:>6.2f}s  [{row[7]}]   '
                          f'eta {eta:.0f}s')
    finally:
        for f, _ in csv_handles.values():
            f.close()

    print('[done] wrote per-cipher Results/reproduce/attack_evaluation.csv')
    return 0


if __name__ == '__main__':
    sys.exit(main())

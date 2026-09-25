#!/usr/bin/env python3
"""KIFA paper -- runs each attack across (NUM_STR x seed) and records every run.

For every (cipher, attack, num_str, seed) combination, runs the attack
binary, parses the resulting `mk_keyspace length:` line, and appends one
row to `<cipher>/Results/reproduce/attack_evaluation.csv`.

The data the paper quotes lives under `<cipher>/Results/paper/`, in
`attack_evaluation_acns.csv` for all four ciphers.  Each cipher's
`attack_evaluation.csv` there is the earlier baseline: for DEFAULT it holds the
two FP-8 attacks (the `_acns` file the eight FP-9 / FP-10 attacks), for GIFT-64
the 6R nibble attack and an older grid of the 7R byte attack (the `_acns` file
the two 7R byte attacks, chosen and random position, and their two-fault-set
versions).  Those files are
read-only -- do not overwrite them; re-running this script writes new
measurements under `<cipher>/Results/reproduce/` so the paper data stays intact.

Resumable and parallel.  A run already in the reproduce CSV is skipped when its
status is OK or OVER_BUDGET, or TIMEOUT at a time_sec of at least the current
--timeout.  Any other recorded run (NO_BINARY, ERROR, PARSE_FAIL, EXIT<n>, or a
TIMEOUT under a shorter --timeout) is run again, and its old row is removed from
the CSV first, so each (cipher, attack, num_str, seed) keeps one row.

Usage:
  python scripts/run_attack_evaluation.py --quick                # 5 seeds, 1 num_str/attack
  python scripts/run_attack_evaluation.py                         # default: 30 seeds, full table
  python scripts/run_attack_evaluation.py --seeds 100 --jobs 8    # heavier trial
  python scripts/run_attack_evaluation.py --cipher BAKSHEESH      # restrict to one cipher
  python scripts/run_attack_evaluation.py --attack 8round_attack_kifa_byte_fault
  python scripts/run_attack_evaluation.py --attack 7round_attack_kifa_byte_fault_two_sets   # all its num_str2
  python scripts/run_attack_evaluation.py --build                 # compile binaries first

CSV schema:
  cipher, attack, num_str, seed, mk_raw, mk_log2, time_sec, status, mk_correct, trunc
where attack is the attack directory name, followed for the GIFT-64 two-fault-set
attacks by `_ns2_<num_str2>` (the second set's structure count; num_str is the
first set's; see TWO_SET_TRIALS), mk_log2 is the log2 of mk_keyspace (64.5 marks a keyspace > 2^64),
mk_correct is yes/no/empty for whether the real master key survived (empty ==
the run did not converge far enough for the binary to report membership), and
trunc is the text of the binary's `TRUNCATED:` or `OVER_BUDGET:` line, empty
when there is none.  Only the BAKSHEESH attacks print `TRUNCATED:` (a candidate
set hit its capacity; a missing real key is then a capacity artefact, not an
attack failure).  Only the DEFAULT FP-9 / FP-10 simple-key-schedule attacks
print `OVER_BUDGET:` (a Stage-2/3 enumeration budget was exceeded, the reported
keyspace is the smallest exact upper bound the run has, and status is set to
OVER_BUDGET).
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

# scripts/.. -> artifact root.  os.path.abspath, not Path.resolve(): on Windows
# resolve() expands a subst drive or an 8.3 short root back to the long physical
# path, which defeats the MAX_PATH workarounds of README.md "Dependencies".
ROOT = Path(os.path.abspath(__file__)).parent.parent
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
    # DEFAULT FP-9 / FP-10 (KIFA, fault in the last DEFAULT-LAYER).  _simple_ks: every
    # round key = master key (DEFAULT's first preprint), Stages 1-3; without the
    # suffix: the published rotating key schedule, Stage 1 only.
    ('DEFAULT',   '9round_attack_kifa_nibble_fault_simple_ks', 'DEFAULT_9round_attack_kifa_nibble_fault_simple_ks'): [8, 10, 12, 16, 20, 24, 28, 32, 40],
    ('DEFAULT',   '10round_attack_kifa_byte_fault_simple_ks',  'DEFAULT_10round_attack_kifa_byte_fault_simple_ks'):  [3, 4, 5, 6, 8, 10, 12, 16, 18, 20, 24],
    ('DEFAULT',   '9round_attack_kifa_nibble_fault',    'DEFAULT_9round_attack_kifa_nibble_fault'):      [8, 12, 16, 20, 24, 32],
    ('DEFAULT',   '10round_attack_kifa_byte_fault',     'DEFAULT_10round_attack_kifa_byte_fault'):       [6, 8, 12, 16, 20],
    # The same four with a random-position fault (one nibble / byte per structure, drawn
    # uniformly and not used by the attack), as BAKSHEESH's random-position attack.
    ('DEFAULT',   '9round_attack_kifa_random_position_nibble_fault_simple_ks', 'DEFAULT_9round_attack_kifa_random_position_nibble_fault_simple_ks'): [8, 12, 16, 20, 24, 28, 32, 40],
    ('DEFAULT',   '10round_attack_kifa_random_position_byte_fault_simple_ks',  'DEFAULT_10round_attack_kifa_random_position_byte_fault_simple_ks'):  [4, 5, 6, 8, 10, 12],
    ('DEFAULT',   '9round_attack_kifa_random_position_nibble_fault',    'DEFAULT_9round_attack_kifa_random_position_nibble_fault'):      [12, 16, 20, 24],
    ('DEFAULT',   '10round_attack_kifa_random_position_byte_fault',     'DEFAULT_10round_attack_kifa_random_position_byte_fault'):       [8, 12, 16, 20],
    # GIFT-128 (KIFA 2-RKG)
    ('GIFT128',   '7round_attack_kifa_nibble_fault',    'GIFT128_7round_attack_kifa_nibble_fault'):      [1, 2, 5, 6, 7, 8, 9, 10, 15, 20, 30, 50],
    ('GIFT128',   '8round_attack_kifa_byte_fault',      'GIFT128_8round_attack_kifa_byte_fault'):        [1, 2, 3, 4, 5, 6, 7, 8, 10, 15, 20, 30],
    # GIFT-64 (KIFA 2-RKG).  The two 7R byte attacks (byte 0 of X_21, and a random byte of
    # X_21 per structure, drawn uniformly and not used by the attack) share the grid of
    # GIFT64/Results/paper/attack_evaluation_acns.csv; the 6R nibble attack is not re-measured.
    ('GIFT64',    '6round_attack_kifa_nibble_fault',    'GIFT64_6round_attack_kifa_nibble_fault'):       [1, 4, 16, 64, 128, 256, 512],
    ('GIFT64',    '7round_attack_kifa_byte_fault',      'GIFT64_7round_attack_kifa_byte_fault'):         [4, 8, 16, 24, 32, 48, 64],
    ('GIFT64',    '7round_attack_kifa_random_position_byte_fault', 'GIFT64_7round_attack_kifa_random_position_byte_fault'): [4, 8, 16, 24, 32, 48, 64],
}

# Two-fault-set attacks (GIFT-64): the binary takes `num_str num_str2 seed`, the
# structure counts of the first set (X_21) and of the second (X_19).  num_str keeps
# its meaning (the first set's NumStr); the second set's count goes into the CSV's
# `attack` column as a suffix, `<attack-dir>_ns2_<num_str2>`, so the schema and the
# (cipher, attack, num_str, seed) key stay as they are.
# (cipher, attack-dir, exe-name) -> (list of num_str, list of num_str2).
TWO_SET_TRIALS: dict[tuple[str, str, str], tuple[list[int], list[int]]] = {
    ('GIFT64',    '7round_attack_kifa_byte_fault_two_sets', 'GIFT64_7round_attack_kifa_byte_fault_two_sets'): ([64], [4, 8, 16, 32]),
    ('GIFT64',    '7round_attack_kifa_random_position_byte_fault_two_sets', 'GIFT64_7round_attack_kifa_random_position_byte_fault_two_sets'): ([64], [4, 8, 16, 32]),
}
NS2_SUFFIX_RE = re.compile(r'^(?P<dir>.+)_ns2_(?P<ns2>\d+)$')


def two_set_name(attack_dir: str, num_str2: int) -> str:
    """CSV `attack` value of a two-set run."""
    return f'{attack_dir}_ns2_{num_str2}'


def split_attack(attack: str) -> tuple[str, int | None]:
    """CSV `attack` value -> (attack directory, num_str2 or None for a one-set attack)."""
    m = NS2_SUFFIX_RE.match(attack)
    if m and any(m.group('dir') == d for (_, d, _) in TWO_SET_TRIALS):
        return m.group('dir'), int(m.group('ns2'))
    return attack, None

CSV_FIELDS = ['cipher', 'attack', 'num_str', 'seed',
              'mk_raw', 'mk_log2', 'time_sec', 'status', 'mk_correct', 'trunc']

# GIFT-64's full key-candidate count is Combine-A (Phase 1) x Combine-B
# (Phase 2 = Stage 3+4).  Run Stage 3+4 so the reported mk_keyspace is the full
# count, the N_mk of paper Section 4.3 and Tables 1 and 5; the count at which the 7R byte
# attacks bottom out (2^32, all 256 K_24 candidates per group) is set in Combine-B.
# Set GIFT_SKIP_STAGE34=1 to skip it and characterize Phase 1 (Combine-A) alone.
ATTACK_ENV = os.environ.copy()
ATTACK_ENV['GIFT_SKIP_STAGE34'] = '0'

PER_RUN_TIMEOUT = 3600   # seconds (1 hour) — generous for low-NumStr trials that need long Stage 2 search
                         # (the default of --timeout; the value in force travels in each task tuple)

# Statuses of a finished run that a resume keeps.  A TIMEOUT row is kept too when
# its time_sec is at least the current --timeout (see load_done).
DONE_STATUSES = ('OK', 'OVER_BUDGET')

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
# Enumeration budget exceeded (DEFAULT FP-9 / FP-10 simple-schedule attacks): the
# mk_keyspace line then holds an exact upper bound, not the final count.
OVERB_RE = re.compile(r'^OVER_BUDGET: (.+)$', re.M)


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
def run_task(task: tuple[str, str, str, int, int, int]) -> tuple:
    # The timeout travels in the task: a worker started by spawn (Windows, macOS)
    # re-imports this module and would not see a value set in the parent.
    cipher, attack, exe, num_str, seed, timeout = task
    attack_dir, num_str2 = split_attack(attack)
    bin_dir = ROOT / cipher / 'Codes' / 'key_recovery_attack' / attack_dir
    bin_path = bin_dir / exe
    if not bin_path.exists():
        # Windows builds carry a .exe suffix; Linux/macOS binaries have none.
        win = bin_dir / (exe + '.exe')
        if win.exists():
            bin_path = win
        else:
            return (cipher, attack, num_str, seed, 'NO_BINARY', None, 0.0, 'NO_BINARY', '', '')

    cmd = [str(bin_path), str(num_str)]
    if num_str2 is not None:
        cmd.append(str(num_str2))
    cmd.append(str(seed))
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, cwd=str(bin_dir), env=ATTACK_ENV,
                              capture_output=True, text=True,
                              encoding='utf-8', errors='replace',
                              timeout=timeout)
        dt = time.time() - t0
        out = proc.stdout
        mk_raw, mk_log2 = parse_mk(out)
        mk_correct = parse_correct(out)
        mt = TRUNC_RE.search(out)
        trunc = mt.group(1).strip() if mt else ''
        mo = OVERB_RE.search(out)
        if mo:
            trunc = ('OVER_BUDGET: ' + mo.group(1).strip()) if not trunc else trunc
        # Prefer the binary's own internal Time: line; fall back to wall-clock.
        time_sec = parse_time(out)
        if time_sec is None:
            time_sec = dt
        status = 'OK' if proc.returncode == 0 else f'EXIT{proc.returncode}'
        if mk_raw == '?':
            status = 'PARSE_FAIL'
        elif mo and status == 'OK':
            status = 'OVER_BUDGET'
        return (cipher, attack, num_str, seed, mk_raw, mk_log2, time_sec, status, mk_correct, trunc)
    except subprocess.TimeoutExpired:
        return (cipher, attack, num_str, seed, 'TIMEOUT', None,
                float(timeout), 'TIMEOUT', '', '')
    except Exception as e:
        return (cipher, attack, num_str, seed, f'ERR:{type(e).__name__}',
                None, time.time() - t0, 'ERROR', '', '')


# --------------------------------------------------------------- resume IO
def row_is_done(row: dict, timeout: int) -> bool:
    """A recorded run a resume keeps: OK / OVER_BUDGET, or a TIMEOUT that already
    ran for at least `timeout` seconds (so a rerun at the same --timeout would
    only time out again).  NO_BINARY, ERROR, PARSE_FAIL, EXIT<n> and a TIMEOUT
    under a shorter --timeout are run again."""
    status = row.get('status', '')
    if status in DONE_STATUSES:
        return True
    if status == 'TIMEOUT':
        try:
            return float(row.get('time_sec') or 0.0) >= timeout
        except ValueError:
            return False
    return False


def row_key(row: dict) -> tuple[str, str, int, int] | None:
    try:
        return (row['cipher'], row['attack'], int(row['num_str']), int(row['seed']))
    except (KeyError, TypeError, ValueError):
        return None


def load_done(timeout: int) -> set[tuple[str, str, int, int]]:
    """Union of already-completed (cipher, attack, num_str, seed) across all
    per-cipher CSVs; see row_is_done for what counts as completed."""
    done: set[tuple[str, str, int, int]] = set()
    for cipher in CIPHERS:
        csv_path = cipher_csv(cipher)
        if not csv_path.exists():
            continue
        with csv_path.open(newline='', encoding='utf-8') as f:
            for row in csv.DictReader(f):
                key = row_key(row)
                if key is not None and row_is_done(row, timeout):
                    done.add(key)
    return done


def drop_superseded(cipher: str, retry: set[tuple[str, str, int, int]],
                    timeout: int) -> int:
    """Rewrite one per-cipher CSV without the failed rows of the runs about to be
    run again, so each key keeps one row (the analyzer keeps the first of
    duplicate keys).  Every other row is written back unchanged.  Returns the
    number of rows removed."""
    csv_path = cipher_csv(cipher)
    if not csv_path.exists():
        return 0
    with csv_path.open(newline='', encoding='utf-8') as f:
        rows = list(csv.reader(f))
    if not rows:
        return 0
    header, body = rows[0], rows[1:]
    keep = [header]
    dropped = 0
    for r in body:
        d = dict(zip(header, r))
        key = row_key(d)
        if key in retry and not row_is_done(d, timeout):
            dropped += 1
            continue
        keep.append(r)
    if dropped:
        tmp = csv_path.with_name(csv_path.name + '.tmp')
        with tmp.open('w', newline='', encoding='utf-8') as f:
            csv.writer(f).writerows(keep)
        os.replace(tmp, csv_path)
    return dropped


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

    if args.build:
        print('[build] reproduce.sh --no-run --jobs', args.jobs)
        subprocess.run(['bash', './reproduce.sh', '--no-run', '--jobs', str(args.jobs)],
                       cwd=str(ROOT), check=True)

    done = load_done(args.timeout)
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
                tasks.append((cipher, attack, exe, n, s, args.timeout))
    # Two-set attacks: --attack takes the directory name (all num_str2 values) or one
    # suffixed name; --quick runs the largest num_str with the largest num_str2.
    for (cipher, attack_dir, exe), (num_str_list, num_str2_list) in TWO_SET_TRIALS.items():
        if args.cipher and cipher != args.cipher:
            continue
        sub1 = num_str_list[-1:] if args.quick else num_str_list
        sub2 = num_str2_list[-1:] if args.quick else num_str2_list
        for n2 in sub2:
            attack = two_set_name(attack_dir, n2)
            if args.attack and args.attack not in (attack_dir, attack):
                continue
            for n in sub1:
                for s in seeds:
                    if (cipher, attack, n, s) in done:
                        continue
                    tasks.append((cipher, attack, exe, n, s, args.timeout))

    print(f'[plan] {len(tasks)} new runs, {args.jobs} workers, '
          f'per-run timeout {args.timeout}s')
    if not tasks:
        print('[done] all trial rows already present')
        return 0

    # Runs recorded earlier as NO_BINARY / ERROR / PARSE_FAIL / EXIT<n> / a shorter
    # TIMEOUT are in `tasks` again; remove their old rows before appending the new ones.
    retry = {t[:2] + t[3:5] for t in tasks}
    for cipher in sorted({t[0] for t in tasks}):
        n_drop = drop_superseded(cipher, retry, args.timeout)
        if n_drop:
            print(f'[retry] {cipher}: {n_drop} failed row(s) removed from '
                  f'{cipher}/Results/reproduce/attack_evaluation.csv, to be run again')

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

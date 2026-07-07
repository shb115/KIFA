# KIFA — Kernel-based Integral Fault Analysis Artifact

Reference C implementations, balanced-property data files, and trial
data for the KIFA paper.  KIFA integrates the kernel-based
balanced-property miner of Hwang et al. into the DiFA framework and
extends the fault penetration (FP — number of rounds covered after the
fault) on BAKSHEESH and GIFT-128, while reproducing (without improving on)
prior work on GIFT-64 and DEFAULT.

The artifact covers four ciphers — **BAKSHEESH**, **GIFT-128**,
**GIFT-64**, **DEFAULT** — under a unified equivalent-key K̄ peeling
structure, output format, and CLI
(`./<attack-name> [num_str [seed]]`).

| Cipher    | Prior best       | Prior FP | KIFA (this work)    | KIFA FP | $N_{mk}^\infty$ |
| --------- | ---------------- | -------: | --------------------- | --------: | ------------: |
| BAKSHEESH | DIFA-Rent (2025) |        7 | 8R (random / random-position byte) | **8** | 1 |
| GIFT-128  | ToFA (TCHES 2025) |        5 | 7R nibble / 8R byte   |   **7/8** |             1 |

---

## Terminology

| Term | Definition |
| --- | --- |
| **FP** (Fault Penetration) | Number of cipher rounds covered after the fault injection — paper Section 1 |
| **NumStr** / **$N_S$** | Number of independent fault structures used in the attack (one structure per random base plaintext) |
| **CCP** (Coupon-Collector Problem) | Convention for fault counts: building one structure of size $\vert\mathcal{C}\vert$ requires $\vert\mathcal{C}\vert \cdot H_{\vert\mathcal{C}\vert-1}$ fault injections on average ($\approx 53$ for nibble, $\approx 1567$ for byte) |
| **$N_{mk}$** | Master-key candidate space remaining after the attack; $N_{mk} = 1$ = unique recovery |
| **$N_{mk}^\infty$** | Lower bound on $N_{mk}$ as $\mathsf{NumStr} \to \infty$ |
| **Active bits / weight** | The nonzero coordinates of a balanced-property mask; Hamming weight = count of active bits |
| **Effective mask test** | Per-mask binary classification: does the mask reject at least one wrong key? (paper Section 3.2) |
| **$N_{mk}^\infty$ test** | Joint key-candidate-space enumeration: returns the surviving-keyspace size (paper Section 3.3.2) |
| **KIFA** | This work — kernel-mined property extension of DiFA |
| **DIFA-Rent** | Prior work — MILP+LS extension of DiFA (Ghosh et al., ePrint 2025/2053) |

**Note on fault counts.** The simulator builds each fault structure by deterministically
enumerating all values (256 for a byte structure, 16 for a nibble), so it does not incur
the coupon-collector cost. The CCP injection counts above (≈ 53 per nibble structure,
≈ 1,567 per byte structure) are an analytical estimate of the real-hardware cost of
*collecting* those distinct values via random fault injection, applied to the structure
count for the Table 1 comparison — not a quantity the code itself measures.

---

## Table of Contents

1. [Repository Layout](#repository-layout)
2. [Dependencies](#dependencies)
3. [Usage](#usage)
4. [Per-cipher Details](#per-cipher-details)
   - [BAKSHEESH (paper Section 4.1)](#baksheesh-paper-section-41)
   - [GIFT-128 (paper Section 4.2)](#gift-128-paper-section-42)
   - [GIFT-64 (paper Section 4.3)](#gift-64-paper-section-43)
   - [DEFAULT (paper Section 4.4)](#default-paper-section-44)
5. [Paper Tables ↔ Artifact Mapping](#paper-tables--artifact-mapping)
6. [Reproducing Cross-cipher Results](#reproducing-cross-cipher-results)
7. [License](#license)

---

## Repository Layout

```
.
├── README.md                           # this file
├── LICENSE
├── .gitignore
├── .gitattributes
├── Makefile                            # top-level entry point — all common workflows (build / trial / analyze / clean / reproduce)
├── reproduce.sh                        # build + single-seed run of every attack (invoked by `make reproduce`; also runnable directly)
├── scripts/
│   ├── run_attack_evaluation.py        # runs each attack across (N_S × seed) values; writes one CSV per cipher
│   └── analyze_attack_evaluation.py    # aggregates the four per-cipher CSVs into one summary table
│
├── BAKSHEESH/
│   ├── Codes/
│   │   ├── cipher_ref/baksheesh_ref.c                    # standalone reference cipher (not used by the attacks; verifies primitives)
│   │   ├── kifa_property/                              # KIFA balanced-property masks the attacks read (DEFAULT also ships §4.4 deeper-round reference masks no attack reads — see its entry below); the mining code that produced them is not included (its method is paper Section 3)
│   │   │   ├── 6r_nibble_fault/
│   │   │   │   └── properties_{5,6}r_nibble_fault.txt    # mask supports with inv P applied
│   │   │   └── 7r_byte_fault/
│   │   │       └── properties_{6,7}r_byte_fault.txt, properties_6r_posinv.txt  # _posinv: position-invariant masks read by the random-position byte attack
│   │   ├── difa_rent_property/                           # masks reproduced from DIFA-Rent
│   │   │   └── 6r_nibble_fault/properties_{5,6}r_nibble_fault.txt
│   │   ├── key_recovery_attack/
│   │   │   ├── 7round_attack_difa_rent_nibble_fault/{BAKSHEESH_7round_attack_difa_rent_nibble_fault.c,Makefile}  # DIFA-Rent 7R baseline
│   │   │   ├── 8round_attack_kifa_byte_fault/{BAKSHEESH_8round_attack_kifa_byte_fault.c,Makefile}            # KIFA 8R random byte (paper Section 4.1)
│   │   │   └── 8round_attack_kifa_random_position_byte_fault/{BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c,Makefile}  # KIFA 8R random-position byte (paper Section 4.1)
│   │   ├── key_recovery_validation/                      # effective-mask + surviving-keyspace tools
│   │   │   ├── Makefile
│   │   │   ├── count_effective_bak_stage1.c
│   │   │   └── count_effective_bak_stage2.c
│   │   └── ns_trial/ns_trial.py                          # per-attack runner that iterates N_S values
│   └── Results/
│       ├── paper/                                        # READ-ONLY — original paper-run data (do not overwrite)
│       │   ├── attack_evaluation.csv                            # paper Section 4.1 source (attack × N_S × seed)
│       │   ├── key_recovery_attack/<attack>/             # expected_result.txt
│       │   ├── key_recovery_validation/                  # effective-mask + surviving outputs
│       │   └── ns_trial/                                 # trial_*.csv, summary_*.csv
│       └── reproduce/                                    # gitignored — starts empty; each tool below adds its own output
│           ├── 20260514-134823/                          # reproduce.sh: one directory per run (named YYYYMMDD-HHMMSS)
│           │   └── <attack>/                             #   result.txt + optimal_order_analysis.txt for each attack
│           ├── ns_trial/20260514-134823/                 # ns_trial.py: created only after you run ns_trial.py
│           └── attack_evaluation.csv                     # run_attack_evaluation.py: created only after you run it
│
├── GIFT128/ (parallel layout; no difa_rent_property/ — both attacks are KIFA: 7round_attack_kifa_nibble_fault + 8round_attack_kifa_byte_fault)
├── GIFT64/  (parallel layout; no difa_rent_property/ — both attacks are KIFA: 6round_attack_kifa_nibble_fault + 7round_attack_kifa_byte_fault)
└── DEFAULT/ (no key_recovery_validation/ or ns_trial/ — paper §4.4 is a structural discussion, not a NumStr sweep; attacks: 8round_attack_difa_rent_nibble_fault + 8round_attack_kifa_nibble_fault; kifa_property/ also ships §4.4 deeper-round reference masks 8r_nibble_fault/ + 9r_byte_fault/ that no attack reads)
```

The `Codes/` subtree holds source code together with the balanced-property
`.txt` files the attacks read.  `Results/paper/` holds the original
paper-run baseline (do not overwrite).  `Results/reproduce/` is gitignored
and collects locally-generated outputs: `reproduce.sh` per-run outputs, new
`ns_trial.py` runs, and `scripts/run_attack_evaluation.py` measurements.
Per-run attack outputs land in
`Codes/key_recovery_attack/<attack>/result.txt` (also gitignored).

Each `key_recovery_attack/<attack>/` and `key_recovery_validation/`
directory has its own small `Makefile`, so you can `cd` in and build a
single attack with `make`; the top-level `Makefile` orchestrates
everything (see [Usage](#usage)).

---

## Dependencies

| Tool | Tested version | Used for |
| --- | --- | --- |
| **gcc** | 13.2.0 (or any C99-capable) | building attack binaries |
| **GNU make** | 4.x | top-level + per-attack `Makefile` |
| **bash** | 5.x | `reproduce.sh` (alternative entry point) |
| **Python** | 3.10+ | `ns_trial.py`, `scripts/run_attack_evaluation.py`, `scripts/analyze_attack_evaluation.py` |
| `pandas` | ≥ 1.5 | `scripts/analyze_attack_evaluation.py` |

Install the Python dep with `pip install pandas`.  The example commands
below use `python3`; the top-level `Makefile` auto-detects `python3` or
`python` (override with `make PYTHON=...`).  The balanced-property
masks are already provided as plain `.txt` in each cipher's
`Codes/kifa_property/<attack>/`.  To mine such properties from scratch
with the kernel-based method, see
[Integral-Distinguishers-by-Kernel](https://anonymous.4open.science/r/Integral-Distinguishers-by-Kernel-AF7F/README.md).

All attacks run on a single thread; the trials over seeds run in parallel
via `multiprocessing.Pool`.  No GPU is needed.

**Tested on**: Ubuntu 22.04 LTS (native and WSL2 on Windows 11),
gcc 13.2.0, GNU make 4.3, Python 3.10, pandas 2.x.  There are no
platform-specific code paths, so any Linux or macOS system (including
WSL on Windows) with the dependencies above should work.

**Determinism & cross-platform reproducibility.** Each run draws the random
master key, the base plaintexts, and (for the random-position attack) the
fault byte positions from the C standard-library PRNG — `srand(seed)` /
`rand()`, seeded by the `seed` argument (default: wall-clock time).  Because
libc `rand()` produces different sequences on different platforms and
compilers, a given `seed` selects a *different* random instance on, e.g.,
Linux vs Windows vs macOS.  Consequently the exact per-seed output — the
per-group survivor counts, the intermediate `mk_keyspace length`, the run
time, and hence the byte content of the `expected_result.txt` references — is
platform-specific.  **Platform-independent** are (i) the structural quantities
— the fault penetration and the $N_{mk}^\infty$ floor — which are
deterministic on any platform, and (ii) the 30-seed aggregate statistics
(median $N_{mk}$, success rates), which reproduce up to the sampling
variance of drawing a fresh set of random instances.  The shipped
`Results/paper/` reference data corresponds to the Ubuntu run (see **Tested
on**); regenerate an `expected_result.txt` on your own platform for a
byte-exact local comparison, and pass a fixed `--seed` for a reproducible
single run.

### Docker (pinned environment)

A `Dockerfile` pins the exact toolchain (Ubuntu 22.04, gcc, make, Python 3,
pandas) so reviewers can build and run the artifact without installing anything
locally:

```bash
docker build -t kifa .       # build the image; compiles all 9 attack binaries
docker run --rm -it kifa     # open a shell at the artifact root, then:
./reproduce.sh --quick       # build + run all 9 attacks (~1 min smoke test)
make analyze                 # reproduce the paper's cross-cipher summary table
```

---

## Usage

`make` is the primary entry point for all common workflows.
The end-to-end "build + run every attack at the paper-default $N_S$,
then move each result aside" pipeline lives in `reproduce.sh`; `make
reproduce` calls it under the hood, and you can also invoke
`./reproduce.sh` directly with the same flags.

### Run time

**A single attack** runs in seconds — one execution at the paper NumStr
with one seed (measured on a laptop; expect a similar order of magnitude
elsewhere):

| Attack                        | NumStr | Run time |
| ----------------------------- | -----: | -------: |
| BAKSHEESH 7R DIFA-Rent nibble |     10 |   < 1 s  |
| BAKSHEESH 8R KIFA byte      |      8 |  ~ 7 s   |
| BAKSHEESH 8R KIFA random-pos byte | 6 |  ~ 11 s  |
| DEFAULT 8R DIFA-Rent nibble   |     10 |   < 1 s  |
| DEFAULT 8R KIFA nibble      |      8 |   ~ 4 s  |
| GIFT-128 7R KIFA nibble     |     20 |   < 1 s  |
| GIFT-128 8R KIFA byte       |     10 |   ~ 10 s |
| GIFT-64 6R KIFA nibble      |    128 |   < 1 s  |
| GIFT-64 7R KIFA byte        |     32 |   < 1 s  |

**Whole workflows** (measured; `--jobs 4` where runs go in parallel).
These rows show the scripts that are actually executed; the `make ...`
column is just the convenience shortcut for each (the Makefile runs the
script — it does not merely compile):

| Script run                                       | `make` shortcut        | Time      | What it does                                            |
| ------------------------------------------------ | ---------------------- | --------: | ------------------------------------------------------ |
| `./reproduce.sh --quick`                         | `make reproduce-quick` | ~45 s     | build, then run all 9 attacks once at minimal NumStr (smoke test) |
| `./reproduce.sh`                                 | `make reproduce`       | ~40 s     | build, then run all 9 attacks once at the paper NumStr  |
| `python3 scripts/run_attack_evaluation.py --quick`| `make trial-quick`     | ~1 min    | 5 seeds × largest NumStr per attack                    |
| `python3 scripts/run_attack_evaluation.py`        | `make trial`           | ~1 – 2 hr | 30 seeds × full NumStr range (rough estimate)          |
| `python3 scripts/analyze_attack_evaluation.py`    | `make analyze`         | ~3 s      | summarize the CSVs into one table                      |

Only the full trial is long: it runs the binaries ~1.8k times, and some
low-NumStr BAKSHEESH cells are slow (a few can hit the timeout).  It is **resumable** —
interrupt with Ctrl-C and re-run, and rows already in
`<cipher>/Results/reproduce/attack_evaluation.csv` are skipped, so you can do it in
chunks.  Functional checks usually only need the smoke tests above.  The
`--jobs N` flag (default 4) sets how many runs go at once; see the note
below.

### Build and run

Compile the binaries (no attacks run yet):

```bash
make                          # build all 9 attack binaries
make validation               # build effective-mask / surviving tools
make BAKSHEESH                # one cipher only (also DEFAULT, GIFT128, GIFT64)
make clean                    # remove all binaries (incl. stray .exe)
```

Or `cd` into any individual attack directory and `make` — each
`key_recovery_attack/<attack>/` and `key_recovery_validation/` folder
has its own small Makefile.

Build, then run every attack once (end-to-end, single seed):

```bash
make reproduce                # ./reproduce.sh — paper-default num_str
make reproduce-quick          # ./reproduce.sh --quick — verifies pipeline in ~1 minute
make reproduce ARGS="--surviving-analysis"   # also run Section 3.3 surviving-keyspace tools

# equivalent direct calls:
./reproduce.sh
./reproduce.sh --quick
./reproduce.sh --surviving-analysis
```

Useful subset flags (pass via `ARGS=` to make, or directly to `reproduce.sh`):

```bash
./reproduce.sh --cipher BAKSHEESH      # restrict to one cipher
./reproduce.sh --attack 8round_attack_kifa_byte_fault
./reproduce.sh --seed 42               # fixed PRNG seed
./reproduce.sh --jobs 4                # parallel build
./reproduce.sh --no-run                # build only
```

### Per-cipher trial (30 seeds × full NumStr range; resumable)

```bash
make trial                                         # all four ciphers (heavy)
make trial-quick                                   # 5 seeds smoke test
make trial ARGS="--cipher BAKSHEESH"               # one cipher
make trial ARGS="--seeds 100 --jobs 8"             # custom

# equivalent direct calls:
python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH
python3 scripts/run_attack_evaluation.py
python3 scripts/run_attack_evaluation.py --quick
```

`--jobs N` sets how many attack runs execute at once (N parallel worker
processes; default 4).  Higher N finishes the trial faster on a machine
with more CPU cores but does not change the results.  Each run is
single-threaded, so `--jobs` only helps because the trial launches many
independent runs.

Output goes to one CSV per cipher at
`<cipher>/Results/reproduce/attack_evaluation.csv` (e.g.
`GIFT128/Results/reproduce/attack_evaluation.csv`).  The original
paper-run copies live at `<cipher>/Results/paper/attack_evaluation.csv`
and are never overwritten.

### Cross-cipher summary table

Reads `<cipher>/Results/paper/attack_evaluation.csv` × 4 (original paper-run data) by default:

```bash
make analyze                                       # paper data
make analyze-reproduce                             # use locally-generated CSVs

# equivalent direct calls:
python3 scripts/analyze_attack_evaluation.py
python3 scripts/analyze_attack_evaluation.py --reproduce
```

The summary has one row per `(cipher, attack, num_str)`.  Column meanings:

| Column | Meaning |
| --- | --- |
| `n_seeds` | total runs in the cell (**includes** any `TIMEOUT` / unparsed rows) |
| `succ_unique_pct` | % of all runs with $N_{mk} = 1$ (i.e. $\log_2 N_{mk} < 0.5$) |
| `succ_mk_le_2_pct` | % of all runs with $N_{mk} \le 2$ |
| `succ_enum_pct` | % of all runs with $N_{mk} \le 2^{20}$ (brute-forceable) |
| `log2_mk_median` / `_q1` / `_q3` | median / quartiles of $\log_2 N_{mk}$ over all runs (a TIMEOUT counts as $N_{mk} = +\infty$) |
| `time_median_s` | median per-run wall clock |

**TIMEOUT handling.** A `TIMEOUT` run (empty `mk_log2`) is a non-recovery,
mapped to $N_{mk} = +\infty$.  It counts in `n_seeds`, against every
`succ_*` percentage, and as the largest value when taking the median and
quartiles, so every statistic is over the full `n_seeds` — matching the paper's
"median over 30 random trials" convention.  A few paper-reported cells do
contain a TIMEOUT (e.g. GIFT-128 7R at NumStr 1, and 8R at NumStr 5); these are
counted, not dropped, so `analyze_attack_evaluation.py` reproduces the paper's
numbers exactly.

### attack_evaluation.csv schema

Each `<cipher>/Results/{paper,reproduce}/attack_evaluation.csv` row records one
`(attack, num_str, seed)` run.  Columns:

| Column     | Meaning |
| ---------- | ------- |
| `cipher`   | `BAKSHEESH` / `DEFAULT` / `GIFT128` / `GIFT64` |
| `attack`   | attack directory name, e.g. `8round_attack_kifa_byte_fault` |
| `num_str`  | NumStr ($N_S$) — number of independent fault structures |
| `seed`     | PRNG seed (1-indexed) |
| `mk_raw`   | the binary's final keyspace size — from its `mk_keyspace length:` line (for GIFT-128, the Stage-2-verified `Stage 2 surviving mk:` count is used instead when Stage 2 runs; see the Stage-2 note below) — one of: a single integer count (`1`, `256`, `65536`, …), `> 2^64` (keyspace too large to count in 64 bits), or `~ 2^X.Y (> 2^64)` |
| `mk_log2`  | numeric $\log_2 N_{mk}$ derived from `mk_raw`.  Sentinel `64.5` marks a `> 2^64` keyspace |
| `time_sec` | per-run wall clock (binary's own `Time:` line if present, else subprocess wall clock) |
| `status`   | run outcome (table below) |

`status` values:

| Value         | When |
| ------------- | ---- |
| `OK`          | binary exited 0 and `mk_keyspace` line parsed |
| `TIMEOUT`     | exceeded `--timeout` (default 1 hour) — recorded for completeness |
| `EXIT<N>`     | non-zero exit code `N` |
| `PARSE_FAIL`  | exited 0 but `mk_keyspace` line not found in stdout |
| `NO_BINARY`   | binary not built (run `make` first) |
| `ERROR`       | other subprocess exception |

**Stage-2 enumeration (GIFT-128 only).**  The GIFT-128 attacks are two-stage.
Stage 1 filters the per-group key candidates to a surviving keyspace; Stage 2
then enumerates those survivors, lifts each to a master key, and verifies it
against deeper balanced properties.  The simulator runs Stage 2 only when the
Stage-1 keyspace is small enough to enumerate (at most $2^{22}$ candidates;
`mk_total <= 1ULL << 22` in the code).  At low NumStr the Stage-1 keyspace is
much larger, so Stage 2 is skipped and `mk_raw` reports the Stage-1
`mk_keyspace length`.  The low-NumStr GIFT-128 rows (for example
$N_{mk} \approx 2^{29}$ at NumStr=5 and $2^{30}$ at NumStr=3) are therefore
Stage-1-only, while the $N_{mk}=1$ rows are the full two-stage result.  This is
a simulator enumeration limit, not an attack limitation.  At low data the
attacker brute-forces the Stage-1 survivors directly.  The BAKSHEESH, DEFAULT,
and GIFT-64 attacks do not use this step.

**Timeout criterion.**  Each individual run is given **3600 s (1 hour)**;
if the attack binary has not finished by then it is killed and the row is
recorded as `TIMEOUT` with `mk_raw=TIMEOUT`, `mk_log2` empty, and
`time_sec=3600`.  Change the limit with `--timeout <seconds>` (e.g.
`python3 scripts/run_attack_evaluation.py --timeout 600`).  A `TIMEOUT`
therefore means "no result within the time limit," not a failure of the
attack.  These rows cluster at the smallest NumStr values — chiefly
BAKSHEESH, where too few fault structures leave the per-group key space
unfilterable, so the Stage-2 cross-group search blows up (paper Section
4.1).  In the shipped paper data this is 27 rows for BAKSHEESH and 2 for
GIFT-128; the higher-NumStr rows that the paper actually reports all
complete well under the limit.

`analyze_attack_evaluation.py` keeps `TIMEOUT` rows (informative — they
mark the very-low-NumStr cells) and defensively discards any `ERROR` row.
A clean run produces no `ERROR` rows — the shipped paper data has none —
so that filter only guards against an unexpected crash during a local
re-run.

---

## Per-cipher Details

### BAKSHEESH (paper Section 4.1)

35-round cipher on 128-bit blocks, S-box has linear-structure subspace
$|\mathrm{LS}(\mathrm{S})| = 2$ (dimension $d = 1$).  The KIFA attacks
target the last 8 rounds (FP = 8, input-structure size $2^8 = 256$) under
two byte fault models: a **random byte** fault fixed at byte 0 of $X_{27}$,
and a **random-position byte** fault whose injection position is also randomized.

**Attack code**:
- `BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/BAKSHEESH_8round_attack_kifa_byte_fault.c` (random byte fault, fixed at byte 0 of $X_{27}$; paper Section 4.1)
- `BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_random_position_byte_fault/BAKSHEESH_8round_attack_kifa_random_position_byte_fault.c` (random-position byte fault — injection position randomized; paper Section 4.1)

Both use a stage-wise single-round key guess; multi-group active bits of the
7R/6R balanced-property masks make a joint two-round guess infeasible (paper Section 4.1).

| Run | Command | Expected outcome |
| --- | --- | --- |
| Smoke — random byte (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_byte_fault && ./BAKSHEESH_8round_attack_kifa_byte_fault 4 1` | $N_{mk} = 1$, $\approx 14$s |
| Smoke — random-position byte (1 seed) | `cd BAKSHEESH/Codes/key_recovery_attack/8round_attack_kifa_random_position_byte_fault && ./BAKSHEESH_8round_attack_kifa_random_position_byte_fault 6 1` | $N_{mk} = 1$, $\approx 11$s |
| Paper Section 4.1 range (random byte) | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_kifa_byte_fault` | rows at NumStr=3,4,6,8,10,12,16; 30 seeds each |
| Paper Section 4.1 range (random-position) | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH --attack 8round_attack_kifa_random_position_byte_fault` | rows at NumStr=3,4,6; 30 seeds each |
| DIFA-Rent 7R baseline | `cd BAKSHEESH/Codes/key_recovery_attack/7round_attack_difa_rent_nibble_fault && ./BAKSHEESH_7round_attack_difa_rent_nibble_fault 10 1` | $N_{mk} = 1$, $\approx 0.8$s |

**Paper data source**: `BAKSHEESH/Results/paper/attack_evaluation.csv` — for
`8round_attack_kifa_byte_fault`, 210 rows at NumStr ∈ {3, 4, 6, 8, 10, 12, 16}
(30 seeds each) plus 22 NumStr=1 TIMEOUT boundary rows (too little data to
filter the key space — paper-irrelevant); for
`8round_attack_kifa_random_position_byte_fault`, 90 rows at NumStr ∈ {3, 4, 6}
(30 seeds each).  The `Results/paper/ns_trial/{trial,summary}_8r.csv` files
aggregate the random-byte attack across NumStr ∈ {3, 4, 6, 8, 10, 12, 16}.

**Surviving-keyspace analysis** (paper Section 3.3):
```bash
cd BAKSHEESH/Codes/key_recovery_validation
./count_effective_bak_stage1 2000    # Stage 1 effective-mask count
./count_effective_bak_stage2 2000    # Stage 2 substages (Combine A / B / merge)
```
The argument is $N_{\mathrm{sample}}$, the number of random (master key,
fault structure) pairs used by the effective-mask test; the paper uses
2000 (paper Section 3.2).  Outputs in
`BAKSHEESH/Results/paper/key_recovery_validation/8r_stage*_n2000_C.txt`.

### GIFT-128 (paper Section 4.2)

40-round cipher on 128-bit blocks, LS-free S-box, sparse round-key
$(V_i, U_i)$ per nibble.  The KIFA attack uses a **joint two-round
key guess** per QR group (Section 4.2 of the paper) to reach FP = 7
under a nibble fault and FP = 8 under a byte fault.

**Attack code**:
- `GIFT128/Codes/key_recovery_attack/7round_attack_kifa_nibble_fault/GIFT128_7round_attack_kifa_nibble_fault.c` (FP = 7, nibble fault at nibble 0 of $X_{33}$)
- `GIFT128/Codes/key_recovery_attack/8round_attack_kifa_byte_fault/GIFT128_8round_attack_kifa_byte_fault.c` (FP = 8, byte fault at byte 0 of $X_{32}$)

Fault-position note (paper Section 4.2): for the byte fault, the number of
6-round balanced properties is position-dependent, ranging from 20 to 38 across
the 16 byte positions and maximal (38) at byte 0; the full per-position mining
scan is in `GIFT128/Codes/kifa_property/6r_byte_position_scan/` (16 positions,
one folder each; see its `README.txt`). The nibble-fault properties are the same
division properties DiFA analyzes, and fixing any position makes them effective,
so nibble 0 is a representative fixed choice (no separate per-position scan).

| Run | Command | Expected outcome |
| --- | --- | --- |
| 7R nibble smoke | `./GIFT128_7round_attack_kifa_nibble_fault 20 1` (in `7round_attack_kifa_nibble_fault/`) | $N_{mk} = 1$ |
| 8R byte smoke | `./GIFT128_8round_attack_kifa_byte_fault 10 1` (in `8round_attack_kifa_byte_fault/`) | $N_{mk} = 1$ |
| Paper Section 4.2 trial | `python3 scripts/run_attack_evaluation.py --cipher GIFT128` | per-attack NumStr ranges |

**Paper Table 6 (GIFT-128 results) source**: `GIFT128/Results/paper/attack_evaluation.csv` — `7round_attack_kifa_nibble_fault` at NumStr ∈ {1, 2, 5, 10, 15, 20, 30, 50}, `8round_attack_kifa_byte_fault` at NumStr ∈ {1, 2, 3, 4, 5, 10, 15, 20, 30}, 30 seeds each.

### GIFT-64 (paper Section 4.3)

28-round cipher on 64-bit blocks.  On GIFT-64 the kernel miner finds no
additional or deeper-round balanced properties, so KIFA offers no improvement
over DiFA; paper §4.3 omits the details, and this artifact ships the two attack
variants for completeness rather than as a headline result:

- `GIFT64/Codes/key_recovery_attack/7round_attack_kifa_byte_fault/` (paper main, byte fault)
- `GIFT64/Codes/key_recovery_attack/6round_attack_kifa_nibble_fault/` (6R nibble variant)

Build and run them like the other attacks (`make`, `./reproduce.sh`, or each
directory's own `Makefile`); the validation tools under
`GIFT64/Codes/key_recovery_validation/` run via `./reproduce.sh --surviving-analysis`.
See paper §4.3 for the analysis.

### DEFAULT (paper Section 4.4)

80-round cipher $E_{\mathsf{DL}} \circ E_{\mathsf{DC}} \circ E_{\mathsf{DL}}$ with $|\mathrm{LS}|=4$
($d = 2$).  KIFA finds 8R balanced properties at $X_{R-1}$ matching the
DIFA-Rent 8R baseline.  Deeper-round masks (9R / 10R) exist but their
multi-group supports require a 32-nibble joint search ($2^{128}$ guesses)
— KIFA does not produce a practical 9R/10R attack and they are not
included as compilable code.

**Attack code** (8R variants only — 9R/10R KIFA does not produce a
practical attack per Section 4.4, so no source is included):
- `DEFAULT/Codes/key_recovery_attack/8round_attack_difa_rent_nibble_fault/DEFAULT_8round_attack_difa_rent_nibble_fault.c` (DIFA-Rent 8R baseline)
- `DEFAULT/Codes/key_recovery_attack/8round_attack_kifa_nibble_fault/DEFAULT_8round_attack_kifa_nibble_fault.c` (KIFA 8R chained-search variant)

Both 8R variants stay at $N_{mk} \ge 2^{64}$ across all tested seeds —
this is the structural limit discussed in paper Section 4.4, not an artifact bug.
The deeper-round (9R/10R) KIFA masks discussed in the same section exist
but their multi-group supports require a 32-nibble joint search
($\approx 2^{128}$ guesses), so no compiled attack uses them.  They ship as
reference data for Section 4.4's mask counts under
`DEFAULT/Codes/kifa_property/`: `8r_nibble_fault/` (8-round masks, the
FP = 9 setup) and `9r_byte_fault/` (9-round byte-fault masks, the FP = 10
setup), each with `nullity: 32`; the 8R attack itself reads only
`7r_nibble_fault/` (64 masks).

---

## Paper Tables ↔ Artifact Mapping

| Paper claim | Artifact source | Reproduce command |
| --- | --- | --- |
| Table 1 (comparison): KIFA $N_{mk}$ + FP for BAKSHEESH and GIFT-128 | (this README, comparison table at the top) | aggregated from per-cipher `Results/paper/attack_evaluation.csv` |
| Section 4.1 BAK 8R random byte: NumStr=3 → 56.7%, NumStr=4 → 76.7%, NumStr=6 → 100% | `BAKSHEESH/Results/paper/attack_evaluation.csv` filtered by `attack=8round_attack_kifa_byte_fault` | `python3 scripts/run_attack_evaluation.py --cipher BAKSHEESH` |
| Section 4.1 BAK 8R random-position: NumStr=3 → 50% (median $N_{mk}$ 1.5), NumStr=4 → 76.7%, NumStr=6 → 100% | same, filtered by `attack=8round_attack_kifa_random_position_byte_fault` | (above) |
| Section 4.2 GIFT-128 7R nibble: NumStr=5 → $N_{mk} \approx 2^{29}$, NumStr=10 → 73.3%, NumStr=20 → 100% | `GIFT128/Results/paper/attack_evaluation.csv` filtered by `attack=7round_attack_kifa_nibble_fault` | `python3 scripts/run_attack_evaluation.py --cipher GIFT128` |
| Section 4.2 GIFT-128 8R byte: NumStr=3 → $N_{mk} \approx 2^{30}$, NumStr=4 → 80%, NumStr=10 → 100% | same, filtered by `attack=8round_attack_kifa_byte_fault` | (above) |
| Section 4.2 GIFT-128 byte fault: balanced-property count per byte position (20–38 across 16 positions, max 38 at position 0) | `GIFT128/Codes/kifa_property/6r_byte_position_scan/byte{00..15}/summary.txt` (`validated_basis_masks`) | kernel miner (method: paper Section 3) |
| Section 3.2 effective-mask test results | GIFT-128/GIFT-64 `<cipher>/Results/paper/key_recovery_validation/*_effective_masks_*.txt`, BAKSHEESH `8r_stage1_ls_n2000_C.txt` and `8r_stage2_n2000_C.txt`, DEFAULT none | `./reproduce.sh --surviving-analysis` |
| Section 3.3 $N_{mk}^\infty$ test | `GIFT128/Results/paper/key_recovery_validation/{5R_S1,5R_S2,6R_S1}_surviving_*.txt`; `GIFT64/Results/paper/key_recovery_validation/{4,5}r_S{1..4}_surviving_*.txt` | `./reproduce.sh --surviving-analysis` |

---

## Reproducing Cross-cipher Results

The paper's per-(cipher, attack, NumStr) results are derived from each
cipher's `Results/paper/attack_evaluation.csv`.  The `scripts/analyze_attack_evaluation.py`
script concatenates these and prints a cross-cipher summary table:

```text
cipher     attack                                         num_str  n_seeds  succ_unique_pct  log2_mk_median
BAKSHEESH  7round_attack_difa_rent_nibble_fault                 3       30              3.3           11.00
BAKSHEESH  7round_attack_difa_rent_nibble_fault                10       30             66.7            0.00
BAKSHEESH  7round_attack_difa_rent_nibble_fault                16       30             96.7            0.00
BAKSHEESH  8round_attack_kifa_byte_fault                        3       30             56.7            0.00   ← paper Section 4.1 (random byte)
BAKSHEESH  8round_attack_kifa_byte_fault                        4       30             76.7            0.00
BAKSHEESH  8round_attack_kifa_byte_fault                        6       30            100.0            0.00
BAKSHEESH  8round_attack_kifa_random_position_byte_fault        3       30             50.0            0.58   ← paper Section 4.1 (random-position)
BAKSHEESH  8round_attack_kifa_random_position_byte_fault        4       30             76.7            0.00
BAKSHEESH  8round_attack_kifa_random_position_byte_fault        6       30            100.0            0.00
GIFT128    7round_attack_kifa_nibble_fault                      5       30              3.3           29.00   ← paper Section 4.2
GIFT128    7round_attack_kifa_nibble_fault                     10       30             73.3            0.00
GIFT128    7round_attack_kifa_nibble_fault                     20       30            100.0            0.00
GIFT128    8round_attack_kifa_byte_fault                        3       30              0.0           30.30   ← paper Section 4.2
GIFT128    8round_attack_kifa_byte_fault                        4       30             80.0            0.00
GIFT128    8round_attack_kifa_byte_fault                       10       30            100.0            0.00
```

Each row above is reproducible from its cipher's `paper/attack_evaluation.csv` alone;
the cross-cipher summary is just convenience aggregation.

---

## License

This artifact is released under the MIT License (see `LICENSE`).  The
balanced-property masks reproduced from DIFA-Rent (Ghosh et al. 2025/2053)
under `<cipher>/Codes/difa_rent_property/` are reproduced for comparison
and retain attribution to the original authors.
